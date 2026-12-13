//! The Kubernetes backend: one Pod plus a workspace PVC per sandbox, managed
//! directly (no controller), with exec/attach over the WebSocket API.
//!
//! A Charter with `[filesystem]` or `[process]` runs the agent under
//! `runebox-supervisor`, with Docker's guarantees: an init container from
//! the egress image (or the strict-egress init container, sparing a
//! Firecracker drive) copies the binary into a read-only emptyDir and writes
//! the config documents into the root-only state directory; PID 1 is the
//! supervisor; governed execs and TTY sessions run through its exec mode;
//! the backend's own operations run as the agent identity through it (pod
//! exec cannot pick a user); and the report is read back as the
//! container's root. See `supervise_pod`.

use std::collections::HashMap;
use std::path::Path;
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use k8s_openapi::api::core::v1::{
    ConfigMap, Event, Namespace, Node, PersistentVolumeClaim, Pod, ResourceQuota, Secret,
};
use k8s_openapi::api::networking::v1::NetworkPolicy;
use k8s_openapi::api::node::v1::RuntimeClass;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Status;
use kube::api::{Api, AttachParams, DeleteParams, ListParams, PostParams, TerminalSize};
use kube::config::KubeConfigOptions;
use kube::{Client, Config};
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

use crate::backend::Backend;
use crate::config::{BackendConfig, K8S_NETWORK_POLICY_ENV, MAX_CITADELS_ENV, NetworkPolicyMode};
use crate::container_name;
use crate::docker::check_seed_dir;
use crate::error::{BackendError, Result, is_status};
use crate::evidence::{self, Assessment};
use crate::incell::{LABEL_SUPERVISED, SUPERVISOR_BIN, supervised_command_with};
use crate::seed::{self, join_producer, seed_tar_stream};
use crate::streams::{SharedWriter, drain, drain_shared};
use crate::types::{BoxReader, TermSize};

mod lifecycle;

mod manifests;
#[cfg(test)]
use manifests::sidecar_decision;
pub use manifests::{
    K8S_DEFAULT_SANDBOX_UID, broker_secret_name, egress_config_map_name, ide_network_policy_name,
};
pub(crate) use manifests::{
    broker_secret, check_pod_security, drive_users, egress_config_map, sandbox_labels, sandbox_pod,
    sandbox_user, workspace_pvc,
};
use manifests::{needs_egress, open_egress_log, workdir_or_default};

mod supervisor;
pub(crate) use supervisor::{container_start_failure, containers_ready, supervisor_start_failure};
use supervisor::{plan_supervisor, supervise_pod, supervisor_volumes};

mod objects;
pub use objects::{
    app_armor_profile, ide_container_ports, psa_labels, quantity_binary_si,
    quantity_milli_decimal_si, wrap_command,
};
pub(crate) use objects::{
    citadel_quota, default_deny_policy, ide_ingress_policy, namespace_object,
};
use objects::{copy_file_command, create_or_update, env_var};

/// Where the egress sidecar finds the broker document (a Secret mounted
/// into the egress container only).
pub const K8S_BROKER_CONFIG: &str = "/etc/runebox/broker/broker.json";

/// The fixed name of the sandbox container within each pod.
pub const K8S_CONTAINER: &str = "sandbox";

/// Where a supervised Pod's containers find the supervisor: an emptyDir
/// (read-only in the sandbox container) filled from the egress image, so the
/// sandbox image neither needs nor is trusted to carry the binary.
pub const K8S_SUPERVISOR_DIR: &str = "/run/runebox/bin";
/// The supervisor binary inside [`K8S_SUPERVISOR_DIR`].
pub const K8S_SUPERVISOR_BIN: &str = "/run/runebox/bin/runebox-supervisor";
/// The config document the backend's own operations (workspace tar
/// streams, file projection, the isolation probe) run under: the agent
/// identity with every capability cleared, but no Landlock, no seccomp
/// filter and no report, like Docker's `exec -u`.
pub const K8S_SUPERVISOR_INTERNAL_CONFIG: &str = "/run/runebox/supervisor-internal.json";
/// The init container that installs the supervisor when the Pod has no
/// strict-egress init container to do it.
pub const K8S_SUPERVISOR_INIT: &str = "supervisor";
/// The init container of strict egress, which also installs the supervisor
/// (sparing a Firecracker drive).
const EGRESS_INIT: &str = "egress-init";
/// Where the egress image carries the supervisor (`deploy/Dockerfile.egress`).
const EGRESS_IMAGE_SUPERVISOR: &str = SUPERVISOR_BIN;
/// Where the egress image carries the proxy.
const EGRESS_IMAGE_PROXY: &str = "/usr/local/bin/runebox-egress";
/// How many one-second startup probes a supervised sandbox gets to report
/// starting the agent (within the create's own wait).
const SUPERVISOR_STARTUP_PROBES: i32 = 80;
/// Exit codes with which the supervisor refuses to start the agent (see
/// `runebox_supervisor`): usage, unsupported, internal, refused, config.
const SUPERVISOR_REFUSALS: [i32; 5] = [
    runebox_supervisor::EXIT_USAGE,
    runebox_supervisor::EXIT_UNSUPPORTED,
    runebox_supervisor::EXIT_INTERNAL,
    runebox_supervisor::EXIT_REFUSED,
    runebox_supervisor::EXIT_CONFIG,
];

const DEFAULT_DENY_POLICY: &str = "runebox-default-deny";
/// The ResourceQuota capping Citadels in the managed namespace.
pub const CITADEL_QUOTA: &str = "runebox-citadels";
/// The ephemeral-storage request of a sandbox container (its limit is
/// `RUNEBOX_SANDBOX_DISK`), capped at that limit.
const SANDBOX_EPHEMERAL_REQUEST: i64 = 256 << 20;
/// Private, shared and link-local ranges Citadel pods can't reach under
/// the default NetworkPolicy: pods, services, nodes and cloud metadata.
const NON_PUBLIC_V4: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.168.0.0/16",
];
const NON_PUBLIC_V6: &[&str] = &["::1/128", "fc00::/7", "fe80::/10"];
/// The egress sidecar container of a sandbox Pod.
const EGRESS_CONTAINER: &str = "egress";
const WAIT_RUNNING_TIMEOUT: Duration = Duration::from_secs(90);

/// The kubelet event for a pod whose runtime could not create the pod
/// sandbox (an unregistered RuntimeClass handler, a VM that will not boot).
/// The kubelet retries it, so a first occurrence may be transient (a CNI
/// still starting); a repeat means the pod will not start.
const SANDBOX_FAILED: &str = "FailedCreatePodSandBox";

/// Container states in which the runtime could not create or start a
/// container. The kubelet retries them, but they do not heal on their own.
const CONTAINER_START_FAILED: &[&str] =
    &["StartError", "CreateContainerError", "RunContainerError"];

/// Kata's placeholder drives per Firecracker VM: Firecracker cannot
/// hot-plug, so every block device a Pod uses must take one of these.
const FIRECRACKER_DRIVES: usize = 5;

/// Why a container can fail to start under Kata with Firecracker (the shim
/// reports "add block device: After 500 attempts").
const FIRECRACKER_DRIVE_SLOTS: &str = "Kata with Firecracker has five drive slots per pod: every container root filesystem (the pause and init containers included) and every block volume takes one, and Kata (4.2.0 and 4.3.0) does not reuse the slots of exited init containers (see docs/isolation.md)";

/// The egress sidecar's resources (see [`egress_resources`]).
const EGRESS_CPU_REQUEST: &str = "50m";
const EGRESS_MEMORY_REQUEST: &str = "64Mi";
const EGRESS_CPU_LIMIT: &str = "500m";
const EGRESS_MEMORY_LIMIT: &str = "256Mi";

/// How often a pending pod's events are checked.
const EVENT_CHECK_INTERVAL: Duration = Duration::from_secs(3);
/// Bounds the in-sandbox isolation probe.
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);

/// The Kubernetes backend.
#[derive(Clone)]
pub struct K8s {
    client: Client,
    namespace: String,
    config: BackendConfig,
    /// Sandbox id -> agent identity for supervised Pods, `""` for Pods
    /// known to run without the supervisor.
    supervised: Arc<Mutex<HashMap<String, String>>>,
    /// Sandbox id -> the task following its egress sidecar's decision
    /// lines (Pods with a broker).
    tails: Arc<Mutex<HashMap<String, JoinHandle<()>>>>,
}

impl std::fmt::Debug for K8s {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("K8s")
            .field("namespace", &self.namespace)
            .finish_non_exhaustive()
    }
}

impl K8s {
    /// Builds the backend from the ambient kubeconfig (or in-cluster
    /// config). `RUNEBOX_KUBE_CONTEXT` pins the context and
    /// `RUNEBOX_K8S_NAMESPACE` overrides the `runebox` namespace.
    pub async fn new(config: BackendConfig) -> Result<Self> {
        let kube_config = match config.kube_context() {
            Some(context) => Config::from_kubeconfig(&KubeConfigOptions {
                context: Some(context),
                ..KubeConfigOptions::default()
            })
            .await
            .map_err(|e| BackendError::msg(format!("load kubeconfig: {e}")))?,
            None => Config::infer()
                .await
                .map_err(|e| BackendError::msg(format!("load kubeconfig: {e}")))?,
        };
        let client = Client::try_from(kube_config)
            .map_err(|e| BackendError::kube("build kubernetes client", e))?;
        Ok(Self::with_client(client, config))
    }

    /// Builds the backend around an existing client.
    pub fn with_client(client: Client, config: BackendConfig) -> Self {
        Self {
            client,
            namespace: config.k8s_namespace(),
            config,
            supervised: Arc::default(),
            tails: Arc::default(),
        }
    }

    /// The namespace sandboxes are created in.
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    fn pods(&self) -> Api<Pod> {
        Api::namespaced(self.client.clone(), &self.namespace)
    }

    fn pvcs(&self) -> Api<PersistentVolumeClaim> {
        Api::namespaced(self.client.clone(), &self.namespace)
    }

    fn secrets(&self) -> Api<Secret> {
        Api::namespaced(self.client.clone(), &self.namespace)
    }

    fn config_maps(&self) -> Api<ConfigMap> {
        Api::namespaced(self.client.clone(), &self.namespace)
    }

    fn network_policies(&self) -> Api<NetworkPolicy> {
        Api::namespaced(self.client.clone(), &self.namespace)
    }

    fn lock_supervised(&self) -> std::sync::MutexGuard<'_, HashMap<String, String>> {
        self.supervised
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Follows the egress sidecar's log and republishes its decision lines
    /// on the control plane's `broker`, so the perimeter list and the
    /// Chronicle see what the sidecar decided (as on Docker). A stream that
    /// ends while the Pod exists is reopened (see
    /// [`crate::decision_follow`]). Anything else in the log is ignored.
    fn tail_decisions(&self, id: &str, broker: Arc<runebox_egress::Broker>) {
        let pods = self.pods();
        let pod = container_name(id);
        let task = tokio::spawn(crate::decision_follow::follow(
            id.to_owned(),
            broker,
            move |since| open_egress_log(pods.clone(), pod.clone(), since),
        ));
        let old = self
            .tails
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(id.to_owned(), task);
        if let Some(old) = old {
            old.abort();
        }
    }

    fn stop_tail(&self, id: &str) {
        let task = self
            .tails
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(id);
        if let Some(task) = task {
            task.abort();
        }
    }

    /// The agent identity of a supervised sandbox, `None` when it runs
    /// without the supervisor. Unknown ids (created by another process) are
    /// looked up once from the Pod's annotation.
    async fn supervision(&self, id: &str) -> Option<String> {
        if let Some(u) = self.lock_supervised().get(id) {
            return (!u.is_empty()).then(|| u.clone());
        }
        let pod = self.pods().get(&container_name(id)).await.ok()?;
        let user = pod
            .metadata
            .annotations
            .and_then(|mut a| a.remove(LABEL_SUPERVISED))
            .unwrap_or_default();
        self.lock_supervised().insert(id.to_owned(), user.clone());
        (!user.is_empty()).then_some(user)
    }

    /// `command` as the backend's own operations run it: in a supervised
    /// sandbox, as the agent identity (never root, never confined), since
    /// pod exec cannot pick a user.
    async fn internal_command(&self, id: &str, command: Vec<String>) -> Vec<String> {
        if self.supervision(id).await.is_some() {
            supervised_command_with(K8S_SUPERVISOR_BIN, K8S_SUPERVISOR_INTERNAL_CONFIG, &command)
        } else {
            command
        }
    }

    /// Ensures the managed namespace exists with Pod Security Admission
    /// labels (patched best-effort onto an existing namespace).
    pub async fn ensure_namespace(&self) -> Result<()> {
        let api: Api<Namespace> = Api::all(self.client.clone());
        match api.get(&self.namespace).await {
            Ok(existing) => {
                self.apply_psa_labels(&api, existing).await;
                Ok(())
            }
            Err(e) if is_status(&e, 404) => {
                let ns = namespace_object(&self.namespace, self.config.psa_enforce_level());
                match api.create(&PostParams::default(), &ns).await {
                    Ok(_) => Ok(()),
                    Err(e) if is_status(&e, 409) => Ok(()),
                    Err(e) => Err(BackendError::kube("create namespace", e)),
                }
            }
            Err(e) => Err(BackendError::kube("check namespace", e)),
        }
    }

    async fn apply_psa_labels(&self, api: &Api<Namespace>, ns: Namespace) {
        let desired = psa_labels(self.config.psa_enforce_level());
        let labels = ns.metadata.labels.unwrap_or_default();
        if desired.iter().all(|(k, v)| labels.get(k) == Some(v)) {
            return;
        }
        // A merge patch of just the labels: the shipped RBAC grants
        // `patch` (not `update`) on namespaces.
        let patch = serde_json::json!({"metadata": {"labels": desired}});
        if let Err(e) = api
            .patch(
                &self.namespace,
                &kube::api::PatchParams::default(),
                &kube::api::Patch::Merge(&patch),
            )
            .await
        {
            tracing::warn!(
                target: "runebox_backend",
                "runebox: could not apply Pod Security Admission labels to namespace {:?} (non-fatal): {e}",
                self.namespace
            );
        }
    }

    /// Installs (or updates) the Citadel NetworkPolicy chosen by
    /// `RUNEBOX_K8S_NETWORK_POLICY`. On by default; it takes effect under a
    /// CNI that enforces NetworkPolicy.
    pub async fn ensure_network_policy(&self) -> Result<()> {
        let mode = self.config.k8s_network_policy_mode();
        if mode == NetworkPolicyMode::Off {
            return Ok(());
        }
        create_or_update(
            &self.network_policies(),
            default_deny_policy(mode),
            |a, b| a.spec == b.spec,
        )
        .await
        .map_err(|e| {
            BackendError::kube(
                format!(
                    "create default-deny network policy (set {K8S_NETWORK_POLICY_ENV}=off to run without it)"
                ),
                e,
            )
        })
    }

    /// Installs (or updates) the ResourceQuota capping Citadels in the
    /// namespace (`RUNEBOX_MAX_CITADELS`; none when disabled).
    pub async fn ensure_quota(&self) -> Result<()> {
        let Some(quota) = citadel_quota(self.config.max_citadels()) else {
            return Ok(());
        };
        let api: Api<ResourceQuota> = Api::namespaced(self.client.clone(), &self.namespace);
        create_or_update(&api, quota, |a, b| a.spec == b.spec)
            .await
            .map_err(|e| {
                BackendError::kube(
                    format!(
                        "create Citadel resource quota (set {MAX_CITADELS_ENV}=off to run without it)"
                    ),
                    e,
                )
            })
    }

    /// Allows TCP ingress to the IDE port on one sandbox pod (needed when
    /// the default-deny policy is on; a no-op otherwise).
    async fn ensure_ide_ingress(&self, id: &str, port: i64) -> Result<()> {
        if !self.config.k8s_network_policy() || !(1..=65535).contains(&port) {
            return Ok(());
        }
        match self
            .network_policies()
            .create(&PostParams::default(), &ide_ingress_policy(id, port))
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if is_status(&e, 409) => Ok(()),
            Err(e) => Err(BackendError::kube("create ide ingress network policy", e)),
        }
    }

    /// The most recent Warning event about the pod, as (reason, count,
    /// message). Failing to read events (no RBAC for them) is not an
    /// error: the wait just falls back to its timeout.
    async fn last_warning(&self, pod_name: &str) -> Option<(String, i32, String)> {
        let events: Api<Event> = Api::namespaced(self.client.clone(), &self.namespace);
        let lp = ListParams::default().fields(&format!(
            "involvedObject.kind=Pod,involvedObject.name={pod_name}"
        ));
        let list = events.list(&lp).await.ok()?;
        list.items
            .into_iter()
            .filter(|e| {
                e.type_.as_deref() == Some("Warning")
                    && e.involved_object.name.as_deref() == Some(pod_name)
            })
            .max_by_key(|e| e.last_timestamp.as_ref().map(|t| t.0))
            .map(|e| {
                let count = e
                    .count
                    .or_else(|| e.series.as_ref().and_then(|s| s.count))
                    .unwrap_or(1);
                (
                    e.reason.unwrap_or_default(),
                    count,
                    e.message.unwrap_or_default(),
                )
            })
    }

    /// Waits until the Pod runs with every container ready. A `supervised`
    /// Pod also fails at once when the supervisor's install step fails or
    /// the supervisor refuses to start the agent.
    async fn wait_running(
        &self,
        pod_name: &str,
        timeout: Duration,
        supervised: bool,
    ) -> Result<()> {
        let deadline = Instant::now() + timeout;
        let mut next_event_check = Instant::now();
        let mut warning = None;
        loop {
            let pod = self
                .pods()
                .get(pod_name)
                .await
                .map_err(|e| BackendError::kube("wait for pod", e))?;
            let status = pod.status.unwrap_or_default();
            if let Some(failure) = container_start_failure(&status) {
                return Err(BackendError::msg(format!(
                    "pod {pod_name} cannot start: {failure}"
                )));
            }
            if supervised && let Some(failure) = supervisor_start_failure(&status) {
                return Err(BackendError::msg(format!(
                    "pod {pod_name} cannot start: {failure}"
                )));
            }
            let ready = containers_ready(&status);
            let phase = status.phase.unwrap_or_default();
            if phase == "Running" && ready {
                return Ok(());
            }
            if phase == "Failed" {
                return Err(BackendError::msg(format!(
                    "pod {pod_name} entered Failed phase"
                )));
            }
            if phase == "Pending" && Instant::now() >= next_event_check {
                next_event_check = Instant::now() + EVENT_CHECK_INTERVAL;
                warning = self.last_warning(pod_name).await;
                if let Some((reason, count, message)) = &warning
                    && reason == SANDBOX_FAILED
                    && *count >= 2
                {
                    return Err(BackendError::msg(format!(
                        "pod {pod_name} cannot start: the runtime failed to create the pod sandbox {count} times: {message}"
                    )));
                }
            }
            if Instant::now() > deadline {
                let last = warning
                    .map(|(reason, _, message)| format!("; last event: {reason}: {message}"))
                    .unwrap_or_default();
                return Err(BackendError::Timeout(format!(
                    "timed out waiting for pod {pod_name} to become ready (phase={phase}){last}"
                )));
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    async fn workdir(&self, id: &str) -> Result<String> {
        let pod = self
            .pods()
            .get(&container_name(id))
            .await
            .map_err(|e| BackendError::kube("get pod", e))?;
        let wd = pod
            .spec
            .and_then(|s| s.containers.into_iter().next())
            .and_then(|c| c.working_dir)
            .unwrap_or_default();
        Ok(if wd.is_empty() {
            "/workspace".to_owned()
        } else {
            wd
        })
    }

    /// The handler of a RuntimeClass, falling back to the class name when
    /// it cannot be read (empty for the node default).
    async fn runtime_handler(&self, name: &str) -> String {
        if name.is_empty() {
            return String::new();
        }
        let api: Api<RuntimeClass> = Api::all(self.client.clone());
        match api.get(name).await {
            Ok(rc) => rc.handler,
            Err(e) => {
                tracing::debug!(target: "runebox_backend", "read RuntimeClass {name}: {e}; classifying by name");
                name.to_owned()
            }
        }
    }

    /// The kernel release of the node running `pod_name` (empty when the
    /// pod or node cannot be read; reading nodes needs `get` on `nodes`).
    async fn node_kernel(&self, pod_name: &str) -> String {
        let node = match self.pods().get(pod_name).await {
            Ok(p) => p.spec.and_then(|s| s.node_name).unwrap_or_default(),
            Err(_) => return String::new(),
        };
        if node.is_empty() {
            return String::new();
        }
        let api: Api<Node> = Api::all(self.client.clone());
        match api.get(&node).await {
            Ok(n) => n
                .status
                .and_then(|s| s.node_info)
                .map(|i| i.kernel_version)
                .unwrap_or_default(),
            Err(e) => {
                tracing::debug!(target: "runebox_backend", "read node {node}: {e}; host kernel unknown");
                String::new()
            }
        }
    }

    /// Probes a running sandbox and derives its tier from the evidence;
    /// `runtime` is the RuntimeClass handler. The probe also shows whether
    /// the workspace PVC really is mounted at `workdir`.
    async fn assess_isolation(&self, id: &str, runtime: &str, workdir: &str) -> Assessment {
        let pod = container_name(id);
        let runtime = runtime.to_owned();
        let host_kernel = self.node_kernel(&pod).await;
        let mut a = if self.config.isolation_probe() {
            let mut out: Vec<u8> = Vec::new();
            let probe = self.internal_command(id, evidence::probe_command()).await;
            let run = self.stream_checked(&pod, probe, None, Some(&mut out));
            let res = match tokio::time::timeout(PROBE_TIMEOUT, run).await {
                Ok(Ok(())) => Ok(String::from_utf8_lossy(&out).into_owned()),
                Ok(Err(e)) => Err(e),
                Err(_) => Err("probe timed out".to_owned()),
            };
            let mut a = evidence::assess(
                &runtime,
                &host_kernel,
                res.as_deref().map_err(String::as_str),
            );
            if let Ok(out) = &res {
                a.check_workspace(out, workdir);
            }
            a
        } else {
            evidence::assess_unprobed(&runtime, &host_kernel)
        };
        // Node processes are not visible from the API server.
        a.attach_host_hypervisor(None);
        a.log(self.name(), id);
        a
    }

    /// Executes `command` in the sandbox container, wiring the given I/O.
    /// Returns the exit code (0 on success).
    async fn stream(&self, pod: &str, command: Vec<String>, io: StreamIo<'_>) -> Result<i32> {
        let StreamIo {
            stdin,
            stdout,
            stderr,
            tty,
            resize,
        } = io;
        let params = AttachParams::default()
            .container(K8S_CONTAINER)
            .stdin(stdin.is_some())
            .stdout(true)
            .stderr(!tty)
            .tty(tty);
        let mut proc = self
            .pods()
            .exec(pod, command, &params)
            .await
            .map_err(|e| BackendError::kube("exec", e))?;
        let stdin_w = proc.stdin();
        let out_r = proc.stdout();
        let err_r = proc.stderr();
        let status = proc.take_status();
        let resize_task = match (proc.terminal_size(), resize) {
            (Some(mut tx), Some(mut rx)) => Some(tokio::spawn(async move {
                while let Some(TermSize { rows, cols }) = rx.recv().await {
                    let size = TerminalSize {
                        width: cols,
                        height: rows,
                    };
                    let ready = std::future::poll_fn(|cx| tx.poll_ready(cx)).await;
                    if ready.is_err() || tx.start_send(size).is_err() {
                        break;
                    }
                }
            })),
            _ => None,
        };

        let feed = async {
            if let (Some(input), Some(w)) = (stdin, stdin_w) {
                let _ = seed::pump(input, w).await;
            }
        };
        let outputs = async {
            match (stdout, stderr) {
                (Sink::Shared(o), err) => {
                    let e = match err {
                        Sink::Shared(e) => Some(e),
                        _ => None,
                    };
                    tokio::join!(drain_shared(out_r, Some(o)), drain_shared(err_r, e));
                }
                (o, e) => {
                    let (mut o, mut e) = (o, e);
                    tokio::join!(
                        drain(out_r, None, o.writer()),
                        drain(err_r, None, e.writer())
                    );
                }
            }
        };
        // Output ends when the remote process exits; stdin is abandoned then.
        {
            let mut feed = pin!(feed);
            let mut outputs = pin!(outputs);
            let mut fed = false;
            loop {
                tokio::select! {
                    () = &mut feed, if !fed => fed = true,
                    () = &mut outputs => break,
                }
            }
        }
        if let Some(t) = resize_task {
            t.abort();
        }
        let status = match status {
            Some(s) => s.await,
            None => None,
        };
        let joined = proc.join().await;
        match status {
            Some(st) => exit_code_from_status(&st),
            None => match joined {
                Ok(()) => Ok(0),
                Err(e) => Err(BackendError::msg(format!("exec stream: {e}"))),
            },
        }
    }

    /// Runs a command with optional stdin, collecting stderr; a non-zero exit
    /// is an error.
    async fn stream_checked(
        &self,
        pod: &str,
        command: Vec<String>,
        stdin: Option<BoxReader>,
        stdout: Option<&mut (dyn AsyncWrite + Send + Unpin)>,
    ) -> std::result::Result<(), String> {
        let mut errbuf: Vec<u8> = Vec::new();
        let res = {
            let mut sink = std::io::Cursor::new(&mut errbuf);
            let io = StreamIo {
                stdin,
                stdout: match stdout {
                    Some(w) => Sink::Borrowed(w),
                    None => Sink::Discard,
                },
                stderr: Sink::Borrowed(&mut sink),
                tty: false,
                resize: None,
            };
            self.stream(pod, command, io).await
        };
        let stderr = String::from_utf8_lossy(&errbuf).into_owned();
        match res {
            Ok(0) => Ok(()),
            Ok(code) => Err(format!(
                "command terminated with non-zero exit code {code}: {stderr}"
            )),
            Err(e) => Err(format!("{e}: {stderr}")),
        }
    }

    async fn seed_workspace(&self, id: &str, workdir: &str, src_dir: &Path) -> Result<()> {
        check_seed_dir(src_dir, &self.config)?;
        let (stream, producer) = seed_tar_stream(src_dir.to_path_buf());
        let cmd = self.internal_command(id, tar_extract(workdir)).await;
        let res = self
            .stream_checked(&container_name(id), cmd, Some(Box::new(stream)), None)
            .await;
        let produced = join_producer(producer).await;
        let src = src_dir.display().to_string();
        match (res, produced) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(e), _) => Err(BackendError::msg(format!(
                "seed workspace from {src:?}: {e}"
            ))),
            (_, Err(e)) => Err(BackendError::msg(format!(
                "seed workspace from {src:?}: {e}"
            ))),
        }
    }

    async fn tar_out(
        &self,
        id: &str,
        workdir: &str,
        w: &mut (dyn AsyncWrite + Send + Unpin),
    ) -> std::result::Result<(), String> {
        let cmd = ["tar", "-C", workdir, "-cf", "-", "."]
            .map(String::from)
            .to_vec();
        let cmd = self.internal_command(id, cmd).await;
        self.stream_checked(&container_name(id), cmd, None, Some(&mut *w))
            .await?;
        w.flush().await.map_err(|e| e.to_string())
    }

    async fn delete_pvc(&self, name: &str) {
        let _ = self.pvcs().delete(name, &DeleteParams::default()).await;
    }

    async fn delete_secret(&self, name: &str) {
        let _ = self.secrets().delete(name, &DeleteParams::default()).await;
    }

    async fn delete_config_map(&self, name: &str) {
        let _ = self
            .config_maps()
            .delete(name, &DeleteParams::default())
            .await;
    }
}

/// Where a stream's output goes.
enum Sink<'a> {
    Discard,
    Borrowed(&'a mut (dyn AsyncWrite + Send + Unpin)),
    Shared(SharedWriter),
}

impl Sink<'_> {
    fn writer(&mut self) -> Option<&mut (dyn AsyncWrite + Send + Unpin)> {
        match self {
            Sink::Borrowed(w) => Some(&mut **w),
            _ => None,
        }
    }
}

struct StreamIo<'a> {
    stdin: Option<BoxReader>,
    stdout: Sink<'a>,
    stderr: Sink<'a>,
    tty: bool,
    resize: Option<mpsc::Receiver<TermSize>>,
}

/// Maps the exec status frame to an exit code; a failure without an exit
/// code is an error.
fn exit_code_from_status(st: &Status) -> Result<i32> {
    if st.status.as_deref() == Some("Success") {
        return Ok(0);
    }
    if st.reason.as_deref() == Some("NonZeroExitCode")
        && let Some(code) = st
            .details
            .as_ref()
            .and_then(|d| d.causes.as_ref())
            .and_then(|c| {
                c.iter()
                    .find(|c| c.reason.as_deref() == Some("ExitCode"))
                    .and_then(|c| c.message.as_deref())
            })
            .and_then(|m| m.trim().parse::<i32>().ok())
    {
        return Ok(code);
    }
    Err(BackendError::msg(
        st.message
            .clone()
            .unwrap_or_else(|| "exec failed".to_owned()),
    ))
}

fn tar_extract(workdir: &str) -> Vec<String> {
    ["tar", "-C", workdir, "-xf", "-"]
        .map(String::from)
        .to_vec()
}

#[cfg(test)]
mod tests;
