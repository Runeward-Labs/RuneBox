//! Provisioning, teardown and the `Backend` implementation.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::Utc;
use kube::api::{DeleteParams, ListParams, PostParams};
use runebox_charter::{FIRECRACKER_NO_SHARED_FS, File, KRUN_NO_EXEC, RuntimeFamily};
use tokio::io::AsyncWrite;

use crate::backend::{Backend, Reachable};
use crate::config::K8S_DIRECT_VOLUME_CLASS_ENV;
use crate::docker::projected_data;
use crate::egress::policy_json;
use crate::error::{BackendError, Result, is_status};
use crate::incell::{SUPERVISOR_EXEC_CONFIG_PATH, SUPERVISOR_REPORT_PATH, supervised_command_with};
use crate::isolation::{IsolationTier, classify_runtime};
use crate::seed::{self, filtered_file_stream, join_producer};
use crate::streams::shared;
use crate::types::{
    BoxReader, BoxWriter, ExecRequest, ExecResult, PtyStream, Sandbox, SnapshotRef, Spec,
    default_shell,
};
use crate::validate::{validate_file_mode, validate_projection_path};
use crate::{
    LABEL_ID, LABEL_MANAGED, LABEL_PROFILE, container_name, random_hex, sandbox_id_for, volume_name,
};

use super::{
    FIRECRACKER_DRIVE_SLOTS, FIRECRACKER_DRIVES, K8S_SUPERVISOR_BIN, K8s, Sink, StreamIo,
    WAIT_RUNNING_TIMEOUT, broker_secret, broker_secret_name, check_pod_security, copy_file_command,
    drive_users, egress_config_map, egress_config_map_name, ide_network_policy_name, needs_egress,
    plan_supervisor, sandbox_labels, sandbox_pod, sandbox_user, tar_extract, workdir_or_default,
    workspace_pvc, wrap_command,
};

impl K8s {
    /// Creates a sandbox, or with `reuse` re-creates the Pod (and its
    /// egress ConfigMap and broker Secret) around the existing workspace
    /// PVC of `spec.id`. A failed rebuild never deletes the reused PVC.
    async fn provision(&self, spec: Spec, reuse: bool) -> Result<Sandbox> {
        let mut supervisor = match &spec.supervisor {
            Some(s) => plan_supervisor(s)?,
            None => None,
        };
        let id = sandbox_id_for(&spec)?;
        let runtime = self.runtime_handler(&spec.runtime_class).await;
        let family = RuntimeFamily::of(&runtime);
        if !family.supports_exec() {
            return Err(BackendError::Unsupported(format!(
                "RuntimeClass {:?} (handler {runtime:?}) cannot run a Rune Box sandbox: {KRUN_NO_EXEC} (see docs/isolation.md)",
                spec.runtime_class
            )));
        }
        // A persistent workspace under a runtime without a shared
        // filesystem is a direct-assigned block device when the cluster
        // offers a class for it, and cannot work without one. A disposable
        // workspace keeps the guest tmpfs: the device and its init
        // container would take two of Firecracker's few drive slots.
        let direct_volume = if family.shares_filesystem() || !spec.persist_workspace {
            None
        } else {
            self.config.k8s_direct_volume_class()
        };
        if spec.persist_workspace && !family.shares_filesystem() && direct_volume.is_none() {
            return Err(BackendError::Unsupported(format!(
                "RuntimeClass {:?} (handler {runtime:?}) cannot keep a persistent workspace without {K8S_DIRECT_VOLUME_CLASS_ENV}: {FIRECRACKER_NO_SHARED_FS}",
                spec.runtime_class
            )));
        }
        let labels = sandbox_labels(&id, &spec.profile);
        let mut pod = sandbox_pod(&id, &spec, &labels, &self.config, supervisor.as_ref());
        if !family.shares_filesystem() {
            let mut users = drive_users(&pod, direct_volume.is_some());
            // A best-effort supervisor never costs a Charter its sandbox:
            // when its init container would not fit, run without it (the
            // control plane records it as absent).
            if users.len() > FIRECRACKER_DRIVES
                && supervisor.is_some()
                && !spec.supervisor.as_ref().is_some_and(|s| s.required)
            {
                tracing::warn!(target: "runebox_backend", "RuntimeClass {:?}: the supervisor's init container would make {} drives; running without in-sandbox confinement (best effort)", spec.runtime_class, users.len());
                supervisor = None;
                pod = sandbox_pod(&id, &spec, &labels, &self.config, None);
                users = drive_users(&pod, direct_volume.is_some());
            }
            if users.len() > FIRECRACKER_DRIVES {
                return Err(BackendError::Unsupported(format!(
                    "RuntimeClass {:?} (handler {runtime:?}) cannot run this Charter: its Pod needs {} drives ({}) and {FIRECRACKER_DRIVE_SLOTS}; drop the broker, strict egress, the required supervisor ([process] or landlock = \"required\", whose init container takes a drive) or the persistent workspace, or use kata-qemu or kata-clh",
                    spec.runtime_class,
                    users.len(),
                    users.join(", ")
                )));
            }
        }
        if supervisor.is_none() {
            sandbox_user(&spec.user)?;
        }
        check_pod_security(&pod, self.config.psa_enforce_level())?;
        self.ensure_namespace().await?;
        self.ensure_network_policy().await?;
        self.ensure_quota().await?;
        let pod_name = container_name(&id);
        let pvc_name = volume_name(&id);

        if reuse {
            self.pvcs()
                .get(&pvc_name)
                .await
                .map_err(|e| BackendError::kube("workspace pvc is gone", e))?;
        } else {
            self.pvcs()
                .create(
                    &PostParams::default(),
                    &workspace_pvc(&pvc_name, &labels, direct_volume),
                )
                .await
                .map_err(|e| BackendError::kube("create workspace pvc", e))?;
        }

        // From here on every failure rolls back through `teardown`: the
        // Pod (a create that errors client-side may still have been
        // persisted), the egress ConfigMap, the broker Secret, the IDE
        // NetworkPolicy and, unless rebuilding around a kept workspace,
        // the PVC. Deleting what was never created is a harmless 404.
        let made = async {
            if needs_egress(&spec) {
                let cm = egress_config_map(&id, &labels, policy_json(&spec.network)?);
                self.config_maps()
                    .create(&PostParams::default(), &cm)
                    .await
                    .map_err(|e| BackendError::kube("create egress configmap", e))?;
            }
            if let Some(b) = &spec.broker {
                let secret = broker_secret(&id, &labels, &b.0);
                self.secrets()
                    .create(&PostParams::default(), &secret)
                    .await
                    .map_err(|e| BackendError::kube("create broker secret", e))?;
            }
            let image = pod
                .spec
                .as_ref()
                .and_then(|s| s.containers.first())
                .and_then(|c| c.image.clone())
                .unwrap_or_default();
            self.pods()
                .create(&PostParams::default(), &pod)
                .await
                .map_err(|e| BackendError::kube("create pod", e))?;
            Ok::<_, BackendError>(image)
        }
        .await;
        let image = match made {
            Ok(image) => image,
            Err(e) => {
                let _ = self.teardown(&id, !reuse).await;
                return Err(e);
            }
        };

        if let Err(e) = self
            .wait_running(&pod_name, WAIT_RUNNING_TIMEOUT, supervisor.is_some())
            .await
        {
            let _ = self.teardown(&id, !reuse).await;
            return Err(
                if !family.shares_filesystem() && e.to_string().contains("add block device") {
                    BackendError::msg(format!("{e}; {FIRECRACKER_DRIVE_SLOTS}"))
                } else {
                    e
                },
            );
        }
        if spec.ide_port > 0
            && let Err(e) = self.ensure_ide_ingress(&id, spec.ide_port).await
        {
            let _ = self.teardown(&id, !reuse).await;
            return Err(e);
        }
        if let Some(b) = &spec.broker {
            self.tail_decisions(&id, Arc::clone(&b.0));
        }
        let workdir = workdir_or_default(&spec.workdir);
        self.lock_supervised().insert(
            id.clone(),
            supervisor
                .as_ref()
                .map(|p| p.agent_user.clone())
                .unwrap_or_default(),
        );
        if let Some(plan) = &supervisor {
            // The workspace starts owned by whoever owned the volume's root;
            // hand it to the agent. Root holds CHOWN only until the
            // supervisor drops it (pod exec runs as the container's root).
            let chown = ["chown", plan.agent_user.as_str(), workdir.as_str()]
                .map(String::from)
                .to_vec();
            if let Err(e) = self.stream_checked(&pod_name, chown, None, None).await {
                tracing::warn!(target: "runebox_backend", "hand workspace {workdir} to {}: {e}", plan.agent_user);
            }
        }
        if let Some(src) = &spec.seed_dir
            && let Err(e) = self.seed_workspace(&id, &workdir, src).await
        {
            let _ = self.teardown(&id, !reuse).await;
            return Err(e);
        }
        if !spec.files.is_empty()
            && let Err(e) = self.copy_files(&id, &spec.files).await
        {
            let _ = self.teardown(&id, !reuse).await;
            return Err(e);
        }
        let assessment = self.assess_isolation(&id, &runtime, &workdir).await;
        if spec.persist_workspace && assessment.workspace_ephemeral() {
            let _ = self.teardown(&id, !reuse).await;
            return Err(BackendError::Unsupported(format!(
                "RuntimeClass {:?} (handler {runtime:?}) cannot keep a persistent workspace: the sandbox sees a tmpfs at {workdir}, not the workspace PVC; {}",
                spec.runtime_class,
                if RuntimeFamily::of(&runtime).shares_filesystem() {
                    "the runtime does not share the volume into the sandbox; use kata-qemu or kata-clh, or drop [workspace] persist"
                } else {
                    FIRECRACKER_NO_SHARED_FS
                }
            )));
        }

        Ok(Sandbox {
            id,
            profile: spec.profile.clone(),
            backend: self.name().to_owned(),
            image,
            status: "running".into(),
            created_at: Utc::now(),
            endpoint: String::new(),
            isolation: assessment.tier,
            isolation_evidence: Some(assessment.evidence),
        })
    }

    /// Deletes a sandbox's Pod and per-sandbox objects; the workspace PVC
    /// only with `remove_volume`.
    async fn teardown(&self, id: &str, remove_volume: bool) -> Result<()> {
        self.lock_supervised().remove(id);
        self.stop_tail(id);
        let pod_err = self
            .pods()
            .delete(
                &container_name(id),
                &DeleteParams::default().grace_period(0),
            )
            .await
            .err();
        if remove_volume {
            self.delete_pvc(&volume_name(id)).await;
        }
        self.delete_config_map(&egress_config_map_name(id)).await;
        self.delete_secret(&broker_secret_name(id)).await;
        let _ = self
            .network_policies()
            .delete(&ide_network_policy_name(id), &DeleteParams::default())
            .await;
        match pod_err {
            Some(e) if !is_status(&e, 404) => Err(BackendError::kube("delete pod", e)),
            _ => Ok(()),
        }
    }

    /// Waits until the Pod named `name` no longer exists.
    async fn wait_pod_gone(&self, name: &str, timeout: Duration) -> Result<()> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            match self.pods().get_opt(name).await {
                Ok(None) => return Ok(()),
                Ok(Some(_)) if tokio::time::Instant::now() >= deadline => {
                    return Err(BackendError::msg(format!(
                        "pod {name} still exists after {}s",
                        timeout.as_secs()
                    )));
                }
                Ok(Some(_)) => tokio::time::sleep(Duration::from_millis(500)).await,
                Err(e) => return Err(BackendError::kube("get pod", e)),
            }
        }
    }
}

#[async_trait]
impl Backend for K8s {
    fn name(&self) -> &str {
        "k8s"
    }

    fn isolation_tier(&self) -> IsolationTier {
        IsolationTier::Container
    }

    async fn create(&self, spec: Spec) -> Result<Sandbox> {
        self.provision(spec, false).await
    }

    async fn exec(&self, id: &str, req: ExecRequest) -> Result<ExecResult> {
        let ExecRequest {
            command,
            workdir,
            env,
            timeout,
            stdout: mut out_stream,
            stderr: mut err_stream,
            stream_only,
        } = req;
        // Supervised: the call's working directory and environment are set
        // first, then the supervisor confines itself and execs the command.
        let command = match self.supervision(id).await {
            Some(_) => {
                supervised_command_with(K8S_SUPERVISOR_BIN, SUPERVISOR_EXEC_CONFIG_PATH, &command)
            }
            None => command,
        };
        let command = wrap_command(&workdir, &env, &command);
        let start = Instant::now();
        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        let res = {
            let mut out =
                TeeWriter::new((!stream_only).then_some(&mut out_buf), out_stream.as_mut());
            let mut err =
                TeeWriter::new((!stream_only).then_some(&mut err_buf), err_stream.as_mut());
            let io = StreamIo {
                stdin: None,
                stdout: Sink::Borrowed(&mut out),
                stderr: Sink::Borrowed(&mut err),
                tty: false,
                resize: None,
            };
            let pod = container_name(id);
            let run = self.stream(&pod, command, io);
            match timeout.filter(|t| !t.is_zero()) {
                Some(t) => tokio::time::timeout(t, run).await.unwrap_or_else(|_| {
                    Err(BackendError::Timeout("context deadline exceeded".into()))
                }),
                None => run.await,
            }
        };
        let mut result = ExecResult {
            exit_code: 0,
            stdout: String::from_utf8_lossy(&out_buf).into_owned(),
            stderr: String::from_utf8_lossy(&err_buf).into_owned(),
            duration: start.elapsed(),
        };
        match res {
            Ok(code) => {
                result.exit_code = code;
                Ok(result)
            }
            Err(e) => Err(BackendError::msg(format!("pod exec: {e}"))),
        }
    }

    async fn attach_pty(&self, id: &str, s: PtyStream) -> Result<()> {
        let PtyStream {
            stdin,
            stdout,
            stderr,
            tty,
            command,
            resize,
        } = s;
        let command = if command.is_empty() {
            default_shell()
        } else {
            command
        };
        let command = match self.supervision(id).await {
            Some(_) => {
                supervised_command_with(K8S_SUPERVISOR_BIN, SUPERVISOR_EXEC_CONFIG_PATH, &command)
            }
            None => command,
        };
        // With a TTY, stdout and stderr are merged by the terminal.
        let (out, err) = match (stdout, stderr, tty) {
            (Some(o), _, true) => (Sink::Shared(shared(o)), Sink::Discard),
            (Some(o), Some(e), false) => (Sink::Shared(shared(o)), Sink::Shared(shared(e))),
            (Some(o), None, false) => {
                let o = shared(o);
                (Sink::Shared(o.clone()), Sink::Shared(o))
            }
            (None, Some(e), false) => (Sink::Discard, Sink::Shared(shared(e))),
            (None, _, _) => (Sink::Discard, Sink::Discard),
        };
        let io = StreamIo {
            stdin,
            stdout: out,
            stderr: err,
            tty,
            resize,
        };
        match self.stream(&container_name(id), command, io).await? {
            0 => Ok(()),
            code => Err(BackendError::msg(format!(
                "command terminated with non-zero exit code {code}"
            ))),
        }
    }

    async fn copy_files(&self, id: &str, files: &[File]) -> Result<()> {
        for f in files {
            validate_projection_path(&f.path, self.config.confine_files())?;
            validate_file_mode(&f.mode)?;
            let Some(data) = projected_data(f)? else {
                continue;
            };
            let mode = if f.mode.is_empty() { "0444" } else { &f.mode };
            let command = self
                .internal_command(id, copy_file_command(mode, &f.path))
                .await;
            let input: BoxReader = Box::new(std::io::Cursor::new(data));
            let pod = container_name(id);
            let run = self.stream_checked(&pod, command, Some(input), None);
            let res = tokio::time::timeout(Duration::from_secs(30), run)
                .await
                .unwrap_or_else(|_| Err("context deadline exceeded: ".to_owned()));
            if let Err(e) = res {
                return Err(BackendError::msg(format!("project file {:?}: {e}", f.path)));
            }
        }
        Ok(())
    }

    async fn export_workspace(
        &self,
        id: &str,
        w: &mut (dyn AsyncWrite + Send + Unpin),
    ) -> Result<()> {
        let workdir = self.workdir(id).await?;
        self.tar_out(id, &workdir, w)
            .await
            .map_err(|e| BackendError::msg(format!("export workspace: {e}")))
    }

    async fn snapshot(&self, id: &str, name: &str) -> Result<SnapshotRef> {
        let workdir = self.workdir(id).await?;
        let snap_id = random_hex();
        let dir = crate::pathutil::snapshot_dir();
        let _ = std::fs::create_dir_all(&dir);
        let loc = dir.join(format!("{snap_id}.tar"));
        let mut out = tokio::fs::File::create(&loc)
            .await
            .map_err(|e| BackendError::io("create snapshot", e))?;
        if let Err(e) = self.tar_out(id, &workdir, &mut out).await {
            drop(out);
            let _ = std::fs::remove_file(&loc);
            return Err(BackendError::msg(format!("snapshot tar: {e}")));
        }
        drop(out);
        let sum = match seed::hash_file(&loc) {
            Ok(s) => s,
            Err(e) => {
                let _ = std::fs::remove_file(&loc);
                return Err(BackendError::io("snapshot hash", e));
            }
        };
        Ok(SnapshotRef {
            id: snap_id,
            name: name.to_owned(),
            profile: String::new(),
            backend: self.name().to_owned(),
            location: loc.to_string_lossy().into_owned(),
            sha256: sum,
            created: Utc::now(),
        })
    }

    async fn restore(&self, snapshot: &SnapshotRef) -> Result<Sandbox> {
        let spec = Spec {
            profile: snapshot.profile.clone(),
            ..Spec::default()
        };
        self.restore_with_spec(snapshot, spec).await
    }

    async fn restore_with_spec(&self, snapshot: &SnapshotRef, mut spec: Spec) -> Result<Sandbox> {
        if spec.profile.is_empty() {
            spec.profile = snapshot.profile.clone();
        }
        let sb = self.create(spec).await?;
        let res = async {
            let workdir = self.workdir(&sb.id).await?;
            seed::verify_snapshot(snapshot)?;
            let loc = PathBuf::from(&snapshot.location);
            std::fs::metadata(&loc)
                .map_err(|e| BackendError::io(format!("open {}", loc.display()), e))?;
            // Sanitize the archive host-side to prevent tar-slip.
            let (stream, producer) = filtered_file_stream(loc);
            let cmd = self.internal_command(&sb.id, tar_extract(&workdir)).await;
            let res = self
                .stream_checked(&container_name(&sb.id), cmd, Some(Box::new(stream)), None)
                .await;
            let produced = join_producer(producer).await;
            match (res, produced) {
                (Ok(()), Ok(())) => Ok(()),
                (Err(e), _) => Err(BackendError::msg(format!("restore untar: {e}"))),
                (_, Err(e)) => Err(BackendError::msg(format!("restore untar: {e}"))),
            }
        }
        .await;
        if let Err(e) = res {
            let _ = self.kill(&sb.id).await;
            return Err(e);
        }
        Ok(sb)
    }

    async fn kill(&self, id: &str) -> Result<()> {
        self.teardown(id, true).await
    }

    fn supports_sleep(&self) -> bool {
        true
    }

    /// Deletes the Pod (and its per-sandbox objects) and keeps the
    /// workspace PVC.
    async fn stop(&self, id: &str) -> Result<()> {
        crate::validate_sandbox_id(id)?;
        self.teardown(id, false).await?;
        self.wait_pod_gone(&container_name(id), WAIT_RUNNING_TIMEOUT)
            .await
    }

    /// Re-creates the Pod from `spec` around the kept workspace PVC.
    async fn start(&self, id: &str, mut spec: Spec) -> Result<Sandbox> {
        crate::validate_sandbox_id(id)?;
        spec.id = id.to_owned();
        // A Pod left over from before a restart is replaced, never reused:
        // its broker document and egress policy may be stale.
        self.teardown(id, false).await?;
        self.wait_pod_gone(&container_name(id), WAIT_RUNNING_TIMEOUT)
            .await?;
        self.provision(spec, true).await
    }

    async fn list(&self) -> Result<Vec<Sandbox>> {
        let pods = self
            .pods()
            .list(&ListParams::default().labels(&format!("{LABEL_MANAGED}=true")))
            .await
            .map_err(|e| BackendError::kube("list pods", e))?;
        Ok(pods
            .items
            .into_iter()
            .map(|p| {
                let labels = p.metadata.labels.unwrap_or_default();
                let spec = p.spec.unwrap_or_default();
                Sandbox {
                    id: labels.get(LABEL_ID).cloned().unwrap_or_default(),
                    profile: labels.get(LABEL_PROFILE).cloned().unwrap_or_default(),
                    backend: "k8s".into(),
                    image: spec
                        .containers
                        .first()
                        .and_then(|c| c.image.clone())
                        .unwrap_or_default(),
                    status: p.status.and_then(|s| s.phase).unwrap_or_default(),
                    created_at: p
                        .metadata
                        .creation_timestamp
                        // k8s-openapi carries jiff timestamps; Kubernetes
                        // stamps whole seconds, so milliseconds lose nothing.
                        .and_then(|t| chrono::DateTime::from_timestamp_millis(t.0.as_millisecond()))
                        .unwrap_or_else(crate::types::go_zero_time),
                    endpoint: String::new(),
                    isolation: classify_runtime(
                        spec.runtime_class_name.as_deref().unwrap_or_default(),
                    ),
                    isolation_evidence: None,
                }
            })
            .collect())
    }

    async fn exists(&self, id: &str) -> bool {
        self.pods().get(&container_name(id)).await.is_ok()
    }

    fn reachable(&self) -> Option<&dyn Reachable> {
        Some(self)
    }

    /// Reads the report as the container's root (the file is `0600` in a
    /// `0700` directory); nothing yet when it cannot be read.
    async fn supervisor_report(&self, id: &str) -> Result<Option<String>> {
        if self.supervision(id).await.is_none() {
            return Ok(None);
        }
        let mut out: Vec<u8> = Vec::new();
        let cat = ["cat", SUPERVISOR_REPORT_PATH].map(String::from).to_vec();
        let res = self
            .stream_checked(&container_name(id), cat, None, Some(&mut out))
            .await;
        Ok(Some(match res {
            Ok(()) => String::from_utf8_lossy(&out).into_owned(),
            Err(e) => {
                tracing::debug!(target: "runebox_backend", "read supervisor report of {id}: {e}");
                String::new()
            }
        }))
    }
}

#[async_trait]
impl Reachable for K8s {
    async fn container_ip(&self, id: &str) -> Result<String> {
        let pod = self
            .pods()
            .get(&container_name(id))
            .await
            .map_err(|e| BackendError::kube("get pod IP", e))?;
        let ip = pod
            .status
            .and_then(|s| s.pod_ip)
            .unwrap_or_default()
            .trim()
            .to_owned();
        if ip.is_empty() {
            return Err(BackendError::msg(format!(
                "pod {} has no IP yet",
                container_name(id)
            )));
        }
        Ok(ip)
    }
}

/// An [`AsyncWrite`] that captures into a buffer and forwards to a stream.
pub(super) struct TeeWriter<'a> {
    capture: Option<&'a mut Vec<u8>>,
    stream: Option<&'a mut BoxWriter>,
}

impl<'a> TeeWriter<'a> {
    fn new(capture: Option<&'a mut Vec<u8>>, stream: Option<&'a mut BoxWriter>) -> Self {
        Self { capture, stream }
    }
}

impl AsyncWrite for TeeWriter<'_> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::task::Poll;
        let this = &mut *self;
        let n = match this.stream.as_deref_mut() {
            Some(s) => match std::pin::Pin::new(s).poll_write(cx, buf) {
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(_)) => {
                    // Keep capturing when the live stream goes away.
                    this.stream = None;
                    buf.len()
                }
                Poll::Pending => return Poll::Pending,
            },
            None => buf.len(),
        };
        if let Some(c) = this.capture.as_deref_mut() {
            c.extend_from_slice(&buf[..n]);
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.stream.as_deref_mut() {
            Some(s) => std::pin::Pin::new(s).poll_flush(cx),
            None => std::task::Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.stream.as_deref_mut() {
            Some(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            None => std::task::Poll::Ready(Ok(())),
        }
    }
}
