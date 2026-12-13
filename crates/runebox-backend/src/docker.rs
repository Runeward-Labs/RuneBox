//! Docker and Podman backends, driven through their CLIs.
//!
//! The CLI contract is more stable across engine versions than the API, and
//! Podman accepts the same flags. One container (plus a named workspace
//! volume) is created per sandbox.
//!
//! A sandbox with a request broker or the in-sandbox supervisor is created
//! stopped (`create`), gets its files copied in (`cp`: the supervisor
//! documents into an anonymous volume at `/run/runebox`, the broker CA and
//! trust bundle into one at `/etc/runebox/ca`), and only then started, so
//! PID 1 and the agent never see a half-configured sandbox. The broker sits
//! in the in-process cooperative proxy (an open network policy), or is
//! exported to the strict sidecar as a root-only document whose decisions
//! are read back from the sidecar's stdout. See [`crate::incell`].
//!
//! A deny network policy is always enforced by the strict-egress sidecar:
//! the sandbox joins its network namespace, where iptables force every TCP
//! connection through the proxy. Runtimes whose traffic those rules cannot
//! see (gVisor, Kata) are refused rather than run with proxy settings only.

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use runebox_charter::{KRUN_NO_EXEC, Network, RuntimeFamily};
use runebox_egress::Broker;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::process::Command;
use tokio::task::JoinHandle;

use crate::backend::Backend;
use crate::config::{BackendConfig, MAX_CITADELS_ENV};
use crate::decision_follow;
use crate::egress::{HostProxy, policy_json};
use crate::error::{BackendError, Result};
use crate::evidence::{self, Assessment};
use crate::incell::{
    BROKER_CA_DIR, LABEL_SUPERVISED, SUPERVISOR_BIN, SUPERVISOR_STATE_DIR, SYSTEM_ROOTS,
    SupervisorPlan, ca_bundle, first_file_in_tar, root_tar,
};
use crate::isolation::{IsolationTier, classify_runtime};
use crate::pathutil;
use crate::seed::{self, join_producer, seed_tar_stream};
use crate::streams::{exit_string, tar_in_error};
use crate::types::{PtyStream, Spec};
use crate::vmsize::{self, EngineCapacity, GuestSize};
use crate::{LABEL_VOLUME, container_name};

mod lifecycle;

mod cli;
pub use cli::egress_container_name;
#[cfg(unix)]
use cli::pty_attach;
use cli::{LEGACY_PREFIX, kv, open_sidecar_log, parse_ps, run_image, split_target};
pub(crate) use cli::{
    RunPlan, check_seed_dir, docker_attach_args, docker_exec_args, docker_run_args,
    egress_run_args, projected_data, projection_mode, projection_tar,
};

/// Bounds the in-sandbox isolation probe.
const PROBE_TIMEOUT: Duration = Duration::from_secs(15);

/// Reports whether an engine whose kernel is `host_kernel` runs on this
/// machine: Linux with the same kernel release, so `/proc` shows its
/// processes.
fn engine_is_local(host_kernel: &str) -> bool {
    cfg!(target_os = "linux")
        && !host_kernel.is_empty()
        && std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .is_ok_and(|k| k.trim() == host_kernel.trim())
}

/// Refuses a broker whose endpoints list `binaries` where this backend
/// cannot attribute connections: the broker must run in the strict-egress
/// sidecar, which shares the sandbox's network namespace (and so reaches the
/// supervisor's attribution socket and sees the same TCP sockets); the
/// sandbox must share the host kernel with that sidecar (a container
/// runtime, not gVisor or a VM, whose network stacks and sockets the
/// sidecar cannot see); and the supervisor must run.
fn check_binary_attribution(
    broker: &Broker,
    net: &Network,
    runtime: &str,
    supervised: bool,
) -> Result<()> {
    if !broker.restricts_binaries() {
        return Ok(());
    }
    let why = if !net.strict_egress() {
        "they need strict egress ([network] default = \"deny\"), so the broker shares the sandbox's network namespace".to_owned()
    } else if RuntimeFamily::of(runtime) != RuntimeFamily::Container {
        format!(
            "runtime {runtime:?} keeps the sandbox's sockets out of the egress sidecar's sight; use a container runtime (runc, crun) for binary-restricted endpoints"
        )
    } else if broker.attribution().is_none() || !supervised {
        "the in-sandbox supervisor must run to attribute connections".to_owned()
    } else {
        return Ok(());
    };
    Err(BackendError::Unsupported(format!(
        "endpoint binaries cannot be enforced here: {why}"
    )))
}

/// Refuses a deny network policy under a runtime whose traffic the strict
/// egress sidecar cannot police. The sidecar's iptables rules act on the
/// network namespace the sandbox joins; a gVisor sandbox sends from its own
/// user-space network stack and a Kata guest through a tap device mirrored
/// past netfilter, so neither passes through those rules. Running such a
/// sandbox with only proxy settings would leave raw connections open.
fn check_strict_egress_runtime(net: &Network, runtime: &str) -> Result<()> {
    if !net.strict_egress() || RuntimeFamily::of(runtime) == RuntimeFamily::Container {
        return Ok(());
    }
    Err(BackendError::Unsupported(format!(
        "[network] default = \"deny\" cannot be enforced under runtime {runtime:?} on Docker or Podman: the egress sidecar's kernel rules do not see a gVisor or VM sandbox's traffic; use a container runtime (runc, crun), or the k8s or microvm backend"
    )))
}

/// Refuses runtimes the Docker/Podman path cannot run: the sandbox's own
/// runtime, or the engine default when the Spec names none.
fn check_engine_runtime(runtime_class: &str) -> Result<()> {
    match RuntimeFamily::of(runtime_class) {
        RuntimeFamily::KataFirecracker | RuntimeFamily::Firecracker => {
            Err(BackendError::Unsupported(format!(
                "runtime {runtime_class:?} cannot run under Docker or Podman: Firecracker has no shared filesystem and no device hot-plug, so it needs containerd with the devmapper snapshotter (Kubernetes RuntimeClass kata-fc) or a native Firecracker driver; use kata-qemu or kata-clh here (see docs/isolation.md)"
            )))
        }
        RuntimeFamily::Krun => Err(BackendError::Unsupported(format!(
            "runtime {runtime_class:?} cannot run a Rune Box sandbox: {KRUN_NO_EXEC} (see docs/isolation.md)"
        ))),
        _ => Ok(()),
    }
}

/// What one `info` call reports about the engine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct EngineInfo {
    default_runtime: String,
    host_kernel: String,
    os: String,
    capacity: EngineCapacity,
    storage_driver: String,
}

/// Splits the `info` line `runtime|kernel|os|memtotal|ncpu|driver`
/// (missing fields are empty, unparseable numbers 0).
fn parse_engine_info(out: &str) -> EngineInfo {
    let line = out.lines().next().unwrap_or("").trim();
    let mut parts = line.splitn(6, '|').map(|p| {
        let p = p.trim();
        if p == "<no value>" { "" } else { p }.to_owned()
    });
    let mut field = || parts.next().unwrap_or_default();
    let (default_runtime, host_kernel, os) = (field(), field(), field());
    let memory_bytes = field().parse().unwrap_or(0);
    let cpus = field().parse().unwrap_or(0);
    let storage_driver = field();
    EngineInfo {
        default_runtime,
        host_kernel,
        os,
        capacity: EngineCapacity { memory_bytes, cpus },
        storage_driver,
    }
}

/// Storage drivers whose `--storage-opt size` works without host setup.
/// overlay2 supports it only on xfs mounted with `pquota`, which `info`
/// does not report, so it gets a disk cap only when the operator sets
/// `RUNEBOX_SANDBOX_DISK`.
const SIZED_STORAGE_DRIVERS: &[&str] = &["btrfs", "zfs", "devicemapper"];

/// The `--storage-opt size` a sandbox gets, in bytes (0 = none): the
/// configured cap when the operator set one, the default cap on drivers
/// known to support it, otherwise none.
pub(crate) fn disk_quota(cfg: &BackendConfig, storage_driver: &str) -> i64 {
    let disk = cfg.sandbox_disk_bytes();
    if cfg.sandbox_disk_explicit() || SIZED_STORAGE_DRIVERS.contains(&storage_driver) {
        disk
    } else {
        0
    }
}

/// Refuses a new Citadel when `existing` already reach `max` (0 = no
/// limit).
pub(crate) fn check_citadel_limit(existing: usize, max: i64) -> Result<()> {
    if max > 0 && i64::try_from(existing).unwrap_or(i64::MAX) >= max {
        return Err(BackendError::msg(format!(
            "Citadel limit reached: {existing} exist and {MAX_CITADELS_ENV} is {max}; remove one or raise the limit"
        )));
    }
    Ok(())
}

/// Where the strict sidecar reads its broker document (root-only, removed
/// by the sidecar once read).
pub const SIDECAR_BROKER_CONFIG: &str = "/etc/runebox/broker.json";

/// A Docker- or Podman-backed container backend.
#[derive(Debug)]
pub struct Docker {
    runtime: String,
    bin: PathBuf,
    snap_dir: PathBuf,
    config: BackendConfig,
    default_runtime: String,
    /// The engine host's kernel release (`docker info` KernelVersion,
    /// `podman info` Host.Kernel); empty when unknown.
    host_kernel: String,
    /// The engine's operating system (`Docker Desktop`, `OrbStack`, a
    /// distribution name, ...).
    engine_os: String,
    /// The engine host's total memory and CPUs, read once at startup and
    /// used to size VM sandboxes (zero when unknown).
    capacity: EngineCapacity,
    /// The engine's storage driver (`overlay2`, `btrfs`, ...); empty when
    /// unknown.
    storage_driver: String,
    state: Mutex<DockerState>,
}

#[derive(Debug, Default)]
struct DockerState {
    proxies: HashMap<String, HostProxy>,
    /// Sandbox id -> strict-egress sidecar container name.
    egress_ctr: HashMap<String, String>,
    /// Sandbox id -> agent identity for supervised sandboxes, `""` for
    /// sandboxes known to run without the supervisor.
    supervised: HashMap<String, String>,
    /// Sandboxes created here without anonymous volumes; every other
    /// container is removed with its anonymous volumes.
    plain: HashSet<String>,
    /// Sandboxes `list` found under the pre-v0.4.4 `runeward` names.
    legacy: HashSet<String>,
    /// Sandbox id -> task feeding sidecar broker decisions back.
    tails: HashMap<String, JoinHandle<()>>,
}

impl Docker {
    /// A Docker backend using `docker` from `PATH`. Fails fast when the CLI
    /// is missing or the engine is unreachable.
    pub async fn docker(config: BackendConfig) -> Result<Self> {
        Self::with_runtime("docker", config).await
    }

    /// A Podman backend using `podman` from `PATH`.
    pub async fn podman(config: BackendConfig) -> Result<Self> {
        Self::with_runtime("podman", config).await
    }

    /// A backend for `runtime` (`docker` or `podman`) resolved from `PATH`.
    pub async fn with_runtime(runtime: &str, config: BackendConfig) -> Result<Self> {
        let bin = crate::factory::look_path(runtime).ok_or_else(|| {
            BackendError::msg(format!(
                "{runtime} CLI not found in PATH (install {runtime} and add it to your PATH): executable file not found in $PATH"
            ))
        })?;
        Self::with_cli(runtime, bin, config).await
    }

    /// A backend driving the CLI at `bin` with `runtime`'s dialect.
    ///
    /// Probes the engine (`version`), then runs the isolation self-check:
    /// the engine's default OCI runtime is the claim for sandboxes that do
    /// not pick a runtime, and its kernel release is what in-sandbox
    /// evidence is compared with.
    pub async fn with_cli(runtime: &str, bin: PathBuf, config: BackendConfig) -> Result<Self> {
        let probe = Command::new(&bin)
            .args(["version", "--format", "{{.Server.Version}}"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output();
        let detail = match tokio::time::timeout(Duration::from_secs(5), probe).await {
            Ok(Ok(out)) if out.status.success() => None,
            Ok(Ok(out)) => {
                let stderr = String::from_utf8_lossy(&out.stderr).trim().to_owned();
                Some(if stderr.is_empty() {
                    exit_string(out.status)
                } else {
                    stderr
                })
            }
            Ok(Err(e)) => Some(e.to_string()),
            Err(_) => Some("signal: killed".to_owned()),
        };
        if let Some(detail) = detail {
            return Err(BackendError::msg(format!(
                "{runtime} engine not reachable; is {runtime} running? ({detail})"
            )));
        }
        let snap_dir = pathutil::snapshot_dir();
        std::fs::create_dir_all(&snap_dir)
            .map_err(|e| BackendError::io("create snapshot dir", e))?;
        let mut d = Self {
            runtime: runtime.to_owned(),
            bin,
            snap_dir,
            config,
            default_runtime: String::new(),
            host_kernel: String::new(),
            engine_os: String::new(),
            capacity: EngineCapacity::default(),
            storage_driver: String::new(),
            state: Mutex::new(DockerState::default()),
        };
        let info = d.engine_info().await;
        d.default_runtime = info.default_runtime;
        d.host_kernel = info.host_kernel;
        d.engine_os = info.os;
        d.capacity = info.capacity;
        d.storage_driver = info.storage_driver;
        Ok(d)
    }

    /// The engine's default OCI runtime as reported at startup (empty when
    /// the engine did not say).
    pub fn default_runtime(&self) -> &str {
        &self.default_runtime
    }

    /// The engine's kernel release as reported at startup (empty when the
    /// engine did not say).
    pub fn host_kernel(&self) -> &str {
        &self.host_kernel
    }

    /// The default runtime, host kernel, operating system and capacity
    /// from one `info` call; empty fields when the engine did not say.
    async fn engine_info(&self) -> EngineInfo {
        let format = if self.runtime == "podman" {
            "{{.Host.OCIRuntime.Name}}|{{.Host.Kernel}}|{{.Host.Distribution.Distribution}}|{{.Host.MemTotal}}|{{.Host.CPUs}}|{{.Store.GraphDriverName}}"
        } else {
            "{{.DefaultRuntime}}|{{.KernelVersion}}|{{.OperatingSystem}}|{{.MemTotal}}|{{.NCPU}}|{{.Driver}}"
        };
        match self.output(&["info", "--format", format]).await {
            Ok(out) => parse_engine_info(&out),
            Err(e) => {
                tracing::debug!(target: "runebox_backend", "isolation self-check failed: {e}");
                Default::default()
            }
        }
    }

    /// The runtime a sandbox with `runtime_class` runs under (empty = the
    /// engine default).
    fn runtime_for(&self, runtime_class: &str) -> String {
        if runtime_class.is_empty() {
            self.default_runtime.clone()
        } else {
            runtime_class.to_owned()
        }
    }

    /// The tier a sandbox with `runtime_class` claims before evidence.
    fn tier_for(&self, runtime_class: &str) -> IsolationTier {
        classify_runtime(&self.runtime_for(runtime_class))
    }

    /// Probes a running sandbox and derives its tier from the evidence.
    async fn assess_isolation(&self, id: &str, runtime_class: &str) -> Assessment {
        let runtime = self.runtime_for(runtime_class);
        let mut a = if self.config.isolation_probe() {
            let mut args = vec!["exec".to_owned()];
            args.extend(self.internal_exec_flags(id).await);
            args.push(container_name(id));
            args.extend(evidence::probe_command());
            let res = match tokio::time::timeout(PROBE_TIMEOUT, self.output(&args)).await {
                Ok(Ok(out)) => Ok(out),
                Ok(Err(e)) => Err(e.to_string()),
                Err(_) => Err("probe timed out".to_owned()),
            };
            evidence::assess(
                &runtime,
                &self.host_kernel,
                res.as_deref().map_err(String::as_str),
            )
        } else {
            evidence::assess_unprobed(&runtime, &self.host_kernel)
        };
        if a.tier == IsolationTier::Vm {
            let found = self.host_hypervisor(id).await;
            a.attach_host_hypervisor(found.as_deref());
        }
        a.log(self.name(), id);
        a
    }

    /// The hypervisor process running a VM sandbox, when the engine runs on
    /// this machine (Linux, same kernel) so its processes are visible.
    async fn host_hypervisor(&self, id: &str) -> Option<String> {
        if !engine_is_local(&self.host_kernel) {
            return None;
        }
        let full = self
            .output(&["inspect", "-f", "{{.Id}}", &container_name(id)])
            .await
            .ok()?;
        evidence::find_hypervisor(Path::new("/proc"), full.trim())
    }

    /// The engine host's total memory and CPUs as reported at startup
    /// (zero when the engine did not say).
    pub fn capacity(&self) -> (i64, i64) {
        (self.capacity.memory_bytes, self.capacity.cpus)
    }

    /// Refuses a VM sandbox whose guest cannot fit on the engine host.
    fn check_vm_size(&self, spec: &Spec) -> Result<()> {
        let runtime = self.runtime_for(&spec.runtime_class);
        vmsize::check_fits(
            &runtime,
            self.name(),
            &GuestSize::of(spec, &self.config),
            self.capacity,
        )
        .map_err(BackendError::Unsupported)
    }

    /// Names the likely causes when a VM sandbox fails to start with a
    /// known VM start failure.
    fn explain_vm_failure(&self, spec: &Spec, err: &BackendError) -> Option<String> {
        vmsize::explain_start_failure(
            &self.runtime_for(&spec.runtime_class),
            &err.to_string(),
            &GuestSize::of(spec, &self.config),
            self.capacity,
        )
    }

    /// A hint for a VM runtime that cannot start on a desktop engine.
    fn nested_vm_hint(&self, runtime_class: &str) -> String {
        let os = self.engine_os.as_str();
        let desktop = ["Docker Desktop", "OrbStack"]
            .iter()
            .any(|d| os.contains(d));
        if desktop && RuntimeFamily::of(runtime_class).needs_kvm() {
            format!(
                "; {os} runs containers inside a VM without nested virtualisation, so {runtime_class:?} cannot start there (use a Linux host with /dev/kvm)"
            )
        } else {
            String::new()
        }
    }

    fn host_gateway_name(&self) -> &'static str {
        if self.name() == "podman" {
            "host.containers.internal"
        } else {
            "host.docker.internal"
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, DockerState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn command<S: AsRef<OsStr>>(&self, args: &[S]) -> Command {
        let mut c = Command::new(&self.bin);
        c.args(args).stdin(Stdio::null()).kill_on_drop(true);
        c
    }

    /// Runs the CLI and returns stdout; a non-zero exit is an error carrying
    /// stderr.
    async fn output<S: AsRef<OsStr>>(&self, args: &[S]) -> Result<String> {
        let first = args
            .first()
            .map(|a| a.as_ref().to_string_lossy().into_owned())
            .unwrap_or_default();
        let out = self
            .command(args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .await
            .map_err(|e| BackendError::msg(format!("{} {first}: {e}", self.name())))?;
        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
        if !out.status.success() {
            return Err(BackendError::msg(format!(
                "{} {first}: {}: {}",
                self.name(),
                exit_string(out.status),
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(stdout)
    }

    async fn run<S: AsRef<OsStr>>(&self, args: &[S]) -> Result<()> {
        self.output(args).await.map(drop)
    }

    /// Best-effort cleanup call whose failure is ignored.
    async fn cleanup(&self, args: &[&str]) {
        let _ = self.run(args).await;
    }

    async fn wait_running(&self, name: &str) -> Result<()> {
        // Require the process to stay alive across several observations, to
        // catch entrypoints that start and then fail immediately.
        for _ in 0..3 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let out = self
                .output(&["inspect", "--format", "{{.State.Running}}", name])
                .await?;
            let last = out.trim();
            if last != "true" {
                return Err(BackendError::msg(format!(
                    "runtime reported running={last:?}"
                )));
            }
        }
        Ok(())
    }

    async fn workdir(&self, id: &str) -> Result<String> {
        let out = self
            .output(&[
                "inspect",
                "-f",
                "{{.Config.WorkingDir}}",
                &container_name(id),
            ])
            .await?;
        let wd = out.trim();
        Ok(if wd.is_empty() { "/workspace" } else { wd }.to_owned())
    }

    async fn volume_of(&self, id: &str) -> Result<String> {
        let format = format!("{{{{index .Config.Labels {LABEL_VOLUME:?}}}}}");
        let out = self
            .output(&["inspect", "-f", &format, &container_name(id)])
            .await?;
        Ok(out.trim().to_owned())
    }

    /// Launches the strict-egress sidecar: it installs iptables REDIRECT
    /// rules (NET_ADMIN), drops to the exempt uid and serves the transparent
    /// proxy; the sandbox then joins its network namespace. With a broker,
    /// the sidecar is created stopped, gets the broker document as a
    /// root-only file, and its decision lines are fed back into `broker`.
    async fn start_egress_container(
        &self,
        id: &str,
        net: &Network,
        broker: Option<&Arc<Broker>>,
    ) -> Result<String> {
        let name = egress_container_name(id);
        let args = egress_run_args(
            id,
            &policy_json(net)?,
            &self.config,
            broker.is_some(),
            self.name() == "docker",
        );
        if let Err(e) = self.run(&args).await {
            // A failed `run`/`create` can still leave the container behind
            // (created but never started).
            self.cleanup(&["rm", "-f", "-v", &name]).await;
            return Err(BackendError::msg(format!(
                "start transparent egress sidecar: {e}"
            )));
        }
        if let Some(b) = broker {
            let staged = async {
                let doc = b.sidecar_config().to_json();
                let archive = root_tar(
                    &["runebox"],
                    0o700,
                    &[("runebox/broker.json".into(), doc.to_vec(), 0o600)],
                )
                .map_err(|e| BackendError::io("build broker archive", e))?;
                self.copy_in(&name, "/etc", archive).await?;
                self.run(&["start", &name]).await
            }
            .await;
            if let Err(e) = staged {
                self.cleanup(&["rm", "-f", "-v", &name]).await;
                return Err(BackendError::msg(format!(
                    "start transparent egress sidecar: {e}"
                )));
            }
        }
        if let Err(e) = self.wait_egress_ready(&name).await {
            self.cleanup(&["rm", "-f", "-v", &name]).await;
            return Err(e);
        }
        if let Some(b) = broker {
            let task = self.tail_decisions(&name, id, Arc::clone(b));
            self.lock().tails.insert(id.to_owned(), task);
        }
        Ok(name)
    }

    /// Follows the sidecar's stdout and republishes its decision lines on
    /// the control plane's broker, reopening the log when it ends while the
    /// sidecar exists (see [`crate::decision_follow`]). Anything else on
    /// stdout is ignored.
    fn tail_decisions(&self, name: &str, id: &str, broker: Arc<Broker>) -> JoinHandle<()> {
        let bin = self.bin.clone();
        let name = name.to_owned();
        tokio::spawn(decision_follow::follow(
            id.to_owned(),
            broker,
            move |since| open_sidecar_log(bin.clone(), name.clone(), since),
        ))
    }

    /// Extracts a tar into `dest` inside a (possibly stopped) container.
    async fn copy_in(&self, name: &str, dest: &str, archive: Vec<u8>) -> Result<()> {
        let target = format!("{name}:{dest}");
        let args = ["cp", "-", target.as_str()];
        let (status, stderr) = self
            .run_with_stdin(&args, std::io::Cursor::new(archive))
            .await;
        match tar_in_error(status, Ok(()), &stderr) {
            None => Ok(()),
            Some(e) => Err(BackendError::msg(format!("copy into {dest}: {e}"))),
        }
    }

    /// Reads one file out of a (possibly stopped) container, following
    /// symlinks; `None` when it is missing or unreadable.
    async fn copy_out(&self, name: &str, path: &str) -> Option<Vec<u8>> {
        let src = format!("{name}:{path}");
        let out = self
            .command(&["cp", "-L", src.as_str(), "-"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .output()
            .await
            .ok()?;
        if !out.status.success() {
            return None;
        }
        first_file_in_tar(&out.stdout)
    }

    /// Whether `image` carries a runnable supervisor.
    async fn image_has_supervisor(&self, image: &str) -> bool {
        self.run(&[
            "run",
            "--rm",
            "--network",
            "none",
            "--cap-drop",
            "ALL",
            "--entrypoint",
            SUPERVISOR_BIN,
            image,
            "--version",
        ])
        .await
        .is_ok()
    }

    /// The image's configured `USER` (empty when unset or unknown).
    async fn image_user(&self, image: &str) -> String {
        self.output(&["image", "inspect", "--format", "{{.Config.User}}", image])
            .await
            .map(|s| s.trim().to_owned())
            .unwrap_or_default()
    }

    /// Resolves the supervisor plan for a create: `None` when the image
    /// lacks the supervisor and the Charter does not require it.
    async fn plan_supervisor(
        &self,
        image: &str,
        s: &crate::types::SupervisorSpec,
    ) -> Result<Option<SupervisorPlan>> {
        if !self.image_has_supervisor(image).await {
            if s.required {
                return Err(BackendError::Unsupported(format!(
                    "image {image:?} does not contain {SUPERVISOR_BIN}, which this Charter requires ([filesystem] landlock = \"required\" or [process]); build the image from deploy/Dockerfile.sandbox or copy the binary in"
                )));
            }
            tracing::warn!(target: "runebox_backend", "image {image:?} has no {SUPERVISOR_BIN}; running without in-sandbox confinement (best effort)");
            return Ok(None);
        }
        let user = if s.config.process.user.trim().is_empty() {
            self.image_user(image).await
        } else {
            String::new()
        };
        SupervisorPlan::new(s.config.clone(), &user).map(Some)
    }

    /// Copies the supervisor documents and the broker trust files into a
    /// created (not yet started) sandbox container.
    async fn stage_files(
        &self,
        name: &str,
        supervisor: Option<&SupervisorPlan>,
        broker: Option<&Arc<Broker>>,
    ) -> Result<()> {
        if let Some(plan) = supervisor {
            let archive = root_tar(&[], 0o700, &plan.files())
                .map_err(|e| BackendError::io("build supervisor archive", e))?;
            self.copy_in(name, SUPERVISOR_STATE_DIR, archive).await?;
        }
        if let Some(b) = broker {
            let mut roots = None;
            for path in SYSTEM_ROOTS {
                if let Some(data) = self.copy_out(name, path).await
                    && !data.is_empty()
                {
                    roots = Some(data);
                    break;
                }
            }
            let ca = b.ca_cert_pem();
            let files = vec![
                ("broker-ca.pem".to_owned(), ca.as_bytes().to_vec(), 0o644),
                (
                    "ca-bundle.pem".to_owned(),
                    ca_bundle(roots.as_deref(), ca),
                    0o644,
                ),
            ];
            let archive = root_tar(&[], 0o755, &files)
                .map_err(|e| BackendError::io("build CA archive", e))?;
            self.copy_in(name, BROKER_CA_DIR, archive).await?;
        }
        Ok(())
    }

    /// The agent identity of a supervised sandbox, `None` when it runs
    /// without the supervisor. Unknown ids (created by another process) are
    /// looked up once from the container label.
    async fn supervision(&self, id: &str) -> Option<String> {
        if let Some(u) = self.lock().supervised.get(id) {
            return (!u.is_empty()).then(|| u.clone());
        }
        let format = format!("{{{{index .Config.Labels {LABEL_SUPERVISED:?}}}}}");
        let user = self
            .output(&["inspect", "-f", &format, &container_name(id)])
            .await
            .ok()?
            .trim()
            .to_owned();
        let user = if user == "<no value>" {
            String::new()
        } else {
            user
        };
        self.lock().supervised.insert(id.to_owned(), user.clone());
        (!user.is_empty()).then_some(user)
    }

    /// `exec` flags for the control plane's own operations: as the agent
    /// identity in a supervised sandbox (never root, never confined).
    async fn internal_exec_flags(&self, id: &str) -> Vec<String> {
        match self.supervision(id).await {
            Some(u) => vec!["-u".into(), u],
            None => Vec::new(),
        }
    }

    /// Waits until the sidecar's transparent proxy listens (only after the
    /// iptables rules are installed), closing the window where a sandbox
    /// could egress before enforcement is in place.
    async fn wait_egress_ready(&self, name: &str) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            // With a broker the sidecar keeps stdout for decision lines and
            // logs to stderr, so look at both streams.
            let logs = match self
                .command(&["logs", name])
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .output()
                .await
            {
                Ok(o) => format!(
                    "{}{}",
                    String::from_utf8_lossy(&o.stdout),
                    String::from_utf8_lossy(&o.stderr)
                ),
                Err(_) => String::new(),
            };
            if logs.contains("transparent proxy listening") {
                return Ok(());
            }
            if let Ok(st) = self
                .output(&["inspect", "-f", "{{.State.Running}}", name])
                .await
                && st.trim() == "false"
            {
                return Err(BackendError::msg(format!(
                    "egress sidecar exited before it was ready: {}",
                    logs.trim()
                )));
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        Err(BackendError::Timeout(
            "timed out waiting for transparent egress proxy to become ready".into(),
        ))
    }

    /// Streams `src_dir` as a sanitized tar into `tar -x` in the container.
    async fn seed_workspace(&self, id: &str, workdir: &str, src_dir: &Path) -> Result<()> {
        check_seed_dir(src_dir, &self.config)?;
        let (stream, producer) = seed_tar_stream(src_dir.to_path_buf());
        let mut args = vec!["exec".to_owned(), "-i".to_owned()];
        args.extend(self.internal_exec_flags(id).await);
        args.extend([&container_name(id), "tar", "-C", workdir, "-xf", "-"].map(|s| s.to_owned()));
        let (status, stderr) = self.run_with_stdin(&args, stream).await;
        let produced = join_producer(producer).await;
        match tar_in_error(status, produced, &stderr) {
            None => Ok(()),
            Some(e) => Err(BackendError::msg(format!(
                "seed workspace from {:?}: {e}",
                src_dir.display().to_string()
            ))),
        }
    }

    /// Runs the CLI with `input` piped to stdin; returns the exit status and
    /// captured stderr.
    async fn run_with_stdin<S: AsRef<OsStr>>(
        &self,
        args: &[S],
        input: impl AsyncRead + Unpin,
    ) -> (std::io::Result<ExitStatus>, String) {
        let mut child = match self
            .command(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => return (Err(e), String::new()),
        };
        let stdin = child.stdin.take();
        let stderr = child.stderr.take();
        let feed = async {
            match stdin {
                // A write error means tar exited early; its status says why.
                Some(w) => seed::pump(input, w).await.map(drop),
                None => Ok(()),
            }
        };
        let collect = async {
            let mut buf = Vec::new();
            if let Some(mut r) = stderr {
                let _ = r.read_to_end(&mut buf).await;
            }
            buf
        };
        let (fed, errbuf, status) = tokio::join!(feed, collect, child.wait());
        let stderr = String::from_utf8_lossy(&errbuf).into_owned();
        match (status, fed) {
            (Ok(st), Err(e)) if st.success() => (Err(e), stderr),
            (status, _) => (status, stderr),
        }
    }

    /// Runs `exec ... tar -cf - .` with stdout streamed to `w`.
    async fn tar_out(
        &self,
        id: &str,
        workdir: &str,
        w: &mut (dyn AsyncWrite + Send + Unpin),
    ) -> std::result::Result<(), String> {
        let mut args = vec!["exec".to_owned()];
        args.extend(self.internal_exec_flags(id).await);
        args.extend(
            [&container_name(id), "tar", "-C", workdir, "-cf", "-", "."].map(|s| s.to_owned()),
        );
        let mut child = self
            .command(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| e.to_string())?;
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let copy = async {
            match stdout {
                Some(mut r) => tokio::io::copy(&mut r, w).await.map(drop),
                None => Ok(()),
            }
        };
        let collect = async {
            let mut buf = Vec::new();
            if let Some(mut r) = stderr {
                let _ = r.read_to_end(&mut buf).await;
            }
            buf
        };
        let (copied, errbuf, status) = tokio::join!(copy, collect, child.wait());
        let errs = String::from_utf8_lossy(&errbuf).trim().to_owned();
        let status = status.map_err(|e| e.to_string())?;
        if !status.success() {
            return Err(format!("{}: {errs}", exit_string(status)));
        }
        copied.map_err(|e| format!("{e}: {errs}"))?;
        w.flush().await.map_err(|e| e.to_string())
    }

    async fn attach_tty(&self, args: Vec<String>, s: PtyStream) -> Result<()> {
        #[cfg(unix)]
        {
            pty_attach(&self.bin, args, s).await
        }
        #[cfg(not(unix))]
        {
            let _ = (args, s);
            Err(BackendError::Unsupported(
                "TTY attach requires a Unix host".into(),
            ))
        }
    }
}

#[cfg(test)]
mod tests;
