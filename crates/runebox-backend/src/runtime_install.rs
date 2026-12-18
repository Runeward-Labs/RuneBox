//! Planning and applying the installation of sandbox runtimes.
//!
//! `runebox runtime install <gvisor|kata|kata-fc|krun>` is built on this
//! module: [`probe_host`] gathers [`HostFacts`], [`plan`] turns a
//! [`Request`] and the facts into a [`Plan`] (host checks plus the exact
//! steps), [`Plan::render`] prints it (the dry run), and [`apply`] performs
//! it.
//!
//! The behaviour of the Go installer is kept:
//!
//! - dry run by default: nothing is mutated until [`apply`] is called;
//! - gVisor's `runsc` and `containerd-shim-runsc-v1` are downloaded from the
//!   official release bucket and verified fail-closed, against a `sha256`
//!   pin when given, otherwise against the bucket's `.sha512` sidecar;
//! - `/etc/docker/daemon.json` is merged (other keys and runtimes kept);
//!   without root, the exact `sudo` commands are printed instead of writing;
//! - Kubernetes gets a RuntimeClass applied with `kubectl apply -f -`;
//! - Kata's distribution-specific install is not automated: the plan prints
//!   guidance and registers an installed Kata with the engine.
//!
//! New: crun with libkrun (`krun`), refused because Rune Box cannot exec
//! into it; Kata with Firecracker (`kata-fc`) for
//! Kubernetes only (Docker and Podman are refused: Firecracker needs a
//! block-device rootfs and has no hot-plug); Kata on Docker through the
//! containerd runtime type `io.containerd.kata[-<hypervisor>].v2` with the
//! shim linked onto dockerd's PATH instead of a daemon.json entry; and host
//! checks for `/dev/kvm`, its permissions, nested virtualisation and
//! desktop engines (Docker Desktop, OrbStack) that cannot run VM runtimes.
//! A plan with a failing check is refused by [`apply`].

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::time::Duration;

use runebox_charter::RuntimeFamily;

/// The default `/etc/docker/daemon.json` location.
pub const DOCKER_DAEMON_JSON: &str = "/etc/docker/daemon.json";
/// Where downloaded binaries are installed.
pub const LOCAL_BIN_DIR: &str = "/usr/local/bin";
/// The official gVisor release bucket.
pub const GVISOR_RELEASE_BASE: &str = "https://storage.googleapis.com/gvisor/releases/release";
/// Where Kata's static release keeps its hypervisor configurations.
pub const KATA_CONFIG_DIRS: &[&str] = &[
    "/opt/kata/share/defaults/kata-containers",
    "/usr/share/defaults/kata-containers",
    "/etc/kata-containers",
];

const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(60);
const APPLY_TIMEOUT: Duration = Duration::from_secs(30);
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// A runtime the installer knows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VmRuntime {
    /// gVisor (`runsc`): a user-space kernel, `kernel` tier, no KVM needed.
    Gvisor,
    /// Kata Containers with its default hypervisor (QEMU or Cloud
    /// Hypervisor): `kernel`, or `vm` when evidence confirms it.
    Kata,
    /// Kata Containers with Firecracker: a microVM per sandbox (`vm`).
    KataFc,
    /// crun built with libkrun: a microVM per sandbox (`vm`), but without
    /// exec, so every plan for it is refused (see [`KRUN_NO_EXEC`](runebox_charter::KRUN_NO_EXEC)).
    Krun,
}

impl VmRuntime {
    /// Every runtime, in documentation order.
    pub const ALL: [Self; 4] = [Self::Gvisor, Self::Kata, Self::KataFc, Self::Krun];

    /// Parses the CLI spelling (`gvisor`, `kata`, `kata-fc`, `krun`).
    pub fn parse(s: &str) -> std::result::Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "gvisor" | "runsc" => Ok(Self::Gvisor),
            "kata" => Ok(Self::Kata),
            "kata-fc" | "kata-firecracker" | "firecracker" => Ok(Self::KataFc),
            "krun" | "libkrun" => Ok(Self::Krun),
            other => Err(format!(
                "unknown runtime {other:?}: expected \"gvisor\", \"kata\", \"kata-fc\" or \"krun\""
            )),
        }
    }

    /// The CLI spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gvisor => "gvisor",
            Self::Kata => "kata",
            Self::KataFc => "kata-fc",
            Self::Krun => "krun",
        }
    }

    /// The runtime name registered with Docker/Podman.
    pub fn engine_name(self) -> &'static str {
        match self {
            Self::Gvisor => "runsc",
            Self::Kata => "kata",
            Self::KataFc => "kata-fc",
            Self::Krun => "krun",
        }
    }

    /// The default Kubernetes RuntimeClass name.
    pub fn default_class(self) -> &'static str {
        match self {
            Self::Gvisor => "gvisor",
            Self::Kata => "kata",
            Self::KataFc => "kata-fc",
            Self::Krun => "krun",
        }
    }

    /// The CRI handler a RuntimeClass points at.
    pub fn handler(self) -> &'static str {
        match self {
            Self::Gvisor => "runsc",
            Self::Kata => "kata",
            Self::KataFc => "kata-fc",
            Self::Krun => "krun",
        }
    }

    /// A human label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Gvisor => "gVisor (runsc)",
            Self::Kata => "Kata Containers",
            Self::KataFc => "Kata Containers with Firecracker",
            Self::Krun => "crun with libkrun (krun)",
        }
    }

    /// Reports whether sandboxes under this runtime need `/dev/kvm`.
    pub fn needs_kvm(self) -> bool {
        RuntimeFamily::of(self.engine_name()).needs_kvm()
    }
}

/// The engine a runtime is installed for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Engine {
    /// Docker (runtimes in `/etc/docker/daemon.json`).
    Docker,
    /// Podman (runtimes found by name in `containers.conf`).
    Podman,
    /// Kubernetes (a RuntimeClass; nodes are configured separately).
    K8s,
}

impl Engine {
    /// Parses `docker`, `podman` or `k8s`.
    pub fn parse(s: &str) -> std::result::Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "docker" => Ok(Self::Docker),
            "podman" => Ok(Self::Podman),
            "k8s" | "kubernetes" => Ok(Self::K8s),
            other => Err(format!(
                "unknown engine {other:?}: expected \"docker\", \"podman\" or \"k8s\""
            )),
        }
    }

    /// The CLI spelling.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Docker => "docker",
            Self::Podman => "podman",
            Self::K8s => "k8s",
        }
    }
}

/// What to install.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The runtime.
    pub runtime: VmRuntime,
    /// The engine to register it with.
    pub engine: Engine,
    /// gVisor release (`latest` or a date such as `20240101`).
    pub version: String,
    /// Kubernetes RuntimeClass name; empty uses [`VmRuntime::default_class`].
    pub runtime_class: String,
    /// Optional sha256 pin (hex) for the downloaded `runsc` binary.
    pub sha256: String,
    /// Release base URL for gVisor downloads (a mirror); empty uses
    /// [`GVISOR_RELEASE_BASE`].
    pub release_base: String,
    /// Where binaries are installed; empty uses [`LOCAL_BIN_DIR`].
    pub bin_dir: PathBuf,
    /// The Docker daemon configuration; empty uses [`DOCKER_DAEMON_JSON`].
    pub daemon_json: PathBuf,
    /// Kata only: `qemu` or `clh` selects the Docker runtime type
    /// `io.containerd.kata-<h>.v2`; empty uses `io.containerd.kata.v2`.
    pub hypervisor: String,
}

impl Request {
    /// A request with every option at its default.
    pub fn new(runtime: VmRuntime, engine: Engine) -> Self {
        Self {
            runtime,
            engine,
            version: String::new(),
            runtime_class: String::new(),
            sha256: String::new(),
            release_base: String::new(),
            bin_dir: PathBuf::new(),
            daemon_json: PathBuf::new(),
            hypervisor: String::new(),
        }
    }

    fn version(&self) -> &str {
        non_empty(self.version.trim(), "latest")
    }

    fn class(&self) -> &str {
        non_empty(self.runtime_class.trim(), self.runtime.default_class())
    }

    fn bin_dir(&self) -> PathBuf {
        if self.bin_dir.as_os_str().is_empty() {
            PathBuf::from(LOCAL_BIN_DIR)
        } else {
            self.bin_dir.clone()
        }
    }

    fn daemon_json(&self) -> PathBuf {
        if self.daemon_json.as_os_str().is_empty() {
            PathBuf::from(DOCKER_DAEMON_JSON)
        } else {
            self.daemon_json.clone()
        }
    }
}

fn non_empty<'a>(v: &'a str, fallback: &'a str) -> &'a str {
    if v.is_empty() { fallback } else { v }
}

/// Access to `/dev/kvm` on this host.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum KvmAccess {
    /// `/dev/kvm` does not exist.
    #[default]
    Missing,
    /// It exists but this user cannot open it read-write.
    NoPermission,
    /// It exists and opens read-write.
    Usable,
}

/// What [`plan`] needs to know about the host. [`probe_host`] fills it in;
/// tests build it by hand.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostFacts {
    /// `std::env::consts::OS`.
    pub os: String,
    /// `std::env::consts::ARCH`.
    pub arch: String,
    /// Whether the installer runs as root.
    pub root: bool,
    /// `/dev/kvm` access.
    pub kvm: KvmAccess,
    /// Whether this host is itself a VM (the x86 `hypervisor` CPU flag).
    pub virtualised: bool,
    /// The `kvm_intel`/`kvm_amd` `nested` parameter, when readable.
    pub nested: Option<bool>,
    /// Whether the engine answered.
    pub engine_reachable: bool,
    /// The engine's operating system (`OrbStack`, `Docker Desktop`, ...).
    pub engine_os: String,
    /// Runtimes already registered with the engine (or RuntimeClasses).
    pub registered: Vec<String>,
    /// The current daemon.json contents (`None` when absent).
    pub daemon_json: Option<String>,
    /// Installed binaries found (name -> path): `runsc`,
    /// `containerd-shim-kata-v2`, `kata-runtime`, `krun`, `kubectl`.
    pub binaries: BTreeMap<String, PathBuf>,
    /// Kata hypervisor configurations found (`fc`, `qemu`, `clh`).
    pub kata_configs: BTreeMap<String, PathBuf>,
}

/// The outcome of one host check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CheckStatus {
    /// Fine.
    Ok,
    /// Worth knowing; does not stop the install.
    Warn,
    /// The runtime cannot work here; [`apply`] refuses the plan.
    Fail,
}

impl CheckStatus {
    fn tag(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warn => "warn",
            Self::Fail => "FAIL",
        }
    }
}

/// One host check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    /// Short name (`kvm`, `arch`, `engine`, ...).
    pub name: String,
    /// The outcome.
    pub status: CheckStatus,
    /// What was found and what to do about it.
    pub detail: String,
}

/// How a download is verified (always fail-closed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verify {
    /// Against a sha256 pin (hex).
    Sha256(String),
    /// Against the `sha512sum`-style sidecar at this URL.
    Sha512Sidecar(String),
}

/// One step of a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Stage a gVisor release. Current releases use a verified archive;
    /// older releases fall back to the two verified standalone binaries.
    DownloadGvisor {
        /// Release directory (`.../<version>/<arch>`).
        base: String,
        /// Optional sha256 pin for the extracted or standalone `runsc`.
        runsc_sha256: String,
    },
    /// Download `url` into the staging directory as `name`, verified.
    Download {
        /// Source URL.
        url: String,
        /// File name in the staging directory.
        name: String,
        /// Verification.
        verify: Verify,
    },
    /// Install the staged file `name` at `dest` with mode 0755.
    Install {
        /// Staged file name.
        name: String,
        /// Destination path.
        dest: PathBuf,
    },
    /// Install a staged directory recursively when it is present. The
    /// gVisor archive carries `gvisor-bin/`; legacy per-binary releases do
    /// not.
    InstallDirectory {
        /// Staged directory name.
        name: String,
        /// Destination directory.
        dest: PathBuf,
    },
    /// Symlink `link` to `target` (a containerd shim onto dockerd's PATH).
    Link {
        /// The installed binary.
        target: PathBuf,
        /// The link to create (replaced if present).
        link: PathBuf,
    },
    /// Write the merged Docker daemon configuration.
    WriteDaemonJson {
        /// The file.
        path: PathBuf,
        /// The full merged contents.
        content: String,
    },
    /// Apply a RuntimeClass with `kubectl apply -f -`.
    ApplyRuntimeClass {
        /// The manifest.
        manifest: String,
    },
    /// Something the operator does by hand (printed, never run).
    Manual {
        /// Instructions.
        text: String,
    },
}

/// A complete installation plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// What was asked for.
    pub request: Request,
    /// Host checks.
    pub checks: Vec<Check>,
    /// Steps, in order.
    pub steps: Vec<Step>,
    /// What to set as `host.runtime_class` in a Charter.
    pub runtime_class: String,
    /// Whether privileged writes can be made directly.
    pub root: bool,
}

impl Plan {
    /// Reports whether a check failed, so [`apply`] would refuse.
    pub fn blocked(&self) -> bool {
        self.checks.iter().any(|c| c.status == CheckStatus::Fail)
    }

    /// The dry-run text: header, checks, steps and next steps.
    pub fn render(&self) -> String {
        let mut w = String::new();
        let title = format!(
            "{} -> {}",
            self.request.runtime.label(),
            match self.request.engine {
                Engine::Docker => "Docker",
                Engine::Podman => "Podman",
                Engine::K8s => "Kubernetes RuntimeClass",
            }
        );
        let _ = writeln!(w, "{title}\n{}\n", "=".repeat(title.len()));
        if !self.checks.is_empty() {
            let _ = writeln!(w, "Host checks:");
            for c in &self.checks {
                let _ = writeln!(w, "  [{}] {}: {}", c.status.tag(), c.name, c.detail);
            }
            let _ = writeln!(w);
        }
        let _ = writeln!(w, "Plan:");
        for (i, s) in self.steps.iter().enumerate() {
            let n = i + 1;
            match s {
                Step::DownloadGvisor { base, runsc_sha256 } => {
                    let pin = if runsc_sha256.is_empty() {
                        String::new()
                    } else {
                        format!("; runsc sha256 pin {}", short_hex(runsc_sha256))
                    };
                    let _ = writeln!(
                        w,
                        "  {n}. Download + checksum-verify {base}/gvisor.tar.bz2 (+ .sha512{pin}); fall back to verified standalone binaries for an older release"
                    );
                }
                Step::Download { url, verify, .. } => {
                    let how = match verify {
                        Verify::Sha256(h) => format!("sha256 pin {}", short_hex(h)),
                        Verify::Sha512Sidecar(_) => "+ .sha512".to_owned(),
                    };
                    let _ = writeln!(w, "  {n}. Download + checksum-verify {url} ({how})");
                }
                Step::Install { name, dest } => {
                    let _ = writeln!(
                        w,
                        "  {n}. chmod 0755 and install {name} at {}",
                        dest.display()
                    );
                }
                Step::InstallDirectory { name, dest } => {
                    let _ = writeln!(
                        w,
                        "  {n}. Install {name}/ at {} when the release archive provides it",
                        dest.display()
                    );
                }
                Step::Link { target, link } => {
                    let _ = writeln!(
                        w,
                        "  {n}. Link {} -> {} (dockerd/containerd find shims on PATH; no daemon.json change)",
                        link.display(),
                        target.display()
                    );
                }
                Step::WriteDaemonJson { path, content } => {
                    let _ = writeln!(
                        w,
                        "  {n}. Merge into {} (existing keys preserved), then restart the engine (systemctl restart docker):",
                        path.display()
                    );
                    for line in content.lines() {
                        let _ = writeln!(w, "       {line}");
                    }
                }
                Step::ApplyRuntimeClass { manifest } => {
                    let _ = writeln!(w, "  {n}. kubectl apply -f - <<'EOF'");
                    for line in manifest.lines() {
                        let _ = writeln!(w, "       {line}");
                    }
                    let _ = writeln!(w, "     EOF");
                }
                Step::Manual { text } => {
                    let mut lines = text.lines();
                    let _ = writeln!(w, "  {n}. (manual) {}", lines.next().unwrap_or(""));
                    for line in lines {
                        let _ = writeln!(w, "       {line}");
                    }
                }
            }
        }
        let _ = writeln!(w);
        if self.blocked() {
            let _ = writeln!(
                w,
                "Blocked: fix the failing checks above; --apply refuses this plan."
            );
        } else {
            let _ = writeln!(
                w,
                "Dry-run (default): nothing above was executed.\nRe-run with --apply to perform these steps."
            );
        }
        w.push_str(&next_steps(&self.runtime_class));
        w
    }
}

fn next_steps(class: &str) -> String {
    format!(
        "\nNext steps\n----------\n  1. Set runtime_class = {class:?} under [host] in your Charter.\n  2. Verify with: runebox runtime check (the sandbox's tier comes from in-sandbox evidence)\n  3. Details: docs/isolation.md\n"
    )
}

fn short_hex(h: &str) -> String {
    if h.len() > 12 {
        format!("{}...", &h[..12])
    } else {
        h.to_owned()
    }
}

mod apply;
pub use apply::apply;

mod download;
pub use download::parse_checksum_sidecar;

mod gvisor;
pub use gvisor::{extract_gvisor_archive, gvisor_arch, stage_gvisor_release};

mod kata;
pub use kata::{KATA_HYPERVISORS, kata_runtime_type, kata_shim_name};

mod manifests;
pub use manifests::{
    merge_docker_runtime, runtime_class_document, runtime_class_manifest, runtime_class_object,
};

mod planner;
pub use planner::plan;

mod probe;
pub use probe::probe_host;

#[cfg(test)]
mod tests;
