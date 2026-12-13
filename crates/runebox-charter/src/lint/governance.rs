//! Lint of the governance sections (`[isolation]`, `[filesystem]`,
//! `[process]`), the host runtime and the workspace. Each lint only fires
//! when its section is present, so older Charters lint unchanged.

use crate::STRICT_PROXY_UID;
use crate::governance::IsolationLevel;
use crate::runtimes::{FIRECRACKER_NO_SHARED_FS, KRUN_NO_EXEC, RuntimeFamily, is_engine_name};
use crate::schema::Charter;
use crate::validate::numeric_uid;

use super::{Finding, Severity, is_root_user};

/// The in-sandbox supervisor's state directory; it refuses any allowed
/// filesystem path that exposes it.
pub(super) const SUPERVISOR_STATE_DIR: &str = "/run/runebox";

pub(super) fn finding(out: &mut Vec<Finding>, severity: Severity, field: &str, message: String) {
    out.push(Finding {
        severity,
        field: field.to_owned(),
        message,
    });
}

/// Flags OCI runtime settings that will not do what they say: two
/// different runtimes named, an OCI runtime in the engine hint, or a
/// microVM runtime on a desktop engine that has no nested virtualisation.
pub(super) fn lint_host_runtime(p: &Charter, os: &str, out: &mut Vec<Finding>) {
    if p.host.host_type == crate::HostType::Microvm {
        lint_microvm_host(p, os, out);
        return;
    }
    let rt = p.host.runtime.trim();
    let rc = p.host.runtime_class.trim();
    if !is_engine_name(rt) {
        if rc.is_empty() {
            finding(
                out,
                Severity::Warn,
                "host.runtime",
                format!(
                    "host.runtime {rt:?} is used as the sandbox OCI runtime; prefer host.runtime_class = {rt:?} (host.runtime is the engine hint)"
                ),
            );
        } else if !rt.eq_ignore_ascii_case(rc) {
            finding(
                out,
                Severity::Error,
                "host.runtime",
                format!(
                    "host.runtime {rt:?} and host.runtime_class {rc:?} name different OCI runtimes; set only host.runtime_class"
                ),
            );
        }
    }
    let oci = p.host.oci_runtime();
    let family = RuntimeFamily::of(oci);
    let container_host = matches!(p.host.host_type.as_str(), "" | "container");
    if !family.supports_exec() {
        finding(
            out,
            Severity::Error,
            "host.runtime_class",
            format!("runtime {oci:?} cannot run a Rune Box sandbox: {KRUN_NO_EXEC}"),
        );
    }
    if container_host
        && p.network.strict_egress()
        && !oci.is_empty()
        && family != RuntimeFamily::Container
    {
        finding(
            out,
            Severity::Error,
            "network.default",
            format!(
                "Docker and Podman enforce a deny policy with an egress sidecar whose kernel rules cannot see the traffic of a {oci:?} sandbox, so the Citadel is refused at create; use a container runtime (runc, crun) or host.type = \"k8s\" or \"microvm\""
            ),
        );
    }
    if p.host.host_type == crate::HostType::K8s
        && !family.shares_filesystem()
        && p.persists_workspace()
    {
        // Only the cluster knows whether a direct-volume StorageClass is
        // configured; without one the backend refuses the sandbox.
        finding(
            out,
            Severity::Warn,
            "workspace.persist",
            format!(
                "runtime {oci:?} keeps a persistent workspace only with a Kata direct-volume StorageClass: {FIRECRACKER_NO_SHARED_FS}"
            ),
        );
        // Firecracker has five drives per Pod: pause, the sandbox and the
        // workspace, plus the egress sidecar, the strict-egress init
        // container, the broker's trust-bundle init container and the
        // supervisor's init container (the strict-egress one installs the
        // supervisor when there is one).
        let broker = !p.endpoints.is_empty() || !p.credentials.is_empty();
        let strict = p.network.strict_egress();
        let supervised = p.filesystem.is_some() || p.process.is_some();
        let supervisor_required = p.process.is_some()
            || p.filesystem
                .as_ref()
                .is_some_and(|f| f.landlock == "required");
        if strict && broker {
            finding(
                out,
                Severity::Error,
                "workspace.persist",
                format!(
                    "runtime {oci:?} cannot combine a persistent workspace with strict egress and the egress broker ([[credential]] or [[endpoint]]): the Pod would need six drives and Firecracker has five; drop one of them or use kata-qemu or kata-clh"
                ),
            );
        } else if broker && supervised && !strict {
            let (severity, effect) = if supervisor_required {
                (
                    Severity::Error,
                    "the Pod would need six drives and Firecracker has five",
                )
            } else {
                (
                    Severity::Warn,
                    "the supervisor's init container would make six drives and Firecracker has five, so the best-effort supervisor is skipped and the agent runs unconfined (recorded as absent)",
                )
            };
            finding(
                out,
                severity,
                "workspace.persist",
                format!(
                    "runtime {oci:?} with a persistent workspace, the egress broker ([[credential]] or [[endpoint]]) and the in-sandbox supervisor ([filesystem] or [process]): {effect}; drop one of them or use kata-qemu or kata-clh"
                ),
            );
        }
    }
    if container_host
        && matches!(
            family,
            RuntimeFamily::KataFirecracker | RuntimeFamily::Firecracker
        )
    {
        finding(
            out,
            Severity::Error,
            "host.runtime_class",
            format!(
                "runtime {oci:?} cannot run under Docker or Podman: Firecracker has no shared filesystem and no device hot-plug, so it needs containerd with the devmapper snapshotter (host.type = \"k8s\" with a kata-fc RuntimeClass) or a native Firecracker driver; use kata-qemu or kata-clh on a container host"
            ),
        );
    }
    if container_host && family.needs_kvm() && matches!(os, "macos" | "windows") {
        finding(
            out,
            Severity::Warn,
            "host.runtime_class",
            format!(
                "runtime {oci:?} starts a VM per sandbox and needs /dev/kvm; container engines on {os} (Docker Desktop, OrbStack, Podman machine) run inside a VM without nested virtualisation, so it is unavailable there. Run this Charter on a Linux host with KVM or a Kubernetes node pool that has the runtime"
            ),
        );
    }
}

/// The microVM monitors `host.type = "microvm"` accepts in
/// `host.runtime` / `host.runtime_class` (empty: the operator's default).
pub(super) const MICROVM_MONITORS: [&str; 4] = ["firecracker", "fc", "libkrun", "krun"];

/// Lints `host.type = "microvm"`: the monitor name, settings that only mean
/// something to a container engine, and what a VM without a network device
/// means for egress.
pub(super) fn lint_microvm_host(p: &Charter, os: &str, out: &mut Vec<Finding>) {
    let rt = p.host.runtime.trim();
    let rc = p.host.runtime_class.trim();
    if !rt.is_empty() && !rc.is_empty() && !rt.eq_ignore_ascii_case(rc) {
        finding(
            out,
            Severity::Error,
            "host.runtime",
            format!(
                "host.runtime {rt:?} and host.runtime_class {rc:?} name different monitors; set only host.runtime"
            ),
        );
    }
    let monitor = if rc.is_empty() { rt } else { rc }.to_ascii_lowercase();
    let known = monitor.is_empty() || MICROVM_MONITORS.contains(&monitor.as_str());
    if !known {
        finding(
            out,
            Severity::Error,
            "host.runtime",
            format!(
                "host.type \"microvm\" boots the VM itself: host.runtime must be \"firecracker\" or \"libkrun\" (or empty for the operator's default), not {monitor:?}"
            ),
        );
    }
    if matches!(monitor.as_str(), "firecracker" | "fc") && os != "linux" {
        finding(
            out,
            Severity::Warn,
            "host.runtime",
            format!(
                "Firecracker needs Linux with /dev/kvm; on {os} use host.runtime = \"libkrun\" (macOS on Apple silicon) or run this Charter on a Linux KVM host"
            ),
        );
    }
    for (field, value) in [
        ("host.seccomp", &p.host.seccomp),
        ("host.apparmor", &p.host.apparmor),
    ] {
        if !value.trim().is_empty() {
            finding(
                out,
                Severity::Error,
                field,
                format!(
                    "{field} configures a container engine; a microvm sandbox is refused with it set (its boundary is the VM; use [process] for in-guest seccomp)"
                ),
            );
        }
    }
    if p.ide.enabled {
        finding(
            out,
            Severity::Error,
            "ide.enabled",
            "the in-cell IDE needs a sandbox network address, and microvm sandboxes have no network device".into(),
        );
    }
    for (i, e) in p.endpoints.iter().enumerate() {
        if !e.binaries.is_empty() {
            finding(
                out,
                Severity::Error,
                &format!("endpoint[{i}].binaries"),
                format!(
                    "endpoint {:?} lists binaries, which a microvm sandbox refuses: the egress broker runs on the host, outside the VM, so it cannot attribute connections to executables",
                    e.name
                ),
            );
        }
    }
    if !p.network.deny_by_default() {
        finding(
            out,
            Severity::Warn,
            "network",
            "a microvm sandbox has no network device: its only way out is the egress proxy (HTTP_PROXY/HTTPS_PROXY), so raw TCP, UDP and DNS lookups fail even under an open network policy".into(),
        );
    }
    if matches!(monitor.as_str(), "libkrun" | "krun")
        && p.filesystem
            .as_ref()
            .is_some_and(|f| f.landlock.eq_ignore_ascii_case("required"))
    {
        finding(
            out,
            Severity::Warn,
            "filesystem.landlock",
            "libkrun's bundled guest kernel (libkrunfw) is built without Landlock, so the supervisor cannot apply a required Landlock policy there; use host.runtime = \"firecracker\" with a Landlock-enabled guest kernel".into(),
        );
    }
}

/// Flags an `[isolation] minimum` the configured runtime cannot meet.
pub(super) fn lint_governance_isolation(p: &Charter, out: &mut Vec<Finding>) {
    let Some(min) = p.isolation.minimum_level() else {
        return;
    };
    if min <= IsolationLevel::Container {
        return;
    }
    if p.host.host_type == crate::HostType::Microvm {
        // Every monitor of the microvm host boots a VM; the evidence still
        // has to confirm it, like any other runtime.
        return;
    }
    let rc = p.host.oci_runtime();
    if rc.is_empty() {
        finding(
            out,
            Severity::Warn,
            "isolation.minimum",
            format!(
                "isolation.minimum is {:?} but host.runtime_class is empty; the sandbox is refused unless the engine's default runtime provides that boundary",
                min.as_str()
            ),
        );
        return;
    }
    let family = RuntimeFamily::of(rc);
    if family.ceiling() < min {
        finding(
            out,
            Severity::Error,
            "isolation.minimum",
            format!(
                "isolation.minimum is {:?} but host.runtime_class {rc:?} only provides {:?} at most; the sandbox will be refused",
                min.as_str(),
                family.ceiling().as_str()
            ),
        );
    } else if family.claim() < min {
        finding(
            out,
            Severity::Warn,
            "isolation.minimum",
            format!(
                "isolation.minimum is {:?}: host.runtime_class {rc:?} reaches it only when the sandbox evidence shows a hardware-virtualised guest kernel; otherwise the sandbox is refused",
                min.as_str()
            ),
        );
    }
}

/// Reports whether `path` is the supervisor state directory or one of its
/// ancestors (so allowing it would expose the supervisor's files).
pub(super) fn exposes_supervisor_state(path: &str) -> bool {
    let mut parts: Vec<&str> = Vec::new();
    for c in path.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    let state: Vec<&str> = SUPERVISOR_STATE_DIR
        .split('/')
        .filter(|c| !c.is_empty())
        .collect();
    let n = parts.len().min(state.len());
    parts[..n] == state[..n]
}

/// Flags `[filesystem]` rules that are ignored, contradictory or refused.
pub(super) fn lint_governance_filesystem(p: &Charter, out: &mut Vec<Finding>) {
    let Some(fs) = &p.filesystem else {
        return;
    };
    let listed = !fs.read_only.is_empty() || !fs.read_write.is_empty();
    if fs.landlock == "off" {
        if listed {
            finding(
                out,
                Severity::Warn,
                "filesystem.landlock",
                "filesystem.landlock is \"off\"; read_only and read_write are not enforced".into(),
            );
        }
        return;
    }
    if !listed && !fs.include_workdir {
        finding(
            out,
            Severity::Error,
            "filesystem",
            "no paths are allowed (read_only, read_write empty and include_workdir false); the agent cannot even load its own executable".into(),
        );
    }
    for (kind, paths) in [("read_only", &fs.read_only), ("read_write", &fs.read_write)] {
        for (i, path) in paths.iter().enumerate() {
            let field = format!("filesystem.{kind}[{i}]");
            if paths[..i].contains(path) {
                finding(
                    out,
                    Severity::Warn,
                    &field,
                    format!("duplicate path {path:?}"),
                );
            } else if exposes_supervisor_state(path) {
                finding(
                    out,
                    Severity::Error,
                    &field,
                    format!(
                        "{path:?} contains the supervisor's state directory {SUPERVISOR_STATE_DIR}; the supervisor refuses to start (allow narrower paths)"
                    ),
                );
            }
        }
    }
    for (i, path) in fs.read_only.iter().enumerate() {
        if fs.read_write.contains(path) && !fs.read_only[..i].contains(path) {
            finding(
                out,
                Severity::Warn,
                &format!("filesystem.read_only[{i}]"),
                format!("{path:?} is also in read_write; read-write access wins"),
            );
        }
    }
}

/// Flags `[workspace]` settings whose effect is easy to misread.
pub(super) fn lint_workspace(p: &Charter, out: &mut Vec<Finding>) {
    let Some(ws) = &p.workspace else {
        return;
    };
    if !ws.persist {
        return;
    }
    if ws.idle_timeout.trim().is_empty() {
        finding(
            out,
            Severity::Warn,
            "workspace.idle_timeout",
            "workspace.persist is set without workspace.idle_timeout; the Citadel keeps running until it is put to sleep or killed".into(),
        );
    } else if p.ide.enabled {
        finding(
            out,
            Severity::Warn,
            "workspace.idle_timeout",
            "Citadels with the browser IDE enabled never sleep on idle; workspace.idle_timeout has no effect".into(),
        );
    }
    if p.host.read_only {
        finding(
            out,
            Severity::Warn,
            "workspace.persist",
            "host.read_only mounts /tmp as tmpfs; only the workspace directory survives a sleep"
                .into(),
        );
    }
}

/// Flags `[process]` identities (falling back to `host.user`) the supervisor
/// refuses or that collide with reserved uids.
pub(super) fn lint_governance_process(p: &Charter, out: &mut Vec<Finding>) {
    // The supervisor runs whenever either section is present.
    if p.process.is_none() && p.filesystem.is_none() {
        return;
    }
    let proc_ = p.process.clone().unwrap_or_default();
    let user = if proc_.run_as_user.is_empty() {
        if !proc_.run_as_group.is_empty() {
            finding(
                out,
                Severity::Warn,
                "process.run_as_group",
                "process.run_as_group is set without process.run_as_user; the agent's user falls back to host.user".into(),
            );
        }
        p.host.user.split(':').next().unwrap_or_default().to_owned()
    } else {
        proc_.run_as_user.clone()
    };
    if is_root_user(&user) {
        finding(
            out,
            Severity::Error,
            "process.run_as_user",
            "the agent would run as root (process.run_as_user and host.user are unset or root); the supervisor refuses to start — set process.run_as_user".into(),
        );
    }
    if p.network.strict_egress() && numeric_uid(&proc_.run_as_user) == Some(STRICT_PROXY_UID.into())
    {
        finding(
            out,
            Severity::Error,
            "process.run_as_user",
            format!(
                "uid {STRICT_PROXY_UID} is reserved for strict egress interception; choose a different uid"
            ),
        );
    }
}
