//! Kata on Docker and Podman: the runtime type, the shim and the plan.

use std::path::PathBuf;

use super::planner::{check, daemon_step};
use super::{CheckStatus, Engine, HostFacts, Plan, Request, Step, VmRuntime};

fn kata_shim(facts: &HostFacts) -> Option<&PathBuf> {
    facts.binaries.get("containerd-shim-kata-v2")
}

/// The hypervisors a Kata install can be pointed at for Docker/Podman.
pub const KATA_HYPERVISORS: &[&str] = &["qemu", "clh"];

/// The containerd runtime type Docker is given for Kata with `hypervisor`
/// (`io.containerd.kata.v2` when empty).
pub fn kata_runtime_type(hypervisor: &str) -> String {
    if hypervisor.is_empty() {
        "io.containerd.kata.v2".to_owned()
    } else {
        format!("io.containerd.kata-{hypervisor}.v2")
    }
}

/// The shim binary containerd looks up for [`kata_runtime_type`].
pub fn kata_shim_name(hypervisor: &str) -> String {
    if hypervisor.is_empty() {
        "containerd-shim-kata-v2".to_owned()
    } else {
        format!("containerd-shim-kata-{hypervisor}-v2")
    }
}

pub(super) fn plan_kata(req: &Request, facts: &HostFacts, p: &mut Plan) {
    if req.runtime == VmRuntime::KataFc {
        // Observed on a KVM host with Kata 4.2.0 under Docker: "share fs is
        // unavailable" (no virtio-fs/9p) and, with a network, "add net
        // device: After 500 attempts" (no hot-plug).
        check(
            &mut p.checks,
            "engine",
            CheckStatus::Fail,
            format!(
                "Kata with Firecracker cannot run under {}: Firecracker has no shared filesystem and no device hot-plug, so it needs containerd with the devmapper snapshotter (use --engine k8s) or a native Firecracker driver; use kata (qemu or clh) or krun with this engine",
                req.engine.as_str()
            ),
        );
        return;
    }
    let hv = req.hypervisor.trim().to_ascii_lowercase();
    if !hv.is_empty() && !KATA_HYPERVISORS.contains(&hv.as_str()) {
        check(
            &mut p.checks,
            "hypervisor",
            CheckStatus::Fail,
            format!("unknown Kata hypervisor {hv:?}: expected one of {KATA_HYPERVISORS:?}"),
        );
        return;
    }
    p.steps.push(Step::Manual {
        text: "Install Kata Containers (distribution-specific, not automated here): the static release\nbundle in /opt/kata or your distribution's packages, see https://github.com/kata-containers/kata-containers/tree/main/docs/install".to_owned(),
    });
    let shim = kata_shim(facts);
    let legacy = facts.binaries.get("kata-runtime");
    if shim.is_none() && legacy.is_none() {
        check(
            &mut p.checks,
            "kata",
            CheckStatus::Fail,
            "Kata not found (looked for containerd-shim-kata-v2, including /opt/kata/runtime-rs/bin, and kata-runtime); install it first, then re-run",
        );
    }
    // Kata 4's runtime-rs shim ignores its own name when picking the
    // hypervisor: it loads the first runtime-rs/configuration.toml it finds.
    check(
        &mut p.checks,
        "hypervisor-config",
        CheckStatus::Warn,
        "Kata's runtime-rs shim chooses the hypervisor from runtime-rs/configuration.toml (first of /etc/kata-containers, /usr/share/defaults/kata-containers, /opt/kata/share/defaults/kata-containers), not from the runtime name; the sandbox's evidence records the hypervisor that really ran",
    );
    if !hv.is_empty() {
        p.steps.push(Step::Manual {
            text: format!(
                "Point /etc/kata-containers/runtime-rs/configuration.toml at the {hv} configuration shipped in\n/opt/kata/share/defaults/kata-containers/runtime-rs/ (a symlink); KATA_CONF_FILE is only honoured for those same paths."
            ),
        });
    }
    match (req.engine, shim, legacy) {
        (Engine::Docker, Some(shim), _) => {
            // Docker runs containerd shims by runtime type: no daemon.json
            // change, only the shim on dockerd's PATH.
            let link = req.bin_dir().join(kata_shim_name(&hv));
            p.runtime_class = kata_runtime_type(&hv);
            if shim != &link {
                p.steps.push(Step::Link {
                    target: shim.clone(),
                    link,
                });
            }
        }
        (Engine::Docker, None, Some(path)) => {
            // A legacy kata-runtime is an OCI runtime registered by path.
            let entry = serde_json::json!({ "path": path.to_string_lossy() });
            daemon_step(req, facts, p, "kata", entry);
        }
        (Engine::Docker, None, None) => {
            p.runtime_class = kata_runtime_type(&hv);
        }
        _ => {
            check(
                &mut p.checks,
                "podman",
                CheckStatus::Warn,
                "Podman drives OCI runtimes directly and needs a kata-runtime compatible binary; containerd-based Kata support is limited",
            );
            p.steps.push(Step::Manual {
                text: "Register the binary under [engine.runtimes] in containers.conf, e.g.\nkata = [\"/usr/bin/kata-runtime\"]\nthen run with --runtime kata.".to_owned(),
            });
        }
    }
}
