//! Turning a request and host facts into a plan: host checks, krun's
//! refusal and the Kubernetes plan.

use runebox_charter::KRUN_NO_EXEC;

use super::gvisor::plan_gvisor;
use super::kata::plan_kata;
use super::manifests::{merge_docker_runtime, runtime_class_document};
use super::{Check, CheckStatus, Engine, HostFacts, KvmAccess, Plan, Request, Step, VmRuntime};

/// Builds the plan for `req` on a host described by `facts`.
pub fn plan(req: &Request, facts: &HostFacts) -> Plan {
    let mut p = Plan {
        request: req.clone(),
        checks: Vec::new(),
        steps: Vec::new(),
        runtime_class: match req.engine {
            Engine::K8s => req.class().to_owned(),
            _ => req.runtime.engine_name().to_owned(),
        },
        root: facts.root,
    };
    match req.engine {
        Engine::K8s => plan_k8s(req, facts, &mut p),
        Engine::Docker | Engine::Podman => {
            host_checks(req, facts, &mut p.checks);
            match req.runtime {
                VmRuntime::Gvisor => plan_gvisor(req, facts, &mut p),
                VmRuntime::Kata | VmRuntime::KataFc => plan_kata(req, facts, &mut p),
                VmRuntime::Krun => refuse_krun(&mut p),
            }
        }
    }
    p
}

pub(super) fn check(
    out: &mut Vec<Check>,
    name: &str,
    status: CheckStatus,
    detail: impl Into<String>,
) {
    out.push(Check {
        name: name.to_owned(),
        status,
        detail: detail.into(),
    });
}

/// Checks for a local engine: OS, desktop engines, KVM and nesting.
fn host_checks(req: &Request, facts: &HostFacts, out: &mut Vec<Check>) {
    let engine = req.engine.as_str();
    if facts.os != "linux" {
        check(
            out,
            "os",
            CheckStatus::Fail,
            format!(
                "{} runs {engine} containers inside a Linux VM; install the runtime inside that VM or on a Linux host",
                facts.os
            ),
        );
    }
    let desktop = ["Docker Desktop", "OrbStack"]
        .into_iter()
        .find(|d| facts.engine_os.contains(d));
    if let Some(d) = desktop {
        let status = if req.runtime.needs_kvm() {
            CheckStatus::Fail
        } else {
            CheckStatus::Warn
        };
        check(
            out,
            "engine",
            status,
            format!(
                "{d} runs containers in its own VM without nested virtualisation; {} cannot be registered there{}",
                req.runtime.label(),
                if req.runtime.needs_kvm() {
                    " (nested VM runtimes are unavailable)"
                } else {
                    ""
                }
            ),
        );
    } else if !facts.engine_reachable {
        check(
            out,
            "engine",
            CheckStatus::Warn,
            format!("{engine} engine not reachable; registration cannot be verified"),
        );
    }
    if facts
        .registered
        .iter()
        .any(|r| r == req.runtime.engine_name())
    {
        check(
            out,
            "registered",
            CheckStatus::Ok,
            format!(
                "{engine} already lists runtime {:?}; the steps below are idempotent",
                req.runtime.engine_name()
            ),
        );
    }
    if !req.runtime.needs_kvm() {
        check(
            out,
            "kvm",
            CheckStatus::Ok,
            format!(
                "{} does not need /dev/kvm (systrap platform)",
                req.runtime.label()
            ),
        );
        return;
    }
    match facts.kvm {
        KvmAccess::Missing => check(
            out,
            "kvm",
            CheckStatus::Fail,
            if facts.virtualised {
                "/dev/kvm is missing and this host is itself a VM: enable nested virtualisation on the hypervisor (or use a bare-metal / nested-capable instance), then load kvm_intel or kvm_amd"
            } else {
                "/dev/kvm is missing: enable VT-x/AMD-V in firmware and load kvm_intel or kvm_amd (modprobe kvm_intel)"
            },
        ),
        KvmAccess::NoPermission => check(
            out,
            "kvm",
            CheckStatus::Warn,
            "/dev/kvm exists but this user cannot open it; a root engine is fine, rootless Podman needs the user in the kvm group (usermod -aG kvm $USER)",
        ),
        KvmAccess::Usable => check(out, "kvm", CheckStatus::Ok, "/dev/kvm is usable"),
    }
    if facts.virtualised {
        match facts.nested {
            Some(true) => check(
                out,
                "nested",
                CheckStatus::Ok,
                "this host is a VM with nested virtualisation enabled",
            ),
            Some(false) => check(
                out,
                "nested",
                CheckStatus::Warn,
                "this host is a VM and the kvm module reports nested=N; guests may fail to start",
            ),
            None => check(
                out,
                "nested",
                CheckStatus::Warn,
                "this host is a VM; nested virtualisation could not be confirmed",
            ),
        }
    }
}

pub(super) fn daemon_step(
    req: &Request,
    facts: &HostFacts,
    p: &mut Plan,
    name: &str,
    entry: serde_json::Value,
) {
    match merge_docker_runtime(facts.daemon_json.as_deref(), name, entry) {
        Ok(content) => p.steps.push(Step::WriteDaemonJson {
            path: req.daemon_json(),
            content,
        }),
        Err(e) => check(&mut p.checks, "daemon.json", CheckStatus::Fail, e),
    }
}

/// Refuses krun: the VM boots, but nothing can be executed in it.
fn refuse_krun(p: &mut Plan) {
    check(
        &mut p.checks,
        "exec",
        CheckStatus::Fail,
        format!("krun cannot run Rune Box sandboxes: {KRUN_NO_EXEC}"),
    );
}

fn plan_k8s(req: &Request, facts: &HostFacts, p: &mut Plan) {
    let class = req.class().to_owned();
    if req.runtime.needs_kvm() {
        check(
            &mut p.checks,
            "nodes",
            CheckStatus::Warn,
            "the nodes that run these pods need /dev/kvm (bare metal or nested virtualisation); this host is not checked",
        );
    }
    if req.runtime == VmRuntime::KataFc {
        check(
            &mut p.checks,
            "kata-fc-config",
            CheckStatus::Warn,
            "Kata 4.2.0 ships an invalid runtime-rs configuration-rs-fc.toml (dial_timeout_ms = 45000 without reconnect_timeout_ms fails validation); set dial_timeout_ms = 10 and reconnect_timeout_ms = 45000 on the nodes",
        );
    }
    if !facts.binaries.contains_key("kubectl") {
        check(
            &mut p.checks,
            "kubectl",
            CheckStatus::Warn,
            "kubectl not found in PATH; apply the manifest by hand",
        );
    }
    if facts.registered.iter().any(|r| r == &class) {
        check(
            &mut p.checks,
            "registered",
            CheckStatus::Ok,
            format!("RuntimeClass {class:?} already exists; apply updates it"),
        );
    }
    let node_setup = match req.runtime {
        VmRuntime::Gvisor => {
            "Install runsc and containerd-shim-runsc-v1 on each node and add to containerd's config:\n[plugins.\"io.containerd.grpc.v1.cri\".containerd.runtimes.runsc]\n  runtime_type = \"io.containerd.runsc.v1\"".to_owned()
        }
        VmRuntime::Kata | VmRuntime::KataFc => format!(
            "Install Kata on the nodes with kata-deploy (Kata Containers install docs); it registers\nthe containerd handler {:?} and labels nodes katacontainers.io/kata-runtime=true.{}",
            req.runtime.handler(),
            if req.runtime == VmRuntime::KataFc {
                "\nkata-fc also needs containerd's devmapper snapshotter on those nodes."
            } else {
                ""
            }
        ),
        VmRuntime::Krun => {
            refuse_krun(p);
            return;
        }
    };
    p.steps.push(Step::Manual { text: node_setup });
    p.steps.push(Step::ApplyRuntimeClass {
        manifest: runtime_class_document(req.runtime, &class),
    });
}
