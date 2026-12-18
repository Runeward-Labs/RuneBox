//! Probing the host for [`HostFacts`].

use std::path::Path;
use std::process::Stdio;

use tokio::process::Command;

use super::{DOCKER_DAEMON_JSON, Engine, HostFacts, KATA_CONFIG_DIRS, KvmAccess, PROBE_TIMEOUT};

/// Gathers [`HostFacts`] for `engine` on this machine. Every probe is
/// bounded and best-effort; missing tools leave fields empty.
pub async fn probe_host(engine: Engine) -> HostFacts {
    let mut f = HostFacts {
        os: std::env::consts::OS.to_owned(),
        arch: std::env::consts::ARCH.to_owned(),
        ..HostFacts::default()
    };
    f.root = run_capture("id", &["-u"])
        .await
        .is_some_and(|s| s.trim() == "0");
    f.kvm = kvm_access(Path::new("/dev/kvm"));
    f.virtualised = std::fs::read_to_string("/proc/cpuinfo").is_ok_and(|c| {
        c.lines()
            .any(|l| l.starts_with("flags") && l.split_whitespace().any(|w| w == "hypervisor"))
    });
    f.nested = ["kvm_intel", "kvm_amd"].iter().find_map(|m| {
        std::fs::read_to_string(format!("/sys/module/{m}/parameters/nested"))
            .ok()
            .map(|v| matches!(v.trim(), "Y" | "y" | "1"))
    });
    for name in [
        "runsc",
        "containerd-shim-runsc-v1",
        "containerd-shim-kata-v2",
        "kata-runtime",
        "krun",
        "kubectl",
    ] {
        let found = crate::factory::look_path(name).or_else(|| {
            [
                "/usr/bin",
                "/usr/local/bin",
                "/opt/kata/runtime-rs/bin",
                "/opt/kata/bin",
            ]
            .iter()
            .map(|d| Path::new(d).join(name))
            .find(|p| p.is_file())
        });
        if let Some(p) = found {
            f.binaries.insert(name.to_owned(), p);
        }
    }
    for (key, file) in [
        ("fc", "configuration-fc.toml"),
        ("qemu", "configuration-qemu.toml"),
        ("clh", "configuration-clh.toml"),
    ] {
        if let Some(p) = KATA_CONFIG_DIRS
            .iter()
            .map(|d| Path::new(d).join(file))
            .find(|p| p.is_file())
        {
            f.kata_configs.insert(key.to_owned(), p);
        }
    }
    match engine {
        Engine::Docker => {
            if let Some(out) = run_capture(
                "docker",
                &[
                    "info",
                    "--format",
                    "{{.OperatingSystem}}|{{json .Runtimes}}",
                ],
            )
            .await
            {
                f.engine_reachable = true;
                let (os, runtimes) = out.trim().split_once('|').unwrap_or((out.trim(), "{}"));
                f.engine_os = os.to_owned();
                if let Ok(serde_json::Value::Object(m)) = serde_json::from_str(runtimes) {
                    f.registered = m.keys().cloned().collect();
                }
            }
            f.daemon_json = std::fs::read_to_string(DOCKER_DAEMON_JSON).ok();
        }
        Engine::Podman => {
            if let Some(out) = run_capture(
                "podman",
                &["info", "--format", "{{.Host.Distribution.Distribution}}"],
            )
            .await
            {
                f.engine_reachable = true;
                f.engine_os = out.trim().to_owned();
            }
        }
        Engine::K8s => {
            if let Some(out) = run_capture("kubectl", &["get", "runtimeclass", "-o", "name"]).await
            {
                f.engine_reachable = true;
                f.registered = out
                    .lines()
                    .map(|l| l.trim())
                    .filter(|l| !l.is_empty())
                    .map(|l| l.rsplit('/').next().unwrap_or(l).to_owned())
                    .collect();
            }
        }
    }
    f
}

fn kvm_access(dev: &Path) -> KvmAccess {
    if !dev.exists() {
        return KvmAccess::Missing;
    }
    match std::fs::OpenOptions::new().read(true).write(true).open(dev) {
        Ok(_) => KvmAccess::Usable,
        Err(_) => KvmAccess::NoPermission,
    }
}

/// Runs a command with a short timeout and returns stdout on success.
async fn run_capture(bin: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .output();
    match tokio::time::timeout(PROBE_TIMEOUT, out).await {
        Ok(Ok(o)) if o.status.success() => Some(String::from_utf8_lossy(&o.stdout).into_owned()),
        _ => None,
    }
}
