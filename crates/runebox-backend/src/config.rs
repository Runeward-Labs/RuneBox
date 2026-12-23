//! Operator configuration read from `RUNEBOX_*` environment variables.
//!
//! The Go implementation reads these variables at the point of use. Here they
//! are captured once into a [`BackendConfig`] when a backend is built, which
//! keeps backends deterministic and lets tests inject values without mutating
//! the process environment.

use std::collections::BTreeMap;

/// Selects `docker` or `podman` (auto-detected when unset).
pub const CONTAINER_RUNTIME_ENV: &str = "RUNEBOX_CONTAINER_RUNTIME";
/// Default CPU cap (float cores; `0`/`off`/`none` disables).
pub const SANDBOX_CPUS_ENV: &str = "RUNEBOX_SANDBOX_CPUS";
/// Default memory cap (bytes or k/m/g/t suffix; `0`/`off`/`none` disables).
pub const SANDBOX_MEMORY_ENV: &str = "RUNEBOX_SANDBOX_MEMORY";
/// Default process cap (`0`/`off`/`none` disables).
pub const SANDBOX_PIDS_ENV: &str = "RUNEBOX_SANDBOX_PIDS";
/// Default disk cap: ephemeral storage on Kubernetes, `--storage-opt size`
/// on Docker/Podman (bytes or k/m/g/t suffix; `0`/`off`/`none` disables).
pub const SANDBOX_DISK_ENV: &str = "RUNEBOX_SANDBOX_DISK";
/// Most Citadels one backend runs at once (`0`/`off`/`none` disables).
pub const MAX_CITADELS_ENV: &str = "RUNEBOX_MAX_CITADELS";
/// Egress sidecar image.
pub const EGRESS_IMAGE_ENV: &str = "RUNEBOX_EGRESS_IMAGE";
/// Kubernetes pull policy for the egress sidecar (Always|Never|IfNotPresent).
pub const EGRESS_PULL_POLICY_ENV: &str = "RUNEBOX_EGRESS_PULL_POLICY";
/// DNS resolvers pinned inside the strict egress sidecar.
pub const DNS_RESOLVERS_ENV: &str = "RUNEBOX_DNS_RESOLVERS";
/// kubeconfig context to use.
pub const KUBE_CONTEXT_ENV: &str = "RUNEBOX_KUBE_CONTEXT";
/// Namespace for sandbox pods (default `runebox`).
pub const K8S_NAMESPACE_ENV: &str = "RUNEBOX_K8S_NAMESPACE";
/// The NetworkPolicy for Citadel pods: unset or `public` (default) denies
/// ingress and allows only DNS and public addresses out; `dns-only` (or a
/// legacy truthy value) allows only DNS; `off`/`0`/`false`/`no` installs
/// none.
pub const K8S_NETWORK_POLICY_ENV: &str = "RUNEBOX_K8S_NETWORK_POLICY";
/// Pod Security Admission enforce level of the managed namespace
/// (restricted|baseline|privileged; default restricted). Charters that need
/// more are refused before their Pod is created, with the reason.
pub const K8S_PSA_ENFORCE_ENV: &str = "RUNEBOX_K8S_PSA_ENFORCE";
/// A StorageClass whose CSI driver hands volumes to Kata as direct-assigned
/// block devices and keeps each disk until its volume is deleted (Kata's
/// csi-kata-directvolume 4.2.0 deletes it on unstage). Persistent
/// workspaces of runtimes that cannot share a filesystem into the guest
/// (Kata with Firecracker) use it, so they are a real disk instead of a
/// guest tmpfs.
pub const K8S_DIRECT_VOLUME_CLASS_ENV: &str = "RUNEBOX_K8S_DIRECT_VOLUME_CLASS";
/// Colon-separated allowlist of roots `copy_from` must live under.
pub const COPY_FROM_ROOTS_ENV: &str = "RUNEBOX_COPY_FROM_ROOTS";
/// Refuses absolute `[[file]]` projection targets when truthy.
pub const CONFINE_FILES_ENV: &str = "RUNEBOX_CONFINE_FILES";
/// `off` (or `0`/`false`/`no`) skips the in-sandbox isolation probe and
/// trusts runtime names; the evidence records `probe:disabled`.
pub const ISOLATION_PROBE_ENV: &str = "RUNEBOX_ISOLATION_PROBE";
/// Memory a VM runtime adds on top of the sandbox's memory limit when it
/// sizes the guest (bytes or k/m/g/t suffix; `0`/`off`/`none` = none).
/// Kata sizes a guest as its configured default memory plus the limit.
pub const VM_OVERHEAD_MEMORY_ENV: &str = "RUNEBOX_VM_OVERHEAD_MEMORY";
/// vCPUs a VM runtime adds on top of the sandbox's CPU limit (float cores;
/// `0`/`off`/`none` = none).
pub const VM_OVERHEAD_CPUS_ENV: &str = "RUNEBOX_VM_OVERHEAD_CPUS";
/// State and image cache of the native microVM backend (`host.type =
/// "microvm"`); default `~/.runebox/microvm`.
pub const MICROVM_DIR_ENV: &str = "RUNEBOX_MICROVM_DIR";
/// The microVM monitor a Charter without `host.runtime` gets
/// (`firecracker` or `libkrun`; Firecracker on Linux, libkrun elsewhere).
pub const MICROVM_VMM_ENV: &str = "RUNEBOX_MICROVM_VMM";
/// The static `runebox-vmagent` binary booted as the guest's PID 1.
pub const MICROVM_AGENT_ENV: &str = "RUNEBOX_MICROVM_AGENT";
/// The guest kernel (uncompressed `vmlinux`) Firecracker boots.
pub const MICROVM_KERNEL_ENV: &str = "RUNEBOX_MICROVM_KERNEL";
/// The `firecracker` binary (default: `firecracker` on `PATH`).
pub const FIRECRACKER_BIN_ENV: &str = "RUNEBOX_FIRECRACKER_BIN";
/// The `runebox-krun` helper (default: `runebox-krun` on `PATH`).
pub const KRUN_HELPER_ENV: &str = "RUNEBOX_KRUN_HELPER";
/// The libkrun library the helper loads (default `libkrun.so.1`, or
/// `libkrun.1.dylib` on macOS).
pub const LIBKRUN_ENV: &str = "RUNEBOX_LIBKRUN";
/// Size of a new persistent workspace disk (k/m/g/t suffix; default 8g).
pub const MICROVM_DISK_SIZE_ENV: &str = "RUNEBOX_MICROVM_DISK_SIZE";
/// The `mkfs.ext4` used to build image and workspace disks (default:
/// found on `PATH`, `/sbin` or `/usr/sbin`); `debugfs` is taken from the
/// same directory.
pub const MICROVM_MKFS_ENV: &str = "RUNEBOX_MICROVM_MKFS";

const ALL_ENV: &[&str] = &[
    CONTAINER_RUNTIME_ENV,
    SANDBOX_CPUS_ENV,
    SANDBOX_MEMORY_ENV,
    SANDBOX_PIDS_ENV,
    SANDBOX_DISK_ENV,
    MAX_CITADELS_ENV,
    EGRESS_IMAGE_ENV,
    EGRESS_PULL_POLICY_ENV,
    DNS_RESOLVERS_ENV,
    KUBE_CONTEXT_ENV,
    K8S_NAMESPACE_ENV,
    K8S_NETWORK_POLICY_ENV,
    K8S_PSA_ENFORCE_ENV,
    K8S_DIRECT_VOLUME_CLASS_ENV,
    COPY_FROM_ROOTS_ENV,
    CONFINE_FILES_ENV,
    ISOLATION_PROBE_ENV,
    VM_OVERHEAD_MEMORY_ENV,
    VM_OVERHEAD_CPUS_ENV,
    MICROVM_DIR_ENV,
    MICROVM_VMM_ENV,
    MICROVM_AGENT_ENV,
    MICROVM_KERNEL_ENV,
    FIRECRACKER_BIN_ENV,
    KRUN_HELPER_ENV,
    LIBKRUN_ENV,
    MICROVM_DISK_SIZE_ENV,
    MICROVM_MKFS_ENV,
];

/// The image used when neither the Charter nor the operator picks one,
/// pinned by digest.
pub const DEFAULT_IMAGE: &str =
    "debian:stable-slim@sha256:fbfb4059d2127120aa05b6e6064523d2102552f0cf0026ddf0701c12f1f8f3e0";
/// The egress sidecar image used when `RUNEBOX_EGRESS_IMAGE` is unset: the
/// published image of this release, so a deny Citadel works without a local
/// build. Release builds pin it by digest (`build.rs`).
pub const DEFAULT_EGRESS_IMAGE: &str = env!("RUNEBOX_DEFAULT_EGRESS_IMAGE");
/// The Kubernetes namespace used when `RUNEBOX_K8S_NAMESPACE` is unset.
pub const DEFAULT_K8S_NAMESPACE: &str = "runebox";

/// Secure-by-default memory ceiling for a sandbox (4 GiB).
pub const FALLBACK_MEMORY_BYTES: i64 = 4 << 30;
/// Secure-by-default CPU ceiling for a sandbox (2 cores, in nano-CPUs).
pub const FALLBACK_NANO_CPUS: i64 = 2_000_000_000;
/// Secure-by-default process ceiling for a sandbox.
pub const FALLBACK_PIDS_LIMIT: i64 = 1024;
/// Default disk ceiling for a sandbox (10 GiB).
pub const FALLBACK_DISK_BYTES: i64 = 10 << 30;
/// Default ceiling on Citadels per backend (per namespace on Kubernetes).
pub const FALLBACK_MAX_CITADELS: i64 = 50;
/// VM overhead memory when `RUNEBOX_VM_OVERHEAD_MEMORY` is unset: Kata's
/// shipped `default_memory` (2048 MiB).
pub const FALLBACK_VM_OVERHEAD_MEMORY_BYTES: i64 = 2048 << 20;
/// VM overhead CPUs when `RUNEBOX_VM_OVERHEAD_CPUS` is unset: Kata's
/// shipped `default_vcpus` (1), in nano-CPUs.
pub const FALLBACK_VM_OVERHEAD_NANO_CPUS: i64 = 1_000_000_000;

/// A snapshot of the `RUNEBOX_*` variables the backends honour.
///
/// Values are stored raw (as the operator wrote them); accessor methods apply
/// the same defaulting and parsing rules as the Go implementation.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackendConfig {
    vars: BTreeMap<String, String>,
}

impl BackendConfig {
    /// Reads the configuration from the process environment.
    pub fn from_env() -> Self {
        Self::from_lookup(|k| std::env::var(k).ok())
    }

    /// Builds a configuration from an arbitrary lookup (tests, embedding).
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Self {
        let vars = ALL_ENV
            .iter()
            .filter_map(|k| lookup(k).map(|v| ((*k).to_owned(), v)))
            .collect();
        Self { vars }
    }

    /// Builds a configuration from `(name, value)` pairs.
    pub fn from_pairs<'a>(pairs: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        let vars = pairs
            .into_iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        Self { vars }
    }

    /// Returns a copy with `name` set to `value`.
    pub fn with(mut self, name: &str, value: &str) -> Self {
        self.vars.insert(name.to_owned(), value.to_owned());
        self
    }

    /// The raw value of `name`, or `""` when unset.
    pub fn raw(&self, name: &str) -> &str {
        self.vars.get(name).map(String::as_str).unwrap_or("")
    }

    /// `RUNEBOX_CONTAINER_RUNTIME`, trimmed and lowercased.
    pub fn container_runtime(&self) -> String {
        self.raw(CONTAINER_RUNTIME_ENV).trim().to_lowercase()
    }

    /// The default memory cap in bytes (0 = uncapped).
    pub fn default_memory_bytes(&self) -> i64 {
        limit_from_env(
            self.raw(SANDBOX_MEMORY_ENV),
            FALLBACK_MEMORY_BYTES,
            parse_size,
        )
    }

    /// The default CPU cap in nano-CPUs (0 = uncapped).
    pub fn default_nano_cpus(&self) -> i64 {
        limit_from_env(self.raw(SANDBOX_CPUS_ENV), FALLBACK_NANO_CPUS, parse_cpus)
    }

    /// The memory cap a sandbox runs with: its own, else the default
    /// (0 = uncapped).
    pub fn sandbox_memory_bytes(&self, requested: i64) -> i64 {
        match requested {
            0 => self.default_memory_bytes(),
            m => m,
        }
    }

    /// The CPU cap a sandbox runs with, in nano-CPUs: its own, else the
    /// default (0 = uncapped).
    pub fn sandbox_nano_cpus(&self, requested: i64) -> i64 {
        match requested {
            0 => self.default_nano_cpus(),
            n => n,
        }
    }

    /// The memory a VM runtime adds to the sandbox's limit, in bytes.
    pub fn vm_overhead_memory_bytes(&self) -> i64 {
        limit_from_env(
            self.raw(VM_OVERHEAD_MEMORY_ENV),
            FALLBACK_VM_OVERHEAD_MEMORY_BYTES,
            parse_size,
        )
    }

    /// The CPUs a VM runtime adds to the sandbox's limit, in nano-CPUs.
    pub fn vm_overhead_nano_cpus(&self) -> i64 {
        limit_from_env(
            self.raw(VM_OVERHEAD_CPUS_ENV),
            FALLBACK_VM_OVERHEAD_NANO_CPUS,
            parse_cpus,
        )
    }

    /// The default process cap (0 = uncapped).
    pub fn default_pids_limit(&self) -> i64 {
        limit_from_env(
            self.raw(SANDBOX_PIDS_ENV),
            FALLBACK_PIDS_LIMIT,
            |s| match s.parse::<i64>() {
                Ok(n) if n >= 0 => Some(n),
                _ => None,
            },
        )
    }

    /// The disk cap in bytes (0 = uncapped).
    pub fn sandbox_disk_bytes(&self) -> i64 {
        limit_from_env(self.raw(SANDBOX_DISK_ENV), FALLBACK_DISK_BYTES, parse_size)
    }

    /// Whether the operator set the disk cap explicitly (Docker applies a
    /// default only on storage drivers known to support it).
    pub fn sandbox_disk_explicit(&self) -> bool {
        !self.raw(SANDBOX_DISK_ENV).trim().is_empty()
    }

    /// The most Citadels a backend runs at once (0 = no limit).
    pub fn max_citadels(&self) -> i64 {
        limit_from_env(
            self.raw(MAX_CITADELS_ENV),
            FALLBACK_MAX_CITADELS,
            |s| match s.parse::<i64>() {
                Ok(n) if n >= 0 => Some(n),
                _ => None,
            },
        )
    }

    /// The egress sidecar image.
    pub fn egress_image(&self) -> String {
        non_empty(self.raw(EGRESS_IMAGE_ENV), DEFAULT_EGRESS_IMAGE)
    }

    /// The Kubernetes pull policy for the egress sidecar.
    pub fn egress_pull_policy(&self) -> &'static str {
        match self.raw(EGRESS_PULL_POLICY_ENV) {
            "Always" => "Always",
            "Never" => "Never",
            _ => "IfNotPresent",
        }
    }

    /// The trimmed DNS resolver pin list (may be empty).
    pub fn dns_resolvers(&self) -> String {
        self.raw(DNS_RESOLVERS_ENV).trim().to_owned()
    }

    /// The kubeconfig context override, if any.
    pub fn kube_context(&self) -> Option<String> {
        let v = self.raw(KUBE_CONTEXT_ENV);
        (!v.is_empty()).then(|| v.to_owned())
    }

    /// The namespace sandbox pods live in.
    pub fn k8s_namespace(&self) -> String {
        non_empty(self.raw(K8S_NAMESPACE_ENV), DEFAULT_K8S_NAMESPACE)
    }

    /// Whether a NetworkPolicy is installed for Citadel pods.
    pub fn k8s_network_policy(&self) -> bool {
        self.k8s_network_policy_mode() != NetworkPolicyMode::Off
    }

    /// Which NetworkPolicy Citadel pods get (see [`K8S_NETWORK_POLICY_ENV`]).
    pub fn k8s_network_policy_mode(&self) -> NetworkPolicyMode {
        let raw = self.raw(K8S_NETWORK_POLICY_ENV);
        match raw.trim().to_lowercase().as_str() {
            "" | "public" => NetworkPolicyMode::PublicEgress,
            "dns-only" => NetworkPolicyMode::DnsOnly,
            "0" | "false" | "no" | "off" | "none" => NetworkPolicyMode::Off,
            // Before it was on by default, a truthy value meant DNS only.
            _ if env_truthy(raw) => NetworkPolicyMode::DnsOnly,
            // Unknown values keep the default.
            _ => NetworkPolicyMode::PublicEgress,
        }
    }

    /// The Pod Security Admission enforce level (default `restricted`).
    pub fn psa_enforce_level(&self) -> &'static str {
        match self.raw(K8S_PSA_ENFORCE_ENV) {
            "baseline" => "baseline",
            "privileged" => "privileged",
            _ => "restricted",
        }
    }

    /// The direct-volume StorageClass for workspaces of runtimes without a
    /// shared filesystem, if the operator configured one.
    pub fn k8s_direct_volume_class(&self) -> Option<&str> {
        Some(self.raw(K8S_DIRECT_VOLUME_CLASS_ENV).trim()).filter(|c| !c.is_empty())
    }

    /// The trimmed `copy_from` root allowlist (empty = unrestricted).
    pub fn copy_from_roots(&self) -> &str {
        self.raw(COPY_FROM_ROOTS_ENV).trim()
    }

    /// Whether absolute `[[file]]` projections are refused.
    pub fn confine_files(&self) -> bool {
        env_truthy(self.raw(CONFINE_FILES_ENV))
    }

    /// Whether backends probe new sandboxes for isolation evidence (on
    /// unless `RUNEBOX_ISOLATION_PROBE` is `off`, `0`, `false` or `no`).
    pub fn isolation_probe(&self) -> bool {
        !matches!(
            self.raw(ISOLATION_PROBE_ENV)
                .trim()
                .to_ascii_lowercase()
                .as_str(),
            "off" | "0" | "false" | "no"
        )
    }
}

/// The NetworkPolicy installed for Citadel pods on Kubernetes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkPolicyMode {
    /// None.
    Off,
    /// No ingress; egress to DNS only.
    DnsOnly,
    /// No ingress; egress to DNS and public (non-private, non-link-local)
    /// addresses. The egress proxy or strict rules inside the pod still
    /// decide which hosts are reached.
    PublicEgress,
}

fn non_empty(v: &str, fallback: &str) -> String {
    if v.is_empty() { fallback } else { v }.to_owned()
}

/// Reports whether an env value should be treated as "on".
pub fn env_truthy(v: &str) -> bool {
    matches!(
        v.trim().to_lowercase().as_str(),
        "1" | "true" | "yes" | "on"
    )
}

/// Resolves a resource limit: `fallback` when unset, 0 (disabled) for
/// `0`/`off`/`none`, otherwise the parsed value; an unparseable value keeps
/// the fallback.
pub fn limit_from_env(raw: &str, fallback: i64, parse: impl Fn(&str) -> Option<i64>) -> i64 {
    let v = raw.trim();
    match v.to_lowercase().as_str() {
        "" => return fallback,
        "0" | "off" | "none" => return 0,
        _ => {}
    }
    parse(v).unwrap_or(fallback)
}

/// Parses float cores into nano-CPUs.
fn parse_cpus(s: &str) -> Option<i64> {
    match s.parse::<f64>() {
        Ok(f) if f >= 0.0 && f.is_finite() => Some((f * 1e9) as i64),
        _ => None,
    }
}

/// Parses a byte size with an optional base-2 k/m/g/t suffix (case
/// insensitive); a bare number is bytes.
pub fn parse_size(s: &str) -> Option<i64> {
    let s = s.trim();
    let last = s.chars().last()?;
    let (mult, num): (i64, &str) = match last {
        'k' | 'K' => (1 << 10, &s[..s.len() - 1]),
        'm' | 'M' => (1 << 20, &s[..s.len() - 1]),
        'g' | 'G' => (1 << 30, &s[..s.len() - 1]),
        't' | 'T' => (1 << 40, &s[..s.len() - 1]),
        _ => (1, s),
    };
    let n: i64 = num.trim().parse().ok()?;
    if n < 0 {
        return None;
    }
    n.checked_mul(mult)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_size_suffixes() {
        assert_eq!(parse_size("512"), Some(512));
        assert_eq!(parse_size("1k"), Some(1024));
        assert_eq!(parse_size("512m"), Some(512 << 20));
        assert_eq!(parse_size("2G"), Some(2 << 30));
        assert_eq!(parse_size(" 1t "), Some(1 << 40));
        assert_eq!(parse_size(""), None);
        assert_eq!(parse_size("-1"), None);
        assert_eq!(parse_size("lots"), None);
        assert_eq!(parse_size("1.5g"), None);
    }

    #[test]
    fn resource_defaults() {
        let c = BackendConfig::default();
        assert_eq!(c.default_memory_bytes(), 4 << 30);
        assert_eq!(c.default_nano_cpus(), 2_000_000_000);
        assert_eq!(c.default_pids_limit(), 1024);

        let off = BackendConfig::from_pairs([
            (SANDBOX_MEMORY_ENV, "off"),
            (SANDBOX_CPUS_ENV, "0"),
            (SANDBOX_PIDS_ENV, "NONE"),
        ]);
        assert_eq!(off.default_memory_bytes(), 0);
        assert_eq!(off.default_nano_cpus(), 0);
        assert_eq!(off.default_pids_limit(), 0);

        let set = BackendConfig::from_pairs([
            (SANDBOX_MEMORY_ENV, "1g"),
            (SANDBOX_CPUS_ENV, "0.5"),
            (SANDBOX_PIDS_ENV, "256"),
        ]);
        assert_eq!(set.default_memory_bytes(), 1 << 30);
        assert_eq!(set.default_nano_cpus(), 500_000_000);
        assert_eq!(set.default_pids_limit(), 256);

        let bad = BackendConfig::from_pairs([
            (SANDBOX_MEMORY_ENV, "lots"),
            (SANDBOX_CPUS_ENV, "-1"),
            (SANDBOX_PIDS_ENV, "-3"),
        ]);
        assert_eq!(bad.default_memory_bytes(), 4 << 30);
        assert_eq!(bad.default_nano_cpus(), 2_000_000_000);
        assert_eq!(bad.default_pids_limit(), 1024);
    }

    #[test]
    fn vm_overhead_and_sandbox_limits() {
        let c = BackendConfig::default();
        assert_eq!(c.vm_overhead_memory_bytes(), 2048 << 20);
        assert_eq!(c.vm_overhead_nano_cpus(), 1_000_000_000);
        assert_eq!(c.sandbox_memory_bytes(0), 4 << 30);
        assert_eq!(c.sandbox_memory_bytes(512 << 20), 512 << 20);
        assert_eq!(c.sandbox_nano_cpus(0), 2_000_000_000);
        assert_eq!(c.sandbox_nano_cpus(500_000_000), 500_000_000);
        let c = BackendConfig::from_pairs([
            (VM_OVERHEAD_MEMORY_ENV, "256m"),
            (VM_OVERHEAD_CPUS_ENV, "0.5"),
        ]);
        assert_eq!(c.vm_overhead_memory_bytes(), 256 << 20);
        assert_eq!(c.vm_overhead_nano_cpus(), 500_000_000);
        let c = BackendConfig::from_pairs([
            (VM_OVERHEAD_MEMORY_ENV, "off"),
            (VM_OVERHEAD_CPUS_ENV, "0"),
        ]);
        assert_eq!(c.vm_overhead_memory_bytes(), 0);
        assert_eq!(c.vm_overhead_nano_cpus(), 0);
        let c =
            BackendConfig::from_lookup(|k| (k == VM_OVERHEAD_MEMORY_ENV).then(|| "1g".to_owned()));
        assert_eq!(c.vm_overhead_memory_bytes(), 1 << 30);
    }

    #[test]
    fn isolation_probe_toggle() {
        assert!(BackendConfig::default().isolation_probe());
        for v in ["off", "OFF", "0", "false", "no"] {
            let c = BackendConfig::from_pairs([(ISOLATION_PROBE_ENV, v)]);
            assert!(!c.isolation_probe(), "{v}");
        }
        let c = BackendConfig::from_pairs([(ISOLATION_PROBE_ENV, "on")]);
        assert!(c.isolation_probe());
    }

    #[test]
    fn k8s_settings() {
        let c = BackendConfig::default();
        assert_eq!(c.k8s_namespace(), "runebox");
        assert_eq!(c.psa_enforce_level(), "restricted");
        assert_eq!(c.egress_pull_policy(), "IfNotPresent");
        assert_eq!(c.egress_image(), DEFAULT_EGRESS_IMAGE);
        assert!(DEFAULT_EGRESS_IMAGE.starts_with("ghcr.io/runeward-labs/runebox-egress:v"));
        assert!(c.k8s_network_policy());
        assert_eq!(c.k8s_network_policy_mode(), NetworkPolicyMode::PublicEgress);
        assert!(c.kube_context().is_none());

        let c = BackendConfig::from_pairs([
            (K8S_NAMESPACE_ENV, "sbx"),
            (K8S_PSA_ENFORCE_ENV, "privileged"),
            (EGRESS_PULL_POLICY_ENV, "Never"),
            (K8S_NETWORK_POLICY_ENV, " Yes "),
            (KUBE_CONTEXT_ENV, "kind"),
        ]);
        assert_eq!(c.k8s_namespace(), "sbx");
        assert_eq!(c.psa_enforce_level(), "privileged");
        assert_eq!(c.egress_pull_policy(), "Never");
        assert_eq!(c.k8s_network_policy_mode(), NetworkPolicyMode::DnsOnly);
        assert_eq!(c.kube_context().as_deref(), Some("kind"));
        // Pull policy and PSA level are case-sensitive, as in Go.
        let c = BackendConfig::from_pairs([
            (EGRESS_PULL_POLICY_ENV, "never"),
            (K8S_PSA_ENFORCE_ENV, "Baseline"),
        ]);
        assert_eq!(c.egress_pull_policy(), "IfNotPresent");
        assert_eq!(c.psa_enforce_level(), "restricted");
    }

    #[test]
    fn network_policy_modes() {
        let mode = |v: &str| {
            BackendConfig::from_pairs([(K8S_NETWORK_POLICY_ENV, v)]).k8s_network_policy_mode()
        };
        for v in ["", " ", "public", "PUBLIC", "bogus"] {
            assert_eq!(mode(v), NetworkPolicyMode::PublicEgress, "{v:?}");
        }
        for v in ["dns-only", "1", "true", "yes", "on"] {
            assert_eq!(mode(v), NetworkPolicyMode::DnsOnly, "{v:?}");
        }
        for v in ["off", "0", "false", "No", "none"] {
            assert_eq!(mode(v), NetworkPolicyMode::Off, "{v:?}");
            let c = BackendConfig::from_pairs([(K8S_NETWORK_POLICY_ENV, v)]);
            assert!(!c.k8s_network_policy());
        }
    }

    #[test]
    fn quota_defaults() {
        let c = BackendConfig::default();
        assert_eq!(c.sandbox_disk_bytes(), 10 << 30);
        assert!(!c.sandbox_disk_explicit());
        assert_eq!(c.max_citadels(), 50);
        let c = BackendConfig::from_pairs([(SANDBOX_DISK_ENV, "2g"), (MAX_CITADELS_ENV, "7")]);
        assert_eq!(c.sandbox_disk_bytes(), 2 << 30);
        assert!(c.sandbox_disk_explicit());
        assert_eq!(c.max_citadels(), 7);
        let c = BackendConfig::from_pairs([(SANDBOX_DISK_ENV, "off"), (MAX_CITADELS_ENV, "0")]);
        assert_eq!(c.sandbox_disk_bytes(), 0);
        assert_eq!(c.max_citadels(), 0);
        let c = BackendConfig::from_pairs([(SANDBOX_DISK_ENV, "lots"), (MAX_CITADELS_ENV, "-2")]);
        assert_eq!(c.sandbox_disk_bytes(), 10 << 30);
        assert_eq!(c.max_citadels(), 50);
    }

    #[test]
    fn default_image_is_pinned() {
        let (_, digest) = DEFAULT_IMAGE.rsplit_once("@sha256:").expect("digest");
        assert_eq!(digest.len(), 64);
        assert!(digest.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn direct_volume_class() {
        assert_eq!(BackendConfig::default().k8s_direct_volume_class(), None);
        let c = BackendConfig::from_pairs([(K8S_DIRECT_VOLUME_CLASS_ENV, "  ")]);
        assert_eq!(c.k8s_direct_volume_class(), None);
        let c = BackendConfig::from_pairs([(K8S_DIRECT_VOLUME_CLASS_ENV, " kata-dv ")]);
        assert_eq!(c.k8s_direct_volume_class(), Some("kata-dv"));
    }

    #[test]
    fn from_lookup_reads_only_known_names() {
        let c = BackendConfig::from_lookup(|k| Some(format!("v-{k}")));
        assert_eq!(c.raw(EGRESS_IMAGE_ENV), "v-RUNEBOX_EGRESS_IMAGE");
        assert_eq!(c.raw("PATH"), "");
    }
}
