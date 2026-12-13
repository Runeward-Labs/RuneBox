//! Builders for the sandbox Pod and the objects around it.

use std::collections::BTreeMap;

use futures_util::{AsyncBufReadExt, StreamExt};
use k8s_openapi::ByteString;
use k8s_openapi::api::core::v1::{
    Capabilities, ConfigMap, ConfigMapVolumeSource, Container, EmptyDirVolumeSource, EnvVar,
    KeyToPath, PersistentVolumeClaim, PersistentVolumeClaimSpec, PersistentVolumeClaimVolumeSource,
    Pod, PodSecurityContext, PodSpec, ResourceRequirements, SeccompProfile, Secret,
    SecretVolumeSource, SecurityContext, Volume, VolumeMount, VolumeResourceRequirements,
};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::ObjectMeta;
use kube::api::{Api, LogParams};

use crate::config::{BackendConfig, DEFAULT_IMAGE, K8S_PSA_ENFORCE_ENV};
use crate::egress::proxy_env;
use crate::error::{BackendError, Result, is_status};
use crate::incell::{
    BROKER_CA_DIR, BROKER_CA_FILE, CA_BUNDLE_FILE, SYSTEM_ROOTS, SupervisorPlan, ca_env,
};
use crate::psa::{PsaLevel, pod_security};
use crate::types::{Spec, default_command};
use crate::{LABEL_ID, LABEL_MANAGED, LABEL_PROFILE, container_name, volume_name};

use super::{
    EGRESS_CONTAINER, EGRESS_CPU_LIMIT, EGRESS_CPU_REQUEST, EGRESS_MEMORY_LIMIT,
    EGRESS_MEMORY_REQUEST, K8S_BROKER_CONFIG, K8S_CONTAINER, SANDBOX_EPHEMERAL_REQUEST,
    app_armor_profile, env_var, ide_container_ports, quantity_binary_si, quantity_milli_decimal_si,
    supervise_pod, supervisor_volumes,
};

pub(super) fn workdir_or_default(w: &str) -> String {
    if w.is_empty() {
        "/workspace".to_owned()
    } else {
        w.to_owned()
    }
}

/// The labels on every object belonging to one sandbox.
pub(crate) fn sandbox_labels(id: &str, profile: &str) -> BTreeMap<String, String> {
    BTreeMap::from([
        (LABEL_MANAGED.to_owned(), "true".to_owned()),
        (LABEL_PROFILE.to_owned(), profile.to_owned()),
        (LABEL_ID.to_owned(), id.to_owned()),
    ])
}

/// The 2Gi ReadWriteOnce workspace claim, in `storage_class` when given
/// (otherwise the cluster default).
pub(crate) fn workspace_pvc(
    name: &str,
    labels: &BTreeMap<String, String>,
    storage_class: Option<&str>,
) -> PersistentVolumeClaim {
    PersistentVolumeClaim {
        metadata: ObjectMeta {
            name: Some(name.to_owned()),
            labels: Some(labels.clone()),
            ..ObjectMeta::default()
        },
        spec: Some(PersistentVolumeClaimSpec {
            access_modes: Some(vec!["ReadWriteOnce".into()]),
            resources: Some(VolumeResourceRequirements {
                requests: Some(BTreeMap::from([(
                    "storage".to_owned(),
                    Quantity("2Gi".into()),
                )])),
                ..VolumeResourceRequirements::default()
            }),
            storage_class_name: storage_class.map(str::to_owned),
            ..PersistentVolumeClaimSpec::default()
        }),
        ..PersistentVolumeClaim::default()
    }
}

/// Names the per-sandbox ConfigMap holding the egress policy.
pub fn egress_config_map_name(id: &str) -> String {
    format!("runebox-egress-{id}")
}

/// Names the per-sandbox IDE ingress NetworkPolicy.
pub fn ide_network_policy_name(id: &str) -> String {
    format!("runebox-ide-{id}")
}

pub(crate) fn egress_config_map(
    id: &str,
    labels: &BTreeMap<String, String>,
    policy_json: String,
) -> ConfigMap {
    ConfigMap {
        metadata: ObjectMeta {
            name: Some(egress_config_map_name(id)),
            labels: Some(labels.clone()),
            ..ObjectMeta::default()
        },
        data: Some(BTreeMap::from([("policy.json".to_owned(), policy_json)])),
        ..ConfigMap::default()
    }
}

/// Whether the pod needs the egress sidecar: deny-by-default egress, or a
/// request broker (which must sit in the path to inject credentials).
pub(super) fn needs_egress(spec: &Spec) -> bool {
    spec.network.deny_by_default() || spec.broker.is_some()
}

/// The decision in one line of an egress sidecar's log, when it is a
/// decision line about `sandbox`.
#[cfg(test)]
pub(super) fn sidecar_decision(line: &str, sandbox: &str) -> Option<runebox_egress::Decision> {
    runebox_egress::broker::DecisionLine::parse(line)
        .filter(|l| l.sandbox_id == sandbox)
        .map(|l| l.decision)
}

/// One attempt to follow the egress container's log in `pod` from `since`:
/// gone once the Pod no longer exists.
pub(super) async fn open_egress_log(
    pods: Api<Pod>,
    pod: String,
    since: Option<chrono::DateTime<chrono::Utc>>,
) -> crate::decision_follow::Attach {
    use crate::decision_follow::Attach;
    let lp = LogParams {
        container: Some(EGRESS_CONTAINER.into()),
        follow: true,
        timestamps: true,
        // Whole seconds only; the follower skips the lines it already read.
        since_time: since
            .and_then(|t| k8s_openapi::jiff::Timestamp::from_second(t.timestamp()).ok()),
        ..LogParams::default()
    };
    match pods.log_stream(&pod, &lp).await {
        Ok(s) => Attach::Lines(Box::pin(s.lines().filter_map(|l| async { l.ok() }))),
        Err(e) if is_status(&e, 404) => Attach::Gone,
        Err(e) => Attach::Failed(format!("follow the egress container log: {e}")),
    }
}

/// Names the per-sandbox Secret holding the broker document.
pub fn broker_secret_name(id: &str) -> String {
    format!("runebox-broker-{id}")
}

/// The broker Secret: `broker.json` (resolved secrets and the CA key, for
/// the egress container only) and `ca.pem` (the CA certificate, the only key
/// projected into the sandbox).
pub(crate) fn broker_secret(
    id: &str,
    labels: &BTreeMap<String, String>,
    broker: &runebox_egress::Broker,
) -> Secret {
    let doc = broker.sidecar_config().to_json();
    Secret {
        metadata: ObjectMeta {
            name: Some(broker_secret_name(id)),
            labels: Some(labels.clone()),
            ..ObjectMeta::default()
        },
        type_: Some("Opaque".into()),
        data: Some(BTreeMap::from([
            ("broker.json".to_owned(), ByteString(doc.to_vec())),
            (
                "ca.pem".to_owned(),
                ByteString(broker.ca_cert_pem().as_bytes().to_vec()),
            ),
        ])),
        ..Secret::default()
    }
}

/// A Secret volume exposing one key at `path` with `mode`.
pub(super) fn secret_key_volume(
    name: &str,
    secret: &str,
    key: &str,
    path: &str,
    mode: i32,
) -> Volume {
    Volume {
        name: name.into(),
        secret: Some(SecretVolumeSource {
            secret_name: Some(secret.into()),
            items: Some(vec![KeyToPath {
                key: key.into(),
                path: path.into(),
                mode: Some(mode),
                ..KeyToPath::default()
            }]),
            ..SecretVolumeSource::default()
        }),
        ..Volume::default()
    }
}

/// The init script building the trust bundle: the image's own roots (the
/// first that exists) followed by the broker CA.
pub(super) fn trust_bundle_script() -> String {
    let candidates = SYSTEM_ROOTS.join(" ");
    format!(
        "set -e; : > {CA_BUNDLE_FILE}; for f in {candidates}; do if [ -s \"$f\" ]; then cat \"$f\" >> {CA_BUNDLE_FILE}; echo >> {CA_BUNDLE_FILE}; break; fi; done; cat /etc/runebox/ca-src/broker-ca.pem >> {CA_BUNDLE_FILE}; cp /etc/runebox/ca-src/broker-ca.pem {BROKER_CA_FILE}"
    )
}

/// The egress sidecar's requests and limits. Its limits matter beyond
/// scheduling: a VM runtime that sizes the guest from the Pod's limits
/// (Kata with Firecracker, which cannot hot-plug memory) leaves a container
/// without limits out of the guest, so the proxy would eat into the
/// sandbox's memory.
pub(super) fn egress_resources() -> ResourceRequirements {
    let q = |cpu: &str, memory: &str| {
        BTreeMap::from([
            ("cpu".to_owned(), Quantity(cpu.to_owned())),
            ("memory".to_owned(), Quantity(memory.to_owned())),
        ])
    };
    ResourceRequirements {
        requests: Some(q(EGRESS_CPU_REQUEST, EGRESS_MEMORY_REQUEST)),
        limits: Some(q(EGRESS_CPU_LIMIT, EGRESS_MEMORY_LIMIT)),
        ..ResourceRequirements::default()
    }
}

/// The egress sidecar runs as the egress image's non-root user, without
/// capabilities or privilege escalation: it only proxies (strict mode's
/// NET_ADMIN lives in the init container).
pub(super) fn egress_security_context() -> SecurityContext {
    SecurityContext {
        run_as_user: Some(i64::from(runebox_egress::STRICT_PROXY_UID)),
        run_as_non_root: Some(true),
        allow_privilege_escalation: Some(false),
        capabilities: Some(Capabilities {
            add: None,
            drop: Some(vec!["ALL".into()]),
        }),
        ..SecurityContext::default()
    }
}

/// The Pod's users of Firecracker drives under Kata 4.2.0 and 4.3.0: the pause
/// container, every init container (an exited one's slot is not reused), every
/// container, and a direct-assigned workspace.
pub(crate) fn drive_users(pod: &Pod, direct_volume: bool) -> Vec<String> {
    let spec = pod.spec.as_ref();
    let names = |cs: Option<&Vec<Container>>| {
        cs.into_iter()
            .flatten()
            .map(|c| c.name.clone())
            .collect::<Vec<_>>()
    };
    let mut users = vec!["pause".to_owned()];
    users.extend(names(spec.and_then(|s| s.init_containers.as_ref())));
    users.extend(names(spec.map(|s| &s.containers)));
    if direct_volume {
        users.push("workspace".to_owned());
    }
    users
}

/// The sandbox Pod, including the egress sidecar (and, in strict mode, the
/// iptables init container) for deny-by-default Charters. A direct-assigned
/// workspace needs no extra container: the driver hands over a fresh
/// filesystem whose root is world-writable with the sticky bit (see
/// docs/isolation.md). With `supervisor` the agent runs under
/// `runebox-supervisor` (see [`supervise_pod`]).
pub(crate) fn sandbox_pod(
    id: &str,
    spec: &Spec,
    labels: &BTreeMap<String, String>,
    cfg: &BackendConfig,
    supervisor: Option<&SupervisorPlan>,
) -> Pod {
    let workdir = workdir_or_default(&spec.workdir);
    let image = if spec.image.is_empty() {
        DEFAULT_IMAGE.to_owned()
    } else {
        spec.image.clone()
    };
    let command = if spec.command.is_empty() {
        default_command()
    } else {
        spec.command.clone()
    };

    let mut env: Vec<EnvVar> = spec.env.iter().map(|(k, v)| env_var(k, v)).collect();

    let mut limits = BTreeMap::new();
    if spec.resources.memory_bytes > 0 {
        limits.insert(
            "memory".to_owned(),
            Quantity(quantity_binary_si(spec.resources.memory_bytes)),
        );
    }
    if spec.resources.nano_cpus > 0 {
        limits.insert(
            "cpu".to_owned(),
            Quantity(quantity_milli_decimal_si(
                spec.resources.nano_cpus / 1_000_000,
            )),
        );
    }

    let mut requests = BTreeMap::new();
    let disk = cfg.sandbox_disk_bytes();
    if disk > 0 {
        limits.insert(
            "ephemeral-storage".to_owned(),
            Quantity(quantity_binary_si(disk)),
        );
        requests.insert(
            "ephemeral-storage".to_owned(),
            Quantity(quantity_binary_si(disk.min(SANDBOX_EPHEMERAL_REQUEST))),
        );
    }

    let mut init_containers = Vec::new();
    let mut extra_containers = Vec::new();
    let mut extra_volumes = Vec::new();
    let broker = spec.broker.is_some();
    // Sidecar args and mounts for the broker document.
    let broker_args: Vec<String> = if broker {
        vec![
            "--broker-config".into(),
            K8S_BROKER_CONFIG.into(),
            "--sandbox-id".into(),
            id.into(),
        ]
    } else {
        Vec::new()
    };
    let broker_mount = || VolumeMount {
        name: "egress-broker".into(),
        mount_path: "/etc/runebox/broker".into(),
        read_only: Some(true),
        ..VolumeMount::default()
    };
    if needs_egress(spec) {
        let img = cfg.egress_image();
        let pull = cfg.egress_pull_policy().to_owned();
        let policy_mount = VolumeMount {
            name: "egress-policy".into(),
            mount_path: "/etc/runebox".into(),
            read_only: Some(true),
            ..VolumeMount::default()
        };
        let mut egress_mounts = vec![policy_mount];
        if broker {
            egress_mounts.push(broker_mount());
        }
        if spec.network.strict_egress() {
            let redirect = runebox_egress::STRICT_REDIRECT_PORT.to_string();
            let proxy_uid = i64::from(runebox_egress::STRICT_PROXY_UID);
            // Installs the iptables REDIRECT rules; needs NET_ADMIN. DNS is
            // confined to RUNEBOX_DNS_RESOLVERS when the operator sets it,
            // else to the Pod's own resolvers (its resolv.conf).
            let resolvers = cfg.dns_resolvers();
            init_containers.push(Container {
                name: "egress-init".into(),
                image: Some(img.clone()),
                image_pull_policy: Some(pull.clone()),
                env: (!resolvers.is_empty())
                    .then(|| vec![env_var(crate::config::DNS_RESOLVERS_ENV, &resolvers)]),
                args: Some(
                    [
                        "--setup-iptables".to_owned(),
                        "--proxy-uid".to_owned(),
                        proxy_uid.to_string(),
                        "--redirect-port".to_owned(),
                        redirect.clone(),
                    ]
                    .to_vec(),
                ),
                security_context: Some(SecurityContext {
                    run_as_user: Some(0),
                    capabilities: Some(Capabilities {
                        add: Some(vec!["NET_ADMIN".into(), "NET_RAW".into()]),
                        drop: None,
                    }),
                    ..SecurityContext::default()
                }),
                ..Container::default()
            });
            // Runs as the exempt uid so its own upstream traffic is not
            // redirected back to itself.
            extra_containers.push(Container {
                name: EGRESS_CONTAINER.into(),
                image: Some(img),
                image_pull_policy: Some(pull),
                args: Some(
                    [
                        "--transparent",
                        "--redirect-port",
                        &redirect,
                        "--policy",
                        "/etc/runebox/policy.json",
                    ]
                    .map(String::from)
                    .into_iter()
                    .chain(broker_args.iter().cloned())
                    .collect(),
                ),
                security_context: Some(SecurityContext {
                    run_as_user: Some(proxy_uid),
                    run_as_non_root: Some(true),
                    ..egress_security_context()
                }),
                volume_mounts: Some(egress_mounts),
                resources: Some(egress_resources()),
                ..Container::default()
            });
        } else {
            // Loopback bind: the sandbox shares the pod netns and reaches the
            // proxy on localhost:8888; nothing off-pod can.
            extra_containers.push(Container {
                name: EGRESS_CONTAINER.into(),
                image: Some(img),
                image_pull_policy: Some(pull),
                args: Some(
                    [
                        "--addr",
                        "127.0.0.1:8888",
                        "--policy",
                        "/etc/runebox/policy.json",
                    ]
                    .map(String::from)
                    .into_iter()
                    .chain(broker_args.iter().cloned())
                    .collect(),
                ),
                security_context: Some(egress_security_context()),
                volume_mounts: Some(egress_mounts),
                resources: Some(egress_resources()),
                ..Container::default()
            });
            env.extend(
                proxy_env("http://localhost:8888")
                    .iter()
                    .map(|(k, v)| env_var(k, v)),
            );
        }
        extra_volumes.push(Volume {
            name: "egress-policy".into(),
            config_map: Some(ConfigMapVolumeSource {
                name: egress_config_map_name(id),
                ..ConfigMapVolumeSource::default()
            }),
            ..Volume::default()
        });
        if broker {
            // Only the egress container mounts the document. Secret files
            // are root-owned and the proxy runs unprivileged, so it is
            // world-readable inside that one container's mount.
            extra_volumes.push(secret_key_volume(
                "egress-broker",
                &broker_secret_name(id),
                "broker.json",
                "broker.json",
                0o444,
            ));
        }
    }

    let mut mounts = vec![VolumeMount {
        name: "workspace".into(),
        mount_path: workdir.clone(),
        ..VolumeMount::default()
    }];
    if broker {
        // The sandbox trusts the broker CA: an init container (the sandbox
        // image, same hardening) writes the image roots plus the CA into an
        // emptyDir, mounted read-only into the sandbox. Only the `ca.pem`
        // key of the Secret is projected here.
        env.extend(ca_env().iter().map(|(k, v)| env_var(k, v)));
        mounts.push(VolumeMount {
            name: "broker-ca".into(),
            mount_path: BROKER_CA_DIR.into(),
            read_only: Some(true),
            ..VolumeMount::default()
        });
        extra_volumes.push(Volume {
            name: "broker-ca".into(),
            empty_dir: Some(EmptyDirVolumeSource::default()),
            ..Volume::default()
        });
        extra_volumes.push(secret_key_volume(
            "broker-ca-src",
            &broker_secret_name(id),
            "ca.pem",
            "broker-ca.pem",
            0o444,
        ));
    }
    // The sandbox container is always hardened (the egress sidecar and init
    // need NET_ADMIN/NET_RAW). Unsupervised, it runs as `host.user` or
    // [`K8S_DEFAULT_SANDBOX_UID`], non-root unless the Charter asks for
    // root; the workspace is group-owned by its gid. A supervised sandbox
    // starts as root (see [`supervise_pod`]).
    let mut sec = SecurityContext {
        allow_privilege_escalation: Some(false),
        capabilities: Some(Capabilities {
            add: None,
            drop: Some(vec!["ALL".into()]),
        }),
        ..SecurityContext::default()
    };
    let mut fs_group = None;
    if supervisor.is_none() {
        let (uid, gid) =
            sandbox_user(&spec.user).unwrap_or((K8S_DEFAULT_SANDBOX_UID, K8S_DEFAULT_SANDBOX_UID));
        sec.run_as_user = Some(uid);
        sec.run_as_group = Some(gid);
        if uid != 0 {
            sec.run_as_non_root = Some(true);
            fs_group = Some(gid);
        }
    }
    if spec.read_only {
        sec.read_only_root_filesystem = Some(true);
        mounts.push(VolumeMount {
            name: "tmp".into(),
            mount_path: "/tmp".into(),
            ..VolumeMount::default()
        });
        extra_volumes.push(Volume {
            name: "tmp".into(),
            empty_dir: Some(EmptyDirVolumeSource::default()),
            ..Volume::default()
        });
    }
    if !spec.apparmor.is_empty() {
        sec.app_armor_profile = Some(app_armor_profile(&spec.apparmor));
    }

    // Default to the runtime's seccomp profile rather than Unconfined.
    let seccomp = if spec.seccomp.is_empty() {
        SeccompProfile {
            type_: "RuntimeDefault".into(),
            localhost_profile: None,
        }
    } else {
        SeccompProfile {
            type_: "Localhost".into(),
            localhost_profile: Some(spec.seccomp.clone()),
        }
    };

    if broker {
        init_containers.push(Container {
            name: "trust-bundle".into(),
            image: Some(image.clone()),
            command: Some(vec!["/bin/sh".into(), "-c".into(), trust_bundle_script()]),
            security_context: Some(sec.clone()),
            volume_mounts: Some(vec![
                VolumeMount {
                    name: "broker-ca".into(),
                    mount_path: BROKER_CA_DIR.into(),
                    ..VolumeMount::default()
                },
                VolumeMount {
                    name: "broker-ca-src".into(),
                    mount_path: "/etc/runebox/ca-src".into(),
                    read_only: Some(true),
                    ..VolumeMount::default()
                },
            ]),
            ..Container::default()
        });
    }

    let mut sandbox = Container {
        name: K8S_CONTAINER.into(),
        image: Some(image),
        command: Some(command),
        working_dir: Some(workdir),
        env: (!env.is_empty()).then_some(env),
        resources: Some(ResourceRequirements {
            limits: (!limits.is_empty()).then_some(limits),
            requests: (!requests.is_empty()).then_some(requests),
            ..ResourceRequirements::default()
        }),
        security_context: Some(sec),
        volume_mounts: Some(mounts),
        ports: ide_container_ports(spec.ide_port),
        ..Container::default()
    };
    let mut annotations = None;
    if let Some(plan) = supervisor {
        let install = supervise_pod(plan, &mut sandbox, &mut init_containers, cfg);
        init_containers.extend(install);
        extra_volumes.extend(supervisor_volumes());
        annotations = Some(crate::incell::supervised_labels(plan));
    }
    let mut containers = vec![sandbox];
    containers.extend(extra_containers);
    let mut volumes = vec![Volume {
        name: "workspace".into(),
        persistent_volume_claim: Some(PersistentVolumeClaimVolumeSource {
            claim_name: volume_name(id),
            read_only: None,
        }),
        ..Volume::default()
    }];
    volumes.extend(extra_volumes);

    Pod {
        metadata: ObjectMeta {
            name: Some(container_name(id)),
            labels: Some(labels.clone()),
            annotations,
            ..ObjectMeta::default()
        },
        spec: Some(PodSpec {
            restart_policy: Some("Always".into()),
            // Citadels never talk to the Kubernetes API.
            automount_service_account_token: Some(false),
            runtime_class_name: (!spec.runtime_class.is_empty())
                .then(|| spec.runtime_class.clone()),
            enable_service_links: Some(false),
            security_context: Some(PodSecurityContext {
                seccomp_profile: Some(seccomp),
                fs_group,
                ..PodSecurityContext::default()
            }),
            init_containers: (!init_containers.is_empty()).then_some(init_containers),
            containers,
            volumes: Some(volumes),
            ..PodSpec::default()
        }),
        ..Pod::default()
    }
}

/// The uid a sandbox runs as when its Charter names no `host.user`: a
/// non-root user, as Pod Security `restricted` requires (the published
/// sandbox and IDE images use it for their own user).
pub const K8S_DEFAULT_SANDBOX_UID: i64 = 1000;

/// The uid and gid of `host.user` on Kubernetes, which runs a container as
/// numbers only: empty is [`K8S_DEFAULT_SANDBOX_UID`], `root` is 0, and
/// `uid[:gid]` is used as is (gid defaults to the uid).
pub(crate) fn sandbox_user(user: &str) -> Result<(i64, i64)> {
    let user = user.trim();
    if user.is_empty() {
        return Ok((K8S_DEFAULT_SANDBOX_UID, K8S_DEFAULT_SANDBOX_UID));
    }
    let (u, g) = user.split_once(':').unwrap_or((user, ""));
    let num = |s: &str| s.trim().parse::<u32>().ok().map(i64::from);
    let uid = if u == "root" { Some(0) } else { num(u) };
    let gid = match g.trim() {
        "" => uid,
        "root" => Some(0),
        g => num(g),
    };
    match (uid, gid) {
        (Some(uid), Some(gid)) => Ok((uid, gid)),
        _ => Err(BackendError::Unsupported(format!(
            "host.user {user:?}: Kubernetes runs a sandbox by numeric id; set host.user to uid[:gid] (or root)"
        ))),
    }
}

/// Refuses a Pod the managed namespace's Pod Security level would not
/// admit, naming what needs more and the setting that allows it.
pub(crate) fn check_pod_security(pod: &Pod, enforce: &str) -> Result<()> {
    let allowed = PsaLevel::parse(enforce).unwrap_or(PsaLevel::Restricted);
    let needs = pod_security(pod);
    let above = needs.above(allowed);
    if above.is_empty() {
        return Ok(());
    }
    Err(BackendError::Unsupported(format!(
        "this Charter's Pod needs Pod Security {needs} but {K8S_PSA_ENFORCE_ENV} is {allowed} ({reasons}); set {K8S_PSA_ENFORCE_ENV}={needs} to run it (see docs/isolation.md)",
        needs = needs.level.as_str(),
        allowed = allowed.as_str(),
        reasons = above.join("; "),
    )))
}
