//! Namespace, policy and quota objects, plus command and quantity helpers.

use std::collections::BTreeMap;

use k8s_openapi::api::core::v1::{
    AppArmorProfile, ContainerPort, EnvVar, Namespace, ResourceQuota, ResourceQuotaSpec,
};
use k8s_openapi::api::networking::v1::{
    IPBlock, NetworkPolicy, NetworkPolicyEgressRule, NetworkPolicyIngressRule, NetworkPolicyPeer,
    NetworkPolicyPort, NetworkPolicySpec,
};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::{
    LabelSelector, LabelSelectorRequirement, ObjectMeta,
};
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;
use kube::api::{Api, PostParams};

use crate::config::NetworkPolicyMode;
use crate::error::is_status;
use crate::validate::validate_env_name;
use crate::{LABEL_ID, LABEL_MANAGED};

use super::{
    CITADEL_QUOTA, DEFAULT_DENY_POLICY, NON_PUBLIC_V4, NON_PUBLIC_V6, ide_network_policy_name,
};

pub(super) fn env_var(name: &str, value: &str) -> EnvVar {
    EnvVar {
        name: name.to_owned(),
        value: Some(value.to_owned()),
        value_from: None,
    }
}

/// Advertises the optional in-cell IDE port on the sandbox container.
pub fn ide_container_ports(port: i64) -> Option<Vec<ContainerPort>> {
    if !(1..=65535).contains(&port) {
        return None;
    }
    Some(vec![ContainerPort {
        name: Some("ide".into()),
        container_port: port as i32,
        protocol: Some("TCP".into()),
        ..ContainerPort::default()
    }])
}

/// Maps a Charter `apparmor` value: `runtime/default` (or
/// `runtime-default`) selects the runtime default, `unconfined` disables
/// it, anything else names a Localhost profile.
pub fn app_armor_profile(name: &str) -> AppArmorProfile {
    match name {
        "runtime/default" | "runtime-default" => AppArmorProfile {
            type_: "RuntimeDefault".into(),
            localhost_profile: None,
        },
        "unconfined" => AppArmorProfile {
            type_: "Unconfined".into(),
            localhost_profile: None,
        },
        other => AppArmorProfile {
            type_: "Localhost".into(),
            localhost_profile: Some(other.to_owned()),
        },
    }
}

/// Pod Security Admission labels for the managed namespace: `enforce` is
/// configurable (default `restricted`; strict egress needs `privileged` and
/// the supervisor or a root sandbox `baseline`); warn/audit are
/// `restricted` so anything short of it is surfaced.
pub fn psa_labels(enforce: &str) -> BTreeMap<String, String> {
    [
        ("pod-security.kubernetes.io/enforce", enforce),
        ("pod-security.kubernetes.io/enforce-version", "latest"),
        ("pod-security.kubernetes.io/warn", "restricted"),
        ("pod-security.kubernetes.io/warn-version", "latest"),
        ("pod-security.kubernetes.io/audit", "restricted"),
        ("pod-security.kubernetes.io/audit-version", "latest"),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v.to_owned()))
    .collect()
}

pub(crate) fn namespace_object(name: &str, enforce: &str) -> Namespace {
    let mut labels = BTreeMap::from([(LABEL_MANAGED.to_owned(), "true".to_owned())]);
    labels.extend(psa_labels(enforce));
    Namespace {
        metadata: ObjectMeta {
            name: Some(name.to_owned()),
            labels: Some(labels),
            ..ObjectMeta::default()
        },
        ..Namespace::default()
    }
}

/// The Citadel NetworkPolicy: selects only Citadel pods (the control plane
/// may share the namespace), denies all ingress (the IDE port gets its own
/// policy) and allows egress to DNS (UDP+TCP 53) and, with
/// [`NetworkPolicyMode::PublicEgress`], to public addresses. Which hosts a
/// Citadel reaches is still decided in the pod, by the egress proxy or the
/// strict-mode rules; this keeps it off pods, services, nodes and cloud
/// metadata.
pub(crate) fn default_deny_policy(mode: NetworkPolicyMode) -> NetworkPolicy {
    let dns = |proto: &str| NetworkPolicyPort {
        port: Some(IntOrString::Int(53)),
        protocol: Some(proto.into()),
        end_port: None,
    };
    let block = |cidr: &str, except: &[&str]| NetworkPolicyPeer {
        ip_block: Some(IPBlock {
            cidr: cidr.into(),
            except: Some(except.iter().map(|c| (*c).to_owned()).collect()),
        }),
        ..NetworkPolicyPeer::default()
    };
    let mut egress = vec![NetworkPolicyEgressRule {
        ports: Some(vec![dns("UDP"), dns("TCP")]),
        to: None,
    }];
    if mode == NetworkPolicyMode::PublicEgress {
        egress.push(NetworkPolicyEgressRule {
            ports: None,
            to: Some(vec![
                block("0.0.0.0/0", NON_PUBLIC_V4),
                block("::/0", NON_PUBLIC_V6),
            ]),
        });
    }
    NetworkPolicy {
        metadata: ObjectMeta {
            name: Some(DEFAULT_DENY_POLICY.into()),
            labels: Some(BTreeMap::from([(
                LABEL_MANAGED.to_owned(),
                "true".to_owned(),
            )])),
            ..ObjectMeta::default()
        },
        spec: Some(NetworkPolicySpec {
            // Every Citadel pod carries its id label; nothing else does.
            pod_selector: Some(LabelSelector {
                match_labels: None,
                match_expressions: Some(vec![LabelSelectorRequirement {
                    key: LABEL_ID.to_owned(),
                    operator: "Exists".into(),
                    values: None,
                }]),
            }),
            policy_types: Some(vec!["Ingress".into(), "Egress".into()]),
            ingress: Some(Vec::new()),
            egress: Some(egress),
        }),
    }
}

/// The ResourceQuota capping Citadels at `max` per namespace (none when 0).
/// Each Citadel is one Pod and one workspace claim; other pods in the
/// namespace (a control plane installed there) count too.
pub(crate) fn citadel_quota(max: i64) -> Option<ResourceQuota> {
    (max > 0).then(|| ResourceQuota {
        metadata: ObjectMeta {
            name: Some(CITADEL_QUOTA.into()),
            labels: Some(BTreeMap::from([(
                LABEL_MANAGED.to_owned(),
                "true".to_owned(),
            )])),
            ..ObjectMeta::default()
        },
        spec: Some(ResourceQuotaSpec {
            hard: Some(BTreeMap::from([
                ("pods".to_owned(), Quantity(max.to_string())),
                (
                    "persistentvolumeclaims".to_owned(),
                    Quantity(max.to_string()),
                ),
            ])),
            ..ResourceQuotaSpec::default()
        }),
        ..ResourceQuota::default()
    })
}

/// Creates `want`, or replaces the existing object of the same name when
/// `same` says it differs (keeping its resourceVersion).
pub(super) async fn create_or_update<K>(
    api: &Api<K>,
    want: K,
    same: impl Fn(&K, &K) -> bool,
) -> std::result::Result<(), kube::Error>
where
    K: kube::Resource + Clone + serde::de::DeserializeOwned + serde::Serialize + std::fmt::Debug,
{
    match api.create(&PostParams::default(), &want).await {
        Ok(_) => Ok(()),
        Err(e) if is_status(&e, 409) => {
            let name = want.meta().name.clone().unwrap_or_default();
            let current = api.get(&name).await?;
            if same(&current, &want) {
                return Ok(());
            }
            let mut next = want;
            next.meta_mut().resource_version = current.meta().resource_version.clone();
            api.replace(&name, &PostParams::default(), &next).await?;
            Ok(())
        }
        Err(e) => Err(e),
    }
}

pub(crate) fn ide_ingress_policy(id: &str, port: i64) -> NetworkPolicy {
    NetworkPolicy {
        metadata: ObjectMeta {
            name: Some(ide_network_policy_name(id)),
            labels: Some(BTreeMap::from([
                (LABEL_MANAGED.to_owned(), "true".to_owned()),
                (LABEL_ID.to_owned(), id.to_owned()),
            ])),
            ..ObjectMeta::default()
        },
        spec: Some(NetworkPolicySpec {
            pod_selector: Some(LabelSelector {
                match_labels: Some(BTreeMap::from([(LABEL_ID.to_owned(), id.to_owned())])),
                match_expressions: None,
            }),
            policy_types: Some(vec!["Ingress".into()]),
            // An empty `from` admits the control plane (and anything else
            // in-cluster that can route to the pod IP).
            ingress: Some(vec![NetworkPolicyIngressRule {
                ports: Some(vec![NetworkPolicyPort {
                    port: Some(IntOrString::Int(port as i32)),
                    protocol: Some("TCP".into()),
                    end_port: None,
                }]),
                from: None,
            }]),
            egress: None,
        }),
    }
}

/// The argv that writes stdin to `path` with `mode`, owned root.
pub(super) fn copy_file_command(mode: &str, path: &str) -> Vec<String> {
    let script = format!(
        r#"set -e; mkdir -p "$(dirname "$1")"; cat > "$1"; chmod {mode} "$1"; chown root:root "$1" 2>/dev/null || true"#
    );
    vec![
        "sh".into(),
        "-c".into(),
        script,
        "sh".into(),
        path.to_owned(),
    ]
}

/// Injects a working directory and environment into an argv with a small
/// `sh` wrapper (pod exec has no cwd/env fields). Names that are not
/// identifier-safe are skipped.
pub fn wrap_command(workdir: &str, env: &BTreeMap<String, String>, cmd: &[String]) -> Vec<String> {
    if workdir.is_empty() && env.is_empty() {
        return cmd.to_vec();
    }
    let mut script = String::new();
    if !workdir.is_empty() {
        script.push_str(r#"cd "$1" && shift; "#);
    }
    for (name, val) in env {
        if validate_env_name(name).is_err() {
            continue;
        }
        script.push_str(&format!("export {name}={}; ", shell_quote(val)));
    }
    script.push_str(r#"exec "$@""#);
    let mut out = vec!["sh".to_owned(), "-c".to_owned(), script, "sh".to_owned()];
    if !workdir.is_empty() {
        out.push(workdir.to_owned());
    }
    out.extend(cmd.iter().cloned());
    out
}

pub(super) fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// A byte count in Kubernetes' canonical BinarySI form (`512Mi`, `1500`).
pub fn quantity_binary_si(bytes: i64) -> String {
    if bytes.abs() < 1024 {
        return decimal_si(bytes);
    }
    const SUFFIX: [&str; 7] = ["", "Ki", "Mi", "Gi", "Ti", "Pi", "Ei"];
    let mut n = bytes;
    let mut exp = 0;
    while exp < 6 && n != 0 && n % 1024 == 0 {
        n /= 1024;
        exp += 1;
    }
    format!("{n}{}", SUFFIX[exp])
}

/// A milli-value in canonical DecimalSI form (`1500m`, `2`, `1k`).
pub fn quantity_milli_decimal_si(milli: i64) -> String {
    if milli % 1000 == 0 {
        decimal_si(milli / 1000)
    } else {
        format!("{milli}m")
    }
}

pub(super) fn decimal_si(v: i64) -> String {
    const SUFFIX: [&str; 7] = ["", "k", "M", "G", "T", "P", "E"];
    let mut n = v;
    let mut exp = 0;
    while exp < 6 && n != 0 && n % 1000 == 0 {
        n /= 1000;
        exp += 1;
    }
    format!("{n}{}", SUFFIX[exp])
}
