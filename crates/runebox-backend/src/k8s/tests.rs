use super::*;
use std::collections::BTreeMap;

use k8s_openapi::api::core::v1::{Container, Pod, PodSpec, PodStatus};
use k8s_openapi::apimachinery::pkg::api::resource::Quantity;
use k8s_openapi::apimachinery::pkg::apis::meta::v1::Status;
use k8s_openapi::apimachinery::pkg::util::intstr::IntOrString;

use super::manifests::trust_bundle_script;
use crate::config::{BackendConfig, NetworkPolicyMode};
use crate::error::BackendError;
use crate::incell::{CA_BUNDLE_FILE, LABEL_SUPERVISED, SUPERVISOR_STATE_DIR, ca_env};
use crate::psa::{PsaLevel, pod_security};
use crate::types::{Spec, SupervisorSpec};
use crate::{LABEL_ID, LABEL_MANAGED};

fn broker_spec() -> Spec {
    let ep = runebox_charter::Endpoint {
        name: "api".into(),
        host: "api.example.test".into(),
        protocol: "rest".into(),
        credential: "tok".into(),
        ..runebox_charter::Endpoint::default()
    };
    let cred = runebox_charter::Credential {
        name: "tok".into(),
        placeholder_env: "API_TOKEN".into(),
        ..runebox_charter::Credential::default()
    };
    let b = runebox_egress::Broker::with_secret_values(
        "0123456789abcdef0123456789abcdef",
        vec![ep],
        vec![cred],
        std::collections::HashMap::from([("tok".to_string(), "real-secret".to_string())]),
    )
    .expect("broker");
    Spec {
        id: "0123456789abcdef0123456789abcdef".into(),
        broker: Some(crate::BrokerHandle::new(std::sync::Arc::new(b))),
        ..Spec::default()
    }
}

#[test]
fn sidecar_decisions_are_read_from_the_egress_log() {
    let id = "0123456789abcdef0123456789abcdef";
    let d = runebox_egress::Decision {
        host: "api.example.test".into(),
        allow: false,
        endpoint: Some("api".into()),
        binary: Some("/usr/bin/python3.11".into()),
        binary_enforced: Some(true),
        reason_code: Some(runebox_egress::ReasonCode::Binary),
        ..runebox_egress::Decision::default()
    };
    let line = runebox_egress::broker::DecisionLine::new(id, &d).to_line();
    let got = sidecar_decision(&line, id).expect("decision");
    assert_eq!(got.binary.as_deref(), Some("/usr/bin/python3.11"));
    assert_eq!(got.binary_enforced, Some(true));
    assert_eq!(got.reason_code, Some(runebox_egress::ReasonCode::Binary));
    // Another sandbox's line, and anything else the sidecar prints,
    // are ignored.
    assert!(sidecar_decision(&line, "ffffffffffffffffffffffffffffffff").is_none());
    assert!(sidecar_decision("egress: ALLOW api.example.test", id).is_none());
    assert!(sidecar_decision("{\"schema\":\"other\"}", id).is_none());
    // The log followed is the sidecar's.
    let spec = broker_spec();
    let pod = sandbox_pod(
        &spec.id,
        &spec,
        &BTreeMap::new(),
        &BackendConfig::default(),
        None,
    );
    assert!(
        pod.spec
            .expect("spec")
            .containers
            .iter()
            .any(|c| c.name == EGRESS_CONTAINER)
    );
}

#[test]
fn broker_pod_keeps_the_document_in_the_egress_container() {
    let spec = broker_spec();
    let id = spec.id.clone();
    let pod = sandbox_pod(
        &id,
        &spec,
        &BTreeMap::new(),
        &BackendConfig::default(),
        None,
    );
    let ps = pod.spec.expect("spec");
    // Open network, but the broker still needs the sidecar.
    let egress = ps
        .containers
        .iter()
        .find(|c| c.name == "egress")
        .expect("egress sidecar");
    let args = egress.args.clone().unwrap_or_default().join(" ");
    assert!(
        args.ends_with(&format!(
            "--broker-config {K8S_BROKER_CONFIG} --sandbox-id {id}"
        )),
        "{args}"
    );
    let mounts = |c: &Container| -> Vec<String> {
        c.volume_mounts
            .iter()
            .flatten()
            .map(|m| m.name.clone())
            .collect()
    };
    assert!(mounts(egress).contains(&"egress-broker".to_owned()));
    // Limited, so a VM sized from the Pod's limits makes room for it.
    let limits = egress
        .resources
        .as_ref()
        .and_then(|r| r.limits.clone())
        .expect("egress limits");
    assert_eq!(limits["memory"], Quantity(EGRESS_MEMORY_LIMIT.into()));
    assert_eq!(limits["cpu"], Quantity(EGRESS_CPU_LIMIT.into()));
    let sandbox = &ps.containers[0];
    assert_eq!(sandbox.name, K8S_CONTAINER);
    assert!(!mounts(sandbox).contains(&"egress-broker".to_owned()));
    assert!(mounts(sandbox).contains(&"broker-ca".to_owned()));
    let env: Vec<(String, String)> = sandbox
        .env
        .iter()
        .flatten()
        .map(|e| (e.name.clone(), e.value.clone().unwrap_or_default()))
        .collect();
    for (k, v) in ca_env() {
        assert!(env.contains(&(k.clone(), v)), "{k}");
    }
    let init = ps.init_containers.expect("init");
    let tb = init
        .iter()
        .find(|c| c.name == "trust-bundle")
        .expect("bundle init");
    assert!(!mounts(tb).contains(&"egress-broker".to_owned()));
    // Only ca.pem is projected for the sandbox side.
    let vols = ps.volumes.expect("volumes");
    let src = vols
        .iter()
        .find(|v| v.name == "broker-ca-src")
        .and_then(|v| v.secret.clone())
        .expect("ca src");
    let items = src.items.expect("items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].key, "ca.pem");
    // Nothing secret travels in the pod spec itself.
    let json = serde_json::to_string(&vols).expect("json");
    assert!(!json.contains("real-secret") && !json.contains("rwph_"));
}

#[test]
fn broker_secret_carries_document_and_ca() {
    let spec = broker_spec();
    let b = &spec.broker.as_ref().expect("broker").0;
    let s = broker_secret(&spec.id, &BTreeMap::new(), b);
    assert_eq!(
        s.metadata.name.as_deref(),
        Some(broker_secret_name(&spec.id).as_str())
    );
    let data = s.data.expect("data");
    let doc =
        runebox_egress::broker::BrokerConfig::from_json(&data["broker.json"].0).expect("document");
    assert_eq!(doc.credentials[0].value.expose(), "real-secret");
    assert_eq!(data["ca.pem"].0, b.ca_cert_pem().as_bytes());
    assert!(trust_bundle_script().contains(CA_BUNDLE_FILE));
}

#[test]
fn ide_container_ports_bounds() {
    for port in [-1, 0, 65536] {
        assert!(ide_container_ports(port).is_none(), "{port}");
    }
    let ports = ide_container_ports(8080).expect("port");
    assert_eq!(ports.len(), 1);
    assert_eq!(ports[0].container_port, 8080);
}

#[test]
fn psa_labels_default_and_override() {
    let l = psa_labels("privileged");
    assert_eq!(l["pod-security.kubernetes.io/enforce"], "privileged");
    assert_eq!(l["pod-security.kubernetes.io/warn"], "restricted");
    assert_eq!(l["pod-security.kubernetes.io/audit"], "restricted");
    let ns = namespace_object("runebox", "restricted");
    let labels = ns.metadata.labels.expect("labels");
    assert_eq!(labels[LABEL_MANAGED], "true");
    assert_eq!(labels["pod-security.kubernetes.io/enforce"], "restricted");
}

#[test]
fn default_deny_policy_shape() {
    for mode in [NetworkPolicyMode::DnsOnly, NetworkPolicyMode::PublicEgress] {
        let np = default_deny_policy(mode);
        let spec = np.spec.expect("spec");
        // Only Citadel pods, never the control plane sharing the namespace.
        let sel = spec.pod_selector.expect("selector");
        assert_eq!(sel.match_labels, None);
        let req = &sel.match_expressions.expect("expressions")[0];
        assert_eq!(
            (req.key.as_str(), req.operator.as_str()),
            (LABEL_ID, "Exists")
        );
        assert_eq!(
            spec.policy_types.as_deref(),
            Some(&["Ingress".to_owned(), "Egress".to_owned()][..])
        );
        assert!(spec.ingress.as_ref().is_some_and(Vec::is_empty));
        let egress = spec.egress.expect("egress");
        let ports = egress[0].ports.as_ref().expect("ports");
        assert_eq!(ports.len(), 2);
        for p in ports {
            assert_eq!(p.port, Some(IntOrString::Int(53)));
        }
        assert!(egress[0].to.is_none());
        if mode == NetworkPolicyMode::DnsOnly {
            assert_eq!(egress.len(), 1);
            continue;
        }
        assert_eq!(egress.len(), 2);
        assert!(egress[1].ports.is_none());
        let to = egress[1].to.as_ref().expect("to");
        let v4 = to[0].ip_block.as_ref().expect("v4");
        assert_eq!(v4.cidr, "0.0.0.0/0");
        let except = v4.except.as_ref().expect("except");
        for cidr in [
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
        ] {
            assert!(except.iter().any(|c| c == cidr), "{cidr}");
        }
        let v6 = to[1].ip_block.as_ref().expect("v6");
        assert_eq!(v6.cidr, "::/0");
        assert!(
            v6.except
                .as_ref()
                .expect("except")
                .iter()
                .any(|c| c == "fe80::/10")
        );
    }
}

#[test]
fn citadel_quota_caps_pods_and_claims() {
    assert!(citadel_quota(0).is_none());
    let q = citadel_quota(12).expect("quota");
    assert_eq!(q.metadata.name.as_deref(), Some(CITADEL_QUOTA));
    let hard = q.spec.expect("spec").hard.expect("hard");
    assert_eq!(hard["pods"], Quantity("12".into()));
    assert_eq!(hard["persistentvolumeclaims"], Quantity("12".into()));
    assert_eq!(hard.len(), 2);
}

fn plain_pod(cfg: &BackendConfig, network: runebox_charter::Network) -> Pod {
    let spec = Spec {
        network,
        ..Spec::default()
    };
    sandbox_pod("abc", &spec, &sandbox_labels("abc", "p"), cfg, None)
}

#[test]
fn pods_get_no_token_and_a_disk_cap() {
    let pod = plain_pod(
        &BackendConfig::default(),
        runebox_charter::Network::default(),
    );
    let ps = pod.spec.expect("spec");
    assert_eq!(ps.automount_service_account_token, Some(false));
    let res = ps.containers[0].resources.clone().expect("resources");
    assert_eq!(
        res.limits.expect("limits")["ephemeral-storage"],
        Quantity("10Gi".into())
    );
    assert_eq!(
        res.requests.expect("requests")["ephemeral-storage"],
        Quantity("256Mi".into())
    );

    let small = BackendConfig::from_pairs([(crate::config::SANDBOX_DISK_ENV, "100m")]);
    let ps = plain_pod(&small, runebox_charter::Network::default())
        .spec
        .expect("spec");
    let res = ps.containers[0].resources.clone().expect("resources");
    assert_eq!(
        res.requests.expect("requests")["ephemeral-storage"],
        Quantity("100Mi".into())
    );

    let off = BackendConfig::from_pairs([(crate::config::SANDBOX_DISK_ENV, "off")]);
    let ps = plain_pod(&off, runebox_charter::Network::default())
        .spec
        .expect("spec");
    let res = ps.containers[0].resources.clone().expect("resources");
    assert!(res.requests.is_none());
    assert!(
        res.limits
            .is_none_or(|l| !l.contains_key("ephemeral-storage"))
    );
}

#[test]
fn egress_sidecar_runs_without_capabilities() {
    for enforce in ["", "strict"] {
        let pod = plain_pod(
            &BackendConfig::default(),
            runebox_charter::Network {
                default: "deny".into(),
                enforce: enforce.into(),
                ..runebox_charter::Network::default()
            },
        );
        let ps = pod.spec.expect("spec");
        let egress = ps
            .containers
            .iter()
            .find(|c| c.name == EGRESS_CONTAINER)
            .expect("egress");
        let sec = egress.security_context.clone().expect("security context");
        assert_eq!(sec.allow_privilege_escalation, Some(false), "{enforce}");
        assert_eq!(
            sec.capabilities.and_then(|c| c.drop),
            Some(vec!["ALL".to_owned()]),
            "{enforce}"
        );
        if enforce == "strict" {
            assert_eq!(sec.run_as_non_root, Some(true));
            assert_eq!(
                sec.run_as_user,
                Some(i64::from(runebox_egress::STRICT_PROXY_UID))
            );
        }
    }
}

fn pod_status(v: serde_json::Value) -> PodStatus {
    serde_json::from_value(v).expect("pod status")
}

#[test]
fn a_sidecar_that_cannot_start_fails_the_wait() {
    // Kata with Firecracker out of drive slots: the sandbox runs, the
    // egress sidecar's start failed and the kubelet is backing off.
    let st = pod_status(serde_json::json!({
        "phase": "Running",
        "containerStatuses": [
            {"name": "sandbox", "ready": true, "restartCount": 0, "image": "i", "imageID": "",
             "state": {"running": {}}},
            {"name": "egress", "ready": false, "restartCount": 1, "image": "e", "imageID": "",
             "state": {"waiting": {"reason": "CrashLoopBackOff"}},
             "lastState": {"terminated": {"exitCode": 128, "reason": "StartError",
               "message": "failed to create shim task: add block device: After 500 attempts\\n\\nStack backtrace:\\n   0: anyhow::kind::Adhoc::new"}}}
        ]
    }));
    assert!(!containers_ready(&st));
    let failure = container_start_failure(&st).expect("start failure");
    assert_eq!(
        failure,
        "container egress: StartError: failed to create shim task: add block device: After 500 attempts"
    );

    let st = pod_status(serde_json::json!({
        "phase": "Pending",
        "initContainerStatuses": [
            {"name": "egress-init", "ready": false, "restartCount": 0, "image": "i", "imageID": "",
             "state": {"waiting": {"reason": "CreateContainerError", "message": "no space"}}}
        ]
    }));
    assert_eq!(
        container_start_failure(&st).as_deref(),
        Some("container egress-init: CreateContainerError: no space")
    );
}

#[test]
fn the_wait_needs_every_container_ready() {
    let starting = pod_status(serde_json::json!({
        "phase": "Running",
        "initContainerStatuses": [
            {"name": "egress-init", "ready": true, "restartCount": 0, "image": "i", "imageID": "",
             "state": {"terminated": {"exitCode": 0, "reason": "Completed"}}}
        ],
        "containerStatuses": [
            {"name": "sandbox", "ready": true, "restartCount": 0, "image": "i", "imageID": "",
             "state": {"running": {}}},
            {"name": "egress", "ready": false, "restartCount": 0, "image": "e", "imageID": "",
             "state": {"waiting": {"reason": "ContainerCreating"}}}
        ]
    }));
    assert_eq!(container_start_failure(&starting), None);
    assert!(!containers_ready(&starting));

    let mut ready = starting.clone();
    for cs in ready.container_statuses.iter_mut().flatten() {
        cs.ready = true;
    }
    assert!(containers_ready(&ready));
    assert!(!containers_ready(&PodStatus::default()));
}

#[test]
fn exit_codes_from_status() {
    let ok = Status {
        status: Some("Success".into()),
        ..Status::default()
    };
    assert_eq!(exit_code_from_status(&ok).expect("ok"), 0);
    let st: Status = serde_json::from_value(serde_json::json!({
        "status": "Failure",
        "reason": "NonZeroExitCode",
        "message": "command terminated with non-zero exit code: exit code 3",
        "details": {"causes": [{"reason": "ExitCode", "message": "3"}]}
    }))
    .expect("status");
    assert_eq!(exit_code_from_status(&st).expect("code"), 3);
    let bad = Status {
        status: Some("Failure".into()),
        message: Some("container not found".into()),
        ..Status::default()
    };
    assert!(exit_code_from_status(&bad).is_err());
}

fn supervisor_spec(user: &str, required: bool) -> SupervisorSpec {
    let mut config =
        runebox_supervisor::SupervisorConfig::default().with_argv(["sleep", "infinity"]);
    config.workdir = "/workspace".into();
    config.filesystem.landlock = runebox_supervisor::LandlockMode::Required;
    config.filesystem.read_only = vec!["/usr".into()];
    config.filesystem.read_write = vec!["/workspace".into()];
    config.process.user = user.into();
    SupervisorSpec { config, required }
}

fn supervised_pod(network: runebox_charter::Network) -> PodSpec {
    let plan = plan_supervisor(&supervisor_spec("1500", true))
        .expect("plan")
        .expect("supervised");
    let spec = Spec {
        network,
        ..Spec::default()
    };
    let id = "0123456789abcdef0123456789abcdef";
    let pod = sandbox_pod(
        id,
        &spec,
        &BTreeMap::new(),
        &BackendConfig::default(),
        Some(&plan),
    );
    assert_eq!(
        pod.metadata.annotations.expect("annotations")[LABEL_SUPERVISED],
        "1500"
    );
    pod.spec.expect("spec")
}

fn env_of(c: &Container) -> BTreeMap<String, String> {
    c.env
        .iter()
        .flatten()
        .map(|e| (e.name.clone(), e.value.clone().unwrap_or_default()))
        .collect()
}

#[test]
fn supervised_pod_runs_the_agent_under_the_supervisor() {
    let ps = supervised_pod(runebox_charter::Network::default());
    let sandbox = &ps.containers[0];
    assert_eq!(
        sandbox.command.clone().expect("command"),
        [
            K8S_SUPERVISOR_BIN,
            "init",
            "--config",
            "/run/runebox/supervisor.json"
        ]
    );
    // Root with just enough to switch identity, as on Docker.
    let sec = sandbox.security_context.clone().expect("sec");
    assert_eq!(sec.run_as_user, Some(0));
    assert_eq!(sec.allow_privilege_escalation, Some(false));
    let caps = sec.capabilities.expect("caps");
    assert_eq!(caps.drop, Some(vec!["ALL".to_owned()]));
    assert_eq!(
        caps.add,
        Some(vec!["SETUID".into(), "SETGID".into(), "CHOWN".into()])
    );
    let mounts: Vec<(String, String, bool)> = sandbox
        .volume_mounts
        .iter()
        .flatten()
        .map(|m| {
            (
                m.name.clone(),
                m.mount_path.clone(),
                m.read_only.unwrap_or(false),
            )
        })
        .collect();
    assert!(mounts.contains(&("runebox-state".into(), SUPERVISOR_STATE_DIR.into(), false)));
    assert!(mounts.contains(&("runebox-supervisor".into(), K8S_SUPERVISOR_DIR.into(), true)));

    // A dedicated init container from the egress image installs it,
    // unprivileged but as root.
    let init = ps.init_containers.expect("init");
    assert_eq!(init.len(), 1);
    let install = &init[0];
    assert_eq!(install.name, K8S_SUPERVISOR_INIT);
    assert_eq!(
        install.image.as_deref(),
        Some(BackendConfig::default().egress_image().as_str())
    );
    let sec = install.security_context.clone().expect("sec");
    assert_eq!(sec.run_as_user, Some(0));
    assert_eq!(sec.allow_privilege_escalation, Some(false));
    assert_eq!(sec.capabilities.and_then(|c| c.add), None);
    let env = env_of(install);
    let init_doc: runebox_supervisor::SupervisorConfig =
        serde_json::from_str(&env["SUPERVISOR_CONFIG"]).expect("init doc");
    assert_eq!(init_doc.process.user, "1500");
    assert_eq!(init_doc.workdir, "/workspace");
    let exec_doc: runebox_supervisor::SupervisorConfig =
        serde_json::from_str(&env["SUPERVISOR_EXEC_CONFIG"]).expect("exec doc");
    assert!(exec_doc.workdir.is_empty());
    assert_eq!(exec_doc.filesystem, init_doc.filesystem);
    let internal: runebox_supervisor::SupervisorConfig =
        serde_json::from_str(&env["SUPERVISOR_INTERNAL_CONFIG"]).expect("internal doc");
    assert_eq!(internal.process.user, "1500");
    assert_eq!(
        internal.filesystem.landlock,
        runebox_supervisor::LandlockMode::Off
    );
    assert!(!internal.seccomp && internal.report_path.is_empty());
    let vols = ps.volumes.expect("volumes");
    for name in ["runebox-state", "runebox-supervisor"] {
        let v = vols.iter().find(|v| v.name == name).expect(name);
        assert_eq!(
            v.empty_dir.as_ref().and_then(|e| e.medium.as_deref()),
            Some("Memory")
        );
    }
}

#[test]
fn strict_egress_init_gets_the_configured_resolvers() {
    let spec = Spec {
        network: runebox_charter::Network {
            default: "deny".into(),
            enforce: "strict".into(),
            ..runebox_charter::Network::default()
        },
        ..Spec::default()
    };
    let id = "0123456789abcdef0123456789abcdef";
    let init = |cfg: &BackendConfig| {
        let pod = sandbox_pod(id, &spec, &BTreeMap::new(), cfg, None);
        pod.spec
            .expect("spec")
            .init_containers
            .expect("init")
            .into_iter()
            .find(|c| c.name == EGRESS_INIT)
            .expect("egress-init")
    };
    // Unset: the init container reads the Pod's resolv.conf itself.
    assert!(init(&BackendConfig::default()).env.is_none());
    let cfg = BackendConfig::default().with(crate::config::DNS_RESOLVERS_ENV, " 10.0.0.10 ");
    assert_eq!(
        env_of(&init(&cfg))[crate::config::DNS_RESOLVERS_ENV],
        "10.0.0.10"
    );
}

#[test]
fn strict_egress_init_installs_the_supervisor() {
    let ps = supervised_pod(runebox_charter::Network {
        default: "deny".into(),
        enforce: "strict".into(),
        ..runebox_charter::Network::default()
    });
    let init = ps.init_containers.expect("init");
    assert_eq!(init.len(), 1, "no extra init container");
    let egress_init = &init[0];
    assert_eq!(egress_init.name, EGRESS_INIT);
    let command = egress_init.command.clone().expect("command");
    assert!(command[2].contains(K8S_SUPERVISOR_BIN), "{command:?}");
    assert!(
        command[2].ends_with(&format!("exec {EGRESS_IMAGE_PROXY} \"$@\"")),
        "{command:?}"
    );
    // The proxy's own arguments are untouched.
    assert_eq!(
        egress_init.args.clone().expect("args")[0],
        "--setup-iptables"
    );
    assert!(env_of(egress_init).contains_key("SUPERVISOR_CONFIG"));
}

#[test]
fn supervisor_needs_an_identity_from_the_charter() {
    let err = plan_supervisor(&supervisor_spec("", true)).expect_err("required");
    assert!(matches!(err, BackendError::Unsupported(_)), "{err}");
    assert!(err.to_string().contains("run_as_user"), "{err}");
    assert!(
        plan_supervisor(&supervisor_spec("", false))
            .expect("best effort")
            .is_none()
    );
    assert!(plan_supervisor(&supervisor_spec("root", true)).is_err());
}

#[test]
fn supervisor_refusals_fail_the_wait() {
    let st = pod_status(serde_json::json!({
        "phase": "Running",
        "containerStatuses": [
            {"name": "sandbox", "ready": false, "restartCount": 1, "image": "i", "imageID": "",
             "state": {"waiting": {"reason": "CrashLoopBackOff"}},
             "lastState": {"terminated": {"exitCode": 77, "reason": "Error",
               "message": "runebox-supervisor: refusing to start the agent: landlock = \"required\" but the kernel has no Landlock\n"}}}
        ]
    }));
    assert_eq!(
        supervisor_start_failure(&st).as_deref(),
        Some(
            "container sandbox: exit 77: runebox-supervisor: refusing to start the agent: landlock = \"required\" but the kernel has no Landlock"
        )
    );
    let st = pod_status(serde_json::json!({
        "phase": "Pending",
        "initContainerStatuses": [
            {"name": "supervisor", "ready": false, "restartCount": 0, "image": "i", "imageID": "",
             "state": {"terminated": {"exitCode": 1, "reason": "Error",
               "message": "runebox-supervisor: the egress image has no /usr/local/bin/runebox-supervisor"}}}
        ]
    }));
    assert!(
        supervisor_start_failure(&st)
            .is_some_and(|m| m.starts_with("container supervisor: exit 1: ")),
    );
    // The agent's own exit is not a refusal.
    let st = pod_status(serde_json::json!({
        "phase": "Running",
        "containerStatuses": [
            {"name": "sandbox", "ready": true, "restartCount": 1, "image": "i", "imageID": "",
             "state": {"running": {}},
             "lastState": {"terminated": {"exitCode": 1, "reason": "Error"}}}
        ]
    }));
    assert_eq!(supervisor_start_failure(&st), None);
}

#[test]
fn copy_file_script() {
    let cmd = copy_file_command("0600", "/root/.gitconfig");
    assert_eq!(cmd[0], "sh");
    assert_eq!(
        cmd[2],
        r#"set -e; mkdir -p "$(dirname "$1")"; cat > "$1"; chmod 0600 "$1"; chown root:root "$1" 2>/dev/null || true"#
    );
    assert_eq!(cmd[4], "/root/.gitconfig");
}

fn deny() -> runebox_charter::Network {
    runebox_charter::Network {
        default: "deny".into(),
        enforce: "strict".into(),
        ..runebox_charter::Network::default()
    }
}

fn level(pod: &Pod) -> PsaLevel {
    pod_security(pod).level
}

#[test]
fn sandbox_user_is_numeric_on_kubernetes() {
    assert_eq!(
        sandbox_user("").expect("default"),
        (K8S_DEFAULT_SANDBOX_UID, K8S_DEFAULT_SANDBOX_UID)
    );
    assert_eq!(sandbox_user("1500").expect("uid"), (1500, 1500));
    assert_eq!(sandbox_user(" 1500:2000 ").expect("uid:gid"), (1500, 2000));
    assert_eq!(sandbox_user("root").expect("root"), (0, 0));
    assert_eq!(sandbox_user("0:0").expect("0:0"), (0, 0));
    for bad in ["agent", "1500:staff", "-1"] {
        let err = sandbox_user(bad).expect_err(bad).to_string();
        assert!(err.contains("numeric"), "{err}");
    }
}

#[test]
fn plain_pods_meet_restricted() {
    for network in [
        runebox_charter::Network::default(),
        runebox_charter::Network {
            rules: vec![runebox_charter::NetworkRule {
                verdict: "deny".into(),
                hostname: "blocked.example".into(),
                cidr: String::new(),
            }],
            ..runebox_charter::Network::default()
        },
    ] {
        let pod = plain_pod(&BackendConfig::default(), network);
        let p = pod_security(&pod);
        assert_eq!(p.level, PsaLevel::Restricted, "{:?}", p.reasons);
        check_pod_security(&pod, "restricted").expect("admitted");
        let ps = pod.spec.expect("spec");
        let sec = ps.containers[0].security_context.clone().expect("sec");
        assert_eq!(sec.run_as_non_root, Some(true));
        assert_eq!(sec.run_as_user, Some(K8S_DEFAULT_SANDBOX_UID));
        assert_eq!(sec.run_as_group, Some(K8S_DEFAULT_SANDBOX_UID));
        let pod_sec = ps.security_context.expect("pod sec");
        assert_eq!(pod_sec.fs_group, Some(K8S_DEFAULT_SANDBOX_UID));
        assert_eq!(
            pod_sec.seccomp_profile.expect("seccomp").type_,
            "RuntimeDefault"
        );
        for c in &ps.containers {
            let sec = c.security_context.clone().expect("sec");
            assert_eq!(sec.allow_privilege_escalation, Some(false), "{}", c.name);
            assert_eq!(sec.run_as_non_root, Some(true), "{}", c.name);
            assert_eq!(
                sec.capabilities.and_then(|c| c.drop),
                Some(vec!["ALL".to_owned()]),
                "{}",
                c.name
            );
        }
        assert!(ps.host_network.is_none() && ps.host_pid.is_none());
        assert!(ps.volumes.iter().flatten().all(|v| v.host_path.is_none()));
    }
}

#[test]
fn host_user_sets_the_sandbox_identity() {
    let pod_for = |user: &str| {
        let spec = Spec {
            user: user.into(),
            ..Spec::default()
        };
        sandbox_pod(
            "abc",
            &spec,
            &BTreeMap::new(),
            &BackendConfig::default(),
            None,
        )
    };
    let pod = pod_for("1500:2000");
    assert_eq!(level(&pod), PsaLevel::Restricted);
    let ps = pod.spec.expect("spec");
    let sec = ps.containers[0].security_context.clone().expect("sec");
    assert_eq!(
        (sec.run_as_user, sec.run_as_group),
        (Some(1500), Some(2000))
    );
    assert_eq!(ps.security_context.expect("pod").fs_group, Some(2000));

    let root = pod_for("root");
    assert_eq!(level(&root), PsaLevel::Baseline);
    let err = check_pod_security(&root, "restricted")
        .expect_err("root refused")
        .to_string();
    assert!(err.contains("needs Pod Security baseline"), "{err}");
    assert!(err.contains("container \"sandbox\" runs as root"), "{err}");
    assert!(err.contains("RUNEBOX_K8S_PSA_ENFORCE=baseline"), "{err}");
    check_pod_security(&root, "baseline").expect("baseline admits root");
    let ps = root.spec.expect("spec");
    assert_eq!(
        ps.containers[0]
            .security_context
            .clone()
            .expect("sec")
            .run_as_non_root,
        None
    );
    assert_eq!(ps.security_context.expect("pod").fs_group, None);
}

#[test]
fn strict_egress_needs_privileged() {
    let pod = plain_pod(&BackendConfig::default(), deny());
    let p = pod_security(&pod);
    assert_eq!(p.level, PsaLevel::Privileged);
    let above = p.above(PsaLevel::Baseline);
    assert_eq!(
        above,
        [
            "privileged: container \"egress-init\" adds NET_ADMIN",
            "privileged: container \"egress-init\" adds NET_RAW"
        ]
    );
    let err = check_pod_security(&pod, "restricted")
        .expect_err("refused")
        .to_string();
    assert!(err.contains("RUNEBOX_K8S_PSA_ENFORCE=privileged"), "{err}");
    check_pod_security(&pod, "privileged").expect("privileged admits it");
    // Everything but the init container still meets restricted.
    let ps = pod.spec.expect("spec");
    for c in &ps.containers {
        let one = Pod {
            spec: Some(PodSpec {
                containers: vec![c.clone()],
                security_context: ps.security_context.clone(),
                ..PodSpec::default()
            }),
            ..Pod::default()
        };
        assert_eq!(level(&one), PsaLevel::Restricted, "{}", c.name);
    }
}

#[test]
fn supervisor_needs_baseline() {
    let ps = supervised_pod(runebox_charter::Network::default());
    let pod = Pod {
        spec: Some(ps.clone()),
        ..Pod::default()
    };
    assert_eq!(level(&pod), PsaLevel::Baseline);
    check_pod_security(&pod, "baseline").expect("baseline admits it");
    let sec = ps.containers[0].security_context.clone().expect("sec");
    assert_eq!(sec.run_as_user, Some(0));
    assert_eq!(sec.run_as_non_root, None);
}

#[test]
fn namespace_enforces_restricted_by_default() {
    let ns = namespace_object("runebox", BackendConfig::default().psa_enforce_level());
    let labels = ns.metadata.labels.expect("labels");
    for mode in ["enforce", "warn", "audit"] {
        assert_eq!(
            labels[&format!("pod-security.kubernetes.io/{mode}")],
            "restricted",
            "{mode}"
        );
    }
}
