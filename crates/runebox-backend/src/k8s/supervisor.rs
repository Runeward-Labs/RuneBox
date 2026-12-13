//! Supervisor planning and Pod start-failure diagnosis.

use k8s_openapi::api::core::v1::{
    Capabilities, Container, EmptyDirVolumeSource, ExecAction, PodStatus, Probe, SecurityContext,
    Volume, VolumeMount,
};

use crate::config::BackendConfig;
use crate::error::{BackendError, Result};
use crate::incell::{
    SUPERVISOR_CAPS, SUPERVISOR_REPORT_PATH, SUPERVISOR_STATE_DIR, SupervisorPlan,
};
use crate::types::SupervisorSpec;

use super::{
    CONTAINER_START_FAILED, EGRESS_IMAGE_PROXY, EGRESS_IMAGE_SUPERVISOR, EGRESS_INIT,
    K8S_CONTAINER, K8S_SUPERVISOR_BIN, K8S_SUPERVISOR_DIR, K8S_SUPERVISOR_INIT,
    K8S_SUPERVISOR_INTERNAL_CONFIG, SUPERVISOR_REFUSALS, SUPERVISOR_STARTUP_PROBES, env_var,
};

/// Resolves the supervisor plan for a create. Kubernetes cannot read an
/// image's `USER`, so the agent identity must come from the Charter
/// (`[process] run_as_user` or `host.user`): without one a required
/// supervisor is refused and a best-effort one is skipped, which the control
/// plane records.
pub(super) fn plan_supervisor(s: &SupervisorSpec) -> Result<Option<SupervisorPlan>> {
    if s.config.process.user.trim().is_empty() {
        if s.required {
            return Err(BackendError::Unsupported(
                "the in-sandbox supervisor needs a non-root agent identity and Kubernetes cannot read the image's USER: set [process] run_as_user (or host.user)".into(),
            ));
        }
        tracing::warn!(target: "runebox_backend", "no agent identity in the Charter ([process] run_as_user or host.user); running without in-sandbox confinement (best effort)");
        return Ok(None);
    }
    SupervisorPlan::new(s.config.clone(), "").map(Some)
}

/// The install step's script: copies the supervisor from the egress image
/// into [`K8S_SUPERVISOR_DIR`] and writes the three config documents from
/// the environment into the root-only state directory.
pub(super) fn supervisor_install_script() -> String {
    let state = SUPERVISOR_STATE_DIR;
    format!(
        "set -e; umask 077; \
if [ ! -x {EGRESS_IMAGE_SUPERVISOR} ]; then echo 'runebox-supervisor: the egress image has no {EGRESS_IMAGE_SUPERVISOR}; build it from deploy/Dockerfile.egress' >&2; exit 1; fi; \
cp {EGRESS_IMAGE_SUPERVISOR} {K8S_SUPERVISOR_BIN}; chmod 0555 {K8S_SUPERVISOR_DIR} {K8S_SUPERVISOR_BIN}; \
printf '%s\\n' \"$SUPERVISOR_CONFIG\" > {state}/supervisor.json; \
printf '%s\\n' \"$SUPERVISOR_EXEC_CONFIG\" > {state}/supervisor-exec.json; \
printf '%s\\n' \"$SUPERVISOR_INTERNAL_CONFIG\" > {K8S_SUPERVISOR_INTERNAL_CONFIG}; \
chmod 0700 {state}"
    )
}

/// The document [`K8S_SUPERVISOR_INTERNAL_CONFIG`] holds.
pub(super) fn internal_config(plan: &SupervisorPlan) -> runebox_supervisor::SupervisorConfig {
    let mut c = plan.exec.clone();
    c.filesystem = runebox_supervisor::FilesystemConfig {
        landlock: runebox_supervisor::LandlockMode::Off,
        ..runebox_supervisor::FilesystemConfig::default()
    };
    c.seccomp = false;
    c.report_path.clear();
    c.report_stderr = false;
    c
}

/// The emptyDirs a supervised Pod adds: the state directory (config
/// documents and report) and the binary. Memory-backed, so a VM runtime
/// without a shared filesystem (Kata with Firecracker) keeps them in the
/// guest without a drive.
pub(super) fn supervisor_volumes() -> Vec<Volume> {
    ["runebox-state", "runebox-supervisor"]
        .map(|name| Volume {
            name: name.into(),
            empty_dir: Some(EmptyDirVolumeSource {
                medium: Some("Memory".into()),
                ..EmptyDirVolumeSource::default()
            }),
            ..Volume::default()
        })
        .to_vec()
}

pub(super) fn supervisor_mounts(binary_read_only: bool) -> Vec<VolumeMount> {
    vec![
        VolumeMount {
            name: "runebox-state".into(),
            mount_path: SUPERVISOR_STATE_DIR.into(),
            ..VolumeMount::default()
        },
        VolumeMount {
            name: "runebox-supervisor".into(),
            mount_path: K8S_SUPERVISOR_DIR.into(),
            read_only: binary_read_only.then_some(true),
            ..VolumeMount::default()
        },
    ]
}

/// Runs the sandbox container under the supervisor, as on Docker: PID 1 is
/// [`K8S_SUPERVISOR_BIN`] `init`, starting as root with only
/// [`SUPERVISOR_CAPS`] added to an otherwise empty set (no privilege
/// escalation, so `no_new_privs` holds), and the agent identity is in the
/// config document. The binary comes from the egress image, never the
/// sandbox image: the strict-egress init container installs it when the Pod
/// has one (sparing a Firecracker drive); otherwise the returned init
/// container does.
pub(super) fn supervise_pod(
    plan: &SupervisorPlan,
    sandbox: &mut Container,
    init_containers: &mut [Container],
    cfg: &BackendConfig,
) -> Option<Container> {
    let mut command = vec![K8S_SUPERVISOR_BIN.to_owned()];
    command.extend(SupervisorPlan::init_args());
    sandbox.command = Some(command);
    let sec = sandbox
        .security_context
        .get_or_insert_with(SecurityContext::default);
    sec.run_as_user = Some(0);
    sec.run_as_group = Some(0);
    sec.run_as_non_root = None;
    sec.capabilities = Some(Capabilities {
        add: Some(SUPERVISOR_CAPS.map(String::from).to_vec()),
        drop: Some(vec!["ALL".into()]),
    });
    sandbox
        .volume_mounts
        .get_or_insert_with(Vec::new)
        .extend(supervisor_mounts(true));
    // A refusal shows in the container status.
    sandbox.termination_message_policy = Some("FallbackToLogsOnError".into());
    // Ready only once the supervisor reports starting the agent: without a
    // probe the container is ready as soon as PID 1 starts, so a supervisor
    // that refuses at once could pass for a running sandbox.
    sandbox.startup_probe = Some(Probe {
        exec: Some(ExecAction {
            command: Some(
                ["grep", "-q", "\"ok\":true", SUPERVISOR_REPORT_PATH]
                    .map(String::from)
                    .to_vec(),
            ),
        }),
        period_seconds: Some(1),
        failure_threshold: Some(SUPERVISOR_STARTUP_PROBES),
        ..Probe::default()
    });

    let env = vec![
        env_var("SUPERVISOR_CONFIG", &plan.init.to_json()),
        env_var("SUPERVISOR_EXEC_CONFIG", &plan.exec.to_json()),
        env_var(
            "SUPERVISOR_INTERNAL_CONFIG",
            &internal_config(plan).to_json(),
        ),
    ];
    let script = supervisor_install_script();
    if let Some(init) = init_containers.iter_mut().find(|c| c.name == EGRESS_INIT) {
        init.command = Some(vec![
            "/bin/sh".into(),
            "-c".into(),
            format!("{script}; exec {EGRESS_IMAGE_PROXY} \"$@\""),
            "runebox-egress".into(),
        ]);
        init.env.get_or_insert_with(Vec::new).extend(env);
        init.volume_mounts
            .get_or_insert_with(Vec::new)
            .extend(supervisor_mounts(false));
        init.termination_message_policy = Some("FallbackToLogsOnError".into());
        return None;
    }
    Some(Container {
        name: K8S_SUPERVISOR_INIT.into(),
        image: Some(cfg.egress_image()),
        image_pull_policy: Some(cfg.egress_pull_policy().to_owned()),
        command: Some(vec!["/bin/sh".into(), "-c".into(), script]),
        env: Some(env),
        // Root, so the documents are root's own (the sandbox's root reads
        // them without DAC_OVERRIDE), and nothing else.
        security_context: Some(SecurityContext {
            run_as_user: Some(0),
            run_as_group: Some(0),
            allow_privilege_escalation: Some(false),
            read_only_root_filesystem: Some(true),
            capabilities: Some(Capabilities {
                add: None,
                drop: Some(vec!["ALL".into()]),
            }),
            ..SecurityContext::default()
        }),
        volume_mounts: Some(supervisor_mounts(false)),
        termination_message_policy: Some("FallbackToLogsOnError".into()),
        ..Container::default()
    })
}

/// Why a supervised Pod will not start, when its install step failed or the
/// supervisor refused to start the agent (the kubelet would retry both
/// forever): "container NAME: exit CODE: MESSAGE".
pub(crate) fn supervisor_start_failure(status: &PodStatus) -> Option<String> {
    let terminated = |cs: &k8s_openapi::api::core::v1::ContainerStatus| {
        cs.state
            .as_ref()
            .and_then(|s| s.terminated.clone())
            .or_else(|| cs.last_state.as_ref().and_then(|s| s.terminated.clone()))
    };
    let describe = |name: &str, code: i32, message: Option<String>| {
        let message = message.unwrap_or_default();
        format!(
            "container {name}: exit {code}: {}",
            message.trim().lines().last().unwrap_or_default()
        )
    };
    for cs in status.init_container_statuses.iter().flatten() {
        if let Some(t) = terminated(cs)
            && t.exit_code != 0
        {
            return Some(describe(&cs.name, t.exit_code, t.message));
        }
    }
    status
        .container_statuses
        .iter()
        .flatten()
        .filter(|cs| cs.name == K8S_CONTAINER)
        .find_map(|cs| {
            let t = terminated(cs)?;
            SUPERVISOR_REFUSALS
                .contains(&t.exit_code)
                .then(|| describe(&cs.name, t.exit_code, t.message))
        })
}

/// The first container (init, sandbox or sidecar) the runtime could not
/// create or start, as "container NAME: REASON: MESSAGE". A container the
/// kubelet keeps restarting shows the failure in its last state.
pub(crate) fn container_start_failure(status: &PodStatus) -> Option<String> {
    let failed = |reason: Option<&String>| {
        reason.is_some_and(|r| CONTAINER_START_FAILED.contains(&r.as_str()))
    };
    status
        .init_container_statuses
        .iter()
        .chain(status.container_statuses.iter())
        .flatten()
        .find_map(|cs| {
            let current = cs.state.as_ref();
            let last = cs.last_state.as_ref().and_then(|s| s.terminated.as_ref());
            let (reason, message) = if let Some(w) = current.and_then(|s| s.waiting.as_ref())
                && failed(w.reason.as_ref())
            {
                (w.reason.as_ref(), w.message.as_ref())
            } else if let Some(t) = current.and_then(|s| s.terminated.as_ref()).or(last)
                && failed(t.reason.as_ref())
            {
                (t.reason.as_ref(), t.message.as_ref())
            } else {
                return None;
            };
            Some(format!(
                "container {}: {}: {}",
                cs.name,
                reason.map_or("", String::as_str),
                message.map(String::as_str).map_or("", without_backtrace)
            ))
        })
}

/// A runtime error without the stack backtrace a shim may append (Kata's
/// errors carry one, with escaped newlines); it says nothing to a user.
pub(super) fn without_backtrace(message: &str) -> &str {
    let Some((head, _)) = message.split_once("Stack backtrace:") else {
        return message;
    };
    let mut head = head.trim_end();
    while let Some(h) = head.strip_suffix("\\n") {
        head = h.trim_end();
    }
    head
}

/// Whether the sandbox container and every sidecar are ready: a sidecar
/// that never starts (the egress proxy) must fail the create, not leave
/// a sandbox without its policy enforcement.
pub(crate) fn containers_ready(status: &PodStatus) -> bool {
    let statuses = status.container_statuses.as_deref().unwrap_or_default();
    statuses.iter().any(|cs| cs.name == K8S_CONTAINER) && statuses.iter().all(|cs| cs.ready)
}
