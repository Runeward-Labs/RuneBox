//! Engine CLI arguments, output parsing, workspace projection and PTY attach.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use chrono::Utc;
use runebox_charter::File;
use tokio::io::AsyncBufReadExt;
#[cfg(unix)]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

use crate::config::BackendConfig;
use crate::decision_follow;
use crate::error::{BackendError, Result};
use crate::incell::{
    BROKER_CA_DIR, SUPERVISOR_BIN, SUPERVISOR_CAPS, SUPERVISOR_STATE_DIR, SupervisorPlan,
    supervised_command,
};
use crate::pathutil::{self, expand_home};
#[cfg(unix)]
use crate::streams::exit_string;
#[cfg(unix)]
use crate::types::PtyStream;
use crate::types::{ExecRequest, Sandbox, Spec, default_command, default_shell};
use crate::validate::validate_seed_dir;
use crate::{LABEL_ID, LABEL_MANAGED, LABEL_PROFILE, LABEL_VOLUME, container_name, volume_name};

use super::SIDECAR_BROKER_CONFIG;

/// Inputs to [`docker_run_args`] decided during create.
#[derive(Debug, Clone, Copy)]
pub(crate) struct RunPlan<'a> {
    pub(crate) runtime: &'a str,
    pub(crate) id: &'a str,
    pub(crate) workdir: &'a str,
    /// Strict-egress sidecar whose network namespace the sandbox joins.
    pub(crate) egress_container: Option<&'a str>,
    /// Cooperative egress through the in-process host proxy.
    pub(crate) cooperative: bool,
    pub(crate) egress_env: &'a [(String, String)],
    /// Runs the agent under the supervisor (PID 1).
    pub(crate) supervisor: Option<&'a SupervisorPlan>,
    /// Gives the sandbox a directory for the broker CA and trust bundle.
    pub(crate) broker_ca: bool,
    /// `--storage-opt size` in bytes (0 = none; see [`disk_quota`]).
    pub(crate) disk_bytes: i64,
}

impl RunPlan<'_> {
    /// Whether files must be copied in between create and start.
    fn staged(&self) -> bool {
        self.supervisor.is_some() || self.broker_ca
    }
}

/// The `run -d ...` argv for a sandbox container.
pub(crate) fn docker_run_args(plan: &RunPlan<'_>, spec: &Spec, cfg: &BackendConfig) -> Vec<String> {
    let id = plan.id;
    let vol = volume_name(id);
    // Staged sandboxes are created stopped, get their files, then start.
    let mut a: Vec<String> = if plan.staged() {
        vec!["create".into()]
    } else {
        vec!["run".into(), "-d".into()]
    };
    a.extend([
        "--name".into(),
        container_name(id),
        "--label".into(),
        kv(LABEL_MANAGED, "true"),
        "--label".into(),
        kv(LABEL_PROFILE, &spec.profile),
        "--label".into(),
        kv(LABEL_ID, id),
        "--label".into(),
        kv(LABEL_VOLUME, &vol),
        "-w".into(),
        plan.workdir.into(),
        "-v".into(),
        format!("{vol}:{}", plan.workdir),
    ]);
    if let Some(sup) = plan.supervisor {
        a.extend(["-v".into(), SUPERVISOR_STATE_DIR.into()]);
        for (k, v) in crate::incell::supervised_labels(sup) {
            a.extend(["--label".into(), kv(&k, &v)]);
        }
    }
    if plan.broker_ca {
        a.extend(["-v".into(), BROKER_CA_DIR.into()]);
    }
    if let Some(ctr) = plan.egress_container {
        // Enforcement is transparent at L3: no proxy env, no host gateway.
        a.extend(["--network".into(), format!("container:{ctr}")]);
    }
    if plan.cooperative {
        if plan.runtime == "docker" {
            a.extend([
                "--add-host".into(),
                "host.docker.internal:host-gateway".into(),
            ]);
        }
        // Only HTTP(S) is proxied; stop IPv6 from bypassing it.
        a.extend(
            [
                "--sysctl",
                "net.ipv6.conf.all.disable_ipv6=1",
                "--sysctl",
                "net.ipv6.conf.default.disable_ipv6=1",
            ]
            .map(String::from),
        );
    }
    if !spec.runtime_class.is_empty() {
        a.extend(["--runtime".into(), spec.runtime_class.clone()]);
    }
    a.extend(["--cap-drop", "ALL"].map(String::from));
    if plan.supervisor.is_some() {
        // PID 1 starts as root with just enough to switch identity; the
        // supervisor clears every capability before the agent runs.
        for cap in SUPERVISOR_CAPS {
            a.extend(["--cap-add".into(), cap.into()]);
        }
    }
    a.extend(["--security-opt", "no-new-privileges"].map(String::from));
    if !spec.seccomp.is_empty() {
        a.extend(["--security-opt".into(), format!("seccomp={}", spec.seccomp)]);
    }
    if !spec.apparmor.is_empty() {
        a.extend([
            "--security-opt".into(),
            format!("apparmor={}", spec.apparmor),
        ]);
    }
    if spec.read_only {
        // Writable tmpfs /tmp; the workspace volume stays writable.
        a.extend(["--read-only", "--tmpfs", "/tmp:rw,exec,nosuid,size=512m"].map(String::from));
    }
    let pids = cfg.default_pids_limit();
    if pids > 0 {
        a.extend(["--pids-limit".into(), pids.to_string()]);
    }
    if plan.disk_bytes > 0 {
        a.extend(["--storage-opt".into(), format!("size={}", plan.disk_bytes)]);
    }
    if plan.supervisor.is_some() {
        // The agent identity lives in the supervisor config.
        a.extend(["-u".into(), "0:0".into()]);
    } else if !spec.user.is_empty() {
        a.extend(["-u".into(), spec.user.clone()]);
    }
    for (k, v) in &spec.env {
        a.extend(["-e".into(), format!("{k}={v}")]);
    }
    for (k, v) in plan.egress_env {
        a.extend(["-e".into(), format!("{k}={v}")]);
    }
    for (k, v) in &spec.labels {
        a.extend(["--label".into(), kv(k, v)]);
    }
    let mem = cfg.sandbox_memory_bytes(spec.resources.memory_bytes);
    if mem > 0 {
        a.extend(["--memory".into(), mem.to_string()]);
    }
    let nano = cfg.sandbox_nano_cpus(spec.resources.nano_cpus);
    if nano > 0 {
        a.extend(["--cpus".into(), format!("{:.3}", nano as f64 / 1e9)]);
    }
    let command = if plan.supervisor.is_some() {
        // The agent command is in the supervisor config.
        let mut c = vec![SUPERVISOR_BIN.to_owned()];
        c.extend(SupervisorPlan::init_args());
        c
    } else if spec.command.is_empty() {
        default_command()
    } else {
        spec.command.clone()
    };
    // Override the entrypoint so the Charter picks the real keep-alive
    // executable (needed for application images such as headless Chrome).
    let (entry, rest) = command
        .split_first()
        .map_or(("", &[][..]), |(e, r)| (e.as_str(), r));
    a.extend(["--entrypoint".into(), entry.into(), run_image(spec)]);
    a.extend(rest.iter().cloned());
    a
}

pub(super) fn run_image(spec: &Spec) -> String {
    if spec.image.is_empty() {
        crate::config::DEFAULT_IMAGE.to_owned()
    } else {
        spec.image.clone()
    }
}

/// The `run -d ...` argv for the strict-egress sidecar.
///
/// With `host_gateway` (the Docker engine; Podman adds
/// `host.containers.internal` itself) the sidecar maps
/// `host.docker.internal` to the host gateway, as the cooperative path did,
/// so an endpoint on the host can be named. The sandbox shares the
/// sidecar's network namespace and hosts file. The name grants nothing on
/// its own: every connection to it is still redirected to the proxy and
/// judged by the policy.
pub(crate) fn egress_run_args(
    id: &str,
    policy_json: &str,
    cfg: &BackendConfig,
    broker: bool,
    host_gateway: bool,
) -> Vec<String> {
    // With a broker the sidecar is created stopped so its document can be
    // copied in before it starts.
    let mut a: Vec<String> = if broker {
        vec!["create".into()]
    } else {
        vec!["run".into(), "-d".into()]
    };
    a.extend([
        "--name".into(),
        egress_container_name(id),
        "--label".into(),
        kv(LABEL_MANAGED, "true"),
        "--label".into(),
        kv(LABEL_ID, id),
        "--cap-add".into(),
        "NET_ADMIN".into(),
        "--cap-add".into(),
        "NET_RAW".into(),
        // The egress image runs as an unprivileged USER; the sidecar must
        // start as root to install the iptables rules, then drops to the
        // proxy uid itself.
        "-u".into(),
        "0:0".into(),
        "-e".into(),
        format!("RUNEBOX_EGRESS_POLICY={policy_json}"),
    ]);
    if host_gateway {
        a.extend([
            "--add-host".into(),
            "host.docker.internal:host-gateway".into(),
        ]);
    }
    let resolvers = cfg.dns_resolvers();
    if !resolvers.is_empty() {
        a.extend(["-e".into(), format!("RUNEBOX_DNS_RESOLVERS={resolvers}")]);
    }
    a.extend([
        cfg.egress_image(),
        "--setup-iptables".into(),
        "--transparent".into(),
        "--redirect-port".into(),
        runebox_egress::STRICT_REDIRECT_PORT.to_string(),
        "--proxy-uid".into(),
        runebox_egress::STRICT_PROXY_UID.to_string(),
    ]);
    if broker {
        a.extend([
            "--broker-config".into(),
            SIDECAR_BROKER_CONFIG.into(),
            "--sandbox-id".into(),
            id.into(),
        ]);
    }
    a
}

/// The `exec ...` argv for a one-shot command; `supervised` runs it under
/// the supervisor's exec mode.
pub(crate) fn docker_exec_args(id: &str, req: &ExecRequest, supervised: bool) -> Vec<String> {
    let mut a = vec!["exec".to_owned()];
    if !req.workdir.is_empty() {
        a.extend(["-w".into(), req.workdir.clone()]);
    }
    for (k, v) in &req.env {
        a.extend(["-e".into(), format!("{k}={v}")]);
    }
    a.push(container_name(id));
    if supervised {
        a.extend(supervised_command(&req.command));
    } else {
        a.extend(req.command.iter().cloned());
    }
    a
}

/// The `exec -i [-t] ...` argv for an interactive session.
pub(crate) fn docker_attach_args(
    id: &str,
    tty: bool,
    command: &[String],
    supervised: bool,
) -> Vec<String> {
    let mut a = vec!["exec".to_owned(), "-i".to_owned()];
    if tty {
        a.push("-t".into());
    }
    a.push(container_name(id));
    let command = if command.is_empty() {
        default_shell()
    } else {
        command.to_vec()
    };
    if supervised {
        a.extend(supervised_command(&command));
    } else {
        a.extend(command);
    }
    a
}

/// Name of the strict-egress sidecar container for a sandbox.
pub fn egress_container_name(id: &str) -> String {
    format!("runebox-egress-{id}")
}

pub(super) fn kv(k: &str, v: &str) -> String {
    format!("{k}={v}")
}

/// Rejects a seed source that is not an existing directory or falls outside
/// the `copy_from` allowlist.
pub(crate) fn check_seed_dir(src_dir: &Path, cfg: &BackendConfig) -> Result<()> {
    let src = src_dir.display().to_string();
    match std::fs::metadata(src_dir) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => {
            return Err(BackendError::msg(format!(
                "copy_from {src:?} must be an existing directory: <nil>"
            )));
        }
        Err(e) => {
            return Err(BackendError::msg(format!(
                "copy_from {src:?} must be an existing directory: {e}"
            )));
        }
    }
    validate_seed_dir(src_dir, cfg.copy_from_roots())
}

/// The bytes a `[[file]]` projects, or `None` when it has no source.
pub(crate) fn projected_data(f: &File) -> Result<Option<Vec<u8>>> {
    if !f.content.is_empty() {
        return Ok(Some(f.content.clone().into_bytes()));
    }
    if !f.file.is_empty() {
        return std::fs::read(expand_home(&f.file))
            .map(Some)
            .map_err(|e| BackendError::io(format!("read projected file {:?}", f.file), e));
    }
    Ok(None)
}

/// The numeric mode a `[[file]]` lands with (`0444` when unset).
pub(crate) fn projection_mode(mode: &str) -> u32 {
    if mode.is_empty() {
        return 0o444;
    }
    u32::from_str_radix(mode, 8).map_or(0o444, |m| m & 0o7777)
}

/// Splits a clean absolute target into its parent directory and file name.
pub(super) fn split_target(target: &str) -> (String, String) {
    let dir = pathutil::dir(target);
    let base = target.rsplit('/').next().unwrap_or(target).to_owned();
    (dir, base)
}

/// A tar holding one regular file `name` with `data` and `mode`, owned by
/// uid/gid 0 (the extracting user's ids apply with `--no-same-owner`).
pub(crate) fn projection_tar(name: &str, data: &[u8], mode: u32) -> std::io::Result<Vec<u8>> {
    let mut header = tar::Header::new_ustar();
    header.set_entry_type(tar::EntryType::Regular);
    header.set_path(name)?;
    header.set_size(data.len() as u64);
    header.set_mode(mode);
    header.set_uid(0);
    header.set_gid(0);
    header.set_mtime(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
    );
    header.set_cksum();
    let mut b = tar::Builder::new(Vec::new());
    b.append(&header, data)?;
    b.into_inner()
}

/// Parses `ps --format '{{json .}}'` lines into sandboxes.
/// The name and label prefix sandboxes had before v0.4.4.
pub(super) const LEGACY_PREFIX: &str = "runeward";

/// Parses `ps` rows whose labels start with `prefix` (`runebox`, or the
/// legacy prefix).
pub(super) fn parse_ps(out: &str, backend: &str, prefix: &str) -> Vec<Sandbox> {
    #[derive(serde::Deserialize)]
    #[serde(rename_all = "PascalCase")]
    struct Row {
        #[serde(default)]
        labels: serde_json::Value,
        #[serde(default)]
        image: String,
        #[serde(default)]
        state: String,
    }
    out.trim()
        .lines()
        .filter(|l| !l.is_empty())
        .filter_map(|l| serde_json::from_str::<Row>(l).ok())
        .map(|row| {
            let labels = match &row.labels {
                serde_json::Value::String(s) => parse_labels(s),
                // Podman reports labels as an object.
                serde_json::Value::Object(m) => m
                    .iter()
                    .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_owned()))
                    .collect(),
                _ => HashMap::new(),
            };
            Sandbox {
                id: labels
                    .get(&format!("{prefix}.id"))
                    .cloned()
                    .unwrap_or_default(),
                profile: labels
                    .get(&format!("{prefix}.profile"))
                    .cloned()
                    .unwrap_or_default(),
                backend: backend.to_owned(),
                image: row.image,
                status: row.state,
                ..Sandbox::default()
            }
        })
        .collect()
}

pub(super) fn parse_labels(s: &str) -> HashMap<String, String> {
    s.split(',')
        .filter_map(|pair| pair.split_once('='))
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect()
}

/// Runs `bin args` on a fresh pseudo-terminal, wiring it to the stream.
/// Stdin EOF closes the terminal (ending the session), as in Go.
#[cfg(unix)]
pub(super) async fn pty_attach(bin: &Path, args: Vec<String>, s: PtyStream) -> Result<()> {
    let PtyStream {
        stdin,
        stdout,
        mut resize,
        ..
    } = s;
    let (pty, pts) =
        pty_process::open().map_err(|e| BackendError::msg(format!("start pty: {e}")))?;
    let mut child = pty_process::Command::new(bin)
        .args(&args)
        .kill_on_drop(true)
        .spawn(pts)
        .map_err(|e| BackendError::msg(format!("start pty: {e}")))?;
    let (mut rd, mut wr) = pty.into_split();
    let (eof_tx, eof_rx) = tokio::sync::oneshot::channel::<()>();
    let has_stdin = stdin.is_some();
    let input = tokio::spawn(async move {
        let mut stdin = stdin;
        let mut buf = vec![0u8; 8 * 1024];
        loop {
            let read = async {
                match stdin.as_mut() {
                    Some(r) => r.read(&mut buf).await,
                    None => std::future::pending().await,
                }
            };
            let size = async {
                match resize.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                n = read => match n {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if wr.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                },
                sz = size => match sz {
                    Some(sz) => {
                        let _ = wr.resize(pty_process::Size::new(sz.rows, sz.cols));
                    }
                    None => resize = None,
                },
            }
        }
        let _ = eof_tx.send(());
    });
    let stdin_closed = async move {
        if has_stdin && eof_rx.await.is_ok() {
            return;
        }
        std::future::pending::<()>().await;
    };
    let mut stdout = stdout;
    let output = async {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            match rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if let Some(w) = stdout.as_mut()
                        && (w.write_all(&buf[..n]).await.is_err() || w.flush().await.is_err())
                    {
                        stdout = None;
                    }
                }
            }
        }
    };
    tokio::select! {
        () = output => {}
        () = stdin_closed => {}
    }
    input.abort();
    let _ = input.await;
    drop(rd);
    let status = child
        .wait()
        .await
        .map_err(|e| BackendError::msg(format!("wait for pty session: {e}")))?;
    if status.success() {
        Ok(())
    } else {
        Err(BackendError::msg(exit_string(status)))
    }
}

/// One attempt to follow `name`'s log from `since` (`docker logs -f
/// --timestamps`): gone when the container no longer exists, failed while it
/// is not running.
pub(super) async fn open_sidecar_log(
    bin: PathBuf,
    name: String,
    since: Option<chrono::DateTime<Utc>>,
) -> decision_follow::Attach {
    use decision_follow::Attach;
    let state = Command::new(&bin)
        .args(["inspect", "-f", "{{.State.Running}}", &name])
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .output()
        .await;
    match state {
        Err(e) => return Attach::Failed(format!("run {}: {e}", bin.display())),
        Ok(o) if !o.status.success() => {
            let err = String::from_utf8_lossy(&o.stderr).to_lowercase();
            return if err.contains("no such") {
                Attach::Gone
            } else {
                Attach::Failed(format!("inspect the egress sidecar: {}", err.trim()))
            };
        }
        Ok(o) if String::from_utf8_lossy(&o.stdout).trim() != "true" => {
            return Attach::Failed("the egress sidecar is not running".into());
        }
        Ok(_) => {}
    }
    let mut cmd = Command::new(&bin);
    cmd.args(["logs", "-f", "--timestamps"]);
    if let Some(ts) = since {
        cmd.args(["--since", &decision_follow::since_arg(ts)]);
    }
    cmd.arg(&name)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return Attach::Failed(format!("follow the egress sidecar log: {e}")),
    };
    let Some(out) = child.stdout.take() else {
        return Attach::Failed("follow the egress sidecar log: no stdout".into());
    };
    let lines = tokio::io::BufReader::new(out).lines();
    let stream = futures_util::stream::unfold((lines, child), |(mut lines, child)| async move {
        match lines.next_line().await {
            Ok(Some(l)) => Some((l, (lines, child))),
            _ => None,
        }
    });
    Attach::Lines(Box::pin(stream))
}
