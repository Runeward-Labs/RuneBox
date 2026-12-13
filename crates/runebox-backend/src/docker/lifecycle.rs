//! Provisioning, teardown and the `Backend` implementation.

use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Instant;

use async_trait::async_trait;
use chrono::Utc;
use runebox_charter::File;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::backend::{Backend, Reachable};
use crate::egress::{HostProxy, policy_from_network, proxy_env};
use crate::error::{BackendError, Result};
use crate::incell::{SUPERVISOR_REPORT_PATH, ca_env};
use crate::isolation::IsolationTier;
use crate::pathutil;
use crate::seed::{self, filtered_file_stream, join_producer};
#[cfg(unix)]
use crate::streams::merged_output;
use crate::streams::{drain, drain_shared, exit_string, shared, tar_in_error};
use crate::types::{ExecRequest, ExecResult, PtyStream, Sandbox, SnapshotRef, Spec};
use crate::validate::{validate_file_mode, validate_projection_path};
use crate::{LABEL_ID, LABEL_MANAGED, container_name, random_hex, sandbox_id_for, volume_name};

use super::{
    Docker, LEGACY_PREFIX, RunPlan, check_binary_attribution, check_citadel_limit,
    check_engine_runtime, check_strict_egress_runtime, disk_quota, docker_attach_args,
    docker_exec_args, docker_run_args, egress_container_name, kv, parse_ps, projected_data,
    projection_mode, projection_tar, run_image, split_target,
};

impl Docker {
    /// Creates a sandbox, or with `reuse` rebuilds one around the existing
    /// workspace volume of `spec.id` (waking after a control-plane restart).
    /// A failed rebuild never removes the reused volume.
    async fn provision(&self, spec: Spec, reuse: bool) -> Result<Sandbox> {
        check_engine_runtime(&self.runtime_for(&spec.runtime_class))?;
        check_strict_egress_runtime(&spec.network, &self.runtime_for(&spec.runtime_class))?;
        self.check_vm_size(&spec)?;
        if let Some(b) = &spec.broker {
            check_binary_attribution(
                &b.0,
                &spec.network,
                &self.runtime_for(&spec.runtime_class),
                spec.supervisor.is_some(),
            )?;
        }
        let id = sandbox_id_for(&spec)?;
        if !reuse {
            check_citadel_limit(self.list().await?.len(), self.config.max_citadels())?;
        }
        let name = container_name(&id);
        let vol = volume_name(&id);
        let image = run_image(&spec);
        let broker = spec.broker.as_ref().map(|b| Arc::clone(&b.0));
        let supervisor = match &spec.supervisor {
            Some(s) => self.plan_supervisor(&image, s).await?,
            None => None,
        };

        if reuse {
            self.run(&["volume", "inspect", &vol])
                .await
                .map_err(|e| BackendError::msg(format!("workspace volume is gone: {e}")))?;
        } else {
            self.run(&[
                "volume",
                "create",
                "--label",
                &kv(LABEL_MANAGED, "true"),
                "--label",
                &kv(LABEL_ID, &id),
                &vol,
            ])
            .await
            .map_err(|e| BackendError::msg(format!("create workspace volume: {e}")))?;
        }

        let workdir = if spec.workdir.is_empty() {
            "/workspace".to_owned()
        } else {
            spec.workdir.clone()
        };

        let mut host_proxy: Option<HostProxy> = None;
        let mut egress_env = Vec::new();
        let mut egress_ctr: Option<String> = None;
        // A broker needs the proxy in the path even under an open network
        // policy: it is what swaps placeholders for secrets.
        if spec.network.deny_by_default() || broker.is_some() {
            if spec.network.strict_egress() {
                // Transparent L3 enforcement: all TCP is forced through the
                // sidecar's proxy regardless of proxy env vars.
                match self
                    .start_egress_container(&id, &spec.network, broker.as_ref())
                    .await
                {
                    Ok(n) => egress_ctr = Some(n),
                    Err(e) => {
                        if !reuse {
                            self.cleanup(&["volume", "rm", "-f", &vol]).await;
                        }
                        return Err(e);
                    }
                }
            } else {
                // Open network with a broker: the proxy only swaps
                // placeholders for secrets, so HTTP(S)_PROXY is enough.
                match HostProxy::start(policy_from_network(&spec.network), &id, broker.clone())
                    .await
                {
                    Ok(p) => {
                        egress_env = proxy_env(&p.url(self.host_gateway_name()));
                        host_proxy = Some(p);
                    }
                    Err(e) => {
                        if !reuse {
                            self.cleanup(&["volume", "rm", "-f", &vol]).await;
                        }
                        return Err(BackendError::msg(format!("start egress proxy: {e}")));
                    }
                }
            }
        }
        if broker.is_some() {
            egress_env.extend(ca_env());
        }

        let staged = supervisor.is_some() || broker.is_some();
        let plan = RunPlan {
            runtime: self.name(),
            id: &id,
            workdir: &workdir,
            egress_container: egress_ctr.as_deref(),
            cooperative: host_proxy.is_some(),
            egress_env: &egress_env,
            supervisor: supervisor.as_ref(),
            broker_ca: broker.is_some(),
            disk_bytes: disk_quota(&self.config, &self.storage_driver),
        };
        let args = docker_run_args(&plan, &spec, &self.config);

        // Undoes everything made so far: the container (a failed `run` or
        // `create` can leave it behind in the `Created` state, holding the
        // workspace volume), the sidecar, the proxy and, unless rebuilding
        // around a kept workspace, the volume. The container goes first so
        // nothing still references the volume when it is removed.
        let abort = |host_proxy: Option<HostProxy>| {
            let egress_ctr = egress_ctr.clone();
            let name = name.clone();
            let vol = vol.clone();
            let id = id.clone();
            async move {
                drop(host_proxy);
                self.cleanup(&["rm", "-f", "-v", &name]).await;
                if let Some(t) = self.lock().tails.remove(&id) {
                    t.abort();
                }
                if let Some(n) = &egress_ctr {
                    self.cleanup(&["rm", "-f", "-v", n]).await;
                }
                if !reuse {
                    self.cleanup(&["volume", "rm", "-f", &vol]).await;
                }
            }
        };

        if let Err(e) = self.run(&args).await {
            abort(host_proxy).await;
            if let Some(why) = self.explain_vm_failure(&spec, &e) {
                return Err(BackendError::msg(format!(
                    "run container: {why}{}",
                    self.nested_vm_hint(&self.runtime_for(&spec.runtime_class))
                )));
            }
            if !spec.runtime_class.is_empty() {
                return Err(BackendError::msg(format!(
                    "run container with runtime {:?}: is it registered with the docker engine? (see docs/isolation.md): {e}{}",
                    spec.runtime_class,
                    self.nested_vm_hint(&spec.runtime_class)
                )));
            }
            return Err(BackendError::msg(format!("run container: {e}")));
        }
        if staged {
            let started = async {
                self.stage_files(&name, supervisor.as_ref(), broker.as_ref())
                    .await?;
                self.run(&["start", &name]).await
            }
            .await;
            if let Err(e) = started {
                let logs = self
                    .output(&["logs", "--tail", "50", &name])
                    .await
                    .unwrap_or_default();
                abort(host_proxy).await;
                if let Some(why) = self.explain_vm_failure(&spec, &e) {
                    return Err(BackendError::msg(format!(
                        "start container: {why}{}",
                        self.nested_vm_hint(&self.runtime_for(&spec.runtime_class))
                    )));
                }
                let detail = logs.trim();
                return Err(BackendError::msg(if detail.is_empty() {
                    format!("start container: {e}")
                } else {
                    format!("start container: {e}: {detail}")
                }));
            }
        }

        // A detached run can succeed even when its process exits at once.
        if let Err(e) = self.wait_running(&name).await {
            let logs = self
                .output(&["logs", "--tail", "50", &name])
                .await
                .unwrap_or_default();
            abort(host_proxy).await;
            let detail = logs.trim();
            if !detail.is_empty() {
                return Err(BackendError::msg(format!(
                    "container exited during startup: {e}: {detail}"
                )));
            }
            return Err(BackendError::msg(format!(
                "container exited during startup: {e}"
            )));
        }

        {
            let mut st = self.lock();
            if let Some(p) = host_proxy {
                st.proxies.insert(id.clone(), p);
            }
            if let Some(n) = egress_ctr {
                st.egress_ctr.insert(id.clone(), n);
            }
            st.supervised.insert(
                id.clone(),
                supervisor
                    .as_ref()
                    .map(|p| p.agent_user.clone())
                    .unwrap_or_default(),
            );
            if !staged {
                st.plain.insert(id.clone());
            }
        }

        if let Some(plan) = &supervisor {
            // The workspace volume starts owned by whoever owned the image's
            // directory; hand it to the agent. Root holds CHOWN only until
            // the supervisor drops it.
            if let Err(e) = self
                .run(&[
                    "exec",
                    "-u",
                    "0",
                    &name,
                    "chown",
                    &plan.agent_user,
                    &workdir,
                ])
                .await
            {
                tracing::warn!(target: "runebox_backend", "hand workspace {workdir} to {}: {e}", plan.agent_user);
            }
        }

        // Evidence first, before the workspace is populated.
        let assessment = self.assess_isolation(&id, &spec.runtime_class).await;

        if let Some(src) = &spec.seed_dir
            && let Err(e) = self.seed_workspace(&id, &workdir, src).await
        {
            let _ = self.teardown(&id, !reuse).await;
            return Err(e);
        }
        if !spec.files.is_empty()
            && let Err(e) = self.copy_files(&id, &spec.files).await
        {
            let _ = self.teardown(&id, !reuse).await;
            return Err(e);
        }

        Ok(Sandbox {
            id,
            profile: spec.profile.clone(),
            backend: self.name().to_owned(),
            image,
            status: "running".into(),
            created_at: Utc::now(),
            endpoint: String::new(),
            isolation: assessment.tier,
            isolation_evidence: Some(assessment.evidence),
        })
    }

    /// Removes a sandbox's container, sidecar and host-side state; the
    /// workspace volume only with `remove_volume`.
    async fn teardown(&self, id: &str, remove_volume: bool) -> Result<()> {
        let (proxy, egress, tail, plain) = {
            let mut st = self.lock();
            st.supervised.remove(id);
            (
                st.proxies.remove(id),
                st.egress_ctr.remove(id),
                st.tails.remove(id),
                st.plain.remove(id),
            )
        };
        if let Some(p) = proxy {
            p.stop();
        }
        if let Some(t) = tail {
            t.abort();
        }
        if self.lock().legacy.remove(id) {
            // Made by v0.4.3 or earlier: remove it by its old names.
            let old = format!("{LEGACY_PREFIX}-{id}");
            self.cleanup(&["rm", "-f", &format!("{LEGACY_PREFIX}-egress-{id}")])
                .await;
            if remove_volume {
                self.cleanup(&["volume", "rm", "-f", &format!("{LEGACY_PREFIX}-vol-{id}")])
                    .await;
            }
            return self
                .run(&["rm", "-f", "-v", &old])
                .await
                .map_err(|e| BackendError::msg(format!("remove container: {e}")));
        }
        // The label names the volume; when the container is already gone,
        // fall back to the name every sandbox volume is created with.
        let vol = if remove_volume {
            match self.volume_of(id).await {
                Ok(v) if !v.is_empty() => v,
                _ => volume_name(id),
            }
        } else {
            String::new()
        };
        // Anonymous volumes (supervisor state, broker CA) go with the
        // container; only sandboxes created here without them skip `-v`.
        let name = container_name(id);
        let rm: &[&str] = if plain {
            &["rm", "-f", &name]
        } else {
            &["rm", "-f", "-v", &name]
        };
        // Keep going when the container cannot be removed, so the sidecar
        // and volume are still attempted; the error is reported after.
        let removed = self
            .run(rm)
            .await
            .map_err(|e| BackendError::msg(format!("remove container: {e}")));
        // Remove the strict-egress sidecar once nothing shares its netns.
        if let Some(n) = egress {
            self.cleanup(&["rm", "-f", &n]).await;
        }
        if !vol.is_empty() {
            self.cleanup(&["volume", "rm", "-f", &vol]).await;
        }
        removed
    }
}

#[async_trait]
impl Backend for Docker {
    fn name(&self) -> &str {
        if self.runtime.is_empty() {
            "docker"
        } else {
            &self.runtime
        }
    }

    fn isolation_tier(&self) -> IsolationTier {
        self.tier_for("")
    }

    async fn create(&self, spec: Spec) -> Result<Sandbox> {
        self.provision(spec, false).await
    }

    async fn exec(&self, id: &str, req: ExecRequest) -> Result<ExecResult> {
        let supervised = self.supervision(id).await.is_some();
        let args = docker_exec_args(id, &req, supervised);
        let start = Instant::now();
        let mut child = self
            .command(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| BackendError::msg(format!("{} exec: {e}", self.name())))?;
        let ExecRequest {
            timeout,
            stdout: mut out_stream,
            stderr: mut err_stream,
            stream_only,
            ..
        } = req;
        let mut out_buf = Vec::new();
        let mut err_buf = Vec::new();
        let out_r = child.stdout.take();
        let err_r = child.stderr.take();
        let drains = async {
            tokio::join!(
                drain(
                    out_r,
                    (!stream_only).then_some(&mut out_buf),
                    out_stream.as_mut()
                ),
                drain(
                    err_r,
                    (!stream_only).then_some(&mut err_buf),
                    err_stream.as_mut()
                ),
            )
        };
        let waiter = async {
            let deadline = async {
                match timeout {
                    Some(t) if !t.is_zero() => tokio::time::sleep(t).await,
                    _ => std::future::pending().await,
                }
            };
            tokio::select! {
                st = child.wait() => st.map(Some),
                () = deadline => {
                    let _ = child.kill().await;
                    Ok(None)
                }
            }
        };
        let (_, status) = tokio::join!(drains, waiter);
        let status = status.map_err(|e| BackendError::msg(format!("{} exec: {e}", self.name())))?;
        Ok(ExecResult {
            // A timeout kills the CLI; like Go's ExitError this reports -1.
            exit_code: status.and_then(|s| s.code()).unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out_buf).into_owned(),
            stderr: String::from_utf8_lossy(&err_buf).into_owned(),
            duration: start.elapsed(),
        })
    }

    async fn attach_pty(&self, id: &str, s: PtyStream) -> Result<()> {
        let supervised = self.supervision(id).await.is_some();
        let args = docker_attach_args(id, s.tty, &s.command, supervised);
        if s.tty {
            return self.attach_tty(args, s).await;
        }
        let PtyStream {
            stdin,
            stdout,
            stderr,
            ..
        } = s;
        let mut cmd = self.command(&args);
        cmd.stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
        // Without a separate stderr writer, stderr shares stdout's: on Unix
        // through one pipe, so the two keep the order they were written in.
        #[cfg(unix)]
        let merged = match (&stdout, &stderr) {
            (Some(_), None) => {
                let (out, err, r) = merged_output()
                    .map_err(|e| BackendError::msg(format!("{} exec: {e}", self.name())))?;
                cmd.stdout(out).stderr(err);
                Some(r)
            }
            _ => None,
        };
        #[cfg(not(unix))]
        let merged: Option<tokio::io::Empty> = None;
        if merged.is_none() {
            cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| BackendError::msg(format!("{} exec: {e}", self.name())))?;
        // Close this process's copies of the merged pipe's write ends, so the
        // read end sees EOF when the child exits.
        drop(cmd);
        let child_in = child.stdin.take();
        let out_r: Option<Box<dyn AsyncRead + Unpin + Send>> = match merged {
            Some(r) => Some(Box::new(r)),
            None => child
                .stdout
                .take()
                .map(|r| Box::new(r) as Box<dyn AsyncRead + Unpin + Send>),
        };
        let err_r = child.stderr.take();
        let feed = async move {
            if let (Some(input), Some(w)) = (stdin, child_in) {
                let _ = seed::pump(input, w).await;
            }
        };
        let (out_w, err_w) = match (stdout, stderr) {
            (Some(o), Some(e)) => (Some(shared(o)), Some(shared(e))),
            (Some(o), None) => {
                let o = shared(o);
                (Some(o.clone()), Some(o))
            }
            (None, e) => (None, e.map(shared)),
        };
        let (_, _, _, status) = tokio::join!(
            feed,
            drain_shared(out_r, out_w),
            drain_shared(err_r, err_w),
            child.wait()
        );
        let status = status.map_err(|e| BackendError::msg(format!("{} exec: {e}", self.name())))?;
        if status.success() {
            Ok(())
        } else {
            Err(BackendError::msg(exit_string(status)))
        }
    }

    async fn copy_files(&self, id: &str, files: &[File]) -> Result<()> {
        let name = container_name(id);
        let mut workdir: Option<String> = None;
        let mut as_user: Option<Vec<String>> = None;
        for f in files {
            validate_projection_path(&f.path, self.config.confine_files())?;
            validate_file_mode(&f.mode)?;
            let Some(data) = projected_data(f)? else {
                continue;
            };
            // A relative target lives under the workspace. Resolve it here:
            // `docker exec` starts in the workdir, but anything addressed by
            // path must not depend on that.
            let target = if f.path.starts_with('/') {
                pathutil::clean(&f.path)
            } else {
                let wd = match &workdir {
                    Some(wd) => wd.clone(),
                    None => {
                        let wd = self.workdir(id).await?;
                        workdir = Some(wd.clone());
                        wd
                    }
                };
                pathutil::clean(&format!("{wd}/{}", f.path))
            };
            let (dir, base) = split_target(&target);
            let flags = match &as_user {
                Some(f) => f.clone(),
                None => {
                    let f = self.internal_exec_flags(id).await;
                    as_user = Some(f.clone());
                    f
                }
            };
            if dir != "/" {
                let mut mkdir = vec!["exec".to_owned()];
                mkdir.extend(flags.iter().cloned());
                mkdir.extend([name.clone(), "mkdir".into(), "-p".into(), dir.clone()]);
                let _ = self.run(&mkdir).await;
            }
            // Stream a one-entry tar into `tar -x` running as the sandbox
            // user: the file lands owned by that user at the requested mode
            // without chmod/chown, which fail under --cap-drop ALL (and
            // `docker cp` would keep the host owner).
            let archive = projection_tar(&base, &data, projection_mode(&f.mode))
                .map_err(|e| BackendError::io("build projection archive", e))?;
            let mut args = vec!["exec".to_owned(), "-i".to_owned()];
            args.extend(flags);
            args.extend(
                [
                    name.as_str(),
                    "tar",
                    "--no-same-owner",
                    "-p",
                    "-C",
                    &dir,
                    "-xf",
                    "-",
                ]
                .map(|s| s.to_owned()),
            );
            let (status, stderr) = self
                .run_with_stdin(&args, std::io::Cursor::new(archive))
                .await;
            if let Some(e) = tar_in_error(status, Ok(()), &stderr) {
                return Err(BackendError::msg(format!(
                    "copy file {:?} into sandbox: {e}",
                    f.path
                )));
            }
        }
        Ok(())
    }

    async fn export_workspace(
        &self,
        id: &str,
        w: &mut (dyn AsyncWrite + Send + Unpin),
    ) -> Result<()> {
        let workdir = self.workdir(id).await?;
        self.tar_out(id, &workdir, w)
            .await
            .map_err(|e| BackendError::msg(format!("export workspace: {e}")))
    }

    async fn snapshot(&self, id: &str, name: &str) -> Result<SnapshotRef> {
        let workdir = self.workdir(id).await?;
        let snap_id = random_hex();
        let loc = self.snap_dir.join(format!("{snap_id}.tar"));
        let mut out = tokio::fs::File::create(&loc)
            .await
            .map_err(|e| BackendError::io("create snapshot", e))?;
        if let Err(e) = self.tar_out(id, &workdir, &mut out).await {
            drop(out);
            let _ = std::fs::remove_file(&loc);
            return Err(BackendError::msg(format!("snapshot tar: {e}")));
        }
        drop(out);
        let sum = match seed::hash_file(&loc) {
            Ok(s) => s,
            Err(e) => {
                let _ = std::fs::remove_file(&loc);
                return Err(BackendError::io("snapshot hash", e));
            }
        };
        Ok(SnapshotRef {
            id: snap_id,
            name: name.to_owned(),
            profile: String::new(),
            backend: self.name().to_owned(),
            location: loc.to_string_lossy().into_owned(),
            sha256: sum,
            created: Utc::now(),
        })
    }

    async fn restore(&self, snapshot: &SnapshotRef) -> Result<Sandbox> {
        let spec = Spec {
            profile: snapshot.profile.clone(),
            ..Spec::default()
        };
        self.restore_with_spec(snapshot, spec).await
    }

    async fn restore_with_spec(&self, snapshot: &SnapshotRef, mut spec: Spec) -> Result<Sandbox> {
        if spec.profile.is_empty() {
            spec.profile = snapshot.profile.clone();
        }
        let sb = self.create(spec).await?;
        let res = async {
            let workdir = self.workdir(&sb.id).await?;
            seed::verify_snapshot(snapshot)?;
            let loc = PathBuf::from(&snapshot.location);
            std::fs::metadata(&loc)
                .map_err(|e| BackendError::io(format!("open {}", loc.display()), e))?;
            // Sanitize the archive host-side to prevent tar-slip.
            let (stream, producer) = filtered_file_stream(loc);
            let name = container_name(&sb.id);
            let mut args = vec!["exec".to_owned(), "-i".to_owned()];
            args.extend(self.internal_exec_flags(&sb.id).await);
            args.extend([name.as_str(), "tar", "-C", &workdir, "-xf", "-"].map(|s| s.to_owned()));
            let (status, stderr) = self.run_with_stdin(&args, stream).await;
            let produced = join_producer(producer).await;
            match tar_in_error(status, produced, &stderr) {
                None => Ok(()),
                Some(e) => Err(BackendError::msg(format!("restore untar: {e}"))),
            }
        }
        .await;
        if let Err(e) = res {
            let _ = self.kill(&sb.id).await;
            return Err(e);
        }
        Ok(sb)
    }

    async fn kill(&self, id: &str) -> Result<()> {
        self.teardown(id, true).await
    }

    fn supports_sleep(&self) -> bool {
        true
    }

    /// Stops the container and keeps it, its workspace volume and its
    /// anonymous volumes. The strict-egress sidecar and the cooperative
    /// proxy stay up, so a wake rejoins the same egress path.
    async fn stop(&self, id: &str) -> Result<()> {
        crate::validate_sandbox_id(id)?;
        self.run(&["stop", "-t", "10", &container_name(id)])
            .await
            .map_err(|e| BackendError::msg(format!("stop container: {e}")))
    }

    /// Restarts a container this backend stopped; after a control-plane
    /// restart (no runtime state for `id`) rebuilds the container around
    /// the kept workspace volume from `spec`.
    async fn start(&self, id: &str, mut spec: Spec) -> Result<Sandbox> {
        crate::validate_sandbox_id(id)?;
        spec.id = id.to_owned();
        let name = container_name(id);
        let known = self.lock().supervised.contains_key(id);
        if known {
            self.run(&["start", &name])
                .await
                .map_err(|e| BackendError::msg(format!("start container: {e}")))?;
            self.wait_running(&name).await?;
            // Re-probe rather than trust the runtime name: the engine may
            // have been reconfigured while the workspace slept.
            let assessment = self.assess_isolation(id, &spec.runtime_class).await;
            return Ok(Sandbox {
                id: id.to_owned(),
                profile: spec.profile.clone(),
                backend: self.name().to_owned(),
                image: run_image(&spec),
                status: "running".into(),
                created_at: Utc::now(),
                endpoint: String::new(),
                isolation: assessment.tier,
                isolation_evidence: Some(assessment.evidence),
            });
        }
        // The old container and sidecar were configured for a broker and
        // proxy that no longer exist; rebuild both around the volume.
        self.cleanup(&["rm", "-f", "-v", &name]).await;
        self.cleanup(&["rm", "-f", &egress_container_name(id)])
            .await;
        self.provision(spec, true).await
    }

    async fn list(&self) -> Result<Vec<Sandbox>> {
        let filter = format!("label={LABEL_MANAGED}=true");
        let out = self
            .output(&["ps", "-a", "--filter", &filter, "--format", "{{json .}}"])
            .await?;
        let mut sandboxes = parse_ps(&out, self.name(), "runebox");
        // Also list sandboxes v0.4.3 and earlier labelled `runeward.managed`,
        // so they can still be removed. Drop this after v0.4.4.
        let filter = format!("label={LEGACY_PREFIX}.managed=true");
        if let Ok(out) = self
            .output(&["ps", "-a", "--filter", &filter, "--format", "{{json .}}"])
            .await
        {
            let mut old = parse_ps(&out, self.name(), LEGACY_PREFIX);
            old.retain(|sb| !sb.id.is_empty());
            self.lock()
                .legacy
                .extend(old.iter().map(|sb| sb.id.clone()));
            sandboxes.extend(old);
        }
        Ok(sandboxes)
    }

    async fn exists(&self, id: &str) -> bool {
        self.output(&["inspect", "-f", "{{.Id}}", &container_name(id)])
            .await
            .is_ok()
    }

    fn reachable(&self) -> Option<&dyn Reachable> {
        Some(self)
    }

    async fn supervisor_report(&self, id: &str) -> Result<Option<String>> {
        if self.supervision(id).await.is_none() {
            return Ok(None);
        }
        let data = self
            .copy_out(&container_name(id), SUPERVISOR_REPORT_PATH)
            .await
            .unwrap_or_default();
        Ok(Some(String::from_utf8_lossy(&data).into_owned()))
    }
}

#[async_trait]
impl Reachable for Docker {
    /// The sandbox's IP on its Docker network, or its egress sidecar's when
    /// the sandbox shares that network namespace.
    async fn container_ip(&self, id: &str) -> Result<String> {
        let target = self
            .lock()
            .egress_ctr
            .get(id)
            .filter(|n| !n.is_empty())
            .cloned()
            .unwrap_or_else(|| container_name(id));
        let wrap = |e: BackendError| BackendError::msg(format!("inspect container IP: {e}"));
        let out = self
            .output(&[
                "inspect",
                "-f",
                "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
                &target,
            ])
            .await
            .map_err(wrap)?;
        let mut ip = out.trim().to_owned();
        if ip.is_empty() {
            ip = self
                .output(&["inspect", "-f", "{{.NetworkSettings.IPAddress}}", &target])
                .await
                .map_err(wrap)?
                .trim()
                .to_owned();
        }
        if ip.is_empty() {
            return Err(BackendError::msg(format!(
                "container {target} has no network IP"
            )));
        }
        Ok(ip)
    }
}
