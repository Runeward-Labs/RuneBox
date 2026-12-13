use std::collections::BTreeMap;

use super::*;

use runebox_charter::Network;
use runebox_egress::Broker;

use crate::LABEL_PROFILE;
use crate::config::BackendConfig;
use crate::error::BackendError;
use crate::incell::{SupervisorPlan, ca_env, supervised_command};
use crate::types::{ExecRequest, Spec, default_shell};
use crate::vmsize::EngineCapacity;

#[test]
fn binary_attribution_needs_strict_egress_a_container_runtime_and_the_supervisor() {
    let ep = |binaries: &[&str]| runebox_charter::Endpoint {
        name: "gh".into(),
        host: "api.github.com".into(),
        binaries: binaries.iter().map(|s| (*s).to_owned()).collect(),
        ..runebox_charter::Endpoint::default()
    };
    let build = |binaries: &[&str]| {
        Broker::with_secret_values(
            "sb",
            vec![ep(binaries)],
            vec![],
            std::collections::HashMap::new(),
        )
        .expect("broker")
    };
    let attributed = build(&["/usr/bin/gh"]).with_attribution(
        runebox_egress::attribution::DEFAULT_SOCKET,
        runebox_egress::attribution::Key::generate(),
    );
    let strict = Network {
        default: "deny".into(),
        enforce: "strict".into(),
        ..Network::default()
    };
    // A broker under an open network policy runs in the host proxy.
    let cooperative = Network {
        default: "allow".into(),
        ..Network::default()
    };
    check_binary_attribution(&attributed, &strict, "runc", true).expect("supported");
    // No binaries: nothing to check.
    check_binary_attribution(&build(&[]), &cooperative, "runsc", false).expect("no binaries");
    for (b, net, rt, sup, want) in [
        (&attributed, &cooperative, "runc", true, "strict egress"),
        (&attributed, &strict, "runsc", true, "runsc"),
        (&attributed, &strict, "kata-qemu", true, "kata-qemu"),
        (&attributed, &strict, "runc", false, "supervisor"),
        (
            &build(&["/usr/bin/gh"]),
            &strict,
            "runc",
            true,
            "supervisor",
        ),
    ] {
        let err = check_binary_attribution(b, net, rt, sup).expect_err(want);
        assert!(
            matches!(&err, BackendError::Unsupported(m) if m.contains(want)),
            "{want}: {err}"
        );
    }
}

#[test]
fn deny_needs_a_runtime_the_sidecar_can_police() {
    let deny = |enforce: &str| Network {
        default: "deny".into(),
        enforce: enforce.into(),
        ..Network::default()
    };
    for enforce in ["", "strict"] {
        for rt in ["", "runc", "crun", "youki"] {
            check_strict_egress_runtime(&deny(enforce), rt).expect(rt);
        }
        for rt in ["runsc", "kata-qemu", "io.containerd.kata-clh.v2"] {
            let err = check_strict_egress_runtime(&deny(enforce), rt).expect_err(rt);
            assert!(
                matches!(&err, BackendError::Unsupported(m) if m.contains(rt) && m.contains("deny")),
                "{err}"
            );
        }
    }
    let open = Network::default();
    check_strict_egress_runtime(&open, "runsc").expect("open network");
}

#[test]
fn engine_info_parsing() {
    let info = |rt: &str, k: &str, os: &str, mem: i64, cpus: i64| EngineInfo {
        default_runtime: rt.to_owned(),
        host_kernel: k.to_owned(),
        os: os.to_owned(),
        capacity: EngineCapacity {
            memory_bytes: mem,
            cpus,
        },
        storage_driver: String::new(),
    };
    assert_eq!(
        parse_engine_info(
            "runc|6.12.100+deb13-cloud-amd64|Debian GNU/Linux 13 (trixie)|4014825472|2\n"
        ),
        info(
            "runc",
            "6.12.100+deb13-cloud-amd64",
            "Debian GNU/Linux 13 (trixie)",
            4_014_825_472,
            2
        )
    );
    assert_eq!(
        parse_engine_info("runc|6.8.0-45-generic|Ubuntu 24.04.1 LTS\n"),
        info("runc", "6.8.0-45-generic", "Ubuntu 24.04.1 LTS", 0, 0)
    );
    assert_eq!(parse_engine_info("runc"), info("runc", "", "", 0, 0));
    assert_eq!(
        parse_engine_info("crun|<no value>|fedora|<no value>|x"),
        info("crun", "", "fedora", 0, 0)
    );
    assert_eq!(parse_engine_info(""), EngineInfo::default());
    assert_eq!(
        parse_engine_info("runc|6.8|Ubuntu|1024|4|overlay2").storage_driver,
        "overlay2"
    );
}

#[test]
fn disk_quota_only_where_the_driver_supports_it() {
    use crate::config::SANDBOX_DISK_ENV;
    let default = BackendConfig::default();
    assert_eq!(disk_quota(&default, "overlay2"), 0);
    assert_eq!(disk_quota(&default, ""), 0);
    for d in ["btrfs", "zfs", "devicemapper"] {
        assert_eq!(disk_quota(&default, d), 10 << 30, "{d}");
    }
    let set = BackendConfig::from_pairs([(SANDBOX_DISK_ENV, "5g")]);
    assert_eq!(disk_quota(&set, "overlay2"), 5 << 30);
    let off = BackendConfig::from_pairs([(SANDBOX_DISK_ENV, "off")]);
    assert_eq!(disk_quota(&off, "btrfs"), 0);
    assert_eq!(disk_quota(&off, "overlay2"), 0);

    let env = Vec::new();
    let mut p = plan("abc", &env);
    assert!(
        !docker_run_args(&p, &Spec::default(), &default)
            .iter()
            .any(|a| a == "--storage-opt")
    );
    p.disk_bytes = 1 << 30;
    let a = docker_run_args(&p, &Spec::default(), &default);
    let i = a.iter().position(|x| x == "--storage-opt").expect("opt");
    assert_eq!(a[i + 1], "size=1073741824");
}

#[test]
fn citadel_limit() {
    assert!(check_citadel_limit(0, 1).is_ok());
    assert!(check_citadel_limit(49, 50).is_ok());
    let err = check_citadel_limit(50, 50).expect_err("at limit");
    assert!(err.to_string().contains("RUNEBOX_MAX_CITADELS"), "{err}");
    assert!(check_citadel_limit(1000, 0).is_ok());
}

fn plan<'a>(id: &'a str, env: &'a [(String, String)]) -> RunPlan<'a> {
    RunPlan {
        runtime: "docker",
        id,
        workdir: "/workspace",
        egress_container: None,
        cooperative: false,
        egress_env: env,
        supervisor: None,
        broker_ca: false,
        disk_bytes: 0,
    }
}

#[test]
fn projection_tar_is_one_root_owned_entry() {
    let raw = projection_tar("a.txt", b"hi", projection_mode("0640")).expect("tar");
    let mut ar = tar::Archive::new(raw.as_slice());
    let entries: Vec<_> = ar
        .entries()
        .expect("entries")
        .map(|e| {
            let e = e.expect("entry");
            let h = e.header();
            (
                String::from_utf8_lossy(&e.path_bytes()).into_owned(),
                h.mode().expect("mode"),
                h.uid().expect("uid"),
                h.gid().expect("gid"),
                h.size().expect("size"),
            )
        })
        .collect();
    assert_eq!(entries, [("a.txt".to_owned(), 0o640, 0, 0, 2)]);
    assert_eq!(projection_mode(""), 0o444);
    assert_eq!(projection_mode("755"), 0o755);
    assert_eq!(
        split_target("/workspace/a/b.txt"),
        ("/workspace/a".into(), "b.txt".into())
    );
    assert_eq!(split_target("/x"), ("/".into(), "x".into()));
}

#[test]
fn run_args_minimal() {
    let spec = Spec {
        profile: "demo".into(),
        labels: BTreeMap::from([(LABEL_PROFILE.into(), "demo".into())]),
        ..Spec::default()
    };
    let args = docker_run_args(&plan("x", &[]), &spec, &BackendConfig::default());
    let want = format!(
        "run -d --name runebox-x --label runebox.managed=true --label runebox.profile=demo \
        --label runebox.id=x --label runebox.volume=runebox-vol-x -w /workspace \
        -v runebox-vol-x:/workspace --cap-drop ALL --security-opt no-new-privileges \
        --pids-limit 1024 --label runebox.profile=demo --memory 4294967296 --cpus 2.000 \
        --entrypoint sleep {} infinity",
        crate::config::DEFAULT_IMAGE
    );
    assert_eq!(
        args.join(" "),
        want.split_whitespace().collect::<Vec<_>>().join(" ")
    );
}

#[test]
fn run_args_env_is_sorted_and_cpus_formatted() {
    let spec = Spec {
        env: BTreeMap::from([("B".into(), "2".into()), ("A".into(), "1".into())]),
        resources: crate::Resources {
            nano_cpus: 333_333_333,
            memory_bytes: 1,
        },
        ..Spec::default()
    };
    let args = docker_run_args(&plan("x", &[]), &spec, &BackendConfig::default());
    let joined = args.join(" ");
    assert!(joined.contains("-e A=1 -e B=2"), "{joined}");
    assert!(joined.contains("--memory 1 --cpus 0.333"), "{joined}");
}

#[test]
fn exec_and_attach_args() {
    let req = ExecRequest {
        command: vec!["env".into()],
        workdir: "/tmp".into(),
        env: BTreeMap::from([("A".into(), "1".into())]),
        ..ExecRequest::default()
    };
    assert_eq!(
        docker_exec_args("x", &req, false),
        ["exec", "-w", "/tmp", "-e", "A=1", "runebox-x", "env"]
    );
    assert_eq!(
        docker_attach_args("x", true, &["bash".into()], false),
        ["exec", "-i", "-t", "runebox-x", "bash"]
    );
    assert_eq!(docker_attach_args("x", false, &[], false).len(), 6);
    // Supervised: the same call, confined by the supervisor's exec mode.
    assert_eq!(
        docker_exec_args("x", &req, true).join(" "),
        "exec -w /tmp -e A=1 runebox-x /usr/local/bin/runebox-supervisor exec \
         --config /run/runebox/supervisor-exec.json -- env"
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    );
    let a = docker_attach_args("x", true, &[], true);
    assert_eq!(a[4..9], supervised_command(&[])[..]);
    assert_eq!(a[9..], default_shell()[..]);
}

#[test]
fn ps_parsing_handles_docker_and_podman() {
    let out = concat!(
        r#"{"Labels":"runebox.id=a,runebox.profile=p,runebox.managed=true","Image":"img","State":"running"}"#,
        "\n",
        r#"{"Labels":{"runebox.id":"b","runebox.profile":"q"},"Image":"img2","State":"exited"}"#,
        "\nnot json\n"
    );
    let sbs = parse_ps(out, "docker", "runebox");
    assert_eq!(sbs.len(), 2);
    assert_eq!((sbs[0].id.as_str(), sbs[0].profile.as_str()), ("a", "p"));
    assert_eq!(
        (sbs[1].id.as_str(), sbs[1].status.as_str()),
        ("b", "exited")
    );
}

#[test]
fn ps_parsing_reads_legacy_labels() {
    let out = r#"{"Labels":"runeward.id=old,runeward.profile=p,runeward.managed=true","Image":"img","State":"exited"}"#;
    let sbs = parse_ps(out, "docker", LEGACY_PREFIX);
    assert_eq!((sbs[0].id.as_str(), sbs[0].profile.as_str()), ("old", "p"));
}

#[test]
fn egress_args_include_resolvers_only_when_set() {
    let cfg = BackendConfig::default();
    let a = egress_run_args("x", "{}", &cfg, false, true);
    assert!(!a.iter().any(|s| s.starts_with("RUNEBOX_DNS_RESOLVERS")));
    assert_eq!(a[a.len() - 7], crate::config::DEFAULT_EGRESS_IMAGE);
    let cfg = cfg.with(crate::config::DNS_RESOLVERS_ENV, " 9.9.9.9 ");
    let a = egress_run_args("x", "{}", &cfg, false, true);
    assert!(a.contains(&"RUNEBOX_DNS_RESOLVERS=9.9.9.9".to_owned()));
}

#[test]
fn egress_args_with_broker_stage_the_document() {
    let a = egress_run_args("x", "{}", &BackendConfig::default(), true, true);
    assert_eq!(
        a[0], "create",
        "created stopped, document copied, then started"
    );
    let tail = a[a.len() - 4..].join(" ");
    assert_eq!(
        tail,
        "--broker-config /etc/runebox/broker.json --sandbox-id x"
    );
    // The document never travels on the command line or in env.
    assert!(
        !a.iter()
            .any(|s| s.contains("rwph_") || s.contains("PRIVATE"))
    );
}

#[test]
fn egress_args_name_the_host_gateway_on_docker_only() {
    let pair = |a: &[String]| {
        a.windows(2)
            .any(|w| w[0] == "--add-host" && w[1] == "host.docker.internal:host-gateway")
    };
    for broker in [false, true] {
        let a = egress_run_args("x", "{}", &BackendConfig::default(), broker, true);
        assert!(pair(&a), "{a:?}");
        // Only the name: no port is published and no network is opened.
        assert!(!a.iter().any(|s| s == "-p" || s == "--publish"));
        assert!(!a.iter().any(|s| s == "--network" || s.contains("_PROXY=")));
        let a = egress_run_args("x", "{}", &BackendConfig::default(), broker, false);
        assert!(!a.iter().any(|s| s == "--add-host"), "{a:?}");
    }
}

#[test]
fn supervised_run_args() {
    let mut cfg = runebox_supervisor::SupervisorConfig::default().with_argv(["sleep", "1"]);
    cfg.process.user = "1500".into();
    let sup = SupervisorPlan::new(cfg, "").expect("plan");
    let spec = Spec {
        user: "1000".into(),
        command: vec!["agent".into()],
        ..Spec::default()
    };
    let env = ca_env();
    let mut p = plan("x", &env);
    p.supervisor = Some(&sup);
    p.broker_ca = true;
    let a = docker_run_args(&p, &spec, &BackendConfig::default()).join(" ");
    assert!(a.starts_with("create --name runebox-x "), "{a}");
    for want in [
        "-v /run/runebox",
        "-v /etc/runebox/ca",
        "--label runebox.supervised=1500",
        "--cap-drop ALL --cap-add SETUID --cap-add SETGID --cap-add CHOWN --security-opt no-new-privileges",
        "-u 0:0",
        "-e SSL_CERT_FILE=/etc/runebox/ca/ca-bundle.pem",
        &format!(
            "--entrypoint /usr/local/bin/runebox-supervisor {} init --config /run/runebox/supervisor.json",
            crate::config::DEFAULT_IMAGE
        ),
    ] {
        assert!(a.contains(want), "missing {want:?} in {a}");
    }
    assert!(!a.contains("-u 1000"), "{a}");
    assert!(
        !a.contains(" agent"),
        "the agent command is in the config: {a}"
    );

    // Broker without supervisor: staged, CA dir, the Charter's command.
    let mut p = plan("x", &env);
    p.broker_ca = true;
    let a = docker_run_args(&p, &spec, &BackendConfig::default()).join(" ");
    assert!(a.starts_with("create "), "{a}");
    assert!(
        a.contains("-u 1000")
            && a.ends_with(&format!(
                "--entrypoint agent {}",
                crate::config::DEFAULT_IMAGE
            )),
        "{a}"
    );
    assert!(!a.contains("SETUID"), "{a}");
}
