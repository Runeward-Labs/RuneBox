use super::*;
use crate::schema::{EnvVar, File, Host, Network, Verdict};

fn has(findings: &[Finding], severity: Severity, field: &str) -> bool {
    findings
        .iter()
        .any(|f| f.severity == severity && f.field == field)
}

fn img() -> Host {
    Host {
        image: "img".into(),
        ..Host::default()
    }
}

fn rule(verdict: &str, hostname: &str, cidr: &str) -> NetworkRule {
    NetworkRule {
        verdict: verdict.into(),
        hostname: hostname.into(),
        cidr: cidr.into(),
    }
}

fn prule(tool: &str, m: &str, verdict: Verdict) -> PolicyRule {
    PolicyRule {
        tool: tool.into(),
        match_glob: m.into(),
        verdict,
        ..PolicyRule::default()
    }
}

fn env_op(name: &str, op: &str) -> EnvVar {
    EnvVar {
        name: name.into(),
        op: op.into(),
        ..EnvVar::default()
    }
}

fn env_val(name: &str, value: &str) -> EnvVar {
    EnvVar {
        name: name.into(),
        value: value.into(),
        ..EnvVar::default()
    }
}

fn deny_net(rules: Vec<NetworkRule>) -> Network {
    Network {
        default: "deny".into(),
        rules,
        ..Network::default()
    }
}

fn allow_all() -> Vec<PolicyRule> {
    vec![prule("shell", "*", Verdict::Allow)]
}

#[test]
fn table_of_findings() {
    let cases: Vec<(&str, Charter, Severity, &str)> = vec![
        (
            "missing image warns",
            Charter::default(),
            Severity::Warn,
            "host.image",
        ),
        (
            "op reference warns",
            Charter {
                host: img(),
                env: vec![env_op("TOKEN", "op://vault/item/field")],
                ..Charter::default()
            },
            Severity::Warn,
            "env[0].op",
        ),
        (
            "unknown reference scheme errors",
            Charter {
                host: img(),
                env: vec![env_op("TOKEN", "gopher://vault/item")],
                ..Charter::default()
            },
            Severity::Error,
            "env[0].op",
        ),
        (
            "env reference warns",
            Charter {
                host: img(),
                env: vec![env_op("TOKEN", "env://TOKEN")],
                ..Charter::default()
            },
            Severity::Warn,
            "env[0].op",
        ),
        (
            "duplicate env name errors",
            Charter {
                host: img(),
                env: vec![env_val("API", "a"), env_val("API", "b")],
                ..Charter::default()
            },
            Severity::Error,
            "env[1].name",
        ),
        (
            "deny default with no allow rules warns",
            Charter {
                host: img(),
                network: deny_net(vec![]),
                ..Charter::default()
            },
            Severity::Warn,
            "network.default",
        ),
        (
            "unreachable hostname rule warns",
            Charter {
                host: img(),
                network: deny_net(vec![
                    rule("allow", "*.example.com", ""),
                    rule("deny", "api.example.com", ""),
                ]),
                ..Charter::default()
            },
            Severity::Warn,
            "network.rule[1]",
        ),
        (
            "unreachable cidr rule warns",
            Charter {
                host: img(),
                network: deny_net(vec![
                    rule("allow", "", "10.0.0.0/8"),
                    rule("deny", "", "10.1.0.0/16"),
                ]),
                ..Charter::default()
            },
            Severity::Warn,
            "network.rule[1]",
        ),
        (
            "invalid policy verdict errors",
            Charter {
                host: img(),
                policy: vec![prule("shell", "rm*", Verdict::parse("nope"))],
                ..Charter::default()
            },
            Severity::Error,
            "policy[0]",
        ),
        (
            "empty policy verdict errors",
            Charter {
                host: img(),
                policy: vec![prule("shell", "rm*", Verdict::Unset)],
                ..Charter::default()
            },
            Severity::Error,
            "policy[0]",
        ),
        (
            "shadowed policy rule errors on same tool catch-all",
            Charter {
                host: img(),
                policy: vec![
                    prule("shell", "*", Verdict::Allow),
                    prule("shell", "rm -rf*", Verdict::Deny),
                ],
                ..Charter::default()
            },
            Severity::Error,
            "policy[1]",
        ),
        (
            "shadowed policy rule errors on wildcard tool catch-all",
            Charter {
                host: img(),
                policy: vec![
                    prule("*", "", Verdict::Deny),
                    prule("shell", "ls", Verdict::Allow),
                ],
                ..Charter::default()
            },
            Severity::Error,
            "policy[1]",
        ),
    ];
    for (name, charter, severity, field) in cases {
        let findings = lint(&charter);
        assert!(
            has(&findings, severity, field),
            "{name}: missing {severity} {field}; got {findings:?}"
        );
    }
}

#[test]
fn env_file_missing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let present = dir.path().join("present.txt");
    std::fs::write(&present, "v").expect("write");
    let missing = dir.path().join("missing.txt");
    let p = Charter {
        host: img(),
        env: vec![
            EnvVar {
                name: "OK".into(),
                file: present.display().to_string(),
                ..EnvVar::default()
            },
            EnvVar {
                name: "BAD".into(),
                file: missing.display().to_string(),
                ..EnvVar::default()
            },
        ],
        ..Charter::default()
    };
    let findings = lint(&p);
    assert!(!has(&findings, Severity::Warn, "env[0].file"));
    assert!(has(&findings, Severity::Warn, "env[1].file"));
}

#[test]
fn tilde_expands_against_home() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::fs::write(dir.path().join("k.key"), "v").expect("write");
    let mut p = Charter {
        host: img(),
        ..Charter::default()
    };
    p.host.copy_from = "~/k.key".into();
    let home = Some(dir.path().to_owned());
    assert!(!has(
        &lint_with_home(&p, home),
        Severity::Warn,
        "host.copy_from"
    ));
    assert!(has(
        &lint_with_home(&p, None),
        Severity::Warn,
        "host.copy_from"
    ));
}

#[test]
fn copy_from_missing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut p = Charter {
        host: img(),
        ..Charter::default()
    };
    p.host.copy_from = dir.path().join("nope").display().to_string();
    assert!(has(&lint(&p), Severity::Warn, "host.copy_from"));
    p.host.copy_from = dir.path().display().to_string();
    assert!(!has(&lint(&p), Severity::Warn, "host.copy_from"));
}

#[test]
fn clean_charter_has_no_findings() {
    let p = Charter {
        host: img(),
        env: vec![env_val("A", "1"), env_val("B", "2")],
        network: deny_net(vec![
            rule("allow", "api.example.com", ""),
            rule("allow", "*.internal", ""),
        ]),
        policy: vec![
            prule("shell", "rm -rf*", Verdict::Deny),
            prule("shell", "*", Verdict::Allow),
        ],
        ..Charter::default()
    };
    assert_eq!(lint(&p), []);
}

#[test]
fn stable_order() {
    let p = Charter {
        env: vec![env_op("X", "op://a/b/c")],
        network: deny_net(vec![
            rule("allow", "*.example.com", ""),
            rule("deny", "a.example.com", ""),
        ]),
        policy: vec![prule("shell", "", Verdict::parse("bogus"))],
        ..Charter::default()
    };
    let first = lint(&p);
    let fields: Vec<_> = first.iter().map(|f| f.field.as_str()).collect();
    assert_eq!(
        fields,
        ["host.image", "env[0].op", "network.rule[1]", "policy[0]"]
    );
    for _ in 0..5 {
        assert_eq!(lint(&p), first);
    }
}

#[test]
fn strict_egress_rejects_exempt_uid() {
    let p = Charter {
        host: Host {
            user: "1337".into(),
            ..img()
        },
        network: Network {
            enforce: "strict".into(),
            ..deny_net(vec![rule("allow", "api.example.com", "")])
        },
        policy: allow_all(),
        ..Charter::default()
    };
    assert!(has(&lint(&p), Severity::Error, "host.user"));
}

#[test]
fn warns_on_implicit_allow_policy() {
    let p = Charter {
        host: img(),
        network: Network {
            default: "allow".into(),
            ..Network::default()
        },
        ..Charter::default()
    };
    assert!(has(&lint(&p), Severity::Warn, "policy"));
}

#[test]
fn warns_on_root_broad_file_projection() {
    let p = Charter {
        host: Host {
            user: "root".into(),
            ..img()
        },
        files: vec![File {
            path: "/etc/profile".into(),
            ..File::default()
        }],
        policy: allow_all(),
        ..Charter::default()
    };
    assert!(has(&lint(&p), Severity::Warn, "file[0].path"));
}

#[test]
fn warns_on_deny_without_allow_rules() {
    for enforce in ["", "strict"] {
        let p = Charter {
            host: img(),
            network: Network {
                enforce: enforce.into(),
                ..deny_net(vec![])
            },
            policy: allow_all(),
            ..Charter::default()
        };
        assert!(
            has(&lint(&p), Severity::Warn, "network.default"),
            "{enforce:?}"
        );
    }
}

#[test]
fn deny_on_docker_needs_a_container_runtime() {
    let charter = |host_type: &str, runtime_class: &str, default: &str| Charter {
        host: Host {
            host_type: host_type.into(),
            runtime_class: runtime_class.into(),
            ..img()
        },
        network: Network {
            default: default.into(),
            rules: vec![rule("allow", "example.com", "")],
            ..Network::default()
        },
        policy: allow_all(),
        ..Charter::default()
    };
    for rc in ["runsc", "io.containerd.kata-qemu.v2"] {
        assert!(
            has(
                &lint(&charter("container", rc, "deny")),
                Severity::Error,
                "network.default"
            ),
            "{rc}"
        );
        assert!(
            !has(
                &lint(&charter("k8s", rc, "deny")),
                Severity::Error,
                "network.default"
            ),
            "{rc} on k8s"
        );
        assert!(
            !has(
                &lint(&charter("container", rc, "allow")),
                Severity::Error,
                "network.default"
            ),
            "{rc} open"
        );
    }
    for rc in ["", "runc", "crun"] {
        assert!(
            !has(
                &lint(&charter("container", rc, "deny")),
                Severity::Error,
                "network.default"
            ),
            "{rc:?}"
        );
    }
}

#[test]
fn errors_on_multi_host_hostname() {
    let p = Charter {
        host: img(),
        network: deny_net(vec![rule("allow", "example.com, *.github.com", "")]),
        policy: allow_all(),
        ..Charter::default()
    };
    assert!(has(&lint(&p), Severity::Error, "network.rule[0].hostname"));
}

#[test]
fn warns_writable_rootfs_with_isolation_settings() {
    let p = Charter {
        host: img(),
        network: Network {
            enforce: "strict".into(),
            ..deny_net(vec![rule("allow", "", "10.0.0.0/8")])
        },
        policy: allow_all(),
        ..Charter::default()
    };
    assert!(has(&lint(&p), Severity::Warn, "host.read_only"));
}

#[test]
fn capabilities_and_command() {
    let p = Charter {
        host: Host {
            command: vec![String::new()],
            ..img()
        },
        capabilities: vec!["python".into(), "python".into(), "ruby".into()],
        policy: allow_all(),
        ..Charter::default()
    };
    let findings = lint(&p);
    assert!(has(&findings, Severity::Error, "host.command[0]"));
    assert!(has(&findings, Severity::Warn, "capabilities[1]"));
    assert!(has(&findings, Severity::Error, "capabilities[2]"));
}

#[test]
fn hostname_and_cidr_coverage() {
    assert!(hostname_pattern_covers("*.Example.com", "a.b.example.com"));
    assert!(hostname_pattern_covers("*.example.com", "*.b.example.com"));
    assert!(!hostname_pattern_covers("*.example.com", "example.com"));
    assert!(!hostname_pattern_covers("api.example.com", "*.example.com"));
    assert!(cidr_covers("0.0.0.0/0", "192.168.1.0/24"));
    assert!(cidr_covers("10.0.0.0/8", "10.1.2.3/32"));
    assert!(!cidr_covers("10.1.0.0/16", "10.0.0.0/8"));
    assert!(!cidr_covers("10.0.0.0/8", "fd00::/8"));
    assert!(cidr_covers("fd00::/8", "fd12::/16"));
    assert!(cidr_covers("10.0.0.0/08", "10.0.0.0/8"));
    assert!(!cidr_covers("010.0.0.0/8", "10.0.0.0/8"));
    assert!(!cidr_covers("10.0.0.0/33", "10.0.0.0/8"));
}

fn governed(f: impl FnOnce(&mut Charter)) -> Vec<Finding> {
    let mut p = Charter {
        host: Host {
            user: "1000".into(),
            ..img()
        },
        policy: allow_all(),
        ..Charter::default()
    };
    f(&mut p);
    lint_for(&p, None, "linux")
}

#[test]
fn governance_sections_absent_add_nothing() {
    assert!(governed(|_| {}).is_empty());
}

#[test]
fn workspace_findings() {
    use crate::Workspace;
    let f = governed(|p| {
        p.workspace = Some(Workspace {
            persist: true,
            idle_timeout: String::new(),
        });
    });
    assert!(has(&f, Severity::Warn, "workspace.idle_timeout"), "{f:?}");
    let f = governed(|p| {
        p.workspace = Some(Workspace {
            persist: true,
            idle_timeout: "15m".into(),
        });
    });
    assert!(f.is_empty(), "{f:?}");
    let f = governed(|p| {
        p.host.read_only = true;
        p.workspace = Some(Workspace {
            persist: true,
            idle_timeout: "15m".into(),
        });
    });
    assert!(has(&f, Severity::Warn, "workspace.persist"), "{f:?}");
    let f = governed(|p| {
        p.workspace = Some(Workspace::default());
    });
    assert!(f.is_empty(), "persist off adds nothing: {f:?}");
}

#[test]
fn isolation_minimum_vs_runtime_class() {
    let f = governed(|p| p.isolation.minimum = "kernel".into());
    assert!(has(&f, Severity::Warn, "isolation.minimum"), "{f:?}");
    for rc in ["runsc", "gvisor", "runc", "crun"] {
        let f = governed(|p| {
            p.isolation.minimum = "vm".into();
            p.host.runtime_class = rc.into();
            p.host.read_only = true;
        });
        assert!(has(&f, Severity::Error, "isolation.minimum"), "{rc}: {f:?}");
    }
    // Kata always boots a hardware VM, so it claims vm (the evidence
    // still confirms it at create).
    for rc in ["kata", "kata-qemu", "kata-clh"] {
        let f = governed(|p| {
            p.isolation.minimum = "vm".into();
            p.host.runtime_class = rc.into();
            p.host.read_only = true;
        });
        assert!(f.is_empty(), "{rc}: {f:?}");
    }
    for (min, rc) in [
        ("kernel", "runsc"),
        ("kernel", "kata-qemu"),
        ("vm", "kata-clh"),
        ("container", ""),
        ("process", ""),
    ] {
        let f = governed(|p| {
            p.isolation.minimum = min.into();
            p.host.runtime_class = rc.into();
            p.host.read_only = true;
        });
        assert!(f.is_empty(), "{min} {rc}: {f:?}");
    }
}

#[test]
fn host_runtime_as_oci_runtime() {
    // An OCI runtime in host.runtime is honoured, with a nudge.
    let f = governed(|p| {
        p.isolation.minimum = "vm".into();
        p.host.runtime = "kata-qemu".into();
        p.host.read_only = true;
    });
    assert!(has(&f, Severity::Warn, "host.runtime"), "{f:?}");
    assert!(!has(&f, Severity::Error, "isolation.minimum"), "{f:?}");
    let f = governed(|p| {
        p.isolation.minimum = "vm".into();
        p.host.runtime = "runsc".into();
        p.host.read_only = true;
    });
    assert!(has(&f, Severity::Error, "isolation.minimum"), "{f:?}");
    // Engine names stay the backend hint.
    let f = governed(|p| {
        p.host.runtime = "podman".into();
    });
    assert!(f.is_empty(), "{f:?}");
    // Two different runtimes is an error; the same one twice is fine.
    let f = governed(|p| {
        p.host.runtime = "kata-qemu".into();
        p.host.runtime_class = "kata-clh".into();
        p.host.read_only = true;
    });
    assert!(has(&f, Severity::Error, "host.runtime"), "{f:?}");
    let f = governed(|p| {
        p.host.runtime = "KATA-QEMU".into();
        p.host.runtime_class = "kata-qemu".into();
        p.host.read_only = true;
    });
    assert!(f.is_empty(), "{f:?}");
}

#[test]
fn kata_fc_needs_kubernetes() {
    for rc in ["kata-fc", "io.containerd.kata-fc.v2", "aws.firecracker"] {
        let f = governed(|p| {
            p.isolation.minimum = "vm".into();
            p.host.runtime_class = rc.into();
            p.host.read_only = true;
        });
        assert!(
            has(&f, Severity::Error, "host.runtime_class"),
            "{rc}: {f:?}"
        );
        assert!(
            !has(&f, Severity::Error, "isolation.minimum"),
            "{rc}: {f:?}"
        );
        let f = governed(|p| {
            p.isolation.minimum = "vm".into();
            p.host.host_type = "k8s".into();
            p.host.runtime_class = rc.into();
            p.host.read_only = true;
        });
        assert!(f.is_empty(), "{rc}: {f:?}");
    }
}

#[test]
fn microvm_runtime_on_desktop_engine_warns() {
    let charter = |rc: &str, host_type: &str| Charter {
        host: Host {
            user: "1000".into(),
            runtime_class: rc.into(),
            read_only: true,
            host_type: host_type.into(),
            ..img()
        },
        policy: allow_all(),
        ..Charter::default()
    };
    for os in ["macos", "windows"] {
        for rc in ["kata", "kata-qemu", "io.containerd.kata-clh.v2"] {
            let f = lint_for(&charter(rc, "container"), None, os);
            assert!(
                has(&f, Severity::Warn, "host.runtime_class"),
                "{os} {rc}: {f:?}"
            );
        }
        // gVisor needs no KVM; Kubernetes runs elsewhere.
        assert!(lint_for(&charter("runsc", "container"), None, os).is_empty());
        assert!(lint_for(&charter("kata-qemu", "k8s"), None, os).is_empty());
    }
    assert!(lint_for(&charter("kata-qemu", "container"), None, "linux").is_empty());
}

#[test]
fn krun_is_refused_on_every_host() {
    for (host_type, rc) in [("container", "krun"), ("", "crun-krun"), ("k8s", "krun")] {
        let f = governed(|p| {
            p.isolation.minimum = "vm".into();
            p.host.host_type = host_type.into();
            p.host.runtime_class = rc.into();
            p.host.read_only = true;
        });
        assert!(
            f.iter().any(|x| x.severity == Severity::Error
                && x.field == "host.runtime_class"
                && x.message.contains("does not support exec")),
            "{host_type} {rc}: {f:?}"
        );
    }
}

#[test]
fn microvm_host_lints() {
    let micro = |f: &dyn Fn(&mut Charter)| {
        governed(|p| {
            p.host.host_type = "microvm".into();
            p.host.read_only = true;
            p.network.default = "deny".into();
            p.network.rules = vec![rule("allow", "api.example.com", "")];
            f(p);
        })
    };
    // The native drivers run krun-class and Firecracker VMs with exec,
    // so neither the krun refusal nor the Firecracker one applies.
    for rt in ["", "firecracker", "libkrun", "krun"] {
        let f = micro(&|p| {
            p.host.runtime = rt.into();
            p.isolation.minimum = "vm".into();
        });
        assert!(f.is_empty(), "{rt}: {f:?}");
    }
    let f = micro(&|p| p.host.runtime = "kata-qemu".into());
    assert!(has(&f, Severity::Error, "host.runtime"), "{f:?}");
    let f = micro(&|p| {
        p.host.runtime = "firecracker".into();
        p.host.runtime_class = "libkrun".into();
    });
    assert!(has(&f, Severity::Error, "host.runtime"), "{f:?}");
    let f = micro(&|p| {
        p.host.seccomp = "/etc/seccomp.json".into();
        p.ide.enabled = true;
    });
    assert!(has(&f, Severity::Error, "host.seccomp"), "{f:?}");
    assert!(has(&f, Severity::Error, "ide.enabled"), "{f:?}");
    let f = micro(&|p| p.network.default = "allow".into());
    assert!(has(&f, Severity::Warn, "network"), "{f:?}");
    let f = micro(&|p| {
        p.host.runtime = "libkrun".into();
        p.filesystem = Some(crate::Filesystem {
            landlock: "required".into(),
            ..crate::Filesystem::default()
        });
    });
    assert!(has(&f, Severity::Warn, "filesystem.landlock"), "{f:?}");
    let f = micro(&|p| {
        p.endpoints = vec![crate::Endpoint {
            name: "gh".into(),
            host: "api.github.com".into(),
            binaries: vec!["/usr/bin/gh".into()],
            ..crate::Endpoint::default()
        }];
    });
    assert!(has(&f, Severity::Error, "endpoint[0].binaries"), "{f:?}");
    let mut p = Charter {
        host: Host {
            host_type: "microvm".into(),
            runtime: "firecracker".into(),
            user: "1000".into(),
            read_only: true,
            ..img()
        },
        network: crate::Network {
            default: "deny".into(),
            rules: vec![rule("allow", "api.example.com", "")],
            ..crate::Network::default()
        },
        policy: allow_all(),
        ..Charter::default()
    };
    assert!(has(
        &lint_for(&p, None, "macos"),
        Severity::Warn,
        "host.runtime"
    ));
    p.host.runtime = "libkrun".into();
    assert!(lint_for(&p, None, "macos").is_empty());
}

#[test]
fn firecracker_workspace_persist_warns_on_k8s() {
    let ws = || {
        Some(crate::Workspace {
            persist: true,
            idle_timeout: "15m".into(),
        })
    };
    let f = governed(|p| {
        p.host.host_type = "k8s".into();
        p.host.runtime_class = "kata-fc".into();
        p.host.read_only = true;
        p.workspace = ws();
    });
    // A warning: only the cluster knows whether a direct-volume
    // StorageClass makes it work; the backend refuses it otherwise.
    assert!(has(&f, Severity::Warn, "workspace.persist"), "{f:?}");
    assert!(!has(&f, Severity::Error, "workspace.persist"), "{f:?}");
    // With strict egress and the broker the Pod needs six drives.
    let f = governed(|p| {
        p.host.host_type = "k8s".into();
        p.host.runtime_class = "kata-fc".into();
        p.host.read_only = true;
        p.workspace = ws();
        p.network = crate::Network {
            default: "deny".into(),
            enforce: "strict".into(),
            ..crate::Network::default()
        };
        p.credentials.push(crate::Credential {
            name: "gh".into(),
            ..crate::Credential::default()
        });
    });
    assert!(has(&f, Severity::Error, "workspace.persist"), "{f:?}");
    // So does the broker with the supervisor's own init container;
    // under strict egress the supervisor rides on its init container.
    let broker_supervised = |enforce: &str| {
        governed(|p| {
            p.host.host_type = "k8s".into();
            p.host.runtime_class = "kata-fc".into();
            p.host.read_only = true;
            p.workspace = ws();
            p.network = crate::Network {
                default: "deny".into(),
                enforce: enforce.into(),
                ..crate::Network::default()
            };
            p.endpoints.push(crate::Endpoint {
                name: "api".into(),
                ..crate::Endpoint::default()
            });
            p.process = Some(crate::Process {
                run_as_user: "1500".into(),
                ..crate::Process::default()
            });
        })
    };
    let f = broker_supervised("");
    assert!(has(&f, Severity::Error, "workspace.persist"), "{f:?}");
    // A best-effort supervisor is skipped instead: a warning.
    let f = governed(|p| {
        p.host.host_type = "k8s".into();
        p.host.runtime_class = "kata-fc".into();
        p.host.read_only = true;
        p.workspace = ws();
        p.endpoints.push(crate::Endpoint {
            name: "api".into(),
            ..crate::Endpoint::default()
        });
        p.filesystem = Some(crate::Filesystem {
            read_only: vec!["/usr".into()],
            ..crate::Filesystem::default()
        });
    });
    assert!(
        f.iter().any(|x| x.severity == Severity::Warn
            && x.message.contains("best-effort supervisor is skipped")),
        "{f:?}"
    );
    assert!(!has(&f, Severity::Error, "workspace.persist"), "{f:?}");
    let f = broker_supervised("strict");
    assert!(has(&f, Severity::Error, "workspace.persist"), "{f:?}");
    // Strict egress with the supervisor (no broker) fits in five.
    let f = governed(|p| {
        p.host.host_type = "k8s".into();
        p.host.runtime_class = "kata-fc".into();
        p.host.read_only = true;
        p.workspace = ws();
        p.network = crate::Network {
            default: "deny".into(),
            enforce: "strict".into(),
            ..crate::Network::default()
        };
        p.process = Some(crate::Process {
            run_as_user: "1500".into(),
            ..crate::Process::default()
        });
    });
    assert!(!has(&f, Severity::Error, "workspace.persist"), "{f:?}");
    // A non-persistent workspace and a shared-filesystem runtime are fine.
    let f = governed(|p| {
        p.host.host_type = "k8s".into();
        p.host.runtime_class = "kata-fc".into();
        p.host.read_only = true;
    });
    assert!(!has(&f, Severity::Error, "workspace.persist"), "{f:?}");
    let f = governed(|p| {
        p.host.host_type = "k8s".into();
        p.host.runtime_class = "kata-qemu".into();
        p.host.read_only = true;
        p.workspace = ws();
    });
    assert!(!has(&f, Severity::Error, "workspace.persist"), "{f:?}");
}

#[test]
fn filesystem_findings() {
    use crate::Filesystem;
    let fs = |ro: &[&str], rw: &[&str], landlock: &str, workdir: bool| Filesystem {
        read_only: ro.iter().map(|s| (*s).to_owned()).collect(),
        read_write: rw.iter().map(|s| (*s).to_owned()).collect(),
        include_workdir: workdir,
        landlock: landlock.into(),
    };
    let cases = [
        (fs(&["/usr"], &["/tmp"], "", true), None),
        (
            fs(&["/usr"], &[], "off", true),
            Some((Severity::Warn, "filesystem.landlock")),
        ),
        (fs(&[], &[], "off", false), None),
        (
            fs(&[], &[], "required", false),
            Some((Severity::Error, "filesystem")),
        ),
        (
            fs(&["/"], &[], "", true),
            Some((Severity::Error, "filesystem.read_only[0]")),
        ),
        (
            fs(&["/usr"], &["/run/./x/.."], "", true),
            Some((Severity::Error, "filesystem.read_write[0]")),
        ),
        (
            fs(&["/usr", "/usr"], &[], "", true),
            Some((Severity::Warn, "filesystem.read_only[1]")),
        ),
        (
            fs(&["/srv"], &["/srv"], "", true),
            Some((Severity::Warn, "filesystem.read_only[0]")),
        ),
        (fs(&["/run/user"], &[], "", true), None),
    ];
    for (f, want) in cases {
        let label = format!("{f:?}");
        let got = governed(|p| p.filesystem = Some(f));
        match want {
            None => assert!(got.is_empty(), "{label}: {got:?}"),
            Some((sev, field)) => {
                assert_eq!(got.len(), 1, "{label}: {got:?}");
                assert!(has(&got, sev, field), "{label}: {got:?}");
            }
        }
    }
}

#[test]
fn process_findings() {
    use crate::Process;
    let f = governed(|p| {
        p.host.user = String::new();
        p.filesystem = Some(crate::Filesystem::default());
    });
    assert!(has(&f, Severity::Error, "process.run_as_user"), "{f:?}");

    let f = governed(|p| {
        p.process = Some(Process {
            run_as_user: String::new(),
            run_as_group: "1500".into(),
        });
    });
    assert!(has(&f, Severity::Warn, "process.run_as_group"), "{f:?}");
    assert!(
        !has(&f, Severity::Error, "process.run_as_user"),
        "host.user 1000 is used"
    );

    let f = governed(|p| {
        p.network = Network {
            enforce: "strict".into(),
            ..deny_net(vec![rule("allow", "example.com", "")])
        };
        p.process = Some(Process {
            run_as_user: STRICT_PROXY_UID.to_string(),
            run_as_group: String::new(),
        });
    });
    assert!(has(&f, Severity::Error, "process.run_as_user"), "{f:?}");

    let f = governed(|p| {
        p.process = Some(Process {
            run_as_user: "1500".into(),
            run_as_group: String::new(),
        });
    });
    assert!(f.is_empty(), "{f:?}");
}

#[test]
fn withhold_warns_on_withheld_sources() {
    let home = PathBuf::from("/home/u");
    let p = Charter {
        host: Host {
            copy_from: "~/.aws".into(),
            ..img()
        },
        files: vec![
            File {
                path: "key".into(),
                file: "/keys/id_ed25519".into(),
                ..File::default()
            },
            File {
                path: "ok".into(),
                file: "/srv/app.toml".into(),
                ..File::default()
            },
        ],
        withhold: Some(crate::Withhold {
            paths: vec!["id_*".into(), "~/.aws".into()],
            ..crate::Withhold::default()
        }),
        ..Charter::default()
    };
    let f = lint_with_home(&p, Some(home));
    assert!(has(&f, Severity::Warn, "file[0].file"), "{f:?}");
    assert!(!has(&f, Severity::Warn, "file[1].file"), "{f:?}");
    assert!(has(&f, Severity::Warn, "host.copy_from"), "{f:?}");
    // Without [withhold] the same sources are not flagged.
    let plain = Charter {
        withhold: None,
        ..p
    };
    let f = lint_with_home(&plain, Some(PathBuf::from("/home/u")));
    assert!(!has(&f, Severity::Warn, "file[0].file"), "{f:?}");
}
