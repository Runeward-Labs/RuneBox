//! Containment, features, rationing, secrets and evidence.

use super::*;

fn base(name: &str) -> Charter {
    Charter {
        name: name.into(),
        ..Charter::default()
    }
}

#[test]
fn containment_dimensions() {
    let mut p = base("p");
    p.isolation = Isolation {
        minimum: "kernel".into(),
    };
    p.host.image = "ghcr.io/acme/agent:1".into();
    p.host.read_only = true;
    p.filesystem = Some(Filesystem {
        read_only: vec!["/usr".into()],
        read_write: vec!["/tmp".into()],
        include_workdir: true,
        landlock: "best-effort".into(),
    });
    p.process = Some(Process {
        run_as_user: "1500".into(),
        run_as_group: String::new(),
    });

    let mut tighter = p.clone();
    tighter.name = "c".into();
    tighter.isolation.minimum = "vm".into();
    tighter.filesystem = Some(Filesystem {
        read_only: vec!["/usr/lib".into(), "/tmp/cache".into()],
        read_write: vec!["/tmp/work".into()],
        include_workdir: false,
        landlock: "required".into(),
    });
    assert!(accepts(&p, &tighter));

    type Edit = Box<dyn Fn(&mut Charter)>;
    let cases: Vec<(&str, Edit, &str)> = vec![
        (
            "weaker floor",
            Box::new(|c| c.isolation.minimum = "container".into()),
            "isolation",
        ),
        (
            "other image",
            Box::new(|c| c.host.image = "evil:latest".into()),
            "host",
        ),
        (
            "writable root",
            Box::new(|c| c.host.read_only = false),
            "host",
        ),
        (
            "entrypoint",
            Box::new(|c| c.host.command = vec!["sh".into()]),
            "host",
        ),
        (
            "copy_from",
            Box::new(|c| c.host.copy_from = "~/".into()),
            "host",
        ),
        (
            "runtime",
            Box::new(|c| c.host.runtime_class = "runc".into()),
            "host",
        ),
        (
            "no filesystem",
            Box::new(|c| c.filesystem = None),
            "filesystem",
        ),
        (
            "write outside",
            Box::new(|c| {
                c.filesystem
                    .as_mut()
                    .expect("fs")
                    .read_write
                    .push("/etc".into())
            }),
            "filesystem",
        ),
        (
            "read outside",
            Box::new(|c| {
                c.filesystem
                    .as_mut()
                    .expect("fs")
                    .read_only
                    .push("/home".into())
            }),
            "filesystem",
        ),
        (
            "write a read-only path",
            Box::new(|c| {
                c.filesystem
                    .as_mut()
                    .expect("fs")
                    .read_write
                    .push("/usr".into())
            }),
            "filesystem",
        ),
        (
            "dot-dot escape",
            Box::new(|c| {
                c.filesystem
                    .as_mut()
                    .expect("fs")
                    .read_write
                    .push("/tmp/../etc".into())
            }),
            "filesystem",
        ),
        (
            "landlock off",
            Box::new(|c| c.filesystem.as_mut().expect("fs").landlock = "off".into()),
            "filesystem",
        ),
        (
            "other workdir",
            Box::new(|c| c.host.workdir = "/home/agent".into()),
            "filesystem",
        ),
        ("other uid", Box::new(|c| c.process = None), "process"),
        (
            "persist",
            Box::new(|c| {
                c.workspace = Some(Workspace {
                    persist: true,
                    idle_timeout: String::new(),
                })
            }),
            "workspace",
        ),
        (
            "schedules",
            Box::new(|c| c.schedule = Some(Schedule { self_service: true })),
            "schedule",
        ),
        (
            "ide",
            Box::new(|c| {
                c.ide = Ide {
                    enabled: true,
                    ..Ide::default()
                }
            }),
            "ide",
        ),
    ];
    for (case, edit, dimension) in cases {
        let mut c = p.clone();
        c.name = "c".into();
        edit(&mut c);
        let r = refusal(&p, &c);
        assert_eq!(r.dimension, dimension, "{case}: {r}");
    }
}

#[test]
fn rationing_caps_only_tighten() {
    let mut p = base("p");
    p.limits = Limits {
        wall_clock: "30m".into(),
        max_execs: 100,
        memory: "1g".into(),
        cpus: 2.0,
        egress_requests: 50,
        loop_window: "5m".into(),
        loop_threshold: 3,
        max_tokens: 10_000,
        max_cost_usd: 5.0,
    };
    let mut c = p.clone();
    c.name = "c".into();
    c.limits = Limits {
        wall_clock: "10m".into(),
        max_execs: 10,
        memory: "512m".into(),
        cpus: 1.0,
        egress_requests: 5,
        loop_window: "10m".into(),
        loop_threshold: 2,
        max_tokens: 100,
        max_cost_usd: 1.0,
    };
    assert!(accepts(&p, &c));

    type Edit = Box<dyn Fn(&mut Limits)>;
    let cases: Vec<(&str, Edit)> = vec![
        ("wall_clock", Box::new(|l| l.wall_clock = "1h".into())),
        ("wall_clock", Box::new(|l| l.wall_clock = String::new())),
        ("max_execs", Box::new(|l| l.max_execs = 0)),
        ("memory", Box::new(|l| l.memory = "2g".into())),
        ("cpus", Box::new(|l| l.cpus = 4.0)),
        ("egress_requests", Box::new(|l| l.egress_requests = 51)),
        ("max_tokens", Box::new(|l| l.max_tokens = 20_000)),
        ("max_cost_usd", Box::new(|l| l.max_cost_usd = 0.0)),
        ("loop", Box::new(|l| l.loop_threshold = 4)),
        ("loop", Box::new(|l| l.loop_window = "1m".into())),
    ];
    for (field, edit) in cases {
        let mut c = p.clone();
        c.name = "c".into();
        edit(&mut c.limits);
        let r = refusal(&p, &c);
        assert_eq!(r.dimension, "rationing", "{field}: {r}");
        assert!(r.reason.contains(field), "{field}: {r}");
    }
}

#[test]
fn secrets_and_chronicle() {
    let mut p = base("p");
    p.env = vec![
        EnvVar {
            name: "TOKEN".into(),
            op: "op://Dev/x/token".into(),
            ..EnvVar::default()
        },
        EnvVar {
            name: "MODE".into(),
            value: "ci".into(),
            ..EnvVar::default()
        },
    ];
    p.audit = Audit {
        sink: String::new(),
        redact: None,
        scrub_patterns: vec!["sk-[a-z]+".into()],
    };
    let mut fewer = p.clone();
    fewer.name = "c".into();
    fewer.env.truncate(1);
    fewer.audit.scrub_patterns.push("extra".into());
    assert!(accepts(&p, &fewer));

    let mut new_secret = fewer.clone();
    new_secret.env.push(EnvVar {
        name: "AWS".into(),
        op: "aws://prod".into(),
        ..EnvVar::default()
    });
    assert_eq!(refusal(&p, &new_secret).dimension, "secrets");
    let mut unredacted_literal = fewer.clone();
    unredacted_literal.env[0].op = "op://Dev/x/other".into();
    assert_eq!(refusal(&p, &unredacted_literal).dimension, "secrets");

    for edit in [
        (|c: &mut Charter| c.audit.redact = Some(false)) as fn(&mut Charter),
        |c| c.audit.scrub_patterns.clear(),
        |c| c.audit.sink = "/tmp/elsewhere".into(),
    ] {
        let mut c = fewer.clone();
        edit(&mut c);
        assert_eq!(refusal(&p, &c).dimension, "chronicle");
    }
}

#[test]
fn a_child_keeps_the_parents_withhold_rules() {
    use runebox_charter::Withhold;
    let mut p = charter("parent", Vec::new(), Verdict::Allow);
    p.withhold = Some(Withhold {
        paths: vec![".env".into()],
        detectors: Some(vec!["private-key".into()]),
        ..Withhold::default()
    });
    let mut c = p.clone();
    c.name = "child".into();
    assert!(accepts(&p, &c));
    // More rules (all detectors, an extra path) are fine.
    c.withhold = Some(Withhold {
        paths: vec![".env".into(), "*.pem".into()],
        detectors: None,
        ..Withhold::default()
    });
    assert!(accepts(&p, &c));
    for weaker in [
        None,
        Some(Withhold::default()),
        Some(Withhold {
            paths: vec![".env".into()],
            detectors: Some(Vec::new()),
            ..Withhold::default()
        }),
    ] {
        c.withhold = weaker;
        assert_eq!(refusal(&p, &c).dimension, "withhold");
    }
}
