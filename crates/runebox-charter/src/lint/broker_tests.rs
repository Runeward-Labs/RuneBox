use super::*;
use crate::governance::{Credential, Endpoint, RequestRule};
use crate::schema::{Host, Network};

fn base() -> Charter {
    Charter {
        host: Host {
            image: "img".into(),
            ..Host::default()
        },
        ..Charter::default()
    }
}

fn fields(c: &Charter) -> Vec<(Severity, String)> {
    lint_with_home(c, None)
        .into_iter()
        .filter(|f| f.field.starts_with("credential") || f.field.starts_with("endpoint"))
        .map(|f| (f.severity, f.field))
        .collect()
}

#[test]
fn binaries_need_strict_egress_and_absolute_paths() {
    let lint_of = |c: &Charter| -> Vec<Finding> {
        lint_with_home(c, None)
            .into_iter()
            .filter(|f| f.field == "endpoint[0].binaries")
            .collect()
    };
    let mut c = base();
    c.host.user = "1500".into();
    c.endpoints = vec![Endpoint {
        host: "api.github.com".into(),
        binaries: vec!["/usr/bin/gh".into()],
        ..Endpoint::default()
    }];
    // Cooperative egress cannot attribute: an error that says why.
    let got = lint_of(&c);
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].severity, Severity::Error);
    assert!(
        got[0].message.contains("strict egress"),
        "{}",
        got[0].message
    );

    // Strict egress, an absolute non-interpreter path and an identity:
    // nothing to say.
    c.network = Network {
        default: "deny".into(),
        enforce: "strict".into(),
        ..Network::default()
    };
    assert!(lint_of(&c).is_empty(), "{:?}", lint_of(&c));

    // A relative path, an interpreter, a VM runtime and no identity.
    c.endpoints[0].binaries = vec!["gh".into(), "/usr/bin/python3.11".into()];
    c.host.runtime_class = "kata-qemu".into();
    c.host.user.clear();
    let got = lint_of(&c);
    let has = |sev: Severity, needle: &str| {
        got.iter()
            .any(|f| f.severity == sev && f.message.contains(needle))
    };
    assert!(has(Severity::Error, "absolute path"), "{got:?}");
    assert!(has(Severity::Warn, "interpreter"), "{got:?}");
    assert!(has(Severity::Warn, "kata-qemu"), "{got:?}");
    assert!(has(Severity::Warn, "non-root agent identity"), "{got:?}");
    assert!(!has(Severity::Error, "strict egress"), "{got:?}");
}

#[test]
fn interpreters_are_recognised_by_name() {
    for p in [
        "/usr/bin/python3",
        "/usr/bin/python3.11",
        "/bin/sh",
        "/usr/bin/env",
        "/usr/local/bin/node",
    ] {
        assert!(is_interpreter(p), "{p}");
    }
    for p in [
        "/usr/bin/gh",
        "/usr/bin/curl",
        "/usr/bin/git",
        "/usr/bin/shellcheck",
    ] {
        assert!(!is_interpreter(p), "{p}");
    }
}

#[test]
fn flags_broker_footguns() {
    let mut c = base();
    c.credentials = vec![
        Credential {
            name: "used".into(),
            source: "env://A".into(),
            ..Credential::default()
        },
        Credential {
            name: "unused".into(),
            source: "env://B".into(),
            ..Credential::default()
        },
    ];
    c.network = Network {
        rules: vec![NetworkRule {
            verdict: "deny".into(),
            hostname: "blocked.test".into(),
            cidr: String::new(),
        }],
        ..Network::default()
    };
    c.endpoints = vec![
        Endpoint {
            host: "api.test".into(),
            protocol: "mcp".into(),
            credential: "used".into(),
            mode: "audit".into(),
            binaries: vec!["/usr/bin/x".into()],
            allow: vec![RequestRule {
                tool: "deploy_*".into(),
                ..RequestRule::default()
            }],
            deny: vec![RequestRule {
                max_calls: 3,
                path: "/a/../b".into(),
                ..RequestRule::default()
            }],
            ..Endpoint::default()
        },
        Endpoint {
            host: "API.test".into(),
            port: 443,
            credential: "used".into(),
            ..Endpoint::default()
        },
        Endpoint {
            host: "blocked.test".into(),
            ..Endpoint::default()
        },
        Endpoint {
            host: "probe.test".into(),
            protocol: "rest".into(),
            health_path: "/a/../health".into(),
            ..Endpoint::default()
        },
        Endpoint {
            host: "probe2.test".into(),
            protocol: "rest".into(),
            health_path: "/health?deep=1".into(),
            ..Endpoint::default()
        },
    ];
    let got = fields(&c);
    for want in [
        (Severity::Warn, "credential[1]"),
        (Severity::Error, "endpoint[0].binaries"),
        (Severity::Warn, "endpoint[0].mode"),
        (Severity::Warn, "endpoint[0].allow[0].effect"),
        (Severity::Error, "endpoint[0].deny[0].path"),
        (Severity::Warn, "endpoint[0].deny[0].max_calls"),
        (Severity::Warn, "endpoint[1]"),
        (Severity::Error, "endpoint[1].credential"),
        (Severity::Warn, "endpoint[2]"),
        (Severity::Error, "endpoint[3].health_path"),
        (Severity::Warn, "endpoint[4].health_path"),
    ] {
        assert!(
            got.iter().any(|(s, f)| *s == want.0 && f == want.1),
            "missing {want:?} in {got:?}"
        );
    }
    assert!(!got.iter().any(|(_, f)| f == "credential[0]"), "{got:?}");
}

#[test]
fn endpoints_satisfy_deny_by_default() {
    let mut c = base();
    c.network.default = "deny".into();
    assert!(
        lint_with_home(&c, None)
            .iter()
            .any(|f| f.field == "network.default")
    );
    c.endpoints = vec![Endpoint {
        host: "api.test".into(),
        ..Endpoint::default()
    }];
    let got = lint_with_home(&c, None);
    assert!(!got.iter().any(|f| f.field == "network.default"), "{got:?}");
    assert!(fields(&c).is_empty(), "{:?}", fields(&c));
}
