use runebox_charter::{
    Audit, Credential, Endpoint, EnvVar, Filesystem, Ide, Isolation, Limits, Network, NetworkRule,
    PolicyRule, Process, RegoPolicy, RequestRule, Schedule, Verdict, Workspace,
};

use super::*;
use crate::{Action, Evaluator, RuleEngine, match_glob};

mod containment;
mod network;
mod policy;

fn rule(tool: &str, glob: &str, argv: &str, verdict: Verdict) -> PolicyRule {
    PolicyRule {
        tool: tool.into(),
        match_glob: glob.into(),
        match_argv: argv.into(),
        verdict,
        reason: String::new(),
    }
}

fn charter(name: &str, rules: Vec<PolicyRule>, default: Verdict) -> Charter {
    Charter {
        name: name.into(),
        policy: rules,
        policy_default: default,
        ..Charter::default()
    }
}

fn accepts(p: &Charter, c: &Charter) -> bool {
    check_subsumption(p, c, None).is_ok()
}

fn refusal(p: &Charter, c: &Charter) -> Refusal {
    check_subsumption(p, c, None).expect_err("child must be refused")
}

fn net_rule(verdict: &str, host: &str, cidr: &str) -> NetworkRule {
    NetworkRule {
        verdict: verdict.into(),
        hostname: host.into(),
        cidr: cidr.into(),
    }
}

fn with_net(name: &str, default: &str, rules: Vec<NetworkRule>) -> Charter {
    Charter {
        name: name.into(),
        network: Network {
            default: default.into(),
            rules,
            enforce: String::new(),
        },
        ..Charter::default()
    }
}

fn endpoint(host: &str) -> Endpoint {
    Endpoint {
        name: host.into(),
        host: host.into(),
        protocol: "rest".into(),
        allow: vec![
            RequestRule {
                method: "GET".into(),
                path: "/repos/**".into(),
                effect: "read".into(),
                ..RequestRule::default()
            },
            RequestRule {
                method: "POST".into(),
                path: "/repos/*/issues".into(),
                effect: "write".into(),
                max_calls: 5,
                ..RequestRule::default()
            },
        ],
        deny: vec![RequestRule {
            path: "/repos/*/hooks/**".into(),
            ..RequestRule::default()
        }],
        credential: "gh".into(),
        ..Endpoint::default()
    }
}

fn cred() -> Credential {
    Credential {
        name: "gh".into(),
        source: "op://Dev/github/token".into(),
        placeholder_env: "GITHUB_TOKEN".into(),
        inject: "bearer".into(),
    }
}

fn brokered(name: &str, eps: Vec<Endpoint>, creds: Vec<Credential>) -> Charter {
    Charter {
        endpoints: eps,
        credentials: creds,
        ..with_net(name, "deny", vec![])
    }
}

// --- Across dimensions -----------------------------------------------------

/// Tightening in every dimension at once is still accepted, and the proof
/// names every dimension.
#[test]
fn proof_names_every_dimension() {
    let p = with_net("p", "deny", vec![net_rule("allow", "*.example.com", "")]);
    let mut c = with_net("c", "deny", vec![net_rule("allow", "api.example.com", "")]);
    c.policy = vec![rule("*", "", "", Verdict::Deny)];
    c.isolation.minimum = "vm".into();
    c.limits.max_execs = 5;
    let proof = check_subsumption(&p, &c, None).expect("tighter");
    let summary = proof.summary();
    for d in [
        "policy",
        "network",
        "isolation",
        "host",
        "filesystem",
        "process",
        "features",
        "rationing",
        "secrets",
        "chronicle",
    ] {
        assert!(
            summary.contains(&format!("{d}: ")),
            "{d} missing from {summary}"
        );
    }
}

#[test]
fn broadening_lists_every_wider_dimension() {
    let p = brokered("p", vec![endpoint("api.github.com")], vec![cred()]);
    assert!(broadening(&p, &p.clone(), None).is_empty());

    // A wider authority policy and a dropped filesystem confinement are two
    // dimensions; check_subsumption stops at the first.
    let mut c = p.clone();
    c.name = "c".into();
    c.policy_default = Verdict::Allow;
    c.policy = vec![rule("shell", "*", "", Verdict::Allow)];
    let mut parent = p.clone();
    parent.policy_default = Verdict::Deny;
    parent.filesystem = Some(Filesystem {
        read_only: vec!["/usr".into()],
        ..Filesystem::default()
    });
    let found = broadening(&parent, &c, None);
    let dims: Vec<&str> = found.iter().map(|r| r.dimension).collect();
    assert!(dims.contains(&"policy"), "{found:?}");
    assert!(dims.contains(&"filesystem"), "{found:?}");
    assert_eq!(
        check_subsumption(&parent, &c, None)
            .expect_err("refused")
            .dimension,
        found[0].dimension
    );
    // A narrower child has nothing to report.
    let mut narrower = parent.clone();
    narrower.name = "n".into();
    narrower.endpoints.clear();
    assert!(
        broadening(&parent, &narrower, None).is_empty(),
        "{:?}",
        broadening(&parent, &narrower, None)
    );
}

#[test]
fn new_credential_reach_names_new_hosts_and_ports() {
    let plain = |host: &str| Endpoint {
        credential: String::new(),
        ..endpoint(host)
    };
    let p = brokered(
        "p",
        vec![endpoint("api.github.com"), plain("docs.example.test")],
        vec![cred()],
    );
    // The same endpoint, with the host in another case and the default port
    // spelled out, reaches nothing new.
    let mut same = p.clone();
    same.endpoints[0].host = "API.GitHub.com".into();
    same.endpoints[0].port = 443;
    assert!(new_credential_reach(&p, &same).is_empty());
    // A new host, a new port and a credential added to an endpoint that had
    // none are each new reach; a new endpoint without a credential is not.
    let mut c = p.clone();
    c.endpoints[1].credential = "gh".into();
    c.endpoints.push(endpoint("uploads.example.test"));
    c.endpoints.push(Endpoint {
        port: 8443,
        ..endpoint("api.github.com")
    });
    c.endpoints.push(plain("plain.example.test"));
    let got: Vec<String> = new_credential_reach(&p, &c)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(
        got,
        [
            "credential \"gh\" is sent to docs.example.test:443 (endpoint \"docs.example.test\")",
            "credential \"gh\" is sent to uploads.example.test:443 (endpoint \"uploads.example.test\")",
            "credential \"gh\" is sent to api.github.com:8443 (endpoint \"api.github.com\")",
        ]
    );
}
