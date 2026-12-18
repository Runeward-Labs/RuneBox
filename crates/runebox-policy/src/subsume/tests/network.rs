//! Network: egress gate, endpoints and credentials.

use super::*;

#[test]
fn network_tightening_is_accepted() {
    let p = with_net(
        "p",
        "deny",
        vec![
            net_rule("allow", "*.example.com", ""),
            net_rule("allow", "pypi.org", ""),
            net_rule("allow", "", "10.0.0.0/8"),
        ],
    );
    let c = with_net(
        "c",
        "deny",
        vec![
            net_rule("deny", "secret.example.com", ""),
            net_rule("allow", "api.example.com", ""),
            net_rule("allow", "", "10.1.0.0/16"),
        ],
    );
    let proof = check_subsumption(&p, &c, None).expect("narrower");
    assert!(proof.summary().contains("network: "), "{}", proof.summary());
    // An open parent constrains nothing.
    let open = with_net("p", "", vec![]);
    assert!(accepts(&open, &with_net("c", "", vec![])));
    assert!(accepts(&open, &p));
}

#[test]
fn network_broadening_is_refused() {
    let p = with_net("p", "deny", vec![net_rule("allow", "api.example.com", "")]);
    for (case, c, needle) in [
        (
            "open default",
            with_net("c", "", vec![net_rule("allow", "api.example.com", "")]),
            "unrestricted",
        ),
        (
            "wildcard widens an exact host",
            with_net("c", "deny", vec![net_rule("allow", "*.example.com", "")]),
            "*.example.com",
        ),
        (
            "new host",
            with_net("c", "deny", vec![net_rule("allow", "evil.test", "")]),
            "evil.test",
        ),
        (
            "cidr",
            with_net("c", "deny", vec![net_rule("allow", "", "10.0.0.0/8")]),
            "10.0.0.0",
        ),
        (
            "allow shadows a parent deny",
            with_net("c", "deny", vec![net_rule("", "api.example.com", "")]),
            "",
        ),
    ] {
        if case == "allow shadows a parent deny" {
            // An unset verdict means allow: same as the parent, accepted.
            assert!(accepts(&p, &c), "{case}");
            continue;
        }
        let r = refusal(&p, &c);
        assert_eq!(r.dimension, "network", "{case}: {r}");
        assert!(r.reason.contains(needle), "{case}: {r}");
    }

    // Rule order matters: the parent denies a subdomain before allowing
    // the wildcard; the child only allows the wildcard.
    let p = with_net(
        "p",
        "deny",
        vec![
            net_rule("deny", "admin.example.com", ""),
            net_rule("allow", "*.example.com", ""),
        ],
    );
    let c = with_net("c", "deny", vec![net_rule("allow", "*.example.com", "")]);
    let r = refusal(&p, &c);
    assert!(r.reason.contains("admin.example.com"), "{r}");
    assert!(r.reason.contains("network.rule[0]"), "{r}");

    // Strict enforcement must be kept. A deny child is strict whether or
    // not it spells out `enforce`; an open child behind a broker is not.
    let mut strict = with_net("p", "deny", vec![]);
    strict.network.enforce = "strict".into();
    assert!(accepts(&strict, &with_net("c", "deny", vec![])));
    let mut open = with_net("c", "allow", vec![]);
    open.endpoints = vec![endpoint("api.example.com")];
    let r = refusal(&strict, &open);
    assert!(r.reason.contains("strictly"), "{r}");

    // IP-shaped hostnames are only compared when everything is identical.
    let p = with_net("p", "deny", vec![net_rule("allow", "10.0.0.1", "")]);
    let c = with_net("c", "deny", vec![]);
    assert!(refusal(&p, &c).reason.contains("IP literals"));
    // Non-canonical CIDRs are refused.
    let p = with_net("p", "deny", vec![net_rule("allow", "", "10.0.0.0/8")]);
    let c = with_net("c", "deny", vec![net_rule("allow", "", "10.0.0.0/08")]);
    assert!(refusal(&p, &c).reason.contains("canonical"));
    // IPv6 ranges are compared too.
    let p = with_net("p", "deny", vec![net_rule("allow", "", "2001:db8::/48")]);
    let ok = with_net(
        "c",
        "deny",
        vec![net_rule("allow", "", "2001:db8:0:1::/64")],
    );
    assert!(accepts(&p, &ok));
    let wide = with_net("c", "deny", vec![net_rule("allow", "", "2001:db8::/32")]);
    assert!(!accepts(&p, &wide));
}

#[test]
fn endpoints_may_only_tighten() {
    let p = brokered("p", vec![endpoint("api.github.com")], vec![cred()]);

    let mut tighter = endpoint("api.github.com");
    tighter.allow.truncate(1);
    tighter.deny.push(RequestRule {
        path: "/repos/acme/secret/**".into(),
        ..RequestRule::default()
    });
    tighter.max_calls = 10;
    assert!(accepts(&p, &brokered("c", vec![tighter], vec![cred()])));
    // Dropping the endpoint entirely is narrower too.
    assert!(accepts(&p, &brokered("c", vec![], vec![])));

    type Edit = Box<dyn Fn(&mut Endpoint)>;
    let cases: Vec<(&str, Edit, &str)> = vec![
        ("drops a deny rule", Box::new(|e| e.deny.clear()), "deny[0]"),
        (
            "allows everything",
            Box::new(|e| e.allow.clear()),
            "no allow rules",
        ),
        (
            "reorders allow rules",
            Box::new(|e| e.allow.reverse()),
            "prefix",
        ),
        (
            "weakens an effect",
            Box::new(|e| e.allow[1].effect = "read".into()),
            "effect",
        ),
        (
            "lifts a rule budget",
            Box::new(|e| e.allow[1].max_calls = 0),
            "max_calls",
        ),
        ("audit mode", Box::new(|e| e.mode = "audit".into()), "audit"),
        (
            "protocol",
            Box::new(|e| e.protocol = "tcp".into()),
            "protocol",
        ),
        (
            "health path",
            Box::new(|e| e.health_path = "/status".into()),
            "health_path",
        ),
    ];
    for (case, edit, needle) in cases {
        let mut e = endpoint("api.github.com");
        edit(&mut e);
        let r = refusal(&p, &brokered("c", vec![e], vec![cred()]));
        assert_eq!(r.dimension, "network", "{case}");
        assert!(r.reason.contains(needle), "{case}: {r}");
    }

    // Binaries: a listed parent restricts the child to a subset.
    let mut pb = endpoint("api.github.com");
    pb.binaries = vec!["/usr/bin/gh".into()];
    let p = brokered("p", vec![pb.clone()], vec![cred()]);
    let mut any = pb.clone();
    any.binaries.clear();
    assert!(
        refusal(&p, &brokered("c", vec![any], vec![cred()]))
            .reason
            .contains("any binary")
    );
    let mut more = pb.clone();
    more.binaries.push("/usr/bin/curl".into());
    assert!(
        refusal(&p, &brokered("c", vec![more], vec![cred()]))
            .reason
            .contains("curl")
    );

    // A new endpoint host is new egress.
    let r = refusal(
        &p,
        &brokered(
            "c",
            vec![pb.clone(), endpoint("uploads.github.com")],
            vec![cred()],
        ),
    );
    assert!(r.reason.contains("uploads.github.com"), "{r}");

    // Reaching the parent's endpoint host without the endpoint (via a
    // plain network allow) skips its request rules.
    let mut p = p.clone();
    p.network.rules = vec![net_rule("allow", "api.github.com", "")];
    let bypass = with_net("c", "deny", vec![net_rule("allow", "api.github.com", "")]);
    let r = refusal(&p, &bypass);
    assert!(r.reason.contains("without the request rules"), "{r}");
}

#[test]
fn credentials_must_be_the_parents() {
    let p = brokered("p", vec![endpoint("api.github.com")], vec![cred()]);
    let mut other = cred();
    other.source = "env://OTHER".into();
    let r = refusal(
        &p,
        &brokered("c", vec![endpoint("api.github.com")], vec![other]),
    );
    assert!(r.reason.contains("credential \"gh\" differs"), "{r}");
    let mut extra = cred();
    extra.name = "npm".into();
    let r = refusal(
        &p,
        &brokered("c", vec![endpoint("api.github.com")], vec![cred(), extra]),
    );
    assert!(
        r.reason.contains("\"npm\" is not one of the parent's"),
        "{r}"
    );
    // A child that attaches a credential where the parent's open network
    // attaches none is refused.
    let mut open_parent = with_net("p", "deny", vec![net_rule("allow", "api.github.com", "")]);
    open_parent.credentials = vec![cred()];
    let mut injecting = endpoint("api.github.com");
    injecting.allow.clear();
    injecting.deny.clear();
    let r = refusal(&open_parent, &brokered("c", vec![injecting], vec![cred()]));
    assert!(r.reason.contains("injects credential"), "{r}");
}
