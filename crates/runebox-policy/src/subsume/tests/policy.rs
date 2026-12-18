//! Authority policy: randomised checks against the rule engine and
//! precedence cases.

use std::collections::BTreeSet;

use super::*;
use crate::build::no_match_verdict;
use crate::subsume::glob::glob_cells;
use crate::subsume::policy::rank;

/// A small deterministic xorshift generator (no extra dependencies).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
        &xs[self.below(xs.len())]
    }

    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }
}

const TOOLS: [&str; 4] = ["shell", "file.read", "net", "*"];
const GLOB_BYTES: [char; 6] = ['a', 'b', '/', ' ', '*', '?'];
const ARGV: [&str; 5] = ["a", "b", "*a", "/bin/a", "sh"];
const VERDICTS: [Verdict; 3] = [Verdict::Allow, Verdict::Deny, Verdict::RequireApproval];

fn random_rule(rng: &mut Rng) -> PolicyRule {
    let len = rng.below(4);
    let glob: String = (0..len).map(|_| *rng.pick(&GLOB_BYTES)).collect();
    let argv = if rng.chance(25) { *rng.pick(&ARGV) } else { "" };
    let tool = *rng.pick(&TOOLS);
    rule(tool, &glob, argv, rng.pick(&VERDICTS).clone())
}

fn random_charter(rng: &mut Rng, name: &str) -> Charter {
    let n = rng.below(5);
    let rules = (0..n).map(|_| random_rule(rng)).collect();
    let default = if rng.chance(50) {
        Verdict::Allow
    } else {
        Verdict::Deny
    };
    charter(name, rules, default)
}

/// Every action the oracle evaluates: four tools (one no rule names),
/// every argument up to four bytes over the glob alphabet, and argv
/// variants that exercise `match_argv` (including shell wrappers).
fn sample_actions() -> Vec<Action> {
    let alphabet = ['a', 'b', '/', ' '];
    let mut args = vec![String::new()];
    let mut frontier = vec![String::new()];
    for _ in 0..4 {
        let mut next = Vec::new();
        for s in &frontier {
            for c in alphabet {
                next.push(format!("{s}{c}"));
            }
        }
        args.extend(next.iter().cloned());
        frontier = next;
    }
    let argvs: Vec<Vec<&str>> = vec![
        vec![],
        vec!["/bin/a", "b"],
        vec!["sh", "-c", "a b"],
        vec!["env", "X=1", "sh", "-c", "/bin/a"],
        vec!["ba", "a"],
    ];
    let mut out = Vec::new();
    for tool in ["shell", "file.read", "net", "other"] {
        for arg in &args {
            for argv in &argvs {
                out.push(Action::new(tool, arg.clone()).with_args(argv.iter().copied()));
            }
        }
    }
    out
}

fn engine_verdict(c: &Charter, a: &Action) -> Verdict {
    RuleEngine::new(c.policy.clone(), no_match_verdict(Some(c), None))
        .evaluate(a)
        .verdict
}

/// Soundness against the real engine: whenever the proof accepts a child,
/// no sampled action gets a broader verdict from the child than from the
/// parent.
#[test]
fn accepted_children_are_never_broader_than_the_engine_says() {
    let actions = sample_actions();
    let mut rng = Rng(0x5eed_cafe_f00d_1234);
    let mut accepted = 0;
    for round in 0..400 {
        let parent = random_charter(&mut rng, "parent");
        let child = if round % 2 == 0 {
            random_charter(&mut rng, "child")
        } else {
            let mut c = tighten(&mut rng, &parent);
            // Then a random edit that may broaden.
            if !c.policy.is_empty() {
                let i = rng.below(c.policy.len());
                c.policy[i] = random_rule(&mut rng);
            }
            c
        };
        if check_subsumption(&parent, &child, None).is_err() {
            continue;
        }
        accepted += 1;
        for a in &actions {
            let (cv, pv) = (engine_verdict(&child, a), engine_verdict(&parent, a));
            assert!(
                rank(&cv) <= rank(&pv),
                "accepted a broader child\nparent: {:?}\nchild: {:?}\naction: {a:?} child {cv} parent {pv}",
                parent.policy,
                child.policy
            );
        }
    }
    assert!(accepted > 40, "only {accepted} children accepted");
}

/// Verdict-lowering edits only: insert a deny rule, lower a rule's
/// verdict, drop an allow rule, or lower the default.
fn tighten(rng: &mut Rng, parent: &Charter) -> Charter {
    let mut c = parent.clone();
    c.name = "child".into();
    for _ in 0..1 + rng.below(3) {
        match rng.below(4) {
            0 => {
                let mut r = random_rule(rng);
                r.verdict = Verdict::Deny;
                let at = rng.below(c.policy.len() + 1);
                c.policy.insert(at, r);
            }
            1 if !c.policy.is_empty() => {
                let i = rng.below(c.policy.len());
                c.policy[i].verdict = match c.policy[i].verdict {
                    Verdict::Allow => Verdict::RequireApproval,
                    _ => Verdict::Deny,
                };
            }
            2 => {
                if let Some(i) = c.policy.iter().position(|r| r.verdict == Verdict::Allow) {
                    c.policy.remove(i);
                }
            }
            _ => c.policy_default = Verdict::Deny,
        }
    }
    c
}

#[test]
fn tightened_policies_are_always_accepted() {
    let mut rng = Rng(0x1234_5678_9abc_def1);
    for _ in 0..500 {
        let parent = random_charter(&mut rng, "parent");
        let child = tighten(&mut rng, &parent);
        if let Err(e) = check_subsumption(&parent, &child, None) {
            panic!(
                "refused a tightened child: {e}\nparent: {:?}\nchild: {:?}",
                parent.policy, child.policy
            );
        }
    }
}

/// The product automaton agrees with the engine's glob matcher: each
/// cell's witness has exactly the cell's outcomes, and every sampled
/// string falls in some cell.
#[test]
fn glob_cells_agree_with_match_glob() {
    let mut rng = Rng(0xfeed_beef_0bad_f00d);
    let samples: Vec<String> = sample_actions()
        .into_iter()
        .filter(|a| a.tool == "shell" && a.args.is_empty())
        .map(|a| a.arg)
        .collect();
    for _ in 0..200 {
        let globs: Vec<String> = (0..1 + rng.below(4))
            .map(|_| {
                let len = 1 + rng.below(4);
                (0..len).map(|_| *rng.pick(&GLOB_BYTES)).collect()
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let cells = glob_cells(&globs).expect("small");
        for (vec, witness) in &cells {
            let got: Vec<bool> = globs.iter().map(|g| match_glob(g, witness)).collect();
            assert_eq!(&got, vec, "witness {witness:?} for {globs:?}");
        }
        for s in &samples {
            let v: Vec<bool> = globs.iter().map(|g| match_glob(g, s)).collect();
            assert!(
                cells.iter().any(|(c, _)| *c == v),
                "{s:?} not covered by {globs:?}"
            );
        }
    }
}

#[test]
fn identical_charter_is_exact_and_renamed_copy_is_subsumed() {
    let p = charter(
        "dev",
        vec![rule("shell", "rm *", "", Verdict::Deny)],
        Verdict::Allow,
    );
    assert_eq!(check_subsumption(&p, &p, None), Ok(Proof::Exact));
    let mut renamed = p.clone();
    renamed.name = "dev-copy".into();
    let proof = check_subsumption(&p, &renamed, None).expect("same contract");
    assert_eq!(proof.method(), "subsumed");
    assert!(proof.summary().contains("policy: "), "{}", proof.summary());
    // Discovered capabilities are not authority.
    let mut discovered = p.clone();
    discovered.capabilities = vec!["python".into()];
    assert_eq!(check_subsumption(&p, &discovered, None), Ok(Proof::Exact));
}

#[test]
fn precedence_child_deny_the_parent_lacked_is_fine() {
    let p = charter(
        "p",
        vec![rule("shell", "git *", "", Verdict::Allow)],
        Verdict::Deny,
    );
    let c = charter(
        "c",
        vec![
            rule("shell", "git push*", "", Verdict::Deny),
            rule("shell", "git *", "", Verdict::Allow),
        ],
        Verdict::Deny,
    );
    assert!(accepts(&p, &c));
}

#[test]
fn precedence_child_allow_shadowing_a_parent_deny_is_refused() {
    let p = charter(
        "p",
        vec![
            rule("shell", "git push*", "", Verdict::Deny),
            rule("shell", "git *", "", Verdict::Allow),
        ],
        Verdict::Deny,
    );
    // Same rules, reordered: the allow now shadows the deny.
    let c = charter(
        "c",
        vec![
            rule("shell", "git *", "", Verdict::Allow),
            rule("shell", "git push*", "", Verdict::Deny),
        ],
        Verdict::Deny,
    );
    let r = refusal(&p, &c);
    assert_eq!(r.dimension, "policy");
    assert!(r.reason.contains("child policy[0]"), "{r}");
    assert!(r.reason.contains("the parent's policy[0]"), "{r}");
    assert!(r.reason.contains("git push"), "{r}");
}

#[test]
fn precedence_wildcard_tool_and_default() {
    // A `*` deny in the parent covers tools the child names explicitly.
    let p = charter("p", vec![rule("*", "", "", Verdict::Deny)], Verdict::Allow);
    let c = charter(
        "c",
        vec![rule("file.read", "/etc/*", "", Verdict::Allow)],
        Verdict::Deny,
    );
    let r = refusal(&p, &c);
    assert!(r.reason.contains("file.read"), "{r}");
    // A child that falls through to a broader default is refused too.
    let p = charter(
        "p",
        vec![rule("shell", "", "", Verdict::Allow)],
        Verdict::Deny,
    );
    let c = charter(
        "c",
        vec![rule("shell", "", "", Verdict::Allow)],
        Verdict::Allow,
    );
    let r = refusal(&p, &c);
    assert!(r.reason.contains("no-match default"), "{r}");
    assert!(r.reason.contains("unlisted-tool"), "{r}");
}

#[test]
fn approval_ranks_between_allow_and_deny() {
    let p = charter(
        "p",
        vec![rule("shell", "", "", Verdict::RequireApproval)],
        Verdict::Deny,
    );
    let allow = charter(
        "c",
        vec![rule("shell", "", "", Verdict::Allow)],
        Verdict::Deny,
    );
    assert!(!accepts(&p, &allow));
    let deny = charter(
        "c",
        vec![rule("shell", "", "", Verdict::Deny)],
        Verdict::Deny,
    );
    assert!(accepts(&p, &deny));
}

#[test]
fn argv_rules_are_compared_conservatively() {
    let p = charter(
        "p",
        vec![rule("shell", "", "rm", Verdict::Deny)],
        Verdict::Allow,
    );
    // Same argv deny: accepted.
    let mut same = p.clone();
    same.name = "c".into();
    assert!(accepts(&p, &same));
    // Dropping it is broader.
    let dropped = charter("c", vec![], Verdict::Allow);
    assert!(!accepts(&p, &dropped));
    // A different (here: narrower in practice) argv glob cannot be related
    // to the parent's and is refused rather than guessed.
    let other = charter(
        "c",
        vec![rule("shell", "", "r*", Verdict::Deny)],
        Verdict::Allow,
    );
    assert!(!accepts(&p, &other));
}

#[test]
fn operator_default_decides_unset_defaults() {
    let p = charter("p", vec![], Verdict::Deny);
    let c = charter("c", vec![], Verdict::Unset);
    assert!(check_subsumption(&p, &c, None).is_err());
    assert!(check_subsumption(&p, &c, Some("allow")).is_err());
    assert!(check_subsumption(&p, &c, Some("deny")).is_ok());
}

#[test]
fn other_engines_need_identical_pinned_configuration() {
    let rego = |module: &str, file: &str| Charter {
        policy_engine: "rego".into(),
        rego: RegoPolicy {
            module: module.into(),
            file: file.into(),
            query: String::new(),
        },
        ..Charter::default()
    };
    let p = Charter {
        name: "p".into(),
        ..rego("package runebox", "")
    };
    let c = Charter {
        name: "c".into(),
        ..rego("package runebox", "")
    };
    assert!(accepts(&p, &c));
    let c2 = Charter {
        name: "c".into(),
        ..rego("package runebox\n# changed", "")
    };
    assert_eq!(refusal(&p, &c2).dimension, "policy");
    let pf = Charter {
        name: "p".into(),
        ..rego("", "/etc/policy.rego")
    };
    let cf = Charter {
        name: "c".into(),
        ..rego("", "/etc/policy.rego")
    };
    assert!(refusal(&pf, &cf).reason.contains("rego.file"));

    // A deny-everything built-in child fits under any engine; an
    // allow-everything built-in parent admits any engine.
    let deny_all = charter("c", vec![], Verdict::Deny);
    assert!(accepts(&p, &deny_all));
    let allow_all = charter("p", vec![], Verdict::Allow);
    assert!(accepts(&allow_all, &c));
    let some_allow = charter(
        "c",
        vec![rule("shell", "ls", "", Verdict::Allow)],
        Verdict::Deny,
    );
    assert!(refusal(&p, &some_allow).reason.contains("cannot compare"));
}

#[test]
fn complex_globs_are_refused_not_guessed() {
    let many: Vec<PolicyRule> = (0..MAX_ARGV_GLOBS + 1)
        .map(|i| rule("shell", "", &format!("bin{i}"), Verdict::Deny))
        .collect();
    let p = charter("p", many.clone(), Verdict::Allow);
    let mut c = p.clone();
    c.name = "c".into();
    c.policy.push(rule("shell", "x", "", Verdict::Deny));
    let r = refusal(&p, &c);
    assert!(r.reason.contains("match_argv"), "{r}");
}
