//! Authority policy: the built-in first-match-wins rules compared over a
//! finite partition of the action space, and the other engines compared by
//! configuration.

use std::collections::BTreeSet;

use runebox_charter::{Charter, PolicyRule, Verdict};

use super::glob::glob_cells;
use super::{MAX_ARGV_GLOBS, MAX_GLOB_STATES, Refusal, refuse};
use crate::build::no_match_verdict;

/// deny (and anything unrecognised, which fails closed) < require-approval
/// < allow.
pub(super) fn rank(v: &Verdict) -> u8 {
    match v {
        Verdict::Allow => 2,
        Verdict::RequireApproval => 1,
        _ => 0,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EngineKind {
    Builtin,
    Cel,
    Rego,
    Bundle,
}

fn engine_kind(c: &Charter) -> EngineKind {
    if c.uses_policy_bundle() {
        EngineKind::Bundle
    } else if c.uses_rego() {
        EngineKind::Rego
    } else if c.uses_cel() {
        EngineKind::Cel
    } else {
        EngineKind::Builtin
    }
}

fn describe_rule(i: usize, r: &PolicyRule) -> String {
    let mut s = format!("policy[{i}] (tool {:?}", r.tool);
    if !r.match_glob.is_empty() {
        s.push_str(&format!(", match {:?}", r.match_glob));
    }
    if !r.match_argv.is_empty() {
        s.push_str(&format!(", match_argv {:?}", r.match_argv));
    }
    s.push_str(&format!(", {})", verdict_name(&r.verdict)));
    s
}

fn verdict_name(v: &Verdict) -> String {
    match v {
        Verdict::Unset => "unset (fails closed to deny)".into(),
        other => other.as_str().to_owned(),
    }
}

pub(super) fn check_policy(
    p: &Charter,
    c: &Charter,
    operator_default: Option<&str>,
) -> Result<String, Refusal> {
    let dp = no_match_verdict(Some(p), operator_default);
    let dc = no_match_verdict(Some(c), operator_default);
    let (kp, kc) = (engine_kind(p), engine_kind(c));
    if kp == EngineKind::Builtin && kc == EngineKind::Builtin {
        return compare_rules(&p.policy, &dp, &c.policy, &dc);
    }
    if kp == kc {
        same_engine(p, c, kp)?;
        if rank(&dc) > rank(&dp) {
            return refuse(
                "policy",
                format!(
                    "the child's no-match verdict ({}) is broader than the parent's ({})",
                    dc.as_str(),
                    dp.as_str()
                ),
            );
        }
        return Ok(format!("identical {} engine", engine_name(kp)));
    }
    if kc == EngineKind::Builtin && extreme_verdict(&c.policy, &dc, true)? == 0 {
        return Ok(format!(
            "child denies every action (parent uses {})",
            engine_name(kp)
        ));
    }
    if kp == EngineKind::Builtin && extreme_verdict(&p.policy, &dp, false)? == 2 {
        return Ok(format!(
            "parent allows every action (child uses {})",
            engine_name(kc)
        ));
    }
    refuse(
        "policy",
        format!(
            "cannot compare a {} policy with a {} policy; use the parent's policy engine and configuration",
            engine_name(kc),
            engine_name(kp)
        ),
    )
}

fn engine_name(k: EngineKind) -> &'static str {
    match k {
        EngineKind::Builtin => "built-in rules",
        EngineKind::Cel => "CEL",
        EngineKind::Rego => "Rego",
        EngineKind::Bundle => "policy bundle",
    }
}

/// Non-builtin engines are compared by configuration only, and only when
/// the configuration pins the policy text.
fn same_engine(p: &Charter, c: &Charter, kind: EngineKind) -> Result<(), Refusal> {
    match kind {
        EngineKind::Cel => {
            if p.cel != c.cel {
                return refuse(
                    "policy",
                    "the child's CEL rules differ from the parent's; CEL containment is not decided, so they must be identical",
                );
            }
        }
        EngineKind::Rego => {
            if p.rego != c.rego {
                return refuse(
                    "policy",
                    "the child's Rego policy differs from the parent's; Rego containment is not decided, so it must be identical",
                );
            }
            if c.rego.module.is_empty() {
                return refuse(
                    "policy",
                    format!(
                        "rego.file {:?} may have changed since the parent started; inline the module to prove it identical",
                        c.rego.file
                    ),
                );
            }
        }
        EngineKind::Bundle => {
            if p.policy_bundle != c.policy_bundle {
                return refuse(
                    "policy",
                    "the child's policy bundle differs from the parent's",
                );
            }
            let r = c
                .policy_bundle
                .as_ref()
                .map(|b| b.r#ref.as_str())
                .unwrap_or_default();
            if !r.contains("@sha256:") {
                return refuse(
                    "policy",
                    format!(
                        "policy bundle {r:?} is not pinned by digest, so it may have moved since the parent started"
                    ),
                );
            }
        }
        EngineKind::Builtin => {}
    }
    Ok(())
}

/// One rule list and its no-match verdict.
struct RuleSet<'a> {
    rules: &'a [PolicyRule],
    default: &'a Verdict,
}

impl RuleSet<'_> {
    /// The deciding rule (or `None` for the default) and its verdict in a
    /// cell.
    fn eval(&self, cell: &Cell<'_>) -> (Option<usize>, Verdict) {
        for (i, r) in self.rules.iter().enumerate() {
            if !cell.tool_applies(&r.tool) {
                continue;
            }
            let arg_ok = r.match_glob.is_empty() || cell.glob_true(&r.match_glob);
            let argv_ok = r.match_argv.is_empty() || cell.argv_true(&r.match_argv);
            if arg_ok && argv_ok {
                return (Some(i), r.verdict.clone());
            }
        }
        (None, self.default.clone())
    }
}

/// One equivalence class of actions: a tool class, which `match` globs the
/// argument satisfies, and which `match_argv` globs some argv candidate
/// satisfies.
struct Cell<'a> {
    /// `Some(name)` for a named tool, `None` for every other tool.
    tool: Option<&'a str>,
    tool_witness: &'a str,
    globs: &'a [String],
    glob_vec: &'a [bool],
    arg_witness: &'a str,
    atoms: &'a [String],
    atom_mask: u32,
}

impl Cell<'_> {
    fn tool_applies(&self, rule_tool: &str) -> bool {
        rule_tool == "*" || self.tool == Some(rule_tool)
    }

    fn glob_true(&self, g: &str) -> bool {
        self.globs
            .iter()
            .position(|x| x == g)
            .is_some_and(|i| self.glob_vec[i])
    }

    fn argv_true(&self, g: &str) -> bool {
        self.atoms
            .iter()
            .position(|x| x == g)
            .is_some_and(|i| self.atom_mask & (1 << i) != 0)
    }

    fn describe(&self) -> String {
        let mut s = format!("{} {:?}", self.tool_witness, self.arg_witness);
        let argv: Vec<&str> = self
            .atoms
            .iter()
            .enumerate()
            .filter(|(i, _)| self.atom_mask & (1 << i) != 0)
            .map(|(_, a)| a.as_str())
            .collect();
        if !argv.is_empty() {
            s.push_str(&format!(" with an executable matching {argv:?}"));
        }
        s
    }
}

/// Visits every action cell for the given rule lists; `visit` returns
/// `Err` to stop.
fn for_each_cell<F>(sets: &[&[PolicyRule]], mut visit: F) -> Result<usize, Refusal>
where
    F: FnMut(&Cell<'_>) -> Result<(), Refusal>,
{
    let named: BTreeSet<&str> = sets
        .iter()
        .flat_map(|rs| rs.iter())
        .map(|r| r.tool.as_str())
        .filter(|t| *t != "*")
        .collect();
    let mut other = String::from("unlisted-tool");
    while named.contains(other.as_str()) {
        other.push('_');
    }
    let mut classes: Vec<Option<&str>> = named.iter().map(|t| Some(*t)).collect();
    classes.push(None);
    let mut cells = 0usize;
    for class in classes {
        let applies = |r: &&PolicyRule| r.tool == "*" || Some(r.tool.as_str()) == class;
        let globs: Vec<String> = sets
            .iter()
            .flat_map(|rs| rs.iter())
            .filter(applies)
            .map(|r| r.match_glob.clone())
            .filter(|g| !g.is_empty())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let atoms: Vec<String> = sets
            .iter()
            .flat_map(|rs| rs.iter())
            .filter(applies)
            .map(|r| r.match_argv.clone())
            .filter(|g| !g.is_empty())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let tool_witness = class.unwrap_or(other.as_str());
        if atoms.len() > MAX_ARGV_GLOBS {
            return refuse(
                "policy",
                format!(
                    "tool {tool_witness:?} has {} distinct match_argv globs; at most {MAX_ARGV_GLOBS} can be compared",
                    atoms.len()
                ),
            );
        }
        let vectors = glob_cells(&globs).map_err(|()| Refusal {
            dimension: "policy",
            reason: format!(
                "the match globs for tool {tool_witness:?} are too complex to compare (over {MAX_GLOB_STATES} automaton states)"
            ),
        })?;
        for (vec, witness) in &vectors {
            for mask in 0..(1u32 << atoms.len()) {
                cells += 1;
                visit(&Cell {
                    tool: class,
                    tool_witness,
                    globs: &globs,
                    glob_vec: vec,
                    arg_witness: witness,
                    atoms: &atoms,
                    atom_mask: mask,
                })?;
            }
        }
    }
    Ok(cells)
}

fn compare_rules(
    pr: &[PolicyRule],
    dp: &Verdict,
    cr: &[PolicyRule],
    dc: &Verdict,
) -> Result<String, Refusal> {
    let parent = RuleSet {
        rules: pr,
        default: dp,
    };
    let child = RuleSet {
        rules: cr,
        default: dc,
    };
    let cells = for_each_cell(&[pr, cr], |cell| {
        let (ci, cv) = child.eval(cell);
        let (pi, pv) = parent.eval(cell);
        if rank(&cv) <= rank(&pv) {
            return Ok(());
        }
        let by_child = match ci {
            Some(i) => format!("child {}", describe_rule(i, &cr[i])),
            None => format!("the child's no-match default ({})", dc.as_str()),
        };
        let by_parent = match pi {
            Some(i) => format!("the parent's {}", describe_rule(i, &pr[i])),
            None => "the parent's no-match default".to_owned(),
        };
        refuse(
            "policy",
            format!(
                "{by_child} yields {} for an action like {}, where {by_parent} yields {}",
                verdict_name(&cv),
                cell.describe(),
                verdict_name(&pv)
            ),
        )
    })?;
    Ok(format!(
        "built-in rules compared over {cells} action classes"
    ))
}

/// The highest (`max`) or lowest verdict rank a rule list can produce.
fn extreme_verdict(rules: &[PolicyRule], def: &Verdict, max: bool) -> Result<u8, Refusal> {
    let set = RuleSet {
        rules,
        default: def,
    };
    let mut out = if max { 0 } else { 2 };
    for_each_cell(&[rules], |cell| {
        let r = rank(&set.eval(cell).1);
        out = if max { out.max(r) } else { out.min(r) };
        Ok(())
    })?;
    Ok(out)
}
