// SPDX-License-Identifier: Apache-2.0

//! The shell script's stages only shrink (CONTRIBUTING §10, "New checks are
//! written only in Rust"; decision 0200; the coordinator's ruling of
//! 2026-12-30, archreview-r140-2): `ci/legacy.sh` holds the stages not yet
//! ported into the CI's driver, and each port takes lines and checks out of
//! it, never adds them. Rule C-LEGACY-1 holds each commit of a change to
//! that against the tree before it: no commit raises the script's count of
//! lines or of its `check_*` functions. A count read off the tree before
//! each step needs no figure kept beside it in the repository, and the
//! script's removal is the end it shrinks to. The rule holds the commits
//! made since it was laid: a step from a tree without this file ([`RULE`])
//! is older than the ruling and judged by nothing, so that a change from a
//! base below the rule -- the line's commits before it among them -- is not
//! held to what nobody was held to when it was written.

use crate::change::{ChangeRule, Compared, Pair};
use crate::{Class, Finding, Tree};

/// The rule's id (decision 0279, section 1).
const ID: &str = "C-LEGACY-1";

/// The script whose stages the driver has not yet taken over.
const SCRIPT: &str = "ci/legacy.sh";

/// This rule's own file: a tree that holds it was written under the rule.
const RULE: &str = "crates/atomos-conformance/src/legacy.rs";

/// The commit that brought the script in, as the driver's legacy stages:
/// before it no tree holds it, and nothing is compared.
const INTRODUCED: &str = "84cff5f49dbcb871fb77393a54375d340f9137d2";

/// The rule over each commit of a change against the tree before it.
pub(crate) const SHRINKS: ChangeRule = ChangeRule {
    id: ID,
    paragraph: "\u{a7}10",
    holds: "commit by commit, ci/legacy.sh gains no line and no check_ function: a stage of it is \
            ported into the CI's driver, never grown in the script, which only shrinks until it \
            is gone",
    class: Class::Budget,
    places: &[SCRIPT, RULE],
    compared: Some(Compared {
        subject: SCRIPT,
        places: &[SCRIPT, RULE],
        present: holds_script,
        reads: holds_file,
        introduced: INTRODUCED,
        grown,
    }),
    held: None,
    breakers: BREAKERS,
    passers: PASSERS,
};

/// Whether `tree` holds the script.
fn holds_script(tree: &Tree) -> bool {
    tree.file(SCRIPT).is_some()
}

/// Whether `tree` holds the file at `path`: the script is counted as
/// whatever bytes it holds.
fn holds_file(tree: &Tree, path: &str) -> bool {
    tree.file(path).is_some()
}

/// What the script of a tree counts: its lines and its `check_*`
/// functions, each defined at the start of a line as `check_<name>() {`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Counts {
    /// Its lines.
    lines: usize,
    /// Its functions whose names begin with `check_`.
    checks: usize,
}

/// The counts of the script `tree` holds; none where it holds none.
fn counts(tree: &Tree) -> Option<Counts> {
    let text = String::from_utf8_lossy(tree.file(SCRIPT)?);
    Some(Counts {
        lines: text.lines().count(),
        checks: text.lines().filter(|line| is_check(line)).count(),
    })
}

/// Whether `line` defines a function `check_<name>`: the name of letters,
/// digits and underscores, then `()`.
fn is_check(line: &str) -> bool {
    line.strip_prefix("check_")
        .and_then(|rest| rest.split_once("()"))
        .is_some_and(|(name, _)| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        })
}

/// What the step of `change` raised of the script's counts against the
/// tree before it; nothing where the step holds no script, which is its
/// end, nor where the tree before it holds no rule ([`RULE`]), being older
/// than the ruling.
fn grown(change: &crate::change::Change<'_>) -> Vec<Finding> {
    if change.before.file(RULE).is_none() {
        return Vec::new();
    }
    let (Some(before), Some(after)) = (counts(change.before), counts(change.tree)) else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    for (what, was, is) in [
        ("lines", before.lines, after.lines),
        ("check_ functions", before.checks, after.checks),
    ] {
        if is > was {
            findings.push(Finding {
                path: SCRIPT.to_owned(),
                line: 0,
                column: 0,
                rule: ID,
                message: format!(
                    "it grows from {was} to {is} {what}: the script only shrinks -- write the \
                     stage or the check into atomos-ci's driver or atomos-conformance instead \
                     (decision 0200)"
                ),
            });
        }
    }
    findings
}

/// The script of the cases' base: two stages, one check.
const BASE: &str = "stage_a() {\n    true\n}\ncheck_a() {\n    true\n}\n";

/// The day of every case.
const DAY: &str = "2026-12-30";

/// Changes the rule must find.
const BREAKERS: &[Pair] = &[
    Pair {
        name: "a line added to a stage",
        says: "grows from 6 to 7 lines",
        base: &[(SCRIPT, BASE), (RULE, "")],
        tree: &[
            (RULE, ""),
            (
                SCRIPT,
                "stage_a() {\n    true\n    true\n}\ncheck_a() {\n    true\n}\n",
            ),
        ],
        today: DAY,
    },
    Pair {
        name: "a stage's lines turned into a check, the count of lines kept",
        says: "grows from 1 to 2 check_ functions",
        base: &[(SCRIPT, BASE), (RULE, "")],
        tree: &[
            (RULE, ""),
            (
                SCRIPT,
                "check_b() {\n    true\n}\ncheck_a() {\n    true\n}\n",
            ),
        ],
        today: DAY,
    },
];

/// Changes the rule must pass.
const PASSERS: &[Pair] = &[
    Pair {
        name: "a check ported out of the script",
        says: "",
        base: &[(SCRIPT, BASE), (RULE, "")],
        tree: &[(SCRIPT, "stage_a() {\n    true\n}\n"), (RULE, "")],
        today: DAY,
    },
    Pair {
        name: "a line of a stage changed in place",
        says: "",
        base: &[(SCRIPT, BASE), (RULE, "")],
        tree: &[
            (RULE, ""),
            (
                SCRIPT,
                "stage_a() {\n    false\n}\ncheck_a() {\n    true\n}\n",
            ),
        ],
        today: DAY,
    },
    Pair {
        name: "the script gone, its last stage ported",
        says: "",
        base: &[(SCRIPT, BASE), (RULE, "")],
        tree: &[("ci/run-all.sh", "exec cargo xtask ci \"$@\"\n")],
        today: DAY,
    },
    Pair {
        name: "a commit older than the rule grows the script",
        says: "",
        base: &[(SCRIPT, BASE)],
        tree: &[(
            SCRIPT,
            "stage_a() {\n    true\n    true\n}\ncheck_a() {\n    true\n}\n",
        )],
        today: DAY,
    },
    Pair {
        name: "a word called check_ inside a stage, no function",
        says: "",
        base: &[(SCRIPT, BASE), (RULE, "")],
        tree: &[
            (RULE, ""),
            (
                SCRIPT,
                "stage_a() {\n    check_a\n}\ncheck_a() {\n    true\n}\n",
            ),
        ],
        today: DAY,
    },
];

#[cfg(test)]
mod tests {
    use super::{BASE, RULE, SCRIPT, SHRINKS, is_check};
    use crate::change::{History, Step, check_history};
    use crate::{Day, Tree};

    /// A step named `name` whose script is `script`, written under the
    /// rule.
    fn step(name: &str, script: &str) -> Step {
        let mut tree = Tree::new();
        tree.insert(SCRIPT, script.as_bytes());
        tree.insert(RULE, b"");
        Step {
            name: name.to_owned(),
            tree,
        }
    }

    /// Verifies: REQ-CI-6202. Technique: partition -- a change whose first
    /// commit grows the script and whose second shrinks it back below the
    /// base. Oracle: specification -- the growth is found and names its
    /// commit, though the change as a whole shrinks the script.
    #[test]
    fn a_commit_that_grows_the_script_is_found_though_a_later_one_shrinks_it() {
        let base = step("the base", BASE);
        let history = History {
            start: Some(base.clone()),
            base,
            steps: vec![
                step("1111", &format!("{BASE}stage_b() {{\n    true\n}}\n")),
                step("2222", "stage_a() {\n    true\n}\n"),
            ],
            today: Day::written("2026-12-30").expect("a day"),
        };
        let judged = check_history(&[SHRINKS], &history);
        assert_eq!(judged.findings.len(), 1, "{:?}", judged.findings);
        let found = &judged.findings[0];
        assert_eq!((found.path.as_str(), found.rule), (SCRIPT, "C-LEGACY-1"));
        assert!(
            found.message.contains("grows from 6 to 9 lines") && found.message.contains("by 1111"),
            "{}",
            found.message
        );
    }

    /// Verifies: REQ-CI-6202. Technique: partition -- a change from a base
    /// below the rule: a commit that grows the script before the rule is
    /// laid, the commit that lays it, and one that grows the script after.
    /// Oracle: specification -- only the commit made under the rule is
    /// held to it.
    #[test]
    fn a_commit_made_before_the_rule_was_laid_is_not_held_to_it() {
        let older = |name: &str, script: &str| {
            let mut tree = Tree::new();
            tree.insert(SCRIPT, script.as_bytes());
            Step {
                name: name.to_owned(),
                tree,
            }
        };
        let base = older("the base", BASE);
        let grown = format!("{BASE}stage_b() {{\n    true\n}}\n");
        let history = History {
            start: Some(base.clone()),
            base,
            steps: vec![
                older("1111", &grown),
                step("2222", &grown),
                step("3333", &format!("{grown}stage_c() {{\n    true\n}}\n")),
            ],
            today: Day::written("2026-12-30").expect("a day"),
        };
        let judged = check_history(&[SHRINKS], &history);
        assert_eq!(judged.findings.len(), 1, "{:?}", judged.findings);
        assert!(
            judged.findings[0].message.contains("by 3333"),
            "{}",
            judged.findings[0].message
        );
    }

    // Requirement: a function of the script counts as a check where its
    // definition begins the line with `check_` and its name; a call, an
    // indented line or a name without letters does not (C-LEGACY-1).
    // Technique: partition of a line's forms. Oracle: the shell's grammar
    // of a function's definition as the script writes it.
    #[test]
    fn a_check_is_a_function_defined_at_the_start_of_its_line() {
        assert!(is_check("check_coverage_kept() {"));
        assert!(is_check("check_a1()"));
        assert!(!is_check("    check_a"));
        assert!(!is_check("check_() {"));
        assert!(!is_check("check_a"));
        assert!(!is_check("check-a() {"));
        assert!(!is_check("breaker_check_a() {"));
    }
}
