// SPDX-License-Identifier: Apache-2.0

//! §10: the base the bench compares with where no release is,
//! `ci/bench-base.tsv` (roadmap M15.49, docs/ci.md).
//!
//! The release tier's bench compares the candidate with the release
//! before: the commit `main` names. Where no release is -- before the
//! first, `main` naming no commit or one older than the gate itself -- the
//! list pins the base the bench compares with instead, until a release
//! passes it: one line, the commit in full, why, and the decision it rests
//! on, a tab apart; a line that is blank or begins with `#` says nothing. A
//! list of its head alone pins nothing. This module reads that form once
//! ([`pinned`], by the workspace's one reader of a table, `atomos_tsv`),
//! for its two rules and for the bench (`atomos_ci::bench::base`), and
//! says once what makes a commit one the bench can build as it was
//! released ([`builds_release_programs`]):
//!
//! - C-BENCH-2 holds the list to it over the tree a commit holds: its head
//!   declaring the form's columns (`# columns:`), a line as the form says,
//!   and no second line; and, in the lint stage's job, which reads Git's
//!   objects (`atomos_ci::rules`), the pinned commit one whose task program
//!   builds its programs by its entry point -- `cargo xtask build programs`,
//!   or `cargo xtask release programs` before the command-line standard --,
//!   as the stage builds the version before, so that a pin the stage could
//!   only skip is refused before it lands;
//! - C-BENCH-3 holds each commit of the change against the tree before it,
//!   as C-LISTS-2 holds the lists ([`crate::check_history`]): a base is
//!   pinned or moved only by the owner's grant, the line's decision a
//!   question settled on the change's base that names the list and that
//!   the list cited on no line before; the line goes freely -- taking it
//!   out once a release passes it is to be the release step's -- the list
//!   itself never, and the list stands without a grant once, as it comes
//!   in. So a later commit cannot pin a base past a slowdown it would hide.
//!
//! What they cannot see, said: whether the commit is in the candidate's
//! history, and whether `main` is a release. That needs the repository's
//! history, not the tree; the bench reads it, refuses a pin outside the
//! candidate's history, and takes a release over any pin.

use atomos_tsv::{Fields, Form, Refused};

use crate::lists::questions::questions;
use crate::lists::{self, QUESTIONS};
use crate::obsolete::Decision;
use crate::quarantine::is_commit;
use crate::{
    Case, Change, ChangeRule, Class, Compared, Finding, Pair, Reach, Reads, Rule, Set, Tree,
};

/// The id of the rule over the list's form (decision 0279).
const ID: &str = "C-BENCH-2";

/// The id of the rule over each commit of the change.
const MOVED_ID: &str = "C-BENCH-3";

/// The list.
pub const LIST: &str = "ci/bench-base.tsv";

/// The files the task program declares the entry point a release is built
/// by in, each with the words a line of it begins with where it does: what
/// a commit is read by ([`builds_release_programs`]), the first of them it
/// holds. Since the command-line standard (decision 0285) the entry point
/// is `cargo xtask build programs`, whose declaration in the tree's crate
/// gives it as its example; before, `cargo xtask help`'s text named
/// `release programs` -- in a file of its own since cut 6, in the task
/// module itself before.
pub const TASK: [(&str, &str); 3] = [
    (
        "crates/atomos-task-grammar/src/release.rs",
        "line: \"cargo xtask build programs\"",
    ),
    ("crates/atomos-ci/src/task/help.rs", "release programs "),
    ("crates/atomos-ci/src/task/mod.rs", "release programs "),
];

/// Whether `task`, a file of [`TASK`] as a commit holds it, names the
/// entry point its row gives, `entry`: a line of it beginning with those
/// words, past its indentation and the `\x20` that keeps a continued
/// string's first space -- what the bench stage asks of the version
/// before's `cargo xtask build --help`, or of `cargo xtask help` before
/// the standard, read from the commit without building it. A commit
/// without it is from before the entry point: the stage cannot build it
/// as it was released.
#[must_use]
pub fn builds_release_programs(task: &str, entry: &str) -> bool {
    task.lines().any(|line| {
        let line = line.trim_start();
        line.strip_prefix("\\x20")
            .unwrap_or(line)
            .trim_start()
            .starts_with(entry)
    })
}

/// What the rule reads.
const PLACES: &[&str] = &[LIST];

/// The list's columns, as its head declares them: the commit, why, and the
/// decision it rests on.
const PINNED: Form<3> = Form::new(["base", "why", "decision"]);

/// A line not as the form says: its number, from 1 -- 0 for the head --
/// and what is wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wrong {
    /// Its number in the file, from 1; 0 for the head.
    pub number: usize,
    /// What is wrong with it.
    pub why: String,
}

/// The base the list pins, as its form says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin<'a> {
    /// Its line in the file, from 1.
    pub number: usize,
    /// The commit, in full.
    pub base: &'a str,
    /// Why it is the base.
    pub reason: &'a str,
    /// The decision it rests on.
    pub decision: Decision,
}

/// The base the list's `text` pins, none where it holds no line, or what
/// is wrong with it: its head not declaring the form, a line not as the
/// form says, or a second line.
///
/// # Errors
///
/// [`Wrong`]: the line at fault -- 0 for the head -- and what is wrong.
pub fn pinned(text: &str) -> Result<Option<Pin<'_>>, Wrong> {
    PINNED.declared(text).map_err(|undeclared| Wrong {
        number: 0,
        why: atomos_error::said(&undeclared),
    })?;
    let mut pin = None;
    for row in PINNED.rows(text) {
        let Fields {
            line: number,
            values: [base, reason, decision],
        } = row.map_err(|Refused { line, misfit }| Wrong {
            number: line,
            why: atomos_error::said(&misfit),
        })?;
        let wrong = |why: String| Wrong { number, why };
        if pin.is_some() {
            return Err(wrong(
                "pins a second base: the bench compares with one, or with the release before"
                    .to_owned(),
            ));
        }
        if !is_commit(base) {
            return Err(wrong(format!(
                "{base} is no commit named in full, 40 hexadecimal digits in lower case"
            )));
        }
        let Some(decision) = Decision::of(decision) else {
            return Err(wrong(format!(
                "{decision} is no decision's id: a settled question, Q-<n>, or one the \
                 coordinator registered, D-<YYYYMMDD>-<HHMM>"
            )));
        };
        pin = Some(Pin {
            number,
            base,
            reason,
            decision,
        });
    }
    Ok(pin)
}

/// The rule.
pub(crate) const RULE: Rule = Rule {
    id: ID,
    paragraph: "§10",
    holds: "where no release is, the base the bench compares with is the one line of \
            ci/bench-base.tsv as its head says: the commit in full, why, and the decision; the \
            lint stage's job holds the commit to one whose task program names its entry point, \
            cargo xtask build programs or, before the command-line standard, release programs",
    // A table held to its form.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: PLACES,
    reads: Reads::Text,
    check,
    breakers: BREAKERS,
    passers: PASSERS,
};

/// Every place in `tree` that breaks the rule.
fn check(tree: &Tree) -> Vec<Finding> {
    let found = |line: usize, message: String| Finding {
        path: LIST.to_owned(),
        line,
        column: 0,
        rule: ID,
        message,
    };
    // A tree without the list pins nothing, and breaks nothing: the CI's
    // run says a rule that read no file of the index (`atomos_ci::rules`),
    // as for every rule.
    let Some(list) = tree.file(LIST) else {
        return Vec::new();
    };
    let Ok(list) = std::str::from_utf8(list) else {
        return vec![found(0, "is no UTF-8 text".to_owned())];
    };
    match pinned(list) {
        Ok(_) => Vec::new(),
        Err(wrong) => vec![found(wrong.number, wrong.why)],
    }
}

/// The rule over each commit of the change against the tree before it.
pub(crate) const MOVED: ChangeRule = ChangeRule {
    id: MOVED_ID,
    paragraph: "\u{a7}10",
    holds: "commit by commit, the base ci/bench-base.tsv pins is pinned or moved only by the \
            owner's grant: its decision a question settled on the change's base that names the \
            list and that the list cited on no line before; its line goes freely, the list \
            never, and the list stands without a grant once, as it comes in",
    // Like the lists' rule over the change (C-LISTS-2): what the change
    // may do to a list, held to the owner's grants.
    class: Class::Budget,
    places: &["ci/", QUESTIONS],
    compared: Some(Compared {
        subject: LIST,
        // Every list of `ci/`: the pin is one of them, compared from the
        // first list of `ci/` on, as the lists' rule compares them; a tree
        // that declares lists and not this one pins none.
        places: &["ci/"],
        present: lists::declares,
        reads,
        introduced: lists::INTRODUCED,
        grown: moved,
    }),
    held: None,
    breakers: MOVED_BREAKERS,
    passers: MOVED_PASSERS,
};

/// Whether the file at `path` of `tree` reads as the rule reads it: the
/// list as its form says, every other file of `ci/` as it is.
fn reads(tree: &Tree, path: &str) -> bool {
    tree.file(path)
        .is_some_and(|bytes| path != LIST || read(bytes).is_some_and(|pin| pin.is_ok()))
}

/// What the list's `bytes` pin, where they are text.
fn read(bytes: &[u8]) -> Option<Result<Option<Pin<'_>>, Wrong>> {
    std::str::from_utf8(bytes).ok().map(pinned)
}

/// Every place of the step `change` that breaks [`MOVED`] against the tree
/// before it: a pin written or changed without the owner's grant, and the
/// list taken out. A list the tree before has not comes in, and stands; a
/// list the step leaves unread is the form's rule's to find (C-BENCH-2),
/// and one the tree before holds unread -- where the change's base holds
/// none that reads -- pins none.
fn moved(change: &Change<'_>) -> Vec<Finding> {
    let found = |line: usize, message: String| Finding {
        path: LIST.to_owned(),
        line,
        column: 0,
        rule: MOVED_ID,
        message,
    };
    let (Some(before), after) = (change.before.file(LIST), change.tree.file(LIST)) else {
        return Vec::new();
    };
    let Some(after) = after else {
        return vec![found(
            0,
            "is taken out, and with it the head that says what a pin is: the release step \
             takes out the line alone"
                .to_owned(),
        )];
    };
    let Some(Ok(Some(now))) = read(after) else {
        return Vec::new();
    };
    let was = read(before).and_then(Result::ok).flatten();
    if was.as_ref().is_some_and(|was| {
        (was.base, was.reason, &was.decision) == (now.base, now.reason, &now.decision)
    }) || granted(change, &now.decision)
    {
        return Vec::new();
    }
    let before = was.map_or_else(
        || "pins none".to_owned(),
        |was| format!("pins {} by {}", was.base, was.decision.id()),
    );
    vec![found(
        now.number,
        format!(
            "pins {} by {} where the list before {before}: a base is pinned or moved only by \
             the owner's grant in its decision column -- Q-<n>, a question settled on the \
             change's base that names {LIST} and that the list cited on no line before; the \
             release step takes the line out alone",
            now.base,
            now.decision.id()
        ),
    )]
}

/// Whether `decision` is the owner's grant for the step `change`: a
/// question settled in the change's base -- never one the change writes --
/// that names the list, and that the list cited on no line of the base or
/// of a tree of the change before the step, a grant given for the pin it
/// comes with.
fn granted(change: &Change<'_>, decision: &Decision) -> bool {
    let Decision::Question(id) = decision else {
        return false;
    };
    let cited = change.earlier.iter().any(|tree| {
        tree.file(LIST)
            .and_then(read)
            .and_then(Result::ok)
            .flatten()
            .is_some_and(|pin| pin.decision == *decision)
    });
    !cited
        && change.grants.file(QUESTIONS).is_some_and(|text| {
            questions(&String::from_utf8_lossy(text))
                .get(id)
                .is_some_and(|question| !question.open && question.text.contains(LIST))
        })
}

/// The list's head.
const HEAD: &str = "# The base.\n# kind: data\n# columns:\tbase\twhy\tdecision\n";

/// The breakers.
const BREAKERS: &[Case] = &[
    Case {
        name: "a pin naming no commit",
        files: &[(
            LIST,
            "# kind: data\n# columns:\tbase\twhy\tdecision\n\
             main\tno release yet\tD-20261228-0320-5\n",
        )],
        links: &[],
    },
    Case {
        name: "a pin without its reason",
        files: &[(
            LIST,
            "# kind: data\n# columns:\tbase\twhy\tdecision\n\
             0123456789abcdef0123456789abcdef01234567\t\tD-20261228-0320-5\n",
        )],
        links: &[],
    },
    Case {
        name: "a pin resting on no decision",
        files: &[(
            LIST,
            "# kind: data\n# columns:\tbase\twhy\tdecision\n\
             0123456789abcdef0123456789abcdef01234567\tno release yet\tthe coordinator\n",
        )],
        links: &[],
    },
    Case {
        name: "two bases pinned",
        files: &[(
            LIST,
            "# kind: data\n# columns:\tbase\twhy\tdecision\n\
             0123456789abcdef0123456789abcdef01234567\tno release yet\tD-20261228-0320-5\n\
             89abcdef0123456789abcdef0123456789abcdef\tnone yet either\tD-20261228-0320-5\n",
        )],
        links: &[],
    },
    Case {
        name: "a list whose head declares other columns",
        files: &[(
            LIST,
            "# kind: data\n# columns:\tbase\tdecision\twhy\n\
             0123456789abcdef0123456789abcdef01234567\tD-20261228-0320-5\tno release yet\n",
        )],
        links: &[],
    },
];

/// The passers.
const PASSERS: &[Case] = &[
    Case {
        name: "no list: nothing pinned, and the CI says a rule that read no file",
        files: &[],
        links: &[],
    },
    Case {
        name: "a list of its head alone: a release is the base",
        files: &[(LIST, HEAD)],
        links: &[],
    },
    Case {
        name: "a base pinned, with why and the decision",
        files: &[(
            LIST,
            "# The base.\n# kind: data\n# columns:\tbase\twhy\tdecision\n\
             0123456789abcdef0123456789abcdef01234567\tno release yet\tD-20261228-0320-5\n",
        )],
        links: &[],
    },
];

/// The owner's questions of the changes below: one settled that names the
/// list, one open that names it, and one settled that names another list.
const MOVED_QUESTIONS: (&str, &str) = (
    QUESTIONS,
    "| ID | Answer |\n|---|---|\n| Q-1 | the bench's base, `ci/bench-base.tsv`, moves |\n\
     | Q-2 | **Open -- a base for `ci/bench-base.tsv`** |\n| Q-3 | granted for `ci/a.tsv` |\n",
);

/// The list pinning one base, by a registered decision.
const PINNED_A: (&str, &str) = (
    LIST,
    "# kind: data\n# columns:\tbase\twhy\tdecision\n\
     0123456789abcdef0123456789abcdef01234567\tno release yet\tD-20261228-0320-5\n",
);

/// Another list of `ci/`, declared: what a tree without the bench's list
/// holds where it pins none.
const OTHER_LIST: (&str, &str) = ("ci/a.tsv", "# kind: data\n# columns:\tname\twhy\n");

/// The changes that break [`MOVED`].
const MOVED_BREAKERS: &[Pair] = &[
    Pair {
        name: "a pin moved by hand to another commit",
        says: "where the list before pins 0123456789abcdef0123456789abcdef01234567 by \
               D-20261228-0320-5: a base is pinned or moved only by the owner's grant",
        base: &[MOVED_QUESTIONS, PINNED_A],
        tree: &[
            MOVED_QUESTIONS,
            (
                LIST,
                "# kind: data\n# columns:\tbase\twhy\tdecision\n\
                 89abcdef0123456789abcdef0123456789abcdef\tquicker\tD-20261228-0320-5\n",
            ),
        ],
        today: "2026-12-28",
    },
    Pair {
        name: "a pin written into a list of its head alone",
        says: "where the list before pins none: a base is pinned or moved only by the owner's \
               grant",
        base: &[MOVED_QUESTIONS, (LIST, HEAD)],
        tree: &[MOVED_QUESTIONS, PINNED_A],
        today: "2026-12-28",
    },
    Pair {
        name: "a pin's reason rewritten, its commit kept",
        says: "a base is pinned or moved only by the owner's grant",
        base: &[MOVED_QUESTIONS, PINNED_A],
        tree: &[
            MOVED_QUESTIONS,
            (
                LIST,
                "# kind: data\n# columns:\tbase\twhy\tdecision\n\
                 0123456789abcdef0123456789abcdef01234567\tother\tD-20261228-0320-5\n",
            ),
        ],
        today: "2026-12-28",
    },
    Pair {
        name: "a pin moved by a question still open",
        says: "pins 89abcdef0123456789abcdef0123456789abcdef by Q-2 where",
        base: &[MOVED_QUESTIONS, PINNED_A],
        tree: &[
            MOVED_QUESTIONS,
            (
                LIST,
                "# kind: data\n# columns:\tbase\twhy\tdecision\n\
                 89abcdef0123456789abcdef0123456789abcdef\tquicker\tQ-2\n",
            ),
        ],
        today: "2026-12-28",
    },
    Pair {
        name: "a pin moved by a question that names another list",
        says: "pins 89abcdef0123456789abcdef0123456789abcdef by Q-3 where",
        base: &[MOVED_QUESTIONS, PINNED_A],
        tree: &[
            MOVED_QUESTIONS,
            (
                LIST,
                "# kind: data\n# columns:\tbase\twhy\tdecision\n\
                 89abcdef0123456789abcdef0123456789abcdef\tquicker\tQ-3\n",
            ),
        ],
        today: "2026-12-28",
    },
    Pair {
        name: "a pin moved by a question the change settles itself",
        says: "pins 89abcdef0123456789abcdef0123456789abcdef by Q-9 where",
        base: &[MOVED_QUESTIONS, PINNED_A],
        tree: &[
            (
                QUESTIONS,
                "| ID | Answer |\n|---|---|\n| Q-9 | `ci/bench-base.tsv` moves, by the change |\n",
            ),
            (
                LIST,
                "# kind: data\n# columns:\tbase\twhy\tdecision\n\
                 89abcdef0123456789abcdef0123456789abcdef\tquicker\tQ-9\n",
            ),
        ],
        today: "2026-12-28",
    },
    Pair {
        name: "a pin moved again by the grant the list already cites",
        says: "pins 89abcdef0123456789abcdef0123456789abcdef by Q-1 where the list before pins \
               0123456789abcdef0123456789abcdef01234567 by Q-1",
        base: &[
            MOVED_QUESTIONS,
            (
                LIST,
                "# kind: data\n# columns:\tbase\twhy\tdecision\n\
                 0123456789abcdef0123456789abcdef01234567\tno release yet\tQ-1\n",
            ),
        ],
        tree: &[
            MOVED_QUESTIONS,
            (
                LIST,
                "# kind: data\n# columns:\tbase\twhy\tdecision\n\
                 89abcdef0123456789abcdef0123456789abcdef\tquicker\tQ-1\n",
            ),
        ],
        today: "2026-12-28",
    },
    Pair {
        name: "the list taken out",
        says: "is taken out, and with it the head that says what a pin is",
        base: &[MOVED_QUESTIONS, OTHER_LIST, PINNED_A],
        tree: &[MOVED_QUESTIONS, OTHER_LIST],
        today: "2026-12-28",
    },
];

/// The changes that keep [`MOVED`].
const MOVED_PASSERS: &[Pair] = &[
    Pair {
        name: "the line taken out by the release step, the head kept",
        says: "",
        base: &[MOVED_QUESTIONS, PINNED_A],
        tree: &[MOVED_QUESTIONS, (LIST, HEAD)],
        today: "2026-12-28",
    },
    Pair {
        name: "the list as it comes in, pinning a base",
        says: "",
        base: &[MOVED_QUESTIONS, OTHER_LIST],
        tree: &[MOVED_QUESTIONS, OTHER_LIST, PINNED_A],
        today: "2026-12-28",
    },
    Pair {
        name: "a pin moved by the owner's grant, settled on the base and naming the list",
        says: "",
        base: &[MOVED_QUESTIONS, PINNED_A],
        tree: &[
            MOVED_QUESTIONS,
            (
                LIST,
                "# kind: data\n# columns:\tbase\twhy\tdecision\n\
                 89abcdef0123456789abcdef0123456789abcdef\tquicker\tQ-1\n",
            ),
        ],
        today: "2026-12-28",
    },
    Pair {
        name: "the head reworded, the pin's line kept",
        says: "",
        base: &[MOVED_QUESTIONS, PINNED_A],
        tree: &[
            MOVED_QUESTIONS,
            (
                LIST,
                "# The bench's base, said anew.\n# kind: data\n\
                 # columns:\tbase\twhy\tdecision\n\
                 0123456789abcdef0123456789abcdef01234567\tno release yet\tD-20261228-0320-5\n",
            ),
        ],
        today: "2026-12-28",
    },
];

#[cfg(test)]
mod tests {
    use super::{
        HEAD, LIST, MOVED, MOVED_QUESTIONS, OTHER_LIST, PINNED_A, Pin, TASK, Tree, Wrong,
        builds_release_programs, check, pinned,
    };
    use crate::obsolete::Decision;
    use crate::{Day, History, Step, check_history};

    /// A commit named in full.
    const BASE: &str = "0123456789abcdef0123456789abcdef01234567";

    /// Verifies: REQ-CI-6117. Technique: partition, boundary. Oracle: specification.
    ///
    /// The classes of each column, one wrong at a time, and the boundaries
    /// of the commit (40 hexadecimal digits in lower case; 39, upper case, a
    /// name) and of the count of lines (none, one, two), held to the list's
    /// head -- three columns, a commit in full, why, the decision --
    /// each refusal naming its line and its fault.
    #[test]
    fn one_base_as_the_form_says_is_read_and_anything_else_is_refused_at_its_line() {
        assert_eq!(pinned(HEAD), Ok(None));
        let good = [BASE, "no release yet", "D-20261228-0320-5"];
        let text = format!("{HEAD}\n{}\n", good.join("\t"));
        assert_eq!(
            pinned(&text),
            Ok(Some(Pin {
                number: 5,
                base: BASE,
                reason: "no release yet",
                decision: Decision::Registered("D-20261228-0320-5".to_owned()),
            }))
        );
        let question = format!("{HEAD}{BASE}\twhy\tQ-322\n");
        assert_eq!(
            pinned(&question).map(|pin| pin.map(|pin| pin.decision)),
            Ok(Some(Decision::Question("Q-322".to_owned())))
        );
        let with = |at: usize, value: &str| {
            let mut fields = good;
            fields[at] = value;
            fields.join("\t")
        };
        let upper = BASE.to_uppercase();
        for (line, fault) in [
            (
                with(0, "main"),
                "main is no commit named in full, 40 hexadecimal digits in lower case".to_owned(),
            ),
            (
                with(0, &BASE[..39]),
                format!(
                    "{} is no commit named in full, 40 hexadecimal digits in lower case",
                    &BASE[..39]
                ),
            ),
            (
                with(0, &upper),
                format!("{upper} is no commit named in full, 40 hexadecimal digits in lower case"),
            ),
            (
                with(1, " "),
                "has the column `why` empty: every row writes every column".to_owned(),
            ),
            (
                with(2, "decision 0059"),
                "decision 0059 is no decision's id: a settled question, Q-<n>, or one the \
                 coordinator registered, D-<YYYYMMDD>-<HHMM>"
                    .to_owned(),
            ),
            (
                format!("{BASE}\tD-20261228-0320-5"),
                "has no column `decision`: write it, a tab before it".to_owned(),
            ),
            (
                format!("{}\tmore", good.join("\t")),
                "has more columns than its 3, from `more` on".to_owned(),
            ),
        ] {
            assert_eq!(
                pinned(&format!("{HEAD}{line}\n")),
                Err(Wrong {
                    number: 4,
                    why: fault
                }),
                "{line}"
            );
        }
        let twice = format!("{HEAD}{}\n{}\n", good.join("\t"), good.join("\t"));
        assert_eq!(
            pinned(&twice),
            Err(Wrong {
                number: 5,
                why: "pins a second base: the bench compares with one, or with the release \
                      before"
                    .to_owned()
            })
        );
    }

    /// Verifies: REQ-CI-6117. Technique: partition. Oracle: specification.
    ///
    /// The list's head -- the columns the form reads, other columns, none
    /// declared -- held to CONTRIBUTING §10's `# columns:` and the head the
    /// list's own comment states: base, why, decision.
    #[test]
    fn the_list_s_head_declares_the_form_its_line_is_read_by() {
        let line = format!("{BASE}\twhy\tD-20261228-0320-5\n");
        let found = |head: &str| {
            let mut tree = Tree::new();
            tree.insert(LIST, format!("{head}{line}").into_bytes());
            check(&tree)
                .into_iter()
                .map(|finding| (finding.path, finding.line, finding.message))
                .collect::<Vec<_>>()
        };
        assert_eq!(found(HEAD), []);
        assert_eq!(
            found("# kind: data\n# columns:\tbase\twhy\n"),
            [(
                LIST.to_owned(),
                0,
                "declares the columns `base why`, where its reader reads `base why decision`"
                    .to_owned()
            )]
        );
        let undeclared = found("# head\n");
        assert_eq!(undeclared.len(), 1);
        assert_eq!((undeclared[0].0.as_str(), undeclared[0].1), (LIST, 0));
        assert!(
            undeclared[0].2.starts_with("line 0 declares no kind"),
            "{undeclared:?}"
        );
    }

    /// Verifies: REQ-CI-6117. Technique: fault-injection. Oracle: specification.
    ///
    /// Bytes that are no UTF-8, and a tree without the list: the rule fails
    /// closed, at the file as a whole; a tree without it pins nothing and
    /// breaks nothing, the CI saying a rule that read no file.
    #[test]
    fn a_list_that_is_no_text_is_found_whole() {
        let mut tree = Tree::new();
        assert_eq!(check(&tree), []);
        tree.insert(LIST, b"\xff\xfe".to_vec());
        let found = check(&tree);
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].path.as_str(), found[0].line), (LIST, 0));
        assert_eq!(found[0].message, "is no UTF-8 text");
    }

    /// Verifies: REQ-CI-6117. Technique: partition. Oracle: specification.
    ///
    /// The help's lines as a task program's file writes them before the
    /// command-line standard: the entry point on a continued string's line,
    /// after its `\x20`, and alone; the commands of a task program from
    /// before it; the entry point named in a doc comment or a sentence
    /// alone, and another command whose name begins alike. And the tree's
    /// declaration since: the example of `build programs` alone, not another
    /// of its examples, its doc comment or a command whose name begins
    /// alike. Only a line that begins with the entry point of its file's row
    /// is one the stage's help would print.
    #[test]
    fn a_commit_builds_its_programs_by_the_entry_point_only_where_its_help_names_it() {
        let [(_, grammar), (_, help), (_, before)] = TASK;
        assert_eq!(help, before);
        for named in [
            "    \\x20 release programs [--measured] [--target-dir <directory>]\\n\\\n",
            "  release programs [--tested]\n",
        ] {
            assert!(builds_release_programs(named, help), "{named}");
            assert!(!builds_release_programs(named, grammar), "{named}");
        }
        for unnamed in [
            "    \\x20 release build|compare|request|sign ...\\n\\\n",
            "//! - `cargo xtask release programs [--measured]` -- the release's programs\n",
            "the release programs are built by it\n",
            "    \\x20 release programsets\\n\\\n",
            "",
        ] {
            assert!(!builds_release_programs(unnamed, help), "{unnamed}");
        }
        assert!(builds_release_programs(
            "            line: \"cargo xtask build programs\",\n",
            grammar
        ));
        for unnamed in [
            "            line: \"cargo xtask build programs --unchanged\",\n",
            "/// `build programs`: every program a release carries, built the one way.\n",
            "            line: \"cargo xtask build programsets\",\n",
        ] {
            assert!(!builds_release_programs(unnamed, grammar), "{unnamed}");
        }
    }

    /// A tree of `files`, the owner's questions of the cases beside them.
    fn tree(files: &[(&str, &[u8])]) -> Tree {
        let mut tree = Tree::new();
        tree.insert(MOVED_QUESTIONS.0, MOVED_QUESTIONS.1.as_bytes());
        for (path, bytes) in files {
            tree.insert(*path, *bytes);
        }
        tree
    }

    /// The list pinning `base` by `decision`.
    fn pin(base: &str, decision: &str) -> Vec<u8> {
        format!("{HEAD}{base}\tno release yet\t{decision}\n").into_bytes()
    }

    /// What the rule over the change finds of the change from `base` by
    /// `steps`, each step by its name: each finding's line and message,
    /// every one at the list and of this rule.
    fn found(base: Tree, steps: Vec<(&str, Tree)>) -> Vec<(usize, String)> {
        let base = Step {
            name: "the base".to_owned(),
            tree: base,
        };
        let history = History {
            start: Some(base.clone()),
            base,
            steps: steps
                .into_iter()
                .map(|(name, tree)| Step {
                    name: name.to_owned(),
                    tree,
                })
                .collect(),
            today: Day::written("2026-12-28").expect("a day"),
            based: std::collections::BTreeSet::new(),
            paths: None,
        };
        check_history(&[MOVED], &history)
            .findings
            .into_iter()
            .map(|finding| {
                assert_eq!((finding.path.as_str(), finding.rule), (LIST, "C-BENCH-3"));
                (finding.line, finding.message)
            })
            .collect()
    }

    /// The commit the cases pin first, and the one a hand moves it to.
    const A: &str = "0123456789abcdef0123456789abcdef01234567";
    const B: &str = "89abcdef0123456789abcdef0123456789abcdef";

    /// Verifies: REQ-CI-6122. Technique: state-transition. Oracle: specification.
    ///
    /// The list over a change of several commits -- in, moved, its line out
    /// and back, unread between -- each commit against the tree before it
    /// and the change as a whole against its base, held to CONTRIBUTING
    /// §10's rules over a change: the list comes in once without a grant, a
    /// pin is written or moved only by a grant the base settles and the list
    /// has not cited -- spent once an earlier commit cited it -- and a list
    /// the tree before holds unread is compared as the base holds it.
    #[test]
    fn a_pin_moves_commit_by_commit_only_by_a_grant_given_for_it() {
        let other = || (OTHER_LIST.0, OTHER_LIST.1.as_bytes());
        // In, then moved by hand in the next commit: the commit that moved
        // it is found, the list's coming in is not.
        let pinned_a = pin(A, "D-20261228-0320-5");
        let pinned_b = pin(B, "D-20261228-0320-5");
        let moved = found(
            tree(&[other()]),
            vec![
                ("in", tree(&[other(), (LIST, &pinned_a)])),
                ("moved", tree(&[other(), (LIST, &pinned_b)])),
            ],
        );
        assert_eq!(moved.len(), 1, "{moved:?}");
        assert_eq!(moved[0].0, 4);
        assert!(
            moved[0].1.starts_with(&format!(
                "pins {B} by D-20261228-0320-5 where the list before pins {A} by \
                 D-20261228-0320-5: a base is pinned or moved only by the owner's grant"
            )) && moved[0].1.ends_with("-- by moved, against in"),
            "{moved:?}"
        );
        // Moved by the grant, its line taken out, and written again by the
        // same grant: spent by the commit that cited it first. The change
        // as a whole, the grant uncited on its base, stands.
        let granted_b = pin(B, "Q-1");
        let spent = found(
            tree(&[(LIST, &pinned_a)]),
            vec![
                ("granted", tree(&[(LIST, &granted_b)])),
                ("out", tree(&[(LIST, HEAD.as_bytes())])),
                ("again", tree(&[(LIST, &granted_b)])),
            ],
        );
        assert_eq!(spent.len(), 1, "{spent:?}");
        assert!(
            spent[0]
                .1
                .starts_with(&format!("pins {B} by Q-1 where the list before pins none:"))
                && spent[0].1.ends_with("-- by again, against out"),
            "{spent:?}"
        );
        // Unread by one commit, moved by the next: compared as the base
        // holds it. The unread list itself is the form's rule's.
        let unread = found(
            tree(&[(LIST, &pinned_a)]),
            vec![
                ("broken", tree(&[(LIST, b"\xff")])),
                ("mended", tree(&[(LIST, &pinned_b)])),
            ],
        );
        assert_eq!(unread.len(), 1, "{unread:?}");
        assert!(
            unread[0]
                .1
                .contains(&format!("where the list before pins {A} by"))
                && unread[0].1.ends_with("-- by mended, against broken"),
            "{unread:?}"
        );
        // A list come in unread, then read with a pin: the pin is written
        // against none; the change as a whole is the list's coming in.
        let undeclared = found(
            tree(&[other()]),
            vec![
                ("in unread", tree(&[other(), (LIST, b"# no head\n")])),
                ("pinned", tree(&[other(), (LIST, &pinned_a)])),
            ],
        );
        assert_eq!(undeclared.len(), 1, "{undeclared:?}");
        assert!(
            undeclared[0].1.contains("where the list before pins none:"),
            "{undeclared:?}"
        );
        // A tree without the list on either side, and a step that keeps
        // the pin: nothing.
        assert_eq!(
            found(
                tree(&[other()]),
                vec![("other", tree(&[(OTHER_LIST.0, b"# kind: data\n")]))]
            ),
            []
        );
        assert_eq!(
            found(
                tree(&[(LIST, PINNED_A.1.as_bytes())]),
                vec![("kept", tree(&[(LIST, &pinned_a)]))]
            ),
            []
        );
    }
}
