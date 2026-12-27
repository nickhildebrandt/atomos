// SPDX-License-Identifier: Apache-2.0

//! Each release's sizes, kept, and a program's growth against the last
//! release judged (the coordinator's ruling of 2026-12-27, option (b) of
//! the review; the brief's "recorded per release build and judged as the
//! bench judges").
//!
//! The record is the machine's, beside the times its runs took
//! ([`crate::history`]: `$XDG_STATE_HOME/atomos-ci/<machine>/`, which
//! outlives the eviction that empties a build directory): [`RECORD`], a
//! line a program of a release-tier run that passed -- when, the tree it
//! built (its name, [`crate::repository::tree_name`]), the program, its
//! bytes. The last release is the newest tree recorded other than the one
//! judged: the release tier is the stage that makes a release, and its
//! runs on one tree are one release however often they ran.
//!
//! A release build is repeatable bit for bit (D-20261224-0010), so a size
//! has no noise: any growth against the last release is a finding, with
//! both sizes, unless [`ACCEPTED`] admits it -- the bench's form
//! (`atomos_conformance::accepted`, its one reader): the program, the
//! factor of the last release's size it may reach, the tree of the last
//! release the line is written against, why, and the roadmap row. A line
//! holds for that release alone; once another is recorded it is spent,
//! and the job fails until it is taken out. The program's budget
//! (`size_budget`) stays its ceiling.

use std::collections::BTreeMap;

/// The record, in the machine's history directory.
pub const RECORD: &str = "sizes.tsv";

/// The growths accepted, in the repository.
pub const ACCEPTED: &str = "ci/size-accepted.tsv";

/// One line of the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    /// When, in seconds since the epoch.
    pub when: u64,
    /// The tree, by its name.
    pub tree: String,
    /// The program.
    pub program: String,
    /// Its size, in bytes.
    pub bytes: u64,
}

impl Recorded {
    /// The line it is written as, its newline after it.
    #[must_use]
    pub fn line(&self) -> String {
        format!(
            "{}\t{}\t{}\t{}\n",
            self.when, self.tree, self.program, self.bytes
        )
    }
}

/// A line of the record out of its form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line} is no `<when>\\t<tree>\\t<program>\\t<bytes>`")]
pub struct Malformed {
    /// The line, counted from one.
    pub line: usize,
}

/// The record `text` holds, a line each, in its order; an empty line says
/// nothing.
///
/// # Errors
///
/// [`Malformed`]: a line of other than four fields, a time or a size that
/// is no whole number, a tree or program named by nothing or by a space.
pub fn read(text: &str) -> Result<Vec<Recorded>, Malformed> {
    let mut out = Vec::new();
    for (index, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let refused = Malformed { line: index + 1 };
        let fields: Vec<&str> = line.split('\t').collect();
        let [when, tree, program, bytes] = fields[..] else {
            return Err(refused);
        };
        let named = |name: &str| !name.is_empty() && !name.contains(char::is_whitespace);
        let number = |text: &str| {
            text.bytes()
                .all(|byte| byte.is_ascii_digit())
                .then(|| text.parse::<u64>().ok())
                .flatten()
        };
        let (Some(when), Some(bytes)) = (number(when), number(bytes)) else {
            return Err(refused);
        };
        if !named(tree) || !named(program) {
            return Err(refused);
        }
        out.push(Recorded {
            when,
            tree: tree.to_owned(),
            program: program.to_owned(),
            bytes,
        });
    }
    Ok(out)
}

/// The last release `record` holds against the tree `judged`: the tree of
/// its newest line naming another, and each program's size of it, the
/// newest line of each; none where it holds no other tree.
#[must_use]
pub fn last_release(record: &[Recorded], judged: &str) -> Option<(String, BTreeMap<String, u64>)> {
    let tree = record
        .iter()
        .rev()
        .find(|line| line.tree != judged)?
        .tree
        .clone();
    let sizes = record
        .iter()
        .filter(|line| line.tree == tree)
        .map(|line| (line.program.clone(), line.bytes))
        .collect();
    Some((tree, sizes))
}

/// What the accepted growths' lines name first.
pub const PROGRAMS_NAMED: &str = "program a release ships (the one table of programs)";

/// One accepted growth.
#[derive(Debug, Clone, PartialEq)]
pub struct Accepted {
    /// The program.
    pub program: String,
    /// The factor of the last release's size it may reach: above 1.
    pub factor: f64,
    /// The tree of the last release it is written against.
    pub base: String,
}

/// Why the accepted growths are refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// A line not as the list's head says.
    #[error("{ACCEPTED}:{line}: {why}")]
    Line {
        /// The line, counted from one.
        line: usize,
        /// What is wrong with it.
        why: String,
    },
    /// A line written against a release that is not the last.
    #[error(
        "{ACCEPTED}:{line} accepts a growth against {written}, and the last release is now \
         {base}: it was for that release alone, and is spent -- take it out"
    )]
    Spent {
        /// The line, counted from one.
        line: usize,
        /// The tree it is written against.
        written: String,
        /// The last release's tree.
        base: String,
    },
}

/// The growths `text`, [`ACCEPTED`]'s own, admits against the last release
/// `base`, read as the bench's list is (`atomos_conformance::accepted`):
/// each a program `known` names; none against no release.
///
/// # Errors
///
/// [`Refused`]: a line not as the form says, or one written against
/// another release than `base`.
pub fn accepted(
    text: &str,
    known: &dyn Fn(&str) -> bool,
    base: Option<&str>,
) -> Result<Vec<Accepted>, Refused> {
    let mut out = Vec::new();
    for line in atomos_conformance::accepted::lines(text, known, PROGRAMS_NAMED) {
        let line = line.map_err(|wrong| Refused::Line {
            line: wrong.number,
            why: wrong.why,
        })?;
        if base.is_none_or(|base| !line.base.eq_ignore_ascii_case(base)) {
            return Err(Refused::Spent {
                line: line.number,
                written: line.base.to_owned(),
                base: base.unwrap_or("none, nothing recorded").to_owned(),
            });
        }
        out.push(Accepted {
            program: line.scenario.to_owned(),
            factor: line.factor,
            base: line.base.to_owned(),
        });
    }
    Ok(out)
}

/// A program's growth against the last release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grown {
    /// The program.
    pub program: String,
    /// Its size now, in bytes.
    pub bytes: u64,
    /// Its size in the last release.
    pub before: u64,
    /// The last release's tree.
    pub base: String,
}

impl std::fmt::Display for Grown {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} is {} bytes, {} more than the {} it was in the last release (tree {}), and \
             {ACCEPTED} accepts no such growth",
            self.program,
            self.bytes,
            self.bytes.saturating_sub(self.before),
            self.before,
            self.base
        )
    }
}

/// Whether `program`, `bytes` large, grew against the last release `base`
/// that held it `before` large beyond what `accepted` admits: any byte
/// more is growth, and a line accepts up to its factor of `before`.
#[must_use]
pub fn grown(
    program: &str,
    bytes: u64,
    before: u64,
    base: &str,
    accepted: &[Accepted],
) -> Option<Grown> {
    #[expect(
        clippy::cast_precision_loss,
        reason = "a program's size is far below 2^52 bytes, where f64 holds every whole number"
    )]
    let admitted = accepted
        .iter()
        .find(|line| line.program == program)
        .is_some_and(|line| bytes as f64 <= before as f64 * line.factor);
    (bytes > before && !admitted).then(|| Grown {
        program: program.to_owned(),
        bytes,
        before,
        base: base.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, prop_assert_eq, proptest};

    use super::{
        ACCEPTED, Accepted, Grown, Malformed, Recorded, Refused, accepted, grown, last_release,
        read,
    };

    const TREE_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const TREE_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    /// Verifies: REQ-CI-6095. Technique: equivalence partitioning -- a
    /// line, an empty one, too few fields, a time or size no number, a
    /// tree with a space. Oracle: the record's form, as [`Recorded::line`]
    /// writes it.
    #[test]
    fn the_record_is_read_line_by_line_and_refused_out_of_its_form() {
        let line = Recorded {
            when: 7,
            tree: TREE_A.to_owned(),
            program: "atomos".to_owned(),
            bytes: 1024,
        };
        assert_eq!(read(&format!("{}\n", line.line())), Ok(vec![line]));
        for (wrong, at) in [
            ("1\ta\tb\n", 1),
            ("x\ta\tb\t1\n", 1),
            ("1\ta\tb\t-1\n", 1),
            ("\n1\ta b\tc\t1\n", 2),
            ("1\ta\t\t1\n", 1),
        ] {
            assert_eq!(read(wrong), Err(Malformed { line: at }), "{wrong:?}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CI-6095. Technique: property. Oracle: invariant --
        /// a record written is read back as itself.
        #[test]
        fn a_record_written_is_read_as_itself(
            lines in proptest::collection::vec(
                (any::<u64>(), "[0-9a-f]{40}", "[a-z][a-z-]{0,20}", any::<u64>()),
                0..8,
            ),
        ) {
            let record: Vec<Recorded> = lines
                .into_iter()
                .map(|(when, tree, program, bytes)| Recorded { when, tree, program, bytes })
                .collect();
            let text: String = record.iter().map(Recorded::line).collect();
            prop_assert_eq!(read(&text), Ok(record));
        }
    }

    /// Verifies: REQ-CI-6095. Technique: state transition -- nothing
    /// recorded, the judged tree alone, a release before it, the judged tree
    /// recorded again after. Oracle: the module's rule -- the last release
    /// is the newest tree recorded other than the one judged.
    #[test]
    fn the_last_release_is_the_newest_other_tree_recorded() {
        let at = |when, tree: &str, program: &str, bytes| Recorded {
            when,
            tree: tree.to_owned(),
            program: program.to_owned(),
            bytes,
        };
        assert_eq!(last_release(&[], TREE_B), None);
        assert_eq!(last_release(&[at(1, TREE_B, "atomos", 9)], TREE_B), None);
        let record = [
            at(1, TREE_A, "atomos", 9),
            at(1, TREE_A, "atomos-time", 5),
            at(2, TREE_B, "atomos", 12),
            at(3, TREE_A, "atomos", 10),
        ];
        let (tree, sizes) = last_release(&record, TREE_B).expect("a release");
        assert_eq!(tree, TREE_A);
        assert_eq!(sizes.get("atomos"), Some(&10));
        assert_eq!(sizes.get("atomos-time"), Some(&5));
        let (tree, sizes) = last_release(&record, "c").expect("a release");
        assert_eq!((tree.as_str(), sizes.get("atomos")), (TREE_A, Some(&10)));
    }

    /// Verifies: REQ-CI-6095. Technique: boundary values -- smaller, the
    /// same, one byte more; accepted up to its factor and one byte past
    /// it; accepted for another program. Oracle: the module's rule -- any
    /// growth is a finding, with both sizes, unless a line admits it.
    #[test]
    fn any_growth_against_the_last_release_is_refused_unless_accepted() {
        let none: [Accepted; 0] = [];
        assert_eq!(grown("atomos", 99, 100, TREE_A, &none), None);
        assert_eq!(grown("atomos", 100, 100, TREE_A, &none), None);
        let more = grown("atomos", 101, 100, TREE_A, &none).expect("grown");
        assert_eq!(
            more,
            Grown {
                program: "atomos".to_owned(),
                bytes: 101,
                before: 100,
                base: TREE_A.to_owned(),
            }
        );
        let said = more.to_string();
        assert!(
            said.contains("101 bytes, 1 more than the 100") && said.contains(ACCEPTED),
            "{said}"
        );
        let admitted = [Accepted {
            program: "atomos".to_owned(),
            factor: 1.1,
            base: TREE_A.to_owned(),
        }];
        assert_eq!(grown("atomos", 110, 100, TREE_A, &admitted), None);
        assert!(grown("atomos", 111, 100, TREE_A, &admitted).is_some());
        assert!(grown("atomos-time", 101, 100, TREE_A, &admitted).is_some());
    }

    /// Verifies: REQ-CI-6095. Technique: decision table -- a line written
    /// against the last release, against another, against none recorded,
    /// out of its form, for no program. Oracle: the bench's list's rule --
    /// a line holds for its release alone.
    #[test]
    fn an_accepted_growth_holds_for_its_release_alone() {
        let known = |name: &str| name == "atomos";
        let line = |base: &str| format!("# head\natomos\t1.05\t{base}\tthe manual grew\tM0.298\n");
        assert_eq!(
            accepted(&line(TREE_A), &known, Some(TREE_A)),
            Ok(vec![Accepted {
                program: "atomos".to_owned(),
                factor: 1.05,
                base: TREE_A.to_owned(),
            }])
        );
        assert_eq!(
            accepted(&line(TREE_A), &known, Some(TREE_B)),
            Err(Refused::Spent {
                line: 2,
                written: TREE_A.to_owned(),
                base: TREE_B.to_owned(),
            })
        );
        assert!(matches!(
            accepted(&line(TREE_A), &known, None),
            Err(Refused::Spent { .. })
        ));
        assert!(matches!(
            accepted("atomos\t0.9\tx\twhy\tM0.298\n", &known, Some(TREE_A)),
            Err(Refused::Line { line: 1, .. })
        ));
        assert!(matches!(
            accepted(
                &line(TREE_A).replace("atomos\t", "other\t"),
                &known,
                Some(TREE_A)
            ),
            Err(Refused::Line { line: 2, .. })
        ));
        assert_eq!(accepted("# only a head\n", &known, None), Ok(Vec::new()));
    }
}
