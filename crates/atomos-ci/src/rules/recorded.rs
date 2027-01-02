// SPDX-License-Identifier: Apache-2.0

//! The findings of a run's base's own recorded stage 1, as the gate hands
//! them ([`crate::base::FINDINGS`]; the coordinator's ruling D-R42-1 (c) of
//! 2026-12-31): read, taken where they are the run's base's, and set apart
//! from a run's own -- a finding of a rule that judges file by file the
//! record holds as often fails nothing, every other fails the run.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use atomos_conformance::{Reach, Rule};

use crate::base::Base;

/// The findings a run's base's own recorded stage 1 holds, as the gate
/// hands them in a file ([`crate::base::FINDINGS`]): its first line `base
/// <commit>`, the commit that run judged as a clean tree, and after it one
/// finding a line as the run's log says it, `  FAIL  ` before it or not.
/// A finding is held by its file and its text -- the rule cited in it --
/// and not its line and column, which a change above it moves; as often as
/// the record holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    /// The commit whose run it is.
    base: String,
    /// Each finding, by its file and its text, how often.
    held: BTreeMap<(String, String), usize>,
}

impl Recorded {
    /// The first line's word before the commit.
    const BASE: &str = "base ";

    /// `text` read; or why not.
    ///
    /// # Errors
    ///
    /// Its first line names no commit.
    pub fn read(text: &str) -> Result<Self, Formless> {
        let mut lines = text.lines();
        let base = lines
            .next()
            .and_then(|line| line.strip_prefix(Self::BASE))
            .map(str::trim)
            .filter(|commit| !commit.is_empty())
            .ok_or(Formless)?
            .to_owned();
        let mut held = BTreeMap::new();
        for line in lines {
            // A finding the record's own run failed on, or said as its own
            // base's: each stands in the base's tree.
            let trimmed = line.trim_start();
            let finding = trimmed
                .strip_prefix("FAIL  ")
                .or_else(|| trimmed.strip_prefix("BASE  "))
                .unwrap_or(line);
            if let Some(key) = placed_text(finding) {
                *held.entry(key).or_insert(0) += 1;
            }
        }
        Ok(Self { base, held })
    }

    /// The file `path` the run was handed, read, where it is the record of
    /// `base`, the base the run reads by file against; or why it is not
    /// taken: the run reads every file, the file cannot be read or is out
    /// of its form, or it is another commit's record -- a newer tree's or
    /// another line's.
    pub(super) fn handed(path: &Path, base: Option<&Base>) -> Result<Self, Untaken> {
        let commit = base.and_then(Base::commit).ok_or(Untaken::Whole)?;
        let text = std::fs::read_to_string(path).map_err(|source| Untaken::Unread {
            path: path.to_owned(),
            source,
        })?;
        let recorded = Self::read(&text).map_err(|source| Untaken::Formless {
            path: path.to_owned(),
            source,
        })?;
        if recorded.base != commit {
            return Err(Untaken::Another {
                path: path.to_owned(),
                recorded: recorded.base,
                base: commit.to_owned(),
            });
        }
        Ok(recorded)
    }
}

atomos_error::error! {
    /// A record whose first line names no commit, `base <commit>`.
    #[error("its first line is not `base <commit>`, the commit whose run it is")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Formless;
}

atomos_error::error! {
    /// Why the record a run was handed is not taken: every finding fails the
    /// run.
    #[derive(Debug)]
    pub(super) enum Untaken {
        /// The run reads every file, against no base of its own commit.
        #[error("the run reads every file, against no base of its own commit")]
        Whole,
        /// The file could not be read.
        #[error("{} could not be read", path.display())]
        Unread {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// The file is out of its form.
        #[error("{} is out of its form", path.display())]
        Formless {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: Formless,
        },
        /// The file is another commit's record: a newer tree's, another
        /// line's.
        #[error("{} is the record of {recorded}, not of the run's base {base}", path.display())]
        Another {
            /// The file.
            path: PathBuf,
            /// The commit it is the record of.
            recorded: String,
            /// The run's base.
            base: String,
        },
    }
}

/// The findings of the rules `rules` over the tree, `found`, and of the
/// rules over the change, `over_change`, as a run's log says each: those
/// that fail the run, how many the base's record `held` holds
/// ([`apart`]), and the lines that say both and, where a record was
/// handed, whether it was taken.
pub(super) fn said_apart(
    rules: &[Rule],
    found: &[atomos_conformance::Finding],
    over_change: Option<&[atomos_conformance::Finding]>,
    held: Option<&Result<Recorded, Untaken>>,
) -> (Vec<String>, usize, Vec<String>) {
    let (mut findings, standing) = apart(rules, found, held);
    findings.extend(over_change.into_iter().flatten().map(ToString::to_string));
    let mut lines: Vec<String> = findings
        .iter()
        .map(|finding| format!("  FAIL  {finding}"))
        .collect();
    lines.extend(standing.iter().map(|finding| format!("  BASE  {finding}")));
    match held {
        Some(Ok(held)) => lines.push(format!(
            "        {} finding(s) of the rules that judge file by file are the base's, its own \
             recorded stage 1 on {} holding each as often (D-R42-1 (c)): said, and left out of \
             the verdict; {} finding(s) fail it",
            standing.len(),
            held.base,
            findings.len()
        )),
        Some(Err(why)) => lines.push(format!(
            "  NOTE  the base's recorded findings are not taken, and every finding fails the \
             run: {}",
            atomos_error::said(why)
        )),
        None => {}
    }
    (findings, standing.len(), lines)
}

/// The findings `found` of `rules` apart, as a run's log says each: those
/// that fail the run, and those of a rule that judges file by file that the
/// base's record `held` holds, as often as it holds them -- none where no
/// record was taken.
fn apart(
    rules: &[Rule],
    found: &[atomos_conformance::Finding],
    held: Option<&Result<Recorded, Untaken>>,
) -> (Vec<String>, Vec<String>) {
    let by_file: BTreeSet<&str> = rules
        .iter()
        .filter(|rule| matches!(rule.reach, Reach::File { .. }))
        .map(|rule| rule.id)
        .collect();
    let mut left = held
        .and_then(|held| held.as_ref().ok())
        .map_or_else(BTreeMap::new, |held| held.held.clone());
    let mut failing = Vec::new();
    let mut standing = Vec::new();
    for finding in found {
        let said = finding.to_string();
        // A finding of a rule that judges file by file the base's record
        // holds and no earlier finding of the run has taken.
        let key = if by_file.contains(finding.rule) {
            placed_text(&said)
        } else {
            None
        };
        let count = key
            .and_then(|key| left.get_mut(&key))
            .filter(|count| **count > 0);
        match count {
            Some(count) => {
                *count -= 1;
                standing.push(said);
            }
            None => failing.push(said),
        }
    }
    (failing, standing)
}

/// A finding as a run's log says it, `<file>:<line>:<column>: <text>`, by
/// its file and its text; none for a line of another form.
fn placed_text(finding: &str) -> Option<(String, String)> {
    let mut at = 0;
    while let Some(colon) = finding[at..].find(':').map(|found| at + found) {
        let rest = &finding[colon + 1..];
        let numbered =
            |part: &str| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit());
        if let Some((line, after)) = rest.split_once(':')
            && let Some((column, text)) = after.split_once(": ")
            && numbered(line)
            && numbered(column)
        {
            return Some((finding[..colon].to_owned(), text.to_owned()));
        }
        at = colon + 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_conformance::Set;

    use crate::model::Tier;
    use crate::rules::tests::{
        PLAN, a_base_breaking_a_file_the_change_leaves_alone, day, judged, revision, staged,
    };
    use crate::run::Outcome;

    /// Verifies: REQ-CI-6271 (manifestreads). Technique: boundary over a
    /// finding's place -- a path with a colon, a file as a whole, a line of
    /// no place, numbers that are none. Oracle: specification -- the file
    /// and the text after its line and column.
    #[test]
    fn a_finding_is_held_by_its_file_and_its_text() {
        let placed = |said: &str| super::placed_text(said);
        assert_eq!(
            placed("a:b.rs:3:4: derives X (C-1)"),
            Some(("a:b.rs".to_owned(), "derives X (C-1)".to_owned()))
        );
        assert_eq!(
            placed(".:0:0: the tree"),
            Some((".".to_owned(), "the tree".to_owned()))
        );
        for none in [
            "no place at all",
            "a.rs:x:1: text",
            "a.rs:1:: text",
            "a.rs:1:2 text",
        ] {
            assert_eq!(placed(none), None, "{none}");
        }
        let read = super::Recorded::read(
            "base abc\n  FAIL  a.rs:1:2: t\nb.rs:3:4: t\nb.rs:5:6: t\n  BASE  c.rs:1:1: u\nno place\n",
        )
        .expect("read");
        assert_eq!(read.base, "abc");
        assert_eq!(
            read.held.into_iter().collect::<Vec<_>>(),
            [
                (("a.rs".to_owned(), "t".to_owned()), 1),
                (("b.rs".to_owned(), "t".to_owned()), 2),
                (("c.rs".to_owned(), "u".to_owned()), 1)
            ]
        );
        assert!(super::Recorded::read("base \n").is_err());
    }

    /// A repository of [`a_base_breaking_a_file_the_change_leaves_alone`]
    /// in `directory`, its base's commit, and the base's findings as a
    /// run's log says them.
    fn recorded(directory: &Path) -> (std::path::PathBuf, String, Vec<String>) {
        let root = directory.join("repository");
        std::fs::create_dir(&root).expect("made");
        a_base_breaking_a_file_the_change_leaves_alone(&root);
        // The base's own findings, the one in plan.rs, as a run's log says
        // them.
        let (said, _) = judged(&root, Set::Lint, Tier::Feature, None, day());
        let failed: Vec<String> = said
            .into_iter()
            .filter(|line| line.starts_with("  FAIL  "))
            .collect();
        assert_eq!(failed.len(), 1, "{failed:?}");
        let head = revision(&root, "HEAD");
        (root, head, failed)
    }

    /// The lint set over `root` in `tier`, the base Git's history says,
    /// `text` handed as the base's record in the file `record` where given.
    fn judged_recorded(
        root: &Path,
        record: &Path,
        text: Option<&str>,
        tier: Tier,
    ) -> (Vec<String>, Outcome) {
        if let Some(text) = text {
            std::fs::write(record, text).expect("written");
        }
        crate::rules::judged_against(
            root,
            Set::Lint,
            tier,
            || crate::base::resolved(root, None),
            day(),
            text.is_some().then_some(record),
        )
    }

    /// `plan.rs` of [`recorded`]'s repository staged with the base's finding
    /// a line down, and `more` after it.
    fn planned(root: &Path, more: &str) {
        staged(
            root,
            "crates/atomos-ci/src/plan.rs",
            &format!(
                "{PLAN}\n/// The plan,\n/// a plan.\n#[derive(Clone, Debug)]\npub struct Plan;\n{more}"
            ),
        );
    }

    /// Verifies: REQ-CI-6271 (the coordinator's ruling D-R42-1 (c) of
    /// 2026-12-31: a line's stage 1 judged against its base's recorded
    /// findings; manifestreads). Technique: decision table over the run's
    /// findings -- none handed, the base's moved down a line, the base's
    /// twice, one of another text. Oracle: specification -- a finding the
    /// base's record holds as often is said as the base's and fails
    /// nothing; any other fails, named.
    #[test]
    fn a_finding_the_base_s_record_holds_as_often_fails_nothing() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (root, head, failed) = recorded(directory.path());
        let record = directory.path().join("record");
        let of = || Some(format!("base {head}\n{}\n", failed.join("\n")));
        planned(&root, "");
        let (said, outcome) = judged_recorded(&root, &record, None, Tier::Commit);
        assert_eq!(
            outcome,
            Outcome::Failed("1 finding(s) of the repository's rules".to_owned()),
            "{said:?}"
        );
        let (said, outcome) = judged_recorded(&root, &record, of().as_deref(), Tier::Commit);
        assert_eq!(outcome, Outcome::Passed, "{said:?}");
        assert!(
            said.iter()
                .any(|line| line.starts_with("  BASE  crates/atomos-ci/src/plan.rs:9:")),
            "{said:?}"
        );
        assert!(
            !said.iter().any(|line| line.starts_with("  FAIL  ")),
            "{said:?}"
        );
        assert!(
            said.iter().any(|line| line.starts_with(&format!(
                "        1 finding(s) of the rules that judge file by file are the base's, its own \
                 recorded stage 1 on {head} holding each as often"
            )) && line.ends_with("; 0 finding(s) fail it")),
            "{said:?}"
        );
        // The base's finding twice: the second is new, and named.
        planned(
            &root,
            "\n/// Another.\n#[derive(Clone, Debug)]\npub struct Other;\n",
        );
        let (said, outcome) = judged_recorded(&root, &record, of().as_deref(), Tier::Commit);
        assert_eq!(
            outcome,
            Outcome::Failed("1 finding(s) of the repository's rules".to_owned()),
            "{said:?}"
        );
        assert!(
            said[0].starts_with("  FAIL  crates/atomos-ci/src/plan.rs:13:")
                && said[1].starts_with("  BASE  crates/atomos-ci/src/plan.rs:9:"),
            "{said:?}"
        );
        // A finding of the same rule and file, of another text: new.
        planned(
            &root,
            "\n/// Another.\n#[derive(Clone, Debug, PartialEq)]\npub struct Other;\n",
        );
        let (said, outcome) = judged_recorded(&root, &record, of().as_deref(), Tier::Commit);
        assert!(matches!(outcome, Outcome::Failed(_)), "{said:?}");
        assert!(
            said[0].starts_with("  FAIL  crates/atomos-ci/src/plan.rs:13:")
                && said[0].contains("derives Clone, Debug, PartialEq"),
            "{said:?}"
        );
    }

    /// Verifies: REQ-CI-6271 (D-R42-1 (c); manifestreads). Technique:
    /// decision table over the record handed -- another commit's, out of
    /// its form, in a run that reads every file, none to be read. Oracle:
    /// specification -- every finding fails, and the record not taken says
    /// why.
    #[test]
    fn a_record_not_of_the_run_s_base_is_not_taken() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (root, head, failed) = recorded(directory.path());
        let record = directory.path().join("record");
        let of = |commit: &str| Some(format!("base {commit}\n{}\n", failed.join("\n")));
        planned(&root, "");
        let other = "0".repeat(head.len());
        for (text, tier, why) in [
            (
                of(&other),
                Tier::Commit,
                format!("is the record of {other}, not of the run's base {head}"),
            ),
            (
                Some(String::new()),
                Tier::Commit,
                "is out of its form: its first line is not `base <commit>`".to_owned(),
            ),
            (
                of(&head),
                Tier::Feature,
                "the run reads every file, against no base of its own commit".to_owned(),
            ),
        ] {
            let (said, outcome) = judged_recorded(&root, &record, text.as_deref(), tier);
            assert!(matches!(outcome, Outcome::Failed(_)), "{said:?}");
            assert!(
                said.iter().any(|line| line
                    .starts_with("  NOTE  the base's recorded findings are not taken")
                    && line.contains(&why)),
                "{why}: {said:?}"
            );
        }
        std::fs::remove_file(&record).expect("removed");
        let (said, outcome) = crate::rules::judged_against(
            &root,
            Set::Lint,
            Tier::Commit,
            || crate::base::resolved(&root, None),
            day(),
            Some(&record),
        );
        assert!(matches!(outcome, Outcome::Failed(_)), "{said:?}");
        assert!(
            said.iter().any(|line| line.contains("could not be read")),
            "{said:?}"
        );
    }
}
