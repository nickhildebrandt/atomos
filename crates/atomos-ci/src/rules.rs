// SPDX-License-Identifier: Apache-2.0

//! The lint stage's job of the driver's own: the repository's rules
//! (`atomos-conformance`) over the files of the index they read, and its
//! rules over a change over the index against the change's base, read from
//! Git's objects ([`crate::repository::base`]).

use std::fs::File;
use std::io::Write as _;
use std::path::Path;

use atomos_conformance::{CHANGE_RULES, Change, Day};

use crate::repository;
use crate::run::Outcome;

/// The rules over the index of the repository at `root`, what they found
/// written to `log`, a line each, and how the job came out.
#[must_use]
pub fn run(root: &Path, log: File) -> Outcome {
    let named = std::env::var(repository::BASE).ok();
    let (lines, outcome) = judged(root, named.as_deref(), today());
    written(log, &lines);
    outcome
}

/// Today, UTC, from the system's clock.
fn today() -> Day {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    Day::from_unix_days(i64::try_from(seconds / 86_400).unwrap_or(i64::MAX))
}

/// What [`run`] writes, and how the job comes out: the base `named` where
/// one is, `today` the day of the run.
fn judged(root: &Path, named: Option<&str>, today: Day) -> (Vec<String>, Outcome) {
    let rules = atomos_conformance::RULES;
    let tree = match crate::repository::index(root, &atomos_conformance::places(rules)) {
        Ok(tree) => tree,
        Err(error) => {
            let why = format!(
                "the index could not be read: {}",
                atomos_error::said(&error)
            );
            return (vec![format!("  FAIL  {why}")], Outcome::Failed(why));
        }
    };
    // A rule that reads nothing is no pass (defect D8 of the CI research):
    // its places moved, or the index is not the repository's.
    let unread: Vec<String> = rules
        .iter()
        .filter(|rule| tree.under(rule.places).next().is_none())
        .map(|rule| {
            let places: Vec<&str> = rule
                .places
                .iter()
                .map(|place| if place.is_empty() { "the tree" } else { place })
                .collect();
            format!(
                "the rule of {} read no file: none of {} is in the index",
                rule.paragraph,
                places.join(", ")
            )
        })
        .collect();
    if !unread.is_empty() {
        let lines: Vec<String> = unread.iter().map(|why| format!("  FAIL  {why}")).collect();
        return (lines, Outcome::Failed(unread.join("; ")));
    }
    let (base, change) = match changed(root, named, today) {
        Ok(changed) => changed,
        Err(error) => {
            let why = atomos_error::said(&error);
            return (vec![format!("  FAIL  {why}")], Outcome::Failed(why));
        }
    };
    let mut findings = atomos_conformance::check(rules, &tree);
    findings.extend(atomos_conformance::check_change(CHANGE_RULES, &change));
    let mut lines: Vec<String> = findings
        .iter()
        .map(|finding| format!("  FAIL  {finding}"))
        .collect();
    lines.push(format!(
        "        {} rule(s) over {} file(s) of the index: {} finding(s)",
        rules.len(),
        tree.len(),
        findings.len()
    ));
    for rule in rules {
        lines.push(format!(
            "        {} ({}): {}",
            rule.paragraph,
            rule.class.letter(),
            rule.holds
        ));
    }
    lines.push(format!(
        "        {} rule(s) over the change: {} file(s) of the index against {} of {base}",
        CHANGE_RULES.len(),
        change.tree.len(),
        change.base.len()
    ));
    for rule in CHANGE_RULES {
        lines.push(format!(
            "        {} ({}): {}",
            rule.paragraph,
            rule.class.letter(),
            rule.holds
        ));
    }
    lines.extend(
        atomos_conformance::lists::ending(&change.tree, today)
            .iter()
            .map(|ending| format!("  NOTE  {ending}")),
    );
    let outcome = if findings.is_empty() {
        Outcome::Passed
    } else {
        Outcome::Failed(format!(
            "{} finding(s) of the repository's rules",
            findings.len()
        ))
    };
    (lines, outcome)
}

/// Why the change the rules over a change read could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// Git could not say where the change begins.
    #[error("the change's base could not be found")]
    Base(#[source] repository::Error),
    /// The base named names no commit.
    #[error(
        "the base {0} is no commit to compare with: name one that exists in ATOMOS_AFFECTED_BASE"
    )]
    NoCommit(String),
    /// The base's tree could not be read.
    #[error("the base {base} could not be read")]
    BaseTree {
        /// The base.
        base: String,
        /// Why.
        #[source]
        source: repository::Error,
    },
    /// The index could not be read.
    #[error("the index could not be read")]
    Index(#[source] repository::Error),
}

/// The change the rules over a change read, and its base: the places they
/// read in the index of the repository at `root` and in its base --
/// `named`, or the one Git's history says -- and `today`.
///
/// # Errors
///
/// Git could not say the base, or read its tree or the index; or the base
/// named names no commit.
fn changed(root: &Path, named: Option<&str>, today: Day) -> Result<(String, Change), Unread> {
    let places = atomos_conformance::change_places(CHANGE_RULES);
    let base = repository::base(root, named).map_err(Unread::Base)?;
    let base_tree = match repository::commit(root, &base, &places) {
        Ok(Some(tree)) => tree,
        // A base Git's history gave that names no commit is the start of
        // the history: no commit yet, or the first one's parent.
        Ok(None) if named.is_none_or(str::is_empty) => atomos_conformance::Tree::new(),
        Ok(None) => return Err(Unread::NoCommit(base)),
        Err(source) => return Err(Unread::BaseTree { base, source }),
    };
    let tree = repository::index(root, &places).map_err(Unread::Index)?;
    Ok((
        base,
        Change {
            base: base_tree,
            tree,
            today,
        },
    ))
}

/// `lines` written to `log`; a log that cannot be written leaves the
/// outcome to say what the job found.
fn written(mut log: File, lines: &[String]) {
    for line in lines {
        let _ = writeln!(log, "{line}");
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_conformance::Day;

    use super::{changed, judged, run};
    use crate::run::Outcome;

    /// Git asked in `root`, its answer read.
    fn git(root: &Path, arguments: &[&str]) {
        let said = crate::process::Program::new("git")
            .args(arguments)
            .current_dir(root)
            .output(atomos_testkit::timeout::Timeout::Start.duration())
            .expect("asked");
        assert!(
            said.exit.success(),
            "{}",
            String::from_utf8_lossy(&said.errors)
        );
    }

    /// `text` written at `path` under `root` and staged.
    fn staged(root: &Path, path: &str, text: &str) {
        let file = root.join(path);
        std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
        std::fs::write(file, text).expect("written");
        git(root, &["add", "."]);
    }

    /// The day the tests judge on.
    fn day() -> Day {
        Day::from_unix_days(20_809)
    }

    /// A list of one debt, ending on 2027-01-01, ten days after `day`.
    const LIST: &str = "# kind: exceptions\n# columns:\tpath\twhy\n\
                        a.rs\tuntil: 2027-01-01\trow: M0.8\twhy\n";

    /// The roadmap, its row M0.8 planned.
    const ROADMAP: &str = "| M0.8 | planned | 1 | 0 | x |\n";

    #[test]
    fn a_directory_that_is_no_repository_fails_saying_why() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let log = directory.path().join("log");
        let outcome = run(directory.path(), std::fs::File::create(&log).expect("made"));
        assert!(
            matches!(outcome, Outcome::Failed(ref why) if why.starts_with("the index could not be read: ")),
            "{outcome:?}"
        );
        let said = std::fs::read_to_string(&log).expect("written");
        assert!(
            said.starts_with("  FAIL  the index could not be read: git ls-files"),
            "{said}"
        );
    }

    /// State transition: an empty index, a clean one, one that breaks a
    /// rule over the tree; the oracle is the rules' own cases.
    /// Verifies: C-LISTS-1, C-LISTS-2
    #[test]
    fn the_rules_pass_a_clean_index_and_fail_a_broken_one() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        // The logs beside the repository, so that the index holds only
        // what the test lays in it.
        let root = &directory.path().join("repository");
        std::fs::create_dir_all(root).expect("made");
        let logs = directory.path();
        git(root, &["init", "-q"]);
        // Nothing to read is no pass, and each rule says so, in the order
        // of the one list of rules.
        let (said, outcome) = judged(root, None, day());
        let Outcome::Failed(why) = outcome else {
            panic!("nothing to read is no pass: {said:?}");
        };
        let named: Vec<&str> = why
            .split("; ")
            .map(|unread| unread.split(" read no file: ").next().unwrap_or_default())
            .collect();
        let expected: Vec<String> = atomos_conformance::RULES
            .iter()
            .map(|rule| format!("the rule of {}", rule.paragraph))
            .collect();
        assert_eq!(named, expected, "{why}");
        staged(root, "crates/atomos-ci/src/plan.rs", "fn f() {}\n");
        staged(
            root,
            "ci/a.tsv",
            "# kind: data\n# columns:\tpath\twhy\na.rs\ta fact\n",
        );
        // What the repository's rules ask of every tree besides: the
        // registry of generated files and the documentation's two entries,
        // the questions linked from the brain's.
        staged(
            root,
            "ci/generated.tsv",
            "# kind: data\n# columns:\tpath\tgenerator\tinputs\twhy\n",
        );
        staged(
            root,
            "docs/README.md",
            "# The brain\n\n[The questions](QUESTIONS.md)\n",
        );
        staged(root, "manual/src/SUMMARY.md", "# Summary\n");
        // A rule of its own that reads nothing fails the stage, though the
        // others read.
        assert_eq!(
            judged(root, None, day()).1,
            Outcome::Failed(
                "the rule of \u{a7}8 read no file: none of docs/QUESTIONS.md, \
                 docs/decisions/README.md, docs/measurements/README.md, \
                 docs/planning/roadmap.md is in the index"
                    .to_owned()
            )
        );
        staged(root, "docs/QUESTIONS.md", "| Q-1 | a |\n");
        let (said, outcome) = judged(root, None, day());
        assert_eq!(outcome, Outcome::Passed, "{said:?}");
        assert!(
            said.iter()
                .any(|line| line.contains("over 6 file(s) of the index: 0 finding(s)")),
            "{said:?}"
        );
        assert!(
            said.iter()
                .any(|line| line.starts_with("        C-LISTS-2 (B): ")),
            "{said:?}"
        );
        // Each rule is said with its class (decision 0279, in flight):
        // §15.15's is a security invariant, the source form's a positive
        // one.
        assert!(
            said.iter()
                .any(|line| line.starts_with("        \u{a7}15.15 (S): "))
                && said
                    .iter()
                    .any(|line| line.starts_with("        C-FORM-1 (P): ")),
            "{said:?}"
        );
        assert!(
            said.contains(
                &"        2 rule(s) over the change: 3 file(s) of the index against 0 of HEAD"
                    .to_owned()
            ),
            "{said:?}"
        );
        staged(
            root,
            "crates/atomos-ci/src/plan.rs",
            "fn f() { std::process::Command::new(\"git\"); }\n",
        );
        let log = logs.join("broken.log");
        assert_eq!(
            run(root, std::fs::File::create(&log).expect("made")),
            Outcome::Failed("1 finding(s) of the repository's rules".to_owned())
        );
        let said = std::fs::read_to_string(&log).expect("written");
        assert!(
            said.starts_with(
                "  FAIL  crates/atomos-ci/src/plan.rs:1:10: names std::process::Command::new"
            ),
            "{said}"
        );
    }

    /// Error guessing: what Git cannot give -- no repository, an index
    /// garbled, a base whose tree is gone -- each said, never a pass.
    /// Verifies: C-LISTS-2
    #[test]
    fn a_change_that_cannot_be_read_says_why() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let refused = |named: Option<&str>| match changed(root, named, day()) {
            Ok(change) => panic!("read: {change:?}"),
            Err(error) => atomos_error::said(&error),
        };
        assert!(
            refused(None).starts_with("the change's base could not be found: "),
            "no repository"
        );
        git(root, &["init", "-q"]);
        staged(root, "ci/a.tsv", LIST);
        git(
            root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "-m",
                "one",
            ],
        );
        let tree = {
            let said = crate::process::Program::new("git")
                .args(["rev-parse", "HEAD^{tree}"])
                .current_dir(root)
                .output(atomos_testkit::timeout::Timeout::Start.duration())
                .expect("asked");
            String::from_utf8_lossy(&said.output).trim().to_owned()
        };
        std::fs::write(root.join(".git/index"), "garbled").expect("written");
        assert!(
            refused(Some("HEAD")).starts_with("the index could not be read: "),
            "a garbled index"
        );
        std::fs::remove_file(root.join(format!(".git/objects/{}/{}", &tree[..2], &tree[2..])))
            .expect("removed");
        assert!(
            refused(Some("HEAD")).starts_with("the base HEAD could not be read: "),
            "a tree gone"
        );
    }

    /// State transition over a change: develop's list, a debt said in its
    /// last days, the list grown on a branch stacked on develop and found
    /// against develop, and a base named that is no commit; the oracle is
    /// CONTRIBUTING §10's rules C-LISTS-1 and C-LISTS-2.
    /// Verifies: C-LISTS-1, C-LISTS-2
    #[test]
    fn a_change_is_judged_against_its_base() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        git(root, &["init", "-q", "-b", "develop"]);
        staged(root, "crates/atomos-ci/src/plan.rs", "fn f() {}\n");
        staged(root, "ci/a.tsv", LIST);
        staged(root, "docs/planning/roadmap.md", ROADMAP);
        // The registry of generated files and the documentation's two
        // entries, the roadmap linked from the brain's.
        staged(
            root,
            "ci/generated.tsv",
            "# kind: data\n# columns:\tpath\tgenerator\tinputs\twhy\n",
        );
        staged(
            root,
            "docs/README.md",
            "# The brain\n\n[The roadmap](planning/roadmap.md)\n",
        );
        staged(root, "manual/src/SUMMARY.md", "# Summary\n");
        git(
            root,
            &[
                "-c",
                "user.name=test",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
                "commit",
                "-q",
                "-m",
                "develop",
            ],
        );
        let (said, outcome) = judged(root, None, day());
        assert_eq!(outcome, Outcome::Passed, "{said:?}");
        assert!(
            said.contains(
                &"  NOTE  ci/a.tsv:3: a.rs ends on 2027-01-01: its row M0.8 is to end it before"
                    .to_owned()
            ),
            "{said:?}"
        );
        git(root, &["checkout", "-q", "-b", "block"]);
        staged(
            root,
            "ci/a.tsv",
            &format!("{LIST}b.rs\tuntil: 2027-01-01\trow: M0.8\twhy\n"),
        );
        let (said, outcome) = judged(root, None, day());
        assert_eq!(
            outcome,
            Outcome::Failed("1 finding(s) of the repository's rules".to_owned())
        );
        assert!(
            said[0].starts_with("  FAIL  ci/a.tsv:4:0: b.rs is a breach the base's list had not"),
            "{said:?}"
        );
        let (said, outcome) = judged(root, Some("nowhere"), day());
        assert_eq!(
            outcome,
            Outcome::Failed(
                "the base nowhere is no commit to compare with: name one that exists in \
                 ATOMOS_AFFECTED_BASE"
                    .to_owned()
            ),
            "{said:?}"
        );
        let (_, outcome) = judged(root, Some(":(bad)"), day());
        assert!(
            matches!(outcome, Outcome::Failed(ref why) if why.starts_with("the base :(bad) ")),
            "{outcome:?}"
        );
    }
}
