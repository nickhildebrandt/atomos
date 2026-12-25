// SPDX-License-Identifier: Apache-2.0

//! The rules jobs of the driver's own -- the lint, unsafe and docs stages'
//! -- each a set of the repository's rules (`atomos-conformance`) over the
//! files of the index they read; the lint stage's also the rules over a
//! change, commit by commit from the change's base to the index, each
//! commit read from Git's objects ([`crate::repository::base`],
//! [`crate::repository::commits`]), and with them stage 1's bound, which
//! only ever lowers against the base's ([`crate::times::loosened`]).

use std::fs::File;
use std::path::Path;

use atomos_conformance::{CHANGE_RULES, Day, History, Rule, Set, Step, Tree};

use crate::run::Outcome;
use crate::{repository, times};

/// The rules of `set` over the index of the repository at `root`, what
/// they found written to `log`, a line each, and how the job came out: a
/// skip a rule's set makes by design -- a page due to be checked again
/// (§12e) -- judged by `ci/skips-allowed.tsv` as the index holds it, and in
/// a `strict` run a failure. The lint set's job judges the change too,
/// against the base `named`, the one the run was given
/// (`ATOMOS_AFFECTED_BASE`, read once where it starts), or where none is
/// the one Git's history says: no environment is read here, so that a test
/// of the job in a repository of its own is given none of a run's
/// (REQ-CI-586).
#[must_use]
pub fn run(root: &Path, log: File, set: Set, strict: bool, named: Option<&str>) -> Outcome {
    let (lines, outcome) = judged(root, set, strict, named, today());
    crate::run::written(log, &lines);
    outcome
}

/// What [`run`] writes, and how the job comes out: the base `named` where
/// one is, `today` the run's day.
fn judged(
    root: &Path,
    set: Set,
    strict: bool,
    named: Option<&str>,
    today: Day,
) -> (Vec<String>, Outcome) {
    let rules = atomos_conformance::of(set);
    let mut places = atomos_conformance::places(&rules);
    if set == Set::Docs {
        places.push(crate::skips::LIST);
    }
    let tree = match crate::repository::index(root, &places) {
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
    let unread = unread(&rules, &tree);
    if !unread.is_empty() {
        let lines = unread.iter().map(|why| format!("  FAIL  {why}")).collect();
        return (lines, Outcome::Failed(unread.join("; ")));
    }
    // The rules over a change are the lint stage's: one job judges them.
    let change = if set == Set::Lint {
        match changed(root, named, today) {
            Ok(changed) => Some(changed),
            Err(error) => {
                let why = atomos_error::said(&error);
                return (vec![format!("  FAIL  {why}")], Outcome::Failed(why));
            }
        }
    } else {
        None
    };
    let mut findings: Vec<String> = atomos_conformance::check(&rules, &tree)
        .iter()
        .map(ToString::to_string)
        .collect();
    let introduced = change.as_ref().map_or_else(Vec::new, |(_, history)| {
        let judged = atomos_conformance::check_history(CHANGE_RULES, history);
        findings.extend(judged.findings.iter().map(ToString::to_string));
        judged.introduced
    });
    // Stage 1's bound, held to the change's base's with the change.
    let held = change
        .as_ref()
        .map(|(base, history)| stage_one_held(base, &history.base.tree, history.last()));
    if let Some(Err(unheld)) = &held {
        findings.push(atomos_error::said(unheld));
    }
    let mut lines: Vec<String> = findings
        .iter()
        .map(|finding| format!("  FAIL  {finding}"))
        .collect();
    let reasons = match set {
        Set::Docs => atomos_conformance::documents::due_again(&tree, today),
        Set::Lint | Set::Unsafe | Set::Deps => Vec::new(),
    };
    let allowed = if reasons.is_empty() {
        crate::skips::Allowed::default()
    } else {
        let text = tree
            .file(crate::skips::LIST)
            .map_or_else(Default::default, String::from_utf8_lossy);
        match crate::skips::Allowed::read(&text) {
            Ok(allowed) => allowed,
            Err(error) => {
                let why = atomos_error::said(&error);
                lines.push(format!("  FAIL  {why}"));
                return (lines, Outcome::Failed(why));
            }
        }
    };
    let (said, outcome) = crate::skips::judged(&reasons, &allowed, strict, findings.len());
    lines.extend(said.iter().map(|judged| format!("  {judged}")));
    lines.extend(summary(&rules, tree.len(), held.as_ref(), findings.len()));
    if let Some((base, history)) = &change {
        lines.extend(described(base, history, &introduced, today));
    }
    // Findings and no refused skip: the job failed by the rules alone.
    let refused = said
        .iter()
        .any(|judged| matches!(judged, crate::skips::Judged::Refused { .. }));
    let outcome = if findings.is_empty() || refused {
        outcome
    } else {
        Outcome::Failed(format!(
            "{} finding(s) of the repository's rules",
            findings.len()
        ))
    };
    (lines, outcome)
}

/// Each rule of `rules` that reads no file of `tree`, said as why.
fn unread(rules: &[Rule], tree: &Tree) -> Vec<String> {
    rules
        .iter()
        .filter(|rule| tree.under(rule.places).next().is_none())
        .map(|rule| {
            let places: Vec<&str> = rule
                .places
                .iter()
                .map(|place| if place.is_empty() { "the tree" } else { place })
                .collect();
            format!(
                "the rule ({}) read no file: none of {} is in the index",
                rule.cited(),
                places.join(", ")
            )
        })
        .collect()
}

/// What the rules judged, after their findings: how many over how many
/// `files`, each rule, and stage 1's bound where it was `held`.
fn summary(
    rules: &[Rule],
    files: usize,
    held: Option<&Result<String, Unheld>>,
    findings: usize,
) -> Vec<String> {
    let mut lines = vec![format!(
        "        {} rule(s) over {files} file(s) of the index{}: {findings} finding(s)",
        rules.len(),
        if held.is_some() {
            ", and stage 1's bound against the change's base's"
        } else {
            ""
        },
    )];
    lines.extend(rules.iter().map(|rule| {
        format!(
            "        {} ({}): {}",
            rule.cited(),
            rule.class.letter(),
            rule.holds
        )
    }));
    if let Some(Ok(line)) = held {
        lines.push(format!("        {line}"));
    }
    lines
}

/// Why stage 1's bound does not hold against the change's base's.
#[derive(Debug, thiserror::Error)]
pub enum Unheld {
    /// The index holds no bound.
    #[error("stage 1's bound, {}, is not in the index", times::STAGE_ONE)]
    Unwritten,
    /// The index's bound is out of its form.
    #[error("stage 1's bound could not be read")]
    Unread(#[source] times::Unbounded),
    /// The base's is out of its form.
    #[error("stage 1's bound at the change's base {base} is out of its form")]
    Malformed {
        /// The base.
        base: String,
        /// What is out of the form.
        #[source]
        source: times::Unbounded,
    },
    /// It rose.
    #[error(transparent)]
    Loosened(#[from] times::Loosened),
}

/// Stage 1's bound in the change's last tree, `tree`, against the one in
/// the tree of its base, `base`, `at_base` ([`times::loosened`]): the line
/// that says it held.
///
/// # Errors
///
/// [`Unheld`]: a bound that rose, or one that is not there or out of its
/// form.
fn stage_one_held(base: &str, at_base: &Tree, tree: &Tree) -> Result<String, Unheld> {
    let read = |tree: &Tree| {
        tree.file(times::STAGE_ONE)
            .map(|bytes| times::Bound::read(&String::from_utf8_lossy(bytes)))
    };
    let bound = read(tree)
        .ok_or(Unheld::Unwritten)?
        .map_err(Unheld::Unread)?;
    let at_base = read(at_base)
        .transpose()
        .map_err(|source| Unheld::Malformed {
            base: base.to_owned(),
            source,
        })?;
    Ok(times::loosened(at_base.as_ref(), &bound)?)
}

/// The lines that say the rules over `history` from `base`, each step it
/// judged, the introductions that stood without a verdict, the exceptions
/// of its lists that end soon after `today`, and how many rows of the
/// register of technology choices want a look on `today` -- a lapse the
/// calendar makes, which no gate refuses (C-TECHNOLOGY-2), noted where
/// every lane reads.
fn described(base: &str, history: &History, introduced: &[String], today: Day) -> Vec<String> {
    let mut lines = vec![format!(
        "        {} rule(s) over the change, commit by commit from the base {base} ({} file(s)): \
         {} step(s), each against the tree before it{}",
        CHANGE_RULES.len(),
        history.base.tree.len(),
        history.steps.len(),
        match &history.start {
            Some(start) => format!(", the first against {}", start.name),
            None => ", the first the history's own start, against nothing".to_owned(),
        }
    )];
    lines.extend(
        history
            .steps
            .iter()
            .map(|step| format!("        step {}: {} file(s)", step.name, step.tree.len())),
    );
    lines.extend(introduced.iter().map(|line| format!("  NOTE  {line}")));
    for rule in CHANGE_RULES {
        lines.push(format!(
            "        {} ({}): {}",
            rule.cited(),
            rule.class.letter(),
            rule.holds
        ));
    }
    lines.extend(
        atomos_conformance::lists::ending(history.last(), today)
            .into_iter()
            .map(|ending| format!("  NOTE  {ending}")),
    );
    if let Ok(lapses) = atomos_conformance::technology_register::lapsed(
        history
            .last()
            .file(atomos_conformance::technology_register::REGISTER),
        today,
    ) && !lapses.is_empty()
    {
        lines.push(format!(
            "  NOTE  {} row(s) of {} were last looked at more than {} days ago: `cargo xtask \
             schedule run technology-choices` names them (D-20261224-0545-5)",
            lapses.len(),
            atomos_conformance::technology_register::REGISTER,
            atomos_conformance::technology_register::LOOK_DAYS
        ));
    }
    lines
}

/// Today, UTC, from the system's clock.
pub(crate) fn today() -> Day {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    Day::from_unix_days(i64::try_from(seconds / 86_400).unwrap_or(i64::MAX))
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
    /// The base Git's history gave is no commit of the repository, whose
    /// `HEAD` has a parent: a shallow clone's, or a history gone.
    #[error(
        "the base {0} is no commit of the repository, while HEAD has a parent: a shallow clone, \
         or a history that is gone -- fetch the history, or name the base in \
         ATOMOS_AFFECTED_BASE"
    )]
    Baseless(String),
    /// The base's tree could not be read.
    #[error("the base {base} could not be read")]
    BaseTree {
        /// The base.
        base: String,
        /// Why.
        #[source]
        source: repository::Error,
    },
    /// A commit of the change, or the one before its first, could not be
    /// read.
    #[error("{commit}, a commit of the change or the one before its first, could not be read")]
    Step {
        /// The commit.
        commit: String,
        /// Why.
        #[source]
        source: repository::Error,
    },
    /// A commit of the change, or the one before its first, is not in the
    /// repository.
    #[error(
        "{0}, a commit of the change or the one before its first, is not in the repository: a \
         shallow clone, or a history that is gone -- fetch the history"
    )]
    Missing(String),
    /// The index could not be read.
    #[error("the index could not be read")]
    Index(#[source] repository::Error),
}

/// The change the rules over a change read, and its base: every place they
/// read in the base -- `named`, or the one Git's history says -- and in the
/// index of the repository at `root`; the places they compare step by step
/// in the tree before the change's first commit and in each of its commits
/// that changes one of them; and `today`.
///
/// # Errors
///
/// Git could not say the base or the commits, or read a tree or the index;
/// or the base named names no commit.
fn changed(root: &Path, named: Option<&str>, today: Day) -> Result<(String, History), Unread> {
    // And stage 1's bound, held to the base's (stage_one_held).
    let mut places = atomos_conformance::change_places(CHANGE_RULES);
    places.push(times::STAGE_ONE);
    let base = repository::base(root, named).map_err(Unread::Base)?;
    // Of each commit and of the tree before the first, the places the rules
    // compare step by step; of the base and the index, every place.
    let compared = atomos_conformance::compared_places(CHANGE_RULES);
    let read = |revision: &str, places: &[&str]| {
        repository::commit(root, revision, places).map_err(|source| Unread::BaseTree {
            base: revision.to_owned(),
            source,
        })
    };
    let base_tree = match read(&base, &places)? {
        Some(tree) => Some(tree),
        // A base Git's history gave that names no commit is the start of
        // the history only where the repository has none before HEAD -- no
        // commit yet, or its first. Anywhere else -- a shallow clone, a
        // history gone -- the rules have nothing to hold the change to, and
        // it fails, never counting as "nothing before".
        None if named.is_none_or(str::is_empty) => {
            if repository::parentless(root).map_err(Unread::Base)? {
                None
            } else {
                return Err(Unread::Baseless(base));
            }
        }
        None => return Err(Unread::NoCommit(base)),
    };
    let after = base_tree.as_ref().map(|_| base.as_str());
    let held = |revision: &str| {
        repository::commit(root, revision, &compared)
            .map_err(|source| Unread::Step {
                commit: revision.to_owned(),
                source,
            })?
            .ok_or_else(|| Unread::Missing(revision.to_owned()))
    };
    let mut steps = Vec::new();
    for commit in repository::commits(root, after, &compared).map_err(Unread::Base)? {
        let tree = held(&commit)?;
        steps.push(Step { name: commit, tree });
    }
    // Before the first step: its commit's parent, or HEAD where the change
    // is the index alone; at the history's start, nothing.
    let start = match (&base_tree, steps.first()) {
        (None, _) => None,
        (Some(_), first) => {
            let before =
                first.map_or_else(|| "HEAD".to_owned(), |first| format!("{}^", first.name));
            let tree = held(&before)?;
            Some(Step { name: before, tree })
        }
    };
    steps.push(Step {
        name: "the index".to_owned(),
        tree: repository::index(root, &places).map_err(Unread::Index)?,
    });
    let history = History {
        base: Step {
            name: if base_tree.is_some() {
                base.clone()
            } else {
                "nothing, the history's start".to_owned()
            },
            tree: base_tree.unwrap_or_default(),
        },
        start,
        steps,
        today,
    };
    Ok((base, history))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::Path;

    use atomos_conformance::{Day, Set};

    use super::{CHANGE_RULES, changed, judged, run, today};
    use crate::run::Outcome;

    /// Git asked in `root`, which must agree, with none of a run's own
    /// repository's variables; the scheduled jobs' tests ask it too.
    pub(crate) fn git(root: &Path, arguments: &[&str]) {
        let said = atomos_testkit::run::Run::new("git")
            .args(arguments)
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        assert!(
            said.status.success(),
            "{}",
            String::from_utf8_lossy(&said.stderr)
        );
    }

    /// `text` written to `path` under `root` and staged.
    fn staged(root: &Path, path: &str, text: &str) {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
        std::fs::write(at, text).expect("written");
        git(root, &["add", path]);
    }

    /// The records the rules read (§8), each at its least: a repository
    /// without them is one the records' rule fails -- CONTRIBUTING with the
    /// two tables of §7a the specification's cells are read against.
    const RECORDS: [(&str, &str); 5] = [
        (
            "CONTRIBUTING.md",
            "# Contributing\n\n## \u{a7}7a The test strategy\n\n\
             | Technique | 29119-4 | Its coverage items |\n| --- | --- | --- |\n\
             | `partition` | 5.2.1 | every class |\n\n\
             | Key | Quality | Its requirements state |\n| --- | --- | --- |\n\
             | `functional` | functional suitability: completeness, correctness | behaviour |\n",
        ),
        ("docs/QUESTIONS.md", "| Q-1 | a |\n"),
        ("docs/planning/roadmap.md", "# Roadmap\n"),
        ("docs/measurements/README.md", "# Measurements\n"),
        (
            "docs/decisions/README.md",
            "# Decisions\n\n## Shape\n\n**Status:** proposed | accepted | amended | superseded \
             in part | superseded | absorbed | withdrawn\n\n## Index\n",
        ),
    ];

    /// The day the tests judge on.
    fn day() -> Day {
        Day::from_unix_days(20_809)
    }

    /// A list of one debt, ending on 2027-01-01, ten days after `day`.
    const LIST: &str = "# kind: exceptions\n# columns:\tpath\twhy\n\
                        a.rs\tuntil: 2027-01-01\trow: M0.8\twhy\n";

    /// Stage 1's bound, in its list's form.
    const BOUND: &str = "# kind: data\n# columns:\tbound\tstep\twhy\n240\tM0.213\tmeasured\n";

    /// The roadmap, its row M0.8 planned.
    const ROADMAP: &str = "| M0.8 | planned | 1 | 0 | x |\n";

    /// Verifies: REQ-CI-24. Technique: fault-injection. Oracle: specification.
    /// The job never passes what it could not read (D8): a directory that is no
    /// repository fails it, saying why.
    #[test]
    fn a_directory_that_is_no_repository_fails_saying_why() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let log = directory.path().join("log");
        let outcome = run(
            directory.path(),
            std::fs::File::create(&log).expect("made"),
            Set::Lint,
            false,
            None,
        );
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

    /// Verifies: REQ-CI-24. Technique: partition. Oracle: specification.
    /// Nothing to read where a rule reads is no pass (D8), said for a rule that
    /// reads every file and for one that reads named places.
    #[test]
    fn an_index_without_the_rules_places_fails_whatever_the_set() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        git(root, &["init", "-q"]);
        // Nothing to read: each rule of the set says so, in the order of
        // the one list of rules, a rule of the whole tree as "the tree".
        let (lines, outcome) = judged(root, Set::Lint, false, None, today());
        let Outcome::Failed(why) = outcome else {
            panic!("nothing to read is no pass: {outcome:?}");
        };
        let named: Vec<&str> = why
            .split("; ")
            .map(|unread| unread.split(" read no file: ").next().unwrap_or_default())
            .collect();
        let expected: Vec<String> = atomos_conformance::of(Set::Lint)
            .iter()
            .map(|rule| format!("the rule ({})", rule.cited()))
            .collect();
        assert_eq!(named, expected, "{why}");
        assert_eq!(lines.len(), expected.len(), "each rule said: {lines:?}");
        assert!(
            why.starts_with(
                "the rule (C-FORM-3, \u{a7}5d rule 24) read no file: none of the tree is in"
            ),
            "{why}"
        );
        // A file where some rules read and others do not: the others fail,
        // as they would with no file at all -- each rule whose places, as it
        // declares them, hold no README.md, in the order of the list.
        staged(root, "README.md", "# a page\n");
        let (lines, outcome) = judged(root, Set::Lint, false, None, today());
        let expected: Vec<String> = atomos_conformance::of(Set::Lint)
            .iter()
            .filter(|rule| {
                !rule
                    .places
                    .iter()
                    .any(|place| "README.md".starts_with(place))
            })
            .map(|rule| {
                format!(
                    "  FAIL  the rule ({}) read no file: none of {} is in the index",
                    rule.cited(),
                    rule.places.join(", ")
                )
            })
            .collect();
        assert_eq!(
            lines, expected,
            "each rule that reads no README.md, in the order of the list"
        );
        assert!(matches!(outcome, Outcome::Failed(_)));
    }

    /// Verifies: REQ-CI-24. Technique: state-transition. Oracle: specification.
    /// The rules pass a conformant index and fail a broken one, each finding a
    /// line and each rule named with its id, its class and its paragraph
    /// (decision 0279's form).
    #[test]
    fn the_rules_pass_a_clean_index_and_fail_a_broken_one() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        git(root, &["init", "-q"]);
        // The records at their least, which the records' rule (\u{a7}8 records)
        // reads and finds level, the lock the catalogue's rule reads, and
        // what the rules of errors and tests read.
        for (path, text) in RECORDS {
            staged(root, path, text);
        }
        staged(root, "ci/oracles/packages.lock", "# The lock.\n");
        // The accuracy statement's list, which its rule reads: it holds no crate.
        staged(
            root,
            "ci/accuracy.tsv",
            "# No crate held.\n# kind: data\n# columns:\tcrate\ttypes\twhy\n",
        );
        // A list of `ci/`, which the rules over a change read.
        staged(
            root,
            "ci/a.tsv",
            "# kind: data\n# columns:\tpath\twhy\na.rs\ta fact\n",
        );
        staged(
            root,
            "ci/bench-accepted.tsv",
            "# kind: data\n# columns:\tscenario\tfactor\tbase\twhy\trow\n",
        );
        for (path, text) in linted() {
            staged(root, &path, &text);
        }
        // The registry of generated files, which C-GENERATED-1 reads.
        staged(
            root,
            "ci/generated.tsv",
            "# kind: data\n# columns:\tpath\tgenerator\tinputs\twhy\n",
        );
        // No bound of stage 1's in the index: the lint stage's finding.
        let log = root.join("unbounded.log");
        assert_eq!(
            run(
                root,
                std::fs::File::create(&log).expect("made"),
                Set::Lint,
                true,
                None
            ),
            Outcome::Failed("1 finding(s) of the repository's rules".to_owned())
        );
        let said = std::fs::read_to_string(&log).expect("written");
        assert!(
            said.starts_with("  FAIL  stage 1's bound, ci/stage-one.tsv, is not in the index"),
            "{said}"
        );
        staged(root, "ci/stage-one.tsv", BOUND);
        let log = root.join("clean.log");
        let outcome = run(
            root,
            std::fs::File::create(&log).expect("made"),
            Set::Lint,
            true,
            None,
        );
        let said = std::fs::read_to_string(&log).expect("written");
        assert_eq!(outcome, Outcome::Passed, "{said}");
        assert!(
            said.contains(&format!(
                "{} rule(s) over {} file(s) of the index, and stage 1's bound against the \
                 change's base's: 0 finding(s)",
                atomos_conformance::of(Set::Lint).len(),
                // The records, the lock, the accuracy statement's list, the
                // lists, the registry of generated files, what the rules lint,
                // and stage 1's bound.
                RECORDS.len() + 5 + linted().len() + 1
            )),
            "{said}"
        );
        assert!(
            said.contains("        stage 1's bound 240 s, the change's base holding none"),
            "{said}"
        );
        assert!(
            said.contains(
                "        C-FORM-3, \u{a7}5d rule 24 (P): a derive lists std's traits in std's \
                 order, then serde's, then any other crate's by name, then the error derive\n"
            ),
            "{said}"
        );
        staged(
            root,
            "crates/atomos-ci/src/plan.rs",
            &format!("{PLAN}#[expect(clippy::disallowed_methods, reason = \"r\")]\nfn g() {{}}\n"),
        );
        let log = root.join("broken.log");
        assert_eq!(
            run(
                root,
                std::fs::File::create(&log).expect("made"),
                Set::Lint,
                false,
                None
            ),
            Outcome::Failed("1 finding(s) of the repository's rules".to_owned())
        );
        let said = std::fs::read_to_string(&log).expect("written");
        assert!(
            said.starts_with(
                "  FAIL  crates/atomos-ci/src/plan.rs:6:10: lifts clippy::disallowed_methods"
            ),
            "{said}"
        );
    }

    /// What the rules of errors and tests pass beside the records
    /// ([`RECORDS`]): the lists they hold the tree to, a crate a secret
    /// passes through, a module with its golden cases, and the test kinds'
    /// table, a row for each crate [`linted`] holds.
    const LINTED: &[(&str, &str)] = &[
        (
            "ci/core-paths.tsv",
            "# The core.\n# kind: data\n# columns:\tpath\twhy\ncrates/atomos-ci/src/plan.rs\tthe planner\n",
        ),
        (
            "ci/oracles.tsv",
            "# The oracle groups.\n# kind: data\n# columns:\tcrate\tprograms\t[filter:]\twhy\n",
        ),
        (
            "crates/atomos-secret/Cargo.toml",
            "[package]\nname = \"atomos-secret\"\n",
        ),
        // The specification's book at its least (CONTRIBUTING §7a), which
        // levels every crate the tree holds: the one above.
        (
            "docs/specification/README.md",
            "# The specification\n\n\
             | Code | Area | Ids | Page | Crates and modules |\n| --- | --- | --- | --- | --- |\n\
             | FIXTURE | the fixture | `REQ-FIXTURE-<n>` | -- | `atomos-secret` |\n\n\
             | Path | Level | Requirements | Why |\n| --- | --- | --- | --- |\n\
             | crates/atomos-secret/ | minor | Q-1 | a crate a secret passes through |\n",
        ),
        (
            "docs/specification/sources.md",
            "# Sources\n\n| Source | Newest amendment | Status | Yields |\n| --- | --- | --- | --- |\n\
             | Q-1 | - | in force | none: a fixture |\n",
        ),
        (
            "crates/atomos-modules/src/time.rs",
            "//! The time module.\n\n/// Its id.\npub const ID: ModuleId = ModuleId::new(\"time\");\n",
        ),
        (
            "crates/atomos-modules/tests/golden.rs",
            "#[test]\nfn each_module_writes_its_cases() {\n    let _ = \"time\";\n}\n",
        ),
        ("crates/atomos-modules/tests/golden/time/a.txt", "x\n"),
        (
            "docs/test-kinds.md",
            "| Crate | Unit | Integration | Property | Fuzz |\n| --- | --- | --- | --- | --- |\n\
             | atomos-ci | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n\
             | atomos-config | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n\
             | atomos-desktop-kit | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n\
             | atomos-dyndns | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n\
             | atomos-engine | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n\
             | atomos-keyring | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n\
             | atomos-login | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n\
             | atomos-modules | no -- a fixture | yes | no -- a fixture | no -- a fixture |\n\
             | atomos-secret | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n\
             | atomos-wayland-protocols | no -- a fixture | no -- a fixture | no -- a fixture | no -- a fixture |\n",
        ), // The places of the rules of single files: the processor's level,
        // the modules' contract, and the manual's one directory the kit's
        // Help and a desktop session both name.
        (
            ".cargo/config.toml",
            "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=x86-64-v3\"]\n\n\
             [env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=x86-64-v3\"\n",
        ),
        (
            "crates/atomos-modules/tests/contract.rs",
            "//! The contract.\n",
        ),
        (
            "crates/atomos-desktop-kit/src/help.rs",
            "//! Help.\n\n/// The manual's directory.\npub const DIRECTORY: &str = \"/usr/share/doc/atomos/html\";\n",
        ),
        (
            "crates/atomos-config/src/schema/desktop.rs",
            "//! The desktop.\n\n/// Where the manual is laid.\npub const MANUAL: &str = \"/usr/share/doc/atomos/html\";\n",
        ),
    ];

    /// A file of a crate's source every lint rule passes: its SPDX line and
    /// its `//!` (\u{a7}5d rule 5) above one function.
    const PLAN: &str = "// SPDX-License-Identifier: Apache-2.0\n\n//! A plan.\n\nfn f() {}\n";

    /// The unit module, writing a baseline of one directive (\u{a7}12).
    const UNITS: &str =
        "//! The units.\n\nconst BASELINE: &[(&str, &str)] = &[(\"NoNewPrivileges\", \"yes\")];\n";

    /// What each excepted unit writer writes: a unit's section (\u{a7}12).
    const WRITER: &str = "const UNIT: &str = \"[Unit]\\nDescription=a unit\\n\";\n";

    /// The unit module's page, stating the baseline [`UNITS`] writes.
    const BASELINE: &str = "Every unit gets these:\n\n| Directive | Value | Why |\n| --- | --- | --- \
                            |\n| `NoNewPrivileges` | `yes` | |\n";

    /// What every lint rule passes beside the records ([`RECORDS`]): what
    /// [`LINTED`] and [`DECLARED`] hold, a crate's root and one file of its
    /// source, the protocols' generated code, the programs that write the
    /// journal, the unit module with its page and the unit writers it
    /// excepts, an owner table of no rows with the entries it generates, and
    /// a format table of no rows.
    fn linted() -> Vec<(String, String)> {
        let none = atomos_conformance::owners::Table::default();
        [
            (
                "crates/atomos-ci/src/lib.rs",
                "// SPDX-License-Identifier: Apache-2.0\n\n//! A crate.\n//!\n//! ```\n\
                 //! assert_eq!(1 + 1, 2);\n//! ```\n\nmod plan;\n"
                    .to_owned(),
            ),
            ("crates/atomos-ci/src/plan.rs", PLAN.to_owned()),
            (
                "crates/atomos-config/src/schema/users.rs",
                "//! Users.\n".to_owned(),
            ),
            (
                "crates/atomos-config/src/coherence/users.rs",
                "//! Users.\n".to_owned(),
            ),
            (
                "crates/atomos-wayland-protocols/src/generated/mod.rs",
                "//! Generated.\n".to_owned(),
            ),
            (
                "crates/atomos-dyndns/src/say.rs",
                "//! Saying.\n".to_owned(),
            ),
            (
                "crates/atomos-keyring/src/say.rs",
                "//! Saying.\n".to_owned(),
            ),
            ("crates/atomos-login/src/say.rs", "//! Saying.\n".to_owned()),
            ("crates/atomos-modules/src/systemd/mod.rs", UNITS.to_owned()),
            ("docs/modules/systemd-unit.md", BASELINE.to_owned()),
            (
                "crates/atomos-config/src/expectations/unit_files.rs",
                format!("//! The expectations.\n\n{WRITER}"),
            ),
            (
                "crates/atomos-engine/src/deliver.rs",
                format!("//! The delivery.\n\n{WRITER}"),
            ),
            (
                atomos_conformance::owners::TABLE,
                "# kind: data\n# columns:\tkind\titem\towners\tresolves\twhy\n".to_owned(),
            ),
            (
                atomos_conformance::formats::TABLE,
                "# kind: data\n# columns:\tformat\towner\taccess\tlibraries\tfuzz\t[foreign:]\t[tests:]\twhy\n"
                    .to_owned(),
            ),
            (
                atomos_conformance::owners::CLIPPY,
                atomos_conformance::owners::clippy_entries(&none),
            ),
            (
                atomos_conformance::owners::DENY,
                atomos_conformance::owners::deny_entries(&none),
            ),
        ]
        .into_iter()
        .map(|(path, text)| (path.to_owned(), text))
        .chain(
            LINTED
                .iter()
                .chain(&DECLARED)
                .map(|(path, text)| ((*path).to_owned(), (*text).to_owned())),
        )
        .collect()
    }

    /// The lists the lint rules read beside the records, each declared and
    /// of no row but the one a breaker lays (\u{a7}10), and the fuzz
    /// targets' project of no target.
    const DECLARED: [(&str, &str); 11] = [
        // The fuzz targets' project, of no target, and the debts of the
        // checksummed formats' rule and of the libraries' examples.
        (
            "fuzz/Cargo.toml",
            "[package]\nname = \"atomos-fuzz\"\n\n[workspace]\n",
        ),
        (
            "ci/fuzz-checksums.tsv",
            "# kind: exceptions\n# columns:\ttarget\twhy\n",
        ),
        (
            "ci/root-examples.tsv",
            "# kind: exceptions\n# columns:\tcrate\twhy\n",
        ),
        (
            "ci/macros.tsv",
            "# kind: data\n# columns:\tpath\tmacros\twhy\n",
        ),
        (
            "ci/digests.tsv",
            "# kind: data\n# columns:\tpath\tof\twhy\n",
        ),
        (
            "ci/long-files.tsv",
            "# kind: exceptions\n# columns:\tpath\twhy\n",
        ),
        (
            "ci/own-binaries.tsv",
            "# kind: data\n# columns:\tpath\twhy\n",
        ),
        (
            "ci/foreign-words.tsv",
            "# kind: data\n# columns:\twords\twhy\n",
        ),
        (
            "ci/parser-names.tsv",
            "# kind: data\n# columns:\tpath\twhy\n",
        ),
        (
            "ci/cross-block-modules.tsv",
            "# kind: data\n# columns:\tpath\twhy\n\
             crates/atomos-config/src/expectations/unit_files.rs\tthe unit files a breaker lays\n",
        ),
        (
            "ci/text-readers.tsv",
            "# kind: data\n# columns:\tpath\ttype\tstate\twhy\n",
        ),
    ];

    /// A tree every docs rule passes, its one module page in scope last
    /// checked on 2026-01-01.
    const DOCUMENTS: &[(&str, &str)] = &[
        (
            "crates/atomos-config/src/warnings.rs",
            "entries! {\n    A = \"a\", S, H, C, None, \"t\";\n}\n\nfn f() {\n    A;\n}\n",
        ),
        ("docs/warnings/README.md", "- [a](a.md)\n"),
        ("docs/warnings/a.md", "# a\n"),
        (
            "docs/api/standard.md",
            "| ID | Level | Rule | Source | Check |\n| --- | --- | --- | --- | --- |\n\
             | API-001 | MUST | A rule. | RFC 9110 | review |\n",
        ),
        (
            "docs/database/design.md",
            "| ID | Level | Rule | Source | Check |\n| --- | --- | --- | --- | --- |\n\
             | DDS-001 | MUST | A rule. | A source | review |\n",
        ),
        (
            "docs/database/access.md",
            "| ID | Level | Rule | Source | Check |\n| --- | --- | --- | --- | --- |\n\
             | DAS-001 | MUST | A rule. | A source | test |\n",
        ),
        ("docs/database/review.md", "Holds DDS-001 and DAS-001.\n"),
        (
            "crates/atomos-modules/src/kiosk.rs",
            "pub const ID: ModuleId = ModuleId::new(\"kiosk\");\n",
        ),
        (
            "docs/modules/README.md",
            "| [kiosk](kiosk.md#summary) | k |\n",
        ),
        (
            "docs/modules/kiosk.md",
            "# kiosk\n\n## Summary\n\n## Parameters\n\n## Prerequisites\n\n\
             ## Declared ports\n\n## Hardening\n\n## Tests\n\n## Pitfalls\n\n## Example\n\n\
             ## See also\n\n## Cut to atomos\n\nRead [the guide](https://example.org/guide), \
             measured in [0001](../measurements/0001-kiosk.md).\n\n**Checked:** 2026-01-01\n",
        ),
        ("docs/measurements/0001-kiosk.md", "# 0001\n"),
        // The register of technology choices, a choice of every layer
        // (C-TECHNOLOGY-1), and the records it reads.
        (
            "docs/planning/performance.md",
            "# Performance\n\n## Technology choices\n\n\
             | Layer | Choice | Chosen by | Alternatives compared | Open gap, carried by | \
             Looked at |\n| --- | --- | --- | --- | --- | --- |\n\
             | Kernel interfaces | epoll | [measurement 0001](../measurements/0001-kiosk.md) | another | none | 2026-01-01 |\n\
             | Storage and compression | squashfs | [measurement 0001](../measurements/0001-kiosk.md) | another | none | 2026-01-01 |\n\
             | TLS and HTTP | TLS 1.3 | [measurement 0001](../measurements/0001-kiosk.md) | another | none | 2026-01-01 |\n\
             | Network | nftables | [measurement 0001](../measurements/0001-kiosk.md) | another | none | 2026-01-01 |\n\
             | Journal and logs | journald | [measurement 0001](../measurements/0001-kiosk.md) | another | none | 2026-01-01 |\n\
             | Image format and updates | slots | [measurement 0001](../measurements/0001-kiosk.md) | another | none | 2026-01-01 |\n\
             | Start of the machine | a UKI | [measurement 0001](../measurements/0001-kiosk.md) | another | none | 2026-01-01 |\n\
             | Build | rust-lld | [measurement 0001](../measurements/0001-kiosk.md) | another | none | 2026-01-01 |\n\
             | Test | the runner | [measurement 0001](../measurements/0001-kiosk.md) | another | none | 2026-01-01 |\n\
             | Databases | PostgreSQL | [measurement 0001](../measurements/0001-kiosk.md) | another | none | 2026-01-01 |\n\
             | Rendering | GLES | [measurement 0001](../measurements/0001-kiosk.md) | another | none | 2026-01-01 |\n\
             | Input | libinput | [measurement 0001](../measurements/0001-kiosk.md) | another | none | 2026-01-01 |\n\
             | Codecs | dav1d | [measurement 0001](../measurements/0001-kiosk.md) | another | none | 2026-01-01 |\n\
             | Power | its service | [measurement 0001](../measurements/0001-kiosk.md) | another | none | 2026-01-01 |\n",
        ),
        ("docs/planning/roadmap.md", "# Roadmap\n"),
        ("docs/QUESTIONS.md", "# Questions\n"),
        // The brain's entry, every page reached from it (C-DOCS-1), and the
        // manual's.
        (
            "docs/README.md",
            "# The brain\n\n[The warnings](warnings/README.md), [a](warnings/a.md), \
             [the API](api/standard.md), [the design](database/design.md), \
             [the access](database/access.md), [the review](database/review.md), \
             [the modules](modules/README.md), [the performance](planning/performance.md), \
             [the roadmap](planning/roadmap.md), [the questions](QUESTIONS.md)\n",
        ),
        ("manual/src/SUMMARY.md", "# Summary\n"),
    ];

    /// Verifies: REQ-CI-25. Technique: state-transition. Oracle: specification.
    /// §12e: a page checked more than half a year ago is a skip, which a row of
    /// ci/skips-allowed.tsv allows, a strict run refuses, and a list that
    /// cannot be read fails (§10, D8); the day and the list change.
    #[test]
    fn a_page_due_again_is_a_skip_the_list_judges() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        git(root, &["init", "-q"]);
        for (path, text) in DOCUMENTS {
            staged(root, path, text);
        }
        let row = "docs/modules/*.md was last checked against its sources on *, and is due again \
                   (\u{a7}12e)\tthe rule's own\n";
        staged(root, "ci/skips-allowed.tsv", row);
        let day = |text: &str| Day::written(text).expect("a day");
        let (lines, outcome) = judged(root, Set::Docs, false, None, day("2026-03-01"));
        assert_eq!(outcome, Outcome::Passed, "{lines:?}");
        let (lines, outcome) = judged(root, Set::Docs, false, None, day("2026-12-22"));
        let reason = "docs/modules/kiosk.md was last checked against its sources on 2026-01-01, \
                      355 days ago, and is due again (\u{a7}12e)";
        assert_eq!(
            outcome,
            Outcome::Skipped(vec![reason.to_owned()]),
            "{lines:?}"
        );
        assert_eq!(
            lines[0],
            format!("  SKIP  {reason}\n        allowed: the rule's own")
        );
        let (_, outcome) = judged(root, Set::Docs, true, None, day("2026-12-22"));
        assert_eq!(outcome, Outcome::Failed("1 skip(s) refused".to_owned()));
        staged(root, "ci/skips-allowed.tsv", "a row without why\n");
        let (lines, outcome) = judged(root, Set::Docs, false, None, day("2026-12-22"));
        assert!(matches!(outcome, Outcome::Failed(_)), "{lines:?}");
        assert!(lines[0].contains("line 1"), "{lines:?}");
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
            let said = atomos_testkit::run::Run::new("git")
                .args(["rev-parse", "HEAD^{tree}"])
                .current_dir(root)
                .env_remove("GIT_DIR")
                .env_remove("GIT_INDEX_FILE")
                .timeout(atomos_testkit::timeout::Timeout::Start)
                .output()
                .expect("asked");
            String::from_utf8_lossy(&said.stdout).trim().to_owned()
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

    /// State transition over the history: a base Git's history gave that
    /// is no commit is "nothing before" in a repository with no commit yet
    /// and after its first, and fails in a shallow clone, whose HEAD records
    /// a parent it does not hold; a replacement grafting HEAD onto nothing
    /// does not make it the first. The oracle is the base's rule of
    /// CONTRIBUTING §10 and gap 8 of the noshellrule review.
    /// Verifies: C-LISTS-2
    #[test]
    fn a_base_that_is_no_commit_is_nothing_before_only_at_the_history_s_start() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let commit = |message: &str| {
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
                    message,
                ],
            );
        };
        git(root, &["init", "-q"]);
        staged(root, "ci/a.tsv", LIST);
        let base_of =
            |root: &Path| changed(root, None, day()).map(|(_, history)| history.base.tree.len());
        assert_eq!(base_of(root).expect("no commit yet"), 0);
        commit("one");
        assert_eq!(base_of(root).expect("the first commit"), 0);
        staged(root, "ci/b.tsv", LIST);
        commit("two");
        let cloned = tempfile::tempdir().expect("a directory of the test's own");
        git(
            cloned.path(),
            &[
                "clone",
                "-q",
                "--depth",
                "1",
                &format!("file://{}", root.display()),
                "shallow",
            ],
        );
        let shallow = cloned.path().join("shallow");
        match changed(&shallow, None, day()) {
            Err(error @ super::Unread::Baseless(_)) => {
                let said = atomos_error::said(&error);
                assert!(said.contains("is no commit of the repository"), "{said}");
            }
            other => panic!("a shallow clone's base read as {other:?}"),
        }
        assert!(crate::repository::parentless(root).is_ok_and(|none| !none));
        git(root, &["replace", "--graft", "HEAD"]);
        assert!(crate::repository::parentless(root).is_ok_and(|none| !none));
    }

    /// State transition over a branch of commits off develop: the first
    /// adds a breach, the second takes it out again, the third changes no
    /// place the rules read; the rules find the first commit's breach by its
    /// name though the branch's sum grows nothing, read every commit that
    /// changes a place and the index, and say each step from the base. The
    /// oracle is archreview-r47 R47-3 and CONTRIBUTING §10's C-LISTS-2:
    /// every commit is judged against the one before it.
    /// Verifies: C-LISTS-2
    #[test]
    fn a_change_is_judged_commit_by_commit_from_its_base() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let commit = |message: &str| {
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
                    message,
                ],
            );
        };
        let head = || {
            let said = atomos_testkit::run::Run::new("git")
                .args(["rev-parse", "HEAD"])
                .current_dir(root)
                .env_remove("GIT_DIR")
                .env_remove("GIT_INDEX_FILE")
                .timeout(atomos_testkit::timeout::Timeout::Start)
                .output()
                .expect("asked");
            String::from_utf8_lossy(&said.stdout).trim().to_owned()
        };
        git(root, &["init", "-q", "-b", "develop"]);
        staged(root, "ci/a.tsv", LIST);
        commit("develop");
        let develop = head();
        git(root, &["checkout", "-q", "-b", "block"]);
        staged(
            root,
            "ci/a.tsv",
            &format!("{LIST}b.rs\tuntil: 2027-01-01\trow: M0.8\twhy\n"),
        );
        commit("grows");
        let grows = head();
        staged(root, "ci/a.tsv", LIST);
        commit("shrinks");
        let shrinks = head();
        staged(root, "elsewhere.txt", "nothing the rules read\n");
        commit("elsewhere");
        let (base, history) = changed(root, None, day()).expect("the change read");
        assert_eq!(base, develop);
        let names: Vec<&str> = history
            .steps
            .iter()
            .map(|step| step.name.as_str())
            .collect();
        assert_eq!(names, [grows.as_str(), shrinks.as_str(), "the index"]);
        assert_eq!(
            history.start.as_ref().map(|start| start.name.clone()),
            Some(format!("{grows}^"))
        );
        let found: Vec<String> = atomos_conformance::check_history(CHANGE_RULES, &history)
            .findings
            .iter()
            .map(ToString::to_string)
            .collect();
        let by_grows = format!("-- by {grows}, against {grows}^ (C-LISTS-2, \u{a7}10)");
        assert!(
            found.iter().any(|finding| finding
                .starts_with("ci/a.tsv:4:0: b.rs is a breach the list before had not")
                && finding.ends_with(&by_grows)),
            "{found:?}"
        );
        let said = super::described(&base, &history, &["C-0: introduced".to_owned()], day());
        assert_eq!(
            said[..5],
            [
                format!(
                    "        {} rule(s) over the change, commit by commit from the base {develop} \
                     (1 file(s)): 3 step(s), each against the tree before it, the first against \
                     {grows}^",
                    CHANGE_RULES.len()
                ),
                format!("        step {grows}: 1 file(s)"),
                format!("        step {shrinks}: 1 file(s)"),
                "        step the index: 1 file(s)".to_owned(),
                "  NOTE  C-0: introduced".to_owned(),
            ]
        );
        // The history's start: nothing before the first commit.
        let fresh = tempfile::tempdir().expect("a directory of the test's own");
        git(fresh.path(), &["init", "-q"]);
        staged(fresh.path(), "ci/a.tsv", LIST);
        let (_, history) = changed(fresh.path(), None, day()).expect("no commit yet");
        assert_eq!(history.start, None);
        let said = super::described("HEAD~1", &history, &[], day());
        assert!(
            said[0].ends_with(
                ": 1 step(s), each against the tree before it, the first the history's own \
                 start, against nothing"
            ),
            "{said:?}"
        );
    }

    /// Fault injection over the history a change reads: in a shallow
    /// clone, a commit of the change whose parent the clone does not hold
    /// is no step to compare, and the change cannot be read, saying so. The
    /// oracle is the rule of CONTRIBUTING §10 that a base the rules cannot
    /// read is no pass.
    /// Verifies: C-LISTS-2
    #[test]
    fn a_change_whose_commits_the_clone_does_not_hold_says_so() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("whole");
        std::fs::create_dir(&root).expect("made");
        let commit = |message: &str| {
            git(
                &root,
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
                    message,
                ],
            );
        };
        git(&root, &["init", "-q", "-b", "develop"]);
        staged(&root, "ci/a.tsv", LIST);
        commit("one");
        git(&root, &["checkout", "-q", "-b", "side"]);
        staged(&root, "ci/b.tsv", LIST);
        commit("side");
        git(&root, &["checkout", "-q", "develop"]);
        staged(&root, "ci/c.tsv", LIST);
        commit("two");
        staged(&root, "ci/d.tsv", LIST);
        commit("three");
        git(
            directory.path(),
            &[
                "clone",
                "-q",
                "--depth",
                "1",
                "--no-single-branch",
                &format!("file://{}", root.display()),
                "shallow",
            ],
        );
        let shallow = directory.path().join("shallow");
        git(&shallow, &["checkout", "-q", "develop"]);
        match changed(&shallow, Some("origin/side"), day()) {
            Err(error @ super::Unread::Missing(_)) => {
                let said = atomos_error::said(&error);
                assert!(
                    said.ends_with(
                        "^, a commit of the change or the one before its first, is not in the \
                         repository: a shallow clone, or a history that is gone -- fetch the \
                         history"
                    ),
                    "{said}"
                );
            }
            other => panic!("a missing parent read as {other:?}"),
        }
    }

    /// Example over the repository's own history: the commit each rule
    /// over a change names as its introduction holds what the rule
    /// compares, and its parent does not -- so that the introduction's own
    /// step stands, and a hash written wrong fails here, saying which,
    /// before any change is judged by it. The oracle is Git's history.
    /// Verifies: C-LISTS-2
    #[test]
    fn each_introduction_named_is_the_commit_that_brought_its_subject_in() {
        // Git answers from any directory of the checkout, and reads the
        // history whole: `ci/`, beneath the root, is where it is asked.
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ci");
        for rule in CHANGE_RULES {
            let Some(compared) = rule.compared else {
                continue;
            };
            let present = |revision: &str| {
                let tree = crate::repository::commit(&root, revision, compared.places)
                    .expect("Git read the history")
                    .unwrap_or_else(|| {
                        panic!(
                            "{}: {revision} is no commit of the repository's history",
                            rule.id
                        )
                    });
                (compared.present)(&tree)
            };
            assert_eq!(
                [
                    present(&format!("{}^", compared.introduced)),
                    present(compared.introduced)
                ],
                [false, true],
                "{}: {} is not the commit that brought {} in",
                rule.id,
                compared.introduced,
                compared.subject
            );
        }
    }

    /// Fault injection over the history a change reads: a commit of the
    /// change whose tree cannot be read -- a link where the rules read --
    /// is said as that commit, never as the base. The oracle is the rule of
    /// CONTRIBUTING §10 that a change the rules cannot read is no pass,
    /// and the review of R47-3, that the error names what it could not read.
    /// Verifies: C-LISTS-2
    #[test]
    fn a_commit_of_the_change_that_cannot_be_read_is_said_as_that_commit() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let commit = |message: &str| {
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
                    message,
                ],
            );
        };
        git(root, &["init", "-q", "-b", "develop"]);
        staged(root, "ci/a.tsv", LIST);
        commit("one");
        git(root, &["rm", "-q", "-r", "ci"]);
        staged(root, "elsewhere/a.tsv", LIST);
        std::os::unix::fs::symlink("elsewhere", root.join("ci")).expect("linked");
        git(root, &["add", "ci"]);
        commit("linked");
        let said = atomos_testkit::run::Run::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        let linked = String::from_utf8_lossy(&said.stdout).trim().to_owned();
        match changed(root, Some("HEAD~1"), day()) {
            Err(error @ super::Unread::Step { .. }) => {
                let said = atomos_error::said(&error);
                assert!(
                    said.starts_with(&format!(
                        "{linked}, a commit of the change or the one before its first, could not \
                         be read: "
                    )),
                    "{said}"
                );
            }
            other => panic!("an unread commit read as {other:?}"),
        }
    }

    /// A repository at `root` on the branch `develop`, one commit holding
    /// the clean index of the test above, the list `ci/a.tsv` and the
    /// register of technology choices, its one row looked at on `day`.
    fn develop(root: &Path) {
        git(root, &["init", "-q", "-b", "develop"]);
        staged(root, "crates/atomos-ci/src/plan.rs", "fn f() {}\n");
        staged(root, "ci/a.tsv", LIST);
        // The records at their least, which the records' rule (\u{a7}8
        // records) reads, the roadmap holding the row the list names; the
        // lock the catalogue's rule (\u{a7}13) reads; and what the rules of
        // errors and tests read -- as the clean index of the test above
        // holds them.
        for (path, text) in RECORDS {
            staged(root, path, text);
        }
        staged(root, "docs/planning/roadmap.md", ROADMAP);
        staged(root, "ci/oracles/packages.lock", "# The lock.\n");
        for (path, text) in linted() {
            staged(root, &path, &text);
        }
        staged(root, "ci/stage-one.tsv", BOUND);
        // The registry of generated files, which C-GENERATED-1 reads.
        staged(
            root,
            "ci/generated.tsv",
            "# kind: data\n# columns:\tpath\tgenerator\tinputs\twhy\n",
        );
        // The accuracy statement's list, which its rule reads: it holds no crate.
        staged(
            root,
            "ci/accuracy.tsv",
            "# No crate held.\n# kind: data\n# columns:\tcrate\ttypes\twhy\n",
        );
        // The register of technology choices, looked at on the day of the
        // run (C-TECHNOLOGY-2).
        staged(
            root,
            "docs/planning/performance.md",
            "## Technology choices\n\n| Layer | Choice | Chosen by | Alternatives compared | \
             Open gap, carried by | Looked at |\n| --- | --- | --- | --- | --- | --- |\n\
             | Build | rust-lld | Q-1 | GNU ld | none | 2026-12-22 |\n",
        );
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
        develop(root);
        let (said, outcome) = judged(root, Set::Lint, false, None, day());
        assert_eq!(outcome, Outcome::Passed, "{said:?}");
        assert!(
            said.iter()
                .any(|line| line.starts_with("        C-LISTS-2, \u{a7}10 (B): ")),
            "{said:?}"
        );
        assert!(
            said.iter().any(|line| line.starts_with(&format!(
                "        {} rule(s) over the change, commit by commit from the base ",
                atomos_conformance::CHANGE_RULES.len()
            ))),
            "{said:?}"
        );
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
        let (said, outcome) = judged(root, Set::Lint, false, None, day());
        assert_eq!(
            outcome,
            Outcome::Failed("1 finding(s) of the repository's rules".to_owned())
        );
        assert!(
            said[0].starts_with("  FAIL  ci/a.tsv:4:0: b.rs is a breach the list before had not"),
            "{said:?}"
        );
        let (said, outcome) = judged(root, Set::Lint, false, Some("nowhere"), day());
        assert_eq!(
            outcome,
            Outcome::Failed(
                "the base nowhere is no commit to compare with: name one that exists in \
                 ATOMOS_AFFECTED_BASE"
                    .to_owned()
            ),
            "{said:?}"
        );
        let (_, outcome) = judged(root, Set::Lint, false, Some(":(bad)"), day());
        assert!(
            matches!(outcome, Outcome::Failed(ref why) if why.starts_with("the base :(bad) ")),
            "{outcome:?}"
        );
    }

    /// Verifies: C-TECHNOLOGY-2. Technique: boundary values of the day of
    /// the run, the 60th and the 61st after the register's one look.
    /// Oracle: specification -- a row no change touches lapses with the
    /// calendar into a note of the `lint` stage, never a finding of
    /// C-TECHNOLOGY-2 (archreview-r48, R48-4); the list's debt, ended by
    /// then, is C-LISTS-1's to find.
    #[test]
    fn a_lapsed_row_of_the_register_is_noted_by_the_lint_stage_and_refused_by_none() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        develop(root);
        git(root, &["checkout", "-q", "-b", "block"]);
        let lapse = "  NOTE  1 row(s) of docs/planning/performance.md were last looked at more \
                     than 60 days ago: `cargo xtask schedule run technology-choices` names them \
                     (D-20261224-0545-5)";
        // Judged against develop by name: the history of one commit has no
        // base before it, and every row of it would be the change's own.
        let (said, _) = judged(root, Set::Lint, false, Some("develop"), day().plus(60));
        assert!(!said.iter().any(|line| line == lapse), "{said:?}");
        let (said, _) = judged(root, Set::Lint, false, Some("develop"), day().plus(61));
        assert!(said.iter().any(|line| line == lapse), "{said:?}");
        assert!(
            !said.iter().any(|line| line.contains("(C-TECHNOLOGY-2)")),
            "{said:?}"
        );
    }

    // Requirement: stage 1's bound only ever lowers against the change's
    // base (the coordinator's ruling of 2026-12-23 on review finding 1;
    // decision 0279 sections 4 and 5). Technique: state transition of a
    // branch off develop -- the bound new, held, lowered, raised, written
    // out of its form, the base's out of its form -- and boundary values
    // (one second either side). Oracle: the ruling's "only ever lowers".
    #[test]
    fn stage_one_s_bound_only_ever_lowers_against_the_change_s_base() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let commit = |message: &str| {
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
                    "-a",
                    "-m",
                    message,
                ],
            );
        };
        let form = |bound: &str| {
            format!("# kind: data\n# columns:\tbound\tstep\twhy\n{bound}\tM0.213\tmeasured\n")
        };
        let bound = |bound: &str| {
            staged(root, "ci/stage-one.tsv", &form(bound));
            let (base, history) = changed(root, None, day()).expect("the change read");
            super::stage_one_held(&base, &history.base.tree, history.last())
                .map_err(|unheld| atomos_error::said(&unheld))
        };
        git(root, &["init", "-q", "-b", "develop"]);
        staged(root, "ci/a.tsv", LIST);
        commit("a start");
        // Develop holds no bound yet: the first one is the base's to come.
        assert_eq!(
            bound("240"),
            Ok("stage 1's bound 240 s, the change's base holding none".to_owned())
        );
        commit("the bound");
        git(root, &["checkout", "-q", "-b", "feature"]);
        assert_eq!(
            bound("239"),
            Ok("stage 1's bound 239 s, at most the change's base's 240 s".to_owned())
        );
        assert!(bound("240").is_ok());
        let rose = bound("241");
        assert!(
            rose.as_ref()
                .is_err_and(|finding| finding.starts_with("stage 1's bound rose from 240 s")),
            "{rose:?}"
        );
        let unread = bound("a lot");
        assert!(
            unread
                .as_ref()
                .is_err_and(|finding| finding.starts_with("stage 1's bound could not be read")),
            "{unread:?}"
        );
        // A base whose bound is out of its form: a finding that names it.
        git(root, &["checkout", "-q", "-f", "develop"]);
        staged(root, "ci/stage-one.tsv", "a lot\tM0.213\n");
        commit("a bound out of its form");
        git(root, &["checkout", "-q", "-b", "later"]);
        let malformed = bound("239");
        assert!(
            malformed
                .as_ref()
                .is_err_and(|finding| finding.contains("at the change's base ")
                    && finding.contains("is out of its form")),
            "{malformed:?}"
        );
    }
}
