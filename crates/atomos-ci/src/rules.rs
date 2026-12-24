// SPDX-License-Identifier: Apache-2.0

//! The rules jobs of the driver's own -- the lint, unsafe and docs stages'
//! -- each a set of the repository's rules (`atomos-conformance`) over the
//! files of the index they read; the lint stage's also the rules over a
//! change, over the index against the change's base ([`crate::base`]),
//! read from Git's objects, and with them stage 1's bound, which only ever
//! lowers against the base's ([`crate::times::loosened`]). Without a base
//! the lint stage fails, saying how to give one: never a comparison with
//! nothing that finds nothing.

use std::fs::File;
use std::path::Path;

use atomos_conformance::{CHANGE_RULES, Change, Day, Rule, Set, Tree};

use crate::base::{self, Base};
use crate::run::Outcome;
use crate::{repository, times};

/// The rules of `set` over the index of the repository at `root`, what
/// they found written to `log`, a line each, and how the job came out: a
/// skip a rule's set makes by design -- a page due to be checked again
/// (§12e) -- judged by `ci/skips-allowed.tsv` as the index holds it, and in
/// a `strict` run a failure. The lint set's job judges the change too,
/// against the base `named`, the one the run was given
/// (`ATOMOS_AFFECTED_BASE`, read once where it starts: the driver's, which
/// it resolved), or where none is the one Git's history says
/// ([`base::resolved`]): no environment is read here, so that a test of
/// the job in a repository of its own is given none of a run's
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
                let lines = vec![
                    format!("  FAIL  {why}"),
                    format!("        \u{2192} {}", error.remedy()),
                ];
                return (lines, Outcome::Failed(why));
            }
        }
    } else {
        None
    };
    let mut findings: Vec<String> = atomos_conformance::check(&rules, &tree)
        .iter()
        .map(ToString::to_string)
        .collect();
    if let Some((_, change)) = &change {
        findings.extend(
            atomos_conformance::check_change(CHANGE_RULES, change)
                .iter()
                .map(ToString::to_string),
        );
    }
    // Stage 1's bound, held to the change's base's with the change.
    let held = change
        .as_ref()
        .map(|(base, change)| stage_one_held(base, change));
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
    if let Some((base, change)) = &change {
        lines.extend(described(base, change, today));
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
                "the rule of {} read no file: none of {} is in the index",
                rule.paragraph,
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
            rule.paragraph,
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

/// Stage 1's bound in the index of `change` against the one at its `base`
/// ([`times::loosened`]): the line that says it held.
///
/// # Errors
///
/// [`Unheld`]: a bound that rose, or one that is not there or out of its
/// form.
fn stage_one_held(base: &Base, change: &Change) -> Result<String, Unheld> {
    let read = |tree: &Tree| {
        tree.file(times::STAGE_ONE)
            .map(|bytes| times::Bound::read(&String::from_utf8_lossy(bytes)))
    };
    let bound = read(&change.tree)
        .ok_or(Unheld::Unwritten)?
        .map_err(Unheld::Unread)?;
    let at_base = read(&change.base)
        .transpose()
        .map_err(|source| Unheld::Malformed {
            base: base.compared().to_owned(),
            source,
        })?;
    Ok(times::loosened(at_base.as_ref(), &bound)?)
}

/// The lines that say the rules over `change` against `base`, and the
/// exceptions of its lists and the makeshifts that end soon after `today`.
fn described(base: &Base, change: &Change, today: Day) -> Vec<String> {
    let mut lines = vec![format!(
        "        {} rule(s) over the change: {} file(s) of the index against {} of the base, {base}",
        CHANGE_RULES.len(),
        change.tree.len(),
        change.base.len()
    )];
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
            .into_iter()
            .chain(atomos_conformance::makeshift::ending(&change.tree, today))
            .map(|ending| format!("  NOTE  {ending}")),
    );
    lines
}

/// Today, UTC, from the system's clock.
fn today() -> Day {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    Day::from_unix_days(i64::try_from(seconds / 86_400).unwrap_or(i64::MAX))
}

/// Why the change the rules over a change read could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// The change has no base to compare with.
    #[error("the change has no base to compare with")]
    Baseless(#[from] base::Baseless),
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

impl Unread {
    /// What to do about it.
    #[must_use]
    pub fn remedy(&self) -> String {
        match self {
            Self::Baseless(baseless) => baseless.remedy(),
            Self::BaseTree { .. } | Self::Index(_) => {
                "make the repository readable (git status says why) and run the stage again"
                    .to_owned()
            }
        }
    }
}

/// The change the rules over a change read, and its base: the places they
/// read in the index of the repository at `root` and in its base --
/// `named`, or the one Git's history says ([`base::resolved`]) -- and
/// `today`. A base where nothing is before is the empty tree: the start
/// of the history alone.
///
/// # Errors
///
/// No base, or Git could not read the base's tree or the index.
fn changed(root: &Path, named: Option<&str>, today: Day) -> Result<(Base, Change), Unread> {
    // And stage 1's bound, held to the base's (stage_one_held).
    let mut places = atomos_conformance::change_places(CHANGE_RULES);
    places.push(times::STAGE_ONE);
    let base = base::resolved(root, named)?;
    let base_tree = match base.commit() {
        Some(commit) => {
            repository::committed(root, commit, &places).map_err(|source| Unread::BaseTree {
                base: commit.to_owned(),
                source,
            })?
        }
        None => atomos_conformance::Tree::new(),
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

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_conformance::{Day, Set};

    use super::{changed, judged, run, today};
    use crate::run::Outcome;

    /// Git asked in `root`.
    fn git(root: &Path, arguments: &[&str]) {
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
            .map(|rule| format!("the rule of {}", rule.paragraph))
            .collect();
        assert_eq!(named, expected, "{why}");
        assert_eq!(lines.len(), expected.len(), "each rule said: {lines:?}");
        assert!(
            why.starts_with("the rule of \u{a7}5d rule 24 read no file: none of the tree is in"),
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
                    "  FAIL  the rule of {} read no file: none of {} is in the index",
                    rule.paragraph,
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
    /// line and each rule named with its paragraph and class (decision 0279's
    /// form).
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
                // The records, the lock, the lists, the registry of generated
                // files, what the rules lint, and stage 1's bound.
                RECORDS.len() + 4 + linted().len() + 1
            )),
            "{said}"
        );
        assert!(
            said.contains("        stage 1's bound 240 s, the change's base holding none"),
            "{said}"
        );
        assert!(said.contains("        \u{a7}5d rule 24 (P): "), "{said}");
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
    /// [`LINTED`] holds, a crate's root and one file of its source, the
    /// lists the rules read, each declared (\u{a7}10), the protocols'
    /// generated code, the programs that write the journal, the unit module
    /// with its page and the unit writers it excepts, and an owner table of
    /// no rows with the entries it generates.
    fn linted() -> Vec<(String, String)> {
        let none = atomos_conformance::owners::Table::default();
        [
            (
                "crates/atomos-ci/src/lib.rs",
                "// SPDX-License-Identifier: Apache-2.0\n\n//! A crate.\n\nmod plan;\n".to_owned(),
            ),
            ("crates/atomos-ci/src/plan.rs", PLAN.to_owned()),
            (
                "ci/macros.tsv",
                "# kind: data\n# columns:\tpath\tmacros\twhy\n".to_owned(),
            ),
            (
                "ci/digests.tsv",
                "# kind: data\n# columns:\tpath\tof\twhy\n".to_owned(),
            ),
            (
                "ci/long-files.tsv",
                "# kind: exceptions\n# columns:\tpath\twhy\n".to_owned(),
            ),
            (
                "ci/own-binaries.tsv",
                "# kind: data\n# columns:\tpath\twhy\n".to_owned(),
            ),
            (
                "ci/foreign-words.tsv",
                "# kind: data\n# columns:\twords\twhy\n".to_owned(),
            ),
            (
                "ci/parser-names.tsv",
                "# kind: data\n# columns:\tpath\twhy\n".to_owned(),
            ),
            (
                "ci/cross-block-modules.tsv",
                "# kind: data\n# columns:\tpath\twhy\n".to_owned(),
            ),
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
                "crates/atomos-config/src/expectations/mod.rs",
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
                .map(|(path, text)| ((*path).to_owned(), (*text).to_owned())),
        )
        .collect()
    }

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
        // The brain's entry, every page reached from it (C-DOCS-1), and the
        // manual's.
        (
            "docs/README.md",
            "# The brain\n\n[The warnings](warnings/README.md), [a](warnings/a.md), \
             [the API](api/standard.md), [the design](database/design.md), \
             [the access](database/access.md), [the review](database/review.md), \
             [the modules](modules/README.md)\n",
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
            Err(error @ (super::Unread::BaseTree { .. } | super::Unread::Index(_))) => {
                assert_eq!(
                    error.remedy(),
                    "make the repository readable (git status says why) and run the stage again"
                );
                atomos_error::said(&error)
            }
            Err(error) => atomos_error::said(&error),
        };
        assert!(
            refused(None).starts_with(
                "the change has no base to compare with: Git could not say where the change \
                 begins: "
            ),
            "no repository"
        );
        git(root, &["init", "-q", "-b", "develop"]);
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
        let asked = |revision: &str| {
            let said = atomos_testkit::run::Run::new("git")
                .args(["rev-parse", revision])
                .current_dir(root)
                .env_remove("GIT_DIR")
                .env_remove("GIT_INDEX_FILE")
                .timeout(atomos_testkit::timeout::Timeout::Start)
                .output()
                .expect("asked");
            String::from_utf8_lossy(&said.stdout).trim().to_owned()
        };
        let (head, tree) = (asked("HEAD"), asked("HEAD^{tree}"));
        std::fs::write(root.join(".git/index"), "garbled").expect("written");
        assert!(
            refused(Some("HEAD")).starts_with("the index could not be read: "),
            "a garbled index"
        );
        std::fs::remove_file(root.join(format!(".git/objects/{}/{}", &tree[..2], &tree[2..])))
            .expect("removed");
        assert!(
            refused(Some("HEAD")).starts_with(&format!("the base {head} could not be read: ")),
            "a tree gone"
        );
    }

    /// State transition over the history: nothing before is the empty tree
    /// in a repository with no commit yet and after develop's first, and
    /// no base in a shallow clone, whose HEAD records a parent it does not
    /// hold; a replacement grafting HEAD onto nothing changes neither, the
    /// history read as written. The oracle is the base's rule of
    /// CONTRIBUTING \u{a7}10 and gap 8 of the noshellrule review.
    /// Verifies: C-LISTS-2, REQ-CI-654
    #[test]
    fn nothing_before_is_the_history_s_start_alone() {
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
        let base_of = |root: &Path| changed(root, None, day()).map(|(_, change)| change.base.len());
        assert_eq!(base_of(root).expect("no commit yet"), 0);
        commit("one");
        assert_eq!(base_of(root).expect("the first commit"), 0);
        staged(root, "ci/b.tsv", LIST);
        commit("two");
        assert_eq!(base_of(root).expect("the last commit's parent"), 1);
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
                assert!(said.contains("a shallow clone"), "{said}");
            }
            other => panic!("a shallow clone's base read as {other:?}"),
        }
        git(root, &["replace", "--graft", "HEAD"]);
        assert_eq!(base_of(root).expect("the parent as written"), 1);
    }

    /// A repository of the test's own at `root`, on develop, its one
    /// commit the clean index of the test above with the list of one debt
    /// ([`LIST`]) and the roadmap holding its row: the commit, in full.
    fn developed(root: &Path) -> String {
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
        let said = atomos_testkit::run::Run::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        String::from_utf8_lossy(&said.stdout).trim().to_owned()
    }

    /// The line `said` holds that says the rules over the change and their
    /// base, `base` as the line says it.
    fn against(said: &[String], base: &str) -> bool {
        said.iter().any(|line| {
            line.starts_with(&format!(
                "        {} rule(s) over the change: ",
                atomos_conformance::CHANGE_RULES.len()
            )) && line.ends_with(&format!(" of the base, {base}"))
        })
    }

    /// The list grown by a debt: the block's change.
    fn grown(root: &Path) {
        staged(
            root,
            "ci/a.tsv",
            &format!("{LIST}b.rs\tuntil: 2027-01-01\trow: M0.8\twhy\n"),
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
        let develop = developed(root);
        let (said, outcome) = judged(root, Set::Lint, false, None, day());
        assert_eq!(outcome, Outcome::Passed, "{said:?}");
        assert!(
            said.iter()
                .any(|line| line.starts_with("        C-LISTS-2 (B): ")),
            "{said:?}"
        );
        assert!(
            said.iter().any(|line| line.starts_with(&format!(
                "        {} rule(s) over the change: ",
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
        grown(root);
        let (said, outcome) = judged(root, Set::Lint, false, None, day());
        assert_eq!(
            outcome,
            Outcome::Failed("1 finding(s) of the repository's rules".to_owned())
        );
        assert!(
            said[0].starts_with("  FAIL  ci/a.tsv:4:0: b.rs is a breach the base's list had not"),
            "{said:?}"
        );
        // Against HEAD, develop's commit the block is staged on: the base
        // said with what it is.
        let staged_on =
            format!("{develop}, HEAD: a commit of develop, its tracked files' changes against it");
        assert!(against(&said, &staged_on), "{said:?}");
        let (said, outcome) = judged(root, Set::Lint, false, Some("nowhere"), day());
        let unknown = "the change has no base to compare with: ATOMOS_AFFECTED_BASE names \
                       nowhere, which is no commit of the repository";
        assert_eq!(outcome, Outcome::Failed(unknown.to_owned()), "{said:?}");
        assert_eq!(
            said,
            [
                format!("  FAIL  {unknown}"),
                "        \u{2192} name in ATOMOS_AFFECTED_BASE the commit the change begins at, \
                 one HEAD is built on"
                    .to_owned()
            ]
        );
        let (_, outcome) = judged(root, Set::Lint, false, Some(":(bad)"), day());
        assert!(
            matches!(outcome, Outcome::Failed(ref why) if why.ends_with("names :(bad), which is no commit of the repository")),
            "{outcome:?}"
        );
    }

    /// State transition over the base: a block's commit on a branch whose
    /// develop is gone, no base named, then develop's commit named; the
    /// oracle is REQ-CI-654 and C-LISTS-2 -- red without a base, saying how
    /// to give one, never the last commit alone, which holds no row of the
    /// block; with one, the block's row found and the base said as the one
    /// compared with.
    /// Verifies: C-LISTS-2, REQ-CI-654
    #[test]
    fn a_change_without_a_base_is_red_and_one_given_finds_the_block_s_row() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let develop = developed(root);
        git(root, &["checkout", "-q", "-b", "block"]);
        grown(root);
        // No develop and no base named: red, saying how to give one --
        // never the last commit alone, which holds no row of the block.
        git(root, &["branch", "-q", "-m", "develop", "elsewhere"]);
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
                "the block",
            ],
        );
        let (said, outcome) = judged(root, Set::Lint, false, None, day());
        assert_eq!(
            outcome,
            Outcome::Failed(
                "the change has no base to compare with: ATOMOS_AFFECTED_BASE is not set, and \
                 the repository has no branch develop to part from"
                    .to_owned()
            ),
            "{said:?}"
        );
        assert!(
            said[1].contains("git fetch <remote> develop:develop"),
            "{said:?}"
        );
        // The base given: the new debt row found against it, and the base
        // said as the one compared with.
        let (said, outcome) = judged(root, Set::Lint, false, Some(&develop), day());
        assert_eq!(
            outcome,
            Outcome::Failed("1 finding(s) of the repository's rules".to_owned()),
            "{said:?}"
        );
        assert!(
            said[0].starts_with("  FAIL  ci/a.tsv:4:0: b.rs is a breach the base's list had not"),
            "{said:?}"
        );
        let given = format!("{develop}, as ATOMOS_AFFECTED_BASE holds it");
        assert!(against(&said, &given), "{said:?}");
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
            let (base, change) = changed(root, None, day()).expect("the change read");
            super::stage_one_held(&base, &change).map_err(|unheld| atomos_error::said(&unheld))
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
