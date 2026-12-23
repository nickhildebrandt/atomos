// SPDX-License-Identifier: Apache-2.0

//! The rules jobs of the driver's own -- the lint, unsafe and docs stages'
//! -- each a set of the repository's rules (`atomos-conformance`) over the
//! files of the index they read.

use std::fs::File;
use std::path::Path;

use atomos_conformance::Set;

use crate::run::Outcome;

/// The rules of `set` over the index of the repository at `root`, what
/// they found written to `log`, a line each, and how the job came out: a
/// skip a rule's set makes by design -- a page due to be checked again
/// (§12e) -- judged by `ci/skips-allowed.tsv` as the index holds it, and in
/// a `strict` run a failure.
#[must_use]
pub fn run(root: &Path, log: File, set: Set, strict: bool) -> Outcome {
    let (lines, outcome) = judged(root, set, strict, today());
    crate::run::written(log, &lines);
    outcome
}

/// What [`run`] writes, and how the job comes out, `today` the run's day.
fn judged(root: &Path, set: Set, strict: bool, today: Day) -> (Vec<String>, Outcome) {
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
        let lines = unread.iter().map(|why| format!("  FAIL  {why}")).collect();
        return (lines, Outcome::Failed(unread.join("; ")));
    }
    let findings = atomos_conformance::check(&rules, &tree);
    let mut lines: Vec<String> = findings
        .iter()
        .map(|finding| format!("  FAIL  {finding}"))
        .collect();
    let reasons = match set {
        Set::Docs => atomos_conformance::documents::due_again(&tree, today),
        Set::Lint | Set::Unsafe => Vec::new(),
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

/// A day of the calendar, UTC: what the rules' clock-bound parts are
/// handed, never read by a rule itself.
pub type Day = atomos_conformance::documents::Day;

/// Today, UTC, from the system's clock.
fn today() -> Day {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    Day::from_unix_days(i64::try_from(seconds / 86_400).unwrap_or(i64::MAX))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_conformance::Set;

    use super::{Day, judged, run, today};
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
        let (lines, outcome) = judged(root, Set::Lint, false, today());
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
        let (lines, outcome) = judged(root, Set::Lint, false, today());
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
        assert_eq!(lines, expected);
        assert!(
            lines.contains(
                &"  FAIL  the rule of \u{a7}8 index ids read no file: none of docs/QUESTIONS.md, \
                  docs/decisions/README.md, docs/measurements/README.md, \
                  docs/planning/roadmap.md is in the index"
                    .to_owned()
            ),
            "{lines:?}"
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
        for (path, text) in clean() {
            staged(root, &path, &text);
        }
        let log = root.join("clean.log");
        assert_eq!(
            run(
                root,
                std::fs::File::create(&log).expect("made"),
                Set::Lint,
                true
            ),
            Outcome::Passed
        );
        let said = std::fs::read_to_string(&log).expect("written");
        assert!(
            said.contains(&format!(
                "{} rule(s) over {} file(s) of the index: 0 finding(s)",
                atomos_conformance::of(Set::Lint).len(),
                clean().len()
            )),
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
                false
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

    /// An index every lint rule passes: a crate's root and one file of its
    /// source, the questions' index, the lists the rules read, the
    /// protocols' generated code, the programs that write the journal, the
    /// unit module with its page and the unit writers it excepts, and an
    /// owner table of no rows with the entries it generates.
    fn clean() -> Vec<(String, String)> {
        let none = atomos_conformance::owners::Table::default();
        [
            (
                "crates/atomos-ci/src/lib.rs",
                "// SPDX-License-Identifier: Apache-2.0\n\n//! A crate.\n\nmod plan;\n".to_owned(),
            ),
            ("crates/atomos-ci/src/plan.rs", PLAN.to_owned()),
            ("docs/QUESTIONS.md", "| Q-1 | a question |\n".to_owned()),
            ("ci/macros.tsv", "# none\n".to_owned()),
            ("ci/long-files.tsv", String::new()),
            ("ci/own-binaries.tsv", String::new()),
            ("ci/foreign-words.tsv", "# None.\n".to_owned()),
            ("ci/parser-names.tsv", "# None.\n".to_owned()),
            ("ci/cross-block-modules.tsv", "# None.\n".to_owned()),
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
            (atomos_conformance::owners::TABLE, String::new()),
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
            "pub const ID: &str = \"kiosk\";\n",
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
        let day = |year, month, day| Day::new(year, month, day).expect("a day");
        let (lines, outcome) = judged(root, Set::Docs, false, day(2026, 3, 1));
        assert_eq!(outcome, Outcome::Passed, "{lines:?}");
        let (lines, outcome) = judged(root, Set::Docs, false, day(2026, 12, 22));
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
        let (_, outcome) = judged(root, Set::Docs, true, day(2026, 12, 22));
        assert_eq!(outcome, Outcome::Failed("1 skip(s) refused".to_owned()));
        staged(root, "ci/skips-allowed.tsv", "a row without why\n");
        let (lines, outcome) = judged(root, Set::Docs, false, day(2026, 12, 22));
        assert!(matches!(outcome, Outcome::Failed(_)), "{lines:?}");
        assert!(lines[0].contains("line 1"), "{lines:?}");
    }
}
