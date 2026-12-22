// SPDX-License-Identifier: Apache-2.0

//! The lint stage's job of the driver's own: the repository's rules
//! (`atomos-conformance`) over the files of the index they read.

use std::fs::File;
use std::io::Write as _;
use std::path::Path;

use crate::run::Outcome;

/// The rules over the index of the repository at `root`, what they found
/// written to `log`, a line each, and how the job came out.
#[must_use]
pub fn run(root: &Path, log: File) -> Outcome {
    let rules = atomos_conformance::RULES;
    let tree = match crate::repository::index(root, &atomos_conformance::places(rules)) {
        Ok(tree) => tree,
        Err(error) => {
            let why = format!(
                "the index could not be read: {}",
                atomos_error::said(&error)
            );
            written(log, &[format!("  FAIL  {why}")]);
            return Outcome::Failed(why);
        }
    };
    // Nothing to read where the rules read is no pass (defect D8 of the CI
    // research): the places moved, or the index is not the repository's.
    if tree.is_empty() {
        let why = format!(
            "the rules read no file: none of {} is in the index",
            atomos_conformance::places(rules).join(", ")
        );
        written(log, &[format!("  FAIL  {why}")]);
        return Outcome::Failed(why);
    }
    let findings = atomos_conformance::check(rules, &tree);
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
        lines.push(format!("        {}: {}", rule.paragraph, rule.holds));
    }
    written(log, &lines);
    if findings.is_empty() {
        Outcome::Passed
    } else {
        Outcome::Failed(format!(
            "{} finding(s) of the repository's rules",
            findings.len()
        ))
    }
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
    use super::run;
    use crate::run::Outcome;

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

    #[test]
    fn the_rules_pass_a_clean_index_and_fail_a_broken_one() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let git = |arguments: &[&str]| {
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
        };
        git(&["init", "-q"]);
        let log = root.join("empty.log");
        assert!(
            matches!(run(root, std::fs::File::create(&log).expect("made")), Outcome::Failed(ref why) if why.starts_with("the rules read no file: none of ci/bench-accepted.tsv, crates/atomos-ci/, ")),
            "nothing to read is no pass"
        );
        std::fs::create_dir_all(root.join("crates/atomos-ci/src")).expect("made");
        std::fs::write(root.join("crates/atomos-ci/src/plan.rs"), "fn f() {}\n").expect("written");
        std::fs::create_dir_all(root.join("ci")).expect("made");
        std::fs::write(root.join("ci/bench-accepted.tsv"), "# none\n").expect("written");
        git(&["add", "."]);
        let log = root.join("clean.log");
        assert_eq!(
            run(root, std::fs::File::create(&log).expect("made")),
            Outcome::Passed
        );
        let said = std::fs::read_to_string(&log).expect("written");
        assert!(
            said.contains("over 2 file(s) of the index: 0 finding(s)"),
            "{said}"
        );
        std::fs::write(
            root.join("crates/atomos-ci/src/plan.rs"),
            "fn f() { std::process::Command::new(\"git\"); }\n",
        )
        .expect("written");
        git(&["add", "."]);
        let log = root.join("broken.log");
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
}
