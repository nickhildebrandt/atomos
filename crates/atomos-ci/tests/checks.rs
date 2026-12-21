// SPDX-License-Identifier: Apache-2.0

//! The checks each stage runs, now that the driver runs the stages (decision
//! 0200). Every stage the driver plans is a job of `ci/legacy.sh`, which
//! runs the stage's function, `stage_<name>`; the checks that function
//! reaches -- called, or handed to `checks_side_by_side` -- are held to
//! `tests/golden/checks/stages.txt`. A check is a function named `check_*`,
//! or one the breakers' list names as the check its breakers break
//! (`flakes_rounds`, `skip`): what can fail a stage, by either name.
//!
//! The golden file was written from `ci/run-all.sh` as it stood at
//! f5c315f82, the last commit whose shell ran the stages itself: the same
//! reading of that script, put where `ci/legacy.sh` is, written with
//! `ATOMOS_BLESS=1 cargo test -p atomos-ci --test checks`. So a check the
//! shell ran and the driver's jobs do not is a failure here, and so is one
//! added without its line. The driver's own additions, which the shell
//! never ran, are named below with why.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::PathBuf;

use atomos_ci::model::Stage;

/// The checks the driver's jobs run that the shell at f5c315f82 did not,
/// each with its stage: the rules added with the driver (decision 0200).
const ADDED: &[(&str, &str)] = &[
    // §5d rule 34's names of property tests, which coverage skips by name
    // and a twin of the same name would be skipped with.
    ("coverage", "check_property_names"),
];

/// The script whose stages the driver's jobs run.
const LEGACY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/legacy.sh");

/// The identifiers of a line of the shell: names a body may call.
fn words(line: &str) -> impl Iterator<Item = &str> {
    line.split(|character: char| !(character.is_ascii_alphanumeric() || character == '_'))
        .filter(|word| !word.is_empty())
}

/// Each function of `script` defined at the start of a line, with the words
/// of its body; a comment line says nothing it calls.
fn functions(script: &str) -> BTreeMap<String, Vec<String>> {
    let mut defined = BTreeMap::new();
    let mut open: Option<(String, Vec<String>)> = None;
    for line in script.lines() {
        if let Some((_, body)) = open.as_mut() {
            if line == "}" {
                if let Some((name, body)) = open.take() {
                    defined.insert(name, body);
                }
            } else if !line.trim_start().starts_with('#') {
                body.extend(words(line).map(str::to_owned));
            }
        } else if let Some(name) = line.strip_suffix("() {")
            && !name.is_empty()
            && name.chars().all(|character| {
                character.is_ascii_lowercase() || character.is_ascii_digit() || character == '_'
            })
        {
            open = Some((name.to_owned(), Vec::new()));
        }
    }
    defined
}

/// The checks the breakers' list of `script` names: the first field of
/// each of its rows, `"<check>|breaker_<name>|..."`.
fn broken(script: &str) -> BTreeSet<String> {
    script
        .lines()
        .filter_map(|line| line.trim_start().strip_prefix('"'))
        .filter_map(|row| row.split_once('|'))
        .filter(|(_, rest)| rest.starts_with("breaker_"))
        .map(|(check, _)| check.to_owned())
        .collect()
}

/// The checks each stage of `script` reaches from its `stage_<name>`.
fn checks(script: &str) -> BTreeMap<String, BTreeSet<String>> {
    let defined = functions(script);
    let broken = broken(script);
    Stage::ALL
        .iter()
        .map(|stage| {
            let mut seen = BTreeSet::new();
            let mut next = vec![format!("stage_{}", stage.word())];
            while let Some(name) = next.pop() {
                if !seen.insert(name.clone()) {
                    continue;
                }
                if let Some(body) = defined.get(&name) {
                    next.extend(
                        body.iter()
                            .filter(|word| defined.contains_key(*word))
                            .cloned(),
                    );
                }
            }
            let reached = seen
                .into_iter()
                .filter(|name| name.starts_with("check_") || broken.contains(name))
                .collect();
            (stage.word().to_owned(), reached)
        })
        .collect()
}

/// The sets as the golden file writes them: a stage a line, its checks
/// after it.
fn written(sets: &BTreeMap<String, BTreeSet<String>>) -> String {
    let mut said = String::new();
    for (stage, checks) in sets {
        let checks: Vec<&str> = checks.iter().map(String::as_str).collect();
        let _ = writeln!(said, "{stage}: {}", checks.join(" "));
    }
    said
}

#[test]
fn the_driver_s_jobs_run_every_check_the_shell_ran() {
    let script = std::fs::read_to_string(LEGACY).expect("ci/legacy.sh read");
    let mut sets = checks(&script);
    // Every stage the driver plans has its function.
    let defined = functions(&script);
    for stage in Stage::ALL {
        assert!(
            defined.contains_key(&format!("stage_{}", stage.word())),
            "ci/legacy.sh defines no stage_{}",
            stage.word()
        );
    }
    // Blessed from the shell at f5c315f82, which had none of them.
    let blessing = std::env::var_os("ATOMOS_BLESS").is_some();
    for (stage, check) in ADDED {
        let set = sets.get_mut(*stage).expect("a stage of the driver's");
        assert!(
            set.remove(*check) || blessing,
            "{stage} no longer reaches {check}"
        );
    }
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden/checks/stages.txt");
    let said = written(&sets);
    if blessing {
        std::fs::write(&path, &said).expect("the golden file written");
    }
    let kept = std::fs::read_to_string(&path).unwrap_or_default();
    let lost: Vec<String> = kept
        .lines()
        .zip(said.lines())
        .filter(|(kept, said)| kept != said)
        .map(|(kept, said)| format!("  the shell: {kept}\n  the jobs:  {said}"))
        .collect();
    assert!(
        kept == said,
        "{} is not the checks the driver's jobs run; a check lost is a regression, one added is \
         written with ATOMOS_BLESS=1:\n{}",
        path.display(),
        lost.join("\n")
    );
}

#[test]
fn a_stage_reaches_its_checks_through_every_function_it_calls() {
    let script = "\
BREAKERS=(
    \"rounds|breaker_rounds_silent|-|said\"
    \"not a row\"
)
stage_commit() {
    # check_named_in_a_comment
    helper
    checks_side_by_side check_beside check_other
}
helper() {
    check_called
    rounds --breakers
    unbroken
}
rounds() {
    true
}
unbroken() {
    true
}
check_called() {
    check_nested
}
check_nested() {
    true
}
check_beside() {
    nested() { check_inside; }
}
check_inside() {
    true
}
check_other() {
    true
}
check_unreached() {
    true
}
checks_side_by_side() {
    true
}
";
    let sets = checks(script);
    let commit: Vec<&str> = sets["commit"].iter().map(String::as_str).collect();
    assert_eq!(
        commit,
        [
            "check_beside",
            "check_called",
            "check_inside",
            "check_nested",
            "check_other",
            "rounds"
        ]
    );
    // A stage with no function reaches nothing.
    assert!(sets["format"].is_empty());
    assert_eq!(written(&sets).lines().count(), Stage::ALL.len());
}
