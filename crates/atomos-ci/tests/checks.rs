// SPDX-License-Identifier: Apache-2.0

//! The checks each stage runs, now that the driver runs the stages (decision
//! 0200). Every stage the driver plans a job of `ci/legacy.sh` for runs the
//! stage's function, `stage_<name>`; the checks that function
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
//! never ran, are named below with why. A stage whose jobs are the
//! driver's alone -- the replay of the fuzz targets' corpora -- has no
//! function of the shell's, and its own tests (`tests/replay.rs`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::PathBuf;

use atomos_ci::machine::Machine;
use atomos_ci::model::Stage;
use atomos_ci::plan::{self, Asked, GIB, Work};

/// The checks the driver's jobs run that the shell at f5c315f82 did not,
/// each with its stage: the rules added with the driver (decision 0200).
const ADDED: &[(&str, &str)] = &[
    // §5d rule 34's names of property tests, which coverage skips by name
    // and a twin of the same name would be skipped with.
    ("coverage", "check_property_names"),
];

/// The checks the shell ran that are rules of the driver's own now, each
/// with the rule it became: gone from the script and from the golden file,
/// and held here to the rule that runs instead, so that a port is never a
/// check lost.
const PORTED: &[(&str, &str)] = &[
    ("check_temporary_exceptions", "C-LISTS-1"),
    ("check_machine_figures", "C-LISTS-2"),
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
    bodies(script)
        .into_iter()
        .map(|(name, lines)| {
            let words = lines
                .iter()
                .flat_map(|line| words(line))
                .map(str::to_owned)
                .collect();
            (name, words)
        })
        .collect()
}

/// Each function of `script` defined at the start of a line, with the lines
/// of its body but its comments.
fn bodies(script: &str) -> BTreeMap<String, Vec<&str>> {
    let mut defined = BTreeMap::new();
    let mut open: Option<(String, Vec<&str>)> = None;
    for line in script.lines() {
        if let Some((_, body)) = open.as_mut() {
            if line == "}" {
                if let Some((name, body)) = open.take() {
                    defined.insert(name, body);
                }
            } else if !line.trim_start().starts_with('#') {
                body.push(line);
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

/// The stages the driver plans a job of `ci/legacy.sh` for.
fn of_the_shell() -> Vec<Stage> {
    let machine = Machine {
        cores: 8,
        memory: 16 * GIB,
        key: "builder".to_owned(),
    };
    Stage::ALL
        .into_iter()
        .filter(|stage| {
            let asked = Asked {
                stages: vec![*stage],
                ..Asked::default()
            };
            plan::plan(&asked, &machine)
                .jobs
                .iter()
                .any(|job| matches!(job.work, Work::Legacy { .. }))
        })
        .collect()
}

/// The checks each stage of the shell in `script` reaches from its
/// `stage_<name>`.
fn checks(script: &str) -> BTreeMap<String, BTreeSet<String>> {
    let defined = functions(script);
    let broken = broken(script);
    of_the_shell()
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
    // Every stage the driver plans a job of the shell for has its
    // function; the replay alone is the driver's.
    let defined = functions(&script);
    assert_eq!(
        Stage::ALL
            .into_iter()
            .filter(|stage| !of_the_shell().contains(stage))
            .collect::<Vec<_>>(),
        [Stage::Replay]
    );
    for stage in of_the_shell() {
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
    for (check, rule) in PORTED {
        assert!(
            !defined.contains_key(*check),
            "{check} is the rule {rule} now, and ci/legacy.sh still defines it"
        );
        assert!(
            atomos_conformance::CHANGE_RULES
                .iter()
                .any(|held| held.paragraph == *rule),
            "{check} became the rule {rule}, which the driver does not run"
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
    assert_eq!(written(&sets).lines().count(), of_the_shell().len());
}

/// Whether `line` runs a test program, named by a variable, for its
/// listing: `"$binary" --list`, `"${binary}" --list` or `$binary --list`,
/// where a message that only names the command -- `"$binary --list ..."`,
/// its quote opened before the variable and closed after the flag -- does
/// not.
fn lists_a_test_program(line: &str) -> bool {
    line.match_indices(" --list").any(|(at, _)| {
        let before = &line[..at];
        let command = before
            .rsplit(|character: char| character.is_whitespace() || "(|;&".contains(character))
            .next()
            .unwrap_or_default();
        let unquoted = command
            .strip_prefix('"')
            .and_then(|command| command.strip_suffix('"'))
            .unwrap_or(command);
        let name = unquoted
            .strip_prefix("${")
            .and_then(|name| name.strip_suffix('}'))
            .or_else(|| unquoted.strip_prefix('$'));
        !unquoted.contains('"')
            && name.is_some_and(|name| {
                !name.is_empty()
                    && name
                        .chars()
                        .all(|character| character.is_ascii_alphanumeric() || character == '_')
            })
    })
}

/// §5d rule 33: an ignored test run by its name without `--ignored` is not
/// run, and its program exits 0. A stage that lists a test program's tests
/// and runs each by its name took an ignored one for passed, as the effect
/// stage did until the hermeticdns review's finding 5 (2026-12-22): it
/// listed with `--list` alone. So every stage lists through one function,
/// `tests_to_run`, which hands both listings to the driver's `gating`
/// ([`atomos_ci::listing`]), and no other function lists a program.
#[test]
fn every_stage_lists_a_test_program_through_the_driver_s_gating() {
    let script = std::fs::read_to_string(LEGACY).expect("ci/legacy.sh read");
    let bodies = bodies(&script);
    let listing: Vec<&str> = bodies
        .iter()
        .filter(|(_, lines)| lines.iter().any(|line| lists_a_test_program(line)))
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(
        listing,
        ["tests_to_run"],
        "a function of ci/legacy.sh lists a test program's tests itself"
    );
    assert!(
        bodies["tests_to_run"]
            .iter()
            .any(|line| line.contains("| \"$ATOMOS_CI_DRIVER\" gating ")),
        "tests_to_run no longer hands the listing to the driver's gating"
    );
    for (name, lines) in &bodies {
        for line in lines {
            assert!(
                !line.contains("run_acceptance")
                    || !line.contains("--ignored")
                    || name == "stage_measurements",
                "{name} runs ignored tests, which only the measurements stage runs: {line}"
            );
        }
    }
}

#[test]
fn a_listing_is_told_from_a_message_that_names_one() {
    assert!(lists_a_test_program(
        "    mapfile -t tests < <(\"$binary\" --list --format terse 2>/dev/null)"
    ));
    assert!(lists_a_test_program(
        "        listed=\"$(\"$binary\" --list --format terse | sed -n 's/: test$//p')\""
    ));
    assert!(!lists_a_test_program(
        "        action \"$binary --list --format terse, and with --ignored, say why\""
    ));
    assert!(lists_a_test_program(
        "    \"${binary}\" --list --format terse"
    ));
    assert!(lists_a_test_program(
        "    out=$($binary --list --format terse)"
    ));
    assert!(lists_a_test_program("    true | $1 --list"));
    assert!(!lists_a_test_program("    cargo xtask ci \"\" --list"));
    assert!(!lists_a_test_program("    cargo xtask ci --list"));
    assert!(!lists_a_test_program("    \"$binary\"--list"));
    assert!(!lists_a_test_program("    true"));
    let script = "\
tests_to_run() {
    # \"$1\" --list in a comment
    \"$1\" --list --format terse | \"$ATOMOS_CI_DRIVER\" gating \"$ignored\"
}
";
    assert_eq!(bodies(script)["tests_to_run"].len(), 1);
}
