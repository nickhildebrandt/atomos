// SPDX-License-Identifier: Apache-2.0

//! The checks each stage runs, now that the driver runs the stages (decision
//! 0200). A stage not yet ported is a job of `ci/legacy.sh`, which runs the
//! stage's function, `stage_<name>`; the checks that function reaches --
//! called, or handed to `checks_side_by_side` -- and those a slice ported
//! into the driver's own jobs or replaced by a construction, by the shell's
//! names ([`PORTED`], [`CONSTRUCTED`], [`OWNED`], [`DRIVEN`]), are held
//! to `tests/golden/checks/stages.txt`. A check is a function named `check_*`,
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
use atomos_ci::plan::{self, Asked, GIB, Job, Work};

/// The checks the driver's jobs run that the shell at f5c315f82 did not,
/// each with its stage: the rules added with the driver (decision 0200).
const ADDED: &[(&str, &str)] = &[
    // §5d rule 34's names of property tests, which coverage skips by name
    // and a twin of the same name would be skipped with.
    ("coverage", "check_property_names"),
];

/// The checks a slice of decision 0200 ported out of the shell into the
/// driver's own jobs, each with its stage, its name in the shell, the job
/// that runs it now and the id of the rule of `atomos-conformance` that
/// holds it -- empty for a job of the driver's that is no rule. Slice CI-3
/// (M0.82): stage 1. Slice CI-5a (M0.84): the contract stage's rules of errors and
/// tests, each read from the tree and so moved into stage 1's `lint` (the
/// owner's answer Q1 of decision 0200); a rule a construction replaced
/// (decision 0259 §14) is named by the stage that holds the construction --
/// `deps` for cargo-deny's `wrappers`, `lint` for the rule that holds
/// that nothing lifts what the clippy stage's pass over the product's code
/// denies.
/// Slice CI-5b (M0.85): the `contract` stage's rules of structure, into
/// `lint`; and a check a construction replaced by the rule that holds the
/// construction to its table -- §3's ways to start a program and §14's
/// executors, refused by Clippy and cargo-deny as rows of `ci/owners.tsv`
/// (§7a rule 17).
const PORTED: &[(&str, &str, &str, &str)] = &[
    ("commit", "check_block_commits", "messages", ""),
    ("commit", "check_dropped_languages", "messages", ""),
    ("commit", "check_one_commit_message", "messages", ""),
    ("deps", "check_anyhow", "legacy", ""),
    ("docs", "check_api_standard", "rules", "C-API-1"),
    ("docs", "check_cut_to_atomos", "rules", "C-DOCS-7"),
    ("docs", "check_database_standards", "rules", "C-DATABASE-1"),
    ("docs", "check_links", "rules", "C-DOCS-6"),
    ("docs", "check_manual_style", "style", ""),
    ("docs", "check_warnings_catalogue", "rules", "C-WARNINGS-1"),
    ("lint", "check_core_paths", "rules", "C-INVENTORY-2"),
    ("lint", "check_allow_comments", "rules", "C-LINTS-1"),
    ("lint", "check_attributes", "rules", "C-FORM-5"),
    ("lint", "check_derive_order", "rules", "C-FORM-3"),
    ("lint", "check_error_bindings", "rules", "C-ERROR-2"),
    ("lint", "check_error_causes", "rules", "C-ERROR-6"),
    ("lint", "check_error_chains", "rules", "C-ERROR-7"),
    ("lint", "check_error_impls", "rules", "C-ERROR-4"),
    ("lint", "check_error_names", "rules", "C-ERROR-3"),
    ("lint", "check_hardening", "rules", "C-HARDENING-1"),
    ("lint", "check_hardening", "rules", "C-HARDENING-2"),
    ("lint", "check_hardening", "rules", "C-HARDENING-3"),
    ("lint", "check_identifier_words", "rules", "C-NAMES-1"),
    ("lint", "check_import_groups", "rules", "C-FORM-4"),
    ("lint", "check_module_golden_cases", "rules", "C-MODULES-2"),
    ("lint", "check_no_unwrap", "rules", "C-PANIC-1"),
    ("lint", "check_string_errors", "rules", "C-ERROR-5"),
    ("lint", "check_test_gates", "rules", "C-TESTCODE-4"),
    ("lint", "check_test_helpers", "rules", "C-TESTCODE-3"),
    ("lint", "check_test_kinds", "rules", "C-INVENTORY-3"),
    ("lint", "check_test_levels", "rules", "C-INVENTORY-1"),
    ("lint", "check_test_modules", "rules", "C-TESTCODE-2"),
    ("lint", "check_test_names", "rules", "C-TESTCODE-1"),
    ("lint", "check_long_files", "rules", "C-LENGTH-1"),
    ("lint", "check_macros", "rules", "C-MACROS-1"),
    ("lint", "check_no_async", "rules", "C-OWNERS-1"),
    ("lint", "check_no_external_commands", "rules", "C-OWNERS-1"),
    ("lint", "check_own_binaries", "rules", "C-BINARIES-1"),
    ("lint", "check_public_surfaces", "rules", "C-SURFACE-1"),
    ("lint", "check_item_docs", "rules", "C-RUSTDOC-2"),
    ("lint", "check_module_docs", "rules", "C-RUSTDOC-1"),
    ("lint", "check_module_names", "rules", "C-NAMES-4"),
    ("lint", "check_parser_names", "rules", "C-NAMES-2"),
    (
        "lint",
        "check_protocol_code_checked_in",
        "rules",
        "C-OWNERS-1",
    ),
    (
        "lint",
        "check_protocol_code_checked_in",
        "rules",
        "C-GENERATED-2",
    ),
    (
        "lint",
        "check_protocol_code_generated",
        "rules",
        "C-GENERATED-2",
    ),
    ("lint", "check_text_methods", "rules", "C-NAMES-3"),
    ("lint", "check_shared_helpers", "rules", "C-HELPERS-1"),
    ("lint", "check_shared_helpers", "rules", "C-HELPERS-2"),
    ("lint", "check_shared_helpers", "rules", "C-HELPERS-3"),
    ("lint", "check_shared_helpers", "rules", "C-HELPERS-4"),
    ("lint", "check_shared_helpers", "rules", "C-HELPERS-5"),
    ("lint", "check_shared_helpers", "rules", "C-DIGEST-1"),
    ("unsafe", "check_gtk_macros", "rules", "R6.5"),
    // Slice CI-4 (M0.83): the deps stage's rules over the manifests, and
    // the graph's job.
    ("deps", "check_crate_table", "rules", "C-CRATES-1"),
    ("deps", "check_dependency_docs", "rules", "C-DEPS-1"),
    ("deps", "check_fuzz_lock", "rules", "C-DEPS-2"),
    ("deps", "check_manifests", "rules", "C-MANIFEST-1"),
    ("deps", "check_licence_fence", "rules", "C-LICENCE-1"),
    ("deps", "check_licence_boundary", "graph", ""),
    ("deps", "check_linked_from_debian", "graph", ""),
    ("deps", "check_published_or_adopted", "graph", ""),
    // The lists' rules over a change (decision 0279 \u{a7}5, M0.161): rules
    // the lint stage's job judges the change by, against its base.
    ("lint", "check_temporary_exceptions", "rules", "C-LISTS-1"),
    ("lint", "check_machine_figures", "rules", "C-LISTS-2"),
    // Slice CI-5c (M0.86): the `contract` stage's rules that read only the
    // tree, into stage 1 (decision 0200, Q1): the manifests' into the `deps`
    // stage's set, the rest into the `lint` stage's; and the cryptography
    // audit, which reads what Cargo resolved, and the toolchain's currency,
    // which reads the pin and the toolchain snapshot: jobs of the `contract`
    // stage's own.
    ("deps", "check_dependency_direction", "rules", "C-CRATES-2"),
    ("lint", "check_data_places", "rules", "C-DATA-1"),
    ("lint", "check_desktop_conformance", "rules", "R15.3"),
    ("lint", "check_language", "rules", "C-LANGUAGE-1"),
    ("lint", "check_license_headers", "rules", "C-LICENCE-2"),
    ("lint", "check_module_contract", "rules", "C-MODULES-1"),
    ("lint", "check_processor_target", "rules", "C-PROCESSOR-1"),
    ("lint", "check_shipped_languages", "rules", "R9.5"),
    // The literal durations in tests (\u{a7}5d rule 35), read from the tree
    // and so into stage 1's `lint` too, its test code the module graph's.
    ("lint", "check_test_durations", "rules", "C-TEST-35"),
    (
        "contract",
        "check_cryptography_dependents",
        "cryptography",
        "",
    ),
    ("contract", "check_toolchain", "toolchain", ""),
];

/// The checks of the shell a slice replaced by a construction rather than
/// a job (decision 0259 \u{a7}14, the owner's 2026-12-21 rule: construction
/// before absence checks) that a file of the repository's root says, each
/// with the stage that holds it, its name in the shell, and that file, by
/// its path and its text, with the words it says it with. Slice CI-4: two absence scans
/// that became cargo-deny's bans of a feature. Slice CI-5c: Clippy's
/// refusals of a method by its resolved path in the workspace's
/// configuration, and the print lints.
const CONSTRUCTED: &[(&str, &str, &str, &str, &str)] = &[
    (
        "deps",
        "check_tracing_without_log",
        "deny.toml",
        include_str!("../../../deny.toml"),
        "crate = \"tracing\"\ndeny = [\"log\"]",
    ),
    (
        "deps",
        "check_one_colour_policy",
        "ci/deny-shipped.toml",
        include_str!("../../../ci/deny-shipped.toml"),
        "crate = \"clap_builder\"\ndeny = [\"color\"]",
    ),
    (
        "clippy",
        "check_kit_inhibitor",
        "clippy.toml",
        include_str!("../../../clippy.toml"),
        "path = \"gtk4::prelude::GtkApplicationExt::inhibit\"",
    ),
    (
        "clippy",
        "check_one_way_of_speaking",
        "Cargo.toml",
        include_str!("../../../Cargo.toml"),
        "print_stderr = \"deny\"\nprint_stdout = \"deny\"",
    ),
    (
        "clippy",
        "check_uninterrupted_streams",
        "clippy.toml",
        include_str!("../../../clippy.toml"),
        "path = \"std::net::TcpStream::set_read_timeout\"",
    ),
];

/// The checks of the shell a slice left to the crate that owns what they
/// read, each with the stage that runs the test (`coverage`, which runs the
/// workspace's tests whole), its name in the shell, the crate, and the
/// test of that crate's that holds it: the evidence is the crate's own,
/// which no test here reads (\u{a7}5d rule 7). Slice CI-5c (M0.86): the
/// modules' epochs, which their registry pairs each module with from the
/// generated table; the schema's rules, tests of `atomos-config` on the serde
/// walk, which the `coverage` stage runs whole.
const OWNED: &[(&str, &str, &str, &str)] = &[
    (
        "coverage",
        "check_cache_epoch",
        "atomos-modules",
        "every_module_s_epoch_and_whether_it_installs_are_the_table_s",
    ),
    (
        "coverage",
        "check_documented_schema_fields",
        "atomos-config",
        "every_field_is_mentioned_in_the_schema_s_pages",
    ),
    (
        "coverage",
        "check_expectation_coverage",
        "atomos-config",
        "every_field_is_claimed_by_an_expectation_or_listed_as_unassertable",
    ),
    (
        "coverage",
        "check_field_kinds",
        "atomos-config",
        "every_field_is_a_row_of_its_file_s_section_with_its_kind_and_its_absence",
    ),
    (
        "coverage",
        "check_schema_words",
        "atomos-config",
        "every_key_is_a_word_of_the_rules",
    ),
];

/// The checks a slice of decision 0200 ported out of the shell into the
/// driver itself, which runs them before its first job and in none, each
/// with the shell's stage. Slice CI-5c (M0.86): the sweep of cargo's build
/// directories, which every whole run starts with ([`atomos_ci::sweep`]).
const DRIVEN: &[(&str, &str)] = &[("contract", "check_build_sweep")];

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

/// The jobs the driver plans for `stage` named alone, on a machine of
/// eight cores and 16 GiB.
fn planned(stage: Stage) -> Vec<Job> {
    let machine = Machine {
        cores: 8,
        memory: 16 * GIB,
        key: "builder".to_owned(),
    };
    let asked = Asked {
        stages: vec![stage],
        ..Asked::default()
    };
    plan::plan(&asked, &machine, atomos_ci::inputs::Inputs::default()).jobs
}

/// The stages the driver plans a job of the shell for.
fn of_the_shell() -> Vec<Stage> {
    Stage::ALL
        .into_iter()
        .filter(|stage| {
            planned(*stage)
                .iter()
                .any(|job| matches!(job.work, Work::Legacy { .. }))
        })
        .collect()
}

/// The checks each stage reaches in `script` from its `stage_<name>`; a
/// stage the shell has no function for, the driver's own, reaches none.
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

/// Verifies: REQ-CI-42. Technique: exhaustive. Oracle: specification.
/// Every check the shell ran is run by a stage, a ported one by its rule
/// and no longer by the shell.
#[test]
fn the_driver_s_jobs_run_every_check_the_shell_ran() {
    let script = std::fs::read_to_string(LEGACY).expect("ci/legacy.sh read");
    let mut sets = checks(&script);
    // Every stage the driver plans a job of the shell for has its
    // function, and a stage whose jobs are the driver's alone has none.
    let defined = functions(&script);
    let shell = of_the_shell();
    for stage in Stage::ALL {
        assert_eq!(
            defined.contains_key(&format!("stage_{}", stage.word())),
            shell.contains(&stage),
            "ci/legacy.sh's stage_{} and the driver's jobs disagree",
            stage.word()
        );
    }
    // Each check ported is run by its stage's job, the rule that holds it
    // one of that job's set, and the shell no longer has it.
    for (stage, check, job, id) in PORTED {
        let stage: Stage = stage.parse().expect("a stage");
        let jobs = planned(stage);
        let work = &jobs
            .iter()
            .find(|planned| planned.name == *job)
            .unwrap_or_else(|| panic!("{stage} has no job {job}"))
            .work;
        if let Work::Rules(set) = work {
            // The lint set's job judges the change too, by the rules over
            // a change.
            let changed = *set == atomos_conformance::Set::Lint
                && atomos_conformance::CHANGE_RULES
                    .iter()
                    .any(|rule| rule.id == *id);
            assert!(
                changed
                    || atomos_conformance::of(*set)
                        .iter()
                        .any(|rule| rule.id == *id),
                "{check}: no rule {id} in {stage}/{job}"
            );
        }
        assert!(
            !defined.contains_key(*check),
            "{check} is still the shell's"
        );
        sets.get_mut(stage.word())
            .expect("a stage")
            .insert((*check).to_owned());
    }
    // Each check the driver runs itself is the driver's, and the shell no
    // longer has it.
    let _: fn(&std::path::Path) -> Vec<String> = atomos_ci::sweep::swept;
    for (shell, check) in DRIVEN {
        assert!(
            !defined.contains_key(*check),
            "{check} is still the shell's"
        );
        sets.get_mut(*shell)
            .expect("a stage")
            .insert((*check).to_owned());
    }
    // Each construction says what the shell's scan looked for, and the
    // shell no longer has the check.
    for (stage, check, file, text, words) in CONSTRUCTED {
        assert!(
            text.contains(words),
            "{check}: {file} does not say {words:?}"
        );
        assert!(
            !defined.contains_key(*check),
            "{check} is still the shell's"
        );
        sets.get_mut(*stage)
            .expect("a stage")
            .insert((*check).to_owned());
    }
    // Each check left to its crate is named with the test that holds it,
    // which the crate's own run holds, and the shell no longer has it.
    for (stage, check, _, _) in OWNED {
        assert!(
            !defined.contains_key(*check),
            "{check} is still the shell's"
        );
        sets.get_mut(*stage)
            .expect("a stage")
            .insert((*check).to_owned());
    }
    // Blessed from the shell at f5c315f82, which had none of them.
    let blessing = atomos_testkit::golden::Mode::asked().blesses();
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

/// Verifies: REQ-CI-780. Technique: structural inspection of the
/// acceptance tests' judging in `ci/legacy.sh`: a test the judge calls
/// `slow` is handed to `acceptance_again`, which runs it, judges it with
/// the driver's judge, keeps its time and fails it `slow-again` -- once:
/// it hands nothing on again. Oracle: decision 0358 and the coordinator's
/// ruling of 2026-12-25 -- a slow test is run again at once on the same
/// tree, and fails where it is slow again.
#[test]
fn a_slow_acceptance_test_is_run_again_at_once_and_judged_again() {
    let script = std::fs::read_to_string(LEGACY).expect("ci/legacy.sh read");
    let bodies = bodies(&script);
    let tests = &bodies["acceptance_tests"];
    assert!(
        tests.iter().any(|line| line.trim_start() == "slow)"),
        "acceptance_tests no longer sets a slow test apart"
    );
    assert!(
        tests
            .iter()
            .any(|line| line.contains("! acceptance_again \"$what\"")),
        "acceptance_tests no longer runs a slow test again"
    );
    let again = &bodies["acceptance_again"];
    for asked in [
        "run_acceptance \"$dir\"",
        "| \"$ATOMOS_CI_DRIVER\" judge \"$history\" \"$KEPT\" \"${ATOMOS_CI_TREE:--}\"",
        "keep_time \"$history\"",
        "slow-again)",
    ] {
        assert!(
            again.iter().any(|line| line.contains(asked)),
            "acceptance_again no longer holds {asked}"
        );
    }
    assert!(
        !again.iter().any(|line| line.contains("acceptance_again")),
        "a test run again is run again once, never more"
    );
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

/// The text of the function `name` of `script`, from its first line to the
/// `}` that closes it at the start of a line.
fn function<'a>(script: &'a str, name: &str) -> &'a str {
    let head = format!("\n{name}() {{\n");
    let start = script
        .find(&head)
        .unwrap_or_else(|| panic!("ci/legacy.sh defines no {name}"))
        + 1;
    let length = script[start..]
        .find("\n}\n")
        .unwrap_or_else(|| panic!("{name} of ci/legacy.sh is not closed"));
    &script[start..start + length + 2]
}

/// The slice `/proc/self/cgroup`'s group sits in, as systemd names it: the
/// group's parent where that is a slice.
fn own_slice() -> Option<String> {
    let groups = std::fs::read_to_string("/proc/self/cgroup").expect("this process's group");
    let group = groups.lines().find_map(|line| line.strip_prefix("0::"))?;
    let parent = group.rsplit_once('/')?.0.rsplit('/').next()?;
    parent.strip_suffix(".slice").map(|_| parent.to_owned())
}

/// The scopes a run starts sit in the run's own slice, so that the run's
/// memory bound holds for them too (archreview-r55): the slice found for a
/// service in a slice of its own, in the user manager's app.slice, for a
/// group whose parent is no slice and for no file at all, as systemd names
/// a unit's slice (its group's parent); and the scope the acceptance tests
/// run in asks for it (`Slice`).
#[test]
fn the_scopes_a_run_starts_are_put_in_the_run_s_own_slice() {
    let script = std::fs::read_to_string(LEGACY).expect("ci/legacy.sh read");
    let place = tempfile::tempdir().expect("a directory of the test's own");
    let group = |name: &str, line: &str| {
        let path = place.path().join(name);
        std::fs::write(&path, line).expect("written");
        path
    };
    let cases = [
        (
            group(
                "own",
                "0::/user.slice/user-1001.slice/user@1001.service/atomos-run-x.slice/atomos-a-gate-1.service\n",
            ),
            "atomos-run-x.slice\n",
        ),
        (
            group(
                "app",
                "0::/user.slice/user-1001.slice/user@1001.service/app.slice/atomos-a-gate-1.service\n",
            ),
            "app.slice\n",
        ),
        (group("none", "0::/init.scope\n"), ""),
        (place.path().join("missing"), ""),
    ];
    let stand_ins = place.path().join("bin");
    std::fs::create_dir(&stand_ins).expect("its directory of stand-ins");
    let asked = place.path().join("asked");
    atomos_testkit::executable::write(
        stand_ins.join("busctl"),
        format!(
            "#!/bin/bash\nprintf '%s\\n' \"$@\" > {}\nexit 1\n",
            asked.display()
        ),
        0o755,
    );
    let mut shell = format!(
        "{}\n{}\n",
        function(&script, "run_slice"),
        function(&script, "delegated_scope")
    );
    for (file, _) in &cases {
        let _ = writeln!(shell, "run_slice {}; echo '--'", file.display());
    }
    shell.push_str("delegated_scope atomos-acceptance-7-1 3 2>/dev/null; echo \"asked $?\"\n");
    let path = std::env::var("PATH").unwrap_or_default();
    let ran = atomos_testkit::run::Run::new("/bin/bash")
        .args(["-c", shell.as_str()])
        .env("PATH", format!("{}:{path}", stand_ins.display()))
        .env("XDG_RUNTIME_DIR", place.path())
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&ran.stdout);
    let expected: String = cases
        .iter()
        .map(|(_, slice)| format!("{slice}--\n"))
        .chain(std::iter::once("asked 1\n".to_owned()))
        .collect();
    assert_eq!(said, expected);
    // The scope asked of the user's manager: the properties counted, the
    // run's slice among them where the asking shell runs in one.
    let asked = std::fs::read_to_string(&asked).expect("busctl asked");
    let words: Vec<&str> = asked.lines().collect();
    let at = words
        .iter()
        .position(|word| *word == "fail")
        .expect("the unit and its mode");
    let tail = &words[at + 1..];
    if let Some(slice) = own_slice() {
        assert_eq!(tail.first(), Some(&"5"), "{asked}");
        assert_eq!(&tail[tail.len() - 4..], ["Slice", "s", slice.as_str(), "0"]);
    } else {
        assert_eq!(tail.first(), Some(&"4"), "{asked}");
        assert!(!tail.contains(&"Slice"), "{asked}");
    }
}

/// The acceptance tests' room is no more than the run's own slice leaves
/// (vmtools, 2026-12-25): the least of the machine's available memory and,
/// for each bounded group from the process's own up, the bound less what the
/// group holds, inactive file pages not counted. Boundary values: a slice's
/// room one MiB under, equal to and one MiB over the machine's; a group above
/// tighter than the run's own; a group holding more than its bound (none
/// left); no bound at all; no `MemAvailable`.
#[test]
fn the_acceptance_tests_room_is_no_more_than_the_run_s_slice_leaves() {
    const MIB: u64 = 1 << 20;
    let script = std::fs::read_to_string(LEGACY).expect("ci/legacy.sh read");
    let place = tempfile::tempdir().expect("a directory of the test's own");
    let groups = place.path().join("cgroup");
    let run = "/user.slice/user-1001.slice/atomos-run.slice";
    let meminfo = place.path().join("meminfo");
    let own = place.path().join("own");
    std::fs::write(&own, format!("0::{run}/atomos-a-gate-1.service\n")).expect("written");
    // A group: its bound ("max" or bytes), what it holds, its inactive file pages.
    let group = |path: &str, max: &str, current: u64, inactive: u64| {
        let directory = groups.join(path.trim_start_matches('/'));
        std::fs::create_dir_all(&directory).expect("the group");
        std::fs::write(directory.join("memory.max"), format!("{max}\n")).expect("written");
        std::fs::write(directory.join("memory.current"), format!("{current}\n")).expect("written");
        std::fs::write(
            directory.join("memory.stat"),
            format!("anon 1\ninactive_file {inactive}\nactive_file 7\n"),
        )
        .expect("written");
    };
    let room = |available_mib: Option<u64>| {
        std::fs::write(
            &meminfo,
            available_mib.map_or_else(
                || "MemTotal: 1 kB\n".to_owned(),
                |mib| format!("MemTotal: 1 kB\nMemAvailable: {} kB\n", mib * 1024),
            ),
        )
        .expect("written");
        let shell = format!(
            "{}\nmemory_room {} {} {}\n",
            function(&script, "memory_room"),
            meminfo.display(),
            groups.display(),
            own.display()
        );
        let ran = atomos_testkit::run::Run::new("/bin/bash")
            .args(["-c", shell.as_str()])
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        String::from_utf8_lossy(&ran.stdout).trim().to_owned()
    };
    group("/user.slice", "max", 0, 0);
    group("/user.slice/user-1001.slice", "max", 0, 0);
    group(run, "max", 0, 0);
    group(&format!("{run}/atomos-a-gate-1.service"), "max", 0, 0);
    // No bound: the machine's.
    assert_eq!(room(Some(5000)), "5000");
    assert_eq!(room(None), "");
    // The run's slice: 8 GiB, 6 GiB held, 1 GiB of it inactive file pages:
    // 3072 MiB left.
    group(run, &(8192 * MIB).to_string(), 6144 * MIB, 1024 * MIB);
    assert_eq!(room(Some(3073)), "3072", "one under the machine's");
    assert_eq!(room(Some(3072)), "3072", "equal");
    assert_eq!(room(Some(3071)), "3071", "one over the machine's");
    assert_eq!(
        room(None),
        "3072",
        "the slice's where the machine says none"
    );
    // A group above tighter: its room.
    group(
        "/user.slice/user-1001.slice",
        &(4096 * MIB).to_string(),
        3072 * MIB,
        0,
    );
    assert_eq!(room(Some(9000)), "1024");
    // A group holding more than its bound, its inactive pages counted out:
    // none left.
    group(
        "/user.slice/user-1001.slice",
        &(1024 * MIB).to_string(),
        4096 * MIB,
        MIB,
    );
    assert_eq!(room(Some(9000)), "0");
}
