// SPDX-License-Identifier: Apache-2.0

//! The checks each stage runs, now that the driver runs the stages (decision
//! 0200). A stage not yet ported is a job of `ci/legacy.sh`, which runs the
//! stage's function, `stage_<name>`; the checks that function reaches --
//! called, or handed to `checks_side_by_side` -- and those a slice ported
//! into the driver's own jobs or replaced by a construction, by the shell's
//! names ([`PORTED`], [`CONSTRUCTED`], [`OWNED`], [`DRIVEN`]) -- or ended
//! by a later decision ([`ENDED`]) --, are held
//! to `tests/golden/checks/stages.txt`. A check is a function named `check_*`,
//! or one the breakers' list names as the check its breakers break
//! (`skip`, `fuzz_seeds`): what can fail a stage, by either name.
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
use atomos_ci::model::{Stage, Tier};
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
    // The block flakesbase: the flakes stage's rounds, the driver's own job
    // (crate::flakes), no rule.
    ("flakes", "flakes_rounds", "rounds", ""),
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
/// that became cargo-deny's bans of a feature, one since ended ([`ENDED`]). Slice CI-5c: Clippy's
/// refusals of a method by its resolved path in the workspace's
/// configuration, and the print lints.
const CONSTRUCTED: &[(&str, &str, &str, &str, &str)] = &[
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
/// generated table; the schema's rules, tests of `atomos-config` on the
/// schema registry's walk (decision 0320, `tests/registry`), which the
/// `coverage` stage runs whole.
const OWNED: &[(&str, &str, &str, &str)] = &[
    // The block flakesbase: the flakes stage's breakers, which the contract
    // stage ran in every gate, are the driver's own tests now -- fixtures
    // each failing under one condition alone, run by the stage's runner.
    (
        "coverage",
        "flakes_rounds",
        "atomos-xtask",
        "each_fixture_is_named_as_it_fails_and_nothing_else",
    ),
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
        "the_field_table_of_the_documentation_is_the_registry_s",
    ),
    (
        "coverage",
        "check_expectation_coverage",
        "atomos-config",
        "every_field_is_derived_into_an_expectation_or_listed_as_unassertable",
    ),
    (
        "coverage",
        "check_field_kinds",
        "atomos-config",
        "the_field_table_of_the_documentation_is_the_registry_s",
    ),
    (
        "coverage",
        "check_schema_words",
        "atomos-config",
        "every_key_of_the_schema_is_a_word_of_the_rules",
    ),
];

/// The checks of the shell a later decision ended, each with its stage,
/// its name in the shell, and the file that held its construction, by its
/// path and its text, with the words that are gone from it -- any refusal
/// of the feature, of whichever crate --: a refusal of
/// what no graph can have any more is a rule no change could break.
/// tracing's `log` feature: no member links tracing (REQ-DEP-290), and the
/// manual's toolchain, which alone brings it, turns `log` on nowhere
/// (decision 0023 as amended 2026-12-28; REQ-DEP-5 and REQ-CI-541
/// superseded).
const ENDED: &[(&str, &str, &str, &str, &str)] = &[(
    "deps",
    "check_tracing_without_log",
    "deny.toml",
    include_str!("../../../deny.toml"),
    "deny = [\"log\"]",
)];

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
    // The release tier's plan of a stage holds every job of it: a job of
    // one tier alone, the toolchain's currency, is the release tier's.
    let asked = Asked {
        stages: vec![stage],
        tier: Some(Tier::Release),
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
    // Each check a decision ended has no construction left, and the shell
    // no longer has it.
    for (stage, check, file, text, words) in ENDED {
        assert!(
            !text.contains(words),
            "{check}: {file} still says {words:?}"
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
    for (stage, check) in ADDED {
        let set = sets.get_mut(*stage).expect("a stage of the driver's");
        assert!(set.remove(*check), "{stage} no longer reaches {check}");
    }
    atomos_testkit::golden::held(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden/checks/stages.txt"),
        written(&sets),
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

/// M0.306 (review effectparts, 3): a part of the effect stage runs the
/// share the driver answers and says what it ran, so that the verdict over
/// the parts holds the one to the other. A block that lost the answer ran
/// no test and passed: pinned here, the verdict catches it at run time.
#[test]
fn a_part_of_the_effect_stage_runs_the_driver_s_share_and_says_what_it_ran() {
    let script = std::fs::read_to_string(LEGACY).expect("ci/legacy.sh read");
    let bodies = bodies(&script);
    let body = &bodies["acceptance_tests"];
    // Each line in turn, after the one before.
    let after = |from: usize, needle: &str| {
        from + body[from..]
            .iter()
            .position(|line| line.contains(needle))
            .unwrap_or_else(|| panic!("acceptance_tests holds no {needle:?} after line {from}"))
    };
    let selected = after(
        0,
        "listing=\"$(printf '%s\\n' \"${tests[@]}\" | \"$ATOMOS_CI_DRIVER\" parts select",
    );
    assert!(
        body[selected + 1]
            .contains("\"$ATOMOS_CI_PART\" \"$crate/$name\" \"$REPO_ROOT/ci/effect-times.tsv\""),
        "the share is no longer asked of the part, the target and the tree's times: {}",
        body[selected + 1]
    );
    let emptied = after(selected, "tests=()");
    let taken = after(
        emptied,
        "[ -n \"$listing\" ] && mapfile -t tests <<<\"$listing\"",
    );
    let none = after(taken, "none of its tests is part $ATOMOS_CI_PART's");
    assert!(
        body[none + 1].contains("\"$ATOMOS_CI_DRIVER\" parts ran \"$crate/$name\" </dev/null"),
        "a part with no share says not that it ran none: {}",
        body[none + 1]
    );
    let run = after(none, "run_acceptance ");
    let finished = after(
        run,
        "[ -f \"$results/$test.done\" ] && finished+=(\"$test\")",
    );
    after(
        finished,
        "printf '%s\\n' \"${finished[@]}\" | \"$ATOMOS_CI_DRIVER\" parts ran \"$crate/$name\"",
    );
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

/// Verifies: REQ-CI-492. Technique: equivalence classes of the shell's
/// place (a slice of the user's manager below others, its app.slice, a
/// session outside the manager, a system service), and a stand-in for the
/// manager's bus. Oracle: specification: the acceptance tests' scope is
/// asked for in the innermost slice of the manager's that the asking shell
/// runs in -- the run's, whose bound then holds the machines -- and in none
/// where the shell runs in no slice of the manager's. Asked without one, the
/// manager made it in its app.slice, outside every bound of the run
/// (atomos-build12 and atomos-build23, 2026-12-26).
#[test]
fn the_acceptance_scope_is_asked_for_in_the_slice_its_shell_runs_in() {
    let script = std::fs::read_to_string(LEGACY).expect("ci/legacy.sh read");
    let bodies = bodies(&script);
    let function = |name: &str| format!("{name}() {{\n{}\n}}\n", bodies[name].join("\n"));
    let place = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory");
    let bash = |body: &str, argument: &std::path::Path| {
        let path = std::env::var("PATH").unwrap_or_default();
        let ran = atomos_testkit::run::Run::new("/bin/bash")
            .args([
                std::ffi::OsStr::new("-c"),
                std::ffi::OsStr::new(body),
                std::ffi::OsStr::new("bash"),
                argument.as_os_str(),
            ])
            .env("PATH", format!("{}:{path}", place.path().display()))
            .env("XDG_RUNTIME_DIR", place.path())
            .env("LC_ALL", "C")
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        (
            ran.status.success(),
            String::from_utf8_lossy(&ran.stdout).into_owned(),
        )
    };
    let cgroup = place.path().join("cgroup");
    let manager = "0::/user.slice/user-1036.slice/user@1036.service";
    for (line, slice) in [
        (
            format!(
                "{manager}/atomos.slice/atomos-lane.slice/atomos-lane-run-1.slice/run-u7.service"
            ),
            "atomos-lane-run-1.slice",
        ),
        (format!("{manager}/app.slice/run-u3.scope"), "app.slice"),
        (
            "0::/user.slice/user-1036.slice/session-4.scope".to_owned(),
            "",
        ),
        ("0::/system.slice/ssh.service".to_owned(), ""),
    ] {
        std::fs::write(&cgroup, format!("{line}\n")).expect("written");
        let body = format!("{}manager_slice \"$1\"", function("manager_slice"));
        assert_eq!(bash(&body, &cgroup), (true, format!("{slice}\n")), "{line}");
    }
    // The scope asked for of a stand-in bus that notes what it is asked and
    // makes nothing, the shell's slice the one `manager_slice` names.
    let asked = place.path().join("asked");
    atomos_testkit::executable::write(
        place.path().join("busctl"),
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" >'{}'\nexit 1\n",
            asked.display()
        ),
        0o755,
    );
    for (slice, placed) in [
        (
            "atomos-lane-run-1.slice",
            "5 Slice s atomos-lane-run-1.slice PIDs",
        ),
        ("", "4 PIDs"),
    ] {
        let body = format!(
            "{}manager_slice() {{ echo '{slice}'; }}\n\
             delegated_scope atomos-acceptance-1-1 3 2>&1; echo \"returned $?\"",
            function("delegated_scope")
        );
        let (_, said) = bash(&body, std::path::Path::new(""));
        assert_eq!(
            said,
            "the user's service manager made no scope atomos-acceptance-1-1.scope for the \
             acceptance tests\nreturned 1\n"
        );
        let words = std::fs::read_to_string(&asked).expect("asked of the bus");
        let words = words.lines().collect::<Vec<_>>().join(" ");
        assert!(
            words.contains(&format!(
                "StartTransientUnit ssa(sv)a(sa(sv)) atomos-acceptance-1-1.scope fail {placed} au 1 "
            )),
            "{words}"
        );
        assert!(words.ends_with(" CPUWeight t 300 0"), "{words}");
    }
}

/// `ci/legacy.sh`'s functions `names`, as they stand, for a shell of a
/// test's own to define.
fn defined(names: &[&str]) -> String {
    let script = std::fs::read_to_string(LEGACY).expect("ci/legacy.sh read");
    let bodies = bodies(&script);
    let mut defined = String::new();
    for name in names {
        let _ = writeln!(defined, "{name}() {{\n{}\n}}", bodies[*name].join("\n"));
    }
    defined
}

/// `body` run by bash with `place` first on its path and `environment`
/// set: what it said on its standard output, its errors among it.
fn bashed(body: &str, place: &std::path::Path, environment: &[(&str, String)]) -> String {
    let path = std::env::var("PATH").unwrap_or_default();
    let mut run = atomos_testkit::run::Run::new("/bin/bash")
        .args(["-c", &format!("{body} 2>&1")])
        .env("PATH", format!("{}:{path}", place.display()))
        .env("LC_ALL", "C");
    for (name, value) in environment {
        run = run.env(name, value);
    }
    let ran = run
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    String::from_utf8_lossy(&ran.stdout).into_owned()
}

/// Verifies: REQ-PDF-247. Technique: scenario, on `network_steps` and
/// `pdf_corpus_laid` as they stand, beside a driver of the test's own: its
/// network suite one target of a crate that reads the PDF corpus and one
/// of a crate that does not, its readers said or refused, its lay
/// answering a store. Oracle: the suite's definition (CONTRIBUTING §5d
/// rule 33; review corpuslaid 6) -- where the driver cannot say the
/// corpus's readers the suite fails, saying so, and runs nothing, never a
/// reader on the machine's network without its corpus; where it can, the
/// corpus is laid once by the driver's job, told the history, the tier it
/// is kept under and the run's tier, and only the reader's step is handed
/// its place, in a network of its own.
#[test]
fn the_network_suite_lays_the_corpus_for_its_readers_and_fails_where_they_are_unsaid() {
    let place = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory");
    let driver = place.path().join("driver");
    let store = place.path().join("store");
    std::fs::create_dir(&store).expect("made");
    atomos_testkit::executable::write(
        &driver,
        format!(
            "#!/bin/sh\n\
             case \"$1 $2\" in\n\
             'suites network') printf 'reads\\tnetwork\\tcorpus\\nplain\\tnetwork\\twire\\n' ;;\n\
             'pdf-corpus readers') [ -e '{refuse}' ] && exit 1; echo reads ;;\n\
             'pdf-corpus lay') printf '%s\\n' \"$*\" >>'{asked}'; echo '{store}' ;;\n\
             esac\n",
            refuse = place.path().join("refuse").display(),
            asked = place.path().join("asked").display(),
            store = store.display(),
        ),
        0o755,
    );
    let body = format!(
        "fail() {{ echo \"FAIL $1\"; }}\naction() {{ :; }}\nskip() {{ echo \"SKIP $1\"; }}\n\
         timeout() {{ return 0; }}\ntest_step_record() {{ echo \"STEP $*\"; }}\n\
         PDF_CORPUS=\"\"\n{}network_steps; echo \"returned $?\"",
        defined(&["in_list", "network_steps", "pdf_corpus_laid"])
    );
    let environment = [
        ("ATOMOS_CI_DRIVER", driver.display().to_string()),
        ("REPO_ROOT", place.path().display().to_string()),
        ("TIMES", "/history".to_owned()),
        ("KEPT", "release".to_owned()),
        ("TIER", "release".to_owned()),
    ];
    let said = bashed(&body, place.path(), &environment);
    let steps: Vec<&str> = said
        .lines()
        .filter(|line| line.starts_with("STEP "))
        .collect();
    assert_eq!(
        steps,
        [
            format!(
                "STEP 1 reads's tests over the network they ran no test env ATOMOS_PDF_CORPUS={} \
                 cargo test -p reads --features network --test corpus",
                store.display()
            ),
            "STEP --machine-network 1 plain's tests over the network they ran no test cargo \
             test -p plain --features network --test wire"
                .to_owned(),
        ],
        "{said}"
    );
    assert!(said.ends_with("returned 0\n"), "{said}");
    assert_eq!(
        std::fs::read_to_string(place.path().join("asked")).expect("laid"),
        "pdf-corpus lay /history/pdf-corpus.tsv release release\n"
    );
    std::fs::write(place.path().join("refuse"), "").expect("written");
    let said = bashed(&body, place.path(), &environment);
    assert_eq!(
        said,
        "FAIL the crates whose tests read the PDF corpus could not be read; the driver said why \
         above\nreturned 1\n"
    );
}

/// Verifies: REQ-PDF-247. Technique: scenario, on `target_directory` as it
/// stands beside a Cargo of the test's own, and inspection of the script.
/// Oracle: review corpuslaid 7 -- the target directory is read in one
/// place, which says Cargo's and fails where Cargo cannot say it, and every
/// function that hands it to a task reads it there.
#[test]
fn the_target_directory_is_read_in_one_place_that_fails_where_cargo_cannot_say_it() {
    let script = std::fs::read_to_string(LEGACY).expect("ci/legacy.sh read");
    assert_eq!(script.matches("[\"target_directory\"]").count(), 1);
    let bodies = bodies(&script);
    for user in ["check_manual", "oracle_environment"] {
        assert!(
            bodies[user]
                .iter()
                .any(|line| line.contains("target=\"$(target_directory)\"")),
            "{user} reads the target directory itself"
        );
    }
    let place = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory");
    let answer = place.path().join("answer");
    atomos_testkit::executable::write(
        place.path().join("cargo"),
        format!("#!/bin/sh\ncat '{}'\n", answer.display()),
        0o755,
    );
    let body = format!(
        "{}target_directory; echo \"returned $?\"",
        defined(&["target_directory"])
    );
    let environment = [("REPO_ROOT", place.path().display().to_string())];
    std::fs::write(
        &answer,
        r#"{"packages": [], "target_directory": "/built/here"}"#,
    )
    .expect("written");
    assert_eq!(
        bashed(&body, place.path(), &environment),
        "/built/here\nreturned 0\n"
    );
    std::fs::write(&answer, "").expect("emptied");
    let said = bashed(&body, place.path(), &environment);
    assert!(said.ends_with("returned 1\n"), "{said}");
}

/// Verifies: the coordinator's ruling of 2026-12-29, point 1 -- after a
/// landing, a range that puts every crate in scope is judged once, by the
/// coverage stage's instrumented run, and the affected stage leaves it to
/// it; a range of some crates is the affected stage's still. Technique:
/// decision table over the crates named (`*`, every crate in any order,
/// some, none), the shell's own function run against a workspace of two;
/// and the stage's guard read from its body. Oracle: the ruling; the
/// tier's word.
#[test]
fn after_a_landing_every_crate_in_scope_is_judged_by_coverage_alone() {
    let script = std::fs::read_to_string(LEGACY).expect("ci/legacy.sh read");
    let bodies = bodies(&script);
    let every = bodies.get("every_crate").expect("every_crate is defined");
    let shell = format!(
        "workspace_crates() {{ printf 'a\\nb\\n'; }}\nevery_crate() {{\n{}\n}}\n\
         for named in '*' 'a b' 'b a' 'a' ''; do\n\
         if every_crate $named; then echo \"yes:$named\"; else echo \"no:$named\"; fi\ndone\n",
        every.join("\n")
    );
    let said = atomos_ci::process::Program::new("bash")
        .args(["-f", "-c", &shell])
        .output(atomos_testkit::timeout::Timeout::Start.duration())
        .expect("bash ran");
    assert_eq!(
        String::from_utf8_lossy(&said.output),
        "yes:*\nyes:a b\nyes:b a\nno:a\nno:\n",
        "{}",
        String::from_utf8_lossy(&said.errors)
    );
    let affected = bodies
        .get("stage_affected")
        .expect("stage_affected")
        .join("\n");
    assert!(
        affected.contains(&format!(
            "[ \"$TIER\" = {} ] && every_crate \"${{crates[@]}}\"",
            Tier::AfterLanding.word()
        )),
        "{affected}"
    );
}
