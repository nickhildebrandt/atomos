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
//! driver's alone -- the replay of the fuzz targets' corpora, and the fuzz
//! stage since its port -- has no function of the shell's, and its own
//! tests (`tests/replay.rs`, `crate::fuzzing`'s).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::PathBuf;

use atomos_ci::machine::Machine;
use atomos_ci::model::Stage;
use atomos_ci::plan::{self, Asked, GIB, Job, Work};
use atomos_task_grammar::model::Tier;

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
    // The fuzz stage's port: its reading of the seeds' helper, the
    // driver's own job (crate::fuzzing), no rule.
    ("fuzz", "fuzz_seeds", "campaign", ""),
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
    // A unit's sections written as a string, once C-HARDENING-2's, and one
    // verifier of units (C-HELPERS-5) are owned spellings, rows the rule
    // over them holds (decision 0412 point 10).
    ("lint", "check_hardening", "rules", "C-SPELLINGS-1"),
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
    ("lint", "check_shared_helpers", "rules", "C-SPELLINGS-1"),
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
    // Slice CI-6 (M0.87): the docbuild stage's checks, each a job of the
    // driver's own (atomos_ci::docbuild), no rule; the manual's in a
    // browser a job of its own since the block stage2split (M0.344), which
    // builds nothing and starts once the manual's job passed -- the
    // manual's check's generated pages read by Vale and its website are
    // such jobs too, `manual-style` and `website`.
    ("docbuild", "check_documented_examples", "examples", ""),
    (
        "docbuild",
        "check_documented_transcripts",
        "transcripts",
        "",
    ),
    ("docbuild", "check_manual", "manual", ""),
    (
        "docbuild",
        "check_manual_in_a_browser",
        "manual-browser",
        "",
    ),
    ("docbuild", "check_revision_statement", "revision", ""),
    ("docbuild", "check_version_identity", "identity", ""),
];

/// The skips of a stage the driver's own jobs run whole now, each with the
/// stage: the shell's `skip`, which judged a check's skip by
/// `ci/skips-allowed.tsv`, is the driver's judging of its jobs' skips by
/// the same list ([`atomos_ci::skips::judged`]), which the shell keeps for
/// the stages it still runs. Slice CI-6 (M0.87): the docbuild, the
/// affected and the mechanism stages.
const JUDGED: &[&str] = &["docbuild", "affected", "mechanism"];

/// The checks of the shell a slice replaced by a construction rather than
/// a job (decision 0259 \u{a7}14, the owner's 2026-12-21 rule: construction
/// before absence checks) that a file of the repository's root says, each
/// with the stage that holds it, its name in the shell, and that file, by
/// its path and its text, with the words it says it with. Slice CI-4: two absence scans
/// that became cargo-deny's bans of a feature, one since ended ([`ENDED`]). Slice CI-5c: Clippy's
/// refusals of a method by its resolved path in the workspace's
/// configuration, and the print lints. Its constructions (M0.263,
/// M0.266): the modules' reads of the build machine and of configuration
/// text, and their taking of the tree's record, refused by the owner table
/// in their product's code, which the `clippy` stage's job of the
/// products' refusals holds.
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
    (
        "clippy",
        "check_modules_resolve_nothing",
        "ci/owners.tsv",
        include_str!("../../../ci/owners.tsv"),
        "method\tstd::fs::read\t-\tproduct of atomos-modules\t",
    ),
    (
        "clippy",
        "check_modules_leave_the_record",
        "ci/owners.tsv",
        include_str!("../../../ci/owners.tsv"),
        "method\tatomos_modulekit::rootfs::Rootfs::recorded\t-\tproduct of atomos-modules\t",
    ),
    (
        "clippy",
        "check_no_configuration_from_code",
        "ci/owners.tsv",
        include_str!("../../../ci/owners.tsv"),
        "method\tatomos_config::project::read\t-\tproduct of atomos-engine,atomos-modulekit,atomos-modules\t",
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
    // The fuzz stage's port: the seeds' helper's breakers, which the
    // contract stage ran in every gate, a test of the driver's own.
    (
        "coverage",
        "fuzz_seeds",
        "atomos-ci",
        "the_helper_measures_and_judges_each_of_its_breakers_as_it_must",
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

/// That ci/legacy.sh, whose functions are `defined`, has a stage's
/// function for every stage the driver plans a job of the shell for,
/// `shell`, and none for a stage whose jobs are the driver's alone.
fn stages_agree(defined: &BTreeMap<String, Vec<String>>, shell: &[Stage]) {
    for stage in Stage::ALL {
        assert_eq!(
            defined.contains_key(&format!("stage_{}", stage.word())),
            shell.contains(&stage),
            "ci/legacy.sh's stage_{} and the driver's jobs disagree",
            stage.word()
        );
    }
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
    stages_agree(&defined, &shell);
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
    // Each stage whose skips the driver judges runs no job of the shell's.
    for stage in JUDGED {
        let parsed: Stage = stage.parse().expect("a stage");
        assert!(!shell.contains(&parsed), "{stage} is still the shell's");
        sets.get_mut(*stage)
            .expect("a stage")
            .insert("skip".to_owned());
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
            .any(|line| line.contains("| \"$ATOMOS_CI_DRIVER\" __gating ")),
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
        "listing=\"$(printf '%s\\n' \"${tests[@]}\" | \"$ATOMOS_CI_DRIVER\" __parts select",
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
        body[none + 1].contains("\"$ATOMOS_CI_DRIVER\" __parts ran \"$crate/$name\" </dev/null"),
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
        "printf '%s\\n' \"${finished[@]}\" | \"$ATOMOS_CI_DRIVER\" __parts ran \"$crate/$name\"",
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
        "| \"$ATOMOS_CI_DRIVER\" validate times --history \"$history\" --tier \"$KEPT\" --tree \"${ATOMOS_CI_TREE:--}\"",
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

/// The quoted words of `line` after its first `after`, in their order,
/// each with its quotes.
fn quoted_after<'l>(line: &'l str, after: &str) -> Vec<&'l str> {
    let Some((_, rest)) = line.split_once(after) else {
        return Vec::new();
    };
    rest.split_whitespace()
        .filter(|word| word.len() > 1 && word.starts_with('"') && word.ends_with('"'))
        .collect()
}

/// Verifies: REQ-CI-780. Technique: structural inspection of
/// `acceptance_tests` in `ci/legacy.sh`. Oracle: decision 0358 -- a slow
/// test is run again on the same tree, in its crate's directory as its
/// first run found it (`crate_directory`, flat or in its place after the
/// move, roadmap M3.82): `acceptance_again` is handed the directory
/// expression `run_acceptance` is.
#[test]
fn a_slow_acceptance_test_runs_again_in_the_directory_of_its_first_run() {
    let script = std::fs::read_to_string(LEGACY).expect("ci/legacy.sh read");
    let bodies = bodies(&script);
    let tests = &bodies["acceptance_tests"];
    let first: Vec<&str> = tests
        .iter()
        .filter(|line| line.trim_start().starts_with("run_acceptance "))
        .filter_map(|line| {
            // The release tier's record of the target, where it is handed
            // on, comes first (roadmap M0.693): the directory after it.
            quoted_after(line, "run_acceptance ")
                .into_iter()
                .find(|word| *word != "\"${recorded[@]}\"")
        })
        .collect();
    let again: Vec<&str> = tests
        .iter()
        .filter_map(|line| quoted_after(line, "acceptance_again ").get(1).copied())
        .collect();
    assert_eq!(first, ["\"$REPO_ROOT/$directory\""], "{tests:#?}");
    assert_eq!(again, first, "{tests:#?}");
    assert!(
        tests
            .iter()
            .any(|line| line.contains("if ! directory=\"$(crate_directory \"$crate\")\"; then")),
        "acceptance_tests no longer finds its crate's directory by its name"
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
    assert!(!lists_a_test_program(
        "    cargo xtask validate \"\" --list"
    ));
    assert!(!lists_a_test_program("    cargo xtask stage list"));
    assert!(!lists_a_test_program("    \"$binary\"--list"));
    assert!(!lists_a_test_program("    true"));
    let script = "\
tests_to_run() {
    # \"$1\" --list in a comment
    \"$1\" --list --format terse | \"$ATOMOS_CI_DRIVER\" __gating \"$ignored\"
}
";
    assert_eq!(bodies(script)["tests_to_run"].len(), 1);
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
    // The manual's check, which read it too, is the driver's own since
    // slice CI-6 (atomos_ci::docbuild::manual).
    assert!(
        bodies["oracle_environment"]
            .iter()
            .any(|line| line.contains("target=\"$(target_directory)\"")),
        "oracle_environment reads the target directory itself"
    );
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

/// Verifies: REQ-CI-6213, REQ-CI-6214. Technique: scenario, on the lines of
/// `acceptance_tests` that choose and hand on the tree's record and say a
/// test's end, and on `run_acceptance` and `deadlines_of` as they stand,
/// beside a driver of the test's own that writes down what it is asked.
/// Oracle: the driver's `__deadlines` usage (`[--tree-times <FILE>
/// --release-target <TARGET>]` after the history's five flags) and roadmap
/// M0.693 -- the release tier alone hands the tree's record of the target
/// on, through `run_acceptance` to `deadlines_of` and so to the driver,
/// last; a merge hands nothing; a test ended at its deadline (124) is said
/// past its time, any other red failed.
#[test]
fn the_release_tier_alone_draws_deadlines_from_the_tree_s_record_and_says_a_test_past_its_time() {
    let script = std::fs::read_to_string(LEGACY).expect("ci/legacy.sh read");
    let bodies = bodies(&script);
    let tests = &bodies["acceptance_tests"];
    let line = |needle: &str| {
        *tests
            .iter()
            .find(|line| line.contains(needle))
            .unwrap_or_else(|| panic!("acceptance_tests holds no {needle:?}"))
    };
    let place = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory");
    let asked = place.path().join("asked");
    let driver = place.path().join("driver");
    atomos_testkit::executable::write(
        &driver,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" >>'{}'\nwhile read -r name; do printf '60\\t%s\\n' \"$name\"; done\n",
            asked.display()
        ),
        0o755,
    );
    let environment = |tier: &str| {
        [
            ("ATOMOS_CI_DRIVER", driver.display().to_string()),
            ("REPO_ROOT", "/tree".to_owned()),
            ("KEPT", "kept".to_owned()),
            ("TIER", tier.to_owned()),
        ]
    };
    // What acceptance_tests hands run_acceptance, by its own two lines.
    let handed = format!(
        "run_acceptance() {{ printf '<%s>' \"$@\"; echo; }}\n\
         handed() {{\n    local crate=atomos-cli name=qemu directory=crates/atomos-cli \
         binary=/b results=/r memory=4 history=/h tests=(t)\n{}\n{}\n}}\nhanded",
        line("local recorded=()"),
        line("run_acceptance \"${recorded[@]}\""),
    );
    assert_eq!(
        bashed(&handed, place.path(), &environment("release")),
        "<--recorded><atomos-cli/qemu></tree/crates/atomos-cli></b></r><4></h><t>\n"
    );
    assert_eq!(
        bashed(&handed, place.path(), &environment("merge")),
        "</tree/crates/atomos-cli></b></r><4></h><t>\n"
    );
    // What the driver is asked, through run_acceptance and deadlines_of;
    // the run stops at the scope, which the test stands in for.
    let history = place.path().join("history");
    std::fs::write(&history, "").expect("written");
    let run = format!(
        "fail() {{ echo \"FAIL $1\"; }}\naction() {{ :; }}\nuser_scope_bound() {{ echo held; }}\n\
         {}run_acceptance $1 /dir /binary /results 4 {} first second",
        defined(&["deadlines_of", "run_acceptance"]),
        history.display()
    );
    for (tier, given, asked_for) in [
        (
            "release",
            "--recorded atomos-cli/qemu",
            "kept --floor 900 --unmeasured 28800 --counted ok high moved --tree-times \
             /tree/ci/effect-times.tsv --release-target atomos-cli/qemu",
        ),
        (
            "merge",
            "",
            "kept --floor 900 --unmeasured 3600 --counted ok high moved",
        ),
    ] {
        let _ = std::fs::remove_file(&asked);
        let said = bashed(
            &format!("set -- '{given}'; {run}"),
            place.path(),
            &environment(tier),
        );
        assert!(said.starts_with("FAIL acceptance: a scope"), "{said}");
        assert_eq!(
            std::fs::read_to_string(&asked).expect("asked"),
            format!(
                "__deadlines --history {} --tier {asked_for}\n",
                history.display()
            ),
            "{tier}"
        );
    }
    // How a test's red is said, by the line that says it.
    let said = line("past its time: ended at its deadline");
    for (status, words) in [
        (124, "past its time: ended at its deadline"),
        (101, "failed"),
    ] {
        let told = bashed(
            &format!(
                "fail() {{ echo \"FAIL $1\"; }}\nwhat=effect test=t seconds=61.34 \
                 status={status}\n{said}"
            ),
            place.path(),
            &[],
        );
        assert_eq!(told, format!("FAIL effect: t {words} after 61.3 s\n"));
    }
}
