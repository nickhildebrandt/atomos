// SPDX-License-Identifier: Apache-2.0

//! The exploration task's tests: its command lines, its registry, a run of
//! a generator's program -- a stand-in shell saying a report -- recorded
//! with its evidence or refused by what is wrong, the job's turn and the
//! map. A module of its own, so the task's file reads as the task.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_arguments::{Asked as Read, Environment};
use atomos_error::said;
use atomos_output::Output;
use atomos_test_world::exploration::Verdict;

use super::{
    Asked, Command, Failure, GENERATORS, Misused, RECORD, answered, asked, explored, listed,
    program, record, record_of, registered,
};
use crate::process::Program;
use crate::task::grammar;

/// The words of a command line, the program's name left out.
fn words(line: &str) -> Vec<OsString> {
    line.split(' ')
        .filter(|word| !word.is_empty())
        .map(OsString::from)
        .collect()
}

/// What `line`, the words after `cargo xtask`, asks of the exploration as
/// the tree reads it: the command, or what the registry refuses of it;
/// none where the tree refuses the line.
fn read(line: &str) -> Option<Result<Command, Misused>> {
    match atomos_arguments::read(&grammar::PROGRAM, &words(line), &Environment::default()) {
        Ok(Read::Run(invocation)) => {
            Some(asked(&invocation).expect("the tree and the reading agree"))
        }
        _ => None,
    }
}

/// The generator `projects`, asked with what is given.
fn projects(seed: Option<u64>, budget: Option<u64>, record: Option<&Path>) -> Asked {
    Asked {
        generator: registered("projects").expect("registered"),
        seed,
        budget,
        record: record.map(Path::to_owned),
    }
}

/// A stand-in for cargo: a shell that runs `script` with cargo's words
/// after it, as the generator's program is run.
fn stand_in(script: &str) -> Program {
    Program::new("/bin/sh").args(["-c", script, "sh"])
}

/// The stand-in's script that reports `verdict` of the seed it was handed,
/// and says the words it was run with.
fn reporting(verdict: &str) -> String {
    format!(
        "printf '%s\\t%s\\t3\\t{verdict}\\tpppoe=1 two-served=0\\tthree draws\\n' \"${{6#explore_}}\" \
         \"$ATOMOS_SIMULATION_SEED\" > \"$ATOMOS_EXPLORATION_REPORT\"; echo \"cargo $*\"; \
         echo \"budget $ATOMOS_EXPLORATION_BUDGET\" >&2"
    )
}

/// How `exit` ended, comparable.
fn exited(exit: ExitCode) -> String {
    format!("{exit:?}")
}

/// The runs of the record in `directory`.
fn runs(directory: &Path) -> Vec<record::Run> {
    record::read(&std::fs::read_to_string(directory.join(RECORD)).expect("a record")).expect("read")
}

/// Partition of the command lines as the tree reads them: each command,
/// its options in any order, a generator or a seed the registry refuses
/// named, and every line out of the tree refused by it.
#[test]
fn each_command_line_is_read_or_refused_by_what_is_wrong() {
    assert_eq!(read("exploration list"), Some(Ok(Command::List)));
    assert_eq!(read("exploration show"), Some(Ok(Command::Map(None))));
    assert_eq!(
        read("exploration show /r/exploration.tsv"),
        Some(Ok(Command::Map(Some(PathBuf::from("/r/exploration.tsv")))))
    );
    assert_eq!(
        read("__exploration run /r"),
        Some(Ok(Command::Turn {
            record: PathBuf::from("/r"),
            budget: None
        }))
    );
    assert_eq!(
        read("__exploration run /r --budget 60"),
        Some(Ok(Command::Turn {
            record: PathBuf::from("/r"),
            budget: Some(60)
        }))
    );
    assert_eq!(
        read("exploration run projects"),
        Some(Ok(Command::Run(projects(None, None, None))))
    );
    assert_eq!(
        read("exploration run projects --into /r --budget 9 --seed 18446744073709551615"),
        Some(Ok(Command::Run(projects(
            Some(u64::MAX),
            Some(9),
            Some(Path::new("/r"))
        ))))
    );
    assert_eq!(
        read("exploration run clocks"),
        Some(Err(Misused::Generator("clocks".to_owned())))
    );
    for seed in ["18446744073709551616", "+1", "0x2a"] {
        assert_eq!(
            read(&format!("exploration run projects --seed {seed}")),
            Some(Err(Misused::Seed(seed.to_owned()))),
            "{seed}"
        );
    }
    for line in [
        "exploration",
        "exploration show /a /b",
        "exploration run",
        "exploration run projects writers",
        "exploration run projects --seed",
        "exploration run projects --budget +1",
        "exploration run projects --colour 1",
        "exploration list --budget 1",
        "__exploration run",
        "__exploration run /r --seed 1",
        "explore projects",
    ] {
        assert_eq!(read(line), None, "{line}");
    }
}

/// Specification (the registry): each generator listed with its program,
/// its part and its kind, its name one a report holds, its part and kind
/// the exploration map's own words.
#[test]
fn the_registry_lists_each_generator_with_its_program_part_and_kind() {
    assert_eq!(
        listed(),
        "projects\tatomos-cli --test explore_projects\tproject configuration (validate and its \
         plan): strange but valid configurations drawn at random\n\
         writers\tatomos-cli --test explore_writers\tCLI shared state: the project's vault: two \
         writers at once (lost update, torn pair)\n"
    );
    for generator in GENERATORS {
        assert!(
            atomos_test_world::exploration::is_word(generator.name),
            "{}",
            generator.name
        );
        assert!(!generator.budget.is_zero(), "{}", generator.name);
    }
}

/// Specification (the program): cargo's test of the generator's target,
/// from the checkout's root, the seed, the report's file and the budget
/// handed to it -- no budget where none is given.
#[test]
fn the_generator_s_program_is_its_test_target_handed_the_seed_and_report() {
    let asked = projects(None, Some(60), None);
    let ran = program(
        &Program::new("cargo"),
        Path::new("/checkout"),
        &asked,
        7,
        Path::new("/r/report"),
    );
    assert_eq!(
        ran.said(),
        "cargo test --locked -p atomos-cli --test explore_projects"
    );
    assert_eq!(ran.holds("ATOMOS_SIMULATION_SEED"), Some("7".into()));
    assert_eq!(
        ran.holds("ATOMOS_EXPLORATION_REPORT"),
        Some("/r/report".into())
    );
    assert_eq!(ran.holds("ATOMOS_EXPLORATION_BUDGET"), Some("60".into()));
    let unbudgeted = program(
        &Program::new("cargo"),
        Path::new("/checkout"),
        &projects(None, None, None),
        7,
        Path::new("/r/report"),
    );
    assert_eq!(unbudgeted.holds("ATOMOS_EXPLORATION_BUDGET"), None);
}

/// Specification (a run): the seed said first, the program run with it,
/// its output and report kept as the run's evidence, and the run appended
/// to the record -- explored, so green.
#[test]
fn a_run_says_its_seed_first_keeps_its_evidence_and_is_recorded() {
    let directory = tempfile::tempdir().expect("a directory");
    let (output, kept) = Output::kept(false);
    let exit = answered(
        Command::Run(projects(Some(42), Some(5), Some(directory.path()))),
        &stand_in(&reporting("explored")),
        &output,
    );
    assert_eq!(exited(exit), exited(ExitCode::SUCCESS), "{}", kept.status());
    let status = kept.status();
    let seed_said = status
        .find(
            "exploration run projects: seed 42 -- `cargo xtask exploration run projects --seed \
             42` runs it again",
        )
        .expect("the seed said");
    let explored_said = status
        .find("exploration run projects explored (seed 42): three draws")
        .expect("the run said");
    assert!(seed_said < explored_said, "{status}");
    let runs = runs(directory.path());
    assert_eq!(runs.len(), 1);
    let run = &runs[0];
    assert_eq!((run.report.seed, run.report.draws), (42, 3));
    assert_eq!(run.report.verdict, Verdict::Explored);
    assert_eq!(run.part, GENERATORS[0].part);
    assert_eq!(run.revision.len(), 12, "{}", run.revision);
    let evidence = Path::new(&run.evidence);
    assert!(evidence.starts_with(directory.path().join("runs")));
    let output_kept = std::fs::read_to_string(evidence.join("output.log")).expect("kept");
    assert_eq!(
        output_kept,
        "cargo test --locked -p atomos-cli --test explore_projects\nbudget 5\n"
    );
    assert!(evidence.join("report").is_file());
}

/// Specification (the job's turn): the generator whose turn it is run
/// with a seed drawn from the kernel and its registered budget; a red
/// report is recorded and answered as a find.
#[test]
fn the_turn_runs_the_generator_due_with_a_fresh_seed_and_a_red_is_a_find() {
    let directory = tempfile::tempdir().expect("a directory");
    let (output, kept) = Output::kept(false);
    let exit = answered(
        Command::Turn {
            record: directory.path().to_owned(),
            budget: None,
        },
        &stand_in(&reporting("found")),
        &output,
    );
    assert_eq!(
        exited(exit),
        exited(ExitCode::from(crate::continuous::FOUND)),
        "{}",
        kept.status()
    );
    let runs = runs(directory.path());
    assert_eq!(runs[0].report.verdict, Verdict::Found);
    assert!(
        kept.status().contains(&format!(
            "exploration run projects found (seed {})",
            runs[0].report.seed
        )),
        "{}",
        kept.status()
    );
    let output_kept =
        std::fs::read_to_string(Path::new(&runs[0].evidence).join("output.log")).expect("kept");
    assert!(
        output_kept.ends_with(&format!("budget {}\n", GENERATORS[0].budget.as_secs())),
        "{output_kept}"
    );
    assert_eq!(runs[0].report.generator, "projects", "the first never run");
    // The next turn is the next generator never run; then the one run the
    // longest ago.
    for generator in ["writers", "projects"] {
        let exit = answered(
            Command::Turn {
                record: directory.path().to_owned(),
                budget: Some(1),
            },
            &stand_in(&reporting("explored")),
            &output,
        );
        assert_eq!(exited(exit), exited(ExitCode::SUCCESS));
        let last = self::runs(directory.path()).pop().expect("a run");
        assert_eq!(last.report.generator, generator);
        assert_eq!(last.kind, registered(generator).expect("registered").kind);
    }
}

/// Partition of the programs that do not report as one: no report, a
/// report out of form, one of another seed -- each refused, nothing
/// recorded, its output kept.
#[test]
fn a_program_that_does_not_report_as_its_generator_is_refused() {
    let directory = tempfile::tempdir().expect("a directory");
    let asked = projects(Some(42), None, Some(directory.path()));
    let failed = |script: &str| {
        explored(&asked, 42, directory.path(), "3bf724a9e80b", &|report| {
            stand_in(script).env("ATOMOS_EXPLORATION_REPORT", report)
        })
        .expect_err(script)
    };
    let silent = failed("echo built; exit 101");
    assert!(
        matches!(&silent, Failure::Unreported { exit: 101, output } if output.is_file()),
        "{}",
        said(&silent)
    );
    let unformed = failed("echo x > \"$ATOMOS_EXPLORATION_REPORT\"");
    assert!(
        matches!(unformed, Failure::Report(_)),
        "{}",
        said(&unformed)
    );
    let another = failed(
        "printf 'projects\\t41\\t1\\texplored\\tx=1\\t\\n' > \"$ATOMOS_EXPLORATION_REPORT\"",
    );
    assert_eq!(
        said(&another),
        "the report is of projects from seed 41, not of projects from seed 42: another program \
         than the registry's wrote it"
    );
    let unreadable = failed("mkdir \"$ATOMOS_EXPLORATION_REPORT\"");
    assert!(
        matches!(unreadable, Failure::File { .. }),
        "{}",
        said(&unreadable)
    );
    assert!(!directory.path().join(RECORD).exists());
    // A record's directory that is a file holds no run's evidence.
    let a_file = directory.path().join("a-file");
    std::fs::write(&a_file, "").expect("written");
    let nowhere = explored(&asked, 42, &a_file, "3bf724a9e80b", &|_| stand_in("exit 0"))
        .expect_err("no directory");
    assert!(
        matches!(&nowhere, Failure::File { path, .. } if path.ends_with("a-file/runs")),
        "{}",
        said(&nowhere)
    );
    // A program run as a failure is said as one, and exits 1.
    let (output, kept) = Output::kept(false);
    let exit = answered(
        Command::Run(projects(Some(42), None, Some(directory.path()))),
        &stand_in("exit 101"),
        &output,
    );
    assert_eq!(exited(exit), exited(ExitCode::FAILURE));
    assert!(
        kept.status()
            .contains("the generator's program ended (101) and wrote no report"),
        "{}",
        kept.status()
    );
}

/// Specification (the map): the record's newest run of each generator
/// said; a missing record is an empty map, and one out of form a failure.
#[test]
fn the_map_is_said_from_the_record_and_a_misread_record_fails() {
    let directory = tempfile::tempdir().expect("a directory");
    let (output, kept) = Output::kept(false);
    let exit = answered(
        Command::Map(Some(directory.path().join(RECORD))),
        &Program::new("cargo"),
        &output,
    );
    assert_eq!(exited(exit), exited(ExitCode::SUCCESS));
    assert_eq!(
        kept.answered(),
        "part_or_story\tkind_of_trouble\tlast_looked\tmethod\tseed\tresult\n"
    );
    std::fs::write(directory.path().join(RECORD), "x\n").expect("written");
    let (output, kept) = Output::kept(false);
    let exit = answered(
        Command::Map(Some(directory.path().join(RECORD))),
        &Program::new("cargo"),
        &output,
    );
    assert_eq!(exited(exit), exited(ExitCode::FAILURE));
    assert!(
        kept.status()
            .contains("the exploration's record is out of its form"),
        "{}",
        kept.status()
    );
    let exit = answered(
        Command::Turn {
            record: directory.path().to_owned(),
            budget: None,
        },
        &Program::new("cargo"),
        &output,
    );
    assert_eq!(exited(exit), exited(ExitCode::FAILURE));
    let unreadable = tempfile::tempdir().expect("a directory");
    std::fs::create_dir(unreadable.path().join(RECORD)).expect("made");
    let exit = answered(
        Command::Map(Some(unreadable.path().join(RECORD))),
        &Program::new("cargo"),
        &output,
    );
    assert_eq!(exited(exit), exited(ExitCode::FAILURE));
}

/// Specification (the task's entry): `cargo xtask exploration list` --
/// the driver's command of those words, run through the tree -- lists the
/// registry, and a generator the registry lacks is said and exited 3.
#[test]
fn the_task_lists_the_registry_and_refuses_a_line_out_of_its_grammar() {
    let (output, kept) = Output::kept(false);
    let line = ["xtask", "exploration", "list"].map(OsString::from);
    assert_eq!(
        exited(crate::task::dispatch(line.to_vec(), &output)),
        exited(ExitCode::SUCCESS)
    );
    assert_eq!(kept.answered(), listed());
    let line = ["xtask", "exploration", "run", "clocks"].map(OsString::from);
    assert_eq!(
        exited(crate::task::dispatch(line.to_vec(), &output)),
        exited(ExitCode::from(crate::task::USAGE))
    );
    assert!(
        kept.status()
            .contains("cargo xtask exploration run: \"clocks\" is no generator of the registry"),
        "{}",
        kept.status()
    );
}

/// Specification (roadmap M0.25, measured where it runs): the exploration's
/// job is a day's turn on one gate machine of the idle class -- where its
/// draws were measured, its record on that machine alone -- the schedule's
/// table saying so.
#[test]
fn the_exploration_job_is_one_idle_gate_machine_s_daily_turn() {
    use crate::schedule::{EXPLORATION, Place, Schedule, table};
    assert_eq!(
        EXPLORATION.command(),
        "cargo xtask __exploration run <results>"
    );
    assert_eq!(
        (EXPLORATION.place, EXPLORATION.schedule),
        (Place::OneIdleBuildMachine, Schedule::Every { hours: 24 })
    );
    let said = table();
    assert!(said.contains(&format!(
        "| {} | `{}`: the generator of the exploration's registry",
        EXPLORATION.title,
        EXPLORATION.command()
    )));
    assert!(said.contains(Place::OneIdleBuildMachine.said()));
}

/// Specification (where a run is recorded): in the directory asked, or
/// where none is, in the checkout's own `target/exploration`.
#[test]
fn a_run_is_recorded_where_asked_or_in_the_checkout_s_target() {
    let root = Path::new("/checkout");
    assert_eq!(
        record_of(&projects(None, None, None), root),
        root.join("target").join("exploration")
    );
    let asked = Path::new("/elsewhere/record");
    assert_eq!(
        record_of(&projects(None, None, Some(asked)), root),
        asked.to_owned()
    );
}
