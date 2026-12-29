// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask`: the workspace's own tasks, as a person types them
//! (decision 0200).
//!
//! - `cargo xtask ci [--strict] [--tier commit|feature|release] [--plan]
//!   [--list] [stage ...]` -- the pipeline, as `ci/run-all.sh` always took
//!   it, with the same stages and tiers, and exit codes of one meaning each
//!   (decision 0424): 0 everything ran and passed, 2 every job ran and
//!   every failure was classified ([`CLASSIFIED`]), 4 something was skipped
//!   ([`INCOMPLETE`]), 1 a job failed, 3 a usage error; `ci --part
//!   <index>/<count> effect`, one part of the effect stage
//!   ([`crate::partition`]); `ci land-verdict <tree> <onto> <run>...`, whether
//!   runs prove a tree for the landing's tier ([`crate::landing`]); `ci
//!   --bound ...`, the most a run of what it names may take by its jobs' own
//!   deadlines, in seconds, for the gate that bounds the run from outside;
//! - `cargo xtask fix [<path>...]` -- the mechanical form written into the
//!   working tree, in the files the change touches or under the paths
//!   named, and the tables the repository generates ([`crate::fix`]);
//! - `cargo xtask parts select|verdict|times ...` -- a part's tests of a
//!   target, the one verdict over the parts' runs, and the tests' times
//!   written from a machine's history ([`crate::partition`]);
//! - `cargo xtask first-answer` -- a change's first answer, in a minute or
//!   a few where stage 2 takes most of an hour: the crates it affects checked,
//!   then their tests run the nearest to the change first, ending at the
//!   first red with the command that repeats it ([`crate::first_answer`]);
//! - `cargo xtask judge <history> <tier> <tree> [<records> <phases>]` and
//!   `judge --replay <history> <tier>` -- the judge of times
//!   ([`crate::judge`]), on the clock, of a run on a tree, with a run's
//!   records of its QEMU tests the phase that grew named and each test's
//!   phases kept in the history `phases`;
//! - `cargo xtask job <stage>/<name> [<argument>...]` -- the driver's own
//!   work of a job of a run's plan ([`crate::plan::own`]), which the run
//!   starts as a program of its own: a stage's set of the repository's
//!   rules, the commit messages, the secrets scan, the manual's style, the
//!   fuzz targets' corpora replayed, a job of the deps stage, the binding;
//! - `cargo xtask gating [--ignored [--module <module>]] <ignored>` -- the
//!   tests a stage runs of a test program, from its listing on standard
//!   input and its `--ignored` listing in the file `ignored`: those not
//!   ignored, or with `--ignored` the ignored alone, and with `--module`
//!   those of the module named alone ([`crate::listing`]);
//! - `cargo xtask suites list` and `suites network|effect|measurements
//!   [<crate>...]` -- every test of the workspace in its suite and the
//!   stages that run it, and the targets of a suite, of the crates named or
//!   of all, as the shell script's stages run them ([`crate::suites`]);
//! - `cargo xtask programs record|stale|again|run|enter ...` -- a test
//!   step's programs recorded as cargo starts them and run side by side,
//!   each in a network of its own, as the shell script's test steps run
//!   them ([`crate::programs`]);
//! - `cargo xtask deadlines <history> <tier> <floor> <unmeasured>
//!   <counted>` -- the CI's one deadline rule ([`crate::deadline`]) for
//!   each name on standard input, as the shell script's test steps and
//!   acceptance tests ask it; `deadlines --replay <history>...` -- stage
//!   histories replayed against the deadlines of the driver's jobs;
//! - `cargo xtask stage-one <history>...` -- stage 1's processor time
//!   over the whole runs of the commit tier the machines' stage histories
//!   kept since its bound last stepped: their count, level and spread, and
//!   the figure its bound's next step is written with ([`crate::times`]);
//! - `cargo xtask keep <history> <tier> <tree> <seconds> <result> <name>`
//!   -- a run the shell script timed, a test step's or an acceptance
//!   test's, kept in its history as the driver keeps every row
//!   ([`crate::history::append`]);
//! - `cargo xtask control-groups scope|laid|exec ...` -- the control
//!   groups of a run of acceptance tests, its delegated scope asked for and
//!   its guests weighed above its builds
//!   ([`crate::control_groups`]);
//! - `cargo xtask acceptance ...` -- a run of acceptance tests, admitted
//!   by the memory their machines are given ([`crate::admission`]);
//! - `cargo xtask adopted lock <root>`, `adopted unjudged <root>
//!   [<index>]` and `adopted advisories <root> <report.json>` -- adopted
//!   code's lock, what the advisory snapshot cannot judge and the
//!   advisories against it, as the `deps` stage asks them ([`crate::adopted`]), with that module's
//!   exit codes; `adopted compare <root> <upstream> <release.sha256>` -- the
//!   files adopted code follows held to an upstream release's, as whoever
//!   reads a release asks it;
//! - `cargo xtask conservation <run>` -- a coverage run's profiles
//!   settled: each process's counts of a function it never left set aside,
//!   and a profile its process's end tore set apart
//!   ([`crate::conservation`]), which the coverage stage starts;
//! - `cargo xtask shares <shares> <run>` -- the measured machines' records
//!   read off their shares into a coverage run, each whole
//!   ([`crate::shares`]), which the coverage stage's machines start;
//! - `cargo xtask coverage <exports> <host|machines>` -- what a coverage run
//!   measured, judged against the lists: a change's own lines in the
//!   feature tier, the whole tree otherwise ([`crate::coverage`]), which the
//!   coverage stage starts;
//! - `cargo xtask withhold <from> <to>` -- the file `from` written to `to`
//!   with every secret withheld by the one redaction of evidence
//!   (`atomos_secret_patterns::withheld`), which the effect stage's runner
//!   keeps a failed test's output through;
//! - `cargo xtask setup [--check] [--for <stage>[,...]]` -- the
//!   repository's merge drivers ([`crate::fold::driver`]), and the host's
//!   tools, from `ci/tools.tsv`, of the stages named or of every stage
//!   ([`crate::tools`]); a check fails for the drivers only where `--for`
//!   names no stage, since no stage merges in the checkout, and names what
//!   fails it in its last lines;
//! - `cargo xtask fold rows|locks|numbers|derived <path>...`, the same as
//!   Git's merge driver runs it (`--driver %O %A %B %P`), `fold check
//!   --onto <stack> <commit>` and `fold check --base <base> <pin>` -- a
//!   batch folded ([`crate::fold`]);
//! - `cargo xtask derive [--check]` -- every file derived where a tree is
//!   put together written again from the tree ([`crate::derive`]);
//! - `cargo xtask restructure plan|apply|compare|paths|carry ...` -- the
//!   repository's move into its domain folders, and a branch begun before
//!   it carried over it ([`crate::restructure`]), until the day its program
//!   is removed;
//! - `cargo xtask bless <package> <test> [<filter>...]` and `bless --verify
//!   <list>` -- golden files written by a test's own run, and listed
//!   ([`crate::bless`]);
//! - `cargo xtask release build|compare|request|sign ...` -- a release
//!   built once and signed as that build, and two builds compared byte for
//!   byte ([`crate::release`], decision 0115);
//! - `cargo xtask release programs [--measured] [--unchanged] [--tested]
//!   [--target-dir <directory>] [--messages <file>]` -- every program a
//!   release carries, built the one way a release builds them, from the
//!   release set ([`crate::release::programs`], decision 0318);
//! - `cargo xtask unicode <directory>` -- the Unicode Character
//!   Database's files the width table is made from, fetched by hand,
//!   checked against their published SHA-256 and taken in
//!   ([`crate::unicode`]);
//! - `cargo xtask schedule [list | run <job> | check <job> [<release>] | install]` --
//!   the CI's scheduled jobs, each defined once ([`crate::schedule`]);
//! - `cargo xtask continuous import <results>`, `continuous mutate ...`
//!   and `continuous record ...` -- the continuous jobs' finds brought
//!   back, the mutation job's step ([`crate::continuous`]), with their own
//!   exit codes; `continuous strike` -- the survivors of code that is gone
//!   struck from their table;
//! - `cargo xtask bench --before <checkout> --candidate <checkout> --into
//!   <directory> ...` -- atomos's builds and tests measured, two versions
//!   in turn ([`crate::bench`]), with the CI's exit codes;
//! - `cargo xtask frametrace <command> ...` -- the desktop's fluidity
//!   harness ([`crate::frametrace`]), with the harness's own exit codes;
//! - `cargo xtask hardware <command> ...` -- the hardware test harness on
//!   a machine under test ([`crate::hardware`]), with its own exit codes;
//! - `cargo xtask features regenerate|check` -- what cargo resolves, the
//!   features each build root turns on, written down for the cache epochs,
//!   and the release set, written or held ([`crate::features`]);
//! - `cargo xtask generate [--check | --settled] [<name>...]` -- every
//!   generated file written again by the command `ci/generated.tsv` names
//!   for it, held to it, or written twice and the second run held to write
//!   nothing ([`crate::generate`]);
//! - `cargo xtask sysroot check` -- whether the sysroot is its pins, said
//!   by `atomos-sysroot-check`, the program on the sysroot's own crate
//!   ([`crate::sysroot`]);
//! - `cargo xtask manual ...`, `desktop ...`, `site ...`, `oracles ...`,
//!   `wayland ...`, `pdf-lab ...`, `compliance ...`, `sysroot lay|pin`, `rust ...`
//!   and `intrusion-rules ...` -- handed to `atomos-manual-build`, which links
//!   the product the driver does not.

mod readiness;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Duration;

use atomos_output::{Output, Summary};

use crate::base;
use crate::budgets::quiet;
use crate::deadline;
use crate::history::{self, Places};
use crate::inputs::{self, Inputs};
use crate::judging::{deadlines, judge, keep, stage_one_figure};
use crate::machine::{self, Machine, Told};
use crate::model::{Stage, Tier, kept_word};
use crate::oracle_tools;
use crate::plan::{self, Asked, Plan};
use crate::process::{self, Program};
use crate::run::{self, Done, Outcome, Setting};
use crate::snapshot::{self, Snapshots};
use crate::times::{self, STAGES};
use crate::tools;
use readiness::{Readiness, ready};

/// A usage error's status.
pub const USAGE: u8 = 3;

/// The status of a run in which every job ran to its end and every failure
/// was classified by its run -- each a test in quarantine (decision 0259
/// §9) -- and said: never 0, and the only status beside it a landing moves
/// develop on (decision 0424 point 4).
pub const CLASSIFIED: u8 = 2;

/// The status of a run in which every job that ran passed, or failed by
/// classified failures alone, but a check did not run: incomplete, no
/// proof of anything it left out, and never read as classified (decision
/// 0424 point 4: a skip has its own code).
pub const INCOMPLETE: u8 = 4;

/// CONTRIBUTING §7: no test reaches the services of the machine it runs on.
/// Every program a job runs -- cargo, each test's own process, what a test
/// starts, the acceptance tests' programs -- is given both D-Bus buses, the
/// system bus and the session bus, at an address where no socket can ever
/// be, over whatever the shell's say: a path under `/dev/null`, a character
/// device, under which nothing can be made, by root neither -- the address
/// `atomos_testkit::bus::CLOSED` gives every program the testkit starts,
/// said the same way. A test that asks the machine's systemd, another
/// system service or the person's session services as an unprivileged user
/// -- `systemctl start`, `busctl`, `systemd-run` without `--user`, libdbus,
/// sd-bus or GIO -- is refused at once with "Not a directory", rather than
/// changing a developer's machine or putting polkit's password prompt on
/// their desktop (a set-user-ID program and root's systemctl pass it by:
/// CONTRIBUTING says what keeps them out). `systemd-run --user --scope`,
/// which the stages bound their programs' memory by, reaches the person's
/// service manager through its own socket (`$XDG_RUNTIME_DIR/systemd/
/// private`), not the session bus, and so bounds them still: the stages
/// that use it hold that it does. Set once, in the environment every job
/// is started with: each job a program -- a stage of `ci/legacy.sh`, which
/// runs only as one, a cargo, or the driver's own (`cargo xtask job`) --
/// and everything it starts inherits it.
pub const NO_BUS: &str = "unix:path=/dev/null/atomos-tests-are-given-no-bus";

/// CONTRIBUTING §7, the journal's half (decision 0256): every program a job
/// runs is told that no stream is journald's, whatever the shell's standard
/// error is -- `JOURNAL_STREAM` empty, which `atomos-journal` reads as none --
/// so that a program of atomos's under test says its entries as text on
/// standard error, where the test and the run's log read them, and never to
/// the machine's journald by its socket.
pub const NO_JOURNAL_STREAM: &str = "";

/// The variables that keep every program a run starts from the machine's
/// services ([`NO_BUS`], [`NO_JOURNAL_STREAM`]): set in the environment of
/// every job of a run, and of the cargo a first answer records its test
/// programs with ([`crate::first_answer`]), which hands them on.
#[must_use]
pub fn kept_from_the_machine() -> [(String, String); 3] {
    [
        ("DBUS_SYSTEM_BUS_ADDRESS".to_owned(), NO_BUS.to_owned()),
        ("DBUS_SESSION_BUS_ADDRESS".to_owned(), NO_BUS.to_owned()),
        ("JOURNAL_STREAM".to_owned(), NO_JOURNAL_STREAM.to_owned()),
    ]
}

/// The task that runs a job of the driver's own work as a program of its
/// own ([`crate::plan::Work::is_own`]).
pub const JOB: &str = "job";

/// The task `arguments` name, run by [`dispatch`] through the process's one
/// display, made here, at the entry `cargo xtask`'s program calls
/// (CONTRIBUTING §6b). What the process exits with. The desktop's fluidity
/// harness is handed its words before any display is made: it makes the
/// process's one itself, since how much it says is its command line's to
/// ask (`--verbose`) -- a second, unused, would hold a ticker awake for the
/// harness's whole run.
pub fn main(arguments: Vec<OsString>) -> ExitCode {
    match harness_words(&arguments) {
        Some(words) => crate::frametrace::main(&words),
        None => dispatch(arguments, &Output::new(false)),
    }
}

/// The words after `frametrace`, where `arguments` -- the program's name
/// first -- name the fluidity harness's task, which shows what it does
/// through a display of its own ([`main`]); none for any other.
fn harness_words(arguments: &[OsString]) -> Option<Vec<String>> {
    match arguments.get(1..) {
        Some([task, rest @ ..]) if task == "frametrace" => Some(
            rest.iter()
                .map(|word| word.to_string_lossy().into_owned())
                .collect(),
        ),
        _ => None,
    }
}

/// The task `arguments` name, run, showing what it does through `output`:
/// the process's one display ([`main`]), or a test's display that keeps
/// ([`Output::kept`]), so that nothing the task says reaches the test
/// program's own streams. What the process exits with. `frametrace` is
/// [`main`]'s alone, never this: it makes the display it shows through.
pub fn dispatch(arguments: Vec<OsString>, output: &Output) -> ExitCode {
    let arguments: Vec<String> = arguments
        .into_iter()
        .skip(1)
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    let Some((task, rest)) = arguments.split_first() else {
        usage_error(output, "no task named");
        return ExitCode::from(USAGE);
    };
    match task.as_str() {
        "ci" => ci(rest, output),
        base::TASK => base::main(rest, output),
        crate::fix::TASK => crate::fix::main(rest, output),
        crate::affected::TASK => crate::affected::main(rest, output),
        "judge" => judge(rest, output),
        "rerun" => crate::verdict::rerun::main(rest, output),
        crate::first_answer::TASK => crate::first_answer::main(rest, output),
        crate::verdict::program::TASK => crate::verdict::program::main(rest, output),
        "recipes" => crate::recipes::main(rest, output),
        crate::pdf_corpus::NAME => crate::pdf_corpus::main(rest, &Program::cargo(), output),
        "claims" => crate::claims::main(rest, output),
        JOB => job(rest, output),
        "gating" => gating(rest, output),
        "deadlines" => deadlines(rest, output),
        "stage-one" => stage_one_figure(rest, output),
        "keep" => keep(rest, output),
        "suites" => suites(rest, output),
        "programs" => crate::programs::main(rest, output),
        "control-groups" => crate::control_groups::main(rest, output),
        "acceptance" => crate::admission::main(rest, output),
        "adopted" => crate::adopted::main(rest, output),
        "conservation" => conservation(rest, output),
        "shares" => shares(rest, output),
        "coverage" => crate::coverage::main(rest, output),
        "withhold" => withhold(rest, output),
        "setup" => setup(rest, output),
        "fold" => crate::fold::task(rest, output),
        "derive" => crate::derive::task(rest, output),
        "bless" => crate::bless::task(rest, output),
        "schedule" => crate::schedule::main(rest, output),
        "continuous" => crate::continuous::main(rest, output),
        "hardware" => crate::hardware::main(rest, output),
        "release" => crate::release::main(rest, output),
        "unicode" => crate::unicode::main(rest, output),
        "features" => crate::features::main(rest, output),
        "flakes" => crate::flakes::main(rest, output),
        "bench" => crate::bench::main(rest, output),
        "generate" => crate::generate::task(rest, output),
        "restructure" => crate::restructure::main(rest, output),
        "parts" => crate::partition::main(rest, output),
        "binding" => crate::binding::task(rest, output),
        "sysroot" if rest == ["check"] => handed(&crate::sysroot::checking(Path::new(".")), output),
        "manual" | "desktop" | "site" | "oracles" | "wayland" | "pdf-lab" | "compliance"
        | "sysroot" | "rust" | "intrusion-rules" => manual(&arguments, output),
        "help" | "--help" | "-h" => {
            output.answer(&usage());
            ExitCode::SUCCESS
        }
        other => {
            usage_error(output, &format!("unknown task: {other}"));
            ExitCode::from(USAGE)
        }
    }
}

/// The tasks `cargo xtask help` names, each with what it does.
const TASKS: &str = "usage: cargo xtask <task>\n\n\
    tasks:\n\
    \x20 ci [--strict] [--tier commit|feature|release] [--plan] [--list] [stage ...]\n\
    \x20                    with --bound, the most the run may take by its jobs' deadlines,\n\
    \x20                    in seconds, said and not run\n\
    \x20                    the pipeline (CONTRIBUTING.md \u{a7}10); with --part <index>/<count>\n\
    \x20                    effect, one part of the effect stage, by ci/effect-times.tsv\n\
    \x20 ci land-verdict <tree> <onto> <run>...\n\
    \x20                    whether the runs prove the tree Git names <tree> for the feature\n\
    \x20                    tier, the landing's, onto the commit <onto>, asked in the\n\
    \x20                    repository that holds it: 0 proven, 2 proven with every failure\n\
    \x20                    classified, 1 not proven, each red named (decision 0424)\n\
    \x20 parts select <index>/<count> <crate>/<target> <times>, parts verdict <run>...,\n\
    \x20 parts times <history> <tier> <crate>/<target>...\n\
    \x20                    a part's tests of a target, read from standard input; the one\n\
    \x20                    verdict over the parts' runs (0, 2 classified, 4 skipped, 1); the\n\
    \x20                    times' file written from a machine's history of the effect stage\n\
    \x20 fix [<path>...]    the mechanical form written: derive order, import groups, a crate\n\
    \x20                    root's attributes, a manifest's sections and keys, then rustfmt,\n\
    \x20                    in the files the change touches or under the paths named; and the\n\
    \x20                    tables generated from the Unicode Character Database and ci/owners.tsv\n\
    \x20 ci coverage --write-gaps\n\
    \x20                    the coverage stage, writing ci/coverage-gaps.tsv from what it\n\
    \x20                    measured, then holding the coverage to it: a person's command\n\
    \x20 base [<root>]      the change's base a run compares with, of the repository at\n\
    \x20                    <root> or here: the object, a tab, and what it is; or why\n\
    \x20                    there is none and how to give one\n\
    \x20 affected [<root>]  the crates whose tests the change since its base reaches, of\n\
    \x20                    the repository at <root> or here: a crate a line, * for every\n\
    \x20                    crate; or why they cannot be said\n\
    \x20 judge <history> <tier> <tree> [<records> <phases>], judge --replay <history> <tier>\n\
    \x20                    a run's times on a tree judged against a machine's history, and\n\
    \x20                    with its QEMU tests' records the phase that grew named\n\
    \x20 recipes warm <atomos> <examples> <shared> <history> <tier>, recipes held <shared>\n\
    \x20                    the acceptance tests' recipes built before them, and held after\n\
    \x20 pdf-corpus readers, pdf-corpus lay <history> <kept> [<tier>]\n\
    \x20                    the crates whose tests read the PDF corpus, and the corpus laid\n\
    \x20                    before them within a deadline of its own\n\
    \x20 claims counted <records> <ran>\n\
    \x20                    the claims a run's machine tests judged, counted by kind, and\n\
    \x20                    each test whose record does not keep its machines' answers named\n\
    \x20 job <stage>/<name> [<argument>...]\n\
    \x20                    a job of the driver's own work, as a run starts it: the rules,\n\
    \x20                    the commit messages, the secrets, the style, the replay, deps,\n\
    \x20                    the binding\n\
    \x20 verdict <job> <root> <run> <share>\n\
    \x20                    a test job's tests judged as a run starts it when the job's\n\
    \x20                    program ended: failed tests run again, the verdict written\n\
    \x20 rerun <run> <test> [--program <kind>/<name>] [--times <n>]\n\
    \x20                    a test of a run's record run again as its stage ran it\n\
    \x20 first-answer       a change's first answer: the crates it affects checked, then\n\
    \x20                    their tests run the nearest first, ending at the first red with\n\
    \x20                    the command that repeats it; stage 2 named next\n\
    \x20 gating [--ignored [--module <module>]] <ignored>\n\
    \x20                    the tests a stage runs of a test program: its listing, read\n\
    \x20                    from standard input, less the --ignored listing in <ignored>;\n\
    \x20                    with --ignored, those of the --ignored listing alone, and\n\
    \x20                    with --module, those of the module <module> alone, none refused\n\
    \x20 suites list, suites network|effect|measurements [<crate>...]\n\
    \x20                    every test in its suite and the stages that run it; the targets\n\
    \x20                    of a suite, of the crates named or of all, a crate or a target a line\n\
    \x20 programs record|stale|again|run|enter ...\n\
    \x20                    a test step's programs: recorded as cargo starts them, and run side\n\
    \x20                    by side, each in a network of its own (decision 0144)\n\
    \x20 deadlines <history> <tier> <floor> <unmeasured> <counted>\n\
    \x20                    the deadline of each name on standard input, by its runs\n\
    \x20 deadlines --replay <history>...\n\
    \x20                    stage histories replayed against the deadlines of the jobs\n\
    \x20 stage-one <history>...\n\
    \x20                    stage 1's processor time over the histories' whole runs of the\n\
    \x20                    commit tier since its bound stepped, against the bound\n\
    \x20 keep <history> <tier> <tree> <seconds> <result> <name>\n\
    \x20                    a run the shell script timed, kept in the history as a row\n\
    \x20 control-groups scope <unit> <processors> <acceptance's words>, laid <processors>\n\
    \x20   <acceptance's words>, exec <scope> <test> -- <program> [<argument>...]\n\
    \x20                    the control groups of a run of acceptance tests: its scope\n\
    \x20                    asked for, its guests weighed above its builds, a test born\n\
    \x20                    in its own\n\
    \x20 acceptance <memory> <tier> <jobs> <room> <scope|-> <directory> <binary> <results>\n\
    \x20   [--ignored]      the tests on standard input run, admitted by what their machines\n\
    \x20                    are given, each machine started once its memory is reserved\n\
    \x20 adopted lock <root>, adopted unjudged <root> [<index>],\n\
    \x20 adopted advisories <root> <report.json>\n\
    \x20                    adopted code's lock, what the advisory snapshot cannot judge,\n\
    \x20                    and the advisories against it (the deps stage)\n\
    \x20 adopted compare <root> <upstream> <release.sha256>\n\
    \x20                    the files adopted code follows, held to an upstream release's\n\
    \x20                    as sha256sum writes them\n\
    \x20 conservation <run>\n\
    \x20                    a coverage run's profiles settled: each process's counts of a function\n\
    \x20                    it never left set aside (settled.tsv), each torn profile set apart\n\
    \x20 shares <shares> <run>\n\
    \x20                    the measured machines' records read off their shares into a coverage\n\
    \x20                    run, each whole, an empty one too, and each share removed\n\
    \x20 coverage <exports> <host|machines>\n\
    \x20                    what a coverage run measured judged against the lists: a change's own\n\
    \x20                    lines in the feature tier, the whole tree otherwise (ATOMOS_COVERAGE_SCOPE)\n\
    \x20 withhold <from> <to>\n\
    \x20                    <from> written to <to> with every secret withheld, as evidence is\n\
    \x20 setup [--check] [--for <stage>[,...]]\n\
    \x20                    the repository's merge drivers, and the host's tools, as\n\
    \x20                    ci/tools.tsv lists them: those of the stages or groups named\n\
    \x20                    (all, compile, workspace, tests), or of every stage, and the\n\
    \x20                    sysroot, for stages that compile; with --for, a check holds the\n\
    \x20                    machine to the stages' tools alone: no stage merges in the\n\
    \x20                    checkout, so a driver lacking is only said\n\
    \x20 fold rows|locks|numbers|derived <path>..., fold check --onto <stack> <commit>\n\
    \x20                    a batch folded: a conflicted index, lock, file of counts or derived\n\
    \x20                    file merged three ways, and the stack checked after a pick; with\n\
    \x20                    --driver <base> <ours> <theirs> <path>, the merge as Git's driver\n\
    \x20 fold check --base <base> <pin>\n\
    \x20                    every translation the base holds kept at the pin, where the pin's\n\
    \x20                    template holds its message\n\
    \x20 derive [--check]\n\
    \x20                    every file derived where a tree is put together written again from\n\
    \x20                    the tree; --check writes nothing and fails where a file differs\n\
    \x20 restructure plan|apply|compare|paths|carry ...\n\
    \x20                    the repository's move into its domain folders, checked against its\n\
    \x20                    inverse, and a branch begun before it carried over it (until 2027-01-16)\n\
    \x20 bless [--ignored] <package> <test> [<filter>...], bless --verify <list>\n\
    \x20                    golden files written by a test's own run, each listed with its\n\
    \x20                    object; and a list's files checked against it where they arrived\n\
    \x20 release build|compare|request|sign ...\n\
    \x20                    a release built once and signed as that build, and two builds\n\
    \x20                    compared byte for byte (decision 0115)\n\
    \x20 release programs [--measured] [--unchanged] [--tested] [--target-dir <directory>]\n\
    \x20                  [--messages <file>]\n\
    \x20                    every program a release carries, built the one way a release\n\
    \x20                    builds them, from the release set (decision 0318)\n\
    \x20 unicode <directory>\n\
    \x20                    the Unicode Character Database's files, fetched by hand into\n\
    \x20                    <directory>, checked against their published SHA-256 and taken\n\
    \x20                    in as the tree holds them; the width table written again\n\
    \x20 schedule [list | run <job> | check <job> [<release>] | install]\n\
    \x20                    the CI's scheduled jobs: the snapshots stages 1 and 2 judge against\n\
    \x20 continuous import <results>, continuous record <results> <target> <revision> <end>\n\
    \x20                    the router's fuzzing and mutation finds brought into the checkout,\n\
    \x20                    and a campaign recorded (0 nothing new, 4 something found)\n\
    \x20 continuous strike\n\
    \x20                    the survivors of code that is gone struck from\n\
    \x20                    ci/mutants-survived.tsv by the import's own rule, with no results\n\
    \x20 continuous mutate <results> [<i>/<n>]\n\
    \x20                    the next part of every crate's mutants, by risk and by content,\n\
    \x20                    run and recorded (0 tested, 5 nothing to do, 1 failed or its\n\
    \x20                    baseline failed)\n\
    \x20 continuous watch <repository> <revision>\n\
    \x20                    each of the router's jobs' last good run from the table at the\n\
    \x20                    commit, one older than a day warned of (0 none warned of, 4 one or more)\n\
    \x20 bench --before <checkout> --candidate <checkout> --into <directory> ...\n\
    \x20                    builds and tests measured, the version before and the candidate\n\
    \x20                    in turn (cargo xtask bench help; its exit codes are the CI's)\n\
    \x20 frametrace <command> ...\n\
    \x20                    the desktop's fluidity harness: a trace recorded and judged\n\
    \x20                    (cargo xtask frametrace help; its exit codes are its own)\n\
    \x20 hardware <command> ...\n\
    \x20                    the hardware test harness: a claim asked of a machine under test\n\
    \x20                    over SSH (cargo xtask hardware help; its exit codes are its own)\n\
    \x20 flakes enter [--group <group>] [--umask <mask>] [--network <low>-<high>] [--zone <zone>]\n\
    \x20   -- <program> [<argument>...]\n\
    \x20                    a test program started under a round's conditions, as the flakes\n\
    \x20                    stage starts each\n\
    \x20 features regenerate|check [--workspace <directory>]\n\
    \x20                    what cargo resolves, the features each build root turns on,\n\
    \x20                    written down for the cache epochs (derive --check holds it),\n\
    \x20                    and the release set, written or held to the programs' table\n\
    \x20 sysroot check      whether the sysroot is its pins (atomos-sysroot-check)\n\
    \x20 manual ..., desktop ..., site ..., oracles ..., wayland ..., pdf-lab ...,\n\
    \x20 compliance ..., sysroot lay|pin, rust ..., intrusion-rules ...\n\
    \x20                    the manual, the desktop's tree, the website, the oracles'\n\
    \x20                    packages, the Wayland protocols' code, the PDF corpus,\n\
    \x20                    the Grundschutz++ catalogue's pin, the sysroot laid or\n\
    \x20                    pinned, a release of Rust's verified by its signed\n\
    \x20                    manifest and the pinned ET Open rule set\n\
    \x20                    (atomos-manual-build)\n\
    \x20 generate [--check | --settled] [<name>...]\n\
    \x20                    every file ci/generated.tsv names written again by its command,\n\
    \x20                    or the generators named alone; --check writes nothing and fails\n\
    \x20                    where a file differs; --settled runs them twice and fails where\n\
    \x20                    the second run writes a file\n\
    \x20 binding [<crate>...]\n\
    \x20                    the generated bindings to C libraries written again from their\n\
    \x20                    headers, those of the crates named or every one (decision 0261)\n\n";

/// What `cargo xtask help` says.
fn usage() -> String {
    format!(
        "{TASKS}{}\n\
         the variables of the caller's a run takes, a job handed no other ATOMOS_*:\n\
         {}\n\
         exit: 0 all ran and passed, 2 every failure classified, 4 something skipped, 1 failed,\n\
         \x20     3 usage\n",
        plan::listed(),
        crate::inputs::listed()
    )
}

/// A usage error said through `output`, and the usage after it.
pub(crate) fn usage_error(output: &Output, why: &str) {
    output.error(why);
    output.relayed(usage());
}

/// A command line of `ci` read: what was asked, or what `--list` and
/// `--plan` ask instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// A run.
    Run(Asked),
    /// The plan, said and not run.
    Plan(Asked),
    /// The most the run may take, by its jobs' own deadlines -- each job
    /// run to its deadline, one after another, with the runs again it may
    /// take (`bound_of`) -- said in seconds and not run: what a gate
    /// bounds the run by from outside (`--bound`).
    Bound(Asked),
    /// The stages and their tiers.
    List,
    /// The coverage stage alone, in no tier, writing the list of gaps it
    /// judges by ([`plan::gaps_written`]): `coverage --write-gaps`, a
    /// person's command and no gate's -- run, or planned with `--plan`.
    WriteGaps {
        /// `--strict`: a skip is a failure.
        strict: bool,
        /// `--plan`: said and not run.
        planned: bool,
    },
}

/// Why a run could not start, or not go on.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The directory the driver was started in could not be read.
    #[error("the working directory could not be read")]
    Unplaced(#[source] std::io::Error),
    /// The signals that ask a job of the driver's own to end could not be
    /// noted.
    #[error("the signals that end the job could not be noted")]
    Unnoted(#[source] atomos_syscall_process::Errno),
    /// Standard output could not be taken as a job's log.
    #[error("standard output could not be taken as the job's log")]
    Unlogged(#[source] std::io::Error),
    /// The repository could not be read.
    #[error(transparent)]
    Repository(#[from] crate::repository::Error),
    /// The machine could not be measured.
    #[error(transparent)]
    Machine(#[from] machine::Error),
    /// The list of the host's tools could not be read.
    #[error(transparent)]
    Tools(#[from] tools::Error),
    /// The machine's packages, or the oracle groups held to them, could
    /// not be read.
    #[error(transparent)]
    OracleTools(#[from] oracle_tools::Error),
    /// The history could not be found or kept.
    #[error(transparent)]
    History(#[from] history::Error),
    /// The repository's merge drivers could not be read or written.
    #[error(transparent)]
    Fold(#[from] crate::fold::Error),
    /// A program of the run's own could not be started or waited for: the
    /// revision's statement.
    #[error(transparent)]
    Program(#[from] process::Error),
    /// A directory or file of the run could not be made.
    #[error("{} could not be made", path.display())]
    Unmade {
        /// It.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The change `cargo xtask fix` writes has no base to compare with.
    #[error("the change has no base to compare with")]
    Unbased(#[source] base::Baseless),
    /// rustfmt could not format a file the fix put in order.
    #[error("rustfmt could not format {path} as the fix put it in order: {why}")]
    Unformatted {
        /// The file.
        path: String,
        /// What rustfmt, or starting it, said.
        why: String,
    },
    /// A path named to the fix names nothing in the working tree.
    #[error("{path} names nothing in the working tree")]
    Unnamed {
        /// The path, as it was named.
        path: String,
    },
    /// A path named to the fix lies outside the repository.
    #[error("{path} lies outside the repository at {}", root.display())]
    Outside {
        /// The path, as it was named.
        path: String,
        /// The repository's root.
        root: PathBuf,
    },
    /// Symbolic links stand among the working tree's Rust, which the fix
    /// writes nothing beside and starts no rustfmt over: each the
    /// finding of the `unsafe` rule.
    #[error(
        "the working tree holds symbolic links among its Rust, which rustfmt follows to whatever they point at: {}",
        .0.iter().map(|finding| finding.path.as_str()).collect::<Vec<_>>().join(", ")
    )]
    Linked(Vec<atomos_conformance::Finding>),
    /// A file of the repository could not be read.
    #[error("{} could not be read", path.display())]
    Unread {
        /// It.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The width table could not be generated from the files of the
    /// Unicode Character Database the working tree holds.
    #[error("the width table could not be generated from the Unicode Character Database")]
    Table(#[source] atomos_conformance::character_database::Error),
    /// The build directories could not be held against a sweep.
    #[error("the build directories could not be held for the run")]
    Unheld(#[source] crate::sweep::Unheld),
    /// The revision the run builds could not be stated.
    #[error("the revision this run builds could not be stated (decision 0068): {why}")]
    Unstated {
        /// What `ci/revision.py` said.
        why: String,
    },
    /// No jobserver could be made.
    #[error("no jobserver could be made for the run")]
    Jobserver(#[source] std::io::Error),
    /// The run's jobs could not be started, followed or written down.
    #[error("the run could not go on")]
    Run(#[source] std::io::Error),
    /// What the run leaves out by `ci/obsolete.tsv` could not be said.
    #[error("what the run leaves out could not be said")]
    Obsolete(#[from] crate::obsolete::Error),
    /// The directories of the runs before could not be pruned.
    #[error("the runs' directories under {} could not be pruned", path.display())]
    Unpruned {
        /// Where they are.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A job of the driver's own was started outside a run: a variable the
    /// run sets is not set, or is out of its form.
    #[error("a job of the driver's own runs within a run, which sets {0}")]
    Unrun(&'static str),
    /// The driver's own program could not be found, which jobs of its own
    /// run as.
    #[error("the driver's own program could not be found (/proc/self/exe)")]
    Unfound(#[source] std::io::Error),
    /// Stage 1's bound could not be read from the index.
    #[error("stage 1's bound could not be read")]
    Unbounded(#[from] times::Unbounded),
    /// The table of budgets, which holds stage 1's bound, is not in the
    /// index.
    #[error(
        "stage 1's bound, the row {} of {}, is not in the index",
        times::STAGE_ONE,
        atomos_conformance::budgets::LIST
    )]
    Unwritten,
    /// How much work a job of the driver's own did could not be said in
    /// the file its run hands it ([`crate::inputs::WORK`]).
    #[error("how much work it did, {count}, could not be said in {}", inputs::WORK)]
    Unsaid {
        /// The units of work it did.
        count: u64,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The driver was asked to end before its jobs started: while it waited
    /// for the run lock, or in the statement of the revision.
    #[error("the run was ended by signal {0} before its jobs started")]
    Interrupted(i32),
}

impl Error {
    /// The signal the run was asked to end by, where that is what ended it.
    fn signal(&self) -> Option<i32> {
        match self {
            Self::Interrupted(signal)
            | Self::Program(process::Error::Interrupted { signal, .. }) => Some(*signal),
            _ => None,
        }
    }
}

/// A usage error of `ci`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misused {
    /// A tier that is none.
    #[error(transparent)]
    Tier(#[from] crate::model::Untiered),
    /// `--tier` with nothing after it.
    #[error("--tier names no tier (expected commit, feature or release)")]
    NoTier,
    /// `--part` with nothing after it.
    #[error("--part names no part (expected <index>/<count>, as 1/2)")]
    NoPart,
    /// A part that is none.
    #[error(transparent)]
    Part(#[from] crate::partition::Unparted),
    /// `--part` beside another stage than the effect stage, or none.
    #[error("--part runs a part of the effect stage, named alone: ci --part 1/2 effect")]
    Parted,
    /// An option that is none.
    #[error("unknown option: {0}")]
    Option(String),
    /// A stage that is none.
    #[error(transparent)]
    Stage(#[from] crate::model::Unstaged),
    /// `setup --for` with nothing after it.
    #[error("--for names no stage (a stage, or all, compile, workspace or tests)")]
    NoScope,
    /// A word `setup` does not take, or takes once.
    #[error("setup takes [--check] [--for <stage>[,...]], not {0}")]
    Setup(String),
    /// `--write-gaps` with another stage than the coverage stage, or a
    /// tier: a gate never writes what it judges.
    #[error(
        "--write-gaps writes the list of gaps from the coverage stage named alone, and takes no \
         other stage and no tier: a gate never writes what it judges"
    )]
    WriteGaps,
    /// `--take-over` in a landing's gate: the release tier or the effect
    /// stage, which run whole (decision 0275 F4 (a)).
    #[error(
        "--take-over takes nothing over in a landing's gate: the release tier and the effect \
         stage run whole"
    )]
    TakenOver,
}

/// `ci`'s command line read, as `ci/run-all.sh` read it: the options, then
/// the stages; the commit stage named first and followed by a word that is
/// no stage takes the rest as its arguments (`commit <file>`).
///
/// # Errors
///
/// A usage error, named.
pub fn read_command(arguments: &[String]) -> Result<Command, Misused> {
    // `--write-gaps` stands before the stage or after it too, and asks a
    // run or a plan of the coverage stage alone, in no tier: `coverage
    // --write-gaps`.
    if arguments.iter().any(|word| word == "--write-gaps") {
        let others: Vec<String> = arguments
            .iter()
            .filter(|word| *word != "--write-gaps")
            .cloned()
            .collect();
        return match read_command(&others)? {
            Command::Run(asked) if writes_gaps(&asked) => Ok(Command::WriteGaps {
                strict: asked.strict,
                planned: false,
            }),
            Command::Plan(asked) if writes_gaps(&asked) => Ok(Command::WriteGaps {
                strict: asked.strict,
                planned: true,
            }),
            _ => Err(Misused::WriteGaps),
        };
    }
    let mut asked = Asked::default();
    let mut planned = false;
    let mut bounded = false;
    let mut words = arguments.iter().peekable();
    while let Some(word) = words.peek() {
        match word.as_str() {
            "--strict" => asked.strict = true,
            "--keep-going" => asked.keep_going = true,
            "--take-over" => asked.take_over = true,
            "--plan" => planned = true,
            "--bound" => bounded = true,
            "--tier" => {
                words.next();
                asked.tier = Some(words.peek().ok_or(Misused::NoTier)?.parse::<Tier>()?);
            }
            "--part" => {
                words.next();
                asked.part = Some(words.peek().ok_or(Misused::NoPart)?.parse()?);
            }
            "--list" | "-l" | "--help" | "-h" => return Ok(Command::List),
            option if option.starts_with("--") => return Err(Misused::Option(option.to_owned())),
            _ => break,
        }
        words.next();
    }
    // A landing's gate takes nothing over: the release tier, and the effect
    // stage, named below.
    if asked.take_over && asked.tier == Some(Tier::Release) {
        return Err(Misused::TakenOver);
    }
    // A run of the feature tier, stage 2, keeps going: its verdict is every
    // job's, a lane's run as a landing's (archreview-r48 R48-5).
    asked.keep_going |= asked.tier == Some(Tier::Feature);
    let rest: Vec<&String> = words.collect();
    if let [first, second, ..] = rest.as_slice() {
        // Only the commit stage takes arguments, a message's file or a
        // range: a typo in a second stage's name is a usage error, never an
        // argument that runs a shorter pipeline.
        if first.as_str() == Stage::Commit.word() && second.parse::<Stage>().is_err() {
            if asked.part.is_some() {
                return Err(Misused::Parted);
            }
            asked.stages = vec![Stage::Commit];
            asked.arguments = rest[1..].iter().map(|word| (*word).clone()).collect();
            return Ok(asked_as(asked, planned, bounded));
        }
    }
    for word in rest {
        asked.stages.push(word.parse::<Stage>()?);
    }
    // A part is the effect stage's alone: its tests are what is divided.
    if asked.part.is_some() && asked.stages != [Stage::Effect] {
        return Err(Misused::Parted);
    }
    if asked.take_over && asked.stages.contains(&Stage::Effect) {
        return Err(Misused::TakenOver);
    }
    Ok(asked_as(asked, planned, bounded))
}

/// What `asked` asks: its bound where `bounded`, its plan where
/// `planned`, else its run.
fn asked_as(asked: Asked, planned: bool, bounded: bool) -> Command {
    if bounded {
        Command::Bound(asked)
    } else if planned {
        Command::Plan(asked)
    } else {
        Command::Run(asked)
    }
}

/// Whether `asked` may write the list of gaps: the coverage stage named
/// alone, in no tier -- no gate.
fn writes_gaps(asked: &Asked) -> bool {
    asked.stages == [Stage::Coverage] && asked.tier.is_none() && asked.arguments.is_empty()
}

/// `cargo xtask ci`.
fn ci(arguments: &[String], output: &Output) -> ExitCode {
    process::fixed_mask();
    if let Some((verb, rest)) = arguments.split_first()
        && verb == crate::landing::VERB
    {
        return crate::landing::main(rest, output);
    }
    let command = match read_command(arguments) {
        Ok(command) => command,
        Err(error) => {
            usage_error(output, &atomos_error::said(&error));
            return ExitCode::from(USAGE);
        }
    };
    process::fixed_descriptors();
    match command {
        Command::List => {
            output.answer(&plan::listed());
            ExitCode::SUCCESS
        }
        Command::Plan(asked) => said_plan(output, |machine, inputs| {
            plan::plan(&asked, machine, inputs)
        }),
        Command::Bound(asked) => {
            match planned(|machine, inputs| plan::plan(&asked, machine, inputs)).and_then(
                |(plan, root)| {
                    let history = Places::from_environment().directory(&plan.machine.key)?;
                    // A wait the run would not take -- none, or none it can
                    // read -- is no run again.
                    let again = quiet_within(std::env::var_os(inputs::QUIET_WITHIN))
                        .ok()
                        .filter(|wait| !wait.is_zero());
                    bound_of(&plan, &root, &history, again)
                },
            ) {
                Ok(bound) => {
                    output.answer(&format!("{}\n", bound.as_secs()));
                    ExitCode::SUCCESS
                }
                Err(error) => failed(output, &atomos_error::said(&error)),
            }
        }
        Command::WriteGaps {
            strict,
            planned: true,
        } => said_plan(output, |machine, inputs| {
            plan::gaps_written(strict, machine, inputs)
        }),
        Command::Run(asked) => {
            let hook = asked.stages == [Stage::Commit] && !asked.arguments.is_empty();
            run(
                arguments,
                output,
                |machine, inputs| plan::plan(&asked, machine, inputs),
                (hook, asked.take_over),
            )
        }
        Command::WriteGaps {
            strict,
            planned: false,
        } => run(
            arguments,
            output,
            |machine, inputs| plan::gaps_written(strict, machine, inputs),
            (false, false),
        ),
    }
}

/// The most a run of `plan` in the repository at `root` may take by its
/// jobs' own deadlines, each drawn as the run would draw it from the
/// machine's history in `history` (decision 0144, point 4), which no run
/// of the driver outlasts: every job run to its deadline one after
/// another, a job of a stage that compiles nothing twice, as a stage slow
/// at its first run is run again at once (decision 0358); and where the
/// run is a whole commit tier that may run once more on a quiet machine
/// (`again`, the most it waits for one: [`quiet_within`], none where it
/// waits for none), that wait and the run again.
///
/// # Errors
///
/// The machine's history could not be read.
fn bound_of(
    plan: &Plan,
    root: &Path,
    history: &Path,
    again: Option<Duration>,
) -> Result<Duration, Error> {
    let stages = history::read_file(&history.join(STAGES))?.kept;
    let work = work_of(plan, root);
    let once = plan
        .jobs
        .iter()
        .map(|job| {
            let within = deadline::of_job(job.stage, kept_word(plan.kept), &stages, &work).within;
            if job.stage.compiles() {
                within
            } else {
                within.saturating_mul(2)
            }
        })
        .fold(Duration::ZERO, Duration::saturating_add);
    Ok(match again {
        Some(wait) if plan.whole && plan.tier == Tier::Commit => {
            once.saturating_mul(2).saturating_add(wait)
        }
        _ => once,
    })
}

/// The plan `planning` makes on this machine, said and not run.
fn said_plan(output: &Output, planning: impl FnOnce(&Machine, Inputs) -> Plan) -> ExitCode {
    match planned(planning) {
        Ok((plan, _)) => {
            output.answer(&plan.said());
            ExitCode::SUCCESS
        }
        Err(error) => failed(output, &atomos_error::said(&error)),
    }
}

/// A run of the plan `planning` makes, `arguments` its command line --
/// the commit hook's where `hook`, taking over what an earlier run of
/// the same tree passed where `take_over` ([`crate::takeover`]): the
/// reaper's, which starts the driver
/// beneath it ([`crate::reaper`]); the driver is the one it started.
fn run(
    arguments: &[String],
    output: &Output,
    planning: impl FnOnce(&Machine, Inputs) -> Plan,
    (hook, take_over): (bool, bool),
) -> ExitCode {
    let Some(reaper) = std::env::var_os(process::REAPER) else {
        return crate::reaper::reaped(arguments, output);
    };
    if let Err(error) = crate::reaper::bound(&reaper.to_string_lossy()) {
        return failed(output, &atomos_error::said(&error));
    }
    let interrupted = noted();
    match planned(planning)
        .and_then(|(plan, root)| pipeline(&plan, &root, (hook, take_over), output, &interrupted))
    {
        Ok(code) => code,
        Err(error) => match error.signal() {
            Some(signal) => {
                output.error(&atomos_error::said(&error));
                ExitCode::from(u8::try_from(128 + signal).unwrap_or(u8::MAX))
            }
            None => failed(output, &atomos_error::said(&error)),
        },
    }
}

/// The run's ending signals noted rather than ending the driver, so that
/// it ends its jobs first: the signal, once one came, nought before. One
/// thread hands what was noted to the run; a wait for a program of the
/// driver's own sees it itself ([`process::Waited::Interrupted`]). Noted,
/// never blocked: a blocked signal is every child's too, and a job could
/// not be asked to end. Where the kernel would not take the handlers, a
/// signal ends the driver as it ends any program, and the reaper ends
/// what it left.
fn noted() -> Arc<AtomicI32> {
    let interrupted = Arc::new(AtomicI32::new(0));
    let noting = atomos_syscall_process::process::note_signals(&crate::reaper::HANDED_ON);
    let taken = Arc::clone(&interrupted);
    std::thread::spawn(move || {
        while noting.is_ok() {
            if let Some(signal) = atomos_syscall_process::process::noted_signal() {
                taken.store(signal.as_raw(), Ordering::SeqCst);
                return;
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/polls.tsv): a poll of the signals noted; the event would be the signal itself, read \
                          from a descriptor the handler writes to"
            )]
            std::thread::sleep(run::LOOK);
        }
    });
    interrupted
}

/// The failure of the driver itself said, and its status.
pub(crate) fn failed(output: &Output, why: &str) -> ExitCode {
    output.error(why);
    ExitCode::FAILURE
}

/// The plan `planning` makes on this machine, of the caller's variables,
/// and the repository's root.
fn planned(planning: impl FnOnce(&Machine, Inputs) -> Plan) -> Result<(Plan, PathBuf), Error> {
    let here = std::env::current_dir().map_err(Error::Unplaced)?;
    let root = crate::repository::root(&here)?;
    let machine = machine::measured(&Told::from_environment())?;
    Ok((planning(&machine, Inputs::from_environment()), root))
}

/// What a run did, its stages' times and what is said of the stages run
/// again.
type Retimed = (run::Ran, Vec<times::Timed>, Vec<String>);

/// Each stage of a run of `plan`, what it did `ran`, judged by the machine's
/// `history` of stages before it and kept in its history `directory`; one
/// that compiles nothing and was more than twice its level run again at
/// once, on the same tree, and judged again by the first run kept
/// (decision 0358) -- but where the run was interrupted.
fn timed_and_kept(
    plan: &Plan,
    ran: run::Ran,
    history: &[history::Row],
    setting: &Setting<'_>,
    (directory, tree): (&Path, &str),
) -> Result<Retimed, Error> {
    let timed = times::timed(plan, &ran.done, history, tree);
    let slow = times::again(&timed, &ran.done, tree);
    if slow.is_empty() || setting.interrupted.load(Ordering::SeqCst) != 0 {
        times::kept_stages(plan, &timed, directory, tree)?;
        return Ok((ran, timed, Vec::new()));
    }
    ran_again(plan, &slow, (ran, timed), setting, (directory, tree))
}

/// The stages `slow` of a run of `plan` -- what it did `ran`, its stages'
/// times `timed` -- run again at once, on the same tree, in a directory of
/// the run's own (`again`), each judged against the machine's history
/// `directory` with the first run's times kept in it, so that one slow
/// again is `slow-again` (decision 0358): the run's jobs and times with
/// theirs in place, the places either run could not read, and what is said
/// of both runs of each.
fn ran_again(
    plan: &Plan,
    slow: &[Stage],
    (ran, timed): (run::Ran, Vec<times::Timed>),
    setting: &Setting<'_>,
    (directory, tree): (&Path, &str),
) -> Result<Retimed, Error> {
    times::kept_stages(plan, &timed, directory, tree)?;
    let again = times::planned_again(plan, slow);
    let place = setting.directory.join("again");
    // Its events open with what it runs: the slow stages alone, no whole
    // run of the tier.
    let opening = crate::evidence::Opening::of(
        &again,
        &setting.opening.tree,
        setting.opening.revision.clone(),
    )
    .based(setting.opening.base.clone());
    let redone = run::execute(
        &again,
        &Setting {
            directory: &place,
            opening: &opening,
            // Held once, before the first run's first job: no line of the
            // run again's.
            sysroot: None,
            ..*setting
        },
    )
    .map_err(Error::Run)?;
    // Read after the first run's rows were kept, of the one form: what was
    // left behind was said as the run started.
    let stages = history::read_file(&directory.join(STAGES))?.kept;
    let retimed = times::timed(&again, &redone.done, &stages, tree);
    times::kept_stages(&again, &retimed, directory, tree)?;
    let said = times::said_again(&timed, &retimed);
    let unread = unread_by_either(ran.unread, redone.unread);
    let (done, timed) = times::merged(plan, (ran.done, timed), &again, (redone.done, retimed));
    Ok((run::Ran { done, unread }, timed, said))
}

/// The rows of the machine's stage history in the directory `history`
/// ([`STAGES`]), and what the run says once per program among the notes
/// on its times where the file was of an older form, left behind: that a
/// stage's level begins anew ([`history::begun_anew`]).
///
/// # Errors
///
/// The history is there and cannot be read.
fn stages_kept(history: &Path) -> Result<(Vec<history::Row>, Option<String>), Error> {
    let kept = history.join(STAGES);
    let read = history::read_file(&kept)?;
    let anew = read
        .left_behind
        .then(|| history::begun_anew(&[kept.as_path()]))
        .flatten();
    Ok((read.kept, anew))
}

/// The places a run and its second run could not read: the first's
/// `first`, then each of `again`'s it does not name, each once.
fn unread_by_either(mut first: Vec<String>, again: Vec<String>) -> Vec<String> {
    for place in again {
        if !first.contains(&place) {
            first.push(place);
        }
    }
    first
}

/// On a machine the continuous mutation job shares, the run's claim on
/// it, held for as long as the run runs, so that the job yields (docs/ci.md,
/// "Mutation"); a claim that cannot be written is said, and the run goes on
/// beside the job.
fn claimed(output: &Output) -> Option<crate::continuous::claims::Claim> {
    crate::continuous::claims::claimed_from_environment().unwrap_or_else(|error| {
        output.error(&format!(
            "the run's claim on the machine could not be written in {}: {}; the continuous \
             mutation job does not yield to it",
            std::env::var(crate::continuous::claims::CLAIMS).unwrap_or_default(),
            atomos_error::said(&error)
        ));
        None
    })
}

/// Each sanitizer's own target, checked in the repository at `root`, its
/// log `log`, where the change since the base the run was given (`base`)
/// touches what its build is made by ([`crate::sanitizers::checked`]).
fn sanitizer_targets_job(root: &Path, log: std::fs::File, base: Option<&str>) -> Outcome {
    crate::sanitizers::checked::run(
        root,
        log,
        base,
        &|sanitizer| crate::sanitizers::Setting::of(sanitizer, root, None),
        &crate::candidate::builds(
            root,
            std::env::var_os(crate::candidate::BUILD_BASE).as_deref(),
        )
        .join(crate::sanitizers::BUILD),
    )
}

/// The mutation job in the repository at `root`, its log `log`, within the
/// run `within`: cargo-mutants on the cores the allotment granted the job,
/// the gate's record, where the gate names one, its verdicts written with
/// the run's id -- the name of the run's directory; told no cores, it
/// fails, naming what it lacks.
fn mutation_job(
    root: &Path,
    log: std::fs::File,
    within: &Within,
    stop: Arc<std::sync::atomic::AtomicBool>,
) -> Outcome {
    let Some(cores) = within.cores else {
        return Outcome::Failed(format!(
            "the mutation job runs on the cores its run granted it, which {} names",
            crate::inputs::JOB_CORES
        ));
    };
    let gate = within
        .record
        .as_deref()
        .map(|path| crate::mutation::recorded::Gate {
            path,
            run: within
                .run
                .file_name()
                .and_then(std::ffi::OsStr::to_str)
                .unwrap_or("-"),
        });
    crate::mutation::stage(
        &crate::replay::Setting {
            root: root.to_owned(),
            build: root.join(crate::replay::BUILD),
            environment: Vec::new(),
            jobserver: None,
            stop,
        },
        log,
        within.tier,
        cores,
        (within.base.as_deref(), gate),
    )
}

/// The work the run of `plan` in the repository at `root` asks of its
/// stages, for their deadlines: what the caller's variables ask, and the
/// units the mutation stage judges where the plan holds it.
fn work_of(plan: &Plan, root: &Path) -> deadline::Work {
    let mut work = deadline::Work::asked(plan.tier, |name| std::env::var(name).ok());
    if plan.jobs.iter().any(|job| job.stage == Stage::Mutation) {
        let named = std::env::var(crate::base::VARIABLE).ok();
        work.units = crate::mutation::units_at_most(root, plan.tier, named.as_deref());
    }
    work
}

/// A run of the pipeline, `plan` in the repository at `root` -- the commit
/// hook's where `hook`, taking over what an earlier run of the same tree
/// passed where `take_over`: its status. A whole commit tier over stage
/// 1's bound on a loaded machine counts only once the driver ran it again
/// on the machine quiet ([`times::again_quiet`]), whole, as the time it
/// judges is the whole tier's: that run's status is the one it exits
/// with, the first's figure said beside its own.
fn pipeline(
    plan: &Plan,
    root: &Path,
    (hook, take_over): (bool, bool),
    output: &Output,
    interrupted: &Arc<AtomicI32>,
) -> Result<ExitCode, Error> {
    // The machine claimed for every run of it, the one again on a quiet
    // machine among them, so that the continuous mutation job yields.
    let _claim = claimed(output);
    let first = once(plan, root, (hook, take_over), output, interrupted, None)?;
    let proc = Path::new(quiet::PROC);
    repeated(
        first,
        || {
            let within = quiet_within(std::env::var_os(inputs::QUIET_WITHIN));
            quieted(output, interrupted, within, &mut || {
                quiet::measured(proc, quiet::WINDOW)
            })
        },
        |before| Ok(once(plan, root, (hook, false), output, interrupted, Some(before))?.0),
    )
}

/// The status of a run, `first` with what its times said and the load it
/// ran under -- or, where that was a whole commit tier over stage 1's bound
/// on a loaded machine ([`times::again_quiet`]) and the machine came to be
/// quiet (`quiet`), the status of the run once more (`again`), handed what
/// the first said of its bound to say beside its own.
fn repeated(
    (status, said): (ExitCode, Option<Weighed>),
    quiet: impl FnOnce() -> bool,
    again: impl FnOnce(&str) -> Result<ExitCode, Error>,
) -> Result<ExitCode, Error> {
    let Some((said, under)) = said.filter(|(said, under)| times::again_quiet(said, *under)) else {
        return Ok(status);
    };
    if !quiet() {
        return Ok(status);
    }
    again(&times::said_before(&said, under))
}

/// What a run's times said, and the machine's load a core it ran under.
type Weighed = (times::Said, Option<history::Load>);

/// One run of the pipeline, as [`pipeline`] makes it, taking over what an
/// earlier run of the same tree passed where `take_over`; `before`, where
/// it is the run once more on a quiet machine, what the run before it said
/// of its bound: its status, and, where its jobs ran, what its times said
/// and the machine's load it ran under.
fn once(
    plan: &Plan,
    root: &Path,
    (hook, take_over): (bool, bool),
    output: &Output,
    interrupted: &Arc<AtomicI32>,
    before: Option<&str>,
) -> Result<(ExitCode, Option<Weighed>), Error> {
    // Stage 1's bound, read before any job where a whole commit tier is
    // held to it: never a run found unweighable at its end.
    let bound = if plan.whole && plan.tier == Tier::Commit {
        Some(stage_one(root)?)
    } else {
        None
    };
    // The change's base, worked out once ([`based`]).
    let change = ChangeBase::asked(root);
    let Readiness::Ready(sysroot) = ready(plan, root, change.handed(), output)? else {
        return Ok((ExitCode::FAILURE, None));
    };
    // The snapshots the planned stages judge against, refreshed first in
    // the release tier (decision 0200, Q3), then found as they are.
    let places = snapshot::Places::from_environment();
    if !refreshed_first(plan, root, &places, output) {
        return Ok((ExitCode::FAILURE, None));
    }
    let snapshots = Snapshots::found(&places, jiff::Timestamp::now());
    let history = Places::from_environment().directory(&plan.machine.key)?;
    history::made(&history)?;
    // Each job's deadline, drawn as it starts from its stage's runs here in
    // the run's tier (decision 0144, point 4, and decision 0200).
    let (stages, anew) = stages_kept(&history)?;
    let work = work_of(plan, root);
    let deadline_of =
        |job: &plan::Job| deadline::of_job(job.stage, kept_word(plan.kept), &stages, &work);
    let directory = run_directory(root, output)?;
    if plan.whole {
        swept(root, output);
        // A signal noted in the sweep stopped it at once; it ends the run.
        if let Some(signal) = atomos_syscall_process::process::noted_signal() {
            return Err(Error::Interrupted(signal.as_raw()));
        }
    }
    std::fs::create_dir_all(&directory).map_err(unmade(&directory))?;
    // Said before any job, so that whatever reads the run takes its
    // directory by what it said, never by the runs' names' order.
    output.note(&if before.is_some() {
        format!("{}{}", run::SAID_AGAIN, directory.display())
    } else {
        run::said(&directory)
    });
    // Let go of when it is dropped, however the run ends: the lock is the
    // driver's own, and the kernel lets it go with the driver.
    let holder = held(root)?;
    let mut environment = environment_of(plan, &history, &directory);
    let driver = handed_the_run(&mut environment, output)?;
    // The tree the run gates, by its name, read before any job writes:
    // every time the run keeps is kept under it, the shell script's too,
    // so that two runs of one tree are known as such (decision 0358).
    let tree = tree_of(
        root,
        &atomos_directories::Directories::of_this_process(),
        output,
    );
    environment.push((inputs::TREE.to_owned(), tree.clone()));
    if !hook {
        environment.extend(revision(root)?);
    }
    // The change's base, said once and handed to the jobs that compare with
    // it, and what the run leaves out by ci/obsolete.tsv against it.
    let (left, base) = based(root, plan, &change, output, &mut environment)?;
    // The run's fingerprint kept beside its events, and where it was asked
    // to, the jobs an earlier run of it passed taken over (decision 0275
    // F4 (a)): the others alone run, and the run opens its events naming
    // those (decision 0424 point 1); the jobs taken over are said after
    // its end.
    let taken = taken_over(
        plan,
        (root, &directory),
        &tree,
        &environment,
        take_over,
        output,
    )?;
    let remaining = crate::takeover::remaining(plan, &taken);
    let plan = &remaining;
    let opening = opened(plan, &tree, &mut environment).based(base);
    environment.extend(snapshots.environment());
    // The index's files Cargo and the tools read, written out once for the
    // deps stage's jobs and kept until the run, and any stage it runs
    // again, has ended.
    // Said empty where none was written, so that no driver a job starts
    // reads the one its caller's run wrote.
    let exported = exported_once(root, plan, output);
    environment.push((
        inputs::EXPORTED.to_owned(),
        exported.as_ref().map_or_else(String::new, |exported| {
            exported.path().display().to_string()
        }),
    ));
    let jobserver = jobserver::Client::new(plan.machine.cores).map_err(Error::Jobserver)?;
    // The machine's load a core as the run starts, kept with its end's
    // beside a whole run's processor time, which rises with it.
    let (opened_under, began) = (times::load_now(), std::time::Instant::now());
    // The gate's record of the mutation stage's verdicts: read here, and
    // handed the mutation job alone (run::Setting::record).
    let record = std::env::var_os(crate::mutation::recorded::RECORD).map(PathBuf::from);
    let setting = Setting {
        root,
        driver: &driver,
        directory: &directory,
        environment: &environment,
        jobserver: &jobserver,
        output,
        interrupted,
        keep_going: plan.keep_going,
        deadline: &deadline_of,
        opening: &opening,
        record: record.as_deref(),
        sysroot: sysroot.as_ref(),
    };
    let ran = run::execute(plan, &setting).map_err(Error::Run)?;
    crate::obsolete::written(&directory, plan, &left).map_err(Error::Run)?;
    crate::takeover::written(&directory, &taken).map_err(Error::Run)?;
    // Its end's read as its jobs ended, with its time: before a stage of
    // it is run again.
    let (took, ran_under) = (began.elapsed(), times::load_since(opened_under));
    let (ran, timed, again) = timed_and_kept(plan, ran, &stages, &setting, (&history, &tree))?;
    drop(holder);
    let mut said = times::said(plan, &timed, &ran.done, took, bound.as_ref());
    // The run before, over its bound on a loaded machine, said beside this
    // one's: a slowdown never hides behind a busy machine.
    said.notes.extend(before.map(str::to_owned));
    said.notes.extend(anew);
    said.notes.extend(again);
    said.notes
        .extend(sysroot.as_ref().map(crate::sysroot::Held::said));
    times::kept_whole(plan, &ran.done, &history, &tree, (took, &said, ran_under))?;
    let signal = interrupted.load(Ordering::SeqCst);
    let status = summarised(
        plan,
        (&ran.done, &ran.unread),
        output,
        (&said, signal, took),
        (&directory, &left),
    );
    // The run's events end with the status it exits with, which weighs
    // more than its jobs (decision 0424 point 1).
    crate::evidence::exited(&directory, status).map_err(Error::Run)?;
    Ok((ExitCode::from(status), Some((said, ran_under))))
}

/// What the driver hands every job of a run of `plan` before any other:
/// its tier, the tier its times are kept under, the machine's history
/// `history`, whether a skip fails, what the machine keeps, and the run's
/// own directory `directory`.
fn environment_of(plan: &Plan, history: &Path, directory: &Path) -> Vec<(String, String)> {
    let mut environment = vec![
        (inputs::TIER.to_owned(), plan.tier.word().to_owned()),
        (inputs::KEPT.to_owned(), kept_word(plan.kept).to_owned()),
        (
            "ATOMOS_CI_HISTORY".to_owned(),
            history.display().to_string(),
        ),
        (
            inputs::STRICT.to_owned(),
            if plan.strict { "1" } else { "0" }.to_owned(),
        ),
    ];
    environment.extend(kept_from_the_machine());
    environment.extend(placing(directory));
    environment
}

/// The run's temporary directory, said once with its file system, and the
/// driver's own program, which a stage asks to judge its times, handed to
/// every job in `environment` ([`process::temporary`]): a stage told no
/// driver refuses to run, as it does outside the driver. The driver's
/// program.
fn handed_the_run(
    environment: &mut Vec<(String, String)>,
    output: &Output,
) -> Result<PathBuf, Error> {
    let (temporary, said) = process::temporary();
    output.note(&said);
    environment.push(("TMPDIR".to_owned(), temporary.display().to_string()));
    let driver = found(std::env::current_exe())?;
    environment.push((inputs::DRIVER.to_owned(), driver.display().to_string()));
    Ok(driver)
}

/// How long the driver waits for a loaded machine to be quiet, to run a
/// whole commit tier over stage 1's bound again ([`times::again_quiet`]),
/// unless the caller says otherwise ([`inputs::QUIET_WITHIN`]): twenty
/// minutes, a run's six times over, long enough for the queue runs of a
/// build VM to move on.
const QUIET_WITHIN: Duration = Duration::from_mins(20);

/// The most of the processors' time, in thousandths, that may run anything
/// while a machine is quiet enough to run a whole commit tier once more:
/// below 60 %, over a window as the budgets stage measures it (the
/// coordinator's ruling 4 of 2026-12-30).
const AGAIN_MOST_BUSY: u64 = 599;

/// Why the driver waits for no quiet machine: the caller named the wait in
/// no whole number of minutes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{variable}={0} names no whole number of minutes to wait for a quiet machine",
    variable = inputs::QUIET_WITHIN
)]
struct Unwaitable(String);

/// How long the driver waits for a loaded machine to be quiet: the whole
/// minutes `named` ([`inputs::QUIET_WITHIN`]) says, [`QUIET_WITHIN`] where
/// it is not set.
///
/// # Errors
///
/// [`Unwaitable`], with what it says, where it names no whole number of
/// minutes.
fn quiet_within(named: Option<OsString>) -> Result<Duration, Unwaitable> {
    let Some(named) = named else {
        return Ok(QUIET_WITHIN);
    };
    named
        .to_str()
        .and_then(|minutes| minutes.trim().parse::<u64>().ok())
        .map(|minutes| Duration::from_secs(minutes.saturating_mul(60)))
        .ok_or_else(|| Unwaitable(named.to_string_lossy().into_owned()))
}

/// Whether the machine came to be quiet -- busy below 60 % of its
/// processors' time over a window ([`AGAIN_MOST_BUSY`]), measured by
/// `measure` as the budgets stage measures it ([`quiet::waited_below`]) --
/// within `within`, said to `output`; not where the run was interrupted,
/// the wait's minutes named none ([`quiet_within`]), or the machine's time
/// could not be read: no event says that a machine is quiet, and the
/// window is the measurement's own span.
fn quieted(
    output: &Output,
    interrupted: &Arc<AtomicI32>,
    within: Result<Duration, Unwaitable>,
    measure: &mut dyn FnMut() -> Result<quiet::Window, quiet::Error>,
) -> bool {
    if interrupted.load(Ordering::SeqCst) != 0 {
        return false;
    }
    let within = match within {
        Ok(within) => within,
        Err(unwaitable) => {
            output.error(&format!(
                "{}: this run's verdict stands",
                atomos_error::said(&unwaitable)
            ));
            return false;
        }
    };
    if within.is_zero() {
        output.error(&format!(
            "the commit tier spent more than its bound on a machine loaded above {} a core, \
             and the driver is to wait for no quiet machine ({}=0): this run's verdict stands",
            times::LOADED,
            inputs::QUIET_WITHIN
        ));
        return false;
    }
    output.note(&format!(
        "the commit tier spent more than its bound on a machine loaded above {} a core: \
         run once more as the machine is quiet, before it counts (decision 0279)",
        times::LOADED
    ));
    let mut measured = || {
        if interrupted.load(Ordering::SeqCst) == 0 {
            measure()
        } else {
            Err(quiet::Error::Ended)
        }
    };
    let until = std::time::Instant::now() + within;
    match quiet::waited_below(
        until,
        AGAIN_MOST_BUSY,
        &mut |said| output.note(said),
        &mut measured,
    ) {
        Ok(_) => true,
        Err(error) => {
            output.error(&format!(
                "{}: this run's verdict stands",
                atomos_error::said(&error)
            ));
            false
        }
    }
}

/// The fingerprint of a run of `plan` in the repository at `root` on the
/// tree named `tree`, with the checkout beside it ([`checkout_of`]) and the
/// base `environment` hands its jobs, written into the run's `directory`
/// ([`crate::takeover::FILE`]); and where the run was asked to take over
/// (`take_over`), the jobs the newest earlier run of the same fingerprint
/// passed, each said with the run it is taken from. None where the run
/// was not asked, its tree has no name, or Git cannot say its checkout.
///
/// # Errors
///
/// The fingerprint could not be written.
fn taken_over(
    plan: &Plan,
    (root, directory): (&Path, &Path),
    tree: &str,
    environment: &[(String, String)],
    take_over: bool,
    output: &Output,
) -> Result<Vec<crate::takeover::Taken>, Error> {
    let base = environment
        .iter()
        .find(|(name, _)| name == base::VARIABLE)
        .map(|(_, commit)| commit.as_str());
    let Some(print) = checkout_of(root)
        .and_then(|checkout| crate::takeover::fingerprint(plan, tree, &checkout, base))
    else {
        return Ok(Vec::new());
    };
    let path = directory.join(crate::takeover::FILE);
    std::fs::write(&path, &print).map_err(unmade(&path))?;
    let (Some(runs), Some(name), true) = (
        directory.parent(),
        directory.file_name().map(|name| name.to_string_lossy()),
        take_over,
    ) else {
        return Ok(Vec::new());
    };
    let taken = crate::takeover::taken(runs, &name, &print, plan);
    for job in &taken {
        output.note(&format!(
            "{}: taken over from the run {} of the same tree, where it passed (decision 0275 F4 (a))",
            job.job, job.from
        ));
    }
    Ok(taken)
}

/// What a run's jobs read of the checkout at `root` beside its working
/// tree, today ([`crate::takeover::Checkout`]) -- `-` for the commit of a
/// repository of none yet -- or none where Git cannot say it, so that
/// nothing is taken over.
fn checkout_of(root: &Path) -> Option<crate::takeover::Checkout> {
    let (head, _) = crate::repository::said(
        root,
        &["rev-parse", "--verify", "--quiet", "HEAD"],
        crate::repository::Git::Inherited,
    )
    .ok()?;
    let head = if head.exit.success() {
        String::from_utf8_lossy(&head.output).trim().to_owned()
    } else {
        "-".to_owned()
    };
    let directories = atomos_directories::Directories::of_this_process();
    Some(crate::takeover::Checkout {
        head,
        index: crate::repository::index_tree(root, &directories).ok()?,
        day: crate::rules::today().to_string(),
    })
}

/// The change's base as the caller's `ATOMOS_AFFECTED_BASE` names it,
/// worked out once for the run: the sysroot is laid for what the bindings'
/// job reads against it ([`ready`]), and every job that compares is handed
/// it ([`based`]).
struct ChangeBase {
    /// The caller's name of it, where it gives one.
    named: Option<String>,
    /// What the name, or Git's history where there is none, resolved to
    /// ([`base::resolved`]).
    resolved: Result<base::Base, base::Baseless>,
}

impl ChangeBase {
    /// The change's base in the repository at `root`, as this process's
    /// environment names it.
    fn asked(root: &Path) -> Self {
        let named = std::env::var(base::VARIABLE).ok();
        let resolved = base::resolved(root, named.as_deref());
        Self { named, resolved }
    }

    /// The base a job that compares is handed: its commit, or the name
    /// where it resolved to none.
    fn handed(&self) -> Option<&str> {
        self.resolved
            .as_ref()
            .ok()
            .and_then(base::Base::commit)
            .or(self.named.as_deref())
    }
}

/// The change's base in the repository at `root` -- `change`, resolved once for
/// the run from the caller's `ATOMOS_AFFECTED_BASE` where it names one
/// ([`base::resolved`]) -- its commit, in full, which the run's events open
/// with (decision 0424 point 1), none where it names no commit. Where a job of
/// `plan` compares with it, it is said once, and its commit handed to the jobs
/// in `environment`, so that each compares with the one said, however develop
/// moves meanwhile; none where nothing is before, and none where there is no
/// base, which each job that compares fails on, saying it again. With it, what
/// the run leaves out by ci/obsolete.tsv (CONTRIBUTING §9), judged against the
/// same base and handed in `environment` too.
///
/// # Errors
///
/// The list of what is on its way out could not be judged.
fn based(
    root: &Path,
    plan: &Plan,
    change: &ChangeBase,
    output: &Output,
    environment: &mut Vec<(String, String)>,
) -> Result<(Vec<atomos_conformance::obsolete::Left>, Option<String>), Error> {
    let commit = change
        .resolved
        .as_ref()
        .ok()
        .and_then(base::Base::commit)
        .map(str::to_owned);
    let handed = if plan.jobs.iter().any(|job| job.compares(plan.tier)) {
        match &change.resolved {
            Ok(base) => output.note(&format!("the change's base: {base}")),
            Err(baseless) => output.error(&baseless.reported()),
        }
        commit.clone()
    } else {
        None
    };
    let left = crate::obsolete::for_run(root, plan, handed.as_deref().or(change.named.as_deref()))?;
    environment.extend(handed.map(|commit| (base::VARIABLE.to_owned(), commit)));
    environment.extend(crate::obsolete::environment(&left));
    Ok((left, commit))
}

/// A file or directory of the repository at `path` that could not be
/// read, as the error a run says.
pub(crate) fn unread(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |source| Error::Unread {
        path: path.to_owned(),
        source,
    }
}

/// The error of `path`, which could not be made.
pub(crate) fn unmade(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |source| Error::Unmade {
        path: path.to_owned(),
        source,
    }
}

/// The name of the tree the working directory at `root` holds, as the
/// history keeps it ([`crate::repository::tree_name`]), its objects written
/// in the cache directory `directories` names ([`crate::repository::scratch`]):
/// `-`, no tree's, where it could not be said -- and then said why, since
/// no run of it can be slow twice.
fn tree_of(root: &Path, directories: &atomos_directories::Directories, output: &Output) -> String {
    match crate::repository::working_tree(root, directories) {
        Ok(name) => name,
        Err(error) => {
            output.note(&format!(
                "the run's tree has no name, and its times are kept under none, which no \
                 later run shares (decision 0358): {}",
                atomos_error::said(&error)
            ));
            crate::history::UNSAID.to_owned()
        }
    }
}

/// The build directories swept, as every whole run starts
/// ([`crate::sweep::swept`]): what the sweep says, a note each.
fn swept(root: &Path, output: &Output) {
    for line in crate::sweep::swept(root) {
        output.note(&line);
    }
}

/// The build directories held for the run: the run lock held shared while
/// the driver lives ([`crate::sweep::hold`]); a run that cannot hold it
/// does not start, since a sweep could then take away the programs it runs.
fn held(root: &Path) -> Result<atomos_syscall_process::locked::Locked, Error> {
    crate::sweep::hold(root, crate::sweep::HOLD_WAIT, || {
        atomos_syscall_process::process::noted_signal()
            .map(atomos_syscall_process::process::Signal::as_raw)
    })
    .map_err(|unheld| match unheld {
        crate::sweep::Unheld::Interrupted(signal) => Error::Interrupted(signal),
        other => Error::Unheld(other),
    })
}

/// The index's files Cargo and the tools read, written out of the
/// repository at `root` once for the jobs of `plan` that hand them to a
/// tool, the deps stage's ([`crate::deps::shared`]), where it runs any;
/// where they cannot be, each job writes its own, as it did before, and
/// the run says why to `output`.
fn exported_once(root: &Path, plan: &Plan, output: &Output) -> Option<crate::repository::Shared> {
    if !plan
        .jobs
        .iter()
        .any(|job| matches!(job.work, plan::Work::Deps(_)))
    {
        return None;
    }
    crate::deps::shared(root)
        .inspect_err(|error| {
            output.note(&format!(
                "the index's files are written out by each job of the deps stage that reads \
                 them, not once for the run: {}",
                atomos_error::said(error)
            ));
        })
        .ok()
}

/// What every run of `plan` opens its events with, which every verdict
/// over runs reads ([`crate::evidence`], decision 0424): the tree it gates
/// by its name, `tree`, its tier, whether it is the tier's whole run, its
/// part, the revision `environment` states, the machine it was planned for
/// and its jobs; its part told the jobs in `environment`, empty where it
/// runs none, so that a variable left in the caller's environment never
/// runs a whole stage as a part.
fn opened(
    plan: &Plan,
    tree: &str,
    environment: &mut Vec<(String, String)>,
) -> crate::evidence::Opening {
    environment.push((
        "ATOMOS_CI_PART".to_owned(),
        plan.part.map_or_default(|part| part.to_string()),
    ));
    let revision = environment
        .iter()
        .find(|(name, _)| name == "ATOMOS_COMMIT")
        .map(|(_, value)| value.clone());
    crate::evidence::Opening::of(plan, tree, revision)
}

/// The revision the run builds (decision 0068): `ci/revision.py` computes
/// it with Git itself, and every cargo the run starts compiles it in.
pub(crate) fn revision(root: &Path) -> Result<Vec<(String, String)>, Error> {
    let said = Program::new("python3")
        .with_the_caller_s_variables()
        .arg("-I")
        .arg(root.join("ci/revision.py"))
        .arg(root)
        .current_dir(root)
        .output(Duration::from_secs(300))?;
    let text = String::from_utf8_lossy(&said.output);
    let pairs: Vec<(String, String)> = text
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect();
    if !said.exit.success() || pairs.len() != 2 {
        return Err(Error::Unstated {
            why: String::from_utf8_lossy(&said.errors).trim().to_owned(),
        });
    }
    Ok(pairs)
}

/// The run's summary said -- each job's time on the clock and what it
/// spent of the processor, the run's own time, `took` ([`times::own`]),
/// and what the run's times say ([`times::said`]) -- and its status: of the
/// jobs' outcomes `done`, and the places `unread` the run could not read for
/// the cases property tests kept, each of which fails it (§5d rule 51).
fn summarised(
    plan: &Plan,
    (done, unread): (&[Done], &[String]),
    output: &Output,
    (times, signal, took): (&times::Said, i32, Duration),
    (directory, left): (&Path, &[atomos_conformance::obsolete::Left]),
) -> u8 {
    let (summary, skipped, quarantined) = summary_of(plan, done, left);
    output.summary(&summary);
    output.note(&times::own(took, done));
    for note in &times.notes {
        output.note(note);
    }
    if signal != 0 {
        output.error(&format!(
            "the run was ended by signal {signal}; every job's group was ended with it"
        ));
        return u8::try_from(128 + signal).unwrap_or(u8::MAX);
    }
    let failed = failures_of(plan, done, directory);
    for why in &failed {
        output.error(why);
    }
    if !failed.is_empty() {
        return 1;
    }
    if !unread.is_empty() {
        output.error(&format!(
            "the run could not read every case its property tests kept, said above with why; \
             a case found there may be named nowhere (\u{a7}5d rule 51): {}",
            unread.join("; ")
        ));
        return 1;
    }
    ended(plan, done, output, times, (&skipped, &quarantined))
}

/// The summary of the run of `plan` that came to `done`: a row each job,
/// then a section of the checks that did not run and one of the tests in
/// quarantine that failed sometimes, each beside its stage -- and those two
/// lists, which the run's exit reads -- and the tests `left` out by the
/// owner's decision, for days, which change no job's outcome.
fn summary_of(
    plan: &Plan,
    done: &[Done],
    left: &[atomos_conformance::obsolete::Left],
) -> (Summary, Vec<String>, Vec<String>) {
    let mut summary = Summary::new(if plan.whole {
        format!("The {} tier", plan.tier.word())
    } else {
        "The stages named".to_owned()
    });
    let mut table = summary.table(["Job", "Outcome", "Time", "Processor"]);
    for (job, done) in plan.jobs.iter().zip(done) {
        let time = done
            .ran
            .map_or_else(String::new, |(_, took)| atomos_output::duration(took));
        let processor = done.processor.map_or_else(String::new, |spent| {
            format!("{} of the processor", atomos_output::duration(spent))
        });
        table.row([job.id(), how(&done.outcome), time, processor]);
    }
    let skipped = said_of(plan, done, |outcome| match outcome {
        Outcome::Skipped(reasons) | Outcome::Quarantined { skips: reasons, .. } => Some(reasons),
        _ => None,
    });
    listed(
        &mut summary,
        format!("{} check(s) did not run", skipped.len()),
        &skipped,
    );
    // Out by the owner's decision, for days: no job's outcome changed.
    crate::obsolete::summarise(&mut summary, plan, left);
    let quarantined = said_of(plan, done, |outcome| match outcome {
        Outcome::Quarantined { tests, .. } => Some(tests),
        _ => None,
    });
    listed(
        &mut summary,
        format!(
            "{} test(s) in quarantine failed sometimes (decision 0259 \u{a7}9)",
            quarantined.len()
        ),
        &quarantined,
    );
    let foreign: Vec<String> = plan
        .jobs
        .iter()
        .zip(done)
        .flat_map(|(job, done)| {
            done.foreign
                .iter()
                .map(move |said| format!("{}: {said}", job.stage))
        })
        .collect();
    listed(
        &mut summary,
        format!(
            "{} failed test(s) fail on the base too, of the same cause: the base's red, their jobs \
             failed all the same",
            foreign.len()
        ),
        &foreign,
    );
    // A program its job's run never started -- the run ended at a red, or
    // past a bound while it waited -- passed nothing: said by its stage.
    let not_started: Vec<String> = plan
        .jobs
        .iter()
        .zip(done)
        .flat_map(|(job, done)| {
            done.not_started
                .iter()
                .map(move |program| format!("{}: {program}", job.stage))
        })
        .collect();
    listed(
        &mut summary,
        format!(
            "{} test program(s) not started: none of their tests passed or failed",
            not_started.len()
        ),
        &not_started,
    );
    (summary, skipped, quarantined)
}

/// What the run says of each job of `plan` that failed in `done`, every
/// one of them -- a run that kept going may have several -- with where its
/// log is and how to run it alone.
fn failures_of(plan: &Plan, done: &[Done], directory: &Path) -> Vec<String> {
    plan.jobs
        .iter()
        .zip(done)
        .filter_map(|(job, done)| {
            done.outcome.failure().map(|why| {
                format!(
                    "the pipeline failed at {}: {why}; its log is above, and in {}; rerun it alone \
                     with: cargo xtask ci {}",
                    job.id(),
                    directory.display(),
                    job.stage
                )
            })
        })
        .collect()
}

/// How a run that neither a signal nor a failure ended exits, as its
/// `times` judge it, `skipped` and `quarantined` as its summary said them.
fn ended(
    plan: &Plan,
    done: &[Done],
    output: &Output,
    times: &times::Said,
    (skipped, quarantined): (&[String], &[String]),
) -> u8 {
    // No signal and no failure, and still a job that did not run to its
    // end: no pass, whatever stopped it.
    let unfinished: Vec<String> = plan
        .jobs
        .iter()
        .zip(done)
        .filter(|(_, done)| matches!(done.outcome, Outcome::Cancelled | Outcome::NotRun))
        .map(|(job, done)| format!("{} {}", job.id(), done.outcome.word()))
        .collect();
    if !unfinished.is_empty() {
        output.error(&format!(
            "the run did not run every job to its end: {}",
            unfinished.join(", ")
        ));
        return 1;
    }
    if !times.failures.is_empty() {
        // Every job passed, and the processor time a stage spent is none of
        // its own, or stage 1's is above its bound (decision 0279 section
        // 4): the clock's judges nothing.
        for failure in &times.failures {
            output.error(&format!("the run's time fails it: {failure}"));
        }
        return 1;
    }
    if plan.strict && !(skipped.is_empty() && quarantined.is_empty()) {
        // A strict run fails where a check did not run, or a test in
        // quarantine failed, whichever job let it pass (CONTRIBUTING.md 10).
        output.error(&format!(
            "the run is strict, and {} check(s) did not run and {} test(s) in quarantine failed",
            skipped.len(),
            quarantined.len()
        ));
        return 1;
    }
    if !skipped.is_empty() {
        // A skip outranks a classified failure: what did not run proves
        // nothing, and 2 says every job ran (decision 0424 point 4).
        output.note(&format!(
            "every job that ran passed{}, but {} check(s) did not run: the run is not complete \
             and exits {INCOMPLETE}; rerun with --strict to treat a skip as a failure",
            if quarantined.is_empty() {
                String::new()
            } else {
                format!(" but for {} test(s) in quarantine", quarantined.len())
            },
            skipped.len()
        ));
        return INCOMPLETE;
    }
    if !quarantined.is_empty() {
        output.note(&format!(
            "every job ran and passed but for {} test(s) in quarantine, which failed sometimes: \
             each failure is classified, and the run exits {CLASSIFIED}, never 0 (decisions 0259 \
             \u{a7}9 and 0424)",
            quarantined.len()
        ));
        return CLASSIFIED;
    }
    output.note("every job ran and passed");
    0
}

/// How a job came out, as its row of the summary says it.
fn how(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Skipped(reasons) => format!("passed, {} skipped", reasons.len()),
        Outcome::Quarantined { tests, skips } if skips.is_empty() => {
            format!("failed sometimes, {} test(s) in quarantine", tests.len())
        }
        Outcome::Quarantined { tests, skips } => format!(
            "failed sometimes, {} test(s) in quarantine, {} skipped",
            tests.len(),
            skips.len()
        ),
        other => other
            .failure()
            .map_or_else(|| other.word().to_owned(), |why| format!("failed: {why}")),
    }
}

/// What each job of `plan` said of itself, as `picked` takes it from its
/// outcome, each line beside its stage.
fn said_of(
    plan: &Plan,
    done: &[Done],
    picked: impl Fn(&Outcome) -> Option<&Vec<String>>,
) -> Vec<String> {
    plan.jobs
        .iter()
        .zip(done)
        .flat_map(|(job, done)| {
            picked(&done.outcome)
                .into_iter()
                .flatten()
                .map(move |said| format!("{}: {said}", job.stage))
        })
        .collect()
}

/// A section of `summary` headed `heading`, a row each of `lines`, where
/// there are lines.
fn listed(summary: &mut Summary, heading: String, lines: &[String]) {
    if !lines.is_empty() {
        summary.section(heading);
        for line in lines {
            summary.line(line.as_str());
        }
    }
}

/// Where a run in the directory `directory` keeps what it makes, as its
/// stages are told: the run's directory, which a gate brings home -- a
/// window test keeps the pictures of a failed comparison in it, by this
/// name (`atomos_desktop_testkit::picture::RUN`, CONTRIBUTING §5d rule 32),
/// and the acceptance tests what their images entered (decision 0318),
/// by the name the tests read it by, `atomos_testkit::driver_run::VARIABLE`
/// -- and that of its QEMU tests' records, which the test harness writes
/// into (`run::RECORDS_VARIABLE`).
pub(crate) fn placing(directory: &Path) -> [(String, String); 2] {
    [
        (inputs::RUN.to_owned(), directory.display().to_string()),
        (
            crate::run::RECORDS_VARIABLE.to_owned(),
            directory.join(crate::run::RECORDS).display().to_string(),
        ),
    ]
}

/// The record a test of a run keeps: its own timeline, in the directory of
/// the run's records named after the test (atomos-testkit's evidence).
pub(crate) const RECORDED: &str = "timeline.json";

/// `cargo xtask job <stage>/<name> [<argument>...]`: the driver's own work
/// of the job a run's plan names so ([`crate::plan::own`]), handed what its
/// stage was handed, in the repository the working directory is in, what
/// it did written to standard output -- the job as the run starts it, a
/// program of its own, so that it can be ended and what it spends of the
/// processor is its own ([`crate::run`]). What the run is -- its tier,
/// whether it is strict, its directory -- is the run's environment's
/// ([`Within`]). A signal that asks it to end ends what it runs, and it
/// ends with 128 and the signal's number; 0 where it passed, 2 where it
/// passed and skipped what it wrote to `ATOMOS_CI_SKIPS`, 1 otherwise.
fn job(arguments: &[String], output: &Output) -> ExitCode {
    let Some((id, handed)) = arguments.split_first() else {
        usage_error(
            output,
            "job takes the id of a job of the driver's own: job <stage>/<name>",
        );
        return ExitCode::from(USAGE);
    };
    let Some(work) = plan::own(id, handed) else {
        usage_error(output, &format!("{id} names no job of the driver's own"));
        return ExitCode::from(USAGE);
    };
    // Noted, so that a wait for a program it runs ends at once and ends
    // that program's group, which the run's signal to this one's does not
    // reach (crate::process::Waited::Interrupted).
    let noted = atomos_syscall_process::process::note_signals(&crate::reaper::HANDED_ON)
        .map_err(Error::Unnoted);
    let ready = noted
        .and_then(|()| Within::of(|name| std::env::var_os(name)))
        .and_then(|within| own_work().map(|(root, log)| (within, root, log)));
    match ready {
        Ok((within, root, log)) => {
            let skips = std::env::var_os("ATOMOS_CI_SKIPS").map(PathBuf::from);
            let said_in = std::env::var_os(crate::inputs::WORK).map(PathBuf::from);
            let (outcome, did) = ran(&work, &root, log, &within);
            outcome_said(
                output,
                &outcome,
                skips.as_deref(),
                (did, said_in.as_deref()),
            )
        }
        Err(error) => failed(output, &atomos_error::said(&error)),
    }
}

/// How many units of work a job of the driver's own `did`, where its
/// stage counts them, said in the `file` its run hands it
/// ([`crate::inputs::WORK`]): a whole number and a line end, which the
/// run reads as the job ends ([`crate::run::Done::work`]). A job that
/// counts nothing, or that no run started, says nothing.
///
/// # Errors
///
/// Why the count could not be written: the job fails, as one whose skips
/// could not be said does.
fn work_said(did: Option<u64>, file: Option<&Path>) -> Result<(), Error> {
    match did.zip(file) {
        Some((count, file)) => std::fs::write(file, format!("{count}\n"))
            .map_err(|source| Error::Unsaid { count, source }),
        None => Ok(()),
    }
}

/// What a job of the driver's own is told of the run it is a job of, by
/// the run's environment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Within {
    /// The tier the run behaves as (`ATOMOS_CI_TIER`).
    pub tier: Tier,
    /// Whether a skip is a failure (`ATOMOS_CI_STRICT`, `1`).
    pub strict: bool,
    /// The run's directory (`ATOMOS_CI_RUN`).
    pub run: PathBuf,
    /// The directory the machine's history is kept in
    /// (`ATOMOS_CI_HISTORY`), which a run under a candidate of Rust keeps
    /// its own beside ([`crate::candidate`]).
    pub history: PathBuf,
    /// The driver's own program the run is a run of (`ATOMOS_CI_DRIVER`),
    /// which a run under a candidate of Rust runs again.
    pub driver: PathBuf,
    /// The base the run was given to compare with, where it was given one
    /// ([`crate::base::VARIABLE`]): the commit the driver resolved and
    /// handed, or where it handed none the caller's; none for the
    /// repository's own ([`crate::base::resolved`]).
    pub base: Option<String>,
    /// The cores the job's allotment granted it ([`crate::inputs::JOB_CORES`]), which the
    /// mutation job runs its copies on; none where it names no number.
    pub cores: Option<usize>,
    /// The gate's record of the mutation stage's verdicts, where the gate
    /// names one ([`crate::mutation::recorded::RECORD`]).
    pub record: Option<PathBuf>,
}

impl Within {
    /// The run `variable` says, as the run's environment names it.
    ///
    /// # Errors
    ///
    /// [`Error::Unrun`]: a variable the run sets is not set, or its tier is
    /// no tier.
    pub fn of(variable: impl Fn(&str) -> Option<OsString>) -> Result<Self, Error> {
        let set = |name: &'static str| {
            variable(name)
                .map(|value| value.to_string_lossy().into_owned())
                .ok_or(Error::Unrun(name))
        };
        Ok(Self {
            tier: set("ATOMOS_CI_TIER")?
                .parse()
                .map_err(|_| Error::Unrun("ATOMOS_CI_TIER"))?,
            strict: set("ATOMOS_CI_STRICT")? == "1",
            run: PathBuf::from(set(inputs::RUN)?),
            history: PathBuf::from(set("ATOMOS_CI_HISTORY")?),
            driver: PathBuf::from(set(inputs::DRIVER)?),
            base: variable(crate::base::VARIABLE).map(|base| base.to_string_lossy().into_owned()),
            cores: variable(crate::inputs::JOB_CORES)
                .and_then(|cores| cores.to_str()?.parse().ok()),
            record: variable(crate::mutation::recorded::RECORD).map(PathBuf::from),
        })
    }
}

/// `work` done in the repository at `root`, what it did written to `log`,
/// as a job of the run `within` says: how it came out, and how many units
/// of work it did where its stage counts them
/// ([`crate::model::Stage::counted`]). Work that is no job of the driver's
/// own fails, naming itself.
fn ran(
    work: &plan::Work,
    root: &Path,
    log: std::fs::File,
    within: &Within,
) -> (Outcome, Option<u64>) {
    let base = within.base.as_deref();
    match work {
        plan::Work::Commits { arguments } => {
            let (outcome, judged) = crate::commits::run(root, log, arguments, base);
            (outcome, Some(judged))
        }
        plan::Work::Secrets => {
            let (outcome, read) = crate::secrets::run(root, log, within.tier, base);
            (outcome, Some(read))
        }
        other => (uncounted(other, root, log, within), None),
    }
}

/// `work` done as [`ran`] does it, where its stage counts no work.
fn uncounted(work: &plan::Work, root: &Path, log: std::fs::File, within: &Within) -> Outcome {
    use plan::Work;
    // A program it runs ends on a signal this program noted, never on a
    // flag: nothing sets one here.
    let unset = || Arc::new(std::sync::atomic::AtomicBool::new(false));
    let snapshots = || {
        Snapshots::found(
            &snapshot::Places::from_environment(),
            jiff::Timestamp::now(),
        )
    };
    let base = within.base.as_deref();
    match work {
        Work::Rules(set) => crate::rules::run(root, log, *set, within.tier, within.strict, base),
        Work::Style => crate::style::run(root, log, unset()),
        // rustfmt over the packages the change touched, in the commit tier.
        Work::Format => crate::format::run(root, log, within.tier == Tier::Commit),
        // Its builds below the candidate's home in a run under one, below
        // the checkout's root otherwise.
        Work::Replay => crate::replay::run(
            &crate::replay::Setting {
                root: root.to_owned(),
                build: crate::candidate::builds(
                    root,
                    std::env::var_os(crate::candidate::BUILD_BASE).as_deref(),
                )
                .join(crate::replay::BUILD),
                environment: Vec::new(),
                jobserver: None,
                stop: unset(),
            },
            log,
            crate::replay::BOUNDS,
        ),
        // ProVerif's models handed to it in a path of the run's own,
        // removed after.
        Work::Models => crate::protocol_models::run(root, &within.run.join("models"), log),
        Work::Deps(job) => crate::deps::run(
            *job,
            root,
            &crate::deps::cargo().until(unset()),
            log,
            &snapshots().advisories,
            // The commit tier's judges the crates the change touched.
            within.tier == Tier::Commit,
        ),
        // The documentation's jobs, handed the revision the run stated and
        // what it leaves out.
        Work::Docbuild(job) => crate::docbuild::run(
            *job,
            &crate::docbuild::Setting::of_run(root, within.strict, unset(), |name| {
                std::env::var(name).ok()
            }),
            log,
        ),
        // The generator writes into a path of the run's own, removed after.
        Work::Binding => crate::binding::run(root, &within.run.join("binding"), log, base),
        Work::Cryptography => crate::cryptography::run(root, log, &unset()),
        // The pin against the snapshot found as the run finds it.
        Work::Toolchain => {
            crate::toolchain::run(root, log, &snapshots().toolchain, crate::toolchain::today())
        }
        // Cargo, asked for each workspace's targets, within its bound.
        Work::Suites => crate::suites::run(root, log),
        // The sources in the cache the run's environment names, the test
        // built with the jobserver it handed on.
        Work::PasswordLists => crate::password_lists::run(
            &crate::replay::Setting {
                root: root.to_owned(),
                build: root.join(crate::replay::BUILD),
                environment: Vec::new(),
                jobserver: None,
                stop: unset(),
            },
            log,
        ),
        // The list judged against the base the run was given, or Git's.
        Work::Obsolete => crate::obsolete::run(root, log, base),
        // The flakes stage's rounds, in the scope the run started it in.
        Work::Flakes => crate::flakes::run(root, log, within),
        // The tests of the change's crates, or of every crate.
        Work::Tests { affected } => crate::steps::run(
            root,
            if *affected {
                crate::model::Stage::Affected
            } else {
                crate::model::Stage::Mechanism
            },
            log,
            within,
        ),
        // The absolute budgets, on the machine the stage waits to be quiet,
        // their record kept in the run's history.
        Work::Budgets => crate::budgets::run(root, log, within),
        // The candidate the snapshot found as the run finds it records, and
        // the tier run under it by this program.
        Work::Candidate => crate::candidate::run(
            &crate::candidate::Setting::of_run(root.to_owned(), &snapshots(), within, unset()),
            log,
        ),
        // The results kept where the router's jobs keep theirs.
        Work::Sanitizer(sanitizer) => crate::sanitizers::run(
            *sanitizer,
            &crate::sanitizers::Setting::of(
                *sanitizer,
                root,
                std::env::var_os(crate::sanitizers::RESULTS_VARIABLE).map(PathBuf::from),
            ),
            log,
            crate::sanitizers::BOUNDS,
        ),
        Work::Mutation => mutation_job(root, log, within, unset()),
        Work::SanitizerTargets => sanitizer_targets_job(root, log, base),
        other => Outcome::Failed(format!("{other:?} is no job of the driver's own")),
    }
}

/// The driver's own program as the kernel `found` it, or the error that
/// names it: a job of the driver's own never started as nothing.
fn found(found: Result<PathBuf, std::io::Error>) -> Result<PathBuf, Error> {
    found.map_err(Error::Unfound)
}

/// Stage 1's bound as the index of the repository at `root` writes it.
///
/// # Errors
///
/// The index could not be read, holds no bound, or one out of its form.
pub fn stage_one(root: &Path) -> Result<times::Bound, Error> {
    const PLACES: &[&str] = &[atomos_conformance::budgets::LIST];
    let tree = crate::repository::index(root, PLACES)?;
    let bytes = tree
        .file(atomos_conformance::budgets::LIST)
        .ok_or(Error::Unwritten)?;
    Ok(times::Bound::read(&String::from_utf8_lossy(bytes))?)
}

/// The repository the working directory is in, and the job's log: this
/// program's standard output, which the run made the job's log.
#[expect(
    clippy::disallowed_methods,
    reason = "a job's own stream: its standard output is the log file the run made the job's, \
              never a person's terminal (crate::run)"
)]
fn own_work() -> Result<(PathBuf, std::fs::File), Error> {
    use std::os::fd::AsFd as _;
    let here = std::env::current_dir().map_err(Error::Unplaced)?;
    let root = crate::repository::root(&here)?;
    let log = std::io::stdout()
        .as_fd()
        .try_clone_to_owned()
        .map_err(Error::Unlogged)?;
    Ok((root, std::fs::File::from(log)))
}

/// The directory of a new run of the repository at `root`, under its
/// build directory's `ci/` and named by when it starts, now
/// ([`run::Name`]) -- whole, from `/`, so that every reader of it, a job in
/// any directory among them, finds it -- the runs before it pruned to
/// leave room for it and the QEMU records of a week ago with them; what
/// is there and is no run's said on `output`, left to its owner.
///
/// # Errors
///
/// [`Error::Unplaced`]: the working directory, which a relative build
/// directory is beneath, could not be read; [`Error::Unpruned`]: a run
/// before could not be removed.
pub(crate) fn run_directory(root: &Path, output: &Output) -> Result<PathBuf, Error> {
    let target = std::env::var_os("CARGO_TARGET_DIR")
        .filter(|directory| !directory.is_empty())
        .map_or_else(|| root.join("target"), PathBuf::from);
    let runs = std::path::absolute(target.join("ci")).map_err(Error::Unplaced)?;
    let name = run::Name::now();
    let records_before = name
        .seconds()
        .saturating_sub(run::RECORDS_KEPT_FOR.as_secs());
    let pruned = run::pruned(&runs, run::KEPT_RUNS - 1, records_before).map_err(|source| {
        Error::Unpruned {
            path: runs.clone(),
            source,
        }
    })?;
    if !pruned.unnamed.is_empty() {
        output.note(&unnamed_said(&runs, &pruned.unnamed));
    }
    Ok(runs.join(name.to_string()))
}

/// What a run says of the entries in its runs' directory `runs` that are
/// no run's, `unnamed`: each by its name, left to its owner to remove.
fn unnamed_said(runs: &Path, unnamed: &[PathBuf]) -> String {
    let names: Vec<String> = unnamed
        .iter()
        .filter_map(|entry| entry.file_name())
        .map(|name| name.to_string_lossy().into_owned())
        .collect();
    let (count, each) = if names.len() == 1 {
        ("one entry".to_owned(), "it")
    } else {
        (format!("{} entries", names.len()), "each")
    };
    format!(
        "{} holds {count} named as no run is, which no run removes: remove {each} by its name: \
         {}",
        runs.display(),
        names.join(", ")
    )
}

/// Whether the snapshots at `places` may be found as they are: in the
/// release tier, once [`refreshed`] refreshed them, given the checkout at
/// `root` (decision 0200, Q3); why not said on `output`.
fn refreshed_first(plan: &Plan, root: &Path, places: &snapshot::Places, output: &Output) -> bool {
    if plan.tier != Tier::Release {
        return true;
    }
    match refreshed(plan, root, places, output) {
        Ok(()) => true,
        Err(error) => {
            output.error(&format!(
                "the release tier refreshes its snapshots first: {}",
                atomos_error::said(&error)
            ));
            false
        }
    }
}

/// The snapshots `plan`'s stages judge against refreshed, given the
/// checkout at `root`, whose adopted crates and pinned release the
/// advisories' refresh records; what each refresh said noted.
///
/// # Errors
///
/// Why a snapshot could not be refreshed.
fn refreshed(
    plan: &plan::Plan,
    root: &Path,
    places: &snapshot::Places,
    output: &Output,
) -> Result<(), snapshot::Error> {
    for kind in snapshot::Kind::ALL {
        if plan.jobs.iter().any(|job| job.stage == kind.judged_by()) {
            // Given the checkout, whose adopted crates and pinned release
            // the advisories' refresh records, and Rust's servers, whose
            // manifests the checkout's verifier believes.
            let given = snapshot::adopted::Given::Checkout(root.to_path_buf());
            let sources = snapshot::toolchain::Sources::rust(snapshot::toolchain::checkout(root));
            let said = snapshot::refresh(kind, places.of(kind).as_deref(), &given, &sources)?;
            for line in &said {
                output.note(line);
            }
        }
    }
    Ok(())
}

/// The status of a job of the driver's own that came out as `outcome`,
/// its failure said: 0 where it passed, 2 where it passed and skipped what
/// it writes to `skips` -- a line each, as a stage of the shell script
/// writes them -- 128 and the signal's number where a signal ended it, 1
/// otherwise; and 1 too where it did its work and the work it `did` could
/// not be said in the file its run handed it ([`work_said`]) -- a job that
/// failed says its own failure, and its time is judged by nothing.
fn outcome_said(
    output: &Output,
    outcome: &Outcome,
    skips: Option<&Path>,
    (did, said_in): (Option<u64>, Option<&Path>),
) -> ExitCode {
    if outcome.succeeded()
        && let Err(error) = work_said(did, said_in)
    {
        return failed(output, &atomos_error::said(&error));
    }
    match outcome {
        Outcome::Passed => ExitCode::SUCCESS,
        Outcome::Skipped(reasons) => {
            let written = skips.map_or(Err(None), |skips| {
                std::fs::write(
                    skips,
                    reasons.iter().fold(String::new(), |mut lines, reason| {
                        lines.push_str(reason);
                        lines.push('\n');
                        lines
                    }),
                )
                .map_err(Some)
            });
            match written {
                Ok(()) => ExitCode::from(2),
                Err(error) => failed(
                    output,
                    &format!(
                        "what it skipped could not be said in ATOMOS_CI_SKIPS{}: {}",
                        error.map_or_else(String::new, |error| format!(
                            " ({})",
                            atomos_error::said(&error)
                        )),
                        reasons.join("; ")
                    ),
                ),
            }
        }
        Outcome::Cancelled => {
            let signal = atomos_syscall_process::process::noted_signal()
                .map_or(0, atomos_syscall_process::process::Signal::as_raw);
            ExitCode::from(u8::try_from(128 + signal).unwrap_or(u8::MAX))
        }
        other => failed(
            output,
            &other.failure().unwrap_or_else(|| other.word().to_owned()),
        ),
    }
}

/// `cargo xtask gating [--ignored [--module <module>]] <ignored>`: the
/// names of the tests a stage runs, a line each, from a test program's
/// `--list --format terse` on standard input and its `--list --ignored
/// --format terse` in the file `ignored` -- those not ignored, or with
/// `--ignored` the ignored alone, and with `--module` those of the module
/// alone, a module of none refused (the measurements stage's, §5d rule 33).
fn gating(arguments: &[String], output: &Output) -> ExitCode {
    use crate::listing::Asked;
    let (asked, module, ignored) = match arguments {
        // A file, never a flag: `gating --ignored` names none.
        [ignored] if !ignored.starts_with('-') => (Asked::Gating, None, ignored),
        [flag, ignored] if flag == "--ignored" && !ignored.starts_with('-') => {
            (Asked::Ignored, None, ignored)
        }
        [flag, named, module, ignored]
            if flag == "--ignored"
                && named == "--module"
                && !module.starts_with('-')
                && !ignored.starts_with('-') =>
        {
            (Asked::Ignored, Some(module), ignored)
        }
        _ => {
            usage_error(
                output,
                "gating takes the file of a program's ignored tests: \
                 gating [--ignored [--module <module>]] <ignored>",
            );
            return ExitCode::from(USAGE);
        }
    };
    let ignored = match std::fs::read_to_string(ignored) {
        Ok(ignored) => ignored,
        Err(error) => {
            return failed(
                output,
                &format!(
                    "the ignored tests could not be read from {ignored}: {}",
                    atomos_error::said(&error)
                ),
            );
        }
    };
    let mut listed = String::new();
    if let Err(error) = std::io::Read::read_to_string(&mut std::io::stdin(), &mut listed) {
        return failed(
            output,
            &format!(
                "the program's tests could not be read: {}",
                atomos_error::said(&error)
            ),
        );
    }
    let tests = crate::listing::asked(asked, &listed, &ignored).and_then(|tests| match module {
        Some(module) => crate::listing::in_module(tests, module),
        None => Ok(tests),
    });
    match tests {
        Ok(tests) => {
            // A line each, none where no test runs.
            let names = tests.iter().fold(String::new(), |mut names, test| {
                names.push_str(test);
                names.push('\n');
                names
            });
            output.answer(&names);
            ExitCode::SUCCESS
        }
        Err(error) => failed(output, &atomos_error::said(&error)),
    }
}

/// `cargo xtask suites list`: every test of the workspace, a line each --
/// its crate, what it is, its name, its gates, its suite and the stages that
/// run it; `cargo xtask suites <suite> [<crate>...]`: the targets of the
/// suite of the crates named, or of every crate, as the stages of the shell
/// script read them ([`crate::suites::Inventory::listed`]). A test in no
/// suite fails both, each said: a stage runs every target of its suite or
/// none, never fewer than the tree has.
fn suites(arguments: &[String], output: &Output) -> ExitCode {
    let suite = match arguments {
        [list] if list == "list" => None,
        [word, ..] => {
            if let Some(suite) = crate::suites::LISTED
                .into_iter()
                .find(|suite| suite.word() == word)
            {
                Some(suite)
            } else {
                usage_error(
                    output,
                    &format!(
                        "suites takes list, or a suite -- network, effect, measurements or \
                     feature-gated -- and crates: not {word}"
                    ),
                );
                return ExitCode::from(USAGE);
            }
        }
        [] => {
            usage_error(
                output,
                "suites takes list, or a suite and crates: suites network [<crate>...]",
            );
            return ExitCode::from(USAGE);
        }
    };
    let root = match std::env::current_dir()
        .map_err(Error::Unplaced)
        .and_then(|here| crate::repository::root(&here).map_err(Error::from))
    {
        Ok(root) => root,
        Err(error) => return failed(output, &atomos_error::said(&error)),
    };
    // The tree the next commit would be, as the contract stage reads it.
    let crates = match crate::repository::index(&root, &["crates"]) {
        Ok(crates) => crates,
        Err(error) => return failed(output, &atomos_error::said(&error)),
    };
    let inventory = match crate::suites::asked(&root, &Program::cargo(), &crates) {
        Ok(inventory) => inventory,
        Err(error) => return failed(output, &atomos_error::said(&error)),
    };
    if !inventory.findings.is_empty() {
        for finding in &inventory.findings {
            output.error(finding);
        }
        return failed(
            output,
            "a test is in no suite: the stages run none of a suite rather than fewer than the \
             tree has",
        );
    }
    let lines = match suite {
        None => inventory.table(),
        Some(suite) => inventory.listed(suite, &arguments[1..]),
    };
    output.answer(&lines.iter().fold(String::new(), |mut said, line| {
        said.push_str(line);
        said.push('\n');
        said
    }));
    ExitCode::SUCCESS
}

/// `cargo xtask conservation`: what the settlement found, a line each, or
/// why it could not settle the run.
fn conservation(arguments: &[String], output: &Output) -> ExitCode {
    let [run] = arguments else {
        usage_error(output, "conservation takes a coverage run's directory");
        return ExitCode::from(USAGE);
    };
    match crate::conservation::settle(Path::new(run)) {
        Ok(settlement) => {
            output.answer(&settlement.said());
            ExitCode::SUCCESS
        }
        Err(error) => failed(output, &atomos_error::said(&error)),
    }
}

/// `cargo xtask withhold`: the file it names first written to the second
/// with every secret withheld ([`withheld_into`]); nothing said where it
/// was, why not where it was not.
fn withhold(arguments: &[String], output: &Output) -> ExitCode {
    let [from, to] = arguments else {
        usage_error(
            output,
            "withhold takes the file to read and the file to write",
        );
        return ExitCode::from(USAGE);
    };
    match withheld_into(Path::new(from), Path::new(to)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => failed(output, &atomos_error::said(&error)),
    }
}

/// The file `from` written to `to` as the one redaction of evidence reads
/// it (`atomos_secret_patterns::withheld`): what the secrets scan finds
/// `<withheld>`. As a log it is judged by its text alone, wherever it lies.
///
/// # Errors
///
/// [`Error::Unread`] where `from` cannot be read, [`Error::Unmade`] where
/// `to` cannot be written, each naming its path.
fn withheld_into(from: &Path, to: &Path) -> Result<(), Error> {
    let bytes = std::fs::read(from).map_err(unread(from))?;
    std::fs::write(to, atomos_secret_patterns::withheld("output.log", &bytes)).map_err(unmade(to))
}

/// `cargo xtask shares`: how many records it read, or why it could not.
fn shares(arguments: &[String], output: &Output) -> ExitCode {
    let [shares, run] = arguments else {
        usage_error(
            output,
            "shares takes the directory of the machines' shares and the run's directory",
        );
        return ExitCode::from(USAGE);
    };
    match crate::shares::read(
        Path::new(shares),
        Path::new(run),
        Path::new(crate::shares::DEBUGFS),
    ) {
        Ok(read) => {
            output.answer(&format!("{read} record(s) read off the machines' shares\n"));
            ExitCode::SUCCESS
        }
        Err(error) => failed(output, &atomos_error::said(&error)),
    }
}

/// `setup`'s command line read: whether only to look, and the stages
/// `--for` names -- none where it is not given: every stage, and the
/// checkout itself, which a developer folds in.
///
/// # Errors
///
/// What is wrong with it, said.
pub fn read_setup(arguments: &[String]) -> Result<(bool, Option<Vec<Stage>>), Misused> {
    let mut check = false;
    let mut stages: Option<Vec<Stage>> = None;
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            "--check" if !check => check = true,
            "--for" if stages.is_none() => {
                let named = words.next().ok_or(Misused::NoScope)?;
                stages = Some(tools::scope(named)?);
            }
            other => return Err(Misused::Setup(other.to_owned())),
        }
    }
    Ok((check, stages))
}

/// Whether the sysroot of the workspace at `root` is its pins, where the
/// workspace has one: as [`crate::sysroot::checking`] finds it, or else --
/// unless `check`, which only looks -- once [`crate::sysroot::laying`] laid
/// it, said as [`crate::sysroot::laid`] says it: the setup's, at a
/// terminal, its laying in the driver's own group, so that the `Ctrl-C` of
/// the one who watches it reaches it too, and without a deadline. A run
/// holds the check and the laying within their deadlines, which a signal it
/// notes ends as well ([`crate::sysroot::held`]).
///
/// # Errors
///
/// [`Error::Program`]: cargo could not be started, or the check did not
/// answer in time.
fn laid(root: &Path, check: bool, output: &Output) -> Result<bool, Error> {
    if !crate::sysroot::declared(root) {
        return Ok(true);
    }
    Ok(crate::sysroot::laid(
        (
            &crate::sysroot::checking(root),
            &crate::sysroot::laying(root),
        ),
        check,
        output,
    )?)
}

/// Why `cargo xtask setup` did not set up all it was asked: `failed`, the
/// reasons of [`setup_failures`] -- the repository's merge drivers, the
/// host's tools, a list that declares every tool --, then the sysroot not
/// laid (`laid`), asked only where a stage set up `compiles` and nothing
/// else failed: a stage that compiles is refused without it, and stage
/// 1's, which compiles nothing, reads it only where a change moves a
/// binding generated from it, which the run lays it for before its first
/// job ([`Plan::reads_the_sysroot`]). Empty where the setup is whole.
///
/// # Errors
///
/// What laying the sysroot met.
fn whole(
    failed: Vec<String>,
    compiles: bool,
    laid: impl FnOnce() -> Result<bool, Error>,
) -> Result<Vec<String>, Error> {
    if !failed.is_empty() || !compiles || laid()? {
        return Ok(failed);
    }
    Ok(vec![
        "the sysroot a stage that compiles links against is not its pins: `cargo xtask sysroot \
         lay` lays it"
            .to_owned(),
    ])
}

/// `cargo xtask setup`.
fn setup(arguments: &[String], output: &Output) -> ExitCode {
    let (check, named) = match read_setup(arguments) {
        Ok(read) => read,
        Err(error) => {
            usage_error(output, &atomos_error::said(&error));
            return ExitCode::from(USAGE);
        }
    };
    let here = std::env::current_dir().unwrap_or_default();
    let result = crate::repository::root(&here)
        .map_err(Error::from)
        .and_then(|root| {
            // The repository's merge drivers first: its own configuration,
            // which no clone carries over, and no host's tools.
            let drivers = drivers(&root, check, output)?;
            let scoped = named.is_some();
            if let Some(unheld) = drivers_unheld(scoped, &drivers) {
                output.note(&unheld);
            }
            let stages = named.unwrap_or_else(|| Stage::ALL.to_vec());
            let installs = if check {
                tools::Installs::Nothing
            } else {
                tools::Installs::Everything
            };
            let left = tools::setup(&root, installs, &stages, output, &|| tools::Host::of(&root))?;
            // What the list fails to declare no setup can install: said, and
            // the setup fails, so that the list is mended.
            let listed = tools::read_file(&root.join(tools::LIST))?;
            let undeclared = oracle_tools::undeclared_here(&root, &listed, &stages)?;
            if !undeclared.is_empty() {
                output.note(&oracle_tools::noted(&undeclared));
            }
            // Then the sysroot, where a stage set up for compiles.
            let compiles = stages.iter().any(|stage| stage.compiles());
            whole(
                setup_failures(check, scoped, &drivers, &left, &undeclared),
                compiles,
                || laid(&root, check, output),
            )
        });
    match result {
        Ok(reasons) if reasons.is_empty() => ExitCode::SUCCESS,
        Ok(reasons) => {
            for reason in &reasons {
                output.error(reason);
            }
            ExitCode::FAILURE
        }
        Err(error) => failed(output, &atomos_error::said(&error)),
    }
}

/// What a setup notes of the fold's merge drivers its repository's
/// configuration lacks, `drivers`, where it is `scoped` -- `--for` named
/// its stages -- and so holds the checkout to none of them: Git runs them
/// only where it merges in the checkout, at a fold, a merge, a pick or a
/// rebase, which no stage does. None where the setup holds the checkout to
/// them ([`setup_failures`]), or nothing is lacking.
#[must_use]
pub fn drivers_unheld(scoped: bool, drivers: &[String]) -> Option<String> {
    (scoped && !drivers.is_empty()).then(|| {
        format!(
            "this repository's configuration lacks the fold's merge drivers, needed only where \
             Git merges in this checkout -- a fold, a merge, a pick or a rebase -- which none of \
             the stages named does: {}; `cargo xtask setup` writes them",
            drivers.join("; ")
        )
    })
}

/// Why a setup -- `check`, its check -- fails, a closing line for each
/// reason, by name: the fold's merge drivers the repository's
/// configuration lacks, `drivers`, where the checkout is set up as a whole
/// (where it is `scoped`, `--for` naming its stages, only noted:
/// [`drivers_unheld`]); the installer that failed, and what a setup can
/// give that this machine lacks of the stages' at the end, `left`; and what
/// the list fails to declare of the oracle groups', `undeclared`. Empty
/// where nothing fails.
#[must_use]
pub fn setup_failures(
    check: bool,
    scoped: bool,
    drivers: &[String],
    left: &tools::Left,
    undeclared: &[oracle_tools::Undeclared],
) -> Vec<String> {
    let mut failed = Vec::new();
    if !drivers.is_empty() && !scoped {
        failed.push(format!(
            "this repository's configuration lacks the fold's merge drivers, which a checkout \
             set up without --for is held to, since Git runs them at every merge, pick and \
             rebase in it: {}; `cargo xtask setup` writes them",
            drivers.join("; ")
        ));
    }
    if let Some(installer) = &left.failed {
        failed.push(installer.clone());
    }
    if !left.lacking.is_empty() {
        failed.push(format!(
            "this machine lacks {} thing(s) of {} a setup can give: {}",
            left.lacking.len(),
            tools::LIST,
            tools::named(&left.lacking)
        ));
    }
    if !undeclared.is_empty() {
        failed.push(format!(
            "{} does not declare {} thing(s) the oracle groups run: {}",
            tools::LIST,
            undeclared.len(),
            undeclared
                .iter()
                .map(|one| one.need.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    let ended = if check { "the check" } else { "the setup" };
    failed
        .into_iter()
        .map(|reason| format!("{ended} fails: {reason}"))
        .collect()
}

/// The fold's merge drivers in the configuration of the repository at
/// `root` (`crate::fold::driver`), written where one is lacking, each
/// written over said -- or, `check`, only looked at: what the
/// configuration lacks of them at the end, Git having written what it was
/// asked to, which the caller says ([`drivers_unheld`],
/// [`setup_failures`]).
///
/// # Errors
///
/// Git could not be asked, or refused to write.
pub fn drivers(
    root: &Path,
    check: bool,
    output: &Output,
) -> Result<Vec<String>, crate::fold::Error> {
    let lacking = crate::fold::driver::unconfigured(root)?;
    if lacking.is_empty() {
        output.note("this repository's configuration defines the fold's merge drivers");
        return Ok(lacking);
    }
    if check {
        return Ok(lacking);
    }
    crate::fold::driver::configure(root)?;
    output.note(&format!(
        "the fold's merge drivers written into this repository's configuration, where {}",
        lacking.join("; ")
    ));
    Ok(Vec::new())
}

/// `cargo xtask manual ...`, `desktop ...`, `site ...`, `oracles ...`,
/// `wayland ...`, `pdf-lab ...`, `compliance ...`, `sysroot lay|pin`, `rust ...`
/// and `intrusion-rules ...`, handed to their program in the product's own debug
/// profile, beside the crates it links.
fn manual(arguments: &[String], output: &Output) -> ExitCode {
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();
    handed(&crate::sysroot::handed(Path::new("."), &arguments), output)
}

/// `program` run in place, its exit status the task's.
fn handed(program: &Program, output: &Output) -> ExitCode {
    match program.run_in_place() {
        Ok(exit) => ExitCode::from(u8::try_from(exit.status()).unwrap_or(1)),
        Err(error) => failed(output, &atomos_error::said(&error)),
    }
}

#[cfg(test)]
mod tests;
