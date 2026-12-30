// SPDX-License-Identifier: Apache-2.0

//! The tasks over a machine's history of times: `cargo xtask validate
//! times`, a run's times on a tree judged against it ([`crate::judge`]);
//! `cargo xtask history verify`, a history judged again as each of its runs
//! was; `cargo xtask history show`, stage 1's processor time over the
//! histories against its bound ([`crate::times`]); `cargo xtask history
//! add`, a run the shell script timed kept in its history
//! ([`crate::history`]); `cargo xtask __deadlines`, the deadline of each job
//! named, and `cargo xtask deadline verify`, the histories replayed against
//! the deadlines ([`crate::deadline`]). Each that reads a history of an
//! older form, left behind, says once per program that its level begins
//! anew ([`crate::history::begun_anew`]).

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_arguments::{
    Argument, Arity, Command, Flag, FromArgument, Invocation, Kind, Operand, Relation, Unreadable,
};
use atomos_output::Output;
use atomos_quantity_notation::{Notation, Share};

use crate::deadline::{self, Bounds};
use crate::model::Kept;
use crate::task::grammar::{FLOOR, HISTORY, RECORDS, TASK_EXITS, TIER, TREE};
use crate::task::{Misread, RECORDED, failed, operand, operands, required};
use crate::{history, times};

/// `--phases`: the history of the QEMU tests' phases.
static PHASES: Flag = Flag::long(
    "phases",
    "add each QEMU test's phases to the history in FILE, naming the phase that grew",
)
.takes(Argument::new("FILE", Kind::Path));

/// `--elapsed`: the seconds a run the shell script timed took.
static ELAPSED: Flag = Flag::long(
    "elapsed",
    "the seconds the run took, a finite number such as 12.34",
)
.takes(Argument::new("SECONDS", Kind::Text).read_as::<Seconds>());

/// `--result`: how a run came out, as the history keeps it.
static RESULT: Flag = Flag::long(
    "result",
    "how the run came out, the word the history keeps: ok, failed, hung...",
)
.takes(Argument::new("RESULT", Kind::Text).read_as::<String>());

/// `--name`: what a row of a history is the time of.
static NAME: Flag = Flag::long(
    "name",
    "what the run was, the name the history keeps it under: a step's or a test's",
)
.takes(Argument::new("NAME", Kind::Text).read_as::<String>());

/// `--unmeasured`: the deadline of a name no run counts for.
static UNMEASURED: Flag = Flag::long(
    "unmeasured",
    "the deadline of a name no run counts for, in whole seconds",
)
.takes(Argument::new("SECONDS", Kind::Number));

/// `--counted`: the results of the runs a deadline is drawn from.
static COUNTED: Flag = Flag::long("counted", "the results whose runs count, a space between")
    .takes(Argument::new("RESULTS", Kind::Text).read_as::<String>());

/// One history, the object of a command over it.
const ONE_HISTORY: Operand = Operand::new(
    Argument::new("HISTORY", Kind::Path),
    Arity::One,
    "the machine's history of the stages' times",
);

/// The histories of several machines.
const HISTORIES: Operand = Operand::new(
    Argument::new("HISTORY", Kind::Path),
    Arity::Some,
    "a machine's history of the stages' times, in a directory of the machine's name",
);

/// `validate times`: a run's times on a tree judged against a machine's
/// history.
pub static VALIDATE_TIMES: Command = Command {
    description: "Judges the run's results on standard input, a test or a job a line -- its \
                  name, its seconds, its result -- against the history --history, kept under \
                  --tier, on the tree --tree; with the run's records of its QEMU tests \
                  --records and the history of their phases --phases, the phase that grew is \
                  named, and each test's phases are added to that history.",
    flags: &[&HISTORY, &TIER, &TREE, &RECORDS, &PHASES],
    relations: &[
        Relation::AtLeastOne(&[&HISTORY]),
        Relation::AtLeastOne(&[&TIER]),
        Relation::Requires(&RECORDS, &PHASES),
        Relation::Requires(&PHASES, &RECORDS),
    ],
    examples: &[atomos_arguments::Example {
        line: "cargo xtask validate times --history times.tsv --tier release --tree c7",
        says: "the results on standard input judged against the release tier's runs, on the \
               tree c7",
    }],
    exits: TASK_EXITS,
    ..Command::named("times", "Judge a run's times, read on standard input")
};

/// `history verify`: a history's times judged as its runs were.
pub static HISTORY_VERIFY: Command = Command {
    flags: &[&TIER],
    operands: &[ONE_HISTORY],
    relations: &[Relation::AtLeastOne(&[&TIER])],
    exits: TASK_EXITS,
    ..Command::named(
        "verify",
        "Judge a history's times as each of its runs was judged",
    )
};

/// `history show`: stage 1's processor time over the machines' histories.
pub static HISTORY_SHOW: Command = Command {
    description: "Says stage 1's processor time over the whole runs of the commit tier the \
                  histories kept since its bound last stepped: their count on each machine, \
                  the least and the most, their level and spread, and the level and three \
                  spreads against the bound in force, as the repository's index writes it; \
                  and the same in each band of the machine's load a core. Exits 1 where no \
                  run was kept since.",
    operands: &[HISTORIES],
    examples: &[atomos_arguments::Example {
        line: "cargo xtask history show build1/stages.tsv build3/stages.tsv",
        says: "stage 1's figure over the runs of the two machines",
    }],
    exits: TASK_EXITS,
    ..Command::named(
        "show",
        "Say stage 1's processor time over the machines' histories",
    )
};

/// `history add`: a run the shell script timed kept in its history.
pub static HISTORY_ADD: Command = Command {
    description: "Keeps a row in the history HISTORY as the driver keeps every row: ended now, \
                  under --tier and on --tree, the fields it does not measure unsaid. A history \
                  of an older form is left behind, kept aside, and begun anew.",
    flags: &[&TIER, &TREE, &ELAPSED, &RESULT, &NAME],
    operands: &[ONE_HISTORY],
    relations: &[
        Relation::AtLeastOne(&[&TIER]),
        Relation::AtLeastOne(&[&TREE]),
        Relation::AtLeastOne(&[&ELAPSED]),
        Relation::AtLeastOne(&[&RESULT]),
        Relation::AtLeastOne(&[&NAME]),
    ],
    examples: &[atomos_arguments::Example {
        line: "cargo xtask history add steps.tsv --tier feature --tree c1 --elapsed 12.3 \
               --result ok --name build",
        says: "a step of 12.3 s that passed, kept",
    }],
    exits: TASK_EXITS,
    ..Command::named("add", "Keep a run the shell script timed in its history")
};

/// The noun `history`.
pub static HISTORY_NOUN: Command = Command {
    commands: &[&HISTORY_ADD, &HISTORY_SHOW, &HISTORY_VERIFY],
    ..Command::named("history", "A machine's history of the stages' times")
};

/// `deadline verify`: stage histories replayed against the jobs'
/// deadlines.
pub static DEADLINE_VERIFY: Command = Command {
    operands: &[HISTORIES],
    exits: TASK_EXITS,
    ..Command::named(
        "verify",
        "Replay stage histories against the deadlines of the jobs",
    )
};

/// The noun `deadline`.
pub static DEADLINE: Command = Command {
    commands: &[&DEADLINE_VERIFY],
    ..Command::named("deadline", "The deadline a job is held to")
};

/// `__deadlines`: the deadline of each name on standard input.
pub static DEADLINES: Command = Command {
    shown: false,
    flags: &[&HISTORY, &TIER, &FLOOR, &UNMEASURED, &COUNTED],
    relations: &[
        Relation::AtLeastOne(&[&HISTORY]),
        Relation::AtLeastOne(&[&TIER]),
        Relation::AtLeastOne(&[&FLOOR]),
        Relation::AtLeastOne(&[&UNMEASURED]),
        Relation::AtLeastOne(&[&COUNTED]),
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "__deadlines",
        "Say the deadline of each name on standard input",
    )
};

/// The seconds a run took, as `--elapsed` reads them: a finite number.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Seconds(f64);

impl FromArgument for Seconds {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        word.to_str()
            .and_then(|text| text.parse::<f64>().ok())
            .filter(|seconds| seconds.is_finite())
            .map(Self)
            .ok_or_else(|| Unreadable::because("not a finite number of seconds"))
    }
}

/// `cargo xtask validate times`, `history verify|show|add`, `deadline
/// verify` and `__deadlines`, the command `invocation` names, said on
/// `output`.
///
/// # Errors
///
/// [`Misread`]: the tree and this reading disagree.
pub(crate) fn run(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let command = invocation.command();
    if std::ptr::eq(command, &raw const VALIDATE_TIMES) {
        judge(invocation, output)
    } else if std::ptr::eq(command, &raw const HISTORY_VERIFY) {
        replay(invocation, output)
    } else if std::ptr::eq(command, &raw const HISTORY_SHOW) {
        Ok(stage_one_figure(
            &operands::<PathBuf>(invocation, 0)?,
            output,
        ))
    } else if std::ptr::eq(command, &raw const HISTORY_ADD) {
        keep(invocation, output)
    } else if std::ptr::eq(command, &raw const DEADLINE_VERIFY) {
        Ok(replayed(output, &operands::<PathBuf>(invocation, 0)?))
    } else {
        deadlines(invocation, output)
    }
}

/// `cargo xtask history verify --tier <TIER> <HISTORY>`: the history
/// judged again as each of its runs was, on the clock.
fn replay(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let tier = required::<Kept>(invocation, &TIER)?;
    let path = operand::<PathBuf>(invocation, 0)?;
    Ok(match history::read_file(&path) {
        Ok(read) => {
            said_anew(output, &left_behind(read.left_behind, &path));
            output.answer(&crate::judge::replay(
                &read.kept,
                tier.word(),
                crate::judge::Time::Wall,
            ));
            ExitCode::SUCCESS
        }
        Err(error) => failed(output, &atomos_error::said(&error)),
    })
}

/// `cargo xtask validate times --history <FILE> --tier <TIER> [--tree
/// <TREE>] [--records <PATH> --phases <FILE>]`: the run's results on
/// standard input judged against the history on the tree named, `-` where
/// none is, and with the run's records of its QEMU tests the phase that
/// grew named, each test's phases added to the history `--phases` names.
fn judge(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let path = required::<PathBuf>(invocation, &HISTORY)?;
    let tier = required::<Kept>(invocation, &TIER)?;
    let tree = crate::task::optional::<String>(invocation, &TREE)?
        .unwrap_or_else(|| crate::history::UNSAID.to_owned());
    let records = crate::task::optional::<PathBuf>(invocation, &RECORDS)?;
    let phases = crate::task::optional::<PathBuf>(invocation, &PHASES)?;
    // The tree holds the two together: both, or neither.
    let recorded = records.as_deref().zip(phases.as_deref());
    Ok(judged(output, &path, (tier.word(), &tree), recorded))
}

/// `validate times`'s work, its words read: the history at `path`, the
/// tier and the tree, and the run's records with the history of their
/// phases, where given.
fn judged(
    output: &Output,
    path: &Path,
    (tier, tree): (&str, &str),
    recorded: Option<(&Path, &Path)>,
) -> ExitCode {
    let (history, mut left) = match history::read_file(path) {
        Ok(read) => (read.kept, left_behind(read.left_behind, path)),
        Err(error) => return failed(output, &atomos_error::said(&error)),
    };
    let mut results = String::new();
    if let Err(error) = std::io::Read::read_to_string(&mut std::io::stdin(), &mut results) {
        return failed(
            output,
            &format!(
                "the results could not be read: {}",
                atomos_error::said(&error)
            ),
        );
    }
    let phases = match recorded {
        Some((records, file)) => match recorded_phases(records, file, &results) {
            Ok((phases, anew)) => {
                left.extend(left_behind(anew, file));
                Some(phases)
            }
            Err(error) => return failed(output, &atomos_error::said(&error)),
        },
        None => None,
    };
    // Said once, whichever of the two was left behind.
    said_anew(output, &left);
    // A record that could not be read is said whatever its test's verdict:
    // the judge holds the test to its time alone.
    for (test, recorded) in phases.iter().flat_map(|phases| &phases.of) {
        if let crate::judge::Recorded::Unread { why } = recorded {
            output.note(&format!("{test}: {why}"));
        }
    }
    let answer = match crate::judge::judge(&history, tier, tree, &results, phases.as_ref()) {
        Ok(answer) => answer,
        Err(error) => return failed(output, &atomos_error::said(&error)),
    };
    if let (Some(phases), Some((_, file))) = (&phases, recorded) {
        let when = history::when(std::time::SystemTime::now());
        for row in phases.rows(&answer, tier, (&when, tree)) {
            if let Err(error) = history::append(file, &row) {
                return failed(output, &atomos_error::said(&error));
            }
        }
    }
    output.answer(&answer);
    ExitCode::SUCCESS
}

/// The history `path` in a list of those left behind, where `left` says it
/// was ([`history::Read::left_behind`]): none where it was not.
fn left_behind(left: bool, path: &(impl AsRef<Path> + ?Sized)) -> Vec<&Path> {
    if left {
        vec![path.as_ref()]
    } else {
        Vec::new()
    }
}

/// Said on `output`, once per program, where any of the histories `left` a
/// task judges by was left behind: that its level begins anew
/// ([`history::begun_anew`]).
fn said_anew(output: &Output, left: &[&Path]) {
    if let Some(said) = history::begun_anew(left) {
        output.note(&said);
    }
}

/// The phases each test of `results` -- a line a test, its name first --
/// spent its time in, by its record under `records`, where it kept one,
/// with the history of phases in the file `file`; and whether that history
/// was of an older form, left behind.
///
/// # Errors
///
/// The history cannot be read. A record that is there and cannot be read
/// is its test's, said beside it.
fn recorded_phases(
    records: &Path,
    file: &Path,
    results: &str,
) -> Result<(crate::judge::Phases, bool), history::Error> {
    let history::Read {
        kept: history,
        left_behind,
    } = history::read_file(file)?;
    let mut of = Vec::new();
    for line in results.lines() {
        let mut fields = line.split_whitespace();
        // A line that is no test and its seconds is the judge's to say.
        let (Some(test), Some(Ok(seconds))) = (fields.next(), fields.next().map(str::parse)) else {
            continue;
        };
        let path = records.join(test).join(RECORDED);
        let read = match std::fs::read_to_string(&path) {
            Ok(read) => crate::bench::timeline::read(&read)
                .map(|timed| crate::judge::phases_of(&timed, test, seconds))
                .map_or_else(
                    |error| unread_record(&path, &error),
                    crate::judge::Recorded::Phases,
                ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => unread_record(&path, &error),
        };
        of.push((test.to_owned(), read));
    }
    Ok((crate::judge::Phases { history, of }, left_behind))
}

/// `cargo xtask __deadlines --history <FILE> --tier <TIER> --floor
/// <SECONDS> --unmeasured <SECONDS> --counted '<RESULT>...'`: the deadline
/// of each name on standard input, a line each -- its whole seconds, a tab,
/// the name -- by the CI's one rule over its runs in the history kept under
/// the tier whose result is one of the words of `--counted`, `--floor`
/// seconds at the least and `--unmeasured` where none counts, which is the
/// ceiling of a run that hung too. The shell script's test steps and
/// acceptance tests are held to it, rather than to a rule of the script's
/// own.
fn deadlines(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let path = required::<PathBuf>(invocation, &HISTORY)?;
    let tier = required::<Kept>(invocation, &TIER)?;
    let floor = required::<u64>(invocation, &FLOOR)?;
    let unmeasured = required::<u64>(invocation, &UNMEASURED)?;
    let counted = required::<String>(invocation, &COUNTED)?;
    let history = match history::read(&path) {
        Ok(read) => {
            said_anew(output, &left_behind(read.left_behind, &path));
            read.kept
        }
        Err(error) => return Ok(failed(output, &atomos_error::said(&error))),
    };
    // Read, matched and answered as the script's awk did, by their bytes,
    // whatever they are: a name is answered as it was asked, never refused.
    let mut names = Vec::new();
    if let Err(error) = std::io::Read::read_to_end(&mut std::io::stdin(), &mut names) {
        return Ok(failed(
            output,
            &format!(
                "the names could not be read: {}",
                atomos_error::said(&error)
            ),
        ));
    }
    output.answer_bytes(&deadline::said(
        &history::fields(&history),
        tier.word(),
        &counted,
        &names,
        Bounds::new(Duration::from_secs(floor), Duration::from_secs(unmeasured)),
    ));
    Ok(ExitCode::SUCCESS)
}

/// `cargo xtask deadline verify <HISTORY>...`: each machine's stage history
/// replayed against the deadlines the driver holds its jobs to
/// ([`deadline::replay`], measurement 0194), what each would have ended and
/// the least room each stage's passing runs had said: 0 where no run that
/// passed would have been ended, 1 where one would, or where a history
/// could not be read.
fn replayed(output: &Output, histories: &[PathBuf]) -> ExitCode {
    let mut passed_ended = 0;
    let mut left = Vec::new();
    for path in histories {
        let history = match history::read_file(path) {
            Ok(read) => {
                left.extend(left_behind(read.left_behind, path));
                read.kept
            }
            Err(error) => return failed(output, &atomos_error::said(&error)),
        };
        let replay = deadline::replay(&history);
        passed_ended += replay.passed_ended();
        output.answer(&format!("{}\n{replay}", path.display()));
    }
    said_anew(output, &left);
    if passed_ended == 0 {
        return ExitCode::SUCCESS;
    }
    failed(
        output,
        &format!(
            "the deadlines would have ended {passed_ended} run(s) that passed: \
             raise their stages' bounds (atomos_ci::deadline::bounds_of, measurement 0194)"
        ),
    )
}

/// `cargo xtask history show <HISTORY>...`: stage 1's processor time over
/// the whole runs of the commit tier the machines' stage histories kept
/// since its bound last stepped ([`times::stage_one`]) -- their count on
/// each machine, the directory a history lies in naming it, as the driver
/// keeps one a machine; the least and the most, their level and robust
/// spread, and the level and three spreads, the figure its next step is
/// written with (measurement 0220), against the bound in force, as the
/// repository's index writes it; and the same again in each band of the
/// machine's load a core the runs were made under: 0 where there is a
/// figure, 1 where no run was kept since, or what was to be read could not
/// be.
fn stage_one_figure(histories: &[PathBuf], output: &Output) -> ExitCode {
    let mut read: Vec<&PathBuf> = Vec::new();
    let mut kept: Vec<(String, Vec<history::Row>)> = Vec::new();
    let mut left = Vec::new();
    for path in histories {
        // A history named twice is counted once.
        if read.contains(&path) {
            continue;
        }
        read.push(path);
        match history::read_file(path) {
            Ok(rows) => {
                left.extend(left_behind(rows.left_behind, path));
                kept.push((machine_of(path), rows.kept));
            }
            Err(error) => return failed(output, &atomos_error::said(&error)),
        }
    }
    said_anew(output, &left);
    let stepped = std::env::current_dir()
        .map_err(crate::task::Error::Unplaced)
        .and_then(|here| Ok(crate::repository::root(&here)?))
        .and_then(|root| {
            let bound = crate::task::stage_one(&root)?;
            let stepped = last_step(&root)?;
            Ok((bound, stepped))
        });
    let (bound, (commit, since)) = match stepped {
        Ok((bound, Some(stepped))) => (bound, stepped),
        Ok((_, None)) => {
            return failed(
                output,
                &format!(
                    "no commit up to HEAD wrote stage 1's bound, the row {} of {}",
                    times::STAGE_ONE,
                    atomos_conformance::budgets::LIST
                ),
            );
        }
        Err(error) => return failed(output, &atomos_error::said(&error)),
    };
    let Some(figures) = times::stage_one(&kept, since) else {
        return failed(
            output,
            &format!(
                "no whole run of the commit tier that says its processor time was kept since \
                 {commit}, which last stepped the bound, the row {} of {}: there is no figure \
                 yet",
                times::STAGE_ONE,
                atomos_conformance::budgets::LIST
            ),
        );
    };
    let mut machines: Vec<&str> = kept.iter().map(|(machine, _)| machine.as_str()).collect();
    machines.sort_unstable();
    machines.dedup();
    output.answer(&said_figure(&figures, &bound, &commit, &machines));
    ExitCode::SUCCESS
}

/// `cargo xtask history add <HISTORY> --tier <TIER> --tree <TREE> --elapsed
/// <SECONDS> --result <RESULT> --name <NAME>`: a run the shell script timed
/// -- a test step's, an acceptance test's, the most memory one held --
/// kept in the history `HISTORY` as the driver keeps every row
/// ([`history::append`]): ended now, under the tier and the tree named,
/// the fields it does not measure unsaid. 0 where it was kept, 1 where it
/// could not be.
fn keep(invocation: &Invocation, output: &Output) -> Result<ExitCode, Misread> {
    let path = operand::<PathBuf>(invocation, 0)?;
    let tier = required::<Kept>(invocation, &TIER)?;
    let Seconds(seconds) = required(invocation, &ELAPSED)?;
    let row = history::Row {
        when: history::when(std::time::SystemTime::now()),
        tier: tier.word().to_owned(),
        tree: required(invocation, &TREE)?,
        seconds,
        result: required(invocation, &RESULT)?,
        name: required(invocation, &NAME)?,
        processor: None,
        work: None,
        load: None,
    };
    Ok(match history::append(&path, &row) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => failed(output, &atomos_error::said(&error)),
    })
}

/// The machine whose history `path` is: the name of the directory it lies
/// in, as the driver keeps a machine's in one of its own
/// ([`crate::history::Places::directory`]); the path itself where it lies
/// in none it names.
fn machine_of(path: &Path) -> String {
    path.parent().and_then(Path::file_name).map_or_else(
        || path.display().to_string(),
        |name| name.to_string_lossy().into_owned(),
    )
}

/// The last commit up to `HEAD` that stepped stage 1's bound -- wrote one
/// other than its parent's, or the first -- and when it was committed, in
/// seconds since the epoch; none where no commit wrote one. A commit that
/// changed the file's comment alone is no step.
///
/// # Errors
///
/// Git could not be asked, refused, or answered out of its form.
fn last_step(root: &Path) -> Result<Option<(String, u64)>, crate::task::Error> {
    let bound_at = |revision: &str| -> Result<Option<Duration>, crate::task::Error> {
        let tree = crate::repository::commit(root, revision, &[atomos_conformance::budgets::LIST])?;
        Ok(tree
            .as_ref()
            .and_then(|tree| tree.file(atomos_conformance::budgets::LIST))
            .and_then(|bytes| times::Bound::read(&String::from_utf8_lossy(bytes)).ok())
            .map(|bound| bound.within))
    };
    for (commit, when) in crate::repository::changes(root, atomos_conformance::budgets::LIST)? {
        if bound_at(&commit)? != bound_at(&format!("{commit}^"))? {
            return Ok(Some((commit, when)));
        }
    }
    Ok(None)
}

/// What `figures` say against `bound`, last stepped by `commit`, over the
/// histories of `machines`, each named with its count of runs, none among
/// them.
fn said_figure(
    figures: &times::Figures,
    bound: &times::Bound,
    commit: &str,
    machines: &[&str],
) -> String {
    let all = &figures.all;
    let counts: Vec<String> = machines
        .iter()
        .map(|machine| {
            let runs = all.machines.get(*machine).copied().unwrap_or_default();
            format!("  {machine}: {runs}")
        })
        .collect();
    let said_of = |figure: &times::Figure| {
        format!(
            "processor: least {:.1} s, most {:.1} s; level {:.1} s, spread {:.1} s; \
             the level and three spreads: {:.1} s, {} of the bound left as room",
            figure.least,
            figure.most,
            figure.level,
            figure.spread,
            figure.figure(),
            Share::tenths(100.0 * figure.room(bound.within)).written(&Notation::ENGLISH),
        )
    };
    let bands: Vec<String> = figures
        .bands
        .iter()
        .map(|(band, figure)| {
            format!(
                "  {}: {} run(s); {}",
                band.said(),
                figure.runs(),
                said_of(figure)
            )
        })
        .collect();
    format!(
        "stage 1's bound: {} s, stepped down by {}; the row {} of {} last stepped by {commit}\n\
         whole runs of the commit tier kept since: {}, by machine\n{}\n{}\n\
         by the machine's load a core as the run started:\n{}\n",
        bound.within.as_secs(),
        times::STAGE_ONE_STEPS,
        times::STAGE_ONE,
        atomos_conformance::budgets::LIST,
        all.runs(),
        counts.join("\n"),
        said_of(all),
        bands.join("\n"),
    )
}

/// The record at `path` unread, for `error`: said beside its test, which
/// is judged as a test that kept none.
fn unread_record(path: &Path, error: &dyn std::error::Error) -> crate::judge::Recorded {
    crate::judge::Recorded::Unread {
        why: format!(
            "its record {} could not be read: {}",
            path.display(),
            atomos_error::said(error)
        ),
    }
}
