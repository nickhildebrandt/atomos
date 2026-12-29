// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask command measure`: a command of any program measured
//! against another on one machine -- two builds of a library, a program
//! with a flag and without, two allocators -- as the bench compares two
//! versions of atomos, so that a measurement of a program's form is judged
//! by the bench's one statistic and written in its one record, and no
//! measurement carries a second (roadmap M15.147; measurements 0218 and
//! 0449 were judged by a port of it in a script, which this replaces).
//!
//! - **What is run**: the command measured, its operand -- the candidate,
//!   the change -- and the reference it is measured against, `--against`'s
//!   -- the base -- each a program and its arguments given word by word,
//!   never a shell's line, which would measure the shell's reading of it
//!   and be read differently by each: the reference a word for each
//!   `--against`, the command measured its operands, after `--` where a
//!   word of it begins with a dash. Both have the same standard input, a
//!   file named once (`--input-file`) and opened afresh for every run, and
//!   the bench's own environment (the driver's, [`crate::process`]); a
//!   variable one command needs is set by `env(1)` as its program, so that
//!   what differs is written in the command.
//! - **How**: one run of each unmeasured first, the reference then the
//!   command measured -- the input in the page cache, the libraries loaded
//!   once -- and then the rounds, the two in turn, the one going first
//!   changing every round, an even count, so that a load that rises or
//!   falls over the measurement weighs on both alike.
//! - **What each run says**: as a scenario's -- its processor time, user
//!   and system, of the program and of every program it waited for, as the
//!   kernel hands it to the bench when it reaps it; its wall time; the
//!   threads the machine's other work kept busy meanwhile and the load
//!   average at its start ([`super::host`]) -- and what it wrote, in its
//!   own `said.log`.
//! - **The verdict**: the command measured against the reference, by its
//!   processor time: the shift -- above 1 where the command measured takes
//!   longer -- and its exact 99 % interval ([`atomos_statistics::compared`]),
//!   against the least change that counts, which the person fixes before
//!   measuring (`--least`): slower, faster, the same, or undecided; the
//!   wall time said beside it with its own interval, never judged. One
//!   pass, not measured again: a measurement's verdict, not a release's
//!   gate.
//! - **The record**: the bench's own files, a scenario's -- `runs.tsv`,
//!   `verdicts.tsv` and the rest, the reference's runs the version
//!   `against` and the command measured's `measured`, the reference's
//!   median the one before and the command measured's the candidate's --
//!   with the machine (`host.tsv`), the commands word by word
//!   (`commands.tsv`) and the input's path and bytes (`input.tsv`), the
//!   runs' files written again after every run.
//!
//! The exit status is the bench's: 0 the command measured not slower, 1
//! slower or a run failed -- a command that did not end with status 0 -- 3
//! a usage error.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_arguments::Invocation;
use atomos_output::Output;
use atomos_task_grammar::bench::{AGAINST, INPUT_FILE, LEAST, ROUNDS_FLAG};
use atomos_task_grammar::judging::NAME;

use super::{
    DEADLINE, Ended, Error, Measurement, Misused, Pass, Rows, Subject, bounds, count, file, host,
    judged, place, status, tsv,
};
use crate::process::Program;
use crate::task::{self, grammar::INTO};

/// The two commands, by the words a run's version is written with: the
/// reference, `--against`'s, and the command measured, the operand.
const COMMANDS: [&str; 2] = ["against", "measured"];

/// Each of the two, as a note says it.
const SAID: [&str; 2] = ["the reference", "the command measured"];

/// A measurement's name where `--name` gives none.
const UNNAMED: &str = "command";

/// What a comparison of two commands was asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// Its name in the record: a scenario's.
    pub name: String,
    /// The reference's program and arguments, `--against`'s, then the
    /// command measured's, the operand's.
    pub commands: [Vec<String>; 2],
    /// The file each reads on its standard input, where one is named.
    pub input: Option<PathBuf>,
    /// Where its record goes: a directory not there yet, or empty.
    pub into: PathBuf,
    /// The runs of each command, an even count.
    pub rounds: usize,
    /// The least change that counts, in whole per cent.
    pub least: u8,
    /// The longest a run may take before it is ended and failed.
    pub deadline: Duration,
}

impl Asked {
    /// The least change that counts, as the statistic's verdict takes it:
    /// `0.03` for 3 %.
    #[must_use]
    pub fn least(&self) -> f64 {
        f64::from(self.least) / 100.0
    }
}

/// The measurement `invocation` asks for (`command measure`).
///
/// # Errors
///
/// [`Misused`]: a count, a least change, a name or a word the bench does
/// not take, or a fault of the tree.
pub fn asked_of(invocation: &Invocation) -> Result<Asked, Misused> {
    let measured: Vec<String> = atomos_task_grammar::operands(invocation, 0)?;
    let against: Vec<String> = task::every(invocation, &AGAINST)?;
    for (option, words) in [("--against", &against), ("COMMAND", &measured)] {
        if let Some(word) = words.iter().find(|word| word.contains(['\t', '\n', '\r'])) {
            return Err(Misused::Word {
                option: option.to_owned(),
                word: word.clone(),
            });
        }
    }
    let given: u64 = task::required(invocation, &LEAST)?;
    let least = u8::try_from(given)
        .ok()
        .filter(|percent| (1..=99).contains(percent))
        .ok_or(Misused::Least(given))?;
    let name = task::optional::<String>(invocation, &NAME)?.unwrap_or_else(|| UNNAMED.to_owned());
    if !named(&name) {
        return Err(Misused::Name(name));
    }
    // A place made whole, so that the record names it whatever directory
    // the bench was started in.
    let input = task::optional::<PathBuf>(invocation, &INPUT_FILE)?
        .map(|given| std::path::absolute(&given).unwrap_or(given));
    Ok(Asked {
        name,
        commands: [against, measured],
        input,
        into: place(invocation, &INTO)?,
        rounds: count(invocation, &ROUNDS_FLAG)?,
        least,
        deadline: DEADLINE,
    })
}

/// Whether `name` names a comparison: a word of letters, digits, `.`, `_`
/// and `-`, as a directory of its runs is named by it, never `.` or `..`.
fn named(name: &str) -> bool {
    !name.is_empty()
        && name.chars().any(|character| character != '.')
        && name
            .chars()
            .all(|character| character.is_ascii_alphanumeric() || "._-".contains(character))
}

/// The measurement `asked` for: its status.
///
/// # Errors
///
/// What kept the bench from running the commands -- its directory not
/// empty or not made, the input not readable, a command that could not be
/// started, the kernel's accounts not read -- as distinct from a run that
/// failed, which is the comparison's own failure, its status 1.
pub fn compare(asked: &Asked, output: &Output) -> Result<ExitCode, Error> {
    super::vacant(&asked.into)?;
    // The input looked at before anything runs, so that what is no file --
    // a directory, or a FIFO, whose opening would wait for a writer no
    // one brings -- or a file that cannot be read is said as such rather
    // than as each command's failure, and its size named in the record.
    // Its kind is asked first and the file opened only then: open(2) of a
    // FIFO blocks.
    let bytes = asked
        .input
        .as_deref()
        .map(|input| {
            let metadata = std::fs::metadata(input).map_err(file(input, "read"))?;
            if !metadata.is_file() {
                return Err(Error::Input(input.to_owned()));
            }
            std::fs::File::open(input).map_err(file(input, "read"))?;
            Ok(metadata.len())
        })
        .transpose()?;
    let facts = host::facts()?;
    let mut rows = Rows::default();
    rows.host(&facts);
    rows.written(&asked.into)?;
    written(asked, bytes)?;
    output.note(&format!(
        "the machine: {}; {}: the command measured and the reference in turn, the command \
         measured judged against the reference by its processor time and the least change of \
         {} %",
        facts.said(),
        asked.name,
        asked.least
    ));
    let programs = asked.commands.clone().map(|words| {
        let mut words = words.into_iter();
        let program = Program::new(words.next().unwrap_or_default()).args(words);
        match &asked.input {
            Some(input) => program.input_file(input),
            None => program,
        }
    });
    let at = asked.into.join("runs").join(&asked.name);
    // One run of each unmeasured: the input read into the page cache, each
    // program and its libraries loaded once.
    for ((word, said), program) in COMMANDS.iter().zip(SAID).zip(&programs) {
        let (_, ended) = ran(program, &at.join(format!("warm-{word}")), asked.deadline)?;
        if let Ended::Failed(why) = ended {
            output.note(&format!(
                "{}: {said}'s unmeasured run failed: {why}",
                asked.name
            ));
            return Ok(ExitCode::FAILURE);
        }
    }
    let mut runs: [Vec<Measurement>; 2] = [Vec::new(), Vec::new()];
    for round in 0..asked.rounds {
        // The reference first, then the command measured first: whichever
        // went first goes second the next round, and as often as the
        // other, the rounds being even.
        let order = if round % 2 == 0 { [0, 1] } else { [1, 0] };
        for index in order {
            let word = COMMANDS[index];
            let (measured, ended) = ran(
                &programs[index],
                &at.join(format!("{round}-{word}")),
                asked.deadline,
            )?;
            rows.run((&asked.name, word, round), &measured, &ended);
            // Written after each run, so that a comparison ended early
            // keeps every run it made.
            rows.written(&asked.into)?;
            if let Ended::Failed(why) = ended {
                output.note(&format!(
                    "{}: {}'s run {round} failed: {why}",
                    asked.name, SAID[index]
                ));
                return Ok(ExitCode::FAILURE);
            }
            runs[index].push(measured);
        }
    }
    let subject = Subject {
        name: &asked.name,
        tests: false,
        timed: false,
    };
    let (came, _) = judged(
        subject,
        (&runs, false),
        (&bound(asked.least()), &Pass::First),
        (output, &mut rows),
    );
    rows.written(&asked.into)?;
    Ok(status(&[came]))
}

/// What two commands' runs are judged by: the processor time by the least
/// change asked, `least`; the wall time counted and said beside it, as a
/// scenario's whose row is a measurement, against the owner's shift, and
/// never judged -- so that its rounds are the ones asked, which no noise
/// of its lengthens.
fn bound(least: f64) -> bounds::Judged {
    bounds::Judged {
        processor: bounds::Bounded {
            least,
            accepted: None,
            gates: true,
        },
        wall: bounds::Bounded {
            least: bounds::COUNTED_WALL_SHIFT,
            accepted: None,
            gates: false,
        },
    }
}

/// What was compared, as a measurement's record states it verbatim
/// (docs/measurements/README.md, "The command lines"): `commands.tsv`, each
/// command's words, one a row in their order, and `input.tsv`, the input's
/// path and its bytes where there is one.
fn written(asked: &Asked, bytes: Option<u64>) -> Result<(), Error> {
    let mut commands = String::from("command\tposition\tword\n");
    for (word, command) in COMMANDS.iter().zip(&asked.commands) {
        for (position, argument) in command.iter().enumerate() {
            let _ = writeln!(commands, "{word}\t{position}\t{argument}");
        }
    }
    let mut input = String::from("path\tbytes\n");
    if let (Some(path), Some(bytes)) = (&asked.input, bytes) {
        let _ = writeln!(input, "{}\t{bytes}", tsv(&path.display().to_string()));
    }
    for (name, text) in [("commands.tsv", commands), ("input.tsv", input)] {
        let path = asked.into.join(name);
        std::fs::write(&path, text).map_err(file(&path, "written"))?;
    }
    Ok(())
}

/// One run of `program`, what it says kept in `directory`'s `said.log`,
/// ended at `deadline`: what it measured, and how it ended -- failed where
/// it ran past its deadline or ended with any status but 0.
fn ran(
    program: &Program,
    directory: &Path,
    deadline: Duration,
) -> Result<(Measurement, Ended), Error> {
    std::fs::create_dir_all(directory).map_err(file(directory, "made"))?;
    let log_path = directory.join("said.log");
    let log = std::fs::File::create(&log_path).map_err(file(&log_path, "made"))?;
    let super::Took { wall, host, exit } = super::clocked(program, &log, deadline)?;
    let ended = match exit {
        Err(why) => Ended::Failed(why),
        Ok(exit) if exit.success() => Ended::Done,
        Ok(exit) => Ended::Failed(format!(
            "it ended with status {}, as {} says",
            exit.status(),
            log_path.display()
        )),
    };
    Ok((
        Measurement {
            wall,
            host,
            phases: Vec::new(),
            timed: Vec::new(),
            machine: None,
            images: Vec::new(),
        },
        ended,
    ))
}

#[cfg(test)]
mod tests;
