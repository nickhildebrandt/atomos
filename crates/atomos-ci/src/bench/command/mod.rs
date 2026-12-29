// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask bench command`: two commands of any program compared on one
//! machine -- two builds of a library, a program with a flag and without,
//! two allocators -- as the bench compares two versions of atomos, so that
//! a measurement of a program's form is judged by the bench's one statistic
//! and written in its one record, and no measurement carries a second
//! (roadmap M15.147; measurements 0218 and 0449 were judged by a port of
//! it in a script, which this replaces).
//!
//! - **What is run**: command A, the one compared with, and command B, the
//!   one measured, each a program and its arguments given word by word
//!   (`--a`, `--b`) -- never a shell's line, which would measure the
//!   shell's reading of it and be read differently by each -- with the same
//!   standard input, a file named once (`--input`) and opened afresh for
//!   every run, and in the bench's own environment (the driver's,
//!   [`crate::process`]); a variable one command needs is set by `env(1)`
//!   as its program, so that what differs is written in the command.
//! - **How**: one run of each unmeasured first, A then B -- the input in the
//!   page cache, the libraries loaded once -- and then the rounds, the
//!   commands in turn, the one going first changing every round (A B, B A,
//!   ...), an even count, so that a load that rises or falls over the
//!   comparison weighs on both alike.
//! - **What each run says**: as a scenario's -- its processor time, user
//!   and system, of the program and of every program it waited for, as the
//!   kernel hands it to the bench when it reaps it; its wall time; the
//!   threads the machine's other work kept busy meanwhile and the load
//!   average at its start ([`super::host`]) -- and what it wrote, in its
//!   own `said.log`.
//! - **The verdict**: B's processor time against A's, the shift and its
//!   exact 99 % interval ([`atomos_statistics::compared`]), against the
//!   least change that counts, which the person fixes before measuring
//!   (`--least`): slower, faster, the same, or undecided; the wall time
//!   said beside it with its own interval, never judged. One pass, not
//!   measured again: a measurement's verdict, not a release's gate.
//! - **The record**: the bench's own files, a scenario's -- `runs.tsv`,
//!   `verdicts.tsv` and the rest, A's runs the version `a` and B's `b`,
//!   A's median the one before and B's the candidate's -- with the machine
//!   (`host.tsv`), the commands word by word (`commands.tsv`) and the
//!   input's path and bytes (`input.tsv`), the runs' files written again
//!   after every run.
//!
//! The exit status is the bench's: 0 B not slower, 1 B slower or a run
//! failed -- a command that did not end with status 0 -- 3 a usage error.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use atomos_output::Output;

use super::{
    DEADLINE, DEFAULT_WARM_ROUNDS, Ended, Error, Measurement, Misused, Pass, Rows, Subject, bounds,
    file, host, judged, status, tsv,
};
use crate::process::Program;

/// The two commands, by the words a run's version is written with:
/// A, the one compared with, and B, the one measured.
const COMMANDS: [&str; 2] = ["a", "b"];

/// A comparison's name where `--name` gives none.
const NAME: &str = "command";

/// What a comparison of two commands was asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asked {
    /// Its name in the record: a scenario's.
    pub name: String,
    /// Command A's program and arguments, then command B's.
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

/// The words after `cargo xtask bench command`, read.
///
/// # Errors
///
/// A usage error, named.
pub fn read(words: &[String]) -> Result<Asked, Misused> {
    let mut commands: [Vec<String>; 2] = [Vec::new(), Vec::new()];
    let (mut into, mut input, mut least) = (None, None, None);
    let mut name = NAME.to_owned();
    let mut rounds = DEFAULT_WARM_ROUNDS;
    let mut words = words.iter();
    while let Some(word) = words.next() {
        let mut value = || {
            words
                .next()
                .cloned()
                .ok_or_else(|| Misused::Unvalued(word.clone()))
        };
        // A place made whole, so that the record names it whatever
        // directory the bench was started in.
        let mut place =
            || std::path::absolute(value()?).map_err(|_| Misused::Unvalued(word.clone()));
        match word.as_str() {
            "--a" | "--b" => {
                let given = value()?;
                if given.contains(['\t', '\n', '\r']) {
                    return Err(Misused::Word {
                        option: word.clone(),
                        word: given,
                    });
                }
                commands[usize::from(word == "--b")].push(given);
            }
            "--into" => into = Some(place()?),
            "--input" => input = Some(place()?),
            "--rounds" => rounds = super::count(word, &value()?)?,
            "--least" => {
                let given = value()?;
                least = Some(
                    given
                        .parse::<u8>()
                        .ok()
                        .filter(|percent| (1..=99).contains(percent))
                        .ok_or(Misused::Least(given))?,
                );
            }
            "--name" => {
                name = value()?;
                if !named(&name) {
                    return Err(Misused::Name(name));
                }
            }
            other => return Err(Misused::Option(other.to_owned())),
        }
    }
    let (Some(into), Some(least)) = (into, least) else {
        return Err(Misused::Commands);
    };
    if commands.iter().any(Vec::is_empty) {
        return Err(Misused::Commands);
    }
    Ok(Asked {
        name,
        commands,
        input,
        into,
        rounds,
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

/// The comparison `asked` for: its status.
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
        "the machine: {}; {}: A and B in turn, B judged against A by its processor time and \
         the least change of {} %",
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
    for (word, program) in COMMANDS.iter().zip(&programs) {
        let (_, ended) = ran(program, &at.join(format!("warm-{word}")), asked.deadline)?;
        if let Ended::Failed(why) = ended {
            output.note(&format!(
                "{}: command {}'s unmeasured run failed: {why}",
                asked.name,
                word.to_uppercase()
            ));
            return Ok(ExitCode::FAILURE);
        }
    }
    let mut runs: [Vec<Measurement>; 2] = [Vec::new(), Vec::new()];
    for round in 0..asked.rounds {
        // A B, then B A: whichever went first goes second the next round,
        // and as often as the other, the rounds being even.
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
                    "{}: command {}'s run {round} failed: {why}",
                    asked.name,
                    word.to_uppercase()
                ));
                return Ok(ExitCode::FAILURE);
            }
            runs[index].push(measured);
        }
    }
    let bound = bounds::Bounded {
        least: asked.least(),
        processor: true,
        accepted: None,
    };
    let subject = Subject {
        name: &asked.name,
        tests: false,
        timed: false,
    };
    let came = judged(
        subject,
        (&runs, false),
        (&bound, Pass::First),
        (output, &mut rows),
    );
    rows.written(&asked.into)?;
    Ok(status(&[came]))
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
    let super::Took { wall, host, exit } = super::took(program, &log, deadline)?;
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
