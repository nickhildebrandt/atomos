// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask hardware`: the hardware test harness driven from the
//! developer's machine (roadmap M22.33, decision 0263) -- every tool of the
//! project lives in the CI folder.
//!
//! `run` asks the machine under test one claim. It copies the harness's
//! program -- `atomos-hardware-harness`, which links the product the
//! driver does not, built on a build machine and named with `--program`:
//! the driver builds nothing, as nothing is built where it runs -- over
//! SSH into the machine's `/run/atomos-hardware-harness/`, where it stays
//! until the machine's next boot empties that memory file system; starts it
//! there as a transient unit of root's whose output goes to files beside
//! it, so that no connection carries a claim that sleeps the machine; looks
//! at the unit with short, fresh connections until it ended, a look the
//! machine does not answer -- asleep, its link coming back -- tolerated
//! until the claim's time is up; reads the record it said ([`record`]),
//! takes the unit and its two files away, and keeps the record in the
//! machine's trend file with when, on which boot of which image, by which
//! harness and with which status the program ended, and what drew the
//! machine's frames: the renderer the session's compositor last named in
//! that boot's journal, or `unknown`. A claim that judges a GPU's frames --
//! a pointer's or a touchpad's way to the screen -- fails where they were
//! drawn in software, and a figure of one is invalid where nothing named
//! the renderer ([`record::judged`]).
//!
//! `run tone`, and `run suspend` before its first sleep and after each
//! wake, plays a tone in the person's session and has the harness judge a
//! second of the default sink's monitor ([`tone`]): the harness starts no
//! program, so the driver plays and records, and the harness holds each
//! wake until the driver has listened and folds each listening into its
//! own record, the one the machine's journal and the trend keep alike.
//!
//! `reboot` is the claim the driver asks itself, because the harness does
//! not outlive it: the machine restarted -- the reason written to its
//! journal first -- comes back within its time, answers with the same host
//! key (decisions 0033 and 0065: sealed to its TPM, so that it survives a
//! reboot) and runs
//! the same image, which it can prove only where both boots name their
//! verity root hash; runtime files under `/run/` named with `--restore`,
//! which a reboot takes away, are written back after it, and each unit a
//! drop-in among them belongs to restarted once. A machine that came back
//! with another host key is asked nothing more, and the record says which
//! files were not written back.
//!
//! `reboot --rollback` is the rollback through the machine's own boot
//! counting (Q-320, M9.19): before the restart the harness arms a trial --
//! the running UKI under a counted entry with one parameter more, which
//! atomos-init refuses (decision 0102), so the machine starts again by
//! itself and systemd-boot falls back to the version it ran -- and after
//! it the harness judges that the trial was started once and the machine
//! came back, uncounted, on that version, and takes the trial away. A
//! trial the harness does not arm -- Secure Boot on, a boot already
//! counted, the loader's ESP not on the disk the machine runs from -- is
//! the record, and nothing restarts.
//!
//! `capture` asks the harness's `capture <topic>` ([`capture`]): what the
//! machine's hardware is, written into an archive the harness's privacy
//! check passed, pulled into the developer's private archive and taken
//! away on the machine.
//!
//! `compare` holds one desktop's trend against another's ([`compare`]):
//! atomos against GNOME's frozen records, figure by figure, by the rule
//! measurement 0337 fixed before the first run.
//!
//! Exit: 0 the claim held or was recorded, 1 it failed, 2 it was unmet --
//! a skip, as the CI's 2 is -- 3 a usage error, and 75 (`EX_TEMPFAIL`) the
//! machine could not be reached or the measure was invalid: run it again.

pub mod capture;
pub mod compare;
pub mod record;
pub mod remote;
pub mod tone;

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime};

use atomos_output::{Outcome, Output};

use self::record::{Measure, Record, Row, Unit, Verdict};
use self::remote::{CONNECT, HOST_KEY_REFUSED, Identity, Remote, UNREACHED};
use crate::process::{self, Said};

/// What `cargo xtask hardware help` says.
pub const USAGE: &str = "\
usage: cargo xtask hardware <command> ...

commands:
  run --machine <user@host> --program <file> [--known-hosts <file>] [--trend <file>]
      [--within <seconds>] <claim> [--cycles <n>] [--seconds <n>] [--samples <n>]
                     one claim asked of the machine under test: the harness's program
                     (built on a build machine, named with --program) copied into the
                     machine's /run, started there as a unit of root's, looked at until
                     it ended -- within what its numbers size unless --within says --
                     and its record kept in the trend
  reboot --machine <user@host> --reason <text> [--known-hosts <file>] [--trend <file>]
      [--within <seconds>] [--restore <path>]... [--rollback --program <file>]
                     the machine restarted, the reason in its journal: back within its
                     time (600 s unless --within says), with the same host key and image;
                     each runtime file named with --restore written back after it, and
                     the unit a drop-in among them belongs to restarted; with --rollback,
                     a version that cannot start put on trial first through the machine's
                     own boot counting, and the machine back on the version it ran (900 s)
  capture --machine <user@host> --program <file> [--known-hosts <file>] [--trend <file>]
      [--archive <directory>] [--within <seconds>] <topic> [--samples <n>] [--cycles <n>]
                     what the machine's hardware is, captured by the harness into an
                     archive its privacy check found no identifier of the machine in,
                     pulled into the private archive (--archive, or the machine's state:
                     a directory of yours alone, never inside a Git repository) as a file
                     of mode 0600, and taken away on the machine
  compare --reference <trend> --candidate <trend> [--again <trend>]
                     one desktop's records held against another's -- atomos against
                     GNOME's frozen ones -- figure by figure: the Hodges-Lehmann estimate
                     and its exact 99 % interval against each figure's least change
                     (raised to the candidate's own noise, from a second trend of its
                     image, --again): better, equal within noise, worse or undecided;
                     a figure one trend lacks is said not comparable
  help               this

claims: suspend, power, thermal, gpu, renderer, pointer-latency, touchpad-latency,
        overview, window-switcher, lid, camera, sound, wifi, idle-lit, idle-blanked,
        attack-surface, tone, and rollback, which judges a trial reboot --rollback
        left on the machine and takes it away
the tone: a sine of 1000 Hz played in the person's session, a second of the default
        sink's monitor recorded -- never a microphone -- and judged by the harness;
        tone asks it once, suspend before the first sleep and after each wake
topics: firmware, display, frames (--samples: each latency claim's motions,
        --cycles: each animation's runs), input, power
the trend: --trend, or $XDG_STATE_HOME/atomos/hardware/<host>/trend.jsonl
the captures: --archive, or $XDG_STATE_HOME/atomos/hardware/<host>/captures/

exit: 0 held or recorded, 1 failed, 2 unmet (a skip), 3 usage,
      75 the machine unreachable or the measure invalid: run again;
      compare: 0 no figure worse, 1 a figure worse, 65 a trend of mixed images,
      74 a trend unreadable
";

/// A usage error's status, as every task of the driver's.
pub const USAGE_STATUS: u8 = crate::task::USAGE;

/// The status of a run the machine could not be reached for: to be run
/// again.
pub const AGAIN: u8 = 75;

/// The claims the harness asks, by the words it takes them by.
pub const CLAIMS: [&str; 18] = [
    "suspend",
    "power",
    "thermal",
    "gpu",
    "renderer",
    "pointer-latency",
    "touchpad-latency",
    "overview",
    "window-switcher",
    "lid",
    "camera",
    "sound",
    "wifi",
    "rollback",
    "idle-lit",
    "idle-blanked",
    "attack-surface",
    tone::CLAIM,
];

/// The claim whose sleep is held to [`LEAST_SLEEP`].
const SUSPEND: &str = "suspend";

/// Where the program is put on the machine: a memory file system, emptied
/// at every boot.
pub const DIRECTORY: &str = "/run/atomos-hardware-harness";

/// The program on the machine.
pub const PROGRAM: &str = "/run/atomos-hardware-harness/atomos-hardware-harness";

/// The harness's name: the tag of what it writes to a machine's journal.
pub const PACKAGE: &str = "atomos-hardware-harness";

/// How long a small step on the machine may take.
const STEP: Duration = Duration::from_secs(120);

/// How long a look at a unit or a rebooting machine may take, its
/// connection included: a look that hangs -- the machine went to sleep
/// under it -- is ended and counted as one the machine did not answer.
const LOOK_WITHIN: Duration = Duration::from_secs(15);

/// How long the program's copy may take.
const COPY: Duration = Duration::from_secs(300);

/// How long a reboot is given to come back where `--within` says nothing.
const REBOOTING: Duration = Duration::from_secs(600);

/// How long a rollback is given where `--within` says nothing: the trial's
/// start, its minute before atomos-init starts the machine again, and the
/// version before's start after it.
const ROLLING_BACK: Duration = Duration::from_mins(15);

/// The harness's claim that arms the trial, and the one that judges it.
const TRIAL: &str = "rollback-trial";

/// The harness's judgement of the trial, the rollback's claim.
const ROLLBACK: &str = "rollback";

/// How often a rebooting machine is looked for.
const POLL: Duration = Duration::from_secs(2);

/// The claims that measure a machine left alone, whose looks would be
/// measured with it: the first waits until the rest has passed however
/// late it began, and the later ones come once a [`RESTING_POLL`]
/// (measurement 0337).
const RESTING: [&str; 2] = ["idle-lit", "idle-blanked"];

/// How often a resting claim's unit is looked at once its rest has passed.
const RESTING_POLL: Duration = Duration::from_mins(1);

/// How long a resting claim's unit is given past its first look.
const RESTING_GRACE: Duration = Duration::from_mins(10);

/// The idle claims' rest where none is given, in seconds: the harness's
/// `data/bounds`, as a test holds it.
pub const IDLE_SECONDS: u32 = 600;

/// The longest the idle claims wait for a desktop's own blanking, in
/// seconds: the harness's `data/bounds`.
pub const IDLE_BLANKING: u32 = 600;

/// How long a lit idle claim lets its touch settle, in seconds: the
/// harness's `data/bounds`.
pub const IDLE_SETTLING: u32 = 10;

/// How long a look for a rebooting machine may take to connect.
const LOOK: Duration = Duration::from_secs(5);

/// The most sleep cycles a run takes: the harness program's own bound, as
/// its `data/bounds` says (a test holds both to it), refused here before
/// anything is asked of a machine.
pub const MOST_CYCLES: u32 = 10_000;

/// The longest a claim measures, in seconds: the harness's `MOST_SECONDS`.
pub const MOST_SECONDS: u32 = 86_400;

/// The most inputs a run injects: the harness's `MOST_SAMPLES`.
pub const MOST_SAMPLES: u32 = 100_000;

/// The shortest sleep `suspend` takes, in seconds: the harness's
/// `LEAST_SLEEP` -- an alarm that fires before the sleep is entered leaves
/// the machine asleep with nothing to wake it.
pub const LEAST_SLEEP: u32 = 10;

/// The longest `--within` a run or a reboot is given, in seconds: a week,
/// past a day's measure and its cycles.
const MOST_WITHIN: u32 = 604_800;

/// The requirements the rollback traces to: the harness's own.
const ROLLBACK_REQUIREMENTS: [&str; 5] = ["Q-320", "M9.19", "0102", "M22.33", "0263"];

/// The requirements the reboot claim traces to.
const REBOOT_REQUIREMENTS: [&str; 4] = ["0033", "0065", "M22.33", "0263"];

/// The numbers a claim was given; the harness takes its own default for
/// one it was not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Numbers {
    /// `--cycles`.
    pub cycles: Option<u32>,
    /// `--seconds`.
    pub seconds: Option<u32>,
    /// `--samples`.
    pub samples: Option<u32>,
}

impl Numbers {
    /// The numbers as the harness's options.
    #[must_use]
    pub fn options(&self) -> Vec<String> {
        [
            ("--cycles", self.cycles),
            ("--seconds", self.seconds),
            ("--samples", self.samples),
        ]
        .into_iter()
        .filter_map(|(option, value)| value.map(|value| [option.to_owned(), value.to_string()]))
        .flatten()
        .collect()
    }

    /// How long a claim given these numbers may run: ten minutes, and
    /// each cycle its seconds and a minute more, and two seconds a
    /// sample -- an hour of suspend cycles is given its hour. A number not
    /// given counts as the most any claim of the harness takes by default:
    /// three cycles of sixty seconds (the suspend claim's). Counted
    /// saturating, so that no number overflows it.
    #[must_use]
    pub fn within(&self) -> Duration {
        let cycles = u64::from(self.cycles.unwrap_or(3));
        let seconds = u64::from(self.seconds.unwrap_or(60));
        let samples = u64::from(self.samples.unwrap_or(0));
        Duration::from_secs(
            cycles
                .saturating_mul(seconds.saturating_add(60))
                .saturating_add(samples.saturating_mul(2))
                .saturating_add(600),
        )
    }
}

/// `run`: one claim asked of the machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    /// The machine.
    pub remote: Remote,
    /// The harness's program, built on a build machine.
    pub program: PathBuf,
    /// The trend file, where not the machine's default.
    pub trend: Option<PathBuf>,
    /// The claim, as the harness takes it.
    pub claim: &'static str,
    /// Its numbers.
    pub numbers: Numbers,
    /// How long it is given to end, where not what its numbers size.
    pub within: Option<Duration>,
}

/// `reboot`: the machine restarted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reboot {
    /// The machine.
    pub remote: Remote,
    /// Why, written to the machine's journal first.
    pub reason: String,
    /// The trend file, where not the machine's default.
    pub trend: Option<PathBuf>,
    /// How long it is given to come back.
    pub within: Duration,
    /// The runtime files written back after it, absolute paths of the
    /// machine's.
    pub restore: Vec<String>,
    /// For `--rollback`, the harness's program, which arms the trial
    /// before the restart and judges it after.
    pub rollback: Option<PathBuf>,
}

/// A command line of `cargo xtask hardware`, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Task {
    /// The usage.
    Help,
    /// One claim asked.
    Run(Run),
    /// The machine restarted.
    Reboot(Reboot),
    /// A topic captured.
    Capture(capture::Capture),
    /// Two trends compared.
    Compare(compare::Comparison),
}

/// Why a command line does not read: a usage error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// No command.
    #[error("hardware names no command (run, reboot, capture, compare or help)")]
    NoCommand,
    /// A command that is none.
    #[error("unknown hardware command: {0}")]
    Command(String),
    /// A word the command does not take, or takes once.
    #[error("hardware {command} does not take {word}")]
    Word {
        /// The command.
        command: &'static str,
        /// The word.
        word: String,
    },
    /// An option with nothing after it.
    #[error("{0} names nothing")]
    NoValue(String),
    /// An option whose value is no whole number from 1 to its most.
    #[error("{option} takes a whole number from 1 to {most}, not {value}")]
    Number {
        /// The option.
        option: String,
        /// The most it takes.
        most: u32,
        /// What it was given.
        value: String,
    },
    /// A sleep shorter than its alarm can be trusted to wake.
    #[error(
        "suspend takes --seconds of at least {LEAST_SLEEP}, not {0}: an alarm that fires before the sleep is entered leaves the machine asleep with nothing to wake it"
    )]
    Short(u32),
    /// What the command must be given, missing.
    #[error("hardware {command} needs {what}")]
    Missing {
        /// The command.
        command: &'static str,
        /// What it needs.
        what: &'static str,
    },
    /// A claim the harness does not ask.
    #[error(
        "no claim is called {0:?} (suspend, power, thermal, gpu, renderer, pointer-latency, touchpad-latency, overview, window-switcher, lid, camera, sound, wifi, rollback, idle-lit, idle-blanked, attack-surface or tone)"
    )]
    Claim(String),
    /// A topic the harness does not capture.
    #[error("no capture is called {0:?} (firmware, display, frames, input or power)")]
    Topic(String),
    /// A number a capture's topic does not take: `frames` alone runs
    /// claims, and takes their numbers.
    #[error(
        "capture {topic} takes no {option} (capture frames alone takes --samples and --cycles, for the claims it runs)"
    )]
    Untaken {
        /// The topic.
        topic: &'static str,
        /// The option.
        option: &'static str,
    },
    /// A number given to `run tone`: one listening, sized by nothing.
    #[error("run tone takes no {0}: it listens once, sized by nothing")]
    Toned(&'static str),
    /// A machine SSH could take for an option, or one no file can be
    /// named by.
    #[error("{0:?} is no machine: a user@host or a host, not beginning with -, without / or space")]
    Machine(String),
    /// A file to restore that is no runtime file of the machine's.
    #[error("{0:?} is no file to restore: a runtime file under /run/, without .. or a line end")]
    Restore(String),
}

/// The options of `command` with a value, and the option each value goes
/// to: the words read in order.
struct Options<'a> {
    command: &'static str,
    words: std::slice::Iter<'a, String>,
}

impl<'a> Options<'a> {
    /// The value after `option`.
    fn value(&mut self, option: &str) -> Result<&'a String, Error> {
        self.words
            .next()
            .ok_or_else(|| Error::NoValue(option.to_owned()))
    }

    /// The whole number from 1 to `most` after `option`, set once.
    fn number(&mut self, option: &str, most: u32, slot: &mut Option<u32>) -> Result<(), Error> {
        let value = self.value(option)?;
        let number = value
            .parse::<u32>()
            .ok()
            .filter(|number| (1..=most).contains(number))
            .ok_or_else(|| Error::Number {
                option: option.to_owned(),
                most,
                value: value.clone(),
            })?;
        self.once(option, slot, number)
    }

    /// `value` put in `slot`, which `option` sets once.
    fn once<T>(&self, option: &str, slot: &mut Option<T>, value: T) -> Result<(), Error> {
        if slot.replace(value).is_some() {
            return Err(Error::Word {
                command: self.command,
                word: option.to_owned(),
            });
        }
        Ok(())
    }
}

/// `destination` as a machine SSH reaches: refused where SSH would take it
/// for an option, or where it could not name the trend's directory.
fn machine(destination: &str) -> Result<String, Error> {
    let host = destination
        .rsplit_once('@')
        .map_or(destination, |(_, host)| host);
    if destination.starts_with('-')
        || host.is_empty()
        || host == "."
        || host == ".."
        || destination
            .chars()
            .any(|character| character == '/' || character.is_whitespace())
    {
        return Err(Error::Machine(destination.to_owned()));
    }
    Ok(destination.to_owned())
}

/// Whether `path` is a file `--restore` may write back: a runtime file,
/// under `/run/`, which a reboot takes away -- never a file the image or
/// the machine's disks hold -- named without `..` or a line end.
fn restorable(path: &str) -> bool {
    path.strip_prefix("/run/").is_some_and(|rest| {
        !rest.is_empty() && !rest.contains('\n') && rest.split('/').all(|part| part != "..")
    })
}

/// The words after `hardware` read.
///
/// # Errors
///
/// A usage error, named.
pub fn read(arguments: &[String]) -> Result<Task, Error> {
    let Some((command, rest)) = arguments.split_first() else {
        return Err(Error::NoCommand);
    };
    match command.as_str() {
        "help" | "--help" | "-h" => match rest.first() {
            None => Ok(Task::Help),
            Some(word) => Err(Error::Word {
                command: "help",
                word: word.clone(),
            }),
        },
        "run" => read_run(rest).map(Task::Run),
        "reboot" => read_reboot(rest).map(Task::Reboot),
        "capture" => capture::read(rest).map(Task::Capture),
        "compare" => compare::read(rest).map(Task::Compare),
        other => Err(Error::Command(other.to_owned())),
    }
}

/// `run`'s words read.
fn read_run(rest: &[String]) -> Result<Run, Error> {
    let mut options = Options {
        command: "run",
        words: rest.iter(),
    };
    let (mut destination, mut known_hosts, mut program, mut trend) = (None, None, None, None);
    let mut claim: Option<&'static str> = None;
    let mut numbers = Numbers::default();
    let mut within: Option<u32> = None;
    while let Some(word) = options.words.next() {
        match word.as_str() {
            "--machine" => {
                let value = machine(options.value(word)?)?;
                options.once(word, &mut destination, value)?;
            }
            "--known-hosts" => {
                let value = PathBuf::from(options.value(word)?);
                options.once(word, &mut known_hosts, value)?;
            }
            "--program" => {
                let value = PathBuf::from(options.value(word)?);
                options.once(word, &mut program, value)?;
            }
            "--trend" => {
                let value = PathBuf::from(options.value(word)?);
                options.once(word, &mut trend, value)?;
            }
            "--cycles" => options.number(word, MOST_CYCLES, &mut numbers.cycles)?,
            "--seconds" => options.number(word, MOST_SECONDS, &mut numbers.seconds)?,
            "--samples" => options.number(word, MOST_SAMPLES, &mut numbers.samples)?,
            "--within" => options.number(word, MOST_WITHIN, &mut within)?,
            other if other.starts_with('-') || claim.is_some() => {
                return Err(Error::Word {
                    command: "run",
                    word: other.to_owned(),
                });
            }
            other => {
                claim = Some(
                    CLAIMS
                        .into_iter()
                        .find(|known| *known == other)
                        .ok_or_else(|| Error::Claim(other.to_owned()))?,
                );
            }
        }
    }
    let destination = destination.ok_or(Error::Missing {
        command: "run",
        what: "--machine",
    })?;
    let program = program.ok_or(Error::Missing {
        command: "run",
        what: "--program, the harness's program built on a build machine",
    })?;
    let claim = claim.ok_or(Error::Missing {
        command: "run",
        what: "a claim",
    })?;
    if let (SUSPEND, Some(given)) = (claim, numbers.seconds)
        && given < LEAST_SLEEP
    {
        return Err(Error::Short(given));
    }
    if claim == tone::CLAIM
        && let Some((option, _)) = [
            ("--cycles", numbers.cycles),
            ("--seconds", numbers.seconds),
            ("--samples", numbers.samples),
            ("--within", within),
        ]
        .into_iter()
        .find(|(_, given)| given.is_some())
    {
        return Err(Error::Toned(option));
    }
    Ok(Run {
        remote: Remote {
            destination,
            known_hosts,
        },
        program,
        trend,
        claim,
        numbers,
        within: within.map(|seconds| Duration::from_secs(seconds.into())),
    })
}

/// `reboot`'s words read.
fn read_reboot(rest: &[String]) -> Result<Reboot, Error> {
    let mut options = Options {
        command: "reboot",
        words: rest.iter(),
    };
    let (mut destination, mut known_hosts, mut trend, mut reason) = (None, None, None, None);
    let mut within: Option<u32> = None;
    let mut restore = Vec::new();
    let (mut rollback, mut program) = (false, None);
    while let Some(word) = options.words.next() {
        match word.as_str() {
            "--machine" => {
                let value = machine(options.value(word)?)?;
                options.once(word, &mut destination, value)?;
            }
            "--known-hosts" => {
                let value = PathBuf::from(options.value(word)?);
                options.once(word, &mut known_hosts, value)?;
            }
            "--trend" => {
                let value = PathBuf::from(options.value(word)?);
                options.once(word, &mut trend, value)?;
            }
            "--reason" => {
                let value = options.value(word)?.clone();
                options.once(word, &mut reason, value)?;
            }
            "--within" => options.number(word, MOST_WITHIN, &mut within)?,
            "--rollback" if !rollback => rollback = true,
            "--program" => {
                let value = PathBuf::from(options.value(word)?);
                options.once(word, &mut program, value)?;
            }
            "--restore" => {
                let value = options.value(word)?;
                if !restorable(value) {
                    return Err(Error::Restore(value.clone()));
                }
                restore.push(value.clone());
            }
            other => {
                return Err(Error::Word {
                    command: "reboot",
                    word: other.to_owned(),
                });
            }
        }
    }
    let rollback = match (rollback, program) {
        (true, Some(program)) => Some(program),
        (true, None) => {
            return Err(Error::Missing {
                command: "reboot",
                what: "--program with --rollback, the harness's program built on a build machine",
            });
        }
        (false, Some(_)) => {
            return Err(Error::Word {
                command: "reboot",
                word: "--program without --rollback".to_owned(),
            });
        }
        (false, None) => None,
    };
    let rolling = if rollback.is_some() {
        ROLLING_BACK
    } else {
        REBOOTING
    };
    Ok(Reboot {
        remote: Remote {
            destination: destination.ok_or(Error::Missing {
                command: "reboot",
                what: "--machine",
            })?,
            known_hosts,
        },
        reason: reason
            .filter(|reason| !reason.trim().is_empty())
            .ok_or(Error::Missing {
                command: "reboot",
                what: "--reason, a reason that is not blank",
            })?,
        trend,
        within: within.map_or(rolling, |seconds| Duration::from_secs(seconds.into())),
        restore,
        rollback,
    })
}

/// Why a run stopped before its claim had a record.
#[derive(Debug, thiserror::Error)]
pub enum Fault {
    /// The machine did not answer.
    #[error("{machine} could not be reached: {said}")]
    Unreachable {
        /// The machine.
        machine: String,
        /// What SSH said.
        said: String,
    },
    /// The machine answered with a host key other than the one known.
    #[error("{machine} answered with a host key other than the one it is known by: {said}")]
    HostKey {
        /// The machine.
        machine: String,
        /// What SSH said.
        said: String,
    },
    /// A command on the machine failed.
    #[error("`{command}` failed on {machine} with status {status}: {said}")]
    Refused {
        /// The machine.
        machine: String,
        /// The command.
        command: String,
        /// Its status.
        status: i32,
        /// What it said on its standard error.
        said: String,
    },
    /// A program could not be started, or ran past its time.
    #[error(transparent)]
    Program(#[from] process::Error),
    /// The claim's unit did not end within its time.
    #[error("{unit} did not end within {} s; it was stopped where the machine still answered", within.as_secs())]
    Overdue {
        /// The unit.
        unit: String,
        /// Its time.
        within: Duration,
    },
    /// The machine's boot and image could not be read.
    #[error(transparent)]
    Unidentified(#[from] remote::Unidentified),
    /// The harness said no record.
    #[error("{claim} said no record (status {status}; it said {errors:?})")]
    Unrecorded {
        /// The claim.
        claim: String,
        /// The harness's status.
        status: i32,
        /// What it said on its standard error.
        errors: String,
        /// Why its output is no record.
        #[source]
        source: record::Error,
    },
    /// The harness's program could not be read to be copied.
    #[error("the harness's program {} could not be read", path.display())]
    Unread {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// Nothing says where the user's state is, and no `--trend` was named.
    #[error("no place for the trend: name one with --trend, or set XDG_STATE_HOME or HOME")]
    Homeless,
    /// The trend file could not be written.
    #[error("the trend {} could not be written", path.display())]
    Trend {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
}

impl Fault {
    /// What the run ends with: 75 where the machine could not be reached,
    /// to be run again, and 1 for every other fault.
    #[must_use]
    pub const fn status(&self) -> u8 {
        match self {
            Self::Unreachable { .. } | Self::Overdue { .. } => AGAIN,
            _ => 1,
        }
    }
}

/// What the program said, as text.
fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim().to_owned()
}

/// What `said` of `remote`'s `command` means: its output where it ended
/// well, or why not.
fn answered(remote: &Remote, command: &str, said: Said) -> Result<Vec<u8>, Fault> {
    if said.exit.status() == 0 {
        return Ok(said.output);
    }
    Err(refusal(remote, command, &said))
}

/// Why `remote`'s `command`, which ended as `said` and not with 0, did not
/// answer: the connection lost, the host key another, or the command
/// refused.
fn refusal(remote: &Remote, command: &str, said: &Said) -> Fault {
    let errors = text(&said.errors);
    match said.exit.status() {
        UNREACHED if errors.contains(HOST_KEY_REFUSED) => Fault::HostKey {
            machine: remote.destination.clone(),
            said: errors,
        },
        UNREACHED => Fault::Unreachable {
            machine: remote.destination.clone(),
            said: errors,
        },
        status => Fault::Refused {
            machine: remote.destination.clone(),
            command: command.to_owned(),
            status,
            said: errors,
        },
    }
}

/// `words` run on `remote` to their end within `within`, the connection
/// given `connect`, handed `input`: their output.
fn step(
    remote: &Remote,
    connect: Duration,
    words: &[&str],
    input: Option<&[u8]>,
    within: Duration,
) -> Result<Vec<u8>, Fault> {
    let mut program = remote.ssh(connect, words);
    if let Some(input) = input {
        program = program.input(input);
    }
    let said = program.output(within)?;
    answered(remote, &remote::command(words), said)
}

/// Whether `fault` is a look the machine did not answer -- no connection,
/// or one that hung until its time was up, as a machine that went to sleep
/// under it leaves it -- which a poll tolerates until its own time is up.
const fn lost(fault: &Fault) -> bool {
    matches!(
        fault,
        Fault::Unreachable { .. } | Fault::Program(process::Error::Overran { .. })
    )
}

/// The machine's boot and image, the connection given `connect` and the
/// look `within`.
fn identity(remote: &Remote, connect: Duration, within: Duration) -> Result<Identity, Fault> {
    let said = step(
        remote,
        connect,
        &["cat", remote::BOOT, remote::COMMAND_LINE],
        None,
        within,
    )?;
    Ok(remote::read(&text(&said))?)
}

/// What drew the machine's frames in its boot `boot`, as the session's
/// compositor last said it in that boot's journal ([`record::renderer`]):
/// [`record::UNKNOWN`] where the journal cannot be read -- the boot gone,
/// or the machine not answering -- never another boot's word.
fn renderer_of(remote: &Remote, boot: &str) -> String {
    let boot = format!("--boot={boot}");
    let unit = format!("--unit={}", record::SESSION_UNIT);
    step(
        remote,
        CONNECT,
        &["journalctl", "--quiet", &boot, &unit, "--output=cat"],
        None,
        STEP,
    )
    .map_or_else(
        |_| record::UNKNOWN.to_owned(),
        |said| record::renderer(&text(&said)),
    )
}

/// The trend file `named`, or the machine `host`'s default.
fn trend_of(named: Option<&Path>, host: &str) -> Result<PathBuf, Fault> {
    if let Some(named) = named {
        return Ok(named.to_path_buf());
    }
    let places = crate::history::Places::from_environment();
    record::trend(places.state.as_deref(), places.home.as_deref(), host).ok_or(Fault::Homeless)
}

/// The time now, as the trend writes it.
fn now() -> String {
    record::utc(
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs()),
    )
}

/// `words` run on `remote` where a refusal is no fault -- a unit to stop
/// that is not there, a file to remove that is not -- and only a machine
/// that cannot be asked is.
fn tolerated(remote: &Remote, words: &[&str]) -> Result<(), Fault> {
    match step(remote, CONNECT, words, None, STEP) {
        Ok(_) | Err(Fault::Refused { .. }) => Ok(()),
        Err(fault) => Err(fault),
    }
}

/// A run's unit and its two files, taken away: the unit stopped and its
/// failure forgotten, its output and errors removed.
fn cleared(remote: &Remote, unit: &str, files: [&str; 2]) -> Result<(), Fault> {
    tolerated(remote, &["systemctl", "stop", unit])?;
    tolerated(remote, &["systemctl", "reset-failed", unit])?;
    tolerated(remote, &["rm", "-f", "--", files[0], files[1]])
}

/// How a claim's unit is looked at: first after `quiet`, then every
/// `every`, until `within` of its start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Looks {
    quiet: Duration,
    every: Duration,
    within: Duration,
}

/// The looks at the unit of `label` -- a claim or a topic -- run with
/// `numbers` and given `within` where said. A resting claim's first comes
/// once its rest has passed however late it began -- after the touch's
/// settling, a blanked run's longest wait for blanking, its rest and a
/// [`RESTING_POLL`] for its start and its readings -- then one a minute,
/// and its time is that and [`RESTING_GRACE`]; every other's at once and every
/// [`POLL`], in what its numbers size.
fn looks(label: &str, numbers: &Numbers, within: Option<Duration>) -> Looks {
    if RESTING.contains(&label) {
        let blanking = if label == "idle-blanked" {
            IDLE_BLANKING
        } else {
            0
        };
        let rest = numbers.seconds.unwrap_or(IDLE_SECONDS);
        let quiet = Duration::from_secs(u64::from(rest) + u64::from(IDLE_SETTLING + blanking))
            + RESTING_POLL;
        Looks {
            quiet,
            every: RESTING_POLL,
            within: within.unwrap_or(quiet + RESTING_GRACE),
        }
    } else {
        Looks {
            quiet: Duration::ZERO,
            every: POLL,
            within: within.unwrap_or_else(|| numbers.within()),
        }
    }
}

/// The unit of `remote` looked at with fresh connections as `looks` say
/// until it ended: the program's own status. A machine that does not
/// answer -- asleep, its link coming back -- is looked at again; one that
/// answers with another host key is not the machine. Each look the
/// machine answered while the unit runs is handed to `toning`, where the
/// tone is listened to after each wake.
fn waited(
    remote: &Remote,
    unit: &str,
    started: Instant,
    looks: Looks,
    mut toning: Option<&mut Toning<'_>>,
) -> Result<i32, Fault> {
    // A resting claim's machine is first looked at once its rest has
    // passed, since a look over ssh would wake what the claim measures at
    // rest; every other's at once.
    let mut pause = looks.quiet;
    loop {
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/polls.tsv): a poll of the remote unit's end over ssh every POLL; the event would be one ssh session waiting on the unit (systemctl --wait), started again only where the machine was lost"
        )]
        std::thread::sleep(pause);
        let show = [
            "systemctl",
            "show",
            "--property=ActiveState,SubState,ExecMainStatus,StatusText",
            unit,
        ];
        match step(remote, LOOK, &show, None, LOOK_WITHIN) {
            Ok(said) => {
                let said = text(&said);
                if let Some(status) = remote::ended(&said) {
                    return Ok(status);
                }
                if let Some(toning) = toning.as_deref_mut() {
                    toning.looked(remote, unit, tone::status_text(&said))?;
                }
            }
            Err(fault) if lost(&fault) => {}
            Err(fault) => return Err(fault),
        }
        if started.elapsed() >= looks.within {
            return Err(Fault::Overdue {
                unit: unit.to_owned(),
                within: looks.within,
            });
        }
        pause = looks.every;
    }
}

/// `run`'s claim asked of the machine: the trend's row. The tone is the
/// driver's own to play and listen to ([`tone`]), alone or at each of
/// `suspend`'s held wakes.
fn asked(run: &Run) -> Result<Row, Fault> {
    match run.claim {
        tone::CLAIM => toned(run),
        SUSPEND => suspended(run),
        _ => asked_of(
            &run.remote,
            &run.program,
            &[run.claim],
            run.claim,
            &run.numbers,
            run.within,
        ),
    }
}

/// What a run of `suspend` with the tone needs while its unit runs: the
/// person whose session plays it, the wakes whose listening was handed
/// over, and the wakes let go.
struct Toning<'a> {
    /// The person.
    person: &'a tone::Person,
    /// The wakes whose listening the harness handed over.
    handed: Vec<u32>,
    /// The wakes let go.
    let_go: Vec<u32>,
}

impl Toning<'_> {
    /// A look at `remote`'s `unit` that said `status`: where it says a wake
    /// is held, the tone listened to once for that wake and handed over to
    /// it ([`tone::listened`]), and the wake let go once. A listening or a
    /// word the machine did not answer -- its link still coming back -- is
    /// made at the next look; the held `suspend` folds what it was handed,
    /// and says where it was handed nothing.
    fn looked(&mut self, remote: &Remote, unit: &str, status: &str) -> Result<(), Fault> {
        let Some(wake) = tone::awake(status) else {
            return Ok(());
        };
        if !self.handed.contains(&wake) {
            match tone::listened(remote, self.person, Some(wake)) {
                Ok(_) => self.handed.push(wake),
                Err(fault) if lost(&fault) => return Ok(()),
                Err(fault) => return Err(fault),
            }
        }
        if !self.let_go.contains(&wake) {
            // A word refused -- the harness went on by itself as its hold
            // ran out, and ended -- is no fault: the look after says so.
            let signal = format!("--signal={}", tone::LET_GO);
            let words = ["systemctl", "kill", "--kill-whom=main", &signal, unit];
            match tolerated(remote, &words) {
                Ok(()) => self.let_go.push(wake),
                Err(fault) if lost(&fault) => {}
                Err(fault) => return Err(fault),
            }
        }
        Ok(())
    }
}

/// The longest the tone plays for a run that takes `within`: that, a
/// listening's five steps and a step to stop it after.
fn played_for(within: Duration) -> Duration {
    within
        .saturating_add(tone::LISTENED_WITHIN.saturating_mul(5))
        .saturating_add(STEP)
}

/// `run tone`: the tone played in the person's session, listened to once
/// and judged by the harness, and stopped. Unmet where no person's session
/// runs.
fn toned(run: &Run) -> Result<Row, Fault> {
    let remote = &run.remote;
    let (before, version) = copied(remote, &run.program)?;
    let (status, record) = match tone::person(remote)? {
        Err(why) => (None, tone::unasked(atomos_error::said(&why))),
        Ok(person) => {
            tone::played(remote, &person, played_for(Duration::ZERO))?;
            let heard = tone::listened(remote, &person, None);
            // The tone stops however the listening went.
            let silenced = tone::silenced(remote);
            let (status, record) = heard?;
            silenced?;
            (Some(status), record)
        }
    };
    Ok(row_of(remote, before, version, status, record))
}

/// `run suspend`: the harness's cycles, the tone played in the person's
/// session throughout and listened to at each wake the harness holds for
/// it -- before the first sleep and after each -- its record the
/// harness's, each listening folded in ([`tone`]). Without a person's
/// session the cycles run alone, and the harness's record says that
/// M22.400's check was not made.
fn suspended(run: &Run) -> Result<Row, Fault> {
    let remote = &run.remote;
    let (before, version) = copied(remote, &run.program)?;
    let Ok(person) = tone::person(remote)? else {
        let (status, record) =
            unit_ran(remote, &[SUSPEND], SUSPEND, &run.numbers, run.within, None)?;
        return Ok(row_of(remote, before, version, Some(status), record));
    };
    let within = toned_within(run);
    tone::played(remote, &person, played_for(within))?;
    let mut toning = Toning {
        person: &person,
        handed: Vec::new(),
        let_go: Vec::new(),
    };
    let measured = unit_ran(
        remote,
        &[SUSPEND, "--tone"],
        SUSPEND,
        &run.numbers,
        Some(within),
        Some(&mut toning),
    );
    // The tone stops however the run went.
    let silenced = tone::silenced(remote);
    let (status, record) = measured?;
    silenced?;
    Ok(row_of(remote, before, version, Some(status), record))
}

/// How long `run suspend` with the tone may run: as asked, or what its
/// numbers size and each wake -- the one before the first sleep among
/// them -- held for as long as the harness holds one.
fn toned_within(run: &Run) -> Duration {
    let wakes = run.numbers.cycles.unwrap_or(3).saturating_add(1);
    let held = Duration::from_secs(u64::from(tone::HOLD)).saturating_mul(wakes);
    run.within
        .unwrap_or_else(|| run.numbers.within().saturating_add(held))
}

/// The harness's program asked `asked` -- a claim, or `capture` and its
/// topic -- of `remote` with `numbers`, its unit and files named for
/// `label`: the trend's row.
///
/// The program runs detached, as a transient unit of the machine's own
/// whose output and errors go to files beside the program: a claim that
/// sleeps the machine for minutes outlives any connection, so none carries
/// it. The unit is looked at with fresh connections until it ended -- within
/// `within`, or what `numbers` size -- its files read, and then the unit and
/// the files taken away.
fn asked_of(
    remote: &Remote,
    program: &Path,
    asked: &[&str],
    label: &str,
    numbers: &Numbers,
    within: Option<Duration>,
) -> Result<Row, Fault> {
    let (before, version) = copied(remote, program)?;
    let (status, record) = unit_ran(remote, asked, label, numbers, within, None)?;
    Ok(row_of(remote, before, version, Some(status), record))
}

/// The harness's program copied to `remote`: the machine's boot and image
/// before anything is asked, and the program's version.
fn copied(remote: &Remote, program: &Path) -> Result<(Identity, String), Fault> {
    let before = identity(remote, CONNECT, STEP)?;
    step(
        remote,
        CONNECT,
        &["install", "-d", "-m", "0700", DIRECTORY],
        None,
        STEP,
    )?;
    let bytes = std::fs::read(program).map_err(|source| Fault::Unread {
        path: program.to_path_buf(),
        source,
    })?;
    step(
        remote,
        CONNECT,
        &["install", "-m", "0700", "/dev/stdin", PROGRAM],
        Some(&bytes),
        COPY,
    )?;
    let version = text(&step(remote, CONNECT, &[PROGRAM, "--version"], None, STEP)?);
    Ok((before, version))
}

/// The harness asked `asked` on `remote` with `numbers` as a transient
/// unit of root's, its unit and files named for `label`, looked at until it
/// ended within `within` -- or what `numbers` size -- each look handed to
/// `toning` where the tone is listened to after each wake, whose unit may
/// then tell the service manager where it is (`NotifyAccess=main`): its
/// status and its record, the unit and its files taken away.
fn unit_ran(
    remote: &Remote,
    asked: &[&str],
    label: &str,
    numbers: &Numbers,
    within: Option<Duration>,
    toning: Option<&mut Toning<'_>>,
) -> Result<(i32, Record), Fault> {
    let unit = format!("atomos-hardware-harness-{label}");
    let standard_output = format!("{DIRECTORY}/{label}.out");
    let standard_error = format!("{DIRECTORY}/{label}.err");
    cleared(remote, &unit, [&standard_output, &standard_error])?;
    let named = format!("--unit={unit}");
    let output = format!("--property=StandardOutput=file:{standard_output}");
    let errors = format!("--property=StandardError=file:{standard_error}");
    let options = numbers.options();
    let mut words = vec![
        "systemd-run",
        "--quiet",
        named.as_str(),
        "--property=RemainAfterExit=yes",
        output.as_str(),
        errors.as_str(),
    ];
    if toning.is_some() {
        words.push("--property=NotifyAccess=main");
    }
    words.push(PROGRAM);
    words.extend(asked);
    words.extend(options.iter().map(String::as_str));
    let started = Instant::now();
    step(remote, CONNECT, &words, None, STEP)?;
    let status = match waited(
        remote,
        &unit,
        started,
        looks(label, numbers, within),
        toning,
    ) {
        Ok(status) => status,
        Err(fault) => {
            // A unit overdue is stopped where the machine still answers;
            // the fault is said either way.
            let _ = cleared(remote, &unit, [&standard_output, &standard_error]);
            return Err(fault);
        }
    };
    let said = step(
        remote,
        CONNECT,
        &["cat", "--", &standard_output],
        None,
        STEP,
    )?;
    let errors = step(remote, CONNECT, &["cat", "--", &standard_error], None, STEP)?;
    cleared(remote, &unit, [&standard_output, &standard_error])?;
    let record =
        record::read(&String::from_utf8_lossy(&said)).map_err(|source| Fault::Unrecorded {
            claim: label.to_owned(),
            status,
            errors: text(&errors),
            source,
        })?;
    Ok((status, record))
}

/// The trend's row of `record`, which the harness of `version` ended with
/// `status` -- none where no harness judged it -- on `remote` in the boot
/// and image `before`: what drew the machine's frames in that boot read
/// now.
fn row_of(
    remote: &Remote,
    before: Identity,
    version: String,
    status: Option<i32>,
    record: Record,
) -> Row {
    let renderer = renderer_of(remote, &before.boot);
    Row {
        time: now(),
        machine: remote.destination.clone(),
        boot: before.boot,
        image: before.image,
        harness: Some(version),
        status,
        renderer,
        record,
    }
}

/// `row` kept in the trend and said, its record judged by what drew the
/// machine's frames first ([`record::judged`]): the status the run ends
/// with. The harness's status is held to the verdict the harness wrote.
fn kept(row: Row, named: Option<&Path>, host: &str, output: &Output) -> u8 {
    let written = row.record.verdict;
    let row = Row {
        record: record::judged(row.record, &row.renderer),
        ..row
    };
    let path = match trend_of(named, host) {
        Ok(path) => path,
        Err(fault) => {
            output.error(&atomos_error::said(&fault));
            return fault.status();
        }
    };
    let record = &row.record;
    let outcome = match record.verdict {
        Verdict::Held | Verdict::Recorded => Outcome::Held,
        Verdict::Failed => Outcome::Failed,
        Verdict::Unmet | Verdict::Invalid => Outcome::Unchecked,
    };
    output.outcome(
        outcome,
        &format!("{} {}", record.claim, record.verdict.word()),
        &record.measured(),
    );
    for evidence in &record.evidence {
        output.note(evidence);
    }
    if let Err(source) = record::append(&path, &row) {
        let fault = Fault::Trend { path, source };
        output.error(&atomos_error::said(&fault));
        return fault.status();
    }
    output.note(&format!("kept in {}", path.display()));
    match row.status {
        Some(status) if status != i32::from(written.harness_status()) => {
            output.error(&format!(
                "the harness ended with status {status}, which a record {} does not end with",
                written.word()
            ));
            1
        }
        _ => record.verdict.status(),
    }
}

/// `run` asked: its status.
fn ran(run: &Run, output: &Output) -> u8 {
    match asked(run) {
        Ok(row) => kept(row, run.trend.as_deref(), run.remote.host(), output),
        Err(fault) => {
            output.error(&atomos_error::said(&fault));
            fault.status()
        }
    }
}

/// The reboot's record -- `rollback`'s where it rolled back -- of
/// `verdict`, its time where it came back, and why.
fn rebooted_record(
    reboot: &Reboot,
    verdict: Verdict,
    back: Option<Duration>,
    evidence: Vec<String>,
) -> Record {
    Record {
        claim: if reboot.rollback.is_some() {
            ROLLBACK
        } else {
            "reboot"
        }
        .to_owned(),
        requirements: if reboot.rollback.is_some() {
            ROLLBACK_REQUIREMENTS.map(str::to_owned).to_vec()
        } else {
            REBOOT_REQUIREMENTS.map(str::to_owned).to_vec()
        },
        verdict,
        measures: back
            .map(|back| Measure {
                name: "reboot-to-ssh".to_owned(),
                value: i64::try_from(back.as_millis()).unwrap_or(i64::MAX),
                unit: Unit::Milliseconds,
            })
            .into_iter()
            .collect(),
        evidence,
    }
}

/// The harness's `claim` asked of the machine of `reboot` with `program`:
/// its record.
fn harnessed(reboot: &Reboot, program: &Path, claim: &'static str) -> Result<Record, Fault> {
    asked(&Run {
        remote: reboot.remote.clone(),
        program: program.to_path_buf(),
        trend: None,
        claim,
        numbers: Numbers::default(),
        within: Some(STEP),
    })
    .map(|row| row.record)
}

/// `verdict` and the trial's judgement `judged` together: failed where
/// either failed, invalid where the judgement is, else held.
const fn joined(verdict: Verdict, judged: Verdict) -> Verdict {
    match (verdict, judged) {
        (Verdict::Failed, _) | (_, Verdict::Failed | Verdict::Unmet) => Verdict::Failed,
        (_, Verdict::Invalid) => Verdict::Invalid,
        _ => verdict,
    }
}

/// The machine of `reboot` waited for until it answers in another boot
/// than `before`, within its time: its identity then.
fn returned(reboot: &Reboot, before: &Identity, started: Instant) -> Result<Identity, Fault> {
    loop {
        match identity(&reboot.remote, LOOK, LOOK_WITHIN) {
            Ok(after) if after.boot != before.boot => return Ok(after),
            Ok(_) => {}
            Err(fault) if lost(&fault) => {}
            Err(fault) => return Err(fault),
        }
        if started.elapsed() >= reboot.within {
            return Err(Fault::Unreachable {
                machine: reboot.remote.destination.clone(),
                said: format!(
                    "it did not come back in another boot within {} s",
                    reboot.within.as_secs()
                ),
            });
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "a product's pacing: a rebooting machine says nothing to the host when it is back, so a connection is tried again every POLL until the reboot's bound"
        )]
        std::thread::sleep(POLL);
    }
}

/// The files `kept` written back to the machine of `reboot`, systemd told,
/// and the unit each drop-in among them belongs to restarted.
fn restored(reboot: &Reboot, kept: &[(String, Vec<u8>)]) -> Result<Vec<String>, Fault> {
    let remote = &reboot.remote;
    let mut evidence = Vec::new();
    for (path, contents) in kept {
        step(
            remote,
            CONNECT,
            &["install", "-D", "-m", "0644", "/dev/stdin", path],
            Some(contents),
            STEP,
        )?;
        evidence.push(format!("{path} written back"));
    }
    if kept.is_empty() {
        return Ok(evidence);
    }
    step(remote, CONNECT, &["systemctl", "daemon-reload"], None, STEP)?;
    let mut units: Vec<&str> = kept
        .iter()
        .filter_map(|(path, _)| remote::unit_of(path))
        .collect();
    units.sort_unstable();
    units.dedup();
    for unit in units {
        step(remote, CONNECT, &["systemctl", "restart", unit], None, STEP)?;
        evidence.push(format!("{unit} restarted"));
    }
    Ok(evidence)
}

/// The rollback of `reboot` stopped by `fault` before the restart, the
/// trial perhaps armed: the harness's `program` asked to judge it, which
/// takes it away, so that no later restart starts it unasked. Invalid,
/// to be made again, with what became of the trial.
fn withdrawn(reboot: &Reboot, program: &Path, fault: &Fault) -> Record {
    let mut evidence = vec![format!(
        "the rollback stopped before the restart: {}",
        atomos_error::said(fault)
    )];
    match harnessed(reboot, program, ROLLBACK) {
        Ok(judged) => {
            let verdict = judged.verdict;
            evidence.push(format!(
                "the trial judged, {}, which takes away every trial it finds:",
                verdict.word()
            ));
            evidence.extend(judged.evidence);
            if verdict == Verdict::Invalid {
                evidence.push(
                    "the trial's entry may still be on the machine's ESP \
                     (loader/entries/atomos-rollback-trial+*.conf): `run rollback` judges it \
                     and takes it away"
                        .to_owned(),
                );
            }
        }
        Err(again) => evidence.push(format!(
            "the trial's entry may still be on the machine's ESP \
             (loader/entries/atomos-rollback-trial+*.conf): `run rollback` judges it and \
             takes it away once the machine is reached: {}",
            atomos_error::said(&again)
        )),
    }
    rebooted_record(reboot, Verdict::Invalid, None, evidence)
}

/// `reboot` made: the trend's row, or why the machine could not be asked
/// before it. With `--rollback`, the harness arms the trial first -- a
/// trial it does not arm is the record, and nothing restarts -- and judges
/// it once the machine is back; a fault between the two takes the trial
/// away again.
fn rebooting(reboot: &Reboot) -> Result<Row, Fault> {
    let remote = &reboot.remote;
    let before = identity(remote, CONNECT, STEP)?;
    let mut kept = Vec::new();
    for path in &reboot.restore {
        kept.push((
            path.clone(),
            step(remote, CONNECT, &["cat", path], None, STEP)?,
        ));
    }
    let row = |record: Record, boot: String, image: Option<String>| Row {
        time: now(),
        machine: remote.destination.clone(),
        renderer: renderer_of(remote, &boot),
        boot,
        image,
        harness: None,
        status: None,
        record,
    };
    let mut evidence = Vec::new();
    if let Some(program) = &reboot.rollback {
        let armed = match harnessed(reboot, program, TRIAL) {
            Ok(armed) => armed,
            Err(fault) => {
                let record = withdrawn(reboot, program, &fault);
                return Ok(row(record, before.boot, before.image));
            }
        };
        if armed.verdict != Verdict::Held {
            let mut record = rebooted_record(
                reboot,
                armed.verdict,
                None,
                vec!["nothing restarted".to_owned()],
            );
            record.evidence.extend(armed.evidence);
            return Ok(row(record, before.boot, before.image));
        }
        evidence.extend(armed.evidence);
    }
    let (word, did) = if reboot.rollback.is_some() {
        ("rollback", "asked to roll back")
    } else {
        ("reboot", "asked to reboot")
    };
    let reason = format!("{word}: {}", reboot.reason);
    if let Err(fault) = step(
        remote,
        CONNECT,
        &["logger", "-t", PACKAGE, "--", &reason],
        None,
        STEP,
    ) {
        return match &reboot.rollback {
            Some(program) => Ok(row(
                withdrawn(reboot, program, &fault),
                before.boot,
                before.image,
            )),
            None => Err(fault),
        };
    }
    let started = Instant::now();
    // The connection ends with the machine, which ssh says as it pleases;
    // whether it went is what the next boot's identity says.
    let _ = remote.ssh(CONNECT, &["systemctl", "reboot"]).output(STEP);
    evidence.push(format!("{did}: {}", reboot.reason));
    let after = match returned(reboot, &before, started) {
        Ok(after) => after,
        Err(fault) => {
            let record = not_back(reboot, &before, &kept, &fault, evidence);
            return Ok(row(record, before.boot, before.image));
        }
    };
    let back = started.elapsed();
    evidence.push(format!(
        "back in boot {} after {} ms, with the host key it is known by",
        after.boot,
        back.as_millis()
    ));
    let (verdict, judged_measures) = came_back(reboot, (&before, &after), &kept, &mut evidence);
    let mut record = rebooted_record(reboot, verdict, Some(back), evidence);
    record.measures.extend(judged_measures);
    Ok(row(record, after.boot, after.image))
}

/// The machine of `reboot` not back in another boot within its time, as
/// `fault` says, `evidence` told so far: failed, with what was not written
/// back and the trial perhaps left. Where it still answers in the boot it
/// went down from, `before`, the restart never happened, and a rollback's
/// trial is taken away as before a restart.
fn not_back(
    reboot: &Reboot,
    before: &Identity,
    kept: &[(String, Vec<u8>)],
    fault: &Fault,
    mut evidence: Vec<String>,
) -> Record {
    if let Some(program) = &reboot.rollback
        && identity(&reboot.remote, CONNECT, STEP).is_ok_and(|now| now.boot == before.boot)
    {
        let mut record = withdrawn(reboot, program, fault);
        evidence.append(&mut record.evidence);
        record.evidence = evidence;
        return record;
    }
    evidence.push(atomos_error::said(fault));
    if !kept.is_empty() {
        let paths: Vec<&str> = kept.iter().map(|(path, _)| path.as_str()).collect();
        evidence.push(format!(
            "not written back, as the machine was asked nothing more: {}",
            paths.join(", ")
        ));
    }
    if reboot.rollback.is_some() {
        evidence.push(
            "the trial's entry may still be on the machine's ESP \
             (loader/entries/atomos-rollback-trial+*.conf): `run rollback` judges it \
             and takes it away once the machine is reached"
                .to_owned(),
        );
    }
    rebooted_record(reboot, Verdict::Failed, None, evidence)
}

/// The machine of `reboot` back, `before` and `after` its restart: the
/// image held the same, the files `kept` written back, and with
/// `--rollback` the trial judged -- the verdict and the judgement's
/// measures, `evidence` told why.
fn came_back(
    reboot: &Reboot,
    (before, after): (&Identity, &Identity),
    kept: &[(String, Vec<u8>)],
    evidence: &mut Vec<String>,
) -> (Verdict, Vec<Measure>) {
    let mut verdict = match (&before.image, &after.image) {
        (Some(went), Some(came)) if went == came => Verdict::Held,
        (Some(went), Some(came)) => {
            evidence.push(format!("it came back with image {came}, not {went}"));
            Verdict::Failed
        }
        _ => {
            evidence.push(format!(
                "the image is not proven the same: a boot named no verity root hash \
                 (before {:?}, after {:?})",
                before.image, after.image
            ));
            Verdict::Failed
        }
    };
    match restored(reboot, kept) {
        Ok(written) => evidence.extend(written),
        Err(fault) => {
            evidence.push(format!(
                "the runtime files were not restored: {}",
                atomos_error::said(&fault)
            ));
            verdict = Verdict::Failed;
        }
    }
    let mut judged_measures = Vec::new();
    if let Some(program) = &reboot.rollback {
        match harnessed(reboot, program, ROLLBACK) {
            Ok(judged) => {
                verdict = joined(verdict, judged.verdict);
                evidence.extend(judged.evidence);
                judged_measures = judged.measures;
            }
            Err(fault) => {
                verdict = Verdict::Failed;
                evidence.push(format!(
                    "the trial was not judged, and its entry may still be on the machine's ESP (`run rollback` judges it and takes it away): {}",
                    atomos_error::said(&fault)
                ));
            }
        }
    }
    (verdict, judged_measures)
}

/// `reboot` made: its status.
fn rebooted(reboot: &Reboot, output: &Output) -> u8 {
    match rebooting(reboot) {
        Ok(row) => kept(row, reboot.trend.as_deref(), reboot.remote.host(), output),
        Err(fault) => {
            output.error(&atomos_error::said(&fault));
            fault.status()
        }
    }
}

/// `cargo xtask hardware`, given the words after `hardware`: its status.
pub fn main(arguments: &[String]) -> ExitCode {
    let output = Output::new(false);
    ExitCode::from(match read(arguments) {
        Ok(Task::Help) => {
            atomos_output::answer(USAGE);
            0
        }
        Ok(Task::Run(run)) => ran(&run, &output),
        Ok(Task::Reboot(reboot)) => rebooted(&reboot, &output),
        Ok(Task::Capture(capture)) => capture::made(&capture, &output),
        Ok(Task::Compare(comparison)) => compare::made(&comparison, &output),
        Err(error) => {
            output.error(&atomos_error::said(&error));
            output.relayed(USAGE);
            USAGE_STATUS
        }
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::Duration;

    use proptest::prelude::*;

    use super::remote::Remote;
    use super::{CLAIMS, Error, Fault, Numbers, Reboot, Run, Task, read};

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    fn laptop() -> Remote {
        Remote {
            destination: "root@192.0.2.7".to_owned(),
            known_hosts: None,
        }
    }

    #[test]
    fn help_is_asked_three_ways_and_takes_nothing_after_it() {
        for asked in ["help", "--help", "-h"] {
            assert_eq!(read(&words(asked)), Ok(Task::Help));
        }
        assert_eq!(
            read(&words("help run")),
            Err(Error::Word {
                command: "help",
                word: "run".to_owned()
            })
        );
        assert_eq!(read(&[]), Err(Error::NoCommand));
        assert_eq!(
            read(&words("rollback")),
            Err(Error::Command("rollback".to_owned()))
        );
    }

    #[test]
    fn a_run_names_its_machine_and_one_claim_with_its_numbers() {
        assert_eq!(
            read(&words(
                "run suspend --machine root@192.0.2.7 --cycles 5 --seconds 20 --samples 7 \
                 --known-hosts /k --program /p --trend /t --within 90"
            )),
            Ok(Task::Run(Run {
                remote: Remote {
                    destination: "root@192.0.2.7".to_owned(),
                    known_hosts: Some(PathBuf::from("/k")),
                },
                program: PathBuf::from("/p"),
                trend: Some(PathBuf::from("/t")),
                claim: "suspend",
                numbers: Numbers {
                    cycles: Some(5),
                    seconds: Some(20),
                    samples: Some(7),
                },
                within: Some(Duration::from_secs(90)),
            }))
        );
        for claim in CLAIMS {
            let read_back = read(&words(&format!(
                "run --machine laptop --program /p {claim}"
            )));
            assert!(
                matches!(read_back, Ok(Task::Run(Run { claim: read, .. })) if read == claim),
                "{claim}"
            );
        }
    }

    #[test]
    fn a_run_that_does_not_read_is_said_why() {
        let refused = |line: &str| read(&words(line)).expect_err(line);
        assert_eq!(
            refused("run camera"),
            Error::Missing {
                command: "run",
                what: "--machine"
            }
        );
        assert_eq!(
            refused("run --machine laptop camera"),
            Error::Missing {
                command: "run",
                what: "--program, the harness's program built on a build machine"
            }
        );
        assert_eq!(
            refused("run --machine laptop --program /p"),
            Error::Missing {
                command: "run",
                what: "a claim"
            }
        );
        assert_eq!(
            refused("run --machine laptop hibernate"),
            Error::Claim("hibernate".to_owned())
        );
        assert_eq!(
            refused("run --machine laptop camera gpu"),
            Error::Word {
                command: "run",
                word: "gpu".to_owned()
            }
        );
        assert_eq!(
            refused("run --machine laptop camera --verbose"),
            Error::Word {
                command: "run",
                word: "--verbose".to_owned()
            }
        );
        assert_eq!(
            refused("run --machine laptop --machine other camera"),
            Error::Word {
                command: "run",
                word: "--machine".to_owned()
            }
        );
        assert_eq!(
            refused("run --machine"),
            Error::NoValue("--machine".to_owned())
        );
        assert_eq!(
            refused("run --machine laptop camera --cycles 0"),
            Error::Number {
                option: "--cycles".to_owned(),
                most: 10_000,
                value: "0".to_owned()
            }
        );
        assert_eq!(
            refused("run --machine laptop camera --seconds 2 --seconds 3"),
            Error::Word {
                command: "run",
                word: "--seconds".to_owned()
            }
        );
        for wrong in ["-oProxyCommand=x", "root@", "a/b", "root@..", "."] {
            assert_eq!(
                read(&["run".to_owned(), "--machine".to_owned(), wrong.to_owned()]),
                Err(Error::Machine(wrong.to_owned())),
                "{wrong}"
            );
        }
        assert_eq!(
            refused("run --machine laptop camera --samples x").to_string(),
            "--samples takes a whole number from 1 to 100000, not x"
        );
        // The tone listens once: no number sizes it.
        for option in ["--cycles", "--seconds", "--samples", "--within"] {
            assert_eq!(
                refused(&format!(
                    "run --machine laptop --program h tone {option} 20"
                )),
                Error::Toned(option)
            );
        }
        assert_eq!(
            Error::Toned("--within").to_string(),
            "run tone takes no --within: it listens once, sized by nothing"
        );
        assert!(read(&words("run --machine laptop --program h tone")).is_ok());
    }

    /// The harness's own bounds and the suspend claim's least sleep,
    /// refused before a machine is asked: a number the program would refuse
    /// is a usage error here, not a run that fails on the machine.
    #[test]
    fn a_run_is_held_to_the_harness_s_bounds_before_a_machine_is_asked() {
        let refused = |line: &str| read(&words(line)).expect_err(line);
        for (option, most) in [
            ("--cycles", 10_000),
            ("--seconds", 86_400),
            ("--samples", 100_000),
            ("--within", 604_800),
        ] {
            let over = most + 1;
            assert_eq!(
                refused(&format!("run --machine laptop camera {option} {over}")),
                Error::Number {
                    option: option.to_owned(),
                    most,
                    value: over.to_string()
                }
            );
            assert!(
                read(&words(&format!(
                    "run --machine laptop --program /p camera {option} {most}"
                )))
                .is_ok()
            );
        }
        assert_eq!(
            refused("run --machine laptop --program /p suspend --seconds 9"),
            Error::Short(9)
        );
        assert_eq!(
            Error::Short(2).to_string(),
            "suspend takes --seconds of at least 10, not 2: an alarm that fires before the sleep is entered leaves the machine asleep with nothing to wake it"
        );
        assert!(
            read(&words(
                "run --machine laptop --program /p suspend --seconds 10"
            ))
            .is_ok()
        );
        assert!(read(&words("run --machine laptop --program /p lid --seconds 2")).is_ok());
    }

    #[test]
    fn a_reboot_names_its_machine_and_why_and_what_it_restores() {
        let mut line = words(
            "reboot --machine root@192.0.2.7 --within 90 --trend /t --known-hosts /k \
             --restore /run/a.conf --restore /run/b.conf --reason",
        );
        line.push("the GPU's hand fix, a second time".to_owned());
        assert_eq!(
            read(&line),
            Ok(Task::Reboot(Reboot {
                remote: Remote {
                    destination: "root@192.0.2.7".to_owned(),
                    known_hosts: Some(PathBuf::from("/k")),
                },
                reason: "the GPU's hand fix, a second time".to_owned(),
                trend: Some(PathBuf::from("/t")),
                within: Duration::from_secs(90),
                restore: vec!["/run/a.conf".to_owned(), "/run/b.conf".to_owned()],
                rollback: None,
            }))
        );
        let plain = read(&words("reboot --machine laptop --reason test")).expect("read");
        assert!(
            matches!(plain, Task::Reboot(Reboot { within, .. }) if within == Duration::from_mins(10))
        );
    }

    #[test]
    fn a_reboot_that_does_not_read_is_said_why() {
        let refused = |line: &str| read(&words(line)).expect_err(line);
        assert_eq!(
            refused("reboot --machine laptop"),
            Error::Missing {
                command: "reboot",
                what: "--reason, a reason that is not blank"
            }
        );
        assert_eq!(
            read(&["reboot", "--machine", "laptop", "--reason", " "].map(str::to_owned)),
            Err(Error::Missing {
                command: "reboot",
                what: "--reason, a reason that is not blank"
            })
        );
        assert_eq!(
            refused("reboot --reason test"),
            Error::Missing {
                command: "reboot",
                what: "--machine"
            }
        );
        assert_eq!(
            refused("reboot --machine laptop --reason a camera"),
            Error::Word {
                command: "reboot",
                word: "camera".to_owned()
            }
        );
        assert_eq!(
            refused("reboot --machine laptop --reason a --reason b"),
            Error::Word {
                command: "reboot",
                word: "--reason".to_owned()
            }
        );
        assert_eq!(
            refused("reboot --machine a --machine b --reason a"),
            Error::Word {
                command: "reboot",
                word: "--machine".to_owned()
            }
        );
        assert_eq!(
            refused("reboot --machine a --known-hosts /k --known-hosts /l --reason a"),
            Error::Word {
                command: "reboot",
                word: "--known-hosts".to_owned()
            }
        );
        assert_eq!(
            refused("reboot --machine a --trend /t --trend /u --reason a"),
            Error::Word {
                command: "reboot",
                word: "--trend".to_owned()
            }
        );
        assert_eq!(
            refused("run --machine a --trend /t --trend /u camera"),
            Error::Word {
                command: "run",
                word: "--trend".to_owned()
            }
        );
        assert_eq!(
            refused("run --machine a --program /t --program /u camera"),
            Error::Word {
                command: "run",
                word: "--program".to_owned()
            }
        );
        assert_eq!(
            refused("run --machine a --known-hosts /t --known-hosts /u camera"),
            Error::Word {
                command: "run",
                word: "--known-hosts".to_owned()
            }
        );
    }

    /// The controller's bounds are the harness program's own, as the
    /// harness keeps them in its `data/bounds`.
    #[test]
    fn the_bounds_are_the_harness_program_s() {
        let written = include_str!("../../../atomos-hardware-harness/data/bounds");
        let bound = |name: &str| {
            written
                .lines()
                .filter(|line| !line.starts_with('#'))
                .find_map(|line| line.strip_prefix(name)?.strip_prefix('\t'))
                .and_then(|value| value.parse::<u32>().ok())
        };
        assert_eq!(bound("most-cycles"), Some(super::MOST_CYCLES));
        assert_eq!(bound("most-seconds"), Some(super::MOST_SECONDS));
        assert_eq!(bound("most-samples"), Some(super::MOST_SAMPLES));
        assert_eq!(bound("least-sleep"), Some(super::LEAST_SLEEP));
        assert_eq!(bound("idle-seconds"), Some(super::IDLE_SECONDS));
        assert_eq!(bound("idle-blanking"), Some(super::IDLE_BLANKING));
        assert_eq!(bound("idle-settling"), Some(super::IDLE_SETTLING));
    }

    /// Technique: equivalence classes. Oracle: measurement 0337 -- no look
    /// at a resting machine while it rests, and its time its longest wait
    /// for blanking with its rest.
    #[test]
    fn a_resting_claim_is_looked_at_after_its_rest_and_once_a_minute() {
        use super::{
            IDLE_BLANKING, IDLE_SECONDS, IDLE_SETTLING, Looks, POLL, RESTING_GRACE, RESTING_POLL,
            looks,
        };
        let seconds = |count: u32| Duration::from_secs(u64::from(count));
        let lit = seconds(IDLE_SECONDS + IDLE_SETTLING) + RESTING_POLL;
        assert_eq!(
            looks("idle-lit", &Numbers::default(), None),
            Looks {
                quiet: lit,
                every: RESTING_POLL,
                within: lit + RESTING_GRACE,
            }
        );
        // A blanked run waits for blanking first: no look before the
        // longest wait and its rest have passed.
        let blanked = lit + seconds(IDLE_BLANKING);
        assert_eq!(
            looks("idle-blanked", &Numbers::default(), None).quiet,
            blanked
        );
        let short = Numbers {
            seconds: Some(1),
            ..Numbers::default()
        };
        let given = RESTING_GRACE;
        assert_eq!(
            looks("idle-lit", &short, Some(given)),
            Looks {
                quiet: seconds(1 + IDLE_SETTLING) + RESTING_POLL,
                every: RESTING_POLL,
                within: given,
            }
        );
        assert_eq!(
            looks("power", &short, None),
            Looks {
                quiet: Duration::ZERO,
                every: POLL,
                within: short.within(),
            }
        );
    }

    #[test]
    fn compare_is_read_and_made_through_the_command() {
        assert_eq!(
            read(&words("compare --reference g.jsonl --candidate a.jsonl")),
            Ok(Task::Compare(super::compare::Comparison {
                reference: PathBuf::from("g.jsonl"),
                candidate: PathBuf::from("a.jsonl"),
                again: None,
            }))
        );
        let directory = tempfile::tempdir().expect("a directory");
        let missing = directory.path().join("none.jsonl");
        let line = format!(
            "compare --reference {} --candidate {}",
            missing.display(),
            missing.display()
        );
        assert_eq!(
            format!("{:?}", super::main(&words(&line))),
            format!("{:?}", std::process::ExitCode::from(super::compare::UNREAD))
        );
    }

    #[test]
    fn a_rollback_names_the_program_that_arms_and_judges_its_trial() {
        let read_back = read(&words(
            "reboot --machine laptop --reason trial --rollback --program /p",
        ))
        .expect("read");
        assert!(matches!(
            read_back,
            Task::Reboot(Reboot { rollback: Some(ref program), within, .. })
                if *program == std::path::Path::new("/p") && within == Duration::from_mins(15)
        ));
        let refused = |line: &str| read(&words(line)).expect_err(line);
        assert_eq!(
            refused("reboot --machine laptop --reason trial --rollback"),
            Error::Missing {
                command: "reboot",
                what: "--program with --rollback, the harness's program built on a build machine"
            }
        );
        assert_eq!(
            refused("reboot --machine laptop --reason trial --program /p"),
            Error::Word {
                command: "reboot",
                word: "--program without --rollback".to_owned()
            }
        );
        assert_eq!(
            refused("reboot --machine laptop --reason trial --rollback --rollback --program /p"),
            Error::Word {
                command: "reboot",
                word: "--rollback".to_owned()
            }
        );
    }

    #[test]
    fn a_rollback_holds_only_where_the_machine_came_back_and_its_trial_was_judged_held() {
        use super::joined;
        use super::record::Verdict;
        assert_eq!(joined(Verdict::Held, Verdict::Held), Verdict::Held);
        assert_eq!(joined(Verdict::Failed, Verdict::Held), Verdict::Failed);
        assert_eq!(joined(Verdict::Held, Verdict::Failed), Verdict::Failed);
        assert_eq!(joined(Verdict::Held, Verdict::Unmet), Verdict::Failed);
        assert_eq!(joined(Verdict::Held, Verdict::Invalid), Verdict::Invalid);
        assert_eq!(joined(Verdict::Failed, Verdict::Invalid), Verdict::Failed);
    }

    #[test]
    fn only_a_runtime_file_is_restored() {
        for wrong in [
            "run/a.conf",
            "/boot/efi/EFI/a.efi",
            "/run/",
            "/run/../etc/a",
            "/run/a/../../b",
        ] {
            assert_eq!(
                read(
                    &[
                        "reboot",
                        "--machine",
                        "laptop",
                        "--reason",
                        "a",
                        "--restore",
                        wrong
                    ]
                    .map(str::to_owned)
                ),
                Err(Error::Restore(wrong.to_owned())),
                "{wrong}"
            );
        }
        assert_eq!(
            Error::Restore("/etc/a".to_owned()).to_string(),
            "\"/etc/a\" is no file to restore: a runtime file under /run/, without .. or a line end"
        );
    }

    #[test]
    fn a_claim_s_numbers_go_on_as_the_harness_s_options_and_size_its_time() {
        let numbers = Numbers {
            cycles: Some(200),
            seconds: Some(15),
            samples: None,
        };
        assert_eq!(numbers.options(), ["--cycles", "200", "--seconds", "15"]);
        assert_eq!(numbers.within(), Duration::from_mins(10 + 200 * 75 / 60));
        assert_eq!(Numbers::default().options(), Vec::<String>::new());
        // Three cycles of sixty seconds where none are named: the suspend
        // claim's own default.
        assert_eq!(Numbers::default().within(), Duration::from_mins(16));
        let sampled = Numbers {
            samples: Some(100),
            ..Numbers::default()
        };
        assert_eq!(sampled.within(), Duration::from_secs(1160));
        // `run suspend --seconds 600`: three cycles of ten minutes and more.
        let long = Numbers {
            seconds: Some(600),
            ..Numbers::default()
        };
        assert_eq!(long.within(), Duration::from_mins(43));
        let most = Numbers {
            cycles: Some(u32::MAX),
            seconds: Some(u32::MAX),
            samples: Some(u32::MAX),
        };
        assert_eq!(most.within(), Duration::from_secs(u64::MAX));
    }

    #[test]
    fn only_an_unreachable_machine_is_run_again() {
        let unreachable = Fault::Unreachable {
            machine: laptop().destination,
            said: "Connection timed out".to_owned(),
        };
        assert_eq!(unreachable.status(), 75);
        assert_eq!(Fault::Homeless.status(), 1);
        assert_eq!(
            unreachable.to_string(),
            "root@192.0.2.7 could not be reached: Connection timed out"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_run_read_from_any_words_names_a_claim_the_harness_asks(
            line in proptest::collection::vec("[a-z0-9@./-]{0,14}", 0..8)
        ) {
            if let Ok(Task::Run(run)) = read(&line) {
                prop_assert!(CLAIMS.contains(&run.claim));
                prop_assert!(!run.remote.destination.starts_with('-'));
            }
        }
    }
}
