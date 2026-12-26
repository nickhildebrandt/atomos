// SPDX-License-Identifier: Apache-2.0

//! The program's command line: the claim asked, and the few numbers a claim
//! takes (decision 0263).
//!
//! `atomos-hardware-harness <claim> [--cycles <n>] [--seconds <n>]
//! [--samples <n>] [--root <directory>]`, `suspend` with `--tone` besides,
//! or `capture <topic>` in place of
//! the claim (decision 0263's capture, [`crate::capture`]) -- `capture
//! frames` alone with `--samples` and `--cycles`, the numbers of the claims
//! it runs -- or `tone --sink <name> --volume <words>`, the tone the
//! controller listened to judged ([`crate::claims::tone`]), its monitor's
//! samples on standard input, or `tone --unheard <why>` where the controller
//! had nothing to listen to; `tone --wake <n>` besides hands the record over
//! to the `suspend --tone` that holds wake `n`
//! ([`crate::claims::tone::handed`]): the claim's record is said to the journal and written to
//! standard output as one JSON line, and the program ends with the
//! record's status ([`crate::record::status`]), or 2 where the command
//! line does not read. `--root` asks the machine whose files are under the
//! directory -- a machine's tree mounted elsewhere, or one a test lays out
//! -- in place of the one the program runs on. `cargo xtask hardware`
//! copies the program to the machine under test and starts it there, one
//! claim a run; a person may start it the same way.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use crate::capture::{self, Topic};
use crate::journal;
use crate::record::{self, Record};

/// A wrong command line's status, as the fluidity harness has it.
pub const WRONG: u8 = 2;

/// The most sleep cycles a run takes: fifty times the roadmap's 200, so
/// that a soak fits and a typing error does not hold a machine for weeks.
pub const MOST_CYCLES: u32 = 10_000;

/// The longest a claim measures, in seconds: a day.
pub const MOST_SECONDS: u32 = 86_400;

/// The shortest sleep `suspend` takes, in seconds. Its alarm is armed a
/// second after the RTC's tick, and the machine enters the sleep after it:
/// up to 2 s on the laptop, 0.87 s of that the file systems' sync
/// (measurement 0184). An alarm that fires before the sleep is entered is
/// cleared by the suspend and leaves the machine asleep with nothing to
/// wake it, so the sleep is five times the longest entry measured.
pub const LEAST_SLEEP: u32 = 10;

/// The most inputs a run injects: each a recorded phase of eight bytes, so
/// that a run's memory stays under a mebibyte.
pub const MOST_SAMPLES: u32 = 100_000;

/// A claim the program asks the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Claim {
    /// The machine sleeps in s2idle, reaches its deepest hardware state and
    /// wakes again.
    Suspend,
    /// What the machine draws at idle.
    Power,
    /// How hot the machine runs under load, and whether it throttles.
    Thermal,
    /// The session's compositor draws on the GPU.
    Gpu,
    /// The session's compositor's renderer is a GPU's, on its render node,
    /// and Mesa keeps no shader cache for it.
    Renderer,
    /// A pointer's motion reaches the screen within its budget.
    PointerLatency,
    /// A touchpad's motion reaches the screen within its budget.
    TouchpadLatency,
    /// The overview opens at the display rate.
    Overview,
    /// The window switcher's popup fades out at the display rate.
    WindowSwitcher,
    /// Closing the lid sleeps the machine, and opening it wakes it.
    Lid,
    /// The machine's camera is there and bound to its driver.
    Camera,
    /// The machine's sound card plays and records.
    Sound,
    /// The machine's Wi-Fi is associated by SAE.
    Wifi,
    /// A version that cannot start put on trial through the machine's
    /// boot counting: the first half of `reboot --rollback`.
    RollbackTrial,
    /// The trial started once and the machine fell back to the version it
    /// ran: the second half, after the restart.
    Rollback,
    /// What the desktop spends at rest with its display lit.
    IdleLit,
    /// What the desktop spends at rest after it blanked its display.
    IdleBlanked,
    /// The idle desktop's attack surface, counted.
    AttackSurface,
}

impl Claim {
    /// Every claim, in the order `list` says them.
    pub const ALL: [Self; 18] = [
        Self::Suspend,
        Self::Power,
        Self::Thermal,
        Self::Gpu,
        Self::Renderer,
        Self::PointerLatency,
        Self::TouchpadLatency,
        Self::Overview,
        Self::WindowSwitcher,
        Self::Lid,
        Self::Camera,
        Self::Sound,
        Self::Wifi,
        Self::RollbackTrial,
        Self::Rollback,
        Self::IdleLit,
        Self::IdleBlanked,
        Self::AttackSurface,
    ];

    /// The word the claim is asked by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Suspend => "suspend",
            Self::Power => "power",
            Self::Thermal => "thermal",
            Self::Gpu => "gpu",
            Self::Renderer => "renderer",
            Self::PointerLatency => "pointer-latency",
            Self::TouchpadLatency => "touchpad-latency",
            Self::Overview => "overview",
            Self::WindowSwitcher => "window-switcher",
            Self::Lid => "lid",
            Self::Camera => "camera",
            Self::Sound => "sound",
            Self::Wifi => "wifi",
            Self::RollbackTrial => "rollback-trial",
            Self::Rollback => "rollback",
            Self::IdleLit => "idle-lit",
            Self::IdleBlanked => "idle-blanked",
            Self::AttackSurface => "attack-surface",
        }
    }
}

impl Claim {
    /// The measures a trend of the claim is drawn by, the first the record
    /// holds of them put first ([`crate::record::Record::led_by`]): its
    /// bounded number -- the slowest resume, the 95th percentile, the
    /// hottest zone, the frames dropped -- never a count of what was done.
    #[must_use]
    pub const fn headline(self) -> &'static [&'static str] {
        match self {
            Self::Suspend => &["resume-max"],
            Self::Power | Self::IdleLit | Self::IdleBlanked => &["package-power"],
            Self::Thermal => &["hottest"],
            Self::Gpu => &["render-engine-grown", "render-cycles-grown"],
            Self::Renderer => &["shader-cache-lines"],
            Self::PointerLatency | Self::TouchpadLatency => &["latency-p95"],
            Self::Overview | Self::WindowSwitcher => &["dropped"],
            Self::Lid => &["resume"],
            Self::Camera => &["capture-nodes"],
            Self::Sound | Self::RollbackTrial => &[],
            Self::Wifi => &["associated-by-sae"],
            Self::Rollback => &["tries-done"],
            Self::AttackSurface => &["person-processes"],
        }
    }
}

/// A word that names no claim.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("no claim is called {0:?}")]
pub struct Unknown(String);

impl FromStr for Claim {
    type Err = Unknown;

    fn from_str(word: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|claim| claim.word() == word)
            .ok_or_else(|| Unknown(word.to_owned()))
    }
}

/// The numbers a run was given; each claim takes its own default for one
/// it was not.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Settings {
    /// How many times to repeat what the claim does: sleep cycles.
    pub cycles: Option<u32>,
    /// How long to measure, in seconds: a sleep, an idle or a load.
    pub seconds: Option<u32>,
    /// How many samples to take: injected inputs, or an animation's runs.
    pub samples: Option<u32>,
    /// `suspend`'s `--tone`: each wake held until the controller has
    /// checked the tone in the person's session
    /// ([`crate::hold::Hold`]).
    pub tone: bool,
}

/// What the command line asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// A claim, with its numbers, of the machine under `root` -- `/` where
    /// none is given.
    Claim {
        /// The claim.
        claim: Claim,
        /// Its numbers.
        settings: Settings,
        /// The root the machine's files are under, where one was given.
        root: Option<PathBuf>,
    },
    /// A capture of `topic`, with its numbers, of the machine under
    /// `root` -- `/` where none is given.
    Capture {
        /// What it captures.
        topic: Topic,
        /// Its numbers.
        settings: Settings,
        /// The root the machine's files are under, where one was given.
        root: Option<PathBuf>,
    },
    /// The tone the controller listened to, judged on the machine under
    /// `root` -- `/` where none is given ([`crate::claims::tone`]).
    Tone {
        /// What the controller found to judge.
        listening: Listening,
        /// The wake of a `suspend --tone` the record is handed over to --
        /// 0 before the first sleep -- where it is one's
        /// ([`crate::claims::tone::handed`]).
        wake: Option<u32>,
        /// The root the machine's files are under, where one was given.
        root: Option<PathBuf>,
    },
    /// The claims and the captures, a line each.
    List,
}

/// What the controller found to judge of the tone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Listening {
    /// The default sink's monitor was recorded: the sink's name and what
    /// `wpctl get-volume` said of it; the samples come on standard input.
    Recorded {
        /// The default sink, by its name.
        sink: String,
        /// What `wpctl get-volume` said of it.
        volume: String,
    },
    /// Nothing was there to record, and why: the player did not run, the
    /// session has no default sink, the recording overran its bound.
    Unheard(String),
}

/// Why a command line does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// No claim was named.
    #[error("the command line names no claim (atomos-hardware-harness list says them)")]
    Nothing,
    /// The claim is unknown.
    #[error(transparent)]
    Unknown(#[from] Unknown),
    /// `capture` was given no topic.
    #[error("capture names no topic (firmware, display, frames, input or power)")]
    NoTopic,
    /// The topic is unknown.
    #[error(transparent)]
    UnknownTopic(#[from] capture::Unknown),
    /// A number a capture's topic does not take: `frames` alone runs
    /// claims, and takes their `--samples` and `--cycles`; no capture takes
    /// `--seconds`.
    #[error(
        "capture {topic} takes no {option} (capture frames alone takes --samples and --cycles, for the claims it runs)"
    )]
    Untaken {
        /// The topic.
        topic: &'static str,
        /// The option.
        option: &'static str,
    },
    /// An option is not one the program takes.
    #[error(
        "{0} is no option of the program (--cycles, --seconds, --samples, --root; --tone of suspend; --sink, --volume, --unheard and --wake of tone)"
    )]
    Option(String),
    /// `--tone` given to what is not `suspend`: only its wakes are held.
    #[error("{0} takes no --tone: suspend's wakes alone are held for the tone")]
    Unheld(&'static str),
    /// A text option given no text.
    #[error("{0} takes a text")]
    Text(&'static str),
    /// `tone` without what the controller listened to.
    #[error(
        "tone takes --sink and --volume, what the controller found of the default sink, or --unheard and why it found nothing"
    )]
    Unlistened,
    /// `tone` given both what was recorded and why nothing was.
    #[error("tone takes --unheard or --sink and --volume, never both")]
    Both,
    /// `--sink`, `--volume`, `--unheard` or `--wake` given to what is not
    /// `tone`.
    #[error("{0} is tone's alone")]
    Untoned(&'static str),
    /// A claim's option given to `tone`: a number, or `--tone`.
    #[error("tone takes no {0}: only --sink, --volume, --unheard, --wake and --root")]
    Toned(&'static str),
    /// `--wake` given no wake's number: 0, before the first sleep, up to
    /// the most cycles a run takes.
    #[error(
        "--wake takes a wake's number, 0 before the first sleep up to {MOST_CYCLES}, and was given {0:?}"
    )]
    Wake(Option<String>),
    /// An option was given no value, or one that is no positive integer up
    /// to its most.
    #[error("{option} takes a positive integer up to {most}, and was given {given:?}")]
    Value {
        /// The option.
        option: String,
        /// The most it takes.
        most: u32,
        /// What followed it, if anything.
        given: Option<String>,
    },
    /// `--root` was given no directory.
    #[error("--root takes a directory")]
    Root,
    /// An option was given twice.
    #[error("{0} is given twice")]
    Twice(String),
    /// A second claim was named: a run asks one.
    #[error("a run asks one claim, and {0} is a second")]
    Second(String),
    /// A sleep shorter than its alarm can be trusted to wake.
    #[error(
        "{claim} takes --seconds of at least {least}, and was given {given}: an alarm that fires before the sleep is entered leaves the machine asleep with nothing to wake it"
    )]
    Short {
        /// The claim.
        claim: &'static str,
        /// The least it takes.
        least: u32,
        /// What it was given.
        given: u32,
    },
}

/// The command line after the program's name, read.
///
/// # Errors
///
/// [`Error`] where it does not read.
pub fn read(words: &[String]) -> Result<Asked, Error> {
    let mut claim: Option<Claim> = None;
    let mut topic: Option<Topic> = None;
    let mut toned = false;
    let mut tone = Toning::default();
    let mut settings = Settings::default();
    let mut root: Option<PathBuf> = None;
    let mut words = words.iter();
    while let Some(word) = words.next() {
        let (slot, most) = match word.as_str() {
            "--root" => {
                let directory = words.next().ok_or(Error::Root)?;
                if root.replace(PathBuf::from(directory)).is_some() {
                    return Err(Error::Twice(word.clone()));
                }
                continue;
            }
            "--tone" => {
                if std::mem::replace(&mut settings.tone, true) {
                    return Err(Error::Twice(word.clone()));
                }
                continue;
            }
            option @ ("--sink" | "--volume" | "--unheard" | "--wake") => {
                tone.take(option, words.next())?;
                continue;
            }
            "--cycles" => (&mut settings.cycles, MOST_CYCLES),
            "--seconds" => (&mut settings.seconds, MOST_SECONDS),
            "--samples" => (&mut settings.samples, MOST_SAMPLES),
            "list" if claim.is_none() && topic.is_none() && !toned => return Ok(Asked::List),
            option if option.starts_with('-') => return Err(Error::Option(option.to_owned())),
            other if claim.is_some() || topic.is_some() || toned => {
                return Err(Error::Second(other.to_owned()));
            }
            "capture" => {
                topic = Some(words.next().ok_or(Error::NoTopic)?.parse()?);
                continue;
            }
            "tone" => {
                toned = true;
                continue;
            }
            other => {
                claim = Some(other.parse()?);
                continue;
            }
        };
        let given = words.next();
        let value = given
            .and_then(|text| text.parse::<u32>().ok())
            .filter(|value| (1..=most).contains(value))
            .ok_or_else(|| Error::Value {
                option: word.clone(),
                most,
                given: given.cloned(),
            })?;
        if slot.replace(value).is_some() {
            return Err(Error::Twice(word.clone()));
        }
    }
    if toned {
        return toned_by(settings, tone, root);
    }
    if let Some(option) = tone.first() {
        return Err(Error::Untoned(option));
    }
    match topic {
        Some(topic) => captured(topic, settings, root),
        None => claimed(claim.ok_or(Error::Nothing)?, settings, root),
    }
}

/// A capture of `topic`'s command line read: no `--tone`, and only the
/// numbers its claims take.
fn captured(topic: Topic, settings: Settings, root: Option<PathBuf>) -> Result<Asked, Error> {
    if settings.tone {
        return Err(Error::Unheld("capture"));
    }
    let frames = topic == Topic::Frames;
    for (option, given, taken) in [
        ("--cycles", settings.cycles, frames),
        ("--seconds", settings.seconds, false),
        ("--samples", settings.samples, frames),
    ] {
        if given.is_some() && !taken {
            return Err(Error::Untaken {
                topic: topic.word(),
                option,
            });
        }
    }
    Ok(Asked::Capture {
        topic,
        settings,
        root,
    })
}

/// `claim`'s command line read: `--tone` of `suspend` alone, and a sleep
/// its alarm can be trusted to wake.
fn claimed(claim: Claim, settings: Settings, root: Option<PathBuf>) -> Result<Asked, Error> {
    if settings.tone && claim != Claim::Suspend {
        return Err(Error::Unheld(claim.word()));
    }
    match (claim, settings.seconds) {
        (Claim::Suspend, Some(given)) if given < LEAST_SLEEP => Err(Error::Short {
            claim: claim.word(),
            least: LEAST_SLEEP,
            given,
        }),
        _ => Ok(Asked::Claim {
            claim,
            settings,
            root,
        }),
    }
}

/// `tone`'s options as the command line gives them.
#[derive(Debug, Default)]
struct Toning {
    /// `--sink`.
    sink: Option<String>,
    /// `--volume`.
    volume: Option<String>,
    /// `--unheard`.
    unheard: Option<String>,
    /// `--wake`.
    wake: Option<u32>,
}

impl Toning {
    /// `option`, one of `tone`'s, taken with what followed it.
    fn take(&mut self, option: &str, given: Option<&String>) -> Result<(), Error> {
        let (slot, name) = match option {
            "--wake" => {
                let wake = given
                    .and_then(|text| text.parse::<u32>().ok())
                    .filter(|wake| *wake <= MOST_CYCLES)
                    .ok_or_else(|| Error::Wake(given.cloned()))?;
                return match self.wake.replace(wake) {
                    Some(_) => Err(Error::Twice(option.to_owned())),
                    None => Ok(()),
                };
            }
            "--sink" => (&mut self.sink, "--sink"),
            "--volume" => (&mut self.volume, "--volume"),
            _ => (&mut self.unheard, "--unheard"),
        };
        let text = given.ok_or(Error::Text(name))?;
        match slot.replace(text.clone()) {
            Some(_) => Err(Error::Twice(name.to_owned())),
            None => Ok(()),
        }
    }

    /// The first of `tone`'s options given, where any was.
    fn first(&self) -> Option<&'static str> {
        [
            ("--sink", self.sink.is_some()),
            ("--volume", self.volume.is_some()),
            ("--unheard", self.unheard.is_some()),
            ("--wake", self.wake.is_some()),
        ]
        .into_iter()
        .find_map(|(option, given)| given.then_some(option))
    }
}

/// `tone`'s command line read: the sink and its volume both given, or why
/// nothing was heard, never both, and nothing of a claim's -- no number,
/// no `--tone`.
fn toned_by(settings: Settings, tone: Toning, root: Option<PathBuf>) -> Result<Asked, Error> {
    for (option, given) in [
        ("--cycles", settings.cycles.is_some()),
        ("--seconds", settings.seconds.is_some()),
        ("--samples", settings.samples.is_some()),
        ("--tone", settings.tone),
    ] {
        if given {
            return Err(Error::Toned(option));
        }
    }
    let listening = match (tone.sink, tone.volume, tone.unheard) {
        (Some(sink), Some(volume), None) => Listening::Recorded { sink, volume },
        (None, None, Some(why)) => Listening::Unheard(why),
        (_, _, Some(_)) => return Err(Error::Both),
        _ => return Err(Error::Unlistened),
    };
    Ok(Asked::Tone {
        listening,
        wake: tone.wake,
        root,
    })
}

/// Every claim's word, one a line, then every capture's, `capture` and its
/// topic, then `tone`, written to `output`, as `list` asks.
/// The status the program ends with: 0, or 74 (`EX_IOERR`) where the list
/// could not be written, said to `errors`.
pub fn listed(output: &mut impl Write, errors: &mut impl Write) -> u8 {
    let written = Claim::ALL
        .iter()
        .try_for_each(|claim| writeln!(output, "{}", claim.word()))
        .and_then(|()| {
            Topic::ALL
                .iter()
                .try_for_each(|topic| writeln!(output, "capture {}", topic.word()))
        })
        .and_then(|()| writeln!(output, "{}", crate::claims::tone::CLAIM))
        .and_then(|()| output.flush());
    match written {
        Ok(()) => 0,
        Err(error) => {
            // Standard error is the last place left to say anything.
            let _ = writeln!(
                errors,
                "atomos-hardware-harness: the list was not written: {}",
                atomos_error::said(&error)
            );
            74
        }
    }
}

/// `record` answered: said to the journal listening at `journal_socket`
/// first, so that the machine keeps it whatever becomes of the program's
/// output, then written to `output` as its JSON line. What could not be
/// done is said to `errors`. The status the program ends with: the
/// record's ([`record::status`]), or 74 (`EX_IOERR`) where the line could
/// not be written -- the record was measured and the asker never read it.
pub fn answered(
    record: &Record,
    output: &mut impl Write,
    journal_socket: &Path,
    errors: &mut impl Write,
) -> u8 {
    if let Err(error) = journal::say(journal_socket, record) {
        // Standard error is the last place left to say anything: where it
        // fails too, nothing is.
        let _ = writeln!(
            errors,
            "atomos-hardware-harness: the record was not said to the journal: {}",
            atomos_error::said(&error)
        );
    }
    match writeln!(output, "{}", record.line()).and_then(|()| output.flush()) {
        Ok(()) => record::status(&[record.verdict]),
        Err(error) => {
            let _ = writeln!(
                errors,
                "atomos-hardware-harness: the record was not written: {}",
                atomos_error::said(&error)
            );
            74
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use proptest::prelude::*;

    use super::{Asked, Claim, Error, Listening, Settings, answered, listed, read};
    use crate::record::{Record, Verdict};

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn every_claim_is_asked_by_its_word() {
        for claim in Claim::ALL {
            assert_eq!(
                read(&words(claim.word())),
                Ok(Asked::Claim {
                    claim,
                    settings: Settings::default(),
                    root: None
                })
            );
        }
        assert_eq!(read(&words("list")), Ok(Asked::List));
    }

    #[test]
    fn a_capture_is_asked_by_its_topic_with_its_numbers_and_one_alone() {
        for topic in crate::capture::Topic::ALL {
            assert_eq!(
                read(&words(&format!("capture {}", topic.word()))),
                Ok(Asked::Capture {
                    topic,
                    settings: Settings::default(),
                    root: None
                })
            );
        }
        assert_eq!(
            read(&words(
                "--samples 300 capture frames --cycles 10 --root /mnt/laptop"
            )),
            Ok(Asked::Capture {
                topic: crate::capture::Topic::Frames,
                settings: Settings {
                    cycles: Some(10),
                    seconds: None,
                    samples: Some(300),
                    tone: false
                },
                root: Some(PathBuf::from("/mnt/laptop"))
            })
        );
        assert_eq!(read(&words("capture")), Err(Error::NoTopic));
        for (line, topic, option) in [
            ("capture power --samples 3", "power", "--samples"),
            ("--cycles 2 capture firmware", "firmware", "--cycles"),
            ("capture input --samples 3 --cycles 2", "input", "--cycles"),
            ("capture frames --seconds 30", "frames", "--seconds"),
            ("capture display --seconds 30", "display", "--seconds"),
        ] {
            assert_eq!(
                read(&words(line)),
                Err(Error::Untaken { topic, option }),
                "{line}"
            );
        }
        assert_eq!(
            Error::Untaken {
                topic: "power",
                option: "--samples"
            }
            .to_string(),
            "capture power takes no --samples (capture frames alone takes --samples and --cycles, \
             for the claims it runs)"
        );
        assert_eq!(
            read(&words("capture camera")).map_err(|error| error.to_string()),
            Err(
                "no capture is called \"camera\" (firmware, display, frames, input or power)"
                    .to_owned()
            )
        );
        assert_eq!(
            read(&words("capture power suspend")),
            Err(Error::Second("suspend".to_owned()))
        );
        assert_eq!(
            read(&words("suspend capture power")),
            Err(Error::Second("capture".to_owned()))
        );
        assert_eq!(
            Error::NoTopic.to_string(),
            "capture names no topic (firmware, display, frames, input or power)"
        );
    }

    #[test]
    fn a_claim_takes_its_numbers_in_any_order() {
        assert_eq!(
            read(&words("--cycles 5 suspend --root /mnt/laptop --seconds 20")),
            Ok(Asked::Claim {
                claim: Claim::Suspend,
                settings: Settings {
                    cycles: Some(5),
                    seconds: Some(20),
                    samples: None,
                    tone: false
                },
                root: Some(PathBuf::from("/mnt/laptop"))
            })
        );
        assert_eq!(
            read(&words("pointer-latency --samples 200")),
            Ok(Asked::Claim {
                claim: Claim::PointerLatency,
                settings: Settings {
                    samples: Some(200),
                    ..Settings::default()
                },
                root: None
            })
        );
    }

    #[test]
    fn suspend_alone_takes_the_tone_and_tone_takes_what_was_listened_to() {
        assert_eq!(
            read(&words("suspend --tone --cycles 2")),
            Ok(Asked::Claim {
                claim: Claim::Suspend,
                settings: Settings {
                    cycles: Some(2),
                    tone: true,
                    ..Settings::default()
                },
                root: None
            })
        );
        assert_eq!(
            read(&words("suspend --tone --tone")),
            Err(Error::Twice("--tone".to_owned()))
        );
        assert_eq!(read(&words("lid --tone")), Err(Error::Unheld("lid")));
        assert_eq!(
            read(&words("capture power --tone")),
            Err(Error::Unheld("capture"))
        );
        assert_eq!(
            Error::Unheld("lid").to_string(),
            "lid takes no --tone: suspend's wakes alone are held for the tone"
        );
        let toned =
            |line: &[&str]| read(&line.iter().map(|&word| word.to_owned()).collect::<Vec<_>>());
        assert_eq!(
            toned(&[
                "tone",
                "--sink",
                "alsa_output.pci-0000_00_1f.3.analog-stereo",
                "--volume",
                "Volume: 0.40 [MUTED]",
                "--root",
                "/mnt/laptop"
            ]),
            Ok(Asked::Tone {
                listening: Listening::Recorded {
                    sink: "alsa_output.pci-0000_00_1f.3.analog-stereo".to_owned(),
                    volume: "Volume: 0.40 [MUTED]".to_owned(),
                },
                wake: None,
                root: Some(PathBuf::from("/mnt/laptop"))
            })
        );
        assert_eq!(
            toned(&["tone", "--sink", "speaker"]),
            Err(Error::Unlistened)
        );
        assert_eq!(toned(&["tone", "--wake", "1"]), Err(Error::Unlistened));
        assert_eq!(toned(&["tone", "--sink"]), Err(Error::Text("--sink")));
        assert_eq!(
            toned(&["tone", "--volume", "a", "--volume", "b"]),
            Err(Error::Twice("--volume".to_owned()))
        );
        for (line, option) in [
            (
                &["tone", "--sink", "s", "--volume", "v", "--cycles", "2"][..],
                "--cycles",
            ),
            (
                &["--seconds", "20", "tone", "--sink", "s", "--volume", "v"][..],
                "--seconds",
            ),
            (
                &["tone", "--samples", "3", "--sink", "s", "--volume", "v"][..],
                "--samples",
            ),
            (
                &["tone", "--tone", "--sink", "s", "--volume", "v"][..],
                "--tone",
            ),
        ] {
            assert_eq!(toned(line), Err(Error::Toned(option)), "{line:?}");
        }
    }

    /// `tone`'s options are its alone, and it asks no second claim.
    #[test]
    fn tone_s_options_are_tone_s_alone() {
        let toned =
            |line: &[&str]| read(&line.iter().map(|&word| word.to_owned()).collect::<Vec<_>>());
        for (line, option) in [
            (&["suspend", "--sink", "s"][..], "--sink"),
            (&["capture", "power", "--volume", "v"][..], "--volume"),
            (&["suspend", "--tone", "--wake", "0"][..], "--wake"),
            (&["lid", "--unheard", "no sink"][..], "--unheard"),
        ] {
            assert_eq!(toned(line), Err(Error::Untoned(option)), "{line:?}");
        }
        assert_eq!(
            toned(&["tone", "suspend"]),
            Err(Error::Second("suspend".to_owned()))
        );
        assert_eq!(
            toned(&["tone", "list"]),
            Err(Error::Second("list".to_owned()))
        );
        assert_eq!(
            Error::Unlistened.to_string(),
            "tone takes --sink and --volume, what the controller found of the default sink, or \
             --unheard and why it found nothing"
        );
        assert_eq!(
            Error::Toned("--cycles").to_string(),
            "tone takes no --cycles: only --sink, --volume, --unheard, --wake and --root"
        );
        assert_eq!(
            Error::Untoned("--sink").to_string(),
            "--sink is tone's alone"
        );
    }

    /// The controller hands a held wake its listening, or why it had none
    /// to make: `tone --wake <n>` with `--sink` and `--volume`, or with
    /// `--unheard <why>`; wake 0 is the one before the first sleep.
    #[test]
    fn tone_hands_a_held_wake_its_listening_or_why_there_was_none() {
        let toned =
            |line: &[&str]| read(&line.iter().map(|&word| word.to_owned()).collect::<Vec<_>>());
        assert_eq!(
            toned(&["tone", "--wake", "0", "--sink", "s", "--volume", "v"]),
            Ok(Asked::Tone {
                listening: Listening::Recorded {
                    sink: "s".to_owned(),
                    volume: "v".to_owned(),
                },
                wake: Some(0),
                root: None
            })
        );
        assert_eq!(
            toned(&[
                "tone",
                "--unheard",
                "the player was not running: failed",
                "--wake",
                "10000"
            ]),
            Ok(Asked::Tone {
                listening: Listening::Unheard("the player was not running: failed".to_owned()),
                wake: Some(10_000),
                root: None
            })
        );
        assert_eq!(
            toned(&["tone", "--unheard", "no sink"]),
            Ok(Asked::Tone {
                listening: Listening::Unheard("no sink".to_owned()),
                wake: None,
                root: None
            })
        );
        assert_eq!(
            toned(&["tone", "--unheard", "x", "--sink", "s", "--volume", "v"]),
            Err(Error::Both)
        );
        assert_eq!(
            toned(&["tone", "--unheard", "x", "--sink", "s"]),
            Err(Error::Both)
        );
        assert_eq!(toned(&["tone", "--unheard"]), Err(Error::Text("--unheard")));
        assert_eq!(
            toned(&["tone", "--unheard", "x", "--unheard", "y"]),
            Err(Error::Twice("--unheard".to_owned()))
        );
        assert_eq!(
            toned(&["tone", "--unheard", "x", "--wake", "1", "--wake", "2"]),
            Err(Error::Twice("--wake".to_owned()))
        );
        for (given, said) in [
            (None, None),
            (Some("10001"), Some("10001")),
            (Some("-1"), Some("-1")),
            (Some("one"), Some("one")),
        ] {
            let mut line = vec!["tone", "--unheard", "x", "--wake"];
            line.extend(given);
            assert_eq!(
                toned(&line),
                Err(Error::Wake(said.map(str::to_owned))),
                "{line:?}"
            );
        }
        assert_eq!(
            Error::Wake(Some("one".to_owned())).to_string(),
            "--wake takes a wake's number, 0 before the first sleep up to 10000, and was given \
             Some(\"one\")"
        );
        assert_eq!(
            Error::Both.to_string(),
            "tone takes --unheard or --sink and --volume, never both"
        );
    }

    #[test]
    fn a_command_line_that_does_not_read_is_said_why() {
        assert_eq!(read(&[]), Err(Error::Nothing));
        assert_eq!(read(&words("--seconds 3")), Err(Error::Nothing));
        assert_eq!(
            read(&words("hibernate")).map_err(|error| error.to_string()),
            Err("no claim is called \"hibernate\"".to_owned())
        );
        assert_eq!(
            read(&words("suspend --verbose")),
            Err(Error::Option("--verbose".to_owned()))
        );
        assert_eq!(
            read(&words("suspend --cycles")),
            Err(Error::Value {
                option: "--cycles".to_owned(),
                most: 10_000,
                given: None
            })
        );
        assert_eq!(
            read(&words("suspend --cycles 0")),
            Err(Error::Value {
                option: "--cycles".to_owned(),
                most: 10_000,
                given: Some("0".to_owned())
            })
        );
        assert_eq!(
            read(&words("pointer-latency --samples 100001")),
            Err(Error::Value {
                option: "--samples".to_owned(),
                most: 100_000,
                given: Some("100001".to_owned())
            })
        );
        assert_eq!(
            read(&words("suspend --cycles 2 --cycles 3")),
            Err(Error::Twice("--cycles".to_owned()))
        );
        assert_eq!(read(&words("suspend --root")), Err(Error::Root));
        assert_eq!(
            read(&words("suspend --root / --root /mnt")),
            Err(Error::Twice("--root".to_owned()))
        );
        for short in ["1", "2", "9"] {
            assert_eq!(
                read(&words(&format!("suspend --seconds {short}"))),
                Err(Error::Short {
                    claim: "suspend",
                    least: 10,
                    given: short.parse().expect("a number")
                })
            );
        }
        assert!(read(&words("suspend --seconds 10")).is_ok());
        // The lid keeps its own lead past logind's hold-off, and a measure
        // of a second sleeps nothing.
        assert!(read(&words("lid --seconds 1")).is_ok());
        assert!(read(&words("power --seconds 1")).is_ok());
        assert_eq!(
            read(&words("suspend lid")),
            Err(Error::Second("lid".to_owned()))
        );
        assert_eq!(
            read(&words("suspend list")),
            Err(Error::Second("list".to_owned()))
        );
        assert_eq!(
            Error::Value {
                option: "--seconds".to_owned(),
                most: 86_400,
                given: Some("x".to_owned())
            }
            .to_string(),
            "--seconds takes a positive integer up to 86400, and was given Some(\"x\")"
        );
    }

    /// The program's bounds are the ones `data/bounds` says, which the
    /// controller, `cargo xtask hardware`, is held to as well: it refuses
    /// before it asks a machine what the program would refuse on it.
    #[test]
    fn the_bounds_are_the_ones_the_controller_is_held_to() {
        let written = include_str!("../data/bounds");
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
        assert_eq!(bound("idle-seconds"), Some(crate::claims::idle::SECONDS));
        let seconds = |duration: std::time::Duration| u32::try_from(duration.as_secs()).ok();
        assert_eq!(
            bound("idle-blanking"),
            seconds(crate::claims::idle::BLANKING)
        );
        assert_eq!(
            bound("idle-settling"),
            seconds(crate::claims::idle::SETTLING)
        );
    }

    fn record(verdict: Verdict) -> Record {
        Record {
            claim: "camera".to_owned(),
            requirements: vec!["R22.22".to_owned()],
            verdict,
            measures: Vec::new(),
            evidence: Vec::new(),
        }
    }

    #[test]
    fn a_record_is_written_as_its_line_and_ends_with_its_status() {
        let directory = atomos_testkit::shallow::directory("answered").expect("a directory");
        let socket = directory.path().join("socket");
        let journal = std::os::unix::net::UnixDatagram::bind(&socket).expect("bound");
        let mut output = Vec::new();
        let mut errors = Vec::new();
        let status = answered(&record(Verdict::Failed), &mut output, &socket, &mut errors);
        assert_eq!(status, 1);
        assert_eq!(
            String::from_utf8_lossy(&output),
            format!("{}\n", record(Verdict::Failed).line())
        );
        assert!(errors.is_empty(), "{}", String::from_utf8_lossy(&errors));
        let mut received = vec![0; 4096];
        assert!(journal.recv(&mut received).expect("said") > 0);
    }

    #[test]
    fn a_record_that_cannot_be_written_ends_with_seventy_four_and_says_why() {
        let directory = atomos_testkit::shallow::directory("unwritten").expect("a directory");
        let mut errors = Vec::new();
        // A writer with no room left, as a closed pipe has none.
        let mut full: &mut [u8] = &mut [];
        let status = answered(
            &record(Verdict::Held),
            &mut full,
            &directory.path().join("none"),
            &mut errors,
        );
        assert_eq!(status, 74);
        let said = String::from_utf8_lossy(&errors);
        assert!(
            said.starts_with("atomos-hardware-harness: the record was not said to the journal: "),
            "{said}"
        );
        assert!(
            said.contains(
                "atomos-hardware-harness: the record was not written: failed to write whole buffer"
            ),
            "{said}"
        );
    }

    #[test]
    fn the_list_is_every_claim_s_word_a_line_then_every_capture_then_tone() {
        let mut output = Vec::new();
        let mut errors = Vec::new();
        assert_eq!(listed(&mut output, &mut errors), 0);
        let mut expected: String = Claim::ALL
            .iter()
            .flat_map(|claim| [claim.word(), "\n"])
            .collect();
        for topic in crate::capture::Topic::ALL {
            expected.push_str("capture ");
            expected.push_str(topic.word());
            expected.push('\n');
        }
        expected.push_str("tone\n");
        assert_eq!(String::from_utf8_lossy(&output), expected);
        assert!(errors.is_empty(), "{}", String::from_utf8_lossy(&errors));
    }

    #[test]
    fn a_list_that_cannot_be_written_ends_with_seventy_four_and_says_why() {
        let mut full: &mut [u8] = &mut [];
        let mut errors = Vec::new();
        assert_eq!(listed(&mut full, &mut errors), 74);
        assert_eq!(
            String::from_utf8_lossy(&errors),
            "atomos-hardware-harness: the list was not written: failed to write whole buffer\n"
        );
    }

    /// A word of a line: a claim's own as often as any other.
    fn a_word() -> impl Strategy<Value = String> {
        prop_oneof![
            proptest::sample::select(Claim::ALL.map(|claim| claim.word().to_owned()).to_vec()),
            "[a-z0-9-]{0,12}",
        ]
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_claim_read_from_any_words_is_one_of_them(
            line in proptest::collection::vec(a_word(), 0..6)
        ) {
            if let Ok(Asked::Claim { claim, .. }) = read(&line) {
                prop_assert!(line.iter().any(|word| word == claim.word()));
            }
        }
    }
}
