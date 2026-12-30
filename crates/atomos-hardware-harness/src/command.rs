// SPDX-License-Identifier: Apache-2.0

//! The program's command line: the claim asked, and the few numbers a claim
//! takes (decision 0263).
//!
//! `atomos-hardware-harness <claim> [--cycles <n>] [--seconds <n>]
//! [--samples <n>] [--app <app>] [--root <directory>]` -- `--app` the app
//! `typed-at-once` and `clicked-at-once` open, theirs alone --, or `capture <topic>` in place of
//! the claim (decision 0263's capture, [`crate::capture`]) -- `capture
//! frames` with `--samples` and `--cycles`, the numbers of the claims it
//! runs, `capture suspend` with the suspend claim's `--cycles` and
//! `--seconds`, `capture gestures` with the `--seconds` it records: the
//! claim's record is said to the journal and written to
//! standard output as one JSON line, and the program ends with the
//! record's status ([`crate::record::status`]), or 2 where the command
//! line does not read. `--root` asks the machine whose files are under the
//! directory -- a machine's tree mounted elsewhere, or one a test lays out
//! -- in place of the one the program runs on. `cargo xtask hardware`
//! copies the program to the machine under test and starts it there, one
//! claim a run; a person may start it the same way. `script [--seconds
//! <n>]` writes the script `capture gestures` records the person following
//! ([`crate::capture::gestures::script`]), for whoever shows it them.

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
    /// The session's compositor's renderer is a GPU's, on the card logind
    /// hands it, and Mesa keeps no shader cache for it.
    Renderer,
    /// The ordinary pointer is shown in a cursor plane no larger than it
    /// needs.
    CursorPlane,
    /// A pointer's motion reaches the screen within its budget.
    PointerLatency,
    /// A touchpad's motion reaches the screen within its budget.
    TouchpadLatency,
    /// A touchpad's gestures -- scrolling, a pinch, a hold, swipes of three
    /// and four fingers -- played through libinput.
    Gestures,
    /// A clickpad's clicks -- a press, a press at its lower right, taps of
    /// two and three fingers, a press beside a resting thumb, a press of
    /// two fingers -- played through libinput.
    Clicks,
    /// A mouse's relative motions played through libinput.
    PointerMotions,
    /// The overview opens at the display rate.
    Overview,
    /// The window switcher's popup fades out at the display rate.
    WindowSwitcher,
    /// Files' grid over 10,000 files keeps the display rate while its
    /// window is resized a pixel a refresh.
    FilesResize,
    /// Super, an app's name and Return at a fast typist's pace open the
    /// app ([`crate::claims::at_once`]).
    TypedAtOnce,
    /// Super and the app's dock item clicked at once open the app.
    ClickedAtOnce,
    /// GNOME Files resized as Files is, recorded beside it.
    FilesResizeReference,
    /// The apps' motions run at the display rate, each over its kind's
    /// duration, their first frames within two refreshes of the keys.
    AppMotion,
    /// A click after a drag reaches a button: the Calculator dragged by its
    /// header bar, its menu's button clicked where the drag took it.
    ClickAfterDrag,
    /// Closing the lid sleeps the machine, and opening it wakes it.
    Lid,
    /// The machine's camera is there and bound to its driver.
    Camera,
    /// The Camera opened on the machine's camera: its first picture, its
    /// frames shown and dropped, its modes switched.
    CameraPath,
    /// A video recorded by the Camera: its encoder, its processor time,
    /// its frames, and its playing.
    CameraRecord,
    /// The machine's sound card plays and records.
    Sound,
    /// The machine's Wi-Fi is associated by SAE.
    Wifi,
    /// What the desktop holds at rest, every process's proportional set
    /// size five minutes after its login.
    IdleMemory,
    /// A version that cannot start put on trial through the machine's
    /// boot counting: the first half of `reboot --rollback`.
    RollbackTrial,
    /// The trial started once and the machine fell back to the version it
    /// ran: the second half, after the restart.
    Rollback,
    /// The firmware measured into PCR 7 the `db` entry that verified each
    /// image it started, never the image's signer (research ms-own-keys,
    /// L2): the condition on which a seal survives a change of signer.
    BootAuthority,
    /// The TPM opens a sealed object by the signed policies atomos seals
    /// with, and refuses every approval it must refuse (ms-own-keys, L3's
    /// TPM half).
    UnlockPolicy,
    /// The key sizes the TPM takes, and whether it signs with a key of each
    /// Secure Boot size it holds (ms-own-keys, L5).
    TpmParameters,
    /// What the desktop spends at rest with its display lit.
    IdleLit,
    /// What the desktop spends at rest after it blanked its display.
    IdleBlanked,
    /// The idle desktop's attack surface, counted.
    AttackSurface,
    /// Each app of the kit, alone in the person's session on the GPU,
    /// holds no more memory than its budget.
    AppMemory,
    /// Each app of the kit, alone in the person's session on the GPU,
    /// started cold and warm: where its start's time goes, phase by phase.
    AppStarts,
    /// The same starts with Mesa's shader cache off for them: what its
    /// shaders cost an app's start each time.
    AppStartsUncached,
    /// Five apps of the kit opened by their names through the overview's
    /// search: what the search started before Return.
    AppSearches,
    /// How long the base's start takes while a fork bomb fills the
    /// workload ([`crate::claims::storm`]).
    Storm,
    /// How this start opened what the TPM seals: its sessions started
    /// again for a PCR measured meanwhile, and its time
    /// ([`crate::claims::opening`]).
    SealOpening,
    /// How fast the kept storage writes a stream and reads it back from
    /// the medium ([`crate::claims::restore`]).
    RestoreRate,
    /// An NVIDIA card no driver takes sleeps, cut from its power.
    UndrivenGraphics,
}

impl Claim {
    /// Every claim, in the order `list` says them.
    pub const ALL: [Self; 42] = [
        Self::Suspend,
        Self::Power,
        Self::Thermal,
        Self::Gpu,
        Self::Renderer,
        Self::CursorPlane,
        Self::PointerLatency,
        Self::TouchpadLatency,
        Self::Gestures,
        Self::Clicks,
        Self::PointerMotions,
        Self::Overview,
        Self::WindowSwitcher,
        Self::FilesResize,
        Self::FilesResizeReference,
        Self::TypedAtOnce,
        Self::ClickedAtOnce,
        Self::AppMotion,
        Self::ClickAfterDrag,
        Self::Lid,
        Self::Camera,
        Self::CameraPath,
        Self::CameraRecord,
        Self::Sound,
        Self::Wifi,
        Self::IdleMemory,
        Self::RollbackTrial,
        Self::Rollback,
        Self::BootAuthority,
        Self::UnlockPolicy,
        Self::TpmParameters,
        Self::IdleLit,
        Self::IdleBlanked,
        Self::AttackSurface,
        Self::AppMemory,
        Self::AppStarts,
        Self::AppStartsUncached,
        Self::AppSearches,
        Self::Storm,
        Self::SealOpening,
        Self::RestoreRate,
        Self::UndrivenGraphics,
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
            Self::CursorPlane => "cursor-plane",
            Self::PointerLatency => "pointer-latency",
            Self::TouchpadLatency => "touchpad-latency",
            Self::Gestures => "gestures",
            Self::Clicks => crate::claims::clicks::CLAIM,
            Self::PointerMotions => crate::claims::pointer_motions::CLAIM,
            Self::Overview => "overview",
            Self::WindowSwitcher => "window-switcher",
            Self::FilesResize => "files-resize",
            Self::FilesResizeReference => "files-resize-reference",
            Self::TypedAtOnce => crate::claims::at_once::Way::Typed.word(),
            Self::ClickedAtOnce => crate::claims::at_once::Way::Clicked.word(),
            Self::AppMotion => "app-motion",
            Self::ClickAfterDrag => "click-after-drag",
            Self::Lid => "lid",
            Self::Camera => "camera",
            Self::CameraPath => "camera-path",
            Self::CameraRecord => "camera-record",
            Self::Sound => "sound",
            Self::Wifi => "wifi",
            Self::IdleMemory => "idle-memory",
            Self::RollbackTrial => "rollback-trial",
            Self::Rollback => "rollback",
            Self::BootAuthority => "boot-authority",
            Self::UnlockPolicy => "unlock-policy",
            Self::TpmParameters => "tpm-parameters",
            Self::IdleLit => "idle-lit",
            Self::IdleBlanked => "idle-blanked",
            Self::AttackSurface => "attack-surface",
            Self::AppMemory => "app-memory",
            Self::AppStarts => crate::claims::app_starts::CLAIM,
            Self::AppStartsUncached => crate::claims::app_starts::CLAIM_UNCACHED,
            Self::AppSearches => crate::claims::app_searches::CLAIM,
            Self::Storm => crate::claims::storm::CLAIM,
            Self::SealOpening => crate::claims::opening::CLAIM,
            Self::RestoreRate => crate::claims::restore::CLAIM,
            Self::UndrivenGraphics => "undriven-graphics",
        }
    }
}

impl Claim {
    /// Whether the claim acts in the session of whoever sits at the
    /// machine -- injects input, or starts its apps anew -- so that it runs
    /// only after the seat was quiet ([`crate::guard::unquiet`]): the
    /// claims of decision 0263's amendment of 2026-12-24, and the app
    /// claims, which stop and start the person's apps (the coordinator,
    /// 2026-12-30).
    #[must_use]
    pub const fn acts_in_the_session(self) -> bool {
        matches!(
            self,
            Self::Gpu
                | Self::PointerLatency
                | Self::TouchpadLatency
                | Self::Overview
                | Self::WindowSwitcher
                | Self::AppMotion
                | Self::ClickAfterDrag
                | Self::Lid
                | Self::AppMemory
                | Self::AppStarts
                | Self::AppStartsUncached
                | Self::AppSearches
        )
    }

    /// Whether the claim starts the person's apps anew, which loses what
    /// is unsaved in them, so that it runs on a marked test machine alone
    /// ([`crate::guard::unmarked`]).
    #[must_use]
    pub const fn starts_apps_anew(self) -> bool {
        matches!(
            self,
            Self::AppMotion
                | Self::ClickAfterDrag
                | Self::AppMemory
                | Self::AppStarts
                | Self::AppStartsUncached
                | Self::AppSearches
        )
    }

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
            Self::CursorPlane => &["cursor-plane-pixels"],
            Self::PointerLatency | Self::TouchpadLatency => &["latency-p95"],
            Self::Gestures => &["gestures-played"],
            Self::Clicks => &["clicks-played"],
            Self::PointerMotions => &["motions-played"],
            Self::Overview
            | Self::WindowSwitcher
            | Self::FilesResize
            | Self::FilesResizeReference
            | Self::AppMotion => &["dropped"],
            Self::TypedAtOnce | Self::ClickedAtOnce => &["window-after-asked"],
            Self::ClickAfterDrag => &["unanswered-clicks"],
            Self::Lid => &["resume"],
            Self::Camera => &["capture-nodes"],
            Self::CameraPath => &["first-picture", "dropped-frames"],
            Self::CameraRecord => &["processor-use", "dropped-frames"],
            Self::Sound | Self::RollbackTrial => &[],
            Self::Wifi => &["associated-by-sae"],
            Self::IdleMemory => &["held"],
            Self::Rollback => &["tries-done"],
            Self::BootAuthority => &["authorities-from-db"],
            Self::UnlockPolicy => &["delegated-unseal"],
            Self::TpmParameters => &["largest-rsa"],
            Self::AttackSurface => &["person-processes"],
            Self::AppMemory => &["pss-largest"],
            Self::AppStarts | Self::AppStartsUncached => &["wall-longest"],
            Self::AppSearches => &["frame-longest"],
            Self::Storm => &["start-longest"],
            Self::SealOpening => &["restarts"],
            Self::RestoreRate => &["read-per-gibibyte"],
            Self::UndrivenGraphics => &["awake-functions"],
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
    /// How many samples to take: an animation's runs, the most injected
    /// inputs a latency claim takes before its samples decide it, the
    /// most starts of each app's series, or the most mebibytes
    /// `restore-rate` writes.
    pub samples: Option<u32>,
    /// The app `typed-at-once` and `clicked-at-once` open.
    pub app: Option<crate::claims::at_once::App>,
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
    /// The claims and the captures, a line each.
    List,
    /// What the claims' runs that are gone left in the tracefs of the
    /// machine under `root` -- `/` where none is given -- taken away: the
    /// unit that runs a claim asks it once it stopped, whatever stopped it
    /// ([`crate::claims::app_starts::swept`]).
    Sweep {
        /// The root the machine's files are under, where one was given.
        root: Option<PathBuf>,
    },
    /// The script `capture gestures` records, for the seconds given.
    Script {
        /// Its numbers: the seconds the recording takes.
        settings: Settings,
    },
    /// One process of the `storm` claim's fork bomb, the program's word
    /// alone on its line: `bomb`, which starts two of itself and ends, or
    /// `bomb-fed`, a bomb's unit's own, which keeps starting trees of them
    /// ([`crate::claims::storm`]). Never a claim: the storm starts them.
    Bomb {
        /// Whether it is the unit's own process.
        fed: bool,
    },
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
    #[error("capture names no topic ({listed})", listed = Topic::listed())]
    NoTopic,
    /// The topic is unknown.
    #[error(transparent)]
    UnknownTopic(#[from] capture::Unknown),
    /// A number a capture's topic does not take: `frames` takes the
    /// `--samples` and `--cycles` of the claims it runs, `suspend` the
    /// suspend claim's `--cycles` and `--seconds`, `gestures` the
    /// `--seconds` it records; no other capture takes a number.
    #[error(
        "capture {topic} takes no {option} (frames takes --samples and --cycles, suspend --cycles and --seconds, gestures --seconds, the other captures none)"
    )]
    Untaken {
        /// The topic.
        topic: &'static str,
        /// The option.
        option: &'static str,
    },
    /// An option is not one the program takes.
    #[error("{0} is no option of the program (--cycles, --seconds, --samples, --app, --root)")]
    Option(String),
    /// `--app` was given no app the claims open.
    #[error(transparent)]
    App(#[from] crate::claims::at_once::UnknownApp),
    /// `--app` was given to what opens no app.
    #[error("--app is taken by typed-at-once and clicked-at-once alone")]
    AppUntaken,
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
    /// `sweep` was given more than a root.
    #[error("sweep takes nothing but --root and a directory, and was given {0}")]
    Swept(String),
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

/// `sweep`, where the command line asks it: alone, or with a root.
fn sweep(words: &[String]) -> Option<Result<Asked, Error>> {
    let (first, rest) = words.split_first()?;
    if first != "sweep" {
        return None;
    }
    Some(match rest {
        [] => Ok(Asked::Sweep { root: None }),
        [option, directory] if option == "--root" => Ok(Asked::Sweep {
            root: Some(PathBuf::from(directory)),
        }),
        [other, ..] => Err(Error::Swept(other.clone())),
    })
}

/// The command line after the program's name, read.
///
/// # Errors
///
/// [`Error`] where it does not read.
pub fn read(words: &[String]) -> Result<Asked, Error> {
    if let Some(asked) = bombed(words).map(Ok).or_else(|| sweep(words)) {
        return asked;
    }
    let mut claim: Option<Claim> = None;
    let mut topic: Option<Topic> = None;
    let mut settings = Settings::default();
    let mut root: Option<PathBuf> = None;
    let mut scripted = false;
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
            "--cycles" => (&mut settings.cycles, MOST_CYCLES),
            "--seconds" => (&mut settings.seconds, MOST_SECONDS),
            "--samples" => (&mut settings.samples, MOST_SAMPLES),
            "--app" => {
                let app = words
                    .next()
                    .ok_or_else(|| crate::claims::at_once::UnknownApp(String::new()))?
                    .parse()?;
                if settings.app.replace(app).is_some() {
                    return Err(Error::Twice(word.clone()));
                }
                continue;
            }
            "list" if claim.is_none() && topic.is_none() && !scripted => return Ok(Asked::List),
            option if option.starts_with('-') => return Err(Error::Option(option.to_owned())),
            other if claim.is_some() || topic.is_some() || scripted => {
                return Err(Error::Second(other.to_owned()));
            }
            "script" => {
                scripted = true;
                continue;
            }
            "capture" => {
                topic = Some(words.next().ok_or(Error::NoTopic)?.parse()?);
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
    if scripted {
        topic = Some(Topic::Gestures);
    }
    if settings.app.is_some() && !matches!(claim, Some(Claim::TypedAtOnce | Claim::ClickedAtOnce)) {
        return Err(Error::AppUntaken);
    }
    if let Some(topic) = topic {
        return captured(topic, settings, root, scripted);
    }
    let claim = claim.ok_or(Error::Nothing)?;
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

/// A capture of `topic` -- or the gestures' script, where `scripted` --
/// asked with `settings` and `root`, its options judged.
fn captured(
    topic: Topic,
    settings: Settings,
    root: Option<PathBuf>,
    scripted: bool,
) -> Result<Asked, Error> {
    for (option, given) in [
        ("--cycles", settings.cycles),
        ("--seconds", settings.seconds),
        ("--samples", settings.samples),
    ] {
        if given.is_some() && !takes(topic, option) {
            return Err(Error::Untaken {
                topic: topic.word(),
                option,
            });
        }
    }
    if let (Topic::Suspend, Some(given)) = (topic, settings.seconds)
        && given < LEAST_SLEEP
    {
        return Err(Error::Short {
            claim: "capture suspend",
            least: LEAST_SLEEP,
            given,
        });
    }
    if scripted {
        return Ok(Asked::Script { settings });
    }
    Ok(Asked::Capture {
        topic,
        settings,
        root,
    })
}

/// The process of the `storm` claim's fork bomb `words` start, where they
/// are its word alone: [`Asked::Bomb`].
fn bombed(words: &[String]) -> Option<Asked> {
    match words {
        [only] if only == crate::claims::storm::BOMB => Some(Asked::Bomb { fed: false }),
        [only] if only == crate::claims::storm::FED => Some(Asked::Bomb { fed: true }),
        _ => None,
    }
}

/// Whether the capture of `topic` takes `option`: `frames` the numbers
/// of the claims it runs, `suspend` the suspend claim's, `gestures` the
/// seconds it records.
const fn takes(topic: Topic, option: &str) -> bool {
    matches!(
        (topic, option.as_bytes()),
        (Topic::Frames, b"--cycles" | b"--samples")
            | (Topic::Suspend, b"--cycles" | b"--seconds")
            | (Topic::Gestures, b"--seconds")
    )
}

/// The script `capture gestures` records the person following for the
/// seconds `settings` give -- [`capture::gestures::SECONDS`] where they
/// give none -- written to `output`, as `script` asks.
/// The status the program ends with: 0, or 74 (`EX_IOERR`) where it could
/// not be written, said to `errors`.
pub fn scripted(settings: &Settings, output: &mut impl Write, errors: &mut impl Write) -> u8 {
    let script = capture::gestures::script(settings.seconds.unwrap_or(capture::gestures::SECONDS));
    match output
        .write_all(script.as_bytes())
        .and_then(|()| output.flush())
    {
        Ok(()) => 0,
        Err(error) => {
            // Standard error is the last place left to say anything.
            let _ = writeln!(
                errors,
                "atomos-hardware-harness: the script was not written: {}",
                atomos_error::said(&error)
            );
            74
        }
    }
}

/// Every claim's word, one a line, then every capture's, `capture` and its
/// topic, written to `output`, as `list` asks.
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

/// What the claims' runs that are gone left in `machine`'s tracefs taken
/// away, and said to `errors`: the status the program ends with, 0, or 1
/// where it was not taken away.
pub fn swept(machine: &crate::machine::Machine, errors: &mut impl Write) -> u8 {
    use crate::claims::app_starts;
    let (said, status) = match app_starts::swept(machine, &app_starts::Kernel) {
        Ok(runs) => (
            format!("what app-starts' gone runs {runs:?} left in tracefs is taken away"),
            0,
        ),
        Err(error) => (
            format!(
                "what app-starts' gone runs left in tracefs was not taken away: {}",
                atomos_error::said(&error)
            ),
            1,
        ),
    };
    // Standard error is the unit's journal: the last place left to say it.
    let _ = writeln!(errors, "atomos-hardware-harness: {said}");
    status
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

    use super::{Asked, Claim, Error, Settings, answered, listed, read, scripted, swept};
    use crate::record::{Record, Verdict};

    fn words(line: &str) -> Vec<String> {
        line.split_whitespace().map(str::to_owned).collect()
    }

    /// Verifies: M4.222. Technique: partition. Oracle: specification.
    #[test]
    fn a_bomb_s_process_is_asked_by_its_word_alone_and_is_no_claim() {
        // The storm claim's units start `bomb-fed`, which starts `bomb`s:
        // each word alone on its line is a process of the bomb; with any
        // other word it is no claim, never a bomb.
        assert_eq!(read(&words("bomb")), Ok(Asked::Bomb { fed: false }));
        assert_eq!(read(&words("bomb-fed")), Ok(Asked::Bomb { fed: true }));
        assert_eq!(
            read(&words("bomb --cycles 1")),
            Err(Error::Unknown(super::Unknown("bomb".to_owned())))
        );
        assert!(
            !Claim::ALL
                .iter()
                .any(|claim| claim.word().starts_with("bomb"))
        );
    }

    /// Verifies: `sweep` takes away what a gone run of `app-starts` left in
    /// tracefs and says so, or says why not and ends 1. Technique:
    /// partition (left, unreadable). Oracle: specification -- the
    /// coordinator's finding on the test laptop, 2026-12-29.
    #[test]
    fn a_sweep_takes_away_what_a_gone_run_left_and_says_so() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = crate::machine::Machine::under(directory.path());
        let events = machine.path(crate::claims::app_starts::KPROBE_EVENTS);
        std::fs::create_dir_all(events.parent().expect("a parent")).expect("laid out");
        std::fs::write(
            &events,
            "p:atomos_harness_starts_4141/start_send __x64_sys_sendmsg fd=+112(%di):s32\n",
        )
        .expect("written");
        let mut errors = Vec::new();
        assert_eq!(swept(&machine, &mut errors), 0);
        assert_eq!(
            String::from_utf8(errors).expect("text"),
            "atomos-hardware-harness: what app-starts' gone runs [4141] left in tracefs is taken \
             away\n"
        );
        std::fs::remove_file(&events).expect("removed");
        std::fs::create_dir(&events).expect("refusing");
        let mut errors = Vec::new();
        assert_eq!(swept(&machine, &mut errors), 1);
        assert!(
            String::from_utf8(errors)
                .expect("text")
                .starts_with("atomos-hardware-harness: what app-starts' gone runs left in tracefs was not taken away: ")
        );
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
        assert_eq!(read(&words("sweep")), Ok(Asked::Sweep { root: None }));
        assert_eq!(
            read(&words("sweep --root /m")),
            Ok(Asked::Sweep {
                root: Some(PathBuf::from("/m"))
            })
        );
        assert_eq!(
            read(&words("sweep --samples 3")),
            Err(Error::Swept("--samples".to_owned()))
        );
    }

    /// The claims that act in a person's session -- that inject input or
    /// start apps anew -- run after a quiet seat; those that start apps
    /// anew, on a marked test machine alone.
    #[test]
    fn the_claims_that_act_in_a_session_are_guarded() {
        // The claims by their words; `data/guards` holds them for the
        // controller too (`guard`'s test).
        const ACTING: &str = "gpu pointer-latency touchpad-latency overview window-switcher app-motion click-after-drag lid app-memory app-starts app-starts-uncached app-searches";
        const RESTARTING: &str =
            "app-motion click-after-drag app-memory app-starts app-starts-uncached app-searches";
        let acting: Vec<&str> = Claim::ALL
            .into_iter()
            .filter(|claim| claim.acts_in_the_session())
            .map(Claim::word)
            .collect();
        assert_eq!(acting.join(" "), ACTING);
        let restarting: Vec<&str> = Claim::ALL
            .into_iter()
            .filter(|claim| claim.starts_apps_anew())
            .map(Claim::word)
            .collect();
        assert_eq!(restarting.join(" "), RESTARTING);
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
                    app: None,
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
            ("capture suspend --samples 3", "suspend", "--samples"),
            ("capture gestures --cycles 3", "gestures", "--cycles"),
            ("capture kms --seconds 30", "kms", "--seconds"),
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
            "capture power takes no --samples (frames takes --samples and --cycles, suspend \
             --cycles and --seconds, gestures --seconds, the other captures none)"
        );
        assert_eq!(
            read(&words("capture weather")).map_err(|error| error.to_string()),
            Err(
                "no capture is called \"weather\" (firmware, display, frames, input, power, kms, suspend, gestures, tpm, variables, sound, camera, wifi, bluetooth, devices or kdf)"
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
            "capture names no topic (firmware, display, frames, input, power, kms, suspend, gestures, tpm, variables, sound, camera, wifi, bluetooth, devices or kdf)"
        );
    }

    #[test]
    fn a_capture_of_the_sleeps_and_of_the_gestures_takes_their_numbers() {
        for (line, topic, cycles, seconds) in [
            (
                "capture suspend --cycles 2 --seconds 30",
                crate::capture::Topic::Suspend,
                Some(2),
                Some(30),
            ),
            (
                "capture gestures --seconds 120",
                crate::capture::Topic::Gestures,
                None,
                Some(120),
            ),
        ] {
            assert_eq!(
                read(&words(line)),
                Ok(Asked::Capture {
                    topic,
                    settings: Settings {
                        cycles,
                        seconds,
                        samples: None,
                        app: None,
                    },
                    root: None
                }),
                "{line}"
            );
        }
        assert_eq!(
            read(&words("capture suspend --seconds 5")),
            Err(Error::Short {
                claim: "capture suspend",
                least: super::LEAST_SLEEP,
                given: 5
            })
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
                    app: None,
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
        assert_eq!(
            read(&words("app-motion --samples 3")),
            Ok(Asked::Claim {
                claim: Claim::AppMotion,
                settings: Settings {
                    samples: Some(3),
                    ..Settings::default()
                },
                root: None
            })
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
    fn the_list_is_every_claim_s_word_a_line_then_every_capture() {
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
        assert_eq!(String::from_utf8_lossy(&output), expected);
        assert!(errors.is_empty(), "{}", String::from_utf8_lossy(&errors));
    }

    #[test]
    fn the_script_is_asked_with_the_seconds_it_takes_and_written_whole() {
        assert_eq!(
            read(&words("script")),
            Ok(Asked::Script {
                settings: Settings::default()
            })
        );
        assert_eq!(
            read(&words("script --seconds 60")),
            Ok(Asked::Script {
                settings: Settings {
                    seconds: Some(60),
                    ..Settings::default()
                }
            })
        );
        assert_eq!(
            read(&words("script --cycles 2")),
            Err(Error::Untaken {
                topic: "gestures",
                option: "--cycles"
            })
        );
        assert_eq!(
            read(&words("script capture gestures")),
            Err(Error::Second("capture".to_owned()))
        );
        assert_eq!(
            read(&words("script list")),
            Err(Error::Second("list".to_owned()))
        );
        let mut output = Vec::new();
        let mut errors = Vec::new();
        assert_eq!(scripted(&Settings::default(), &mut output, &mut errors), 0);
        assert_eq!(
            String::from_utf8_lossy(&output),
            crate::capture::gestures::script(crate::capture::gestures::SECONDS)
        );
        assert_eq!(errors, Vec::<u8>::new());
        let mut full: &mut [u8] = &mut [];
        assert_eq!(scripted(&Settings::default(), &mut full, &mut errors), 74);
        assert_eq!(
            String::from_utf8_lossy(&errors),
            "atomos-hardware-harness: the script was not written: failed to write whole buffer\n"
        );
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
