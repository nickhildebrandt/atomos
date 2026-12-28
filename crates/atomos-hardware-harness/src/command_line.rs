// SPDX-License-Identifier: Apache-2.0

//! The harness's command line (decision 0263), read by its tree in
//! `atomos-arguments`' model before anything is asked of the machine (the
//! owner, 2026-12-23, D-20261223-0659-4), so that `--help` and `--version`
//! are answered as every program of atomos answers them and any other
//! command line is refused in GNU's words with the usage status:
//!
//! - `atomos-hardware-harness CLAIM [OPTION]...`: one command a claim
//!   ([`crate::command::Claim`]), each taking the numbers it measures by
//!   and `--root`, `typed-at-once` and `clicked-at-once` the `--app` they
//!   open;
//! - `atomos-hardware-harness capture TOPIC [OPTION]...`: one command a
//!   topic beneath `capture` ([`crate::capture::Topic`]), `frames` taking
//!   the `--samples` and `--cycles` of the claims it runs, `suspend` the
//!   suspend claim's `--cycles` and `--seconds`, `gestures` the
//!   `--seconds` it records, every topic `--root`;
//! - `atomos-hardware-harness list`: the claims and the captures;
//! - `atomos-hardware-harness sweep [--root=DIRECTORY]`: what the claims'
//!   runs that are gone left in tracefs taken away, which the unit that
//!   runs a claim asks once it stopped ([`crate::command::swept`]);
//! - `atomos-hardware-harness script [--seconds=N]`: the script `capture
//!   gestures` records;
//! - `atomos-hardware-harness bomb` and `bomb-fed`: the processes of the
//!   `storm` claim's fork bomb ([`crate::claims::storm`]), which the claim
//!   starts and no person sees.
//!
//! Each number is held to its bound where it stands (`data/bounds`, which
//! the controller is held to as well), and a sleep to the least its alarm
//! can be trusted to wake from ([`LEAST_SLEEP`]). `cargo xtask machine`
//! (`atomos-ci`) starts it on the machine under test, one claim a run.

use std::ffi::OsStr;

use atomos_arguments::{
    Argument, Choice, Command, Exit, FAILURE, Flag, FromArgument, Kind, Program, SUCCESS, USAGE,
    Unreadable,
};

use crate::capture::Topic;
use crate::claims::at_once::App;
use crate::claims::storm;
use crate::command::{Claim, LEAST_SLEEP, MOST_CYCLES, MOST_SAMPLES, MOST_SECONDS};

/// The harness's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// 74, `EX_IOERR`: the record, the list or the script could not be
/// written.
pub static UNWRITTEN: Exit = Exit {
    status: 74,
    meaning: "the record, the list or the script could not be written",
};

/// 75, `EX_TEMPFAIL`: the claim was invalid, and the run is to be made
/// again ([`crate::record::status`]).
pub static INVALID: Exit = Exit {
    status: 75,
    meaning: "the claim was invalid; the run is to be made again",
};

/// What a run ends with: its record's status -- held or unmet, failed, or
/// invalid --, its answer not written, or its command line refused.
static EXITS: [&Exit; 5] = [&SUCCESS, &FAILURE, &USAGE, &UNWRITTEN, &INVALID];

/// What `list` and `script` end with.
static WRITTEN: [&Exit; 3] = [&SUCCESS, &USAGE, &UNWRITTEN];

/// A whole number from `LEAST` to `MOST`: the check of a number the harness
/// is given, which it reads as `u32`.
#[derive(Debug)]
pub struct Bounded<const LEAST: u32, const MOST: u32>;

impl<const LEAST: u32, const MOST: u32> FromArgument for Bounded<LEAST, MOST> {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        let value = u32::from_argument(word)?;
        if (LEAST..=MOST).contains(&value) {
            Ok(Self)
        } else {
            Err(Unreadable::because(format!("not from {LEAST} to {MOST}")))
        }
    }
}

/// `--root=DIRECTORY`: the machine whose files are under it.
pub static ROOT_DIRECTORY: Flag = Flag::long(
    "root",
    "ask the machine whose files are under DIRECTORY -- a machine's tree mounted elsewhere, \
     or one a test lays out -- in place of the one it runs on",
)
.takes(Argument::new("DIRECTORY", Kind::Path));

/// `--cycles=N`: how many times what the claim does is repeated.
pub static CYCLES: Flag = Flag::long(
    "cycles",
    "how many times to repeat what it does: sleep cycles, an animation's runs or storms",
)
.takes(Argument::new("N", Kind::Number).read_as::<Bounded<1, MOST_CYCLES>>());

/// `--seconds=N`: how long to measure.
pub static SECONDS: Flag = Flag::long(
    "seconds",
    "how long to measure, in seconds: an idle, a load, the lid's sleep, a storm, a recording \
     or the writing of restore-rate",
)
.takes(Argument::new("N", Kind::Number).read_as::<Bounded<1, MOST_SECONDS>>());

/// `--seconds=N` of a sleep, at least [`LEAST_SLEEP`]: an alarm that fires
/// before the sleep is entered leaves the machine asleep with nothing to
/// wake it.
pub static SLEEP_SECONDS: Flag = Flag::long(
    "seconds",
    "how long each sleep lasts, in seconds, at least 10: an alarm that fires before the \
     sleep is entered leaves the machine asleep with nothing to wake it",
)
.takes(Argument::new("N", Kind::Number).read_as::<Bounded<LEAST_SLEEP, MOST_SECONDS>>());

/// `--samples=N`: how many samples to take.
pub static SAMPLES: Flag = Flag::long(
    "samples",
    "how many samples to take: injected inputs or motions, an animation's or a resize's runs, \
     an app's starts, or the mebibytes restore-rate writes",
)
.takes(Argument::new("N", Kind::Number).read_as::<Bounded<1, MOST_SAMPLES>>());

/// `--app=APP`: the app `typed-at-once` and `clicked-at-once` open.
pub static APP: Flag = Flag::long(
    "app",
    "the app to open: files or weather, files where none is given",
)
.takes(Argument::choice::<App>("APP"));

impl Choice for App {
    const NAMES: &'static [&'static [&'static str]] =
        &[&[App::Files.word()], &[App::Weather.word()]];
    const VALUES: &'static [Self] = &[Self::Files, Self::Weather];
}

/// The flags of a claim that measures by nothing but its machine.
static ROOT_ALONE: [&Flag; 1] = [&ROOT_DIRECTORY];

/// The flags of a claim that measures in rounds.
static ROUNDS: [&Flag; 2] = [&CYCLES, &ROOT_DIRECTORY];

/// The flags of a claim that measures for a time.
static TIMED: [&Flag; 2] = [&SECONDS, &ROOT_DIRECTORY];

/// The flags of a claim that takes samples.
static SAMPLED: [&Flag; 2] = [&SAMPLES, &ROOT_DIRECTORY];

/// The flags of the sleeps: the suspend claim's, and their capture's.
static SLEEPS: [&Flag; 3] = [&CYCLES, &SLEEP_SECONDS, &ROOT_DIRECTORY];

/// The flags of `storm`: its storms, and each storm's seconds.
static STORMED: [&Flag; 3] = [&CYCLES, &SECONDS, &ROOT_DIRECTORY];

/// The flags of `restore-rate`: the most mebibytes it writes, and the
/// seconds it writes them for.
static RESTORED: [&Flag; 3] = [&SAMPLES, &SECONDS, &ROOT_DIRECTORY];

/// The flags of the claims that open an app at once.
static OPENED: [&Flag; 2] = [&APP, &ROOT_DIRECTORY];

/// What a claim describes it is: its record, said to the journal and
/// written to standard output as one JSON line.
const ANSWERED: &str = "Its record is said to the machine's journal and written to standard \
                        output as one JSON line; the program ends with its status.";

/// The command of `claim`, taking `flags`.
const fn claimed(claim: Claim, flags: &'static [&'static Flag], summary: &'static str) -> Command {
    Command {
        description: ANSWERED,
        flags,
        exits: &EXITS,
        ..Command::named(claim.word(), summary)
    }
}

/// `suspend`.
pub static SUSPEND: Command = claimed(
    Claim::Suspend,
    &SLEEPS,
    "Sleep in s2idle, reach the deepest hardware state and wake",
);
/// `power`.
pub static POWER: Command = claimed(
    Claim::Power,
    &TIMED,
    "Measure what the machine draws at idle",
);
/// `thermal`.
pub static THERMAL: Command = claimed(
    Claim::Thermal,
    &TIMED,
    "Measure how hot the machine runs under load, and whether it throttles",
);
/// `gpu`.
pub static GPU: Command = claimed(
    Claim::Gpu,
    &SAMPLED,
    "Judge that the compositor draws on the GPU",
);
/// `renderer`.
pub static RENDERER: Command = claimed(
    Claim::Renderer,
    &ROOT_ALONE,
    "Judge that the compositor renders on a GPU's render node, no shader cache kept",
);
/// `cursor-plane`.
pub static CURSOR_PLANE: Command = claimed(
    Claim::CursorPlane,
    &SAMPLED,
    "Judge that the pointer is shown in a cursor plane no larger than it needs",
);
/// `pointer-latency`.
pub static POINTER_LATENCY: Command = claimed(
    Claim::PointerLatency,
    &SAMPLED,
    "Judge that a pointer's motion reaches the screen within its budget",
);
/// `touchpad-latency`.
pub static TOUCHPAD_LATENCY: Command = claimed(
    Claim::TouchpadLatency,
    &SAMPLED,
    "Judge that a touchpad's motion reaches the screen within its budget",
);
/// `gestures`.
pub static GESTURES_PLAYED: Command = claimed(
    Claim::Gestures,
    &ROOT_ALONE,
    "Play a touchpad's gestures through libinput",
);
/// `clicks`.
pub static CLICKS: Command = claimed(
    Claim::Clicks,
    &ROOT_ALONE,
    "Play a clickpad's clicks through libinput",
);
/// `pointer-motions`.
pub static POINTER_MOTIONS: Command = claimed(
    Claim::PointerMotions,
    &SAMPLED,
    "Move a virtual pointer one way and back, for a test to read",
);
/// `drawing`.
pub static DRAWING: Command = claimed(
    Claim::Drawing,
    &ROOT_ALONE,
    "Touch the screen and draw on it with a virtual pen, for a test to read",
);
/// `overview`.
pub static OVERVIEW: Command = claimed(
    Claim::Overview,
    &SAMPLED,
    "Judge that the overview opens at the display rate",
);
/// `overview-pointer`.
pub static OVERVIEW_POINTER: Command = claimed(
    Claim::OverviewPointer,
    &SAMPLED,
    "Judge that the overview opens at the display rate while the pointer moves",
);
/// `window-switcher`.
pub static WINDOW_SWITCHER: Command = claimed(
    Claim::WindowSwitcher,
    &SAMPLED,
    "Judge that the window switcher fades out at the display rate",
);
/// `workspace-switch`.
pub static WORKSPACE_SWITCH: Command = claimed(
    Claim::WorkspaceSwitch,
    &SAMPLED,
    "Judge that the desktop slides to the next workspace by a key at the display rate",
);
/// `workspace-swipe`.
pub static WORKSPACE_SWIPE: Command = claimed(
    Claim::WorkspaceSwipe,
    &SAMPLED,
    "Judge that a three-finger swipe goes on to the next workspace at the display rate",
);
/// `files-resize`.
pub static FILES_RESIZE: Command = claimed(
    Claim::FilesResize,
    &SAMPLED,
    "Judge that Files' grid keeps the display rate while its window is resized",
);
/// `files-resize-reference`.
pub static FILES_RESIZE_REFERENCE: Command = claimed(
    Claim::FilesResizeReference,
    &SAMPLED,
    "Record GNOME Files resized as Files is, beside it",
);
/// `typed-at-once`.
pub static TYPED_AT_ONCE: Command = claimed(
    Claim::TypedAtOnce,
    &OPENED,
    "Judge that Super, an app's name and Return typed at once open the app",
);
/// `clicked-at-once`.
pub static CLICKED_AT_ONCE: Command = claimed(
    Claim::ClickedAtOnce,
    &OPENED,
    "Judge that Super and the app's dock item clicked at once open the app",
);
/// `app-motion`.
pub static APP_MOTION: Command = claimed(
    Claim::AppMotion,
    &SAMPLED,
    "Judge that the apps' motions run at the display rate, their first frames at once",
);
/// `click-after-drag`.
pub static CLICK_AFTER_DRAG: Command = claimed(
    Claim::ClickAfterDrag,
    &SAMPLED,
    "Judge that a click after a drag reaches the button the drag took it to",
);
/// `lid`.
pub static LID: Command = claimed(
    Claim::Lid,
    &TIMED,
    "Judge that closing the lid sleeps the machine and opening it wakes it",
);
/// `camera`.
pub static CAMERA: Command = claimed(
    Claim::Camera,
    &ROOT_ALONE,
    "Judge that the camera is there and bound to its driver",
);
/// `camera-path`.
pub static CAMERA_PATH: Command = claimed(
    Claim::CameraPath,
    &TIMED,
    "Judge the Camera's first picture, its frames and its switches",
);
/// `camera-record`.
pub static CAMERA_RECORD: Command = claimed(
    Claim::CameraRecord,
    &TIMED,
    "Judge a video the Camera records",
);
/// `sound`.
pub static SOUND: Command = claimed(
    Claim::Sound,
    &ROOT_ALONE,
    "Judge that the sound card plays and records",
);
/// `wifi`.
pub static WIFI: Command = claimed(
    Claim::Wifi,
    &ROOT_ALONE,
    "Judge that Wi-Fi is associated by SAE",
);
/// `idle-memory`.
pub static IDLE_MEMORY: Command = claimed(
    Claim::IdleMemory,
    &TIMED,
    "Measure what the desktop holds at rest after its login",
);
/// `rollback-trial`.
pub static ROLLBACK_TRIAL: Command = claimed(
    Claim::RollbackTrial,
    &ROOT_ALONE,
    "Put a version that cannot start on trial through the boot counting",
);
/// `rollback`.
pub static ROLLBACK: Command = claimed(
    Claim::Rollback,
    &ROOT_ALONE,
    "Judge that the machine fell back to the version it ran",
);
/// `boot-authority`.
pub static BOOT_AUTHORITY: Command = claimed(
    Claim::BootAuthority,
    &ROOT_ALONE,
    "Judge that the firmware measured into PCR 7 the db entry that verified each image",
);
/// `unlock-policy`.
pub static UNLOCK_POLICY: Command = claimed(
    Claim::UnlockPolicy,
    &ROOT_ALONE,
    "Judge that the TPM opens a sealed object by atomos's signed policies alone",
);
/// `tpm-parameters`.
pub static TPM_PARAMETERS: Command = claimed(
    Claim::TpmParameters,
    &ROOT_ALONE,
    "Measure the key sizes the TPM takes and signs with",
);
/// `idle-lit`.
pub static IDLE_LIT: Command = claimed(
    Claim::IdleLit,
    &TIMED,
    "Measure what the desktop spends at rest with its display lit",
);
/// `idle-blanked`.
pub static IDLE_BLANKED: Command = claimed(
    Claim::IdleBlanked,
    &TIMED,
    "Measure what the desktop spends at rest after it blanked its display",
);
/// `attack-surface`.
pub static ATTACK_SURFACE: Command = claimed(
    Claim::AttackSurface,
    &ROOT_ALONE,
    "Count the idle desktop's attack surface",
);
/// `app-memory`.
pub static APP_MEMORY: Command = claimed(
    Claim::AppMemory,
    &SAMPLED,
    "Judge that each app alone on the GPU holds no more memory than its budget",
);
/// `app-starts`.
pub static APP_STARTS: Command = claimed(
    Claim::AppStarts,
    &SAMPLED,
    "Measure where each app's start alone on the GPU spends its time, phase by phase",
);
/// `app-starts-uncached`.
pub static APP_STARTS_UNCACHED: Command = claimed(
    Claim::AppStartsUncached,
    &SAMPLED,
    "Measure the same starts with Mesa's shader cache off for them",
);
/// `app-searches`.
pub static APP_SEARCHES: Command = claimed(
    Claim::AppSearches,
    &SAMPLED,
    "Measure what the overview's search starts before Return, five apps opened by name",
);
/// `storm`.
pub static STORM: Command = claimed(
    Claim::Storm,
    &STORMED,
    "Measure how long the base's start takes while a fork bomb fills the workload",
);
/// `seal-opening`.
pub static SEAL_OPENING: Command = claimed(
    Claim::SealOpening,
    &ROOT_ALONE,
    "Measure how this start opened what the TPM seals",
);
/// `memory-overwrite`.
pub static MEMORY_OVERWRITE: Command = claimed(
    Claim::MemoryOverwrite,
    &ROOT_ALONE,
    "Measure the firmware's time before the boot loader, beside the Memory Overwrite Request",
);
/// `restore-rate`.
pub static RESTORE_RATE: Command = claimed(
    Claim::RestoreRate,
    &RESTORED,
    "Measure how fast the kept storage writes a stream and reads it back",
);
/// `undriven-graphics`.
pub static UNDRIVEN_GRAPHICS: Command = claimed(
    Claim::UndrivenGraphics,
    &ROOT_ALONE,
    "Measure whether an NVIDIA card no driver takes sleeps, cut from its power",
);
/// `dmabuf`.
pub static DMABUF: Command = claimed(
    Claim::Dmabuf,
    &ROOT_ALONE,
    "Judge that the Calculator the person opened draws on the GPU into DMA-BUFs",
);
/// `typing`.
pub static TYPING: Command = claimed(
    Claim::Typing,
    &TIMED,
    "Measure what the desktop spends while prose is typed into the text editor",
);
/// `scrolling`.
pub static SCROLLING: Command = claimed(
    Claim::Scrolling,
    &TIMED,
    "Measure what the desktop spends while a folder of Files is scrolled with two fingers",
);
/// `overview-shaders`.
pub static OVERVIEW_SHADERS: Command = claimed(
    Claim::OverviewShaders,
    &ROOT_ALONE,
    "Judge that a second start of the overview compiles none of the shaders its first kept",
);
/// `delay-accounting`.
pub static DELAY_ACCOUNTING: Command = claimed(
    Claim::DelayAccounting,
    &ROUNDS,
    "Measure what the kernel's delay accounting costs its scheduler and a disk's waits",
);

/// The claims' commands, in the order of [`Claim::ALL`].
pub static CLAIMS: [&Command; 52] = [
    &SUSPEND,
    &POWER,
    &THERMAL,
    &GPU,
    &RENDERER,
    &CURSOR_PLANE,
    &POINTER_LATENCY,
    &TOUCHPAD_LATENCY,
    &GESTURES_PLAYED,
    &CLICKS,
    &POINTER_MOTIONS,
    &DRAWING,
    &OVERVIEW,
    &OVERVIEW_POINTER,
    &WINDOW_SWITCHER,
    &WORKSPACE_SWITCH,
    &WORKSPACE_SWIPE,
    &FILES_RESIZE,
    &FILES_RESIZE_REFERENCE,
    &TYPED_AT_ONCE,
    &CLICKED_AT_ONCE,
    &APP_MOTION,
    &CLICK_AFTER_DRAG,
    &LID,
    &CAMERA,
    &CAMERA_PATH,
    &CAMERA_RECORD,
    &SOUND,
    &WIFI,
    &IDLE_MEMORY,
    &ROLLBACK_TRIAL,
    &ROLLBACK,
    &BOOT_AUTHORITY,
    &UNLOCK_POLICY,
    &TPM_PARAMETERS,
    &IDLE_LIT,
    &IDLE_BLANKED,
    &ATTACK_SURFACE,
    &APP_MEMORY,
    &APP_STARTS,
    &APP_STARTS_UNCACHED,
    &APP_SEARCHES,
    &STORM,
    &SEAL_OPENING,
    &MEMORY_OVERWRITE,
    &RESTORE_RATE,
    &UNDRIVEN_GRAPHICS,
    &DMABUF,
    &TYPING,
    &SCROLLING,
    &OVERVIEW_SHADERS,
    &DELAY_ACCOUNTING,
];

/// What a bomb of the `storm` claim describes it is.
const BOMBED: &str = "A process of the storm claim's fork bomb, which the claim starts: never \
                      asked by a person.";

/// `bomb`: one process of the `storm` claim's fork bomb, which starts two
/// of itself and ends ([`crate::claims::storm`]).
pub static BOMB: Command = Command {
    description: BOMBED,
    exits: &EXITS,
    shown: false,
    ..Command::named(storm::BOMB, "Start two of itself and end")
};

/// `bomb-fed`: a bomb's unit's own process, which keeps starting trees of
/// bombs ([`crate::claims::storm`]).
pub static BOMB_FED: Command = Command {
    description: BOMBED,
    exits: &EXITS,
    shown: false,
    ..Command::named(storm::FED, "Keep starting trees of bombs")
};

/// What a capture describes it is.
const CAPTURED: &str = "Its archive is written only after a privacy check found no \
                        identifier of the machine in it; its record is said to the machine's \
                        journal and written to standard output as one JSON line.";

/// The flags of `capture frames`: the numbers of the claims it runs.
static FRAMED: [&Flag; 3] = [&SAMPLES, &CYCLES, &ROOT_DIRECTORY];

/// A capture of a topic that takes no number.
const fn captured(topic: Topic, summary: &'static str) -> Command {
    Command {
        description: CAPTURED,
        flags: &ROOT_ALONE,
        exits: &EXITS,
        ..Command::named(topic.word(), summary)
    }
}

/// `capture firmware`.
pub static FIRMWARE: Command = captured(Topic::Firmware, "Capture the firmware's versions");
/// `capture display`.
pub static DISPLAY: Command = captured(Topic::Display, "Capture the panel and its connectors");
/// `capture frames`.
pub static FRAMES: Command = Command {
    flags: &FRAMED,
    ..captured(
        Topic::Frames,
        "Capture the frame traces of the latency and animation claims",
    )
};
/// `capture input`.
pub static INPUT: Command = captured(Topic::Input, "Capture the input devices' descriptions");
/// `capture power`.
pub static POWER_FILES: Command = captured(Topic::Power, "Capture the power and thermal files");
/// `capture kms`.
pub static KMS: Command = captured(
    Topic::Kms,
    "Capture the DRM devices' planes, properties and formats",
);
/// `capture suspend`.
pub static SLEEP_TIMELINE: Command = Command {
    flags: &SLEEPS,
    ..captured(Topic::Suspend, "Capture the sleeps' timeline")
};
/// `capture gestures`.
pub static GESTURES: Command = Command {
    flags: &TIMED,
    ..captured(
        Topic::Gestures,
        "Capture the touchpad's and the keyboard's reports of a script's gestures",
    )
};
/// `capture tpm`.
pub static TPM: Command = captured(
    Topic::Tpm,
    "Capture the TPM's event logs, PCRs and fixed properties",
);
/// `capture variables`.
pub static VARIABLES: Command = captured(
    Topic::Variables,
    "Capture the firmware's Secure Boot and boot variables",
);
/// `capture sound`.
pub static SOUND_CARDS: Command = captured(
    Topic::Sound,
    "Capture the sound cards, their codecs and their use cases",
);
/// `capture camera`.
pub static CAMERAS: Command = captured(
    Topic::Camera,
    "Capture the cameras' descriptors and formats",
);
/// `capture wifi`.
pub static RADIOS: Command = captured(Topic::Wifi, "Capture the Wi-Fi radios' capabilities");
/// `capture devices`.
pub static DEVICES: Command = captured(Topic::Devices, "Capture the PCI and USB trees");
/// `capture kdf`.
pub static KDF: Command = captured(Topic::Kdf, "Capture Argon2id's time");

/// The topics' commands, in the order of [`Topic::ALL`].
pub static TOPICS: [&Command; 15] = [
    &FIRMWARE,
    &DISPLAY,
    &FRAMES,
    &INPUT,
    &POWER_FILES,
    &KMS,
    &SLEEP_TIMELINE,
    &GESTURES,
    &TPM,
    &VARIABLES,
    &SOUND_CARDS,
    &CAMERAS,
    &RADIOS,
    &DEVICES,
    &KDF,
];

/// `capture`: what the machine's hardware is, by topic.
pub static CAPTURE: Command = Command {
    description: "Captures what the machine's hardware is, a topic a run, into an archive \
                  under /run/atomos-hardware-harness that the controller pulls.",
    commands: &TOPICS,
    exits: &EXITS,
    ..Command::named("capture", "Capture what the machine's hardware is")
};

/// `list`: every claim's word, then every capture's.
pub static LIST: Command = Command {
    description: "Writes every claim's word, one a line, then every capture's.",
    exits: &WRITTEN,
    ..Command::named("list", "List the claims and the captures")
};

/// What `sweep` ends with: 0, or 1 where what the gone runs left was not
/// taken away ([`crate::command::swept`]).
static SWEPT: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// `sweep`: what the claims' runs that are gone left in tracefs taken
/// away, which the unit that runs a claim asks once it stopped
/// ([`crate::command::swept`]).
pub static SWEEP: Command = Command {
    description: "Takes away what the claims' runs that are gone left in the machine's \
                  tracefs, and says so on standard error: the unit that runs a claim asks it \
                  once it stopped, whatever stopped it.",
    flags: &ROOT_ALONE,
    exits: &SWEPT,
    ..Command::named("sweep", "Take away what gone runs left in tracefs")
};

/// `script`: the script `capture gestures` records the person following.
pub static SCRIPT: Command = Command {
    description: "Writes the script capture gestures records the person at the machine \
                  following, for the seconds the recording takes, for whoever shows it them.",
    flags: &[&SECONDS],
    exits: &WRITTEN,
    ..Command::named("script", "Write the gestures' script")
};

/// Every command beneath the root: the claims, then `capture`, `list`,
/// `sweep` and `script`, and the storm's bombs, which no person sees.
static COMMANDS: [&Command; 58] = [
    &SUSPEND,
    &POWER,
    &THERMAL,
    &GPU,
    &RENDERER,
    &CURSOR_PLANE,
    &POINTER_LATENCY,
    &TOUCHPAD_LATENCY,
    &GESTURES_PLAYED,
    &CLICKS,
    &POINTER_MOTIONS,
    &DRAWING,
    &OVERVIEW,
    &OVERVIEW_POINTER,
    &WINDOW_SWITCHER,
    &WORKSPACE_SWITCH,
    &WORKSPACE_SWIPE,
    &FILES_RESIZE,
    &FILES_RESIZE_REFERENCE,
    &TYPED_AT_ONCE,
    &CLICKED_AT_ONCE,
    &APP_MOTION,
    &CLICK_AFTER_DRAG,
    &LID,
    &CAMERA,
    &CAMERA_PATH,
    &CAMERA_RECORD,
    &SOUND,
    &WIFI,
    &IDLE_MEMORY,
    &ROLLBACK_TRIAL,
    &ROLLBACK,
    &BOOT_AUTHORITY,
    &UNLOCK_POLICY,
    &TPM_PARAMETERS,
    &IDLE_LIT,
    &IDLE_BLANKED,
    &ATTACK_SURFACE,
    &APP_MEMORY,
    &APP_STARTS,
    &APP_STARTS_UNCACHED,
    &APP_SEARCHES,
    &STORM,
    &SEAL_OPENING,
    &MEMORY_OVERWRITE,
    &RESTORE_RATE,
    &UNDRIVEN_GRAPHICS,
    &DMABUF,
    &TYPING,
    &SCROLLING,
    &OVERVIEW_SHADERS,
    &DELAY_ACCOUNTING,
    &CAPTURE,
    &LIST,
    &SWEEP,
    &SCRIPT,
    &BOMB,
    &BOMB_FED,
];

/// The program.
static ROOT: Command = Command {
    description: "The hardware test harness (decision 0263): one claim asked of the machine \
                  it runs on as root, or one capture of what its hardware is. cargo xtask \
                  machine copies it to the machine under test and starts it there; a person \
                  may start it the same way.",
    commands: &COMMANDS,
    exits: &EXITS,
    ..Command::named(
        "atomos-hardware-harness",
        "Ask a machine's hardware a claim",
    )
};

#[cfg(test)]
mod tests {
    use atomos_arguments::faults;
    use atomos_testkit::command_line::started;

    use super::{APP, BOMB, BOMB_FED, CAPTURE, CLAIMS, COMMAND_LINE, LIST, SCRIPT, SWEEP, TOPICS};
    use crate::capture::Topic;
    use crate::claims::at_once::App;
    use crate::command::Claim;

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- every claim and every
    /// topic by its word, `list`, `sweep` and `script`. Oracle: specification
    /// (decision 0263: a claim's word, `Claim::word`; a topic's,
    /// `Topic::word`).
    #[test]
    fn every_claim_and_every_capture_is_its_own_command() {
        for (claim, command) in Claim::ALL.into_iter().zip(CLAIMS) {
            let invocation =
                started(&COMMAND_LINE, &[claim.word()]).unwrap_or_else(|why| panic!("{why}"));
            assert!(std::ptr::eq(invocation.command(), command), "{claim:?}");
        }
        for (topic, command) in Topic::ALL.into_iter().zip(TOPICS) {
            let invocation = started(&COMMAND_LINE, &["capture", topic.word()])
                .unwrap_or_else(|why| panic!("{why}"));
            assert_eq!(invocation.path.len(), 3);
            assert!(std::ptr::eq(invocation.path[1], &raw const CAPTURE));
            assert!(std::ptr::eq(invocation.command(), command), "{topic:?}");
        }
        for (word, command) in [
            ("list", &LIST),
            ("sweep", &SWEEP),
            ("script", &SCRIPT),
            ("bomb", &BOMB),
            ("bomb-fed", &BOMB_FED),
        ] {
            let invocation = started(&COMMAND_LINE, &[word]).unwrap_or_else(|why| panic!("{why}"));
            assert!(std::ptr::eq(invocation.command(), command));
        }
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- each app, by both
    /// claims that open one. Oracle: specification (`App::word`).
    #[test]
    fn the_claims_that_open_an_app_read_it() {
        for claim in [Claim::TypedAtOnce, Claim::ClickedAtOnce] {
            for app in App::ALL {
                let invocation = started(&COMMAND_LINE, &[claim.word(), "--app", app.word()])
                    .unwrap_or_else(|why| panic!("{why}"));
                assert_eq!(invocation.value::<App>(&APP).ok().flatten(), Some(app));
            }
        }
    }

    /// Verifies: REQ-ARG-17. Technique: partition, boundary -- each way the
    /// old reader refused, and the two it let through: a word after
    /// `list`, and `--root` to `script`. Oracle: specification (GNU's
    /// refusals; `data/bounds`; decision 0263's numbers of each topic).
    #[test]
    fn a_command_line_that_does_not_read_is_refused_in_gnu_s_words() {
        for (words, refusal) in [
            (&[][..], "missing command"),
            (&["hibernate"][..], "unknown command 'hibernate'"),
            (&["capture"][..], "missing command"),
            (&["capture", "weather"][..], "unknown command 'weather'"),
            (
                &["suspend", "--verbose"][..],
                "unrecognized option '--verbose'",
            ),
            (
                &["suspend", "--cycles"][..],
                "option '--cycles' requires an argument",
            ),
            (
                &["suspend", "--cycles", "0"][..],
                "invalid argument '0' for '--cycles': not from 1 to 10000",
            ),
            (
                &["pointer-latency", "--samples", "100001"][..],
                "invalid argument '100001' for '--samples': not from 1 to 100000",
            ),
            (
                &["power", "--seconds", "x"][..],
                "invalid argument 'x' for '--seconds': not a decimal number",
            ),
            (
                &["suspend", "--seconds", "9"][..],
                "invalid argument '9' for '--seconds': not from 10 to 86400",
            ),
            (
                &["capture", "suspend", "--seconds=5"][..],
                "invalid argument '5' for '--seconds': not from 10 to 86400",
            ),
            (
                &["suspend", "--root"][..],
                "option '--root' requires an argument",
            ),
            (&["suspend", "lid"][..], "extra operand 'lid'"),
            (&["list", "hibernate"][..], "extra operand 'hibernate'"),
            (
                &["script", "--root", "/mnt"][..],
                "unrecognized option '--root'",
            ),
            (
                &["script", "--cycles", "2"][..],
                "unrecognized option '--cycles'",
            ),
            (
                &["capture", "power", "--samples", "3"][..],
                "unrecognized option '--samples'",
            ),
            (
                &["capture", "frames", "--seconds", "30"][..],
                "unrecognized option '--seconds'",
            ),
            (
                &["capture", "gestures", "--cycles", "3"][..],
                "unrecognized option '--cycles'",
            ),
            (
                &["camera", "--cycles", "3"][..],
                "unrecognized option '--cycles'",
            ),
            (
                &["overview", "--app", "files"][..],
                "unrecognized option '--app'",
            ),
            (&["bomb", "bomb"][..], "extra operand 'bomb'"),
            (
                &["sweep", "--samples", "3"][..],
                "unrecognized option '--samples'",
            ),
            (&["sweep", "lid"][..], "extra operand 'lid'"),
        ] {
            assert_eq!(
                started(&COMMAND_LINE, words)
                    .map_err(|why| why.to_string())
                    .err(),
                Some(format!(
                    "atomos-hardware-harness {words:?} is refused by its tree: {refusal}"
                ))
            );
        }
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- every start of the harness
    /// another crate's tests hold (the controller's claims, captures and
    /// script), each crate's golden read where it lies. Oracle: specification
    /// (the tree).
    #[test]
    fn every_start_another_crate_holds_is_read_by_the_tree() {
        let held = atomos_testkit::command_line::unread_held(
            &COMMAND_LINE,
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")),
        );
        assert_eq!(held.unread, Vec::<String>::new());
        assert_eq!(held.places, ["atomos-ci/capture", "atomos-ci/claims"]);
    }
}
