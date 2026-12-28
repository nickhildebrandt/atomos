// SPDX-License-Identifier: Apache-2.0

//! The harness's command line (decision 0263), read by its tree in
//! `atomos-arguments`' model before anything is asked of the machine (the
//! owner, 2026-12-23, D-20261223-0659-4), so that `--help` and `--version`
//! are answered as every program of atomos answers them and any other
//! command line is refused in GNU's words with the usage status:
//!
//! - `atomos-hardware-harness CLAIM [OPTION]...`: one command a claim
//!   ([`crate::command::Claim`]), each taking the numbers it measures by
//!   and `--root`;
//! - `atomos-hardware-harness capture TOPIC [OPTION]...`: one command a
//!   topic beneath `capture` ([`crate::capture::Topic`]), `frames` taking
//!   the `--samples` and `--cycles` of the claims it runs, `suspend` the
//!   suspend claim's `--cycles` and `--seconds`, `gestures` the
//!   `--seconds` it records, every topic `--root`;
//! - `atomos-hardware-harness list`: the claims and the captures;
//! - `atomos-hardware-harness script [--seconds=N]`: the script `capture
//!   gestures` records.
//!
//! Each number is held to its bound where it stands (`data/bounds`, which
//! the controller is held to as well), and a sleep to the least its alarm
//! can be trusted to wake from ([`LEAST_SLEEP`]). `cargo xtask hardware`
//! (`atomos-ci`) starts it on the machine under test, one claim a run.

use std::ffi::OsStr;

use atomos_arguments::{
    Argument, Command, Exit, FAILURE, Flag, FromArgument, Kind, Program, SUCCESS, USAGE, Unreadable,
};

use crate::capture::Topic;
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
    "how many times to repeat what it does: sleep cycles, or an animation's runs",
)
.takes(Argument::new("N", Kind::Number).read_as::<Bounded<1, MOST_CYCLES>>());

/// `--seconds=N`: how long to measure.
pub static SECONDS: Flag = Flag::long(
    "seconds",
    "how long to measure, in seconds: an idle, a load, the lid's sleep or a recording",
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
    "how many samples to take: injected inputs or motions, or an animation's runs",
)
.takes(Argument::new("N", Kind::Number).read_as::<Bounded<1, MOST_SAMPLES>>());

/// The flags of a claim that measures by nothing but its machine.
static ROOT_ALONE: [&Flag; 1] = [&ROOT_DIRECTORY];

/// The flags of a claim that measures for a time.
static TIMED: [&Flag; 2] = [&SECONDS, &ROOT_DIRECTORY];

/// The flags of a claim that takes samples.
static SAMPLED: [&Flag; 2] = [&SAMPLES, &ROOT_DIRECTORY];

/// The flags of the sleeps: the suspend claim's, and their capture's.
static SLEEPS: [&Flag; 3] = [&CYCLES, &SLEEP_SECONDS, &ROOT_DIRECTORY];

/// What a claim describes it is: its record, said to the journal and
/// written to standard output as one JSON line.
const ANSWERED: &str = "Its record is said to the machine's journal and written to standard \
                        output as one JSON line; the program ends with its status.";

/// `suspend`.
pub static SUSPEND: Command = Command {
    description: ANSWERED,
    flags: &SLEEPS,
    exits: &EXITS,
    ..Command::named(
        Claim::Suspend.word(),
        "Sleep in s2idle, reach the deepest hardware state and wake",
    )
};

/// `power`.
pub static POWER: Command = Command {
    description: ANSWERED,
    flags: &TIMED,
    exits: &EXITS,
    ..Command::named(
        Claim::Power.word(),
        "Measure what the machine draws at idle",
    )
};

/// `thermal`.
pub static THERMAL: Command = Command {
    description: ANSWERED,
    flags: &TIMED,
    exits: &EXITS,
    ..Command::named(
        Claim::Thermal.word(),
        "Measure how hot the machine runs under load, and whether it throttles",
    )
};

/// `gpu`.
pub static GPU: Command = Command {
    description: ANSWERED,
    flags: &SAMPLED,
    exits: &EXITS,
    ..Command::named(
        Claim::Gpu.word(),
        "Judge that the compositor draws on the GPU",
    )
};

/// `renderer`.
pub static RENDERER: Command = Command {
    description: ANSWERED,
    flags: &ROOT_ALONE,
    exits: &EXITS,
    ..Command::named(
        Claim::Renderer.word(),
        "Judge that the compositor renders on a GPU's render node, no shader cache kept",
    )
};

/// `pointer-latency`.
pub static POINTER_LATENCY: Command = Command {
    description: ANSWERED,
    flags: &SAMPLED,
    exits: &EXITS,
    ..Command::named(
        Claim::PointerLatency.word(),
        "Judge that a pointer's motion reaches the screen within its budget",
    )
};

/// `touchpad-latency`.
pub static TOUCHPAD_LATENCY: Command = Command {
    description: ANSWERED,
    flags: &SAMPLED,
    exits: &EXITS,
    ..Command::named(
        Claim::TouchpadLatency.word(),
        "Judge that a touchpad's motion reaches the screen within its budget",
    )
};

/// `overview`.
pub static OVERVIEW: Command = Command {
    description: ANSWERED,
    flags: &SAMPLED,
    exits: &EXITS,
    ..Command::named(
        Claim::Overview.word(),
        "Judge that the overview opens at the display rate",
    )
};

/// `window-switcher`.
pub static WINDOW_SWITCHER: Command = Command {
    description: ANSWERED,
    flags: &SAMPLED,
    exits: &EXITS,
    ..Command::named(
        Claim::WindowSwitcher.word(),
        "Judge that the window switcher fades out at the display rate",
    )
};

/// `lid`.
pub static LID: Command = Command {
    description: ANSWERED,
    flags: &TIMED,
    exits: &EXITS,
    ..Command::named(
        Claim::Lid.word(),
        "Judge that closing the lid sleeps the machine and opening it wakes it",
    )
};

/// `camera`.
pub static CAMERA: Command = Command {
    description: ANSWERED,
    flags: &ROOT_ALONE,
    exits: &EXITS,
    ..Command::named(
        Claim::Camera.word(),
        "Judge that the camera is there and bound to its driver",
    )
};

/// `sound`.
pub static SOUND: Command = Command {
    description: ANSWERED,
    flags: &ROOT_ALONE,
    exits: &EXITS,
    ..Command::named(
        Claim::Sound.word(),
        "Judge that the sound card plays and records",
    )
};

/// `wifi`.
pub static WIFI: Command = Command {
    description: ANSWERED,
    flags: &ROOT_ALONE,
    exits: &EXITS,
    ..Command::named(Claim::Wifi.word(), "Judge that Wi-Fi is associated by SAE")
};

/// `rollback-trial`.
pub static ROLLBACK_TRIAL: Command = Command {
    description: ANSWERED,
    flags: &ROOT_ALONE,
    exits: &EXITS,
    ..Command::named(
        Claim::RollbackTrial.word(),
        "Put a version that cannot start on trial through the boot counting",
    )
};

/// `rollback`.
pub static ROLLBACK: Command = Command {
    description: ANSWERED,
    flags: &ROOT_ALONE,
    exits: &EXITS,
    ..Command::named(
        Claim::Rollback.word(),
        "Judge that the machine fell back to the version it ran",
    )
};

/// The claims' commands, in the order of [`Claim::ALL`].
pub static CLAIMS: [&Command; 15] = [
    &SUSPEND,
    &POWER,
    &THERMAL,
    &GPU,
    &RENDERER,
    &POINTER_LATENCY,
    &TOUCHPAD_LATENCY,
    &OVERVIEW,
    &WINDOW_SWITCHER,
    &LID,
    &CAMERA,
    &SOUND,
    &WIFI,
    &ROLLBACK_TRIAL,
    &ROLLBACK,
];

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
/// `capture bluetooth`.
pub static BLUETOOTH: Command = captured(Topic::Bluetooth, "Capture the Bluetooth adapters");
/// `capture devices`.
pub static DEVICES: Command = captured(Topic::Devices, "Capture the PCI and USB trees");
/// `capture kdf`.
pub static KDF: Command = captured(Topic::Kdf, "Capture Argon2id's time");

/// The topics' commands, in the order of [`Topic::ALL`].
pub static TOPICS: [&Command; 16] = [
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
    &BLUETOOTH,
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

/// `script`: the script `capture gestures` records the person following.
pub static SCRIPT: Command = Command {
    description: "Writes the script capture gestures records the person at the machine \
                  following, for the seconds the recording takes, for whoever shows it them.",
    flags: &[&SECONDS],
    exits: &WRITTEN,
    ..Command::named("script", "Write the gestures' script")
};

/// Every command beneath the root: the claims, then `capture`, `list` and
/// `script`.
static COMMANDS: [&Command; 18] = [
    &SUSPEND,
    &POWER,
    &THERMAL,
    &GPU,
    &RENDERER,
    &POINTER_LATENCY,
    &TOUCHPAD_LATENCY,
    &OVERVIEW,
    &WINDOW_SWITCHER,
    &LID,
    &CAMERA,
    &SOUND,
    &WIFI,
    &ROLLBACK_TRIAL,
    &ROLLBACK,
    &CAPTURE,
    &LIST,
    &SCRIPT,
];

/// The program.
static ROOT: Command = Command {
    description: "The hardware test harness (decision 0263): one claim asked of the machine \
                  it runs on as root, or one capture of what its hardware is. cargo xtask \
                  hardware copies it to the machine under test and starts it there; a person \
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

    use super::{CAPTURE, CLAIMS, COMMAND_LINE, LIST, SCRIPT, TOPICS};
    use crate::capture::Topic;
    use crate::command::Claim;

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- every claim and every
    /// topic by its word, `list` and `script`. Oracle: specification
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
        for (word, command) in [("list", &LIST), ("script", &SCRIPT)] {
            let invocation = started(&COMMAND_LINE, &[word]).unwrap_or_else(|why| panic!("{why}"));
            assert!(std::ptr::eq(invocation.command(), command));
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
}
