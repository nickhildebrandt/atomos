// SPDX-License-Identifier: Apache-2.0

//! The updater's command line, `atomos-update COMMAND`: the part of the
//! program that runs (decisions 0067, 0078, 0097, 0098 and 0099), read by
//! its tree in `atomos-arguments`' model before anything starts (the
//! owner, 2026-12-23, D-20261223-0659-4), so that `--help` and `--version`
//! are answered as every program of atomos answers them and any other word
//! is refused in GNU's words with the usage status. What each part does is
//! [`crate::program`]'s table.
//!
//! The tree is the one list the program is started by: [`mode`] reads an
//! invocation as the [`Mode`] it runs in, and each mode says who starts it
//! ([`Mode::starter`]) -- a unit or the udev rule the updates module
//! writes, or a person -- which the module's test holds every file it
//! writes to, both ways.

use atomos_arguments::{
    Argument, Arity, Choice, Command, Exit, FAILURE, Invocation, Kind, Operand, Program, SUCCESS,
    USAGE,
};

use crate::machine::SlotName;
use crate::program::REFUSED;

/// The updater's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// 3: `take` took nothing, and nothing is wrong with the machine
/// ([`REFUSED`]).
static TOOK_NOTHING: Exit = Exit {
    status: REFUSED,
    meaning: "took nothing: the push was refused, and nothing is wrong with the machine",
};

/// 255: `marked-good` could not say whether the version that runs is
/// marked good.
static UNSAID: Exit = Exit {
    status: 255,
    meaning: "unsaid: whether the version that runs is marked good could not be read",
};

/// Every status the program ends with.
static EXITS: [&Exit; 5] = [&SUCCESS, &FAILURE, &USAGE, &TOOK_NOTHING, &UNSAID];

/// What a part ends with that neither takes a push nor judges a mark.
static ENDS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Writes a newer version an administrator pushes into the machine's free slot, \
                  receives the push, reports what the machine is, holds and raises the minimum \
                  version, falls back from a version on trial, says what the velocity brake \
                  counts and what udev links the slots by. Its units and its udev rule start \
                  each part; a person asks the brake. What it says goes to the journal, what \
                  it answers to its standard output.",
    commands: &[
        &TAKE,
        &REPORT,
        &RECEIVE,
        &FLOOR,
        &HARDWARE,
        &TRIAL,
        &MARKED_GOOD,
        &BRAKE,
        &SLOT_OF,
    ],
    exits: &EXITS,
    ..Command::named("atomos-update", "Write and keep the machine's versions")
};

/// `take SLOT`.
pub static TAKE: Command = Command {
    description: "Writes what an administrator pushes over the connection on its standard \
                  input and output into the slot, which has to be the free one, and says the \
                  verdict on the connection last: 3 where it took nothing and nothing is wrong \
                  with the machine.",
    operands: &[Operand::new(
        Argument::choice::<SlotName>("SLOT"),
        Arity::One,
        "the slot written into",
    )],
    exits: &[&SUCCESS, &FAILURE, &USAGE, &TOOK_NOTHING],
    ..Command::named("take", "Write a pushed version into a slot")
};

/// `report`.
pub static REPORT: Command = Command {
    description: "Says what the machine is on its standard output, the connection its unit \
                  accepted.",
    exits: &ENDS,
    ..Command::named("report", "Say what the machine is")
};

/// `receive`.
pub static RECEIVE: Command = Command {
    description: "Completes mutual TLS on the connection on its standard input and hands it to \
                  the free slot's push socket or to the report's.",
    exits: &ENDS,
    ..Command::named("receive", "Receive an administrator's connection")
};

/// `floor held`.
pub static FLOOR_HELD: Command = Command {
    description: "Holds the version that runs to the minimum version the TPM holds and to the \
                  last version marked good.",
    exits: &ENDS,
    ..Command::named("held", "Hold the version that runs to the minimum")
};

/// `floor record`.
pub static FLOOR_RECORD: Command = Command {
    description: "Records the version that runs, marked good, in the TPM beside the minimum.",
    exits: &ENDS,
    ..Command::named("record", "Record the version marked good")
};

/// `floor raise`.
pub static FLOOR_RAISE: Command = Command {
    description: "Says on its standard output the count the TPM's counter is raised to: the day \
                  of the version that runs.",
    exits: &ENDS,
    ..Command::named("raise", "Say what the minimum is raised to")
};

/// `floor`.
pub static FLOOR: Command = Command {
    commands: &[&FLOOR_HELD, &FLOOR_RECORD, &FLOOR_RAISE],
    exits: &ENDS,
    ..Command::named("floor", "Hold, record and raise the minimum version")
};

/// `hardware`.
pub static HARDWARE: Command = Command {
    description: "Reads the hardware the machine has and records it for the writer, and holds \
                  it to the floor its image carries.",
    exits: &ENDS,
    ..Command::named("hardware", "Record the machine's hardware")
};

/// `trial`.
pub static TRIAL: Command = Command {
    description: "Leaves the reason to start the machine again into the version that keeps a \
                  try, where the boot that runs is on trial.",
    exits: &ENDS,
    ..Command::named("trial", "Fall back from a version on trial")
};

/// `marked-good`.
pub static MARKED_GOOD: Command = Command {
    description: "Ends 0 where the version that runs is marked good, 1 where it is on trial or \
                  marked bad, and 255 where that cannot be said.",
    exits: &[&SUCCESS, &FAILURE, &USAGE, &UNSAID],
    ..Command::named(
        "marked-good",
        "Say whether the version that runs is marked good",
    )
};

/// How `brake` shows what the velocity brake counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    /// What the units do to the ledger's anchor in the TPM.
    Anchor,
    /// Its metric families, answered by `io.systemd.Metrics` on the
    /// connection its standard input and output are.
    Metrics,
}

/// The views by their words.
impl Choice for View {
    const NAMES: &'static [&'static [&'static str]] = &[&["anchor"], &["metrics"]];
    const VALUES: &'static [Self] = &[Self::Anchor, Self::Metrics];
}

/// `brake [VIEW]`.
pub static BRAKE: Command = Command {
    description: "Says on its standard output what the velocity brake counts, from the ledger on \
                  the ESP, which it reads and never writes: for a person, the alerts first, \
                  then each class's limits and counts, then the plans and releases.",
    operands: &[Operand::new(
        Argument::choice::<View>("VIEW"),
        Arity::Optional,
        "anchor: what the brake's unit does to the ledger's anchor in the TPM; metrics: the \
         same as metric families, by io.systemd.Metrics on the connection",
    )],
    exits: &ENDS,
    ..Command::named("brake", "Say what the velocity brake counts")
};

/// `slot-of DEVICE`.
pub static SLOT_OF: Command = Command {
    description: "Says ATOMOS_SLOT=LINK where the device is one of the slots' partitions of the \
                  disk the machine started from, nothing for any other; ends 0 always.",
    operands: &[Operand::new(
        Argument::new("DEVICE", Kind::Text).read_as::<String>(),
        Arity::One,
        "the kernel's name of the device, as udev hands it",
    )],
    exits: &ENDS,
    ..Command::named("slot-of", "Say what udev links a device by")
};

/// The slots by their words, each its own ([`SlotName::word`]).
impl Choice for SlotName {
    const NAMES: &'static [&'static [&'static str]] =
        &[&[SlotName::ALL[0].word()], &[SlotName::ALL[1].word()]];
    const VALUES: &'static [Self] = &SlotName::ALL;
}

/// Who starts the program in a mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Starter {
    /// A unit the updates module writes.
    Unit,
    /// The udev rule the updates module writes.
    Udev,
    /// A person or a test, on the machine.
    Person,
}

/// A mode the program runs in: a command of the tree, and for `brake` its
/// view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// `take SLOT`.
    Take,
    /// `report`.
    Report,
    /// `receive`.
    Receive,
    /// `floor held`.
    FloorHeld,
    /// `floor record`.
    FloorRecord,
    /// `floor raise`.
    FloorRaise,
    /// `hardware`.
    Hardware,
    /// `trial`.
    Trial,
    /// `marked-good`.
    MarkedGood,
    /// `brake`.
    Brake,
    /// `brake anchor`.
    BrakeAnchor,
    /// `brake metrics`.
    BrakeMetrics,
    /// `slot-of DEVICE`.
    SlotOf,
}

impl Mode {
    /// Every mode, once.
    pub const ALL: [Self; 13] = [
        Self::Take,
        Self::Report,
        Self::Receive,
        Self::FloorHeld,
        Self::FloorRecord,
        Self::FloorRaise,
        Self::Hardware,
        Self::Trial,
        Self::MarkedGood,
        Self::Brake,
        Self::BrakeAnchor,
        Self::BrakeMetrics,
        Self::SlotOf,
    ];

    /// Who starts the program in it: `slot-of` the udev rule, `brake`
    /// for its count a person, every other a unit.
    #[must_use]
    pub const fn starter(self) -> Starter {
        match self {
            Self::SlotOf => Starter::Udev,
            Self::Brake => Starter::Person,
            _ => Starter::Unit,
        }
    }
}

/// The mode `invocation` starts the program in; none where it names no
/// command of the tree's that runs, which the tree's reading never gives.
#[must_use]
pub fn mode(invocation: &Invocation) -> Option<Mode> {
    let command = invocation.command();
    let modes: [(&Command, Mode); 11] = [
        (&TAKE, Mode::Take),
        (&REPORT, Mode::Report),
        (&RECEIVE, Mode::Receive),
        (&FLOOR_HELD, Mode::FloorHeld),
        (&FLOOR_RECORD, Mode::FloorRecord),
        (&FLOOR_RAISE, Mode::FloorRaise),
        (&HARDWARE, Mode::Hardware),
        (&TRIAL, Mode::Trial),
        (&MARKED_GOOD, Mode::MarkedGood),
        (&SLOT_OF, Mode::SlotOf),
        (&BRAKE, Mode::Brake),
    ];
    let (_, found) = modes
        .into_iter()
        .find(|(named, _)| std::ptr::eq(command, *named))?;
    if found != Mode::Brake {
        return Some(found);
    }
    match invocation.operand::<View>(0).ok()?.first() {
        None => Some(Mode::Brake),
        Some(View::Anchor) => Some(Mode::BrakeAnchor),
        Some(View::Metrics) => Some(Mode::BrakeMetrics),
    }
}

/// The slot `take` was given; none where its operand is not one, which
/// the tree's reading never gives.
#[must_use]
pub fn slot(invocation: &Invocation) -> Option<SlotName> {
    invocation.operand::<SlotName>(0).ok()?.first().copied()
}

/// The device `slot-of` was given; none where it was given none, which
/// the tree's reading never gives.
#[must_use]
pub fn device(invocation: &Invocation) -> Option<String> {
    invocation.operand::<String>(0).ok()?.into_iter().next()
}

#[cfg(test)]
mod tests {
    use atomos_arguments::{Invocation, faults};
    use atomos_testkit::command_line::started;

    use super::{COMMAND_LINE, Mode, Starter, device, mode, slot};
    use crate::machine::SlotName;

    /// Words that start the program in every mode, in the order of
    /// [`Mode::ALL`].
    const STARTING: [(&[&str], Mode); 13] = [
        (&["take", "b"], Mode::Take),
        (&["report"], Mode::Report),
        (&["receive"], Mode::Receive),
        (&["floor", "held"], Mode::FloorHeld),
        (&["floor", "record"], Mode::FloorRecord),
        (&["floor", "raise"], Mode::FloorRaise),
        (&["hardware"], Mode::Hardware),
        (&["trial"], Mode::Trial),
        (&["marked-good"], Mode::MarkedGood),
        (&["brake"], Mode::Brake),
        (&["brake", "anchor"], Mode::BrakeAnchor),
        (&["brake", "metrics"], Mode::BrakeMetrics),
        (&["slot-of", "vda2"], Mode::SlotOf),
    ];

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- every mode, each by
    /// its words, a slot of each name, a device. Oracle: specification
    /// (decision 0067's parts, the program's table; every mode once, and
    /// started by the udev rule only for `slot-of` and by a person only
    /// for the brake's count, REQ-UPDATE-112).
    #[test]
    fn every_mode_is_reached_by_its_words_and_says_who_starts_it() {
        let reached: Vec<Mode> = STARTING
            .iter()
            .map(|(words, expected)| {
                let invocation =
                    started(&COMMAND_LINE, words).unwrap_or_else(|why| panic!("{why}"));
                assert_eq!(mode(&invocation), Some(*expected), "{words:?}");
                *expected
            })
            .collect();
        assert_eq!(reached, Mode::ALL);
        for slot_name in SlotName::ALL {
            let invocation = started(&COMMAND_LINE, &["take", slot_name.word()])
                .unwrap_or_else(|why| panic!("{why}"));
            assert_eq!(slot(&invocation), Some(slot_name));
        }
        let invocation =
            started(&COMMAND_LINE, &["slot-of", "%k"]).unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(device(&invocation), Some("%k".to_owned()));
        let starters: Vec<(Mode, Starter)> = Mode::ALL
            .into_iter()
            .filter(|mode| mode.starter() != Starter::Unit)
            .map(|mode| (mode, mode.starter()))
            .collect();
        assert_eq!(
            starters,
            [
                (Mode::Brake, Starter::Person),
                (Mode::SlotOf, Starter::Udev)
            ]
        );
    }

    /// Verifies: REQ-ARG-17. Technique: partition -- no command, an
    /// unknown one, a command missing beneath `floor`, an unknown one
    /// there, a missing and an extra operand, a slot and a view of no
    /// word. Oracle: specification (GNU's refusals, as `atomos-arguments`
    /// words them).
    #[test]
    fn every_wrong_command_line_is_refused_in_gnu_s_words() {
        let cases: [(&[&str], &str); 8] = [
            (&[], "missing command"),
            (&["upgrade"], "unknown command 'upgrade'"),
            (&["floor"], "missing command"),
            (&["floor", "lower"], "unknown command 'lower'"),
            (&["take"], "missing slot operand"),
            (&["report", "now"], "extra operand 'now'"),
            (
                &["take", "c"],
                "invalid argument 'c' for 'SLOT'\nValid arguments are:\n  - 'a'\n  - 'b'",
            ),
            (
                &["brake", "show"],
                "invalid argument 'show' for 'VIEW'\nValid arguments are:\n  - 'anchor'\n  - \
                 'metrics'",
            ),
        ];
        for (words, why) in cases {
            let refused = started(&COMMAND_LINE, words)
                .err()
                .map(|why| why.to_string());
            let said = refused
                .as_deref()
                .and_then(|refused| refused.split_once("is refused by its tree: "))
                .map(|(_, why)| why);
            assert_eq!(said, Some(why), "{words:?}: {refused:?}");
        }
    }

    /// Verifies: REQ-ARG-17. Technique: boundary -- an invocation of the
    /// root, of `take` and of `slot-of` with no operand, which only a
    /// hand-made invocation is. Oracle: specification (no mode, no slot,
    /// no device: the program ends with the usage status).
    #[test]
    fn an_invocation_the_tree_never_gives_starts_no_mode() {
        let of = |command| Invocation {
            path: vec![COMMAND_LINE.root, command],
            given: Vec::new(),
            operands: Vec::new(),
            assigned: Vec::new(),
        };
        let root = Invocation {
            path: vec![COMMAND_LINE.root],
            given: Vec::new(),
            operands: Vec::new(),
            assigned: Vec::new(),
        };
        assert_eq!(mode(&root), None);
        assert_eq!(slot(&of(&super::TAKE)), None);
        assert_eq!(device(&of(&super::SLOT_OF)), None);
    }
}
