// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask trace`, `animation`, `latency` and `frame`:
//! the fluidity harness of the atomos Desktop, declared for the tree; the
//! driver runs them (`atomos_ci::frametrace`).

use std::ffi::OsStr;

use atomos_arguments::{
    Argument, Arity, Command, Exit, Flag, FromArgument, Kind, Operand, Reach, Relation, Unreadable,
};
use atomos_frametrace::marker::Marker;
use atomos_frametrace::tracefs;

use crate::grammar::{AGAIN, DONE, DRY_RUN, FAILED, OUTPUT, PARTLY, RECORDS, USAGE};

/// What the recorder's commands exit with: 0 done, 2 tracefs or the file
/// could not be read or written, 3 the command line refused.
pub static RECORDER_EXITS: &[&Exit] = &[&DONE, &PARTLY, &USAGE];

/// What the judges exit with: 0 passed, 1 failed, 2 the input was wrong,
/// 3 the command line refused, 75 too noisy: run again.
pub static JUDGES_EXITS: &[&Exit] = &[&DONE, &FAILED, &PARTLY, &USAGE, &AGAIN];

/// `--tracefs`: where tracefs is mounted, by default where the harness
/// mounts it.
pub static TRACEFS: Flag = Flag::long("tracefs", "where tracefs is mounted")
    .takes(Argument::of(Kind::Directory))
    .default(tracefs::ROOT);

/// `--buffer`: the trace's buffer per CPU (the harness's
/// `atomos_frametrace::tracefs::BUFFER_KIB` by default).
pub static BUFFER: Flag = Flag::long(
    "buffer",
    "the trace's buffer per CPU, a whole number of KiB, MiB or GiB",
)
.takes(Argument::read::<Kibibytes>())
.default("64MiB");

/// `--trigger`: a reference animation asked for, by its name.
pub static TRIGGER: Flag = Flag::long(
    "trigger",
    "mark a reference animation asked for, by its name: 1 to 64 lower-case letters, digits and \
     hyphens",
)
.takes(Argument::read::<Trigger>());

/// `--input`: the kind of input marked, or measured.
pub static INPUT: Flag =
    Flag::long("input", "the kind of input injected").takes(Argument::choice::<InputKind>("KIND"));

/// `--duration`: how long the animation takes from its trigger.
pub static DURATION: Flag = Flag::long(
    "duration",
    "how long the animation takes from its trigger, a whole number of ms or s: every blank in \
     that time without a new frame is dropped",
)
.takes(Argument::read::<Milliseconds>());

/// `--refresh`: the mode's refresh rate.
pub static REFRESH: Flag = Flag::long(
    "refresh",
    "the mode's refresh rate, a whole number of mHz or Hz, which the blanks keep to a \
     microsecond",
)
.takes(Argument::read::<Millihertz>());

/// `--slack-baseline`: the last release's median slack.
pub static SLACK_BASELINE: Flag = Flag::long(
    "slack-baseline",
    "the last release's median slack, a whole number of us, ms or s, which the batch's may \
     pass by a millisecond at the most",
)
.takes(Argument::read::<Microseconds>());

/// `--recorded`: dropped frames said, not failed.
pub static RECORDED: Flag = Flag::long(
    "recorded",
    "say dropped frames and fail on none (120 Hz until calibrated)",
);

/// One trace.
pub const ONE_TRACE: Operand = Operand::new(
    Argument::new("TRACE", Kind::Path),
    Arity::One,
    "a trace the harness wrote",
);

/// The traces of a batch.
pub const TRACES: Operand = Operand::new(
    Argument::new("TRACE", Kind::Path),
    Arity::Some,
    "a trace of one run",
);

/// `trace create`: the kernel's trace of the display set up and started.
pub static TRACE_CREATE: Command = Command {
    description: "In the guest, as root: the trace's events and probes set, its buffer sized and \
                  emptied, and the trace started, the start marked. With -n each step is \
                  said, none taken.",
    flags: &[&DRY_RUN, &TRACEFS, &BUFFER],
    exits: RECORDER_EXITS,
    reach: Reach::Beyond,
    ..Command::named(
        "create",
        "Set up and start the kernel's trace of the display",
    )
};

/// `trace add`: a moment marked in the trace.
pub static TRACE_ADD: Command = Command {
    description: "In the guest, as root: --trigger marks a reference animation asked for, \
                  --input an input injected. With -n the mark is said, not written.",
    flags: &[&DRY_RUN, &TRACEFS, &TRIGGER, &INPUT],
    relations: &[
        Relation::Conflicts(&TRIGGER, &INPUT),
        Relation::AtLeastOne(&[&TRIGGER, &INPUT]),
    ],
    exits: RECORDER_EXITS,
    reach: Reach::Beyond,
    ..Command::named(
        "add",
        "Mark a moment in the trace: an animation asked for, or an input",
    )
};

/// `trace write`: the trace stopped, written out, and what `create` set
/// taken away.
pub static TRACE_WRITE: Command = Command {
    description: "In the guest, as root: the trace is kept where -o names, and what create set \
                  is taken away even where something failed. With -n each step is said, none \
                  taken.",
    flags: &[&DRY_RUN, &TRACEFS, &OUTPUT],
    relations: &[Relation::AtLeastOne(&[&OUTPUT])],
    exits: RECORDER_EXITS,
    reach: Reach::Beyond,
    ..Command::named(
        "write",
        "Stop the trace, write it out, and take away what create set",
    )
};

/// `trace verify`: a trace of a stretch of idle held to no flip at all.
pub static TRACE_VERIFY: Command = Command {
    operands: &[ONE_TRACE],
    exits: JUDGES_EXITS,
    ..Command::named(
        "verify",
        "Hold a trace of a stretch of idle to no flip at all",
    )
};

/// The noun `trace`.
pub static TRACE: Command = Command {
    commands: &[&TRACE_CREATE, &TRACE_ADD, &TRACE_WRITE, &TRACE_VERIFY],
    ..Command::named(
        "trace",
        "The kernel's trace of the display, recorded in a guest",
    )
};

/// `animation verify`: the runs of one reference animation judged.
pub static ANIMATION_VERIFY: Command = Command {
    flags: &[&DURATION, &REFRESH, &SLACK_BASELINE, &RECORDED],
    operands: &[TRACES],
    relations: &[Relation::AtLeastOne(&[&DURATION])],
    exits: JUDGES_EXITS,
    ..Command::named(
        "verify",
        "Judge the runs of one reference animation, a trace each",
    )
};

/// The noun `animation`.
pub static ANIMATION: Command = Command {
    commands: &[&ANIMATION_VERIFY],
    ..Command::named("animation", "A reference animation's runs")
};

/// `latency verify`: input to latch over the inputs marked.
pub static LATENCY_VERIFY: Command = Command {
    flags: &[&INPUT],
    operands: &[TRACES],
    relations: &[Relation::AtLeastOne(&[&INPUT])],
    exits: JUDGES_EXITS,
    ..Command::named(
        "verify",
        "Judge input to latch over the inputs the traces marked",
    )
};

/// The noun `latency`.
pub static LATENCY: Command = Command {
    commands: &[&LATENCY_VERIFY],
    ..Command::named("latency", "Input to latch, over the inputs marked")
};

/// `frame verify`: the compositor's frame records held to the trace.
pub static FRAME_VERIFY: Command = Command {
    flags: &[&RECORDS],
    operands: &[ONE_TRACE],
    relations: &[Relation::AtLeastOne(&[&RECORDS])],
    description: "Holds the compositor's frame records, its entries as journalctl \
                  --namespace=atomos-record --output=json --all writes them, to the trace of \
                  the same run.",
    exits: JUDGES_EXITS,
    ..Command::named(
        "verify",
        "Hold the compositor's frame records to the trace of their run",
    )
};

/// The noun `frame`.
pub static FRAME: Command = Command {
    commands: &[&FRAME_VERIFY],
    ..Command::named("frame", "The compositor's frame records")
};

/// The kind of input a mark names or a latency is measured over, as the
/// command line names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputKind {
    /// A key.
    Key,
    /// A pointer's motion.
    Motion,
}

atomos_arguments::choice!(InputKind { ["key"] => Key, ["motion"] => Motion });

/// A trigger's mark, its name held to what a mark may carry where the
/// command line is read, by the harness's own reading (`Marker::trigger`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trigger(pub Marker);

impl FromArgument for Trigger {
    const KIND: Kind = Kind::Name("trigger");

    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        let name = word
            .to_str()
            .ok_or_else(|| Unreadable::because("not UTF-8"))?;
        Marker::trigger(name)
            .map(Self)
            .map_err(|error| Unreadable::because(atomos_error::said(&error)))
    }
}

/// A quantity as the configuration writes one (CLI-029): a whole number --
/// no sign, no space, no point, no leading zero -- then its unit, the
/// longest of `units` that ends the word, each with its factor in the unit
/// the harness counts in; `expected` says what a word that is none should
/// have been.
fn quantity(word: &OsStr, units: &[(&str, u64)], expected: &str) -> Result<u32, Unreadable> {
    let text = word
        .to_str()
        .ok_or_else(|| Unreadable::because("not UTF-8"))?;
    units
        .iter()
        .filter(|(unit, _)| text.ends_with(unit))
        .max_by_key(|(unit, _)| unit.len())
        .and_then(|(unit, factor)| {
            let digits = &text[..text.len() - unit.len()];
            let whole = !digits.is_empty()
                && digits.bytes().all(|byte| byte.is_ascii_digit())
                && (digits == "0" || !digits.starts_with('0'));
            whole
                .then(|| digits.parse::<u64>().ok())
                .flatten()?
                .checked_mul(*factor)
        })
        .and_then(|counted| u32::try_from(counted).ok())
        .ok_or_else(|| Unreadable::because(format!("expected {expected}")))
}

/// A size, counted in KiB: `--buffer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Kibibytes(pub u32);

impl FromArgument for Kibibytes {
    const KIND: Kind = Kind::Size;

    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        quantity(
            word,
            &[("KiB", 1), ("MiB", 1 << 10), ("GiB", 1 << 20)],
            "a whole number of KiB, MiB or GiB, such as 64MiB",
        )
        .map(Self)
    }
}

/// A duration, counted in milliseconds: `--duration`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Milliseconds(pub u32);

impl FromArgument for Milliseconds {
    const KIND: Kind = Kind::Duration;

    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        quantity(
            word,
            &[("ms", 1), ("s", 1_000)],
            "a whole number of ms or s, such as 334ms",
        )
        .map(Self)
    }
}

/// A rate, counted in millihertz: `--refresh`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Millihertz(pub u32);

impl FromArgument for Millihertz {
    const KIND: Kind = Kind::Text;

    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        quantity(
            word,
            &[("mHz", 1), ("Hz", 1_000)],
            "a whole number of mHz or Hz, such as 59951mHz",
        )
        .map(Self)
    }
}

/// A duration, counted in microseconds: `--slack-baseline`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Microseconds(pub u32);

impl FromArgument for Microseconds {
    const KIND: Kind = Kind::Duration;

    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        quantity(
            word,
            &[("us", 1), ("ms", 1_000), ("s", 1_000_000)],
            "a whole number of us, ms or s, such as 250us",
        )
        .map(Self)
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::{OsStr, OsString};
    use std::os::unix::ffi::OsStrExt;

    use atomos_arguments::FromArgument;

    use super::{Kibibytes, Microseconds, Millihertz, Milliseconds, Trigger};

    /// Verifies: CLI-021, a trigger's mark. Technique: error guessing -- a
    /// word that is no text. Oracle: specification (a mark's name is UTF-8,
    /// as the trace writes it).
    #[test]
    fn a_trigger_that_is_no_text_is_refused() {
        assert!(Trigger::from_argument(OsStr::from_bytes(b"frame\xff")).is_err());
    }

    /// Verifies: CLI-029, a quantity carries its unit. Technique: boundary
    /// -- the larger unit's factor, the longest unit that ends the word,
    /// zero, a leading zero, no digits, no unit, a sign, the type's bound.
    /// Oracle: specification (the configuration's form: a whole number,
    /// then its unit; the harness's counts in KiB, ms, mHz and us).
    #[test]
    fn a_quantity_is_a_whole_number_and_its_unit() {
        let os = |word: &str| OsString::from(word);
        assert_eq!(
            Kibibytes::from_argument(&os("64MiB")),
            Ok(Kibibytes(65_536))
        );
        assert_eq!(
            Kibibytes::from_argument(&os("1GiB")),
            Ok(Kibibytes(1 << 20))
        );
        assert_eq!(Kibibytes::from_argument(&os("0KiB")), Ok(Kibibytes(0)));
        assert_eq!(
            Milliseconds::from_argument(&os("334ms")),
            Ok(Milliseconds(334))
        );
        assert_eq!(
            Milliseconds::from_argument(&os("3s")),
            Ok(Milliseconds(3_000))
        );
        assert_eq!(
            Millihertz::from_argument(&os("59951mHz")),
            Ok(Millihertz(59_951))
        );
        assert_eq!(
            Millihertz::from_argument(&os("60Hz")),
            Ok(Millihertz(60_000))
        );
        assert_eq!(
            Microseconds::from_argument(&os("250us")),
            Ok(Microseconds(250))
        );
        assert_eq!(
            Microseconds::from_argument(&os("2ms")),
            Ok(Microseconds(2_000))
        );
        assert_eq!(
            Microseconds::from_argument(&os("1s")),
            Ok(Microseconds(1_000_000))
        );
        for word in [
            "", "ms", "1.5ms", "+3ms", "03ms", "3", "3 ms", "3min", "4294968s",
        ] {
            assert!(Milliseconds::from_argument(&os(word)).is_err(), "{word:?}");
        }
        assert!(Kibibytes::from_argument(OsStr::from_bytes(b"\xff1KiB")).is_err());
    }
}
