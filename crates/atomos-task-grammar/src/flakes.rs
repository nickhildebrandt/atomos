// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask __flakes`: a test program entered under a
//! round's conditions, the flakes stage's, declared for the tree; the
//! driver runs them (`atomos_ci::flakes`).

use std::ffi::OsStr;

use atomos_arguments::{
    Argument, Arity, Command, Flag, FromArgument, Kind, Operand, Order, Relation, Unreadable,
};

use crate::grammar::BECOMING_EXITS;
use crate::programs::{NETWORK, PORTS};

/// `__flakes`: the stage's own steps a run starts, which no person types.
pub static FLAKES: Command = Command {
    shown: false,
    commands: &[&ENTER],
    ..Command::named("__flakes", "The flakes stage's own steps")
};

/// `--group`: the control group the program is moved into first.
pub static GROUP: Flag = Flag::long(
    "group",
    "the control group it is moved into first, its directory in the unified hierarchy",
)
.takes(Argument::new("DIRECTORY", Kind::Path));

/// `--umask`: the mask of permissions.
pub static UMASK: Flag = Flag::long("umask", "the mask of permissions, in octal, at most 777")
    .takes(Argument::new("MASK", Kind::Text).read_as::<Mask>());

/// `--zone`: the zone, `TZ`.
pub static ZONE: Flag = Flag::long("zone", "the zone it runs in, as TZ names it")
    .takes(Argument::new("ZONE", Kind::Text).read_as::<String>());

/// `--temporary`: the temporary directory, `TMPDIR`.
pub static TEMPORARY: Flag = Flag::long("temporary", "the temporary directory it is given, TMPDIR")
    .takes(Argument::new("DIRECTORY", Kind::Path));

/// `--descriptors`: the soft limit of open files.
pub static DESCRIPTORS: Flag = Flag::long(
    "descriptors",
    "the soft limit of open files it runs under, above 0",
)
.takes(Argument::new("COUNT", Kind::Number).read_as::<Descriptors>());

/// `--bus-delays`: the seed the program's buses of its own draw their
/// delays from.
pub static BUS_DELAYS: Flag = Flag::long(
    "bus-delays",
    "the seed its buses of its own draw their delays from",
)
.takes(Argument::new("SEED", Kind::Text).read_as::<String>());

/// `__flakes enter`: a test program started under a round's conditions.
pub static ENTER: Command = Command {
    description: "Sets the round's conditions on this process -- its control group, its mask, its \
                  network, the machine's where none is named, and its ports, its zone, its \
                  temporary directory, its soft limit of open files and the seed of its buses' \
                  delays -- marks every descriptor above the standard streams close-on-exec, and \
                  becomes PROGRAM, through prlimit where the limit is lowered: it ends as the \
                  program does, or 126 where a condition could not be set.",
    order: Order::RequireOrder,
    flags: &[
        &GROUP,
        &UMASK,
        &NETWORK,
        &PORTS,
        &ZONE,
        &TEMPORARY,
        &DESCRIPTORS,
        &BUS_DELAYS,
    ],
    operands: &[
        Operand::new(
            Argument::new("PROGRAM", Kind::Path),
            Arity::One,
            "the test program it becomes",
        ),
        Operand::new(
            Argument::new("ARGUMENT", Kind::Text).read_as::<String>(),
            Arity::Any,
            "the program's own arguments",
        ),
    ],
    relations: &[Relation::Requires(&PORTS, &NETWORK)],
    exits: BECOMING_EXITS,
    ..Command::named("enter", "Become a test program under a round's conditions")
};

/// A mask of permissions, in octal: at most `0o777`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mask(pub u32);

impl FromArgument for Mask {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        word.to_str()
            .and_then(|said| u32::from_str_radix(said, 8).ok())
            .filter(|mask| *mask <= 0o777)
            .map(Self)
            .ok_or_else(|| Unreadable::because("no mask of permissions, octal up to 777"))
    }
}

/// A soft limit of open files: a count above 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Descriptors(pub u64);

impl FromArgument for Descriptors {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        word.to_str()
            .and_then(|said| said.parse::<u64>().ok())
            .filter(|count| *count > 0)
            .map(Self)
            .ok_or_else(|| Unreadable::because("no count of open files above 0"))
    }
}
