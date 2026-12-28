// SPDX-License-Identifier: Apache-2.0

//! The pools' checker's command line, read by its tree in
//! `atomos-arguments`' model before anything starts (the owner,
//! 2026-12-23, D-20261223-0659-4), so that `--help` and `--version` are
//! answered as every program of atomos answers them and any other word is
//! refused in GNU's words with the usage status, 2:
//!
//! - `atomos-pools arc`: the ARC's most written, by its unit;
//! - `atomos-pools create POOL DISKS LAYOUT CARRIED`: the creating unit's
//!   question, what is to become of the pool (Q-370);
//! - `atomos-pools created POOL DISKS LAYOUT CARRIED GUID`: the GUID it
//!   created the pool with, kept;
//! - `atomos-pools import POOL CARRIED`: the import's question, the GUID
//!   kept for the pool and its members.
//!
//! [`asked`] reads an invocation of the tree as what is [`Asked`].

use std::ffi::OsStr;
use std::num::NonZeroU64;

use atomos_arguments::{
    Argument, Arity, Choice, Command, Exit, FAILURE, FromArgument, Invocation, Kind, Operand,
    Program, SUCCESS, USAGE, Unreadable,
};

use crate::{Asked, LONGEST_POOL, Pool};

/// The pools' checker's command line.
pub static COMMAND_LINE: Program = Program {
    root: &ROOT,
    usage: USAGE.status,
    exits: &EXITS,
};

/// Every status the program ends with: answered on its standard output,
/// failed with why said at the journal's error level, or refused.
static EXITS: [&Exit; 3] = [&SUCCESS, &FAILURE, &USAGE];

/// The program.
static ROOT: Command = Command {
    description: "Checks a pool's members before the machine creates the pool at its first \
                  start, keeps the GUID it was created with and says it for the pool's import \
                  (Q-370), and writes the ARC's most. The pool's units and the ARC's run it; it \
                  answers on its standard output, and says why not at the journal's error \
                  level on its standard error.",
    commands: &[&ARC, &CREATE, &CREATED, &IMPORT],
    exits: &EXITS,
    ..Command::named("atomos-pools", "Check and record the machine's pools")
};

/// `arc`.
pub static ARC: Command = Command {
    description: "Writes the ARC's most, its share of the machine's memory, before any pool is \
                  created or imported, and says what it wrote.",
    exits: &EXITS,
    ..Command::named("arc", "Write the ARC's most")
};

/// The pool's name.
const POOL: Operand = Operand::new(
    Argument::new("POOL", Kind::Text).read_as::<PoolName>(),
    Arity::One,
    "the pool's name, 32 characters at most and no colon",
);

/// Whether its members may be on disks anybody can take out.
const CARRIED: Operand = Operand::new(
    Argument::choice::<Carried>("CARRIED"),
    Arity::One,
    "internal: on the machine's own disks alone; external: on disks anybody can take out",
);

/// How many members the pool has.
const DISKS: Operand = Operand::new(
    Argument::new("DISKS", Kind::Number).read_as::<Disks>(),
    Arity::One,
    "how many members it has, 1 to 64",
);

/// Whether it keeps every block twice.
const LAYOUT: Operand = Operand::new(
    Argument::choice::<Layout>("LAYOUT"),
    Arity::One,
    "mirrored: every block kept twice; single: once",
);

/// `create POOL DISKS LAYOUT CARRIED`.
pub static CREATE: Command = Command {
    description: "Says what is to become of the pool: `create VDEVS` where it is to be created \
                  on those members, `made GUID` where it was, or `recorded GUID [DEVICE]...` \
                  where its GUID is kept already.",
    operands: &[POOL, DISKS, LAYOUT, CARRIED],
    exits: &EXITS,
    ..Command::named("create", "Say how the pool is to be created")
};

/// `created POOL DISKS LAYOUT CARRIED GUID`.
pub static CREATED: Command = Command {
    description: "Keeps the GUID the creating unit created the pool with, and says `recorded \
                  GUID`.",
    operands: &[
        POOL,
        DISKS,
        LAYOUT,
        CARRIED,
        Operand::new(
            Argument::new("GUID", Kind::Number).read_as::<NonZeroU64>(),
            Arity::One,
            "the pool's GUID, as zpool says it",
        ),
    ],
    exits: &EXITS,
    ..Command::named("created", "Keep the GUID a pool was created with")
};

/// `import POOL CARRIED`.
pub static IMPORT: Command = Command {
    description: "Says `recorded GUID [DEVICE]...`: the GUID kept for the pool, and the \
                  devices of its members the import may look at.",
    operands: &[POOL, CARRIED],
    exits: &EXITS,
    ..Command::named("import", "Say what the pool's import may import")
};

/// A pool's name that a member's name can hold: not empty,
/// [`LONGEST_POOL`] characters at most, no colon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PoolName(pub String);

impl FromArgument for PoolName {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        let name = String::from_argument(word)?;
        if name.is_empty() || name.len() > LONGEST_POOL || name.contains(':') {
            return Err(Unreadable::because(format!(
                "no pool's name: 1 to {LONGEST_POOL} characters and no colon"
            )));
        }
        Ok(Self(name))
    }
}

/// How many members a pool has: 1 to 64.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Disks(pub u32);

impl FromArgument for Disks {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        let disks = u32::from_argument(word)?;
        if !(1..=64).contains(&disks) {
            return Err(Unreadable::because("out of range: 1 to 64 disks"));
        }
        Ok(Self(disks))
    }
}

/// Whether a pool keeps every block twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layout {
    /// Twice, on two members.
    Mirrored,
    /// Once.
    Single,
}

/// The layouts by their words.
impl Choice for Layout {
    const NAMES: &'static [&'static [&'static str]] = &[&["mirrored"], &["single"]];
    const VALUES: &'static [Self] = &[Self::Mirrored, Self::Single];
}

/// Whether a pool's members may be on disks anybody can take out: the
/// configuration's `external`, which the image carries signed (Q-370).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carried {
    /// The machine's own disks alone.
    Internal,
    /// Disks anybody can take out too.
    External,
}

/// Where a pool's members may be, by their words.
impl Choice for Carried {
    const NAMES: &'static [&'static [&'static str]] = &[&["internal"], &["external"]];
    const VALUES: &'static [Self] = &[Self::Internal, Self::External];
}

/// What `invocation` asks; nothing where it names no command of the
/// tree's or its operands do not read as the tree declares them, which the
/// tree's reading never gives.
#[must_use]
pub fn asked(invocation: &Invocation) -> Option<Asked> {
    let command = invocation.command();
    let first = |place| invocation.operands.get(place).map(OsStr::new);
    let read = || -> Option<(String, Carried)> {
        let PoolName(name) = PoolName::from_argument(first(0)?).ok()?;
        let carried = if std::ptr::eq(command, &raw const IMPORT) {
            1
        } else {
            3
        };
        Some((name, Carried::from_argument(first(carried)?).ok()?))
    };
    if std::ptr::eq(command, &raw const ARC) {
        return Some(Asked::Arc);
    }
    if std::ptr::eq(command, &raw const IMPORT) {
        let (name, carried) = read()?;
        return Some(Asked::Recorded(name, carried == Carried::External));
    }
    let (name, carried) = read()?;
    let Disks(disks) = Disks::from_argument(first(1)?).ok()?;
    let layout = Layout::from_argument(first(2)?).ok()?;
    let pool = Pool {
        name,
        disks,
        mirrored: layout == Layout::Mirrored,
        external: carried == Carried::External,
    };
    if std::ptr::eq(command, &raw const CREATE) {
        return Some(Asked::Decide(pool));
    }
    if std::ptr::eq(command, &raw const CREATED) {
        let guid = NonZeroU64::from_argument(first(4)?).ok()?;
        return Some(Asked::Created(pool, guid.get()));
    }
    None
}

#[cfg(test)]
mod tests {
    use atomos_arguments::{Invocation, faults};
    use atomos_testkit::command_line::started;

    use super::{COMMAND_LINE, asked};
    use crate::{Asked, Pool};

    /// What `words` ask, or why they are refused.
    fn read(words: &[&str]) -> Result<Option<Asked>, String> {
        started(&COMMAND_LINE, words)
            .map(|invocation| asked(&invocation))
            .map_err(|why| why.to_string())
    }

    /// Verifies: REQ-ARG-8. Technique: partition (the tree as declared).
    /// Oracle: specification (`faults` names no fault).
    #[test]
    fn the_tree_has_no_fault() {
        assert_eq!(faults(&COMMAND_LINE), Vec::<String>::new());
    }

    /// Verifies: REQ-ARG-17. Technique: partition, boundary -- each
    /// command, each layout and each carrier, 1, 64 disks and the longest
    /// name, a pool named `arc`. Oracle: specification (Q-370: the
    /// creating unit's question, the GUID kept, the import's question; a
    /// member's name holds the pool's, 32 characters at most).
    #[test]
    fn every_command_is_reached_with_its_operands() {
        let data = |disks, mirrored, external| Pool {
            name: "data".to_owned(),
            disks,
            mirrored,
            external,
        };
        let long = "l".repeat(32);
        let cases: [(&[&str], Asked); 8] = [
            (&["arc"], Asked::Arc),
            (
                &["create", "data", "2", "mirrored", "internal"],
                Asked::Decide(data(2, true, false)),
            ),
            (
                &["create", "data", "1", "single", "external"],
                Asked::Decide(data(1, false, true)),
            ),
            (
                &["create", "data", "64", "single", "internal"],
                Asked::Decide(data(64, false, false)),
            ),
            (
                &["created", "data", "2", "mirrored", "internal", "17"],
                Asked::Created(data(2, true, false), 17),
            ),
            (
                &["import", "data", "external"],
                Asked::Recorded("data".to_owned(), true),
            ),
            (
                &["import", "arc", "internal"],
                Asked::Recorded("arc".to_owned(), false),
            ),
            (
                &["import", long.as_str(), "internal"],
                Asked::Recorded(long.clone(), false),
            ),
        ];
        for (words, expected) in cases {
            assert_eq!(read(words), Ok(Some(expected)), "{words:?}");
        }
    }

    /// Verifies: REQ-ARG-17. Technique: partition, boundary -- no command,
    /// an unknown one, an operand missing and one too many, 0 and 65
    /// disks, a number that is none, a layout and a carrier of no word, a
    /// name empty, too long or with a colon, a GUID of 0 and one with a
    /// sign. Oracle: specification (GNU's refusals, as `atomos-arguments`
    /// words them; Q-370's bounds).
    #[test]
    fn every_wrong_command_line_is_refused_in_gnu_s_words() {
        let long = "l".repeat(33);
        let name = "no pool's name: 1 to 32 characters and no colon";
        let cases: Vec<(Vec<&str>, String)> = vec![
            (vec![], "missing command".to_owned()),
            (
                vec!["data", "internal"],
                "unknown command 'data'".to_owned(),
            ),
            (vec!["arc", "now"], "extra operand 'now'".to_owned()),
            (vec!["import", "data"], "missing carried operand".to_owned()),
            (
                vec!["create", "data", "2", "single"],
                "missing carried operand".to_owned(),
            ),
            (
                vec!["created", "data", "2", "mirrored", "internal", "17", "18"],
                "extra operand '18'".to_owned(),
            ),
            (
                vec!["create", "data", "0", "single", "internal"],
                "invalid argument '0' for 'DISKS': out of range: 1 to 64 disks".to_owned(),
            ),
            (
                vec!["create", "data", "65", "single", "internal"],
                "invalid argument '65' for 'DISKS': out of range: 1 to 64 disks".to_owned(),
            ),
            (
                vec!["create", "data", "two", "single", "internal"],
                "invalid argument 'two' for 'DISKS': not a decimal number".to_owned(),
            ),
            (
                vec!["create", "data", "2", "raidz", "internal"],
                "invalid argument 'raidz' for 'LAYOUT'\nValid arguments are:\n  - \
                 'mirrored'\n  - 'single'"
                    .to_owned(),
            ),
            (
                vec!["import", "data", "usb"],
                "invalid argument 'usb' for 'CARRIED'\nValid arguments are:\n  - \
                 'internal'\n  - 'external'"
                    .to_owned(),
            ),
            (
                vec!["import", "", "internal"],
                format!("invalid argument '' for 'POOL': {name}"),
            ),
            (
                vec!["import", "da:ta", "internal"],
                format!("invalid argument 'da:ta' for 'POOL': {name}"),
            ),
            (
                vec!["import", long.as_str(), "internal"],
                format!("invalid argument '{long}' for 'POOL': {name}"),
            ),
            (
                vec!["created", "data", "2", "mirrored", "internal", "0"],
                "invalid argument '0' for 'GUID': out of range".to_owned(),
            ),
            (
                vec!["created", "data", "2", "mirrored", "internal", "+17"],
                "invalid argument '+17' for 'GUID': not a decimal number".to_owned(),
            ),
        ];
        for (words, why) in cases {
            let refused = read(&words).err();
            let said = refused
                .as_deref()
                .and_then(|refused| refused.split_once("is refused by its tree: "))
                .map(|(_, why)| why);
            assert_eq!(said, Some(why.as_str()), "{words:?}: {refused:?}");
        }
    }

    /// Verifies: REQ-ARG-17. Technique: boundary -- an invocation of the
    /// root, and of each command that takes operands with none, which only
    /// a hand-made invocation is. Oracle: specification (nothing asked: the
    /// program ends with the usage status).
    #[test]
    fn an_invocation_the_tree_never_gives_asks_nothing() {
        let of = |path| Invocation {
            path,
            given: Vec::new(),
            operands: Vec::new(),
            assigned: Vec::new(),
        };
        assert_eq!(asked(&of(vec![COMMAND_LINE.root])), None);
        for command in [&super::CREATE, &super::CREATED, &super::IMPORT] {
            assert_eq!(asked(&of(vec![COMMAND_LINE.root, command])), None);
        }
        let unfinished = Invocation {
            operands: ["data", "1", "single", "internal"]
                .map(std::ffi::OsString::from)
                .to_vec(),
            assigned: vec![0, 1, 2, 3],
            ..of(vec![COMMAND_LINE.root, &super::CREATED])
        };
        assert_eq!(asked(&unfinished), None);
        let unnamed = Invocation {
            path: vec![COMMAND_LINE.root],
            ..unfinished
        };
        assert_eq!(asked(&unnamed), None);
    }
}
