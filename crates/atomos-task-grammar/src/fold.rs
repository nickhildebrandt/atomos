// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask fold` and `validate fold`: the tools a
//! batch of blocks is folded with, and the merge drivers Git hands a file,
//! declared for the tree; the driver runs them (`atomos_ci::fold`).

use std::ffi::OsStr;

use atomos_arguments::{
    Argument, Arity, Command, Example, Flag, FromArgument, Kind, Operand, Relation, Unreadable,
};

use crate::bench::BASE;
use crate::grammar::{ONTO, TASK_EXITS};

/// `--kind`: how the files named are merged, as their kind is.
pub static KIND: Flag = Flag::long("kind", "merge the files as KIND is merged")
    .takes(Argument::new("KIND", Kind::Choice(&MERGES)));

/// `fold merge`: conflicted files merged three ways, as their kind is --
/// from Git's index, or as Git's merge driver from the files Git hands it.
pub static MERGE: Command = Command {
    description: "Merges each file a pick left in conflict three ways, from the base, ours and \
                  theirs as Git's index holds them: an index's rows row by row, a Cargo lock \
                  package by package, a file of counts number by number. A file merged whole \
                  is written and staged; one with a conflict left is written with Git's markers \
                  and not staged, and a lock that does not merge is left as it was. With \
                  --ancestor, --ours and --theirs it is Git's merge driver of the one path \
                  named: the merge is written into ours's file, and the exit is Git's verdict, \
                  0 merged and 1 in conflict. .gitattributes names which merge each path takes.",
    flags: &[&KIND, &ANCESTOR, &OURS, &THEIRS],
    operands: &[Operand::new(
        Argument::new("FILE", Kind::Path).read_as::<String>(),
        Arity::Some,
        "a conflicted file; with Git's versions, the one path they are of",
    )],
    relations: &[
        Relation::AtLeastOne(&[&KIND]),
        // Git's three versions, given together or not at all.
        Relation::Requires(&ANCESTOR, &OURS),
        Relation::Requires(&OURS, &THEIRS),
        Relation::Requires(&THEIRS, &ANCESTOR),
    ],
    examples: &[
        Example {
            line: "cargo xtask fold merge --kind rows docs/QUESTIONS.md",
            says: "the index's rows both sides changed, merged row by row",
        },
        Example {
            line: "cargo xtask fold merge --kind numbers --ancestor %O --ours %A --theirs %B %P",
            says: "the merge driver Git's configuration defines for a file of counts",
        },
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "merge",
        "Merge conflicted files three ways, as their kind is merged",
    )
};

/// `validate fold`: the stack held to its checks with a block's commit
/// picked onto it, or a pin's translations held to its base's; attached
/// beneath `validate`.
pub static VALIDATE_FOLD: Command = Command {
    description: "Checks the index after a block's commit was picked onto the stack named by \
                  --onto, whether Git stopped or not: what the pick lost or kept twice, the \
                  repository's rules over the result and the stack before it, and the compile. \
                  With --base, the commit named is a pin, and every message its base \
                  translated is held translated at the pin, where its template holds it: the \
                  fold's last step before a train's generated files are made anew; and each \
                  commit of the pin --laid-from names is judged as its twin's pick, every sentence \
                  of its tables' cells standing whole in the base's, ours's or theirs' table.",
    flags: &[&ONTO, &BASE, &TWIN],
    operands: &[Operand::new(
        Argument::new("COMMIT", Kind::Text).read_as::<String>(),
        Arity::One,
        "the block's commit, as it was made; with --base, the pin",
    )],
    relations: &[
        Relation::AtLeastOne(&[&ONTO, &BASE]),
        Relation::Conflicts(&ONTO, &BASE),
        // A pick has no twins: a pin's commits have.
        Relation::Requires(&TWIN, &BASE),
    ],
    examples: &[
        Example {
            line: "cargo xtask validate fold --onto HEAD~1 block",
            says: "the commit at the tip of the branch block, picked onto the stack HEAD~1, \
                   checked",
        },
        Example {
            line: "cargo xtask validate fold --base develop refs/qa/d",
            says: "every translation of develop's still translated at the pin refs/qa/d",
        },
        Example {
            line: "cargo xtask validate fold --base develop refs/qa/d \
                   --laid-from refs/qa/d~1=block",
            says: "the same, and the pin's commit before its last judged as the pick of the tip \
                   of the branch block",
        },
    ],
    exits: TASK_EXITS,
    ..Command::named(
        "fold",
        "Hold the stack to its checks after a block's commit is picked",
    )
};

/// `--laid-from`: a commit of the pin and the commit it was picked as
/// (`validate fold --base`); named again, each.
pub static TWIN: Flag = Flag::long(
    "laid-from",
    "a commit of the pin and the commit it was picked as, judged as that commit's pick; named \
     again, each",
)
.takes(Argument::new("COMMIT=TWIN", Kind::Text).read_as::<Twin>())
.repeated();

/// A commit of a pin and the commit it was picked as: its twin, as
/// `--laid-from` names them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Twin {
    /// The pin's commit, as named.
    pub commit: String,
    /// Its twin, as named.
    pub twin: String,
}

/// A twin as `--laid-from` names it: `<commit>=<twin>`, neither of them empty.
impl FromArgument for Twin {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        word.to_str()
            .and_then(|word| word.split_once('='))
            .filter(|(commit, twin)| !commit.is_empty() && !twin.is_empty())
            .map(|(commit, twin)| Self {
                commit: commit.to_owned(),
                twin: twin.to_owned(),
            })
            .ok_or_else(|| {
                Unreadable::because(
                    "a twin is <commit>=<twin>: a commit of the pin, and the commit it was \
                     picked as",
                )
            })
    }
}

/// The noun `fold`.
pub static FOLD: Command = Command {
    commands: &[&MERGE],
    ..Command::named("fold", "A batch of blocks folded onto a line")
};

/// `--ancestor`: the common ancestor's version of the path, as Git hands
/// its merge driver (`%O`); `fold merge`'s and `build derived`'s.
pub static ANCESTOR: Flag = Flag::long(
    "ancestor",
    "the common ancestor's version of the path, a file Git hands its merge driver (%O)",
)
.takes(Argument::new("FILE", Kind::Path).read_as::<String>());

/// `--ours`: ours's version of the path, where a merge driver writes its
/// result (`%A`).
pub static OURS: Flag = Flag::long(
    "ours",
    "ours's version of the path, a file Git hands its merge driver and takes the result from (%A)",
)
.takes(Argument::new("FILE", Kind::Path).read_as::<String>());

/// `--theirs`: theirs' version of the path, as Git hands its merge driver
/// (`%B`).
pub static THEIRS: Flag = Flag::long(
    "theirs",
    "theirs' version of the path, a file Git hands its merge driver (%B)",
)
.takes(Argument::new("FILE", Kind::Path).read_as::<String>());

/// The kinds `fold merge` merges a file as, by their words, in the order
/// of the driver's `Merge`, each its `Merge::word`, which a test of its
/// holds: row by row, package by package, number by number.
pub const MERGES: [&[&str]; 3] = [&["rows"], &["locks"], &["numbers"]];
