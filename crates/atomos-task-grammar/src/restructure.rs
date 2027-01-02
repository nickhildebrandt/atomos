// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask layout`, `build layout`, `validate layout`
//! and `build branch`: the repository's move into its domain folders,
//! declared for the tree; the driver runs them (`atomos_ci::restructure`).

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;

use atomos_arguments::{Argument, Arity, Flag, FromArgument, Kind, Operand, Relation, Unreadable};

use crate::grammar::{BEFORE, DRY_RUN, INTO, ONTO, TASK_EXITS};

/// `--structure`: S, every crate into its place.
pub static STRUCTURE: Flag = Flag::long(
    "structure",
    "move every crate into its place (both steps where neither is named)",
);

/// `--tests`: T, every inline test module into its own file.
pub static TESTS: Flag = Flag::long(
    "tests",
    "move every inline test module into its own file (both steps where neither is named)",
);

/// `--after`: the checkout after the move.
pub static AFTER: Flag = Flag::long("after", "the checkout compared, as it is after the move")
    .takes(Argument::of(Kind::Directory));

/// `--branch`: the branch carried over the move.
pub static BRANCH: Flag = Flag::long(
    "branch",
    "the branch carried, begun before the move and rebased onto its parent",
)
.takes(Argument::of(Kind::Name("branch")).read_as::<String>());

/// The checks the driver's comparison of two checkouts makes, by their
/// names (`atomos_ci::restructure::compare::compared`).
pub const CHECKS: [&str; 3] = ["V5", "V6", "V11"];

/// The checks between two checkouts as the command line chooses among
/// them: the words of [`CHECKS`].
pub static CHECK_CHOICES: [&[&str]; CHECKS.len()] = crate::grammar::choices(&CHECKS);

/// `layout show`: the move's map and its checks.
pub static LAYOUT_SHOW: atomos_arguments::Command = atomos_arguments::Command {
    description: "The map, the test modules left and every check of the trees, on the checkout \
                  the command runs in, which nothing changes.",
    flags: &[&STRUCTURE, &TESTS],
    exits: TASK_EXITS,
    ..atomos_arguments::Command::named("show", "Say the move's map and its checks")
};

/// `build layout`: the moved tree written; attached beneath `build`.
pub static BUILD_LAYOUT: atomos_arguments::Command = atomos_arguments::Command {
    description: "Nothing is written unless every check of the trees holds. With --into, the \
                  moved tree is written into that new directory, the checkout left as it is; \
                  without it, into the checkout itself, which must hold exactly its index.",
    flags: &[&STRUCTURE, &TESTS, &INTO],
    exits: TASK_EXITS,
    ..atomos_arguments::Command::named(
        "layout",
        "Write the moved tree into a new directory, or into the checkout",
    )
};

/// `validate layout`: two checkouts' metadata, tests and programs
/// compared; attached beneath `validate`.
pub static VALIDATE_LAYOUT: atomos_arguments::Command = atomos_arguments::Command {
    description: "V5, the two checkouts' cargo metadata the same through the move's map; V6, \
                  their tests; V11, their programs. Every check where none is named.",
    flags: &[&BEFORE, &AFTER],
    operands: &[Operand::new(
        Argument::new("CHECK", Kind::Choice(&CHECK_CHOICES)).read_as::<Check>(),
        Arity::Any,
        "a check made alone",
    )],
    relations: &[
        Relation::AtLeastOne(&[&BEFORE]),
        Relation::AtLeastOne(&[&AFTER]),
    ],
    exits: TASK_EXITS,
    ..atomos_arguments::Command::named(
        "layout",
        "Compare two checkouts' metadata, tests and programs",
    )
};

/// `layout why`: where each path goes in the moved tree.
pub static LAYOUT_WHY: atomos_arguments::Command = atomos_arguments::Command {
    description: "Each file named, outside the repository -- the coordination's briefs, tables \
                  and runners -- is rewritten by the move's maps as the move rewrites its own \
                  texts; nothing is rewritten unless every check of the trees holds. With -n \
                  each file the move would rewrite is said, and none is written.",
    flags: &[&DRY_RUN],
    operands: &[Operand::new(
        Argument::new("FILE", Kind::Path),
        Arity::Some,
        "a file outside the repository, rewritten",
    )],
    exits: TASK_EXITS,
    reach: atomos_arguments::Reach::Beyond,
    ..atomos_arguments::Command::named("why", "Say where each path goes in the moved tree")
};

/// `build branch`: a branch begun before the move carried over it;
/// attached beneath `build`.
pub static BUILD_BRANCH: atomos_arguments::Command = atomos_arguments::Command {
    description: "The branch, rebased onto the move's parent, is carried onto the move's \
                  commit --onto names, and written to refs/carried/BRANCH; the work staged in \
                  the worktree that has it checked out is carried as its last commit.",
    flags: &[&BRANCH, &ONTO, &STRUCTURE, &TESTS],
    relations: &[
        Relation::AtLeastOne(&[&BRANCH]),
        Relation::AtLeastOne(&[&ONTO]),
    ],
    exits: TASK_EXITS,
    ..atomos_arguments::Command::named("branch", "Carry a branch begun before the move over it")
};

/// The noun `layout`.
pub static LAYOUT: atomos_arguments::Command = atomos_arguments::Command {
    commands: &[&LAYOUT_SHOW, &LAYOUT_WHY],
    ..atomos_arguments::Command::named("layout", "The repository's move into its domain folders")
};

/// A check between two checkouts, by its name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Check(pub &'static str);

impl FromArgument for Check {
    const KIND: Kind = Kind::Choice(&CHECK_CHOICES);

    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        CHECKS
            .into_iter()
            .find(|check| check.as_bytes() == word.as_bytes())
            .map(Self)
            .ok_or_else(|| Unreadable::because("not one of the words"))
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use atomos_arguments::FromArgument;

    use super::{CHECKS, Check};

    /// Verifies: STD-STRUCT-15, `validate layout`'s checks named. Technique:
    /// partition -- each check's word, a word of none. Oracle:
    /// specification (the checks' list, [`CHECKS`]).
    #[test]
    fn a_check_of_the_move_is_named_by_its_word_alone() {
        for check in CHECKS {
            assert_eq!(Check::from_argument(OsStr::new(check)), Ok(Check(check)));
        }
        assert!(Check::from_argument(OsStr::new("no-check-of-the-move")).is_err());
    }
}
