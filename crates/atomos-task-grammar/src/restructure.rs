// SPDX-License-Identifier: Apache-2.0

//! The commands of `cargo xtask layout`, `build layout`, `validate layout`
//! and `build branch`: the repository's move into its domain folders,
//! declared for the tree; the driver runs them (`atomos_ci::restructure`).
//! Each names the steps it makes or reads -- S, T or both -- and is refused
//! where it names none ([`STEPS`]).

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;

use atomos_arguments::{Argument, Arity, Flag, FromArgument, Kind, Operand, Relation, Unreadable};

use crate::grammar::{BEFORE, DRY_RUN, INTO, ONTO, TASK_EXITS};

/// `--structure`: S, every crate into its place.
pub static STRUCTURE: Flag = Flag::long(
    "structure",
    "the step S: every crate into its place (name one step, or both)",
);

/// `--tests`: T, every inline test module into its own file.
pub static TESTS: Flag = Flag::long(
    "tests",
    "the step T: every inline test module into its own file (name one step, or both)",
);

/// The steps every command of the move names, one or both: none has a
/// default, since a command that took both unnamed would make or read
/// another move than the one meant, silently (the coordinator's ruling of
/// 2026-12-30: the day of S is not T's).
pub const STEPS: Relation = Relation::AtLeastOne(&[&STRUCTURE, &TESTS]);

/// `--after`: the checkout after the move.
pub static AFTER: Flag = Flag::long("after", "the checkout compared, as it is after the move")
    .takes(Argument::new("DIRECTORY", Kind::Path));

/// `--branch`: the branch carried over the move.
pub static BRANCH: Flag = Flag::long(
    "branch",
    "the branch carried, begun before the move and rebased onto its parent",
)
.takes(Argument::new("NAME", Kind::Text).read_as::<String>());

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
    relations: &[STEPS],
    exits: TASK_EXITS,
    ..atomos_arguments::Command::named("show", "Say the move's map and its checks")
};

/// `build layout`: the moved tree written; attached beneath `build`.
pub static BUILD_LAYOUT: atomos_arguments::Command = atomos_arguments::Command {
    description: "Nothing is written unless every check of the trees holds. With --into, the \
                  moved tree is written into that new directory, the checkout left as it is; \
                  without it, into the checkout itself, which must hold exactly its index.",
    flags: &[&STRUCTURE, &TESTS, &INTO],
    relations: &[STEPS],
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
                  their tests; V11, their programs. The checkout after is read as the \
                  move of the one before by the steps named. Every check where none is named.",
    flags: &[&STRUCTURE, &TESTS, &BEFORE, &AFTER],
    operands: &[Operand::new(
        Argument::new("CHECK", Kind::Choice(&CHECK_CHOICES)).read_as::<Check>(),
        Arity::Any,
        "a check made alone",
    )],
    relations: &[
        Relation::AtLeastOne(&[&BEFORE]),
        Relation::AtLeastOne(&[&AFTER]),
        STEPS,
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
                  and runners -- is rewritten by the maps of the steps named as the move \
                  rewrites its own texts; nothing is rewritten unless every check of the trees \
                  holds and every file is read. With -n each file the move would rewrite is \
                  said, and none is written.",
    flags: &[&DRY_RUN, &STRUCTURE, &TESTS],
    relations: &[STEPS],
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
                  commit --onto names, by the steps that commit was made by, and written to \
                  refs/carried/BRANCH; the work staged in the worktree that has it checked out \
                  is carried as its last commit.",
    flags: &[&BRANCH, &ONTO, &STRUCTURE, &TESTS],
    relations: &[
        Relation::AtLeastOne(&[&BRANCH]),
        Relation::AtLeastOne(&[&ONTO]),
        STEPS,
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

    use atomos_arguments::{Command, FromArgument, Relation};

    use super::{
        BUILD_BRANCH, BUILD_LAYOUT, CHECKS, Check, LAYOUT_SHOW, LAYOUT_WHY, STRUCTURE, TESTS,
        VALIDATE_LAYOUT,
    };

    /// Verifies: REQ-CI-597, REQ-CI-599, REQ-CI-624. Technique: exhaustive
    /// over the move's commands. Oracle: specification (the coordinator's
    /// ruling of 2026-12-30: every command names its steps, S, T or both,
    /// and none has a default).
    #[test]
    fn every_command_of_the_move_takes_the_two_steps_and_asks_for_one() {
        let commands: [&Command; 5] = [
            &LAYOUT_SHOW,
            &BUILD_LAYOUT,
            &VALIDATE_LAYOUT,
            &LAYOUT_WHY,
            &BUILD_BRANCH,
        ];
        for command in commands {
            for step in [&STRUCTURE, &TESTS] {
                assert!(
                    command.flags.iter().any(|flag| std::ptr::eq(*flag, step)),
                    "{} {}",
                    command.name,
                    step.spelled()
                );
            }
            assert!(
                command.relations.iter().any(|relation| matches!(
                    relation,
                    Relation::AtLeastOne([structure, tests])
                        if std::ptr::eq(*structure, &raw const STRUCTURE)
                            && std::ptr::eq(*tests, &raw const TESTS)
                )),
                "{}",
                command.name
            );
        }
    }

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
