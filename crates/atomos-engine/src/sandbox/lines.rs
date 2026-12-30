// SPDX-License-Identifier: Apache-2.0

//! The debug lines the build's sandbox says, each a line of no catalogue's
//! message: its text a constant and its facts its fields (decision 0352).

use atomos_journal::entry::FieldName;

/// The debug line of a line a program in a sandbox wrote, as it comes: the
/// line in its field ([`PROGRAM_LINE`]).
pub const PROGRAM_WROTE: &str = "a program wrote";

/// The debug line of a process a step's programs left running, which ended
/// with them: the program ([`PROGRAM`]) and the process ([`PROCESS`]).
pub(super) const PROGRAM_LEFT_RUNNING: &str = "a program left a process running";

/// The debug line of the tree on disk brought up to date with the image:
/// how many paths changed ([`PATHS`]).
pub(super) const TREE_BROUGHT_UP_TO_DATE: &str = "the tree on disk brought up to date";

/// The debug line of how much of their room the programs' upper layer
/// held ([`ROOM_HELD`]), of how much ([`ROOM_BOUND`]), and whether it held
/// all of it ([`ROOM_FILLED`]).
pub(super) const UPPER_LAYER_HELD: &str = "the programs' upper layer measured";

/// The debug line of a sandbox's directory that was not taken away, which
/// the next build clears: why ([`WHY`]).
pub const SANDBOX_DIRECTORY_LEFT: &str = "the sandbox's directory not taken away";

/// The debug line of the environment a package step's programs run with
/// ([`ENVIRONMENT`]), on how many paths ([`PATHS`]).
pub(super) const SANDBOX_ENVIRONMENT: &str = "the sandbox's environment";

/// The debug line of a command run in the sandbox ([`COMMAND`]), under its
/// grant ([`GRANT`]).
pub(super) const SANDBOX_COMMAND: &str = "a command run in the sandbox";

/// The debug line of a package step's sandbox that ended: whether it
/// refused ([`REFUSED`]), and how long it took ([`TOOK`]).
pub(super) const SANDBOX_ENDED: &str = "the sandbox ended";

/// The debug line of what a recipe's sandbox did, one line each
/// ([`RECIPE_LINE`]): each command under its grant, then how it ended.
pub const RECIPE_SAID: &str = "a recipe's sandbox said";

/// The debug line of a command asked in the sandbox ([`COMMAND`]), under
/// its grant ([`GRANT`]).
pub(super) const SANDBOX_ASKED: &str = "a command asked in the sandbox";

/// A line a program in a sandbox wrote: what a running step shows it is
/// doing (`atomos_output::log::DOING`).
pub const PROGRAM_LINE: FieldName = FieldName::new("ATOMOS_PROGRAM_LINE");

/// A program that left a process running, escaped.
pub(super) const PROGRAM: FieldName = FieldName::new("ATOMOS_PROGRAM");

/// A process a program left running, quoted.
pub(super) const PROCESS: FieldName = FieldName::new("ATOMOS_PROCESS");

/// How many paths a line tells of.
pub(super) const PATHS: FieldName = FieldName::new("ATOMOS_PATHS");

/// How much of their room the programs' upper layer held.
pub(super) const ROOM_HELD: FieldName = FieldName::new("ATOMOS_ROOM_HELD");

/// The room the programs were given.
pub(super) const ROOM_BOUND: FieldName = FieldName::new("ATOMOS_ROOM");

/// Whether the programs' upper layer held all of their room: `true` or
/// `false`.
pub(super) const ROOM_FILLED: FieldName = FieldName::new("ATOMOS_ROOM_FILLED");

/// Why what a line tells of went as it did.
pub const WHY: FieldName = FieldName::new("ATOMOS_WHY");

/// The environment a sandbox's programs run with.
pub(super) const ENVIRONMENT: FieldName = FieldName::new("ATOMOS_SANDBOX_ENVIRONMENT");

/// A command run or asked in the sandbox, or one a variable is filled by,
/// its words joined by spaces: what a running step shows it is doing
/// (`atomos_output::log::DOING`).
pub const COMMAND: FieldName = FieldName::new("ATOMOS_COMMAND");

/// The grant a command runs under, by its name.
pub(super) const GRANT: FieldName = FieldName::new("ATOMOS_GRANT");

/// Whether the sandbox refused: `true` or `false`.
pub(super) const REFUSED: FieldName = FieldName::new("ATOMOS_SANDBOX_REFUSED");

/// A line of what a recipe's sandbox did.
pub const RECIPE_LINE: FieldName = FieldName::new("ATOMOS_RECIPE_LINE");
