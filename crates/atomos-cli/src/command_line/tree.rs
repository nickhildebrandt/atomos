// SPDX-License-Identifier: Apache-2.0

//! The grammar walked: every command of it, each with its words from the
//! top and its own arguments -- what the standard's checks and the surface
//! file read.

use std::collections::BTreeSet;

use clap::{Arg, ArgAction, Command};

/// One command of a grammar, with its words from the top.
pub(crate) struct Node {
    /// `["atomos", "vault", "set"]`.
    pub(crate) words: Vec<String>,
    /// The command, built: its global arguments carried down and clap's own
    /// added.
    pub(crate) command: Command,
    /// The global arguments a command above it declared, which clap carries
    /// down to it: the names of their identifiers.
    inherited: BTreeSet<String>,
}

impl Node {
    /// Its words, as a subject: `atomos vault set`.
    pub(crate) fn path(&self) -> String {
        self.words.join(" ")
    }

    /// Whether it is no command for people, named `__` (CLI-006), or below
    /// one.
    pub(crate) fn internal(&self) -> bool {
        self.words.iter().any(|word| word.starts_with("__"))
    }

    /// The arguments it declares itself: none of clap's own (help and
    /// version), and none a command above it declared global and clap
    /// carried down.
    pub(crate) fn own(&self) -> impl Iterator<Item = &Arg> {
        self.command.get_arguments().filter(|argument| {
            !clap_s_own(argument) && !self.inherited.contains(argument.get_id().as_str())
        })
    }
}

/// Whether `argument` is clap's own help or version.
fn clap_s_own(argument: &Arg) -> bool {
    matches!(
        argument.get_action(),
        ArgAction::Help | ArgAction::HelpShort | ArgAction::HelpLong | ArgAction::Version
    )
}

/// Whether `argument` takes values: no switch, no count.
pub(crate) fn takes_values(argument: &Arg) -> bool {
    !matches!(
        argument.get_action(),
        ArgAction::SetTrue | ArgAction::SetFalse | ArgAction::Count
    )
}

/// Every command of `grammar`, the top first, each below its parent; clap's
/// own `help` command is none of them.
pub(crate) fn nodes(grammar: &Command) -> Vec<Node> {
    let mut built = grammar.clone().disable_help_subcommand(true);
    built.build();
    let mut found = Vec::new();
    let mut waiting = vec![Node {
        words: vec![built.get_name().to_owned()],
        command: built,
        inherited: BTreeSet::new(),
    }];
    while let Some(node) = waiting.pop() {
        let mut inherited = node.inherited.clone();
        inherited.extend(
            node.own()
                .filter(|argument| argument.is_global_set())
                .map(|argument| argument.get_id().as_str().to_owned()),
        );
        for sub in node.command.get_subcommands() {
            let mut words = node.words.clone();
            words.push(sub.get_name().to_owned());
            waiting.push(Node {
                words,
                command: sub.clone(),
                inherited: inherited.clone(),
            });
        }
        found.push(node);
    }
    found.sort_by(|one, two| one.words.cmp(&two.words));
    found
}

#[cfg(test)]
mod tests {
    //! The walk's own reading of an argument.

    use clap::{Arg, ArgAction};

    use super::takes_values;

    /// Verifies: CLI-037.
    #[test]
    fn an_argument_takes_values_unless_it_is_a_switch_or_a_count() {
        // Technique: partition over clap's actions for an argument a person
        // gives. Oracle: CLI-037 -- a flag is a switch or takes values --
        // and clap's own actions, of which `SetTrue`, `SetFalse` and `Count`
        // take none.
        for (action, takes) in [
            (ArgAction::Set, true),
            (ArgAction::Append, true),
            (ArgAction::SetTrue, false),
            (ArgAction::SetFalse, false),
            (ArgAction::Count, false),
        ] {
            let argument = Arg::new("it").long("it").action(action.clone());
            assert_eq!(takes_values(&argument), takes, "{action:?}");
        }
    }
}
