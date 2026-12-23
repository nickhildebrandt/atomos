// SPDX-License-Identifier: Apache-2.0

//! The grammar of the atomos command line, beside the program that parses
//! with it, and the manual pages written from it.
//!
//! A library only for what the workspace's own tasks must link (§5d rule
//! 4): `cargo xtask manual` renders the manual's command reference from
//! [`command`], the parser itself, and holds it and the manual pages to
//! it, so that neither can describe an option the program does not take,
//! nor leave one out. The pages themselves are written by the program,
//! `atomos __manual`, which the Debian package is made with (decision
//! 0071): the pages of a build are that build's.

#![forbid(unsafe_code)]

pub mod arguments;
pub mod examples;
pub mod man;

use clap::Command;

/// The whole command line as clap describes it: every command, its
/// arguments and options, and the help each one gives, its examples after
/// its options ([`examples`]).
#[must_use]
pub fn command() -> Command {
    examples::attached(<arguments::Cli as clap::CommandFactory>::command())
}

/// Every command people run, the top one first, each with its words from
/// the top -- `["atomos", "vault", "set"]` -- and its operands shown: what
/// the command reference and the manual pages are written for. The commands
/// that are not for people, hidden from `--help`, are not among them, and
/// clap's own `help` command is not.
///
/// `--help` leaves out the operands of a command whose usage line names
/// them already (`atomos vault set [OPTIONS] [CONFIG] <ENTRY>`); a page
/// says what each is, so here they are shown.
#[must_use]
pub fn documented(grammar: &Command) -> Vec<(Vec<String>, Command)> {
    let mut built = with_operands_shown(grammar.clone().disable_help_subcommand(true));
    built.build();
    let mut found = Vec::new();
    let mut waiting = vec![(vec![built.get_name().to_owned()], built)];
    while let Some((words, command)) = waiting.pop() {
        for sub in command.get_subcommands().filter(|sub| !sub.is_hide_set()) {
            let mut deeper = words.clone();
            deeper.push(sub.get_name().to_owned());
            waiting.push((deeper, sub.clone()));
        }
        found.push((words, command));
    }
    found.sort_by(|one, two| one.0.cmp(&two.0));
    found
}

/// The name a command's pages have, as git names its own: `atomos-vault-set`.
#[must_use]
pub fn page_name(words: &[String]) -> String {
    words.join("-")
}

/// `command`, every operand it hides shown, and so in every command of it
/// for people.
fn with_operands_shown(command: Command) -> Command {
    let hidden: Vec<clap::Id> = command
        .get_positionals()
        .filter(|operand| operand.is_hide_set())
        .map(|operand| operand.get_id().clone())
        .collect();
    let command = hidden.into_iter().fold(command, |command, id| {
        command.mut_arg(id, |operand| operand.hide(false))
    });
    let names: Vec<String> = command
        .get_subcommands()
        .filter(|sub| !sub.is_hide_set())
        .map(|sub| sub.get_name().to_owned())
        .collect();
    names.into_iter().fold(command, |command, name| {
        command.mut_subcommand(name, with_operands_shown)
    })
}

#[cfg(test)]
mod tests {
    use clap::{Arg, Command};

    use super::{command, documented, page_name};

    #[test]
    fn every_command_for_people_is_documented_with_every_operand_and_none_hidden() {
        let grammar = Command::new("atomos")
            .subcommand(
                Command::new("vault").subcommand(
                    Command::new("set")
                        .arg(Arg::new("entry").value_name("ENTRY").hide(true))
                        .arg(Arg::new("secret").long("secret").hide(true)),
                ),
            )
            .subcommand(
                Command::new("__sandbox")
                    .hide(true)
                    .arg(Arg::new("work").hide(true)),
            );
        let found = documented(&grammar);
        let names: Vec<String> = found.iter().map(|(words, _)| page_name(words)).collect();
        assert_eq!(names, ["atomos", "atomos-vault", "atomos-vault-set"]);
        let set = &found[2].1;
        let shown = |id: &str| {
            set.get_arguments()
                .find(|argument| argument.get_id() == id)
                .is_some_and(|argument| !argument.is_hide_set())
        };
        assert!(shown("entry"), "a hidden operand is shown");
        assert!(!shown("secret"), "a hidden option stays hidden");
        assert!(
            !found[0]
                .1
                .get_subcommands()
                .any(|sub| sub.get_name() == "help"),
            "clap's own help command is none of atomos's"
        );
    }

    #[test]
    fn the_real_grammar_documents_its_hidden_operands_and_no_command_not_for_people() {
        let found = documented(&command());
        let names: Vec<String> = found.iter().map(|(words, _)| page_name(words)).collect();
        assert!(names.contains(&"atomos-vault-set".to_owned()), "{names:?}");
        assert!(!names.iter().any(|name| name.contains("__")), "{names:?}");
        let (_, set) = found
            .iter()
            .find(|(words, _)| page_name(words) == "atomos-vault-set")
            .expect("vault set");
        assert!(
            set.get_positionals().all(|operand| !operand.is_hide_set()),
            "{set:?}"
        );
    }
}
