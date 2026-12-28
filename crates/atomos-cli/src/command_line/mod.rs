// SPDX-License-Identifier: Apache-2.0

//! The command line's grammar, [`arguments`], and what is read from it:
//! the whole tree as clap describes it ([`command`]), the commands people
//! run ([`documented`]) and the names of their pages ([`page_name`]) --
//! what the manual's command reference, the completion scripts and the
//! surface file are written from (decision 0071, M3.40) --
//! and the command-line standard it is held to, [`standard`].

pub mod arguments;
pub mod standard;
pub mod surface;
mod tree;

use clap::Command;

/// The whole command line as clap describes it: every command, its
/// arguments and options, and the help each one gives, its examples after
/// its options ([`crate::examples`]).
#[must_use]
pub fn command() -> Command {
    crate::examples::attached(<arguments::Cli as clap::CommandFactory>::command())
}

/// Whether clap's answer `kind` is a help it says, which alone shows the
/// examples [`command`] attaches: `--help`, `help <command>`, and a group
/// called without its command.
#[must_use]
pub fn is_help(kind: clap::error::ErrorKind) -> bool {
    matches!(
        kind,
        clap::error::ErrorKind::DisplayHelp
            | clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
    )
}

/// Every command people run, the top one first, each with its words from
/// the top -- `["atomos", "vault", "set"]` -- and its operands shown: what
/// the command reference is written for. The commands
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

/// The name of a command's page in the command reference: `atomos-vault-set`.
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

    use super::{command, documented, is_help, page_name};

    /// Verifies: archreview-r181 R181-6 (d). Technique: partition of
    /// clap's answers. Oracle: clap's documentation of each kind -- the
    /// help it says, against a version, a usage error and a run.
    ///
    /// The examples' grammar is built again only for an answer that says
    /// help; a version, an error and a parse that succeeds never build it.
    #[test]
    fn only_a_help_said_is_help() {
        let bare = <super::arguments::Cli as clap::CommandFactory>::command();
        let kind = |words: &[&str]| {
            bare.clone()
                .try_get_matches_from(words)
                .err()
                .map(|error| error.kind())
        };
        for words in [&["atomos", "--help"][..], &["atomos", "help", "validate"]] {
            let said = kind(words).expect("help is said and exited on");
            assert!(is_help(said), "{words:?}: {said:?}");
        }
        for words in [
            &["atomos", "--version"][..],
            &["atomos", "--no-such-option"],
        ] {
            let said = kind(words).expect("said and exited on");
            assert!(!is_help(said), "{words:?}: {said:?}");
        }
        assert_eq!(kind(&["atomos", "validate"]), None, "a run parses");
    }

    #[test]
    fn every_command_the_register_of_keys_names_is_a_command_of_atomos() {
        // Verifies: M4.62 ("a row whose rotation command does not exist"),
        // said positively: each command the register names -- a rotation's,
        // and those its rotations, revocations and losses quote, with their
        // flags -- is a command of the grammar.
        // Class: C.
        // Technique: property over every kind (oracle: the command tree
        // the CLI is built from).
        use atomos_cryptography::policy::keys::{KeyKind, Rotation};
        let grammar = command();
        // The command `words` names, with each flag it is given and each
        // value one of its positional arguments takes -- the key's kind of
        // `key rotate <KEY>`.
        let held = |words: &str| {
            let mut at = &grammar;
            for word in words.split_whitespace() {
                match word.strip_prefix("--") {
                    Some(flag) => assert!(
                        at.get_arguments().any(|arg| arg.get_long() == Some(flag)),
                        "atomos {words}: --{flag}"
                    ),
                    None => match at.find_subcommand(word) {
                        Some(command) => at = command,
                        None => assert!(
                            at.get_positionals().any(|arg| arg
                                .get_possible_values()
                                .iter()
                                .any(|value| value.matches(word, false))),
                            "atomos {words}: {word}"
                        ),
                    },
                }
            }
            at
        };
        // The spans of `text` written as code.
        let quoted = |text: &'static str| text.split('`').skip(1).step_by(2);
        let mut named = 0;
        for kind in KeyKind::ALL {
            let row = kind.row();
            let mut texts = vec![row.revocation, row.loss];
            if let Rotation::Command { words, given } = row.rotation {
                let rotating = held(words);
                for flag in quoted(given).filter_map(|span| span.strip_prefix("--")) {
                    assert!(
                        rotating
                            .get_arguments()
                            .any(|arg| arg.get_long() == Some(flag)),
                        "{kind:?}: atomos {words} --{flag}"
                    );
                }
                texts.push(given);
                named += 1;
            }
            for words in texts
                .into_iter()
                .flat_map(quoted)
                .filter_map(|span| span.strip_prefix("atomos "))
            {
                held(words);
                named += 1;
            }
        }
        assert!(named > 20, "{named}");
    }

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

    #[test]
    fn the_help_of_writing_and_installing_names_the_terminologys_terms() {
        // Technique: the real grammar's help, read as clap renders it, against
        // the terms of atomos-terms -- the help takes them through their
        // macros (CONTRIBUTING §8a). Oracle: each sentence as the terminology
        // spells its term.
        let grammar = command();
        let installer = grammar.find_subcommand("installer").expect("installer");
        let write = installer.find_subcommand("write").expect("installer write");
        let install = grammar.find_subcommand("install").expect("install");
        let about = |command: &clap::Command| {
            command
                .get_about()
                .map_or_else(String::new, ToString::to_string)
        };
        assert!(
            about(installer).starts_with(&format!(
                "Make the project's {}: ",
                atomos_terms::INSTALLATION_MEDIUM
            )),
            "{}",
            about(installer)
        );
        let written = about(write);
        assert!(
            written.starts_with(&format!(
                "Write the project's {} onto",
                atomos_terms::INSTALLATION_MEDIUM
            )),
            "{written}"
        );
        assert!(
            written.contains(&format!(
                "The entry chosen starts {}, ",
                atomos_terms::ATOMOS_SETUP
            )),
            "{written}"
        );
        assert!(
            written.ends_with(&format!(
                "whether it is a whole {}, large enough and in use by nothing. Then the {} is \
                 named -- its name, maker, model, size and serial -- and erasing it has to be \
                 confirmed by typing its name, or with `--yes=<name>`",
                atomos_terms::DISK,
                atomos_terms::DISK
            )),
            "{written}"
        );
        assert!(!written.contains("device"), "{written}");
        let long = install
            .get_long_about()
            .map_or_else(String::new, ToString::to_string);
        assert!(long.starts_with(&about(install)), "{long}");
        assert!(
            long.contains(&format!(
                "and read back.\n\nErasing a {} is confirmed by typing the machine's name",
                atomos_terms::DISK
            )),
            "{long}"
        );
        // The computer atomos runs on is no machine, which is a computer it
        // builds an image for (the terminology's administrator's computer).
        let doctor = about(grammar.find_subcommand("doctor").expect("doctor"));
        assert!(
            doctor.starts_with(
                "Hold this computer to what it needs as a build host, as the computer `atomos \
                 test` runs on and as a target (Q-318)"
            ),
            "{doctor}"
        );
        let yes = grammar
            .get_arguments()
            .find(|argument| argument.get_id() == "yes")
            .and_then(clap::Arg::get_help)
            .map_or_else(String::new, ToString::to_string);
        assert!(
            yes.contains(&format!(
                "Erasing a {}, or deleting a {}'s vault, which a person would confirm by typing \
                 its name",
                atomos_terms::DISK,
                atomos_terms::MACHINE
            )) && yes.ends_with(&format!(
                "Locking an infrastructure {} is confirmed by its name the same way, `--yes=gw`",
                atomos_terms::MACHINE
            )),
            "{yes}"
        );
    }
}
