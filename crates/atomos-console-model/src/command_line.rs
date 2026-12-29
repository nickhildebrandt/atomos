// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `console`: `src/kgx-utils.c`; ported to Rust, a single word run through the shell's
//! `exec` rather than looked up in the app's sandbox.
//!
//! The command a terminal is opened with, taken from the command line
//! before GLib reads its options.
//!
//! A terminal is started by other programs with a command to run in it:
//! `atomos-console -e vim /etc/hosts`, `atomos-console -- make`, or
//! `atomos-console --command="ls -l"`. The words after `-e` or `--` are
//! the command's own, options of the command and not of the terminal, so
//! they are taken out before GLib parses the rest, as upstream does
//! (`kgx_filter_arguments`, `kgx-utils.c`):
//!
//! - after `--`, every word is the command's, run as it is;
//! - after `-e`, every word is the command's; one word alone is a whole
//!   command line (`-e "ls -al /"`), which runs through `/bin/sh -c`
//!   where it holds a space or a character of the shell's syntax;
//! - `--command=LINE` is a command line, run through `/bin/sh -c`; the last
//!   one counts.
//!
//! Upstream looks a single word up in `PATH` and runs it directly where it
//! finds an executable. Here the terminal does not read the file system
//! for it: the host's service runs a word without a slash through the
//! shell's `exec`, which searches `PATH` in the session the shell runs
//! in, and a word that names no program fails there as it would typed.

/// The shell a command line runs through, upstream's.
pub(crate) const SHELL: &str = "/bin/sh";

/// The option that ends the terminal's options.
const END: &str = "--";

/// The option after which the command follows.
const EXECUTE: &str = "-e";

/// The option whose value is a command line.
const COMMAND: &str = "--command";

/// The characters that make a single word a command line for the shell.
const SHELL_SYNTAX: &[char] = &[
    ' ', '\t', '\n', ';', '&', '|', '<', '>', '(', ')', '$', '`', '\\', '"', '\'', '*', '?', '[',
    '#', '~', '=', '%', '{', '}',
];

/// What the command line holds: the terminal's own arguments, the
/// program's name first, and the command, where one was given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Filtered {
    /// The arguments GLib parses.
    pub options: Vec<String>,
    /// The command to run in the terminal, its program first.
    pub command: Option<Vec<String>>,
}

/// Why a command line is refused, upstream's two messages.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// `--command` without its value.
    #[error("Missing argument for --command")]
    MissingCommand,
    /// `--command` and the words of `-e` or `--` together.
    #[error("Cannot use both --command and positional parameters")]
    Both,
}

/// `arguments`, the command's words taken out.
///
/// # Errors
///
/// [`Refusal`] where `--command` has no value, or comes with `-e` or `--`.
pub fn filter(arguments: &[String]) -> Result<Filtered, Refusal> {
    let mut options = Vec::with_capacity(arguments.len());
    let mut line: Option<&str> = None;
    let mut words: Option<Vec<String>> = None;
    for (index, argument) in arguments.iter().enumerate() {
        if index == 0 {
            options.push(argument.clone());
            continue;
        }
        let following = || arguments[index + 1..].to_vec();
        if argument == END {
            words = Some(following());
            break;
        }
        if argument == EXECUTE {
            let mut command = following();
            if let [word] = command.as_slice() {
                command = single(word);
            }
            words = Some(command);
            break;
        }
        if argument == COMMAND {
            return Err(Refusal::MissingCommand);
        }
        if let Some(value) = argument
            .strip_prefix(COMMAND)
            .and_then(|tail| tail.strip_prefix('='))
        {
            if value.is_empty() {
                return Err(Refusal::MissingCommand);
            }
            line = Some(value);
            continue;
        }
        options.push(argument.clone());
    }
    let command = match (line, words) {
        (Some(_), Some(words)) if !words.is_empty() => return Err(Refusal::Both),
        (Some(line), _) => Some(through_shell(line)),
        (None, Some(words)) if !words.is_empty() => Some(words),
        (None, _) => None,
    };
    Ok(Filtered { options, command })
}

/// The command of a single word after `-e`: the word as a program where
/// it is one, else a command line.
fn single(word: &str) -> Vec<String> {
    if word.is_empty() || word.contains(SHELL_SYNTAX) {
        through_shell(word)
    } else {
        vec![word.to_owned()]
    }
}

/// `line`, run by the shell.
fn through_shell(line: &str) -> Vec<String> {
    vec![SHELL.to_owned(), "-c".to_owned(), line.to_owned()]
}
