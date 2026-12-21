// SPDX-License-Identifier: GPL-3.0-or-later

//! The command a terminal runs is taken off its command line before GLib
//! reads the options: upstream's table of cases (`tests/test-utils.c`),
//! row by row, and the port's one difference, a single word that names a
//! program.

use atomos_console_model::command_line::{Filtered, Refusal, filter};

/// `words` as owned strings.
fn owned(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}

/// What `arguments` filter to; a refusal fails the test.
fn filtered(arguments: &[&str]) -> Filtered {
    filter(&owned(arguments)).unwrap_or_else(|refusal| panic!("{arguments:?}: {refusal:?}"))
}

/// Why `arguments` are refused, where they are.
fn refused(arguments: &[&str]) -> Option<Refusal> {
    filter(&owned(arguments)).err()
}

/// The filtered arguments and command, as upstream's table writes them.
fn row(options: &[&str], command: Option<&[&str]>) -> Filtered {
    Filtered {
        options: owned(options),
        command: command.map(owned),
    }
}

#[test]
fn the_words_after_two_dashes_are_the_command_as_they_are() {
    assert_eq!(
        filtered(&["kgx", "--", "ls", "-al", "/"]),
        row(&["kgx"], Some(&["ls", "-al", "/"]))
    );
    assert_eq!(
        filtered(&["kgx", "--", "true"]),
        row(&["kgx"], Some(&["true"]))
    );
    assert_eq!(
        filtered(&["kgx", "--", "ls -al /"]),
        row(&["kgx"], Some(&["ls -al /"])),
        "after --, never through the shell"
    );
}

#[test]
fn the_words_after_e_are_the_command_and_one_line_runs_through_the_shell() {
    assert_eq!(
        filtered(&["kgx", "-e", "ls", "-al", "/"]),
        row(&["kgx"], Some(&["ls", "-al", "/"]))
    );
    assert_eq!(
        filtered(&["kgx", "-e", "ls -al /"]),
        row(&["kgx"], Some(&["/bin/sh", "-c", "ls -al /"]))
    );
    assert_eq!(
        filtered(&["kgx", "-T", "Directory listing", "-e", "vim", "/"]),
        row(&["kgx", "-T", "Directory listing"], Some(&["vim", "/"]))
    );
    // The port's difference: a word is not looked up in PATH here; the
    // host's shell searches it.
    assert_eq!(
        filtered(&["kgx", "-e", "true"]),
        row(&["kgx"], Some(&["true"]))
    );
    assert_eq!(
        filtered(&["kgx", "-e", "$HOME/run"]),
        row(&["kgx"], Some(&["/bin/sh", "-c", "$HOME/run"]))
    );
    assert_eq!(
        filtered(&["kgx", "-e", ""]),
        row(&["kgx"], Some(&["/bin/sh", "-c", ""]))
    );
    assert_eq!(filtered(&["kgx", "-e"]), row(&["kgx"], None));
    assert_eq!(filtered(&["kgx", "--"]), row(&["kgx"], None));
}

#[test]
fn command_is_a_line_for_the_shell_and_the_last_counts() {
    assert_eq!(
        filtered(&["kgx", "--command=ls -al /"]),
        row(&["kgx"], Some(&["/bin/sh", "-c", "ls -al /"]))
    );
    assert_eq!(
        filtered(&["kgx", "--command=foo", "--command=bar"]),
        row(&["kgx"], Some(&["/bin/sh", "-c", "bar"]))
    );
    assert_eq!(
        filtered(&["kgx", "--command=ls", "--"]),
        row(&["kgx"], Some(&["/bin/sh", "-c", "ls"])),
        "an empty -- adds no words"
    );
}

#[test]
fn anything_else_is_the_terminal_s_own() {
    assert_eq!(filtered(&["kgx", "sl"]), row(&["kgx", "sl"], None));
    assert_eq!(
        filtered(&["kgx", "--commandbutnot"]),
        row(&["kgx", "--commandbutnot"], None)
    );
    assert_eq!(filtered(&["kgx"]), row(&["kgx"], None));
    assert_eq!(filtered(&[]), row(&[], None));
}

#[test]
fn command_without_a_value_or_beside_words_is_refused() {
    assert_eq!(
        refused(&["kgx", "--command"]),
        Some(Refusal::MissingCommand)
    );
    assert_eq!(
        refused(&["kgx", "--command="]),
        Some(Refusal::MissingCommand)
    );
    assert_eq!(
        refused(&["kgx", "--command", "ls"]),
        Some(Refusal::MissingCommand),
        "upstream's item 16: the value is not taken from the next word"
    );
    assert_eq!(
        refused(&["kgx", "--command=ls", "-e", "vim"]),
        Some(Refusal::Both)
    );
    assert_eq!(
        refused(&["kgx", "--command=ls", "--", "vim"]),
        Some(Refusal::Both)
    );
    assert_eq!(
        Refusal::MissingCommand.to_string(),
        "Missing argument for --command"
    );
    assert_eq!(
        Refusal::Both.to_string(),
        "Cannot use both --command and positional parameters"
    );
}
