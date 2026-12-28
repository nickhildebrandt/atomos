// SPDX-License-Identifier: Apache-2.0

//! A transcript as a page shows it, and what a command did held to it: the
//! one reader of a transcript of the manual (`common::manual`) and of the
//! documentation beside the code (`tests/documented.rs`), its output held
//! by the one rule of `atomos_testkit::transcript` (CONTRIBUTING.md §8,
//! §8a).
//!
//! A transcript is written as trycmd writes one: `$ ` before each command,
//! `? failed` or `? <status>` after it where it does not succeed, then what
//! it prints -- standard output and standard error together, as a terminal
//! shows them.

use atomos_conformance::command_line::shown::commands_of;
use atomos_testkit::transcript::holds;

/// One command of a transcript and what the page says it does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Shown {
    /// The words typed after `$ `, read as a shell reads them: a quoted
    /// value one word.
    pub(crate) command: Vec<String>,
    /// The status it exits with.
    pub(crate) status: Status,
    /// What it prints, as the page shows it.
    pub(crate) output: String,
}

/// The status a page says a command exits with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Status {
    /// No `? ` line: it succeeds.
    Succeeds,
    /// `? failed`: any status but success.
    Fails,
    /// `? <n>`: that status.
    Exits(i32),
}

/// The commands of a block, each with its status and output.
#[must_use]
pub(crate) fn shown(block: &str) -> Vec<Shown> {
    let mut found: Vec<Shown> = Vec::new();
    for line in block.lines() {
        if let Some(command) = line.strip_prefix("$ ") {
            found.push(Shown {
                command: words_of(command),
                status: Status::Succeeds,
                output: String::new(),
            });
            continue;
        }
        let Some(last) = found.last_mut() else {
            continue;
        };
        if last.output.is_empty()
            && let Some(status) = line.strip_prefix("? ")
        {
            last.status = status.trim().parse().map_or(Status::Fails, Status::Exits);
            continue;
        }
        last.output.push_str(line);
        last.output.push('\n');
    }
    found
}

/// The words of the one command typed after a `$ `, as
/// [`commands_of`] reads a line.
///
/// # Panics
///
/// Where the line holds no command or more than one.
fn words_of(command: &str) -> Vec<String> {
    let commands = commands_of(command);
    <[Vec<String>; 1]>::try_from(commands).map_or_else(
        |commands| panic!("a `$ ` line types one command, not {commands:?}: {command}"),
        |[words]| words,
    )
}

/// How many of a stream's last lines [`said_on`] shows.
pub(crate) const SAID_LINES: usize = 40;

/// The last lines `stream` held, indented under its name, for a message
/// that says why a command's exit was not the page's: the last
/// [`SAID_LINES`] of them where there are more, and nothing where it printed
/// nothing.
pub(crate) fn said_on(stream: &str, bytes: &[u8]) -> String {
    let text = String::from_utf8_lossy(bytes);
    let lines: Vec<&str> = text.lines().collect();
    if lines.is_empty() {
        return String::new();
    }
    let skipped = lines.len().saturating_sub(SAID_LINES);
    let mut said = if skipped == 0 {
        format!("\n  on {stream}:")
    } else {
        format!(
            "\n  on {stream}, its last {SAID_LINES} lines of {}:",
            lines.len()
        )
    };
    for line in &lines[skipped..] {
        said.push_str("\n    ");
        said.push_str(line);
    }
    said
}

/// What is wrong with what a command did, held to what the page shows: its
/// status, and its output by `atomos_testkit::transcript`'s rule. Where
/// either is not the page's, what it said comes below, as [`said_on`] shows
/// it.
#[must_use]
pub(crate) fn held(at: &str, shown: &Shown, ran: &std::process::Output) -> Vec<String> {
    let mut wrong = Vec::new();
    let code = ran.status.code();
    let status_holds = match shown.status {
        Status::Succeeds => ran.status.success(),
        Status::Fails => !ran.status.success(),
        Status::Exits(wanted) => code == Some(wanted),
    };
    if !status_holds {
        // What it said, below the line: an exit alone does not say why, and
        // stage 3's workspace keeps no record of a command a page runs.
        // reader() sends standard error to its output, so the second is
        // there only for a caller that keeps them apart.
        wrong.push(format!(
            "{at}: `{}` exits with {code:?}, and the page says {}{}{}",
            shown.command.join(" "),
            match shown.status {
                Status::Succeeds => "it succeeds".to_owned(),
                Status::Fails => "it fails".to_owned(),
                Status::Exits(wanted) => format!("{wanted}"),
            },
            said_on("its output", &ran.stdout),
            said_on("standard error", &ran.stderr),
        ));
    }
    let said = String::from_utf8_lossy(&ran.stdout);
    if let Err(mismatch) = holds(&shown.output, &said) {
        wrong.push(format!(
            "{at}: `{}` says something else than the page shows: {}{}",
            shown.command.join(" "),
            atomos_error::said(&mismatch),
            said_on("its output", &ran.stdout),
        ));
    }
    wrong
}
