// SPDX-License-Identifier: Apache-2.0

//! A transcript as a page shows it, and what a command did held to it: the
//! one reader of a transcript of the manual (`common::manual`) and of the
//! documentation beside the code (`tests/documented.rs`), its output held
//! by the one rule of `atomos_testkit::transcript` (CONTRIBUTING.md §8,
//! §8a).
//!
//! A transcript is written as trycmd writes one and read into its commands
//! by `atomos_terminal_text::transcript`, where the notation is read and
//! rendered for readers too: `$ ` before each command, `? failed` or
//! `? <status>` after it where it does not succeed, then what it prints --
//! standard output and standard error together, as a terminal shows them.
//!
//! A page whose transcripts are run is a golden file of the one
//! compare-or-bless, `atomos_testkit::golden` ([`Pages`]): what each
//! command printed is written into the page as
//! `atomos_testkit::transcript::written` writes it, and the page so written
//! held to the page as it is -- the same page holds; one whose transcripts
//! say something else than the program fails with its difference, and is
//! written under `ATOMOS_BLESS=1` (CONTRIBUTING.md §8). The prose around
//! the transcripts is never written.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_conformance::command_line::shown::commands_of;
use atomos_terminal_text::transcript::{PROMPT, Status, Transcript};
use atomos_testkit::transcript::{holds, written};

use super::manual::Block;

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

/// The commands of a block, each with its status and output.
#[must_use]
pub(crate) fn shown(block: &str) -> Vec<Shown> {
    Transcript::read(block)
        .commands
        .into_iter()
        .map(|command| Shown {
            command: words_of(command.typed),
            status: command.status,
            output: command
                .output
                .iter()
                .flat_map(|line| [*line, "\n"])
                .collect(),
        })
        .collect()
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
    let mut wrong = status_held(at, shown, ran);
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

/// What is wrong with the status a command exited with, held to what the
/// page shows, with what it said below, as [`said_on`] shows it: for a test
/// that holds the command's output to the page by [`Pages`], which a bless
/// writes, where a status is the program's behaviour, never written.
#[must_use]
pub(crate) fn status_held(at: &str, shown: &Shown, ran: &std::process::Output) -> Vec<String> {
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
    wrong
}

/// What one command of a page's transcript printed on standard output.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Printed {
    /// The line of the page its block starts at, its fence's, from 1.
    pub(crate) block: usize,
    /// Which of the block's commands, from 0.
    pub(crate) command: usize,
    /// What it printed.
    pub(crate) said: String,
}

/// The directory whose pages [`Pages`] holds and never writes: the
/// findings' pages, which a writer of their own writes whole from the
/// catalogue's entries (block explainwarnings), and no second writer does.
const HELD_NOT_WRITTEN: &str = "docs/warnings";

/// What the commands of each page's transcripts printed, gathered to hold
/// each page whole to what they printed.
#[derive(Debug)]
pub(crate) struct Pages {
    /// Where a page's path that is not whole is read from: the
    /// repository's root.
    root: PathBuf,
    /// Each page's commands that ran, by the page's path.
    printed: BTreeMap<PathBuf, Vec<Printed>>,
}

impl Pages {
    /// None yet; a page's path that is not whole read from `root`.
    pub(crate) fn new(root: &Path) -> Self {
        Self {
            root: root.to_owned(),
            printed: BTreeMap::new(),
        }
    }

    /// What the command `command` of `block` printed, `said`.
    pub(crate) fn record(&mut self, block: &Block, command: usize, said: &[u8]) {
        self.printed
            .entry(block.page.clone())
            .or_default()
            .push(Printed {
                block: block.line,
                command,
                said: String::from_utf8_lossy(said).into_owned(),
            });
    }

    /// What the commands of `page` printed, as they were recorded.
    pub(crate) fn of(&self, page: &Path) -> &[Printed] {
        self.printed.get(page).map_or(&[], Vec::as_slice)
    }

    /// Each page that ran held to itself with its transcripts written anew
    /// from what they printed ([`page_written`]), by
    /// `atomos_testkit::golden`: a page that holds is left as it is, one
    /// that does not fails with its difference, or is written under
    /// `ATOMOS_BLESS=1` -- but a page beneath [`HELD_NOT_WRITTEN`], which
    /// fails with its difference and is never written. What is wrong, a
    /// line each.
    pub(crate) fn held(&self) -> Vec<String> {
        let mut wrong = Vec::new();
        for (page, printed) in &self.printed {
            let path = self.root.join(page);
            let text = std::fs::read_to_string(&path).expect("a page is readable");
            match page_written(&text, printed) {
                // Held, and never written: its own writer writes it.
                Ok(written) if page.starts_with(HELD_NOT_WRITTEN) => {
                    if written != text {
                        wrong.push(format!(
                            "{}: its transcripts print something else than it shows, and its own \
                             writer writes it, never this test's bless:\n{}",
                            page.display(),
                            atomos_testkit::golden::difference(
                                page,
                                text.as_bytes(),
                                written.as_bytes()
                            )
                        ));
                    }
                }
                Ok(written) => {
                    if let Err(error) = atomos_testkit::golden::checked(&path, written) {
                        wrong.push(atomos_error::said(&error));
                    }
                }
                Err(why) => wrong.push(format!("{}: {why}", page.display())),
            }
        }
        wrong
    }
}

/// The page `text` with the output of each command of `printed` written as
/// `atomos_testkit::transcript::written` writes it from what the command
/// printed: every other line, the prose, the fences, the commands and their
/// status lines, as it is. A block is found by its fence's line, and its
/// lines are its fence's indentation and the block's text, as a list item
/// indents one.
///
/// # Errors
///
/// A block not at its line, a line of it indented less than its fence, a
/// command it does not show: what is wrong, said.
pub(crate) fn page_written(text: &str, printed: &[Printed]) -> Result<String, String> {
    let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
    let mut by_block: BTreeMap<usize, Vec<&Printed>> = BTreeMap::new();
    for one in printed {
        by_block.entry(one.block).or_default().push(one);
    }
    // From the page's end, so that a block written longer or shorter moves
    // no line of a block still to be written.
    for (&line, commands) in by_block.iter().rev() {
        let fence = line
            .checked_sub(1)
            .and_then(|index| lines.get(index))
            .ok_or_else(|| format!("line {line}: no block starts there"))?;
        let indent = &fence[..fence.len() - fence.trim_start().len()];
        let marks = fence.trim_start();
        let mark = marks
            .chars()
            .next()
            .filter(|first| ['`', '~'].contains(first));
        let Some(mark) = mark else {
            return Err(format!("line {line}: no fence starts a block there"));
        };
        let width = marks.chars().take_while(|each| *each == mark).count();
        let closing = |each: &str| {
            each.trim_start()
                .chars()
                .take_while(|first| *first == mark)
                .count()
                >= width
        };
        let first = line;
        let end = lines[first..]
            .iter()
            .position(|each| closing(each))
            .map_or(lines.len(), |at| first + at);
        let indent = indent.to_owned();
        let mut content = Vec::with_capacity(end - first);
        for (number, each) in lines[first..end].iter().enumerate() {
            match each.strip_prefix(indent.as_str()) {
                Some(rest) => content.push(rest.to_owned()),
                None if each.trim().is_empty() => content.push(String::new()),
                None => {
                    return Err(format!(
                        "line {}: a line of the block is indented less than its fence, and the \
                         bless writes the block's lines at its fence's indentation",
                        first + number + 1
                    ));
                }
            }
        }
        let block_text: String = content
            .iter()
            .flat_map(|each| [each.as_str(), "\n"])
            .collect();
        let shown_commands = shown(&block_text);
        let prompts: Vec<usize> = content
            .iter()
            .enumerate()
            .filter(|(_, each)| each.starts_with(PROMPT))
            .map(|(index, _)| index)
            .collect();
        let mut commands: Vec<&&Printed> = commands.iter().collect();
        commands.sort_by_key(|one| std::cmp::Reverse(one.command));
        for one in commands {
            let (Some(shown), Some(&prompt)) =
                (shown_commands.get(one.command), prompts.get(one.command))
            else {
                return Err(format!(
                    "line {line}: the block shows no command {}",
                    one.command + 1
                ));
            };
            let start = prompt + 1 + usize::from(shown.status != Status::Succeeds);
            let stop = prompts
                .get(one.command + 1)
                .copied()
                .unwrap_or(content.len());
            let written: Vec<String> = written(&shown.output, &one.said)
                .lines()
                .map(|each| {
                    if each.is_empty() {
                        String::new()
                    } else {
                        format!("{indent}{each}")
                    }
                })
                .collect();
            lines.splice(first + start..first + stop, written);
        }
    }
    let mut page = lines.join("\n");
    if text.ends_with('\n') {
        page.push('\n');
    }
    Ok(page)
}
