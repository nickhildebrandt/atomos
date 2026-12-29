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

use atomos_testkit::transcript::holds;

use super::command_lines::commands_of;
use super::manual::{Block, blocks_of};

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

/// The transcript of the page `text`, the file `page`, that begins with
/// the line `command`: its fenced block, as the one reader of a page's
/// blocks reads it ([`blocks_of`]); none where the page has no such block.
#[must_use]
pub(crate) fn block_of(page: &std::path::Path, text: &str, command: &str) -> Option<Block> {
    blocks_of(page, text)
        .into_iter()
        .find(|block| block.fenced && block.text.lines().next() == Some(command))
}

/// The page `text` with what its transcript `block` shows printed -- every
/// line after its first, the command -- made `output`, every other byte as
/// it is: none where the block holds no line, or where the page indents it,
/// in a list, so that what it holds is not the page's bytes.
#[must_use]
pub(crate) fn with_output(text: &str, block: &Block, output: &str) -> Option<String> {
    let held = text.get(block.held_at.clone())?;
    if held != block.text {
        return None;
    }
    let (command, _) = held.split_once('\n')?;
    let printed = block.held_at.start + command.len() + 1;
    Some(format!(
        "{}{output}{}",
        &text[..printed],
        &text[block.held_at.end..]
    ))
}

/// What a command printed, `said`, as a page shows it (CONTRIBUTING §8):
/// what the reader can do nothing with and what moves from run to run as
/// [`atomos_testkit::transcript::FIELD`] -- every field that names a place
/// of the run's own, beneath one of `places`, every field that is a digest
/// ([`a_digest`]), and the time at the end of a line ([`untimed`]) -- and,
/// where `through` names
/// the start of a line, every line after the first that starts with it
/// left out ([`atomos_testkit::transcript::LINES_LEFT_OUT`]). Every other
/// character is as it was printed.
#[must_use]
pub(crate) fn as_a_page_shows(
    said: &str,
    places: &[&std::path::Path],
    through: Option<&str>,
) -> String {
    use atomos_testkit::transcript::{FIELD, LINES_LEFT_OUT};

    let places: Vec<String> = places
        .iter()
        .map(|place| place.display().to_string())
        .collect();
    let mut shown = String::new();
    for line in said.lines() {
        let mut fielded = String::new();
        let mut field = String::new();
        for character in line.chars().map(Some).chain(std::iter::once(None)) {
            if let Some(character) = character.filter(|character| !character.is_whitespace()) {
                field.push(character);
                continue;
            }
            if a_digest(&field) || places.iter().any(|place| field.contains(place.as_str())) {
                fielded.push_str(FIELD);
            } else {
                fielded.push_str(&field);
            }
            field.clear();
            fielded.extend(character);
        }
        shown.push_str(&untimed(&fielded).unwrap_or(fielded));
        shown.push('\n');
        if through.is_some_and(|through| line.starts_with(through)) {
            shown.push_str(LINES_LEFT_OUT);
            shown.push('\n');
            break;
        }
    }
    shown
}

/// Whether `field` is a digest, which moves with whatever it is a digest of:
/// a key's fingerprint as OpenSSH writes one, `SHA256:` and its Base64, or
/// a hexadecimal number of 32 digits or more, as a digest is written.
fn a_digest(field: &str) -> bool {
    field.strip_prefix("SHA256:").is_some_and(|base64| {
        !base64.is_empty()
            && base64
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
    }) || (field.len() >= 32 && field.bytes().all(|byte| byte.is_ascii_hexdigit()))
}

/// `line` with the time at its end, which moves from run to run, as
/// `[..]` one space after its words: a duration as
/// `atomos_output::duration` writes one, `0.4 s` or `3 min 07 s`, read
/// whole by that function's own forms (`atomos_output::duration_at`) --
/// one field, as the transcripts' one rule reads a time, so that a step of
/// a minute is written as one of a second, and a run on a loaded machine
/// writes what one on an idle machine does. None where it ends with no
/// time. The one form of a step's time in what a test writes of what was
/// printed: a page's transcript ([`as_a_page_shows`]) and the goldens of
/// `tests/validate.rs`.
#[must_use]
pub(crate) fn untimed(line: &str) -> Option<String> {
    use atomos_testkit::transcript::FIELD;

    line.match_indices(' ')
        .map(|(at, _)| at + 1)
        .find(|&time| atomos_output::duration_at(&line[time..]) == Some(line.len() - time))
        .map(|time| format!("{} {FIELD}", line[..time].trim_end()))
}
