// SPDX-License-Identifier: Apache-2.0

//! The `atomos` command lines a page or a help text shows, read as a shell
//! reads them, and held to the grammar the program parses with (CLI-071 of
//! docs/cli/standard.md): the one reader of the README's commands
//! (`tests/readme.rs`), of a new project's `AGENTS.md` (`tests/init.rs`)
//! and of the documentation's, the manual's and the help's
//! (`tests/documented.rs`).
//!
//! A line's words are a POSIX shell's (XBD 2.2, 2.3, 2.7): white space
//! between words, a quoted string one word, `\` taking the next character
//! as it is, `#` at a word's start beginning a comment; `;`, `&` and `|` end
//! one command and begin the next; a redirection (`>`, `2>&1`, `<`, `>>`)
//! and its target no word of the command's; a line ending in `\` goes on on
//! the next. Before the program, assignments (`NAME=value`), `sudo` and
//! `env` with their options are set aside. Nothing is expanded: a page's
//! command is read as it is typed.

use std::path::Path;

use clap::error::ErrorKind;
use pulldown_cmark::{Event, Parser, Tag, TagEnd};

use super::manual::{blocks_of, options};

/// One `atomos` command a page shows, and where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Shown {
    /// Where: the page and the line, or the command whose help it is.
    pub(crate) at: String,
    /// Its words, the program's first.
    pub(crate) words: Vec<String>,
    /// Whether it is typed whole, or a sentence's name of a command, which
    /// may leave out what the command requires.
    pub(crate) whole: bool,
}

/// What a lexer of one line is in the middle of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Within {
    /// Between or inside words.
    Plain,
    /// Inside `'...'`.
    Single,
    /// Inside `"..."`.
    Double,
}

/// The commands of a line being read, and the word it is in the middle of.
#[derive(Debug, Default)]
struct Read {
    /// The commands ended.
    commands: Vec<Vec<String>>,
    /// The words of the command being read.
    words: Vec<String>,
    /// The word being read, where one has begun.
    word: Option<String>,
    /// Whether the next word is a redirection's target.
    redirected: bool,
}

impl Read {
    /// The word being read ended: the command's, or a redirection's target
    /// set aside.
    fn word_ended(&mut self) {
        if let Some(word) = self.word.take() {
            if self.redirected {
                self.redirected = false;
            } else {
                self.words.push(word);
            }
        }
    }

    /// The command being read ended, where it has words; a redirection
    /// without its target ends with it.
    fn command_ended(&mut self) {
        self.word_ended();
        self.redirected = false;
        if !self.words.is_empty() {
            self.commands.push(std::mem::take(&mut self.words));
        }
    }
}

/// The commands of `line`, each as its words: quotes and escapes taken
/// away, a comment and the redirections left out, each command of `a; b &&
/// c | d` apart.
pub(crate) fn commands_of(line: &str) -> Vec<Vec<String>> {
    let mut read = Read::default();
    let mut within = Within::Plain;
    let mut characters = line.chars().peekable();
    while let Some(character) = characters.next() {
        match (within, character) {
            (Within::Single, '\'') | (Within::Double, '"') => within = Within::Plain,
            (Within::Double, '\\')
                if characters
                    .peek()
                    .is_some_and(|next| matches!(next, '"' | '\\' | '$' | '`')) =>
            {
                read.word.get_or_insert_default().extend(characters.next());
            }
            (Within::Plain, '\'') => {
                within = Within::Single;
                read.word.get_or_insert_default();
            }
            (Within::Plain, '"') => {
                within = Within::Double;
                read.word.get_or_insert_default();
            }
            (Within::Plain, '\\') => read.word.get_or_insert_default().extend(characters.next()),
            (Within::Plain, '#') if read.word.is_none() => break,
            (Within::Plain, ';' | '&' | '|') => read.command_ended(),
            (Within::Plain, '<' | '>') => {
                // A number right before the operator is the descriptor it
                // redirects, no word; the operator's own characters follow.
                if read.word.as_deref().is_some_and(|word| {
                    !word.is_empty() && word.chars().all(|digit| digit.is_ascii_digit())
                }) {
                    read.word = None;
                }
                read.word_ended();
                while characters.next_if(|next| "<>&|".contains(*next)).is_some() {}
                read.redirected = true;
            }
            (Within::Plain, blank) if blank.is_whitespace() => read.word_ended(),
            // Inside quotes, or a word's own character.
            _ => read.word.get_or_insert_default().push(character),
        }
    }
    read.command_ended();
    read.commands
}

/// The lines of `text` a shell runs, each with the line it begins on,
/// counted from the first: a line ending in `\` joined to the next. Where
/// `prompted`, only the lines a prompt `$ ` begins, its continuations
/// joined, the prompt taken away -- a transcript's commands, not what they
/// print.
pub(crate) fn lines_run(text: &str, prompted: bool) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    let mut current: Option<(usize, String)> = None;
    for (offset, line) in text.lines().enumerate() {
        let line = match current.take() {
            Some((begins, mut joined)) => {
                joined.push_str(line.trim());
                Some((begins, joined))
            }
            None if prompted => line
                .trim_start()
                .strip_prefix("$ ")
                .map(|command| (offset, command.trim().to_owned())),
            None => Some((offset, line.trim().to_owned())),
        };
        let Some((begins, mut joined)) = line else {
            continue;
        };
        if let Some(continued) = joined.strip_suffix('\\') {
            joined = format!("{} ", continued.trim_end());
            current = Some((begins, joined));
        } else {
            found.push((begins, joined));
        }
    }
    found.extend(current);
    found
}

/// Whether a word is the atomos program: `atomos`, or a path to it.
pub(crate) fn is_atomos(word: &str) -> bool {
    word == "atomos" || word.ends_with("/atomos")
}

/// The options of `sudo` and `env` that take a value as the next word:
/// `sudo -u root`, `env -u NAME`, `env -C DIRECTORY`.
const VALUED: &[&str] = &[
    "-C", "-D", "-g", "-h", "-p", "-R", "-r", "-T", "-t", "-U", "-u",
];

/// Whether `word` assigns a variable for the command: `NAME=value`.
fn assigns(word: &str) -> bool {
    word.split_once('=').is_some_and(|(name, _)| {
        name.starts_with(|first: char| first.is_ascii_alphabetic() || first == '_')
            && name
                .chars()
                .all(|letter| letter.is_ascii_alphanumeric() || letter == '_')
    })
}

/// The words of a command from its program on, where it is atomos: a
/// prompt, assignments, and `sudo` or `env` with their options set aside
/// before it, the program said as `atomos`.
pub(crate) fn atomos_words(words: &[String]) -> Option<Vec<String>> {
    let mut rest = words;
    loop {
        rest = match rest {
            [option, _, after @ ..] if VALUED.contains(&option.as_str()) => after,
            [first, after @ ..]
                if matches!(first.as_str(), "$" | "sudo" | "env")
                    || first.starts_with('-')
                    || assigns(first) =>
            {
                after
            }
            _ => break,
        };
    }
    let (program, arguments) = rest.split_first()?;
    is_atomos(program).then(|| {
        std::iter::once("atomos".to_owned())
            .chain(arguments.iter().cloned())
            .collect()
    })
}

/// Every `atomos` command `text` shows, each at `at` and the line it begins
/// on (`at:<line>`, from `first`): where `prompted`, a transcript's.
pub(crate) fn shown_in(text: &str, at: &str, first: usize, prompted: bool) -> Vec<Shown> {
    lines_run(text, prompted)
        .into_iter()
        .flat_map(|(offset, line)| {
            commands_of(&line)
                .into_iter()
                .filter_map(|words| atomos_words(&words))
                .map(move |words| Shown {
                    at: format!("{at}:{}", first + offset),
                    words,
                    whole: true,
                })
        })
        .collect()
}

/// The line of `text` that `at`, a byte of it, is on.
fn line_at(text: &str, at: usize) -> usize {
    text[..at].matches('\n').count() + 1
}

/// Every `atomos` command `text`, the Markdown page `page`, shows, read as
/// the manual's pages are (`common::manual`): each command of its blocks
/// ([`shown_in_blocks`]) and each its prose names ([`named_in_prose`]).
pub(crate) fn shown_on_page(page: &str, text: &str) -> Vec<Shown> {
    let mut found = shown_in_blocks(page, text);
    found.extend(named_in_prose(page, text));
    found
}

/// Every command of a block of `text`, the Markdown page `page`: a line of
/// a block, read as a shell reads it, whose program is `atomos` or a path
/// ending in `/atomos`, typed whole -- `--help` and `--version` answer, and
/// nothing else may be refused.
pub(crate) fn shown_in_blocks(page: &str, text: &str) -> Vec<Shown> {
    let mut found = Vec::new();
    for block in blocks_of(Path::new(page), text) {
        let begins: usize = block
            .at
            .rsplit(':')
            .next()
            .and_then(|line| line.parse().ok())
            .expect("a block's place ends in its line");
        found.extend(shown_in(&block.text, page, begins + 1, false));
    }
    found
}

/// Whether a word of a sentence's code stands for a value the reader
/// writes rather than being one: a placeholder, a list to fill in, an
/// ellipsis; or is a value, quoted, which may go on past its blanks
/// (`--because "the owner's computer was stolen"`).
fn stands_for(word: &str) -> bool {
    word.contains(['<', '>', '[', ']', '{', '}'])
        || word.contains("...")
        || word.starts_with(['"', '\''])
}

/// Every command the prose of `text`, the Markdown page `page`, names: an
/// inline code span that begins with `atomos` and goes on, if it goes on,
/// with a command's word -- one that begins with a small letter or a
/// hyphen; `atomos Setup` and `atomos Desktop` are names of the product --
/// each a name of a command up to its first word that stands for a value
/// (`atomos status <item>`), an option whose value it is kept without it
/// (`--machine <name>`, `--machine=<name>`): the grammar takes its words
/// and every option it shows, and it may leave out what the command
/// requires, as a sentence naming `atomos publish` does, and the value of
/// the option it ends with.
pub(crate) fn named_in_prose(page: &str, text: &str) -> Vec<Shown> {
    let mut found = Vec::new();
    let mut inside = false;
    for (event, range) in Parser::new_ext(text, options()).into_offset_iter() {
        match event {
            Event::Start(Tag::CodeBlock(_)) => inside = true,
            Event::End(TagEnd::CodeBlock) => inside = false,
            Event::Code(span) if !inside => {
                let mut words: Vec<String> = Vec::new();
                for word in span.split_whitespace() {
                    if !stands_for(word) {
                        words.push(word.to_owned());
                        continue;
                    }
                    // `--machine=<name>`: the option, its value left out.
                    if let Some((option, _)) = word.split_once('=')
                        && option.starts_with('-')
                        && !stands_for(option)
                    {
                        words.push(option.to_owned());
                    }
                    break;
                }
                let command = words.first().is_some_and(|word| word == "atomos")
                    && words.get(1).is_none_or(|word| {
                        word.starts_with(|first: char| first.is_ascii_lowercase() || first == '-')
                    });
                if command {
                    found.push(Shown {
                        at: format!("{page}:{}", line_at(text, range.start)),
                        words,
                        whole: false,
                    });
                }
            }
            _ => {}
        }
    }
    found
}

/// Why the command line refuses a command shown, or nothing where it takes
/// it: `--help` and `--version` answer, and a sentence's name of a command
/// may leave out what the command requires.
pub(crate) fn refused(command: &Shown) -> Option<String> {
    let Err(error) = atomos_cli::command_line::command().try_get_matches_from(&command.words)
    else {
        return None;
    };
    let answered = matches!(
        error.kind(),
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
    );
    let named = !command.whole
        && matches!(
            error.kind(),
            ErrorKind::MissingRequiredArgument
                | ErrorKind::MissingSubcommand
                | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
        );
    // The option a sentence's name ends with, its value left out -- not
    // one given its value, `--for=frobnicate`, which is held whole.
    let unvalued = !command.whole
        && error.kind() == ErrorKind::InvalidValue
        && command
            .words
            .last()
            .is_some_and(|word| word.starts_with('-') && !word.contains('='));
    (!answered && !named && !unvalued).then(|| {
        format!(
            "{}: `{}` is not a command atomos takes: {}",
            command.at,
            command.words.join(" "),
            atomos_error::said(&error).trim_end()
        )
    })
}
