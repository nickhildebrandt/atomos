// SPDX-License-Identifier: Apache-2.0

//! A new recovery key typed back, as its maker types it from the paper: the
//! words atomos showed -- or wrote to the file named for them -- answered
//! once the box that shows them is whole ([`atomos_testkit::run::Run::answering`]).

use std::path::{Path, PathBuf};

use atomos_testkit::run::Answer;

/// The title of the box a new recovery key's words are shown in.
pub(crate) const SHOWN: &str = "Recovery key to write down";

/// The title of the box a mistake typed back is said in.
pub(crate) const MISTAKEN: &str = "Not the words shown";

/// Whether `atomos <arguments>` makes a recovery key: `init`, `key create
/// recovery` and `key rotate recovery` but rehearsed, and `admin remove
/// --rotate-recovery`.
#[must_use]
pub(crate) fn makes_a_key(arguments: &[&str]) -> bool {
    let words: Vec<&str> = arguments
        .iter()
        .copied()
        .filter(|argument| !argument.starts_with('-'))
        .collect();
    let has = |word: &str| arguments.contains(&word);
    words.first() == Some(&"init")
        || (matches!(
            words.as_slice(),
            ["key", "create" | "rotate", "recovery", ..]
        ) && !has("--dry-run")
            && !has("-n"))
        || has("--rotate-recovery")
}

/// The file `arguments` name for the new key's words, under `at` where
/// relative.
#[must_use]
pub(crate) fn key_file(at: &Path, arguments: &[&str]) -> Option<PathBuf> {
    let named = arguments.iter().enumerate().find_map(|(index, argument)| {
        if *argument == "--recovery-key-output" {
            arguments.get(index + 1).copied()
        } else {
            argument.strip_prefix("--recovery-key-output=")
        }
    })?;
    Some(at.join(named))
}

/// The flags a script's run of `atomos <arguments>` -- under `--yes` --
/// that makes a recovery key adds for its words (CLI-044, CLI-026):
/// written to the file `--recovery-key-output` names, or a file in a
/// directory of the run's own where it names none, and read back from it
/// by `--recovery-key-file`. None where the run is a person's, makes no
/// key, or names where its words are read back from.
#[must_use]
pub(crate) fn scripted(arguments: &[&std::ffi::OsStr]) -> Option<Paper> {
    let words: Vec<&str> = arguments
        .iter()
        .filter_map(|argument| argument.to_str())
        .collect();
    let read_back = words
        .iter()
        .any(|word| word.starts_with("--recovery-key-file"));
    if !words.contains(&"--yes") || !makes_a_key(&words) || read_back {
        return None;
    }
    let (directory, written) = if let Some(named) = key_file(Path::new(""), &words) {
        (None, named)
    } else {
        let directory = tempfile::Builder::new()
            .prefix("atomos-cli-paper-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a directory of the run's own");
        let written = directory.path().join("recovery.txt");
        (Some(directory), written)
    };
    let mut flags = Vec::new();
    if directory.is_some() {
        flags.extend(["--recovery-key-output".into(), written.clone().into()]);
    }
    flags.extend(["--recovery-key-file".into(), written.into()]);
    Some(Paper {
        _directory: directory,
        flags,
    })
}

/// A script's paper ([`scripted`]): its flags, and the directory of the
/// run's own it is in, gone with it.
pub(crate) struct Paper {
    _directory: Option<tempfile::TempDir>,
    flags: Vec<std::ffi::OsString>,
}

impl Paper {
    /// The flags, in order.
    pub(crate) fn iter(&self) -> impl Iterator<Item = &std::ffi::OsString> {
        self.flags.iter()
    }
}

/// The 27 words of the recovery key the last box titled [`SHOWN`] in
/// `said` shows, each after its position, as a person types them back from
/// the rows: none until the box is whole.
#[must_use]
pub(crate) fn shown_words(said: &str) -> Option<String> {
    let shown = &said[said.rfind(SHOWN)?..];
    let whole = &shown[..shown.find('\u{2514}')?];
    let tokens: Vec<&str> = whole
        .split(|character: char| character.is_whitespace() || character == '\u{2502}')
        .filter(|token| !token.is_empty())
        .collect();
    let mut words = Vec::new();
    for pair in tokens.windows(2) {
        if pair[0] == (words.len() + 1).to_string()
            && pair[1].bytes().all(|byte| byte.is_ascii_lowercase())
        {
            words.push(pair[1]);
        }
    }
    (words.len() == 27).then(|| words.join(" "))
}

/// How many boxes titled `title` in `said` are whole.
fn whole(said: &str, title: &str) -> usize {
    said.match_indices(title)
        .filter(|(at, _)| said[*at..].contains('\u{2514}'))
        .count()
}

/// The words of the new key `said` showed -- or `file` holds, where one was
/// named -- as written down on one line.
fn written_down(said: &str, file: Option<&Path>) -> String {
    match file {
        Some(file) => std::fs::read_to_string(file)
            .unwrap_or_else(|error| panic!("{}: {}", file.display(), atomos_error::said(&error)))
            .split_whitespace()
            .filter(|token| !token.bytes().all(|byte| byte.is_ascii_digit()))
            .collect::<Vec<_>>()
            .join(" "),
        None => shown_words(said).unwrap_or_else(|| panic!("the key shown: {said}")),
    }
}

/// One answer to the words asked back: what is typed, made of the words
/// written down -- or nothing, standard input closed.
pub(crate) type Typed = Box<dyn Fn(&str) -> Option<String> + Send>;

/// The words written down, typed back right.
pub(crate) fn right() -> Typed {
    Box::new(|words| Some(words.to_owned()))
}

/// The answerer of `atomos <arguments>` run in `at` that types a new
/// recovery key's words back right, where it makes one.
#[must_use]
pub(crate) fn typing_back(
    at: &Path,
    arguments: &[&str],
) -> Option<impl FnMut(&str) -> Answer + Send + 'static> {
    typing_back_as(at, arguments, vec![right()])
}

/// [`typing_back`], answering the words asked back with each of `typed` in
/// turn, on the terminal: the first once the box that shows them is whole,
/// each next one once the box that says a mistake is, and the terminal's
/// end of input at the prompt after the last: typed before it, the prompt
/// would throw it away. None where nothing is typed back: no key is made,
/// or `--recovery-key-file` names the file its words are read from.
#[must_use]
pub(crate) fn typing_back_as(
    at: &Path,
    arguments: &[&str],
    typed: Vec<Typed>,
) -> Option<impl FnMut(&str) -> Answer + Send + 'static> {
    let file = key_file(at, arguments);
    let mut answered = 0;
    let read_back = arguments
        .iter()
        .any(|argument| argument.starts_with("--recovery-key-file"));
    (makes_a_key(arguments) && !read_back).then_some(move |said: &str| {
        let asked = if whole(said, SHOWN) == 0 {
            0
        } else {
            1 + whole(said, MISTAKEN)
        };
        // Typed once the prompt asks: a prompt that turns the echo off
        // throws away what was typed before it.
        if asked <= answered || !super::prompting(said) {
            return Answer::Waiting;
        }
        let Some(typing) = typed.get(answered) else {
            return Answer::Last(String::new());
        };
        let answer = typing(&written_down(said, file.as_deref()));
        answered += 1;
        answer.map_or(Answer::Last(String::new()), |text| {
            Answer::Typed(format!("{text}\n"))
        })
    })
}

/// A project's record that holds no recovery key: what a key made for
/// another project is begun under.
struct Unheld;

impl atomos_recovery::Ledger<atomos_recovery::ProjectRecoveryKey> for Unheld {
    fn rooted(&self) -> bool {
        false
    }

    fn record(&mut self, _: atomos_recovery::Event<atomos_recovery::ProjectRecoveryKey>) {}
}

/// The words of a recovery key made for another project, `scope`, on one
/// line as its paper holds them: never typed back, so never committed --
/// words no project's key is derived from.
#[must_use]
pub(crate) fn another_projects(scope: &str) -> String {
    use atomos_recovery::{Ceremony, Language, Surface, Unrooted};

    let first = Unrooted::of(&Unheld).expect("a record with no key");
    let mut ceremony = Ceremony::begin(&first, Language::English).expect("randomness");
    ceremony.show(std::time::Duration::ZERO);
    ceremony
        .presentation(Surface::Terminal, scope)
        .expect("shown on a terminal")
        .rows_text()
        .expose_secret()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}
