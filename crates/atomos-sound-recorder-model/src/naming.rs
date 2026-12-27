// SPDX-License-Identifier: GPL-3.0-or-later

//! A recording's name, which is its file's name in the recordings
//! directory without its extension: the name a new recording gets, whether
//! a name a person typed can be one, and the file name each is written as.
//!
//! A new recording is named by the translated "Recording %d" with the
//! smallest number from 1 whose name is free (upstream's loop in
//! `Recorder.start`, `src/recorder.ts`). A typed name upstream handed to
//! `g_file_set_display_name` and marked the entry red when it failed,
//! without a word; here a name that cannot be a file's is refused before
//! the file system is asked, with the reason, and a name the file system
//! then refuses is the program's to say.
//!
//! Upstream's files had no extension, so that no other program knew them
//! for sound (#146). Here a recording's file carries its format's
//! extension ([`file_name`]), which the list does not show ([`shown`]),
//! and a rename keeps it (the port's D3).

use atomos_encoding::container::Format;
use atomos_gettext::Message;

use crate::encoding::FORMATS;
use crate::text::Text;

/// The longest name a file of the recordings directory may have, in bytes:
/// `NAME_MAX` of every file system Linux writes recordings to.
pub const LONGEST: usize = 255;

/// The default name of a recording, `%d` its number (upstream's message).
pub const RECORDING: Message = Message::new("Recording %d");

/// An empty name (new in the port).
pub const EMPTY: Message = Message::new("The name cannot be empty");
/// A name that holds a character no file name may, `%s` the character
/// (new in the port).
pub const CHARACTER: Message = Message::new("The name cannot contain \u{201c}%s\u{201d}");
/// A name that is `.` or `..` (new in the port).
pub const DOTS: Message =
    Message::new("The name cannot be \u{201c}.\u{201d} or \u{201c}..\u{201d}");
/// A name longer than a file's may be (new in the port).
pub const LONG: Message = Message::new("The name is too long");

/// Why a name cannot be a recording's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, thiserror::Error)]
pub enum Refusal {
    /// It is empty.
    #[error("the name is empty")]
    Empty,
    /// It holds a slash, which separates directories, or a zero byte,
    /// which ends a path for the kernel.
    #[error("the name holds {0:?}, which no file name may")]
    Character(char),
    /// It is `.` or `..`, which name directories.
    #[error("the name is a directory's own")]
    Dots,
    /// It is longer than [`LONGEST`] bytes.
    #[error("the name is longer than {LONGEST} bytes")]
    Long,
}

impl Refusal {
    /// What the person reads.
    #[must_use]
    pub fn text(self) -> Text {
        match self {
            Self::Empty => Text::of(EMPTY),
            Self::Character(character) => {
                Text::with(CHARACTER, &[&character.escape_default().to_string()])
            }
            Self::Dots => Text::of(DOTS),
            Self::Long => Text::of(LONG),
        }
    }
}

/// `name` where it can be a recording's.
///
/// # Errors
///
/// The [`Refusal`] that says why it cannot: the first of empty, a slash or
/// a zero byte, a directory's own name, and too long.
pub fn checked(name: &str) -> Result<&str, Refusal> {
    if name.is_empty() {
        return Err(Refusal::Empty);
    }
    if let Some(character) = name
        .chars()
        .find(|character| matches!(character, '/' | '\0'))
    {
        return Err(Refusal::Character(character));
    }
    if matches!(name, "." | "..") {
        return Err(Refusal::Dots);
    }
    if name.len() > LONGEST {
        return Err(Refusal::Long);
    }
    Ok(name)
}

/// How many names a new recording is offered at most: far more than a
/// person keeps, and a bound on a search a full directory would make.
pub const CANDIDATES: u32 = 1_000_000;

/// The file names a new recording is offered, in order: `template` -- the
/// translated "Recording %d" -- filled with 1, 2, 3 and on, up to
/// [`CANDIDATES`], each with `extension`, while each is a file name
/// [`file_name`] allows. A translation that makes no such name gives none,
/// one without a number gives its one name once, and the numbers end where
/// a name grows too long.
pub fn candidates<'a>(
    template: &'a str,
    extension: Option<&'a str>,
) -> impl Iterator<Item = String> + 'a {
    let named = move |number: u32| atomos_gettext::filled(template, &[number.to_string()]);
    let last = if named(1) == named(2) { 1 } else { CANDIDATES };
    (1..=last)
        .map(move |number| file_name(&named(number), extension))
        .map_while(Result::ok)
}

/// The candidates for a new recording beside the `files` of its directory,
/// in order: those whose name, shown without its extension, is no file's
/// shown name, so that `Recording 1.opus` is not made beside
/// `Recording 1.ogg`, which the list shows by the same name.
pub fn free<'a, S: AsRef<str>>(
    template: &'a str,
    extension: Option<&'a str>,
    files: &'a [S],
) -> impl Iterator<Item = String> + 'a {
    let taken: std::collections::HashSet<&str> =
        files.iter().map(|file| shown(file.as_ref()).0).collect();
    candidates(template, extension).filter(move |candidate| !taken.contains(shown(candidate).0))
}

/// Whether a file of the `files` of a directory other than `own`, the
/// recording's own file, is shown as `name`: another format's, or one
/// whose deletion is still pending, so that a rename to it would show two
/// recordings by one name.
#[must_use]
pub fn taken<S: AsRef<str>>(name: &str, own: &str, files: &[S]) -> bool {
    files
        .iter()
        .map(AsRef::as_ref)
        .any(|file| file != own && shown(file).0 == name)
}

/// The extensions a recording's name is shown without: every offered
/// format's ([`FORMATS`], in its order) and `oga`, the other of Ogg's
/// audio. A name with another extension -- `notes.v2` -- is shown whole,
/// so that nothing a person typed is taken for an extension.
pub const EXTENSIONS: [&str; FORMATS.len() + 1] = [
    Format::sound(FORMATS[0]).extension(),
    Format::sound(FORMATS[1]).extension(),
    Format::sound(FORMATS[2]).extension(),
    Format::sound(FORMATS[3]).extension(),
    "oga",
];

/// The file name of a recording named `name` with `extension`, or the name
/// alone where it has none.
///
/// # Errors
///
/// The [`Refusal`] of [`checked`] where `name` cannot be a recording's,
/// and [`Refusal::Long`] where the name with its extension is longer than
/// [`LONGEST`] bytes.
pub fn file_name(name: &str, extension: Option<&str>) -> Result<String, Refusal> {
    let name = checked(name)?;
    let file = match extension {
        Some(extension) => format!("{name}.{extension}"),
        None => name.to_owned(),
    };
    if file.len() > LONGEST {
        return Err(Refusal::Long);
    }
    Ok(file)
}

/// The name a recording whose file is `file` is shown by, and the
/// extension it was written with: the file's name without one of the
/// [`EXTENSIONS`], or whole. A file named only by an extension --
/// `.opus` -- is shown whole.
#[must_use]
pub fn shown(file: &str) -> (&str, Option<&str>) {
    match file.rsplit_once('.') {
        Some((name, extension)) if !name.is_empty() && EXTENSIONS.contains(&extension) => {
            (name, Some(extension))
        }
        _ => (file, None),
    }
}

/// Every message a name's refusal is said in, and the default name.
#[must_use]
pub fn messages() -> Vec<Message> {
    vec![RECORDING, EMPTY, CHARACTER, DOTS, LONG]
}
