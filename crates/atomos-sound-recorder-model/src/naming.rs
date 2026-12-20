// SPDX-License-Identifier: GPL-3.0-or-later

//! A recording's name, which is its file's name in the recordings
//! directory: the name a new recording gets, and whether a name a person
//! typed can be one.
//!
//! A new recording is named by the translated "Recording %d" with the
//! smallest number from 1 whose name is free (upstream's loop in
//! `Recorder.start`, `src/recorder.ts`). A typed name upstream handed to
//! `g_file_set_display_name` and marked the entry red when it failed,
//! without a word; here a name that cannot be a file's is refused before
//! the file system is asked, with the reason, and a name the file system
//! then refuses is the program's to say.

use atomos_gettext::Message;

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

/// The names a new recording is offered, in order: `template` -- the
/// translated "Recording %d" -- filled with 1, 2, 3 and on, up to
/// [`CANDIDATES`], while each is a name [`checked`] allows. A translation
/// that makes no such name gives none, one without a number gives its one
/// name once, and the numbers end where a name grows too long.
pub fn candidates(template: &str) -> impl Iterator<Item = String> + '_ {
    let named = move |number: u32| atomos_gettext::filled(template, &[number.to_string()]);
    let last = if named(1) == named(2) { 1 } else { CANDIDATES };
    (1..=last)
        .map(named)
        .take_while(|name| checked(name).is_ok())
}

/// Every message a name's refusal is said in, and the default name.
#[must_use]
pub fn messages() -> Vec<Message> {
    vec![RECORDING, EMPTY, CHARACTER, DOTS, LONG]
}
