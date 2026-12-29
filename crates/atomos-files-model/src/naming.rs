// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `nautilus`: `src/nautilus-filename-validator.c`, `src/nautilus-rename-file-popover.c`,
//! `src/nautilus-filename-utilities.c`; ported to Rust.
//!
//! A name a person types for a rename or a new folder: whether Files takes
//! it, what it says about it, and which part of a name a rename selects.
//!
//! [`judge`] ports `src/nautilus-filename-validator.c` of GNOME Files:
//! the typed text is stripped of leading and trailing white space
//! (`nautilus_filename_strip`, `g_unichar_isspace`), then refused, in this
//! order, when it is empty (without a word), holds a slash, is `.` or `..`,
//! or is longer than [`LONGEST`] bytes; a name that passes and starts with
//! a dot is taken with a warning that it hides the file; and a name another
//! entry of the folder already has is refused, in the words of that
//! entry's kind, a folder's or a file's -- only where the name is otherwise
//! valid, as upstream reports a duplicate only then.
//!
//! [`stem`] ports the selection the rename popover makes
//! (`src/nautilus-rename-file-popover.c`): a file's name without its
//! extension, a folder's whole name. The extension is
//! `nautilus_filename_get_extension` of `src/nautilus-filename-utilities.c`
//! ([`extension_start`]): the last dot that is not the name's first
//! character and has something after it, no white space in what follows it,
//! and `.tar` kept with the extension after it (`.tar.gz`).
//!
//! Upstream asks the folder for its longest name (`pathconf`'s
//! `_PC_NAME_MAX`, and `PATH_MAX` less the folder's own path); here the
//! longest is `NAME_MAX`, 255 bytes, of every file system Linux writes a
//! home to, and a name that would make the whole path longer than
//! `PATH_MAX` is refused by the kernel when the file is made.

use std::ops::Range;

use atomos_gettext::Message;

use crate::messages;

/// The longest name a file may have, in bytes: `NAME_MAX`.
pub const LONGEST: usize = 255;

/// What a name is for: the words of every message depend on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Subject {
    /// A file: a rename of one, or an entry of that kind.
    File,
    /// A folder: a new one, a rename of one, or an entry of that kind.
    Folder,
}

/// What Files says about a typed name.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Verdict {
    /// The name Files would give: the typed text stripped of leading and
    /// trailing white space, and ended at a zero character, where a C
    /// string ends.
    pub name: String,
    /// Why the name is refused, where upstream says why.
    pub error: Option<Message>,
    /// What the name does that a person may not expect, where it is taken
    /// nonetheless: a leading dot hides the file.
    pub warning: Option<Message>,
}

impl Verdict {
    /// Whether Files takes the name: it is not empty and nothing refuses
    /// it. An empty name is refused without a word, as upstream's button
    /// is merely insensitive.
    #[must_use]
    pub fn acceptable(&self) -> bool {
        !self.name.is_empty() && self.error.is_none()
    }
}

/// What Files says about `typed`, the text of the entry, for a `subject`.
///
/// `taken` answers whether an entry of the folder has a name -- with the
/// kind of that entry -- and is asked the stripped name only where it is
/// otherwise valid. The file a rename renames is no other entry: the
/// caller answers `None` for its own name, as upstream ignores the
/// original name.
#[must_use]
pub fn judge(typed: &str, subject: Subject, taken: &dyn Fn(&str) -> Option<Subject>) -> Verdict {
    let ended = typed.split('\0').next().unwrap_or_default();
    let name = stripped(ended).to_owned();
    let folder = subject == Subject::Folder;
    let refusal = if name.is_empty() {
        Some(None)
    } else if name.contains('/') {
        Some(Some(chosen(
            folder,
            messages::FOLDER_SLASH,
            messages::FILE_SLASH,
        )))
    } else if name == "." || name == ".." {
        Some(Some(chosen(
            folder,
            messages::FOLDER_DOTS,
            messages::FILE_DOTS,
        )))
    } else if name.len() > LONGEST {
        Some(Some(chosen(
            folder,
            messages::FOLDER_TOO_LONG,
            messages::FILE_TOO_LONG,
        )))
    } else {
        None
    };
    if let Some(error) = refusal {
        return Verdict {
            name,
            error,
            warning: None,
        };
    }
    let warning = name
        .starts_with('.')
        .then(|| chosen(folder, messages::FOLDER_HIDDEN, messages::FILE_HIDDEN));
    let error = taken(&name).map(|existing| {
        chosen(
            existing == Subject::Folder,
            messages::FOLDER_EXISTS,
            messages::FILE_EXISTS,
        )
    });
    Verdict {
        name,
        error,
        warning,
    }
}

/// The folder's message where `folder`, the file's otherwise.
fn chosen(folder: bool, for_folder: Message, for_file: Message) -> Message {
    if folder { for_folder } else { for_file }
}

/// `name` without leading and trailing white space, as
/// `nautilus_filename_strip` strips it.
fn stripped(name: &str) -> &str {
    name.trim_matches(space)
}

/// Whether `character` is white space as GLib's `g_unichar_isspace` says:
/// tab, line feed, carriage return and form feed, and every space,
/// line and paragraph separator of Unicode -- but not the vertical tab or
/// the next-line control, which Rust's `char::is_whitespace` counts.
fn space(character: char) -> bool {
    character.is_whitespace() && !matches!(character, '\u{b}' | '\u{85}')
}

/// The byte range of `name` a rename selects: a file's name without its
/// extension ([`extension_start`]), a folder's whole name. Both ends are
/// character boundaries of `name`; the program counts the characters
/// before each for the entry.
#[must_use]
pub fn stem(name: &str, subject: Subject) -> Range<usize> {
    match subject {
        Subject::File => 0..extension_start(name),
        Subject::Folder => 0..name.len(),
    }
}

/// Where the extension of `name` starts, in bytes: at the last dot after
/// the name's first character that has something after it and no white
/// space in it, at `.tar` where that comes right before it, and at the
/// name's end where it has none (`nautilus_filename_get_extension`).
#[must_use]
pub fn extension_start(name: &str) -> usize {
    let Some(first) = name.chars().next() else {
        return 0;
    };
    let after_first = first.len_utf8();
    let Some(dot) = name[after_first..]
        .rfind('.')
        .map(|found| found + after_first)
    else {
        return name.len();
    };
    let extension = &name[dot..];
    if extension.len() == 1 || extension.chars().any(space) {
        return name.len();
    }
    match dot.checked_sub(".tar".len()) {
        Some(tar) if tar > 0 && &name.as_bytes()[tar..dot] == b".tar" => tar,
        _ => dot,
    }
}
