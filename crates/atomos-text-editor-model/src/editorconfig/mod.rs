// SPDX-License-Identifier: GPL-3.0-or-later

//! The settings a document's `.editorconfig` files give: the `EditorConfig`
//! specification 0.17.2 (<https://spec.editorconfig.org/>), read by a
//! reader of this crate's own in place of the C library `libeditorconfig`,
//! and src/editorconfig/editor-page-editorconfig.c and editorconfig-glib.c
//! of GNOME Text Editor 51.0, which turn its properties into settings.
//!
//! The program reads the files itself, asynchronously: [`candidates`]
//! names them, nearest first, for a document's path; it reads each that
//! is there with [`read`], and may stop after the first that
//! [`File::is_root`]; [`properties`] then answers what applies to the
//! document, on a thread of the program's and cancelled by it when the
//! person moves on, and [`Properties::layer`] the settings of it the Text
//! Editor takes.
//!
//! # The file
//!
//! A file is read a line at a time, each line's blanks at either end taken
//! off: a blank line or one that starts with `;` or `#` is passed over; a
//! line in `[` and `]` begins a section whose name, between them, is a
//! [`glob`] of the paths it applies to; and a line with a `=` is a pair of
//! a key, before the first `=`, and a value after it, both trimmed. Any
//! other line makes the file no `EditorConfig` file, as the specification
//! says and as `libeditorconfig`, whose failure upstream took for no
//! settings at all, reads it. A `;` or `#` later in a line is part of it.
//! Keys are lowered; of the pairs before the first section, the preamble,
//! only `root` counts, set by the value `true` in any case. A byte order
//! mark at the start is passed over, and a line may end in a carriage
//! return before its line feed.
//!
//! A file is bounded: [`MAXIMUM_FILE_LENGTH`] bytes, [`MAXIMUM_SECTIONS`]
//! sections, [`MAXIMUM_PAIRS`] pairs, keys of [`MAXIMUM_KEY_LENGTH`] and
//! values of [`MAXIMUM_VALUE_LENGTH`] characters, the 1024 and 4096 the
//! specification asks every core to take, and section names of
//! [`glob::MAXIMUM_LENGTH`] characters each and [`MAXIMUM_GLOBS_LENGTH`]
//! together, so that matching a document against a file is bounded too. A
//! file beyond a bound is an error rather than read in part.
//!
//! # What applies to a document
//!
//! Every section of every file whose glob matches the document's path from
//! the file's directory applies, the farthest file first and a file's
//! sections in their order, a later pair replacing the value of an earlier
//! one of its key: the nearest file's last word stands. The search stops
//! at the first file, from the nearest, whose preamble says `root = true`.
//! Then, as `libeditorconfig` does and the core tests hold:
//!
//! - the values of `indent_style`, `indent_size`, `tab_width`,
//!   `end_of_line`, `charset`, `trim_trailing_whitespace` and
//!   `insert_final_newline` are lowered;
//! - `indent_style = tab` without an `indent_size` gives `indent_size =
//!   tab`;
//! - an `indent_size` other than `tab` without a `tab_width` gives that
//!   `tab_width`;
//! - `indent_size = tab` with a `tab_width` gives `indent_size` that width.
//!
//! A value `unset` stays in the properties, as `libeditorconfig` reports it,
//! and stands for no value in every typed answer, so that a nearer file
//! takes back what a farther one set.
//!
//! # The settings
//!
//! Upstream's provider took `indent_style`, `indent_size`, `tab_width`,
//! `max_line_length` and `insert_final_newline` (editor-page-editorconfig.c);
//! it ignored `end_of_line`, `charset` and `trim_trailing_whitespace`. The
//! port honours every property of the specification's core but
//! `spelling_language`, which [`Properties`] answers for a later use:
//!
//! - [`Properties::layer`] gives the settings a page layers: the
//!   indentation, the tab width, the right margin at `max_line_length`, the
//!   final newline, and whether trailing blanks are trimmed on saving
//!   (`trim_trailing_whitespace`, a setting of the port's own,
//!   [`crate::settings`]);
//! - [`Properties::end_of_line`] and [`Properties::character_set`] are
//!   what the document is written with, which are no settings of a page
//!   but the document's own: the program sets the document's line ends and
//!   encoding to them once its file is read, and whenever the files are
//!   read again.
//!
//! [`Properties::layer`] corrects how upstream took its properties, each a
//! defect of its:
//!
//! - `indent_size = tab` is [`IndentWidth::TabWidth`]; upstream read it as
//!   the number 0, an indentation of no width.
//! - A number is a whole number, and taken only within the setting's range
//!   ([`crate::settings`]); upstream took the leading digits of any value,
//!   `max_line_length = off` as a margin at column 0, and handed
//!   GtkSourceView what its properties refuse.
//! - `indent_style` and `insert_final_newline` answer only for a value the
//!   specification defines; upstream read every `indent_style` but `tab`,
//!   `unset` and a misspelling among them, as spaces, and every
//!   `insert_final_newline` but `true` as false, where the specification
//!   asks a plugin to ignore what it does not know.
//! - The answer is the document's alone: upstream's provider kept the
//!   indent width and the final newline of a file it had read before, as
//!   it reset only the other settings.

pub mod glob;

use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use self::glob::Glob;
use crate::modeline::is_space;
use crate::settings::{IndentWidth, Layer, MarginPosition, Width};

/// The name of an `EditorConfig` file.
pub const FILE_NAME: &str = ".editorconfig";

/// The longest file read, in bytes.
pub const MAXIMUM_FILE_LENGTH: usize = 256 * 1024;

/// The most sections a file may hold.
pub const MAXIMUM_SECTIONS: usize = 1024;

/// The most pairs a file may hold, the preamble's among them.
pub const MAXIMUM_PAIRS: usize = 8192;

/// The longest key, in characters.
pub const MAXIMUM_KEY_LENGTH: usize = 1024;

/// The longest value, in characters.
pub const MAXIMUM_VALUE_LENGTH: usize = 4096;

/// The most characters the section names of a file may come to together.
/// The work of matching a document against a file grows with them and with
/// the document's path: at this bound and a path of
/// [`MAXIMUM_PATH_LENGTH`] bytes, eight globs of 1024 characters made to be
/// slow (`*a` repeated) take 0.38 seconds of one core, each of them under
/// 0.05, which is how long a cancelled [`properties`] may still run
/// (measured 2026-12-18, x86-64, optimised).
pub const MAXIMUM_GLOBS_LENGTH: usize = 8 * 1024;

/// The most directories above a document whose files are read.
pub const MAXIMUM_DIRECTORIES: usize = 128;

/// The longest path of a document, in bytes: Linux's `PATH_MAX`.
pub const MAXIMUM_PATH_LENGTH: usize = 4096;

atomos_error::error! {
    /// What a file is not, or a document's path does not allow.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The file is longer than [`MAXIMUM_FILE_LENGTH`].
        #[error(
            "the file is {length} bytes long, longer than the {maximum} an EditorConfig file may be"
        )]
        TooLong {
            /// Its length.
            length: usize,
            /// The longest it may be.
            maximum: usize,
        },
        /// A line is none of the kinds a file holds.
        #[error("line {line} is neither blank, a comment, a section's header nor a key and a value")]
        Malformed {
            /// The line, from 1.
            line: usize,
        },
        /// A key is longer than [`MAXIMUM_KEY_LENGTH`].
        #[error("line {line} has a key of {length} characters, longer than the {maximum} a key may be")]
        KeyTooLong {
            /// The line, from 1.
            line: usize,
            /// The key's length.
            length: usize,
            /// The longest it may be.
            maximum: usize,
        },
        /// A value is longer than [`MAXIMUM_VALUE_LENGTH`].
        #[error(
            "line {line} has a value of {length} characters, longer than the {maximum} a value may be"
        )]
        ValueTooLong {
            /// The line, from 1.
            line: usize,
            /// The value's length.
            length: usize,
            /// The longest it may be.
            maximum: usize,
        },
        /// The file has more sections than [`MAXIMUM_SECTIONS`].
        #[error("line {line} begins a section beyond the {maximum} a file may hold")]
        TooManySections {
            /// The line, from 1.
            line: usize,
            /// The most a file may hold.
            maximum: usize,
        },
        /// The file has more pairs than [`MAXIMUM_PAIRS`].
        #[error("line {line} holds a pair beyond the {maximum} a file may hold")]
        TooManyPairs {
            /// The line, from 1.
            line: usize,
            /// The most a file may hold.
            maximum: usize,
        },
        /// The section names come to more than [`MAXIMUM_GLOBS_LENGTH`].
        #[error(
            "line {line} begins a section whose name takes the file's section names beyond the {maximum} characters they may come to"
        )]
        GlobsTooLong {
            /// The line, from 1.
            line: usize,
            /// The most they may come to.
            maximum: usize,
        },
        /// A section's name is no glob this reader takes.
        #[error("line {line} begins a section whose name is no glob this reader takes")]
        Glob {
            /// The line, from 1.
            line: usize,
            /// Why.
            #[source]
            source: glob::Error,
        },
        /// The document's path is not absolute.
        #[error("the document's path {} is not absolute", path.display())]
        NotAbsolute {
            /// The path.
            path: PathBuf,
        },
        /// The document's path names a parent directory.
        #[error("the document's path {} names a parent directory", path.display())]
        ParentDirectory {
            /// The path.
            path: PathBuf,
        },
        /// The document's path is longer than [`MAXIMUM_PATH_LENGTH`].
        #[error("the document's path is {length} bytes long, longer than the {maximum} a path may be")]
        PathTooLong {
            /// Its length.
            length: usize,
            /// The longest it may be.
            maximum: usize,
        },
        /// A file handed in is in no directory above the document.
        #[error("{} is in no directory above {}", file.display(), document.display())]
        Unrelated {
            /// The file.
            file: PathBuf,
            /// The document.
            document: PathBuf,
        },
        /// The program cancelled the work.
        #[error("the matching of the document against its EditorConfig files was cancelled")]
        Cancelled,
        /// More files were handed in than [`MAXIMUM_DIRECTORIES`].
        #[error("more than {maximum} EditorConfig files were handed in for one document")]
        TooManyFiles {
            /// The most there may be.
            maximum: usize,
        },
    }
}

/// A key and its value.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Pair {
    /// The key, lowered.
    pub key: String,
    /// The value, trimmed.
    pub value: String,
}

/// A section of a file: its glob and its pairs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    /// The name between the brackets.
    name: String,
    /// The name read as a glob.
    glob: Glob,
    /// The pairs, in their order.
    pairs: Vec<Pair>,
}

impl Section {
    /// The name between the brackets, as written.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The name read as a glob.
    #[must_use]
    pub fn glob(&self) -> &Glob {
        &self.glob
    }

    /// The pairs, in their order.
    #[must_use]
    pub fn pairs(&self) -> &[Pair] {
        &self.pairs
    }
}

/// An `EditorConfig` file, read.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct File {
    /// Whether its preamble says `root = true`.
    root: bool,
    /// Its sections, in their order.
    sections: Vec<Section>,
}

impl File {
    /// Whether its preamble says `root = true`: no file farther from the
    /// document is read.
    #[must_use]
    pub fn is_root(&self) -> bool {
        self.root
    }

    /// Its sections, in their order.
    #[must_use]
    pub fn sections(&self) -> &[Section] {
        &self.sections
    }
}

/// An `EditorConfig` file read from its text.
///
/// # Errors
///
/// [`Error::Malformed`] for a line of none of the kinds a file holds, and
/// the errors of the bounds: [`Error::TooLong`], [`Error::KeyTooLong`],
/// [`Error::ValueTooLong`], [`Error::TooManySections`],
/// [`Error::TooManyPairs`], [`Error::GlobsTooLong`] and [`Error::Glob`].
pub fn read(input: &str) -> Result<File, Error> {
    if input.len() > MAXIMUM_FILE_LENGTH {
        return Err(Error::TooLong {
            length: input.len(),
            maximum: MAXIMUM_FILE_LENGTH,
        });
    }
    let text = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut file = File::default();
    let mut pairs = 0;
    let mut globs_length = 0;
    for (index, line) in text.split('\n').enumerate() {
        let number = index + 1;
        let line = line.trim_matches(|character: char| u8::try_from(character).is_ok_and(is_space));
        if line.is_empty() || line.starts_with([';', '#']) {
            continue;
        }
        if let Some(name) = line
            .strip_prefix('[')
            .and_then(|line| line.strip_suffix(']'))
        {
            if file.sections.len() == MAXIMUM_SECTIONS {
                return Err(Error::TooManySections {
                    line: number,
                    maximum: MAXIMUM_SECTIONS,
                });
            }
            globs_length += name.chars().count();
            if globs_length > MAXIMUM_GLOBS_LENGTH {
                return Err(Error::GlobsTooLong {
                    line: number,
                    maximum: MAXIMUM_GLOBS_LENGTH,
                });
            }
            let glob = glob::read(name).map_err(|source| Error::Glob {
                line: number,
                source,
            })?;
            file.sections.push(Section {
                name: name.to_owned(),
                glob,
                pairs: Vec::new(),
            });
            continue;
        }
        let pair = pair(line, number)?;
        pairs += 1;
        if pairs > MAXIMUM_PAIRS {
            return Err(Error::TooManyPairs {
                line: number,
                maximum: MAXIMUM_PAIRS,
            });
        }
        match file.sections.last_mut() {
            Some(section) => section.pairs.push(pair),
            None if pair.key == "root" => file.root = pair.value.eq_ignore_ascii_case("true"),
            None => {}
        }
    }
    Ok(file)
}

/// The pair of a line that is neither blank, a comment nor a section's
/// header.
fn pair(line: &str, number: usize) -> Result<Pair, Error> {
    let Some((key, value)) = line.split_once('=') else {
        return Err(Error::Malformed { line: number });
    };
    let trim = |text: &str| -> String {
        text.trim_matches(|character: char| u8::try_from(character).is_ok_and(is_space))
            .to_owned()
    };
    let (key, value) = (trim(key).to_ascii_lowercase(), trim(value));
    if key.is_empty() {
        return Err(Error::Malformed { line: number });
    }
    let length = key.chars().count();
    if length > MAXIMUM_KEY_LENGTH {
        return Err(Error::KeyTooLong {
            line: number,
            length,
            maximum: MAXIMUM_KEY_LENGTH,
        });
    }
    let length = value.chars().count();
    if length > MAXIMUM_VALUE_LENGTH {
        return Err(Error::ValueTooLong {
            line: number,
            length,
            maximum: MAXIMUM_VALUE_LENGTH,
        });
    }
    Ok(Pair { key, value })
}

/// The `EditorConfig` files that may apply to a document, nearest first: one
/// in each directory above it, up to the root or [`MAXIMUM_DIRECTORIES`].
///
/// # Errors
///
/// [`Error::NotAbsolute`], [`Error::ParentDirectory`] and
/// [`Error::PathTooLong`], where the document's path is no absolute path
/// without `..` of at most [`MAXIMUM_PATH_LENGTH`] bytes.
pub fn candidates(document: &Path) -> Result<Vec<PathBuf>, Error> {
    checked(document)?;
    Ok(document
        .ancestors()
        .skip(1)
        .take(MAXIMUM_DIRECTORIES)
        .map(|directory| directory.join(FILE_NAME))
        .collect())
}

/// What the files apply to a document, each handed with its path, nearest
/// first: those up to the first that [`File::is_root`], the farthest read
/// first; a file that is not there is left out. The program runs it on a
/// thread of its own and sets `cancelled` when the person moves on; it is
/// read before each section is matched, so that the work ends within one
/// glob's matching.
///
/// # Errors
///
/// The errors of [`candidates`] for the document's path,
/// [`Error::Unrelated`] for a file in no directory above the document,
/// [`Error::TooManyFiles`] for more files than [`MAXIMUM_DIRECTORIES`], and
/// [`Error::Cancelled`] once `cancelled` is set.
pub fn properties(
    document: &Path,
    files: &[(&Path, &File)],
    cancelled: &AtomicBool,
) -> Result<Properties, Error> {
    checked(document)?;
    let mut applying = Vec::new();
    for &(path, file) in files {
        if applying.len() == MAXIMUM_DIRECTORIES {
            return Err(Error::TooManyFiles {
                maximum: MAXIMUM_DIRECTORIES,
            });
        }
        let relative = path
            .parent()
            .and_then(|directory| document.strip_prefix(directory).ok())
            .map(|relative| {
                relative
                    .components()
                    .map(|component| component.as_os_str().to_string_lossy())
                    .collect::<Vec<_>>()
                    .join("/")
            })
            .filter(|relative| !relative.is_empty())
            .ok_or_else(|| Error::Unrelated {
                file: path.to_path_buf(),
                document: document.to_path_buf(),
            })?;
        applying.push((relative, file));
        if file.is_root() {
            break;
        }
    }
    let mut properties = Properties::default();
    for (relative, file) in applying.iter().rev() {
        for section in &file.sections {
            // Ordering: Relaxed -- a cancel flag that is only polled; on seeing it the
            // reading returns and reads nothing the canceller wrote before setting it.
            if cancelled.load(Ordering::Relaxed) {
                return Err(Error::Cancelled);
            }
            if section.glob.matches(relative) {
                for pair in &section.pairs {
                    properties.set(&pair.key, &pair.value);
                }
            }
        }
    }
    properties.complete();
    Ok(properties)
}

/// The document's path, if it is one [`candidates`] takes.
fn checked(document: &Path) -> Result<(), Error> {
    let length = document.as_os_str().len();
    if length > MAXIMUM_PATH_LENGTH {
        return Err(Error::PathTooLong {
            length,
            maximum: MAXIMUM_PATH_LENGTH,
        });
    }
    if !document.is_absolute() {
        return Err(Error::NotAbsolute {
            path: document.to_path_buf(),
        });
    }
    if document
        .components()
        .any(|component| component == Component::ParentDir)
    {
        return Err(Error::ParentDirectory {
            path: document.to_path_buf(),
        });
    }
    Ok(())
}

/// The keys whose values `libeditorconfig` lowers.
const LOWERED: &[&str] = &[
    "indent_style",
    "indent_size",
    "tab_width",
    "end_of_line",
    "charset",
    "trim_trailing_whitespace",
    "insert_final_newline",
];

/// The pairs that apply to a document, each key once.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Properties {
    /// The pairs, in the order their keys first applied.
    pairs: Vec<Pair>,
}

/// `indent_style`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IndentStyle {
    /// `tab`.
    Tab,
    /// `space`.
    Space,
}

/// `indent_size`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IndentSize {
    /// `tab`: as wide as a tab.
    Tab,
    /// A number of columns.
    Columns(u32),
}

/// `end_of_line`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EndOfLine {
    /// `lf`.
    LineFeed,
    /// `cr`.
    CarriageReturn,
    /// `crlf`.
    CarriageReturnLineFeed,
}

impl EndOfLine {
    /// The word `EditorConfig` writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::LineFeed => "lf",
            Self::CarriageReturn => "cr",
            Self::CarriageReturnLineFeed => "crlf",
        }
    }
}

/// `charset`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CharacterSet {
    /// `latin1`: ISO 8859-1.
    Latin1,
    /// `utf-8`.
    Utf8,
    /// `utf-8-bom`: UTF-8 after a byte order mark.
    Utf8WithByteOrderMark,
    /// `utf-16be`.
    Utf16BigEndian,
    /// `utf-16le`.
    Utf16LittleEndian,
}

impl CharacterSet {
    /// The word `EditorConfig` writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Latin1 => "latin1",
            Self::Utf8 => "utf-8",
            Self::Utf8WithByteOrderMark => "utf-8-bom",
            Self::Utf16BigEndian => "utf-16be",
            Self::Utf16LittleEndian => "utf-16le",
        }
    }
}

/// `max_line_length`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MaximumLineLength {
    /// `off`: no limit.
    Off,
    /// A number of columns.
    Columns(u32),
}

impl Properties {
    /// The value of a key, in any case, `unset` among them.
    #[must_use]
    pub fn get(&self, key: &str) -> Option<&str> {
        self.pairs
            .iter()
            .find(|pair| pair.key.eq_ignore_ascii_case(key))
            .map(|pair| pair.value.as_str())
    }

    /// The pairs, in the order their keys first applied.
    #[must_use]
    pub fn pairs(&self) -> &[Pair] {
        &self.pairs
    }

    /// `indent_style`, where it is `tab` or `space`.
    #[must_use]
    pub fn indent_style(&self) -> Option<IndentStyle> {
        match self.get("indent_style")? {
            "tab" => Some(IndentStyle::Tab),
            "space" => Some(IndentStyle::Space),
            _ => None,
        }
    }

    /// `indent_size`, where it is `tab` or a whole number above nought.
    #[must_use]
    pub fn indent_size(&self) -> Option<IndentSize> {
        match self.get("indent_size")? {
            "tab" => Some(IndentSize::Tab),
            value => whole_number(value).map(IndentSize::Columns),
        }
    }

    /// `tab_width`, where it is a whole number above nought.
    #[must_use]
    pub fn tab_width(&self) -> Option<u32> {
        whole_number(self.get("tab_width")?)
    }

    /// `end_of_line`, where it is `lf`, `cr` or `crlf`.
    #[must_use]
    pub fn end_of_line(&self) -> Option<EndOfLine> {
        let value = self.get("end_of_line")?;
        [
            EndOfLine::LineFeed,
            EndOfLine::CarriageReturn,
            EndOfLine::CarriageReturnLineFeed,
        ]
        .into_iter()
        .find(|end| end.word() == value)
    }

    /// `charset`, where it is one the specification names.
    #[must_use]
    pub fn character_set(&self) -> Option<CharacterSet> {
        let value = self.get("charset")?;
        [
            CharacterSet::Latin1,
            CharacterSet::Utf8,
            CharacterSet::Utf8WithByteOrderMark,
            CharacterSet::Utf16BigEndian,
            CharacterSet::Utf16LittleEndian,
        ]
        .into_iter()
        .find(|set| set.word() == value)
    }

    /// `trim_trailing_whitespace`, where it is `true` or `false`.
    #[must_use]
    pub fn trim_trailing_whitespace(&self) -> Option<bool> {
        truth(self.get("trim_trailing_whitespace")?)
    }

    /// `insert_final_newline`, where it is `true` or `false`.
    #[must_use]
    pub fn insert_final_newline(&self) -> Option<bool> {
        truth(self.get("insert_final_newline")?)
    }

    /// `max_line_length`, where it is `off`, in any case, or a whole number
    /// above nought.
    #[must_use]
    pub fn maximum_line_length(&self) -> Option<MaximumLineLength> {
        let value = self.get("max_line_length")?;
        if value.eq_ignore_ascii_case("off") {
            Some(MaximumLineLength::Off)
        } else {
            whole_number(value).map(MaximumLineLength::Columns)
        }
    }

    /// The settings they give the Text Editor: the tab width, the indent
    /// width, whether spaces are inserted, the right margin, and whether
    /// the last newline is implicit (editor-page-editorconfig.c), each
    /// only for a value within the setting's range; and, the port's own,
    /// whether trailing blanks are trimmed on saving.
    #[must_use]
    pub fn layer(&self) -> Layer {
        Layer {
            tab_width: self.tab_width().and_then(Width::new),
            indent_width: match self.indent_size() {
                Some(IndentSize::Tab) => Some(IndentWidth::TabWidth),
                Some(IndentSize::Columns(columns)) => Width::new(columns).map(IndentWidth::Columns),
                None => None,
            },
            insert_spaces_instead_of_tabs: self
                .indent_style()
                .map(|style| style == IndentStyle::Space),
            right_margin_position: match self.maximum_line_length() {
                Some(MaximumLineLength::Columns(columns)) => MarginPosition::new(columns),
                Some(MaximumLineLength::Off) | None => None,
            },
            implicit_trailing_newline: self.insert_final_newline(),
            trim_trailing_whitespace: self.trim_trailing_whitespace(),
            ..Layer::default()
        }
    }

    /// A key's value, replacing the one it had.
    fn set(&mut self, key: &str, value: &str) {
        match self.pairs.iter_mut().find(|pair| pair.key == key) {
            Some(pair) => value.clone_into(&mut pair.value),
            None => self.pairs.push(Pair {
                key: key.to_owned(),
                value: value.to_owned(),
            }),
        }
    }

    /// The values lowered, and the indentation's defaults filled in, as
    /// `libeditorconfig` does.
    fn complete(&mut self) {
        for pair in &mut self.pairs {
            if LOWERED.contains(&pair.key.as_str()) {
                pair.value.make_ascii_lowercase();
            }
        }
        if self.get("indent_style") == Some("tab") && self.get("indent_size").is_none() {
            self.set("indent_size", "tab");
        }
        if let Some(size) = self.get("indent_size").filter(|size| *size != "tab")
            && self.get("tab_width").is_none()
        {
            let size = size.to_owned();
            self.set("tab_width", &size);
        }
        if self.get("indent_size") == Some("tab")
            && let Some(width) = self.get("tab_width")
        {
            let width = width.to_owned();
            self.set("indent_size", &width);
        }
    }
}

/// A value's whole number above nought: digits alone, fitting 32 bits.
fn whole_number(value: &str) -> Option<u32> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok().filter(|number| *number > 0)
}

/// A value's `true` or `false`.
fn truth(value: &str) -> Option<bool> {
    match value {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}
