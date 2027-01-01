// SPDX-License-Identifier: GPL-3.0-or-later

//! Which entries of an opened folder its `.gitignore` files ignore:
//! gitignore(5) of Git 2.47, read and matched by this crate's own reader
//! in place of Git, which the Text Editor neither runs nor links.
//!
//! The folder pane lists a directory at a time: the program reads the
//! directory's `.gitignore`, where there is one, with [`read`], and the
//! [`Ignores`] of its parent then answer, by [`Ignores::descend`], the
//! rules in force for the directory's entries, and by
//! [`Ignores::is_ignored`] whether each is ignored. Only the `.gitignore`
//! files from the opened folder down count: no `.git` directory is read,
//! and with it neither `$GIT_DIR/info/exclude` nor `core.excludesFile`.
//! Files and names are bytes, as Git reads them: a file need not be UTF-8,
//! and a name is matched by its bytes on the disk.
//!
//! # The file
//!
//! A file is read a line at a time, as dir.c's `add_patterns_from_buffer`
//! reads it: a byte order mark at the start is passed over; a line ends at
//! a line feed, a carriage return before it taken off; a blank line and
//! one that starts with `#` are passed over; a nought byte ends a line's
//! pattern, as it ends a string of C; and the spaces at a line's end are
//! taken off but where a `\` escapes them -- a tab stays. Every other line
//! is a pattern (its own module, `pattern`, says how its wildcards match):
//!
//! - a `!` first negates it: an entry it matches is not ignored; `\!` and
//!   `\#` begin a pattern with the character itself;
//! - a `/` last makes it match directories alone, and is taken off;
//! - a `/` at its start or within it anchors it to the file's directory:
//!   it is matched against the entry's path from there, a leading `/`
//!   taken off; a pattern without one is matched against the entry's name
//!   alone, in the file's directory and every directory below it.
//!
//! A file is bounded -- [`MAXIMUM_FILE_LENGTH`] bytes,
//! [`MAXIMUM_PATTERNS`] patterns and patterns of
//! [`MAXIMUM_PATTERN_LENGTH`] bytes -- and so are the rules in force for a
//! directory, every file's from the opened folder down together: no more
//! patterns than [`MAXIMUM_PATTERNS`], of no more bytes than
//! [`MAXIMUM_FILE_LENGTH`]. An entry is answered by the rules in force, so
//! that answering for it is bounded as a single file at the bounds is,
//! however deep the folder nests. A file beyond a bound is an error rather
//! than read in part: a part would ignore what the whole re-includes. A
//! directory whose own file would take the rules in force beyond theirs
//! keeps the rules above it alone, and says why ([`Ignores::refusal`]).
//!
//! # What is ignored
//!
//! Of the patterns that match an entry, the last of the nearest file that
//! has one decides: the entry is ignored where that pattern is not
//! negated. A directory a pattern ignores is ignored whole: its own
//! `.gitignore` is not read, and nothing below it is re-included, as
//! gitignore(5) says ("It is not possible to re-include a file if a
//! parent directory of that file is excluded").
//!
//! # The work
//!
//! A pattern of `m` bytes is matched against a path of `n` bytes in at
//! most `n` times `m + 1` steps, never by backtracking (the
//! `pattern` module says how); an entry is answered by
//! every pattern in force at most once, the nearest file's first.

mod pattern;

use std::sync::Arc;

use self::pattern::Pattern;

/// The name of the file.
pub const FILE_NAME: &str = ".gitignore";

/// The longest file read, in bytes. The work of answering for an entry
/// grows with the bytes of the patterns in force and with the entry's
/// name, or its path from the file's directory for a pattern with a `/`:
/// at this bound, a file of patterns made to be slow is answered for a
/// name of 255 bytes, Linux's longest (`*a` repeated), in 30 milliseconds
/// of one core, and for a path of 1023 bytes, 512 directories deep (`**/a/`
/// repeated), in 88, the work growing with the path's length (measured
/// 2026-12-22, x86-64, optimised:
/// `the_worst_file_is_answered_within_its_measured_time`). A file of the
/// patterns people write, literal names and a few wildcards, is answered in
/// microseconds.
pub const MAXIMUM_FILE_LENGTH: usize = 64 * 1024;

/// The most patterns a file may hold. Each is weighed for every entry,
/// however short it is: at this bound a file of literal patterns of the
/// entry's length is answered for it in 110 microseconds (measured as
/// above), where a file of the longest length could hold twice as many
/// patterns of a byte.
pub const MAXIMUM_PATTERNS: usize = 16 * 1024;

/// The longest pattern, in bytes: Linux's `PATH_MAX`. A pattern is matched
/// against a path from its file's directory, and a pattern longer than
/// any path is not one a tree needs.
pub const MAXIMUM_PATTERN_LENGTH: usize = 4096;

atomos_error::error! {
    /// What a file is not.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The file is longer than [`MAXIMUM_FILE_LENGTH`].
        #[error("the file is {length} bytes long, longer than the {maximum} a .gitignore file may be")]
        TooLong {
            /// Its length.
            length: usize,
            /// The longest it may be.
            maximum: usize,
        },
        /// A pattern is longer than [`MAXIMUM_PATTERN_LENGTH`].
        #[error(
            "line {line} holds a pattern of {length} bytes, longer than the {maximum} a pattern may be"
        )]
        PatternTooLong {
            /// The line, from 1.
            line: usize,
            /// The pattern's length.
            length: usize,
            /// The longest it may be.
            maximum: usize,
        },
        /// The file holds more patterns than [`MAXIMUM_PATTERNS`].
        #[error("line {line} holds a pattern beyond the {maximum} a file may hold")]
        TooManyPatterns {
            /// The line, from 1.
            line: usize,
            /// The most a file may hold.
            maximum: usize,
        },
        /// A directory's file would make the rules in force there, its own and
        /// every file's above it, longer than [`MAXIMUM_FILE_LENGTH`] bytes of
        /// patterns.
        #[error(
            "the rules in force would hold {length} bytes of patterns, more than the {maximum} they may hold"
        )]
        InForceTooLong {
            /// The bytes of patterns they would hold.
            length: usize,
            /// The most they may hold.
            maximum: usize,
        },
        /// A directory's file would make the rules in force there hold more
        /// patterns than [`MAXIMUM_PATTERNS`].
        #[error(
            "the rules in force would hold {patterns} patterns, more than the {maximum} they may hold"
        )]
        InForceTooManyPatterns {
            /// The patterns they would hold.
            patterns: usize,
            /// The most they may hold.
            maximum: usize,
        },
    }
}

/// One `.gitignore` file read: its patterns in order, shared by every
/// copy.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Rules {
    /// The patterns, in the order of their lines.
    patterns: Arc<[Pattern]>,
    /// The bytes of the patterns, their lines as read without their ends
    /// and trailing blanks.
    length: usize,
}

impl Rules {
    /// The number of patterns.
    #[must_use]
    pub fn len(&self) -> usize {
        self.patterns.len()
    }

    /// Whether it holds no pattern.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// The bytes of its patterns: each line read as a pattern, without its
    /// line end and the trailing blanks taken off.
    #[must_use]
    pub fn length(&self) -> usize {
        self.length
    }

    /// Whether the last pattern that matches the entry `name`, whose path
    /// from the file's directory is `path`, negates: none where none
    /// matches.
    fn decision(&self, name: &[u8], path: &[u8], is_directory: bool) -> Option<bool> {
        self.patterns
            .iter()
            .rev()
            .find(|pattern| pattern.matches(name, path, is_directory))
            .map(Pattern::is_negated)
    }
}

/// The byte order mark of UTF-8, which a file may begin with.
const BYTE_ORDER_MARK: &[u8] = b"\xef\xbb\xbf";

/// One `.gitignore` file read from its bytes, which need not be UTF-8.
///
/// # Errors
///
/// The errors of the bounds: [`Error::TooLong`],
/// [`Error::PatternTooLong`] and [`Error::TooManyPatterns`]. Every other
/// file is a file of patterns.
pub fn read(input: impl AsRef<[u8]>) -> Result<Rules, Error> {
    let input = input.as_ref();
    if input.len() > MAXIMUM_FILE_LENGTH {
        return Err(Error::TooLong {
            length: input.len(),
            maximum: MAXIMUM_FILE_LENGTH,
        });
    }
    let text = input.strip_prefix(BYTE_ORDER_MARK).unwrap_or(input);
    let mut patterns = Vec::new();
    let mut length = 0;
    for (index, line) in text.split(|byte| *byte == b'\n').enumerate() {
        if line.is_empty() || line.starts_with(b"#") {
            continue;
        }
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let line = line.split(|byte| *byte == 0).next().unwrap_or_default();
        let line = trimmed(line);
        let number = index + 1;
        if line.len() > MAXIMUM_PATTERN_LENGTH {
            return Err(Error::PatternTooLong {
                line: number,
                length: line.len(),
                maximum: MAXIMUM_PATTERN_LENGTH,
            });
        }
        if patterns.len() == MAXIMUM_PATTERNS {
            return Err(Error::TooManyPatterns {
                line: number,
                maximum: MAXIMUM_PATTERNS,
            });
        }
        length += line.len();
        patterns.push(Pattern::of(line));
    }
    Ok(Rules {
        patterns: patterns.into(),
        length,
    })
}

/// A line without the spaces at its end, but those a `\` escapes, and all
/// of it where it ends in a `\` that escapes nothing (dir.c's
/// `trim_trailing_spaces`).
fn trimmed(line: &[u8]) -> &[u8] {
    let mut first_space = None;
    let mut at = 0;
    while at < line.len() {
        match line[at] {
            b' ' => {
                first_space.get_or_insert(at);
            }
            b'\\' if at + 1 == line.len() => return line,
            b'\\' => {
                at += 1;
                first_space = None;
            }
            _ => first_space = None,
        }
        at += 1;
    }
    first_space.map_or(line, |space| &line[..space])
}

/// The ignore rules in force for the entries of one directory of the
/// opened folder: every `.gitignore` read from the folder down to this
/// directory. A copy is cheap: the directories above share their rules.
#[derive(Debug, Clone)]
pub struct Ignores {
    /// This directory, and through it those above.
    directory: Arc<Directory>,
    /// Whether this directory is ignored, or one above it is.
    excluded: bool,
    /// The patterns in force: every file's from the opened folder down.
    patterns: usize,
    /// The bytes of the patterns in force.
    length: usize,
    /// Why this directory's own file was not taken, where it would have
    /// taken the rules in force beyond their bounds.
    refusal: Option<Error>,
}

/// A directory of the opened folder, and its file's rules.
#[derive(Debug)]
struct Directory {
    /// The directory it is in; none for the opened folder.
    parent: Option<Arc<Directory>>,
    /// Its name in that directory; empty for the opened folder.
    name: Vec<u8>,
    /// Its `.gitignore`, read; none where it has none or is excluded.
    rules: Option<Rules>,
}

impl Ignores {
    /// The opened folder's own: no rules yet, nothing excluded.
    #[must_use]
    pub fn new() -> Self {
        Self::root(None)
    }

    /// The rules in force for the entries of the opened folder itself,
    /// given the folder's own `.gitignore`, if it has one: nothing above
    /// it is read, and nothing is excluded.
    #[must_use]
    pub fn root(rules: Option<Rules>) -> Self {
        Self {
            patterns: rules.as_ref().map_or(0, Rules::len),
            length: rules.as_ref().map_or(0, Rules::length),
            directory: Arc::new(Directory {
                parent: None,
                name: Vec::new(),
                rules,
            }),
            excluded: false,
            refusal: None,
        }
    }

    /// The rules in force for the entries of the subdirectory `name` of
    /// this directory, given that subdirectory's own `.gitignore`, if it
    /// has one. A subdirectory this directory's rules ignore is excluded,
    /// and so is everything below it (gitignore(5): "It is not possible to
    /// re-include a file if a parent directory of that file is
    /// excluded"); its rules are then not kept. Rules that would take the
    /// rules in force beyond their bounds are not kept either: the
    /// subdirectory's entries are answered by the rules above it alone,
    /// and [`Self::refusal`] says why.
    #[must_use]
    pub fn descend(&self, name: impl AsRef<[u8]>, rules: Option<Rules>) -> Self {
        let name = name.as_ref();
        let excluded = self.is_ignored(name, true);
        let rules = rules.filter(|_| !excluded);
        let patterns = self
            .patterns
            .saturating_add(rules.as_ref().map_or(0, Rules::len));
        let length = self
            .length
            .saturating_add(rules.as_ref().map_or(0, Rules::length));
        let refusal = if length > MAXIMUM_FILE_LENGTH {
            Some(Error::InForceTooLong {
                length,
                maximum: MAXIMUM_FILE_LENGTH,
            })
        } else if patterns > MAXIMUM_PATTERNS {
            Some(Error::InForceTooManyPatterns {
                patterns,
                maximum: MAXIMUM_PATTERNS,
            })
        } else {
            None
        };
        let (rules, patterns, length) = match refusal {
            Some(_) => (None, self.patterns, self.length),
            None => (rules, patterns, length),
        };
        Self {
            patterns,
            length,
            directory: Arc::new(Directory {
                parent: Some(Arc::clone(&self.directory)),
                name: name.to_owned(),
                rules,
            }),
            excluded,
            refusal,
        }
    }

    /// Whether the entry `name` of this directory (a directory when
    /// `is_directory`) is ignored.
    #[must_use]
    pub fn is_ignored(&self, name: impl AsRef<[u8]>, is_directory: bool) -> bool {
        let name = name.as_ref();
        if self.excluded {
            return true;
        }
        let mut path = name.to_owned();
        let mut directory = Some(&*self.directory);
        while let Some(current) = directory {
            if let Some(negated) = current
                .rules
                .as_ref()
                .and_then(|rules| rules.decision(name, &path, is_directory))
            {
                return !negated;
            }
            directory = current.parent.as_deref();
            if directory.is_some() {
                path = [current.name.as_slice(), b"/", &path].concat();
            }
        }
        false
    }

    /// Why this directory's own file was not taken: it would have taken the
    /// rules in force beyond their bounds ([`Error::InForceTooLong`],
    /// [`Error::InForceTooManyPatterns`]). None where it was taken, or
    /// there is none.
    #[must_use]
    pub fn refusal(&self) -> Option<&Error> {
        self.refusal.as_ref()
    }

    /// Whether this directory itself is excluded (everything in it
    /// ignored).
    #[must_use]
    pub fn is_excluded(&self) -> bool {
        self.excluded
    }
}

impl Default for Ignores {
    fn default() -> Self {
        Self::new()
    }
}
