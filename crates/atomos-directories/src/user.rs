// SPDX-License-Identifier: Apache-2.0

//! The user directories of xdg-user-dirs: `user-dirs.dirs` in the
//! configuration home, user-dirs.dirs(5), which xdg-user-dirs-update writes
//! when an account is made and a person may edit.
//!
//! The format is lines `XDG_<NAME>_DIR="<value>"`, one of eight names
//! ([`Directory`]), its value `"$HOME/Path"` or `"/Path"`, "designed to
//! allow direct sourcing of this file in shell scripts". So a line is read
//! as POSIX `sh` reads an assignment of a word in double quotes (POSIX.1-2024,
//! XCU 2.2.3): a backslash before `$`, `` ` ``, `"` or `\` stands for that
//! character, and before any other leaves itself; `$HOME` at the value's
//! start, followed by `/` or the closing quote, is the one expansion
//! taken. A line the shell would source otherwise -- any other unescaped
//! `$` or `` ` ``, even one the shell keeps as itself, a value unquoted or
//! in single quotes, blanks around `=`, text after the closing quote but a
//! comment -- is refused, as is one that names a relative path, a name
//! xdg-user-dirs does not know or a NUL. A refused line is named by its
//! number and why ([`Refusal`]) and changes nothing, as in xdg-user-dirs'
//! own reader (`xdg_user_dir_lookup`): a directory an earlier line named
//! keeps that path. The lines around it are read. Of two lines that name
//! one directory and are both read the later decides, as in the shell.
//! A blank line and one whose first character after blanks is `#` say
//! nothing.
//!
//! A directory the file does not name is none: the caller decides where
//! its files go then -- the Sound Recorder's `~/Music`, decision 0143. A
//! directory set to the home itself, as xdg-user-dirs-update writes a
//! directory a person disabled, is the home.

use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt as _;
use std::path::{Path, PathBuf};

/// The file's name in the configuration home.
pub const FILE: &str = "user-dirs.dirs";

/// The largest file read, in bytes: xdg-user-dirs-update writes about 600.
pub const BOUND: usize = 64 * 1024;

/// A user directory of xdg-user-dirs, as user-dirs.dirs(5) lists them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Directory {
    /// `XDG_DESKTOP_DIR`.
    Desktop,
    /// `XDG_DOWNLOAD_DIR`.
    Download,
    /// `XDG_TEMPLATES_DIR`.
    Templates,
    /// `XDG_PUBLICSHARE_DIR`.
    PublicShare,
    /// `XDG_DOCUMENTS_DIR`.
    Documents,
    /// `XDG_MUSIC_DIR`.
    Music,
    /// `XDG_PICTURES_DIR`.
    Pictures,
    /// `XDG_VIDEOS_DIR`.
    Videos,
}

impl Directory {
    /// Every directory, in user-dirs.dirs(5)'s order.
    pub const ALL: [Self; 8] = [
        Self::Desktop,
        Self::Download,
        Self::Templates,
        Self::PublicShare,
        Self::Documents,
        Self::Music,
        Self::Pictures,
        Self::Videos,
    ];

    /// Its name in the file, between `XDG_` and `_DIR`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Desktop => "DESKTOP",
            Self::Download => "DOWNLOAD",
            Self::Templates => "TEMPLATES",
            Self::PublicShare => "PUBLICSHARE",
            Self::Documents => "DOCUMENTS",
            Self::Music => "MUSIC",
            Self::Pictures => "PICTURES",
            Self::Videos => "VIDEOS",
        }
    }

    /// Its place in [`Directory::ALL`].
    const fn index(self) -> usize {
        match self {
            Self::Desktop => 0,
            Self::Download => 1,
            Self::Templates => 2,
            Self::PublicShare => 3,
            Self::Documents => 4,
            Self::Music => 5,
            Self::Pictures => 6,
            Self::Videos => 7,
        }
    }
}

atomos_error::error! {
    /// Why the file is refused whole.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// It is larger than [`BOUND`].
        #[error("it is larger than {BOUND} bytes")]
        Large,
    }
}

atomos_error::error! {
    /// What makes a line of the file no line of the format.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// It is no assignment `XDG_<NAME>_DIR=` at its start, after blanks.
        #[error("it is no assignment XDG_<NAME>_DIR=\"<value>\"")]
        Statement,
        /// It names a directory xdg-user-dirs does not know.
        #[error("it names XDG_{0}_DIR, a directory xdg-user-dirs does not know")]
        Unknown(String),
        /// The value is not in double quotes.
        #[error("its value is not in double quotes")]
        Unquoted,
        /// The value's double quotes are not closed on the line.
        #[error("its value's double quotes are not closed on the line")]
        Unterminated,
        /// The value holds an unescaped `$` or `` ` `` but a leading `$HOME`:
        /// an expansion, or a character only the shell's rules keep as itself.
        #[error("its value asks the shell for an expansion other than a leading $HOME")]
        Expansion,
        /// The value is neither `$HOME`, `$HOME/<path>` nor an absolute path.
        #[error("its value is neither $HOME, $HOME/<path> nor an absolute path")]
        Relative,
        /// Text other than blanks and a comment follows the closing quote.
        #[error("text other than a comment follows its value")]
        Trailing,
        /// The value holds a NUL, which no path holds.
        #[error("its value holds a NUL byte, which no path holds")]
        Nul,
    }
}

atomos_error::error! {
    /// A line of the file refused.
    #[error("line {line} of {FILE} is refused")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Refusal {
        /// The line's number, the first 1.
        pub line: usize,
        /// What is wrong with it.
        #[source]
        pub fault: Malformed,
    }
}

/// The user directories a file names, and the lines it refused.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Paths {
    /// Each of [`Directory::ALL`]'s path, where a line names it.
    paths: [Option<PathBuf>; 8],
    /// The lines refused, in their order.
    refusals: Vec<Refusal>,
}

impl Paths {
    /// The path of `directory`, where the file names it.
    #[must_use]
    pub fn get(&self, directory: Directory) -> Option<&Path> {
        self.paths[directory.index()].as_deref()
    }

    /// The lines refused, in their order: each for the caller to say.
    #[must_use]
    pub fn refusals(&self) -> &[Refusal] {
        &self.refusals
    }
}

/// Reads `text`, a `user-dirs.dirs`, each `$HOME` in it `home`.
///
/// # Errors
///
/// [`Error::Large`] where `text` is longer than [`BOUND`].
pub fn read(text: &[u8], home: &Path) -> Result<Paths, Error> {
    if text.len() > BOUND {
        return Err(Error::Large);
    }
    let mut paths = Paths::default();
    for (index, line) in text.split(|byte| *byte == b'\n').enumerate() {
        match assignment(line, home) {
            Ok(None) => {}
            Ok(Some((directory, path))) => paths.paths[directory.index()] = Some(path),
            Err(fault) => paths.refusals.push(Refusal {
                line: index + 1,
                fault,
            }),
        }
    }
    Ok(paths)
}

/// What `line` assigns, none for a blank line or a comment.
fn assignment(line: &[u8], home: &Path) -> Result<Option<(Directory, PathBuf)>, Malformed> {
    let line = blanks_skipped(line);
    if line.first().is_none_or(|first| *first == b'#') {
        return Ok(None);
    }
    let equals = line
        .iter()
        .position(|byte| *byte == b'=')
        .ok_or(Malformed::Statement)?;
    let (name, value) = (&line[..equals], &line[equals + 1..]);
    let directory = named(name)?;
    let rest = value.strip_prefix(b"\"").ok_or(Malformed::Unquoted)?;
    let (value, after) = quoted(rest)?;
    // A comment begins at a `#` after a blank; one straight after the
    // quote continues the word in the shell.
    let comment = blanks_skipped(after);
    if !(comment.is_empty() || comment.first() == Some(&b'#') && comment.len() < after.len()) {
        return Err(Malformed::Trailing);
    }
    Ok(Some((directory, value.path(home)?)))
}

/// `bytes` without the blanks (spaces and tabs) it begins with.
fn blanks_skipped(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| !matches!(byte, b' ' | b'\t'))
        .unwrap_or(bytes.len());
    &bytes[start..]
}

/// The directory `name`, the text before a line's `=`, assigns.
fn named(name: &[u8]) -> Result<Directory, Malformed> {
    let inner = name
        .strip_prefix(b"XDG_")
        .and_then(|inner| inner.strip_suffix(b"_DIR"))
        .filter(|inner| {
            !inner.is_empty()
                && inner
                    .iter()
                    .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || *byte == b'_')
        })
        .ok_or(Malformed::Statement)?;
    Directory::ALL
        .into_iter()
        .find(|directory| directory.word().as_bytes() == inner)
        .ok_or_else(|| Malformed::Unknown(String::from_utf8_lossy(inner).into_owned()))
}

/// A value in double quotes, as the shell reads it.
#[derive(Debug, PartialEq, Eq)]
struct Value {
    /// Whether it begins with `$HOME`.
    in_home: bool,
    /// The bytes it stands for after that.
    bytes: Vec<u8>,
}

impl Value {
    /// The absolute path it names, each `$HOME` `home`, without the
    /// slashes it ends in.
    fn path(self, home: &Path) -> Result<PathBuf, Malformed> {
        if self.bytes.contains(&0) {
            return Err(Malformed::Nul);
        }
        let path = if self.in_home {
            // Joined beneath the home, never in its place: `$HOME//a` is
            // `a` in the home, as the shell's text is.
            let start = self
                .bytes
                .iter()
                .position(|byte| *byte != b'/')
                .unwrap_or(self.bytes.len());
            home.join(PathBuf::from(OsString::from_vec(
                self.bytes[start..].to_vec(),
            )))
        } else if self.bytes.first() == Some(&b'/') {
            PathBuf::from(OsString::from_vec(self.bytes))
        } else {
            return Err(Malformed::Relative);
        };
        Ok(without_trailing_slashes(path))
    }
}

/// `path` without the slashes it ends in, but the root's own.
fn without_trailing_slashes(path: PathBuf) -> PathBuf {
    let mut bytes = path.into_os_string().into_vec();
    while bytes.len() > 1 && bytes.last() == Some(&b'/') {
        bytes.pop();
    }
    PathBuf::from(OsString::from_vec(bytes))
}

/// The value at the start of `rest`, the text after an opening double
/// quote, and the text after its closing one.
fn quoted(rest: &[u8]) -> Result<(Value, &[u8]), Malformed> {
    let (in_home, mut rest) = match rest.strip_prefix(b"$HOME") {
        Some(after) if matches!(after.first(), Some(b'/' | b'"')) => (true, after),
        _ => (false, rest),
    };
    let mut bytes = Vec::new();
    loop {
        match rest {
            [] | [b'\\'] => return Err(Malformed::Unterminated),
            [b'"', after @ ..] => return Ok((Value { in_home, bytes }, after)),
            [b'$' | b'`', ..] => return Err(Malformed::Expansion),
            [b'\\', escaped @ (b'$' | b'`' | b'"' | b'\\'), after @ ..] => {
                bytes.push(*escaped);
                rest = after;
            }
            [byte, after @ ..] => {
                bytes.push(*byte);
                rest = after;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{Directory, Malformed, Value, quoted, without_trailing_slashes};

    /// A value's escapes stand for the characters the shell gives them
    /// inside double quotes, and a backslash before any other is itself.
    ///
    /// Verifies: REQ-DIRECTORIES-5. Technique: partition. Oracle: specification.
    #[test]
    fn a_quoted_value_s_escapes_are_the_shell_s() {
        let value = |text: &[u8]| quoted(text).map(|(value, after)| (value, after.to_vec()));
        assert_eq!(
            value(br#"/a\$b\`c\"d\\e\nf" # x"#),
            Ok((
                Value {
                    in_home: false,
                    bytes: br#"/a$b`c"d\e\nf"#.to_vec()
                },
                b" # x".to_vec()
            ))
        );
        assert_eq!(
            value(b"$HOME\""),
            Ok((
                Value {
                    in_home: true,
                    bytes: Vec::new()
                },
                Vec::new()
            ))
        );
        // `$HOME` followed by anything but `/` or the quote is another
        // variable's name.
        assert_eq!(value(b"$HOMES/a\""), Err(Malformed::Expansion));
        assert_eq!(value(b"/a\\"), Err(Malformed::Unterminated));
        assert_eq!(value(b"/a"), Err(Malformed::Unterminated));
    }

    /// The slashes a path ends in are taken away, the root's own kept.
    ///
    /// Verifies: REQ-DIRECTORIES-5. Technique: boundary. Oracle: specification.
    #[test]
    fn a_path_keeps_no_trailing_slash_but_the_root_s() {
        for (given, kept) in [
            ("/", "/"),
            ("//", "/"),
            ("/a/", "/a"),
            ("/a//", "/a"),
            ("/a", "/a"),
        ] {
            assert_eq!(
                without_trailing_slashes(PathBuf::from(given)),
                Path::new(kept),
                "{given}"
            );
        }
        assert_eq!(
            Directory::ALL.map(Directory::index),
            [0, 1, 2, 3, 4, 5, 6, 7]
        );
    }
}
