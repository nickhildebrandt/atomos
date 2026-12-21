// SPDX-License-Identifier: GPL-3.0-or-later

//! An app started with files: the command lines its desktop entry's `Exec`
//! key makes for them, and the name of the systemd user unit each runs as.
//!
//! The command lines are made as GLib makes them for GNOME Files 52
//! (`expand_application_parameters` and `expand_macro` of
//! `gio/gdesktopappinfo.c`, which upstream reaches through
//! `g_app_info_launch`), and as the Desktop Entry Specification describes
//! the key:
//!
//! - the field codes are replaced first, each value quoted for the shell
//!   (`g_shell_quote`): `%f` by one file's path, `%F` by every file's,
//!   `%u` and `%U` alike -- a URI is handed on only where it has a
//!   fragment, as GLib hands a path for every URI with one --, `%i` by
//!   `--icon` and the icon, `%c` by the app's name, `%k` by the desktop
//!   file's path, `%%` by `%`; every other code, the deprecated `%d %D %n
//!   %N %v %m` among them, by nothing;
//! - a line that took no file while files are left takes one more as `%f`
//!   would, at its end, as GLib and KDE do: an app whose `Exec` names no
//!   file is still handed one;
//! - the text is then split into words as `g_shell_parse_argv` splits it:
//!   blanks between words, single and double quotes, a backslash escaping
//!   the character after it, and `#` at a word's start beginning a comment
//!   to the line's end;
//! - lines are made until every file is taken: one line for `%F` or `%U`,
//!   one line a file for `%f` or `%u` or none.
//!
//! [`read`] checks the key as GLib checks it when it loads a desktop entry:
//! it must split into words. The app's unit is named by the Desktop
//! Environment Integration of systemd: `app-<launcher>-<id>@<random>.service`
//! ([`unit_name`]).

use std::fmt::Write as _;
use std::path::Path;

/// The longest `Exec` value read, in bytes.
pub const LONGEST_EXEC: usize = 64 << 10;

/// The longest command line made, in bytes, its arguments' ending zeros
/// counted: the kernel's `ARG_MAX` of 2 MiB.
pub const LONGEST_COMMAND_LINE: usize = 2 << 20;

/// The most arguments a command line is made of.
pub const MOST_ARGUMENTS: usize = 1 << 16;

/// The launcher's part of a unit's name.
const LAUNCHER: &str = "atomos";

/// The longest unit name systemd takes, in bytes.
const LONGEST_UNIT_NAME: usize = 255;

/// A file an app is started with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Target<'a> {
    /// Its path.
    pub path: &'a Path,
    /// Its URI.
    pub uri: &'a str,
}

/// Why no command line could be made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The key, or a line made of it, holds no word.
    #[error("the command line is empty")]
    Empty,
    /// The key is longer than [`LONGEST_EXEC`], or a line made of it longer
    /// than [`LONGEST_COMMAND_LINE`] or of more than [`MOST_ARGUMENTS`]
    /// arguments.
    #[error("the command line is too long")]
    TooLong,
    /// The key ends inside quotes or after a backslash.
    #[error("the command line is not quoted as a shell's: {why}")]
    Quoting {
        /// What is wrong with it.
        why: &'static str,
    },
    /// A path to hand on is not UTF-8, which no unit's command line holds.
    #[error("the path {path:?} is not UTF-8")]
    NotText {
        /// The path, its bytes replaced.
        path: String,
    },
}

/// An `Exec` value checked: one that splits into words.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Exec {
    /// The value, as the key file gives it.
    template: String,
}

/// The `Exec` value `exec` -- as a key file's string value is read, its
/// `\s`, `\n`, `\t`, `\r` and `\\` already unescaped -- checked.
///
/// # Errors
///
/// An [`Error`] where it is longer than [`LONGEST_EXEC`], ends inside
/// quotes or after a backslash, or holds no word.
pub fn read(exec: &str) -> Result<Exec, Error> {
    if exec.len() > LONGEST_EXEC {
        return Err(Error::TooLong);
    }
    words(exec)?;
    Ok(Exec {
        template: exec.to_owned(),
    })
}

/// The command lines `exec` makes for `targets` ([`read`], then
/// [`Exec::command_lines`]).
///
/// # Errors
///
/// An [`Error`] where either does.
pub fn command_line(
    exec: &str,
    targets: &[Target<'_>],
    name: &str,
    icon: Option<&str>,
    desktop_file: Option<&Path>,
) -> Result<Vec<Vec<String>>, Error> {
    read(exec)?.command_lines(targets, name, icon, desktop_file)
}

impl Exec {
    /// The command lines that start the app with `targets`, an app named
    /// `name` with the icon `icon`, whose desktop entry is the file
    /// `desktop_file`: one, or one for each file the key takes alone.
    ///
    /// # Errors
    ///
    /// An [`Error`] where a line holds no word, is longer than
    /// [`LONGEST_COMMAND_LINE`] or of more than [`MOST_ARGUMENTS`]
    /// arguments, ends inside quotes a value broke open, or would hand on
    /// a path that is not UTF-8.
    pub fn command_lines(
        &self,
        targets: &[Target<'_>],
        name: &str,
        icon: Option<&str>,
        desktop_file: Option<&Path>,
    ) -> Result<Vec<Vec<String>>, Error> {
        let fill = Fill {
            targets,
            name,
            icon,
            desktop_file,
        };
        let mut lines = Vec::new();
        let mut taken = 0;
        loop {
            let before = taken;
            let mut line = String::new();
            let mut characters = self.template.chars();
            while let Some(character) = characters.next() {
                let code = if character == '%' {
                    characters.clone().next()
                } else {
                    None
                };
                match code {
                    Some(code) => {
                        characters.next();
                        fill.code(code, &mut line, &mut taken)?;
                    }
                    None => line.push(character),
                }
                if line.len() > LONGEST_COMMAND_LINE {
                    return Err(Error::TooLong);
                }
            }
            if taken == before && taken < targets.len() {
                line.push(' ');
                fill.code('f', &mut line, &mut taken)?;
            }
            let words = words(&line)?;
            let length: usize = words.iter().map(|word| word.len() + 1).sum();
            if length > LONGEST_COMMAND_LINE || words.len() > MOST_ARGUMENTS {
                return Err(Error::TooLong);
            }
            lines.push(words);
            if taken >= targets.len() {
                return Ok(lines);
            }
        }
    }
}

/// What a line's field codes are filled with.
struct Fill<'a, 'b> {
    /// The files.
    targets: &'a [Target<'b>],
    /// The app's name.
    name: &'a str,
    /// The app's icon.
    icon: Option<&'a str>,
    /// The app's desktop file.
    desktop_file: Option<&'a Path>,
}

impl Fill<'_, '_> {
    /// Appends what the field code `code` stands for to `line`, taking
    /// files from `taken` on.
    fn code(&self, code: char, line: &mut String, taken: &mut usize) -> Result<(), Error> {
        match code {
            'f' | 'F' | 'u' | 'U' => {
                let all = matches!(code, 'F' | 'U');
                while let Some(target) = self.targets.get(*taken) {
                    let value = if matches!(code, 'u' | 'U') && target.uri.contains('#') {
                        target.uri
                    } else {
                        text_of(target.path)?
                    };
                    line.push_str(&quoted(value));
                    *taken += 1;
                    if !all {
                        break;
                    }
                    if *taken < self.targets.len() {
                        line.push(' ');
                    }
                }
            }
            'i' => {
                if let Some(icon) = self.icon {
                    line.push_str("--icon ");
                    line.push_str(&quoted(icon));
                }
            }
            'c' => line.push_str(&quoted(self.name)),
            'k' => {
                if let Some(file) = self.desktop_file {
                    line.push_str(&quoted(text_of(file)?));
                }
            }
            '%' => line.push('%'),
            _ => {}
        }
        Ok(())
    }
}

/// `path` as text.
fn text_of(path: &Path) -> Result<&str, Error> {
    path.to_str().ok_or_else(|| Error::NotText {
        path: path.to_string_lossy().into_owned(),
    })
}

/// `value` quoted for the shell as `g_shell_quote` quotes it: in single
/// quotes, each single quote of it written `'\''`.
fn quoted(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

/// Where the splitting of a line is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Between quotes.
    Plain,
    /// After a backslash between quotes.
    Escape,
    /// In a comment.
    Comment,
    /// In single quotes.
    Single,
    /// In double quotes.
    Double,
    /// After a backslash in double quotes.
    DoubleEscape,
}

/// The words of `line`, as `g_shell_parse_argv` splits and unquotes them.
fn words(line: &str) -> Result<Vec<String>, Error> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut state = State::Plain;
    let mut previous: Option<char> = None;
    for character in line.chars() {
        state = match state {
            State::Plain => match character {
                ' ' | '\t' | '\n' => {
                    words.extend(word.take());
                    State::Plain
                }
                '\'' => {
                    word.get_or_insert_default();
                    State::Single
                }
                '"' => {
                    word.get_or_insert_default();
                    State::Double
                }
                '\\' => State::Escape,
                '#' if previous.is_none_or(|before| matches!(before, ' ' | '\n')) => State::Comment,
                _ => {
                    word.get_or_insert_default().push(character);
                    State::Plain
                }
            },
            State::Escape => {
                if character != '\n' {
                    word.get_or_insert_default().push(character);
                }
                State::Plain
            }
            State::Comment if character == '\n' => State::Plain,
            State::Comment => State::Comment,
            State::Single if character == '\'' => State::Plain,
            State::Double if character == '"' => State::Plain,
            State::Double if character == '\\' => State::DoubleEscape,
            State::Single | State::Double => {
                word.get_or_insert_default().push(character);
                state
            }
            State::DoubleEscape => {
                let held = word.get_or_insert_default();
                if !matches!(character, '"' | '\\' | '`' | '$' | '\n') {
                    held.push('\\');
                }
                held.push(character);
                State::Double
            }
        };
        previous = Some(character);
    }
    match state {
        State::Escape => Err(Error::Quoting {
            why: "it ends after a backslash",
        }),
        State::Single | State::Double | State::DoubleEscape => Err(Error::Quoting {
            why: "it ends inside quotes",
        }),
        State::Plain | State::Comment => {
            words.extend(word);
            if words.is_empty() {
                Err(Error::Empty)
            } else {
                Ok(words)
            }
        }
    }
}

/// The name of the systemd user unit an app runs as: `app-atomos-`, the
/// app's id -- its desktop file's name without `.desktop` -- escaped as
/// `systemd-escape` escapes a string, `@`, the instance in hexadecimal,
/// and `.service`. The escaped id is cut, at an escape's boundary, where
/// the name would be longer than the 255 bytes systemd takes.
#[must_use]
pub fn unit_name(application: &str, instance: u64) -> String {
    let suffix = format!("@{instance:x}.service");
    let prefix = format!("app-{LAUNCHER}-");
    let room = LONGEST_UNIT_NAME - prefix.len() - suffix.len();
    let mut name = prefix;
    let mut escaped = 0;
    for (index, &byte) in application.as_bytes().iter().enumerate() {
        let mut piece = String::new();
        if byte == b'/' {
            piece.push('-');
        } else if byte.is_ascii_alphanumeric()
            || byte == b':'
            || byte == b'_'
            || (byte == b'.' && index > 0)
        {
            piece.push(char::from(byte));
        } else {
            let _ = write!(piece, "\\x{byte:02x}");
        }
        if escaped + piece.len() > room {
            break;
        }
        escaped += piece.len();
        name.push_str(&piece);
    }
    name.push_str(&suffix);
    name
}
