// SPDX-License-Identifier: Apache-2.0

//! The command line of a desktop entry's `Exec` key (Desktop Entry
//! Specification 1.5, "The Exec key"), read into its arguments, expanded
//! for a launch and written back -- never handed to a shell.
//!
//! [`read`] takes the value as a string, its key file escapes already
//! taken out ([`crate::keyfile::Value::string`]), and holds it to the
//! specification:
//!
//! - arguments are separated by spaces; an argument may be quoted, between
//!   double quotes, in whole or in part, and one that holds a reserved
//!   character must be: a space, a tab, a line feed, `"`, `'`, `\`, `>`,
//!   `<`, `~`, `|`, `&`, `;`, `$`, `*`, `?`, `#`, `(`, `)` and the
//!   backtick;
//! - inside a quote, `"`, the backtick, `$` and `\` are written with a
//!   backslash before them, and a backslash escapes nothing else;
//! - a field code is `%` and a letter: `%f`, `%F`, `%u`, `%U`, `%i`, `%c`
//!   and `%k` are read ([`Code`]), the deprecated `%d`, `%D`, `%n`, `%N`,
//!   `%v` and `%m` are taken out, `%%` is a `%`, and any other `%` is
//!   refused, as is a field code inside a quote; at most one of `%f`,
//!   `%F`, `%u` and `%U` stands in a command, and `%F`, `%U` and `%i` --
//!   which expand to several arguments -- only as an argument of their
//!   own;
//! - the program is named first, by its path or its name, with no field
//!   code and no `=` in it.
//!
//! What the specification leaves open, this reads one way: several spaces
//! are one separator; `%i` inside an argument is refused, as the two
//! arguments it expands to cannot be part of one; a control character but
//! a tab and a line feed inside a quote is refused, as `Exec` is a string
//! and a string holds none; an empty quote beside field codes (`""%k`)
//! keeps their argument when they expand to nothing, as GLib's launch
//! keeps it, and makes `%F`, `%U` and `%i` part of an argument.
//!
//! Every command it reads, GLib's own launch (`g_desktop_app_info_launch`:
//! the field codes expanded into the line, then `g_shell_parse_argv`)
//! starts with the same arguments: no unquoted character a shell would
//! read otherwise, no backslash a shell keeps, no field code inside a
//! quote. A test of the desktop's harness, which links GLib, holds the two
//! to each other (decision 0342), and holds the three places where a launch
//! departs from GLib's, each the specification's reading:
//!
//! - files or URLs handed to a command with no `%f`, `%F`, `%u` or `%U`
//!   are refused ([`Error::Untaken`]), where GLib appends them as `%f`
//!   would ("default to %f, as KDE does"): the specification gives a
//!   command that takes none nothing to open;
//! - a URL that is no file of the machine's, handed to `%f` or `%F`, is
//!   refused ([`Error::NotLocal`]), where GLib drops it or hands a FUSE
//!   path: the specification's `%f` is a local file;
//! - `%i` with an empty icon expands to nothing, where GLib hands
//!   `--icon` and an empty argument: the specification's `%i` "should not
//!   expand to any arguments if the Icon key is empty or missing".
//!
//! [`Command::invocations`] expands the field codes for a launch: each
//! code into whole arguments, never into a part a shell would read, so
//! that a file's name is one argument whatever it holds.
//! [`Command::prefixed`] puts arguments before the program, and the
//! command written back ([`Command`]'s `Display`) reads as the same
//! arguments, quoted where they must be.

use std::ffi::OsString;
use std::fmt;
use std::path::Path;

/// A command line, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    /// The program: a text, not empty and without `=`.
    program: String,
    /// The arguments after it.
    arguments: Vec<Argument>,
}

/// One argument: texts and field codes, in their order, two texts never
/// side by side. A text is empty only in an argument of field codes that
/// a quote, `""`, stands in, which expands to an argument though the codes
/// expand to nothing, as GLib's launch keeps the quote's empty argument.
/// An argument of no part is the empty argument, `""`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Argument {
    /// Its parts.
    parts: Vec<Part>,
}

/// A part of an argument.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Part {
    /// Text, as it is handed to the program.
    Text(String),
    /// A field code, which a launch expands.
    Code(Code),
}

/// A field code the specification defines, and does not deprecate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Code {
    /// `%f`: a single file's path; several files, one launch each.
    File,
    /// `%F`: every file's path, an argument each.
    Files,
    /// `%u`: a single URL; several, one launch each.
    Url,
    /// `%U`: every URL, an argument each.
    Urls,
    /// `%i`: `--icon` and the entry's `Icon`, two arguments, where the
    /// entry has one.
    Icon,
    /// `%c`: the entry's translated `Name`.
    Name,
    /// `%k`: where the desktop entry is, a path or a URI.
    Location,
}

/// What a launch fills the field codes with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Launch<'a> {
    /// The files or URLs to open, in order.
    pub targets: &'a [Target<'a>],
    /// The entry's `Icon`, where it has one.
    pub icon: Option<&'a str>,
    /// The entry's `Name`, translated.
    pub name: &'a str,
    /// Where the entry is, where that is known.
    pub location: Option<&'a str>,
}

/// A file or a URL to open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Target<'a> {
    /// Its URL: a `file:` URL for a file.
    pub url: &'a str,
    /// Its path, where it is a file of the machine's own file systems.
    pub path: Option<&'a Path>,
}

atomos_error::error! {
    /// Why a text is no command line the specification allows, or a launch
    /// cannot fill one in: where, counted in characters from one.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// No argument at all.
        #[error("the command line names no program")]
        Empty,
        /// A reserved character outside a quote.
        #[error("character {at}: {character:?} is reserved, and stands outside a quote")]
        Reserved {
            /// The character.
            character: char,
            /// Where.
            at: usize,
        },
        /// A control character but a tab or a line feed inside a quote.
        #[error("character {at}: the control character {character:?}")]
        Control {
            /// The character.
            character: char,
            /// Where.
            at: usize,
        },
        /// A quote never closed.
        #[error("a quote is never closed")]
        Unclosed,
        /// A backslash inside a quote before a character it does not escape.
        #[error(
            "character {at}: a backslash inside a quote escapes `\"`, the backtick, `$` and `\\` \
             alone, and stands before {character:?}"
        )]
        Escape {
            /// The character after the backslash.
            character: char,
            /// Where the backslash is.
            at: usize,
        },
        /// A backtick or `$` inside a quote without its backslash.
        #[error("character {at}: {character:?} inside a quote is written with a backslash before it")]
        Unescaped {
            /// The character.
            character: char,
            /// Where.
            at: usize,
        },
        /// `%` and a letter no field code is.
        #[error("character {at}: %{letter} is no field code of the specification")]
        UnknownCode {
            /// The letter.
            letter: char,
            /// Where the `%` is.
            at: usize,
        },
        /// `%` before no letter: a literal one is `%%`.
        #[error("character {at}: a `%` begins no field code, and a `%` of its own is written `%%`")]
        Percent {
            /// Where.
            at: usize,
        },
        /// A field code inside a quote, which the specification leaves
        /// undefined.
        #[error("character {at}: a field code inside a quote")]
        QuotedCode {
            /// Where the `%` is.
            at: usize,
        },
        /// `%F`, `%U` or `%i` inside an argument.
        #[error("{0} stands inside an argument, and is an argument of its own")]
        Embedded(Code),
        /// More than one of `%f`, `%F`, `%u` and `%U`.
        #[error("the command line has more than one of %f, %F, %u and %U")]
        Targets,
        /// The program is empty, holds `=` or a field code.
        #[error("the program {0:?} is empty, holds `=` or a field code")]
        Program(String),
        /// A launch handed URLs to a command that takes none.
        #[error("{0} files or URLs, and the command line takes none")]
        Untaken(usize),
        /// A launch handed a URL that is no file of the machine's to a command
        /// that takes paths.
        #[error("{0} is no file of the machine's, and the command line takes paths")]
        NotLocal(String),
    }
}

/// The command line `command`, the `Exec` key's value as a string.
///
/// # Errors
///
/// [`Error`] where it is none the specification allows.
pub fn read(command: &str) -> Result<Command, Error> {
    let mut reader = Reader::default();
    let mut characters = command
        .chars()
        .enumerate()
        .map(|(index, character)| (index + 1, character));
    while let Some((at, character)) = characters.next() {
        if reader.quoted {
            match character {
                '"' => reader.quoted = false,
                '\\' => match characters.next() {
                    Some((_, escaped @ ('"' | '`' | '$' | '\\'))) => reader.text.push(escaped),
                    Some((_, other)) => {
                        return Err(Error::Escape {
                            character: other,
                            at,
                        });
                    }
                    None => return Err(Error::Unclosed),
                },
                '`' | '$' => return Err(Error::Unescaped { character, at }),
                '%' => match characters.next() {
                    Some((_, '%')) => reader.text.push('%'),
                    _ => return Err(Error::QuotedCode { at }),
                },
                '\t' | '\n' => reader.text.push(character),
                control if control.is_control() => {
                    return Err(Error::Control { character, at });
                }
                other => reader.text.push(other),
            }
            continue;
        }
        match character {
            ' ' => reader.end(),
            '"' => {
                reader.kept = true;
                reader.quoted = true;
            }
            '%' => match characters.next() {
                Some((_, '%')) => reader.text.push('%'),
                Some((_, letter)) if letter.is_ascii_alphabetic() => {
                    if let Some(code) = Code::of(letter) {
                        reader.code(code);
                    } else if !"dDnNvm".contains(letter) {
                        return Err(Error::UnknownCode { letter, at });
                    }
                }
                _ => return Err(Error::Percent { at }),
            },
            reserved if RESERVED.contains(reserved) => {
                return Err(Error::Reserved {
                    character: reserved,
                    at,
                });
            }
            control if control.is_control() => {
                return Err(Error::Control { character, at });
            }
            other => reader.text.push(other),
        }
    }
    if reader.quoted {
        return Err(Error::Unclosed);
    }
    reader.end();
    Command::checked(reader.arguments)
}

/// The characters the specification reserves: an argument that holds one
/// is quoted.
const RESERVED: &str = " \t\n\"'\\><~|&;$*?#()`";

/// A command line as it is read.
#[derive(Debug, Default)]
struct Reader {
    /// The arguments read.
    arguments: Vec<Argument>,
    /// The parts of the argument being read.
    parts: Vec<Part>,
    /// Its text since its last field code.
    text: String,
    /// Whether the argument is kept though it holds nothing: a quote, `""`,
    /// stands in it.
    kept: bool,
    /// Whether a quote is open.
    quoted: bool,
}

impl Reader {
    /// Adds the field code `code` to the argument.
    fn code(&mut self, code: Code) {
        if !self.text.is_empty() {
            self.parts.push(Part::Text(std::mem::take(&mut self.text)));
        }
        self.parts.push(Part::Code(code));
    }

    /// Ends the argument, where one is being read: one that holds nothing
    /// and no quote -- spaces, or deprecated field codes alone -- is none,
    /// and one of field codes alone that a quote stands in ends in an empty
    /// text.
    fn end(&mut self) {
        let kept = std::mem::take(&mut self.kept);
        let texts = self.parts.iter().any(|part| matches!(part, Part::Text(_)));
        if !self.text.is_empty() || (kept && !self.parts.is_empty() && !texts) {
            self.parts.push(Part::Text(std::mem::take(&mut self.text)));
        }
        let parts = std::mem::take(&mut self.parts);
        if kept || !parts.is_empty() {
            self.arguments.push(Argument { parts });
        }
    }
}

impl Command {
    /// `arguments` as a command, the first its program, held to the rules
    /// that span arguments.
    fn checked(arguments: Vec<Argument>) -> Result<Self, Error> {
        let mut arguments = arguments.into_iter();
        let first = arguments.next().ok_or(Error::Empty)?;
        let program = match first.parts.as_slice() {
            [Part::Text(text)] if !text.contains('=') => text.clone(),
            _ => return Err(Error::Program(first.to_string())),
        };
        let arguments: Vec<Argument> = arguments.collect();
        let mut targets = 0;
        for argument in &arguments {
            for part in &argument.parts {
                let Part::Code(code) = part else {
                    continue;
                };
                if code.targets() {
                    targets += 1;
                }
                if code.whole() && argument.parts.len() > 1 {
                    return Err(Error::Embedded(*code));
                }
            }
        }
        if targets > 1 {
            return Err(Error::Targets);
        }
        Ok(Self { program, arguments })
    }

    /// The program: a path, or a name the launcher looks up on `PATH`.
    #[must_use]
    pub fn program(&self) -> &str {
        &self.program
    }

    /// Every argument after the program.
    #[must_use]
    pub fn arguments(&self) -> &[Argument] {
        &self.arguments
    }

    /// The field code by which the command takes files or URLs: `%f`,
    /// `%F`, `%u` or `%U`; none where it takes neither.
    #[must_use]
    pub fn takes(&self) -> Option<Code> {
        self.arguments
            .iter()
            .flat_map(|argument| &argument.parts)
            .find_map(|part| match part {
                Part::Code(code) if code.targets() => Some(*code),
                Part::Code(_) | Part::Text(_) => None,
            })
    }

    /// The command with `prefix` before its program: the first of `prefix`
    /// its program now, and every argument it had after them, unchanged.
    ///
    /// # Errors
    ///
    /// [`Error::Program`] where the prefix's first word is empty or holds
    /// `=`; [`Error::Control`] where a word holds a control character but
    /// a tab or a line feed, which no command line holds.
    pub fn prefixed<S: AsRef<str>>(&self, prefix: &[S]) -> Result<Self, Error> {
        let mut arguments = Vec::with_capacity(prefix.len() + 1 + self.arguments.len());
        for word in prefix {
            let word = word.as_ref();
            if let Some((index, character)) = word
                .chars()
                .enumerate()
                .find(|(_, character)| character.is_control() && !matches!(character, '\t' | '\n'))
            {
                return Err(Error::Control {
                    character,
                    at: index + 1,
                });
            }
            let parts = if word.is_empty() {
                Vec::new()
            } else {
                vec![Part::Text(word.to_owned())]
            };
            arguments.push(Argument { parts });
        }
        arguments.push(Argument {
            parts: vec![Part::Text(self.program.clone())],
        });
        arguments.extend(self.arguments.iter().cloned());
        Self::checked(arguments)
    }

    /// The arguments of each launch `launch` makes of the command: one
    /// launch, or one for each file or URL where the command takes a single
    /// one (`%f`, `%u`). Every field code is filled in -- `%f` and `%u`
    /// with one target each, `%F` and `%U` with an argument for each, `%i`
    /// with `--icon` and the icon, `%c` with the name, `%k` with the
    /// location -- or, with nothing to fill it, taken out, and with it an
    /// argument nothing else of is written: no text, no quote, no code
    /// filled.
    ///
    /// # Errors
    ///
    /// [`Error::Untaken`] where `launch` has targets and the command takes
    /// none; [`Error::NotLocal`] where it takes paths and a target has
    /// none.
    pub fn invocations(&self, launch: &Launch<'_>) -> Result<Vec<Vec<OsString>>, Error> {
        let taken = self.takes();
        if taken.is_none() && !launch.targets.is_empty() {
            return Err(Error::Untaken(launch.targets.len()));
        }
        if matches!(taken, Some(Code::File | Code::Files))
            && let Some(remote) = launch.targets.iter().find(|target| target.path.is_none())
        {
            return Err(Error::NotLocal(remote.url.to_owned()));
        }
        let each: Vec<&[Target<'_>]> = match taken {
            Some(Code::File | Code::Url) if !launch.targets.is_empty() => {
                launch.targets.chunks(1).collect()
            }
            _ => vec![launch.targets],
        };
        Ok(each
            .into_iter()
            .map(|targets| self.expanded(launch, targets))
            .collect())
    }

    /// The arguments of one launch, with `targets` for its files or URLs.
    fn expanded(&self, launch: &Launch<'_>, targets: &[Target<'_>]) -> Vec<OsString> {
        let mut arguments = vec![OsString::from(&self.program)];
        for argument in &self.arguments {
            if let [Part::Code(code)] = argument.parts.as_slice() {
                arguments.extend(code.whole_arguments(launch, targets));
                continue;
            }
            // An argument stays where it has text, a quote's or the empty
            // argument's own, or a code filled with a value, empty or not:
            // where GLib's launch writes anything into the line.
            let mut text = OsString::new();
            let mut written = argument.parts.is_empty();
            for part in &argument.parts {
                let value = match part {
                    Part::Text(text) => Some(OsString::from(text)),
                    Part::Code(code) => code.whole_arguments(launch, targets).into_iter().next(),
                };
                if let Some(value) = value {
                    text.push(value);
                    written = true;
                }
            }
            if written {
                arguments.push(text);
            }
        }
        arguments
    }
}

impl fmt::Display for Command {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write_text(formatter, &self.program)?;
        for argument in &self.arguments {
            write!(formatter, " {argument}")?;
        }
        Ok(())
    }
}

impl Argument {
    /// Its parts, in their order.
    #[must_use]
    pub fn parts(&self) -> &[Part] {
        &self.parts
    }
}

impl fmt::Display for Argument {
    /// The argument as a command line writes it: each text quoted where it
    /// holds a reserved character, and its `%` doubled.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.parts.is_empty() {
            return formatter.write_str("\"\"");
        }
        for part in &self.parts {
            match part {
                Part::Code(code) => write!(formatter, "{code}")?,
                Part::Text(text) => write_text(formatter, text)?,
            }
        }
        Ok(())
    }
}

/// Writes `text` as a command line does: quoted where it is empty or holds
/// a reserved character, and its `%` doubled.
fn write_text(formatter: &mut fmt::Formatter<'_>, text: &str) -> Result<(), fmt::Error> {
    if !text.is_empty() && !text.contains(|character| RESERVED.contains(character)) {
        return formatter.write_str(&text.replace('%', "%%"));
    }
    formatter.write_str("\"")?;
    for character in text.chars() {
        match character {
            '"' | '`' | '$' | '\\' => write!(formatter, "\\{character}")?,
            '%' => formatter.write_str("%%")?,
            other => write!(formatter, "{other}")?,
        }
    }
    formatter.write_str("\"")
}

impl Code {
    /// The field code the letter after a `%` is, where it is one the
    /// specification defines and does not deprecate.
    const fn of(letter: char) -> Option<Self> {
        Some(match letter {
            'f' => Self::File,
            'F' => Self::Files,
            'u' => Self::Url,
            'U' => Self::Urls,
            'i' => Self::Icon,
            'c' => Self::Name,
            'k' => Self::Location,
            _ => return None,
        })
    }

    /// The field code as a command line writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::File => "%f",
            Self::Files => "%F",
            Self::Url => "%u",
            Self::Urls => "%U",
            Self::Icon => "%i",
            Self::Name => "%c",
            Self::Location => "%k",
        }
    }

    /// Whether it takes the launch's files or URLs.
    const fn targets(self) -> bool {
        matches!(self, Self::File | Self::Files | Self::Url | Self::Urls)
    }

    /// Whether it stands only as an argument of its own.
    const fn whole(self) -> bool {
        matches!(self, Self::Files | Self::Urls | Self::Icon)
    }

    /// The arguments it expands to as an argument of its own: none where
    /// nothing fills it, and an empty icon none.
    fn whole_arguments(self, launch: &Launch<'_>, targets: &[Target<'_>]) -> Vec<OsString> {
        match self {
            Self::File | Self::Files => targets
                .iter()
                .filter_map(|target| target.path.map(|path| path.as_os_str().to_owned()))
                .collect(),
            Self::Url | Self::Urls => targets.iter().map(|target| target.url.into()).collect(),
            Self::Icon => launch
                .icon
                .filter(|icon| !icon.is_empty())
                .map_or_else(Vec::new, |icon| vec!["--icon".into(), icon.into()]),
            Self::Name => vec![launch.name.into()],
            Self::Location => launch.location.map(OsString::from).into_iter().collect(),
        }
    }
}

impl fmt::Display for Code {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}
