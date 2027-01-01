// SPDX-License-Identifier: Apache-2.0

//! The settings a program of atomos is handed in a file, a line for each --
//! its name, a space, its value -- read and written once (decision 0367):
//! the build writes each service's settings by [`Writer`] through the type
//! the service shares with it, and the service reads them by [`read`] and
//! [`Lines`]. Names and words only: a secret is never a setting, it comes as
//! the credential the keyring gives the unit (decision 0033).
//!
//! ```
//! use atomos_setting_lines::{Writer, read};
//!
//! let mut writer = Writer::default();
//! writer
//!     .comment("Written by atomos.")?
//!     .setting("protocol", "rfc2136")?
//!     .setting("domain", "office.example.com")?;
//! let text = writer.finish();
//! assert_eq!(
//!     text,
//!     "# Written by atomos.\nprotocol rfc2136\ndomain office.example.com\n"
//! );
//!
//! let mut lines = read(text.as_bytes())?;
//! assert_eq!(lines.one("domain")?.value, "office.example.com");
//! assert_eq!(lines.optional("interface")?, None);
//! let protocol = lines.one("protocol")?;
//! assert_eq!((protocol.line, protocol.value), (2, "rfc2136"));
//! lines.end()?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! **The form, decided once.** Every rule below holds for every file of
//! settings; a program adds only what its own values mean.
//!
//! - **Text:** UTF-8. A line that is not is refused at its number
//!   ([`Error::Encoding`]).
//! - **A line ends at a line feed, and every line ends with one**, as the
//!   writer ends it: a last line without one is refused
//!   ([`Error::Unterminated`]) rather than read as whatever part of it
//!   arrived. An empty file says no setting.
//! - **No control character**, in a comment either: a carriage return,
//!   a tab, a C1 control -- every character Unicode classes `Cc`
//!   ([`Error::Control`]). A carriage return is a character of its line,
//!   never part of its end, so that no value reads back other than it was
//!   written.
//! - **An empty line, and a line that begins with `#`, say nothing**: the
//!   header every file atomos writes carries, and room between.
//! - **Every other line is a name, one space and a value**
//!   ([`Error::Unpaired`]): the name lower-case ASCII letters, digits and
//!   `_`, beginning with a letter; the value not empty and beginning and
//!   ending with no space ([`Error::Padded`]) -- a space within it is the
//!   value's own, which its program splits as its value says.
//! - **A name is read as the program asks for it**: told once
//!   ([`Lines::one`]: missing, [`Error::Missing`]; said again,
//!   [`Error::Repeated`] at the second line), at most once
//!   ([`Lines::optional`]), or any number of times, in the order of the
//!   file ([`Lines::each`]). Settings of different names stand in any
//!   order.
//! - **A line no program asks for is refused** ([`Lines::end`],
//!   [`Error::Unknown`] at the first): a misspelt name, or a setting of a
//!   way the program was not told to take, is never passed over.
//! - **What is refused first:** [`read`] refuses at the first line that is
//!   not one, in the order of the file; what is missing, repeated or
//!   unknown is refused in the order the program asks.
//!
//! The writer writes only what the reader reads back as written
//! ([`Unwritable`]): a name or a value against these rules is refused,
//! never written for the reader to refuse later.

#![forbid(unsafe_code)]

/// A line of a file of settings that says one: where it is, its name and
/// its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Setting<'a> {
    /// The line's number, from one.
    pub line: usize,
    /// The setting's name.
    pub name: &'a str,
    /// Its value: everything after the first space, a space within it its
    /// own.
    pub value: &'a str,
}

/// The settings a file says, in its order, each taken by the program that
/// reads them as it asks for it ([`Lines::one`], [`Lines::optional`],
/// [`Lines::each`]) until [`Lines::end`] refuses whatever is left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lines<'a> {
    /// Every setting, and whether the program took it.
    settings: Vec<(Setting<'a>, bool)>,
}

atomos_error::error! {
    /// Why a file of settings does not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A line that is not UTF-8.
        #[error("line {line} is no UTF-8 text")]
        Encoding {
            /// Its number, from one.
            line: usize,
        },
        /// A last line no line feed ends.
        #[error("line {line} ends without a line feed, which ends every line")]
        Unterminated {
            /// Its number, from one.
            line: usize,
        },
        /// A line that holds a control character.
        #[error("line {line} holds a control character, which no line of settings does")]
        Control {
            /// Its number, from one.
            line: usize,
        },
        /// A line that is no name, space and value.
        #[error("line {line} is not a name of lower-case letters, digits and `_`, a space and a value")]
        Unpaired {
            /// Its number, from one.
            line: usize,
        },
        /// A value that begins or ends with a space.
        #[error("line {line} has a value that begins or ends with a space")]
        Padded {
            /// Its number, from one.
            line: usize,
        },
        /// A setting told once, said again.
        #[error("line {line} says {name} again")]
        Repeated {
            /// The second line that says it, from one.
            line: usize,
            /// The setting.
            name: &'static str,
        },
        /// A setting the program needs, not said.
        #[error("{name} is not said")]
        Missing {
            /// The setting.
            name: &'static str,
        },
        /// A line of a setting the program does not ask for.
        #[error("line {line} says {name:?}, which is no setting read here")]
        Unknown {
            /// Its number, from one.
            line: usize,
            /// The name it says.
            name: String,
        },
    }
}

atomos_error::error! {
    /// What the writer refuses to write: what the reader would not read back
    /// as written. It names the setting, never the value or the comment, which
    /// may hold a secret -- a passphrase pasted with a space at its end
    /// (C-SECRET-1, D-20261225-0413-6).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unwritable {
        /// A name or a value against the form.
        #[error(
            "the setting {name} and its value are no setting a line holds: a name of lower-case \
             letters, digits and `_`, and a value that is not empty, holds no control character and \
             begins and ends with no space"
        )]
        Setting {
            /// The name, as the program gives it.
            name: String,
        },
        /// A comment that holds a control character.
        #[error("a comment that holds a control character is no comment a line holds")]
        Comment,
    }
}

/// The settings `input` says, each line as the form says it.
///
/// # Errors
///
/// [`Error::Encoding`], [`Error::Unterminated`], [`Error::Control`],
/// [`Error::Unpaired`] or [`Error::Padded`] at the first line that is not
/// one, in the order of the file.
pub fn read(input: &[u8]) -> Result<Lines<'_>, Error> {
    let mut pieces: Vec<&[u8]> = input.split(|byte| *byte == b'\n').collect();
    // What follows the last line feed: nothing where every line ends in one.
    let unterminated = pieces.pop().is_some_and(|rest| !rest.is_empty());
    let mut settings = Vec::new();
    for (index, bytes) in pieces.iter().enumerate() {
        let line = index + 1;
        let text = std::str::from_utf8(bytes).map_err(|_| Error::Encoding { line })?;
        if text.chars().any(char::is_control) {
            return Err(Error::Control { line });
        }
        if text.is_empty() || text.starts_with('#') {
            continue;
        }
        let (name, value) = text
            .split_once(' ')
            .filter(|(name, value)| is_name(name) && !value.is_empty())
            .ok_or(Error::Unpaired { line })?;
        if value.starts_with(' ') || value.ends_with(' ') {
            return Err(Error::Padded { line });
        }
        settings.push((Setting { line, name, value }, false));
    }
    if unterminated {
        return Err(Error::Unterminated {
            line: pieces.len() + 1,
        });
    }
    Ok(Lines { settings })
}

impl<'a> Lines<'a> {
    /// The line that says `name`, which the program is told at most once:
    /// none where no line says it.
    ///
    /// # Errors
    ///
    /// [`Error::Repeated`] at the second line that says it.
    pub fn optional(&mut self, name: &'static str) -> Result<Option<Setting<'a>>, Error> {
        // Every line of the name is asked for, said once or not.
        let said = self.each(name);
        match said.as_slice() {
            [] => Ok(None),
            [first] => Ok(Some(*first)),
            [_, again, ..] => Err(Error::Repeated {
                line: again.line,
                name,
            }),
        }
    }

    /// The line that says `name`, which the program is told once.
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] where no line says it, [`Error::Repeated`] at the
    /// second line that says it.
    pub fn one(&mut self, name: &'static str) -> Result<Setting<'a>, Error> {
        self.optional(name)?.ok_or(Error::Missing { name })
    }

    /// Every line that says `name`, in the order of the file: a setting the
    /// program may be told any number of times.
    pub fn each(&mut self, name: &'static str) -> Vec<Setting<'a>> {
        self.settings
            .iter_mut()
            .filter(|(setting, _)| setting.name == name)
            .map(|(setting, taken)| {
                *taken = true;
                *setting
            })
            .collect()
    }

    /// Every setting the file says, in its order, whether the program took
    /// it or not.
    pub fn settings(&self) -> impl Iterator<Item = Setting<'a>> + '_ {
        self.settings.iter().map(|(setting, _)| *setting)
    }

    /// The program has asked for every setting it reads.
    ///
    /// # Errors
    ///
    /// [`Error::Unknown`] at the first line it did not ask for.
    pub fn end(self) -> Result<(), Error> {
        match self.settings.into_iter().find(|(_, taken)| !taken) {
            Some((setting, _)) => Err(Error::Unknown {
                line: setting.line,
                name: setting.name.to_owned(),
            }),
            None => Ok(()),
        }
    }
}

/// A file of settings, written a line at a time as [`read`] reads it back.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Writer {
    /// What is written so far.
    text: String,
}

impl Writer {
    /// `text` after `# `, a line that says nothing to the reader: a file's
    /// header.
    ///
    /// # Errors
    ///
    /// [`Unwritable::Comment`] where `text` holds a control character.
    pub fn comment(&mut self, text: &str) -> Result<&mut Self, Unwritable> {
        if text.chars().any(char::is_control) {
            return Err(Unwritable::Comment);
        }
        self.text.push_str("# ");
        self.text.push_str(text);
        self.text.push('\n');
        Ok(self)
    }

    /// The setting `name` with `value`, on a line of its own.
    ///
    /// # Errors
    ///
    /// [`Unwritable::Setting`] where `name` is no name of the form, or
    /// `value` is empty, holds a control character, or begins or ends with
    /// a space.
    pub fn setting(&mut self, name: &str, value: &str) -> Result<&mut Self, Unwritable> {
        if !is_name(name)
            || value.is_empty()
            || value.starts_with(' ')
            || value.ends_with(' ')
            || value.chars().any(char::is_control)
        {
            return Err(Unwritable::Setting {
                name: name.to_owned(),
            });
        }
        self.text.push_str(name);
        self.text.push(' ');
        self.text.push_str(value);
        self.text.push('\n');
        Ok(self)
    }

    /// The file's text.
    #[must_use]
    pub fn finish(self) -> String {
        self.text
    }
}

/// Whether `name` is a setting's name: lower-case ASCII letters, digits and
/// `_`, beginning with a letter.
fn is_name(name: &str) -> bool {
    name.starts_with(|character: char| character.is_ascii_lowercase())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

#[cfg(test)]
mod tests {
    use super::{Error, Lines, Setting, Unwritable, Writer, read};

    /// The settings `text` says, every one taken: each name and value in
    /// the order of the file.
    fn every(mut lines: Lines<'_>, names: &[&'static str]) -> Vec<(usize, String, String)> {
        let mut said: Vec<(usize, String, String)> = names
            .iter()
            .flat_map(|name| lines.each(name))
            .map(|setting| {
                (
                    setting.line,
                    setting.name.to_owned(),
                    setting.value.to_owned(),
                )
            })
            .collect();
        said.sort();
        assert_eq!(lines.end(), Ok(()));
        said
    }

    /// Verifies: REQ-SETTINGLINES-2. Technique: partition. Oracle:
    /// specification -- an empty line and a comment say nothing, a value
    /// keeps the spaces within it, and the line numbers count every line.
    #[test]
    fn a_line_is_a_name_a_space_and_its_value_and_comments_say_nothing() {
        let text = "# Written by atomos: the feeds.\n\nfeed feodo\ncountries AT DE\n\
                    needed 9.9.9.9 a resolver the machine asks upstream\nx_2 1\n";
        let lines = read(text.as_bytes()).expect("read");
        assert_eq!(
            every(lines, &["feed", "countries", "needed", "x_2"]),
            [
                (3, "feed".to_owned(), "feodo".to_owned()),
                (4, "countries".to_owned(), "AT DE".to_owned()),
                (
                    5,
                    "needed".to_owned(),
                    "9.9.9.9 a resolver the machine asks upstream".to_owned()
                ),
                (6, "x_2".to_owned(), "1".to_owned()),
            ]
        );
        // Nothing at all says nothing; so does a header alone.
        assert_eq!(read(b"").map(|lines| every(lines, &[])), Ok(Vec::new()));
        assert_eq!(
            read(b"# nothing\n\n").map(|lines| every(lines, &[])),
            Ok(Vec::new())
        );
    }

    /// Verifies: REQ-SETTINGLINES-1. Technique: partition, boundary.
    /// Oracle: specification -- text that is no UTF-8, a control character
    /// anywhere, a comment's too, and a last line without its line feed are
    /// refused at their line, and the first such line in the file's order is
    /// the one named.
    #[test]
    fn a_line_that_is_no_text_of_the_form_is_refused_at_its_number() {
        for (input, refused) in [
            (&b"a 1\nb \xff\n"[..], Error::Encoding { line: 2 }),
            (b"a 1\r\n", Error::Control { line: 1 }),
            (b"a 1\tb\n", Error::Control { line: 1 }),
            (b"# a header\x1b\na 1\n", Error::Control { line: 1 }),
            ("a 1\nb x\u{85}\n".as_bytes(), Error::Control { line: 2 }),
            (b"a 1\nb 2", Error::Unterminated { line: 2 }),
            (b"a", Error::Unterminated { line: 1 }),
            // The first wrong line in the file's order, whatever follows.
            (b"a 1\x7f\nb \xff\nc", Error::Control { line: 1 }),
            (b"\xff\nc", Error::Encoding { line: 1 }),
        ] {
            assert_eq!(read(input), Err(refused.clone()), "{input:?}");
        }
        assert_eq!(
            Error::Unterminated { line: 2 }.to_string(),
            "line 2 ends without a line feed, which ends every line"
        );
        assert_eq!(
            Error::Encoding { line: 2 }.to_string(),
            "line 2 is no UTF-8 text"
        );
        assert_eq!(
            Error::Control { line: 1 }.to_string(),
            "line 1 holds a control character, which no line of settings does"
        );
    }

    /// Verifies: REQ-SETTINGLINES-2. Technique: partition, boundary.
    /// Oracle: specification -- a line with no space, no name, no value, a
    /// name not of the form or a value with a space at either end is
    /// refused at its line.
    #[test]
    fn a_line_that_is_no_name_space_and_value_is_refused_at_its_number() {
        for (input, refused) in [
            ("protocol\n", Error::Unpaired { line: 1 }),
            ("protocol \n", Error::Unpaired { line: 1 }),
            (" rfc2136\n", Error::Unpaired { line: 1 }),
            ("Protocol rfc2136\n", Error::Unpaired { line: 1 }),
            ("1protocol rfc2136\n", Error::Unpaired { line: 1 }),
            ("_protocol rfc2136\n", Error::Unpaired { line: 1 }),
            ("key-name a\n", Error::Unpaired { line: 1 }),
            ("na\u{ef}ve a\n", Error::Unpaired { line: 1 }),
            ("a 1\nprotocol  rfc2136\n", Error::Padded { line: 2 }),
            ("protocol rfc2136 \n", Error::Padded { line: 1 }),
        ] {
            assert_eq!(read(input.as_bytes()), Err(refused.clone()), "{input:?}");
        }
        assert_eq!(
            Error::Unpaired { line: 3 }.to_string(),
            "line 3 is not a name of lower-case letters, digits and `_`, a space and a value"
        );
        assert_eq!(
            Error::Padded { line: 2 }.to_string(),
            "line 2 has a value that begins or ends with a space"
        );
        // The shortest name and value, and a value of any text but a
        // control character.
        let mut lines = read("a b\nz caf\u{e9} \u{2014} x\n".as_bytes()).expect("read");
        assert_eq!(
            lines.one("z").map(|setting| setting.value),
            Ok("caf\u{e9} \u{2014} x")
        );
        assert_eq!(
            lines.one("a"),
            Ok(Setting {
                line: 1,
                name: "a",
                value: "b"
            })
        );
        assert_eq!(lines.end(), Ok(()));
    }

    /// Verifies: REQ-SETTINGLINES-3. Technique: decision-table. Oracle:
    /// specification -- a setting told once is handed over where one line
    /// says it, refused naming it where none does, and refused at the
    /// second line where two do; one told at most once is handed over where
    /// one line says it, none where no line does, and refused at the second
    /// line where two do.
    #[test]
    fn a_setting_told_once_is_said_once() {
        let mut lines = read(b"domain a.example\nprotocol x\nprotocol y\n").expect("read");
        assert_eq!(
            lines.one("domain"),
            Ok(Setting {
                line: 1,
                name: "domain",
                value: "a.example"
            })
        );
        assert_eq!(
            lines.one("protocol"),
            Err(Error::Repeated {
                line: 3,
                name: "protocol"
            })
        );
        assert_eq!(
            lines.optional("protocol"),
            Err(Error::Repeated {
                line: 3,
                name: "protocol"
            })
        );
        assert_eq!(lines.one("server"), Err(Error::Missing { name: "server" }));
        assert_eq!(lines.optional("server"), Ok(None));
        assert_eq!(lines.end(), Ok(()));
        let mut lines = read(b"every 5m\n").expect("read");
        assert_eq!(
            lines.optional("every"),
            Ok(Some(Setting {
                line: 1,
                name: "every",
                value: "5m"
            }))
        );
        assert_eq!(lines.end(), Ok(()));
        assert_eq!(
            Error::Repeated {
                line: 3,
                name: "protocol"
            }
            .to_string(),
            "line 3 says protocol again"
        );
        assert_eq!(
            Error::Missing { name: "server" }.to_string(),
            "server is not said"
        );
    }

    /// Verifies: REQ-SETTINGLINES-4. Technique: partition. Oracle:
    /// specification -- a setting said any number of times is handed over
    /// in the order of the file, between lines of other settings, and none
    /// where no line says it.
    #[test]
    fn a_setting_said_many_times_is_read_in_the_order_of_the_file() {
        let mut lines = read(b"feed b\npassed x.example\nfeed a\nfeed b\n").expect("read");
        let feeds: Vec<(usize, &str)> = lines
            .each("feed")
            .into_iter()
            .map(|setting| (setting.line, setting.value))
            .collect();
        assert_eq!(feeds, [(1, "b"), (3, "a"), (4, "b")]);
        assert_eq!(lines.each("blocked"), []);
        assert_eq!(lines.each("passed").len(), 1);
        assert_eq!(lines.end(), Ok(()));
    }

    /// Verifies: REQ-SETTINGLINES-4. Technique: partition. Oracle:
    /// specification -- every setting a file says is handed over in the
    /// order of the file, its comments and empty lines saying none, whether
    /// the program took it or not.
    #[test]
    fn every_setting_is_handed_over_in_the_order_of_the_file_taken_or_not() {
        let mut lines = read(b"# a comment\nfeed b\n\npassed x.example\nfeed a\n").expect("read");
        assert_eq!(lines.each("passed").len(), 1);
        let said: Vec<(usize, &str, &str)> = lines
            .settings()
            .map(|setting| (setting.line, setting.name, setting.value))
            .collect();
        assert_eq!(
            said,
            [
                (2, "feed", "b"),
                (4, "passed", "x.example"),
                (5, "feed", "a")
            ]
        );
    }

    /// Verifies: REQ-SETTINGLINES-5. Technique: partition. Oracle:
    /// specification -- the first line of a setting the program did not
    /// ask for is refused, by its number and its name.
    #[test]
    fn a_setting_no_program_asks_for_is_refused_at_its_first_line() {
        let mut lines = read(b"protocol x\ncolour blue\nsize 3\n").expect("read");
        assert_eq!(lines.one("protocol").map(|setting| setting.line), Ok(1));
        let refused = lines.end().expect_err("refused");
        assert_eq!(
            refused,
            Error::Unknown {
                line: 2,
                name: "colour".to_owned()
            }
        );
        assert_eq!(
            refused.to_string(),
            "line 2 says \"colour\", which is no setting read here"
        );
    }

    /// Verifies: REQ-SETTINGLINES-6. Technique: partition, boundary.
    /// Oracle: specification -- the writer writes a name, a space, the
    /// value and a line feed, a comment after `# `, and refuses what the
    /// reader would not read back as written, naming it.
    #[test]
    fn the_writer_refuses_what_the_reader_would_not_read_back() {
        let mut writer = Writer::default();
        writer
            .comment("")
            .and_then(|writer| writer.setting("a", "b c"))
            .expect("written");
        assert_eq!(writer.finish(), "# \na b c\n");
        for (name, value) in [
            ("a", ""),
            ("a", " b"),
            ("a", "b "),
            ("a", "b\nc 1"),
            ("a", "b\r"),
            ("a", "b\tc"),
            ("A", "b"),
            ("", "b"),
            ("a b", "c"),
            ("#a", "b"),
        ] {
            assert_eq!(
                Writer::default().setting(name, value).map(|_| ()),
                Err(Unwritable::Setting {
                    name: name.to_owned(),
                }),
                "{name:?} {value:?}"
            );
        }
        assert_eq!(
            Writer::default().comment("a\nb 1").map(|_| ()),
            Err(Unwritable::Comment)
        );
        // Neither refusal says what it refused: a secret written where a
        // value or a comment goes stays out of the message and its Debug.
        let comment = Writer::default()
            .comment("Q7COMMENT\n")
            .map(|_| ())
            .expect_err("refused");
        assert_eq!(
            comment.to_string(),
            "a comment that holds a control character is no comment a line holds"
        );
        let setting = Writer::default()
            .setting("passphrase", "Q7SECRET ")
            .map(|_| ())
            .expect_err("refused");
        assert_eq!(
            setting.to_string(),
            "the setting passphrase and its value are no setting a line holds: a name of \
             lower-case letters, digits and `_`, and a value that is not empty, holds no control \
             character and begins and ends with no space"
        );
        for said in [format!("{comment:?}"), format!("{setting:?}")] {
            assert!(!said.contains("Q7"), "{said}");
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-SETTINGLINES-6, REQ-SETTINGLINES-4. Technique:
        /// property. Oracle: relation -- every list of settings written,
        /// comments among them, names repeated or not, reads back as the
        /// same names and values at the lines they were written on.
        #[test]
        fn every_list_of_settings_written_reads_back_as_itself(
            written in proptest::collection::vec(
                (
                    proptest::option::of("[^\\p{Cc}]{0,12}"),
                    proptest::sample::select(vec!["a", "feed", "key_name", "x9"]),
                    "[^\\p{Cc} ]([^\\p{Cc}]{0,16}[^\\p{Cc} ])?",
                ),
                0..12,
            )
        ) {
            let mut writer = Writer::default();
            let mut expected = Vec::new();
            let mut line = 0;
            for (comment, name, value) in &written {
                if let Some(comment) = comment {
                    writer.comment(comment).expect("a comment");
                    line += 1;
                }
                writer.setting(name, value).expect("a setting");
                line += 1;
                expected.push((line, (*name).to_owned(), value.clone()));
            }
            let text = writer.finish();
            let lines = read(text.as_bytes()).expect("read back");
            proptest::prop_assert_eq!(every(lines, &["a", "feed", "key_name", "x9"]), expected);
        }

        /// Verifies: REQ-SETTINGLINES-1, REQ-SETTINGLINES-2. Technique:
        /// property. Oracle: relation -- whatever the bytes, the reader
        /// refuses them or reads settings the writer writes again, which
        /// read back as the same names and values in the same order.
        #[test]
        fn any_bytes_are_refused_or_read_as_settings_the_writer_writes_again(
            pieces in proptest::collection::vec(proptest::sample::select(vec![
                &b"a"[..], b"_9", b" ", b"#", b"\n", b"\r", b"\t", b"\xc3\xa9", b"\xff",
                b"a 1\n", b"feed b c\n", b"# a header\n",
            ]), 0..24)
        ) {
            // Whole lines among the pieces, so that a file reads as often
            // as it is refused.
            let input = pieces.concat();
            if let Ok(lines) = read(&input) {
                let first: Vec<(&str, &str)> =
                    lines.settings().map(|setting| (setting.name, setting.value)).collect();
                let mut writer = Writer::default();
                for (name, value) in &first {
                    proptest::prop_assert!(writer.setting(name, value).is_ok());
                }
                let text = writer.finish();
                let again = read(text.as_bytes()).expect("read back");
                let again: Vec<(&str, &str)> =
                    again.settings().map(|setting| (setting.name, setting.value)).collect();
                proptest::prop_assert_eq!(again, first);
            }
        }
    }
}
