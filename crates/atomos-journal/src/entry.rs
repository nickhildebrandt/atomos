// SPDX-License-Identifier: Apache-2.0

//! One entry of the journal, as a program of atomos says it: its
//! [`Priority`], its message, the catalogue's [`Message`] it is an instance
//! of where it is one, fields of its own, and the place in the source that
//! said it -- the fields `systemd.journal-fields(7)` names, written as
//! journald's native protocol takes them, or as a line of text where no
//! journal listens.
//!
//! The place is the caller's, by `#[track_caller]`: [`Entry::new`] takes it
//! from whoever called it, and a program's `say` that is itself
//! `#[track_caller]` hands its own caller's on, so that `CODE_FILE` and
//! `CODE_LINE` name the line that said it, not the function every line goes
//! through. A function handed on as a value loses it -- a `#[track_caller]`
//! function called through `FnMut` or a pointer names the standard
//! library's line or its own -- so a line is handed on as what keeps its
//! place: an [`Entry`], a [`Deferred`] line said later, or a journal whose
//! [`say`](crate::Journal::say) is called where the line is said.
//!
//! The list of fields an entry is said with is the datagram's alone
//! ([`Entry::native`]): a test reads what a program said from a
//! [`Recording`](crate::Recording), never from a list of fields of its own
//! making, so that the list is out of reach:
//!
//! ```compile_fail
//! let entry = atomos_journal::entry::Entry::new(atomos_journal::Priority::Info, "said");
//! let fields = entry.journal_fields();
//! ```
//!
//! The same text compiles within this crate -- its tests hold the two
//! texts equal -- so the block above fails for the list's privacy and
//! nothing else.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::panic::Location;

use crate::Priority;
use crate::message::Message;

/// How many bytes of its message an entry carries at most: journald's own
/// `LineMax=` for a line read from a stream, its default 48 KiB, so that a
/// message is cut at the same length whichever way it reaches the journal.
/// A message cut says so at its end, with how long it was. A field of the
/// program's own is data, which a cut would make wrong, and goes whole: a
/// datagram too large for the socket is refused, and the entry said on the
/// stream instead ([`crate::System`]).
pub const LONGEST_VALUE: usize = 48 * 1024;

/// The name of a field of an entry's own: upper-case letters, digits and
/// `_`, not starting with `_` (the fields journald adds itself) or a digit,
/// at most 64 bytes (`systemd.journal-fields(7)`). Made in a `const`, a name
/// that is none fails the build; made at run time, it is a programming
/// error, said as one. A name for a thing of the program's run -- a
/// measure, a part of a claim -- is [`FieldName::derived`] from a name of
/// the source, and is one whatever the thing is called.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldName(Cow<'static, str>);

impl FieldName {
    /// `name` as a field's name.
    ///
    /// # Panics
    ///
    /// Where `name` is not one, which is the program's mistake, not its
    /// input's: names are written in the source.
    #[must_use]
    pub const fn new(name: &'static str) -> Self {
        assert!(
            is_field_name(name.as_bytes()),
            "a journal field's name is upper-case letters, digits and `_`, at most 64, not starting with `_` or a digit"
        );
        Self(Cow::Borrowed(name))
    }

    /// The field `prefix` names for `thing`, a name of the program's run:
    /// `prefix` and `thing`, its ASCII letters and digits upper-cased and
    /// every other character `_`, cut at 64 bytes -- `ATOMOS_MEASURE_` and
    /// `resume-p95` make `ATOMOS_MEASURE_RESUME_P95`. A name, whatever
    /// `thing` holds: `prefix` is one, and nothing it gains can unmake it.
    #[must_use]
    pub fn derived(prefix: &Self, thing: &str) -> Self {
        let mut name = prefix.word().to_owned();
        name.extend(thing.chars().map(|character| {
            if character.is_ascii_alphanumeric() {
                character.to_ascii_uppercase()
            } else {
                '_'
            }
        }));
        // Every character is ASCII, so any length is a character's boundary.
        name.truncate(64);
        Self(Cow::Owned(name))
    }

    /// The name, as the journal writes it.
    #[must_use]
    pub fn word(&self) -> &str {
        &self.0
    }
}

/// Whether `name` is a field's name a client may write.
const fn is_field_name(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > 64 || name[0] == b'_' || name[0].is_ascii_digit() {
        return false;
    }
    let mut at = 0;
    while at < name.len() {
        let byte = name[at];
        if !(byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_') {
            return false;
        }
        at += 1;
    }
    true
}

/// One entry, as a program says it.
#[derive(Debug, Clone, Copy)]
pub struct Entry<'a> {
    /// How much it matters.
    pub priority: Priority,
    /// What it says, for a person: `MESSAGE`.
    pub message: &'a str,
    /// The catalogue's message it is an instance of: `MESSAGE_ID`.
    pub identity: Option<&'static Message>,
    /// Fields of its own, each a name and its value.
    pub fields: &'a [(FieldName, &'a str)],
    /// The line of the source that said it: `CODE_FILE` and `CODE_LINE`.
    pub location: &'static Location<'static>,
    /// Whether it is an audit record: an act of security the program
    /// performed -- a secret or a credential handed out or kept -- which is
    /// said whole however many there are, never left out for its number
    /// ([`crate::limit`]): a client that asks often must not hide what it
    /// was given.
    pub audit: bool,
}

impl<'a> Entry<'a> {
    /// `message` at `priority`, said where this is called from.
    #[must_use]
    #[track_caller]
    pub fn new(priority: Priority, message: &'a str) -> Self {
        Self {
            priority,
            message,
            identity: None,
            fields: &[],
            location: Location::caller(),
            audit: false,
        }
    }

    /// The entry as an instance of the catalogue's `message`.
    #[must_use]
    pub fn of(self, message: &'static Message) -> Self {
        Self {
            identity: Some(message),
            ..self
        }
    }

    /// The entry as an audit record, which no limit leaves out.
    #[must_use]
    pub fn audited(self) -> Self {
        Self {
            audit: true,
            ..self
        }
    }

    /// The entry with `fields` of its own beside it.
    #[must_use]
    pub fn with(self, fields: &'a [(FieldName, &'a str)]) -> Self {
        Self { fields, ..self }
    }

    /// Every field the entry is said with, in the order it is said, each
    /// name and its value as the journal holds them
    /// (`systemd.journal-fields(7)`): `PRIORITY`, `MESSAGE_ID` where the
    /// entry is an instance of the catalogue's message, `CODE_FILE`,
    /// `CODE_LINE`, the entry's own fields, and `MESSAGE`, cut at
    /// [`LONGEST_VALUE`]. Not `SYSLOG_IDENTIFIER`, which is the program's,
    /// not the entry's: the one list [`Entry::native`] writes.
    #[must_use]
    fn journal_fields(&self) -> Vec<(&str, Cow<'_, str>)> {
        let mut fields = Vec::with_capacity(self.fields.len() + 5);
        fields.push(("PRIORITY", Cow::Owned(self.priority.level().to_string())));
        if let Some(message) = self.identity {
            fields.push(("MESSAGE_ID", Cow::Owned(message.id())));
        }
        fields.push(("CODE_FILE", Cow::Borrowed(self.location.file())));
        fields.push(("CODE_LINE", Cow::Owned(self.location.line().to_string())));
        for (name, value) in self.fields {
            fields.push((name.word(), Cow::Borrowed(*value)));
        }
        fields.push(("MESSAGE", cut(self.message)));
        fields
    }

    /// The entry as journald's native protocol takes it, one datagram:
    /// each field `NAME=value` and a newline, or, where the value holds a
    /// newline, `NAME`, a newline, its length as 64 bits little-endian, the
    /// value and a newline (`systemd-journald.service(8)`, "Native
    /// protocol"). `identifier` is `SYSLOG_IDENTIFIER`, the program's name,
    /// said first and left out where it is empty; the entry's fields follow
    /// it: `PRIORITY`, `MESSAGE_ID` where it is an instance of the
    /// catalogue's message, `CODE_FILE`, `CODE_LINE`, its own fields and
    /// `MESSAGE`.
    #[must_use]
    pub fn native(&self, identifier: &str) -> Vec<u8> {
        let mut datagram = Vec::with_capacity(self.message.len() + 160);
        // A program started with no name has none to give; journald says its
        // command's name then (`_COMM`).
        if !identifier.is_empty() {
            field(&mut datagram, "SYSLOG_IDENTIFIER", identifier);
        }
        for (name, value) in self.journal_fields() {
            field(&mut datagram, name, &value);
        }
        datagram
    }

    /// The entry as text on a stream the journal reads, or a person: each
    /// line of its message a line of its own, the priority before it as
    /// `sd-daemon(3)` names it, which journald takes as the line's level.
    /// A stream carries no other field; the catalogue's message is named
    /// by its name in brackets after the first line's priority, so that a
    /// person reading a terminal sees which entry it is.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = String::with_capacity(self.message.len() + 8);
        for (at, part) in cut(self.message).lines().enumerate() {
            let _ = match self.identity {
                Some(message) if at == 0 => {
                    writeln!(text, "{}[{}] {part}", self.priority, message.name)
                }
                _ => writeln!(text, "{}{part}", self.priority),
            };
        }
        text
    }
}

/// A line made now and said later, with the place that made it: a part
/// that gathers what it has to say while it works -- a session's lines
/// between two turns of its loop, a reader's refusals -- and hands them to
/// the one that says them. Made by [`Deferred::new`], `#[track_caller]`,
/// so that the place is the line that made it, and said by its
/// [`entry`](Deferred::entry), which keeps that place: a line kept as a
/// priority and a text alone would be said from the loop that says them
/// all, one line of the source, whose share ([`crate::limit`]) the loudest
/// of them would spend for every other (decision 0256 §3, amended
/// 2026-12-28).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deferred {
    /// How much it matters.
    pub priority: Priority,
    /// What it says.
    pub text: String,
    /// The line of the source that made it.
    pub location: &'static Location<'static>,
}

impl Deferred {
    /// `text` at `priority`, made where this is called from.
    #[must_use]
    #[track_caller]
    pub fn new(priority: Priority, text: impl Into<String>) -> Self {
        Self {
            priority,
            text: text.into(),
            location: Location::caller(),
        }
    }

    /// The entry it is said as: its priority and text, from the place that
    /// made it.
    #[must_use]
    pub fn entry(&self) -> Entry<'_> {
        Entry {
            location: self.location,
            ..Entry::new(self.priority, &self.text)
        }
    }

    /// Its priority and text, as a test compares them.
    #[must_use]
    pub fn parts(&self) -> (Priority, &str) {
        (self.priority, &self.text)
    }
}

/// Appends `name` and `value` to `datagram` as the native protocol takes a
/// field.
fn field(datagram: &mut Vec<u8>, name: &str, value: &str) {
    datagram.extend_from_slice(name.as_bytes());
    if value.contains('\n') {
        datagram.push(b'\n');
        datagram.extend_from_slice(&(value.len() as u64).to_le_bytes());
    } else {
        datagram.push(b'=');
    }
    datagram.extend_from_slice(value.as_bytes());
    datagram.push(b'\n');
}

/// A message, or where it is longer than [`LONGEST_VALUE`], as much of it as
/// fits on a character's boundary with a note of how long it was.
fn cut(value: &str) -> Cow<'_, str> {
    if value.len() <= LONGEST_VALUE {
        return Cow::Borrowed(value);
    }
    let note = format!(" [cut: {} bytes in all]", value.len());
    let mut end = LONGEST_VALUE - note.len();
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    Cow::Owned(format!("{}{note}", &value[..end]))
}

#[cfg(test)]
mod tests {
    use super::{Deferred, Entry, FieldName, LONGEST_VALUE, cut, is_field_name};
    use crate::Priority;
    use crate::message::ENTRIES_LEFT_OUT;

    const UNIT: FieldName = FieldName::new("UNIT");

    /// The fields of a native datagram, read back as journald reads them.
    fn fields(datagram: &[u8]) -> Vec<(String, Vec<u8>)> {
        let mut fields = Vec::new();
        let mut rest = datagram;
        while !rest.is_empty() {
            let end = rest
                .iter()
                .position(|byte| *byte == b'\n')
                .unwrap_or_else(|| panic!("a field ends with a newline"));
            let head = &rest[..end];
            if let Some(equals) = head.iter().position(|byte| *byte == b'=') {
                fields.push((
                    String::from_utf8_lossy(&head[..equals]).into_owned(),
                    head[equals + 1..].to_vec(),
                ));
                rest = &rest[end + 1..];
            } else {
                let length = u64::from_le_bytes(
                    rest[end + 1..end + 9]
                        .try_into()
                        .unwrap_or_else(|_| panic!("eight bytes of length")),
                );
                let length = usize::try_from(length).unwrap_or_else(|_| panic!("a length"));
                let value = rest[end + 9..end + 9 + length].to_vec();
                assert_eq!(rest[end + 9 + length], b'\n');
                fields.push((String::from_utf8_lossy(head).into_owned(), value));
                rest = &rest[end + 10 + length..];
            }
        }
        fields
    }

    fn value<'a>(fields: &'a [(String, Vec<u8>)], name: &str) -> Option<&'a [u8]> {
        fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.as_slice())
    }

    #[test]
    fn an_entry_is_said_with_its_priority_identifier_place_and_message() {
        let entry = Entry::new(Priority::Warning, "the disk is full");
        let line = line!() - 1;
        let fields = fields(&entry.native("atomos-test"));
        assert_eq!(value(&fields, "PRIORITY"), Some(&b"4"[..]));
        assert_eq!(
            value(&fields, "SYSLOG_IDENTIFIER"),
            Some(&b"atomos-test"[..])
        );
        assert_eq!(value(&fields, "MESSAGE"), Some(&b"the disk is full"[..]));
        assert_eq!(value(&fields, "CODE_FILE"), Some(file!().as_bytes()));
        assert_eq!(
            value(&fields, "CODE_LINE"),
            Some(line.to_string().as_bytes())
        );
        assert_eq!(value(&fields, "MESSAGE_ID"), None);
        let unnamed = super::tests::fields(&entry.native(""));
        assert_eq!(value(&unnamed, "SYSLOG_IDENTIFIER"), None);
    }

    #[test]
    fn an_identified_entry_carries_its_message_id_and_its_own_fields() {
        let own = [(UNIT, "a.service")];
        let entry = Entry::new(Priority::Error, "two\nlines")
            .of(&ENTRIES_LEFT_OUT)
            .with(&own);
        let fields = fields(&entry.native("atomos-test"));
        assert_eq!(
            value(&fields, "MESSAGE_ID"),
            Some(ENTRIES_LEFT_OUT.id().as_bytes())
        );
        assert_eq!(value(&fields, "UNIT"), Some(&b"a.service"[..]));
        // A value with a newline is said by its length, as it is.
        assert_eq!(value(&fields, "MESSAGE"), Some(&b"two\nlines"[..]));
    }

    /// The fields a test keeps of an entry are the datagram's, name for name
    /// and value for value, in its order (oracle: the datagram read back as
    /// journald reads it): one with an identity and a field of its own, and
    /// one with neither, the program's name in front of both.
    #[test]
    fn the_fields_of_an_entry_are_those_its_datagram_says_after_the_program_s_name() {
        let own = [(UNIT, "a.service")];
        let identified = Entry::new(Priority::Error, "two\nlines")
            .of(&ENTRIES_LEFT_OUT)
            .with(&own);
        let plain = Entry::new(Priority::Info, "one line");
        for entry in [identified, plain] {
            let listed: Vec<(String, Vec<u8>)> = entry
                .journal_fields()
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value.as_bytes().to_vec()))
                .collect();
            let said = fields(&entry.native("atomos-test"));
            assert_eq!(
                said[0],
                ("SYSLOG_IDENTIFIER".to_owned(), b"atomos-test".to_vec())
            );
            assert_eq!(said[1..], listed[..]);
        }
        let names: Vec<&str> = identified
            .journal_fields()
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert_eq!(
            names,
            [
                "PRIORITY",
                "MESSAGE_ID",
                "CODE_FILE",
                "CODE_LINE",
                "UNIT",
                "MESSAGE"
            ]
        );
    }

    /// A line said later is said from the place that made it, not from the
    /// place that says it (oracle: `line!()` at each; decision 0256 §3,
    /// amended 2026-12-28), with its priority and text.
    #[test]
    fn a_deferred_line_is_said_from_the_place_that_made_it() {
        let made = Deferred::new(Priority::Warning, "the peer is away");
        let line = line!() - 1;
        let entry = made.entry();
        assert_eq!(entry.location.line(), line);
        assert_eq!(entry.location.file(), file!());
        assert_eq!(entry.priority, Priority::Warning);
        assert_eq!(entry.message, "the peer is away");
        assert_eq!(
            (entry.identity, entry.fields.len(), entry.audit),
            (None, 0, false)
        );
        assert_eq!(made.parts(), (Priority::Warning, "the peer is away"));
        // The same text from another line is another line's.
        assert_ne!(made, Deferred::new(Priority::Warning, "the peer is away"));
    }

    #[test]
    fn as_text_each_line_has_its_priority_and_the_first_names_the_message() {
        assert_eq!(
            Entry::new(Priority::Error, "the device\ncould not be opened").text(),
            "<3>the device\n<3>could not be opened\n"
        );
        assert_eq!(
            Entry::new(Priority::Warning, "3 left out\nsince")
                .of(&ENTRIES_LEFT_OUT)
                .text(),
            "<4>[entries-left-out] 3 left out\n<4>since\n"
        );
        assert_eq!(Entry::new(Priority::Info, "").text(), "");
    }

    #[test]
    fn a_value_longer_than_journald_takes_is_cut_on_a_character_and_says_so() {
        let long = "\u{e9}".repeat(LONGEST_VALUE);
        let said = cut(&long);
        assert!(said.len() <= LONGEST_VALUE);
        assert!(said.ends_with(&format!(" [cut: {} bytes in all]", long.len())));
        assert_eq!(cut("short"), "short");
        // A cut that falls inside a character moves back to its start.
        let odd = format!("a{}", "\u{e9}".repeat(LONGEST_VALUE / 2));
        let said = cut(&odd);
        assert!(said.len() < LONGEST_VALUE);
        assert!(said.ends_with(&format!("\u{e9} [cut: {} bytes in all]", odd.len())));
        let fields = fields(&Entry::new(Priority::Info, &long).native("x"));
        assert!(value(&fields, "MESSAGE").is_some_and(|value| value.len() <= LONGEST_VALUE));
    }

    /// A field of the program's own is data and goes whole, however long
    /// (boundary: one byte past the message's limit); the message beside it
    /// is cut (oracle: the datagram read back as journald reads it).
    #[test]
    fn a_field_of_the_program_s_own_goes_whole_where_the_message_is_cut() {
        let record = "r".repeat(LONGEST_VALUE + 1);
        let own = [(UNIT, record.as_str())];
        let message = "m".repeat(LONGEST_VALUE + 1);
        let fields = fields(&Entry::new(Priority::Info, &message).with(&own).native("x"));
        assert_eq!(value(&fields, "UNIT"), Some(record.as_bytes()));
        assert!(value(&fields, "MESSAGE").is_some_and(|value| value.len() <= LONGEST_VALUE));
    }

    #[test]
    fn only_a_name_a_client_may_write_is_a_field_s_name() {
        assert!(is_field_name(b"UNIT"));
        assert!(is_field_name(b"A_1"));
        for name in [&b""[..], b"_PID", b"1A", b"unit", b"A-B", &[b'A'; 65]] {
            assert!(!is_field_name(name), "{}", String::from_utf8_lossy(name));
        }
        assert_eq!(UNIT.word(), "UNIT");
        // Made at run time, a name that is one is taken as it is.
        let made = FieldName::new(String::from("ATOMOS_MADE").leak());
        assert_eq!(made.word(), "ATOMOS_MADE");
    }

    /// A name derived for a thing of the run (equivalence classes of the
    /// thing's characters, and the boundary of 64 bytes): the oracle is
    /// `systemd.journal-fields(7)`'s rule for a client's name.
    #[test]
    fn a_name_derived_for_a_thing_of_the_run_is_a_field_s_name() {
        const MEASURE: FieldName = FieldName::new("ATOMOS_MEASURE_");
        assert_eq!(
            FieldName::derived(&MEASURE, "resume-p95").word(),
            "ATOMOS_MEASURE_RESUME_P95"
        );
        assert_eq!(
            FieldName::derived(&MEASURE, "hardware sleep \u{e9}").word(),
            "ATOMOS_MEASURE_HARDWARE_SLEEP__"
        );
        let long = FieldName::derived(&MEASURE, &"x".repeat(80));
        assert_eq!(long.word().len(), 64);
        assert!(is_field_name(long.word().as_bytes()));
        assert_eq!(FieldName::derived(&MEASURE, "").word(), MEASURE.word());
    }

    #[test]
    #[should_panic(expected = "a journal field's name")]
    fn a_name_made_at_run_time_that_is_none_is_the_program_s_mistake() {
        let name = String::from("lower");
        let _ = FieldName::new(name.leak());
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_message_and_field_reads_back_as_it_was_said(
            message in "\\PC*(\n\\PC*){0,3}",
            own in "[^\u{0}]{0,40}",
        ) {
            let own_fields = [(UNIT, own.as_str())];
            let entry = Entry::new(Priority::Notice, &message).with(&own_fields);
            let fields = fields(&entry.native("atomos-test"));
            proptest::prop_assert_eq!(value(&fields, "MESSAGE"), Some(message.as_bytes()));
            proptest::prop_assert_eq!(value(&fields, "UNIT"), Some(own.as_bytes()));
        }
    }

    /// The module's text of the compile-fail example, and the twin's text,
    /// each line without its comment marks and its indentation, the
    /// example's paths as this crate names them.
    fn texts() -> (String, String) {
        let source = include_str!("entry.rs");
        let example: Vec<&str> = source
            .lines()
            .skip_while(|line| *line != "//! ```compile_fail")
            .skip(1)
            .take_while(|line| *line != "//! ```")
            .map(|line| line.strip_prefix("//!").unwrap_or(line).trim_start())
            .collect();
        let twin: Vec<&str> = source
            .lines()
            .skip_while(|line| line.trim() != "// twin: begin")
            .skip(1)
            .take_while(|line| line.trim() != "// twin: end")
            .map(str::trim_start)
            .collect();
        (
            example.join("\n").replace("atomos_journal::", "crate::"),
            twin.join("\n"),
        )
    }

    /// Technique: syntax -- the refused example against its twin. Oracle:
    /// the review of journalrecording, finding 4: the example the compiler
    /// refuses outside this crate is the text that compiles inside it, the
    /// list's privacy the one difference, so that it fails for that and
    /// never for a slip of its own; the twin's list is the datagram's.
    #[test]
    fn the_list_of_fields_refused_outside_is_the_twin_that_compiles_within() {
        // twin: begin
        let entry = crate::entry::Entry::new(crate::Priority::Info, "said");
        let fields = entry.journal_fields();
        // twin: end
        let (example, twin) = texts();
        assert_eq!(example, twin);
        assert_eq!(twin.lines().count(), 2);
        let names: Vec<&str> = fields.iter().map(|(name, _)| *name).collect();
        assert_eq!(names, ["PRIORITY", "CODE_FILE", "CODE_LINE", "MESSAGE"]);
    }
}
