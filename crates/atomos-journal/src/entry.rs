// SPDX-License-Identifier: Apache-2.0

//! One entry of the journal, as a program of atomos says it: its
//! [`Priority`], its message, the catalogue's entry
//! ([`atomos_catalogue::Entry`]) it is an instance of where it is one, fields
//! of its own, and the place in the source that said it -- the fields `systemd.journal-fields(7)` names, written as
//! journald's native protocol takes them, or as a line of text where no
//! journal listens.
//!
//! The place is the caller's, by `#[track_caller]`: [`Entry::new`] takes it
//! from whoever called it, and a program's `say` that is itself
//! `#[track_caller]` hands its own caller's on, so that `CODE_FILE` and
//! `CODE_LINE` name the line that said it, not the function every line goes
//! through. An entry a library the program links said through its own
//! logging -- GLib's -- is placed where the library says it
//! was said ([`Entry::library`]), not at the program's line that hands it
//! on.
//!
//! The list of fields an entry is said with is the datagram's alone
//! ([`Entry::native`]): a test reads what a program said from a
//! [`Recording`](crate::Recording), never from a list of fields of its own
//! making, so that the list is out of reach:
//!
//! ```compile_fail
//! let said = &atomos_journal::message::journal::ENTRIES_LEFT_OUT;
//! let entry = atomos_journal::entry::Entry::new(atomos_journal::Priority::Info, said, "said");
//! let fields = entry.journal_fields();
//! ```
//!
//! The same text compiles within this crate -- its tests hold the two
//! texts equal -- so the block above fails for the list's privacy and
//! nothing else.
//!
//! `MESSAGE_ID` is written from the catalogue's entry alone, its
//! [`message_id`](atomos_catalogue::Entry::message_id): it is no name a
//! field of a program's own may have. Made in a `const`, it fails the build,
//! as a name beginning with `_` does:
//!
//! ```compile_fail
//! const ID: atomos_journal::entry::FieldName = atomos_journal::entry::FieldName::new("MESSAGE_ID");
//! ```
//!
//! while its twin, a name a program may write, compiles:
//!
//! ```
//! const ID: atomos_journal::entry::FieldName = atomos_journal::entry::FieldName::new("MESSAGE_IDS");
//! ```
//!
//! and a name made at run time from a prefix and a thing of the run
//! ([`FieldName::derived`]) that comes out as `MESSAGE_ID` is never written
//! ([`Entry::native`]).

use std::borrow::Cow;
use std::fmt::Write as _;
use std::panic::Location;

use crate::Priority;
use crate::field::{self, Field};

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
/// at most 64 bytes (`systemd.journal-fields(7)`), and never `MESSAGE_ID`,
/// which the catalogue's entry alone gives ([`Entry::new`]). Made in a `const`, a name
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
            "a journal field's name is upper-case letters, digits and `_`, at most 64, not starting with `_` or a digit, and not MESSAGE_ID"
        );
        Self(Cow::Borrowed(name))
    }

    /// `name` as a field's name, where it is one: a name a library the
    /// program links gave its own field at run time, which the program
    /// hands on as it is or not at all.
    #[must_use]
    pub fn checked(name: &str) -> Option<Self> {
        is_field_name(name.as_bytes()).then(|| Self(Cow::Owned(name.to_owned())))
    }

    /// The field `prefix` names for `thing`, a name of the program's run:
    /// `prefix` and `thing`, its ASCII letters and digits upper-cased and
    /// every other character `_`, cut at 64 bytes -- `ATOMOS_MEASURE_` and
    /// `resume-p95` make `ATOMOS_MEASURE_RESUME_P95`. A name, whatever
    /// `thing` holds: `prefix` is one, and nothing it gains can unmake it --
    /// but where it comes out as `MESSAGE_ID`, a field the entry never
    /// writes ([`Entry::native`]): that is the catalogue's alone.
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

/// The field the catalogue's entry is named by, which no field of an
/// entry's own may be (`systemd.journal-fields(7)`): written from
/// [`atomos_catalogue::Entry::message_id`] alone.
const MESSAGE_ID: &str = "MESSAGE_ID";

/// Whether `name` is a field's name a program may write: a client's, and
/// not [`MESSAGE_ID`].
const fn is_field_name(name: &[u8]) -> bool {
    if name.is_empty() || name.len() > 64 || name[0] == b'_' || name[0].is_ascii_digit() {
        return false;
    }
    if is_message_id(name) {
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

/// Whether `name` is [`MESSAGE_ID`], compared byte for byte as a `const`
/// can.
const fn is_message_id(name: &[u8]) -> bool {
    let reserved = MESSAGE_ID.as_bytes();
    if name.len() != reserved.len() {
        return false;
    }
    let mut at = 0;
    while at < name.len() {
        if name[at] != reserved[at] {
            return false;
        }
        at += 1;
    }
    true
}

/// Where in the source an entry was said: `CODE_FILE`, `CODE_LINE` and,
/// for a library's, `CODE_FUNC` (`systemd.journal-fields(7)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place<'a> {
    /// A line of the program's own source, taken by `#[track_caller]`.
    Source(&'static Location<'static>),
    /// A line of a library the program links ([`Entry::library`]).
    Library(LibraryPlace<'a>),
}

/// A line of a library the program links, as the library's own logging
/// names it -- GLib's `CODE_FILE`, `CODE_LINE` and `CODE_FUNC` -- each part
/// where the library gave it: GLib's older interface gives none, which is
/// the default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LibraryPlace<'a> {
    /// Its file, as the library's build named it.
    pub file: Option<&'a str>,
    /// Its line.
    pub line: Option<u32>,
    /// Its function.
    pub function: Option<&'a str>,
}

impl Place<'_> {
    /// `CODE_FILE`, where the place has one.
    #[must_use]
    pub fn file(&self) -> Option<&str> {
        match self {
            Self::Source(location) => Some(location.file()),
            Self::Library(place) => place.file,
        }
    }

    /// `CODE_LINE`, where the place has one.
    #[must_use]
    pub fn line(&self) -> Option<u32> {
        match self {
            Self::Source(location) => Some(location.line()),
            Self::Library(place) => place.line,
        }
    }

    /// `CODE_FUNC`: a library's function, where it named it. A line of the
    /// program's own has none, as `#[track_caller]` gives none.
    #[must_use]
    pub fn function(&self) -> Option<&str> {
        match self {
            Self::Source(_) => None,
            Self::Library(place) => place.function,
        }
    }
}

/// The place as a person reads it: `file:line`, or as much of it as there
/// is.
impl std::fmt::Display for Place<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match (self.file(), self.line(), self.function()) {
            (Some(file), Some(line), _) => write!(formatter, "{file}:{line}"),
            (Some(file), None, _) => write!(formatter, "{file}"),
            (None, _, Some(function)) => write!(formatter, "{function}"),
            (None, _, None) => write!(formatter, "a place its library did not name"),
        }
    }
}

/// One entry, as a program says it.
#[derive(Debug, Clone, Copy)]
pub struct Entry<'a> {
    /// How much it matters.
    pub priority: Priority,
    /// What it says, for a person: `MESSAGE`.
    pub message: &'a str,
    /// The catalogue's entry it is an instance of, whose identifier is its
    /// `MESSAGE_ID`.
    pub identity: Option<&'static atomos_catalogue::Entry>,
    /// Fields of its own, each a name, its value and its class.
    pub fields: &'a [Field],
    /// The line of the source that said it: `CODE_FILE`, `CODE_LINE` and
    /// a library's `CODE_FUNC`.
    pub place: Place<'a>,
    /// Whether it is an audit record: an act of security the program
    /// performed -- a secret or a credential handed out or kept -- which is
    /// said whole however many there are, never left out for its number
    /// ([`crate::limit`]): a client that asks often must not hide what it
    /// was given.
    pub audit: bool,
}

impl<'a> Entry<'a> {
    /// `text`, an instance of the catalogue's `identity`, at `priority`,
    /// said where this is called from: how every program says an entry
    /// (CONTRIBUTING §5d rule 27).
    #[must_use]
    #[track_caller]
    pub fn new(
        priority: Priority,
        identity: &'static atomos_catalogue::Entry,
        text: &'a str,
    ) -> Self {
        Self {
            priority,
            message: text,
            identity: Some(identity),
            fields: &[],
            place: Place::Source(Location::caller()),
            audit: false,
        }
    }

    /// An entry a library the program links said through its own logging,
    /// GLib's: `text` as the library gave it, said at `place`, the
    /// library's line. A library's text is its own, never an instance of
    /// the catalogue's, and its place no line of the program's: by its
    /// place's type such an entry is made here alone, apart from the
    /// program's own entries.
    #[must_use]
    pub const fn library(priority: Priority, text: &'a str, place: LibraryPlace<'a>) -> Self {
        Self {
            priority,
            message: text,
            identity: None,
            fields: &[],
            place: Place::Library(place),
            audit: false,
        }
    }

    /// `text` at `priority`, an instance of no message of the catalogue,
    /// said where this is called from: the form of a program not yet
    /// converted to the catalogue, which Clippy refuses everywhere but in
    /// the files `ci/journal-unidentified.tsv` lists as its debts -- a list
    /// that only shrinks, until every program says messages (roadmap M7.70).
    #[must_use]
    #[track_caller]
    pub fn unidentified(priority: Priority, text: &'a str) -> Self {
        Self {
            priority,
            message: text,
            identity: None,
            fields: &[],
            place: Place::Source(Location::caller()),
            audit: false,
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
    pub fn with(self, fields: &'a [Field]) -> Self {
        Self { fields, ..self }
    }

    /// Every field the entry is said with, in the order it is said, each
    /// name and its value as the journal holds them
    /// (`systemd.journal-fields(7)`): `PRIORITY`, `MESSAGE_ID` where the
    /// entry is an instance of the catalogue's entry and that has one -- its
    /// one source, a foreign entry's too, which a breaker that imitates
    /// systemd says so --, `CODE_FILE`, `CODE_LINE` and a library's `CODE_FUNC`
    /// where its [`Place`] names them, the entry's own fields but one a
    /// derived name made `MESSAGE_ID`, where one of them is personal
    /// [`field::PERSONAL_FIELDS`] naming those that are, and `MESSAGE`, cut
    /// at [`LONGEST_VALUE`]. Not `SYSLOG_IDENTIFIER`, which is the program's,
    /// not the entry's: the one list [`Entry::native`] writes.
    #[must_use]
    fn journal_fields(&self) -> Vec<(&str, Cow<'_, str>)> {
        let mut fields = Vec::with_capacity(self.fields.len() + 7);
        fields.push(("PRIORITY", Cow::Owned(self.priority.level().to_string())));
        if let Some(id) = self.identity.and_then(|entry| entry.message_id) {
            fields.push((MESSAGE_ID, Cow::Owned(id.to_string())));
        }
        if let Some(file) = self.place.file() {
            fields.push(("CODE_FILE", Cow::Borrowed(file)));
        }
        if let Some(line) = self.place.line() {
            fields.push(("CODE_LINE", Cow::Owned(line.to_string())));
        }
        if let Some(function) = self.place.function() {
            fields.push(("CODE_FUNC", Cow::Borrowed(function)));
        }
        for own in self.fields {
            if !is_message_id(own.name().word().as_bytes()) {
                fields.push((own.name().word(), Cow::Borrowed(own.value())));
            }
        }
        if let Some(personal) = field::personal(self.fields) {
            fields.push((field::PERSONAL_FIELDS, Cow::Owned(personal)));
        }
        fields.push(("MESSAGE", cut(self.message)));
        fields
    }

    /// The entry as said at `location`: for an entry made where it was
    /// said but sent later, which keeps the line that said it.
    #[must_use]
    pub fn at(self, location: &'static Location<'static>) -> Self {
        Self {
            place: Place::Source(location),
            ..self
        }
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

    /// [`Entry::native`] held to `room` bytes, the longest datagram the
    /// socket it is written on takes: where the whole entry is longer, its
    /// message is cut as [`LONGEST_VALUE`] cuts one -- on a character, the
    /// note of how long it was at its end -- to what its other fields
    /// leave, at most a length's eight bytes short of `room` where the
    /// message held a newline the cut took. None where its other fields
    /// leave no room for the note: a field of the program's own goes whole
    /// or not at all. For a socket a program cannot fall back from to a
    /// memory file, as systemd's own client does with an entry longer than
    /// the socket takes: the entry is said cut, by its own word, not lost.
    #[must_use]
    pub fn native_within(&self, identifier: &str, room: usize) -> Option<Vec<u8>> {
        let whole = self.native(identifier);
        if whole.len() <= room {
            return Some(whole);
        }
        let mut datagram = Vec::with_capacity(room);
        if !identifier.is_empty() {
            field(&mut datagram, "SYSLOG_IDENTIFIER", identifier);
        }
        let mut fields = self.journal_fields();
        // The message, said last, is framed below as it is cut.
        fields.pop();
        for (name, value) in fields {
            field(&mut datagram, name, &value);
        }
        // `MESSAGE=`, the value and its newline; where the value holds a
        // newline, `MESSAGE`, a newline and its length's eight bytes.
        let framing = if self.message.contains('\n') { 17 } else { 9 };
        let left = room.checked_sub(datagram.len() + framing)?;
        let message = cut_to(self.message, left.min(LONGEST_VALUE));
        if message.len() > left {
            return None;
        }
        field(&mut datagram, "MESSAGE", &message);
        Some(datagram)
    }

    /// The entry as text on a stream the journal reads, or a person: each
    /// line of its message a line of its own, the priority before it as
    /// `sd-daemon(3)` names it, `<4>`, which journald takes as the line's
    /// level -- written here alone, so that no program writes a priority's
    /// digits of its own.
    /// A stream carries no other field; the catalogue's message is named
    /// by its name in brackets after the first line's priority, so that a
    /// person reading a terminal sees which entry it is.
    #[must_use]
    pub fn text(&self) -> String {
        let level = self.priority.level();
        let mut text = String::with_capacity(self.message.len() + 8);
        for (at, part) in cut(self.message).lines().enumerate() {
            let _ = match self.identity {
                Some(entry) if at == 0 => {
                    writeln!(text, "<{level}>[{}] {part}", entry.id)
                }
                _ => writeln!(text, "<{level}>{part}"),
            };
        }
        text
    }

    /// `text` at `priority` as one record of the kernel's log, as a
    /// program that runs before journald -- `atomos-init`, a generator --
    /// writes it to `/dev/kmsg` (decision 0256 §1): the priority as `<N>`
    /// and the text, cut as a message is at [`LONGEST_VALUE`], to be
    /// written by one `write(2)`, which the kernel takes as one record (the
    /// kernel's `Documentation/ABI/testing/dev-kmsg`). The one form of such
    /// a record. It carries no catalogue's identity and no field of its
    /// own, which the kernel's log has no place for: a record, never an
    /// entry said to the journal.
    #[must_use]
    pub fn kernel_record(priority: Priority, text: &str) -> String {
        format!("<{}>{}", priority.level(), cut(text))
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
    cut_to(value, LONGEST_VALUE)
}

/// A message, or where it is longer than `longest` bytes, as much of it as
/// fits on a character's boundary with a note of how long it was -- the
/// note alone where `longest` leaves no room beside it, which is then
/// longer than `longest`.
fn cut_to(value: &str, longest: usize) -> Cow<'_, str> {
    if value.len() <= longest {
        return Cow::Borrowed(value);
    }
    let note = format!(" [cut: {} bytes in all]", value.len());
    let end = value.floor_char_boundary(longest.saturating_sub(note.len()));
    Cow::Owned(format!("{}{note}", &value[..end]))
}

#[cfg(test)]
mod tests {
    use super::{Entry, FieldName, LONGEST_VALUE, LibraryPlace, Place, cut, is_field_name};
    use crate::Priority;
    use crate::field::{Field, PERSONAL_FIELDS, Personal, Technical};
    use crate::message::journal::ENTRIES_LEFT_OUT;

    const UNIT: FieldName = FieldName::new("UNIT");

    /// The fields of a native datagram, read back as journald reads them:
    /// one entry, whole, framed as the export format frames an entry's
    /// fields, by the crate's one reader of it.
    fn fields(datagram: &[u8]) -> Vec<(String, Vec<u8>)> {
        let read = atomos_journal_export::native::read(datagram);
        let entry = read.unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        entry
            .fields
            .into_iter()
            .map(|field| {
                (
                    String::from_utf8_lossy(&field.name).into_owned(),
                    field.value,
                )
            })
            .collect()
    }

    fn value<'a>(fields: &'a [(String, Vec<u8>)], name: &str) -> Option<&'a [u8]> {
        fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.as_slice())
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "an entry of no message carries no MESSAGE_ID: the debt form's own test (ci/journal-unidentified.tsv)"
    )]
    fn an_entry_is_said_with_its_priority_identifier_place_and_message() {
        let entry = Entry::unidentified(Priority::Warning, "the disk is full");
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

    /// A library's entry is said at the library's place, each part where
    /// the library named it (partition: every part, none, a file alone, a
    /// function alone), with the library's text and no catalogue's message;
    /// the program's own line has no function (oracle:
    /// `systemd.journal-fields(7)`'s `CODE_FILE`, `CODE_LINE`, `CODE_FUNC`).
    #[test]
    fn a_library_s_entry_is_said_at_the_place_the_library_names() {
        let whole = LibraryPlace {
            file: Some("../gtk/gtkwidget.c"),
            line: Some(4021),
            function: Some("gtk_widget_measure"),
        };
        let entry = Entry::library(Priority::Warning, "Trying to measure", whole);
        assert_eq!(entry.place, Place::Library(whole));
        assert_eq!(entry.identity, None);
        let said = fields(&entry.native("atomos-test"));
        assert_eq!(value(&said, "PRIORITY"), Some(&b"4"[..]));
        assert_eq!(value(&said, "MESSAGE"), Some(&b"Trying to measure"[..]));
        assert_eq!(value(&said, "CODE_FILE"), Some(&b"../gtk/gtkwidget.c"[..]));
        assert_eq!(value(&said, "CODE_LINE"), Some(&b"4021"[..]));
        assert_eq!(value(&said, "CODE_FUNC"), Some(&b"gtk_widget_measure"[..]));
        assert_eq!(Place::Library(whole).to_string(), "../gtk/gtkwidget.c:4021");
        let none = LibraryPlace::default();
        let said = fields(&Entry::library(Priority::Warning, "t", none).native("atomos-test"));
        for name in ["CODE_FILE", "CODE_LINE", "CODE_FUNC"] {
            assert_eq!(value(&said, name), None, "{name}");
        }
        assert_eq!(
            Place::Library(none).to_string(),
            "a place its library did not name"
        );
        let file = LibraryPlace {
            file: Some("gmain.c"),
            ..LibraryPlace::default()
        };
        assert_eq!(Place::Library(file).to_string(), "gmain.c");
        let function = LibraryPlace {
            line: Some(7),
            function: Some("g_main_loop_run"),
            ..LibraryPlace::default()
        };
        assert_eq!(Place::Library(function).to_string(), "g_main_loop_run");
        let own = Entry::new(Priority::Info, &ENTRIES_LEFT_OUT, "ours");
        assert_eq!(own.place.function(), None);
        assert_eq!(value(&fields(&own.native("x")), "CODE_FUNC"), None);
    }

    /// A name a library gives its field at run time is handed on where it
    /// is a name a client may write (partition: one, and one with a
    /// character the journal refuses).
    #[test]
    fn a_library_s_field_name_is_taken_where_the_journal_takes_it() {
        assert_eq!(
            FieldName::checked("GLIB_DOMAIN").map(|name| name.word().to_owned()),
            Some(String::from("GLIB_DOMAIN"))
        );
        assert_eq!(FieldName::checked("glib-domain"), None);
        assert_eq!(FieldName::checked("_PID"), None);
    }

    #[test]
    fn an_identified_entry_carries_its_message_id_and_its_own_fields() {
        let own = [Field::new(UNIT, &Technical("a.service"))];
        let entry = Entry::new(Priority::Error, &ENTRIES_LEFT_OUT, "two\nlines").with(&own);
        let fields = fields(&entry.native("atomos-test"));
        assert_eq!(
            value(&fields, "MESSAGE_ID"),
            ENTRIES_LEFT_OUT
                .message_id
                .map(|id| id.to_string().into_bytes())
                .as_deref()
        );
        assert_eq!(value(&fields, "UNIT"), Some(&b"a.service"[..]));
        // A value with a newline is said by its length, as it is.
        assert_eq!(value(&fields, "MESSAGE"), Some(&b"two\nlines"[..]));
        assert_eq!(
            entry.identity.map(|catalogued| catalogued.id),
            Some(ENTRIES_LEFT_OUT.id)
        );
    }

    /// An entry made where it was said and sent later keeps the line that
    /// said it.
    #[test]
    fn an_entry_sent_later_keeps_the_line_that_said_it() {
        let said = std::panic::Location::caller();
        let entry = Entry::new(Priority::Info, &ENTRIES_LEFT_OUT, "later").at(said);
        let fields = fields(&entry.native("atomos-test"));
        assert_eq!(
            value(&fields, "CODE_LINE"),
            Some(said.line().to_string().as_bytes())
        );
        assert_eq!(value(&fields, "CODE_FILE"), Some(said.file().as_bytes()));
    }

    /// The fields a test keeps of an entry are the datagram's, name for name
    /// and value for value, in its order (oracle: the datagram read back as
    /// journald reads it): one with an identity and a field of its own, and
    /// one with neither, the program's name in front of both.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "an entry of no message, as a program not yet converted says one (ci/journal-unidentified.tsv)"
    )]
    fn the_fields_of_an_entry_are_those_its_datagram_says_after_the_program_s_name() {
        let own = [Field::new(UNIT, &Technical("a.service"))];
        let identified = Entry::new(Priority::Error, &ENTRIES_LEFT_OUT, "two\nlines").with(&own);
        let plain = Entry::unidentified(Priority::Info, "one line");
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

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "an entry of no message, as text: the debt form's own test (ci/journal-unidentified.tsv)"
    )]
    fn as_text_each_line_has_its_priority_and_the_first_names_the_message() {
        assert_eq!(
            Entry::unidentified(Priority::Error, "the device\ncould not be opened").text(),
            "<3>the device\n<3>could not be opened\n"
        );
        assert_eq!(
            Entry::new(Priority::Warning, &ENTRIES_LEFT_OUT, "3 left out\nsince").text(),
            "<4>[entries-left-out] 3 left out\n<4>since\n"
        );
        assert_eq!(Entry::new(Priority::Info, &ENTRIES_LEFT_OUT, "").text(), "");
        // Every priority is written as the digit sd-daemon(3) names it.
        for priority in Priority::ALL {
            assert_eq!(
                Entry::unidentified(priority, "x").text(),
                format!("<{}>x\n", priority.level())
            );
        }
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
        let fields = fields(&Entry::new(Priority::Info, &ENTRIES_LEFT_OUT, &long).native("x"));
        assert!(value(&fields, "MESSAGE").is_some_and(|value| value.len() <= LONGEST_VALUE));
    }

    /// Verifies: REQ-OBSERVE-393. Technique: boundary. Oracle: the datagram
    /// read back as journald reads it.
    /// An entry as long as the room goes whole, the same as its datagram;
    /// one byte shorter a room, its message is cut on a character to just
    /// the room, its note at its end and its own field whole -- with a
    /// newline in the message, its length's framing counted --; where its
    /// own field leaves no room for the note, there is no datagram.
    #[test]
    fn an_entry_held_to_a_socket_s_room_is_cut_by_its_message_alone() {
        let own = [Field::new(
            UNIT,
            &Technical("atomos-intrusion-detection.service"),
        )];
        for message in ["m".repeat(300), format!("a\n{}", "\u{e9}".repeat(150))] {
            let entry = Entry::new(Priority::Warning, &ENTRIES_LEFT_OUT, &message).with(&own);
            let whole = entry.native("x");
            let room = whole.len();
            assert_eq!(entry.native_within("x", room).as_ref(), Some(&whole));
            let held = entry
                .native_within("x", room - 1)
                .expect("held to the room");
            // Short of the room by less than the character the cut fell in.
            assert!(
                held.len() < room && room - 1 - held.len() < 4,
                "{} of {room}: {message:?}",
                held.len()
            );
            let fields = fields(&held);
            assert_eq!(
                value(&fields, "UNIT"),
                Some("atomos-intrusion-detection.service".as_bytes())
            );
            let said = value(&fields, "MESSAGE").expect("its message");
            let note = format!(" [cut: {} bytes in all]", message.len());
            let kept = said.strip_suffix(note.as_bytes()).expect("its note");
            assert!(message.as_bytes().starts_with(kept), "{message:?}");
            assert!(std::str::from_utf8(kept).is_ok());
        }
        let long = "r".repeat(200);
        let own = [Field::new(UNIT, &Technical(long.as_str()))];
        let entry = Entry::new(Priority::Info, &ENTRIES_LEFT_OUT, "a finding").with(&own);
        assert_eq!(entry.native_within("x", 150), None);
        // Room for the framing, not for the note.
        let head = Entry::new(Priority::Info, &ENTRIES_LEFT_OUT, "")
            .with(&own)
            .native("x")
            .len();
        assert_eq!(entry.native_within("x", head + 5), None);
    }

    /// A field of the program's own is data and goes whole, however long
    /// (boundary: one byte past the message's limit); the message beside it
    /// is cut (oracle: the datagram read back as journald reads it).
    #[test]
    fn a_field_of_the_program_s_own_goes_whole_where_the_message_is_cut() {
        let record = "r".repeat(LONGEST_VALUE + 1);
        let own = [Field::new(UNIT, &Technical(&record))];
        let message = "m".repeat(LONGEST_VALUE + 1);
        let fields = fields(
            &Entry::new(Priority::Info, &ENTRIES_LEFT_OUT, &message)
                .with(&own)
                .native("x"),
        );
        assert_eq!(value(&fields, "UNIT"), Some(record.as_bytes()));
        assert!(value(&fields, "MESSAGE").is_some_and(|value| value.len() <= LONGEST_VALUE));
    }

    /// An entry with personal fields names them in one field after its
    /// own, and one with none says no such field (partition: technical
    /// alone, personal among technical; oracle: the datagram read back).
    #[test]
    fn an_entry_names_its_personal_fields_after_its_own() {
        const PEER: FieldName = FieldName::new("ATOMOS_PEER");
        let technical = [Field::new(UNIT, &3_u32)];
        let fields_of = |own: &[Field]| {
            fields(
                &Entry::new(Priority::Info, &ENTRIES_LEFT_OUT, "m")
                    .with(own)
                    .native("x"),
            )
        };
        assert_eq!(value(&fields_of(&technical), PERSONAL_FIELDS), None);
        let mixed = [
            Field::new(UNIT, &3_u32),
            Field::new(PEER, &Personal("192.0.2.1")),
        ];
        let said = fields_of(&mixed);
        let names: Vec<&str> = said.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            [
                "SYSLOG_IDENTIFIER",
                "PRIORITY",
                "MESSAGE_ID",
                "CODE_FILE",
                "CODE_LINE",
                "UNIT",
                "ATOMOS_PEER",
                PERSONAL_FIELDS,
                "MESSAGE"
            ]
        );
        assert_eq!(value(&said, PERSONAL_FIELDS), Some(&b"ATOMOS_PEER"[..]));
    }

    /// Specification: the kernel's `dev-kmsg` ABI
    /// (Documentation/ABI/testing/dev-kmsg): a record written is its level
    /// as `<N>`, then its text, whole on one write, cut as a message is.
    #[test]
    fn a_record_of_the_kernel_s_log_begins_with_its_level() {
        assert_eq!(
            Entry::kernel_record(Priority::Warning, "atomos-init: slow"),
            "<4>atomos-init: slow"
        );
        assert_eq!(
            Entry::kernel_record(Priority::Notice, "the machine's ID was made"),
            "<5>the machine's ID was made"
        );
        assert_eq!(Entry::kernel_record(Priority::Emergency, ""), "<0>");
        assert_eq!(Entry::kernel_record(Priority::Critical, ""), "<2>");
        let long = "k".repeat(LONGEST_VALUE + 1);
        assert!(Entry::kernel_record(Priority::Info, &long).len() <= LONGEST_VALUE + 3);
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

    /// Requirement: `MESSAGE_ID` comes from the catalogue's entry alone
    /// (roadmap M0.613): no field of a program's own is
    /// named so -- a library's is not taken, one made at run time is the
    /// program's mistake, and one derived from a prefix and a thing of the
    /// run that comes out so is never written, where the entry's own
    /// identifier is. Technique: one case for each way a name is made, the
    /// boundary names beside it. Oracle: the datagram read back as journald
    /// reads it.
    #[test]
    fn message_id_is_written_from_the_catalogue_s_entry_alone() {
        const PREFIX: FieldName = FieldName::new("MESSAGE_");
        assert!(!is_field_name(b"MESSAGE_ID"));
        for near in [
            &b"MESSAGE_IDS"[..],
            b"MESSAGE_I",
            b"MESSAGE_IX",
            b"MESSAGE",
            b"ATOMOS_MESSAGE_ID",
        ] {
            assert!(is_field_name(near), "{}", String::from_utf8_lossy(near));
        }
        assert_eq!(FieldName::checked("MESSAGE_ID"), None);
        let made = FieldName::derived(&PREFIX, "id");
        assert_eq!(made.word(), "MESSAGE_ID");
        let own = [
            Field::new(made, &Technical("forged")),
            Field::new(UNIT, &Technical("a.service")),
        ];
        let said = fields(
            &Entry::new(Priority::Info, &ENTRIES_LEFT_OUT, "said")
                .with(&own)
                .native("x"),
        );
        let ids: Vec<&[u8]> = said
            .iter()
            .filter(|(name, _)| name == "MESSAGE_ID")
            .map(|(_, value)| value.as_slice())
            .collect();
        let id = ENTRIES_LEFT_OUT
            .message_id
            .map_or_else(String::new, |id| id.to_string());
        assert_eq!(ids, [id.as_bytes()]);
        assert_eq!(value(&said, "UNIT"), Some(&b"a.service"[..]));
        #[expect(
            clippy::disallowed_methods,
            reason = "an entry of no catalogue's entry carries no MESSAGE_ID, whatever its fields"
        )]
        let plain = Entry::unidentified(Priority::Info, "said").with(&own);
        assert_eq!(value(&fields(&plain.native("x")), "MESSAGE_ID"), None);
        // A foreign entry, systemd's own, is said with its identifier too:
        // a breaker that imitates the service manager writes it through the
        // entry, never by a field of its own (brief coretech-r27 item 4;
        // review onecatalogue 1, finding 2).
        let foreign = Entry::new(
            Priority::Info,
            &atomos_catalogue::journal::systemd::UNIT_STARTED,
            "said",
        );
        assert_eq!(
            value(&fields(&foreign.native("x")), "MESSAGE_ID"),
            Some(&b"39f53479d3a045ac8e11786248231fbf"[..])
        );
    }

    #[test]
    #[should_panic(expected = "a journal field's name")]
    fn message_id_made_at_run_time_is_the_program_s_mistake() {
        let _ = FieldName::new(String::from("MESSAGE_ID").leak());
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
            let own_fields = [Field::new(UNIT, &Personal(own.as_str()))];
            let entry = Entry::new(Priority::Notice, &ENTRIES_LEFT_OUT, &message).with(&own_fields);
            let fields = fields(&entry.native("atomos-test"));
            proptest::prop_assert_eq!(value(&fields, "MESSAGE"), Some(message.as_bytes()));
            proptest::prop_assert_eq!(value(&fields, "UNIT"), Some(own.as_bytes()));
            proptest::prop_assert_eq!(value(&fields, PERSONAL_FIELDS), Some(&b"UNIT"[..]));
        }

        /// A message longer than [`LONGEST_VALUE`] keeps the longest
        /// beginning of it that is whole characters and leaves room for
        /// the note of its length; one within the bound is kept whole.
        /// Technique: property, messages about as long as the bound ending
        /// in any characters. Oracle: invariant.
        #[test]
        fn a_long_message_keeps_the_longest_whole_characters_before_its_note(
            short in 0usize..8,
            tail in "\\PC{0,8}",
        ) {
            let message = format!("{}{tail}", "m".repeat(LONGEST_VALUE - short));
            let made = cut(&message);
            proptest::prop_assert!(made.len() <= LONGEST_VALUE);
            if message.len() <= LONGEST_VALUE {
                proptest::prop_assert_eq!(made, message.as_str());
            } else {
                let note = format!(" [cut: {} bytes in all]", message.len());
                let kept = made.strip_suffix(note.as_str()).expect("the note");
                let room = LONGEST_VALUE - note.len();
                proptest::prop_assert!(message.starts_with(kept));
                let next = message[kept.len()..].chars().next();
                proptest::prop_assert!(next.is_none_or(|next| kept.len() + next.len_utf8() > room));
            }
        }

        /// Verifies: REQ-OBSERVE-393. Technique: property, any message and
        /// any room up to past its whole datagram. Oracle: invariant, the
        /// datagram read back as journald reads it.
        /// An entry held to a room is its whole datagram where that fits;
        /// else, where any is, one no longer than the room, its own field
        /// whole and its message a beginning of whole characters with the
        /// note of its length; none only where its whole is longer.
        #[test]
        fn an_entry_held_to_any_room_is_whole_cut_or_none_never_longer(
            message in "\\PC*(\n\\PC*){0,3}",
            room in 0usize..480,
        ) {
            let own_fields = [Field::new(UNIT, &Technical("u"))];
            let entry = Entry::new(Priority::Notice, &ENTRIES_LEFT_OUT, &message).with(&own_fields);
            let whole = entry.native("atomos-test");
            match entry.native_within("atomos-test", room) {
                None => proptest::prop_assert!(whole.len() > room),
                Some(held) if whole.len() <= room => proptest::prop_assert_eq!(held, whole),
                Some(held) => {
                    proptest::prop_assert!(held.len() <= room);
                    let fields = fields(&held);
                    proptest::prop_assert_eq!(value(&fields, "UNIT"), Some(&b"u"[..]));
                    let said = value(&fields, "MESSAGE").expect("its message");
                    let note = format!(" [cut: {} bytes in all]", message.len());
                    let kept = said.strip_suffix(note.as_bytes()).expect("its note");
                    proptest::prop_assert!(message.as_bytes().starts_with(kept));
                    proptest::prop_assert!(std::str::from_utf8(kept).is_ok());
                }
            }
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
        let said = &crate::message::journal::ENTRIES_LEFT_OUT;
        let entry = crate::entry::Entry::new(crate::Priority::Info, said, "said");
        let fields = entry.journal_fields();
        // twin: end
        let (example, twin) = texts();
        assert_eq!(example, twin);
        assert_eq!(twin.lines().count(), 3);
        let names: Vec<&str> = fields.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            names,
            [
                "PRIORITY",
                "MESSAGE_ID",
                "CODE_FILE",
                "CODE_LINE",
                "MESSAGE"
            ]
        );
    }
}
