// SPDX-License-Identifier: Apache-2.0

//! A field of an entry's own, and the class of what its value says
//! (decision 0352, CONTRIBUTING §12d): every value an entry carries beside
//! its message is said through one trait, [`FieldValue`], which states the
//! value's [`Class`] -- technical, or personal detail -- as the type does,
//! never as a caller writes it.
//!
//! **What it is implemented for decides what can be said.** Technical
//! types implement it: numbers, a truth, a [`Duration`] and a
//! [`SystemTime`], a [`Priority`], an enumeration of a program's own (each
//! program implements it for its states, its word as the value), and text
//! a program made of technical parts alone, stated as such by
//! [`Technical`]. What names a person or a client -- a path, an address, a
//! name, a network's name, the application a person ran, a dataset's name,
//! which may carry its person's (a pool's is the machine's configuration,
//! technical) -- is said through
//! [`Personal`] -- a class each field takes by what it names, never one for
//! a whole record -- which a bundle that leaves the machine pseudonymises
//! (roadmap M7.77): its value
//! implements [`Nameable`], a closed list of the types such a thing is
//! held in. A secret, a keystroke and a clipboard's or a document's text
//! implement neither: `atomos_secret::SecretBox` has no implementation of
//! either trait, so a field made of one does not compile:
//!
//! ```compile_fail
//! use atomos_journal::entry::FieldName;
//! use atomos_journal::field::Field;
//! let secret = atomos_secret::SecretBox::new(Box::new(String::from("passphrase")));
//! let _ = Field::new(FieldName::new("ATOMOS_SAID"), &secret);
//! ```
//!
//! -- the same lines with a [`Technical`] text compile (the test
//! `a_secret_is_no_field_and_its_twin_of_technical_text_is`), so it is the
//! secret's type alone that refuses them. So is a key the compositor reads
//! (its documentation proves it of xkbcommon's `Keysym`), and a person's
//! typed or copied text, a `String`, is a field only through a wrapper
//! that states its class -- the residual risk is a program that wraps such
//! a text as [`Technical`], which review catches. The message itself is a
//! text of the source; what varies is a field.
//!
//! The one field form for every entry: a catalogue message whose
//! placeholders are typed fields (the console's surface, roadmap brief
//! 04-consolesurface) and a reference no renderer puts into `MESSAGE`
//! (05-messagereferences' `Reference`) are implementors of [`FieldValue`]
//! or classes of it, never a second field type.
//!
//! An entry with a personal field names them all in one field of its own,
//! [`PERSONAL_FIELDS`], so that whoever reads it -- a bundle, a reader of
//! the record -- knows which values to pseudonymise without a list of every
//! program's names.

use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::Priority;
use crate::entry::FieldName;

/// The field an entry with personal fields names them in, space-separated,
/// in the order they are said.
pub const PERSONAL_FIELDS: &str = "ATOMOS_PERSONAL_FIELDS";

/// What a field's value says (decision 0160's classes, as a value carries
/// them).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// A fact of the machine or the program -- a count, a duration, a
    /// state, a name of the source -- that names nobody.
    Technical,
    /// What names a person or a client: a path, an address, a name, a
    /// network's name -- personal detail, pseudonymised when it leaves the
    /// machine.
    Personal,
}

/// A value an entry carries as a field, and its [`Class`]. Implemented for
/// the technical types here, by a program for an enumeration of its own,
/// and for [`Personal`]; never for a secret, a keystroke or a text a person
/// wrote.
pub trait FieldValue {
    /// The class of what the value says.
    const CLASS: Class;

    /// Writes the value as the journal holds it.
    fn write(&self, value: &mut String);
}

/// A type a value that names a person or a client is held in: text, a
/// path, an address. A closed list: a type of its own that holds a
/// person's words -- a document, a keystroke, a clipboard's text -- is
/// none of them, and is no field.
pub trait Nameable {
    /// Writes the name as the journal holds it.
    fn write(&self, value: &mut String);
}

/// A value that names a person or a client, stated as personal detail:
/// among them an application a person ran (`ATOMOS_APP_ID`), and a
/// dataset's name (`ATOMOS_DATASET`), which a home's carries -- not a
/// pool's (`ATOMOS_POOL`), the machine's configuration.
#[derive(Debug, Clone, Copy)]
pub struct Personal<'a, T: Nameable + ?Sized>(pub &'a T);

/// Text a program made of technical parts alone -- a name of the source,
/// a record of measures, an error of the program's own -- stated as such;
/// never a person's or a document's words, which are no field at all, nor
/// a name, which is [`Personal`].
#[derive(Debug, Clone, Copy)]
pub struct Technical<'a>(pub &'a str);

/// One field of an entry's own: its name, its value as the journal holds
/// it, and its class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    /// The field's name.
    name: FieldName,
    /// Its value, written.
    value: String,
    /// What the value says.
    class: Class,
}

impl Field {
    /// `value` as the field `name`.
    #[must_use]
    pub fn new<V: FieldValue + ?Sized>(name: FieldName, value: &V) -> Self {
        let mut written = String::new();
        value.write(&mut written);
        Self {
            name,
            value: written,
            class: V::CLASS,
        }
    }

    /// The field's name.
    #[must_use]
    pub fn name(&self) -> &FieldName {
        &self.name
    }

    /// Its value, as the journal holds it.
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }

    /// What the value says.
    #[must_use]
    pub fn class(&self) -> Class {
        self.class
    }
}

/// The value of [`PERSONAL_FIELDS`] for `fields`: the names of the
/// personal ones, space-separated, or none where there is none.
#[must_use]
pub fn personal(fields: &[Field]) -> Option<String> {
    let mut names = String::new();
    for field in fields.iter().filter(|field| field.class == Class::Personal) {
        if !names.is_empty() {
            names.push(' ');
        }
        names.push_str(field.name.word());
    }
    (!names.is_empty()).then_some(names)
}

impl<T: Nameable + ?Sized> FieldValue for Personal<'_, T> {
    const CLASS: Class = Class::Personal;

    fn write(&self, value: &mut String) {
        self.0.write(value);
    }
}

impl FieldValue for Technical<'_> {
    const CLASS: Class = Class::Technical;

    fn write(&self, value: &mut String) {
        value.push_str(self.0);
    }
}

/// A number, in decimal digits.
fn decimal(number: impl std::fmt::Display, value: &mut String) {
    let _ = write!(value, "{number}");
}

impl FieldValue for u8 {
    const CLASS: Class = Class::Technical;

    fn write(&self, value: &mut String) {
        decimal(self, value);
    }
}

impl FieldValue for u16 {
    const CLASS: Class = Class::Technical;

    fn write(&self, value: &mut String) {
        decimal(self, value);
    }
}

impl FieldValue for u32 {
    const CLASS: Class = Class::Technical;

    fn write(&self, value: &mut String) {
        decimal(self, value);
    }
}

impl FieldValue for u64 {
    const CLASS: Class = Class::Technical;

    fn write(&self, value: &mut String) {
        decimal(self, value);
    }
}

impl FieldValue for u128 {
    const CLASS: Class = Class::Technical;

    fn write(&self, value: &mut String) {
        decimal(self, value);
    }
}

impl FieldValue for usize {
    const CLASS: Class = Class::Technical;

    fn write(&self, value: &mut String) {
        decimal(self, value);
    }
}

impl FieldValue for i32 {
    const CLASS: Class = Class::Technical;

    fn write(&self, value: &mut String) {
        decimal(self, value);
    }
}

impl FieldValue for i64 {
    const CLASS: Class = Class::Technical;

    fn write(&self, value: &mut String) {
        decimal(self, value);
    }
}

/// `true` or `false`.
impl FieldValue for bool {
    const CLASS: Class = Class::Technical;

    fn write(&self, value: &mut String) {
        value.push_str(if *self { "true" } else { "false" });
    }
}

/// In microseconds, as journald writes its own durations and times
/// (`systemd.journal-fields(7)`): a field holding one is named `..._USEC`.
impl FieldValue for Duration {
    const CLASS: Class = Class::Technical;

    fn write(&self, value: &mut String) {
        decimal(self.as_micros(), value);
    }
}

/// In microseconds since the epoch, as journald writes
/// `_SOURCE_REALTIME_TIMESTAMP`; a time before the epoch is the epoch.
impl FieldValue for SystemTime {
    const CLASS: Class = Class::Technical;

    fn write(&self, value: &mut String) {
        decimal(
            self.duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_micros(),
            value,
        );
    }
}

/// Its word, as `journalctl --priority` reads it.
impl FieldValue for Priority {
    const CLASS: Class = Class::Technical;

    fn write(&self, value: &mut String) {
        value.push_str(self.word());
    }
}

impl Nameable for str {
    fn write(&self, value: &mut String) {
        value.push_str(self);
    }
}

impl Nameable for String {
    fn write(&self, value: &mut String) {
        value.push_str(self);
    }
}

/// Its bytes that are not UTF-8 each written as U+FFFD.
impl Nameable for OsStr {
    fn write(&self, value: &mut String) {
        value.push_str(&self.to_string_lossy());
    }
}

/// As [`OsStr`] is.
impl Nameable for OsString {
    fn write(&self, value: &mut String) {
        self.as_os_str().write(value);
    }
}

/// As [`OsStr`] is.
impl Nameable for Path {
    fn write(&self, value: &mut String) {
        self.as_os_str().write(value);
    }
}

/// As [`OsStr`] is.
impl Nameable for PathBuf {
    fn write(&self, value: &mut String) {
        self.as_os_str().write(value);
    }
}

impl Nameable for IpAddr {
    fn write(&self, value: &mut String) {
        let _ = write!(value, "{self}");
    }
}

impl Nameable for Ipv4Addr {
    fn write(&self, value: &mut String) {
        let _ = write!(value, "{self}");
    }
}

impl Nameable for Ipv6Addr {
    fn write(&self, value: &mut String) {
        let _ = write!(value, "{self}");
    }
}

impl Nameable for SocketAddr {
    fn write(&self, value: &mut String) {
        let _ = write!(value, "{self}");
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::os::unix::ffi::OsStringExt as _;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use super::{Class, Field, FieldValue, PERSONAL_FIELDS, Personal, Technical, personal};
    use crate::entry::FieldName;

    const COUNT: FieldName = FieldName::new("ATOMOS_COUNT");

    #[test]
    fn a_secret_is_no_field_and_its_twin_of_technical_text_is() {
        // The compiling twin of the module's `compile_fail` example: the
        // same lines, the secret's box made and a text stated technical in
        // its place, so that the example is refused for the secret's type
        // alone (stable rustdoc checks no error's code).
        let secret = atomos_secret::SecretBox::new(Box::new(String::from("passphrase")));
        let field = Field::new(FieldName::new("ATOMOS_SAID"), &Technical("passphrase"));
        assert_eq!(field.value(), secret.expose_secret().as_str());
        assert_eq!(field.class(), Class::Technical);
    }
    const PATH: FieldName = FieldName::new("ATOMOS_PATH");

    /// A state of a program's own, said by its word.
    #[derive(Clone, Copy)]
    enum State {
        Waiting,
    }

    impl FieldValue for State {
        const CLASS: Class = Class::Technical;

        fn write(&self, value: &mut String) {
            value.push_str(match self {
                Self::Waiting => "waiting",
            });
        }
    }

    /// What a value is written as, alone.
    fn written<V: FieldValue + ?Sized>(value: &V) -> (String, Class) {
        let field = Field::new(COUNT, value);
        (field.value().to_owned(), field.class())
    }

    /// Every technical type, written as the journal holds it (equivalence
    /// classes: each type, the boundaries of the integers, a time before
    /// the epoch): technical, every one.
    #[test]
    fn each_technical_type_is_written_as_the_journal_holds_it_and_says_nobody() {
        let technical = |text: &str| (text.to_owned(), Class::Technical);
        assert_eq!(written(&u8::MAX), technical("255"));
        assert_eq!(written(&u16::MAX), technical("65535"));
        assert_eq!(written(&u32::MAX), technical("4294967295"));
        assert_eq!(written(&u64::MAX), technical("18446744073709551615"));
        assert_eq!(written(&1_u128), technical("1"));
        assert_eq!(written(&7_usize), technical("7"));
        assert_eq!(written(&i32::MIN), technical("-2147483648"));
        assert_eq!(written(&-1_i64), technical("-1"));
        assert_eq!(written(&true), technical("true"));
        assert_eq!(written(&false), technical("false"));
        assert_eq!(written(&Duration::from_millis(2_500)), technical("2500000"));
        assert_eq!(
            written(&(UNIX_EPOCH + Duration::from_secs(1))),
            technical("1000000")
        );
        assert_eq!(
            written(&(UNIX_EPOCH - Duration::from_secs(1))),
            technical("0")
        );
        assert_eq!(written(&crate::DEBUG), technical("debug"));
        assert_eq!(written(&State::Waiting), technical("waiting"));
        assert_eq!(written(&Technical("a record")), technical("a record"));
        let now = SystemTime::now();
        assert_eq!(written(&now).1, Class::Technical);
    }

    /// Every nameable type, written through `Personal`: personal, every
    /// one; a path's bytes that are no UTF-8 written as U+FFFD.
    #[test]
    fn what_names_a_person_or_a_client_is_said_as_personal_detail() {
        let personal_value = |text: &str| (text.to_owned(), Class::Personal);
        let text = String::from("Kitchen Wi-Fi");
        assert_eq!(
            written(&Personal(text.as_str())),
            personal_value("Kitchen Wi-Fi")
        );
        assert_eq!(written(&Personal(&text)), personal_value("Kitchen Wi-Fi"));
        let path = Path::new("/home/someone/a.txt");
        assert_eq!(
            written(&Personal(path)),
            personal_value("/home/someone/a.txt")
        );
        assert_eq!(
            written(&Personal(&PathBuf::from("/srv"))),
            personal_value("/srv")
        );
        let raw = OsString::from_vec(vec![b'a', 0xff]);
        assert_eq!(written(&Personal(&raw)), personal_value("a\u{fffd}"));
        assert_eq!(
            written(&Personal(raw.as_os_str())),
            personal_value("a\u{fffd}")
        );
        let v4 = Ipv4Addr::new(192, 0, 2, 1);
        assert_eq!(written(&Personal(&v4)), personal_value("192.0.2.1"));
        assert_eq!(
            written(&Personal(&Ipv6Addr::LOCALHOST)),
            personal_value("::1")
        );
        assert_eq!(
            written(&Personal(&IpAddr::V4(v4))),
            personal_value("192.0.2.1")
        );
        assert_eq!(
            written(&Personal(&SocketAddr::new(IpAddr::V4(v4), 53))),
            personal_value("192.0.2.1:53")
        );
    }

    /// The personal fields of an entry named in one field, in their order
    /// (partition: none, one, two among technical ones).
    #[test]
    fn the_personal_fields_of_an_entry_are_named_in_their_order() {
        let count = Field::new(COUNT, &3_u32);
        let path = Field::new(PATH, &Personal(Path::new("/srv")));
        let other = Field::new(FieldName::new("ATOMOS_PEER"), &Personal("a peer"));
        assert_eq!(personal(&[]), None);
        assert_eq!(personal(std::slice::from_ref(&count)), None);
        assert_eq!(
            personal(&[count.clone(), path.clone()]).as_deref(),
            Some("ATOMOS_PATH")
        );
        assert_eq!(
            personal(&[path, count, other]).as_deref(),
            Some("ATOMOS_PATH ATOMOS_PEER")
        );
        assert_eq!(FieldName::new(PERSONAL_FIELDS).word(), PERSONAL_FIELDS);
    }

    #[test]
    fn a_field_keeps_its_name() {
        assert_eq!(Field::new(COUNT, &1_u8).name(), &COUNT);
    }
}
