// SPDX-License-Identifier: Apache-2.0

//! The canonical text of the vocabulary's values: a declaration's
//! parameters, its provenance, an effect (decision 0275 point 7: a
//! resource's key holds its canonical parameters).
//!
//! A value is a term, written as an S-expression (Rivest's, as SPKI and
//! RFC 9804 write values), in one spelling:
//!
//! - a **list** is `(`, its terms separated by one space each, and `)`;
//! - an **atom** is written bare where it is not empty and holds only
//!   graphic ASCII other than `(`, `)`, `"` and `\`, and otherwise between
//!   `"` and `"`, a `"` and a `\` inside written `\"` and `\\`. It holds no
//!   control character: every text of the vocabulary is a type that cannot.
//!
//! So `(sysctl net.ipv4.ip_forward 1)` and `(file /etc/motd (lines
//! (Welcome)) 0644 root root no)`. A term holds neither a tab nor a line
//! feed, so a record writes it on a line of its own as it is.
//!
//! **Values and their terms.** Every value is written and read through
//! serde's data model, the one interface of serialisation the workspace
//! shares (decision 0007): each type derives `Serialize` and
//! `Deserialize`, and [`text`] and [`read`] are this format's writer and
//! reader, which give serde's kinds of value their terms:
//!
//! - a truth value is the atom `yes` or `no`; an integer its decimal
//!   digits, a `-` before a negative one, without a leading zero or a `+`;
//!   a character, a string and a word of the vocabulary its text; a byte
//!   string its lower-case hexadecimal digits (a SHA-256 digest);
//! - a sequence, a set and a tuple are the list of their items, a map the
//!   list of its entries, each the list of its key and its value, in the
//!   map's order;
//! - an optional value is the list of none or one term: `()` or `(x)`;
//! - a record -- a struct -- is the list of its name and its fields, in
//!   their order: `(owner root root)`; a newtype is its one field;
//! - a variant without fields is its word, bare: `masked`; any other is
//!   the list of its word and its fields, the fields of a record, a
//!   sequence or a map it holds following the word as they would fill
//!   their own list (`(file /etc/motd ...)`, `(lines a b)`), any other
//!   value as the one field (`(wanted-by x.service)`);
//! - a floating-point number has no term: it has no one text.
//!
//! The reader takes exactly the text the writer gives, a value's every
//! part read by its type's own reader, so that a value read is written
//! back to the bytes it was read from where its type keeps one spelling;
//! a record whose parts read more than one spelling of one value (a unit's
//! name without its suffix) holds its one spelling by writing the value
//! again ([`crate::Resource::read`]).
//!
//! **Refusals.** A resource holds a configuration file's content, a
//! command's environment, a request's body, so what a refused text holds
//! may be a secret written in the wrong place. A refusal ([`NoTerm`])
//! therefore says where -- the line and the column of the part refused,
//! the column in characters, and the path to it in the value read, of its
//! fields', variants' and items' names (`file.content.lines[2]`) --, what
//! was found there by its kind (an atom, a list headed by a word, serde's
//! kinds as `atomos_text_location::ValueKind` names them, a word none of
//! a type's) and what was expected; never what the text holds there
//! (C-SECRET-1, D-20261225-0413-6, REQ-RESOURCE-85). A value's own refusal
//! -- a line that ends in a backslash -- says what its type says, which
//! names no text either (`atomos_objects::Invalid`), and is placed where
//! the reader read it.

use std::fmt::{self, Write as _};
use std::mem;
use std::str::FromStr;

use atomos_objects::decimal;
use atomos_text_location::{Lines, Location, ValueKind};
use serde::de::value::BorrowedStrDeserializer;
use serde::de::{
    self, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess,
    VariantAccess, Visitor,
};
use serde::ser::{self, Serialize, Serializer};

/// How deep lists may nest: deeper than any value of the vocabulary -- a
/// structured value nested as deep as it may be
/// ([`crate::resource::Structured::NESTING`]) at the deepest place a
/// declaration holds one --, and shallow enough that a reader's recursion
/// stays far from its stack's end.
const DEPTH: usize = 48;

atomos_error::error! {
    /// Why a text is no term of a value, or a value has no term: where -- the
    /// line and the column, and the path to the part refused --, what was
    /// found there by its kind, and what was expected; never what the text
    /// holds there, which may be a secret written in the wrong place
    /// (C-SECRET-1, D-20261225-0413-6, REQ-RESOURCE-85). A value's own refusal
    /// (a line that ends in a backslash) is placed where the reader read it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct NoTerm {
        /// The line and the column of the part refused, the column in
        /// characters; [`Location::UNKNOWN`] for a value the writer refused,
        /// which has no text.
        pub at: Location,
        /// The path to the part refused in the value read, of its fields', its
        /// variants' and its items' names alone -- `file.content.lines[2]`;
        /// empty for the whole value.
        pub path: String,
        /// What is wrong there, said in the reader's own words, the kinds it
        /// found and the counts of what it read.
        pub why: String,
    }
}

impl fmt::Display for NoTerm {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.said())
    }
}

impl NoTerm {
    /// A refusal at no place yet: a value's own, or the writer's.
    fn new(why: impl Into<String>) -> Self {
        Self {
            at: Location::UNKNOWN,
            path: String::new(),
            why: why.into(),
        }
    }

    /// The refusal, placed where `reader` reads where it has no place yet:
    /// a value's own refusal knows none.
    fn placed(self, reader: &Reader<'_, '_>) -> Self {
        if self.at.is_known() {
            return self;
        }
        Self {
            at: reader.location(),
            path: reader.path.text(),
            ..self
        }
    }

    /// What it says: its line and column, the path, and why.
    fn said(&self) -> String {
        said(self.at, &self.path, &self.why)
    }
}

impl ser::Error for NoTerm {
    fn custom<T: fmt::Display>(why: T) -> Self {
        Self::new(why.to_string())
    }
}

/// What a refusal at `at` of the part at `path` says, for `why`: the line
/// and the column where they are known, the path where it is not the whole
/// value's, then why -- `line 1, column 9, at list[1]: an atom that is ...`.
pub(crate) fn said(at: Location, path: &str, why: &str) -> String {
    let mut place = Vec::new();
    if at.is_known() {
        place.push(format!("line {}, column {}", at.line(), at.column()));
    }
    if !path.is_empty() {
        place.push(format!("at {path}"));
    }
    if place.is_empty() {
        why.to_owned()
    } else {
        format!("{}: {why}", place.join(", "))
    }
}

/// serde's refusals, each said by the kind of what was found and what was
/// expected, never by the value or the word read (C-SECRET-1): a value's
/// own refusal, `custom`, says what its type says, which names no value
/// either (atomos-objects' `Invalid`).
impl de::Error for NoTerm {
    fn custom<T: fmt::Display>(why: T) -> Self {
        Self::new(why.to_string())
    }

    fn invalid_type(found: de::Unexpected<'_>, expected: &dyn de::Expected) -> Self {
        Self::new(format!(
            "found {} where {expected} is written",
            ValueKind::of(&found)
        ))
    }

    fn invalid_value(found: de::Unexpected<'_>, expected: &dyn de::Expected) -> Self {
        Self::new(format!("{} that is not {expected}", ValueKind::of(&found)))
    }

    fn invalid_length(length: usize, expected: &dyn de::Expected) -> Self {
        Self::new(format!("its length is {length}, not that of {expected}"))
    }

    fn unknown_variant(_: &str, expected: &'static [&'static str]) -> Self {
        Self::new(format!(
            "a word that is none of the words {}",
            expected.join(", ")
        ))
    }

    fn unknown_field(_: &str, expected: &'static [&'static str]) -> Self {
        Self::new(format!(
            "a field that is none of the fields {}",
            expected.join(", ")
        ))
    }
}

/// A term: an atom or a list of terms, and where its text begins.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Term {
    /// The byte its text begins at in the text read; nought for a term
    /// made rather than read.
    at: usize,
    /// An atom or a list.
    shape: Shape,
}

/// What a term is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Shape {
    /// An atom.
    Atom(String),
    /// A list.
    List(Vec<Term>),
}

impl Term {
    /// What it is, said by its kind alone, as a refusal says it: never
    /// its text.
    fn kind(&self) -> &'static str {
        match &self.shape {
            Shape::Atom(_) => "an atom",
            Shape::List(items) => match items.first().map(|head| &head.shape) {
                None => "an empty list",
                Some(Shape::Atom(_)) => "a list headed by a word",
                Some(Shape::List(_)) => "a list headed by a list",
            },
        }
    }

    /// The term `text` is, in its one spelling.
    ///
    /// # Errors
    ///
    /// [`NoTerm`] for a text that is no term or another spelling of one.
    fn read(text: &str) -> Result<Self, NoTerm> {
        let mut cursor = Cursor { text, at: 0 };
        let term = cursor.term(0)?;
        if cursor.at != text.len() {
            return Err(cursor.invalid(cursor.at, "something follows the term"));
        }
        Ok(term)
    }
}

/// An atom written into `text`, bare or quoted.
fn write_atom(atom: &str, text: &mut String) {
    if bare(atom) {
        text.push_str(atom);
        return;
    }
    text.push('"');
    for character in atom.chars() {
        if matches!(character, '"' | '\\') {
            text.push('\\');
        }
        text.push(character);
    }
    text.push('"');
}

/// Whether an atom is written bare.
fn bare(atom: &str) -> bool {
    !atom.is_empty() && atom.bytes().all(bare_byte)
}

fn bare_byte(byte: u8) -> bool {
    byte.is_ascii_graphic() && !b"()\"\\".contains(&byte)
}

/// The place of byte `at` of `text`, a term's one line: line 1, the
/// column in characters.
fn location(text: &str, at: usize) -> Location {
    Lines::of(text).location(at)
}

/// A reader's place in a text.
struct Cursor<'t> {
    text: &'t str,
    at: usize,
}

impl Cursor<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    /// The text refused as no term at byte `at`, saying `why`.
    fn invalid(&self, at: usize, why: &str) -> NoTerm {
        NoTerm {
            at: location(self.text, at),
            path: String::new(),
            why: format!("no term: {why}"),
        }
    }

    fn term(&mut self, depth: usize) -> Result<Term, NoTerm> {
        let start = self.at;
        match self.peek() {
            Some(b'(') => {
                if depth == DEPTH {
                    return Err(self.invalid(start, "its lists nest deeper than 48"));
                }
                self.at += 1;
                let mut items = Vec::new();
                if self.peek() == Some(b')') {
                    self.at += 1;
                    return Ok(Term {
                        at: start,
                        shape: Shape::List(items),
                    });
                }
                loop {
                    items.push(self.term(depth + 1)?);
                    match self.peek() {
                        Some(b' ') => self.at += 1,
                        Some(b')') => {
                            self.at += 1;
                            return Ok(Term {
                                at: start,
                                shape: Shape::List(items),
                            });
                        }
                        _ => {
                            return Err(self.invalid(
                                self.at,
                                "a list's terms are not separated by one space and closed",
                            ));
                        }
                    }
                }
            }
            Some(b'"') => {
                self.at += 1;
                let mut atom = String::new();
                let mut characters = self.text[self.at..].char_indices();
                loop {
                    let Some((offset, character)) = characters.next() else {
                        return Err(self.invalid(start, "a quoted atom is not closed"));
                    };
                    match character {
                        '"' => {
                            self.at += offset + 1;
                            break;
                        }
                        '\\' => match characters.next() {
                            Some((_, escaped @ ('"' | '\\'))) => atom.push(escaped),
                            _ => {
                                return Err(self.invalid(
                                    self.at + offset,
                                    "a backslash escapes neither \" nor \\",
                                ));
                            }
                        },
                        _ if character.is_control() => {
                            return Err(
                                self.invalid(self.at + offset, "an atom holds a control character")
                            );
                        }
                        _ => atom.push(character),
                    }
                }
                if bare(&atom) {
                    return Err(self.invalid(start, "an atom is quoted that is written bare"));
                }
                Ok(Term {
                    at: start,
                    shape: Shape::Atom(atom),
                })
            }
            _ => {
                while self.peek().is_some_and(bare_byte) {
                    self.at += 1;
                }
                if self.at == start {
                    return Err(self.invalid(start, "a term is expected"));
                }
                Ok(Term {
                    at: start,
                    shape: Shape::Atom(self.text[start..self.at].to_owned()),
                })
            }
        }
    }
}

/// The canonical text of `value`.
pub(crate) fn text<T: Serialize + ?Sized>(value: &T) -> String {
    let mut writer = Writer {
        text: String::new(),
        fields: false,
    };
    match value.serialize(&mut writer) {
        Ok(()) => writer.text,
        Err(NoTerm { why, .. }) => unreachable!(
            "every value of the vocabulary has a term -- its types derive their \
             serialisation or are written as their text, and none holds a \
             floating-point number --, yet: {why}"
        ),
    }
}

/// The value of type `T` that `text` spells.
///
/// # Errors
///
/// [`NoTerm`] for a text that is no term, or a term that spells no `T`.
pub(crate) fn read<T: DeserializeOwned>(text: &str) -> Result<T, NoTerm> {
    let term = Term::read(text)?;
    let whole = Path { up: None };
    let reader = Reader {
        term: &term,
        fields: None,
        text,
        path: &whole,
    };
    T::deserialize(reader).map_err(|refusal| refusal.placed(&reader))
}

/// `text`, read as a value whose canonical text is `canonical`, refused
/// where it is not that value's one spelling: at the first character the
/// two differ in, `what` named.
///
/// # Errors
///
/// [`NoTerm`] for a text that is another spelling of its value.
pub(crate) fn spelled(text: &str, canonical: &str, what: &str) -> Result<(), NoTerm> {
    if text == canonical {
        return Ok(());
    }
    let at = text
        .char_indices()
        .zip(canonical.chars())
        .find(|((_, read), written)| read != written)
        .map_or(text.len().min(canonical.len()), |((at, _), _)| at);
    Err(NoTerm {
        at: location(text, at),
        path: String::new(),
        why: format!("{what} is not written in its one spelling"),
    })
}

/// A SHA-256 digest's place in serde's data model: a byte string of 32
/// bytes, which the term writes as its 64 lower-case hexadecimal digits.
pub(crate) mod digest {
    use std::fmt;

    use serde::de::{self, Deserializer, Visitor};
    use serde::ser::Serializer;

    /// The digest, written as a byte string.
    ///
    /// # Errors
    ///
    /// The serialiser's own.
    pub(crate) fn serialize<S: Serializer>(
        digest: &[u8; 32],
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(digest)
    }

    /// The digest a byte string of 32 bytes is.
    ///
    /// # Errors
    ///
    /// The deserialiser's own for any other value.
    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<[u8; 32], D::Error> {
        deserializer.deserialize_bytes(Digest)
    }

    /// A visitor of a digest's bytes.
    struct Digest;

    impl Visitor<'_> for Digest {
        type Value = [u8; 32];

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a SHA-256 digest of 32 bytes")
        }

        fn visit_bytes<E: de::Error>(self, bytes: &[u8]) -> Result<[u8; 32], E> {
            <[u8; 32]>::try_from(bytes).map_err(|_| E::invalid_length(bytes.len(), &self))
        }
    }
}

/// The term's writer: serde's serialiser that writes a value's term.
struct Writer {
    /// The text written so far.
    text: String,
    /// Whether the next value is a variant's fields: a record's, a
    /// sequence's or a map's then follow the variant's word, and any other
    /// value follows it as the one field.
    fields: bool,
}

impl Writer {
    /// Before a value: in a variant's fields, the space that parts it from
    /// the word.
    fn lead(&mut self) {
        if mem::take(&mut self.fields) {
            self.text.push(' ');
        }
    }

    /// An atom, as a value.
    fn atom(&mut self, atom: &str) {
        self.lead();
        write_atom(atom, &mut self.text);
    }

    /// A list begun, headed by `head` where it has one: in a variant's
    /// fields, its items follow the variant's word, which stands for its
    /// head.
    fn open(&mut self, head: Option<&str>) -> List<'_> {
        if mem::take(&mut self.fields) {
            return List {
                writer: self,
                first: false,
                close: false,
            };
        }
        self.text.push('(');
        if let Some(head) = head {
            write_atom(head, &mut self.text);
        }
        List {
            first: head.is_none(),
            writer: self,
            close: true,
        }
    }

    /// A variant's list begun: its word, then its fields.
    fn variant(&mut self, word: &str) -> List<'_> {
        self.lead();
        self.open(Some(word))
    }
}

/// A list being written.
struct List<'w> {
    writer: &'w mut Writer,
    /// Whether no item is written yet, so that none is parted from what
    /// precedes it.
    first: bool,
    /// Whether the list closes itself, or is a variant's fields, which its
    /// variant closes.
    close: bool,
}

impl List<'_> {
    fn item<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), NoTerm> {
        if !mem::take(&mut self.first) {
            self.writer.text.push(' ');
        }
        value.serialize(&mut *self.writer)
    }

    fn close(self) {
        if self.close {
            self.writer.text.push(')');
        }
    }
}

impl<'w> Serializer for &'w mut Writer {
    type Ok = ();
    type Error = NoTerm;
    type SerializeSeq = List<'w>;
    type SerializeTuple = List<'w>;
    type SerializeTupleStruct = List<'w>;
    type SerializeTupleVariant = List<'w>;
    type SerializeMap = List<'w>;
    type SerializeStruct = List<'w>;
    type SerializeStructVariant = List<'w>;

    fn serialize_bool(self, value: bool) -> Result<(), NoTerm> {
        self.atom(if value { "yes" } else { "no" });
        Ok(())
    }

    fn serialize_i8(self, value: i8) -> Result<(), NoTerm> {
        self.serialize_i64(value.into())
    }

    fn serialize_i16(self, value: i16) -> Result<(), NoTerm> {
        self.serialize_i64(value.into())
    }

    fn serialize_i32(self, value: i32) -> Result<(), NoTerm> {
        self.serialize_i64(value.into())
    }

    fn serialize_i64(self, value: i64) -> Result<(), NoTerm> {
        self.atom(&value.to_string());
        Ok(())
    }

    fn serialize_u8(self, value: u8) -> Result<(), NoTerm> {
        self.serialize_u64(value.into())
    }

    fn serialize_u16(self, value: u16) -> Result<(), NoTerm> {
        self.serialize_u64(value.into())
    }

    fn serialize_u32(self, value: u32) -> Result<(), NoTerm> {
        self.serialize_u64(value.into())
    }

    fn serialize_u64(self, value: u64) -> Result<(), NoTerm> {
        self.atom(&value.to_string());
        Ok(())
    }

    fn serialize_f32(self, _: f32) -> Result<(), NoTerm> {
        Err(NoTerm::new(NO_FLOAT))
    }

    fn serialize_f64(self, _: f64) -> Result<(), NoTerm> {
        Err(NoTerm::new(NO_FLOAT))
    }

    fn serialize_char(self, value: char) -> Result<(), NoTerm> {
        self.atom(value.encode_utf8(&mut [0; 4]));
        Ok(())
    }

    fn serialize_str(self, value: &str) -> Result<(), NoTerm> {
        self.atom(value);
        Ok(())
    }

    fn serialize_bytes(self, value: &[u8]) -> Result<(), NoTerm> {
        self.atom(&atomos_hexadecimal::encode(value));
        Ok(())
    }

    fn serialize_none(self) -> Result<(), NoTerm> {
        self.lead();
        self.text.push_str("()");
        Ok(())
    }

    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<(), NoTerm> {
        self.lead();
        self.text.push('(');
        value.serialize(&mut *self)?;
        self.text.push(')');
        Ok(())
    }

    fn serialize_unit(self) -> Result<(), NoTerm> {
        self.serialize_none()
    }

    fn serialize_unit_struct(self, name: &'static str) -> Result<(), NoTerm> {
        self.atom(name);
        Ok(())
    }

    fn serialize_unit_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
    ) -> Result<(), NoTerm> {
        self.atom(variant);
        Ok(())
    }

    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        value: &T,
    ) -> Result<(), NoTerm> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        value: &T,
    ) -> Result<(), NoTerm> {
        self.lead();
        self.text.push('(');
        write_atom(variant, &mut self.text);
        self.fields = true;
        value.serialize(&mut *self)?;
        self.text.push(')');
        Ok(())
    }

    fn serialize_seq(self, _: Option<usize>) -> Result<List<'w>, NoTerm> {
        Ok(self.open(None))
    }

    fn serialize_tuple(self, _: usize) -> Result<List<'w>, NoTerm> {
        Ok(self.open(None))
    }

    fn serialize_tuple_struct(self, name: &'static str, _: usize) -> Result<List<'w>, NoTerm> {
        Ok(self.open(Some(name)))
    }

    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        _: usize,
    ) -> Result<List<'w>, NoTerm> {
        Ok(self.variant(variant))
    }

    fn serialize_map(self, _: Option<usize>) -> Result<List<'w>, NoTerm> {
        Ok(self.open(None))
    }

    fn serialize_struct(self, name: &'static str, _: usize) -> Result<List<'w>, NoTerm> {
        Ok(self.open(Some(name)))
    }

    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
        _: usize,
    ) -> Result<List<'w>, NoTerm> {
        Ok(self.variant(variant))
    }
}

impl ser::SerializeSeq for List<'_> {
    type Ok = ();
    type Error = NoTerm;

    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), NoTerm> {
        self.item(value)
    }

    fn end(self) -> Result<(), NoTerm> {
        self.close();
        Ok(())
    }
}

impl ser::SerializeTuple for List<'_> {
    type Ok = ();
    type Error = NoTerm;

    fn serialize_element<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), NoTerm> {
        self.item(value)
    }

    fn end(self) -> Result<(), NoTerm> {
        self.close();
        Ok(())
    }
}

impl ser::SerializeTupleStruct for List<'_> {
    type Ok = ();
    type Error = NoTerm;

    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), NoTerm> {
        self.item(value)
    }

    fn end(self) -> Result<(), NoTerm> {
        self.close();
        Ok(())
    }
}

impl ser::SerializeTupleVariant for List<'_> {
    type Ok = ();
    type Error = NoTerm;

    fn serialize_field<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), NoTerm> {
        self.item(value)
    }

    fn end(self) -> Result<(), NoTerm> {
        self.close();
        Ok(())
    }
}

impl ser::SerializeStruct for List<'_> {
    type Ok = ();
    type Error = NoTerm;

    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        _: &'static str,
        value: &T,
    ) -> Result<(), NoTerm> {
        self.item(value)
    }

    fn end(self) -> Result<(), NoTerm> {
        self.close();
        Ok(())
    }
}

impl ser::SerializeStructVariant for List<'_> {
    type Ok = ();
    type Error = NoTerm;

    fn serialize_field<T: Serialize + ?Sized>(
        &mut self,
        _: &'static str,
        value: &T,
    ) -> Result<(), NoTerm> {
        self.item(value)
    }

    fn end(self) -> Result<(), NoTerm> {
        self.close();
        Ok(())
    }
}

impl ser::SerializeMap for List<'_> {
    type Ok = ();
    type Error = NoTerm;

    fn serialize_key<T: Serialize + ?Sized>(&mut self, key: &T) -> Result<(), NoTerm> {
        if !mem::take(&mut self.first) {
            self.writer.text.push(' ');
        }
        self.writer.text.push('(');
        key.serialize(&mut *self.writer)
    }

    fn serialize_value<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), NoTerm> {
        self.writer.text.push(' ');
        value.serialize(&mut *self.writer)?;
        self.writer.text.push(')');
        Ok(())
    }

    fn end(self) -> Result<(), NoTerm> {
        self.close();
        Ok(())
    }
}

/// A step from a value to one of its parts, said in a refusal's path by
/// the names its type gives, never by what the text holds.
#[derive(Clone, Copy)]
enum Step {
    /// A record's field, by its name.
    Field(&'static str),
    /// A variant, by its word.
    Variant(&'static str),
    /// An item of a list, a tuple or a record without names, from 0.
    Item(usize),
    /// The key of a map's entry, from 0.
    Key(usize),
    /// The value of a map's entry, from 0.
    Value(usize),
}

/// The path from the value read to the part being read, each step kept
/// on the reader's stack and said only when a refusal names it.
#[derive(Clone, Copy)]
struct Path<'p> {
    /// The path to the part this one is a step into, and the step; none
    /// for the whole value.
    up: Option<(&'p Path<'p>, Step)>,
}

impl<'p> Path<'p> {
    /// The path one `step` further.
    fn then(&'p self, step: Step) -> Self {
        Self {
            up: Some((self, step)),
        }
    }

    /// Its text: `file.content.lines[2]`, empty for the whole value.
    fn text(&self) -> String {
        let mut steps = Vec::new();
        let mut path = self;
        while let Some((up, step)) = path.up {
            steps.push(step);
            path = up;
        }
        let mut text = String::new();
        for step in steps.into_iter().rev() {
            match step {
                Step::Field(name) | Step::Variant(name) => {
                    if !text.is_empty() {
                        text.push('.');
                    }
                    text.push_str(name);
                }
                Step::Item(at) => {
                    let _ = write!(text, "[{at}]");
                }
                Step::Key(at) => {
                    let _ = write!(text, "[{at}].key");
                }
                Step::Value(at) => {
                    let _ = write!(text, "[{at}].value");
                }
            }
        }
        text
    }
}

/// The term's reader: serde's deserialiser of a value from its term.
#[derive(Clone, Copy)]
struct Reader<'t, 'p> {
    /// The term read, or the list whose fields are read.
    term: &'t Term,
    /// A variant's fields, after its word, where the value read is they:
    /// a record's, a sequence's or a map's items, or the one field of any
    /// other value.
    fields: Option<&'t [Term]>,
    /// The text read, which a refusal's place is counted in.
    text: &'t str,
    /// The path to the part read.
    path: &'p Path<'p>,
}

impl<'t> Reader<'t, '_> {
    /// A reader of `term`, whole, a part of what this one reads at `path`.
    fn of<'q>(self, term: &'t Term, path: &'q Path<'q>) -> Reader<'t, 'q> {
        Reader {
            term,
            fields: None,
            text: self.text,
            path,
        }
    }

    /// `then` of the reader of a value that is one term: a variant's one
    /// field, where this one reads a variant's fields, a refusal of the
    /// field's value placed at the field, and of a field more at the first
    /// field more.
    fn alone<V>(self, then: impl FnOnce(Self) -> Result<V, NoTerm>) -> Result<V, NoTerm> {
        match self.fields {
            None => then(self),
            Some([field]) => {
                let reader = self.of(field, self.path);
                then(reader).map_err(|refusal| refusal.placed(&reader))
            }
            Some(fields @ [_, surplus, ..]) => Err(self
                .of(surplus, self.path)
                .refused(fields_counted(fields.len(), 1))),
            Some([]) => Err(self.refused(fields_counted(0, 1))),
        }
    }

    /// Where the term read begins.
    fn location(&self) -> Location {
        location(self.text, self.term.at)
    }

    /// The refusal of the term read, which `why` says of it.
    fn refused(&self, why: impl Into<String>) -> NoTerm {
        NoTerm {
            at: self.location(),
            path: self.path.text(),
            why: why.into(),
        }
    }

    /// The atom read.
    fn atom(self) -> Result<&'t str, NoTerm> {
        self.alone(|reader| match &reader.term.shape {
            Shape::Atom(atom) => Ok(atom.as_str()),
            Shape::List(_) => Err(reader.refused("a list where an atom is written")),
        })
    }

    /// The items of the list read: a variant's fields, or a list's terms.
    fn items(self) -> Result<&'t [Term], NoTerm> {
        match (self.fields, &self.term.shape) {
            (Some(fields), _) => Ok(fields),
            (None, Shape::List(items)) => Ok(items),
            (None, Shape::Atom(_)) => Err(self.refused("an atom where a list is written")),
        }
    }

    /// The fields of a record named `name`: a variant's fields, whose word
    /// stands for the name, or a list's terms after its head.
    fn record(self, name: &str) -> Result<&'t [Term], NoTerm> {
        match (self.fields, &self.term.shape) {
            (Some(fields), _) => Ok(fields),
            (None, Shape::List(items)) if matches!(items.first(), Some(Term { shape: Shape::Atom(head), .. }) if head == name) => {
                Ok(&items[1..])
            }
            (None, _) => Err(self.refused(format!(
                "{} where a list headed by {name} is written",
                self.term.kind()
            ))),
        }
    }

    /// `items` given to `visitor` as a sequence, `wanted` of them where
    /// their number is fixed, each named by `names` where it has a name,
    /// and every one read: an item more refused where it stands.
    fn sequence<V: Visitor<'t>>(
        self,
        items: &'t [Term],
        wanted: Option<usize>,
        names: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, NoTerm> {
        let mut sequence = Items {
            reader: self,
            left: items.iter(),
            wanted,
            names,
            read: 0,
        };
        let value = visitor.visit_seq(&mut sequence)?;
        match sequence.left.next() {
            None => Ok(value),
            Some(surplus) => Err(self
                .of(surplus, self.path)
                .refused(fields_counted(items.len(), sequence.read))),
        }
    }

    /// The number the atom read spells in decimal without a sign or a
    /// leading zero, which `bits` bits hold.
    fn unsigned<T: FromStr>(self, bits: u32) -> Result<T, NoTerm> {
        decimal(self.atom()?).ok_or_else(|| {
            self.refused(format!(
                "an atom that is no number in decimal without a leading zero that {bits} bits \
                 hold"
            ))
        })
    }

    /// The integer the atom read spells in decimal, a `-` before a
    /// negative one, without a leading zero or a `+`, which `bits` bits
    /// hold.
    fn signed<T: FromStr>(self, bits: u32) -> Result<T, NoTerm> {
        let atom = self.atom()?;
        let magnitude = atom.strip_prefix('-').unwrap_or(atom);
        decimal::<u128>(magnitude)
            .filter(|&magnitude| !(atom.starts_with('-') && magnitude == 0))
            .and_then(|_| atom.parse().ok())
            .ok_or_else(|| {
                self.refused(format!(
                    "an atom that is no integer in decimal without a leading zero that {bits} \
                     bits hold"
                ))
            })
    }
}

impl<'t> Deserializer<'t> for Reader<'t, '_> {
    type Error = NoTerm;

    fn deserialize_any<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        // A variant's fields, but one, are the items of a sequence its
        // writer flattened into them; its one field is the value.
        if let Some(fields) = self.fields.filter(|fields| fields.len() != 1) {
            return self.sequence(fields, None, &[], visitor);
        }
        self.alone(|reader| match &reader.term.shape {
            Shape::Atom(atom) => visitor.visit_borrowed_str(atom),
            Shape::List(items) => reader.sequence(items, None, &[], visitor),
        })
    }

    fn deserialize_bool<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        self.alone(|reader| match reader.atom()? {
            "yes" => visitor.visit_bool(true),
            "no" => visitor.visit_bool(false),
            _ => Err(reader.refused("an atom that is neither yes nor no")),
        })
    }

    fn deserialize_i8<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        self.alone(|reader| visitor.visit_i8(reader.signed(8)?))
    }

    fn deserialize_i16<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        self.alone(|reader| visitor.visit_i16(reader.signed(16)?))
    }

    fn deserialize_i32<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        self.alone(|reader| visitor.visit_i32(reader.signed(32)?))
    }

    fn deserialize_i64<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        self.alone(|reader| visitor.visit_i64(reader.signed(64)?))
    }

    fn deserialize_u8<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        self.alone(|reader| visitor.visit_u8(reader.unsigned(8)?))
    }

    fn deserialize_u16<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        self.alone(|reader| visitor.visit_u16(reader.unsigned(16)?))
    }

    fn deserialize_u32<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        self.alone(|reader| visitor.visit_u32(reader.unsigned(32)?))
    }

    fn deserialize_u64<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        self.alone(|reader| visitor.visit_u64(reader.unsigned(64)?))
    }

    fn deserialize_f32<V: Visitor<'t>>(self, _: V) -> Result<V::Value, NoTerm> {
        Err(self.refused(NO_FLOAT))
    }

    fn deserialize_f64<V: Visitor<'t>>(self, _: V) -> Result<V::Value, NoTerm> {
        Err(self.refused(NO_FLOAT))
    }

    fn deserialize_char<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        self.alone(|reader| {
            let mut characters = reader.atom()?.chars();
            match (characters.next(), characters.next()) {
                (Some(character), None) => visitor.visit_char(character),
                _ => Err(reader.refused("an atom that is not one character")),
            }
        })
    }

    fn deserialize_str<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        self.alone(|reader| visitor.visit_borrowed_str(reader.atom()?))
    }

    fn deserialize_string<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        self.deserialize_str(visitor)
    }

    fn deserialize_bytes<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        self.alone(|reader| {
            let atom = reader.atom()?;
            match atomos_hexadecimal::decode(atom) {
                Ok(bytes) => visitor.visit_byte_buf(bytes),
                Err(_) => Err(reader
                    .refused("an atom that is not lower-case hexadecimal digits, two to a byte")),
            }
        })
    }

    fn deserialize_byte_buf<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        self.deserialize_bytes(visitor)
    }

    fn deserialize_option<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        self.alone(|reader| match &reader.term.shape {
            Shape::List(items) if items.is_empty() => visitor.visit_none(),
            Shape::List(items) if items.len() == 1 => {
                let some = reader.of(&items[0], reader.path);
                visitor
                    .visit_some(some)
                    .map_err(|refusal| refusal.placed(&some))
            }
            Shape::List(items) => Err(reader.refused(format!(
                "a list of {} where a list of none or one term is written",
                terms(items.len())
            ))),
            Shape::Atom(_) => {
                Err(reader.refused("an atom where a list of none or one term is written"))
            }
        })
    }

    fn deserialize_unit<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        self.alone(|reader| match &reader.term.shape {
            Shape::List(items) if items.is_empty() => visitor.visit_unit(),
            _ => Err(reader.refused(format!("{} where () is written", reader.term.kind()))),
        })
    }

    fn deserialize_unit_struct<V: Visitor<'t>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, NoTerm> {
        self.alone(|reader| match &reader.term.shape {
            Shape::Atom(atom) if atom == name => visitor.visit_unit(),
            Shape::Atom(_) => {
                Err(reader.refused(format!("another word where the word {name} is written")))
            }
            Shape::List(_) => Err(reader.refused(format!(
                "{} where the word {name} is written",
                reader.term.kind()
            ))),
        })
    }

    fn deserialize_newtype_struct<V: Visitor<'t>>(
        self,
        _: &'static str,
        visitor: V,
    ) -> Result<V::Value, NoTerm> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        self.sequence(self.items()?, None, &[], visitor)
    }

    fn deserialize_tuple<V: Visitor<'t>>(
        self,
        length: usize,
        visitor: V,
    ) -> Result<V::Value, NoTerm> {
        self.sequence(self.items()?, Some(length), &[], visitor)
    }

    fn deserialize_tuple_struct<V: Visitor<'t>>(
        self,
        name: &'static str,
        length: usize,
        visitor: V,
    ) -> Result<V::Value, NoTerm> {
        self.sequence(self.record(name)?, Some(length), &[], visitor)
    }

    fn deserialize_map<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        visitor.visit_map(Entries {
            reader: self,
            left: self.items()?.iter(),
            value: None,
            read: 0,
        })
    }

    fn deserialize_struct<V: Visitor<'t>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, NoTerm> {
        self.sequence(self.record(name)?, Some(fields.len()), fields, visitor)
    }

    fn deserialize_enum<V: Visitor<'t>>(
        self,
        _: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, NoTerm> {
        self.alone(|reader| {
            let (word, fields) = match &reader.term.shape {
                Shape::Atom(word) => (word, None),
                Shape::List(items) => match items.split_first() {
                    Some((
                        Term {
                            shape: Shape::Atom(word),
                            ..
                        },
                        fields,
                    )) => (word, Some(fields)),
                    _ => {
                        return Err(reader.refused(format!(
                            "{} where a word or a list headed by one is written",
                            reader.term.kind()
                        )));
                    }
                },
            };
            visitor.visit_enum(Variant {
                reader,
                word: word.as_str(),
                known: variants
                    .iter()
                    .copied()
                    .find(|variant| *variant == word.as_str()),
                fields,
            })
        })
    }

    fn deserialize_identifier<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        self.deserialize_str(visitor)
    }

    fn deserialize_ignored_any<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        self.deserialize_any(visitor)
    }
}

/// A list's items, read one by one.
struct Items<'t, 'p> {
    /// The reader of the list, which a refusal names.
    reader: Reader<'t, 'p>,
    /// The items not read yet.
    left: std::slice::Iter<'t, Term>,
    /// How many items there are to be, where their number is fixed.
    wanted: Option<usize>,
    /// The items' names, a record's fields', where they have them.
    names: &'static [&'static str],
    /// How many are read.
    read: usize,
}

impl<'t> SeqAccess<'t> for Items<'t, '_> {
    type Error = NoTerm;

    fn next_element_seed<T: DeserializeSeed<'t>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, NoTerm> {
        match self.left.next() {
            Some(item) => {
                let step = self
                    .names
                    .get(self.read)
                    .map_or(Step::Item(self.read), |name| Step::Field(name));
                self.read += 1;
                let path = self.reader.path.then(step);
                let reader = self.reader.of(item, &path);
                seed.deserialize(reader)
                    .map(Some)
                    .map_err(|refusal| refusal.placed(&reader))
            }
            None => match self.wanted {
                Some(wanted) if self.read < wanted => {
                    Err(self.reader.refused(fields_counted(self.read, wanted)))
                }
                _ => Ok(None),
            },
        }
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.left.len())
    }
}

/// A map's entries, each the list of its key and its value, read one by
/// one.
struct Entries<'t, 'p> {
    /// The reader of the map, which a refusal's path starts from.
    reader: Reader<'t, 'p>,
    /// The entries not read yet.
    left: std::slice::Iter<'t, Term>,
    /// The value of the entry whose key was read last.
    value: Option<&'t Term>,
    /// How many entries are read.
    read: usize,
}

impl<'t> MapAccess<'t> for Entries<'t, '_> {
    type Error = NoTerm;

    fn next_key_seed<K: DeserializeSeed<'t>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, NoTerm> {
        let Some(entry) = self.left.next() else {
            return Ok(None);
        };
        let at = self.read;
        self.read += 1;
        match &entry.shape {
            Shape::List(pair) if pair.len() == 2 => {
                self.value = Some(&pair[1]);
                let path = self.reader.path.then(Step::Key(at));
                let reader = self.reader.of(&pair[0], &path);
                seed.deserialize(reader)
                    .map(Some)
                    .map_err(|refusal| refusal.placed(&reader))
            }
            _ => {
                let path = self.reader.path.then(Step::Item(at));
                let found = match &entry.shape {
                    Shape::List(items) => format!("a list of {}", terms(items.len())),
                    Shape::Atom(_) => "an atom".to_owned(),
                };
                Err(self.reader.of(entry, &path).refused(format!(
                    "{found} where the list of a key and its value is written"
                )))
            }
        }
    }

    fn next_value_seed<V: DeserializeSeed<'t>>(&mut self, seed: V) -> Result<V::Value, NoTerm> {
        match self.value.take() {
            Some(value) => {
                let path = self.reader.path.then(Step::Value(self.read - 1));
                let reader = self.reader.of(value, &path);
                seed.deserialize(reader)
                    .map_err(|refusal| refusal.placed(&reader))
            }
            None => Err(NoTerm::new("a map's value is read before its key")),
        }
    }
}

/// A variant: its word, and its fields where it has any.
struct Variant<'t, 'p> {
    /// The reader of its term, which a refusal names.
    reader: Reader<'t, 'p>,
    /// The word read.
    word: &'t str,
    /// The word as its enum names it, where it is one of its variants': a
    /// refusal's path names the variant by this, never by what was read.
    known: Option<&'static str>,
    fields: Option<&'t [Term]>,
}

impl<'t> EnumAccess<'t> for Variant<'t, '_> {
    type Error = NoTerm;
    type Variant = Self;

    fn variant_seed<W: DeserializeSeed<'t>>(self, seed: W) -> Result<(W::Value, Self), NoTerm> {
        let word = seed.deserialize(BorrowedStrDeserializer::<NoTerm>::new(self.word))?;
        Ok((word, self))
    }
}

impl<'t> VariantAccess<'t> for Variant<'t, '_> {
    type Error = NoTerm;

    fn unit_variant(self) -> Result<(), NoTerm> {
        match self.fields {
            None => Ok(()),
            Some(_) => Err(self.reader.refused(format!(
                "a list where the word {} stands alone",
                self.known.unwrap_or("of the variant")
            ))),
        }
    }

    fn newtype_variant_seed<T: DeserializeSeed<'t>>(self, seed: T) -> Result<T::Value, NoTerm> {
        let path = self.path();
        let fields = self.fields(&path)?;
        seed.deserialize(fields)
            .map_err(|refusal| refusal.placed(&fields))
    }

    fn tuple_variant<V: Visitor<'t>>(self, length: usize, visitor: V) -> Result<V::Value, NoTerm> {
        let path = self.path();
        let fields = self.fields(&path)?;
        fields
            .sequence(fields.items()?, Some(length), &[], visitor)
            .map_err(|refusal| refusal.placed(&fields))
    }

    fn struct_variant<V: Visitor<'t>>(
        self,
        names: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, NoTerm> {
        let path = self.path();
        let fields = self.fields(&path)?;
        fields
            .sequence(fields.items()?, Some(names.len()), names, visitor)
            .map_err(|refusal| refusal.placed(&fields))
    }
}

impl<'t, 'p> Variant<'t, 'p> {
    /// The path to its fields: one step further, by its word as its enum
    /// names it.
    fn path(&self) -> Path<'p> {
        let reader = self.reader;
        self.known
            .map_or(*reader.path, |word| reader.path.then(Step::Variant(word)))
    }

    /// The reader of its fields, after its word, at `path`.
    fn fields<'q>(&self, path: &'q Path<'q>) -> Result<Reader<'t, 'q>, NoTerm> {
        match self.fields {
            Some(fields) => Ok(Reader {
                term: self.reader.term,
                fields: Some(fields),
                text: self.reader.text,
                path,
            }),
            None => Err(self.reader.refused(format!(
                "the word {} alone where its fields follow it",
                self.known.unwrap_or("of the variant")
            ))),
        }
    }
}

/// The refusal of a floating-point number, which has no one text.
const NO_FLOAT: &str = "a floating-point number has no term: it has no one text";

/// How many fields were read, said against how many are written: too few
/// or too many.
fn fields_counted(read: usize, written: usize) -> String {
    let fewer = if read < written { "few" } else { "many" };
    format!("too {fewer} fields: {read}, where {written} written")
}

/// `count` terms, in words.
fn terms(count: usize) -> String {
    match count {
        1 => "one term".to_owned(),
        _ => format!("{count} terms"),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fmt;

    use atomos_text_location::Location;
    use serde::de::{self, Deserializer, IgnoredAny, MapAccess, Visitor};
    use serde::ser::{self, Serializer};
    use serde::{Deserialize, Serialize};

    use super::{Entries, NoTerm, Path, Reader, Shape, Term, Writer, read, text};

    fn atom(text: &str) -> Term {
        Term {
            at: 0,
            shape: Shape::Atom(text.to_owned()),
        }
    }

    fn list(items: Vec<Term>) -> Term {
        Term {
            at: 0,
            shape: Shape::List(items),
        }
    }

    /// `term` as though made rather than read: every term at nought.
    fn placeless(term: &Term) -> Term {
        Term {
            at: 0,
            shape: match &term.shape {
                Shape::Atom(atom) => Shape::Atom(atom.clone()),
                Shape::List(items) => Shape::List(items.iter().map(placeless).collect()),
            },
        }
    }

    /// Where each term of `term` begins, in the order its text writes them.
    fn starts(term: &Term) -> Vec<usize> {
        let mut found = vec![term.at];
        if let Shape::List(items) = &term.shape {
            found.extend(items.iter().flat_map(starts));
        }
        found
    }

    /// Verifies: REQ-RESOURCE-13. Technique: partition. Oracle: relation (the
    /// round trip).
    #[test]
    fn a_term_has_one_text_and_reads_back_as_itself() {
        // Syntax: every production -- a bare atom, a quoted one with each
        // escape, an empty atom, an empty list, nested lists. Oracle: the
        // module's grammar, written out.
        let cases = [
            (atom("x"), "x"),
            (atom(""), "\"\""),
            (atom("a b"), "\"a b\""),
            (atom("say \"hi\" \\ there"), "\"say \\\"hi\\\" \\\\ there\""),
            (atom("(x)"), "\"(x)\""),
            (atom("Gr\u{fc}\u{df}e"), "\"Gr\u{fc}\u{df}e\""),
            (list(Vec::new()), "()"),
            (
                list(vec![
                    atom("file"),
                    atom("/etc/x"),
                    list(vec![atom("a"), atom("")]),
                ]),
                "(file /etc/x (a \"\"))",
            ),
        ];
        for (term, text) in cases {
            assert_eq!(
                Term::read(text).map(|read| placeless(&read)),
                Ok(term),
                "{text}"
            );
        }
        // Where each term begins, which a refusal's column is counted
        // from: the list, its head, its path, the inner list and its atoms.
        assert_eq!(
            Term::read("(file /etc/x (a \"\"))").map(|read| starts(&read)),
            Ok(vec![0, 1, 6, 13, 14, 16])
        );
    }

    /// Verifies: REQ-RESOURCE-13. Technique: syntax, each production mutated
    /// once; boundary value analysis over the depth. Oracle: specification.
    #[test]
    fn a_text_that_is_no_term_or_a_second_spelling_is_refused_saying_why() {
        // Syntax, each production mutated once. Oracle: the grammar, and
        // the column of the character the reader refuses at -- where the
        // term it cannot read begins, or the character that breaks it.
        let deep = format!("{}{}", "(".repeat(49), ")".repeat(49));
        let cases = [
            ("", 1, "a term is expected"),
            (" x", 1, "a term is expected"),
            ("(x  y)", 4, "a term is expected"),
            ("( x)", 2, "a term is expected"),
            ("(x )", 4, "a term is expected"),
            (
                "(x",
                3,
                "a list's terms are not separated by one space and closed",
            ),
            (
                "(x\ty)",
                3,
                "a list's terms are not separated by one space and closed",
            ),
            ("\"x", 1, "a quoted atom is not closed"),
            ("\"\u{e9}\\nb\"", 3, "a backslash escapes neither \" nor \\"),
            ("\"a\\", 3, "a backslash escapes neither \" nor \\"),
            ("\"a\u{7}b\"", 3, "an atom holds a control character"),
            ("\"x\"", 1, "an atom is quoted that is written bare"),
            ("x y", 2, "something follows the term"),
            ("x)", 2, "something follows the term"),
            (&deep, 49, "its lists nest deeper than 48"),
        ];
        for (text, column, why) in cases {
            let refused = Term::read(text);
            assert_eq!(
                refused
                    .as_ref()
                    .map_err(|refusal| (refusal.at.column(), refusal.why.clone())),
                Err((column, format!("no term: {why}"))),
                "{text:?}"
            );
            assert_eq!(
                refused.map_err(|refusal| refusal.to_string()),
                Err(format!("line 1, column {column}: no term: {why}")),
                "{text:?}"
            );
        }
        let deepest = format!("{}{}", "(".repeat(48), ")".repeat(48));
        assert!(Term::read(&deepest).is_ok());
    }

    /// A record without fields' names in its term.
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    #[serde(rename = "mark")]
    struct Mark;

    /// A newtype.
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    struct Wrapped(String);

    /// A record of two unnamed fields.
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    #[serde(rename = "pair")]
    struct Pair(u8, u8);

    /// Every kind of variant.
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    #[serde(rename_all = "lowercase")]
    enum Figure {
        Dot,
        Circle(u8),
        Line(u8, u8),
        Box { width: u8, height: u8 },
    }

    /// A record of every kind of value of serde's data model that has a
    /// term.
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    #[serde(rename = "every")]
    struct Every {
        truth: bool,
        small: i8,
        short: i16,
        integer: i32,
        long: i64,
        byte: u8,
        unsigned_short: u16,
        unsigned: u32,
        unsigned_long: u64,
        character: char,
        text: String,
        #[serde(with = "super::digest")]
        digest: [u8; 32],
        nothing: (),
        mark: Mark,
        wrapped: Wrapped,
        tuple: (u8, String),
        pair: Pair,
        none: Option<u8>,
        some: Option<u8>,
        list: Vec<u8>,
        map: BTreeMap<String, u8>,
        shapes: Vec<Figure>,
    }

    /// A variant holding each kind of value, whose term is its word and
    /// the value's fields.
    #[derive(Debug, PartialEq, Serialize, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    enum Held {
        Truth(bool),
        Small(i8),
        Short(i16),
        Integer(i32),
        Long(i64),
        Byte(u8),
        UnsignedShort(u16),
        Unsigned(u32),
        UnsignedLong(u64),
        Character(char),
        Text(String),
        Digest(#[serde(with = "super::digest")] [u8; 32]),
        Nothing(()),
        Mark(Mark),
        Wrapped(Wrapped),
        Tuple((u8, String)),
        Pair(Pair),
        Optional(Option<u8>),
        List(Vec<u8>),
        Map(BTreeMap<String, u8>),
        Shape(Figure),
        Every(Box<Every>),
        Nested(Box<Held>),
    }

    fn every() -> Every {
        Every {
            truth: true,
            small: -8,
            short: -16,
            integer: -32,
            long: i64::MIN,
            byte: u8::MAX,
            unsigned_short: 16,
            unsigned: 32,
            unsigned_long: u64::MAX,
            character: '\u{e9}',
            text: "a b".to_owned(),
            digest: [0xab; 32],
            nothing: (),
            mark: Mark,
            wrapped: Wrapped("w".to_owned()),
            tuple: (1, "one".to_owned()),
            pair: Pair(1, 2),
            none: None,
            some: Some(7),
            list: vec![1, 2],
            map: [("k".to_owned(), 1), ("l".to_owned(), 2)]
                .into_iter()
                .collect(),
            shapes: vec![
                Figure::Dot,
                Figure::Circle(3),
                Figure::Line(1, 2),
                Figure::Box {
                    width: 4,
                    height: 5,
                },
            ],
        }
    }

    /// Verifies: REQ-RESOURCE-13. Technique: partition, every kind of value
    /// of serde's data model, whole and as a variant's fields. Oracle: the
    /// module's mapping of serde's data model, written out, and relation
    /// (the round trip).
    #[test]
    fn every_kind_of_value_has_its_term_and_reads_back_as_itself() {
        let digest = "ab".repeat(32);
        let every_text = format!(
            "(every yes -8 -16 -32 -9223372036854775808 255 16 32 18446744073709551615 \
             \"\u{e9}\" \"a b\" {digest} () mark w (1 one) (pair 1 2) () (7) (1 2) ((k 1) (l 2)) \
             (dot (circle 3) (line 1 2) (box 4 5)))"
        );
        assert_eq!(text(&every()), every_text);
        assert_eq!(read::<Every>(&every_text), Ok(every()));
        let cases = [
            (Held::Truth(false), "(truth no)".to_owned()),
            (Held::Small(i8::MIN), "(small -128)".to_owned()),
            (Held::Short(i16::MAX), "(short 32767)".to_owned()),
            (Held::Integer(0), "(integer 0)".to_owned()),
            (
                Held::Long(i64::MAX),
                "(long 9223372036854775807)".to_owned(),
            ),
            (Held::Byte(0), "(byte 0)".to_owned()),
            (
                Held::UnsignedShort(u16::MAX),
                "(unsigned-short 65535)".to_owned(),
            ),
            (Held::Unsigned(u32::MAX), "(unsigned 4294967295)".to_owned()),
            (Held::UnsignedLong(1), "(unsigned-long 1)".to_owned()),
            (Held::Character(')'), "(character \")\")".to_owned()),
            (Held::Text(String::new()), "(text \"\")".to_owned()),
            (
                Held::Digest([0; 32]),
                format!("(digest {})", "00".repeat(32)),
            ),
            (Held::Nothing(()), "(nothing ())".to_owned()),
            (Held::Mark(Mark), "(mark mark)".to_owned()),
            (
                Held::Wrapped(Wrapped("x".to_owned())),
                "(wrapped x)".to_owned(),
            ),
            (Held::Tuple((1, "a".to_owned())), "(tuple 1 a)".to_owned()),
            (Held::Pair(Pair(1, 2)), "(pair 1 2)".to_owned()),
            (Held::Optional(None), "(optional ())".to_owned()),
            (Held::Optional(Some(1)), "(optional (1))".to_owned()),
            (Held::List(Vec::new()), "(list)".to_owned()),
            (Held::List(vec![1, 2]), "(list 1 2)".to_owned()),
            (
                Held::Map([("a".to_owned(), 1)].into_iter().collect()),
                "(map (a 1))".to_owned(),
            ),
            (Held::Shape(Figure::Dot), "(shape dot)".to_owned()),
            (
                Held::Shape(Figure::Circle(1)),
                "(shape (circle 1))".to_owned(),
            ),
            (Held::Every(Box::new(every())), every_text.clone()),
            (
                Held::Nested(Box::new(Held::List(vec![1]))),
                "(nested (list 1))".to_owned(),
            ),
        ];
        for (held, written) in cases {
            assert_eq!(text(&held), written);
            assert_eq!(read::<Held>(&written), Ok(held), "{written}");
        }
    }

    /// Verifies: REQ-RESOURCE-13, REQ-RESOURCE-14. Technique: differential
    /// -- every term the writer before serde wrote in the tests of
    /// atomos-composition, -modulekit, -modules, -engine and -config
    /// (termserde, on 0e1ce673f80), each kind of value, those of ASCII
    /// letters alone: a fixture is English (section 1), and an atom of other
    /// letters is quoted as `every_kind_of_value_has_its_term_and_reads_back_as_itself`
    /// and `a_term_has_one_text_and_reads_back_as_itself` pin it. Oracle: the
    /// known answer, each read and written again byte for byte. It pins the
    /// grammar and the words -- a text is a fixed point of the reader and the
    /// writer --, not which value a text stands for: two fields of one shape
    /// swapped would still read back as themselves. That a value has the
    /// text it had, and so every key made of it, is pinned field by field by
    /// `a_resource_s_text_is_its_kind_s_word_and_its_fields_in_order` and
    /// `a_provenance_s_text_is_its_frames_outermost_first`
    /// (tests/declaration.rs), `every_read_s_text_is_its_word_and_what_it_reads`
    /// (footprint.rs) and `a_request_s_text_is_its_fields_in_order` (effect.rs).
    #[test]
    fn every_term_the_writer_before_serde_wrote_is_written_again_byte_for_byte() {
        let corpus = include_str!("../tests/fixtures/terms/corpus.tsv");
        let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
        for line in corpus.lines() {
            let (kind, written) = line
                .split_once('\t')
                .unwrap_or_else(|| panic!("{line} is no line of the corpus"));
            let again = match kind {
                "resource" => crate::Resource::read(written).map(|value| value.canonical()),
                "effect" => crate::Effect::read(written).map(|value| value.canonical()),
                "provenance" => read::<crate::Provenance>(written).map(|value| text(&value)),
                "read" => read::<crate::Read>(written).map(|value| text(&value)),
                other => panic!("{other} is no kind of the corpus"),
            };
            assert_eq!(again.as_deref(), Ok(written), "{kind}");
            *kinds.entry(kind).or_default() += 1;
        }
        let counted = [
            ("effect", 19),
            ("provenance", 29),
            ("read", 16),
            ("resource", 913),
        ];
        assert_eq!(kinds, counted.into_iter().collect());
    }

    /// Verifies: REQ-RESOURCE-13, REQ-RESOURCE-85. Technique: error guessing
    /// -- the terms the writer before serde wrote with a quote in a
    /// download's URL, which the corpus above held until atomos-uri's one
    /// reader of URI references read every https URL (block uriref).
    /// Oracle: specification (RFC 3986 section 2: a quote is no character
    /// of a URI), the refusal said by its place, never by the URL.
    #[test]
    fn a_download_whose_url_holds_a_quote_is_refused_as_no_uri() {
        for name in ["a", "b", "kea", "root"] {
            let written = format!(r#"(download {name} "https://a/\"b\"")"#);
            let refusal = crate::Resource::read(&written).expect_err("a quote is no URI's");
            // Placed at the URL, which it never says (REQ-RESOURCE-85).
            assert_eq!(
                atomos_error::said(&refusal),
                format!(
                    "line 1, column {}, at download.url: the value is no https URL: it is no \
                     URI by RFC 3986's grammar",
                    12 + name.len()
                ),
                "{written}"
            );
        }
    }

    /// The refusal of `written` read as a `T`.
    fn refused<T: de::DeserializeOwned + fmt::Debug>(written: &str) -> String {
        match read::<T>(written) {
            Ok(value) => panic!("{written} read as {value:?}"),
            Err(refusal) => atomos_error::said(&refusal),
        }
    }

    /// A reader's refusal of a text.
    type Refusal = fn(&str) -> String;

    /// Verifies: REQ-RESOURCE-13, REQ-RESOURCE-85. Technique: boundary
    /// value analysis -- each integer one past its type's ends, a second
    /// spelling of each number and truth value. Oracle: the module's
    /// mapping, which has one spelling of each value, and each refusal
    /// naming the kind of the part refused, never its text.
    #[test]
    fn a_number_or_a_truth_value_in_another_spelling_is_refused_by_its_kind() {
        let float = "a floating-point number has no term: it has no one text";
        let integer = |bits| {
            format!(
                "an atom that is no integer in decimal without a leading zero that {bits} bits hold"
            )
        };
        let number = |bits| {
            format!(
                "an atom that is no number in decimal without a leading zero that {bits} bits hold"
            )
        };
        let cases: [(&str, Refusal, String); 13] = [
            (
                "maybe",
                refused::<bool>,
                "an atom that is neither yes nor no".to_owned(),
            ),
            ("-0", refused::<i64>, integer(64)),
            ("+1", refused::<i8>, integer(8)),
            ("-01", refused::<i16>, integer(16)),
            ("2147483648", refused::<i32>, integer(32)),
            ("-", refused::<i64>, integer(64)),
            ("256", refused::<u8>, number(8)),
            ("01", refused::<u16>, number(16)),
            ("-1", refused::<u32>, number(32)),
            ("18446744073709551616", refused::<u64>, number(64)),
            ("1", refused::<f32>, float.to_owned()),
            ("1", refused::<f64>, float.to_owned()),
            (
                "ab",
                refused::<char>,
                "an atom that is not one character".to_owned(),
            ),
        ];
        // Each is the whole term: refused at its first column.
        for (written, refused, why) in cases {
            assert_eq!(
                refused(written),
                format!("line 1, column 1: {why}"),
                "{written}"
            );
        }
        assert_eq!(
            refused::<std::num::NonZeroU32>("0"),
            "line 1, column 1: an integer that is not a nonzero u32"
        );
    }

    /// Verifies: REQ-RESOURCE-13, REQ-RESOURCE-85. Technique: syntax --
    /// each list's and record's term mutated once. Oracle: the
    /// module's mapping, each refusal naming the kind of the part refused
    /// and what was expected, never its text.
    #[test]
    fn a_list_or_a_record_of_another_shape_is_refused_by_its_kind() {
        let cases: [(&str, Refusal, &str); 13] = [
            (
                "(a)",
                refused::<String>,
                "line 1, column 1: a list where an atom is written",
            ),
            (
                "a",
                refused::<Vec<u8>>,
                "line 1, column 1: an atom where a list is written",
            ),
            (
                "x",
                refused::<Option<u8>>,
                "line 1, column 1: an atom where a list of none or one term is written",
            ),
            (
                "(1 2)",
                refused::<Option<u8>>,
                "line 1, column 1: a list of 2 terms where a list of none or one term is written",
            ),
            (
                "x",
                refused::<()>,
                "line 1, column 1: an atom where () is written",
            ),
            (
                "other",
                refused::<Mark>,
                "line 1, column 1: another word where the word mark is written",
            ),
            (
                "(mark)",
                refused::<Mark>,
                "line 1, column 1: a list headed by a word where the word mark is written",
            ),
            (
                "(1)",
                refused::<(u8, u8)>,
                "line 1, column 1: too few fields: 1, where 2 written",
            ),
            (
                "(1 2 3)",
                refused::<(u8, u8)>,
                "line 1, column 6: too many fields: 3, where 2 written",
            ),
            (
                "(other 1 2)",
                refused::<Pair>,
                "line 1, column 1: a list headed by a word where a list headed by pair is written",
            ),
            (
                "pair",
                refused::<Pair>,
                "line 1, column 1: an atom where a list headed by pair is written",
            ),
            (
                "((a))",
                refused::<BTreeMap<String, u8>>,
                "line 1, column 2, at [0]: a list of one term where the list of a key and its \
                 value is written",
            ),
            (
                "(a)",
                refused::<BTreeMap<String, u8>>,
                "line 1, column 2, at [0]: an atom where the list of a key and its value is \
                 written",
            ),
        ];
        for (written, refused, why) in cases {
            assert_eq!(refused(written), why, "{written}");
        }
        // A field's name serde asks after, which a term never writes: the
        // fields it takes, never the one read.
        assert_eq!(
            <NoTerm as de::Error>::unknown_field("Q7SECRET", &["a", "b"]).why,
            "a field that is none of the fields a, b"
        );
        // A refusal at no place says why alone.
        assert_eq!(NoTerm::new("refused").to_string(), "refused");
    }

    /// Verifies: REQ-RESOURCE-13, REQ-RESOURCE-85. Technique: syntax --
    /// each variant's term mutated once. Oracle: the module's mapping, each
    /// refusal naming the kind of the part refused and what was expected,
    /// never its text.
    #[test]
    fn a_variant_of_another_shape_is_refused_by_its_kind() {
        let cases: [(&str, Refusal, &str); 9] = [
            (
                "((a) 1)",
                refused::<Figure>,
                "line 1, column 1: a list headed by a list where a word or a list headed by one \
                 is written",
            ),
            (
                "()",
                refused::<Figure>,
                "line 1, column 1: an empty list where a word or a list headed by one is written",
            ),
            (
                "(dot)",
                refused::<Figure>,
                "line 1, column 1: a list where the word dot stands alone",
            ),
            (
                "circle",
                refused::<Figure>,
                "line 1, column 1: the word circle alone where its fields follow it",
            ),
            (
                "line",
                refused::<Figure>,
                "line 1, column 1: the word line alone where its fields follow it",
            ),
            (
                "box",
                refused::<Figure>,
                "line 1, column 1: the word box alone where its fields follow it",
            ),
            (
                "(box 1)",
                refused::<Figure>,
                "line 1, column 1, at box: too few fields: 1, where 2 written",
            ),
            (
                "(byte)",
                refused::<Held>,
                "line 1, column 1, at byte: too few fields: 0, where 1 written",
            ),
            (
                "(byte 1 2)",
                refused::<Held>,
                "line 1, column 9, at byte: too many fields: 2, where 1 written",
            ),
        ];
        for (written, refused, why) in cases {
            assert_eq!(refused(written), why, "{written}");
        }
        assert_eq!(
            refused::<Held>("(digest zz)"),
            "line 1, column 9, at digest: an atom that is not lower-case hexadecimal digits, two \
             to a byte"
        );
        assert_eq!(
            refused::<Held>("(digest abcd)"),
            "line 1, column 9, at digest: its length is 2, not that of a SHA-256 digest of 32 bytes"
        );
        assert_eq!(
            refused::<Held>("(round 1)"),
            "line 1, column 1: a word that is none of the words truth, small, short, integer, \
             long, byte, unsigned-short, unsigned, unsigned-long, character, text, digest, \
             nothing, mark, wrapped, tuple, pair, optional, list, map, shape, every, nested"
        );
    }

    /// Verifies: REQ-RESOURCE-85. Technique: partition -- a part refused at
    /// every kind of step: a record's field, a variant, an item, a map's
    /// key and its value, a value's own refusal, the whole. Oracle: the
    /// module's mapping, the path made of the names the types give and the
    /// column where the part begins.
    #[test]
    fn a_refusal_names_the_path_and_the_column_of_the_part_refused() {
        let said = |written: &str| {
            let refusal = read::<Held>(written).expect_err(written);
            (atomos_error::said(&refusal), refusal.path)
        };
        let cases = [
            (
                "(shape (box x 5))",
                "line 1, column 13, at shape.box.width: an atom that is no number in decimal \
                 without a leading zero that 8 bits hold",
                "shape.box.width",
            ),
            (
                "(list 1 x)",
                "line 1, column 9, at list[1]: an atom that is no number in decimal without a \
                 leading zero that 8 bits hold",
                "list[1]",
            ),
            (
                "(map ((k) 1))",
                "line 1, column 7, at map[0].key: a list where an atom is written",
                "map[0].key",
            ),
            (
                "(map (k x))",
                "line 1, column 9, at map[0].value: an atom that is no number in decimal \
                 without a leading zero that 8 bits hold",
                "map[0].value",
            ),
            (
                "(optional (x))",
                "line 1, column 12, at optional: an atom that is no number in decimal without a \
                 leading zero that 8 bits hold",
                "optional",
            ),
            (
                "(byte 1 2)",
                "line 1, column 9, at byte: too many fields: 2, where 1 written",
                "byte",
            ),
            (
                "(tuple 1 a b)",
                "line 1, column 12, at tuple: too many fields: 3, where 2 written",
                "tuple",
            ),
            (
                "(round 1)",
                "line 1, column 1: a word that is none of the words truth, small, short, integer, \
                 long, byte, unsigned-short, unsigned, unsigned-long, character, text, digest, \
                 nothing, mark, wrapped, tuple, pair, optional, list, map, shape, every, nested",
                "",
            ),
        ];
        for (written, message, path) in cases {
            assert_eq!(
                said(written),
                (message.to_owned(), path.to_owned()),
                "{written}"
            );
        }
        // A value's own refusal, which knows no place, said where it was
        // read.
        assert_eq!(
            read::<Vec<Filled>>("(a \"\")").map_err(|refusal| refusal.to_string()),
            Err("line 1, column 4, at [1]: it is empty".to_owned())
        );
        // An item of a tuple variant's, refused where it stands.
        assert_eq!(
            read::<Figure>("(line 1 x)").map_err(|refusal| atomos_error::said(&refusal)),
            Err(
                "line 1, column 9, at line[1]: an atom that is no number in decimal without a \
                 leading zero that 8 bits hold"
                    .to_owned()
            )
        );
        // A place said in its parts: the line and the column where they are
        // known, the path where it is not the whole value's.
        assert_eq!(super::said(Location::UNKNOWN, "a.b", "why"), "at a.b: why");
        assert_eq!(super::said(Location::UNKNOWN, "", "why"), "why");
    }

    /// A text that is not empty, refused by its own reader as a type of
    /// the vocabulary refuses.
    #[derive(Debug, PartialEq, Deserialize)]
    #[serde(try_from = "String")]
    struct Filled(String);

    impl TryFrom<String> for Filled {
        type Error = &'static str;

        fn try_from(text: String) -> Result<Self, &'static str> {
            if text.is_empty() {
                return Err("it is empty");
            }
            Ok(Self(text))
        }
    }

    /// A visitor that says what it is given as text.
    struct Said;

    impl Visitor<'_> for Said {
        type Value = String;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a text")
        }

        fn visit_str<E: de::Error>(self, text: &str) -> Result<String, E> {
            Ok(text.to_owned())
        }

        fn visit_byte_buf<E: de::Error>(self, bytes: Vec<u8>) -> Result<String, E> {
            Ok(atomos_hexadecimal::encode(bytes))
        }
    }

    /// Verifies: REQ-RESOURCE-13. Technique: partition over the ways serde
    /// asks a deserialiser that the vocabulary's derives do not: a
    /// variant's name, a value passed over, an owned byte string, any
    /// value. Oracle: the module's mapping.
    #[test]
    fn a_name_a_value_passed_over_and_any_value_are_read_by_the_same_terms() {
        let word = atom("dot");
        let list = list(vec![atom("a"), list(Vec::new())]);
        let whole = Path { up: None };
        let reader = |term| Reader {
            term,
            fields: None,
            text: "",
            path: &whole,
        };
        assert_eq!(
            reader(&word).deserialize_identifier(Said),
            Ok("dot".to_owned())
        );
        let digits = atom("abcd");
        assert_eq!(
            reader(&digits).deserialize_byte_buf(Said),
            Ok("abcd".to_owned())
        );
        assert_eq!(reader(&word).deserialize_any(Said), Ok("dot".to_owned()));
        assert_eq!(
            reader(&list).deserialize_any(Said),
            Err(NoTerm::new("found a sequence where a text is written"))
        );
        assert_eq!(read::<IgnoredAny>("(a (b \"c d\") ())"), Ok(IgnoredAny));
        let mut entries = Entries {
            reader: reader(&list),
            left: [].iter(),
            value: None,
            read: 0,
        };
        assert_eq!(
            entries.next_value_seed(std::marker::PhantomData::<u8>),
            Err(NoTerm::new("a map's value is read before its key"))
        );
    }

    /// Verifies: REQ-RESOURCE-13. Technique: partition -- a floating-point
    /// number, which has no term, and a value whose own serialisation
    /// refuses. Oracle: the module's mapping, and the writer's contract that
    /// every value of the vocabulary has a term.
    #[test]
    fn a_floating_point_number_has_no_term() {
        let mut writer = Writer {
            text: String::new(),
            fields: false,
        };
        assert_eq!(
            (&mut writer).serialize_f32(1.0),
            Err(NoTerm::new(
                "a floating-point number has no term: it has no one text"
            ))
        );
        assert_eq!(
            <NoTerm as ser::Error>::custom("refused"),
            NoTerm::new("refused")
        );
    }

    /// Verifies: REQ-RESOURCE-13. Technique: error guessing -- a value
    /// outside the vocabulary that has no term. Oracle: the writer's
    /// contract, which stops at a programming error, naming it.
    #[test]
    #[should_panic(expected = "every value of the vocabulary has a term")]
    fn a_value_without_a_term_stops_the_writer_naming_why() {
        let _ = text(&1.5_f64);
    }
}
