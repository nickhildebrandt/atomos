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

use std::mem;
use std::str::FromStr;

use atomos_objects::decimal;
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

/// Why a text is no term of a value, or a value has no term: what is
/// wrong, said with the part of the text it concerns.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{why}")]
pub struct NoTerm {
    /// What is wrong, and where.
    pub why: String,
}

impl NoTerm {
    fn new(why: impl Into<String>) -> Self {
        Self { why: why.into() }
    }
}

impl ser::Error for NoTerm {
    fn custom<T: std::fmt::Display>(why: T) -> Self {
        Self::new(why.to_string())
    }
}

impl de::Error for NoTerm {
    fn custom<T: std::fmt::Display>(why: T) -> Self {
        Self::new(why.to_string())
    }

    fn invalid_type(unexpected: de::Unexpected<'_>, expected: &dyn de::Expected) -> Self {
        Self::new(format!("found {unexpected} where {expected} is written"))
    }

    fn invalid_value(unexpected: de::Unexpected<'_>, expected: &dyn de::Expected) -> Self {
        Self::new(format!("{unexpected} is not {expected}"))
    }

    fn invalid_length(length: usize, expected: &dyn de::Expected) -> Self {
        Self::new(format!("its length is {length}, not that of {expected}"))
    }

    fn unknown_variant(variant: &str, expected: &'static [&'static str]) -> Self {
        Self::new(format!(
            "{variant} is none of the words {}",
            expected.join(", ")
        ))
    }
}

/// A term: an atom or a list of terms.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Term {
    /// An atom.
    Atom(String),
    /// A list.
    List(Vec<Term>),
}

impl Term {
    /// Its text.
    fn text(&self) -> String {
        let mut text = String::new();
        self.write(&mut text);
        text
    }

    fn write(&self, text: &mut String) {
        match self {
            Self::Atom(atom) => write_atom(atom, text),
            Self::List(items) => {
                text.push('(');
                for (at, item) in items.iter().enumerate() {
                    if at > 0 {
                        text.push(' ');
                    }
                    item.write(text);
                }
                text.push(')');
            }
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
            return Err(cursor.invalid("something follows the term"));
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

/// A reader's place in a text.
struct Cursor<'t> {
    text: &'t str,
    at: usize,
}

impl Cursor<'_> {
    fn peek(&self) -> Option<u8> {
        self.text.as_bytes().get(self.at).copied()
    }

    /// The text refused as no term, saying `why`.
    fn invalid(&self, why: &str) -> NoTerm {
        NoTerm::new(format!("{:?} is no term: {why}", self.text))
    }

    fn term(&mut self, depth: usize) -> Result<Term, NoTerm> {
        match self.peek() {
            Some(b'(') => {
                if depth == DEPTH {
                    return Err(self.invalid("its lists nest deeper than 48"));
                }
                self.at += 1;
                let mut items = Vec::new();
                if self.peek() == Some(b')') {
                    self.at += 1;
                    return Ok(Term::List(items));
                }
                loop {
                    items.push(self.term(depth + 1)?);
                    match self.peek() {
                        Some(b' ') => self.at += 1,
                        Some(b')') => {
                            self.at += 1;
                            return Ok(Term::List(items));
                        }
                        _ => {
                            return Err(self.invalid(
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
                        return Err(self.invalid("a quoted atom is not closed"));
                    };
                    match character {
                        '"' => {
                            self.at += offset + 1;
                            break;
                        }
                        '\\' => match characters.next() {
                            Some((_, escaped @ ('"' | '\\'))) => atom.push(escaped),
                            _ => return Err(self.invalid("a backslash escapes neither \" nor \\")),
                        },
                        _ if character.is_control() => {
                            return Err(self.invalid("an atom holds a control character"));
                        }
                        _ => atom.push(character),
                    }
                }
                if bare(&atom) {
                    return Err(self.invalid("an atom is quoted that is written bare"));
                }
                Ok(Term::Atom(atom))
            }
            _ => {
                let start = self.at;
                while self.peek().is_some_and(bare_byte) {
                    self.at += 1;
                }
                if self.at == start {
                    return Err(self.invalid("a term is expected"));
                }
                Ok(Term::Atom(self.text[start..self.at].to_owned()))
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
        Err(NoTerm { why }) => unreachable!(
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
    T::deserialize(Reader::of(&term))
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
        Err(no_float())
    }

    fn serialize_f64(self, _: f64) -> Result<(), NoTerm> {
        Err(no_float())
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
        self.atom(&hex::encode(value));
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

/// The refusal of a floating-point number, which has no one text.
fn no_float() -> NoTerm {
    NoTerm::new("a floating-point number has no term: it has no one text")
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

/// The term's reader: serde's deserialiser of a value from its term.
#[derive(Clone, Copy)]
struct Reader<'t> {
    /// The term read, or the list whose fields are read.
    term: &'t Term,
    /// A variant's fields, after its word, where the value read is they:
    /// a record's, a sequence's or a map's items, or the one field of any
    /// other value.
    fields: Option<&'t [Term]>,
}

impl<'t> Reader<'t> {
    /// A reader of `term`, whole.
    const fn of(term: &'t Term) -> Self {
        Self { term, fields: None }
    }

    /// The reader of a value that is one term: a variant's one field.
    fn alone(self) -> Result<Self, NoTerm> {
        match self.fields {
            None => Ok(self),
            Some([field]) => Ok(Self::of(field)),
            Some([]) => Err(self.refused("has too few fields")),
            Some(_) => Err(self.refused("has too many fields")),
        }
    }

    /// The refusal of the term read, which `why` says of it.
    fn refused(&self, why: &str) -> NoTerm {
        NoTerm::new(format!("{} {why}", self.term.text()))
    }

    /// The atom read.
    fn atom(self) -> Result<&'t str, NoTerm> {
        let reader = self.alone()?;
        match reader.term {
            Term::Atom(atom) => Ok(atom),
            Term::List(_) => Err(reader.refused("is a list where an atom is written")),
        }
    }

    /// The items of the list read: a variant's fields, or a list's terms.
    fn items(self) -> Result<&'t [Term], NoTerm> {
        match (self.fields, self.term) {
            (Some(fields), _) => Ok(fields),
            (None, Term::List(items)) => Ok(items),
            (None, Term::Atom(_)) => Err(self.refused("is an atom where a list is written")),
        }
    }

    /// The fields of a record named `name`: a variant's fields, whose word
    /// stands for the name, or a list's terms after its head.
    fn record(self, name: &str) -> Result<&'t [Term], NoTerm> {
        match (self.fields, self.term) {
            (Some(fields), _) => Ok(fields),
            (None, Term::List(items)) if matches!(items.first(), Some(Term::Atom(head)) if head == name) => {
                Ok(&items[1..])
            }
            (None, _) => Err(self.refused(&format!("is not a list headed by {name}"))),
        }
    }

    /// `items` given to `visitor` as a sequence, `wanted` of them where
    /// their number is fixed, and every one read.
    fn sequence<V: Visitor<'t>>(
        self,
        items: &'t [Term],
        wanted: Option<usize>,
        visitor: V,
    ) -> Result<V::Value, NoTerm> {
        let mut sequence = Items {
            reader: self,
            left: items.iter(),
            wanted,
            read: 0,
        };
        let value = visitor.visit_seq(&mut sequence)?;
        match sequence.left.next() {
            None => Ok(value),
            Some(_) => Err(self.refused("has too many fields")),
        }
    }

    /// The number the atom read spells in decimal without a sign or a
    /// leading zero, which `bits` bits hold.
    fn unsigned<T: FromStr>(self, bits: u32) -> Result<T, NoTerm> {
        let atom = self.atom()?;
        decimal(atom).ok_or_else(|| {
            NoTerm::new(format!(
                "{atom} is no number in decimal without a leading zero that {bits} bits hold"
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
                NoTerm::new(format!(
                    "{atom} is no integer in decimal without a leading zero that {bits} bits hold"
                ))
            })
    }
}

impl<'t> Deserializer<'t> for Reader<'t> {
    type Error = NoTerm;

    fn deserialize_any<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        // A variant's fields, but one, are the items of a sequence its
        // writer flattened into them; its one field is the value.
        if let Some(fields) = self.fields.filter(|fields| fields.len() != 1) {
            return self.sequence(fields, None, visitor);
        }
        let reader = self.alone()?;
        match reader.term {
            Term::Atom(atom) => visitor.visit_borrowed_str(atom),
            Term::List(items) => reader.sequence(items, None, visitor),
        }
    }

    fn deserialize_bool<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        match self.atom()? {
            "yes" => visitor.visit_bool(true),
            "no" => visitor.visit_bool(false),
            other => Err(NoTerm::new(format!("{other} is neither yes nor no"))),
        }
    }

    fn deserialize_i8<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        visitor.visit_i8(self.signed(8)?)
    }

    fn deserialize_i16<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        visitor.visit_i16(self.signed(16)?)
    }

    fn deserialize_i32<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        visitor.visit_i32(self.signed(32)?)
    }

    fn deserialize_i64<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        visitor.visit_i64(self.signed(64)?)
    }

    fn deserialize_u8<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        visitor.visit_u8(self.unsigned(8)?)
    }

    fn deserialize_u16<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        visitor.visit_u16(self.unsigned(16)?)
    }

    fn deserialize_u32<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        visitor.visit_u32(self.unsigned(32)?)
    }

    fn deserialize_u64<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        visitor.visit_u64(self.unsigned(64)?)
    }

    fn deserialize_f32<V: Visitor<'t>>(self, _: V) -> Result<V::Value, NoTerm> {
        Err(no_float())
    }

    fn deserialize_f64<V: Visitor<'t>>(self, _: V) -> Result<V::Value, NoTerm> {
        Err(no_float())
    }

    fn deserialize_char<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        let atom = self.atom()?;
        let mut characters = atom.chars();
        match (characters.next(), characters.next()) {
            (Some(character), None) => visitor.visit_char(character),
            _ => Err(NoTerm::new(format!("{atom} is not one character"))),
        }
    }

    fn deserialize_str<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        visitor.visit_borrowed_str(self.atom()?)
    }

    fn deserialize_string<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        self.deserialize_str(visitor)
    }

    fn deserialize_bytes<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        let atom = self.atom()?;
        match hex::decode(atom) {
            Ok(bytes) if !atom.bytes().any(|byte| byte.is_ascii_uppercase()) => {
                visitor.visit_byte_buf(bytes)
            }
            _ => Err(NoTerm::new(format!(
                "{atom} is not lower-case hexadecimal digits, two to a byte"
            ))),
        }
    }

    fn deserialize_byte_buf<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        self.deserialize_bytes(visitor)
    }

    fn deserialize_option<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        let reader = self.alone()?;
        match reader.term {
            Term::List(items) if items.is_empty() => visitor.visit_none(),
            Term::List(items) if items.len() == 1 => visitor.visit_some(Self::of(&items[0])),
            _ => Err(reader.refused("is not a list of none or one term")),
        }
    }

    fn deserialize_unit<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        let reader = self.alone()?;
        match reader.term {
            Term::List(items) if items.is_empty() => visitor.visit_unit(),
            _ => Err(reader.refused("is not ()")),
        }
    }

    fn deserialize_unit_struct<V: Visitor<'t>>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, NoTerm> {
        let reader = self.alone()?;
        match reader.term {
            Term::Atom(atom) if atom == name => visitor.visit_unit(),
            _ => Err(reader.refused(&format!("is not {name}"))),
        }
    }

    fn deserialize_newtype_struct<V: Visitor<'t>>(
        self,
        _: &'static str,
        visitor: V,
    ) -> Result<V::Value, NoTerm> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        self.sequence(self.items()?, None, visitor)
    }

    fn deserialize_tuple<V: Visitor<'t>>(
        self,
        length: usize,
        visitor: V,
    ) -> Result<V::Value, NoTerm> {
        self.sequence(self.items()?, Some(length), visitor)
    }

    fn deserialize_tuple_struct<V: Visitor<'t>>(
        self,
        name: &'static str,
        length: usize,
        visitor: V,
    ) -> Result<V::Value, NoTerm> {
        self.sequence(self.record(name)?, Some(length), visitor)
    }

    fn deserialize_map<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        visitor.visit_map(Entries {
            left: self.items()?.iter(),
            value: None,
        })
    }

    fn deserialize_struct<V: Visitor<'t>>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, NoTerm> {
        self.sequence(self.record(name)?, Some(fields.len()), visitor)
    }

    fn deserialize_enum<V: Visitor<'t>>(
        self,
        _: &'static str,
        _: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, NoTerm> {
        let reader = self.alone()?;
        match reader.term {
            Term::Atom(word) => visitor.visit_enum(Variant {
                reader,
                word,
                fields: None,
            }),
            Term::List(items) => match items.split_first() {
                Some((Term::Atom(word), fields)) => visitor.visit_enum(Variant {
                    reader,
                    word,
                    fields: Some(fields),
                }),
                _ => Err(reader.refused("is neither a word nor a list headed by one")),
            },
        }
    }

    fn deserialize_identifier<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        self.deserialize_str(visitor)
    }

    fn deserialize_ignored_any<V: Visitor<'t>>(self, visitor: V) -> Result<V::Value, NoTerm> {
        self.deserialize_any(visitor)
    }
}

/// A list's items, read one by one.
struct Items<'t> {
    /// The reader of the list, which a refusal names.
    reader: Reader<'t>,
    /// The items not read yet.
    left: std::slice::Iter<'t, Term>,
    /// How many items there are to be, where their number is fixed.
    wanted: Option<usize>,
    /// How many are read.
    read: usize,
}

impl<'t> SeqAccess<'t> for Items<'t> {
    type Error = NoTerm;

    fn next_element_seed<T: DeserializeSeed<'t>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, NoTerm> {
        match self.left.next() {
            Some(item) => {
                self.read += 1;
                seed.deserialize(Reader::of(item)).map(Some)
            }
            None if self.wanted.is_some_and(|wanted| self.read < wanted) => {
                Err(self.reader.refused("has too few fields"))
            }
            None => Ok(None),
        }
    }

    fn size_hint(&self) -> Option<usize> {
        Some(self.left.len())
    }
}

/// A map's entries, each the list of its key and its value, read one by
/// one.
struct Entries<'t> {
    /// The entries not read yet.
    left: std::slice::Iter<'t, Term>,
    /// The value of the entry whose key was read last.
    value: Option<&'t Term>,
}

impl<'t> MapAccess<'t> for Entries<'t> {
    type Error = NoTerm;

    fn next_key_seed<K: DeserializeSeed<'t>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, NoTerm> {
        let Some(entry) = self.left.next() else {
            return Ok(None);
        };
        match entry {
            Term::List(pair) if pair.len() == 2 => {
                self.value = Some(&pair[1]);
                seed.deserialize(Reader::of(&pair[0])).map(Some)
            }
            _ => Err(Reader::of(entry).refused("is not the list of a key and its value")),
        }
    }

    fn next_value_seed<V: DeserializeSeed<'t>>(&mut self, seed: V) -> Result<V::Value, NoTerm> {
        match self.value.take() {
            Some(value) => seed.deserialize(Reader::of(value)),
            None => Err(NoTerm::new("a map's value is read before its key")),
        }
    }
}

/// A variant: its word, and its fields where it has any.
struct Variant<'t> {
    /// The reader of its term, which a refusal names.
    reader: Reader<'t>,
    word: &'t str,
    fields: Option<&'t [Term]>,
}

impl<'t> EnumAccess<'t> for Variant<'t> {
    type Error = NoTerm;
    type Variant = Self;

    fn variant_seed<W: DeserializeSeed<'t>>(self, seed: W) -> Result<(W::Value, Self), NoTerm> {
        let word = seed.deserialize(BorrowedStrDeserializer::<NoTerm>::new(self.word))?;
        Ok((word, self))
    }
}

impl<'t> VariantAccess<'t> for Variant<'t> {
    type Error = NoTerm;

    fn unit_variant(self) -> Result<(), NoTerm> {
        match self.fields {
            None => Ok(()),
            Some(_) => Err(self.reader.refused(&format!(
                "is a list where the word {} stands alone",
                self.word
            ))),
        }
    }

    fn newtype_variant_seed<T: DeserializeSeed<'t>>(self, seed: T) -> Result<T::Value, NoTerm> {
        seed.deserialize(self.fields()?)
    }

    fn tuple_variant<V: Visitor<'t>>(self, length: usize, visitor: V) -> Result<V::Value, NoTerm> {
        let fields = self.fields()?;
        fields.sequence(fields.items()?, Some(length), visitor)
    }

    fn struct_variant<V: Visitor<'t>>(
        self,
        names: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, NoTerm> {
        let fields = self.fields()?;
        fields.sequence(fields.items()?, Some(names.len()), visitor)
    }
}

impl<'t> Variant<'t> {
    /// The reader of its fields, after its word.
    fn fields(&self) -> Result<Reader<'t>, NoTerm> {
        match self.fields {
            Some(fields) => Ok(Reader {
                term: self.reader.term,
                fields: Some(fields),
            }),
            None => Err(self
                .reader
                .refused("is a word alone where its fields follow it")),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fmt;

    use serde::de::{self, Deserializer, IgnoredAny, MapAccess, Visitor};
    use serde::ser::{self, Serializer};
    use serde::{Deserialize, Serialize};

    use super::{Entries, NoTerm, Reader, Term, Writer, read, text};

    fn atom(text: &str) -> Term {
        Term::Atom(text.to_owned())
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
            (Term::List(Vec::new()), "()"),
            (
                Term::List(vec![
                    atom("file"),
                    atom("/etc/x"),
                    Term::List(vec![atom("a"), atom("")]),
                ]),
                "(file /etc/x (a \"\"))",
            ),
        ];
        for (term, text) in cases {
            assert_eq!(term.text(), text);
            assert_eq!(Term::read(text), Ok(term), "{text}");
        }
    }

    /// Verifies: REQ-RESOURCE-13. Technique: syntax, each production mutated
    /// once; boundary value analysis over the depth. Oracle: specification.
    #[test]
    fn a_text_that_is_no_term_or_a_second_spelling_is_refused_saying_why() {
        // Syntax, each production mutated once. Oracle: the grammar.
        let deep = format!("{}{}", "(".repeat(49), ")".repeat(49));
        let cases = [
            ("", "a term is expected"),
            (" x", "a term is expected"),
            ("(x  y)", "a term is expected"),
            ("( x)", "a term is expected"),
            ("(x )", "a term is expected"),
            (
                "(x",
                "a list's terms are not separated by one space and closed",
            ),
            (
                "(x\ty)",
                "a list's terms are not separated by one space and closed",
            ),
            ("\"x", "a quoted atom is not closed"),
            ("\"a\\nb\"", "a backslash escapes neither \" nor \\"),
            ("\"a\\", "a backslash escapes neither \" nor \\"),
            ("\"a\u{7}b\"", "an atom holds a control character"),
            ("\"x\"", "an atom is quoted that is written bare"),
            ("x y", "something follows the term"),
            ("x)", "something follows the term"),
            (&deep, "its lists nest deeper than 48"),
        ];
        for (text, why) in cases {
            assert_eq!(
                Term::read(text).map_err(|error| error.why),
                Err(format!("{text:?} is no term: {why}")),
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
    enum Shape {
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
        shapes: Vec<Shape>,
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
        Shape(Shape),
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
                Shape::Dot,
                Shape::Circle(3),
                Shape::Line(1, 2),
                Shape::Box {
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
            (Held::Shape(Shape::Dot), "(shape dot)".to_owned()),
            (
                Held::Shape(Shape::Circle(1)),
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

    /// Verifies: REQ-RESOURCE-13. Technique: error guessing -- the terms
    /// the writer before serde wrote with a quote in a download's URL, which
    /// the corpus above held until atomos-uri's one reader of URI references
    /// read every https URL (block uriref). Oracle: specification (RFC 3986
    /// section 2: a quote is no character of a URI), the refusal said.
    #[test]
    fn a_download_whose_url_holds_a_quote_is_refused_as_no_uri() {
        for name in ["a", "b", "kea", "root"] {
            let written = format!(r#"(download {name} "https://a/\"b\"")"#);
            let refusal = crate::Resource::read(&written).expect_err("a quote is no URI's");
            assert_eq!(
                refusal.why,
                r#""https://a/\"b\"" is no https URL: it is no URI by RFC 3986's grammar"#,
                "{written}"
            );
        }
    }

    /// The refusal of `written` read as a `T`.
    fn refused<T: de::DeserializeOwned + fmt::Debug>(written: &str) -> String {
        match read::<T>(written) {
            Ok(value) => panic!("{written} read as {value:?}"),
            Err(refusal) => refusal.why,
        }
    }

    /// A reader's refusal of a text.
    type Refusal = fn(&str) -> String;

    /// Verifies: REQ-RESOURCE-13. Technique: boundary value analysis --
    /// each integer one past its type's ends, a second spelling of each
    /// number and truth value. Oracle: the module's mapping, which has one
    /// spelling of each value, and each refusal naming the part refused.
    #[test]
    fn a_number_or_a_truth_value_in_another_spelling_is_refused_naming_it() {
        let float = "a floating-point number has no term: it has no one text";
        let cases: [(&str, Refusal, &str); 13] = [
            ("maybe", refused::<bool>, "maybe is neither yes nor no"),
            (
                "-0",
                refused::<i64>,
                "-0 is no integer in decimal without a leading zero that 64 bits hold",
            ),
            (
                "+1",
                refused::<i8>,
                "+1 is no integer in decimal without a leading zero that 8 bits hold",
            ),
            (
                "-01",
                refused::<i16>,
                "-01 is no integer in decimal without a leading zero that 16 bits hold",
            ),
            (
                "2147483648",
                refused::<i32>,
                "2147483648 is no integer in decimal without a leading zero that 32 bits hold",
            ),
            (
                "-",
                refused::<i64>,
                "- is no integer in decimal without a leading zero that 64 bits hold",
            ),
            (
                "256",
                refused::<u8>,
                "256 is no number in decimal without a leading zero that 8 bits hold",
            ),
            (
                "01",
                refused::<u16>,
                "01 is no number in decimal without a leading zero that 16 bits hold",
            ),
            (
                "-1",
                refused::<u32>,
                "-1 is no number in decimal without a leading zero that 32 bits hold",
            ),
            (
                "18446744073709551616",
                refused::<u64>,
                "18446744073709551616 is no number in decimal without a leading zero that 64 \
                 bits hold",
            ),
            ("1", refused::<f32>, float),
            ("1", refused::<f64>, float),
            ("ab", refused::<char>, "ab is not one character"),
        ];
        for (written, refused, why) in cases {
            assert_eq!(refused(written), why, "{written}");
        }
        assert_eq!(
            refused::<std::num::NonZeroU32>("0"),
            "integer `0` is not a nonzero u32"
        );
    }

    /// Verifies: REQ-RESOURCE-13. Technique: syntax -- each list, record
    /// and variant's term mutated once. Oracle: the module's mapping, each
    /// refusal naming the part refused.
    #[test]
    fn a_list_a_record_or_a_variant_of_another_shape_is_refused_naming_it() {
        let cases: [(&str, Refusal, &str); 21] = [
            (
                "(a)",
                refused::<String>,
                "(a) is a list where an atom is written",
            ),
            (
                "a",
                refused::<Vec<u8>>,
                "a is an atom where a list is written",
            ),
            (
                "x",
                refused::<Option<u8>>,
                "x is not a list of none or one term",
            ),
            (
                "(1 2)",
                refused::<Option<u8>>,
                "(1 2) is not a list of none or one term",
            ),
            ("x", refused::<()>, "x is not ()"),
            ("other", refused::<Mark>, "other is not mark"),
            ("(1)", refused::<(u8, u8)>, "(1) has too few fields"),
            (
                "(1 2 3)",
                refused::<(u8, u8)>,
                "(1 2 3) has too many fields",
            ),
            (
                "(other 1 2)",
                refused::<Pair>,
                "(other 1 2) is not a list headed by pair",
            ),
            ("pair", refused::<Pair>, "pair is not a list headed by pair"),
            (
                "((a))",
                refused::<BTreeMap<String, u8>>,
                "(a) is not the list of a key and its value",
            ),
            (
                "(a)",
                refused::<BTreeMap<String, u8>>,
                "a is not the list of a key and its value",
            ),
            (
                "((a) 1)",
                refused::<Shape>,
                "((a) 1) is neither a word nor a list headed by one",
            ),
            (
                "()",
                refused::<Shape>,
                "() is neither a word nor a list headed by one",
            ),
            (
                "(dot)",
                refused::<Shape>,
                "(dot) is a list where the word dot stands alone",
            ),
            (
                "circle",
                refused::<Shape>,
                "circle is a word alone where its fields follow it",
            ),
            (
                "line",
                refused::<Shape>,
                "line is a word alone where its fields follow it",
            ),
            (
                "box",
                refused::<Shape>,
                "box is a word alone where its fields follow it",
            ),
            ("(box 1)", refused::<Shape>, "(box 1) has too few fields"),
            ("(byte)", refused::<Held>, "(byte) has too few fields"),
            (
                "(byte 1 2)",
                refused::<Held>,
                "(byte 1 2) has too many fields",
            ),
        ];
        for (written, refused, why) in cases {
            assert_eq!(refused(written), why, "{written}");
        }
        assert_eq!(
            refused::<Held>("(digest zz)"),
            "zz is not lower-case hexadecimal digits, two to a byte"
        );
        assert_eq!(
            refused::<Held>("(digest abcd)"),
            "its length is 2, not that of a SHA-256 digest of 32 bytes"
        );
        assert_eq!(
            refused::<Held>("(round 1)"),
            "round is none of the words truth, small, short, integer, long, byte, \
             unsigned-short, unsigned, unsigned-long, character, text, digest, nothing, mark, \
             wrapped, tuple, pair, optional, list, map, shape, every, nested"
        );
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
            Ok(hex::encode(bytes))
        }
    }

    /// Verifies: REQ-RESOURCE-13. Technique: partition over the ways serde
    /// asks a deserialiser that the vocabulary's derives do not: a
    /// variant's name, a value passed over, an owned byte string, any
    /// value. Oracle: the module's mapping.
    #[test]
    fn a_name_a_value_passed_over_and_any_value_are_read_by_the_same_terms() {
        let word = atom("dot");
        let list = Term::List(vec![atom("a"), Term::List(Vec::new())]);
        assert_eq!(
            Reader::of(&word).deserialize_identifier(Said),
            Ok("dot".to_owned())
        );
        assert_eq!(
            Reader::of(&atom("abcd")).deserialize_byte_buf(Said),
            Ok("abcd".to_owned())
        );
        assert_eq!(
            Reader::of(&word).deserialize_any(Said),
            Ok("dot".to_owned())
        );
        assert_eq!(
            Reader::of(&list).deserialize_any(Said),
            Err(NoTerm::new("found sequence where a text is written"))
        );
        assert_eq!(read::<IgnoredAny>("(a (b \"c d\") ())"), Ok(IgnoredAny));
        let mut entries = Entries {
            left: [].iter(),
            value: None,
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
