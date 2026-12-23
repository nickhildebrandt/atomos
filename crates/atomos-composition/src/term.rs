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
//! feed, so a record writes it on a line of its own as it is. Each type
//! writes its term ([`Termed`]); a reader takes exactly the text the writer
//! gives, and a value read is written back to the bytes it was read from,
//! which its reader holds by writing it again.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use crate::name::{
    BusName, DeviceName, DirectiveName, HttpsUrl, Invalid, Line, ModuleName, Name, PackageName,
    ParameterName, ProjectPath, SectionName, SysctlKey, UnitName, Variable, Word,
};
use crate::number::decimal;
use crate::object::{Aggregate, DbusName, DropInTarget, Object};
use crate::path::{NormalPath, TreePath};
use crate::socket::{Port, SocketKey};

/// How deep lists may nest: deeper than any value of the vocabulary -- a
/// structured value nested as deep as it may be
/// ([`crate::resource::Structured::NESTING`]) at the deepest place a
/// declaration holds one --, and shallow enough that a reader's recursion
/// stays far from its stack's end.
const DEPTH: usize = 48;

/// A term: an atom or a list of terms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Term {
    /// An atom.
    Atom(String),
    /// A list.
    List(Vec<Term>),
}

impl Term {
    /// An atom of a value's text.
    pub(crate) fn atom(text: &impl ToString) -> Self {
        Self::Atom(text.to_string())
    }

    /// A list headed by a word.
    pub(crate) fn list(head: &str, mut items: Vec<Self>) -> Self {
        items.insert(0, Self::Atom(head.to_owned()));
        Self::List(items)
    }

    /// The word a list is headed by.
    pub(crate) fn head(&self) -> Option<&str> {
        match self {
            Self::List(items) => match items.first() {
                Some(Self::Atom(head)) => Some(head),
                _ => None,
            },
            Self::Atom(_) => None,
        }
    }

    /// Its text.
    pub(crate) fn text(&self) -> String {
        let mut text = String::new();
        self.write(&mut text);
        text
    }

    fn write(&self, text: &mut String) {
        match self {
            Self::Atom(atom) if bare(atom) => text.push_str(atom),
            Self::Atom(atom) => {
                text.push('"');
                for character in atom.chars() {
                    if matches!(character, '"' | '\\') {
                        text.push('\\');
                    }
                    text.push(character);
                }
                text.push('"');
            }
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
    /// [`Invalid`] for a text that is no term or another spelling of one.
    pub(crate) fn read(text: &str) -> Result<Self, Invalid> {
        let mut cursor = Cursor { text, at: 0 };
        let term = cursor.term(0)?;
        if cursor.at != text.len() {
            return Err(cursor.invalid("something follows the term"));
        }
        Ok(term)
    }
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
    fn invalid(&self, why: &'static str) -> Invalid {
        Invalid {
            text: self.text.to_owned(),
            what: "term",
            why,
        }
    }

    fn term(&mut self, depth: usize) -> Result<Term, Invalid> {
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

/// A value with a canonical term: written by [`Termed::term`], read by
/// [`Termed::from_term`], which refuses what spells no value.
pub(crate) trait Termed: Sized {
    /// Its term.
    fn term(&self) -> Term;

    /// The value a term spells.
    ///
    /// # Errors
    ///
    /// [`Invalid`] for a term that spells no value of the type.
    fn from_term(term: &Term) -> Result<Self, Invalid>;
}

/// A refusal of a term read as `what`.
pub(crate) fn refused(term: &Term, what: &'static str, why: &'static str) -> Invalid {
    Invalid {
        text: term.text(),
        what,
        why,
    }
}

/// An atom's text, or a refusal naming `what` was expected.
pub(crate) fn atom<'t>(term: &'t Term, what: &'static str) -> Result<&'t str, Invalid> {
    match term {
        Term::Atom(atom) => Ok(atom),
        Term::List(_) => Err(refused(term, what, "it is a list, not an atom")),
    }
}

/// The fields of a list headed by its word, taken one by one.
pub(crate) struct Fields<'t> {
    term: &'t Term,
    items: std::slice::Iter<'t, Term>,
    what: &'static str,
}

impl<'t> Fields<'t> {
    /// The fields after the head of a list headed by `head`.
    pub(crate) fn of(term: &'t Term, head: &str, what: &'static str) -> Result<Self, Invalid> {
        match term {
            Term::List(items) if term.head() == Some(head) => Ok(Self {
                term,
                items: items[1..].iter(),
                what,
            }),
            _ => Err(refused(
                term,
                what,
                "it is not a list headed by its kind's word",
            )),
        }
    }

    /// The next field's term.
    pub(crate) fn term(&mut self) -> Result<&'t Term, Invalid> {
        self.items
            .next()
            .ok_or_else(|| refused(self.term, self.what, "it has too few fields"))
    }

    /// The next field, read as a `T`.
    pub(crate) fn next<T: Termed>(&mut self) -> Result<T, Invalid> {
        T::from_term(self.term()?)
    }

    /// The end of the fields.
    pub(crate) fn end(mut self) -> Result<(), Invalid> {
        match self.items.next() {
            None => Ok(()),
            Some(_) => Err(refused(self.term, self.what, "it has too many fields")),
        }
    }
}

/// A type whose term is an atom of its text, read by its own `read`.
macro_rules! termed_text {
    ($($type:ty),+) => {
        $(
            impl Termed for $type {
                fn term(&self) -> Term {
                    Term::atom(&self)
                }

                fn from_term(term: &Term) -> Result<Self, Invalid> {
                    Self::read(atom(term, "text")?)
                }
            }
        )+
    };
}

termed_text!(
    Line,
    Name,
    Word,
    Variable,
    SectionName,
    DirectiveName,
    UnitName,
    SysctlKey,
    ModuleName,
    BusName,
    PackageName,
    DeviceName,
    ProjectPath,
    HttpsUrl,
    ParameterName,
    Object,
    SocketKey,
    Port,
    DbusName,
    DropInTarget,
    Aggregate
);

impl Termed for NormalPath {
    fn term(&self) -> Term {
        Term::atom(&self)
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        Ok(Self::from(TreePath::from_term(term)?))
    }
}

impl Termed for TreePath {
    fn term(&self) -> Term {
        Term::atom(&self)
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        Self::read(atom(term, "path")?).map_err(|error| Invalid {
            text: error.text,
            what: "path",
            why: error.why,
        })
    }
}

impl Termed for bool {
    fn term(&self) -> Term {
        Term::atom(&if *self { "yes" } else { "no" })
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        match atom(term, "yes or no")? {
            "yes" => Ok(true),
            "no" => Ok(false),
            _ => Err(refused(term, "yes or no", "it is neither yes nor no")),
        }
    }
}

impl Termed for u32 {
    fn term(&self) -> Term {
        Term::atom(&self)
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        decimal(atom(term, "number")?).ok_or_else(|| {
            refused(
                term,
                "number",
                "it is no number in decimal without a leading zero that 32 bits hold",
            )
        })
    }
}

impl Termed for i64 {
    fn term(&self) -> Term {
        Term::atom(&self)
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        let text = atom(term, "integer")?;
        let magnitude = text.strip_prefix('-').unwrap_or(text);
        decimal::<u64>(magnitude)
            .filter(|&magnitude| !(text.starts_with('-') && magnitude == 0))
            .and_then(|_| text.parse().ok())
            .ok_or_else(|| {
                refused(
                    term,
                    "integer",
                    "it is no integer in decimal without a leading zero that 64 bits hold",
                )
            })
    }
}

impl Termed for NonZeroU32 {
    fn term(&self) -> Term {
        Term::atom(&self)
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        Self::new(u32::from_term(term)?)
            .ok_or_else(|| refused(term, "number", "it is 0, which is no bound"))
    }
}

impl Termed for [u8; 32] {
    fn term(&self) -> Term {
        Term::atom(&hex::encode(self))
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        let text = atom(term, "SHA-256 digest")?;
        let mut digest = [0; 32];
        if text.bytes().any(|byte| byte.is_ascii_uppercase())
            || hex::decode_to_slice(text, &mut digest).is_err()
        {
            return Err(refused(
                term,
                "SHA-256 digest",
                "it is not 64 lower-case hexadecimal digits",
            ));
        }
        Ok(digest)
    }
}

impl<T: Termed> Termed for Vec<T> {
    fn term(&self) -> Term {
        Term::List(self.iter().map(Termed::term).collect())
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        match term {
            Term::List(items) => items.iter().map(T::from_term).collect(),
            Term::Atom(_) => Err(refused(term, "list", "it is an atom, not a list")),
        }
    }
}

impl<T: Termed + Ord> Termed for BTreeSet<T> {
    fn term(&self) -> Term {
        Term::List(self.iter().map(Termed::term).collect())
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        Vec::<T>::from_term(term).map(|items| items.into_iter().collect())
    }
}

impl<T: Termed> Termed for Option<T> {
    fn term(&self) -> Term {
        Term::List(self.iter().map(Termed::term).collect())
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        match term {
            Term::List(items) if items.len() <= 1 => items.first().map(T::from_term).transpose(),
            _ => Err(refused(
                term,
                "optional value",
                "it is not a list of none or one term",
            )),
        }
    }
}

impl<A: Termed, B: Termed> Termed for (A, B) {
    fn term(&self) -> Term {
        Term::List(vec![self.0.term(), self.1.term()])
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        match term {
            Term::List(items) => match &items[..] {
                [first, second] => Ok((A::from_term(first)?, B::from_term(second)?)),
                _ => Err(refused(term, "pair", "it is not a list of two terms")),
            },
            Term::Atom(_) => Err(refused(term, "pair", "it is an atom, not a list")),
        }
    }
}

impl<K: Termed + Ord, V: Termed> Termed for BTreeMap<K, V> {
    fn term(&self) -> Term {
        Term::List(
            self.iter()
                .map(|(key, value)| Term::List(vec![key.term(), value.term()]))
                .collect(),
        )
    }

    fn from_term(term: &Term) -> Result<Self, Invalid> {
        Vec::<(K, V)>::from_term(term).map(|pairs| pairs.into_iter().collect())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::num::NonZeroU32;

    use super::{Fields, Term, Termed};
    use crate::name::Name;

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
                Term::list(
                    "file",
                    vec![atom("/etc/x"), Term::List(vec![atom("a"), atom("")])],
                ),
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
                Err(why),
                "{text:?}"
            );
        }
        let deepest = format!("{}{}", "(".repeat(48), ")".repeat(48));
        assert!(Term::read(&deepest).is_ok());
    }

    /// Verifies: REQ-RESOURCE-13. Technique: partition. Oracle: specification.
    #[test]
    fn the_containers_have_their_terms_and_refuse_another_shape() {
        // Partition over each container's shapes. Oracle: the grammar.
        let name = |text: &str| {
            Name::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        };
        let set: BTreeSet<Name> = [name("b"), name("a")].into_iter().collect();
        assert_eq!(set.term().text(), "(a b)");
        assert_eq!(BTreeSet::<Name>::from_term(&set.term()), Ok(set));
        let map: BTreeMap<Name, u32> = [(name("k"), 1)].into_iter().collect();
        assert_eq!(map.term().text(), "((k 1))");
        assert_eq!(BTreeMap::<Name, u32>::from_term(&map.term()), Ok(map));
        assert_eq!(Some(name("x")).term().text(), "(x)");
        assert_eq!(None::<Name>.term().text(), "()");
        assert_eq!(
            Option::<Name>::from_term(&atom("x")).map_err(|error| error.why),
            Err("it is not a list of none or one term")
        );
        assert_eq!(
            Vec::<Name>::from_term(&atom("x")).map_err(|error| error.why),
            Err("it is an atom, not a list")
        );
        assert_eq!(
            <(Name, Name)>::from_term(&atom("x")).map_err(|error| error.why),
            Err("it is an atom, not a list")
        );
        assert_eq!(
            <(Name, Name)>::from_term(&Term::List(vec![atom("x")])).map_err(|error| error.why),
            Err("it is not a list of two terms")
        );
        assert_eq!(
            Name::from_term(&Term::List(Vec::new())).map_err(|error| error.why),
            Err("it is a list, not an atom")
        );
        for (value, text) in [(true, "yes"), (false, "no")] {
            assert_eq!(value.term().text(), text);
            assert_eq!(bool::from_term(&atom(text)), Ok(value));
        }
        assert!(bool::from_term(&atom("true")).is_err());
    }

    /// Verifies: REQ-RESOURCE-13. Technique: boundary value analysis and syntax.
    /// Oracle: specification.
    #[test]
    fn numbers_and_digests_have_one_spelling() {
        // Boundary: 0, the largest u32 and one past it, a leading zero, a
        // sign; i64's ends; a digest's case and length. Oracle: decimal and
        // lower-case hexadecimal without a second spelling.
        assert_eq!(u32::from_term(&atom("4294967295")), Ok(u32::MAX));
        for text in ["4294967296", "01", "-1", "+1", "x"] {
            assert!(u32::from_term(&atom(text)).is_err(), "{text}");
        }
        assert!(NonZeroU32::from_term(&atom("0")).is_err());
        assert_eq!(NonZeroU32::from_term(&atom("1")), Ok(NonZeroU32::MIN));
        for value in [i64::MIN, -1, 0, 1, i64::MAX] {
            assert_eq!(i64::from_term(&value.term()), Ok(value));
        }
        for text in [
            "-0",
            "01",
            "-01",
            "+1",
            "9223372036854775808",
            "-9223372036854775809",
            "-",
        ] {
            assert!(i64::from_term(&atom(text)).is_err(), "{text}");
        }
        let digest = [0xab_u8; 32];
        assert_eq!(digest.term().text(), "ab".repeat(32));
        assert_eq!(<[u8; 32]>::from_term(&digest.term()), Ok(digest));
        for text in ["AB".repeat(32), "ab".repeat(31), "zz".repeat(32)] {
            assert!(<[u8; 32]>::from_term(&atom(&text)).is_err(), "{text}");
        }
    }

    /// Verifies: REQ-RESOURCE-13. Technique: syntax. Oracle: specification.
    #[test]
    fn a_record_s_fields_are_counted_and_headed_by_its_word() {
        // Partition: the right head, another head, an atom, too few and
        // too many fields. Oracle: the record's shape.
        let term = Term::list("pair", vec![atom("a")]);
        let mut fields = Fields::of(&term, "pair", "pair")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            fields.next::<Name>().map(|name| name.to_string()),
            Ok("a".to_owned())
        );
        assert_eq!(
            fields.term().map_err(|error| error.why),
            Err("it has too few fields")
        );
        let fields = Fields::of(&term, "pair", "pair")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            fields.end().map_err(|error| error.why),
            Err("it has too many fields")
        );
        for other in [
            Term::list("other", Vec::new()),
            atom("pair"),
            Term::List(vec![Term::List(Vec::new())]),
        ] {
            assert_eq!(
                Fields::of(&other, "pair", "pair")
                    .map(|_| ())
                    .map_err(|error| error.why),
                Err("it is not a list headed by its kind's word")
            );
        }
    }
}
