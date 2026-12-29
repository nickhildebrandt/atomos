// SPDX-License-Identifier: Apache-2.0

//! Follows `quick-xml`: `src/events/mod.rs`; the declaration and the document
//! type read by their productions are atomos's own.
//!
//! The two declarations of a document's prolog, read by their productions:
//! the XML declaration (XML 1.0, section 2.8, productions 23 to 26, 32, 80
//! and 81) -- its version, of which 1.0 alone is read, its encoding, of
//! which UTF-8 alone is, and whether it stands alone -- and a document
//! type declaration's name and external identifier (productions 28, 75,
//! 11 and 12), and its internal subset where it declares element types and
//! attribute lists alone (productions 28b, 45 to 60 and 15), each held to
//! its production; of what they declare, only which attributes' types are
//! other than CDATA is applied, to how their values normalise.

use std::collections::HashMap;

use crate::characters::{continues_name, is_whitespace_byte, name_length};
use crate::error::{Construct, Invalid, Malformed};
use crate::read::abridged;
use crate::read::attributes::normalised;

/// What every version an XML 1.0 document may declare begins with:
/// production 26, `VersionNum ::= '1.' [0-9]+`, of XML 1.0's fifth edition,
/// which reads a document of any such version as one of 1.0 (section 2.8).
const VERSION: &str = "1.";

/// The attribute types written as one word (productions 55 and 56), the
/// longer of two that begin alike first.
const WORD_TYPES: [&str; 8] = [
    "CDATA", "IDREFS", "IDREF", "ID", "ENTITIES", "ENTITY", "NMTOKENS", "NMTOKEN",
];

/// Each attribute an internal subset's attribute-list declarations
/// declare, by its element's name and its own as written: whether its
/// type is other than CDATA, so that its value normalises further (XML
/// 1.0, section 3.3.3). The first declaration of an attribute binds, and
/// later ones are passed over (section 3.3).
pub(crate) type Types<'a> = HashMap<(&'a str, &'a str), bool>;

/// A declaration's text, read from its start: what is left of it.
struct Rest<'a>(&'a str);

impl<'a> Rest<'a> {
    /// Whitespace passed over: whether there was any.
    fn spaced(&mut self) -> bool {
        let length = self
            .0
            .bytes()
            .position(|byte| !is_whitespace_byte(byte))
            .unwrap_or(self.0.len());
        self.0 = &self.0[length..];
        length > 0
    }

    /// Whether `word` comes next, passed over where it does.
    fn word(&mut self, word: &str) -> bool {
        match self.0.strip_prefix(word) {
            Some(rest) => {
                self.0 = rest;
                true
            }
            None => false,
        }
    }

    /// A literal in either quotation mark, its text without them.
    fn quoted(&mut self) -> Option<&'a str> {
        let quote = *self.0.as_bytes().first()?;
        if !matches!(quote, b'"' | b'\'') {
            return None;
        }
        let length = memchr::memchr(quote, &self.0.as_bytes()[1..])?;
        let literal = &self.0[1..=length];
        self.0 = &self.0[length + 2..];
        Some(literal)
    }

    /// A name (production 5) passed over: whether one came next.
    fn name(&mut self) -> bool {
        self.named().is_some()
    }

    /// The name (production 5) that comes next, passed over.
    fn named(&mut self) -> Option<&'a str> {
        let length = name_length(self.0);
        let (name, rest) = self.0.split_at(length);
        self.0 = rest;
        (length > 0).then_some(name)
    }

    /// A name token (production 7, `Nmtoken`) passed over: whether one
    /// came next.
    fn name_token(&mut self) -> bool {
        let length = self
            .0
            .char_indices()
            .find(|&(_, character)| !continues_name(character))
            .map_or(self.0.len(), |(at, _)| at);
        self.0 = &self.0[length..];
        length > 0
    }

    /// The byte that comes next.
    fn next(&self) -> Option<u8> {
        self.0.as_bytes().first().copied()
    }

    /// `name`, `=` with whitespace about it as production 25 allows, and
    /// the value quoted after it; none where `name` does not come next.
    fn pseudo_attribute(&mut self, name: &str) -> Result<Option<&'a str>, ()> {
        if !self.word(name) {
            return Ok(None);
        }
        self.spaced();
        if !self.word("=") {
            return Err(());
        }
        self.spaced();
        self.quoted().map(Some).ok_or(())
    }
}

/// Nothing, where `text` -- what stands between `<?xml` and `?>` -- is an
/// XML declaration of a version 1.x, read as 1.0, of no encoding but
/// UTF-8.
///
/// # Errors
///
/// [`Invalid::Version`] for a version that is no 1.x, [`Invalid::Encoding`] for
/// another encoding, [`Invalid::Syntax`] for a declaration not written as
/// its production says.
pub(crate) fn declaration(text: &str) -> Result<(), Invalid> {
    let malformed = |()| Invalid::Syntax(Malformed::Written(Construct::Declaration));
    let mut rest = Rest(text);
    let mut spaced = rest.spaced();
    let version = match rest.pseudo_attribute("version").map_err(malformed)? {
        Some(version) if spaced => version,
        _ => return Err(malformed(())),
    };
    let numbered = version
        .strip_prefix(VERSION)
        .is_some_and(|minor| !minor.is_empty() && minor.bytes().all(|byte| byte.is_ascii_digit()));
    if !numbered {
        return Err(Invalid::Version(abridged(version)));
    }
    spaced = rest.spaced();
    if let Some(encoding) = rest.pseudo_attribute("encoding").map_err(malformed)? {
        if !spaced || !is_encoding_name(encoding) {
            return Err(malformed(()));
        }
        if !encoding.eq_ignore_ascii_case("utf-8") {
            return Err(Invalid::Encoding(abridged(encoding)));
        }
        spaced = rest.spaced();
    }
    if let Some(standalone) = rest.pseudo_attribute("standalone").map_err(malformed)? {
        if !spaced || !matches!(standalone, "yes" | "no") {
            return Err(malformed(()));
        }
        rest.spaced();
    }
    if rest.0.is_empty() {
        Ok(())
    } else {
        Err(malformed(()))
    }
}

/// Whether `name` is an encoding's name as production 81 writes one: a
/// Latin letter, then letters, digits, `.`, `_` and `-`.
fn is_encoding_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

/// What a document type declaration declares: its name, which its
/// internal subset, where it has one, does not change.
pub(crate) struct DocumentType<'a> {
    /// The name, which the root element has.
    pub(crate) name: &'a str,
    /// The types of the attributes its internal subset declares.
    pub(crate) types: Types<'a>,
    /// How many bytes of the text after `<!DOCTYPE` the declaration takes,
    /// its `>` among them.
    pub(crate) length: usize,
}

/// The document type declaration whose text, after `<!DOCTYPE`, `text`
/// begins with: a name, an external identifier, and an internal subset of
/// element types' and attribute lists' declarations and comments
/// ([`internal_subset`]).
///
/// # Errors
///
/// [`Invalid::Declared`] for an internal subset that declares more,
/// [`Invalid::Syntax`] for a declaration not written as its production
/// says or not closed.
pub(crate) fn document_type(text: &str) -> Result<DocumentType<'_>, Invalid> {
    let written = |()| Invalid::Syntax(Malformed::Written(Construct::DocumentType));
    let mut rest = Rest(text);
    if !rest.spaced() {
        return Err(unclosed_or(text, written(())));
    }
    let length = name_length(rest.0);
    if length == 0 {
        return Err(unclosed_or(rest.0, written(())));
    }
    let name = &rest.0[..length];
    rest.0 = &rest.0[length..];
    if rest.spaced() {
        let public = rest.word("PUBLIC");
        if public || rest.word("SYSTEM") {
            external_identifier(&mut rest, public)
                .map_err(|()| unclosed_or(rest.0, written(())))?;
            rest.spaced();
        }
    }
    let mut types = Types::new();
    if rest.word("[") {
        internal_subset(&mut rest, &mut types)?;
        rest.spaced();
    }
    match rest.0.as_bytes().first() {
        Some(b'>') => Ok(DocumentType {
            name,
            types,
            length: text.len() - rest.0.len() + 1,
        }),
        Some(_) => Err(written(())),
        None => Err(Invalid::Syntax(Malformed::Unclosed(
            Construct::DocumentType,
        ))),
    }
}

/// The internal subset `rest` begins with after its `[`, passed over with
/// its `]`: element type declarations, attribute-list declarations,
/// comments and whitespace (productions 28b, 45 to 60 and 15), each held
/// to its production. Of what it declares, only each attribute's type is
/// applied, into `types`: an attribute's default stays the caller's to
/// state.
///
/// # Errors
///
/// [`Invalid::Declared`] for an entity's or a notation's declaration, a
/// processing instruction or a parameter entity's reference -- what this
/// reader never reads --, [`Invalid::Syntax`] for a declaration or a
/// comment not written as its production says and for a subset the
/// document ends inside, and the refusal of a default's reference.
fn internal_subset<'a>(rest: &mut Rest<'a>, types: &mut Types<'a>) -> Result<(), Invalid> {
    loop {
        rest.spaced();
        if rest.word("]") {
            return Ok(());
        }
        if rest.word("<!--") {
            subset_comment(rest)?;
        } else if rest.word("<!ELEMENT") {
            element_type(rest)?;
        } else if rest.word("<!ATTLIST") {
            attribute_list(rest, types)?;
        } else if ["<!ENTITY", "<!NOTATION", "<?"]
            .iter()
            .any(|declared| rest.0.starts_with(declared))
        {
            return Err(Invalid::Declared);
        } else {
            return Err(misread(rest));
        }
    }
}

/// Why the subset was refused where `rest` stands: a parameter entity's
/// reference is never read, the document's end leaves the declaration
/// unclosed, and anything else is not written as its production says.
fn misread(rest: &Rest<'_>) -> Invalid {
    match rest.next() {
        Some(b'%') => Invalid::Declared,
        Some(_) => Invalid::Syntax(Malformed::Written(Construct::DocumentType)),
        None => Invalid::Syntax(Malformed::Unclosed(Construct::DocumentType)),
    }
}

/// Nothing, where `rest` stands at `expected`, which is passed over;
/// else why not ([`misread`]).
fn expect(rest: &mut Rest<'_>, expected: &str) -> Result<(), Invalid> {
    if rest.word(expected) {
        Ok(())
    } else {
        Err(misread(rest))
    }
}

/// A comment in the subset after its `<!--`, passed over with its `-->`:
/// the first `--` in it ends it (production 15).
fn subset_comment(rest: &mut Rest<'_>) -> Result<(), Invalid> {
    let Some(end) = memchr::memmem::find(rest.0.as_bytes(), b"--") else {
        return Err(Invalid::Syntax(Malformed::Unclosed(
            Construct::DocumentType,
        )));
    };
    if rest.0.as_bytes().get(end + 2) != Some(&b'>') {
        return Err(Invalid::Syntax(Malformed::Written(Construct::Comment)));
    }
    rest.0 = &rest.0[end + 3..];
    Ok(())
}

/// An element type declaration after its `<!ELEMENT`, passed over with
/// its `>` (productions 45 to 51): a name, and its content `EMPTY`, `ANY`,
/// mixed or of children.
fn element_type(rest: &mut Rest<'_>) -> Result<(), Invalid> {
    if !rest.spaced() || !rest.name() || !rest.spaced() {
        return Err(misread(rest));
    }
    if !rest.word("EMPTY") && !rest.word("ANY") {
        expect(rest, "(")?;
        rest.spaced();
        if rest.word("#PCDATA") {
            mixed(rest)?;
        } else {
            children(rest)?;
        }
    }
    rest.spaced();
    expect(rest, ">")
}

/// Mixed content after its `(#PCDATA` (production 51): `)`, or the names
/// mixed in, each after `|`, and `)*`.
fn mixed(rest: &mut Rest<'_>) -> Result<(), Invalid> {
    let mut named = false;
    loop {
        rest.spaced();
        if rest.word(")") {
            // Names mixed in need the `*`; `#PCDATA` alone may have it.
            return if named {
                expect(rest, "*")
            } else {
                rest.word("*");
                Ok(())
            };
        }
        expect(rest, "|")?;
        rest.spaced();
        if !rest.name() {
            return Err(misread(rest));
        }
        named = true;
    }
}

/// Content of children after its first `(` (productions 47 to 50): names
/// and groups, each with its `?`, `*` or `+`, a group's members parted by
/// one separator, `|` for a choice or `,` for a sequence. The groups open
/// are held in a list, not in calls, so that no nesting costs the stack.
fn children(rest: &mut Rest<'_>) -> Result<(), Invalid> {
    // The separator of each group open, innermost last: none before its
    // second member.
    let mut open: Vec<Option<u8>> = vec![None];
    loop {
        rest.spaced();
        if rest.word("(") {
            open.push(None);
            continue;
        }
        if !rest.name() {
            return Err(misread(rest));
        }
        quantified(rest);
        // A member read: groups end, or the next member is parted from it.
        loop {
            rest.spaced();
            match rest.next() {
                Some(b')') => {
                    rest.0 = &rest.0[1..];
                    open.pop();
                    quantified(rest);
                    if open.is_empty() {
                        return Ok(());
                    }
                }
                Some(separator @ (b'|' | b',')) => {
                    match open.last_mut() {
                        Some(parted) if parted.is_none() => *parted = Some(separator),
                        Some(parted) if *parted == Some(separator) => {}
                        _ => return Err(misread(rest)),
                    }
                    rest.0 = &rest.0[1..];
                    break;
                }
                _ => return Err(misread(rest)),
            }
        }
    }
}

/// The `?`, `*` or `+` after a member of children's content, passed over
/// where one stands.
fn quantified(rest: &mut Rest<'_>) {
    if matches!(rest.next(), Some(b'?' | b'*' | b'+')) {
        rest.0 = &rest.0[1..];
    }
}

/// An attribute-list declaration after its `<!ATTLIST`, passed over with
/// its `>` (productions 52 to 60): an element's name, and each attribute's
/// name, type and default, its type kept in `types` where none was
/// declared before. A default's value is held to production 10 -- no `<`,
/// and references XML reads -- and not applied.
fn attribute_list<'a>(rest: &mut Rest<'a>, types: &mut Types<'a>) -> Result<(), Invalid> {
    if !rest.spaced() {
        return Err(misread(rest));
    }
    let Some(element) = rest.named() else {
        return Err(misread(rest));
    };
    loop {
        let spaced = rest.spaced();
        if rest.word(">") {
            return Ok(());
        }
        let attribute = if spaced { rest.named() } else { None };
        let Some(attribute) = attribute else {
            return Err(misread(rest));
        };
        if !rest.spaced() {
            return Err(misread(rest));
        }
        let tokenised = attribute_type(rest)?;
        types.entry((element, attribute)).or_insert(tokenised);
        if !rest.spaced() {
            return Err(misread(rest));
        }
        if rest.word("#REQUIRED") || rest.word("#IMPLIED") {
            continue;
        }
        if rest.word("#FIXED") && !rest.spaced() {
            return Err(misread(rest));
        }
        let Some(value) = rest.quoted() else {
            return Err(misread(rest));
        };
        if value.contains('<') {
            return Err(Invalid::Syntax(Malformed::Written(Construct::DocumentType)));
        }
        normalised(value)?;
    }
}

/// An attribute's type (productions 54 to 59): `CDATA`, a tokenised type,
/// a notation's names or an enumeration of name tokens; whether it is
/// other than `CDATA`.
fn attribute_type(rest: &mut Rest<'_>) -> Result<bool, Invalid> {
    if let Some(&word) = WORD_TYPES.iter().find(|&&word| rest.word(word)) {
        return Ok(word != "CDATA");
    }
    let notation = rest.word("NOTATION");
    if notation && !rest.spaced() {
        return Err(misread(rest));
    }
    expect(rest, "(")?;
    loop {
        rest.spaced();
        let listed = if notation {
            rest.name()
        } else {
            rest.name_token()
        };
        if !listed {
            return Err(misread(rest));
        }
        rest.spaced();
        if rest.word(")") {
            return Ok(true);
        }
        expect(rest, "|")?;
    }
}

/// `otherwise`, unless no `>` follows in `rest`: then the declaration is
/// not closed before the document ends.
fn unclosed_or(rest: &str, otherwise: Invalid) -> Invalid {
    if memchr::memchr(b'>', rest.as_bytes()).is_none() {
        Invalid::Syntax(Malformed::Unclosed(Construct::DocumentType))
    } else {
        otherwise
    }
}

/// The rest of an external identifier passed over (production 75), its
/// keyword already read: after `PUBLIC` a public identifier's literal and a
/// system literal, after `SYSTEM` a system literal, each after whitespace.
fn external_identifier(rest: &mut Rest<'_>, public: bool) -> Result<(), ()> {
    if public {
        if !rest.spaced() {
            return Err(());
        }
        let identifier = rest.quoted().ok_or(())?;
        if !identifier.bytes().all(is_public_identifier_byte) {
            return Err(());
        }
    }
    if !rest.spaced() {
        return Err(());
    }
    rest.quoted().map(|_| ()).ok_or(())
}

/// Whether a public identifier may hold `byte` (production 13, `PubidChar`).
fn is_public_identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b' ' | b'\r'
                | b'\n'
                | b'-'
                | b'\''
                | b'('
                | b')'
                | b'+'
                | b','
                | b'.'
                | b'/'
                | b':'
                | b'='
                | b'?'
                | b';'
                | b'!'
                | b'*'
                | b'#'
                | b'@'
                | b'$'
                | b'_'
                | b'%'
        )
}

#[cfg(test)]
mod tests {
    use super::{declaration, document_type};
    use crate::error::{Construct, Invalid, Malformed};

    #[test]
    fn a_declaration_is_its_version_then_its_encoding_then_whether_it_stands_alone() {
        for read in [
            " version=\"1.0\"",
            " version='1.0' ",
            " version = \"1.0\" encoding='UTF-8' standalone=\"yes\"",
            "\nversion=\"1.0\"\tstandalone='no'",
            " version=\"1.0\" encoding=\"utf-8\"",
        ] {
            assert!(declaration(read).is_ok(), "{read:?}");
        }
        for malformed in [
            "",
            "version=\"1.0\"",
            " encoding=\"UTF-8\"",
            " version=\"1.0\"encoding=\"UTF-8\"",
            " version=\"1.0\" standalone=\"maybe\"",
            " version=\"1.0\" standalone=\"yes\" encoding=\"UTF-8\"",
            " version=\"1.0\" encoding=\"8bit\"",
            " version=\"1.0\" encoding=\"\"",
            " version \"1.0\"",
            " version=1.0",
            " version=\"1.0'",
            " version=\"1.0\" other=\"x\"",
            " version=\"1.0\" encoding=\"UTF-8\"standalone=\"no\"",
            " version=\"1.0\" encoding UTF-8",
            " version=\"1.0\" encoding=UTF-8",
            " version=\"1.0\" standalone",
            " version=\"1.0\" standalone=no",
        ] {
            assert!(
                matches!(
                    declaration(malformed),
                    Err(Invalid::Syntax(Malformed::Written(Construct::Declaration)))
                ),
                "{malformed:?}"
            );
        }
        for read in [" version=\"1.1\"", " version=\"1.7\"", " version=\"1.10\""] {
            assert!(declaration(read).is_ok(), "{read}");
        }
        for refused in ["2.0", "1.", "1.x", "1.0 ", "11.0"] {
            assert!(
                matches!(
                    declaration(&format!(" version=\"{refused}\"")),
                    Err(Invalid::Version(found)) if found == refused
                ),
                "{refused}"
            );
        }
        assert!(matches!(
            declaration(" version=\"1.0\" encoding=\"ISO-8859-1\""),
            Err(Invalid::Encoding(found)) if found == "ISO-8859-1"
        ));
    }

    #[test]
    fn a_document_type_is_its_name_and_an_external_identifier() {
        for (text, name) in [
            (" a>", "a"),
            ("\ta SYSTEM \"a.dtd\" >", "a"),
            (" p:a PUBLIC '-//A//B' \"x>y\">", "p:a"),
            (" a PUBLIC \"a 'b'\" ''>", "a"),
        ] {
            let declared = document_type(text).unwrap_or_else(|_| panic!("{text:?}"));
            assert_eq!((declared.name, declared.length), (name, text.len()));
        }
        assert!(matches!(
            document_type(" a [<!ENTITY x 'y'>]>"),
            Err(Invalid::Declared)
        ));
        for malformed in [
            "a>",
            " 1a>",
            " a SYSTEM>",
            " a SYSTEM'b'>",
            " a PUBLIC 'a'>",
            " a PUBLIC 'a{' 'b'>",
            " a PUBLIC'a' 'b'>",
            " a SYSTEMS 'b'>",
            " a b>",
            " aSYSTEM 'b'>",
        ] {
            assert!(
                matches!(
                    document_type(malformed),
                    Err(Invalid::Syntax(Malformed::Written(Construct::DocumentType)))
                ),
                "{malformed:?}"
            );
        }
        for unclosed in ["", " ", " a", " a SYSTEM 'b'", " a SYSTEM 'b", " a PUBLIC "] {
            assert!(
                matches!(
                    document_type(unclosed),
                    Err(Invalid::Syntax(Malformed::Unclosed(
                        Construct::DocumentType
                    )))
                ),
                "{unclosed:?}"
            );
        }
    }

    /// Verifies: XML 1.0 section 2.8 (production 28b, the internal subset),
    /// read where it holds element types' and attribute lists'
    /// declarations and comments alone, each by its production (45 to 60,
    /// 15), and refused otherwise. Technique: equivalence classes of each
    /// declaration's kind, quotes and comments holding `>` and `]`, a
    /// parameter entity, and what follows the subset. Oracle: the
    /// specification's grammar.
    #[test]
    fn an_internal_subset_reads_where_it_declares_element_types_and_attribute_lists_alone() {
        for text in [
            " a []>",
            " a[]>",
            " a SYSTEM 'b' [ \n] >",
            " a [<!ELEMENT a (b)*><!-- c > ] --><!ATTLIST a v CDATA '>' w CDATA \"%\">]>",
            " a [<!ELEMENT a EMPTY><!ELEMENT b ANY><!ELEMENT c (#PCDATA)>]>",
            " a [<!ELEMENT a (#PCDATA)*><!ELEMENT b (#PCDATA | c | d)*>]>",
            " a [<!ELEMENT a ((b | c)+, d?, (e, f)*)><!ELEMENT b (c)>]>",
            " a [<!ATTLIST a b ID #REQUIRED c IDREFS #IMPLIED d (x | y-1 | 2) 'x'>]>",
            " a [<!ATTLIST a b NOTATION (n | m) #FIXED 'n' c NMTOKENS 'a &amp; b'>]>",
            " a [<!ATTLIST a>]>",
        ] {
            let declared = document_type(text)
                .unwrap_or_else(|error| panic!("{text:?}: {}", atomos_error::said(&error)));
            assert_eq!((declared.name, declared.length), ("a", text.len()));
        }
        let declared = document_type(
            " a [<!ATTLIST a b NMTOKEN #IMPLIED c CDATA #IMPLIED d (x | y) 'x'>\
             <!ATTLIST a b CDATA #IMPLIED c ID #IMPLIED><!ATTLIST p:e p:f IDREFS #IMPLIED>]>",
        )
        .expect("read");
        let mut types: Vec<_> = declared.types.into_iter().collect();
        types.sort_unstable();
        assert_eq!(
            types,
            [
                (("a", "b"), true),
                (("a", "c"), false),
                (("a", "d"), true),
                (("p:e", "p:f"), true)
            ],
            "the first declaration of an attribute binds (section 3.3)"
        );
        for declared in [
            " a [<!ENTITY x \"y\">]>",
            " a [<!NOTATION n SYSTEM \"n\">]>",
            " a [<?p i?>]>",
            " a [%b;]>",
            " a [<!ELEMENT a %b;>]>",
        ] {
            assert!(
                matches!(document_type(declared), Err(Invalid::Declared)),
                "{declared:?}"
            );
        }
        for malformed in [
            " a [text]>",
            " a [] x>",
            " a [<!ELEMENT a>]>",
            " a [<!ELEMENT a (b | c, d)>]>",
            " a [<!ELEMENT a (#PCDATA | b)>]>",
            " a [<!ELEMENT a (b c)>]>",
            " a [<!ELEMENTa ANY>]>",
            " a [<!ATTLIST a b CDATA>]>",
            " a [<!ATTLIST a b CDATA '<'>]>",
            " a [<!ATTLIST a b (x y) #IMPLIED>]>",
            " a [<!ATTLIST a b NUMBER #IMPLIED>]>",
            " a [<!-- c -- d -->]>",
        ] {
            assert!(
                matches!(
                    document_type(malformed),
                    Err(Invalid::Syntax(Malformed::Written(_)))
                ),
                "{malformed:?}"
            );
        }
        for unclosed in [" a [", " a [<!ELEMENT a ANY>", " a [<!-- c"] {
            assert!(
                matches!(
                    document_type(unclosed),
                    Err(Invalid::Syntax(Malformed::Unclosed(
                        Construct::DocumentType
                    )))
                ),
                "{unclosed:?}"
            );
        }
    }
}
