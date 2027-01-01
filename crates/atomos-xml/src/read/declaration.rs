// SPDX-License-Identifier: Apache-2.0

//! Follows `quick-xml`: `src/events/mod.rs`; the declaration and the document
//! type read by their productions are atomos's own.
//!
//! The two declarations of a document's prolog, read by their productions:
//! the XML declaration (XML 1.0, section 2.8, productions 23 to 26, 32, 80
//! and 81) -- its version, a 1.x read as 1.0, its encoding, of which UTF-8
//! alone is read, and whether it stands alone -- and a document type
//! declaration's name and external identifier (productions 28, 75, 11 and
//! 12), and its internal subset where it declares element types and
//! attribute lists alone (productions 28b, 45 to 60 and 15), each held to
//! its production and each refusal in it at its own place; of what they
//! declare, only which attributes' types are other than CDATA is applied,
//! to how their values normalise, and which namespace declarations are
//! given a default noted, so that an element leaving one unmade is refused.

use std::collections::HashMap;

use crate::characters::{continues_name, is_whitespace_byte, name_length};
use crate::error::{Construct, Malformed, Refused, Unread};
use crate::read::abridged;
use crate::read::attributes::normalised;
use crate::read::namespaces;
use crate::read::tokens::Fault;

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

/// What an internal subset declares that the reader applies or holds the
/// document to: each attribute's type, and each namespace declaration --
/// `xmlns`, or `xmlns:` and a prefix -- it gives a default or a fixed
/// value, by its element's name and its own as written.
#[derive(Debug, Default)]
pub(crate) struct Subset<'a> {
    /// The types.
    pub(crate) types: Types<'a>,
    /// The namespace declarations given a default, each by its element's
    /// name and its own: an element of that name that does not make the
    /// declaration itself is refused, since the namespace the default
    /// would declare is one the reader does not see.
    pub(crate) defaulted: Vec<(&'a str, &'a str)>,
}

/// A declaration's text, read from its start: what is left of it, and the
/// length of the whole it was cut from, so that the place of what is left
/// is known.
struct Rest<'a>(&'a str, usize);

impl<'a> Rest<'a> {
    /// `text`, read from the byte `at` of the whole it was cut from.
    fn from(whole: &'a str, at: usize) -> Self {
        Self(&whole[at..], whole.len())
    }

    /// The byte of the whole that comes next.
    const fn offset(&self) -> usize {
        self.1 - self.0.len()
    }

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
/// [`Malformed::Written`] for a declaration not written as its production
/// says -- a version that is no `VersionNum` among it, as an encoding that
/// is no `EncName` is, so that a refusal never shows a version --
/// [`Unread::Encoding`] for an encoding but UTF-8.
pub(crate) fn declaration(text: &str) -> Result<(), Refused> {
    let malformed = |()| Refused::Malformed(Malformed::Written(Construct::Declaration));
    let mut rest = Rest::from(text, 0);
    let mut spaced = rest.spaced();
    let version = match rest.pseudo_attribute("version").map_err(malformed)? {
        Some(version) if spaced => version,
        _ => return Err(malformed(())),
    };
    let numbered = version
        .strip_prefix(VERSION)
        .is_some_and(|minor| !minor.is_empty() && minor.bytes().all(|byte| byte.is_ascii_digit()));
    if !numbered {
        return Err(malformed(()));
    }
    spaced = rest.spaced();
    // The declaration is held to its production whole before its encoding
    // is judged: one not written as XML writes one is no XML, whatever it
    // says its encoding is.
    let encoding = rest.pseudo_attribute("encoding").map_err(malformed)?;
    if let Some(encoding) = encoding {
        if !spaced || !is_encoding_name(encoding) {
            return Err(malformed(()));
        }
        spaced = rest.spaced();
    }
    if let Some(standalone) = rest.pseudo_attribute("standalone").map_err(malformed)? {
        if !spaced || !matches!(standalone, "yes" | "no") {
            return Err(malformed(()));
        }
        rest.spaced();
    }
    if !rest.0.is_empty() {
        return Err(malformed(()));
    }
    match encoding {
        Some(encoding) if !encoding.eq_ignore_ascii_case("utf-8") => {
            Err(Unread::Encoding(abridged(encoding)).into())
        }
        _ => Ok(()),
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
#[derive(Debug)]
pub(crate) struct DocumentType<'a> {
    /// The name, which the root element has.
    pub(crate) name: &'a str,
    /// What its internal subset declares that is applied.
    pub(crate) subset: Subset<'a>,
    /// How many bytes of the text from `<!DOCTYPE` the declaration takes,
    /// its `>` among them.
    pub(crate) length: usize,
}

/// A markup declaration of the internal subset as it is read: where it
/// begins, and which construct it is.
struct Within {
    /// The byte of its `<`, from the document type declaration's.
    at: usize,
    /// What it is.
    construct: Construct,
}

impl Within {
    /// The declaration refused where `rest` stands: a parameter entity's
    /// reference there, which is never read, at its `%`; the document's
    /// end, or a literal the document ends inside, the declaration not
    /// closed; anything else, the declaration not written as its
    /// production says -- each of those two at the declaration's `<`.
    fn misread(&self, rest: &Rest<'_>) -> Fault {
        match rest.next() {
            Some(b'%') => Fault {
                at: rest.offset(),
                why: Unread::ParameterEntity.into(),
            },
            Some(quote @ (b'"' | b'\''))
                if memchr::memchr(quote, &rest.0.as_bytes()[1..]).is_none() =>
            {
                self.refused(Malformed::Unclosed(self.construct).into())
            }
            Some(_) => self.refused(Malformed::Written(self.construct).into()),
            None => self.refused(Malformed::Unclosed(self.construct).into()),
        }
    }

    /// `why`, refused at the declaration's `<`.
    const fn refused(&self, why: Refused) -> Fault {
        Fault { at: self.at, why }
    }

    /// Nothing, where `rest` stands at `expected`, which is passed over;
    /// else why not ([`Within::misread`]).
    fn expect(&self, rest: &mut Rest<'_>, expected: &str) -> Result<(), Fault> {
        if rest.word(expected) {
            Ok(())
        } else {
            Err(self.misread(rest))
        }
    }
}

/// The document type declaration `text` begins with, its `<!DOCTYPE`
/// among it: a name, an external identifier, and an internal subset of
/// element types' and attribute lists' declarations and comments
/// ([`internal_subset`]) defining at most `most` attributes.
///
/// # Errors
///
/// [`Fault`], at its byte of `text`: [`Malformed::Written`] and
/// [`Malformed::Unclosed`] of the declaration at its `<` where it is not
/// written as its production says or not closed, and each refusal of its
/// internal subset at its own place.
pub(crate) fn document_type(text: &str, most: usize) -> Result<DocumentType<'_>, Fault> {
    let written = |()| Fault {
        at: 0,
        why: Malformed::Written(Construct::DocumentType).into(),
    };
    let mut rest = Rest::from(text, "<!DOCTYPE".len());
    if !rest.spaced() {
        return Err(unclosed_or(rest.0, written(())));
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
    let mut subset = Subset::default();
    if rest.word("[") {
        internal_subset(&mut rest, &mut subset, most)?;
        rest.spaced();
    }
    match rest.next() {
        Some(b'>') => Ok(DocumentType {
            name,
            subset,
            length: rest.offset() + 1,
        }),
        Some(_) => Err(written(())),
        None => Err(Fault {
            at: 0,
            why: Malformed::Unclosed(Construct::DocumentType).into(),
        }),
    }
}

/// The internal subset `rest` begins with after its `[`, passed over with
/// its `]`: element type declarations, attribute-list declarations,
/// comments and whitespace (productions 28b, 45 to 60 and 15), each held
/// to its production. Of what it declares, each attribute's type is
/// applied and each namespace declaration given a default noted, into
/// `subset`, whose types hold at most `most`: an attribute's default stays
/// the caller's to state.
///
/// # Errors
///
/// [`Fault`], each at the place of what it refuses: [`Unread`] for an
/// entity's or a notation's declaration, a processing instruction, a
/// parameter entity's reference -- what this reader never reads -- and
/// more than `most` attributes defined; [`Malformed`] for a declaration
/// or a comment not written as its production says and for a subset the
/// document ends inside, and the refusal of a default's reference.
fn internal_subset<'a>(
    rest: &mut Rest<'a>,
    subset: &mut Subset<'a>,
    most: usize,
) -> Result<(), Fault> {
    loop {
        rest.spaced();
        let at = rest.offset();
        let within = |construct| Within { at, construct };
        if rest.word("]") {
            return Ok(());
        }
        if rest.word("<!--") {
            subset_comment(rest, at)?;
        } else if rest.word("<!ELEMENT") {
            element_type(rest, &within(Construct::ElementType))?;
        } else if rest.word("<!ATTLIST") {
            attribute_list(rest, &within(Construct::AttributeList), subset, most)?;
        } else {
            let why = if rest.0.starts_with("<!ENTITY") {
                Unread::EntityDeclaration.into()
            } else if rest.0.starts_with("<!NOTATION") {
                Unread::NotationDeclaration.into()
            } else if rest.0.starts_with("<?") {
                Unread::SubsetInstruction.into()
            } else if rest.0.is_empty() {
                // The document ends inside the subset: the declaration is
                // not closed, at its own `<`.
                return Err(Fault {
                    at: 0,
                    why: Malformed::Unclosed(Construct::DocumentType).into(),
                });
            } else {
                return Err(within(Construct::DocumentType).misread(rest));
            };
            return Err(Fault { at, why });
        }
    }
}

/// A comment in the subset, which begins at `at`, after its `<!--`, passed
/// over with its `-->`: the first `--` in it ends it (production 15).
fn subset_comment(rest: &mut Rest<'_>, at: usize) -> Result<(), Fault> {
    let unclosed = Fault {
        at,
        why: Malformed::Unclosed(Construct::Comment).into(),
    };
    let Some(end) = memchr::memmem::find(rest.0.as_bytes(), b"--") else {
        return Err(unclosed);
    };
    match rest.0.as_bytes().get(end + 2) {
        Some(b'>') => {
            rest.0 = &rest.0[end + 3..];
            Ok(())
        }
        Some(_) => Err(Fault {
            at: rest.offset() + end,
            why: Malformed::DoubleHyphen.into(),
        }),
        None => Err(unclosed),
    }
}

/// An element type declaration after its `<!ELEMENT`, passed over with
/// its `>` (productions 45 to 51): a name, and its content `EMPTY`, `ANY`,
/// mixed or of children.
fn element_type(rest: &mut Rest<'_>, within: &Within) -> Result<(), Fault> {
    if !rest.spaced() || !rest.name() || !rest.spaced() {
        return Err(within.misread(rest));
    }
    if !rest.word("EMPTY") && !rest.word("ANY") {
        within.expect(rest, "(")?;
        rest.spaced();
        if rest.word("#PCDATA") {
            mixed(rest, within)?;
        } else {
            children(rest, within)?;
        }
    }
    rest.spaced();
    within.expect(rest, ">")
}

/// Mixed content after its `(#PCDATA` (production 51): `)`, or the names
/// mixed in, each after `|`, and `)*`.
fn mixed(rest: &mut Rest<'_>, within: &Within) -> Result<(), Fault> {
    let mut named = false;
    loop {
        rest.spaced();
        if rest.word(")") {
            // Names mixed in need the `*`; `#PCDATA` alone may have it.
            return if named {
                within.expect(rest, "*")
            } else {
                rest.word("*");
                Ok(())
            };
        }
        within.expect(rest, "|")?;
        rest.spaced();
        if !rest.name() {
            return Err(within.misread(rest));
        }
        named = true;
    }
}

/// Content of children after its first `(` (productions 47 to 50): names
/// and groups, each with its `?`, `*` or `+`, a group's members parted by
/// one separator, `|` for a choice or `,` for a sequence. The groups open
/// are held in a list, not in calls, so that no nesting costs the stack.
fn children(rest: &mut Rest<'_>, within: &Within) -> Result<(), Fault> {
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
            return Err(within.misread(rest));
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
                        _ => return Err(within.misread(rest)),
                    }
                    rest.0 = &rest.0[1..];
                    break;
                }
                _ => return Err(within.misread(rest)),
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
/// definition -- its name, type and default -- its type kept in the
/// subset's types where none was declared before, and the types held to
/// `most`. A default's value is held to production 10 -- no `<`, and
/// references XML reads -- and not applied; a namespace declaration given
/// one by the definition that binds it is noted in the subset.
fn attribute_list<'a>(
    rest: &mut Rest<'a>,
    within: &Within,
    subset: &mut Subset<'a>,
    most: usize,
) -> Result<(), Fault> {
    if !rest.spaced() {
        return Err(within.misread(rest));
    }
    let Some(element) = rest.named() else {
        return Err(within.misread(rest));
    };
    loop {
        let spaced = rest.spaced();
        if rest.word(">") {
            return Ok(());
        }
        let defined = rest.offset();
        let attribute = if spaced { rest.named() } else { None };
        let Some(attribute) = attribute else {
            return Err(within.misread(rest));
        };
        if !rest.spaced() {
            return Err(within.misread(rest));
        }
        let tokenised = attribute_type(rest, within)?;
        let binds = !subset.types.contains_key(&(element, attribute));
        if binds {
            if subset.types.len() == most {
                return Err(Fault {
                    at: defined,
                    why: Unread::Definitions { limit: most }.into(),
                });
            }
            subset.types.insert((element, attribute), tokenised);
        }
        if !rest.spaced() {
            return Err(within.misread(rest));
        }
        if rest.word("#REQUIRED") || rest.word("#IMPLIED") {
            continue;
        }
        if rest.word("#FIXED") && !rest.spaced() {
            return Err(within.misread(rest));
        }
        let Some(value) = rest.quoted() else {
            return Err(within.misread(rest));
        };
        if binds && namespaces::declared(attribute).is_some() {
            subset.defaulted.push((element, attribute));
        }
        if value.contains('<') {
            return Err(within.refused(Malformed::Angle.into()));
        }
        normalised(value).map_err(|why| within.refused(why))?;
    }
}

/// An attribute's type (productions 54 to 59): `CDATA`, a tokenised type,
/// a notation's names or an enumeration of name tokens; whether it is
/// other than `CDATA`.
fn attribute_type(rest: &mut Rest<'_>, within: &Within) -> Result<bool, Fault> {
    if let Some(&word) = WORD_TYPES.iter().find(|&&word| rest.word(word)) {
        return Ok(word != "CDATA");
    }
    let notation = rest.word("NOTATION");
    if notation && !rest.spaced() {
        return Err(within.misread(rest));
    }
    within.expect(rest, "(")?;
    loop {
        rest.spaced();
        let listed = if notation {
            rest.name()
        } else {
            rest.name_token()
        };
        if !listed {
            return Err(within.misread(rest));
        }
        rest.spaced();
        if rest.word(")") {
            return Ok(true);
        }
        within.expect(rest, "|")?;
    }
}

/// `otherwise`, unless no `>` follows in `rest`: then the declaration is
/// not closed before the document ends, at its `<`.
fn unclosed_or(rest: &str, otherwise: Fault) -> Fault {
    if memchr::memchr(b'>', rest.as_bytes()).is_none() {
        Fault {
            at: 0,
            why: Malformed::Unclosed(Construct::DocumentType).into(),
        }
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
    use crate::error::{Construct, Malformed, Refused, Unread};
    use crate::read::tokens::Fault;

    /// Whether `refused` is `Malformed::Written` of the XML declaration.
    fn written_declaration(refused: &Result<(), Refused>) -> bool {
        matches!(
            refused,
            Err(Refused::Malformed(Malformed::Written(
                Construct::Declaration
            )))
        )
    }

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
            " version=\"1.0\" encoding=\"latin1\" standalone=\"maybe\"",
        ] {
            assert!(
                written_declaration(&declaration(malformed)),
                "{malformed:?}"
            );
        }
        assert!(matches!(
            declaration(" version=\"1.0\" encoding=\"ISO-8859-1\""),
            Err(Refused::Unread(Unread::Encoding(found))) if found == "ISO-8859-1"
        ));
    }

    /// Verifies: REQ-FORMAT-73. Technique: equivalence classes -- versions 1.x, numbers of another form, and a scanner's forged versions holding a C1 control sequence, NEL and a right-to-left override. Oracle: the production.
    /// XML 1.0 section 2.8, production 26 (`VersionNum ::= '1.' [0-9]+`), and
    /// its fifth edition's reading of a version 1.x as 1.0; a version that is
    /// no `VersionNum` refused as the declaration not written as XML writes
    /// one, as an encoding that is no `EncName` is, so that no refusal shows
    /// what a version holds (clarity round 43, N43-1).
    #[test]
    fn a_version_is_read_by_its_production_and_never_shown() {
        for read in ["1.0", "1.1", "1.7", "1.10", "1.0000"] {
            assert!(
                declaration(&format!(" version=\"{read}\"")).is_ok(),
                "{read}"
            );
        }
        for refused in [
            "2.0",
            "1.",
            "1.x",
            "1.0 ",
            " 1.0",
            "11.0",
            "1,0",
            "1.\u{0663}",
            "",
            "1.\u{9b}31mFORGED\u{9b}0m",
            "1.\u{85}FORGED\u{202e}txt.exe",
        ] {
            let refusal = declaration(&format!(" version=\"{refused}\""));
            assert!(written_declaration(&refusal), "{refused:?}");
        }
    }

    /// The place and the reason `text` is refused for.
    fn refusal(text: &str) -> (usize, String) {
        let Fault { at, why } = document_type(text, 4).expect_err(text);
        (at, format!("{why:?}"))
    }

    #[test]
    fn a_document_type_is_its_name_and_an_external_identifier() {
        for (text, name) in [
            ("<!DOCTYPE a>", "a"),
            ("<!DOCTYPE\ta SYSTEM \"a.dtd\" >", "a"),
            ("<!DOCTYPE p:a PUBLIC '-//A//B' \"x>y\">", "p:a"),
            ("<!DOCTYPE a PUBLIC \"a 'b'\" ''>", "a"),
        ] {
            let declared = document_type(text, 0).expect(text);
            assert_eq!((declared.name, declared.length), (name, text.len()));
        }
        let declared = document_type("<!DOCTYPE a>rest", 0).expect("rest");
        assert_eq!(declared.length, "<!DOCTYPE a>".len());
        let written = format!(
            "{:?}",
            Refused::from(Malformed::Written(Construct::DocumentType))
        );
        for malformed in [
            "<!DOCTYPEa>",
            "<!DOCTYPE 1a>",
            "<!DOCTYPE a SYSTEM>",
            "<!DOCTYPE a SYSTEM'b'>",
            "<!DOCTYPE a PUBLIC 'a'>",
            "<!DOCTYPE a PUBLIC 'a{' 'b'>",
            "<!DOCTYPE a PUBLIC'a' 'b'>",
            "<!DOCTYPE a SYSTEMS 'b'>",
            "<!DOCTYPE a b>",
            "<!DOCTYPE aSYSTEM 'b'>",
        ] {
            assert_eq!(refusal(malformed), (0, written.clone()), "{malformed:?}");
        }
        let unclosed = format!(
            "{:?}",
            Refused::from(Malformed::Unclosed(Construct::DocumentType))
        );
        for text in [
            "<!DOCTYPE",
            "<!DOCTYPE ",
            "<!DOCTYPE a",
            "<!DOCTYPE a SYSTEM 'b'",
            "<!DOCTYPE a SYSTEM 'b",
            "<!DOCTYPE a PUBLIC ",
        ] {
            assert_eq!(refusal(text), (0, unclosed.clone()), "{text:?}");
        }
    }

    /// Verifies: REQ-FORMAT-73. Technique: equivalence classes of each declaration's kind, quotes and comments holding `>` and `]`, and what follows the subset. Oracle: the specification's grammar.
    /// XML 1.0 section 2.8 (production 28b, the internal subset), read where it
    /// holds element types' and attribute lists' declarations and comments
    /// alone, each by its production (45 to 60, 15), and refused otherwise.
    #[test]
    fn an_internal_subset_reads_where_it_declares_element_types_and_attribute_lists_alone() {
        for text in [
            "<!DOCTYPE a []>",
            "<!DOCTYPE a[]>",
            "<!DOCTYPE a SYSTEM 'b' [ \n] >",
            "<!DOCTYPE a [<!ELEMENT a (b)*><!-- c > ] --><!ATTLIST a v CDATA '>' w CDATA \"%\">]>",
            "<!DOCTYPE a [<!ELEMENT a EMPTY><!ELEMENT b ANY><!ELEMENT c (#PCDATA)>]>",
            "<!DOCTYPE a [<!ELEMENT a (#PCDATA)*><!ELEMENT b (#PCDATA | c | d)*>]>",
            "<!DOCTYPE a [<!ELEMENT a ((b | c)+, d?, (e, f)*)><!ELEMENT b (c)>]>",
            "<!DOCTYPE a [<!ATTLIST a b ID #REQUIRED c IDREFS #IMPLIED d (x | y-1 | 2) 'x'>]>",
            "<!DOCTYPE a [<!ATTLIST a b NOTATION (n | m) #FIXED 'n' c NMTOKENS 'a &amp; b'>]>",
            "<!DOCTYPE a [<!ATTLIST a>]>",
            "<!DOCTYPE a [<!ATTLIST a xmlns CDATA #IMPLIED xmlns:p CDATA #REQUIRED>]>",
        ] {
            let declared = document_type(text, 4).expect(text);
            assert!(declared.subset.defaulted.is_empty(), "{text:?}");
            assert_eq!((declared.name, declared.length), ("a", text.len()));
        }
        let declared = document_type(
            "<!DOCTYPE a [<!ATTLIST a b NMTOKEN #IMPLIED c CDATA #IMPLIED d (x | y) 'x'>\
             <!ATTLIST a b CDATA #IMPLIED c ID #IMPLIED><!ATTLIST p:e p:f IDREFS #IMPLIED>]>",
            4,
        )
        .expect("read");
        let mut types: Vec<_> = declared.subset.types.into_iter().collect();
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
    }

    /// Verifies: REQ-FORMAT-73. Technique: equivalence classes of each refusal, each at a column past the subset's start. Oracle: the specification's grammar and the byte of the construct, counted by hand.
    /// After archreview-r174 R174-4 (d), every refusal inside an internal subset at
    /// its own place and by its own condition, the half not read: an entity's
    /// or a notation's declaration, a processing instruction, a parameter
    /// entity's reference, at its `<` or its `%`, and an entity's reference in
    /// a default at its declaration's `<`.
    #[test]
    fn every_construct_not_read_inside_an_internal_subset_is_refused_at_its_own_place() {
        let unread = |unread: Unread| format!("{:?}", Refused::from(unread));
        for (text, at, why) in [
            (
                "<!DOCTYPE a [<!ENTITY x \"y\">]>",
                13,
                unread(Unread::EntityDeclaration),
            ),
            (
                "<!DOCTYPE a [ <!NOTATION n SYSTEM \"n\">]>",
                14,
                unread(Unread::NotationDeclaration),
            ),
            (
                "<!DOCTYPE a [<!ELEMENT a ANY><?p i?>]>",
                29,
                unread(Unread::SubsetInstruction),
            ),
            ("<!DOCTYPE a [%b;]>", 13, unread(Unread::ParameterEntity)),
            (
                "<!DOCTYPE a [<!ELEMENT a %b;>]>",
                25,
                unread(Unread::ParameterEntity),
            ),
            (
                "<!DOCTYPE a [<!ATTLIST a b CDATA '&c;'>]>",
                13,
                unread(Unread::Entity("c".to_owned())),
            ),
        ] {
            assert_eq!(refusal(text), (at, why), "{text:?}");
        }
    }

    /// Verifies: REQ-FORMAT-73. Technique: equivalence classes of each refusal. Oracle: the specification's grammar and the byte of the construct, counted by hand.
    /// After archreview-r174 R174-4 (d), the malformed half: a declaration not
    /// written as its production says, or the document ending inside it, at its
    /// own `<`; `--` in a comment at the hyphens.
    #[test]
    fn every_malformed_construct_inside_an_internal_subset_is_refused_at_its_own_place() {
        let malformed = |malformed: Malformed| format!("{:?}", Refused::from(malformed));
        let written = |construct| malformed(Malformed::Written(construct));
        let unclosed = |construct| malformed(Malformed::Unclosed(construct));
        for (text, at, why) in [
            ("<!DOCTYPE a [text]>", 13, written(Construct::DocumentType)),
            ("<!DOCTYPE a [] x>", 0, written(Construct::DocumentType)),
            (
                "<!DOCTYPE a [<!ELEMENT b ANY><!ELEMENT a>]>",
                29,
                written(Construct::ElementType),
            ),
            (
                "<!DOCTYPE a [<!ELEMENT a (b | c, d)>]>",
                13,
                written(Construct::ElementType),
            ),
            (
                "<!DOCTYPE a [<!ELEMENT a (#PCDATA | b)>]>",
                13,
                written(Construct::ElementType),
            ),
            (
                "<!DOCTYPE a [<!ELEMENT a (b c)>]>",
                13,
                written(Construct::ElementType),
            ),
            (
                "<!DOCTYPE a [<!ELEMENTa ANY>]>",
                13,
                written(Construct::ElementType),
            ),
            (
                "<!DOCTYPE a [<!ATTLIST a b CDATA>]>",
                13,
                written(Construct::AttributeList),
            ),
            (
                "<!DOCTYPE a [ <!ATTLIST a b (x y) #IMPLIED>]>",
                14,
                written(Construct::AttributeList),
            ),
            (
                "<!DOCTYPE a [<!ATTLIST a b NUMBER #IMPLIED>]>",
                13,
                written(Construct::AttributeList),
            ),
            (
                "<!DOCTYPE a [<!ATTLIST a b CDATA '<'>]>",
                13,
                malformed(Malformed::Angle),
            ),
            (
                "<!DOCTYPE a [<!-- c -- d -->]>",
                20,
                malformed(Malformed::DoubleHyphen),
            ),
            ("<!DOCTYPE a [", 0, unclosed(Construct::DocumentType)),
            (
                "<!DOCTYPE a [<!ELEMENT a ANY>",
                0,
                unclosed(Construct::DocumentType),
            ),
            (
                "<!DOCTYPE a [<!ELEMENT a ANY><!ATTLIST a",
                29,
                unclosed(Construct::AttributeList),
            ),
            (
                "<!DOCTYPE a [<!ELEMENT a (b",
                13,
                unclosed(Construct::ElementType),
            ),
            ("<!DOCTYPE a [<!-- c", 13, unclosed(Construct::Comment)),
            ("<!DOCTYPE a [<!-- c --", 13, unclosed(Construct::Comment)),
        ] {
            assert_eq!(refusal(text), (at, why), "{text:?}");
        }
    }

    /// Verifies: REQ-FORMAT-73. Technique: equivalence classes, each place a declaration's production asks for whitespace, a name or a name token and finds none. Oracle: productions 45 to 60, the declaration's `<` counted by hand.
    /// What an element type's or an attribute list's production asks for
    /// and does not find refuses the declaration as not written as XML
    /// writes one, at its `<`.
    #[test]
    fn a_declaration_missing_what_its_production_asks_for_is_refused_at_its_start() {
        let written = |construct| format!("{:?}", Refused::from(Malformed::Written(construct)));
        for (text, construct) in [
            (
                "<!DOCTYPE a [<!ELEMENT a (#PCDATA | )*>]>",
                Construct::ElementType,
            ),
            ("<!DOCTYPE a [<!ELEMENT a (b, )>]>", Construct::ElementType),
            (
                "<!DOCTYPE a [<!ATTLISTa b CDATA #IMPLIED>]>",
                Construct::AttributeList,
            ),
            (
                "<!DOCTYPE a [<!ATTLIST 1 b CDATA #IMPLIED>]>",
                Construct::AttributeList,
            ),
            (
                "<!DOCTYPE a [<!ATTLIST a b CDATA #FIXED\"x\">]>",
                Construct::AttributeList,
            ),
            (
                "<!DOCTYPE a [<!ATTLIST a b NOTATION(x) #IMPLIED>]>",
                Construct::AttributeList,
            ),
            (
                "<!DOCTYPE a [<!ATTLIST a b (x|) #IMPLIED>]>",
                Construct::AttributeList,
            ),
        ] {
            assert_eq!(refusal(text), (13, written(construct)), "{text:?}");
        }
    }

    /// Verifies: REQ-FORMAT-73. Technique: equivalence classes of the default's kind and of the attribute's name. Oracle: XML 1.0 section 3.3 (the first definition binds) and 3.3.2 (defaults), Namespaces in XML 1.0 section 3 (declarations).
    /// After archreview-r174 R174-4 (c): a namespace declaration given a default or a
    /// fixed value by the definition that binds it is noted by its element's
    /// name and its own -- shared-mime-info's `freedesktop.org.xml` fixes
    /// `xmlns` on `mime-info` so --, and none else: an attribute that is no
    /// namespace declaration, one with no default, one a later definition gives
    /// a default.
    #[test]
    fn a_namespace_declaration_given_a_default_is_noted_by_its_element() {
        let declared = document_type(
            "<!DOCTYPE e [<!ATTLIST e xmlns CDATA \"urn:d\" x CDATA #IMPLIED \
             xmlns:p CDATA #FIXED \"urn:f\"><!ATTLIST f xmlns:q CDATA #IMPLIED \
             xmlnsx CDATA \"1\" p:xmlns CDATA \"2\"><!ATTLIST f xmlns:q CDATA \"urn:q\">]>",
            8,
        )
        .expect("read");
        assert_eq!(
            declared.subset.defaulted,
            [("e", "xmlns"), ("e", "xmlns:p")]
        );
    }

    /// Verifies: REQ-FORMAT-72. Technique: boundary values. Oracle: the bound.
    /// After archreview-r174 R174-4 (b): the attributes an internal subset defines
    /// are held to their bound before the table of their types grows, at the
    /// definition past it; a definition of one already defined binds nothing
    /// and counts for none.
    #[test]
    fn the_attributes_a_subset_defines_are_held_to_their_bound() {
        let four = "<!DOCTYPE a [<!ATTLIST a b CDATA #IMPLIED c CDATA #IMPLIED>\
                    <!ATTLIST e b CDATA #IMPLIED c CDATA #IMPLIED b ID #IMPLIED>";
        let closed = format!("{four}]>");
        let declared = document_type(&closed, 4).expect("four");
        assert_eq!(declared.subset.types.len(), 4);
        assert_eq!(
            refusal(&format!("{four}<!ATTLIST f g CDATA #IMPLIED>]>")),
            (
                four.len() + 12,
                format!("{:?}", Refused::from(Unread::Definitions { limit: 4 }))
            )
        );
        assert!(document_type("<!DOCTYPE a [<!ATTLIST a b CDATA #IMPLIED>]>", 0).is_err());
        assert!(document_type("<!DOCTYPE a [<!ATTLIST a>]>", 0).is_ok());
    }
}
