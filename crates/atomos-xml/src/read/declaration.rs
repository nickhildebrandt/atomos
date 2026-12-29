// SPDX-License-Identifier: Apache-2.0
//
// From quick-xml 0.43.0's `BytesDecl` in `src/events/mod.rs` by Johann
// Tuffe and the quick-xml contributors, under the MIT licence
// (ATTRIBUTION.md); the declaration and the document type read by their
// productions are atomos's own.

//! The two declarations of a document's prolog, read by their productions:
//! the XML declaration (XML 1.0, section 2.8, productions 23 to 26, 32, 80
//! and 81) -- its version, of which 1.0 alone is read, its encoding, of
//! which UTF-8 alone is, and whether it stands alone -- and a document
//! type declaration's name and external identifier (productions 28, 75,
//! 11 and 12), whose internal subset is never read.

use crate::characters::{is_whitespace_byte, name_length};
use crate::error::{Construct, Invalid, Malformed};
use crate::read::abridged;

/// What every version an XML 1.0 document may declare begins with:
/// production 26, `VersionNum ::= '1.' [0-9]+`, of XML 1.0's fifth edition,
/// which reads a document of any such version as one of 1.0 (section 2.8).
const VERSION: &str = "1.";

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

/// What a document type declaration declares: its name, and whether an
/// internal subset follows it -- which declares entities, and is refused.
pub(crate) struct DocumentType<'a> {
    /// The name, which the root element has.
    pub(crate) name: &'a str,
    /// How many bytes of the text after `<!DOCTYPE` the declaration takes,
    /// its `>` among them.
    pub(crate) length: usize,
}

/// The document type declaration whose text, after `<!DOCTYPE`, `text`
/// begins with: a name and an external identifier, and no internal subset.
///
/// # Errors
///
/// [`Invalid::Declared`] for an internal subset, [`Invalid::Syntax`] for a
/// declaration not written as its production says or not closed.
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
    match rest.0.as_bytes().first() {
        Some(b'>') => Ok(DocumentType {
            name,
            length: text.len() - rest.0.len() + 1,
        }),
        Some(b'[') => Err(Invalid::Declared),
        Some(_) => Err(written(())),
        None => Err(Invalid::Syntax(Malformed::Unclosed(
            Construct::DocumentType,
        ))),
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
        assert!(matches!(
            document_type(" a SYSTEM 'b' []>"),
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
}
