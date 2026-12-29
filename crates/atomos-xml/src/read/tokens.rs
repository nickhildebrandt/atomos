// SPDX-License-Identifier: Apache-2.0
//
// From quick-xml 0.43.0's reader -- `src/reader/mod.rs`, `state.rs` and
// `slice_reader.rs`, and the parsers of a tag and a processing
// instruction, `src/parser/element.rs` and `pi.rs` -- by Johann Tuffe and
// the quick-xml contributors, under the MIT licence (ATTRIBUTION.md);
// each production read whole, the attributes read with their tag, and the
// names of the open elements kept as slices of the text, are atomos's own.

//! The tokeniser: a document's text cut into its constructs in order -- a
//! start tag with its attributes as written, an end tag held to the
//! element it closes, a run of text, a reference, a CDATA section, a
//! comment, a processing instruction, the XML declaration and a document
//! type declaration -- each at the byte it begins at, and refused at its
//! place where XML 1.0 forbids how it is written.
//!
//! The whole document is in memory and is UTF-8 before it is cut, so a
//! construct is a slice of its text, never a copy: what ends a construct
//! is found by searching its bytes for the one or two bytes that can end
//! it (`memchr`), each of them ASCII, and so a slice always falls between
//! two characters.

use memchr::memmem;

use crate::characters::{all_held, is_whitespace_byte, name_length};
use crate::error::{Construct, Invalid, Malformed};
use crate::read::abridged;
use crate::read::declaration::{Types, document_type};
use crate::read::references::reference;

/// A start tag's attribute as its literal text: its name and its value
/// between the quotation marks, no reference in it read yet.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Literal<'a> {
    /// Its name, prefix and all.
    pub(crate) name: &'a str,
    /// Its value as written.
    pub(crate) value: &'a str,
}

/// A construct of the document.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Token<'a> {
    /// A start tag: the element's name, prefix and all, and whether the
    /// tag is the empty element's, which also ends it. Its attributes are
    /// [`Tokens::attributes`] until the next construct.
    Start {
        /// The element's name.
        name: &'a str,
        /// Whether it is empty, `<name/>`.
        empty: bool,
    },
    /// An end tag, the element it closes the innermost open.
    End,
    /// Text: neither `<` nor `&` in it, its line ends as written.
    Text(&'a str),
    /// A reference, the character it stands for.
    Reference(char),
    /// A CDATA section's text, as written.
    Section(&'a str),
    /// A comment's text, between `<!--` and `-->`, as written.
    Comment(&'a str),
    /// A processing instruction: its target, and its data as written --
    /// what stands between the target and `?>`, the whitespace before it
    /// among it.
    Instruction {
        /// Its target.
        target: &'a str,
        /// Its data.
        data: &'a str,
    },
    /// The XML declaration, its text between `<?xml` and `?>`.
    Declaration(&'a str),
    /// A document type declaration, its name.
    DocumentType(&'a str),
}

/// A refusal of the tokeniser's, at the byte it names.
#[derive(Debug)]
pub(crate) struct Fault {
    /// The byte the refused construct begins at, or the one that breaks it.
    pub(crate) at: usize,
    /// What it refuses.
    pub(crate) why: Invalid,
}

/// A document cut into its constructs.
pub(crate) struct Tokens<'a> {
    /// Its text.
    text: &'a str,
    /// The byte the next construct begins at.
    at: usize,
    /// The byte its first character is at: past a byte order mark.
    first: usize,
    /// Whether XML holds every character of it: where it does, no
    /// construct need be looked at for one it does not.
    held: bool,
    /// Whether a document type declaration is read, as the caller takes
    /// one, or refused whole.
    taken: bool,
    /// The most attributes a start tag may have.
    most_attributes: usize,
    /// The names of the elements open, innermost last.
    open: Vec<&'a str>,
    /// The attributes of the last start tag.
    attributes: Vec<Literal<'a>>,
    /// The types of the attributes the document type declares, until
    /// [`Tokens::types`] takes them.
    types: Types<'a>,
}

impl<'a> Tokens<'a> {
    /// The constructs of `text`, a document type declaration among them
    /// where one is `taken`, else refused where it stands; a start tag of
    /// more than `most_attributes` attributes refused at its next one.
    pub(crate) fn of(text: &'a str, taken: bool, most_attributes: usize) -> Self {
        let first = if text.starts_with('\u{feff}') {
            '\u{feff}'.len_utf8()
        } else {
            0
        };
        Self {
            text,
            at: first,
            first,
            held: all_held(text),
            taken,
            most_attributes,
            open: Vec::new(),
            attributes: Vec::new(),
            types: Types::new(),
        }
    }

    /// The types of the attributes the last document type declared,
    /// taken: none where it declared none, or none was read.
    pub(crate) fn types(&mut self) -> Types<'a> {
        std::mem::take(&mut self.types)
    }

    /// The byte the document's first character is at: 0, or past its
    /// byte order mark (XML 1.0, section 4.3.3), which is no character of
    /// it.
    pub(crate) const fn first(&self) -> usize {
        self.first
    }

    /// The byte the tokeniser has come to: the document's end, once the
    /// last construct has been read.
    pub(crate) const fn at(&self) -> usize {
        self.at
    }

    /// Whether XML holds every character of the document.
    pub(crate) const fn held(&self) -> bool {
        self.held
    }

    /// The attributes of the last start tag, in the order written.
    pub(crate) fn attributes(&self) -> &[Literal<'a>] {
        &self.attributes
    }

    /// The next construct and the byte it begins at; none at the
    /// document's end.
    ///
    /// # Errors
    ///
    /// [`Fault`], for a construct XML 1.0 forbids.
    pub(crate) fn next(&mut self) -> Result<Option<(usize, Token<'a>)>, Fault> {
        let begin = self.at;
        let rest = &self.text[begin..];
        let token = match rest.as_bytes().first() {
            None => return Ok(None),
            Some(b'<') => self.markup(begin)?,
            Some(b'&') => {
                let (character, length) =
                    reference(rest).map_err(|why| Fault { at: begin, why })?;
                self.at += length;
                Token::Reference(character)
            }
            Some(_) => self.text_run(begin)?,
        };
        Ok(Some((begin, token)))
    }

    /// The text from `begin` up to the next `<` or `&`, or the end; `]]>`
    /// in it refused where it stands (production 14).
    fn text_run(&mut self, begin: usize) -> Result<Token<'a>, Fault> {
        let rest = &self.text[begin..];
        let length = memchr::memchr2(b'<', b'&', rest.as_bytes()).unwrap_or(rest.len());
        let text = &rest[..length];
        if let Some(found) = memmem::find(text.as_bytes(), b"]]>") {
            return Err(Fault {
                at: begin + found,
                why: Invalid::Syntax(Malformed::Section),
            });
        }
        self.at += length;
        Ok(Token::Text(text))
    }

    /// The markup at `begin`, its `<`, told by what follows the `<`.
    fn markup(&mut self, begin: usize) -> Result<Token<'a>, Fault> {
        let rest = &self.text[begin..];
        match rest.as_bytes().get(1) {
            Some(b'!') => self.bang(begin),
            Some(b'/') => self.end_tag(begin),
            Some(b'?') => self.instruction(begin),
            _ => self.start_tag(begin),
        }
    }

    /// A refusal of the construct at `begin` for the character at
    /// `offending`: [`Invalid::Character`] where XML cannot hold it, else
    /// the construct not written as its production says, or not closed
    /// where the document ends there.
    fn broken(&self, begin: usize, offending: usize, construct: Construct) -> Fault {
        let why = match self.text[offending..].chars().next() {
            None => Invalid::Syntax(Malformed::Unclosed(construct)),
            Some(character) if !crate::characters::holds(character) => Invalid::Character,
            Some(_) => Invalid::Syntax(Malformed::Written(construct)),
        };
        Fault { at: begin, why }
    }

    /// How many bytes of whitespace stand at `at`.
    fn whitespace(&self, at: usize) -> usize {
        self.text.as_bytes()[at..]
            .iter()
            .position(|&byte| !is_whitespace_byte(byte))
            .unwrap_or(self.text.len() - at)
    }

    /// A start tag at `begin` (production 40 and 44): a name, each
    /// attribute after whitespace (production 41), and `>` or `/>`.
    fn start_tag(&mut self, begin: usize) -> Result<Token<'a>, Fault> {
        let broken = |tokens: &Self, at| tokens.broken(begin, at, Construct::StartTag);
        let mut at = begin + 1;
        let length = name_length(&self.text[at..]);
        if length == 0 {
            return Err(broken(self, at));
        }
        let name = &self.text[at..at + length];
        at += length;
        self.attributes.clear();
        loop {
            let spaced = self.whitespace(at);
            at += spaced;
            match self.text.as_bytes().get(at) {
                Some(b'>') => {
                    self.at = at + 1;
                    self.open.push(name);
                    return Ok(Token::Start { name, empty: false });
                }
                Some(b'/') if self.text.as_bytes().get(at + 1) == Some(&b'>') => {
                    self.at = at + 2;
                    return Ok(Token::Start { name, empty: true });
                }
                Some(b'/') => return Err(broken(self, at + 1)),
                Some(_) if spaced > 0 => {
                    at = self.attribute(begin, at)?;
                }
                _ => return Err(broken(self, at)),
            }
        }
    }

    /// The attribute at `at` inside the start tag at `begin` (production
    /// 41): its name, `=` with whitespace about it, and its value quoted,
    /// with no `<` in it; the byte after it.
    fn attribute(&mut self, begin: usize, mut at: usize) -> Result<usize, Fault> {
        let broken = |tokens: &Self, at| tokens.broken(begin, at, Construct::StartTag);
        let length = name_length(&self.text[at..]);
        if length == 0 {
            return Err(broken(self, at));
        }
        let name = &self.text[at..at + length];
        at += length;
        at += self.whitespace(at);
        if self.text.as_bytes().get(at) != Some(&b'=') {
            return Err(broken(self, at));
        }
        at += 1;
        at += self.whitespace(at);
        let Some(&quote @ (b'"' | b'\'')) = self.text.as_bytes().get(at) else {
            return Err(broken(self, at));
        };
        let start = at + 1;
        let length = memchr::memchr(quote, &self.text.as_bytes()[start..]).ok_or(Fault {
            at: begin,
            why: Invalid::Syntax(Malformed::Unclosed(Construct::StartTag)),
        })?;
        let value = &self.text[start..start + length];
        if memchr::memchr(b'<', value.as_bytes()).is_some() {
            return Err(Fault {
                at: begin,
                why: Invalid::Syntax(Malformed::Angle),
            });
        }
        if self.attributes.len() == self.most_attributes {
            return Err(Fault {
                at: begin,
                why: Invalid::Attributes {
                    limit: self.most_attributes,
                },
            });
        }
        self.attributes.push(Literal { name, value });
        Ok(start + length + 1)
    }

    /// An end tag at `begin` (production 42): `</`, a name, whitespace
    /// and `>`, closing the innermost element open.
    fn end_tag(&mut self, begin: usize) -> Result<Token<'a>, Fault> {
        let broken = |tokens: &Self, at| tokens.broken(begin, at, Construct::EndTag);
        let mut at = begin + 2;
        let length = name_length(&self.text[at..]);
        if length == 0 {
            return Err(broken(self, at));
        }
        let name = &self.text[at..at + length];
        at += length;
        at += self.whitespace(at);
        if self.text.as_bytes().get(at) != Some(&b'>') {
            return Err(broken(self, at));
        }
        let refused = |why| Fault {
            at: begin,
            why: Invalid::Syntax(why),
        };
        match self.open.pop() {
            Some(open) if open == name => {}
            Some(open) => {
                return Err(refused(Malformed::Mismatched {
                    expected: abridged(open),
                    found: abridged(name),
                }));
            }
            None => return Err(refused(Malformed::Unopened(abridged(name)))),
        }
        self.at = at + 1;
        Ok(Token::End)
    }

    /// What `<!` at `begin` begins: a comment, a CDATA section or a
    /// document type declaration.
    fn bang(&mut self, begin: usize) -> Result<Token<'a>, Fault> {
        let rest = &self.text[begin..];
        if let Some(comment) = rest.strip_prefix("<!--") {
            return self.comment(begin, comment);
        }
        if let Some(section) = rest.strip_prefix("<![CDATA[") {
            let length = memmem::find(section.as_bytes(), b"]]>").ok_or(Fault {
                at: begin,
                why: Invalid::Syntax(Malformed::Unclosed(Construct::Section)),
            })?;
            self.at = begin + "<![CDATA[".len() + length + "]]>".len();
            return Ok(Token::Section(&section[..length]));
        }
        if let Some(declared) = rest.strip_prefix("<!DOCTYPE") {
            let refused = |why| Fault { at: begin, why };
            if !self.taken {
                return Err(refused(Invalid::Declared));
            }
            let declared = document_type(declared).map_err(refused)?;
            self.at = begin + "<!DOCTYPE".len() + declared.length;
            if !self.held && !all_held(&self.text[begin..self.at]) {
                return Err(refused(Invalid::Character));
            }
            self.types = declared.types;
            return Ok(Token::DocumentType(declared.name));
        }
        Err(Fault {
            at: begin,
            why: Invalid::Syntax(Malformed::Markup),
        })
    }

    /// A comment at `begin`, `comment` its text after `<!--` (production
    /// 15): the first `--` in it ends it, and is followed by `>`.
    fn comment(&mut self, begin: usize, comment: &'a str) -> Result<Token<'a>, Fault> {
        let opened = begin + "<!--".len();
        let hyphens = memmem::find(comment.as_bytes(), b"--").ok_or(Fault {
            at: begin,
            why: Invalid::Syntax(Malformed::Unclosed(Construct::Comment)),
        })?;
        match comment.as_bytes().get(hyphens + 2) {
            Some(b'>') => {
                self.at = opened + hyphens + "-->".len();
                Ok(Token::Comment(&comment[..hyphens]))
            }
            Some(_) => Err(Fault {
                at: opened + hyphens,
                why: Invalid::Comment,
            }),
            None => Err(Fault {
                at: begin,
                why: Invalid::Syntax(Malformed::Unclosed(Construct::Comment)),
            }),
        }
    }

    /// A processing instruction at `begin` (production 16) -- its target
    /// a name with no colon, and never `xml` in any case of its letters --
    /// or, where the target is `xml`, the XML declaration.
    fn instruction(&mut self, begin: usize) -> Result<Token<'a>, Fault> {
        let at = begin + 2;
        let length = name_length(&self.text[at..]);
        if length == 0 {
            return Err(self.broken(begin, at, Construct::Instruction));
        }
        let target = &self.text[at..at + length];
        let construct = if target == "xml" {
            Construct::Declaration
        } else if target.eq_ignore_ascii_case("xml") || target.contains(':') {
            return Err(Fault {
                at: begin,
                why: Invalid::Syntax(Malformed::Target(abridged(target))),
            });
        } else {
            Construct::Instruction
        };
        let body = &self.text[at + length..];
        let end = memmem::find(body.as_bytes(), b"?>").ok_or(Fault {
            at: begin,
            why: Invalid::Syntax(Malformed::Unclosed(construct)),
        })?;
        if end > 0 && !body.bytes().next().is_some_and(is_whitespace_byte) {
            return Err(self.broken(begin, at + length, construct));
        }
        self.at = at + length + end + "?>".len();
        let content = &body[..end];
        if !self.held && !all_held(content) {
            return Err(Fault {
                at: begin,
                why: Invalid::Character,
            });
        }
        Ok(match construct {
            Construct::Declaration => Token::Declaration(content),
            _ => Token::Instruction {
                target,
                data: content,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Token, Tokens};
    use crate::error::{Construct, Invalid, Malformed};

    /// Every construct of `text` and the byte it begins at, or the first
    /// refusal's place and reason.
    fn cut(text: &str) -> Result<Vec<(usize, Token<'_>)>, (usize, Invalid)> {
        let mut tokens = Tokens::of(text, true, 2);
        let mut cut = Vec::new();
        loop {
            match tokens.next() {
                Ok(Some(token)) => cut.push(token),
                Ok(None) => return Ok(cut),
                Err(error) => return Err((error.at, error.why)),
            }
        }
    }

    #[test]
    fn a_document_is_cut_into_its_constructs_each_at_its_first_byte() {
        let text = "<?xml version=\"1.0\"?><!DOCTYPE a><a b='1' c = \"2\">x&amp;<![CDATA[<y>]]>\
                    <!-- c --><?p d?><e/></a >";
        assert_eq!(
            cut(text).expect("cut"),
            [
                (0, Token::Declaration(" version=\"1.0\"")),
                (21, Token::DocumentType("a")),
                (
                    33,
                    Token::Start {
                        name: "a",
                        empty: false
                    }
                ),
                (50, Token::Text("x")),
                (51, Token::Reference('&')),
                (56, Token::Section("<y>")),
                (71, Token::Comment(" c ")),
                (
                    81,
                    Token::Instruction {
                        target: "p",
                        data: " d"
                    }
                ),
                (
                    88,
                    Token::Start {
                        name: "e",
                        empty: true
                    }
                ),
                (92, Token::End),
            ]
        );
        let mut tokens = Tokens::of("<a b='1' c=\"&lt;\"/>", true, 2);
        assert!(tokens.next().is_ok());
        let attributes: Vec<(&str, &str)> = tokens
            .attributes()
            .iter()
            .map(|literal| (literal.name, literal.value))
            .collect();
        assert_eq!(attributes, [("b", "1"), ("c", "&lt;")]);
    }

    #[test]
    fn a_greater_than_sign_in_a_value_or_an_instruction_ends_neither() {
        let mut tokens = Tokens::of("<a b='x>y'><?p c > d?></a>", true, 2);
        assert!(matches!(
            tokens.next(),
            Ok(Some((
                0,
                Token::Start {
                    name: "a",
                    empty: false
                }
            )))
        ));
        assert_eq!(tokens.attributes()[0].value, "x>y");
        assert!(matches!(
            tokens.next(),
            Ok(Some((
                11,
                Token::Instruction {
                    target: "p",
                    data: " c > d"
                }
            )))
        ));
        assert!(matches!(tokens.next(), Ok(Some((22, Token::End)))));
    }

    #[test]
    fn a_byte_order_mark_is_passed_over_and_no_character() {
        let tokens = Tokens::of("\u{feff}<a/>", true, 0);
        assert_eq!((tokens.first(), tokens.at()), (3, 3));
        assert_eq!(Tokens::of("<a/>", true, 0).first(), 0);
    }

    #[test]
    fn what_a_production_forbids_is_refused_at_its_construct() {
        let written = |construct| Invalid::Syntax(Malformed::Written(construct));
        let unclosed = |construct| Invalid::Syntax(Malformed::Unclosed(construct));
        for (text, at, why) in [
            ("<a b='1'c='2'/>", 0, written(Construct::StartTag)),
            ("<a b>", 0, written(Construct::StartTag)),
            ("<a b=1>", 0, written(Construct::StartTag)),
            ("<a 1='2'/>", 0, written(Construct::StartTag)),
            ("<a/ >", 0, written(Construct::StartTag)),
            ("< a/>", 0, written(Construct::StartTag)),
            ("<1/>", 0, written(Construct::StartTag)),
            ("<a b='<'/>", 0, Invalid::Syntax(Malformed::Angle)),
            ("<a b='1", 0, unclosed(Construct::StartTag)),
            ("<a", 0, unclosed(Construct::StartTag)),
            ("<", 0, unclosed(Construct::StartTag)),
            ("<a></a b='1'>", 3, written(Construct::EndTag)),
            ("<a></ a>", 3, written(Construct::EndTag)),
            ("<a></a", 3, unclosed(Construct::EndTag)),
            ("<a>]]></a>", 3, Invalid::Syntax(Malformed::Section)),
            ("<a>x]]></a>", 4, Invalid::Syntax(Malformed::Section)),
            ("<!-- a", 0, unclosed(Construct::Comment)),
            ("<!-- a --", 0, unclosed(Construct::Comment)),
            ("<!-- a -- b -->", 7, Invalid::Comment),
            ("<!-- a --->", 7, Invalid::Comment),
            ("<![CDATA[x", 0, unclosed(Construct::Section)),
            ("<!ELEMENT a ANY>", 0, Invalid::Syntax(Malformed::Markup)),
            ("<!doctype a>", 0, Invalid::Syntax(Malformed::Markup)),
            ("<!DOCTYPE a [<!ENTITY b 'c'>]>", 0, Invalid::Declared),
            (
                "<?XML version='1.0'?>",
                0,
                Invalid::Syntax(Malformed::Target("XML".to_owned())),
            ),
            (
                "<?a:b c?>",
                0,
                Invalid::Syntax(Malformed::Target("a:b".to_owned())),
            ),
            ("<?a", 0, unclosed(Construct::Instruction)),
            ("<?a?", 0, unclosed(Construct::Instruction)),
            ("<?a?b?>", 0, written(Construct::Instruction)),
            ("<?a b", 0, unclosed(Construct::Instruction)),
            ("<?xml version='1.0'", 0, unclosed(Construct::Declaration)),
            ("<? a?>", 0, written(Construct::Instruction)),
            ("<a>&b</a>", 3, written(Construct::Reference)),
            ("<a>&b", 3, unclosed(Construct::Reference)),
            (
                "<a b='1' c='2' d='3'/>",
                0,
                Invalid::Attributes { limit: 2 },
            ),
            ("<a\u{1}/>", 0, Invalid::Character),
            ("<?a \u{1}?>", 0, Invalid::Character),
            ("<!DOCTYPE a SYSTEM '\u{1}'>", 0, Invalid::Character),
        ] {
            let (found, refused) = cut(text).expect_err(text);
            assert_eq!(found, at, "{text:?}");
            assert_eq!(format!("{refused:?}"), format!("{why:?}"), "{text:?}");
        }
    }

    #[test]
    fn an_end_tag_closes_the_element_open_and_none_other() {
        let mismatched = cut("<a><b></a>").expect_err("mismatched");
        assert!(
            matches!(&mismatched, (6, Invalid::Syntax(Malformed::Mismatched { expected, found })) if expected == "b" && found == "a"),
            "{mismatched:?}"
        );
        let unopened = cut("</a>").expect_err("unopened");
        assert!(
            matches!(&unopened, (0, Invalid::Syntax(Malformed::Unopened(name))) if name == "a"),
            "{unopened:?}"
        );
        assert!(cut("<a><b/></a >").is_ok());
    }

    #[test]
    fn a_document_type_is_refused_where_none_is_read() {
        let mut tokens = Tokens::of("<!DOCTYPE a><a/>", false, 0);
        assert!(matches!(
            tokens.next(),
            Err(super::Fault {
                at: 0,
                why: Invalid::Declared
            })
        ));
    }
}
