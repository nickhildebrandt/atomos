// SPDX-License-Identifier: Apache-2.0

//! The one reader of a scanner's documents: XML read into a tree of
//! elements, each named by its namespace -- resolved by its URI, never by
//! the prefix a device chose -- and its local name, holding its text and
//! its children.
//!
//! A scanner on the network is anybody on the network, so the reader is
//! bounded before it is anything else: a document of a megabyte at most,
//! elements 32 deep at most and 10,000 at most, an element's text 4 KiB at
//! most. A document type declaration is refused -- no scanner's document
//! needs one, and it is how a document declares entities of its own, an
//! entity that expands into others the oldest way to make a small document
//! large -- and so is every reference but XML's five predefined entities
//! and a character's. What a reader does not know is kept and passed over:
//! devices add elements of their own everywhere.

use std::borrow::Cow;

use quick_xml::NsReader;
use quick_xml::events::Event;
use quick_xml::name::ResolveResult;

use crate::Malformed;

/// The scanner's namespace.
pub(crate) const SCAN: &str = "http://schemas.hp.com/imaging/escl/2011/05/03";

/// The Printer Working Group's semantic model, whose names eSCL borrows.
pub(crate) const PWG: &str = "http://www.pwg.org/schemas/2010/12/sm";

/// The longest document read.
const LONGEST: usize = 1024 * 1024;

/// The deepest elements nest.
const DEEPEST: usize = 32;

/// The most elements a document holds.
const MOST: usize = 10_000;

/// The longest an element's text is, in bytes.
const LONGEST_TEXT: usize = 4 * 1024;

/// The namespace an element is in, of those a reader asks about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Space {
    /// [`SCAN`].
    Scan,
    /// [`PWG`].
    Pwg,
    /// Any other, or none.
    Other,
}

/// An element: its namespace and local name, its text -- every piece of
/// text directly inside it, put together -- and its children in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Element {
    /// Its namespace.
    pub(crate) space: Space,
    /// Its local name.
    pub(crate) name: String,
    /// Its text, as written: a reader trims it.
    pub(crate) text: String,
    /// The elements directly inside it.
    pub(crate) children: Vec<Element>,
}

impl Element {
    /// Its children named `name` in `space`, in order.
    pub(crate) fn all<'a>(
        &'a self,
        space: Space,
        name: &'a str,
    ) -> impl Iterator<Item = &'a Element> + 'a {
        self.children
            .iter()
            .filter(move |child| child.space == space && child.name == name)
    }

    /// Its first child named `name` in `space`.
    pub(crate) fn child(&self, space: Space, name: &str) -> Option<&Element> {
        self.children
            .iter()
            .find(|child| child.space == space && child.name == name)
    }

    /// The text of its first child named `name` in `space`, trimmed.
    pub(crate) fn text_of(&self, space: Space, name: &str) -> Option<&str> {
        self.child(space, name).map(|child| child.text.trim())
    }
}

/// The root element of `input`, its whole tree read within the bounds.
///
/// # Errors
///
/// [`Malformed`] where `input` is longer, deeper or larger than the bounds,
/// declares a document type, refers to an entity of its own, is no
/// well-formed XML or holds no root element, or more than one.
pub(crate) fn read(input: &[u8]) -> Result<Element, Malformed> {
    if input.len() > LONGEST {
        return Err(Malformed::Oversized);
    }
    let mut reader = NsReader::from_reader(input);
    reader.config_mut().expand_empty_elements = true;
    let mut open: Vec<Element> = Vec::new();
    let mut root = None;
    let mut elements = 0;
    loop {
        let (space, event) = match reader.read_resolved_event() {
            Ok((ResolveResult::Bound(namespace), event))
                if namespace.as_ref() == SCAN.as_bytes() =>
            {
                (Space::Scan, event)
            }
            Ok((ResolveResult::Bound(namespace), event))
                if namespace.as_ref() == PWG.as_bytes() =>
            {
                (Space::Pwg, event)
            }
            Ok((_, event)) => (Space::Other, event),
            Err(source) => {
                return Err(Malformed::Syntax {
                    at: reader.error_position(),
                    source,
                });
            }
        };
        let at = reader.buffer_position();
        let syntax = |source: quick_xml::Error| Malformed::Syntax { at, source };
        match event {
            Event::Start(start) => {
                if root.is_some() {
                    return Err(Malformed::Roots);
                }
                if open.len() == DEEPEST {
                    return Err(Malformed::Deep);
                }
                elements += 1;
                if elements > MOST {
                    return Err(Malformed::Crowded);
                }
                open.push(Element {
                    space,
                    name: String::from_utf8_lossy(start.local_name().as_ref()).into_owned(),
                    text: String::new(),
                    children: Vec::new(),
                });
            }
            Event::End(_) => {
                // The reader holds every end to its start, so an end
                // always closes an element that is open.
                let closed = open.pop();
                match open.last_mut() {
                    Some(parent) => parent.children.extend(closed),
                    None => root = closed,
                }
            }
            Event::Text(text) => {
                let text = text.xml10_content().map_err(|error| syntax(error.into()))?;
                appended(&mut open, &text)?;
            }
            Event::CData(data) => {
                let text = data.xml10_content().map_err(|error| syntax(error.into()))?;
                appended(&mut open, &text)?;
            }
            Event::GeneralRef(reference) => {
                let character = match reference.resolve_char_ref().map_err(syntax)? {
                    Some(character) => character,
                    None => predefined(&reference).ok_or(Malformed::Entity)?,
                };
                appended(&mut open, character.encode_utf8(&mut [0; 4]))?;
            }
            Event::DocType(_) => return Err(Malformed::Declared),
            Event::Eof => break,
            Event::Empty(_) | Event::Comment(_) | Event::Decl(_) | Event::PI(_) => {}
        }
    }
    match (open.is_empty(), root) {
        (true, Some(root)) => Ok(root),
        _ => Err(Malformed::Unended),
    }
}

/// `text` added to the innermost element `open`, where one is: text
/// outside the root element is whitespace, or nothing a reader asks for.
fn appended(open: &mut [Element], text: &str) -> Result<(), Malformed> {
    if let Some(element) = open.last_mut() {
        if element.text.len() + text.len() > LONGEST_TEXT {
            return Err(Malformed::Long);
        }
        element.text.push_str(text);
    }
    Ok(())
}

/// The character one of XML's five predefined entities stands for.
fn predefined(name: &[u8]) -> Option<char> {
    match name {
        b"lt" => Some('<'),
        b"gt" => Some('>'),
        b"amp" => Some('&'),
        b"apos" => Some('\''),
        b"quot" => Some('"'),
        _ => None,
    }
}

/// `text` escaped for an element's content: what XML would otherwise read
/// as markup written as its entity.
pub(crate) fn escaped(text: &str) -> Cow<'_, str> {
    quick_xml::escape::escape(text)
}

#[cfg(test)]
mod tests {
    use super::{Element, PWG, SCAN, Space, escaped, read};
    use crate::Malformed;

    fn document(body: &str) -> String {
        format!(
            "<?xml version=\"1.0\"?><s:Root xmlns:s=\"{SCAN}\" xmlns:p=\"{PWG}\">{body}</s:Root>"
        )
    }

    fn root(text: &str) -> Element {
        read(text.as_bytes())
            .unwrap_or_else(|error| panic!("{text}: {}", atomos_journal::said(&error)))
    }

    fn refused(text: &[u8]) -> Malformed {
        read(text).expect_err("refused")
    }

    #[test]
    fn elements_are_named_by_their_namespace_not_their_prefix() {
        let read = root(&format!(
            "<Root xmlns=\"{SCAN}\"><a:Version xmlns:a=\"{PWG}\">2.63</a:Version>\
             <x:Version xmlns:x=\"urn:other\">9</x:Version><Version>1</Version><Plain \
             xmlns=\"\"/></Root>"
        ));
        assert_eq!((read.space, read.name.as_str()), (Space::Scan, "Root"));
        assert_eq!(read.text_of(Space::Pwg, "Version"), Some("2.63"));
        assert_eq!(read.text_of(Space::Scan, "Version"), Some("1"));
        assert_eq!(read.all(Space::Other, "Version").count(), 1);
        assert_eq!(
            read.child(Space::Other, "Plain")
                .map(|plain| plain.text.as_str()),
            Some("")
        );
        assert!(read.child(Space::Scan, "Absent").is_none());
    }

    #[test]
    fn text_is_put_together_with_its_references_and_character_data() {
        let read = root(&document(
            "<s:A> a&amp;b&lt;c&gt;d&apos;e&quot;f&#65;&#x42;<![CDATA[<g>]]> </s:A><!-- a \
             comment --><?target data?>",
        ));
        assert_eq!(read.text_of(Space::Scan, "A"), Some("a&b<c>d'e\"fAB<g>"));
    }

    #[test]
    fn a_document_beyond_its_bounds_is_refused() {
        let oversized = vec![b' '; 1024 * 1024 + 1];
        assert!(matches!(refused(&oversized), Malformed::Oversized));
        let deep = format!("{}{}", "<a>".repeat(33), "</a>".repeat(33));
        assert!(matches!(refused(deep.as_bytes()), Malformed::Deep));
        let deepest = format!("{}{}", "<a>".repeat(32), "</a>".repeat(32));
        assert_eq!(root(&deepest).name, "a");
        let crowded = document(&"<b/>".repeat(10_000));
        assert!(matches!(refused(crowded.as_bytes()), Malformed::Crowded));
        let most = document(&"<b/>".repeat(9_999));
        assert_eq!(root(&most).children.len(), 9_999);
        let long = document(&format!("<b>{}</b>", "x".repeat(4 * 1024 + 1)));
        assert!(matches!(refused(long.as_bytes()), Malformed::Long));
        let longest = document(&format!("<b>{}&amp;</b>", "x".repeat(4 * 1024 - 1)));
        assert_eq!(root(&longest).children[0].text.len(), 4 * 1024);
        let referenced = document(&format!("<b>{}&amp;</b>", "x".repeat(4 * 1024)));
        assert!(matches!(refused(referenced.as_bytes()), Malformed::Long));
    }

    #[test]
    fn declarations_and_entities_of_a_documents_own_are_refused() {
        let declared = b"<!DOCTYPE a [<!ENTITY x \"y\">]><a>&x;</a>";
        assert!(matches!(refused(declared), Malformed::Declared));
        assert!(matches!(refused(b"<a>&x;</a>"), Malformed::Entity));
        assert!(matches!(refused(b"<a>&#0;</a>"), Malformed::Syntax { .. }));
    }

    #[test]
    fn what_is_no_single_well_formed_element_is_refused_and_said() {
        let unclosed = refused(b"<a><b></a>");
        assert!(matches!(unclosed, Malformed::Syntax { .. }), "{unclosed:?}");
        assert!(
            atomos_journal::said(&unclosed).starts_with("no well-formed XML at byte "),
            "{}",
            atomos_journal::said(&unclosed)
        );
        assert!(matches!(refused(b"<a><b>"), Malformed::Unended));
        assert!(matches!(refused(b""), Malformed::Unended));
        assert!(matches!(refused(b"<a/><b/>"), Malformed::Roots));
        assert!(matches!(refused(b"<a>\xff</a>"), Malformed::Syntax { .. }));
        assert!(matches!(
            refused(b"<a><![CDATA[\xff]]></a>"),
            Malformed::Syntax { .. }
        ));
        assert_eq!(root(" <a/> ").name, "a");
    }

    #[test]
    fn text_is_escaped_where_it_would_be_markup() {
        assert_eq!(escaped("a<b>&\"c'"), "a&lt;b&gt;&amp;&quot;c&apos;");
        assert_eq!(escaped("plain"), "plain");
    }
}
