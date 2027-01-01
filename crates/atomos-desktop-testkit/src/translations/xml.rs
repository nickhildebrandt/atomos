// SPDX-License-Identifier: Apache-2.0

//! The elements of an app's XML sources -- its interface definitions, its
//! metainfo and its settings schema -- in the order they begin, each with
//! what `xgettext`'s rules for it ask: its name and attributes, its
//! character data, whether it holds an element, the elements around it,
//! whether it or one around it is marked `translate="no"`, and the note the
//! comment just before it gives.
//!
//! The document is read by `atomos-xml`, atomos's one XML reader, into its
//! tree, which is walked here in document order: a reference is one of
//! XML's five predefined entities or a character's, an attribute's value is
//! normalised as XML 1.0 normalises one (section 3.3.3), and a document
//! type is refused. A comment is the note of the element that begins after
//! it with nothing but whitespace between, as `xgettext` takes it
//! ([`atomos_xml::Element::comment`]). The three formats are in no
//! namespace: an element or an attribute in one is none the template
//! takes.

use std::path::Path;

use atomos_xml::{Attribute, Bounds, Spaces};

use super::{Error, note_lines, unreadable};

/// The namespaces the template tells apart: none, which GtkBuilder's,
/// AppStream's and GSettings' formats are in, and any other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Space {
    /// No namespace.
    None,
    /// Any namespace.
    Other,
}

impl Spaces for Space {
    fn named(namespace: Option<&[u8]>) -> Self {
        namespace.map_or(Self::None, |_| Self::Other)
    }
}

/// What a source may make the reader hold: the repository's own files,
/// bounded far beyond the largest of them (the Calculator's programming
/// panel, 123 KB of about 2,000 elements), so that a bound is met only by a file
/// that is no app's source.
const BOUNDS: Bounds = Bounds {
    bytes: 4 * 1024 * 1024,
    depth: 64,
    elements: 65_536,
    attributes: 64,
    declarations: 16,
    text: 64 * 1024,
    namespaces: 16,
    definitions: 0,
};

/// An element of an XML file.
#[derive(Debug, Clone)]
pub(crate) struct Element {
    /// Its namespace.
    space: Space,
    /// Its local name.
    pub(crate) name: String,
    /// Its attributes, their values normalised.
    attributes: Vec<Attribute<Space>>,
    /// Its character data, references and CDATA sections resolved.
    pub(crate) text: String,
    /// Whether it holds another element.
    pub(crate) nested: bool,
    /// The elements around it, the outermost first, each with its place in
    /// the document's order of beginnings, counted from nought: what tells
    /// two elements of one name apart.
    ancestors: Vec<(Space, String, usize)>,
    /// The class of the object it is in, in an interface definition: the
    /// `class` of the `object` directly around it, or the `parent` of the
    /// `template` directly around it, which is the class the template
    /// derives from.
    pub(crate) object_class: Option<String>,
    /// Whether it or an element around it is marked `translate="no"`.
    pub(crate) untranslatable: bool,
    /// The lines of the comment just before it.
    pub(crate) notes: Vec<String>,
}

impl Element {
    /// Whether it is named `name` in no namespace.
    pub(crate) fn is(&self, name: &str) -> bool {
        self.space == Space::None && self.name == name
    }

    /// Whether an element around it is named `name` in no namespace.
    pub(crate) fn within(&self, name: &str) -> bool {
        self.ancestors
            .iter()
            .any(|(space, named, _)| *space == Space::None && named == name)
    }

    /// Whether the element directly around it is named `name` in no
    /// namespace.
    pub(crate) fn in_parent(&self, name: &str) -> bool {
        self.ancestors
            .last()
            .is_some_and(|(space, named, _)| *space == Space::None && named == name)
    }

    /// The place of the element directly around it.
    pub(super) fn parent(&self) -> Option<usize> {
        self.ancestors.last().map(|(_, _, index)| *index)
    }

    /// The places of the elements around it named one of `names` in no
    /// namespace, the innermost first.
    pub(super) fn around<'a>(&'a self, names: &'a [&str]) -> impl Iterator<Item = usize> + 'a {
        self.ancestors
            .iter()
            .rev()
            .filter(|(space, named, _)| *space == Space::None && names.contains(&named.as_str()))
            .map(|(_, _, index)| *index)
    }

    /// The value of its attribute `name` in no namespace.
    pub(crate) fn attribute(&self, name: &str) -> Option<&str> {
        self.attributes
            .iter()
            .find(|attribute| attribute.space == Space::None && attribute.name == name)
            .map(|attribute| attribute.value.as_str())
    }
}

/// Every element of the XML file at `path`, in the order they begin.
///
/// # Errors
///
/// When the file cannot be read, or `atomos-xml` refuses it.
pub(crate) fn elements(path: &Path) -> Result<Vec<Element>, Error> {
    let text = std::fs::read(path).map_err(unreadable(path))?;
    read(&text).map_err(|source| Error::Markup {
        path: path.to_owned(),
        source,
    })
}

/// Every element of `text`, in the order they begin.
fn read(text: &[u8]) -> Result<Vec<Element>, atomos_xml::Error> {
    let root = atomos_xml::read::<Space>(text, &BOUNDS)?;
    let mut found = Vec::new();
    walked(&root, &mut Vec::new(), None, false, &mut found);
    Ok(found)
}

/// `element` and every element inside it added to `found` in the order
/// they begin, inside the elements `ancestors` and the object of the class
/// `object_class`, marked `translate="no"` where one around it is
/// (`untranslatable`).
fn walked(
    element: &atomos_xml::Element<Space>,
    ancestors: &mut Vec<(Space, String, usize)>,
    object_class: Option<&str>,
    untranslatable: bool,
    found: &mut Vec<Element>,
) {
    let index = found.len();
    let read = Element {
        space: element.space,
        name: element.name.clone(),
        attributes: element.attributes.clone(),
        text: element.text.clone(),
        nested: !element.children.is_empty(),
        ancestors: ancestors.clone(),
        object_class: object_class.map(str::to_owned),
        untranslatable: false,
        notes: element.comment.as_deref().map_or_default(note_lines),
    };
    let untranslatable = untranslatable || read.attribute("translate") == Some("no");
    // The class its children are in: an object's own, or the one a
    // template derives from.
    let class = if read.is("object") {
        read.attribute("class").map(str::to_owned)
    } else if read.is("template") {
        read.attribute("parent").map(str::to_owned)
    } else {
        None
    };
    found.push(Element {
        untranslatable,
        ..read
    });
    ancestors.push((element.space, element.name.clone(), index));
    for child in &element.children {
        walked(child, ancestors, class.as_deref(), untranslatable, found);
    }
    ancestors.pop();
}

#[cfg(test)]
mod tests {
    use super::{Element, read};

    /// The elements of `text`, read.
    fn elements(text: &[u8]) -> Vec<Element> {
        read(text).unwrap_or_else(|error| {
            panic!(
                "{}: {}",
                String::from_utf8_lossy(text),
                atomos_error::said(&error)
            )
        })
    }

    #[test]
    fn every_element_is_read_in_the_order_it_begins_with_what_surrounds_it() {
        let found = elements(
            b"<?xml version=\"1.0\"?>\n<interface>\
             <object class=\"A\" id='a'><property name=\"label\"/></object></interface>",
        );
        let read: Vec<(&str, bool, Vec<&str>)> = found
            .iter()
            .map(|element| {
                (
                    element.name.as_str(),
                    element.nested,
                    element
                        .ancestors
                        .iter()
                        .map(|(_, name, _)| name.as_str())
                        .collect(),
                )
            })
            .collect();
        assert_eq!(
            read,
            [
                ("interface", true, vec![]),
                ("object", true, vec!["interface"]),
                ("property", false, vec!["interface", "object"]),
            ]
        );
        assert_eq!(found[1].attribute("class"), Some("A"));
        assert_eq!(found[1].attribute("id"), Some("a"));
        assert_eq!(found[2].attribute("name"), Some("label"));
        assert_eq!(found[2].object_class.as_deref(), Some("A"));
        assert_eq!(found[1].object_class, None);
        assert!(found[2].in_parent("object"));
        assert!(found[2].within("interface"));
        assert!(!found[2].within("property"));
        // Each element knows the places of the elements around it in the
        // order of beginnings.
        assert_eq!(found[2].parent(), Some(1));
        assert_eq!(found[1].parent(), Some(0));
        assert_eq!(found[0].parent(), None);
        assert_eq!(
            found[2]
                .around(&["interface", "object"])
                .collect::<Vec<_>>(),
            [1, 0]
        );
        assert_eq!(found[2].around(&["menu"]).count(), 0);
    }

    #[test]
    fn a_property_is_in_its_object_s_class_or_the_class_its_template_derives_from() {
        let found = elements(
            b"<interface><template class=\"T\" parent=\"GtkButton\">\
             <property name=\"label\"/><child><object class=\"AdwBin\">\
             <property name=\"child\"/></object></child></template>\
             <menu><item><attribute name=\"label\"/></item></menu></interface>",
        );
        let classes: Vec<(&str, Option<&str>)> = found
            .iter()
            .map(|element| (element.name.as_str(), element.object_class.as_deref()))
            .collect();
        assert_eq!(
            classes,
            [
                ("interface", None),
                ("template", None),
                ("property", Some("GtkButton")),
                ("child", Some("GtkButton")),
                ("object", None),
                ("property", Some("AdwBin")),
                ("menu", None),
                ("item", None),
                ("attribute", None),
            ]
        );
    }

    #[test]
    fn references_and_cdata_are_text_and_an_attribute_is_normalised() {
        let found = elements(
            b"<a title=\"one&#10;two\tthree &amp; four\">x &lt;&#x41;&#66;&gt; \
             <![CDATA[<b>]]>&quot;&apos;</a>",
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].text, "x <AB> <b>\"'");
        // A literal tab is normalised to a space, a referenced line feed kept
        // (XML 1.0, section 3.3.3).
        assert_eq!(found[0].attribute("title"), Some("one\ntwo three & four"));
        assert_eq!(found[0].attribute("absent"), None);
    }

    #[test]
    fn a_comment_is_the_note_of_the_element_after_it_alone() {
        let found = elements(
            b"<r><!-- first\n  second --> <a/><!-- left -->text<b/>\
             <!-- ended --><c></c><d/><!-- one --><!-- two --><e/></r>",
        );
        let notes: Vec<(&str, Vec<String>)> = found
            .iter()
            .map(|element| (element.name.as_str(), element.notes.clone()))
            .collect();
        assert_eq!(
            notes,
            vec![
                ("r", vec![]),
                ("a", vec!["first".to_owned(), "second".to_owned()]),
                ("b", vec![]),
                ("c", vec!["ended".to_owned()]),
                ("d", vec![]),
                ("e", vec!["two".to_owned()]),
            ]
        );
    }

    #[test]
    fn translate_no_marks_an_element_and_everything_inside_it() {
        let found = elements(b"<r><a translate=\"no\"><b/></a><c/></r>");
        let marked: Vec<(&str, bool)> = found
            .iter()
            .map(|element| (element.name.as_str(), element.untranslatable))
            .collect();
        assert_eq!(
            marked,
            vec![("r", false), ("a", true), ("b", true), ("c", false)]
        );
    }

    #[test]
    fn an_element_or_an_attribute_in_a_namespace_is_none_the_template_takes() {
        let found = elements(
            b"<key xmlns:o=\"urn:other\"><o:summary o:context=\"c\">a</o:summary>\
             <summary context=\"d\" o:translate=\"no\">b</summary><o:key><summary/></o:key></key>",
        );
        let named: Vec<(&str, bool)> = found
            .iter()
            .map(|element| (element.name.as_str(), element.is("summary")))
            .collect();
        assert_eq!(
            named,
            [
                ("key", false),
                ("summary", false),
                ("summary", true),
                ("key", false),
                ("summary", true),
            ]
        );
        assert_eq!(found[1].attribute("context"), None);
        assert_eq!(found[2].attribute("context"), Some("d"));
        assert!(!found[2].untranslatable);
        assert!(found[2].in_parent("key"));
        assert!(!found[4].in_parent("key"));
        assert!(found[4].within("key"));
    }

    #[test]
    fn a_document_atomos_xml_refuses_says_why() {
        let unicode = "a byte is no part of a UTF-8 character";
        // Each refusal at its place, line and column, then why, once.
        for (written, (line, column), why) in [
            (
                &b"<a><b></a>"[..],
                (1, 7),
                "the end tag of \"a\" stands where that of \"b\" is expected",
            ),
            (
                b"<a>",
                (1, 4),
                "the document has no root element, or leaves one open",
            ),
            (
                b"<a>&nbsp;</a>",
                (1, 4),
                "the document refers to the entity \"nbsp\", one of its own, which is not read",
            ),
            (
                b"<!DOCTYPE a><a/>",
                (1, 1),
                "the document declares a document type, and so entities of its own, which are not \
                 read",
            ),
            (
                b"<a b></a>",
                (1, 1),
                "a start tag is not written as XML writes one",
            ),
            (b"<a>\xff</a>", (1, 4), unicode),
            (b"<a><![CDATA[\xff]]></a>", (1, 13), unicode),
            (b"<a><!-- \xff --></a>", (1, 9), unicode),
            (b"<a b=\"\xff\"/>", (1, 7), unicode),
            (
                b"<a>&#xZZ;</a>",
                (1, 4),
                "a reference is not written as XML writes one",
            ),
        ] {
            let shown = String::from_utf8_lossy(written);
            match read(written) {
                Ok(found) => panic!("{shown} was read as {found:?}"),
                Err(error) => assert_eq!(
                    atomos_error::said(&error),
                    format!("line {line}, column {column}: {why}"),
                    "{shown}"
                ),
            }
        }
    }
}
