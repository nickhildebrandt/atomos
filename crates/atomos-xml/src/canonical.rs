// SPDX-License-Identifier: Apache-2.0

//! Exclusive XML Canonicalization 1.0, without comments (W3C
//! Recommendation, 18 July 2002; `http://www.w3.org/2001/10/xml-exc-c14n#`):
//! the one byte form of an element and everything inside it -- or of a
//! whole document -- that an XML signature's digest and signature are
//! computed over.
//!
//! What is rendered is a document subset of one shape, the only one an
//! enveloped XML signature names ([`Subset`]): the whole document, or one
//! element with everything inside it, in either case with at most one
//! element and everything inside it left out -- the signature itself,
//! which the enveloped-signature transform takes away. Over that subset the
//! rules of the Recommendation and of Canonical XML 1.0 it builds on are
//! these:
//!
//! - an element is written as a start tag and an end tag, never as an empty
//!   element, under the prefix it was written with;
//! - a namespace declaration is rendered where the element or one of its
//!   attributes visibly uses its prefix, or its prefix is in the
//!   `InclusiveNamespaces` `PrefixList` ([`Inclusive`]), and where the nearest
//!   element above it in the output did not render the same prefix with the
//!   same namespace; the default namespace emptied (`xmlns=""`) is rendered
//!   only where an element above rendered a default namespace that is not
//!   empty; `xml` is never declared;
//! - the declarations are sorted by their prefix, the default first, then
//!   the attributes by their namespace's URI and their local name, those in
//!   no namespace first;
//! - an attribute's value is written between double quotes with `&`, `<`,
//!   `"` and a tab, a line feed and a carriage return as references; text
//!   with `&`, `<`, `>` and a carriage return as references; every other
//!   character as itself, in UTF-8;
//! - a processing instruction is written as `<?target data?>`, outside the
//!   root element on a line of its own; comments, the XML declaration and
//!   whitespace outside the root element are not written.

use std::cmp::Ordering;

use crate::document::{AttributeNode, Content, Document, ElementNode, Instruction, Namespace};

/// The prefix `xml`, bound to XML's own namespace by definition and never
/// declared.
const XML: &str = "xml";

/// The document subset an enveloped XML signature names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Subset {
    /// The element rendered with everything inside it, by its
    /// [`ElementNode::ordinal`]; `None` for the whole document.
    pub apex: Option<usize>,
    /// The element left out with everything inside it, by its ordinal.
    pub omitted: Option<usize>,
}

/// The `InclusiveNamespaces` `PrefixList`: the prefixes whose declarations are
/// rendered as Canonical XML renders them, used visibly or not; `None` in
/// it stands for the default namespace (`#default`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Inclusive(pub Vec<Option<String>>);

impl Inclusive {
    /// The list `list` writes: prefixes separated by whitespace, `#default`
    /// for the default namespace.
    #[must_use]
    pub fn parsed(list: &str) -> Self {
        Self(
            list.split(crate::characters::is_whitespace)
                .filter(|token| !token.is_empty())
                .map(|token| (token != "#default").then(|| token.to_owned()))
                .collect(),
        )
    }
}

/// The namespace declarations rendered so far by the elements above the
/// one being written, innermost last: a prefix, `None` for the default
/// namespace, and the URI rendered for it, empty for none.
struct Rendered<'d> {
    /// The declarations, in the order rendered.
    declarations: Vec<(Option<&'d str>, &'d str)>,
}

impl<'d> Rendered<'d> {
    /// The URI the nearest element above rendered for `prefix`; for the
    /// default namespace, the empty one where none did.
    fn of(&self, prefix: Option<&str>) -> Option<&'d str> {
        self.declarations
            .iter()
            .rev()
            .find(|(rendered, _)| *rendered == prefix)
            .map(|(_, uri)| *uri)
            .or_else(|| prefix.is_none().then_some(""))
    }
}

/// The namespaces in scope at the element being walked, innermost
/// declaration last.
struct Scope<'d> {
    /// The declarations in scope.
    declarations: Vec<(Option<&'d str>, Option<Namespace>)>,
}

impl Scope<'_> {
    /// The namespace `prefix` is bound to in scope: `None` where it is
    /// bound to none, as the default namespace is where none is declared.
    fn of(&self, prefix: Option<&str>) -> Option<Namespace> {
        self.declarations
            .iter()
            .rev()
            .find(|(declared, _)| *declared == prefix)
            .and_then(|(_, namespace)| *namespace)
    }

    /// Whether `prefix` is declared in scope at all.
    fn declares(&self, prefix: Option<&str>) -> bool {
        self.declarations
            .iter()
            .any(|(declared, _)| *declared == prefix)
    }
}

/// What writes the canonical form: the document, the subset, the list and
/// the bytes so far.
struct Writer<'d> {
    /// The document.
    document: &'d Document,
    /// The element left out.
    omitted: Option<usize>,
    /// The `InclusiveNamespaces` `PrefixList`.
    inclusive: &'d Inclusive,
    /// The bytes written.
    out: Vec<u8>,
}

/// The canonical form of `subset` of `document`, under the
/// `InclusiveNamespaces` `PrefixList` `inclusive`; `None` where the subset's
/// apex is no element of the document.
#[must_use]
pub fn exclusive(document: &Document, subset: Subset, inclusive: &Inclusive) -> Option<Vec<u8>> {
    let mut writer = Writer {
        document,
        omitted: subset.omitted,
        inclusive,
        out: Vec::new(),
    };
    let mut scope = Scope {
        declarations: Vec::new(),
    };
    let mut rendered = Rendered {
        declarations: Vec::new(),
    };
    match subset.apex {
        None => {
            for instruction in &document.before {
                writer.instruction(instruction);
                writer.out.push(b'\n');
            }
            writer.element(&document.root, &mut scope, &mut rendered);
            for instruction in &document.after {
                writer.out.push(b'\n');
                writer.instruction(instruction);
            }
        }
        Some(apex) => {
            descend(&document.root, apex, &mut scope)?;
            let node = document.element(apex)?;
            writer.element(node, &mut scope, &mut rendered);
        }
    }
    Some(writer.out)
}

impl<'d> Writer<'d> {
    /// `node` and everything inside it written, its declarations rendered
    /// against those above it.
    fn element(
        &mut self,
        node: &'d ElementNode,
        scope: &mut Scope<'d>,
        rendered: &mut Rendered<'d>,
    ) {
        if self.omitted == Some(node.ordinal) {
            return;
        }
        let scoped = scope.declarations.len();
        scope.declarations.extend(declared(node));
        let mut wanted: Vec<Option<&'d str>> = Vec::new();
        wanted.push(node.prefix.as_deref());
        wanted.extend(
            node.attributes
                .iter()
                .filter_map(|attribute| attribute.prefix.as_deref())
                .map(Some),
        );
        for prefix in &self.inclusive.0 {
            let prefix = prefix.as_deref();
            if scope.declares(prefix) {
                wanted.push(prefix);
            }
        }
        // `xml` is bound by Namespaces in XML itself, and never declared.
        wanted.retain(|prefix| *prefix != Some(XML));
        let mut own: Vec<(Option<&'d str>, &'d str)> = Vec::new();
        for prefix in wanted {
            let uri = self.document.uri_of(scope.of(prefix));
            if rendered.of(prefix) != Some(uri) && !own.iter().any(|(made, _)| *made == prefix) {
                own.push((prefix, uri));
            }
        }
        own.sort_by(|left, right| left.0.cmp(&right.0));
        let mut attributes: Vec<&AttributeNode> = node.attributes.iter().collect();
        attributes.sort_by(|left, right| self.ordered(left, right));
        self.out.push(b'<');
        self.qualified(node.prefix.as_deref(), &node.name);
        for (prefix, uri) in &own {
            match prefix {
                None => self.out.extend_from_slice(b" xmlns=\""),
                Some(prefix) => {
                    self.out.extend_from_slice(b" xmlns:");
                    self.out.extend_from_slice(prefix.as_bytes());
                    self.out.extend_from_slice(b"=\"");
                }
            }
            self.value(uri);
            self.out.push(b'"');
        }
        for attribute in attributes {
            self.out.push(b' ');
            self.qualified(attribute.prefix.as_deref(), &attribute.name);
            self.out.extend_from_slice(b"=\"");
            self.value(&attribute.value);
            self.out.push(b'"');
        }
        self.out.push(b'>');
        let made = own.len();
        rendered.declarations.extend(own);
        for content in &node.content {
            match content {
                Content::Element(child) => self.element(child, scope, rendered),
                Content::Text(text) => self.text(text),
                Content::Instruction(instruction) => self.instruction(instruction),
            }
        }
        rendered
            .declarations
            .truncate(rendered.declarations.len() - made);
        scope.declarations.truncate(scoped);
        self.out.extend_from_slice(b"</");
        self.qualified(node.prefix.as_deref(), &node.name);
        self.out.push(b'>');
    }

    /// The order of two attributes: by their namespace's URI, the empty one
    /// first, then by their local name.
    fn ordered(&self, left: &AttributeNode, right: &AttributeNode) -> Ordering {
        let uri = |attribute: &AttributeNode| self.document.uri_of(attribute.namespace);
        uri(left)
            .cmp(uri(right))
            .then_with(|| left.name.cmp(&right.name))
    }

    /// A name, under `prefix` where it has one.
    fn qualified(&mut self, prefix: Option<&str>, name: &str) {
        if let Some(prefix) = prefix {
            self.out.extend_from_slice(prefix.as_bytes());
            self.out.push(b':');
        }
        self.out.extend_from_slice(name.as_bytes());
    }

    /// An attribute's value, escaped as Canonical XML escapes it.
    fn value(&mut self, value: &str) {
        for character in value.chars() {
            match character {
                '&' => self.out.extend_from_slice(b"&amp;"),
                '<' => self.out.extend_from_slice(b"&lt;"),
                '"' => self.out.extend_from_slice(b"&quot;"),
                '\t' => self.out.extend_from_slice(b"&#x9;"),
                '\n' => self.out.extend_from_slice(b"&#xA;"),
                '\r' => self.out.extend_from_slice(b"&#xD;"),
                other => self
                    .out
                    .extend_from_slice(other.encode_utf8(&mut [0; 4]).as_bytes()),
            }
        }
    }

    /// Text, escaped as Canonical XML escapes it.
    fn text(&mut self, text: &str) {
        for character in text.chars() {
            match character {
                '&' => self.out.extend_from_slice(b"&amp;"),
                '<' => self.out.extend_from_slice(b"&lt;"),
                '>' => self.out.extend_from_slice(b"&gt;"),
                '\r' => self.out.extend_from_slice(b"&#xD;"),
                other => self
                    .out
                    .extend_from_slice(other.encode_utf8(&mut [0; 4]).as_bytes()),
            }
        }
    }

    /// A processing instruction.
    fn instruction(&mut self, instruction: &Instruction) {
        self.out.extend_from_slice(b"<?");
        self.out.extend_from_slice(instruction.target.as_bytes());
        if !instruction.data.is_empty() {
            self.out.push(b' ');
            self.out.extend_from_slice(instruction.data.as_bytes());
        }
        self.out.extend_from_slice(b"?>");
    }
}

/// The declarations in scope at the element `apex`, below `node`,
/// gathered into `scope` from `node` down to the apex's parent; `None`
/// where the apex is neither `node` nor below it.
fn descend<'d>(node: &'d ElementNode, apex: usize, scope: &mut Scope<'d>) -> Option<()> {
    if node.ordinal == apex {
        return Some(());
    }
    // The apex is below the child with the greatest ordinal at or
    // before its own, if below any.
    let child = node
        .elements()
        .take_while(|child| child.ordinal <= apex)
        .last()?;
    scope.declarations.extend(declared(node));
    descend(child, apex, scope)
}

/// The declarations `node` makes, as a scope holds them.
fn declared(node: &ElementNode) -> impl Iterator<Item = (Option<&str>, Option<Namespace>)> {
    node.declarations
        .iter()
        .map(|declaration| (declaration.prefix.as_deref(), declaration.namespace))
}
