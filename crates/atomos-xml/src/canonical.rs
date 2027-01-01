// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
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
use std::collections::BTreeSet;

use crate::Bounds;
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
/// it stands for the default namespace (`#default`). A set, as the
/// Recommendation reads it (its section 3, the `InclusiveNamespaces`
/// `PrefixList` parameter): a prefix named twice is named once.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Inclusive(BTreeSet<Option<String>>);

atomos_error::error! {
    /// A `PrefixList` that names more prefixes than a document read within its
    /// bounds can hold declared in scope at once: the list comes with the
    /// document, before any signature over it is verified, and every element
    /// rendered looks its prefixes up in it.
    #[error(
        "the InclusiveNamespaces PrefixList names more prefixes than the {most} namespace \
         declarations a document may hold in scope"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Overlong {
        /// The most declarations in scope the document's bounds allow.
        pub most: usize,
    }
}

impl Inclusive {
    /// The list `list` writes: prefixes separated by whitespace, `#default`
    /// for the default namespace, each prefix once. It is read one prefix
    /// at a time, and stops at the first distinct one past the bound: it
    /// never holds more than the bound, however long `list` is, and a
    /// prefix named again costs a lookup and nothing kept.
    ///
    /// # Errors
    ///
    /// [`Overlong`]: more distinct prefixes than `bounds` allow namespace
    /// declarations in scope.
    pub fn parsed(list: &str, bounds: &Bounds) -> Result<Self, Overlong> {
        let named = list
            .split(crate::characters::is_whitespace)
            .filter(|token| !token.is_empty())
            .map(|token| (token != "#default").then_some(token));
        gathered(named, bounds.declarations).map(Self)
    }

    /// Whether the list names `prefix`.
    fn names(&self, prefix: Option<&str>) -> bool {
        self.0.contains(&prefix.map(str::to_owned))
    }
}

/// The distinct prefixes `named`, `None` for the default namespace, taken
/// one at a time until the first distinct one past `most`.
fn gathered<'l>(
    named: impl Iterator<Item = Option<&'l str>>,
    most: usize,
) -> Result<BTreeSet<Option<String>>, Overlong> {
    let mut prefixes = BTreeSet::new();
    for prefix in named {
        if prefixes.contains(&prefix) {
            continue;
        }
        if prefixes.len() == most {
            return Err(Overlong { most });
        }
        prefixes.insert(prefix);
    }
    Ok(prefixes
        .into_iter()
        .map(|prefix| prefix.map(str::to_owned))
        .collect())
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
        wanted.extend(listed(scope, |prefix| self.inclusive.names(prefix)));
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

/// The prefixes declared in `scope` that the `PrefixList` names, by
/// `names`: one lookup for each declaration in scope, however long the list
/// is, so that rendering a document takes time in proportion to its
/// elements and their scopes, never to the list's length beside them.
fn listed<'d>(
    scope: &Scope<'d>,
    mut names: impl FnMut(Option<&str>) -> bool,
) -> Vec<Option<&'d str>> {
    scope
        .declarations
        .iter()
        .map(|(prefix, _)| *prefix)
        .filter(|prefix| names(*prefix))
        .collect()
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

#[cfg(test)]
mod tests {
    use super::{Inclusive, Overlong, Scope, gathered, listed};
    use crate::Bounds;

    /// Bounds whose declarations in scope the lists below fill.
    const BOUNDS: Bounds = Bounds {
        bytes: 1 << 20,
        depth: 32,
        elements: 1024,
        attributes: 32,
        declarations: 64,
        text: 1 << 16,
        namespaces: 64,
        definitions: 0,
    };

    /// Verifies: REQ-SIGN-157. Technique: a cost model, the lookups counted
    /// (no clock): an element's in-scope declarations looked up in the
    /// `PrefixList`, never the list walked against the scope. Oracle: one
    /// lookup per declaration in scope, whether the list names one prefix
    /// or as many as the bounds allow.
    #[test]
    fn an_element_looks_each_declaration_in_scope_up_once_however_long_the_list() {
        let names: Vec<String> = (0..BOUNDS.declarations).map(|n| format!("p{n}")).collect();
        let long =
            Inclusive::parsed(&names.join(" "), &BOUNDS).expect("as many as the bounds allow");
        let short = Inclusive::parsed("p0", &BOUNDS).expect("one prefix");
        for declared in [0, 1, 3, BOUNDS.declarations] {
            let scope = Scope {
                declarations: names[..declared]
                    .iter()
                    .map(|name| (Some(name.as_str()), None))
                    .collect(),
            };
            for (list, found) in [(&long, declared), (&short, declared.min(1))] {
                let mut lookups = 0;
                let wanted = listed(&scope, |prefix| {
                    lookups += 1;
                    list.names(prefix)
                });
                assert_eq!(lookups, declared, "{declared} declared");
                assert_eq!(wanted.len(), found, "{declared} declared");
            }
        }
    }

    /// Verifies: REQ-FORMAT-72. Technique: a cost model, the prefixes taken from the list counted. Oracle: the bound -- the list is read no further than the first distinct prefix past it, however many follow, and a prefix named again any number of times is kept once.
    /// After archreview-r174 R174-4 (b), the `PrefixList` bounded by its count before
    /// it grows.
    #[test]
    fn a_list_is_read_no_further_than_its_first_prefix_past_the_bound() {
        let names: Vec<String> = (0..1 << 16).map(|n| format!("p{n}")).collect();
        let mut taken = 0;
        let refused = gathered(
            names.iter().map(|name| {
                taken += 1;
                Some(name.as_str())
            }),
            BOUNDS.declarations,
        );
        assert_eq!(refused, Err(Overlong { most: 64 }));
        assert_eq!(taken, BOUNDS.declarations + 1);
        let repeated = gathered(std::iter::repeat_n(Some("p"), 1 << 16).chain([None]), 1);
        assert_eq!(repeated, Err(Overlong { most: 1 }));
        let kept = gathered(std::iter::repeat_n(Some("p"), 1 << 16), 1).expect("one prefix");
        assert_eq!(kept.len(), 1);
    }
}
