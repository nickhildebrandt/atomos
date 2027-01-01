// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The reader: a document's constructs, as the tokeniser cuts them, built
//! into a tree of elements within the caller's bounds, every name resolved
//! by its namespace, every refusal at its line and column.

mod attributes;
mod declaration;
mod namespaces;
mod references;
mod tokens;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::marker::PhantomData;

use atomos_text_location::{Lines, Location};

use crate::characters::is_whitespace;
use crate::error::{Construct, Error, Malformed, Refused, Unread};
use crate::{Attribute, Bounds, Declared, Element, LONGEST_NAMESPACE, Namespace, Opened, Spaces};
use attributes::Distinct;
use declaration::Types;
use namespaces::{Namespaces, XML, XMLNS};
use tokens::{Token, Tokens};

pub use references::reference;

/// The most characters of a name a refusal shows.
const ABRIDGED: usize = 64;

/// `name` abridged to its first characters, as a refusal names it.
pub(crate) fn abridged(name: &str) -> String {
    name.chars().take(ABRIDGED).collect()
}

/// The places of a document's text, as lines and columns: its lines
/// counted once.
struct Places<'a> {
    /// The lines of the document.
    lines: Lines<'a>,
}

impl<'a> Places<'a> {
    /// The places of `text`.
    fn of(text: &'a str) -> Self {
        Self {
            lines: Lines::of(text),
        }
    }

    /// The place of the byte at `offset`.
    fn at(&self, offset: usize) -> Location {
        self.lines.location(offset)
    }

    /// `why`, refused at the byte at `offset`.
    fn refused(&self, offset: usize, why: impl Into<Refused>) -> Error {
        Error {
            at: self.at(offset),
            why: why.into(),
        }
    }
}

/// What the reader builds of a document: the resolved tree [`read`] gives,
/// or the document as written ([`crate::document`]). One walk through the
/// tokeniser holds both to the same bounds and the same refusals, and
/// hands each what it keeps.
pub(crate) trait Build<'a> {
    /// An element as it is built: open while the walk is inside it, whole
    /// once it is closed.
    type Node;

    /// Whether a processing instruction is kept, and so counted among the
    /// elements [`Bounds::elements`] allows; where it is not, it is passed
    /// over.
    const INSTRUCTIONS: bool;

    /// The element `start` opens.
    fn element(&mut self, start: Start<'_, 'a>) -> Self::Node;

    /// `node`'s attribute `local`, written under `prefix`, in `namespace`,
    /// of the value `value`, normalised.
    fn attribute(
        &mut self,
        node: &mut Self::Node,
        prefix: Option<&'a str>,
        local: &'a str,
        namespace: Option<&str>,
        value: Cow<'a, str>,
    );

    /// `text` added to `node`'s text.
    fn text(node: &mut Self::Node, text: &str);

    /// `child`, closed, added to `parent`.
    fn child(parent: &mut Self::Node, child: Self::Node);

    /// The processing instruction of `target` and `data` (its whitespace
    /// before taken away, its line ends normalised): inside `innermost`, or
    /// outside the root element, `after` it or before.
    fn instruction(
        &mut self,
        innermost: Option<&mut Self::Node>,
        after: bool,
        target: &'a str,
        data: String,
    );
}

/// What a start tag opens, as the walk hands it to a [`Build`].
pub(crate) struct Start<'s, 'a> {
    /// The prefix the element is written under; none for none.
    pub(crate) prefix: Option<&'a str>,
    /// Its local name.
    pub(crate) local: &'a str,
    /// Its namespace's URI; none for none.
    pub(crate) namespace: Option<&'s str>,
    /// The place of its start tag's `<`.
    pub(crate) at: Location,
    /// The comment just before it, as [`Element::comment`] says.
    pub(crate) comment: Option<String>,
    /// Its attributes but its namespace declarations: how many.
    pub(crate) attributes: usize,
    /// The namespaces in scope, its own declarations the innermost.
    scope: &'s Namespaces<'a>,
    /// Its depth, the root element's 1.
    depth: usize,
}

impl<'s, 'a> Start<'s, 'a> {
    /// The namespace declarations it makes, in the order written: the
    /// prefix each binds, none for the default namespace, and the URI,
    /// empty where `xmlns=""` takes the default away. A declaration of
    /// `xml` to its own namespace, which binds nothing that was not bound,
    /// is none of them.
    pub(crate) fn declarations(&self) -> impl Iterator<Item = (Option<&'a str>, &'s str)> {
        self.scope.made(self.depth)
    }
}

/// The tree [`read`] gives: each name resolved into the caller's `S`.
struct Resolve<S>(PhantomData<S>);

impl<'a, S: Spaces> Build<'a> for Resolve<S> {
    type Node = Element<S>;

    const INSTRUCTIONS: bool = false;

    fn element(&mut self, start: Start<'_, 'a>) -> Element<S> {
        Element {
            space: S::named(start.namespace.map(str::as_bytes)),
            name: start.local.to_owned(),
            at: start.at,
            attributes: Vec::with_capacity(start.attributes),
            text: String::new(),
            children: Vec::new(),
            comment: start.comment,
        }
    }

    fn attribute(
        &mut self,
        node: &mut Element<S>,
        _prefix: Option<&'a str>,
        local: &'a str,
        namespace: Option<&str>,
        value: Cow<'a, str>,
    ) {
        node.attributes.push(Attribute {
            space: S::named(namespace.map(str::as_bytes)),
            name: local.to_owned(),
            value: value.into_owned(),
        });
    }

    fn text(node: &mut Element<S>, text: &str) {
        node.text.push_str(text);
    }

    fn child(parent: &mut Element<S>, child: Element<S>) {
        parent.children.push(child);
    }

    fn instruction(&mut self, _: Option<&mut Element<S>>, _: bool, _: &'a str, _: String) {}
}

/// The tree [`read_open`] gives: each name resolved into the document's
/// own table of namespaces, each URI kept once, by its index, with the
/// first prefix bound to it. Every URI of the table but XML's own is one a
/// declaration binds, and the walk holds the distinct ones to
/// [`Bounds::namespaces`] before the table sees one: the table holds at
/// most one more.
#[derive(Default)]
struct Table {
    /// The index of each URI met.
    indices: BTreeMap<String, usize>,
    /// The namespaces, by their index.
    namespaces: Vec<Declared>,
}

impl Table {
    /// The index of `uri`, entered where it is new.
    fn entered(&mut self, uri: &str) -> usize {
        if let Some(index) = self.indices.get(uri) {
            return *index;
        }
        let index = self.namespaces.len();
        self.indices.insert(uri.to_owned(), index);
        self.namespaces.push(Declared {
            uri: uri.to_owned(),
            prefix: (uri == XML).then(|| "xml".to_owned()),
        });
        index
    }

    /// The space of the URI `namespace`, none for no namespace.
    fn space(&mut self, namespace: Option<&str>) -> Namespace {
        Namespace(namespace.map(|uri| self.entered(uri)))
    }

    /// The declaration binding `prefix` -- none for the default
    /// namespace -- to the URI `namespace`, noted.
    fn declared(&mut self, prefix: Option<&str>, namespace: &str) {
        // `xmlns=""` takes the default namespace away, and binds nothing.
        if namespace.is_empty() {
            return;
        }
        let index = self.entered(namespace);
        if let (Some(prefix), Some(declared)) = (prefix, self.namespaces.get_mut(index))
            && declared.prefix.is_none()
        {
            declared.prefix = Some(prefix.to_owned());
        }
    }
}

impl<'a> Build<'a> for Table {
    type Node = Element<Namespace>;

    const INSTRUCTIONS: bool = false;

    fn element(&mut self, start: Start<'_, 'a>) -> Element<Namespace> {
        // Its declarations noted before its name is resolved, in the order
        // written, so that the first prefix bound to a URI is the one kept.
        for (prefix, uri) in start.declarations() {
            self.declared(prefix, uri);
        }
        Element {
            space: self.space(start.namespace),
            name: start.local.to_owned(),
            at: start.at,
            attributes: Vec::with_capacity(start.attributes),
            text: String::new(),
            children: Vec::new(),
            comment: start.comment,
        }
    }

    fn attribute(
        &mut self,
        node: &mut Element<Namespace>,
        _prefix: Option<&'a str>,
        local: &'a str,
        namespace: Option<&str>,
        value: Cow<'a, str>,
    ) {
        node.attributes.push(Attribute {
            space: self.space(namespace),
            name: local.to_owned(),
            value: value.into_owned(),
        });
    }

    fn text(node: &mut Element<Namespace>, text: &str) {
        node.text.push_str(text);
    }

    fn child(parent: &mut Element<Namespace>, child: Element<Namespace>) {
        parent.children.push(child);
    }

    fn instruction(&mut self, _: Option<&mut Element<Namespace>>, _: bool, _: &'a str, _: String) {}
}

/// An element open while the reader goes through it: the element, how
/// many namespace declarations it made and how many bytes of text it
/// holds.
struct Open<N> {
    /// The element, its children so far.
    element: N,
    /// Its namespace declarations.
    declarations: usize,
    /// The bytes of its text so far.
    text: usize,
}

/// The tree as the reader builds it: the elements open, innermost last,
/// the root once closed, and what the bounds count.
struct Tree<'a, B: Build<'a>> {
    /// What builds the tree.
    build: B,
    /// The elements open.
    open: Vec<Open<B::Node>>,
    /// The root element, once closed.
    root: Option<B::Node>,
    /// The root element's name as written, prefix and all, and its place,
    /// once opened.
    root_name: Option<(&'a str, Location)>,
    /// The elements met so far, and the processing instructions where the
    /// build keeps them.
    elements: usize,
    /// The namespace declarations in scope.
    in_scope: usize,
    /// The namespaces they bind.
    namespaces: Namespaces<'a>,
    /// Each distinct namespace a declaration of the document's has bound,
    /// held to [`Bounds::namespaces`].
    uris: BTreeSet<Cow<'a, str>>,
    /// The comment met since the last element's start or end, and since
    /// text that is not whitespace.
    comment: Option<String>,
    /// The types of the attributes the document type declares.
    types: Types<'a>,
    /// The namespace declarations the document type gives a default, by
    /// their element's name and their own.
    defaulted: Vec<(&'a str, &'a str)>,
}

/// An attribute's name as the reader tells two apart: its namespace and
/// its local name; a declaration's, in the namespace of declarations, by
/// its whole name.
type Expanded<'n> = (Option<&'n str>, &'n str);

impl<'a, B: Build<'a>> Tree<'a, B> {
    /// One more element, or processing instruction kept, held to
    /// [`Bounds::elements`].
    fn counted(&mut self, bounds: &Bounds) -> Result<(), Refused> {
        self.elements += 1;
        if self.elements > bounds.elements {
            return Err(Unread::Elements {
                limit: bounds.elements,
            }
            .into());
        }
        Ok(())
    }

    /// The element of the start tag `name` with its `written` attributes,
    /// at `at`, opened inside the innermost one, within `bounds`; the
    /// tokeniser has held them to their bound.
    fn opened(
        &mut self,
        name: &'a str,
        written: &[tokens::Literal<'a>],
        at: Location,
        bounds: &Bounds,
    ) -> Result<(), Refused> {
        let comment = self.comment.take();
        if self.root.is_some() {
            return Err(Malformed::Roots.into());
        }
        if self.open.len() == bounds.depth {
            return Err(Unread::Depth {
                limit: bounds.depth,
            }
            .into());
        }
        self.counted(bounds)?;
        if self.open.is_empty() {
            self.root_name = Some((name, at));
        }
        let depth = self.open.len() + 1;
        let mut names: Distinct<Expanded<'_>> = Distinct::new();
        let mut declarations = 0;
        for attribute in written {
            let Some(declared) = namespaces::declared(attribute.name) else {
                continue;
            };
            if !names.entered((Some(XMLNS), attribute.name)) {
                return Err(Malformed::Repeated(abridged(attribute.name)).into());
            }
            let namespace = self.value(name, attribute)?;
            if namespace.len() > LONGEST_NAMESPACE {
                return Err(Unread::Uri {
                    limit: LONGEST_NAMESPACE,
                }
                .into());
            }
            declarations += 1;
            if self.in_scope + declarations > bounds.declarations {
                return Err(Unread::Declarations {
                    limit: bounds.declarations,
                }
                .into());
            }
            if !namespace.is_empty() && !self.uris.contains(namespace.as_ref()) {
                if self.uris.len() == bounds.namespaces {
                    return Err(Unread::Namespaces {
                        limit: bounds.namespaces,
                    }
                    .into());
                }
                self.uris.insert(namespace.clone());
            }
            self.namespaces.bind(declared.prefix(), namespace, depth)?;
        }
        self.in_scope += declarations;
        // A declaration the document type gives a default and the element
        // does not make: the namespace every other reader would see.
        if let Some(&(_, declaration)) = self
            .defaulted
            .iter()
            .filter(|&&(element, _)| element == name)
            .find(|&&(_, declaration)| !names.contains(&(Some(XMLNS), declaration)))
        {
            return Err(Unread::Defaulted {
                element: abridged(name),
                declaration: abridged(declaration),
            }
            .into());
        }
        let (prefix, local) = namespaces::qualified(name)?;
        let mut element = self.build.element(Start {
            prefix,
            local,
            namespace: self.namespaces.element(prefix)?,
            at,
            comment,
            attributes: written.len() - declarations,
            scope: &self.namespaces,
            depth,
        });
        for attribute in written {
            if namespaces::declared(attribute.name).is_some() {
                continue;
            }
            let (prefix, local) = namespaces::qualified(attribute.name)?;
            let namespace = self.namespaces.attribute(prefix)?;
            if !names.entered((namespace, local)) {
                return Err(Malformed::Repeated(abridged(local)).into());
            }
            let value = self.value(name, attribute)?;
            self.build
                .attribute(&mut element, prefix, local, namespace, value);
        }
        self.open.push(Open {
            element,
            declarations,
            text: 0,
        });
        Ok(())
    }

    /// The value of `attribute` of the element `element`, normalised as
    /// its type declares: the tokeniser has held it to the characters XML
    /// holds.
    fn value(
        &self,
        element: &'a str,
        attribute: &tokens::Literal<'a>,
    ) -> Result<Cow<'a, str>, Refused> {
        let value = attributes::normalised(attribute.value)?;
        Ok(match self.types.get(&(element, attribute.name)) {
            Some(true) => attributes::tokenised(value),
            _ => value,
        })
    }

    /// The innermost element closed, and its declarations out of scope.
    fn closed(&mut self) {
        self.comment = None;
        // The tokeniser holds every end to its start, so an end always
        // closes an element that is open.
        self.namespaces.ended(self.open.len());
        if let Some(closed) = self.open.pop() {
            self.in_scope -= closed.declarations;
            match self.open.last_mut() {
                Some(parent) => B::child(&mut parent.element, closed.element),
                None => self.root = Some(closed.element),
            }
        }
    }

    /// `text` added to the innermost element, held to the bound of an
    /// element's text; outside the root element, only whitespace, passed
    /// over.
    fn appended(&mut self, text: &str, bounds: &Bounds) -> Result<(), Refused> {
        let whitespace = text.chars().all(is_whitespace);
        if !whitespace {
            self.comment = None;
        }
        match self.open.last_mut() {
            Some(innermost) => {
                if innermost.text + text.len() > bounds.text {
                    return Err(Unread::Text { limit: bounds.text }.into());
                }
                innermost.text += text.len();
                B::text(&mut innermost.element, text);
            }
            None if !whitespace => return Err(Malformed::Outside.into()),
            None => {}
        }
        Ok(())
    }

    /// The comment `written`, as character data, kept for the element that
    /// begins next, held to the bound of an element's text.
    fn commented(&mut self, written: &str, bounds: &Bounds) -> Result<(), Unread> {
        let comment = character_data(written);
        if comment.len() > bounds.text {
            return Err(Unread::Text { limit: bounds.text });
        }
        self.comment = Some(comment.into_owned());
        Ok(())
    }

    /// The processing instruction of `target` and `data`, where the build
    /// keeps one: counted among the elements, its data as character data
    /// with the whitespace before it taken away.
    fn instructed(&mut self, target: &'a str, data: &str, bounds: &Bounds) -> Result<(), Refused> {
        if !B::INSTRUCTIONS {
            return Ok(());
        }
        self.counted(bounds)?;
        let data = character_data(data)
            .trim_start_matches(is_whitespace)
            .to_owned();
        let after = self.root.is_some();
        let innermost = self.open.last_mut().map(|open| &mut open.element);
        self.build.instruction(innermost, after, target, data);
        Ok(())
    }

    /// Nothing, where an element is open to hold what the reader met:
    /// character data and references belong inside the root element.
    fn inside(&self) -> Result<(), Malformed> {
        if self.open.is_empty() {
            Err(Malformed::Outside)
        } else {
            Ok(())
        }
    }
}

/// `text` as character data -- the tokeniser has held it to the characters
/// XML holds -- each line end, a carriage return and a line feed or a
/// carriage return alone, one line feed (XML 1.0, section 2.11).
fn character_data(text: &str) -> Cow<'_, str> {
    if memchr::memchr(b'\r', text.as_bytes()).is_some() {
        Cow::Owned(text.replace("\r\n", "\n").replace('\r', "\n"))
    } else {
        Cow::Borrowed(text)
    }
}

/// The root element of `input`, its whole tree read within `bounds`, its
/// names resolved into `S`.
///
/// An element's prefix names the namespace its innermost declaration
/// binds, and an element without one is in the innermost default
/// namespace; an attribute without a prefix is in none:
///
/// ```
/// use atomos_xml::{Bounds, Spaces, read};
///
/// #[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// enum Space {
///     X,
///     Y,
///     None,
///     Other,
/// }
///
/// impl Spaces for Space {
///     fn named(namespace: Option<&[u8]>) -> Self {
///         match namespace {
///             None => Self::None,
///             Some(b"www.xxxx") => Self::X,
///             Some(b"www.yyyy") => Self::Y,
///             Some(_) => Self::Other,
///         }
///     }
/// }
/// # const BOUNDS: Bounds = Bounds {
/// #     bytes: 4096,
/// #     depth: 8,
/// #     elements: 64,
/// #     attributes: 8,
/// #     declarations: 4,
/// #     text: 256,
/// #     namespaces: 4,
/// #     definitions: 0,
/// # };
///
/// let root = read::<Space>(
///     br#"<x:tag1 xmlns:x="www.xxxx" xmlns:y="www.yyyy" att1="test" y:att2="other">
///            <y:tag2><!--Test comment-->Test</y:tag2>
///            <y:tag2>Test 2</y:tag2>
///         </x:tag1>"#,
///     &BOUNDS,
/// )?;
/// assert!(root.is(Space::X, "tag1"));
/// assert_eq!(root.attribute("att1"), Some("test"));
/// let prefixed = &root.attributes[1];
/// assert_eq!((prefixed.space, prefixed.name.as_str()), (Space::Y, "att2"));
/// let texts: Vec<&str> = root
///     .all(Space::Y, "tag2")
///     .map(|tag| tag.text.as_str())
///     .collect();
/// assert_eq!(texts, ["Test", "Test 2"]);
/// # Ok::<(), atomos_xml::Error>(())
/// ```
///
/// A declaration is in scope in its element and below it, where a nearer
/// one does not bind the same prefix, or the default namespace, again:
///
/// ```
/// # use atomos_xml::{Bounds, Spaces, read};
/// #[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// enum Space {
///     A1,
///     A2,
///     B1,
///     B2,
///     None,
///     Other,
/// }
///
/// impl Spaces for Space {
///     fn named(namespace: Option<&[u8]>) -> Self {
///         match namespace {
///             None => Self::None,
///             Some(b"a1") => Self::A1,
///             Some(b"a2") => Self::A2,
///             Some(b"b1") => Self::B1,
///             Some(b"b2") => Self::B2,
///             Some(_) => Self::Other,
///         }
///     }
/// }
/// # const BOUNDS: Bounds = Bounds {
/// #     bytes: 4096,
/// #     depth: 8,
/// #     elements: 64,
/// #     attributes: 8,
/// #     declarations: 4,
/// #     text: 256,
/// #     namespaces: 4,
/// #     definitions: 0,
/// # };
///
/// let root = read::<Space>(
///     b"<root><a xmlns=\"a1\" xmlns:a=\"a2\">\
///       <b xmlns=\"b1\" xmlns:b=\"b2\"><c/><b:e/></b><d/><a:f/></a><g/></root>",
///     &BOUNDS,
/// )?;
/// let a = &root.children[0];
/// let b = &a.children[0];
/// assert!(root.is(Space::None, "root") && a.is(Space::A1, "a") && b.is(Space::B1, "b"));
/// assert!(b.children[0].is(Space::B1, "c") && b.children[1].is(Space::B2, "e"));
/// assert!(a.children[1].is(Space::A1, "d") && a.children[2].is(Space::A2, "f"));
/// assert!(root.children[1].is(Space::None, "g"));
/// # Ok::<(), atomos_xml::Error>(())
/// ```
///
/// `xmlns=""` takes the default namespace away again; a prefix, which
/// XML 1.0's namespaces never take away, is refused bound to none, and a
/// prefix no declaration binds is refused too:
///
/// ```
/// # use atomos_xml::{Bounds, Malformed, Refused, Spaces, read};
/// # #[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// # enum Space {
/// #     A,
/// #     None,
/// # }
/// # impl Spaces for Space {
/// #     fn named(namespace: Option<&[u8]>) -> Self {
/// #         namespace.map_or(Self::None, |_| Self::A)
/// #     }
/// # }
/// # const BOUNDS: Bounds = Bounds {
/// #     bytes: 4096,
/// #     depth: 8,
/// #     elements: 64,
/// #     attributes: 8,
/// #     declarations: 4,
/// #     text: 256,
/// #     namespaces: 4,
/// #     definitions: 0,
/// # };
/// let root = read::<Space>(br#"<a xmlns="urn:a"><b xmlns=""/></a>"#, &BOUNDS)?;
/// assert!(root.is(Space::A, "a") && root.children[0].is(Space::None, "b"));
///
/// let undone = read::<Space>(br#"<a xmlns:p="urn:p"><b xmlns:p=""/></a>"#, &BOUNDS);
/// assert!(matches!(
///     undone.map_err(|error| error.why),
///     Err(Refused::Malformed(Malformed::Reserved(_)))
/// ));
///
/// let unbound = read::<Space>(b"<p:a/>", &BOUNDS);
/// assert!(matches!(
///     unbound.map_err(|error| error.why),
///     Err(Refused::Malformed(Malformed::Unbound(prefix))) if prefix == "p"
/// ));
/// # Ok::<(), atomos_xml::Error>(())
/// ```
///
/// # Errors
///
/// [`Error`], naming the bound exceeded or what is malformed, and the
/// place in `input` where the reader met it.
pub fn read<S: Spaces>(input: &[u8], bounds: &Bounds) -> Result<Element<S>, Error> {
    walk(input, bounds, None, Resolve(PhantomData)).map(|(root, _)| root)
}

/// `input` read as [`read`] reads it, with its namespaces open: every
/// name resolved into the document's own table of namespaces, each URI it
/// uses or declares kept -- those no caller knows among them -- with the
/// first prefix bound to it.
///
/// # Errors
///
/// [`Error`], as [`read`] refuses the document.
pub fn read_open(input: &[u8], bounds: &Bounds) -> Result<Opened, Error> {
    let (root, table) = walk(input, bounds, None, Table::default())?;
    Ok(Opened {
        root,
        namespaces: table.namespaces,
    })
}

/// The root element of `input`, as [`read`] reads it, where the document
/// may declare that its type is `root` --
/// `<!DOCTYPE policyconfig PUBLIC "..." "...">`, or with no external
/// identifier either, and with an internal subset only where it declares
/// element types and attribute lists and holds comments between them,
/// nothing else -- or declare none: the external DTD is never fetched, an
/// internal subset that declares an entity, a notation or anything but
/// those two is refused by what it holds, at its place, and the defaults
/// an attribute-list declaration gives are not applied, so that the
/// caller states its own. A document that declares its type has a root
/// element of that name.
///
/// # Errors
///
/// [`Error`], naming the bound exceeded or what is malformed, and the
/// place in `input` where the reader met it; [`Unread::Typed`] for a
/// declaration of another type, [`Unread::Rooted`] for a root element the
/// declaration does not name, and [`Unread::Defaulted`] for an element
/// that leaves a namespace declaration to the default the internal subset
/// gives it.
pub fn read_declared<S: Spaces>(
    input: &[u8],
    bounds: &Bounds,
    root: &str,
) -> Result<Element<S>, Error> {
    walk(input, bounds, Some(root), Resolve(PhantomData)).map(|(root, _)| root)
}

/// The document type declared as `name`, where `taken` is the type the
/// document is read as and `declared` the one it declared before: refused
/// where it is declared again, or names another type. One after the root
/// element's start the tokeniser refuses itself.
fn document_type<'t>(
    name: &str,
    taken: Option<&'t str>,
    declared: Option<&str>,
) -> Result<&'t str, Refused> {
    // A document declares its type once (production 22, the prolog): a
    // second declaration is no XML.
    if declared.is_some() {
        return Err(Malformed::Written(Construct::DocumentType).into());
    }
    // The tokeniser cuts a document type only where one is taken.
    let taken = taken.unwrap_or_default();
    if name != taken {
        return Err(Unread::Typed {
            taken: taken.to_owned(),
            found: abridged(name),
        }
        .into());
    }
    Ok(taken)
}

/// The root element of `input`, built by `build`, and `build` with what
/// else it kept: [`read`] where `taken` is none, [`read_declared`] of
/// `taken` where it is one.
pub(crate) fn walk<'a, B: Build<'a>>(
    input: &'a [u8],
    bounds: &Bounds,
    taken: Option<&str>,
    build: B,
) -> Result<(B::Node, B), Error> {
    if input.len() > bounds.bytes {
        // Refused before a byte is looked at: its start is its place.
        return Err(Error {
            at: Location::new(1, 1, 0),
            why: Unread::Bytes {
                limit: bounds.bytes,
            }
            .into(),
        });
    }
    // The whole document is UTF-8 before it is read, so that every
    // construct is a slice of text and every place is counted over it.
    let text = match std::str::from_utf8(input) {
        Ok(text) => text,
        Err(error) => {
            // The prefix up to the first byte that is no UTF-8 is UTF-8.
            let read = std::str::from_utf8(&input[..error.valid_up_to()]).unwrap_or_default();
            return Err(Places::of(read).refused(error.valid_up_to(), Malformed::Undecodable));
        }
    };
    let places = Places::of(text);
    let mut tokens = Tokens::of(text, taken.is_some(), bounds.attributes, bounds.definitions);
    let mut tree = Tree {
        build,
        open: Vec::new(),
        root: None,
        root_name: None,
        elements: 0,
        in_scope: 0,
        namespaces: Namespaces::default(),
        uris: BTreeSet::new(),
        comment: None,
        types: Types::new(),
        defaulted: Vec::new(),
    };
    let mut declared = None;
    loop {
        let (before, construct) = match tokens.next() {
            Ok(Some(cut)) => cut,
            Ok(None) => break,
            Err(error) => return Err(places.refused(error.at, error.why)),
        };
        let refused = |why: Refused| places.refused(before, why);
        match construct {
            Token::Start { name, empty } => {
                tree.opened(name, tokens.attributes(), places.at(before), bounds)
                    .map_err(refused)?;
                if empty {
                    tree.closed();
                }
            }
            Token::End => tree.closed(),
            Token::Text(text) => {
                tree.appended(&character_data(text), bounds)
                    .map_err(refused)?;
            }
            Token::Section(data) => {
                tree.inside().map_err(|why| refused(why.into()))?;
                tree.appended(&character_data(data), bounds)
                    .map_err(refused)?;
            }
            Token::Reference(character) => {
                tree.inside().map_err(|why| refused(why.into()))?;
                tree.appended(character.encode_utf8(&mut [0; 4]), bounds)
                    .map_err(refused)?;
            }
            Token::Declaration(written) => {
                if before != tokens.first() {
                    return Err(refused(Malformed::Placed.into()));
                }
                declaration::declaration(written).map_err(refused)?;
            }
            Token::DocumentType(name) => {
                declared = Some(document_type(name, taken, declared).map_err(refused)?);
                let subset = tokens.subset();
                tree.types = subset.types;
                tree.defaulted = subset.defaulted;
            }
            Token::Comment(written) => tree
                .commented(written, bounds)
                .map_err(|why| refused(why.into()))?,
            Token::Instruction { target, data } => {
                tree.instructed(target, data, bounds).map_err(refused)?;
            }
        }
    }
    match (tree.open.is_empty(), tree.root) {
        // The document type names its root element as written, prefix and
        // all (XML 1.0, the constraint "Root Element Type").
        (true, Some(root)) => match (declared, tree.root_name) {
            (Some(declared), Some((name, at))) if name != declared => Err(Error {
                at,
                why: Unread::Rooted {
                    declared: declared.to_owned(),
                    found: abridged(name),
                }
                .into(),
            }),
            _ => Ok((root, tree.build)),
        },
        _ => Err(places.refused(tokens.at(), Malformed::Unended)),
    }
}

#[cfg(test)]
mod tests {
    use super::{abridged, read_open};
    use crate::{Bounds, Malformed, Opened, Refused};

    /// Bounds no document of these tests comes near.
    const OPEN: Bounds = Bounds {
        bytes: 1024,
        depth: 8,
        elements: 16,
        attributes: 8,
        declarations: 8,
        text: 64,
        namespaces: 8,
        definitions: 0,
    };

    /// `text` read with its namespaces open.
    fn opened(text: &str) -> Opened {
        read_open(text.as_bytes(), &OPEN)
            .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
    }

    #[test]
    fn a_name_is_abridged_to_its_first_characters() {
        assert_eq!(abridged("short"), "short");
        assert_eq!(abridged(&"\u{fc}".repeat(100)).chars().count(), 64);
    }

    /// Verifies: REQ-METADATA-11. Technique: partition. Oracle: specification.
    /// A namespace no caller names is kept with its URI and the first
    /// prefix the document bound to it (Namespaces in XML, sections 3 and
    /// 6), the element's and the attribute's alike.
    #[test]
    fn an_unknown_namespace_is_kept_with_its_uri_and_first_prefix() {
        let read =
            opened("<u:a xmlns:u=\"urn:unknown\" xmlns:v=\"urn:other\" v:b=\"1\"><u:c/></u:a>");
        let root = read.root();
        assert_eq!(read.uri(root.space), Some("urn:unknown"));
        assert_eq!(read.prefix(root.space), Some("u"));
        let attribute = &root.attributes[0];
        assert_eq!(
            (read.uri(attribute.space), read.prefix(attribute.space)),
            (Some("urn:other"), Some("v"))
        );
        assert!(root.children[0].is(root.space, "c"));
        assert_eq!(read.namespace("urn:other"), Some(attribute.space));
        assert_eq!(read.namespace("urn:absent"), None);
    }

    /// Verifies: REQ-METADATA-11. Technique: partition. Oracle: specification.
    /// One URI is one namespace whatever prefixes bind it (Namespaces in
    /// XML, section 2.3: names are compared by their URIs); its prefix is
    /// the first bound to it, a default declaration binding none.
    #[test]
    fn one_uri_under_two_prefixes_is_one_namespace() {
        let read =
            opened("<a xmlns=\"urn:d\"><p:b xmlns:p=\"urn:d\"><q:c xmlns:q=\"urn:d\"/></p:b></a>");
        let root = read.root();
        let inner = &root.children[0];
        assert_eq!(inner.space, root.space);
        assert_eq!(inner.children[0].space, root.space);
        assert_eq!(read.uri(root.space), Some("urn:d"));
        assert_eq!(read.prefix(root.space), Some("p"));
        let unprefixed = opened("<a xmlns=\"urn:d\"/>");
        assert_eq!(unprefixed.prefix(unprefixed.root().space), None);
    }

    /// Verifies: REQ-METADATA-11. Technique: partition. Oracle: specification.
    /// A name in no namespace has no URI and no prefix, an element's and
    /// an attribute's alike, and a default namespace taken away by
    /// `xmlns=""` leaves its elements in none.
    #[test]
    fn a_name_in_no_namespace_has_no_uri_and_no_prefix() {
        let read = opened("<a b=\"1\"><c xmlns=\"\"/></a>");
        let root = read.root();
        assert_eq!(
            (read.uri(root.space), read.prefix(root.space)),
            (None, None)
        );
        assert_eq!(root.attributes[0].space, root.space);
        let taken = opened("<a xmlns=\"urn:d\"><c xmlns=\"\"/></a>");
        let child = &taken.root().children[0];
        assert_eq!(taken.uri(child.space), None);
        assert_ne!(child.space, taken.root().space);
    }

    /// Verifies: REQ-METADATA-11. Technique: partition. Oracle: specification.
    /// The prefix `xml` is bound to XML's namespace without a declaration
    /// (Namespaces in XML, section 3), so `xml:lang` resolves.
    #[test]
    fn the_xml_prefix_resolves_without_a_declaration() {
        let read = opened("<a xml:lang=\"de\"/>");
        let attribute = &read.root().attributes[0];
        assert_eq!(
            (
                read.uri(attribute.space),
                read.prefix(attribute.space),
                attribute.name.as_str(),
                attribute.value.as_str()
            ),
            (
                Some("http://www.w3.org/XML/1998/namespace"),
                Some("xml"),
                "lang",
                "de"
            )
        );
    }

    /// Verifies: REQ-METADATA-11. Technique: partition. Oracle: specification.
    /// A document read open is refused as a closed one is: a prefix no
    /// declaration binds.
    #[test]
    fn a_document_read_open_is_refused_as_a_closed_one_is() {
        let error = read_open(b"<a><p:b/></a>", &OPEN).expect_err("refused");
        assert!(
            matches!(error.why, Refused::Malformed(Malformed::Unbound(ref prefix)) if prefix == "p")
        );
    }
}
