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
use std::marker::PhantomData;

use atomos_text_location::{Lines, Location};

use crate::characters::{all_held, is_whitespace};
use crate::error::{Construct, Error, Invalid, Malformed};
use crate::{Attribute, Bounds, Element, LONGEST_NAMESPACE, Spaces};
use namespaces::{Namespaces, XMLNS};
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
    fn refused(&self, offset: usize, why: Invalid) -> Error {
        Error {
            at: self.at(offset),
            why,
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
    /// The comment met since the last element's start or end, and since
    /// text that is not whitespace.
    comment: Option<String>,
    /// Whether XML holds every character of the document, so that no
    /// construct need be looked at for one it does not.
    held: bool,
}

/// An attribute's name as the reader tells two apart: its namespace and
/// its local name; a declaration's, in the namespace of declarations, by
/// its whole name.
type Expanded<'n> = (Option<&'n str>, &'n str);

impl<'a, B: Build<'a>> Tree<'a, B> {
    /// One more element, or processing instruction kept, held to
    /// [`Bounds::elements`].
    fn counted(&mut self, bounds: &Bounds) -> Result<(), Invalid> {
        self.elements += 1;
        if self.elements > bounds.elements {
            return Err(Invalid::Crowded {
                limit: bounds.elements,
            });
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
    ) -> Result<(), Invalid> {
        let comment = self.comment.take();
        if self.root.is_some() {
            return Err(Invalid::Roots);
        }
        if self.open.len() == bounds.depth {
            return Err(Invalid::Deep {
                limit: bounds.depth,
            });
        }
        self.counted(bounds)?;
        if self.open.is_empty() {
            self.root_name = Some((name, at));
        }
        let depth = self.open.len() + 1;
        let mut names: Vec<Expanded<'_>> = Vec::with_capacity(written.len());
        let mut declarations = 0;
        for attribute in written {
            let Some(declared) = namespaces::declared(attribute.name) else {
                continue;
            };
            if names.iter().any(|&(_, seen)| seen == attribute.name) {
                return Err(Invalid::Repeated(abridged(attribute.name)));
            }
            names.push((Some(XMLNS), attribute.name));
            let namespace = self.value(attribute.value)?;
            if namespace.len() > LONGEST_NAMESPACE {
                return Err(Invalid::Namespace {
                    limit: LONGEST_NAMESPACE,
                });
            }
            declarations += 1;
            if self.in_scope + declarations > bounds.declarations {
                return Err(Invalid::Declarations {
                    limit: bounds.declarations,
                });
            }
            self.namespaces.bind(declared.prefix(), namespace, depth)?;
        }
        self.in_scope += declarations;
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
            // At most `bounds.attributes` names to tell apart: a search of
            // those before costs less than a set's hashing for the few an
            // element has.
            if names
                .iter()
                .any(|&(space, seen)| seen == local && space == namespace)
            {
                return Err(Invalid::Repeated(abridged(local)));
            }
            names.push((namespace, local));
            let value = self.value(attribute.value)?;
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

    /// The value `written`, normalised, of characters XML holds.
    fn value(&self, written: &'a str) -> Result<Cow<'a, str>, Invalid> {
        if !self.held && !all_held(written) {
            return Err(Invalid::Character);
        }
        attributes::normalised(written)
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
    fn appended(&mut self, text: &str, bounds: &Bounds) -> Result<(), Invalid> {
        let whitespace = text.chars().all(is_whitespace);
        if !whitespace {
            self.comment = None;
        }
        match self.open.last_mut() {
            Some(innermost) => {
                if innermost.text + text.len() > bounds.text {
                    return Err(Invalid::Long { limit: bounds.text });
                }
                innermost.text += text.len();
                B::text(&mut innermost.element, text);
            }
            None if !whitespace => return Err(Invalid::Outside),
            None => {}
        }
        Ok(())
    }

    /// The comment `written`, as character data, kept for the element that
    /// begins next, held to the bound of an element's text.
    fn commented(&mut self, written: &str, bounds: &Bounds) -> Result<(), Invalid> {
        let comment = self.character_data(written)?;
        if comment.len() > bounds.text {
            return Err(Invalid::Long { limit: bounds.text });
        }
        self.comment = Some(comment.into_owned());
        Ok(())
    }

    /// The processing instruction of `target` and `data`, where the build
    /// keeps one: counted among the elements, its data as character data
    /// with the whitespace before it taken away.
    fn instructed(&mut self, target: &'a str, data: &str, bounds: &Bounds) -> Result<(), Invalid> {
        if !B::INSTRUCTIONS {
            return Ok(());
        }
        self.counted(bounds)?;
        let data = self
            .character_data(data)?
            .trim_start_matches(is_whitespace)
            .to_owned();
        let after = self.root.is_some();
        let innermost = self.open.last_mut().map(|open| &mut open.element);
        self.build.instruction(innermost, after, target, data);
        Ok(())
    }

    /// Nothing, where an element is open to hold what the reader met:
    /// character data and references belong inside the root element.
    fn inside(&self) -> Result<(), Invalid> {
        if self.open.is_empty() {
            Err(Invalid::Outside)
        } else {
            Ok(())
        }
    }

    /// `text` as character data: of characters XML holds, each line end,
    /// a carriage return and a line feed or a carriage return alone, one
    /// line feed (XML 1.0, section 2.11).
    fn character_data<'t>(&self, text: &'t str) -> Result<Cow<'t, str>, Invalid> {
        if !self.held && !all_held(text) {
            return Err(Invalid::Character);
        }
        Ok(if memchr::memchr(b'\r', text.as_bytes()).is_some() {
            Cow::Owned(text.replace("\r\n", "\n").replace('\r', "\n"))
        } else {
            Cow::Borrowed(text)
        })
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
/// # use atomos_xml::{Bounds, Invalid, Spaces, read};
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
/// # };
/// let root = read::<Space>(br#"<a xmlns="urn:a"><b xmlns=""/></a>"#, &BOUNDS)?;
/// assert!(root.is(Space::A, "a") && root.children[0].is(Space::None, "b"));
///
/// let undone = read::<Space>(br#"<a xmlns:p="urn:p"><b xmlns:p=""/></a>"#, &BOUNDS);
/// assert!(matches!(
///     undone.map_err(|error| error.why),
///     Err(Invalid::Reserved(_))
/// ));
///
/// let unbound = read::<Space>(b"<p:a/>", &BOUNDS);
/// assert!(matches!(
///     unbound.map_err(|error| error.why),
///     Err(Invalid::Unbound(prefix)) if prefix == "p"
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

/// The root element of `input`, as [`read`] reads it, where the document
/// may declare that its type is `root` with no internal subset --
/// `<!DOCTYPE policyconfig PUBLIC "..." "...">`, or with no external
/// identifier either -- or declare none: the
/// external DTD is never fetched, and a declaration with an internal
/// subset is refused as [`read`] refuses every one. A document that
/// declares its type has a root element of that name.
///
/// # Errors
///
/// [`Error`], naming the bound exceeded or what is malformed, and the
/// place in `input` where the reader met it; [`Invalid::Typed`] for a
/// declaration of another type, [`Invalid::Rooted`] for a root element
/// the declaration does not name.
pub fn read_declared<S: Spaces>(
    input: &[u8],
    bounds: &Bounds,
    root: &str,
) -> Result<Element<S>, Error> {
    walk(input, bounds, Some(root), Resolve(PhantomData)).map(|(root, _)| root)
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
            why: Invalid::Large {
                limit: bounds.bytes,
            },
        });
    }
    // The whole document is UTF-8 before it is read, so that every
    // construct is a slice of text and every place is counted over it.
    let text = match std::str::from_utf8(input) {
        Ok(text) => text,
        Err(error) => {
            // The prefix up to the first byte that is no UTF-8 is UTF-8.
            let read = std::str::from_utf8(&input[..error.valid_up_to()]).unwrap_or_default();
            return Err(Places::of(read).refused(error.valid_up_to(), Invalid::Unicode));
        }
    };
    let places = Places::of(text);
    let mut tokens = Tokens::of(text, taken.is_some(), bounds.attributes);
    let mut tree = Tree {
        build,
        open: Vec::new(),
        root: None,
        root_name: None,
        elements: 0,
        in_scope: 0,
        namespaces: Namespaces::default(),
        comment: None,
        held: tokens.held(),
    };
    let mut declared = None;
    loop {
        let (before, construct) = match tokens.next() {
            Ok(Some(cut)) => cut,
            Ok(None) => break,
            Err(error) => return Err(places.refused(error.at, error.why)),
        };
        let refused = |why| places.refused(before, why);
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
                let text = tree.character_data(text).map_err(refused)?;
                tree.appended(&text, bounds).map_err(refused)?;
            }
            Token::Section(data) => {
                let text = tree.character_data(data).map_err(refused)?;
                tree.inside().map_err(refused)?;
                tree.appended(&text, bounds).map_err(refused)?;
            }
            Token::Reference(character) => {
                tree.inside().map_err(refused)?;
                tree.appended(character.encode_utf8(&mut [0; 4]), bounds)
                    .map_err(refused)?;
            }
            Token::Declaration(written) => {
                if before != tokens.first() {
                    return Err(refused(Invalid::Placed));
                }
                declaration::declaration(written).map_err(refused)?;
            }
            Token::DocumentType(name) => {
                // A document declares its type once, before its root element
                // (production 22, the prolog): elsewhere it is no XML.
                if declared.is_some() || !tree.open.is_empty() || tree.root.is_some() {
                    return Err(refused(Invalid::Syntax(Malformed::Written(
                        Construct::DocumentType,
                    ))));
                }
                // The tokeniser cuts a document type only where one is taken.
                let taken = taken.unwrap_or_default();
                if name != taken {
                    return Err(refused(Invalid::Typed {
                        taken: taken.to_owned(),
                        found: abridged(name),
                    }));
                }
                declared = Some(taken);
            }
            Token::Comment(written) => tree.commented(written, bounds).map_err(refused)?,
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
                why: Invalid::Rooted {
                    declared: declared.to_owned(),
                    found: abridged(name),
                },
            }),
            _ => Ok((root, tree.build)),
        },
        _ => Err(places.refused(tokens.at(), Invalid::Unended)),
    }
}

#[cfg(test)]
mod tests {
    use super::abridged;

    #[test]
    fn a_name_is_abridged_to_its_first_characters() {
        assert_eq!(abridged("short"), "short");
        assert_eq!(abridged(&"\u{fc}".repeat(100)).chars().count(), 64);
    }
}
