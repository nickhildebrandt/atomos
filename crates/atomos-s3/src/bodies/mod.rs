// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s`: `crates/s3s/src/xml/de.rs`,
//! `crates/s3s/src/xml/generated.rs`; every body read whole and judged, on the
//! one XML reader.
//!
//! The XML bodies a client sends that atomos reads, each through the one
//! XML reader, `atomos-xml`, under bounds sized from the largest body S3
//! itself takes: a multipart upload's completion, a batch of deletes, an
//! object's tags, an access control policy and a bucket's configuration --
//! the five shapes of s3s's generated readers atomos serves.
//!
//! A body is S3's: its elements in S3's namespace,
//! `http://s3.amazonaws.com/doc/2006-03-01/`, or in none -- SDKs write the
//! one, and `curl` scripts and older clients the other, and S3 reads both.
//! Every body is read whole and then judged: an element the body's shape
//! does not have is refused ([`Error::Unknown`]), and so is one the shape
//! has but atomos does not serve -- a version, a grant to anyone but the
//! owner and everyone -- by name ([`Error::Unserved`]), because what is
//! not implemented is refused, never accepted and passed over (own-s3-gateway
//! Part I section 2). Upstream passed over elements it did not know.

pub mod access_control_policy;
pub mod bucket_configuration;
pub mod completion;
pub mod deletion;
pub mod tagging;

use atomos_xml::{Bounds, Element, Spaces};

/// S3's namespace.
const S3: &[u8] = b"http://s3.amazonaws.com/doc/2006-03-01/";

/// XML Schema's instance namespace, of a grantee's `xsi:type`.
const INSTANCE: &[u8] = b"http://www.w3.org/2001/XMLSchema-instance";

/// The most characters of a name an error shows.
const ABRIDGED: usize = 64;

/// The namespaces a body's reader tells apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Space {
    /// S3's, or none: the names of a body's elements.
    S3,
    /// XML Schema's instance namespace.
    Instance,
    /// Any other.
    Other,
}

impl Spaces for Space {
    fn named(namespace: Option<&[u8]>) -> Self {
        match namespace {
            None | Some(S3) => Self::S3,
            Some(INSTANCE) => Self::Instance,
            Some(_) => Self::Other,
        }
    }
}

atomos_error::error! {
    /// Why a body cannot be read.
    #[derive(Debug)]
    pub enum Error {
        /// XML refused by its reader, no well-formed XML or none read within
        /// the body's bounds; the reader says where and why.
        #[error("in the body")]
        Xml(#[source] atomos_xml::Error),
        /// A root element other than the body's.
        #[error("the body's root element is not <{expected}>")]
        Root {
            /// The body's root element.
            expected: &'static str,
        },
        /// An element the body's shape does not have, or one in a foreign
        /// namespace.
        #[error("<{inside}> holds <{element}>, which it does not have")]
        Unknown {
            /// The element it is in.
            inside: &'static str,
            /// Its name, abridged.
            element: String,
        },
        /// An element S3 has and atomos does not serve.
        #[error("<{element}> is not served: {why}")]
        Unserved {
            /// The element.
            element: &'static str,
            /// What atomos does not serve.
            why: &'static str,
        },
        /// An element the body needs and does not hold.
        #[error("<{inside}> holds no <{element}>")]
        Missing {
            /// The element it is missing in.
            inside: &'static str,
            /// The element.
            element: &'static str,
        },
        /// An element given twice that may be given once.
        #[error("<{inside}> holds <{element}> more than once")]
        Repeated {
            /// The element it is in.
            inside: &'static str,
            /// The element.
            element: &'static str,
        },
        /// An element that holds elements, and text besides.
        #[error("<{element}> holds text where it holds elements")]
        Text {
            /// The element.
            element: &'static str,
        },
        /// More of an element than S3 allows.
        #[error("the body holds more than {most} <{element}>")]
        Many {
            /// The element.
            element: &'static str,
            /// The most S3 allows.
            most: usize,
        },
        /// A value that is not one the element takes.
        #[error("<{element}> holds a value it does not take")]
        Value {
            /// The element.
            element: &'static str,
        },
        /// An object's key that is no key.
        #[error("an object's key is refused")]
        Key(#[source] crate::address::Error),
        /// An entity tag that is no tag.
        #[error("an entity tag is refused")]
        EntityTag(#[source] crate::etag::Error),
        /// Two tags of one key.
        #[error("two tags have the key `{key}`")]
        DuplicateTag {
            /// The key, abridged.
            key: String,
        },
    }
}

/// The bounds of a body of `bytes` and `elements` at most: elements nest
/// no deeper than S3's shapes do, each with a few attributes and namespace
/// declarations; an element's text is bounded by the body's own bytes,
/// since a container's text is the white space between all its children.
const fn bounds(bytes: usize, elements: usize) -> Bounds {
    Bounds {
        bytes,
        depth: 8,
        elements,
        attributes: 8,
        declarations: 8,
        text: bytes,
        namespaces: 8,
        definitions: 0,
    }
}

/// `input` read under `bounds`, its root `root` in S3's namespace.
fn document(input: &[u8], bounds: &Bounds, root: &'static str) -> Result<Element<Space>, Error> {
    let read: Element<Space> = atomos_xml::read(input, bounds).map_err(Error::Xml)?;
    if !read.is(Space::S3, root) {
        return Err(Error::Root { expected: root });
    }
    Ok(read)
}

/// `name` abridged to what an error shows.
fn abridged(name: &str) -> String {
    name.chars().take(ABRIDGED).collect()
}

/// The children of `element`, called `inside`, each one of `known` --
/// which may be served -- or of `unserved`, each with what atomos does not
/// serve; and no text but white space beside them.
fn judged<'a>(
    element: &'a Element<Space>,
    inside: &'static str,
    known: &[&'static str],
    unserved: &[(&'static str, &'static str)],
) -> Result<&'a [Element<Space>], Error> {
    if !element.text.trim().is_empty() {
        return Err(Error::Text { element: inside });
    }
    for child in &element.children {
        if child.space != Space::S3 {
            return Err(Error::Unknown {
                inside,
                element: abridged(&child.name),
            });
        }
        if let Some((name, why)) = unserved.iter().find(|(name, _)| *name == child.name) {
            return Err(Error::Unserved { element: name, why });
        }
        if !known.contains(&child.name.as_str()) {
            return Err(Error::Unknown {
                inside,
                element: abridged(&child.name),
            });
        }
    }
    Ok(&element.children)
}

/// The one child `name` of `element`, called `inside`, if it has one.
fn once<'a>(
    element: &'a Element<Space>,
    inside: &'static str,
    name: &'static str,
) -> Result<Option<&'a Element<Space>>, Error> {
    let mut all = element.all(Space::S3, name);
    let first = all.next();
    if all.next().is_some() {
        return Err(Error::Repeated {
            inside,
            element: name,
        });
    }
    Ok(first)
}

/// The text of the one child `name` of `element`, as written -- an
/// element of text, holding no element -- if it has one.
fn text<'a>(
    element: &'a Element<Space>,
    inside: &'static str,
    name: &'static str,
) -> Result<Option<&'a str>, Error> {
    let Some(child) = once(element, inside, name)? else {
        return Ok(None);
    };
    if let Some(grandchild) = child.children.first() {
        return Err(Error::Unknown {
            inside: name,
            element: abridged(&grandchild.name),
        });
    }
    Ok(Some(&child.text))
}

/// The text of the one child `name` `element` must have.
fn required<'a>(
    element: &'a Element<Space>,
    inside: &'static str,
    name: &'static str,
) -> Result<&'a str, Error> {
    text(element, inside, name)?.ok_or(Error::Missing {
        inside,
        element: name,
    })
}

#[cfg(test)]
mod tests {
    use atomos_xml::Spaces;

    use super::{Error, Space, abridged, bounds, document, judged, required};

    // Partition: S3's namespace and none are one; XML Schema's instance
    // namespace and any other are told apart.
    #[test]
    fn s3_s_namespace_and_none_are_one_and_others_are_told_apart() {
        assert_eq!(Space::named(None), Space::S3);
        assert_eq!(
            Space::named(Some(b"http://s3.amazonaws.com/doc/2006-03-01/")),
            Space::S3
        );
        assert_eq!(
            Space::named(Some(b"http://www.w3.org/2001/XMLSchema-instance")),
            Space::Instance
        );
        assert_eq!(Space::named(Some(b"urn:other")), Space::Other);
    }

    // The common refusals, each said with its names.
    #[test]
    fn a_body_s_common_refusals_name_what_they_refuse() {
        let bounds = bounds(1024, 16);
        let wrong = document(b"<Other/>", &bounds, "Delete").expect_err("another root");
        assert_eq!(wrong.to_string(), "the body's root element is not <Delete>");
        let foreign = document(b"<x:Delete xmlns:x=\"urn:x\"/>", &bounds, "Delete")
            .expect_err("a foreign root");
        assert!(matches!(foreign, Error::Root { .. }));
        let broken = document(b"<Delete>", &bounds, "Delete").expect_err("not XML");
        assert!(matches!(broken, Error::Xml(_)));
        assert_eq!(
            atomos_error::said(&broken),
            "in the body: line 1, column 9: the document has no root element, or leaves one open"
        );

        let read = document(b"<Delete>text<Quiet/></Delete>", &bounds, "Delete").expect("XML");
        let refused = judged(&read, "Delete", &["Quiet"], &[]).expect_err("text");
        assert_eq!(
            refused.to_string(),
            "<Delete> holds text where it holds elements"
        );

        let read = document(
            b"<Delete xmlns:x=\"urn:x\"><x:Quiet/></Delete>",
            &bounds,
            "Delete",
        )
        .expect("XML");
        let refused = judged(&read, "Delete", &["Quiet"], &[]).expect_err("foreign");
        assert_eq!(
            refused.to_string(),
            "<Delete> holds <Quiet>, which it does not have"
        );

        let read = document(
            b"<Delete><Quiet><Deep/></Quiet></Delete>",
            &bounds,
            "Delete",
        )
        .expect("XML");
        let refused = required(&read, "Delete", "Quiet").expect_err("a child of a leaf");
        assert_eq!(
            refused.to_string(),
            "<Quiet> holds <Deep>, which it does not have"
        );
        let refused = required(&read, "Delete", "Object").expect_err("missing");
        assert_eq!(refused.to_string(), "<Delete> holds no <Object>");
    }

    // Boundary: a name past the shown length is abridged.
    #[test]
    fn a_long_name_is_abridged_to_sixty_four_characters() {
        assert_eq!(abridged(&"n".repeat(100)).len(), 64);
        assert_eq!(abridged("short"), "short");
    }
}
