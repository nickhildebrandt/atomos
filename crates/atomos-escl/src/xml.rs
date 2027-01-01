// SPDX-License-Identifier: Apache-2.0

//! A scanner's documents as the one XML reader, `atomos-xml`, reads them:
//! the namespaces eSCL names, and the bounds a document is held to.
//!
//! A scanner on the network is anybody on the network, so a document is
//! a megabyte at most, its elements 32 deep at most and 10,000 at most, an
//! element's text 4 KiB at most, its attributes 64 at most, its namespace
//! declarations in scope 32 at most and the distinct namespaces it
//! declares 32 at most: a scanner's documents declare two or three, and
//! write few attributes. What a reader does not know is kept and passed
//! over: devices add elements of their own everywhere.

use atomos_xml::{Bounds, Spaces};

use crate::Malformed;

/// The scanner's namespace.
pub(crate) const SCAN: &str = "http://schemas.hp.com/imaging/escl/2011/05/03";

/// The Printer Working Group's semantic model, whose names eSCL borrows.
pub(crate) const PWG: &str = "http://www.pwg.org/schemas/2010/12/sm";

/// What a scanner's document may make its reader hold.
const BOUNDS: Bounds = Bounds {
    bytes: 1024 * 1024,
    depth: 32,
    elements: 10_000,
    attributes: 64,
    declarations: 32,
    text: 4 * 1024,
    namespaces: 32,
    definitions: 0,
};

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

impl Spaces for Space {
    fn named(namespace: Option<&[u8]>) -> Self {
        match namespace {
            Some(namespace) if namespace == SCAN.as_bytes() => Self::Scan,
            Some(namespace) if namespace == PWG.as_bytes() => Self::Pwg,
            _ => Self::Other,
        }
    }
}

/// An element of a scanner's document.
pub(crate) type Element = atomos_xml::Element<Space>;

/// The root element of `input`, its whole tree read within the bounds.
///
/// # Errors
///
/// [`Malformed::Document`] where the reader refuses `input`.
pub(crate) fn read(input: &[u8]) -> Result<Element, Malformed> {
    Ok(atomos_xml::read(input, &BOUNDS)?)
}

#[cfg(test)]
mod tests {
    use atomos_xml::Spaces;

    use super::{PWG, SCAN, Space, read};
    use crate::Malformed;

    #[test]
    fn elements_are_named_by_their_namespace_not_their_prefix() {
        let read = read(
            format!(
                "<Root xmlns=\"{SCAN}\"><a:Version xmlns:a=\"{PWG}\">2.63</a:Version>\
                 <x:Version xmlns:x=\"urn:other\">9</x:Version><Version>1</Version><Plain \
                 xmlns=\"\"/></Root>"
            )
            .as_bytes(),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!((read.space, read.name.as_str()), (Space::Scan, "Root"));
        assert_eq!(read.text_of(Space::Pwg, "Version"), Some("2.63"));
        assert_eq!(read.text_of(Space::Scan, "Version"), Some("1"));
        assert_eq!(read.all(Space::Other, "Version").count(), 1);
        assert_eq!(Space::named(None), Space::Other);
    }

    #[test]
    fn a_document_beyond_its_bounds_is_refused_by_the_reader() {
        let oversized = vec![b' '; 1024 * 1024 + 1];
        assert!(matches!(
            read(&oversized),
            Err(Malformed::Document(atomos_xml::Error {
                why: atomos_xml::Refused::Unread(atomos_xml::Unread::Bytes { limit: 1_048_576 }),
                ..
            }))
        ));
        let deep = format!("{}{}", "<a>".repeat(33), "</a>".repeat(33));
        assert!(matches!(
            read(deep.as_bytes()),
            Err(Malformed::Document(atomos_xml::Error {
                why: atomos_xml::Refused::Unread(atomos_xml::Unread::Depth { limit: 32 }),
                ..
            }))
        ));
        let long = format!("<a>{}</a>", "x".repeat(4 * 1024 + 1));
        assert!(matches!(
            read(long.as_bytes()),
            Err(Malformed::Document(atomos_xml::Error {
                why: atomos_xml::Refused::Unread(atomos_xml::Unread::Text { limit: 4096 }),
                ..
            }))
        ));
    }
}
