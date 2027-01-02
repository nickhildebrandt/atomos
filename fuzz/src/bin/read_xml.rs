// SPDX-License-Identifier: Apache-2.0

//! A document read by `atomos-xml`, atomos's one XML reader, from anyone --
//! a scanner's answer, a project file's layer stack or drawing, a package's
//! definitions of MIME types (§7: every parser boundary): its bounds, its
//! namespaces, its references and its characters, through the tokeniser
//! adopted from quick-xml; and again as a document that may declare its
//! type, as polkit's policies and the MIME definitions do, its internal
//! subset's declarations of element types and attribute lists skipped. The
//! reading ends in a tree or a refusal, never in a panic; a document read
//! is UTF-8 throughout, a tree read holds no element, attribute, text or
//! comment beyond the bounds it was read under, and every element and
//! every refusal is placed within the text, by a line and a column from
//! one, and says the document's names and text as another's, no control
//! or bidirectional character of the input standing in it unescaped.
//!
//! Its document may declare its type by an external identifier as well; an
//! internal subset's declarations other than element types and attribute
//! lists are refused. A campaign gives AFL the productions' words with `-x
//! fuzz/dict/read_xml.dict`. Its input comes from a scanner on the network,
//! a file the image editor opens, a package's MIME definitions.
//!
//! Checksums: none.

use atomos_terminal_text::Control;
use atomos_text_location::Location;
use atomos_xml::{Bounds, Element, Spaces};

/// The namespaces the target tells apart: one it knows, any other and
/// none, as every reader of the crate does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Space {
    /// `urn:atomos:fuzz`.
    Known,
    /// Any other.
    Other,
    /// None.
    None,
}

impl Spaces for Space {
    fn named(namespace: Option<&[u8]>) -> Self {
        match namespace {
            None => Self::None,
            Some(b"urn:atomos:fuzz") => Self::Known,
            Some(_) => Self::Other,
        }
    }
}

/// Bounds small enough for each to be reached by a short input.
const BOUNDS: Bounds = Bounds {
    bytes: 64 * 1024,
    depth: 16,
    elements: 256,
    attributes: 16,
    declarations: 8,
    text: 1024,
    namespaces: 8,
    definitions: 16,
};

/// Whether `element` and everything below it is within the bounds, `depth`
/// levels down.
fn bounded(element: &Element<Space>, depth: usize) -> bool {
    depth <= BOUNDS.depth
        && element.attributes.len() <= BOUNDS.attributes
        && element.text.len() <= BOUNDS.text
        && element
            .comment
            .as_ref()
            .is_none_or(|comment| comment.len() <= BOUNDS.text)
        && element
            .children
            .iter()
            .all(|child| bounded(child, depth + 1))
}

/// Whether `at` is a place within a text of `length` bytes.
fn within(at: Location, length: usize) -> bool {
    at.line() >= 1 && at.column() >= 1 && at.offset() <= length
}

/// Whether `element` and everything below it is placed within a text of
/// `length` bytes, each at a `<`.
fn placed(element: &Element<Space>, data: &[u8]) -> bool {
    within(element.at, data.len())
        && data.get(element.at.offset()) == Some(&b'<')
        && element.children.iter().all(|child| placed(child, data))
}

/// The document type the second reading takes, so that a declaration of
/// it is read rather than refused.
const TAKEN: &str = "a";

/// One run: the bytes read, as a document that declares no type and as
/// one that may declare its type `a` -- by an external identifier, or with
/// an internal subset whose declarations of element types and attribute
/// lists are skipped -- each tree read held to its bounds and its places,
/// each refusal to its place.
fn exercise(data: &[u8]) {
    held(data, atomos_xml::read(data, &BOUNDS));
    held(data, atomos_xml::read_declared(data, &BOUNDS, TAKEN));
}

/// What reading `data` ended in, held to what every reading holds.
fn held(data: &[u8], read: Result<Element<Space>, atomos_xml::Error>) {
    match read {
        Ok(root) => {
            assert!(
                std::str::from_utf8(data).is_ok(),
                "a document read is UTF-8"
            );
            assert!(bounded(&root, 1), "a tree read is within its bounds");
            assert!(placed(&root, data), "every element is placed at its tag");
        }
        Err(refused) => {
            assert!(
                within(refused.at, data.len()),
                "a refusal is placed within the text: {refused}"
            );
            let said = atomos_error::said(&refused);
            assert!(
                !said
                    .chars()
                    .any(|character| Control::of(character).is_some()),
                "a refusal shows no control unescaped: {said:?}"
            );
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
