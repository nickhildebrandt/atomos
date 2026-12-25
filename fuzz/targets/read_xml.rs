// SPDX-License-Identifier: Apache-2.0

//! A document read by `atomos-xml`, atomos's one XML reader, from anyone
//! -- a scanner's answer, a project file's layer stack or drawing (§7:
//! every parser boundary): its bounds, its namespaces, its references and
//! its characters. The reading ends in a tree or a refusal, never in a
//! panic; a tree read holds no element, attribute, text or comment beyond
//! the bounds it was read under.
//!
//! Checksums: none.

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

/// One run: the bytes read, and a tree read held to its bounds.
fn exercise(data: &[u8]) {
    let read: Result<Element<Space>, _> = atomos_xml::read(data, &BOUNDS);
    let Ok(root) = read else {
        return;
    };
    assert!(bounded(&root, 1), "a tree read is within its bounds");
}

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_xml: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
