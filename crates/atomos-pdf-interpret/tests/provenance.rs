// SPDX-License-Identifier: Apache-2.0

//! The provenance of every item (REQ-PDF-240), by a metamorphic
//! property: a page of well-formed content interpreted, the bytes one of
//! its items' provenance names removed from the content, and the page
//! interpreted again, lists the same items but that one -- each other
//! item at its bytes moved by what was removed, what a removed clip held
//! in its place -- and a clip left holding nothing is no item, as the
//! list's rule is.

mod common;

use std::fmt::Write as _;
use std::ops::Range;

use atomos_paint::list::{Item, Kind};
use proptest::prelude::*;

use common::{Pdf, interpreted, kind};

/// The page's resources: Helvetica as `/F1`.
const RESOURCES: &str =
    "/Resources << /Font << /F1 << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> >> >>";

/// A part of a page's content: an object drawn, a colour set, or a scope
/// of the graphics state holding parts, with a matrix or a clip.
#[derive(Debug, Clone)]
enum Part {
    Fill(u8, u8, u8, u8),
    Stroke(u8, u8, u8, u8),
    Colour(u8, u8, u8),
    Text(u8, u8, String),
    Saved(Option<(u8, u8)>, Option<(u8, u8, u8, u8)>, Vec<Part>),
}

impl Part {
    /// The part written as content.
    fn write(&self, content: &mut String) {
        match self {
            Self::Fill(x, y, w, h) => {
                let _ = writeln!(content, "{x} {y} {w} {h} re f");
            }
            Self::Stroke(x, y, a, b) => {
                let _ = writeln!(content, "{x} {y} m {a} {b} l S");
            }
            Self::Colour(r, g, b) => {
                let _ = writeln!(content, "{r} {g} {b} rg");
            }
            Self::Text(x, y, text) => {
                let _ = writeln!(content, "BT /F1 10 Tf {x} {y} Td ({text}) Tj ET");
            }
            Self::Saved(matrix, clip, parts) => {
                content.push_str("q\n");
                if let Some((tx, ty)) = matrix {
                    let _ = writeln!(content, "1 0 0 1 {tx} {ty} cm");
                }
                if let Some((x, y, w, h)) = clip {
                    let _ = writeln!(content, "{x} {y} {w} {h} re W n");
                }
                for part in parts {
                    part.write(content);
                }
                content.push_str("Q\n");
            }
        }
    }
}

/// A part, scopes nested at most three deep.
fn part() -> impl Strategy<Value = Part> {
    let leaf = prop_oneof![
        (1..100_u8, 1..100_u8, 1..50_u8, 1..50_u8).prop_map(|(x, y, w, h)| Part::Fill(x, y, w, h)),
        (1..100_u8, 1..100_u8, 1..100_u8, 1..100_u8)
            .prop_map(|(x, y, a, b)| Part::Stroke(x, y, a, b)),
        (0..2_u8, 0..2_u8, 0..2_u8).prop_map(|(r, g, b)| Part::Colour(r, g, b)),
        (1..100_u8, 1..100_u8, "[a-z]{1,4}").prop_map(|(x, y, text)| Part::Text(x, y, text)),
    ];
    leaf.prop_recursive(3, 24, 4, |inner| {
        (
            prop::option::of((0..20_u8, 0..20_u8)),
            prop::option::of((0..50_u8, 0..50_u8, 1..150_u8, 1..150_u8)),
            prop::collection::vec(inner, 1..4),
        )
            .prop_map(|(matrix, clip, parts)| Part::Saved(matrix, clip, parts))
    })
}

/// An item of the page's content as the property compares it: its kind,
/// its bytes and how deep it lies, depth first.
type Shape = Vec<(&'static str, Range<u64>)>;

/// The items within the page's crop clip, depth first, each its kind and
/// bytes, a clip or group holding nothing left out.
fn items(items: &[Item], out: &mut Shape) {
    for item in items {
        out.push((kind(item), item.provenance.bytes.clone()));
        match &item.kind {
            Kind::Clip { items: inner, .. } => self::items(inner, out),
            Kind::Group(group) => self::items(&group.items, out),
            _ => {}
        }
    }
}

/// The page of `content` interpreted, its items' shape.
fn shape_of(content: &str) -> Shape {
    let interpretation = interpreted(&Pdf::page(content.as_bytes(), RESOURCES));
    assert!(
        interpretation.findings.kept().is_empty(),
        "{:?}",
        interpretation.findings
    );
    let mut shape = Vec::new();
    if let [crop] = interpretation.list.items.as_slice()
        && let Kind::Clip { items: inner, .. } = &crop.kind
    {
        items(inner, &mut shape);
    }
    shape
}

/// The items of `shape` but the one at `removed`, the others' bytes moved
/// by the removed bytes, and each clip whose items are all gone left out
/// too: what the page reads as once the removed item's bytes are gone.
fn without(content: &str, removed: Range<u64>) -> Shape {
    // The tree of the original, to find the clips left empty.
    let interpretation = interpreted(&Pdf::page(content.as_bytes(), RESOURCES));
    let [crop] = interpretation.list.items.as_slice() else {
        return Vec::new();
    };
    let Kind::Clip { items: inner, .. } = &crop.kind else {
        return Vec::new();
    };
    let length = removed.end - removed.start;
    let mut kept = Vec::new();
    keep(inner, &removed, length, &mut kept);
    kept
}

/// Keeps the items of `items` the removal leaves, into `out`; whether any
/// was kept.
fn keep(items: &[Item], removed: &Range<u64>, length: u64, out: &mut Shape) -> bool {
    let mut any = false;
    for item in items {
        if item.provenance.bytes == *removed {
            // A clip removed leaves what it held, unclipped, in its place.
            if let Kind::Clip { items: inner, .. } = &item.kind {
                any |= keep(inner, removed, length, out);
            }
            continue;
        }
        let bytes = &item.provenance.bytes;
        let moved = if bytes.start >= removed.end {
            bytes.start - length..bytes.end - length
        } else {
            bytes.clone()
        };
        let inner: &[Item] = match &item.kind {
            Kind::Clip { items, .. } => items,
            Kind::Group(group) => &group.items,
            _ => {
                out.push((kind(item), moved));
                any = true;
                continue;
            }
        };
        let place = out.len();
        out.push((kind(item), moved));
        if keep(inner, removed, length, out) {
            any = true;
        } else {
            out.truncate(place);
        }
    }
    any
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-PDF-240. Technique: metamorphic testing. Oracle:
    /// metamorphic relation (removing the bytes of an item's provenance
    /// removes exactly that item; every other item is read from the same
    /// bytes, moved by what was removed).
    #[test]
    fn removing_an_items_bytes_removes_exactly_that_item(
        parts in prop::collection::vec(part(), 1..8),
        choice in any::<prop::sample::Index>(),
    ) {
        let mut content = String::new();
        for part in &parts {
            part.write(&mut content);
        }
        let shape = shape_of(&content);
        prop_assume!(!shape.is_empty());
        let (_, removed) = shape[choice.index(shape.len())].clone();
        let start = usize::try_from(removed.start).expect("a test's offsets are small");
        let end = usize::try_from(removed.end).expect("a test's offsets are small");
        let mut reduced = content.clone();
        reduced.replace_range(start..end, "");
        prop_assert_eq!(shape_of(&reduced), without(&content, removed));
    }
}
