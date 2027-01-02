// SPDX-License-Identifier: Apache-2.0

//! The containers whose children lie over one another, each given the
//! container's whole room and placed in it by its alignment: a stack,
//! which shows one of them; an overlay, which shows all of them over its
//! first; and the node at which a breakpoint is chosen, whose children
//! fill it.

use crate::content::largest;
use crate::measure;
use crate::pass::{Child, Context};
use crate::{
    Alignment, Breakpoint, Direction, Extent, Height, NodeId, Rectangle, Size, Stack, Tree,
};

/// The stack's shown child, where the place it names is a child that is
/// shown.
fn visible(
    tree: &Tree,
    stack: &Stack,
    children: &[NodeId],
    breakpoint: Option<Breakpoint>,
) -> Option<NodeId> {
    children
        .get(*stack.visible.resolve(breakpoint))
        .copied()
        .filter(|&child| measure::is_shown(tree, child, breakpoint))
}

/// The children a stack's size counts: every shown child where it is
/// homogeneous, its shown child where not.
fn counted(
    tree: &Tree,
    stack: &Stack,
    children: &[NodeId],
    breakpoint: Option<Breakpoint>,
) -> Vec<NodeId> {
    if stack.homogeneous {
        measure::shown(tree, children, breakpoint)
    } else {
        visible(tree, stack, children, breakpoint)
            .into_iter()
            .collect()
    }
}

/// The stack's least and natural width.
pub(crate) fn width(
    tree: &mut Tree,
    stack: &Stack,
    children: &[NodeId],
    breakpoint: Option<Breakpoint>,
) -> Extent {
    let counted = counted(tree, stack, children, breakpoint);
    widest(tree, &counted, breakpoint)
}

/// The stack's heights at `width`. A stack has no baseline, as GTK's has
/// none: its page is not set on a line outside it.
pub(crate) fn height(
    tree: &mut Tree,
    stack: &Stack,
    children: &[NodeId],
    breakpoint: Option<Breakpoint>,
    width: i32,
) -> Height {
    let counted = counted(tree, stack, children, breakpoint);
    tallest(tree, &counted, None, breakpoint, width)
}

/// Lays the stack's shown child out in its whole room, on no baseline,
/// as GTK's stack gives it none; the others are not laid out.
pub(crate) fn arrange(
    tree: &mut Tree,
    stack: &Stack,
    nodes: &[NodeId],
    children: Vec<Child>,
    size: Size,
    context: Context,
) -> Option<i32> {
    let shown = visible(tree, stack, nodes, context.breakpoint);
    let child = children
        .into_iter()
        .find(|child| Some(child.node()) == shown)?;
    fill(tree, child, size, None, context);
    None
}

/// The overlay's least and natural width: its first child's.
pub(crate) fn overlay_width(
    tree: &mut Tree,
    children: &[NodeId],
    breakpoint: Option<Breakpoint>,
) -> Extent {
    let main = first_shown(tree, children, breakpoint);
    widest(tree, &main, breakpoint)
}

/// The overlay's heights at `width`: its first child's. An overlay has no
/// baseline, as GTK's has none.
pub(crate) fn overlay_height(
    tree: &mut Tree,
    children: &[NodeId],
    breakpoint: Option<Breakpoint>,
    width: i32,
) -> Height {
    let main = first_shown(tree, children, breakpoint);
    tallest(tree, &main, None, breakpoint, width)
}

/// Lays the overlay's first shown child out in its whole room, and each
/// other over it as GTK's overlay places one: at its natural size, no
/// larger than the room unless its minimum is, the whole room along an
/// axis it fills, at the start, the end or the middle -- GTK's middle,
/// half the room less half the child -- each read left to right and
/// mirrored where the overlay reads right to left. On no baseline, as
/// GTK's overlay gives none.
pub(crate) fn overlay_arrange(
    tree: &mut Tree,
    children: Vec<Child>,
    size: Size,
    context: Context,
) -> Option<i32> {
    let mut children = children.into_iter();
    if let Some(main) = children.next() {
        fill(tree, main, size, None, context);
    }
    for child in children {
        let node = child.node();
        let item = tree.slot(node).item.clone();
        let width = measure::width(tree, node, context.breakpoint);
        let low = measure::height(tree, node, context.breakpoint, width.minimum).extent;
        let high = measure::height(tree, node, context.breakpoint, width.natural).extent;
        let (x, width) = overlaid(item.horizontal, width.minimum, width.natural, size.width);
        let (y, height) = overlaid(item.vertical, low.minimum, high.natural, size.height);
        let slot = Rectangle {
            x,
            y,
            width,
            height,
        };
        let slot = match context.direction {
            Direction::LeftToRight => slot,
            Direction::RightToLeft => slot.mirrored(size.width),
        };
        child.place(tree, slot, None, context);
    }
    None
}

/// Where along one axis of `room` GTK's overlay sets a child of the least
/// and natural lengths `minimum` and `natural`, margin held, and how long
/// it makes it (`gtk_overlay_get_child_position`).
fn overlaid(alignment: Alignment, minimum: i32, natural: i32, room: i32) -> (i32, i32) {
    let length = minimum.max(room.min(natural));
    match alignment {
        Alignment::Fill | Alignment::BaselineFill => (0, length.max(room)),
        Alignment::Start => (0, length),
        Alignment::Centre | Alignment::BaselineCentre => (room / 2 - length / 2, length),
        Alignment::End => (room - length, length),
    }
}

/// The least and natural width of children that each fill the room.
pub(crate) fn fill_width(
    tree: &mut Tree,
    children: &[NodeId],
    breakpoint: Option<Breakpoint>,
) -> Extent {
    let shown = measure::shown(tree, children, breakpoint);
    widest(tree, &shown, breakpoint)
}

/// The heights at `width` of children that each fill the room, the
/// first's baseline theirs.
pub(crate) fn fill_height(
    tree: &mut Tree,
    children: &[NodeId],
    breakpoint: Option<Breakpoint>,
    width: i32,
) -> Height {
    let shown = measure::shown(tree, children, breakpoint);
    tallest(tree, &shown, shown.first().copied(), breakpoint, width)
}

/// Lays every child out in the whole room, and returns the first's
/// baseline.
pub(crate) fn fill_arrange(
    tree: &mut Tree,
    children: Vec<Child>,
    size: Size,
    baseline: Option<i32>,
    context: Context,
) -> Option<i32> {
    let mut first = None;
    for child in children {
        let own = fill(tree, child, size, baseline, context);
        first.get_or_insert(own);
    }
    first.flatten()
}

/// The first shown child alone.
fn first_shown(tree: &Tree, children: &[NodeId], breakpoint: Option<Breakpoint>) -> Vec<NodeId> {
    measure::shown(tree, children, breakpoint)
        .into_iter()
        .take(1)
        .collect()
}

/// Lays `child` out in the whole room and returns its baseline in the
/// container.
fn fill(
    tree: &mut Tree,
    child: Child,
    size: Size,
    baseline: Option<i32>,
    context: Context,
) -> Option<i32> {
    let node = child.node();
    let slot = Rectangle {
        x: 0,
        y: 0,
        width: size.width,
        height: size.height,
    };
    let laid = child.place(tree, slot, baseline, context);
    let top = tree
        .slot(node)
        .placement
        .map_or(0, |placement| placement.rectangle.y);
    laid.baseline.map(|own| top + own)
}

/// The largest least and natural width of `children`.
fn widest(tree: &mut Tree, children: &[NodeId], breakpoint: Option<Breakpoint>) -> Extent {
    let widths: Vec<Extent> = children
        .iter()
        .map(|&child| measure::width(tree, child, breakpoint))
        .collect();
    largest(&widths)
}

/// The largest least and natural height of `children` at `width`, the
/// baseline `baseline_of`'s.
fn tallest(
    tree: &mut Tree,
    children: &[NodeId],
    baseline_of: Option<NodeId>,
    breakpoint: Option<Breakpoint>,
    width: i32,
) -> Height {
    let heights: Vec<Extent> = children
        .iter()
        .map(|&child| measure::height(tree, child, breakpoint, width).extent)
        .collect();
    let tallest = largest(&heights);
    let baseline =
        baseline_of.and_then(|child| measure::height(tree, child, breakpoint, width).baseline);
    Height {
        extent: tallest,
        baseline,
    }
}
