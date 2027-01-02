// SPDX-License-Identifier: Apache-2.0

//! A line of children along one axis: GTK's box (`gtkboxlayout.c`, GTK
//! 4.18), and a box whose room is shared by weights. Across the axis each
//! child is given the whole line and placed by its alignment; a
//! horizontal line sets the children aligned to a baseline on one shared
//! baseline, and gives its parent a baseline where any child has one,
//! aligned or not, as GTK's box measures itself. A vertical line gives its
//! first child's baseline, and set on a baseline it lowers its children
//! until that child's baseline lies on it.
//!
//! Where GTK's horizontal box searches, child width by child width, for
//! the least height any sharing of a width could give, this line asks
//! each child's height at the width it will give it: the least height is
//! the height the line needs at that width, so that a child is never laid
//! out below its own least height for its width (GTK's "allocation height
//! too small"), and no search runs.

use crate::content::{largest, total};
use crate::distribution;
use crate::measure::{self, expands};
use crate::pass::{Child, Context};
use crate::{
    Adaptive, Axis, Baseline, Breakpoint, Direction, Extent, Flex, Height, Linear, NodeId,
    Rectangle, Size, Tree,
};

/// How a line shares its room.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Sharing {
    /// GTK's box: minimums, then naturals, then the expanding; or equal
    /// shares.
    Natural {
        /// Whether every child gets an equal share.
        homogeneous: bool,
    },
    /// By the children's weights.
    Weighted,
}

/// A box or a box with weights, as the line lays it out.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Line {
    /// Its axis.
    axis: Adaptive<crate::Axis>,
    /// The space between neighbours.
    spacing: i32,
    /// How it shares its room.
    sharing: Sharing,
}

impl Line {
    /// A box's line.
    pub(crate) fn of_box(linear: &Linear) -> Self {
        Self {
            axis: linear.axis.clone(),
            spacing: linear.spacing,
            sharing: Sharing::Natural {
                homogeneous: linear.homogeneous,
            },
        }
    }

    /// A box with weights' line.
    pub(crate) fn of_flex(flex: &Flex) -> Self {
        Self {
            axis: flex.axis.clone(),
            spacing: flex.spacing,
            sharing: Sharing::Weighted,
        }
    }

    /// The spaces between `count` children.
    fn spaces(&self, count: usize) -> i32 {
        i32::try_from(count.saturating_sub(1))
            .unwrap_or(i32::MAX)
            .saturating_mul(self.spacing)
    }
}

/// The line's least and natural width.
pub(crate) fn width(
    tree: &mut Tree,
    line: &Line,
    children: &[NodeId],
    breakpoint: Option<Breakpoint>,
) -> Extent {
    let shown = measure::shown(tree, children, breakpoint);
    let extents: Vec<Extent> = shown
        .iter()
        .map(|&child| measure::width(tree, child, breakpoint))
        .collect();
    match line.axis.resolve(breakpoint) {
        Axis::Horizontal => along(line, &extents),
        Axis::Vertical => largest(&extents),
    }
}

/// The line's heights at `width`.
pub(crate) fn height(
    tree: &mut Tree,
    line: &Line,
    children: &[NodeId],
    breakpoint: Option<Breakpoint>,
    width: i32,
) -> Height {
    let shown = measure::shown(tree, children, breakpoint);
    match line.axis.resolve(breakpoint) {
        Axis::Horizontal => {
            let shares = shares(tree, line, &shown, breakpoint, Axis::Horizontal, width, 0);
            let heights: Vec<(NodeId, Height)> = shown
                .iter()
                .zip(&shares)
                .map(|(&child, &share)| (child, measure::height(tree, child, breakpoint, share)))
                .collect();
            across(tree, &heights)
        }
        Axis::Vertical => {
            let heights: Vec<Height> = shown
                .iter()
                .map(|&child| measure::height(tree, child, breakpoint, width))
                .collect();
            let extents: Vec<Extent> = heights.iter().map(|height| height.extent).collect();
            Height {
                extent: along(line, &extents),
                baseline: heights.first().and_then(|first| first.baseline),
            }
        }
    }
}

/// Lays the line's children out in `size`, the horizontal line's on
/// `baseline` where its parent sets it on one, and returns its first
/// baseline.
pub(crate) fn arrange(
    tree: &mut Tree,
    line: &Line,
    children: Vec<Child>,
    size: Size,
    baseline: Option<i32>,
    context: Context,
) -> Option<i32> {
    let breakpoint = context.breakpoint;
    let shown: Vec<NodeId> = children.iter().map(Child::node).collect();
    match line.axis.resolve(breakpoint) {
        Axis::Horizontal => {
            let shares = shares(
                tree,
                line,
                &shown,
                breakpoint,
                Axis::Horizontal,
                size.width,
                0,
            );
            let heights: Vec<(NodeId, Height)> = shown
                .iter()
                .zip(&shares)
                .map(|(&child, &share)| (child, measure::height(tree, child, breakpoint, share)))
                .collect();
            let line_baseline = baseline.or_else(|| shared_baseline(tree, &heights, size.height));
            let mut x = 0;
            for (child, share) in children.into_iter().zip(shares) {
                let slot = Rectangle {
                    x,
                    y: 0,
                    width: share,
                    height: size.height,
                };
                x = x.saturating_add(share).saturating_add(line.spacing);
                let slot = match context.direction {
                    Direction::LeftToRight => slot,
                    Direction::RightToLeft => slot.mirrored(size.width),
                };
                child.place(tree, slot, line_baseline, context);
            }
            line_baseline
        }
        Axis::Vertical => {
            let lowered = lowered(tree, line, &shown, breakpoint, size, baseline);
            let shares = shares(
                tree,
                line,
                &shown,
                breakpoint,
                Axis::Vertical,
                size.height.saturating_sub(lowered),
                size.width,
            );
            let mut y = lowered;
            let mut first = None;
            for (child, share) in children.into_iter().zip(shares) {
                let node = child.node();
                let slot = Rectangle {
                    x: 0,
                    y,
                    width: size.width,
                    height: share,
                };
                y = y.saturating_add(share).saturating_add(line.spacing);
                let laid = child.place(tree, slot, None, context);
                if first.is_none() {
                    let top = tree
                        .slot(node)
                        .placement
                        .map_or(0, |placement| placement.rectangle.y);
                    first = Some(laid.baseline.map(|baseline| top.saturating_add(baseline)));
                }
            }
            first.flatten()
        }
    }
}

/// How far a vertical line of `size` lowers its children so that its
/// first child's natural baseline lands on `baseline`, the one its parent
/// sets it on: as far as the room its natural height leaves allows. A
/// vertical line gives its parent its first child's baseline (U17); set on
/// a line's baseline, it keeps to it. GTK's vertical box gives a baseline
/// only through `baseline-child`.
fn lowered(
    tree: &mut Tree,
    line: &Line,
    shown: &[NodeId],
    breakpoint: Option<Breakpoint>,
    size: Size,
    baseline: Option<i32>,
) -> i32 {
    let Some(given) = baseline else {
        return 0;
    };
    let heights: Vec<Height> = shown
        .iter()
        .map(|&child| measure::height(tree, child, breakpoint, size.width))
        .collect();
    let Some(own) = heights.first().and_then(|first| first.baseline) else {
        return 0;
    };
    let extents: Vec<Extent> = heights.iter().map(|height| height.extent).collect();
    let room = size.height.saturating_sub(along(line, &extents).natural);
    given.saturating_sub(own.natural).clamp(0, room.max(0))
}

/// The lengths along `axis` the line gives its children of `room`: the
/// children's heights asked at `cross`, the line's width, where the axis
/// is vertical.
fn shares(
    tree: &mut Tree,
    line: &Line,
    shown: &[NodeId],
    breakpoint: Option<Breakpoint>,
    axis: Axis,
    room: i32,
    cross: i32,
) -> Vec<i32> {
    let room = room.saturating_sub(line.spaces(shown.len()));
    match line.sharing {
        Sharing::Natural { homogeneous: true } => distribution::equal(room, shown.len()),
        Sharing::Natural { homogeneous: false } => {
            let extents = extents(tree, shown, breakpoint, axis, cross);
            let expanding: Vec<bool> = shown
                .iter()
                .map(|&child| expands(tree, child, axis, breakpoint))
                .collect();
            distribution::natural(room, &extents, &expanding)
        }
        Sharing::Weighted => {
            let extents = extents(tree, shown, breakpoint, axis, cross);
            let grow: Vec<u32> = shown
                .iter()
                .map(|&child| tree.slot(child).item.grow)
                .collect();
            let shrink: Vec<u32> = shown
                .iter()
                .map(|&child| tree.slot(child).item.shrink)
                .collect();
            distribution::weighted(room, &extents, &grow, &shrink)
        }
    }
}

/// The children's extents along `axis`, their heights at `cross`.
fn extents(
    tree: &mut Tree,
    shown: &[NodeId],
    breakpoint: Option<Breakpoint>,
    axis: Axis,
    cross: i32,
) -> Vec<Extent> {
    shown
        .iter()
        .map(|&child| match axis {
            Axis::Horizontal => measure::width(tree, child, breakpoint),
            Axis::Vertical => measure::height(tree, child, breakpoint, cross).extent,
        })
        .collect()
}

/// The line's extent along its axis: the children's and the spaces
/// between them, every child as long as the longest where it is
/// homogeneous.
fn along(line: &Line, extents: &[Extent]) -> Extent {
    let spaces = line.spaces(extents.len());
    let count = i32::try_from(extents.len()).unwrap_or(i32::MAX);
    let (minimum, natural) = match line.sharing {
        Sharing::Natural { homogeneous: true } => {
            let longest = largest(extents);
            (
                longest.minimum.saturating_mul(count),
                longest.natural.saturating_mul(count),
            )
        }
        Sharing::Natural { homogeneous: false } | Sharing::Weighted => (
            total(extents.iter().map(|extent| extent.minimum)),
            total(extents.iter().map(|extent| extent.natural)),
        ),
    };
    Extent::new(
        minimum.saturating_add(spaces),
        natural.saturating_add(spaces),
    )
}

/// A horizontal line's heights: the tallest child's, or, where children
/// are aligned to a baseline, the most any child with a baseline reaches
/// above it and below it; and, where any child has a baseline, the line's
/// in the middle of the room the tallest leaves -- as GTK's box measures
/// itself, every child with a baseline counted, aligned or not.
fn across(tree: &Tree, heights: &[(NodeId, Height)]) -> Height {
    let extents: Vec<Extent> = heights.iter().map(|(_, height)| height.extent).collect();
    let tallest = largest(&extents);
    let Some((above, below)) = reach(tree, heights, false) else {
        return Height::new(tallest);
    };
    let (minimum, natural) = if reach(tree, heights, true).is_some() {
        (
            tallest
                .minimum
                .max(above.minimum.saturating_add(below.minimum)),
            tallest
                .natural
                .max(above.natural.saturating_add(below.natural)),
        )
    } else {
        (tallest.minimum, tallest.natural)
    };
    Height::new(Extent::new(minimum, natural)).with_baseline(Baseline {
        minimum: middle(
            minimum.max(above.minimum.saturating_add(below.minimum)),
            above.minimum,
            below.minimum,
        ),
        natural: middle(
            natural.max(above.natural.saturating_add(below.natural)),
            above.natural,
            below.natural,
        ),
    })
}

/// How far the children with a baseline -- those aligned to one alone,
/// where `aligned` -- reach above it and below it, at their least and
/// natural heights; none where no child is.
fn reach(tree: &Tree, heights: &[(NodeId, Height)], aligned: bool) -> Option<(Extent, Extent)> {
    let counted: Vec<(Height, Baseline)> = heights
        .iter()
        .filter(|(child, _)| !aligned || tree.slot(*child).item.vertical.on_baseline())
        .filter_map(|(_, height)| height.baseline.map(|baseline| (*height, baseline)))
        .collect();
    if counted.is_empty() {
        return None;
    }
    let above = Extent::new(
        counted
            .iter()
            .map(|(_, baseline)| baseline.minimum)
            .max()
            .unwrap_or(0),
        counted
            .iter()
            .map(|(_, baseline)| baseline.natural)
            .max()
            .unwrap_or(0),
    );
    let below = Extent::new(
        counted
            .iter()
            .map(|(height, baseline)| height.extent.minimum.saturating_sub(baseline.minimum))
            .max()
            .unwrap_or(0),
        counted
            .iter()
            .map(|(height, baseline)| height.extent.natural.saturating_sub(baseline.natural))
            .max()
            .unwrap_or(0),
    );
    Some((above, below))
}

/// The baseline a horizontal line `height` tall sets its aligned children
/// on: in the middle of the room their least reaches leave, GTK's box's
/// centred baseline.
fn shared_baseline(tree: &Tree, heights: &[(NodeId, Height)], height: i32) -> Option<i32> {
    let (above, below) = reach(tree, heights, true)?;
    Some(middle(height, above.minimum, below.minimum))
}

/// The baseline of a line `length` tall whose children reach `above` it
/// and `below` it: in the middle of the room they leave, GTK's halves
/// rounded toward zero, above the top where they do not fit. It
/// saturates rather than overflow.
fn middle(length: i32, above: i32, below: i32) -> i32 {
    above.saturating_add(length.saturating_sub(above.saturating_add(below)) / 2)
}

#[cfg(test)]
mod tests {
    use super::{Line, Sharing, along};
    use crate::{Adaptive, Axis, Extent, Flex, Linear};

    #[test]
    fn a_box_and_a_box_with_weights_are_lines_that_share_differently() {
        let line = Line::of_box(&Linear {
            axis: Adaptive::new(Axis::Vertical),
            spacing: 6,
            homogeneous: true,
        });
        assert_eq!(line.sharing, Sharing::Natural { homogeneous: true });
        assert_eq!(line.spaces(3), 12);
        assert_eq!(line.spaces(0), 0);
        let flex = Line::of_flex(&Flex {
            axis: Adaptive::new(Axis::Horizontal),
            spacing: 2,
        });
        assert_eq!(flex.sharing, Sharing::Weighted);
    }

    #[test]
    fn a_homogeneous_line_is_as_long_as_its_longest_child_times_their_count() {
        let line = Line::of_box(&Linear {
            axis: Adaptive::new(Axis::Horizontal),
            spacing: 1,
            homogeneous: true,
        });
        let extents = [Extent::new(5, 9), Extent::new(7, 8)];
        assert_eq!(along(&line, &extents), Extent::new(15, 19));
        let plain = Line::of_box(&Linear::default());
        assert_eq!(along(&plain, &extents), Extent::new(12, 17));
    }
}
