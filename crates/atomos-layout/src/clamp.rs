// SPDX-License-Identifier: Apache-2.0

//! libadwaita's clamp (`adw-clamp-layout.c`, libadwaita 1.7): its child
//! takes the whole length up to a threshold; above it the child grows
//! along an ease-out cubic curve, ever more slowly, until the maximum,
//! which it reaches when the clamp is three times as far past the
//! threshold; beyond, the child keeps the maximum and is centred. The
//! curve is the desktop's one of what moves, `atomos_motion::Curve::Move`
//! -- libadwaita's ease-out cubic, read forwards for the child and back for
//! the clamp -- in double precision with libadwaita's roundings, so that a
//! clamped page is as wide as today's.
//!
//! The one departure: a clamp in a line read right to left centres its
//! child from the right, so that it is the left-to-right clamp mirrored to
//! the pixel; libadwaita rounds the half towards the left in both.

use crate::measure;
use crate::pass::{Child, Context};
use crate::{Axis, Breakpoint, Clamp, Direction, Extent, Height, NodeId, Rectangle, Size, Tree};

/// The child's least length, the clamp's limits and where the curve ends.
#[derive(Debug, Clone, Copy, PartialEq)]
struct Curve {
    /// The length up to which the child takes the clamp's whole length:
    /// the threshold, but never below the child's minimum nor above the
    /// maximum.
    lower: f64,
    /// The child's greatest length.
    maximum: f64,
    /// The clamp's length at which the child reaches the maximum.
    upper: f64,
}

/// The ease-out cubic's tangent at its start ([`atomos_motion::Curve::Move`]):
/// the clamp grows three pixels for each the child does there.
const TANGENT: f64 = 3.0;

impl Curve {
    /// The curve of `clamp` for a child at least `minimum` long.
    fn new(clamp: &Clamp, minimum: i32) -> Self {
        let maximum = f64::from(clamp.maximum);
        let lower = f64::from(clamp.tightening_threshold)
            .min(maximum)
            .max(f64::from(minimum));
        let maximum = lower.max(maximum);
        Self {
            lower,
            maximum,
            upper: lower + TANGENT * (maximum - lower),
        }
    }

    /// The child's length in a clamp `length` long.
    fn child(self, length: i32) -> i32 {
        let length = f64::from(length);
        let child = if length <= self.lower {
            length
        } else if length >= self.upper {
            self.maximum.ceil()
        } else {
            let progress = (length - self.lower) / (self.upper - self.lower);
            let eased = atomos_motion::Curve::Move.at(progress);
            (self.lower + (self.maximum - self.lower) * eased).floor()
        };
        whole(child)
    }

    /// The clamp's length for a child `length` long.
    fn clamp(self, length: i32) -> i32 {
        let length = f64::from(length);
        let clamp = if length <= self.lower {
            length
        } else if length >= self.maximum {
            self.upper.trunc()
        } else {
            let eased = (length - self.lower) / (self.maximum - self.lower);
            let progress = atomos_motion::Curve::Move.time_of(eased);
            (self.lower + (self.upper - self.lower) * progress).ceil()
        };
        whole(clamp)
    }
}

/// `length`, a whole number of pixels within an `i32`, as a whole.
fn whole(length: f64) -> i32 {
    // The lengths are sums and products of `i32`s, rounded: within range
    // but for a maximum beyond a third of `i32::MAX`, which `as` caps.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "a whole length within i32's range, rounded by the caller; `as` saturates beyond it"
    )]
    let length = length as i32;
    length
}

/// The clamp's child: its first shown child.
fn child(tree: &Tree, children: &[NodeId], breakpoint: Option<Breakpoint>) -> Option<NodeId> {
    measure::shown(tree, children, breakpoint).first().copied()
}

/// The clamp's least and natural width.
pub(crate) fn width(
    tree: &mut Tree,
    clamp: &Clamp,
    children: &[NodeId],
    breakpoint: Option<Breakpoint>,
) -> Extent {
    let Some(node) = child(tree, children, breakpoint) else {
        return Extent::default();
    };
    let own = measure::width(tree, node, breakpoint);
    match clamp.axis {
        Axis::Horizontal => {
            let curve = Curve::new(clamp, own.minimum);
            Extent::new(curve.clamp(own.minimum), curve.clamp(own.natural))
        }
        Axis::Vertical => own,
    }
}

/// The clamp's heights at `width`.
pub(crate) fn height(
    tree: &mut Tree,
    clamp: &Clamp,
    children: &[NodeId],
    breakpoint: Option<Breakpoint>,
    width: i32,
) -> Height {
    let Some(node) = child(tree, children, breakpoint) else {
        return Height::default();
    };
    match clamp.axis {
        Axis::Horizontal => {
            let curve = Curve::new(clamp, measure::width(tree, node, breakpoint).minimum);
            measure::height(tree, node, breakpoint, curve.child(width))
        }
        Axis::Vertical => {
            let own = measure::height(tree, node, breakpoint, width);
            let curve = Curve::new(clamp, own.extent.minimum);
            let extent = Extent::new(
                curve.clamp(own.extent.minimum),
                curve.clamp(own.extent.natural),
            );
            let lifted = |length: i32, baseline: i32| baseline + (curve.clamp(length) - length) / 2;
            Height {
                extent,
                baseline: own.baseline.map(|baseline| crate::Baseline {
                    minimum: lifted(own.extent.minimum, baseline.minimum),
                    natural: lifted(own.extent.natural, baseline.natural),
                }),
            }
        }
    }
}

/// Lays the child out at its clamped length, centred, and returns its
/// baseline in the clamp.
pub(crate) fn arrange(
    tree: &mut Tree,
    clamp: &Clamp,
    children: Vec<Child>,
    size: Size,
    baseline: Option<i32>,
    context: Context,
) -> Option<i32> {
    let child = children.into_iter().next()?;
    let node = child.node();
    let slot = match clamp.axis {
        Axis::Horizontal => {
            let minimum = measure::width(tree, node, context.breakpoint).minimum;
            let width = Curve::new(clamp, minimum).child(size.width);
            let slot = Rectangle {
                x: (size.width - width) / 2,
                y: 0,
                width,
                height: size.height,
            };
            match context.direction {
                Direction::LeftToRight => slot,
                Direction::RightToLeft => slot.mirrored(size.width),
            }
        }
        Axis::Vertical => {
            let minimum = measure::height(tree, node, context.breakpoint, size.width)
                .extent
                .minimum;
            let height = Curve::new(clamp, minimum).child(size.height);
            Rectangle {
                x: 0,
                y: (size.height - height) / 2,
                width: size.width,
                height,
            }
        }
    };
    let laid = child.place(tree, slot, baseline, context);
    let top = tree
        .slot(node)
        .placement
        .map_or(0, |placement| placement.rectangle.y);
    laid.baseline.map(|own| top + own)
}

#[cfg(test)]
mod tests {
    use super::Curve;
    use crate::Clamp;

    #[test]
    fn a_child_takes_the_whole_clamp_up_to_the_threshold_and_the_maximum_from_three_times_past_it()
    {
        let curve = Curve::new(&Clamp::default(), 0);
        assert_eq!(
            (curve.lower, curve.maximum, curve.upper),
            (400.0, 600.0, 1000.0)
        );
        assert_eq!(curve.child(360), 360);
        assert_eq!(curve.child(400), 400);
        assert_eq!(curve.child(1000), 600);
        assert_eq!(curve.child(4000), 600);
        // A third of the way: 1 - (2/3)^3 = 0.7037 of the 200 pixels.
        assert_eq!(curve.child(600), 540);
        assert_eq!(curve.clamp(360), 360);
        assert_eq!(curve.clamp(600), 1000);
        // The inverse, rounded up as libadwaita rounds it: 599 gives the
        // child 540 again.
        assert_eq!(curve.clamp(540), 599);
        assert_eq!(curve.child(599), 540);
    }

    #[test]
    fn a_child_wider_than_the_threshold_raises_where_the_curve_starts() {
        let curve = Curve::new(&Clamp::default(), 500);
        assert_eq!(
            (curve.lower, curve.maximum, curve.upper),
            (500.0, 600.0, 800.0)
        );
        let beyond = Curve::new(&Clamp::default(), 700);
        assert_eq!(
            (beyond.lower, beyond.maximum, beyond.upper),
            (700.0, 700.0, 700.0)
        );
        assert_eq!(beyond.child(900), 700);
        assert_eq!(beyond.clamp(700), 700);
    }
}
