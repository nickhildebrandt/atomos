// SPDX-License-Identifier: Apache-2.0

//! The layout pass: constraints go down, sizes come up, and each parent
//! sets its children's positions. A node takes the size its constraints
//! allow nearest to its natural one, then gives each child its room.
//!
//! A child is laid out through a [`Child`], which laying it out consumes:
//! a container's algorithm cannot lay a child out twice in one pass, so a
//! pass is linear in the nodes it reaches (Compose makes a second measure
//! an error at run time; here it does not compile). A container measures
//! its children first, as often as it needs: the measures are cached
//! ([`crate::measure`]). A node laid out on the same terms as by its last
//! layout, with nothing of it changed since, keeps that layout and its
//! subtree's.

use crate::measure::{self, own_height, own_width};
use crate::tree::{Kind, Terms};
use crate::{
    Alignment, Bounds, Breakpoint, Constraints, Container, Direction, Error, NodeId, Placement,
    Rectangle, Size, Statistics, Tree, clamp, grid, linear, stack, wrap,
};

/// What a node tells its parent once it is laid out: its size and its
/// first baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Laid {
    /// Its size, which its constraints allow.
    pub(crate) size: Size,
    /// Its first baseline from its top, where it has one.
    pub(crate) baseline: Option<i32>,
}

/// What a node's children inherit: the direction their lines are read in
/// and the breakpoint that applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct Context {
    /// The reading direction.
    pub(crate) direction: Direction,
    /// The breakpoint.
    pub(crate) breakpoint: Option<Breakpoint>,
}

/// A child to lay out, once: laying it out consumes it.
#[derive(Debug)]
pub(crate) struct Child(NodeId);

impl Child {
    /// The child's node, to measure it.
    pub(crate) fn node(&self) -> NodeId {
        self.0
    }

    /// Lays the child out in `slot`, a rectangle of its parent, by its
    /// alignment and margin, its first baseline set on `baseline` where it
    /// is aligned to one, and sets its position.
    pub(crate) fn place(
        self,
        tree: &mut Tree,
        slot: Rectangle,
        baseline: Option<i32>,
        context: Context,
    ) -> Laid {
        let node = self.0;
        let item = tree.slot(node).item.clone();
        let direction = tree.slot(node).direction.unwrap_or(context.direction);
        // The child is placed in its slot as if its line read left to
        // right, its start on the left, and then mirrored in the slot
        // where it reads right to left: so a right-to-left placement is
        // the left-to-right one mirrored to the pixel, a centred child's
        // odd pixel on the line's end side in both.
        let inner = Rectangle {
            x: slot.x.saturating_add(item.margin.start),
            y: slot.y.saturating_add(item.margin.top),
            width: slot.width.saturating_sub(item.margin.across()).max(0),
            height: slot.height.saturating_sub(item.margin.down()).max(0),
        };
        let bounds = |alignment: Alignment, length: i32| {
            if alignment.fills() {
                Bounds::exactly(length)
            } else {
                Bounds::up_to(length)
            }
        };
        let constraints = Constraints {
            width: bounds(item.horizontal, inner.width),
            height: bounds(item.vertical, inner.height),
        };
        let inner_baseline = baseline.map(|baseline| baseline - item.margin.top);
        let given = match item.vertical {
            Alignment::BaselineFill => inner_baseline,
            _ => None,
        };
        let origin = |laid: Laid| {
            let x = inner.x + offset(item.horizontal, inner.width - laid.size.width);
            let x = match direction {
                Direction::LeftToRight => x,
                Direction::RightToLeft => 2 * slot.x + slot.width - x - laid.size.width,
            };
            let y = match (item.vertical, inner_baseline, laid.baseline) {
                (Alignment::BaselineCentre, Some(line), Some(own))
                    if laid.size.height < inner.height =>
                {
                    inner.y + (line - own).clamp(0, inner.height - laid.size.height)
                }
                (alignment, _, _) => inner.y + offset(alignment, inner.height - laid.size.height),
            };
            (x, y)
        };
        lay(tree, node, constraints, given, context, origin)
    }
}

/// How far an item of `alignment` lies from the start of its room, where
/// `left` is the room it leaves: GTK's halves, rounded down.
fn offset(alignment: Alignment, left: i32) -> i32 {
    match alignment {
        Alignment::Fill | Alignment::Start | Alignment::BaselineFill => 0,
        Alignment::Centre | Alignment::BaselineCentre => left / 2,
        Alignment::End => left,
    }
}

/// The children of a node, each to be laid out at most once.
pub(crate) fn children(nodes: &[NodeId]) -> Vec<Child> {
    nodes.iter().copied().map(Child).collect()
}

impl Tree {
    /// Lays out the tree below `root` within `constraints`, its lines read
    /// in `direction` where a node says no direction of its own, and
    /// returns the root's size. The root is placed at the origin; every
    /// node's placement is then [`Tree::placement`]. A root that has a
    /// parent -- a subtree laid out on its own -- is laid out anew, at its
    /// place, by its parent's next pass: the layouts its ancestors kept are
    /// dropped.
    ///
    /// # Errors
    ///
    /// [`Error::Removed`] where `root` was removed; nothing is laid out
    /// then.
    ///
    /// ```
    /// use atomos_layout::{Constraints, Container, Direction, Fixed, Item, Linear, Size, Tree};
    ///
    /// let mut tree = Tree::new();
    /// let icon = tree.leaf(Fixed { size: Size::new(16, 16) }, Item::default());
    /// let row = tree.container(Container::Box(Linear::default()), Item::default(), &[icon])?;
    /// let size = tree.layout(row, Constraints::exactly(Size::new(100, 16)), Direction::RightToLeft)?;
    /// assert_eq!(size, Size::new(100, 16));
    /// # Ok::<(), atomos_layout::Error>(())
    /// ```
    pub fn layout(
        &mut self,
        root: NodeId,
        constraints: Constraints,
        direction: Direction,
    ) -> Result<Size, Error> {
        self.standing(root)?;
        self.pass += 1;
        self.statistics = Statistics::default();
        let context = Context {
            direction,
            breakpoint: None,
        };
        let mut above = self.slot(root).parent;
        while let Some(ancestor) = above {
            self.slot_mut(ancestor).cache.laid = None;
            above = self.slot(ancestor).parent;
        }
        Ok(lay(self, root, constraints, None, context, |_| (0, 0)).size)
    }
}

/// Lays `node` out within `constraints`, set on `baseline` where its
/// parent gives one, at the place `origin` finds for what it laid out:
/// its layout kept from the last pass on the same terms moves there too.
fn lay(
    tree: &mut Tree,
    node: NodeId,
    constraints: Constraints,
    baseline: Option<i32>,
    context: Context,
    origin: impl Fn(Laid) -> (i32, i32),
) -> Laid {
    let terms = Terms {
        constraints,
        baseline,
        direction: context.direction,
        breakpoint: context.breakpoint,
    };
    let pass = tree.pass;
    let slot = tree.slot_mut(node);
    if let Some((kept, laid)) = slot.cache.laid
        && kept == terms
        && let Some(placement) = slot.placement.as_mut()
    {
        (placement.rectangle.x, placement.rectangle.y) = origin(laid);
        slot.pass = pass;
        tree.statistics.kept += 1;
        return laid;
    }
    tree.statistics.laid += 1;
    let direction = tree.slot(node).direction.unwrap_or(context.direction);
    let width_extent = own_width(tree, node, context.breakpoint);
    // A breakpoint scope takes all the width it is offered, whatever its
    // alignment: it chooses its breakpoint from the width available to it.
    let width = match (&tree.slot(node).kind, constraints.width.maximum()) {
        (Kind::Container(Container::Breakpoints), Some(available)) => available,
        _ => constraints.width.nearest(width_extent.natural),
    };
    let height_measure = own_height(tree, node, context.breakpoint, width);
    let height = constraints.height.nearest(height_measure.extent.natural);
    let size = Size { width, height };
    let children = tree.slot(node).children.clone();
    let own_baseline = match &tree.slot(node).kind {
        // A leaf set on its parent's baseline draws its first line there;
        // else its own natural baseline holds.
        Kind::Leaf(_) => baseline.or_else(|| height_measure.baseline.map(|own| own.natural)),
        Kind::Container(container) => {
            let container = container.clone();
            let breakpoint = match container {
                Container::Breakpoints => Breakpoint::at(width),
                _ => context.breakpoint,
            };
            let inner = Context {
                direction,
                breakpoint,
            };
            arrange(tree, &container, &children, size, baseline, inner)
        }
    };
    for &child in &children {
        if tree.slot(child).pass != pass {
            forget(tree, child);
        }
    }
    let laid = Laid {
        size,
        baseline: own_baseline,
    };
    let (x, y) = origin(laid);
    let slot = tree.slot_mut(node);
    slot.placement = Some(Placement {
        rectangle: Rectangle {
            x,
            y,
            width,
            height,
        },
        baseline: own_baseline,
        constraints,
        direction,
        breakpoint: match &slot.kind {
            Kind::Container(Container::Breakpoints) => Breakpoint::at(width),
            _ => context.breakpoint,
        },
        squeezed: width < width_extent.minimum || height < height_measure.extent.minimum,
    });
    slot.pass = pass;
    slot.cache.laid = Some((terms, laid));
    laid
}

/// Forgets the placements of `node` and of every node below it, which the
/// pass did not lay out: a page a stack no longer shows, an item hidden at
/// this width, and all they hold. A subtree whose root has no placement
/// has none below it, so the walk stops there.
pub(crate) fn forget(tree: &mut Tree, node: NodeId) {
    let mut pending = vec![node];
    while let Some(at) = pending.pop() {
        let slot = tree.slot_mut(at);
        if slot.placement.take().is_some() {
            pending.extend(slot.children.iter().copied());
        }
    }
}

/// Lays out a container's children in its `size`, and returns its first
/// baseline.
fn arrange(
    tree: &mut Tree,
    container: &Container,
    nodes: &[NodeId],
    size: Size,
    baseline: Option<i32>,
    context: Context,
) -> Option<i32> {
    let shown = measure::shown(tree, nodes, context.breakpoint);
    let children = children(&shown);
    match container {
        Container::Stack(stack) => stack::arrange(tree, stack, nodes, children, size, context),
        Container::Box(linear) => linear::arrange(
            tree,
            &linear::Line::of_box(linear),
            children,
            size,
            baseline,
            context,
        ),
        Container::Flex(flex) => linear::arrange(
            tree,
            &linear::Line::of_flex(flex),
            children,
            size,
            baseline,
            context,
        ),
        Container::Grid(grid) => grid::arrange(tree, grid, nodes, children, size, context),
        Container::Overlay => stack::overlay_arrange(tree, children, size, context),
        Container::Clamp(clamp) => clamp::arrange(tree, clamp, children, size, baseline, context),
        Container::Wrap(wrap) => wrap::arrange(tree, wrap, children, size, context),
        Container::Breakpoints => stack::fill_arrange(tree, children, size, baseline, context),
    }
}

#[cfg(test)]
mod tests {
    use super::offset;
    use crate::Alignment;

    #[test]
    fn an_item_lies_where_its_alignment_puts_it_in_the_room_it_leaves() {
        let offsets: Vec<i32> = [
            Alignment::Fill,
            Alignment::Start,
            Alignment::Centre,
            Alignment::End,
            Alignment::BaselineFill,
            Alignment::BaselineCentre,
        ]
        .into_iter()
        .map(|alignment| offset(alignment, 11))
        .collect();
        assert_eq!(offsets, [0, 0, 5, 11, 0, 5]);
    }
}
