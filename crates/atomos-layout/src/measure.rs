// SPDX-License-Identifier: Apache-2.0

//! A node's measures: its least and natural width, and its heights for a
//! width. They are what a parent asks before it decides the room it gives
//! each child -- GTK's measure, Flutter's intrinsics -- and they are
//! cached in the node, so that a parent may ask as often as its algorithm
//! needs, while it lays a child out once ([`crate::pass`]).
//!
//! A node's own measures leave out its margin and take in the size asked
//! for it ([`crate::Item::request`]); [`width`] and [`height`] add the
//! margin, as a parent sees the child.

use crate::tree::{Kind, breakpoint_index};
use crate::{
    Axis, Baseline, Breakpoint, Container, Extent, Height, NodeId, Tree, clamp, grid, linear,
    stack, wrap,
};

/// The least and natural width of `node` with its margin, where
/// `breakpoint` applies above it.
pub(crate) fn width(tree: &mut Tree, node: NodeId, breakpoint: Option<Breakpoint>) -> Extent {
    let own = own_width(tree, node, breakpoint);
    let across = tree.slot(node).item.margin.across();
    Extent::new(
        own.minimum.saturating_add(across),
        own.natural.saturating_add(across),
    )
}

/// The heights of `node` with its margin at `width`, its margin taken in,
/// where `breakpoint` applies above it.
pub(crate) fn height(
    tree: &mut Tree,
    node: NodeId,
    breakpoint: Option<Breakpoint>,
    width: i32,
) -> Height {
    let margin = tree.slot(node).item.margin;
    let own = own_height(
        tree,
        node,
        breakpoint,
        width.saturating_sub(margin.across()).max(0),
    );
    let down = margin.down();
    Height {
        extent: Extent::new(
            own.extent.minimum.saturating_add(down),
            own.extent.natural.saturating_add(down),
        ),
        baseline: own.baseline.map(|baseline| Baseline {
            minimum: baseline.minimum.saturating_add(margin.top),
            natural: baseline.natural.saturating_add(margin.top),
        }),
    }
}

/// The least and natural width of `node` without its margin.
pub(crate) fn own_width(tree: &mut Tree, node: NodeId, breakpoint: Option<Breakpoint>) -> Extent {
    let index = breakpoint_index(breakpoint);
    if let Some(width) = tree.slot(node).cache.widths[index] {
        return width;
    }
    let measured = match &tree.slot(node).kind {
        Kind::Leaf(content) => content.width(),
        Kind::Container(container) => {
            let container = container.clone();
            let children = tree.slot(node).children.clone();
            container_width(tree, &container, &children, breakpoint)
        }
    };
    let request = tree.slot(node).item.request.width;
    let width = Extent::new(measured.minimum.max(request), measured.natural.max(request));
    tree.slot_mut(node).cache.widths[index] = Some(width);
    width
}

/// The heights of `node` without its margin at `width`, its own width.
pub(crate) fn own_height(
    tree: &mut Tree,
    node: NodeId,
    breakpoint: Option<Breakpoint>,
    width: i32,
) -> Height {
    if let Some(height) = tree.slot(node).cache.height(breakpoint, width) {
        return height;
    }
    let measured = match &tree.slot(node).kind {
        Kind::Leaf(content) => content.height(width),
        Kind::Container(container) => {
            let container = container.clone();
            let children = tree.slot(node).children.clone();
            container_height(tree, &container, &children, breakpoint, width)
        }
    };
    let request = tree.slot(node).item.request.height;
    let height = Height {
        extent: Extent::new(
            measured.extent.minimum.max(request),
            measured.extent.natural.max(request),
        ),
        baseline: measured.baseline,
    };
    tree.slot_mut(node)
        .cache
        .remember_height(breakpoint, width, height);
    height
}

/// The width of a container's children as it lays them out.
fn container_width(
    tree: &mut Tree,
    container: &Container,
    children: &[NodeId],
    breakpoint: Option<Breakpoint>,
) -> Extent {
    match container {
        Container::Stack(stack) => stack::width(tree, stack, children, breakpoint),
        Container::Box(linear) => {
            linear::width(tree, &linear::Line::of_box(linear), children, breakpoint)
        }
        Container::Flex(flex) => {
            linear::width(tree, &linear::Line::of_flex(flex), children, breakpoint)
        }
        Container::Grid(grid) => grid::width(tree, grid, children, breakpoint),
        Container::Overlay => stack::overlay_width(tree, children, breakpoint),
        Container::Clamp(clamp) => clamp::width(tree, clamp, children, breakpoint),
        Container::Wrap(wrap) => wrap::width(tree, wrap, children, breakpoint),
        Container::Breakpoints => breakpoints_width(tree, children),
    }
}

/// The heights of a container's children as it lays them out at `width`.
fn container_height(
    tree: &mut Tree,
    container: &Container,
    children: &[NodeId],
    breakpoint: Option<Breakpoint>,
    width: i32,
) -> Height {
    match container {
        Container::Stack(stack) => stack::height(tree, stack, children, breakpoint, width),
        Container::Box(linear) => linear::height(
            tree,
            &linear::Line::of_box(linear),
            children,
            breakpoint,
            width,
        ),
        Container::Flex(flex) => linear::height(
            tree,
            &linear::Line::of_flex(flex),
            children,
            breakpoint,
            width,
        ),
        Container::Grid(grid) => grid::height(tree, grid, children, breakpoint, width),
        Container::Overlay => stack::overlay_height(tree, children, breakpoint, width),
        Container::Clamp(clamp) => clamp::height(tree, clamp, children, breakpoint, width),
        Container::Wrap(wrap) => wrap::height(tree, wrap, children, breakpoint, width),
        Container::Breakpoints => stack::fill_height(tree, children, Breakpoint::at(width), width),
    }
}

/// The widths at which each breakpoint applies, from the widest: none
/// above 720, two columns from 601 to 720, narrow from 401 to 600, compact
/// up to 400.
fn ranges() -> [(Option<Breakpoint>, i32, Option<i32>); 4] {
    let after = |breakpoint: Breakpoint| breakpoint.maximum_width() + 1;
    [
        (None, after(Breakpoint::TwoColumn), None),
        (
            Some(Breakpoint::TwoColumn),
            after(Breakpoint::Narrow),
            Some(Breakpoint::TwoColumn.maximum_width()),
        ),
        (
            Some(Breakpoint::Narrow),
            after(Breakpoint::Compact),
            Some(Breakpoint::Narrow.maximum_width()),
        ),
        (
            Some(Breakpoint::Compact),
            0,
            Some(Breakpoint::Compact.maximum_width()),
        ),
    ]
}

/// The width of the node at which a breakpoint is chosen: its children
/// are measured under each breakpoint at once. Its least width is the
/// least width at which the children fit under the breakpoint that
/// applies there; its natural width is the children's natural width under
/// the widest breakpoint at which that width is reached, kept within the
/// breakpoint's range. So the natural width chooses the breakpoint whose
/// layout the children want, and no width chooses one whose children do
/// not fit.
fn breakpoints_width(tree: &mut Tree, children: &[NodeId]) -> Extent {
    let mut minimum = None;
    let mut natural = None;
    for (breakpoint, lowest, highest) in ranges() {
        let own = stack::fill_width(tree, children, breakpoint);
        let least = own.minimum.max(lowest);
        if highest.is_none_or(|highest| least <= highest) {
            minimum = Some(minimum.map_or(least, |minimum: i32| minimum.min(least)));
        }
        if natural.is_none() && own.natural >= lowest {
            natural = Some(highest.map_or(own.natural, |highest| own.natural.min(highest)));
        }
    }
    let wide = ranges()[0].1;
    let minimum = minimum.unwrap_or(wide);
    Extent::new(minimum, natural.unwrap_or(minimum))
}

/// Whether `node` is shown where `breakpoint` applies.
pub(crate) fn is_shown(tree: &Tree, node: NodeId, breakpoint: Option<Breakpoint>) -> bool {
    *tree.slot(node).item.shown.resolve(breakpoint)
}

/// The children of `node` shown where `breakpoint` applies, in order.
pub(crate) fn shown(
    tree: &Tree,
    children: &[NodeId],
    breakpoint: Option<Breakpoint>,
) -> Vec<NodeId> {
    children
        .iter()
        .copied()
        .filter(|&child| is_shown(tree, child, breakpoint))
        .collect()
}

/// Whether `node` takes a share of the room left along `axis`: as its item
/// says, or, where it is silent, as any of its shown children does.
pub(crate) fn expands(
    tree: &mut Tree,
    node: NodeId,
    axis: Axis,
    breakpoint: Option<Breakpoint>,
) -> bool {
    let index = breakpoint_index(breakpoint);
    let both = if let Some(both) = tree.slot(node).cache.expand[index] {
        both
    } else {
        let expand = tree.slot(node).item.expand;
        let children = shown(tree, &tree.slot(node).children.clone(), breakpoint);
        let mut from_children = |axis| {
            children
                .iter()
                .any(|&child| expands(tree, child, axis, breakpoint))
        };
        let both = (
            expand
                .horizontal
                .unwrap_or_else(|| from_children(Axis::Horizontal)),
            expand
                .vertical
                .unwrap_or_else(|| from_children(Axis::Vertical)),
        );
        tree.slot_mut(node).cache.expand[index] = Some(both);
        both
    };
    match axis {
        Axis::Horizontal => both.0,
        Axis::Vertical => both.1,
    }
}

#[cfg(test)]
mod tests {
    use super::{breakpoints_width, expands, height, width};
    use crate::{Axis, Container, Error, Expand, Extent, Fixed, Insets, Item, Size, Tree};

    fn fixed(tree: &mut Tree, width: i32, height: i32, item: Item) -> crate::NodeId {
        tree.leaf(
            Fixed {
                size: Size::new(width, height),
            },
            item,
        )
    }

    #[test]
    fn a_margin_and_a_request_are_part_of_what_a_parent_measures() {
        let mut tree = Tree::new();
        let item = Item {
            margin: Insets {
                top: 1,
                end: 2,
                bottom: 3,
                start: 4,
            },
            request: Size::new(50, 5),
            ..Item::default()
        };
        let leaf = fixed(&mut tree, 20, 10, item);
        assert_eq!(width(&mut tree, leaf, None), Extent::exactly(56));
        assert_eq!(
            height(&mut tree, leaf, None, 56).extent,
            Extent::exactly(14)
        );
        assert_eq!(height(&mut tree, leaf, None, 0).extent, Extent::exactly(14));
    }

    #[test]
    fn a_node_expands_as_it_says_or_as_any_shown_child_does() -> Result<(), Error> {
        let mut tree = Tree::new();
        let expanding = fixed(
            &mut tree,
            1,
            1,
            Item {
                expand: Expand {
                    horizontal: Some(true),
                    vertical: None,
                },
                ..Item::default()
            },
        );
        let plain = fixed(&mut tree, 1, 1, Item::default());
        let parent = tree.container(Container::Overlay, Item::default(), &[expanding, plain])?;
        assert!(expands(&mut tree, parent, Axis::Horizontal, None));
        assert!(!expands(&mut tree, parent, Axis::Vertical, None));
        let refusing = tree.container(
            Container::Overlay,
            Item {
                expand: Expand {
                    horizontal: Some(false),
                    vertical: None,
                },
                ..Item::default()
            },
            &[parent],
        )?;
        assert!(!expands(&mut tree, refusing, Axis::Horizontal, None));
        tree.set_item(
            expanding,
            Item {
                shown: crate::Adaptive::new(false),
                expand: Expand {
                    horizontal: Some(true),
                    vertical: None,
                },
                ..Item::default()
            },
        )?;
        assert!(!expands(&mut tree, parent, Axis::Horizontal, None));
        Ok(())
    }

    #[test]
    fn content_that_fits_no_breakpoint_s_range_is_as_wide_as_the_widest_range_needs() {
        let mut tree = Tree::new();
        let wide = fixed(&mut tree, 900, 10, Item::default());
        assert_eq!(breakpoints_width(&mut tree, &[wide]), Extent::exactly(900));
        let narrow = fixed(&mut tree, 100, 10, Item::default());
        assert_eq!(
            breakpoints_width(&mut tree, &[narrow]),
            Extent::exactly(100)
        );
        let middle = fixed(&mut tree, 500, 10, Item::default());
        assert_eq!(
            breakpoints_width(&mut tree, &[middle]),
            Extent::exactly(500)
        );
    }
}
