// SPDX-License-Identifier: Apache-2.0

//! Breakpoints (R23.7, design U15): chosen within the pass from the width
//! available to the node that evaluates them, which takes all of it, at
//! their boundaries and at width 0; the same width always choosing the
//! same, whatever came before; and the values below the node following
//! the breakpoint.

mod common;

use atomos_layout::{
    Adaptive, Alignment, Axis, Bounds, Breakpoint, Constraints, Container, Direction, Error,
    Extent, Item, Linear, MINIMUM_SIZE, NodeId, Size, Stack, Tree,
};

use common::{at, container, fixed, rectangle};

/// A window's content: two panes side by side, one above the other from
/// the narrow width down, and a label hidden at the compact width.
struct Window {
    content: NodeId,
    panes: NodeId,
    sidebar: NodeId,
    page: NodeId,
    label: NodeId,
}

fn window(tree: &mut Tree) -> Result<Window, Error> {
    let sidebar = fixed(tree, 200, 50, Item::default());
    let page = fixed(tree, 200, 50, Item::default());
    let panes = container(
        tree,
        Container::Box(Linear {
            // One pane from Narrow down: named at Compact too, as
            // libadwaita's templates repeat a setter.
            axis: Adaptive::new(Axis::Horizontal)
                .at(Breakpoint::Narrow, Axis::Vertical)
                .at(Breakpoint::Compact, Axis::Vertical),
            ..Linear::default()
        }),
        &[sidebar, page],
    )?;
    let label = fixed(
        tree,
        40,
        10,
        Item {
            shown: Adaptive::new(true).at(Breakpoint::Compact, false),
            ..Item::default()
        },
    );
    let column = container(
        tree,
        Container::Box(Linear {
            axis: Adaptive::new(Axis::Vertical),
            ..Linear::default()
        }),
        &[label, panes],
    )?;
    let content = container(tree, Container::Breakpoints, &[column])?;
    Ok(Window {
        content,
        panes,
        sidebar,
        page,
        label,
    })
}

fn lay(tree: &mut Tree, window: &Window, width: i32) -> Result<Size, Error> {
    tree.layout(
        window.content,
        Constraints::exactly(Size::new(width, MINIMUM_SIZE.height)),
        Direction::LeftToRight,
    )
}

fn breakpoint(tree: &Tree, node: NodeId) -> Result<Option<Breakpoint>, Error> {
    Ok(tree
        .placement(node)?
        .and_then(|placement| placement.breakpoint))
}

#[test]
fn the_breakpoint_follows_the_width_the_node_is_given_at_each_boundary() -> Result<(), Error> {
    let mut tree = Tree::new();
    let window = window(&mut tree)?;
    let mut chosen: Vec<(i32, Option<Breakpoint>)> = Vec::new();
    for width in [0, 360, 400, 401, 600, 601, 720, 721, 1280] {
        lay(&mut tree, &window, width)?;
        chosen.push((width, breakpoint(&tree, window.content)?));
    }
    assert_eq!(
        chosen,
        [
            (0, Some(Breakpoint::Compact)),
            (360, Some(Breakpoint::Compact)),
            (400, Some(Breakpoint::Compact)),
            (401, Some(Breakpoint::Narrow)),
            (600, Some(Breakpoint::Narrow)),
            (601, Some(Breakpoint::TwoColumn)),
            (720, Some(Breakpoint::TwoColumn)),
            (721, None),
            (1280, None),
        ]
    );
    Ok(())
}

#[test]
fn the_values_below_follow_the_breakpoint_the_node_above_chose() -> Result<(), Error> {
    let mut tree = Tree::new();
    let window = window(&mut tree)?;

    lay(&mut tree, &window, 800)?;
    assert_eq!(rectangle(&tree, window.label)?, at(0, 0, 800, 10));
    assert_eq!(rectangle(&tree, window.panes)?, at(0, 10, 800, 50));
    assert_eq!(rectangle(&tree, window.sidebar)?, at(0, 0, 200, 50));
    assert_eq!(rectangle(&tree, window.page)?, at(200, 0, 200, 50));
    assert_eq!(breakpoint(&tree, window.page)?, None);

    lay(&mut tree, &window, 600)?;
    assert_eq!(rectangle(&tree, window.panes)?, at(0, 10, 600, 100));
    assert_eq!(rectangle(&tree, window.sidebar)?, at(0, 0, 600, 50));
    assert_eq!(rectangle(&tree, window.page)?, at(0, 50, 600, 50));
    assert_eq!(breakpoint(&tree, window.page)?, Some(Breakpoint::Narrow));

    lay(&mut tree, &window, 360)?;
    assert_eq!(tree.placement(window.label)?, None);
    assert_eq!(rectangle(&tree, window.panes)?, at(0, 0, 360, 100));
    assert_eq!(rectangle(&tree, window.page)?, at(0, 50, 360, 50));
    Ok(())
}

#[test]
fn at_width_zero_the_narrowest_applies_and_nothing_is_negative() -> Result<(), Error> {
    let mut tree = Tree::new();
    let window = window(&mut tree)?;
    lay(&mut tree, &window, 0)?;
    assert_eq!(
        breakpoint(&tree, window.content)?,
        Some(Breakpoint::Compact)
    );
    assert_eq!(tree.placement(window.label)?, None);
    for node in [window.panes, window.sidebar, window.page] {
        let placement = tree.placement(node)?.expect("placed at width 0");
        assert_eq!(placement.rectangle.width, 0);
        assert!(placement.rectangle.x >= 0 && placement.rectangle.y >= 0);
        assert_eq!(placement.breakpoint, Some(Breakpoint::Compact));
    }
    Ok(())
}

#[test]
fn the_same_width_chooses_the_same_layout_whatever_width_came_before() -> Result<(), Error> {
    let widths = [1280, 300, 401, 720, 0, 600, 1280, 401];
    let mut moving = Tree::new();
    let moved = window(&mut moving)?;
    for &width in &widths {
        lay(&mut moving, &moved, width)?;
        let mut fresh = Tree::new();
        let first = window(&mut fresh)?;
        lay(&mut fresh, &first, width)?;
        let placements = |tree: &Tree, window: &Window| {
            [
                window.content,
                window.panes,
                window.sidebar,
                window.page,
                window.label,
            ]
            .map(|node| tree.placement(node))
        };
        assert_eq!(
            placements(&moving, &moved),
            placements(&fresh, &first),
            "at {width}"
        );
    }
    Ok(())
}

#[test]
fn the_node_choosing_is_as_narrow_as_its_narrowest_arrangement_needs() -> Result<(), Error> {
    let mut tree = Tree::new();
    let window = window(&mut tree)?;
    // Side by side 400, which is the compact width, where the panes stand
    // one above the other: 200 is the least, and the natural width.
    assert_eq!(tree.width(window.content)?, Extent::new(200, 200));
    // A page 450 wide: side by side 650, within the two-column width,
    // which is the natural width; alone 450, too wide for the compact
    // width, so the least is the narrow arrangement's 450.
    tree.set_content(
        window.page,
        atomos_layout::Fixed {
            size: Size::new(450, 50),
        },
    )?;
    assert_eq!(tree.width(window.content)?, Extent::new(450, 650));
    Ok(())
}

#[test]
fn a_stack_shows_the_page_its_breakpoint_names() -> Result<(), Error> {
    let mut tree = Tree::new();
    let wide = fixed(&mut tree, 10, 10, Item::default());
    let narrow = fixed(&mut tree, 10, 10, Item::default());
    let stack = container(
        &mut tree,
        Container::Stack(Stack {
            visible: Adaptive::new(0).at(Breakpoint::Narrow, 1),
            homogeneous: true,
        }),
        &[wide, narrow],
    )?;
    let content = container(&mut tree, Container::Breakpoints, &[stack])?;
    tree.layout(
        content,
        Constraints::exactly(Size::new(900, 100)),
        Direction::LeftToRight,
    )?;
    assert!(tree.placement(wide)?.is_some() && tree.placement(narrow)?.is_none());
    tree.layout(
        content,
        Constraints::exactly(Size::new(500, 100)),
        Direction::LeftToRight,
    )?;
    assert!(tree.placement(wide)?.is_none() && tree.placement(narrow)?.is_some());
    Ok(())
}

#[test]
fn outside_any_node_that_chooses_the_widest_values_hold() -> Result<(), Error> {
    let mut tree = Tree::new();
    let label = fixed(
        &mut tree,
        40,
        10,
        Item {
            shown: Adaptive::new(true).at(Breakpoint::Compact, false),
            ..Item::default()
        },
    );
    let row = container(&mut tree, Container::Box(Linear::default()), &[label])?;
    tree.layout(
        row,
        Constraints::exactly(Size::new(100, 10)),
        Direction::LeftToRight,
    )?;
    assert_eq!(rectangle(&tree, label)?, at(0, 0, 40, 10));
    assert_eq!(breakpoint(&tree, label)?, None);
    Ok(())
}

#[test]
fn a_centred_scope_takes_the_width_available_and_chooses_by_it() -> Result<(), Error> {
    let mut tree = Tree::new();
    let pane = fixed(&mut tree, 500, 50, Item::default());
    let panes = container(
        &mut tree,
        Container::Box(Linear {
            axis: Adaptive::new(Axis::Horizontal).at(Breakpoint::Narrow, Axis::Vertical),
            ..Linear::default()
        }),
        &[pane],
    )?;
    let scope = tree.container(
        Container::Breakpoints,
        Item {
            horizontal: Alignment::Centre,
            ..Item::default()
        },
        &[panes],
    )?;
    assert_eq!(tree.width(scope)?.natural, 500);
    let window = container(&mut tree, Container::Stack(Stack::default()), &[scope])?;
    tree.layout(
        window,
        Constraints::exactly(Size::new(1280, 800)),
        Direction::LeftToRight,
    )?;
    assert_eq!(rectangle(&tree, scope)?, at(0, 0, 1280, 800));
    assert_eq!(breakpoint(&tree, scope)?, None);
    assert_eq!(breakpoint(&tree, panes)?, None);
    // Laid out alone, up to a width, it takes that width too; with no
    // greatest width, its natural one.
    tree.layout(
        scope,
        Constraints::up_to(Size::new(1280, 800)),
        Direction::LeftToRight,
    )?;
    assert_eq!(rectangle(&tree, scope)?.width, 1280);
    tree.layout(
        scope,
        Constraints {
            width: Bounds::unbounded(),
            height: Bounds::unbounded(),
        },
        Direction::LeftToRight,
    )?;
    assert_eq!(rectangle(&tree, scope)?.width, 500);
    assert_eq!(breakpoint(&tree, scope)?, Some(Breakpoint::Narrow));
    Ok(())
}
