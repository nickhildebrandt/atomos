// SPDX-License-Identifier: Apache-2.0

//! The properties every layout holds, over trees of any shape under any
//! constraints: a node's size is one its constraints allow, and no parent
//! offers a child more room than it has; a child lies
//! in its parent where the parent had the room its children need; a
//! layout read right to left is the left-to-right one mirrored; a layout
//! is a function of its inputs alone; a layout kept from an earlier pass
//! is the one a fresh tree makes; and a pass lays each node out once.

mod common;

use atomos_layout::{
    Adaptive, Alignment, Axis, Breakpoint, Cell, Clamp, Constraints, Container, Direction, Expand,
    Flex, Grid, Insets, Item, Linear, NodeId, Placement, Size, Stack, Tree, Wrap,
};
use proptest::prelude::*;

use common::{Elastic, Words};

/// A tree to build, as plain data.
#[derive(Debug, Clone)]
enum Shape {
    /// A leaf whose width lies between two lengths.
    Elastic(Elastic),
    /// A paragraph.
    Words(Words),
    /// A container and its children, each with its item.
    Container(Container, Vec<(Item, Shape)>),
}

fn alignment() -> impl Strategy<Value = Alignment> {
    prop_oneof![
        Just(Alignment::Fill),
        Just(Alignment::Start),
        Just(Alignment::Centre),
        Just(Alignment::End),
        Just(Alignment::BaselineFill),
        Just(Alignment::BaselineCentre),
    ]
}

fn any_breakpoint() -> impl Strategy<Value = Breakpoint> {
    prop_oneof![
        Just(Breakpoint::Compact),
        Just(Breakpoint::Narrow),
        Just(Breakpoint::TwoColumn),
    ]
}

fn axis() -> impl Strategy<Value = Adaptive<Axis>> {
    let one = prop_oneof![Just(Axis::Horizontal), Just(Axis::Vertical)];
    (one.clone(), proptest::option::of((any_breakpoint(), one))).prop_map(|(wide, variant)| {
        variant.map_or_else(
            || Adaptive::new(wide),
            |(breakpoint, value)| Adaptive::new(wide).at(breakpoint, value),
        )
    })
}

fn item() -> impl Strategy<Value = Item> {
    (
        (alignment(), alignment()),
        (
            proptest::option::of(any::<bool>()),
            proptest::option::of(any::<bool>()),
        ),
        (0..6_i32, 0..6_i32, 0..6_i32, 0..6_i32),
        (0..3_u16, 0..3_u16, 1..3_u16, 1..3_u16),
        (0..3_u32, 0..3_u32),
        (any::<bool>(), proptest::option::of(any_breakpoint())),
        (0..60_i32, 0..30_i32),
    )
        .prop_map(
            |(
                (horizontal, vertical),
                (expand_horizontal, expand_vertical),
                (top, end, bottom, start),
                (column, row, column_span, row_span),
                (grow, shrink),
                (shown, hidden_at),
                (request_width, request_height),
            )| Item {
                horizontal,
                vertical,
                expand: Expand {
                    horizontal: expand_horizontal,
                    vertical: expand_vertical,
                },
                margin: Insets {
                    top,
                    end,
                    bottom,
                    start,
                },
                request: Size::new(request_width, request_height),
                shown: hidden_at.map_or_else(
                    || Adaptive::new(true),
                    |breakpoint| Adaptive::new(true).at(breakpoint, shown),
                ),
                cell: Cell {
                    column,
                    row,
                    column_span,
                    row_span,
                },
                grow,
                shrink,
            },
        )
}

fn leaf() -> impl Strategy<Value = Shape> {
    prop_oneof![
        (0..120_i32, 0..120_i32, 0..60_i32).prop_map(|(minimum, extra, height)| {
            Shape::Elastic(Elastic {
                width: atomos_layout::Extent::new(minimum, minimum + extra),
                height: atomos_layout::Extent::new(height / 2, height),
            })
        }),
        (
            proptest::collection::vec(1..60_i32, 1..6),
            1..8_i32,
            4..30_i32
        )
            .prop_map(|(widths, space, line)| Shape::Words(Words {
                widths,
                space,
                line
            })),
    ]
}

fn container() -> impl Strategy<Value = Container> {
    prop_oneof![
        (axis(), 0..10_i32, any::<bool>()).prop_map(|(axis, spacing, homogeneous)| {
            Container::Box(Linear {
                axis,
                spacing,
                homogeneous,
            })
        }),
        (axis(), 0..10_i32).prop_map(|(axis, spacing)| Container::Flex(Flex { axis, spacing })),
        (0..10_i32, 0..10_i32, any::<bool>(), any::<bool>()).prop_map(
            |(column_spacing, row_spacing, column_homogeneous, row_homogeneous)| {
                Container::Grid(Grid {
                    column_spacing,
                    row_spacing,
                    column_homogeneous,
                    row_homogeneous,
                })
            }
        ),
        (
            0..4_usize,
            proptest::option::of((any_breakpoint(), 0..4_usize)),
            any::<bool>()
        )
            .prop_map(|(visible, variant, homogeneous)| {
                let visible = variant.map_or_else(
                    || Adaptive::new(visible),
                    |(breakpoint, page)| Adaptive::new(visible).at(breakpoint, page),
                );
                Container::Stack(Stack {
                    visible,
                    homogeneous,
                })
            }),
        Just(Container::Overlay),
        (
            prop_oneof![Just(Axis::Horizontal), Just(Axis::Vertical)],
            0..400_i32,
            0..400_i32
        )
            .prop_map(|(axis, maximum, tightening_threshold)| {
                Container::Clamp(Clamp {
                    axis,
                    maximum,
                    tightening_threshold,
                })
            }),
        (
            (0..10_i32, 0..10_i32),
            (0..4_u16, 0..8_u16),
            any::<bool>(),
            (alignment(), alignment()),
        )
            .prop_map(
                |(
                    (item_spacing, line_spacing),
                    (minimum_per_line, maximum_per_line),
                    homogeneous,
                    (item_alignment, line_alignment),
                )| {
                    Container::Wrap(Wrap {
                        item_spacing,
                        line_spacing,
                        minimum_per_line,
                        maximum_per_line,
                        homogeneous,
                        item_alignment,
                        line_alignment,
                    })
                }
            ),
        Just(Container::Breakpoints),
    ]
}

fn shape() -> impl Strategy<Value = Shape> {
    leaf().prop_recursive(4, 40, 5, |inner| {
        (
            container(),
            proptest::collection::vec((item(), inner), 0..5),
        )
            .prop_map(|(container, children)| Shape::Container(container, children))
    })
}

fn direction() -> impl Strategy<Value = Direction> {
    prop_oneof![Just(Direction::LeftToRight), Just(Direction::RightToLeft)]
}

fn constraints() -> impl Strategy<Value = Constraints> {
    (
        0..900_i32,
        0..300_i32,
        0..600_i32,
        0..300_i32,
        any::<bool>(),
    )
        .prop_map(
            |(width, more_width, height, more_height, bounded)| Constraints {
                width: atomos_layout::Bounds::new(width, Some(width + more_width)),
                height: atomos_layout::Bounds::new(height, bounded.then_some(height + more_height)),
            },
        )
}

/// Whether `constraints` allow `size`: its width and its height each.
fn allowed(constraints: Constraints, size: Size) -> bool {
    constraints.width.allows(size.width) && constraints.height.allows(size.height)
}

/// Builds `shape` into `tree` with `item`, and returns its root and every
/// node made, the root last.
fn build(
    tree: &mut Tree,
    shape: &Shape,
    item: Item,
    nodes: &mut Vec<NodeId>,
    overlaid: &mut Vec<NodeId>,
) -> NodeId {
    let node = match shape {
        Shape::Elastic(elastic) => tree.leaf(*elastic, item),
        Shape::Words(words) => tree.leaf(words.clone(), item),
        Shape::Container(container, children) => {
            let children: Vec<NodeId> = children
                .iter()
                .map(|(item, child)| build(tree, child, item.clone(), nodes, overlaid))
                .collect();
            if *container == Container::Overlay {
                overlaid.extend(children.iter().skip(1));
            }
            tree.container(container.clone(), item, &children)
        }
    };
    nodes.push(node);
    node
}

/// A new tree of `shape`, its root and its nodes.
fn tree_of(shape: &Shape) -> (Tree, NodeId, Vec<NodeId>) {
    let (tree, root, nodes, _) = overlaid_tree_of(shape);
    (tree, root, nodes)
}

/// The same, with the children an overlay sets over its first: those GTK
/// lays out at their own size, which its measure does not count, so that
/// their parent never had their room.
fn overlaid_tree_of(shape: &Shape) -> (Tree, NodeId, Vec<NodeId>, Vec<NodeId>) {
    let mut tree = Tree::new();
    let mut nodes = Vec::new();
    let mut overlaid = Vec::new();
    let root = build(&mut tree, shape, Item::default(), &mut nodes, &mut overlaid);
    (tree, root, nodes, overlaid)
}

/// Every node's placement.
fn placements(tree: &Tree, nodes: &[NodeId]) -> Vec<Option<Placement>> {
    nodes.iter().map(|&node| tree.placement(node)).collect()
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    #[test]
    fn a_child_is_never_offered_more_room_than_its_parent_has(
        shape in shape(),
        given in constraints(),
        direction in prop_oneof![Just(Direction::LeftToRight), Just(Direction::RightToLeft)],
    ) {
        let (mut tree, root, nodes, overlaid) = overlaid_tree_of(&shape);
        let size = tree.layout(root, given, direction);
        prop_assert!(allowed(given, size));
        for &node in &nodes {
            let Some(placement) = tree.placement(node) else {
                continue;
            };
            let rectangle = placement.rectangle;
            prop_assert!(
                allowed(
                    placement.constraints,
                    Size::new(rectangle.width, rectangle.height)
                ),
                "{node:?}: {placement:?}"
            );
            // What a parent offers a child -- its constraints' greatest
            // width and height -- is within the parent's own size, where
            // the parent had the room its children need.
            let Some(above) = tree.parent(node).and_then(|parent| tree.placement(parent)) else {
                continue;
            };
            if above.squeezed || overlaid.contains(&node) {
                continue;
            }
            let offered = (
                placement.constraints.width.maximum(),
                placement.constraints.height.maximum(),
            );
            prop_assert!(
                offered.0.is_none_or(|width| width <= above.rectangle.width)
                    && offered.1.is_none_or(|height| height <= above.rectangle.height),
                "{node:?} offered {offered:?} in a parent of {:?}",
                above.rectangle
            );
        }
    }

    #[test]
    fn a_child_lies_in_its_parent_where_the_parent_had_room_for_its_children(
        shape in shape(),
        given in constraints(),
    ) {
        let (mut tree, root, nodes, overlaid) = overlaid_tree_of(&shape);
        tree.layout(root, given, Direction::LeftToRight);
        for &node in &nodes {
            let (Some(parent), Some(placement)) = (tree.parent(node), tree.placement(node)) else {
                continue;
            };
            let Some(above) = tree.placement(parent) else {
                continue;
            };
            if above.squeezed || overlaid.contains(&node) {
                continue;
            }
            let room = atomos_layout::Rectangle {
                x: 0,
                y: 0,
                ..above.rectangle
            };
            prop_assert!(
                room.contains(placement.rectangle),
                "{node:?} at {:?} outside its parent's {room:?}",
                placement.rectangle
            );
        }
    }

    #[test]
    fn a_layout_read_right_to_left_is_the_left_to_right_one_mirrored(
        shape in shape(),
        given in constraints(),
    ) {
        let (mut tree, root, nodes) = tree_of(&shape);
        tree.layout(root, given, Direction::LeftToRight);
        let left_to_right = placements(&tree, &nodes);
        tree.layout(root, given, Direction::RightToLeft);
        for (&node, before) in nodes.iter().zip(&left_to_right) {
            let after = tree.placement(node);
            let (Some(before), Some(after)) = (before, after) else {
                prop_assert_eq!(before.is_some(), after.is_some());
                continue;
            };
            let parent_width = tree
                .parent(node)
                .and_then(|parent| tree.placement(parent))
                .map_or(before.rectangle.width, |parent| parent.rectangle.width);
            prop_assert_eq!(after.rectangle, before.rectangle.mirrored(parent_width));
            prop_assert_eq!(after.rectangle.mirrored(parent_width), before.rectangle);
            prop_assert_eq!(after.baseline, before.baseline);
            prop_assert_eq!(after.squeezed, before.squeezed);
        }
    }

    #[test]
    fn a_layout_is_a_function_of_its_inputs_alone(
        shape in shape(),
        given in constraints(),
        direction in prop_oneof![Just(Direction::LeftToRight), Just(Direction::RightToLeft)],
    ) {
        let (mut first, first_root, first_nodes) = tree_of(&shape);
        let (mut second, second_root, second_nodes) = tree_of(&shape);
        let first_size = first.layout(first_root, given, direction);
        let second_size = second.layout(second_root, given, direction);
        prop_assert_eq!(first_size, second_size);
        prop_assert_eq!(placements(&first, &first_nodes), placements(&second, &second_nodes));
        prop_assert_eq!(first.width(first_root), second.width(second_root));
    }

    #[test]
    fn a_layout_kept_from_earlier_passes_is_the_one_a_fresh_tree_makes(
        shape in shape(),
        earlier in proptest::collection::vec((constraints(), direction()), 1..4),
        last in constraints(),
        last_direction in direction(),
        changed in any::<proptest::sample::Index>(),
        change in 0..3_u8,
    ) {
        let (mut kept, root, nodes) = tree_of(&shape);
        for &(given, direction) in &earlier {
            kept.layout(root, given, direction);
        }
        // A change to one node between passes, made in the fresh tree too:
        // its item, its own direction, or its children's order.
        let (mut fresh, fresh_root, fresh_nodes) = tree_of(&shape);
        let index = changed.index(nodes.len());
        for (tree, node) in [(&mut kept, nodes[index]), (&mut fresh, fresh_nodes[index])] {
            match change {
                0 => tree.set_item(
                    node,
                    Item {
                        margin: Insets {
                            top: 3,
                            end: 3,
                            bottom: 3,
                            start: 3,
                        },
                        ..Item::default()
                    },
                ),
                1 => tree.set_direction(node, Some(Direction::RightToLeft)),
                _ => {
                    let reversed: Vec<NodeId> = tree.children(node).iter().rev().copied().collect();
                    tree.set_children(node, &reversed);
                }
            }
        }
        kept.layout(root, last, last_direction);
        fresh.layout(fresh_root, last, last_direction);
        prop_assert_eq!(placements(&kept, &nodes), placements(&fresh, &fresh_nodes));
    }

    #[test]
    fn a_pass_lays_each_node_out_once_and_a_pass_on_the_same_terms_keeps_them_all(
        shape in shape(),
        given in constraints(),
    ) {
        let (mut tree, root, nodes) = tree_of(&shape);
        tree.layout(root, given, Direction::LeftToRight);
        let placed = nodes.iter().filter(|&&node| tree.placement(node).is_some()).count();
        let first = tree.statistics();
        prop_assert_eq!(first.laid, placed);
        prop_assert_eq!(first.kept, 0);
        tree.layout(root, given, Direction::LeftToRight);
        let second = tree.statistics();
        prop_assert_eq!((second.laid, second.kept), (0, 1));
    }
}
