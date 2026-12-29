// SPDX-License-Identifier: Apache-2.0

//! Follows `dagre`: `src/layout/coordinate_system.rs`; changed by atomos: onto
//! the typed working graph, the direction read from its typed label in place of
//! `graph_label::<GraphLabel>()`, and names in words.
//!
//! The direction of the ranks. The layout places every graph from top to
//! bottom; for ranks from left to right, from right to left or from bottom
//! to top it turns the graph before it places it and turns the result
//! back: [`adjust`] swaps each node's and each edge label's width and
//! height for the directions across, and [`undo`] mirrors the vertical
//! coordinates for the directions that run backwards and swaps the axes
//! back for the directions across.

use super::labels::{LayoutGraph, RankDir};

/// Turns `g` so that the layout can place it from top to bottom: for ranks
/// across, every node's and every edge label's width and height swapped.
pub(crate) fn adjust(g: &mut LayoutGraph) {
    let direction = g.graph_label().rankdir;
    if matches!(direction, RankDir::LR | RankDir::RL) {
        swap_width_height_nodes(g);
        swap_width_height_edges(g);
    }
}

/// Turns the placed `g` back into its own direction: from bottom to top
/// and from right to left the vertical coordinates mirrored, and across
/// the sizes and the axes swapped back.
pub(crate) fn undo(g: &mut LayoutGraph) {
    let direction = g.graph_label().rankdir;
    if matches!(direction, RankDir::BT | RankDir::RL) {
        negate_y_nodes(g);
        negate_y_edges(g);
    }
    if matches!(direction, RankDir::LR | RankDir::RL) {
        swap_width_height_nodes(g);
        swap_width_height_edges(g);
        swap_xy_nodes(g);
        swap_xy_edges(g);
    }
}

/// Every node's width and height swapped.
fn swap_width_height_nodes(g: &mut LayoutGraph) {
    for v in g.nodes() {
        if let Some(node) = g.node_mut(&v) {
            std::mem::swap(&mut node.width, &mut node.height);
        }
    }
}

/// Every edge label's width and height swapped.
fn swap_width_height_edges(g: &mut LayoutGraph) {
    for edge in g.edges() {
        if let Some(label) = g.edge_mut(&edge.v, &edge.w, edge.name.as_deref()) {
            std::mem::swap(&mut label.width, &mut label.height);
        }
    }
}

/// Every node's vertical coordinate mirrored.
fn negate_y_nodes(g: &mut LayoutGraph) {
    for v in g.nodes() {
        if let Some(node) = g.node_mut(&v)
            && let Some(y) = &mut node.y
        {
            *y = -*y;
        }
    }
}

/// Every edge label's and every edge point's vertical coordinate mirrored.
fn negate_y_edges(g: &mut LayoutGraph) {
    for edge in g.edges() {
        if let Some(label) = g.edge_mut(&edge.v, &edge.w, edge.name.as_deref()) {
            if let Some(y) = &mut label.y {
                *y = -*y;
            }
            for point in &mut label.points {
                point.y = -point.y;
            }
        }
    }
}

/// Every node's coordinates swapped.
fn swap_xy_nodes(g: &mut LayoutGraph) {
    for v in g.nodes() {
        if let Some(node) = g.node_mut(&v) {
            std::mem::swap(&mut node.x, &mut node.y);
        }
    }
}

/// Every edge label's and every edge point's coordinates swapped.
fn swap_xy_edges(g: &mut LayoutGraph) {
    for edge in g.edges() {
        if let Some(label) = g.edge_mut(&edge.v, &edge.w, edge.name.as_deref()) {
            std::mem::swap(&mut label.x, &mut label.y);
            for point in &mut label.points {
                std::mem::swap(&mut point.x, &mut point.y);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::layered::labels::{EdgeLabel, GraphLabel, LayoutGraph, NodeLabel, Point, RankDir};

    /// A graph ranked in `direction` of node `a`, 100 wide and 200 high at
    /// (20, 40), and an edge from `a` to `b` whose label is 30 wide and 10
    /// high at (5, 6) and whose points are (1, 2) and (3, 4); beside them a
    /// node `b` and an edge from `b` to `a` with labels but no places, and a
    /// node `c` and an edge from `c` to `a` with no labels at all.
    fn turned(direction: RankDir) -> LayoutGraph {
        let mut g = LayoutGraph::new();
        g.set_graph_label(GraphLabel {
            rankdir: direction,
            ..GraphLabel::default()
        });
        let node = NodeLabel {
            width: 100.0,
            height: 200.0,
            x: Some(20.0),
            y: Some(40.0),
            ..NodeLabel::default()
        };
        g.set_node("a", Some(node));
        g.set_node("b", Some(NodeLabel::default()));
        let label = EdgeLabel {
            width: 30.0,
            height: 10.0,
            x: Some(5.0),
            y: Some(6.0),
            points: vec![Point::new(1.0, 2.0), Point::new(3.0, 4.0)],
            ..EdgeLabel::default()
        };
        g.set_edge("a", "b", Some(label), None);
        g.set_edge("b", "a", Some(EdgeLabel::default()), None);
        g.set_edge("c", "a", None, None);
        g
    }

    /// Node `a`'s width, height and coordinates.
    fn node_a(g: &LayoutGraph) -> (f64, f64, Option<f64>, Option<f64>) {
        let node = g.node("a").cloned().unwrap_or_default();
        (node.width, node.height, node.x, node.y)
    }

    /// The edge's width, height, coordinates and points.
    fn edge_ab(g: &LayoutGraph) -> (f64, f64, Option<f64>, Option<f64>, Vec<Point>) {
        let label = g.edge("a", "b", None).cloned().unwrap_or_default();
        (label.width, label.height, label.x, label.y, label.points)
    }

    mod adjusting {
        use super::{edge_ab, node_a, turned};
        use crate::layered::coordinate_system::adjust;
        use crate::layered::labels::RankDir;

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn adjusting_top_to_bottom_changes_nothing() {
            let mut g = turned(RankDir::TB);
            adjust(&mut g);
            assert_eq!(node_a(&g), (100.0, 200.0, Some(20.0), Some(40.0)));
            assert_eq!(edge_ab(&g).0, 30.0);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn adjusting_bottom_to_top_changes_nothing() {
            let mut g = turned(RankDir::BT);
            adjust(&mut g);
            assert_eq!(node_a(&g), (100.0, 200.0, Some(20.0), Some(40.0)));
            assert_eq!(edge_ab(&g).0, 30.0);
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn adjusting_left_to_right_swaps_widths_and_heights() {
            let mut g = turned(RankDir::LR);
            adjust(&mut g);
            assert_eq!(node_a(&g), (200.0, 100.0, Some(20.0), Some(40.0)));
            assert_eq!((edge_ab(&g).0, edge_ab(&g).1), (10.0, 30.0));
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn adjusting_right_to_left_swaps_widths_and_heights() {
            let mut g = turned(RankDir::RL);
            adjust(&mut g);
            assert_eq!(node_a(&g), (200.0, 100.0, Some(20.0), Some(40.0)));
            assert_eq!((edge_ab(&g).0, edge_ab(&g).1), (10.0, 30.0));
        }
    }

    mod undoing {
        use super::{edge_ab, node_a, turned};
        use crate::layered::coordinate_system::{adjust, undo};
        use crate::layered::labels::{Point, RankDir};

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn undoing_top_to_bottom_changes_nothing() {
            let mut g = turned(RankDir::TB);
            undo(&mut g);
            assert_eq!(node_a(&g), (100.0, 200.0, Some(20.0), Some(40.0)));
            assert_eq!(
                edge_ab(&g),
                (
                    30.0,
                    10.0,
                    Some(5.0),
                    Some(6.0),
                    vec![Point::new(1.0, 2.0), Point::new(3.0, 4.0)]
                )
            );
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn undoing_bottom_to_top_mirrors_the_vertical_coordinates() {
            let mut g = turned(RankDir::BT);
            undo(&mut g);
            assert_eq!(node_a(&g), (100.0, 200.0, Some(20.0), Some(-40.0)));
            assert_eq!(
                edge_ab(&g),
                (
                    30.0,
                    10.0,
                    Some(5.0),
                    Some(-6.0),
                    vec![Point::new(1.0, -2.0), Point::new(3.0, -4.0)]
                )
            );
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn undoing_left_to_right_swaps_sizes_and_axes() {
            let mut g = turned(RankDir::LR);
            undo(&mut g);
            assert_eq!(node_a(&g), (200.0, 100.0, Some(40.0), Some(20.0)));
            assert_eq!(
                edge_ab(&g),
                (
                    10.0,
                    30.0,
                    Some(6.0),
                    Some(5.0),
                    vec![Point::new(2.0, 1.0), Point::new(4.0, 3.0)]
                )
            );
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: partition. Oracle: reference.
        #[test]
        fn undoing_right_to_left_mirrors_then_swaps() {
            let mut g = turned(RankDir::RL);
            undo(&mut g);
            assert_eq!(node_a(&g), (200.0, 100.0, Some(-40.0), Some(20.0)));
            assert_eq!(
                edge_ab(&g),
                (
                    10.0,
                    30.0,
                    Some(-6.0),
                    Some(5.0),
                    vec![Point::new(-2.0, 1.0), Point::new(-4.0, 3.0)]
                )
            );
        }

        /// Verifies: REQ-DIAGRAM-41. Technique: boundary. Oracle: specification.
        #[test]
        fn what_has_no_place_keeps_none_in_every_direction() {
            for direction in [RankDir::TB, RankDir::BT, RankDir::LR, RankDir::RL] {
                let mut g = turned(direction);
                adjust(&mut g);
                undo(&mut g);
                let b = g.node("b").cloned().unwrap_or_default();
                let back = g.edge("b", "a", None).cloned().unwrap_or_default();
                assert_eq!((b.x, b.y, back.x, back.y), (None, None, None, None));
                assert_eq!(back.points, Vec::<Point>::new());
                assert!(g.node("c").is_none() && g.edge("c", "a", None).is_none());
            }
        }
    }
}
