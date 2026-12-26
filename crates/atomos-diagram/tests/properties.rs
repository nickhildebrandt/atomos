// SPDX-License-Identifier: Apache-2.0

//! The check over generated drawings: a drawing laid out on a grid of
//! cells, every node in a cell of its own and every edge between
//! neighbours, passes; moving one element onto another makes the rule of
//! that pair fire, naming the two (metamorphic) -- a node onto a node, a
//! label onto a node or onto a node's title, a line through a node or
//! through a cluster's heading, a node into a cluster it is no member of;
//! and any drawing at all is judged without a panic, every finding naming
//! what the drawing holds.

mod common;

use atomos_diagram::check::{Finding, Rule, Subject};
use atomos_diagram::drawing::{Drawing, Line, Node};
use atomos_diagram::geometry::Length;
use atomos_diagram::text::Role;
use proptest::prelude::{Just, Strategy, prop_assert, prop_assert_eq};
use proptest::sample::subsequence;

use common::{cluster, drawing, edge, id, node, text};

/// The grid's columns and rows, and a cell's width and height in pixels.
const COLUMNS: usize = 5;
const ROWS: usize = 4;
const CELL: (i32, i32) = (200, 100);

/// A cell's top left corner, in pixels.
fn corner(cell: usize) -> (i32, i32) {
    let column = i32::try_from(cell % COLUMNS).unwrap_or(0);
    let row = i32::try_from(cell / COLUMNS).unwrap_or(0);
    (column * CELL.0, row * CELL.1)
}

/// Nodes in distinct cells, each with a title, and an empty cell for a
/// label where one is left.
fn grid() -> impl Strategy<Value = Vec<(usize, String)>> {
    subsequence((0..COLUMNS * ROWS).collect::<Vec<_>>(), 2..12).prop_flat_map(|cells| {
        let count = cells.len();
        (
            Just(cells),
            proptest::collection::vec("[a-z0-9]{1,6}( [a-z0-9]{1,5})?", count),
        )
            .prop_map(|(cells, titles)| cells.into_iter().zip(titles).collect())
    })
}

/// The drawing of `cells`: a node in each, and an edge from each node to
/// the node of the cell to its right, where there is one.
fn laid_out(cells: &[(usize, String)]) -> Drawing {
    let mut figure = drawing("grid");
    let mut nodes: Vec<Node> = Vec::new();
    for (cell, title) in cells {
        let (x, y) = corner(*cell);
        nodes.push(node(&format!("n{cell}"), title, x, y));
    }
    for (index, (cell, _)) in cells.iter().enumerate() {
        let right = cells
            .iter()
            .position(|(other, _)| *other == cell + 1 && cell % COLUMNS != COLUMNS - 1);
        if let Some(right) = right {
            let (x, y) = corner(*cell);
            // The node's right edge, up to the next whole pixel.
            let start = (nodes[index].rectangle.right().in_steps() + 9) / 10;
            figure
                .add_line(edge(
                    &format!("e{cell}"),
                    &format!("n{cell}"),
                    &format!("n{}", cells[right].0),
                    &[(start, y + 10), (x + CELL.0, y + 10)],
                ))
                .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
        }
    }
    for node in nodes {
        figure
            .add_node(node)
            .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    }
    figure
}

/// `node` moved so that its box's corner lies 2 pixels right of and below
/// `target`'s.
fn onto(node: &Node, target: &Node) -> Node {
    let dx = target.rectangle.left() - node.rectangle.left() + Length::whole(2);
    let dy = target.rectangle.top() - node.rectangle.top() + Length::whole(2);
    Node {
        rectangle: node.rectangle.moved(dx, dy),
        texts: node.texts.iter().map(|line| line.moved(dx, dy)).collect(),
        ..node.clone()
    }
}

/// The cells no node of `cells` takes.
fn free(cells: &[(usize, String)]) -> Vec<usize> {
    (0..COLUMNS * ROWS)
        .filter(|cell| cells.iter().all(|(taken, _)| taken != cell))
        .collect()
}

/// `drawing` with `line` added.
fn with_line(drawing: &Drawing, line: &Line) -> Drawing {
    let mut figure = drawing.clone();
    figure
        .add_line(line.clone())
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    figure
}

/// The check's findings of `drawing`; none where it passes.
fn findings_of(drawing: Drawing) -> Vec<Finding> {
    drawing
        .check()
        .map_or_else(|refusal| refusal.findings, |_| Vec::new())
}

/// `drawing` with its node `moved` in its place.
fn with_node(drawing: &Drawing, moved: &Node) -> Drawing {
    let mut figure = drawing_like(drawing);
    for cluster in drawing.clusters() {
        figure
            .add_cluster(cluster.clone())
            .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    }
    for node in drawing.nodes() {
        let node = if node.id == moved.id {
            moved.clone()
        } else {
            node.clone()
        };
        figure
            .add_node(node)
            .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    }
    for line in drawing.lines() {
        figure
            .add_line(line.clone())
            .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    }
    figure
}

fn drawing_like(drawing: &Drawing) -> Drawing {
    Drawing::new(
        drawing.figure().clone(),
        drawing.caption().clone(),
        drawing.bound(),
    )
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-DIAGRAM-21, REQ-DIAGRAM-25. Technique: property, metamorphic. Oracle: relation.
    #[test]
    fn a_node_moved_onto_another_makes_their_rule_fire_naming_both(
        cells in grid(),
        (first, second) in (0..12_usize, 0..12_usize),
    ) {
        let figure = laid_out(&cells);
        prop_assert!(figure.clone().check().is_ok(), "{:?}", figure.clone().check().err());
        let count = figure.nodes().len();
        let (first, second) = (first % count, second % count);
        proptest::prop_assume!(first != second);
        let nodes = figure.nodes();
        let moved = with_node(&figure, &onto(&nodes[first], &nodes[second]));
        let findings = moved.check().map_or_else(|refusal| refusal.findings, |_| Vec::new());
        let (one, two) = (first.min(second), first.max(second));
        let expected = Finding {
            rule: Rule::NodeOverNode,
            subjects: vec![
                Subject::Element(nodes[one].id.clone()),
                Subject::Element(nodes[two].id.clone()),
            ],
        };
        prop_assert!(findings.contains(&expected), "{findings:?}");
    }

    /// Verifies: REQ-DIAGRAM-22. Technique: property, metamorphic. Oracle: relation.
    #[test]
    fn a_label_moved_onto_a_node_makes_its_rule_fire_naming_both(
        cells in grid(),
        target in 0..12_usize,
        content in "[a-z]{1,6}( [a-z]{1,4})?",
    ) {
        let figure = laid_out(&cells);
        let free = (0..COLUMNS * ROWS).find(|cell| cells.iter().all(|(taken, _)| taken != cell));
        let Some(free) = free else {
            return Ok(());
        };
        let (x, y) = corner(free);
        let mut marker = edge("marker", "", "", &[(x + 5, y + 5), (x + 5, y + 60)]);
        marker.labels.push(text(&content, Role::Label, x + 20, y + 10));
        let mut placed = figure.clone();
        placed.add_line(marker.clone()).unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
        prop_assert!(placed.check().is_ok());
        let node = &figure.nodes()[target % figure.nodes().len()];
        let label = &marker.labels[0];
        let dx = node.rectangle.left() - label.line_box().left() + Length::whole(1);
        let dy = node.rectangle.top() - label.line_box().top() + Length::whole(1);
        marker.labels = vec![label.moved(dx, dy)];
        let mut moved = figure.clone();
        moved.add_line(marker).unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
        let findings = moved.check().map_or_else(|refusal| refusal.findings, |_| Vec::new());
        let expected = Finding {
            rule: Rule::TextOverNode,
            subjects: vec![
                Subject::Text { owner: id("marker"), content: content.clone() },
                Subject::Element(node.id.clone()),
            ],
        };
        prop_assert!(findings.contains(&expected), "{findings:?}");
    }

    /// Verifies: REQ-DIAGRAM-22. Technique: property, metamorphic. Oracle: relation.
    #[test]
    fn a_label_moved_onto_a_node_s_title_makes_their_rule_fire_naming_both(
        cells in grid(),
        target in 0..12_usize,
        content in "[a-z]{1,6}( [a-z]{1,4})?",
    ) {
        let figure = laid_out(&cells);
        let Some(&cell) = free(&cells).first() else {
            return Ok(());
        };
        let (x, y) = corner(cell);
        let mut marker = edge("marker", "", "", &[(x + 5, y + 5), (x + 5, y + 60)]);
        marker.labels.push(text(&content, Role::Label, x + 20, y + 10));
        prop_assert!(with_line(&figure, &marker).check().is_ok());
        let node = &figure.nodes()[target % figure.nodes().len()];
        let (title, label) = (&node.texts[0], &marker.labels[0]);
        let dx = title.line_box().left() - label.line_box().left() + Length::whole(1);
        let dy = title.line_box().top() - label.line_box().top() + Length::whole(1);
        marker.labels = vec![label.moved(dx, dy)];
        let found = findings_of(with_line(&figure, &marker));
        let ours = Subject::Text { owner: id("marker"), content: content.clone() };
        let theirs = Subject::Text { owner: node.id.clone(), content: title.content().to_owned() };
        let either = [
            Finding { rule: Rule::TextOverText, subjects: vec![ours.clone(), theirs.clone()] },
            Finding { rule: Rule::TextOverText, subjects: vec![theirs, ours] },
        ];
        prop_assert!(either.iter().any(|finding| found.contains(finding)), "{found:?}");
    }

    /// Verifies: REQ-DIAGRAM-23. Technique: property, metamorphic. Oracle: relation.
    #[test]
    fn a_line_moved_through_a_node_makes_its_rule_fire_naming_both(
        cells in grid(),
        target in 0..12_usize,
    ) {
        let figure = laid_out(&cells);
        let Some(&cell) = free(&cells).first() else {
            return Ok(());
        };
        let (x, y) = corner(cell);
        let probe = edge("probe", "", "", &[(x + 150, y + 30), (x + 150, y + 90)]);
        prop_assert!(with_line(&figure, &probe).check().is_ok());
        let node = &figure.nodes()[target % figure.nodes().len()];
        // Down through the node's box, 5 pixels inside its left side.
        let (left, top) = (node.rectangle.left().in_steps() / 10, node.rectangle.top().in_steps() / 10);
        let through = edge("probe", "", "", &[(left + 5, top - 8), (left + 5, top + 60)]);
        let found = findings_of(with_line(&figure, &through));
        let expected = Finding {
            rule: Rule::LineThroughNode,
            subjects: vec![Subject::Element(id("probe")), Subject::Element(node.id.clone())],
        };
        prop_assert!(found.contains(&expected), "{found:?}");
    }

    /// Verifies: REQ-DIAGRAM-23, REQ-DIAGRAM-25. Technique: property, metamorphic. Oracle: relation.
    #[test]
    fn a_line_through_a_heading_or_a_node_moved_into_a_cluster_makes_its_rule_fire(
        cells in grid(),
        target in 0..12_usize,
    ) {
        let figure = laid_out(&cells);
        let (Some(&home), Some(&away)) = (free(&cells).first(), free(&cells).get(1)) else {
            return Ok(());
        };
        let (x, y) = corner(home);
        let zone = cluster("zone", "Zone", (x + 10, y + 10, 170, 80), &[]);
        let mut zoned = figure.clone();
        zoned
            .add_cluster(zone.clone())
            .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
        let (far_x, far_y) = corner(away);
        let probe = edge("probe", "", "", &[(far_x + 150, far_y + 30), (far_x + 150, far_y + 90)]);
        prop_assert!(with_line(&zoned, &probe).check().is_ok());
        // The probe moved down through the heading's middle.
        let heading = zone.heading.line_box();
        let across = (heading.left().in_steps() + heading.right().in_steps()) / 20;
        let through = edge("probe", "", "", &[(across, y + 2), (across, y + 40)]);
        let found = findings_of(with_line(&zoned, &through));
        let expected = Finding {
            rule: Rule::LineThroughHeading,
            subjects: vec![
                Subject::Element(id("probe")),
                Subject::Text { owner: id("zone"), content: "Zone".to_owned() },
            ],
        };
        prop_assert!(found.contains(&expected), "{found:?}");
        // A node moved into the cluster, which does not list it.
        let node = &figure.nodes()[target % figure.nodes().len()];
        let dx = Length::whole(x + 40) - node.rectangle.left();
        let dy = Length::whole(y + 50) - node.rectangle.top();
        let inside = Node {
            rectangle: node.rectangle.moved(dx, dy),
            texts: node.texts.iter().map(|line| line.moved(dx, dy)).collect(),
            ..node.clone()
        };
        let found = findings_of(with_node(&zoned, &inside));
        let expected = Finding {
            rule: Rule::StrangerInCluster,
            subjects: vec![Subject::Element(node.id.clone()), Subject::Element(id("zone"))],
        };
        prop_assert!(found.contains(&expected), "{found:?}");
    }

    /// Verifies: REQ-DIAGRAM-21. Technique: property. Oracle: invariant.
    #[test]
    fn any_drawing_is_judged_the_same_twice_and_every_finding_names_what_it_holds(
        placed in proptest::collection::vec((0..600_i32, 0..400_i32, "[a-z]{1,8}"), 0..14),
        lines in proptest::collection::vec(proptest::collection::vec((0..600_i32, 0..400_i32), 1..5), 0..8),
    ) {
        let mut figure = drawing("random");
        for (index, (x, y, title)) in placed.iter().enumerate() {
            figure.add_node(node(&format!("n{index}"), title, *x, *y)).unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
        }
        for (index, corners) in lines.iter().enumerate() {
            let to = if placed.is_empty() { String::new() } else { format!("n{}", index % placed.len()) };
            figure.add_line(edge(&format!("l{index}"), "", &to, corners)).unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
        }
        let once = figure.clone().check();
        let twice = figure.clone().check();
        prop_assert_eq!(&once, &twice);
        if let Err(refusal) = once {
            prop_assert!(!refusal.findings.is_empty());
            for finding in &refusal.findings {
                for subject in &finding.subjects {
                    match subject {
                        Subject::Element(element) | Subject::Text { owner: element, .. } => {
                            prop_assert!(figure.has(element) || element == figure.figure(), "{subject}");
                        }
                        Subject::Missing(missing) => prop_assert!(false, "no line names {missing}"),
                    }
                }
            }
        }
    }
}
