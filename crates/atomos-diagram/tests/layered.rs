// SPDX-License-Identifier: Apache-2.0

//! The layered layout through atomos's interface: the office's zones and
//! conduits laid out pass the geometric check, held to their approved
//! drawing, whichever way their ranks run; every generated zone graph --
//! cycles, edges both ways and twice between the same two zones, labels
//! among them -- keeps every rule but that two edges may run together
//! between two ranks; the same figure is laid out the same way every time,
//! and renaming its nodes in the same order moves nothing (metamorphic);
//! an edge turned round to break a cycle is drawn in its own direction;
//! and a figure that names no node, gives an id twice or a label no face
//! can draw is refused with what is wrong.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use atomos_diagram::check::{Rule, Subject};
use atomos_diagram::drawing::{Block, Drawing, ElementId, Head, Line, Meaning};
use atomos_diagram::geometry::{Length, Point, Rectangle};
use atomos_diagram::layered::{self, Direction, EDGE_SEPARATION, Edge, Error, Figure, Label, Node};
use atomos_diagram::svg::write;
use atomos_diagram::text::Setting;
use atomos_testkit::golden;
use proptest::prelude::{Just, Strategy, prop_assert, prop_assert_eq, prop_oneof};

use common::{BOUND, id};

/// A zone's node: its name in code and its detail in prose.
fn zone(name: &str, detail: &str) -> Node {
    let block = Block::new((name, Setting::Code), &[(detail, Setting::Prose)])
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    Node::new(id(name), block)
}

/// The conduit `name` from `from` to `to`, labelled with its ports.
fn conduit(name: &str, from: &str, to: &str, ports: &str) -> Edge {
    let mut edge = Edge::new(id(name), id(from), id(to));
    edge.label = Some(Label {
        content: ports.to_owned(),
        setting: Setting::Code,
    });
    edge
}

/// A bound no figure of these tests reaches: holding a figure to the
/// column's width, its ranks running across it too, is part 4 of roadmap
/// M14.52.
const UNBOUNDED: i32 = 100_000;

/// The drawing of `nodes` and `edges` as the figure `figure`, held to
/// `bound`, its ranks running `direction`.
fn laid_out_within(
    figure: &str,
    bound: i32,
    direction: Direction,
    nodes: &[Node],
    edges: &[Edge],
) -> Result<Drawing, Error> {
    let mut figure = Figure::new(
        id(figure),
        id(&format!("{figure}-caption")),
        Length::whole(bound),
    );
    figure.direction = direction;
    layered::lay_out(&figure, nodes, edges)
}

/// The drawing of `nodes` and `edges` as the figure `figure`, its ranks
/// running `direction`, its width unbounded.
fn laid_out_towards(
    figure: &str,
    direction: Direction,
    nodes: &[Node],
    edges: &[Edge],
) -> Result<Drawing, Error> {
    laid_out_within(figure, UNBOUNDED, direction, nodes, edges)
}

/// The drawing of `nodes` and `edges` as the figure `figure`, held to the
/// column, its ranks running down.
fn column_drawing(figure: &str, nodes: &[Node], edges: &[Edge]) -> Result<Drawing, Error> {
    laid_out_within(figure, BOUND, Direction::Down, nodes, edges)
}

/// Every way a figure's ranks can run.
const DIRECTIONS: [Direction; 4] = [
    Direction::Down,
    Direction::Right,
    Direction::Up,
    Direction::Left,
];

/// One of the ways a figure's ranks can run.
fn directions() -> impl Strategy<Value = Direction> {
    prop_oneof![
        Just(Direction::Down),
        Just(Direction::Right),
        Just(Direction::Up),
        Just(Direction::Left),
    ]
}

/// The written SVG of `nodes` and `edges`, which the check must pass.
fn column_svg(figure: &str, nodes: &[Node], edges: &[Edge]) -> String {
    let drawing = column_drawing(figure, nodes, edges)
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    let checked = drawing
        .check()
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    write(&checked)
}

/// The office's zones and conduits, the release document's figure G4 for
/// the example project of thirty machines: its six internal networks, the
/// Internet and the router, and the eleven routes between them.
fn office_zones() -> (Vec<Node>, Vec<Edge>) {
    let mut internet = zone("internet", "Internet");
    internet.meanings.insert(Meaning::External);
    let mut s3 = zone("s3", "S3 storage (Object Lock)");
    s3.meanings.insert(Meaning::External);
    let nodes = vec![
        internet,
        zone("gw01", "Router (active)"),
        zone("guests", "VLAN 30, 10.10.30.0/24"),
        zone("management", "VLAN 99, 10.10.99.0/24"),
        zone("printers", "VLAN 40, 10.10.40.0/24"),
        s3,
        zone("servers", "VLAN 20, 10.10.20.0/24"),
        zone("staff", "VLAN 10, 10.10.10.0/24"),
        zone("staff-potsdam", "VLAN 10, 10.20.10.0/24"),
    ];
    let edges = vec![
        conduit(
            "guests-internet",
            "guests",
            "internet",
            "80/tcp, 443/tcp, 53/udp",
        ),
        conduit("internet-gw01", "internet", "gw01", "51820/udp"),
        conduit(
            "management-servers",
            "management",
            "servers",
            "22/tcp, 443/tcp",
        ),
        conduit("management-staff", "management", "staff", "22/tcp"),
        conduit(
            "management-staff-potsdam",
            "management",
            "staff-potsdam",
            "22/tcp",
        ),
        conduit("servers-internet", "servers", "internet", "443/tcp"),
        conduit("staff-internet", "staff", "internet", "any"),
        conduit("staff-printers", "staff", "printers", "631/tcp, 9100/tcp"),
        conduit("staff-potsdam-internet", "staff-potsdam", "internet", "any"),
        conduit(
            "staff-potsdam-servers",
            "staff-potsdam",
            "servers",
            "445/tcp, 443/tcp",
        ),
        conduit("staff-servers", "staff", "servers", "445/tcp, 443/tcp"),
    ];
    (nodes, edges)
}

/// Verifies: REQ-DIAGRAM-44. Technique: scenario. Oracle: approved.
#[test]
fn the_office_zones_and_conduits_are_their_approved_drawing() {
    let (nodes, edges) = office_zones();
    golden::held(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden/svg/office-zones.svg"),
        column_svg("zones", &nodes, &edges),
    );
}

/// Verifies: REQ-DIAGRAM-44. Technique: partition. Oracle: specification.
#[test]
fn the_office_passes_the_check_whichever_way_its_ranks_run() {
    let (nodes, edges) = office_zones();
    for direction in DIRECTIONS {
        let drawing = laid_out_towards("zones", direction, &nodes, &edges)
            .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
        let checked = drawing.check();
        assert!(
            checked.is_ok(),
            "{direction:?}: {}",
            checked
                .err()
                .map_or_else(String::new, |refusal| atomos_error::said(&refusal))
        );
    }
}

/// Verifies: REQ-DIAGRAM-44. Technique: partition. Oracle: specification.
#[test]
fn the_first_zone_comes_first_whichever_way_the_ranks_run() {
    let nodes = [zone("staff", "VLAN 10"), zone("servers", "VLAN 20")];
    let edges = [conduit("staff-servers", "staff", "servers", "445/tcp")];
    for direction in DIRECTIONS {
        let drawing = laid_out_towards("ranks", direction, &nodes, &edges)
            .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
        let (staff, servers) = (drawing.nodes()[0].rectangle, drawing.nodes()[1].rectangle);
        let first = match direction {
            Direction::Down => staff.bottom() < servers.top(),
            Direction::Right => staff.right() < servers.left(),
            Direction::Up => staff.top() > servers.bottom(),
            Direction::Left => staff.left() > servers.right(),
        };
        assert!(
            first,
            "{direction:?}: staff at {staff:?}, servers at {servers:?}"
        );
    }
}

/// `nodes` and `edges` with each node renamed by its place among `nodes`
/// -- `node-99` the first, `node-98` the next -- so that the new names sort
/// the other way round from the figure's order and from the old names.
fn renamed_backwards(nodes: &[Node], edges: &[Edge]) -> (Vec<Node>, Vec<Edge>) {
    let names: BTreeMap<ElementId, ElementId> = nodes
        .iter()
        .enumerate()
        .map(|(place, node)| (node.id.clone(), id(&format!("node-{:02}", 99 - place))))
        .collect();
    let name = |old: &ElementId| names.get(old).cloned().unwrap_or_else(|| old.clone());
    let moved = nodes
        .iter()
        .map(|node| Node {
            id: name(&node.id),
            ..node.clone()
        })
        .collect();
    let rerouted = edges
        .iter()
        .map(|edge| Edge {
            from: name(&edge.from),
            to: name(&edge.to),
            ..edge.clone()
        })
        .collect();
    (moved, rerouted)
}

/// Verifies: REQ-DIAGRAM-43. Technique: metamorphic. Oracle: specification.
#[test]
fn renaming_the_zones_in_the_same_order_moves_nothing() {
    let (nodes, edges) = office_zones();
    let (moved, rerouted) = renamed_backwards(&nodes, &edges);
    let first = column_drawing("zones", &nodes, &edges)
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    let second = column_drawing("zones", &moved, &rerouted)
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    let boxes = |drawing: &Drawing| -> Vec<Rectangle> {
        drawing.nodes().iter().map(|node| node.rectangle).collect()
    };
    let corners = |drawing: &Drawing| -> Vec<Vec<Point>> {
        drawing
            .lines()
            .iter()
            .map(|line| line.corners.clone())
            .collect()
    };
    assert_eq!(boxes(&first), boxes(&second));
    assert_eq!(corners(&first), corners(&second));
}

/// Verifies: REQ-DIAGRAM-43. Technique: scenario. Oracle: specification.
#[test]
fn the_same_figure_is_laid_out_to_the_same_bytes_every_time() {
    let (nodes, edges) = office_zones();
    let first = column_svg("zones", &nodes, &edges);
    for _ in 0..3 {
        assert_eq!(column_svg("zones", &nodes, &edges), first);
    }
}

/// Verifies: REQ-DIAGRAM-42. Technique: scenario. Oracle: specification.
#[test]
fn an_edge_turned_round_to_break_a_cycle_is_drawn_in_its_own_direction() {
    let nodes = [zone("staff", "VLAN 10"), zone("servers", "VLAN 20")];
    let edges = [
        conduit("staff-servers", "staff", "servers", "445/tcp"),
        conduit("servers-staff", "servers", "staff", "replies"),
    ];
    let drawing = column_drawing("cycle", &nodes, &edges)
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    let staff = drawing.nodes()[0].rectangle;
    let servers = drawing.nodes()[1].rectangle;
    // The first node of the cycle in the nodes' order stays on top.
    assert!(staff.bottom() < servers.top());
    for line in drawing.lines() {
        let (start, end) = (line.corners[0], line.corners[line.corners.len() - 1]);
        let (from, to) = if line.id.word() == "staff-servers" {
            (staff, servers)
        } else {
            (servers, staff)
        };
        assert!(on_border(from, start), "{} starts at {start:?}", line.id);
        assert!(on_border(to, end), "{} ends at {end:?}", line.id);
        assert_eq!(line.to.head, Head::Arrow);
        assert_eq!(line.from.head, Head::Plain);
    }
}

/// Whether `point` lies on `rectangle`'s border, within the grid's
/// rounding.
fn on_border(rectangle: Rectangle, point: Point) -> bool {
    let near = |a: Length, b: Length| (a.in_steps() - b.in_steps()).abs() <= 1;
    let across = point.x >= rectangle.left() - Length::steps(1)
        && point.x <= rectangle.right() + Length::steps(1);
    let down = point.y >= rectangle.top() - Length::steps(1)
        && point.y <= rectangle.bottom() + Length::steps(1);
    (across && (near(point.y, rectangle.top()) || near(point.y, rectangle.bottom())))
        || (down && (near(point.x, rectangle.left()) || near(point.x, rectangle.right())))
}

/// Verifies: REQ-DIAGRAM-45. Technique: partition. Oracle: specification.
#[test]
fn an_edge_naming_no_node_is_refused_with_the_edge_and_the_name() {
    let nodes = [zone("staff", "VLAN 10")];
    let edges = [Edge::new(id("staff-nowhere"), id("staff"), id("nowhere"))];
    assert_eq!(
        column_drawing("refused", &nodes, &edges),
        Err(Error::Unknown {
            edge: id("staff-nowhere"),
            end: id("nowhere"),
        })
    );
}

/// Verifies: REQ-DIAGRAM-45. Technique: partition. Oracle: specification.
#[test]
fn an_id_given_to_a_node_and_an_edge_is_refused_as_a_duplicate() {
    let nodes = [zone("staff", "VLAN 10"), zone("servers", "VLAN 20")];
    let edges = [Edge::new(id("staff"), id("staff"), id("servers"))];
    assert!(matches!(
        column_drawing("refused", &nodes, &edges),
        Err(Error::Duplicate(_))
    ));
}

/// Verifies: REQ-DIAGRAM-45. Technique: partition. Oracle: specification.
#[test]
fn a_label_its_face_cannot_draw_is_refused_with_its_edge() {
    let nodes = [zone("staff", "VLAN 10"), zone("servers", "VLAN 20")];
    let edges = [conduit("staff-servers", "staff", "servers", "\u{4e2d}")];
    assert!(matches!(
        column_drawing("refused", &nodes, &edges),
        Err(Error::Unmeasurable { edge, .. }) if edge == id("staff-servers")
    ));
}

/// Verifies: REQ-DIAGRAM-44. Technique: boundary. Oracle: specification.
#[test]
fn a_figure_of_one_zone_and_no_conduit_is_its_one_node() {
    let drawing = column_drawing("single", &[zone("staff", "VLAN 10")], &[])
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    assert_eq!(drawing.nodes().len(), 1);
    assert_eq!(drawing.lines().len(), 0);
    assert!(drawing.check().is_ok());
}

/// A generated zone graph: up to ten zones, and conduits between any two
/// of them -- both ways, and twice between the same two -- each with a
/// label or none. A conduit from a zone to itself is left out: self-loops
/// are drawn beside their node by part 4 of M14.52, with multi-edges, and
/// dagre's own self-loop crosses a second loop's label.
fn zone_graphs() -> impl Strategy<Value = (Vec<Node>, Vec<Edge>)> {
    (1_usize..=10).prop_flat_map(|count| {
        let conduits = proptest::collection::vec(
            (
                0..count,
                0..count,
                proptest::option::of("[0-9]{2,5}/(tcp|udp)(, [0-9]{2,4}/tcp)?"),
            ),
            0..=2 * count,
        );
        (
            proptest::collection::vec("[a-z]{3,10}( [0-9]{1,3})?", count),
            conduits,
        )
            .prop_map(move |(details, conduits)| {
                let nodes: Vec<Node> = details
                    .iter()
                    .enumerate()
                    .map(|(index, detail)| zone(&format!("zone-{index}"), detail))
                    .collect();
                let edges = conduits
                    .into_iter()
                    .filter(|(from, to, _)| from != to)
                    .enumerate()
                    .map(|(index, (from, to, ports))| {
                        let mut edge = Edge::new(
                            id(&format!("conduit-{index}")),
                            id(&format!("zone-{from}")),
                            id(&format!("zone-{to}")),
                        );
                        edge.label = ports.map(|content| Label {
                            content,
                            setting: Setting::Code,
                        });
                        edge
                    })
                    .collect();
                (nodes, edges)
            })
    })
}

/// `point` as across the ranks and down them, for a figure whose ranks
/// run `direction`.
fn turned(direction: Direction, point: Point) -> (f64, f64) {
    let (x, y) = (point.x.in_pixels(), point.y.in_pixels());
    if matches!(direction, Direction::Right | Direction::Left) {
        (y, x)
    } else {
        (x, y)
    }
}

/// How far down the ranks `rectangle` reaches: from where to where.
fn depths(direction: Direction, rectangle: Rectangle) -> (f64, f64) {
    let corner = turned(direction, Point::new(rectangle.left(), rectangle.top()));
    let far = turned(direction, Point::new(rectangle.right(), rectangle.bottom()));
    (corner.1.min(far.1), corner.1.max(far.1))
}

/// The pieces of `line`, each as its two ends across and down the ranks.
fn pieces(direction: Direction, line: &Line) -> Vec<((f64, f64), (f64, f64))> {
    line.corners
        .windows(2)
        .map(|pair| (turned(direction, pair[0]), turned(direction, pair[1])))
        .collect()
}

/// What breaks the layout's own rules in `drawing`, its ranks running
/// `direction`, said; nothing where it keeps them. The ports: the ends of
/// edges on one side of a node lie the edge separation apart at least
/// (within the grid's rounding). The passages: a piece of an edge slants
/// only where no node's box and no label lies across its depth, between
/// the ranks' bands. And of the check's findings only two edges running
/// together is allowed, and only between bands: no two straight pieces of
/// theirs, in a band, lie within the check's 3 pixels for 15 pixels.
fn broken_rules(direction: Direction, drawing: &Drawing) -> Vec<String> {
    let mut broken = Vec::new();
    let boxes: Vec<(f64, f64)> = drawing
        .nodes()
        .iter()
        .map(|node| depths(direction, node.rectangle))
        .chain(
            drawing
                .lines()
                .iter()
                .flat_map(|line| line.labels.iter())
                .map(|text| depths(direction, text.line_box())),
        )
        .collect();
    let mut sides: BTreeMap<(ElementId, i32), Vec<f64>> = BTreeMap::new();
    for line in drawing
        .lines()
        .iter()
        .filter(|line| line.from.element != line.to.element)
    {
        let ends = [
            (&line.from.element, line.corners.first()),
            (&line.to.element, line.corners.last()),
        ];
        for (node, corner) in ends {
            if let (Some(node), Some(&corner)) = (node, corner) {
                let (across, depth) = turned(direction, corner);
                sides
                    .entry((node.clone(), Length::pixels(depth).in_steps()))
                    .or_default()
                    .push(across);
            }
        }
        for ((top_across, top), (bottom_across, bottom)) in pieces(direction, line) {
            let (high, low) = (top.min(bottom), top.max(bottom));
            let slants = (top_across - bottom_across).abs() > 0.05;
            if slants
                && boxes
                    .iter()
                    .any(|&(from, to)| from.max(high) < to.min(low) - 0.15)
            {
                broken.push(format!("{} slants within a band, {high} to {low}", line.id));
            }
        }
    }
    for ((node, _), mut ports) in sides {
        ports.sort_by(f64::total_cmp);
        if ports
            .windows(2)
            .any(|pair| pair[1] - pair[0] < EDGE_SEPARATION.in_pixels() - 0.15)
        {
            broken.push(format!(
                "the ports on a side of {node} lie closer than the separation: {ports:?}"
            ));
        }
    }
    let Err(refusal) = drawing.clone().check() else {
        return broken;
    };
    for finding in refusal.findings {
        let lines: Vec<&Line> = finding
            .subjects
            .iter()
            .filter_map(|subject| match subject {
                Subject::Element(id) => drawing.lines().iter().find(|line| line.id == *id),
                _ => None,
            })
            .collect();
        let [one, two] = lines.as_slice() else {
            broken.push(format!("{finding}"));
            continue;
        };
        if finding.rule != Rule::LinesRunTogether {
            broken.push(format!("{finding}"));
        }
        let straight = |line: &Line| {
            pieces(direction, line)
                .into_iter()
                .filter(|((top_across, _), (bottom_across, _))| {
                    (top_across - bottom_across).abs() <= 0.05
                })
                .collect::<Vec<_>>()
        };
        for ((across, top), (_, bottom)) in straight(one) {
            for ((other, other_top), (_, other_bottom)) in straight(two) {
                let shared = top.max(bottom).min(other_top.max(other_bottom))
                    - top.min(bottom).max(other_top.min(other_bottom));
                if (across - other).abs() <= 3.0 && shared >= 15.0 {
                    broken.push(format!("{finding}: within a band"));
                }
            }
        }
    }
    broken
}

/// Verifies: REQ-DIAGRAM-44. Technique: boundary. Oracle: specification.
#[test]
fn a_hub_of_thirteen_conduits_is_made_broad_enough_for_their_ports() {
    let mut nodes = vec![zone("hub", "core")];
    let mut edges = Vec::new();
    for index in 0..13 {
        let name = format!("zone-{index}");
        nodes.push(zone(&name, "VLAN"));
        edges.push(Edge::new(id(&format!("hub-{name}")), id("hub"), id(&name)));
    }
    for direction in DIRECTIONS {
        let drawing = laid_out_towards("hub", direction, &nodes, &edges)
            .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
        assert_eq!(
            broken_rules(direction, &drawing),
            Vec::<String>::new(),
            "{direction:?}"
        );
        let checked = drawing.check();
        assert!(
            checked.is_ok(),
            "{direction:?}: {}",
            checked
                .err()
                .map_or_else(String::new, |refusal| atomos_error::said(&refusal))
        );
    }
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-DIAGRAM-44. Technique: property. Oracle: specification.
    ///
    /// Every rule of the check and of the layout's own holds of every
    /// generated graph, but one: two edges may still run together between
    /// two ranks' bands, where they cross at a narrow angle or run side by
    /// side, until part 4 of M14.52 routes them in channels of their own
    /// ([`broken_rules`] says what is allowed).
    #[test]
    fn every_generated_zone_graph_keeps_every_rule_but_edges_running_together((nodes, edges) in zone_graphs(), direction in directions()) {
        let drawing = laid_out_towards("generated", direction, &nodes, &edges)
            .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
        prop_assert_eq!(drawing.nodes().len(), nodes.len());
        prop_assert_eq!(drawing.lines().len(), edges.len());
        let broken = broken_rules(direction, &drawing);
        prop_assert!(broken.is_empty(), "{broken:?}");
    }

    /// Verifies: REQ-DIAGRAM-43. Technique: metamorphic. Oracle: specification.
    #[test]
    fn a_generated_zone_graph_renamed_in_the_same_order_is_laid_out_alike((nodes, edges) in zone_graphs(), direction in directions()) {
        let (moved, rerouted) = renamed_backwards(&nodes, &edges);
        let first = laid_out_towards("generated", direction, &nodes, &edges)
            .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
        let second = laid_out_towards("generated", direction, &moved, &rerouted)
            .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
        let boxes = |drawing: &Drawing| drawing.nodes().iter().map(|node| node.rectangle).collect::<Vec<_>>();
        let corners = |drawing: &Drawing| drawing.lines().iter().map(|line| line.corners.clone()).collect::<Vec<_>>();
        prop_assert_eq!(boxes(&first), boxes(&second));
        prop_assert_eq!(corners(&first), corners(&second));
    }
}

/// Verifies: REQ-DIAGRAM-44. Technique: partition. Oracle: specification.
#[test]
fn a_node_keeps_its_meanings_and_an_edge_its_label() {
    let (nodes, edges) = office_zones();
    let drawing = column_drawing("zones", &nodes, &edges)
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    let internet = &drawing.nodes()[0];
    assert_eq!(internet.meanings, BTreeSet::from([Meaning::External]));
    let labelled = drawing
        .lines()
        .iter()
        .find(|line| line.id.word() == "staff-printers")
        .map(|line| {
            line.labels
                .iter()
                .map(|text| text.content().to_owned())
                .collect::<Vec<_>>()
        });
    assert_eq!(labelled, Some(vec!["631/tcp, 9100/tcp".to_owned()]));
}

/// Verifies: REQ-DIAGRAM-44. Technique: boundary. Oracle: specification.
#[test]
fn a_conduit_from_a_zone_to_itself_is_drawn_beside_it() {
    let nodes = [zone("staff", "VLAN 10")];
    let edges = [conduit("staff-staff", "staff", "staff", "445/tcp")];
    let drawing = column_drawing("loop", &nodes, &edges)
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    let staff = drawing.nodes()[0].rectangle;
    let corners = &drawing.lines()[0].corners;
    assert!(corners.len() > 2);
    assert!(corners.iter().all(|corner| corner.x >= staff.right()));
    assert!(drawing.check().is_ok());
}
