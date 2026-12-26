// SPDX-License-Identifier: Apache-2.0

//! The geometric check, rule by rule: a drawing that keeps every rule
//! passes with its crossings counted, and a drawing made to break one rule
//! is refused with that rule and the elements that break it -- one
//! partition a rule, with the boundary of the rules that measure.

mod common;

use atomos_diagram::check::{Crossing, Finding, Refusal, Rule, Subject};
use atomos_diagram::drawing::{Drawing, ElementId, Kind, MARGIN};
use atomos_diagram::geometry::{Length, Point, Rectangle};
use atomos_diagram::text::Role;

use common::{at, cluster, drawing, edge, id, node, text};

/// The findings `drawing` is refused with; a panic where it passes.
fn findings(drawing: Drawing) -> Vec<Finding> {
    match drawing.check() {
        Ok(_) => panic!("the drawing passed"),
        Err(refusal) => refusal.findings,
    }
}

fn element(name: &str) -> Subject {
    Subject::Element(id(name))
}

fn of(content: &str, owner: &str) -> Subject {
    Subject::Text {
        owner: id(owner),
        content: content.to_owned(),
    }
}

fn finding(rule: Rule, subjects: Vec<Subject>) -> Finding {
    Finding { rule, subjects }
}

/// Verifies: REQ-DIAGRAM-21, REQ-DIAGRAM-28. Technique: scenario. Oracle: specification.
#[test]
fn a_drawing_that_keeps_every_rule_passes_with_its_crossings_counted() {
    let mut figure = drawing("office");
    figure
        .add_cluster(cluster(
            "site-berlin",
            "Berlin",
            (0, 0, 400, 200),
            &["gw01", "nas"],
        ))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    figure
        .add_node(node("gw01", "gw01", 20, 40))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    figure
        .add_node(node("nas", "Storage", 250, 40))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    let mut link = edge("backup", "gw01", "nas", &[(80, 50), (250, 50)]);
    link.labels.push(text("nightly", Role::Label, 120, 30));
    figure
        .add_line(link)
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    // A bus with a stub ending on it, and an edge that jumps it.
    let mut bus = edge("network-staff", "", "", &[(20, 150), (380, 150)]);
    bus.kind = Kind::Bus;
    bus.labels.push(text("staff", Role::Label, 60, 155));
    figure
        .add_line(bus)
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    figure
        .add_line(edge(
            "stub",
            "nas",
            "network-staff",
            &[(280, 66), (280, 150)],
        ))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    let mut uplink = edge("uplink", "gw01", "", &[(40, 66), (40, 190)]);
    uplink.jumps = true;
    figure
        .add_line(uplink)
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    let checked = figure
        .check()
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    // The bus and the uplink cross once; the stub ends on the bus, which
    // is no crossing. Everything moved to begin at the margin, at (8, 8).
    assert_eq!(
        checked.crossings(),
        [Crossing {
            lines: (id("network-staff"), id("uplink")),
            at: Point::new(Length::whole(48), Length::whole(158)),
        }]
    );
    assert_eq!(checked.width(), Length::whole(400) + MARGIN.times(2));
    assert_eq!(checked.height(), Length::whole(200) + MARGIN.times(2));
    assert_eq!(
        checked.drawing().clusters()[0].rectangle.corner(),
        Point::new(MARGIN, MARGIN)
    );
}

/// Verifies: REQ-DIAGRAM-22. Technique: partition. Oracle: specification.
#[test]
fn a_text_over_another_is_refused_naming_both() {
    let mut figure = drawing("figure");
    let mut first = edge("first", "", "", &[(0, 0), (0, 100)]);
    first.labels.push(text("first label", Role::Label, 10, 10));
    let mut second = edge("second", "", "", &[(300, 0), (300, 100)]);
    second.labels.push(text("second", Role::Label, 20, 14));
    figure
        .add_line(first)
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    figure
        .add_line(second)
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    assert_eq!(
        findings(figure),
        [finding(
            Rule::TextOverText,
            vec![of("first label", "first"), of("second", "second")]
        )]
    );
}

/// Verifies: REQ-DIAGRAM-22. Technique: partition. Oracle: specification.
#[test]
fn a_text_over_a_node_not_its_own_is_refused() {
    let mut figure = drawing("figure");
    figure
        .add_node(node("gw01", "gw01", 100, 100))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    let mut line = edge("line", "", "", &[(0, 0), (0, 200)]);
    line.labels.push(text("over it", Role::Label, 105, 105));
    figure
        .add_line(line)
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    let found = findings(figure);
    assert!(
        found.contains(&finding(
            Rule::TextOverNode,
            vec![of("over it", "line"), element("gw01")]
        )),
        "{found:?}"
    );
}

/// Verifies: REQ-DIAGRAM-23. Technique: partition. Oracle: specification.
#[test]
fn a_line_through_a_node_it_does_not_end_at_is_refused_and_one_ending_at_it_is_not() {
    let mut figure = drawing("figure");
    figure
        .add_node(node("a", "a", 0, 0))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    figure
        .add_node(node("b", "b", 100, 0))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    figure
        .add_node(node("c", "c", 200, 0))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    // From a's right edge to c's left edge, straight through b.
    figure
        .add_line(edge("a-c", "a", "c", &[(20, 10), (200, 10)]))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    // Into b's middle: it ends at b.
    figure
        .add_line(edge(
            "a-b",
            "a",
            "b",
            &[(10, 30), (10, 40), (110, 40), (110, 10)],
        ))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    assert_eq!(
        findings(figure),
        [finding(
            Rule::LineThroughNode,
            vec![element("a-c"), element("b")]
        )]
    );
}

/// Verifies: REQ-DIAGRAM-23. Technique: partition. Oracle: specification.
#[test]
fn a_line_through_a_heading_or_another_line_s_text_is_refused() {
    let mut figure = drawing("figure");
    figure
        .add_cluster(cluster("site", "Berlin site", (0, 0, 300, 100), &[]))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    figure
        .add_line(edge("through-heading", "", "", &[(20, -20), (20, 40)]))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    let mut labelled = edge("labelled", "", "", &[(400, 0), (400, 100)]);
    labelled.labels.push(text("port 443", Role::Label, 450, 50));
    // Its own label beside it is its own: no finding.
    labelled.labels.push(text("own", Role::Label, 395, 20));
    figure
        .add_line(labelled)
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    figure
        .add_line(edge("through-text", "", "", &[(460, 0), (460, 100)]))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    assert_eq!(
        findings(figure),
        [
            finding(
                Rule::LineThroughHeading,
                vec![element("through-heading"), of("Berlin site", "site")]
            ),
            finding(
                Rule::LineThroughText,
                vec![element("through-text"), of("port 443", "labelled")]
            ),
        ]
    );
}

/// The two parallel edges `gap` pixels apart, running together for
/// `length` pixels.
fn parallel(gap: i32, length: i32) -> Drawing {
    let mut figure = drawing("figure");
    figure
        .add_line(edge("upper", "", "", &[(0, 0), (length, 0)]))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    figure
        .add_line(edge("lower", "", "", &[(0, gap), (length, gap)]))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    figure
}

/// Verifies: REQ-DIAGRAM-27. Technique: boundary. Oracle: specification.
#[test]
fn lines_three_pixels_apart_for_fifteen_pixels_run_together_and_no_closer_or_shorter_do() {
    let together = finding(
        Rule::LinesRunTogether,
        vec![element("upper"), element("lower")],
    );
    for (gap, length) in [(3, 15), (2, 40)] {
        assert_eq!(
            findings(parallel(gap, length)),
            vec![together.clone()],
            "{gap} {length}"
        );
    }
    // Just apart, or just too short to be mistaken.
    assert!(parallel(4, 40).check().is_ok());
    assert!(parallel(3, 14).check().is_ok());
    // A run beginning between two samples of the longer line: close for
    // 12 pixels, from x = 9 to 21, sampled every 3 from 0 -- not counted
    // from the far sample before it.
    let mut figure = drawing("figure");
    figure
        .add_line(edge("upper", "", "", &[(0, 0), (30, 0)]))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    figure
        .add_line(edge("lower", "", "", &[(9, 3), (21, 3)]))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    assert!(figure.check().is_ok());
}

/// Verifies: REQ-DIAGRAM-27. Technique: partition. Oracle: specification.
#[test]
fn lines_converging_on_the_element_both_end_at_do_not_run_together() {
    // The hub a node, or a cluster whose box ends where the node's does.
    for in_cluster in [false, true] {
        let mut figure = drawing("figure");
        if in_cluster {
            figure
                .add_cluster(cluster("hub", "hub", (0, 0, 100, 30), &[]))
                .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
        } else {
            figure
                .add_node(node("hub", "hub", 0, 0))
                .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
        }
        // Both run 2 px apart into the hub, within 12 px of it alone.
        figure
            .add_line(edge("one", "", "hub", &[(10, 60), (10, 39), (12, 30)]))
            .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
        figure
            .add_line(edge("two", "", "hub", &[(40, 60), (14, 38), (14, 30)]))
            .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
        let judged = figure
            .check()
            .map(|_| ())
            .map_err(|refusal| atomos_error::said(&refusal));
        assert_eq!(judged, Ok(()), "in a cluster: {in_cluster}");
    }
}

/// Verifies: REQ-DIAGRAM-27. Technique: partition. Oracle: specification.
#[test]
fn stubs_converging_on_the_bus_both_join_do_not_run_together_but_elsewhere_do() {
    // Two stubs run 2 px apart for 20 px down into the bus `lan`: 8 px of
    // that lie beyond 12 px of the bus, too little to be mistaken.
    let figure = |bus_y: i32| {
        let mut figure = drawing("figure");
        for (name, x) in [("a", 0), ("b", 100)] {
            figure
                .add_node(node(name, name, x, 0))
                .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
        }
        let mut lan = edge("lan", "", "", &[(0, bus_y), (200, bus_y)]);
        lan.kind = Kind::Bus;
        lan.to = atomos_diagram::drawing::End::open();
        for line in [
            lan,
            edge("one", "a", "lan", &[(20, 30), (20, bus_y)]),
            edge("two", "b", "lan", &[(120, 30), (22, 80), (22, bus_y)]),
        ] {
            figure
                .add_line(line)
                .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
        }
        figure
    };
    let judged = figure(100)
        .check()
        .map(|_| ())
        .map_err(|refusal| atomos_error::said(&refusal));
    assert_eq!(judged, Ok(()));
    // The bus 20 px further down: the stubs run 2 px apart for 20 px away
    // from it, together.
    assert_eq!(
        findings(figure(120)),
        [finding(
            Rule::LinesRunTogether,
            vec![element("one"), element("two")]
        )]
    );
}

/// Verifies: REQ-DIAGRAM-24. Technique: partition. Oracle: specification.
#[test]
fn a_text_outside_its_box_is_refused() {
    let mut figure = drawing("figure");
    let mut small = node("small", "a title too long", 0, 0);
    small.rectangle = Rectangle::new(at(0, 0), Length::whole(20), Length::whole(10));
    figure
        .add_node(small)
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    let mut site = cluster("site", "Berlin", (100, 100, 200, 100), &[]);
    site.heading = text("Berlin", Role::Heading, 90, 100);
    figure
        .add_cluster(site)
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    assert_eq!(
        findings(figure),
        [
            finding(Rule::TextOutsideBox, vec![of("Berlin", "site")]),
            finding(Rule::TextOutsideBox, vec![of("a title too long", "small")]),
        ]
    );
}

/// Verifies: REQ-DIAGRAM-25. Technique: partition. Oracle: specification.
#[test]
fn a_node_over_another_is_refused_and_one_touching_it_is_not() {
    let mut figure = drawing("figure");
    let first = node("first", "first", 0, 0);
    let right = first.rectangle.right().in_pixels();
    figure
        .add_node(first)
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    figure
        .add_node(node("second", "x", 10, 5))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    let mut touching = drawing("touching");
    touching
        .add_node(node("first", "first", 0, 0))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    let mut beside = node("beside", "beside", 0, 0);
    beside.rectangle = beside.rectangle.moved(Length::pixels(right), Length::ZERO);
    beside.texts = beside
        .texts
        .iter()
        .map(|line| line.moved(Length::pixels(right), Length::ZERO))
        .collect();
    touching
        .add_node(beside)
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    assert!(touching.check().is_ok());
    let found = findings(figure);
    assert!(
        found.contains(&finding(
            Rule::NodeOverNode,
            vec![element("first"), element("second")]
        )),
        "{found:?}"
    );
}

/// Verifies: REQ-DIAGRAM-25. Technique: partition. Oracle: specification.
#[test]
fn a_member_outside_its_cluster_and_a_stranger_inside_one_are_refused() {
    let mut figure = drawing("figure");
    figure
        .add_cluster(cluster(
            "site",
            "Site",
            (0, 0, 200, 100),
            &["inside", "outside", "zone"],
        ))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    figure
        .add_cluster(cluster("zone", "Zone", (100, 30, 90, 60), &["deep"]))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    figure
        .add_node(node("inside", "in", 10, 40))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    figure
        .add_node(node("deep", "deep", 110, 55))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    figure
        .add_node(node("outside", "out", 300, 40))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    figure
        .add_node(node("stranger", "x", 50, 70))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    assert_eq!(
        findings(figure),
        [
            finding(
                Rule::MemberOutsideCluster,
                vec![element("outside"), element("site")]
            ),
            finding(
                Rule::StrangerInCluster,
                vec![element("stranger"), element("site")]
            ),
        ]
    );
}

/// Verifies: REQ-DIAGRAM-25. Technique: partition. Oracle: specification.
#[test]
fn clusters_overlapping_without_holding_each_other_or_holding_themselves_are_refused() {
    let mut figure = drawing("figure");
    figure
        .add_cluster(cluster("left", "Left", (0, 0, 200, 100), &[]))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    figure
        .add_cluster(cluster("right", "Right", (150, 50, 200, 100), &[]))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    figure
        .add_cluster(cluster("ring", "Ring", (0, 300, 300, 100), &["loop"]))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    figure
        .add_cluster(cluster("loop", "Loop", (100, 320, 100, 60), &["ring"]))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    assert_eq!(
        findings(figure),
        [
            finding(
                Rule::MemberOutsideCluster,
                vec![element("ring"), element("loop")]
            ),
            finding(
                Rule::StrangerInCluster,
                vec![element("left"), element("right")]
            ),
            finding(Rule::ClusterWithinItself, vec![element("loop")]),
            finding(Rule::ClusterWithinItself, vec![element("ring")]),
        ]
    );
}

/// Verifies: REQ-DIAGRAM-21. Technique: partition. Oracle: specification.
#[test]
fn an_element_naming_one_the_drawing_lacks_and_a_line_of_one_point_are_refused() {
    let mut figure = drawing("figure");
    figure
        .add_cluster(cluster("site", "Site", (0, 0, 200, 100), &["ghost"]))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    figure
        .add_line(edge("dangling", "", "nowhere", &[(300, 0), (300, 50)]))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    figure
        .add_line(edge("dot", "", "", &[(400, 10), (400, 10)]))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    assert_eq!(
        findings(figure),
        [
            finding(
                Rule::UnknownElement,
                vec![element("dangling"), Subject::Missing("nowhere".to_owned())]
            ),
            finding(
                Rule::UnknownElement,
                vec![element("site"), Subject::Missing("ghost".to_owned())]
            ),
            finding(Rule::LineWithoutLength, vec![element("dot")]),
        ]
    );
}

/// Verifies: REQ-DIAGRAM-25. Technique: partition. Oracle: specification.
#[test]
fn a_cluster_listing_a_line_among_its_members_is_refused() {
    let mut figure = drawing("figure");
    figure
        .add_cluster(cluster("site", "Site", (0, 0, 200, 100), &["gw", "uplink"]))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    figure
        .add_node(node("gw", "gw", 20, 30))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    figure
        .add_line(edge("uplink", "gw", "", &[(60, 60), (60, 90)]))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    // The node is a member as it should be; the line is named, not held.
    assert_eq!(
        findings(figure),
        [finding(
            Rule::LineAsMember,
            vec![element("site"), element("uplink")]
        )]
    );
}

/// Verifies: REQ-DIAGRAM-26. Technique: boundary. Oracle: specification.
#[test]
fn a_drawing_wider_than_its_bound_is_refused_and_one_as_wide_passes() {
    let built = |bound: i32| {
        let mut figure = Drawing::new(id("wide"), id("wide-caption"), Length::whole(bound));
        figure
            .add_line(edge("rule", "", "", &[(0, 0), (500, 0)]))
            .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
        figure
    };
    // 500 pixels drawn and the margin on either side.
    let width = 500 + 2 * MARGIN.in_steps() / 10;
    assert!(built(width).check().is_ok());
    assert_eq!(
        findings(built(width - 1)),
        [finding(Rule::WiderThanBound, vec![element("wide")])]
    );
}

/// Verifies: REQ-DIAGRAM-21. Technique: partition. Oracle: specification.
#[test]
fn a_refusal_names_its_figure_and_says_every_finding_with_its_rule() {
    let mut figure = drawing("figure");
    figure
        .add_node(node("one", "one", 0, 0))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    figure
        .add_node(node("two", "two", 5, 5))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    let refusal = figure
        .check()
        .err()
        .unwrap_or_else(|| panic!("the drawing passed"));
    let said = atomos_error::said(&refusal);
    assert!(
        said.starts_with("the figure figure breaks the drawing's rules"),
        "{said}"
    );
    for finding in &refusal.findings {
        assert!(said.contains(&format!("- {finding}")), "{said}");
    }
    assert!(
        said.contains("node-over-node (a node lies over another node): one; two"),
        "{said}"
    );
    assert!(said.contains("\"one\" of one"), "{said}");
    let _: &Refusal = &refusal;
    assert_eq!(atomos_error::said(&refusal), said);
}

/// Verifies: REQ-DIAGRAM-21. Technique: partition. Oracle: specification.
#[test]
fn every_rule_has_its_name_and_its_sentence() {
    let names: std::collections::BTreeSet<&str> =
        Rule::ALL.iter().map(|rule| rule.word()).collect();
    assert_eq!(names.len(), Rule::ALL.len());
    let sentences: std::collections::BTreeSet<String> =
        Rule::ALL.iter().map(ToString::to_string).collect();
    assert_eq!(sentences.len(), Rule::ALL.len());
    assert_eq!(
        Subject::Missing("x".to_owned()).to_string(),
        "x, which it does not have"
    );
    let _: ElementId = id("checked");
}

/// Verifies: REQ-DIAGRAM-21. Technique: boundary. Oracle: specification.
#[test]
fn an_empty_drawing_passes_as_its_margins_alone() {
    let checked = drawing("empty")
        .check()
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    assert_eq!(
        (checked.width(), checked.height()),
        (MARGIN.times(2), MARGIN.times(2))
    );
    assert_eq!(checked.crossings().len(), 0);
}

/// Where the lines `one` and `two` cross, their drawing judged, before it
/// was moved to begin at the margin.
fn crossed(one: &[(i32, i32)], two: &[(i32, i32)]) -> Vec<Point> {
    let mut figure = drawing("figure");
    for (name, corners) in [("one", one), ("two", two)] {
        figure
            .add_line(edge(name, "", "", corners))
            .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    }
    figure
        .check()
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)))
        .crossings()
        .iter()
        .map(|crossing| {
            assert_eq!(crossing.lines, (id("one"), id("two")));
            Point::new(crossing.at.x - MARGIN, crossing.at.y - MARGIN)
        })
        .collect()
}

/// Verifies: REQ-DIAGRAM-28. Technique: partition. Oracle: specification.
#[test]
fn a_line_crossing_at_a_joint_crosses_once_and_one_touching_there_not_at_all() {
    // A turn on the other line's way, from one side of it to the other.
    assert_eq!(
        crossed(&[(0, 10), (10, 10), (10, 20)], &[(0, 20), (20, 0)]),
        [at(10, 10)]
    );
    // A turn on it that comes back to the side it came from.
    assert_eq!(
        crossed(&[(0, 0), (10, 10), (0, 20)], &[(10, 0), (10, 20)]),
        []
    );
    // Two turns at one point: the ways of one between the other's ...
    assert_eq!(
        crossed(
            &[(0, 10), (10, 10), (10, 20)],
            &[(20, 0), (10, 10), (5, 20)]
        ),
        [at(10, 10)]
    );
    // ... or both beside them, two corners that touch ...
    assert_eq!(
        crossed(
            &[(0, 10), (10, 10), (10, 20)],
            &[(10, 0), (10, 10), (20, 10)]
        ),
        []
    );
    // ... or one running along one of the other's, no crossing either.
    assert_eq!(
        crossed(
            &[(0, 10), (10, 10), (10, 20)],
            &[(20, 0), (10, 10), (5, 10)]
        ),
        []
    );
    // ... nor a corner of the other that turns back on itself, a spike.
    assert_eq!(
        crossed(
            &[(0, 10), (10, 10), (10, 20)],
            &[(20, 10), (10, 10), (30, 10)]
        ),
        []
    );
    // Two crossings a pixel apart are two.
    assert_eq!(
        crossed(&[(10, 0), (11, 20), (12, 0)], &[(0, 10), (30, 10)]),
        [
            Point::new(Length::steps(105), Length::whole(10)),
            Point::new(Length::steps(115), Length::whole(10)),
        ]
    );
}
