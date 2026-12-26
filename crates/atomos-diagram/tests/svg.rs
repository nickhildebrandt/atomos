// SPDX-License-Identifier: Apache-2.0

//! The SVG writer: what it writes is well-formed XML as atomos's one XML
//! reader reads it, valid against the part of SVG 1.1 it uses (SVG 1.1
//! Second Edition's element and attribute tables, with WAI-ARIA's `role`
//! and `aria-labelledby` on the root as SVG-AAM maps them), accessible as
//! decision 0087 and Q-502 ask, of semantic classes alone, and the same
//! bytes for the same model, held to its approved golden.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use atomos_diagram::check::Checked;
use atomos_diagram::drawing::{Block, Drawing, End, Head, Kind, Link, Meaning, Node};
use atomos_diagram::geometry::Length;
use atomos_diagram::svg::{NAMESPACE, XLINK, write};
use atomos_diagram::text::{Role, Setting};
use atomos_testkit::golden::Mode;
use atomos_xml::{Bounds, Element, Spaces};

use common::{at, cluster, drawing, edge, id, node, text};

/// The namespaces the reader tells apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Space {
    None,
    Svg,
    Xlink,
    Other,
}

impl Spaces for Space {
    fn named(namespace: Option<&[u8]>) -> Self {
        match namespace {
            None => Self::None,
            Some(namespace) if namespace == NAMESPACE.as_bytes() => Self::Svg,
            Some(namespace) if namespace == XLINK.as_bytes() => Self::Xlink,
            Some(_) => Self::Other,
        }
    }
}

/// A figure with one of everything the model draws: a cluster with a link
/// and a meaning, nodes in prose and code, an edge with an arrow at each
/// end and round corners and a label, a bus with a stub, a planned edge
/// that jumps the bus, and a text that needs escaping.
fn sample() -> Drawing {
    let mut figure = drawing("office");
    let mut site = cluster(
        "site-berlin",
        "Berlin",
        (0, 0, 520, 260),
        &["machine-gw01", "nas"],
    );
    site.link = Some(Link::to(id("site-berlin")));
    site.meanings.insert(Meaning::Atomos);
    figure
        .add_cluster(site)
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    let block = Block::new(
        ("gw01", Setting::Code),
        &[("Router", Setting::Prose), ("10.10.0.1", Setting::Code)],
    )
    .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    let mut router = Node::fitted(id("machine-gw01"), &block, at(20, 40));
    router.link = Some(Link::to(id("machine-gw01")));
    router.meanings.insert(Meaning::Atomos);
    router.meanings.insert(Meaning::Accent);
    figure
        .add_node(router)
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    let mut nas = node("nas", "Storage <&> \"quoted\"", 300, 40);
    nas.meanings.insert(Meaning::Store);
    figure
        .add_node(nas)
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    let mut backup = edge(
        "backup",
        "machine-gw01",
        "nas",
        &[(100, 60), (200, 60), (200, 50), (300, 50)],
    );
    backup.from.head = Head::Arrow;
    backup.radius = Length::whole(5);
    backup
        .labels
        .push(text("nightly, 02:00", Role::Label, 120, 64));
    figure
        .add_line(backup)
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    let mut bus = edge("network-staff", "", "", &[(20, 200), (500, 200)]);
    bus.kind = Kind::Bus;
    bus.to = End::open();
    bus.labels.push(text("staff", Role::Label, 60, 205));
    figure
        .add_line(bus)
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    figure
        .add_line(edge(
            "stub-nas",
            "nas",
            "network-staff",
            &[(340, 66), (340, 200)],
        ))
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    let mut uplink = edge("uplink", "machine-gw01", "", &[(40, 90), (40, 250)]);
    uplink.jumps = true;
    uplink.meanings.insert(Meaning::Planned);
    figure
        .add_line(uplink)
        .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    figure
}

fn written() -> (Checked, String) {
    let checked = sample()
        .check()
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    let svg = write(&checked);
    (checked, svg)
}

fn read(svg: &str) -> Element<Space> {
    let bounds = Bounds {
        bytes: 1 << 20,
        depth: 8,
        elements: 4096,
        attributes: 16,
        declarations: 4,
        text: 1 << 16,
    };
    atomos_xml::read(svg.as_bytes(), &bounds)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// SVG 1.1's elements the writer may write, each with the attributes it
/// may carry and the elements it may hold: the part of SVG 1.1 Second
/// Edition's tables the writer uses (`svg` 5.1.2, `desc` 5.4, `g` 5.2.1,
/// `a` 17.1.1, `rect` 9.2, `path` 8.3, `text` 10.4), and WAI-ARIA's two on
/// the root.
fn subset() -> BTreeMap<&'static str, (Vec<&'static str>, Vec<&'static str>)> {
    BTreeMap::from([
        (
            "svg",
            (
                vec![
                    "class",
                    "id",
                    "width",
                    "height",
                    "viewBox",
                    "role",
                    "aria-labelledby",
                ],
                vec!["desc", "g", "a"],
            ),
        ),
        ("desc", (vec!["id"], vec![])),
        ("a", (vec!["xlink:href"], vec!["g"])),
        ("g", (vec!["class", "id"], vec!["rect", "path", "text"])),
        ("rect", (vec!["x", "y", "width", "height", "rx"], vec![])),
        ("path", (vec!["class", "d"], vec![])),
        ("text", (vec!["class", "x", "y", "text-anchor"], vec![])),
    ])
}

/// Every element of `element`'s tree, depth first.
fn all(element: &Element<Space>) -> Vec<&Element<Space>> {
    let mut found = vec![element];
    for child in &element.children {
        found.extend(all(child));
    }
    found
}

/// Verifies: REQ-DIAGRAM-29. Technique: syntax. Oracle: reference.
#[test]
fn what_is_written_is_well_formed_and_of_svg_1_1_s_subset_alone() {
    let (_, svg) = written();
    let root = read(&svg);
    assert!(root.is(Space::Svg, "svg"));
    let subset = subset();
    for element in all(&root) {
        assert_eq!(element.space, Space::Svg, "{}", element.name);
        let (attributes, children) = subset
            .get(element.name.as_str())
            .unwrap_or_else(|| panic!("<{}> is outside the subset", element.name));
        for attribute in &element.attributes {
            let name = match attribute.space {
                Space::Xlink => format!("xlink:{}", attribute.name),
                Space::None => attribute.name.clone(),
                Space::Svg | Space::Other => panic!("{attribute:?} in a foreign namespace"),
            };
            assert!(
                attributes.contains(&name.as_str()),
                "<{}> {name}",
                element.name
            );
        }
        for child in &element.children {
            assert!(
                children.contains(&child.name.as_str()),
                "<{}> in <{}>",
                child.name,
                element.name
            );
        }
        // Text lies in `desc` and `text` alone; elsewhere only line feeds.
        if !matches!(element.name.as_str(), "desc" | "text") {
            assert!(element.text.trim().is_empty(), "text in <{}>", element.name);
        }
    }
    // The root's first child is the description.
    assert_eq!(
        root.children.first().map(|first| first.name.as_str()),
        Some("desc")
    );
}

/// Verifies: REQ-DIAGRAM-30. Technique: partition. Oracle: specification.
#[test]
fn the_figure_is_named_by_its_caption_and_described_by_its_words_with_no_tooltip() {
    let (checked, svg) = written();
    let root = read(&svg);
    assert_eq!(root.attribute("role"), Some("img"));
    assert_eq!(root.attribute("aria-labelledby"), Some("office-caption"));
    assert!(all(&root).iter().all(|element| element.name != "title"));
    let desc = root
        .child(Space::Svg, "desc")
        .unwrap_or_else(|| panic!("no desc"));
    assert_eq!(desc.attribute("id"), Some("office-desc"));
    assert_eq!(
        desc.text,
        atomos_diagram::words::description(checked.drawing())
    );
    assert_eq!(
        desc.text,
        "Berlin (an atomos machine) (gw01, Router, 10.10.0.1 (the subject, an atomos machine); \
         Storage <&> \"quoted\" (stored data)). \
         gw01, Router, 10.10.0.1 (the subject, an atomos machine) \u{2194} Storage <&> \"quoted\" (stored data) \
         (nightly, 02:00). staff. \
         Storage <&> \"quoted\" (stored data) \u{2192} staff. \
         gw01, Router, 10.10.0.1 (the subject, an atomos machine) \u{2013} the open (planned)."
    );
}

/// Verifies: REQ-DIAGRAM-31. Technique: partition. Oracle: specification.
#[test]
fn every_id_is_the_figure_s_and_given_once_and_links_lead_to_sections() {
    let (_, svg) = written();
    let root = read(&svg);
    let mut seen = BTreeSet::new();
    for element in all(&root) {
        if let Some(id) = element.attribute("id") {
            assert!(id == "office" || id.starts_with("office-"), "{id}");
            assert!(seen.insert(id.to_owned()), "{id} twice");
        }
    }
    assert!(seen.contains("office-machine-gw01") && seen.contains("office-site-berlin"));
    let links: Vec<&str> = all(&root)
        .iter()
        .filter(|element| element.name == "a")
        .flat_map(|element| {
            element
                .attributes
                .iter()
                .map(|attribute| attribute.value.as_str())
        })
        .collect();
    assert_eq!(links, ["#site-berlin", "#machine-gw01"]);
}

/// Verifies: REQ-DIAGRAM-31. Technique: boundary. Oracle: specification.
#[test]
fn an_element_written_as_the_description_s_or_the_caption_s_id_is_refused() {
    // `office-desc` is the description's, `office-caption` the caption's.
    for taken in ["desc", "caption"] {
        let mut figure = drawing("office");
        let refused = figure.add_node(node(taken, "Taken", 20, 20)).map_or_else(
            |duplicate| atomos_error::said(&duplicate),
            |()| String::new(),
        );
        assert!(
            refused.contains(&format!("has {taken} already")),
            "{taken}: {refused}"
        );
        assert!(!figure.has(&id(taken)), "{taken}");
    }
    // Beside them, still the element's own.
    for own in ["descs", "caption-old", "office-desc"] {
        drawing("office")
            .add_node(node(own, "Own", 20, 20))
            .unwrap_or_else(|duplicate| panic!("{own}: {}", atomos_error::said(&duplicate)));
    }
}

/// Verifies: REQ-DIAGRAM-20. Technique: partition. Oracle: specification.
#[test]
fn every_class_is_a_kind_a_role_or_a_meaning_and_nothing_is_styled_in_the_figure() {
    let (_, svg) = written();
    let root = read(&svg);
    let mut vocabulary: BTreeSet<&str> = BTreeSet::from([
        "diagram",
        "cluster",
        "node",
        "edge",
        "bus",
        "arrowhead",
        "jump",
        "title",
        "detail",
        "label",
        "heading",
        "code",
    ]);
    vocabulary.extend(Meaning::ALL.iter().map(|meaning| meaning.word()));
    let mut used = BTreeSet::new();
    for element in all(&root) {
        for class in element
            .attribute("class")
            .into_iter()
            .flat_map(str::split_whitespace)
        {
            assert!(vocabulary.contains(class), "class {class}");
            used.insert(class.to_owned());
        }
    }
    assert!(
        !svg.contains("style")
            && !svg.contains("font")
            && !svg.contains("fill")
            && !svg.contains("stroke")
    );
    // Each kind of element the sample has is drawn with its class.
    for class in [
        "cluster",
        "node",
        "edge",
        "bus",
        "arrowhead",
        "jump",
        "title",
        "detail",
        "label",
        "heading",
        "code",
    ] {
        assert!(used.contains(class), "{class}");
    }
}

/// Verifies: REQ-DIAGRAM-32. Technique: metamorphic. Oracle: relation.
#[test]
fn the_same_model_is_written_as_the_same_bytes_wherever_it_lies() {
    let (_, first) = written();
    let (_, second) = written();
    assert_eq!(first, second);
    // Laid out 123.4 pixels further right and down, it is the same figure.
    let mut moved = drawing("office");
    let shifted = sample();
    for cluster in shifted.clusters() {
        let mut cluster = cluster.clone();
        cluster.rectangle = cluster
            .rectangle
            .moved(Length::steps(1234), Length::steps(1234));
        cluster.heading = cluster
            .heading
            .moved(Length::steps(1234), Length::steps(1234));
        moved
            .add_cluster(cluster)
            .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    }
    for node in shifted.nodes() {
        let mut node = node.clone();
        node.rectangle = node
            .rectangle
            .moved(Length::steps(1234), Length::steps(1234));
        node.texts = node
            .texts
            .iter()
            .map(|line| line.moved(Length::steps(1234), Length::steps(1234)))
            .collect();
        moved
            .add_node(node)
            .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    }
    for line in shifted.lines() {
        let mut line = line.clone();
        line.corners = line
            .corners
            .iter()
            .map(|corner| corner.moved(Length::steps(1234), Length::steps(1234)))
            .collect();
        line.labels = line
            .labels
            .iter()
            .map(|label| label.moved(Length::steps(1234), Length::steps(1234)))
            .collect();
        moved
            .add_line(line)
            .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    }
    let checked = moved
        .check()
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    assert_eq!(write(&checked), first);
}

/// Verifies: REQ-DIAGRAM-32. Technique: scenario. Oracle: approved.
#[test]
fn the_sample_figure_is_its_approved_drawing() {
    let (_, svg) = written();
    let golden = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden/svg/office.svg");
    if Mode::asked().blesses() {
        let held = std::fs::read_to_string(&golden).unwrap_or_default();
        if held != svg {
            std::fs::create_dir_all(golden.parent().unwrap_or_else(|| panic!("a parent")))
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            std::fs::write(&golden, &svg)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        }
        return;
    }
    let held = std::fs::read_to_string(&golden)
        .unwrap_or_else(|error| panic!("{}: {}", golden.display(), atomos_error::said(&error)));
    assert_eq!(
        svg, held,
        "bless with ATOMOS_BLESS=1 once the drawing is looked at"
    );
}

/// Verifies: REQ-DIAGRAM-28. Technique: boundary. Oracle: specification.
#[test]
fn a_line_jumping_at_its_own_corner_leaves_a_gap_along_its_own_pieces_alone() {
    // `one` turns down on `two`'s corner, crossing it there; its gap runs
    // back along its way in and on along its way out, never past its
    // corner onto `two`'s way.
    let mut figure = drawing("turn");
    let mut one = edge("one", "", "", &[(0, 10), (10, 10), (10, 20)]);
    one.jumps = true;
    for line in [one, edge("two", "", "", &[(20, 10), (10, 10), (5, 20)])] {
        figure
            .add_line(line)
            .unwrap_or_else(|duplicate| panic!("{}", atomos_error::said(&duplicate)));
    }
    let checked = figure
        .check()
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    // Moved to begin at the margin: by 8 across, and by -2 down.
    let svg = write(&checked);
    let gaps: Vec<&str> = svg
        .lines()
        .filter(|line| line.contains("class=\"jump\""))
        .collect();
    assert_eq!(
        gaps,
        [
            "<path class=\"jump\" d=\"M11 8 L18 8\"/>",
            "<path class=\"jump\" d=\"M18 8 L18 15\"/>",
        ]
    );
}

/// Verifies: REQ-DIAGRAM-29. Technique: partition. Oracle: reference.
#[test]
fn a_text_that_needs_escaping_reads_back_as_itself() {
    let (_, svg) = written();
    let root = read(&svg);
    let titles: Vec<&str> = all(&root)
        .iter()
        .filter(|element| element.name == "text")
        .map(|element| element.text.as_str())
        .collect();
    assert!(titles.contains(&"Storage <&> \"quoted\""), "{titles:?}");
    assert!(titles.contains(&"nightly, 02:00"));
}
