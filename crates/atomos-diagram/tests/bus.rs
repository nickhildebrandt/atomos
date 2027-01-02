// SPDX-License-Identifier: Apache-2.0

//! The network plan's bus layout: the office plan drawn as its approved
//! figure, the boundaries of a plan -- an empty network, a site with no
//! router, a machine on every network, rows that wrap, sites side by side
//! and in rows -- and generated plans held to the plan they were drawn
//! from: every machine and network drawn once, every stub ending on its
//! bus, the check passed.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use atomos_diagram::bus::{
    self, Inconsistent, LONGEST_NAME, Machine, Network, Options, Plan, Reach, Site, Undrawable,
};
use atomos_diagram::check::{Checked, Rule};
use atomos_diagram::drawing::{
    Drawing, ElementId, End, Kind, Line, Link, MARGIN, Meaning, NoId, Node,
};
use atomos_diagram::geometry::{Length, Point, Rectangle};
use atomos_diagram::svg;
use atomos_diagram::text::{self, Role, Setting, Style, Text};
use atomos_ip_address::Prefix;
use atomos_testkit::golden;
use proptest::prelude::{Strategy, prop_assert_eq, proptest};

use common::{BOUND, id};

fn site(name: &str, heading: &str) -> Site {
    Site {
        name: name.to_owned(),
        heading: heading.to_owned(),
        meanings: BTreeSet::new(),
        link: Some(Link::to(id(&format!("site-{name}")))),
    }
}

fn network(name: &str, reach: Reach, vlan: Option<u16>, prefixes: &[&str]) -> Network {
    Network {
        name: name.to_owned(),
        reach,
        vlan,
        prefixes: prefixes
            .iter()
            .map(|prefix| {
                Prefix::try_from((*prefix).to_owned())
                    .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)))
            })
            .collect(),
        title: None,
        detail: None,
        meanings: BTreeSet::new(),
        link: Some(Link::to(id(&format!("network-{name}")))),
    }
}

fn provider(name: &str, site: &str, title: &str, detail: &str) -> Network {
    let mut line = network(name, Reach::Provider(site.to_owned()), None, &[]);
    line.title = Some(title.to_owned());
    line.detail = Some(detail.to_owned());
    line.meanings.insert(Meaning::External);
    line
}

fn machine(name: &str, site: &str, role: &str, networks: &[&str]) -> Machine {
    let mut meanings = BTreeSet::new();
    meanings.insert(Meaning::Atomos);
    Machine {
        name: name.to_owned(),
        site: site.to_owned(),
        role: role.to_owned(),
        router: false,
        networks: networks
            .iter()
            .map(|network| (*network).to_owned())
            .collect(),
        meanings,
        link: Some(Link::to(id(&format!("machine-{name}")))),
    }
}

fn router(name: &str, site: &str, role: &str, networks: &[&str]) -> Machine {
    Machine {
        router: true,
        ..machine(name, site, role, networks)
    }
}

fn plan(sites: Vec<Site>, networks: Vec<Network>, machines: Vec<Machine>) -> Plan {
    Plan::new(sites, networks, machines)
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)))
}

/// The office example grown into a managed project of two sites and 30
/// machines: the plan of the spike the engine's layouts were measured on.
#[expect(
    clippy::too_many_lines,
    reason = "one fixture, the plan read whole as the spike drew it"
)]
fn office() -> Plan {
    let berlin_all = [
        "wan-fibre",
        "wan-lte",
        "management",
        "servers",
        "staff",
        "printers",
        "guests",
        "sitelink",
    ];
    let mut sitelink = network("sitelink", Reach::Between, None, &["10.255.0.0/29"]);
    sitelink.title = Some("Site link (WireGuard)".to_owned());
    sitelink.detail = Some("over the internet lines".to_owned());
    let own = |name: &str, vlan: u16, v4: &str, v6: &str| {
        network(
            name,
            Reach::Site("berlin".to_owned()),
            Some(vlan),
            &[v4, v6],
        )
    };
    let mut machines = vec![
        router("gw01", "berlin", "Router (active)", &berlin_all),
        router("gw02", "berlin", "Router (standby, VRRP)", &berlin_all),
    ];
    for plane in ["plane01", "plane02", "plane03"] {
        machines.push(machine(
            plane,
            "berlin",
            "Management Plane",
            &["management", "servers"],
        ));
    }
    machines.push(machine("files", "berlin", "File server", &["servers"]));
    machines.push(machine(
        "hub01",
        "berlin",
        "Backup hub",
        &["management", "servers"],
    ));
    machines.push(machine(
        "intranet",
        "berlin",
        "Intranet and database",
        &["servers"],
    ));
    machines.push(machine("kiosk01", "berlin", "Lobby kiosk", &["guests"]));
    for number in 1..=12 {
        machines.push(machine(
            &format!("ws{number:02}"),
            "berlin",
            "Workstation",
            &["staff"],
        ));
    }
    for number in 13..=16 {
        machines.push(machine(
            &format!("nb{number}"),
            "berlin",
            "Laptop",
            &["staff"],
        ));
    }
    machines.push(router(
        "gw11",
        "potsdam",
        "Router",
        &["wan-vdsl", "staff-potsdam", "sitelink"],
    ));
    for name in ["ws17", "ws18", "ws19"] {
        machines.push(machine(name, "potsdam", "Workstation", &["staff-potsdam"]));
    }
    machines.push(machine("nb20", "potsdam", "Laptop", &["staff-potsdam"]));
    plan(
        vec![
            site("berlin", "Berlin (head office) \u{b7} Serverraum 0.12"),
            site("potsdam", "Potsdam (branch) \u{b7} Technikschrank Flur 1"),
        ],
        vec![
            provider(
                "wan-fibre",
                "berlin",
                "Fibre line (PPPoE)",
                "provider line 1, 1000/500 Mbit/s",
            ),
            provider(
                "wan-lte",
                "berlin",
                "LTE backup line",
                "provider line 2, 150/50 Mbit/s",
            ),
            own("management", 99, "10.10.99.0/24", "fd4e:1a2b:3c4d:99::/64"),
            own("servers", 20, "10.10.20.0/24", "fd4e:1a2b:3c4d:20::/64"),
            own("staff", 10, "10.10.10.0/24", "fd4e:1a2b:3c4d:10::/64"),
            own("printers", 40, "10.10.40.0/24", "fd4e:1a2b:3c4d:40::/64"),
            own("guests", 30, "10.10.30.0/24", "fd4e:1a2b:3c4d:30::/64"),
            sitelink,
            provider(
                "wan-vdsl",
                "potsdam",
                "VDSL line (PPPoE)",
                "provider line 3, 250/40 Mbit/s",
            ),
            network(
                "staff-potsdam",
                Reach::Site("potsdam".to_owned()),
                Some(10),
                &["10.20.10.0/24", "fd4e:1a2b:3c4d:1010::/64"],
            ),
        ],
        machines,
    )
}

fn drawn(plan: &Plan, aggregate: bool) -> Drawing {
    let options = Options {
        bound: Length::whole(BOUND),
        aggregate,
    };
    bus::layout(plan, id("plan"), id("plan-caption"), &options)
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)))
}

fn checked(plan: &Plan, aggregate: bool) -> Checked {
    drawn(plan, aggregate)
        .check()
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)))
}

fn steps(point: Point) -> (i64, i64) {
    (i64::from(point.x.in_steps()), i64::from(point.y.in_steps()))
}

/// Whether `point` lies on `line`'s way.
fn on_line(point: Point, line: &Line) -> bool {
    let (x, y) = steps(point);
    line.path().windows(2).any(|two| {
        let ((ax, ay), (bx, by)) = (steps(two[0]), steps(two[1]));
        (bx - ax) * (y - ay) == (by - ay) * (x - ax)
            && x >= ax.min(bx)
            && x <= ax.max(bx)
            && y >= ay.min(by)
            && y <= ay.max(by)
    })
}

/// Whether `point` lies on `rectangle`'s edge.
fn on_edge(point: Point, rectangle: &Rectangle) -> bool {
    let across = point.x >= rectangle.left() && point.x <= rectangle.right();
    let down = point.y >= rectangle.top() && point.y <= rectangle.bottom();
    (across && (point.y == rectangle.top() || point.y == rectangle.bottom()))
        || (down && (point.x == rectangle.left() || point.x == rectangle.right()))
}

/// The network a bus, a wrap, a rise or a tunnel draws, by its id.
fn network_of(line: &ElementId) -> Option<String> {
    let word = line.word();
    if let Some(name) = word
        .strip_prefix("network-")
        .or_else(|| word.strip_prefix("rise-"))
    {
        return Some(name.to_owned());
    }
    let wrap = word.strip_prefix("wrap-")?;
    let (name, number) = wrap.rsplit_once('-')?;
    number.parse::<usize>().ok().map(|_| name.to_owned())
}

/// What the specification aggregates machines by: their site, their
/// networks, their role and their meanings, and the name of a machine kept
/// alone -- a router, or any machine when nothing is aggregated.
type Alike<'p> = (
    &'p str,
    BTreeSet<&'p str>,
    &'p str,
    BTreeSet<Meaning>,
    Option<&'p str>,
);

/// `drawing` held to `plan`, which it was drawn from: every network drawn
/// by one line of its own, every machine by one box -- or by the one box
/// of the group the specification puts it in (its site, networks, role and
/// meanings alike, a router alone), named by its first member and counting
/// its members --, every line
/// from a box or a bar ending on the box and on its bus, and every box
/// reaching exactly its machine's networks.
#[expect(
    clippy::too_many_lines,
    reason = "one oracle, each of its conditions read against the plan in turn"
)]
fn judged(plan: &Plan, drawing: &Drawing, aggregate: bool) -> Result<(), String> {
    let lines: BTreeMap<&ElementId, &Line> = drawing
        .lines()
        .iter()
        .map(|line| (&line.id, line))
        .collect();
    let nodes: BTreeMap<&ElementId, &Node> = drawing
        .nodes()
        .iter()
        .map(|node| (&node.id, node))
        .collect();
    for network in plan.networks() {
        let drawn: Vec<&Line> = drawing
            .lines()
            .iter()
            .filter(|line| line.id.word() == format!("network-{}", network.name))
            .collect();
        let kind = if network.reach == Reach::Between {
            Kind::Tunnel
        } else {
            Kind::Bus
        };
        if drawn.len() != 1 || drawn[0].kind != kind {
            return Err(format!(
                "the network {} is drawn {} times",
                network.name,
                drawn.len()
            ));
        }
    }
    let mut reached: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for line in drawing.lines() {
        let word = line.id.word();
        let path = line.path();
        let (Some(start), Some(finish)) = (path.first().copied(), path.last().copied()) else {
            return Err(format!("{word} has no way"));
        };
        if word.starts_with("network-") {
            // A bus ending on a bar.
            let network = network_of(&line.id).unwrap_or_default();
            for (end, point) in [(&line.from.element, start), (&line.to.element, finish)] {
                let Some(end) = end else {
                    continue;
                };
                let Some(node) = nodes.get(end) else {
                    return Err(format!("{word} ends on {end}, no box"));
                };
                if !on_edge(point, &node.rectangle) {
                    return Err(format!("{word} does not end on {end}"));
                }
                reached
                    .entry(end.word().to_owned())
                    .or_default()
                    .insert(network.clone());
            }
            continue;
        }
        if !(word.starts_with("stub-") || word.starts_with("uplink-")) {
            continue;
        }
        let (Some(from), Some(to)) = (&line.from.element, &line.to.element) else {
            return Err(format!("{word} has an open end"));
        };
        let held = match (
            nodes.get(from),
            lines.get(from),
            nodes.get(to),
            lines.get(to),
        ) {
            (Some(node), _, _, Some(bus)) => {
                on_edge(start, &node.rectangle) && on_line(finish, bus)
            }
            (_, Some(bus), Some(node), _) => {
                on_line(start, bus) && on_edge(finish, &node.rectangle)
            }
            _ => false,
        };
        if !held {
            return Err(format!("{word} does not end on what it joins"));
        }
        if let (Some(_), Some(network)) = (nodes.get(from), network_of(to)) {
            reached
                .entry(from.word().to_owned())
                .or_default()
                .insert(network);
        }
    }
    // The boxes the specification asks for: aggregated, one a site's
    // machines alike in their networks, role and meanings, a router alone;
    // else one a machine. Each named by its first member, with its count.
    let mut alike: BTreeMap<Alike, Vec<&str>> = BTreeMap::new();
    for machine in plan.machines() {
        let networks: BTreeSet<&str> = machine.networks.iter().map(String::as_str).collect();
        let alone = (machine.router || !aggregate).then_some(machine.name.as_str());
        alike
            .entry((
                machine.site.as_str(),
                networks,
                machine.role.as_str(),
                machine.meanings.clone(),
                alone,
            ))
            .or_default()
            .push(machine.name.as_str());
    }
    let wanted_boxes: BTreeMap<String, usize> = alike
        .into_values()
        .map(|mut members| {
            members.sort_unstable();
            let word = if members.len() == 1 {
                format!("machine-{}", members[0])
            } else {
                format!("group-{}", members[0])
            };
            (word, members.len())
        })
        .collect();
    let mut drawn_boxes: BTreeMap<String, usize> = BTreeMap::new();
    for node in drawing.nodes() {
        let word = node.id.word();
        let (first, count) = if let Some(name) = word.strip_prefix("machine-") {
            (name.to_owned(), 1)
        } else if let Some(name) = word.strip_prefix("group-") {
            let title = node
                .texts
                .first()
                .map_or_else(String::new, ToString::to_string);
            let count = title
                .rsplit_once('(')
                .and_then(|(_, count)| count.trim_end_matches(')').parse::<usize>().ok())
                .unwrap_or(0);
            (name.to_owned(), count)
        } else {
            continue;
        };
        drawn_boxes.insert(word.to_owned(), count);
        let Some(machine) = plan.machines().iter().find(|machine| machine.name == first) else {
            return Err(format!("{word} draws no machine of the plan"));
        };
        let wanted: BTreeSet<String> = machine.networks.iter().cloned().collect();
        let got = reached.get(word).cloned().unwrap_or_default();
        if got != wanted {
            return Err(format!("{word} reaches {got:?}, not {wanted:?}"));
        }
    }
    if drawn_boxes != wanted_boxes {
        return Err(format!(
            "the boxes drawn {drawn_boxes:?} are not the boxes the plan asks for {wanted_boxes:?}"
        ));
    }
    Ok(())
}

/// Whether a line that jumps is in every crossing of `checked`: buses,
/// wraps and networks between sites never jump, so none of them crosses
/// another, and nothing crosses a line that does not jump.
fn jumped(checked: &Checked) -> Result<(), String> {
    let jumps: BTreeMap<&ElementId, bool> = checked
        .drawing()
        .lines()
        .iter()
        .map(|line| (&line.id, line.jumps))
        .collect();
    for crossing in checked.crossings() {
        let (one, two) = &crossing.lines;
        let jumping = jumps.get(one) == Some(&true) || jumps.get(two) == Some(&true);
        if !jumping {
            return Err(format!(
                "{} and {} cross, neither jumping",
                one.word(),
                two.word()
            ));
        }
    }
    Ok(())
}

/// Verifies: REQ-DIAGRAM-34, REQ-DIAGRAM-38. Technique: scenario. Oracle: approved.
#[test]
fn the_office_plan_is_its_approved_figure() {
    for (aggregate, name) in [
        (false, "office-plan.svg"),
        (true, "office-plan-aggregated.svg"),
    ] {
        let plan = office();
        assert_eq!(judged(&plan, &drawn(&plan, aggregate), aggregate), Ok(()));
        let checked = checked(&plan, aggregate);
        golden::held(
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("tests/golden/svg")
                .join(name),
            svg::write(&checked),
        );
    }
}

/// Verifies: REQ-DIAGRAM-36. Technique: scenario. Oracle: specification.
#[test]
fn the_office_plan_s_one_crossing_is_the_lte_line_jumping_the_fibre_bus() {
    // Two routers both on two provider lines and the site link: K3,3, one
    // crossing at least -- and the drawing has exactly one, made by a line
    // that jumps.
    for aggregate in [false, true] {
        let checked = checked(&office(), aggregate);
        let crossings: Vec<(&str, &str)> = checked
            .crossings()
            .iter()
            .map(|crossing| (crossing.lines.0.word(), crossing.lines.1.word()))
            .collect();
        let mut pair: Vec<&str> = crossings
            .iter()
            .flat_map(|(one, two)| [*one, *two])
            .collect();
        pair.sort_unstable();
        assert_eq!(
            pair,
            ["network-wan-fibre", "uplink-wan-lte"],
            "{crossings:?}"
        );
        let jumping: Vec<&str> = checked
            .drawing()
            .lines()
            .iter()
            .filter(|line| line.jumps && pair.contains(&line.id.word()))
            .map(|line| line.id.word())
            .collect();
        assert_eq!(jumping, ["uplink-wan-lte"]);
        assert_eq!(jumped(&checked), Ok(()));
    }
}

/// Verifies: REQ-DIAGRAM-35. Technique: scenario. Oracle: specification.
#[test]
fn the_office_s_servers_and_management_are_neighbours_with_the_plane_between() {
    let drawing = drawn(&office(), false);
    let bus_y = |name: &str| {
        drawing
            .lines()
            .iter()
            .find(|line| line.id.word() == format!("network-{name}"))
            .map_or_else(|| panic!("no bus {name}"), |line| line.corners[0].y)
    };
    let mut order: Vec<(Length, &str)> = [
        "wan-fibre",
        "wan-lte",
        "management",
        "servers",
        "staff",
        "printers",
        "guests",
    ]
    .iter()
    .map(|name| (bus_y(name), *name))
    .collect();
    order.sort();
    let names: Vec<&str> = order.iter().map(|(_, name)| *name).collect();
    // Providers first; then the cheapest order, the first of equals by VLAN.
    assert_eq!(names[..2], ["wan-fibre", "wan-lte"]);
    let servers = names
        .iter()
        .position(|name| *name == "servers")
        .unwrap_or(0);
    let management = names
        .iter()
        .position(|name| *name == "management")
        .unwrap_or(0);
    assert_eq!(servers.abs_diff(management), 1, "{names:?}");
    let plane = drawing
        .nodes()
        .iter()
        .find(|node| node.id.word() == "machine-plane01")
        .map_or_else(Rectangle::default, |node| node.rectangle);
    let (top, bottom) = (
        bus_y("servers").min(bus_y("management")),
        bus_y("servers").max(bus_y("management")),
    );
    assert!(plane.top() > top && plane.bottom() < bottom);
}

/// Verifies: REQ-DIAGRAM-34, REQ-DIAGRAM-37. Technique: boundary. Oracle: specification.
#[test]
fn many_machines_on_two_neighbouring_networks_wrap_between_them_on_the_rise() {
    // The office with a Management Plane of five and twelve servers more on
    // management and servers, each of a role of its own: unaggregated, they
    // stand in rows between the two buses that wrap, every line down ending
    // on the second bus's rise.
    let office = office();
    let mut machines = office.machines().to_vec();
    for number in 4..=5 {
        machines.push(machine(
            &format!("plane0{number}"),
            "berlin",
            "Management Plane",
            &["management", "servers"],
        ));
    }
    for number in 1..=12 {
        machines.push(machine(
            &format!("db{number:02}"),
            "berlin",
            &format!("Database {number}"),
            &["management", "servers"],
        ));
    }
    let plan = plan(
        office.sites().to_vec(),
        office.networks().to_vec(),
        machines,
    );
    let drawing = drawn(&plan, false);
    assert_eq!(judged(&plan, &drawing, false), Ok(()));
    let checked = drawing
        .clone()
        .check()
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    assert_eq!(jumped(&checked), Ok(()));
    let hanging: Vec<&Node> = drawing
        .nodes()
        .iter()
        .filter(|node| {
            let word = node.id.word();
            word.starts_with("machine-db") || word.starts_with("machine-plane")
        })
        .collect();
    assert_eq!(hanging.len(), 17);
    let tops: BTreeSet<Length> = hanging.iter().map(|node| node.rectangle.top()).collect();
    assert!(tops.len() > 1, "{tops:?}");
    let bus_y = |name: &str| {
        drawing
            .lines()
            .iter()
            .find(|line| line.id.word() == format!("network-{name}"))
            .map_or(Length::ZERO, |line| line.corners[0].y)
    };
    let (upper, lower) = (
        bus_y("management").min(bus_y("servers")),
        bus_y("management").max(bus_y("servers")),
    );
    assert!(
        hanging
            .iter()
            .all(|node| node.rectangle.top() > upper && node.rectangle.bottom() < lower)
    );
    let lower_name = if bus_y("servers") > bus_y("management") {
        "servers"
    } else {
        "management"
    };
    let rise = format!("rise-{lower_name}");
    let down: Vec<&Line> = drawing
        .lines()
        .iter()
        .filter(|line| {
            line.jumps
                && line
                    .from
                    .element
                    .as_ref()
                    .is_some_and(|from| hanging.iter().any(|node| node.id == *from))
        })
        .collect();
    assert_eq!(down.len(), 17);
    assert!(
        down.iter()
            .all(|line| { line.to.element.as_ref().is_some_and(|to| to.word() == rise) })
    );
}

/// Verifies: REQ-DIAGRAM-34, REQ-DIAGRAM-36, REQ-DIAGRAM-37. Technique: boundary. Oracle: specification.
#[test]
fn many_machines_on_networks_apart_hang_in_rows_that_wrap_each_line_in_a_lane() {
    // Sixteen machines on three of four networks, the second of them on
    // their way, each of a role of its own: they hang from the topmost in
    // rows that wrap, and each line down to a bus further keeps a lane of
    // its own, jumping the bus between.
    let lab = |name: &str| network(name, Reach::Site("lab".to_owned()), None, &[]);
    let mut machines = vec![
        machine("probe", "lab", "Probe", &["b"]),
        machine("cam", "lab", "Camera", &["a", "b"]),
    ];
    for number in 1..=16 {
        machines.push(machine(
            &format!("node{number:02}"),
            "lab",
            &format!("Node of kind {number}"),
            &["a", "c", "d"],
        ));
    }
    let plan = plan(
        vec![site("lab", "Lab")],
        vec![lab("a"), lab("b"), lab("c"), lab("d")],
        machines,
    );
    let drawing = drawn(&plan, false);
    assert_eq!(judged(&plan, &drawing, false), Ok(()));
    let checked = drawing
        .clone()
        .check()
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    assert_eq!(jumped(&checked), Ok(()));
    let tops: BTreeSet<Length> = drawing
        .nodes()
        .iter()
        .filter(|node| node.id.word().starts_with("machine-node"))
        .map(|node| node.rectangle.top())
        .collect();
    assert!(tops.len() > 1, "{tops:?}");
    // The lanes: the last corners of the lines down to buses further, all
    // apart across.
    let lanes: Vec<Length> = drawing
        .lines()
        .iter()
        .filter(|line| {
            line.jumps
                && line.corners.len() == 4
                && line
                    .from
                    .element
                    .as_ref()
                    .is_some_and(|from| from.word().starts_with("machine-node"))
        })
        .filter_map(|line| line.corners.last().map(|corner| corner.x))
        .collect();
    let apart: BTreeSet<Length> = lanes.iter().copied().collect();
    assert_eq!(lanes.len(), 16, "{lanes:?}");
    assert_eq!(apart.len(), lanes.len());
}

/// Verifies: REQ-DIAGRAM-38. Technique: partition. Oracle: specification.
#[test]
fn aggregation_keeps_the_backup_hub_apart_from_the_management_plane() {
    let drawing = drawn(&office(), true);
    let titles: BTreeSet<String> = drawing
        .nodes()
        .iter()
        .filter_map(|node| node.texts.first().map(ToString::to_string))
        .collect();
    for title in [
        "hub01",
        "plane01\u{2013}plane03 (3)",
        "ws01\u{2013}ws12 (12)",
        "nb13\u{2013}nb16 (4)",
        "ws17\u{2013}ws19 (3)",
        "files",
    ] {
        assert!(titles.contains(title), "{title}: {titles:?}");
    }
    // A group leads nowhere; a machine to its section.
    for node in drawing
        .nodes()
        .iter()
        .filter(|node| node.id.word() != "internet")
    {
        assert_eq!(
            node.link.is_some(),
            !node.id.word().starts_with("group-"),
            "{}",
            node.id
        );
    }
}

/// Verifies: REQ-DIAGRAM-34, REQ-DIAGRAM-39. Technique: boundary. Oracle: specification.
#[test]
fn an_empty_network_and_a_site_with_no_router_are_drawn_with_free_ends() {
    let plan = plan(
        vec![site("lab", "Lab")],
        vec![
            network("empty", Reach::Site("lab".to_owned()), None, &[]),
            Network {
                title: Some("Bench".to_owned()),
                detail: Some("the lab's bench".to_owned()),
                ..network(
                    "bench",
                    Reach::Site("lab".to_owned()),
                    Some(7),
                    &["192.0.2.0/24", "2001:db8::/64"],
                )
            },
        ],
        vec![machine("probe", "lab", "Probe", &["bench"])],
    );
    let drawing = drawn(&plan, false);
    assert_eq!(judged(&plan, &drawing, false), Ok(()));
    for line in drawing.lines().iter().filter(|line| line.kind == Kind::Bus) {
        assert_eq!(
            (line.from.element.as_ref(), line.to.element.as_ref()),
            (None, None)
        );
    }
    let empty_on = drawing
        .lines()
        .iter()
        .filter(|line| {
            line.to
                .element
                .as_ref()
                .is_some_and(|end| end.word() == "network-empty")
        })
        .count();
    assert_eq!(empty_on, 0);
    // Its name, VLAN and title on the first line, its prefixes and detail
    // on the second, below it.
    let label: Vec<(String, Length)> = drawing
        .lines()
        .iter()
        .find(|line| line.id.word() == "network-bench")
        .map_or_else(Vec::new, |line| {
            line.labels
                .iter()
                .map(|text| (text.to_string(), text.baseline().y))
                .collect()
        });
    let said: Vec<&str> = label.iter().map(|(text, _)| text.as_str()).collect();
    assert_eq!(
        said,
        [
            "bench",
            "VLAN 7",
            "Bench",
            "192.0.2.0/24 \u{b7} 2001:db8::/64",
            "the lab's bench"
        ]
    );
    let baselines: BTreeSet<Length> = label.iter().map(|(_, y)| *y).collect();
    assert_eq!(baselines.len(), 2, "{label:?}");
    assert!(label[0].1 == label[2].1 && label[2].1 < label[3].1 && label[3].1 == label[4].1);
    drawing
        .check()
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
}

/// Verifies: REQ-DIAGRAM-38. Technique: partition. Oracle: specification.
#[test]
fn the_oracle_refuses_a_group_the_specification_does_not_make() {
    // The office drawn aggregated, held to a plan in which the backup hub
    // has the planes' role: the plan asks for one box of four, the drawing
    // has the hub apart -- the counts add up all the same.
    let drawing = drawn(&office(), true);
    let machines: Vec<Machine> = office()
        .machines()
        .iter()
        .map(|machine| {
            let mut machine = machine.clone();
            if machine.name == "hub01" {
                machine.role = "Management Plane".to_owned();
            }
            machine
        })
        .collect();
    let office = office();
    let renamed = plan(
        office.sites().to_vec(),
        office.networks().to_vec(),
        machines,
    );
    assert_eq!(judged(&office, &drawing, true), Ok(()));
    let refusal = judged(&renamed, &drawing, true).err().unwrap_or_default();
    assert!(refusal.contains("group-hub01"), "{refusal}");
}

/// Verifies: REQ-DIAGRAM-38. Technique: partition. Oracle: specification.
#[test]
fn routers_alike_beside_the_bars_are_never_aggregated() {
    let lab = |name: &str| network(name, Reach::Site("lab".to_owned()), None, &[]);
    let plan = plan(
        vec![site("lab", "Lab")],
        vec![lab("first"), lab("second")],
        vec![
            router("gw1", "lab", "Router", &["first", "second"]),
            router("gw2", "lab", "Router", &["first", "second"]),
            router("lab1", "lab", "Lab router", &["second"]),
            router("lab2", "lab", "Lab router", &["second"]),
            machine("pc1", "lab", "Workstation", &["second"]),
            machine("pc2", "lab", "Workstation", &["second"]),
        ],
    );
    let drawing = drawn(&plan, true);
    assert_eq!(judged(&plan, &drawing, true), Ok(()));
    let boxes: BTreeSet<&str> = drawing.nodes().iter().map(|node| node.id.word()).collect();
    assert_eq!(
        boxes,
        BTreeSet::from([
            "machine-gw1",
            "machine-gw2",
            "group-pc1",
            "machine-lab1",
            "machine-lab2"
        ])
    );
}

/// Verifies: REQ-DIAGRAM-34. Technique: boundary. Oracle: specification.
#[test]
fn a_bus_a_bar_does_not_join_ends_short_of_it() {
    let lab = |name: &str| network(name, Reach::Site("lab".to_owned()), None, &[]);
    let plan = plan(
        vec![site("lab", "Lab")],
        vec![lab("first"), lab("second")],
        vec![
            router("gw1", "lab", "Router", &["first", "second"]),
            router("gw2", "lab", "Router", &["first"]),
        ],
    );
    let drawing = drawn(&plan, false);
    assert_eq!(judged(&plan, &drawing, false), Ok(()));
    let ends = |word: &str| {
        drawing
            .lines()
            .iter()
            .find(|line| line.id.word() == word)
            .map(|line| {
                let words = |end: &End| end.element.as_ref().map(|id| id.word().to_owned());
                (words(&line.from), words(&line.to))
            })
    };
    let (gw1, gw2) = (
        Some("machine-gw1".to_owned()),
        Some("machine-gw2".to_owned()),
    );
    assert_eq!(ends("network-first"), Some((gw1.clone(), gw2)));
    assert_eq!(ends("network-second"), Some((gw1, None)));
    let gw2_left = drawing
        .nodes()
        .iter()
        .find(|node| node.id.word() == "machine-gw2")
        .map(|node| node.rectangle.left());
    let second_right = drawing
        .lines()
        .iter()
        .find(|line| line.id.word() == "network-second")
        .and_then(|line| line.corners.iter().map(|corner| corner.x).max());
    assert!(
        second_right
            .zip(gw2_left)
            .is_some_and(|(end, bar)| end < bar),
        "{second_right:?} {gw2_left:?}"
    );
    drawing
        .check()
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
}

/// Verifies: REQ-DIAGRAM-34. Technique: boundary. Oracle: specification.
#[test]
fn a_machine_on_every_network_reaches_each_by_a_line_of_its_own() {
    let networks = ["uplink", "a", "b", "c"];
    let mut machines = vec![machine("hub", "s", "Hub", &networks)];
    machines.push(machine("one", "s", "Client", &["b"]));
    let mut all = vec![provider("uplink", "s", "Fibre", "line 1")];
    for name in ["a", "b", "c"] {
        all.push(network(name, Reach::Site("s".to_owned()), None, &[]));
    }
    let plan = plan(vec![site("s", "Site")], all, machines);
    let drawing = drawn(&plan, false);
    assert_eq!(judged(&plan, &drawing, false), Ok(()));
    let stubs: Vec<&Line> = drawing
        .lines()
        .iter()
        .filter(|line| line.id.word().starts_with("stub-hub-"))
        .collect();
    assert_eq!(stubs.len(), 4);
    // Its first line joins the bus above and does not jump; those down do.
    assert_eq!(stubs.iter().filter(|line| line.jumps).count(), 3);
    let checked = drawing
        .check()
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    // Three lines down past 0, 1 and 2 buses each: three crossings.
    let crossed = checked
        .crossings()
        .iter()
        .filter(|crossing| {
            crossing.lines.0.word().starts_with("stub-hub")
                || crossing.lines.1.word().starts_with("stub-hub")
        })
        .count();
    assert_eq!(crossed, 3);
}

/// Verifies: REQ-DIAGRAM-37. Technique: boundary. Oracle: specification.
#[test]
fn rows_wrap_below_the_bus_first_then_above_then_on_wraps_read_left_to_right() {
    let names: Vec<String> = (0..60).map(|number| format!("pc{number:02}")).collect();
    let machines: Vec<Machine> = names
        .iter()
        .map(|name| machine(name, "s", "Workstation", &["office"]))
        .chain([router("gw", "s", "Router", &["office"])])
        .collect();
    let plan = plan(
        vec![site("s", "Site")],
        vec![network(
            "office",
            Reach::Site("s".to_owned()),
            Some(10),
            &["10.0.0.0/24"],
        )],
        machines,
    );
    let drawing = drawn(&plan, false);
    assert_eq!(judged(&plan, &drawing, false), Ok(()));
    let bus = drawing
        .lines()
        .iter()
        .find(|line| line.id.word() == "network-office")
        .map_or(Length::ZERO, |line| line.corners[0].y);
    let boxes: Vec<(String, Rectangle)> = names
        .iter()
        .filter_map(|name| {
            drawing
                .nodes()
                .iter()
                .find(|node| node.id.word() == format!("machine-{name}"))
                .map(|node| (name.clone(), node.rectangle))
        })
        .collect();
    assert_eq!(boxes.len(), 60);
    // Rows in reading order: below the bus, above it, then the wraps, each
    // left to right.
    let row_of = |rectangle: &Rectangle| rectangle.top();
    let mut rows: Vec<Length> = boxes
        .iter()
        .map(|(_, rectangle)| row_of(rectangle))
        .collect();
    rows.dedup();
    assert!(rows.len() >= 4, "{rows:?}");
    assert!(rows[0] > bus && rows[1] < bus, "{rows:?}");
    assert!(rows[2..].windows(2).all(|two| two[0] < two[1]) && rows[2] > rows[0]);
    for two in boxes.windows(2) {
        if row_of(&two[0].1) == row_of(&two[1].1) {
            assert!(
                two[0].1.right() < two[1].1.left(),
                "{} {}",
                two[0].0,
                two[1].0
            );
        }
    }
    let wraps = drawing
        .lines()
        .iter()
        .filter(|line| line.id.word().starts_with("wrap-office-"))
        .count();
    assert_eq!(wraps, rows.len() - 2);
    drawing
        .check()
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
}

/// A plan of `count` sites in a chain, each `width` machines wide on its
/// own network, its router on the site link and the site's provider line.
fn chain(count: usize, width: usize) -> Plan {
    let mut sites = Vec::new();
    let mut networks = vec![network("link", Reach::Between, None, &["10.255.0.0/29"])];
    let mut machines = Vec::new();
    for number in 0..count {
        let name = format!("s{number}");
        sites.push(site(&name, &format!("Site {number}")));
        networks.push(network(
            &format!("lan{number}"),
            Reach::Site(name.clone()),
            None,
            &[],
        ));
        networks.push(provider(&format!("wan{number}"), &name, "Line", "provider"));
        machines.push(router(
            &format!("gw{number}"),
            &name,
            "Router",
            &[&format!("lan{number}"), &format!("wan{number}"), "link"],
        ));
        for host in 0..width {
            machines.push(machine(
                &format!("h{number}x{host}"),
                &name,
                "Host",
                &[&format!("lan{number}")],
            ));
        }
    }
    plan(sites, networks, machines)
}

/// Verifies: REQ-DIAGRAM-36. Technique: boundary. Oracle: specification.
#[test]
fn narrow_sites_stand_side_by_side_and_wide_ones_in_rows() {
    let tops = |drawing: &Drawing| -> Vec<Length> {
        drawing
            .clusters()
            .iter()
            .map(|cluster| cluster.rectangle.top())
            .collect()
    };
    let narrow = chain(2, 1);
    let drawing = drawn(&narrow, false);
    assert_eq!(judged(&narrow, &drawing, false), Ok(()));
    let side_by_side = tops(&drawing);
    assert_eq!(side_by_side[0], side_by_side[1]);
    drawing
        .check()
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    let wide = chain(2, 9);
    let drawing = drawn(&wide, false);
    assert_eq!(judged(&wide, &drawing, false), Ok(()));
    let rows = tops(&drawing);
    assert!(rows[0] < rows[1]);
    drawing
        .check()
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
}

/// Verifies: REQ-DIAGRAM-36. Technique: boundary. Oracle: specification.
#[test]
fn a_network_between_sites_further_than_the_next_row_runs_down_a_riser() {
    let plan = chain(3, 9);
    let drawing = drawn(&plan, false);
    assert_eq!(judged(&plan, &drawing, false), Ok(()));
    let link = drawing
        .lines()
        .iter()
        .find(|line| line.id.word() == "network-link")
        .unwrap_or_else(|| panic!("no link"));
    assert_eq!(link.kind, Kind::Tunnel);
    assert_eq!(link.corners.len(), 3);
    let to_riser = drawing
        .lines()
        .iter()
        .find(|line| line.id.word() == "stub-gw2-2")
        .map(|line| line.corners.len());
    assert_eq!(to_riser, Some(3));
    drawing
        .check()
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
}

/// The line boxes of the labels of the networks between sites `drawing`
/// draws.
fn labels_between_sites(drawing: &Drawing) -> Vec<Rectangle> {
    drawing
        .lines()
        .iter()
        .filter(|line| line.kind == Kind::Tunnel)
        .flat_map(|line| line.labels.iter().map(Text::line_box))
        .collect()
}

/// Whether every upright piece of every stub of `drawing` that runs across
/// one of `labels`' heights keeps 6 pixels from it (REQ-DIAGRAM-40).
fn stubs_clear_of(drawing: &Drawing, labels: &[Rectangle]) -> Result<(), String> {
    let clearance = Length::whole(6);
    for line in drawing.lines() {
        if !line.id.word().starts_with("stub-") {
            continue;
        }
        for piece in line.path().windows(2) {
            let (x, top, bottom) = (
                piece[0].x,
                piece[0].y.min(piece[1].y),
                piece[0].y.max(piece[1].y),
            );
            if piece[0].x != piece[1].x {
                continue;
            }
            for label in labels {
                let across = bottom > label.top() && top < label.bottom();
                let clear = x <= label.left() - clearance || x >= label.right() + clearance;
                if across && !clear {
                    return Err(format!("{} at {x:?} passes {label:?}", line.id.word()));
                }
            }
        }
    }
    Ok(())
}

/// A title in the style of a label's, as wide as `least` pixels at least.
fn title_at_least(least: i32) -> String {
    let style = Style::new(Role::Label, Setting::Prose);
    let mut title = "Line".to_owned();
    while text::width(&title, style)
        .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)))
        < Length::whole(least)
    {
        title.push_str(" line");
    }
    title
}

/// Verifies: REQ-DIAGRAM-40. Technique: boundary. Oracle: specification.
/// Escape: ESC-125.
#[test]
fn a_label_whose_rows_leave_no_stretch_between_stubs_has_one_past_them() {
    // The kept case of the generated plans'
    // every_generated_plan_is_drawn_whole_and_passes_the_check: a first site
    // of eleven machines -- the rows' whole width where they are not
    // aggregated --, and five sites of routers alone on one network between
    // sites, whose six stubs cross its channel closer together than its
    // label is wide.
    let parts: Parts = (
        6,
        vec![(0, 0), (0, 0)],
        vec![
            (1, 0, true),
            (1, 0, true),
            (3, 0, true),
            (5, 0, true),
            (4, 0, true),
            (2, 0, true),
        ],
        vec![(0, 0, 0, vec![0]); 11],
        vec![[0; 5]; 6],
    );
    let plan = generated(&parts);
    let most = Length::whole(BOUND) - MARGIN.times(2);
    for aggregate in [false, true] {
        let drawing = drawn(&plan, aggregate);
        assert_eq!(judged(&plan, &drawing, aggregate), Ok(()));
        let labels = labels_between_sites(&drawing);
        // Its name, VLAN and title; its prefixes and detail.
        assert_eq!(labels.len(), 5);
        // Every label lies within the bound, and every stub across its
        // lines keeps 6 pixels from them.
        for label in &labels {
            assert!(label.right() <= most, "{label:?} past the bound");
        }
        assert_eq!(stubs_clear_of(&drawing, &labels), Ok(()));
        drawing
            .check()
            .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)));
    }
}

/// Verifies: REQ-DIAGRAM-40. Technique: boundary. Oracle: specification.
/// Escape: ESC-125.
#[test]
fn a_label_a_site_too_wide_leaves_no_place_lies_past_every_stub_and_the_bound() {
    // Site a some 620 pixels wide by its own network's title, its two
    // routers bars at its left and right on the network between sites,
    // whose label is some 700 pixels wide: neither between the bars nor
    // past them is there room for it within the bound. Laid again with
    // every site and row short by that label's room, the rows may be some
    // 370 pixels wide, and site a is wider still by its title: the label
    // has no place within the bound even then.
    let mut lan = network("lan", Reach::Site("a".to_owned()), None, &[]);
    lan.title = Some(title_at_least(400));
    let mut link = network("link", Reach::Between, None, &[]);
    link.title = Some(title_at_least(680));
    let plan = plan(
        vec![site("a", "Site a"), site("b", "Site b")],
        vec![lan, link],
        vec![
            router("ra", "a", "Router", &["lan", "link"]),
            router("rz", "a", "Router", &["lan", "link"]),
            router("rb", "b", "Router", &["link"]),
        ],
    );
    let drawing = drawn(&plan, false);
    assert_eq!(judged(&plan, &drawing, false), Ok(()));
    let labels = labels_between_sites(&drawing);
    // Its end past the bound, and the whole of it past every stub across it.
    let most = Length::whole(BOUND) - MARGIN.times(2);
    let end = labels
        .iter()
        .map(Rectangle::right)
        .fold(Length::ZERO, Length::max);
    assert!(end > most, "{labels:?} within the bound");
    assert_eq!(stubs_clear_of(&drawing, &labels), Ok(()));
    // What the check says is that the figure is wider than its bound, and
    // nothing else.
    let refusal = drawing
        .check()
        .err()
        .unwrap_or_else(|| panic!("a figure wider than its bound passed the check"));
    let rules: BTreeSet<Rule> = refusal
        .findings
        .iter()
        .map(|finding| finding.rule)
        .collect();
    assert_eq!(rules, BTreeSet::from([Rule::WiderThanBound]));
}

/// Verifies: REQ-DIAGRAM-34. Technique: partition. Oracle: specification.
#[test]
fn a_machine_on_a_network_between_sites_that_is_no_bar_is_refused() {
    let refused = |machines: Vec<Machine>| {
        bus::layout(
            &plan(
                vec![site("a", "A"), site("b", "B")],
                vec![network("link", Reach::Between, None, &[])],
                machines,
            ),
            id("plan"),
            id("plan-caption"),
            &Options {
                bound: Length::whole(BOUND),
                aggregate: false,
            },
        )
    };
    let refusal = refused(vec![machine("pc", "a", "Workstation", &["link"])]);
    assert_eq!(
        refusal,
        Err(Undrawable::Unreached {
            machine: "pc".to_owned(),
            network: "link".to_owned(),
            site: "a".to_owned(),
        })
    );
    let said = refusal
        .err()
        .map_or_else(String::new, |refusal| atomos_error::said(&refusal));
    assert!(
        said.contains("of the site \"a\"")
            && said.contains("at most two routers of a site are on networks between sites"),
        "{said}"
    );
    // Two routers of a site on the link are its bars; a third is refused,
    // its site named.
    let routers = |count: usize| -> Vec<Machine> {
        (1..=count)
            .map(|number| router(&format!("gw{number}"), "b", "Router", &["link"]))
            .collect()
    };
    assert!(refused(routers(2)).is_ok());
    assert_eq!(
        refused(routers(3)).err(),
        Some(Undrawable::Unreached {
            machine: "gw3".to_owned(),
            network: "link".to_owned(),
            site: "b".to_owned(),
        })
    );
}

/// Verifies: REQ-DIAGRAM-34. Technique: partition. Oracle: specification.
#[test]
fn a_figure_that_cannot_be_made_says_why() {
    let unmeasurable = bus::layout(
        &plan(vec![site("a", "A\u{7}")], Vec::new(), Vec::new()),
        id("plan"),
        id("plan-caption"),
        &Options {
            bound: Length::whole(BOUND),
            aggregate: false,
        },
    );
    assert!(matches!(unmeasurable, Err(Undrawable::Unmeasurable(_))));
    // Each other text of the plan, alone unmeasurable: a network's on a
    // site, one between sites, a bar's and a box's.
    let bell = "x\u{7}";
    for case in 0..4 {
        let text = |number: usize| if case == number { bell } else { "x" };
        let mut lan = network("lan", Reach::Site("a".to_owned()), None, &[]);
        lan.title = Some(text(0).to_owned());
        let mut link = network("link", Reach::Between, None, &[]);
        link.title = Some(text(1).to_owned());
        let refusal = bus::layout(
            &plan(
                vec![site("a", "A"), site("b", "B")],
                vec![lan, link],
                vec![
                    router("ra", "a", text(2), &["lan", "link"]),
                    router("rb", "b", "Router", &["link"]),
                    machine("pc", "a", text(3), &["lan"]),
                ],
            ),
            id("plan"),
            id("plan-caption"),
            &Options {
                bound: Length::whole(BOUND),
                aggregate: false,
            },
        );
        assert!(
            matches!(refusal, Err(Undrawable::Unmeasurable(_))),
            "{case}: {refusal:?}"
        );
    }
    let said = |undrawable: &Undrawable| atomos_error::said(undrawable);
    let unnamed = Undrawable::from(NoId { id: "A".to_owned() });
    assert!(said(&unnamed).starts_with("an element of the figure cannot be named"));
    let duplicate = Undrawable::from(atomos_diagram::drawing::Duplicate {
        figure: id("plan"),
        id: id("a"),
    });
    assert!(said(&duplicate).starts_with("an element of the figure is named twice"));
    assert!(unmeasurable.err().is_some_and(|refusal| {
        said(&refusal).starts_with("a text of the plan cannot be drawn as measured")
    }));
}

/// Verifies: REQ-DIAGRAM-33. Technique: partition. Oracle: specification.
#[test]
fn a_plan_resolves_each_machine_s_networks_once_in_its_order() {
    let lab = |name: &str| network(name, Reach::Site("lab".to_owned()), None, &[]);
    let plan = plan(
        vec![site("lab", "Lab")],
        vec![lab("a"), lab("b"), lab("c")],
        vec![
            machine("one", "lab", "Probe", &["c", "a"]),
            machine("two", "lab", "Probe", &["b"]),
        ],
    );
    assert_eq!(plan.joined(0), [2, 0]);
    assert_eq!(plan.joined(1), [1]);
}

/// Verifies: REQ-DIAGRAM-33. Technique: partition. Oracle: specification.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one partition, a case each refusal, read whole"
)]
fn a_plan_that_does_not_hold_together_is_refused_naming_what() {
    let lan = || network("lan", Reach::Site("a".to_owned()), None, &[]);
    let refused = |sites: Vec<Site>, networks: Vec<Network>, machines: Vec<Machine>| {
        Plan::new(sites, networks, machines).err()
    };
    let long = "a".repeat(LONGEST_NAME + 1);
    for (case, wanted, words) in [
        (
            refused(
                vec![
                    site(&long[..LONGEST_NAME], "A"),
                    Site {
                        name: "Bad".to_owned(),
                        ..site("b", "B")
                    },
                ],
                Vec::new(),
                Vec::new(),
            ),
            Inconsistent::Unnamable {
                name: "Bad".to_owned(),
            },
            "cannot name",
        ),
        (
            refused(
                vec![site("a", "A")],
                vec![network(&long, Reach::Between, None, &[])],
                Vec::new(),
            ),
            Inconsistent::Unnamable { name: long.clone() },
            "at most 48",
        ),
        (
            refused(vec![site("a", "A"), site("a", "B")], Vec::new(), Vec::new()),
            Inconsistent::Twice {
                kind: "site",
                name: "a".to_owned(),
            },
            "two sites",
        ),
        (
            refused(
                vec![site("a", "A")],
                vec![network("lan", Reach::Provider("b".to_owned()), None, &[])],
                Vec::new(),
            ),
            Inconsistent::NoSite {
                name: "lan".to_owned(),
                site: "b".to_owned(),
            },
            "does not have",
        ),
        (
            refused(
                vec![site("a", "A")],
                vec![lan()],
                vec![machine("pc", "b", "PC", &["lan"])],
            ),
            Inconsistent::NoSite {
                name: "pc".to_owned(),
                site: "b".to_owned(),
            },
            "site \"b\"",
        ),
        (
            refused(
                vec![site("a", "A")],
                vec![lan()],
                vec![machine("pc", "a", "PC", &["wan"])],
            ),
            Inconsistent::NoNetwork {
                machine: "pc".to_owned(),
                network: "wan".to_owned(),
            },
            "network \"wan\"",
        ),
        (
            refused(
                vec![site("a", "A"), site("b", "B")],
                vec![lan()],
                vec![machine("pc", "b", "PC", &["lan"])],
            ),
            Inconsistent::Foreign {
                machine: "pc".to_owned(),
                network: "lan".to_owned(),
            },
            "another site",
        ),
        (
            refused(
                vec![site("a", "A")],
                vec![lan()],
                vec![machine("pc", "a", "PC", &["lan", "lan"])],
            ),
            Inconsistent::Repeated {
                machine: "pc".to_owned(),
                network: "lan".to_owned(),
            },
            "twice",
        ),
        (
            refused(
                vec![site("a", "A")],
                vec![lan()],
                vec![machine("pc", "a", "PC", &[])],
            ),
            Inconsistent::Unattached {
                machine: "pc".to_owned(),
            },
            "no network",
        ),
        (
            refused(
                vec![site("a", "A")],
                vec![lan()],
                vec![
                    machine("pc", "a", "PC", &["lan"]),
                    machine("pc", "a", "PC", &["lan"]),
                ],
            ),
            Inconsistent::Twice {
                kind: "machine",
                name: "pc".to_owned(),
            },
            "two machines",
        ),
    ] {
        assert_eq!(case.as_ref(), Some(&wanted));
        assert!(atomos_error::said(&wanted).contains(words), "{wanted:?}");
    }
    // What holds together is kept as given.
    let plan = plan(
        vec![site("a", "A")],
        vec![lan()],
        vec![machine("pc", "a", "PC", &["lan"])],
    );
    assert_eq!(
        (
            plan.sites().len(),
            plan.networks().len(),
            plan.machines().len()
        ),
        (1, 1, 1)
    );
}

/// The parts a generated plan is made from: its sites; its networks, each
/// by a kind and a site; its routers, each by its site, the networks of
/// its site it joins and whether it joins the networks between sites; its
/// machines, each by its site, its role and its networks.
type Parts = (
    usize,
    Vec<(u8, usize)>,
    Vec<(usize, u32, bool)>,
    Vec<(usize, usize, u8, Vec<usize>)>,
    Vec<[usize; 5]>,
);

fn parts() -> impl Strategy<Value = Parts> {
    use proptest::collection::vec;
    (1..=6_usize).prop_flat_map(|sites| {
        (
            proptest::strategy::Just(sites),
            vec((0..10_u8, 0..sites), 1..=20),
            vec(
                (0..sites, proptest::num::u32::ANY, proptest::bool::ANY),
                0..=3 * sites,
            ),
            vec(
                (0..sites, 0..4_usize, 0..12_u8, vec(0..20_usize, 1..=3)),
                1..=300,
            ),
            vec(proptest::array::uniform5(0..20_usize), sites),
        )
    })
}

/// The networks of a generated plan: a site link where the kind is 0 and
/// there are two sites or more, a provider line where it is 1 or 2, a
/// network of the site else -- network 0 always the first site's own.
fn generated_networks(sites: usize, kinds: &[(u8, usize)], site_names: &[String]) -> Vec<Network> {
    let mut networks = Vec::new();
    for (number, (kind, at)) in kinds.iter().enumerate() {
        let name = format!("n{number}");
        let site = site_names[*at].clone();
        let reach = match kind {
            _ if number == 0 => Reach::Site(site_names[0].clone()),
            0 if sites > 1 => Reach::Between,
            1 | 2 => Reach::Provider(site),
            _ => Reach::Site(site),
        };
        let vlan = u16::try_from(number).ok().filter(|vlan| vlan % 3 != 0);
        let prefix = format!("10.{number}.0.0/24");
        let mut network = network(
            &name,
            reach,
            vlan,
            &[&prefix, &format!("fd00:{number}::/64")],
        );
        if number % 4 == 1 {
            network.title = Some("Line".to_owned());
            network.detail = Some(format!("detail {number}"));
        }
        networks.push(network);
    }
    networks
}

/// A plan made of `parts`: a site link where the kind is 0 and there are two
/// sites or more, a provider line where it is 1 or 2, a network of the site
/// else -- network 0 always the first site's own; at most three routers a
/// site, two of them on the networks between sites (the decided limit).
/// A machine, where its site has networks of its own, is on one of them
/// (kinds 0 to 5), on the site's pair of its own networks (6 to 9) -- a
/// Management Plane of any size --, on the site's three (10), or on up to
/// three of its own picks, provider lines among them (11): as many machines
/// on several networks as the parts give.
fn generated((sites, kinds, routers, machines, patterns): &Parts) -> Plan {
    let site_names: Vec<String> = (0..*sites).map(|number| format!("s{number}")).collect();
    let networks = generated_networks(*sites, kinds, &site_names);
    let own = |site: &str| -> Vec<String> {
        networks
            .iter()
            .filter(|network| matches!(&network.reach, Reach::Site(at) | Reach::Provider(at) if at == site))
            .map(|network| network.name.clone())
            .collect()
    };
    let links: Vec<String> = networks
        .iter()
        .filter(|network| network.reach == Reach::Between)
        .map(|network| network.name.clone())
        .collect();
    let mut all = Vec::new();
    let mut per_site = vec![0; *sites];
    for (number, (at, mask, linked)) in routers.iter().enumerate() {
        if per_site[*at] == 3 {
            continue;
        }
        per_site[*at] += 1;
        let site = &site_names[*at];
        let mine = own(site);
        let mut joined: Vec<String> = mine
            .iter()
            .enumerate()
            .filter(|(bit, _)| mask >> (bit % 32) & 1 == 1)
            .map(|(_, name)| name.clone())
            .collect();
        if *linked && per_site[*at] <= 2 {
            joined.extend(links.iter().cloned());
        }
        if joined.is_empty() {
            joined.extend(mine.first().cloned());
        }
        if !joined.is_empty() {
            all.push(router(
                &format!("r{number}"),
                site,
                "Router",
                &joined.iter().map(String::as_str).collect::<Vec<_>>(),
            ));
        }
    }
    let roles = ["Workstation", "Laptop", "Server", "Printer"];
    for (number, (at, role, kind, picks)) in machines.iter().enumerate() {
        let site = &site_names[*at];
        let mine = own(site);
        if mine.is_empty() {
            continue;
        }
        // The site's patterns over its own networks, the providers' lines
        // left to its routers; a machine's own picks over all of them.
        let inside: Vec<&String> = mine
            .iter()
            .filter(|name| {
                networks.iter().any(|network| {
                    network.name == **name && network.reach == Reach::Site(site.clone())
                })
            })
            .collect();
        let pattern = &patterns[*at];
        let (chosen, from): (&[usize], Vec<&String>) = match kind {
            0..=5 => (&picks[..1], mine.iter().collect()),
            6..=9 if !inside.is_empty() => (&pattern[..2], inside),
            10 if !inside.is_empty() => (&pattern[2..], inside),
            _ => (picks, mine.iter().collect()),
        };
        let mut joined: Vec<&str> = Vec::new();
        for pick in chosen {
            let name = from[pick % from.len()].as_str();
            if !joined.contains(&name) {
                joined.push(name);
            }
        }
        all.push(machine(&format!("m{number}"), site, roles[*role], &joined));
    }
    plan(
        site_names
            .iter()
            .map(|name| site(name, &format!("Site {name}")))
            .collect(),
        networks,
        all,
    )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-DIAGRAM-34, REQ-DIAGRAM-36, REQ-DIAGRAM-38. Technique: property. Oracle: invariant.
    #[test]
    fn every_generated_plan_is_drawn_whole_and_passes_the_check(
        parts in parts(),
        aggregate in proptest::bool::ANY,
    ) {
        let plan = generated(&parts);
        let drawing = drawn(&plan, aggregate);
        prop_assert_eq!(judged(&plan, &drawing, aggregate), Ok(()));
        let checked = drawing.check().map_err(|refusal| atomos_error::said(&refusal));
        prop_assert_eq!(checked.as_ref().err(), None);
        prop_assert_eq!(checked.map(|checked| jumped(&checked)), Ok(Ok(())));
    }
}
