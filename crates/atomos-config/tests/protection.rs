// SPDX-License-Identifier: Apache-2.0

//! The protection matrix (Q-494, roadmap M5.69; STD-SEC-50): every
//! protection layer, for every topology the reference projects build, held
//! by claims each topology's machine derives and a stage-3 test boots --
//! and the manual's page of it, generated from the same.
//!
//! A cell is read off the claims a fixture's configuration derives
//! (`atomos_config::protection::holding`), never kept by hand: a layer that
//! applies and no claim holds fails here, as does a layer said not to apply
//! that claims hold. A topology not built yet, and a layer no claim holds
//! yet, name the roadmap row that builds them.

mod common;

use std::collections::BTreeMap;
use std::fmt::Write as _;

use atomos_config::expectations::traffic::Clear;
use atomos_config::expectations::{Check, Expectation, derive};
use atomos_config::openings::internet_reachable;
use atomos_config::protection::{Built, Layer, TOPOLOGIES, Topology, holding};
use atomos_config::schema::firewall::Port;

/// What one cell of the matrix is.
#[derive(Debug, PartialEq)]
enum Cell {
    /// The claims that hold it.
    Held(Vec<String>),
    /// The layer does not apply, and why.
    NotApplicable(&'static str),
    /// Not built yet: the roadmap row that builds the layer or the topology.
    Planned(&'static str),
}

/// Every configuration there is, by its project's directory and file.
fn by_name() -> BTreeMap<String, atomos_config::schema::Config> {
    common::configurations().into_iter().collect()
}

/// The cells of `topology`, layer by layer, its machine's claims read from
/// `configurations`.
fn cells_of(
    topology: &Topology,
    configurations: &BTreeMap<String, atomos_config::schema::Config>,
) -> Vec<(Layer, Cell)> {
    let derived: Option<Vec<Expectation>> = match topology.built {
        Built::Booted(fixture) => {
            let config = configurations
                .get(fixture.path())
                .unwrap_or_else(|| panic!("{fixture:?} is no fixture of the acceptance tests"));
            Some(derive(config))
        }
        Built::Planned(_) => None,
    };
    Layer::ALL
        .into_iter()
        .map(|layer| {
            let cell = match (&topology.built, layer.planned(), &derived) {
                (Built::Planned(row), _, _) => Cell::Planned(row),
                (_, Some(row), _) => Cell::Planned(row),
                (_, None, Some(claims)) => topology
                    .not_applicable
                    .iter()
                    .find(|(of, _)| *of == layer)
                    .map_or_else(
                        || Cell::Held(holding(claims, layer)),
                        |(_, why)| Cell::NotApplicable(why),
                    ),
                (_, None, None) => unreachable!("a booted topology derives its claims"),
            };
            (layer, cell)
        })
        .collect()
}

/// Verifies: STD-SEC-50. Technique: exhaustive.
/// Oracle: invariant (a layer that applies is held by a claim, one that does not by none).
#[test]
fn every_cell_of_a_built_topology_is_held_by_its_claims_or_says_why_not() {
    // Class: T.
    // Every protection layer correct in
    // every topology (Q-494), read off the claims each fixture's
    // configuration derives.
    let configurations = by_name();
    for topology in TOPOLOGIES {
        for (layer, cell) in cells_of(topology, &configurations) {
            match cell {
                Cell::Held(claims) => assert!(
                    !claims.is_empty(),
                    "{}: no claim holds {}; a claim, or a reason it does not apply",
                    topology.name,
                    layer.named()
                ),
                Cell::NotApplicable(_) => {
                    let Built::Booted(fixture) = topology.built else {
                        panic!(
                            "{}: a planned topology says nothing does not apply",
                            topology.name
                        );
                    };
                    let held = holding(&derive(&configurations[fixture.path()]), layer);
                    assert!(
                        held.is_empty(),
                        "{}: {} is said not to apply, and {held:?} hold it",
                        topology.name,
                        layer.named()
                    );
                }
                Cell::Planned(row) => assert!(
                    roadmap().contains(&format!("| {row} |")),
                    "{row} is no row of the roadmap"
                ),
            }
        }
    }
}

/// The roadmap's text.
fn roadmap() -> String {
    std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/planning/roadmap.md"
    ))
    .expect("the roadmap")
}

/// Verifies: STD-SEC-52. Technique: exhaustive.
/// Oracle: relation (the scan's ports are the summary's list of what the internet reaches).
#[test]
fn the_scan_from_outside_is_made_from_the_list_of_what_the_internet_reaches() {
    // Class: C.
    // Exactly the listed exposure, by construction: the scan of a network
    // the internet reaches into is made from the build's summary's list
    // (`internet_reachable`), each opening of it a scanner sees answer, and
    // from nothing else. Held against the ruleset the image loads by
    // atomos-modules' firewall test (class P). Every configuration there
    // is is scanned.
    let mut scanned = 0;
    for (name, config) in by_name() {
        let claims = derive(&config);
        let reachable = internet_reachable(&config);
        for network in &config.networks {
            let network = &network.name.value;
            if !config.is_exposed(network) {
                continue;
            }
            let mut listed: Vec<Port> = reachable
                .iter()
                .filter(|opening| {
                    opening.network() == network && opening.answers_a_scanner(&config)
                })
                .map(|opening| Port {
                    protocol: opening.protocol(),
                    number: opening.port(),
                })
                .collect();
            listed.sort();
            listed.dedup();
            let id = format!("firewall:answers/{network}");
            let claim = claims
                .iter()
                .find(|claim| claim.id == id)
                .unwrap_or_else(|| panic!("{name}: no {id}"));
            let Check::Exposed {
                ports,
                answered: true,
                ..
            } = &claim.check
            else {
                panic!(
                    "{name}: {id} is no scan for what answers: {:?}",
                    claim.check
                );
            };
            assert_eq!(ports, &listed, "{name}: {id}");
            scanned += 1;
        }
    }
    assert!(
        scanned > 0,
        "no configuration has a network the internet reaches"
    );
}

/// Verifies: STD-SEC-50. Technique: exhaustive.
/// Oracle: invariant (every claim a layer names is derived, and of one layer).
#[test]
fn every_claim_a_layer_names_is_derived_by_some_configuration() {
    // Class: T.
    // A layer's list names no claim nothing derives: a renamed claim would
    // empty a cell unseen. Every configuration there is is derived.
    let derived: Vec<String> = by_name()
        .values()
        .flat_map(derive)
        .map(|claim| claim.id)
        .collect();
    for layer in Layer::ALL {
        for facet in layer.held_by() {
            assert!(
                derived
                    .iter()
                    .any(|id| id == facet || id.starts_with(&format!("{facet}/"))),
                "{}: no configuration derives {facet}",
                layer.named()
            );
            assert_eq!(Layer::of(facet), Some(layer), "{facet} is one layer's");
        }
    }
    assert_eq!(Layer::of("system:hostname"), None);
    assert_eq!(Layer::of("firewall:answers/uplink"), Some(Layer::Firewall));
}

/// Verifies: STD-SEC-50. Technique: partition.
/// Oracle: invariant (a layer is held or planned, never both or neither).
#[test]
fn a_layer_no_claim_holds_yet_names_the_row_that_builds_it() {
    // Class: T.
    for layer in Layer::ALL {
        assert_eq!(
            layer.held_by().is_empty(),
            layer.planned().is_some(),
            "{}",
            layer.named()
        );
    }
}

/// The matrix as the manual's page says it.
fn page(configurations: &BTreeMap<String, atomos_config::schema::Config>) -> String {
    let mut out = String::from(
        "---\ntype: reference\narea: networking\n---\n\n# The protection matrix\n\nEvery \
         protection layer, for every topology the reference projects build, and the claims that \
         hold it on the running machine. Each cell is read off the claims the topology's machine \
         derives from its configuration, and the test named for the topology boots that machine \
         and asks each claim. A layer or a topology not built yet names the roadmap row that \
         builds it. This page is generated: change the claims, not the page.\n\n| Topology |",
    );
    for layer in Layer::ALL {
        let _ = write!(out, " {} |", layer.named());
    }
    out.push_str("\n| --- |");
    for _ in Layer::ALL {
        out.push_str(" --- |");
    }
    out.push('\n');
    let all: Vec<(&Topology, Vec<(Layer, Cell)>)> = TOPOLOGIES
        .iter()
        .map(|topology| (topology, cells_of(topology, configurations)))
        .collect();
    for (topology, cells) in &all {
        let _ = write!(out, "| {} |", topology.name);
        for (_, cell) in cells {
            let said = match cell {
                Cell::Held(claims) if claims.len() == 1 => "1 claim".to_owned(),
                Cell::Held(claims) => format!("{} claims", claims.len()),
                Cell::NotApplicable(_) => "does not apply".to_owned(),
                Cell::Planned(row) => format!("planned, {row}"),
            };
            let _ = write!(out, " {said} |");
        }
        out.push('\n');
    }
    for (topology, cells) in &all {
        let _ = write!(out, "\n## {}\n\n", topology.name);
        match topology.built {
            Built::Booted(fixture) => {
                let _ = write!(
                    out,
                    "The machine of `crates/atomos-cli/data/machines/{}`, booted by the \
                     stage-3 test of the matrix, which boots every topology built.\n\n",
                    fixture.path()
                );
            }
            Built::Planned(row) => {
                let _ = writeln!(out, "Not built yet: roadmap row {row}.");
                continue;
            }
        }
        out.push_str("| Layer | Held by |\n| --- | --- |\n");
        for (layer, cell) in cells {
            let said = match cell {
                Cell::Held(claims) => {
                    let mut counted: BTreeMap<&str, usize> = BTreeMap::new();
                    for claim in claims {
                        let facet = claim
                            .split_once('/')
                            .map_or(claim.as_str(), |(facet, _)| facet);
                        *counted.entry(facet).or_default() += 1;
                    }
                    counted
                        .iter()
                        .map(|(facet, count)| {
                            if *count == 1 {
                                format!("`{facet}`")
                            } else {
                                format!("`{facet}` ({count})")
                            }
                        })
                        .collect::<Vec<_>>()
                        .join(", ")
                }
                Cell::NotApplicable(why) => format!("does not apply: {why}"),
                Cell::Planned(row) => format!("planned, roadmap row {row}"),
            };
            let _ = writeln!(out, "| {} | {said} |", layer.named());
        }
    }
    out.push_str(&in_the_clear());
    out
}

/// The page's table of what goes in the clear: every row of the
/// classification, its kind, and a debt's row and day.
fn in_the_clear() -> String {
    let mut out = String::from(
        "\n## What goes in the clear\n\nThe encryption layer's claim, `traffic:encrypted`, \
         classifies every frame and conversation of the machine's own in the capture of its \
         cards: an encrypted or authenticated protocol told by its bytes (TLS, SSH, WireGuard, \
         NTP with NTS), the operator's own service in its own protocol, or one of the rows \
         below, which the run names in the verdicts it keeps beside the capture. Anything else \
         fails the claim -- a question in the clear to a resolver the configuration declares \
         among it. The link's own protocols cannot be encrypted; the exempt ones are §12's \
         decision; a debt stands until the question it names is answered and built, and no \
         later than its day.\n\n| Row | Kind | Protocol | Why it goes in the clear |\n| --- | \
         --- | --- | --- |\n",
    );
    for (kind, rows) in [("link", &Clear::LINK[..]), ("exempt", &Clear::EXEMPT[..])] {
        for clear in rows {
            let row = clear.row();
            let kind = row.debt.map_or_else(
                || kind.to_owned(),
                |debt| format!("debt, {}, until {}", debt.row, debt.until),
            );
            let _ = writeln!(
                out,
                "| `{}` | {kind} | {} | {} |",
                row.id, row.protocol, row.reason
            );
        }
    }
    out
}

/// Verifies: STD-SEC-50. Technique: exhaustive.
/// Oracle: approved (the manual's page of the matrix).
#[test]
fn the_manual_s_page_is_the_matrix_the_claims_make() {
    // Class: C.
    // "the docs explain the matrix": the page against the matrix
    // generated above.
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../manual/src/reference/protection-matrix.md");
    let generated = page(&by_name());
    if std::env::var_os("ATOMOS_BLESS").is_some_and(|value| value == "1") {
        std::fs::write(&path, &generated).expect("the manual's page written");
        return;
    }
    let said = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        said == generated,
        "{} is not the matrix the claims make: ATOMOS_BLESS=1 writes it again",
        path.display()
    );
}
