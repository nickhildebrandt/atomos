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

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use atomos_config::expectations::traffic::Clear;
use atomos_config::expectations::{Check, Expectation, derive};
use atomos_config::openings::internet_reachable;
use atomos_config::protection::matrix::{self, Cell, Class, Matrix, Need};
use atomos_config::protection::{Built, Fixture, Layer, TOPOLOGIES, Topology, holding};
use atomos_config::schema::Config;
use atomos_config::schema::firewall::Port;
use proptest::prelude::*;

/// What one cell of a topology's row is.
#[derive(Debug, PartialEq)]
enum Standing {
    /// The claims that hold it.
    Held(Vec<String>),
    /// The layer does not apply, and why.
    NotApplicable(String),
    /// Not built yet: the roadmap row that builds the layer or the topology.
    Planned(&'static str),
}

/// Every configuration there is, by its project's directory and file.
fn by_name() -> BTreeMap<String, atomos_config::schema::Config> {
    common::configurations().into_iter().collect()
}

/// The gateway's configuration bound to its wiring as its machine file
/// says it -- `private` untagged and `voice` tagged on one card, the others
/// on cards of their own: what a port carries is a bound machine's to claim
/// alone, and every configuration of [`by_name`] is unbound.
fn the_gateway_bound() -> Config {
    let mut gateway = by_name()
        .remove(Fixture::Gateway.path())
        .expect("the gateway's fixture");
    let machine = common::declared(&gateway);
    assert_eq!(machine.tagged, ["voice"], "the gateway's trunk");
    gateway.bind(machine).expect("bound");
    gateway
}

/// The cells of `topology`, layer by layer, its machine's claims read from
/// `configurations`.
fn cells_of(
    topology: &Topology,
    configurations: &BTreeMap<String, atomos_config::schema::Config>,
) -> Vec<(Layer, Standing)> {
    let (derived, config): (Option<Vec<Expectation>>, Option<&Config>) = match topology.built {
        Built::Booted(fixture) => {
            let config = configurations
                .get(fixture.path())
                .unwrap_or_else(|| panic!("{fixture:?} is no fixture of the acceptance tests"));
            (Some(derive(config)), Some(config))
        }
        Built::Planned(_) => (None, None),
    };
    Layer::ALL
        .into_iter()
        .map(|layer| {
            let cell = match (&topology.built, layer.planned(), &derived) {
                (Built::Planned(row), _, _) => Standing::Planned(row),
                // A layer partly built -- admission by a tunnel's keys,
                // a port's by M5.72 -- is held where its claims hold it.
                (_, Some(row), Some(claims)) if holding(claims, layer).is_empty() => {
                    Standing::Planned(row)
                }
                (_, _, Some(claims)) => config
                    .and_then(|config| topology.not_applicable_to(layer, config))
                    .map_or_else(
                        || Standing::Held(holding(claims, layer)),
                        Standing::NotApplicable,
                    ),
                (_, _, None) => unreachable!("a booted topology derives its claims"),
            };
            (layer, cell)
        })
        .collect()
}

#[test]
fn every_cell_of_a_built_topology_is_held_by_its_claims_or_says_why_not() {
    // Verifies: STD-SEC-50
    // Class: T.
    // Every protection layer correct in
    // every topology (Q-494). Technique: test-registry property over the matrix
    // (oracle: the claims each fixture's configuration derives).
    let configurations = by_name();
    let mut wrong = Vec::new();
    for topology in TOPOLOGIES {
        for (layer, cell) in cells_of(topology, &configurations) {
            match cell {
                Standing::Held(claims) => {
                    if claims.is_empty() {
                        wrong.push(format!(
                            "{}: no claim holds {}; a claim, or a reason it does not apply",
                            topology.name,
                            layer.named()
                        ));
                    }
                }
                Standing::NotApplicable(_) => {
                    let Built::Booted(fixture) = topology.built else {
                        panic!(
                            "{}: a planned topology says nothing does not apply",
                            topology.name
                        );
                    };
                    let held = holding(&derive(&configurations[fixture.path()]), layer);
                    if !held.is_empty() {
                        wrong.push(format!(
                            "{}: {} is said not to apply, and {held:?} hold it",
                            topology.name,
                            layer.named()
                        ));
                    }
                }
                Standing::Planned(row) => assert!(
                    roadmap().contains(&format!("| {row} |")),
                    "{row} is no row of the roadmap"
                ),
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The roadmap's text.
fn roadmap() -> String {
    std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/planning/roadmap.md"
    ))
    .expect("the roadmap")
}

#[test]
fn the_scan_from_outside_is_made_from_the_list_of_what_the_internet_reaches() {
    // Verifies: STD-SEC-52
    // Class: C.
    // Exactly the listed exposure, by construction: the scan of a network
    // the internet reaches into is made from the build's summary's list
    // (`internet_reachable`), each opening of it a scanner sees answer, and
    // from nothing else. Held against the ruleset the image loads by
    // atomos-modules' firewall test (class P). Technique: property over
    // every configuration there is (oracle: the summary's list).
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

#[test]
fn every_claim_a_layer_names_is_derived_by_some_configuration() {
    // Verifies: STD-SEC-50
    // Class: T.
    // A layer's list names no claim nothing derives: a renamed claim would
    // empty a cell unseen. Technique: coverage of the classification table
    // (oracle: every configuration there is, derived).
    let derived: Vec<String> = by_name()
        .values()
        .chain([&the_gateway_bound()])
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
    // The input chain is the firewall's, never the destination's: one layer
    // a claim, decided here once (the review's ruling 2).
    assert_eq!(Layer::of("firewall:answers/uplink"), Some(Layer::Firewall));
}

#[test]
fn a_layer_no_claim_holds_yet_names_the_row_that_builds_it() {
    // Verifies: STD-SEC-50
    // Class: T.
    // Technique: partition of the layers into held and planned (oracle:
    // the roadmap).
    for layer in Layer::ALL {
        assert!(
            !layer.held_by().is_empty() || layer.planned().is_some(),
            "{} is held by no claim and planned by no row",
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
    let all: Vec<(&Topology, Vec<(Layer, Standing)>)> = TOPOLOGIES
        .iter()
        .map(|topology| (topology, cells_of(topology, configurations)))
        .collect();
    for (topology, cells) in &all {
        let _ = write!(out, "| {} |", topology.name);
        for (_, cell) in cells {
            let said = match cell {
                Standing::Held(claims) if claims.len() == 1 => "1 claim".to_owned(),
                Standing::Held(claims) => format!("{} claims", claims.len()),
                Standing::NotApplicable(_) => "does not apply".to_owned(),
                Standing::Planned(row) => format!("planned, {row}"),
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
                Standing::Held(claims) => {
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
                Standing::NotApplicable(why) => format!("does not apply: {why}"),
                Standing::Planned(row) => format!("planned, roadmap row {row}"),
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

#[test]
fn the_manual_s_page_is_the_matrix_the_claims_make() {
    // Verifies: STD-SEC-50
    // Class: C.
    // "the docs explain the matrix". Technique:
    // golden comparison (oracle: the matrix generated above).
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../manual/src/reference/protection-matrix.md");
    atomos_testkit::golden::held(path, page(&by_name()));
}

// The matrix per network and flow class (research network-isolation §7):
// the fixed table, every configuration's matrix whole, its gaps its
// findings, the goldens, the property over generated projects, and the
// manual's chapter.

/// The finding the wiring opens a gap of: a served network's link's
/// control plane held by the switch beyond its one socket (Q-446, roadmap
/// M5.285).
const AT_THE_SWITCH: &str = "control-plane-at-the-switch";

/// The gaps of `held`, `config`'s matrix, that its configuration writes,
/// once the wiring's are found exactly where the oracle puts them: C11's
/// admission and firewall on every network the machine serves on a wire,
/// none on a `WireGuard` network of its own, a network it joins, or any
/// other cell (Q-446, D-20261229-2137-4,
/// research network-isolation §7.1 as M5.285 amends it).
fn written_gaps<'m>(
    config: &Config,
    held: &'m Matrix,
) -> Result<Vec<(&'m matrix::Flow, Layer, &'m matrix::Weakening)>, String> {
    let (wiring, written): (Vec<_>, Vec<_>) = held
        .gaps()
        .into_iter()
        .partition(|(_, _, weakening)| weakening.entry.id == AT_THE_SWITCH);
    let found: BTreeSet<(Class, String, Layer)> = wiring
        .iter()
        .map(|(flow, layer, weakening)| {
            assert_eq!(weakening.subject, None, "said once for the machine");
            (flow.class, flow.network.clone(), *layer)
        })
        .collect();
    let expected: BTreeSet<(Class, String, Layer)> = config
        .networks
        .iter()
        .filter(|network| {
            network.role.value == atomos_config::schema::networks::Role::Provider
                && !config.is_tunnel(network)
        })
        .flat_map(|network| {
            [Layer::Admission, Layer::Firewall]
                .map(|layer| (Class::ControlPlane, network.name.value.clone(), layer))
        })
        .collect();
    if found == expected {
        Ok(written)
    } else {
        Err(format!(
            "the wiring's gaps are {found:?}, where it serves {expected:?}"
        ))
    }
}

/// The matrix of `config`, which must be whole: no cell a class requires
/// that nothing accounts for.
fn matrix_of(name: &str, config: &Config) -> Matrix {
    matrix::of(config, &derive(config))
        .unwrap_or_else(|contradiction| panic!("{name}: {}", atomos_error::said(&contradiction)))
}

#[test]
fn every_layer_is_written_by_its_own_abbreviation_as_research_writes_it() {
    // Verifies: REQ-FIREWALL-72. Technique: exhaustive over the layers.
    // Oracle: research network-isolation §7.1's column heads for the nine
    // a flow passes, and the four the machine holds whole by their usual
    // short names -- each its own, so that a column says one layer.
    let written: Vec<&str> = Layer::ALL
        .iter()
        .map(|layer| layer.abbreviation())
        .collect();
    assert_eq!(
        written,
        [
            "ADM", "ISO", "NFT", "LST", "XDP", "IDS", "DEC", "RL", "HOST", "ENC", "DNS", "NTS",
            "MAC"
        ]
    );
}

#[test]
fn every_class_requires_a_layer_and_names_each_once_in_the_order_of_a_flow_s_layers() {
    // Verifies: REQ-FIREWALL-72
    // Class: C.
    // Research network-isolation §7.1's fixed table: no class without a
    // required layer, every layer one that acts on a flow, each once and in
    // the matrix's column order. Technique: exhaustive over the classes
    // (oracle: §7.1's table).
    for class in Class::ALL {
        let needs = class.needs();
        assert!(
            needs.iter().any(|(_, need)| *need == Need::Required),
            "{} requires no layer",
            class.number()
        );
        let at: Vec<usize> = needs
            .iter()
            .map(|(layer, _)| {
                Layer::FLOW
                    .iter()
                    .position(|flow| flow == layer)
                    .unwrap_or_else(|| panic!("{}: {layer:?} acts on no flow", class.number()))
            })
            .collect();
        assert!(
            at.windows(2).all(|pair| pair[0] < pair[1]),
            "{}: {at:?} is not the columns' order, each once",
            class.number()
        );
    }
}

#[test]
fn the_fixed_table_is_research_s_table_cell_for_cell() {
    // Verifies: REQ-FIREWALL-72
    // Class: T.
    // §7.1's table, transcribed here independently of the code as the
    // oracle: `R` required, `o` absent by design, `.` not asked. Technique:
    // decision table, every cell.
    const TABLE: [(&str, &str); 14] = [
        ("C1", "RRR.RRRR."),
        ("C2", "RRR.RR.RR"),
        ("C3", "RRR.Ro.RR"),
        ("C4", "R.R.RR.RR"),
        ("C5", "R.R.RRRR."),
        ("C6", "R.RRRR.R."),
        ("C7", "..RRRR.RR"),
        ("C8", "..RRR..R."),
        ("C9", "R.RRRR.RR"),
        ("C10", "R.R.RR.RR"),
        ("C11", "RRR.RR.R."),
        ("C12", ".RR....R."),
        ("C13", "RRRRRR.R."),
        ("C14", "R.RRRR.R."),
    ];
    for ((number, row), class) in TABLE.into_iter().zip(Class::ALL) {
        assert_eq!(number, class.number());
        let said: String = Layer::FLOW
            .into_iter()
            .map(
                |layer| match class.needs().iter().find(|(of, _)| *of == layer) {
                    Some((_, Need::Required)) => 'R',
                    Some((_, Need::AbsentByDesign(_))) => 'o',
                    None => '.',
                },
            )
            .collect();
        assert_eq!(said, row, "{number}");
    }
}

#[test]
fn every_configuration_s_matrix_is_whole_held_by_breakable_claims_and_its_gaps_are_its_findings() {
    // Verifies: REQ-FIREWALL-72, STD-SEC-50
    // Class: T.
    // Q-494: every layer configured correctly for every project -- no cell
    // a class requires is left unaccounted for (§7.2's error: atomos's own
    // fault); every present cell is held by one claim the machine derives,
    // shown able to fail (Q-230); every gap is a finding the configuration
    // raises for the same subject (decision 0154: one finding for the
    // weakening). Technique: property over every configuration there is
    // (oracle: the claims each derives and the findings each raises).
    let mut contradictions = Vec::new();
    for (name, config) in by_name() {
        let claims = derive(&config);
        let held = match matrix::of(&config, &claims) {
            Ok(held) => held,
            Err(contradiction) => {
                contradictions.push(format!("{name}: {}", atomos_error::said(&contradiction)));
                continue;
            }
        };
        for row in &held.rows {
            for (layer, cell) in &row.cells {
                match cell {
                    Cell::Present { claim, .. } => {
                        let derived = claims
                            .iter()
                            .find(|derived| derived.id == *claim)
                            .unwrap_or_else(|| {
                                panic!("{name}: {} / {layer:?}: {claim} is not derived", row.flow)
                            });
                        assert!(
                            !matches!(
                                derived.breaker,
                                atomos_config::expectations::Breaker::Unbreakable(..)
                            ),
                            "{name}: {claim} holds a cell and has no breaker"
                        );
                    }
                    Cell::NotBuilt(row_id) | Cell::AtRunTime(row_id) => assert!(
                        roadmap().contains(&format!("| {row_id} |")),
                        "{row_id} is no row of the roadmap"
                    ),
                    Cell::AbsentByDesign(_) | Cell::HeldBy(_) | Cell::Gap(_) => {}
                }
            }
        }
        let raised = atomos_config::warnings::of_the_configuration(&config.clone().into());
        for (flow, layer, weakening) in held.gaps() {
            assert!(
                raised
                    .iter()
                    .any(|finding| finding.id() == weakening.entry.id
                        && finding.subject == weakening.subject),
                "{name}: the gap {flow} / {layer:?} names {weakening:?}, which nothing raises"
            );
        }
    }
    assert!(contradictions.is_empty(), "{}", contradictions.join("\n"));
}

#[test]
fn a_vlan_s_flow_to_the_network_untagged_on_its_port_is_held_by_that_network_s_server_deaf_to_it() {
    // Verifies: REQ-FIREWALL-72
    // Class: T.
    // M5.270: the kernel hands the port's packet sockets a VLAN's frame
    // before the VLAN's interface, so that nothing of the stack's stands
    // between a host on the VLAN and the DHCP server of the network the
    // port carries untagged; the ingress cell of that flow is held by the
    // claim that the server hears it not. The other way round, and where
    // the machine is not bound, the program's own. Technique: example of
    // the gateway, bound and unbound (oracle: measurement 0487).
    let ingress = |config: &Config, flow: &str| -> Option<String> {
        let held = matrix_of("gateway", config);
        let row = held
            .rows
            .iter()
            .find(|row| row.flow.to_string() == flow)
            .unwrap_or_else(|| panic!("no row {flow}"));
        row.cells
            .iter()
            .find_map(|(layer, cell)| match (layer, cell) {
                (Layer::Ingress, Cell::Present { claim, .. }) => Some(claim.clone()),
                _ => None,
            })
    };
    let bound = the_gateway_bound();
    assert_eq!(
        ingress(&bound, "C5 voice: private").as_deref(),
        Some("ingress:dhcp_alone/private/voice")
    );
    assert_eq!(
        ingress(&bound, "C5 private: voice").as_deref(),
        Some("ingress:attached/private")
    );
    assert_eq!(
        ingress(&bound, "C5 voice: dmz").as_deref(),
        Some("ingress:attached/voice")
    );
    let unbound = by_name()
        .remove(Fixture::Gateway.path())
        .expect("the gateway's fixture");
    assert_eq!(
        ingress(&unbound, "C5 voice: private").as_deref(),
        Some("ingress:attached/voice")
    );
}

/// Verifies: REQ-FIREWALL-125. Technique: partition. Oracle: specification.
#[test]
fn a_topology_s_ingress_cell_is_answered_by_the_one_rule_alone() {
    // No topology writes the ingress program's absence by hand: the rule of
    // where it is attached answers it for the topology's machine -- the
    // PPPoE session's machine by the reason its network is given in the
    // matrix, the machine on a network it joins by DHCP with none, the
    // program being attached there.
    let configurations = by_name();
    for topology in TOPOLOGIES {
        assert!(
            !topology
                .not_applicable
                .iter()
                .any(|(layer, _)| *layer == Layer::Ingress),
            "{}: the ingress program's cell is the rule's to answer",
            topology.name
        );
    }
    let of = |wanted: Fixture| {
        let topology = TOPOLOGIES
            .iter()
            .find(|topology| matches!(topology.built, Built::Booted(fixture) if fixture == wanted))
            .expect("a topology of the fixture");
        topology.not_applicable_to(Layer::Ingress, &configurations[wanted.path()])
    };
    let dialling = of(Fixture::Dialling).expect("no program on a session");
    assert!(
        dialling.starts_with("a tunnel or a PPPoE session carries no hardware address"),
        "{dialling}"
    );
    assert_eq!(of(Fixture::Desk), None);
}

#[test]
fn a_built_topology_s_machine_has_no_gap_but_the_wiring_s() {
    // Verifies: REQ-FIREWALL-72, REQ-NET-56
    // Class: T.
    // Q-494: the matrix of every topology built is whole and without a
    // gap the configuration writes; the one gap the wiring opens -- C11's
    // admission and firewall on each network served through one socket,
    // which a switch atomos does not run holds -- is on every router.
    // Technique: exhaustive over the built topologies (oracle: §7.2, "the
    // default project of every topology class: no gap", as M5.285 amends
    // it for the wiring; Q-446).
    let configurations = by_name();
    for topology in TOPOLOGIES {
        let Built::Booted(fixture) = topology.built else {
            continue;
        };
        let config = &configurations[fixture.path()];
        let held = matrix_of(fixture.path(), config);
        let written =
            written_gaps(config, &held).unwrap_or_else(|why| panic!("{}: {why}", topology.name));
        assert!(written.is_empty(), "{}: {written:?}", topology.name);
    }
}

#[test]
fn the_link_s_control_plane_is_a_gap_at_the_switch_whatever_one_socket_carries_a_served_network() {
    // Verifies: REQ-NET-56, REQ-FIREWALL-72
    // Class: T.
    // C11 by topology. A network the router serves through one socket --
    // a card untagged, a VLAN tagged on it, a bond of two, or a socket the
    // installer chooses -- reaches its clients through a switch or access
    // point atomos does not run: its admission and firewall cells are the
    // gap the wiring opens, said by `control-plane-at-the-switch`, never a
    // row of atomos's own switch, and its intrusion detection is the
    // router's watch over the link's servers (M5.285). A WireGuard access
    // of the router's own has no link's control plane (C13 alone), and a
    // Wi-Fi network a machine joins through a foreign access point is its
    // provider's (no C11 row). Technique: equivalence partitioning over the
    // topologies. Oracle: decision 0085 (snooping where atomos bridges, the
    // foreign switch's otherwise), Q-446 and D-20261229-2137-4,
    // research network-isolation §7.
    let project = "name: home\ndomain: home.arpa\nsites:\n  - name: berlin\n    timezone: \
                   Europe/Berlin\n    country: DE\n    people: 4\nnetworks:\n  - name: lan\n    \
                   range: 10.0.1.0/24\n    vlan: 11\n  - name: wan\n    internet: exposed\n    \
                   vlan: 7\n  - name: vpn\n    range: 10.99.0.0/24\n    wireguard:\n      \
                   peers:\n        - name: phone\n          address: 10.99.0.2\n          key: \
                   generate\n  - name: air\n    internet: none\n    wifi:\n      ssid: Floor\n      \
                   passphrase: vault:floor\nmachines:\n  - name: gw\n    instances: one\n  - \
                   name: w0\n    instances: one\n";
    let joined = "hardware: [wifi]\nnetworks:\n  - network: air\nvault:\n  unlock: passphrase\n";
    // Each card named by its address recorded where it was found.
    let router = |bonds: &str, lan: &str, cards: &[&str]| {
        let found: String = cards
            .iter()
            .map(|card| ["  - adapter: ", card, "\n    bus: pci\n"].concat())
            .collect();
        let adapters = if found.is_empty() {
            String::new()
        } else {
            format!("adapters:\n{found}")
        };
        format!(
            "{bonds}networks:\n  - network: lan\n    role: provider\n{lan}  - network: vpn\n    \
             role: provider\n  - network: wan\n    address: 203.0.113.2/24\n    gateway: \
             203.0.113.1\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: \
             passphrase\n{adapters}"
        )
    };
    let sockets = [
        ("chosen by the installer", router("", "", &[])),
        (
            "a card, untagged",
            router(
                "",
                "    socket: 52:54:00:12:34:56\n    tagged: false\n",
                &["52:54:00:12:34:56"],
            ),
        ),
        (
            "a VLAN tagged on a card",
            router(
                "",
                "    socket: 52:54:00:12:34:56\n    tagged: true\n",
                &["52:54:00:12:34:56"],
            ),
        ),
        (
            "a bond of two cards",
            router(
                "bonds:\n  - name: trunk\n    mode: lacp\n    sockets: [52:54:00:12:34:56, \
                 52:54:00:12:34:57]\n",
                "    socket: trunk\n    tagged: true\n",
                &["52:54:00:12:34:56", "52:54:00:12:34:57"],
            ),
        ),
    ];
    for (topology, gw) in &sockets {
        let machines =
            atomos_config::recommended::by_name(project, &[("gw", gw.as_str()), ("w0", joined)])
                .unwrap_or_else(|error| panic!("{topology}: {}", atomos_error::said(&error)));
        for config in &machines {
            let held = matrix_of(topology, config);
            let control: Vec<_> = held
                .rows
                .iter()
                .filter(|row| row.flow.class == Class::ControlPlane)
                .collect();
            if config.name.value == "w0" {
                // The Wi-Fi network it joins is its provider's.
                assert!(control.is_empty(), "{topology}: {control:?}");
                continue;
            }
            // One C11 row: the wire's, not the WireGuard access's.
            assert_eq!(control.len(), 1, "{topology}: {control:?}");
            assert_eq!(control[0].flow.network, "lan", "{topology}");
            let cell = |layer| {
                control[0]
                    .cells
                    .iter()
                    .find(|(of, _)| *of == layer)
                    .map(|(_, cell)| cell.clone())
            };
            for layer in [Layer::Admission, Layer::Firewall] {
                assert!(
                    matches!(cell(layer), Some(Cell::Gap(weakening))
                        if weakening.entry.id == AT_THE_SWITCH && weakening.subject.is_none()),
                    "{topology}: {layer:?} {:?}",
                    cell(layer)
                );
            }
            assert_eq!(
                cell(Layer::Ids),
                Some(Cell::NotBuilt("M5.285")),
                "{topology}"
            );
            // The finding the gap names is said by the machine.
            assert!(
                atomos_config::warnings::of_the_configuration(&config.clone().into())
                    .iter()
                    .any(|finding| finding.id() == AT_THE_SWITCH),
                "{topology}"
            );
        }
    }
}

#[test]
fn the_matrix_of_every_configuration_is_its_golden_copy() {
    // Verifies: REQ-FIREWALL-72
    // Class: T.
    // The matrix each project's machine makes, printed as `atomos doc
    // protection` prints it, one golden copy for each project. Technique:
    // golden comparison (oracle: the copies, each read as a diff when
    // blessed).
    let mut projects: BTreeMap<String, String> = BTreeMap::new();
    for (name, config) in by_name() {
        // A block a module's page shows is named by its page and line.
        if name.contains(':') {
            continue;
        }
        let (project, file) = name.split_once('/').unwrap_or(("", name.as_str()));
        let said = projects.entry(project.to_owned()).or_default();
        let _ = write!(said, "# {file}\n\n{}\n", golden(&matrix_of(&name, &config)));
    }
    for (project, said) in projects {
        atomos_testkit::golden::held(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(format!("tests/golden/protection/{project}.txt")),
            said,
        );
    }
}

/// A matrix as its golden copy keeps it: each flow, and each of its cells
/// by its layer's abbreviation, short and in full -- the matrix's data, which
/// the command line lays out as a table (`atomos protection show`).
fn golden(matrix: &Matrix) -> String {
    let mut said = String::new();
    for row in &matrix.rows {
        let _ = writeln!(said, "{} ({})", row.flow, row.flow.class.named());
        for (layer, cell) in &row.cells {
            let _ = writeln!(
                said,
                "  {:4} {:10} {}",
                layer.abbreviation(),
                cell.short(),
                cell.said()
            );
        }
    }
    said
}

/// A generated project: `served` networks the router `gw` provides, each
/// keeping its clients apart or not, the internet's network `wan`, routes
/// between them, servers on them, services the router opens on random ports
/// to random networks -- the internet's among them, narrowed to countries
/// there or not -- the threat lists
/// written empty or not, and, as far as six networks allow, a `WireGuard`
/// access of the router's own, a Wi-Fi network a machine of its own joins,
/// and a second site whose gateway the router is linked to.
#[derive(Debug, Clone)]
struct Generated {
    /// For each served network, whether it writes `isolation: none`.
    unisolated: Vec<bool>,
    /// The routes, by their ends' indices: `served.len()` is `wan`.
    routes: Vec<(usize, usize)>,
    /// Each server's network, by its index.
    servers: Vec<usize>,
    /// Whether the project writes `threats: []`.
    threats_off: bool,
    /// The router's services: each its TCP port, the networks it is
    /// reachable from, by their indices -- `served.len()` is `wan` -- and
    /// whether it is narrowed to countries where the internet reaches it.
    services: Vec<(u16, Vec<usize>, bool)>,
    /// The optional parts it has.
    optional: BTreeSet<Optional>,
}

/// A part of a generated project that needs networks of its own, in the
/// order the generator takes them while six networks allow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Optional {
    /// The router provides a `WireGuard` access, `vpn` (C13).
    Access,
    /// A machine `w0` joins a Wi-Fi network, `air`, and opens SSH on it
    /// (C2 on a network it joins).
    Wifi,
    /// A second site's gateway, `gw2`, is linked to the router (C14): its
    /// network and its uplink.
    Linked,
}

impl Optional {
    /// The networks it adds.
    const fn networks(self) -> usize {
        match self {
            Self::Access | Self::Wifi => 1,
            Self::Linked => 2,
        }
    }
}

impl Generated {
    /// The ports the router answers on by itself, as the configuration's
    /// rule that a port is one thing's reads them: every opening of its
    /// configuration but a service's ([`atomos_config::openings::openings`]).
    fn own_ports(&self) -> Vec<Port> {
        self.machines()
            .iter()
            .filter(|config| config.name.value == "gw")
            .flat_map(atomos_config::openings::openings)
            .filter(|opening| !matches!(opening.of(), atomos_config::openings::Of::Service(_)))
            .map(|opening| Port {
                protocol: opening.protocol(),
                number: opening.port(),
            })
            .collect()
    }

    fn has(&self, part: Optional) -> bool {
        self.optional.contains(&part)
    }

    fn network(&self, index: usize) -> String {
        if index == self.unisolated.len() {
            "wan".to_owned()
        } else {
            format!("n{index}")
        }
    }

    /// Whether it writes a weakening.
    fn weakened(&self) -> bool {
        self.threats_off || self.unisolated.contains(&true)
    }

    /// The project's file: its sites, networks, link and machines.
    fn project(&self) -> String {
        let mut project = String::from(
            "name: home\ndomain: home.arpa\nsites:\n  - name: berlin\n    timezone: \
             Europe/Berlin\n    country: DE\n    people: 4\n",
        );
        if self.has(Optional::Linked) {
            project.push_str(
                "  - name: hamburg\n    timezone: Europe/Berlin\n    country: DE\n    people: 4\n",
            );
        }
        project.push_str("networks:\n");
        for (index, unisolated) in self.unisolated.iter().enumerate() {
            let _ = write!(
                project,
                "  - name: n{index}\n    range: 10.0.{index}.0/24\n    vlan: {}\n",
                index + 10
            );
            if *unisolated {
                project.push_str("    isolation: none\n");
            }
        }
        project.push_str("  - name: wan\n    internet: exposed\n    vlan: 7\n");
        if self.has(Optional::Access) {
            project.push_str(
                "  - name: vpn\n    range: 10.99.0.0/24\n    wireguard:\n      peers:\n        - \
                 name: phone\n          address: 10.99.0.2\n          key: generate\n",
            );
        }
        if self.has(Optional::Wifi) {
            project.push_str(
                "  - name: air\n    internet: none\n    wifi:\n      ssid: Floor\n      \
                 passphrase: vault:floor\n",
            );
        }
        if self.has(Optional::Linked) {
            project.push_str(
                "  - name: up2\n    internet: exposed\n  - name: lan2\n    range: \
                 10.98.0.0/24\n    vlan: 98\nlinks:\n  - name: ber-ham\n    between: [gw, gw2]\n    \
                 port: 51830\n",
            );
        }
        if self.threats_off {
            project.push_str("threats: []\n");
        }
        // With a second site, each machine says its own.
        let site = if self.has(Optional::Linked) {
            "    site: berlin\n"
        } else {
            ""
        };
        let _ = write!(
            project,
            "machines:\n  - name: gw\n    instances: one\n{site}"
        );
        for index in 0..self.servers.len() {
            let _ = write!(project, "  - name: s{index}\n    instances: one\n{site}");
        }
        if self.has(Optional::Wifi) {
            let _ = write!(project, "  - name: w0\n    instances: one\n{site}");
        }
        if self.has(Optional::Linked) {
            project.push_str("  - name: gw2\n    instances: one\n    site: hamburg\n");
        }
        project
    }

    /// The router's file: the networks it provides, its uplink, its
    /// services and its routes.
    fn router(&self) -> String {
        let mut router = String::from("networks:\n");
        for index in 0..self.unisolated.len() {
            let _ = write!(router, "  - network: n{index}\n    role: provider\n");
        }
        if self.has(Optional::Access) {
            router.push_str("  - network: vpn\n    role: provider\n");
        }
        router.push_str(
            "  - network: wan\n    address: 203.0.113.2/24\n    gateway: 203.0.113.1\ndns:\n  \
             upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n",
        );
        if !self.services.is_empty() {
            router.push_str("services:\n");
            for (index, (port, from, narrowed)) in self.services.iter().enumerate() {
                let names: Vec<String> = from.iter().map(|at| self.network(*at)).collect();
                let _ = write!(
                    router,
                    "  - name: svc{index}\n    package: socat\n    command: [/usr/bin/socat, \
                     \"TCP-LISTEN:{port},fork,reuseaddr\", \"OPEN:/dev/null\"]\n    speaks: \
                     [tcp/{port}]\n    reachable_from: [{}]\n",
                    names.join(", ")
                );
                // Countries narrow what the internet reaches, and are
                // written only where it reaches the service.
                if *narrowed && from.contains(&self.unisolated.len()) {
                    router.push_str("    countries: [DE, AT, CH]\n");
                }
            }
        }
        if !self.routes.is_empty() {
            router.push_str("firewall:\n  routes:\n");
            for (from, to) in &self.routes {
                let _ = write!(
                    router,
                    "    - from: {}\n      to: {}\n",
                    self.network(*from),
                    self.network(*to)
                );
            }
        }
        router
    }

    /// Every machine, the router first, each assembled.
    fn machines(&self) -> Vec<Config> {
        let (project, router) = (self.project(), self.router());
        let servers: Vec<(String, String)> = self
            .servers
            .iter()
            .enumerate()
            .map(|(index, network)| {
                (
                    format!("s{index}"),
                    [
                        "networks:".to_owned(),
                        format!("  - network: n{network}"),
                        format!("    address: 10.0.{network}.{}", index + 10),
                        "users:".to_owned(),
                        "  - name: lena".to_owned(),
                        "    shell: /bin/bash".to_owned(),
                        "    service: false".to_owned(),
                        "ssh:".to_owned(),
                        format!("  reachable_from: [n{network}]"),
                        "  users:".to_owned(),
                        "    - user: lena".to_owned(),
                        "      keys:".to_owned(),
                        "        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse \
                         lena@desk"
                            .to_owned(),
                        String::new(),
                    ]
                    .join("\n"),
                )
            })
            .collect();
        let mut files: Vec<(&str, &str)> = vec![("gw", router.as_str())];
        files.extend(
            servers
                .iter()
                .map(|(name, file)| (name.as_str(), file.as_str())),
        );
        // A machine that joins the Wi-Fi network alone, and opens SSH there.
        let joined = "hardware: [wifi]\nnetworks:\n  - network: air\nusers:\n  - name: lena\n    \
                      shell: /bin/bash\n    service: false\nssh:\n  reachable_from: [air]\n  \
                      users:\n    - user: lena\n      keys:\n        - ssh-ed25519 \
                      AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse lena@desk\nvault:\n  unlock: \
                      passphrase\n";
        if self.has(Optional::Wifi) {
            files.push(("w0", joined));
        }
        // The second site's gateway: its network, out by its own uplink.
        let second = "networks:\n  - network: lan2\n    role: provider\n  - network: up2\n    \
                      address: 198.51.100.2/24\n    gateway: 198.51.100.1\ndns:\n  upstream: \
                      [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n";
        if self.has(Optional::Linked) {
            files.push(("gw2", second));
        }
        atomos_config::recommended::by_name(&project, &files).unwrap_or_else(|error| {
            panic!(
                "the generated project assembles:\n{}\n{project}",
                atomos_error::said(&error)
            )
        })
    }
}

/// Projects of one to five served networks and the internet's, and as far
/// as six networks in all allow a `WireGuard` access, a Wi-Fi network and a
/// second site's network and uplink -- two to six networks -- one to eight
/// machines,
/// random routes, servers, services on random ports reachable from random
/// networks, and random weakenings.
fn generated_projects() -> impl Strategy<Value = Generated> {
    (1_usize..=5).prop_flat_map(|served| {
        (
            proptest::collection::vec(any::<bool>(), served),
            proptest::collection::vec(any::<bool>(), served * served),
            proptest::collection::vec(0..served, 0..=5),
            any::<bool>(),
            // Each service's port -- one the router answers on by itself
            // left out below -- the networks it is reachable from -- the
            // served ones and `wan` -- and whether it is narrowed to
            // countries.
            proptest::collection::btree_map(
                2000_u16..9000,
                (
                    proptest::collection::btree_set(0..=served, 1..=served + 1),
                    any::<bool>(),
                ),
                0..=3,
            ),
            proptest::collection::btree_set(
                prop_oneof![
                    Just(Optional::Access),
                    Just(Optional::Wifi),
                    Just(Optional::Linked)
                ],
                0..=3,
            ),
        )
            .prop_map(
                move |(unisolated, routed, servers, threats_off, services, wanted)| {
                    // The optional parts in order, each where it keeps the
                    // project to six networks: the served, `wan`, and these.
                    let mut room = 5 - served;
                    let optional: BTreeSet<Optional> = wanted
                        .into_iter()
                        .filter(|part| {
                            let taken = room >= part.networks();
                            room -= if taken { part.networks() } else { 0 };
                            taken
                        })
                        .collect();
                    (unisolated, routed, servers, threats_off, services, optional)
                },
            )
            .prop_map(
                move |(unisolated, routed, servers, threats_off, services, optional)| {
                    // A route from each served network to each other one, or to
                    // the internet's, where `routed` says: from `from` to `to`,
                    // `to == from` standing for the internet's.
                    let routes = routed
                        .iter()
                        .enumerate()
                        .filter(|(_, routed)| **routed)
                        .map(|(at, _)| {
                            let (from, to) = (at / served, at % served);
                            (from, if to == from { served } else { to })
                        })
                        .collect();
                    let mut generated = Generated {
                        unisolated,
                        routes,
                        servers,
                        threats_off,
                        services: Vec::new(),
                        optional,
                    };
                    // A port the router answers on by itself is no
                    // service's: the configuration refuses a service on it
                    // (a port is one thing's), whichever it is -- the
                    // resolver's, the clock's keys over NTS, SSH's.
                    let own = generated.own_ports();
                    generated.services = services
                        .into_iter()
                        .filter(|(port, _)| {
                            !own.iter().any(|taken| {
                                taken.overlaps(Port {
                                    protocol: atomos_config::schema::firewall::Protocol::Tcp,
                                    number: *port,
                                })
                            })
                        })
                        .map(|(port, (from, narrowed))| {
                            (port, from.into_iter().collect(), narrowed)
                        })
                        .collect();
                    generated
                },
            )
    })
}

/// The cells `isolation: none` opens on a network the router serves: the
/// layers it takes away, isolation and the drop between clients, for every
/// class that asks for them (§7.2's rule, written out as the oracle).
const OPENED_BY_ISOLATION_NONE: [(Class, Layer); 6] = [
    (Class::ClientToClient, Layer::Isolation),
    (Class::ClientToClient, Layer::Firewall),
    (Class::ClientToServer, Layer::Isolation),
    (Class::ClientToServer, Layer::Firewall),
    (Class::ControlPlane, Layer::Isolation),
    (Class::Discovery, Layer::Isolation),
];

proptest! {
    // Fewer than the tier's count: a case assembles a project of up to
    // eight machines and derives every machine's claims and matrix, each
    // finding's cells again; 64 cover the generator's four choices and
    // their sizes many times over.
    #![proptest_config(atomos_testkit::properties::with_cases(64))]

    /// Verifies: REQ-FIREWALL-72. Technique: property. Oracle: §7.2 and
    /// §7.4 of research network-isolation, the findings each project raises
    /// and the claims each derives.
    #[test]
    fn a_generated_project_s_matrix_is_whole_its_gaps_are_its_weakenings_and_a_default_one_has_none(
        project in generated_projects(),
    ) {
        // Class: T.
        for config in project.machines() {
            let machine = config.name.value.clone();
            let claims = derive(&config);
            let held = matrix::of(&config, &claims);
            prop_assert!(held.is_ok(), "{machine}: {:?}", held.err());
            let Ok(held) = held else { continue };
            // (2) every present cell has exactly one claim, derived, and
            // every such claim a breaker.
            for row in &held.rows {
                for (_, cell) in &row.cells {
                    if let Cell::Present { claim, .. } = cell {
                        let derived = claims.iter().find(|derived| derived.id == *claim);
                        prop_assert!(derived.is_some_and(|derived| !matches!(
                            derived.breaker,
                            atomos_config::expectations::Breaker::Unbreakable(..)
                        )), "{machine}: {claim}");
                    }
                }
            }
            // (1) every gap traces to a finding the project raises.
            let raised = atomos_config::warnings::of_the_configuration(&config.clone().into());
            for (flow, layer, weakening) in held.gaps() {
                prop_assert!(
                    raised.iter().any(|finding| finding.id() == weakening.entry.id
                        && finding.subject == weakening.subject),
                    "{machine}: {flow} / {layer:?} names {weakening:?}"
                );
            }
            // (3) the wiring's gaps are C11's admission and firewall of
            // every network served on a wire, and the default project has
            // no other.
            let written = written_gaps(&config, &held);
            prop_assert!(written.is_ok(), "{machine}: {:?}", written.as_ref().err());
            if !project.weakened() {
                prop_assert!(
                    written.as_ref().is_ok_and(Vec::is_empty),
                    "{machine}: {:?}",
                    written
                );
            }
            // The machine on the Wi-Fi network it joins is reached there
            // on SSH, its own input chain the firewall's cell and the
            // destination this machine (C2 on a network it joins).
            if machine == "w0" {
                let reached = held
                    .rows
                    .iter()
                    .find(|row| row.flow.class == Class::ClientToServer && row.flow.network == "air");
                prop_assert!(
                    reached.is_some_and(|row| row.cells.iter().any(|(layer, cell)| *layer
                        == Layer::Firewall
                        && matches!(cell, Cell::Present { claim, .. } if claim == "firewall:answers/air"))
                        && row.cells.iter().any(|(layer, cell)| *layer == Layer::Host
                            && matches!(cell, Cell::AbsentByDesign(_)))),
                    "{:?}",
                    reached
                );
            }
            // The gaps `isolation: none` opens on the router are exactly
            // the layers it takes away.
            if machine == "gw" {
                for (index, unisolated) in project.unisolated.iter().enumerate() {
                    let network = format!("n{index}");
                    let opened: BTreeSet<(Class, Layer)> = held
                        .gaps()
                        .into_iter()
                        .filter(|(flow, _, weakening)| flow.network == network
                            && weakening.entry.id == "clients-not-isolated")
                        .map(|(flow, layer, _)| (flow.class, layer))
                        .collect();
                    let expected: BTreeSet<(Class, Layer)> = if *unisolated {
                        OPENED_BY_ISOLATION_NONE.into_iter().collect()
                    } else {
                        BTreeSet::new()
                    };
                    prop_assert_eq!(opened, expected, "{}", network);
                }
                // What the generator writes is what the matrix has flows
                // of: a service reachable from the internet (C7), the
                // access (C13), the link (C14).
                let classes: BTreeSet<Class> =
                    held.rows.iter().map(|row| row.flow.class).collect();
                let wan = project.unisolated.len();
                if project.services.iter().any(|(_, from, _)| from.contains(&wan)) {
                    prop_assert!(classes.contains(&Class::Inbound), "{classes:?}");
                }
                prop_assert_eq!(
                    classes.contains(&Class::Tunnel),
                    project.has(Optional::Access)
                );
                prop_assert_eq!(
                    classes.contains(&Class::SiteLink),
                    project.has(Optional::Linked)
                );
                // `threats: []` leaves no threat list acting where the
                // router forwards: every such cell a gap, of that finding.
                if project.threats_off && !project.routes.is_empty() {
                    prop_assert!(
                        held.gaps().iter().any(|(_, layer, weakening)| *layer
                            == Layer::ThreatLists
                            && weakening.entry.id == "threat-feed-left-out"),
                        "no list's cell is a gap: {:?}",
                        held.gaps()
                    );
                    for row in &held.rows {
                        for (layer, cell) in &row.cells {
                            if *layer == Layer::ThreatLists {
                                prop_assert!(
                                    matches!(cell, Cell::Gap(weakening)
                                        if weakening.entry.id == "threat-feed-left-out")
                                        || matches!(cell, Cell::AbsentByDesign(_)),
                                    "{}: {:?}", row.flow, cell
                                );
                            }
                        }
                    }
                }
            }
        }
    }
}

/// The paragraph the chapter says of each layer of a flow, with the
/// standard behind it.
const LAYERS_SAID: [(Layer, &str); 9] = [
    (
        Layer::Admission,
        "Who may attach at all. A device on a port is admitted by its certificate, by IEEE \
         802.1X and EAP-TLS (RFC 5216), and a port's role follows from who authenticates on it \
         (Q-493; roadmap M5.72, not built yet). A peer of a WireGuard tunnel or a link between \
         sites is admitted by its key alone.",
    ),
    (
        Layer::Isolation,
        "The clients of a network kept apart, so that what one sends another passes the \
         machine that provides the network and meets its firewall (Q-492). On a wireless \
         network the access point and proxy ARP for a private VLAN (RFC 3069) keep them \
         apart; on a wire, the switch's protected ports or private VLAN, which atomos learns \
         at run time (M5.74) or keeps itself on a switch of its own (M5.71).",
    ),
    (
        Layer::Firewall,
        "The nftables decision: what crosses from one network to another along a declared \
         route and nothing else, what one client may reach of another's on what a machine of \
         the project opens, what answers on each network, forged and bogon senders dropped \
         (BCP 38, RFC 6890).",
    ),
    (
        Layer::ThreatLists,
        "The addresses of botnets' controllers and hijacked netblocks the firewall drops both \
         ways, and the names the resolver refuses through response policy zones (decisions \
         0089 and 0092).",
    ),
    (
        Layer::Ingress,
        "The XDP program on the port, which meets every frame first: forged and bogon frames \
         dropped before the network stack, a newcomer's DHCP and a broadcaster held to their \
         budgets (decision 0086).",
    ),
    (
        Layer::Ids,
        "An engine of atomos's own, one program serving every network with each network's own \
         `HOME_NET`, inspecting each flow once, on the side of the one who answers (roadmap \
         M5.58 and M5.252, not built yet). On the link of a network the router serves it is to \
         say a router advertisement or a DHCPv4 server that is not the router's own, from what \
         the router's port hears (roadmap M5.285, once the engine runs on the image, M5.269).",
    ),
    (
        Layer::Decoys,
        "One decoy address on every internal network, which nothing legitimate ever \
         contacts: every contact is a signal (roadmap M5.128, not built yet).",
    ),
    (
        Layer::RateLimit,
        "A limit per source on every opening, ceilings of connections per client, a route's \
         rate, the SYN proxy's thresholds under a flood (RFC 4987) and the reflector's budget.",
    ),
    (
        Layer::Host,
        "The destination machine's own input chain, where the destination is a machine of \
         atomos: it answers what it opens and nothing else, whatever let the flow reach it.",
    ),
];

/// The topologies the chapter draws, each with its diagram and what it
/// says.
const TOPOLOGIES_DRAWN: [(&str, &str, &str); 5] = [
    (
        "T1: the router as the only switch",
        "protection-topology-router",
        "Every client has a port of the router's own, and every frame passes it: the router \
         keeps the clients apart and its firewall decides each flow. The router's ports as one \
         bridge wait on roadmap M5.42: until then the gateway the acceptance tests boot reaches \
         its clients through one socket and a switch it does not run, whose link's control \
         plane is the wiring's gap below (What the wiring opens).",
    ),
    (
        "T2: a router and one atomos switch",
        "protection-topology-atomos-switch",
        "The switch keeps its client ports apart and lets a client's frame go toward the \
         router alone, the link between the two admitted by the switch's certificate \
         (roadmap M5.71, not built yet).",
    ),
    (
        "T3: a router and two atomos switches",
        "protection-topology-chained-switches",
        "Chained or in a star, each switch's bridge rule lets a client's frame go toward the \
         router alone, so that two clients on different switches are apart as two on one \
         (roadmap M5.71, not built yet).",
    ),
    (
        "T4: a router and a managed switch of another maker",
        "protection-topology-managed-switch",
        "Isolation holds where the switch's client ports are protected or in an isolated \
         private VLAN, as the instructions for its role say. atomos depends on the switch \
         here, and finds a leak at run time (roadmap M5.74). The link's control plane is the \
         switch's too: its DHCP snooping with ARP inspection, RA guard and DHCPv6-Shield keep \
         a rogue server off the link.",
    ),
    (
        "T5: a router and an unmanaged switch",
        "protection-topology-unmanaged-switch",
        "An unmanaged switch carries a frame from one client to another directly: the \
         router never sees it, and nothing of atomos acts on it. atomos finds such a switch \
         at run time (roadmap M5.74). Nothing drops a rogue server's answer on its way to a \
         client either: the router is to say what its port hears of one (roadmap M5.285).",
    ),
];

/// The cells a weakening opens, as classes and layers, on a router that
/// serves one network with a server on it and routes it to the internet.
fn opened_on_a_router(unisolated: bool, threats_off: bool, entry: &str) -> Vec<String> {
    let project = Generated {
        unisolated: vec![unisolated],
        routes: vec![(0, 1)],
        servers: vec![0],
        threats_off,
        services: Vec::new(),
        optional: BTreeSet::new(),
    };
    let machines = project.machines();
    let router = machines
        .iter()
        .find(|machine| machine.name.value == "gw")
        .expect("the router");
    let held = matrix_of("the weakened router", router);
    let opened: BTreeSet<(Class, Layer)> = held
        .gaps()
        .into_iter()
        .filter(|(_, _, weakening)| weakening.entry.id == entry)
        .map(|(flow, layer, _)| (flow.class, layer))
        .collect();
    opened
        .into_iter()
        .map(|(class, layer)| format!("{} ({}) / {}", class.number(), class.named(), layer.named()))
        .collect()
}

/// The fixed table as the chapter shows it, then each cell absent by
/// design with its reason.
fn classes_table() -> String {
    let mut out = String::new();
    for layer in Layer::FLOW {
        let _ = write!(out, " {} |", layer.abbreviation());
    }
    out.push_str("\n| --- |");
    for _ in Layer::FLOW {
        out.push_str(" --- |");
    }
    out.push('\n');
    let mut by_design = Vec::new();
    for class in Class::ALL {
        let _ = write!(out, "| {} {} |", class.number(), class.named());
        for layer in Layer::FLOW {
            let said = match class.needs().iter().find(|(of, _)| *of == layer) {
                Some((_, Need::Required)) => "required",
                Some((_, Need::AbsentByDesign(why))) => {
                    by_design.push((class, layer, *why));
                    "by design"
                }
                None => "",
            };
            let _ = write!(out, " {said} |");
        }
        out.push('\n');
    }
    out.push('\n');
    for (class, layer, why) in by_design {
        let _ = writeln!(
            out,
            "- **{} / {}, by design:** {why}.",
            class.number(),
            layer.named()
        );
    }
    out
}

/// The manual's chapter "How atomos protects each network" (research
/// network-isolation §7.5): the layers, a frame's path, the fixed table
/// with each cell absent by design explained, the topologies and what each
/// weakening opens -- generated from the matrix's own code.
fn chapter() -> String {
    let mut out = String::from(
        "---\ntype: explanation\narea: networking\n---\n\n# How atomos protects each network\n\n\
         Every flow through a network atomos runs meets several layers of protection, each \
         stopping something the others cannot. Which layers a flow must meet depends on its \
         class -- a client reaching another client, a network reaching another, the internet \
         reaching in -- and atomos computes, for every machine, every network and every class, \
         which layer acts and which claim proves it on the running machine (Q-494). \
         `atomos protection show` shows a project's matrix, and every build says it in its \
         summary. This page explains the layers, the classes and the table that joins them; \
         it is generated from the matrix's own code.\n\n## The layers\n\n",
    );
    for (layer, said) in LAYERS_SAID {
        let _ = write!(
            out,
            "**{} ({}).** {said}\n\n",
            layer.named(),
            layer.abbreviation()
        );
    }
    out.push_str(
        "Four more layers hold the machine as a whole rather than a flow: encryption, DNS \
         validation, NTS and mandatory access control. The [protection \
         matrix](../reference/protection-matrix.md) shows all of them for every topology the \
         acceptance tests build.\n\n## A frame's path\n\nA frame arriving at the machine that \
         provides its network meets the layers in this order. A layer drawn as planned is one \
         whose roadmap row is not built yet; the matrix shows it as such, never as present.\n\n\
         {{#diagram protection-frame-path}}\n\n## The classes and the layers they require\n\n\
         The table is fixed: it is part of the code, and a class without a required layer \
         does not pass its tests. `required` means the layer must act on the class; \
         `by design` means it is absent on purpose, for the reason below the table.\n\n| Class |",
    );
    out.push_str(&classes_table());
    out.push_str(
        "\nA machine's cell is absent by design in these places too, where what the class \
         requires has nothing to act on there:\n\n",
    );
    for (place, why) in matrix::ABSENT_BY_DESIGN {
        let _ = writeln!(out, "- **{place}:** {why}.");
    }
    out.push_str(
        "\nEach cell of a machine's matrix is then one of these: **held** -- the layer acts, \
         and one claim with its breaker proves it on the running machine; **absent by \
         design**, with its reason; held by **another machine** -- the network's provider, \
         the machine a flow reaches -- in its own matrix; known only **at run time**, by the \
         roadmap row that judges it there; **not built** yet, by its roadmap row; or a \
         **gap**, opened by a weakening the configuration writes or by the wiring it cannot \
         describe, and said by its finding. A cell a class requires \
         that none of these accounts for is atomos's own fault: `atomos validate`, `atomos \
         protection show` and every build refuse the configuration for it, naming the cell, \
         each once it has bound the machine as it binds it.\n\n\
         ## The topologies\n\nWhere isolation is enforced differs with what stands between a \
         client and the router.\n\n",
    );
    for (title, diagram, said) in TOPOLOGIES_DRAWN {
        let _ = write!(
            out,
            "### {title}\n\n{said}\n\n{{{{#diagram {diagram}}}}}\n\n"
        );
    }
    out.push_str(
        "## What each weakening opens\n\nA weakening is written in the configuration, and the \
         finding that says it names every cell it opens on the machine; the build holds it \
         until the configuration acknowledges it with a reason (decision 0154). On a router \
         that serves one network with a server on it and routes it to the internet:\n\n",
    );
    for (title, entry, unisolated, threats_off) in [
        ("`isolation: none`", "clients-not-isolated", true, false),
        ("`threats: []`", "threat-feed-left-out", false, true),
    ] {
        let _ = write!(out, "**{title}** (`{entry}`) opens:\n\n");
        for cell in opened_on_a_router(unisolated, threats_off, entry) {
            let _ = writeln!(out, "- {cell}");
        }
        out.push('\n');
    }
    out.push_str(
        "## What the wiring opens\n\nA network the machine serves through one socket -- a \
         card, a bond, a VLAN on one -- reaches its clients through a switch or an access \
         point atomos does not run, which alone can drop a rogue DHCP server's answer, a \
         router advertisement or a forged ARP reply: atomos serves IPv4 alone, so the IPv6 \
         router and the DHCPv6 server of each such network are roles any device can take. \
         Every build says so once for the machine, naming each such network and what to \
         switch on at the switch -- DHCP snooping with dynamic ARP inspection, RA guard (RFC \
         6105) and DHCPv6-Shield (RFC 7610) -- an operational finding nobody acknowledges \
         (`control-plane-at-the-switch`). On the same router it opens:\n\n",
    );
    for cell in opened_on_a_router(false, false, AT_THE_SWITCH) {
        let _ = writeln!(out, "- {cell}");
    }
    out.push_str(
        "\n## Related\n\n- [The protection matrix](../reference/protection-matrix.md)\n- [Closed by \
         default](closed-by-default.md)\n- [XDP before the network \
         stack](xdp-before-the-stack.md)\n- [IP reputation and \
         countries](ip-reputation-and-countries.md)\n- [DNS threat \
         protection](dns-threat-protection.md)\n",
    );
    out
}

#[test]
fn the_manual_s_chapter_is_the_one_the_matrix_s_code_makes() {
    // Verifies: REQ-FIREWALL-72
    // Class: C.
    // Research network-isolation §7.5: the chapter "How atomos protects each
    // network", its table and what each weakening opens generated from the
    // matrix's code, never written by hand. Technique: golden comparison
    // (oracle: the chapter generated above).
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../manual/src/concepts/how-atomos-protects-each-network.md");
    atomos_testkit::golden::held(path, chapter());
}
