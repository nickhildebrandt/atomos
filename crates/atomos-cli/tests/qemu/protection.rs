// SPDX-License-Identifier: Apache-2.0

//! The protection matrix's topologies, booted (Q-494, roadmap M5.69;
//! STD-SEC-50): every topology `atomos_config::protection` says is built is
//! booted by its fixture in a test of its own, named for it, each fixture
//! matched exhaustively and `TOPOLOGIES` held to the tests, so that a cell
//! read off a fixture's claims is a cell whose claims run -- and, in a test
//! of its own, the router as the only switch
//! (T1, the gateway) booted to break the claim of every cell of its matrix
//! per network and flow class, each held while whole and failing while
//! broken.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use atomos_config::protection::{Built, Fixture, TOPOLOGIES};
use atomos_config::schema::operator_tests::steps::DISTURBANCES;
use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, Workspace, workspace};

use crate::acceptance::atomos_test::{a_boot_of_atomos_test, prober};
use crate::{
    LINKED, NEIGHBOURS, PASSPHRASE, UPLINKS, admitted, atomos_stored, atomos_test_narrowed,
    atomos_test_run, atomos_typed, changed_in_its_project, release_tier, with_its_vault,
};

/// What each built topology of the matrix is disturbed by in the release
/// tier (roadmap M0.693): every disturbance once over the matrix, not once
/// a topology -- each does the same to any machine and asks every claim of
/// it again, and the release tier gave all five topologies the whole round,
/// one after another (9,275 s on atomos-build4, 2026-12-30). What a
/// topology alone can show stays with it ([`ITS_OWN`]); the rest is spread
/// where each applies -- a wire for a link's delay and loss, an address by
/// DHCP for DHCP gone and the resolvers it is told of gone.
const DISTURBED_ON: [(Fixture, &[&str]); 5] = [
    (Fixture::Desk, &["cables", "delay"]),
    (Fixture::Gateway, &["disk", "reboot"]),
    (Fixture::Uplinks, &["uplink", "loss"]),
    (Fixture::Dialling, &["provider", "reset"]),
    (Fixture::Linked, &["dhcp", "dns"]),
];

/// The disturbances only one topology of the matrix can show, each on it:
/// the first of several ways out gone (Q-272), and the provider it dials
/// hanging up.
const ITS_OWN: [(&str, Fixture); 2] = [
    ("uplink", Fixture::Uplinks),
    ("provider", Fixture::Dialling),
];

/// The step `atomos test` names each disturbance the matrix gives by, as
/// its route lists it (`Disturbance::step` of atomos-cli's testing): a
/// disturbance that does not apply to a machine is passed over without a
/// word, so that the run's "Disturbing passed" alone would not show it
/// done. A step is one line of the run's output, ticked once it passed;
/// the summary's table wraps its words.
const DONE: [(&str, &str); 10] = [
    ("cables", "Pull every cable out and plug it back"),
    ("delay", "Delay every frame on its wired segments"),
    ("disk", "Fill its writable layer and each pool"),
    ("reboot", "Reboot it, and ask every claim again"),
    ("uplink", "Pull the cable of its first way out"),
    ("loss", "Lose a frame in a hundred on its wired segments"),
    ("provider", "Hang its provider up"),
    ("reset", "Press its reset button"),
    ("dhcp", "Take DHCP away for longer than a lease"),
    ("dns", "Take the world's resolvers away a while"),
];

/// The disturbances no topology of the matrix is given, each with why and
/// the test that gives it.
const NOT_ON_THE_MATRIX: [(&str, &str); 4] = [
    (
        "time",
        "the virtual clock's alone, which this test does not run: \
         a_router_lives_some_eight_hours_on_the_virtual_clock_and_every_claim_holds (Q-266)",
    ),
    (
        "air",
        "no topology of the matrix joins a WLAN: \
         a_machine_joins_its_wlan_through_an_access_point_the_test_stands_for",
    ),
    (
        "member",
        "no cluster of the matrix is built (M5.1): \
         a_cluster_of_three_servers_is_healthy_and_keeps_its_quorum_when_one_is_gone",
    ),
    (
        "alone",
        "no cluster of the matrix is built (M5.1): \
         a_cluster_of_three_servers_is_healthy_and_keeps_its_quorum_when_one_is_gone",
    ),
];

/// What the matrix's test tells `atomos test` of `fixture`'s machine, in a
/// run of the release tier where `release`: every claim asked, each broken
/// and mended but those `unbroken` names -- broken on another topology
/// ([`unbroken_over_the_matrix`]) -- and of the disturbances those [`DISTURBED_ON`]
/// gives it alone, each other one another topology's; in any other run, as
/// a merge, the claims alone -- what is done to the machine once they held
/// is each topology's own test's (Q-189).
fn told_of_the_matrix(fixture: Fixture, release: bool, unbroken: &BTreeSet<String>) -> Vec<&str> {
    if !release {
        return vec![
            "--yes",
            "--leave-out",
            "disturbing",
            "--leave-out",
            "breaking",
        ];
    }
    let its = DISTURBED_ON
        .iter()
        .find(|(on, _)| *on == fixture)
        .map_or(&[][..], |(_, words)| *words);
    let mut told = vec!["--yes"];
    for word in DISTURBANCES {
        if !its.contains(&word) {
            told.extend(["--leave-out", word]);
        }
    }
    for id in unbroken {
        told.extend(["--unbroken", id.as_str()]);
    }
    told
}

/// What each topology's run leaves unbroken in the release tier, in the
/// order of `carried` -- each topology with the claims its image carries,
/// those its configuration derives, as `atomos validate --expectations`
/// lists them, and each it carries as every image does (layers,
/// exhaustion, hardening ...) among them; the image's daemon answers each
/// left unbroken and does not break it (REQ-TEST-783):
/// every claim an earlier topology of the matrix broke, and the claims of
/// the gateway's cells, which their own test breaks
/// ([`the_gateway_s_cells_each_fail_while_broken_and_hold_once_mended`]).
/// Each such claim is so broken once over the matrix, as each
/// disturbance is done once ([`DISTURBED_ON`]); every claim is still
/// answered on every topology, broken or not.
fn unbroken_over_the_matrix(
    carried: &[(Fixture, BTreeSet<String>)],
    cells: &BTreeSet<String>,
) -> Vec<BTreeSet<String>> {
    let mut broken = cells.clone();
    carried
        .iter()
        .map(|(_, claims)| {
            let elsewhere: BTreeSet<String> = claims.intersection(&broken).cloned().collect();
            broken.extend(claims.iter().cloned());
            elsewhere
        })
        .collect()
}

/// `fixture`'s project laid out in `at`, its directory of the matrix's
/// workspace: the machine the matrix's test runs `atomos test` on, and the
/// file of the machine whose claims that run breaks -- the desk's, whose
/// router is booted beside it to serve it.
fn topology_laid_out(fixture: Fixture, at: &Path) -> (PathBuf, PathBuf) {
    // The fixture's machine, below the crate, and its file's name.
    let machine = format!("data/machines/{}", fixture.path());
    let file = Path::new(fixture.path())
        .file_name()
        .expect("a machine's file");
    let tested = match fixture {
        // Tested with its router booted beside it, which serves it.
        Fixture::Desk => {
            let project = with_its_vault(
                NEIGHBOURS,
                &[
                    "atomos.project.yaml",
                    "router.atomos.yaml",
                    "desk.atomos.yaml",
                ],
                &at.join("neighbours"),
            );
            let desk = project.join("desk.atomos.yaml");
            return (project, desk);
        }
        Fixture::Gateway => {
            let gateway = changed_in_its_project(at, &machine, |shipped| shipped);
            admitted(at.as_os_str());
            gateway
        }
        Fixture::Uplinks => with_its_vault(
            UPLINKS,
            &["atomos.project.yaml", "router.atomos.yaml"],
            &at.join("uplinks"),
        )
        .join(file),
        Fixture::Dialling => {
            let dialled = changed_in_its_project(at, &machine, |shipped| shipped);
            admitted(dialled.as_os_str());
            atomos_stored((dialled.as_os_str(), "isp"), "the ISP's password");
            dialled
        }
        Fixture::Linked => {
            let project = at.join("linked");
            std::fs::create_dir_all(&project).expect("a directory for the project");
            for file in [
                "atomos.project.yaml",
                "gw-berlin.atomos.yaml",
                "gw-hamburg.atomos.yaml",
                "gw-munich.atomos.yaml",
            ] {
                std::fs::copy(Path::new(LINKED).join(file), project.join(file))
                    .expect("the fixture");
            }
            admitted(project.as_os_str());
            project.join(file)
        }
    };
    (tested.clone(), tested)
}

/// A built topology of the matrix, laid out for its run.
struct LaidTopology {
    /// The topology's name in the matrix.
    name: &'static str,
    /// Its fixture.
    fixture: Fixture,
    /// Its directory of the matrix's workspace.
    at: PathBuf,
    /// What `atomos test` is run on ([`topology_laid_out`]).
    tested: PathBuf,
    /// The file of the machine whose claims that run breaks.
    breaks: PathBuf,
}

/// The built topology `name`, `fixture`'s, laid out in its directory of
/// `whole`, the matrix's workspace.
fn topology_in(whole: &Workspace, name: &'static str, fixture: Fixture) -> LaidTopology {
    let at = whole.directory(&format!("protection-{fixture:?}").to_lowercase());
    let (tested, breaks) = topology_laid_out(fixture, &at);
    LaidTopology {
        name,
        fixture,
        at,
        tested,
        breaks,
    }
}

/// The built topologies of the matrix, each laid out in its directory of
/// `whole`, the matrix's workspace, in the matrix's order.
fn built_in(whole: &Workspace) -> Vec<LaidTopology> {
    TOPOLOGIES
        .iter()
        .filter_map(|topology| match topology.built {
            Built::Booted(fixture) => Some(topology_in(whole, topology.name, fixture)),
            Built::Planned(_) => None,
        })
        .collect()
}

/// What each of `built`'s runs leaves unbroken in the release tier
/// ([`unbroken_over_the_matrix`]), each topology's claims as its image carries them
/// and the gateway's cells as `atomos protection show` says them.
fn unbroken_of(built: &[LaidTopology]) -> Vec<BTreeSet<String>> {
    let carried: Vec<(Fixture, BTreeSet<String>)> = built
        .iter()
        .map(|laid| (laid.fixture, carried_claims(&laid.breaks)))
        .collect();
    let cells = built
        .iter()
        .find(|laid| laid.fixture == Fixture::Gateway)
        .map_or_else(BTreeSet::new, |laid| cell_claims(&laid.tested));
    unbroken_over_the_matrix(&carried, &cells)
}

// Each built topology of the matrix is a test of its own, named for it
// ([`test_of`]): one can be run alone, several hosts share the matrix, and
// a topology that does not hold hides none after it (the coordinator,
// 2027-01-01, where the one test over all of them stopped at the desk for
// five hours' worth of the others).

#[test]
fn a_machine_on_a_network_it_joins_holds_every_claim_its_image_carries() {
    // Verifies: STD-SEC-50
    // Class: C.
    // Technique: one topology of the matrix's, booted by its fixture
    // (oracle: the daemon's and the prober's answers to each claim).
    holds_every_claim_its_image_carries(Fixture::Desk);
}

#[test]
fn a_router_the_internet_reaches_into_holds_every_claim_its_image_carries() {
    // Verifies: STD-SEC-50
    // Class: C.
    // Technique: one topology of the matrix's, booted by its fixture
    // (oracle: the daemon's and the prober's answers to each claim).
    holds_every_claim_its_image_carries(Fixture::Gateway);
}

#[test]
fn a_router_going_out_by_several_ways_holds_every_claim_its_image_carries() {
    // Verifies: STD-SEC-50
    // Class: C.
    // Technique: one topology of the matrix's, booted by its fixture
    // (oracle: the daemon's and the prober's answers to each claim).
    holds_every_claim_its_image_carries(Fixture::Uplinks);
}

#[test]
fn a_machine_dialling_its_provider_holds_every_claim_its_image_carries() {
    // Verifies: STD-SEC-50
    // Class: C.
    // Technique: one topology of the matrix's, booted by its fixture
    // (oracle: the daemon's and the prober's answers to each claim).
    holds_every_claim_its_image_carries(Fixture::Dialling);
}

#[test]
fn a_hub_of_two_wireguard_links_holds_every_claim_its_image_carries() {
    // Verifies: STD-SEC-50
    // Class: C.
    // Technique: one topology of the matrix's, booted by its fixture
    // (oracle: the daemon's and the prober's answers to each claim).
    holds_every_claim_its_image_carries(Fixture::Linked);
}

/// The test of the topology `fixture` boots, by its name: every fixture
/// has one, the match below exhaustive, so that a topology built later
/// names its test here before it compiles -- and
/// [`every_built_topology_of_the_matrix_is_a_test_of_its_own_by_name`]
/// holds each name to a test of this file that boots that fixture.
const fn test_of(fixture: Fixture) -> &'static str {
    match fixture {
        Fixture::Desk => "a_machine_on_a_network_it_joins_holds_every_claim_its_image_carries",
        Fixture::Gateway => {
            "a_router_the_internet_reaches_into_holds_every_claim_its_image_carries"
        }
        Fixture::Uplinks => {
            "a_router_going_out_by_several_ways_holds_every_claim_its_image_carries"
        }
        Fixture::Dialling => "a_machine_dialling_its_provider_holds_every_claim_its_image_carries",
        Fixture::Linked => "a_hub_of_two_wireguard_links_holds_every_claim_its_image_carries",
    }
}

/// The protection matrix (Q-494, M5.69) at one topology, `fixture`'s: its
/// cells are read off the claims each built topology's machine derives,
/// and that machine is booted here -- a fixture `topology_laid_out`'s match
/// has no way to boot a match that does not compile -- and every claim its
/// image carries answered. A merge leaves out what is done to the machine
/// once its claims held, which each fixture's project's own tests do
/// (Q-189); the release tier breaks each claim once over the matrix
/// ([`unbroken_over_the_matrix`], each topology laid out to know what those
/// before it break) and does each disturbance once, spread over its
/// topologies ([`DISTURBED_ON`], roadmap M0.693). Its boot the largest a
/// plane's machine beside another of its project and the prober: the
/// router beside the desk, Berlin's gateway beside Hamburg's -- each plane
/// on the plane's floor.
fn holds_every_claim_its_image_carries(fixture: Fixture) {
    let _machines = qemu::declared(
        Machines::of(
            1,
            crate::acceptance::atomos_test::PLANE,
            Display::OF_A_MACHINE,
        )
        .and(a_boot_of_atomos_test()),
    );
    let name = TOPOLOGIES
        .iter()
        .find(|topology| matches!(topology.built, Built::Booted(booted) if booted == fixture))
        .map_or("a topology the matrix does not list", |topology| {
            topology.name
        });
    let whole = workspace();
    let release = release_tier();
    let (laid, unbroken) = if release {
        let built = built_in(&whole);
        let unbroken = unbroken_of(&built);
        built
            .into_iter()
            .zip(unbroken)
            .find(|(laid, _)| laid.fixture == fixture)
            .expect("a built topology of the matrix")
    } else {
        (topology_in(&whole, name, fixture), BTreeSet::new())
    };
    // The gateway's cells are broken in the test below.
    let (said, passed) = atomos_test_run(
        &laid.tested,
        &laid.at,
        (
            &told_of_the_matrix(fixture, release, &unbroken),
            &[PASSPHRASE],
        ),
        ("real", None),
    );
    assert!(
        passed && said.contains("Test passed"),
        "{name}: the claims did not all hold:\n{said}"
    );
    if release {
        assert!(
            said.contains("Breaking passed") && said.contains("Disturbing passed"),
            "{name}: not broken and disturbed as the release tier asks:\n{said}"
        );
        let (_, words) = DISTURBED_ON
            .iter()
            .find(|(on, _)| *on == fixture)
            .expect("a row of each built topology");
        for word in *words {
            let (_, done) = DONE
                .iter()
                .find(|(its, _)| its == word)
                .expect("what each disturbance says done");
            assert!(
                said.lines().any(|line| {
                    line.trim_start().starts_with('\u{2713}') && line.contains(done)
                }),
                "{name}: {word} was not done, which no other topology does:\n{said}"
            );
        }
    }
}

#[test]
fn every_built_topology_of_the_matrix_is_a_test_of_its_own_by_name() {
    // Verifies: STD-SEC-50. Technique: exhaustive over the matrix's
    // topologies. Oracle: this file's own text -- each built topology's
    // test, by the name `test_of` gives it, boots that topology's fixture
    // and no other, and every test that boots one is a topology's.
    let source = include_str!("protection.rs");
    let booting: Vec<&str> = source
        .lines()
        .filter(|line| {
            line.trim_start()
                .starts_with("holds_every_claim_its_image_carries(Fixture::")
        })
        .collect();
    let mut built = 0;
    for topology in TOPOLOGIES {
        let Built::Booted(fixture) = topology.built else {
            continue;
        };
        built += 1;
        let test = format!("#[test]\nfn {}() {{\n", test_of(fixture));
        let body = source
            .split_once(&test)
            .and_then(|(_, after)| after.split_once("\n}\n"))
            .map_or_else(
                || {
                    panic!(
                        "{}: no test {} in this file",
                        topology.name,
                        test_of(fixture)
                    )
                },
                |(body, _)| body,
            );
        assert!(
            body.contains(&format!(
                "holds_every_claim_its_image_carries(Fixture::{fixture:?});"
            )),
            "{}: its test boots another fixture:\n{body}",
            topology.name
        );
    }
    assert_eq!(booting.len(), built, "{booting:?}");
}

/// Verifies: REQ-CI-6215. Technique: exhaustive. Oracle: specification.
/// Every disturbance `atomos test` does is done once over the built
/// topologies of the matrix in the release tier, or named with the test
/// that does it, and the matrix's test knows what each says done; what a
/// topology alone can show is done to it; each topology is broken there,
/// and a merge neither breaks nor disturbs. Nothing is laid out, built or
/// booted: the configuration's list of disturbances (the words `atomos test
/// --leave-out` takes) and the matrix's topologies.
#[test]
fn the_release_tier_disturbs_the_protection_matrix_once_by_each_disturbance() {
    /// The words `told` leaves out.
    fn left_out<'a>(told: &[&'a str]) -> Vec<&'a str> {
        told.windows(2)
            .filter(|pair| pair[0] == "--leave-out")
            .map(|pair| pair[1])
            .collect()
    }
    let built: Vec<Fixture> = TOPOLOGIES
        .iter()
        .filter_map(|topology| match topology.built {
            Built::Booted(fixture) => Some(fixture),
            Built::Planned(_) => None,
        })
        .collect();
    let rows: Vec<Fixture> = DISTURBED_ON.iter().map(|(fixture, _)| *fixture).collect();
    assert_eq!(
        rows, built,
        "a row for each built topology, in the matrix's order"
    );
    let none = BTreeSet::new();
    // The matrix's test knows what each disturbance it gives says done.
    let given: BTreeSet<&str> = DISTURBED_ON
        .iter()
        .flat_map(|(_, words)| words.iter().copied())
        .collect();
    let said: BTreeSet<&str> = DONE.iter().map(|(word, _)| *word).collect();
    assert_eq!(given, said, "what each disturbance given says done");
    for word in DISTURBANCES {
        let done_on: Vec<Fixture> = built
            .iter()
            .copied()
            .filter(|fixture| !left_out(&told_of_the_matrix(*fixture, true, &none)).contains(&word))
            .collect();
        let named = NOT_ON_THE_MATRIX.iter().any(|(not, _)| *not == word);
        assert_eq!(
            (done_on.len(), named),
            (usize::from(!named), named),
            "{word}: done on {done_on:?} in the release tier, where once over the matrix, or \
             named apart"
        );
        if let Some((_, own)) = ITS_OWN.iter().find(|(its, _)| *its == word) {
            assert_eq!(done_on, [*own], "{word} is its topology's own");
        }
    }
    for (word, why) in NOT_ON_THE_MATRIX {
        assert!(DISTURBANCES.contains(&word) && !why.is_empty(), "{word}");
    }
    for fixture in built {
        let release = told_of_the_matrix(fixture, true, &none);
        assert!(
            !left_out(&release)
                .iter()
                .any(|word| ["breaking", "disturbing"].contains(word)),
            "{fixture:?}: broken and disturbed in the release tier: {release:?}"
        );
        let merge = left_out(&told_of_the_matrix(fixture, false, &none));
        assert_eq!(merge, ["disturbing", "breaking"], "{fixture:?}");
    }
}

/// Verifies: REQ-CI-6215. Technique: exhaustive. Oracle: specification.
/// Every claim the images of the matrix's built topologies carry -- each
/// their configurations derive, the claims every image carries among them
/// -- is broken in the release tier by exactly one of the matrix's runs -- a cell of the
/// gateway's by the cells' own test -- and none is left unbroken by all of
/// them: each topology laid out as the matrix's test lays it out and its
/// claims listed by `atomos validate --expectations`, nothing built or
/// booted; each claim left unbroken by its whole id, never a family.
#[test]
fn the_release_tier_breaks_each_claim_of_the_protection_matrix_once() {
    let whole = workspace();
    let built = built_in(&whole);
    let carried: Vec<(Fixture, BTreeSet<String>)> = built
        .iter()
        .map(|laid| (laid.fixture, carried_claims(&laid.breaks)))
        .collect();
    let cells = built
        .iter()
        .find(|laid| laid.fixture == Fixture::Gateway)
        .map(|laid| cell_claims(&laid.tested))
        .expect("the gateway is built");
    let unbroken = unbroken_over_the_matrix(&carried, &cells);
    let mut breakers: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for id in &cells {
        breakers
            .entry(id.as_str())
            .or_default()
            .push("the cells' own test");
    }
    for ((laid, (_, claims)), unbroken) in built.iter().zip(&carried).zip(&unbroken) {
        assert!(
            unbroken.is_subset(claims),
            "{}: left unbroken what its image does not carry",
            laid.name
        );
        for id in unbroken {
            assert!(
                !id.ends_with([':', '/']),
                "{id}: a claim's id that would leave unbroken every claim it begins"
            );
        }
        for id in claims.difference(unbroken) {
            breakers.entry(id.as_str()).or_default().push(laid.name);
        }
    }
    for (_, claims) in &carried {
        for id in claims {
            let by = &breakers[id.as_str()];
            assert_eq!(by.len(), 1, "{id}: broken by {by:?}");
        }
    }
    assert!(
        unbroken.iter().any(|left| !left.is_empty()),
        "no claim is carried by two topologies of the matrix: nothing is spared"
    );
}

#[test]
fn the_gateway_s_cells_each_fail_while_broken_and_hold_once_mended() {
    // Verifies: STD-SEC-50
    // Class: C.
    // The router as the only switch (T1, the gateway) booted to break the
    // claim of every cell its protection matrix holds (Q-230, roadmap
    // M5.231): each answered as holding, failing while broken and holding
    // again once mended. Every other claim its image carries is left out
    // of the run -- neither machine asks it, so none is held or broken
    // again: the gateway's topology's test above holds each of them on the
    // same machine, and the gateway's own test breaks them. Nor is a breaker's evidence given up:
    // the 374 inside claims of the gateway this run once broke too each
    // failed while broken, by the same id and declaration, in at least two
    // other tests of the look of bcff9ccdea (2026-12-27) besides the
    // gateway's own -- 13 for the median claim.
    // Technique: exhaustive over the gateway's cells (oracle: `atomos
    // protection show`, the claims it says hold a cell; the daemon's and
    // the prober's answers while each is whole, broken and mended).
    // The gateway runs its project's plane: `atomos test` boots it on the
    // plane's floor, beside the prober.
    let _machines = qemu::declared(
        Machines::of(
            1,
            crate::acceptance::atomos_test::PLANE,
            Display::OF_A_MACHINE,
        )
        .and(prober()),
    );
    let whole = workspace();
    let at = whole.directory("protection-gateway-broken");
    let machine = format!("data/machines/{}", Fixture::Gateway.path());
    let tested = changed_in_its_project(&at, &machine, |shipped| shipped);
    admitted(at.as_os_str());
    let cells = cell_claims(&tested);
    // The claims the image carries, as `atomos validate --expectations`
    // lists them of the machine bound as its build binds it -- a network
    // that arrives untagged carries no claim of a tag -- each but a cell's
    // left out by its whole id; one ending in `:` or `/` would leave out
    // every claim it begins.
    let carried = carried_claims(&tested);
    let uncarried: Vec<&String> = cells.difference(&carried).collect();
    assert!(
        uncarried.is_empty(),
        "the claims of cells not among those the image carries: {uncarried:?}\n\
         (the image carries {} claims, the cells name {})",
        carried.len(),
        cells.len()
    );
    let left_out: BTreeSet<String> = carried
        .into_iter()
        .filter(|id| !cells.contains(id))
        .collect();
    assert!(
        !left_out.is_empty(),
        "no claim of the image is left out: the run would hold every one again"
    );
    for id in &left_out {
        assert!(
            !id.ends_with([':', '/']),
            "{id}: a claim's id that would leave out every claim it begins"
        );
    }
    // Left out in every tier: the release tier disturbs the gateway and asks
    // every other claim in its topology's test above, and not twice.
    let mut elsewhere: Vec<&str> = vec!["--leave-out", "disturbing"];
    for id in &left_out {
        elsewhere.extend(["--leave-out", id.as_str()]);
    }
    let (said, passed) =
        atomos_test_narrowed(&tested, &at, (&["--yes"], &elsewhere), &[PASSPHRASE]);
    assert!(
        passed && said.contains("Breaking passed"),
        "a cell's claim did not hold whole or did not fail while broken:\n{said}"
    );
    let (asked, breaking) = said
        .split_once("each said as it is broken")
        .unwrap_or_else(|| panic!("no breaking run was told:\n{said}"));
    // Each ticked before it: answered as holding; and after it: failed while
    // broken, and held again once mended -- the claim itself, never one whose
    // id merely begins with it.
    let answered = ticked(asked);
    let broken = ticked(breaking);
    for claim in &cells {
        assert!(
            answered.contains(claim.as_str()),
            "the claim of a cell, {claim}, is not among those the image answered:\n{said}"
        );
        assert!(
            broken.contains(claim.as_str()),
            "the claim of a cell, {claim}, did not fail while broken:\n{said}"
        );
    }
}

#[test]
fn a_claim_is_ticked_by_its_whole_id_never_by_one_it_begins() {
    // Verifies: STD-SEC-50. Technique: error guessing -- two claims of the
    // gateway's cells, one id the beginning of the other's; a step line;
    // a claim nothing broke. Oracle: the command reference, a claim broken as it
    // should is ticked, one nothing broke is said with `-`.
    let said = " \u{2713} [5/6] Break each the prober asks: it asks\n     \u{2713} \
                firewall:limit/private/udp/5353 [firewall.limit:9] 4 of 9: it failed\n     - \
                firewall:limit/private/udp/53 [firewall.limit:9] 5 of 9: nothing broke it\n";
    let broken = ticked(said);
    assert_eq!(
        broken.into_iter().collect::<Vec<_>>(),
        ["firewall:limit/private/udp/5353"]
    );
}

/// The claims `said` ticks, each by its whole id: a claim is said as a tick,
/// then `<id> [<origin>] <n> of <all>`; a step of the run, a tick then
/// `[<n>/<all>] <what it did>`, is none.
fn ticked(said: &str) -> BTreeSet<&str> {
    said.lines()
        .filter_map(|line| line.split_once("\u{2713} ")?.1.split_whitespace().next())
        .filter(|claim| !claim.starts_with('[') && claim.contains(':'))
        .collect()
}

/// The claims the image of the machine `tested` carries, each by its id, as
/// `atomos validate --expectations` lists them under *Expectations*: a row
/// a claim, its id at the row's start, then `level` and its level -- on the
/// next line, indented, where the id is wider than its column.
fn carried_claims(tested: &Path) -> BTreeSet<String> {
    let said = atomos_typed(
        &[
            "validate".as_ref(),
            tested.as_os_str(),
            "--expectations".as_ref(),
        ],
        &[],
    );
    let (_, listed) = said
        .split_once("Expectations \u{2500}")
        .unwrap_or_else(|| panic!("no claim is listed:\n{said}"));
    let carried: BTreeSet<String> = listed
        .lines()
        .take_while(|line| !line.starts_with('\u{251c}') && !line.starts_with('\u{2514}'))
        .filter_map(|line| {
            // A row's first line begins with its id; a line that goes on
            // with a row begins with spaces.
            let row = line.strip_prefix("\u{2502} ")?;
            let id = row.split_whitespace().next()?;
            (row.starts_with(id) && id.contains(':')).then(|| id.to_owned())
        })
        .collect();
    // As many as the summary counts above them: no row misread.
    let counted = said
        .lines()
        .find_map(|line| {
            line.strip_prefix("\u{2502} Expectations")?
                .split_whitespace()
                .next()?
                .parse::<usize>()
                .ok()
        })
        .unwrap_or_else(|| panic!("no count of the claims:\n{said}"));
    assert!(
        !carried.is_empty() && carried.len() == counted,
        "{}: {} claims read of the {counted} listed:\n{said}",
        tested.display(),
        carried.len()
    );
    carried
}

/// Of the machine `tested`, as `atomos protection show` answers its matrix
/// -- bound on the sockets it names, as its build binds it -- the claims
/// that hold a cell, each written in backticks after `held by`.
fn cell_claims(tested: &Path) -> BTreeSet<String> {
    let project = tested.parent().expect("the machine's project");
    let name = tested
        .file_name()
        .and_then(|file| file.to_str())
        .and_then(|file| file.strip_suffix(".atomos.yaml"))
        .expect("a machine's file");
    let said = atomos_typed(
        &[
            "protection".as_ref(),
            "show".as_ref(),
            "-p".as_ref(),
            project.as_os_str(),
            "-m".as_ref(),
            name.as_ref(),
        ],
        &[],
    );
    let cells: BTreeSet<String> = said
        .split("held by `")
        .skip(1)
        .filter_map(|after| after.split_once('`'))
        .map(|(claim, _)| claim.to_owned())
        .collect();
    assert!(
        !cells.is_empty(),
        "{}: no cell is held:\n{said}",
        tested.display()
    );
    cells
}

#[test]
fn a_router_s_protections_refuse_a_stop_by_hand_hold_through_it_and_stop_at_its_reboot() {
    // Verifies: REQ-FIREWALL-196, REQ-FIREWALL-197, REQ-FIREWALL-198
    // Class: C.
    // Nobody switches a protection off on a running machine
    // (D-20261224-1421): each unit that holds one refuses root's stop, and
    // the prober's forged sources, closed ports and floods are still
    // dropped after; each claim of the units broken by its refusal lifted
    // and mended; the machine's own clean reboot stops them and every claim
    // holds again after it. Technique: scenario with breakers (oracle: the
    // daemon's and the prober's answers).
    // The gateway runs its project's plane: `atomos test` boots it on the
    // plane's floor, beside the prober.
    let _machines = qemu::declared(
        Machines::of(
            1,
            crate::acceptance::atomos_test::PLANE,
            Display::OF_A_MACHINE,
        )
        .and(prober()),
    );
    crate::acceptance::protections::kept_on_while_it_runs(&workspace());
}
