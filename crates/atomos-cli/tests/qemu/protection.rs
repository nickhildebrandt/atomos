// SPDX-License-Identifier: Apache-2.0

//! The protection matrix's topologies, booted (Q-494, roadmap M5.69;
//! STD-SEC-50): every topology `atomos_config::protection` says is built is
//! booted by its fixture, `TOPOLOGIES` iterated and each fixture matched
//! exhaustively, so that a cell read off a fixture's claims is a cell whose
//! claims run -- and the router as the only switch (T1, the gateway) booted
//! again to break the claim of every cell of its matrix per network and
//! flow class, each held while whole and failing while broken.

use std::collections::BTreeSet;
use std::path::Path;

use atomos_config::protection::{Built, Fixture, TOPOLOGIES};
use atomos_testkit::qemu::workspace;

use crate::{
    LINKED, NEIGHBOURS, PASSPHRASE, UPLINKS, admitted, atomos_test_told, atomos_typed,
    changed_in_its_project, with_its_vault,
};

#[test]
fn every_built_topology_of_the_protection_matrix_holds_every_claim_its_image_carries() {
    // Verifies: STD-SEC-50
    // Class: C.
    // The protection matrix (Q-494, M5.69): its cells are read off the
    // claims each built topology's machine derives, and each of those
    // machines is booted here, by construction -- `TOPOLOGIES` iterated, and
    // a fixture the match below has no way to boot a match that does not
    // compile -- and every claim its image carries answered. A merge leaves
    // out what is done to the machine once its claims held, which each
    // topology's own test does (Q-189); the release tier does it here too.
    // Technique: exhaustive over the matrix's topologies (oracle: the
    // daemon's and the prober's answers to each claim).
    // One workspace for the test, a directory of it for each topology.
    let whole = workspace();
    for topology in TOPOLOGIES {
        let Built::Booted(fixture) = topology.built else {
            continue;
        };
        let at = whole.directory(&format!("protection-{fixture:?}").to_lowercase());
        // The fixture's machine, below the crate, and its file's name.
        let machine = format!("data/machines/{}", fixture.path());
        let file = Path::new(fixture.path())
            .file_name()
            .expect("a machine's file");
        let tested = match fixture {
            // Tested with its router booted beside it, which serves it.
            Fixture::Desk => with_its_vault(
                NEIGHBOURS,
                &[
                    "atomos.project.yaml",
                    "router.atomos.yaml",
                    "desk.atomos.yaml",
                ],
                &at.join("neighbours"),
            ),
            Fixture::Gateway => {
                let gateway = changed_in_its_project(&at, &machine, |shipped| shipped);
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
                let dialled = changed_in_its_project(&at, &machine, |shipped| shipped);
                admitted(dialled.as_os_str());
                atomos_typed(
                    &[
                        "vault".as_ref(),
                        "set".as_ref(),
                        dialled.as_os_str(),
                        "isp".as_ref(),
                    ],
                    &[PASSPHRASE, "the ISP's password"],
                );
                dialled
            }
            Fixture::Linked => {
                let project = at.join("linked");
                std::fs::create_dir_all(&project).expect("a directory for the project");
                for file in [
                    "atomos.project.yaml",
                    "gw-berlin.atomos.yaml",
                    "gw-hamburg.atomos.yaml",
                ] {
                    std::fs::copy(Path::new(LINKED).join(file), project.join(file))
                        .expect("the fixture");
                }
                admitted(project.as_os_str());
                project.join(file)
            }
        };
        // The router as the only switch (T1) is broken too, cell by cell:
        // the claim of every cell its matrix holds broken (Q-230), every
        // other claim answered and left unbroken, which the gateway's own
        // test breaks. Every other topology's breaking run is its own
        // test's.
        let (said, passed) = atomos_test_told(
            &tested,
            &at,
            &[
                "--yes",
                "--leave-out",
                "disturbing",
                "--leave-out",
                "breaking",
            ],
            &[PASSPHRASE],
        );
        assert!(
            passed && said.contains("Test passed"),
            "{}: the claims did not all hold:\n{said}",
            topology.name
        );
        // The router as the only switch (T1) is booted again and broken
        // cell by cell: the claim of every cell its matrix holds -- each
        // among those the image answered -- broken (Q-230), every other
        // claim it answered left unbroken, which the gateway's own test
        // breaks. Every other topology's breaking run is its own test's.
        if fixture == Fixture::Gateway {
            broken_cell_by_cell(topology.name, &tested, &at, &said);
        }
    }
}

/// The breaking run of the machine `tested` over the claims of its
/// protection matrix's cells alone, `said` its test's run: each cell's
/// claim answered there, and failing while broken.
fn broken_cell_by_cell(topology: &str, tested: &Path, at: &Path, said: &str) {
    let answered = ticked(said);
    let cells = cell_claims(tested);
    for claim in &cells {
        assert!(
            answered.contains(claim.as_str()),
            "{topology}: the claim of a cell, {claim}, is not among those the image answered:\n{said}"
        );
    }
    let mut told: Vec<&str> = vec!["--yes", "--leave-out", "disturbing"];
    for claim in answered
        .iter()
        .copied()
        .filter(|claim| !cells.contains(*claim))
    {
        told.extend(["--unbroken", claim]);
    }
    let (said, passed) = atomos_test_told(tested, at, &told, &[PASSPHRASE]);
    assert!(
        passed && said.contains("Breaking passed"),
        "{topology}: a cell's claim did not fail while broken:\n{said}"
    );
    let (_, breaking) = said
        .split_once("each said as it is broken")
        .unwrap_or_else(|| panic!("no breaking run was told:\n{said}"));
    // Each ticked there: failed while broken, and held again once mended --
    // the claim itself, never one whose id merely begins with it.
    let broken = ticked(breaking);
    for claim in &cells {
        assert!(
            broken.contains(claim.as_str()),
            "{topology}: the claim of a cell, {claim}, did not fail while broken:\n{said}"
        );
    }
}

#[test]
fn a_claim_is_ticked_by_its_whole_id_never_by_one_it_begins() {
    // Verifies: STD-SEC-50. Technique: error guessing -- two claims of the
    // gateway's cells, one id the beginning of the other's; a step line;
    // a claim nothing broke. Oracle: docs/cli.md, a claim broken as it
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

/// Of the machine `tested`, as `atomos doc protection` answers its matrix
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
            "doc".as_ref(),
            "protection".as_ref(),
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
