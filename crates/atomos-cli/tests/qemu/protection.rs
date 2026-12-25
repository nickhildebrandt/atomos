// SPDX-License-Identifier: Apache-2.0

//! The protection matrix's topologies, booted (Q-494, roadmap M5.69;
//! STD-SEC-50): every topology `atomos_config::protection` says is built is
//! booted by its fixture, `TOPOLOGIES` iterated and each fixture matched
//! exhaustively, so that a cell read off a fixture's claims is a cell whose
//! claims run.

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
    }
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
    crate::acceptance::protections::kept_on_while_it_runs(&workspace());
}
