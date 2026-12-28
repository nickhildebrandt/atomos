// SPDX-License-Identifier: Apache-2.0

//! A class as a sample of two: two desks of one image booted beside the
//! router, each named from its machine ID and told apart by the router's
//! answers ([`super`]).

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines};

use super::acceptance::atomos_test::{image_at_most, prober, the_plane};
use super::acceptance::projects::SAMPLED;
use super::{PASSPHRASE, atomos_test_told, with_its_vault, workspace};

#[test]
fn a_class_is_tested_as_two_devices_that_keep_out_of_each_other_s_way() {
    // A class as a sample of two: a desk of the class tested by its file,
    // the router booted beside it, and another desk of the same image booted
    // before it. Each names itself at boot from its machine ID (Q-273), and
    // the router hands each an address and answers each by the name its
    // lease carries. The prober finds both by their cards and asks the
    // router the name of each address: two names, and neither missing --
    // a name both had would be the last lease's, and the other desk's
    // address would be answered by none, whichever asked first.
    // The router, the project's plane, both desks and the prober.
    let _machines = qemu::declared(
        the_plane()
            .and(Machines::of(2, image_at_most(), Display::OF_A_MACHINE))
            .and(prober()),
    );
    let at = workspace();
    // The router's clock is served over NTS from the instance's CA (Q-263).
    let project = with_its_vault(
        SAMPLED,
        &[
            "atomos.project.yaml",
            "router.atomos.yaml",
            "desk.atomos.yaml",
        ],
        &at.join("sampled"),
    );
    // A degraded link's rounds are the project test's to prove
    // (`atomos_test_boots_a_project_s_machines_beside_each_other`), a
    // hostile lease the aside test's: here what is asked is that two
    // machines of a class keep out of each other's way.
    let (said, passed) = atomos_test_told(
        &project.join("desk.atomos.yaml"),
        &at,
        &[
            "--yes",
            "--leave-out",
            "routes",
            "--leave-out",
            "breaking",
            "--leave-out",
            "delay",
            "--leave-out",
            "loss",
        ],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert_eq!(
        said.matches("Test passed").count(),
        1,
        "the desk's alone:\n{said}"
    );
    assert!(
        !said.contains("one machine of the class is booted, not two"),
        "both desks were booted:\n{said}"
    );
    for claim in [
        // Its name, of its class's and its machine ID.
        "system:hostname/live",
        // That name answered with its own address by the router, the other
        // desk beside it.
        "networks:named/lan",
        // And the two desks told apart by the router, asked from the
        // network.
        "networks:apart/lan",
        // And from the network, by the prober, which found it by its card.
        "ssh:closed/lan",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim}:\n{said}"
        );
    }
}
