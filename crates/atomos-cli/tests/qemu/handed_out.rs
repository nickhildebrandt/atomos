// SPDX-License-Identifier: Apache-2.0

//! Two DHCP servers on one network, the router's and a service of the
//! person's on another machine of the project, judged over the project's
//! machines (roadmap M3.172; decision 0276 point 1, CD-F1 (a) and CD-F6
//! (a)): refused, naming both; with the router's left out, valid, built and
//! booted, the person's server standing and the other machine on its own
//! address.

use std::path::Path;

use atomos_testkit::qemu::{self, workspace};
use atomos_testkit::timeout::Timeout;

use crate::common::fixtures::{edited, planed};
use crate::{NEIGHBOURS, PASSPHRASE, atomos_test_told, with_its_vault};

/// The address the desk is written at on `lan`, outside the router's run
/// of addresses: a machine of the project needs no DHCP to be addressed.
const DESK: &str = "192.168.30.5";

/// The run of addresses the router hands out on `lan`, in the project's
/// file: atomos's DHCP there, left out by leaving it out.
const RUN: &str = "    dhcp: 192.168.30.100-192.168.30.200\n";

/// The desk's line that lets it sleep, which a machine that runs a service
/// does not write.
const SLEEPS: &str = "sleep: allowed  # lid, keys and idle time may suspend it; a machine that \
                      provides anything never sleeps (derived)\n";

/// The router's acknowledgement that what its services keep -- Kea's
/// leases -- is in memory: raised only where it hands addresses out.
const IN_MEMORY: &str = "acknowledge:\n  - warning: state-in-memory\n";

/// A service of the person's on the desk that answers DHCP on `lan`.
const ITS_OWN_DHCP: &str = "services:\n  - name: leases\n    package: socat\n    command: \
                            [/usr/bin/socat, \"UDP4-RECVFROM:67,fork\", \"OPEN:/dev/null\"]\n    \
                            speaks: [dhcp]\n    reachable_from: [lan]\n";

/// What `atomos validate` says of the project at `project`, and whether
/// it holds it valid.
fn validated(project: &Path) -> (String, bool) {
    let out = crate::common::atomos()
        .args(["validate".as_ref(), project.as_os_str()])
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
        out.status.success(),
    )
}

/// Verifies: REQ-RESOURCE-35, REQ-RESOURCE-66, REQ-RESOURCE-65. Technique:
/// scenario -- the neighbours' project, the desk at an address of its own
/// with a service of the person's that speaks DHCP on `lan`, where the
/// router hands addresses out; then the router's run left out, and the
/// project built and booted, both machines tested by `atomos test`, each
/// beside the other. Oracle: specification (CD-F6 (a): network-wide
/// controls checked over every machine of the project; CD-F1 (a): what can
/// never work together is an error, resolved by changing the project; a
/// part left out is the person's own business) and `atomos test`'s answers
/// -- the two servers refused before anything is built, naming both, where
/// each is written and how each is kept from the network; with the router's
/// DHCP left out, the project valid and booted: the router answers no DHCP
/// on `lan` and claims none, the desk's server runs, and the desk is up on
/// its own address with its name answered there.
#[test]
fn two_dhcp_servers_of_one_project_are_refused_and_with_one_left_out_it_boots() {
    // Both machines' tests of `atomos test`, each beside the other.
    let _machines = qemu::declared(crate::both_tests_of_a_router_and_its_neighbour());
    let at = workspace();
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
    let written = std::fs::read_to_string(&desk).expect("the desk's file");
    // A machine that runs a service never sleeps: its line follows, and is
    // not written.
    let serving = format!(
        "{}{ITS_OWN_DHCP}",
        edited(
            &edited(
                &written,
                "    address: dhcp\n",
                &format!("    address: {DESK}\n")
            ),
            SLEEPS,
            ""
        )
    );
    std::fs::write(&desk, &serving).expect("the desk, serving DHCP");
    // The desk's service asks the project's plane (Q-511, Q-621), which a
    // router that only serves networks does not (D-20261229-2348-3): written
    // on the desk, off the perimeter, where atomos recommends it.
    let file = project.join(atomos_config::project::FILE);
    let declared = std::fs::read_to_string(&file).expect("the project");
    std::fs::write(
        &file,
        planed(&declared, "desk", "the desk's service `leases`"),
    )
    .expect("the project, its plane on the desk");

    let (said, valid) = validated(&project);
    assert!(!valid, "two DHCP servers on lan passed:\n{said}");
    assert!(
        said.contains("the service \"leases\" on desk and router both serve control:dhcpv4@lan"),
        "{said}"
    );
    for (file_name, way_out) in [
        ("desk.atomos.yaml", "out of its `reachable_from`"),
        ("atomos.project.yaml", "leave out \"lan\"'s `dhcp`"),
    ] {
        assert!(
            said.contains(file_name) && said.contains(way_out),
            "{file_name}, {way_out}:\n{said}"
        );
    }

    // The router's DHCP left out: the person's server stands alone. With no
    // lease to keep, the router keeps no state in memory, and no longer
    // acknowledges that it does.
    let handing_out = std::fs::read_to_string(&file).expect("the project");
    std::fs::write(&file, edited(&handing_out, RUN, "")).expect("the project, without its run");
    let router = project.join("router.atomos.yaml");
    let leasing = std::fs::read_to_string(&router).expect("the router's file");
    let start = leasing
        .find(IN_MEMORY)
        .expect("the router acknowledges its state in memory");
    let end = start
        + leasing[start..]
            .find("keyboard:")
            .expect("the router's lines after it");
    std::fs::write(&router, format!("{}{}", &leasing[..start], &leasing[end..]))
        .expect("the router, keeping no leases");
    let (said, valid) = validated(&project);
    assert!(valid, "the router's DHCP left out, still refused:\n{said}");

    let (said, passed) = atomos_test_told(
        &project,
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
    assert!(passed, "the claims did not all hold:\n{said}");
    assert_eq!(said.matches("Test passed").count(), 2, "{said}");
    for claim in [
        // The router: its DHCP closed on `lan`, the desk's name answered.
        "services:dhcp_closed/lan",
        "networks:answers/lan/desk",
        // The desk: up on its own address, its name answered to it, and its
        // own server running.
        "networks:up/lan",
        "networks:named/lan",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim} did not hold:\n{said}"
        );
    }
    // No DHCP of atomos's on `lan`: nothing claims it answers.
    assert!(
        !said.contains("services:dhcp/lan"),
        "the router claims DHCP on lan:\n{said}"
    );
}
