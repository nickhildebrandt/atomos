// SPDX-License-Identifier: Apache-2.0

//! What crosses a link between sites (Q-274; realuse-r12-1, the
//! coordinator's ruling of 2026-12-30): the networks the link names, and
//! nothing else. Berlin's router of the `linked-named` fixture runs its
//! desks' network and its administrators', and dials Hamburg's, which runs
//! the branch's desks; the link names Berlin's desks and the branch. Berlin's
//! router is tested with Hamburg's booted beside it, the prober standing on
//! the branch's network as one of its clients, with an address of its DHCP
//! pool: the branch reaches the desks and they it, each claim of its own
//! broken by its forwarding rule taken out; the branch reaches nothing of the
//! administrators, nor they it -- the way out of Berlin broken by the
//! administrators let into the tunnel and translated onto Berlin's address
//! there, which Hamburg admits. The same project with the administrators
//! named as well: then they cross -- what shows the claim that the branch
//! does not reach them able to fail, which no breaker of Berlin's can, as
//! Hamburg holds it.

use std::path::Path;

use atomos_testkit::qemu::workspace;

use crate::acceptance::atomos_test::atomos_test_told;
use crate::acceptance::projects::LINKED_NAMED;
use crate::acceptance::vaulted::{PASSPHRASE, admitted};

/// The fixture's files.
const FILES: [&str; 3] = [
    "atomos.project.yaml",
    "gw-berlin.atomos.yaml",
    "gw-hamburg.atomos.yaml",
];

/// The fixture copied to `at`, its link naming what `networks` says, its
/// vault admitting the test's administrator; the project's directory.
fn crossing_named(at: &Path, networks: &str) -> std::path::PathBuf {
    std::fs::create_dir_all(at).expect("a directory for the project");
    for file in FILES {
        std::fs::copy(Path::new(LINKED_NAMED).join(file), at.join(file)).expect("the fixture");
    }
    let project = at.join(FILES[0]);
    let written = std::fs::read_to_string(&project).expect("the project");
    let crossing = written.replacen(
        "    networks: [lan-ber, lan-ham]\n",
        &format!("    networks: {networks}\n"),
        1,
    );
    assert!(
        networks == "[lan-ber, lan-ham]" || crossing != written,
        "the fixture's link names [lan-ber, lan-ham]"
    );
    std::fs::write(&project, crossing).expect("the project, its link's networks written");
    admitted(at.as_os_str());
    at.to_path_buf()
}

/// Verifies: REQ-NET-852. Technique: scenario, two sites' routers booted
/// beside each other, and the same project with the administrators'
/// network named. Oracle: specification (the coordinator's ruling of
/// 2026-12-30 and its three breakers: an address of the branch's DHCP pool
/// does not reach the administrators' network; a named network still
/// works; each broken by its rule removed or widened).
#[test]
fn a_link_carries_the_networks_it_names_and_no_other_both_ways() {
    let at = workspace();
    // As the fixture is: the desks and the branch cross, each way, each
    // claim broken by its forwarding rule taken out and mended; the
    // administrators and the branch are apart. What is done to a machine
    // once its claims held is the other tests' (Q-189), and what the network
    // asks of each opening the firewall's own tests break (measurement
    // 0073).
    let project = crossing_named(&at.join("named"), "[lan-ber, lan-ham]");
    let (said, passed) = atomos_test_told(
        &project.join("gw-berlin.atomos.yaml"),
        &at,
        &[
            "--yes",
            "--leave-out",
            "disturbing",
            "--unbroken",
            crate::acceptance::atomos_test::FIREWALL_ANSWERS,
        ],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert!(said.contains("Breaking passed"), "{said}");
    for claim in [
        "links:carries/ber-ham",
        "links:crosses/ber-ham/lan-ber/lan-ham",
        "links:crosses/ber-ham/lan-ham/lan-ber",
        "links:apart/ber-ham/lan-ham/mgmt-ber",
        "links:apart/ber-ham/mgmt-ber/lan-ham",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim}:\n{said}"
        );
    }
    // Broken on Berlin, the administrators' way into the tunnel: asked while
    // broken, with what it saw, never passed over as one no breaker reaches.
    let broken = "\u{2713} links:apart/ber-ham/mgmt-ber/lan-ham [";
    assert!(
        said.lines().any(|line| {
            line.contains(broken)
                && line.split_once("] ").is_some_and(|(_, asked)| {
                    asked.contains(": ") && !asked.contains("not breakable")
                })
        }),
        "{said}"
    );
    // Widened: the administrators named as well, the branch reaches them and
    // they it -- what the claims that they do not were held against.
    let widened = crossing_named(&at.join("widened"), "[lan-ber, mgmt-ber, lan-ham]");
    let (said, passed) = atomos_test_told(
        &widened.join("gw-berlin.atomos.yaml"),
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
    for claim in [
        "links:crosses/ber-ham/lan-ham/mgmt-ber",
        "links:crosses/ber-ham/mgmt-ber/lan-ham",
        "links:crosses/ber-ham/lan-ber/lan-ham",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim}:\n{said}"
        );
    }
    assert!(!said.contains("links:apart/"), "{said}");
}
