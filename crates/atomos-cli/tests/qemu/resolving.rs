// SPDX-License-Identifier: Apache-2.0

//! Where a machine asks about names, one derived answer (roadmap M3.188),
//! on a running machine: a server behind somebody else's router.

use atomos_testkit::qemu::workspace;

use crate::acceptance::atomos_test::atomos_test_told;
use crate::acceptance::projects::{RESOLVING, with_its_vault};
use crate::acceptance::vaulted::PASSPHRASE;

// A router whose resolver asks the world in the clear asks it with source
// ports and IDs nobody guesses (M3.384).
#[path = "clear.rs"]
mod clear;

#[test]
fn a_server_behind_somebody_s_router_asks_the_resolvers_it_names_through_its_own() {
    // Where a machine asks, one derived answer (roadmap M3.188): a server
    // at a fixed address on a network nobody in the project runs, its
    // resolvers named in its `dns` block, asks them through a resolver of
    // its own -- over TLS, every answer checked -- and nothing else: its
    // resolver file names the loopback, its Unbound answers a name there
    // within its ceiling, and each resolver its block names answers it, the
    // prober standing as the router and the world behind it (Q-275). Every
    // claim is broken and mended too; the world disturbed is the routers'
    // tests'.
    let at = workspace();
    let project = with_its_vault(
        RESOLVING,
        &["atomos.project.yaml", "server.atomos.yaml"],
        &at.join("resolving"),
    );
    let (said, passed) = atomos_test_told(
        &project.join("server.atomos.yaml"),
        &at,
        &["--yes", "--leave-out", "disturbing"],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    assert!(said.contains("Not asked  0"), "{said}");
    for claim in [
        "dns:the_machine_asks_itself",
        "dns:answers_on_the_loopback",
        "dns:resolves_through_itself",
        "dns:upstream/9.9.9.9",
        "dns:reaches/9.9.9.9",
        "dns:reaches/149.112.112.112",
        "hardening:confined/unbound.service",
        "hardening:running/unbound.service",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} [")),
            "{claim} did not hold:\n{said}"
        );
    }
}
