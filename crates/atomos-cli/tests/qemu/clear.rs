// SPDX-License-Identifier: Apache-2.0

//! A router whose resolver asks the world in the clear (roadmap M3.384):
//! the questions it sends there hold RFC 5452's bounds, and fail them once
//! its source ports are narrowed to one.

use atomos_testkit::qemu::workspace;

use crate::acceptance::atomos_test::{atomos_test_told, broken_and_mended};
use crate::acceptance::projects::{CLEAR, with_its_vault};
use crate::acceptance::vaulted::PASSPHRASE;

#[test]
fn a_router_that_asks_in_the_clear_asks_with_ports_and_ids_nobody_guesses() {
    // TR-03148-P's TP.G.3.1 on a running router (roadmap M3.384): its
    // resolver, told `tls_name: none`, asks the world for 200 names never
    // asked before beneath the world's zone delegated unsigned, asked of it
    // from `lan`; the world's resolvers note each question's source port
    // and ID, and the claim holds them to RFC 5452's bounds. Broken -- the
    // ports narrowed to one by the module's own constant -- it fails, and
    // holds again once mended. Every other claim is asked and broken too
    // but one, the world disturbed being the routers' tests': what crossed
    // the wires (`traffic:encrypted`) finds the very questions the router
    // was told to ask in the clear, as no row of its classification lets a
    // question to a resolver upstream pass in the clear (Q-634), and a
    // claim that fails keeps the breaking run from starting.
    let at = workspace();
    let project = with_its_vault(
        CLEAR,
        &["atomos.project.yaml", "router.atomos.yaml"],
        &at.join("clear"),
    );
    let (said, passed) = atomos_test_told(
        &project.join("router.atomos.yaml"),
        &at,
        &[
            "--yes",
            "--leave-out",
            "disturbing",
            "--leave-out",
            "traffic:encrypted",
        ],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    // Asked all but the one left out.
    assert!(
        said.contains("Not asked  1") && said.contains("left out: --leave-out traffic:encrypted"),
        "{said}"
    );
    assert!(
        said.contains("\u{2713} dns:unpredictable ["),
        "dns:unpredictable did not hold:\n{said}"
    );
    broken_and_mended(&said, &["dns:unpredictable"]);
}
