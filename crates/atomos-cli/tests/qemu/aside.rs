// SPDX-License-Identifier: Apache-2.0

//! A machine on networks that are no way out beside its way out (Q-330;
//! finding acts-r5-1, the study leasewayout): whatever their servers route,
//! neither becomes its way out nor takes its way out's own network.

use atomos_testkit::qemu::{self, workspace};

use crate::acceptance::atomos_test::{atomos_test_told, prober, the_plane};
use crate::acceptance::vaulted::{PASSPHRASE, admitted};
use crate::acceptance::vm::changed_in_its_project;
use crate::common::administrator::acknowledging;
use crate::common::fixtures::SKEWED_BESIDE;

/// The machine whose way out it leases by DHCP; the test gives it two
/// networks beside it that the internet is not behind and one it serves
/// ([`SKEWED_BESIDE`]).
const SKEWED: &str = "data/machines/skewed/skewed.atomos.yaml";

/// The skewed machine and its project at `at` as [`SKEWED_BESIDE`] makes
/// them, an administrator admitted and the vault made, what its machine
/// raises acknowledged: the machine's file.
fn beside_its_way_out(at: &std::path::Path) -> std::path::PathBuf {
    let (Some((machine, beside)), Some(declared)) = (SKEWED_BESIDE.machine, SKEWED_BESIDE.project)
    else {
        panic!("the form changes the machine and its project");
    };
    let configuration = changed_in_its_project(at, SKEWED, |fixture| beside(&fixture));
    let project = at.join(atomos_config::project::FILE);
    let text = std::fs::read_to_string(&project).expect("the project");
    std::fs::write(&project, declared(&text)).expect("the project");
    admitted(at.as_os_str());
    acknowledging(at, machine, SKEWED_BESIDE.acknowledges);
    configuration
}

/// What the summary says, its frame and its spaces taken out: a phrase a
/// cell wrapped is found whole.
fn unwrapped(said: &str) -> String {
    said.chars()
        .filter(|character| {
            !character.is_whitespace() && !('\u{2500}'..='\u{257f}').contains(character)
        })
        .collect()
}

/// `summed`, an [`unwrapped`] summary, without what the machine's host took
/// that a failed answer says first (`atomos_test_world::answer::Taken`'s
/// `said_of`, its figures the run's own): what a disturbance found reads
/// on from its `failed,` as it did before the host's share was said.
fn untaken(summed: &str) -> String {
    const TAKEN: &str = "themachine'shosttook";
    const ITS_END: &str = "accountedtonothing;";
    let mut left = summed;
    let mut out = String::with_capacity(summed.len());
    while let Some(start) = left.find(TAKEN) {
        out.push_str(&left[..start]);
        let rest = &left[start..];
        let Some(end) = rest.find(ITS_END) else {
            panic!("what the host took said without its end:\n{summed}");
        };
        left = &rest[end + ITS_END.len()..];
    }
    out.push_str(left);
    out
}

/// Verifies: REQ-NET-872, REQ-NET-873, REQ-NET-875, REQ-NET-876. Technique:
/// scenario, fault-injection. Oracle: specification. Escape: ESC-56. A
/// machine on two networks that are no way out, their servers hostile,
/// keeps its way out under every lease; each claim breaks under develop's
/// form, and the study's breakers (2) and (3) are said as measured.
#[test]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_lease_on_a_network_that_is_no_way_out_never_makes_it_the_way_out() {
    // The prober's server on each network that is no way out answers as a
    // hostile one there would from the first: the site's two halves beside
    // `172.0.0.0/8`, `10.0.0.0/7`, the first half of the way out's own
    // network, `0.0.0.0/1`, `128.0.0.0/1` and `0.0.0.0/0`, by option 121, for
    // a lease of twenty seconds renewed by unicast. Every claim holds under
    // it; the claim of each network breaks under develop's form (its profile
    // up again without table and rules, live) in the breaking run. Then the
    // set by option 121, 249 and 33 in turn, every claim asked under each;
    // the site's routes alone, under which develop's form leaves each
    // network's claim standing; and, under option 121 again, the study's
    // breakers: R0 taken away -- the way out's router, in its private
    // network, answered by the network's lease (F1) --, and the range's rule
    // taken away on `public` -- its own subnet, its server's among it,
    // answered by the way out (G1) --, each mended by the profile brought up
    // again, its lease lost at its renewal as the prober's server sees the
    // machine ask anew; a packet forwarded from `lan`, which the machine
    // serves, by the way out; and each network's profile brought up before
    // the way out's. Every other disturbance is the other tests'.
    // The machine, its project's plane (`plane: skewed`), so held to the
    // plane's floor, and the prober beside it.
    let _machines = qemu::declared(the_plane().and(prober()));
    let at = workspace();
    let configuration = beside_its_way_out(&at);
    let mut arguments = vec!["--yes"];
    for left in [
        "time", "delay", "loss", "cables", "provider", "air", "uplink", "dhcp", "dns", "disk",
        "member", "alone", "reset", "reboot",
    ] {
        arguments.extend(["--leave-out", left]);
    }
    // The vault's passphrase, which the build that makes the project's CA
    // into it asks for.
    let (said, passed) = atomos_test_told(&configuration, &at, &arguments, &[PASSPHRASE]);
    eprintln!("what atomos test said:\n{said}");
    assert!(passed, "the claims did not all hold:\n{said}");
    assert!(said.contains("Disturbing passed"), "{said}");
    // Broken by develop's form in the breaking run: an address only a default
    // route leads to answered by the network's lease, its `128.0.0.0/1` in
    // `main` (the study's proof, row D-hostile), its profile up again without
    // table and rules once its lease is taken.
    for network in ["storage", "public"] {
        let claim = format!("networks:no_way_out/{network}");
        assert!(
            said.lines().any(|line| {
                line.contains(&format!("\u{2713} {claim} ["))
                    && line.contains(&format!("192.0.2.1 by {network} through"))
                    && line.ends_with("where it is routed by uplink, the way out")
            }),
            "{claim} not broken by a lease answering what only a default route leads to \
             under develop's form:\n{said}"
        );
    }
    let summed = untaken(&unwrapped(&said));
    for (network, came) in [
        ("storage", "underdevelop'sformandthesite'sroutesalone:held"),
        ("public", "underdevelop'sformandthesite'sroutesalone:held"),
        // G1: the public network's own subnet answered by the way out.
        ("public", "withoutitsrangerule:failed,198.19.2.1byuplink"),
        ("storage", "withoutitsrangerule:nonetaken"),
        // Each brought up before the way out: its rules stand as before.
        ("storage", "upbeforethewayout:held"),
        ("public", "upbeforethewayout:held"),
    ] {
        assert!(
            summed.contains(&format!("{network}{came}")),
            "{network} {came}:\n{said}"
        );
    }
    // G1 to its end: the lease lost at its renewal -- its server's answer
    // by unicast routed away -- and asked for anew, as the prober's server
    // saw it.
    assert!(
        summed.contains("bypublic,itsownnetwork;itsleaselostatitsrenewal:"),
        "G1's lease not lost at its renewal:\n{said}"
    );
    // A packet forwarded from the network the machine serves leaves by the
    // way out, under the hostile leases as under none.
    assert!(
        summed.contains("forwardedfromlan:192.0.2.1from")
            && summed.contains("onlanbyuplinkthrough"),
        "no packet forwarded from lan by the way out:\n{said}"
    );
    // F1: the way out's router answered by a lease without R0 -- the first
    // network's at least: an R0 of a network asked before it asks `main`
    // first for every network after.
    assert!(
        ["storage", "public"]
            .iter()
            .any(|network| summed.contains(&format!(
                "{network}withoutitsr0rule:failed,10.100.0.1by{network}"
            ))),
        "no lease took the way out's router without R0:\n{said}"
    );
}
