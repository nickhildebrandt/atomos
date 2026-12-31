// SPDX-License-Identifier: Apache-2.0

//! The router of `acceptance::router` on QEMU's user network, its way out
//! the real world: the one place atomos asks the real Quad9 over TLS, by the
//! name the product pins and the trust store the image ships (measurement
//! 0176). Whether it holds depends on how Quad9 judges the address the host
//! goes out by -- on 2026-12-21 Quad9 refused every query from one build
//! machine's, plain and over TLS -- which no gate may: measured, never
//! gating, behind the `real-world` feature no gating stage runs; stage 3's
//! `measurements` stage runs it and records what it said.
//!
//! And the one place a build asks DB-IP for its month of countries: the
//! threat feeds' gateway built with a lock list that pins nothing, so that
//! the build fetches this month's -- or the month before's, where this
//! month's is not posted yet -- and pins it. Whether DB-IP answers, and in
//! how long, no gate may depend on either: the gateway's own test pins a
//! made-up month the harness keeps (`acceptance::threats`).

#![cfg(feature = "real-world")]
#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]

use atomos_testkit::qemu::{self, Machine, Machines, Transcript, user_network, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{it_handed_over, reported, tail};
use crate::acceptance::building::{built_answering, enrolled_firmware, its_lock_list};
use crate::acceptance::kept::machine_own;
use crate::acceptance::router::{router_building, the_router, the_router_s_project};
use crate::acceptance::threats::guarding_gateway_s_project;
use crate::acceptance::vaulted::{PASSPHRASE, named};

/// What the router cannot make true where its way out is the real world:
/// its resolver asks the real world rather than the one the prober signs.
const IN_THE_REAL_WORLD: &[(&str, &str)] = &[
    (
        "dns:validates",
        "the real world's a.root-servers.net is in a zone nobody signed, so no answer for it \
         is marked checked",
    ),
    (
        "dns:refuses_forgeries",
        "and the real world has no bogus.example to refuse, only a name that is not there",
    ),
    (
        "dns:explains_refusals",
        "and so no refusal of bogus.example to explain",
    ),
];

/// The claims of the router's that ask the real world over TLS, which the
/// measurement requires: each upstream reached on port 853, its certificate
/// checked for the name it proves against the trust store the image ships,
/// and a name nobody here serves answered through it.
const OVER_TLS: [&str; 2] = ["dns:reaches/", "dns:answers_for_the_world"];

/// The claims of the router's that ask the world beyond its way out, said
/// as they were answered, the measurement's record: its resolver's, the
/// threat feed it fetches for its zones, its clock's, and the sets its
/// firewall fills from the feeds it fetches.
const OF_THE_WORLD: [&str; 10] = [
    "dns:reaches/",
    "dns:over_tls",
    "dns:answers_for_the_world",
    "dns:refuses_rebinding",
    "dns:validates",
    "dns:refuses_forgeries",
    "dns:explains_refusals",
    "dns:threats/fetched/",
    "time:synchronised",
    "firewall:blocked/",
];

#[test]
#[ignore = "a measurement: run it with --ignored when DoT to the real Quad9 from the host is in question; stage 3's measurements stage runs it (measurement 0176)"]
fn a_router_asks_the_real_quad9_over_tls() {
    // Measurement 0176: the router of the gate test, alone, its way out
    // QEMU's user network, its two private cards on wires nobody connects
    // to. Each claim it makes of the world is said as answered; its
    // resolver's over TLS must hold, and those IN_THE_REAL_WORLD names must
    // fail, so that the list stays the true one.
    let at = workspace();
    let (project, settings) = the_router_s_project(&at);
    router_building(&at, &project, &settings);
    let (vault, own) = machine_own(&project, "router");
    let in_the_real_world = named(IN_THE_REAL_WORLD);
    // On the floor its image carries, known once it is built.
    let described = the_router(&at, (&vault, &own), user_network(), &in_the_real_world);
    let _machines = qemu::declared(Machines::like(1, &described));
    let router = Machine::start(&enrolled_firmware(&at.join("keys"), &at), &at, &described);
    let said = router
        .until(&["TESTD summary"], Timeout::Boot.duration())
        .plain();
    assert!(
        said.transcript()
            .lines()
            .any(|line| line.starts_with("TESTD summary")),
        "the router did not answer for itself:\n{}",
        tail(&said)
    );
    it_handed_over(&said);
    the_real_world_answered(said.transcript());
}

#[test]
#[ignore = "a measurement: run it with --ignored when what DB-IP serves as its month of countries is in question; stage 3's measurements stage runs it"]
fn a_build_pins_this_month_of_db_ip_s_countries() {
    // The threat feeds' gateway, its page narrowed to fifteen countries,
    // built with a lock list that pins nothing: the build asks DB-IP for
    // this month's IP to Country Lite -- the month before's, where DB-IP has
    // not posted this one yet -- and pins it in the lock list it leaves,
    // at an address the module asks for and no larger than it takes. What
    // it pinned is said, the record: the address, the size, the SHA-256.
    let at = workspace();
    let gateway = guarding_gateway_s_project(&at);
    built_answering(
        &at,
        &gateway.display().to_string(),
        (false, None),
        &[PASSPHRASE],
    );
    let lock = its_lock_list(&at);
    let pinned = lock
        .download(atomos_feeds::floor::NAME)
        .expect("the build pinned DB-IP's month");
    let pin = &pinned.pin;
    println!(
        "DB-IP's month of countries, pinned: {}, {} bytes, SHA-256 {}",
        pin.url, pin.size, pin.sha256
    );
    let wanted = atomos_modulekit::download::Wanted {
        name: atomos_feeds::floor::NAME,
        template: atomos_feeds::floor::TEMPLATE,
        most: atomos_feeds::floor::MOST,
        sha256: None,
        git: None,
        version: None,
        purl: None,
        carried: None,
        module: None,
    };
    assert!(
        wanted.admits(&pin.url) && pin.size <= wanted.most,
        "pinned at an address or of a size the module does not ask for: {} {}",
        pin.url,
        pin.size
    );
}

/// What the router's daemon said of the real world, as its transcript
/// `said` holds it: every claim of [`OF_THE_WORLD`]
/// printed as it was answered -- the record -- those of [`OVER_TLS`] held,
/// and those [`IN_THE_REAL_WORLD`] names failed.
fn the_real_world_answered(said: &Transcript) {
    let reported = reported(said);
    let mut answered: Vec<(&str, &str)> = Vec::new();
    for line in &reported {
        let Some((verdict, rest)) = line
            .strip_prefix("TESTD ")
            .and_then(|rest| rest.split_once(' '))
        else {
            continue;
        };
        let id = rest.split([' ', '\t']).next().unwrap_or_default();
        if matches!(verdict, "ok" | "failed")
            && OF_THE_WORLD
                .iter()
                .any(|name| atomos_test_world::selection::names(name, id))
        {
            println!("{line}");
            answered.push((verdict, id));
        }
    }
    for prefix in OVER_TLS {
        let asked: Vec<&str> = answered
            .iter()
            .filter(|(_, id)| atomos_test_world::selection::names(prefix, id))
            .map(|(verdict, _)| *verdict)
            .collect();
        assert!(
            !asked.is_empty() && asked.iter().all(|verdict| *verdict == "ok"),
            "{prefix} did not hold in the real world -- a resolver outside may refuse the \
             address this host goes out by:\n{}",
            reported.join("\n")
        );
    }
    for (claim, _) in IN_THE_REAL_WORLD {
        assert!(
            answered.contains(&("failed", claim)),
            "{claim} held in the real world, and IN_THE_REAL_WORLD says it cannot:\n{}",
            reported.join("\n")
        );
    }
}
