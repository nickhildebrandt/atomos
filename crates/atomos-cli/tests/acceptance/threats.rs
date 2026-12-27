// SPDX-License-Identifier: Apache-2.0

//! A router that refuses what the DNS threat feeds list (decision 0089),
//! drops what the firewall's lists name and narrows a page to countries
//! (decision 0092): the gateway as it ships, with a name let through, a
//! page reached from the fifteen countries of the largest networks alone,
//! its organisation's TAXII 2.1 collection fetched with the credentials its
//! vault holds (roadmap M5.175), and eleven tests of its operator's -- a
//! listed name refused with the answer a refusal gives, the name let through
//! answered, a fetch that fails keeping the version before, a version that
//! would empty a large zone refused, the address of a name the machine never
//! refuses taken out of a version, the name the collection lists refused
//! under its word, a fetch of the collection that fails and a version of it
//! that would empty it each keeping the version before, the world's DROP
//! list loaded into the firewall's set, a DROP fetch that fails keeping the
//! set as it was, and the ruleset loading the floor's 177,000 prefixes in
//! time -- asked beside every claim, each broken and mended, the world
//! serving the feeds and the collection. Two tests of one gateway, beside
//! each other, as they share nothing but what every acceptance test
//! shares: the feeds' own claims and every claim broken, its tests of steps
//! left out ([`refused_and_let_through`]); and the operator's tests of
//! steps, each in a world of its own and its last check broken there
//! ([`steps_taken`]). Each builds its own gateway and boots every world from
//! its own disk, the feeds fetched in it from the world the prober stands
//! for: no world of one holds a version the other's steps read. And the
//! same gateway on a pool, rebooted: its leases and the feeds' zones outlive
//! the reboot (decision 0094).

use std::path::{Path, PathBuf};

use super::atomos_test::{atomos_test_told, broken_and_mended, held_when_first_told};
use super::building::{built_answering, output};
use super::kept::vault_secret;
use super::prober::GATEWAY_CONFIGURATION;
use super::vaulted::{PASSPHRASE, admitted, atomos_typed};
use super::vm::{assembled, changed_in_its_project};
use crate::common::fixtures;
use crate::common::guarding::COLLECTION_ENTRY;

/// The claims of the feeds, the firewall's lists and the narrowed page the
/// test of the feeds asks to hold ([`refused_and_let_through`]), every
/// claim broken and mended beside them.
const FEEDS: [&str; 21] = [
    "dns:threats/feodo",
    "dns:threats/feodo/version",
    "dns:threats/collection",
    "dns:threats/collection/version",
    "firewall:blocked/collection",
    "firewall:blocked/collection/dropped",
    "tests:an-allowed-name-is-answered",
    "tests:the-drop-list-is-in-the-firewall",
    "tests:the-ruleset-loads-the-floor-in-time",
    "firewall:blocked/feodo",
    "firewall:blocked/feodo/dropped",
    "firewall:blocked/drop",
    "firewall:blocked/drop/dropped",
    "hardening:confined/atomos-feeds.service",
    "hardening:confined/atomos-feeds-load.service",
    "hardening:confined/atomos-feeds-sets.service",
    "dns:threats/allows/allowed.example",
    "firewall:countries/page",
    "firewall:countries/page/floor",
    "firewall:countries/page/narrowed",
    "services:narrowed/page/uplink/tcp/8443",
];

/// The operator's tests of steps (decision 0277 §3) the test of the steps
/// asks to hold ([`steps_taken`]), each in a world of its own and broken by its
/// last check there: every test of steps the gateway carries
/// ([`tests_of_steps`]), which the test of the feeds leaves out.
const STEPS: [&str; 8] = [
    "tests:a-collected-name-is-refused",
    "tests:a-failed-collection-fetch-keeps-the-version-before",
    "tests:a-failed-fetch-keeps-the-firewall-s-set",
    "tests:a-failed-fetch-keeps-the-version-before",
    "tests:a-listed-answer-is-refused",
    "tests:a-needed-address-is-taken-out-of-a-version",
    "tests:a-vanished-collection-is-refused",
    "tests:a-vanished-version-is-refused",
];

/// The operator's tests of steps of the gateway `gateway` -- of its project
/// -- by their ids, in their order: each held to be [`STEPS`], so that no
/// test of steps is asked by neither of the gateway's two tests.
fn tests_of_steps(gateway: &Path) -> Vec<String> {
    use atomos_config::expectations::{Check, derive};
    let mut steps: Vec<String> = derive(&assembled(gateway))
        .into_iter()
        .filter(|claim| matches!(claim.check, Check::Steps(_)))
        .map(|claim| claim.id)
        .collect();
    steps.sort();
    assert_eq!(steps, STEPS, "the gateway's tests of steps");
    steps
}

/// The gateway as it ships, a name let through and the tests of the threat
/// protection added, built in `at` as the project of one machine as
/// [`super::prober::gateway_as_it_ships`] builds it, its project fetching
/// its organisation's TAXII 2.1 collection with the credentials an operator
/// sets in its vault (roadmap M5.175): the machine's file, and the
/// passphrase its own vault opens by.
fn guarding_gateway(at: &Path) -> (PathBuf, String) {
    let gateway = changed_in_its_project(at, GATEWAY_CONFIGURATION, |shipped| {
        fixtures::guarding_gateway(&shipped)
    });
    let project = at.join(atomos_config::project::FILE);
    let declared = std::fs::read_to_string(&project).expect("the project");
    std::fs::write(&project, fixtures::guarding_project(&declared))
        .expect("the project, with its collection");
    admitted(at.as_os_str());
    let (entry, credentials) = COLLECTION_ENTRY;
    atomos_typed(
        &[
            "vault".as_ref(),
            "set".as_ref(),
            at.as_os_str(),
            entry.as_ref(),
        ],
        &[PASSPHRASE, credentials],
    );
    built_answering(
        at,
        &gateway.display().to_string(),
        (false, None),
        &[PASSPHRASE],
    );
    std::fs::copy(
        at.join("keys").join("secure-boot-db.crt"),
        at.join("atomos.project.keys").join("secure-boot-db.crt"),
    )
    .expect("the db certificate the image was signed under");
    (gateway, vault_secret(at, "passphrase_gateway"))
}

/// The guarding gateway's image built in `at` tested beside the prober,
/// whose world serves Feodo Tracker's and Spamhaus DROP's lists at their
/// addresses -- one entry, the address the world answers `listed.example`
/// with -- with its vault, opened by its own passphrase `own`, and its keys,
/// the disturbances left out and `more` said: what the run said, and whether
/// it passed.
fn tested(at: &Path, own: &str, more: &[&str]) -> (String, bool) {
    let image = output(at, "img");
    let (vault, keys) = (
        at.join("keys").join("vault").display().to_string(),
        at.join("atomos.project.keys").display().to_string(),
    );
    let mut arguments = vec![
        "--yes",
        "--vault",
        &vault,
        "--keys",
        &keys,
        "--leave-out",
        "disturbing",
    ];
    arguments.extend_from_slice(more);
    atomos_test_told(&image, at, &arguments, &[own])
}

/// The guarding gateway built in `at` and tested beside the prober
/// ([`tested`]), its operator's tests of steps left out -- [`steps_taken`]'s --
/// every other claim broken and mended: every claim holds, the feed's
/// canary refused and its kept version said, the name let through answered
/// at the very address the feed lists, the collection's canary refused and
/// its firewall's set filled, DROP's list in the firewall's set, and a page
/// narrowed to fifteen countries by the database the image carries --
/// which every load of the ruleset fills the set from, in time -- refused
/// to the prober, which stands at an address no country holds.
pub(crate) fn refused_and_let_through(at: &Path) {
    let (gateway, own) = guarding_gateway(at);
    let mut more = Vec::new();
    for id in tests_of_steps(&gateway) {
        more.extend(["--leave-out".to_owned(), id]);
    }
    let more: Vec<&str> = more.iter().map(String::as_str).collect();
    let (said, passed) = tested(at, &own, &more);
    assert!(passed, "the gateway's claims did not all hold:\n{said}");
    for claim in FEEDS {
        assert!(
            said.contains(&format!("\u{2713} {claim} ")),
            "{claim}:\n{said}"
        );
    }
}

/// The guarding gateway built in `at` and tested beside the prober
/// ([`tested`]), every claim asked in its first boot and none broken but
/// its operator's tests of steps, each taken in a world of its own and
/// broken by its last check there -- [`refused_and_let_through`] breaks
/// every other: every claim holds, a listed answer refused and logged, the
/// version before kept when the next fetch fails, a version refused where
/// it would empty a large zone, an address the machine needs taken out of
/// a version, the collection's own name refused under its word and its
/// version before kept on a failed fetch and on one that would empty it,
/// and the firewall's set kept as it was when DROP's fetch fails.
pub(crate) fn steps_taken(at: &Path) {
    let (gateway, own) = guarding_gateway(at);
    let steps = tests_of_steps(&gateway);
    // Every family of claims but the operator's tests left unbroken, and
    // every operator's test but those of steps: the breaking run breaks
    // nothing more than each test of steps' last check, in its own world.
    let mut unbroken: Vec<String> = atomos_config::expectations::derive(&assembled(&gateway))
        .into_iter()
        .filter_map(|claim| {
            let (family, rest) = claim.id.split_once(':')?;
            if family != "tests" {
                return Some(format!("{family}:"));
            }
            (!rest.contains('/') && !steps.contains(&claim.id)).then_some(claim.id)
        })
        .collect();
    unbroken.sort();
    unbroken.dedup();
    let mut more = Vec::new();
    for selector in &unbroken {
        more.extend(["--unbroken", selector.as_str()]);
    }
    let (said, passed) = tested(at, &own, &more);
    assert!(passed, "the gateway's claims did not all hold:\n{said}");
    for claim in STEPS {
        assert!(
            said.contains(&format!("\u{2713} {claim} ")),
            "{claim}:\n{said}"
        );
    }
    worlds_beside_each_other(&said, &STEPS);
}

/// That a run, which said `said`, took the tests of steps `tests` in worlds
/// beside each other, as many at once as the host held (rule 3.3, roadmap
/// M0.491): it said how many and by what, and each world's own time -- and
/// as many worlds began together as it said it would take at once, each
/// world taking minutes, so that none of a later wave begins with them.
#[expect(
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are \
              no tool's output (CONTRIBUTING.md §6b)"
)]
pub(crate) fn worlds_beside_each_other(said: &str, tests: &[&str]) {
    let collapsed = said.split_whitespace().collect::<Vec<_>>().join(" ");
    let worlds = tests.len();
    let plural = if worlds == 1 { "" } else { "s" };
    let sized = format!("note: {worlds} world{plural} of tests of steps, ");
    let at_once = collapsed
        .split_once(&sized)
        .and_then(|(_, rest)| rest.split_once(" at once at the most: the host has "))
        .and_then(|(count, _)| count.parse::<usize>().ok());
    let Some(at_once) = at_once else {
        panic!("no sizing of the worlds:\n{said}");
    };
    let began = |test: &str| {
        collapsed
            .split_once(&format!("note: {test}'s world began "))
            .map(|(_, rest)| rest.starts_with("0.0 s after the first and took "))
    };
    let mut together = 0;
    for test in tests {
        let Some(first) = began(test) else {
            panic!("{test}'s world's time was not said:\n{said}");
        };
        together += usize::from(first);
    }
    assert_eq!(
        together,
        at_once.min(worlds),
        "the worlds that began together:\n{said}"
    );
    // What the run said of its worlds, kept in the test's own output as
    // well: a run that passed keeps no workspace, and measurement 0435
    // reads each world's time from here.
    for note in collapsed
        .split("note: ")
        .filter(|note| note.contains("world"))
    {
        eprintln!("note: {}", note.trim_end());
    }
}

/// The guarding gateway of [`guarding_gateway`] on its pool
/// ([`fixtures::gateway_on_a_pool`]), as a
/// configuration of its project in `at`, its administrator the tests' own:
/// tested by `atomos test` beside the prober, which takes a lease of it on
/// each network it hands addresses out on, and the world serving Feodo
/// Tracker's list. Rebooted -- every other disturbance left out -- and every
/// claim asked again: Kea's leases and the feeds' zones each outlived the
/// reboot in their datasets, what each held before it there after it
/// (`state:outlived<path>`); and booted again to break each of those two
/// claims, every other one answered and left unbroken: each failed while
/// broken and held once mended (the review of 2026-12-16, finding 5).
pub(crate) fn kept_through_a_reboot(at: &Path) {
    use atomos_config::state::{FEEDS, LEASES};
    let gateway = changed_in_its_project(at, GATEWAY_CONFIGURATION, |shipped| {
        fixtures::gateway_on_a_pool(&shipped)
    });
    admitted(at.as_os_str());
    crate::common::administrator::acknowledging(at, "gateway.atomos.yaml", fixtures::ON_A_POOL);
    let claims = [LEASES, FEEDS].map(|place| format!("state:outlived{}", place.path));
    // Every kind of claim but the state model's answered and not broken:
    // the gateway's own test breaks them (Q-239).
    let mut kinds: Vec<String> = atomos_config::expectations::derive(&assembled(&gateway))
        .into_iter()
        .filter_map(|claim| Some(format!("{}:", claim.id.split_once(':')?.0)))
        .filter(|kind| kind != "state:")
        .collect();
    kinds.sort();
    kinds.dedup();
    let mut arguments = vec!["--yes"];
    for left in [
        "time", "delay", "loss", "cables", "dhcp", "dns", "disk", "reset",
    ] {
        arguments.extend(["--leave-out", left]);
    }
    for kind in &kinds {
        arguments.extend(["--unbroken", kind.as_str()]);
    }
    let (said, passed) = atomos_test_told(&gateway, at, &arguments, &[PASSPHRASE]);
    assert!(passed, "the gateway's claims did not all hold:\n{said}");
    assert!(
        said.contains("Disturbing passed") && said.contains("rebooted"),
        "{said}"
    );
    for claim in &claims {
        assert!(
            held_when_first_told(&said, claim) == 1,
            "{claim} was not held at the first asking:\n{said}"
        );
    }
    broken_and_mended(&said, &claims.each_ref().map(String::as_str));
}
