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
//! time -- asked beside every claim, the world serving the feeds and the
//! collection, and each claim the threat protection adds broken and mended:
//! what the gateway claims as it ships, alike, is broken by
//! `atomos_test_answers_every_claim_an_image_carries_and_fails_on_an_untrue_one`
//! on the gateway as it ships, and answered here (measurement 0073's
//! `--unbroken`) -- but its floods, lease names and scans of every port,
//! which that test leaves to this one to break (`BROKEN_WITH_THE_FEEDS`).
//! And the
//! same gateway on a pool, rebooted: its leases and the feeds' zones outlive
//! the reboot (decision 0094).

use std::path::{Path, PathBuf};

use super::atomos_test::{
    atomos_test_told, broken_and_mended, held_when_first_told, left_unbroken, release_tier,
};
use super::building::{built_answering, output};
use super::kept::vault_secret;
use super::prober::{BROKEN_WITH_THE_FEEDS, GATEWAY_CONFIGURATION};
use super::vaulted::{PASSPHRASE, admitted, atomos_typed};
use super::vm::{assembled, changed_in_its_project};
use crate::common::fixtures;
use crate::common::guarding::COLLECTION_ENTRY;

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
    atomos_testkit::mode::copied(
        at.join("keys").join("secure-boot-db.crt"),
        at.join("atomos.project.keys").join("secure-boot-db.crt"),
    )
    .expect("the db certificate the image was signed under");
    (gateway, vault_secret(at, "machines/gateway/passphrase"))
}

/// The claims the threat protection adds to the gateway that a breaker
/// shows able to fail: its feeds' and collection's answers, sets and
/// versions, the countries' page, and its services' confinement.
const PROTECTION: &[&str] = &[
    "dns:threats/feodo",
    "dns:threats/feodo/version",
    "dns:threats/collection",
    "dns:threats/collection/version",
    "dns:threats/allows/allowed.example",
    "tests:an-allowed-name-is-answered",
    "firewall:blocked/feodo",
    "firewall:blocked/feodo/dropped",
    "firewall:blocked/drop",
    "firewall:blocked/drop/dropped",
    "firewall:blocked/collection",
    "firewall:blocked/collection/dropped",
    "firewall:countries/page",
    "firewall:countries/page/floor",
    "firewall:countries/page/narrowed",
    "services:narrowed/page/uplink/tcp/8443",
    "hardening:confined/atomos-feeds.service",
    "hardening:confined/atomos-feeds-load.service",
    "hardening:confined/atomos-feeds-sets.service",
];

/// The guarding gateway built in `at` and tested beside the prober, whose
/// world serves Feodo Tracker's and Spamhaus DROP's lists at their
/// addresses -- one entry, the address the world answers `listed.example`
/// with -- the disturbances left out, every claim broken and mended: every
/// claim holds, the feed's canary refused and its kept version said, a
/// listed answer refused and logged, the name let through answered at that
/// very address, the version before kept when the next fetch fails, a
/// version refused where it would empty a large zone, an address the
/// machine needs taken out of a version, the collection's own name refused
/// under its word and its version before kept on a failed fetch and on one
/// that would empty it, its canary refused and its firewall's set filled,
/// and a page narrowed to fifteen
/// countries by the database the image carries -- which every load of the
/// ruleset fills the set from, in time -- refused to the prober, which
/// stands at an address no country holds. Each claim the threat protection
/// adds is broken and mended; each the gateway makes alike as it ships is
/// answered and left unbroken ([`alike_as_it_ships`]).
pub(crate) fn refused_and_let_through(at: &Path) {
    let (gateway, own) = guarding_gateway(at);
    let image = output(at, "img");
    let (vault, keys) = (
        super::kept::machine_vault_file(at, "gateway", at),
        at.join("atomos.project.keys").display().to_string(),
    );
    let (alike, left_to_it) =
        alike_as_it_ships((&gateway, &output(at, "efi")), &at.join("as-it-ships"));
    let mut arguments = vec![
        "--yes",
        "--vault",
        &vault,
        "--keys",
        &keys,
        "--leave-out",
        "disturbing",
    ];
    for id in &alike {
        arguments.extend(["--unbroken", id.as_str()]);
    }
    let (said, passed) = atomos_test_told(&image, at, &arguments, &[&own]);
    assert!(passed, "the gateway's claims did not all hold:\n{said}");
    // Each claim of the threat protection's that has a breaker -- the
    // operator's tests of a command are asked once, and broken by none
    // (Q-186) -- broken and mended; outside the release tier, which breaks
    // every one, but those the gateway as it ships makes alike, which are
    // answered and left unbroken -- every one of those, the prober's and
    // the daemon's, and no other.
    if release_tier() {
        broken_and_mended(&said, PROTECTION);
    } else {
        let its_own: Vec<&str> = (PROTECTION.iter().copied())
            .filter(|id| !alike.contains(*id))
            .collect();
        broken_and_mended(&said, &its_own);
        // And the floods, the lease names and the scans the answers test
        // leaves to it: every one the gateway as it ships makes, a claim of
        // each family at least, each broken and mended.
        let left_to_it: Vec<&str> = left_to_it.iter().map(String::as_str).collect();
        assert!(
            BROKEN_WITH_THE_FEEDS
                .iter()
                .all(|family| left_to_it.iter().any(|id| id.starts_with(family))),
            "the floods, the lease names and the scans left to it: {left_to_it:?}"
        );
        broken_and_mended(&said, &left_to_it);
        let unbroken = left_unbroken(&said);
        assert!(
            !its_own.is_empty(),
            "the protection adds no claim of its own"
        );
        assert_eq!(
            unbroken
                .keys()
                .cloned()
                .collect::<std::collections::BTreeSet<_>>(),
            alike,
            "left unbroken: each claim the gateway as it ships makes alike, and only those"
        );
    }
    for claim in [
        "dns:threats/feodo",
        "dns:threats/feodo/version",
        "tests:a-listed-answer-is-refused",
        "tests:a-collected-name-is-refused",
        "tests:a-failed-collection-fetch-keeps-the-version-before",
        "tests:a-vanished-collection-is-refused",
        "dns:threats/collection",
        "dns:threats/collection/version",
        "firewall:blocked/collection",
        "firewall:blocked/collection/dropped",
        "tests:a-vanished-version-is-refused",
        "tests:a-needed-address-is-taken-out-of-a-version",
        "tests:an-allowed-name-is-answered",
        "tests:a-failed-fetch-keeps-the-version-before",
        "tests:the-drop-list-is-in-the-firewall",
        "tests:a-failed-fetch-keeps-the-firewall-s-set",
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
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} ")),
            "{claim}:\n{said}"
        );
    }
}

/// The claims the guarding gateway, `guarding`, makes as the gateway as it
/// ships makes them -- the same id, level, check and breaker, the gateway as
/// it ships written into a project of its own in `at` and admitted as its
/// test admits it (`gateway_as_it_ships`) -- and its image, the UKI at
/// `uki`, carries: the build binds a machine to the sockets its file names,
/// which some claims follow -- a flood tagged within a network's tag, on a
/// network that arrives tagged -- and both files name the same sockets. By
/// their ids, in order: what
/// `atomos_test_answers_every_claim_an_image_carries_and_fails_on_an_untrue_one`
/// breaks on the gateway as it ships, every one of them, and so left
/// unbroken where the threat protection is tested (measurement 0073). A claim
/// the protection changes -- a check or a breaker of its own -- is no longer
/// alike, and is broken here; one no breaker breaks is none of them, as it
/// is broken nowhere, nor what the build placed beside it, which no booted
/// machine is asked; nor the floods, the lease names and the scans the
/// answers test leaves to this one to break ([`BROKEN_WITH_THE_FEEDS`]).
/// Those, the second set: each such claim with a breaker the gateway as it
/// ships makes, which the answers test answers and leaves unbroken, and so
/// is to be broken here -- the guarding gateway making every one of them, by
/// its id, and its image carrying it.
fn alike_as_it_ships(
    (guarding, uki): (&Path, &Path),
    at: &Path,
) -> (
    std::collections::BTreeSet<String>,
    std::collections::BTreeSet<String>,
) {
    use atomos_config::expectations::{Breaker, Check, Expectation, derive};
    use atomos_image::uki::{Section, carried};
    let shipped = changed_in_its_project(at, GATEWAY_CONFIGURATION, |fixture| fixture);
    admitted(at.as_os_str());
    let image = std::fs::read(uki).expect("the guarding gateway's UKI");
    let claims = carried(&image, Section::Claims).expect("the claims its UKI carries");
    let claims = String::from_utf8_lossy(claims);
    let carries: std::collections::BTreeSet<&str> = claims
        .lines()
        .filter_map(|line| line.split('\t').next())
        .collect();
    let asked = |claim: &Expectation| {
        (
            claim.id.clone(),
            claim.level,
            claim.check.clone(),
            claim.breaker.clone(),
        )
    };
    let left_to_the_feeds = |claim: &&Expectation| {
        !matches!(claim.breaker, Breaker::Unbreakable(..))
            && BROKEN_WITH_THE_FEEDS
                .iter()
                .any(|family| claim.id.starts_with(family))
    };
    let shipped = derive(&assembled(&shipped));
    let ships: Vec<_> = shipped.iter().map(asked).collect();
    let guarding = derive(&assembled(guarding));
    let left_to_it: std::collections::BTreeSet<String> = (shipped.iter())
        .filter(left_to_the_feeds)
        .map(|claim| claim.id.clone())
        .collect();
    let made: std::collections::BTreeSet<String> = (guarding.iter())
        .filter(left_to_the_feeds)
        .map(|claim| claim.id.clone())
        .collect();
    assert!(
        left_to_it.is_subset(&made),
        "the floods, lease names and scans as it ships: {left_to_it:?} of {made:?}"
    );
    let left_to_it = (left_to_it.into_iter())
        .filter(|id| carries.contains(id.as_str()))
        .collect();
    let alike = (guarding.iter())
        .filter(|claim| !matches!(claim.breaker, Breaker::Unbreakable(..)))
        .filter(|claim| !matches!(claim.check, Check::ArtefactExists { .. }))
        .filter(|claim| {
            !BROKEN_WITH_THE_FEEDS
                .iter()
                .any(|family| claim.id.starts_with(family))
        })
        .filter(|claim| carries.contains(claim.id.as_str()) && ships.contains(&asked(claim)))
        .map(|claim| claim.id.clone())
        .collect();
    (alike, left_to_it)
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
