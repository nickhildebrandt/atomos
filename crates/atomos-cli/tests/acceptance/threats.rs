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
//! serving the feeds and the collection. And the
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
/// stands at an address no country holds.
pub(crate) fn refused_and_let_through(at: &Path) {
    let (_, own) = guarding_gateway(at);
    let image = output(at, "img");
    let (vault, keys) = (
        at.join("keys").join("vault").display().to_string(),
        at.join("atomos.project.keys").display().to_string(),
    );
    let (said, passed) = atomos_test_told(
        &image,
        at,
        &[
            "--yes",
            "--vault",
            &vault,
            "--keys",
            &keys,
            "--leave-out",
            "disturbing",
        ],
        &[&own],
    );
    assert!(passed, "the gateway's claims did not all hold:\n{said}");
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
    let project = at.join(atomos_config::project::FILE);
    let declared = std::fs::read_to_string(&project).expect("the project");
    std::fs::write(&project, fixtures::allowing_project(&declared))
        .expect("the project, with its name let through");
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
