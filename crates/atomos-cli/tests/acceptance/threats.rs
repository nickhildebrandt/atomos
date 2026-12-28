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
//! Two tests of one gateway, beside each other, as they share nothing but
//! what every acceptance test shares: the feeds' own claims and the
//! protection's broken, its tests of steps left out
//! ([`refused_and_let_through`]); and the operator's tests of steps, each in
//! a world of its own and its last check broken there ([`steps_taken`]).
//! Each builds its own gateway and boots every world from its own disk, the
//! feeds fetched in it from the world the prober stands for: no world of
//! one holds a version the other's steps read. And the
//! same gateway on a pool, rebooted: its leases and the feeds' zones outlive
//! the reboot (decision 0094).
//!
//! The month of DB-IP's countries the gateway carries as its floor is made
//! up, by the test, in the shape of DB-IP's of December 2026
//! ([`made_up_month`]), and pinned in the project's lock list -- its bytes
//! kept in the test's cache -- so that the build takes it from there and
//! asks DB-IP nothing: no acceptance test hangs on a third party's server.
//! What DB-IP serves is a measurement's (`real_world`).

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use atomos_feeds::countries::Country;
use atomos_feeds::floor;
use atomos_modulekit::download::{MONTH, Pin};

use super::atomos_test::{
    atomos_test_told, broken_and_mended, held_when_first_told, left_unbroken, release_tier,
};
use super::building::{
    PinnedDownload, built_answering, its_lock_list, output, pinned_in_its_project,
};
use super::kept::vault_secret;
use super::prober::{BROKEN_WITH_THE_FEEDS, GATEWAY_CONFIGURATION};
use super::vaulted::{PASSPHRASE, admitted, atomos_stored};
use super::vm::{assembled, changed_in_its_project};
use crate::common::fixtures;
use crate::common::guarding::{COLLECTION_ENTRY, NARROWED};

/// The month the made-up floor is pinned as: DB-IP's address of December
/// 2026, whose figures it copies.
const MADE_UP_MONTH: &str = "2026-12";

/// The ranges of DB-IP's IP to Country Lite of December 2026, merged as
/// the floor's reader merges them, which the made-up month has as many of
/// (decision 0092).
const RANGES: usize = 366_769;

/// The countries those ranges are of, `ZZ` -- where DB-IP knows none --
/// among them, which the made-up month has as many of.
const COUNTRIES: usize = 246;

/// The prefixes the fifteen countries of the largest networks make in that
/// month (decision 0092), which the made-up month's make as many of: what
/// the gateway's page is narrowed to, and what its ruleset loads in time.
const PREFIXES: usize = 176_827;

/// The fifteen countries of the largest networks, as [`NARROWED`] names
/// them.
const FIFTEEN: [&str; 15] = [
    "AU", "BR", "CA", "DE", "ES", "FR", "GB", "HK", "IN", "JP", "NL", "PL", "RU", "SG", "US",
];

/// The blocks of IANA's registry of special-purpose IPv4 addresses (RFC
/// 6890, and RFC 7526's retired 6to4 relays, where the world stands its
/// listed and forged names), by their first three bytes and their length:
/// where DB-IP knows no country, `ZZ`, as the prober's address is -- and
/// 224.0.0.0/3, the last range, to 255.255.255.255.
const NO_COUNTRY: [([u32; 3], u32); 14] = [
    ([0, 0, 0], 8),
    ([10, 0, 0], 8),
    ([100, 64, 0], 10),
    ([127, 0, 0], 8),
    ([169, 254, 0], 16),
    ([172, 16, 0], 12),
    ([192, 0, 0], 24),
    ([192, 0, 2], 24),
    ([192, 88, 99], 24),
    ([192, 168, 0], 16),
    ([198, 18, 0], 15),
    ([198, 51, 100], 24),
    ([203, 0, 113], 24),
    ([224, 0, 0], 3),
];

/// A month of DB-IP's IP to Country Lite, made up -- no byte of DB-IP's --
/// in the shape of December 2026's, packed with gzip as DB-IP packs it: as
/// many ranges of as many countries ([`RANGES`], [`COUNTRIES`]), the
/// fifteen of the largest networks making as many prefixes ([`PREFIXES`]),
/// 8.8.8.0/24 in the United States, where the page's ruleset test asks for
/// 8.8.8.8, and every special-purpose block in no country ([`NO_COUNTRY`]),
/// the prober's address and 255.255.255.254 among them. Its ranges are /24s
/// and wider, in the order DB-IP writes them, IPv4's and then one of
/// IPv6's, which the reader passes over; a range of one of the fifteen is
/// one /24 between two of other countries, so that each makes one prefix.
/// Its packed size is its own: smaller than DB-IP's 4.5 MiB, its addresses
/// being regular. Held to those figures before it is pinned.
fn made_up_month() -> Vec<u8> {
    use std::fmt::Write as _;
    use std::io::Write as _;

    // In /24s: a block's first and how many.
    let unit = |[a, b, c]: [u32; 3]| (a << 16) | (b << 8) | c;
    let mut fixed: Vec<(u32, u32, &str)> = NO_COUNTRY
        .iter()
        .map(|&(first, length)| (unit(first), 1 << (24 - length), "ZZ"))
        .collect();
    fixed.push((unit([8, 8, 8]), 1, "US"));
    fixed.sort_unstable();
    // The stretches between them, filled: other countries' ranges, the
    // fifteen's /24s between them -- the one in the United States fixed
    // among them -- and as many more of other countries as make the ranges.
    let mut stretches: Vec<(u32, u32)> = Vec::new();
    let mut next = 0;
    for &(first, units, _) in &fixed {
        if first > next {
            stretches.push((next, first - next));
        }
        next = first + units;
    }
    assert_eq!(next, 1 << 24, "the last block ends IPv4");
    let lengths: Vec<u32> = stretches.iter().map(|&(_, units)| units).collect();
    let fifteen = shared(PREFIXES - 1, &lengths);
    let more = shared(
        RANGES - fixed.len() - 2 * (PREFIXES - 1) - stretches.len(),
        &lengths,
    );
    let others: Vec<String> = (b'A'..=b'Z')
        .flat_map(|first| (b'A'..=b'Z').map(move |second| [first, second]))
        .map(|code| String::from_utf8(code.to_vec()).expect("ASCII"))
        .filter(|code| code != "ZZ" && !FIFTEEN.contains(&code.as_str()))
        .take(COUNTRIES - FIFTEEN.len() - 1)
        .collect();
    let (mut of_the_fifteen, mut of_others) = (FIFTEEN.iter().cycle(), others.iter().cycle());
    let mut ranges: Vec<(u32, u32, &str)> = fixed;
    for ((&(first, units), &narrowed), &extra) in stretches.iter().zip(&fifteen).zip(&more) {
        let other = u32::try_from(narrowed + 1 + extra).expect("few");
        let narrowed_units = u32::try_from(narrowed).expect("few");
        assert!(
            units >= narrowed_units + other,
            "a stretch of {units} /24s holds its ranges"
        );
        let (each, left) = (
            (units - narrowed_units) / other,
            (units - narrowed_units) % other,
        );
        let mut at = first;
        for index in 0..other {
            let width = each + u32::from(index < left);
            ranges.push((at, width, of_others.next().expect("cycled")));
            at += width;
            if index < narrowed_units {
                ranges.push((at, 1, of_the_fifteen.next().expect("cycled")));
                at += 1;
            }
        }
        assert_eq!(at, first + units, "the stretch is filled");
    }
    ranges.sort_unstable();
    let mut text = String::new();
    for (first, units, country) in ranges {
        let last = ((first + units - 1) << 8) | 0xFF;
        writeln!(
            text,
            "{},{},{country}",
            Ipv4Addr::from(first << 8),
            Ipv4Addr::from(last)
        )
        .expect("written into a string");
    }
    text.push_str("2001:db8::,2001:db8:ffff:ffff:ffff:ffff:ffff:ffff,ZZ\n");
    let mut packing = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    packing.write_all(text.as_bytes()).expect("packed");
    let packed = packing.finish().expect("packed");
    the_month_has_the_figures(&packed);
    packed
}

/// `total` shared among parts as long as `lengths`, by their lengths: the
/// rest of each share's rounding down to the longest.
fn shared(total: usize, lengths: &[u32]) -> Vec<usize> {
    let whole: u64 = lengths.iter().copied().map(u64::from).sum();
    let mut shares: Vec<usize> = lengths
        .iter()
        .map(|&length| {
            usize::try_from(u64::try_from(total).expect("few") * u64::from(length) / whole)
                .expect("few")
        })
        .collect();
    let longest = lengths
        .iter()
        .enumerate()
        .max_by_key(|&(_, length)| *length)
        .map(|(index, _)| index)
        .expect("a part");
    shares[longest] += total - shares.iter().sum::<usize>();
    shares
}

/// That `packed`, the made-up month, is what [`made_up_month`] says, as
/// the build's own reader of the floor reads it -- and no larger than the
/// module takes a month.
fn the_month_has_the_figures(packed: &[u8]) {
    assert!(
        u64::try_from(packed.len()).is_ok_and(|size| size <= floor::MOST),
        "the made-up month is {} bytes, more than the {} the module takes",
        packed.len(),
        floor::MOST
    );
    let table = floor::read(&made_up_address(), packed)
        .unwrap_or_else(|why| panic!("the made-up month: {}", atomos_error::said(&why)))
        .table;
    assert_eq!(table.len(), RANGES, "its ranges");
    let countries: std::collections::BTreeSet<&str> =
        table.iter().map(|located| located.country.code()).collect();
    assert_eq!(countries.len(), COUNTRIES, "its countries");
    let fifteen: Vec<Country> = FIFTEEN
        .iter()
        .map(|code| code.parse().expect("a country"))
        .collect();
    assert_eq!(
        atomos_feeds::countries::of(&table, &fifteen).len(),
        PREFIXES,
        "the fifteen countries' prefixes"
    );
    assert!(
        NARROWED.contains(&format!("countries: [{}]", FIFTEEN.join(", "))),
        "the page is narrowed to the fifteen"
    );
    let country_of = |address: Ipv4Addr| {
        table
            .iter()
            .find(|located| located.first <= address && address <= located.last)
            .map(|located| located.country.code().to_owned())
    };
    assert_eq!(country_of(Ipv4Addr::new(8, 8, 8, 8)).as_deref(), Some("US"));
    assert_eq!(
        country_of(Ipv4Addr::new(255, 255, 255, 254)).as_deref(),
        Some("ZZ")
    );
}

/// DB-IP's address of [`MADE_UP_MONTH`], which the made-up month is pinned
/// at.
fn made_up_address() -> String {
    floor::TEMPLATE.replacen(MONTH, MADE_UP_MONTH, 1)
}

/// The project of one machine in `at`, whose build pins `month` -- the
/// made-up month, its bytes -- as its floor of DB-IP's countries, kept in
/// its cache: the pin.
fn pinning_the_made_up_month(at: &Path, month: &[u8]) -> Pin {
    let pin = Pin {
        url: made_up_address(),
        sha256: hex::encode(atomos_cryptography::digest::content(month)),
        size: u64::try_from(month.len()).expect("small"),
    };
    pinned_in_its_project(
        (at, &at.join("cache")),
        &["gateway"],
        &[PinnedDownload {
            name: floor::NAME,
            pin: pin.clone(),
            bytes: Some(month),
        }],
    );
    pin
}

/// The claims of the feeds, the firewall's lists, the narrowed page, the
/// gateway's resolver asking nothing in the clear and the firewall's wall
/// behind it the test of the feeds asks to hold
/// ([`refused_and_let_through`]), every claim broken and mended beside
/// them.
const FEEDS: [&str; 23] = [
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
    // Rootleak's case (2026-12-26): its resolvers over TLS refusing it
    // and its resolver read again, every zone of a policy's asked for a
    // name it does not hold -- what the canary of a feed not yet fetched
    // is -- and nothing left for port 53, broken by a zone told it
    // without its cover. What the gateway said all run long, judged
    // from the wire outside (`traffic:encrypted`), the run answers
    // itself, among the claims that held.
    "dns:nothing_in_the_clear",
    // And the firewall's wall behind the resolver (roadmap M4.215): its
    // rule and counter stand, and the resolver sent it nothing to hold
    // while every zone it holds was asked.
    "firewall:resolver_walled",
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
/// sets in its vault (roadmap M5.175), its floor of DB-IP's countries the
/// made-up month, pinned ([`made_up_month`]): the machine's file, and the
/// passphrase its own vault opens by. The build took the month as the lock
/// list pins it: one that fetched DB-IP's would have pinned DB-IP's.
fn guarding_gateway(at: &Path) -> (PathBuf, String) {
    let gateway = guarding_gateway_s_project(at);
    let pin = pinning_the_made_up_month(at, &made_up_month());
    built_answering(
        at,
        &gateway.display().to_string(),
        (false, None),
        &[PASSPHRASE],
    );
    assert_eq!(
        its_lock_list(at)
            .download(floor::NAME)
            .map(|pinned| &pinned.pin),
        Some(&pin),
        "the build took the made-up month as the lock list pins it"
    );
    atomos_testkit::mode::copied(
        at.join("keys").join("secure-boot-db.crt"),
        at.join("atomos.project.keys").join("secure-boot-db.crt"),
    )
    .expect("the db certificate the image was signed under");
    (gateway, vault_secret(at, "machines/gateway/passphrase"))
}

/// The project of [`guarding_gateway`] in `at`, as it is before it is
/// built -- its lock list pinning nothing: the machine's file.
pub(crate) fn guarding_gateway_s_project(at: &Path) -> PathBuf {
    let gateway = changed_in_its_project(at, GATEWAY_CONFIGURATION, |shipped| {
        fixtures::guarding_gateway(&shipped)
    });
    let project = at.join(atomos_config::project::FILE);
    let declared = std::fs::read_to_string(&project).expect("the project");
    std::fs::write(&project, fixtures::guarding_project(&declared))
        .expect("the project, with its collection");
    admitted(at.as_os_str());
    let (entry, credentials) = COLLECTION_ENTRY;
    atomos_stored((at.as_os_str(), entry), credentials);
    gateway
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

/// The guarding gateway's image built in `at` tested beside the prober,
/// whose world serves Feodo Tracker's and Spamhaus DROP's lists at their
/// addresses -- one entry, the address the world answers `listed.example`
/// with -- with its vault, opened by its own passphrase `own`, and its keys,
/// the disturbances left out and `more` said: what the run said, and whether
/// it passed.
fn tested(at: &Path, own: &str, more: &[&str]) -> (String, bool) {
    let image = output(at, "img");
    let (vault, keys) = (
        super::kept::machine_vault_file(at, "gateway", at),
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
/// each claim the threat protection adds broken and mended, each the
/// gateway makes alike as it ships answered and left unbroken
/// ([`alike_as_it_ships`]): every claim holds, the feed's canary refused
/// and its kept version said, the name let through answered at the very
/// address the feed lists, the collection's canary refused and its
/// firewall's set filled, DROP's list in the firewall's set, and a page
/// narrowed to fifteen countries by the database the image carries --
/// which every load of the ruleset fills the set from, in time -- refused
/// to the prober, which stands at an address no country holds.
pub(crate) fn refused_and_let_through(at: &Path) {
    let (gateway, own) = guarding_gateway(at);
    let (alike, left_to_it) =
        alike_as_it_ships((&gateway, &output(at, "efi")), &at.join("as-it-ships"));
    let mut more = Vec::new();
    for id in tests_of_steps(&gateway) {
        more.extend(["--leave-out".to_owned(), id]);
    }
    for id in &alike {
        more.extend(["--unbroken".to_owned(), id.clone()]);
    }
    let more: Vec<&str> = more.iter().map(String::as_str).collect();
    let (said, passed) = tested(at, &own, &more);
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
