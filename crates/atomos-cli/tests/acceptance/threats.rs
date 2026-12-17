// SPDX-License-Identifier: Apache-2.0

//! A router that refuses what the DNS threat feeds list (decision 0089),
//! drops what the firewall's lists name and narrows a page to countries
//! (decision 0092): the gateway as it ships, with a name let through, a
//! page reached from the fifteen countries of the largest networks alone
//! and eight tests of its operator's -- a
//! listed name refused with the answer a refusal gives, the name let through
//! answered, a fetch that fails keeping the version before, a version that
//! would empty a large zone refused, the address of a name the machine never
//! refuses taken out of a version, the world's DROP list loaded into the
//! firewall's set, a DROP fetch that fails keeping the set as it was, and
//! the ruleset loading the floor's 177,000 prefixes in time -- asked beside
//! every claim, each broken and mended, the world serving the feeds. And the
//! same gateway on a pool, rebooted: its leases and the feeds' zones outlive
//! the reboot (decision 0094).

use std::path::{Path, PathBuf};

use super::atomos_test::{atomos_test_told, broken_and_mended, held_when_first_told};
use super::building::{built_answering, output};
use super::kept::vault_secret;
use super::prober::GATEWAY_CONFIGURATION;
use super::vaulted::{PASSPHRASE, atomos_typed};
use super::vm::{assembled, changed_in_its_project, edited};

/// The name let through, which the world answers at the address the feed
/// lists, and why.
const ALLOWANCE: &str = "  allowances:
    - name: allowed.example
      because: the test's own name, at the address the feed lists
";

/// A page the internet reaches from the fifteen countries of the largest
/// networks alone (decision 0092), the biggest selection a project
/// realistically narrows to -- 176,827 prefixes in DB-IP's database of
/// December 2026 -- so that every start and reload of the ruleset loads the
/// most a narrowing asks: socat, Debian's, accepting on the port and
/// answering nothing -- the set of its countries filled from the database
/// the image carries, which the world does not serve a version of.
const NARROWED: &str = "
services:
  - name: page
    package: socat
    command: [/usr/bin/socat, \"TCP-LISTEN:8443,fork,reuseaddr\", \"OPEN:/dev/null\"]
    ports: [tcp/8443]
    reachable_from: [uplink]
    countries: [AU, BR, CA, DE, ES, FR, GB, HK, IN, JP, NL, PL, RU, SG, US]
";

/// The set of [`NARROWED`]'s countries.
const NARROWED_SET: &str = "countries.au.br.ca.de.es.fr.gb.hk.in.jp.nl.pl.ru.sg.us";

/// What the fetcher knows of Feodo Tracker's kept version.
const KEPT: &str = "/var/lib/atomos-feeds/feodo.kept";

/// Until the fetcher has kept its first version, a minute at the most.
const FETCHED: &str = "n=0; until [ -s /var/lib/atomos-feeds/feodo.rpz ]; do n=$((n + 1)); \
                       [ $n -lt 60 ] || exit 1; sleep 1; done";

/// The fetcher started, and waited for until its run ended. Its count of
/// starts forgotten first: the tests start it one after another, faster
/// than systemd's start limit of five in ten seconds allows, which a
/// machine's timer never does (as testd forgets it before each break).
const FETCH: &str = "{ systemctl reset-failed atomos-feeds.service; systemctl start --wait \
                     atomos-feeds.service; }";

/// The firewall's sets filled again, its count of starts forgotten first,
/// as [`FETCH`]'s.
const FILL: &str = "{ systemctl reset-failed atomos-feeds-sets.service; systemctl start \
                    atomos-feeds-sets.service; }";

/// What the fetcher knows of Spamhaus DROP's kept version.
const DROP_KEPT: &str = "/var/lib/atomos-feeds/drop.kept";

/// Until the firewall's sets were filled from DROP's first version kept, a
/// minute at the most.
const LOADED: &str = "n=0; until nft get element inet atomos blocked.drop '{ 192.0.2.4 }' \
                      >/dev/null 2>&1; do n=$((n + 1)); [ $n -lt 60 ] || exit 1; sleep 1; done";

/// The operator's tests the threat protection is asked by.
fn tests() -> String {
    let (listed, address) = atomos_config::expectations::world::LISTED;
    let address = std::net::Ipv4Addr::from(address);
    format!(
        "  # The world's listed name, answered at an address Feodo Tracker lists:\n\
         \x20 # refused, NXDOMAIN, and the refusal logged under the feed's word.\n\
         \x20 - name: a-listed-answer-is-refused\n\
         \x20   timeout: 90s\n\
         \x20   command: [/usr/bin/sh, -c, \"{FETCHED}; dig +time=3 +tries=1 {listed} | grep -q \
         'status: NXDOMAIN' && journalctl --boot --unit=unbound.service --output=cat | grep -qF \
         'rpz: applied [feodo] {address}/32 rpz-nxdomain'\"]\n\
         \x20 # The name let through, at the same address: answered.\n\
         \x20 - name: an-allowed-name-is-answered\n\
         \x20   resolves: allowed.example\n\
         \x20   address: {address}\n\
         \x20   from: private\n\
         \x20 # The feed's host made unreachable and the fetcher started: the\n\
         \x20 # version before is kept, and still refuses.\n\
         \x20 - name: a-failed-fetch-keeps-the-version-before\n\
         \x20   timeout: 120s\n\
         \x20   command: [/usr/bin/sh, -c, \"{FETCHED}; a=$(getent ahostsv4 feodotracker.abuse.ch | \
         head -n 1 | cut -d ' ' -f 1) && ip rule add to $a unreachable priority 1 && \
         {FETCH}; ip rule del to $a unreachable priority 1; \
         journalctl --boot --unit=atomos-feeds.service --output=cat | grep -q 'feodo: .* is \
         kept, 1 entries' && dig +time=3 +tries=1 {listed} | grep -q 'status: NXDOMAIN'\"]\n\
         \x20 # The version kept said to be large, and asked for whole: the world's\n\
         \x20 # one entry is half of it vanished at once, refused, and the version\n\
         \x20 # before still refuses.\n\
         \x20 - name: a-vanished-version-is-refused\n\
         \x20   timeout: 120s\n\
         \x20   command: [/usr/bin/sh, -c, \"{FETCHED}; sed -i -e 's/^entries .*/entries 4000/' -e \
         '/^tag /d' -e '/^modified /d' {KEPT} && {FETCH}; sed -i \
         's/^entries 4000$/entries 1/' {KEPT}; journalctl --boot --unit=atomos-feeds.service \
         --output=cat | grep -qF 'feodo: what was fetched is refused: 1 entries where the version \
         kept has 4000: half or more vanished at once' && dig +time=3 +tries=1 {listed} | grep \
         -q 'status: NXDOMAIN'\"]\n\
         \x20 # A clock's name, never refused, found at the address the feed lists:\n\
         \x20 # the address taken out of the version, said, and out of the\n\
         \x20 # firewall's set, the clock still answered -- and the version\n\
         \x20 # fetched again once the name is the world's again.\n\
         \x20 - name: a-needed-address-is-taken-out-of-a-version\n\
         \x20   timeout: 180s\n\
         \x20   command: [/usr/bin/sh, -c, \"{FETCHED}; cp /etc/hosts /run/hosts.passed && echo '{address} \
         ptbtime1.ptb.de' >> /run/hosts.passed && mount --bind /run/hosts.passed /etc/hosts && \
         sed -i -e '/^tag /d' -e '/^modified /d' {KEPT} && {FETCH}; umount /etc/hosts; rm -f \
         /run/hosts.passed; journalctl --boot \
         --unit=atomos-feeds.service --output=cat | grep -qF 'feodo: it lists {address}, an address \
         of ptbtime1.ptb.de, which the machine never refuses, which is never dropped: the rest of \
         the version is kept' && dig +time=3 +tries=1 ptbtime1.ptb.de | grep -q 'status: NOERROR' \
         && n=0 && while nft get element inet atomos blocked.feodo '{{ {address} }}' >/dev/null \
         2>&1; do n=$((n + 1)); [ $n -lt 60 ] || break; sleep 1; done && [ $n -lt 60 ]; r=$?; sed \
         -i -e '/^tag /d' -e '/^modified /d' {KEPT}; {FETCH}; n=0; \
         until nft get element inet atomos blocked.feodo '{{ {address} }}' >/dev/null 2>&1; do \
         n=$((n + 1)); [ $n -lt 60 ] || break; sleep 1; done; exit $r\"]\n\
         \x20 # The world's DROP list, the listed address a network of its: in the\n\
         \x20 # firewall's set, beside the canary, and Feodo Tracker's too.\n\
         \x20 - name: the-drop-list-is-in-the-firewall\n\
         \x20   timeout: 90s\n\
         \x20   command: [/usr/bin/sh, -c, \"{LOADED}; nft get element inet atomos blocked.drop \
         '{{ {address} }}' && nft get element inet atomos blocked.feodo '{{ {address} }}'\"]\n\
         \x20 # Spamhaus made unreachable, and its version said to be past its\n\
         \x20 # interval of a day: the fetch fails, the version before is kept, and the\n\
         \x20 # set filled again holds what it held.\n\
         \x20 - name: a-failed-fetch-keeps-the-firewall-s-set\n\
         \x20   timeout: 120s\n\
         \x20   command: [/usr/bin/sh, -c, \"{LOADED}; a=$(getent ahostsv4 www.spamhaus.org | head -n \
         1 | cut -d ' ' -f 1) && sed -i \\\"s/^fetched .*/fetched $(($(date +%s) - 86500))/\\\" \
         {DROP_KEPT} && ip rule add to $a unreachable priority 1 && {FETCH}; ip rule del to $a \
         unreachable priority 1; {FILL}; journalctl --boot --unit=atomos-feeds.service \
         --output=cat | grep -q 'drop: .* is kept, 1 entries' && nft get element inet atomos \
         blocked.drop '{{ {address} }}'\"]\n\
         \x20 # The ruleset loaded alone, as at a start or a reload of the firewall,\n\
         \x20 # three times in a network namespace of its own: the floor's sets\n\
         \x20 # filled -- an address of the floor's in the narrowed set, none of no\n\
         \x20 # country's -- each load's time said on the console, and within the\n\
         \x20 # 90 s systemd gives the firewall's unit to start.\n\
         \x20 - name: the-ruleset-loads-the-floor-in-time\n\
         \x20   timeout: 120s\n\
         \x20   command: [/usr/bin/sh, -c, \"for n in 1 2 3; do unshare --net sh -c 's=$(date \
         +%s%N); nft -f /etc/nftables.conf || exit 1; e=$(date +%s%N); m=$(((e - s) / 1000000)); \
         echo \\\"atomos-measure: the ruleset with the floor loaded in $m ms\\\" > /dev/kmsg; \
         nft get element inet atomos {NARROWED_SET} \\\"{{ 8.8.8.8 }}\\\" >/dev/null && ! nft get \
         element inet atomos {NARROWED_SET} \\\"{{ 255.255.255.254 }}\\\" 2>/dev/null && [ $m -lt \
         90000 ]' || exit 1; done\"]\n"
    )
}

/// The gateway as it ships, a name let through and the tests of the threat
/// protection added, built in `at` as the project of one machine as
/// [`super::prober::gateway_as_it_ships`] builds it: the machine's file, and
/// the passphrase its own vault opens by.
fn guarding_gateway(at: &Path) -> (PathBuf, String) {
    let gateway = changed_in_its_project(at, GATEWAY_CONFIGURATION, |shipped| {
        let upstream = "  upstream: [9.9.9.9, 149.112.112.112]\n";
        let allowed = edited(&shipped, upstream, &format!("{upstream}{ALLOWANCE}"));
        let tested = edited(&allowed, "\ntests:\n", &format!("\ntests:\n{}", tests()));
        format!("{tested}{NARROWED}")
    });
    atomos_typed(
        &[
            "admin".as_ref(),
            "init".as_ref(),
            at.as_os_str(),
            "tester".as_ref(),
            "--mail".as_ref(),
            "tester@example.org".as_ref(),
        ],
        &[PASSPHRASE, PASSPHRASE],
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
/// machine needs taken out of a version, and a page narrowed to fifteen
/// countries by the database the image carries -- which every load of the
/// ruleset fills the set from, in time -- refused to the prober, which
/// stands at an address no country holds.
pub(crate) fn refused_and_let_through(at: &Path) {
    let (_, own) = guarding_gateway(at);
    let image = output(at, "qcow2");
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

/// The guarding gateway's pool: its first and only, with no dataset of its
/// own, on which each place its services keep state in is a dataset of
/// its own (decision 0094) -- one virtual disk, which the hypervisor keeps.
const POOL: &str = "pools:\n  - name: state\n    capacity: 1GiB\n    disks: 1\n    \
                    mirrored: false\n";

/// The guarding gateway of [`guarding_gateway`] on [`POOL`], as a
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
        let upstream = "  upstream: [9.9.9.9, 149.112.112.112]\n";
        let allowed = edited(&shipped, upstream, &format!("{upstream}{ALLOWANCE}"));
        let acknowledged = edited(
            &allowed,
            "\nacknowledge:\n",
            "\nacknowledge:\n  - warning: pool-without-integrity\n    because: the hypervisor \
             keeps the virtual disk on redundant storage\n",
        );
        format!("{acknowledged}\n{POOL}")
    });
    atomos_typed(
        &[
            "admin".as_ref(),
            "init".as_ref(),
            at.as_os_str(),
            "tester".as_ref(),
        ],
        &[PASSPHRASE, PASSPHRASE],
    );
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
    for left in ["time", "cables", "dhcp", "dns", "disk", "reset"] {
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
