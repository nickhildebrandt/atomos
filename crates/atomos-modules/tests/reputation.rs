// SPDX-License-Identifier: Apache-2.0

//! The firewall's threat feeds and countries (decision 0092): the sets the
//! ruleset declares, the rules that drop by them, the unit that fills them
//! -- and, asked of nftables and the kernel in network namespaces of a user
//! namespace of the test's own, Debian's `nft` and `ip` pinned and laid over
//! the machine's (decision 0077), a listed address dropped both ways and
//! counted, a transaction that fails changing nothing, and a service
//! narrowed to countries answering inside them alone, by the ruleset's own
//! floor before the loader runs; and the month of DB-IP's the image carries
//! as the countries' floor, the sets it fills, and the credits.

mod common;

use std::net::Ipv4Addr;

use atomos_feeds::feed::Feed;
use atomos_feeds::networks::Network;
use atomos_feeds::sets::{Filled, blocked, transaction};
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::Legacy as _;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox};
use atomos_modulekit::step::Step;
use atomos_modulekit::written::Written;
use atomos_modules::threats::Threats;

use common::build_on;
use common::files::{rules, text};
use common::oracle::{behaviour, without};
use common::sandboxes::{MONTH, MONTH_URL, Nothing, Recording, month_pinned};

/// The project of [`PUBLIC`]: `private`, which hands out addresses, and
/// `uplink`, which the internet reaches into.
const PROJECT: &str = "domain: home.arpa\nnetworks:\n  - name: private\n    vlan: 20\n    \
     range: 192.168.10.0/24\n    dhcp: 192.168.10.100-192.168.10.200\n  - name: uplink\n    \
     internet: exposed\n";

/// A router of [`PROJECT`] that forwards for `private`, with a page on
/// tcp/8080 the internet reaches from Germany alone.
const PUBLIC: &str = "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    \
     role: provider\n  - network: uplink\n    address: 5.1.0.20/24\n    gateway: 5.1.0.1\n\
     dns:\n  upstream: [9.9.9.9, 149.112.112.112]\nfirewall:\n  routes:\n    - from: private\n      \
     to: uplink\nservices:\n  - name: page\n    package: nginx\n    \
     command: [/usr/sbin/nginx, -g, \"daemon off;\"]\n    speaks: [http/8080]\n    \
     reachable_from: [uplink]\n    countries: [DE]\n";

/// The project of [`ALONE`]: `uplink` alone.
const UPLINK: &str = "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n";

/// A machine of [`UPLINK`] that forwards for nobody and asks no resolver
/// upstream: its page alone, narrowed to Austria and Switzerland.
const ALONE: &str = "networks:\n  - network: uplink\n    address: dhcp\nservices:\n  - name: page\n    package: nginx\n    \
     command: [/usr/sbin/nginx, -g, \"daemon off;\"]\n    speaks: [http/8080, https/8443]\n    \
     reachable_from: [uplink]\n    countries: [CH, AT]\n";

/// The machine of [`PROJECT`] whose file is `source`, built.
fn forwarding(source: &str) -> Rootfs {
    build_on(PROJECT, source, &Recording::default())
}

/// [`ALONE`], built.
fn alone() -> Rootfs {
    build_on(UPLINK, ALONE, &Recording::default())
}

/// What the loader would write for the oracle: Feodo Tracker listing
/// 5.1.0.66, Spamhaus a network of nobody's here, and DB-IP locating
/// 5.1.0.0/25 in Germany.
fn filled() -> String {
    transaction(
        &["The oracle's sets.".to_owned()],
        &[
            Filled {
                set: blocked(Feed::Feodo),
                networks: vec![Network::single(Ipv4Addr::new(5, 1, 0, 66))],
            },
            Filled {
                set: blocked(Feed::Drop),
                networks: vec![Network::new(Ipv4Addr::new(6, 0, 0, 0), 8).expect("a network")],
            },
            Filled {
                set: "countries.de".to_owned(),
                networks: vec![Network::new(Ipv4Addr::new(5, 1, 0, 0), 25).expect("a network")],
            },
        ],
    )
}

/// A transaction that would empty Feodo Tracker's set and then fails at its
/// last line, a set no ruleset declares.
fn failing() -> String {
    format!(
        "{}add element inet atomos blocked.nobody {{ 192.0.2.9 }}\n",
        transaction(
            &["A transaction that fails at its end.".to_owned()],
            &[Filled {
                set: blocked(Feed::Feodo),
                networks: vec![Network::single(Ipv4Addr::new(5, 1, 0, 99))],
            }],
        )
    )
}

/// What the behaviour oracle says of `ruleset`, loaded where `image` runs,
/// with `sets` loaded into it, and `broken` after, each where it is given.
fn oracle_said(image: &Rootfs, ruleset: &str, sets: Option<&str>, broken: Option<&str>) -> String {
    let directory = common::oracle::scratch("reputation");
    let mut environment = Vec::new();
    let sets_at = directory.path().join("sets.nft");
    let broken_at = directory.path().join("broken.nft");
    if let Some(sets) = sets {
        std::fs::write(&sets_at, sets).expect("written");
        environment.push(("SETS", sets_at.to_str().expect("a path in UTF-8")));
    }
    if let Some(broken) = broken {
        std::fs::write(&broken_at, broken).expect("written");
        environment.push(("BROKEN", broken_at.to_str().expect("a path in UTF-8")));
    }
    behaviour(image, ruleset, "reputation", &environment)
}

/// Verifies: REQ-FIREWALL-99, REQ-FIREWALL-100. Technique: partition. Oracle: specification.
#[test]
fn a_machine_that_forwards_declares_each_feed_s_set_and_drops_both_ways_by_it() {
    let written = rules(&forwarding(PUBLIC));
    for feed in ["feodo", "drop"] {
        for line in [
            // Declared empty, for the loader to fill, with its counters.
            format!("\tset blocked.{feed} {{\n\t\ttype ipv4_addr\n\t\tflags interval\n\t}}\n"),
            format!("\tcounter dropped.{feed} {{\n\t}}\n"),
            format!("\tcounter refused.{feed} {{\n\t}}\n"),
            format!("\tcounter repelled.{feed} {{\n\t}}\n"),
            // What a client sends to a listed address, logged and dropped.
            format!(
                "\t\tip daddr @blocked.{feed} limit rate 10/second burst 20 packets log prefix \
                 \"atomos-blocked {feed}: \" level warn\n\t\tip daddr @blocked.{feed} counter \
                 name \"dropped.{feed}\" drop\n"
            ),
            // What a listed address sends through, and to this machine,
            // each counted apart.
            format!("\t\tip saddr @blocked.{feed} counter name \"refused.{feed}\" drop\n"),
            format!(
                "\t\tct state {{ new, untracked }} ip saddr @blocked.{feed} counter name \
                 \"repelled.{feed}\" drop\n"
            ),
        ] {
            assert!(written.contains(&line), "{line}\n{written}");
        }
    }
    // After what is tracked already, in the forward chain: a connection a
    // listed address answers is not cut, a new one is.
    let forward = written.split_once("chain forward").expect("one").1;
    let invalid = forward.find("ct state invalid drop").expect("there");
    assert!(forward.find("@blocked.feodo").expect("there") > invalid);
    // The ruleset names what fills the sets.
    assert!(
        written.contains("filled by atomos-feeds-sets from\n"),
        "{written}"
    );
}

/// Verifies: REQ-FIREWALL-99. Technique: partition. Oracle: specification.
#[test]
fn a_machine_that_forwards_for_nobody_drops_by_no_feed() {
    let image = alone();
    let written = rules(&image);
    assert!(!written.contains("@blocked."), "{written}");
    assert!(!written.contains("set blocked."), "{written}");
    // Its fetcher fetches DB-IP's database alone, and loads no resolver.
    let settings = text(&image, "/etc/atomos/feeds");
    assert!(
        settings.contains("\nfeed countries\ncountries AT CH\n"),
        "{settings}"
    );
    assert!(!settings.contains("blocked"), "{settings}");
    assert!(
        image
            .read("/etc/systemd/system/atomos-feeds-load.service")
            .is_none()
    );
    assert!(
        image
            .read("/etc/systemd/system/atomos-feeds-sets.service")
            .is_some()
    );
    let fetcher = text(&image, "/etc/systemd/system/atomos-feeds.service");
    assert!(fetcher.contains("\nAfter=nss-lookup.target\n"), "{fetcher}");
}

/// Verifies: REQ-FIREWALL-113, REQ-FIREWALL-115. Technique: partition. Oracle: specification.
#[test]
fn a_service_narrowed_to_countries_is_dropped_from_outside_them_before_the_tracker() {
    let image = alone();
    let ruleset = text(&image, "/etc/nftables.conf");
    // Its set, declared empty, and filled after the table, in the same
    // transaction, from the image's floor -- never the whole internet
    // (decision 0092) -- and the counter of what it drops.
    assert!(
        ruleset.contains("\tset countries.at.ch {\n\t\ttype ipv4_addr\n\t\tflags interval\n\t}\n"),
        "{ruleset}"
    );
    assert!(
        ruleset.ends_with(
            "\n}\n\n# The sets of countries, filled from the image's floor of DB-IP's\n# database \
             in this transaction (decision 0092).\ninclude \"/usr/share/atomos-feeds/countries.nft\"\n"
        ),
        "{ruleset}"
    );
    // The floor's Austria and Switzerland, adjacent, as one prefix.
    let floor = text(&image, atomos_feeds::floor::SETS);
    assert!(
        floor.ends_with(
            "flush set inet atomos countries.at.ch\nadd element inet atomos countries.at.ch { \
             2.16.0.0/22 }\n"
        ),
        "{floor}"
    );
    let written = rules(&image);
    assert!(!written.contains("0.0.0.0/0"), "{written}");
    assert!(
        written.contains("\tcounter narrowed.page {\n\t}\n"),
        "{written}"
    );
    // In the early chain, before the tracker hears of it.
    let early = written
        .split_once("chain early")
        .expect("one")
        .1
        .split_once("\n\t}\n")
        .expect("its end")
        .0;
    assert!(
        early.contains(
            "\t\tiifname \"uplink\" meta nfproto ipv4 tcp dport 8080 fib daddr . iif type local \
             ip saddr != @countries.at.ch counter name \"narrowed.page\" drop\n"
        ),
        "{early}"
    );
    // Each of its ports, counted together.
    assert!(
        early.contains("tcp dport 8443 fib daddr . iif type local ip saddr != @countries.at.ch"),
        "{early}"
    );
    // Over IPv6, of which no country is known, nothing reaches it: a
    // network the internet reaches into is IPv4's alone (F06), and the
    // boundary drops IPv6 there before the early chain asks anything -- on
    // this machine, which joins no network, all of it, its set of links
    // empty.
    let boundary = written
        .split_once("chain boundary")
        .expect("one")
        .1
        .split_once("\n\t}\n")
        .expect("its end")
        .0;
    assert!(
        boundary.contains("\t\ttype filter hook prerouting priority -500; policy accept;\n")
            && boundary.ends_with("\t\tmeta nfproto ipv6 iifname != @ipv6.links counter drop"),
        "{boundary}"
    );
    assert!(early.contains("priority raw;"), "{early}");
}

/// Verifies: REQ-FIREWALL-107, REQ-FIREWALL-110, REQ-FIREWALL-111. Technique: scenario.
/// Oracle: specification.
#[test]
fn the_sets_are_filled_by_a_unit_with_netlink_alone_whenever_the_ruleset_is_loaded() {
    let image = forwarding(PUBLIC);
    let unit = text(&image, "/etc/systemd/system/atomos-feeds-sets.service");
    for line in [
        "After=nftables.service\n",
        // The fetcher's request taken before anything is read, so that one
        // made while it reads is there as it ends, and starts it again.
        "ExecStartPre=/usr/lib/atomos/atomos-feeds take listed\n\
         ExecStartPre=/usr/lib/atomos/atomos-feeds load\n",
        "SupplementaryGroups=atomos-feeds\n",
        "ReadWritePaths=-/run/atomos-feeds\n",
        "ExecStart=/usr/sbin/nft -f /run/atomos-feeds-sets/sets.nft\n",
        "ExecStartPost=/usr/lib/atomos/atomos-feeds settle\n",
        "User=atomos-feeds-sets\n",
        "RuntimeDirectory=atomos-feeds-sets\nRuntimeDirectoryPreserve=yes\n",
        "RestrictAddressFamilies=AF_NETLINK\n",
        "CapabilityBoundingSet=CAP_NET_ADMIN\n",
        "WantedBy=nftables.service\n",
    ] {
        assert!(unit.contains(line), "{line}\n{unit}");
    }
    assert!(!unit.contains("PrivateNetwork"), "{unit}");
    assert!(!unit.contains("DynamicUser"), "{unit}");
    // Its own account, which owns what it keeps past each run.
    let passwd = text(&image, "/etc/passwd");
    assert!(passwd.contains("\natomos-feeds-sets:"), "{passwd}");
    // A reload of the ruleset empties the sets, and restarts their unit.
    let reloaded = text(&image, &atomos_modules::threats::reloaded());
    assert!(
        reloaded.contains("# A reload loads the ruleset again, which empties the sets: they are\n"),
        "{reloaded}"
    );
    assert!(
        reloaded.ends_with(
            "[Service]\nExecReload=/usr/bin/systemctl --no-block restart atomos-feeds-sets.service\n\
             # By its stream (decision 0256): a command beside its program ends by itself, \
             perhaps before journald has read its last lines.\nUnsetEnvironment=JOURNAL_STREAM\n"
        ),
        "{reloaded}"
    );
    let path = text(&image, "/etc/systemd/system/atomos-feeds-sets.path");
    assert!(
        path.contains("\nPathExists=/run/atomos-feeds/listed\n"),
        "{path}"
    );
    // The requests' directory is the fetcher's, its group's to take one
    // from, kept until the machine stops.
    let fetcher = text(&image, "/etc/systemd/system/atomos-feeds.service");
    assert!(
        fetcher.contains(
            "\nRuntimeDirectory=atomos-feeds\nRuntimeDirectoryPreserve=yes\n\
             RuntimeDirectoryMode=0770\n"
        ),
        "{fetcher}"
    );
    assert_eq!(
        atomos_feeds::program::REQUESTS,
        format!("/run/{}", atomos_config::threats::ACCOUNT)
    );
    let settings = text(&image, "/etc/atomos/feeds");
    assert!(
        settings.contains("blocked feodo\nblocked drop\ncountries DE\n"),
        "{settings}"
    );
}

/// Verifies: REQ-FIREWALL-99, REQ-FIREWALL-104. Technique: scenario, fault-injection.
/// Oracle: observation (the kernel's answers and counters, and the set after a failed load).
#[test]
#[ignore = "an oracle: needs the pinned nft and ip, and nsenter, unshare and python3, and the mechanism stage runs it"]
fn a_listed_address_is_dropped_both_ways_and_counted_and_a_failed_load_changes_nothing() {
    let image = forwarding(PUBLIC);
    let written = rules(&image);
    let said = oracle_said(&image, &written, Some(&filled()), Some(&failing()));
    // A client does not reach the listed address, and does reach the world.
    assert!(said.contains("listed connected: 0 of 1\n"), "{said}");
    assert!(said.contains("unlisted connected: 1 of 1\n"), "{said}");
    // The listed address does not reach the router's page; the world does.
    assert!(said.contains("from 5.1.0.66: refused\n"), "{said}");
    assert!(said.contains("from 5.1.0.1: connected\n"), "{said}");
    // Each counted where it was dropped: what the listed address sent the
    // router itself in the input chain's counter, never the forward
    // chain's, which nothing crossed.
    assert!(!said.contains("counted dropped.feodo: 0\n"), "{said}");
    assert!(!said.contains("counted repelled.feodo: 0\n"), "{said}");
    assert!(said.contains("counted refused.feodo: 0\n"), "{said}");
    assert!(said.contains("counted dropped.drop: 0\n"), "{said}");
    // One transaction: one that fails at its end empties nothing.
    assert!(said.contains("broken: refused\nkept: 5.1.0.66\n"), "{said}");
    // Broken: without the rules that drop by the set, the client reaches
    // the listed address.
    let unblocked = oracle_said(
        &image,
        &without(&written, "@blocked.feodo"),
        Some(&filled()),
        None,
    );
    assert!(
        unblocked.contains("listed connected: 1 of 1\n"),
        "{unblocked}"
    );
    assert!(
        unblocked.contains("from 5.1.0.66: connected\n"),
        "{unblocked}"
    );
}

/// Verifies: REQ-FIREWALL-113, REQ-FIREWALL-115. Technique: scenario.
/// Oracle: observation (the kernel's answers to senders inside and outside the countries).
#[test]
#[ignore = "an oracle: needs the pinned nft and ip, and nsenter, unshare and python3, and the mechanism stage runs it"]
fn a_service_narrowed_to_countries_answers_inside_them_alone() {
    let image = forwarding(PUBLIC);
    let written = rules(&image);
    let said = oracle_said(&image, &written, Some(&filled()), None);
    assert!(said.contains("from 5.1.0.1: connected\n"), "{said}");
    assert!(said.contains("from 5.1.0.200: refused\n"), "{said}");
    assert!(!said.contains("counted narrowed.page: 0\n"), "{said}");
    // Before the loader runs -- at a start, at a reload -- the ruleset
    // alone narrows by the floor it fills the set from: 5.1.0.0/25 in
    // Germany, the page refused outside it.
    let unfilled = oracle_said(&image, &written, None, None);
    assert!(unfilled.contains("from 5.1.0.1: connected\n"), "{unfilled}");
    assert!(unfilled.contains("from 5.1.0.200: refused\n"), "{unfilled}");
    // Broken: the set declared holding the whole internet until the loader
    // runs, as before the floor was loaded with the ruleset -- the page
    // answers everybody.
    let floor = text(&forwarding(PUBLIC), atomos_feeds::floor::SETS);
    assert!(written.contains(&floor), "{written}");
    let opened = oracle_said(
        &image,
        &written.replace(
            &floor,
            "add element inet atomos countries.de { 0.0.0.0/0 }\n",
        ),
        None,
        None,
    );
    assert!(opened.contains("from 5.1.0.200: connected\n"), "{opened}");
    // Broken: without the rule, the set narrows nothing.
    let unnarrowed = oracle_said(
        &image,
        &without(&written, "@countries.de"),
        Some(&filled()),
        None,
    );
    assert!(
        unnarrowed.contains("from 5.1.0.200: connected\n"),
        "{unnarrowed}"
    );
}

/// Verifies: REQ-FIREWALL-99. Technique: partition. Oracle: specification.
#[test]
fn a_forwarding_machine_with_no_resolver_to_protect_fetches_for_its_firewall_alone() {
    use atomos_modulekit::material::Generated;
    use atomos_modulekit::module::Legacy as _;

    // The resolver's protection gone -- no `dns` block -- and its routes
    // kept: the step is the firewall's, said where the routes are.
    let mut config = common::on(PROJECT, PUBLIC);
    config.dns = None;
    let steps = atomos_modules::threats::Threats
        .steps(&config, &Generated::default())
        .expect("its steps");
    let declared = steps
        .first()
        .and_then(|step| step.declared.as_ref())
        .expect("declared");
    assert_eq!(declared.field, "firewall.routes");
    let step = steps.first().expect("one step");
    assert_eq!(step.inputs.get("resolved").map(String::as_str), Some(""));
    assert_eq!(
        step.inputs.get("blocked").map(String::as_str),
        Some("feodo drop")
    );
}

/// Verifies: REQ-FIREWALL-116, REQ-FIREWALL-115. Technique: partition. Oracle: specification.
#[test]
fn the_image_carries_the_month_its_build_pinned_as_the_countries_floor() {
    // Decision 0092: the month as published, known as of the first second
    // of its month, and the credit DB-IP's licence asks -- no Spamhaus on a
    // machine that drops by no list of theirs.
    let image = alone();
    assert_eq!(
        image.read("/usr/share/atomos-feeds/countries.gz"),
        Some(MONTH)
    );
    assert_eq!(
        text(&image, "/usr/share/atomos-feeds/countries.kept"),
        "fetched 1796083200\nsince 1796083200\nentries 4\n"
    );
    assert!(image.read(atomos_feeds::floor::SETS).is_some());
    let credits = text(&image, "/usr/share/atomos-feeds/ATTRIBUTION");
    assert!(
        credits.contains("IP Geolocation by DB-IP (https://db-ip.com)"),
        "{credits}"
    );
    assert!(credits.contains(MONTH_URL), "{credits}");
    assert!(!credits.contains("Spamhaus"), "{credits}");
    // A router that narrows nothing carries no floor, and credits the
    // lists it drops by.
    let router = forwarding(&PUBLIC.replace("    countries: [DE]\n", ""));
    assert!(
        router
            .read("/usr/share/atomos-feeds/countries.gz")
            .is_none()
    );
    assert!(router.read(atomos_feeds::floor::SETS).is_none());
    assert!(
        !text(&router, "/etc/nftables.conf").contains("include \"/usr/share/atomos-feeds/"),
        "a ruleset that includes no floor"
    );
    let credits = text(&router, "/usr/share/atomos-feeds/ATTRIBUTION");
    assert!(credits.contains("(c) The Spamhaus Project"), "{credits}");
    assert!(!credits.contains("DB-IP"), "{credits}");
}

/// The threats module's one step for [`ALONE`], as the plan writes it --
/// its month pinned where `pinned` says so.
fn alone_step(pinned: Option<atomos_modulekit::download::Pin>) -> Step {
    narrowed_step(ALONE, pinned)
}

/// The threats module's one step for the machine of [`UPLINK`] whose file
/// is `source`, as the plan writes it -- its month pinned where `pinned`
/// says so.
fn narrowed_step(source: &str, pinned: Option<atomos_modulekit::download::Pin>) -> Step {
    let config = common::on(UPLINK, source);
    let mut steps = Threats
        .steps(&config, &Generated::default())
        .expect("its steps");
    let mut step = steps.remove(0);
    if let Some(pin) = pinned {
        assert!(step.pin(atomos_feeds::floor::NAME, &pin));
    }
    step
}

/// `step` run on `image` in `sandbox`: what the module said, where it
/// refused.
fn threats_ran_in(step: &Step, image: &mut Rootfs, sandbox: &dyn Sandbox) -> Result<(), String> {
    Threats
        .run(
            step,
            &mut Build {
                image,
                sources: &common::nothing_to_read(),
                sandbox,
                written: &Written::default(),
            },
        )
        .map_err(|error| atomos_error::said(&error))
}

/// A sandbox that runs everything and gives no download.
struct Giving;

impl Sandbox for Giving {
    fn run(&self, _: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
        Ok(())
    }

    fn packages(&self) -> Option<&dyn atomos_modulekit::packages::Packages> {
        Nothing.packages()
    }
}

/// Verifies: REQ-FIREWALL-116. Technique: partition, fault-injection. Oracle: specification.
#[test]
fn a_month_that_cannot_be_the_floor_is_refused_with_its_reason() {
    // Planned unpinned: no build hands a step over so.
    let why =
        threats_ran_in(&alone_step(None), &mut common::image(), &Nothing).expect_err("refused");
    assert!(
        why.contains("no month of DB-IP's pinned as dbip-country-lite"),
        "{why}"
    );
    // A build that gives no download.
    let why = threats_ran_in(
        &alone_step(Some(month_pinned())),
        &mut common::image(),
        &Giving,
    )
    .expect_err("refused");
    assert!(why.contains("the download dbip-country-lite"), "{why}");
    assert!(why.contains("gives no step a download"), "{why}");
    // Pinned at an address that names no month.
    let mut pin = month_pinned();
    pin.url = "https://download.db-ip.com/free/dbip-country-lite.csv.gz".to_owned();
    let why = threats_ran_in(&alone_step(Some(pin)), &mut common::image(), &Nothing)
        .expect_err("refused");
    assert!(
        why.contains("dbip-country-lite.csv.gz is no floor of the countries"),
        "{why}"
    );
    // A directory of the floor's that is a link, refused rather than
    // followed.
    let mut image = common::image();
    image
        .link("/usr/share/atomos-feeds", "../../tmp")
        .expect("linked");
    let why = threats_ran_in(&alone_step(Some(month_pinned())), &mut image, &Nothing)
        .expect_err("refused");
    assert!(
        why.contains("laying /usr/share/atomos-feeds/countries.gz down"),
        "{why}"
    );
    // A month that locates nothing in a country a service is narrowed to:
    // the service would be reached from nowhere there.
    let why = threats_ran_in(
        &narrowed_step(
            &ALONE.replace("countries: [CH, AT]", "countries: [FR, AT]"),
            Some(month_pinned()),
        ),
        &mut common::image(),
        &Nothing,
    )
    .expect_err("refused");
    assert!(
        why.contains(
            "dbip-country-lite-2026-12.csv.gz is no floor of the countries: it locates no range \
             in FR, which countries.at.fr is narrowed to"
        ),
        "{why}"
    );
}
