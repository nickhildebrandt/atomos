// SPDX-License-Identifier: Apache-2.0

//! What a configuration decides without saying so, said out loud (§6a).
//!
//! Every derivation here is one a person could get wrong by reading the file:
//! nothing in `role: provider` says "and the machine now forwards packets".
//! What is asserted is that each decision is there, that it says what it was
//! derived from, and that it changes when what it was derived from does.

use atomos_config::decisions::{Decision, derive};
use atomos_config::parse;
use indoc::indoc;

fn decided(source: &str) -> Vec<Decision> {
    derive(&parse("gw.yaml", source).expect("the fixture parses"))
}

fn about<'a>(decisions: &'a [Decision], what: &str) -> &'a Decision {
    decisions
        .iter()
        .find(|decision| decision.about == what)
        .unwrap_or_else(|| panic!("nothing was decided about {what}: {decisions:?}"))
}

#[test]
fn a_machine_that_serves_a_network_asks_itself_and_forwards() {
    let decisions = decided(indoc! {"
        name: gw
        networks:
          - name: private
            role: provider
            vlan: 130
            address: 192.168.10.1/24
          - name: wan
            role: consumer
            address: dhcp
            public: true
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "});
    let resolver = about(&decisions, "resolver");
    assert_eq!(resolver.decided, "this machine, on the loopback");
    assert!(resolver.because.contains("private"), "{resolver:?}");
    assert_eq!(about(&decisions, "forwarding").decided, "on");
    // And what its resolver passes on is checked (Q-151), unless the
    // configuration says otherwise -- which is said, with its line.
    let dnssec = about(&decisions, "dnssec");
    assert_eq!(
        dnssec.decided,
        "every answer checked against the root's keys"
    );
    assert!(dnssec.because.contains("its clients ask it"), "{dnssec:?}");
    let unchecked = decided(indoc! {"
        name: gw
        networks:
          - name: private
            role: provider
            vlan: 130
            address: 192.168.10.1/24
          - name: wan
            role: consumer
            address: dhcp
            public: true
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
          dnssec: false
    "});
    let dnssec = about(&unchecked, "dnssec");
    assert_eq!(dnssec.decided, "answers passed on unchecked");
    assert_eq!(dnssec.because, "`dns.dnssec` at line 13 says so");
    // A machine that runs no resolver decides nothing about it.
    assert!(
        !decided("name: gw\n")
            .iter()
            .any(|decision| decision.about == "dnssec")
    );
}

#[test]
fn a_machine_that_only_joins_takes_what_it_is_given_and_does_not_route() {
    let decisions = decided(indoc! {"
        name: laptop
        networks:
          - name: office
            role: consumer
            address: dhcp
    "});
    assert_eq!(
        about(&decisions, "resolver").decided,
        "whatever the network hands out"
    );
    let forwarding = about(&decisions, "forwarding");
    assert_eq!(forwarding.decided, "off");
    assert!(forwarding.because.contains("consumer"), "{forwarding:?}");

    // And a machine on no network of its own making says that instead, rather
    // than blaming a role nobody wrote.
    let alone = decided("name: gw\n");
    assert!(
        about(&alone, "forwarding").because.contains("no network"),
        "{alone:?}"
    );
}

/// An installation with one pool, which is what makes it persistent.
const WITH_A_POOL: &str = "name: gw\nstorage:\n  pools:\n    - name: data\n      \
                           disks: 1\n      enforce_integrity: false\n      subvolumes:\n        \
                           - name: srv\n          mount: /srv\n";

#[test]
fn persistence_follows_the_pools_and_says_whether_the_target_was_written() {
    // A default is a decision too, and it should read as one: "the default
    // target" rather than a quotation of a line that is not in the file.
    let default = decided(WITH_A_POOL);
    let kept = about(&default, "persistence");
    assert_eq!(kept.decided, "on the pool data");
    assert!(kept.because.contains("default"), "{kept:?}");

    let written = decided(&WITH_A_POOL.replace("name: gw\n", "name: gw\ntarget: installation\n"));
    assert!(
        about(&written, "persistence")
            .because
            .contains("`target: installation`")
    );

    // Persistence is the configuration's, not the delivery's (Q-114): an
    // installation without a pool keeps nothing either.
    let nothing_kept = decided("name: gw\n");
    assert_eq!(
        about(&nothing_kept, "persistence").decided,
        "none: a stateless image"
    );
    let network = decided("name: gw\ntarget: network_boot\n");
    assert_eq!(
        about(&network, "persistence").decided,
        "none: a stateless image"
    );
}

#[test]
fn a_pool_keeps_the_certificates_let_s_encrypt_gives_the_sites() {
    // Q-202: said among what the pool keeps, where a site asks for one.
    let source = format!(
        "{WITH_A_POOL}domain: office.example.com\nnetworks:\n  - name: uplink\n    role: \
         consumer\n    address: dhcp\n    public: true\napps:\n  - name: shop\n    \
         description: A thing\n    command: [/usr/bin/thing]\n    isolated: false\n    port: \
         8080\n    certificate: public\nacme:\n  email: ops@office.example.com\nvault:\n  unlock: passphrase\n"
    );
    let kept = about(&decided(&source), "persistence").clone();
    assert!(
        kept.because
            .contains("the certificates Let's Encrypt gives its sites"),
        "{kept:?}"
    );
    assert!(
        !about(&decided(WITH_A_POOL), "persistence")
            .because
            .contains("certificates")
    );
    // Nor for a site of the internal CA's, whose certificate is made anew at
    // every boot.
    let internal = source
        .replace("certificate: public", "certificate: internal")
        .replace("acme:\n  email: ops@office.example.com\n", "");
    assert!(
        !about(&decided(&internal), "persistence")
            .because
            .contains("certificates"),
        "{internal}"
    );
}

#[test]
fn a_stateless_image_says_it_is_one_and_a_persistent_one_names_its_pool() {
    let stateless = decided("name: gw\n");
    let said = about(&stateless, "persistence");
    assert_eq!(said.decided, "none: a stateless image");
    assert!(said.because.contains("installer"), "{said:?}");
    assert!(!said.because.contains("mounts"), "{said:?}");
    // A filesystem somebody else made does outlive a boot, and the decision
    // does not say otherwise.
    let mounting = decided("name: gw\nmounts:\n  - path: /srv/cache\n    label: cache\n");
    let said = about(&mounting, "persistence");
    assert_eq!(said.decided, "none: a stateless image");
    assert!(
        said.because.contains("but what goes onto its mounts"),
        "{said:?}"
    );
    assert_eq!(
        about(&decided(WITH_A_POOL), "persistence").decided,
        "on the pool data"
    );
}

#[test]
fn the_journal_says_where_it_is_kept_how_long_and_how_much() {
    // Q-136: on the first pool where there is one, in memory where there is
    // not -- and whether the days and the size are somebody's or atomos's.
    let said = about(&decided("name: gw\n"), "journal").clone();
    assert_eq!(said.decided, "in memory, at most 64 MiB, 90 days");
    assert!(said.because.contains("no pool"), "{said:?}");
    assert!(said.because.contains("atomos's own"), "{said:?}");

    let said = about(&decided(WITH_A_POOL), "journal").clone();
    assert!(
        said.decided.starts_with("kept on the pool ")
            && said
                .decided
                .ends_with(", 90 days, a tenth of the pool at most"),
        "{said:?}"
    );

    let kept = format!("{WITH_A_POOL}journal:\n  keep: 30d\n  size: 2GiB\n");
    let said = about(&decided(&kept), "journal").clone();
    assert!(
        said.decided.ends_with(", 30 days, at most 2GiB"),
        "{said:?}"
    );
    assert!(
        said.because.contains("what `journal.keep` says"),
        "{said:?}"
    );
}

#[test]
fn the_clock_says_whose_servers_it_keeps_time_from_and_how_they_prove_it() {
    // Q-150: PTB's and Netnod's over NTS where nothing is written; the
    // configuration's own where it names them -- over NTS too, as atomos
    // never keeps its clock over plain NTP (Q-243).
    let said = about(&decided("name: gw\n"), "clock").clone();
    assert_eq!(
        said.decided,
        "kept from ptbtime1.ptb.de, ptbtime4.ptb.de, sth1.nts.netnod.se, sth2.nts.netnod.se, \
         over NTS"
    );
    assert!(said.because.contains("is not written"), "{said:?}");

    let said = about(
        &decided("name: gw\ntime:\n  servers: [clock.example.net]\n"),
        "clock",
    )
    .clone();
    assert_eq!(said.decided, "kept from clock.example.net, over NTS");
    assert_eq!(said.because, "`time.servers` names them at line 3");
}

#[test]
fn the_sites_are_said_with_their_names_and_a_port_that_is_none_is_not() {
    // Q-161: each service on a port is a site unless it says it is not.
    let service = |name: &str, port: u16, proxied: &str| {
        format!(
            "  - name: {name}\n    description: A thing\n    command: [/usr/bin/thing]\n    \
             isolated: false\n    port: {port}\n{proxied}"
        )
    };
    let with = |services: &str| {
        decided(&format!(
            "name: gw\ndomain: office.example.com\napps:\n{services}vault:\n  unlock: \
             passphrase\n"
        ))
    };
    let sites = with(&format!(
        "{}{}",
        service("wiki", 8080, ""),
        service("postgres", 5432, "    proxied: false\n")
    ));
    let said = about(&sites, "sites");
    assert_eq!(
        said.decided,
        "wiki.office.example.com on 443 through Caddy, 80 redirecting, with certificates of the \
         internal CA"
    );
    assert!(said.because.contains("`proxied: false`"), "{said:?}");
    // Nothing on a port that is a site, and nothing on no port at all.
    for none in [
        service("postgres", 5432, "    proxied: false\n"),
        String::new(),
    ] {
        let source = if none.is_empty() {
            "name: gw\n".to_owned()
        } else {
            format!("name: gw\ndomain: office.example.com\napps:\n{none}")
        };
        assert!(
            !decided(&source)
                .iter()
                .any(|decision| decision.about == "sites"),
            "{source}"
        );
    }
}

#[test]
fn the_sites_say_whose_certificates_they_are_served_with() {
    // Q-202: Let's Encrypt's for some, or for all, and the internal CA's for
    // the rest.
    let decided_with = |wiki: &str, books: &str| {
        let source = format!(
            "name: gw\ndomain: office.example.com\nnetworks:\n  - name: uplink\n    role: \
             consumer\n    address: dhcp\n    public: true\napps:\n  - name: wiki\n    \
             description: A thing\n    command: [/usr/bin/thing]\n    isolated: false\n    \
             port: 8080\n{wiki}  - name: books\n    description: A thing\n    command: \
             [/usr/bin/thing]\n    isolated: false\n    port: 8081\n{books}vault:\n  unlock: \
             passphrase\n"
        );
        // The address the certificates of Let's Encrypt's are asked for
        // under, where one is (Q-247).
        let source = if source.contains("certificate: public") {
            format!("{source}acme:\n  email: ops@office.example.com\n")
        } else {
            source
        };
        about(&decided(&source), "sites").decided.clone()
    };
    let public = "    certificate: public\n";
    assert_eq!(
        decided_with(public, ""),
        "wiki.office.example.com, books.office.example.com on 443 through Caddy, 80 \
         redirecting, with certificates of Let's Encrypt's for wiki and of the internal CA for \
         the rest"
    );
    assert_eq!(
        decided_with(public, public),
        "wiki.office.example.com, books.office.example.com on 443 through Caddy, 80 \
         redirecting, with certificates of Let's Encrypt's"
    );
}

#[test]
fn what_the_internet_reaches_is_said_where_there_is_an_internet() {
    // Q-132: WireGuard, what the block names, and in so many words nothing
    // else -- or nothing at all.
    let public = "name: gw\ndomain: office.example.com\nnetworks:\n  - name: uplink\n    \
                  role: consumer\n    address: dhcp\n    public: true\n  - name: lan\n    \
                  role: provider\n    vlan: 10\n    address: 192.168.10.1/24\ndns:\n  \
                  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n";
    let said = about(&decided(public), "exposure").clone();
    assert_eq!(said.decided, "nothing");
    assert!(said.because.contains("no `exposure` block"), "{said:?}");
    let exposed = format!(
        "{public}apps:\n  - name: shop\n    description: A thing\n    command: \
         [/usr/bin/thing]\n    isolated: false\n    port: 8080\n    reachable_from: [lan]\n  \
         - name: mqtt\n    description: A thing\n    command: [/usr/bin/thing]\n    isolated: \
         false\n    port: 8883\n    proxied: false\n    reachable_from: [lan]\nexposure:\n  \
         apps: [shop, mqtt]\nwireguard:\n  - network: lan\n    peers:\n      - name: \
         phone\n        address: 192.168.10.30\n        key: \
         AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n"
    );
    let said = about(&decided(&exposed), "exposure").clone();
    assert_eq!(
        said.decided,
        "WireGuard on udp/51820, shop.office.example.com on 443 and 80, mqtt on tcp/8883, and \
         nothing else"
    );
    assert!(said.because.contains("at line 31"), "{said:?}");
    // A machine on no internet has nothing to say of it.
    assert!(
        !decided("name: gw\n")
            .iter()
            .any(|decision| decision.about == "exposure")
    );
}

#[test]
fn the_order_is_settled_so_two_runs_print_the_same_log() {
    let source = "name: gw\n";
    assert_eq!(decided(source), decided(source));
    let order: Vec<&str> = decided(source).iter().map(|d| d.about).collect();
    assert_eq!(
        order,
        [
            "resolver",
            "forwarding",
            "persistence",
            "journal",
            "clock",
            "outputs"
        ]
    );
}

#[test]
fn a_wireless_card_says_which_country_it_was_given_and_why() {
    let decisions = decided(indoc! {"
        name: gw
        system:
          timezone: Europe/Vienna
        drivers: [wifi]
    "});
    let country = about(&decisions, "wireless country");
    assert_eq!(country.decided, "AT");
    assert!(country.because.contains("Europe/Vienna"), "{country:?}");

    // A machine with no wireless card has no country to decide.
    let wired = decided("name: gw\ndrivers: [audio]\n");
    assert!(!wired.iter().any(|d| d.about == "wireless country"));
}

#[test]
fn a_virtual_machine_keeps_what_it_writes_exactly_when_it_has_a_pool() {
    // Q-071: with a data partition it keeps like an installation, without
    // one nothing outlives a boot -- derived, and said.
    let stateless = decided("name: runner\ntarget: vm\n");
    let kept = about(&stateless, "persistence");
    assert_eq!(kept.decided, "none: a stateless image");
    assert!(kept.because.contains("no pool"), "{kept:?}");

    let stateful = decided(indoc! {"
        name: runner
        target: vm
        storage:
          pools:
            - name: data
              disks: 1
              enforce_integrity: false
              subvolumes:
                - name: work
                  mount: /srv/work
        vm:
          pools:
            - pool: data
              size: 8GiB
    "});
    let kept = about(&stateful, "persistence");
    assert_eq!(kept.decided, "on the pool data");
    assert!(kept.because.contains("data partition"), "{kept:?}");

    // And what it is built as, when the file does not say.
    let output = about(&stateless, "outputs");
    assert_eq!(output.decided, "qcow2");
    assert!(output.because.contains("virtual machine"), "{output:?}");
}
