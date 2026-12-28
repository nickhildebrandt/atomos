// SPDX-License-Identifier: Apache-2.0

//! What is dropped or proxied before the connection tracker, claimed from
//! the networks, and what the tracker is told on every machine.

use atomos_config::expectations::{Breaker, Check, Expectation, Level};
use atomos_config::schema::firewall::Port;
use atomos_test_world::answer::Outcome;
use indoc::indoc;

use super::common::claims::{claim, claims_on};

/// The project of [`PUBLIC`]: `lan`, and `uplink`, which the internet
/// reaches into.
const PROJECT: &str = indoc! {"
    domain: home.arpa
    networks:
      - name: lan
        vlan: 10
        range: 192.168.10.0/24
      - name: uplink
        internet: exposed
"};

/// A router of [`PROJECT`]: `lan` it serves, `uplink` the internet reaches
/// at an address it routes to, a page there on tcp/443.
const PUBLIC: &str = indoc! {"
    networks:
      - network: lan
        role: provider
      - network: uplink
        address: 5.1.0.20/24
        gateway: 5.1.0.1
    dns:
      upstream: [9.9.9.9, 149.112.112.112]
    vault:
      unlock: passphrase
    services:
      - name: web
        command: [/usr/sbin/nginx]
        speaks: [https]
        reachable_from: [uplink]
"};

/// Every claim the router of [`PROJECT`] whose file is `source` is asked.
fn public(source: &str) -> Vec<Expectation> {
    claims_on(PROJECT, source)
}

/// Every claim's id.
fn ids(claims: &[Expectation]) -> Vec<&str> {
    claims.iter().map(|claim| claim.id.as_str()).collect()
}

/// The script a breaker of `claim` breaks it with.
fn breaks(claim: &Expectation) -> &str {
    match &claim.breaker {
        Breaker::Commands { breaks, .. } => breaks,
        other => panic!("{}: {other:?}", claim.id),
    }
}

/// Verifies: REQ-FIREWALL-87, REQ-FIREWALL-88. Technique: partition.
/// Oracle: specification (proxied where the internet reaches in, not on the served network).
#[test]
fn a_public_port_is_claimed_answered_by_the_proxy_under_a_flood() {
    let claims = public(PUBLIC);
    let proxied = claim(&claims, "firewall:synproxy/uplink/443");
    assert_eq!(proxied.level, Level::Four);
    assert_eq!(
        proxied.check,
        Check::Synproxied {
            network: "uplink".to_owned(),
            port: Port::tcp(443),
            scale: 7,
        }
    );
    assert_eq!(proxied.origin.field(), "networks.internet");
    // Broken by keeping the SYN from the tracker no longer.
    assert!(breaks(proxied).contains("nft -a list chain inet atomos early | grep -F -- 'notrack'"));
    // And the listener's own window scale, under no flood, the proxy's:
    // broken by a larger buffer a program may ask for, which grows it.
    let scaled = claim(&claims, "firewall:window_scale/uplink/443");
    assert_eq!(
        scaled.check,
        Check::WindowScaled {
            network: "uplink".to_owned(),
            port: Port::tcp(443),
            scale: 7,
        }
    );
    assert_eq!(scaled.level, Level::Four);
    assert_eq!(
        scaled.breaker,
        Breaker::Commands {
            breaks: "echo '16777216' > '/proc/sys/net/core/rmem_max'".to_owned(),
            mends: "echo '212992' > '/proc/sys/net/core/rmem_max'".to_owned(),
            outcome: Outcome::Otherwise,
        }
    );
    // No port of the network the machine serves is proxied.
    assert!(
        !ids(&claims)
            .iter()
            .any(|id| id.starts_with("firewall:synproxy/lan"))
    );
}

/// Verifies: REQ-FIREWALL-91. Technique: partition.
/// Oracle: specification (dropped by the ruleset, the kernel's `rp_filter` off).
#[test]
fn a_network_this_machine_serves_is_claimed_to_drop_a_forged_source() {
    let claims = public(PUBLIC);
    let forged = claim(&claims, "firewall:unspoofed/lan");
    assert_eq!(
        forged.check,
        Check::Unspoofed {
            network: "lan".to_owned(),
            forged: "uplink".to_owned(),
            port: Port::tcp(53),
        }
    );
    // Broken by the ruleset's rules alone: the kernel's own filter is off,
    // so nothing else drops the forged source.
    let broken = breaks(forged);
    assert!(broken.contains("grep -F -- 'fib saddr'"), "{broken}");
    assert!(!broken.contains("rp_filter"), "{broken}");
    // From the way out the internet reaches into, a source of the
    // network it serves: broken by reverse paths unfiltered and bogons let
    // in, as an address of a private range is one as well.
    let inward = claim(&claims, "firewall:unspoofed/uplink");
    assert_eq!(
        inward.check,
        Check::Unspoofed {
            network: "uplink".to_owned(),
            forged: "lan".to_owned(),
            port: Port::tcp(443),
        }
    );
    assert_eq!(inward.origin.field(), "networks.role");
    let broken = breaks(inward);
    assert!(
        broken.contains("list chain inet atomos early | grep -F -- 'fib saddr'")
            && broken.contains("list chain inet atomos input | grep -F -- '@bogons'"),
        "{broken}"
    );
    // Not where no port is proxied to ask there.
    let closed = public(&PUBLIC.replace("reachable_from: [uplink]", "reachable_from: [lan]"));
    assert!(!ids(&closed).contains(&"firewall:unspoofed/uplink"));
    // A machine of one network has no other to forge.
    let alone = claims_on(
        "domain: home.arpa\nnetworks:\n  - name: lan\n    vlan: 10\n    range: 192.168.10.0/24\n",
        "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: passphrase\n",
    );
    assert!(
        !ids(&alone)
            .iter()
            .any(|id| id.starts_with("firewall:unspoofed"))
    );
}

/// Verifies: REQ-FIREWALL-93. Technique: partition.
/// Oracle: specification (stepping aside where the machine's own address is special-purpose).
#[test]
fn a_bogon_is_claimed_refused_only_where_the_internet_routes_to_the_machine() {
    let claims = public(PUBLIC);
    let bogons = claim(&claims, "firewall:bogons/uplink");
    assert_eq!(
        bogons.check,
        Check::BogonRefused {
            network: "uplink".to_owned(),
            port: Port::tcp(443),
        }
    );
    assert!(breaks(bogons).contains("'@bogons'"));
    // At an address of the documentation's, the filter steps aside, and
    // nothing is claimed of it; nor where the address is handed out.
    for address in [
        "address: 198.51.100.20/24\n    gateway: 198.51.100.1",
        "address: dhcp",
    ] {
        let elsewhere =
            public(&PUBLIC.replace("address: 5.1.0.20/24\n    gateway: 5.1.0.1", address));
        assert!(
            !ids(&elsewhere).contains(&"firewall:bogons/uplink"),
            "{address}"
        );
        assert!(ids(&elsewhere).contains(&"firewall:synproxy/uplink/443"));
    }
    // Nor where no port is proxied to ask.
    let closed = public(&PUBLIC.replace("reachable_from: [uplink]", "reachable_from: [lan]"));
    assert!(!ids(&closed).contains(&"firewall:bogons/uplink"));
}

/// Verifies: REQ-FIREWALL-55, REQ-FIREWALL-57, REQ-FIREWALL-89. Technique: partition.
/// Oracle: specification (131072 to 4194304 entries at 6 % over 384 bytes; 7440 s translated,
/// five days otherwise; `nf_conntrack_tcp_loose = 0` where a port is proxied alone).
#[test]
fn the_tracker_s_table_is_claimed_as_the_machine_works_it_out() {
    let claims = public(PUBLIC);
    let Check::CommandSucceeds { argv } = &claim(&claims, "firewall:connection_table").check else {
        panic!("a command");
    };
    let script = &argv[2];
    // No rounding: the share over an entry's bytes is the size.
    assert!(script.starts_with("entries=$(( $(sed -n"), "{script}");
    assert!(script.contains("* 1024 * 6 / 100 / 384 ));"), "{script}");
    assert!(!script.contains("while"), "{script}");
    // The buckets as many, rounded up to a whole page of them, as the
    // kernel rounds them.
    assert!(
        script.ends_with("nf_conntrack_buckets)\" = \"$(( (entries + 511) / 512 * 512 ))\""),
        "{script}"
    );
    assert!(
        script.contains("-ge 131072 ] || entries=131072"),
        "{script}"
    );
    assert!(
        script.contains("-le 4194304 ] || entries=4194304"),
        "{script}"
    );
    // Fixed, on a machine that carries nobody's connections.
    let alone = super::common::claims::claims("");
    let Check::CommandSucceeds { argv } = &claim(&alone, "firewall:connection_table").check else {
        panic!("a command");
    };
    assert!(argv[2].starts_with("entries=131072; test"), "{}", argv[2]);
    // Where the SYN proxy answers, no connection taken up in its middle;
    // and where connections are carried, a routed one kept the kernel's
    // five days -- each a kernel setting, broken as its kind is.
    for (id, name, value) in [
        (
            "firewall:tracking/whole",
            "net.netfilter.nf_conntrack_tcp_loose",
            "0",
        ),
        (
            "firewall:tracking/routed",
            "net.netfilter.nf_conntrack_tcp_timeout_established",
            "432000",
        ),
    ] {
        let tracking = claim(&claims, id);
        assert_eq!(
            tracking.check,
            Check::KernelSetting {
                name: name.to_owned(),
                value: value.to_owned(),
                held: true,
            }
        );
        assert_eq!(tracking.breaker, Breaker::OfItsKind, "{id}");
        // Neither on a machine that carries and proxies nothing: the
        // kernel's own there, a connection forgotten taken up again.
        assert!(!ids(&alone).contains(&id), "{id}");
    }
    // Nothing translated without a route out.
    assert!(!ids(&claims).contains(&"firewall:tracking/translated"));
    // A router that proxies nothing keeps loose pickup; one that routes out
    // keeps a translated connection idle for two hours and four minutes.
    let router = public(
        &(PUBLIC.replace("reachable_from: [uplink]", "reachable_from: [lan]")
            + "firewall:\n  routes:\n    - from: lan\n      to: uplink\n"),
    );
    assert!(!ids(&router).contains(&"firewall:tracking/whole"));
    assert!(ids(&router).contains(&"firewall:tracking/routed"));
    let translated = claim(&router, "firewall:tracking/translated");
    let Check::CommandSucceeds { argv } = &translated.check else {
        panic!("a command");
    };
    assert!(
        argv[2].starts_with(
            "nft list ct timeout inet atomos translated | grep -qF 'established : 2h4m'"
        ) && argv[2].ends_with(
            "nft list chain inet atomos translation | grep -qF 'ct timeout set \"translated\"'"
        ),
        "{}",
        argv[2]
    );
    assert!(
        breaks(translated)
            .contains("nft -a list chain inet atomos translation | grep -F -- 'ct timeout set'")
    );
}

/// Verifies: REQ-NET-805. Technique: partition (a machine that dials a
/// PPPoE session, one at a written address). Oracle: specification (roadmap
/// M21.33: the Network Manager learns the line's quiet time from what the
/// tracker counted and stamped of each connection, so a machine that dials
/// is held to both settings by a claim of their own, broken by both turned
/// off; the table's size is its own claim on every machine, broken by a
/// smaller table, whatever else the machine is held to).
#[test]
fn a_machine_that_dials_is_held_to_its_tracker_counting_each_connection() {
    let dialled = public(&PUBLIC.replace(
        "    address: 5.1.0.20/24\n    gateway: 5.1.0.1\n",
        "    pppoe:\n      username: someone\n      password: vault:pppoe\n",
    ));
    let held = claim(&dialled, "firewall:tracking/accounted");
    assert_eq!(held.level, Level::Three);
    let Check::CommandSucceeds { argv } = &held.check else {
        panic!("a command");
    };
    assert_eq!(
        argv[2],
        "test \"$(sysctl -n net.netfilter.nf_conntrack_acct)\" = 1 && test \"$(sysctl -n \
         net.netfilter.nf_conntrack_timestamp)\" = 1"
    );
    // Its breaker turns both off, and its mend on again.
    assert_eq!(
        breaks(held),
        "sysctl -q -w net.netfilter.nf_conntrack_acct=0 net.netfilter.nf_conntrack_timestamp=0"
    );
    assert!(
        matches!(&held.breaker, Breaker::Commands { mends, .. } if mends == "sysctl -q -w net.netfilter.nf_conntrack_acct=1 net.netfilter.nf_conntrack_timestamp=1"),
        "{:?}",
        held.breaker
    );
    // The table's size is its own claim there too, held and broken by the
    // size alone.
    let fixed = public(PUBLIC);
    for machine in [&dialled, &fixed] {
        let table = claim(machine, "firewall:connection_table");
        let Check::CommandSucceeds { argv } = &table.check else {
            panic!("a command");
        };
        assert!(!argv[2].contains("nf_conntrack_acct"), "{}", argv[2]);
        assert!(!argv[2].contains("nf_conntrack_timestamp"), "{}", argv[2]);
        assert_eq!(
            breaks(table),
            "echo 65536 > /proc/sys/net/netfilter/nf_conntrack_max"
        );
    }
    // A machine that does not dial counts nothing, and is held to nothing
    // of it.
    assert!(!ids(&fixed).contains(&"firewall:tracking/accounted"));
}

/// Verifies: REQ-FIREWALL-87. Technique: partition. Oracle: specification (a sixteenth of
/// the table over 120 s over the proxied ports, at least one).
#[test]
fn the_syn_proxy_s_thresholds_are_claimed_as_atomos_connection_table_derives_them() {
    let claims = public(&PUBLIC.replace("speaks: [https]", "speaks: [https, https/8443]"));
    let thresholds = claim(&claims, "firewall:handshake_thresholds");
    assert_eq!(thresholds.level, Level::Three);
    let Check::CommandSucceeds { argv } = &thresholds.check else {
        panic!("a command");
    };
    // The table as atomos-connection-table works it out, a sixteenth of it
    // over 120 s over the two ports, never less than one; each port's limit
    // asked.
    assert!(argv[2].starts_with("entries=$(( $(sed -n"), "{}", argv[2]);
    assert!(
        argv[2].contains("rate=$(( entries / 16 / 120 / 2 )); [ \"$rate\" -ge 1 ] || rate=1;"),
        "{}",
        argv[2]
    );
    assert!(
        argv[2].contains(
            "for limit in 'handshakes.uplink.tcp443' 'handshakes.uplink.tcp8443'; do nft list \
             limit inet atomos \"$limit\" | grep -qF \"rate over $rate/second\" || exit 1; done"
        ),
        "{}",
        argv[2]
    );
    // Broken by every limit at one SYN a second, atomos's table loaded
    // again: no other table touched.
    let broken = breaks(thresholds);
    assert!(
        broken.starts_with("nft list table inet atomos > /run/atomos-broken.nft && ")
            && broken.contains(
                "{ echo 'delete table inet atomos'; sed 's|^\\(\t*rate over \\)[0-9]*/second$|\\11/second|'"
            ),
        "{broken}"
    );
    // None where nothing is proxied.
    let closed = public(&PUBLIC.replace("reachable_from: [uplink]", "reachable_from: [lan]"));
    assert!(!ids(&closed).contains(&"firewall:handshake_thresholds"));
}

/// Verifies: REQ-FIREWALL-92. Technique: partition.
/// Oracle: specification (what arrives by a way out marked with that way's table).
#[test]
fn each_of_several_ways_out_is_claimed_to_answer_from_afar_by_itself() {
    let project = indoc! {"
        domain: home.arpa
        networks:
          - name: fibre
            internet: exposed
          - name: lte
            internet: exposed
            range: 100.70.0.0/24
          - name: lan
            vlan: 10
            range: 192.168.10.0/24
    "};
    let source = indoc! {"
        networks:
          - network: fibre
            address: 5.1.0.20/24
            gateway: 5.1.0.1
            priority: 1
          - network: lte
            address: dhcp
            priority: 2
          - network: lan
            role: provider
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
        vault:
          unlock: passphrase
        users:
          - name: ada
            service: false
        ssh:
          reachable_from: [fibre, lte]
          users:
            - user: ada
              keys:
                - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ada@prober
        acknowledge:
          - warning: reached-from-the-internet
            subject: ssh
            because: the test asks SSH from afar by each way out
    "};
    let claims = claims_on(project, source);
    let back = claim(&claims, "networks:way_back/lte");
    assert_eq!(
        back.check,
        Check::AnsweredAfar {
            network: "lte".to_owned(),
            port: Port::tcp(22),
        }
    );
    assert_eq!(back.level, Level::Four);
    assert_eq!(back.origin.field(), "networks.priority");
    // Broken by what arrives by it marked as the next way out's -- the
    // first's after the last -- in a rule after the firewall's marking,
    // which the reverse-path check then asks that table by.
    assert!(
        breaks(back).contains("grep -F -- 'meta mark set iifname'")
            && breaks(back).ends_with(
                "nft add rule inet atomos early position \"$marking\" iifname '\"lte\"' meta \
                 mark set 1001"
            ),
        "{}",
        breaks(back)
    );
    // The first's as much: marked as the second's, as taking the mark off
    // would leave it to the tables whose default route is its own.
    let first = claim(&claims, "networks:way_back/fibre");
    assert!(
        breaks(first).ends_with("iifname '\"fibre\"' meta mark set 1002"),
        "{}",
        breaks(first)
    );
    let Breaker::Commands { mends, outcome, .. } = &first.breaker else {
        panic!("{:?}", first.breaker);
    };
    assert_eq!(*outcome, Outcome::Silent);
    assert_eq!(
        mends,
        "{ echo 'add table inet atomos'; echo 'delete table inet atomos'; cat \
         /run/atomos-broken.nft; } | nft -f -"
    );
    // Not where it opens nothing there; nor with one way out.
    let closed = claims_on(project, &source.replace("[fibre, lte]", "[fibre]"));
    assert!(!ids(&closed).contains(&"networks:way_back/lte"));
    assert!(ids(&closed).contains(&"networks:way_back/fibre"));
    assert!(
        !ids(&public(PUBLIC))
            .iter()
            .any(|id| id.starts_with("networks:way_back/"))
    );
}

/// Verifies: REQ-FIREWALL-91. Technique: partition.
/// Oracle: specification (loosely on a `WireGuard` tunnel, by the firewall alone).
#[test]
fn a_tunnel_is_claimed_filtered_loosely_by_the_firewall_and_nowhere_else() {
    let joined = claims_on(
        &PROJECT.replace(
            "range: 192.168.10.0/24\n",
            "range: 192.168.10.0/24\n    wireguard:\n      peers:\n        - name: phone\n          \
             address: 192.168.10.20\n          key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
        ),
        PUBLIC,
    );
    let loose = claim(&joined, "firewall:reverse_path/lan-wg");
    assert_eq!(loose.level, Level::Two);
    let Check::CommandSucceeds { argv } = &loose.check else {
        panic!("a command");
    };
    assert!(
        argv[2].contains("grep -F ' fib saddr oif missing ' | grep -qF '\"lan-wg\"'"),
        "{}",
        argv[2]
    );
    assert!(
        argv[2].contains("grep -F 'iifname != ' | grep -qF '\"lan-wg\"'"),
        "{}",
        argv[2]
    );
    assert!(breaks(loose).contains("grep -F -- ' fib saddr oif missing '"));
    // The kernel's own loose mode is claimed no more.
    assert!(!ids(&joined).contains(&"wireguard:loose/lan"));
    assert!(
        !ids(&public(PUBLIC))
            .iter()
            .any(|id| id.starts_with("firewall:reverse_path/"))
    );
}
