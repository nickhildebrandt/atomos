// SPDX-License-Identifier: Apache-2.0

//! What the firewall decides before it tracks a connection: the SYN proxy,
//! reverse-path filtering, bogons, fragments and flags no stack sends
//! (`atomos_config::filtering`), and how large the table of connections is.
//!
//! The ruleset's text is held here, and what a packet meets in it is asked
//! of nftables and the kernel themselves -- Debian's `nft` and `ip`, pinned
//! and laid over the machine's (decision 0077) -- in network namespaces of a
//! user namespace of the test's own: a flood of forged SYNs, a forged
//! source, a bogon, a fragment, an idle translated connection, a connection
//! from afar by a second way out, and a client connecting again from its
//! port ([`behaviour`]).

mod common;

use std::collections::BTreeSet;

use atomos_modulekit::rootfs::Rootfs;

use common::files::{rules, text};
use common::oracle::{behaviour, without};
use common::sandboxes::Recording;
use common::{build, build_on};

/// The project of [`PUBLIC`]: `private`, which hands out addresses, and
/// `uplink`, which the internet reaches into.
const PROJECT: &str = "domain: home.arpa\nnetworks:\n  - name: private\n    vlan: 20\n    \
     range: 192.168.10.0/24\n    dhcp: 192.168.10.100-192.168.10.200\n  - name: uplink\n    \
     internet: exposed\n";

/// A router of [`PROJECT`] with a public service: `private` it serves,
/// `uplink` the internet reaches into at an address the internet routes
/// to, a route out, and a page on tcp/8080 the internet reaches.
const PUBLIC: &str = "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    \
     role: provider\n  - network: uplink\n    address: 5.1.0.20/24\n    gateway: 5.1.0.1\n\
     dns:\n  upstream: [9.9.9.9, 149.112.112.112]\nfirewall:\n  routes:\n    - from: private\n      \
     to: uplink\nservices:\n  - name: page\n    package: nginx\n    \
     command: [/usr/sbin/nginx, -g, \"daemon off;\"]\n    speaks: [http/8080]\n    \
     reachable_from: [uplink]\n";

/// The machine of `project` whose file is `source`, built.
fn image_of(project: &str, source: &str) -> Rootfs {
    build_on(project, source, &Recording::default())
}

/// The router of [`PROJECT`] whose file is `source`, built.
fn public(source: &str) -> Rootfs {
    image_of(PROJECT, source)
}

/// [`PROJECT`], a tunnel of its own beside `private`'s wire, its one peer
/// at `peer`.
fn beside_a_tunnel(peer: &str) -> String {
    PROJECT.replace(
        "dhcp: 192.168.10.100-192.168.10.200\n",
        &format!(
            "dhcp: 192.168.10.100-192.168.10.200\n    wireguard:\n      peers:\n        - name: {peer}\n          \
             address: 192.168.10.20\n          key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n"
        ),
    )
}

/// [`PUBLIC`], its way out a PPPoE session.
fn dialling() -> String {
    PUBLIC.replace(
        "address: 5.1.0.20/24\n    gateway: 5.1.0.1\n",
        "pppoe:\n      username: someone\n      password: vault:pppoe\n",
    )
}

#[test]
fn a_public_port_is_answered_by_the_syn_proxy_above_its_threshold_with_what_the_line_holds() {
    let written = rules(&public(PUBLIC));
    for line in [
        // A SYN, and nothing but, for an address of the network it came in
        // on, kept from the tracker once they come faster than the port's
        // threshold.
        "iifname \"uplink\" meta nfproto ipv4 tcp dport 8080 tcp flags & (fin|syn|rst|ack) == \
         syn fib daddr . iif type local limit name $handshakes.uplink.tcp8080 notrack",
        // At the threshold of the least table: the image's, which the
        // variable of the port's name names, and atomos-connection-table's,
        // which it redefines it to name, where the start sized the least.
        "limit handshakes.uplink.tcp8080.least {\n\trate over 68/second\n}\n\
         define handshakes.uplink.tcp8080 = \"handshakes.uplink.tcp8080.least\"\n",
        "limit handshakes.uplink.tcp8080 {\n\trate over 68/second\n}\n\
         redefine handshakes.uplink.tcp8080 = \"handshakes.uplink.tcp8080\"\n",
        // And answered with a cookie, a segment the narrowest common path
        // holds, the server's own window scale -- for that address alone too.
        "iifname \"uplink\" meta nfproto ipv4 tcp dport 8080 fib daddr . iif type local ct \
         state { invalid, untracked } synproxy mss 1380 wscale 7 timestamp sack-perm\t# service \
         page (http), which this file asked for",
        // Below it, tracked and accepted as any other.
        "iifname \"uplink\" tcp dport 8080 accept\t# service page (http), which this file asked \
         for",
    ] {
        assert!(written.contains(line), "{line}\n{written}");
    }
    // What the threshold bounds, said beside it.
    assert!(
        written
            .contains("\t\t# every threshold holds at most a 16th of the table, for 120 s each\n"),
        "{written}"
    );
    // Over a PPPoE session the same: the path is not known either way.
    let dialled = rules(&public(&dialling()));
    assert!(dialled.contains("synproxy mss 1380 wscale 7"), "{dialled}");
    // The image carries the limits for the least table, which the ruleset
    // includes, and then every file the start wrote under `/run`, which
    // redefine them: where it wrote none, the least table's hold.
    let image = public(PUBLIC);
    assert!(text(&image, "/etc/nftables.conf").contains(
        "\tinclude \"/etc/atomos/handshakes.nft\"\n\
             \tinclude \"/run/atomos-connection-table/*.nft\"\n"
    ));
    assert!(text(&image, "/etc/atomos/handshakes.nft").ends_with(
        "# The SYN proxy's thresholds for the least table, 131072\n# entries, and the variable \
             of each port's name, which its rule names\n# its limit by: these, until \
             atomos-connection-table writes the\n# thresholds of the table it sizes at every \
             start, to /run/atomos-connection-table/handshakes.nft, and\n# redefines each \
             variable there, which the ruleset includes after\n# this file (measurement \
             0097).\nlimit handshakes.uplink.tcp8080.least {\n\trate over 68/second\n}\n\
             define handshakes.uplink.tcp8080 = \"handshakes.uplink.tcp8080.least\"\n"
    ));
}

#[test]
fn each_public_port_has_a_threshold_of_its_own_and_together_they_bound_the_flood() {
    let two = PUBLIC.replace("speaks: [http/8080]", "speaks: [http/8080, https/8443]");
    let written = rules(&public(&two));
    // Each kept from the tracker by a rule, and a rate, of its own -- half
    // one port's, so that the two together hold no more of the table --
    // and answered by the proxy on its own line, with what asked for it.
    for port in ["8080", "8443"] {
        for line in [
            format!(
                "iifname \"uplink\" meta nfproto ipv4 tcp dport {port} tcp flags & \
                 (fin|syn|rst|ack) == syn fib daddr . iif type local limit name \
                 $handshakes.uplink.tcp{port} notrack"
            ),
            format!("limit handshakes.uplink.tcp{port} {{\n\trate over 34/second\n}}\n"),
            format!(
                "iifname \"uplink\" meta nfproto ipv4 tcp dport {port} fib daddr . iif type local \
                 ct state {{ invalid, untracked }} synproxy"
            ),
        ] {
            assert!(written.contains(&line), "{line}\n{written}");
        }
    }
}

/// Verifies: decision 0465. Technique: inspection of the written
/// ruleset. Oracle: specification -- the loopback's guard of a port the SYN
/// proxy answers counts only senders that answered the cookie, once a
/// handshake whatever way it came by, refuses an address past its ceiling
/// at its next SYN, before the proxy answers, and drops only past what may
/// be in flight.
#[test]
fn a_public_port_counts_only_the_senders_that_answered_the_cookie() {
    let written = rules(&public(PUBLIC));
    let proxied = written.find("synproxy mss").expect("the proxy's rule");
    let refused = written
        .find(
            "iifname \"uplink\" meta nfproto ipv4 tcp dport 8080 tcp flags & (fin|syn|rst|ack) == \
             syn fib daddr . iif type local ct state { new, untracked } ip saddr @refused.tcp8080 \
             counter reject with tcp reset",
        )
        .unwrap_or_else(|| panic!("refused before the proxy:\n{written}"));
    let counted = written
        .find(
            "iif lo tcp dport 8080 meta nfproto ipv4 ct state new fib saddr type != local ct mark \
             set ct mark | 0x40000000 counter update @proven.tcp8080 { ip saddr limit rate over \
             300/second burst 50 packets } update @refused.tcp8080 { ip saddr } counter\t",
        )
        .unwrap_or_else(|| panic!("counted on the loopback:\n{written}"));
    let dropped = written
        .find(
            "iif lo tcp dport 8080 ct state new fib saddr type != local update \
             @proven.tcp8080.flight { ip saddr limit rate over 300/second burst 256 packets } \
             counter drop\t",
        )
        .unwrap_or_else(|| panic!("dropped past what may be in flight:\n{written}"));
    // The input chain's, the last; the early chain has one of its own.
    let accepted = written.rfind("\t\tiif lo accept").expect("the loopback");
    assert!(
        refused < proxied && proxied < counted && counted < dropped && dropped < accepted,
        "{written}"
    );
    // Once for the port, and its sets declared: the refused for as long as
    // the ceiling takes to give its burst back, fifty at three hundred a
    // second, a second at least.
    assert_eq!(
        written.matches("iif lo tcp dport 8080 ").count(),
        2,
        "{written}"
    );
    for set in ["proven.tcp8080", "proven.tcp8080.flight"] {
        assert!(
            written.contains(&format!("\tset {set} {{\n\t\ttype ipv4_addr\n")),
            "{set}"
        );
    }
    assert!(
        written.contains(
            "\tset refused.tcp8080 {\n\t\ttype ipv4_addr\n\t\tsize 65535\n\t\tflags \
             dynamic,timeout\n\t\ttimeout 1s\n"
        ),
        "{written}"
    );
    // And on the wire, what comes below the threshold, counted as on any
    // network the internet reaches into -- once, at its first packet after
    // the handshake: a connection the proxy handed on is marked counted on
    // the loopback, and its packets on the wire, of the same entry, count
    // nothing more (attack-r9-1).
    assert!(
        written.contains(
            "iifname \"uplink\" tcp dport 8080 meta nfproto ipv4 ct state established ct \
             direction original ct expiration > 1m ct mark & 0x40000000 == 0x00000000 ct mark set \
             ct mark | 0x40000000 update @service.page.tcp8080.uplink"
        ),
        "{written}"
    );
}

/// What `behaviour.sh`'s `crowd` said of its `which`th crowd, from 0:
/// greeted, refused at the SYN, reset, and silent.
fn crowd(said: &str, which: usize) -> [u32; 4] {
    let line = said
        .lines()
        .filter_map(|line| line.strip_prefix("crowd: "))
        .nth(which)
        .unwrap_or_else(|| panic!("no crowd {which}:\n{said}"));
    let counts: Vec<u32> = line
        .split(", ")
        .filter_map(|part| part.split(' ').next()?.parse().ok())
        .collect();
    counts
        .try_into()
        .unwrap_or_else(|_| panic!("no crowd's four counts: {line}"))
}

#[test]
fn a_crowd_s_line_is_read_as_its_four_counts() {
    let said = "crowd: 120 greeted, 0 refused, 0 reset, 0 silent of 120\n\
                crowd: 3 greeted, 117 refused, 0 reset, 0 silent of 120\n";
    assert_eq!(crowd(said, 0), [120, 0, 0, 0]);
    assert_eq!(crowd(said, 1), [3, 117, 0, 0]);
    assert!(std::panic::catch_unwind(|| crowd(said, 2)).is_err());
    assert!(std::panic::catch_unwind(|| crowd("crowd: 1 greeted of 1\n", 0)).is_err());
}

/// Verifies: decision 0465 (archreview-r173 F2-1). Technique: scenario,
/// under load -- a hundred and twenty clients of one address that wait for
/// the server to speak first, at once under a flood, and again at once
/// after; the breakers the guard as it stood before, one ceiling that
/// drops, and the same resetting what it would drop. Oracle: the clients' own sockets -- greeted, refused, reset or
/// silent -- and the guard's counters.
#[test]
#[ignore = "an oracle: needs the pinned nft, ip and python3, and nsenter and unshare, and the mechanism stage runs it"]
fn a_crowd_of_one_address_past_its_ceiling_is_handed_on_or_refused_never_left_silent() {
    let image = public(PUBLIC);
    let written = rules(&image);
    let environment = [("THRESHOLD", "exceeded"), ("CROWD", "120")];
    let said = behaviour(&image, &written, "crowd", &environment);
    // Each greeted -- the ceiling's fifty at least, and whatever was in
    // flight past it, below the 256 that may be -- or refused at its SYN
    // once its address passed it, where the client sees it: none left
    // silent, none reset after its handshake.
    let [greeted, refused, reset, silent] = crowd(&said, 0);
    assert_eq!((reset, silent), (0, 0), "{said}");
    assert!(greeted >= 50 && greeted + refused == 120, "{said}");
    // At once after, the address refused at its SYN -- or let in again,
    // its burst partly back: none left silent.
    let [greeted, refused, reset, silent] = crowd(&said, 1);
    assert_eq!((reset, silent), (0, 0), "{said}");
    assert!(refused > 0 && greeted + refused == 120, "{said}");
    assert!(said.contains("dropped: 0\n"), "{said}");

    // The guard as it stood: one ceiling, dropping what is past it, and no
    // refusal before the proxy -- clients handed a handshake and then
    // silence.
    let before: String = written
        .lines()
        .filter(|line| !line.contains("@refused.tcp8080 counter"))
        .map(|line| {
            if line.contains("iif lo tcp dport 8080 ") && line.contains("@refused.tcp8080") {
                "\t\tiif lo tcp dport 8080 meta nfproto ipv4 ct state new fib saddr type != local \
                 ct mark set ct mark | 0x40000000 update @proven.tcp8080 { ip saddr limit rate \
                 over 300/second burst 50 packets } drop"
                    .to_owned()
            } else if line.contains("iif lo tcp dport 8080 ") {
                String::new()
            } else {
                line.to_owned()
            }
        })
        .flat_map(|line| [line, "\n".to_owned()])
        .collect();
    let silenced = behaviour(&image, &before, "crowd", &environment);
    assert!(crowd(&silenced, 0)[3] > 0, "{silenced}");
    // Nor a reset there in place of the drop: it answers the SYN the proxy
    // sent the server, whose sequence the client never saw -- its window
    // refuses it, and it is left as silent (decision 0465).
    let reset_there = before.replace(
        "@proven.tcp8080 { ip saddr limit rate over 300/second burst 50 packets } drop",
        "@proven.tcp8080 { ip saddr limit rate over 300/second burst 50 packets } reject with \
         tcp reset",
    );
    assert_ne!(reset_there, before);
    let unheard = behaviour(&image, &reset_there, "crowd", &environment);
    assert!(crowd(&unheard, 0)[3] > 0, "{unheard}");
}

#[test]
fn a_bogon_is_refused_only_from_the_network_the_internet_reaches_into() {
    let written = rules(&public(PUBLIC));
    assert!(
        written.contains(
            "iifname \"uplink\" ct state { new, untracked } ip saddr @bogons ip daddr != @bogons \
             counter drop"
        ),
        "{written}"
    );
    assert!(!written.contains("iifname \"private\" ct state { new, untracked } ip saddr @bogons"));
    assert!(
        written.contains("192.0.0.128/25, 192.0.2.0/24, 192.88.99.2, 192.168.0.0/16"),
        "{written}"
    );
    // A router's networks are IPv4's alone (F06): IPv6 is dropped whole
    // by the boundary's chain, before the reassembly, but the loopback's.
    assert!(
        written.contains(
            "\t\ttype filter hook prerouting priority -500; policy accept;\n\t\tiif lo \
             accept\n\t\tmeta nfproto ipv6 iifname != @ipv6.links counter drop\n"
        ),
        "{written}"
    );
    for line in [
        "\t\tmeta nfproto ipv6 iifname != @ipv6.links counter drop\n",
        "\tset ipv6.links {\n\t\ttype ifname\n\t\tflags constant\n\t}\n",
    ] {
        assert!(written.contains(line), "{line}\n{written}");
    }
    // A machine the internet does not reach has no set of them.
    let behind = rules(&image_of(
        &PROJECT.replace(
            "internet: exposed",
            "internet: outbound\n    range: 5.1.0.0/24",
        ),
        &PUBLIC.replace("address: 5.1.0.20/24", "address: 5.1.0.20"),
    ));
    assert!(!behind.contains("set bogons {"), "{behind}");
}

#[test]
fn reverse_paths_are_strict_on_wires_and_loose_on_tunnels() {
    let alone = rules(&public(PUBLIC));
    assert!(
        alone.contains("\t\tmeta nfproto ipv4 fib saddr . mark . iif oif missing counter drop\n"),
        "{alone}"
    );
    // One way out: nothing marked.
    assert!(!alone.contains("meta mark set"), "{alone}");
    let written = rules(&image_of(&beside_a_tunnel("branch-office"), PUBLIC));
    for line in [
        "iifname != { \"private-wg\" } meta nfproto ipv4 fib saddr . mark . iif oif missing \
         counter drop",
        "iifname { \"private-wg\" } meta nfproto ipv4 fib saddr oif missing counter drop",
    ] {
        assert!(written.contains(line), "{line}\n{written}");
    }
    // A router's networks are IPv4's alone (F06): IPv6 is dropped whole
    // before the reverse path is asked.
    let dropped = written
        .find("meta nfproto ipv6 iifname != @ipv6.links counter drop")
        .expect("IPv6 dropped");
    let asked = written.find("fib saddr . mark").expect("the reverse path");
    assert!(dropped < asked, "{written}");
    // Before the tracker, after the loopback and the martians.
    let early = written.find("priority raw;").expect("the early chain");
    let martians = written
        .find("ip saddr { 127.0.0.0/8, 224.0.0.0/3 }")
        .expect("martians");
    let strict = written
        .find("fib saddr . mark . iif oif missing")
        .expect("strict");
    assert!(early < martians && martians < strict, "{written}");
}

#[test]
fn fragments_are_dropped_where_nothing_needs_one() {
    let written = rules(&public(PUBLIC));
    // The router translates out of uplink, whose replies may come in
    // fragments; private's own services never need one.
    assert!(
        written.contains(
            "iifname { \"private\" } ip frag-off & 0x3fff != 0 fib daddr type local counter drop"
        ),
        "{written}"
    );
    assert!(
        written.contains("type filter hook prerouting priority -450;"),
        "{written}"
    );
    // WireGuard's port on uplink: its peers' packets may come in pieces --
    // and with nothing routed out, uplink is no longer translated either.
    let accessed = rules(&image_of(
        &beside_a_tunnel("phone"),
        &PUBLIC.replace(
            "firewall:\n  routes:\n    - from: private\n      to: uplink\n",
            "",
        ),
    ));
    assert!(
        accessed.contains("iifname { \"private\" } ip frag-off"),
        "{accessed}"
    );
    assert!(!accessed.contains("\"uplink\" } ip frag-off"), "{accessed}");
    // Nor on a network the internet reaches a TCP port on, whose clients'
    // paths may clear the don't-fragment bit; nor on a link's way out, at
    // either end -- the one that dials answers there too (Q-274).
    let served = rules(&public(&PUBLIC.replace(
        "firewall:\n  routes:\n    - from: private\n      to: uplink\n",
        "",
    )));
    assert!(
        served.contains("iifname { \"private\" } ip frag-off"),
        "{served}"
    );
    let linked = rules(&common::build_config(
        &common::linked_router(),
        &Recording::default(),
    ));
    assert!(linked.contains("ip frag-off"), "{linked}");
    assert!(!linked.contains("uplink-ber\" } ip frag-off"), "{linked}");
    // A machine on whose every network something may need one has no chain.
    let none = rules(&image_of(
        "networks:\n  - name: lan\n    internet: outbound\n    range: 192.168.1.0/24\n",
        "networks:\n  - network: lan\nservices:\n  - name: telephony\n    package: nginx\n    \
         command: [/usr/sbin/nginx]\n    speaks: [udp/5060]\n    reachable_from: [lan]\n",
    ));
    assert!(!none.contains("chain fragments"), "{none}");
}

#[test]
fn flags_no_stack_sends_are_dropped_before_the_tracker() {
    let written = rules(&build("", &Recording::default()));
    for flags in [
        "tcp flags & (fin|syn|rst|psh|ack|urg) == 0x0 counter drop",
        "tcp flags & (fin|syn) == fin|syn counter drop",
        "tcp flags & (fin|ack) == fin counter drop",
        "tcp flags & (urg|ack) == urg counter drop",
    ] {
        assert!(written.contains(flags), "{flags}\n{written}");
    }
    // Nothing is proxied, nor filtered as a bogon, where nothing is public.
    assert!(!written.contains("synproxy"), "{written}");
    assert!(!written.contains("notrack"), "{written}");
}

#[test]
fn a_machine_that_carries_nobody_s_connections_has_a_table_of_a_fixed_size() {
    let image = build("", &Recording::default());
    let sized = text(&image, "/etc/sysctl.d/80-atomos-connections.conf");
    // The size, and nothing else: the kernel's own pickup and timeouts --
    // in the order of the keys, as every kernel file is written.
    assert!(
        sized.ends_with(
            "instead.\nnet.netfilter.nf_conntrack_buckets = 131072\n\
             net.netfilter.nf_conntrack_max = 131072\n"
        ),
        "{sized}"
    );
    assert!(!image.exists("/etc/atomos/connection-share"));
    // One the internet reaches carries other machines' connections too.
    let (project, machine) = common::RELEASE_PAGE;
    let reached = image_of(
        &project.replace(
            "internet: outbound\n    range: 192.168.1.0/24",
            "internet: exposed",
        ),
        machine,
    );
    assert!(reached.exists("/etc/atomos/connection-share"));
}

#[test]
fn the_tracker_takes_up_no_connection_in_its_middle_only_where_the_syn_proxy_answers() {
    let proxied = text(&public(PUBLIC), "/etc/sysctl.d/80-atomos-connections.conf");
    assert!(
        proxied.ends_with(
            "instead.\nnet.core.rmem_max = 212992\n\
             net.ipv4.tcp_rmem = 4096 131072 6291456\n\
             net.ipv4.tcp_timestamps = 1\n\
             net.netfilter.nf_conntrack_buckets = 131072\n\
             net.netfilter.nf_conntrack_max = 131072\n\
             net.netfilter.nf_conntrack_tcp_loose = 0\n"
        ),
        "{proxied}"
    );
    // A router that proxies nothing leaves the tracker as the kernel has
    // it -- every idle timeout the kernel's own -- and says its table's
    // least size alone, which atomos-connection-table's follows.
    let routed = public(&PUBLIC.replace("reachable_from: [uplink]", "reachable_from: [private]"));
    assert!(
        text(&routed, "/etc/sysctl.d/80-atomos-connections.conf").ends_with(
            "instead.\nnet.netfilter.nf_conntrack_buckets = 131072\n\
             net.netfilter.nf_conntrack_max = 131072\n"
        )
    );
    assert!(routed.exists("/etc/atomos/connection-share"));
}

#[test]
fn a_machine_that_dials_has_its_tracker_count_and_stamp_each_connection() {
    // Roadmap M21.33: the Network Manager learns the line's quiet time from
    // what the tracker counted of each connection and when it began.
    let (counted, stamped) = (
        "net.netfilter.nf_conntrack_acct = 1\n",
        "net.netfilter.nf_conntrack_timestamp = 1\n",
    );
    // Among what the SYN proxy needs, where it answers too, each line in
    // the order of its key.
    let dialled = text(
        &public(&dialling()),
        "/etc/sysctl.d/80-atomos-connections.conf",
    );
    assert!(
        dialled.ends_with(&format!(
            "net.ipv4.tcp_timestamps = 1\n{counted}net.netfilter.nf_conntrack_buckets = \
             131072\nnet.netfilter.nf_conntrack_max = 131072\n\
             net.netfilter.nf_conntrack_tcp_loose = 0\n{stamped}"
        )),
        "{dialled}"
    );
    // After the table's least size alone, where nothing is proxied.
    let quiet = text(
        &public(&dialling().replace("reachable_from: [uplink]", "reachable_from: [private]")),
        "/etc/sysctl.d/80-atomos-connections.conf",
    );
    assert!(
        quiet.ends_with(&format!(
            "instead.\n{counted}net.netfilter.nf_conntrack_buckets = 131072\n\
             net.netfilter.nf_conntrack_max = 131072\n{stamped}"
        )),
        "{quiet}"
    );
    // A machine that does not dial counts nothing: the kernel's own.
    for image in [public(PUBLIC), build("", &Recording::default())] {
        let settings = text(&image, "/etc/sysctl.d/80-atomos-connections.conf");
        assert!(!settings.contains("nf_conntrack_acct"), "{settings}");
        assert!(!settings.contains("nf_conntrack_timestamp"), "{settings}");
    }
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Requirement: measurement 0097 -- the thresholds the build writes for
    /// the least table, and the claim `firewall:handshake_thresholds` asks,
    /// are the ones `atomos-connection-table` writes for the table it sizes:
    /// the twins of `atomos_config::filtering` and the program's crate one
    /// arithmetic until the firewall's loader (roadmap M21.19) reaches the
    /// crate's alone. Technique: property-based, over any table and any
    /// number of proxied ports. Oracle: the other crate's answer.
    #[test]
    fn both_crates_give_every_table_and_port_the_same_threshold_and_limits(
        // Tables small enough that the threshold is floored at one -- below
        // 1,920 entries a port -- the sizes machines have, and any.
        entries in proptest::prop_oneof![0..=50_000_u64, 0..=10_000_000_u64, proptest::num::u64::ANY],
        ports in proptest::collection::btree_set("[a-z]{1,8}\\.tcp[0-9]{1,5}", 0..12),
    ) {
        let limits: Vec<String> = ports.iter().map(|port| format!("handshakes.{port}")).collect();
        proptest::prop_assert_eq!(
            atomos_config::filtering::threshold(entries, limits.len()),
            atomos_connection_table::threshold(entries, limits.len())
        );
        // The image's file as the build writes it, and as the program
        // writes the thresholds of a table of `entries` from it: the same
        // limits.
        let built = atomos_config::filtering::handshake_limits(
            u64::from(atomos_config::schema::firewall::CONNECTION_TABLE),
            &limits,
        );
        let written = atomos_connection_table::handshakes(entries, &built);
        let limit_lines = |text: &str| -> Vec<String> {
            text.lines().filter(|line| !line.starts_with('#')).map(str::to_owned).collect()
        };
        proptest::prop_assert_eq!(
            limit_lines(&written),
            limit_lines(&atomos_config::filtering::sized_handshake_limits(entries, &limits))
        );
    }
}

#[test]
fn the_connection_table_is_sized_by_one_set_of_numbers_in_both_crates() {
    use atomos_config::filtering::{
        CONNECTION_BUCKETS_PER_PAGE, CONNECTION_ENTRY, CONNECTION_SHARE, CONNECTION_TABLE_MOST,
        FLOOD_SHARE, HANDSHAKE_SECONDS,
    };
    use atomos_config::schema::firewall::CONNECTION_TABLE;
    use atomos_connection_table::{
        BUCKETS_PER_PAGE, ENTRY, HANDSHAKES, LEAST, MOST, SETTINGS, SHARE,
    };

    // atomos-connection-table links no configuration: the numbers it sizes
    // the table by at every start are its own, and held here to the build's
    // and the claim's; its places are the ones the module writes, one
    // constant each (decision 0367).
    assert_eq!(ENTRY, CONNECTION_ENTRY);
    assert_eq!(BUCKETS_PER_PAGE, CONNECTION_BUCKETS_PER_PAGE);
    assert_eq!(LEAST, u64::from(CONNECTION_TABLE));
    assert_eq!(MOST, u64::from(CONNECTION_TABLE_MOST));
    assert_eq!(atomos_connection_table::FLOOD_SHARE, FLOOD_SHARE);
    assert_eq!(
        atomos_connection_table::HANDSHAKE_SECONDS,
        HANDSHAKE_SECONDS
    );
    let image = public(PUBLIC);
    let share = text(&image, SHARE);
    assert_eq!(
        atomos_hardware::memory::Share::read(&share).map(atomos_hardware::memory::Share::percent),
        Ok(CONNECTION_SHARE)
    );
    // The least table's size, as the image carries it before the size the
    // program writes under `/run` -- which the machine keeps where the unit
    // fails -- and nothing of the program's in the image.
    let least = text(&image, LEAST_SETTINGS);
    assert!(
        least.contains(&format!(
            "net.netfilter.nf_conntrack_buckets = {LEAST}\nnet.netfilter.nf_conntrack_max = {LEAST}\n"
        )),
        "{least}"
    );
    let name = |path: &'static str| std::path::Path::new(path).file_name();
    assert!(
        SETTINGS.starts_with("/run/sysctl.d/") && name(LEAST_SETTINGS) < name(SETTINGS),
        "{SETTINGS} is applied after {LEAST_SETTINGS}"
    );
    for written in [SETTINGS, HANDSHAKES] {
        assert!(written.starts_with("/run/"), "{written}");
        assert!(!image.exists(written), "{written}");
    }
}

/// Verifies: REQ-RESOURCE-51. Technique: fault-injection -- a directory
/// where the least table's file goes. Oracle: §11c (a write that cannot be
/// made stops the build, said) and the unit's documentation (it sizes the
/// table after that file): the file and the firewall named, and no unit
/// laid.
#[test]
fn a_tree_that_will_not_take_the_least_table_says_which_file_and_starts_no_unit() {
    // A directory where the least table's settings go: the build stops there,
    // naming the file, rather than a router whose table is the kernel's
    // default until its unit has run -- and its unit, which sizes the table
    // after that file, is not laid.
    let sized = LEAST_SETTINGS;
    let mut image = common::image();
    image
        .put(sized, atomos_modulekit::rootfs::Entry::directory(0o755))
        .expect("a directory");
    let why = common::try_build_into(
        &mut image,
        &common::on(PROJECT, PUBLIC),
        &Recording::default(),
    )
    .expect_err("no file is written over a directory");
    assert!(why.contains(sized) && why.contains("firewall"), "{why}");
    assert!(
        !image.exists(&format!(
            "/etc/systemd/system/{}",
            atomos_config::schema::firewall::TABLE_UNIT
        )),
        "{why}"
    );
}

/// Where the image holds the least size of the connection table, which
/// `systemd-sysctl` applies before the size `atomos-connection-table`
/// writes, by its name's order (sysctl.d(5)).
const LEAST_SETTINGS: &str = "/etc/sysctl.d/80-atomos-connections.conf";

#[test]
fn a_router_s_table_is_sized_by_a_unit_of_root_s_that_writes_two_files_and_nothing_else() {
    let image = public(PUBLIC);
    let unit = text(
        &image,
        &format!(
            "/etc/systemd/system/{}",
            atomos_config::schema::firewall::TABLE_UNIT
        ),
    );
    for line in [
        format!(
            "ExecStart={}\n",
            atomos_config::schema::firewall::TABLE_PROGRAM
        ),
        "User=root\n".to_owned(),
        "Type=oneshot\n".to_owned(),
        "DefaultDependencies=no\n".to_owned(),
        // Its two files' directories under `/run`, and nothing else.
        "RuntimeDirectory=sysctl.d atomos-connection-table\n".to_owned(),
        "RuntimeDirectoryPreserve=yes\n".to_owned(),
        // An early unit stops nothing of the shutdown and never starts
        // during it.
        "Conflicts=shutdown.target\n".to_owned(),
        "Before=systemd-sysctl.service nftables.service shutdown.target\n".to_owned(),
        "CapabilityBoundingSet=\n".to_owned(),
        "ProcSubset=pid\n".to_owned(),
        "ProtectKernelTunables=yes\n".to_owned(),
    ] {
        assert!(unit.contains(&line), "{line:?} not in\n{unit}");
    }
    assert!(image.exists(&format!(
        "/etc/systemd/system/sysinit.target.wants/{}",
        atomos_config::schema::firewall::TABLE_UNIT
    )));
    // A machine whose table is fixed sizes nothing at its start.
    let fixed = build("", &Recording::default());
    assert!(!fixed.exists(&format!(
        "/etc/systemd/system/{}",
        atomos_config::schema::firewall::TABLE_UNIT
    )));
    // Its table the least, as the image holds it for every machine.
    assert!(text(&fixed, LEAST_SETTINGS).contains(&format!(
        "net.netfilter.nf_conntrack_max = {}\n",
        atomos_connection_table::LEAST
    )));
}

#[test]
fn a_step_whose_table_is_neither_fixed_nor_a_share_is_refused() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::sources::Sources;

    let mut image = common::image();
    let sandbox = Recording::default();
    let mut step = atomos_modulekit::step::Step::new(
        atomos_modules::firewall::ID,
        "close everything",
        atomos_modulekit::limit::Limit::minutes(1),
    );
    for slot in [
        "openings",
        "named_limits",
        "guards",
        "sets",
        "ceiling_sets",
        "limits",
        "ceilings",
        "forwarding",
        "translation",
        "arrival",
        "neighbours",
        "early",
        "early_output",
        "ways_out",
        "fragments",
        "boundary",
        "screened",
        "objects",
        "reputation",
        "blocked",
        "floor",
        "browse_sets",
        "browse_asked",
        "browse_answers",
        "walled",
        "walled_counted",
        "reserved",
        "pods",
        "carried",
        "carried_sent",
        "answered",
        "egress_objects",
        "unforwarded",
        "withheld",
        "unrouted",
        "redirection",
    ] {
        step = step.with(slot, "");
    }
    let mut built = |step: &atomos_modulekit::step::Step| {
        atomos_modules::firewall::Firewall
            .run(
                step,
                &mut Build {
                    image: &mut image,
                    sources: &Sources::new("/nonexistent"),
                    sandbox: &sandbox,
                    written: &atomos_modulekit::written::Written::default(),
                },
            )
            .expect_err("refused")
            .to_string()
    };
    let untold = built(&step.clone().with("connections", "fixed"));
    assert!(
        untold.contains("told beside its table's size -- not even nothing"),
        "{untold}"
    );
    let unvalued = built(
        &step
            .clone()
            .with("connections", "fixed")
            .with("tracking", "net.ipv4.tcp_timestamps"),
    );
    assert!(
        unvalued.contains("tells the connection tracker net.ipv4.tcp_timestamps, and not what"),
        "{unvalued}"
    );
    let step = step.with("tracking", "");
    let unthresholded = built(&step.clone().with("connections", "fixed"));
    assert!(
        unthresholded.contains("say the SYN proxy's thresholds -- not even that no port"),
        "{unthresholded}"
    );
    let step = step.with("handshakes", "");
    let unsaid = built(&step);
    assert!(
        unsaid.contains("how the connection table is sized"),
        "{unsaid}"
    );
    let unread = built(&step.with("connections", "half"));
    assert!(
        unread.contains("\"half\": neither fixed nor a share"),
        "{unread}"
    );
}

/// The burst nftables gives a limit of packets that names none
/// (`NFT_LIMIT_PKT_BURST_DEFAULT`): the tokens its bucket holds at the
/// most.
const DEFAULT_BURST: u32 = 5;

/// The public port's threshold.
const PUBLIC_PORT: &str = "handshakes.uplink.tcp8080";

/// What stands in the way of the flood's probe to the public port
/// (`behaviour.sh`'s `THRESHOLD`).
#[derive(Debug, Clone, Copy)]
enum Threshold {
    /// The port's threshold: probes are sent until the router's tracker
    /// says one's SYN came over it, and that probe's answer is the flood's.
    Exceeded,
    /// None -- a ruleset without the threshold, or an address it does not
    /// judge: the first probe's answer is the flood's.
    Absent,
}

impl Threshold {
    /// The word `behaviour.sh` takes for it.
    const fn word(self) -> &'static str {
        match self {
            Self::Exceeded => "exceeded",
            Self::Absent => "absent",
        }
    }
}

/// [`behaviour`] asked `what` of `ruleset`, under a flood whose probe meets
/// `threshold`.
fn flooded_behaviour(image: &Rootfs, ruleset: &str, what: &str, threshold: Threshold) -> String {
    behaviour(image, ruleset, what, &[("THRESHOLD", threshold.word())])
}

/// Each probe the flood of `said` sent, in order, as it said once it was
/// calmed (`packets.py flood`): what the router's tracker did with its SYN
/// -- `tracked`, `untracked`, `tracked,untracked` where the kernel sent it
/// again, or `unseen` -- and its answer.
fn probes(said: &str) -> Vec<(&str, &str)> {
    said.lines()
        .filter_map(|line| line.strip_prefix("probe "))
        .map(|rest| {
            rest.split_once(' ')
                .and_then(|(_, rest)| rest.split_once(": "))
                .unwrap_or_else(|| panic!("a probe says what met its SYN and its answer:\n{said}"))
        })
        .collect()
}

/// The flood's probe (`packets.py flood`), as its answers are judged.
#[derive(Debug, Clone, Copy)]
enum Probe {
    /// A raw SYN from the world's address, sent once.
    Synack,
    /// A connection the kernel makes from a client that sends no
    /// timestamps, its SYN sent again while unanswered.
    Options,
    /// A connection the kernel makes to the router's address on `private`,
    /// its SYN sent again while unanswered.
    Connect,
}

impl Probe {
    /// Whether `answer` is the one below the threshold, where the tracker
    /// takes the SYN: the listener's SYN-ACK, with its window; every option
    /// the client offered agreed; for another network's address, no
    /// connection, as it is dropped as it arrives.
    fn below(self, answer: &str) -> bool {
        match self {
            Self::Synack => the_listener_s(answer),
            Self::Options => answer == "options: timestamps 0 sack 1 wscale 1",
            Self::Connect => answer == "connected: 0 of 1",
        }
    }

    /// What the flood says of a probe nothing answered within its 3 s.
    const fn unanswered(self) -> &'static str {
        match self {
            Self::Synack => "synack: none",
            Self::Options => "options: none, unanswered",
            Self::Connect => "connected: 0 of 1",
        }
    }

    /// Whether the kernel sends the probe's SYN again: a connection it
    /// makes, not a raw SYN.
    const fn sent_again(self) -> bool {
        !matches!(self, Self::Synack)
    }
}

/// The flood's answer in `said` over the port's threshold
/// ([`Threshold::Exceeded`]): that of its last probe, whose one SYN came over
/// the threshold and was kept from the tracker. Each probe before it is
/// judged by what met its SYN: one the tracker took found a token, and was
/// answered as below the threshold; one the router never took in was
/// answered by nothing; one the kernel sent again, its SYNs judged apart,
/// has no premise to be judged by -- and a raw SYN is never sent again.
fn over_the_threshold(said: &str, probe: Probe) -> &str {
    let probes = probes(said);
    let Some(((met, answer), earlier)) = probes.split_last() else {
        panic!("the flood sent no probe:\n{said}")
    };
    assert_eq!(
        *met, "untracked",
        "the last probe's SYN came over the threshold:\n{said}"
    );
    for (met, answer) in earlier {
        match *met {
            "tracked" => assert!(
                probe.below(answer),
                "{answer}, below the threshold:\n{said}"
            ),
            "unseen" => assert_eq!(
                *answer,
                probe.unanswered(),
                "a probe the router never took in is unanswered:\n{said}"
            ),
            "tracked,untracked" => assert!(
                probe.sent_again(),
                "{probe:?}: a probe sent once, its SYN judged twice:\n{said}"
            ),
            _ => panic!("{met}: a probe before the last one, over the threshold:\n{said}"),
        }
    }
    answer
}

/// Whether `answer` is the listener's own SYN-ACK: with its window, more
/// than the one byte the ruleset gives the proxy's answer before the
/// server's connection exists -- and more than the none of the proxy's
/// answer as the kernel sends it, where the ruleset did not write it.
fn the_listener_s(answer: &str) -> bool {
    answer
        .strip_prefix("synack: flags 0x12 window ")
        .and_then(|rest| rest.split(' ').next())
        .and_then(|window| window.parse::<u16>().ok())
        .is_some_and(|window| window > atomos_config::filtering::PROXIED_WINDOW)
}

/// The listener's SYN-ACK is told from the proxy's by its window alone:
/// above the byte the ruleset writes. The proxy's answer, written or left
/// at the kernel's none, is not the listener's, nor is what is no SYN-ACK.
#[test]
fn the_listener_s_answer_offers_more_than_the_proxy_s_byte() {
    assert!(the_listener_s("synack: flags 0x12 window 64240 scale 7"));
    assert!(the_listener_s("synack: flags 0x12 window 2 scale 0"));
    for answer in [
        "synack: flags 0x12 window 1 scale 7",
        "synack: flags 0x12 window 0 scale 7",
        "synack: none",
        "synack: flags 0x14 window 64240 scale 7",
        "synack: flags 0x12 window many scale 7",
    ] {
        assert!(!the_listener_s(answer), "{answer}");
    }
    // Below the threshold, the proxy's unwritten answer is no listener's.
    assert!(!Probe::Synack.below("synack: flags 0x12 window 0 scale 7"));
    assert!(Probe::Synack.below("synack: flags 0x12 window 64240 scale 7"));
}

/// A probe's line says what the tracker did with its SYN and its answer,
/// each probe in the order the flood sent it (the line's classes: tracked,
/// untracked, sent again, unseen).
#[test]
fn a_probe_s_line_says_what_the_tracker_did_with_its_syn_and_its_answer() {
    let said = "flooded synack: flags 0x12 window 1 scale 7\nprobe 1 tracked: synack: flags \
                0x12 window 64240 scale 7\nprobe 2 tracked,untracked: connected: 1 of 1\nprobe \
                3 unseen: synack: none\nprobe 4 untracked: synack: flags 0x12 window 1 scale 7\n";
    assert_eq!(
        probes(said),
        [
            ("tracked", "synack: flags 0x12 window 64240 scale 7"),
            ("tracked,untracked", "connected: 1 of 1"),
            ("unseen", "synack: none"),
            ("untracked", "synack: flags 0x12 window 1 scale 7")
        ]
    );
}

/// A line that begins as a probe's and does not say both is refused.
#[test]
#[should_panic(expected = "a probe says what met its SYN and its answer")]
fn a_probe_s_line_without_its_answer_is_refused() {
    probes("probe 1 tracked\n");
}

/// Over the threshold, the flood's answer is the last probe's, whose SYN
/// came over it; a probe before it whose SYN the tracker took is the
/// listener's, below the threshold.
#[test]
fn the_flood_s_answer_is_its_last_probe_s_whose_syn_came_over_the_threshold() {
    let said = "probe 1 tracked: synack: flags 0x12 window 64240 scale 7\nprobe 2 untracked: \
                synack: flags 0x12 window 1 scale 7\n";
    assert_eq!(
        over_the_threshold(said, Probe::Synack),
        "synack: flags 0x12 window 1 scale 7"
    );
}

/// A probe the router never took in went unanswered, and a connection the
/// kernel sent again, its SYNs judged apart, is not judged, whatever
/// answered it.
#[test]
fn a_probe_never_taken_in_is_unanswered_and_one_sent_again_is_not_judged() {
    let said = "probe 1 unseen: connected: 0 of 1\nprobe 2 tracked,untracked: connected: 1 of \
                1\nprobe 3 untracked: connected: 1 of 1\n";
    assert_eq!(
        over_the_threshold(said, Probe::Connect),
        "connected: 1 of 1"
    );
}

/// A probe the router never took in, yet answered, is refused: nothing
/// but the router answers it.
#[test]
#[should_panic(expected = "a probe the router never took in is unanswered")]
fn an_answered_probe_the_router_never_took_in_is_refused() {
    over_the_threshold(
        "probe 1 unseen: synack: flags 0x12 window 1 scale 7\nprobe 2 untracked: synack: flags \
         0x12 window 1 scale 7\n",
        Probe::Synack,
    );
}

/// A raw SYN is sent once: one whose SYN the tracker both took and did not
/// is refused.
#[test]
#[should_panic(expected = "a probe sent once, its SYN judged twice")]
fn a_raw_syn_judged_twice_is_refused() {
    over_the_threshold(
        "probe 1 tracked,untracked: synack: flags 0x12 window 1 scale 7\nprobe 2 untracked: \
         synack: flags 0x12 window 1 scale 7\n",
        Probe::Synack,
    );
}

/// A flood whose last probe's SYN the tracker took never came over the
/// threshold, and has no answer over it.
#[test]
#[should_panic(expected = "the last probe's SYN came over the threshold")]
fn a_flood_whose_last_probe_found_a_token_has_no_answer_over_the_threshold() {
    over_the_threshold(
        "probe 1 tracked: synack: flags 0x12 window 64240 scale 7\n",
        Probe::Synack,
    );
}

/// Nor one whose last probe was sent again: which of its SYNs was answered
/// is not known.
#[test]
#[should_panic(expected = "the last probe's SYN came over the threshold")]
fn a_flood_whose_last_probe_was_sent_again_has_no_answer_over_the_threshold() {
    over_the_threshold(
        "probe 1 tracked,untracked: connected: 1 of 1\n",
        Probe::Connect,
    );
}

/// A probe before the last one whose SYN the tracker took, answered by the
/// proxy, is refused: below the threshold the listener answers.
#[test]
#[should_panic(expected = "below the threshold")]
fn a_probe_below_the_threshold_answered_by_the_proxy_is_refused() {
    over_the_threshold(
        "probe 1 tracked: synack: flags 0x12 window 1 scale 7\nprobe 2 untracked: synack: \
         flags 0x12 window 1 scale 7\n",
        Probe::Synack,
    );
}

/// Below the threshold, the client without timestamps agrees every option
/// it offered; the proxy's answer is refused there.
#[test]
#[should_panic(expected = "below the threshold")]
fn a_connection_below_the_threshold_that_lost_its_options_is_refused() {
    over_the_threshold(
        "probe 1 tracked: options: timestamps 0 sack 0 wscale 0\nprobe 2 untracked: options: \
         timestamps 0 sack 0 wscale 0\n",
        Probe::Options,
    );
}

/// A probe over the threshold ends the probing: one before the last is
/// refused.
#[test]
#[should_panic(expected = "a probe before the last one, over the threshold")]
fn a_probe_over_the_threshold_before_the_last_is_refused() {
    over_the_threshold(
        "probe 1 untracked: synack: flags 0x12 window 1 scale 7\nprobe 2 untracked: synack: \
         flags 0x12 window 1 scale 7\n",
        Probe::Synack,
    );
}

/// The flood says how long it lasted and how many probes it sent.
#[test]
fn a_flood_says_how_long_it_lasted_and_how_many_probes_it_sent() {
    assert_eq!(
        flood_lasted(
            "probe 1 untracked: synack: none\nflood: 3001 SYNs in 0.100 s, its probe sent 2 times\n"
        ),
        (0.1, 2)
    );
}

/// How long the flood of `said` lasted, in seconds, and how many times it
/// sent its probe, as it said once it was calmed (`packets.py flood`).
fn flood_lasted(said: &str) -> (f64, u32) {
    said.lines()
        .find_map(|line| line.strip_prefix("flood: "))
        .and_then(|rest| {
            let (_, rest) = rest.split_once(" SYNs in ")?;
            let (seconds, rest) = rest.split_once(" s, its probe sent ")?;
            let probes = rest.strip_suffix(" times")?;
            Some((seconds.parse().ok()?, probes.parse().ok()?))
        })
        .unwrap_or_else(|| panic!("the flood says how long it lasted:\n{said}"))
}

/// The limit `name` of the ruleset `written`: the rate, a second, above
/// which it holds back what comes, and the burst its bucket holds -- the
/// one the limit names, or nftables' own where it names none.
fn limit(written: &str, name: &str) -> (u32, u32) {
    let unread = || -> ! { panic!("the ruleset limits {name}:\n{written}") };
    let Some((rate, rest)) = written
        .split_once(&format!("limit {name} {{\n\trate over "))
        .and_then(|(_, rest)| rest.lines().next())
        .and_then(|line| line.split_once("/second"))
    else {
        unread()
    };
    let burst = match rest.trim() {
        "" => Some(DEFAULT_BURST),
        named => named
            .strip_prefix("burst ")
            .and_then(|burst| burst.strip_suffix(" packets"))
            .and_then(|burst| burst.parse().ok()),
    };
    match (rate.parse(), burst) {
        (Ok(rate), Some(burst)) => (rate, burst),
        _ => unread(),
    }
}

/// A limit's burst is the one it names, and nftables' own, five packets,
/// where it names none; its rate is read the same either way (equivalence
/// classes of the limit's line; the oracle is nft's syntax, `limit name {
/// rate over N/second [burst B packets] }`).
#[test]
fn a_limit_s_burst_is_the_one_it_names_or_nftables_own() {
    let named = "limit handshakes.uplink.tcp8080 {\n\trate over 68/second burst 12 packets\n}\n";
    assert_eq!(limit(named, PUBLIC_PORT), (68, 12));
    let unnamed = "limit handshakes.uplink.tcp8080 {\n\trate over 68/second\n}\n";
    assert_eq!(limit(unnamed, PUBLIC_PORT), (68, DEFAULT_BURST));
    let written = rules(&public(PUBLIC));
    assert_eq!(limit(&written, PUBLIC_PORT).1, DEFAULT_BURST, "{written}");
}

/// Verifies: REQ-FIREWALL-87, REQ-FIREWALL-215. Technique: scenario, under
/// load -- a flood of forged SYNs over the port's threshold, and a client
/// connecting through it. Oracle: the kernel's own: the answers on the
/// wire, the tracker's count, the router's record of what met each SYN and
/// what reached the server on the loopback, and the SYN proxy's counters.
#[test]
#[ignore = "an oracle: needs the pinned nft, ip and python3, and nsenter and unshare, and the mechanism stage runs it"]
fn a_flood_of_forged_syns_fills_no_table_and_a_client_still_connects() {
    let image = public(PUBLIC);
    let written = rules(&image);
    let said = flooded_behaviour(&image, &written, "synproxy", Threshold::Exceeded);
    // Under no flood the listener answers itself, with its window, at the
    // scale the proxy announces in its stead.
    assert!(said.lines().next().is_some_and(the_listener_s), "{said}");
    assert!(said.contains(" scale 7\nflooded "), "{said}");
    // Under one, the proxy, for the SYN that came over the port's threshold:
    // the one byte of window the ruleset gives its answer, and the server's
    // own window scale. A probe whose SYN found a token was the listener's.
    assert!(
        said.contains("flooded synack: flags 0x12 window 1 scale 7"),
        "{said}"
    );
    assert_eq!(
        over_the_threshold(&said, Probe::Synack),
        "synack: flags 0x12 window 1 scale 7"
    );
    assert!(said.contains("connected: 10 of 10"), "{said}");
    // Every connection the proxy alone answered reached the server over the
    // loopback, and no answer to a cookie was refused: a client the proxy
    // answered and never handed on would probe its window for as long as it
    // lives (measurement 0354, section 5).
    assert_eq!(counter(&said, "cookie_invalid"), 0, "{said}");
    let proxied = proxied(&said);
    assert!(!proxied.is_empty(), "{said}");
    assert!(proxied.is_subset(&observed(&said, "handed")), "{said}");
    let tracked: u32 = said
        .lines()
        .find_map(|line| line.strip_prefix("tracked: "))
        .and_then(|count| count.trim().parse().ok())
        .unwrap_or_else(|| panic!("{said}"));
    // What passes below the threshold -- its rate for as long as the flood
    // lasted, as the flood timed itself, and the bucket's burst -- and the
    // client's own: its SYN before the flood, its ten connections and the
    // flood's probes. Timed, not assumed: a flood a loaded machine slows
    // lasts longer, and lets more through.
    let (seconds, probes_sent) = flood_lasted(&said);
    let (rate, burst) = limit(&written, PUBLIC_PORT);
    let bound = f64::from(rate) * seconds + f64::from(burst + 1 + 10 + probes_sent);
    assert!(
        f64::from(tracked) <= bound,
        "{tracked} entries for 30,000 forged SYNs in {seconds} s, at most {bound}:\n{said}"
    );

    // Without the proxy -- the port accepted as any other -- the server
    // answers itself, with its window, at the scale the proxy announces; and
    // every forged SYN is an entry. Its flood is calmed once its count is
    // out (`tracked`): the kernel's one hash of every namespace's entries
    // holds the runs beside it too.
    let plain = without(&written, "notrack").replace(
        "fib daddr . iif type local ct state { invalid, untracked } synproxy mss 1380 wscale 7 \
         timestamp sack-perm",
        "accept",
    );
    let plain = flooded_behaviour(&image, &plain, "tracked", Threshold::Absent);
    assert!(plain.lines().next().is_some_and(the_listener_s), "{plain}");
    assert!(!plain.contains(" window 1 "), "{plain}");
    assert!(plain.contains(" scale 7\nflooded "), "{plain}");
    let probed = probes(&plain);
    assert!(
        matches!(probed[..], [("tracked", answer)] if the_listener_s(answer)),
        "{plain}"
    );
    let tracked: u32 = plain
        .lines()
        .find_map(|line| line.strip_prefix("tracked: "))
        .and_then(|count| count.trim().parse().ok())
        .unwrap_or_else(|| panic!("{plain}"));
    assert!(tracked > 25_000, "{tracked}:\n{plain}");
}

/// The SYN proxy's counter `name`, as `packets.py counters` said it in
/// `said`.
fn counter(said: &str, name: &str) -> u64 {
    said.lines()
        .find_map(|line| line.strip_prefix("synproxy: "))
        .and_then(|counters| {
            let words: Vec<&str> = counters.split(' ').collect();
            words
                .chunks(2)
                .find(|pair| pair[0] == name)
                .and_then(|pair| pair.get(1)?.parse().ok())
        })
        .unwrap_or_else(|| panic!("no {name} in:\n{said}"))
}

/// The source ports of the flood's record's set `name`, as `packets.py
/// observed` said them in `said`.
fn observed(said: &str, name: &str) -> BTreeSet<u16> {
    let prefix = format!("observed {name}:");
    let ports = said
        .lines()
        .find_map(|line| line.strip_prefix(prefix.as_str()))
        .unwrap_or_else(|| panic!("no {name} in:\n{said}"));
    ports
        .split_whitespace()
        .map(|port| {
            port.parse()
                .unwrap_or_else(|_| panic!("{name} holds {port:?}, no port, in:\n{said}"))
        })
        .collect()
}

/// The first port the kernel picks for a connection of its own
/// (`ip_local_port_range`): the client's connections from it on, the
/// flood's probes below it (`packets.py flood`).
const KERNEL_S_PORTS: u16 = 32_768;

/// The client's connections whose every SYN the threshold kept from the
/// tracker -- those the SYN proxy alone answered -- by their source ports,
/// as the flood's record in `said` holds them.
fn proxied(said: &str) -> BTreeSet<u16> {
    let tracked = observed(said, "tracked");
    observed(said, "untracked")
        .into_iter()
        .filter(|port| *port >= KERNEL_S_PORTS && !tracked.contains(port))
        .collect()
}

/// Verifies: REQ-FIREWALL-215. Technique: equivalence classes of the
/// record's ports -- a probe's, a connection kept from the tracker, one
/// tracked, one sent twice and judged apart, an empty set. Oracle:
/// specification (`packets.py`'s `counters` and `observed` lines).
#[test]
fn the_fixture_s_counters_and_record_are_read_as_it_says_them() {
    let said = "connected: 10 of 10\nsynproxy: cookie_invalid 3 cookie_valid 9 cookie_retrans \
                0\nobserved untracked: 20001 40000 40001 40002\nobserved tracked: 40001 \
                40003\nobserved handed: \n";
    assert_eq!(counter(said, "cookie_invalid"), 3);
    assert_eq!(counter(said, "cookie_valid"), 9);
    assert_eq!(counter(said, "cookie_retrans"), 0);
    assert_eq!(observed(said, "handed"), BTreeSet::new());
    assert_eq!(proxied(said), BTreeSet::from([40_000, 40_002]));
}

/// Verifies: REQ-FIREWALL-215. Technique: error guessing -- a counter not
/// said. Oracle: specification (the reader refuses what the fixture did not
/// say).
#[test]
#[should_panic(expected = "no cookie_invalid in")]
fn a_counter_the_fixture_did_not_say_is_refused() {
    counter("connected: 10 of 10\n", "cookie_invalid");
}

/// Verifies: REQ-FIREWALL-215. Technique: error guessing -- a set the
/// fixture did not say. Oracle: specification (the reader refuses what
/// the fixture did not say, as such).
#[test]
#[should_panic(expected = "no handed in")]
fn a_record_the_fixture_did_not_say_is_refused() {
    observed("observed tracked: 40000\n", "handed");
}

/// Verifies: REQ-FIREWALL-215. Technique: error guessing -- a set said
/// with a word that is no port. Oracle: specification (the reader names
/// the word it cannot read as a port).
#[test]
#[should_panic(expected = "handed holds \"some\", no port")]
fn a_record_of_a_word_that_is_no_port_is_refused_naming_it() {
    observed("observed handed: 40000 some\n", "handed");
}

/// Verifies: REQ-FIREWALL-215. Technique: partition -- one proxied port,
/// two, and one port proxied on two ways out. Oracle: specification (the
/// kernel's SYN proxy answers a SYN with a SYN-ACK of no window,
/// `synproxy_send_client_synack`, which a listener never sends).
#[test]
fn the_syn_proxy_s_answer_is_kept_from_the_tracker_on_each_port_it_answers() {
    let two = PUBLIC.replace("speaks: [http/8080]", "speaks: [http/8080, https/8443]");
    let (project, both_ways) = two_ways_out();
    for (project, source, ports) in [
        (PROJECT, PUBLIC, &[8080][..]),
        (PROJECT, two.as_str(), &[8080, 8443][..]),
        (project.as_str(), both_ways.as_str(), &[8080][..]),
    ] {
        let written = rules(&image_of(project, source));
        let early_output = written
            .split_once("\tchain early_output {\n")
            .and_then(|(_, rest)| rest.split_once("\n\t}\n"))
            .map_or_else(
                || panic!("no early_output in:\n{written}"),
                |(chain, _)| chain,
            );
        assert!(
            early_output.contains("type filter hook output priority raw; policy accept;"),
            "{early_output}"
        );
        let answers: Vec<&str> = early_output
            .lines()
            .map(str::trim)
            .filter(|line| !line.starts_with('#') && line.contains("tcp sport"))
            .collect();
        let wanted: Vec<String> = ports
            .iter()
            .map(|port| {
                format!(
                    "meta nfproto ipv4 tcp sport {port} tcp flags & (fin|syn|rst|ack) == syn|ack \
                     tcp window 0 notrack tcp window set 1"
                )
            })
            .collect();
        assert_eq!(answers, wanted, "{written}");
    }
}

/// `written` with every SYN to the public port proxied, as under a flood:
/// the port's threshold ([`PUBLIC_PORT`]), which the ruleset writes once,
/// by its name's variable, taken away -- below it a SYN is tracked, over it
/// the proxy answers.
///
/// # Panics
///
/// Where `written` holds the threshold other than once: a ruleset that
/// writes it otherwise would leave every SYN below it tracked, and a test
/// of the proxy would ask nothing of it.
fn proxied_always(written: &str) -> String {
    let limited = format!(" limit name ${PUBLIC_PORT} notrack");
    assert_eq!(
        written.matches(&limited).count(),
        1,
        "the threshold {limited:?} once in:\n{written}"
    );
    written.replace(&limited, " notrack")
}

/// Verifies: REQ-FIREWALL-215. Technique: scenario, and fault injection --
/// the cause put back. Oracle: the kernel's own: the connections a client
/// makes through the ruleset, and the SYN proxy's counters.
///
/// A client whose server closes first keeps no `TIME_WAIT`, and may connect
/// from the same port again while the tracker still remembers its first
/// connection, closed. Every SYN proxied, as under a flood: both are handed
/// on. With the proxy's answer tracked, as the kernel leaves it, the second
/// answer meets the first's entry, which shifts its sequence number and
/// timestamp by the first connection's offsets: the cookie the client
/// answers is no longer the proxy's, and the client, connected, is never
/// handed on (measurement 0354, section 5).
#[test]
#[ignore = "an oracle: needs nftables, ip, nsenter, unshare and python3, and the mechanism stage runs it"]
fn a_client_that_connects_again_from_its_port_is_handed_on_both_times() {
    let image = public(PUBLIC);
    let always = proxied_always(&rules(&image));
    let said = behaviour(&image, &always, "again", &[]);
    assert!(
        said.contains("again: first greeted, second greeted"),
        "{said}"
    );
    assert_eq!(counter(&said, "cookie_valid"), 2, "{said}");
    assert_eq!(counter(&said, "cookie_invalid"), 0, "{said}");

    let tracked = without(&always, "tcp window 0");
    assert_ne!(tracked, always);
    // The second client takes the shifted answer and is connected, and no
    // SYN goes to the server for it; whether its ACK reaches the cookie
    // check, and is counted refused, varies with the earlier entry's state
    // (measurement 0354, section 5).
    let broken = behaviour(&image, &tracked, "again", &[]);
    assert!(
        broken.contains("again: first greeted, second connected, not greeted"),
        "{broken}"
    );
    assert_eq!(counter(&broken, "cookie_valid"), 1, "{broken}");
}

/// How long a client that speaks first is given for the server's answer
/// once one packet of its handshake is lost: its retransmission timer --
/// or, at a window of none, its probe timer -- fires first after Linux's
/// least retransmission timeout, 200 ms, and the round trip's variance,
/// microseconds between two namespaces, and backed off four times more
/// within 6.2 s, each a try the proxy checks: a client handed on is
/// answered long before, one never handed on never is.
const PROBED: &str = "10";

/// What [`behaviour`] says of a client that speaks first as `kind` says
/// (`packets.py lost`), every SYN to the public port proxied as under a
/// flood, the packet `lost` lost once: the client's line, how many packets
/// the loss took, and the SYN proxy's counters.
fn lost_once(image: &Rootfs, ruleset: &str, lost: &str, kind: &str) -> String {
    behaviour(
        image,
        ruleset,
        "lost",
        &[("LOST", lost), ("KIND", kind), ("DEADLINE", PROBED)],
    )
}

/// The time the client of `said` waited for the server's answer, in
/// seconds, as `packets.py lost` said it; `None` where it had none.
fn answered_in(said: &str) -> Option<f64> {
    said.lines()
        .find_map(|line| line.strip_prefix("lost: answered in "))
        .and_then(|rest| rest.strip_suffix(" s"))
        .and_then(|seconds| seconds.parse().ok())
}

/// How many packets the planted loss of `said` took, as `behaviour.sh
/// lost` said it.
fn dropped(said: &str) -> u32 {
    said.lines()
        .find_map(|line| line.strip_prefix("lost: dropped "))
        .and_then(|count| count.trim().parse().ok())
        .unwrap_or_else(|| panic!("the loss says what it took:\n{said}"))
}

/// Verifies: REQ-FIREWALL-215. Technique: equivalence classes of the
/// client's line -- answered, unanswered -- and a loss counted. Oracle:
/// specification (`packets.py lost`'s and `behaviour.sh lost`'s lines).
#[test]
fn a_lost_packet_s_lines_are_read_as_the_fixture_says_them() {
    let said = "lost: answered in 0.214 s\nlost: dropped 1\n";
    assert_eq!(answered_in(said), Some(0.214));
    assert_eq!(dropped(said), 1);
    assert_eq!(answered_in("lost: unanswered in 10 s\n"), None);
}

/// Verifies: REQ-FIREWALL-215. Technique: error guessing -- a loss not
/// counted. Oracle: specification (the reader refuses what the fixture did
/// not say).
#[test]
#[should_panic(expected = "the loss says what it took")]
fn a_loss_the_fixture_did_not_count_is_refused() {
    dropped("lost: answered in 0.214 s\n");
}

/// Verifies: REQ-FIREWALL-215. Technique: fault injection -- one packet of
/// the handshake lost once, the client's ACK or the SYN the proxy sends the
/// server -- for a client that writes its request at once and one that
/// writes its first byte alone; and the cause put back, the proxy's answer
/// without its window. Oracle: the kernel's own: the server's answer the
/// client reads, the loss's own count and the SYN proxy's counters.
///
/// Every SYN proxied, as under a flood. With the window of one byte the
/// ruleset gives the proxy's answer, the client has room to send it --
/// its probe, or its first byte -- at the cookie's own sequence number: the
/// proxy checks it, hands the client on and no cookie is refused. Without,
/// the client probes a window of none one below it, each probe refused, and
/// never hears the server (measurement 0354, section 5) -- as the client's
/// MSS is 1460, the namespaces' wire's: below it, a probe one below decodes
/// the next larger MSS and passes after a lost server SYN (section 6).
#[test]
#[ignore = "an oracle: needs nftables, ip, nsenter, unshare and python3, and the mechanism stage runs it"]
fn a_client_that_speaks_first_is_handed_on_when_a_packet_of_its_handshake_is_lost() {
    let image = public(PUBLIC);
    let always = proxied_always(&rules(&image));
    let windowless = always.replace(" tcp window set 1", "");
    assert_ne!(windowless, always);
    for lost in ["ack", "server"] {
        for kind in ["speaks", "first"] {
            let said = lost_once(&image, &always, lost, kind);
            assert_eq!(dropped(&said), 1, "{lost}, {kind}:\n{said}");
            assert!(
                answered_in(&said).is_some(),
                "{lost}, {kind}: handed on:\n{said}"
            );
            assert_eq!(
                counter(&said, "cookie_invalid"),
                0,
                "{lost}, {kind}:\n{said}"
            );
            assert!(
                counter(&said, "cookie_valid") >= 1,
                "{lost}, {kind}:\n{said}"
            );

            let broken = lost_once(&image, &windowless, lost, kind);
            assert_eq!(dropped(&broken), 1, "{lost}, {kind}:\n{broken}");
            assert!(
                broken.contains(&format!("lost: unanswered in {PROBED} s")),
                "{lost}, {kind}: never handed on without the window:\n{broken}"
            );
            assert!(
                counter(&broken, "cookie_invalid") > 0,
                "{lost}, {kind}: its probes refused:\n{broken}"
            );
        }
    }
}

#[test]
#[ignore = "an oracle: needs the pinned nft, ip and python3, and nsenter and unshare, and the mechanism stage runs it"]
fn a_flood_opens_no_way_to_an_address_of_another_network() {
    // The SYN proxy answers for the addresses of the network a SYN came in
    // on alone: under a flood to the public port, a client of the world
    // asking for the router's address on `private` is tracked, and dropped
    // as it arrives, as it is under no flood: the port's threshold, which
    // judges the router's addresses on `uplink` alone, never stands in its
    // way.
    let image = public(PUBLIC);
    let written = rules(&image);
    let said = flooded_behaviour(&image, &written, "elsewhere", Threshold::Absent);
    assert!(said.contains("elsewhere connected: 0 of 1"), "{said}");
    assert_eq!(probes(&said), [("tracked", "connected: 0 of 1")], "{said}");
    // Without the restriction, the flood carries it past the arrival check
    // once its SYN comes over the threshold: the proxy answers it, and hands
    // it on over the loopback. One that found a token was tracked, and
    // dropped.
    let open = written.replace(" fib daddr . iif type local", "");
    let opened = flooded_behaviour(&image, &open, "elsewhere", Threshold::Exceeded);
    assert!(opened.contains("elsewhere connected: 1 of 1"), "{opened}");
    assert_eq!(
        over_the_threshold(&opened, Probe::Connect),
        "connected: 1 of 1"
    );
}

#[test]
#[ignore = "an oracle: needs the pinned nft, ip and python3, and nsenter and unshare, and the mechanism stage runs it"]
fn only_a_translated_connection_is_forgotten_idle_in_hours() {
    // The client's connection to the world, translated on its way out,
    // keeps the translation's timeout of 7440 s; the world's to the router,
    // translated by nothing, the kernel's five days -- as every routed one.
    let image = public(PUBLIC);
    let written = rules(&image);
    // Each counts the packets of its established connection the tracker
    // keeps for hours, and those it keeps for days.
    let said = behaviour(&image, &written, "timeouts", &[]);
    assert!(said.contains("translated: hours 2 days 0\n"), "{said}");
    assert!(said.contains("to the machine: hours 0 days 2\n"), "{said}");
    // Without the rules that set it, the translated one is kept as long.
    let unset = behaviour(
        &image,
        &without(&written, "ct timeout set"),
        "timeouts",
        &[],
    );
    assert!(unset.contains("translated: hours 0 days 2\n"), "{unset}");
}

#[test]
#[ignore = "an oracle: needs the pinned nft, ip and python3, and nsenter and unshare, and the mechanism stage runs it"]
fn the_router_is_asked_under_the_image_s_settings_and_the_world_under_the_kernel_s() {
    // Whatever the host's own: a namespace copies its per-interface
    // settings, and a strict reverse-path filter (stage 3 at 758cedc9) or
    // an ARP filter (at c4329a0a) of the host's decided what the oracles
    // were to see the image decide.
    let image = public(PUBLIC);
    let said = behaviour(&image, &rules(&image), "settings", &[]);
    for (setting, router) in [
        ("rp_filter", 0),
        ("arp_filter", 1),
        ("arp_ignore", 0),
        ("arp_announce", 0),
        ("src_valid_mark", 0),
        ("accept_local", 0),
    ] {
        assert!(
            said.contains(&format!("router {setting}: {router}\n")),
            "{said}"
        );
        assert!(said.contains(&format!("world {setting}: 0\n")), "{said}");
    }
    // The image's own, not the kernel's: what `hardening` writes is what
    // the router is asked under.
    assert!(
        text(&image, "/etc/sysctl.d/90-atomos.conf")
            .contains("net.ipv4.conf.default.arp_filter = 1\n")
    );
}

/// [`PUBLIC`] with a second way out, `second`, after `uplink`, the page
/// reached from both.
fn two_ways_out() -> (String, String) {
    (
        format!("{PROJECT}  - name: second\n    internet: exposed\n"),
        PUBLIC
            .replace(
                "    gateway: 5.1.0.1\n",
                "    gateway: 5.1.0.1\n    priority: 1\n  - network: second\n    address: \
                 5.2.0.20/24\n    gateway: 5.2.0.1\n    priority: 2\n",
            )
            .replace(
                "      to: uplink\n",
                "      to: uplink\n    - from: private\n      to: second\n",
            )
            .replace(
                "reachable_from: [uplink]",
                "reachable_from: [uplink, second]",
            ),
    )
}

#[test]
#[ignore = "an oracle: needs the pinned nft, ip and python3, and nsenter and unshare, and the mechanism stage runs it"]
fn a_connection_from_afar_by_the_second_way_out_is_answered_while_the_first_is_up() {
    let (project, machine) = two_ways_out();
    let image = image_of(&project, &machine);
    let written = rules(&image);
    let said = behaviour(&image, &written, "ways", &[]);
    assert!(said.contains("first from 5.1.0.1: connected"), "{said}");
    assert!(said.contains("second from 5.3.0.9: connected"), "{said}");
    assert!(
        said.contains("first afar from 5.1.255.66: connected"),
        "{said}"
    );
    // Unmarked as it arrives, the reverse-path check asks the first way
    // out's table, which leads elsewhere for the second: dropped -- and
    // the first's own, which leads back by it: answered.
    let unmarked = behaviour(
        &image,
        &without(&written, "meta mark set iifname"),
        "ways",
        &[],
    );
    assert!(
        unmarked.contains("second from 5.3.0.9: refused"),
        "{unmarked}"
    );
    assert!(
        unmarked.contains("first afar from 5.1.255.66: connected"),
        "{unmarked}"
    );
    // Unmarked as it leaves, the answer goes out by the first, where the
    // sender never sees it.
    let astray = behaviour(&image, &without(&written, "ip saddr @own."), "ways", &[]);
    assert!(astray.contains("second from 5.3.0.9: refused"), "{astray}");
    // What arrives by the first marked as the second's -- the breaker of
    // `networks:way_back/<the first>`, a rule after the marking -- is
    // asked of the second's table, which leads elsewhere: dropped. The mark
    // taken off instead leaves the first's check to the tables asked of
    // what bears none, which lead back by the first, and breaks only the
    // second (above).
    let marking = written
        .lines()
        .find(|line| line.contains("meta mark set iifname"))
        .expect("the rule that marks what arrives by each way out");
    let second = atomos_config::schema::networks::ROUTE_TABLES + 2;
    let misled = behaviour(
        &image,
        &written.replace(
            marking,
            &format!("{marking}\n\t\tiifname \"uplink\" meta mark set {second}"),
        ),
        "ways",
        &[],
    );
    assert!(
        misled.contains("first afar from 5.1.255.66: refused"),
        "{misled}"
    );
    assert!(
        misled.contains("second from 5.3.0.9: connected"),
        "{misled}"
    );
}

#[test]
#[ignore = "an oracle: needs the pinned nft, ip and python3, and nsenter and unshare, and the mechanism stage runs it"]
fn a_client_without_timestamps_keeps_its_window_scale_until_a_flood_comes() {
    let image = public(PUBLIC);
    let written = rules(&image);
    let said = flooded_behaviour(&image, &written, "timestamps", Threshold::Exceeded);
    // Under no flood the handshake is the listener's, and agrees every
    // option the client offered -- window scaling and SACK -- though it
    // sends no timestamp.
    assert!(
        said.contains("calm options: timestamps 0 sack 1 wscale 1"),
        "{said}"
    );
    // Under one the SYN proxy answers the SYN that came over the port's
    // threshold, whose cookie keeps no option without a timestamp to carry it:
    // the cost the manual names. One that found a token was the listener's,
    // which agreed them all.
    assert!(
        said.contains("flooded options: timestamps 0 sack 0 wscale 0"),
        "{said}"
    );
    assert_eq!(
        over_the_threshold(&said, Probe::Options),
        "options: timestamps 0 sack 0 wscale 0"
    );
    // Proxied always, as the review found it, the client loses them even
    // under no flood.
    let always = flooded_behaviour(
        &image,
        &proxied_always(&written),
        "timestamps",
        Threshold::Absent,
    );
    assert!(
        always.contains("calm options: timestamps 0 sack 0 wscale 0"),
        "{always}"
    );
    // Its every SYN kept from the tracker, the flood's probe's too.
    assert!(
        matches!(probes(&always)[..], [("untracked", _)]),
        "{always}"
    );
}

#[test]
#[ignore = "an oracle: needs the pinned nft, ip and python3, and nsenter and unshare, and the mechanism stage runs it"]
fn a_forged_source_is_dropped_before_this_machine_answers_it() {
    let image = public(PUBLIC);
    let written = rules(&image);
    // The client on private asks the resolver as the world's address: the
    // answer would go out to the world.
    let said = behaviour(&image, &written, "spoofed", &[]);
    assert!(said.contains("answer heard: none"), "{said}");
    assert!(!said.contains("heard: 8 bytes"), "{said}");
    let broken = behaviour(
        &image,
        &without(&written, "fib saddr . mark . iif oif missing"),
        "spoofed",
        &[],
    );
    assert!(broken.contains("answer heard: b'answer'"), "{broken}");
}

/// Verifies: REQ-FIREWALL-232, REQ-FIREWALL-176, REQ-FIREWALL-177,
/// REQ-FIREWALL-74, REQ-OBSERVE-240. Technique: scenario, a client of a
/// served network sending to every kind of address and port the egress
/// rules tell apart -- each family of the denylist by a port of its own,
/// over TCP and UDP -- each against a breaker: the ruleset without the
/// rule, or with the drop before the rule that says it, where the answer
/// turns. Oracle: specification (RFC 6890's Forwardable column, the
/// documentation's blocks forwarded as a departure; RFC 1035 4.2 and RFC
/// 7858's ports; Q-561's denylist, each drop said and counted), asked of
/// nftables and the kernel.
#[test]
#[ignore = "an oracle: needs the pinned nft, ip and python3, and nsenter and unshare, and the mechanism stage runs it"]
fn what_no_router_forwards_a_bypassed_resolver_and_the_denylist_stay_in() {
    let image = public(PUBLIC);
    let written = logs_counted(&rules(&image));
    let said = behaviour(&image, &written, "egress", &[]);
    for line in [
        // The documentation's addresses and a private one cross; what no
        // router forwards does not, and is counted.
        "to 198.51.100.7 connected: 1 of 1",
        "to 10.9.9.9 connected: 1 of 1",
        "to 169.254.1.1 connected: 0 of 1",
        "to 192.0.0.8 connected: 0 of 1",
        "to 240.0.0.1 connected: 0 of 1",
        // The internet on its own port; not by mail between servers, the
        // legacy LAN's SMB, nor DNS over TLS.
        "port 443 connected: 1 of 1",
        "port 25 connected: 0 of 1",
        "port 445 connected: 0 of 1",
        "port 853 connected: 0 of 1",
        // Questions to the world's resolver and to 240.0.0.53, where
        // nothing answers, each answered by the router's, and their client
        // counted.
        "redirected 192.168.10.7: 2",
    ] {
        assert!(said.contains(line), "{line}\n{said}");
    }
    assert_eq!(heard(&said, "192.168.10.1:53"), 2, "{said}");
    // Neither the world's resolver nor NetBIOS's name service hears it.
    for at in ["0.0.0.0:53", "0.0.0.0:137"] {
        assert_eq!(heard(&said, at), 0, "{at}\n{said}");
    }
    for counter in ["dropped.unforwarded", "egress.denied.private"] {
        assert!(packets_counted(&said, counter) > 0, "{counter}\n{said}");
    }
    // Each protocol's drop said by its own rule, in the chain's order: the
    // SYNs to 25 and 445 over TCP, and NetBIOS's question over UDP.
    let denied = each_logged(&said, "atomos-egress-denied private");
    assert_eq!(denied.len(), 2, "{said}");
    assert!(denied.iter().all(|&packets| packets > 0), "{said}");
    let broken = behaviour(&image, &without(&written, "@unforwarded"), "egress", &[]);
    // 240.0.0.1's answer the early chain drops as a martian's source
    // whatever this rule does: the two others cross.
    for line in [
        "to 169.254.1.1 connected: 1 of 1",
        "to 192.0.0.8 connected: 1 of 1",
    ] {
        assert!(broken.contains(line), "{line}\n{broken}");
    }
    let broken = behaviour(
        &image,
        &without(&written, "dport 53 redirect"),
        "egress",
        &[],
    );
    // The question to the world's resolver crosses; 240.0.0.53's, no
    // longer redirected, is dropped as no router forwards it -- the world,
    // which holds that address too, hears one question, and the router's
    // resolver neither.
    assert_eq!(heard(&broken, "0.0.0.0:53"), 1, "{broken}");
    assert_eq!(heard(&broken, "192.168.10.1:53"), 0, "{broken}");
    // And without that drop too, the world hears both: the one above was
    // the drop's.
    let broken = behaviour(
        &image,
        &without(&without(&written, "dport 53 redirect"), "@unforwarded"),
        "egress",
        &[],
    );
    assert_eq!(heard(&broken, "0.0.0.0:53"), 2, "{broken}");
    let broken = behaviour(
        &image,
        &without(&written, "tcp dport { 23, 25,"),
        "egress",
        &[],
    );
    for line in ["port 25 connected: 1 of 1", "port 445 connected: 1 of 1"] {
        assert!(broken.contains(line), "{line}\n{broken}");
    }
    let broken = behaviour(
        &image,
        &without(&written, "udp dport { 23, 25,"),
        "egress",
        &[],
    );
    assert!(broken.contains("heard: 8 bytes at 0.0.0.0:137"), "{broken}");
    // The drop before the rule that says it: counted, and said never.
    let broken = behaviour(
        &image,
        &dropped_before_said(&written, "atomos-egress-denied"),
        "egress",
        &[],
    );
    assert!(
        packets_counted(&broken, "egress.denied.private") > 0,
        "{broken}"
    );
    assert_eq!(
        each_logged(&broken, "atomos-egress-denied private"),
        [0, 0],
        "{broken}"
    );
    let broken = behaviour(&image, &without(&written, "th dport 853"), "egress", &[]);
    assert!(broken.contains("port 853 connected: 1 of 1"), "{broken}");
}

/// Verifies: REQ-FIREWALL-73, REQ-FIREWALL-74, REQ-OBSERVE-240. Technique:
/// scenario, a served network without a route to the internet sending to
/// it, against two breakers: the drop before the rule that says it, and a
/// rule before both that drops what they would see. Oracle: specification
/// (Q-561: an egress attempt from a network without an internet route is a
/// containment signal, said and counted for its network), asked of
/// nftables and the kernel.
#[test]
#[ignore = "an oracle: needs the pinned nft, ip and python3, and nsenter and unshare, and the mechanism stage runs it"]
fn an_egress_attempt_from_a_network_without_a_route_out_is_counted() {
    let image = public(&PUBLIC.replace(
        "firewall:\n  routes:\n    - from: private\n      to: uplink\n",
        "",
    ));
    let written = logs_counted(&rules(&image));
    let said = behaviour(&image, &written, "egress", &[]);
    assert!(said.contains("port 443 connected: 0 of 1"), "{said}");
    assert!(
        packets_counted(&said, "egress.unrouted.private") > 0,
        "{said}"
    );
    let unrouted = each_logged(&said, "atomos-egress-unrouted private");
    assert!(
        !unrouted.is_empty() && unrouted.iter().all(|&packets| packets > 0),
        "{said}"
    );
    let broken = behaviour(
        &image,
        &dropped_before_said(&written, "atomos-egress-unrouted"),
        "egress",
        &[],
    );
    assert!(
        packets_counted(&broken, "egress.unrouted.private") > 0,
        "{broken}"
    );
    assert!(
        each_logged(&broken, "atomos-egress-unrouted private")
            .iter()
            .all(|&packets| packets == 0),
        "{broken}"
    );
    // A rule before both that drops what they would see: the counter is
    // there, and counts nothing.
    let broken = behaviour(
        &image,
        &dropped_unsaid_before(&written, "atomos-egress-unrouted"),
        "egress",
        &[],
    );
    assert!(broken.contains("port 443 connected: 0 of 1"), "{broken}");
    assert!(
        broken.contains("counted egress.unrouted.private: 0"),
        "{broken}"
    );
}

/// Verifies: REQ-FIREWALL-73. Technique: scenario, a route to the
/// internet that names its ports, a port of the denylist among them,
/// against a breaker: the route's acceptance of it taken out. Oracle:
/// specification (Q-561: an exception is a route -- a route that names its
/// ports carries them, and nothing else), asked of nftables and the kernel.
#[test]
#[ignore = "an oracle: needs the pinned nft, ip and python3, and nsenter and unshare, and the mechanism stage runs it"]
fn a_route_that_names_a_port_of_the_denylist_carries_it() {
    let image = public(&PUBLIC.replace(
        "      to: uplink\n",
        "      to: uplink\n      ports: [tcp/25, tcp/443]\n",
    ));
    let written = rules(&image);
    let said = behaviour(&image, &written, "egress", &[]);
    for line in [
        "port 25 connected: 1 of 1",
        "port 443 connected: 1 of 1",
        "port 445 connected: 0 of 1",
        "port 853 connected: 0 of 1",
    ] {
        assert!(said.contains(line), "{line}\n{said}");
    }
    let carrying: Vec<&str> = written
        .lines()
        .filter(|line| line.contains("oifname") && line.contains(" 25") && line.contains("accept"))
        .collect();
    assert_eq!(carrying.len(), 1, "{written}");
    let broken = behaviour(&image, &without(&written, carrying[0]), "egress", &[]);
    assert!(broken.contains("port 25 connected: 0 of 1"), "{broken}");
}

/// `written` with a counter beside each rule's log statement, so that the
/// fixture can say how often each said what it dropped: the kernel keeps
/// the log lines of a namespace other than its first to itself.
fn logs_counted(written: &str) -> String {
    written.replace(" packets log prefix", " packets counter log prefix")
}

/// How often the fixture said each rule that says `prefix` logged, in the
/// chain's order: each such rule's `logged <prefix>: <packets>`.
fn each_logged(said: &str, prefix: &str) -> Vec<u64> {
    said.lines()
        .filter_map(|line| line.strip_prefix(&format!("logged {prefix}: ")))
        .map(|packets| packets.trim().parse::<u64>().expect("a count"))
        .collect()
}

/// How many datagrams the fixture's listener at `at` said it heard.
fn heard(said: &str, at: &str) -> usize {
    let line = format!("heard: 8 bytes at {at}");
    said.lines().filter(|said| *said == line).count()
}

/// `written` with each rule that says `prefix` moved after the rule that
/// follows it, the drop it says: dropped first, said never.
fn dropped_before_said(written: &str, prefix: &str) -> String {
    let mut lines: Vec<&str> = written.lines().collect();
    let saying: Vec<usize> = lines
        .iter()
        .enumerate()
        .filter(|(_, line)| line.contains(&format!("log prefix \"{prefix}")))
        .map(|(at, _)| at)
        .collect();
    assert!(!saying.is_empty(), "no rule says {prefix}");
    for at in saying {
        lines.swap(at, at + 1);
    }
    lines.into_iter().flat_map(|line| [line, "\n"]).collect()
}

/// `written` with a rule before the first that says `prefix` dropping what
/// it matches, counted by nothing and said by nothing.
fn dropped_unsaid_before(written: &str, prefix: &str) -> String {
    let mut out = String::new();
    let mut put = false;
    for line in written.lines() {
        if !put && line.contains(&format!("log prefix \"{prefix}")) {
            let (matched, _) = line.split_once(" limit rate").expect("a limited rule");
            out.push_str(matched);
            out.push_str(" drop\n");
            put = true;
        }
        out.push_str(line);
        out.push('\n');
    }
    assert!(put, "no rule says {prefix}");
    out
}

/// What the fixture said `name` counted: `counted <name>: <packets>`, none
/// where it said nothing of it.
fn packets_counted(said: &str, name: &str) -> u64 {
    said.lines()
        .find_map(|line| line.strip_prefix(&format!("counted {name}: ")))
        .map_or(0, |packets| packets.trim().parse().expect("a count"))
}

#[test]
#[ignore = "an oracle: needs the pinned nft, ip and python3, and nsenter and unshare, and the mechanism stage runs it"]
fn a_bogon_is_refused_where_this_machine_is_reached_at_a_public_address() {
    let image = public(PUBLIC);
    let written = rules(&image);
    let said = behaviour(&image, &written, "bogon", &[]);
    assert!(said.contains("from 10.66.0.1: refused"), "{said}");
    assert!(said.contains("from 5.1.0.1: connected"), "{said}");
    let broken = behaviour(&image, &without(&written, "@bogons"), "bogon", &[]);
    assert!(broken.contains("from 10.66.0.1: connected"), "{broken}");
    // Where its own address there is one the internet does not route, the
    // network in front of it is a private realm, whose addresses are its
    // neighbours'.
    let realm = behaviour(
        &image,
        &written,
        "bogon",
        &[("ADDRESS", "198.51.100.20"), ("GATEWAY", "198.51.100.1")],
    );
    assert!(realm.contains("from 10.66.0.1: connected"), "{realm}");
}

#[test]
#[ignore = "an oracle: needs the pinned nft, ip and python3, and nsenter and unshare, and the mechanism stage runs it"]
fn a_fragment_nothing_needs_is_dropped_and_one_passing_through_is_not() {
    let image = public(PUBLIC);
    let written = rules(&image);
    let said = behaviour(&image, &written, "fragments", &[]);
    assert!(
        !said.contains("heard: 3000 bytes at 192.168.10.1:53"),
        "{said}"
    );
    assert!(said.contains("heard: 3000 bytes at 5.1.0.1"), "{said}");
    assert!(said.contains("flags: counter packets 1 "), "{said}");
    let broken = behaviour(&image, &without(&written, "frag-off"), "fragments", &[]);
    assert!(
        broken.contains("heard: 3000 bytes at 192.168.10.1:53"),
        "{broken}"
    );
}

#[test]
#[ignore = "an oracle: needs the pinned nft, ip and python3, and nsenter and unshare, and the mechanism stage runs it"]
fn a_client_without_an_address_still_asks_for_one() {
    let image = public(PUBLIC);
    let written = rules(&image);
    let said = behaviour(&image, &written, "unspecified", &[]);
    assert!(said.contains("heard: 8 bytes at 0.0.0.0:67"), "{said}");
    // Where the unspecified source is a martian whatever it is sent to.
    let broken = behaviour(
        &image,
        &written.replace(" ip daddr != { 224.0.0.0/24, 255.255.255.255 }", ""),
        "unspecified",
        &[],
    );
    assert!(!broken.contains("heard: 8 bytes"), "{broken}");
}

#[test]
#[ignore = "an oracle: needs unshare, and the mechanism stage runs it"]
fn a_namespace_s_holder_that_makes_none_is_ended_when_it_is_given_up() {
    // `namespaced`, which every oracle script makes its namespaces with,
    // gives a holder 30 s to make a network namespace of its own, or the
    // seconds the script says. One that made none -- here a `sleep` that
    // unshares nothing -- is ended then, and the script told why: never
    // left holding the script's output open for as long as it holds, where
    // the caller, given no name for it, could not end it. Given one second,
    // the test's run is no wait of 30 s against a bound of as many.
    let ran = atomos_testkit::run::command("timeout")
        .args(["90", "unshare", "--map-root-user", "--net", "sh", "-c"])
        .arg(format!(
            "{}\nnamespaced_within=1\nnamespaced idle sleep 60 || {{ wait $namespaced_pid; echo \"ended \
             $?\"; }}",
            common::oracle::NAMESPACED
        ))
        .output()
        .expect("timeout and unshare are installed");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr)
    );
    assert!(
        said.contains("idle: no network namespace of its own within 1 s\n"),
        "{said}"
    );
    // Ended by the signal `kill` sends, 128 + SIGTERM.
    assert!(said.contains("ended 143\n"), "{said}");
}
