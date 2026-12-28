// SPDX-License-Identifier: Apache-2.0

//! The address the wire's card was handed, defended beside it against the
//! probes of the prober's own clients of DHCP (RFC 5227): a module of its
//! own beside `dhcp`, whose clients it stands beside, so that neither file
//! is longer than the rule's bound (C-LENGTH-1).

use std::net::Ipv4Addr;

use super::dhcp::{Runner, taken_away};

/// The card that defends, in the namespace beside the wire's named by it
/// ([`defended_beside`]), the address the wire's card holds.
const DEFENDER: &str = "defender";

/// The address `own` the wire's card in `namespace` holds, defended against
/// a probe of it (RFC 5227, 2.1.1, 2.4) from a client of the prober's beside
/// the wire ([`client`](super::dhcp::client)) as a host of its own defends
/// it. A client is a `macvlan` card of the wire's, and the kernel hands a
/// `macvlan` card's
/// frames to the other cards of the wire and out through it, never to the
/// wire's own stack: the wire's card never hears its clients' probes, and
/// a router that lost its leases hands a client the very address the card
/// holds, unprobed (line H's project test, 2026-12-23; `Exchange::Taken`).
/// So a card of its own beside them, [`DEFENDER`], in a namespace named by
/// the wire's and it, holds the address too: alone, as a `/32`, with no
/// subnet route, no IPv6 and nothing listening, its kernel answering a
/// request for it from no address -- a probe -- and, by `arp_ignore` 2,
/// never one from any other address, which no subnet of a `/32` holds: the
/// router asking for the address is answered by the wire's card alone, as
/// before. And nothing it says leaves the machine: every frame whose source
/// is its hardware address is dropped as the wire sends it (`tc`'s
/// `clsact` and `flower`, the only filter on the wire), from before the
/// card comes up, while its answers to the prober's own cards go from card
/// to card and never through the wire. A probe from outside -- a router
/// that probes an address before it offers it -- is answered by the wire's
/// card alone, with its own hardware address: the defender's answer, a
/// second one with another, would move the router's entry for the address
/// to the defender once that entry is older than the kernel's lock time (a
/// second), and the wire's connections would go unanswered as they did
/// (measured 2026-12-23: moved 5 of 5 times unfiltered, 0 of 5 filtered).
/// Whatever a run before left of it is taken away first, its card before
/// its namespace and both before the filter
/// ([`taken_away`](super::dhcp::taken_away)).
pub(super) fn defended_beside(
    namespace: &str,
    own: Ipv4Addr,
    runner: Runner<'_>,
) -> Result<(), String> {
    let beside = format!("{namespace}-{DEFENDER}");
    taken_away(namespace, &beside, (DEFENDER, DEFENDER), runner);
    let _ = runner(&[
        "tc", "-n", namespace, "qdisc", "del", "dev", "wire", "clsact",
    ]);
    let made: [&[&str]; 2] = [
        &["ip", "netns", "add", &beside],
        &[
            "ip", "-n", namespace, "link", "add", "link", "wire", "name", DEFENDER, "type",
            "macvlan", "mode", "bridge",
        ],
    ];
    for step in made {
        runner(step)?;
    }
    let shown = runner(&["ip", "-n", namespace, "-o", "link", "show", DEFENDER])?;
    let hardware = shown
        .split_whitespace()
        .skip_while(|word| *word != "link/ether")
        .nth(1)
        .ok_or_else(|| format!("{DEFENDER} in {namespace} has no hardware address: {shown}"))?;
    let address = format!("{own}/32");
    let silent = format!("net.ipv6.conf.{DEFENDER}.disable_ipv6=1");
    let probes_only = format!("net.ipv4.conf.{DEFENDER}.arp_ignore=2");
    // The daemon itself sets them, in the namespace it is run in.
    let program = super::itself()?;
    let steps: [&[&str]; 6] = [
        &[
            "tc", "-n", namespace, "qdisc", "add", "dev", "wire", "clsact",
        ],
        &[
            "tc", "-n", namespace, "filter", "add", "dev", "wire", "egress", "pref", "1",
            "protocol", "all", "flower", "src_mac", hardware, "action", "drop",
        ],
        &[
            "ip", "-n", namespace, "link", "set", DEFENDER, "netns", &beside,
        ],
        &[
            "ip",
            "netns",
            "exec",
            &beside,
            &program,
            "set-kernel-setting",
            &silent,
            &probes_only,
        ],
        &[
            "ip", "-n", &beside, "address", "add", &address, "dev", DEFENDER,
        ],
        &["ip", "-n", &beside, "link", "set", DEFENDER, "up"],
    ];
    for step in steps {
        runner(step)?;
    }
    Ok(())
}

/// The address the wire's card in `namespace` was handed, defended beside
/// it ([`defended_beside`]) -- or none, where the card holds none.
pub(super) fn defended_on_the_wire(
    namespace: &str,
    runner: Runner<'_>,
) -> Result<Option<Ipv4Addr>, String> {
    let shown = runner(&[
        "ip", "-n", namespace, "-4", "-o", "addr", "show", "dev", "wire",
    ])?;
    let Some(own) = shown
        .split_whitespace()
        .skip_while(|word| *word != "inet")
        .nth(1)
        .and_then(|address| address.split('/').next())
        .and_then(|address| address.parse().ok())
    else {
        return Ok(None);
    };
    defended_beside(namespace, own, runner).map_err(|why| {
        format!("the wire's address {own} in {namespace} is defended by no card beside it: {why}")
    })?;
    Ok(Some(own))
}

#[cfg(test)]
mod tests {
    use super::{defended_beside, defended_on_the_wire};

    #[test]
    fn the_defender_holds_the_wire_s_address_beside_it_and_nothing_it_says_leaves_the_wire() {
        // Whatever a run before left taken away; then a namespace beside the
        // wire's and a `macvlan` card of the wire, whose frames the wire
        // drops as it sends them, by the hardware address the card was given,
        // before the card is moved there; IPv6 off, ARP answered only where the asker is in a subnet of the card's -- of a
        // `/32`, a probe's, from no address -- and the address alone on it,
        // before it comes up.
        let asked = std::cell::RefCell::new(Vec::new());
        let runner = |argv: &[&str]| {
            let line = argv.join(" ");
            asked.borrow_mut().push(line.clone());
            Ok(if line.contains("link show") {
                "41: defender@wire: <BROADCAST,MULTICAST,M-DOWN> mtu 1500 qdisc noop state DOWN \\    \
                 link/ether 7e:21:90:60:47:ad brd ff:ff:ff:ff:ff:ff"
                    .to_owned()
            } else {
                String::new()
            })
        };
        defended_beside(
            "probe1",
            "192.0.2.151".parse().expect("an address"),
            &runner,
        )
        .expect("made");
        assert_eq!(
            asked.into_inner(),
            [
                "ip -n probe1-defender link del defender",
                "ip netns del probe1-defender",
                "ip -n probe1 link del defender",
                "tc -n probe1 qdisc del dev wire clsact",
                "ip netns add probe1-defender",
                "ip -n probe1 link add link wire name defender type macvlan mode bridge",
                "ip -n probe1 -o link show defender",
                "tc -n probe1 qdisc add dev wire clsact",
                "tc -n probe1 filter add dev wire egress pref 1 protocol all flower src_mac \
                 7e:21:90:60:47:ad action drop",
                "ip -n probe1 link set defender netns probe1-defender",
                format!(
                    "ip netns exec probe1-defender {} set-kernel-setting \
                     net.ipv6.conf.defender.disable_ipv6=1 net.ipv4.conf.defender.arp_ignore=2",
                    super::super::itself().expect("the daemon's path")
                )
                .as_str(),
                "ip -n probe1-defender address add 192.0.2.151/32 dev defender",
                "ip -n probe1-defender link set defender up",
            ]
        );
        // A step refused: said, and nothing after it done.
        let asked = std::cell::RefCell::new(Vec::new());
        let refusing = |argv: &[&str]| {
            let line = argv.join(" ");
            asked.borrow_mut().push(line.clone());
            if line.contains("flower") {
                Err(format!("{line}: refused"))
            } else {
                Ok("link/ether 7e:21:90:60:47:ad".to_owned())
            }
        };
        let why = defended_beside(
            "probe1",
            "192.0.2.151".parse().expect("an address"),
            &refusing,
        )
        .expect_err("refused");
        assert!(why.ends_with("action drop: refused"), "{why}");
        assert!(
            asked
                .into_inner()
                .last()
                .is_some_and(|line| line.contains("flower")),
        );
        // A card whose hardware address is not shown: no filter can name
        // it, and it never comes up.
        let asked = std::cell::RefCell::new(Vec::new());
        let unshown = |argv: &[&str]| {
            asked.borrow_mut().push(argv.join(" "));
            Ok(String::new())
        };
        assert_eq!(
            defended_beside(
                "probe1",
                "192.0.2.151".parse().expect("an address"),
                &unshown,
            ),
            Err("defender in probe1 has no hardware address: ".to_owned())
        );
        assert_eq!(
            asked.into_inner().last().map(String::as_str),
            Some("ip -n probe1 -o link show defender")
        );
    }

    #[test]
    fn the_wire_s_address_is_defended_once_it_holds_one_and_a_defence_refused_says_where() {
        // Held: read off the wire, and defended beside it.
        let asked = std::cell::RefCell::new(Vec::new());
        let holding = |argv: &[&str]| {
            let line = argv.join(" ");
            asked.borrow_mut().push(line.clone());
            Ok(if line.ends_with("addr show dev wire") {
                "2: wire    inet 192.0.2.151/24 brd 192.0.2.255 scope global wire".to_owned()
            } else {
                "link/ether 7e:21:90:60:47:ad".to_owned()
            })
        };
        assert_eq!(
            defended_on_the_wire("probe1", &holding),
            Ok(Some("192.0.2.151".parse().expect("an address")))
        );
        let asked = asked.into_inner();
        assert_eq!(
            asked.first().map(String::as_str),
            Some("ip -n probe1 -4 -o addr show dev wire")
        );
        assert_eq!(
            asked.last().map(String::as_str),
            Some("ip -n probe1-defender link set defender up")
        );
        // None held: nothing to defend, and nothing made.
        let asked = std::cell::RefCell::new(Vec::new());
        let empty = |argv: &[&str]| {
            asked.borrow_mut().push(argv.join(" "));
            Ok(String::new())
        };
        assert_eq!(defended_on_the_wire("probe1", &empty), Ok(None));
        assert_eq!(asked.into_inner().len(), 1);
        // The wire not shown: why, and nothing made.
        let unshown = |argv: &[&str]| Err(format!("{}: refused", argv.join(" ")));
        assert_eq!(
            defended_on_the_wire("probe1", &unshown),
            Err("ip -n probe1 -4 -o addr show dev wire: refused".to_owned())
        );
        // The defence refused: said with the address and the wire's
        // namespace it was for.
        let undefended = |argv: &[&str]| {
            let line = argv.join(" ");
            if line.ends_with("addr show dev wire") {
                Ok("2: wire    inet 192.0.2.151/24 brd 192.0.2.255 scope global wire".to_owned())
            } else if line.contains("qdisc add") {
                Err(format!("{line}: refused"))
            } else {
                Ok("link/ether 7e:21:90:60:47:ad".to_owned())
            }
        };
        assert_eq!(
            defended_on_the_wire("probe1", &undefended),
            Err(
                "the wire's address 192.0.2.151 in probe1 is defended by no card beside it: \
                 tc -n probe1 qdisc add dev wire clsact: refused"
                    .to_owned()
            )
        );
    }
}
