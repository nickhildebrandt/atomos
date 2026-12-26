// SPDX-License-Identifier: Apache-2.0

//! Names and addresses, as resolvers answer them: what `dig` and busybox's
//! `nslookup` said, and the machine found by its name, or a device by its card,
//! on a network another machine runs.

use std::net::Ipv4Addr;
use std::time::Duration;

use atomos_test_world::answer::Answer;

use super::{ARRIVING, PATIENCE, run};
use crate::answer::output_within;

/// The address `name` is answered with by the router of the network in
/// `namespace` -- its provider, whose resolver answers the machines on it by
/// the names their leases carry -- asked until it answers, as the machine
/// under test takes its lease after the prober took its own.
pub(super) fn looked_up(namespace: &str, name: &str) -> Option<Ipv4Addr> {
    let default = run(&["ip", "-n", namespace, "-4", "route", "show", "default"]).ok()?;
    let router = routed_via(&default)?.to_owned();
    let started = std::time::Instant::now();
    while started.elapsed() < ARRIVING {
        let asked = output_within(
            &[
                "ip", "netns", "exec", namespace, "busybox", "nslookup", name, &router,
            ],
            Duration::from_secs(10),
        );
        // Whatever its status: busybox asks for both kinds of address, and a
        // resolver that has no IPv6 one for the name fails the question it
        // answered.
        if let Some(found) = asked.ok().and_then(|ran| answered(&ran.printed, name)) {
            return Some(found);
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    None
}

/// The address of the card whose hardware address is `card`, on the network
/// in `namespace`: a class's device, whose name only it knows -- made at
/// boot from its machine ID (Q-273) -- found by its card, which the test
/// gave it. Asked by ARP of the whole network the prober took its lease on,
/// until it answers, as [`looked_up`] asks a name.
pub(super) fn found_by_card(namespace: &str, card: &str) -> Option<Ipv4Addr> {
    let own = run(&[
        "ip", "-n", namespace, "-4", "-o", "address", "show", "scope", "global",
    ])
    .ok()?;
    let network = addressed_in(&own)?.to_owned();
    let started = std::time::Instant::now();
    while started.elapsed() < ARRIVING {
        let asked = output_within(
            &[
                "ip", "netns", "exec", namespace, "nmap", "-n", "-sn", &network,
            ],
            Duration::from_secs(60),
        );
        if let Some(found) = asked.ok().and_then(|ran| carded(&ran.printed, card)) {
            return Some(found);
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    None
}

/// The router a namespace's default route goes through, as `ip route show
/// default` prints it (ip-route(8)): the address after `via`, none where
/// there is no default route, or one through no router.
pub(super) fn routed_via(said: &str) -> Option<&str> {
    said.split_whitespace()
        .skip_while(|word| *word != "via")
        .nth(1)
}

/// The prober's own address on a network and its prefix length -- the
/// network a ping scan from it covers -- as `ip -o address show` prints it
/// (ip-address(8)): the first word after `inet`, none where it has no
/// address.
pub(super) fn addressed_in(said: &str) -> Option<&str> {
    said.split_whitespace()
        .skip_while(|word| *word != "inet")
        .nth(1)
}

/// The address nmap's ping scan found the card `card` at: the host it
/// reported last before the card's line.
fn carded(said: &str, card: &str) -> Option<Ipv4Addr> {
    let mut host = None;
    for line in said.lines() {
        if let Some(reported) = line.strip_prefix("Nmap scan report for ") {
            host = reported.trim().parse().ok();
        } else if let Some(address) = line.strip_prefix("MAC Address: ") {
            let named = address.split_whitespace().next().unwrap_or_default();
            if named.eq_ignore_ascii_case(card) {
                return host;
            }
        }
    }
    None
}

/// The name a resolver answered the address it was asked of with, as
/// busybox's `nslookup` prints a reverse answer: none where it found none.
pub(super) fn reversed(said: &str) -> Option<String> {
    said.lines()
        .find_map(|line| Some(line.split_once("\tname = ")?.1.trim().to_owned()))
}

/// Whether what `atomos test` hands for a network another machine runs is a
/// card's hardware address -- a class's device's -- rather than a name, which
/// has no colon.
pub(super) fn a_card(handed: &str) -> bool {
    let parts: Vec<&str> = handed.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|part| part.len() == 2 && part.chars().all(|digit| digit.is_ascii_hexdigit()))
}

/// The address a resolver answered `name` with, as busybox's `nslookup`
/// prints it: the `Address` after the `Name`, not the server's own.
fn answered(said: &str, name: &str) -> Option<Ipv4Addr> {
    said.lines()
        .skip_while(|line| {
            !line
                .strip_prefix("Name:")
                .is_some_and(|named| named.trim().starts_with(name))
        })
        .find_map(|line| line.strip_prefix("Address:")?.trim().parse().ok())
}

/// What a resolver answered: its status, whether it said the answer is
/// authenticated, and the addresses it gave.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Dug {
    pub(crate) status: String,
    pub(crate) authenticated: bool,
    pub(crate) addresses: Vec<Ipv4Addr>,
}

/// What `dig` said a resolver answered, where it answered at all: the status
/// in its header, its flags, and the addresses in the answer section -- the
/// signatures beside them are not addresses.
pub(crate) fn dug(said: &str) -> Option<Dug> {
    let status = said.lines().find_map(|line| {
        let rest = &line[line.find("status: ")? + "status: ".len()..];
        Some(rest.split(',').next()?.trim().to_owned())
    })?;
    let authenticated = said
        .lines()
        .find_map(|line| line.strip_prefix(";; flags:"))
        .and_then(|flags| flags.split(';').next())
        .is_some_and(|flags| flags.split_whitespace().any(|flag| flag == "ad"));
    let addresses = said
        .lines()
        .skip_while(|line| !line.starts_with(";; ANSWER SECTION:"))
        .skip(1)
        .take_while(|line| !line.trim().is_empty())
        .filter_map(
            |line| match line.split_whitespace().collect::<Vec<_>>()[..] {
                [_, _, "IN", "A", address] => address.parse().ok(),
                _ => None,
            },
        )
        .collect();
    Some(Dug {
        status,
        authenticated,
        addresses,
    })
}

/// Whether the resolver at `resolver`, asked from inside `namespace` on
/// `network`, answers `name` with an address -- `address` among them, and
/// authenticated where `dnssec` -- and whether it should. One that does not
/// answer at all answers nothing either way: a name that is not to resolve
/// is a resolver saying so.
pub(super) fn resolved(
    (namespace, network): (&str, &str),
    resolver: Ipv4Addr,
    name: &str,
    (address, dnssec): (Option<&str>, bool),
    should: bool,
) -> Answer {
    let at = format!("@{resolver}");
    let argv = [
        "ip", "netns", "exec", namespace, "dig", "+time=2", "+tries=2", "+dnssec", &at, name, "A",
    ];
    let said = output_within(&argv, PATIENCE).map(|ran| ran.printed);
    resolution(said, (network, resolver, name), (address, dnssec), should)
}

/// What `dig`, asking the resolver at `resolver` from `network` for `name`,
/// `said` is to [`resolved`]: an answer with an address -- `address` among
/// them, and authenticated where `dnssec` -- where it `should` be, and none
/// where not; a resolver that did not answer fails either way, with the
/// first line dig said why in, and a dig that could not be asked with why.
fn resolution(
    said: Result<String, String>,
    (network, resolver, name): (&str, Ipv4Addr, &str),
    (address, dnssec): (Option<&str>, bool),
    should: bool,
) -> Answer {
    let said = match said {
        Ok(said) => said,
        Err(why) => return Answer::Failed(why),
    };
    let Some(answer) = dug(&said) else {
        return Answer::Failed(format!(
            "the resolver at {resolver} did not answer from {network}: {}",
            said.lines()
                .find(|line| line.starts_with(";;"))
                .unwrap_or("nothing came back")
        ));
    };
    let wanted: Option<Ipv4Addr> = address.and_then(|address| address.parse().ok());
    let found = answer.status == "NOERROR"
        && !answer.addresses.is_empty()
        && wanted.is_none_or(|wanted| answer.addresses.contains(&wanted));
    let given = if answer.addresses.is_empty() {
        format!("{} and no address", answer.status)
    } else {
        let addresses: Vec<String> = answer.addresses.iter().map(ToString::to_string).collect();
        addresses.join(", ")
    };
    match (should, found) {
        (true, true) if dnssec && !answer.authenticated => Answer::Failed(format!(
            "{name} is answered with {given} at {resolver} from {network}, and not as \
             authenticated"
        )),
        (true, true) | (false, false) => Answer::Ok,
        (true, false) => Answer::Failed(format!(
            "{name} is answered with {given} at {resolver} from {network}{}",
            wanted.map_or_else(String::new, |wanted| format!(", not {wanted}"))
        )),
        (false, true) => Answer::Failed(format!(
            "{name} is answered with {given} at {resolver} from {network}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use atomos_test_world::answer::Answer;

    use super::{addressed_in, dug, resolution, routed_via};

    #[test]
    fn what_dig_says_is_read_for_its_status_its_flags_and_its_addresses_alone() {
        // The signature beside an address is no address, and the flags of
        // the EDNS line are not the header's.
        let said = "; <<>> DiG 9.20 <<>> +dnssec @192.168.10.1 wiki.example.org A\n\
            ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4242\n\
            ;; flags: qr rd ra ad; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1\n\
            \n\
            ;; OPT PSEUDOSECTION:\n\
            ; EDNS: version: 0, flags: do; udp: 1232\n\
            ;; QUESTION SECTION:\n\
            ;wiki.example.org.\t\tIN\tA\n\
            \n\
            ;; ANSWER SECTION:\n\
            wiki.example.org.\t3600\tIN\tA\t198.19.0.2\n\
            wiki.example.org.\t3600\tIN\tRRSIG\tA 15 3 3600 20261101000000 20261020000000 24709 . Ab==\n\
            \n\
            ;; Query time: 3 msec\n";
        let read = dug(said).expect("an answer");
        assert_eq!(read.status, "NOERROR");
        assert!(read.authenticated);
        assert_eq!(read.addresses, [std::net::Ipv4Addr::new(198, 19, 0, 2)]);
        let plain = said.replace("qr rd ra ad;", "qr rd ra;");
        assert!(!dug(&plain).expect("an answer").authenticated);
        let refused = dug(";; ->>HEADER<<- opcode: QUERY, status: NXDOMAIN, id: 1\n\
            ;; flags: qr rd ra; QUERY: 1, ANSWER: 0\n")
        .expect("an answer");
        assert_eq!(
            (refused.status.as_str(), refused.addresses.len()),
            ("NXDOMAIN", 0)
        );
        assert_eq!(
            dug(";; communications error to 192.168.10.1#53: timed out\n\
                ;; no servers could be reached\n"),
            None,
            "no answer at all"
        );
    }

    #[test]
    fn an_address_is_the_name_its_reverse_answer_carries() {
        // As Debian's busybox prints it -- and a lease that lost its name.
        let named = "Server:\t\t192.168.37.1\nAddress:\t192.168.37.1:53\n\n\
                     125.37.168.192.in-addr.arpa\tname = desk-387910aa\n\n";
        assert_eq!(super::reversed(named).as_deref(), Some("desk-387910aa"));
        let lost = "Server:\t\t192.168.37.1\nAddress:\t192.168.37.1:53\n\n\
                    ** server can't find 124.37.168.192.in-addr.arpa: NXDOMAIN\n\n";
        assert_eq!(super::reversed(lost), None);
    }

    #[test]
    fn a_name_is_the_address_its_resolver_answers_it_with() {
        // As Debian's busybox prints it, the IPv6 half refused after it.
        let said = "Server:\t\t192.168.10.1\nAddress:\t192.168.10.1:53\n\n\
                    Name:\trouter.lan.office.example.com\nAddress: 192.168.10.150\n\n\
                    ** server can't find router: REFUSED\n";
        assert_eq!(
            super::answered(said, "router"),
            Some(Ipv4Addr::new(192, 168, 10, 150))
        );
        assert_eq!(
            super::answered("** server can't find router: NXDOMAIN\n", "router"),
            None
        );
    }

    #[test]
    fn a_class_s_device_is_the_host_its_card_answered_the_ping_scan_from() {
        // As nmap's ping scan prints a network: the router, the device, and
        // the prober itself, which has no card line.
        let said = "Starting Nmap 7.95 ( https://nmap.org )\n\
                    Nmap scan report for 192.168.35.1\nHost is up (0.00030s latency).\n\
                    MAC Address: 52:54:00:00:35:01 (QEMU virtual NIC)\n\
                    Nmap scan report for 192.168.35.142\nHost is up (0.00041s latency).\n\
                    MAC Address: 52:54:00:7A:10:02 (QEMU virtual NIC)\n\
                    Nmap scan report for 192.168.35.150\nHost is up.\n\
                    Nmap done: 256 IP addresses (3 hosts up) scanned in 2.10 seconds\n";
        assert_eq!(
            super::carded(said, "52:54:00:7a:10:02"),
            Some(Ipv4Addr::new(192, 168, 35, 142))
        );
        assert_eq!(super::carded(said, "52:54:00:7a:10:03"), None);
        // Handed a card rather than a name: six pairs of hex digits.
        assert!(super::a_card("52:54:00:7a:10:02"));
        assert!(!super::a_card("desk"));
        assert!(!super::a_card("52:54:00:7a:10"));
        assert!(!super::a_card("52:54:00:7a:10:0g"));
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// The machine is looked up at the router of the network the prober took its lease on, and
    /// a class's device is scanned for over the whole network the prober has its address on
    /// (Q-273).
    ///
    /// The cases: a route through a router, a route through none, no route; an address, none.
    ///
    /// Decided by: iproute2's output as ip-route(8) and ip-address(8) print it (`-o` one line
    /// an address).
    #[test]
    fn the_router_and_the_network_are_read_from_what_ip_prints() {
        assert_eq!(
            routed_via(
                "default via 192.168.35.1 dev wire proto dhcp src 192.168.35.150 metric 1024\n"
            ),
            Some("192.168.35.1")
        );
        assert_eq!(routed_via("default dev ppp0 scope link\n"), None);
        assert_eq!(routed_via(""), None);
        assert_eq!(
            addressed_in(
                "2: wire    inet 192.168.35.150/24 brd 192.168.35.255 scope global dynamic \
                 wire\\       valid_lft 86393sec preferred_lft 86393sec\n"
            ),
            Some("192.168.35.150/24")
        );
        assert_eq!(addressed_in(""), None);
    }

    /// What dig prints of an answer of `status`, its header's flags `flags`
    /// and an A record for each of `addresses`, as dig 9.20 prints it.
    fn dig_said(status: &str, flags: &str, addresses: &[&str]) -> String {
        // dig prints an answer section only where there is an answer.
        let section = addresses
            .iter()
            .map(|address| format!("wiki.example.org.\t3600\tIN\tA\t{address}\n"))
            .collect::<Vec<_>>()
            .concat();
        let section = if section.is_empty() {
            section
        } else {
            format!(";; ANSWER SECTION:\n{section}\n")
        };
        format!(
            ";; ->>HEADER<<- opcode: QUERY, status: {status}, id: 4242\n\
             ;; flags: {flags}; QUERY: 1, ANSWER: {}, AUTHORITY: 0, ADDITIONAL: 1\n\n\
             {section};; Query time: 3 msec\n",
            addresses.len()
        )
    }

    /// Technique: decision-table. Oracle: specification.
    ///
    /// A name the claims say resolves is answered with an address -- the one named, where one
    /// is, and authenticated where DNSSEC is asked -- and one they say does not is not (the
    /// resolver claims, decision 0271).
    ///
    /// The cases: (should, found, authenticated where asked), with the address named and not.
    ///
    /// Decided by: the claim's meaning -- what holds and what fails, and that a failure names
    /// the name, what it was answered with and where.
    #[test]
    fn a_resolution_holds_where_the_answer_is_what_the_claim_says_it_is() {
        let at = ("lan", Ipv4Addr::new(192, 168, 10, 1), "wiki.example.org");
        let answered = dig_said("NOERROR", "qr rd ra ad", &["198.19.0.2"]);
        let unsigned = dig_said("NOERROR", "qr rd ra", &["198.19.0.2", "198.19.0.3"]);
        let none = dig_said("NXDOMAIN", "qr rd ra", &[]);
        let failed = |why: &str| Answer::Failed(why.to_owned());
        for (said, wanted, should, answer) in [
            (&answered, (Some("198.19.0.2"), true), true, Answer::Ok),
            (&answered, (None, false), true, Answer::Ok),
            (&none, (None, false), false, Answer::Ok),
            (
                &unsigned,
                (None, true),
                true,
                failed(
                    "wiki.example.org is answered with 198.19.0.2, 198.19.0.3 at 192.168.10.1 \
                     from lan, and not as authenticated",
                ),
            ),
            (&unsigned, (None, false), true, Answer::Ok),
            (
                &answered,
                (Some("198.19.0.9"), false),
                true,
                failed(
                    "wiki.example.org is answered with 198.19.0.2 at 192.168.10.1 from lan, \
                     not 198.19.0.9",
                ),
            ),
            (
                &none,
                (None, false),
                true,
                failed(
                    "wiki.example.org is answered with NXDOMAIN and no address at \
                     192.168.10.1 from lan",
                ),
            ),
            (
                &answered,
                (None, false),
                false,
                failed("wiki.example.org is answered with 198.19.0.2 at 192.168.10.1 from lan"),
            ),
        ] {
            assert_eq!(
                resolution(Ok(said.clone()), at, wanted, should),
                answer,
                "{said}"
            );
        }
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// A resolver that does not answer at all fails the claim whichever way it reads -- a name
    /// that is not to resolve is a resolver saying so -- with why, as dig said it, and so does
    /// a dig that could not be asked.
    ///
    /// The cases: dig's own reason, nothing printed, dig not run to its end.
    ///
    /// Decided by: the claim's meaning and dig's `;;` lines.
    #[test]
    fn a_resolver_that_does_not_answer_fails_either_way_and_says_why() {
        let at = ("lan", Ipv4Addr::new(192, 168, 10, 1), "wiki.example.org");
        let timed_out = ";; communications error to 192.168.10.1#53: timed out\n\
                         ;; no servers could be reached\n";
        for should in [true, false] {
            assert_eq!(
                resolution(Ok(timed_out.to_owned()), at, (None, false), should),
                Answer::Failed(
                    "the resolver at 192.168.10.1 did not answer from lan: ;; communications \
                     error to 192.168.10.1#53: timed out"
                        .to_owned()
                )
            );
            assert_eq!(
                resolution(Ok(String::new()), at, (None, false), should),
                Answer::Failed(
                    "the resolver at 192.168.10.1 did not answer from lan: nothing came back"
                        .to_owned()
                )
            );
            assert_eq!(
                resolution(
                    Err("dig did not end within 30 s".to_owned()),
                    at,
                    (None, false),
                    should
                ),
                Answer::Failed("dig did not end within 30 s".to_owned())
            );
        }
    }

    proptest::proptest! {
        /// Technique: property -- any words around the keyword, apart by
        /// any whitespace `ip` prints, the keyword there or not. Oracle:
        /// relation -- what each reader finds is the word right after the
        /// first `via` (the route's router) or `inet` (the address),
        /// whatever stands before and after it, and nothing without one.
        ///
        /// The router and the prober's own address are read from what
        /// `ip` prints, wherever on its lines they stand.
        #[test]
        fn the_word_after_the_keyword_is_found_wherever_it_stands(
            before in proptest::collection::vec("[a-z0-9./:-]{1,12}", 0..6),
            found in "[0-9./]{1,18}",
            after in proptest::collection::vec("[a-z0-9./:-]{1,12}", 0..6),
            apart in proptest::sample::select(vec![" ", "  ", "\t", "\n", " \n    "]),
            keyed in proptest::bool::ANY,
        ) {
            let unkeyed = |words: Vec<String>| -> Vec<String> {
                words.into_iter().filter(|word| word != "via" && word != "inet").collect()
            };
            let (before, after) = (unkeyed(before), unkeyed(after));
            for (keyword, reader) in [
                ("via", routed_via as fn(&str) -> Option<&str>),
                ("inet", addressed_in),
            ] {
                let mut words = before.clone();
                if keyed {
                    words.extend([keyword.to_owned(), found.clone()]);
                }
                words.extend(after.iter().cloned());
                let said = words.join(apart);
                proptest::prop_assert_eq!(reader(&said), keyed.then_some(found.as_str()));
            }
        }
    }
}
