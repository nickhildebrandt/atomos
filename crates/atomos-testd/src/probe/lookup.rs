// SPDX-License-Identifier: Apache-2.0

//! Names and addresses, as resolvers answer them: what `dig` and busybox's
//! `nslookup` said, and the machine found by its name, or a device by its card,
//! on a network another machine runs.

use std::net::Ipv4Addr;
use std::time::Duration;

use super::{ARRIVING, PATIENCE, Prober, run};
use crate::answer::{Answer, output_within, value};

/// The address `name` is answered with by the router of the network in
/// `namespace` -- its provider, whose resolver answers the machines on it by
/// the names their leases carry -- asked until it answers, as the machine
/// under test takes its lease after the prober took its own.
pub(super) fn looked_up(namespace: &str, name: &str) -> Option<Ipv4Addr> {
    let default = run(&["ip", "-n", namespace, "-4", "route", "show", "default"]).ok()?;
    let router = default
        .split_whitespace()
        .skip_while(|word| *word != "via")
        .nth(1)?
        .to_owned();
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
        #[expect(
            clippy::disallowed_methods,
            reason = "the router's resolver asked again two seconds later: the name comes with \
                      the machine's lease, taken on another machine, which tells the prober \
                      nothing"
        )]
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
    let network = own
        .split_whitespace()
        .skip_while(|word| *word != "inet")
        .nth(1)?
        .to_owned();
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
        #[expect(
            clippy::disallowed_methods,
            reason = "the network scanned again two seconds later: the device takes its address \
                      on a machine of its own, which tells the prober nothing"
        )]
        std::thread::sleep(Duration::from_secs(2));
    }
    None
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
    match output_within(&argv, PATIENCE) {
        Ok(ran) => told(
            &ran.printed,
            (name, &resolver.to_string(), network),
            (address, dnssec, should),
        ),
        Err(why) => why.into(),
    }
}

/// The answer [`resolved`] gives from what `dig` printed: the resolver's
/// answer judged ([`judged`]) where it gave one, and otherwise why none
/// came ([`undug`]).
fn told(
    said: &str,
    (name, resolver, network): (&str, &str, &str),
    held: (Option<&str>, bool, bool),
) -> Answer {
    match dug(said) {
        Some(answer) => judged((name, resolver, network), held, &answer),
        None => undug(said, resolver, network),
    }
}

/// The answer where `dig` said no resolver answered -- no header, so no
/// status -- as the last error it reported of the resolver at `resolver`
/// says: refused where the resolver's host turned the question away (`;;
/// communications error to ...: connection refused`, or `host unreachable`
/// or `network unreachable`, an ICMP error), and no answer where its tries
/// timed out (`timed out`, or `no servers could be reached` with no error
/// beside). Any other error it said is another answer.
fn undug(said: &str, resolver: &str, network: &str) -> Answer {
    let why = format!(
        "the resolver at {resolver} did not answer from {network}: {}",
        said.lines()
            .find(|line| line.starts_with(";;"))
            .unwrap_or("nothing came back")
    );
    let last = said.lines().rev().find_map(|line| {
        let error = line.strip_prefix(";; communications error to ")?;
        Some(error.rsplit_once(": ")?.1.trim())
    });
    match last {
        Some("connection refused" | "host unreachable" | "network unreachable") => {
            Answer::Refused(why)
        }
        Some("timed out") => Answer::Silent(why),
        None if said
            .lines()
            .any(|line| line.trim() == ";; no servers could be reached") =>
        {
            Answer::Silent(why)
        }
        _ => Answer::Failed(why),
    }
}

/// The kinds of record the answer section `dig` printed holds -- `A`,
/// `TLSA` -- and the kinds a signature there covers, each once, in the
/// order they came.
fn answered_kinds(said: &str) -> (Vec<&str>, Vec<&str>) {
    let (mut kinds, mut signed) = (Vec::new(), Vec::new());
    let records = said
        .lines()
        .skip_while(|line| !line.starts_with(";; ANSWER SECTION:"))
        .skip(1)
        .take_while(|line| !line.trim().is_empty());
    for record in records {
        let (into, kind) = match record.split_whitespace().collect::<Vec<_>>()[..] {
            [_, _, "IN", "RRSIG", covered, ..] => (&mut signed, covered),
            [_, _, "IN", kind, ..] => (&mut kinds, kind),
            _ => continue,
        };
        if !into.contains(&kind) {
            into.push(kind);
        }
    }
    (kinds, signed)
}

impl Prober {
    /// Whether the machine's resolver on `on`, asked from `network` by
    /// `ask` -- [`run`] -- for `name`'s records of `kind` with DNSSEC's
    /// records wanted, answers them, their signature beside them, and says
    /// the answer is authenticated ([`authenticated_answer`]).
    pub(super) fn authenticated(
        &self,
        (network, on): (&str, &str),
        (name, kind): (&str, &str),
        ask: &impl Fn(&[&str]) -> Result<String, String>,
    ) -> Answer {
        let (from, resolver) = match self.approach(network, on) {
            Ok(approached) => approached,
            Err(why) => return Answer::Failed(format!("not asked: {why}")),
        };
        let at = format!("@{resolver}");
        let argv = [
            "ip",
            "netns",
            "exec",
            &from.namespace,
            "dig",
            "+time=2",
            "+tries=2",
            "+dnssec",
            &at,
            name,
            kind,
        ];
        let asked = format!("{name} {kind} at {resolver} from {network}");
        match ask(&argv) {
            Ok(said) => authenticated_answer(&said, kind, &asked),
            Err(why) => Answer::Failed(format!("{asked} is not answered: {why}")),
        }
    }
}

/// The answer to whether what `dig` `said`, `asked` for records of
/// `kind`, holds them, a signature covering them, and the flag that says
/// the resolver validated them: each wanting named, and what came said.
pub(crate) fn authenticated_answer(said: &str, kind: &str, asked: &str) -> Answer {
    let Some(answer) = dug(said) else {
        return Answer::Failed(format!("{asked} is not answered: {}", said.trim()));
    };
    let (kinds, signed) = answered_kinds(said);
    let given = format!(
        "{}{}{}",
        answer.status,
        if kinds.is_empty() {
            ", no record".to_owned()
        } else {
            format!(", {}", kinds.join(" "))
        },
        if signed.is_empty() {
            String::new()
        } else {
            format!(", signed {}", signed.join(" "))
        }
    );
    let wanting: Vec<&str> = [
        (answer.status != "NOERROR", "answered"),
        (!kinds.contains(&kind), "a record of its kind"),
        (!signed.contains(&kind), "its signature"),
        (!answer.authenticated, "authenticated"),
    ]
    .into_iter()
    .filter_map(|(missing, what)| missing.then_some(what))
    .collect();
    if wanting.is_empty() {
        Answer::Ok(value(format!("{given}, authenticated")))
    } else {
        Answer::compared(
            false,
            format!("{asked} is answered {given}, not {}", wanting.join(", ")),
            format!("NOERROR, {kind}, signed {kind}, authenticated"),
            if answer.authenticated {
                format!("{given}, authenticated")
            } else {
                given
            },
        )
    }
}

/// The answer to whether `name` is answered at `resolver` from `network`
/// with an address -- `address` among them, and authenticated where
/// `dnssec` -- as it `should` or should not, the resolver having answered
/// `answer`: what was asked for and what came beside why. A resolver that
/// answered `REFUSED` turned the question away; any other status is an
/// answer.
fn judged(
    (name, resolver, network): (&str, &str, &str),
    (address, dnssec, should): (Option<&str>, bool, bool),
    answer: &Dug,
) -> Answer {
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
        (true, true) | (false, false) => Answer::Ok(value(if answer.authenticated {
            format!("{given}, authenticated")
        } else {
            given
        })),
        // The resolver turned the question away, rather than answering it.
        (true, false) if answer.status == "REFUSED" => Answer::Refused(format!(
            "{name} is refused at {resolver} from {network}: the resolver answered {given}"
        )),
        (true, false) => Answer::compared(
            false,
            format!(
                "{name} is answered with {given} at {resolver} from {network}{}",
                wanted.map_or_else(String::new, |wanted| format!(", not {wanted}"))
            ),
            wanted.map_or_else(|| "an address".to_owned(), |wanted| wanted.to_string()),
            given,
        ),
        (false, true) => Answer::compared(
            false,
            format!("{name} is answered with {given} at {resolver} from {network}"),
            wanted.map_or_else(|| "no address".to_owned(), |wanted| format!("not {wanted}")),
            given,
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::{Dug, dug, judged, told, undug};
    use crate::answer::{Answer, value};

    #[test]
    fn a_name_is_judged_by_its_addresses_either_way_with_both_values() {
        // Technique: partition -- each way a name may be meant and answered,
        // and an answer not authenticated where DNSSEC is claimed. Oracle:
        // docs/boot/testd.md's `resolves` row: held as asked, and the
        // address asked for and the ones that came said otherwise.
        let at = ("shop.example", "10.0.0.53", "lan");
        let dug = |status: &str, authenticated, addresses: &[[u8; 4]]| Dug {
            status: status.to_owned(),
            authenticated,
            addresses: addresses.iter().copied().map(Ipv4Addr::from).collect(),
        };
        let one = dug("NOERROR", true, &[[192, 0, 2, 1]]);
        assert_eq!(
            judged(at, (Some("192.0.2.1"), true, true), &one),
            Answer::Ok(value("192.0.2.1, authenticated"))
        );
        assert_eq!(
            judged(at, (None, false, false), &dug("NXDOMAIN", false, &[])),
            Answer::Ok(value("NXDOMAIN and no address"))
        );
        assert_eq!(
            judged(
                at,
                (None, true, true),
                &dug("NOERROR", false, &[[192, 0, 2, 1]])
            ),
            Answer::Failed(
                "shop.example is answered with 192.0.2.1 at 10.0.0.53 from lan, and not as \
                 authenticated"
                    .to_owned()
            )
        );
        assert_eq!(
            judged(at, (Some("192.0.2.9"), false, true), &one),
            Answer::compared(
                false,
                "shop.example is answered with 192.0.2.1 at 10.0.0.53 from lan, not 192.0.2.9"
                    .to_owned(),
                "192.0.2.9".to_owned(),
                "192.0.2.1".to_owned()
            )
        );
        assert_eq!(
            judged(at, (None, false, true), &dug("SERVFAIL", false, &[])),
            Answer::compared(
                false,
                "shop.example is answered with SERVFAIL and no address at 10.0.0.53 from lan"
                    .to_owned(),
                "an address".to_owned(),
                "SERVFAIL and no address".to_owned()
            )
        );
        assert_eq!(
            judged(at, (Some("192.0.2.1"), false, false), &one),
            Answer::compared(
                false,
                "shop.example is answered with 192.0.2.1 at 10.0.0.53 from lan".to_owned(),
                "not 192.0.2.1".to_owned(),
                "192.0.2.1".to_owned()
            )
        );
        assert_eq!(
            judged(at, (None, false, false), &one),
            Answer::compared(
                false,
                "shop.example is answered with 192.0.2.1 at 10.0.0.53 from lan".to_owned(),
                "no address".to_owned(),
                "192.0.2.1".to_owned()
            )
        );
        // A resolver that turned the question away refused it; where the
        // name is not to resolve, that holds.
        let refused = dug("REFUSED", false, &[]);
        assert_eq!(
            judged(at, (Some("192.0.2.1"), false, true), &refused),
            Answer::Refused(
                "shop.example is refused at 10.0.0.53 from lan: the resolver answered REFUSED \
                 and no address"
                    .to_owned()
            )
        );
        assert_eq!(
            judged(at, (None, false, false), &refused),
            Answer::Ok(value("REFUSED and no address"))
        );
    }

    #[test]
    fn a_resolver_dig_heard_nothing_from_is_silent_and_one_that_turned_it_away_refused() {
        // Requirement: a question nobody answered is told from one turned
        // away and from one answered otherwise (M3.226). Technique:
        // partition of what dig 9.20 prints with no header: its tries timed
        // out; the resolver's host refused, or an ICMP error came; another
        // error; nothing at all. Oracle: dig's own words, as it printed them
        // asked of a closed port and of an address nobody answers at.
        let timed_out = ";; communications error to 192.168.10.1#53: timed out\n\
            ;; communications error to 192.168.10.1#53: timed out\n\n\
            ; <<>> DiG 9.20.30 <<>> +time=2 +tries=2 +dnssec @192.168.10.1 wiki.example.org A\n\
            ; (1 server found)\n;; global options: +cmd\n;; no servers could be reached\n";
        assert_eq!(dug(timed_out), None);
        assert_eq!(
            told(
                timed_out,
                ("wiki.example.org", "192.168.10.1", "lan"),
                (Some("198.19.0.2"), true, true)
            ),
            Answer::Silent(
                "the resolver at 192.168.10.1 did not answer from lan: ;; communications error \
                 to 192.168.10.1#53: timed out"
                    .to_owned()
            )
        );
        let unreached = ";; no servers could be reached\n";
        assert!(matches!(
            undug(unreached, "192.168.10.1", "lan"),
            Answer::Silent(_)
        ));
        for complaint in [
            "connection refused",
            "host unreachable",
            "network unreachable",
        ] {
            // The last try's error is the one that stands.
            let said = format!(
                ";; communications error to 192.168.10.1#53: timed out\n\
                 ;; communications error to 192.168.10.1#53: {complaint}\n\
                 ;; no servers could be reached\n"
            );
            assert!(
                matches!(undug(&said, "192.168.10.1", "lan"), Answer::Refused(_)),
                "{complaint}"
            );
        }
        assert!(matches!(
            undug(
                ";; communications error to 192.168.10.1#53: end of file\n",
                "192.168.10.1",
                "lan"
            ),
            Answer::Failed(_)
        ));
        assert_eq!(
            undug("", "192.168.10.1", "lan"),
            Answer::Failed(
                "the resolver at 192.168.10.1 did not answer from lan: nothing came back"
                    .to_owned()
            )
        );
    }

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

    /// What dig printed of `dane.example`'s TLSA records at the world's
    /// resolver, as dig 9.20 prints it; `flags` its header's flags.
    fn tlsa_said(flags: &str) -> String {
        format!(
            "; <<>> DiG 9.20 <<>> +dnssec @192.168.10.1 _443._tcp.dane.example TLSA\n\
             ;; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 4242\n\
             ;; flags: {flags}; QUERY: 1, ANSWER: 2, AUTHORITY: 0, ADDITIONAL: 1\n\
             \n\
             ;; ANSWER SECTION:\n\
             _443._tcp.dane.example. 3600\tIN\tTLSA\t2 1 1 0A1B\n\
             _443._tcp.dane.example. 3600\tIN\tRRSIG\tTLSA 15 4 3600 20261101000000 \
             20261020000000 24709 . Ab==\n\
             \n\
             ;; Query time: 3 msec\n"
        )
    }

    /// Verifies: M3.384. Technique: partition. Oracle: specification.
    #[test]
    fn the_kinds_answered_and_signed_are_read_from_the_answer_section_alone() {
        // Technique: example-based over dig's sections. Oracle: dig's
        // presentation of RRSIG (RFC 4034 section 3.2): its first field is
        // the kind it covers.
        assert_eq!(
            super::answered_kinds(&tlsa_said("qr rd ra ad")),
            (vec!["TLSA"], vec!["TLSA"])
        );
        let twice = "\n;; ANSWER SECTION:\n\
            a.example. 1 IN A 192.0.2.1\n\
            a.example. 1 IN A 192.0.2.2\n\
            a.example. 1 IN RRSIG A 15 2 1 x y 1 . Ab==\n\
            a.example. 1 CH TXT odd\n\
            \n\
            ;; AUTHORITY SECTION:\n\
            example. 1 IN NSEC b.example. A RRSIG NSEC\n";
        assert_eq!(super::answered_kinds(twice), (vec!["A"], vec!["A"]));
        assert_eq!(super::answered_kinds(";; no answer\n"), (vec![], vec![]));
    }

    /// Verifies: M3.384. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_signed_answer_is_its_records_their_signature_and_the_validator_s_flag() {
        // Technique: decision table -- each of the four wanted absent in
        // turn, and an answer that is none. Oracle: docs/boot/testd.md's
        // `authenticated` row (RFC 4035 section 3.2.3: AD only where the
        // resolver validated every record of the answer).
        let asked = "_443._tcp.dane.example TLSA at 192.168.10.1 from private";
        let judged = |said: &str| super::authenticated_answer(said, "TLSA", asked);
        assert_eq!(
            judged(&tlsa_said("qr rd ra ad")),
            Answer::Ok(value("NOERROR, TLSA, signed TLSA, authenticated"))
        );
        assert_eq!(
            judged(&tlsa_said("qr rd ra")),
            Answer::compared(
                false,
                format!("{asked} is answered NOERROR, TLSA, signed TLSA, not authenticated"),
                "NOERROR, TLSA, signed TLSA, authenticated".to_owned(),
                "NOERROR, TLSA, signed TLSA".to_owned()
            )
        );
        let unsigned: String = tlsa_said("qr rd ra ad")
            .lines()
            .filter(|line| !line.contains("RRSIG"))
            .flat_map(|line| [line, "\n"])
            .collect();
        assert_eq!(
            judged(&unsigned),
            Answer::compared(
                false,
                format!("{asked} is answered NOERROR, TLSA, not its signature"),
                "NOERROR, TLSA, signed TLSA, authenticated".to_owned(),
                "NOERROR, TLSA, authenticated".to_owned()
            )
        );
        let failed = ";; ->>HEADER<<- opcode: QUERY, status: SERVFAIL, id: 1\n\
            ;; flags: qr rd ra; QUERY: 1, ANSWER: 0\n";
        assert_eq!(
            judged(failed),
            Answer::compared(
                false,
                format!(
                    "{asked} is answered SERVFAIL, no record, not answered, a record of its \
                     kind, its signature, authenticated"
                ),
                "NOERROR, TLSA, signed TLSA, authenticated".to_owned(),
                "SERVFAIL, no record".to_owned()
            )
        );
        assert_eq!(
            judged(";; communications error to 192.168.10.1#53: timed out\n"),
            Answer::Failed(format!(
                "{asked} is not answered: ;; communications error to 192.168.10.1#53: timed out"
            ))
        );
    }

    /// Verifies: M3.384. Technique: partition. Oracle: specification.
    #[test]
    fn a_signed_answer_is_asked_from_the_network_named_at_the_resolver_there() {
        // Technique: equivalence partitions -- a wire the prober stands
        // on, the machine's address there known; a network it stands on
        // nowhere; dig that failed. Oracle: dig's documented options.
        use super::super::tests::standing;
        use super::super::{Address, Internet, Network, Side, Stand};
        let mut prober = standing(vec![Side {
            network: Network {
                name: "private".to_owned(),
                provider: false,
                address: Address::Dhcp,
                vlan: None,
                internet: Internet::None,
                range: None,
                subnet: None,
            },
            wire: None,
            namespace: "probe1".to_owned(),
            stand: Stand::Client,
            named: None,
            another: None,
        }]);
        prober
            .targets
            .insert("private".to_owned(), Ipv4Addr::new(192, 168, 10, 1));
        let asked = std::cell::RefCell::new(Vec::new());
        let answering = |argv: &[&str]| -> Result<String, String> {
            asked.borrow_mut().push(argv.join(" "));
            Ok(tlsa_said("qr rd ra ad"))
        };
        let tlsa = ("_443._tcp.dane.example", "TLSA");
        assert_eq!(
            prober.authenticated(("private", "private"), tlsa, &answering),
            Answer::Ok(value("NOERROR, TLSA, signed TLSA, authenticated"))
        );
        assert_eq!(
            *asked.borrow(),
            [
                "ip netns exec probe1 dig +time=2 +tries=2 +dnssec @192.168.10.1 \
              _443._tcp.dane.example TLSA"
            ]
        );
        assert_eq!(
            prober.authenticated(("guest", "private"), tlsa, &answering),
            Answer::Failed("not asked: no wire is on guest".to_owned())
        );
        let silent = |_: &[&str]| -> Result<String, String> { Err("timed out".to_owned()) };
        assert_eq!(
            prober.authenticated(("private", "private"), tlsa, &silent),
            Answer::Failed(
                "_443._tcp.dane.example TLSA at 192.168.10.1 from private is not answered: \
                 timed out"
                    .to_owned()
            )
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
}
