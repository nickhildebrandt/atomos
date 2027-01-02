// SPDX-License-Identifier: Apache-2.0

//! How the prober's kinds are broken on a running machine: what it asks
//! of a network -- a port, a route, a page, a clock, an address -- dropped,
//! refused or answered after all in a table of the breaker's own, or let in
//! ahead of atomos's rules, each mended by taking the breaker's own away or
//! putting atomos's ruleset back as it was.

use atomos_port::Port;
use atomos_test_world::claim::{CertFrom, Check, PageFrom, TlsFrom};

use super::ByItsKind;
use crate::answer::Outcome;

/// atomos's own table of the ruleset saved while a breaker lets something
/// in ahead of it -- never the whole ruleset, which holds the tables other
/// programs load, a cluster member's k3s's of iptables-nft among them, that
/// nft lists in words it cannot load again (the QEMU test of a cluster,
/// 2026-12-21). As the configuration's breakers save it.
const SAVE_RULESET: &str = "nft list table inet atomos > /run/atomos-broken.nft";

/// atomos's own table put back as [`SAVE_RULESET`] kept it, in one
/// transaction, and no other table touched.
const PUT_BACK_RULESET: &str = "{ echo 'add table inet atomos'; echo 'delete table inet atomos'; \
                                cat /run/atomos-broken.nft; } | nft -f -";

/// Where a breaker keeps whether the machine forwarded before it was told to.
const SAVED_FORWARDING: &str = "/run/atomos-broken-forwarding";

/// Whether the machine forwards, the kernel's setting itself.
const FORWARDING: &str = "/proc/sys/net/ipv4/ip_forward";

/// Where a breaker keeps whether the machine took redirects before it was
/// told to forward: forwarding put back off, the kernel turns them on
/// (`atomos_testd::setting::derived`), and the breaker puts them back.
const SAVED_REDIRECTS: &str = "/run/atomos-broken-redirects";

/// Whether the machine takes redirects on every interface, which a change
/// of [`FORWARDING`] derives.
const REDIRECTS: &str = "/proc/sys/net/ipv4/conf/all/accept_redirects";

/// The port a breaker answers on where a closed one is asked: one no service
/// of atomos's has.
const ANSWERING: u16 = 47_391;

/// The table of a breaker's own, beside atomos's: what it drops there is
/// dropped whatever atomos's own chains say, and taking the table away puts
/// everything back.
const OWN_TABLE: &str = "inet atomos_broken";

/// A breaker's own table at a device, where what leaves it is dropped after
/// every other hook: the last a packet socket's frame passes.
const ANSWERS_TABLE: &str = "netdev atomos_broken";

/// DHCP's server port, as a claim writes it: on the network it serves, the
/// prober asks it as a client does, never by a scan.
const DHCP_SERVER: Port = Port::udp(67);

/// A network's name, which is its device's: a word of the characters a
/// device's name has.
fn named(network: &str) -> Result<String, String> {
    if network.is_empty()
        || !network
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        return Err(format!("{network:?} is no network's name"));
    }
    Ok(network.to_owned())
}

/// A network's device, as nft takes it: in quotes.
fn device(network: &str) -> Result<String, String> {
    named(network).map(|name| format!("'\"{name}\"'"))
}

/// What arrives from a network that a breaker matches: a port, or an echo
/// -- the one way through the machine that is no port (Q-255).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Arriving {
    /// What is asked at a port.
    Port(Port),
    /// An echo request.
    Echo,
}

impl Arriving {
    /// As nft matches it: `tcp dport 22`, `icmp type echo-request`.
    fn matched(self) -> String {
        match self {
            Self::Port(port) => format!("{} dport {}", port.protocol.word(), port.number),
            Self::Echo => "icmp type echo-request".to_owned(),
        }
    }
}

/// The daemon's listener, each connection taken and closed; and each
/// answered in plaintext first.
const LISTENS: &str = "listen";
const LISTENS_IN_CLEAR: &str = "listen --in-clear";

/// A port that is to be closed, answered after all, whatever else listens
/// there: what arrives from the network at it turned to one of the
/// breaker's own, let in, and answered -- a service that holds the port and
/// answers nobody from there would leave it closed. What answers is
/// `listens`, the daemon's own listener ([`LISTENS`]).
fn answered_after_all(network: &str, asked: Arriving, listens: &str) -> Result<ByItsKind, String> {
    let device = device(network)?;
    let matched = asked.matched();
    let protocol = match asked {
        Arriving::Port(port) => port.protocol.word(),
        // An echo, which the kernel answers itself once the ruleset lets it
        // in.
        Arriving::Echo => {
            return Ok(ByItsKind::Scripted {
                breaks: format!(
                    "{SAVE_RULESET} && nft insert rule inet atomos input \
                     iifname {device} {matched} accept"
                ),
                mends: PUT_BACK_RULESET.to_owned(),
            });
        }
    };
    Ok(ByItsKind::Scripted {
        breaks: format!(
            "{SAVE_RULESET} && nft add table {OWN_TABLE} && nft add \
             chain {OWN_TABLE} prerouting '{{ type nat hook prerouting priority -100; }}' \
             && nft add rule {OWN_TABLE} prerouting iifname {device} {matched} redirect \
             to :{ANSWERING} && nft insert rule inet atomos input iifname {device} \
             {protocol} dport {ANSWERING} accept && systemd-run --quiet \
             --unit=atomos-broken-listen /usr/lib/atomos/atomos-testd {listens} 0.0.0.0 \
             {protocol}/{ANSWERING}"
        ),
        mends: format!(
            "(systemctl stop atomos-broken-listen.service 2>/dev/null || true) && nft add \
             table {OWN_TABLE} && nft delete table {OWN_TABLE} && {PUT_BACK_RULESET}"
        ),
    })
}

/// Kea's answers on `network` dropped as they leave the network's device,
/// from 67, at nftables' `egress` hook in a table of the breaker's own. Kea
/// hears a client on a packet socket, which a frame reaches before `tc` and
/// nftables' ingress and input do (measurement 0095): what it is asked
/// cannot be dropped on its way in, and what it answers leaves by the
/// device's egress.
fn answers_dropped(network: &str) -> Result<ByItsKind, String> {
    let name = named(network)?;
    Ok(ByItsKind::Scripted {
        breaks: format!(
            "nft add table {ANSWERS_TABLE} && nft add chain {ANSWERS_TABLE} egress '{{ type \
             filter hook egress device \"{name}\" priority 0; }}' && nft add rule \
             {ANSWERS_TABLE} egress udp sport 67 drop"
        ),
        mends: format!("nft delete table {ANSWERS_TABLE}"),
    })
}

/// How the prober's kinds are broken, from the claim's own fields -- none
/// for a claim of another kind: a port
/// or a route dropped in a table of the breaker's own -- or, where a TLS
/// handshake or a page is asked for, refused with a reset, which the client
/// hears at once where a drop leaves it waiting out its patience; one atomos
/// refuses let in ahead of atomos's rules, and the ruleset as it was put
/// back; an address answered for by a proxy entry -- each with the outcome
/// its fault makes of the claim (M3.226): a question dropped on its way
/// meets no answer, one refused with a reset or whose connection is closed
/// on it a refusal, and what is to be turned away let in or answered for
/// another answer.
pub(super) fn by_check(check: &Check) -> Option<Result<(ByItsKind, Outcome), String>> {
    match asked_of_the_machine(check) {
        Ok(None) => between_networks(check).transpose(),
        broken => broken.transpose(),
    }
}

/// What a rule of the breaker's own table at `hook` does to what `matched`
/// matches: `verdict`.
fn ended(hook: &str, matched: &str, verdict: &str) -> ByItsKind {
    ByItsKind::Scripted {
        breaks: format!(
            "nft add table {OWN_TABLE} && nft add chain {OWN_TABLE} {hook} '{{ type filter hook \
             {hook} priority 0; }}' && nft add rule {OWN_TABLE} {hook} {matched} {verdict}"
        ),
        mends: format!("nft delete table {OWN_TABLE}"),
    }
}

/// What `matched` matches at `hook`, dropped on its way: no answer.
fn dropped(hook: &str, matched: &str) -> (ByItsKind, Outcome) {
    (ended(hook, matched, "drop"), Outcome::Silent)
}

/// A connection to `port` on `network`, refused with a reset on its way in:
/// a refusal, which the client hears at once.
fn refused(network: &str, port: u16) -> Result<(ByItsKind, Outcome), String> {
    Ok((
        ended(
            "input",
            &format!("iifname {} tcp dport {port}", device(network)?),
            "reject with tcp reset",
        ),
        Outcome::Refused,
    ))
}

/// The other fault of a claim that one fault alone does not show able to
/// fail, planted once the first is mended: a port that is to speak TLS
/// answered in plaintext, which is another answer, where the first turned
/// the asker away. None where a kind has one fault.
pub(super) fn another(check: &Check) -> Option<Result<(ByItsKind, Outcome), String>> {
    match check {
        Check::Encrypted {
            network,
            port,
            answered: true,
            ..
        } => Some(
            answered_after_all(network, Arriving::Port(*port), LISTENS_IN_CLEAR)
                .map(|fault| (fault, Outcome::Otherwise)),
        ),
        _ => None,
    }
}

/// What is to be turned away let in, or answered for: another answer.
fn otherwise(fault: ByItsKind) -> (ByItsKind, Outcome) {
    (fault, Outcome::Otherwise)
}

/// [`by_check`] of the kinds asked of the machine itself: a port, a route
/// through it, a page, a certificate, a clock, an address it leases.
fn asked_of_the_machine(check: &Check) -> Result<Option<(ByItsKind, Outcome)>, String> {
    Ok(Some(match check {
        // DHCP on the network it serves, which the prober asks as a
        // client asks: Kea hears that client on a packet socket, before
        // any rule on the way in does (measurement 0095), so its answers
        // are dropped on their way out, as an address is.
        Check::PortReachableFrom { network, on, port } if *port == DHCP_SERVER && network == on => {
            (answers_dropped(network)?, Outcome::Silent)
        }
        // Dropped as it arrives, before anything decides where it goes:
        // a port the machine answers on itself. And a connection timed,
        // dropped the same: none is made in time.
        Check::PortReachableFrom { network, port, .. }
        | Check::Latency {
            network,
            port,
            answered: true,
            ..
        } => dropped(
            "prerouting",
            &format!(
                "iifname {} {}",
                device(network)?,
                Arriving::Port(*port).matched()
            ),
        ),
        // A port that is to be closed, answered by the breaker's own.
        Check::PortNotReachableFrom { network, port, .. } => {
            otherwise(answered_after_all(network, Arriving::Port(*port), LISTENS)?)
        }
        // A port that is to speak TLS, answered by the breaker's own, which
        // takes each connection and closes it with the client's hello
        // unanswered: the asker turned away, nothing said in the clear --
        // and, as its other fault ([`another`]), answered in plaintext.
        Check::Encrypted {
            network,
            port,
            answered: true,
            ..
        } => (
            answered_after_all(network, Arriving::Port(*port), LISTENS)?,
            Outcome::Refused,
        ),
        // What answers: one port more than the test names, answered by
        // the breaker's own -- or, turned round, the first it names.
        Check::Exposed {
            network,
            answered: true,
            ..
        } => otherwise(answered_after_all(
            network,
            Arriving::Port(Port::tcp(ANSWERING)),
            LISTENS,
        )?),
        Check::Exposed {
            network,
            ports,
            answered: false,
            ..
        } => {
            let first = ports.first().ok_or("no port is named")?;
            otherwise(answered_after_all(
                network,
                Arriving::Port(*first),
                LISTENS,
            )?)
        }
        Check::RoutesFrom { from, to } | Check::ForwardsPort { from, to, .. } => dropped(
            "forward",
            &format!("iifname {} oifname {}", device(from)?, device(to)?),
        ),
        // A page and a certificate: what asks for them refused on its
        // way in, at the port each answers on -- where nothing gets
        // through, nothing is answered. A node of a page's answer is
        // asked of the page.
        Check::Page(PageFrom {
            network,
            url,
            answered: true,
            ..
        }) => {
            let port = crate::page::Page::of(url)
                .map(|page| page.port)
                .ok_or_else(|| format!("{url:?} is no page"))?;
            refused(network, port)?
        }
        Check::Certified(CertFrom {
            network,
            port,
            answered: true,
            ..
        })
        | Check::TlsAudited(TlsFrom { network, port, .. }) => refused(network, *port)?,
        // A clock and an address: what asks for them dropped on its way
        // in, at the port each answers on.
        Check::Clocked {
            network,
            answered: true,
            ..
        } => dropped(
            "input",
            &format!("iifname {} udp dport 123", device(network)?),
        ),
        // An address: what the server answers dropped as it leaves.
        Check::Leased {
            network,
            answered: true,
            ..
        } => (answers_dropped(network)?, Outcome::Silent),
        _ => return Ok(None),
    }))
}

/// [`by_check`] of the kinds asked between networks or of an address: an
/// echo, a way through, a proxy entry.
fn between_networks(check: &Check) -> Result<Option<(ByItsKind, Outcome)>, String> {
    Ok(Some(match check {
        Check::Echoed {
            from,
            to,
            answered: true,
        } => dropped(
            "forward",
            &format!(
                "iifname {} oifname {} icmp type echo-request",
                device(from)?,
                device(to)?
            ),
        ),
        Check::Echoed {
            from,
            to,
            answered: false,
        } => otherwise(ByItsKind::Scripted {
            breaks: format!(
                "{SAVE_RULESET} && nft insert rule inet atomos forward \
                     iifname {} oifname {} icmp type echo-request accept",
                device(from)?,
                device(to)?
            ),
            mends: PUT_BACK_RULESET.to_owned(),
        }),
        // An echo, broken as a port is, by the prober's word for it
        // (Q-255): dropped on its way in where it is answered, and let in
        // ahead of atomos's rules, for the kernel to answer, where it is
        // not.
        Check::EchoAnswered {
            network,
            answered: true,
        } => dropped(
            "prerouting",
            &format!("iifname {} {}", device(network)?, Arriving::Echo.matched()),
        ),
        Check::EchoAnswered {
            network,
            answered: false,
        } => otherwise(answered_after_all(network, Arriving::Echo, LISTENS)?),
        // Let through -- and forwarded at all, on a machine that forwards
        // nothing, where a rule alone lets nothing cross: a machine on two
        // networks of other people's.
        Check::DoesNotRouteFrom { from, to, .. } => otherwise(ByItsKind::Scripted {
            breaks: format!(
                "cat {FORWARDING} > {SAVED_FORWARDING} && cat {REDIRECTS} > {SAVED_REDIRECTS} \
                 && echo 1 > {FORWARDING} && {SAVE_RULESET} && nft insert rule inet atomos \
                 forward iifname {} oifname {} accept",
                device(from)?,
                device(to)?
            ),
            mends: format!(
                "{PUT_BACK_RULESET} && cat {SAVED_FORWARDING} > {FORWARDING} && cat \
                 {SAVED_REDIRECTS} > {REDIRECTS} && rm {SAVED_FORWARDING} {SAVED_REDIRECTS}"
            ),
        }),
        Check::AnswersFor {
            network,
            address,
            answered: false,
        } => {
            let address: std::net::Ipv4Addr = address
                .parse()
                .map_err(|_| format!("{address:?} is no address"))?;
            // The kernel answers a proxy entry only for an address whose
            // way is through another device than the question came in on.
            let network = named(network)?;
            otherwise(ByItsKind::Scripted {
                breaks: format!(
                    "ip route add {address}/32 dev lo && ip neigh add proxy {address} dev \
                         {network}"
                ),
                mends: format!(
                    "ip neigh del proxy {address} dev {network} && ip route del {address}/32 \
                         dev lo"
                ),
            })
        }
        _ => return Ok(None),
    }))
}

#[cfg(test)]
mod tests {
    use atomos_port::Port;

    use super::super::ByItsKind;
    use super::super::tests::by_its_kind;
    use super::{Arriving, DHCP_SERVER};

    #[test]
    fn what_arrives_is_matched_as_nft_matches_it_from_its_type() {
        // Equivalence classes: a TCP port, a UDP port, the echo; oracle:
        // nft's own words for each match (nft(8), "PAYLOAD EXPRESSIONS").
        // DHCP's server port is the type's, compared as one -- never a
        // string a claim's writer could spell another way.
        assert_eq!(Arriving::Port(Port::tcp(22)).matched(), "tcp dport 22");
        assert_eq!(Arriving::Port(Port::udp(123)).matched(), "udp dport 123");
        assert_eq!(Arriving::Echo.matched(), "icmp type echo-request");
        assert_eq!(DHCP_SERVER, Port::udp(67));
        assert_ne!(DHCP_SERVER, Port::tcp(67));
    }

    #[test]
    fn what_the_prober_asks_is_broken_from_the_claim_s_own_fields_and_mended() {
        let planned = |kind: &str, fields: &[&str]| match by_its_kind(kind, fields) {
            Ok((ByItsKind::Scripted { breaks, mends }, _)) => (breaks, mends),
            other => panic!("{kind}: {other:?}"),
        };
        let (breaks, mends) = planned("port-open", &["private", "tcp/22", "private"]);
        assert!(
            breaks.ends_with(
                "nft add rule inet atomos_broken prerouting iifname '\"private\"' tcp dport 22 \
                 drop"
            ),
            "{breaks}"
        );
        assert_eq!(mends, "nft delete table inet atomos_broken");
        let (breaks, mends) = planned("port-closed", &["uplink", "udp/123", "private"]);
        assert!(
            breaks.contains(
                "nft add rule inet atomos_broken prerouting iifname '\"uplink\"' udp dport 123 \
                 redirect to :47391"
            ) && breaks.contains(
                "nft insert rule inet atomos input iifname '\"uplink\"' udp dport 47391 accept"
            ) && breaks.ends_with("atomos-testd listen 0.0.0.0 udp/47391"),
            "{breaks}"
        );
        // The listener the breaker starts, read by the daemon's tree.
        let started: Vec<&str> = breaks.split(' ').collect();
        assert_eq!(
            crate::program::tests::reached(&started, "/usr/lib/atomos/atomos-testd"),
            ["listen"]
        );
        assert!(
            mends.ends_with(
                "nft add table inet atomos_broken && nft delete table inet atomos_broken && { \
                 echo 'add table inet atomos'; echo 'delete table inet atomos'; cat \
                 /run/atomos-broken.nft; } | nft -f -"
            ),
            "{mends}"
        );
        let (breaks, mends) = planned("no-route", &["guests", "private"]);
        assert!(
            breaks.ends_with("iifname '\"guests\"' oifname '\"private\"' accept"),
            "{breaks}"
        );
        // Forwarded at all for the moment, and as it was again -- and then
        // the redirects, which forwarding put back off turns on.
        assert!(
            breaks.starts_with(
                "cat /proc/sys/net/ipv4/ip_forward > /run/atomos-broken-forwarding && cat \
                 /proc/sys/net/ipv4/conf/all/accept_redirects > /run/atomos-broken-redirects \
                 && echo 1 > /proc/sys/net/ipv4/ip_forward && "
            ),
            "{breaks}"
        );
        assert!(
            mends.ends_with(
                "cat /run/atomos-broken-forwarding > /proc/sys/net/ipv4/ip_forward && cat \
                 /run/atomos-broken-redirects > /proc/sys/net/ipv4/conf/all/accept_redirects \
                 && rm /run/atomos-broken-forwarding /run/atomos-broken-redirects"
            ),
            "{mends}"
        );
        let (breaks, _) = planned(
            "http",
            &[
                "office",
                "office",
                "https://wiki.example.org/health",
                "200",
                "10",
                "GET",
                "-",
                "-",
                "-",
            ],
        );
        assert!(
            breaks.ends_with("iifname '\"office\"' tcp dport 443 reject with tcp reset"),
            "{breaks}"
        );
        let (breaks, mends) = planned("echoed", &["office", "uplink"]);
        assert!(
            breaks
                .ends_with("iifname '\"office\"' oifname '\"uplink\"' icmp type echo-request drop"),
            "{breaks}"
        );
        assert_eq!(mends, "nft delete table inet atomos_broken");
        let (breaks, _) = planned("not-echoed", &["voice", "uplink"]);
        assert!(
            breaks.ends_with(
                "iifname '\"voice\"' oifname '\"uplink\"' icmp type echo-request accept"
            ),
            "{breaks}"
        );
        let (breaks, mends) = planned("answers-not-for", &["office", "192.0.2.9"]);
        assert_eq!(
            breaks,
            "ip route add 192.0.2.9/32 dev lo && ip neigh add proxy 192.0.2.9 dev office"
        );
        assert_eq!(
            mends,
            "ip neigh del proxy 192.0.2.9 dev office && ip route del 192.0.2.9/32 dev lo"
        );
    }

    #[test]
    fn nothing_reaches_the_shell_as_more_than_a_name_a_port_or_an_address() {
        for (kind, fields) in [
            ("port-open", &["a b", "tcp/22", "a"][..]),
            ("port-open", &["private", "tcp/22; reboot", "private"][..]),
            ("answers-not-for", &["office", "192.0.2.9; reboot"][..]),
        ] {
            assert!(by_its_kind(kind, fields).is_err(), "{kind} {fields:?}");
        }
    }

    #[test]
    fn what_an_operator_s_test_asks_from_outside_is_broken_at_its_port() {
        let planned = |kind: &str, fields: &[&str]| match by_its_kind(kind, fields) {
            Ok((ByItsKind::Scripted { breaks, mends }, _)) => (breaks, mends),
            other => panic!("{kind}: {other:?}"),
        };
        for (kind, fields, matched) in [
            (
                "tls",
                &["office", "office", "wiki.example", "8443"][..],
                "tcp dport 8443 reject with tcp reset",
            ),
            (
                "tls-audited",
                // As the claim writes it: the network, the name, the
                // network whose address is audited, the port, what it
                // speaks, and whether the project excepts the name.
                &["office", "vault.example", "office", "4460", "nts", "strict"][..],
                "tcp dport 4460 reject with tcp reset",
            ),
            (
                "tls-audited",
                &[
                    "office",
                    "gw.office.example",
                    "office",
                    "853",
                    "dot",
                    "strict",
                ][..],
                "tcp dport 853 reject with tcp reset",
            ),
            ("clocked", &["office", "office"][..], "udp dport 123 drop"),
        ] {
            let (breaks, _) = planned(kind, fields);
            assert!(
                breaks.ends_with(&format!("iifname '\"office\"' {matched}")),
                "{kind}: {breaks}"
            );
        }
        // An address, by the server's answers at the device they leave by:
        // Kea hears its clients before any rule does (measurement 0095).
        assert_eq!(
            planned("leased", &["office", "192.168.10.0/24"]),
            (
                "nft add table netdev atomos_broken && nft add chain netdev atomos_broken egress \
                 '{ type filter hook egress device \"office\" priority 0; }' && nft add rule \
                 netdev atomos_broken egress udp sport 67 drop"
                    .to_owned(),
                "nft delete table netdev atomos_broken".to_owned()
            )
        );
        assert!(by_its_kind("leased", &["a b", "any"]).is_err());
        // DHCP on the network it serves, as the prober asks it -- a client
        // of the network's own -- broken where Kea's answers leave: a drop
        // on the way in is one its packet socket never sees, and the claim
        // held while broken (stage 3 at 4ddb22d9). From another network it
        // is a port as any other.
        assert_eq!(
            planned("port-open", &["office", "udp/67", "office"]),
            planned("leased", &["office", "any"])
        );
        let (breaks, _) = planned("port-open", &["guests", "udp/67", "office"]);
        assert!(
            breaks.ends_with("prerouting iifname '\"guests\"' udp dport 67 drop"),
            "{breaks}"
        );
        assert!(by_its_kind("port-open", &["a b", "udp/67", "a b"]).is_err());
        // What answers: an answer where none is to be, and a connection
        // closed with nothing said where TLS is to be spoken.
        for (kind, fields, answered) in [
            (
                "exposed",
                &["office", "office", "tcp/443"][..],
                "tcp dport 47391",
            ),
            (
                "exposed-not",
                &["office", "office", "tcp/23,udp/69"][..],
                "tcp dport 23",
            ),
            (
                "encrypted",
                &["office", "office", "tcp/8443"][..],
                "tcp dport 8443",
            ),
        ] {
            let (breaks, _) = planned(kind, fields);
            assert!(
                breaks.contains(&format!(
                    "prerouting iifname '\"office\"' {answered} redirect"
                )),
                "{kind}: {breaks}"
            );
        }
    }

    /// Verifies: M3.226. Technique: partition. Oracle: specification
    /// (docs/boot/testd.md: closed on, a refusal; then answered in
    /// plaintext, another answer; every other kind has one fault).
    #[test]
    fn a_port_that_speaks_tls_is_broken_by_a_close_and_then_by_plaintext() {
        let check = |kind: &str, fields: &[&str]| {
            crate::program::tests::read("a:b", kind, fields)
                .expect("a claim of its kind")
                .check
        };
        let fields = ["office", "office", "tcp/8443"];
        let Ok((ByItsKind::Scripted { breaks, mends }, closed)) = by_its_kind("encrypted", &fields)
        else {
            panic!("a script");
        };
        let Some(Ok((
            ByItsKind::Scripted {
                breaks: clear,
                mends: cleared,
            },
            plaintext,
        ))) = super::another(&check("encrypted", &fields))
        else {
            panic!("another script");
        };
        assert_eq!(
            (closed, plaintext),
            (super::Outcome::Refused, super::Outcome::Otherwise)
        );
        assert!(breaks.contains("atomos-testd listen 0.0.0.0 "), "{breaks}");
        assert_eq!(
            clear,
            breaks.replace("atomos-testd listen ", "atomos-testd listen --in-clear ")
        );
        assert_eq!(cleared, mends);
        assert!(matches!(
            super::another(&check("encrypted", &["a b", "office", "tcp/8443"])),
            Some(Err(_))
        ));
        assert!(super::another(&check("encrypted-not", &fields)).is_none());
        assert!(super::another(&check("port-closed", &["office", "tcp/8443", "office"])).is_none());
    }

    /// Technique: partition. Oracle: specification.
    ///
    /// A page the breaker cannot find the port of is said to be no page.
    ///
    /// The cases: a URL of a scheme no page is served by.
    ///
    /// Decided by: `Page::of`, http and https alone.
    #[test]
    fn a_page_of_no_scheme_a_page_is_served_by_is_no_page() {
        assert_eq!(
            by_its_kind(
                "http",
                &[
                    "lan",
                    "lan",
                    "ftp://a.example/",
                    "200",
                    "5",
                    "GET",
                    "-",
                    "-",
                    "-"
                ]
            )
            .map(|_| ()),
            Err("\"ftp://a.example/\" is no page".to_owned())
        );
    }
}
