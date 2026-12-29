// SPDX-License-Identifier: Apache-2.0

//! How the prober's kinds are broken on a running machine: what it asks
//! of a network -- a port, a route, a page, a clock, an address -- dropped,
//! refused or answered after all in a table of the breaker's own, or let in
//! ahead of atomos's rules, each mended by taking the breaker's own away or
//! putting atomos's ruleset back as it was. Which of these breaks a claim
//! is [`super::by_its_kind`]'s to say, by the claim's kind and its typed
//! fields; what each does is said here.

use atomos_port::Port;

use super::ByItsKind;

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
pub(super) const ANSWERING: u16 = 47_391;

/// The table of a breaker's own, beside atomos's: what it drops there is
/// dropped whatever atomos's own chains say, and taking the table away puts
/// everything back.
const OWN_TABLE: &str = "inet atomos_broken";

/// A breaker's own table at a device, where what leaves it is dropped after
/// every other hook: the last a packet socket's frame passes.
const ANSWERS_TABLE: &str = "netdev atomos_broken";

/// DHCP's server port: on the network it serves, the prober asks it as a
/// client does, never by a scan.
pub(super) const DHCP_SERVER: Port = Port::udp(67);

/// What a breaker turns away on its way in, or lets in after all: a port,
/// or an echo, which is none (Q-255).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Arriving {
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

/// A port that is to be closed, answered after all, whatever else listens
/// there: what arrives from the network at it turned to one of the
/// breaker's own, let in, and answered -- a service that holds the port and
/// answers nobody from there would leave it closed. An echo, which the
/// kernel answers itself, let in ahead of atomos's rules.
pub(super) fn answered_after_all(network: &str, asked: Arriving) -> Result<ByItsKind, String> {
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
             --unit=atomos-broken-listen /usr/lib/atomos/atomos-testd listen 0.0.0.0 \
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
pub(super) fn answers_dropped(network: &str) -> Result<ByItsKind, String> {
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

/// What arrives from `network` -- at a port, or an echo -- dropped as it
/// arrives, before anything decides where it goes, in a table of the
/// breaker's own: a port the machine answers on itself, and a connection
/// timed, of which none is made in time.
pub(super) fn dropped_on_arrival(network: &str, asked: Arriving) -> Result<ByItsKind, String> {
    Ok(dropped(
        "prerouting",
        &format!("iifname {} {}", device(network)?, asked.matched()),
    ))
}

/// What `network` asks at the UDP port `port` dropped on its way in, at the
/// input hook: a clock's.
pub(super) fn dropped_at_input(network: &str, port: Port) -> Result<ByItsKind, String> {
    Ok(dropped(
        "input",
        &format!(
            "iifname {} {}",
            device(network)?,
            Arriving::Port(port).matched()
        ),
    ))
}

/// What crosses from `from` to `to` -- everything, or an echo -- dropped
/// on its way through.
pub(super) fn dropped_crossing(from: &str, to: &str, echo: bool) -> Result<ByItsKind, String> {
    let crossing = format!("iifname {} oifname {}", device(from)?, device(to)?);
    Ok(dropped(
        "forward",
        &if echo {
            format!("{crossing} {}", Arriving::Echo.matched())
        } else {
            crossing
        },
    ))
}

/// What `matched` at `hook` dropped, in a table of the breaker's own, and
/// the table taken away again.
fn dropped(hook: &str, matched: &str) -> ByItsKind {
    ByItsKind::Scripted {
        breaks: format!(
            "nft add table {OWN_TABLE} && nft add chain {OWN_TABLE} {hook} '{{ type filter hook \
             {hook} priority 0; }}' && nft add rule {OWN_TABLE} {hook} {matched} drop"
        ),
        mends: format!("nft delete table {OWN_TABLE}"),
    }
}

/// What asks at TCP `port` from `network` refused with a reset on its way
/// in: the client hears it at once, where a drop would leave it waiting out
/// its patience -- a page, a certificate, a TLS server audited.
pub(super) fn refused(network: &str, port: u16) -> Result<ByItsKind, String> {
    Ok(ByItsKind::Scripted {
        breaks: format!(
            "nft add table {OWN_TABLE} && nft add chain {OWN_TABLE} input '{{ type filter hook \
             input priority 0; }}' && nft add rule {OWN_TABLE} input iifname {} tcp dport {port} \
             reject with tcp reset",
            device(network)?
        ),
        mends: format!("nft delete table {OWN_TABLE}"),
    })
}

/// An echo from `from` to `to`, which atomos does not let cross, let
/// through ahead of atomos's rules, and the ruleset put back as it was.
pub(super) fn echo_let_through(from: &str, to: &str) -> Result<ByItsKind, String> {
    Ok(ByItsKind::Scripted {
        breaks: format!(
            "{SAVE_RULESET} && nft insert rule inet atomos forward \
             iifname {} oifname {} {} accept",
            device(from)?,
            device(to)?,
            Arriving::Echo.matched()
        ),
        mends: PUT_BACK_RULESET.to_owned(),
    })
}

/// Everything from `from` to `to` let through -- and forwarded at all, on a
/// machine that forwards nothing, where a rule alone lets nothing cross: a
/// machine on two networks of other people's. Forwarding and the redirects
/// its change turns on put back as they were.
pub(super) fn let_through(from: &str, to: &str) -> Result<ByItsKind, String> {
    Ok(ByItsKind::Scripted {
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
    })
}

/// `address`, which the machine is not to answer for on `network`, answered
/// for by a proxy entry there.
pub(super) fn answered_for(network: &str, address: &str) -> Result<ByItsKind, String> {
    let address: std::net::Ipv4Addr = address
        .parse()
        .map_err(|_| format!("{address:?} is no address"))?;
    // The kernel answers a proxy entry only for an address whose way is
    // through another device than the question came in on.
    let network = named(network)?;
    Ok(ByItsKind::Scripted {
        breaks: format!(
            "ip route add {address}/32 dev lo && ip neigh add proxy {address} dev {network}"
        ),
        mends: format!(
            "ip neigh del proxy {address} dev {network} && ip route del {address}/32 dev lo"
        ),
    })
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
            Ok(ByItsKind::Scripted { breaks, mends }) => (breaks, mends),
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
        // Nothing that would reach a shell as more than a name, a port or an
        // address: a port that is none no claim's line holds -- its reader
        // refuses it -- and a name or an address the breaker refuses.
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
            Ok(ByItsKind::Scripted { breaks, mends }) => (breaks, mends),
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
                &["office", "vault.example", "office", "4460", "nts"][..],
                "tcp dport 4460 reject with tcp reset",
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
        // What answers: an answer where none is to be, and one in the clear.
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
}
