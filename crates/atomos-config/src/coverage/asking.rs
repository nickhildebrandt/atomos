// SPDX-License-Identifier: Apache-2.0

//! Whether a check asks an item of the surface, by what the check says --
//! the same reading for a test of the project's and for a claim atomos
//! derives, so that two that ask one thing name the same items.
//!
//! - A port is asked by a check that asks it from the network it is reached
//!   from: a port answering or not, a handshake, a latency, a scan, the
//!   SYN proxy, a forged source -- and a page by the port of its URL, a
//!   certificate by its port, an audit of SSH on 22 and of a TLS server on
//!   443, a name by a resolver's `udp/53`, the time by a clock's `udp/123`
//!   (`docs/schema/README.md`, "Where your own assertions fit").
//! - A unit is asked by a check one of whose words names it: a program's
//!   argument, a word of a script.
//! - A path, and a dataset by its mount, is asked by a check one of whose
//!   words names it or a path below it: a file's path, a command's argument.

use super::Item;
use crate::expectations::{Check, NameFrom, PageFrom};
use crate::schema::firewall::{Port, Protocol};

/// Whether `check` asks `item`.
pub(super) fn asks(check: &Check, item: &Item) -> bool {
    match item {
        Item::Port { network, port, .. } => {
            asked_ports(check).is_some_and(|(from, ports)| from == network && ports.asks(*port))
        }
        Item::Unit { unit, .. } => words(check).iter().any(|word| names(word, unit, false)),
        Item::Path { path, .. } | Item::Dataset { path, .. } => {
            words(check).iter().any(|word| names(word, path, true))
        }
    }
}

/// The ports a check asks from a network.
enum Ports {
    /// These.
    These(Vec<Port>),
    /// Every TCP port, and these too: a scan for the ports that answer,
    /// which asks each.
    EveryTcpAnd(Vec<Port>),
}

impl Ports {
    /// Whether `port` is among them.
    fn asks(&self, port: Port) -> bool {
        match self {
            Self::These(ports) => ports.contains(&port),
            Self::EveryTcpAnd(ports) => port.protocol == Protocol::Tcp || ports.contains(&port),
        }
    }
}

/// The network a check asks a port of this machine's from, and the ports
/// it asks; none for a check that asks no port from a network.
fn asked_ports(check: &Check) -> Option<(&str, Ports)> {
    match check {
        Check::PortReachableFrom { network, port, .. }
        | Check::PortNotReachableFrom { network, port, .. }
        | Check::Encrypted { network, port, .. }
        | Check::Latency { network, port, .. }
        | Check::Synproxied { network, port, .. }
        | Check::WindowScaled { network, port, .. }
        | Check::Unspoofed { network, port, .. }
        | Check::BogonRefused { network, port }
        | Check::Proven { network, port }
        | Check::AnsweredAfar { network, port } => Some(one(network, *port)),
        Check::Exposed {
            network,
            ports,
            answered,
            ..
        } => Some((
            network,
            if *answered {
                Ports::EveryTcpAnd(ports.clone())
            } else {
                Ports::These(ports.clone())
            },
        )),
        Check::Page(PageFrom { network, url, .. }) => {
            Some(one(network, Port::tcp(page_port(url)?)))
        }
        Check::Certified(asked) => Some(one(&asked.network, Port::tcp(asked.port))),
        Check::TlsAudited(asked) => Some(one(&asked.network, Port::tcp(asked.port))),
        Check::Audited {
            network, target, ..
        } => Some(one(network, Port::tcp(audited_port(target)?))),
        Check::Resolves(NameFrom { network, .. })
        | Check::Authenticated { network, .. }
        | Check::Unpredictable { network, .. } => Some(one(network, Port::udp(atomos_dns::PORT))),
        Check::Clocked { network, .. } => Some(one(network, Port::udp(123))),
        _ => None,
    }
}

/// The TCP port an auditor asks: 22 for `ssh`, and for a TLS server the
/// port after its name's colon, or 443 -- as `validate` reads the target.
pub(super) fn audited_port(target: &str) -> Option<u16> {
    if target == "ssh" {
        return Some(22);
    }
    crate::schema::address::Site::read(target, 443).map(|site| site.port)
}

/// One port, asked from `network`.
fn one(network: &str, port: Port) -> (&str, Ports) {
    (network, Ports::These(vec![port]))
}

/// The TCP port a page's URL is asked on: the one after its host's colon,
/// or its scheme's -- 80 for `http`, 443 for `https`.
pub(super) fn page_port(url: &str) -> Option<u16> {
    crate::schema::address::Page::read(url).map(|page| page.site.port)
}

/// Every word a check says, as the claims file writes it: its kind and its
/// fields -- a path, a program's arguments, a script.
fn words(check: &Check) -> Vec<String> {
    crate::expectations::wire::fields(check)
}

/// Whether `text` names `name` -- standing alone, not part of a longer name
/// -- or, where `below` is said, a path below it.
fn names(text: &str, name: &str, below: bool) -> bool {
    if name.is_empty() {
        return false;
    }
    text.match_indices(name).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + name.len()..].chars().next();
        !before.is_some_and(|character| of_a_name(character) || character == '/')
            && !after.is_some_and(|character| of_a_name(character) || (character == '/' && !below))
    })
}

/// Whether `character` can be part of a unit's name or a path's component.
fn of_a_name(character: char) -> bool {
    character.is_ascii_alphanumeric() || "._-@:\\".contains(character)
}

/// Whether `path` is `at` or a path below it.
pub(super) fn at_or_below(path: &str, at: &str) -> bool {
    let at = at.trim_end_matches('/');
    path == at
        || path
            .strip_prefix(at)
            .is_some_and(|rest| rest.starts_with('/'))
        || at.is_empty()
}

#[cfg(test)]
mod tests {
    use super::{asks, at_or_below, audited_port, names, page_port};
    use crate::coverage::Item;
    use crate::expectations::{Check, Speaks, TlsFrom};
    use crate::schema::firewall::Port;

    #[test]
    fn a_name_is_named_alone_and_a_path_also_below_it() {
        // Technique: equivalence partitioning over the boundaries of a
        // name in a text: alone, quoted in a script, inside a longer name
        // on either side, and a path below -- each with the answer it is
        // to get. Oracle: a unit's and a path's grammar, whose characters
        // a name ends at.
        for (text, name, below, named) in [
            ("readings.service", "readings.service", false, true),
            (
                "systemctl show 'readings.service' | grep -q x",
                "readings.service",
                false,
                true,
            ),
            ("xreadings.service", "readings.service", false, false),
            ("readings.service2", "readings.service", false, false),
            ("readings.service.d", "readings.service", false, false),
            ("/srv/readings/latest", "/srv/readings", true, true),
            ("/srv/readings/latest", "/srv/readings", false, false),
            ("/srv/readings2", "/srv/readings", true, false),
            ("/mnt/srv/readings", "/srv/readings", true, false),
            ("grep -qxF '/srv/readings'", "/srv/readings", true, true),
            ("anything", "", true, false),
        ] {
            assert_eq!(names(text, name, below), named, "{name} in {text}");
        }
    }

    #[test]
    fn a_page_is_asked_on_the_port_its_url_names_or_its_scheme_s() {
        // Technique: equivalence partitioning over a URL's authority.
        // Oracle: RFC 3986's authority, a port after the host's colon, else
        // the scheme's own (RFC 9110 section 4.2).
        assert_eq!(page_port("http://sensor01.example:8080/latest"), Some(8080));
        assert_eq!(page_port("http://sensor01.example/latest"), Some(80));
        assert_eq!(page_port("https://sensor01.example"), Some(443));
        assert_eq!(page_port("https://sensor01.example?x=1"), Some(443));
        assert_eq!(page_port("ftp://sensor01.example/"), None);
        assert_eq!(page_port("sensor01.example"), None);
        assert_eq!(page_port("http://sensor01.example:0/"), None);
        // An IPv6 literal's colons are never taken for a port's.
        assert_eq!(page_port("http://[2001:db8::1]/latest"), Some(80));
        assert_eq!(page_port("https://[2001:db8::1]:8443/"), Some(8443));
        assert_eq!(page_port("http://2001:db8::1/latest"), None);
    }

    #[test]
    fn an_audit_asks_the_ssh_port_or_a_tls_server_s_after_its_colon() {
        // Technique: equivalence partitioning over an audit's target: ssh,
        // a server by its name alone, by its name and a port, and a port
        // that is no number. Oracle: `tests.audit`'s grammar, the one
        // `validate` holds a target to -- 443 where no port is written.
        for (target, port) in [
            ("ssh", Some(22)),
            ("gw.example.org", Some(443)),
            ("gw.example.org:4460", Some(4460)),
            ("gw.example.org:ntske", None),
            // An IPv6 literal, read as one: its colons are no port's.
            ("[2001:db8::1]", Some(443)),
            ("[2001:db8::1]:4460", Some(4460)),
            ("2001:db8::1", None),
        ] {
            assert_eq!(audited_port(target), port, "{target}");
        }
    }

    #[test]
    fn a_scan_asks_every_tcp_port_and_a_closed_list_or_a_clock_s_keys_only_their_own() {
        // Technique: decision table over the ports a check asks from home --
        // the scan of the ports that answer, the list that is to be closed,
        // the TLS a clock's key exchange speaks -- against a TCP port it
        // names, one it does not, and a UDP port. Oracle: what each check
        // documents it asks (`Check::Exposed`, `Check::TlsAudited`).
        let exposed = |answered| Check::Exposed {
            network: "home".to_owned(),
            on: "home".to_owned(),
            ports: vec![Port::tcp(80)],
            answered,
        };
        let tls = Check::TlsAudited(TlsFrom {
            network: "home".to_owned(),
            on: "home".to_owned(),
            name: "gw.example".to_owned(),
            port: 4460,
            speaks: Speaks::Nts,
            excepted: false,
        });
        let port = |port| Item::Port {
            service: "releases".to_owned(),
            network: "home".to_owned(),
            port,
        };
        for (check, asked, named) in [
            (exposed(true), Port::tcp(80), true),
            (exposed(true), Port::tcp(22), true),
            (exposed(true), Port::udp(53), false),
            (exposed(false), Port::tcp(80), true),
            (exposed(false), Port::tcp(22), false),
            (tls.clone(), Port::tcp(4460), true),
            (tls.clone(), Port::tcp(443), false),
        ] {
            assert_eq!(asks(&check, &port(asked)), named, "{check:?} {asked:?}");
        }
    }

    /// Verifies: M3.384. Technique: partition. Oracle: specification.
    #[test]
    fn a_signed_answer_and_the_unpredictable_questions_ask_the_resolver_s_port() {
        // Technique: equivalence partitioning over the resolver's checks
        // that ask names of it: its port asked, from their network alone.
        // Oracle: each asks the resolver over UDP (docs/boot/testd.md).
        let authenticated = Check::Authenticated {
            network: "home".to_owned(),
            on: "home".to_owned(),
            name: "dane.example".to_owned(),
            kind: crate::expectations::RecordKind::Tlsa,
        };
        let unpredictable = Check::Unpredictable {
            network: "home".to_owned(),
            on: "home".to_owned(),
            zone: "unsigned.example".to_owned(),
            asked: 200,
            ports: 1025..=65535,
        };
        let port = |network: &str, port| Item::Port {
            service: "resolver".to_owned(),
            network: network.to_owned(),
            port,
        };
        for check in [authenticated, unpredictable] {
            assert!(asks(&check, &port("home", Port::udp(53))), "{check:?}");
            assert!(!asks(&check, &port("home", Port::tcp(53))), "{check:?}");
            assert!(!asks(&check, &port("guests", Port::udp(53))), "{check:?}");
        }
    }

    #[test]
    fn a_path_is_at_or_below_another_by_whole_components() {
        // Technique: boundary values of a path against another: the same,
        // a component below, a trailing slash, the root, a sibling that
        // begins alike, and one above. Oracle: POSIX's pathname
        // resolution, component by component.
        for (path, at, below) in [
            ("/srv/work", "/srv/work", true),
            ("/srv/work/releases", "/srv/work", true),
            ("/srv/work/releases", "/srv/work/", true),
            ("/srv/work", "/", true),
            ("/srv/workshop", "/srv/work", false),
            ("/srv", "/srv/work", false),
        ] {
            assert_eq!(at_or_below(path, at), below, "{path} at {at}");
        }
    }
}
