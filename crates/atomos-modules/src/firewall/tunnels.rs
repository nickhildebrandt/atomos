// SPDX-License-Identifier: Apache-2.0

//! What the machine's tunnels carry, as parts of the ruleset's value: each
//! tunnel's prefixes leaving by it alone (attack-r7-1), and what each link
//! between sites (Q-274) forwards both ways.

use core::net::IpAddr;

use atomos_config::schema::Config;
use atomos_ip_address::Prefix;
use atomos_modulekit::module::Error;
use atomos_ruleset::rules::make::{self, ACCEPT, COUNTER, DROP};
use atomos_ruleset::rules::{Field, Interval, Rule};

/// What every tunnel of the machine carries leaving by that tunnel alone,
/// the same rules first in the `forward` chain and in the `output` chain
/// (attack-r7-1, `TunnelVision`, CVE-2024-3661): a packet to a prefix a
/// tunnel carries, forwarded from a client or sent by this machine, is
/// dropped on every other link -- before a conversation's packets are let
/// through, so that one begun through the tunnel goes nowhere else either.
/// The tunnel's table, asked before `main`, routes them into the tunnel
/// while it is up; while it is not -- before the vault answers its key
/// (decision 0032), while its profile is down or restarted -- a DHCP
/// lease's route or a way out's default would take them out in the clear,
/// and this is what holds then. Built from the one list the tunnel's
/// routes are ([`Config::carried`]), loaded before anything brings a
/// network up, and the same before and after the atomos Network Manager
/// takes the links over. Nothing for a machine with no tunnel. `also` names
/// the links besides the tunnel a packet may leave by: in `output`, `lo`,
/// which what the machine sends to its own address on a tunnel's network
/// leaves by, as a network of its own holds the machine's address. And
/// each tunnel's own `beside` -- the pods' tunnel's, the bridge a member's
/// pods are on and their own interfaces --: a name that ends in `*`, the
/// start of names, is a term of its own, as nftables matches no such name
/// in a set.
///
/// # Errors
///
/// [`Error::Unsupported`] for a tunnel that carries an IPv6 prefix, which
/// no tunnel of a configuration the coherence check takes does.
pub(super) fn carried(config: &Config, also: &[&str]) -> Result<Vec<Rule>, Error> {
    let mut out = Vec::new();
    for tunnel in config.carried() {
        if tunnel.prefixes.is_empty() {
            continue;
        }
        let prefixes = ipv4s(&tunnel.prefixes)?;
        let (started, mut named): (Vec<&str>, Vec<&str>) = also
            .iter()
            .copied()
            .chain(tunnel.beside.iter().map(String::as_str))
            .partition(|link| link.ends_with('*'));
        named.push(&tunnel.interface);
        let mut terms = vec![
            make::is(Field::Ipv4Destination, &prefixes),
            make::not_names(Field::OutputInterface, &named),
        ];
        for start in started {
            terms.push(make::not_names(Field::OutputInterface, &[start]));
        }
        terms.extend([COUNTER, DROP]);
        out.push(Rule::of(terms).headed(format!(
            "What the tunnel {} carries leaves by it alone.",
            tunnel.interface
        )));
    }
    Ok(out)
}

/// What each link between sites (Q-274) forwards, pushed to `out`: each
/// network the link names of this end to each it names of the other, and
/// back -- a connection opened either way, on every port, its answers let
/// back by the connection table -- by address, as the tunnel lets in
/// nothing else from the other end. A network the link does not name
/// crosses in neither direction (realuse-r12-1). One rule a network each
/// way, as `nft` lists what [`atomos_config::project::LinkEnd::forwarding`]
/// says, so that the claim's breaker takes out the rule written.
///
/// # Errors
///
/// [`Error::Unsupported`] for a network of the other end that is no IPv4
/// prefix, which the project's reading writes none of.
pub(super) fn links_forwarding(config: &Config, out: &mut Vec<Rule>) -> Result<(), Error> {
    for link in &config.links {
        let theirs = carried_by(&link.name, &link.peer.ranges())?;
        let mut heading = Some(format!(
            "The link {} to {}: the networks it names, both ways, and nothing else.",
            link.name, link.peer.name
        ));
        for own in &link.sends {
            for range in &theirs {
                let there = Rule::of(vec![
                    make::names(Field::InputInterface, &[own]),
                    make::names(Field::OutputInterface, &[&link.name]),
                    make::is(Field::Ipv4Destination, core::slice::from_ref(range)),
                    ACCEPT,
                ]);
                out.push(super::crossing::headed(there, &mut heading));
                out.push(Rule::of(vec![
                    make::names(Field::InputInterface, &[&link.name]),
                    make::names(Field::OutputInterface, &[own]),
                    make::is(Field::Ipv4Source, core::slice::from_ref(range)),
                    ACCEPT,
                ]));
            }
        }
    }
    Ok(())
}

/// The addresses `prefix` covers, as the interval of their numbers.
pub(super) fn addresses(prefix: Prefix) -> Interval {
    let (number, bits) = match prefix.address() {
        IpAddr::V4(address) => (u128::from(u32::from(address)), 32),
        IpAddr::V6(address) => (u128::from(address), 128),
    };
    let free = bits - u32::from(prefix.length()).min(bits);
    let host = if free == 0 {
        0
    } else {
        u128::MAX >> (128 - free)
    };
    Interval {
        first: number & !host,
        last: number | host,
    }
}

/// The networks `carries` of the other end of the link `link`, as their
/// intervals.
///
/// # Errors
///
/// [`Error::Unsupported`] where one is no IPv4 prefix, which the project's
/// reading writes none of.
fn carried_by(link: &str, carries: &[String]) -> Result<Vec<Interval>, Error> {
    make::ipv4s(carries).ok_or_else(|| Error::Unsupported {
        module: super::ID,
        problem: format!(
            "the link {link} carries {}, of which one is no IPv4 network",
            carries.join(", ")
        ),
    })
}

/// Each of `prefixes` as [`ipv4`] takes it.
fn ipv4s(prefixes: &[Prefix]) -> Result<Vec<Interval>, Error> {
    prefixes.iter().map(|prefix| ipv4(*prefix)).collect()
}

/// `prefix`'s addresses, of IPv4's alone: what `ip daddr` compares.
fn ipv4(prefix: Prefix) -> Result<Interval, Error> {
    if prefix.address().is_ipv6() {
        return Err(Error::Unsupported {
            module: super::ID,
            problem: format!("a tunnel carries the IPv6 prefix {prefix}, which IPv4's rules hold"),
        });
    }
    Ok(addresses(prefix))
}

#[cfg(test)]
mod tests {
    use core::net::{IpAddr, Ipv4Addr};

    use atomos_ip_address::Prefix;
    use atomos_ruleset::rules::Interval;

    use super::{addresses, carried_by, ipv4s};

    /// Verifies: REQ-FIREWALL-206. Technique: error guessing -- an IPv6
    /// prefix among a tunnel's, a word of no network among a link's.
    /// Oracle: specification (refused, said, never left out of the rule).
    #[test]
    fn a_tunnel_s_ipv6_prefix_and_a_link_s_word_of_no_network_are_refused() {
        let network = Prefix::block(IpAddr::V4(Ipv4Addr::new(10, 42, 0, 0)), 16);
        assert_eq!(ipv4s(&[network]).ok(), Some(vec![addresses(network)]));
        let error =
            ipv4s(&[network, atomos_ip_address::IPV6_LINK_LOCAL]).expect_err("IPv6's prefix");
        let said = atomos_error::said(&error);
        assert!(
            said.contains("a tunnel carries the IPv6 prefix fe80::/10"),
            "{said}"
        );
        let carries = ["10.42.0.0/16".to_owned(), "no-network".to_owned()];
        assert_eq!(
            carried_by("site-b", &carries[..1]).ok(),
            Some(vec![addresses(network)])
        );
        let error = carried_by("site-b", &carries).expect_err("a word of no network");
        let said = atomos_error::said(&error);
        assert!(
            said.contains("the link site-b carries 10.42.0.0/16, no-network, of which one"),
            "{said}"
        );
    }

    #[test]
    fn a_prefix_covers_its_network_s_addresses() {
        let network = Prefix::block(IpAddr::V4(Ipv4Addr::new(10, 42, 0, 0)), 16);
        assert_eq!(
            addresses(network),
            Interval {
                first: 0x0a2a_0000,
                last: 0x0a2a_ffff,
            }
        );
        let host = Prefix::host(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(addresses(host), Interval::of(0x0a00_0001));
        assert_eq!(
            addresses(atomos_ip_address::IPV6_LINK_LOCAL),
            Interval {
                first: 0xfe80 << 112,
                last: (0xfe80 << 112) | (u128::MAX >> 10),
            }
        );
    }
}
