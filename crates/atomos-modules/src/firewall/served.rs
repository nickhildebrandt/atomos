// SPDX-License-Identifier: Apache-2.0

//! What the machine serves, in the ruleset: each opening's accepts, below
//! the state check, each with the reason it is open, and the sets the
//! guards above it count in ([`super::senders`]), with the plain sets of
//! the senders accepted beside them. The parts of the value
//! [`super::ruleset`] assembles.

use atomos_config::ipv6;
use atomos_config::openings::{ECHO, Source};
use atomos_config::schema::Config;
use atomos_modulekit::module::Error;
use atomos_ruleset::rules::make::{self, ACCEPT};
use atomos_ruleset::rules::{Field, Key, Meter, Rule, Set, Term};

use super::senders::{
    HARD, IDLE, SEEN, in_flight, proven_ports, proven_set, refused_for, refused_set, seen_set,
    sender_sets,
};
use super::{
    HELD, Opening, SIXTY_FOUR, destination_port, echo_request, echo_set, forgotten_ports, headed,
    ipv4, is_exposed, sites_group, tunnels,
};

/// The echoes this machine answers: over each link between sites, from
/// its other end to this end's address, whether the link carries (Q-274);
/// the sites' agreement group's ports, to its other seats alone
/// ([`sites_group`]); and on each network it answers an echo on, from a
/// sender the echo's set holds, as an opening is.
fn echoes(config: &Config) -> Result<Vec<Rule>, Error> {
    let mut out = Vec::new();
    for link in &config.links {
        let own = link.address.split('/').next().unwrap_or(&link.address);
        out.push(
            Rule::of(vec![
                make::names(Field::InputInterface, &[link.name.as_str()]),
                make::is(Field::Ipv4Source, &[ipv4(&link.peer.address)?]),
                make::is(Field::Ipv4Destination, &[ipv4(own)?]),
                echo_request(),
                ACCEPT,
            ])
            .headed(format!(
                "The link {} to {}: whether it carries, asked by its other end.",
                link.name, link.peer.name
            )),
        );
    }
    out.extend(sites_group(config)?);
    for network in atomos_config::openings::echoed(config) {
        // From a sender the echo's set holds, as an opening is.
        out.extend(headed(
            config
                .interfaces(network)
                .into_iter()
                .map(|device| {
                    Rule::of(vec![
                        make::names(Field::InputInterface, &[device.name.as_str()]),
                        echo_request(),
                        make::update(
                            format!("{}{SEEN}", echo_set(network)),
                            Field::Ipv4Source,
                            None,
                        ),
                        ACCEPT,
                    ])
                })
                .collect(),
            &format!("An echo, from what {network} is."),
        ));
    }
    Ok(out)
}

/// The openings as they appear in the ruleset -- and, over each link between
/// sites, the one thing its other end may ask this machine itself: whether
/// the link carries, an echo from its address there to this end's (Q-274).
pub(super) fn written(config: &Config, openings: &[Opening]) -> Result<Vec<Rule>, Error> {
    let mut out = echoes(config)?;
    let mut network = "";
    for opening in openings {
        let mut rules = Vec::new();
        let within = atomos_config::openings::within(config, &opening.from);
        // Accepted by recording the sender in a plain set beside the
        // ceiling's (`seen_set`): a ceiling's set that is full takes no new
        // sender, and its rule then matches nothing -- an accept of its own
        // would let every new sender past uncounted. A full plain set fails
        // the update, and the accept with it, so a full set refuses the
        // senders it has no room for until the ones it holds have been quiet
        // for `IDLE`. Not a lookup in the ceiling's set: one whose elements
        // carry a limit matches nothing at all (the behaviour oracle,
        // `a_client_of_a_served_network_is_answered_through_the_ruleset`).
        // The update stands after the port, where a claim's needle ends
        // (`firewall:within`).
        //
        // Not on the network the internet reaches into: there a sender is
        // added on its first packet, before any handshake, and one who
        // forges source addresses fills a set in under a second -- a full
        // set that refused would take every public service away for as
        // long as the forging went on. There a full set stops counting and
        // the service goes on; on any other network a forger is local, and
        // the set refuses.
        let exposed = is_exposed(config, &opening.from);
        let set = &opening.flood.set;
        let (seen_ipv4, seen_ipv6) = match opening.flood.limit.by {
            Source::Address => (
                make::update(format!("{set}{SEEN}"), Field::Ipv4Source, None),
                over_ipv6(config, opening).then(|| {
                    let seen = format!("{set}{SIXTY_FOUR}{SEEN}");
                    if opening.flood.by_prefix {
                        make::update_by_prefix(seen, Field::Ipv6Source, 64, None)
                    } else {
                        make::update(seen, Field::Ipv6Source, None)
                    }
                }),
            ),
            Source::Hardware => (
                make::update(format!("{set}{SEEN}"), Field::HardwareSource, None),
                None,
            ),
        };
        let peer = opening.peer.as_deref().map(ipv4).transpose()?;
        let port = make::port(destination_port(opening.protocol), opening.port);
        for device in reached_over(config, opening) {
            let on = make::names(Field::InputInterface, &[device.as_str()]);
            if exposed {
                // Below the SYN proxy's threshold, and so what a client of a
                // port under no flood is accepted by; above it, the proxy
                // hands the handshake on over the loopback. The backup's
                // endpoint, which the proxy never answers, from its one
                // address alone, as on any network.
                let mut terms = vec![on];
                terms.extend(peer.map(|peer| make::is(Field::Ipv4Source, &[peer])));
                terms.extend([port.clone(), ACCEPT]);
                rules.push(Rule::of(terms).commented(opening.because.clone()));
                continue;
            }
            let (from_ipv4, from_ipv6) = match (peer, &within) {
                (Some(peer), _) => (Some(make::is(Field::Ipv4Source, &[peer])), None),
                (None, Some(subnet)) => (
                    Some(make::is(Field::Ipv4Source, &[ipv4(subnet)?])),
                    Some(make::is(
                        Field::Ipv6Source,
                        &[tunnels::addresses(atomos_ip_address::IPV6_LINK_LOCAL)],
                    )),
                ),
                (None, None) => (None, None),
            };
            let mut terms = vec![on.clone()];
            terms.extend(from_ipv4);
            terms.extend([port.clone(), seen_ipv4.clone(), ACCEPT]);
            rules.push(Rule::of(terms).commented(format!(
                "{}{}",
                opening.because,
                if within.is_some() && opening.peer.is_none() {
                    ", from the network's own subnet"
                } else {
                    ""
                }
            )));
            // Over IPv6 where it may be on (A-6). One peer is one IPv4
            // address: nothing of IPv6 is accepted from it.
            if let Some(seen) = seen_ipv6.as_ref().filter(|_| opening.peer.is_none()) {
                let mut terms = vec![on];
                terms.extend(from_ipv6);
                terms.extend([port.clone(), seen.clone(), ACCEPT]);
                rules.push(Rule::of(terms).commented(format!(
                    "the same, over IPv6{}",
                    if within.is_some() {
                        ", from its link's neighbours"
                    } else {
                        ""
                    }
                )));
            }
        }
        if opening.from == network {
            out.extend(rules);
        } else {
            network = &opening.from;
            out.extend(headed(
                rules,
                &format!("What may be reached from {network}, and nothing else."),
            ));
        }
    }
    Ok(out)
}

/// The interfaces an opening is reached over: its network's -- but the
/// wire's alone for what is counted by hardware, which is DHCP, asked before
/// a client has an address: a peer has its address from its file, and no
/// hardware address for the tunnel to count by.
pub(super) fn reached_over(config: &Config, opening: &Opening) -> Vec<String> {
    config
        .interfaces(&opening.from)
        .into_iter()
        .filter(|device| device.wired || opening.flood.limit.by == Source::Address)
        .map(|device| device.name)
        .collect()
}

/// The sets the openings' ceilings count in, declared once for the whole
/// table.
pub(super) fn sets(config: &Config, openings: &[Opening]) -> Vec<Set> {
    let mut out = Vec::new();
    // And one per opening, which is where a rate limit keeps its count. These
    // are written rather than declared by anybody: §12 says every service is
    // rate limited and that nobody has to switch it on.
    // A set two openings count in -- one port opened to each other member of
    // a cluster -- is declared once.
    let mut declared = std::collections::BTreeSet::new();
    for opening in openings {
        if !declared.insert(opening.flood.set.as_str()) {
            continue;
        }
        out.extend(sender_sets(config, opening));
    }
    // And three for each port the SYN proxy answers, whatever way each
    // handshake came by (`proven`): its handshakes counted once proven, at
    // the ceiling and at what may be in flight past it, and the addresses
    // refused for a while for having passed the ceiling.
    for (port, proven) in proven_ports(openings, &forgotten_ports(config)) {
        let limit = proven.limit;
        let mut counted = Set::new(proven_set(port), Key::Ipv4).commented(format!(
            "On every way the SYN proxy answers tcp/{port}: {}, counted per handshake it \
             handed on at {}.",
            limit.counts,
            limit.nft(),
        ));
        counted.size = Some(HELD);
        out.push(IDLE.on(counted));
        if !proven.remembered {
            continue;
        }
        let mut flight =
            Set::new(format!("{}{HARD}", proven_set(port)), Key::Ipv4).commented(format!(
                "The same, at {}: past it, what one address has in flight is dropped.",
                in_flight(&limit).nft()
            ));
        flight.size = Some(HELD);
        out.push(IDLE.on(flight));
        let mut refused = Set::new(refused_set(port), Key::Ipv4).commented(
            "The addresses that passed the first a moment ago: refused at their SYN until it \
             has given its burst back.",
        );
        refused.size = Some(HELD);
        out.push(refused_for(&limit).on(refused));
    }
    for network in atomos_config::openings::echoed(config) {
        let mut echo = Set::new(echo_set(network), Key::Ipv4).commented(format!(
            "On {network}: {}, counted per packet: {}.",
            ECHO.counts,
            ECHO.nft()
        ));
        echo.size = Some(HELD);
        out.push(IDLE.on(echo));
        out.push(seen_set(&echo_set(network), Key::Ipv4));
    }
    out
}

/// Whether `opening` is accepted over IPv6 as well: counted by its
/// sender's address, on a network IPv6 may be on ([`ipv6::permitted_on`],
/// A-6) -- the same opening in both families, with the same narrowing.
pub(super) fn over_ipv6(config: &Config, opening: &Opening) -> bool {
    opening.flood.limit.by == Source::Address && ipv6::permitted_on(config, &opening.from)
}

/// How an IPv6 sender to `opening` is counted, as the rule's meter keys
/// it, and what that is called: by its address, as every client of the
/// network it joins shares one /64 and a count by it would let one client
/// use up every other's allowance -- but for an opening counted by the
/// prefix ([`Flood::by_prefix`]), where a client of the network holding
/// many addresses is the greater harm: the receiver's, whose administrator
/// has IPv4 beside it.
pub(super) fn ipv6_sender(
    opening: &Opening,
    set: String,
    meter: Option<Meter>,
) -> (Term, &'static str) {
    ipv6_counted(opening, Field::Ipv6Source, set, meter)
}

/// How an IPv6 address `field` reads -- the sender's, `ip6 saddr`, or the
/// one an answer goes to, `ip6 daddr` -- is counted for `opening` in `set`,
/// as the rule's update keys it, and what that is called: as
/// [`ipv6_sender`] says.
pub(super) fn ipv6_counted(
    opening: &Opening,
    field: Field,
    set: String,
    meter: Option<Meter>,
) -> (Term, &'static str) {
    if opening.flood.by_prefix {
        (
            make::update_by_prefix(set, field, 64, meter),
            ipv6_per(opening),
        )
    } else {
        (make::update(set, field, meter), ipv6_per(opening))
    }
}

/// What an IPv6 sender to `opening` is counted per, as a person says it
/// ([`ipv6_sender`]).
pub(super) fn ipv6_per(opening: &Opening) -> &'static str {
    if opening.flood.by_prefix {
        "/64, as one host may take any number of addresses of it"
    } else {
        "address, the network's clients sharing one /64"
    }
}

/// The key an opening's sender is counted by over IPv4.
pub(super) fn sender_key(by: Source) -> Key {
    match by {
        Source::Address => Key::Ipv4,
        Source::Hardware => Key::Ether,
    }
}
