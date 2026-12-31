// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `firewall` block.
//!
//! Almost all of these are negative, and that is the point. "Everything not
//! written is denied" is a sentence until something checks it, and checking it
//! means trying every ordered pair of networks the file declares — not only
//! the ones a route mentions.
//!
//! Three networks make six ordered pairs, of which typically one or two are
//! permitted. The other four or five are what catch a ruleset that grew a
//! hole.
//!
//! atomos's own resolver, DHCP server and time service get claims of their
//! own, and they follow the matrix rather than overriding it. Unbound is one
//! process on several interfaces, not a resolver per network, so a client on
//! `A` reaches the resolver serving `B` exactly when `A` to `B` is permitted.
//!
//! That is the whole rule, and it is derived in both directions: where the
//! matrix permits, the service answers; where it does not, it must not. The
//! port number itself is protected by nothing, because a number is not a
//! service — a user is free to run their own on 53.

use std::collections::BTreeSet;
use std::net::Ipv4Addr;

use atomos_ip_address::Family;

use super::{
    Argv, Breaker, Check, Expectation, Level, Origin, Outcome, Scripted, Why, kernel_setting,
    quoted, request_taken, setting_written,
};
use crate::filtering::{RECEIVE_BUFFER_ASKED, WINDOW_SCALE};
use crate::machine::Subsystem;
use crate::openings::Counting;
use crate::schema::Config;
use crate::schema::firewall::{
    Connections, Port, Protocol, RULESET_FILE, RULESET_UNIT, Rated, Route, Way,
    network_concurrent_set, network_limit, network_new_set, nft_named_limit, parse_port,
    peer_attempts_set, route_limit,
};
use crate::schema::networks::{Fixed, Isolation, Network, Role, Served};

/// The services atomos runs on a network it provides, each by the port a
/// client there asks it on -- the resolver, the same over TLS (Q-634), and
/// the clock -- and each claimed where it is served there
/// ([`Network::served`], roadmap M3.172).
///
/// DHCP is deliberately absent from the cross-network half: it is not routed
/// at all, by anybody, so "reachable from another network" is not a state it
/// can be in and a claim about it would be noise.
const CORE_SERVICES: &[(&str, Port, Served)] = &[
    ("resolver", Port::udp(atomos_dns::PORT), Served::Dns),
    ("resolver_tls", Port::tcp(atomos_dns::TLS_PORT), Served::Dns),
    ("ntp", Port::udp(crate::schema::time::NTP), Served::Ntp),
];

/// DHCP's server port, the one the firewall opens it on.
const DHCP: u16 = crate::openings::DHCP_PORT;

/// One claim per ordered pair, plus the ports and rates and the standing
/// promises.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();

    for from in &config.networks {
        for to in &config.networks {
            if from.name.value == to.name.value {
                continue;
            }
            // Two ways out (Q-272) are joined by the internet, whatever the
            // machine forwards: a host on one reaches the other without it,
            // as the prober's world joins them -- so whether the machine
            // itself forwards between them is nothing a host on either can
            // tell. The forward chain drops it all the same, no route naming
            // either as `from` (Q-336).
            if from.is_way_out() && to.is_way_out() {
                continue;
            }
            out.push(routing(config, &from.name.value, &to.name.value));
        }
    }

    for route in &config.firewall.routes {
        out.extend(narrowing(route));
    }
    for network in &config.networks {
        if let Some(rated) = network.rated() {
            let name = network.name.value.as_str();
            out.extend(limited(
                ("firewall:network_rate", name),
                ["networks.rate", "networks.upload", "networks.download"],
                rated,
                |way| network_limit(name, way),
            ));
        }
    }
    out.extend(clients(config));
    out.extend(reached_apart(config));
    out.extend(core_services(config));
    out.extend(echoes(config));
    out.extend(protocols(config));
    out.extend(within_the_subnet(config));
    out.extend(ceilings(config));
    out.extend(opening_limits(config));
    out.extend(proven(config));
    out.extend(answering(config));
    out.extend(flood_and_forgery(config));
    out.extend(reputation(config));
    out.extend(resolver_walled(config));
    if let Some(first) = config.networks.first() {
        out.push(Expectation {
            breaker: Breaker::Unbreakable(
                Why::Elsewhere,
                "what crossed the wires is the run's capture, read once every round is over: \
                 the reading is shown to find plaintext by its own tests, with frames made \
                 for them",
            ),
            id: super::traffic::CLAIM.to_owned(),
            level: Level::Four,
            origin: Origin::placed("networks.name", &first.name),
            check: Check::WiresEncrypted(declared_traffic(config)),
        });
    }
    if !config.networks.is_empty() {
        out.push(before_the_network(config));
    }
    out
}

/// Each opening's limit per source (§12, Q-036), as the running machine's
/// ruleset holds it: the opening's rule counts its sources in a set of its
/// own, at the ceiling the opening carries, matched as the terse listing
/// ([`RULESET`]) prints it back. Broken by the opening's rules taken out.
///
/// Verifies: STD-SEC-53
/// Class: P.
fn opening_limits(config: &Config) -> Vec<Expectation> {
    let openings = crate::openings::openings(config);
    // Each opening of each network, which every opening is reached from.
    let mut out: Vec<Expectation> = config
        .networks
        .iter()
        .flat_map(|network| {
            openings
                .iter()
                .filter(move |opening| opening.network() == network.name.value)
                .map(move |opening| (network, opening))
        })
        .map(|(network, opening)| {
            let counting = opening.limit().counting;
            let key = opening.limit().by.nft();
            // A handshake's sender WireGuard has answered is counted on the
            // answers instead: the count of what arrives asks the set of
            // them first.
            let then = match counting {
                Counting::HandshakeBegunOrAnswered => " ip saddr != @",
                Counting::EveryPacket | Counting::CompletedConnection | Counting::NewFlow => {
                    " update @"
                }
            };
            let rule = format!(
                "iifname \"{}\" {} dport {}{}{then}",
                opening.network(),
                opening.protocol().word(),
                opening.port(),
                counting.counted(Family::Ipv4)
            );
            let limit = format!(
                "{{ {key} limit rate over {} }}{}",
                opening.limit().nft(),
                counting.refused()
            );
            let (id, argv) = Scripted::FirewallLimit.claim(
                &format!(
                    "{}/{}/{}",
                    opening.network(),
                    opening.protocol().word(),
                    opening.port()
                ),
                vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "{} | grep -F -- {} | grep -qF -- {}{}",
                        RULESET.join(" "),
                        quoted(&rule),
                        quoted(&limit),
                        rest_of_the_count(opening)
                    ),
                ],
            );
            Expectation {
                breaker: without_rules("input", &rule),
                id,
                level: Level::Two,
                origin: Origin::placed("networks.name", &network.name),
                check: Check::CommandSucceeds { argv },
            }
        })
        .collect();
    // Several openings on one port -- the backup's endpoint for each of its
    // sources -- share one rule's limit: one claim of it. The openings of a
    // network come in order of their protocol and port.
    out.dedup_by(|one, other| one.id == other.id);
    out
}

/// Each sender's ceiling spent by nothing sent in its name (attack-r9-1),
/// asked by the prober at its own address: on each network's SSH opening
/// the SYN proxy does not answer -- the TCP opening with the lowest
/// ceiling, which a counter of SYNs would let a forger spend with the
/// fewest -- and at each `WireGuard` port the
/// prober stands as a device of, one whose pair the test world holds or
/// the test's own (Q-251). Broken by the count line the ruleset had before
/// -- each SYN counted, or each initiation from an answered address --
/// put first in the input chain, at a ceiling far below the opening's
/// ([`SPENT`]); mended by the table put back, which takes its set away.
///
/// Verifies: REQ-FIREWALL-210, REQ-FIREWALL-223
/// Class: P.
fn proven(config: &Config) -> Vec<Expectation> {
    /// The ceiling a broken count holds a sender to: one a minute and five
    /// at once, so that what is sent in the sender's name has spent it for
    /// the whole of its seconds. At the opening's own ceiling 60 a second
    /// still went through, and by chance the device's own handshake among
    /// them: the claim then held while broken, rightly, once in two asks
    /// (2027-01-01). Five at once, as the device's handshake before the
    /// flood is counted too. In a set of its own: an element of the
    /// opening's set keeps the limit it was made with.
    const SPENT: &str = "1/minute burst 5 packets";
    let openings = crate::openings::openings(config);
    let mut out: Vec<Expectation> = Vec::new();
    for network in &config.networks {
        for opening in openings
            .iter()
            .filter(|opening| opening.network() == network.name.value)
        {
            let asked = match opening.of() {
                // Where the SYN proxy answers, its cookie and `proven`
                // count the connection, and its answer to the client is no
                // sign of what the ruleset counts.
                crate::openings::Of::Ssh => !crate::filtering::is_proxied(config, opening),
                crate::openings::Of::WireGuard(joined) => config
                    .wireguard
                    .iter()
                    .filter(|access| access.network.value == *joined)
                    .any(|access| {
                        access
                            .peers
                            .value
                            .iter()
                            .any(|peer| super::wireguard::the_test_world_s(joined, peer))
                            || super::wireguard::the_tests_device(config, access).is_some()
                    }),
                _ => false,
            };
            if !asked {
                continue;
            }
            let (protocol, port) = (opening.protocol(), opening.port());
            let counting = opening.limit().counting;
            let now = format!(
                "iifname \"{}\" {} dport {port}{}",
                opening.network(),
                protocol.word(),
                counting.counted(Family::Ipv4)
            );
            let key = opening.limit().by.nft();
            let set = format!(
                "add set inet atomos broken {{ typeof {key}; flags dynamic,timeout; timeout 10m; }}"
            );
            let before = format!(
                "iifname \"{}\" {} dport {port}{} update @broken {{ {key} limit rate \
                 over {SPENT} }} drop",
                opening.network(),
                protocol.word(),
                // Each SYN, as each flow's first packet is counted.
                match counting {
                    Counting::HandshakeBegunOrAnswered => counting.counted(Family::Ipv4),
                    _ => Counting::NewFlow.counted(Family::Ipv4),
                }
            );
            out.push(Expectation {
                breaker: Breaker::Commands {
                    breaks: format!(
                        "{SAVE} && nft list chain inet atomos input | grep -qF -- {} && nft {} \
                         && nft insert rule inet atomos input {}",
                        quoted(&now),
                        quoted(&set),
                        quoted(&before)
                    ),
                    mends: PUT_BACK.to_owned(),
                    outcome: atomos_test_world::answer::Outcome::Otherwise,
                },
                id: format!(
                    "firewall:proven/{}/{}/{port}",
                    opening.network(),
                    protocol.word()
                ),
                level: Level::Four,
                origin: Origin::placed("networks.name", &network.name),
                check: Check::Proven {
                    network: opening.network().to_owned(),
                    port: match protocol {
                        Protocol::Tcp => Port::tcp(port),
                        Protocol::Udp => Port::udp(port),
                    },
                },
            });
        }
    }
    out.dedup_by(|one, other| one.id == other.id);
    out
}

/// The rest of `opening`'s claim, beside the rule that counts what
/// arrives. Where it counts connections: the rule that drops the rest of a
/// connection refused over the ceiling, and the guard of the connection
/// table -- the handshakes each address may begin
/// ([`crate::openings::HANDSHAKES_BEGUN`], as many at once as
/// [`crate::openings::Opening::handshakes_begun_at_once`] says) -- with the
/// rule that counts and drops those begun past it. Where a `WireGuard`
/// handshake is counted: what the output chain counts of the answers to
/// each address, and its record of the addresses answered, without which an
/// answered sender would have no ceiling at all (review 1 of attack-r9-1),
/// and what it counts of the cookie replies to each, without which a forger
/// would have any number of them sent to an answered one.
/// Nothing elsewhere.
fn rest_of_the_count(opening: &crate::openings::Opening) -> String {
    let (network, port) = (opening.network(), opening.port());
    let listing = RULESET.join(" ");
    let has = |rule: &str| format!(" && {listing} | grep -qF -- {}", quoted(rule));
    let has_both = |rule: &str, then: &str| {
        format!(
            " && {listing} | grep -F -- {} | grep -qF -- {}",
            quoted(rule),
            quoted(then)
        )
    };
    match opening.limit().counting {
        Counting::CompletedConnection => {
            let past = crate::openings::mark_bits(crate::openings::HANDSHAKE_PAST_THE_GUARD);
            let refused = crate::openings::mark_bits(crate::openings::CONNECTION_REFUSED);
            [
                has(&format!(
                    "iifname \"{network}\" tcp dport {port} ct mark & {refused} == {refused} drop"
                )),
                has_both(
                    &format!("iifname \"{network}\" tcp dport {port} ct state new update @"),
                    &format!(
                        "{{ ip saddr limit rate over {}/second burst {} packets }} ct mark set ct \
                         mark | {past}",
                        crate::openings::HANDSHAKES_BEGUN,
                        opening.handshakes_begun_at_once()
                    ),
                ),
                has_both(
                    &format!(
                        "iifname \"{network}\" tcp dport {port} ct mark & {past} == {past} counter \
                         name"
                    ),
                    " drop",
                ),
            ]
            .concat()
        }
        Counting::HandshakeBegunOrAnswered => {
            let answer = format!(
                "udp sport {port} {} update @",
                crate::openings::HANDSHAKE_ANSWERED
            );
            [
                has_both(
                    &answer,
                    &format!(
                        ".answers {{ ip daddr limit rate over {} }} drop",
                        opening.limit().nft()
                    ),
                ),
                has_both(&answer, ".answered { ip daddr }"),
                has_both(
                    &format!(
                        "udp sport {port} {} update @",
                        crate::openings::COOKIE_REPLIED
                    ),
                    &format!(
                        ".cookies {{ ip daddr limit rate over {} }} drop",
                        opening.limit().nft()
                    ),
                ),
            ]
            .concat()
        }
        Counting::EveryPacket | Counting::NewFlow => String::new(),
    }
}

/// What the configuration declares of the machine's traffic, for the
/// classification of its wires ([`super::traffic`]): the protocol it
/// answers in on each port it opens, by what the opening is for, and how it
/// asks for names -- its own resolver over TLS, a declared upstream and the
/// project's resolvers with no exemption (STD-SEC-59, Q-634), or one a
/// network it joins names where it runs none ([`Config::resolution`]) --
/// and the links it provides, by its own address on each: a wire's, never
/// a tunnel's, whose peers are reached over another network.
fn declared_traffic(config: &Config) -> super::traffic::Declared {
    use super::traffic::{Declared, NamesAsked, Speaks};
    use crate::schema::dns::Resolution;
    let mut answers: Vec<(Port, Speaks)> = crate::openings::openings(config)
        .iter()
        .map(|opening| {
            (
                Port {
                    protocol: opening.protocol(),
                    number: opening.port(),
                },
                Speaks::of(opening.of(), opening.protocol()),
            )
        })
        .collect();
    answers.sort();
    answers.dedup();
    let names = match config.resolution() {
        Resolution::Local(_) => NamesAsked::OverTls,
        Resolution::Assigned | Resolution::Absent => NamesAsked::OfTheNetwork,
    };
    let provides = config
        .provided_links()
        .map(|(_, fixed)| (fixed.host(), fixed.prefix()))
        .collect();
    Declared {
        answers,
        names,
        provides,
    }
}

/// What is dropped or proxied before the connection tracker, asked from
/// the networks ([`crate::filtering`]): the SYN proxy on each port it
/// answers, under a flood, and the window scale it announces, the
/// listener's own; a source forged as another network's on each network
/// this machine serves; a bogon on a network the internet reaches into at
/// an address of this machine's that the internet routes to; each tunnel's
/// loose reverse path -- and what the connection tracker is told, on every
/// machine.
fn flood_and_forgery(config: &Config) -> Vec<Expectation> {
    let proxied = proxied_to_the_prober(config);
    let exposed: Vec<(&Network, _)> = config
        .networks
        .iter()
        .filter_map(|network| Some((network, network.marked_exposed()?)))
        .collect();
    let mut out = Vec::new();
    for (network, internet) in &exposed {
        for opening in proxied
            .iter()
            .filter(|opening| opening.network == network.name.value)
        {
            out.push(Expectation {
                // The SYN kept from the tracker no longer: the port is then
                // answered by nothing that offers the proxy's one byte.
                breaker: without_rules("early", "notrack"),
                id: format!("firewall:synproxy/{}/{}", opening.network, opening.port),
                level: Level::Four,
                origin: Origin::placed("networks.internet", internet),
                check: Check::Synproxied {
                    network: opening.network.clone(),
                    port: Port::tcp(opening.port),
                    scale: WINDOW_SCALE,
                    crowd: crowd(config, opening),
                },
            });
            out.push(Expectation {
                // A larger buffer a program may ask for: the listener's
                // scale then grows past the proxy's.
                breaker: Breaker::Commands {
                    breaks: setting_written(RECEIVE_BUFFER_MOST, &LARGER_BUFFER.to_string()),
                    mends: setting_written(RECEIVE_BUFFER_MOST, &RECEIVE_BUFFER_ASKED.to_string()),
                    outcome: atomos_test_world::answer::Outcome::Otherwise,
                },
                id: format!("firewall:window_scale/{}/{}", opening.network, opening.port),
                level: Level::Four,
                origin: Origin::placed("networks.internet", internet),
                check: Check::WindowScaled {
                    network: opening.network.clone(),
                    port: Port::tcp(opening.port),
                    scale: WINDOW_SCALE,
                },
            });
        }
    }
    out.extend(unspoofed(config));
    out.extend(answered_afar(config));
    // The first port proxied there, on a network whose address, written,
    // is one the internet routes to: elsewhere the filter steps aside.
    for (network, _) in &exposed {
        let name = &network.name.value;
        let reachable = network
            .address
            .value
            .fixed()
            .is_some_and(|fixed| atomos_ip_address::globally_reachable(fixed.host().into()));
        let first = proxied.iter().find(|opening| opening.network == *name);
        let (true, Some(opening)) = (reachable, first) else {
            continue;
        };
        out.push(Expectation {
            breaker: without_rules("input", "@bogons"),
            id: format!("firewall:bogons/{name}"),
            level: Level::Four,
            origin: Origin::placed("networks.address", &network.address),
            check: Check::BogonRefused {
                network: name.clone(),
                port: Port::tcp(opening.port),
            },
        });
    }
    out.extend(tracking(config));
    out
}

/// What the firewall drops by the threat feeds and narrows to countries
/// (decision 0092), asked of the running machine: each feed it drops by
/// fetched, kept, loaded into its set -- the set holding the feed's canary,
/// which the loader adds to every version believed -- and the set dropped
/// by in the forward chain; each set of countries loaded from a database
/// believed or the image's floor, and filled from the floor by the ruleset
/// itself before the loader runs; and where the project takes no feed of
/// addresses or networks, no set of a feed's in the ruleset.
fn reputation(config: &Config) -> Vec<Expectation> {
    use atomos_feeds::sets;

    let mut out = Vec::new();
    let left_without =
        !config.firewall.routes.is_empty() && crate::threats::blocking(config).is_empty();
    if let (true, Some(threats)) = (left_without, &config.threats) {
        let (id, argv) = Scripted::FirewallBlockedOff.claim(
            "",
            vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "said=$({}) && ! printf '%s\\n' \"$said\" | grep -qF '@blocked.'",
                    RULESET.join(" ")
                ),
            ],
        );
        out.push(Expectation {
            // A feed's set and a rule that drops by it, as a version that
            // fetched one would load.
            breaker: Breaker::Commands {
                breaks: format!(
                    "{SAVE} && nft add set inet atomos blocked.broken '{{ type \
                     ipv4_addr; flags interval; }}' && nft add rule inet atomos forward ip daddr \
                     @blocked.broken drop"
                ),
                mends: PUT_BACK.to_owned(),
                outcome: Outcome::Otherwise,
            },
            id,
            level: Level::Two,
            origin: Origin::placed("threats", threats),
            check: Check::CommandSucceeds { argv },
        });
    }
    // A machine drops by a feed where a route crosses it: the first one
    // is where it is said.
    let feeds = config
        .firewall
        .routes
        .first()
        .map(|route| (route, crate::threats::blocking(config)));
    for (route, feed) in feeds
        .iter()
        .flat_map(|(route, feeds)| feeds.iter().map(move |feed| (*route, *feed)))
    {
        let set = sets::blocked(feed);
        let canary = sets::canary(feed);
        let origin = Origin::placed("firewall.routes", &route.from);
        out.push(Expectation {
            breaker: Breaker::Commands {
                breaks: format!("nft flush set inet atomos {set}"),
                mends: format!("systemctl start {}.service", crate::threats::SETS),
                outcome: Outcome::Otherwise,
            },
            id: format!("firewall:blocked/{}", feed.word()),
            level: Level::Four,
            origin: origin.clone(),
            check: Check::CommandSucceeds {
                argv: Argv::new(vec![
                    "nft".to_owned(),
                    "get".to_owned(),
                    "element".to_owned(),
                    "inet".to_owned(),
                    "atomos".to_owned(),
                    set.clone(),
                    format!("{{ {canary} }}"),
                ]),
            },
        });
        // The rule that drops, by its counter: the log rule before it names
        // the set too, and its prefix says " drop".
        let dropping = format!(
            "ip daddr @{set} counter name \"dropped.{}\" drop",
            feed.word()
        );
        let (id, argv) = Scripted::FirewallBlockedDropped.claim(
            feed.word(),
            vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "said=$(nft list chain inet atomos forward) && printf '%s\\n' \"$said\" \
                     | grep -qF -- {}",
                    quoted(&dropping)
                ),
            ],
        );
        out.push(Expectation {
            breaker: without_rules(
                "forward",
                &format!("counter name \"dropped.{}\"", feed.word()),
            ),
            id,
            level: Level::Two,
            origin,
            check: Check::CommandSucceeds { argv },
        });
    }
    out.extend(narrowed_to_countries(config));
    out.extend(sets_requested(config));
    out
}

/// That the fetcher's request to fill the firewall's sets again is taken,
/// wherever a unit fills them: for a feed a route drops by, where it is
/// said, or else for a service's countries.
fn sets_requested(config: &Config) -> Option<Expectation> {
    let fetched = crate::threats::fetched(config)?;
    let origin = match config.firewall.routes.first() {
        Some(route) if !fetched.blocked.is_empty() => {
            Origin::placed("firewall.routes", &route.from)
        }
        _ if !fetched.countries.is_empty() => Origin::defaulted("services.countries"),
        _ => return None,
    };
    Some(request_taken(
        crate::threats::SETS,
        atomos_feeds::program::LISTED,
        "firewall:sets/request_taken",
        origin,
    ))
}

/// Each service narrowed to countries: its set claimed filled from a
/// version believed or the image's floor, the ruleset claimed to fill it
/// from the floor by itself -- at a start or a reload, before the loader
/// runs -- and the early chain's rule that drops what comes from outside
/// it.
fn narrowed_to_countries(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    for service in &config.services {
        let Some(first) = service.countries.first() else {
            continue;
        };
        let set = crate::threats::country_set(&crate::threats::countries_of(service));
        let (id, argv) = Scripted::FirewallCountries.claim(
            &service.name.value,
            vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "nft list set inet atomos {set} | grep -q 'elements = ' && ! nft get \
                     element inet atomos {set} '{{ 255.255.255.254 }}' 2>/dev/null"
                ),
            ],
        );
        out.push(Expectation {
            // The set opened to the whole internet, as the first build
            // declared it until the loader ran.
            breaker: Breaker::Commands {
                breaks: format!(
                    "nft flush set inet atomos {set} && nft add element inet atomos {set} '{{ \
                     0.0.0.0/0 }}'"
                ),
                mends: format!("systemctl start {}.service", crate::threats::SETS),
                outcome: Outcome::Otherwise,
            },
            id,
            level: Level::Four,
            origin: Origin::placed("services.countries", first),
            // Loaded, and narrower than the internet: an address no
            // country has, which the whole internet holds.
            check: Check::CommandSucceeds { argv },
        });
        out.push(floored(
            &set,
            &service.name.value,
            Origin::placed("services.countries", first),
        ));
        let name = &service.name.value;
        let counted = format!("counter name \"narrowed.{name}\"");
        let dropping = format!("ip saddr != @{set} {counted} drop");
        let (id, argv) = Scripted::FirewallCountriesNarrowed.claim(
            name,
            vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "said=$(nft list chain inet atomos early) && printf '%s\\n' \"$said\" | \
                     grep -qF -- {}",
                    quoted(&dropping)
                ),
            ],
        );
        out.push(Expectation {
            breaker: without_rules("early", &counted),
            id,
            level: Level::Two,
            origin: Origin::placed("services.countries", first),
            check: Check::CommandSucceeds { argv },
        });
    }
    out
}

/// Where the breaker of [`floored`] puts the declaration it binds over the
/// floor's sets.
const OPENED_DECLARATION: &str = "/run/atomos-broken-countries.nft";

/// That the ruleset as the machine loads it -- at every start and every
/// reload of the firewall, before the loader runs -- fills `set`, the set
/// of countries `service` is narrowed to, from the image's floor and never
/// with the whole internet (decision 0092): the ruleset loaded alone in a
/// network namespace of the claim's own, and the set asked there for
/// elements and for an address no country has. Broken by the declaration
/// before the floor, the whole internet until the loader runs, bound over
/// the floor's sets.
fn floored(set: &str, service: &str, origin: Origin) -> Expectation {
    let floor = atomos_feeds::floor::SETS;
    let (id, argv) = Scripted::FirewallCountriesFloor.claim(
        service,
        vec![
            "unshare".to_owned(),
            "--net".to_owned(),
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "nft -f {RULESET_FILE} && nft list set inet atomos {set} | grep -q \
                 'elements = ' && ! nft get element inet atomos {set} '{{ 255.255.255.254 }}' \
                 2>/dev/null"
            ),
        ],
    );
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "printf 'add element inet atomos {set} {{ 0.0.0.0/0 }}\\n' > {OPENED_DECLARATION} \
                 && mount --bind {OPENED_DECLARATION} {floor}"
            ),
            mends: format!("umount {floor} && rm {OPENED_DECLARATION}"),
            outcome: Outcome::Otherwise,
        },
        id,
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds { argv },
    }
}

/// What the window-scale claim's breaker sets `net.core.rmem_max` to: four
/// times what the scale fits, so that the listener's grows by two.
const LARGER_BUFFER: u64 = 1 << (17 + WINDOW_SCALE);

/// The most a program may ask its socket's receive buffer to hold,
/// `net.core.rmem_max`, by its path under `/proc/sys`.
const RECEIVE_BUFFER_MOST: &str = "net/core/rmem_max";

/// That the firewall filters reverse paths loosely on `tunnel` and nowhere
/// strictly there: its early chain's loose rule names it, and the strict one
/// leaves it out. Broken by the loose rules taken out. Said of what made the
/// tunnel, `origin` -- an access's block or a link's name -- by
/// [`super::wireguard`] and [`super::links`].
pub(super) fn loosely_filtered(tunnel: &str, origin: Origin) -> Expectation {
    let named = quoted(&format!("\"{tunnel}\""));
    let (id, argv) = Scripted::FirewallReversePath.claim(
        tunnel,
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "rules=$(nft list chain inet atomos early) && printf '%s\\n' \"$rules\" | \
                 grep -F ' fib saddr oif missing ' | grep -qF {named} && printf '%s\\n' \
                 \"$rules\" | grep -F ' fib saddr . mark . iif oif missing ' | grep -F 'iifname != ' \
                 | grep -qF {named}"
            ),
        ],
    );
    Expectation {
        breaker: without_rules("early", " fib saddr oif missing "),
        id,
        level: Level::Two,
        origin,
        check: Check::CommandSucceeds { argv },
    }
}

/// A source forged as another network's, sent from each network of the
/// provider's that is no tunnel, to the resolver over TCP, which every
/// such network is answered on -- and from each network the internet
/// reaches into, to the first port the SYN proxy answers there, as an
/// address of the first network this machine provides: a client's of its
/// own, which no packet from the internet carries.
fn unspoofed(config: &Config) -> Vec<Expectation> {
    let wires: Vec<&Network> = config
        .networks
        .iter()
        .filter(|network| !config.is_tunnel(network))
        .collect();
    let mut out = Vec::new();
    // Where its resolver answers the forged question (roadmap M3.172): on
    // a network whose DNS atomos does not serve, nothing answers it.
    for network in wires.iter().filter(|network| network.serves(Served::Dns)) {
        let name = &network.name.value;
        let Some(forged) = wires.iter().find(|other| other.name.value != *name) else {
            continue;
        };
        out.push(Expectation {
            // Reverse paths unfiltered: the ruleset's rules taken out -- the
            // kernel's own filter is off, so nothing else drops it.
            breaker: without_rules("early", "fib saddr"),
            id: format!("firewall:unspoofed/{name}"),
            level: Level::Four,
            origin: Origin::placed("networks.role", &network.role),
            check: Check::Unspoofed {
                network: name.clone(),
                forged: forged.name.value.clone(),
                port: Port::tcp(atomos_dns::PORT),
            },
        });
    }
    let Some(served) = wires
        .iter()
        .find(|network| network.role.value == Role::Provider)
    else {
        return out;
    };
    let proxied = proxied_to_the_prober(config);
    for network in wires
        .iter()
        .filter(|network| network.marked_exposed().is_some())
    {
        let name = &network.name.value;
        let Some(opening) = proxied.iter().find(|opening| opening.network == *name) else {
            continue;
        };
        out.push(Expectation {
            // Reverse paths unfiltered, and bogons let in, which a client's
            // address of a private range is as well: nothing else drops it.
            breaker: without_rules_of(&[("early", "fib saddr"), ("input", "@bogons")]),
            id: format!("firewall:unspoofed/{name}"),
            level: Level::Four,
            origin: Origin::placed("networks.role", &served.role),
            check: Check::Unspoofed {
                network: name.clone(),
                forged: served.name.value.clone(),
                port: Port::tcp(opening.port),
            },
        });
    }
    out
}

/// How many connections one address begins at once beside a flood at
/// the port of `proxied` (`Check::Synproxied`), by the greatest burst of
/// its openings there, which the port's one guard counts: [`crowd_of`].
fn crowd(config: &Config, proxied: &crate::filtering::Proxied) -> u32 {
    let burst = crate::openings::openings(config)
        .iter()
        .filter(|opening| {
            opening.network() == proxied.network
                && opening.protocol() == Protocol::Tcp
                && opening.port() == proxied.port
        })
        .map(|opening| opening.limit().burst.get())
        .max()
        .unwrap_or(0);
    crowd_of(burst)
}

/// The crowd at a port whose ceiling lets one address `burst` at once:
/// twenty where more than twenty, as people behind an office's or a
/// carrier's one address begin them (decision 0465) -- and one where the
/// ceiling is still a person's, SSH's five at once until a bound of
/// `sshd`'s per address is answered (question sshd-1), and the receiver's
/// of pushed versions. The port has one guard whatever way a handshake
/// came by, so each way's claim, asked one after another from the same
/// shared address, takes its crowd and the one after it of the same
/// burst: two of a person's take four of five.
const fn crowd_of(burst: u32) -> u32 {
    if burst > CROWD { CROWD } else { PERSON }
}

/// The connections one address begins at once beside a flood, at a port
/// whose ceiling is sized for an address many share ([`crowd_of`]).
const CROWD: u32 = 20;

/// The same at a port whose ceiling is a person's ([`crowd_of`]).
const PERSON: u32 = 1;

/// The ports the SYN proxy answers on that the prober is answered at: none
/// narrowed to countries, whose rule in the early chain drops the prober's
/// address, which no country holds, before the proxy, the reverse-path
/// check, the forgery's check or the bogons hear of it (decision 0092). The narrowing itself is
/// asked from there ([`super::services`]).
fn proxied_to_the_prober(config: &Config) -> Vec<crate::filtering::Proxied> {
    crate::filtering::proxied(config)
        .into_iter()
        .filter(|opening| {
            crate::threats::narrowed_on(config, &opening.network, Protocol::Tcp, opening.port)
                .is_none()
        })
        .collect()
}

/// That a handshake from afar to the first port the SYN proxy answers on
/// each of several ways out is answered by that way out, whichever is first
/// (Q-272): broken by what arrives by it marked as arriving by the next
/// ([`marked_as_another`]).
fn answered_afar(config: &Config) -> Vec<Expectation> {
    let proxied = proxied_to_the_prober(config);
    let tables: Vec<(&Network, u32)> = config
        .ways_out()
        .into_iter()
        .filter_map(|network| Some((network, network.route_table()?)))
        .collect();
    tables
        .iter()
        .enumerate()
        .filter_map(|(at, (network, _))| {
            let name = &network.name.value;
            let opening = proxied.iter().find(|opening| opening.network == *name)?;
            let priority = network.priority.as_ref()?;
            // The next way out, the first after the last: a priority is
            // written on each of several, never on one alone.
            let (_, next) = tables.get((at + 1) % tables.len())?;
            Some(Expectation {
                breaker: marked_as_another(name, *next),
                id: format!("networks:way_back/{name}"),
                level: Level::Four,
                origin: Origin::placed("networks.priority", priority),
                check: Check::AnsweredAfar {
                    network: name.clone(),
                    port: Port::tcp(opening.port),
                },
            })
        })
        .collect()
}

/// The breaker of `networks:way_back/<way>`: what arrives by `way` marked
/// with `table`, another way out's -- a rule of the early chain's after the
/// one that marks what arrives by each with its own -- so that the
/// reverse-path check asks that way's table, which leads out by it, and
/// drops what came by `way`. The first way out's as much as any: with the
/// mark taken off instead, the check would ask the tables asked of what
/// bears no mark, whose default route is the first's, and bite every way
/// but the first. Mended by atomos's table put back. Its claim meets no
/// answer: the handshake from afar is dropped as it arrives.
fn marked_as_another(way: &str, table: u32) -> Breaker {
    Breaker::Commands {
        breaks: format!(
            "{SAVE} && marking=$(nft -a list chain inet atomos early | grep \
             -F -- {} | sed -n 's/.* # handle \\([0-9]*\\)$/\\1/p') && [ -n \"$marking\" ] && \
             nft add rule inet atomos early position \"$marking\" iifname {} meta mark set \
             {table}",
            quoted(MARKING),
            quoted(&format!("\"{way}\"")),
        ),
        mends: PUT_BACK.to_owned(),
        outcome: Outcome::Silent,
    }
}

/// What the rule that marks what arrives by each of several ways out with
/// its own table holds, as the firewall module writes it.
const MARKING: &str = "meta mark set iifname";

/// atomos's table saved and the rules of `chain` that hold `needle` taken
/// out, by their handles -- mended by the table put back. Its claim meets
/// another answer, as [`without_rules_of`]'s does.
pub(super) fn without_rules(chain: &str, needle: &str) -> Breaker {
    without_rules_of(&[(chain, needle)])
}

/// What fails a claim that this end's network `kept`, which the link
/// `link` does not name, reaches none of the other end's `theirs` (its range
/// `range`): `kept` let through into the tunnel toward it, and its clients'
/// sources translated onto this end's address on the tunnel, which the
/// other end admits as one of the networks the link names -- the
/// misconfiguration the claim stands against (realuse-r12-1). Mended by
/// atomos's table put back, which the chain of the translation is a part
/// of. Its claim meets another answer: the packet crosses.
pub(super) fn smuggled(link: &str, kept: (&str, &str), range: &str) -> Breaker {
    let (kept, subnet) = kept;
    Breaker::Commands {
        breaks: format!(
            "{SAVE} && nft insert rule inet atomos forward iifname '\"{kept}\"' oifname \
             '\"{link}\"' ip daddr {range} accept && nft add chain inet atomos smuggled '{{ \
             type nat hook postrouting priority srcnat; }}' && nft add rule inet atomos \
             smuggled oifname '\"{link}\"' ip saddr {subnet} masquerade"
        ),
        mends: PUT_BACK.to_owned(),
        outcome: Outcome::Otherwise,
    }
}

/// atomos's table saved and, of each chain, the rules that hold its needle
/// taken out, by their handles -- mended by the table put back. Its claim
/// meets another answer: a ruleset without the rules, or what a packet they
/// would have dropped or kept from the tracker is answered with.
fn without_rules_of(chains: &[(&str, &str)]) -> Breaker {
    let taken: Vec<String> = chains
        .iter()
        .map(|(chain, needle)| {
            format!(
                "nft -a list chain inet atomos {chain} | grep -F -- {} | sed -n 's/.* # handle \
                 \\([0-9]*\\)$/\\1/p' | while read -r handle; do nft delete rule inet atomos \
                 {chain} handle \"$handle\" || exit 1; done",
                quoted(needle)
            )
        })
        .collect();
    Breaker::Commands {
        breaks: format!("{SAVE} && {}", taken.join(" && ")),
        mends: PUT_BACK.to_owned(),
        outcome: Outcome::Otherwise,
    }
}

/// The table's claim, `firewall:connection_table`: the kernel holds the
/// size `wanted` works out as `$entries`, and the buckets as many, rounded
/// up to a whole page of them, as the kernel rounds them.
fn table(wanted: &str, origin: Origin) -> Expectation {
    use crate::filtering::CONNECTION_BUCKETS_PER_PAGE;
    let table = "/proc/sys/net/netfilter/nf_conntrack_max";
    let buckets = "/proc/sys/net/netfilter/nf_conntrack_buckets";
    let (id, argv) = Scripted::FirewallConnectionTable.claim(
        "",
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "{wanted}; test \"$(cat {table})\" = \"$entries\" && test \"$(cat \
                 {buckets})\" = \"$(( (entries + {}) / {CONNECTION_BUCKETS_PER_PAGE} * \
                 {CONNECTION_BUCKETS_PER_PAGE} ))\"",
                CONNECTION_BUCKETS_PER_PAGE - 1
            ),
        ],
    );
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("echo 65536 > {table}"),
            mends: format!("{wanted}; echo \"$entries\" > {table}"),
            outcome: Outcome::Otherwise,
        },
        id,
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds { argv },
    }
}

/// The accounting's claim, `firewall:tracking/accounted`, on a machine
/// that dials a PPPoE session ([`crate::filtering::accounted`], roadmap
/// M21.33): the tracker counts what each connection carried and stamps
/// when it began, the two settings of [`crate::filtering::ACCOUNTED`] 1 as
/// their files under `/proc/sys` say, which the Network Manager learns the
/// line's quiet time from. Broken by both turned off, each written to its
/// file, no program asked.
fn accounting(origin: Origin) -> Expectation {
    use crate::filtering::ACCOUNTED;
    // A setting's path under `/proc/sys`: none of these has a dot within a
    // part.
    let path = |key: &str| key.replace('.', "/");
    let held = ACCOUNTED.map(|setting| format!("test \"$(cat /proc/sys/{})\" = 1", path(setting)));
    let written = |value: &str| {
        ACCOUNTED
            .map(|key| setting_written(&path(key), value))
            .join(" && ")
    };
    let (id, argv) = Scripted::FirewallTrackingAccounted.claim(
        "",
        vec!["sh".to_owned(), "-c".to_owned(), held.join(" && ")],
    );
    Expectation {
        breaker: Breaker::Commands {
            breaks: written("0"),
            mends: written("1"),
            outcome: atomos_test_world::answer::Outcome::Otherwise,
        },
        id,
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds { argv },
    }
}

/// What the connection tracker is told: on every machine the size of its
/// table ([`table`]); where the SYN proxy answers, that it takes up no
/// connection in its middle, and the thresholds `atomos-connection-table`
/// derives from the table; where the machine carries other machines'
/// connections, how long it remembers an idle one: the kernel's five days
/// for one it routes, two hours and four minutes for one it translates
/// (measurement 0097); and where it dials a PPPoE session, that it counts
/// and stamps each connection ([`accounting`]).
fn tracking(config: &Config) -> Vec<Expectation> {
    use crate::filtering::{
        CONNECTION_ENTRY, CONNECTION_TABLE_MOST, ESTABLISHED_DEFAULT_SECONDS, connection_share,
        proxied, translated,
    };
    use crate::schema::firewall::CONNECTION_TABLE;
    let origin = Origin::defaulted("firewall");
    // The size, as `atomos-connection-table` works it out: the share of the memory over
    // an entry's bytes, held between the least and the most.
    let share = connection_share(config);
    let wanted = match share {
        Some(share) => format!(
            "entries=$(( $(sed -n 's/^MemTotal: *\\([0-9]*\\) kB$/\\1/p' /proc/meminfo) * 1024 * \
             {share} / 100 / {CONNECTION_ENTRY} )); [ \"$entries\" -ge {CONNECTION_TABLE} ] || \
             entries={CONNECTION_TABLE}; [ \"$entries\" -le {CONNECTION_TABLE_MOST} ] || \
             entries={CONNECTION_TABLE_MOST}"
        ),
        None => format!("entries={CONNECTION_TABLE}"),
    };
    let mut out = vec![table(&wanted, origin.clone())];
    if crate::filtering::accounted(config) {
        out.push(accounting(origin.clone()));
    }
    let proxied = proxied(config);
    if !proxied.is_empty() {
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: "firewall:tracking/whole".to_owned(),
            level: Level::Three,
            origin: origin.clone(),
            check: kernel_setting("net.netfilter.nf_conntrack_tcp_loose", "0"),
        });
        out.push(thresholds(&wanted, &proxied, origin.clone()));
    }
    if share.is_some() {
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: "firewall:tracking/routed".to_owned(),
            level: Level::Three,
            origin: origin.clone(),
            check: kernel_setting(
                "net.netfilter.nf_conntrack_tcp_timeout_established",
                &ESTABLISHED_DEFAULT_SECONDS.to_string(),
            ),
        });
    }
    if !translated(config).is_empty() {
        let (id, argv) = Scripted::FirewallTrackingTranslated.claim(
            "",
            vec![
                "sh".to_owned(),
                "-c".to_owned(),
                "nft list ct timeout inet atomos translated | grep -qF 'established : 2h4m' \
                 && nft list chain inet atomos translation | grep -qF 'ct timeout set \
                 \"translated\"'"
                    .to_owned(),
            ],
        );
        out.push(Expectation {
            // The timeout set on no connection: each would keep the
            // kernel's five days.
            breaker: without_rules("translation", "ct timeout set"),
            id,
            level: Level::Three,
            origin,
            check: Check::CommandSucceeds { argv },
        });
    }
    out
}

/// That each port the SYN proxy answers is kept from the tracker above the
/// threshold `atomos-connection-table` derived from the table it sized,
/// `wanted` --
/// a [`crate::filtering::FLOOD_SHARE`]th of it over every proxied port, for
/// [`crate::filtering::HANDSHAKE_SECONDS`] each entry. Broken by every limit
/// of a SYN a second, written into the ruleset again.
fn thresholds(wanted: &str, proxied: &[crate::filtering::Proxied], origin: Origin) -> Expectation {
    use crate::filtering::{FLOOD_SHARE, HANDSHAKE_SECONDS};
    let names: Vec<String> = proxied
        .iter()
        .map(|opening| quoted(&opening.limit))
        .collect();
    let (id, argv) = Scripted::FirewallHandshakeThresholds.claim(
        "",
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "{wanted}; rate=$(( entries / {FLOOD_SHARE} / {HANDSHAKE_SECONDS} / {} )); [ \
                 \"$rate\" -ge 1 ] || rate=1; for limit in {}; do nft list limit inet atomos \
                 \"$limit\" | grep -qF \"rate over $rate/second\" || exit 1; done",
                proxied.len(),
                names.join(" ")
            ),
        ],
    );
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "{SAVE} && {{ echo 'delete table inet atomos'; sed 's|^\\(\t*rate over \\)[0-9]*/second$|\\11/second|' {SAVED}; }} | nft -f -"
            ),
            mends: PUT_BACK.to_owned(),
            outcome: Outcome::Otherwise,
        },
        id,
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds { argv },
    }
}

/// What answers at this machine's address on each of its networks, asked
/// from that network: what the ruleset opens there, and nothing else -- every
/// TCP port asked, round 14's security
/// scan by default, so that a port nobody declared is found whatever opened
/// it. Of UDP only what a scanner can tell answering is listed, the
/// resolver and the clock, and DHCP, which the prober asks as a client asks
/// (a server answers at the client's port, never the scanner's): a port that
/// answers nothing it is not asked in its own protocol, as `WireGuard`'s, is
/// to a scanner a port that is closed -- and so is one only a group's
/// address is listened on at, as the reflector's are.
fn answering(config: &Config) -> Vec<Expectation> {
    let openings = crate::openings::openings(config);
    config
        .networks
        .iter()
        .map(|network| {
            let name = &network.name.value;
            let mut ports: Vec<Port> = openings
                .iter()
                .filter(|opening| opening.network() == name && opening.answers_a_scanner(config))
                .map(|opening| Port {
                    protocol: opening.protocol(),
                    number: opening.port(),
                })
                .collect();
            ports.sort();
            ports.dedup();
            Expectation {
                breaker: Breaker::OfItsKind,
                id: format!("firewall:answers/{name}"),
                level: Level::Four,
                origin: Origin::placed("networks.name", &network.name),
                check: Check::Exposed {
                    network: name.clone(),
                    on: name.clone(),
                    ports,
                    answered: true,
                },
            }
        })
        .collect()
}

/// That the networks come up after the ruleset is loaded, and not at all
/// when it fails to load: what brings them up -- NetworkManager, or the
/// atomos Network Manager where it owns the links (decision 0338) --
/// requires the firewall's unit and starts after it, as systemd reads the
/// two (measurement 0043).
///
/// Verifies: STD-SEC-77 (the firewall's half: nothing on the machine is
/// reached before its ruleset is loaded -- every service waits for the
/// network, not each for the ruleset), class P.
fn before_the_network(config: &Config) -> Expectation {
    let network = Subsystem::of(config).unit();
    let ordered = ordered(network);
    let (id, argv) = Scripted::FirewallBeforeTheNetwork.claim(
        "",
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "for property in Requires After; do systemctl show --property=$property \
                 --value {network} | tr ' ' '\\n' | grep -qx {RULESET_UNIT} || exit 1; \
                 done"
            ),
        ],
    );
    Expectation {
        // The firewall module's ordering of the network after the ruleset,
        // set aside.
        breaker: Breaker::Commands {
            breaks: format!(
                "mv {ordered} /run/atomos-broken-ordering.conf && systemctl daemon-reload"
            ),
            mends: format!(
                "mv /run/atomos-broken-ordering.conf {ordered} && systemctl daemon-reload"
            ),
            outcome: Outcome::Otherwise,
        },
        id,
        level: Level::Two,
        origin: Origin::defaulted("firewall"),
        check: Check::CommandSucceeds { argv },
    }
}

/// Whether this pair passes traffic, and where the answer came from.
fn routing(config: &Config, from: &str, to: &str) -> Expectation {
    let route = config
        .firewall
        .routes
        .iter()
        .find(|r| r.from.value == from && r.to.value == to);

    let origin = route.map_or_else(
        // No entry at all: the claim comes from the default, which is closed.
        || Origin::defaulted("firewall.routes"),
        |r| Origin::placed("firewall.routes.from", &r.from),
    );

    Expectation {
        breaker: Breaker::OfItsKind,
        id: format!(
            "firewall:{}/{from}->{to}",
            if route.is_some() { "routes" } else { "closed" }
        ),
        level: Level::Four,
        origin,
        check: if route.is_some() {
            Check::RoutesFrom {
                from: from.to_owned(),
                to: to.to_owned(),
            }
        } else {
            Check::DoesNotRouteFrom {
                from: from.to_owned(),
                to: to.to_owned(),
                port: None,
            }
        },
    }
}

/// What a route restricts itself to, when it restricts itself: its ports,
/// each forwarded, and its rate, each way it holds.
fn narrowing(route: &Route) -> Vec<Expectation> {
    let mut out = Vec::new();
    let pair = format!("{}->{}", route.from.value, route.to.value);

    // Level one accepted every port, so each one parses.
    let ports = route
        .ports
        .iter()
        .filter_map(|declared| parse_port(&declared.value).map(|port| (declared, port)));
    for (declared, port) in ports {
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("firewall:port/{pair}/{}", declared.value),
            level: Level::Four,
            origin: Origin::placed("firewall.routes.ports", declared),
            // Forwarded: approached from one network, answered by a host on
            // the other.
            check: Check::ForwardsPort {
                from: route.from.value.clone(),
                to: route.to.value.clone(),
                port,
            },
        });
    }

    if let Some(rated) = route.rated() {
        out.extend(limited(
            ("firewall:rate", &pair),
            [
                "firewall.routes.rate",
                "firewall.routes.upload",
                "firewall.routes.download",
            ],
            rated,
            |way| route_limit(route, way),
        ));
    }

    out
}

/// What a rate claims, each way it holds (Q-124): the ceiling, as nftables
/// holds it in the named limit -- one for the entry, however many rules count
/// through it -- and that rules do count through it.
/// `kind/subject/way` is the first claim's id, and `kind_counts/subject/way`
/// the second's.
fn limited(
    (kind, subject): (&str, &str),
    [alike, upload, download]: [&str; 3],
    rated: Rated<'_>,
    name: impl Fn(Way) -> String,
) -> Vec<Expectation> {
    let mut out = Vec::new();
    for way in Way::BOTH {
        let Some(rate) = rated.way(way) else {
            continue;
        };
        let limit = nft_named_limit(&rate.value);
        let field = match (rated.alike, way) {
            (Some(_), _) => alike,
            (None, Way::Egress) => upload,
            (None, Way::Ingress) => download,
        };
        let origin = Origin::placed(field, rate);
        let name = name(way);
        let way = way.word();
        out.push(Expectation {
            breaker: flushed(),
            id: format!("{kind}/{subject}/{way}"),
            level: Level::Two,
            origin: origin.clone(),
            check: Check::CommandOutputContains {
                argv: Argv::new(["nft", "list", "limit", "inet", "atomos", name.as_str()]),
                needle: limit,
            },
        });
        out.push(Expectation {
            breaker: flushed(),
            id: format!("{kind}_counts/{subject}/{way}"),
            level: Level::Two,
            origin,
            check: Check::CommandOutputContains {
                argv: nft_ruleset(),
                // The name is its own alone, so a rule that drops through it
                // is one of its rules.
                needle: format!("limit name \"{name}\" drop"),
            },
        });
    }
    out
}

/// The unit a breaker's DHCP server runs as for its moment.
const BROKEN_DHCP: &str = "atomos-broken-dhcp.service";

/// A breaker that gives the network `target`, at `address`, a DHCP server
/// after all, for a moment: the test daemon's own (`serve-dhcp`), handing out
/// the address after the machine's -- an offer is what the claim asks
/// about, and nothing else is one -- with the firewall letting it be asked.
/// Where Kea runs -- `kea`, the unit of each network's Kea -- each is
/// stopped and held stopped for the moment ([`super::Stopped`]), as the
/// daemon's server takes port 67 on the network's device, which a Kea's own
/// socket would share; and started again once the daemon's server is gone.
/// A network served is one with an address, which the check step saw to.
/// Its claim, that nothing answers there, meets another answer: the offer.
fn pooled(target: &str, fixed: Fixed, kea: &[String]) -> Breaker {
    let own = fixed.host();
    let network = u32::from(fixed.first());
    let broadcast = u32::from(fixed.last());
    let next = u32::from(own).wrapping_add(1);
    let offered = Ipv4Addr::from(if next < broadcast { next } else { network + 1 });
    let breaks = format!(
        "{SAVE} && nft insert rule inet atomos input iifname '\"{target}\"' udp dport {DHCP} \
         accept && systemd-run --quiet --unit={BROKEN_DHCP} {testd} serve-dhcp {target} {own} \
         {offered} {prefix} /run/atomos-broken-dhcp.lease",
        testd = super::reading::TESTD,
        prefix = fixed.prefix(),
    );
    let mends = format!("{{ systemctl stop {BROKEN_DHCP} || :; }} && {PUT_BACK}");
    if kea.is_empty() {
        Breaker::Commands {
            breaks,
            mends,
            outcome: Outcome::Otherwise,
        }
    } else {
        Breaker::Stopped(
            super::Stopped::units(kea.iter().cloned(), Outcome::Otherwise)
                .then(breaks)
                .mended_first_by(mends),
        )
    }
}

/// Every client's ceiling in the connection table, as nftables holds them
/// (Q-156, Q-196, measurement 0051): the same for every client, and a
/// network's own for its clients where it says (roadmap M5.64). The table
/// itself is [`tracking`]'s.
fn ceilings(config: &Config) -> Vec<Expectation> {
    use crate::schema::firewall::{AT_ONCE, CONCURRENT, PER_SECOND};
    let ruled = |id: String, origin: Origin, needle: String| Expectation {
        breaker: flushed(),
        id,
        level: Level::Two,
        origin,
        check: Check::CommandOutputContains {
            argv: nft_ruleset(),
            needle,
        },
    };
    let mut out = vec![
        ruled(
            "firewall:ceiling/concurrent".to_owned(),
            Origin::defaulted("firewall"),
            format!("add @atomos_concurrent {{ ip saddr ct count over {CONCURRENT} }}"),
        ),
        ruled(
            "firewall:ceiling/new".to_owned(),
            Origin::defaulted("firewall"),
            format!(
                "add @atomos_new {{ ip saddr limit rate over {PER_SECOND}/second burst {AT_ONCE} \
                 packets }}"
            ),
        ),
    ];
    for network in &config.networks {
        let Some(connections) = &network.connections else {
            continue;
        };
        let name = network.name.value.as_str();
        if let Some(concurrent) = &connections.value.concurrent {
            out.push(ruled(
                format!("firewall:ceiling/{name}/concurrent"),
                Origin::placed("networks.connections.concurrent", concurrent),
                format!(
                    "add @{} {{ ip saddr ct count over {} }}",
                    network_concurrent_set(name),
                    concurrent.value
                ),
            ));
        }
        if let (Some(new), Some(per_second)) =
            (&connections.value.new, connections.value.new_a_second())
        {
            out.push(ruled(
                format!("firewall:ceiling/{name}/new"),
                Origin::placed("networks.connections.new", new),
                format!(
                    "add @{} {{ ip saddr limit rate over {per_second}/second burst {} packets }}",
                    network_new_set(name),
                    Connections::at_once(per_second)
                ),
            ));
        }
    }
    out
}

/// Whether a service of the person's on `config` answers `port` to the
/// clients of `network`: a port atomos's part leaves closed there is theirs
/// to answer on (roadmap M3.172).
fn answered_by_its_own(config: &Config, network: &str, port: Port) -> bool {
    config.services.iter().any(|service| {
        service
            .reachable_from
            .iter()
            .any(|reached| reached.value == network)
            && service.ports().any(|(answered, _)| answered == port)
    })
}

/// Each of atomos's services the network `served`'s `without` leaves out,
/// answering nowhere there (roadmap M3.172): claimed from the line that
/// leaves it out -- but where a service of the person's answers its port
/// there instead.
fn left_out<'a>(config: &'a Config, served: &'a Network) -> impl Iterator<Item = Expectation> + 'a {
    let target = &served.name.value;
    CORE_SERVICES
        .iter()
        .filter(move |(_, port, _)| !answered_by_its_own(config, target, *port))
        .filter_map(move |(service, port, which)| {
            let left_out = served
                .without
                .iter()
                .find(|without| without.value == *which)?;
            Some(Expectation {
                breaker: Breaker::OfItsKind,
                id: format!("services:{service}_closed/{target}"),
                level: Level::Four,
                origin: Origin::placed("networks.without", left_out),
                check: Check::PortNotReachableFrom {
                    network: target.clone(),
                    on: target.clone(),
                    port: *port,
                },
            })
        })
}

/// atomos's own services, claimed in whichever direction the matrix decided.
///
/// Where a network may reach the one being served, the service answers there;
/// where it may not, it does not. Both halves are derived, because a resolver
/// that answers where nothing routes is as much a fault as one that does not
/// answer where something does.
fn core_services(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    // Whether Kea runs here: on a machine that hands addresses out anywhere.
    let kea: Vec<String> = config
        .networks
        .iter()
        .filter(|network| network.serves(Served::Dhcp))
        .map(|network| super::kea_unit(&network.name.value))
        .collect();
    for served in &config.networks {
        if served.role.value != Role::Provider {
            continue;
        }
        let target = &served.name.value;

        // DHCP is not routed by anyone, so the only claim worth making is
        // about the network it would serve: it answers there when there is a
        // pool to hand out, and does not when there is none. A tunnel carries
        // no broadcast, and so no DHCP: there is nothing on it to answer or
        // not (Q-159).
        let pooled_or_not = match &served.dhcp {
            Some(dhcp) => Expectation {
                breaker: Breaker::OfItsKind,
                id: format!("services:dhcp/{target}"),
                level: Level::Four,
                origin: Origin::placed("networks.dhcp", &dhcp.range),
                check: Check::PortReachableFrom {
                    network: target.clone(),
                    on: target.clone(),
                    port: Port::udp(DHCP),
                },
            },
            None => Expectation {
                breaker: pooled(
                    target,
                    served.address.value.fixed().unwrap_or_default(),
                    &kea,
                ),
                id: format!("services:dhcp_closed/{target}"),
                level: Level::Four,
                origin: Origin::defaulted("networks.dhcp"),
                check: Check::PortNotReachableFrom {
                    network: target.clone(),
                    on: target.clone(),
                    port: Port::udp(DHCP),
                },
            },
        };
        // The standby of a pair answers no client while its partner serves:
        // whether DHCP answers is the serving member's claim. A DHCP server
        // of the person's that answers there where atomos hands out nothing
        // keeps its port (roadmap M3.172).
        let theirs =
            !served.serves(Served::Dhcp) && answered_by_its_own(config, target, Port::udp(DHCP));
        if !config.is_tunnel(served)
            && !theirs
            && (!served.serves(Served::Dhcp) || !crate::openings::standby(config))
        {
            out.push(pooled_or_not);
        }

        out.extend(left_out(config, served));
        let left_in = served.served();
        for (service, port, _) in CORE_SERVICES
            .iter()
            .filter(|(.., which)| left_in.contains(which))
        {
            for from in &config.networks {
                if from.name.value == *target {
                    // On the network it serves, the service answers.
                    out.push(Expectation {
                        breaker: Breaker::OfItsKind,
                        id: format!("services:{service}/{target}"),
                        level: Level::Four,
                        origin: Origin::placed("networks.role", &served.role),
                        check: Check::PortReachableFrom {
                            network: target.clone(),
                            on: target.clone(),
                            port: *port,
                        },
                    });
                    continue;
                }

                // On the served network's address, from another network:
                // closed, whatever the routes say. A route forwards between
                // two networks; it does not make this machine's address on
                // one an address for the other, and the baseline drops a
                // packet for one of this machine's addresses that arrives on
                // another network's interface. A client there has the
                // service on its own network's address.
                out.push(Expectation {
                    breaker: Breaker::OfItsKind,
                    id: format!(
                        "services:{service}_closed/{target}/from/{}",
                        from.name.value
                    ),
                    level: Level::Four,
                    origin: Origin::defaulted("firewall"),
                    check: Check::PortNotReachableFrom {
                        network: from.name.value.clone(),
                        on: target.clone(),
                        port: *port,
                    },
                });
            }
        }
    }
    out
}

/// Where what `network` answers -- an echo where it is `answered`, which
/// its role decides, and nothing else -- comes from: the line of its role
/// where it answers one, of its way to the internet where it is one, and
/// the firewall's default otherwise.
fn echoed_at(network: &Network, answered: bool) -> Origin {
    match network.reaches_internet() {
        _ if answered => Origin::placed("networks.role", &network.role),
        Some(internet) => Origin::placed("networks.internet", internet),
        None => Origin::defaulted("firewall"),
    }
}

/// Where this machine answers an echo, and where an echo crosses it (Q-255):
/// on each network it serves, and on none other -- one the internet is
/// behind least of all; and through each route that names no port, which
/// carries one beside TCP and UDP, while a route that names its ports
/// carries none.
fn echoes(config: &Config) -> Vec<Expectation> {
    let echoed = crate::openings::echoed(config);
    let mut out: Vec<Expectation> = config
        .networks
        .iter()
        .map(|network| {
            let name = &network.name.value;
            let answered = echoed.contains(&name.as_str());
            Expectation {
                breaker: Breaker::OfItsKind,
                id: format!(
                    "firewall:{}/{name}",
                    if answered { "echo" } else { "no_echo" }
                ),
                level: Level::Four,
                origin: echoed_at(network, answered),
                check: Check::EchoAnswered {
                    network: name.clone(),
                    answered,
                },
            }
        })
        .collect();
    for route in &config.firewall.routes {
        let (from, to) = (&route.from.value, &route.to.value);
        let answered = route.ports.is_empty();
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: format!(
                "firewall:{}/{from}->{to}",
                if answered { "echoes" } else { "no_echoes" }
            ),
            level: Level::Four,
            origin: Origin::placed("firewall.routes.from", &route.from),
            check: Check::Echoed {
                from: from.clone(),
                to: to.clone(),
                answered,
            },
        });
    }
    out
}

/// Which IP protocols answer at this machine's address on each of its
/// networks, asked from that network by a scan of every protocol: ICMP
/// where the machine answers an echo there (Q-255), and nothing else --
/// TCP and UDP being the scans' of their ports (`firewall:answers/`), and
/// no other protocol one the configuration has a way to open (§12: what is
/// not written is forbidden). Broken by its kind: one more protocol, 253,
/// which RFC 3692 keeps for experiments and no handler of the kernel's
/// takes, let in ahead of atomos's rules -- and so answered by the
/// kernel's protocol unreachable.
fn protocols(config: &Config) -> Vec<Expectation> {
    let echoed = crate::openings::echoed(config);
    config
        .networks
        .iter()
        .map(|network| {
            let name = &network.name.value;
            let answered = echoed.contains(&name.as_str());
            Expectation {
                breaker: Breaker::OfItsKind,
                id: format!("firewall:protocols/{name}"),
                level: Level::Four,
                origin: echoed_at(network, answered),
                check: Check::ProtocolsAnswer {
                    network: name.clone(),
                    protocols: if answered {
                        vec![atomos_packet::protocol::ICMP]
                    } else {
                        Vec::new()
                    },
                },
            }
        })
        .collect()
}

/// What an inward service on a network the internet is behind, and does not
/// reach into, is accepted from (Q-330), as the loaded ruleset says: its
/// network's own IPv4 subnet, and, where IPv6 may be on there (A-6), its
/// link's IPv6 neighbours -- or, for an opening made for one other machine
/// of the project ([`Of::peer`](crate::openings::Of::peer): the backup's
/// endpoint, a cluster's ports; a pair's failover is made only on networks
/// the pair runs), that machine's address alone, which lies within the
/// subnet (Q-454, decision 0148) -- a claim of each accept and one of the
/// absence of an accept from any source on each port, each with a breaker
/// that undoes it.
fn within_the_subnet(config: &Config) -> Vec<Expectation> {
    let openings = crate::openings::openings(config);
    let mut out = Vec::new();
    // The ports whose absence of an accept from any source is claimed: one
    // claim of a port however many peers it is opened for.
    let mut beyond = BTreeSet::new();
    for network in &config.networks {
        let name = &network.name.value;
        let (Some(internet), Some(subnet)) = (
            network.reaches_internet(),
            crate::openings::within(config, name),
        ) else {
            continue;
        };
        // The line its subnet is said on: the range, or the fixed address
        // whose prefix length says it.
        let origin = network.range.as_ref().map_or_else(
            || Origin::placed("networks.address", &network.address),
            |range| Origin::placed("networks.range", range),
        );
        for opening in openings.iter().filter(|opening| opening.network() == name) {
            let (protocol, port) = (opening.protocol().word(), opening.port());
            // Up to the port and the space after it: an opening is accepted
            // from a sender its ceiling's set holds, which the rule says
            // after the port, and the space keeps port 22 from matching 2222.
            let accepted =
                |source: String| format!("iifname \"{name}\" {source} {protocol} dport {port} ");
            // From its peer alone where it has one, as the firewall writes
            // it: the peer in the claim's name too, so that the openings of
            // one port for several peers -- a hub's sources, a cluster's
            // other members -- are a claim each, each said where the
            // configuration makes the opening its peer's.
            let peer = opening.of().peer();
            let (id, source, said) = match peer {
                Some(peer) => (
                    format!("firewall:within/{name}/{protocol}/{port}/{peer}"),
                    peer,
                    opening.origin(),
                ),
                None => (
                    format!("firewall:within/{name}/{protocol}/{port}"),
                    subnet.as_str(),
                    &origin,
                ),
            };
            out.push(Expectation {
                breaker: flushed(),
                id,
                level: Level::Two,
                origin: said.clone(),
                check: Check::CommandOutputContains {
                    argv: nft_ruleset(),
                    needle: accepted(format!("ip saddr {source}")),
                },
            });
            // Over IPv6 where it may be on there (A-6), from the link's
            // neighbours -- never from a peer, which is one IPv4 address.
            if peer.is_none() && crate::ipv6::permitted(config, network) {
                out.push(Expectation {
                    breaker: flushed(),
                    id: format!("firewall:within_link/{name}/{protocol}/{port}"),
                    level: Level::Two,
                    origin: origin.clone(),
                    check: Check::CommandOutputContains {
                        argv: nft_ruleset(),
                        needle: accepted(format!(
                            "ip6 saddr {}",
                            atomos_ip_address::IPV6_LINK_LOCAL
                        )),
                    },
                });
            }
            // From any source at all: what the ruleset would say if the
            // opening were not narrowed -- every opening is accepted by
            // recording its sender, after the port -- added beside it, with
            // a set of its own.
            if !beyond.insert((name, protocol, port)) {
                continue;
            }
            let unnarrowed = format!("iifname \"{name}\" {protocol} dport {port} update @");
            out.push(Expectation {
                breaker: Breaker::Commands {
                    breaks: format!(
                        "{SAVE} && nft add set inet atomos broken \
                         '{{ type ipv4_addr; flags dynamic,timeout; timeout 10m; }}' && nft add \
                         rule inet atomos input {unnarrowed}broken '{{ ip saddr }}' accept"
                    ),
                    mends: PUT_BACK.to_owned(),
                    outcome: Outcome::Otherwise,
                },
                id: format!("firewall:not_beyond/{name}/{protocol}/{port}"),
                level: Level::Two,
                origin: Origin::placed("networks.internet", internet),
                check: Check::CommandOutputExcludes {
                    argv: nft_ruleset(),
                    needle: unnarrowed,
                },
            });
        }
    }
    out
}

/// Whether each network this machine runs lets its clients reach each other
/// through it (Q-199, Q-492), as the loaded ruleset says: the accept from the
/// network's interface back out of it is there where they are together, and
/// nowhere where they are kept apart -- and there, what one client sends
/// another is let through to a machine of the project on what it opens, and
/// otherwise dropped with its sender counted.
fn clients(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    let hairpins = crate::openings::hairpins(config);
    for network in config
        .networks
        .iter()
        .filter(|network| network.role.value == Role::Provider)
    {
        let name = &network.name.value;
        let needle = format!("iifname \"{name}\" oifname \"{name}\" accept");
        let argv = nft_ruleset();
        let isolation = network.isolation_or_default();
        let origin = network.isolation.as_ref().map_or_else(
            || Origin::defaulted("networks.isolation"),
            |isolation| Origin::placed("networks.isolation", isolation),
        );
        out.push(Expectation {
            // Together: the accept taken away with the ruleset. Apart: the
            // accept of the network's clients together put first in the
            // forward chain, ahead of the drop, so that it takes effect.
            breaker: match isolation {
                Isolation::None => flushed(),
                Isolation::Clients => Breaker::Commands {
                    breaks: format!("{SAVE} && nft insert rule inet atomos forward {needle}"),
                    mends: PUT_BACK.to_owned(),
                    outcome: Outcome::Otherwise,
                },
            },
            id: format!("networks:isolation/{name}"),
            // What the kernel holds, which is the operating system having
            // taken the setting.
            level: Level::Two,
            origin: origin.clone(),
            check: match isolation {
                Isolation::None => Check::CommandOutputContains { argv, needle },
                Isolation::Clients => Check::CommandOutputExcludes { argv, needle },
            },
        });
        if isolation == Isolation::None {
            continue;
        }
        // The drop that keeps the network's clients apart, its sender
        // counted: broken by taking out that one rule, every other kept, so
        // that what fails is the drop between clients and nothing else (the
        // coordinator's ruling on protectionmatrix's review, 2026-12-25).
        let dropped = format!("update @{} {{ ip saddr counter", peer_attempts_set(name));
        out.push(Expectation {
            breaker: without_rules("forward", &dropped),
            id: format!("networks:peers_counted/{name}"),
            level: Level::Two,
            origin: origin.clone(),
            check: Check::CommandOutputContains {
                argv: nft_ruleset(),
                needle: dropped,
            },
        });
        for hairpin in hairpins.iter().filter(|hairpin| &hairpin.network == name) {
            let entered = network
                .neighbours
                .iter()
                .find(|neighbour| neighbour.name == hairpin.machine)
                .map(|neighbour| neighbour.entered);
            out.push(Expectation {
                breaker: flushed(),
                id: hairpin.claim(),
                level: Level::Two,
                origin: Origin::in_the_project("machines.name", entered),
                check: Check::CommandOutputContains {
                    argv: nft_ruleset(),
                    needle: format!("oifname \"{name}\" {} accept", hairpin.matched()),
                },
            });
        }
    }
    out
}

/// What a client of a network whose clients its provider keeps apart meets
/// reaching this machine there (Q-492; the coordinator's decision of
/// 2026-12-22): each TCP port the machine opens to such a network, where it
/// has an address of its own -- but one narrowed to one sender, which the
/// prober is not -- reached by a client that takes the latest answer to its
/// question for a neighbour, and what it sends acknowledged. On a wire the
/// provider answers for no address but its own until the wiring is known
/// (M5.74), and the connection goes to the machine directly; a provider
/// that answered for it, as on a switch that does not keep its ports apart,
/// would take the client's traffic one way and drop the rest of the
/// connection as invalid -- which this claim, asked with the provider
/// beside, finds. Broken by the machine's input dropping the port.
fn reached_apart(config: &Config) -> Vec<Expectation> {
    // Once for each network and port, however many openings share them.
    let reached: BTreeSet<(String, u16)> = crate::openings::openings(config)
        .into_iter()
        .filter(|opening| {
            opening.protocol() == Protocol::Tcp
                && !matches!(
                    opening.of(),
                    crate::openings::Of::Backup(_) | crate::openings::Of::Failover(_)
                )
        })
        .map(|opening| (opening.network().to_owned(), opening.port()))
        .collect();
    reached
        .into_iter()
        .filter_map(|(from, port)| {
            let network = config.networks.iter().find(|network| {
                network.name.value == from
                    && network.kept_apart_by_its_provider
                    && network.written_address()
            })?;
            Some(Expectation {
                breaker: Breaker::Commands {
                    breaks: format!(
                        "{SAVE} && nft insert rule inet atomos input iifname {} tcp dport {port} \
                         drop",
                        quoted(&format!("\"{from}\""))
                    ),
                    mends: PUT_BACK.to_owned(),
                    outcome: Outcome::Silent,
                },
                id: format!("networks:reached_apart/{from}/tcp/{port}"),
                level: Level::Four,
                origin: Origin::placed("networks.network", &network.name),
                check: Check::ReachedApart {
                    network: from,
                    port: Port::tcp(port),
                },
            })
        })
        .collect()
}

/// The drop-in, without `.conf`, by which the firewall module has the
/// network backend
/// ([`BACKEND_UNIT`](crate::schema::networks::BACKEND_UNIT)) wait for the
/// ruleset and not come up without it (`atomos-modules`), which a breaker
/// sets aside.
pub const BACKEND_AFTER_RULESET: &str = "20-atomos-firewall";

/// Where [`BACKEND_AFTER_RULESET`] is for `network`, the unit that brings
/// the networks up, as systemd reads it.
fn ordered(network: &str) -> String {
    format!("/etc/systemd/system/{network}.d/{BACKEND_AFTER_RULESET}.conf")
}

/// Where a breaker keeps atomos's own table of the ruleset while it is
/// broken.
const SAVED: &str = "/run/atomos-broken.nft";

/// atomos's own table saved where a breaker keeps it -- never the whole
/// ruleset: it holds the tables other programs load, a cluster member's
/// k3s's of iptables-nft among them, which nft lists in words it cannot
/// load again, so that a ruleset put back whole fails on a member and
/// leaves it with none (the QEMU test of a cluster, 2026-12-21).
const SAVE: &str = "nft list table inet atomos > /run/atomos-broken.nft";

/// atomos's own table put back as [`SAVE`] kept it, in one transaction --
/// whatever a breaker made of it taken away first -- and no other table
/// touched.
const PUT_BACK: &str = "{ echo 'add table inet atomos'; echo 'delete table inet atomos'; cat \
                        /run/atomos-broken.nft; } | nft -f -";

/// A breaker that takes atomos's table away, and loads it again as it was
/// (Q-230): its claim, a ruleset asked of `nft`, meets another answer, one
/// without atomos's table.
fn flushed() -> Breaker {
    Breaker::Commands {
        breaks: format!("{SAVE} && nft delete table inet atomos"),
        mends: PUT_BACK.to_owned(),
        outcome: Outcome::Otherwise,
    }
}

/// The loaded ruleset as a claim about its rules reads it: `nft -t list
/// ruleset`, every table, chain, rule and set declaration as `nft list
/// ruleset` prints them, without the elements of the named sets, which no
/// rule's text holds. A machine whose sets hold a feed or the countries'
/// floor -- 177,000 prefixes -- has nft fetch and print every element for
/// the whole listing, some five seconds on a test machine for each claim
/// asked; the terse listing reads the rules alone, in milliseconds
/// (classtestcost, 2026-12-24: the same text, the elements' lines aside,
/// on the office gateway's ruleset with 20,000 prefixes beside it).
const RULESET: [&str; 4] = ["nft", "-t", "list", "ruleset"];

/// `RULESET` as a claim's argument vector, without a shell: the one
/// listing every claim about the loaded rules asks, the egress claims'
/// containment signals among them.
pub(super) fn nft_ruleset() -> Argv {
    Argv::new(RULESET)
}

/// That the firewall's wall behind the resolver stands and that the
/// resolver asks nothing in the clear the wall must hold (block
/// routerplainwall, roadmap M4.215; [`crate::filtering::walled`]): the
/// wall's rule is in atomos's output chain, and asked a name no zone holds
/// beneath each zone it holds as an authority -- the zones of a policy's,
/// each beside the zone forwarded at its name that keeps Unbound from
/// resolving a name beneath it from the root's servers in the clear
/// (rootleak, 2026-12-26) -- and a name of the world's, the resolver sends
/// the wall nothing to drop: its counter, which counts the resolver's own
/// account's questions alone, so that no other program's is taken for the
/// resolver's, does not grow. The claim reads only what stands: no table of
/// its own, nothing told the resolver, nothing reloaded or flushed
/// (D-20261224-1421, REQ-FIREWALL-196). Held only where every name was
/// answered, so that a question never asked is no claim. Broken by the
/// wall's rule taken out. Where the machine forwards, which a zone of a
/// policy's needs.
fn resolver_walled(config: &Config) -> Option<Expectation> {
    use super::dns::{REACHED, UNHELD};
    use super::reading::TESTD;
    use crate::filtering::{ASKED_IN_THE_CLEAR, walled};
    walled(config)?;
    let block = config.forwards_to()?;
    let wall = quoted(&format!("counter name \"{ASKED_IN_THE_CLEAR}\""));
    // Bounded as a whole, a name at a time by `dig`'s own wait: the
    // daemon gives the command what its `timeout` gives it.
    let (id, argv) = Scripted::FirewallResolverWalled.claim(
        "",
        [
            "timeout",
            "--kill-after=10",
            "120",
            "sh",
            "-c",
            // The wall's count before and after the names are asked,
            // and its rule in the chain; said beside the result.
            &format!(
                "counted() {{ nft list counter inet atomos {ASKED_IN_THE_CLEAR} | sed -n \
                 's/.*packets \\([0-9]*\\).*/\\1/p'; }}; nft list chain inet atomos output \
                 | grep -qF -- {wall} || {{ echo 'the wall behind the resolver is not in \
                 the output chain' >&2; exit 1; }}; before=$(counted) && [ -n \"$before\" ] && \
                 zones=$({TESTD} list-auth-zones) && asked=all && for zone in $zones \
                 {REACHED}.; do dig +time=5 +tries=1 \"{UNHELD}.$zone\" > /dev/null || \
                 asked=some; done; after=$(counted) && printf 'held at the wall: %s before \
                 the names were asked, %s after\\n' \"$before\" \"$after\" >&2 && [ \
                 \"$asked\" = all ] && [ \"$after\" -eq \"$before\" ]"
            ),
        ],
    );
    Some(Expectation {
        breaker: without_rules("output", &format!("counter name \"{ASKED_IN_THE_CLEAR}\"")),
        id,
        level: Level::Four,
        // The block has no line of its own; the list it holds does.
        origin: Origin::written(
            "dns.upstream",
            block.value.upstream.first().map(crate::schema::at),
        ),
        check: Check::CommandSucceeds { argv },
    })
}

#[cfg(test)]
mod tests {
    use super::{Breaker, CROWD, PERSON, crowd_of, pooled};
    use crate::expectations::reading::tests::{daemon_words_in, held_by_the_daemon};

    /// Verifies: REQ-FIREWALL-2. Technique: equivalence classes -- a
    /// person's ceiling and one sized for an address many share -- and
    /// boundary value at twenty. Oracle: specification (decision 0465: the
    /// crowd where a ceiling is sized for an address many share is twenty;
    /// where it is a person's, two ways' crowds and the one after each stay
    /// within its burst, which the one guard of the port counts them
    /// against).
    #[test]
    fn a_flood_s_crowd_is_twenty_where_the_ceiling_is_an_address_s_and_fits_a_person_s_twice() {
        use crate::openings::{CLOCK_KEYS, RECEIVER, SSH};
        assert_eq!(CROWD, 20);
        for person in [SSH, RECEIVER] {
            let burst = person.burst.get();
            assert_eq!(crowd_of(burst), PERSON);
            assert!(2 * (PERSON + 1) <= burst, "{PERSON} against {burst}");
        }
        assert_eq!(crowd_of(CLOCK_KEYS.burst.get()), CROWD);
        assert_eq!(
            (crowd_of(50), crowd_of(21), crowd_of(20)),
            (CROWD, CROWD, PERSON)
        );
    }

    /// Verifies: REQ-ARG-17. Technique: boundary value -- the address
    /// offered after the machine's, and the network's first where the
    /// machine's is its last. Oracle: specification (the words the breaker
    /// writes; atomos-testd's own tests read the golden by its tree).
    #[test]
    fn the_breakers_server_is_started_as_held_for_the_daemon_s_tree() {
        let mut starts = Vec::new();
        for (own, offered) in [("10.0.0.1", "10.0.0.2"), ("10.0.0.254", "10.0.0.1")] {
            let fixed = format!("{own}/24")
                .parse()
                .unwrap_or_else(|_| panic!("{own}/24 is a fixed address"));
            let Breaker::Commands { breaks, .. } = pooled("lan", fixed, &[]) else {
                panic!("a breaker's commands");
            };
            let read = daemon_words_in(&breaks, &[]);
            assert_eq!(
                read,
                [[
                    "serve-dhcp",
                    "lan",
                    own,
                    offered,
                    "24",
                    "/run/atomos-broken-dhcp.lease"
                ]]
            );
            starts.extend(read);
        }
        held_by_the_daemon("dhcp-breaker", &starts);
    }
}
