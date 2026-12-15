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

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use super::{Breaker, Check, Expectation, Level, Member, Origin, Why, answers, quoted, reassigned};
use crate::filtering::{RECEIVE_BUFFER_ASKED, WINDOW_SCALE};
use crate::schema::Config;
use crate::schema::firewall::{
    Group, Port, Protocol, Rated, Route, Way, bound_set, client_limit, group_limit, group_set,
    nft_named_limit, parse_port, route_limit,
};
use crate::schema::networks::{Network, Role};

/// The services atomos runs on a network it provides.
///
/// DHCP is deliberately absent from the cross-network half: it is not routed
/// at all, by anybody, so "reachable from another network" is not a state it
/// can be in and a claim about it would be noise.
const CORE_SERVICES: &[(&str, u16)] = &[("resolver", 53), ("ntp", 123)];

/// DHCP's server port.
const DHCP: u16 = 67;

/// One claim per ordered pair, plus the narrowings and the standing promises.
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

    // A pair may have several entries, and two of them naming the same port
    // or the same group make the same claim, which is claimed once -- from
    // the first entry that makes it, and as the client of its group where
    // two entries narrowed to different groups both name the port.
    for route in &config.firewall.routes {
        for claim in narrowing(config, route) {
            if !out.iter().any(|kept| kept.id == claim.id) {
                out.push(claim);
            }
        }
    }
    out.extend(narrowed(config));
    out.extend(clients(config));
    out.extend(groups(config));
    out.extend(core_services(config));
    out.extend(echoes(config));
    out.extend(within_the_subnet(config));
    out.extend(ceilings(config));
    out.extend(answering(config));
    out.extend(flood_and_forgery(config));
    out.extend(reputation(config));
    if let Some(first) = config.networks.first() {
        out.push(Expectation {
            breaker: Breaker::Unbreakable(
                Why::Elsewhere,
                "what crossed the wires is the run's capture, read once every round is over: \
                 the reading is shown to find plaintext by its own tests, with frames made \
                 for them",
            ),
            id: "traffic:encrypted".to_owned(),
            level: Level::Four,
            origin: Origin::declared("networks.name", first.name.defined.line()),
            check: Check::WiresEncrypted,
        });
    }
    if !config.networks.is_empty() {
        out.push(before_the_network());
    }
    out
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
                // answered by nothing that offers no window.
                breaker: without_rules("early", "notrack"),
                id: format!("firewall:synproxy/{}/{}", opening.network, opening.port),
                level: Level::Four,
                origin: Origin::placed("networks.internet", internet),
                check: Check::Synproxied {
                    network: opening.network.clone(),
                    port: Port::tcp(opening.port),
                    scale: WINDOW_SCALE,
                },
            });
            out.push(Expectation {
                // A larger buffer a program may ask for: the listener's
                // scale then grows past the proxy's.
                breaker: Breaker::Commands {
                    breaks: format!("sysctl -q -w net.core.rmem_max={LARGER_BUFFER}"),
                    mends: format!("sysctl -q -w net.core.rmem_max={RECEIVE_BUFFER_ASKED}"),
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
            .split('/')
            .next()
            .and_then(crate::schema::networks::parse_octets)
            .is_some_and(|octets| crate::filtering::globally_reachable(octets.into()));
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
/// itself before the loader runs; and where the project turned the
/// protection off, no set of a feed's in the ruleset.
fn reputation(config: &Config) -> Vec<Expectation> {
    use atomos_feeds::sets;

    let mut out = Vec::new();
    if let Some(off) = crate::threats::firewall_turned_off(config) {
        out.push(Expectation {
            // A feed's set and a rule that drops by it, as a version that
            // fetched one would load.
            breaker: Breaker::Commands {
                breaks: format!(
                    "nft list ruleset > {SAVED} && nft add set inet atomos blocked.broken '{{ type \
                     ipv4_addr; flags interval; }}' && nft add rule inet atomos forward ip daddr \
                     @blocked.broken drop"
                ),
                mends: format!("nft flush ruleset && nft -f {SAVED}"),
            },
            id: "firewall:blocked/off".to_owned(),
            level: Level::Two,
            origin: Origin::declared("firewall.threat_protection", off.defined.line()),
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    "said=$(nft list ruleset) && ! printf '%s\\n' \"$said\" | grep -qF \
                     '@blocked.'"
                        .to_owned(),
                ],
            },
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
            },
            id: format!("firewall:blocked/{}", feed.word()),
            level: Level::Four,
            origin: origin.clone(),
            check: Check::CommandSucceeds {
                argv: vec![
                    "nft".to_owned(),
                    "get".to_owned(),
                    "element".to_owned(),
                    "inet".to_owned(),
                    "atomos".to_owned(),
                    set.clone(),
                    format!("{{ {canary} }}"),
                ],
            },
        });
        // The rule that drops, by its counter: the log rule before it names
        // the set too, and its prefix says " drop".
        let dropping = format!(
            "ip daddr @{set} counter name \"dropped.{}\" drop",
            feed.word()
        );
        out.push(Expectation {
            breaker: without_rules(
                "forward",
                &format!("counter name \"dropped.{}\"", feed.word()),
            ),
            id: format!("firewall:blocked/{}/dropped", feed.word()),
            level: Level::Two,
            origin,
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "said=$(nft list chain inet atomos forward) && printf '%s\\n' \"$said\" \
                         | grep -qF -- {}",
                        quoted(&dropping)
                    ),
                ],
            },
        });
    }
    out.extend(narrowed_to_countries(config));
    out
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
        out.push(Expectation {
            // The set opened to the whole internet, as the first build
            // declared it until the loader ran.
            breaker: Breaker::Commands {
                breaks: format!(
                    "nft flush set inet atomos {set} && nft add element inet atomos {set} '{{ \
                     0.0.0.0/0 }}'"
                ),
                mends: format!("systemctl start {}.service", crate::threats::SETS),
            },
            id: format!("firewall:countries/{}", service.name.value),
            level: Level::Four,
            origin: Origin::placed("services.countries", first),
            // Loaded, and narrower than the internet: an address no
            // country has, which the whole internet holds.
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "nft list set inet atomos {set} | grep -q 'elements = ' && ! nft get \
                         element inet atomos {set} '{{ 255.255.255.254 }}' 2>/dev/null"
                    ),
                ],
            },
        });
        out.push(floored(
            &set,
            &service.name.value,
            Origin::placed("services.countries", first),
        ));
        let name = &service.name.value;
        let counted = format!("counter name \"narrowed.{name}\"");
        let dropping = format!("ip saddr != @{set} {counted} drop");
        out.push(Expectation {
            breaker: without_rules("early", &counted),
            id: format!("firewall:countries/{name}/narrowed"),
            level: Level::Two,
            origin: Origin::placed("services.countries", first),
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "said=$(nft list chain inet atomos early) && printf '%s\\n' \"$said\" | \
                         grep -qF -- {}",
                        quoted(&dropping)
                    ),
                ],
            },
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
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "printf 'add element inet atomos {set} {{ 0.0.0.0/0 }}\\n' > {OPENED_DECLARATION} \
                 && mount --bind {OPENED_DECLARATION} {floor}"
            ),
            mends: format!("umount {floor} && rm {OPENED_DECLARATION}"),
        },
        id: format!("firewall:countries/{service}/floor"),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: vec![
                "unshare".to_owned(),
                "--net".to_owned(),
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "nft -f /etc/nftables.conf && nft list set inet atomos {set} | grep -q \
                     'elements = ' && ! nft get element inet atomos {set} '{{ 255.255.255.254 }}' \
                     2>/dev/null"
                ),
            ],
        },
    }
}

/// What the window-scale claim's breaker sets `net.core.rmem_max` to: four
/// times what the scale fits, so that the listener's grows by two.
const LARGER_BUFFER: u64 = 1 << (17 + WINDOW_SCALE);

/// That the firewall filters reverse paths loosely on `tunnel` and nowhere
/// strictly there: its early chain's loose rule names it, and the strict one
/// leaves it out. Broken by the loose rules taken out. Said of what made the
/// tunnel, `origin` -- an access's block or a link's name -- by
/// [`super::wireguard`] and [`super::links`].
pub(super) fn loosely_filtered(tunnel: &str, origin: Origin) -> Expectation {
    let named = quoted(&format!("\"{tunnel}\""));
    Expectation {
        breaker: without_rules("early", " fib saddr oif missing "),
        id: format!("firewall:reverse_path/{tunnel}"),
        level: Level::Two,
        origin,
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "rules=$(nft list chain inet atomos early) && printf '%s\\n' \"$rules\" | \
                     grep -F ' fib saddr oif missing ' | grep -qF {named} && printf '%s\\n' \
                     \"$rules\" | grep -F ' fib saddr . mark . iif oif missing ' | grep -F 'iifname != ' \
                     | grep -qF {named}"
                ),
            ],
        },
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
    for network in wires
        .iter()
        .filter(|network| network.role.value == Role::Provider)
    {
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
                port: Port::tcp(53),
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
/// (Q-272): broken by the mark taken off what arrives, so that the
/// reverse-path check asks the first's table and drops it.
fn answered_afar(config: &Config) -> Vec<Expectation> {
    let proxied = proxied_to_the_prober(config);
    config
        .ways_out()
        .into_iter()
        .filter(|network| network.route_table().is_some())
        .filter_map(|network| {
            let name = &network.name.value;
            let opening = proxied.iter().find(|opening| opening.network == *name)?;
            let priority = network.priority.as_ref()?;
            Some(Expectation {
                breaker: without_rules("early", "meta mark set iifname"),
                id: format!("networks:way_back/{name}"),
                level: Level::Four,
                origin: Origin::declared("networks.priority", priority.defined.line()),
                check: Check::AnsweredAfar {
                    network: name.clone(),
                    port: Port::tcp(opening.port),
                },
            })
        })
        .collect()
}

/// The ruleset saved and the rules of `chain` that hold `needle` taken out,
/// by their handles -- mended by the ruleset put back.
fn without_rules(chain: &str, needle: &str) -> Breaker {
    without_rules_of(&[(chain, needle)])
}

/// The ruleset saved and, of each chain, the rules that hold its needle
/// taken out, by their handles -- mended by the ruleset put back.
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
        breaks: format!("nft list ruleset > {SAVED} && {}", taken.join(" && ")),
        mends: format!("nft flush ruleset && nft -f {SAVED}"),
    }
}

/// What the connection tracker is told: on every machine the size of its
/// table -- a share of the memory, worked out on the machine as
/// `atomos-init` works it out, or the fixed size; where the SYN proxy
/// answers, that it takes up no connection in its middle, and the
/// thresholds `atomos-init` derives from the table; and where the machine
/// carries other machines' connections, how long it remembers an idle one:
/// the kernel's five days for one it routes, two hours and four minutes for
/// one it translates (measurement 0097).
fn tracking(config: &Config) -> Vec<Expectation> {
    use crate::filtering::{
        CONNECTION_BUCKETS_PER_PAGE, CONNECTION_ENTRY, CONNECTION_TABLE_MOST,
        ESTABLISHED_DEFAULT_SECONDS, ESTABLISHED_SECONDS, connection_share, proxied, translated,
    };
    use crate::schema::firewall::CONNECTION_TABLE;
    let origin = Origin::defaulted("firewall");
    // The size, as `atomos-init` works it out: the share of the memory over
    // an entry's bytes, held between the least and the most; the buckets as
    // many, rounded up to a whole page of them, as the kernel rounds them.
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
    let table = "/proc/sys/net/netfilter/nf_conntrack_max";
    let buckets = "/proc/sys/net/netfilter/nf_conntrack_buckets";
    let mut out = vec![Expectation {
        breaker: Breaker::Commands {
            breaks: format!("echo 65536 > {table}"),
            mends: format!("{wanted}; echo \"$entries\" > {table}"),
        },
        id: "firewall:connection_table".to_owned(),
        level: Level::Three,
        origin: origin.clone(),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "{wanted}; test \"$(cat {table})\" = \"$entries\" && test \"$(cat \
                     {buckets})\" = \"$(( (entries + {}) / {CONNECTION_BUCKETS_PER_PAGE} * \
                     {CONNECTION_BUCKETS_PER_PAGE} ))\"",
                    CONNECTION_BUCKETS_PER_PAGE - 1
                ),
            ],
        },
    }];
    let proxied = proxied(config);
    if !proxied.is_empty() {
        out.push(Expectation {
            breaker: reassigned("net.netfilter.nf_conntrack_tcp_loose", "0"),
            id: "firewall:tracking/whole".to_owned(),
            level: Level::Three,
            origin: origin.clone(),
            check: answers("sysctl -n net.netfilter.nf_conntrack_tcp_loose", "0"),
        });
        out.push(thresholds(&wanted, &proxied, origin.clone()));
    }
    if share.is_some() {
        out.push(Expectation {
            // The global timeout lowered to the translator's, as it was
            // once: an idle routed connection would end after it.
            breaker: Breaker::Commands {
                breaks: format!(
                    "sysctl -q -w net.netfilter.nf_conntrack_tcp_timeout_established=\
                     {ESTABLISHED_SECONDS}"
                ),
                mends: format!(
                    "sysctl -q -w net.netfilter.nf_conntrack_tcp_timeout_established=\
                     {ESTABLISHED_DEFAULT_SECONDS}"
                ),
            },
            id: "firewall:tracking/routed".to_owned(),
            level: Level::Three,
            origin: origin.clone(),
            check: answers(
                "sysctl -n net.netfilter.nf_conntrack_tcp_timeout_established",
                &ESTABLISHED_DEFAULT_SECONDS.to_string(),
            ),
        });
    }
    if !translated(config).is_empty() {
        out.push(Expectation {
            // The timeout set on no connection: each would keep the
            // kernel's five days.
            breaker: without_rules("translation", "ct timeout set"),
            id: "firewall:tracking/translated".to_owned(),
            level: Level::Three,
            origin,
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    "nft list ct timeout inet atomos translated | grep -qF 'established : 2h4m' \
                     && nft list chain inet atomos translation | grep -qF 'ct timeout set \
                     \"translated\"'"
                        .to_owned(),
                ],
            },
        });
    }
    out
}

/// That each port the SYN proxy answers is kept from the tracker above the
/// threshold `atomos-init` derived from the table it sized, `wanted` --
/// a [`crate::filtering::FLOOD_SHARE`]th of it over every proxied port, for
/// [`crate::filtering::HANDSHAKE_SECONDS`] each entry. Broken by every limit
/// of a SYN a second, written into the ruleset again.
fn thresholds(wanted: &str, proxied: &[crate::filtering::Proxied], origin: Origin) -> Expectation {
    use crate::filtering::{FLOOD_SHARE, HANDSHAKE_SECONDS};
    let names: Vec<String> = proxied
        .iter()
        .map(|opening| quoted(&opening.limit))
        .collect();
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "nft list ruleset > {SAVED} && {{ echo 'flush ruleset'; sed 's|^\\(\t*rate over \\)[0-9]*/second$|\\11/second|' {SAVED}; }} | nft -f -"
            ),
            mends: format!("nft flush ruleset && nft -f {SAVED}"),
        },
        id: "firewall:handshake_thresholds".to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: vec![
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
        },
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
/// to a scanner a port that is closed.
fn answering(config: &Config) -> Vec<Expectation> {
    use crate::openings::Of;
    let openings = crate::openings::openings(config);
    config
        .networks
        .iter()
        .map(|network| {
            let name = &network.name.value;
            let mut ports: Vec<Port> = openings
                .iter()
                .filter(|opening| &opening.from == name)
                // The backup's endpoint answers its one peer alone, never the
                // scanner's address.
                .filter(|opening| {
                    !matches!(opening.of, Of::WireGuard(_) | Of::Link(_) | Of::Backup(_))
                })
                // A service of the operator's over UDP answers in its own
                // protocol, which a scanner does not speak.
                .filter(|opening| {
                    !(matches!(opening.of, Of::Service(_)) && opening.protocol == Protocol::Udp)
                })
                // A service narrowed to countries answers no scanner at the
                // prober's address, which no country holds (decision 0092):
                // `services:narrowed/` asks it refused.
                .filter(|opening| {
                    crate::threats::narrowed_on(
                        config,
                        &opening.from,
                        opening.protocol,
                        opening.port,
                    )
                    .is_none()
                })
                .map(|opening| Port {
                    protocol: opening.protocol,
                    number: opening.port,
                })
                .collect();
            ports.sort();
            ports.dedup();
            Expectation {
                breaker: Breaker::OfItsKind,
                id: format!("firewall:answers/{name}"),
                level: Level::Four,
                origin: Origin::declared("networks.name", network.name.defined.line()),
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
/// when it fails to load: NetworkManager requires the firewall's unit and
/// starts after it, as systemd reads the two (measurement 0043).
fn before_the_network() -> Expectation {
    Expectation {
        // The firewall module's ordering of the network after the ruleset,
        // set aside.
        breaker: Breaker::Commands {
            breaks: format!(
                "mv {ORDERED} /run/atomos-broken-ordering.conf && systemctl daemon-reload"
            ),
            mends: format!(
                "mv /run/atomos-broken-ordering.conf {ORDERED} && systemctl daemon-reload"
            ),
        },
        id: "firewall:before_the_network".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("firewall"),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                "for property in Requires After; do systemctl show --property=$property --value \
                 NetworkManager.service | tr ' ' '\\n' | grep -qx nftables.service || exit 1; \
                 done"
                    .to_owned(),
            ],
        },
    }
}

/// Whether this pair passes traffic, and where the answer came from -- asked
/// as a client of a group where every entry for the pair is narrowed to
/// groups, because from anybody else it does not.
fn routing(config: &Config, from: &str, to: &str) -> Expectation {
    let entries: Vec<&Route> = config
        .firewall
        .routes
        .iter()
        .filter(|r| r.from.value == from && r.to.value == to)
        .collect();
    let route = entries.first().copied();
    let member = if entries.iter().all(|entry| !entry.client_groups.is_empty()) {
        route.and_then(|route| member_of(config, route))
    } else {
        None
    };

    let origin = route.map_or_else(
        // No entry at all: the claim comes from the default, which is closed.
        || Origin::defaulted("firewall.routes"),
        |r| Origin::declared("firewall.routes.from", r.from.defined.line()),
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
                member,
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

/// The client a route narrowed to groups is asked as: the first of the first
/// group it names. None for a route open to its whole network.
fn member_of(config: &Config, route: &Route) -> Option<Member> {
    let named = route.client_groups.first()?;
    let group = config
        .firewall
        .client_groups
        .iter()
        .find(|group| group.name.value == named.value)?;
    let client = group.clients.first()?;
    Some(Member {
        ip: client.address.value.clone(),
        mac: client.mac.as_ref().map(|mac| mac.value.clone()),
    })
}

/// What a route restricts itself to, when it restricts itself.
fn narrowing(config: &Config, route: &Route) -> Vec<Expectation> {
    let mut out = Vec::new();
    let pair = format!("{}->{}", route.from.value, route.to.value);

    // Level one accepted every port, so each one parses.
    let ports = route
        .ports
        .iter()
        .filter_map(|declared| parse_port(&declared.value).map(|port| (declared, port)));

    // Narrowed to groups: asked as one of their clients, and -- what makes
    // it a narrowing -- not let through for a host on the network that is in
    // none of them.
    let member = member_of(config, route);
    let shut_out = |port: Option<Port>, line| Expectation {
        breaker: Breaker::OfItsKind,
        id: format!(
            "firewall:narrowed_out/{pair}/{}",
            port.map_or_else(|| "any".to_owned(), Port::written)
        ),
        level: Level::Four,
        origin: Origin::declared("firewall.routes.client_groups", line),
        check: Check::DoesNotRouteFrom {
            from: route.from.value.clone(),
            to: route.to.value.clone(),
            port,
        },
    };
    for (declared, port) in ports {
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("firewall:port/{pair}/{}", declared.value),
            level: Level::Four,
            origin: Origin::declared("firewall.routes.ports", declared.defined.line()),
            // Forwarded: approached from one network, answered by a host on
            // the other.
            check: Check::ForwardsPort {
                from: route.from.value.clone(),
                to: route.to.value.clone(),
                port,
                member: member.clone(),
            },
        });
        if let Some(named) = route.client_groups.first().filter(|_| member.is_some()) {
            out.push(shut_out(Some(port), named.defined.line()));
        }
    }
    if route.ports.is_empty()
        && let Some(named) = route.client_groups.first().filter(|_| member.is_some())
    {
        out.push(shut_out(None, named.defined.line()));
    }

    // The pair, as every rule about it begins in what nftables lists.
    let between = format!(
        "iifname \"{}\" oifname \"{}\"",
        route.from.value, route.to.value
    );

    // Every group a route names exists: the check step refused the rest.
    let named = route.client_groups.iter().filter_map(|named| {
        let group = config
            .firewall
            .client_groups
            .iter()
            .find(|group| group.name.value == named.value)?;
        Some((named, group))
    });
    for (named, group) in named {
        out.push(Expectation {
            breaker: flushed(),
            id: format!("firewall:only/{pair}/{}", named.value),
            level: Level::Two,
            origin: Origin::declared("firewall.routes.client_groups", named.defined.line()),
            check: Check::CommandOutputContains {
                argv: nft_ruleset(),
                needle: format!("{between} {} ", matched(group)),
            },
        });
    }
    if let Some(rated) = route.rated() {
        // An entry's own: a pair may have one for each set of groups, and the
        // check step refuses two for the same set.
        let entry = if route.client_groups.is_empty() {
            pair.clone()
        } else {
            let mut groups: Vec<&str> = route
                .client_groups
                .iter()
                .map(|g| g.value.as_str())
                .collect();
            groups.sort_unstable();
            format!("{pair}/{}", groups.join(","))
        };
        out.extend(limited(
            ("firewall:rate", &entry),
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
/// holds it in the named limit -- one for the entry, the group or the client,
/// however many rules count through it -- and that rules do count through it.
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
        let line = rate.defined.line();
        let origin = Origin::declared(field, line);
        let name = name(way);
        let way = way.word();
        out.push(Expectation {
            breaker: flushed(),
            id: format!("{kind}/{subject}/{way}"),
            level: Level::Two,
            origin: origin.clone(),
            check: Check::CommandOutputContains {
                argv: ["nft", "list", "limit", "inet", "atomos", name.as_str()]
                    .map(str::to_owned)
                    .to_vec(),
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

/// The half that makes a narrowing one, asked of nftables port by port
/// (Q-095): of the rules that accept a port a narrowed entry grants, every one
/// matches the sets of the entries that grant it, and one does.
///
/// A pair may be open to its whole source network on some ports beside them --
/// the check step refuses a port in both -- so the claim is about the ports the
/// narrowed entries name, each on its own. A narrowed entry with no ports
/// grants every port nothing else on the pair answers for, and that is one
/// more claim: every such port, through its groups' sets only.
fn narrowed(config: &Config) -> Vec<Expectation> {
    let mut pairs: BTreeMap<(&str, &str), Vec<&Route>> = BTreeMap::new();
    for route in config
        .firewall
        .routes
        .iter()
        .filter(|route| !route.client_groups.is_empty())
    {
        pairs
            .entry((route.from.value.as_str(), route.to.value.as_str()))
            .or_default()
            .push(route);
    }

    let mut out = Vec::new();
    for ((from, to), narrowed) in pairs {
        let ports_of = |route: &Route| -> BTreeSet<Port> {
            route
                .ports
                .iter()
                .filter_map(|port| parse_port(&port.value))
                .collect()
        };
        let named: BTreeSet<Port> = narrowed.iter().flat_map(|route| ports_of(route)).collect();
        let claim =
            |port: Option<Port>, exempt: Vec<Port>, grantors: &[&Route], origin| Expectation {
                breaker: flushed(),
                id: format!(
                    "firewall:narrowed/{from}->{to}/{}",
                    port.map_or_else(|| "any".to_owned(), Port::written)
                ),
                level: Level::Two,
                origin,
                check: Check::NarrowedTo {
                    from: from.to_owned(),
                    to: to.to_owned(),
                    port,
                    exempt,
                    sets: sets_of(config, grantors),
                },
            };

        // Each port once, from the first entry that names it -- whose line the
        // claim points at -- granted by every entry that names it or no port.
        let mut claimed = BTreeSet::new();
        let declared = narrowed
            .iter()
            .flat_map(|route| &route.ports)
            // Level one accepted every port, so each one parses.
            .filter_map(|written| Some((written, parse_port(&written.value)?)));
        for (written, port) in declared {
            if !claimed.insert(port) {
                continue;
            }
            let grantors: Vec<&Route> = narrowed
                .iter()
                .copied()
                .filter(|route| route.ports.is_empty() || ports_of(route).contains(&port))
                .collect();
            out.push(claim(
                Some(port),
                Vec::new(),
                &grantors,
                Origin::declared("firewall.routes.ports", written.defined.line()),
            ));
        }

        let everything: Vec<&Route> = narrowed
            .iter()
            .copied()
            .filter(|route| route.ports.is_empty())
            .collect();
        if let Some(first) = everything.first() {
            // Every port but the ones the open entry carries and the other
            // narrowed entries name, which the claims above answer for.
            let open = config
                .firewall
                .routes
                .iter()
                .filter(|route| {
                    route.client_groups.is_empty()
                        && route.from.value == from
                        && route.to.value == to
                })
                .flat_map(ports_of);
            let exempt: BTreeSet<Port> = open.chain(named.iter().copied()).collect();
            out.push(claim(
                None,
                exempt.into_iter().collect(),
                &everything,
                Origin::declared(
                    "firewall.routes.client_groups",
                    first.client_groups[0].defined.line(),
                ),
            ));
        }
    }
    out
}

/// The sets the entries' groups are, loose and bound, each once and in order.
fn sets_of(config: &Config, entries: &[&Route]) -> Vec<String> {
    let mut sets = BTreeSet::new();
    for group in entries
        .iter()
        .flat_map(|route| &route.client_groups)
        .filter_map(|named| {
            config
                .firewall
                .client_groups
                .iter()
                .find(|group| group.name.value == named.value)
        })
    {
        if group.clients.iter().any(|client| client.mac.is_none()) {
            sets.insert(group_set(&group.name.value));
        }
        if group.clients.iter().any(|client| client.mac.is_some()) {
            sets.insert(bound_set(&group.name.value));
        }
    }
    sets.into_iter().collect()
}

/// A group becomes a named set in the ruleset; its members become entries.
///
/// Membership is asked with `nft get element`, which answers for the one
/// element asked about: a needle in the listed set would let `192.168.10.5`
/// pass on `192.168.10.50`, and nftables wraps a long list over several lines.
fn groups(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    for group in &config.firewall.client_groups {
        let name = &group.name.value;
        let network = &group.network.value;
        // A limit is written into the rules of the routes that narrow to the
        // group; a group no route uses has none to claim.
        let routed = config
            .firewall
            .routes
            .iter()
            .any(|route| route.client_groups.iter().any(|named| named.value == *name));
        let served = config
            .networks
            .iter()
            .any(|n| n.name.value == *network && n.role.value == Role::Provider);

        out.push(Expectation {
            breaker: flushed(),
            id: format!("firewall:group/{name}"),
            level: Level::Two,
            origin: Origin::declared("firewall.client_groups.name", group.name.defined.line()),
            check: Check::CommandOutputContains {
                argv: nft_ruleset(),
                needle: format!("set {} {{", set_of(group)),
            },
        });

        for client in &group.clients {
            let ip = &client.address.value;
            let (set, element) = match &client.mac {
                None => (group_set(name), ip.clone()),
                Some(mac) => (bound_set(name), format!("{} . {ip}", mac.value)),
            };
            out.push(Expectation {
                breaker: flushed(),
                id: format!("firewall:member/{name}/{ip}"),
                level: Level::Two,
                origin: Origin::declared(
                    "firewall.client_groups.clients.address",
                    client.address.defined.line(),
                ),
                check: Check::CommandOutputContains {
                    argv: nft_element(&set, &element),
                    needle: format!("elements = {{ {element} }}"),
                },
            });

            if let Some(mac) = &client.mac {
                out.push(bound_only(group, ip, mac));
                // And the address is kept for it on the network the group is
                // on, where this machine hands addresses out.
                if served {
                    out.push(Expectation {
                        breaker: Breaker::OfItsKind,
                        id: format!("firewall:reserved/{name}/{ip}"),
                        level: Level::One,
                        origin: Origin::declared(
                            "firewall.client_groups.network",
                            group.network.defined.line(),
                        ),
                        check: Check::FileContains {
                            path: format!("/etc/kea/subnets/{network}.json"),
                            needle: format!(
                                "{{ \"hw-address\": \"{}\", \"ip-address\": \"{ip}\" }}",
                                mac.value
                            ),
                        },
                    });
                }
            }

            if let Some(rated) = client.rated().filter(|_| routed) {
                out.extend(limited(
                    ("firewall:member_rate", &format!("{name}/{ip}")),
                    [
                        "firewall.client_groups.clients.rate",
                        "firewall.client_groups.clients.upload",
                        "firewall.client_groups.clients.download",
                    ],
                    rated,
                    |way| client_limit(name, ip, way),
                ));
            }
        }

        if let Some(rated) = group.rated().filter(|_| routed) {
            out.extend(limited(
                ("firewall:group_rate", name),
                [
                    "firewall.client_groups.rate",
                    "firewall.client_groups.upload",
                    "firewall.client_groups.download",
                ],
                rated,
                |way| group_limit(name, way),
            ));
        }
    }
    out
}

/// The set a rule names for a group: the plain one when any client is named
/// by address alone, the hardware-bound one when every client is bound.
fn set_of(group: &Group) -> String {
    if group.clients.iter().any(|client| client.mac.is_none()) {
        group_set(&group.name.value)
    } else {
        bound_set(&group.name.value)
    }
}

/// How a rule matches a group's clients, as nftables lists it.
fn matched(group: &Group) -> String {
    if group.clients.iter().any(|client| client.mac.is_none()) {
        format!("ip saddr @{}", group_set(&group.name.value))
    } else {
        format!("ether saddr . ip saddr @{}", bound_set(&group.name.value))
    }
}

/// Kea's unit, where the machine hands addresses out.
const DHCP_SERVER: &str = "kea-dhcp4-server.service";

/// The unit a breaker's DHCP server runs as for its moment.
const BROKEN_DHCP: &str = "atomos-broken-dhcp.service";

/// A breaker that gives the network `target`, at `address`, a DHCP server
/// after all, for a moment: the test daemon's own (`serve-dhcp`), handing out
/// the address after the machine's -- an offer is what the claim asks
/// about, and nothing else is one -- with the firewall letting it be asked.
/// Where Kea runs (`kea`), it is stopped for the moment, as the daemon's
/// server takes port 67 on the network's device, which Kea's own socket on
/// every address would share. A network served is one with an
/// address, which the check step saw to.
fn pooled(target: &str, address: &str, kea: bool) -> Breaker {
    let (octets, prefix) = crate::schema::networks::parse_cidr(address).unwrap_or_default();
    let own = Ipv4Addr::from(octets);
    let network = u32::from(own) & crate::schema::networks::mask(prefix);
    let broadcast = network | !crate::schema::networks::mask(prefix);
    let next = u32::from(own).wrapping_add(1);
    let offered = Ipv4Addr::from(if next < broadcast { next } else { network + 1 });
    let (stopped, started) = if kea {
        (
            format!(" && systemctl stop {DHCP_SERVER}"),
            format!(" && systemctl start {DHCP_SERVER}"),
        )
    } else {
        (String::new(), String::new())
    };
    Breaker::Commands {
        breaks: format!(
            "nft list ruleset > {SAVED} && nft insert rule inet atomos input iifname '\"{target}\"' \
             udp dport {DHCP} accept{stopped} && systemd-run --quiet --unit={BROKEN_DHCP} \
             /usr/lib/atomos/atomos-testd serve-dhcp {target} {own} {offered} {prefix} \
             /run/atomos-broken-dhcp.lease"
        ),
        mends: format!(
            "{{ systemctl stop {BROKEN_DHCP} || :; }}{started} && nft flush ruleset && nft -f \
             {SAVED}"
        ),
    }
}

/// Every client's ceiling in the connection table, as nftables holds them
/// (Q-156, Q-196, measurement 0051): everyone's, and a group's own where it
/// says. The table itself is [`tracking`]'s.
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
    for group in &config.firewall.client_groups {
        let Some(connections) = &group.connections else {
            continue;
        };
        let name = &group.name.value;
        if let Some(concurrent) = &connections.value.concurrent {
            out.push(ruled(
                format!("firewall:ceiling/{name}/concurrent"),
                Origin::declared(
                    "firewall.client_groups.connections.concurrent",
                    concurrent.defined.line(),
                ),
                format!(
                    "add @atomos_concurrent_{name} {{ ip saddr ct count over {} }}",
                    concurrent.value
                ),
            ));
        }
        if let (Some(new), Some(per_second)) =
            (&connections.value.new, connections.value.new_a_second())
        {
            out.push(ruled(
                format!("firewall:ceiling/{name}/new"),
                Origin::declared("firewall.client_groups.connections.new", new.defined.line()),
                format!(
                    "add @atomos_new_{name} {{ ip saddr limit rate over {per_second}/second burst \
                     {} packets }}",
                    per_second.saturating_mul(4)
                ),
            ));
        }
    }
    out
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
    let kea = config
        .networks
        .iter()
        .any(|network| network.role.value == Role::Provider && network.dhcp.is_some());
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
                origin: Origin::declared("networks.dhcp", dhcp.range.defined.line()),
                check: Check::PortReachableFrom {
                    network: target.clone(),
                    on: target.clone(),
                    port: Port::udp(DHCP),
                },
            },
            None => Expectation {
                breaker: pooled(target, &served.address.value, kea),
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
        if !config.is_tunnel(served) {
            out.push(pooled_or_not);
        }

        for (service, port) in CORE_SERVICES {
            for from in &config.networks {
                if from.name.value == *target {
                    // On the network it serves, the service answers.
                    out.push(Expectation {
                        breaker: Breaker::OfItsKind,
                        id: format!("services:{service}/{target}"),
                        level: Level::Four,
                        origin: Origin::declared("networks.role", served.role.defined.line()),
                        check: Check::PortReachableFrom {
                            network: target.clone(),
                            on: target.clone(),
                            port: Port::udp(*port),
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
                        port: Port::udp(*port),
                    },
                });
            }
        }
    }
    out
}

/// Where this machine answers an echo, and where an echo crosses it (Q-255):
/// on each network it serves, and on none other -- one the internet is
/// behind least of all; and through each route that names no port and no
/// group, which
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
                origin: match network.reaches_internet() {
                    _ if answered => Origin::declared("networks.role", network.role.defined.line()),
                    Some(internet) => {
                        Origin::declared("networks.internet", internet.defined.line())
                    }
                    None => Origin::defaulted("firewall"),
                },
                check: Check::EchoAnswered {
                    network: name.clone(),
                    answered,
                },
            }
        })
        .collect();
    for route in &config.firewall.routes {
        let (from, to) = (&route.from.value, &route.to.value);
        let entries: Vec<&Route> = config
            .firewall
            .routes
            .iter()
            .filter(|entry| entry.from.value == *from && entry.to.value == *to)
            .collect();
        // A pair is claimed once, from its first entry; one narrowed to
        // groups alone carries the echo of their clients, which the claim
        // does not ask as.
        if !std::ptr::eq(entries[0], route)
            || entries
                .iter()
                .any(|entry| entry.ports.is_empty() && !entry.client_groups.is_empty())
        {
            continue;
        }
        let answered = entries
            .iter()
            .any(|entry| entry.ports.is_empty() && entry.client_groups.is_empty());
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: format!(
                "firewall:{}/{from}->{to}",
                if answered { "echoes" } else { "no_echoes" }
            ),
            level: Level::Four,
            origin: Origin::declared("firewall.routes.from", route.from.defined.line()),
            check: Check::Echoed {
                from: from.clone(),
                to: to.clone(),
                answered,
            },
        });
    }
    out
}

/// What an inward service on a network the internet is behind, and does not
/// reach into, is accepted from (Q-330), as the loaded ruleset says: its
/// network's own IPv4 subnet, and its link's IPv6 neighbours -- three claims
/// to an opening, the two accepts and the absence of one from any source,
/// each with a breaker that undoes it.
fn within_the_subnet(config: &Config) -> Vec<Expectation> {
    let openings = crate::openings::openings(config);
    let mut out = Vec::new();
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
            || Origin::declared("networks.address", network.address.defined.line()),
            |range| Origin::declared("networks.range", range.defined.line()),
        );
        for opening in openings.iter().filter(|opening| &opening.from == name) {
            let (protocol, port) = (opening.protocol.word(), opening.port);
            // Up to the port and the space after it: an opening is accepted
            // from a sender its ceiling's set holds, which the rule says
            // after the port, and the space keeps port 22 from matching 2222.
            let accepted =
                |source: String| format!("iifname \"{name}\" {source} {protocol} dport {port} ");
            let link_local = crate::openings::LINK_LOCAL;
            out.push(Expectation {
                breaker: flushed(),
                id: format!("firewall:within/{name}/{protocol}/{port}"),
                level: Level::Two,
                origin: origin.clone(),
                check: Check::CommandOutputContains {
                    argv: nft_ruleset(),
                    needle: accepted(format!("ip saddr {subnet}")),
                },
            });
            out.push(Expectation {
                breaker: flushed(),
                id: format!("firewall:within_link/{name}/{protocol}/{port}"),
                level: Level::Two,
                origin: origin.clone(),
                check: Check::CommandOutputContains {
                    argv: nft_ruleset(),
                    needle: accepted(format!("ip6 saddr {link_local}")),
                },
            });
            // From any source at all: what the ruleset would say if the
            // opening were not narrowed -- every opening is accepted by
            // recording its sender, after the port -- added beside it, with
            // a set of its own.
            let unnarrowed = format!("iifname \"{name}\" {protocol} dport {port} update @");
            out.push(Expectation {
                breaker: Breaker::Commands {
                    breaks: format!(
                        "nft list ruleset > {SAVED} && nft add set inet atomos broken \
                         '{{ type ipv4_addr; flags dynamic,timeout; timeout 10m; }}' && nft add \
                         rule inet atomos input {unnarrowed}broken '{{ ip saddr }}' accept"
                    ),
                    mends: format!("nft flush ruleset && nft -f {SAVED}"),
                },
                id: format!("firewall:not_beyond/{name}/{protocol}/{port}"),
                level: Level::Two,
                origin: Origin::declared("networks.internet", internet.defined.line()),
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
/// through it (Q-199), as the loaded ruleset says: the accept from the
/// network's interface back out of it is there where they are together, and
/// nowhere where they are isolated.
fn clients(config: &Config) -> Vec<Expectation> {
    config
        .networks
        .iter()
        .filter(|network| network.role.value == crate::schema::networks::Role::Provider)
        .map(|network| {
            let name = &network.name.value;
            let needle = format!("iifname \"{name}\" oifname \"{name}\" accept");
            let argv = nft_ruleset();
            Expectation {
                // None: the accept taken away with the ruleset. Its clients:
                // one added to it.
                breaker: match network.isolation_or_default() {
                    crate::schema::networks::Isolation::None => flushed(),
                    crate::schema::networks::Isolation::Clients => Breaker::Commands {
                        breaks: format!(
                            "nft list ruleset > {SAVED} && nft add rule inet atomos forward {needle}"
                        ),
                        mends: format!("nft flush ruleset && nft -f {SAVED}"),
                    },
                },
                id: format!("networks:isolation/{name}"),
                // What the kernel holds, which is the operating system having
                // taken the setting.
                level: Level::Two,
                origin: network.isolation.as_ref().map_or_else(
                    || Origin::defaulted("networks.isolation"),
                    |isolation| Origin::declared("networks.isolation", isolation.defined.line()),
                ),
                check: match network.isolation_or_default() {
                    crate::schema::networks::Isolation::None => {
                        Check::CommandOutputContains { argv, needle }
                    }
                    crate::schema::networks::Isolation::Clients => {
                        Check::CommandOutputExcludes { argv, needle }
                    }
                },
            }
        })
        .collect()
}

/// Where the firewall module has the network wait for the ruleset
/// (`atomos-modules`), which a breaker sets aside.
const ORDERED: &str = "/etc/systemd/system/NetworkManager.service.d/20-atomos-firewall.conf";

/// Where a breaker keeps the loaded ruleset while it is broken.
const SAVED: &str = "/run/atomos-broken.nft";

/// A breaker that empties the loaded ruleset, and loads it again as it was
/// (Q-230).
fn flushed() -> Breaker {
    Breaker::Commands {
        breaks: format!("nft list ruleset > {SAVED} && nft flush ruleset"),
        mends: format!("nft flush ruleset && nft -f {SAVED}"),
    }
}

fn nft_ruleset() -> Vec<String> {
    vec!["nft".to_owned(), "list".to_owned(), "ruleset".to_owned()]
}

/// Ask nftables about one element of one of atomos's sets.
/// Bound means only from that hardware: the address is not also in the set
/// that does not ask -- or there is no such set, when every client of the
/// group is bound. Asked as a yes or no, with the bound set there first: a
/// command that fails because nothing is loaded has not said the address is
/// absent.
fn bound_only(group: &Group, ip: &str, mac: &serde_saphyr::Spanned<String>) -> Expectation {
    let name = &group.name.value;
    let loose = group_set(name);
    let bound = bound_set(name);
    let absent = if group.clients.iter().any(|client| client.mac.is_none()) {
        format!("! nft get element inet atomos {loose} '{{ {ip} }}' >/dev/null 2>&1")
    } else {
        format!("! nft list set inet atomos {loose} >/dev/null 2>&1")
    };
    Expectation {
        breaker: flushed(),
        id: format!("firewall:member_mac/{name}/{ip}"),
        level: Level::Two,
        origin: Origin::declared("firewall.client_groups.clients.mac", mac.defined.line()),
        check: Check::CommandSucceeds {
            argv: shell(&format!(
                "nft list set inet atomos {bound} >/dev/null && {absent}"
            )),
        },
    }
}

/// A script, for a claim whose question is the yes or no of a pipeline. Every
/// value put into one has been held to a name's or an address's characters.
fn shell(script: &str) -> Vec<String> {
    vec!["sh".to_owned(), "-c".to_owned(), script.to_owned()]
}

fn nft_element(set: &str, element: &str) -> Vec<String> {
    ["nft", "get", "element", "inet", "atomos", set]
        .map(str::to_owned)
        .into_iter()
        .chain([format!("{{ {element} }}")])
        .collect()
}
