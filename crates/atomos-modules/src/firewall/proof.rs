// SPDX-License-Identifier: Apache-2.0

//! The proof before the version (roadmap M21.24; the owner's A-8 (a) of
//! 2026-12-18; [decision 0309](../../../../docs/decisions/0309-the-ruleset-proved-from-its-text.md)):
//! the ruleset a step writes, read as the kernel will load it, held to what
//! the plan intends -- the isolation matrix (V1), the administrators' way
//! in (V2) and the IPv6 boundary (V6) -- before a plan with the step
//! exists. Validating a
//! configuration derives its plan, and so refuses what building would.
//!
//! The intent is said here from the configuration's meaning, not from the
//! ruleset's text: what a route carries (Q-255), the clients of a network
//! that reach each other unless it isolates them (Q-199) -- and, where it
//! keeps them apart, reach a machine of the project on what that machine
//! opens there (Q-492's hairpins) -- a link between sites between the
//! networks it names at its two ends (Q-274, realuse-r12-1), and the
//! administrators' ways in ([`super::administrators`]) from every address
//! the plan lets an administrator come from on that network. The
//! ruleset's text is `atomos_ruleset`'s to read and evaluate.
//!
//! What the configuration's words name is read once, by the module's own
//! functions, for the rules and for the intent alike -- the networks a
//! route's ends name ([`super::pairs`]), the ports it carries
//! ([`super::Carriage`]), a network's devices, the administrators'
//! openings and the networks IPv6 may be on ([`ipv6::networks`], whose
//! interfaces the set [`ipv6::LINKS`] holds as the image writes it, and to
//! which a link joined at run time is added only on a machine with a
//! desktop session, where persons sit and join networks nobody named,
//! the set being constant on every other):
//! one reading of the schema, not two that could drift apart
//! (decision 0309). A misreading there is no breach of the ruleset's
//! properties but of the configuration's meaning, which the module's own
//! tests hold it to. What the proof guards against on that side is a
//! reading that leaves it nothing to prove: a network `ssh.reachable_from`
//! names where no way in arrives is refused.

use atomos_config::egress;
use atomos_config::filtering::{self, BOGONS};
use atomos_config::ipv6;
use atomos_config::schema::Config;
use atomos_config::schema::firewall::CONNECTION_TABLE;
use atomos_config::schema::networks::{Isolation, Network, Role, parse_cidr, parse_octets};
use atomos_modulekit::module::{Asking, Error};
use atomos_modulekit::step::Step;
use atomos_port::Protocol;
use atomos_ruleset::evaluation::Included;
use atomos_ruleset::proof::{Carried, Crossing, Essential, Intent, Ipv6, WayIn, Withheld};
use atomos_ruleset::reach::Question;
use atomos_ruleset::rules::{self, Interval, protocols};

use super::reach::{self, Reach};
use super::{Carriage, ID, PODS_BRIDGE, administrators, once, pairs, pods_crossings};

/// Prove the ruleset `step` writes for the configuration `asking` asks,
/// and hold it to every claim of who reaches what the image makes: the
/// claims, each answered.
///
/// # Errors
///
/// [`Error::Unsupported`]: the ruleset cannot be read or evaluated, it
/// breaks a property, each finding said, or it contradicts a claim.
pub(super) fn proved(asking: &Asking<'_>, step: &Step) -> Result<Vec<Reach>, Error> {
    held(asking, step, &super::rendered(step)?)
}

/// Prove `text`, the ruleset `step` writes for the configuration `asking`
/// asks -- or a mutant of it -- and hold it to the image's claims of who
/// reaches what, by one evaluation: the claims, each answered. The proof is
/// the one its command made of the same ruleset, includes, intent and
/// questions where it made one ([`atomos_modulekit::proofs::Kept`]); what
/// is checked around it is checked at every asking.
pub(super) fn held(asking: &Asking<'_>, step: &Step, text: &str) -> Result<Vec<Reach>, Error> {
    let config: &Config = asking.claimed();
    if let Some(network) = unreached(config) {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "ssh.reachable_from names {network}, where the plan gives an administrator no \
                 way in for the proof before the version (roadmap M21.24) to hold"
            ),
        });
    }
    let refused = |what: &str, error: &dyn std::error::Error| Error::Unsupported {
        module: ID,
        problem: format!(
            "{what} (the proof before the version, roadmap M21.24): {}",
            atomos_error::said(error)
        ),
    };
    let ruleset = read(text)?;
    let includes = Includes::of(config, step);
    let asked = reach::asked(asking.claimed());
    let questions: Vec<Question> = asked.iter().map(|asked| asked.question.clone()).collect();
    // The SYN proxy's thresholds: the image's for the least table, and the
    // start's, which redefine each to a limit of its kind where it wrote
    // them -- a file the evaluation refuses where it holds anything else,
    // and which changes no fate: one proof holds where the start wrote
    // none and where it wrote them.
    let started = includes.sized(config, u64::from(CONNECTION_TABLE));
    let proven = asking
        .proofs()
        .prove(&ruleset, &started.said(), &intent(config), &questions)
        .map_err(|error| refused("the ruleset this configuration makes is refused", &error))?;
    reach::held(asked, proven.answers)
}

/// `text`, the ruleset a step writes, read as the kernel will load it: what
/// the proof and every question of who reaches what read, one reading.
///
/// # Errors
///
/// [`Error::Unsupported`]: it does not read, with where and why.
pub(super) fn read(text: &str) -> Result<rules::Ruleset, Error> {
    rules::read(text).map_err(|error| Error::Unsupported {
        module: ID,
        problem: format!(
            "the ruleset this configuration makes cannot be read (the proof before the \
             version, roadmap M21.24): {}",
            atomos_error::said(&error)
        ),
    })
}

/// What the files the ruleset includes hold, as their writers say: the
/// limits of the handshakes the step writes for the least table, the
/// start's for the table it sized where it wrote them, the sets of
/// countries the feeds fill, and on a member of a cluster its pods' own
/// addresses, which
/// k3s's unit writes as the one element of their set after the table
/// (decision 0148). What the proof and every question of who reaches what
/// read the ruleset with, one list.
pub(super) struct Includes {
    /// The handshakes' limits, the step's own text.
    handshakes: String,
    /// The handshakes' limits the start writes for the table it sized, none
    /// where it wrote none.
    start: String,
    /// The sets of countries the feeds fill.
    countries: Vec<String>,
    /// Where the pods' addresses are written, on a member of a cluster.
    pods: Option<String>,
}

impl Includes {
    /// What `step`, made for `config`, includes.
    pub(super) fn of(config: &Config, step: &Step) -> Self {
        Self {
            handshakes: step.inputs.get("handshakes").cloned().unwrap_or_default(),
            start: String::new(),
            countries: atomos_config::threats::narrowings(config)
                .iter()
                .map(|countries| atomos_config::threats::country_set(countries))
                .collect(),
            pods: config
                .cluster
                .as_ref()
                .map(|_| format!("{}/*.nft", atomos_node::pods::DIRECTORY)),
        }
    }

    /// These, where the start wrote the thresholds of a table of `entries`
    /// it sized for `config`'s proxied openings, which redefine the
    /// image's.
    pub(super) fn sized(&self, config: &Config, entries: u64) -> Self {
        let limits: Vec<String> = filtering::proxied(config)
            .into_iter()
            .map(|opening| opening.limit)
            .collect();
        Self {
            handshakes: self.handshakes.clone(),
            start: filtering::sized_handshake_limits(entries, &limits),
            countries: self.countries.clone(),
            pods: self.pods.clone(),
        }
    }

    /// Each file by its path, with what it holds.
    pub(super) fn said(&self) -> Vec<(&str, Included<'_>)> {
        let mut included = vec![
            (
                atomos_connection_table::LEAST_HANDSHAKES,
                Included::Declarations(self.handshakes.as_str()),
            ),
            (
                atomos_connection_table::SIZED_HANDSHAKES,
                Included::Redefinitions(self.start.as_str()),
            ),
            (
                atomos_feeds::floor::SETS,
                Included::Elements(self.countries.clone()),
            ),
        ];
        if let Some(pods) = &self.pods {
            included.push((
                pods.as_str(),
                Included::Elements(vec![atomos_node::pods::SET.to_owned()]),
            ));
        }
        included
    }
}

/// A network `ssh.reachable_from` names that no way in of the
/// administrators' arrives on, where V2 would have nothing to prove.
fn unreached(config: &Config) -> Option<String> {
    let ways = administrators(config);
    config
        .ssh
        .iter()
        .flat_map(|ssh| ssh.reachable_from.value.iter())
        .map(|network| network.value.clone())
        .find(|network| !ways.iter().any(|way| way.network.name.value == *network))
}

/// What `config` intends of its ruleset.
fn intent(config: &Config) -> Intent {
    let mut interfaces = Vec::new();
    for network in &config.networks {
        for device in config.interfaces(&network.name.value) {
            once(&mut interfaces, device.name);
        }
    }
    for link in &config.links {
        once(&mut interfaces, link.name.clone());
    }
    // An administrator's answer leaves by the way in it came by, so none
    // comes from what a tunnel other than that way carries: the ruleset
    // drops what is sent there by any other link (`carried`).
    let carried = carried(config);
    Intent {
        interfaces,
        crossings: crossings(config),
        ways_in: administrators(config)
            .into_iter()
            .map(|way| WayIn {
                sources: left_by(&carried, &way.device).map_or_else(
                    || sources(config, way.network),
                    |left| common(&sources(config, way.network), &left),
                ),
                interface: way.device,
                protocol: match way.protocol {
                    Protocol::Tcp => protocols::TCP,
                    Protocol::Udp => protocols::UDP,
                },
                port: way.port,
                destination: way
                    .network
                    .written_address()
                    .then(|| prefix(&way.network.address.value.to_string(), true))
                    .flatten(),
                answered_by: way.answered_by.map(str::to_owned),
                because: way.because,
            })
            .collect(),
        ipv6: Ipv6 {
            interfaces: ipv6::networks(config)
                .into_iter()
                .map(str::to_owned)
                .collect(),
            joined: ipv6::joins_at_run_time(config),
            links: Some(ipv6::LINKS.to_owned()),
            essentials: essentials(),
        },
    }
}

/// [`ipv6::ESSENTIALS`] as the proof takes them, each type by its number
/// as the ruleset's reader reads its name. A name it did not know would
/// leave that type out, and the proof would refuse the ruleset's rule that
/// accepts it: never pass more than the configuration means.
fn essentials() -> Vec<Essential> {
    ipv6::ESSENTIALS
        .iter()
        .map(|essential| Essential {
            types: essential
                .types
                .iter()
                .filter_map(|name| rules::icmpv6_type(name))
                .collect(),
            hop_limit: essential.hop_limit,
            link_local_source: essential.link_local_source,
        })
        .collect()
}

/// What may cross between `config`'s networks: each route, each way it
/// is carried; each link between sites, both ways, between the networks
/// it names of this end and those it names of the other; and each
/// network's clients among themselves, where it does not isolate them --
/// its tunnel's peers with them -- or, where it keeps
/// them apart, to a machine of the project on each port it opens there,
/// from the one client it is narrowed to where it is.
fn crossings(config: &Config) -> Vec<Crossing> {
    let mut crossings = Vec::new();
    for route in &config.firewall.routes {
        let carriage = Carriage::of(route);
        let carried = if carriage.every {
            Carried::Ordinary
        } else {
            Carried::Ports {
                tcp: carriage.tcp.clone(),
                udp: carriage.udp.clone(),
            }
        };
        for (from, to) in pairs(config, &route.from.value, &route.to.value) {
            crossings.push(Crossing {
                from: from.name,
                to: to.name,
                carried: carried.clone(),
                sources: None,
                destinations: None,
                withheld: Vec::new(),
                because: format!(
                    "firewall.routes, {} to {}",
                    route.from.value, route.to.value
                ),
            });
        }
    }
    for link in &config.links {
        let theirs = link
            .peer
            .carries
            .iter()
            .filter_map(|carried| Some((carried, prefix(&carried.range, false)?)));
        for own in &link.sends {
            for (theirs, range) in theirs.clone() {
                let because = format!(
                    "the link {} to {}: {own} and {}'s {}",
                    link.name, link.peer.name, link.peer.name, theirs.network
                );
                crossings.push(Crossing {
                    from: own.clone(),
                    to: link.name.clone(),
                    carried: Carried::Everything,
                    sources: None,
                    destinations: Some(vec![range]),
                    withheld: Vec::new(),
                    because: because.clone(),
                });
                crossings.push(Crossing {
                    from: link.name.clone(),
                    to: own.clone(),
                    carried: Carried::Everything,
                    sources: Some(vec![range]),
                    destinations: None,
                    withheld: Vec::new(),
                    because,
                });
            }
        }
    }
    crossings.extend(hairpinned(config));
    crossings.extend(clustered(config));
    crossings.extend(among_clients(config));
    tunnelled_alone(config, &mut crossings);
    withheld(config, &mut crossings);
    crossings
}

/// What every crossing withholds of what it carries, as the forward chain
/// and the translation before it hold it (`egress`): on a machine that
/// forwards, what no router forwards ([`filtering::UNFORWARDED`]); from a
/// network whose DNS bypass is closed, its clients' questions to port 53,
/// which the machine answers itself, and DNS over TLS and over QUIC, port
/// 853 ([`egress::closed_dns`]); and on a route of every port to a way
/// out, the denylist's ports ([`egress::denied`]).
fn withheld(config: &Config, crossings: &mut [Crossing]) {
    let unforwarded: Option<Vec<Interval>> = config.forwards().then(|| {
        filtering::UNFORWARDED
            .iter()
            .map(|prefix| Interval {
                first: atomos_ip_address::number(prefix.network().address()),
                last: atomos_ip_address::number(prefix.last()),
            })
            .collect()
    });
    let closed: Vec<String> = egress::closed_dns(config)
        .into_iter()
        .flat_map(|network| config.interfaces(&network.name.value))
        .map(|device| device.name)
        .collect();
    let denied: Vec<(String, String, Vec<u16>, Vec<u16>)> = egress::denied(config)
        .into_iter()
        .flat_map(|denied| {
            let (tcp, udp) = (denied.over(Protocol::Tcp), denied.over(Protocol::Udp));
            pairs(config, denied.from, denied.to)
                .into_iter()
                .map(move |(from, to)| (from.name, to.name, tcp.clone(), udp.clone()))
        })
        .collect();
    for crossing in crossings {
        crossing
            .withheld
            .extend(unforwarded.iter().cloned().map(Withheld::Addresses));
        if closed.contains(&crossing.from) {
            for protocol in [protocols::TCP, protocols::UDP] {
                crossing.withheld.push(Withheld::Ports {
                    protocol,
                    ports: vec![egress::DNS, egress::ENCRYPTED_DNS],
                });
            }
        }
        for (from, to, tcp, udp) in &denied {
            if (from, to) != (&crossing.from, &crossing.to) {
                continue;
            }
            let over = [(protocols::TCP, tcp), (protocols::UDP, udp)];
            crossing
                .withheld
                .extend(over.into_iter().filter(|(_, ports)| !ports.is_empty()).map(
                    |(protocol, ports)| Withheld::Ports {
                        protocol,
                        ports: ports.clone(),
                    },
                ));
        }
    }
}

/// What a tunnel carries crosses to it alone (attack-r7-1): every crossing
/// that leaves by another interface is to every address but the prefixes a
/// tunnel carries, which the ruleset drops there (`carried`), whatever the
/// configuration permits between the two interfaces -- the routes asked
/// before `main` send them nowhere else while the tunnel is up, and the
/// firewall holds them while it is not.
fn tunnelled_alone(config: &Config, crossings: &mut [Crossing]) {
    let carried = carried(config);
    for crossing in crossings {
        if let Some(left) = left_by(&carried, &crossing.to) {
            crossing.destinations = Some(match &crossing.destinations {
                None => left,
                Some(destinations) => common(destinations, &left),
            });
        }
    }
}

/// The prefixes each tunnel of `config` carries, as intervals, by the links
/// they may leave by: the tunnel's interface and those beside it, each a
/// name or the start of names and a `*`.
fn carried(config: &Config) -> Vec<(Vec<String>, Vec<Interval>)> {
    config
        .carried()
        .into_iter()
        .map(|tunnel| {
            let prefixes = tunnel
                .prefixes
                .iter()
                .map(|prefix| Interval {
                    first: atomos_ip_address::number(prefix.network().address()),
                    last: atomos_ip_address::number(prefix.last()),
                })
                .collect();
            let mut links = tunnel.beside;
            links.push(tunnel.interface);
            (links, prefixes)
        })
        .collect()
}

/// Whether the link `interface` is one of `links`, as nftables matches a
/// name: the name itself, or one a `*` ends that it begins with.
fn among(links: &[String], interface: &str) -> bool {
    links.iter().any(|link| match link.strip_suffix('*') {
        Some(start) => interface.starts_with(start),
        None => link == interface,
    })
}

/// The addresses a packet that leaves by `interface` may go to, where a
/// tunnel that may not leave by `interface` carries any: every address but
/// those; none where nothing is carried elsewhere.
fn left_by(carried: &[(Vec<String>, Vec<Interval>)], interface: &str) -> Option<Vec<Interval>> {
    let elsewhere: Vec<Interval> = carried
        .iter()
        .filter(|(links, _)| !among(links, interface))
        .flat_map(|(_, prefixes)| prefixes.iter().copied())
        .collect();
    (!elsewhere.is_empty()).then(|| outside(&elsewhere))
}

/// The addresses both `one` and `other` hold, as intervals in order.
fn common(one: &[Interval], other: &[Interval]) -> Vec<Interval> {
    let mut both: Vec<Interval> = one
        .iter()
        .flat_map(|first| {
            other.iter().filter_map(move |second| {
                let low = first.first.max(second.first);
                let high = first.last.min(second.last);
                (low <= high).then_some(Interval {
                    first: low,
                    last: high,
                })
            })
        })
        .collect();
    both.sort();
    both
}

/// What crosses between a network's clients, where it does not keep them
/// apart: from each of its devices -- its wire and the tunnel beside it --
/// to each.
fn among_clients(config: &Config) -> Vec<Crossing> {
    let mut crossings = Vec::new();
    for network in &config.networks {
        if network.role.value != Role::Provider
            || network.isolation_or_default() == Isolation::Clients
        {
            continue;
        }
        let own = config.interfaces(&network.name.value);
        for from in &own {
            for to in &own {
                crossings.push(Crossing {
                    from: from.name.clone(),
                    to: to.name.clone(),
                    carried: Carried::Everything,
                    sources: None,
                    destinations: None,
                    withheld: Vec::new(),
                    because: format!("{}'s clients among themselves", network.name.value),
                });
            }
        }
    }
    crossings
}

/// What crosses a member of a cluster for its pods (decision 0148): a pod's
/// packet to another pod, across the pods' interfaces alone, and to the
/// other members' API servers from their bridge out on the cluster's
/// network. Nothing for any other machine.
fn clustered(config: &Config) -> Vec<Crossing> {
    let Some(cluster) = &config.cluster else {
        return Vec::new();
    };
    let pods: Vec<Interval> = prefix(atomos_config::project::POD_RANGE, false)
        .into_iter()
        .collect();
    let mut crossings = Vec::new();
    for (from, to) in pods_crossings() {
        for (from, to) in from
            .iter()
            .flat_map(|from| to.iter().map(move |to| (from, to)))
        {
            crossings.push(Crossing {
                from: from.clone(),
                to: to.clone(),
                carried: Carried::Everything,
                sources: Some(pods.clone()),
                destinations: Some(pods.clone()),
                withheld: Vec::new(),
                because: format!("the cluster {}'s pods, to each other", cluster.name),
            });
        }
    }
    let others: Vec<Interval> = cluster
        .others(config.name.value.as_reference())
        .filter_map(|member| host(&member.address))
        .collect();
    if !others.is_empty() {
        crossings.push(Crossing {
            from: PODS_BRIDGE.to_owned(),
            to: cluster.network.clone(),
            carried: Carried::Ports {
                tcp: vec![atomos_config::project::API_PORT],
                udp: Vec::new(),
            },
            sources: Some(pods),
            destinations: Some(others),
            withheld: Vec::new(),
            because: format!(
                "the cluster {}'s pods, to the other members' API servers",
                cluster.name
            ),
        });
    }
    crossings
}

/// What crosses within `config`'s networks that keep their clients apart:
/// each hairpin's port, from each of the network's devices to each, to
/// the machine's address, from the one client it is narrowed to where it
/// is.
fn hairpinned(config: &Config) -> Vec<Crossing> {
    let mut crossings = Vec::new();
    for hairpin in atomos_config::openings::hairpins(config) {
        let own = config.interfaces(&hairpin.network);
        let port = vec![hairpin.port];
        let carried = match hairpin.protocol {
            Protocol::Tcp => Carried::Ports {
                tcp: port,
                udp: Vec::new(),
            },
            Protocol::Udp => Carried::Ports {
                tcp: Vec::new(),
                udp: port,
            },
        };
        for from in &own {
            for to in &own {
                crossings.push(Crossing {
                    from: from.name.clone(),
                    to: to.name.clone(),
                    carried: carried.clone(),
                    sources: hairpin
                        .source
                        .as_deref()
                        .map(|source| host(source).into_iter().collect()),
                    destinations: Some(host(&hairpin.address).into_iter().collect()),
                    withheld: Vec::new(),
                    because: format!(
                        "{}'s clients to {} at {}: {}",
                        hairpin.network, hairpin.machine, hairpin.address, hairpin.because
                    ),
                });
            }
        }
    }
    crossings
}

/// The addresses an administrator may come from on `network`: anything
/// the internet may send from, where it reaches in (RFC 6890's bogons
/// aside); the network's own subnet, where the internet is behind it and
/// an inward service is accepted from that alone (Q-330); its range, or
/// its address's subnet, on a network of the plan's own; and any address
/// where the plan says none of these.
pub(super) fn sources(config: &Config, network: &Network) -> Vec<Interval> {
    if network.marked_exposed().is_some() {
        let bogons: Vec<Interval> = BOGONS
            .iter()
            .map(|bogon| Interval {
                first: atomos_ip_address::number(bogon.address()),
                last: atomos_ip_address::number(bogon.last()),
            })
            .collect();
        return outside(&bogons);
    }
    let subnet = atomos_config::openings::within(config, &network.name.value)
        .or_else(|| network.range.as_ref().map(|range| range.value.clone()))
        .or_else(|| {
            network
                .written_address()
                .then(|| network.address.value.to_string())
        });
    subnet
        .and_then(|subnet| prefix(&subnet, false))
        .map_or_else(|| vec![every_address()], |subnet| vec![subnet])
}

/// Every IPv4 address.
fn every_address() -> Interval {
    Interval {
        first: 0,
        last: u32::MAX.into(),
    }
}

/// The IPv4 addresses none of `taken` covers, as intervals in order.
fn outside(taken: &[Interval]) -> Vec<Interval> {
    let mut taken = taken.to_vec();
    taken.sort();
    let mut left = Vec::new();
    let mut next = 0_u128;
    for interval in taken {
        if interval.first > next {
            left.push(Interval {
                first: next,
                last: interval.first - 1,
            });
        }
        next = next.max(interval.last + 1);
    }
    if next <= u32::MAX.into() {
        left.push(Interval {
            first: next,
            last: u32::MAX.into(),
        });
    }
    left
}

/// The addresses of `written`, an address with its prefix length: the
/// address alone where `host`, its subnet otherwise. `None` for what is no
/// such address.
pub(super) fn prefix(written: &str, host: bool) -> Option<Interval> {
    let fixed = parse_cidr(written)?;
    Some(if host {
        Interval::of(u32::from(fixed.host()).into())
    } else {
        Interval {
            first: u32::from(fixed.first()).into(),
            last: u32::from(fixed.last()).into(),
        }
    })
}

/// The one address `written` is, without a prefix length; `None` for what
/// is no IPv4 address.
fn host(written: &str) -> Option<Interval> {
    let octets = parse_octets(written)?;
    Some(Interval::of(u32::from_be_bytes(octets).into()))
}

#[cfg(test)]
mod tests {
    //! The proof held to real configurations' rulesets and to their
    //! mutants: each mutant that cuts the administrators off, opens a
    //! network to another or closes a route is refused before a version
    //! exists, with its finding; each way an administrator's addresses and
    //! each kind of crossing are derived from the configuration's meaning.

    use atomos_config::expectations::Claimed;
    use atomos_config::ipv6;
    use atomos_config::schema::Config;
    use atomos_modulekit::material::Generated;
    use atomos_modulekit::module::{Asking, Error, Legacy};
    use atomos_modulekit::proofs::Kept;
    use atomos_modulekit::step::Step;
    use atomos_ruleset::evaluation::Evaluation;
    use atomos_ruleset::proof::Carried;
    use atomos_ruleset::rules::Interval;
    use atomos_ruleset::space::Boundaries;

    use super::super::reach::Reach;
    use super::super::{Firewall, exempted, rendered};
    use super::{Includes, essentials, intent};

    /// `text`, the ruleset `step` writes for `config` or a mutant of it,
    /// held as planning holds it, `config` asked as a command of its own.
    fn held(config: &Config, step: &Step, text: &str) -> Result<Vec<Reach>, Error> {
        let claimed = Claimed::new(config.clone());
        super::held(&Asking::new(&claimed, &Kept::new()), step, text)
    }

    /// A router's project: the internet reaching in, a network of its own
    /// whose clients reach each other (`isolation: none`) and a guests'
    /// network whose clients are kept apart, the standard (Q-492).
    const PROJECT: &str = "domain: home.arpa\nnetworks:\n  - name: external\n    internet: \
                           exposed\n  - name: private\n    range: 192.168.10.0/24\n    vlan: \
                           110\n    isolation: none\n  - name: guests\n    range: \
                           192.168.30.0/24\n    vlan: 130\n";

    /// The router: `private` out to the internet, `guests` out to the web.
    const ROUTER: &str = "vault:\n  unlock: passphrase\nnetworks:\n  - network: external\n  - \
                          network: private\n    role: provider\n  - network: guests\n    role: \
                          provider\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nfirewall:\n  \
                          routes:\n    - from: private\n      to: external\n    - from: guests\n      \
                          to: external\n      ports: [tcp/443]\n";

    /// SSH from `from`, an administrator's account and key.
    fn ssh(from: &str) -> String {
        format!(
            "users:\n  - name: admin\n    service: false\nssh:\n  reachable_from: [{from}]\n  \
             users:\n    - user: admin\n      keys:\n        - ssh-ed25519 \
             AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse admin\n"
        )
    }

    fn configured(blocks: &str, source: &str) -> Config {
        atomos_config::recommended::on(blocks, source).expect("the configuration reads")
    }

    /// The router of [`PROJECT`], SSH from `private`.
    fn router() -> Config {
        configured(PROJECT, &format!("{ROUTER}{}", ssh("private")))
    }

    /// The step `config` makes, proved, and the ruleset it writes.
    fn written(config: &Config) -> (Step, String) {
        let mut steps = Firewall
            .steps(config, &Generated::default())
            .expect("the ruleset is proved");
        let step = steps.remove(0);
        let text = rendered(&step).expect("it renders");
        (step, text)
    }

    /// Why the mutant `text` of `config`'s ruleset is refused.
    fn refused(config: &Config, step: &Step, text: &str) -> String {
        atomos_error::said(&held(config, step, text).expect_err("the mutant is refused"))
    }

    /// Verifies: REQ-FIREWALL-4, REQ-FIREWALL-5. Technique: mutation of a
    /// real ruleset, the exemption of the way in from the feeds' screen
    /// dropped. Oracle: specification (V2).
    #[test]
    fn a_mutant_that_cuts_the_administrators_off_is_refused() {
        let config = router();
        let (step, text) = written(&config);
        let exemption = exempted(&config);
        assert!(text.contains(&exemption), "{exemption}\n{text}");
        let said = refused(&config, &step, &text.replace(&exemption, ""));
        assert!(
            said.contains(
                "V2, the administrators' way in: its first packet of ssh on private is not \
                 accepted"
            ) && said.contains("filled at run time, holds its ip saddr")
                && said.contains("the proof before the version, roadmap M21.24"),
            "{said}"
        );
    }

    /// Verifies: REQ-FIREWALL-4, decision 0465. Technique: mutation of a
    /// real ruleset, the refusal of an address past its ceiling -- its set
    /// written on the loopback, looked up on the wire -- laid on the
    /// administrators' way in, which the module lays on no such way.
    /// Oracle: specification (V2, A-8 (a): no set the machine fills itself
    /// may cut the administrators' way in).
    #[test]
    fn a_refusal_remembered_on_the_administrators_way_in_is_refused() {
        let config = router();
        let (step, text) = written(&config);
        let (table, input) = (
            "table inet atomos {\n",
            "type filter hook input priority filter; policy drop;\n",
        );
        assert!(
            text.contains(table) && text.contains(input) && !text.contains("@refused.tcp22"),
            "{text}"
        );
        let mutant = text
            .replacen(
                table,
                &format!(
                    "{table}\tset refused.tcp22 {{\n\t\ttype ipv4_addr\n\t\tsize 65535\n\t\tflags \
                     dynamic,timeout\n\t\ttimeout 4s\n\t}}\n"
                ),
                1,
            )
            .replacen(
                input,
                &format!(
                    "{input}\t\tiif lo tcp dport 22 ct state new update @refused.tcp22 {{ ip saddr \
                     }}\n\t\tiifname \"private\" tcp dport 22 ct state {{ new, untracked }} ip saddr \
                     @refused.tcp22 counter reject with tcp reset\n"
                ),
                1,
            );
        let said = refused(&config, &step, &mutant);
        assert!(
            said.contains(
                "V2, the administrators' way in: its first packet of ssh on private is not \
                 accepted"
            ) && said.contains("the set refused.tcp22, filled at run time, holds its ip saddr"),
            "{said}"
        );
    }

    /// Verifies: REQ-FIREWALL-3. Technique: mutation of a real ruleset, a
    /// forward rule that opens the guests to the private network. Oracle:
    /// specification (V1).
    #[test]
    fn a_mutant_that_opens_a_network_to_another_is_refused() {
        let config = router();
        let (step, text) = written(&config);
        let head = "type filter hook forward priority filter; policy drop;\n";
        assert!(text.contains(head), "{text}");
        let opened = text.replace(
            head,
            &format!("{head}\t\tiifname \"guests\" oifname \"private\" accept\n"),
        );
        let said = refused(&config, &step, &opened);
        assert!(
            said.contains(
                "V1, the isolation matrix: a new conversation from guests to private, which no \
                 crossing of the plan permits, is accepted"
            ),
            "{said}"
        );
    }

    /// Verifies: REQ-FIREWALL-3. Technique: mutation of a real ruleset, the
    /// route's rules dropped. Oracle: specification (V1: a route carries
    /// what it permits).
    #[test]
    fn a_mutant_that_closes_a_route_is_refused() {
        let config = router();
        let (step, text) = written(&config);
        let closed: String = text
            .lines()
            .filter(|line| !line.contains("iifname \"private\" oifname \"external\""))
            .flat_map(|line| [line, "\n"])
            .collect();
        assert_ne!(closed, text);
        let said = refused(&config, &step, &closed);
        assert!(
            said.contains(
                "a new conversation firewall.routes, private to external permits is never \
                 accepted"
            ),
            "{said}"
        );
    }

    /// Verifies: REQ-FIREWALL-1. Technique: mutation of a real ruleset, a
    /// statement the proof does not model added. Oracle: specification
    /// (what the proof cannot read is refused, never passed over).
    #[test]
    fn a_mutant_the_proof_cannot_read_is_refused() {
        let config = router();
        let (step, text) = written(&config);
        let said = refused(
            &config,
            &step,
            &format!("{text}add rule inet atomos input accept\n"),
        );
        assert!(
            said.contains("the ruleset this configuration makes cannot be read")
                && said.contains("`add`, which the proof does not model"),
            "{said}"
        );
    }

    /// Verifies: REQ-FIREWALL-4. Technique: mutation of a real ruleset, the
    /// output chain's policy turned to drop, and a drop there of what a
    /// set filled at run time holds. Oracle: specification (V2's way back:
    /// every answer to an administrator leaves, whatever the sets hold).
    #[test]
    fn a_mutant_that_keeps_the_administrators_answers_in_is_refused() {
        let config = router();
        let (step, text) = written(&config);
        let output = "type filter hook output priority filter; policy accept;";
        assert!(text.contains(output), "{text}");
        let said = refused(
            &config,
            &step,
            &text.replace(
                output,
                "type filter hook output priority filter; policy drop;",
            ),
        );
        assert!(
            said.contains(
                "V2, the administrators' way in: the answer to its first packet of ssh on private \
                 does not leave -- tcp from 192.168.10.1 port 22 to "
            ) && said
                .contains("(established, flags syn|ack), out on private, sent by root, dropped")
                && said.contains("by the policy of the chain output of the table atomos"),
            "{said}"
        );
        // A drop of what a set some program fills holds: refused, the set
        // said, though the answers leave while it holds nothing.
        let said = refused(
            &config,
            &step,
            &text.replace(output, &format!("{output}\n\t\tip daddr @atomos_new drop")),
        );
        assert!(
            said.contains("does not leave")
                && said.contains("the set atomos_new, filled at run time, holds its ip daddr"),
            "{said}"
        );
    }

    /// Verifies: REQ-FIREWALL-4. Technique: mutation of a real ruleset, a
    /// drop of the answers by the account that sends them,
    /// and one on the hook a packet leaves by last; and the same drop of
    /// another account's, which no answer is. Oracle: specification (V2
    /// follows the answers through every chain they pass, and reads the
    /// socket's owner as the kernel does).
    #[test]
    fn a_mutant_that_drops_the_answers_by_their_sender_or_last_is_refused() {
        let config = router();
        let (step, text) = written(&config);
        let output = "type filter hook output priority filter; policy accept;";
        assert!(text.contains(output), "{text}");
        let owned = |account: &str| {
            text.replace(
                output,
                &format!("{output}\n\t\tmeta skuid \"{account}\" tcp sport 22 drop"),
            )
        };
        let said = refused(&config, &step, &owned("root"));
        assert!(
            said.contains(
                "V2, the administrators' way in: the answer to its first packet of ssh on private \
                 does not leave"
            ) && said.contains("sent by root, dropped at line")
                && said.contains("(`meta skuid \"root\" tcp sport 22 drop`)"),
            "{said}"
        );
        // Another account's answers on that port: none of the
        // administrators', which root's socket sends.
        assert!(held(&config, &step, &owned("unbound")).is_ok());

        // On the postrouting hook, after the routing decision and the
        // output chains: dropped there all the same.
        let translation = "\tchain translation {\n";
        assert!(text.contains(translation), "{text}");
        let said = refused(
            &config,
            &step,
            &text.replace(
                translation,
                &format!(
                    "\tchain late {{\n\t\ttype filter hook postrouting priority filter; policy \
                     accept;\n\t\ttcp sport 22 drop\n\t}}\n\n{translation}"
                ),
            ),
        );
        assert!(
            said.contains(
                "V2, the administrators' way in: the answer to its first packet of ssh on private \
                 does not leave"
            ) && said.contains("dropped at line")
                && said.contains("(`tcp sport 22 drop`)"),
            "{said}"
        );
    }

    /// Verifies: REQ-FIREWALL-4. Technique: mutation of a real ruleset, the
    /// reset of other accounts' connections to Unbound's port of the
    /// resolver's front widened from their first packet to every packet to
    /// the port. Oracle: specification (V2: an administrator on the
    /// internet whose own port is that one has sshd's answers leave -- out
    /// by the loopback where its address may be one the machine is handed
    /// on a way out, which only the running machine knows).
    #[test]
    fn a_mutant_that_resets_every_packet_to_the_front_s_port_is_refused() {
        // The router of `crates/atomos-cli/data/machines/uplinks`: out by a
        // fibre at a fixed address and by LTE at a handed one, SSH reached
        // by both, the provider of a network of its own.
        let config = configured(
            "domain: home.arpa\nnetworks:\n  - name: fibre\n    internet: exposed\n  - name: \
             lte\n    internet: exposed\n    range: 100.70.0.0/24\n  - name: lan\n    range: \
             192.168.42.0/24\n    vlan: 42\n",
            &format!(
                "vault:\n  unlock: passphrase\nnetworks:\n  - network: fibre\n    address: \
                 5.1.0.20/24\n    gateway: 5.1.0.1\n    priority: 1\n  - network: lte\n    \
                 address: dhcp\n    priority: 2\n  - network: lan\n    role: provider\ndns:\n  \
                 upstream: [9.9.9.9, 149.112.112.112]\nfirewall:\n  routes:\n    - from: lan\n      \
                 to: fibre\n    - from: lan\n      to: lte\n{}",
                ssh("fibre, lte")
            ),
        );
        let (step, text) = written(&config);
        let first = "oifname \"lo\" tcp dport 8853 tcp flags & (syn|ack) == syn reject with tcp \
                     reset";
        assert!(text.contains(first), "{text}");
        let said = refused(
            &config,
            &step,
            &text.replace(first, "oifname \"lo\" tcp dport 8853 reject with tcp reset"),
        );
        assert!(
            said.contains("V2, the administrators' way in")
                && said.contains("does not leave -- tcp from ")
                && said.contains(" port 22 to ")
                && said.contains(" port 8853 (")
                && said.contains("out on lo, sent by root, refused with a reset at line")
                && said.contains("(`oifname \"lo\" tcp dport 8853 reject with tcp reset`)"),
            "{said}"
        );
    }

    /// Verifies: REQ-FIREWALL-2. Technique: mutation of a real ruleset, an
    /// outgoing interface read before the routing decision. Oracle:
    /// specification (what the evaluation does not follow is refused, never
    /// passed over).
    #[test]
    fn a_mutant_the_evaluation_does_not_follow_is_refused() {
        let config = router();
        let (step, text) = written(&config);
        let early = "type filter hook prerouting priority raw; policy accept;\n";
        assert!(text.contains(early), "{text}");
        let said = refused(
            &config,
            &step,
            &text.replace(early, &format!("{early}\t\toifname \"private\" drop\n")),
        );
        assert!(
            said.contains("the outgoing interface read before the routing decision"),
            "{said}"
        );
    }

    /// The boundary's rule as the module writes it.
    const BOUNDARY: &str = "\t\tmeta nfproto ipv6 iifname != @ipv6.links counter drop\n";

    /// Verifies: REQ-FIREWALL-159. Technique: mutation of a real ruleset,
    /// the IPv6 boundary's drop left out, its comparison turned round and a
    /// link too many in its set. Oracle: specification (V6: a router, which
    /// joins no network somebody else runs, takes IPv6 on no link).
    #[test]
    fn a_mutant_that_lets_ipv6_in_where_the_plan_does_not_is_refused() {
        let config = router();
        let (step, text) = written(&config);
        let empty = "\tset ipv6.links {\n\t\ttype ifname\n\t\tflags constant\n\t}\n";
        assert!(text.contains(BOUNDARY) && text.contains(empty), "{text}");
        assert_eq!(intent(&config).ipv6.interfaces, Vec::<String>::new());
        for mutant in [
            text.replace(BOUNDARY, ""),
            text.replace(BOUNDARY, &BOUNDARY.replace("!= ", "")),
        ] {
            let said = refused(&config, &step, &mutant);
            assert!(
                said.contains("V6, the IPv6 boundary: IPv6 in on ")
                    && said.contains("private")
                    && said.contains("guests")
                    && said.contains("external"),
                "{said}"
            );
        }
        let said = refused(
            &config,
            &step,
            &text.replace(
                empty,
                "\tset ipv6.links {\n\t\ttype ifname\n\t\tflags constant\n\t\telements = { \"guests\" }\n\t}\n",
            ),
        );
        assert!(
            said.contains(
                "V6, the IPv6 boundary: IPv6 in on guests, where the plan does not let it be on, \
                 is not dropped before the kernel reassembles fragments"
            ) && !said.contains("IPv6 in on private"),
            "{said}"
        );
    }

    /// Verifies: REQ-FIREWALL-158. Technique: mutation of a real ruleset, a
    /// router's advertisement taken from beyond the link, an echo answered
    /// over IPv6 and an IPv6 opening IPv4 does not have. Oracle:
    /// specification (V6: where IPv6 is on, the same default deny as IPv4's,
    /// RFC 4890 4.4's essentials from the link alone beside it).
    #[test]
    fn a_mutant_that_opens_more_over_ipv6_than_over_ipv4_is_refused() {
        let joined = configured(
            "networks:\n  - name: home\n    internet: outbound\n    range: 192.168.1.0/24\n",
            &format!("networks:\n  - network: home\n{}", ssh("home")),
        );
        let (step, text) = written(&joined);
        held(&joined, &step, &text).expect("proved");
        let advertisement =
            "icmpv6 type nd-router-advert ip6 hoplimit 255 ip6 saddr fe80::/10 accept";
        assert!(text.contains(advertisement), "{text}");
        let catch_all = "\t\tmeta l4proto icmpv6 counter drop\n";
        assert!(text.contains(catch_all), "{text}");
        for (mutant, packet) in [
            (
                text.replace(advertisement, "icmpv6 type nd-router-advert accept"),
                "icmpv6 from ",
            ),
            (
                text.replace(
                    catch_all,
                    &format!("\t\ticmpv6 type echo-request accept\n{catch_all}"),
                ),
                " type 128 ",
            ),
            (
                text.replace(
                    catch_all,
                    &format!("{catch_all}\t\tiifname \"home\" ip6 saddr fe80::/10 tcp dport 8080 accept\n"),
                ),
                " port 8080 ",
            ),
        ] {
            let said = refused(&joined, &step, &mutant);
            assert!(
                said.contains(
                    "V6, the IPv6 boundary: a new IPv6 conversation to the machine in on home, \
                     which is neither an essential of ICMPv6 from the link nor accepted over IPv4 \
                     there, is accepted"
                ) && said.contains(packet),
                "{packet}: {said}"
            );
        }
        assert!(
            essentials()
                .iter()
                .all(|essential| !essential.types.is_empty())
        );
        assert_eq!(
            essentials()
                .iter()
                .map(|essential| essential.types.len())
                .sum::<usize>(),
            ipv6::ESSENTIALS
                .iter()
                .map(|essential| essential.types.len())
                .sum::<usize>(),
            "every essential's type is one the reader names"
        );
        assert!(
            ipv6::ESSENTIALS
                .iter()
                .all(|essential| essential.hop_limit == 255 || essential.link_local_source),
            "an essential below 255 proves its link by its source"
        );
    }

    /// Verifies: REQ-FIREWALL-158. Technique: scenario, a machine that joins
    /// a network somebody else runs, and the same with a desktop session,
    /// where a person may join networks nobody named. Oracle: specification
    /// (A-6: IPv6 on the joined network's link, and on a link joined at run
    /// time where persons sit; `atomos_config::ipv6::networks`).
    #[test]
    fn the_ipv6_boundary_s_intent_is_the_networks_a_machine_joins() {
        let joined = configured(
            "networks:\n  - name: home\n    internet: outbound\n    range: 192.168.1.0/24\n",
            &format!("networks:\n  - network: home\n{}", ssh("home")),
        );
        let (step, text) = written(&joined);
        assert!(text.contains("elements = { \"home\" }"), "{text}");
        let intended = intent(&joined);
        assert_eq!(
            (
                intended.ipv6.interfaces.clone(),
                intended.ipv6.joined,
                intended.ipv6.links.as_deref()
            ),
            (vec!["home".to_owned()], false, Some("ipv6.links"))
        );
        // Proved as written; with a person's session, a link joined at run
        // time may enter the set, which the proof then takes.
        held(&joined, &step, &text).expect("proved");
        let seated = configured(
            "networks:\n  - name: home\n    internet: outbound\n    range: 192.168.1.0/24\n",
            "networks:\n  - network: home\nusers:\n  - name: ada\n    service: false\n    \
             shell: /bin/bash\ndesktop:\n  users: [ada]\n",
        );
        let (step, text) = written(&seated);
        assert!(seated.has_a_desktop() && intent(&seated).ipv6.joined);
        held(&seated, &step, &text).expect("proved");
    }

    /// Verifies: REQ-FIREWALL-4. Technique: error guessing, a network SSH
    /// is reached from where no way in arrives. Oracle: specification (V2
    /// with nothing to prove is no proof).
    #[test]
    fn a_network_ssh_is_reached_from_without_a_way_in_is_refused() {
        let mut config = router();
        let (step, text) = written(&config);
        let ssh = config.ssh.as_mut().expect("ssh is configured");
        let mut named = ssh.reachable_from.value[0].clone();
        named.value = "nowhere".to_owned();
        ssh.reachable_from.value.push(named);
        let said = refused(&config, &step, &text);
        assert!(
            said.contains(
                "ssh.reachable_from names nowhere, where the plan gives an administrator no way in"
            ),
            "{said}"
        );
    }

    /// Verifies: REQ-FIREWALL-4. Technique: boundary, addresses taken at
    /// the ends of the space and in its middle. Oracle: specification (the
    /// complement of a set of intervals).
    #[test]
    fn what_no_interval_takes_is_every_other_address_in_order() {
        let interval = |first: u128, last: u128| Interval { first, last };
        assert_eq!(
            super::outside(&[interval(20, 29), interval(0, 9), interval(25, 40)]),
            vec![interval(10, 19), interval(41, u32::MAX.into())]
        );
        assert_eq!(
            super::outside(&[interval(0, u32::MAX.into())]),
            Vec::<Interval>::new()
        );
    }

    /// Verifies: REQ-FIREWALL-3, REQ-FIREWALL-4. Technique: equivalence
    /// classes, each kind of crossing and each place an administrator's
    /// addresses come from. Oracle: specification (Q-199, Q-255, Q-274,
    /// Q-330 and RFC 6890's bogons).
    #[test]
    fn the_intent_is_derived_from_the_configuration_s_meaning() {
        let config = router();
        written(&config);
        let intended = intent(&config);
        let carried: Vec<(&str, &str, &Carried)> = intended
            .crossings
            .iter()
            .map(|crossing| {
                (
                    crossing.from.as_str(),
                    crossing.to.as_str(),
                    &crossing.carried,
                )
            })
            .collect();
        assert!(carried.contains(&("private", "external", &Carried::Ordinary)));
        assert!(carried.contains(&(
            "guests",
            "external",
            &Carried::Ports {
                tcp: vec![443],
                udp: Vec::new()
            }
        )));
        assert!(carried.contains(&("private", "private", &Carried::Everything)));
        assert!(
            !carried
                .iter()
                .any(|(from, to, _)| *from == "guests" && *to == "guests")
        );
        let range = Interval {
            first: 0xc0a8_0a00,
            last: 0xc0a8_0aff,
        };
        assert_eq!(intended.ways_in[0].sources, vec![range]);

        // Behind somebody else's router: its own subnet alone (Q-330).
        let home = configured(
            "networks:\n  - name: home\n    internet: outbound\n    range: 192.168.1.0/24\n",
            &format!("networks:\n  - network: home\n{}", ssh("home")),
        );
        written(&home);
        assert_eq!(
            intent(&home).ways_in[0].sources,
            vec![Interval {
                first: 0xc0a8_0100,
                last: 0xc0a8_01ff
            }]
        );

        // A network of no range, at an address written: its subnet, the
        // address the machine's own.
        let lab = configured(
            "networks:\n  - name: lab\n    internet: none\n",
            &format!(
                "networks:\n  - network: lab\n    address: 192.168.50.2/24\n{}",
                ssh("lab")
            ),
        );
        written(&lab);
        let way = &intent(&lab).ways_in[0];
        assert_eq!(
            (way.sources.clone(), way.destination),
            (
                vec![Interval {
                    first: 0xc0a8_3200,
                    last: 0xc0a8_32ff
                }],
                Some(Interval::of(0xc0a8_3202))
            )
        );

        // A network whose address a lease gives: any address.
        let leased = configured(
            "networks:\n  - name: lab\n    internet: none\n",
            &format!(
                "networks:\n  - network: lab\n    address: dhcp\n{}",
                ssh("lab")
            ),
        );
        written(&leased);
        assert_eq!(
            intent(&leased).ways_in[0].sources,
            vec![Interval {
                first: 0,
                last: u32::MAX.into()
            }]
        );
    }

    /// Verifies: REQ-FIREWALL-4. Technique: scenario, a `WireGuard` access
    /// an administrator comes in by from the internet. Oracle:
    /// specification (RFC 6890: anything but a bogon may arrive from the
    /// internet).
    #[test]
    fn a_tunnel_an_administrator_comes_in_by_is_a_way_in_from_the_internet() {
        let config = configured(
            "domain: home.arpa\nnetworks:\n  - name: external\n    internet: exposed\n  - name: \
             vpn\n    range: 10.99.0.0/24\n    wireguard:\n      port: 51821\n      peers:\n        \
             - name: laptop\n          address: 10.99.0.2\n          key: \
             AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
            &format!(
                "vault:\n  unlock: passphrase\nnetworks:\n  - network: external\n  - network: \
                 vpn\n    role: provider\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n{}",
                ssh("vpn")
            ),
        );
        written(&config);
        let intended = intent(&config);
        let tunnel = intended
            .ways_in
            .iter()
            .find(|way| way.interface == "external")
            .expect("a way in on the network the internet reaches into");
        assert_eq!(tunnel.port, 51821);
        // Its answers are the kernel's own, of no process's socket; SSH's
        // are sent by root's.
        assert_eq!(tunnel.answered_by, None);
        let ssh = intended
            .ways_in
            .iter()
            .find(|way| way.port == 22)
            .expect("SSH's way in");
        assert_eq!(ssh.answered_by.as_deref(), Some("root"));
        // 8.8.8.8 may come in; 10.0.0.1, 192.168.1.1 and 127.0.0.1 may not.
        let from = |address: u128| {
            tunnel
                .sources
                .iter()
                .any(|interval| interval.first <= address && address <= interval.last)
        };
        assert!(from(0x0808_0808));
        assert!(!from(0x0a00_0001) && !from(0xc0a8_0101) && !from(0x7f00_0001));
        assert_eq!(
            tunnel.sources.last().map(|last| last.last),
            Some(0xdfff_ffff)
        );
    }

    /// Verifies: REQ-FIREWALL-3. Technique: equivalence classes, a machine
    /// of the project that answers over UDP on a network whose clients are
    /// kept apart (Q-492). Oracle: specification (a hairpin carries its own
    /// protocol's port alone, to the machine's address).
    #[test]
    fn a_hairpin_over_udp_crosses_on_its_udp_port_alone_to_the_machine() {
        let config = atomos_config::recommended::assembled(
            atomos_config::project::FILE,
            "name: office\ndomain: home.arpa\nsites:\n  - name: here\n    timezone: UTC\n\
             networks:\n  - name: private\n    range: 192.168.10.0/24\n    vlan: 20\n    dhcp: \
             192.168.10.100-192.168.10.200\n  - name: external\n    internet: exposed\nmachines:\n  \
             - name: gw\n    instances: one\n  - name: pbx\n    instances: one\n",
            &[
                (
                    "gw",
                    "gw.atomos.yaml",
                    "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    role: \
                     provider\n  - network: external\ndns:\n  upstream: [9.9.9.9, \
                     149.112.112.112]\n",
                ),
                (
                    "pbx",
                    "pbx.atomos.yaml",
                    "networks:\n  - network: private\n    address: 192.168.10.30\nservices:\n  - \
                     name: telephony\n    package: nginx\n    command: [/usr/sbin/nginx]\n    \
                     speaks: [udp/5060]\n    reachable_from: [private]\n",
                ),
            ],
        )
        .unwrap_or_else(|error| panic!("the office assembles: {}", atomos_error::said(&error)))
        .remove(0);
        written(&config);
        let hairpins: Vec<_> = intent(&config)
            .crossings
            .into_iter()
            .filter(|crossing| crossing.because.starts_with("private's clients to pbx"))
            .map(|crossing| {
                (
                    crossing.from,
                    crossing.to,
                    crossing.carried,
                    crossing.destinations,
                )
            })
            .collect();
        assert_eq!(
            hairpins,
            [(
                "private".to_owned(),
                "private".to_owned(),
                Carried::Ports {
                    tcp: Vec::new(),
                    udp: vec![5060]
                },
                Some(vec![Interval::of(0xc0a8_0a1e)])
            )]
        );
    }

    /// Verifies: REQ-FIREWALL-3, REQ-NET-852. Technique: scenario, two
    /// sites linked by `WireGuard` (Q-274), one end running a network the
    /// link does not name. Oracle: specification (the coordinator's ruling
    /// of 2026-12-30 on realuse-r12-1: a link carries the networks it names
    /// at its ends, both ways, and nothing else) -- the intent crosses from
    /// the named network to the other end's and back, and never from the
    /// other; the ruleset written is proved against it.
    #[test]
    fn a_link_between_sites_crosses_both_ways_between_the_networks_it_names() {
        let project = "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    \
                       timezone: Europe/Berlin\nnetworks:\n  - name: uplink-ber\n    internet: \
                       exposed\n  - name: uplink-ham\n    internet: exposed\n  - name: lan-ber\n    \
                       range: 192.168.10.0/24\n    vlan: 10\n  - name: mgmt-ber\n    range: \
                       192.168.11.0/28\n    vlan: 11\n  - name: lan-ham\n    range: \
                       192.168.20.0/24\n    vlan: 20\nmachines:\n  - name: gw-berlin\n    \
                       instances: one\n  - name: gw-hamburg\n    instances: one\nlinks:\n  - name: \
                       ber-ham\n    between: [gw-berlin, gw-hamburg]\n    networks: [lan-ber, \
                       lan-ham]\n";
        let router = |lan: &str, beside: &str, uplink: &str, address: &str| {
            format!(
                "networks:\n  - network: {lan}\n    role: provider\n{beside}  - network: \
                 {uplink}\n    role: consumer\n    address: {address}\ndns:\n  upstream: [9.9.9.9, \
                 149.112.112.112]\nvault:\n  unlock: passphrase\n"
            )
        };
        let files = [
            router(
                "lan-ber",
                "  - network: mgmt-ber\n    role: provider\n",
                "uplink-ber",
                "dhcp",
            ),
            router(
                "lan-ham",
                "",
                "uplink-ham",
                "198.51.100.20/24\n    gateway: 198.51.100.1",
            ),
        ];
        let mut berlin = atomos_config::recommended::every(project, &[&files[0], &files[1]])
            .expect("the configuration reads")
            .swap_remove(0);
        berlin.links[0].peer.key = Some("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=".to_owned());
        written(&berlin);
        let hamburg = Some(vec![Interval {
            first: 0xc0a8_1400,
            last: 0xc0a8_14ff,
        }]);
        let crossings = intent(&berlin).crossings;
        let link: Vec<_> = crossings
            .iter()
            .filter(|crossing| {
                crossing
                    .because
                    .starts_with("the link ber-ham to gw-hamburg")
            })
            .map(|crossing| {
                (
                    crossing.from.as_str(),
                    crossing.to.as_str(),
                    crossing.sources.clone(),
                    crossing.destinations.clone(),
                    crossing.because.as_str(),
                )
            })
            .collect();
        // What crosses to lan-ber is to every address but what the link
        // carries, which leaves by the link alone (attack-r7-1).
        let elsewhere = Some(vec![
            Interval {
                first: 0,
                last: 0xc0a8_13ff,
            },
            Interval {
                first: 0xc0a8_1500,
                last: u32::MAX.into(),
            },
        ]);
        let because = "the link ber-ham to gw-hamburg: lan-ber and gw-hamburg's lan-ham";
        assert_eq!(
            link,
            vec![
                ("lan-ber", "ber-ham", None, hamburg.clone(), because),
                ("ber-ham", "lan-ber", hamburg, elsewhere, because),
            ]
        );
    }

    /// Verifies: REQ-FIREWALL-2. Technique: boundary values, the start's
    /// thresholds for the least table and for the largest it sizes, beside
    /// none written. Oracle: specification (decision 0309: the evaluation
    /// reads a limit by its kind alone, and the start redefines each
    /// threshold to a limit of its kind, so one proof holds whether it
    /// wrote them or not).
    #[test]
    fn the_start_s_thresholds_at_the_least_and_the_largest_table_leave_the_evaluation_equal() {
        let config = configured(
            "networks:\n  - name: home\n    internet: exposed\n",
            "networks:\n  - network: home\nservices:\n  - name: echo\n    command: \
             [/usr/bin/socat, \"TCP-LISTEN:7000,fork\", \"EXEC:/usr/bin/cat\"]\n    speaks: \
             [tcp/7000]\n    reachable_from: [home]\n",
        );
        let (step, text) = written(&config);
        let ruleset = super::read(&text).expect("it reads");
        let evaluation = |includes: &Includes| {
            Evaluation::new(&ruleset, &includes.said(), &[], &Boundaries::default())
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        };
        let unwritten = Includes::of(&config, &step);
        let least = unwritten.sized(&config, atomos_connection_table::LEAST);
        let largest = unwritten.sized(&config, atomos_connection_table::MOST);
        assert!(
            least.start.contains("redefine handshakes.home.tcp7000 = "),
            "{}",
            least.start
        );
        assert_ne!(least.start, largest.start);
        let none = evaluation(&unwritten);
        assert_eq!(evaluation(&least), none);
        assert_eq!(evaluation(&largest), none);
    }
}
