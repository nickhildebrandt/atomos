// SPDX-License-Identifier: Apache-2.0

//! What crosses between networks, as parts of the ruleset's value: the
//! forward chain's rules -- each route a permission, the links between
//! sites, a cluster's pods, a network's clients kept apart or not -- and
//! the address translation a route to the outside needs.

use atomos_config::filtering;
use atomos_config::openings::Hairpin;
use atomos_config::schema::Config;
use atomos_config::schema::firewall::{Protocol, peer_attempts_set};
use atomos_config::schema::networks::Role;
use atomos_modulekit::module::Error;
use atomos_ruleset::rules::make::{self, ACCEPT, CLAMP, DROP, MASQUERADE};
use atomos_ruleset::rules::{Base, Chain, ChainKind, Field, Hook, Interval, Policy, Rule, Term};

use super::{Carriage, POD_RANGE, PODS_BRIDGE, TRANSLATED, interface_names, pairs, pods_crossings};

/// The bit of `syn` among the TCP flags ([`atomos_ruleset::rules::Match::Flags`]).
const SYN: u8 = 1 << 1;

/// The priority of the translation's chain on the postrouting hook:
/// nftables' `srcnat`.
const SOURCE_TRANSLATION: i32 = 100;

/// `written`, IPv4 addresses, prefixes or ranges of `what`, as their
/// intervals.
///
/// # Errors
///
/// [`Error::Unsupported`] where one is none.
fn ipv4s(what: &str, written: &[impl AsRef<str>]) -> Result<Vec<Interval>, Error> {
    make::ipv4s(written).ok_or_else(|| {
        let written: Vec<&str> = written.iter().map(AsRef::<str>::as_ref).collect();
        Error::Unsupported {
            module: super::ID,
            problem: format!(
                "{what}, {}, is no list of IPv4 addresses",
                written.join(", ")
            ),
        }
    })
}

/// `rule`, `heading` said above it where there is one still to say: the
/// first rule of a group its heading goes with.
pub(super) fn headed(rule: Rule, heading: &mut Option<String>) -> Rule {
    match heading.take() {
        Some(said) => rule.headed(said),
        None => rule,
    }
}

/// What a member of a cluster (decision 0148) forwards, pushed to `out`:
/// its pods reach each other -- on this machine, across its bridge, and on
/// the others, through the pods' tunnel -- and the API servers of the other
/// members, which a pod asks by the cluster's own service address. Nothing
/// else: where else a pod may go is a policy of the cluster's (roadmap
/// M5.13). Nothing for a machine of no cluster.
///
/// # Errors
///
/// [`Error::Unsupported`] for a member's address that is no IPv4 address.
fn pods_forwarding(config: &Config, out: &mut Vec<Rule>) -> Result<(), Error> {
    let Some(cluster) = &config.cluster else {
        return Ok(());
    };
    let others: Vec<&str> = cluster
        .others(config.name.value.as_reference())
        .map(|member| member.address.as_str())
        .collect();
    let pods = ipv4s("the pods' range", &[POD_RANGE])?;
    let others = ipv4s("the other members' addresses", &others)?;
    // Across the pods' interfaces alone -- their bridge, their own and
    // their tunnel -- each pair its rule: a pattern among several names
    // is no form every nft of a member reads.
    let mut heading = Some(format!(
        "The cluster {}'s pods, to each other.",
        cluster.name
    ));
    for (from, to) in pods_crossings() {
        let rule = Rule::of(vec![
            make::names(Field::InputInterface, &from),
            make::names(Field::OutputInterface, &to),
            make::is(Field::Ipv4Source, &pods),
            make::is(Field::Ipv4Destination, &pods),
            ACCEPT,
        ]);
        out.push(headed(rule, &mut heading));
    }
    if !others.is_empty() {
        out.push(
            Rule::of(vec![
                make::names(Field::InputInterface, &[PODS_BRIDGE]),
                make::names(Field::OutputInterface, &[&cluster.network]),
                make::is(Field::Ipv4Source, &pods),
                make::is(Field::Ipv4Destination, &others),
                make::port(Field::TcpDestinationPort, atomos_config::project::API_PORT),
                ACCEPT,
            ])
            .headed("And to the other members' API servers."),
        );
    }
    Ok(())
}

/// The clamp of a segment's size out over each PPPoE session a route
/// leads to.
fn clamped(config: &Config) -> Vec<Rule> {
    let mut out = Vec::new();
    // A connection forwarded out over a PPPoE session is told how large a
    // segment fits the line, as it starts: the session carries eight bytes of
    // its own in every frame, so a full Ethernet segment does not fit, and a
    // path that drops the message saying so stalls the connection instead
    // (Q-112: what the provider's line needs, done without being asked).
    let mut clamped: Vec<&str> = Vec::new();
    for route in &config.firewall.routes {
        let to = route.to.value.as_str();
        let dials = config
            .networks
            .iter()
            .any(|network| network.name.value == to && network.dials());
        if dials && !clamped.contains(&to) {
            clamped.push(to);
            out.push(
                Rule::of(vec![
                    make::names(Field::OutputInterface, &[to]),
                    make::flags(SYN, 0, true),
                    CLAMP,
                ])
                .headed(format!(
                    "Out over the PPPoE session {to}: segments that fit its line."
                )),
            );
        }
    }
    out
}

/// What may cross between networks, as the forward chain's rules say it.
///
/// Every route is a **permission** and nothing here denies (§11b, and the
/// schema's own argument): an entry naming `ports` permits less than one that
/// does not, and cannot permit more. So there is no precedence to get
/// wrong and nothing to reconcile while debugging.
///
/// # Errors
///
/// [`Error::Unsupported`] for an address of a link's other end, of a
/// cluster's member or of a machine a network's clients reach each other
/// at that is no IPv4 address -- which the configuration's reading lets
/// through to no machine.
pub(super) fn forwarding(config: &Config) -> Result<Vec<Rule>, Error> {
    let mut out = clamped(config);
    for route in &config.firewall.routes {
        let (from, to) = (&route.from.value, &route.to.value);
        let mut heading = Some(format!("{from} to {to}, and only what this says."));
        for (from, to) in pairs(config, from, to) {
            for carried in Carriage::of(route).sent() {
                let mut terms = vec![
                    make::names(Field::InputInterface, &[&from.name]),
                    make::names(Field::OutputInterface, &[&to.name]),
                ];
                terms.extend(carried);
                terms.push(ACCEPT);
                out.push(headed(Rule::of(terms), &mut heading));
            }
        }
    }

    super::tunnels::links_forwarding(config, &mut out)?;
    pods_forwarding(config, &mut out)?;

    // A network's clients are kept apart (Q-492) -- WireGuard's peers among
    // them, on the network's own interface or beside its wire (Q-017): one
    // reaches another through this machine only on what a machine of the
    // project there opens to the network, at its address; everything else
    // one sends another is dropped, its sender counted. What a wire's switch
    // carries between them never comes here.
    let hairpins = atomos_config::openings::hairpins(config);
    for network in config
        .networks
        .iter()
        .filter(|network| network.keeps_clients_apart())
    {
        let own = &network.name.value;
        let on = interface_names(config, &[network]);
        let apart = format!("{own}'s clients are kept apart.");
        let mut first = true;
        for hairpin in hairpins.iter().filter(|hairpin| &hairpin.network == own) {
            let said = format!(
                "{} at {}: {}.",
                hairpin.machine, hairpin.address, hairpin.because
            );
            let mut terms = vec![
                make::names(Field::InputInterface, &on),
                make::names(Field::OutputInterface, &[own]),
            ];
            terms.extend(reached(hairpin)?);
            terms.push(ACCEPT);
            out.push(Rule::of(terms).headed(if std::mem::take(&mut first) {
                format!("{apart}\n{said}")
            } else {
                said
            }));
        }
        let dropped = format!(
            "{} from one client to another: dropped, its sender counted.",
            if first { "Anything" } else { "Anything else" }
        );
        out.push(
            Rule::of(vec![
                make::names(Field::InputInterface, &on),
                make::names(Field::OutputInterface, &on),
                make::update_counted(peer_attempts_set(own), Field::Ipv4Source),
                DROP,
            ])
            .headed(if first {
                format!("{apart}\n{dropped}")
            } else {
                dropped
            }),
        );
    }
    // Where the network says its clients reach each other, `isolation: none`
    // (Q-199), they do.
    for network in &config.networks {
        if network.role.value != Role::Provider || network.keeps_clients_apart() {
            continue;
        }
        let own = network.name.value.as_str();
        out.push(crossed(own, own).headed(format!("{own}'s clients reach each other.")));
        if let Some(tunnel) = config.beside(network) {
            let tunnel = tunnel.as_str();
            out.push(
                crossed(tunnel, tunnel)
                    .headed("And its WireGuard peers, beside its wire, are among them."),
            );
            out.push(crossed(tunnel, own));
            out.push(crossed(own, tunnel));
        }
    }
    Ok(out)
}

/// `iifname "<from>" oifname "<to>" accept`.
fn crossed(from: &str, to: &str) -> Rule {
    Rule::of(vec![
        make::names(Field::InputInterface, &[from]),
        make::names(Field::OutputInterface, &[to]),
        ACCEPT,
    ])
}

/// What a client reaches a machine of the project's at across its network
/// ([`Hairpin`]): from the one client it is narrowed to, where it is, to
/// the machine's address and port.
///
/// # Errors
///
/// [`Error::Unsupported`] for an address that is no IPv4 address.
fn reached(hairpin: &Hairpin) -> Result<Vec<Term>, Error> {
    let mut terms = Vec::new();
    if let Some(source) = &hairpin.source {
        let source = ipv4s("the one client an opening is narrowed to", &[source])?;
        terms.push(make::is(Field::Ipv4Source, &source));
    }
    let address = ipv4s("the address a machine is reached at", &[&hairpin.address])?;
    terms.push(make::is(Field::Ipv4Destination, &address));
    let port = match hairpin.protocol {
        Protocol::Tcp => Field::TcpDestinationPort,
        Protocol::Udp => Field::UdpDestinationPort,
    };
    terms.push(make::port(port, hairpin.port));
    Ok(terms)
}

/// The address translation a route to the outside needs: the chain
/// `translation`, none where nothing leaves translated.
///
/// A machine that routes to a network the internet is behind has to
/// translate, reaching in or not (Q-330): the router beyond it knows nothing
/// of the networks behind this machine. The rule names the interface rather
/// than an address: a public address changes, and a rule that named one
/// would be stale the moment it did (master prompt section 12).
pub(super) fn translation(config: &Config) -> Option<Chain> {
    let outward = filtering::translated(config);
    if outward.is_empty() {
        return None;
    }
    // Here, not before the tracker: the timeout object binds only to an
    // entry the tracker has made and not yet confirmed, and a chain of
    // this hook sees each new connection once, whichever path it took.
    let mut rules = vec![
        Rule::of(vec![
            make::names(Field::OutputInterface, &outward),
            make::timeout(TRANSLATED),
        ])
        .headed(
            "A connection that leaves as this machine, remembered idle for as\n\
             long as RFC 5382 asks of a translator; every other connection the\n\
             kernel's five days.",
        ),
    ];
    for network in outward {
        rules.push(
            Rule::of(vec![
                make::names(Field::OutputInterface, &[network]),
                MASQUERADE,
            ])
            .headed(format!(
                "What leaves through {network} leaves as this machine."
            )),
        );
    }
    Some(Chain {
        name: "translation".to_owned(),
        line: 0,
        comment: None,
        base: Some(Base {
            kind: ChainKind::Nat,
            hook: Hook::Postrouting,
            priority: SOURCE_TRANSLATION,
            policy: Policy::Accept,
        }),
        rules,
    })
}

#[cfg(test)]
mod tests {
    use atomos_ruleset::rules::{Rule, make};

    use super::{SYN, crossed, ipv4s};

    #[test]
    fn a_crossing_is_the_pair_of_interfaces_accepted() {
        assert_eq!(
            crossed("lan", "wg0").text(),
            "iifname \"lan\" oifname \"wg0\" accept"
        );
    }

    /// Verifies: REQ-FIREWALL-206. Technique: error guessing -- a word of
    /// no address among addresses. Oracle: specification (refused, said
    /// with the list, never left out of the rule).
    #[test]
    fn a_list_with_a_word_of_no_address_is_refused_with_the_list() {
        assert_eq!(
            ipv4s("the API servers", &["10.0.0.1", "10.0.1.0/24"])
                .map(|read| read.len())
                .ok(),
            Some(2)
        );
        let error = ipv4s("the API servers", &["10.0.0.1", "no-address"]).expect_err("no address");
        let said = atomos_error::said(&error);
        assert!(
            said.contains("the API servers, 10.0.0.1, no-address, is no list of IPv4 addresses"),
            "{said}"
        );
    }

    #[test]
    fn the_segments_clamped_are_a_syn_s() {
        let rule = Rule::of(vec![make::flags(SYN, 0, true)]);
        assert_eq!(rule.text(), "tcp flags syn");
    }
}
