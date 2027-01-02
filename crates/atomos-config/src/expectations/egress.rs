// SPDX-License-Identifier: Apache-2.0

//! What a running machine is held to of what leaves the networks it serves
//! ([`crate::egress`], [`crate::filtering::UNFORWARDED`]): each claim
//! asked as a client asks it, by the prober, where it can be -- a question
//! to another resolver answered by the machine's, a name answered absent,
//! a port that does not cross -- and the rule itself, in the ruleset the
//! kernel holds, where what is held is the rule: a count and a log line.
//! Each with a breaker that takes the rule, or the answer, away.

use super::firewall::{nft_ruleset, without_rules, without_rules_meeting};
use super::networks::{kea_subnet_file, kea_unit};
use super::{
    Argv, Breaker, Check, Expectation, Level, NameFrom, Origin, Outcome, quoted, told_the_view_over,
};
use crate::egress::{self, Signal};
use crate::filtering::{UNFORWARDED_COUNTED, UNFORWARDED_SET};
use crate::protocols::{DENIED_OUTWARD, registered};
use crate::schema::Config;
use crate::schema::firewall::{Port, Protocol};
use crate::schema::networks::{Network, Role, Served};

/// What a breaker answers a name with that the resolver is to answer
/// absent: an address of the documentation's, which nothing answers at.
const ANSWERED_INSTEAD: &str = "192.0.2.66";

/// What a breaker tells a network's DHCP clients of a proxy: option 252,
/// `http://wpad/wpad.dat` as its bytes -- Kea knows no definition of it, so
/// it takes the bytes as they are.
const PROXY_TOLD: &str = concat!(
    r#"{ "code": 252, "space": "dhcp4", "csv-format": false, "#,
    r#""data": "687474703a2f2f777061642f777061642e646174" }"#
);

/// Every claim of what leaves, for `config`.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    out.extend(unforwarded(config));
    for network in egress::closed_dns(config) {
        out.extend(redirected(config, network));
        out.extend(encrypted(config, network));
        out.extend(absent(config, network));
    }
    out.extend(untold(config));
    out.extend(denied(config));
    out.extend(unrouted(config));
    out
}

/// Every network whose addresses this machine hands out is told of no
/// proxy (Q-568, roadmap M5.61): a client asking for option 252 by its
/// parameter request list is handed an address and no such option -- no
/// network declares a proxy until M5.130. Broken by the option added to
/// the network's pool, the edit held to the line it makes, and Kea started
/// again; mended by the file put back.
fn untold(config: &Config) -> Vec<Expectation> {
    config
        .networks
        .iter()
        .filter(|network| network.role.value == Role::Provider)
        .filter_map(|network| Some((network, network.dhcp.as_ref()?)))
        .map(|(network, dhcp)| {
            let name = &network.name.value;
            let subnet = quoted(&kea_subnet_file(name));
            let kept = quoted(&format!("/run/atomos-broken-kea-{name}-proxy.json"));
            let kea = quoted(&kea_unit(name));
            Expectation {
                breaker: Breaker::Commands {
                    breaks: format!(
                        "cp -p {subnet} {kept} && sed -i 's/^\\( *\"option-data\": \\[\\)$/\\1 \
                         {PROXY_TOLD},/' {subnet} && grep -qF '\"code\": 252' {subnet} && \
                         systemctl restart {kea}"
                    ),
                    mends: format!("mv {kept} {subnet} && systemctl restart {kea}"),
                    outcome: atomos_test_world::answer::Outcome::Otherwise,
                },
                id: format!("networks:proxy_untold/{name}"),
                level: Level::Three,
                origin: Origin::placed("networks.dhcp.range", &dhcp.range),
                check: Check::ProxyUntold {
                    network: name.clone(),
                },
            }
        })
        .collect()
}

/// `nft list chain inet atomos <chain>`.
fn listed(chain: &str) -> Vec<String> {
    ["nft", "list", "chain", "inet", "atomos", chain]
        .map(str::to_owned)
        .into()
}

/// Where the machine forwards (norms-r6): the forward chain drops a new
/// conversation to or from an address no router forwards, and counts it.
/// Broken by the rules taken out.
fn unforwarded(config: &Config) -> Option<Expectation> {
    if !config.forwards() {
        return None;
    }
    let network = config.first_provided_network()?;
    let needle = format!("ip daddr @{UNFORWARDED_SET} counter name \"{UNFORWARDED_COUNTED}\" drop");
    Some(Expectation {
        breaker: without_rules("forward", &format!("@{UNFORWARDED_SET}")),
        id: "firewall:unforwarded".to_owned(),
        level: Level::Two,
        origin: Origin::placed("networks.role", &network.role),
        check: Check::CommandOutputContains {
            argv: Argv::new(listed("forward")),
            needle,
        },
    })
}

/// Where `network`'s names are this machine's (roadmap M5.61): the rule
/// that counts the client before the redirect; and a client's question to
/// port 53 of a resolver beyond the machine -- the first the configuration
/// asks upstream, a live one in the prober's world -- answered by the
/// machine's own, with this machine's address there, which only its view
/// holds. Broken by each rule taken out: the client is not counted; the
/// question goes to the resolver asked, which does not know the name where
/// a route carries it to a way out -- another answer -- and goes nowhere
/// where none does, so that the asker is left without one: silence. The
/// question is asked only where the machine hands out the network's
/// addresses: there the prober stands as a client the lease gives the
/// machine as its gateway; on a network whose clients are set by hand, the
/// prober's side has no way past the machine to ask by -- nor where the
/// configuration names no resolver upstream.
fn redirected(config: &Config, network: &Network) -> Vec<Expectation> {
    let name = &network.name.value;
    let set = egress::redirected_set(name);
    let origin = Origin::placed("networks.name", &network.name);
    let counted = Expectation {
        breaker: without_rules("redirection", &format!("@{set}")),
        id: format!("firewall:dns_counted/{name}"),
        level: Level::Two,
        origin: origin.clone(),
        check: Check::CommandOutputContains {
            argv: Argv::new(listed("redirection")),
            needle: format!("update @{set} {{ ip saddr counter"),
        },
    };
    let beyond = config
        .dns
        .iter()
        .flat_map(|dns| &dns.value.upstream)
        .map(|resolver| resolver.value.clone())
        .find(|resolver| !resolver.contains(':'))
        .filter(|_| network.serves(Served::Dhcp));
    // What the question meets with the redirect taken out: the resolver
    // asked, where a route carries DNS from the network to a way out.
    let carried = config
        .ways_out()
        .into_iter()
        .any(|way| carries(config, name, &way.name.value, (Protocol::Udp, egress::DNS)));
    let met = if carried {
        Outcome::Otherwise
    } else {
        Outcome::Silent
    };
    let answered = beyond.map(|at| Expectation {
        breaker: without_rules_meeting(
            "redirection",
            &format!("dport {} redirect", egress::DNS),
            met,
        ),
        id: format!("firewall:dns_redirected/{name}"),
        level: Level::Four,
        origin,
        check: Check::Resolves(NameFrom {
            network: name.clone(),
            on: name.clone(),
            name: config.served_host().to_owned(),
            address: config.served_address(network),
            dnssec: false,
            answered: true,
            at: Some(at),
        }),
    });
    answered.into_iter().chain([counted]).collect()
}

/// DNS over TLS from `network` does not cross to any way out a route
/// would carry it to (roadmap M5.61): asked on TCP's port 853, where the
/// prober listens beyond. Broken by the forward chain's drop taken out.
fn encrypted(config: &Config, network: &Network) -> Vec<Expectation> {
    let name = &network.name.value;
    let needle = format!("th dport {} counter", egress::ENCRYPTED_DNS);
    config
        .ways_out()
        .into_iter()
        // A route that would carry it, so that only the drop keeps it in.
        .filter(|way| {
            carries(
                config,
                name,
                &way.name.value,
                (Protocol::Tcp, egress::ENCRYPTED_DNS),
            )
        })
        .map(|way| Expectation {
            breaker: without_rules("forward", &needle),
            id: format!("firewall:encrypted_dns/{name}->{}", way.name.value),
            level: Level::Four,
            origin: Origin::placed("networks.name", &network.name),
            check: Check::DoesNotRouteFrom {
                from: name.clone(),
                to: way.name.value.clone(),
                port: Some(Port::tcp(egress::ENCRYPTED_DNS)),
            },
        })
        .collect()
}

/// Whether a route of the configuration carries `port` from the network
/// `from` to the network `to`: one between them that names it, or names no
/// port at all.
fn carries(config: &Config, from: &str, to: &str, port: (Protocol, u16)) -> bool {
    config.firewall.routes.iter().any(|route| {
        route.from.value == from
            && route.to.value == to
            && crate::openings::carried(route).is_none_or(|ports| ports.contains(&port))
    })
}

/// The names `network`'s resolver answers absent (REQ-NET-609): Firefox's
/// canary, and a proxy's and an IPv6 router's under the domain its clients
/// search first, asked as a client there asks them. Broken by the name
/// answered with an address in the network's view instead, told by the
/// test daemon over the resolver's control socket, and mended by the zone
/// set again as it was written ([`told_the_view_over`]): no image carries
/// Debian's `unbound-control` (decision 0313).
fn absent(config: &Config, network: &Network) -> Vec<Expectation> {
    let name = &network.name.value;
    let Some(instance) = &config.domain else {
        return Vec::new();
    };
    let searched = network
        .names_domain(&instance.value)
        .unwrap_or_else(|| instance.value.clone());
    let mut asked = vec![egress::CANARY.to_owned()];
    asked.extend(
        egress::DISCOVERED
            .iter()
            .map(|label| format!("{label}.{searched}")),
    );
    asked
        .into_iter()
        .map(|absent| Expectation {
            breaker: told_the_view_over(
                name,
                &absent,
                Some(ANSWERED_INSTEAD),
                Some(egress::ABSENT_ZONE),
            ),
            id: format!("networks:absent/{name}/{absent}"),
            level: Level::Four,
            origin: Origin::placed("networks.name", &network.name),
            check: Check::Resolves(NameFrom {
                network: name.clone(),
                on: name.clone(),
                name: absent,
                address: None,
                dnssec: false,
                answered: false,
                at: None,
            }),
        })
        .collect()
}

/// The egress default (roadmap M5.124): from each network a route of every
/// port takes to a way out, the first TCP port of each family of the
/// denylist does not cross -- asked where the prober listens beyond -- and
/// the drops are counted and said, a containment signal. Broken by the
/// network's rules of the denylist taken out.
fn denied(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    for denied in egress::denied(config) {
        let counter = Signal::Denied.counter(denied.from);
        let breaker = without_rules("forward", &format!("counter name \"{counter}\""));
        let origin = Origin::at("firewall.routes", denied.written);
        // The first TCP port of each family the route withholds.
        let firsts = DENIED_OUTWARD.into_iter().filter_map(|family| {
            registered(&[family])
                .into_iter()
                .find(|port| port.protocol == Protocol::Tcp && denied.ports.contains(port))
        });
        for port in firsts {
            out.push(Expectation {
                breaker: breaker.clone(),
                id: format!(
                    "firewall:denied/{}->{}/{}",
                    denied.from,
                    denied.to,
                    port.written()
                ),
                level: Level::Four,
                origin: origin.clone(),
                check: Check::DoesNotRouteFrom {
                    from: denied.from.to_owned(),
                    to: denied.to.to_owned(),
                    port: Some(port),
                },
            });
        }
        out.extend(signalled(
            Signal::Denied,
            denied.from,
            &format!("{}->{}", denied.from, denied.to),
            (breaker, origin),
        ));
    }
    out
}

/// What a network without an internet route sends to a way out is counted
/// and said, a containment signal (Q-561). Broken by the rules taken out.
fn unrouted(config: &Config) -> Vec<Expectation> {
    egress::unrouted(config)
        .into_iter()
        .flat_map(|unrouted| {
            let name = &unrouted.network.name.value;
            let counter = Signal::Unrouted.counter(name);
            signalled(
                Signal::Unrouted,
                name,
                name,
                (
                    without_rules("forward", &format!("counter name \"{counter}\"")),
                    Origin::placed("networks.name", &unrouted.network.name),
                ),
            )
        })
        .collect()
}

/// That `network`'s `signal` is said in the kernel's log with its prefix,
/// ten a second at most, `firewall:signalled/<signal>/<what>`, and counted
/// by its counter, `firewall:counted/<signal>/<what>`: each rule asked of
/// the terse ruleset, one needle a claim. The saying is broken by its rule
/// taken out, the counting by `counting` -- the counter's rules taken out.
fn signalled(
    signal: Signal,
    network: &str,
    what: &str,
    (counting, origin): (Breaker, Origin),
) -> [Expectation; 2] {
    let said = format!("log prefix \"{}\"", signal.said(network));
    let counted = format!("counter name \"{}\" drop", signal.counter(network));
    let asked = |family: &str, breaker: Breaker, needle: String| Expectation {
        breaker,
        id: format!("firewall:{family}/{}/{what}", signal.word()),
        level: Level::Two,
        origin: origin.clone(),
        check: Check::CommandOutputContains {
            argv: nft_ruleset(),
            needle,
        },
    };
    [
        asked("signalled", without_rules("forward", &said), said),
        asked("counted", counting, counted),
    ]
}
