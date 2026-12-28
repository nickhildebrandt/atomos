// SPDX-License-Identifier: Apache-2.0

//! The objects of the plan the reconciler writes beside its links, each
//! kind by the one walk ([`Round::walk`]) and, where the reconciler takes
//! away what it made, the one pruning ([`Round::prune`]).
//!
//! Every kind has the same shape: an object waits for the link it is on,
//! or is on none; the kernel has it as planned, has another's object under
//! its key -- a conflict, or a departure where it was held --, has atomos's
//! own or a value apart from the plan -- written over, or a departure where
//! it was held --, or has nothing under its key -- made, or a departure
//! where it was held. What differs is said by one closed set of deviations
//! ([`Departure`]). A kind says only how it is found and how it is written
//! ([`Object`]); the walk decides what is held, departs, waits or is
//! written, for every kind alike.

use atomos_ip_address::Family;
use atomos_netlink::route::{
    KernelAddress, KernelLink, KernelRoute, KernelRule, Observed, ObservedRule, UNICAST,
};
use atomos_network_plan::{Country, InterfaceName};

use super::{Conflict, Finding, Phase, Round, subject};
use crate::departure::{Departure, Planned};
use crate::intended::{
    Intended, IntendedAddress, IntendedOffload, IntendedRadio, IntendedRoute, IntendedRule,
    IntendedSetting,
};
use crate::kernel::{Action, PROTOCOL};
use crate::wifi::rfkill;

/// Where an object of the plan is written.
pub(super) enum Place<'a> {
    /// On this link, which the kernel has as intended.
    On(&'a KernelLink),
    /// On no link: a rule, the regulatory domain, the radios.
    Nowhere,
    /// Not now: what it waits for said, or another writer's to make first.
    Passed,
}

/// How the kernel has an object of the plan, under its key.
pub(super) enum Look<F> {
    /// As planned: the kernel's object, where it is one the reconciler may
    /// take away.
    Exact(Option<F>),
    /// Held, and unusable all the same: an address another node holds too.
    Duplicate(Conflict),
    /// Another's object under its key.
    Conflict(Conflict, Departure),
    /// Atomos's own object or a value apart from the plan: how, the writes
    /// that make it as planned, and the kernel's object.
    Differs {
        /// How it differs.
        departure: Departure,
        /// What makes it as planned.
        writes: Vec<(Phase, Action)>,
        /// The kernel's object, kept from pruning.
        found: Option<F>,
    },
    /// Nothing under its key.
    Absent,
    /// Something the kernel cannot hold as planned: said, never written --
    /// or, where the kernel held it, how another changed it since.
    Finding(Finding, Departure),
    /// Nothing to write and nothing to hold: no device of the kind.
    Vacant,
}

/// One kind of object of the plan the reconciler writes beside its links.
pub(super) trait Object {
    /// An object of the kind, as intended.
    type Wanted;
    /// The kernel's object of the kind.
    type Found: Copy + PartialEq;

    /// Whether the kernel may take a write of the kind in without holding
    /// it: then it is asked once while it is intended (`Asked`).
    const ONCE: bool = false;

    /// The objects of the kind `intended` holds.
    fn wanted(intended: &Intended) -> &[Self::Wanted];

    /// It, as an object of the plan.
    fn planned(wanted: &Self::Wanted) -> Planned;

    /// The link it rests on, where it is on one.
    fn on(wanted: &Self::Wanted) -> Option<&InterfaceName>;

    /// Where it is written now, what it waits for said.
    fn place<'a>(round: &mut Round<'a>, intended: &Intended, wanted: &Self::Wanted) -> Place<'a>;

    /// How the kernel has it, on `link` where it is on one.
    fn look(
        round: &Round<'_>,
        wanted: &Self::Wanted,
        link: Option<&KernelLink>,
    ) -> Look<Self::Found>;

    /// The write that makes it where nothing is under its key, on `link`
    /// where it is on one: none for one on a link the walk did not place
    /// it on, which is never looked at.
    fn made(wanted: &Self::Wanted, link: Option<&KernelLink>) -> Option<(Phase, Action)>;
}

/// A kind of object the reconciler makes in the kernel and takes away
/// again once it no longer intends it (research section 4.13, O6: one
/// carrying atomos's protocol alone).
pub(super) trait Pruned: Object {
    /// The kernel's objects of the kind that atomos made.
    fn own(observed: &Observed) -> Vec<&Self::Found>;

    /// Whether `found`, of atomos's own and intended by no object of the
    /// walk, is kept all the same.
    fn spared(round: &Round<'_>, intended: &Intended, found: &Self::Found) -> bool;

    /// The write that takes `found` away, where it can be written.
    fn taken(round: &Round<'_>, found: &Self::Found) -> Option<(Phase, Action)>;
}

/// The link of `name`, usable, or `wanted` waiting for it -- said as
/// `words`.
fn usable_or_waiting<'a>(
    round: &mut Round<'a>,
    name: &InterfaceName,
    planned: Planned,
    words: String,
) -> Place<'a> {
    if let Some(link) = round.usable(name) {
        Place::On(link)
    } else {
        round.unready(name, planned, words);
        Place::Passed
    }
}

/// The link of `name`, where usable; passed over without a word where not:
/// what is set on a link waits as the link does, and the link's own wait
/// says it.
fn usable_or_passed<'a>(round: &Round<'a>, name: &InterfaceName) -> Place<'a> {
    round.usable(name).map_or(Place::Passed, Place::On)
}

/// Addresses: one the kernel holds already, whoever added it, is the one
/// intended; an IPv6 address it holds at another length is atomos's to
/// replace, and another's to leave.
pub(super) struct Addresses;

impl Object for Addresses {
    type Wanted = IntendedAddress;
    type Found = KernelAddress;

    fn wanted(intended: &Intended) -> &[IntendedAddress] {
        &intended.addresses
    }

    fn planned(wanted: &IntendedAddress) -> Planned {
        Planned::Address(wanted.clone())
    }

    fn on(wanted: &IntendedAddress) -> Option<&InterfaceName> {
        Some(&wanted.link)
    }

    fn place<'a>(round: &mut Round<'a>, _: &Intended, wanted: &IntendedAddress) -> Place<'a> {
        let words = format!("the address {} for its link {}", wanted.local, wanted.link);
        usable_or_waiting(round, &wanted.link, Self::planned(wanted), words)
    }

    fn look(
        round: &Round<'_>,
        wanted: &IntendedAddress,
        link: Option<&KernelLink>,
    ) -> Look<KernelAddress> {
        let index = link.map(|link| link.index);
        let mut held = round
            .observed
            .addresses
            .iter()
            .filter(|found| Some(found.link) == index);
        if let Some(found) = held.clone().find(|found| found.local == wanted.local) {
            if found.failed {
                return Look::Duplicate(Conflict::Duplicate(*found));
            }
            return Look::Exact(Some(*found));
        }
        let other = held.find(|found| {
            found.local.family() == Family::Ipv6 && found.local.address() == wanted.local.address()
        });
        match (other, link) {
            (Some(other), _) if other.protocol != PROTOCOL => Look::Conflict(
                Conflict::Address(*other),
                Departure::ForeignLength {
                    length: other.local.length(),
                    protocol: other.protocol,
                },
            ),
            (Some(other), Some(link)) => Look::Differs {
                departure: Departure::Length(other.local.length()),
                writes: [(
                    Phase::Unaddress,
                    Action::DeleteAddress {
                        link: subject(link),
                        local: other.local,
                    },
                )]
                .into_iter()
                .chain(Self::made(wanted, Some(link)))
                .collect(),
                found: Some(*other),
            },
            _ => Look::Absent,
        }
    }

    fn made(wanted: &IntendedAddress, link: Option<&KernelLink>) -> Option<(Phase, Action)> {
        Some((
            Phase::Address,
            Action::AddAddress {
                link: subject(link?),
                local: wanted.local,
            },
        ))
    }
}

impl Pruned for Addresses {
    fn own(observed: &Observed) -> Vec<&KernelAddress> {
        observed
            .addresses
            .iter()
            .filter(|found| found.protocol == PROTOCOL)
            .collect()
    }

    fn spared(round: &Round<'_>, intended: &Intended, found: &KernelAddress) -> bool {
        let Some(link) = round.observed.indexed(found.link) else {
            return true;
        };
        // One intended on a link of its name, usable or not; and a learnt
        // network's last lease, kept until it is known.
        intended
            .addresses
            .iter()
            .any(|address| address.link.word() == link.name && address.local == found.local)
            || intended
                .held
                .iter()
                .any(|held| held.link.word() == link.name)
    }

    fn taken(round: &Round<'_>, found: &KernelAddress) -> Option<(Phase, Action)> {
        let link = round.observed.indexed(found.link)?;
        Some((
            Phase::Unaddress,
            Action::DeleteAddress {
                link: subject(link),
                local: found.local,
            },
        ))
    }
}

/// Routes: one of atomos's own under the key of an intended route that
/// differs from it is replaced in one write; another's under it is a
/// conflict. A route by a session's link waits for its engine, and one by a
/// link whose `IFF_UP` is another writer's for that writer.
pub(super) struct Routes;

impl Object for Routes {
    type Wanted = IntendedRoute;
    type Found = KernelRoute;

    fn wanted(intended: &Intended) -> &[IntendedRoute] {
        &intended.routes
    }

    fn planned(wanted: &IntendedRoute) -> Planned {
        Planned::Route(wanted.clone())
    }

    fn on(wanted: &IntendedRoute) -> Option<&InterfaceName> {
        Some(&wanted.link)
    }

    fn place<'a>(round: &mut Round<'a>, intended: &Intended, route: &IntendedRoute) -> Place<'a> {
        let Some(declared) = intended.links.iter().find(|link| link.name == route.link) else {
            // A session's link, which its engine makes.
            round.absent.push(format!(
                "the route to {} for the session link {}",
                route.destination, route.link
            ));
            round.deferred.push(route.clone());
            return Place::Passed;
        };
        let found = round.usable(&route.link);
        // A route by a link whose `IFF_UP` is another writer's -- a
        // `WireGuard` link, brought up by the writer of its keys and peers
        // (M21.10) -- waits for that writer, and is no wait of this
        // reconciler's.
        if declared.up.is_none() && !found.is_some_and(|link| link.up) {
            round.deferred.push(route.clone());
            return Place::Passed;
        }
        // One by a link that is not up yet waits: the kernel would refuse
        // it (`ENETDOWN`).
        if let Some(link) = found.filter(|link| link.up) {
            Place::On(link)
        } else {
            round.unready(
                &route.link,
                Self::planned(route),
                format!(
                    "the route to {} for its link {}",
                    route.destination, route.link
                ),
            );
            Place::Passed
        }
    }

    fn look(
        round: &Round<'_>,
        route: &IntendedRoute,
        link: Option<&KernelLink>,
    ) -> Look<KernelRoute> {
        // A route is placed on its link, or waits: never looked at on none.
        link.map_or(Look::Vacant, |link| route_held(round, route, link))
    }

    fn made(route: &IntendedRoute, link: Option<&KernelLink>) -> Option<(Phase, Action)> {
        let link = link?;
        Some((
            Phase::Route,
            Action::AddRoute(kernel_route(route, link), subject(link)),
        ))
    }
}

/// How the kernel has `route` on `link`.
fn route_held(round: &Round<'_>, route: &IntendedRoute, link: &KernelLink) -> Look<KernelRoute> {
    let routes = &round.observed.routes;
    if let Some(found) = routes.iter().find(|found| is_route(found, route, link)) {
        return Look::Exact(Some(*found));
    }
    let held = routes.iter().find(|found| same_key(found, route));
    match held {
        Some(other) if other.protocol != PROTOCOL => Look::Conflict(
            Conflict::Route(*other),
            Departure::Foreign {
                protocol: other.protocol,
            },
        ),
        // One of atomos's own under the key, by another router or link,
        // of another type or naming another congestion control, is
        // replaced in one write: the table holds the old route or the new
        // at every moment.
        Some(old) => Look::Differs {
            departure: Departure::Replaced {
                gateway: old.gateway,
                link: old
                    .link
                    .and_then(|index| round.observed.indexed(index))
                    .map(|link| link.name.clone()),
                kind: old.kind,
                congestion: old.congestion,
                controlled: route.congestion.is_some(),
            },
            writes: vec![(
                Phase::Route,
                Action::ReplaceRoute(kernel_route(route, link), subject(link)),
            )],
            found: Some(*old),
        },
        None => Look::Absent,
    }
}

impl Pruned for Routes {
    fn own(observed: &Observed) -> Vec<&KernelRoute> {
        observed
            .routes
            .iter()
            .filter(|found| found.protocol == PROTOCOL)
            .collect()
    }

    fn spared(round: &Round<'_>, intended: &Intended, found: &KernelRoute) -> bool {
        // A route of atomos's under the key of one that waits for another
        // writer is left for when it is there; and one of a learnt
        // network's last lease, in its table, by its link, until the lease
        // is known.
        let link = found
            .link
            .and_then(|index| round.observed.indexed(index))
            .map(|link| link.name.as_str());
        round.deferred.iter().any(|route| same_key(found, route))
            || intended
                .held
                .iter()
                .any(|held| held.table == found.table && link == Some(held.link.word()))
    }

    fn taken(_: &Round<'_>, found: &KernelRoute) -> Option<(Phase, Action)> {
        Some((Phase::Unroute, Action::DeleteRoute(*found)))
    }
}

/// The route the kernel is to hold of `route`, by `link`.
fn kernel_route(route: &IntendedRoute, link: &KernelLink) -> KernelRoute {
    KernelRoute {
        table: route.table,
        destination: route.destination,
        gateway: route.gateway,
        link: Some(link.index),
        metric: route.metric,
        protocol: PROTOCOL,
        kind: UNICAST,
        congestion: route.congestion,
    }
}

/// Whether a route the kernel has is under an intended route's key: the
/// kernel holds one route of a table, destination and metric.
fn same_key(found: &KernelRoute, route: &IntendedRoute) -> bool {
    found.table == route.table
        && found.destination == route.destination
        && found.metric == route.metric
}

/// Whether a route the kernel has is the one intended, by `link`: its
/// congestion control too, which a route of atomos's replaced in place
/// takes.
fn is_route(found: &KernelRoute, route: &IntendedRoute, link: &KernelLink) -> bool {
    same_key(found, route)
        && found.gateway == route.gateway
        && found.link == Some(link.index)
        && found.kind == UNICAST
        && found.congestion == route.congestion
}

/// Rules: those of the kind the Network Manager writes, each made where
/// the kernel has none like it, and another's like it a conflict.
pub(super) struct Rules;

impl Object for Rules {
    type Wanted = IntendedRule;
    type Found = KernelRule;

    fn wanted(intended: &Intended) -> &[IntendedRule] {
        &intended.rules
    }

    fn planned(wanted: &IntendedRule) -> Planned {
        Planned::Rule(*wanted)
    }

    fn on(_: &IntendedRule) -> Option<&InterfaceName> {
        None
    }

    fn place<'a>(_: &mut Round<'a>, _: &Intended, _: &IntendedRule) -> Place<'a> {
        Place::Nowhere
    }

    fn look(round: &Round<'_>, rule: &IntendedRule, _: Option<&KernelLink>) -> Look<KernelRule> {
        match marked(round.observed).find(|found| is_rule(found, rule)) {
            Some(found) if found.protocol == PROTOCOL => Look::Exact(Some(*found)),
            Some(found) => Look::Conflict(
                Conflict::Rule(*found),
                Departure::Foreign {
                    protocol: found.protocol,
                },
            ),
            None => Look::Absent,
        }
    }

    fn made(rule: &IntendedRule, _: Option<&KernelLink>) -> Option<(Phase, Action)> {
        Some((
            Phase::Route,
            Action::AddRule(KernelRule {
                family: rule.family,
                priority: rule.priority,
                table: rule.table,
                mark: rule.mark,
                suppress_prefix_length: rule.suppress_prefix_length,
                protocol: PROTOCOL,
            }),
        ))
    }
}

impl Pruned for Rules {
    fn own(observed: &Observed) -> Vec<&KernelRule> {
        marked(observed)
            .filter(|found| found.protocol == PROTOCOL)
            .collect()
    }

    fn spared(_: &Round<'_>, intended: &Intended, found: &KernelRule) -> bool {
        // A rule that asks a learnt network's table is kept with the routes
        // of its last lease.
        intended.held.iter().any(|held| held.table == found.table)
            || intended.rules.iter().any(|rule| is_rule(found, rule))
    }

    fn taken(_: &Round<'_>, found: &KernelRule) -> Option<(Phase, Action)> {
        Some((Phase::Unroute, Action::DeleteRule(*found)))
    }
}

/// The rules the kernel holds of the kind the Network Manager writes: those
/// that ask a table by a whole mark at most. A rule that selects by more,
/// or does other than ask a table, is none the Network Manager makes, takes
/// away or is in conflict with; the kernel holds it beside one of atomos's
/// at the same priority.
fn marked(observed: &Observed) -> impl Iterator<Item = &KernelRule> {
    observed.rules.iter().filter_map(|rule| match rule {
        ObservedRule::Marked(rule) => Some(rule),
        ObservedRule::Wider(_) => None,
    })
}

/// Whether a rule the kernel has is the one intended.
fn is_rule(found: &KernelRule, rule: &IntendedRule) -> bool {
    found.family == rule.family
        && found.priority == rule.priority
        && found.table == rule.table
        && found.mark == rule.mark
        && found.suppress_prefix_length == rule.suppress_prefix_length
}

/// The settings of each link's IPv4 configuration, written before the
/// link is up (research section 4.9, T3).
pub(super) struct Settings;

impl Object for Settings {
    type Wanted = IntendedSetting;
    type Found = ();

    fn wanted(intended: &Intended) -> &[IntendedSetting] {
        &intended.settings
    }

    fn planned(wanted: &IntendedSetting) -> Planned {
        Planned::Setting(wanted.clone())
    }

    fn on(wanted: &IntendedSetting) -> Option<&InterfaceName> {
        Some(&wanted.link)
    }

    fn place<'a>(round: &mut Round<'a>, _: &Intended, wanted: &IntendedSetting) -> Place<'a> {
        usable_or_passed(round, &wanted.link)
    }

    fn look(_: &Round<'_>, wanted: &IntendedSetting, link: Option<&KernelLink>) -> Look<()> {
        // A link the kernel keeps no IPv4 configuration of has none to
        // set: the kernel refuses the write (`EAFNOSUPPORT`); nor has one
        // whose configuration does not carry the setting, of a kernel that
        // does not know it.
        let Some((link, found)) =
            link.and_then(|link| Some((link, *link.inet.as_ref()?.get(&wanted.setting)?)))
        else {
            return Look::Vacant;
        };
        if found == wanted.value {
            Look::Exact(None)
        } else {
            Look::Differs {
                departure: Departure::Setting {
                    wanted: wanted.value,
                    found,
                },
                writes: Self::made(wanted, Some(link)).into_iter().collect(),
                found: None,
            }
        }
    }

    fn made(wanted: &IntendedSetting, link: Option<&KernelLink>) -> Option<(Phase, Action)> {
        Some((
            Phase::Configure,
            Action::Configure {
                link: subject(link?),
                setting: wanted.setting,
                value: wanted.value,
            },
        ))
    }
}

/// The offloads of each link, written before the link is up (research
/// section 4.9, T3). One the link's driver cannot change, or keeps as it
/// is though asked, is a finding: said, and never asked again.
pub(super) struct Offloads;

impl Object for Offloads {
    type Wanted = IntendedOffload;
    type Found = ();

    fn wanted(intended: &Intended) -> &[IntendedOffload] {
        &intended.offloads
    }

    fn planned(wanted: &IntendedOffload) -> Planned {
        Planned::Offload(wanted.clone())
    }

    fn on(wanted: &IntendedOffload) -> Option<&InterfaceName> {
        Some(&wanted.link)
    }

    fn place<'a>(round: &mut Round<'a>, _: &Intended, wanted: &IntendedOffload) -> Place<'a> {
        usable_or_passed(round, &wanted.link)
    }

    fn look(round: &Round<'_>, wanted: &IntendedOffload, link: Option<&KernelLink>) -> Look<()> {
        // A link whose driver says no features has no offload to set.
        let Some((link, features)) =
            link.and_then(|link| Some((link, round.devices.features.get(&link.index)?)))
        else {
            return Look::Vacant;
        };
        let name = wanted.offload.word();
        match features.active.named(name) {
            // A feature the kernel does not name on the link: none of its.
            None => Look::Vacant,
            Some(on) if on == wanted.on => Look::Exact(None),
            Some(_) => {
                let changeable = features.changeable.named(name) == Some(true)
                    && features.fixed.named(name) != Some(true);
                let asked = features.wanted.named(name) == Some(wanted.on);
                if changeable && !asked {
                    Look::Differs {
                        departure: Departure::Switched { on: wanted.on },
                        writes: Self::made(wanted, Some(link)).into_iter().collect(),
                        found: None,
                    }
                } else {
                    Look::Finding(
                        Finding::Offload {
                            link: link.name.clone(),
                            offload: wanted.offload,
                            on: wanted.on,
                            changeable,
                        },
                        Departure::Switched { on: wanted.on },
                    )
                }
            }
        }
    }

    fn made(wanted: &IntendedOffload, link: Option<&KernelLink>) -> Option<(Phase, Action)> {
        Some((
            Phase::Configure,
            Action::Offload {
                link: subject(link?),
                offload: wanted.offload,
                on: wanted.on,
            },
        ))
    }
}

/// The regulatory domain, from the plan's country, asked of the kernel
/// before a radio is up (research section 4.5; Q-067). The kernel's
/// regulatory core takes it in its own time: one asked and not taken yet
/// is said, and not asked again.
pub(super) struct Regulatory;

impl Object for Regulatory {
    type Wanted = Country;
    type Found = ();

    const ONCE: bool = true;

    fn wanted(intended: &Intended) -> &[Country] {
        intended.country.as_slice()
    }

    fn planned(wanted: &Country) -> Planned {
        Planned::Country(*wanted)
    }

    fn on(_: &Country) -> Option<&InterfaceName> {
        None
    }

    fn place<'a>(_: &mut Round<'a>, _: &Intended, _: &Country) -> Place<'a> {
        Place::Nowhere
    }

    fn look(round: &Round<'_>, wanted: &Country, _: Option<&KernelLink>) -> Look<()> {
        // A container's radios are its host's, and so is the regulatory
        // domain: the kernel takes a country only from its first user
        // namespace's administrator.
        let Some(regulatory) = round
            .devices
            .regulatory
            .as_ref()
            .filter(|_| !round.contained)
        else {
            return Look::Vacant;
        };
        if regulatory.country == wanted.code() {
            Look::Exact(None)
        } else if round.asked.contains(&Planned::Country(*wanted)) {
            Look::Finding(
                Finding::Country {
                    asked: *wanted,
                    holds: regulatory.country.clone(),
                },
                Departure::Country {
                    wanted: *wanted,
                    found: regulatory.country.clone(),
                },
            )
        } else {
            Look::Differs {
                departure: Departure::Country {
                    wanted: *wanted,
                    found: regulatory.country.clone(),
                },
                writes: Self::made(wanted, None).into_iter().collect(),
                found: None,
            }
        }
    }

    fn made(wanted: &Country, _: Option<&KernelLink>) -> Option<(Phase, Action)> {
        Some((Phase::Configure, Action::Country(*wanted)))
    }
}

/// The soft block of every radio of a kind a person asked for, written
/// before a radio's link is up.
pub(super) struct Radios;

impl Object for Radios {
    type Wanted = IntendedRadio;
    type Found = ();

    const ONCE: bool = true;

    fn wanted(intended: &Intended) -> &[IntendedRadio] {
        &intended.radios
    }

    fn planned(wanted: &IntendedRadio) -> Planned {
        Planned::Radio(wanted.clone())
    }

    fn on(_: &IntendedRadio) -> Option<&InterfaceName> {
        None
    }

    fn place<'a>(_: &mut Round<'a>, _: &Intended, _: &IntendedRadio) -> Place<'a> {
        Place::Nowhere
    }

    fn look(round: &Round<'_>, wanted: &IntendedRadio, _: Option<&KernelLink>) -> Look<()> {
        let radios = &round.devices.radios;
        match radios.softly(wanted.kind, wanted.blocked, &wanted.apart) {
            None => Look::Vacant,
            Some(true) => Look::Exact(None),
            // Asked already in this intent, and kept apart from it: a
            // driver that refused the block, never asked again in a loop.
            Some(false) if round.asked.contains(&Self::planned(wanted)) => Look::Finding(
                Finding::Radios {
                    kind: wanted.kind,
                    blocked: wanted.blocked,
                },
                Departure::Switched { on: wanted.blocked },
            ),
            Some(false) => {
                // A block of every kind with kinds apart is written kind by
                // kind: the kernel's switch of every kind would block the
                // kinds apart too, for a moment.
                let writes = if wanted.apart.is_empty() {
                    Self::made(wanted, None).into_iter().collect()
                } else {
                    radios
                        .kinds()
                        .into_iter()
                        .filter(|kind| {
                            !wanted.apart.contains(kind)
                                && radios.softly(*kind, wanted.blocked, &[]) == Some(false)
                        })
                        .map(|kind| switched(kind, wanted.blocked))
                        .collect()
                };
                Look::Differs {
                    departure: Departure::Switched { on: wanted.blocked },
                    writes,
                    found: None,
                }
            }
        }
    }

    fn made(wanted: &IntendedRadio, _: Option<&KernelLink>) -> Option<(Phase, Action)> {
        Some(switched(wanted.kind, wanted.blocked))
    }
}

/// The write of the soft block of every radio of `kind`.
const fn switched(kind: rfkill::Kind, blocked: bool) -> (Phase, Action) {
    (Phase::Configure, Action::Radios { kind, blocked })
}
