// SPDX-License-Identifier: Apache-2.0

//! Why the model holds what it holds, and what the firewall does with a
//! packet (research atomos-network-manager, section 4.17 item 4; roadmap
//! M21.23).
//!
//! **An object's provenance.** Every object comes from one layer -- the
//! plan the image carries, what the kernel holds, a fact an agent or an
//! engine told, enforcement an agent asked for ([`Origin`]) -- and is made
//! from the objects [`made_from`] names: a network from its link and, where
//! it learns its address, its lease; a lease, a served lease from its
//! network; a route of a learnt network's own table from that network's
//! lease and the link it leaves by; a link from the bond or bridge it is
//! in and the link it is on; a neighbour from the link it was heard on;
//! the radios of a kind from nothing but the kernel's switches.
//! [`provenance`] follows that chain from an object to what nothing else
//! makes, each object once, and each step carries the transactions that
//! made it what it is -- each naming every cause it carried -- so that
//! "the lease of `uplink` is what the engine of `wan0` told at generation
//! 41" is read off the answer, never guessed.
//!
//! **A packet's fate** is [`packet`]'s: the version's ruleset, evaluated
//! by `atomos-ruleset` as the build proves it, against the enforcement
//! the model holds.

pub mod packet;

use std::collections::BTreeSet;

use serde::Serialize;

use crate::model::{Key, Kind, Model, NetworkAddressing, Object};

/// The layer an object comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Origin {
    /// The plan the image carries: a network, a link it declares.
    Plan,
    /// What the kernel holds, read back at every look: a link the plan
    /// does not declare, a route of a learnt network's own table, the
    /// radios its switches say.
    Kernel,
    /// A fact an agent or a link's engine told: a lease, a served lease, a
    /// neighbour.
    Fact,
    /// Enforcement an agent asked for: an element of one of the firewall's
    /// sets.
    Request,
}

/// The layer `object` comes from.
#[must_use]
pub fn origin(object: &Object) -> Origin {
    match object {
        Object::Network(_) => Origin::Plan,
        Object::Link(link) if link.managed => Origin::Plan,
        Object::Link(_) | Object::LearntRoute(_) | Object::Radio(_) => Origin::Kernel,
        Object::Lease(_) | Object::ServedLease(_) | Object::Neighbour(_) => Origin::Fact,
        Object::Enforcement(_) => Origin::Request,
    }
}

/// The objects `object` is made from, nearest first: what the model must
/// hold for it to be as it is. An element of enforcement is made from
/// nothing but its request, whose requester and cause it carries; the
/// radios of a kind from nothing but the kernel's switches.
#[must_use]
pub fn made_from(object: &Object) -> Vec<Key> {
    let link = |name: &str| (Kind::Link, name.to_owned());
    match object {
        Object::Network(network) => {
            let mut from = vec![link(&network.link)];
            if network.addressing == NetworkAddressing::Learnt {
                from.push((Kind::Lease, network.name.clone()));
            }
            from
        }
        Object::Link(found) => found
            .master
            .iter()
            .chain(&found.parent)
            .map(|name| link(name))
            .collect(),
        Object::Lease(lease) => vec![(Kind::Network, lease.network.clone())],
        Object::ServedLease(served) => vec![(Kind::Network, served.network.clone())],
        Object::LearntRoute(route) => std::iter::once((Kind::Lease, route.network.clone()))
            .chain(route.link.as_deref().map(link))
            .collect(),
        Object::Neighbour(neighbour) => vec![link(&neighbour.link)],
        Object::Enforcement(_) | Object::Radio(_) => Vec::new(),
    }
}

/// The chain of what the object of `key` is made from, as `model` holds it
/// and `readable` lets the caller see: every object [`made_from`] names,
/// and what those are made from in turn, nearest first, each once -- the
/// object itself not among them. What the model does not hold is not in
/// it: a network whose lease is not there says so by being unconfigured.
#[must_use]
pub fn provenance(model: &Model, key: &Key, readable: impl Fn(Kind) -> bool) -> Vec<Key> {
    let mut seen: BTreeSet<Key> = BTreeSet::from([key.clone()]);
    let mut chain = Vec::new();
    let mut next = 0;
    let mut current = model.entries.get(key).map(|entry| made_from(&entry.object));
    while let Some(from) = current {
        for made in from {
            if model.entries.contains_key(&made) && seen.insert(made.clone()) {
                chain.push(made);
            }
        }
        current = chain
            .get(next)
            .and_then(|made| model.entries.get(made))
            .map(|entry| made_from(&entry.object));
        next += 1;
    }
    chain.retain(|made| readable(made.0));
    chain
}
