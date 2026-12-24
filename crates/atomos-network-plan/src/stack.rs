// SPDX-License-Identifier: Apache-2.0

//! How a plan's links stand on each other: one graph of the one dependency
//! model's ([`atomos_graph`], decision 0159), read two ways.
//!
//! Each link is a node, by its place in the plan, and each tie an edge:
//!
//! - a VLAN device or a macvlan link **requires** its parent -- it is made
//!   on it, after it, and is nothing without it;
//! - a member of a bond or a bridge **comes after** its master, which has
//!   to be there for the member to be put in it;
//! - and the bond or bridge **contains** the member: it is above it.
//!
//! **Below itself.** Over what a link requires and what it contains, a
//! link is above whatever the edges reach -- and one that reaches itself is
//! one the kernel makes no such link of: a VLAN device in the bridge it is
//! on is refused with `EBUSY`. The reader refuses every such cycle, each by
//! its shortest way round, every link on it named.
//!
//! **The order they are made in.** Over what a link requires and what it
//! comes after, every link after its parent and its master, a link no
//! sooner than it can be: the Network Manager makes them in that order, so
//! that a member is put in its master the moment it is made.

use std::collections::BTreeMap;

use atomos_graph::{Cyclic, Graph, Relation, Strength};

use crate::entities::{LinkKind, Plan};
use crate::file::Error;

/// The plan's links as a graph: each a node by its place, each tie an
/// edge, its reason the words it reads as between the two links' names. A
/// name the plan does not declare ties nothing: the reader refuses it
/// before it asks this ([`Error::Undeclared`]).
fn graph(plan: &Plan) -> Graph<usize, &'static str> {
    let places: BTreeMap<_, usize> = plan
        .links
        .iter()
        .enumerate()
        .map(|(place, link)| (&link.name, place))
        .collect();
    let mut edges = Vec::new();
    for (place, link) in plan.links.iter().enumerate() {
        if let LinkKind::Vlan { parent, .. } | LinkKind::Macvlan { parent, .. } = &link.kind
            && let Some(&parent) = places.get(parent)
        {
            edges.push((place, Relation::Requires(Strength::Hard), parent, "is on"));
        }
        if let Some(&master) = link.master.as_ref().and_then(|master| places.get(master)) {
            edges.push((place, Relation::OrderedAfter, master, "is a member of"));
            edges.push((master, Relation::Contains, place, "has the member"));
        }
    }
    Graph::of_edges(0..plan.links.len(), edges)
}

/// Whether a relation puts a link above another: a parent below what is
/// on it, a member below its master.
fn stacks(relation: Relation) -> bool {
    matches!(relation, Relation::Requires(_) | Relation::Contains)
}

/// Every cycle, each by its shortest way round in words: "iot is on lan,
/// lab has the member iot".
fn cycles(plan: &Plan, cyclic: &Cyclic<'_, usize, &'static str>) -> Error {
    let name = |place: usize| plan.links[place].name.to_string();
    Error::Cycle {
        cycles: cyclic
            .cycles
            .iter()
            .map(|cycle| {
                cycle
                    .path
                    .iter()
                    .map(|tie| format!("{} {} {}", name(*tie.from), tie.reason, name(*tie.to)))
                    .collect::<Vec<_>>()
                    .join(", ")
            })
            .collect(),
    }
}

/// Refuses links below themselves.
pub(crate) fn no_link_below_itself(plan: &Plan) -> Result<(), Error> {
    let graph = graph(plan);
    graph
        .order(stacks)
        .map(|_| ())
        .map_err(|cyclic| cycles(plan, &cyclic))
}

/// A plan whose links are in the order they are made in, which only
/// [`Plan::ordered`] makes: whoever takes one cannot be handed a plan that
/// was never put in order, nor change it after. It reads as the [`Plan`] it
/// holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrderedPlan(Plan);

impl OrderedPlan {
    /// The plan, for whoever changes it: in order again only by
    /// [`Plan::ordered`].
    #[must_use]
    pub fn into_plan(self) -> Plan {
        self.0
    }
}

impl std::ops::Deref for OrderedPlan {
    type Target = Plan;

    fn deref(&self) -> &Plan {
        &self.0
    }
}

impl Plan {
    /// The plan with its links in the order they are made in: each after
    /// its parent and its master, a link no sooner than it can be, and as
    /// declared among links that can be made at once -- the order the
    /// Network Manager makes them in.
    ///
    /// # Errors
    ///
    /// [`Error::Cycle`], naming every link of each cycle, for links that
    /// each wait for another -- a plan [`crate::read`] has none.
    pub fn ordered(mut self) -> Result<OrderedPlan, Error> {
        let graph = graph(&self);
        let order: Vec<usize> = graph
            .order(Relation::orders)
            .map_err(|cyclic| cycles(&self, &cyclic))?
            .iter()
            .map(|node| graph[node])
            .collect();
        let mut links: Vec<_> = self.links.into_iter().map(Some).collect();
        self.links = order
            .into_iter()
            .filter_map(|place| links[place].take())
            .collect();
        Ok(OrderedPlan(self))
    }
}
