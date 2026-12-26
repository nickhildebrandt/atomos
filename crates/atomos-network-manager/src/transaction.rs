// SPDX-License-Identifier: Apache-2.0

//! Transactions (research atomos-network-manager, sections 4.9 and 4.13):
//! every change of what the reconciler holds -- a fact, an enforcement
//! request, an expiry, the kernel's announcement -- made in one fixed
//! order, by one rule: **tighten first; protect before up; withdraw before
//! down; loosen last.**
//!
//! | Phase | What | Where |
//! | --- | --- | --- |
//! | T0 validate | each call held to the layers it changes, refused whole with why before anything is written | [`Transactions::admit`] |
//! | T1 tighten | enforcement added, published, and waited for: the firewall's writer acknowledges the generation that carried it, within [`BARRIER`]; a lease lost admitted at once | [`Transactions::advance`] |
//! | T2-T6 | the facts that may bring something up admitted; links made down, protected, addressed, up, routed | the reconciler's pass |
//! | T7 loosen | enforcement taken away, facts and the kernel's state published | [`Transactions::advance`] |
//!
//! **Invariant S.** At every state in between, no flow is permitted that
//! both the old and the new intended states forbid: every tightening comes
//! before every loosening, and no link is up before its protection (the
//! reconciler's phases). A T1 barrier that is not acknowledged in time
//! stops the transaction before T2 -- nothing is loosened, nothing new goes
//! up -- and it is waited for again, ever longer, said each time; the kernel
//! is meanwhile held to the layers already admitted, which lie within the
//! old state. A T7 barrier missed leaves the firewall tighter than intended,
//! which is safe; it is said, and nothing waits on it.
//!
//! **Compensation from what was read back.** Every step is idempotent, and
//! every round of a pass reads the kernel whole before it compares: a write
//! that failed, or applied in part, is followed by what the kernel holds,
//! never by what was assumed. Facts are true once learnt and the plan is
//! the image's, so neither is taken back: a transaction whose writes the
//! kernel refused is made again, the refused link blocked, and a link
//! whose protection is not held -- not in its master -- is never up
//! (the reconciler takes it down first). A request refused at T0 changes
//! nothing.
//!
//! **Coalescing and hold-downs.** What arrives while a transaction is made
//! waits, one value per object, the latest: a storm of a lease's changes is
//! one transaction with the last. A way out's lease that comes back within
//! [`HOLD_DOWN`] of its loss waits until the hold-down has passed since the
//! loss; a loss is applied at once -- failover is never delayed,
//! restoration is.
//!
//! **A restart.** The layers a restart takes up may hold enforcement the
//! firewall's writer never acknowledged -- a T1 kept before its barrier
//! was held. The first advance after it is a barrier of the generation
//! taken up: nothing new goes up before the writer holds it.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use atomos_netlink::route::Observed;
use atomos_network_plan::{Addressing, InterfaceName, OrderedPlan, Plan, Prefix};

use crate::control::{ElementRequest, Fact};
use crate::hosting::reply::Neighbour;
use crate::intended::{Facts, intended};
use crate::kernel::Kernel;
use crate::model::{Cause, CauseKind, Delta, Enforced, Enforcement, Kind, Model, objects};
use crate::netlink::Error;
use crate::reconciler::{Pass, Reconciler};
use crate::server::{Asked, Asking};

/// How long the firewall's writer has to acknowledge a barrier, at first;
/// each wait after a missed one is twice as long, [`LAST_BARRIER`] at most.
pub const BARRIER: Duration = Duration::from_secs(5);

/// The longest wait for a barrier.
pub const LAST_BARRIER: Duration = Duration::from_mins(1);

/// How long after a way out's lease was lost its return waits.
pub const HOLD_DOWN: Duration = Duration::from_secs(10);

/// The most leases a served network holds in the model.
pub const SERVED: usize = 4096;

/// The most elements a set holds in the model.
pub const ELEMENTS: usize = 4096;

/// Why a call is refused at T0, before anything of it is written.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// A lease that names its own address as its router.
    #[error("the lease of {network} names its own address {address} as its router")]
    OwnRouter {
        /// The network.
        network: InterfaceName,
        /// The address.
        address: IpAddr,
    },
    /// A lease of an address another link holds.
    #[error(
        "the lease of {network} gives the address {address}, which the link {link} holds: no \
         address is on two links"
    )]
    Taken {
        /// The network.
        network: InterfaceName,
        /// The address.
        address: IpAddr,
        /// The link that holds it.
        link: InterfaceName,
    },
    /// A served lease of no prefix of its network's.
    #[error("the served lease of {address} is of no prefix of {network}'s")]
    Outside {
        /// The address.
        address: Ipv4Addr,
        /// The network.
        network: InterfaceName,
    },
    /// A network holding the most served leases.
    #[error("{network} holds {SERVED} served leases, the most the model holds")]
    Served {
        /// The network.
        network: InterfaceName,
    },
    /// A set holding the most elements.
    #[error("the set {set} holds {ELEMENTS} elements, the most the model holds")]
    Elements {
        /// The set.
        set: String,
    },
}

/// The layers a transaction admits (research section 4.6): the facts
/// (layer F) and the enforcement (layer E).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Layers {
    /// The facts.
    pub facts: Facts,
    /// The enforcement.
    pub enforcement: Enforcement,
}

/// A fact's object, the key it is coalesced by.
type FactKey = (Kind, String);

/// A call that waits for its transaction: its connection, the objects of
/// the facts it told -- it is answered once none of them waits any more --,
/// and whether it asked for enforcement.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Waiter {
    caller: u64,
    facts: Vec<FactKey>,
    enforcement: bool,
}

/// What waits to be admitted, one value per object.
#[derive(Debug, Clone, Default)]
struct Pending {
    facts: BTreeMap<FactKey, Fact>,
    elements: BTreeMap<(String, Prefix), (ElementRequest, String)>,
    waiters: Vec<Waiter>,
    causes: BTreeSet<(CauseKind, String)>,
}

impl Pending {
    fn is_empty(&self) -> bool {
        self.facts.is_empty() && self.elements.is_empty()
    }
}

/// A barrier waited for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Barrier {
    generation: u64,
    deadline: Instant,
    wait: Duration,
    tightening: bool,
}

/// What one advance did: the generations it published, the calls it
/// answers, the pass it made, and what the journal is to hear.
#[derive(Debug, Default)]
pub struct Advanced {
    /// Each generation's changes, in order.
    pub deltas: Vec<Delta>,
    /// The calls answered: the connection, and the generation that carried
    /// what it asked.
    pub answered: Vec<(u64, u64)>,
    /// The pass made, where one was.
    pub pass: Option<Pass>,
    /// What the journal is to hear.
    pub said: Vec<String>,
}

/// An advance the kernel stopped: why, and what it had done before it was
/// stopped -- generations committed and calls answered, which are the
/// service's to keep, publish and answer all the same, or the firewall's
/// writer would wait for a tightening it is never told.
#[derive(Debug, thiserror::Error)]
#[error("an advance was stopped by the kernel")]
pub struct Stopped {
    /// Why.
    #[source]
    pub error: Error,
    /// What it had done.
    pub advanced: Box<Advanced>,
}

/// The transactions of one service.
#[derive(Debug)]
pub struct Transactions {
    plan: OrderedPlan,
    contained: bool,
    admitted: Layers,
    pending: Pending,
    barrier: Option<Barrier>,
    reconciler: Reconciler,
    /// When each way out's lease was last lost.
    lost: BTreeMap<InterfaceName, Instant>,
    /// Enforcement calls answered once the firewall's writer acknowledges
    /// the generation that carried them.
    unacknowledged: Vec<(u64, u64)>,
    /// What the kernel had at the last pass's last look.
    observed: Observed,
    /// A transaction past T1 whose pass and T7 are still to be made.
    open: Option<Open>,
    /// Whether the enforcement a restart took up is still to be held by
    /// the firewall's writer: what the service kept may be tighter than
    /// what the writer acknowledged before the restart.
    unheld: bool,
}

/// A transaction past T1: who waits for it, why it is made, the facts that
/// may bring something up -- admitted once its barrier is held -- and the
/// enforcement it loosens to at T7.
#[derive(Debug, Clone)]
struct Open {
    waiters: Vec<Waiter>,
    cause: Cause,
    facts: Vec<Fact>,
    enforcement: Enforcement,
}

/// The key of `fact`'s object.
fn key(fact: &Fact) -> FactKey {
    match fact {
        Fact::Lease { network, .. } | Fact::LeaseGone { network } => {
            (Kind::Lease, network.to_string())
        }
        Fact::ServedLease {
            network, address, ..
        }
        | Fact::ServedLeaseGone { network, address } => served_lease_key(network, *address),
        Fact::Neighbour {
            link,
            neighbour: Neighbour { key, .. },
        }
        | Fact::NeighbourGone { link, key } => {
            (Kind::Neighbour, crate::model::neighbour_key(link, key))
        }
    }
}

/// The key of the served lease of `network` at `address`.
fn served_lease_key(network: &InterfaceName, address: Ipv4Addr) -> FactKey {
    (
        Kind::ServedLease,
        crate::model::served_key(network.word(), address),
    )
}

/// `facts` with `fact` applied.
fn applied(facts: &mut Facts, fact: &Fact) {
    match fact {
        Fact::Lease { network, lease } => {
            facts.awaited.remove(network);
            facts.leases.insert(network.clone(), lease.clone());
        }
        Fact::LeaseGone { network } => {
            facts.awaited.remove(network);
            facts.leases.remove(network);
        }
        Fact::ServedLease {
            network,
            address,
            served,
        } => {
            facts
                .served
                .insert((network.clone(), *address), served.clone());
        }
        Fact::ServedLeaseGone { network, address } => {
            facts.served.remove(&(network.clone(), *address));
        }
        Fact::Neighbour { link, neighbour } => {
            facts
                .neighbours
                .insert((link.clone(), neighbour.key.clone()), neighbour.clone());
        }
        Fact::NeighbourGone { link, key } => {
            facts.neighbours.remove(&(link.clone(), key.clone()));
        }
    }
}

/// The cause a transaction of `causes` is said to be made for: the one
/// cause, or the first by kind -- a fact before a request -- where there
/// are several; a hold-down's end where there is none, as for a lease held
/// down whose call an earlier transaction answered.
fn cause_of(causes: &BTreeSet<(CauseKind, String)>) -> Cause {
    let Some((kind, from)) = causes.first() else {
        return Cause::of(CauseKind::HoldDown);
    };
    if from.is_empty() {
        Cause::of(*kind)
    } else {
        Cause::from(*kind, from)
    }
}

impl Transactions {
    /// Transactions of `plan`, its links in the order they are made in,
    /// from `admitted` -- what a model kept across a restart held, or
    /// nothing --; `contained`, whether the machine runs in a container.
    #[must_use]
    pub fn new(plan: OrderedPlan, contained: bool, admitted: Layers) -> Self {
        let mut admitted = admitted;
        admitted.facts.contained = contained;
        Self {
            plan,
            contained,
            pending: Pending::default(),
            barrier: None,
            reconciler: Reconciler::new(),
            lost: BTreeMap::new(),
            unacknowledged: Vec::new(),
            observed: Observed::default(),
            open: None,
            unheld: !admitted.enforcement.elements.is_empty(),
            admitted,
        }
    }

    /// The layers admitted.
    #[must_use]
    pub fn admitted(&self) -> &Layers {
        &self.admitted
    }

    /// The plan.
    #[must_use]
    pub fn plan(&self) -> &Plan {
        &self.plan
    }

    /// Whether anything waits: a call, a barrier, a hold-down, a call
    /// answered once the firewall's writer acknowledges it.
    #[must_use]
    pub fn busy(&self) -> bool {
        !self.pending.is_empty()
            || self.barrier.is_some()
            || self.open.is_some()
            || !self.unacknowledged.is_empty()
    }

    /// When the next advance is due by time alone: a barrier's deadline, a
    /// hold-down's end, an element's or a served lease's expiry -- the
    /// last two in seconds since 1970, at `wall` now.
    #[must_use]
    pub fn due(&self, now: Instant, wall: u64) -> Option<Instant> {
        let barrier = self.barrier.map(|barrier| barrier.deadline);
        // Behind a tightening barrier nothing but a withdrawal is made: a
        // hold-down's end or an element's expiry is due once it is held.
        let blocked = self.barrier.is_some_and(|barrier| barrier.tightening);
        let held = self
            .pending
            .facts
            .values()
            .filter_map(|fact| self.held_until(fact))
            .filter(|until| !blocked && *until > now)
            .min();
        let elements = self
            .admitted
            .enforcement
            .elements
            .iter()
            .filter(|(key, _)| !blocked && !self.pending.elements.contains_key(*key))
            .filter_map(|(_, enforced)| enforced.expires);
        // A served lease whose renewal waits expires into nothing: its
        // renewal is what comes.
        let served = self
            .admitted
            .facts
            .served
            .iter()
            .filter(|((network, address), _)| !self.renewing(&served_lease_key(network, *address)))
            .map(|(_, served)| served.expires);
        let expiring = served
            .chain(elements)
            .min()
            .map(|expires| now + Duration::from_secs(expires.saturating_sub(wall)));
        [barrier, held, expiring].into_iter().flatten().min()
    }

    /// Whether a newer value of the fact `key` waits, pending or in the open
    /// transaction.
    fn renewing(&self, key: &FactKey) -> bool {
        self.pending.facts.contains_key(key)
            || self
                .open
                .as_ref()
                .is_some_and(|open| open.facts.iter().any(|up| self::key(up) == *key))
    }

    /// Until when `fact` is held down: a way out's lease that comes back
    /// within [`HOLD_DOWN`] of its loss.
    fn held_until(&self, fact: &Fact) -> Option<Instant> {
        let Fact::Lease { network, .. } = fact else {
            return None;
        };
        self.lost.get(network).map(|lost| *lost + HOLD_DOWN)
    }

    /// The addresses intended on every link but `network`'s own lease, as
    /// the layers admitted and pending give them: what a lease's address
    /// may not be.
    fn taken(&self, network: &InterfaceName) -> Vec<(InterfaceName, Prefix)> {
        let mut facts = self.admitted.facts.clone();
        for fact in self.pending.facts.values() {
            applied(&mut facts, fact);
        }
        facts.leases.remove(network);
        intended(&self.plan, &facts)
            .addresses
            .into_iter()
            .map(|address| (address.link, address.local))
            .collect()
    }

    /// Why `fact` cannot be admitted, where it cannot (T0).
    /// `held` is every served lease admitted or waiting, this call's
    /// before `fact` among them.
    fn refusal_of_fact(
        &self,
        fact: &Fact,
        held: &mut BTreeSet<(InterfaceName, Ipv4Addr)>,
    ) -> Option<Refusal> {
        match fact {
            Fact::Lease { network, lease } => {
                let link = self
                    .plan
                    .networks
                    .iter()
                    .find(|planned| planned.name == *network)
                    .map(|planned| planned.link.clone())?;
                if lease.router == Some(lease.local.address()) {
                    return Some(Refusal::OwnRouter {
                        network: network.clone(),
                        address: lease.local.address(),
                    });
                }
                self.taken(network)
                    .into_iter()
                    .find(|(other, address)| {
                        *other != link && address.address() == lease.local.address()
                    })
                    .map(|(other, _)| Refusal::Taken {
                        network: network.clone(),
                        address: lease.local.address(),
                        link: other,
                    })
            }
            Fact::ServedLease {
                network, address, ..
            } => {
                let link = self
                    .plan
                    .networks
                    .iter()
                    .find(|planned| planned.name == *network)
                    .map(|planned| planned.link.clone())?;
                let within = self.plan.addresses.iter().any(|planned| {
                    planned.link == link && planned.local.contains(IpAddr::V4(*address))
                });
                if !within {
                    return Some(Refusal::Outside {
                        address: *address,
                        network: network.clone(),
                    });
                }
                let lease = (network.clone(), *address);
                if held.contains(&lease) {
                    return None;
                }
                if held.iter().filter(|(of, _)| of == network).count() >= SERVED {
                    return Some(Refusal::Served {
                        network: network.clone(),
                    });
                }
                held.insert(lease);
                None
            }
            Fact::LeaseGone { .. }
            | Fact::ServedLeaseGone { .. }
            | Fact::Neighbour { .. }
            | Fact::NeighbourGone { .. } => None,
        }
    }

    /// Why `element` cannot be admitted, where it cannot (T0). `held` is
    /// every element admitted or waiting, this call's before `element`
    /// among them.
    fn refusal_of_element(
        element: &ElementRequest,
        held: &mut BTreeSet<(String, Prefix)>,
    ) -> Option<Refusal> {
        let key = (element.set.clone(), element.element);
        if element.remove || held.contains(&key) {
            return None;
        }
        if held.iter().filter(|(set, _)| *set == element.set).count() >= ELEMENTS {
            return Some(Refusal::Elements {
                set: element.set.clone(),
            });
        }
        held.insert(key);
        None
    }

    /// T0: `asked` held to the layers it changes and admitted to wait for
    /// its transaction -- coalesced, one value per object -- or refused
    /// whole, with why.
    ///
    /// # Errors
    ///
    /// Why it is refused; nothing of it waits.
    pub fn admit(&mut self, asked: Asked) -> Result<(), Refusal> {
        let cause = (CauseKind::Fact, asked.who.clone());
        let waiter = Waiter {
            caller: asked.caller,
            facts: match &asked.asking {
                Asking::Facts(facts) => facts.iter().map(key).collect(),
                Asking::Elements(_) => Vec::new(),
            },
            enforcement: matches!(asked.asking, Asking::Elements(_)),
        };
        match asked.asking {
            Asking::Facts(facts) => {
                let mut held: BTreeSet<(InterfaceName, Ipv4Addr)> =
                    self.admitted.facts.served.keys().cloned().collect();
                held.extend(self.pending.facts.values().filter_map(|fact| match fact {
                    Fact::ServedLease {
                        network, address, ..
                    } => Some((network.clone(), *address)),
                    _ => None,
                }));
                if let Some(why) = facts
                    .iter()
                    .find_map(|fact| self.refusal_of_fact(fact, &mut held))
                {
                    return Err(why);
                }
                for fact in facts {
                    self.pending.facts.insert(key(&fact), fact);
                }
                self.pending.causes.insert(cause);
            }
            Asking::Elements(elements) => {
                let mut held: BTreeSet<(String, Prefix)> = self
                    .admitted
                    .enforcement
                    .elements
                    .keys()
                    .chain(self.pending.elements.keys())
                    .cloned()
                    .collect();
                if let Some(why) = elements
                    .iter()
                    .find_map(|element| Self::refusal_of_element(element, &mut held))
                {
                    return Err(why);
                }
                for element in elements {
                    self.pending.elements.insert(
                        (element.set.clone(), element.element),
                        (element, asked.who.clone()),
                    );
                }
                self.pending
                    .causes
                    .insert((CauseKind::Request, asked.who.clone()));
            }
        }
        if !asked.oneway {
            self.pending.waiters.push(waiter);
        }
        Ok(())
    }

    /// What is expired at `wall`, seconds since 1970, made to wait for its
    /// removal: an element, a served lease -- each only where nothing newer
    /// waits for its key, pending or in the open transaction, so that a
    /// refresh or a renewal that came at or after its expiry is what the
    /// key comes to, never the removal. (An element's refresh an open
    /// transaction carries is admitted already, by its tightening.)
    fn expire(&mut self, wall: u64) {
        let mut expired = false;
        for ((set, element), enforced) in &self.admitted.enforcement.elements {
            if enforced.expires.is_some_and(|expires| expires <= wall)
                && let Entry::Vacant(waiting) = self.pending.elements.entry((set.clone(), *element))
            {
                waiting.insert((
                    ElementRequest {
                        set: set.clone(),
                        element: *element,
                        timeout: None,
                        cause: "expired".to_owned(),
                        remove: true,
                    },
                    enforced.requester.clone(),
                ));
                expired = true;
            }
        }
        for ((network, address), served) in &self.admitted.facts.served {
            let fact = Fact::ServedLeaseGone {
                network: network.clone(),
                address: *address,
            };
            if served.expires <= wall
                && !self.renewing(&key(&fact))
                && let Entry::Vacant(waiting) = self.pending.facts.entry(key(&fact))
            {
                waiting.insert(fact);
                expired = true;
            }
        }
        if expired {
            self.pending
                .causes
                .insert((CauseKind::Expiry, String::new()));
        }
    }

    /// The pending facts whose time has come at `now`, taken out of what
    /// waits: all but a way out's lease held down.
    fn ready_facts(&mut self, now: Instant) -> Vec<Fact> {
        // A loss whose hold-down has passed holds nothing down any more.
        self.lost.retain(|_, lost| now < *lost + HOLD_DOWN);
        let held: BTreeSet<FactKey> = self
            .pending
            .facts
            .iter()
            .filter(|(_, fact)| self.held_until(fact).is_some_and(|until| now < until))
            .map(|(key, _)| key.clone())
            .collect();
        let (waiting, ready): (BTreeMap<_, _>, BTreeMap<_, _>) =
            std::mem::take(&mut self.pending.facts)
                .into_iter()
                .partition(|(key, _)| held.contains(key));
        self.pending.facts = waiting;
        ready.into_values().collect()
    }

    /// The enforcement `elements` make of `enforcement`, with `wall` now.
    fn enforced(
        enforcement: &Enforcement,
        elements: &BTreeMap<(String, Prefix), (ElementRequest, String)>,
        wall: u64,
    ) -> Enforcement {
        let mut enforcement = enforcement.clone();
        for (key, (element, requester)) in elements {
            if element.remove {
                enforcement.elements.remove(key);
            } else {
                enforcement.elements.insert(
                    key.clone(),
                    Enforced {
                        expires: element
                            .timeout
                            .map(|timeout| wall.saturating_add(u64::from(timeout))),
                        cause: element.cause.clone(),
                        requester: requester.clone(),
                    },
                );
            }
        }
        enforcement
    }

    /// The model's objects of `facts` and `enforcement`, committed.
    fn commit(
        &self,
        model: &mut Model,
        facts: &Facts,
        enforcement: &Enforcement,
        cause: &Cause,
        wall: u64,
        outcome: &str,
    ) -> Option<Delta> {
        let intended = intended(&self.plan, facts);
        model.commit(
            &objects(
                &self.plan,
                (&intended, &self.observed, &self.reconciler),
                facts,
                enforcement,
            ),
            cause,
            wall,
            outcome,
        )
    }

    /// One step of the transactions: a barrier resolved or waited for
    /// again; what expired and what is ready admitted, tightened first; a
    /// pass made where `look` names why one is asked for or a transaction
    /// needs it; and what came of it committed to `model`. `acknowledged`
    /// is the latest generation the firewall's writer holds; `now` and
    /// `wall` the time.
    ///
    /// # Errors
    ///
    /// Where the kernel could not be read: what was admitted stays
    /// admitted, and the next advance makes the pass again.
    pub fn advance(
        &mut self,
        kernel: &mut dyn Kernel,
        model: &mut Model,
        acknowledged: Option<u64>,
        (now, wall): (Instant, u64),
        look: Option<CauseKind>,
    ) -> Result<Advanced, Stopped> {
        let mut advanced = Advanced::default();
        if std::mem::take(&mut self.unheld) {
            // Nothing new goes up before the writer holds what was taken
            // up: the first barrier is of the generation taken up.
            self.barrier = Some(Barrier {
                generation: model.generation,
                deadline: now + BARRIER,
                wait: BARRIER,
                tightening: true,
            });
        }
        self.resolve(acknowledged, now, &mut advanced);
        self.expire(wall);
        let withdrew = self.withdraw(now);
        let tightening =
            |barrier: Option<Barrier>| barrier.is_some_and(|barrier| barrier.tightening);
        if !tightening(self.barrier) && self.open.is_none() {
            self.begin(model, (now, wall), withdrew, &mut advanced);
        }
        if tightening(self.barrier) {
            // Held to what is admitted, which lies within the old state; a
            // withdrawal is made at once all the same.
            let look = look.or(withdrew.then_some(CauseKind::Fact));
            return self.maintain(kernel, model, wall, look, advanced);
        }
        if let Some(open) = self.open.take() {
            return self.finish(kernel, model, (acknowledged, now, wall), open, advanced);
        }
        self.maintain(kernel, model, wall, look, advanced)
    }

    /// The losses that wait, admitted at once, barrier or not -- failover
    /// is never delayed --, and what an open transaction would bring up of
    /// the same objects dropped: the latest value wins. Whether any was.
    fn withdraw(&mut self, now: Instant) -> bool {
        let (gone, rest): (BTreeMap<_, _>, BTreeMap<_, _>) =
            std::mem::take(&mut self.pending.facts)
                .into_iter()
                .partition(|(_, fact)| {
                    matches!(fact, Fact::LeaseGone { .. } | Fact::ServedLeaseGone { .. })
                });
        self.pending.facts = rest;
        for (key, fact) in &gone {
            self.note_loss(fact, now);
            applied(&mut self.admitted.facts, fact);
            if let Some(open) = &mut self.open {
                open.facts.retain(|up| self::key(up) != *key);
            }
        }
        !gone.is_empty()
    }

    /// A pass towards the layers admitted where `look` asks for one, and
    /// what it found committed.
    fn maintain(
        &mut self,
        kernel: &mut dyn Kernel,
        model: &mut Model,
        wall: u64,
        look: Option<CauseKind>,
        mut advanced: Advanced,
    ) -> Result<Advanced, Stopped> {
        if let Some(why) = look {
            let pass = match self.pass(kernel) {
                Ok(pass) => pass,
                Err(error) => {
                    return Err(Stopped {
                        error,
                        advanced: Box::new(advanced),
                    });
                }
            };
            advanced.deltas.extend(self.commit(
                model,
                &self.admitted.facts,
                &self.admitted.enforcement,
                &Cause::of(why),
                wall,
                &outcome(&pass),
            ));
            advanced.pass = Some(pass);
        }
        Ok(advanced)
    }

    /// T0 done, T1: a transaction of what is ready begun -- the enforcement
    /// it adds or changes published over the old and waited for, and the
    /// rest left open: its facts for once the barrier is held, its pass and
    /// T7. `withdrew` says whether losses were admitted just before: their
    /// pass is made by the transaction.
    fn begin(
        &mut self,
        model: &mut Model,
        (now, wall): (Instant, u64),
        withdrew: bool,
        advanced: &mut Advanced,
    ) {
        let ready = self.ready_facts(now);
        if ready.is_empty() && self.pending.elements.is_empty() && !withdrew {
            return;
        }
        let cause = cause_of(&self.pending.causes);
        let enforcement = Self::enforced(
            &self.admitted.enforcement,
            &std::mem::take(&mut self.pending.elements),
            wall,
        );
        let mut tightened = self.admitted.enforcement.clone();
        for (key, enforced) in &enforcement.elements {
            if self.admitted.enforcement.elements.get(key) != Some(enforced) {
                tightened.elements.insert(key.clone(), enforced.clone());
            }
        }
        // A call one of whose facts is held down waits for it.
        let (held, mut waiters): (Vec<Waiter>, Vec<Waiter>) =
            std::mem::take(&mut self.pending.waiters)
                .into_iter()
                .partition(|waiter| {
                    waiter
                        .facts
                        .iter()
                        .any(|fact| self.pending.facts.contains_key(fact))
                });
        self.pending.waiters = held;
        self.pending.causes.clear();
        // Only what changes the enforcement is waited for: the firewall's
        // writer is told the enforcement alone, and acknowledges that.
        let delta = (tightened != self.admitted.enforcement)
            .then(|| {
                self.commit(
                    model,
                    &self.admitted.facts,
                    &tightened,
                    &cause,
                    wall,
                    "enforcement tightened, waiting for the firewall's writer",
                )
            })
            .flatten();
        if let Some(delta) = delta {
            self.barrier = Some(Barrier {
                generation: delta.generation,
                deadline: now + BARRIER,
                wait: BARRIER,
                tightening: true,
            });
            // An enforcement call is answered once the firewall's writer
            // holds what it added.
            let (asking, rest): (Vec<Waiter>, Vec<Waiter>) =
                waiters.into_iter().partition(|waiter| waiter.enforcement);
            self.unacknowledged.extend(
                asking
                    .into_iter()
                    .map(|waiter| (waiter.caller, delta.generation)),
            );
            waiters = rest;
            advanced.deltas.push(delta);
        }
        self.admitted.enforcement = tightened;
        // What may bring something up waits for the barrier, and the
        // enforcement's loosening for T7; the losses are admitted already.
        self.open = Some(Open {
            waiters,
            cause,
            facts: ready,
            enforcement,
        });
    }

    /// T2 to T7: the pass of an open transaction made, the enforcement
    /// loosened, everything published, and its calls answered -- those
    /// that took enforcement away once the firewall's writer holds it.
    fn finish(
        &mut self,
        kernel: &mut dyn Kernel,
        model: &mut Model,
        (acknowledged, now, wall): (Option<u64>, Instant, u64),
        open: Open,
        mut advanced: Advanced,
    ) -> Result<Advanced, Stopped> {
        // Admitting a fact twice is admitting it once: a pass the kernel
        // could not be read for leaves the transaction open as it was.
        for fact in &open.facts {
            applied(&mut self.admitted.facts, fact);
        }
        let pass = match self.pass(kernel) {
            Ok(pass) => pass,
            Err(error) => {
                self.open = Some(open);
                return Err(Stopped {
                    error,
                    advanced: Box::new(advanced),
                });
            }
        };
        // An element refreshed after the transaction began is not taken
        // away by it: the refresh, not the removal, is its latest value.
        let mut enforcement = open.enforcement;
        for (key, (request, _)) in &self.pending.elements {
            if !request.remove
                && !enforcement.elements.contains_key(key)
                && let Some(held) = self.admitted.enforcement.elements.get(key)
            {
                enforcement.elements.insert(key.clone(), held.clone());
            }
        }
        let removing = self
            .admitted
            .enforcement
            .elements
            .keys()
            .any(|key| !enforcement.elements.contains_key(key));
        self.admitted.enforcement = enforcement;
        let delta = self.commit(
            model,
            &self.admitted.facts,
            &self.admitted.enforcement,
            &open.cause,
            wall,
            &outcome(&pass),
        );
        let generation = delta
            .as_ref()
            .map_or(model.generation, |delta| delta.generation);
        if removing {
            self.barrier = Some(Barrier {
                generation,
                deadline: now + BARRIER,
                wait: BARRIER,
                tightening: false,
            });
        }
        for waiter in open.waiters {
            if waiter.enforcement && removing {
                self.unacknowledged.push((waiter.caller, generation));
            } else {
                advanced.answered.push((waiter.caller, generation));
            }
        }
        advanced.deltas.extend(delta);
        advanced.pass = Some(pass);
        self.resolve(acknowledged, now, &mut advanced);
        Ok(advanced)
    }

    /// A way out's lease lost by `fact` noted at `now`, for its return's
    /// hold-down.
    fn note_loss(&mut self, fact: &Fact, now: Instant) {
        let Fact::LeaseGone { network } = fact else {
            return;
        };
        let way_out = self.plan.networks.iter().any(|planned| {
            planned.name == *network
                && planned.addressing == Addressing::Learnt
                && planned.way_out.is_some()
        });
        if way_out && self.admitted.facts.leases.contains_key(network) {
            self.lost.insert(network.clone(), now);
        }
    }

    /// A barrier acknowledged, or its deadline passed and the wait made
    /// again, longer; the enforcement calls whose generation the firewall's
    /// writer holds, answered.
    fn resolve(&mut self, acknowledged: Option<u64>, now: Instant, advanced: &mut Advanced) {
        if let Some(barrier) = &mut self.barrier {
            if acknowledged >= Some(barrier.generation) {
                self.barrier = None;
            } else if now >= barrier.deadline {
                advanced.said.push(format!(
                    "the firewall's writer has not acknowledged generation {} within {:?}: {}",
                    barrier.generation,
                    barrier.wait,
                    if barrier.tightening {
                        "nothing is loosened and nothing new goes up until it does"
                    } else {
                        "the firewall stays tighter than intended until it does"
                    }
                ));
                if barrier.tightening {
                    barrier.wait = (barrier.wait * 2).min(LAST_BARRIER);
                    barrier.deadline = now + barrier.wait;
                } else {
                    self.barrier = None;
                }
            }
        }
        let (held, waiting): (Vec<_>, Vec<_>) = std::mem::take(&mut self.unacknowledged)
            .into_iter()
            .partition(|(_, generation)| acknowledged >= Some(*generation));
        self.unacknowledged = waiting;
        advanced.answered.extend(held);
    }

    /// A pass towards the intended state of the facts admitted.
    fn pass(&mut self, kernel: &mut dyn Kernel) -> Result<Pass, Error> {
        let intended = intended(&self.plan, &self.admitted.facts);
        let pass = self.reconciler.pass(kernel, &intended)?;
        self.observed = pass.observed.clone();
        Ok(pass)
    }

    /// What the links' engines told (`crate::hosting`), made to wait for
    /// its transaction as an agent's facts do -- coalesced, one value per
    /// object --, each cause the engine of the fact's link. Nothing of it
    /// is refused at T0: the reconciler's own reader of the engines held
    /// each fact to its bounds, and a neighbour is of the link its engine
    /// was served for.
    pub fn told(&mut self, facts: Vec<Fact>) {
        for fact in facts {
            self.pending
                .causes
                .insert((CauseKind::Fact, format!("the engine of {}", fact.subject())));
            self.pending.facts.insert(key(&fact), fact);
        }
    }

    /// What the kernel had at the last pass's last look.
    #[must_use]
    pub fn observed(&self) -> &Observed {
        &self.observed
    }

    /// The links the kernel announced administratively down, told to the
    /// reconciler ([`Reconciler::heard`]).
    pub fn heard(&mut self, downs: BTreeSet<u32>) {
        self.reconciler.heard(downs);
    }

    /// Whether the reconciler has adopted what the kernel has.
    #[must_use]
    pub fn adopted(&self) -> bool {
        self.reconciler.adopted()
    }

    /// Whether the machine runs in a container.
    #[must_use]
    pub fn contained(&self) -> bool {
        self.contained
    }
}

/// What came of `pass`, in words.
fn outcome(pass: &Pass) -> String {
    format!(
        "{} writes taken, {} refused, {} conflicts, {} waiting{}",
        pass.applied.len(),
        pass.failed.len(),
        pass.conflicts.len(),
        pass.waiting.len(),
        if pass.converged { ", converged" } else { "" }
    )
}
