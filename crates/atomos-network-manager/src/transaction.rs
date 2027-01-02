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
//!
//! **A person's profiles and their checkpoints** (layer U, research
//! sections 4.8 and 4.10). A change of the profiles, or of what they are
//! joined on, is held to the plan at T0 ([`crate::profile::layer`]) and
//! made with the facts, after any tightening's barrier. It may be taken
//! under a checkpoint, one at a time, as NetworkManager's
//! `CheckpointCreate` refuses a second over the same devices: what changes
//! while it is open is held in memory alone, never written to the
//! profiles' directory, until it is confirmed; unconfirmed within its time,
//! or asked to, it is rolled back -- the layer to what it held when the
//! checkpoint was taken, which is what the directory still keeps, and the
//! kernel driven there by a pass that compares with what it reads back. A
//! restart rolls it back too ([`crate::profile::layer::Layer::take_up`]).
//! What a profile learnt by being joined is a fact, and no rollback takes
//! it back ([`Transactions::learn`]).

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use atomos_ip_address::Prefix;
use atomos_netlink::route::{KernelKind, Observed};
use atomos_network_plan::{Addressing, InterfaceName, OrderedPlan, Plan};

use crate::control::{ElementRequest, Fact};
use crate::hosting::reply::Neighbour;
use crate::intended::{Card, Facts, intended};
use crate::kernel::{Devices, Kernel};
use crate::model::{Cause, CauseKind, Causes, Delta, Enforced, Enforcement, Kind, Model, objects};
use crate::netlink::Error;
use crate::profile::layer::{
    self, Change, Key, Layer, RetainedCheckpoint, Stored, retained_joins, stored,
};
use crate::reconciler::{Pass, Reconciler};
use crate::server::{Asked, Asking};
use crate::wifi::station;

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

/// The shortest time a checkpoint waits to be confirmed.
pub const FIRST_ROLLBACK: Duration = Duration::from_secs(1);

/// The longest: NetworkManager's own rollback times run to minutes, a
/// person's confirmation to fewer.
pub const LAST_ROLLBACK: Duration = Duration::from_hours(1);

/// The longest a checkpoint anyone but root takes lasts, whatever it asks:
/// while it is open nobody else changes the profiles, so that no person
/// holds the network from the others for long.
pub const LONGEST_HOLD: Duration = Duration::from_mins(10);

/// The uid of root, who confirms or rolls back any checkpoint.
const ROOT: u32 = 0;

atomos_error::error! {
    /// Why a call is refused at T0, before anything of it is written.
    #[derive(Debug, Clone, PartialEq, Eq)]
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
        /// A change of a person's profiles the layer refuses.
        #[error(transparent)]
        Profiles(#[from] layer::Refusal),
        /// A change of the profiles, or a checkpoint, asked by anyone but who
        /// took the open checkpoint, or a second checkpoint asked by them.
        #[error(
            "the checkpoint {0} is open: until it is confirmed or rolled back, the profiles are \
             changed under it alone, by who took it"
        )]
        Checkpointed(u64),
        /// A checkpoint's time out of its bounds.
        #[error(
            "a checkpoint waits {FIRST_ROLLBACK:?} to {LAST_ROLLBACK:?} to be confirmed, not \
             {0:?}"
        )]
        Rollback(Duration),
        /// No open checkpoint of the number.
        #[error("no checkpoint {0} is open")]
        NoCheckpoint(u64),
        /// A checkpoint confirmed or rolled back by anyone but who took it or
        /// root: its number is no secret, and gives no right.
        #[error("the checkpoint {0} is confirmed or rolled back by who took it, or by root")]
        NotTaken(u64),
    }
}

/// The layers a transaction admits (research section 4.6): the persons'
/// profiles (layer U), the facts (layer F) and the enforcement (layer E).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Layers {
    /// The persons' profiles.
    pub profiles: Layer,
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

/// A fact that waits, and the cause it is admitted for: who told it, or
/// the expiry that made it -- as the model names it, and as the journal
/// says what started the pass.
#[derive(Debug, Clone)]
struct Told {
    fact: Fact,
    cause: Cause,
    started: (Started, By),
}

/// What waits to be admitted, one value per object: each fact with its
/// cause, so that the transaction that admits it names it, however long it
/// was held down; the causes of the rest.
#[derive(Debug, Clone, Default)]
struct Pending {
    facts: BTreeMap<FactKey, Told>,
    elements: BTreeMap<(String, Prefix), (ElementRequest, String)>,
    /// The changes of the profiles, in the order they were asked.
    changes: Vec<Change>,
    /// Whether a checkpoint was taken, confirmed or rolled back: a
    /// transaction answers its call, starts a checkpoint's time, and a
    /// rollback's pass drives the kernel back.
    checkpointed: bool,
    waiters: Vec<Waiter>,
    causes: BTreeSet<Caused>,
}

impl Pending {
    fn is_empty(&self) -> bool {
        self.facts.is_empty()
            && self.elements.is_empty()
            && self.changes.is_empty()
            && !self.checkpointed
    }

    /// `fact` made to wait for its transaction, in place of what waited
    /// for its object: the latest value wins, with its cause.
    fn tell(&mut self, fact: Fact, cause: Cause, started: (Started, By)) {
        let told = Told {
            fact,
            cause,
            started,
        };
        self.facts.insert(key(&told.fact), told);
    }
}

/// The open checkpoint: its number, the uid that took it, its time, from
/// when the transaction that carries it begins, and the layer it rolls back
/// to.
#[derive(Debug, Clone)]
struct Checkpoint {
    number: u64,
    taker: u32,
    rollback: Duration,
    expires: Option<u64>,
    before: Layer,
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
    /// What the journal is to hear, as a warning.
    pub said: Vec<String>,
    /// What the journal is to hear, as a notice: what persons' profiles
    /// came to.
    pub told: Vec<String>,
    /// The writes of the profiles' directory the advance asks for, in
    /// order.
    pub stored: Vec<Stored>,
    /// Whether what a restart keeps of the profiles changed: the links
    /// joined, the open checkpoint.
    pub retained: bool,
    /// What started the pass made, and who, where one was asked for.
    pub cause: Option<(Started, By)>,
}

atomos_error::error! {
    /// An advance the kernel stopped: why, and what it had done before it was
    /// stopped -- generations committed and calls answered, which are the
    /// service's to keep, publish and answer all the same, or the firewall's
    /// writer would wait for a tightening it is never told.
    #[error("an advance was stopped by the kernel")]
    #[derive(Debug)]
    pub struct Stopped {
        /// Why.
        #[source]
        pub error: Error,
        /// What it had done.
        pub advanced: Box<Advanced>,
    }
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
    /// What the kernel had of the machine's devices then.
    devices: Devices,
    /// A transaction past T1 whose pass and T7 are still to be made.
    open: Option<Open>,
    /// Whether the enforcement a restart took up is still to be held by
    /// the firewall's writer: what the service kept may be tighter than
    /// what the writer acknowledged before the restart.
    unheld: bool,
    /// The open checkpoint.
    checkpoint: Option<Checkpoint>,
    /// How many checkpoints were taken.
    checkpoints: u64,
    /// The writes of the profiles' directory still to be handed on.
    stored: Vec<Stored>,
    /// What the journal is still to hear, as a notice.
    told: Vec<String>,
    /// What a restart keeps of the profiles, as last handed on.
    retained: layer::Retained,
}

/// What started a pass, as the journal says it (research section 4.12,
/// amended 2026-12-30): one word of a closed set, in the order a
/// transaction of several is said to be made for -- a verdict before a
/// request, as the model's kinds go.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Started {
    /// The service started.
    Start,
    /// A change from outside: the kernel announced one.
    Outside,
    /// A pass that did not converge, made again.
    Retry,
    /// An engine's verdict, or an agent's: a fact told.
    Verdict,
    /// A request on the model's socket: an element of the enforcement.
    Request,
    /// A person's profile: a change of layer U, a checkpoint confirmed or
    /// rolled back.
    Profile,
    /// A time ran out: an element, a checkpoint, a hold-down.
    Expiry,
}

impl Started {
    /// The word, the value of a journal entry's `ATOMOS_CAUSE`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Outside => "outside",
            Self::Retry => "retry",
            Self::Verdict => "verdict",
            Self::Request => "request",
            Self::Profile => "profile",
            Self::Expiry => "expiry",
        }
    }

    /// What a pass the loop asked for by `look` was started by.
    #[must_use]
    pub const fn looked(look: CauseKind) -> Self {
        match look {
            CauseKind::Start => Self::Start,
            CauseKind::Kernel => Self::Outside,
            CauseKind::Retry => Self::Retry,
            CauseKind::Fact => Self::Verdict,
            CauseKind::Request => Self::Request,
            CauseKind::Expiry | CauseKind::HoldDown => Self::Expiry,
        }
    }

    /// The model's kind of cause it is.
    #[must_use]
    pub const fn kind(self) -> CauseKind {
        match self {
            Self::Start => CauseKind::Start,
            Self::Outside => CauseKind::Kernel,
            Self::Retry => CauseKind::Retry,
            Self::Verdict => CauseKind::Fact,
            Self::Request | Self::Profile => CauseKind::Request,
            Self::Expiry => CauseKind::Expiry,
        }
    }
}

/// Who started a pass, where it is known: each said in a field of its own
/// beside `ATOMOS_CAUSE`, never a sentence.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum By {
    /// Nobody: the start, the kernel, a time.
    Nobody,
    /// The uid of the caller that asked, for a request or a profile.
    Uid(u32),
    /// The engine whose verdict it was, by the name of the link it
    /// serves.
    Engine(InterfaceName),
}

/// A cause of a transaction: what started it and who, and who as the
/// model says it ([`Cause::from`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Caused {
    started: Started,
    by: By,
    from: String,
}

/// A transaction past T1: who waits for it, why it is made, the facts that
/// may bring something up -- admitted once its barrier is held -- and the
/// enforcement it loosens to at T7.
#[derive(Debug, Clone)]
struct Open {
    waiters: Vec<Waiter>,
    causes: Causes,
    started: (Started, By),
    facts: Vec<Fact>,
    changes: Vec<Change>,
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

/// The causes `causes` -- each kind and who made it, none for a cause no
/// account made -- are, as the model names them.
fn causes_of(causes: &BTreeSet<Caused>) -> impl Iterator<Item = Cause> + '_ {
    causes.iter().map(|caused| {
        let kind = caused.started.kind();
        if caused.from.is_empty() {
            Cause::of(kind)
        } else {
            Cause::from(kind, &caused.from)
        }
    })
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
            devices: Devices::default(),
            open: None,
            unheld: !admitted.enforcement.elements.is_empty(),
            checkpoint: None,
            checkpoints: 0,
            stored: Vec::new(),
            told: Vec::new(),
            retained: layer::Retained {
                joined: retained_joins(admitted.profiles.joined()),
                ..layer::Retained::default()
            },
            admitted,
        }
    }

    /// The checkpoints numbered on from `taken`, as many as a restart
    /// kept were taken before it: a number is never given twice in one
    /// lineage.
    pub fn number_checkpoints_from(&mut self, taken: u64) {
        self.checkpoints = taken;
        self.retained.checkpoints = taken;
    }

    /// What a restart keeps of the profiles now.
    #[must_use]
    pub fn retained(&self) -> layer::Retained {
        layer::Retained {
            joined: retained_joins(self.admitted.profiles.joined()),
            checkpoint: self
                .checkpoint
                .as_ref()
                .map(|checkpoint| RetainedCheckpoint {
                    number: checkpoint.number,
                    joined: retained_joins(checkpoint.before.joined()),
                }),
            checkpoints: self.checkpoints,
        }
    }

    /// The number of the open checkpoint, and when it expires where its
    /// transaction has begun, in seconds since 1970.
    #[must_use]
    pub fn checkpoint(&self) -> Option<(u64, Option<u64>)> {
        self.checkpoint
            .as_ref()
            .map(|checkpoint| (checkpoint.number, checkpoint.expires))
    }

    /// What `key`'s profile learnt by being joined, as its station tells it
    /// (`station`), taken in at once: a fact, which no checkpoint's rollback
    /// takes back, and which the profiles' directory keeps -- the profile
    /// as the directory holds it, where it holds one, with what it learnt.
    /// Whether anything was learnt.
    pub fn learn(&mut self, key: &Key, station: &station::Profile) -> bool {
        let Some(learnt) = self.admitted.profiles.learn(key, station).cloned() else {
            return false;
        };
        // Only a wireless profile learns, and none is made for a card: what
        // learnt is kept in the directory.
        match &mut self.checkpoint {
            // What the directory holds is the layer the checkpoint rolls
            // back to; a profile kept under the checkpoint is not there yet.
            Some(checkpoint) => {
                if let Some(held) = checkpoint.before.learn(key, station) {
                    self.stored.push(Stored::Keep(held.clone()));
                }
            }
            None => self.stored.push(Stored::Keep(learnt)),
        }
        true
    }

    /// The layer of the profiles admitted and waiting, `pending`'s changes
    /// of the open transaction's and those still pending made.
    fn profiles_ahead(&self) -> Layer {
        let mut ahead = self.admitted.profiles.clone();
        let open = self.open.iter().flat_map(|open| &open.changes);
        for change in open.chain(&self.pending.changes) {
            ahead.apply(change.clone());
        }
        ahead
    }

    /// T0 of `changes` to the profiles that `uid` asks, under a checkpoint
    /// of `rollback` where it names one -- with every change asked before
    /// and not yet made --: refused whole with why, or admitted to wait for
    /// its transaction; the number of the checkpoint taken, or of the one
    /// open they are made under. While a checkpoint is open, only who took
    /// it changes the profiles, under it, and takes no second; a checkpoint
    /// of anyone but root lasts [`LONGEST_HOLD`] at most.
    fn admit_changes(
        &mut self,
        changes: &[Change],
        rollback: Option<Duration>,
        uid: u32,
    ) -> Result<Option<u64>, Refusal> {
        if let Some(open) = &self.checkpoint
            && (open.taker != uid || rollback.is_some())
        {
            return Err(Refusal::Checkpointed(open.number));
        }
        let mut ahead = self.profiles_ahead();
        for change in changes {
            if let Some(why) = ahead.refusal(change, &self.plan) {
                return Err(why.into());
            }
            ahead.apply(change.clone());
        }
        let Some(rollback) = rollback else {
            // Asked by who took the open checkpoint, the changes are made
            // under it.
            return Ok(self.checkpoint.as_ref().map(|open| open.number));
        };
        if !(FIRST_ROLLBACK..=LAST_ROLLBACK).contains(&rollback) {
            return Err(Refusal::Rollback(rollback));
        }
        let rollback = if uid == ROOT {
            rollback
        } else {
            rollback.min(LONGEST_HOLD)
        };
        // What is not made yet as the checkpoint is taken is made under it:
        // it rolls back to what was made, which the directory keeps.
        self.checkpoints += 1;
        self.checkpoint = Some(Checkpoint {
            number: self.checkpoints,
            taker: uid,
            rollback,
            expires: None,
            before: self.admitted.profiles.clone(),
        });
        // Its time counts from the transaction that carries it, which a
        // checkpoint of no change has as well.
        self.pending.checkpointed = true;
        Ok(Some(self.checkpoints))
    }

    /// The open checkpoint `number` confirmed: what changed under it
    /// written to the profiles' directory, and what is still to be made of
    /// it written as it is made.
    fn confirm(&mut self, number: u64, uid: u32) -> Result<(), Refusal> {
        let checkpoint = self.open_checkpoint(number, Some(uid))?;
        self.stored
            .extend(stored(&checkpoint.before, &self.admitted.profiles));
        self.told.push(format!(
            "the checkpoint {number} is confirmed, and what changed under it is kept"
        ));
        Ok(())
    }

    /// The open checkpoint `number` rolled back: the profiles to what they
    /// were as it was taken -- what the directory keeps --, what waits to
    /// be made of them dropped, and a pass to drive the kernel there; what
    /// was learnt meanwhile is kept, as it was learnt into the layer rolled
    /// back to as well. `by` is the uid that asked, none for the service's
    /// own expiry.
    fn roll_back(&mut self, number: u64, by: Option<u32>, why: &str) -> Result<(), Refusal> {
        let checkpoint = self.open_checkpoint(number, by)?;
        self.admitted.profiles = checkpoint.before;
        self.pending.changes.clear();
        if let Some(open) = &mut self.open {
            open.changes.clear();
        }
        self.told
            .push(format!("the checkpoint {number} is rolled back: {why}"));
        Ok(())
    }

    /// The open checkpoint `number`, taken away, where `by` -- the uid
    /// that asks, none for the service itself -- took it or is root.
    fn open_checkpoint(&mut self, number: u64, by: Option<u32>) -> Result<Checkpoint, Refusal> {
        let Some(open) = self
            .checkpoint
            .as_ref()
            .filter(|open| open.number == number)
        else {
            return Err(Refusal::NoCheckpoint(number));
        };
        if by.is_some_and(|uid| uid != ROOT && uid != open.taker) {
            return Err(Refusal::NotTaken(number));
        }
        self.pending.checkpointed = true;
        self.checkpoint.take().ok_or(Refusal::NoCheckpoint(number))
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
    /// answered once the firewall's writer acknowledges it, a write of the
    /// profiles' directory or a word for the journal still to be handed on
    /// -- what a profile learnt, between two transactions.
    #[must_use]
    pub fn busy(&self) -> bool {
        !self.pending.is_empty()
            || self.barrier.is_some()
            || self.open.is_some()
            || !self.unacknowledged.is_empty()
            || !self.stored.is_empty()
            || !self.told.is_empty()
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
            .filter_map(|told| self.held_until(&told.fact))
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
        // A checkpoint's time runs out whatever else waits: its rollback
        // loosens nothing the plan declares.
        let checkpoint = self
            .checkpoint
            .as_ref()
            .and_then(|checkpoint| checkpoint.expires);
        let expiring = served
            .chain(elements)
            .chain(checkpoint)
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
        for told in self.pending.facts.values() {
            applied(&mut facts, &told.fact);
        }
        facts.leases.remove(network);
        intended(&self.plan, &self.admitted.profiles, &facts)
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
    /// whole, with why; the number of the checkpoint its changes of the
    /// profiles are made under, where they are: the one it took, or the
    /// one open as it was asked.
    ///
    /// # Errors
    ///
    /// Why it is refused; nothing of it waits.
    pub fn admit(&mut self, asked: Asked) -> Result<Option<u64>, Refusal> {
        let mut taken = None;
        let waiter = Waiter {
            caller: asked.caller,
            facts: match &asked.asking {
                Asking::Facts(facts) => facts.iter().map(key).collect(),
                Asking::Elements(_)
                | Asking::Profiles { .. }
                | Asking::Confirm(_)
                | Asking::RollBack(_) => Vec::new(),
            },
            enforcement: matches!(asked.asking, Asking::Elements(_)),
        };
        match asked.asking {
            Asking::Facts(facts) => {
                let mut held: BTreeSet<(InterfaceName, Ipv4Addr)> =
                    self.admitted.facts.served.keys().cloned().collect();
                held.extend(
                    self.pending
                        .facts
                        .values()
                        .filter_map(|told| match &told.fact {
                            Fact::ServedLease {
                                network, address, ..
                            } => Some((network.clone(), *address)),
                            _ => None,
                        }),
                );
                if let Some(why) = facts
                    .iter()
                    .find_map(|fact| self.refusal_of_fact(fact, &mut held))
                {
                    return Err(why);
                }
                for fact in facts {
                    let cause = Cause::from(CauseKind::Fact, &asked.who);
                    let started = (Started::Verdict, By::Uid(asked.uid));
                    self.pending.tell(fact, cause, started);
                }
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
                self.pending.causes.insert(Caused {
                    started: Started::Request,
                    by: By::Uid(asked.uid),
                    from: asked.who.clone(),
                });
            }
            Asking::Profiles { changes, rollback } => {
                taken = self.admit_changes(&changes, rollback, asked.uid)?;
                self.pending.changes.extend(changes);
                self.pending.causes.insert(Caused {
                    started: Started::Profile,
                    by: By::Uid(asked.uid),
                    from: asked.who.clone(),
                });
            }
            Asking::Confirm(number) => {
                self.confirm(number, asked.uid)?;
                self.pending.causes.insert(Caused {
                    started: Started::Profile,
                    by: By::Uid(asked.uid),
                    from: asked.who.clone(),
                });
            }
            Asking::RollBack(number) => {
                self.roll_back(number, Some(asked.uid), "asked")?;
                self.pending.causes.insert(Caused {
                    started: Started::Profile,
                    by: By::Uid(asked.uid),
                    from: asked.who.clone(),
                });
            }
        }
        if !asked.oneway {
            self.pending.waiters.push(waiter);
        }
        Ok(taken)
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
                waiting.insert(Told {
                    fact,
                    cause: Cause::of(CauseKind::Expiry),
                    started: (Started::Expiry, By::Nobody),
                });
            }
        }
        let unconfirmed = self
            .checkpoint
            .as_ref()
            .filter(|checkpoint| checkpoint.expires.is_some_and(|expires| expires <= wall))
            .map(|checkpoint| checkpoint.number);
        if let Some(number) = unconfirmed {
            // The number is the open checkpoint's: the rollback is made.
            let _ = self.roll_back(number, None, "it was not confirmed within its time");
            expired = true;
        }
        if expired {
            self.pending.causes.insert(Caused {
                started: Started::Expiry,
                by: By::Nobody,
                from: String::new(),
            });
        }
    }

    /// The pending facts whose time has come at `now`, taken out of what
    /// waits, each with its cause: all but a way out's lease held down,
    /// whose cause becomes its hold-down's end -- of what its teller told.
    fn ready_facts(&mut self, now: Instant) -> Vec<Told> {
        // A loss whose hold-down has passed holds nothing down any more.
        self.lost.retain(|_, lost| now < *lost + HOLD_DOWN);
        let held: BTreeSet<FactKey> = self
            .pending
            .facts
            .iter()
            .filter(|(_, told)| self.held_until(&told.fact).is_some_and(|until| now < until))
            .map(|(key, _)| key.clone())
            .collect();
        let (mut waiting, ready): (BTreeMap<_, _>, BTreeMap<_, _>) =
            std::mem::take(&mut self.pending.facts)
                .into_iter()
                .partition(|(key, _)| held.contains(key));
        for told in waiting.values_mut() {
            told.cause.kind = CauseKind::HoldDown;
            told.started = (Started::Expiry, By::Nobody);
        }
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
        causes: Causes,
        wall: u64,
        outcome: &str,
    ) -> Option<Delta> {
        let intended = intended(&self.plan, &self.admitted.profiles, facts);
        model.commit(
            &objects(
                &self.plan,
                (&intended, &self.observed, &self.devices, &self.reconciler),
                facts,
                enforcement,
            ),
            causes,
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
        let advanced = self.advance_layers(kernel, model, acknowledged, (now, wall), look);
        let handed = |advanced: &mut Advanced, transactions: &mut Self| {
            advanced.stored.append(&mut transactions.stored);
            advanced.told.append(&mut transactions.told);
            let retained = transactions.retained();
            advanced.retained = retained != transactions.retained;
            transactions.retained = retained;
        };
        match advanced {
            Ok(mut advanced) => {
                handed(&mut advanced, self);
                Ok(advanced)
            }
            Err(mut stopped) => {
                handed(&mut stopped.advanced, self);
                Err(stopped)
            }
        }
    }

    /// [`Transactions::advance`], but for what is handed on of the
    /// profiles.
    fn advance_layers(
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
        let withdrawn = self.withdraw(now);
        let tightening =
            |barrier: Option<Barrier>| barrier.is_some_and(|barrier| barrier.tightening);
        let looked = look.map(|look| (Cause::of(look), (Started::looked(look), By::Nobody)));
        if !tightening(self.barrier) && self.open.is_none() {
            self.begin(model, (now, wall), &withdrawn, &mut advanced);
        }
        if tightening(self.barrier) {
            // Held to what is admitted, which lies within the old state; a
            // withdrawal is made at once all the same, and named.
            let all = || looked.iter().chain(&withdrawn);
            let causes = Causes::of(all().map(|(cause, _)| cause.clone()));
            let started = all().map(|(_, started)| started.clone()).min();
            return self.maintain(kernel, model, wall, causes.zip(started), advanced);
        }
        if let Some(mut open) = self.open.take() {
            // A withdrawal admitted beside a transaction begun before is
            // made by its pass, and named by it.
            for (cause, started) in withdrawn {
                open.causes = open.causes.with([cause]);
                open.started = open.started.min(started);
            }
            return self.finish(kernel, model, (acknowledged, now, wall), open, advanced);
        }
        let looked = looked.map(|(cause, started)| (Causes::from(cause), started));
        self.maintain(kernel, model, wall, looked, advanced)
    }

    /// The losses that wait, admitted at once, barrier or not -- failover
    /// is never delayed --, and what an open transaction would bring up of
    /// the same objects dropped: the latest value wins. The causes of those
    /// admitted, as the model names them and as the journal says what
    /// started their pass; none where none was.
    fn withdraw(&mut self, now: Instant) -> Vec<(Cause, (Started, By))> {
        let (gone, rest): (BTreeMap<_, _>, BTreeMap<_, _>) =
            std::mem::take(&mut self.pending.facts)
                .into_iter()
                .partition(|(_, told)| {
                    matches!(
                        told.fact,
                        Fact::LeaseGone { .. } | Fact::ServedLeaseGone { .. }
                    )
                });
        self.pending.facts = rest;
        let mut causes = Vec::new();
        for (key, told) in gone {
            self.note_loss(&told.fact, now);
            applied(&mut self.admitted.facts, &told.fact);
            if let Some(open) = &mut self.open {
                open.facts.retain(|up| self::key(up) != key);
            }
            causes.push((told.cause, told.started));
        }
        causes
    }

    /// A pass towards the layers admitted where `causes` ask for one, and
    /// what it found committed, made for them; the journal told what of
    /// them started it.
    fn maintain(
        &mut self,
        kernel: &mut dyn Kernel,
        model: &mut Model,
        wall: u64,
        causes: Option<(Causes, (Started, By))>,
        mut advanced: Advanced,
    ) -> Result<Advanced, Stopped> {
        if let Some((causes, started)) = causes {
            advanced.cause = Some(started);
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
                causes,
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
    /// T7. `withdrawn` are the causes of the losses admitted just before:
    /// their pass is made by the transaction, which names them.
    fn begin(
        &mut self,
        model: &mut Model,
        (now, wall): (Instant, u64),
        withdrawn: &[(Cause, (Started, By))],
        advanced: &mut Advanced,
    ) {
        let ready = self.ready_facts(now);
        // A transaction is made where something waits, and each thing waits
        // with its cause -- a fact with who told it or the expiry that made
        // it, an element, a profile's change or a checkpoint with who asked
        // or the expiry -- so that it is named by every one it carries.
        let causes = causes_of(&self.pending.causes)
            .chain(ready.iter().map(|told| told.cause.clone()))
            .chain(withdrawn.iter().map(|(cause, _)| cause.clone()));
        // The journal says the first of them by what started it: a verdict
        // before a request, as the model's kinds go.
        let started = self
            .pending
            .causes
            .iter()
            .map(|caused| (caused.started, caused.by.clone()))
            .chain(ready.iter().map(|told| told.started.clone()))
            .chain(withdrawn.iter().map(|(_, started)| started.clone()))
            .min();
        let Some((causes, started)) = Causes::of(causes).zip(started) else {
            return;
        };
        let ready: Vec<Fact> = ready.into_iter().map(|told| told.fact).collect();
        self.pending.checkpointed = false;
        // A checkpoint's time counts from the transaction that carries it.
        if let Some(checkpoint) = &mut self.checkpoint {
            checkpoint
                .expires
                .get_or_insert(wall.saturating_add(checkpoint.rollback.as_secs()));
        }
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
                    causes.clone(),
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
            causes,
            started,
            facts: ready,
            changes: std::mem::take(&mut self.pending.changes),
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
        // The profiles' changes, made once: what the directory is to keep
        // of them written at once where no checkpoint is open, and when it
        // is confirmed where one is.
        let mut open = open;
        advanced.cause = Some(open.started.clone());
        if !open.changes.is_empty() {
            let before = self.admitted.profiles.clone();
            for change in std::mem::take(&mut open.changes) {
                self.admitted.profiles.apply(change);
            }
            if self.checkpoint.is_none() {
                self.stored.extend(stored(&before, &self.admitted.profiles));
            }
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
            open.causes.clone(),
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

    /// A pass towards the intended state of the layers admitted; where
    /// what it found of the cards the plan does not declare changes what
    /// the layers intend -- a card come or gone, a carrier come and its
    /// card joined by itself --, one more, towards what they intend now.
    fn pass(&mut self, kernel: &mut dyn Kernel) -> Result<Pass, Error> {
        let mut pass = self.pass_once(kernel)?;
        if self.cards_seen(&pass.observed) {
            pass = self.pass_once(kernel)?;
            self.cards_seen(&pass.observed);
        }
        Ok(pass)
    }

    /// One pass towards the intended state of the layers admitted.
    fn pass_once(&mut self, kernel: &mut dyn Kernel) -> Result<Pass, Error> {
        let intended = intended(&self.plan, &self.admitted.profiles, &self.admitted.facts);
        let pass = self.reconciler.pass(kernel, &intended)?;
        self.observed = pass.observed.clone();
        self.devices = pass.devices.clone();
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
            let cause = Cause::from(
                CauseKind::Fact,
                &format!("the engine of {}", fact.subject()),
            );
            let started = (Started::Verdict, By::Engine(fact.subject().clone()));
            self.pending.tell(fact, cause, started);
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

    /// On a machine where persons sit, the cards the plan does not declare,
    /// as `observed` has them, taken in as facts, and each with a carrier
    /// and nothing joined on it joined by itself; whether the layers intend
    /// anything else since.
    fn cards_seen(&mut self, observed: &Observed) -> bool {
        if !self.admitted.profiles.seated() {
            return false;
        }
        let cards = cards(&self.plan, observed, self.contained);
        let before = (
            self.admitted
                .facts
                .cards
                .keys()
                .cloned()
                .collect::<Vec<_>>(),
            self.admitted.profiles.joined().clone(),
        );
        self.admitted.facts.cards = cards;
        let told = self
            .admitted
            .profiles
            .autoconnect(&self.admitted.facts.cards);
        self.told.extend(told);
        let after = (
            self.admitted
                .facts
                .cards
                .keys()
                .cloned()
                .collect::<Vec<_>>(),
            self.admitted.profiles.joined().clone(),
        );
        before != after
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

/// The cards `observed` has that `plan` does not declare, whether each is
/// wireless and whether it has a carrier: a device a driver made, wired or
/// wireless, or -- where the machine runs in a container -- the end of a
/// virtual wire pair; never the loopback.
fn cards(plan: &Plan, observed: &Observed, contained: bool) -> BTreeMap<InterfaceName, Card> {
    observed
        .links
        .iter()
        .filter(|link| match link.kind {
            KernelKind::Device | KernelKind::Wireless => true,
            KernelKind::Veth => contained,
            _ => false,
        })
        .filter(|link| {
            plan.links
                .iter()
                .all(|declared| declared.name.word() != link.name)
        })
        .filter_map(|link| {
            let name = InterfaceName::try_from(link.name.clone()).ok()?;
            Some((
                name,
                Card {
                    wireless: link.kind == KernelKind::Wireless,
                    carrier: link.carrier,
                    permanent: link
                        .permanent_address
                        .as_deref()
                        .and_then(|bytes| <[u8; 6]>::try_from(bytes).ok()),
                },
            ))
        })
        .collect()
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
