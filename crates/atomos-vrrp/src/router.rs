// SPDX-License-Identifier: Apache-2.0

//! A member's virtual routers (RFC 9568, section 6), held as one: a state
//! machine that decides and does nothing. Whoever runs it hands it what
//! its links heard ([`Input`]) with the time on the boot clock, does what
//! it answers ([`Output`]) and wakes it at its [`Router::deadline`].
//!
//! **RFC 9568, as section 6.4 writes it**, for each virtual router: a
//! member starts as a backup and waits `Master_Down_Interval` -- three
//! advertisement intervals and a skew that is shorter the higher its
//! priority -- for the active router's advertisements; heard, each starts
//! the wait again; unheard, it becomes active, advertises every interval
//! and announces the addresses. A priority of nought is an active router
//! leaving, and a backup then waits the skew alone. An active router that
//! hears a higher priority, or its own from a higher address, becomes a
//! backup. Preemption is on, as the RFC's default is, and the virtual
//! addresses accept what is sent to them (`Accept_Mode`): a pair's resolver
//! and clock answer on them (decision 0128).
//!
//! **Where it departs from the RFC** (decision 0151), each because VRRP 3
//! authenticates nothing and one forged packet must not move a pair:
//!
//! - *The interval is the configuration's, not learned.* The RFC's backup
//!   takes the active router's interval from its advertisements
//!   (`Master_Adver_Interval`); one forged advertisement saying 40.95 s
//!   would stretch a backup's wait to two minutes. Every member of a pair
//!   is configured with one interval, and an advertisement with another is
//!   not taken ([`Discard::Interval`]).
//! - *Priorities are distinct, and a tie is broken by them.* Two members
//!   with one priority are refused ([`Error::Tie`]); where two active
//!   members both advertise [`INELIGIBLE`] the higher configured priority
//!   holds, rather than the higher address, which differs from link to link
//!   and could leave a pair's groups split or nobody active.
//! - *A leaving partner's nought is answered for its group alone, once a
//!   skew.* The RFC's active router answers each with an advertisement and
//!   starts its interval again; this one answers for the group heard, on
//!   that group's ways, at most once within its skew, and keeps its
//!   interval: forged noughts draw out no more than one answer a skew,
//!   whatever their rate, and cannot hold back its regular advertisements.
//! - *Preemption waits, handing over does not.* A backup that hears its
//!   partner's lower priority -- an ineligible partner's, say -- takes over
//!   after its skew, as from a leaving partner, rather than after its whole
//!   down interval; but only once it has been eligible itself for
//!   [`Configuration::preemption_delay`] intervals ([`PREEMPTION_DELAY`] by
//!   default), counted from its start or from when it became eligible
//!   again. Until then the partner's lower priority holds it as a higher
//!   one would. A carrier or a health that flaps moves the pair once, not
//!   at every flap (keepalived's `preempt_delay`, the vendors' preemption
//!   delay): each move tears down and dials again the pair's PPPoE session
//!   and its tunnel.
//!
//! **Its groups move together.** A member holds every virtual router of its
//! configuration in one state: a router pair hands its clients the virtual
//! address of every network it provides from one member (decision 0128,
//! keepalived's synchronisation group).
//!
//! **Two ways, by Q-378, and whom to believe.** Where the members have a
//! link of their own ([`Configuration::dedicated`]) the active member
//! advertises every group there too. That link is the one way no stranger
//! is on; a shared link is anybody's, and VRRP 3 authenticates nothing.
//! The router believes each as far as that goes (decision 0151):
//!
//! - *Liveness.* While the link of their own has carrier, only what is
//!   heard there keeps the partner alive: a backup takes over once its
//!   partner is silent on it, whatever a shared link carries, so that a
//!   stranger forging a dead partner's advertisements there suppresses no
//!   failover. Without carrier there, the shared links decide, and the
//!   partner is alive while it is heard on any of them -- a link of their
//!   own cut while the partner lives is no split brain. What is heard on a
//!   shared link is kept meanwhile, so that the link of their own lost
//!   finds each way's wait as it stands.
//! - *The active role.* An active member steps down at once for a higher
//!   priority heard on the link of their own. On a shared link while the
//!   link of their own has carrier, it does not: what it hears there is said
//!   ([`Discard::Unconfirmed`]) and changes nothing. On a shared link alone
//!   -- the link of their own without carrier, or none configured -- it
//!   steps down only once it has heard the higher priority over
//!   [`CHALLENGE`] intervals ([`challenge`]), none more than two intervals
//!   after the one before: no single advertisement or burst a stranger forges moves the
//!   active role, at the cost of two active members for those intervals
//!   where a real partner preempts.
//! - *What the partner says of itself* on the link of their own -- that it
//!   leaves, or that its priority is lower -- counts for every way; on a
//!   shared link, for that way alone.
//!
//! A backup none of whose groups' links has carrier takes over nothing: it
//! could serve nothing, and on the way back it is given its whole wait to
//! hear its partner.
//!
//! **Eligibility.** A member whose group has lost its link's carrier, or
//! whose health its adapter says failed ([`Input::Health`]), cannot serve
//! what it would hold: it advertises [`INELIGIBLE`] in place of its
//! priority, so that an eligible partner takes over by preemption; where
//! none is, the active member keeps serving the groups whose links have
//! carrier. Its groups move together, so where each member lacks carrier on
//! another group's link, a group the backup could serve waits. A member's
//! priority is therefore 2 to 254, and a partner's
//! advertisement is believed only with the partner's own priority,
//! [`INELIGIBLE`] or nought.

use std::cmp::Ordering;
use std::net::Ipv4Addr;
use std::time::Duration;

use crate::advertisement::{Advertisement, Interval};
use crate::packet::Heard;

/// The priority a member advertises while it cannot serve what it would
/// hold: the lowest a backup's may be (RFC 9568, section 5.2.4).
pub const INELIGIBLE: u8 = 1;

/// The advertisement intervals a member is eligible for before it preempts
/// its partner, where its configuration says nothing else: ten seconds at
/// the default interval (decision 0151).
pub const PREEMPTION_DELAY: u16 = 10;

/// The advertisement intervals over which an active member has to keep
/// hearing a higher priority on a shared link alone -- the link of the
/// members' own without carrier, or none configured -- before it steps down
/// for it: RFC 9568's own measure of how long an observation is believed,
/// the three intervals of `Master_Down_Interval`, so that no single
/// advertisement or burst a stranger forges moves the active role
/// (decision 0151).
pub const CHALLENGE: u32 = 3;

/// The advertisement intervals a higher priority heard on a shared link
/// alone may fall silent before its challenge lapses: one advertisement
/// lost is tolerated, a pause no partner that holds its claim makes is not.
const CHALLENGE_LAPSE: u32 = 2;

/// A member's state (RFC 9568, section 6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum State {
    /// Not started, or stopped: the RFC's `Initialize`, its word in
    /// British English.
    Initialise,
    /// Waiting for the active router to fall silent.
    Backup,
    /// Holding the addresses, and advertising them.
    Active,
}

impl State {
    /// The word the journal names it by.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Initialise => "initialise",
            Self::Backup => "backup",
            Self::Active => "active",
        }
    }
}

/// What a member is configured with: its priority and interval, its
/// links, its partner and the groups it is a member of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Configuration {
    /// Its priority, 2 to 254: the highest eligible member is active.
    pub priority: u8,
    /// The time between its advertisements.
    pub interval: Interval,
    /// The advertisement intervals it is eligible for before it preempts
    /// its partner ([`PREEMPTION_DELAY`] where nothing else is said).
    pub preemption_delay: u16,
    /// The links it hears its partner on, each by its place in this list.
    pub links: Vec<Link>,
    /// The other member of the pair.
    pub peer: Peer,
    /// The virtual routers, each on one of the links.
    pub groups: Vec<Group>,
    /// The link of the members' own (Q-378's second way), which no group
    /// is on and every group is advertised on as well; none where the
    /// members share only their groups' links.
    pub dedicated: Option<usize>,
}

/// A link a member advertises on and hears its partner on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Link {
    /// The member's own address on it, which it advertises from.
    pub own: Ipv4Addr,
}

/// The other member of a pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    /// Its priority, 2 to 254.
    pub priority: u8,
    /// Its address on each link, by the link's place.
    pub addresses: Vec<Ipv4Addr>,
}

/// A virtual router.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Group {
    /// Its id, 1 to 255, once in the configuration.
    pub id: u8,
    /// The link it is on, by its place.
    pub link: usize,
    /// The addresses its active member holds, 1 to 255.
    pub addresses: Vec<Ipv4Addr>,
}

/// Why a configuration cannot be run.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A priority outside 2 to 254.
    #[error(
        "a priority of {0}, where a member's is 2 to 254: 0 is a leaving active router's, 1 an \
         ineligible member's and 255 an owner's of the addresses (RFC 9568, section 5.2.4)"
    )]
    Priority(u8),
    /// A priority both members have.
    #[error(
        "the priority {0} for both members, where each member's is its own: a tie would be broken \
         by addresses, which differ from link to link"
    )]
    Tie(u8),
    /// A link named that is not there.
    #[error("link {0} named, where {1} are configured")]
    Link(usize, usize),
    /// A partner without its address on every link.
    #[error("a partner with {0} addresses, where {1} links are configured")]
    PeerAddresses(usize, usize),
    /// An address both members have on one link.
    #[error("{0} is both members' address on one link")]
    Shared(Ipv4Addr),
    /// No group.
    #[error("no virtual router to be a member of")]
    Empty,
    /// A group's id of nought, or one twice.
    #[error("the virtual router's id {0}, which is 1 to 255 and once in a configuration")]
    Id(u8),
    /// A group's addresses, none or more than an advertisement holds.
    #[error("the virtual router {0} with {1} addresses, where it holds 1 to 255")]
    Addresses(u8, usize),
    /// A group on the link of the members' own.
    #[error("the virtual router {0} on the link of the members' own, which carries no group")]
    Dedicated(u8),
    /// A virtual address that is a member's own on the group's link.
    #[error(
        "{0} is a virtual address and a member's own on its link: the active member would hold \
         its partner's address"
    )]
    Owned(Ipv4Addr),
    /// A virtual address held twice, in one group or in two.
    #[error("{0} is held twice: a virtual address belongs to one virtual router, once")]
    Repeated(Ipv4Addr),
}

impl Configuration {
    /// Whether it can be run.
    ///
    /// # Errors
    ///
    /// Where it cannot: see [`Error`].
    pub fn check(&self) -> Result<(), Error> {
        for priority in [self.priority, self.peer.priority] {
            if !(2..=254).contains(&priority) {
                return Err(Error::Priority(priority));
            }
        }
        if self.peer.priority == self.priority {
            return Err(Error::Tie(self.priority));
        }
        let links = self.links.len();
        if self.peer.addresses.len() != links {
            return Err(Error::PeerAddresses(self.peer.addresses.len(), links));
        }
        for (link, address) in self.links.iter().zip(&self.peer.addresses) {
            if link.own == *address {
                return Err(Error::Shared(*address));
            }
        }
        if let Some(dedicated) = self.dedicated
            && dedicated >= links
        {
            return Err(Error::Link(dedicated, links));
        }
        if self.groups.is_empty() {
            return Err(Error::Empty);
        }
        let mut ids = Vec::with_capacity(self.groups.len());
        let mut held = Vec::new();
        for group in &self.groups {
            if group.id == 0 || ids.contains(&group.id) {
                return Err(Error::Id(group.id));
            }
            ids.push(group.id);
            if group.link >= links {
                return Err(Error::Link(group.link, links));
            }
            if self.dedicated == Some(group.link) {
                return Err(Error::Dedicated(group.id));
            }
            if group.addresses.is_empty() || group.addresses.len() > 255 {
                return Err(Error::Addresses(group.id, group.addresses.len()));
            }
            for &address in &group.addresses {
                if address == self.links[group.link].own
                    || address == self.peer.addresses[group.link]
                {
                    return Err(Error::Owned(address));
                }
                if held.contains(&address) {
                    return Err(Error::Repeated(address));
                }
                held.push(address);
            }
        }
        Ok(())
    }
}

/// What a member's router is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input {
    /// Start (RFC 9568's `Startup` event).
    Start,
    /// Stop (its `Shutdown` event): an active member says it leaves.
    Stop,
    /// A link heard an advertisement.
    Heard {
        /// The link, by its place.
        link: usize,
        /// Who sent what.
        heard: Heard,
    },
    /// A link's carrier came or went.
    Carrier {
        /// The link, by its place.
        link: usize,
        /// Whether it has carrier now.
        up: bool,
    },
    /// The health of what the member serves, as its adapter says it: the
    /// cluster entry's server ready, say.
    Health(bool),
    /// The time it asked to be woken at came, or later.
    Woken,
}

/// What a member's router asks to be done.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// Send `advertisement` on the link, from the member's own address on
    /// it, to VRRP's group with the time to live 255.
    Advertise {
        /// The link, by its place.
        link: usize,
        /// What to send.
        advertisement: Advertisement,
    },
    /// The member is now in this state: active, it holds every group's
    /// addresses, and otherwise none.
    Became(State),
    /// Announce a group's addresses by gratuitous ARP from its virtual
    /// MAC address on its link ([`crate::arp::announcement`]).
    Announce {
        /// The group, by its place.
        group: usize,
    },
    /// An advertisement not taken, said for whoever watches the link.
    Discarded {
        /// The link it was heard on, by its place.
        link: usize,
        /// Who sent it.
        source: Ipv4Addr,
        /// Why it was not taken.
        reason: Discard,
    },
}

/// Why an advertisement was not taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Discard {
    /// Heard on a link the configuration does not have.
    Link,
    /// From the member's own address on the link: nobody else's to send.
    Own,
    /// From an address no peer has on the link.
    Stranger,
    /// For a virtual router the link does not carry.
    Group(u8),
    /// With other addresses than the virtual router's (RFC 9568, section
    /// 7.1, which lets a receiver hold the two the same).
    Addresses,
    /// With a priority that is neither the peer's, [`INELIGIBLE`] nor
    /// nought.
    Priority(u8),
    /// With another interval than the member's own, which every member of
    /// a pair is configured with.
    Interval(Interval),
    /// A higher priority than the active member's, heard on a shared link
    /// alone while the link of the members' own has carrier: what a
    /// stranger could send, and taken only from the link of their own.
    Unconfirmed,
}

impl Discard {
    /// The sentence the journal says beside the link and the sender.
    #[must_use]
    pub fn said(self) -> String {
        match self {
            Self::Link => "heard on a link this member is not configured with".to_owned(),
            Self::Own => "sent from this member's own address".to_owned(),
            Self::Stranger => "sent from an address no member has on the link".to_owned(),
            Self::Group(id) => {
                format!("for the virtual router {id}, which the link does not carry")
            }
            Self::Addresses => "with other addresses than the virtual router's".to_owned(),
            Self::Priority(priority) => {
                format!("with the priority {priority}, which the member does not advertise")
            }
            Self::Interval(interval) => {
                format!("with the interval {interval}, which the members are not configured with")
            }
            Self::Unconfirmed => {
                "a higher priority heard on a shared link, not on the link of the \
                                  members' own"
                    .to_owned()
            }
        }
    }
}

/// A way the members hear each other: a group on a link -- its own, or the
/// link of the members' own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Way {
    /// The link, by its place.
    link: usize,
    /// The group, by its place.
    group: usize,
    /// When a backup counts the way silent (`Master_Down_Timer`).
    down_at: Duration,
}

/// A member's virtual routers, held as one.
#[derive(Debug, Clone)]
pub struct Router {
    configuration: Configuration,
    ways: Vec<Way>,
    state: State,
    /// Each link's carrier, by its place: up until said otherwise.
    carrier: Vec<bool>,
    /// What its health adapter last said.
    healthy: bool,
    /// Since when it has been eligible, without a break; none while it is
    /// not.
    eligible_since: Option<Duration>,
    /// When an active member last answered a leaving heard for each group,
    /// by the group's place.
    answered: Vec<Option<Duration>>,
    /// Since when, and when last, an active member heard a higher priority
    /// on a shared link alone, each within [`CHALLENGE_LAPSE`] intervals
    /// of the one before.
    challenged: Option<(Duration, Duration)>,
    /// When an active member advertises next (`Adver_Timer`).
    advertise_at: Option<Duration>,
}

impl Router {
    /// A router of `configuration`, not started.
    ///
    /// # Errors
    ///
    /// Where the configuration cannot be run: see [`Error`].
    pub fn new(configuration: Configuration) -> Result<Self, Error> {
        configuration.check()?;
        let ways = configuration
            .groups
            .iter()
            .enumerate()
            .flat_map(|(place, group)| {
                std::iter::once(group.link)
                    .chain(configuration.dedicated)
                    .map(move |link| Way {
                        link,
                        group: place,
                        down_at: Duration::ZERO,
                    })
            })
            .collect();
        Ok(Self {
            carrier: vec![true; configuration.links.len()],
            answered: vec![None; configuration.groups.len()],
            configuration,
            ways,
            state: State::Initialise,
            healthy: true,
            eligible_since: None,
            challenged: None,
            advertise_at: None,
        })
    }

    /// Its configuration.
    #[must_use]
    pub fn configuration(&self) -> &Configuration {
        &self.configuration
    }

    /// Its state.
    #[must_use]
    pub fn state(&self) -> State {
        self.state
    }

    /// The priority it advertises: its own while it is eligible, and
    /// [`INELIGIBLE`] otherwise.
    #[must_use]
    pub fn priority(&self) -> u8 {
        if self.eligible() {
            self.configuration.priority
        } else {
            INELIGIBLE
        }
    }

    /// Whether it can serve what it would hold: healthy, and every group's
    /// link with carrier.
    #[must_use]
    pub fn eligible(&self) -> bool {
        self.healthy
            && self
                .configuration
                .groups
                .iter()
                .all(|group| self.carrier[group.link])
    }

    /// When it is to be woken: an active member's next advertisement, or
    /// the moment the last of a backup's ways with carrier falls silent;
    /// none where it is not started, or is a backup none of whose groups'
    /// links has carrier.
    #[must_use]
    pub fn deadline(&self) -> Option<Duration> {
        match self.state {
            State::Initialise => None,
            State::Active => self.advertise_at,
            State::Backup => self
                .ways
                .iter()
                .filter(|way| match self.trusted() {
                    // The link of their own with carrier: what is heard
                    // there alone keeps the partner alive.
                    Some(dedicated) => way.link == dedicated,
                    None => self.carrier[way.link],
                })
                .map(|way| way.down_at)
                .max()
                .filter(|_| {
                    self.configuration
                        .groups
                        .iter()
                        .any(|group| self.carrier[group.link])
                }),
        }
    }

    /// The link of the members' own, where it has carrier: the one way no
    /// stranger is on (decision 0151).
    fn trusted(&self) -> Option<usize> {
        self.configuration
            .dedicated
            .filter(|&dedicated| self.carrier[dedicated])
    }

    /// What `input` at `now`, on the boot clock, asks to be done.
    pub fn step(&mut self, input: Input, now: Duration) -> Vec<Output> {
        let mut out = Vec::new();
        match input {
            Input::Start => {
                if self.state == State::Initialise {
                    self.eligible_since = self.eligible().then_some(now);
                    self.wait(now, &mut out);
                }
            }
            Input::Stop => {
                if self.state == State::Active {
                    self.advertise(0, &mut out);
                }
                if self.state != State::Initialise {
                    self.state = State::Initialise;
                    self.advertise_at = None;
                    out.push(Output::Became(State::Initialise));
                }
            }
            Input::Heard { link, heard } => self.heard(link, &heard, now, &mut out),
            Input::Carrier { link, up } => self.carrier(link, up, now, &mut out),
            Input::Health(healthy) => {
                let before = self.priority();
                self.healthy = healthy;
                self.changed(before, now, &mut out);
            }
            Input::Woken => self.woken(now, &mut out),
        }
        out
    }

    /// Become a backup that waits for its peers' advertisements on every
    /// way.
    fn wait(&mut self, now: Duration, out: &mut Vec<Output>) {
        self.state = State::Backup;
        self.advertise_at = None;
        let down_at = now + down_interval(self.priority(), self.configuration.interval);
        for way in &mut self.ways {
            way.down_at = down_at;
        }
        out.push(Output::Became(State::Backup));
    }

    /// Become the active member.
    fn take_over(&mut self, now: Duration, out: &mut Vec<Output>) {
        self.state = State::Active;
        self.challenged = None;
        out.push(Output::Became(State::Active));
        self.advertise(self.priority(), out);
        for (place, group) in self.configuration.groups.iter().enumerate() {
            if self.carrier[group.link] {
                out.push(Output::Announce { group: place });
            }
        }
        self.advertise_at = Some(now + self.configuration.interval.duration());
    }

    /// Advertise `priority` on every way whose link has carrier.
    fn advertise(&self, priority: u8, out: &mut Vec<Output>) {
        for way in &self.ways {
            if self.carrier[way.link] {
                out.push(self.advertisement(way, priority));
            }
        }
    }

    /// The advertisement of `way`'s group with `priority`, on its link.
    fn advertisement(&self, way: &Way, priority: u8) -> Output {
        let group = &self.configuration.groups[way.group];
        Output::Advertise {
            link: way.link,
            advertisement: Advertisement {
                id: group.id,
                priority,
                interval: self.configuration.interval,
                addresses: group.addresses.clone(),
            },
        }
    }

    /// The time came.
    fn woken(&mut self, now: Duration, out: &mut Vec<Output>) {
        match self.state {
            State::Initialise => {}
            State::Active => {
                if self.advertise_at.is_some_and(|at| at <= now) {
                    self.advertise(self.priority(), out);
                    self.advertise_at = Some(now + self.configuration.interval.duration());
                }
            }
            State::Backup => {
                if self.deadline().is_some_and(|at| at <= now) {
                    self.take_over(now, out);
                }
            }
        }
    }

    /// A link's carrier came or went.
    fn carrier(&mut self, link: usize, up: bool, now: Duration, out: &mut Vec<Output>) {
        let Some(carrier) = self.carrier.get(link).copied() else {
            return;
        };
        if carrier == up {
            return;
        }
        let before = self.priority();
        self.carrier[link] = up;
        let priority = self.priority();
        match (self.state, up) {
            // A way that comes back is given its whole wait to be heard on.
            (State::Backup, true) => {
                let down_at = now + down_interval(priority, self.configuration.interval);
                for way in self.ways.iter_mut().filter(|way| way.link == link) {
                    way.down_at = down_at;
                }
            }
            // And told at once who holds its groups: by the advertisements
            // of every way where the priority changed with it, and of its
            // own ways where not.
            (State::Active, true) if priority == before => {
                for way in self.ways.iter().filter(|way| way.link == link) {
                    out.push(self.advertisement(way, priority));
                }
            }
            _ => {}
        }
        self.changed(before, now, out);
        if self.state == State::Active && up {
            for (place, group) in self.configuration.groups.iter().enumerate() {
                if group.link == link {
                    out.push(Output::Announce { group: place });
                }
            }
        }
    }

    /// Where the priority it advertises changed, an active member says so
    /// at once rather than at its next interval.
    /// A member eligible again starts its preemption delay from now.
    fn changed(&mut self, before: u8, now: Duration, out: &mut Vec<Output>) {
        let priority = self.priority();
        if priority == before {
            return;
        }
        self.eligible_since = (priority != INELIGIBLE).then_some(now);
        if self.state == State::Active {
            self.advertise(priority, out);
            self.advertise_at = Some(now + self.configuration.interval.duration());
        }
    }

    /// Whether it is held from preempting at `now`: not eligible, or not
    /// for its preemption delay yet.
    fn held(&self, now: Duration) -> bool {
        let delay =
            self.configuration.interval.duration() * u32::from(self.configuration.preemption_delay);
        self.eligible_since.is_none_or(|since| now < since + delay)
    }

    /// A link heard `heard`.
    fn heard(&mut self, link: usize, heard: &Heard, now: Duration, out: &mut Vec<Output>) {
        let advertisement = &heard.advertisement;
        let discarded = |reason| Output::Discarded {
            link,
            source: heard.source,
            reason,
        };
        let Some(own) = self.configuration.links.get(link) else {
            out.push(discarded(Discard::Link));
            return;
        };
        if heard.source == own.own {
            out.push(discarded(Discard::Own));
            return;
        }
        let peer = &self.configuration.peer;
        if peer.addresses[link] != heard.source {
            out.push(discarded(Discard::Stranger));
            return;
        }
        let Some(way) = self.ways.iter().position(|way| {
            way.link == link && self.configuration.groups[way.group].id == advertisement.id
        }) else {
            out.push(discarded(Discard::Group(advertisement.id)));
            return;
        };
        let mut addresses = advertisement.addresses.clone();
        addresses.sort_unstable();
        let mut expected = self.configuration.groups[self.ways[way].group]
            .addresses
            .clone();
        expected.sort_unstable();
        if addresses != expected {
            out.push(discarded(Discard::Addresses));
            return;
        }
        let priority = advertisement.priority;
        if priority != 0 && priority != INELIGIBLE && priority != peer.priority {
            out.push(discarded(Discard::Priority(priority)));
            return;
        }
        let interval = self.configuration.interval;
        if advertisement.interval != interval {
            out.push(discarded(Discard::Interval(advertisement.interval)));
            return;
        }
        match self.state {
            State::Initialise => {}
            State::Backup => {
                let own = self.priority();
                if priority == 0 || (priority < own && !self.held(now)) {
                    // The partner leaves, or is preempted: what it says on
                    // the link of their own counts for every way.
                    let at = now + skew(own, interval);
                    let every = self.configuration.dedicated == Some(link);
                    for (place, other) in self.ways.iter_mut().enumerate() {
                        if place == way || every {
                            other.down_at = other.down_at.min(at);
                        }
                    }
                } else {
                    // A partner as high or higher, or one this member may
                    // not preempt yet: alive, and waited for again.
                    self.ways[way].down_at = now + down_interval(own, interval);
                }
            }
            State::Active => {
                let own = self.priority();
                if priority == 0 {
                    // Answered for the group heard alone, once a skew, its
                    // interval running on: forged noughts draw out no flood.
                    let group = self.ways[way].group;
                    if self.answered[group].is_some_and(|at| now < at + skew(own, interval)) {
                        return;
                    }
                    self.answered[group] = Some(now);
                    for way in &self.ways {
                        if way.group == group && self.carrier[way.link] {
                            out.push(self.advertisement(way, own));
                        }
                    }
                    return;
                }
                let higher = match priority.cmp(&own) {
                    Ordering::Greater => true,
                    // Both ineligible, as distinct priorities leave no
                    // other tie: the higher configured one holds.
                    Ordering::Equal => peer.priority > self.configuration.priority,
                    Ordering::Less => false,
                };
                if higher {
                    self.outranked(link, heard.source, now, out);
                }
            }
        }
    }

    /// An active member heard a higher priority on `link`, from `source`:
    /// it steps down at once where that is the link of their own, never
    /// where the link of their own has carrier and this is a shared link,
    /// and on a shared link alone once it has heard it over [`CHALLENGE`]
    /// intervals, without a lapse.
    fn outranked(&mut self, link: usize, source: Ipv4Addr, now: Duration, out: &mut Vec<Output>) {
        if self.configuration.dedicated == Some(link) {
            self.wait(now, out);
        } else if self.trusted().is_some() {
            out.push(Output::Discarded {
                link,
                source,
                reason: Discard::Unconfirmed,
            });
        } else {
            let interval = self.configuration.interval.duration();
            let since = match self.challenged {
                Some((since, last)) if now <= last + interval * CHALLENGE_LAPSE => since,
                _ => now,
            };
            self.challenged = Some((since, now));
            if now >= since + challenge(self.configuration.interval) {
                self.wait(now, out);
            }
        }
    }
}

/// `Skew_Time` of a member of `priority` whose active router advertises
/// every `interval` (RFC 9568, section 6.1): `(256 - priority) *
/// interval / 256`, to the microsecond.
#[must_use]
pub fn skew(priority: u8, interval: Interval) -> Duration {
    let microseconds =
        (256 - u64::from(priority)) * u64::from(interval.centiseconds()) * 10_000 / 256;
    Duration::from_micros(microseconds)
}

/// How long an active member has to keep hearing a higher priority on a
/// shared link alone before it steps down for it: [`CHALLENGE`] intervals
/// less half of one. The advertisement that completes the run comes at
/// [`CHALLENGE`] intervals, give or take its sender's timer; a threshold
/// there would fall on it and move the step down by a whole interval
/// whenever it came a moment early. Half an interval before, it falls
/// between two advertisements, as `Master_Down_Interval`'s skew keeps the
/// backup's own off the moment of one (decision 0151).
#[must_use]
pub fn challenge(interval: Interval) -> Duration {
    interval.duration() * (2 * CHALLENGE - 1) / 2
}

/// `Master_Down_Interval` (RFC 9568, section 6.1): three intervals and the
/// skew.
#[must_use]
pub fn down_interval(priority: u8, interval: Interval) -> Duration {
    interval.duration() * 3 + skew(priority, interval)
}
