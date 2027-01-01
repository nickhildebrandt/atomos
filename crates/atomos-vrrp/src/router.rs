// SPDX-License-Identifier: Apache-2.0

//! A member's virtual routers (RFC 9568, section 6), held as one: a state
//! machine that decides and does nothing. Whoever runs it hands it what
//! its partner said ([`Input::Heard`]) and what its links and its health
//! do, with the time on the boot clock; it does what the router answers
//! ([`Output`]) and wakes it at its [`Router::deadline`].
//!
//! **RFC 9568, as section 6.4 writes it:** a member starts as a backup and
//! waits `Master_Down_Interval` -- three intervals and a skew that is
//! shorter the higher its priority -- for an active partner's word; heard,
//! each starts the wait again; unheard, it becomes active and announces
//! the addresses. A partner that leaves -- the RFC's priority of nought --
//! is followed after the skew alone. An active member that hears a higher
//! priority from an active partner becomes a backup. Preemption is on, as
//! the RFC's default is, and the virtual addresses accept what is sent to
//! them (`Accept_Mode`): a pair's resolver and clock answer on them
//! (decision 0128).
//!
//! **What a pair changes** (decision 0151):
//!
//! - *Life signs, not advertisements.* The partner's word arrives as a
//!   [`LifeSign`] through the members' own tunnels, authenticated and fresh
//!   (roadmap M21.11's authentication), never from a wire anyone can send
//!   on. The partner is alive while any way brings its word: whoever hands
//!   the router a life sign has heard it on one of the ways, and every way
//!   is believed alike. Both members tell their standing every interval
//!   ([`Output::Tell`]), the backup as well, so that each hears the other
//!   both ways; only an active partner's word keeps a backup waiting.
//! - *The interval is the configuration's, not learned.* Every member of a
//!   pair is configured with one, and tells at it.
//! - *Priorities are distinct, and a tie is broken by them.* Two members
//!   with one priority are refused ([`Error::Tie`]); where two active
//!   members both say [`Priority::INELIGIBLE`], the higher configured priority holds.
//! - *A disagreement is said, and decided on as any word.* The members'
//!   configurations disagree while one is updated before the other: a
//!   partner's life sign at another interval than the member's
//!   ([`Disagreement::Interval`]), or with a priority that is neither the
//!   partner's configured one nor [`Priority::INELIGIBLE`]
//!   ([`Disagreement::Priority`]), is said ([`Output::Disagreed`]). The
//!   router decides on it as on any other, by the priorities the two
//!   members say, which both of them compare alike; and it waits on a
//!   partner of another interval with the longer of the two, so that a
//!   partner that tells less often is not counted silent between its
//!   words. Only a tie of the priorities said is broken by the
//!   configuration, which each member reads as its own: two members each
//!   configured as the higher of the two stay active where they say one
//!   priority, until the second is updated.
//! - *Preemption waits, and so does a takeover from an ineligible
//!   partner.* A backup that hears its active partner's lower priority --
//!   an ineligible partner's, say -- takes over after its skew, as from a
//!   leaving partner, rather than after its whole down interval: the skew
//!   runs from the first of the partner's lower words, as RFC 9568's backup
//!   discards a lower advertisement and lets its timer run. But it does so
//!   only once it has been eligible itself for
//!   [`Configuration::preemption_delay`] intervals ([`PREEMPTION_DELAY`] by
//!   default), counted from its start or from when it became eligible
//!   again, and only while it still is when its wait ends. Until then it
//!   waits for that partner as for a higher one: a backup that has itself
//!   just come back is no better a place for the addresses. A carrier or a
//!   health that flaps moves the pair once, not at every flap: each move
//!   tears down the virtual addresses, the pair's PPPoE session and its
//!   tunnel.
//! - *A leaving is not answered.* RFC 9568's active router answers a
//!   priority of nought with an advertisement, for the other backups of its
//!   link; a pair has none.
//!
//! **Its groups move together.** A member holds every virtual router of
//! its configuration in one state -- keepalived's synchronisation group --,
//! so that a router pair hands its clients the virtual address of every
//! network it provides from one member (decision 0128). The router knows
//! its groups by the links they are on alone: it decides by their carrier,
//! and asks for the groups of a link announced ([`Output::Announce`]).
//!
//! **Eligibility.** A member one of whose groups' links has lost its
//! carrier, or whose health its adapter says failed ([`Input::Health`]),
//! cannot serve what it would hold: it says [`Priority::INELIGIBLE`] in place of its
//! priority, so that an eligible partner takes over by preemption; where
//! none is, the active member keeps serving the groups whose links have
//! carrier. A backup none of whose groups' links has carrier takes over
//! nothing: it could serve nothing. When one comes back, it is given its
//! whole wait to hear its partner. A member's own priority is therefore 2
//! to 254.

use std::cmp::Ordering;
use std::time::Duration;

use crate::life_sign::{Interval, LifeSign, Priority, Standing};

/// The intervals a member is eligible for before it preempts its partner,
/// where its configuration says nothing else: ten seconds at the default
/// interval (decision 0151).
pub const PREEMPTION_DELAY: u16 = 10;

/// A member's state (RFC 9568, section 6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum State {
    /// Not started, or stopped: the RFC's `Initialize`, its word in
    /// British English.
    Initialise,
    /// Waiting for an active partner to fall silent.
    Backup,
    /// Holding the addresses.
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

/// What a member is configured with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Configuration {
    /// Its priority, 2 to 254: the highest eligible member is active.
    pub priority: Priority,
    /// Its partner's priority, 2 to 254, never its own.
    pub partner: Priority,
    /// The time between its life signs, and its partner's.
    pub interval: Interval,
    /// The intervals it is eligible for before it preempts its partner
    /// ([`PREEMPTION_DELAY`] where nothing else is said).
    pub preemption_delay: u16,
    /// How many links its groups are on, one at least: each named by its
    /// place, `0` to one less than this.
    pub links: usize,
}

atomos_error::error! {
    /// Why a configuration cannot be run.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// The ineligible priority configured as a member's own.
        #[error(
            "a priority of 1, where a member's own is 2 to 254: 1 is what an ineligible member says \
             (decision 0151)"
        )]
        Ineligible,
        /// A priority both members have.
        #[error(
            "the priority {0} for both members, where each member's is its own: a tie would leave \
             both active or neither"
        )]
        Tie(Priority),
        /// No link: no group to be a member of.
        #[error("no link with a virtual router on it to be a member of")]
        Empty,
    }
}

impl Configuration {
    /// Whether it can be run.
    ///
    /// # Errors
    ///
    /// Where it cannot: see [`Error`].
    pub fn check(&self) -> Result<(), Error> {
        if self.priority == Priority::INELIGIBLE || self.partner == Priority::INELIGIBLE {
            return Err(Error::Ineligible);
        }
        if self.partner == self.priority {
            return Err(Error::Tie(self.priority));
        }
        if self.links == 0 {
            return Err(Error::Empty);
        }
        Ok(())
    }
}

/// What a member's router is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Input {
    /// Start (RFC 9568's `Startup` event).
    Start,
    /// Stop (its `Shutdown` event): an active member says it leaves.
    Stop,
    /// The partner's life sign, heard on one of the ways.
    Heard(LifeSign),
    /// A link of its groups' got or lost its carrier.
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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Output {
    /// Tell the partner this standing on every way, now: at every interval,
    /// and at once where it changed.
    Tell(Standing),
    /// The member is now in this state: active, it holds every group's
    /// addresses, and otherwise none.
    Became(State),
    /// Announce the addresses of the groups on the link by gratuitous ARP,
    /// each from its virtual MAC address ([`crate::arp::announcement`]).
    Announce {
        /// The link, by its place.
        link: usize,
    },
    /// The partner's life sign says the members' configurations disagree,
    /// said for whoever watches the pair: the router decides on the sign
    /// as on any other.
    Disagreed(Disagreement),
}

/// How a life sign says the members' configurations disagree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disagreement {
    /// With a priority that is neither the partner's configured one nor
    /// [`Priority::INELIGIBLE`].
    Priority(Priority),
    /// With another interval than the member's own, which both members of
    /// a pair are configured with.
    Interval(Interval),
}

impl Disagreement {
    /// The sentence the journal says of it.
    #[must_use]
    pub fn said(self) -> String {
        match self {
            Self::Priority(priority) => format!(
                "the partner says the priority {priority}, which this member's configuration does \
                 not give it"
            ),
            Self::Interval(interval) => format!(
                "the partner says the interval {interval}, where this member's configuration says \
                 another"
            ),
        }
    }
}

/// A member's virtual routers, held as one.
#[derive(Debug, Clone)]
pub struct Router {
    configuration: Configuration,
    state: State,
    /// Each link's carrier, by its place: up until said otherwise.
    carrier: Vec<bool>,
    /// What its health adapter last said.
    healthy: bool,
    /// Since when it has been eligible, without a break; none while it is
    /// not.
    eligible_since: Option<Duration>,
    /// Since when a backup waits for its partner, unheard.
    wait_from: Duration,
    /// The partner's last word that a backup waits on -- active or leaving,
    /// at the interval it said -- and when it came.
    word: Option<(Duration, LifeSign)>,
    /// Since when the partner's active words have said a lower priority
    /// than the member's, without a break: the RFC's backup lets its timer
    /// run on such a word rather than starting it again.
    lower_since: Option<Duration>,
    /// When it tells its standing next, while started.
    tell_at: Option<Duration>,
}

impl Router {
    /// A router of `configuration`, not started.
    ///
    /// # Errors
    ///
    /// Where the configuration cannot be run: see [`Error`].
    pub fn new(configuration: Configuration) -> Result<Self, Error> {
        configuration.check()?;
        Ok(Self {
            carrier: vec![true; configuration.links],
            configuration,
            state: State::Initialise,
            healthy: true,
            eligible_since: None,
            wait_from: Duration::ZERO,
            word: None,
            lower_since: None,
            tell_at: None,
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

    /// The priority it says: its own while it is eligible, and
    /// [`Priority::INELIGIBLE`] otherwise.
    #[must_use]
    pub fn priority(&self) -> Priority {
        if self.eligible() {
            self.configuration.priority
        } else {
            Priority::INELIGIBLE
        }
    }

    /// Whether it can serve what it would hold: healthy, and every group's
    /// link with carrier.
    #[must_use]
    pub fn eligible(&self) -> bool {
        self.healthy && self.carrier.iter().all(|&up| up)
    }

    /// What it says of itself now; nothing where it is not started.
    #[must_use]
    pub fn standing(&self) -> Option<Standing> {
        match self.state {
            State::Initialise => None,
            State::Backup => Some(Standing::Backup(self.priority())),
            State::Active => Some(Standing::Active(self.priority())),
        }
    }

    /// When it is to be woken: its next life sign, or, sooner, the moment a
    /// backup counts its partner silent -- where one of its groups' links
    /// has carrier; none where it is not started.
    #[must_use]
    pub fn deadline(&self) -> Option<Duration> {
        let tell_at = self.tell_at?;
        Some(match self.state {
            State::Backup if self.serves_any() => tell_at.min(self.down_at()),
            _ => tell_at,
        })
    }

    /// When a backup counts its partner silent (`Master_Down_Timer`),
    /// reckoned from the partner's words with the priority it says now -- a
    /// backup that became ineligible since waits its whole down interval --
    /// and with the longer of its interval and the partner's.
    fn down_at(&self) -> Duration {
        let own = self.priority();
        let Some((heard, sign)) = self.word else {
            return self.wait_from + down_interval(own, self.configuration.interval);
        };
        let interval = sign.interval.max(self.configuration.interval);
        // A partner as high or higher, or one this member may not preempt
        // yet, holds the addresses: it is waited for from its last word.
        let waited = heard + down_interval(own, interval);
        match sign.standing {
            Standing::Leaving => heard + skew(own, interval),
            // Preempted, or handed over by an ineligible partner: followed
            // after the skew from the first of its lower words, once this
            // member has been eligible for its preemption delay.
            Standing::Active(priority) if priority < own => {
                let delay = self.configuration.interval.duration()
                    * u32::from(self.configuration.preemption_delay);
                let lower = self.lower_since.unwrap_or(heard);
                self.eligible_since.map_or(waited, |since| {
                    waited.min(lower.max(since + delay) + skew(own, interval))
                })
            }
            // A backup partner's word is never kept.
            Standing::Active(_) | Standing::Backup(_) => waited,
        }
    }

    /// Whether one of its groups' links has carrier: what it could serve.
    fn serves_any(&self) -> bool {
        self.carrier.iter().any(|&up| up)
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
                    out.push(Output::Tell(Standing::Leaving));
                }
                if self.state != State::Initialise {
                    self.state = State::Initialise;
                    self.tell_at = None;
                    out.push(Output::Became(State::Initialise));
                }
            }
            Input::Heard(sign) => self.heard(sign, now, &mut out),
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

    /// Tell its standing now, and next an interval from now.
    fn tell(&mut self, now: Duration, out: &mut Vec<Output>) {
        if let Some(standing) = self.standing() {
            out.push(Output::Tell(standing));
            self.tell_at = Some(now + self.configuration.interval.duration());
        }
    }

    /// Become a backup that waits its down interval for an active
    /// partner's word.
    fn wait(&mut self, now: Duration, out: &mut Vec<Output>) {
        self.state = State::Backup;
        self.wait_from = now;
        self.word = None;
        self.lower_since = None;
        out.push(Output::Became(State::Backup));
        self.tell(now, out);
    }

    /// Become the active member.
    fn take_over(&mut self, now: Duration, out: &mut Vec<Output>) {
        self.state = State::Active;
        out.push(Output::Became(State::Active));
        self.tell(now, out);
        for (link, &up) in self.carrier.iter().enumerate() {
            if up {
                out.push(Output::Announce { link });
            }
        }
    }

    /// The time came.
    fn woken(&mut self, now: Duration, out: &mut Vec<Output>) {
        if self.state == State::Backup && self.serves_any() && self.down_at() <= now {
            self.take_over(now, out);
        } else if self.tell_at.is_some_and(|at| at <= now) {
            self.tell(now, out);
        }
    }

    /// A link's carrier came or went; a link it does not have changes
    /// nothing.
    fn carrier(&mut self, link: usize, up: bool, now: Duration, out: &mut Vec<Output>) {
        if self.carrier.get(link).is_none_or(|&carrier| carrier == up) {
            return;
        }
        let before = self.priority();
        let served = self.serves_any();
        self.carrier[link] = up;
        // A backup that could serve nothing is given its whole wait once it
        // can: its partner's word may come only now.
        if self.state == State::Backup && !served {
            self.wait_from = now;
            self.word = None;
            self.lower_since = None;
        }
        self.changed(before, now, out);
        if self.state == State::Active && up {
            out.push(Output::Announce { link });
        }
    }

    /// Where the priority it says changed, it tells its partner at once
    /// rather than at its next interval; eligible again, it starts its
    /// preemption delay from now.
    fn changed(&mut self, before: Priority, now: Duration, out: &mut Vec<Output>) {
        let priority = self.priority();
        if priority == before {
            return;
        }
        self.eligible_since = (priority != Priority::INELIGIBLE).then_some(now);
        self.tell(now, out);
    }

    /// How the partner's `sign` says the members' configurations disagree,
    /// if it does.
    fn disagreement(&self, sign: LifeSign) -> Option<Disagreement> {
        if sign.interval != self.configuration.interval {
            return Some(Disagreement::Interval(sign.interval));
        }
        match sign.standing {
            Standing::Backup(priority) | Standing::Active(priority)
                if priority != self.configuration.partner && priority != Priority::INELIGIBLE =>
            {
                Some(Disagreement::Priority(priority))
            }
            Standing::Backup(_) | Standing::Active(_) | Standing::Leaving => None,
        }
    }

    /// The partner said `sign`.
    fn heard(&mut self, sign: LifeSign, now: Duration, out: &mut Vec<Output>) {
        if let Some(disagreement) = self.disagreement(sign) {
            out.push(Output::Disagreed(disagreement));
        }
        let own = self.priority();
        match (self.state, sign.standing) {
            // RFC 9568 sets the timer at every active word and at every
            // leaving heard.
            (State::Backup, Standing::Leaving | Standing::Active(_)) => {
                self.word = Some((now, sign));
                self.lower_since = match sign.standing {
                    Standing::Active(priority) if priority < own => {
                        Some(self.lower_since.unwrap_or(now))
                    }
                    Standing::Active(_) | Standing::Backup(_) | Standing::Leaving => None,
                };
            }
            (State::Active, Standing::Active(priority)) => {
                let higher = match priority.cmp(&own) {
                    Ordering::Greater => true,
                    // Both ineligible, as distinct priorities leave no
                    // other tie where the configurations agree: the higher
                    // configured one holds.
                    Ordering::Equal => self.configuration.partner > self.configuration.priority,
                    Ordering::Less => false,
                };
                if higher {
                    self.wait(now, out);
                    // RFC 9568, section 6.4.3: the new backup waits from
                    // this word, at the interval it says.
                    self.word = Some((now, sign));
                }
            }
            // A backup partner holds nothing, and keeps nobody waiting; a
            // member not started takes nothing; an active member answers no
            // leaving, as a pair has no other backup to tell.
            (State::Initialise, _)
            | (State::Backup | State::Active, Standing::Backup(_))
            | (State::Active, Standing::Leaving) => {}
        }
    }
}

/// `Skew_Time` of a member of `priority` whose partner tells its standing
/// every `interval` (RFC 9568, section 6.1): `(256 - priority) * interval
/// / 256`, to the microsecond.
#[must_use]
pub fn skew(priority: Priority, interval: Interval) -> Duration {
    let microseconds =
        (256 - u64::from(priority.get())) * u64::from(interval.centiseconds()) * 10_000 / 256;
    Duration::from_micros(microseconds)
}

/// `Master_Down_Interval` (RFC 9568, section 6.1): three intervals and the
/// skew.
#[must_use]
pub fn down_interval(priority: Priority, interval: Interval) -> Duration {
    interval.duration() * 3 + skew(priority, interval)
}
