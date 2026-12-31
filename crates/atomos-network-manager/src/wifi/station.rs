// SPDX-License-Identifier: Apache-2.0

//! One card's Wi-Fi station, as a pure state machine: it is told what
//! `wpa_supplicant` said ([`Station::heard`]), the profile to join
//! ([`Station::join`]), a passphrase ([`Station::given`]) and the time
//! ([`Station::tick`]), and answers with what to ask of `wpa_supplicant`
//! ([`Command`]) and what to report ([`Report`]). It makes no call and reads
//! no clock: [`crate::wifi::driver`] does both, and its tests drive this
//! with every sequence.
//!
//! **Finding the network.** A profile's network is joined once an access
//! point of it is in range: its block is made from how those access points
//! are secured ([`crate::wifi::security::block`]). Until then the station
//! scans -- first on the frequencies the profile was last joined on, then
//! on every channel -- after 3 seconds and then 20 more each time, up to
//! 2 minutes, as NetworkManager does; a hidden network by its name.
//!
//! **A passphrase refused** (`wpa_supplicant` 2.10 has no `PskMismatch`
//! signal, research protocols strand section 6.4): an attempt counts as
//! refused where it reached the four-way handshake and ended with reason
//! 2 or 15 (the handshake failed or timed out, from either side), or where
//! it ended in authentication after the access point answered SAE with
//! status 1 or 15 (unspecified failure, challenge failure) -- 2.10 says
//! that status with the state it ended in, in one change, and the status
//! of a change is read before its state (decision 0243, point 5, from
//! the source). Two in a row
//! and the station leaves the network and says so once
//! ([`Report::PassphraseRefused`]); it tries the passphrase again after
//! [`RETRY`]'s first wait, doubling to its longest -- not sooner for the
//! radio switched off and on or the supplicant restarted -- until a new
//! one is given. A refusal can be forged from the air (a deauthentication
//! before management frames are protected), so the passphrase is never
//! dropped and the network never given up for good. An attempt that
//! failed otherwise resets the count; a local inactivity is no refusal.
//!
//! **Never stuck.** A join not completed within [`JOIN_TIMEOUT`] of being
//! asked -- however often `wpa_supplicant` tries again by itself -- is left
//! and the network looked for again; a network not joinable as its profile
//! asks -- a twin seen first, a forged beacon -- is said once and looked
//! for again, never waited on for good.
//!
//! **Roaming keeps the address.** A change of BSS within the network --
//! `wpa_supplicant`'s own roam, with or without a brief disconnection -- is
//! [`Report::Roamed`]: the network is the same, and its address, routes and
//! lease stay (research section 9.2). Only a disconnection that lasts
//! [`LOSS_GRACE`] is [`Report::Lost`] (NetworkManager waits 15 s too).

use std::collections::BTreeMap;
use std::time::Duration;

use atomos_serving::Backoff;

use crate::supplicant::Scan;
use crate::supplicant::elements;
use crate::supplicant::event::Event;
use crate::supplicant::network::{Block, KeyManagement, Passphrase};
use crate::supplicant::properties::{Bss, Interface, State};
use crate::wifi::security::{self, Proven, Security, Unjoinable, Wanted, Weakness};

/// The first scan's delay, and each next one's step.
pub const SCAN_INTERVAL: (Duration, Duration) = (Duration::from_secs(3), Duration::from_secs(20));

/// The longest wait between two scans while the network is not found.
pub const LONGEST_SCAN_INTERVAL: Duration = Duration::from_secs(120);

/// How long a disconnection is borne before the network counts as lost.
pub const LOSS_GRACE: Duration = Duration::from_secs(15);

/// How many attempts refused in a row prove the passphrase wrong.
pub const REFUSALS: u8 = 2;

/// How long a join may take before it counts as unanswered: the network
/// left, looked for again, and said once. A minute: long enough for 2.10's
/// own second attempt after a wrong passphrase -- the network held back
/// 10 s after the first refusal (`wpas_auth_failed`), scanned for, and
/// refused again in its four-way handshake -- to be said as the refusal it
/// is, not as a join unanswered.
pub const JOIN_TIMEOUT: Duration = Duration::from_secs(60);

/// The wait before a refused passphrase is tried again, and the longest
/// it doubles to: never blocked for good, never tried on in a loop.
pub const RETRY: (Duration, Duration) = (Duration::from_secs(60), Duration::from_secs(3600));

/// The most BSSs a station keeps: past it, a flood of beacons is passed over.
pub const MOST_BSSS: usize = 1024;

/// How long after the card's link was taken down and brought up for an
/// address its interface may stay disabled before the radio counts as
/// switched off: `wpa_supplicant` enables it again as it hears the link
/// up, within moments.
pub const READDRESS_GRACE: Duration = Duration::from_secs(10);

/// The reasons of a disconnection (IEEE 802.11-2020 table 9-49) that end a
/// four-way handshake a passphrase failed: previous authentication no
/// longer valid (2), four-way handshake timeout (15).
const HANDSHAKE_FAILED: [u32; 2] = [2, 15];

/// The statuses (table 9-50) SAE's exchange is refused with where the
/// password is not the access point's: unspecified failure (1), challenge
/// failure (15).
const SAE_REFUSED: [u32; 2] = [1, 15];

/// How many of the frequencies a profile was last joined on it keeps: a
/// network's access points within reach are rarely on more channels.
pub const REMEMBERED_FREQUENCIES: usize = 4;

/// A profile a station joins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    /// The network's SSID.
    pub ssid: Vec<u8>,
    /// Whether it hides its SSID.
    pub hidden: bool,
    /// Whether the plan declares it: SAE alone, by hash-to-element alone.
    pub declared: bool,
    /// What joining it proved -- a secret asked, SAE taken: the station
    /// raises it with each join.
    pub proven: Proven,
    /// Its passphrase, where it has one.
    pub passphrase: Option<Passphrase>,
    /// The frequencies it was last joined on, in MHz: scanned first.
    pub frequencies: Vec<u32>,
}

/// What to ask of `wpa_supplicant`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// A scan.
    Scan(Scan),
    /// The block joined, and nothing else.
    Join(Block),
    /// Nothing joined.
    Leave,
}

/// What the station reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Report {
    /// The network is joined: keys agreed, traffic may flow.
    Joined {
        /// The SSID.
        ssid: Vec<u8>,
        /// The access point's BSSID.
        bssid: [u8; 6],
        /// Its frequency, in MHz.
        frequency: u16,
        /// How its access point is secured.
        security: Security,
        /// How it was joined, as `wpa_supplicant` says (`CurrentAuthMode`),
        /// where it said so.
        management: Option<KeyManagement>,
    },
    /// Another access point of the same network: the address stays.
    Roamed {
        /// The new access point's BSSID.
        bssid: [u8; 6],
        /// Its frequency, in MHz.
        frequency: u16,
    },
    /// The network is lost: disconnected past the grace.
    Lost,
    /// The radio is off: the interface disabled (rfkill).
    Disabled,
    /// The network asks for a passphrase, and none is known.
    PassphraseNeeded {
        /// The SSID.
        ssid: Vec<u8>,
    },
    /// The passphrase was refused twice in a row: a new one is needed. It
    /// is tried again after [`RETRY`], doubling, until one is given.
    PassphraseRefused {
        /// The SSID.
        ssid: Vec<u8>,
    },
    /// The network cannot be joined as its profile asks.
    Unjoinable {
        /// The SSID.
        ssid: Vec<u8>,
        /// Why.
        why: Unjoinable,
    },
}

/// What the station knows of one BSS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// Its BSSID.
    pub bssid: [u8; 6],
    /// Its SSID, as last heard: empty for a hidden one not yet probed.
    pub ssid: Vec<u8>,
    /// Its frequency, in MHz.
    pub frequency: u16,
    /// Its signal, in dBm.
    pub signal: i16,
    /// How it is secured.
    pub security: Security,
    /// Whether it encrypts: what the security is read from again, with
    /// the elements, when either changes.
    pub privacy: bool,
    /// Its information elements.
    pub elements: Vec<u8>,
}

impl Seen {
    /// A BSS first heard with `bss`.
    fn new(bss: &Bss) -> Self {
        let mut seen = Self {
            bssid: [0; 6],
            ssid: Vec::new(),
            frequency: 0,
            signal: 0,
            security: Security::Open,
            privacy: false,
            elements: Vec::new(),
        };
        seen.update(bss);
        seen
    }

    /// What changed of it taken in.
    fn update(&mut self, bss: &Bss) {
        if let Some(bssid) = bss.bssid {
            self.bssid = bssid;
        }
        if let Some(ssid) = &bss.ssid {
            self.ssid.clone_from(ssid);
        }
        if let Some(frequency) = bss.frequency {
            self.frequency = frequency;
        }
        if let Some(signal) = bss.signal {
            self.signal = signal;
        }
        if let Some(privacy) = bss.privacy {
            self.privacy = privacy;
        }
        if let Some(elements) = &bss.elements {
            self.elements.clone_from(elements);
        }
        self.security = elements::read(&self.elements)
            .map_or(Security::Refused(Weakness::Unreadable), |elements| {
                Security::of(self.privacy, &elements)
            });
    }
}

/// A network in range, as a person chooses one: its access points
/// together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Network {
    /// Its SSID.
    pub ssid: Vec<u8>,
    /// How its strongest access point is secured.
    pub security: Security,
    /// Its strongest access point's signal, in dBm.
    pub signal: i16,
    /// That access point's frequency, in MHz.
    pub frequency: u16,
    /// How many access points of it are in range.
    pub access_points: usize,
}

/// Where the station is. Each phase holds what is true in it alone, and
/// nothing beside it means something in some phases only: a handler takes
/// the phase by value and returns the next (CONTRIBUTING §7a rule 17).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
enum Phase {
    /// No profile, or its network not yet looked for.
    #[default]
    Idle,
    /// Looking for the network.
    Searching(Search),
    /// Told `wpa_supplicant` to join.
    Joining(Attempt),
    /// Joined, this BSS.
    Joined {
        /// The BSS.
        bss: String,
    },
    /// Disconnected while joined, since this time.
    Lost {
        /// When.
        since: Duration,
        /// The BSS it was joined to.
        bss: String,
    },
    /// Waiting for a passphrase: the network asks one `wpa_supplicant` lacks.
    PassphraseAwaited,
    /// A refused passphrase held back until this time.
    BackingOff {
        /// When it is tried again.
        until: Duration,
    },
    /// The radio is off.
    Disabled,
}

impl Phase {
    /// Whether the network is held -- joined, or disconnected within the
    /// grace, its address kept --: what leaving it says lost.
    const fn associated(&self) -> bool {
        matches!(self, Self::Joined { .. } | Self::Lost { .. })
    }
}

/// A search for the network: the next scan's time, and the wait after it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Search {
    /// When to scan next.
    next: Duration,
    /// The wait after it.
    interval: Duration,
    /// What each later scan asks: every channel.
    scan: Scan,
}

impl Search {
    /// A search started at `now`, its later scans asking `scan`.
    fn started(now: Duration, scan: Scan) -> Self {
        Self {
            next: now + SCAN_INTERVAL.0,
            interval: SCAN_INTERVAL.0 + SCAN_INTERVAL.1,
            scan,
        }
    }

    /// The search after a scan made at `now`: the wait grown by a step, to
    /// its longest.
    fn scanned(self, now: Duration) -> Self {
        Self {
            next: now + self.interval,
            interval: (self.interval + SCAN_INTERVAL.1).min(LONGEST_SCAN_INTERVAL),
            scan: self.scan,
        }
    }
}

/// One attempt to join, as far as it got.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Attempt {
    /// The SSID of the network it joins.
    ssid: Vec<u8>,
    /// The key managements its block names.
    managements: Vec<KeyManagement>,
    /// When it counts as unanswered.
    until: Duration,
    /// The scan the network is looked for with again, where it is not
    /// joined.
    scan: Scan,
    /// Whether it reached the four-way handshake.
    handshake: bool,
    /// Whether it got past authentication.
    associated: bool,
    /// The last status an authentication was refused with in it.
    refused_with: Option<i32>,
    /// The reason of the last disconnection in it.
    reason: Option<i32>,
    /// Whether `wpa_supplicant` ever left the disconnected states in it.
    started: bool,
}

impl Attempt {
    /// The attempt `wpa_supplicant` makes next by itself, watched afresh by
    /// the deadline of the join asked.
    fn renewed(self) -> Self {
        Self {
            ssid: self.ssid,
            managements: self.managements,
            until: self.until,
            scan: self.scan,
            ..Self::default()
        }
    }
}

/// What `wpa_supplicant` last said of the card's interface, whatever the
/// station's phase.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Supplicant {
    /// Its state.
    state: State,
    /// The BSS it is on (`CurrentBSS`).
    bss: Option<String>,
    /// How the network it is on authenticates (`CurrentAuthMode`).
    auth_mode: Option<KeyManagement>,
}

impl Supplicant {
    /// An interface that has said nothing.
    const fn new() -> Self {
        Self {
            state: State::Disconnected,
            bss: None,
            auth_mode: None,
        }
    }
}

/// What the station knows beyond its phase, each item meaningful in every
/// phase. Its handlers take the phase as a value and return the next, so
/// that none reads the phase but the one it is given.
#[derive(Debug, Clone)]
struct Knowledge {
    profile: Option<Profile>,
    bsss: BTreeMap<String, Seen>,
    supplicant: Supplicant,
    /// The attempts refused in a row.
    refusals: u8,
    /// The waits after the profile's passphrase was refused: [`RETRY`]'s
    /// first, doubled with each refusal more, its longest at most -- a run
    /// until a passphrase is given, the profile told anew or the network
    /// joined.
    refused: Backoff,
    /// Where the passphrase was refused, while that run lasts: when it is
    /// tried again.
    retry_at: Option<Duration>,
    /// Why the network was last said unjoinable: said once.
    said: Option<Unjoinable>,
    /// Until when the card's link, taken down and up for an address, may
    /// leave the interface disabled: no radio switched off until then.
    readdressing: Option<Duration>,
    now: Duration,
    scanned_targeted: bool,
}

/// One card's station.
#[derive(Debug, Clone)]
pub struct Station {
    phase: Phase,
    knowledge: Knowledge,
}

impl Default for Station {
    fn default() -> Self {
        Self::new()
    }
}

impl Station {
    /// A station with no profile, knowing no BSS.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            phase: Phase::Idle,
            knowledge: Knowledge {
                profile: None,
                bsss: BTreeMap::new(),
                supplicant: Supplicant::new(),
                refusals: 0,
                refused: Backoff::new(RETRY.0, RETRY.1),
                retry_at: None,
                said: None,
                readdressing: None,
                now: Duration::ZERO,
                scanned_targeted: false,
            },
        }
    }

    /// The BSSs it knows, by their paths.
    #[must_use]
    pub const fn bsss(&self) -> &BTreeMap<String, Seen> {
        &self.knowledge.bsss
    }

    /// The profile joined, with what the station learnt of it -- its last
    /// frequencies, and whether it was joined by SAE -- for its keeper to
    /// keep: a profile told anew is taken as it is told.
    #[must_use]
    pub const fn profile(&self) -> Option<&Profile> {
        self.knowledge.profile.as_ref()
    }

    /// The networks in range, strongest first: what a person chooses from.
    /// A hidden network not yet probed is none, and an access point of a
    /// refused security is listed as refused.
    #[must_use]
    pub fn networks(&self) -> Vec<Network> {
        let mut networks: BTreeMap<&[u8], Network> = BTreeMap::new();
        for seen in self
            .knowledge
            .bsss
            .values()
            .filter(|seen| !seen.ssid.iter().all(|byte| *byte == 0))
        {
            let network = networks.entry(&seen.ssid).or_insert_with(|| Network {
                ssid: seen.ssid.clone(),
                security: seen.security.clone(),
                signal: seen.signal,
                frequency: seen.frequency,
                access_points: 0,
            });
            network.access_points += 1;
            if seen.signal > network.signal {
                network.signal = seen.signal;
                network.frequency = seen.frequency;
                network.security = seen.security.clone();
            }
        }
        let mut networks: Vec<Network> = networks.into_values().collect();
        networks.sort_by(|a, b| b.signal.cmp(&a.signal).then_with(|| a.ssid.cmp(&b.ssid)));
        networks
    }

    /// When the station wants to be told the time next: `None` where it
    /// waits for `wpa_supplicant` alone.
    #[must_use]
    pub fn wake(&self) -> Option<Duration> {
        let phase = match &self.phase {
            Phase::Searching(search) => Some(search.next),
            Phase::Lost { since, .. } => Some(*since + LOSS_GRACE),
            Phase::Joining(attempt) => Some(attempt.until),
            Phase::BackingOff { until } => Some(*until),
            Phase::Idle | Phase::Joined { .. } | Phase::PassphraseAwaited | Phase::Disabled => None,
        };
        phase.into_iter().chain(self.knowledge.readdressing).min()
    }

    /// Whether the radio is off: the interface disabled (rfkill).
    #[must_use]
    pub fn disabled(&self) -> bool {
        self.phase == Phase::Disabled
    }

    /// `profile` joined from now on, or none: what was joined left. A
    /// profile told anew starts afresh -- its passphrase tried at once, what
    /// was said of it said again -- so its keeper tells it again only what
    /// changed, with what the station learnt ([`Station::profile`]).
    pub fn join(&mut self, profile: Option<Profile>, now: Duration) -> (Vec<Command>, Vec<Report>) {
        self.step(now, |knowledge, phase, commands, reports| {
            knowledge.join(phase, profile, commands, reports)
        })
    }

    /// A new passphrase for the profile: tried at once where the network is
    /// not joined, and at the next join where it is.
    pub fn given(&mut self, passphrase: Passphrase, now: Duration) -> (Vec<Command>, Vec<Report>) {
        self.step(now, |knowledge, phase, commands, reports| {
            knowledge.given(phase, passphrase, commands, reports)
        })
    }

    /// The card given an address at `now` -- a network's, or a random one
    /// -- its link taken down and brought up for it: the interface disabled
    /// within [`READDRESS_GRACE`] is no radio switched off, whatever is
    /// asked or heard meanwhile; one still disabled when it ends is.
    pub const fn readdressed(&mut self, now: Duration) {
        self.knowledge.readdressing = Some(now.saturating_add(READDRESS_GRACE));
    }

    /// `wpa_supplicant`'s interface for the card, made (again): the profile
    /// looked for in it.
    pub fn attached(&mut self, now: Duration) -> (Vec<Command>, Vec<Report>) {
        self.step(now, Knowledge::attached)
    }

    /// The time is `now`: a scan due made, a grace past ended, a join
    /// unanswered left, a refused passphrase tried again.
    pub fn tick(&mut self, now: Duration) -> (Vec<Command>, Vec<Report>) {
        self.step(now, Knowledge::tick)
    }

    /// What `wpa_supplicant` said, taken in.
    pub fn heard(&mut self, event: &Event, now: Duration) -> (Vec<Command>, Vec<Report>) {
        self.step(now, |knowledge, phase, commands, reports| {
            knowledge.heard(phase, event, commands, reports)
        })
    }

    /// One step at `now`: the phase taken out, handed to `handler` by value,
    /// and the phase it returns put in its place.
    fn step(
        &mut self,
        now: Duration,
        handler: impl FnOnce(&mut Knowledge, Phase, &mut Vec<Command>, &mut Vec<Report>) -> Phase,
    ) -> (Vec<Command>, Vec<Report>) {
        self.knowledge.now = now;
        let (mut commands, mut reports) = (Vec::new(), Vec::new());
        let phase = std::mem::take(&mut self.phase);
        self.phase = handler(&mut self.knowledge, phase, &mut commands, &mut reports);
        (commands, reports)
    }
}

impl Knowledge {
    /// `profile` told: what was joined left, and its network looked for
    /// afresh unless the radio is off.
    fn join(
        &mut self,
        phase: Phase,
        profile: Option<Profile>,
        commands: &mut Vec<Command>,
        reports: &mut Vec<Report>,
    ) -> Phase {
        self.profile = profile;
        self.refusals = 0;
        self.forgiven();
        self.said = None;
        self.supplicant.auth_mode = None;
        self.scanned_targeted = false;
        commands.push(Command::Leave);
        if phase.associated() {
            reports.push(Report::Lost);
        }
        if phase == Phase::Disabled {
            return phase;
        }
        self.find(None, commands, reports)
    }

    /// A passphrase given: tried at once where the network is not joined.
    fn given(
        &mut self,
        phase: Phase,
        passphrase: Passphrase,
        commands: &mut Vec<Command>,
        reports: &mut Vec<Report>,
    ) -> Phase {
        let Some(profile) = &mut self.profile else {
            return phase;
        };
        profile.passphrase = Some(passphrase);
        self.refusals = 0;
        self.forgiven();
        self.said = None;
        match phase {
            Phase::Joining(_) => {
                // A join under way is left first: `wpa_supplicant` would
                // otherwise go on with its block under whichever address
                // the card is given next.
                commands.push(Command::Leave);
                self.find(None, commands, reports)
            }
            Phase::PassphraseAwaited | Phase::BackingOff { .. } | Phase::Searching(_) => {
                self.find(None, commands, reports)
            }
            Phase::Idle | Phase::Joined { .. } | Phase::Lost { .. } | Phase::Disabled => phase,
        }
    }

    /// The interface made (again): the network looked for where the station
    /// was idle.
    fn attached(
        &mut self,
        phase: Phase,
        commands: &mut Vec<Command>,
        reports: &mut Vec<Report>,
    ) -> Phase {
        match phase {
            Phase::Idle => self.find(None, commands, reports),
            Phase::Searching(_)
            | Phase::Joining(_)
            | Phase::Joined { .. }
            | Phase::Lost { .. }
            | Phase::PassphraseAwaited
            | Phase::BackingOff { .. }
            | Phase::Disabled => phase,
        }
    }

    /// The time is `self.now`: what is due done.
    fn tick(
        &mut self,
        phase: Phase,
        commands: &mut Vec<Command>,
        reports: &mut Vec<Report>,
    ) -> Phase {
        let now = self.now;
        if self.readdressing.is_some_and(|until| now >= until) {
            self.readdressing = None;
            if self.supplicant.state == State::InterfaceDisabled {
                // Disabled since the card was given its address, and never
                // enabled again: the radio is off.
                return self.switched_off(&phase, commands, reports);
            }
        }
        match phase {
            Phase::Searching(search) if now >= search.next => {
                commands.push(Command::Scan(search.scan.clone()));
                Phase::Searching(search.scanned(now))
            }
            Phase::Lost { since, .. } if now >= since + LOSS_GRACE => {
                // `wpa_supplicant` holds the block still: taken away, so
                // that it joins nothing the station does not watch.
                reports.push(Report::Lost);
                commands.push(Command::Leave);
                self.supplicant.bss = None;
                self.find(None, commands, reports)
            }
            Phase::Joining(attempt) if now >= attempt.until => {
                commands.push(Command::Leave);
                self.say(&attempt.ssid, Unjoinable::Unanswered, reports);
                Phase::Searching(Search::started(now, attempt.scan))
            }
            Phase::BackingOff { until } if now >= until => self.find(None, commands, reports),
            // Nothing due.
            phase => phase,
        }
    }

    /// What `wpa_supplicant` said, taken in.
    fn heard(
        &mut self,
        phase: Phase,
        event: &Event,
        commands: &mut Vec<Command>,
        reports: &mut Vec<Report>,
    ) -> Phase {
        match event {
            Event::Owner(_) | Event::InterfaceRemoved { .. } => {
                // The supplicant, or its interface, went: everything it held
                // with it. The driver makes the interface again and tells
                // the station the profile anew.
                self.bsss.clear();
                self.supplicant = Supplicant::new();
                self.said = None;
                self.readdressing = None;
                if phase.associated() {
                    reports.push(Report::Lost);
                }
                if phase == Phase::Disabled {
                    phase
                } else {
                    Phase::Idle
                }
            }
            Event::BssAdded {
                bss, properties, ..
            } => {
                // An ad-hoc or mesh station of the same name is no access
                // point of the network.
                let infrastructure = properties
                    .mode
                    .as_deref()
                    .is_none_or(|mode| mode == "infrastructure");
                if infrastructure && (self.bsss.len() < MOST_BSSS || self.bsss.contains_key(bss)) {
                    self.bsss.insert(bss.clone(), Seen::new(properties));
                }
                phase
            }
            Event::BssChanged { bss, change } => {
                if let Some(seen) = self.bsss.get_mut(bss) {
                    seen.update(change);
                }
                self.roamed(phase, reports)
            }
            Event::BssRemoved { bss, .. } => {
                self.bsss.remove(bss);
                phase
            }
            Event::ScanDone { .. } => match phase {
                Phase::Searching(search) => self.find(Some(search), commands, reports),
                Phase::Idle
                | Phase::Joining(_)
                | Phase::Joined { .. }
                | Phase::Lost { .. }
                | Phase::PassphraseAwaited
                | Phase::BackingOff { .. }
                | Phase::Disabled => phase,
            },
            Event::NetworkRequest { .. } => {
                // A block always carries what its network asks: a request
                // means the supplicant lacks the secret it holds.
                let Some(profile) = &self.profile else {
                    return phase;
                };
                commands.push(Command::Leave);
                if phase.associated() {
                    reports.push(Report::Lost);
                }
                reports.push(Report::PassphraseNeeded {
                    ssid: profile.ssid.clone(),
                });
                Phase::PassphraseAwaited
            }
            Event::Interface { change, .. } => {
                self.interface_changed(phase, change, commands, reports)
            }
        }
    }

    /// What changed of the interface, taken in: its BSS and authentication
    /// noted, the attempt's refusal and reason kept, a state entered, and
    /// what a join proved of the profile learnt.
    fn interface_changed(
        &mut self,
        mut phase: Phase,
        change: &Interface,
        commands: &mut Vec<Command>,
        reports: &mut Vec<Report>,
    ) -> Phase {
        if let Some(current) = &change.current_bss {
            self.supplicant.bss.clone_from(current);
        }
        if let Some(word) = &change.current_auth_mode {
            self.supplicant.auth_mode = KeyManagement::of_auth_mode(word);
        }
        if let Phase::Joining(attempt) = &mut phase {
            if change.auth_status_code.is_some() {
                attempt.refused_with = change.auth_status_code;
            }
            if change.disconnect_reason.is_some() {
                attempt.reason = change.disconnect_reason;
            }
        }
        let phase = match change.state {
            Some(state) => self.entered(phase, state, commands, reports),
            None => self.roamed(phase, reports),
        };
        if let (Phase::Joined { .. }, Some(management), Some(profile)) =
            (&phase, self.supplicant.auth_mode, &mut self.profile)
        {
            let learnt = if management.is_sae() {
                Proven::Sae
            } else if management.is_psk() {
                Proven::Secret
            } else {
                Proven::Nothing
            };
            profile.proven = profile.proven.max(learnt);
        }
        phase
    }

    /// `wpa_supplicant`'s interface entered `state`.
    fn entered(
        &mut self,
        phase: Phase,
        state: State,
        commands: &mut Vec<Command>,
        reports: &mut Vec<Report>,
    ) -> Phase {
        let before = std::mem::replace(&mut self.supplicant.state, state);
        if state == State::InterfaceDisabled
            && self.readdressing.is_some_and(|until| self.now < until)
        {
            // The card's link taken down for an address -- one of several,
            // perhaps, heard late --: what the station does goes on once it
            // is up, and a radio switched off is found when the grace ends.
            return phase;
        }
        if state == State::InterfaceDisabled {
            return self.switched_off(&phase, commands, reports);
        }
        match phase {
            Phase::Disabled => {
                if self.profile.is_none() {
                    return Phase::Idle;
                }
                commands.push(Command::Leave);
                self.find(None, commands, reports)
            }
            Phase::Joining(mut attempt) => {
                attempt.started |= state.is_joining();
                attempt.handshake |= state == State::FourWayHandshake;
                attempt.associated |= matches!(state, State::Associating | State::Associated)
                    || state == State::FourWayHandshake;
                if state == State::Completed {
                    // A completion on another network's BSS -- an earlier
                    // block's, said late -- leaves the attempt as it is.
                    self.joined(attempt, reports)
                } else if attempt.started && before.is_joining() && !state.is_joining() {
                    self.failed(attempt, commands, reports)
                } else {
                    Phase::Joining(attempt)
                }
            }
            Phase::Joined { bss } => {
                if state == State::Completed {
                    self.roamed(Phase::Joined { bss }, reports)
                } else if state.is_joining() {
                    Phase::Joined { bss }
                } else {
                    // `wpa_supplicant` may say the disconnection and its
                    // scan in one change: either ends the association.
                    Phase::Lost {
                        since: self.now,
                        bss,
                    }
                }
            }
            Phase::Lost { since, bss } => {
                if state != State::Completed {
                    return Phase::Lost { since, bss };
                }
                // Joined again, within the grace: the same network, its
                // address kept, whichever of its access points it is.
                let bss = self.supplicant.bss.clone().unwrap_or_default();
                if let Some(seen) = self.bsss.get(&bss) {
                    reports.push(Report::Roamed {
                        bssid: seen.bssid,
                        frequency: seen.frequency,
                    });
                }
                Phase::Joined { bss }
            }
            Phase::Idle
            | Phase::Searching(_)
            | Phase::PassphraseAwaited
            | Phase::BackingOff { .. } => phase,
        }
    }

    /// The radio switched off: the network lost, and any block left, so
    /// that `wpa_supplicant` joins nothing by itself -- under the address
    /// of the network it held -- once the radio is on again, before the
    /// station is told.
    fn switched_off(
        &mut self,
        phase: &Phase,
        commands: &mut Vec<Command>,
        reports: &mut Vec<Report>,
    ) -> Phase {
        self.said = None;
        if phase.associated() {
            reports.push(Report::Lost);
        }
        if phase.associated() || matches!(phase, Phase::Joining(_)) {
            commands.push(Command::Leave);
        }
        if *phase != Phase::Disabled {
            reports.push(Report::Disabled);
        }
        self.supplicant.bss = None;
        Phase::Disabled
    }

    /// The attempt joined, where the BSS joined is one of the profile's
    /// network, joined as the attempt's block asks -- not what an earlier
    /// block joined, said late: said, with the BSS. Otherwise the attempt
    /// goes on.
    fn joined(&mut self, attempt: Attempt, reports: &mut Vec<Report>) -> Phase {
        let bss = self.supplicant.bss.clone().unwrap_or_default();
        let (Some(seen), Some(profile)) = (self.bsss.get(&bss), &mut self.profile) else {
            return Phase::Joining(attempt);
        };
        let asked = &attempt.managements;
        let fits = self.supplicant.auth_mode.map_or_else(
            || fits(&seen.security, asked),
            |management| asked.contains(&management),
        );
        if seen.ssid != profile.ssid || !fits {
            return Phase::Joining(attempt);
        }
        reports.push(Report::Joined {
            ssid: profile.ssid.clone(),
            bssid: seen.bssid,
            frequency: seen.frequency,
            security: seen.security.clone(),
            management: self.supplicant.auth_mode,
        });
        // Joined by a block that asks a secret -- what the access point
        // announces can be forged, the block is the station's own: never
        // without one from now on.
        if attempt
            .managements
            .iter()
            .all(|management| management.is_psk() || management.is_sae())
        {
            profile.proven = profile.proven.max(Proven::Secret);
        }
        let frequency = u32::from(seen.frequency);
        profile.frequencies.retain(|known| *known != frequency);
        profile.frequencies.insert(0, frequency);
        profile.frequencies.truncate(REMEMBERED_FREQUENCIES);
        self.refusals = 0;
        self.forgiven();
        self.said = None;
        Phase::Joined { bss }
    }

    /// Where joined, whether `wpa_supplicant` moved to another BSS of the
    /// network: a roam, said.
    fn roamed(&self, phase: Phase, reports: &mut Vec<Report>) -> Phase {
        let bss = match (phase, &self.supplicant.bss) {
            (Phase::Joined { bss }, Some(current))
                if *current != bss && self.supplicant.state == State::Completed =>
            {
                if let Some(seen) = self.bsss.get(current) {
                    reports.push(Report::Roamed {
                        bssid: seen.bssid,
                        frequency: seen.frequency,
                    });
                }
                current.clone()
            }
            (Phase::Joined { bss }, _) => bss,
            (phase, _) => return phase,
        };
        Phase::Joined { bss }
    }

    /// An attempt that ended without joining: a refusal counted, or the
    /// count reset.
    fn failed(
        &mut self,
        attempt: Attempt,
        commands: &mut Vec<Command>,
        reports: &mut Vec<Report>,
    ) -> Phase {
        let handshake_failed = attempt.handshake
            && attempt
                .reason
                .is_some_and(|reason| HANDSHAKE_FAILED.contains(&reason.unsigned_abs()));
        let sae_refused = !attempt.associated
            && attempt
                .refused_with
                .is_some_and(|status| SAE_REFUSED.contains(&status.unsigned_abs()));
        if handshake_failed || sae_refused {
            self.refusals += 1;
        } else {
            self.refusals = 0;
        }
        if self.refusals < REFUSALS {
            // `wpa_supplicant` tries again by itself: the next attempt is
            // watched afresh, by the deadline of the join asked -- an
            // access point that refuses every association would otherwise
            // hold the station joining for ever.
            return Phase::Joining(attempt.renewed());
        }
        // Said once, and tried again only after a wait that doubles -- not
        // sooner for the radio switched off and on or the supplicant
        // restarted -- until a passphrase is given anew: refusals can be
        // forged, so the passphrase is never dropped.
        self.refusals = 0;
        if self.retry_at.is_none() {
            reports.push(Report::PassphraseRefused { ssid: attempt.ssid });
        }
        let at = self.now + self.refused.failed();
        self.retry_at = Some(at);
        commands.push(Command::Leave);
        Phase::BackingOff { until: at }
    }

    /// The run of refusals ended: the passphrase is tried as soon as the
    /// network is in range.
    fn forgiven(&mut self) {
        self.refused.succeeded();
        self.retry_at = None;
    }

    /// The profile's network looked for among the BSSs known: joined where
    /// in range, scanned for where not -- `search`, the one under way, kept
    /// where there is one.
    fn find(
        &mut self,
        search: Option<Search>,
        commands: &mut Vec<Command>,
        reports: &mut Vec<Report>,
    ) -> Phase {
        let Some(profile) = &self.profile else {
            return search.map_or(Phase::Idle, Phase::Searching);
        };
        if let Some(at) = self.retry_at
            && self.now < at
        {
            return Phase::BackingOff { until: at };
        }
        let mut seen: Vec<&Seen> = self
            .bsss
            .values()
            .filter(|seen| seen.ssid == profile.ssid)
            .collect();
        seen.sort_by_key(|seen| std::cmp::Reverse(seen.signal));
        let securities: Vec<&Security> = seen.iter().map(|seen| &seen.security).collect();
        let wanted = Wanted {
            ssid: &profile.ssid,
            hidden: profile.hidden,
            declared: profile.declared,
            proven: profile.proven,
            passphrase: profile.passphrase.as_ref(),
        };
        let first = scan_for(profile, !self.scanned_targeted);
        let later = scan_for(profile, false);
        let ssid = profile.ssid.clone();
        match security::block(&wanted, &securities) {
            Ok(block) => {
                let managements = block.key_management().to_vec();
                commands.push(Command::Join(block));
                self.supplicant.auth_mode = None;
                Phase::Joining(Attempt {
                    ssid,
                    managements,
                    until: self.now + JOIN_TIMEOUT,
                    scan: later,
                    ..Attempt::default()
                })
            }
            Err(why) => {
                // Absent, or not joinable as the profile asks -- a
                // passphrase needed included --: looked for again, each
                // reason but absence said once; a twin seen first, or a
                // beacon forged, never stops the search.
                if why != Unjoinable::Absent {
                    self.say(&ssid, why, reports);
                }
                if let Some(search) = search {
                    return Phase::Searching(search);
                }
                commands.push(Command::Scan(first));
                self.scanned_targeted = true;
                Phase::Searching(Search::started(self.now, later))
            }
        }
    }

    /// `why` the network `ssid` is not joined, said where it was not said
    /// last: a passphrase needed as [`Report::PassphraseNeeded`].
    fn say(&mut self, ssid: &[u8], why: Unjoinable, reports: &mut Vec<Report>) {
        if self.said.as_ref() == Some(&why) {
            return;
        }
        reports.push(if why == Unjoinable::NeedsPassphrase {
            Report::PassphraseNeeded {
                ssid: ssid.to_vec(),
            }
        } else {
            Report::Unjoinable {
                ssid: ssid.to_vec(),
                why: why.clone(),
            }
        });
        self.said = Some(why);
    }
}

/// Whether a BSS secured as `security` is joined by one of `managements`.
fn fits(security: &Security, managements: &[KeyManagement]) -> bool {
    match security {
        Security::Open => managements.contains(&KeyManagement::None),
        Security::Owe | Security::OweTransition(_) => managements.contains(&KeyManagement::Owe),
        Security::Personal(personal) => personal
            .managements
            .iter()
            .any(|management| managements.contains(management)),
        Security::Enterprise | Security::Refused(_) => false,
    }
}

/// The scan `profile`'s network is looked for with: on its last
/// frequencies where `targeted`, else on every channel; by its name where
/// hidden.
fn scan_for(profile: &Profile, targeted: bool) -> Scan {
    Scan {
        ssids: if profile.hidden {
            vec![profile.ssid.clone()]
        } else {
            Vec::new()
        },
        frequencies: if targeted {
            profile.frequencies.clone()
        } else {
            Vec::new()
        },
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Attempt, Command, Phase, Profile, Report, Search, Seen, Station, Supplicant};
    use crate::supplicant::Scan;
    use crate::supplicant::event::Event;
    use crate::supplicant::network::{KeyManagement, Passphrase};
    use crate::supplicant::properties::{Bss, Interface, State};
    use crate::wifi::security::{Proven, Security};

    /// The access point of the table's network the station joins, open, by
    /// its path.
    const BSS: &str = "/fi/w1/wpa_supplicant1/Interfaces/0/BSSs/1";

    /// Another access point of the same network, which a roam moves to.
    const OTHER: &str = "/fi/w1/wpa_supplicant1/Interfaces/0/BSSs/2";

    /// The time every event but the late tick comes at: before every
    /// deadline of the phases below.
    const EARLY: Duration = Duration::from_secs(6);

    /// The time of the late tick: past every deadline and every wait.
    const LATE: Duration = Duration::from_secs(4000);

    /// The open network "home", its profile holding no passphrase.
    fn home() -> Profile {
        Profile {
            ssid: b"home".to_vec(),
            hidden: false,
            declared: false,
            proven: Proven::Nothing,
            passphrase: None,
            frequencies: Vec::new(),
        }
    }

    /// The station in `phase`, knowing the profile and its access point in
    /// range, with what `wpa_supplicant` says in that phase.
    fn in_phase(phase: Phase) -> Station {
        let mut station = Station::new();
        let knowledge = &mut station.knowledge;
        knowledge.profile = Some(home());
        for (path, last) in [(BSS, 1), (OTHER, 2)] {
            knowledge.bsss.insert(
                path.to_owned(),
                Seen {
                    bssid: [2, 0, 0, 0, 0, last],
                    ssid: b"home".to_vec(),
                    frequency: 2412,
                    signal: -40 - i16::from(last),
                    security: Security::Open,
                    privacy: false,
                    elements: Vec::new(),
                },
            );
        }
        knowledge.supplicant = match &phase {
            Phase::Joining(_) => Supplicant {
                state: State::Associating,
                ..Supplicant::new()
            },
            Phase::Joined { .. } => Supplicant {
                state: State::Completed,
                bss: Some(BSS.to_owned()),
                auth_mode: None,
            },
            Phase::Disabled => Supplicant {
                state: State::InterfaceDisabled,
                ..Supplicant::new()
            },
            Phase::Idle
            | Phase::Searching(_)
            | Phase::Lost { .. }
            | Phase::PassphraseAwaited
            | Phase::BackingOff { .. } => Supplicant::new(),
        };
        if let Phase::BackingOff { until } = phase {
            // One refusal of the run, which waited the first wait.
            knowledge.refused.failed();
            knowledge.retry_at = Some(until);
        }
        station.phase = phase;
        station
    }

    /// Every phase the type admits, one of each.
    fn phases() -> [(&'static str, Phase); 8] {
        [
            ("idle", Phase::Idle),
            (
                "searching",
                Phase::Searching(Search {
                    next: Duration::from_secs(10),
                    interval: Duration::from_secs(23),
                    scan: Scan::default(),
                }),
            ),
            (
                "joining",
                Phase::Joining(Attempt {
                    ssid: b"home".to_vec(),
                    managements: vec![KeyManagement::None],
                    until: Duration::from_secs(70),
                    started: true,
                    ..Attempt::default()
                }),
            ),
            (
                "joined",
                Phase::Joined {
                    bss: BSS.to_owned(),
                },
            ),
            (
                "lost",
                Phase::Lost {
                    since: Duration::from_secs(5),
                    bss: BSS.to_owned(),
                },
            ),
            ("awaiting", Phase::PassphraseAwaited),
            (
                "backoff",
                Phase::BackingOff {
                    until: Duration::from_secs(70),
                },
            ),
            ("disabled", Phase::Disabled),
        ]
    }

    /// The phase's name in the table.
    const fn name(phase: &Phase) -> &'static str {
        match phase {
            Phase::Idle => "idle",
            Phase::Searching(_) => "searching",
            Phase::Joining(_) => "joining",
            Phase::Joined { .. } => "joined",
            Phase::Lost { .. } => "lost",
            Phase::PassphraseAwaited => "awaiting",
            Phase::BackingOff { .. } => "backoff",
            Phase::Disabled => "disabled",
        }
    }

    /// A change of the interface into `state`, on the table's access point.
    fn entered(state: State) -> Event {
        on(Some(state), BSS)
    }

    /// A change of the interface into `state`, where one is said, on the
    /// access point `bss`.
    fn on(state: Option<State>, bss: &str) -> Event {
        Event::Interface {
            path: INTERFACE.to_owned(),
            change: Interface {
                state,
                current_bss: Some(Some(bss.to_owned())),
                ..Interface::default()
            },
        }
    }

    /// The card given an address at the table's moment, its interface
    /// disabled as its link goes down for it.
    fn readdressed(station: &mut Station) -> Told {
        station.readdressed(EARLY);
        station.heard(&entered(State::InterfaceDisabled), EARLY)
    }

    /// What a station asked and said.
    type Told = (Vec<Command>, Vec<Report>);

    /// An event told to a station.
    type Tell = fn(&mut Station) -> Told;

    /// The path of the card's interface.
    const INTERFACE: &str = "/fi/w1/wpa_supplicant1/Interfaces/0";

    /// Every event the table tells, by its name.
    fn events() -> [(&'static str, Tell); 20] {
        [
            ("early", |station| station.tick(EARLY)),
            ("late", |station| station.tick(LATE)),
            ("completed", |station| {
                station.heard(&entered(State::Completed), EARLY)
            }),
            ("disconnected", |station| {
                station.heard(&entered(State::Disconnected), EARLY)
            }),
            ("radio off", |station| {
                station.heard(&entered(State::InterfaceDisabled), EARLY)
            }),
            ("asked", |station| {
                let request = Event::NetworkRequest {
                    path: INTERFACE.to_owned(),
                    network: format!("{INTERFACE}/Networks/0"),
                    field: "PSK_PASSPHRASE".to_owned(),
                };
                station.heard(&request, EARLY)
            }),
            ("gone", |station| station.heard(&Event::Owner(None), EARLY)),
            ("scan done", |station| {
                let done = Event::ScanDone {
                    path: INTERFACE.to_owned(),
                    success: true,
                };
                station.heard(&done, EARLY)
            }),
            ("profile", |station| station.join(Some(home()), EARLY)),
            ("given", |station| {
                station.given(Passphrase::new("twelve letters".to_owned()), EARLY)
            }),
            ("attached", |station| station.attached(EARLY)),
            ("roamed", |station| {
                station.heard(&on(Some(State::Completed), OTHER), EARLY)
            }),
            ("moved", |station| station.heard(&on(None, OTHER), EARLY)),
            ("associating", |station| {
                station.heard(&entered(State::Associating), EARLY)
            }),
            ("bss added", |station| {
                let added = Event::BssAdded {
                    path: INTERFACE.to_owned(),
                    bss: format!("{INTERFACE}/BSSs/3"),
                    properties: Bss::default(),
                };
                station.heard(&added, EARLY)
            }),
            ("bss changed", |station| {
                let changed = Event::BssChanged {
                    bss: BSS.to_owned(),
                    change: Bss {
                        signal: Some(-70),
                        ..Bss::default()
                    },
                };
                station.heard(&changed, EARLY)
            }),
            ("bss removed", |station| {
                let removed = Event::BssRemoved {
                    path: INTERFACE.to_owned(),
                    bss: BSS.to_owned(),
                };
                station.heard(&removed, EARLY)
            }),
            ("removed", |station| {
                let removed = Event::InterfaceRemoved {
                    path: INTERFACE.to_owned(),
                };
                station.heard(&removed, EARLY)
            }),
            ("readdressed", readdressed),
            ("readdressed long", |station| {
                let (mut asked, mut said) = readdressed(station);
                let (ticked, told) = station.tick(EARLY + super::READDRESS_GRACE);
                asked.extend(ticked);
                said.extend(told);
                (asked, said)
            }),
        ]
    }

    /// What was asked and said, by the table's words: a report the network
    /// is unjoinable by why, in lower case.
    fn words(commands: &[Command], reports: &[Report]) -> (Vec<String>, Vec<String>) {
        let commands = commands
            .iter()
            .map(|command| match command {
                Command::Scan(_) => "scan".to_owned(),
                Command::Join(_) => "join".to_owned(),
                Command::Leave => "leave".to_owned(),
            })
            .collect();
        let reports = reports
            .iter()
            .map(|report| match report {
                Report::Joined { .. } => "joined".to_owned(),
                Report::Roamed { .. } => "roamed".to_owned(),
                Report::Lost => "lost".to_owned(),
                Report::Disabled => "disabled".to_owned(),
                Report::PassphraseNeeded { .. } => "needed".to_owned(),
                Report::PassphraseRefused { .. } => "refused".to_owned(),
                Report::Unjoinable { why, .. } => format!("{why:?}").to_lowercase(),
            })
            .collect();
        (commands, reports)
    }

    /// Every phase under every event the station is told: the phase it is
    /// in, the event, the phase it goes to, what it asks of `wpa_supplicant`
    /// and what it says -- by the module's own account of it (its `//!` and
    /// each event's documentation).
    const TABLE: &[&str] = &[
        // Nothing is due early.
        "idle | early | idle | - | -",
        "searching | early | searching | - | -",
        "joining | early | joining | - | -",
        "joined | early | joined | - | -",
        "lost | early | lost | - | -",
        "awaiting | early | awaiting | - | -",
        "backoff | early | backoff | - | -",
        "disabled | early | disabled | - | -",
        // Late, every deadline has passed.
        "idle | late | idle | - | -",
        "searching | late | searching | scan | -",
        "joining | late | searching | leave | unanswered",
        "joined | late | joined | - | -",
        "lost | late | joining | leave join | lost",
        "awaiting | late | awaiting | - | -",
        "backoff | late | joining | join | -",
        "disabled | late | disabled | - | -",
        // A completion on the network's access point.
        "idle | completed | idle | - | -",
        "searching | completed | searching | - | -",
        "joining | completed | joined | - | joined",
        "joined | completed | joined | - | -",
        "lost | completed | joined | - | roamed",
        "awaiting | completed | awaiting | - | -",
        "backoff | completed | backoff | - | -",
        "disabled | completed | joining | leave join | -",
        // A disconnection.
        "idle | disconnected | idle | - | -",
        "searching | disconnected | searching | - | -",
        "joining | disconnected | joining | - | -",
        "joined | disconnected | lost | - | -",
        "lost | disconnected | lost | - | -",
        "awaiting | disconnected | awaiting | - | -",
        "backoff | disconnected | backoff | - | -",
        "disabled | disconnected | joining | leave join | -",
        // The radio switched off.
        "idle | radio off | disabled | - | disabled",
        "searching | radio off | disabled | - | disabled",
        "joining | radio off | disabled | leave | disabled",
        "joined | radio off | disabled | leave | lost disabled",
        "lost | radio off | disabled | leave | lost disabled",
        "awaiting | radio off | disabled | - | disabled",
        "backoff | radio off | disabled | - | disabled",
        "disabled | radio off | disabled | - | -",
        // The supplicant asks a secret it lacks.
        "idle | asked | awaiting | leave | needed",
        "searching | asked | awaiting | leave | needed",
        "joining | asked | awaiting | leave | needed",
        "joined | asked | awaiting | leave | lost needed",
        "lost | asked | awaiting | leave | lost needed",
        "awaiting | asked | awaiting | leave | needed",
        "backoff | asked | awaiting | leave | needed",
        "disabled | asked | awaiting | leave | needed",
        // The supplicant gone, and everything it held.
        "idle | gone | idle | - | -",
        "searching | gone | idle | - | -",
        "joining | gone | idle | - | -",
        "joined | gone | idle | - | lost",
        "lost | gone | idle | - | lost",
        "awaiting | gone | idle | - | -",
        "backoff | gone | idle | - | -",
        "disabled | gone | disabled | - | -",
        // A scan ended: the network looked for where it is searched.
        "idle | scan done | idle | - | -",
        "searching | scan done | joining | join | -",
        "joining | scan done | joining | - | -",
        "joined | scan done | joined | - | -",
        "lost | scan done | lost | - | -",
        "awaiting | scan done | awaiting | - | -",
        "backoff | scan done | backoff | - | -",
        "disabled | scan done | disabled | - | -",
        // The profile told anew: what was joined left, then afresh.
        "idle | profile | joining | leave join | -",
        "searching | profile | joining | leave join | -",
        "joining | profile | joining | leave join | -",
        "joined | profile | joining | leave join | lost",
        "lost | profile | joining | leave join | lost",
        "awaiting | profile | joining | leave join | -",
        "backoff | profile | joining | leave join | -",
        "disabled | profile | disabled | leave | -",
        // A passphrase given: the open network now a twin, never joined.
        "idle | given | idle | - | -",
        "searching | given | searching | scan | unprotected",
        "joining | given | searching | leave scan | unprotected",
        "joined | given | joined | - | -",
        "lost | given | lost | - | -",
        "awaiting | given | searching | scan | unprotected",
        "backoff | given | searching | scan | unprotected",
        "disabled | given | disabled | - | -",
        // The interface made again: looked for where idle.
        "idle | attached | joining | join | -",
        "searching | attached | searching | - | -",
        "joining | attached | joining | - | -",
        "joined | attached | joined | - | -",
        "lost | attached | lost | - | -",
        "awaiting | attached | awaiting | - | -",
        "backoff | attached | backoff | - | -",
        "disabled | attached | disabled | - | -",
        // A completion on another access point of the network: a roam.
        "idle | roamed | idle | - | -",
        "searching | roamed | searching | - | -",
        "joining | roamed | joined | - | joined",
        "joined | roamed | joined | - | roamed",
        "lost | roamed | joined | - | roamed",
        "awaiting | roamed | awaiting | - | -",
        "backoff | roamed | backoff | - | -",
        "disabled | roamed | joining | leave join | -",
        // Another access point said, with no state: a roam where joined.
        "idle | moved | idle | - | -",
        "searching | moved | searching | - | -",
        "joining | moved | joining | - | -",
        "joined | moved | joined | - | roamed",
        "lost | moved | lost | - | -",
        "awaiting | moved | awaiting | - | -",
        "backoff | moved | backoff | - | -",
        "disabled | moved | disabled | - | -",
        // A joining state entered.
        "idle | associating | idle | - | -",
        "searching | associating | searching | - | -",
        "joining | associating | joining | - | -",
        "joined | associating | joined | - | -",
        "lost | associating | lost | - | -",
        "awaiting | associating | awaiting | - | -",
        "backoff | associating | backoff | - | -",
        "disabled | associating | joining | leave join | -",
        // An access point seen first, changed or gone: known, no move.
        "idle | bss added | idle | - | -",
        "searching | bss added | searching | - | -",
        "joining | bss added | joining | - | -",
        "joined | bss added | joined | - | -",
        "lost | bss added | lost | - | -",
        "awaiting | bss added | awaiting | - | -",
        "backoff | bss added | backoff | - | -",
        "disabled | bss added | disabled | - | -",
        "idle | bss changed | idle | - | -",
        "searching | bss changed | searching | - | -",
        "joining | bss changed | joining | - | -",
        "joined | bss changed | joined | - | -",
        "lost | bss changed | lost | - | -",
        "awaiting | bss changed | awaiting | - | -",
        "backoff | bss changed | backoff | - | -",
        "disabled | bss changed | disabled | - | -",
        "idle | bss removed | idle | - | -",
        "searching | bss removed | searching | - | -",
        "joining | bss removed | joining | - | -",
        "joined | bss removed | joined | - | -",
        "lost | bss removed | lost | - | -",
        "awaiting | bss removed | awaiting | - | -",
        "backoff | bss removed | backoff | - | -",
        "disabled | bss removed | disabled | - | -",
        // The interface removed: as the supplicant gone.
        "idle | removed | idle | - | -",
        "searching | removed | idle | - | -",
        "joining | removed | idle | - | -",
        "joined | removed | idle | - | lost",
        "lost | removed | idle | - | lost",
        "awaiting | removed | idle | - | -",
        "backoff | removed | idle | - | -",
        "disabled | removed | disabled | - | -",
        // Disabled for an address: no radio switched off within the grace.
        "idle | readdressed | idle | - | -",
        "searching | readdressed | searching | - | -",
        "joining | readdressed | joining | - | -",
        "joined | readdressed | joined | - | -",
        "lost | readdressed | lost | - | -",
        "awaiting | readdressed | awaiting | - | -",
        "backoff | readdressed | backoff | - | -",
        "disabled | readdressed | disabled | - | -",
        // Still disabled as the grace ends: the radio is off.
        "idle | readdressed long | disabled | - | disabled",
        "searching | readdressed long | disabled | - | disabled",
        "joining | readdressed long | disabled | leave | disabled",
        "joined | readdressed long | disabled | leave | lost disabled",
        "lost | readdressed long | disabled | leave | lost disabled",
        "awaiting | readdressed long | disabled | - | disabled",
        "backoff | readdressed long | disabled | - | disabled",
        "disabled | readdressed long | disabled | - | -",
    ];

    /// Every phase under every event the station is told, by the module's
    /// own account of it (its `//!` and each event's documentation): the
    /// next phase, what is asked of `wpa_supplicant` and what is said. The
    /// network is open and in range, so a search finds it at once, and a
    /// passphrase given marks the open network a twin of the profile's.
    ///
    /// Verifies: REQ-CI-6162, REQ-NET-203, REQ-NET-205, REQ-NET-208,
    /// REQ-NET-209, REQ-NET-211, REQ-NET-214. Technique: state-transition.
    /// Oracle: specification.
    #[test]
    fn every_phase_under_every_event_goes_to_the_phase_its_protocol_names() {
        assert_eq!(
            TABLE.len(),
            phases().len() * events().len(),
            "every cell, once"
        );
        for row in TABLE {
            let cells: Vec<&str> = row.split('|').map(str::trim).collect();
            let [from, event, to, commands, reports]: [&str; 5] =
                cells.try_into().expect("a row of five cells");
            let listed = |cell: &str| -> Vec<String> {
                cell.split_whitespace()
                    .filter(|word| *word != "-")
                    .map(str::to_owned)
                    .collect()
            };
            let (_, tell) = events()
                .into_iter()
                .find(|(named, _)| *named == event)
                .expect("an event of the table");
            let (_, phase) = phases()
                .into_iter()
                .find(|(named, _)| *named == from)
                .expect("a phase of the table");
            let mut station = in_phase(phase);
            let (asked, said) = tell(&mut station);
            assert_eq!(
                (name(&station.phase), words(&asked, &said)),
                (to, (listed(commands), listed(reports))),
                "{from} under {event}"
            );
        }
    }

    /// A passphrase refused for the second time in a row is held back by
    /// the first wait, and once more by twice that, the refusal said once.
    ///
    /// Verifies: REQ-CI-6162, REQ-NET-204, REQ-NET-205. Technique:
    /// state-transition. Oracle: specification.
    #[test]
    fn a_refusal_backs_off_from_joining_and_doubles_its_wait_once_refused() {
        let attempt = || {
            Phase::Joining(Attempt {
                ssid: b"home".to_vec(),
                managements: vec![KeyManagement::None],
                until: Duration::from_secs(70),
                started: true,
                handshake: true,
                reason: Some(15),
                ..Attempt::default()
            })
        };
        let mut station = in_phase(attempt());
        station.knowledge.supplicant.state = State::FourWayHandshake;
        station.knowledge.refusals = 1;
        let (asked, said) = station.heard(&entered(State::Disconnected), EARLY);
        assert_eq!(
            (station.phase.clone(), words(&asked, &said)),
            (
                Phase::BackingOff {
                    until: EARLY + super::RETRY.0
                },
                (vec!["leave".to_owned()], vec!["refused".to_owned()])
            )
        );
        let mut again = in_phase(attempt());
        again.knowledge.supplicant.state = State::FourWayHandshake;
        again.knowledge.refusals = 1;
        again.knowledge.refused.failed();
        again.knowledge.retry_at = Some(Duration::ZERO);
        let (asked, said) = again.heard(&entered(State::Disconnected), EARLY);
        assert_eq!(
            (again.phase, words(&asked, &said)),
            (
                Phase::BackingOff {
                    until: EARLY + super::RETRY.0 * 2
                },
                (vec!["leave".to_owned()], vec![])
            )
        );
    }
}
