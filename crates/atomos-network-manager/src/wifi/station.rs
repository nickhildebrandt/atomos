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

use crate::supplicant::Scan;
use crate::supplicant::elements;
use crate::supplicant::event::Event;
use crate::supplicant::network::{Block, KeyManagement, Passphrase};
use crate::supplicant::properties::{Bss, State};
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

/// Where the station is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Phase {
    /// No profile.
    Idle,
    /// Looking for the network: the next scan at this time.
    Searching {
        /// When to scan next.
        next: Duration,
        /// The wait after it.
        interval: Duration,
        /// What each later scan asks: every channel.
        scan: Scan,
    },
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
    /// Waiting: for a passphrase, or until this time to try a refused
    /// one again.
    Waiting {
        /// When to try again.
        until: Option<Duration>,
    },
    /// The radio is off.
    Disabled,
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

/// One card's station.
#[derive(Debug, Clone)]
pub struct Station {
    profile: Option<Profile>,
    bsss: BTreeMap<String, Seen>,
    phase: Phase,
    state: State,
    current: Option<String>,
    refusals: u8,
    /// Whether the profile's passphrase was refused: tried again at
    /// `retry_at`, after `backoff`.
    refused: bool,
    retry_at: Duration,
    backoff: Duration,
    /// How the network joined authenticates, as last said.
    auth_mode: Option<KeyManagement>,
    /// Why the network was last said unjoinable: said once.
    said: Option<Unjoinable>,
    /// Until when the card's link, taken down and up for an address, may
    /// leave the interface disabled: no radio switched off until then.
    readdressing: Option<Duration>,
    now: Duration,
    scanned_targeted: bool,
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
            profile: None,
            bsss: BTreeMap::new(),
            phase: Phase::Idle,
            state: State::Disconnected,
            current: None,
            refusals: 0,
            refused: false,
            retry_at: Duration::ZERO,
            backoff: Duration::ZERO,
            auth_mode: None,
            said: None,
            readdressing: None,
            now: Duration::ZERO,
            scanned_targeted: false,
        }
    }

    /// The BSSs it knows, by their paths.
    #[must_use]
    pub const fn bsss(&self) -> &BTreeMap<String, Seen> {
        &self.bsss
    }

    /// The profile joined, with what the station learnt of it -- its last
    /// frequencies, and whether it was joined by SAE -- for its keeper to
    /// keep: a profile told anew is taken as it is told.
    #[must_use]
    pub const fn profile(&self) -> Option<&Profile> {
        self.profile.as_ref()
    }

    /// The networks in range, strongest first: what a person chooses from.
    /// A hidden network not yet probed is none, and an access point of a
    /// refused security is listed as refused.
    #[must_use]
    pub fn networks(&self) -> Vec<Network> {
        let mut networks: BTreeMap<&[u8], Network> = BTreeMap::new();
        for seen in self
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
            Phase::Searching { next, .. } => Some(*next),
            Phase::Lost { since, .. } => Some(*since + LOSS_GRACE),
            Phase::Joining(attempt) => Some(attempt.until),
            Phase::Waiting { until } => *until,
            Phase::Idle | Phase::Joined { .. } | Phase::Disabled => None,
        };
        phase.into_iter().chain(self.readdressing).min()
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
        self.now = now;
        self.profile = profile;
        self.refusals = 0;
        self.refused = false;
        self.said = None;
        self.auth_mode = None;
        self.scanned_targeted = false;
        let mut commands = vec![Command::Leave];
        let mut reports = Vec::new();
        if matches!(self.phase, Phase::Joined { .. } | Phase::Lost { .. }) {
            reports.push(Report::Lost);
        }
        if self.phase == Phase::Disabled {
            return (commands, reports);
        }
        self.phase = Phase::Idle;
        self.find(&mut commands, &mut reports);
        (commands, reports)
    }

    /// A new passphrase for the profile: tried at once where the network is
    /// not joined, and at the next join where it is.
    pub fn given(&mut self, passphrase: Passphrase, now: Duration) -> (Vec<Command>, Vec<Report>) {
        self.now = now;
        let (mut commands, mut reports) = (Vec::new(), Vec::new());
        let Some(profile) = &mut self.profile else {
            return (commands, reports);
        };
        profile.passphrase = Some(passphrase);
        self.refusals = 0;
        self.refused = false;
        self.said = None;
        if matches!(
            self.phase,
            Phase::Waiting { .. } | Phase::Searching { .. } | Phase::Joining(_)
        ) {
            // A join under way is left first: `wpa_supplicant` would
            // otherwise go on with its block under whichever address the
            // card is given next.
            if matches!(self.phase, Phase::Joining(_)) {
                commands.push(Command::Leave);
            }
            self.phase = Phase::Idle;
            self.find(&mut commands, &mut reports);
        }
        (commands, reports)
    }

    /// The card given an address at `now` -- a network's, or a random one
    /// -- its link taken down and brought up for it: the interface disabled
    /// within [`READDRESS_GRACE`] is no radio switched off, whatever is
    /// asked or heard meanwhile; one still disabled when it ends is.
    pub const fn readdressed(&mut self, now: Duration) {
        self.readdressing = Some(now.saturating_add(READDRESS_GRACE));
    }

    /// `wpa_supplicant`'s interface for the card, made (again): the profile
    /// looked for in it.
    pub fn attached(&mut self, now: Duration) -> (Vec<Command>, Vec<Report>) {
        self.now = now;
        let (mut commands, mut reports) = (Vec::new(), Vec::new());
        if self.phase == Phase::Idle {
            self.find(&mut commands, &mut reports);
        }
        (commands, reports)
    }

    /// The time is `now`: a scan due made, a grace past ended, a join
    /// unanswered left, a refused passphrase tried again.
    pub fn tick(&mut self, now: Duration) -> (Vec<Command>, Vec<Report>) {
        self.now = now;
        let (mut commands, mut reports) = (Vec::new(), Vec::new());
        if self.readdressing.is_some_and(|until| now >= until) {
            self.readdressing = None;
            if self.state == State::InterfaceDisabled {
                // Disabled since the card was given its address, and never
                // enabled again: the radio is off.
                self.switched_off(&mut commands, &mut reports);
                return (commands, reports);
            }
        }
        match self.phase.clone() {
            Phase::Searching {
                next,
                interval,
                scan,
            } if now >= next => {
                commands.push(Command::Scan(scan.clone()));
                self.phase = Phase::Searching {
                    next: now + interval,
                    interval: (interval + SCAN_INTERVAL.1).min(LONGEST_SCAN_INTERVAL),
                    scan,
                };
            }
            Phase::Lost { since, .. } if now >= since + LOSS_GRACE => {
                // `wpa_supplicant` holds the block still: taken away, so
                // that it joins nothing the station does not watch.
                reports.push(Report::Lost);
                commands.push(Command::Leave);
                self.phase = Phase::Idle;
                self.current = None;
                self.find(&mut commands, &mut reports);
            }
            Phase::Joining(attempt) if now >= attempt.until => {
                commands.push(Command::Leave);
                self.say(&attempt.ssid, Unjoinable::Unanswered, &mut reports);
                self.phase = Phase::Searching {
                    next: now + SCAN_INTERVAL.0,
                    interval: SCAN_INTERVAL.0 + SCAN_INTERVAL.1,
                    scan: attempt.scan,
                };
            }
            Phase::Waiting { until: Some(until) } if now >= until => {
                self.phase = Phase::Idle;
                self.find(&mut commands, &mut reports);
            }
            _ => {}
        }
        (commands, reports)
    }

    /// What `wpa_supplicant` said, taken in.
    pub fn heard(&mut self, event: &Event, now: Duration) -> (Vec<Command>, Vec<Report>) {
        self.now = now;
        let (mut commands, mut reports) = (Vec::new(), Vec::new());
        match event {
            Event::Owner(_) | Event::InterfaceRemoved { .. } => {
                // The supplicant, or its interface, went: everything it held
                // with it. The driver makes the interface again and tells
                // the station the profile anew.
                self.bsss.clear();
                self.current = None;
                self.auth_mode = None;
                self.said = None;
                self.readdressing = None;
                self.state = State::Disconnected;
                if matches!(self.phase, Phase::Joined { .. } | Phase::Lost { .. }) {
                    reports.push(Report::Lost);
                }
                if self.phase != Phase::Disabled {
                    self.phase = Phase::Idle;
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
            }
            Event::BssChanged { bss, change } => {
                if let Some(seen) = self.bsss.get_mut(bss) {
                    seen.update(change);
                }
                self.roam_check(&mut reports);
            }
            Event::BssRemoved { bss, .. } => {
                self.bsss.remove(bss);
            }
            Event::ScanDone { .. } => {
                if matches!(self.phase, Phase::Searching { .. }) {
                    self.find(&mut commands, &mut reports);
                }
            }
            Event::NetworkRequest { .. } => {
                // A block always carries what its network asks: a request
                // means the supplicant lacks the secret it holds.
                if let Some(profile) = &self.profile {
                    commands.push(Command::Leave);
                    if matches!(self.phase, Phase::Joined { .. } | Phase::Lost { .. }) {
                        reports.push(Report::Lost);
                    }
                    reports.push(Report::PassphraseNeeded {
                        ssid: profile.ssid.clone(),
                    });
                    self.phase = Phase::Waiting { until: None };
                }
            }
            Event::Interface { change, .. } => {
                if let Some(current) = &change.current_bss {
                    self.current.clone_from(current);
                }
                if let Some(word) = &change.current_auth_mode {
                    self.auth_mode = KeyManagement::of_auth_mode(word);
                }
                if let Phase::Joining(attempt) = &mut self.phase {
                    if change.auth_status_code.is_some() {
                        attempt.refused_with = change.auth_status_code;
                    }
                    if change.disconnect_reason.is_some() {
                        attempt.reason = change.disconnect_reason;
                    }
                }
                if let Some(state) = change.state {
                    self.entered(state, &mut commands, &mut reports);
                } else {
                    self.roam_check(&mut reports);
                }
                if let (Phase::Joined { .. }, Some(management), Some(profile)) =
                    (&self.phase, self.auth_mode, &mut self.profile)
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
            }
        }
        (commands, reports)
    }

    /// `wpa_supplicant`'s interface entered `state`.
    fn entered(&mut self, state: State, commands: &mut Vec<Command>, reports: &mut Vec<Report>) {
        let before = std::mem::replace(&mut self.state, state);
        if state == State::InterfaceDisabled
            && self.readdressing.is_some_and(|until| self.now < until)
        {
            // The card's link taken down for an address -- one of several,
            // perhaps, heard late --: what the station does goes on once it
            // is up, and a radio switched off is found when the grace ends.
            return;
        }
        if state == State::InterfaceDisabled {
            self.switched_off(commands, reports);
            return;
        }
        if self.phase == Phase::Disabled {
            self.phase = Phase::Idle;
            if self.profile.is_some() {
                commands.push(Command::Leave);
                self.find(commands, reports);
            }
            return;
        }
        match self.phase.clone() {
            Phase::Joining(mut attempt) => {
                attempt.started |= state.is_joining();
                attempt.handshake |= state == State::FourWayHandshake;
                attempt.associated |= matches!(state, State::Associating | State::Associated)
                    || state == State::FourWayHandshake;
                if state == State::Completed {
                    // A completion on another network's BSS -- an earlier
                    // block's, said late -- leaves the attempt as it is.
                    if !self.joined(&attempt, reports) {
                        self.phase = Phase::Joining(attempt);
                    }
                } else if attempt.started && before.is_joining() && !state.is_joining() {
                    self.failed(&attempt, commands, reports);
                } else {
                    self.phase = Phase::Joining(attempt);
                }
            }
            Phase::Joined { bss } => {
                if state == State::Completed {
                    self.roam_check(reports);
                } else if !state.is_joining() {
                    // `wpa_supplicant` may say the disconnection and its scan
                    // in one change: either ends the association.
                    self.phase = Phase::Lost {
                        since: self.now,
                        bss,
                    };
                }
            }
            Phase::Lost { .. } => {
                if state == State::Completed {
                    // Joined again, within the grace: the same network, its
                    // address kept, whichever of its access points it is.
                    let bss = self.current.clone().unwrap_or_default();
                    if let Some(seen) = self.bsss.get(&bss) {
                        reports.push(Report::Roamed {
                            bssid: seen.bssid,
                            frequency: seen.frequency,
                        });
                    }
                    self.phase = Phase::Joined { bss };
                }
            }
            Phase::Idle | Phase::Searching { .. } | Phase::Waiting { .. } | Phase::Disabled => {}
        }
    }

    /// The radio switched off: the network lost, and any block left, so
    /// that `wpa_supplicant` joins nothing by itself -- under the address
    /// of the network it held -- once the radio is on again, before the
    /// station is told.
    fn switched_off(&mut self, commands: &mut Vec<Command>, reports: &mut Vec<Report>) {
        self.said = None;
        if matches!(self.phase, Phase::Joined { .. } | Phase::Lost { .. }) {
            reports.push(Report::Lost);
        }
        if matches!(
            self.phase,
            Phase::Joined { .. } | Phase::Lost { .. } | Phase::Joining(_)
        ) {
            commands.push(Command::Leave);
        }
        if self.phase != Phase::Disabled {
            reports.push(Report::Disabled);
        }
        self.phase = Phase::Disabled;
        self.current = None;
    }

    /// The attempt joined, where the BSS joined is one of the profile's
    /// network, joined as the attempt's block asks -- not what an earlier
    /// block joined, said late: said, with the BSS.
    fn joined(&mut self, attempt: &Attempt, reports: &mut Vec<Report>) -> bool {
        let bss = self.current.clone().unwrap_or_default();
        let (Some(seen), Some(profile)) = (self.bsss.get(&bss), &mut self.profile) else {
            return false;
        };
        let asked = &attempt.managements;
        let fits = self.auth_mode.map_or_else(
            || fits(&seen.security, asked),
            |management| asked.contains(&management),
        );
        if seen.ssid != profile.ssid || !fits {
            return false;
        }
        reports.push(Report::Joined {
            ssid: profile.ssid.clone(),
            bssid: seen.bssid,
            frequency: seen.frequency,
            security: seen.security.clone(),
            management: self.auth_mode,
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
        self.refused = false;
        self.said = None;
        self.phase = Phase::Joined { bss };
        true
    }

    /// Where joined, whether `wpa_supplicant` moved to another BSS of the
    /// network: a roam, said.
    fn roam_check(&mut self, reports: &mut Vec<Report>) {
        let Phase::Joined { bss } = &self.phase else {
            return;
        };
        let Some(current) = &self.current else {
            return;
        };
        if current == bss || self.state != State::Completed {
            return;
        }
        if let Some(seen) = self.bsss.get(current) {
            reports.push(Report::Roamed {
                bssid: seen.bssid,
                frequency: seen.frequency,
            });
        }
        self.phase = Phase::Joined {
            bss: current.clone(),
        };
    }

    /// An attempt that ended without joining: a refusal counted, or the
    /// count reset.
    fn failed(
        &mut self,
        attempt: &Attempt,
        commands: &mut Vec<Command>,
        reports: &mut Vec<Report>,
    ) {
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
        if self.refusals >= REFUSALS {
            // Said once, and tried again only after a wait that doubles --
            // not sooner for the radio switched off and on or the
            // supplicant restarted -- until a passphrase is given anew:
            // refusals can be forged, so the passphrase is never dropped.
            self.refusals = 0;
            if self.refused {
                self.backoff = (self.backoff * 2).min(RETRY.1);
            } else {
                self.refused = true;
                self.backoff = RETRY.0;
                reports.push(Report::PassphraseRefused {
                    ssid: attempt.ssid.clone(),
                });
            }
            self.retry_at = self.now + self.backoff;
            commands.push(Command::Leave);
            self.phase = Phase::Waiting {
                until: Some(self.retry_at),
            };
            return;
        }
        // `wpa_supplicant` tries again by itself: the next attempt is
        // watched afresh, by the deadline of the join asked -- an access
        // point that refuses every association would otherwise hold the
        // station joining for ever.
        self.phase = Phase::Joining(Attempt {
            ssid: attempt.ssid.clone(),
            managements: attempt.managements.clone(),
            until: attempt.until,
            scan: attempt.scan.clone(),
            ..Attempt::default()
        });
    }

    /// The profile's network looked for among the BSSs known: joined where
    /// in range, scanned for where not.
    fn find(&mut self, commands: &mut Vec<Command>, reports: &mut Vec<Report>) {
        let Some(profile) = &self.profile else {
            return;
        };
        if self.refused && self.now < self.retry_at {
            self.phase = Phase::Waiting {
                until: Some(self.retry_at),
            };
            return;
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
                self.auth_mode = None;
                self.phase = Phase::Joining(Attempt {
                    ssid,
                    managements,
                    until: self.now + JOIN_TIMEOUT,
                    scan: later,
                    ..Attempt::default()
                });
            }
            Err(why) => {
                // Absent, or not joinable as the profile asks -- a
                // passphrase needed included --: looked for again, each
                // reason but absence said once; a twin seen first, or a
                // beacon forged, never stops the search.
                if why != Unjoinable::Absent {
                    self.say(&ssid, why, reports);
                }
                if !matches!(self.phase, Phase::Searching { .. }) {
                    commands.push(Command::Scan(first));
                    self.scanned_targeted = true;
                    self.phase = Phase::Searching {
                        next: self.now + SCAN_INTERVAL.0,
                        interval: SCAN_INTERVAL.0 + SCAN_INTERVAL.1,
                        scan: later,
                    };
                }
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
