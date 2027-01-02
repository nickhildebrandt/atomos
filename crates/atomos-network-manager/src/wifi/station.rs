// SPDX-License-Identifier: Apache-2.0

//! One card's Wi-Fi station, as a pure state machine: it is told what
//! `wpa_supplicant` said ([`Station::heard`]), the BSSs it holds
//! ([`Station::seen`], [`Station::held`]), how a join authenticated
//! ([`Station::status`]), the card's link as the reconciler sees it
//! ([`Station::linked`]), the profile to join ([`Station::join`]), a
//! passphrase ([`Station::given`]) and the time ([`Station::tick`]), and
//! answers with what to ask of `wpa_supplicant` ([`Command`]) and what to
//! report ([`Report`]). It makes no request and reads no clock:
//! [`crate::wifi::driver`] does both, and its tests drive this with every
//! sequence.
//!
//! **What it is told of the supplicant.** The supplicant's control socket
//! says no change of its state (that event is built for Android alone): the
//! station's states come from the events -- a join completed, a
//! disconnection with its reason, an authentication or an association
//! refused with its status, a network held back with why, an operating
//! channel that failed its validation, a scan's end -- and from the card's
//! link, which the reconciler reads: a link down is the radio off, or the
//! card given an address.
//!
//! **Finding the network.** A profile's network is joined once an access
//! point of it is in range: its block is made from how those access points
//! are secured ([`crate::wifi::security::block`]). Until then the station
//! scans -- first on the frequencies the profile was last joined on, then
//! on every channel -- after 3 seconds and then 20 more each time, up to
//! 2 minutes, as NetworkManager does; a hidden network by its name.
//!
//! **A passphrase refused**, as `wpa_supplicant` itself tells it (decision
//! 0243, point 5 as amended 2027-01-02): an attempt whose four-way
//! handshake with a pre-shared key failed as a wrong passphrase makes it
//! fail (`CTRL-EVENT-SSID-TEMP-DISABLED reason=WRONG_KEY`: a connection
//! lost in the handshake, but for an inactivity or a mismatched element it
//! chose itself), or whose SAE the access point refused with status 1 or
//! 15 (unspecified failure, challenge failure:
//! `CTRL-EVENT-AUTH-REJECT auth_type=3`). **An operating channel that
//! failed its validation** (`OCV-FAILURE`) makes every refusal of the join
//! the channel's, never the passphrase's: measurement 0539 saw such a
//! join said `WRONG_KEY` as a wrong passphrase is. Two in a row and the
//! station leaves the network and says so once
//! ([`Report::PassphraseRefused`]); it tries the passphrase again after
//! [`RETRY`]'s first wait, doubling to its longest -- not sooner for the
//! radio switched off and on or the supplicant restarted -- until a new
//! one is given. A refusal can be forged from the air (a deauthentication
//! before management frames are protected), so the passphrase is never
//! dropped and the network never given up for good. An attempt that
//! failed otherwise -- an association or an authentication refused with
//! another status, a disconnection that cannot be the passphrase's --
//! resets the count.
//!
//! **Never stuck.** A join not completed within [`JOIN_TIMEOUT`] of being
//! asked -- however often `wpa_supplicant` tries again by itself -- is left
//! and the network looked for again; a network not joinable as its profile
//! asks -- a twin seen first, a forged beacon -- is said once and looked
//! for again, never waited on for good.
//!
//! **Roaming keeps the address.** A join completed with another access
//! point of the network -- `wpa_supplicant`'s own roam, with or without a
//! brief disconnection -- is [`Report::Roamed`]: the network is the same,
//! and its address, routes and lease stay (research section 9.2). Only a
//! disconnection that lasts [`LOSS_GRACE`] is [`Report::Lost`]
//! (NetworkManager waits 15 s too).

use std::collections::BTreeMap;
use std::time::Duration;

use crate::supplicant::answer::{Bss, State, Status};
use crate::supplicant::elements;
use crate::supplicant::event::{Event, Held};
use crate::supplicant::network::{Block, KeyManagement, Passphrase};
use crate::supplicant::request::Scan;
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
/// left, looked for again, and said once. A minute: long enough for
/// `wpa_supplicant`'s own second attempt after a wrong passphrase -- the
/// network held back 10 s after the first refusal (`wpas_auth_failed`),
/// scanned for, and refused again in its four-way handshake (measurement
/// 0539: 21.7 s) -- to be said as the refusal it is, not as a join
/// unanswered.
pub const JOIN_TIMEOUT: Duration = Duration::from_secs(60);

/// The wait before a refused passphrase is tried again, and the longest
/// it doubles to: never blocked for good, never tried on in a loop.
pub const RETRY: (Duration, Duration) = (Duration::from_secs(60), Duration::from_secs(3600));

/// The most BSSs a station keeps: past it, a flood of beacons is passed over.
pub const MOST_BSSS: usize = 1024;

/// How long after the card's link was taken down and brought up for an
/// address it may stay down before the radio counts as switched off: the
/// reconciler hears the link up again within moments.
pub const READDRESS_GRACE: Duration = Duration::from_secs(10);

/// SAE's authentication algorithm (IEEE 802.11-2020, table 9-43).
const SAE: u16 = 3;

/// The statuses (table 9-50) SAE's exchange is refused with where the
/// password is not the access point's: unspecified failure (1), challenge
/// failure (15).
const SAE_REFUSED: [u16; 2] = [1, 15];

/// The reasons (table 9-49) of a disconnection this station chose that
/// `wpa_supplicant` never takes for a wrong passphrase
/// (`could_be_psk_mismatch`): an inactivity (4), an element of the
/// four-way handshake that differs from the access point's beacon (17).
const NOT_THE_PASSPHRASE: [u16; 2] = [4, 17];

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
        /// How it was joined, as `wpa_supplicant` says (`STATUS`'s
        /// `key_mgmt`), where it said so.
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
    /// The radio is off: the card's link down (rfkill).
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
    /// Its SSID, as its elements say it: empty for a hidden one not yet
    /// probed, or for elements that cannot be read.
    pub ssid: Vec<u8>,
    /// Its frequency, in MHz.
    pub frequency: u16,
    /// Its signal, in dBm.
    pub signal: i16,
    /// How it is secured: refused as unreadable where its elements could
    /// not be read, or did not fit in the supplicant's answer.
    pub security: Security,
}

impl Seen {
    /// A BSS as the supplicant holds it, with its information `elements`:
    /// `None` where they could not be had.
    #[must_use]
    pub fn of(bss: &Bss, elements: Option<&[u8]>) -> Self {
        let read = elements.map(elements::read);
        let (ssid, security) = match read {
            Some(Ok(elements)) => (
                elements.ssid.clone().unwrap_or_default(),
                Security::of(bss.privacy(), &elements),
            ),
            None | Some(Err(_)) => (Vec::new(), Security::Refused(Weakness::Unreadable)),
        };
        Self {
            bssid: bss.bssid,
            ssid,
            // A frequency in MHz and a signal in dBm, held to the ranges
            // the radio has: no channel lies above 65,535 MHz, no signal
            // outside an `i16`.
            frequency: u16::try_from(bss.frequency).unwrap_or(u16::MAX),
            signal: i16::try_from(bss.signal.clamp(i32::from(i16::MIN), i32::from(i16::MAX)))
                .unwrap_or_default(),
            security,
        }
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
    /// Joined, with the access point of this BSSID.
    Joined {
        /// The access point.
        bss: [u8; 6],
    },
    /// Disconnected while joined, since this time.
    Lost {
        /// When.
        since: Duration,
        /// The access point it was joined with.
        bss: [u8; 6],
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

/// One join asked, and what its attempts showed.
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
    /// Whether an operating channel failed its validation in it: every
    /// refusal of the join is then the channel's, never the passphrase's.
    channel_refused: bool,
}

impl Attempt {
    /// Whether its block proves a pre-shared key, whose refusal
    /// `wpa_supplicant` says after the disconnection (`WRONG_KEY`).
    fn by_pre_shared_key(&self) -> bool {
        self.managements
            .iter()
            .any(|management| management.is_psk())
    }
}

/// A refused passphrase's standing: tried again not before `at`, after a
/// wait that doubles from `wait` with each refusal more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Backoff {
    /// When it may be tried again.
    at: Duration,
    /// The wait that ends there.
    wait: Duration,
}

/// What is known of the card and of `wpa_supplicant`'s association, whatever
/// the station's phase.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Supplicant {
    /// Whether the card's link is up, as last told.
    up: bool,
    /// How the network it is on authenticates (`STATUS`'s `key_mgmt`).
    auth_mode: Option<KeyManagement>,
}

impl Supplicant {
    /// A card whose link is up, associated with nothing.
    const fn new() -> Self {
        Self {
            up: true,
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
    /// The BSSs `wpa_supplicant` holds, by its numbers of them.
    bsss: BTreeMap<u32, Seen>,
    supplicant: Supplicant,
    /// The attempts refused in a row.
    refusals: u8,
    /// Where the profile's passphrase was refused -- until a passphrase is
    /// given, the profile told anew or the network joined --: when it is
    /// tried again.
    backoff: Option<Backoff>,
    /// Why the network was last said unjoinable: said once.
    said: Option<Unjoinable>,
    /// Until when the card's link, taken down and up for an address, may
    /// stay down: no radio switched off until then.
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
    /// A station with no profile, knowing no BSS, its card's link up.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            phase: Phase::Idle,
            knowledge: Knowledge {
                profile: None,
                bsss: BTreeMap::new(),
                supplicant: Supplicant::new(),
                refusals: 0,
                backoff: None,
                said: None,
                readdressing: None,
                now: Duration::ZERO,
                scanned_targeted: false,
            },
        }
    }

    /// The BSSs it knows, by `wpa_supplicant`'s numbers of them.
    #[must_use]
    pub const fn bsss(&self) -> &BTreeMap<u32, Seen> {
        &self.knowledge.bsss
    }

    /// Whether it knows an access point of this BSSID.
    #[must_use]
    pub fn knows(&self, bssid: [u8; 6]) -> bool {
        self.knowledge.bsss.values().any(|seen| seen.bssid == bssid)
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

    /// Whether the radio is off: the card's link down (rfkill).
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
    /// -- its link taken down and brought up for it: the link down within
    /// [`READDRESS_GRACE`] is no radio switched off, whatever is asked or
    /// heard meanwhile; one still down when it ends is.
    pub const fn readdressed(&mut self, now: Duration) {
        self.knowledge.readdressing = Some(now.saturating_add(READDRESS_GRACE));
    }

    /// `wpa_supplicant`'s interface for the card, attached to (again): the
    /// profile looked for in it.
    pub fn attached(&mut self, now: Duration) -> (Vec<Command>, Vec<Report>) {
        self.step(now, Knowledge::attached)
    }

    /// The time is `now`: a scan due made, a grace past ended, a join
    /// unanswered left, a refused passphrase tried again, the card's link
    /// still down after an address read as the radio off.
    pub fn tick(&mut self, now: Duration) -> (Vec<Command>, Vec<Report>) {
        self.step(now, Knowledge::tick)
    }

    /// What `wpa_supplicant` said, taken in.
    pub fn heard(&mut self, event: &Event, now: Duration) -> (Vec<Command>, Vec<Report>) {
        self.step(now, |knowledge, phase, commands, reports| {
            knowledge.heard(phase, event, commands, reports)
        })
    }

    /// The card's link up or down, as the reconciler says it -- or the
    /// driver reads it as it attaches: down is the radio off, unless the
    /// card is being given an address ([`Station::readdressed`]); up again
    /// after the radio was off, the network looked for anew.
    pub fn linked(&mut self, up: bool, now: Duration) -> (Vec<Command>, Vec<Report>) {
        self.step(now, |knowledge, phase, commands, reports| {
            knowledge.linked(phase, up, commands, reports)
        })
    }

    /// A BSS as the supplicant holds it, with its information `elements`
    /// (`None` where they could not be had), taken in: an ad-hoc or mesh
    /// station of the same name is no access point, and past
    /// [`MOST_BSSS`] a new one is passed over.
    pub fn seen(&mut self, bss: &Bss, elements: Option<&[u8]>) {
        let bsss = &mut self.knowledge.bsss;
        if bss.infrastructure() && (bsss.len() < MOST_BSSS || bsss.contains_key(&bss.id)) {
            bsss.insert(bss.id, Seen::of(bss, elements));
        }
    }

    /// The BSSs the supplicant holds, by its numbers: every other one
    /// forgotten.
    pub fn held(&mut self, ids: &[u32]) {
        self.knowledge.bsss.retain(|id, _| ids.contains(id));
    }

    /// What `STATUS` said -- as a join completed, and after each of the
    /// driver's own steps: how the network it is on authenticates
    /// (`key_mgmt`), which the join's report names, where the interface is
    /// on one (`COMPLETED`); none otherwise, as a `key_mgmt` said while it
    /// is on none is no join's.
    pub fn status(&mut self, status: &Status) {
        self.knowledge.supplicant.auth_mode = if status.state == State::Completed {
            status
                .key_management
                .as_deref()
                .and_then(KeyManagement::of_status)
        } else {
            None
        };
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
        self.backoff = None;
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
        self.backoff = None;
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

    /// The interface attached to (again): the network looked for where the
    /// station was idle.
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
            if !self.supplicant.up {
                // Down since the card was given its address, and never up
                // again: the radio is off.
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
            Event::Terminating => self.gone(phase, reports),
            Event::Connected { bssid, .. } => self.connected(phase, *bssid, reports),
            Event::Disconnected {
                reason,
                locally_generated,
                ..
            } => self.disconnected(phase, *reason, *locally_generated),
            Event::AuthenticationRejected {
                algorithm, status, ..
            } => match phase {
                Phase::Joining(attempt) if *algorithm == SAE && SAE_REFUSED.contains(status) => {
                    self.refused(attempt, commands, reports)
                }
                Phase::Joining(attempt) => {
                    self.refusals = 0;
                    Phase::Joining(attempt)
                }
                phase => phase,
            },
            Event::AssociationRejected { .. } => {
                if matches!(phase, Phase::Joining(_)) {
                    self.refusals = 0;
                }
                phase
            }
            Event::Held {
                why: Held::WrongKey,
                ..
            } => match phase {
                Phase::Joining(attempt) if !attempt.channel_refused => {
                    self.refused(attempt, commands, reports)
                }
                phase => phase,
            },
            Event::ChannelValidationFailed { .. } => match phase {
                Phase::Joining(mut attempt) => {
                    attempt.channel_refused = true;
                    self.refusals = 0;
                    Phase::Joining(attempt)
                }
                phase => phase,
            },
            Event::BssRemoved { id, .. } => {
                self.bsss.remove(id);
                phase
            }
            Event::ScanResults => match phase {
                Phase::Searching(search) => self.find(Some(search), commands, reports),
                phase => phase,
            },
            Event::Requested(_) => {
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
            Event::Held { .. }
            | Event::NetworkNotFound
            | Event::ScanFailed
            | Event::BssAdded { .. }
            | Event::UnprotectedBeacon { .. } => phase,
        }
    }

    /// The supplicant gone, and everything it held with it: the network
    /// lost where it was held. The driver attaches again once the
    /// reconciler hands it new sockets, and the station looks for its
    /// profile anew.
    fn gone(&mut self, phase: Phase, reports: &mut Vec<Report>) -> Phase {
        self.bsss.clear();
        self.supplicant.auth_mode = None;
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

    /// A join completed with the access point `bssid`: the attempt joined,
    /// a roam within the network, or the network found again within the
    /// grace. A completion while nothing is joined -- an earlier block's,
    /// said late -- changes nothing.
    fn connected(&mut self, phase: Phase, bssid: [u8; 6], reports: &mut Vec<Report>) -> Phase {
        let phase = match phase {
            Phase::Joining(attempt) => self.joined(attempt, bssid, reports),
            Phase::Joined { bss } if bss == bssid => Phase::Joined { bss },
            Phase::Joined { .. } | Phase::Lost { .. } => {
                // Another access point of the network, or any of them again
                // within the grace: the network is the same, its address
                // kept.
                if let Some(seen) = self.seen(bssid) {
                    reports.push(Report::Roamed {
                        bssid: seen.bssid,
                        frequency: seen.frequency,
                    });
                }
                Phase::Joined { bss: bssid }
            }
            phase => phase,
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

    /// An association ended: a network joined is lost once the grace ends;
    /// an attempt's disconnection that cannot be its passphrase's -- an
    /// operating channel refused, a block without a pre-shared key, or an
    /// inactivity or mismatched element this station chose -- resets the
    /// count of refusals. One that can is judged by `wpa_supplicant`,
    /// which says `WRONG_KEY` after it where it was.
    fn disconnected(&mut self, phase: Phase, reason: u16, locally_generated: bool) -> Phase {
        match phase {
            Phase::Joined { bss } => Phase::Lost {
                since: self.now,
                bss,
            },
            Phase::Joining(attempt) => {
                let judged = attempt.by_pre_shared_key()
                    && !attempt.channel_refused
                    && !(locally_generated && NOT_THE_PASSPHRASE.contains(&reason));
                if !judged {
                    self.refusals = 0;
                }
                Phase::Joining(attempt)
            }
            phase => phase,
        }
    }

    /// The card's link up or down.
    fn linked(
        &mut self,
        phase: Phase,
        up: bool,
        commands: &mut Vec<Command>,
        reports: &mut Vec<Report>,
    ) -> Phase {
        self.supplicant.up = up;
        if !up {
            if self.readdressing.is_some_and(|until| self.now < until) {
                // The card's link taken down for an address -- one of
                // several, perhaps, heard late --: what the station does
                // goes on once it is up, and a radio switched off is found
                // when the grace ends.
                return phase;
            }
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
            phase => phase,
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
        Phase::Disabled
    }

    /// The access point of BSSID `bssid` the station knows: of the
    /// profile's network where it knows several of that BSSID -- a hidden
    /// network's beacon and its probe response are two BSSs of
    /// `wpa_supplicant`'s.
    fn seen(&self, bssid: [u8; 6]) -> Option<&Seen> {
        let wanted = self.profile.as_ref().map(|profile| profile.ssid.as_slice());
        self.bsss
            .values()
            .filter(|seen| seen.bssid == bssid)
            .max_by_key(|seen| Some(seen.ssid.as_slice()) == wanted)
    }

    /// The attempt joined, where the access point `bssid` it joined is one
    /// of the profile's network, joined as the attempt's block asks -- not
    /// what an earlier block joined, said late: said, with the access
    /// point. Otherwise the attempt goes on.
    fn joined(&mut self, attempt: Attempt, bssid: [u8; 6], reports: &mut Vec<Report>) -> Phase {
        let Some(seen) = self.seen(bssid).cloned() else {
            return Phase::Joining(attempt);
        };
        let Some(profile) = &mut self.profile else {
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
        self.backoff = None;
        self.said = None;
        Phase::Joined { bss: bssid }
    }

    /// An attempt whose passphrase was refused: counted, and at the
    /// second in a row the network left and held back.
    fn refused(
        &mut self,
        attempt: Attempt,
        commands: &mut Vec<Command>,
        reports: &mut Vec<Report>,
    ) -> Phase {
        self.refusals += 1;
        if self.refusals < REFUSALS {
            // `wpa_supplicant` tries again by itself: the next attempt is
            // watched by the deadline of the join asked -- an access point
            // that refuses every association would otherwise hold the
            // station joining for ever.
            return Phase::Joining(attempt);
        }
        // Said once, and tried again only after a wait that doubles -- not
        // sooner for the radio switched off and on or the supplicant
        // restarted -- until a passphrase is given anew: refusals can be
        // forged, so the passphrase is never dropped.
        self.refusals = 0;
        let wait = if let Some(backoff) = self.backoff {
            (backoff.wait * 2).min(RETRY.1)
        } else {
            reports.push(Report::PassphraseRefused { ssid: attempt.ssid });
            RETRY.0
        };
        let at = self.now + wait;
        self.backoff = Some(Backoff { at, wait });
        commands.push(Command::Leave);
        Phase::BackingOff { until: at }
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
        if let Some(backoff) = self.backoff
            && self.now < backoff.at
        {
            return Phase::BackingOff { until: backoff.at };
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

    use super::{Attempt, Backoff, Command, Phase, Profile, Report, Search, Seen, Station};
    use crate::supplicant::event::{Event, Held, Requested};
    use crate::supplicant::network::{KeyManagement, Passphrase};
    use crate::supplicant::request::Scan;
    use crate::wifi::security::{Personal, Proven, Security, Weakness};

    /// The BSSID of the access point of the table's network the station
    /// joins, open, `wpa_supplicant`'s BSS 1.
    const BSS: [u8; 6] = [2, 0, 0, 0, 0, 1];

    /// Another access point of the same network, BSS 2, which a roam moves
    /// to.
    const OTHER: [u8; 6] = [2, 0, 0, 0, 0, 2];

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

    /// The station in `phase`, knowing the profile and its two access
    /// points in range, with the card's link as it is in that phase.
    fn in_phase(phase: Phase) -> Station {
        let mut station = Station::new();
        let knowledge = &mut station.knowledge;
        knowledge.profile = Some(home());
        for (id, bssid) in [(1, BSS), (2, OTHER)] {
            knowledge.bsss.insert(
                id,
                Seen {
                    bssid,
                    ssid: b"home".to_vec(),
                    frequency: 2412,
                    signal: -40 - i16::from(bssid[5]),
                    security: Security::Open,
                },
            );
        }
        knowledge.supplicant.up = phase != Phase::Disabled;
        if let Phase::BackingOff { until } = phase {
            knowledge.backoff = Some(Backoff {
                at: until,
                wait: super::RETRY.0,
            });
        }
        station.phase = phase;
        station
    }

    /// The attempt of the table's join: the open network, by no key.
    fn attempt(managements: Vec<KeyManagement>) -> Attempt {
        Attempt {
            ssid: b"home".to_vec(),
            managements,
            until: Duration::from_secs(70),
            ..Attempt::default()
        }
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
                Phase::Joining(attempt(vec![KeyManagement::None])),
            ),
            ("joined", Phase::Joined { bss: BSS }),
            (
                "lost",
                Phase::Lost {
                    since: Duration::from_secs(5),
                    bss: BSS,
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

    /// A join completed with the access point `bssid`.
    const fn connected(bssid: [u8; 6]) -> Event {
        Event::Connected { bssid, id: Some(0) }
    }

    /// The card given an address at the table's moment, its link taken down
    /// for it.
    fn readdressed(station: &mut Station) -> Told {
        station.readdressed(EARLY);
        station.linked(false, EARLY)
    }

    /// What moves nothing told at the table's moment: no network found, a
    /// scan failed, an access point seen first (read by the driver), a
    /// beacon unprotected, a network held back for another reason.
    fn passed_over(station: &mut Station) -> Told {
        let mut told = (Vec::new(), Vec::new());
        for event in [
            Event::NetworkNotFound,
            Event::ScanFailed,
            Event::BssAdded { id: 3, bssid: BSS },
            Event::UnprotectedBeacon { bssid: BSS },
            Event::Held {
                id: 0,
                why: Held::AuthenticationFailed,
            },
        ] {
            let (asked, said) = station.heard(&event, EARLY);
            told.0.extend(asked);
            told.1.extend(said);
        }
        told
    }

    /// What a station asked and said.
    type Told = (Vec<Command>, Vec<Report>);

    /// An event told to a station.
    type Tell = fn(&mut Station) -> Told;

    /// Every event the table tells, by its name.
    fn events() -> [(&'static str, Tell); 22] {
        [
            ("early", |station| station.tick(EARLY)),
            ("late", |station| station.tick(LATE)),
            ("connected", |station| station.heard(&connected(BSS), EARLY)),
            ("disconnected", |station| {
                let disconnected = Event::Disconnected {
                    bssid: BSS,
                    reason: 3,
                    locally_generated: false,
                };
                station.heard(&disconnected, EARLY)
            }),
            ("radio off", |station| station.linked(false, EARLY)),
            ("link up", |station| station.linked(true, EARLY)),
            ("asked", |station| {
                let request = Event::Requested(Requested {
                    field: "PSK_PASSPHRASE".to_owned(),
                    id: 0,
                });
                station.heard(&request, EARLY)
            }),
            ("gone", |station| station.heard(&Event::Terminating, EARLY)),
            ("scan results", |station| {
                station.heard(&Event::ScanResults, EARLY)
            }),
            ("profile", |station| station.join(Some(home()), EARLY)),
            ("given", |station| {
                station.given(Passphrase::new("twelve letters".to_owned()), EARLY)
            }),
            ("attached", |station| station.attached(EARLY)),
            ("roamed", |station| station.heard(&connected(OTHER), EARLY)),
            ("wrong key", |station| {
                let held = Event::Held {
                    id: 0,
                    why: Held::WrongKey,
                };
                station.heard(&held, EARLY)
            }),
            ("sae refused", |station| {
                let refused = Event::AuthenticationRejected {
                    bssid: BSS,
                    algorithm: 3,
                    transaction: 2,
                    status: 15,
                };
                station.heard(&refused, EARLY)
            }),
            ("auth refused", |station| {
                let refused = Event::AuthenticationRejected {
                    bssid: BSS,
                    algorithm: 0,
                    transaction: 2,
                    status: 1,
                };
                station.heard(&refused, EARLY)
            }),
            ("assoc refused", |station| {
                let refused = Event::AssociationRejected { status: 17 };
                station.heard(&refused, EARLY)
            }),
            ("channel refused", |station| {
                let failed = Event::ChannelValidationFailed {
                    bssid: BSS,
                    frame: "eapol-key-m3".to_owned(),
                };
                station.heard(&failed, EARLY)
            }),
            ("bss removed", |station| {
                let removed = Event::BssRemoved { id: 1, bssid: BSS };
                station.heard(&removed, EARLY)
            }),
            ("passed over", passed_over),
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
        // A join completed on the network's access point.
        "idle | connected | idle | - | -",
        "searching | connected | searching | - | -",
        "joining | connected | joined | - | joined",
        "joined | connected | joined | - | -",
        "lost | connected | joined | - | roamed",
        "awaiting | connected | awaiting | - | -",
        "backoff | connected | backoff | - | -",
        "disabled | connected | disabled | - | -",
        // A disconnection.
        "idle | disconnected | idle | - | -",
        "searching | disconnected | searching | - | -",
        "joining | disconnected | joining | - | -",
        "joined | disconnected | lost | - | -",
        "lost | disconnected | lost | - | -",
        "awaiting | disconnected | awaiting | - | -",
        "backoff | disconnected | backoff | - | -",
        "disabled | disconnected | disabled | - | -",
        // The card's link down: the radio switched off.
        "idle | radio off | disabled | - | disabled",
        "searching | radio off | disabled | - | disabled",
        "joining | radio off | disabled | leave | disabled",
        "joined | radio off | disabled | leave | lost disabled",
        "lost | radio off | disabled | leave | lost disabled",
        "awaiting | radio off | disabled | - | disabled",
        "backoff | radio off | disabled | - | disabled",
        "disabled | radio off | disabled | - | -",
        // The card's link up: the network looked for where the radio was
        // off.
        "idle | link up | idle | - | -",
        "searching | link up | searching | - | -",
        "joining | link up | joining | - | -",
        "joined | link up | joined | - | -",
        "lost | link up | lost | - | -",
        "awaiting | link up | awaiting | - | -",
        "backoff | link up | backoff | - | -",
        "disabled | link up | joining | leave join | -",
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
        "idle | scan results | idle | - | -",
        "searching | scan results | joining | join | -",
        "joining | scan results | joining | - | -",
        "joined | scan results | joined | - | -",
        "lost | scan results | lost | - | -",
        "awaiting | scan results | awaiting | - | -",
        "backoff | scan results | backoff | - | -",
        "disabled | scan results | disabled | - | -",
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
        // The supplicant attached to again: looked for where idle.
        "idle | attached | joining | join | -",
        "searching | attached | searching | - | -",
        "joining | attached | joining | - | -",
        "joined | attached | joined | - | -",
        "lost | attached | lost | - | -",
        "awaiting | attached | awaiting | - | -",
        "backoff | attached | backoff | - | -",
        "disabled | attached | disabled | - | -",
        // A join completed on another access point of the network: a roam.
        "idle | roamed | idle | - | -",
        "searching | roamed | searching | - | -",
        "joining | roamed | joined | - | joined",
        "joined | roamed | joined | - | roamed",
        "lost | roamed | joined | - | roamed",
        "awaiting | roamed | awaiting | - | -",
        "backoff | roamed | backoff | - | -",
        "disabled | roamed | disabled | - | -",
        // A passphrase refused once, by the handshake or by SAE: counted.
        "idle | wrong key | idle | - | -",
        "searching | wrong key | searching | - | -",
        "joining | wrong key | joining | - | -",
        "joined | wrong key | joined | - | -",
        "lost | wrong key | lost | - | -",
        "awaiting | wrong key | awaiting | - | -",
        "backoff | wrong key | backoff | - | -",
        "disabled | wrong key | disabled | - | -",
        "idle | sae refused | idle | - | -",
        "searching | sae refused | searching | - | -",
        "joining | sae refused | joining | - | -",
        "joined | sae refused | joined | - | -",
        "lost | sae refused | lost | - | -",
        "awaiting | sae refused | awaiting | - | -",
        "backoff | sae refused | backoff | - | -",
        "disabled | sae refused | disabled | - | -",
        // Refusals that prove nothing of the passphrase, and a channel
        // refused: the count reset, the phase kept.
        "idle | auth refused | idle | - | -",
        "searching | auth refused | searching | - | -",
        "joining | auth refused | joining | - | -",
        "joined | auth refused | joined | - | -",
        "lost | auth refused | lost | - | -",
        "awaiting | auth refused | awaiting | - | -",
        "backoff | auth refused | backoff | - | -",
        "disabled | auth refused | disabled | - | -",
        "idle | assoc refused | idle | - | -",
        "searching | assoc refused | searching | - | -",
        "joining | assoc refused | joining | - | -",
        "joined | assoc refused | joined | - | -",
        "lost | assoc refused | lost | - | -",
        "awaiting | assoc refused | awaiting | - | -",
        "backoff | assoc refused | backoff | - | -",
        "disabled | assoc refused | disabled | - | -",
        "idle | channel refused | idle | - | -",
        "searching | channel refused | searching | - | -",
        "joining | channel refused | joining | - | -",
        "joined | channel refused | joined | - | -",
        "lost | channel refused | lost | - | -",
        "awaiting | channel refused | awaiting | - | -",
        "backoff | channel refused | backoff | - | -",
        "disabled | channel refused | disabled | - | -",
        // An access point gone: forgotten, no move.
        "idle | bss removed | idle | - | -",
        "searching | bss removed | searching | - | -",
        "joining | bss removed | joining | - | -",
        "joined | bss removed | joined | - | -",
        "lost | bss removed | lost | - | -",
        "awaiting | bss removed | awaiting | - | -",
        "backoff | bss removed | backoff | - | -",
        "disabled | bss removed | disabled | - | -",
        // What moves nothing: no network found, a scan failed, an access
        // point seen first (read by the driver), a beacon unprotected, a
        // network held back for another reason.
        "idle | passed over | idle | - | -",
        "searching | passed over | searching | - | -",
        "joining | passed over | joining | - | -",
        "joined | passed over | joined | - | -",
        "lost | passed over | lost | - | -",
        "awaiting | passed over | awaiting | - | -",
        "backoff | passed over | backoff | - | -",
        "disabled | passed over | disabled | - | -",
        // The link down for an address: no radio switched off within the
        // grace.
        "idle | readdressed | idle | - | -",
        "searching | readdressed | searching | - | -",
        "joining | readdressed | joining | - | -",
        "joined | readdressed | joined | - | -",
        "lost | readdressed | lost | - | -",
        "awaiting | readdressed | awaiting | - | -",
        "backoff | readdressed | backoff | - | -",
        "disabled | readdressed | disabled | - | -",
        // Still down as the grace ends: the radio is off.
        "idle | readdressed long | disabled | - | disabled",
        "searching | readdressed long | disabled | - | disabled",
        "joining | readdressed long | disabled | leave | disabled",
        "joined | readdressed long | disabled | leave | lost disabled",
        "lost | readdressed long | disabled | leave | lost disabled",
        "awaiting | readdressed long | disabled | - | disabled",
        "backoff | readdressed long | disabled | - | disabled",
        "disabled | readdressed long | disabled | - | -",
    ];

    /// Verifies: REQ-CI-6162, REQ-NET-203, REQ-NET-205, REQ-NET-208, REQ-NET-209, REQ-NET-211, REQ-NET-886, REQ-NET-888, REQ-NET-890. Technique: state-transition. Oracle: specification.
    ///
    /// Every phase under every event the station is told, by the module's
    /// own account of it (its `//!` and each event's documentation): the
    /// next phase, what is asked of `wpa_supplicant` and what is said. The
    /// network is open and in range, so a search finds it at once, and a
    /// passphrase given marks the open network a twin of the profile's.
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

    /// Verifies: REQ-CI-6162, REQ-NET-886, REQ-NET-205. Technique: state-transition. Oracle: specification.
    ///
    /// A passphrase refused for the second time in a row is held back by
    /// the first wait, and once more by twice that, the refusal said once.
    #[test]
    fn a_refusal_backs_off_from_joining_and_doubles_its_wait_once_refused() {
        let wrong = Event::Held {
            id: 0,
            why: Held::WrongKey,
        };
        let mut station = in_phase(Phase::Joining(attempt(vec![KeyManagement::WpaPsk])));
        station.knowledge.refusals = 1;
        let (asked, said) = station.heard(&wrong, EARLY);
        assert_eq!(
            (station.phase.clone(), words(&asked, &said)),
            (
                Phase::BackingOff {
                    until: EARLY + super::RETRY.0
                },
                (vec!["leave".to_owned()], vec!["refused".to_owned()])
            )
        );
        let mut again = in_phase(Phase::Joining(attempt(vec![KeyManagement::WpaPsk])));
        again.knowledge.refusals = 1;
        again.knowledge.backoff = Some(Backoff {
            at: Duration::ZERO,
            wait: super::RETRY.0,
        });
        let (asked, said) = again.heard(&wrong, EARLY);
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

    /// A join or a search whose profile was taken meanwhile goes on as it
    /// was: no profile to judge a completion by, none to look for.
    #[test]
    fn a_join_or_a_search_without_a_profile_goes_on_as_it_was() {
        let joining = Phase::Joining(attempt(vec![KeyManagement::None]));
        let mut station = in_phase(joining.clone());
        station.knowledge.profile = None;
        assert_eq!(station.heard(&connected(BSS), EARLY), (vec![], vec![]));
        assert_eq!(station.phase, joining);
        let search = Search::started(Duration::ZERO, Scan::default());
        let mut station = in_phase(Phase::Searching(search.clone()));
        station.knowledge.profile = None;
        assert_eq!(station.heard(&Event::ScanResults, EARLY), (vec![], vec![]));
        assert_eq!(station.phase, Phase::Searching(search));
    }

    /// Verifies: REQ-NET-210. Technique: partition. Oracle: specification.
    ///
    /// An access point is joined by a block where one of the block's key
    /// managements is the access point's: an open one by none, an OWE one
    /// by OWE, a Personal one by a suite it offers, an Enterprise or a
    /// refused one by none of the station's.
    #[test]
    fn an_access_point_fits_a_block_that_names_one_of_its_key_managements() {
        let personal = Security::Personal(Personal {
            managements: vec![KeyManagement::WpaPsk, KeyManagement::Sae],
            protection_required: false,
            hash_to_element: false,
        });
        let every = [
            KeyManagement::None,
            KeyManagement::Owe,
            KeyManagement::WpaPsk,
            KeyManagement::Sae,
        ];
        let fitting = |security: &Security| -> Vec<KeyManagement> {
            every
                .into_iter()
                .filter(|management| super::fits(security, &[*management]))
                .collect()
        };
        assert_eq!(fitting(&Security::Open), [KeyManagement::None]);
        assert_eq!(fitting(&Security::Owe), [KeyManagement::Owe]);
        assert_eq!(
            fitting(&personal),
            [KeyManagement::WpaPsk, KeyManagement::Sae]
        );
        assert_eq!(fitting(&Security::Enterprise), []);
        assert_eq!(fitting(&Security::Refused(Weakness::Wep)), []);
    }
}
