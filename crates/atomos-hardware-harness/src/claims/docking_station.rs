// SPDX-License-Identifier: Apache-2.0

//! `docking-station`: an external monitor and a wired network over one
//! USB-C or Thunderbolt connection -- a docking station -- arriving,
//! leaving, and leaving while the machine sleeps (roadmap M22.33's dock and
//! Thunderbolt cases; decision 0341, a docking station restores
//! everything, and its point 9, what only hardware shows; decision 0263).
//! The word is `docking station` throughout: the `dock` is the desktop
//! shell's (CONTRIBUTING's glossary).
//!
//! **A person's hands.** Only a person plugs a docking station in and takes
//! it away: no file of the kernel's does it as a cable does -- forcing a
//! connector off is the display's alone, a USB port's power the hub's
//! alone. The claim says each act to the machine's journal as it asks it
//! ([`Station::ask`]) -- the person reads it there, following the journal
//! on the machine or over its console; the controller relays nothing --
//! and waits for it at most `--seconds`
//! ([`SECONDS`] where none are given); an act not done within them leaves
//! the claim unmet, never failed. The machine starts undocked: a monitor
//! connected beside its built-in panel leaves the claim unmet at once.
//!
//! **What it hears.** The kernel's announcements of its devices
//! (`NETLINK_KOBJECT_UEVENT`, [`device`]): the docking station's arrival is
//! the first USB device or Thunderbolt router announced after the claim
//! asked for it -- the station's own hub or router, nearest the machine --
//! and its leaving that device's removal; a wired network card is one the
//! kernel announces with an interface and no virtual path, by the last name
//! it was announced under (udev renames the kernel's `eth0` to its lasting
//! name, which the kernel announces as a move). And what the
//! session's programs say in the journal, each entry known by its
//! catalogue's identifier ([`told`]): the compositor's first frame on a
//! monitor whose mode it set, its windows laid out anew on the monitors
//! left, and the network manager's word that a card has a carrier and is
//! joined, or is gone. Each is timed on the monotonic clock: an
//! announcement as the claim hears it, an entry as journald received it.
//! What was said from the moment an act was asked on is the act's -- the
//! compositor may hear a monitor before the claim hears the USB hub it
//! came with -- and each delay is timed from the act heard done, none less
//! than nothing. After each act the claim listens on for [`OBSERVED`] and
//! then reads what was said, the connectors' state (`/sys/class/drm`,
//! [`outputs`]) and the card's carrier, once.
//!
//! **The three cases**, in one run:
//! 1. *Arriving* ([`arrived`]): a monitor of the docking station lit --
//!    connected and driven, with the compositor's first frame on it --
//!    within [`LIT_MOST`] of the arrival, and a wired card of it with a
//!    carrier, joined by the network manager, within [`LINK_MOST`].
//! 2. *Leaving* ([`left`]): no monitor but the built-in ones lit, the
//!    compositor's windows laid out anew on what is left within
//!    [`LAID_OUT_MOST`] -- where each window goes is decision 0341's
//!    point 5, held for every sequence of arrivals and departures by
//!    `atomos-monitor`'s property test; here the compositor is held to
//!    hearing the departure and laying out on what is left --, and the
//!    card's loss said once.
//! 3. *Asleep* ([`woke_undocked`]): the docking station plugged in again
//!    (judged as the first arrival, its measures ending in `-again`), the
//!    machine asleep for [`ASLEEP`] seconds while it is taken away -- once
//!    the screen is dark; one taken away before the machine slept leaves
//!    the claim unmet --, woken by its RTC: after the wake, the same as
//!    leaving, timed from the wake.
//!
//! The compositor that began the claim is the one that ends it.
//!
//! **What it does not judge.** Where each window went: no program of the
//! session says it to anything but the compositor's own monitors, so the
//! claim holds the compositor to laying its windows out anew on what is
//! left, and leaves where they went to `atomos-monitor`'s property test.
//! Every window on an output after the leaving and the wake waits on a
//! journal line of the compositor that says each window's output (roadmap
//! M22.33, carried by 05-uiwindowsmoved).
//!
//! **Before the sleep or after it.** What was said after the sleep was
//! asked for is told apart by the wall clock: it runs on while the machine
//! is suspended, the monotonic clock does not ([`Said::after_sleep`]),
//! the lead of the one over the other read before the sleep and after
//! the wake and the line drawn halfway; a machine suspended for less than
//! [`SLEPT_LEAST`] leaves the claim unmet. The
//! windows laid out anew, or the card's loss said, before the sleep is the
//! docking station taken away before the machine slept: the claim is
//! unmet, and no wake is judged by it ([`after_the_sleep`]).

use std::os::fd::OwnedFd;
use std::time::{Duration, Instant};

use atomos_journal::message::compositor::{
    COMPOSITOR_FIRST_FRAME_AFTER_MODE_SET, COMPOSITOR_MONITORS_LAID_OUT,
};
use atomos_journal::message::network_manager::NETWORK_MANAGER_PROFILES_CHANGED;
use atomos_node::journal::file::Entry;
use atomos_syscall::event::{self, PollFd, PollFlags};
use atomos_syscall::net::Waiting;
use atomos_syscall::net::netlink::uevent::{self, Action, Announcement, Heard};
use atomos_syscall::net::sockopt;
use atomos_syscall::time::{ClockId, Timespec, clock_gettime};
use atomos_syscall_process::Errno;

use crate::claims::suspend::Sleep;
use crate::command::Settings;
use crate::journal_reader::{self, BATCH, BATCHES, Journals};
use crate::machine::Machine;
use crate::pace::{Pace, Wall};
use crate::record::{Measure, Record, Unit, Verdict};
use crate::session;

/// The claim's word.
pub const CLAIM: &str = "docking-station";

/// What the claim traces to.
pub const REQUIREMENTS: [&str; 3] = ["M22.33", "0341", "0263"];

/// The seconds each act of the person's is waited for where none are
/// given: two minutes, for a person told by the journal.
pub const SECONDS: u32 = 120;

/// The longest from the docking station's arrival to its monitor's first
/// frame: decision 0341's point 4 applies an arrival 6 s after its change
/// began at the latest, and a USB-C docking station trains its link to
/// the monitor after its USB hub is announced -- two seconds more.
/// First values, which the claim's first runs measure.
pub const LIT_MOST: Duration = Duration::from_secs(8);

/// The longest from the arrival to the card's carrier, joined: its USB or
/// `PCIe` device found and bound, and the link's autonegotiation, which takes
/// gigabit Ethernet a few seconds.
pub const LINK_MOST: Duration = Duration::from_secs(10);

/// The longest from the departure, or the wake, to the windows laid out
/// anew on the monitors left: decision 0341's point 4 waits 0.5 s of quiet
/// for a set it knows, and the built-in panel alone is one.
pub const LAID_OUT_MOST: Duration = Duration::from_secs(2);

/// How long after each act the claim lets pass before it reads what was
/// heard and said: the longest bound, and journald's delivery of what was
/// said within it.
pub const OBSERVED: Duration = Duration::from_secs(15);

/// The seconds the machine sleeps in the third case: the person's time to
/// take the docking station away.
pub const ASLEEP: u32 = 60;

/// The least time suspended in which what was said before the sleep is
/// told from what was said after the wake: the wall clock's lead over the
/// monotonic one is read to the microsecond, and a docking station taken
/// away wakes the machine at once on many laptops, so a sleep of a few
/// seconds is judged as a wake.
pub const SLEPT_LEAST: Duration = Duration::from_secs(1);

/// Where DRM lists its cards' connectors, `card<n>-<connector>` each.
pub const CONNECTORS: &str = "/sys/class/drm";

/// The kinds of connector a built-in panel is on, as DRM names them.
pub const BUILT_IN: [&str; 3] = ["eDP", "LVDS", "DSI"];

/// Where the kernel says a network card's state.
pub const NETWORK: &str = "/sys/class/net";

/// The bytes the claim's socket holds unread at most: a docking station
/// announces its every device at once -- hubs, their interfaces, a card,
/// its sound -- which the kernel's default buffer may not hold.
pub const RECEIVE_BUFFER: usize = 16 * 1024 * 1024;

/// A device the claim tells apart among the kernel's announcements.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Device {
    /// A USB device or a Thunderbolt router, by its path under `/sys`: the
    /// first one announced after the arrival was asked for is the docking
    /// station.
    Station(String),
    /// A wired network card, by its interface's name.
    Card(String),
}

/// A device announced, and when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Announced {
    /// When the claim heard it, on the monotonic clock, in microseconds:
    /// as it came where the claim waited for it, at the end of the window
    /// where it was read after one.
    pub at_us: u64,
    /// Whether it came; it went otherwise.
    pub added: bool,
    /// The device.
    pub device: Device,
}

impl Announced {
    /// The docking station's path under `/sys`, where it is one.
    #[must_use]
    pub fn station(&self) -> Option<&str> {
        match &self.device {
            Device::Station(path) => Some(path),
            Device::Card(_) => None,
        }
    }
}

/// The device an announcement of the kernel's is, and whether it came:
/// none where it is no device the claim tells apart, or neither came nor
/// went. A card renamed comes again under its new name.
#[must_use]
pub fn device(announcement: &Announcement<'_>) -> Option<(Device, bool)> {
    let added = match (announcement.action(), announcement.subsystem()) {
        (Action::Add, _) | (Action::Move, b"net") => true,
        (Action::Remove, _) => false,
        _ => return None,
    };
    let path = String::from_utf8_lossy(announcement.devpath()).into_owned();
    let devtype = announcement.field("DEVTYPE");
    let device = match (announcement.subsystem(), devtype) {
        (b"usb", Some(b"usb_device")) | (b"thunderbolt", Some(b"thunderbolt_device")) => {
            Device::Station(path)
        }
        (b"net", None) if !path.starts_with("/devices/virtual/") => {
            Device::Card(String::from_utf8_lossy(announcement.field("INTERFACE")?).into_owned())
        }
        _ => return None,
    };
    Some((device, added))
}

/// What a program of the session said that the claim reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Told {
    /// The compositor showed a monitor's first frame since its mode set:
    /// the monitor by its connector's name.
    FirstFrame(String),
    /// The compositor laid its windows out on the monitors it shows.
    LaidOut,
    /// The network manager joined a card that has a carrier, by name.
    Carrier(String),
    /// The network manager left what was joined on a card gone, by name.
    Gone(String),
}

/// What was said, and when journald received it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Said {
    /// When, on the monotonic clock, in microseconds.
    pub at_us: u64,
    /// When, on the wall clock, in microseconds since the epoch: how far
    /// it is ahead of [`Said::at_us`] grows by the time the machine slept,
    /// which tells what was said after a sleep from what was said before
    /// it ([`Said::after_sleep`]).
    pub wall_us: u64,
    /// What.
    pub told: Told,
}

/// What `entry` says that the claim reads, by its message's identifier;
/// the monitor by the connector's name its sentence begins with (the
/// compositor's `<name> flipped to its first frame since its mode set`),
/// the network manager's card by the name its sentence gives it
/// (`profile::layer`'s `the card <name> has a carrier` and
/// `the card <name> is gone`). None for any other entry.
#[must_use]
pub fn told(entry: &Entry) -> Option<Said> {
    let id = entry.field("MESSAGE_ID")?;
    let message = String::from_utf8_lossy(entry.field("MESSAGE")?).into_owned();
    let told = if id == COMPOSITOR_FIRST_FRAME_AFTER_MODE_SET.id().as_bytes() {
        let (monitor, _) = message.split_once(" flipped ")?;
        Told::FirstFrame(monitor.to_owned())
    } else if id == COMPOSITOR_MONITORS_LAID_OUT.id().as_bytes() {
        Told::LaidOut
    } else if id == NETWORK_MANAGER_PROFILES_CHANGED.id().as_bytes() {
        let (card, rest) = message.strip_prefix("the card ")?.split_once(' ')?;
        if rest.starts_with("has a carrier") {
            Told::Carrier(card.to_owned())
        } else if rest.starts_with("is gone") {
            Told::Gone(card.to_owned())
        } else {
            return None;
        }
    } else {
        return None;
    };
    Some(Said {
        at_us: entry.monotonic,
        wall_us: entry.realtime,
        told,
    })
}

impl Said {
    /// Whether it was said with the wall clock at least `midway_us` ahead
    /// of the monotonic clock: after a sleep where `midway_us` is the lead
    /// before it and half the time suspended -- the monotonic clock leaves
    /// the time suspended out, the wall clock does not.
    #[must_use]
    pub const fn after_sleep(&self, midway_us: u64) -> bool {
        self.wall_us.saturating_sub(self.at_us) >= midway_us
    }
}

/// What was `said` from the sleep's asking at `asked_us` on, the wall
/// clock `before_us` ahead of the monotonic one as the machine went to
/// sleep and `after_us` ahead as it woke, kept where it was said after the
/// wake: nearer the lead after than the lead before.
///
/// # Errors
///
/// [`NoWake`] where no wake is judged: the machine was suspended for less
/// than [`SLEPT_LEAST`], or the windows were laid out anew, or the loss of
/// the docking station's card `card` was said, before the sleep.
pub fn after_the_sleep(
    said: Vec<Said>,
    (asked_us, before_us, after_us): (u64, u64, u64),
    card: Option<&str>,
) -> Result<Vec<Said>, NoWake> {
    let suspended = after_us.saturating_sub(before_us);
    if suspended < microseconds(SLEPT_LEAST) {
        return Err(NoWake::Blink {
            suspended_ms: suspended / 1_000,
        });
    }
    let midway = before_us.saturating_add(suspended / 2);
    let (after, before): (Vec<Said>, Vec<Said>) = said
        .into_iter()
        .filter(|said| said.at_us >= asked_us)
        .partition(|said| said.after_sleep(midway));
    let gone = |said: &Said| match &said.told {
        Told::LaidOut => true,
        Told::Gone(gone) => Some(gone.as_str()) == card,
        Told::FirstFrame(_) | Told::Carrier(_) => false,
    };
    if before.iter().any(gone) {
        return Err(NoWake::TakenAway);
    }
    Ok(after)
}

/// Why no wake is judged after the sleep the third case asked for.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum NoWake {
    /// The machine was suspended for less than [`SLEPT_LEAST`]: too short
    /// a time to tell what was said before the sleep from what was said
    /// after the wake.
    #[error(
        "the machine was suspended for {suspended_ms} ms, less than {} ms: too short to tell what was said before the sleep from what was said after the wake",
        SLEPT_LEAST.as_millis()
    )]
    Blink {
        /// How long it was suspended, in milliseconds.
        suspended_ms: u64,
    },
    /// The windows were laid out anew, or the card's loss said, before
    /// the sleep.
    #[error("the docking station was taken away before the machine slept")]
    TakenAway,
}

/// A connector of a DRM card, as the kernel says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Output {
    /// Its name, as DRM names it: `DP-3`.
    pub connector: String,
    /// Whether a monitor is connected to it.
    pub connected: bool,
    /// Whether a CRTC drives it: the compositor shows the monitor.
    pub enabled: bool,
}

/// Whether the connector DRM names `connector` is a built-in panel's
/// ([`BUILT_IN`]): its kind one of them, then a dash.
#[must_use]
pub fn built_in(connector: &str) -> bool {
    BUILT_IN.iter().any(|kind| {
        connector
            .strip_prefix(kind)
            .is_some_and(|rest| rest.starts_with('-'))
    })
}

impl Output {
    /// Whether it is a built-in panel's ([`built_in`]).
    #[must_use]
    pub fn built_in(&self) -> bool {
        built_in(&self.connector)
    }

    /// Whether its monitor is lit: connected and driven.
    #[must_use]
    pub const fn lit(&self) -> bool {
        self.connected && self.enabled
    }
}

/// Every connector of `machine`'s DRM cards, by name: each directory
/// `card<n>-<connector>` of [`CONNECTORS`], its `status` and `enabled`.
#[must_use]
pub fn outputs(machine: &Machine) -> Vec<Output> {
    machine
        .names(CONNECTORS)
        .into_iter()
        .filter_map(|name| {
            let (card, connector) = name.split_once('-')?;
            card.strip_prefix("card")?
                .bytes()
                .all(|byte| byte.is_ascii_digit())
                .then_some(())?;
            let read = |file: &str| {
                machine
                    .text(&format!("{CONNECTORS}/{name}/{file}"))
                    .map_or_else(|_| String::new(), |text| text.trim().to_owned())
            };
            Some(Output {
                connector: connector.to_owned(),
                connected: read("status") == "connected",
                enabled: read("enabled") == "enabled",
            })
        })
        .collect()
}

/// Whether the kernel says `card` has a carrier; none where it says
/// nothing of it -- the card is gone.
#[must_use]
pub fn carrier(machine: &Machine, card: &str) -> Option<bool> {
    machine
        .integer(&format!("{NETWORK}/{card}/carrier"))
        .ok()
        .map(|carrier| carrier == 1)
}

/// What was heard and said after an act, and what the machine shows once
/// [`OBSERVED`] passed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Seen {
    /// The devices announced since the act was asked, in their order.
    pub announced: Vec<Announced>,
    /// What the session's programs said since then.
    pub said: Vec<Said>,
    /// Every connector.
    pub outputs: Vec<Output>,
}

/// A case's judgement: its measures, what it found wrong, and the card it
/// found, where it found one.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Judged {
    /// Its measures.
    pub measures: Vec<Measure>,
    /// What it found wrong, a sentence each.
    pub faults: Vec<String>,
    /// What it found right, a sentence each.
    pub evidence: Vec<String>,
    /// The docking station's wired card, by name.
    pub card: Option<String>,
    /// The docking station's path under `/sys`, where an arrival judged
    /// it.
    pub station: String,
}

/// The first of `said` at `asked_us` or after that `wanted` selects, and
/// how long after `at_us` it was said, in microseconds: nothing where it
/// was said before.
fn first_after(
    said: &[Said],
    (asked_us, at_us): (u64, u64),
    wanted: impl Fn(&Told) -> bool,
) -> Option<u64> {
    said.iter()
        .filter(|said| said.at_us >= asked_us && wanted(&said.told))
        .map(|said| said.at_us.saturating_sub(at_us))
        .min()
}

/// `bound` in microseconds.
fn microseconds(bound: Duration) -> u64 {
    u64::try_from(bound.as_micros()).unwrap_or(u64::MAX)
}

/// `name` measured `after` microseconds.
fn timed(name: &str, after: u64) -> Measure {
    Measure::new(
        name,
        i64::try_from(after).unwrap_or(i64::MAX),
        Unit::Microseconds,
    )
}

/// The docking station's arrival, asked for at the first of `times` and
/// heard at the second, judged from what was `seen` since it was asked and
/// the kernel's word of its cards' carriers, `carrier`: a monitor of it
/// lit, the compositor's first frame on one within [`LIT_MOST`] of the
/// arrival, and a wired card of it joined with a carrier within
/// [`LINK_MOST`] -- the last card that came, by its lasting name.
#[must_use]
pub fn arrived(times: (u64, u64), seen: &Seen, carrier: &dyn Fn(&str) -> Option<bool>) -> Judged {
    let asked_us = times.0;
    let mut judged = Judged::default();
    let lit: Vec<&str> = seen
        .outputs
        .iter()
        .filter(|output| output.lit() && !output.built_in())
        .map(|output| output.connector.as_str())
        .collect();
    if lit.is_empty() {
        judged
            .faults
            .push("no monitor but a built-in one is lit after the arrival".to_owned());
    } else {
        judged
            .evidence
            .push(format!("lit after the arrival: {}", lit.join(", ")));
    }
    match first_after(
        &seen.said,
        times,
        |told| matches!(told, Told::FirstFrame(monitor) if !built_in(monitor)),
    ) {
        Some(after) => {
            judged.measures.push(timed("lit-after-arrival", after));
            if after > microseconds(LIT_MOST) {
                judged.faults.push(format!(
                    "the first frame on the docking station's monitor came {} ms after the arrival, more than {} ms",
                    after / 1_000,
                    LIT_MOST.as_millis()
                ));
            }
        }
        None => judged.faults.push(
            "the compositor said no first frame on a monitor but a built-in one after the arrival"
                .to_owned(),
        ),
    }
    let card = seen
        .announced
        .iter()
        .rev()
        .find_map(|announced| match &announced.device {
            Device::Card(card) if announced.added && announced.at_us >= asked_us => {
                Some(card.clone())
            }
            _ => None,
        });
    let Some(card) = card else {
        judged
            .faults
            .push("no wired network card came with the docking station".to_owned());
        return judged;
    };
    match first_after(
        &seen.said,
        times,
        |told| matches!(told, Told::Carrier(joined) if *joined == card),
    ) {
        Some(after) => {
            judged.measures.push(timed("link-after-arrival", after));
            if after > microseconds(LINK_MOST) {
                judged.faults.push(format!(
                    "the card {card} was joined with a carrier {} ms after the arrival, more than {} ms",
                    after / 1_000,
                    LINK_MOST.as_millis()
                ));
            }
        }
        None => judged.faults.push(format!(
            "the network manager said no carrier of the card {card}"
        )),
    }
    if carrier(&card) != Some(true) {
        judged.faults.push(format!(
            "the kernel says no carrier of the card {card} at the end"
        ));
    }
    judged.card = Some(card);
    judged
}

/// How the docking station came to be gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Case {
    /// Taken away while the machine ran.
    Leaving,
    /// Taken away while the machine slept, found gone at the wake.
    Waking,
}

impl Case {
    /// The word its measures end in: `after-leaving`, `after-waking`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Leaving => "after-leaving",
            Self::Waking => "after-waking",
        }
    }

    /// When, as its sentences say it.
    #[must_use]
    pub const fn when(self) -> &'static str {
        match self {
            Self::Leaving => "after the docking station left",
            Self::Waking => "after the wake",
        }
    }
}

/// The docking station gone as `case` says, asked for at the first of
/// `times` and found gone at the second, judged from what was `seen` since
/// it was asked, the station's card `card` where its arrival found one: no
/// monitor but a built-in one lit, the windows laid out anew within
/// [`LAID_OUT_MOST`] of its going, and the card's loss said once.
#[must_use]
pub fn gone(case: Case, times: (u64, u64), seen: &Seen, card: Option<&str>) -> Judged {
    let (word, when) = (case.word(), case.when());
    let mut judged = Judged::default();
    for output in seen
        .outputs
        .iter()
        .filter(|output| output.lit() && !output.built_in())
    {
        judged.faults.push(format!(
            "the monitor on {} is still lit {when}",
            output.connector
        ));
    }
    match first_after(&seen.said, times, |told| *told == Told::LaidOut) {
        Some(after) => {
            judged
                .measures
                .push(timed(&format!("laid-out-{word}"), after));
            if after > microseconds(LAID_OUT_MOST) {
                judged.faults.push(format!(
                    "the windows were laid out anew {} ms {when}, more than {} ms",
                    after / 1_000,
                    LAID_OUT_MOST.as_millis()
                ));
            }
        }
        None => judged.faults.push(format!(
            "the compositor laid its windows out on no monitor {when}"
        )),
    }
    let Some(card) = card else {
        judged.evidence.push(format!(
            "no card's loss is asked {when}: the arrival found none"
        ));
        return judged;
    };
    let said = seen
        .said
        .iter()
        .filter(|said| said.at_us >= times.0 && said.told == Told::Gone(card.to_owned()))
        .count();
    judged.measures.push(Measure::new(
        &format!("link-loss-said-{word}"),
        i64::try_from(said).unwrap_or(i64::MAX),
        Unit::Count,
    ));
    if said != 1 {
        judged.faults.push(format!(
            "the loss of the card {card} was said {said} times {when}, not once"
        ));
    }
    judged
}

/// The docking station's leaving, asked for and heard at `times`: [`gone`]
/// after it.
#[must_use]
pub fn left(times: (u64, u64), seen: &Seen, card: Option<&str>) -> Judged {
    gone(Case::Leaving, times, seen, card)
}

/// The machine put to sleep and woken at `times` with the docking station
/// taken away while it slept: [`gone`] after the wake.
#[must_use]
pub fn woke_undocked(times: (u64, u64), seen: &Seen, card: Option<&str>) -> Judged {
    gone(Case::Waking, times, seen, card)
}

/// Why the claim could not listen or act.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The kernel's announcements could not be listened to or read.
    #[error("the kernel's announcements could not be heard")]
    Announcements(#[source] Errno),
    /// The kernel's announcements were lost: its socket's buffer ran over.
    #[error("the kernel's announcements ran over the socket's buffer and were lost")]
    Lost,
    /// The journal could not be read.
    #[error(transparent)]
    Journal(#[from] journal_reader::Error),
    /// The machine could not be put to sleep or woken by its alarm.
    #[error("the machine could not sleep")]
    Sleep(#[source] crate::sleep::Error),
    /// The monotonic clock could not be read.
    #[error("the monotonic clock could not be read")]
    Clock(#[source] Errno),
}

/// How the claim asks a person, listens to the machine and sleeps it.
pub trait Station {
    /// `act` said to the person at the machine.
    fn ask(&mut self, act: &str);

    /// The first device announced within `bound` that `wanted` selects;
    /// what is announced meanwhile is kept for [`Station::heard`].
    ///
    /// # Errors
    ///
    /// [`Error`] where the announcements could not be heard.
    fn awaited(
        &mut self,
        wanted: &dyn Fn(&Device, bool) -> bool,
        bound: Duration,
    ) -> Result<Option<Announced>, Error>;

    /// Listened on for `window`, then every device announced and
    /// everything said since the last time it was asked, in their order.
    ///
    /// # Errors
    ///
    /// [`Error`] where the announcements or the journal could not be read.
    fn heard(&mut self, window: Duration) -> Result<(Vec<Announced>, Vec<Said>), Error>;

    /// What of the journal could not be read while the claim listened, a
    /// line each: none where all of it read.
    fn unread(&mut self) -> Vec<String>;

    /// The monotonic clock, in microseconds.
    ///
    /// # Errors
    ///
    /// [`Error::Clock`] where it does not read.
    fn now(&mut self) -> Result<u64, Error>;

    /// How far the wall clock is ahead of the monotonic clock, in
    /// microseconds.
    ///
    /// # Errors
    ///
    /// [`Error::Clock`] where either does not read.
    fn ahead(&mut self) -> Result<u64, Error>;

    /// The machine asleep for `seconds`, woken by its RTC.
    ///
    /// # Errors
    ///
    /// [`Error::Sleep`] where it could not be.
    fn sleep(&mut self, machine: &Machine, seconds: u32) -> Result<(), Error>;
}

/// The claim asked of the machine.
#[must_use]
pub fn run(machine: &Machine, settings: &Settings) -> Record {
    match Live::opened(machine) {
        Ok(mut live) => measured(machine, settings, &mut live),
        Err(error) => unmet(record(), &atomos_error::said(&error)),
    }
}

/// The claim's record before anything is asked.
fn record() -> Record {
    Record {
        claim: CLAIM.to_owned(),
        requirements: REQUIREMENTS.iter().map(|&id| id.to_owned()).collect(),
        verdict: Verdict::Held,
        measures: Vec::new(),
        evidence: Vec::new(),
    }
}

/// The claim asked of `machine` through `station`.
pub fn measured(machine: &Machine, settings: &Settings, station: &mut impl Station) -> Record {
    let mut record = record();
    let docked: Vec<String> = outputs(machine)
        .into_iter()
        .filter(|output| output.connected && !output.built_in())
        .map(|output| output.connector)
        .collect();
    if !docked.is_empty() {
        return unmet(
            record,
            &format!(
                "a monitor is connected on {} already: the claim starts undocked",
                docked.join(", ")
            ),
        );
    }
    let bound = Duration::from_secs(settings.seconds.unwrap_or(SECONDS).into());
    let compositors = session::compositors(machine);
    let mut faults = Vec::new();
    let outcome = cases(machine, station, bound, (&mut record, &mut faults));
    record.evidence.extend(
        station
            .unread()
            .into_iter()
            .map(|line| format!("the journal was not read whole: {line}")),
    );
    let woke = session::compositors(machine);
    if woke == compositors {
        record.evidence.push(format!(
            "the compositor's processes before and after: {compositors:?}"
        ));
    } else {
        faults.push(format!(
            "the compositor's processes were {compositors:?} and are {woke:?}"
        ));
    }
    record.evidence.push(format!(
        "bounds: a monitor lit within {} ms and the card joined with a carrier within {} ms of the arrival, the windows laid out anew within {} ms of the leaving or the wake, the card's loss said once",
        LIT_MOST.as_millis(),
        LINK_MOST.as_millis(),
        LAID_OUT_MOST.as_millis()
    ));
    let undone = match outcome {
        Ok(undone) => undone,
        Err(error) => Some(atomos_error::said(&error)),
    };
    if !faults.is_empty() {
        record.verdict = Verdict::Failed;
        record.evidence.extend(faults);
        record.evidence.extend(undone);
    } else if let Some(undone) = undone {
        record = unmet(record, &undone);
    }
    record
}

/// The three cases asked of `machine` through `station`, each act waited
/// for at most `bound`, their measures and evidence taken into `record`
/// and their faults into `faults`: none where every act was done, else
/// the act not done.
///
/// # Errors
///
/// [`Error`] where the machine could not be heard or slept.
fn cases(
    machine: &Machine,
    station: &mut impl Station,
    bound: Duration,
    (record, faults): (&mut Record, &mut Vec<String>),
) -> Result<Option<String>, Error> {
    // 1: arriving.
    let Some((_, judged)) = arrival(machine, station, bound, "")? else {
        return Ok(Some(format!(
            "no docking station arrived within {} s",
            bound.as_secs()
        )));
    };
    let card = judged.card.clone();
    let path = judged.station.clone();
    take(record, faults, judged, "");
    // 2: leaving.
    let asked_us = station.now()?;
    station.ask(&format!(
        "take the docking station away now, within {} s",
        bound.as_secs()
    ));
    let Some(departure) = station.awaited(
        &|device, added| !added && *device == Device::Station(path.clone()),
        bound,
    )?
    else {
        return Ok(Some(format!(
            "the docking station was not taken away within {} s",
            bound.as_secs()
        )));
    };
    let seen = observed(machine, station)?;
    let judged = left((asked_us, departure.at_us), &seen, card.as_deref());
    take(record, faults, judged, "");
    // 3: plugged in again, and taken away while the machine sleeps.
    let Some((docked, mut judged)) = arrival(machine, station, bound, "again ")? else {
        return Ok(Some(format!(
            "no docking station arrived again within {} s",
            bound.as_secs()
        )));
    };
    let card = judged.card.clone();
    for measure in &mut judged.measures {
        measure.name.push_str("-again");
    }
    take(record, faults, judged, "again: ");
    let asked_us = station.now()?;
    station.ask(&format!(
        "the machine sleeps for {ASLEEP} s now: take the docking station away once its screen is dark"
    ));
    // Taken away before the machine slept, it is a second leaving, not
    // the case asked.
    if !machine.path(&docked).exists() {
        return Ok(Some(
            "the docking station was taken away before the machine slept".to_owned(),
        ));
    }
    let before_us = station.ahead()?;
    station.sleep(machine, ASLEEP)?;
    let after_us = station.ahead()?;
    let woke_us = station.now()?;
    let mut seen = observed(machine, station)?;
    if machine.path(&docked).exists() {
        return Ok(Some(
            "the docking station was still there when the machine woke".to_owned(),
        ));
    }
    // Only what was said after the wake is the wake's.
    match after_the_sleep(
        std::mem::take(&mut seen.said),
        (asked_us, before_us, after_us),
        card.as_deref(),
    ) {
        Ok(after) => seen.said = after,
        Err(why) => return Ok(Some(atomos_error::said(&why))),
    }
    let judged = woke_undocked((asked_us, woke_us), &seen, card.as_deref());
    take(record, faults, judged, "");
    Ok(None)
}

/// What `station` hears and says over [`OBSERVED`], and `machine`'s
/// connectors at its end.
///
/// # Errors
///
/// [`Error`] where the announcements or the journal could not be read.
fn observed(machine: &Machine, station: &mut impl Station) -> Result<Seen, Error> {
    let (announced, said) = station.heard(OBSERVED)?;
    Ok(Seen {
        announced,
        said,
        outputs: outputs(machine),
    })
}

/// The docking station asked for and its arrival judged, `again` said in
/// the request: the station's directory under `/sys` and the judgement,
/// or none where none arrived within `bound`.
fn arrival(
    machine: &Machine,
    station: &mut impl Station,
    bound: Duration,
    again: &str,
) -> Result<Option<(String, Judged)>, Error> {
    let asked_us = station.now()?;
    station.ask(&format!(
        "plug the docking station in {again}now, with its monitor and its network cable, within {} s",
        bound.as_secs()
    ));
    let Some(arrival) = station.awaited(
        &|device, added| added && matches!(device, Device::Station(_)),
        bound,
    )?
    else {
        return Ok(None);
    };
    let path = arrival.station().unwrap_or_default().to_owned();
    let seen = observed(machine, station)?;
    let mut judged = arrived((asked_us, arrival.at_us), &seen, &|card| {
        carrier(machine, card)
    });
    judged
        .evidence
        .insert(0, format!("the docking station arrived as {path}"));
    judged.station.clone_from(&path);
    Ok(Some((format!("/sys{path}"), judged)))
}

/// `judged` taken into `record`, its faults into `faults`, each sentence
/// led by `lead`.
fn take(record: &mut Record, faults: &mut Vec<String>, judged: Judged, lead: &str) {
    record.measures.extend(judged.measures);
    record.evidence.extend(
        judged
            .evidence
            .into_iter()
            .map(|line| format!("{lead}{line}")),
    );
    faults.extend(
        judged
            .faults
            .into_iter()
            .map(|line| format!("{lead}{line}")),
    );
}

/// `record` unmet, for `why`.
fn unmet(mut record: Record, why: &str) -> Record {
    record.verdict = Verdict::Unmet;
    record.evidence.push(why.to_owned());
    record
}

/// The machine itself: the kernel's announcements on a socket of the
/// claim's own, its journal from the claim's start, its sleeps by its RTC.
#[derive(Debug)]
pub struct Live {
    machine: Machine,
    socket: OwnedFd,
    buffer: Vec<u8>,
    pending: Vec<Announced>,
    journals: Journals,
    unread: Vec<String>,
}

impl Live {
    /// `machine` listened to from now on.
    ///
    /// # Errors
    ///
    /// [`Error`] where its announcements cannot be listened to or its
    /// journal not opened.
    pub fn opened(machine: &Machine) -> Result<Self, Error> {
        let socket = uevent::listen(Waiting::Returns).map_err(Error::Announcements)?;
        // Beyond the machine's `net.core.rmem_max` with the rights the
        // harness runs with, as far as it allows without them: a buffer
        // that runs over all the same is said ([`Error::Lost`]), never
        // judged.
        let _held = sockopt::set_socket_recv_buffer_size_forced(&socket, RECEIVE_BUFFER)
            .or_else(|_| sockopt::set_socket_recv_buffer_size(&socket, RECEIVE_BUFFER));
        Self::over(machine, socket)
    }

    /// `machine` listened to from now on, its announcements read from
    /// `socket`.
    ///
    /// # Errors
    ///
    /// [`Error`] where its journal cannot be opened.
    fn over(machine: &Machine, socket: OwnedFd) -> Result<Self, Error> {
        Ok(Self {
            machine: machine.clone(),
            socket,
            buffer: vec![0; uevent::LONGEST],
            pending: Vec::new(),
            journals: Journals::from_now(machine)?,
            unread: Vec::new(),
        })
    }

    /// Every announcement waiting on the socket, read into `pending`.
    fn drained(&mut self) -> Result<(), Error> {
        loop {
            let at_us = monotonic_us()?;
            let Some(heard) =
                uevent::receive(&self.socket, &mut self.buffer).map_err(Error::Announcements)?
            else {
                return Ok(());
            };
            self.pending.extend(kept(&heard, at_us)?);
        }
    }

    /// The socket waited on for at most `left`, until something is on it.
    fn waited(&self, left: Duration) -> Result<(), Error> {
        let mut ready = [PollFd::new(&self.socket, PollFlags::IN)];
        event::poll(&mut ready, Some(&Timespec::from(left))).map_err(Error::Announcements)?;
        Ok(())
    }
}

/// What `look` finds, asked with the time left until `deadline` -- each
/// look waits at most that long -- and asked again while it finds nothing
/// and time is left; none where the deadline passed with nothing found.
/// A deadline passed already is looked at once.
///
/// # Errors
///
/// [`Error`] where a look fails.
fn until<T>(
    deadline: Instant,
    mut look: impl FnMut(Duration) -> Result<Option<T>, Error>,
) -> Result<Option<T>, Error> {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if let Some(found) = look(left)? {
            return Ok(Some(found));
        }
        if left.is_zero() {
            return Ok(None);
        }
    }
}

/// What one read of the announcements, `heard` at `at_us`, adds to what the
/// claim keeps: a device it tells apart, or nothing -- an announcement of
/// another device, or a datagram that is none.
///
/// # Errors
///
/// [`Error::Lost`] where announcements were lost: what they said cannot be
/// judged.
fn kept(heard: &Heard<'_>, at_us: u64) -> Result<Option<Announced>, Error> {
    match heard {
        Heard::Announced(announcement) => {
            Ok(device(announcement).map(|(device, added)| Announced {
                at_us,
                added,
                device,
            }))
        }
        Heard::Lost => Err(Error::Lost),
        Heard::Refused(_) | Heard::Ended => Ok(None),
    }
}

/// The monotonic clock, in microseconds.
///
/// # Errors
///
/// [`Error::Clock`] where the kernel does not read it.
fn monotonic_us() -> Result<u64, Error> {
    clock_us(ClockId::Monotonic)
}

/// The clock `clock`, in microseconds.
///
/// # Errors
///
/// [`Error::Clock`] where the kernel does not read it.
fn clock_us(clock: ClockId) -> Result<u64, Error> {
    let now = clock_gettime(clock).map_err(Error::Clock)?;
    Ok(u64::try_from(now.tv_sec).unwrap_or(0) * 1_000_000
        + u64::try_from(now.tv_nsec).unwrap_or(0) / 1_000)
}

impl Station for Live {
    fn ask(&mut self, act: &str) {
        // A step the journal could not take is no fault of the machine's:
        // the person, following the journal, is not told, and an act not
        // done leaves the claim unmet.
        let _said = crate::journal::note(
            &self.machine.path(atomos_journal::SOCKET),
            &format!("{CLAIM}: {act}"),
        );
    }

    fn awaited(
        &mut self,
        wanted: &dyn Fn(&Device, bool) -> bool,
        bound: Duration,
    ) -> Result<Option<Announced>, Error> {
        // Nothing is pending when an act is awaited: what the last act
        // left was taken by [`Station::heard`] after it. So the socket is
        // waited on first, until something comes or the bound ends.
        until(Instant::now() + bound, |left| {
            self.waited(left)?;
            self.drained()?;
            let index = self
                .pending
                .iter()
                .position(|announced| wanted(&announced.device, announced.added));
            let Some(index) = index else {
                self.pending.clear();
                return Ok(None);
            };
            let found = self.pending.remove(index);
            // What came before it is the act's past, not its sequel.
            self.pending.drain(..index);
            Ok(Some(found))
        })
    }

    fn heard(&mut self, window: Duration) -> Result<(Vec<Announced>, Vec<Said>), Error> {
        // Read as it comes, each announcement timed as it came and none
        // left to run the buffer over.
        until(Instant::now() + window, |left| {
            self.waited(left)?;
            self.drained()?;
            Ok(None::<()>)
        })?;
        let held = self
            .journals
            .read(&|entry| told(entry).is_some(), (BATCH, BATCHES));
        let said = held.entries.iter().filter_map(told).collect();
        self.unread.extend(held.unread);
        Ok((std::mem::take(&mut self.pending), said))
    }

    fn unread(&mut self) -> Vec<String> {
        std::mem::take(&mut self.unread)
    }

    fn now(&mut self) -> Result<u64, Error> {
        monotonic_us()
    }

    fn ahead(&mut self) -> Result<u64, Error> {
        let monotonic = monotonic_us()?;
        Ok(clock_us(ClockId::Realtime)?.saturating_sub(monotonic))
    }

    fn sleep(&mut self, machine: &Machine, seconds: u32) -> Result<(), Error> {
        slept(
            machine,
            &mut Wall,
            &mut crate::claims::suspend::Kernel,
            seconds,
        )
    }
}

/// `machine` put to sleep by `sleep` for `seconds`, its RTC's alarm armed
/// by `pace`'s clock to wake it, and cleared after.
///
/// # Errors
///
/// [`Error::Sleep`] where the alarm could not be armed or cleared, or the
/// machine not put to sleep.
fn slept(
    machine: &Machine,
    pace: &mut impl Pace,
    sleep: &mut impl Sleep,
    seconds: u32,
) -> Result<(), Error> {
    crate::sleep::arm(machine, pace, seconds).map_err(Error::Sleep)?;
    let asleep = sleep.sleep(machine);
    let cleared = crate::sleep::disarm(machine);
    asleep
        .and(cleared)
        .map_err(|error| Error::Sleep(crate::sleep::Error::Machine(error)))
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixDatagram;
    use std::time::{Duration, Instant};

    use atomos_journal::message::compositor::{
        COMPOSITOR_FIRST_FRAME_AFTER_MODE_SET, COMPOSITOR_MONITORS_LAID_OUT,
    };
    use atomos_journal::message::network_manager::NETWORK_MANAGER_PROFILES_CHANGED;
    use atomos_node::journal::file::Entry;
    use atomos_syscall::net::netlink::uevent::{self, Announcement, Heard, Refusal};
    use atomos_testkit::timeout::Timeout;
    use proptest::prelude::*;

    use super::{
        ASLEEP, Announced, Device, Error, Judged, LAID_OUT_MOST, LINK_MOST, LIT_MOST, Live, NoWake,
        Output, Said, Seen, Station, Told, after_the_sleep, arrived, carrier, device, kept, left,
        measured, outputs, slept, told, until, woke_undocked,
    };
    use crate::claims::suspend::Sleep;
    use crate::command::Settings;
    use crate::machine::{self, Machine};
    use crate::pace::Pace;
    use crate::record::{Record, Verdict};
    use crate::sleep::{RTC_SECONDS, WAKE_ALARM};

    /// The docking station's hub, as the kernel names its path.
    const HUB: &str = "/devices/pci0000:00/0000:00:14.0/usb3/3-1";

    /// An announcement as the kernel writes one.
    fn announced(action: &str, devpath: &str, subsystem: &str, between: &[&str]) -> Vec<u8> {
        let mut message = format!(
            "{action}@{devpath}\0ACTION={action}\0DEVPATH={devpath}\0SUBSYSTEM={subsystem}\0"
        );
        for field in between {
            message.push_str(field);
            message.push('\0');
        }
        message.push_str("SEQNUM=4711\0");
        message.into_bytes()
    }

    /// What `bytes`, one announcement, tells apart.
    fn of(bytes: &[u8]) -> Option<(Device, bool)> {
        device(&Announcement::read(bytes).expect("an announcement"))
    }

    /// Verifies: REQ-TEST-906. Technique: partition. Oracle: specification.
    #[test]
    fn a_station_is_a_usb_device_or_a_thunderbolt_router_and_a_card_a_wired_interface() {
        assert_eq!(
            of(&announced("add", HUB, "usb", &["DEVTYPE=usb_device"])),
            Some((Device::Station(HUB.to_owned()), true))
        );
        let router = "/devices/pci0000:00/0000:00:0d.2/domain0/0-0/0-1";
        assert_eq!(
            of(&announced(
                "remove",
                router,
                "thunderbolt",
                &["DEVTYPE=thunderbolt_device"]
            )),
            Some((Device::Station(router.to_owned()), false))
        );
        assert_eq!(
            of(&announced(
                "add",
                &format!("{HUB}/3-1.4/3-1.4:1.0/net/enx00e04c680001"),
                "net",
                &["INTERFACE=enx00e04c680001", "IFINDEX=7"]
            )),
            Some((Device::Card("enx00e04c680001".to_owned()), true))
        );
        // A card renamed comes again by its lasting name; nothing else that
        // moved comes.
        assert_eq!(
            of(&announced(
                "move",
                &format!("{HUB}/3-1.4/3-1.4:1.0/net/enx00e04c680001"),
                "net",
                &[
                    "DEVPATH_OLD=/devices/pci0000:00/0000:00:14.0/usb3/3-1/3-1.4/3-1.4:1.0/net/eth0",
                    "INTERFACE=enx00e04c680001",
                    "IFINDEX=7"
                ]
            )),
            Some((Device::Card("enx00e04c680001".to_owned()), true))
        );
        let moved = announced("move", HUB, "usb", &["DEVTYPE=usb_device"]);
        assert_eq!(of(&moved), None);
        let station = Announced {
            at_us: 1,
            added: true,
            device: Device::Station(HUB.to_owned()),
        };
        assert_eq!(station.station(), Some(HUB));
        assert_eq!(card(1, true).station(), None);
        // Neither an interface of a USB device, a wireless card, a virtual
        // one, a card without its name, nor a device that changed.
        for bytes in [
            announced(
                "add",
                &format!("{HUB}/3-1:1.0"),
                "usb",
                &["DEVTYPE=usb_interface"],
            ),
            announced(
                "add",
                "/devices/pci0000:00/0000:00:14.3/net/wlan0",
                "net",
                &["DEVTYPE=wlan", "INTERFACE=wlan0"],
            ),
            announced(
                "add",
                "/devices/virtual/net/veth0",
                "net",
                &["INTERFACE=veth0"],
            ),
            announced(
                "add",
                "/devices/pci0000:00/0000:00:1f.6/net/eth0",
                "net",
                &[],
            ),
            announced("change", HUB, "usb", &["DEVTYPE=usb_device"]),
        ] {
            assert_eq!(of(&bytes), None, "{}", String::from_utf8_lossy(&bytes));
        }
    }

    /// Verifies: REQ-TEST-906. Technique: partition. Oracle: specification.
    #[test]
    fn what_is_heard_keeps_its_devices_and_refuses_announcements_lost() {
        let bytes = announced("add", HUB, "usb", &["DEVTYPE=usb_device"]);
        let heard = Heard::Announced(Announcement::read(&bytes).expect("read"));
        assert_eq!(
            kept(&heard, 17).expect("kept"),
            Some(Announced {
                at_us: 17,
                added: true,
                device: Device::Station(HUB.to_owned()),
            })
        );
        let other = announced("add", "/devices/system/cpu/cpu3", "cpu", &[]);
        let heard = Heard::Announced(Announcement::read(&other).expect("read"));
        assert_eq!(kept(&heard, 17).expect("kept"), None);
        assert_eq!(kept(&Heard::Ended, 17).expect("kept"), None);
        assert_eq!(
            kept(&Heard::Refused(Refusal::Unterminated), 17).expect("kept"),
            None
        );
        let lost = kept(&Heard::Lost, 17).expect_err("lost");
        assert!(matches!(lost, Error::Lost), "{}", atomos_error::said(&lost));
        assert_eq!(
            lost.to_string(),
            "the kernel's announcements ran over the socket's buffer and were lost"
        );
    }

    /// An entry of this boot received at `at_us`, its message's identifier
    /// `id` and its message `message`.
    fn entry(at_us: u64, id: &str, message: &str) -> Entry {
        Entry {
            sequence: [0; 16],
            seqnum: 1,
            realtime: 1_000_000_000 + at_us,
            monotonic: at_us,
            boot_id: [0; 16],
            fields: vec![
                ("MESSAGE_ID".to_owned(), id.as_bytes().to_vec()),
                ("MESSAGE".to_owned(), message.as_bytes().to_vec()),
            ],
            unread: Vec::new(),
        }
    }

    /// Verifies: REQ-TEST-906. Technique: partition. Oracle: specification.
    #[test]
    fn the_compositor_and_the_network_manager_are_read_by_their_messages_identifiers() {
        let frame = COMPOSITOR_FIRST_FRAME_AFTER_MODE_SET.id();
        let laid = COMPOSITOR_MONITORS_LAID_OUT.id();
        let profiles = NETWORK_MANAGER_PROFILES_CHANGED.id();
        assert_eq!(
            told(&entry(
                5,
                &frame,
                "DP-3 flipped to its first frame since its mode set 41 ms after the mode set's \
                 commit returned, which took 12 ms"
            )),
            Some(Said {
                at_us: 5,
                wall_us: 1_000_000_005,
                told: Told::FirstFrame("DP-3".to_owned())
            })
        );
        assert_eq!(
            told(&entry(6, &laid, "the monitors are eDP-1")).map(|said| said.told),
            Some(Told::LaidOut)
        );
        assert_eq!(
            told(&entry(
                7,
                &profiles,
                "the card enx1 has a carrier, and wired-enx1 is joined on it by itself"
            ))
            .map(|said| said.told),
            Some(Told::Carrier("enx1".to_owned()))
        );
        assert_eq!(
            told(&entry(
                8,
                &profiles,
                "the card enx1 is gone, and what was joined on it is left"
            ))
            .map(|said| said.told),
            Some(Told::Gone("enx1".to_owned()))
        );
        // Another change of the profiles, another program's entry, and an
        // entry without an identifier say nothing the claim reads.
        for unread in [
            entry(9, &profiles, "a checkpoint was confirmed"),
            entry(9, &profiles, "the card enx1 was renamed"),
            entry(
                9,
                "0123456789abcdef0123456789abcdef",
                "the card enx1 is gone",
            ),
            entry(9, &frame, "DP-3 showed its first frame"),
        ] {
            assert_eq!(told(&unread), None, "{unread:?}");
        }
        let mut bare = entry(9, &laid, "");
        bare.fields.clear();
        assert_eq!(told(&bare), None);
    }

    /// A machine whose DRM card has the connectors `laid`, each its name,
    /// status and enabling; beside them the card's own directory, its
    /// render node and DRM's version, which are no connectors.
    fn laid_out(directory: &std::path::Path, laid: &[Laid]) -> Machine {
        let machine = Machine::under(directory);
        for name in ["card1", "renderD128"] {
            std::fs::create_dir_all(machine.path(&format!("/sys/class/drm/{name}")))
                .expect("laid out");
        }
        machine
            .write("/sys/class/drm/version", "drm 1.1.0\n")
            .expect("written");
        connectors(&machine, laid);
        machine
    }

    /// The connectors `laid` written as they now are.
    fn connectors(machine: &Machine, laid: &[Laid]) {
        for (name, status, enabled) in laid {
            let at = format!("/sys/class/drm/{name}");
            std::fs::create_dir_all(machine.path(&at)).expect("laid out");
            machine
                .write(&format!("{at}/status"), &format!("{status}\n"))
                .expect("written");
            machine
                .write(&format!("{at}/enabled"), &format!("{enabled}\n"))
                .expect("written");
        }
    }

    /// The laptop undocked: its panel lit, its other two connectors
    /// empty.
    const UNDOCKED: [Laid; 3] = [
        ("card1-eDP-1", "connected", "enabled"),
        ("card1-DP-3", "disconnected", "disabled"),
        ("card1-HDMI-A-1", "disconnected", "disabled"),
    ];

    /// The laptop docked: the docking station's monitor on DP-3, lit.
    const DOCKED: [Laid; 1] = [("card1-DP-3", "connected", "enabled")];

    /// Verifies: REQ-TEST-906. Technique: partition. Oracle: specification.
    #[test]
    fn the_connectors_are_read_with_their_monitors_and_the_built_in_panel_told_apart() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), &UNDOCKED);
        connectors(&machine, &[("card10-DSI-1", "connected", "disabled")]);
        let read = outputs(&machine);
        assert_eq!(
            read,
            [
                Output {
                    connector: "DP-3".to_owned(),
                    connected: false,
                    enabled: false
                },
                Output {
                    connector: "HDMI-A-1".to_owned(),
                    connected: false,
                    enabled: false
                },
                Output {
                    connector: "eDP-1".to_owned(),
                    connected: true,
                    enabled: true
                },
                Output {
                    connector: "DSI-1".to_owned(),
                    connected: true,
                    enabled: false
                },
            ]
        );
        assert_eq!(
            read.iter().map(Output::built_in).collect::<Vec<_>>(),
            [false, false, true, true]
        );
        assert_eq!(
            read.iter().map(Output::lit).collect::<Vec<_>>(),
            [false, false, true, false]
        );
        // A connector whose kind only begins as a panel's is none, nor is a
        // directory of no card's.
        connectors(
            &machine,
            &[
                ("card1-eDPx-2", "connected", "enabled"),
                ("cardx-DP-1", "connected", "enabled"),
            ],
        );
        let read = outputs(&machine);
        assert!(
            read.iter()
                .any(|output| output.connector == "eDPx-2" && !output.built_in())
        );
        assert!(!read.iter().any(|output| output.connector == "DP-1"));
        // A connector whose files do not read is neither connected nor lit.
        std::fs::create_dir_all(machine.path("/sys/class/drm/card1-DP-5")).expect("laid out");
        assert!(outputs(&machine).contains(&Output {
            connector: "DP-5".to_owned(),
            connected: false,
            enabled: false
        }));
        assert_eq!(outputs(&Machine::under(directory.path().join("none"))), []);
    }

    /// Verifies: REQ-TEST-906. Technique: partition. Oracle: specification.
    #[test]
    fn a_card_s_carrier_is_the_kernel_s_word_or_none_where_the_card_is_gone() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        for (card, carrier) in [("enx1", "1\n"), ("enx2", "0\n")] {
            std::fs::create_dir_all(machine.path(&format!("/sys/class/net/{card}")))
                .expect("laid out");
            machine
                .write(&format!("/sys/class/net/{card}/carrier"), carrier)
                .expect("written");
        }
        assert_eq!(carrier(&machine, "enx1"), Some(true));
        assert_eq!(carrier(&machine, "enx2"), Some(false));
        assert_eq!(carrier(&machine, "enx3"), None);
    }

    /// What was said at `at_us`, the wall clock as far ahead of the
    /// monotonic one as at the test's start.
    fn said(at_us: u64, told: Told) -> Said {
        Said {
            at_us,
            wall_us: at_us,
            told,
        }
    }

    /// What was said at `at_us` after a sleep of 100 s.
    fn woken(at_us: u64, told: Told) -> Said {
        Said {
            wall_us: at_us + 100_000_000,
            ..said(at_us, told)
        }
    }

    fn card(at_us: u64, added: bool) -> Announced {
        Announced {
            at_us,
            added,
            device: Device::Card("enx1".to_owned()),
        }
    }

    fn lit() -> Vec<Output> {
        vec![
            Output {
                connector: "eDP-1".to_owned(),
                connected: true,
                enabled: true,
            },
            Output {
                connector: "DP-3".to_owned(),
                connected: true,
                enabled: true,
            },
        ]
    }

    fn panel_alone() -> Vec<Output> {
        let mut outputs = lit();
        outputs[1].connected = false;
        outputs[1].enabled = false;
        outputs
    }

    /// What the laptop's arrival at 1 s shows when all goes well: the
    /// card at 1.5 s, the first frame at 3 s, the carrier at 5 s.
    fn arrival() -> Seen {
        Seen {
            announced: vec![card(1_500_000, true)],
            said: vec![
                said(900_000, Told::FirstFrame("DP-3".to_owned())),
                said(3_000_000, Told::FirstFrame("DP-3".to_owned())),
                said(5_000_000, Told::Carrier("enx1".to_owned())),
            ],
            outputs: lit(),
        }
    }

    /// The arrival asked for at 0.95 s and heard at 1 s.
    const ARRIVED: (u64, u64) = (950_000, 1_000_000);

    /// The leaving asked for at 29.5 s and heard at 30 s.
    const LEFT: (u64, u64) = (29_500_000, 30_000_000);

    fn value(judged: &Judged, name: &str) -> Option<i64> {
        judged
            .measures
            .iter()
            .find(|measure| measure.name == name)
            .map(|measure| measure.value)
    }

    /// Verifies: REQ-TEST-906. Technique: partition. Oracle: specification.
    #[test]
    fn an_arrival_whose_monitor_lit_and_card_joined_within_their_bounds_holds() {
        let judged = arrived(ARRIVED, &arrival(), &|_| Some(true));
        assert!(judged.faults.is_empty(), "{judged:?}");
        // The frame said before the arrival is not its own.
        assert_eq!(value(&judged, "lit-after-arrival"), Some(2_000_000));
        assert_eq!(value(&judged, "link-after-arrival"), Some(4_000_000));
        assert_eq!(judged.card.as_deref(), Some("enx1"));
        assert_eq!(judged.evidence, ["lit after the arrival: DP-3"]);
        // The built-in panel's first frame, set anew with the arrival's
        // layout, is not the docking station's monitor's.
        let mut seen = arrival();
        seen.said
            .insert(0, said(1_200_000, Told::FirstFrame("eDP-1".to_owned())));
        let judged = arrived(ARRIVED, &seen, &|_| Some(true));
        assert_eq!(value(&judged, "lit-after-arrival"), Some(2_000_000));
        // A first frame said after the asking, before the claim heard the
        // hub, came at once; the card renamed is the one judged.
        seen.said
            .insert(0, said(970_000, Told::FirstFrame("DP-3".to_owned())));
        seen.announced.push(Announced {
            at_us: 1_600_000,
            added: true,
            device: Device::Card("enx2".to_owned()),
        });
        seen.said
            .push(said(5_500_000, Told::Carrier("enx2".to_owned())));
        let judged = arrived(ARRIVED, &seen, &|_| Some(true));
        assert_eq!(value(&judged, "lit-after-arrival"), Some(0));
        assert_eq!(value(&judged, "link-after-arrival"), Some(4_500_000));
        assert_eq!(judged.card.as_deref(), Some("enx2"));
    }

    /// Verifies: REQ-TEST-906. Technique: boundary. Oracle: specification.
    #[test]
    fn a_monitor_that_never_lights_or_lights_late_fails_the_arrival() {
        // The breaker's: the monitor's cable taken out of the docking
        // station, so that its connector is not connected.
        let mut seen = arrival();
        seen.outputs = panel_alone();
        seen.said
            .retain(|said| !matches!(said.told, Told::FirstFrame(_)) || said.at_us < 1_000_000);
        let judged = arrived(ARRIVED, &seen, &|_| Some(true));
        assert_eq!(
            judged.faults,
            [
                "no monitor but a built-in one is lit after the arrival",
                "the compositor said no first frame on a monitor but a built-in one after the arrival"
            ]
        );
        let late = microseconds_of(LIT_MOST) + 1_000_000 + 1_000;
        let mut seen = arrival();
        seen.said[1].at_us = late;
        let judged = arrived(ARRIVED, &seen, &|_| Some(true));
        assert_eq!(
            judged.faults,
            [
                "the first frame on the docking station's monitor came 8001 ms after the arrival, more than 8000 ms"
            ]
        );
    }

    fn microseconds_of(bound: Duration) -> u64 {
        u64::try_from(bound.as_micros()).expect("short")
    }

    /// Verifies: REQ-TEST-906. Technique: boundary. Oracle: specification.
    #[test]
    fn a_card_that_does_not_come_join_or_carry_fails_the_arrival() {
        let mut seen = arrival();
        seen.announced = vec![card(500_000, true), card(1_200_000, false)];
        let judged = arrived(ARRIVED, &seen, &|_| Some(true));
        assert_eq!(
            judged.faults,
            ["no wired network card came with the docking station"]
        );
        assert_eq!(judged.card, None);
        let mut seen = arrival();
        seen.said.pop();
        let judged = arrived(ARRIVED, &seen, &|_| Some(false));
        assert_eq!(
            judged.faults,
            [
                "the network manager said no carrier of the card enx1",
                "the kernel says no carrier of the card enx1 at the end"
            ]
        );
        let mut seen = arrival();
        seen.said[2].at_us = 1_000_000 + microseconds_of(LINK_MOST) + 5_000;
        let judged = arrived(ARRIVED, &seen, &|_| None);
        assert_eq!(
            judged.faults,
            [
                "the card enx1 was joined with a carrier 10005 ms after the arrival, more than 10000 ms",
                "the kernel says no carrier of the card enx1 at the end"
            ]
        );
    }

    /// What the leaving at 30 s shows when all goes well.
    fn leaving() -> Seen {
        Seen {
            announced: vec![card(30_000_000, false)],
            said: vec![
                said(29_000_000, Told::Gone("enx1".to_owned())),
                said(30_100_000, Told::Gone("enx1".to_owned())),
                said(30_400_000, Told::LaidOut),
            ],
            outputs: panel_alone(),
        }
    }

    /// Verifies: REQ-TEST-906. Technique: partition. Oracle: specification.
    #[test]
    fn a_leaving_that_lays_the_windows_out_anew_and_says_the_loss_once_holds() {
        let judged = left(LEFT, &leaving(), Some("enx1"));
        assert!(judged.faults.is_empty(), "{judged:?}");
        assert_eq!(value(&judged, "laid-out-after-leaving"), Some(400_000));
        assert_eq!(value(&judged, "link-loss-said-after-leaving"), Some(1));
        let woke = woke_undocked(LEFT, &leaving(), Some("enx1"));
        assert_eq!(value(&woke, "laid-out-after-waking"), Some(400_000));
        assert_eq!(value(&woke, "link-loss-said-after-waking"), Some(1));
        // Laid out after the asking, before the claim heard the hub go: at
        // once.
        let mut seen = leaving();
        seen.said[2].at_us = 29_800_000;
        assert_eq!(
            value(&left(LEFT, &seen, Some("enx1")), "laid-out-after-leaving"),
            Some(0)
        );
    }

    /// Verifies: REQ-TEST-906. Technique: boundary. Oracle: specification.
    #[test]
    fn a_monitor_still_lit_windows_not_laid_out_and_a_loss_said_twice_fail_the_leaving() {
        let mut seen = leaving();
        seen.outputs = lit();
        seen.said = vec![
            said(30_100_000, Told::Gone("enx1".to_owned())),
            said(30_200_000, Told::Gone("enx1".to_owned())),
        ];
        let judged = left(LEFT, &seen, Some("enx1"));
        assert_eq!(
            judged.faults,
            [
                "the monitor on DP-3 is still lit after the docking station left",
                "the compositor laid its windows out on no monitor after the docking station left",
                "the loss of the card enx1 was said 2 times after the docking station left, not once"
            ]
        );
        let mut seen = leaving();
        seen.said[2].at_us = 30_000_000 + microseconds_of(LAID_OUT_MOST) + 1_000;
        seen.said.remove(1);
        let judged = woke_undocked(LEFT, &seen, Some("enx1"));
        assert_eq!(
            judged.faults,
            [
                "the windows were laid out anew 2001 ms after the wake, more than 2000 ms",
                "the loss of the card enx1 was said 0 times after the wake, not once"
            ]
        );
        // Without a card found at the arrival, no loss is asked.
        let judged = left(LEFT, &leaving(), None);
        assert!(judged.faults.is_empty(), "{judged:?}");
        assert_eq!(
            judged.evidence,
            ["no card's loss is asked after the docking station left: the arrival found none"]
        );
    }

    /// Verifies: REQ-TEST-906. Technique: partition. Oracle: specification.
    #[test]
    fn only_what_was_said_after_the_wake_is_the_wake_s() {
        // Asked at 100 s; suspended 100 s.
        let asked = (100_000_000, 0, 100_000_000);
        let frame = said(100_100_000, Told::FirstFrame("eDP-1".to_owned()));
        let woke = vec![
            said(90_000_000, Told::LaidOut),
            frame.clone(),
            woken(100_300_000, Told::Gone("enx1".to_owned())),
            woken(100_500_000, Told::LaidOut),
        ];
        // What was said before the asking is the past's, a first frame
        // before the sleep no departure's: the rest is the wake's.
        assert_eq!(
            after_the_sleep(woke.clone(), asked, Some("enx1")),
            Ok(woke[2..].to_vec())
        );
        assert!(woke[2].after_sleep(0));
        assert!(!frame.after_sleep(1));
        // Halfway is after; less is before.
        assert!(woken(1, Told::LaidOut).after_sleep(100_000_000));
        assert!(!woken(1, Told::LaidOut).after_sleep(100_000_001));
        // The windows laid out, or the card's loss said, before the sleep:
        // the docking station went before it.
        for before in [
            said(100_200_000, Told::LaidOut),
            said(100_200_000, Told::Gone("enx1".to_owned())),
        ] {
            let mut said = woke.clone();
            said.push(before);
            let refused = after_the_sleep(said, asked, Some("enx1")).expect_err("refused");
            assert_eq!(refused, NoWake::TakenAway);
            assert_eq!(
                atomos_error::said(&refused),
                "the docking station was taken away before the machine slept"
            );
        }
        // Another card's loss is no docking station's, nor any loss where
        // the arrival found no card.
        let mut said = woke.clone();
        said.push(super::Said {
            at_us: 100_200_000,
            wall_us: 100_200_000,
            told: Told::Gone("enp0s31f6".to_owned()),
        });
        assert_eq!(
            after_the_sleep(said.clone(), asked, Some("enx1")),
            Ok(woke[2..].to_vec())
        );
        said.pop();
        said.push(super::Said {
            at_us: 100_200_000,
            wall_us: 100_200_000,
            told: Told::Gone("enx1".to_owned()),
        });
        assert_eq!(after_the_sleep(said, asked, None), Ok(woke[2..].to_vec()));
    }

    /// Verifies: REQ-TEST-906. Technique: boundary. Oracle: specification.
    #[test]
    fn a_wake_that_came_early_is_judged_as_a_wake_and_a_blink_is_not_judged() {
        // The docking station taken away 3 s into the sleep woke the
        // machine: what was said after that wake is the wake's.
        let early = |at_us: u64, told: Told| super::Said {
            at_us,
            wall_us: at_us + 3_000_000,
            told,
        };
        let said = vec![
            said(100_100_000, Told::FirstFrame("eDP-1".to_owned())),
            early(100_300_000, Told::Gone("enx1".to_owned())),
            early(100_500_000, Told::LaidOut),
        ];
        assert_eq!(
            after_the_sleep(said.clone(), (100_000_000, 0, 3_000_000), Some("enx1")),
            Ok(said[1..].to_vec())
        );
        // Suspended for less than the least, nothing is told apart.
        let least = microseconds_of(super::SLEPT_LEAST);
        let refused = after_the_sleep(said.clone(), (100_000_000, 0, least - 1), Some("enx1"))
            .expect_err("refused");
        assert_eq!(refused, NoWake::Blink { suspended_ms: 999 });
        assert_eq!(
            atomos_error::said(&refused),
            "the machine was suspended for 999 ms, less than 1000 ms: too short to tell what was \
             said before the sleep from what was said after the wake"
        );
        assert!(after_the_sleep(said, (100_000_000, 7, least + 7), Some("enx1")).is_ok());
    }

    /// A connector as a test lays it out: its directory, its status and
    /// its enabling.
    type Laid = (&'static str, &'static str, &'static str);

    /// What one window of a scripted run hears and says, the connectors
    /// as they are at its end, and the card's carrier then, where it is
    /// there.
    type Window = (Vec<Announced>, Vec<Said>, Vec<Laid>, Option<&'static str>);

    /// What a scripted run of the claim does at each step.
    #[derive(Default)]
    struct Scripted {
        machine: Option<Machine>,
        asked: Vec<String>,
        awaited: VecDeque<Option<Announced>>,
        /// Each window's announcements and sayings, the connectors and the
        /// card's carrier written as they are at its end.
        heard: VecDeque<Window>,
        slept: Vec<u32>,
        /// The monotonic clock at each reading, in turn.
        now: VecDeque<u64>,
        failing: Option<fn() -> Error>,
        unread: Vec<String>,
        /// Whether the docking station is still there after the sleep.
        kept_docked: bool,
        /// The wall clock's lead over the monotonic clock at each reading,
        /// in turn.
        ahead: VecDeque<u64>,
        /// The awaiting, counted from 0, whose announcements are lost.
        refusing: Option<usize>,
        /// The awaitings asked so far.
        awaitings: usize,
    }

    impl Station for Scripted {
        fn ask(&mut self, act: &str) {
            self.asked.push(act.to_owned());
        }

        fn awaited(
            &mut self,
            wanted: &dyn Fn(&Device, bool) -> bool,
            _bound: Duration,
        ) -> Result<Option<Announced>, Error> {
            let awaiting = self.awaitings;
            self.awaitings += 1;
            if self.refusing == Some(awaiting) {
                return Err(Error::Lost);
            }
            Ok(self
                .awaited
                .pop_front()
                .flatten()
                .filter(|announced| wanted(&announced.device, announced.added)))
        }

        fn heard(&mut self, _window: Duration) -> Result<(Vec<Announced>, Vec<Said>), Error> {
            if let Some(failing) = self.failing {
                return Err(failing());
            }
            let (announced, said, laid, carrier) = self.heard.pop_front().expect("scripted");
            let machine = self.machine.as_ref().expect("a machine");
            connectors(machine, &laid);
            let gone = machine.path("/sys/class/net/enx1");
            if let Some(carrier) = carrier {
                std::fs::create_dir_all(&gone).expect("laid out");
                machine
                    .write("/sys/class/net/enx1/carrier", carrier)
                    .expect("written");
            } else {
                // A window without a carrier follows one with it: the card
                // is there to go.
                std::fs::remove_dir_all(gone).expect("removed");
            }
            Ok((announced, said))
        }

        fn now(&mut self) -> Result<u64, Error> {
            Ok(self.now.pop_front().unwrap_or_default())
        }

        fn ahead(&mut self) -> Result<u64, Error> {
            Ok(self.ahead.pop_front().unwrap_or_default())
        }

        fn unread(&mut self) -> Vec<String> {
            std::mem::take(&mut self.unread)
        }

        fn sleep(&mut self, machine: &Machine, seconds: u32) -> Result<(), Error> {
            self.slept.push(seconds);
            if !self.kept_docked {
                std::fs::remove_dir_all(machine.path(&format!("/sys{HUB}"))).expect("removed");
            }
            Ok(())
        }
    }

    fn station(path: &str, at_us: u64, added: bool) -> Announced {
        Announced {
            at_us,
            added,
            device: Device::Station(path.to_owned()),
        }
    }

    /// A whole run as it goes well: plugged in at 1 s, taken away at 30 s,
    /// plugged in again at 60 s, taken away while the machine slept, woken
    /// at 200 s; each act asked for half a second before it was heard, the
    /// sleep at 100 s.
    fn script(machine: &Machine) -> Scripted {
        std::fs::create_dir_all(machine.path(&format!("/sys{HUB}"))).expect("laid out");
        Scripted {
            machine: Some(machine.clone()),
            awaited: VecDeque::from([
                Some(station(HUB, 1_000_000, true)),
                Some(station(HUB, 30_000_000, false)),
                Some(station(HUB, 60_000_000, true)),
            ]),
            heard: VecDeque::from([
                (
                    vec![card(1_500_000, true)],
                    vec![
                        said(3_000_000, Told::FirstFrame("DP-3".to_owned())),
                        said(5_000_000, Told::Carrier("enx1".to_owned())),
                    ],
                    DOCKED.to_vec(),
                    Some("1\n"),
                ),
                (
                    vec![card(30_000_000, false)],
                    vec![
                        said(30_100_000, Told::Gone("enx1".to_owned())),
                        said(30_400_000, Told::LaidOut),
                    ],
                    vec![("card1-DP-3", "disconnected", "disabled")],
                    None,
                ),
                (
                    vec![card(60_400_000, true)],
                    vec![
                        said(62_000_000, Told::FirstFrame("DP-3".to_owned())),
                        said(64_000_000, Told::Carrier("enx1".to_owned())),
                    ],
                    DOCKED.to_vec(),
                    Some("1\n"),
                ),
                (
                    vec![card(200_100_000, false)],
                    vec![
                        woken(200_300_000, Told::Gone("enx1".to_owned())),
                        woken(200_500_000, Told::LaidOut),
                    ],
                    vec![("card1-DP-3", "disconnected", "disabled")],
                    None,
                ),
            ]),
            now: VecDeque::from([500_000, 29_500_000, 59_500_000, 100_000_000, 200_000_000]),
            ahead: VecDeque::from([0, 100_000_000]),
            ..Scripted::default()
        }
    }

    fn asked(machine: &Machine, scripted: &mut Scripted) -> Record {
        measured(machine, &Settings::default(), scripted)
    }

    /// Verifies: REQ-TEST-906. Technique: scenario. Oracle: specification.
    #[test]
    fn a_docking_station_that_arrives_leaves_and_leaves_in_a_sleep_as_it_should_holds() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), &UNDOCKED);
        let mut scripted = script(&machine);
        let record = asked(&machine, &mut scripted);
        assert_eq!(record.verdict, Verdict::Held, "{record:?}");
        let values: Vec<(&str, i64)> = record
            .measures
            .iter()
            .map(|measure| (measure.name.as_str(), measure.value))
            .collect();
        assert_eq!(
            values,
            [
                ("lit-after-arrival", 2_000_000),
                ("link-after-arrival", 4_000_000),
                ("laid-out-after-leaving", 400_000),
                ("link-loss-said-after-leaving", 1),
                ("lit-after-arrival-again", 2_000_000),
                ("link-after-arrival-again", 4_000_000),
                ("laid-out-after-waking", 500_000),
                ("link-loss-said-after-waking", 1),
            ]
        );
        assert_eq!(
            scripted.asked,
            [
                "plug the docking station in now, with its monitor and its network cable, within 120 s",
                "take the docking station away now, within 120 s",
                "plug the docking station in again now, with its monitor and its network cable, within 120 s",
                "the machine sleeps for 60 s now: take the docking station away once its screen is dark",
            ]
        );
        assert_eq!(scripted.slept, [ASLEEP]);
        assert_eq!(
            record.evidence[..4],
            [
                format!("the docking station arrived as {HUB}"),
                "lit after the arrival: DP-3".to_owned(),
                format!("again: the docking station arrived as {HUB}"),
                "again: lit after the arrival: DP-3".to_owned(),
            ]
        );
        assert!(
            record
                .evidence
                .contains(&"the compositor's processes before and after: []".to_owned())
        );
    }

    /// Verifies: REQ-TEST-906. Technique: partition. Oracle: specification.
    #[test]
    fn a_second_arrival_that_fails_fails_the_claim_with_its_word() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), &UNDOCKED);
        let mut scripted = script(&machine);
        // The monitor connected on the second arrival but never driven:
        // the compositor set no mode on it.
        scripted.heard[2].1.remove(0);
        scripted.heard[2].2 = vec![("card1-DP-3", "connected", "disabled")];
        let record = asked(&machine, &mut scripted);
        assert_eq!(record.verdict, Verdict::Failed);
        assert!(
            record.evidence.ends_with(&[
                "again: no monitor but a built-in one is lit after the arrival".to_owned(),
                "again: the compositor said no first frame on a monitor but a built-in one after the arrival"
                    .to_owned(),
            ]),
            "{:?}",
            record.evidence
        );
    }

    /// Verifies: REQ-TEST-906. Technique: partition. Oracle: specification.
    #[test]
    fn an_act_not_done_leaves_the_claim_unmet_and_a_fault_found_before_it_fails_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), &UNDOCKED);
        for (undone, why) in [
            (0, "no docking station arrived within 120 s"),
            (1, "the docking station was not taken away within 120 s"),
            (2, "no docking station arrived again within 120 s"),
        ] {
            let mut scripted = script(&machine);
            scripted.awaited[undone] = None;
            let record = asked(&machine, &mut scripted);
            assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
            assert_eq!(record.evidence.last().map(String::as_str), Some(why));
            connectors(&machine, &UNDOCKED);
        }
        // Not taken away while the machine slept, or before it slept.
        let mut scripted = script(&machine);
        scripted.kept_docked = true;
        let record = asked(&machine, &mut scripted);
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("the docking station was still there when the machine woke")
        );
        connectors(&machine, &UNDOCKED);
        let mut scripted = script(&machine);
        std::fs::remove_dir_all(machine.path(&format!("/sys{HUB}"))).expect("removed");
        let record = asked(&machine, &mut scripted);
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("the docking station was taken away before the machine slept")
        );
        assert_eq!(scripted.slept, Vec::<u32>::new());
        // Taken away in the moment before the machine slept: the windows
        // laid out and the card's loss said before the sleep, though the
        // docking station is found gone after it, is no wake's.
        connectors(&machine, &UNDOCKED);
        let mut scripted = script(&machine);
        scripted.heard[3].1 = vec![
            said(100_300_000, Told::Gone("enx1".to_owned())),
            said(100_500_000, Told::LaidOut),
        ];
        let record = asked(&machine, &mut scripted);
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("the docking station was taken away before the machine slept")
        );
        // A fault found before the act left undone fails the claim, and the
        // act is said after it.
        connectors(&machine, &UNDOCKED);
        let mut scripted = script(&machine);
        scripted.heard[0].1.clear();
        scripted.awaited[1] = None;
        let record = asked(&machine, &mut scripted);
        assert_eq!(record.verdict, Verdict::Failed);
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("the docking station was not taken away within 120 s")
        );
    }

    /// Verifies: REQ-TEST-906. Technique: partition. Oracle: specification.
    #[test]
    fn a_machine_docked_at_the_start_or_unheard_is_unmet() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), &UNDOCKED);
        connectors(&machine, &[("card1-HDMI-A-1", "connected", "disabled")]);
        let mut scripted = script(&machine);
        let record = asked(&machine, &mut scripted);
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence,
            ["a monitor is connected on HDMI-A-1 already: the claim starts undocked"]
        );
        assert_eq!(scripted.asked, Vec::<String>::new());
        connectors(&machine, &UNDOCKED);
        let mut scripted = script(&machine);
        scripted.failing = Some(|| Error::Lost);
        let record = asked(&machine, &mut scripted);
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("the kernel's announcements ran over the socket's buffer and were lost")
        );
        // Lost while the arrival, or the leaving after it, was awaited.
        for refusing in [0, 1] {
            connectors(&machine, &UNDOCKED);
            let mut scripted = script(&machine);
            scripted.refusing = Some(refusing);
            let record = asked(&machine, &mut scripted);
            assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
            assert_eq!(
                record.evidence.last().map(String::as_str),
                Some("the kernel's announcements ran over the socket's buffer and were lost")
            );
            assert_eq!(scripted.asked.len(), refusing + 1);
        }
    }

    /// Verifies: REQ-TEST-906. Technique: partition. Oracle: specification.
    #[test]
    fn a_compositor_that_changed_over_the_run_fails_the_claim() {
        struct Crashing(Scripted);
        impl Station for Crashing {
            fn ask(&mut self, act: &str) {
                self.0.ask(act);
            }
            fn awaited(
                &mut self,
                wanted: &dyn Fn(&Device, bool) -> bool,
                bound: Duration,
            ) -> Result<Option<Announced>, Error> {
                self.0.awaited(wanted, bound)
            }
            fn heard(&mut self, window: Duration) -> Result<(Vec<Announced>, Vec<Said>), Error> {
                self.0.heard(window)
            }
            fn now(&mut self) -> Result<u64, Error> {
                self.0.now()
            }
            fn ahead(&mut self) -> Result<u64, Error> {
                self.0.ahead()
            }
            fn unread(&mut self) -> Vec<String> {
                self.0.unread()
            }
            fn sleep(&mut self, machine: &Machine, seconds: u32) -> Result<(), Error> {
                std::fs::remove_file(machine.path("/proc/2999/exe")).expect("removed");
                self.0.sleep(machine, seconds)
            }
        }
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), &UNDOCKED);
        std::fs::create_dir_all(machine.path("/proc/2999")).expect("laid out");
        std::os::unix::fs::symlink(crate::session::COMPOSITOR, machine.path("/proc/2999/exe"))
            .expect("linked");
        let mut crashing = Crashing(script(&machine));
        crashing.0.unread = vec!["a file of the journal is cut short".to_owned()];
        let record = measured(&machine, &Settings::default(), &mut crashing);
        assert_eq!(record.verdict, Verdict::Failed);
        assert!(
            record.evidence.contains(
                &"the journal was not read whole: a file of the journal is cut short".to_owned()
            ),
            "{:?}",
            record.evidence
        );
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("the compositor's processes were [2999] and are []")
        );
    }

    /// `machine` with a journal to read from now on: its identity, its
    /// boot's, and its journal's directory.
    fn journaled(machine: &Machine) {
        std::fs::create_dir_all(machine.path("/etc")).expect("laid out");
        std::fs::create_dir_all(machine.path("/proc/sys/kernel/random")).expect("laid out");
        std::fs::create_dir_all(machine.path("/var/log/journal/0123456789abcdef0123456789abcdef"))
            .expect("laid out");
        machine
            .write("/etc/machine-id", "0123456789abcdef0123456789abcdef\n")
            .expect("written");
        machine
            .write(
                "/proc/sys/kernel/random/boot_id",
                "01234567-89ab-cdef-0123-456789abcdef\n",
            )
            .expect("written");
    }

    /// Verifies: REQ-TEST-906. Technique: partition. Oracle: specification.
    #[test]
    fn the_machine_itself_is_listened_to_and_says_what_it_cannot_do() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), &UNDOCKED);
        // No journal: the claim is unmet before it asks anything.
        let record = super::run(&machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(record.claim, "docking-station");
        assert!(
            record.evidence[0].starts_with("/etc/machine-id could not be read"),
            "{:?}",
            record.evidence
        );
        // A journal to read from now, and the kernel's announcements: a
        // machine docked at the start is unmet before anything is asked.
        journaled(&machine);
        connectors(&machine, &[("card1-HDMI-A-1", "connected", "disabled")]);
        let record = super::run(&machine, &Settings::default());
        assert_eq!(
            record.evidence,
            ["a monitor is connected on HDMI-A-1 already: the claim starts undocked"]
        );
        let mut live = Live::opened(&machine).expect("listened to");
        // The person is told where the journal listens; here it does not.
        live.ask("plug the docking station in now");
        assert_eq!(
            live.awaited(&|_, _| false, Duration::ZERO).expect("waited"),
            None
        );
        let (_announced, said) = live.heard(Duration::ZERO).expect("heard");
        assert_eq!(said, []);
        assert_eq!(live.unread(), Vec::<String>::new());
        let before = live.now().expect("read");
        assert!(live.now().expect("read") >= before);
        // The wall clock is far ahead of the monotonic one: years since
        // 1970 against the time since the boot.
        assert!(live.ahead().expect("read") > before);
        // A machine without an RTC does not sleep.
        let refused = live.sleep(&machine, 10).expect_err("no RTC");
        assert!(
            matches!(refused, Error::Sleep(_)),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(refused.to_string(), "the machine could not sleep");
    }

    /// Verifies: REQ-TEST-906. Technique: scenario. Oracle: specification.
    #[test]
    fn what_comes_on_the_socket_is_awaited_and_what_follows_heard_in_its_order() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), &UNDOCKED);
        journaled(&machine);
        let (sent, socket) = UnixDatagram::pair().expect("a pair");
        socket.set_nonblocking(true).expect("not waiting");
        let mut live = Live::over(&machine, OwnedFd::from(socket)).expect("listened to");
        let net = format!("{HUB}/3-1.4/3-1.4:1.0/net");
        for bytes in [
            announced("add", "/devices/system/cpu/cpu3", "cpu", &[]),
            announced("add", HUB, "usb", &["DEVTYPE=usb_device"]),
            announced("add", &format!("{net}/eth0"), "net", &["INTERFACE=eth0"]),
            announced("move", &format!("{net}/enx1"), "net", &["INTERFACE=enx1"]),
        ] {
            sent.send(&bytes).expect("sent");
        }
        let found = live
            .awaited(
                &|device, added| added && matches!(device, Device::Station(_)),
                Timeout::Answer.duration(),
            )
            .expect("waited")
            .expect("found");
        assert_eq!(found.station(), Some(HUB));
        let (devices, said) = live.heard(Duration::ZERO).expect("heard");
        assert_eq!(
            devices
                .iter()
                .map(|announced| (&announced.device, announced.added))
                .collect::<Vec<_>>(),
            [
                (&Device::Card("eth0".to_owned()), true),
                (&Device::Card("enx1".to_owned()), true)
            ]
        );
        assert!(devices[0].at_us >= found.at_us);
        assert_eq!(said, []);
        // What ran over the buffer is lost, and said so.
        sent.send(&vec![b'a'; uevent::LONGEST + 1]).expect("sent");
        let lost = live
            .awaited(&|_, _| true, Timeout::Answer.duration())
            .expect_err("lost");
        assert!(matches!(lost, Error::Lost), "{}", atomos_error::said(&lost));
    }

    /// Verifies: REQ-TEST-906. Technique: partition. Oracle: specification.
    #[test]
    fn a_wait_looks_again_until_it_finds_or_its_time_is_up() {
        // Nothing at the first look, something at the second.
        let mut looks = Vec::new();
        let found = until(Instant::now() + Timeout::Answer.duration(), |left| {
            looks.push(left);
            Ok((looks.len() == 2).then_some(7))
        });
        assert_eq!(found.expect("waited"), Some(7));
        assert_eq!(looks.len(), 2);
        // A deadline passed is looked at once, with no time left.
        let mut looks = Vec::new();
        let found = until(Instant::now(), |left| {
            looks.push(left);
            Ok(None::<()>)
        });
        assert_eq!(found.expect("waited"), None);
        assert_eq!(looks, [Duration::ZERO]);
        // A look that fails ends the wait with its error.
        let refused =
            until(Instant::now(), |_| Err::<Option<()>, _>(Error::Lost)).expect_err("refused");
        assert!(
            matches!(refused, Error::Lost),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// A wall clock 0.4 s on at each reading, the RTC's second with it.
    struct Ticking<'machine> {
        machine: &'machine Machine,
        at: i64,
    }

    impl Pace for Ticking<'_> {
        fn now(&mut self) -> i64 {
            self.at += 400_000_000;
            self.machine
                .write(RTC_SECONDS, &(self.at / 1_000_000_000).to_string())
                .expect("written");
            self.at
        }

        fn pause(&mut self, duration: Duration) {
            self.at += i64::try_from(duration.as_nanos()).expect("short");
        }
    }

    /// A sleep that reads the alarm it slept under, and fails where asked.
    struct Dozing {
        fails: bool,
        alarm: Option<String>,
    }

    impl Sleep for Dozing {
        fn sleep(&mut self, machine: &Machine) -> Result<(), machine::Error> {
            self.alarm = machine.text(WAKE_ALARM).ok();
            if self.fails {
                machine.text("/sys/power/state").map(drop)
            } else {
                Ok(())
            }
        }
    }

    /// Verifies: REQ-TEST-906. Technique: partition. Oracle: specification.
    #[test]
    fn a_sleep_is_woken_by_the_rtc_s_alarm_which_is_cleared_after_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        std::fs::create_dir_all(machine.path("/sys/class/rtc/rtc0")).expect("laid out");
        let mut pace = Ticking {
            machine: &machine,
            at: 0,
        };
        let mut dozing = Dozing {
            fails: false,
            alarm: None,
        };
        slept(&machine, &mut pace, &mut dozing, ASLEEP).expect("slept");
        assert_eq!(dozing.alarm.as_deref(), Some("61"));
        assert_eq!(machine.text(WAKE_ALARM).expect("read"), "0");
        // A sleep refused is said, its alarm cleared all the same.
        dozing.fails = true;
        let refused = slept(&machine, &mut pace, &mut dozing, ASLEEP).expect_err("refused");
        assert!(
            matches!(refused, Error::Sleep(_)),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(machine.text(WAKE_ALARM).expect("read"), "0");
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TEST-906. Technique: property. Oracle: specification.
        #[test]
        fn a_delay_is_a_fault_exactly_where_it_passes_its_bound(
            lit in 0_u64..20_000_000, link in 0_u64..20_000_000, laid in 0_u64..5_000_000
        ) {
            let mut seen = arrival();
            seen.said[1].at_us = ARRIVED.1 + lit;
            seen.said[2].at_us = ARRIVED.1 + link;
            let judged = arrived(ARRIVED, &seen, &|_| Some(true));
            let fault = |begins: &str| judged.faults.iter().any(|fault| fault.starts_with(begins));
            prop_assert_eq!(fault("the first frame"), lit > microseconds_of(LIT_MOST));
            prop_assert_eq!(fault("the card enx1 was joined"), link > microseconds_of(LINK_MOST));
            prop_assert_eq!(value(&judged, "lit-after-arrival"), i64::try_from(lit).ok());
            let mut seen = leaving();
            seen.said[2].at_us = LEFT.1 + laid;
            let judged = left(LEFT, &seen, Some("enx1"));
            prop_assert_eq!(!judged.faults.is_empty(), laid > microseconds_of(LAID_OUT_MOST));
        }
    }
}
