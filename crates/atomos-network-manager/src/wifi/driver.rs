// SPDX-License-Identifier: Apache-2.0

//! A card's [`Station`] driven over `wpa_supplicant`'s bus: what the station
//! asks made into calls, what `wpa_supplicant` tells read into events and
//! handed to it, the time kept. One card, one interface, one connection;
//! nothing else runs here, and every wait is bounded.
//!
//! **The supplicant restarting.** Its name changing hands takes every
//! interface and network it held with it: the station is told the network
//! is lost, and once the name is held again the interface is made anew,
//! given its settings, its BSSs read, and the station's profile -- with
//! what it learnt, and a refused passphrase's wait -- looked for again.
//!
//! **The card's address** ([`crate::wifi::address`], decision 0137). Before
//! each join the card is given the address of the network it joins,
//! derived from the machine's secret, the card's permanent address and the
//! SSID, set where the card has another ([`Card`]). Whenever it is joined
//! to none it holds a random address instead: drawn each time the driver
//! attaches to the card's interface -- whose blocks it leaves first --,
//! anew each time a network is left and each time the radio comes on
//! again, before anything is scanned ([`Custody`]). No probe sees the
//! permanent address, and no network's address is seen past the network's
//! own grace ([`crate::wifi::station::LOSS_GRACE`], on the boot clock, so
//! that a machine that slept elsewhere leaves the network at once). A card
//! that refuses an address twice -- the second time read anew, as its link
//! may have gone up or down meanwhile -- is left unused, said to the
//! journal ([`Error::NotPrivate`]); one without a permanent address joins
//! nothing ([`Error::NoPermanentAddress`]). The station is told of each
//! address set with the link taken down and up, so the card disabled for it
//! is no radio switched off.
//!
//! **What `wpa_supplicant` knew before.** The BSSs the interface already
//! holds are read when it is found, and a BSS joined that the station has
//! not heard of is asked for before the station hears of the join: the
//! station reports a join with the access point it is.
//!
//! **What it says.** Each report of the station's is said to the journal as
//! it is made, once, in atomos's words and about the card alone
//! ([`LINK`]): that it joined a network and how that is secured, moved to
//! another access point, lost its network, had its radio switched off, or
//! that a network it is to join asks for a passphrase, refused one or
//! cannot be joined, and why. Never which network: neither its name nor an
//! access point's address stands in the text or in any field, a person's
//! field included -- a network a card joined says where the machine, and
//! the person with it, was (decision 0160, REQ-OBSERVE-394).
//!
//! The station's host -- the per-link engine process the reconciler starts
//! and hands its facts to -- is roadmap M21.6's; this is what it runs for a
//! card.

use std::io;
use std::time::Duration;

use atomos_catalogue::Entry;
use atomos_cryptography::derive::Underived;
use atomos_cryptography::random::Unavailable;
use atomos_journal::Priority;
use atomos_journal::message::network_manager::{
    NETWORK_MANAGER_WIFI_JOINED, NETWORK_MANAGER_WIFI_LOST, NETWORK_MANAGER_WIFI_PASSPHRASE_NEEDED,
    NETWORK_MANAGER_WIFI_PASSPHRASE_REFUSED, NETWORK_MANAGER_WIFI_RADIO_OFF,
    NETWORK_MANAGER_WIFI_ROAMED, NETWORK_MANAGER_WIFI_UNJOINABLE,
};
use atomos_secret::Bytes;
use atomos_syscall::time::{self, ClockId};

use crate::program::{LINK, say};
use crate::supplicant::event::Event;
use crate::supplicant::network::Passphrase;
use crate::supplicant::properties::{Bss, Interface};
use crate::supplicant::{self, BSS, INTERFACE, Refusal, Supplicant};
use crate::wifi::address::{self, Address, Custody};
use crate::wifi::card::{self, Card};
use crate::wifi::station::{Command, Network, Profile, Report, Station};

/// Why a card's driver failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// `wpa_supplicant`, or the bus to it, failed.
    #[error("wpa_supplicant failed the card")]
    Supplicant(#[from] supplicant::Error),
    /// The card's address could not be read or set.
    #[error("the card's address failed")]
    Card(#[from] card::Error),
    /// The address of a network could not be derived.
    #[error("the address of a network could not be derived")]
    Address(#[from] Underived),
    /// No random address could be drawn.
    #[error("no random address could be drawn")]
    Random(#[from] Unavailable),
    /// The card says no permanent address to derive a network's from.
    #[error("the card {card} says no permanent address")]
    NoPermanentAddress {
        /// The card's name.
        card: String,
    },
    /// The card refused the address it is to hold, twice: it would scan or
    /// join under its permanent address, or a network's elsewhere, so it is
    /// left unused.
    #[error("the card {card} cannot keep its address private, so it is left unused")]
    NotPrivate {
        /// The card's name.
        card: String,
        /// The refusal.
        #[source]
        source: card::Error,
    },
    /// The boot clock could not be read.
    #[error("the boot clock could not be read")]
    Clock(#[source] io::Error),
    /// The card was left unused ([`Error::NotPrivate`]): its driver does
    /// nothing more.
    #[error("the card {card} was left unused, as its address cannot be kept private")]
    Unused {
        /// The card's name.
        card: String,
    },
}

/// A card's station, on `wpa_supplicant`'s bus.
#[derive(Debug)]
pub struct Driver {
    supplicant: Supplicant,
    /// The card's addresses, set before each join and between networks.
    hardware: Box<dyn Card>,
    /// Which address the card holds, and which it is to be given.
    custody: Custody,
    /// Whether the card was left unused, its address not kept private.
    unused: bool,
    /// The machine's secret each network's address is derived from.
    secret: Bytes,
    card: String,
    interface: Option<String>,
    /// Whether its scans go out from random addresses.
    random_scans: bool,
    station: Station,
    /// The boot clock when the driver began.
    start: Duration,
    /// What the station reported while the driver was made: handed on by
    /// the first step.
    pending: Vec<Report>,
}

impl Driver {
    /// The station of the card `card`, its interface found or made on
    /// `supplicant` and given its settings, and the BSSs it holds and its
    /// state read: what that makes the station report is the first step's.
    /// `hardware` is the card's address, each network's derived from
    /// `secret`, the machine's; a random one set at once. What the driver
    /// cannot do is said to `journal`, here and later.
    ///
    /// # Errors
    ///
    /// [`Error`] where `wpa_supplicant` is absent or refused, and
    /// [`Error::NotPrivate`] where the card cannot be given an address.
    pub fn new(
        supplicant: Supplicant,
        card: &str,
        hardware: Box<dyn Card>,
        secret: Bytes,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Self, Error> {
        let mut driver = Self {
            supplicant,
            hardware,
            custody: Custody::new(),
            unused: false,
            secret,
            card: card.to_owned(),
            interface: None,
            random_scans: false,
            station: Station::new(),
            start: boot_clock()?,
            pending: Vec::new(),
        };
        let asked = driver.attach()?;
        driver.pending = driver.made(asked, journal)?;
        Ok(driver)
    }

    /// The profile joined, with what the station learnt of it, for its
    /// keeper to keep ([`Station::profile`]).
    #[must_use]
    pub const fn profile(&self) -> Option<&Profile> {
        self.station.profile()
    }

    /// Whether the card's driver randomises each scan's address
    /// ([`Supplicant::configure`]): where it cannot, its scans go out from
    /// the random address the card holds between networks.
    #[must_use]
    pub const fn scans_at_random(&self) -> bool {
        self.random_scans
    }

    /// The interface `wpa_supplicant` holds for the card, as last found.
    #[must_use]
    pub fn interface(&self) -> Option<&str> {
        self.interface.as_deref()
    }

    /// The networks in range, strongest first.
    #[must_use]
    pub fn networks(&self) -> Vec<Network> {
        self.station.networks()
    }

    /// `profile` joined from now on, or none.
    ///
    /// # Errors
    ///
    /// [`Error`] where `wpa_supplicant` failed a call the station asked, or
    /// the card was left unused.
    pub fn join(
        &mut self,
        profile: Option<Profile>,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Vec<Report>, Error> {
        self.usable()?;
        let now = self.now()?;
        let asked = self.station.join(profile, now);
        self.made(asked, journal)
    }

    /// A new passphrase for the profile.
    ///
    /// # Errors
    ///
    /// [`Error`] where `wpa_supplicant` failed a call the station asked, or
    /// the card was left unused.
    pub fn given(
        &mut self,
        passphrase: Passphrase,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Vec<Report>, Error> {
        self.usable()?;
        let now = self.now()?;
        let asked = self.station.given(passphrase, now);
        self.made(asked, journal)
    }

    /// One step, waiting at most `within`: the next thing `wpa_supplicant`
    /// told handed to the station, or the time where the station's wake
    /// came first. What the station reported. A signal that cannot be read
    /// is said to `journal` and passed over.
    ///
    /// # Errors
    ///
    /// [`Error`] where the bus failed, or `wpa_supplicant` failed a call the
    /// station asked -- among them its card's interface not made again, as
    /// when the card was unplugged. A driver whose interface is gone hears
    /// nothing of it after: the card's driver is made anew. A card left
    /// unused hears nothing either.
    pub fn step(
        &mut self,
        within: Duration,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Vec<Report>, Error> {
        self.usable()?;
        let now = self.now()?;
        let wait = self
            .station
            .wake()
            .map_or(within, |wake| within.min(wake.saturating_sub(now)));
        let heard = self.supplicant.receive(wait)?;
        let now = self.now()?;
        let mut reports = std::mem::take(&mut self.pending);
        match heard {
            None => {}
            Some(Err(error)) => say(
                journal,
                (Priority::Warning, crate::journal::wifi()),
                format_args!(
                    "a signal of wpa_supplicant's was passed over: {}",
                    atomos_error::said(&error)
                ),
                &[(LINK, self.card.clone())],
            ),
            Some(Ok(event)) => {
                let gone = match &event {
                    Event::Owner(_) => true,
                    Event::InterfaceRemoved { path } => self.interface.as_deref() == Some(path),
                    _ => false,
                };
                if gone {
                    self.interface = None;
                    let asked = self.station.heard(&event, now);
                    reports.extend(self.made(asked, journal)?);
                    if self.supplicant.owner().is_some() {
                        let asked = self.attach()?;
                        reports.extend(self.made(asked, journal)?);
                        let asked = self.station.attached(self.now()?);
                        reports.extend(self.made(asked, journal)?);
                    }
                    return Ok(reports);
                }
                if self.ours(&event) {
                    if let Event::Interface { change, .. } = &event {
                        self.learn(change)?;
                    }
                    let asked = self.station.heard(&event, now);
                    reports.extend(self.made(asked, journal)?);
                }
            }
        }
        let asked = self.station.tick(self.now()?);
        reports.extend(self.made(asked, journal)?);
        Ok(reports)
    }

    /// The card's driver, unless the card was left unused.
    fn usable(&self) -> Result<(), Error> {
        if self.unused {
            return Err(Error::Unused {
                card: self.card.clone(),
            });
        }
        Ok(())
    }

    /// The time since the driver began, on the boot clock: the time the
    /// machine slept counts, so that a disconnection's grace and every
    /// deadline end when they are due, wherever the machine woke.
    fn now(&self) -> Result<Duration, Error> {
        Ok(boot_clock()?.saturating_sub(self.start))
    }

    /// Whether `event` is of the card's interface or one of its BSSs.
    fn ours(&self, event: &Event) -> bool {
        let Some(interface) = &self.interface else {
            return false;
        };
        let path = match event {
            Event::Interface { path, .. }
            | Event::ScanDone { path, .. }
            | Event::BssAdded { path, .. }
            | Event::BssRemoved { path, .. }
            | Event::NetworkRequest { path, .. } => path,
            Event::BssChanged { bss, .. } => bss,
            Event::Owner(_) | Event::InterfaceRemoved { .. } => return false,
        };
        path.strip_prefix(interface.as_str())
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    }

    /// The card's interface found or made, given its settings, and the
    /// BSSs it holds and its state -- a radio off, or on again while the
    /// supplicant was away -- told the station: what the station asks. Any
    /// block left in it -- an earlier driver's, in a supplicant that
    /// outlived it -- is left first, so that the address set next joins
    /// nothing by itself; and a fresh random address is due.
    fn attach(&mut self) -> Result<(Vec<Command>, Vec<Report>), Error> {
        self.custody.renew();
        let interface = self.supplicant.interface(&self.card)?;
        self.random_scans = self.supplicant.configure(&interface)?;
        self.supplicant.leave(&interface)?;
        let mut state = Interface::read(&self.supplicant.properties(&interface, INTERFACE)?)
            .map_err(supplicant::Error::from)?;
        self.interface = Some(interface.clone());
        for bss in state.bsss.take().unwrap_or_default() {
            self.know(&interface, &bss)?;
        }
        let event = Event::Interface {
            path: interface,
            change: state,
        };
        Ok(self.station.heard(&event, self.now()?))
    }

    /// A BSS joined that the station has not heard of, asked for first.
    fn learn(&mut self, change: &Interface) -> Result<(), Error> {
        let (Some(Some(bss)), Some(interface)) = (&change.current_bss, self.interface.clone())
        else {
            return Ok(());
        };
        if self.station.bsss().contains_key(bss) {
            return Ok(());
        }
        self.know(&interface, bss)
    }

    /// The BSS at `bss` of `interface` read and told to the station.
    fn know(&mut self, interface: &str, bss: &str) -> Result<(), Error> {
        let properties = match self.supplicant.properties(bss, BSS) {
            // Gone between the list and the question: nothing to know.
            Err(supplicant::Error::Refused { .. }) => return Ok(()),
            answered => Bss::read(&answered?).map_err(supplicant::Error::from)?,
        };
        let now = self.now()?;
        let event = Event::BssAdded {
            path: interface.to_owned(),
            bss: bss.to_owned(),
            properties,
        };
        let asked = self.station.heard(&event, now);
        // Hearing of a BSS asks nothing.
        debug_assert!(asked.0.is_empty() && asked.1.is_empty());
        Ok(())
    }

    /// The card given `address` -- a network's where it has another, a
    /// fresh random one always --, the station told where its link went
    /// down and up for it, and the address recorded as held. A card that
    /// refuses it twice is left unused, said to `journal`.
    fn readdress(
        &mut self,
        address: Address,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<(), Error> {
        let hardware = self.hardware.hardware()?;
        let wanted = match &address {
            Address::Random => address::random()?,
            Address::Network(ssid) => {
                let permanent = hardware
                    .permanent
                    .ok_or_else(|| Error::NoPermanentAddress {
                        card: self.card.clone(),
                    })?;
                address::of(self.secret.expose_secret(), permanent, ssid)?
            }
        };
        if hardware.address != Some(wanted) {
            match self.set(&hardware, wanted) {
                Ok(true) => self.station.readdressed(self.now()?),
                Ok(false) => {}
                Err(refused) => {
                    self.unused = true;
                    let error = Error::NotPrivate {
                        card: self.card.clone(),
                        source: refused,
                    };
                    say(
                        journal,
                        (Priority::Error, crate::journal::wifi()),
                        atomos_error::said(&error),
                        &[(LINK, self.card.clone())],
                    );
                    return Err(error);
                }
            }
        }
        self.custody.held(address);
        Ok(())
    }

    /// The card's address set to `wanted`; where refused, the card read
    /// anew -- its link may have gone up or down meanwhile, the radio
    /// switched -- and tried once more. Whether its link went down and up
    /// for it.
    fn set(&mut self, hardware: &card::Hardware, wanted: [u8; 6]) -> Result<bool, card::Error> {
        if self.hardware.readdress(hardware, wanted).is_ok() {
            return Ok(hardware.up);
        }
        let again = self.hardware.hardware()?;
        self.hardware.readdress(&again, wanted)?;
        Ok(again.up)
    }

    /// What the station asked made ([`Self::make`]), and its reports said
    /// to `journal` ([`told`]) and handed on.
    fn made(
        &mut self,
        asked: (Vec<Command>, Vec<Report>),
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Vec<Report>, Error> {
        let reports = self.make(asked, journal)?;
        for report in &reports {
            let (priority, message, text) = told(report);
            say(
                journal,
                (priority, message),
                text,
                &[(LINK, self.card.clone())],
            );
        }
        Ok(reports)
    }

    /// What the station asked made, each command after the address it is
    /// made from, and a random one after a network was left: its reports.
    fn make(
        &mut self,
        (commands, reports): (Vec<Command>, Vec<Report>),
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Vec<Report>, Error> {
        let Some(interface) = self.interface.clone() else {
            return Ok(reports);
        };
        for command in commands {
            if let Some(address) = self.custody.before(&command) {
                self.readdress(address, journal)?;
            }
            self.custody.made(&command);
            match command {
                Command::Scan(scan) => match self.supplicant.scan(&interface, &scan) {
                    // A scan running already ends with the ScanDone the
                    // station waits for; 2.10 refuses any other scan it
                    // cannot start the same way, and the station scans
                    // again on its own schedule.
                    Err(supplicant::Error::Refused {
                        refusal: Refusal::ScanRejected,
                        ..
                    }) => {}
                    done => done?,
                },
                Command::Join(block) => {
                    self.supplicant.join(&interface, &block)?;
                }
                Command::Leave => self.supplicant.leave(&interface)?,
            }
        }
        if self.station.disabled() {
            self.custody.renew();
        } else if let Some(address) = self.custody.settled() {
            self.readdress(address, journal)?;
        }
        Ok(reports)
    }
}

/// What `report` is said as, in atomos's words: its priority, its message
/// and its text, which names no network -- neither its name nor an access
/// point's address -- and what somebody needs of a failure whole.
fn told(report: &Report) -> (Priority, &'static Entry, String) {
    match report {
        Report::Joined { security, .. } => (
            Priority::Info,
            &NETWORK_MANAGER_WIFI_JOINED,
            format!("the card joined a network, secured as {}", security.word()),
        ),
        Report::Roamed { .. } => (
            Priority::Info,
            &NETWORK_MANAGER_WIFI_ROAMED,
            "the card moved to another access point of its network".to_owned(),
        ),
        Report::Lost => (
            Priority::Notice,
            &NETWORK_MANAGER_WIFI_LOST,
            "the card lost its network".to_owned(),
        ),
        Report::Disabled => (
            Priority::Notice,
            &NETWORK_MANAGER_WIFI_RADIO_OFF,
            "the card's radio is off: it joins nothing until it is on".to_owned(),
        ),
        Report::PassphraseNeeded { .. } => (
            Priority::Notice,
            &NETWORK_MANAGER_WIFI_PASSPHRASE_NEEDED,
            "the network the card is to join asks for a passphrase, and none is known".to_owned(),
        ),
        Report::PassphraseRefused { .. } => (
            Priority::Warning,
            &NETWORK_MANAGER_WIFI_PASSPHRASE_REFUSED,
            "the network the card is to join refused its passphrase twice in a row: a new one is \
             needed"
                .to_owned(),
        ),
        Report::Unjoinable { why, .. } => (
            Priority::Warning,
            &NETWORK_MANAGER_WIFI_UNJOINABLE,
            format!(
                "the network the card is to join cannot be joined: {}",
                atomos_error::said(why)
            ),
        ),
    }
}

/// The boot clock (`CLOCK_BOOTTIME`): the time since boot, sleep included.
fn boot_clock() -> Result<Duration, Error> {
    let now = time::clock_gettime(ClockId::Boottime).map_err(|errno| Error::Clock(errno.into()))?;
    Ok(Duration::new(
        now.tv_sec.unsigned_abs(),
        now.tv_nsec.unsigned_abs().try_into().unwrap_or(0),
    ))
}
