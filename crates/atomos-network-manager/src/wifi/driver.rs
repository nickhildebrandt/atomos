// SPDX-License-Identifier: Apache-2.0

//! A card's [`Station`] driven over its `wpa_supplicant`'s control socket:
//! what the station asks made into requests, what `wpa_supplicant` tells
//! read into events and handed to it, the BSSs it holds read, the time
//! kept. One card, one supplicant, two sockets; nothing else runs here,
//! and every wait is bounded.
//!
//! **The events first.** What the supplicant said is read before anything
//! else in each round -- a step, a profile or a passphrase told, a link's
//! fact -- so that no request is made on what the station no longer knows,
//! and the supplicant, which drops a listener that cannot take its events
//! and remakes its socket on a full queue, is kept from both as far as the
//! card's engine can keep it.
//!
//! **The BSSs it holds.** After each scan's results every BSS the
//! supplicant holds is read (its record, then its elements alone) -- the
//! socket says no change of a BSS, and a BSS is added only as a scan's
//! results are taken in, which `CTRL-EVENT-SCAN-RESULTS` follows -- and
//! those it no longer holds are forgotten; an access point joined that the
//! station does not know is read before the station hears of the join.
//! A BSS whose elements do not fit in the supplicant's answer is refused as
//! unreadable (decision 0243, points 1 and 4), said once at `notice` with
//! its BSSID. What an event needs that went unanswered or cannot be read
//! is said at `warning`, and the event handed on all the same.
//!
//! **The state.** `STATUS` is asked after each of the driver's own steps --
//! a scan, a join, a leave -- and at each `CONNECTED` (decision 0243,
//! point 1), never on a timer; one that went unanswered or cannot be read
//! after a step is said at `warning`, and the step stands.
//!
//! **The supplicant gone.** `CTRL-EVENT-TERMINATING`, or a request its
//! socket refuses, takes every network it held with it: the station is
//! told the network is lost, and the driver waits for the card's new
//! sockets ([`Driver::attach`]), which the reconciler makes once the
//! card's supplicant is there again; then the settings are given, the BSSs
//! read, and the station's profile -- with what it learnt, and a refused
//! passphrase's wait -- looked for again. A supplicant that remade its
//! socket says nothing more: the driver finds it at its next request, and
//! the reconciler's watch of the card's control directory (the card's
//! engine, roadmap M21.6) before that -- nothing here asks on a timer.
//!
//! **The card's address** ([`crate::wifi::address`], decision 0137). Before
//! each join the card is given the address of the network it joins,
//! derived from the machine's secret, the card's permanent address and the
//! SSID, set where the card has another ([`Card`]). Whenever it is joined
//! to none it holds a random address instead: drawn each time the driver
//! attaches to the card's supplicant -- whose blocks it leaves first --,
//! anew each time a network is left and each time the radio comes on
//! again, before anything is scanned ([`Custody`]). No probe sees the
//! permanent address, and no network's address is seen past the network's
//! own grace ([`crate::wifi::station::LOSS_GRACE`], on the boot clock, so
//! that a machine that slept elsewhere leaves the network at once). A card
//! that refuses an address twice -- the second time read anew, as its link
//! may have gone up or down meanwhile -- is left unused, said to the
//! journal ([`Error::NotPrivate`]); one without a permanent address joins
//! nothing ([`Error::NoPermanentAddress`]). The station is told of each
//! address set with the link taken down and up, so the link's going down
//! for it is no radio switched off.
//!
//! The station's host -- the per-link engine process the reconciler starts
//! and hands its sockets and facts to -- is roadmap M21.6's; this is what
//! it runs for a card.

use std::collections::BTreeSet;
use std::io;
use std::os::fd::BorrowedFd;
use std::time::Duration;

use atomos_cryptography::derive::Underived;
use atomos_cryptography::random::Unavailable;
use atomos_journal::Priority;
use atomos_journal::message::PEER_HARDWARE_ADDRESS;
use atomos_network_plan::HardwareAddress;
use atomos_secret::Bytes;
use atomos_syscall::time::{self, ClockId};

use crate::program::{LINK, say};
use crate::supplicant::answer::{Bss, Reply};
use crate::supplicant::event::Event;
use crate::supplicant::network::Passphrase;
use crate::supplicant::request::Which;
use crate::supplicant::{self, Supplicant};
use crate::wifi::address::{self, Address, Custody};
use crate::wifi::card::{self, Card};
use crate::wifi::station::{Command, MOST_BSSS, Network, Profile, Report, Station};

/// Why a card's driver failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// `wpa_supplicant`, or its socket, failed.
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
    /// The card's supplicant is gone, and no new one was attached to
    /// ([`Driver::attach`]).
    #[error("the supplicant of the card {card} is gone")]
    Gone {
        /// The card's name.
        card: String,
    },
}

/// A card's station, on its supplicant's control socket.
#[derive(Debug)]
pub struct Driver {
    /// The card's supplicant; `None` once it is gone, until the card's
    /// sockets are handed anew.
    supplicant: Option<Supplicant>,
    /// The card's addresses, set before each join and between networks.
    hardware: Box<dyn Card>,
    /// Which address the card holds, and which it is to be given.
    custody: Custody,
    /// Whether the card was left unused, its address not kept private.
    unused: bool,
    /// The machine's secret each network's address is derived from.
    secret: Bytes,
    card: String,
    /// Whether its scans go out from random addresses.
    random_scans: bool,
    station: Station,
    /// The access points said unreadable: each said once, of at most
    /// [`MOST_BSSS`].
    unreadable: BTreeSet<[u8; 6]>,
    /// The boot clock when the driver began.
    start: Duration,
    /// What the station reported while the driver was made: handed on by
    /// the first step.
    pending: Vec<Report>,
}

impl Driver {
    /// The station of the card `card`, on its `supplicant`: given its
    /// settings, the BSSs it holds and the card's link read; what that
    /// makes the station report is the first step's. `hardware` is the
    /// card's address, each network's derived from `secret`, the
    /// machine's; a random one set at once. What the driver cannot do is
    /// said to `journal`, here and later.
    ///
    /// # Errors
    ///
    /// [`Error`] where `wpa_supplicant` is gone or refused, and
    /// [`Error::NotPrivate`] where the card cannot be given an address.
    pub fn new(
        supplicant: Supplicant,
        card: &str,
        hardware: Box<dyn Card>,
        secret: Bytes,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Self, Error> {
        let mut driver = Self {
            supplicant: None,
            hardware,
            custody: Custody::new(),
            unused: false,
            secret,
            card: card.to_owned(),
            random_scans: false,
            station: Station::new(),
            unreadable: BTreeSet::new(),
            start: boot_clock()?,
            pending: Vec::new(),
        };
        let asked = driver.attached(supplicant, journal)?;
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

    /// The socket the supplicant's events come on, for the card's engine to
    /// wait on; `None` once the supplicant is gone.
    #[must_use]
    pub fn events(&self) -> Option<BorrowedFd<'_>> {
        self.supplicant.as_ref().map(Supplicant::events)
    }

    /// Whether the card's supplicant is gone: the card's sockets are to be
    /// made anew and handed to [`Driver::attach`].
    #[must_use]
    pub const fn gone(&self) -> bool {
        self.supplicant.is_none()
    }

    /// The networks in range, strongest first.
    #[must_use]
    pub fn networks(&self) -> Vec<Network> {
        self.station.networks()
    }

    /// The card's supplicant, there again -- or another on the card's new
    /// sockets -- attached to: given its settings, any block left in it
    /// left, its BSSs read, a fresh random address due, and the station's
    /// profile looked for again.
    ///
    /// # Errors
    ///
    /// [`Error`] where the supplicant refused or is gone again, or the card
    /// was left unused.
    pub fn attach(
        &mut self,
        supplicant: Supplicant,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Vec<Report>, Error> {
        self.usable()?;
        let mut reports = std::mem::take(&mut self.pending);
        let asked = self
            .attached(supplicant, journal)
            .map_err(|error| self.lost(error))?;
        reports.extend(self.made(asked, journal)?);
        let asked = self.station.attached(self.now()?);
        reports.extend(self.made(asked, journal)?);
        Ok(reports)
    }

    /// `profile` joined from now on, or none: held while the supplicant is
    /// gone, and looked for once it is attached to again.
    ///
    /// # Errors
    ///
    /// [`Error`] where `wpa_supplicant` failed a request the station asked,
    /// or the card was left unused.
    pub fn join(
        &mut self,
        profile: Option<Profile>,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Vec<Report>, Error> {
        let (mut reports, _) = self.heard_first(journal)?;
        let now = self.now()?;
        let asked = self.station.join(profile, now);
        reports.extend(self.made(asked, journal)?);
        Ok(reports)
    }

    /// A new passphrase for the profile.
    ///
    /// # Errors
    ///
    /// [`Error`] where `wpa_supplicant` failed a request the station asked,
    /// or the card was left unused.
    pub fn given(
        &mut self,
        passphrase: Passphrase,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Vec<Report>, Error> {
        let (mut reports, _) = self.heard_first(journal)?;
        let now = self.now()?;
        let asked = self.station.given(passphrase, now);
        reports.extend(self.made(asked, journal)?);
        Ok(reports)
    }

    /// The card's link up or down, as the reconciler says it: down is the
    /// radio off -- unless the driver has just given the card an address --
    /// and up again, the network looked for anew.
    ///
    /// # Errors
    ///
    /// [`Error`] where `wpa_supplicant` failed a request the station asked,
    /// or the card was left unused.
    pub fn linked(
        &mut self,
        up: bool,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Vec<Report>, Error> {
        let (mut reports, _) = self.heard_first(journal)?;
        let now = self.now()?;
        let asked = self.station.linked(up, now);
        reports.extend(self.made(asked, journal)?);
        Ok(reports)
    }

    /// One step, waiting at most `within`: what `wpa_supplicant` told
    /// handed to the station -- all it told, once it told something -- or
    /// the time where the station's wake came first. What the station
    /// reported. An event that cannot be read is said to `journal` at
    /// `warning` and passed over.
    ///
    /// # Errors
    ///
    /// [`Error`] where the socket failed, or `wpa_supplicant` failed a
    /// request the station asked; [`Error::Gone`] where the supplicant is
    /// gone and nothing of its going is left to report, until a new one is
    /// attached to; [`Error::Unused`] for a card left unused.
    pub fn step(
        &mut self,
        within: Duration,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Vec<Report>, Error> {
        let (mut reports, heard) = self.heard_first(journal)?;
        if !heard && !self.gone() {
            let now = self.now()?;
            let wait = self
                .station
                .wake()
                .map_or(within, |wake| within.min(wake.saturating_sub(now)));
            if let Some(told) = self.hear(wait, journal)? {
                reports.extend(told);
                reports.extend(self.heard_first(journal)?.0);
            }
        }
        if self.gone() {
            if reports.is_empty() {
                return Err(Error::Gone {
                    card: self.card.clone(),
                });
            }
            return Ok(reports);
        }
        let asked = self.station.tick(self.now()?);
        reports.extend(self.made(asked, journal)?);
        Ok(reports)
    }

    /// What was pending, and what the supplicant told that nobody read yet,
    /// read and handed to the station: the reports, and whether anything
    /// was told. The card's driver, unless it was left unused.
    fn heard_first(
        &mut self,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<(Vec<Report>, bool), Error> {
        self.usable()?;
        let mut reports = std::mem::take(&mut self.pending);
        let mut heard = false;
        while let Some(told) = self.hear(Duration::ZERO, journal)? {
            reports.extend(told);
            heard = true;
        }
        Ok((reports, heard))
    }

    /// The next thing the supplicant told within `within`, handed to the
    /// station: what it reported, or `None` where nothing came -- or the
    /// supplicant is gone.
    fn hear(
        &mut self,
        within: Duration,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Option<Vec<Report>>, Error> {
        let Some(mut held) = self.supplicant.take() else {
            return Ok(None);
        };
        let received = held.receive(within);
        let read = match &received {
            Ok(Some(Ok(Some(event)))) => self.read_for(&mut held, event, journal),
            _ => Ok(()),
        };
        self.supplicant = Some(held);
        match received? {
            None => Ok(None),
            Some(Ok(None)) => Ok(Some(Vec::new())),
            Some(Err(error)) => {
                say(
                    journal,
                    (Priority::Warning, crate::journal::wifi()),
                    format_args!(
                        "an event of wpa_supplicant's was passed over: {}",
                        atomos_error::said(&error)
                    ),
                    &[(LINK, self.card.clone())],
                );
                Ok(Some(Vec::new()))
            }
            Some(Ok(Some(event))) => self.told(&event, read, journal).map(Some),
        }
    }

    /// `event` handed to the station once what it needs was read -- `read`,
    /// how that went: the supplicant gone meanwhile is told as its end. The
    /// reports.
    fn told(
        &mut self,
        event: &Event,
        read: Result<(), Error>,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Vec<Report>, Error> {
        let event = match read {
            Err(Error::Supplicant(supplicant::Error::Gone)) => &Event::Terminating,
            // What the event needs went unanswered or could not be read: the
            // event is handed on all the same, with what the station knows.
            Err(Error::Supplicant(
                error @ (supplicant::Error::Unanswered { .. } | supplicant::Error::Answer { .. }),
            )) => {
                say(
                    journal,
                    (Priority::Warning, crate::journal::wifi()),
                    format_args!(
                        "what an event of wpa_supplicant's needs could not be read: {}",
                        atomos_error::said(&error)
                    ),
                    &[(LINK, self.card.clone())],
                );
                event
            }
            read => {
                read?;
                event
            }
        };
        if *event == Event::Terminating {
            self.supplicant = None;
        }
        let asked = self.station.heard(event, self.now()?);
        self.made(asked, journal)
    }

    /// What the station needs before it hears `event`, read of `supplicant`:
    /// every BSS after a scan, an access point joined that the station does
    /// not know and how the join authenticated.
    fn read_for(
        &mut self,
        supplicant: &mut Supplicant,
        event: &Event,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<(), Error> {
        match event {
            Event::ScanResults => self.read_all(supplicant, journal)?,
            Event::Connected { bssid, .. } => {
                if !self.station.knows(*bssid) {
                    self.read_all(supplicant, journal)?;
                }
                let status = supplicant.status()?;
                self.station.status(&status);
            }
            _ => {}
        }
        Ok(())
    }

    /// Every BSS the supplicant holds read, in its order, and every other
    /// one forgotten: at most [`MOST_BSSS`], a bound past any list it
    /// keeps.
    fn read_all(
        &mut self,
        supplicant: &mut Supplicant,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<(), Error> {
        let mut held = Vec::new();
        let mut which = Which::First;
        while held.len() < MOST_BSSS {
            let Some(bss) = supplicant.bss(which)? else {
                break;
            };
            held.push(bss.id);
            which = Which::Next(bss.id);
            self.read_elements(supplicant, bss, journal)?;
        }
        self.station.held(&held);
        Ok(())
    }

    /// The elements of `bss` read, alone, and the BSS told to the station:
    /// one whose elements do not fit in an answer refused as unreadable,
    /// said once; one gone meanwhile passed over.
    fn read_elements(
        &mut self,
        supplicant: &mut Supplicant,
        bss: Bss,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<(), Error> {
        let elements = supplicant.elements(bss.id)?;
        if elements.is_none() {
            // Gone between the two answers, or unreadable: asked again.
            if supplicant.bss(Which::Id(bss.id))?.is_none() {
                return Ok(());
            }
            // Said once for each, of at most as many as BSSs are kept.
            if self.unreadable.len() < MOST_BSSS && self.unreadable.insert(bss.bssid) {
                say(
                    journal,
                    (Priority::Notice, crate::journal::wifi()),
                    "an access point announces more than wpa_supplicant's answer holds, \
                     and is refused as unreadable",
                    &[
                        (LINK, self.card.clone()),
                        (
                            PEER_HARDWARE_ADDRESS,
                            HardwareAddress::from(bss.bssid).to_string(),
                        ),
                    ],
                );
            }
        }
        self.station.seen(&bss, elements.as_deref());
        Ok(())
    }

    /// `error`, the supplicant dropped where it says it is gone.
    fn lost(&mut self, error: Error) -> Error {
        if matches!(error, Error::Supplicant(supplicant::Error::Gone)) {
            self.supplicant = None;
        }
        error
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

    /// `supplicant` attached to: its settings given, any block left in it
    /// -- an earlier driver's, in a supplicant that outlived it -- left
    /// first, so that the address set next joins nothing by itself, a
    /// fresh random address due, the BSSs it holds read, and the card's
    /// link -- a radio off, or on again while the supplicant was away --
    /// told the station: what the station asks.
    fn attached(
        &mut self,
        mut supplicant: Supplicant,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<(Vec<Command>, Vec<Report>), Error> {
        self.custody.renew();
        self.unreadable.clear();
        let prepared = self.prepared(&mut supplicant, journal);
        self.supplicant = Some(supplicant);
        prepared?;
        let up = self.hardware.hardware()?.up;
        Ok(self.station.linked(up, self.now()?))
    }

    /// `supplicant` given its settings, any block left in it left, and the
    /// BSSs it holds read.
    fn prepared(
        &mut self,
        supplicant: &mut Supplicant,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<(), Error> {
        self.random_scans = supplicant.configure()?;
        supplicant.leave()?;
        self.read_all(supplicant, journal)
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

    /// Each of `commands` made of `supplicant`, after the address it is made
    /// from; then, where any was, what `STATUS` says told the station
    /// ([`Driver::stated`]).
    fn commanded(
        &mut self,
        supplicant: &mut Supplicant,
        commands: Vec<Command>,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<(), Error> {
        let stepped = !commands.is_empty();
        for command in commands {
            if let Some(address) = self.custody.before(&command) {
                self.readdress(address, journal)?;
            }
            self.custody.made(&command);
            match command {
                Command::Scan(scan) => match supplicant.scan(&scan) {
                    // A scan running already ends with the results the
                    // station waits for; the supplicant refuses any other
                    // scan it cannot start the same way, and the station
                    // scans again on its own schedule.
                    Err(supplicant::Error::Refused {
                        reply: Reply::Busy | Reply::Failed,
                        ..
                    }) => {}
                    done => done?,
                },
                Command::Join(block) => {
                    supplicant.join(&block)?;
                }
                Command::Leave => supplicant.leave()?,
            }
        }
        if stepped {
            self.stated(supplicant, journal)?;
        }
        Ok(())
    }

    /// What `STATUS` says after the driver's own step, told the station
    /// (decision 0243, point 1: the station's state from `STATUS` asked
    /// after each of the engine's own steps, never on a timer). One that
    /// went unanswered or cannot be read is said at `warning`, and the step
    /// stands; the supplicant gone is the step's end, as any request's.
    fn stated(
        &mut self,
        supplicant: &mut Supplicant,
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<(), Error> {
        let status = supplicant.status();
        if let Err(
            error @ (supplicant::Error::Unanswered { .. } | supplicant::Error::Answer { .. }),
        ) = &status
        {
            say(
                journal,
                (Priority::Warning, crate::journal::wifi()),
                format_args!(
                    "the state of wpa_supplicant after a step could not be read: {}",
                    atomos_error::said(error)
                ),
                &[(LINK, self.card.clone())],
            );
            return Ok(());
        }
        self.station.status(&status?);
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

    /// What the station asked made, each command after the address it is
    /// made from, and a random one after a network was left: its reports
    /// handed on. A supplicant gone meanwhile is told the station as the
    /// end it is, and nothing more is asked of it.
    fn made(
        &mut self,
        (commands, mut reports): (Vec<Command>, Vec<Report>),
        journal: &mut dyn atomos_journal::Journal,
    ) -> Result<Vec<Report>, Error> {
        let Some(mut held) = self.supplicant.take() else {
            return Ok(reports);
        };
        match self.commanded(&mut held, commands, journal) {
            Err(Error::Supplicant(supplicant::Error::Gone)) => {
                let asked = self.station.heard(&Event::Terminating, self.now()?);
                reports.extend(asked.1);
                return Ok(reports);
            }
            done => {
                self.supplicant = Some(held);
                done?;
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

/// The boot clock (`CLOCK_BOOTTIME`): the time since boot, sleep included.
fn boot_clock() -> Result<Duration, Error> {
    let now = time::clock_gettime(ClockId::Boottime).map_err(|errno| Error::Clock(errno.into()))?;
    Ok(Duration::new(
        now.tv_sec.unsigned_abs(),
        now.tv_nsec.unsigned_abs().try_into().unwrap_or(0),
    ))
}
