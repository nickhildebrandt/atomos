// SPDX-License-Identifier: Apache-2.0

//! `wpa_supplicant`, spoken to over D-Bus (`fi.w1.wpa_supplicant1`, hostap
//! 2.10's `doc/dbus.doxygen`) through atomos-dbus's synchronous client
//! (decision 0150): the one way the Network Manager reaches the program
//! that holds all of Wi-Fi's cryptography (research atomos-network-manager,
//! sections 4.4 and 6; protocols strand, section 6).
//!
//! - [`Supplicant`]: the calls atomos makes -- an interface found or made,
//!   its settings, scans, the one network block joined -- and the signals
//!   it keeps.
//! - [`event`]: the signals read into typed events.
//! - [`properties`]: the properties' maps read into typed records.
//! - [`elements`]: the information elements a BSS announces.
//! - [`network`]: the network block, made of typed parts alone.
//!
//! **Whom it listens to.** Only the supplicant's own name's holder and the
//! bus are heard ([`atomos_dbus::connection::Connection::keep_only_from`]);
//! a signal from anyone else on the bus, which could forge one, is let go
//! before it is read, and one sent to the client by name, which no match
//! rule stops, is passed over unread. When the name changes hands -- as
//! the bus alone says -- the new holder is heard instead, and the old one
//! no more.
//!
//! **What it never asks.** An interface is made with its name and driver
//! alone -- never a configuration file (`ConfigFile`), which could name
//! paths `wpa_supplicant` loads code from (CVE-2024-5290's class) -- and no
//! call here sets an engine's or a module's path
//! (`SetPKCS11EngineAndModulePath`, `PKCS11EnginePath`).

pub mod elements;
pub mod event;
pub mod network;
pub mod properties;

use std::time::Duration;

use atomos_dbus::connection::{self, Connection};
use atomos_dbus::matching::{self, MatchRule};
use atomos_dbus::message::{self, Kind, Message};
use atomos_dbus::names::ObjectPath;
use atomos_dbus::signature::Type;
use atomos_dbus::specified::{BUS, PROPERTIES};
use atomos_dbus::value::{self, Array, Value};
use atomos_namespace::{ReverseDomainName, Standard};

use crate::supplicant::event::Event;
use crate::supplicant::network::{Block, dictionary};

/// The supplicant's name on the bus.
pub const SERVICE: &str = "fi.w1.wpa_supplicant1";

/// Its object.
pub const PATH: &str = "/fi/w1/wpa_supplicant1";

/// Its object's interface.
pub const ROOT: ReverseDomainName =
    ReverseDomainName::standard(Standard::WpaSupplicant, "fi.w1.wpa_supplicant1");

/// The interface of each of its network interfaces.
pub const INTERFACE: ReverseDomainName =
    ReverseDomainName::standard(Standard::WpaSupplicant, "fi.w1.wpa_supplicant1.Interface");

/// The interface of each BSS it knows.
pub const BSS: ReverseDomainName =
    ReverseDomainName::standard(Standard::WpaSupplicant, "fi.w1.wpa_supplicant1.BSS");

/// The driver a card is joined with.
pub const DRIVER: &str = "nl80211";

/// How old a BSS not seen again may be before it is forgotten, in seconds,
/// and after how many scans without it: NetworkManager's values.
pub const BSS_EXPIRY: (u32, u32) = (250, 2);

/// The mask a scan's random address keeps of the card's own: none of it,
/// every bit random but the two 2.10 sets itself (locally administered,
/// unicast).
pub const RANDOM_SCAN_MASK: [u8; 6] = [0; 6];

/// Why a call to the supplicant failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The bus failed, or did not answer in time.
    #[error("the bus failed")]
    Bus(#[from] connection::Error),
    /// A message could not be made.
    #[error("a message to the supplicant could not be made")]
    Message(#[from] message::Error),
    /// A match rule could not be made.
    #[error("a match rule could not be made")]
    Rule(#[from] matching::Error),
    /// A value could not be made.
    #[error("a value could not be made")]
    Value(#[from] value::Error),
    /// The supplicant refused the call.
    #[error("wpa_supplicant refused {method}: {refusal}")]
    Refused {
        /// The method.
        method: &'static str,
        /// What it said.
        refusal: Refusal,
    },
    /// An answer of another shape than its method's.
    #[error("wpa_supplicant's answer to {method} is not of its method's shape")]
    Answer {
        /// The method.
        method: &'static str,
    },
    /// Nobody holds the supplicant's name.
    #[error("wpa_supplicant is not on the bus")]
    Absent,
    /// Properties it answered with that cannot be read.
    #[error("wpa_supplicant answered with properties that cannot be read")]
    Properties(#[from] properties::Error),
}

/// What `wpa_supplicant` refused a call with, by its error's name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// `InterfaceUnknown`: it holds no such interface.
    InterfaceUnknown,
    /// `InterfaceExists`: it holds the interface already.
    InterfaceExists,
    /// `InterfaceDisabled`: the interface is disabled.
    InterfaceDisabled,
    /// `InvalidArgs`: an argument it does not take, with what it said.
    InvalidArgs(String),
    /// `NotConnected`: nothing to disconnect from.
    NotConnected,
    /// `NetworkUnknown`: it holds no such network.
    NetworkUnknown,
    /// `Interface.ScanError`: the scan was refused.
    ScanRejected,
    /// Another error, by its name and what it said.
    Other {
        /// The error's name.
        name: String,
        /// What it said.
        text: String,
    },
}

impl Refusal {
    /// The refusal an error of `name` saying `text` is.
    #[must_use]
    pub fn of(name: &str, text: &str) -> Self {
        match name {
            "fi.w1.wpa_supplicant1.InterfaceUnknown" => Self::InterfaceUnknown,
            "fi.w1.wpa_supplicant1.InterfaceExists" => Self::InterfaceExists,
            "fi.w1.wpa_supplicant1.InterfaceDisabled" => Self::InterfaceDisabled,
            "fi.w1.wpa_supplicant1.InvalidArgs" => Self::InvalidArgs(text.to_owned()),
            "fi.w1.wpa_supplicant1.NotConnected" => Self::NotConnected,
            "fi.w1.wpa_supplicant1.NetworkUnknown" => Self::NetworkUnknown,
            "fi.w1.wpa_supplicant1.Interface.ScanError" => Self::ScanRejected,
            _ => Self::Other {
                name: name.to_owned(),
                text: text.to_owned(),
            },
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InterfaceUnknown => formatter.write_str("no such interface"),
            Self::InterfaceExists => formatter.write_str("the interface exists"),
            Self::InterfaceDisabled => formatter.write_str("the interface is disabled"),
            Self::InvalidArgs(text) => write!(formatter, "invalid arguments ({text})"),
            Self::NotConnected => formatter.write_str("not connected"),
            Self::NetworkUnknown => formatter.write_str("no such network"),
            Self::ScanRejected => formatter.write_str("the search for networks was rejected"),
            Self::Other { name, text } => write!(formatter, "{name} ({text})"),
        }
    }
}

/// A scan asked for.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Scan {
    /// The SSIDs asked for by name: the hidden networks looked for.
    pub ssids: Vec<Vec<u8>>,
    /// The frequencies scanned, in MHz; none for every channel.
    pub frequencies: Vec<u32>,
}

/// `wpa_supplicant`, on a connection to its bus.
#[derive(Debug)]
pub struct Supplicant {
    connection: Connection,
    owner: Option<String>,
    within: Duration,
}

impl Supplicant {
    /// The supplicant on `connection`, each call waited for `within`: the
    /// bus asked to send its signals and those of its name's changes, and
    /// its holder found.
    ///
    /// # Errors
    ///
    /// [`Error`] where the bus refused or did not answer.
    pub fn new(mut connection: Connection, within: Duration) -> Result<Self, Error> {
        let signals = MatchRule::new().kind(Kind::Signal).sender(SERVICE)?;
        connection.add_match(&signals, within)?;
        let owner_changes = MatchRule::new()
            .kind(Kind::Signal)
            .sender(BUS.word())?
            .member("NameOwnerChanged")?
            .argument(0, SERVICE)?;
        connection.add_match(&owner_changes, within)?;
        let mut supplicant = Self {
            connection,
            owner: None,
            within,
        };
        let owner = supplicant
            .connection
            .name_owner(SERVICE, within)?
            .map(|owner| owner.to_string());
        supplicant.heed(owner);
        Ok(supplicant)
    }

    /// The connection, for an event loop to wait on.
    #[must_use]
    pub const fn connection(&self) -> &Connection {
        &self.connection
    }

    /// Who holds the supplicant's name, as last heard.
    #[must_use]
    pub fn owner(&self) -> Option<&str> {
        self.owner.as_deref()
    }

    /// `owner` heard from now on, beside the bus.
    fn heed(&mut self, owner: Option<String>) {
        let mut senders = vec![BUS.word().to_owned()];
        senders.extend(owner.iter().cloned());
        self.connection.keep_only_from(senders);
        self.owner = owner;
    }

    /// The interface the supplicant holds for the card `name`, made where it
    /// holds none: its object path.
    ///
    /// # Errors
    ///
    /// [`Error`] where the supplicant is absent or refused.
    pub fn interface(&mut self, name: &str) -> Result<String, Error> {
        match self.call(PATH, ROOT, "GetInterface", vec![name.into()]) {
            Err(Error::Refused {
                refusal: Refusal::InterfaceUnknown,
                ..
            }) => {}
            found => return first_path(&found?, "GetInterface"),
        }
        let arguments = dictionary(vec![("Ifname", name.into()), ("Driver", DRIVER.into())])?;
        let made = self.call(PATH, ROOT, "CreateInterface", vec![arguments])?;
        first_path(&made, "CreateInterface")
    }

    /// The interface at `path` given the settings every join needs:
    /// management frames protected where offered (`Pmf`), BSSs kept as
    /// NetworkManager keeps them (`BSSExpireAge`, `BSSExpireCount`), and
    /// each scan's probes sent from a random address
    /// (`MACAddressRandomizationMask`, the driver's own randomisation:
    /// the card's address untouched). Not `PreassocMacAddr`: 2.10 then
    /// sets a random address on the card itself before a scan and puts
    /// back the one it found at its start before it associates -- the
    /// address of no network's, or of another network's
    /// (`wpas_update_random_addr_disassoc`, `wpas_restore_permanent_mac_addr`).
    /// Whether each scan's address is random: a card whose driver cannot
    /// randomise them (2.10 refuses the mask) scans from the random address
    /// it holds between networks ([`crate::wifi::address::Custody`]). How
    /// SAE finds its password element is each join's ([`Supplicant::join`]).
    ///
    /// # Errors
    ///
    /// [`Error`] where the supplicant refused a setting other than the
    /// mask.
    pub fn configure(&mut self, path: &str) -> Result<bool, Error> {
        self.set(path, "Pmf", "1".into())?;
        self.set(path, "BSSExpireAge", BSS_EXPIRY.0.into())?;
        self.set(path, "BSSExpireCount", BSS_EXPIRY.1.into())?;
        let mask = Array::new(
            Type::Byte,
            RANDOM_SCAN_MASK.iter().copied().map(Value::Byte).collect(),
        )?;
        let masks = Array::dictionary(
            Type::String,
            Type::Array(Box::new(Type::Byte)),
            vec![("scan".into(), mask.into())],
        )?;
        match self.set(path, "MACAddressRandomizationMask", masks.into()) {
            Err(Error::Refused { .. }) => Ok(false),
            set => set.map(|()| true),
        }
    }

    /// The property `property` of the interface at `path` set to `value`.
    fn set(&mut self, path: &str, property: &str, value: Value) -> Result<(), Error> {
        self.call(
            path,
            PROPERTIES,
            "Set",
            vec![
                INTERFACE.word().into(),
                property.into(),
                Value::Variant(Box::new(value)),
            ],
        )
        .map(drop)
    }

    /// Every property of the object at `path` of `interface`
    /// (`GetAll`): its map.
    ///
    /// # Errors
    ///
    /// [`Error`] where the supplicant refused, or answered otherwise.
    pub fn properties(&mut self, path: &str, interface: ReverseDomainName) -> Result<Value, Error> {
        let answer = self.call(path, PROPERTIES, "GetAll", vec![interface.word().into()])?;
        answer
            .body()?
            .first()
            .cloned()
            .ok_or(Error::Answer { method: "GetAll" })
    }

    /// A scan of the interface at `path`, as `scan` asks.
    ///
    /// # Errors
    ///
    /// [`Error`] where the supplicant refused it -- a scan already running
    /// is [`Refusal::ScanRejected`].
    pub fn scan(&mut self, path: &str, scan: &Scan) -> Result<(), Error> {
        let mut entries = vec![("Type", "active".into())];
        if !scan.ssids.is_empty() {
            let mut ssids = Vec::new();
            for ssid in &scan.ssids {
                ssids.push(Value::Array(bytes(ssid)?));
            }
            entries.push((
                "SSIDs",
                Array::new(Type::Array(Box::new(Type::Byte)), ssids)?.into(),
            ));
        }
        if !scan.frequencies.is_empty() {
            let channels = scan
                .frequencies
                .iter()
                .map(|frequency| Value::Struct(vec![(*frequency).into(), 20_u32.into()]))
                .collect();
            entries.push((
                "Channels",
                Array::new(Type::Struct(vec![Type::Uint32, Type::Uint32]), channels)?.into(),
            ));
        }
        self.call(path, INTERFACE, "Scan", vec![dictionary(entries)?])
            .map(drop)
    }

    /// The interface at `path` told to join `block` and nothing else: every
    /// network it held removed, SAE's password element found as the block
    /// asks, the block added and selected. The added network's path.
    ///
    /// SAE's password element (`SaePwe`, which 2.10 holds for the interface
    /// alone): by hashing to it alone where the block asks (1: H2E, IEEE
    /// 802.11-2020 section 12.4.4.2.3, whose time tells nothing, unlike the
    /// looping Dragonblood broke), else by either as the access point
    /// offers (2) -- its offer is its RSN extension element, which the
    /// four-way handshake proves, so it cannot be taken away unnoticed.
    ///
    /// # Errors
    ///
    /// [`Error`] where the supplicant refused a step.
    pub fn join(&mut self, path: &str, block: &Block) -> Result<String, Error> {
        self.call(path, INTERFACE, "RemoveAllNetworks", Vec::new())?;
        let hashing = if block.hash_to_element_only() {
            "1"
        } else {
            "2"
        };
        self.set(path, "SaePwe", hashing.into())?;
        let added = self.call(path, INTERFACE, "AddNetwork", vec![block.properties()?])?;
        let network = first_object(&added, "AddNetwork")?;
        self.call(
            path,
            INTERFACE,
            "SelectNetwork",
            vec![Value::ObjectPath(network.clone())],
        )?;
        Ok(network.to_string())
    }

    /// The interface at `path` told to leave what it joined and to join
    /// nothing: every network removed.
    ///
    /// # Errors
    ///
    /// [`Error`] where the supplicant refused.
    pub fn leave(&mut self, path: &str) -> Result<(), Error> {
        self.call(path, INTERFACE, "RemoveAllNetworks", Vec::new())
            .map(drop)
    }

    /// The next event that came, within `within`: `None` where none came
    /// in time, or where what came is nothing atomos reads.
    ///
    /// # Errors
    ///
    /// [`Error::Bus`] where the bus failed or closed the connection; a
    /// signal that cannot be read is no error of the connection's, and is
    /// the [`event::Error`] inside the `Some`.
    pub fn receive(
        &mut self,
        within: Duration,
    ) -> Result<Option<Result<Event, event::Error>>, Error> {
        let Some(message) = self.connection.receive(within)? else {
            return Ok(None);
        };
        let from_heeded = message.sender().is_some_and(|sender| {
            **sender == *BUS.word()
                || self
                    .owner
                    .as_deref()
                    .is_some_and(|owner| **sender == *owner)
        });
        if !from_heeded {
            return Ok(None);
        }
        let read = event::read(&message).transpose();
        if let Some(Ok(Event::Owner(owner))) = &read {
            // The bus alone says who holds the name: the holder itself
            // could otherwise hand the next calls, passphrases and all, to
            // whom it chose.
            if message
                .sender()
                .is_none_or(|sender| **sender != *BUS.word())
            {
                return Ok(None);
            }
            self.heed(owner.clone());
        }
        Ok(read)
    }

    /// `member` of `interface` called on the object at `path` of the
    /// supplicant with `body`: its answer.
    fn call(
        &mut self,
        path: &str,
        interface: ReverseDomainName,
        member: &'static str,
        body: Vec<Value>,
    ) -> Result<Message, Error> {
        let owner = self.owner.clone().ok_or(Error::Absent)?;
        let call = Message::method_call(path, member)?
            .with_interface(interface)?
            .with_destination(&owner)?
            .with_body(body)?;
        match self.connection.call(&call, self.within) {
            Ok(answer) => Ok(answer),
            Err(connection::Error::Refused { name, text }) => Err(Error::Refused {
                method: member,
                refusal: Refusal::of(&name, &text),
            }),
            Err(error) => Err(error.into()),
        }
    }
}

/// The object path an answer's first value is.
fn first_path(answer: &Message, method: &'static str) -> Result<String, Error> {
    first_object(answer, method).map(|path| path.to_string())
}

/// The object path an answer to `method` begins with.
fn first_object(answer: &Message, method: &'static str) -> Result<ObjectPath, Error> {
    answer
        .body()?
        .first()
        .and_then(Value::object_path)
        .cloned()
        .ok_or(Error::Answer { method })
}

/// An `ay` of `bytes`.
fn bytes(bytes: &[u8]) -> Result<Array, value::Error> {
    Array::new(Type::Byte, bytes.iter().copied().map(Value::Byte).collect())
}
