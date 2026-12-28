// SPDX-License-Identifier: Apache-2.0

//! The kinds of the words the test daemon's tree ([`crate::command_line`])
//! reads, each with how it is read and written: a layer a helper confines
//! itself with, a wait, a device's announcement and the protocol it is
//! reflected by, a flood's manner, a program started, a scanner, a call of
//! the scan service's, a process and an active state of systemd's, a TLS
//! server's kind and a port listened on. The program, `src/main.rs`, acts
//! on them; here they are only read, so that every starter's test reads
//! its words as the daemon does.

use std::ffi::OsStr;
use std::net::Ipv4Addr;
use std::str::FromStr;
use std::time::Duration;

use atomos_arguments::{Choice, FromArgument, Unreadable};
use atomos_syscall_process::process::Pid;
use atomos_systemd_client::unit::ActiveState;
use serde_json::{Map, Value};

/// A layer a helper confines itself with: `confinement`'s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    /// `landlock`: the layer whose claim asks for the kernel's Landlock ABI.
    Landlock,
    /// `seccomp`: the layer whose claim installs a seccomp filter.
    Seccomp,
}

/// The layers `confinement` lays.
impl Choice for Layer {
    const NAMES: &'static [&'static [&'static str]] = &[&["landlock"], &["seccomp"]];
    const VALUES: &'static [Self] = &[Self::Landlock, Self::Seccomp];
}

/// The longest a verb of `read-journal` waits, in seconds: a day, beyond
/// any claim's or test's own time -- and a wait that ends on the clock,
/// never past it.
const LONGEST: u64 = 86_400;

/// `--within`'s value: a number of seconds, a day at most.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Within(pub Duration);

impl FromArgument for Within {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        let seconds = u64::from_argument(word)?;
        if seconds > LONGEST {
            return Err(Unreadable::because("more than a day"));
        }
        Ok(Self(Duration::from_secs(seconds)))
    }
}

/// What a reflection is of: the reflector's two protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    /// Multicast DNS, `mdns`.
    Mdns,
    /// SSDP, `ssdp`.
    Ssdp,
}

impl Protocol {
    /// The protocol `word` writes, where it writes one: a claim's word as
    /// the command line reads it.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Self::from_argument(OsStr::new(word)).ok()
    }

    /// How it is written.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Mdns => "mdns",
            Self::Ssdp => "ssdp",
        }
    }
}

/// The reflector's two protocols, as a claim writes them too.
impl Choice for Protocol {
    const NAMES: &'static [&'static [&'static str]] = &[&["mdns"], &["ssdp"]];
    const VALUES: &'static [Self] = &[Self::Mdns, Self::Ssdp];
}

/// A device the prober announces: by its label -- what names it, unique
/// to the claim's asking -- at `port` of `address`, and by SSDP, where
/// `gateway`, an Internet Gateway Device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Announcement {
    /// What names it: letters, digits and hyphens.
    pub label: String,
    /// The port it is reached at.
    pub port: Port,
    /// The address it is reached at.
    pub address: Ipv4Addr,
    /// Whether SSDP announces it as an Internet Gateway Device.
    pub gateway: bool,
}

impl Announcement {
    /// It as a command line names it: `<label>,<port>,<address>`, and
    /// `,gateway` after it for a gateway.
    #[must_use]
    pub fn written(&self) -> String {
        let gateway = if self.gateway { ",gateway" } else { "" };
        format!("{},{},{}{gateway}", self.label, self.port, self.address)
    }

    /// The announcement `text` writes, where it writes one.
    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        let mut parts = text.split(',');
        let label = parts.next().filter(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })?;
        let port = Port::from_str(parts.next()?).ok()?;
        let address = parts.next()?.parse().ok()?;
        let gateway = match parts.next() {
            None => false,
            Some("gateway") => true,
            Some(_) => return None,
        };
        parts.next().is_none().then(|| Self {
            label: label.to_owned(),
            port,
            address,
            gateway,
        })
    }
}

/// A device as `announce` and `flood-announcements` name it.
impl FromArgument for Announcement {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        word.to_str()
            .and_then(Self::read)
            .ok_or_else(|| Unreadable::because("no LABEL,PORT,ADDRESS and ,gateway or nothing"))
    }
}

/// A device's transport: how a client reaches what it announces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// `tcp`.
    Tcp,
    /// `udp`.
    Udp,
}

/// A port, as a claim writes it: `tcp/631`, `udp/5060`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Port {
    /// Its transport.
    pub transport: Transport,
    /// Its number, never 0.
    pub number: u16,
}

impl FromStr for Port {
    type Err = ();

    fn from_str(text: &str) -> Result<Self, ()> {
        let (transport, number) = text.split_once('/').ok_or(())?;
        let transport = match transport {
            "tcp" => Transport::Tcp,
            "udp" => Transport::Udp,
            _ => return Err(()),
        };
        let number = number.parse().map_err(|_| ())?;
        (number != 0)
            .then_some(Self { transport, number })
            .ok_or(())
    }
}

impl std::fmt::Display for Port {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let transport = match self.transport {
            Transport::Tcp => "tcp",
            Transport::Udp => "udp",
        };
        write!(formatter, "{transport}/{}", self.number)
    }
}

/// How a flood's frames are sent, each asking for a made-up hardware
/// address: as the claim's last field writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flood {
    /// From the made-up address itself: `made-up`.
    MadeUp,
    /// From the address of the client that holds a lease:
    /// `spoofed-source`.
    SpoofedSource,
    /// With a priority tag within the tag the card adds: `double-tagged`.
    DoubleTagged,
}

impl Flood {
    /// The manner `word` writes, where it writes one: a claim's word as the
    /// command line reads it.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        Self::from_argument(OsStr::new(word)).ok()
    }

    /// How it is written.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::MadeUp => "made-up",
            Self::SpoofedSource => "spoofed-source",
            Self::DoubleTagged => "double-tagged",
        }
    }
}

/// The manners of a flood of discoveries, as a claim writes them too.
impl Choice for Flood {
    const NAMES: &'static [&'static [&'static str]] =
        &[&["made-up"], &["spoofed-source"], &["double-tagged"]];
    const VALUES: &'static [Self] = &[Self::MadeUp, Self::SpoofedSource, Self::DoubleTagged];
}

/// A program started before the reads, and its arguments, as `read-cost`
/// is told it: apart by commas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Started(pub Vec<String>);

impl FromArgument for Started {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        let written = String::from_argument(word)?;
        Ok(Self(written.split(',').map(str::to_owned).collect()))
    }
}

/// A scanner as the test names it to `serve-scanners`: its address and
/// prefix on the card, and whether its pages are held in flight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Named {
    /// Its address.
    pub address: Ipv4Addr,
    /// The length of its network's prefix.
    pub prefix: u8,
    /// Whether its pages are held after their first bytes.
    pub held: bool,
}

impl Named {
    /// The scanner `word` names: `<address>/<prefix>`, and `:held` after it
    /// for one whose pages are held -- none for anything else, a prefix
    /// longer than an IPv4 address's among it.
    #[must_use]
    pub fn read(word: &str) -> Option<Self> {
        let (place, held) = match word.strip_suffix(":held") {
            Some(place) => (place, true),
            None => (word, false),
        };
        let (address, prefix) = place.split_once('/')?;
        let prefix: u8 = prefix.parse().ok().filter(|prefix| *prefix <= 32)?;
        Some(Self {
            address: address.parse().ok()?,
            prefix,
            held,
        })
    }

    /// Its address as `ip` takes it: `<address>/<prefix>`.
    #[must_use]
    pub fn on_card(self) -> String {
        format!("{}/{}", self.address, self.prefix)
    }
}

/// A scanner as `serve-scanners` names it.
impl FromArgument for Named {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        word.to_str().and_then(Self::read).ok_or_else(|| {
            Unreadable::because("no ADDRESS/PREFIX, a prefix of 32 at most, and :held or nothing")
        })
    }
}

/// A method of the scan service's interface, by its own name: letters and
/// digits alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Method(pub String);

impl FromArgument for Method {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        word.to_str()
            .filter(|method| {
                !method.is_empty() && method.bytes().all(|byte| byte.is_ascii_alphanumeric())
            })
            .map(|method| Self(method.to_owned()))
            .ok_or_else(|| Unreadable::because("no method's name, letters and digits"))
    }
}

/// A call's parameters: a JSON object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parameters(pub Map<String, Value>);

impl FromArgument for Parameters {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        match word.to_str().map(serde_json::from_str) {
            Some(Ok(Value::Object(parameters))) => Ok(Self(parameters)),
            _ => Err(Unreadable::because("no JSON object")),
        }
    }
}

/// An active state, as systemd names it: `service-manager list`'s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct State(pub ActiveState);

impl FromArgument for State {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        word.to_str()
            .and_then(ActiveState::read)
            .map(Self)
            .ok_or_else(|| Unreadable::because("no active state of systemd's"))
    }
}

/// A process, by its identifier: `service-manager unit-of`'s.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessId(pub Pid);

impl FromArgument for ProcessId {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        let number = u32::from_argument(word)?;
        i32::try_from(number)
            .ok()
            .and_then(Pid::from_raw)
            .map(Self)
            .ok_or_else(|| Unreadable::because("no process"))
    }
}

/// What a server speaks once its handshake is made, as `audit-tls` is told
/// it by the claim that knows which server it audits: how it is met. Every
/// one is held to the hybrid (decision 0066).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Served {
    /// A site: its page's headers asked too.
    Page,
    /// Something met by its handshake alone.
    Bare,
    /// NTS's key exchange (RFC 8915 section 4), `atomos-time serve`'s: met as
    /// its clients meet it, `ntske/1` offered by ALPN, and held to agreeing
    /// it.
    Nts,
}

/// How `audit-tls` meets a server.
impl Choice for Served {
    const NAMES: &'static [&'static [&'static str]] = &[&["page"], &["bare"], &["nts"]];
    const VALUES: &'static [Self] = &[Self::Page, Self::Bare, Self::Nts];
}

/// A port `listen` listens on, as a claim writes it: `tcp/443`, read as a
/// device's [`Port`] is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listened {
    /// How it was written: `tcp/443`.
    pub written: String,
    /// Whether it is TCP's, else UDP's.
    pub tcp: bool,
    /// Its number.
    pub number: u16,
}

impl FromArgument for Listened {
    fn from_argument(word: &OsStr) -> Result<Self, Unreadable> {
        word.to_str()
            .and_then(|written| {
                Port::from_str(written).ok().map(|port| Self {
                    written: written.to_owned(),
                    tcp: port.transport == Transport::Tcp,
                    number: port.number,
                })
            })
            .ok_or_else(|| Unreadable::because("no tcp/NUMBER or udp/NUMBER"))
    }
}
