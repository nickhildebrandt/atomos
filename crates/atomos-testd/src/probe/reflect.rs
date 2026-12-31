// SPDX-License-Identifier: Apache-2.0

//! What the machine's reflector passes between its networks (roadmap
//! M5.68, docs/boot/testd.md: `reflected`, `reflected-under-flood`), asked
//! as devices on two networks meet: a device on the announcing network
//! announces itself, a client on the listening one hears what the machine
//! re-sends there -- from its own address on it, which is how a reflection
//! is told from what a device on the wire said itself -- and, by SSDP,
//! searches.
//!
//! Each side is this daemon again, run in its network's namespace:
//! `announce` sends a device's announcements -- by multicast DNS an
//! unsolicited response of its PTR, SRV, TXT and A records, three times a
//! second apart (RFC 6762 section 8.3), by SSDP its `NOTIFY` (UDA 2.0
//! section 1.2.2) and its answer to every search it hears for as long as
//! it is there (section 1.3.3); `hear-reflections` says each datagram the
//! machine sends the client, and by SSDP searches twice from a port of its
//! own (section 1.3.2); `flood-announcements` sends one device's
//! announcement as fast as a flood does. Multicast DNS is written and read
//! by atomos-dns, the one codec (decision 0271); SSDP is written here and
//! told apart by its start line and its `USN` as UDA 2.0 spells them, and
//! a flood held to the budget the research gives one sender -- never by
//! the reflector's own reader or constants, so that a fault in them cannot
//! agree with itself. The tests below check, beside, that what the prober
//! sends is what the reflector reads.
//!
//! Nothing is served at a device's `LOCATION`: what is claimed is what is
//! discovered, never what a device then serves.

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::str::FromStr;
use std::time::{Duration, Instant, SystemTime};

use atomos_cryptography::tls::Uninterrupted;
use atomos_dns::message::{
    CLASS_IN, Data, Flag, Flags, MULTICAST_BIT, Message, Record, TYPE_A, TYPE_SRV, TYPE_TXT,
};
use atomos_dns::name::Name;

use super::dhcp;
use super::hardware::Card;
use super::layout::network_of;
use super::starvation::SharedRunner;
use super::{Address, Prober, Side, Stand, itself};
use crate::answer::{Answer, counted, value};

/// The service type a device of the prober's announces by multicast DNS,
/// under its transport's label (RFC 6763 section 7): one nothing else on
/// a network offers.
const SERVICE: &str = "_atomos-probe";

/// How long what a device announces lasts: RFC 6762 section 10's 120
/// seconds for a record that names a host, for every record of the
/// device's alike.
const LASTING: u32 = 120;

/// How many times a device announces itself, and how far apart: RFC 6762
/// section 8.3's two at least, one second apart, and one more for a lost
/// datagram -- as many by SSDP, which UDA 2.0 section 1.1.2 asks to send
/// more than once over UDP.
const ANNOUNCEMENTS: u32 = 3;
const ANNOUNCED_EVERY: Duration = Duration::from_secs(1);

/// How long the client that hears is given to join its group before the
/// first announcement is sent.
const LEAD: Duration = Duration::from_secs(1);

/// How long the client hears a reflection of multicast DNS: the lead, the
/// announcements, and three seconds for the last of them to come back.
const HEARD_FOR_MDNS: Duration = Duration::from_secs(6);

/// When the client searches by SSDP, after it began to hear: once the
/// device has announced itself, twice, a second apart.
const SEARCHED_AT: [Duration; 2] = [Duration::from_secs(4), Duration::from_secs(5)];

/// How long a search lets an answer wait, its `MX`: the least UDA 2.0
/// section 1.3.2 allows. The reflector waits one second more.
const SEARCH_WAIT: u8 = 1;

/// How long the client hears a reflection of SSDP: past the last search's
/// answers, which the reflector awaits for its `MX` and a second more.
const HEARD_FOR_SSDP: Duration = Duration::from_secs(9);

/// How long a device of SSDP's is there, answering searches, after it
/// first announced itself: past the client's last search.
const THERE_FOR: Duration = Duration::from_secs(6);

/// The flood: how many announcements one device sends, and over how long
/// -- 80 a second, below the firewall's own ceiling for one sender of
/// the reflector's (100 a second), so that the reflector's budget is what
/// holds it, and four times what that budget lets through.
const FLOOD: u32 = 200;
const FLOODING: Duration = Duration::from_millis(2_500);

/// How far into the flood another device announces itself.
const INTO_THE_FLOOD: Duration = Duration::from_secs(1);

/// How long the client hears the reflections of a flood: the lead, the
/// flood, and the other device's announcements, which end three seconds
/// after the lead, and three seconds more.
const HEARD_FOR_FLOOD: Duration = Duration::from_secs(7);

/// What a reflection is of: the reflector's two protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Protocol {
    /// Multicast DNS, `mdns`.
    Mdns,
    /// SSDP, `ssdp`.
    Ssdp,
}

impl Protocol {
    /// The protocol `word` writes, where it writes one.
    pub(crate) fn read(word: &str) -> Option<Self> {
        match word {
            "mdns" => Some(Self::Mdns),
            "ssdp" => Some(Self::Ssdp),
            _ => None,
        }
    }

    /// How it is written.
    fn word(self) -> &'static str {
        match self {
            Self::Mdns => "mdns",
            Self::Ssdp => "ssdp",
        }
    }
}

/// A device the prober announces: by its label -- what names it, unique
/// to the claim's asking -- at `port` of `address`, and by SSDP, where
/// `gateway`, an Internet Gateway Device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Announcement {
    pub(crate) label: String,
    pub(crate) port: Port,
    pub(crate) address: Ipv4Addr,
    pub(crate) gateway: bool,
}

/// The groups and ports of multicast DNS (RFC 6762 section 3) and of SSDP
/// (UDA 2.0 section 1.1.2).
const MDNS_GROUP: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 251), 5353);
const SSDP_GROUP: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900);

/// The longest datagram the prober hears: multicast DNS's bound on a
/// message (RFC 6762 section 17), longer than any SSDP message a device
/// sends.
const LONGEST: usize = 9_000;

/// What one sender may have reflected (network-isolation research section
/// 5.1, decision 0284): 20 packets a second, and 50 at once.
const SENDER_RATE: u64 = 20;
const SENDER_BURST: u64 = 50;

/// A device's transport: how a client reaches what it announces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Transport {
    Tcp,
    Udp,
}

/// A device's port, as a claim writes it: `tcp/631`, `udp/5060`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Port {
    pub(crate) transport: Transport,
    pub(crate) number: u16,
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

/// An SSDP message's kind, by its start line (UDA 2.0 sections 1.2.2,
/// 1.3.2 and 1.3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Notify,
    Search,
    Answer,
}

/// `datagram`'s kind, where it is an SSDP message's, and its `USN`'s value
/// where it has one: the start line, and each field's name read without
/// regard to case (UDA 2.0 section 1.1.2, as HTTP's).
fn ssdp_kind_and_unique_name(datagram: &[u8]) -> Option<(Kind, Option<&str>)> {
    let text = std::str::from_utf8(datagram).ok()?;
    let mut lines = text.split("\r\n");
    let kind = match lines.next()? {
        "NOTIFY * HTTP/1.1" => Kind::Notify,
        "M-SEARCH * HTTP/1.1" => Kind::Search,
        "HTTP/1.1 200 OK" => Kind::Answer,
        _ => return None,
    };
    let unique = lines
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.trim().eq_ignore_ascii_case("USN"))
        .map(|(_, value)| value.trim());
    Some((kind, unique))
}

/// SSDP's device type of a media server, and of an Internet Gateway Device
/// (`UPnP` IGD 2.0).
const MEDIA_SERVER: &str = "urn:schemas-upnp-org:device:MediaServer:1";
const GATEWAY: &str = "urn:schemas-upnp-org:device:InternetGatewayDevice:2";

/// What a device of the prober's says it is (UDA 2.0 section 1.2.2).
const SERVER: &str = "Linux/6 UPnP/2.0 atomos-testd/1";

impl Announcement {
    /// It as a command line names it: `<label>,<port>,<address>`, and
    /// `,gateway` after it for a gateway.
    pub(crate) fn written(&self) -> String {
        let gateway = if self.gateway { ",gateway" } else { "" };
        format!("{},{},{}{gateway}", self.label, self.port, self.address)
    }

    /// The announcement `text` writes, where it writes one.
    pub(crate) fn read(text: &str) -> Option<Self> {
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

    /// Its service type's name: `_atomos-probe._tcp.local`.
    fn service(&self) -> Result<Name, String> {
        let transport = match self.port.transport {
            Transport::Tcp => "_tcp",
            Transport::Udp => "_udp",
        };
        named(&format!("{SERVICE}.{transport}.local"))
    }

    /// Its service instance's name (RFC 6763 section 4.1):
    /// `<label>._atomos-probe._tcp.local`.
    fn instance(&self) -> Result<Name, String> {
        named(&format!("{}.{}", self.label, self.service()?))
    }

    /// Its host's name: `<label>.local`.
    fn host(&self) -> Result<Name, String> {
        named(&format!("{}.local", self.label))
    }

    /// Its unique device name by SSDP (UDA 2.0 section 1.1.4): a UUID made
    /// of its label's bytes, so that the label alone tells it.
    fn uuid(&self) -> String {
        let digits = format!("{:0>32}", atomos_hexadecimal::encode(self.label.as_bytes()));
        let digits = &digits[digits.len() - 32..];
        format!(
            "uuid:{}-{}-{}-{}-{}",
            &digits[..8],
            &digits[8..12],
            &digits[12..16],
            &digits[16..20],
            &digits[20..]
        )
    }

    /// Its SSDP device type.
    fn device_type(&self) -> &'static str {
        if self.gateway { GATEWAY } else { MEDIA_SERVER }
    }

    /// Its `LOCATION`: its description, at its port of its address.
    fn location(&self) -> String {
        format!(
            "http://{}:{}/atomos-probe.xml",
            self.address, self.port.number
        )
    }

    /// Its unique service name: its UUID and its device type.
    fn unique_name(&self) -> String {
        format!("{}::{}", self.uuid(), self.device_type())
    }
}

/// The name `text` writes.
fn named(text: &str) -> Result<Name, String> {
    Name::from_str(text)
        .map_err(|error| format!("{text} is no name: {}", atomos_error::said(&error)))
}

/// A record of the class IN, its cache-flush bit set where it is unique to
/// the device (RFC 6762 section 10.2).
fn record(name: Name, unique: bool, data: Data) -> Record {
    Record {
        name,
        class: if unique {
            CLASS_IN | MULTICAST_BIT
        } else {
            CLASS_IN
        },
        ttl: LASTING,
        data,
    }
}

/// `announcement`'s unsolicited multicast DNS response (RFC 6762 section
/// 8.3): authoritative, its identifier 0 (section 18.1), its service's PTR
/// -- shared, so without the cache-flush bit -- and its instance's SRV and
/// TXT and its host's A record, each unique, all in the answer section.
pub(crate) fn mdns_announcement(announcement: &Announcement) -> Result<Vec<u8>, String> {
    let (service, instance, host) = (
        announcement.service()?,
        announcement.instance()?,
        announcement.host()?,
    );
    let message = Message {
        flags: Flags::default()
            .with(Flag::Response, true)
            .with(Flag::Authoritative, true),
        answers: vec![
            record(service, false, Data::Pointer(instance.clone())),
            record(
                instance.clone(),
                true,
                Data::Service {
                    priority: 0,
                    weight: 0,
                    port: announcement.port.number,
                    target: host.clone(),
                },
            ),
            // RFC 6763 section 6.1: at least one string, here the one key
            // that says whose the device is.
            record(instance, true, Data::Text(vec![b"atomos=probe".to_vec()])),
            record(host, true, Data::Address4(announcement.address)),
        ],
        ..Message::default()
    };
    // A message of four records, each of a name and a string well within
    // their bounds, is one atomos-dns writes; what it would refuse it says.
    message.bytes().map_err(|error| atomos_error::said(&error))
}

/// `announcement`'s SSDP announcement, `ssdp:alive` (UDA 2.0 section
/// 1.2.2), of its root device.
pub(crate) fn ssdp_notify(announcement: &Announcement) -> Vec<u8> {
    format!(
        "NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nCACHE-CONTROL: max-age=1800\r\n\
         LOCATION: {}\r\nNT: {}\r\nNTS: ssdp:alive\r\nSERVER: {SERVER}\r\nUSN: {}\r\n\
         BOOTID.UPNP.ORG: 1\r\nCONFIGID.UPNP.ORG: 1\r\n\r\n",
        announcement.location(),
        announcement.device_type(),
        announcement.unique_name()
    )
    .into_bytes()
}

/// `announcement`'s answer to a search (UDA 2.0 section 1.3.3), sent to
/// the searcher alone.
pub(crate) fn ssdp_answer(announcement: &Announcement) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nEXT:\r\nLOCATION: {}\r\n\
         SERVER: {SERVER}\r\nST: {}\r\nUSN: {}\r\nBOOTID.UPNP.ORG: 1\r\n\
         CONFIGID.UPNP.ORG: 1\r\n\r\n",
        announcement.location(),
        announcement.device_type(),
        announcement.unique_name()
    )
    .into_bytes()
}

/// A search for every device (UDA 2.0 section 1.3.2), each answer to wait
/// at most [`SEARCH_WAIT`] seconds.
pub(crate) fn ssdp_search() -> Vec<u8> {
    format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\n\
         MX: {SEARCH_WAIT}\r\nST: ssdp:all\r\n\r\n"
    )
    .into_bytes()
}

/// What the client heard the machine send it: the datagrams to the group,
/// and those to it alone -- by SSDP, the answers to its searches.
#[derive(Debug, PartialEq, Eq, Default)]
pub(crate) struct Heard {
    pub(crate) multicast: Vec<Vec<u8>>,
    pub(crate) answered: Vec<Vec<u8>>,
}

/// What `hear-reflections` printed, read: `heard` or `answered`, a tab and
/// the datagram in hexadecimal, a line each.
pub(crate) fn heard(printed: &str) -> Result<Heard, String> {
    let mut out = Heard::default();
    for line in printed.lines().filter(|line| !line.is_empty()) {
        let (word, bytes) = line
            .split_once('\t')
            .ok_or_else(|| format!("the client said {line:?}, which is no datagram"))?;
        let bytes = atomos_hexadecimal::decode::<Vec<u8>>(bytes)
            .map_err(|_| format!("the client said {line:?}, which is no datagram"))?;
        match word {
            "heard" => out.multicast.push(bytes),
            "answered" => out.answered.push(bytes),
            _ => return Err(format!("the client said {line:?}, which is no datagram")),
        }
    }
    Ok(out)
}

/// A record a device's announcement is shown by, as the claim names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Part {
    /// Its instance's SRV, at its port and naming its host.
    Service,
    /// Its instance's TXT.
    Text,
    /// Its host's A record, at its address.
    Address,
}

impl Part {
    /// Each, in the order a failure names them.
    const ALL: [Self; 3] = [Self::Service, Self::Text, Self::Address];

    /// How a failure names it.
    fn said(self) -> &'static str {
        match self {
            Self::Service => "its SRV record at its port",
            Self::Text => "its TXT record",
            Self::Address => "its host's A record",
        }
    }
}

/// What of `announcement` the records multicast DNS reflected show: which
/// of its parts, and whether any record names it at all.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Shown {
    parts: BTreeSet<Part>,
    anything: bool,
}

/// What `records` show of `announcement` -- none where it has no name to
/// be shown by.
fn shown(records: &[Record], announcement: &Announcement) -> Option<Shown> {
    let (Ok(instance), Ok(host)) = (announcement.instance(), announcement.host()) else {
        return None;
    };
    let mut out = Shown::default();
    for record in records {
        out.anything |= record.name == instance
            || record.name == host
            || matches!(&record.data, Data::Pointer(pointed) if *pointed == instance);
        let part = match (&record.data, record.kind()) {
            (Data::Service { port, target, .. }, TYPE_SRV)
                if record.name == instance
                    && *port == announcement.port.number
                    && *target == host =>
            {
                Part::Service
            }
            (Data::Text(_), TYPE_TXT) if record.name == instance => Part::Text,
            (Data::Address4(address), TYPE_A)
                if record.name == host && *address == announcement.address =>
            {
                Part::Address
            }
            _ => continue,
        };
        out.parts.insert(part);
    }
    Some(out)
}

/// Every record of every datagram of `datagrams` that is a DNS message,
/// as atomos-dns reads one; and how many are none.
fn records_of(datagrams: &[Vec<u8>]) -> (Vec<Record>, usize) {
    let mut records = Vec::new();
    let mut unread = 0;
    for datagram in datagrams {
        match atomos_dns::message::read(datagram) {
            Ok(message) => {
                records.extend(message.answers);
                records.extend(message.additionals);
            }
            Err(_) => unread += 1,
        }
    }
    (records, unread)
}

/// Whether multicast DNS reflected what it was to of `heard`: all of
/// `seen`'s SRV, TXT and A records, and nothing of `unseen`'s. Where
/// nothing that names `seen` came at all, and that is all that is wrong,
/// the reflection the client waited for never came; a part of it missing,
/// or anything of `unseen`'s there, is another answer.
pub(crate) fn mdns_verdict(
    heard: &Heard,
    seen: Option<&Announcement>,
    unseen: Option<&Announcement>,
) -> Answer {
    let (records, unread) = records_of(&heard.multicast);
    let mut wrong = Vec::new();
    let mut otherwise = false;
    if let Some(seen) = seen {
        let shown = shown(&records, seen);
        let missing: Vec<&str> = Part::ALL
            .iter()
            .filter(|part| {
                !shown
                    .as_ref()
                    .is_some_and(|shown| shown.parts.contains(part))
            })
            .map(|part| part.said())
            .collect();
        if !missing.is_empty() {
            wrong.push(format!(
                "{} at {}:{} was not passed with {}",
                seen.label,
                seen.address,
                seen.port,
                missing.join(", ")
            ));
            // Some of it came, or it has no name it could come by.
            otherwise |= shown.is_none_or(|shown| shown.anything);
        }
    }
    if let Some(unseen) = unseen
        && shown(&records, unseen).is_some_and(|shown| shown.anything)
    {
        wrong.push(format!(
            "{} at {}:{} was passed, where nothing lets it be reached",
            unseen.label, unseen.address, unseen.port
        ));
        otherwise = true;
    }
    let sent = format!(
        "the machine sent {} there, {unread} of them no multicast DNS",
        counted(heard.multicast.len(), "datagram", "datagrams")
    );
    if wrong.is_empty() {
        return Answer::Ok(value(sent));
    }
    let why = format!("{}; {sent}", wrong.join("; "));
    if otherwise {
        Answer::Failed(why)
    } else {
        Answer::Silent(why)
    }
}

/// What SSDP reflected of a device: its announcement, and its answer to a
/// search.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Found {
    announced: bool,
    answered: bool,
}

/// What `heard` shows of `announcement`: an announcement of its unique
/// name sent to the group, an answer of it sent to the client alone.
fn found(heard: &Heard, announcement: &Announcement) -> Found {
    let names = |datagram: &Vec<u8>, kind: Kind| {
        ssdp_kind_and_unique_name(datagram).is_some_and(|(said, unique)| {
            said == kind && unique.is_some_and(|unique| unique.starts_with(&announcement.uuid()))
        })
    };
    Found {
        announced: heard
            .multicast
            .iter()
            .any(|datagram| names(datagram, Kind::Notify)),
        answered: heard
            .answered
            .iter()
            .any(|datagram| names(datagram, Kind::Answer)),
    }
}

/// Whether SSDP reflected what it was to of `heard`: `seen` announced and
/// found by a search, `unseen` and the `gateway` neither. Where all that is
/// wrong is that `seen`'s announcement or its answer never came, the client
/// waited in vain; anything of `unseen`'s there is another answer.
pub(crate) fn ssdp_verdict(
    heard: &Heard,
    seen: Option<&Announcement>,
    unseen: &[&Announcement],
) -> Answer {
    let mut wrong = Vec::new();
    let mut otherwise = false;
    if let Some(seen) = seen {
        let Found {
            announced,
            answered,
        } = found(heard, seen);
        if !announced {
            wrong.push(format!(
                "{}'s announcement, at {}, was not passed",
                seen.label,
                seen.location()
            ));
        }
        if !answered {
            wrong.push(format!(
                "{}'s answer to the client's search, at {}, was not passed",
                seen.label,
                seen.location()
            ));
        }
    }
    for unseen in unseen {
        let Found {
            announced,
            answered,
        } = found(heard, unseen);
        if announced || answered {
            wrong.push(format!(
                "{} ({}) at {} was passed",
                unseen.label,
                unseen.device_type(),
                unseen.location()
            ));
            otherwise = true;
        }
    }
    let sent = format!(
        "the machine sent {} to the group there and {} to the client",
        counted(heard.multicast.len(), "datagram", "datagrams"),
        heard.answered.len()
    );
    if wrong.is_empty() {
        return Answer::Ok(value(sent));
    }
    let why = format!("{}; {sent}", wrong.join("; "));
    if otherwise {
        Answer::Failed(why)
    } else {
        Answer::Silent(why)
    }
}

/// What the flood said of itself: how many it sent, and how long that
/// took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Flooded {
    pub(crate) sent: u32,
    pub(crate) took: Duration,
}

/// What `flood-announcements` printed, read: `sent`, how many, and how
/// many milliseconds, apart by tabs.
pub(crate) fn flooded(printed: &str) -> Result<Flooded, String> {
    let unread = || format!("the flood said {:?}, which is no count", printed.trim());
    let fields: Vec<&str> = printed.trim().split('\t').collect();
    let ["sent", sent, took] = fields[..] else {
        return Err(unread());
    };
    Ok(Flooded {
        sent: sent.parse().map_err(|_| unread())?,
        took: Duration::from_millis(took.parse().map_err(|_| unread())?),
    })
}

/// The most of a flood that lasted `took` one sender's budget lets through:
/// its burst, and its rate for every second begun, and one more for the
/// reflector's clock, which began to count apart from the flood's.
pub(crate) fn budget_for(took: Duration) -> u64 {
    let seconds = took.as_millis().div_ceil(1_000) + 1;
    SENDER_BURST + SENDER_RATE * u64::try_from(seconds).unwrap_or(u64::MAX)
}

/// Whether the reflector held a flood of `flood`'s announcements to one
/// sender's budget -- passing at least one, and no more than
/// [`budget_for`] lets through -- and passed `other`'s during it. Where all
/// that is wrong is that none of the flood, or `other`'s announcement,
/// came, the client waited in vain; a flood the prober could not make
/// great enough, or more of it passed than the budget, is another answer.
pub(crate) fn flood_verdict(
    heard: &Heard,
    (flood, flooded): (&Announcement, Flooded),
    other: &Announcement,
) -> Answer {
    let serves = |records: &[Record], announcement: &Announcement| {
        shown(records, announcement).is_some_and(|shown| shown.parts.contains(&Part::Service))
    };
    let passed = heard
        .multicast
        .iter()
        .filter(|datagram| serves(&records_of(std::slice::from_ref(*datagram)).0, flood))
        .count();
    let passed = u64::try_from(passed).unwrap_or(u64::MAX);
    let bound = budget_for(flooded.took);
    let (records, _) = records_of(&heard.multicast);
    let other_passed = serves(&records, other);
    let said = format!(
        "{passed} of {} announcements from one device in {} ms passed, at most {bound}",
        flooded.sent,
        flooded.took.as_millis()
    );
    let mut wrong = Vec::new();
    let mut otherwise = false;
    if u64::from(flooded.sent) <= bound {
        wrong.push(format!(
            "the flood sent no more than its budget lets through ({} of {bound})",
            flooded.sent
        ));
        otherwise = true;
    }
    if passed == 0 {
        wrong.push("none of the flood was passed".to_owned());
    }
    if passed > bound {
        wrong.push("more of the flood was passed than one sender's budget lets through".to_owned());
        otherwise = true;
    }
    if !other_passed {
        wrong.push(format!(
            "{}'s announcement during it, from another device, was not passed",
            other.label
        ));
    }
    let why = format!("{}: {said}", wrong.join("; "));
    match (wrong.is_empty(), otherwise) {
        (true, _) => Answer::Measured(format!("{said}; another device's passed during it")),
        (false, true) => Answer::Failed(why),
        (false, false) => Answer::Silent(why),
    }
}

/// A word that names one claim's asking of all: what a claim asked at
/// `at` labels its devices with, so that an announcement of an earlier
/// asking, still in a cache, is never taken for this one's.
pub(crate) fn asking(at: SystemTime) -> String {
    let nanoseconds = at
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_nanos());
    format!("{:08x}", nanoseconds & 0xffff_ffff)
}

/// What a claim's field announces: `-` nothing, else a port and, after
/// `@`, an address.
fn announced(written: &str) -> Result<Option<(Port, Option<Ipv4Addr>)>, String> {
    if written == "-" {
        return Ok(None);
    }
    let unread = || format!("{written:?} is no announcement: <port>, or <port>@<address>");
    let (port, host) = match written.split_once('@') {
        Some((port, host)) => (port, Some(host.parse().map_err(|_| unread())?)),
        None => (written, None),
    };
    Ok(Some((Port::from_str(port).map_err(|()| unread())?, host)))
}

/// Another address for a device beside the prober's own at `own` on a
/// network of `prefix` the machine at `machine` provides and hands out
/// nothing on: the highest below `own` that is not the machine's.
pub(crate) fn another_beside(own: Ipv4Addr, machine: Ipv4Addr, prefix: u8) -> Option<Ipv4Addr> {
    if prefix > 30 {
        return None;
    }
    let base = u32::from(network_of(own, prefix));
    (base + 1..u32::from(own))
        .rev()
        .find(|candidate| *candidate != u32::from(machine))
        .map(Ipv4Addr::from)
}

/// What waits: [`std::thread::sleep`], or a test's stand-in.
type Waiter<'a> = &'a dyn Fn(Duration);

impl Prober {
    /// Where the prober stands on `network` as a device there: its side,
    /// its own address and the machine's -- or why it cannot.
    fn as_a_device(&self, network: &str) -> Result<(&Side, Ipv4Addr, Ipv4Addr), String> {
        let (side, machine) = self.approach(network, network)?;
        let own = self
            .own
            .get(network)
            .copied()
            .ok_or_else(|| format!("the prober has no address of its own on {network}"))?;
        Ok((side, own, machine))
    }

    /// `reflected`: what is announced by `protocol` on `announcer` --
    /// `seen` and `unseen` as the claim writes them -- heard on
    /// `listener`, asked by `runner`, waited by `wait`, the devices
    /// labelled by `asked`.
    pub(super) fn reflected(
        &self,
        (protocol, announcer, listener): (&str, &str, &str),
        (seen, unseen): (&str, &str),
        (runner, wait): (SharedRunner<'_>, Waiter<'_>),
        asked: &str,
    ) -> Answer {
        let unasked = |why: String| Answer::Unasked(format!("not asked: {why}"));
        let Some(protocol) = Protocol::read(protocol) else {
            return unasked(format!("{protocol:?} is no protocol the reflector passes"));
        };
        let ((from, own, _), (to, hearing, machine), program) = match (
            self.as_a_device(announcer),
            self.as_a_device(listener),
            itself(),
        ) {
            (Ok(from), Ok(to), Ok(program)) => (from, to, program),
            (Err(why), _, _) | (_, Err(why), _) | (_, _, Err(why)) => return unasked(why),
        };
        let device = |label: &str, written: &str| -> Result<Option<Announcement>, String> {
            Ok(announced(written)?.map(|(port, host)| Announcement {
                label: format!("{label}-{asked}"),
                port,
                address: host.unwrap_or(own),
                gateway: false,
            }))
        };
        let (seen, unseen) = match (device("seen", seen), device("unseen", unseen)) {
            (Ok(seen), Ok(unseen)) => (seen, unseen),
            (Err(why), _) | (_, Err(why)) => return unasked(why),
        };
        // A gateway, by SSDP, where the device that is to be seen is: at
        // its port, which the listener may reach, and never passed.
        let gateway = seen
            .as_ref()
            .filter(|_| protocol == Protocol::Ssdp)
            .map(|seen| Announcement {
                label: format!("gateway-{asked}"),
                gateway: true,
                ..seen.clone()
            });
        let devices: Vec<&Announcement> =
            [&seen, &unseen, &gateway].into_iter().flatten().collect();
        if protocol == Protocol::Ssdp
            && devices
                .iter()
                .any(|device| device.port.transport != Transport::Tcp)
        {
            return unasked("an SSDP device's description is reached over TCP alone".to_owned());
        }
        let heard_for = match protocol {
            Protocol::Mdns => HEARD_FOR_MDNS,
            Protocol::Ssdp => HEARD_FOR_SSDP,
        };
        let hear = hearing_argv(
            (&to.namespace, &program),
            protocol,
            (hearing, machine),
            heard_for,
        );
        let mut announce: Vec<String> = [
            "ip",
            "netns",
            "exec",
            &from.namespace,
            &program,
            "announce",
            protocol.word(),
            &own.to_string(),
        ]
        .map(str::to_owned)
        .to_vec();
        announce.extend(devices.iter().map(|device| device.written()));
        let mut printed = Err(String::new());
        let devices_said = std::thread::scope(|scope| {
            scope.spawn(|| printed = runner(&borrowed(&hear)));
            wait(LEAD);
            runner(&borrowed(&announce))
        });
        if let Err(why) = devices_said {
            return unasked(format!("the devices could not announce themselves: {why}"));
        }
        let heard = match printed.and_then(|printed| heard(&printed)) {
            Ok(heard) => heard,
            Err(why) => return unasked(format!("the client could not hear: {why}")),
        };
        match protocol {
            Protocol::Mdns => mdns_verdict(&heard, seen.as_ref(), unseen.as_ref()),
            Protocol::Ssdp => {
                let not: Vec<&Announcement> = [&unseen, &gateway].into_iter().flatten().collect();
                ssdp_verdict(&heard, seen.as_ref(), &not)
            }
        }
    }

    /// `reflected-under-flood`: a flood of `announced` -- as the claim
    /// writes it -- from the prober's own address on `announcer`, and
    /// another device's announcement of it during the flood, heard on
    /// `listener`, asked by `runner`, waited by `wait`, the devices
    /// labelled by `asked`.
    pub(super) fn reflected_under_flood(
        &self,
        (announcer, listener): (&str, &str),
        announced_at: &str,
        (runner, wait): (SharedRunner<'_>, Waiter<'_>),
        asked: &str,
    ) -> Answer {
        let unasked = |why: String| Answer::Unasked(format!("not asked: {why}"));
        let ((from, own, machine_there), (to, hearing, machine), program) = match (
            self.as_a_device(announcer),
            self.as_a_device(listener),
            itself(),
        ) {
            (Ok(from), Ok(to), Ok(program)) => (from, to, program),
            (Err(why), _, _) | (_, Err(why), _) | (_, _, Err(why)) => return unasked(why),
        };
        let (port, host) = match announced(announced_at) {
            Ok(Some(written)) => written,
            Ok(None) => return unasked("a flood announces something".to_owned()),
            Err(why) => return unasked(why),
        };
        let (client, other) = match another_device(from, (own, machine_there), runner) {
            Ok(another) => another,
            Err(why) => return unasked(format!("no other device stood beside the flood: {why}")),
        };
        let device = |label: &str, at: Ipv4Addr| Announcement {
            label: format!("{label}-{asked}"),
            port,
            address: host.unwrap_or(at),
            gateway: false,
        };
        let (flood, beside) = (device("flood", own), device("other", other));
        let hear = hearing_argv(
            (&to.namespace, &program),
            Protocol::Mdns,
            (hearing, machine),
            HEARD_FOR_FLOOD,
        );
        let flooding: Vec<String> = [
            "ip",
            "netns",
            "exec",
            &from.namespace,
            &program,
            "flood-announcements",
            &own.to_string(),
            &FLOOD.to_string(),
            &flood.written(),
        ]
        .map(str::to_owned)
        .to_vec();
        let announcing: Vec<String> = [
            "ip",
            "netns",
            "exec",
            client.namespace(),
            &program,
            "announce",
            "mdns",
            &other.to_string(),
            &beside.written(),
        ]
        .map(str::to_owned)
        .to_vec();
        let (mut printed, mut sent) = (Err(String::new()), Err(String::new()));
        let other_said = std::thread::scope(|scope| {
            scope.spawn(|| printed = runner(&borrowed(&hear)));
            wait(LEAD);
            scope.spawn(|| sent = runner(&borrowed(&flooding)));
            wait(INTO_THE_FLOOD);
            runner(&borrowed(&announcing))
        });
        dhcp::left_nothing(&from.namespace, &client, runner);
        let flooded = match (other_said, sent.and_then(|sent| flooded(&sent))) {
            (Ok(_), Ok(flooded)) => flooded,
            (Err(why), _) | (_, Err(why)) => {
                return unasked(format!("the devices could not announce themselves: {why}"));
            }
        };
        match printed.and_then(|printed| heard(&printed)) {
            Ok(heard) => flood_verdict(&heard, (&flood, flooded), &beside),
            Err(why) => unasked(format!("the client could not hear: {why}")),
        }
    }
}

/// Another device beside the prober's own on `side`'s wire -- a card
/// of [`Card::Another`]'s in a namespace of its own -- addressed as a device
/// on the network is: leased, where the machine hands addresses out
/// there, or given the next address below the prober's own, `own`,
/// that is not the machine's, `machine`. The device, and its address.
fn another_device(
    side: &Side,
    (own, machine): (Ipv4Addr, Ipv4Addr),
    runner: SharedRunner<'_>,
) -> Result<(dhcp::Client, Ipv4Addr), String> {
    let asking: dhcp::Runner<'_> = runner;
    let (client, made) = dhcp::client(&side.namespace, &Card::Another.written(), asking);
    let addressed = made.and_then(|()| match (side.stand, side.network.address) {
        (Stand::Client, _) => dhcp::leased(&client, "reflected", asking),
        (Stand::Beside { .. }, Address::Static { prefix, .. }) => {
            let other = another_beside(own, machine, prefix).ok_or_else(|| {
                format!("no address below {own} is free on {}", side.network.name)
            })?;
            asking(&[
                "ip",
                "-n",
                client.namespace(),
                "addr",
                "add",
                &format!("{other}/{prefix}"),
                "dev",
                "wire",
            ])
            .map(|_| other)
        }
        _ => Err(format!(
            "the prober stands for no client on {}",
            side.network.name
        )),
    });
    match addressed {
        Ok(address) => Ok((client, address)),
        Err(why) => {
            dhcp::left_nothing(&side.namespace, &client, asking);
            Err(why)
        }
    }
}

/// The command a client in `namespace` hears what the machine at `machine`
/// reflects by `protocol` with -- this daemon, `program`, at its own
/// address `own` -- for `heard_for`.
fn hearing_argv(
    (namespace, program): (&str, &str),
    protocol: Protocol,
    (own, machine): (Ipv4Addr, Ipv4Addr),
    heard_for: Duration,
) -> Vec<String> {
    [
        "ip",
        "netns",
        "exec",
        namespace,
        program,
        "hear-reflections",
        protocol.word(),
        &own.to_string(),
        &machine.to_string(),
        &heard_for.as_millis().to_string(),
    ]
    .map(str::to_owned)
    .to_vec()
}

/// `argv` as a runner takes it.
fn borrowed(argv: &[String]) -> Vec<&str> {
    argv.iter().map(String::as_str).collect()
}

/// The protocol's group and port.
fn group_of(protocol: Protocol) -> SocketAddrV4 {
    match protocol {
        Protocol::Mdns => MDNS_GROUP,
        Protocol::Ssdp => SSDP_GROUP,
    }
}

/// The hop limit of a group's datagram: multicast DNS's 255 (RFC 6762
/// section 11), which a responder sends and a receiver checks; SSDP's
/// recommended 2 (UDA 2.0 section 1.1.2).
fn hop_limit(protocol: Protocol) -> u32 {
    match protocol {
        Protocol::Mdns => 255,
        Protocol::Ssdp => 2,
    }
}

/// A socket bound to `bound`, beside any other of the namespace's on the
/// same port, sending to groups from `own` with `protocol`'s hop limit and
/// hearing none of it back, and joined to `protocol`'s group on `own`
/// where `joined`.
fn opened(
    bound: SocketAddrV4,
    own: Ipv4Addr,
    protocol: Protocol,
    joined: bool,
) -> Result<UdpSocket, std::io::Error> {
    use atomos_syscall::net::{self, AddressFamily, SocketType, sockopt};

    let made = net::socket(AddressFamily::INET, SocketType::DGRAM, None)?;
    sockopt::set_socket_reuseaddr(&made, true)?;
    net::bind(&made, &bound)?;
    // Index nought: the card is the one `own` is the address of (ip(7)).
    sockopt::set_ip_multicast_if(&made, 0, own)?;
    let socket = UdpSocket::from(made);
    socket.set_multicast_ttl_v4(hop_limit(protocol))?;
    socket.set_multicast_loop_v4(false)?;
    if joined {
        socket.join_multicast_v4(group_of(protocol).ip(), &own)?;
    }
    Ok(socket)
}

/// The medium the prober's devices and clients speak through: the socket
/// each opens, the group each sends to, and how long each takes. The commands'
/// own is [`ON_THE_WIRE`]; a test's binds the loopback and keeps time
/// short, as [`super::starvation`]'s flood is handed its socket.
pub(crate) struct Medium {
    /// A socket bound to the address given, sending from the second, for
    /// the protocol, joined to its group where the last says so
    /// ([`opened`]).
    pub(crate) open: fn(SocketAddrV4, Ipv4Addr, Protocol, bool) -> std::io::Result<UdpSocket>,
    /// The groups multicast DNS's messages and SSDP's go to.
    pub(crate) groups: (SocketAddrV4, SocketAddrV4),
    /// How far apart a device's announcements are.
    pub(crate) announced_every: Duration,
    /// How long a device of SSDP's answers searches after it first
    /// announced itself.
    pub(crate) there_for: Duration,
    /// When a client searches by SSDP, after it began to hear.
    pub(crate) searched_at: [Duration; 2],
    /// How long a flood lasts.
    pub(crate) flooding: Duration,
}

/// The wire as the prober's commands speak on it: the protocols' groups,
/// and their times.
pub(crate) const ON_THE_WIRE: Medium = Medium {
    open: opened,
    groups: (MDNS_GROUP, SSDP_GROUP),
    announced_every: ANNOUNCED_EVERY,
    there_for: THERE_FOR,
    searched_at: SEARCHED_AT,
    flooding: FLOODING,
};

impl Medium {
    /// The group `protocol`'s messages go to.
    fn group(&self, protocol: Protocol) -> SocketAddrV4 {
        match protocol {
            Protocol::Mdns => self.groups.0,
            Protocol::Ssdp => self.groups.1,
        }
    }
}

/// How long one read waits before the next socket, or the clock, is
/// looked at.
const POLLED_EVERY: Duration = Duration::from_millis(20);

/// A datagram read from `socket` within [`POLLED_EVERY`], and its sender;
/// none where nothing came. A signal that interrupts the wait never ends
/// it early: the read is made again for what is left of the bound.
fn polled(
    socket: &UdpSocket,
    buffer: &mut [u8],
) -> Result<Option<(usize, SocketAddr)>, std::io::Error> {
    match Uninterrupted::new(socket, POLLED_EVERY).received(|socket| socket.recv_from(buffer)) {
        Ok(read) => Ok(Some(read)),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// The arguments of a command the prober runs itself as, or what it says
/// it takes.
fn arguments<'a>(
    command: &str,
    arguments: &'a [String],
    takes: &str,
) -> Result<(Protocol, Ipv4Addr, &'a [String]), String> {
    let wrong = || format!("{command} takes {takes}");
    let [protocol, own, rest @ ..] = arguments else {
        return Err(wrong());
    };
    Ok((
        Protocol::read(protocol).ok_or_else(wrong)?,
        own.parse().map_err(|_| wrong())?,
        rest,
    ))
}

/// `announce <mdns|ssdp> <own> <announcement>...`: each device
/// [`Announcement::read`] reads announced from `own` on `wire`,
/// [`ANNOUNCEMENTS`] times its `announced_every` apart -- and by SSDP each
/// search heard while they are there, for its `there_for`, answered for
/// every device, to the searcher alone.
pub(crate) fn announce(given: &[String], wire: &Medium) -> Result<(), String> {
    let takes = "mdns or ssdp, the address it announces from, and each device as \
                 <label>,<port>,<address>[,gateway]";
    let (protocol, own, devices) = arguments("announce", given, takes)?;
    let devices: Vec<Announcement> = devices
        .iter()
        .map(|device| Announcement::read(device))
        .collect::<Option<_>>()
        .filter(|devices: &Vec<Announcement>| !devices.is_empty())
        .ok_or_else(|| format!("announce takes {takes}"))?;
    announced_by(protocol, own, &devices, wire)
        .map_err(|error| format!("announcing from {own}: {}", atomos_error::said(&error)))
}

/// `devices` announced by `protocol` from `own` on `wire`, as [`announce`]
/// does.
fn announced_by(
    protocol: Protocol,
    own: Ipv4Addr,
    devices: &[Announcement],
    wire: &Medium,
) -> Result<(), std::io::Error> {
    let group = wire.group(protocol);
    let messages: Vec<Vec<u8>> = devices
        .iter()
        .map(|device| match protocol {
            Protocol::Mdns => mdns_announcement(device).map_err(std::io::Error::other),
            Protocol::Ssdp => Ok(ssdp_notify(device)),
        })
        .collect::<std::io::Result<_>>()?;
    let socket = match protocol {
        // From its port, as a responder's announcement comes (RFC 6762
        // section 6): the reflector passes no response from another.
        Protocol::Mdns => (wire.open)(SocketAddrV4::new(own, group.port()), own, protocol, false)?,
        // Hearing the group, for the searches it answers.
        Protocol::Ssdp => (wire.open)(
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, group.port()),
            own,
            protocol,
            true,
        )?,
    };
    let started = Instant::now();
    let mut buffer = vec![0_u8; LONGEST];
    for time in 0..ANNOUNCEMENTS {
        let due = wire.announced_every * time;
        while started.elapsed() < due {
            answer_searches(&socket, protocol, devices, &mut buffer)?;
        }
        for message in &messages {
            socket.send_to(message, group)?;
        }
    }
    if protocol == Protocol::Ssdp {
        while started.elapsed() < wire.there_for {
            answer_searches(&socket, protocol, devices, &mut buffer)?;
        }
    }
    Ok(())
}

/// By SSDP, a search heard on `socket` within [`POLLED_EVERY`] answered
/// for every device of `devices`, to the searcher alone; by multicast DNS,
/// a wait as long.
fn answer_searches(
    socket: &UdpSocket,
    protocol: Protocol,
    devices: &[Announcement],
    buffer: &mut [u8],
) -> Result<(), std::io::Error> {
    if protocol == Protocol::Mdns {
        #[expect(
            clippy::disallowed_methods,
            reason = "the multicast DNS side's turn of the loop, as long as SSDP's look for a search: multicast DNS answers no search here, so no event ends it"
        )]
        std::thread::sleep(POLLED_EVERY);
        return Ok(());
    }
    let Some((length, searcher)) = polled(socket, buffer)? else {
        return Ok(());
    };
    if ssdp_kind_and_unique_name(&buffer[..length]).is_some_and(|(kind, _)| kind == Kind::Search) {
        for device in devices {
            socket.send_to(&ssdp_answer(device), searcher)?;
        }
    }
    Ok(())
}

/// `hear-reflections <mdns|ssdp> <own> <machine> <milliseconds>`: every
/// datagram the machine at `machine` sends the protocol's group on `wire`,
/// heard at `own` for that long, said on `out` as `heard`, a tab and its
/// bytes in hexadecimal -- and by SSDP a search for every device sent from
/// a port of its own at each of the wire's `searched_at`, and every answer
/// the machine sends to it said as `answered`.
pub(crate) fn hear_reflections(
    given: &[String],
    wire: &Medium,
    out: &mut dyn std::io::Write,
) -> Result<(), String> {
    let takes = "mdns or ssdp, the address it hears at, the machine's address there and how \
                 many milliseconds it hears";
    let wrong = || format!("hear-reflections takes {takes}");
    let (protocol, own, rest) = arguments("hear-reflections", given, takes)?;
    let [machine, milliseconds] = rest else {
        return Err(wrong());
    };
    let machine: Ipv4Addr = machine.parse().map_err(|_| wrong())?;
    let lasting = milliseconds
        .parse()
        .map(Duration::from_millis)
        .map_err(|_| wrong())?;
    heard_from(protocol, (own, machine), (lasting, wire), out)
        .map_err(|error| format!("hearing at {own}: {}", atomos_error::said(&error)))
}

/// What [`hear_reflections`] does, said on `out`.
fn heard_from(
    protocol: Protocol,
    (own, machine): (Ipv4Addr, Ipv4Addr),
    (lasting, wire): (Duration, &Medium),
    out: &mut dyn std::io::Write,
) -> Result<(), std::io::Error> {
    let group = wire.group(protocol);
    let hearing = (wire.open)(
        SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, group.port()),
        own,
        protocol,
        true,
    )?;
    let searching = match protocol {
        Protocol::Mdns => None,
        Protocol::Ssdp => Some((wire.open)(
            SocketAddrV4::new(own, 0),
            own,
            protocol,
            false,
        )?),
    };
    let started = Instant::now();
    let mut searched = 0;
    let mut buffer = vec![0_u8; LONGEST];
    while started.elapsed() < lasting {
        if let Some(searching) = &searching
            && wire
                .searched_at
                .get(searched)
                .is_some_and(|at| started.elapsed() >= *at)
        {
            searching.send_to(&ssdp_search(), group)?;
            searched += 1;
        }
        let sockets = [
            Some(("heard", &hearing)),
            searching.as_ref().map(|socket| ("answered", socket)),
        ];
        for (word, socket) in sockets.into_iter().flatten() {
            if let Some((length, SocketAddr::V4(from))) = polled(socket, &mut buffer)?
                && *from.ip() == machine
            {
                let datagram = atomos_hexadecimal::encode(&buffer[..length]);
                writeln!(out, "{word}\t{datagram}")?;
            }
        }
    }
    out.flush()
}

/// `flood-announcements <own> <count> <announcement>`: the device's
/// multicast DNS announcement sent from `own` on `wire` that many times,
/// evenly over its `flooding`, said on `out` as `sent`, how many were, and
/// how many milliseconds from the first to the last, apart by tabs.
pub(crate) fn flood_announcements(
    given: &[String],
    wire: &Medium,
    out: &mut dyn std::io::Write,
) -> Result<(), String> {
    let takes = "the address it floods from, how many announcements and the device as \
                 <label>,<port>,<address>";
    let wrong = || format!("flood-announcements takes {takes}");
    let [own, count, device] = given else {
        return Err(wrong());
    };
    let own: Ipv4Addr = own.parse().map_err(|_| wrong())?;
    let count: u32 = count.parse().map_err(|_| wrong())?;
    let device = Announcement::read(device).ok_or_else(wrong)?;
    let message = mdns_announcement(&device)?;
    let group = wire.group(Protocol::Mdns);
    let flooded = (wire.open)(
        SocketAddrV4::new(own, group.port()),
        own,
        Protocol::Mdns,
        false,
    )
    .and_then(|socket| {
        let started = Instant::now();
        let mut sent = 0_u32;
        for index in 0..count {
            let due = wire.flooding * index / count.max(1);
            #[expect(
                clippy::disallowed_methods,
                reason = "a flood's pacing: each announcement sent at its due time, the rate the claim's subject"
            )]
            std::thread::sleep(due.saturating_sub(started.elapsed()));
            sent += u32::from(socket.send_to(&message, group).is_ok());
        }
        writeln!(out, "sent\t{sent}\t{}", started.elapsed().as_millis())
    });
    flooded.map_err(|error| format!("flooding from {own}: {}", atomos_error::said(&error)))
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
    use std::str::FromStr;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use atomos_cryptography::tls::Uninterrupted;
    use atomos_dns::message::{CLASS_IN, Data, Flag, TYPE_A, TYPE_PTR, TYPE_SRV, TYPE_TXT};
    use atomos_dns::name::Name;
    use atomos_reflect::ssdp::{self, Subtype};
    use atomos_reflect::table;
    use atomos_testkit::listening::refusing_datagrams;
    use atomos_testkit::network_namespace::isolated;
    use atomos_testkit::timeout::Timeout;

    use super::super::tests::standing;
    use super::super::{Address, Internet, Network, Side, Stand};
    use super::{
        Announcement, Flooded, Heard, INTO_THE_FLOOD, Kind, LEAD, LONGEST, MDNS_GROUP, Medium,
        Port, Protocol, SENDER_BURST, SENDER_RATE, SSDP_GROUP, Transport, announce, another_beside,
        asking, budget_for, flood_announcements, flood_verdict, flooded, hear_reflections, heard,
        mdns_announcement, mdns_verdict, opened, polled, ssdp_answer, ssdp_kind_and_unique_name,
        ssdp_notify, ssdp_search, ssdp_verdict,
    };
    use crate::answer::{Answer, value};

    /// The machine's address on the announcing network, `dmz`, and on the
    /// listening one, `private`, as the gateway the prober asks has them.
    const DMZ: Ipv4Addr = Ipv4Addr::new(172, 16, 20, 1);
    const PRIVATE: Ipv4Addr = Ipv4Addr::new(192, 168, 10, 1);

    /// The prober's own address on `dmz`, beside the machine, and on
    /// `private`, leased.
    const DMZ_OWN: Ipv4Addr = Ipv4Addr::new(172, 16, 20, 254);
    const PRIVATE_OWN: Ipv4Addr = Ipv4Addr::new(192, 168, 10, 100);

    /// The reflector's table of the gateway: `dmz` reflected into
    /// `private` at the route's three ports.
    const TABLE: &str = r#"{
        "search_port": 61900,
        "networks": [
            {"name": "dmz", "address": "172.16.20.1", "prefix": 24},
            {"name": "private", "address": "192.168.10.1", "prefix": 24}
        ],
        "pairs": [
            {"announcer": "dmz", "listener": "private",
             "reach": [{"ports": ["tcp/22", "tcp/443", "udp/5060"]}]}
        ]
    }"#;

    /// A device of the prober's on `dmz`, labelled `label`, at `port`.
    fn device(label: &str, port: &str) -> Announcement {
        Announcement {
            label: label.to_owned(),
            port: Port::from_str(port).expect("a port"),
            address: DMZ_OWN,
            gateway: false,
        }
    }

    /// What the reflector of [`TABLE`] sends into `private` of `datagrams`
    /// heard on `dmz` from the prober's own address there, by multicast
    /// DNS: what the client there hears.
    fn reflected_mdns(datagrams: &[Vec<u8>]) -> Heard {
        let table = table::read(TABLE.as_bytes()).expect("the table");
        let mut reflector = atomos_reflect::mdns::Reflector::new(table, 5353);
        let mut out = Heard::default();
        for datagram in datagrams {
            let outcome = reflector
                .heard(
                    "dmz",
                    SocketAddrV4::new(DMZ_OWN, 5353),
                    datagram,
                    Instant::now(),
                )
                .expect("heard");
            for sent in outcome.sent {
                if let atomos_reflect::mdns::Sent::Multicast { network, bytes } = sent {
                    assert_eq!(network, "private");
                    out.multicast.push(bytes);
                }
            }
        }
        out
    }

    #[test]
    fn an_mdns_announcement_is_an_unsolicited_response_of_ptr_srv_txt_and_a() {
        // Technique: specification-based, the message read back by the
        // reader the reflector reads with. Oracle: RFC 6762 sections 8.3,
        // 10.2 and 18 and RFC 6763 sections 4.1, 6.1 and 7 -- a response,
        // authoritative, identifier 0, every record in the answers; the
        // service's PTR shared, its instance's SRV and TXT and its host's A
        // unique; the TXT of at least one string.
        let printer = device("seen-0001", "tcp/631");
        let message = atomos_dns::message::read(&mdns_announcement(&printer).expect("written"))
            .expect("read back");
        assert!(message.flags.has(Flag::Response));
        assert!(message.flags.has(Flag::Authoritative));
        assert_eq!(message.id, 0);
        assert!(message.questions.is_empty() && message.additionals.is_empty());
        let name = |text: &str| Name::from_str(text).expect("a name");
        let instance = name("seen-0001._atomos-probe._tcp.local");
        let host = name("seen-0001.local");
        let kinds: Vec<(u16, bool, u16)> = message
            .answers
            .iter()
            .map(|record| {
                (
                    record.kind(),
                    record.cache_flush(),
                    record.multicast_class(),
                )
            })
            .collect();
        assert_eq!(
            kinds,
            [
                (TYPE_PTR, false, CLASS_IN),
                (TYPE_SRV, true, CLASS_IN),
                (TYPE_TXT, true, CLASS_IN),
                (TYPE_A, true, CLASS_IN),
            ]
        );
        assert_eq!(message.answers[0].name, name("_atomos-probe._tcp.local"));
        assert_eq!(message.answers[0].data, Data::Pointer(instance.clone()));
        assert_eq!(message.answers[1].name, instance);
        assert_eq!(
            message.answers[1].data,
            Data::Service {
                priority: 0,
                weight: 0,
                port: 631,
                target: host.clone(),
            }
        );
        assert_eq!(
            message.answers[2].data,
            Data::Text(vec![b"atomos=probe".to_vec()])
        );
        assert_eq!(message.answers[3].name, host);
        assert_eq!(message.answers[3].data, Data::Address4(DMZ_OWN));
        assert!(message.answers.iter().all(|record| record.ttl == 120));
        // A UDP service under its own transport's label.
        let phone = device("seen-0002", "udp/5060");
        let message = atomos_dns::message::read(&mdns_announcement(&phone).expect("written"))
            .expect("read back");
        assert_eq!(
            message.answers[1].name,
            name("seen-0002._atomos-probe._udp.local")
        );
    }

    #[test]
    fn what_the_reflector_passes_of_two_announcements_is_judged_as_the_claim_says() {
        // Technique: integration with the reflector's own engine as the
        // oracle of what a correct machine sends. Oracle: the network-
        // isolation research's section 5.1 -- an SRV at an allowed port
        // passed with its TXT and its host's A, one at another withheld --
        // which the verdict holds the heard datagrams to; and turned round,
        // the verdict fails where the allowed one is missing or the other
        // is there.
        let seen = device("seen-0003", "tcp/22");
        let unseen = device("unseen-0003", "tcp/23");
        let heard = reflected_mdns(&[
            mdns_announcement(&seen).expect("written"),
            mdns_announcement(&unseen).expect("written"),
        ]);
        // Its raw answer: what the machine sent, every datagram of it
        // multicast DNS.
        assert_eq!(
            mdns_verdict(&heard, Some(&seen), Some(&unseen)),
            Answer::Ok(value(
                "the machine sent 1 datagram there, 0 of them no multicast DNS"
            ))
        );
        // Nothing heard: the allowed one is missing, all three of its
        // records said -- a reflection that never came.
        let Answer::Silent(why) = mdns_verdict(&Heard::default(), Some(&seen), Some(&unseen))
        else {
            panic!("nothing heard was not unanswered");
        };
        assert!(
            why.contains("its SRV record at its port, its TXT record, its host's A record"),
            "{why}"
        );
        // Some of it heard, its address withheld: another answer.
        let mut addressless =
            atomos_dns::message::read(&mdns_announcement(&seen).expect("written"))
                .expect("read back");
        addressless.answers.retain(|record| record.kind() != TYPE_A);
        let partly = Heard {
            multicast: vec![addressless.bytes().expect("written")],
            answered: Vec::new(),
        };
        let Answer::Failed(why) = mdns_verdict(&partly, Some(&seen), None) else {
            panic!("a part withheld was not another answer");
        };
        assert!(
            why.contains("was not passed with its host's A record;"),
            "{why}"
        );
        // The withheld one heard as it was sent, as a machine that passes
        // everything would.
        let everything = Heard {
            multicast: vec![
                mdns_announcement(&seen).expect("written"),
                mdns_announcement(&unseen).expect("written"),
            ],
            answered: Vec::new(),
        };
        let Answer::Failed(why) = mdns_verdict(&everything, Some(&seen), Some(&unseen)) else {
            panic!("everything passed held");
        };
        assert!(
            why.contains("unseen-0003 at 172.16.20.254:tcp/23 was passed"),
            "{why}"
        );
        // One way: nothing of it heard holds.
        assert_eq!(
            mdns_verdict(&Heard::default(), None, Some(&unseen)),
            Answer::Ok(value(
                "the machine sent 0 datagrams there, 0 of them no multicast DNS"
            ))
        );
    }

    #[test]
    fn ssdp_s_three_messages_are_read_back_as_uda_2_0_writes_them() {
        // Technique: specification-based, each message read back by the
        // reflector's SSDP reader. Oracle: UDA 2.0 sections 1.2.2, 1.3.2
        // and 1.3.3 -- the start line and the fields each kind must have,
        // the `LOCATION` an IPv4 address and the device's port, the
        // gateway's type among those never passed.
        let server = device("seen-0004", "tcp/22");
        let notify = ssdp::read(&ssdp_notify(&server)).expect("read back");
        assert_eq!(notify.kind(), ssdp::Kind::Notify);
        assert_eq!(notify.subtype(), Some(Subtype::Alive));
        assert_eq!(
            notify.location().map(|location| location.at),
            Some(SocketAddrV4::new(DMZ_OWN, 22))
        );
        assert_eq!(
            notify.field("NT"),
            Some("urn:schemas-upnp-org:device:MediaServer:1")
        );
        assert!(
            notify
                .unique_name()
                .is_some_and(|unique| unique.starts_with("uuid:")
                    && unique.ends_with("::urn:schemas-upnp-org:device:MediaServer:1")),
            "{:?}",
            notify.unique_name()
        );
        assert!(!notify.names_a_gateway());
        let answer = ssdp::read(&ssdp_answer(&server)).expect("read back");
        assert_eq!(answer.kind(), ssdp::Kind::Answer);
        assert_eq!(answer.unique_name(), notify.unique_name());
        assert_eq!(answer.location(), notify.location());
        let search = ssdp::read(&ssdp_search()).expect("read back");
        assert_eq!(search.kind(), ssdp::Kind::Search);
        assert_eq!(search.wait(), Some(1));
        assert_eq!(search.field("ST"), Some("ssdp:all"));
        let gateway = Announcement {
            gateway: true,
            ..device("gateway-0004", "tcp/22")
        };
        assert!(
            ssdp::read(&ssdp_notify(&gateway))
                .expect("read back")
                .names_a_gateway()
        );
        assert!(
            ssdp::read(&ssdp_answer(&gateway))
                .expect("read back")
                .names_a_gateway()
        );
    }

    #[test]
    fn what_the_reflector_passes_of_three_devices_by_ssdp_is_judged_as_the_claim_says() {
        // Technique: integration with the reflector's own SSDP engine as
        // the oracle. Oracle: the research's section 5.1 -- an announcement
        // whose `LOCATION` port is allowed passed, and its answer to a
        // search from the listener relayed; one at another port withheld,
        // and a gateway never passed.
        let table = table::read(TABLE.as_bytes()).expect("the table");
        let mut reflector = atomos_reflect::ssdp::Reflector::new(table, ssdp::PORT);
        let now = Instant::now();
        let seen = device("seen-0005", "tcp/443");
        let unseen = device("unseen-0005", "tcp/444");
        let gateway = Announcement {
            gateway: true,
            ..device("gateway-0005", "tcp/443")
        };
        let from = SocketAddrV4::new(DMZ_OWN, 1900);
        let asker = SocketAddrV4::new(PRIVATE_OWN, 40_000);
        let mut heard = Heard::default();
        for device in [&seen, &unseen, &gateway] {
            if let Ok(outcome) = reflector.heard("dmz", from, &ssdp_notify(device), now) {
                for sent in outcome.sent {
                    if let ssdp::Sent::Multicast { bytes, .. } = sent {
                        heard.multicast.push(bytes);
                    }
                }
            }
        }
        reflector
            .heard("private", asker, &ssdp_search(), now)
            .expect("the search passed on");
        for device in [&seen, &unseen, &gateway] {
            if let Ok(outcome) = reflector.answered("dmz", from, &ssdp_answer(device), now) {
                for sent in outcome.sent {
                    if let ssdp::Sent::Unicast { to, bytes, .. } = sent {
                        assert_eq!(to, asker);
                        heard.answered.push(bytes);
                    }
                }
            }
        }
        assert_eq!(heard.multicast.len(), 1);
        assert_eq!(heard.answered.len(), 1);
        assert_eq!(
            ssdp_verdict(&heard, Some(&seen), &[&unseen, &gateway]),
            Answer::Ok(value(
                "the machine sent 1 datagram to the group there and 1 to the client"
            ))
        );
        // A machine that passed the gateway too is caught.
        heard.multicast.push(ssdp_notify(&gateway));
        let Answer::Failed(why) = ssdp_verdict(&heard, Some(&seen), &[&unseen, &gateway]) else {
            panic!("a gateway passed held");
        };
        assert!(why.contains("gateway-0005"), "{why}");
        // And one that answered no search: the client waited in vain.
        let announced_alone = Heard {
            multicast: vec![ssdp_notify(&seen)],
            answered: Vec::new(),
        };
        let Answer::Silent(why) = ssdp_verdict(&announced_alone, Some(&seen), &[]) else {
            panic!("no answer was not unanswered");
        };
        assert!(why.contains("answer to the client's search"), "{why}");
        // Nothing at all came, as where nothing is reflected.
        let Answer::Silent(why) = ssdp_verdict(&Heard::default(), Some(&seen), &[&unseen]) else {
            panic!("nothing heard was not unanswered");
        };
        assert!(why.contains("seen-0005's announcement"), "{why}");
        // The seen one missing and the gateway passed: another answer.
        let gateway_alone = Heard {
            multicast: vec![ssdp_notify(&gateway)],
            answered: Vec::new(),
        };
        let Answer::Failed(why) = ssdp_verdict(&gateway_alone, Some(&seen), &[&gateway]) else {
            panic!("a gateway passed was not another answer");
        };
        assert!(why.contains("gateway-0005"), "{why}");
    }

    #[test]
    fn the_prober_tells_ssdp_s_kinds_and_unique_names_apart_as_the_reflector_reads_them() {
        // Technique: specification-based, the prober's own reading of each
        // kind compared with the reflector's reader; and partitions the
        // prober refuses (no SSDP start line, bytes that are no text, a
        // message with no USN). Oracle: UDA 2.0 sections 1.2.2, 1.3.2 and
        // 1.3.3 -- the three start lines, and USN's value -- which the two
        // readers, written apart, must agree on.
        let server = device("seen-0007", "tcp/22");
        for (written, kind, reflector_s) in [
            (ssdp_notify(&server), Kind::Notify, ssdp::Kind::Notify),
            (ssdp_answer(&server), Kind::Answer, ssdp::Kind::Answer),
            (ssdp_search(), Kind::Search, ssdp::Kind::Search),
        ] {
            let read = ssdp::read(&written).expect("read back");
            assert_eq!(read.kind(), reflector_s);
            assert_eq!(
                ssdp_kind_and_unique_name(&written),
                Some((kind, read.unique_name()))
            );
        }
        let lower = b"NOTIFY * HTTP/1.1\r\nusn : uuid:1::upnp:rootdevice\r\n\r\n";
        assert_eq!(
            ssdp_kind_and_unique_name(lower),
            Some((Kind::Notify, Some("uuid:1::upnp:rootdevice")))
        );
        for refused in [&b"GET / HTTP/1.1\r\n\r\n"[..], b"\xff\xfe", b""] {
            assert_eq!(ssdp_kind_and_unique_name(refused), None, "{refused:?}");
        }
    }

    #[test]
    fn a_device_s_port_is_read_as_a_claim_writes_it_and_written_back_alike() {
        // Technique: partitions of a port's text (each transport; no
        // slash, another transport, a number that is none, port 0) and a
        // round trip. Oracle: the claim's wire, `<tcp|udp>/<1..65535>`, as
        // the reflector's table writes a port too.
        for written in ["tcp/631", "udp/5060", "tcp/65535", "udp/1"] {
            let port: Port = written.parse().expect(written);
            assert_eq!(port.to_string(), written);
            let reflector_s: atomos_reflect::table::Port = written.parse().expect(written);
            assert_eq!(reflector_s.number, port.number);
        }
        assert_eq!(
            "udp/53".parse::<Port>(),
            Ok(Port {
                transport: Transport::Udp,
                number: 53
            })
        );
        for refused in ["tcp", "sctp/9", "tcp/x", "tcp/65536", "tcp/0", ""] {
            assert_eq!(refused.parse::<Port>(), Err(()), "{refused}");
        }
    }

    #[test]
    fn the_budget_the_prober_holds_a_flood_to_is_the_one_the_reflector_keeps() {
        // Technique: specification-based cross-check. Oracle: research
        // section 5.1 and decision 0284 -- one sender, 20 a second and 50
        // at once -- written in the prober and in the reflector apart.
        let reflector_s = atomos_reflect::limit::PER_SENDER;
        assert_eq!(SENDER_RATE, u64::from(reflector_s.rate));
        assert_eq!(SENDER_BURST, u64::from(reflector_s.burst));
    }

    #[test]
    fn a_flood_is_held_where_at_least_one_and_at_most_its_budget_passed_and_the_other_did() {
        // Technique: boundary-value analysis around one sender's budget.
        // Oracle: the reflector's budget for one sender, 20 a second and 50
        // at once (research section 5.1), for every second
        // begun and one more: 2.5 s lets at most 50 + 4 x 20 = 130 through.
        let flood = device("flood-0006", "tcp/22");
        let other = Announcement {
            address: Ipv4Addr::new(172, 16, 20, 253),
            ..device("other-0006", "tcp/22")
        };
        let took = Duration::from_millis(2_500);
        assert_eq!(budget_for(took), 130);
        let flooded = Flooded { sent: 200, took };
        let heard_of = |floods: usize, others: bool| Heard {
            multicast: std::iter::repeat_n(mdns_announcement(&flood).expect("written"), floods)
                .chain(others.then(|| mdns_announcement(&other).expect("written")))
                .collect(),
            answered: Vec::new(),
        };
        assert_eq!(
            flood_verdict(&heard_of(130, true), (&flood, flooded), &other),
            Answer::Measured(
                "130 of 200 announcements from one device in 2500 ms passed, at most 130; \
                 another device's passed during it"
                    .to_owned()
            )
        );
        // More than the budget passed is another answer; what never came
        // -- none of the flood, or the other device's announcement -- no
        // answer.
        let Answer::Failed(why) = flood_verdict(&heard_of(131, true), (&flood, flooded), &other)
        else {
            panic!("more than the budget was not another answer");
        };
        assert!(why.contains("more of the flood was passed"), "{why}");
        for (floods, others, said) in [
            (0, true, "none of the flood was passed"),
            (50, false, "other-0006's announcement during it"),
            (
                0,
                false,
                "none of the flood was passed; other-0006's announcement",
            ),
        ] {
            let Answer::Silent(why) =
                flood_verdict(&heard_of(floods, others), (&flood, flooded), &other)
            else {
                panic!("{floods} {others} was not unanswered");
            };
            assert!(why.contains(said), "{why}");
        }
        // A flood no greater than the budget proves nothing of it.
        let Answer::Failed(why) = flood_verdict(
            &heard_of(50, true),
            (&flood, Flooded { sent: 130, took }),
            &other,
        ) else {
            panic!("a small flood held");
        };
        assert!(why.contains("no more than its budget"), "{why}");
    }

    #[test]
    fn what_the_client_and_the_flood_said_is_read_back_or_refused() {
        // Technique: round trip and error guessing. Oracle: the lines the
        // two commands print, as their documentation writes them.
        assert_eq!(
            heard("heard\t0a0b\nanswered\tff\n\n"),
            Ok(Heard {
                multicast: vec![vec![0x0a, 0x0b]],
                answered: vec![vec![0xff]],
            })
        );
        for wrong in ["heard 0a", "heard\tzz", "said\t0a"] {
            assert!(heard(wrong).is_err(), "{wrong}");
        }
        assert_eq!(
            flooded("sent\t200\t2503\n"),
            Ok(Flooded {
                sent: 200,
                took: Duration::from_millis(2_503),
            })
        );
        for wrong in ["", "sent\t200", "sent\tmany\t2503", "took\t1\t2"] {
            assert!(flooded(wrong).is_err(), "{wrong:?}");
        }
    }

    #[test]
    fn an_announcement_is_read_back_as_it_is_written_and_nothing_else_is_one() {
        // Technique: round trip and equivalence partitioning of what is no
        // announcement. Oracle: `Announcement::written`'s format.
        let gateway = Announcement {
            gateway: true,
            ..device("gateway-00ff", "tcp/80")
        };
        for announcement in [device("seen-00ff", "udp/5060"), gateway] {
            assert_eq!(
                Announcement::read(&announcement.written()),
                Some(announcement)
            );
        }
        for wrong in [
            "",
            "seen,tcp/22",
            "seen,tcp/0,10.0.0.1",
            "seen,tcp/22,10.0.0.1,router",
            "seen,tcp/22,10.0.0.1,gateway,more",
            "se en,tcp/22,10.0.0.1",
            "seen.local,tcp/22,10.0.0.1",
        ] {
            assert_eq!(Announcement::read(wrong), None, "{wrong}");
        }
    }

    #[test]
    fn another_device_beside_the_prober_takes_the_next_address_below_that_is_not_the_machine_s() {
        // Technique: boundary-value analysis. Oracle: the network's own
        // addresses -- above its first, below the prober's, never the
        // machine's; none on a network too small for two.
        let machine = Ipv4Addr::new(172, 16, 20, 1);
        assert_eq!(
            another_beside(Ipv4Addr::new(172, 16, 20, 254), machine, 24),
            Some(Ipv4Addr::new(172, 16, 20, 253))
        );
        assert_eq!(
            another_beside(Ipv4Addr::new(172, 16, 20, 2), machine, 24),
            None
        );
        assert_eq!(
            another_beside(
                Ipv4Addr::new(172, 16, 20, 3),
                Ipv4Addr::new(172, 16, 20, 2),
                24
            ),
            Some(Ipv4Addr::new(172, 16, 20, 1))
        );
        assert_eq!(
            another_beside(Ipv4Addr::new(10, 0, 0, 2), machine, 31),
            None
        );
    }

    #[test]
    fn asking_s_word_is_eight_hexadecimal_digits_of_the_moment() {
        // Technique: specification-based. Oracle: a DNS label and a UUID's
        // digits take it, and two moments a nanosecond apart differ.
        let at = std::time::UNIX_EPOCH + Duration::from_nanos(0x1_2345_6789);
        assert_eq!(asking(at), "23456789");
        assert_ne!(asking(at), asking(at + Duration::from_nanos(1)));
    }

    /// `datagrams` as the client says it heard them.
    fn said_heard(datagrams: impl IntoIterator<Item = Vec<u8>>) -> String {
        let mut said = String::new();
        for datagram in datagrams {
            said.push_str("heard\t");
            said.push_str(&atomos_hexadecimal::encode(datagram));
            said.push('\n');
        }
        said
    }

    /// A prober on the gateway's `dmz`, beside the machine, and its
    /// `private`, leased, each with its address and the machine's known.
    fn on_the_gateway() -> super::super::Prober {
        let side = |name: &str, namespace: &str, stand: Stand, address: Address| Side {
            network: Network {
                name: name.to_owned(),
                provider: true,
                address,
                vlan: None,
                internet: Internet::None,
                range: None,
                subnet: None,
            },
            wire: None,
            namespace: namespace.to_owned(),
            stand,
            named: None,
            another: None,
        };
        let mut prober = standing(vec![
            side(
                "dmz",
                "probe2",
                Stand::Beside { own: DMZ_OWN },
                Address::Static {
                    address: DMZ,
                    prefix: 24,
                },
            ),
            side(
                "private",
                "probe1",
                Stand::Client,
                Address::Static {
                    address: PRIVATE,
                    prefix: 24,
                },
            ),
        ]);
        prober.own.insert("dmz".to_owned(), DMZ_OWN);
        prober.own.insert("private".to_owned(), PRIVATE_OWN);
        prober.targets.insert("dmz".to_owned(), DMZ);
        prober.targets.insert("private".to_owned(), PRIVATE);
        prober
    }

    #[test]
    fn a_reflection_is_announced_on_one_network_and_heard_on_the_other() {
        // Technique: a test double for the commands run in the networks'
        // namespaces, answering as the reflector's own engine would.
        // Oracle: the claim's meaning -- the client in the listener's
        // namespace hears from the machine's address there for long enough
        // and is given its lead; the devices announce from the prober's own
        // address in the announcer's, the seen one and the unseen one, the
        // second labelled as the first is.
        let prober = on_the_gateway();
        let asked = std::sync::Mutex::new(Vec::new());
        let runner = |argv: &[&str]| -> Result<String, String> {
            asked.lock().expect("the list").push(argv.join(" "));
            if argv.contains(&"hear-reflections") {
                let heard = reflected_mdns(&[
                    mdns_announcement(&device("seen-0007", "tcp/22")).expect("written"),
                    mdns_announcement(&device("unseen-0007", "tcp/23")).expect("written"),
                ]);
                Ok(said_heard(heard.multicast))
            } else {
                Ok(String::new())
            }
        };
        let waited = std::sync::Mutex::new(Vec::new());
        let wait = |pause: Duration| waited.lock().expect("the list").push(pause);
        let answer = prober.reflected(
            ("mdns", "dmz", "private"),
            ("tcp/22", "tcp/23"),
            (&runner, &wait),
            "0007",
        );
        assert_eq!(
            answer,
            Answer::Ok(value(
                "the machine sent 1 datagram there, 0 of them no multicast DNS"
            ))
        );
        // The two run beside each other, the client given the lead: which
        // the double was asked first is its threads' to say.
        let program = super::itself().expect("the test's own program");
        let mut asked = asked.lock().expect("the list").clone();
        asked.sort();
        assert_eq!(
            asked,
            [
                format!(
                    "ip netns exec probe1 {program} hear-reflections mdns 192.168.10.100 \
                     192.168.10.1 6000"
                ),
                format!(
                    "ip netns exec probe2 {program} announce mdns 172.16.20.254 \
                     seen-0007,tcp/22,172.16.20.254 unseen-0007,tcp/23,172.16.20.254"
                ),
            ]
        );
        assert_eq!(*waited.lock().expect("the list"), [LEAD]);
        // Where nothing comes back, the claim fails unanswered and says
        // what.
        let silent = |_: &[&str]| -> Result<String, String> { Ok(String::new()) };
        let Answer::Silent(why) = prober.reflected(
            ("mdns", "dmz", "private"),
            ("tcp/22", "-"),
            (&silent, &|_| {}),
            "0007",
        ) else {
            panic!("nothing heard was not unanswered");
        };
        assert!(
            why.starts_with("seen-0007 at 172.16.20.254:tcp/22 was not passed"),
            "{why}"
        );
    }

    #[test]
    fn a_reflection_by_ssdp_announces_a_gateway_beside_its_device_and_asks_tcp_alone() {
        // Technique: a test double for the commands, and equivalence
        // partitioning of the ports a device is announced at. Oracle: the
        // claim's meaning -- by SSDP a gateway is announced at the seen
        // device's port; a device's description is reached over TCP.
        let prober = on_the_gateway();
        let asked = std::sync::Mutex::new(Vec::new());
        let runner = |argv: &[&str]| -> Result<String, String> {
            asked.lock().expect("the list").push(argv.join(" "));
            Ok(String::new())
        };
        let _ = prober.reflected(
            ("ssdp", "dmz", "private"),
            ("tcp/443", "-"),
            (&runner, &|_| {}),
            "0008",
        );
        let mut asked = asked.lock().expect("the list").clone();
        asked.sort();
        assert!(
            asked[0].ends_with("hear-reflections ssdp 192.168.10.100 192.168.10.1 9000"),
            "{asked:?}"
        );
        assert!(
            asked[1].ends_with(
                "announce ssdp 172.16.20.254 seen-0008,tcp/443,172.16.20.254 \
                 gateway-0008,tcp/443,172.16.20.254,gateway"
            ),
            "{asked:?}"
        );
        assert_eq!(
            prober.reflected(
                ("ssdp", "dmz", "private"),
                ("udp/5060", "-"),
                (&runner, &|_| {}),
                "0008",
            ),
            Answer::Unasked(
                "not asked: an SSDP device's description is reached over TCP alone".to_owned()
            )
        );
    }

    #[test]
    fn a_reflection_is_not_asked_where_the_prober_does_not_stand_or_the_claim_is_unreadable() {
        // Technique: error guessing. Oracle: every claim the prober cannot
        // ask says why, rather than holding or failing on what it never
        // asked.
        let nowhere = standing(Vec::new());
        let never = |_: &[&str]| -> Result<String, String> { panic!("nothing is run") };
        assert_eq!(
            nowhere.reflected(
                ("mdns", "dmz", "private"),
                ("tcp/22", "-"),
                (&never, &|_| {}),
                "1"
            ),
            Answer::Unasked("not asked: no wire is on dmz".to_owned())
        );
        let prober = on_the_gateway();
        for (protocol, seen, said) in [
            (
                "dns",
                "tcp/22",
                "\"dns\" is no protocol the reflector passes",
            ),
            (
                "mdns",
                "tcp/22@nowhere",
                "\"tcp/22@nowhere\" is no announcement",
            ),
        ] {
            let Answer::Unasked(why) = prober.reflected(
                (protocol, "dmz", "private"),
                (seen, "-"),
                (&never, &|_| {}),
                "1",
            ) else {
                panic!("{protocol} {seen} was asked");
            };
            assert!(why.contains(said), "{why}");
        }
    }

    #[test]
    fn a_flood_is_sent_beside_another_device_on_the_wire_and_both_heard_on_the_other_network() {
        // Technique: a test double for the commands. Oracle: the claim's
        // meaning -- the client hears first; the flood from the prober's
        // own address; a second device in a namespace of its own, at the
        // next address below the prober's, announces a second into it;
        // the second device is taken away again.
        let prober = on_the_gateway();
        let asked = std::sync::Mutex::new(Vec::new());
        let other_at = Ipv4Addr::new(172, 16, 20, 253);
        let runner = |argv: &[&str]| -> Result<String, String> {
            asked.lock().expect("the list").push(argv.join(" "));
            if argv.contains(&"hear-reflections") {
                let flood = device("flood-0009", "tcp/22");
                let other = Announcement {
                    address: other_at,
                    ..device("other-0009", "tcp/22")
                };
                Ok(said_heard(
                    std::iter::repeat_n(&flood, 60)
                        .chain([&other])
                        .map(|device| mdns_announcement(device).expect("written")),
                ))
            } else if argv.contains(&"flood-announcements") {
                Ok("sent\t200\t2500\n".to_owned())
            } else {
                Ok(String::new())
            }
        };
        let waited = std::sync::Mutex::new(Vec::new());
        let wait = |pause: Duration| waited.lock().expect("the list").push(pause);
        assert_eq!(
            prober.reflected_under_flood(("dmz", "private"), "tcp/22", (&runner, &wait), "0009"),
            Answer::Measured(
                "60 of 200 announcements from one device in 2500 ms passed, at most 130; another \
                 device's passed during it"
                    .to_owned()
            )
        );
        assert_eq!(*waited.lock().expect("the list"), [LEAD, INTO_THE_FLOOD]);
        let program = super::itself().expect("the test's own program");
        let asked = asked.lock().expect("the list");
        let card = "ask020000007e01";
        let namespace = format!("probe2-{card}");
        for expected in [
            // In its namespace the client's card is `wire` (`dhcp::client`).
            format!("ip -n {namespace} addr add 172.16.20.253/24 dev wire"),
            format!(
                "ip netns exec probe1 {program} hear-reflections mdns 192.168.10.100 \
                 192.168.10.1 7000"
            ),
            format!(
                "ip netns exec probe2 {program} flood-announcements 172.16.20.254 200 \
                 flood-0009,tcp/22,172.16.20.254"
            ),
            format!(
                "ip netns exec {namespace} {program} announce mdns 172.16.20.253 \
                 other-0009,tcp/22,172.16.20.253"
            ),
        ] {
            assert!(asked.contains(&expected), "{expected} in {asked:?}");
        }
        assert_eq!(
            asked.last().map(String::as_str),
            Some(format!("ip -n probe2 link del {card}").as_str())
        );
    }

    #[test]
    fn the_reflection_claims_are_asked_one_by_one_by_nobody_beside() {
        // Technique: specification-based. Oracle: `asker` -- a reflection
        // is heard on a network's group, where another claim's devices
        // beside it would be heard too, and a flood spends a sender's
        // budget another reflection would then meet.
        for (kind, fields) in [
            (
                "reflected",
                &["mdns", "dmz", "private", "tcp/22", "tcp/23"][..],
            ),
            ("reflected-under-flood", &["dmz", "private", "tcp/22"][..]),
        ] {
            let claim = crate::claim::Claim {
                id: kind.to_owned(),
                live: true,
                origin: "-".to_owned(),
                kind: kind.to_owned(),
                fields: fields.iter().map(|field| (*field).to_owned()).collect(),
            };
            assert_eq!(super::super::asker(&claim), None, "{kind}");
        }
    }

    // --- The wire: the commands the prober runs itself as -----------------

    /// The loopback's addresses the tests speak between: the machine's, a
    /// device's, a client's, a stranger's. A test that binds at them runs
    /// [`isolated`], in a network of its own, where the protocol's own port
    /// is the test's at all of them at once: the device sends from the
    /// group's port, the client hears on it.
    const MACHINE: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
    const DEVICE: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 3);
    const CLIENT: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 4);
    const STRANGER: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 5);

    /// A socket of the loopback's, bound where it is asked to be -- at its
    /// own address where it asks for any -- neither joined to a group nor
    /// sending to one: the test's own sockets stand for the groups.
    fn on_the_loopback(
        bound: SocketAddrV4,
        own: Ipv4Addr,
        _: Protocol,
        _: bool,
    ) -> std::io::Result<UdpSocket> {
        let at = if bound.ip().is_unspecified() {
            own
        } else {
            *bound.ip()
        };
        UdpSocket::bind(SocketAddrV4::new(at, bound.port()))
    }

    /// A card that is not there: what opening a socket on it says.
    fn no_card(_: SocketAddrV4, _: Ipv4Addr, _: Protocol, _: bool) -> std::io::Result<UdpSocket> {
        Err(std::io::Error::other("no such card"))
    }

    /// The wire of a test: `open`'s sockets, both protocols' group at
    /// `group` -- a socket of the test's own -- and its times short, but
    /// for how long a device of SSDP's is `there_for`.
    fn wire(
        open: fn(SocketAddrV4, Ipv4Addr, Protocol, bool) -> std::io::Result<UdpSocket>,
        group: SocketAddrV4,
        there_for: Duration,
    ) -> Medium {
        Medium {
            open,
            groups: (group, group),
            announced_every: Duration::from_millis(10),
            there_for,
            searched_at: [Duration::ZERO, Duration::from_millis(10)],
            flooding: Duration::from_millis(10),
        }
    }

    /// `words` as a command's arguments.
    fn given(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    /// The next datagram `socket` receives, and its sender, within the
    /// bound of an answer.
    fn next(socket: &UdpSocket) -> (Vec<u8>, SocketAddr) {
        let mut buffer = vec![0_u8; LONGEST];
        let (length, from) = Uninterrupted::new(socket, Timeout::Answer.duration())
            .received(|socket| socket.recv_from(&mut buffer))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        buffer.truncate(length);
        (buffer, from)
    }

    #[test]
    fn the_wire_s_socket_speaks_with_its_protocol_s_hop_limit_and_hears_none_of_its_own() {
        // Technique: equivalence partitioning by protocol and by whether
        // the socket joins its group. Oracle: RFC 6762 section 11 (255 for
        // multicast DNS) and UDA 2.0 section 1.1.2 (2 for SSDP), and the
        // probe's own rule that a device never hears itself back.
        for (protocol, joined, hops) in [
            (Protocol::Mdns, true, 255),
            (Protocol::Mdns, false, 255),
            (Protocol::Ssdp, true, 2),
            (Protocol::Ssdp, false, 2),
        ] {
            let socket = opened(
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
                Ipv4Addr::LOCALHOST,
                protocol,
                joined,
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert_eq!(socket.multicast_ttl_v4().expect("its hop limit"), hops);
            assert!(!socket.multicast_loop_v4().expect("its loop"));
        }
    }

    #[test]
    fn a_read_that_fails_says_so_and_one_that_waits_in_vain_hears_nothing() {
        // Technique: equivalence partitioning of a read's outcomes -- an
        // error, nothing within the wait. Oracle: `polled`'s contract.
        let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a socket");
        let mut buffer = vec![0_u8; LONGEST];
        assert!(polled(&silent, &mut buffer).expect("a wait").is_none());
        // A datagram to a port that refuses (testkit's, held by a socket
        // connected elsewhere) is answered as one to a port nobody holds,
        // which the kernel tells a connected socket's next read.
        let refused = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a socket");
        let (_held, nobody) = refusing_datagrams();
        refused.connect(nobody).expect("connected");
        refused.send(b"anyone").expect("sent");
        let error = polled(&refused, &mut buffer).expect_err("refused");
        assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
    }

    #[test]
    fn a_device_announces_itself_three_times_from_the_protocol_s_port() {
        // Technique: a system test of `announce` over the loopback, the test
        // standing for the group. Oracle: RFC 6762 section 8.3 -- the
        // device's announcement, an unsolicited response, sent three times
        // from multicast DNS's port, the one a responder's comes from.
        isolated(Timeout::Start, || {
            let group = SocketAddrV4::new(MACHINE, MDNS_GROUP.port());
            let listening = UdpSocket::bind(group).expect("the group's socket");
            let written = "seen-1,tcp/80,127.0.0.3";
            announce(
                &given(&["mdns", "127.0.0.3", written]),
                &wire(on_the_loopback, group, Duration::ZERO),
            )
            .expect("announced");
            let announcement = mdns_announcement(&Announcement::read(written).expect("a device"))
                .expect("written");
            for _ in 0..3 {
                assert_eq!(
                    next(&listening),
                    (
                        announcement.clone(),
                        SocketAddr::V4(SocketAddrV4::new(DEVICE, MDNS_GROUP.port()))
                    )
                );
            }
        });
    }

    #[test]
    fn a_device_of_ssdp_answers_a_search_to_its_searcher_alone_while_it_is_there() {
        // Technique: a system test of `announce` by SSDP over the loopback,
        // the test standing for the group and for a client that sends what
        // is no search and then a search. Oracle: UDA 2.0 sections 1.2.2
        // and 1.3.3 -- the device's ssdp:alive to the group, and its answer
        // to an M-SEARCH sent to the searcher's own port, nothing to what
        // searches nothing.
        isolated(Timeout::Start, || {
            let group = SocketAddrV4::new(MACHINE, SSDP_GROUP.port());
            let listening = UdpSocket::bind(group).expect("the group's socket");
            let searcher = UdpSocket::bind((CLIENT, 0)).expect("the searcher's socket");
            let written = "seen-1,tcp/80,127.0.0.3";
            let device = Announcement::read(written).expect("a device");
            std::thread::scope(|scope| {
                let announcing = scope.spawn(|| {
                    announce(
                        &given(&["ssdp", "127.0.0.3", written]),
                        &wire(on_the_loopback, group, Duration::from_secs(5)),
                    )
                });
                let (notified, from) = next(&listening);
                assert_eq!(notified, ssdp_notify(&device));
                assert_eq!(
                    from,
                    SocketAddr::V4(SocketAddrV4::new(DEVICE, SSDP_GROUP.port()))
                );
                searcher.send_to(b"no search", from).expect("sent");
                searcher.send_to(&ssdp_search(), from).expect("searched");
                assert_eq!(next(&searcher), (ssdp_answer(&device), from));
                announcing.join().expect("it ran").expect("announced");
            });
        });
    }

    #[test]
    fn a_client_hears_the_machine_alone_and_by_ssdp_its_answers_to_two_searches() {
        // Technique: a system test of `hear-reflections` over the loopback,
        // the test standing for the machine and for a stranger beside it.
        // Oracle: the command's grammar (docs/boot/testd.md) -- what the
        // machine sends is said as `heard`, an answer to the client's own
        // search as `answered`, by SSDP two searches; a stranger's is
        // never said.
        isolated(Timeout::Start, || {
            for (protocol, group, searches) in [("mdns", MDNS_GROUP, 0), ("ssdp", SSDP_GROUP, 2)] {
                hears_the_machine_alone(
                    protocol,
                    SocketAddrV4::new(MACHINE, group.port()),
                    searches,
                );
            }
        });
    }

    /// The test of a client that hears the machine alone, by `protocol`: the
    /// machine's socket at `group`, the client searching `expected` times.
    fn hears_the_machine_alone(protocol: &str, group: SocketAddrV4, expected: usize) {
        let machine = UdpSocket::bind(group).expect("the machine's socket");
        let stranger = UdpSocket::bind((STRANGER, 0)).expect("a stranger's socket");
        let client = SocketAddrV4::new(CLIENT, group.port());
        let heard_by = wire(on_the_loopback, group, Duration::ZERO);
        let done = AtomicBool::new(false);
        let mut said = Vec::new();
        let mut searched = 0;
        let mut buffer = vec![0_u8; LONGEST];
        std::thread::scope(|scope| {
            let hearing = scope.spawn(|| {
                let heard = hear_reflections(
                    &given(&[protocol, "127.0.0.4", "127.0.0.2", "300"]),
                    &heard_by,
                    &mut said,
                );
                done.store(true, Ordering::SeqCst);
                heard
            });
            while !done.load(Ordering::SeqCst) {
                let _ = machine.send_to(b"the machine's", client);
                let _ = stranger.send_to(b"a stranger's", client);
                if let Some((length, searcher)) = polled(&machine, &mut buffer).expect("read")
                    && buffer[..length] == ssdp_search()[..]
                {
                    searched += 1;
                    machine.send_to(b"an answer", searcher).expect("answered");
                }
            }
            hearing.join().expect("it ran").expect("heard");
        });
        let said = String::from_utf8(said).expect("text");
        let heard = format!("heard\t{}", atomos_hexadecimal::encode(b"the machine's"));
        let answered = format!("answered\t{}", atomos_hexadecimal::encode(b"an answer"));
        assert!(said.lines().any(|line| line == heard), "{protocol}: {said}");
        assert!(
            said.lines().all(|line| line == heard || line == answered),
            "{protocol}: {said}"
        );
        assert_eq!(
            said.lines().any(|line| line == answered),
            expected > 0,
            "{said}"
        );
        assert_eq!(searched, expected, "{protocol}");
    }

    #[test]
    fn a_flood_sends_its_count_from_the_protocol_s_port_and_says_so() {
        // Technique: a system test of `flood-announcements` over the
        // loopback. Oracle: the command's grammar -- the device's
        // announcement sent as many times as asked, from multicast DNS's
        // port, and `sent`, the count and the milliseconds said.
        isolated(Timeout::Start, || {
            let group = SocketAddrV4::new(MACHINE, MDNS_GROUP.port());
            let listening = UdpSocket::bind(group).expect("the group's socket");
            let written = "flood-1,tcp/80,127.0.0.3";
            let mut said = Vec::new();
            flood_announcements(
                &given(&["127.0.0.3", "5", written]),
                &wire(on_the_loopback, group, Duration::ZERO),
                &mut said,
            )
            .expect("flooded");
            let announcement = mdns_announcement(&Announcement::read(written).expect("a device"))
                .expect("written");
            for _ in 0..5 {
                assert_eq!(
                    next(&listening),
                    (
                        announcement.clone(),
                        SocketAddr::V4(SocketAddrV4::new(DEVICE, MDNS_GROUP.port()))
                    )
                );
            }
            let said = String::from_utf8(said).expect("text");
            let flooded = flooded(&said).expect("read back");
            assert_eq!(flooded.sent, 5, "{said}");
        });
    }

    #[test]
    fn a_command_refuses_what_it_cannot_read_and_says_where_its_wire_failed() {
        // Technique: equivalence partitioning of each command's arguments,
        // and error guessing -- a card that is not there. Oracle: §6, each
        // refusal says what the command takes or where it failed.
        // The group's port is never bound: no card is there to bind it on.
        let broken = wire(no_card, MDNS_GROUP, Duration::ZERO);
        let mut said = Vec::new();
        let refused = |came: Result<(), String>| came.expect_err("refused");
        for (came, starts) in [
            (
                announce(&given(&["mdns", "127.0.0.3"]), &broken),
                "announce takes",
            ),
            (
                announce(&given(&["mdns", "127.0.0.3", "seen-1"]), &broken),
                "announce takes",
            ),
            (
                announce(
                    &given(&["mdns", "127.0.0.3", "seen-1,tcp/80,127.0.0.3"]),
                    &broken,
                ),
                "announcing from 127.0.0.3: no such card",
            ),
            (
                hear_reflections(
                    &given(&["mdns", "127.0.0.4", "here", "300"]),
                    &broken,
                    &mut said,
                ),
                "hear-reflections takes",
            ),
            (
                hear_reflections(
                    &given(&["mdns", "127.0.0.4", "127.0.0.2", "a while"]),
                    &broken,
                    &mut said,
                ),
                "hear-reflections takes",
            ),
            (
                hear_reflections(
                    &given(&["ssdp", "127.0.0.4", "127.0.0.2", "300"]),
                    &broken,
                    &mut said,
                ),
                "hearing at 127.0.0.4: no such card",
            ),
            (
                flood_announcements(&given(&["127.0.0.3"]), &broken, &mut said),
                "flood-announcements takes",
            ),
            (
                flood_announcements(
                    &given(&["here", "5", "flood-1,tcp/80,127.0.0.3"]),
                    &broken,
                    &mut said,
                ),
                "flood-announcements takes",
            ),
            (
                flood_announcements(
                    &given(&["127.0.0.3", "many", "flood-1,tcp/80,127.0.0.3"]),
                    &broken,
                    &mut said,
                ),
                "flood-announcements takes",
            ),
            (
                flood_announcements(&given(&["127.0.0.3", "5", "flood-1"]), &broken, &mut said),
                "flood-announcements takes",
            ),
            (
                flood_announcements(
                    &given(&["127.0.0.3", "5", "flood-1,tcp/80,127.0.0.3"]),
                    &broken,
                    &mut said,
                ),
                "flooding from 127.0.0.3: no such card",
            ),
        ] {
            let refused = refused(came);
            assert!(refused.starts_with(starts), "{refused}");
        }
        // A label no name holds -- longer than a DNS label's 63 bytes --
        // is refused before anything is sent, announced or flooded.
        let long = format!("{},tcp/80,127.0.0.3", "a".repeat(64));
        let unannounced = refused(announce(&given(&["mdns", "127.0.0.3", &long]), &broken));
        assert!(
            unannounced.starts_with("announcing from 127.0.0.3: ")
                && unannounced.contains("is no name"),
            "{unannounced}"
        );
        let refused = refused(flood_announcements(
            &given(&["127.0.0.3", "5", &long]),
            &broken,
            &mut said,
        ));
        assert!(refused.contains("is no name"), "{refused}");
        assert_eq!(
            said,
            Vec::<u8>::new(),
            "nothing is said of a flood never sent"
        );
    }

    // --- What is judged of what was heard ----------------------------------

    #[test]
    fn what_is_no_multicast_dns_is_counted_and_a_device_of_no_name_is_never_shown() {
        // Technique: error guessing -- a datagram that is no DNS message,
        // and a device whose label no name holds. Oracle: the verdict's
        // meaning -- a device that cannot be named cannot be seen, and the
        // verdict counts what the machine sent that is no multicast DNS.
        let nameless = device(&"a".repeat(64), "tcp/22");
        let heard = Heard {
            multicast: vec![b"no message".to_vec()],
            answered: Vec::new(),
        };
        let Answer::Failed(why) = mdns_verdict(&heard, Some(&nameless), None) else {
            panic!("a device of no name was seen");
        };
        assert!(
            why.ends_with("the machine sent 1 datagram there, 1 of them no multicast DNS"),
            "{why}"
        );
    }

    #[test]
    fn by_ssdp_nothing_to_be_seen_and_nothing_heard_holds() {
        // Technique: boundary value -- no device to be seen, none unseen.
        // Oracle: the verdict's meaning: nothing was to pass, and nothing
        // did.
        assert_eq!(
            ssdp_verdict(&Heard::default(), None, &[]),
            Answer::Ok(value(
                "the machine sent 0 datagrams to the group there and 0 to the client"
            ))
        );
    }

    // --- The claims' asking, where it cannot be done ------------------------

    #[test]
    fn a_reflection_that_cannot_be_announced_or_heard_says_which() {
        // Technique: a test double for the commands, failing each in turn.
        // Oracle: §6 -- a claim not asked says why: no address of the
        // prober's own, devices that could not announce, a client that
        // could not hear.
        let mut prober = on_the_gateway();
        let wait = |_: Duration| {};
        let failing = |failed: &'static str| {
            move |argv: &[&str]| -> Result<String, String> {
                if argv.contains(&failed) {
                    Err(format!("{failed} failed"))
                } else {
                    Ok(String::new())
                }
            }
        };
        for (failed, said) in [
            (
                "announce",
                "not asked: the devices could not announce themselves: announce failed",
            ),
            (
                "hear-reflections",
                "not asked: the client could not hear: hear-reflections failed",
            ),
        ] {
            let runner = failing(failed);
            assert_eq!(
                prober.reflected(
                    ("mdns", "dmz", "private"),
                    ("tcp/22", "-"),
                    (&runner, &wait),
                    "1"
                ),
                Answer::Unasked(said.to_owned())
            );
        }
        prober.own.remove("private");
        let never = |_: &[&str]| -> Result<String, String> { panic!("nothing is run") };
        assert_eq!(
            prober.reflected(
                ("mdns", "dmz", "private"),
                ("tcp/22", "-"),
                (&never, &wait),
                "1"
            ),
            Answer::Unasked(
                "not asked: the prober has no address of its own on private".to_owned()
            )
        );
    }

    #[test]
    fn a_flood_that_cannot_be_asked_says_why() {
        // Technique: a test double for the commands and error guessing
        // over what a flood needs -- networks the prober stands on, a port
        // to announce, another device, the flood's and the client's
        // commands. Oracle: §6 -- a claim not asked says why.
        let prober = on_the_gateway();
        let wait = |_: Duration| {};
        let fine = |argv: &[&str]| -> Result<String, String> {
            Ok(if argv.contains(&"flood-announcements") {
                "sent\t200\t2500\n".to_owned()
            } else {
                String::new()
            })
        };
        let flood = |runner: &(dyn Fn(&[&str]) -> Result<String, String> + Sync),
                     (announcer, port): (&str, &str)| {
            prober.reflected_under_flood((announcer, "private"), port, (runner, &wait), "1")
        };
        assert_eq!(
            flood(&fine, ("nowhere", "tcp/22")),
            Answer::Unasked("not asked: no wire is on nowhere".to_owned())
        );
        assert_eq!(
            flood(&fine, ("dmz", "-")),
            Answer::Unasked("not asked: a flood announces something".to_owned())
        );
        let Answer::Unasked(why) = flood(&fine, ("dmz", "tcp/22@nowhere")) else {
            panic!("asked");
        };
        assert!(why.contains("is no announcement"), "{why}");
        let no_card = |argv: &[&str]| -> Result<String, String> {
            if argv.contains(&"macvlan") {
                Err("no card".to_owned())
            } else {
                fine(argv)
            }
        };
        assert_eq!(
            flood(&no_card, ("dmz", "tcp/22")),
            Answer::Unasked(
                "not asked: no other device stood beside the flood: no card".to_owned()
            )
        );
        let unsent = |argv: &[&str]| -> Result<String, String> {
            if argv.contains(&"flood-announcements") {
                Err("unsent".to_owned())
            } else {
                Ok(String::new())
            }
        };
        assert_eq!(
            flood(&unsent, ("dmz", "tcp/22")),
            Answer::Unasked(
                "not asked: the devices could not announce themselves: unsent".to_owned()
            )
        );
        let deaf = |argv: &[&str]| -> Result<String, String> {
            if argv.contains(&"hear-reflections") {
                Err("deaf".to_owned())
            } else {
                fine(argv)
            }
        };
        assert_eq!(
            flood(&deaf, ("dmz", "tcp/22")),
            Answer::Unasked("not asked: the client could not hear: deaf".to_owned())
        );
    }

    #[test]
    fn another_device_beside_a_flood_is_leased_where_the_prober_is_a_client() {
        // Technique: a test double for the commands, by where the prober
        // stands -- a client of the network, handed an address; beside the
        // machine with no address free below its own. Oracle: the claim's
        // meaning -- another device is addressed as a device on the network
        // is, and what was made for it is taken away where it fails.
        let prober = on_the_gateway();
        let wait = |_: Duration| {};
        let asked = std::sync::Mutex::new(Vec::new());
        let leasing = |argv: &[&str]| -> Result<String, String> {
            asked.lock().expect("the list").push(argv.join(" "));
            // As `ip -4 -o address show dev wire` prints a card in its
            // namespace, where it is `wire` (`dhcp::client`).
            Ok(if argv.contains(&"show") {
                "5: wire    inet 192.168.10.150/24 brd 192.168.10.255 scope global wire\n"
                    .to_owned()
            } else if argv.contains(&"flood-announcements") {
                "sent\t200\t2500\n".to_owned()
            } else {
                String::new()
            })
        };
        let Answer::Silent(why) =
            prober.reflected_under_flood(("private", "dmz"), "tcp/22", (&leasing, &wait), "1")
        else {
            panic!("a flood nobody heard was not unanswered");
        };
        assert!(!why.starts_with("not asked"), "{why}");
        let program = super::super::itself().expect("the test's own program");
        assert!(
            asked.lock().expect("the list").iter().any(|argv| argv
                == &format!(
                    "ip netns exec probe1-ask020000007e01 {program} announce mdns 192.168.10.150 \
                     other-1,tcp/22,192.168.10.150"
                )),
            "{:?}",
            asked.lock().expect("the list")
        );
        // Beside the machine at the lowest address of its network, with
        // none below it.
        let mut cornered = on_the_gateway();
        cornered
            .own
            .insert("dmz".to_owned(), Ipv4Addr::new(172, 16, 20, 2));
        let made = std::sync::Mutex::new(Vec::new());
        let making = |argv: &[&str]| -> Result<String, String> {
            made.lock().expect("the list").push(argv.join(" "));
            Ok(String::new())
        };
        assert_eq!(
            cornered.reflected_under_flood(("dmz", "private"), "tcp/22", (&making, &wait), "1"),
            Answer::Unasked(
                "not asked: no other device stood beside the flood: no address below 172.16.20.2 \
                 is free on dmz"
                    .to_owned()
            )
        );
        assert_eq!(
            made.lock().expect("the list").last().map(String::as_str),
            Some("ip -n probe2 link del ask020000007e01")
        );
        // Beside the machine on a network it takes its own address on by
        // DHCP, where the prober is no client to stand for.
        let mut beside = on_the_gateway();
        beside.sides[0].network.address = Address::Dhcp;
        assert_eq!(
            beside.reflected_under_flood(("dmz", "private"), "tcp/22", (&making, &wait), "1"),
            Answer::Unasked(
                "not asked: no other device stood beside the flood: the prober stands for no \
                 client on dmz"
                    .to_owned()
            )
        );
    }
}
