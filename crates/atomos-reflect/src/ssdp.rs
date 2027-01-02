// SPDX-License-Identifier: Apache-2.0

//! An SSDP message (`UPnP` Device Architecture 2.0, section 1): the three a
//! reflector reads -- an announcement (`NOTIFY`), a search (`M-SEARCH`) and
//! a search's answer (`HTTP/1.1 200 OK`) -- each a start line and header
//! fields over UDP, with no body.
//!
//! What is read is bounded before it is believed: [`LONGEST`] bytes of
//! header, [`MOST_FIELDS`] fields, visible ASCII only, a line ending in CRLF
//! (a bare LF is taken, as most devices' stacks take it). That framing is
//! UDA 2.0's over UDP, and the reflector's own: atomos-http's reader, which
//! refuses a bare LF, never takes it in (D-20261226-1648). Each field line
//! is read by HTTP's one field grammar, [`atomos_http::Field::read`], and
//! the fields are looked up by name without regard to case (RFC 9110
//! section 5.1) as atomos-http's [`Fields`] look them up. The reflector
//! forwards the header as it came, [`Message::header`], never a body.

use std::collections::{BTreeMap, VecDeque};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use atomos_http::{Field, Fields};
use atomos_uri::{Host, Reference};

use crate::table::{Network, Port, Table, Transport};

/// The group SSDP is spoken on over IPv4, port 1900 (UDA 2.0 section 1.1.2).
pub const MULTICAST: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), PORT);

/// SSDP's port.
pub const PORT: u16 = 1900;

/// The most bytes of a message's header that are read (network-isolation
/// research section 5.1: SSDP headers of at most 8 KiB). A datagram longer
/// than this is no message the reflector forwards.
pub const LONGEST: usize = 8 * 1024;

/// The most header fields a message may have: UDA 2.0's longest message, a
/// search answer with its optional fields, has eleven.
pub const MOST_FIELDS: usize = 32;

/// The longest value of `NT`, `ST` and `USN` read: a device's UUID and a
/// type's URN, which UDA 2.0 section 1.1.4 keeps to a few dozen bytes
/// each, are far shorter; what is remembered of a message is held to it.
pub const LONGEST_NAME: usize = 512;

/// The longest a search's `MX` makes an answer wait, in seconds: UDA 2.0
/// section 1.3.2 caps it at 5, and a larger value is read as 5.
pub const LONGEST_WAIT: u8 = 5;

/// What a message is, by its start line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `NOTIFY * HTTP/1.1`: a device announcing itself, or its leaving.
    Notify,
    /// `M-SEARCH * HTTP/1.1`: a control point asking who is there.
    Search,
    /// `HTTP/1.1 200 OK`: a device's answer to a search, sent by unicast.
    Answer,
}

/// What an announcement says of its device (`NTS`, UDA 2.0 section 1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Subtype {
    /// `ssdp:alive`: it is there, at its `LOCATION`.
    Alive,
    /// `ssdp:byebye`: it is leaving, and has no `LOCATION`.
    Byebye,
    /// `ssdp:update`: its boot identifier changed, at its `LOCATION`.
    Update,
}

atomos_error::error! {
    /// Why a datagram is no SSDP message to read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Malformed {
        /// Its header is longer than [`LONGEST`], or never ends.
        #[error("an SSDP header longer than {LONGEST} bytes, or without its end")]
        TooLong,
        /// A byte outside visible ASCII, a space and a tab.
        #[error("an SSDP header with a byte outside visible ASCII")]
        Byte,
        /// A start line of none of the three messages.
        #[error("an SSDP start line of no announcement, search or answer")]
        StartLine,
        /// A line that is no field line by HTTP's grammar (RFC 9112 section
        /// 5): one without its colon, with an empty name, a name that is no
        /// token or white space before its colon, a value with a carriage
        /// return in it, or one folded onto the line before.
        #[error("an SSDP header field without a name, or not of HTTP's field grammar")]
        Field,
        /// More than [`MOST_FIELDS`] fields.
        #[error("an SSDP header of more than {MOST_FIELDS} fields")]
        TooManyFields,
        /// A field the message must have, missing or said twice.
        #[error("an SSDP message without exactly one {0} field")]
        Required(&'static str),
        /// A field whose value is not one the message may have.
        #[error("an SSDP {0} field of a value the message may not have")]
        Value(&'static str),
    }
}

/// An SSDP message read: its kind, its fields, and the header's bytes as
/// they came.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    kind: Kind,
    fields: Fields,
    header: Vec<u8>,
}

/// Where a device's description is, as its `LOCATION` names it: an IPv4
/// address and a TCP port, which is what reaching the device means.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Location {
    /// The device's address and its description's port.
    pub at: SocketAddrV4,
}

/// The parts of the `UPnP` Internet Gateway Device (IGD 1.0 and 2.0) a device
/// is named by in `NT`, `ST` or `USN`: never reflected, in either direction
/// (network-isolation research section 5.1). A control point that found the
/// router's port mapping in another network could open holes in its
/// firewall.
pub const GATEWAY_TYPES: [&str; 12] = [
    ":device:internetgatewaydevice:",
    ":device:wandevice:",
    ":device:wanconnectiondevice:",
    ":service:wanipconnection:",
    ":service:wanpppconnection:",
    ":service:wancommoninterfaceconfig:",
    ":service:wanipv6firewallcontrol:",
    ":service:layer3forwarding:",
    ":service:wanethernetlinkconfig:",
    ":service:wandsllinkconfig:",
    ":service:wancablelinkconfig:",
    ":service:wanpotslinkconfig:",
];

impl Message {
    /// What it is.
    #[must_use]
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// The header's bytes as they came, to its blank line: what is
    /// forwarded.
    #[must_use]
    pub fn header(&self) -> &[u8] {
        &self.header
    }

    /// The value of the one field `name`, compared without regard to case.
    #[must_use]
    pub fn field(&self, name: &str) -> Option<&str> {
        // Visible ASCII, a space and a tab, which is UTF-8: `read` held the
        // header to it.
        self.fields.text(name)
    }

    /// The announcement's subtype; `None` for a search or an answer.
    #[must_use]
    pub fn subtype(&self) -> Option<Subtype> {
        if self.kind != Kind::Notify {
            return None;
        }
        // Read already held it to one of the three.
        match self.field("NTS")? {
            "ssdp:alive" => Some(Subtype::Alive),
            "ssdp:byebye" => Some(Subtype::Byebye),
            _ => Some(Subtype::Update),
        }
    }

    /// The device's unique service name, `USN`: what a leaving names, and
    /// what ties it to the announcement it ends. `None` for a search.
    #[must_use]
    pub fn unique_name(&self) -> Option<&str> {
        self.field("USN")
    }

    /// Where its device's description is; `None` for a search and a
    /// leaving, which name none, and where it is no `http` or `https` URL
    /// with an IPv4 address as its host -- a name could stand for any
    /// address, so nothing can be known of what it reaches.
    #[must_use]
    pub fn location(&self) -> Option<Location> {
        location(self.field("LOCATION")?)
    }

    /// How many seconds a search lets an answer wait, `MX`, capped at
    /// [`LONGEST_WAIT`]; `None` for an announcement and an answer.
    #[must_use]
    pub fn wait(&self) -> Option<u8> {
        if self.kind != Kind::Search {
            return None;
        }
        self.field("MX")
            .and_then(|mx| mx.parse::<u32>().ok())
            .map(|mx| u8::try_from(mx.min(u32::from(LONGEST_WAIT))).unwrap_or(LONGEST_WAIT))
    }

    /// The device it is of: its `USN`'s UUID part, `uuid:<UUID>`, before
    /// any `::` (UDA 2.0 section 1.1.4); `None` for a search.
    #[must_use]
    pub fn device(&self) -> Option<&str> {
        self.unique_name()?.split("::").next()
    }

    /// Whether it names its device's or a service's type, a URN, in `NT`
    /// or `ST` -- rather than the root device (`upnp:rootdevice`) or the
    /// device's UUID alone, which say nothing of what the device is.
    #[must_use]
    pub fn is_typed(&self) -> bool {
        ["NT", "ST"]
            .into_iter()
            .filter_map(|name| self.field(name))
            .any(|value| strip_prefix_ignoring_case(value, "urn:").is_some())
    }

    /// Whether it names a part of an Internet Gateway Device
    /// ([`GATEWAY_TYPES`]) in `NT`, `ST` or `USN`.
    #[must_use]
    pub fn names_a_gateway(&self) -> bool {
        ["NT", "ST", "USN"]
            .into_iter()
            .filter_map(|name| self.field(name))
            .any(|value| {
                let value = value.to_ascii_lowercase();
                GATEWAY_TYPES.iter().any(|part| value.contains(part))
            })
    }
}

/// Where `url` says a device's description is: `http://<IPv4>[:port]/...`,
/// port 80 when it names none, or the same over `https`, port 443 -- read
/// by atomos-uri's one reader of URI references (RFC 3986), an empty port
/// none (section 3.2.3), and never a user or the port 0.
#[must_use]
pub fn location(url: &str) -> Option<Location> {
    let reference = Reference::read(url).ok()?;
    let default = match reference.scheme()? {
        "http" => 80,
        "https" => 443,
        _ => return None,
    };
    let authority = reference
        .authority()
        .filter(|authority| authority.userinfo().is_none())?;
    let Some(Host::V4(address)) = authority.host() else {
        return None;
    };
    let port = authority.port().unwrap_or(default);
    (port != 0).then(|| Location {
        at: SocketAddrV4::new(*address, port),
    })
}

/// `text` without `prefix`, compared without regard to case.
fn strip_prefix_ignoring_case<'t>(text: &'t str, prefix: &str) -> Option<&'t str> {
    let head = text.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &text[prefix.len()..])
}

/// The SSDP message `input` is (CONTRIBUTING §5d rule 17): its header read
/// to its blank line, any body after it ignored.
///
/// # Errors
///
/// [`Malformed`] for a header longer than [`LONGEST`] or without its end, a
/// byte outside visible ASCII, a start line of none of the three messages, a
/// field without a name, more than [`MOST_FIELDS`] fields, and a message
/// without the fields its kind must have, or with one of a value it may not
/// have.
pub fn read(input: &[u8]) -> Result<Message, Malformed> {
    let end = header_end(input)?;
    let header = &input[..end];
    if header
        .iter()
        .any(|byte| !matches!(byte, b'\t' | b'\r' | b'\n' | b' '..=b'~'))
    {
        return Err(Malformed::Byte);
    }
    // Visible ASCII, which is UTF-8.
    let text = std::str::from_utf8(header).map_err(|_| Malformed::Byte)?;
    // UDA 2.0's framing, not HTTP's: a line ends in CRLF, or in a bare LF
    // as most devices' stacks send it.
    let mut lines = text
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line));
    let kind = match lines.next().unwrap_or_default() {
        "NOTIFY * HTTP/1.1" => Kind::Notify,
        "M-SEARCH * HTTP/1.1" => Kind::Search,
        line if is_success(line) => Kind::Answer,
        _ => return Err(Malformed::StartLine),
    };
    let mut fields = Vec::new();
    for line in lines.take_while(|line| !line.is_empty()) {
        let field = Field::read(line.as_bytes()).map_err(|_| Malformed::Field)?;
        if fields.len() == MOST_FIELDS {
            return Err(Malformed::TooManyFields);
        }
        fields.push(field);
    }
    let message = Message {
        kind,
        fields: fields.into_iter().collect(),
        header: header.to_vec(),
    };
    required(&message)?;
    Ok(message)
}

/// Where the header ends: after its blank line, CRLF or LF.
fn header_end(input: &[u8]) -> Result<usize, Malformed> {
    let window = &input[..input.len().min(LONGEST)];
    let crlf = window
        .windows(4)
        .position(|four| four == b"\r\n\r\n")
        .map(|at| at + 4);
    let lf = window
        .windows(2)
        .position(|two| two == b"\n\n")
        .map(|at| at + 2);
    match (crlf, lf) {
        (Some(crlf), Some(lf)) => Ok(crlf.min(lf)),
        (Some(end), None) | (None, Some(end)) => Ok(end),
        (None, None) => Err(Malformed::TooLong),
    }
}

/// Whether `line` is a successful answer's status line: `HTTP/1.1 200`, any
/// reason phrase after it.
fn is_success(line: &str) -> bool {
    line == "HTTP/1.1 200" || line.starts_with("HTTP/1.1 200 ")
}

/// Whether `message` has the fields its kind must have, once each, of the
/// values its kind may have (UDA 2.0 sections 1.2.2, 1.2.3, 1.3.2, 1.3.3).
fn required(message: &Message) -> Result<(), Malformed> {
    let once = |name: &'static str| -> Result<&str, Malformed> {
        match (message.fields.count(name), message.field(name)) {
            (1, Some(value)) => Ok(value),
            _ => Err(Malformed::Required(name)),
        }
    };
    match message.kind {
        Kind::Notify => {
            if once("HOST")? != "239.255.255.250:1900" {
                return Err(Malformed::Value("HOST"));
            }
            once("NT")?;
            once("USN")?;
            match once("NTS")? {
                "ssdp:byebye" => {}
                "ssdp:alive" | "ssdp:update" => {
                    once("LOCATION")?;
                }
                _ => return Err(Malformed::Value("NTS")),
            }
        }
        Kind::Search => {
            if once("HOST")? != "239.255.255.250:1900" {
                return Err(Malformed::Value("HOST"));
            }
            if once("MAN")? != "\"ssdp:discover\"" {
                return Err(Malformed::Value("MAN"));
            }
            once("ST")?;
            let mx = once("MX")?;
            if mx.is_empty() || !mx.bytes().all(|byte| byte.is_ascii_digit()) || mx.len() > 3 {
                return Err(Malformed::Value("MX"));
            }
            if mx.parse::<u32>().ok() == Some(0) {
                return Err(Malformed::Value("MX"));
            }
        }
        Kind::Answer => {
            once("ST")?;
            once("USN")?;
            once("LOCATION")?;
        }
    }
    for name in ["NT", "ST", "USN"] {
        if message
            .field(name)
            .is_some_and(|value| value.len() > LONGEST_NAME)
        {
            return Err(Malformed::Value(name));
        }
    }
    Ok(())
}

/// How long an announcement is remembered where it says no `max-age`: UDA
/// 2.0 section 1.2.2's least recommended, 1,800 seconds.
pub const REMEMBERED: Duration = Duration::from_mins(30);

/// The longest an announcement is remembered, whatever its `max-age` says.
pub const LONGEST_REMEMBERED: Duration = Duration::from_hours(24);

/// The most announcements the reflector remembers having passed, every
/// pair's together; beyond them one is not passed, so that no announcer can
/// grow the reflector's memory without bound, however many pairs the table
/// has.
pub const MOST_ANNOUNCED: usize = 4_096;

/// The most devices one network's kinds are remembered of: whether each
/// is a part of a gateway. A device beyond them is not remembered, and its
/// root device's and UUID's messages, which say nothing of what it is, are
/// not passed: what is not known never passes for no gateway.
pub const MOST_DEVICES: usize = 1_024;

/// The most searches waiting for their answers, every network's together
/// (network-isolation research section 5.1); a new one takes the place of
/// the oldest.
pub const MOST_SEARCHES: usize = 4_096;

/// The most a datagram heard is multiplied by toward any one place -- a
/// network's group, or one host, from whichever of its ports it asked
/// (archreview-r123 R123-7; CONTRIBUTING §12, C-AMPLIFICATION-1): what is
/// sent there for it is at most this many times its bytes, in at most this
/// many datagrams. An announcement passes into a network as it was heard,
/// and a search into a network as it was asked; a search asked of a host
/// is written anew, its `HOST` the host's and its `MX` dropped, which may
/// make it longer than a short search heard but never twice it; and an
/// answer heard goes to each search waiting for it, so that a host that
/// searched from many ports -- or a stranger who wrote another's address
/// into many searches -- is sent at most two copies of one answer heard,
/// the rest counted.
pub const AMPLIFICATION: usize = 2;

/// A datagram to send.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sent {
    /// To the group, out of a network's card, from SSDP's port: an
    /// announcement passed on.
    Multicast {
        /// The network it leaves by.
        network: String,
        /// The message.
        bytes: Vec<u8>,
    },
    /// To the group, out of a network's card, from the search port: a
    /// search passed on, whose answers come back to that port.
    Search {
        /// The network it leaves by.
        network: String,
        /// The message.
        bytes: Vec<u8>,
    },
    /// To one asker, out of a network's card, from SSDP's port: an answer
    /// passed on.
    Unicast {
        /// The network it leaves by.
        network: String,
        /// The asker.
        to: SocketAddrV4,
        /// The message.
        bytes: Vec<u8>,
    },
    /// To one host of a network, out of its card, from the search port: a
    /// search of one of the network's own clients, asked of the host alone
    /// (UDA 2.0 section 1.3.2's unicast search), whose answers come back to
    /// that port.
    Searched {
        /// The network it leaves by.
        network: String,
        /// The host, at the port SSDP is spoken on.
        to: SocketAddrV4,
        /// The message.
        bytes: Vec<u8>,
    },
}

/// Why a datagram heard was not reflected at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ignored {
    /// From the machine's own address.
    Own,
    /// From beyond the network's link, or from no client's address.
    OffLink,
    /// No SSDP message.
    Malformed(Malformed),
    /// A message of a kind that does not come where it came: an answer to
    /// the group, an announcement or a search to the search port.
    Misplaced,
    /// A part of an Internet Gateway Device, never reflected: a message
    /// naming one of its types, or any message of a device that did.
    Gateway,
    /// A root device's or a UUID's message of a device none of whose types
    /// was heard yet: it may be a gateway's.
    Untyped,
    /// A network the table does not name.
    Unknown,
}

/// What a datagram heard came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// What to send.
    pub sent: Vec<Sent>,
    /// How many pairs it was held back from, as not allowed there.
    pub withheld: usize,
    /// How many datagrams were not sent to a place, as what went there
    /// for the datagram heard already came to [`AMPLIFICATION`] times it.
    pub amplified: usize,
}

/// A search passed on, waiting for its answers.
#[derive(Debug, Clone)]
struct Search {
    announcer: String,
    listener: String,
    asker: SocketAddrV4,
    target: String,
    until: Instant,
}

/// What is known of one device: whether it named a part of a gateway, and
/// until when it is remembered.
#[derive(Debug, Clone, Copy)]
struct Device {
    gateway: bool,
    until: Instant,
}

/// The reflector of SSDP: the table, and what it remembers.
///
/// A reach of one host admits only what that host says of itself: an
/// announcement, a byebye or an answer is passed by it only where its
/// sender is the host its `LOCATION` names, and a byebye only from the
/// sender whose announcement was passed (decision 0284). A sender's address
/// on a link can be forged: the isolation of the port it is on prevents
/// that, not the reflector, so REQ-NET-270 holds where that port keeps a
/// device from sending as another -- an atomos switch's isolated port, or
/// behind a foreign switch that switch's own guards (the protection
/// matrix's C11, `control-plane-at-the-switch`). Within a network that
/// keeps its clients apart, a search is not multicast back into it, where
/// every other client would hear what was searched for: it is asked of each
/// host its pair reaches by unicast, and their answers go to the asker
/// alone.
#[derive(Debug)]
pub struct Reflector {
    table: Table,
    /// The port SSDP is spoken on: [`PORT`] on a machine.
    port: u16,
    /// The unique names each pair passed an announcement of, by the pair's
    /// place in the table: until when, and from which sender.
    announced: Vec<BTreeMap<String, (Instant, Ipv4Addr)>>,
    searches: VecDeque<Search>,
    /// The devices heard on each network, by their UUID in lower case.
    devices: BTreeMap<String, BTreeMap<String, Device>>,
}

impl Reflector {
    /// A reflector of `table`, SSDP spoken on `port` -- [`PORT`] on a
    /// machine -- remembering nothing.
    #[must_use]
    pub fn new(table: Table, port: u16) -> Self {
        let announced = table.pairs.iter().map(|_| BTreeMap::new()).collect();
        Self {
            table,
            port,
            announced,
            searches: VecDeque::new(),
            devices: BTreeMap::new(),
        }
    }

    /// What a datagram sent to the group, heard on `network` from `from` at
    /// `now`, comes to: an announcement passed into each network that may
    /// reach its device, a search passed to each network its own reaches.
    ///
    /// # Errors
    ///
    /// [`Ignored`]: why nothing of it is reflected.
    pub fn heard(
        &mut self,
        network: &str,
        from: SocketAddrV4,
        datagram: &[u8],
        now: Instant,
    ) -> Result<Outcome, Ignored> {
        let (heard_on, message) = self.admitted(network, from, datagram, now)?;
        let outcome = match message.kind() {
            Kind::Notify => self.announcement(&heard_on, *from.ip(), &message, now),
            Kind::Search => self.search(network, from, &message, now),
            Kind::Answer => return Err(Ignored::Misplaced),
        };
        Ok(bounded(outcome, datagram.len()))
    }

    /// What a datagram heard on `network`'s search port from `from` at `now`
    /// comes to: an answer passed to each asker whose network may reach
    /// its device.
    ///
    /// # Errors
    ///
    /// [`Ignored`]: why nothing of it is reflected.
    pub fn answered(
        &mut self,
        network: &str,
        from: SocketAddrV4,
        datagram: &[u8],
        now: Instant,
    ) -> Result<Outcome, Ignored> {
        let (announcer, message) = self.admitted(network, from, datagram, now)?;
        if message.kind() != Kind::Answer {
            return Err(Ignored::Misplaced);
        }
        let mut outcome = Outcome {
            sent: Vec::new(),
            withheld: 0,
            amplified: 0,
        };
        let Some(location) = message.location() else {
            outcome.withheld = 1;
            return Ok(outcome);
        };
        let answered = message.field("ST").unwrap_or_default();
        for search in self.searches.iter().filter(|search| {
            search.announcer == network
                && search.until > now
                && (search.target == "ssdp:all" || search.target == answered)
        }) {
            let allowed = self
                .table
                .pairs
                .iter()
                .find(|pair| pair.announcer == network && pair.listener == search.listener)
                .is_some_and(|pair| {
                    pair.allows(&announcer, *from.ip(), *location.at.ip(), reached(location))
                });
            if allowed {
                outcome.sent.push(Sent::Unicast {
                    network: search.listener.clone(),
                    to: search.asker,
                    bytes: message.header().to_vec(),
                });
            } else {
                outcome.withheld += 1;
            }
        }
        Ok(bounded(outcome, datagram.len()))
    }

    /// Forgets what has expired: announcements and searches.
    pub fn expire(&mut self, now: Instant) {
        for announced in &mut self.announced {
            announced.retain(|_, (until, _)| *until > now);
        }
        self.searches.retain(|search| search.until > now);
        for devices in self.devices.values_mut() {
            devices.retain(|_, device| device.until > now);
        }
    }

    /// The network called `network`, and the message `datagram` is, where
    /// it came from a client's address on it and is of no gateway: it names
    /// no part of one, its device never did, and where it names no type its
    /// device is known by one.
    fn admitted(
        &mut self,
        network: &str,
        from: SocketAddrV4,
        datagram: &[u8],
        now: Instant,
    ) -> Result<(Network, Message), Ignored> {
        let heard_on = self.table.network(network).ok_or(Ignored::Unknown)?;
        if self.table.is_own(*from.ip()) {
            return Err(Ignored::Own);
        }
        if !heard_on.is_client_address(*from.ip()) {
            return Err(Ignored::OffLink);
        }
        let heard_on = heard_on.clone();
        let message = read(datagram).map_err(Ignored::Malformed)?;
        let gateway = message.names_a_gateway();
        // A search names no device.
        if let Some(uuid) = message.device() {
            let devices = self.devices.entry(network.to_owned()).or_default();
            let uuid = uuid.to_ascii_lowercase();
            let until = now + message.field("CACHE-CONTROL").map_or(REMEMBERED, max_age);
            let room = devices.contains_key(&uuid) || devices.len() < MOST_DEVICES;
            if (gateway || message.is_typed()) && room {
                let known = devices
                    .entry(uuid.clone())
                    .or_insert(Device { gateway, until });
                known.gateway |= gateway;
                known.until = known.until.max(until);
            }
            match devices.get(&uuid) {
                Some(device) if device.gateway => return Err(Ignored::Gateway),
                None if !message.is_typed() => return Err(Ignored::Untyped),
                _ => {}
            }
        }
        if gateway {
            return Err(Ignored::Gateway);
        }
        Ok((heard_on, message))
    }

    /// An announcement heard on `heard_on` from `sender`.
    fn announcement(
        &mut self,
        heard_on: &Network,
        sender: Ipv4Addr,
        message: &Message,
        now: Instant,
    ) -> Outcome {
        let mut outcome = Outcome {
            sent: Vec::new(),
            withheld: 0,
            amplified: 0,
        };
        // Read held an announcement to its USN.
        let unique = message.unique_name().unwrap_or_default().to_owned();
        let lasting = message.field("CACHE-CONTROL").map_or(REMEMBERED, max_age);
        let mut held: usize = self.announced.iter().map(BTreeMap::len).sum();
        for (index, pair) in self.table.pairs.iter().enumerate() {
            if pair.announcer != heard_on.name.as_str() {
                continue;
            }
            let announced = &mut self.announced[index];
            let before = announced.len();
            let passed = if message.subtype() == Some(Subtype::Byebye) {
                let from_its_sender = announced.get(&unique).is_some_and(|(_, by)| *by == sender);
                if from_its_sender {
                    announced.remove(&unique);
                }
                from_its_sender
            } else {
                let allowed = message.location().is_some_and(|location| {
                    pair.allows(heard_on, sender, *location.at.ip(), reached(location))
                });
                let room = announced.contains_key(&unique) || held < MOST_ANNOUNCED;
                if allowed && room {
                    announced.insert(unique.clone(), (now + lasting, sender));
                }
                allowed && room
            };
            held = held - before + announced.len();
            if passed {
                outcome.sent.push(Sent::Multicast {
                    network: pair.listener.clone(),
                    bytes: message.header().to_vec(),
                });
            } else {
                outcome.withheld += 1;
            }
        }
        outcome
    }

    /// A search heard on `network`: passed to each network it reaches by
    /// multicast, to each host it reaches within its own network by
    /// unicast, and remembered for its answers.
    fn search(
        &mut self,
        network: &str,
        from: SocketAddrV4,
        message: &Message,
        now: Instant,
    ) -> Outcome {
        let mut outcome = Outcome {
            sent: Vec::new(),
            withheld: 0,
            amplified: 0,
        };
        // Read held a search to its ST and MX.
        let target = message.field("ST").unwrap_or_default().to_owned();
        let wait = Duration::from_secs(u64::from(message.wait().unwrap_or(LONGEST_WAIT)) + 1);
        for pair in self.table.announcers_of(network) {
            if pair.announcer == network {
                outcome.sent.extend(pair.hosts().into_iter().map(|host| {
                    let to = SocketAddrV4::new(host, self.port);
                    Sent::Searched {
                        network: network.to_owned(),
                        to,
                        bytes: unicast_search(&target, to),
                    }
                }));
            } else {
                outcome.sent.push(Sent::Search {
                    network: pair.announcer.clone(),
                    bytes: message.header().to_vec(),
                });
            }
            if self.searches.len() >= MOST_SEARCHES {
                self.searches.pop_front();
            }
            self.searches.push_back(Search {
                announcer: pair.announcer.clone(),
                listener: network.to_owned(),
                asker: from,
                target: target.clone(),
                until: now + wait,
            });
        }
        outcome
    }
}

/// `outcome` of a datagram of `heard` bytes, held to [`AMPLIFICATION`]
/// toward each place: a network's group, whichever socket of it sends, or
/// one host, whichever of its ports it goes to. A datagram past it is not
/// sent, and counted.
fn bounded(mut outcome: Outcome, heard: usize) -> Outcome {
    let mut places: BTreeMap<Result<&str, Ipv4Addr>, (usize, usize)> = BTreeMap::new();
    let mut kept = Vec::with_capacity(outcome.sent.len());
    let mut amplified = 0;
    for sent in &outcome.sent {
        let (place, bytes) = match sent {
            Sent::Multicast { network, bytes } | Sent::Search { network, bytes } => {
                (Ok(network.as_str()), bytes)
            }
            Sent::Unicast { to, bytes, .. } | Sent::Searched { to, bytes, .. } => {
                (Err(*to.ip()), bytes)
            }
        };
        let (spent, datagrams) = places.entry(place).or_default();
        if *datagrams < AMPLIFICATION && *spent + bytes.len() <= AMPLIFICATION * heard {
            *spent += bytes.len();
            *datagrams += 1;
            kept.push(true);
        } else {
            amplified += 1;
            kept.push(false);
        }
    }
    let mut kept = kept.into_iter();
    outcome.sent.retain(|_| kept.next().unwrap_or(false));
    outcome.amplified += amplified;
    outcome
}

/// A unicast search for `target` of the host at `to` (UDA 2.0 section
/// 1.3.2): `HOST` the host's address and port, and no `MX`, which a unicast
/// search does not wait by.
fn unicast_search(target: &str, to: SocketAddrV4) -> Vec<u8> {
    format!("M-SEARCH * HTTP/1.1\r\nHOST: {to}\r\nMAN: \"ssdp:discover\"\r\nST: {target}\r\n\r\n")
        .into_bytes()
}

/// The port a device's description is reached on: TCP, as HTTP is.
fn reached(location: Location) -> Port {
    Port {
        transport: Transport::Tcp,
        number: location.at.port(),
    }
}

/// How long `CACHE-CONTROL` says an announcement lasts: its `max-age`,
/// at most [`LONGEST_REMEMBERED`]; [`REMEMBERED`] where it says none.
fn max_age(control: &str) -> Duration {
    control
        .split(',')
        .find_map(|directive| {
            let (name, value) = directive.split_once('=')?;
            name.trim()
                .eq_ignore_ascii_case("max-age")
                .then(|| value.trim().parse::<u64>().ok())?
        })
        .map_or(REMEMBERED, |seconds| {
            Duration::from_secs(seconds).min(LONGEST_REMEMBERED)
        })
}
