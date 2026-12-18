// SPDX-License-Identifier: Apache-2.0

//! The world's resolvers, as the prober stands for them on the way out
//! (Q-144): a DNS server (RFC 1035) that answers on the addresses a machine
//! names as its upstream resolvers, from the world it is handed.
//!
//! atomos's own, as every simulator of what is outside the image is
//! (CONTRIBUTING §7). It answers as a recursive resolver of the world does:
//! the address of a name the world has, that a name it does not have does not
//! exist, and nothing for a question it has no answer of that type to -- not
//! a guess, and not an answer to every question, which would pass a claim
//! the world would fail.
//!
//! The world is one zone at the root, signed by the machine that runs the
//! test (Q-151, Q-191): a record a line, signatures among them. This daemon
//! holds no key and signs nothing; asked with DNSSEC's bit (RFC 3225), it
//! adds the signatures it was handed, and for a name or a type that is not
//! there the NSEC records that prove it (RFC 4035, 3.1.3). Asked without, it
//! answers as a resolver that knows nothing of DNSSEC.
//!
//! It answers as a resolver of the world is asked: over UDP on port 53, over
//! TCP there too (RFC 7766) -- where an answer too long for a datagram sends
//! a client -- and, where the resolver proves a name, over TLS on port 853
//! (RFC 7858), with the certificate the world's authority signed for the run
//! (Q-150): what a machine asks Quad9 with since its resolvers prove their
//! names by default. On a stream each message is after its length (RFC
//! 1035, 4.2.2; [`atomos_testd::framed`]), a client's messages answered in
//! the order they came, whole up to the 65535 octets a length says, on a
//! thread a connection -- unbounded in number, as a world of one machine
//! under test needs no more; one that says nothing for [`IDLE`] is closed,
//! as a resolver closes one it keeps no longer (RFC 7766, 6.2.3). Every
//! transport is answered by the one [`answer`], from the one zone.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use atomos_cryptography::tls::{Server, Uninterrupted};
use atomos_journal::said;

/// The port DNS is asked on, over UDP and TCP (RFC 1035, 4.2).
const PORT: u16 = 53;

/// The port DNS over TLS is asked on (RFC 7858, 3.1).
const TLS_PORT: u16 = 853;

/// How long a connection may say nothing -- its handshake, a length, the
/// rest of a message, or room for an answer -- before it is closed: longer
/// than any client waits between two questions it sends at once, and short
/// enough that a client gone without a word holds no thread for long.
const IDLE: Duration = Duration::from_secs(10);

/// The header, before the question.
const HEADER: usize = 12;

const CLASS_IN: u16 = 1;
const A: u16 = 1;
const SOA: u16 = 6;
const OPT: u16 = 41;
const RRSIG: u16 = 46;
const NSEC: u16 = 47;

/// Not found, as a response code.
const NXDOMAIN: u8 = 3;

/// Cannot be understood, as a response code.
const FORMERR: u8 = 1;

/// The largest answer sent to a client that did not say it takes more, and
/// to one that did: what DNS over UDP fits in without fragments (RFC 1035;
/// the 2020 DNS flag day's 1232).
const PLAIN: usize = 512;
const EXTENDED: u16 = 1232;

/// A set of records, by its owner and its type.
type Owned = (String, u16);

/// How long the records of a set may be kept, and each one's data.
type Set = (u32, Vec<Vec<u8>>);

/// The world, as the prober is handed it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Zone {
    /// Each owner's sets, by type.
    sets: BTreeMap<Owned, Set>,
    /// The signature over each set, by its owner and the type it covers.
    signatures: BTreeMap<(String, u16), (u32, Vec<u8>)>,
    /// Every owner, in DNSSEC's canonical order.
    owners: Vec<String>,
}

impl Zone {
    /// The zone as the machine that signed it writes it: a record a line,
    /// `<owner> <type> <ttl> <data in hex>`, the owner with its final dot.
    ///
    /// # Errors
    ///
    /// The first line that is no record.
    pub(crate) fn read(text: &str) -> Result<Self, String> {
        let mut zone = Self::default();
        for (index, line) in text
            .lines()
            .enumerate()
            .filter(|(_, line)| !line.is_empty())
        {
            let fields: Vec<&str> = line.split(' ').collect();
            let record = match fields[..] {
                [owner, kind, ttl, data] => kind
                    .parse::<u16>()
                    .ok()
                    .zip(ttl.parse::<u32>().ok())
                    .zip(unhex(data))
                    .map(|((kind, ttl), data)| (owner.to_ascii_lowercase(), kind, ttl, data)),
                _ => None,
            };
            let Some((owner, kind, ttl, data)) = record else {
                return Err(format!(
                    "zone, line {}: a record is its owner, its type, how long it is kept and \
                     its data in hex",
                    index + 1
                ));
            };
            if kind == RRSIG {
                let covered = data
                    .get(..2)
                    .map(|covered| u16::from_be_bytes([covered[0], covered[1]]))
                    .ok_or_else(|| format!("zone, line {}: a signature over nothing", index + 1))?;
                zone.signatures
                    .insert((owner.clone(), covered), (ttl, data));
            } else {
                zone.sets
                    .entry((owner.clone(), kind))
                    .or_insert((ttl, Vec::new()))
                    .1
                    .push(data);
            }
            zone.owners.push(owner);
        }
        zone.owners.sort_by(|a, b| canonical(a, b));
        zone.owners.dedup();
        Ok(zone)
    }

    /// The address the zone gives `name`, where it gives one.
    pub(crate) fn address_of(&self, name: &str) -> Option<Ipv4Addr> {
        let owner = format!("{}.", name.trim_end_matches('.').to_ascii_lowercase());
        self.sets
            .get(&(owner, A))
            .and_then(|(_, data)| data.first())
            .and_then(|address| <[u8; 4]>::try_from(address.as_slice()).ok())
            .map(Ipv4Addr::from)
    }

    /// Whether a record is owned by `name` or by a name under it: a name
    /// with nothing of its own between the root and a name that has
    /// something exists all the same (RFC 4592, 2.2.2).
    fn has(&self, name: &str) -> bool {
        self.owners
            .iter()
            .any(|owner| owner == name || owner.ends_with(&format!(".{name}")) || name == ".")
    }

    /// The NSEC whose span holds `name`: its owner before it and the next
    /// name after it, in canonical order -- the last one's span running past
    /// the end to the first.
    fn covering(&self, name: &str) -> Option<&str> {
        self.owners
            .iter()
            .rev()
            .find(|owner| canonical(owner, name) == Ordering::Less)
            .or_else(|| self.owners.last())
            .map(String::as_str)
    }
}

/// What an answer is carried in, and so how long it may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Carried {
    /// A datagram: as long as the client said it takes, and at most what
    /// fits without fragments, the 1232 octets the answer's own EDNS says --
    /// truncated beyond, for it to ask again over TCP.
    Datagram,
    /// A stream, TCP's or TLS's: as long as a length can say (RFC 7766, 8),
    /// truncated only beyond that.
    Stream,
}

/// The answer to a query, carried as `carried`, or `None` for a message that
/// is no query at all.
pub(crate) fn answer(query: &[u8], zone: &Zone, carried: Carried) -> Option<Vec<u8>> {
    if query.len() < HEADER || query[2] & 0x80 != 0 {
        return None;
    }
    let questions = u16::from_be_bytes([query[4], query[5]]);
    let parsed = (questions == 1).then(|| question(query)).flatten();

    let mut reply = query[..HEADER].to_vec();
    // A response, the query's opcode and its wish for recursion, recursion
    // available: what a recursive resolver of the world says.
    reply[2] = 0x80 | (query[2] & 0x79);
    reply[3] = 0x80;
    reply[4..12].fill(0);
    let Some((name, kind, class, end)) = parsed else {
        reply[3] |= FORMERR;
        return Some(reply);
    };
    reply[5] = 1;
    reply.extend_from_slice(&query[HEADER..end]);
    let extended = extension(query, end);
    let signed = extended.is_some_and(|(_, signed)| signed);

    let mut answers: Vec<(String, u16)> = Vec::new();
    let mut authority: Vec<(String, u16)> = Vec::new();
    if class == CLASS_IN && zone.sets.contains_key(&(name.clone(), kind)) {
        answers.push((name.clone(), kind));
    } else if zone.has(&name) {
        // There, and nothing of that type: the zone's SOA, which says how
        // long to remember that (RFC 2308), and -- signed -- the NSEC that
        // lists what the name has, or that holds a name with nothing of its
        // own.
        authority.push((".".to_owned(), SOA));
        if signed {
            let nsec = if zone.owners.contains(&name) {
                Some(name.clone())
            } else {
                zone.covering(&name).map(str::to_owned)
            };
            authority.extend(nsec.map(|owner| (owner, NSEC)));
        }
    } else {
        // Not there: and -- signed -- the NSEC whose span holds it, and the
        // one that holds the wildcard of the name closest above it that is,
        // which shows nothing stood in for it.
        reply[3] |= NXDOMAIN;
        authority.push((".".to_owned(), SOA));
        if signed {
            let mut above = name.as_str();
            while !zone.has(above) {
                above = above.split_once('.').map_or(".", |(_, rest)| rest);
                if above.is_empty() {
                    above = ".";
                }
            }
            let wildcard = if above == "." {
                "*.".to_owned()
            } else {
                format!("*.{above}")
            };
            for held in [&name, &wildcard] {
                if let Some(owner) = zone.covering(held)
                    && !authority.contains(&(owner.to_owned(), NSEC))
                {
                    authority.push((owner.to_owned(), NSEC));
                }
            }
        }
    }

    let mut count = |sets: &[(String, u16)]| -> u16 {
        let mut records = 0u16;
        for (owner, kind) in sets {
            if let Some((ttl, set)) = zone.sets.get(&(owner.clone(), *kind)) {
                for data in set {
                    record(&mut reply, owner, *kind, *ttl, data);
                    records += 1;
                }
                if signed
                    && let Some((ttl, signature)) = zone.signatures.get(&(owner.clone(), *kind))
                {
                    record(&mut reply, owner, RRSIG, *ttl, signature);
                    records += 1;
                }
            }
        }
        records
    };
    let answered = count(&answers);
    let authorities = count(&authority);
    reply[6..8].copy_from_slice(&answered.to_be_bytes());
    reply[8..10].copy_from_slice(&authorities.to_be_bytes());
    if extended.is_some() {
        // EDNS again (RFC 6891): this much over UDP, and DNSSEC's bit as it
        // was asked.
        reply.push(0);
        reply.extend_from_slice(&OPT.to_be_bytes());
        reply.extend_from_slice(&EXTENDED.to_be_bytes());
        reply.extend_from_slice(&[0, 0, if signed { 0x80 } else { 0 }, 0, 0, 0]);
        reply[11] = 1;
    }
    // Longer than the client takes: the question alone, and that there was
    // more, for it to ask again over TCP.
    let room = match carried {
        Carried::Datagram => {
            extended.map_or(PLAIN, |(size, _)| usize::from(size.clamp(512, EXTENDED)))
        }
        Carried::Stream => atomos_testd::framed::LONGEST,
    };
    if reply.len() > room {
        reply.truncate(end);
        reply[2] |= 0x02;
        reply[6..12].fill(0);
    }
    Some(reply)
}

/// One record, as the wire carries it: the owner uncompressed.
fn record(reply: &mut Vec<u8>, owner: &str, kind: u16, ttl: u32, data: &[u8]) {
    reply.extend_from_slice(&wire(owner));
    reply.extend_from_slice(&kind.to_be_bytes());
    reply.extend_from_slice(&CLASS_IN.to_be_bytes());
    reply.extend_from_slice(&ttl.to_be_bytes());
    reply.extend_from_slice(&u16::try_from(data.len()).unwrap_or(u16::MAX).to_be_bytes());
    reply.extend_from_slice(data);
}

/// The question of a query: its name, lower case and with its final dot,
/// its type and class, and where it ends.
fn question(query: &[u8]) -> Option<(String, u16, u16, usize)> {
    let mut labels = Vec::new();
    let mut at = HEADER;
    loop {
        let length = usize::from(*query.get(at)?);
        at += 1;
        if length == 0 {
            break;
        }
        // A pointer, or a label longer than a label may be: no question a
        // client sends.
        if length > 63 {
            return None;
        }
        labels.push(String::from_utf8(query.get(at..at + length)?.to_vec()).ok()?);
        at += length;
    }
    let kind = u16::from_be_bytes(query.get(at..at + 2)?.try_into().ok()?);
    let class = u16::from_be_bytes(query.get(at + 2..at + 4)?.try_into().ok()?);
    // With its final dot, as the zone writes owners: the root is `.`.
    let name = format!("{}.", labels.join(".").to_ascii_lowercase());
    Some((name, kind, class, at + 4))
}

/// What the query says of EDNS (RFC 6891), where it says anything: how much
/// it takes over UDP, and whether it asks for DNSSEC's records. Its OPT is
/// the one record past the question, owned by the root.
fn extension(query: &[u8], end: usize) -> Option<(u16, bool)> {
    let additional = u16::from_be_bytes([query[10], query[11]]);
    let opt = query.get(end..end + 11)?;
    (additional == 1 && opt[0] == 0 && u16::from_be_bytes([opt[1], opt[2]]) == OPT)
        .then(|| (u16::from_be_bytes([opt[3], opt[4]]), opt[7] & 0x80 != 0))
}

/// A name as the wire carries it: its labels, each after its length, and the
/// empty label of the root last.
pub(crate) fn wire(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.split('.').filter(|label| !label.is_empty()) {
        out.push(u8::try_from(label.len()).unwrap_or(u8::MAX));
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

/// Two names in DNSSEC's canonical order (RFC 4034, 6.1): label by label
/// from the root, each compared in lower case as bytes, the shorter name
/// first where one ends.
fn canonical(a: &str, b: &str) -> Ordering {
    let labels = |name: &str| -> Vec<Vec<u8>> {
        name.split('.')
            .filter(|label| !label.is_empty())
            .rev()
            .map(|label| label.to_ascii_lowercase().into_bytes())
            .collect()
    };
    labels(a).cmp(&labels(b))
}

/// Hex, two digits a byte, as the signer writes data.
pub(crate) fn unhex(text: &str) -> Option<Vec<u8>> {
    text.len()
        .is_multiple_of(2)
        .then(|| {
            (0..text.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
                .collect()
        })
        .flatten()
}

/// Where a resolver answers: DNS's port, over UDP and TCP, and DNS over
/// TLS's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Ports {
    plain: u16,
    tls: u16,
}

/// The ports a resolver of the world answers on (RFC 1035, 4.2; RFC 7858,
/// 3.1).
const PORTS: Ports = Ports {
    plain: PORT,
    tls: TLS_PORT,
};

/// The sockets a resolver answers on, had: a datagram socket and a
/// listener on DNS's port, and over TLS a listener and the server.
struct Listening {
    address: Ipv4Addr,
    ports: Ports,
    datagrams: UdpSocket,
    streams: TcpListener,
    tls: Option<(TcpListener, Server)>,
}

/// Answer at `address`, from the world in `zone`, until stopped: over UDP
/// and TCP on port 53, and -- `certified`, the certificate the world's
/// authority signed and its key, PEM, each a file -- over TLS on port 853.
/// The certificate is read, and every socket had, before anything is
/// answered.
///
/// # Errors
///
/// The world, the certificate or its key could not be read, or an address
/// or a port could not be had.
pub(crate) fn serve(
    address: Ipv4Addr,
    zone: &str,
    certified: Option<(&Path, &Path)>,
) -> Result<(), String> {
    let zone = Arc::new(Zone::read(zone)?);
    let server = certified.map(presented).transpose()?;
    answering(bound(address, PORTS, server)?, &zone)
}

/// The server over TLS, presenting the certificate and its key in the
/// files named.
fn presented((certificate, key): (&Path, &Path)) -> Result<Server, String> {
    let pem = |path: &Path| {
        std::fs::read(path).map_err(|error| format!("{}: {}", path.display(), said(&error)))
    };
    Server::presenting(&pem(certificate)?, &pem(key)?).map_err(|error| {
        format!(
            "the world's certificate, {}: {}",
            certificate.display(),
            said(&error)
        )
    })
}

/// Every socket a resolver at `address` answers on, had at `ports` --
/// over TLS too, where `server` is given -- or the first that could not be,
/// said with its port and transport.
fn bound(address: Ipv4Addr, ports: Ports, server: Option<Server>) -> Result<Listening, String> {
    let refused = |port: u16, transport: &str, error: &std::io::Error| {
        format!("{address}:{port}/{transport}: {}", said(error))
    };
    let datagrams = UdpSocket::bind((address, ports.plain))
        .map_err(|error| refused(ports.plain, "udp", &error))?;
    let streams = TcpListener::bind((address, ports.plain))
        .map_err(|error| refused(ports.plain, "tcp", &error))?;
    let tls = server
        .map(|server| {
            TcpListener::bind((address, ports.tls))
                .map(|listener| (listener, server))
                .map_err(|error| refused(ports.tls, "tcp", &error))
        })
        .transpose()?;
    Ok(Listening {
        address,
        ports,
        datagrams,
        streams,
        tls,
    })
}

/// Every query `listening` is asked answered from `zone`, until stopped:
/// each stream's connections on threads of their own, the datagrams here.
///
/// # Errors
///
/// The datagram socket could not be read.
fn answering(listening: Listening, zone: &Arc<Zone>) -> Result<(), String> {
    let Listening {
        address,
        ports,
        datagrams,
        streams,
        tls,
    } = listening;
    let answered = Arc::clone(zone);
    std::thread::spawn(move || {
        conversing(
            &streams,
            &format!("{address}:{}", ports.plain),
            &answered,
            None,
        );
    });
    if let Some((listener, server)) = tls {
        let answered = Arc::clone(zone);
        let server = Arc::new(server);
        std::thread::spawn(move || {
            conversing(
                &listener,
                &format!("{address}:{}", ports.tls),
                &answered,
                Some(&server),
            );
        });
    }
    let mut query = [0u8; 4096];
    loop {
        let (length, from) = datagrams
            .recv_from(&mut query)
            .map_err(|error| format!("reading: {}", said(&error)))?;
        if let Some(reply) = answer(&query[..length], zone, Carried::Datagram) {
            let _ = datagrams.send_to(&reply, from);
        }
    }
}

/// Each connection `listener` accepts conversed with on a thread of its own
/// -- over TLS where `server` is given -- for as long as they come: one that
/// could not be accepted waited out and said, as every server of atomos's
/// waits it out ([`atomos_journal::accepting`]).
fn conversing(
    listener: &TcpListener,
    socket: &str,
    zone: &Arc<Zone>,
    server: Option<&Arc<Server>>,
) {
    atomos_journal::accepting::serve(
        listener.incoming(),
        socket,
        |stream| {
            let (zone, server) = (Arc::clone(zone), server.map(Arc::clone));
            std::thread::spawn(move || {
                let stream = Uninterrupted::new(stream, IDLE);
                let _ = match server {
                    None => conversation(stream, &zone),
                    Some(server) => server
                        .accept(stream)
                        .map_err(|error| std::io::Error::other(said(&error)))
                        .and_then(|mut tls| {
                            let ended = conversation(&mut tls, &zone);
                            tls.close();
                            ended
                        }),
                };
            });
        },
        std::thread::sleep,
        crate::say,
    );
}

/// One client's queries on `stream`, each after its length, answered in the
/// order they came, until it stops, says nothing for [`IDLE`], or sends
/// what is no query.
///
/// # Errors
///
/// The stream was cut within a message, or could not be read or written.
fn conversation(mut stream: impl Read + Write, zone: &Zone) -> std::io::Result<()> {
    while let Some(query) = atomos_testd::framed::read(&mut stream)? {
        let Some(reply) = answer(&query, zone, Carried::Stream) else {
            return Ok(());
        };
        atomos_testd::framed::write(&mut stream, &reply)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::io::Write as _;
    use std::sync::Arc;

    use atomos_cryptography::tls::{Server, Uninterrupted};
    use atomos_testkit::listening::{self, Transport};
    use atomos_testkit::timeout::Timeout;

    use super::{Carried, Zone, answer, serve};

    /// The world as `atomos test` signs it.
    fn world() -> (Zone, String) {
        let world =
            atomos_engine::world::signed(std::time::SystemTime::now(), &[]).expect("signed");
        (Zone::read(&world.zone).expect("read"), world.anchor)
    }

    /// A query for one name, of one type, with recursion wished for -- and,
    /// `signed`, EDNS's record asking for DNSSEC's.
    fn query(name: &str, kind: u16, signed: bool) -> Vec<u8> {
        let mut query = vec![
            0x12,
            0x34,
            0x01,
            0x00,
            0,
            1,
            0,
            0,
            0,
            0,
            0,
            u8::from(signed),
        ];
        for label in name.split('.').filter(|label| !label.is_empty()) {
            query.push(u8::try_from(label.len()).expect("short"));
            query.extend_from_slice(label.as_bytes());
        }
        query.push(0);
        query.extend_from_slice(&kind.to_be_bytes());
        query.extend_from_slice(&1u16.to_be_bytes());
        if signed {
            query.extend_from_slice(&[0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0]);
        }
        query
    }

    /// The types of the records in a reply's answer and authority sections,
    /// in order.
    fn types(reply: &[u8], question: usize) -> Vec<u16> {
        let records = usize::from(u16::from_be_bytes([reply[6], reply[7]]))
            + usize::from(u16::from_be_bytes([reply[8], reply[9]]));
        let mut at = question;
        let mut out = Vec::new();
        for _ in 0..records {
            while reply[at] != 0 {
                at += usize::from(reply[at]) + 1;
            }
            at += 1;
            out.push(u16::from_be_bytes([reply[at], reply[at + 1]]));
            let length = usize::from(u16::from_be_bytes([reply[at + 8], reply[at + 9]]));
            at += 10 + length;
        }
        out
    }

    #[test]
    fn a_world_served_where_this_machine_has_no_address_says_why_it_cannot() {
        // 192.0.2.1 is TEST-NET-1 (RFC 5737): no machine has it.
        let world =
            atomos_engine::world::signed(std::time::SystemTime::now(), &[]).expect("signed");
        let why = serve(std::net::Ipv4Addr::new(192, 0, 2, 1), &world.zone, None)
            .expect_err("no address to bind");
        assert!(
            why.starts_with("192.0.2.1:53/udp: ") && why.ends_with("(os error 99)"),
            "{why}"
        );
    }

    #[test]
    fn a_name_the_world_knows_is_answered_with_its_address() {
        let (zone, _) = world();
        let asked = query("A.Root-Servers.NET", 1, false);
        let reply = answer(&asked, &zone, Carried::Datagram).expect("an answer");
        assert_eq!(&reply[..2], &[0x12, 0x34], "the query's id");
        assert_eq!(reply[2] & 0x80, 0x80, "a response");
        assert_eq!(reply[2] & 0x01, 0x01, "recursion as it was wished for");
        assert_eq!(reply[3], 0x80, "recursion available, no error");
        assert_eq!(&reply[4..8], &[0, 1, 0, 1], "one question, one answer");
        assert_eq!(
            &reply[12..asked.len()],
            &asked[12..],
            "the question as it was asked"
        );
        assert_eq!(&reply[reply.len() - 4..], &[198, 41, 0, 4]);
    }

    #[test]
    fn the_world_answers_the_rebinding_name_with_a_private_address() {
        let (zone, _) = world();
        let reply = answer(
            &query("rebinding.example", 1, false),
            &zone,
            Carried::Datagram,
        )
        .expect("an answer");
        assert_eq!(&reply[6..8], &[0, 1], "one answer");
        assert_eq!(&reply[reply.len() - 4..], &[192, 168, 1, 5]);
    }

    #[test]
    fn a_name_the_world_does_not_know_does_not_exist_and_how_long_to_remember() {
        let (zone, _) = world();
        let asked = query("nowhere.invalid", 1, false);
        let reply = answer(&asked, &zone, Carried::Datagram).expect("an answer");
        assert_eq!(reply[3] & 0x0f, 3, "NXDOMAIN");
        assert_eq!(&reply[6..8], &[0, 0], "and no answer");
        assert_eq!(types(&reply, asked.len()), [6], "the zone's SOA alone");
    }

    #[test]
    fn a_known_name_asked_of_another_type_gets_no_answer_and_no_error() {
        // Asked for its IPv6 address, which is not this simulator's to make up.
        let (zone, _) = world();
        let reply = answer(
            &query("a.root-servers.net", 28, false),
            &zone,
            Carried::Datagram,
        )
        .expect("an answer");
        assert_eq!(reply[3] & 0x0f, 0);
        assert_eq!(&reply[6..8], &[0, 0]);
        // And a name with nothing of its own, above one that has: there.
        let reply = answer(&query("net", 1, false), &zone, Carried::Datagram).expect("an answer");
        assert_eq!(reply[3] & 0x0f, 0, "no error for a name above a name");
    }

    #[test]
    fn asked_for_dnssec_every_answer_is_signed_and_every_absence_proven() {
        let (zone, _) = world();
        let types_of = |name: &str, kind: u16| {
            let asked = query(name, kind, true);
            let reply = answer(&asked, &zone, Carried::Datagram).expect("an answer");
            (reply[3] & 0x0f, types(&reply, asked.len() - 11))
        };
        // An address and its signature.
        assert_eq!(types_of("a.root-servers.net", 1), (0, vec![1, 46]));
        // The key, signed by itself.
        assert_eq!(types_of(".", 48), (0, vec![48, 46]));
        // Not there: the SOA, the NSEC around the name and the one around
        // the wildcard, each signed.
        assert_eq!(
            types_of("nowhere.invalid", 1),
            (3, vec![6, 46, 47, 46, 47, 46])
        );
        // There, without that type: the SOA, and the name's own NSEC.
        assert_eq!(types_of("a.root-servers.net", 28), (0, vec![6, 46, 47, 46]));
        // A name with nothing of its own, above one with something: the NSEC
        // whose span holds it, which ends in a name under it.
        assert_eq!(types_of("root-servers.net", 1), (0, vec![6, 46, 47, 46]));
    }

    #[test]
    fn what_is_no_query_is_not_answered_and_what_cannot_be_read_says_so() {
        let (zone, _) = world();
        let mut response = query("a.root-servers.net", 1, false);
        response[2] |= 0x80;
        assert_eq!(
            answer(&response, &zone, Carried::Datagram),
            None,
            "a response is not asked"
        );
        assert_eq!(
            answer(&[0x12, 0x34], &zone, Carried::Datagram),
            None,
            "nor is half a header"
        );
        let mut truncated = query("a.root-servers.net", 1, false);
        truncated.truncate(20);
        let reply = answer(&truncated, &zone, Carried::Datagram).expect("an answer");
        assert_eq!(reply[3] & 0x0f, 1, "FORMERR");
        let mut two = query("a.root-servers.net", 1, false);
        two[5] = 2;
        assert_eq!(
            answer(&two, &zone, Carried::Datagram).expect("an answer")[3] & 0x0f,
            1,
            "two questions are one too many"
        );
    }

    #[test]
    fn an_answer_too_long_for_a_datagram_is_truncated_there_and_whole_on_a_stream() {
        // A name with a hundred addresses: 2700 octets of answer, longer
        // than the 512 a client without EDNS takes, and than the 1232 a
        // datagram carries without fragments.
        let zone = Zone::read(&(1..=100_u8).fold(String::new(), |mut zone, last| {
            // 198.51.100.<last>, TEST-NET-2 (RFC 5737).
            let _ = writeln!(zone, "many.example. 1 3600 c63364{last:02x}");
            zone
        }))
        .expect("read");
        // And one that says it takes 4096: held to what fits without
        // fragments all the same.
        let mut greedy = query("many.example", 1, true);
        let at = greedy.len() - 8;
        greedy[at..at + 2].copy_from_slice(&4096_u16.to_be_bytes());
        for asked in [
            query("many.example", 1, false),
            query("many.example", 1, true),
            greedy,
        ] {
            let datagram = answer(&asked, &zone, Carried::Datagram).expect("an answer");
            assert_eq!(datagram[2] & 0x02, 0x02, "truncated, to be asked over TCP");
            assert_eq!(&datagram[6..12], &[0; 6], "and nothing but the question");
            let streamed = answer(&asked, &zone, Carried::Stream).expect("an answer");
            assert_eq!(streamed[2] & 0x02, 0, "whole");
            assert_eq!(&streamed[6..8], &[0, 100], "every address");
            assert!(streamed.len() > 2700, "{}", streamed.len());
        }
    }

    /// The world's resolver conversing on a port of the loopback's, which
    /// the test binds and holds (§5d rule 37) -- over TLS, where `server`
    /// is given: the port.
    fn conversed(zone: Zone, server: Option<Server>) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let (zone, server) = (Arc::new(zone), server.map(Arc::new));
        std::thread::spawn(move || {
            super::conversing(&listener, "127.0.0.1", &zone, server.as_ref());
        });
        port
    }

    /// A connection to the loopback's `port`, given its time a step.
    fn connected(port: u16) -> Uninterrupted<std::net::TcpStream> {
        let stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connected");
        Uninterrupted::new(stream, Timeout::Answer.duration())
    }

    #[test]
    fn queries_sent_at_once_over_tcp_are_answered_whole_and_in_the_order_they_came() {
        let (zone, _) = world();
        let first = query("a.root-servers.net", 1, false);
        let mut second = query("nowhere.invalid", 1, true);
        second[..2].copy_from_slice(&[0x56, 0x78]);
        let port = conversed(zone.clone(), None);
        let mut client = connected(port);
        // Both in one write, as a client that pipelines sends them.
        let mut both = Vec::new();
        atomos_testd::framed::write(&mut both, &first).expect("framed");
        atomos_testd::framed::write(&mut both, &second).expect("framed");
        client.write_all(&both).expect("asked");
        for asked in [&first, &second] {
            let reply = atomos_testd::framed::read(&mut client)
                .expect("read")
                .expect("an answer");
            assert_eq!(
                Some(reply),
                answer(asked, &zone, Carried::Stream),
                "{:02x?}",
                &asked[..2]
            );
        }
        // What is no query ends the conversation; the server says nothing.
        let mut response = query("a.root-servers.net", 1, false);
        response[2] |= 0x80;
        atomos_testd::framed::write(&mut client, &response).expect("sent");
        assert_eq!(
            atomos_testd::framed::read(&mut client).expect("closed"),
            None
        );
    }

    /// The world signed for a run whose resolvers prove `proven`: its zone,
    /// a server presenting its certificate, and its authority, PEM.
    fn certified_for(proven: &str) -> (Zone, Server, String) {
        let world = atomos_engine::world::signed_naming(
            std::time::SystemTime::now(),
            &[],
            &[],
            &[proven.to_owned()],
        )
        .expect("signed");
        let key = world
            .clock
            .find("-----BEGIN PRIVATE KEY-----")
            .expect("its key after it");
        let server = Server::presenting(
            &world.clock.as_bytes()[..key],
            &world.clock.as_bytes()[key..],
        )
        .expect("a server");
        (
            Zone::read(&world.zone).expect("read"),
            server,
            atomos_engine::world::authority().expect("the world's authority"),
        )
    }

    #[test]
    fn a_resolver_over_tls_proves_its_name_by_the_world_s_authority_and_answers_as_over_udp() {
        // RFC 7858: Quad9's name, proven at its address's port 853 by the
        // certificate the world's authority signed, which a client trusting
        // that authority alone takes; the query inside, framed as over TCP.
        let (zone, server, authority) = certified_for("dns.quad9.net");
        let port = conversed(zone.clone(), Some(server));
        let client = atomos_cryptography::tls::Client::trusting_only(authority.as_bytes())
            .expect("a client");
        let mut tls = client
            .connect("dns.quad9.net", connected(port))
            .expect("the world's resolver, proven");
        let asked = query("a.root-servers.net", 1, true);
        atomos_testd::framed::write(&mut tls, &asked).expect("asked");
        let reply = atomos_testd::framed::read(&mut tls)
            .expect("read")
            .expect("an answer");
        assert_eq!(Some(reply), answer(&asked, &zone, Carried::Stream));
        tls.close();
        // Asked to prove another resolver's name, it cannot.
        let refused = client
            .connect("dns.google", connected(port))
            .expect_err("another name")
            .to_string();
        assert!(refused.contains("certificate verify failed"), "{refused}");
        // And a client that speaks no TLS is answered nothing.
        let mut plain = connected(port);
        atomos_testd::framed::write(&mut plain, &asked).expect("asked");
        let unanswered = atomos_testd::framed::read(&mut plain);
        assert!(
            !matches!(unanswered, Ok(Some(_))),
            "a plain query over TLS's port: {unanswered:?}"
        );
    }

    /// Ports of the loopback found free: DNS's, over UDP and TCP both,
    /// and DNS over TLS's (`listening::candidate`, the one place a test
    /// finds one).
    fn candidates() -> super::Ports {
        super::Ports {
            plain: listening::candidate(Transport::Udp),
            tls: listening::candidate(Transport::Tcp),
        }
    }

    /// The world's resolver had on the loopback at ports of its own -- over
    /// TLS as well, certified for `proven` -- and answering on a thread: the
    /// ports, the zone and the world's authority. Found ports are asked
    /// again until every socket is had (a candidate is never a
    /// reservation).
    fn answering_on_the_loopback(proven: &str) -> (super::Ports, Zone, String) {
        let until = std::time::Instant::now() + Timeout::Start.duration();
        loop {
            let (zone, server, authority) = certified_for(proven);
            let ports = candidates();
            match super::bound(std::net::Ipv4Addr::LOCALHOST, ports, Some(server)) {
                Ok(listening) => {
                    let answered = Arc::new(zone.clone());
                    std::thread::spawn(move || super::answering(listening, &answered));
                    return (ports, zone, authority);
                }
                Err(why) => assert!(std::time::Instant::now() < until, "{why}"),
            }
        }
    }

    #[test]
    fn a_resolver_answers_over_udp_tcp_and_tls_from_one_zone_as_one_answer() {
        let (ports, zone, authority) = answering_on_the_loopback("dns.quad9.net");
        let asked = query("a.root-servers.net", 1, true);
        let expected = answer(&asked, &zone, Carried::Datagram);
        // A datagram, answered to where it came from.
        let client = std::net::UdpSocket::bind("127.0.0.1:0").expect("a socket");
        client
            .send_to(&asked, ("127.0.0.1", ports.plain))
            .expect("asked");
        let mut reply = [0_u8; 4096];
        let length = Uninterrupted::new(&client, Timeout::Answer.duration())
            .received(|socket| socket.recv(&mut reply))
            .expect("an answer");
        assert_eq!(Some(reply[..length].to_vec()), expected, "over UDP");
        // A stream on the same port.
        let mut plain = connected(ports.plain);
        atomos_testd::framed::write(&mut plain, &asked).expect("asked");
        assert_eq!(
            atomos_testd::framed::read(&mut plain).expect("read"),
            expected,
            "over TCP"
        );
        // And over TLS on the other, proving the name.
        let mut tls = atomos_cryptography::tls::Client::trusting_only(authority.as_bytes())
            .expect("a client")
            .connect("dns.quad9.net", connected(ports.tls))
            .expect("proven");
        atomos_testd::framed::write(&mut tls, &asked).expect("asked");
        assert_eq!(
            atomos_testd::framed::read(&mut tls).expect("read"),
            expected,
            "over TLS"
        );
    }

    #[test]
    fn a_port_another_holds_is_said_with_its_transport_and_nothing_is_answered() {
        // DNS's port over TCP held by another: the datagram socket is had,
        // the listener is not, and the resolver says which.
        let held = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let taken = held.local_addr().expect("its address").port();
        let until = std::time::Instant::now() + Timeout::Start.duration();
        let refused = loop {
            let ports = super::Ports {
                plain: taken,
                tls: listening::candidate(Transport::Tcp),
            };
            match super::bound(std::net::Ipv4Addr::LOCALHOST, ports, None) {
                Err(why) if why.contains("/udp: ") && std::time::Instant::now() < until => {}
                other => break other.map(|_| ()),
            }
        };
        let why = refused.expect_err("its port over TCP is another's");
        assert!(
            why.starts_with(&format!("127.0.0.1:{taken}/tcp: ")),
            "{why}"
        );
        // DNS over TLS's port held by another: said so, as the TLS port.
        let refused = loop {
            let ports = super::Ports {
                plain: listening::candidate(Transport::Udp),
                tls: taken,
            };
            let (_, server, _) = certified_for("dns.quad9.net");
            match super::bound(std::net::Ipv4Addr::LOCALHOST, ports, Some(server)) {
                Err(why)
                    if !why.contains(&format!(":{taken}/"))
                        && std::time::Instant::now() < until => {}
                other => break other.map(|_| ()),
            }
        };
        let why = refused.expect_err("its port over TLS is another's");
        assert!(
            why.starts_with(&format!("127.0.0.1:{taken}/tcp: ")),
            "{why}"
        );
        drop(held);
    }

    #[test]
    fn a_world_served_with_a_certificate_it_cannot_read_says_why_before_it_binds() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-testd-certified-")
            .tempdir()
            .expect("a directory of the test's own");
        let (certificate, key) = (
            temporary.path().join("c.pem"),
            temporary.path().join("k.pem"),
        );
        let world =
            atomos_engine::world::signed(std::time::SystemTime::now(), &[]).expect("signed");
        // Port 53 of an address this machine has not: never reached, the
        // certificate refused first.
        let address = std::net::Ipv4Addr::new(192, 0, 2, 1);
        let why = serve(address, &world.zone, Some((&certificate, &key))).expect_err("none");
        assert!(
            why.starts_with(&format!("{}: ", certificate.display()))
                && why.ends_with("(os error 2)"),
            "{why}"
        );
        std::fs::write(&certificate, "no certificate").expect("written");
        std::fs::write(&key, "no key").expect("written");
        let why = serve(address, &world.zone, Some((&certificate, &key))).expect_err("none");
        assert!(
            why.starts_with(&format!(
                "the world's certificate, {}: ",
                certificate.display()
            )),
            "{why}"
        );
        // A zone that is none, before either.
        assert_eq!(
            serve(address, "nothing\n", None),
            Err(
                "zone, line 1: a record is its owner, its type, how long it is kept and its \
                 data in hex"
                    .to_owned()
            )
        );
    }

    #[test]
    fn a_zone_that_is_no_zone_is_refused_by_its_line() {
        for (text, line) in [
            (". 6 3600\n", 1),
            (". 6 3600 nothex\n", 1),
            (". 6 3600 00\n. 46 3600 00\n", 2),
        ] {
            let why = Zone::read(text).expect_err(text);
            assert!(why.contains(&format!("line {line}")), "{text}: {why}");
        }
    }

    /// The world served on the loopback, at a port of its own, on a thread.
    fn served(zone: Zone) -> u16 {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("a port");
        let port = socket.local_addr().expect("its address").port();
        std::thread::spawn(move || {
            let mut query = [0u8; 4096];
            while let Ok((length, from)) = socket.recv_from(&mut query) {
                if let Some(reply) = answer(&query[..length], &zone, Carried::Datagram) {
                    let _ = socket.send_to(&reply, from);
                }
            }
        });
        port
    }

    #[test]
    #[ignore = "an oracle: needs BIND's delv, and the mechanism stage runs it"]
    fn delv_validates_what_the_world_answers_and_what_it_denies() {
        // BIND's validating lookup, trusting the run's key and nothing else:
        // an address, a name that is not there, a type a name does not have
        // and a name above a name, each proven.
        let world =
            atomos_engine::world::signed(std::time::SystemTime::now(), &[]).expect("signed");
        let port = served(Zone::read(&world.zone).expect("read"));
        // The anchor as BIND writes one: the key itself, from the zone --
        // its flags, protocol and algorithm, and the key in quotes.
        let key: Vec<&str> = world
            .master
            .lines()
            .find(|line| line.contains("\tDNSKEY\t"))
            .and_then(|line| line.rsplit('\t').next())
            .expect("the key")
            .split(' ')
            .collect();
        let [flags, protocol, algorithm, public] = key[..] else {
            panic!("a key is four fields: {key:?}");
        };
        let temporary = tempfile::Builder::new()
            .prefix("atomos-anchors-")
            .tempdir()
            .expect("a directory of the test's own");
        let anchors = temporary.path().join("anchors");
        std::fs::write(
            &anchors,
            format!(
                "trust-anchors {{ . static-key {flags} {protocol} {algorithm} \"{public}\"; }};\n"
            ),
        )
        .expect("a writable temporary directory");
        // The bogus name, whose signature was broken on the way, is not.
        let out = std::process::Command::new("delv")
            .args(["@127.0.0.1", "-p", &port.to_string(), "-a"])
            .arg(&anchors)
            .args(["+root=.", atomos_engine::world::BOGUS, "A"])
            .output()
            .expect("delv runs");
        let printed = String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr);
        assert!(
            !printed.contains("fully validated") && printed.contains("resolution failed"),
            "{printed}"
        );
        for (name, kind, said) in [
            ("a.root-servers.net", "A", "; fully validated"),
            ("rebinding.example", "A", "; fully validated"),
            (
                "nowhere.invalid",
                "A",
                "; negative response, fully validated",
            ),
            (
                "a.root-servers.net",
                "AAAA",
                "; negative response, fully validated",
            ),
            (
                "root-servers.net",
                "A",
                "; negative response, fully validated",
            ),
        ] {
            let out = std::process::Command::new("delv")
                .arg("@127.0.0.1")
                .args(["-p", &port.to_string(), "-a"])
                .arg(&anchors)
                .args(["+root=.", name, kind])
                .output()
                .expect("delv runs; the mechanism stage checks that it is installed");
            let printed = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            assert!(printed.contains(said), "{name} {kind}: {printed}");
        }
        // And trusting another key, nothing is.
        let other = atomos_engine::world::signed_by(&[7; 32], std::time::SystemTime::now())
            .expect("signed");
        let theirs = other
            .master
            .lines()
            .find(|line| line.contains("\tDNSKEY\t"))
            .and_then(|line| line.rsplit(' ').next())
            .expect("their key");
        std::fs::write(
            &anchors,
            format!("trust-anchors {{ . static-key 257 3 15 \"{theirs}\"; }};\n"),
        )
        .expect("a writable temporary directory");
        let out = std::process::Command::new("delv")
            .args(["@127.0.0.1", "-p", &port.to_string(), "-a"])
            .arg(&anchors)
            .args(["+root=.", "a.root-servers.net", "A"])
            .output()
            .expect("delv runs");
        let printed = String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr);
        assert!(!printed.contains("fully validated"), "{printed}");
    }

    /// Unbound as every machine runs it -- on the configuration the unbound
    /// module writes, validating, and refusing an answer that rebinds a name
    /// to a private network -- told `told` after it, a fragment of Unbound's
    /// configuration: the anchor it trusts beside the root's keys, and what
    /// a breaker tells it, if anything -- on `port` of the loopback,
    /// forwarding to the world on `upstream`. As the
    /// image's Unbound, laid over this machine's (decision 0077), as root of
    /// a user and mount namespace of its own, which is the user who runs the
    /// test, and which Unbound keeps to rather than becoming one it is
    /// refused. What the namespace needs beside the module's configuration
    /// is a fragment of its own, beside it where a test image's test world
    /// is: its port, its user, and the world on the loopback, which a
    /// machine's resolver asks nowhere else -- and a port it shares with no
    /// later socket (`so-reuseport: no`), so that the proof of whose the port
    /// is holds for as long as it listens. Its files written in `at`.
    fn validating(
        at: &std::path::Path,
        port: u16,
        upstream: u16,
        told: &str,
    ) -> std::process::Child {
        let configuration = at.join(format!("unbound-{port}"));
        std::fs::create_dir_all(configuration.join("atomos.d"))
            .expect("a writable temporary directory");
        std::fs::write(
            configuration.join("unbound.conf"),
            atomos_modules::unbound::configuration(&atomos_modules::unbound::Upstream {
                resolvers: vec![format!("127.0.0.1@{upstream}")],
                tls: None,
                refuse_rebinding: true,
                validate: true,
                protected: true,
            }),
        )
        .expect("a writable temporary directory");
        std::fs::write(
            configuration.join("atomos.d/90-contained.conf"),
            format!(
                "{told}server:\n    port: {port}\n    username: \"\"\n    pidfile: \"\"\n    \
                 use-syslog: no\n    do-not-query-localhost: no\n    so-reuseport: no\n"
            ),
        )
        .expect("a writable temporary directory");
        std::process::Command::new("unshare")
            .args(["--user", "--map-root-user", "--mount", "sh", "-c"])
            .arg(format!(
                "{}; mount --bind {} /etc/unbound && mount -t tmpfs tmpfs /run && mkdir \
                 /run/unbound && exec /usr/sbin/unbound -d",
                atomos_testkit::oracle::laid_over(),
                configuration.display()
            ))
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("unshare runs; the mechanism stage checks that it is installed")
    }

    /// What `dig` says when it asks the resolver on `port` for `query` -- a
    /// name, after the options it is asked with, if any -- once: the
    /// image's, laid over this machine's.
    fn dig(port: u16, query: &str) -> String {
        let out = std::process::Command::new("unshare")
            .args(["--user", "--map-root-user", "--mount", "sh", "-c"])
            .arg(format!(
                "{}; exec dig @127.0.0.1 -p {port} +dnssec +tries=1 +time=2 {query}",
                atomos_testkit::oracle::laid_over()
            ))
            .output()
            .expect("dig runs");
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// What `dig` says when it asks the resolver on `port` for `query`, as
    /// [`dig`] asks it: asked again while it says no status, until the
    /// resolver has had the time it is given to start.
    fn answered(port: u16, query: &str) -> String {
        let until = std::time::Instant::now() + Timeout::Start.duration();
        loop {
            let said = dig(port, query);
            if said.contains("status:") || std::time::Instant::now() > until {
                return said;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    }

    /// [`validating`] on a port of its own, once its socket listens there
    /// (`atomos_testkit::listening`): a port found free can be taken before
    /// Unbound binds it, and an answer from that port is then somebody
    /// else's. `unshare` without `--fork` and the shell's `exec` leave
    /// Unbound in the process `unshare` started, so the process proven to
    /// hold the port is Unbound itself, never one before it.
    fn started(at: &std::path::Path, upstream: u16, told: &str) -> (std::process::Child, u16) {
        listening::started(
            Transport::Udp,
            |port| validating(at, port, upstream, told),
            std::process::Child::id,
        )
        .expect("Unbound listens on a port of its own")
    }

    /// What `dig` says of `name` at `port`, asked again until Unbound
    /// answers at all or [`Timeout::Start`] has passed.
    fn asked_of(port: u16, name: &str) -> String {
        let until = std::time::Instant::now() + Timeout::Start.duration();
        loop {
            let said = dig(port, name);
            if said.contains("status:") || std::time::Instant::now() > until {
                return said;
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
    }

    /// The forgery asked of a resolver that has asked nothing yet, in the
    /// order `dns:refuses_forgeries` asks it: with checking disabled first
    /// -- the forgery comes through, and is in its cache unchecked -- and
    /// then as a client asks, which is refused all the same: what failed
    /// validation goes only to a client that disabled checking (RFC 4035,
    /// 3.2.2), whatever the cache holds. What the two said.
    fn asked_in_the_claims_order(
        at: &std::path::Path,
        upstream: u16,
        anchor: &str,
    ) -> (String, String) {
        let (mut fresh, port) = started(at, upstream, anchor);
        let cached = asked_of(port, &format!("+cd {}", atomos_engine::world::BOGUS));
        let refused = asked_of(port, atomos_engine::world::BOGUS);
        let _ = fresh.kill();
        let _ = fresh.wait();
        (cached, refused)
    }

    /// The name the world rebinds, as `dns:refuses_rebinding` reads it:
    /// `unchecked`, NOERROR with the private address stripped; `checked`,
    /// SERVFAIL, the stripped signed answer being bogus.
    fn stripped_of_its_address(unchecked: &str, checked: &str) {
        let stripped = crate::probe::lookup::dug(unchecked).expect("an answer");
        assert_eq!(
            (stripped.status.as_str(), stripped.addresses.as_slice()),
            ("NOERROR", &[][..]),
            "{unchecked}"
        );
        assert!(!unchecked.contains("192.168.1.5"), "{unchecked}");
        let refused = crate::probe::lookup::dug(checked).expect("an answer");
        assert_eq!(refused.status, "SERVFAIL", "{checked}");
    }

    /// The names an operator's tests ask for, read as the prober reads
    /// them: trusting the world's key, `named` placed after the server and
    /// authenticated, `nowhere` an authenticated NXDOMAIN; trusting
    /// another, nothing authenticated.
    fn operators_names_read(trusted: bool, named: &str, nowhere: &str) {
        let read = |said: &str| crate::probe::lookup::dug(said).expect("an answer");
        if trusted {
            let named = read(named);
            assert_eq!(
                (named.status.as_str(), named.authenticated),
                ("NOERROR", true)
            );
            assert_eq!(
                named.addresses,
                [std::net::Ipv4Addr::new(198, 19, 0, 2)],
                "placed after the server"
            );
            let nowhere = read(nowhere);
            assert_eq!(nowhere.status, "NXDOMAIN");
            assert!(nowhere.addresses.is_empty() && nowhere.authenticated);
        } else {
            assert!(!read(named).authenticated);
        }
    }

    #[test]
    #[ignore = "an oracle: needs the pinned unbound and dig, and unshare, and the mechanism stage runs it"]
    fn unbound_validates_the_world_it_forwards_to_and_refuses_it_under_another_key() {
        // The validator every machine runs (Q-151, Q-191), on the files the
        // build writes for it, forwarding to the world and trusting the run's
        // key beside the root's: what it passes on it marks
        // authenticated -- an address, and a name that is not there -- and
        // trusting another key it passes on nothing. With the guard against
        // rebinding every machine's has: a server the world places where it
        // has no address of its own -- a time server's, a provider's -- is
        // somewhere the guard lets through. And the names an operator's tests ask for
        // (Q-186): one the world places, one at a private network's
        // address, which the guard refuses -- each read as the prober reads
        // what `dig` says.
        let world = atomos_engine::world::signed_naming(
            std::time::SystemTime::now(),
            &["clock.example.net".to_owned()],
            &[
                ("wiki.example.org".to_owned(), None),
                (
                    "intranet.example.org".to_owned(),
                    Some(std::net::Ipv4Addr::new(192, 168, 50, 5)),
                ),
            ],
            &[],
        )
        .expect("signed");
        let other = atomos_engine::world::signed_by(&[7; 32], std::time::SystemTime::now())
            .expect("signed");
        let upstream = served(Zone::read(&world.zone).expect("read"));
        let temporary = tempfile::Builder::new()
            .prefix("atomos-testd-unbound-")
            .tempdir()
            .expect("a directory of the test's own");
        let rebinding = atomos_config::expectations::world::REBINDING.0;
        let read = |said: &str| crate::probe::lookup::dug(said).expect("an answer");
        let forged = [std::net::Ipv4Addr::from(
            atomos_config::expectations::world::FORGED.1,
        )];
        for (anchor, trusted) in [(&world.anchor, true), (&other.anchor, false)] {
            let (mut unbound, port) = started(temporary.path(), upstream, anchor);
            let asked = |name: &str| asked_of(port, name);
            let address = asked("a.root-servers.net");
            let placed = asked("clock.example.net");
            // A name the world has not: not under `invalid.`, which Unbound
            // answers itself (RFC 6761) and so authenticates nothing of.
            let nowhere = asked("nowhere.example");
            let bogus = asked(atomos_engine::world::BOGUS);
            // Asked again with checking disabled, after it was refused: the
            // forgery comes through, which `dns:refuses_forgeries` takes as
            // the proof that the world reached the resolver at all (RFC
            // 4035, section 3.2.2).
            let unchecked = asked(&format!("+cd {}", atomos_engine::world::BOGUS));
            let named = asked("wiki.example.org");
            let rebound = asked("intranet.example.org");
            // The name the world rebinds, as `dns:refuses_rebinding` asks it:
            // unchecked, the address stripped and the rest passed on --
            // NOERROR, which a resolver that reached nothing could not say;
            // checked, the stripped answer is bogus, SERVFAIL, which is all
            // a resolver that reached nothing says.
            let stripped_unchecked = asked(&format!("+cd {rebinding}"));
            let stripped_checked = asked(rebinding);
            let _ = unbound.kill();
            let _ = unbound.wait();
            let (cached, refused) = asked_in_the_claims_order(temporary.path(), upstream, anchor);
            assert_eq!(read(&bogus).status, "SERVFAIL", "{bogus}");
            for unchecked in [&unchecked, &cached] {
                let passed = read(unchecked);
                assert_eq!(
                    (passed.status.as_str(), passed.addresses.as_slice()),
                    ("NOERROR", forged.as_slice()),
                    "{unchecked}"
                );
            }
            assert_eq!(read(&refused).status, "SERVFAIL", "{refused}");
            assert!(read(&rebound).addresses.is_empty(), "refused: {rebound}");
            stripped_of_its_address(&stripped_unchecked, &stripped_checked);
            operators_names_read(trusted, &named, &nowhere);
            // The bogus name it refuses, whichever key it trusts.
            assert!(bogus.contains("status: SERVFAIL"), "{bogus}");
            if trusted {
                for (said, status) in [(&address, "NOERROR"), (&nowhere, "NXDOMAIN")] {
                    assert!(said.contains(&format!("status: {status}")), "{said}");
                    assert!(
                        said.contains(" ad;") || said.contains(" ad "),
                        "authenticated: {said}"
                    );
                }
                assert!(address.contains("198.41.0.4"), "{address}");
                assert!(placed.contains("\tA\t198.19.0.1"), "{placed}");
            } else {
                assert!(address.contains("status: SERVFAIL"), "{address}");
            }
        }
        // And told what breaks `dns:refuses_rebinding` -- the name let
        // through as one the resolver may rebind -- the claim's own question,
        // unchecked, is answered with the address: the claim catches the
        // breaker, and is not held by a stripping that happens whatever the
        // resolver is told.
        let (mut unbound, port) = started(
            temporary.path(),
            upstream,
            &format!(
                "{}server:\n    private-domain: \"{rebinding}\"\n",
                world.anchor
            ),
        );
        let leaked = answered(port, &format!("+cd {rebinding}"));
        let _ = unbound.kill();
        let _ = unbound.wait();
        let read = crate::probe::lookup::dug(&leaked).expect("an answer");
        let address = std::net::Ipv4Addr::from(atomos_config::expectations::world::REBINDING.1);
        assert_eq!(
            (read.status.as_str(), read.addresses.as_slice()),
            ("NOERROR", &[address][..]),
            "{leaked}"
        );
    }
}
