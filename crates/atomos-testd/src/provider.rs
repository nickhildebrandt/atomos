// SPDX-License-Identifier: Apache-2.0

//! The provider a machine keeps its domain with, as the prober stands for it
//! in a test (Q-135, Q-170): dyndns2's update and the address `address_from`
//! asks for, each a request socat hands this daemon on its standard input
//! once it holds the TLS -- with the world's certificate, which only a test
//! image trusts -- and the zone's primary server, which takes an RFC 2136
//! update signed with the key the test's copy of the vault holds (TSIG, RFC
//! 8945), its MAC computed by OpenSSL, which this daemon links for its TLS
//! checker.
//!
//! What the provider was told it keeps in one file, `record`: the addresses
//! the domain is at, a line each -- what the claim that the record is kept
//! asks. The secret is in `terms`, beside it, which only root reads.

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;

use atomos_cryptography::tls::Uninterrupted;

use crate::dns::{unhex, wire};

/// What the provider holds to, as `atomos test` hands it: the domain, the
/// update it takes and how, and where it is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Terms {
    /// The domain it keeps.
    pub(crate) domain: String,
    /// How it takes an update.
    pub(crate) update: Update,
    /// Where it is asked, and for what.
    pub(crate) serves: Vec<Served>,
}

/// Where the provider is asked for something: a host, by its name or its
/// address, and a port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Served {
    /// The update, or the address a machine asks from.
    pub(crate) update: bool,
    /// Its host, as the machine names it.
    pub(crate) host: String,
    /// Its port.
    pub(crate) port: u16,
}

/// How the provider takes an update.
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Update {
    /// dyndns2's `GET <path>?hostname=..&myip=..`, from the account whose
    /// Basic authentication is `authorization`.
    Dyndns2 {
        /// The update's path.
        path: String,
        /// The `Authorization` header's value the account sends.
        authorization: String,
    },
    /// A DNS UPDATE to the zone `zone`, signed with the key `key`, whose
    /// secret is `secret`, hex.
    Rfc2136 {
        /// The zone the domain is in.
        zone: String,
        /// The key's name, lower case.
        key: String,
        /// The key's secret, hex.
        secret: String,
        /// The server's own name, as the zone's SOA names its primary.
        primary: String,
    },
}

/// Everything but the account's `Authorization` value and the key's secret,
/// which a failed test or a log line would print (CONTRIBUTING §5d rule
/// 48).
impl std::fmt::Debug for Update {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Dyndns2 { path, .. } => formatter
                .debug_struct("Dyndns2")
                .field("path", path)
                .finish_non_exhaustive(),
            Self::Rfc2136 {
                zone, key, primary, ..
            } => formatter
                .debug_struct("Rfc2136")
                .field("zone", zone)
                .field("key", key)
                .field("primary", primary)
                .finish_non_exhaustive(),
        }
    }
}

/// Where the provider keeps what it was told and what it holds to.
pub(crate) const TERMS: &str = "terms";
/// The file in the same directory with the addresses the domain is at, a
/// line each, written whole or not at all.
pub(crate) const RECORD: &str = "record";

/// How long a client is waited for between one message and the next.
const PATIENCE: Duration = Duration::from_secs(10);

/// The most of a request's head read: a dyndns2 update is a few hundred
/// bytes.
const HEAD: usize = 8192;

/// How far apart two clocks may be, in seconds, as RFC 8945 §5.2.3
/// recommends.
const FUDGE: u16 = 300;

/// The algorithm, as a TSIG record names it.
const ALGORITHM: &str = "hmac-sha256";

/// DNS types and classes, and an UPDATE's opcode as its header holds it.
const A: u16 = 1;
const SOA: u16 = 6;
const TSIG: u16 = 250;
const IN: u16 = 1;
const NONE: u16 = 254;
const ANY: u16 = 255;
const UPDATE: u16 = 5;

/// Response codes (RFC 1035, RFC 2136) and TSIG's errors (RFC 8945).
const NOERROR: u16 = 0;
const FORMERR: u16 = 1;
const SERVFAIL: u16 = 2;
const NXDOMAIN: u16 = 3;
const NOTIMP: u16 = 4;
const REFUSED: u16 = 5;
const NOTAUTH: u16 = 9;
const BADSIG: u16 = 16;
const BADKEY: u16 = 17;
const BADTIME: u16 = 18;

impl Terms {
    /// As `terms` writes them: `domain` and the name; `dyndns2`, the path
    /// and the authorization, or `rfc2136`, the zone, the key's name, its
    /// secret in hex and the primary's name; and for each place it is asked,
    /// `serve`, `update` or `address`, the host and the port -- a line each,
    /// the fields apart by tabs.
    pub(crate) fn read(text: &str) -> Result<Self, String> {
        let mut domain = None;
        let mut update = None;
        let mut serves = Vec::new();
        for line in text.lines().filter(|line| !line.is_empty()) {
            let fields: Vec<&str> = line.split('\t').collect();
            match fields[..] {
                ["serve", what @ ("update" | "address"), host, port]
                    if port.parse::<u16>().is_ok_and(|port| port > 0) =>
                {
                    serves.push(Served {
                        update: what == "update",
                        host: host.to_owned(),
                        port: port.parse().unwrap_or_default(),
                    });
                }
                ["domain", name] => domain = Some(name.trim_end_matches('.').to_ascii_lowercase()),
                ["dyndns2", path, authorization] => {
                    update = Some(Update::Dyndns2 {
                        path: path.to_owned(),
                        authorization: authorization.to_owned(),
                    });
                }
                ["rfc2136", zone, key, secret, primary] if unhex(secret).is_some() => {
                    update = Some(Update::Rfc2136 {
                        zone: zone.trim_end_matches('.').to_ascii_lowercase(),
                        key: key.trim_end_matches('.').to_ascii_lowercase(),
                        secret: secret.to_ascii_lowercase(),
                        primary: primary.to_owned(),
                    });
                }
                _ => return Err(format!("the provider's terms: {line:?} is none of them")),
            }
        }
        Ok(Self {
            domain: domain.ok_or("the provider's terms name no domain")?,
            update: update.ok_or("the provider's terms say no way to update")?,
            serves,
        })
    }
}

/// The addresses the domain is at, as the provider in `directory` holds
/// them: none where it was never told.
pub(crate) fn record(directory: &Path) -> Vec<Ipv4Addr> {
    std::fs::read_to_string(directory.join(RECORD))
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.trim().parse().ok())
        .collect()
}

/// Keep `addresses` as the domain's, whole or not at all: a claim that reads
/// the record while it is written reads the last one.
fn keep(directory: &Path, addresses: &[Ipv4Addr]) -> std::io::Result<()> {
    let written = addresses.iter().fold(String::new(), |mut out, address| {
        let _ = writeln!(out, "{address}");
        out
    });
    let partial = directory.join(format!("{RECORD}.partial"));
    std::fs::write(&partial, written)?;
    std::fs::rename(partial, directory.join(RECORD))
}

/// `serve-provider <directory> [address]`: one request socat hands on
/// `input`, from the address it names in `SOCAT_PEERADDR`, answered on
/// `output` as [`https`] answers it -- with `address`, the address the
/// request came from wherever else it asks.
///
/// # Errors
///
/// Other arguments, or a request that could not be answered.
pub(crate) fn serve_request(
    arguments: &[String],
    input: impl Read,
    output: impl Write,
) -> Result<(), String> {
    let (directory, address) = match arguments {
        [directory] => (directory, false),
        [directory, address] if address == "address" => (directory, true),
        _ => {
            return Err(
                "its arguments are the provider's directory and `address`, or not".to_owned(),
            );
        }
    };
    let peer = std::env::var("SOCAT_PEERADDR")
        .ok()
        .and_then(|peer| peer.parse().ok());
    https(Path::new(directory), address, peer, input, output)
        .map_err(|error| atomos_error::said(&error))
}

/// One request, read from `input` as socat hands it once it holds the TLS,
/// answered on `output`: dyndns2's update where it is one, `address` where
/// the provider says where a machine asks from -- `peer`, as socat names
/// it -- and 404 otherwise.
pub(crate) fn https(
    directory: &Path,
    address: bool,
    peer: Option<Ipv4Addr>,
    mut input: impl Read,
    mut output: impl Write,
) -> std::io::Result<()> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && head.len() < HEAD {
        if input.read(&mut byte)? == 0 {
            break;
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head);
    let terms = std::fs::read_to_string(directory.join(TERMS))
        .map_err(std::io::Error::other)
        .and_then(|text| Terms::read(&text).map_err(std::io::Error::other))?;
    let (status, body) = answered(&head, &terms, address, peer, directory)?;
    write!(
        output,
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    )?;
    output.flush()
}

/// What a request with `head` is answered with: dyndns2's return codes, as
/// Dyn's Remote Access API documents them, or the address asked from.
fn answered(
    head: &str,
    terms: &Terms,
    address: bool,
    peer: Option<Ipv4Addr>,
    directory: &Path,
) -> std::io::Result<(&'static str, String)> {
    let mut lines = head.split("\r\n");
    let target = lines
        .next()
        .and_then(|line| line.strip_prefix("GET "))
        .and_then(|rest| rest.split(' ').next())
        .unwrap_or_default();
    let (path, query) = target.split_once('?').unwrap_or((target, ""));
    let header = |name: &str| {
        head.split("\r\n").skip(1).find_map(|line| {
            let (said, value) = line.split_once(':')?;
            said.trim()
                .eq_ignore_ascii_case(name)
                .then(|| value.trim().to_owned())
        })
    };
    if let Update::Dyndns2 {
        path: updated,
        authorization,
    } = &terms.update
        && path == updated
    {
        if header("Authorization").as_deref() != Some(authorization.as_str()) {
            return Ok(("401 Unauthorized", "badauth".to_owned()));
        }
        let field = |name: &str| {
            query
                .split('&')
                .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
        };
        let Some(hostname) = field("hostname") else {
            return Ok(("200 OK", "notfqdn".to_owned()));
        };
        if !hostname
            .trim_end_matches('.')
            .eq_ignore_ascii_case(&terms.domain)
        {
            return Ok(("200 OK", "nohost".to_owned()));
        }
        // Where it says none, the address it asked from, as Dyn takes it.
        let Some(asked) = field("myip").map_or(peer, |myip| myip.parse().ok()) else {
            return Ok(("200 OK", "dnserr".to_owned()));
        };
        if record(directory) == [asked] {
            return Ok(("200 OK", format!("nochg {asked}")));
        }
        keep(directory, &[asked])?;
        return Ok(("200 OK", format!("good {asked}")));
    }
    match (address, peer) {
        (true, Some(peer)) => Ok(("200 OK", peer.to_string())),
        _ => Ok(("404 Not Found", "nothing here".to_owned())),
    }
}

/// Answer the zone's questions and take its updates over TCP at `at`, from
/// the terms in `directory`, until stopped: a client a thread, its messages
/// answered one after the other.
///
/// # Errors
///
/// The terms could not be read, or the address could not be had.
pub(crate) fn serve(at: &str, directory: &Path) -> Result<(), String> {
    let terms = std::fs::read_to_string(directory.join(TERMS))
        .map_err(|error| format!("the provider's terms: {}", atomos_error::said(&error)))
        .and_then(|text| Terms::read(&text))?;
    let listener =
        TcpListener::bind(at).map_err(|error| format!("{at}: {}", atomos_error::said(&error)))?;
    conversing(
        listener.incoming(),
        at,
        &terms,
        directory,
        std::thread::sleep,
    );
    Ok(())
}

/// Each of `connections` a conversation on a thread of its own, from the
/// `terms` in `directory`, for as long as they come: one that could not be
/// accepted waited out by `pause` and said, as [`atomos_journal::accepting`]
/// has it -- never asked again at once, which spins at a whole core while the
/// process is out of descriptors.
fn conversing(
    connections: impl IntoIterator<Item = std::io::Result<TcpStream>>,
    socket: &str,
    terms: &Terms,
    directory: &Path,
    pause: impl FnMut(Duration),
) {
    let kept = std::sync::Arc::new(Mutex::new(()));
    atomos_journal::accepting::serve(
        connections,
        socket,
        |stream| {
            let (terms, directory, kept) = (terms.clone(), directory.to_owned(), kept.clone());
            std::thread::spawn(move || {
                let _ = conversation(stream, &terms, &directory, &kept);
            });
        },
        pause,
        crate::say,
    );
}

/// One client's messages, each after its length, until it stops.
fn conversation(
    stream: TcpStream,
    terms: &Terms,
    directory: &Path,
    kept: &Mutex<()>,
) -> std::io::Result<()> {
    let mut stream = Uninterrupted::new(stream, PATIENCE);
    while let Some(message) = atomos_testd::framed::read(&mut stream)? {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs());
        let answer = {
            let _one_at_a_time = kept
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            answer(&message, terms, directory, now)
        };
        let Some(answer) = answer else {
            return Ok(());
        };
        atomos_testd::framed::write(&mut stream, &answer)?;
    }
    Ok(())
}

/// One record of a message: its owner, lower case and without its final
/// dot, its type and class, its TTL, where its data is, and where it starts
/// and ends.
#[derive(Debug, Clone)]
struct Record {
    owner: String,
    kind: u16,
    class: u16,
    ttl: u32,
    data: std::ops::Range<usize>,
    start: usize,
}

/// A name at `at` in `message`, following compression's pointers (RFC 1035
/// §4.1.4): lower case, without its final dot, and where it ends.
fn name_at(message: &[u8], mut at: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut end = None;
    for _ in 0..128 {
        let length = *message.get(at)?;
        if length & 0xc0 == 0xc0 {
            let pointer = usize::from(u16::from_be_bytes([length & 0x3f, *message.get(at + 1)?]));
            end.get_or_insert(at + 2);
            at = pointer;
            continue;
        }
        let length = usize::from(length);
        if length == 0 {
            return Some((labels.join(".").to_ascii_lowercase(), end.unwrap_or(at + 1)));
        }
        labels.push(String::from_utf8_lossy(message.get(at + 1..at + 1 + length)?).into_owned());
        at += 1 + length;
    }
    None
}

/// A message's question or zone section, a name, type and class each, and
/// its other three sections' records.
type Sections = (Vec<(String, u16, u16)>, [Vec<Record>; 3]);

/// The message's four sections: the zone (or question) section's names,
/// types and classes, and the records of the other three.
fn sections(message: &[u8]) -> Option<Sections> {
    let count = |at: usize| usize::from(u16::from_be_bytes([message[at], message[at + 1]]));
    if message.len() < 12 {
        return None;
    }
    let mut at = 12;
    let mut questions = Vec::new();
    for _ in 0..count(4) {
        let (name, end) = name_at(message, at)?;
        let kind = u16::from_be_bytes(message.get(end..end + 2)?.try_into().ok()?);
        let class = u16::from_be_bytes(message.get(end + 2..end + 4)?.try_into().ok()?);
        questions.push((name, kind, class));
        at = end + 4;
    }
    let mut out: [Vec<Record>; 3] = Default::default();
    for (section, counted) in out.iter_mut().zip([6, 8, 10]) {
        for _ in 0..count(counted) {
            let start = at;
            let (owner, end) = name_at(message, at)?;
            let fixed = message.get(end..end + 10)?;
            let length = usize::from(u16::from_be_bytes([fixed[8], fixed[9]]));
            let data = end + 10..end + 10 + length;
            message.get(data.clone())?;
            section.push(Record {
                owner,
                kind: u16::from_be_bytes([fixed[0], fixed[1]]),
                class: u16::from_be_bytes([fixed[2], fixed[3]]),
                ttl: u32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]),
                data: data.clone(),
                start,
            });
            at = data.end;
        }
    }
    Some((questions, out))
}

/// The answer to `message`, from the provider's `terms` and what it holds
/// in `directory`, at `now`: a question for the zone's SOA or the domain's
/// address, or an update signed with the key. A message signed with the key
/// is answered signed, as a client that signs believes no other answer; one
/// signed with another key, or wrongly, is answered with TSIG's error alone.
/// None for what is no message.
fn answer(message: &[u8], terms: &Terms, directory: &Path, now: u64) -> Option<Vec<u8>> {
    let Update::Rfc2136 { key, secret, .. } = &terms.update else {
        return None;
    };
    let (questions, [prerequisites, updates, additional]) = sections(message)?;
    let id = [message[0], message[1]];
    let opcode = (u16::from_be_bytes([message[2], message[3]]) >> 11) & 0xf;
    let (asked, kind, class) = questions.first()?.clone();
    let echoed = |rcode: u16, (answers, authority): (usize, usize)| {
        let mut reply = header(id, opcode, rcode, (answers, authority, 0));
        reply.extend_from_slice(&wire(&asked));
        reply.extend_from_slice(&kind.to_be_bytes());
        reply.extend_from_slice(&class.to_be_bytes());
        reply
    };
    let time = time48(now);
    // Believed, where it is signed: TSIG's errors answered unsigned but
    // BADTIME, which is signed with the provider's own time.
    let signed = match additional.last().filter(|record| record.kind == TSIG) {
        None => None,
        Some(record) => {
            let Some(signed) = Signature::read(message, record) else {
                return Some(echoed(FORMERR, (0, 0)));
            };
            let unsigned = |error: u16| {
                let mut reply = echoed(NOTAUTH, (0, 0));
                reply.extend_from_slice(&tsig_rr(&record.owner, signed.time, &[], id, error));
                reply[11] = 1;
                reply
            };
            if record.owner != *key || signed.algorithm != ALGORITHM {
                return Some(unsigned(BADKEY));
            }
            let mut covered = message[..record.start].to_vec();
            let count = u16::from_be_bytes([covered[10], covered[11]]).wrapping_sub(1);
            covered[10..12].copy_from_slice(&count.to_be_bytes());
            covered[0..2].copy_from_slice(&signed.original);
            covered.extend_from_slice(&variables(
                key,
                signed.time,
                signed.fudge,
                signed.error,
                &signed.other,
            ));
            if mac(secret, &covered).as_deref() != Some(signed.mac.as_slice()) {
                return Some(unsigned(BADSIG));
            }
            if signed.at().abs_diff(now) > u64::from(signed.fudge) {
                return Some(signing(
                    (key, secret),
                    &signed.mac,
                    echoed(NOTAUTH, (0, 0)),
                    (id, time, BADTIME, &time),
                ));
            }
            Some(signed)
        }
    };
    let body = match opcode {
        0 => {
            let found = questioned((&asked, kind), terms, directory);
            let mut reply = echoed(found.rcode, (found.answers, found.authority));
            for record in found.records {
                reply.extend_from_slice(&record);
            }
            reply
        }
        // An update is taken signed with the key, or not at all.
        UPDATE if signed.is_none() => echoed(REFUSED, (0, 0)),
        UPDATE => echoed(
            updated(
                (&asked, kind, questions.len()),
                (&prerequisites, &updates),
                message,
                terms,
                directory,
            ),
            (0, 0),
        ),
        _ => echoed(NOTIMP, (0, 0)),
    };
    Some(match signed {
        Some(signed) => signing((key, secret), &signed.mac, body, (id, time, NOERROR, &[])),
        None => body,
    })
}

/// What a question is answered with: its response code, and its answer and
/// authority sections' records, one after the other, with how many of each.
struct Found {
    rcode: u16,
    records: Vec<Vec<u8>>,
    answers: usize,
    authority: usize,
}

/// The answer to a question for `asked`, of `kind`: the zone's SOA, for
/// whoever is finding the zone, and the domain's address.
fn questioned((asked, kind): (&str, u16), terms: &Terms, directory: &Path) -> Found {
    let Update::Rfc2136 { zone, primary, .. } = &terms.update else {
        return Found {
            rcode: REFUSED,
            records: Vec::new(),
            answers: 0,
            authority: 0,
        };
    };
    let within = asked == zone || asked.ends_with(&format!(".{zone}"));
    let soa = soa(zone, primary);
    let held = record(directory);
    let (rcode, answers, authority): (u16, Vec<Vec<u8>>, Vec<Vec<u8>>) = match (within, kind) {
        (false, _) => (REFUSED, Vec::new(), Vec::new()),
        (true, SOA) if asked == zone => (NOERROR, vec![soa], Vec::new()),
        (true, A) if asked == terms.domain && !held.is_empty() => (
            NOERROR,
            held.iter()
                .map(|address| rr(&terms.domain, A, IN, 60, &address.octets()))
                .collect(),
            Vec::new(),
        ),
        (true, _) if asked == terms.domain || asked == zone => (NOERROR, Vec::new(), vec![soa]),
        (true, _) => (NXDOMAIN, Vec::new(), vec![soa]),
    };
    Found {
        rcode,
        answers: answers.len(),
        authority: authority.len(),
        records: answers.into_iter().chain(authority).collect(),
    }
}

/// What an update the key signed comes to: the domain's addresses changed as
/// it says, where it is an update of the zone that changes them and nothing
/// else, and its response code.
fn updated(
    (zone, kind, zones): (&str, u16, usize),
    (prerequisites, updates): (&[Record], &[Record]),
    message: &[u8],
    terms: &Terms,
    directory: &Path,
) -> u16 {
    let Update::Rfc2136 { zone: own, .. } = &terms.update else {
        return NOTAUTH;
    };
    if zones != 1 || kind != SOA || zone != own {
        return NOTAUTH;
    }
    // Nothing is assumed of what is there: an update that asks something of
    // it first is one this provider does not take.
    if !prerequisites.is_empty() {
        return NOTIMP;
    }
    let mut addresses = record(directory);
    for update in updates {
        // The key keeps the domain's address, and nothing else.
        if update.owner != terms.domain || !matches!(update.kind, A | ANY) {
            return REFUSED;
        }
        let data = &message[update.data.clone()];
        match (update.class, update.kind, <[u8; 4]>::try_from(data)) {
            (IN, A, Ok(octets)) if update.ttl > 0 => {
                let address = Ipv4Addr::from(octets);
                if !addresses.contains(&address) {
                    addresses.push(address);
                }
            }
            (ANY, A | ANY, _) if data.is_empty() => addresses.clear(),
            (NONE, A, Ok(octets)) => addresses.retain(|kept| *kept != Ipv4Addr::from(octets)),
            _ => return FORMERR,
        }
    }
    if keep(directory, &addresses).is_err() {
        return SERVFAIL;
    }
    NOERROR
}

/// `reply`, signed with the key over the request's MAC `request` (RFC 8945
/// §4.3.1): its TSIG record, at `time`, with `error` and `other` data.
fn signing(
    (key, secret): (&str, &str),
    request: &[u8],
    mut reply: Vec<u8>,
    (id, time, error, other): ([u8; 2], [u8; 6], u16, &[u8]),
) -> Vec<u8> {
    let mut digested = u16::try_from(request.len())
        .unwrap_or(0)
        .to_be_bytes()
        .to_vec();
    digested.extend_from_slice(request);
    digested.extend_from_slice(&reply);
    digested.extend_from_slice(&variables(key, time, FUDGE, error, other));
    let made = mac(secret, &digested).unwrap_or_default();
    reply.extend_from_slice(&tsig_rr_other(key, time, &made, id, error, other));
    let count = u16::from_be_bytes([reply[10], reply[11]]).wrapping_add(1);
    reply[10..12].copy_from_slice(&count.to_be_bytes());
    reply
}

/// What a TSIG record says.
struct Signature {
    algorithm: String,
    time: [u8; 6],
    fudge: u16,
    mac: Vec<u8>,
    original: [u8; 2],
    error: u16,
    other: Vec<u8>,
}

impl Signature {
    /// The signature `record` of `message` carries, where it is one.
    fn read(message: &[u8], record: &Record) -> Option<Self> {
        let (algorithm, at) = name_at(message, record.data.start)?;
        let data = message.get(at..record.data.end)?;
        let size = usize::from(u16::from_be_bytes([*data.get(8)?, *data.get(9)?]));
        let mac = data.get(10..10 + size)?.to_vec();
        let rest = data.get(10 + size..16 + size)?;
        let other = usize::from(u16::from_be_bytes([rest[4], rest[5]]));
        Some(Self {
            algorithm,
            time: data.get(0..6)?.try_into().ok()?,
            fudge: u16::from_be_bytes([data[6], data[7]]),
            mac,
            original: [rest[0], rest[1]],
            error: u16::from_be_bytes([rest[2], rest[3]]),
            other: data.get(16 + size..16 + size + other)?.to_vec(),
        })
    }

    /// When it says it was signed, in seconds since 1970.
    fn at(&self) -> u64 {
        self.time
            .iter()
            .fold(0u64, |value, byte| value << 8 | u64::from(*byte))
    }
}

/// TSIG's variables (RFC 8945 §4.3.3): the key's name, ANY, a TTL of none,
/// the algorithm, when, the fudge, the error and the other data.
fn variables(key: &str, time: [u8; 6], fudge: u16, error: u16, other: &[u8]) -> Vec<u8> {
    let mut out = wire(key);
    out.extend_from_slice(&ANY.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&wire(ALGORITHM));
    out.extend_from_slice(&time);
    out.extend_from_slice(&fudge.to_be_bytes());
    out.extend_from_slice(&error.to_be_bytes());
    out.extend_from_slice(&u16::try_from(other.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(other);
    out
}

/// A TSIG record with no other data.
fn tsig_rr(key: &str, time: [u8; 6], mac: &[u8], id: [u8; 2], error: u16) -> Vec<u8> {
    tsig_rr_other(key, time, mac, id, error, &[])
}

/// A TSIG record: the key's, at `time`, with `mac`, for the message `id`.
fn tsig_rr_other(
    key: &str,
    time: [u8; 6],
    mac: &[u8],
    id: [u8; 2],
    error: u16,
    other: &[u8],
) -> Vec<u8> {
    let mut data = wire(ALGORITHM);
    data.extend_from_slice(&time);
    data.extend_from_slice(&FUDGE.to_be_bytes());
    data.extend_from_slice(&u16::try_from(mac.len()).unwrap_or(0).to_be_bytes());
    data.extend_from_slice(mac);
    data.extend_from_slice(&id);
    data.extend_from_slice(&error.to_be_bytes());
    data.extend_from_slice(&u16::try_from(other.len()).unwrap_or(0).to_be_bytes());
    data.extend_from_slice(other);
    rr(key, TSIG, ANY, 0, &data)
}

/// HMAC-SHA256 of `data` with the key `secret`, hex: the policy's MAC. None
/// where the secret is not hex, or the MAC is refused.
fn mac(secret: &str, data: &[u8]) -> Option<Vec<u8>> {
    atomos_cryptography::mac::Key::new(&atomos_secret::bytes(&unhex(secret)?))
        .and_then(|key| key.sign(data))
        .ok()
}

/// A time as TSIG writes it: 48 bits, seconds since 1970.
fn time48(seconds: u64) -> [u8; 6] {
    let bytes = seconds.to_be_bytes();
    [bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]]
}

/// A reply's header: the id, a response of `opcode`, authoritative, with
/// `rcode`, one question or zone and the three counts.
fn header(
    id: [u8; 2],
    opcode: u16,
    rcode: u16,
    (answers, authority, additional): (usize, usize, usize),
) -> Vec<u8> {
    let flags: u16 = 0x8000 | (opcode << 11) | 0x0400 | rcode;
    let mut out = id.to_vec();
    out.extend_from_slice(&flags.to_be_bytes());
    for count in [1, answers, authority, additional] {
        out.extend_from_slice(&u16::try_from(count).unwrap_or(0).to_be_bytes());
    }
    out
}

/// One record, its owner uncompressed.
fn rr(owner: &str, kind: u16, class: u16, ttl: u32, data: &[u8]) -> Vec<u8> {
    let mut out = wire(owner);
    out.extend_from_slice(&kind.to_be_bytes());
    out.extend_from_slice(&class.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&u16::try_from(data.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// The zone's SOA: its primary, its hostmaster, and numbers a minute's
/// record needs.
fn soa(zone: &str, primary: &str) -> Vec<u8> {
    let mut data = wire(primary);
    data.extend_from_slice(&wire(&format!("hostmaster.{zone}")));
    for number in [1u32, 3600, 600, 86_400, 60] {
        data.extend_from_slice(&number.to_be_bytes());
    }
    rr(zone, SOA, IN, 3600, &data)
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;
    use std::path::Path;

    use atomos_config::expectations::wire::Keeper;
    use atomos_config::schema::dyndns::Protocol;

    use super::{
        Served, TERMS, Terms, Update, answer, conversing, https, mac, record, serve_request,
    };

    #[test]
    fn an_update_is_never_printed_with_its_secret() {
        // Requirement: a secret is never printed (decision 0156, §5d rule
        // 48). Technique: one case per variant; oracle: the printing holds
        // what names the update and none of its secret.
        let dyndns2 = Update::Dyndns2 {
            path: "/nic/update".to_owned(),
            authorization: "Basic aHVudGVyMg==".to_owned(),
        };
        assert_eq!(
            format!("{dyndns2:?}"),
            "Dyndns2 { path: \"/nic/update\", .. }"
        );
        let rfc2136 = Update::Rfc2136 {
            zone: "example.net".to_owned(),
            key: "update".to_owned(),
            secret: "68756e74657232".to_owned(),
            primary: "ns1.example.net".to_owned(),
        };
        assert_eq!(
            format!("{rfc2136:?}"),
            "Rfc2136 { zone: \"example.net\", key: \"update\", primary: \"ns1.example.net\", .. }"
        );
    }

    /// A directory of this test's own.
    fn workspace(name: &str) -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix(&format!("atomos-terms-{name}-"))
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// The terms `atomos test` hands for `protocol`, written into `at`.
    fn handed(at: &Path, protocol: Protocol, server: &str, secret: &str) -> Terms {
        let provided = atomos_engine::world::provided(
            &Keeper {
                protocol,
                server: server.to_owned(),
                domain: "office.example.com".to_owned(),
                account: "office".to_owned(),
                entry: "entry".to_owned(),
                address_from: Some("https://checkip.example.net".to_owned()),
            },
            secret.as_bytes(),
        )
        .expect("stood for");
        std::fs::write(at.join(TERMS), &provided.terms).expect("written");
        Terms::read(&provided.terms).expect("read")
    }

    #[test]
    fn a_signature_is_hmac_sha256_of_the_hex_secret() {
        // RFC 4231, test case 2: the key "Jefe", written as hex as a TSIG
        // secret is given.
        assert_eq!(
            mac("4a656665", b"what do ya want for nothing?"),
            crate::dns::unhex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843")
        );
        assert_eq!(mac("not hex", b""), None);
    }
    #[test]
    fn the_terms_are_read_as_atomos_test_writes_them() {
        let temporary = workspace("read");
        let at = temporary.path();
        let signed = handed(at, Protocol::Rfc2136, "ns1.example.net:5353", "AAECAw==");
        assert_eq!(signed.domain, "office.example.com");
        assert_eq!(
            signed.update,
            Update::Rfc2136 {
                zone: "example.com".to_owned(),
                key: "office".to_owned(),
                secret: "00010203".to_owned(),
                primary: "ns1.example.net".to_owned(),
            }
        );
        assert_eq!(
            signed.serves,
            [
                Served {
                    update: true,
                    host: "ns1.example.net".to_owned(),
                    port: 5353
                },
                Served {
                    update: false,
                    host: "checkip.example.net".to_owned(),
                    port: 443
                }
            ]
        );
        for refused in [
            "",
            "domain\toffice.example.com\n",
            "domain\toffice.example.com\nrfc2136\texample.com\tk\tnot hex\tns1\n",
            "domain\toffice.example.com\ndyndns2\t/nic/update\tBasic x\nserve\tupdate\th\t0\n",
            "something\telse\n",
        ] {
            assert!(Terms::read(refused).is_err(), "{refused:?}");
        }
    }

    /// `request`, as socat hands it, answered as the provider in `at`
    /// answers it from `peer`.
    fn asked(at: &Path, address: bool, request: &str) -> String {
        let mut out = Vec::new();
        https(
            at,
            address,
            Some(Ipv4Addr::new(203, 0, 113, 10)),
            request.as_bytes(),
            &mut out,
        )
        .expect("answered");
        String::from_utf8(out).expect("text")
    }

    #[test]
    fn the_provider_serves_a_request_from_its_directory_as_its_arguments_say() {
        let temporary = workspace("serve");
        let at = temporary.path();
        let _ = handed(
            at,
            Protocol::Dyndns2,
            "https://dyndns.example.net/nic/update",
            "pass:word",
        );
        let directory = at.display().to_string();
        let mut out = Vec::new();
        serve_request(
            std::slice::from_ref(&directory),
            "GET /elsewhere HTTP/1.1\r\n\r\n".as_bytes(),
            &mut out,
        )
        .expect("answered");
        assert!(String::from_utf8_lossy(&out).starts_with("HTTP/1.1 404 Not Found\r\n"));
        let mut out = Vec::new();
        serve_request(
            &[directory.clone(), "address".to_owned()],
            "GET / HTTP/1.1\r\n\r\n".as_bytes(),
            &mut out,
        )
        .expect("answered");
        for wrong in [
            Vec::new(),
            vec![directory.clone(), "addresses".to_owned()],
            vec![directory, "address".to_owned(), "more".to_owned()],
        ] {
            assert!(
                serve_request(&wrong, &b""[..], Vec::new()).is_err(),
                "{wrong:?}"
            );
        }
        let gone = at.join("gone").display().to_string();
        assert!(
            serve_request(&[gone], &b""[..], Vec::new()).is_err(),
            "no terms there"
        );
    }

    #[test]
    fn a_dyndns2_update_is_taken_from_the_account_alone() {
        let temporary = workspace("dyndns2");
        let at = temporary.path();
        let _ = handed(
            at,
            Protocol::Dyndns2,
            "https://dyndns.example.net/nic/update",
            "pass:word",
        );
        // office:pass:word, as Basic authentication writes it.
        let basic = "Basic b2ZmaWNlOnBhc3M6d29yZA==";
        let update = |query: &str, authorization: &str| {
            asked(
                at,
                false,
                &format!(
                    "GET /nic/update?{query} HTTP/1.1\r\nHost: dyndns.example.net\r\n\
                     authorization: {authorization}\r\n\r\n"
                ),
            )
        };
        let first = update("hostname=office.example.com&myip=203.0.113.10", basic);
        assert!(first.starts_with("HTTP/1.1 200 OK\r\n"), "{first}");
        assert!(first.ends_with("\r\n\r\ngood 203.0.113.10"), "{first}");
        assert_eq!(record(at), [Ipv4Addr::new(203, 0, 113, 10)]);
        assert!(
            update("hostname=office.example.com&myip=203.0.113.10", basic)
                .ends_with("nochg 203.0.113.10")
        );
        // Where it says no address, the one it asked from, as Dyn takes it.
        assert!(update("hostname=Office.Example.com.", basic).ends_with("nochg 203.0.113.10"));
        for (query, authorization, said) in [
            (
                "hostname=office.example.com&myip=192.0.2.9",
                "Basic b3RoZXI6b25l",
                "badauth",
            ),
            ("hostname=shop.example.com&myip=192.0.2.9", basic, "nohost"),
            ("myip=192.0.2.9", basic, "notfqdn"),
            ("hostname=office.example.com&myip=nowhere", basic, "dnserr"),
        ] {
            assert!(
                update(query, authorization).ends_with(said),
                "{query} {said}"
            );
        }
        assert_eq!(record(at), [Ipv4Addr::new(203, 0, 113, 10)], "unchanged");
        // Anything else is nothing here, unless it says where a machine
        // asks from.
        let other = "GET /ip HTTP/1.1\r\nHost: checkip.example.net\r\n\r\n";
        assert!(asked(at, false, other).starts_with("HTTP/1.1 404"));
        assert!(asked(at, true, other).ends_with("\r\n\r\n203.0.113.10"));
    }

    /// A question for `name`, of `kind`, unsigned.
    fn question(name: &str, kind: u16) -> Vec<u8> {
        let mut out = vec![0x12, 0x34, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        out.extend_from_slice(&super::wire(name));
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out
    }

    #[test]
    fn a_connection_not_accepted_is_waited_out_and_the_next_conversed_with() {
        use std::io::{Read as _, Write as _};

        use atomos_cryptography::tls::Uninterrupted;
        use atomos_testkit::timeout::Timeout;

        // Out of descriptors twice, then a client asking for the zone, then
        // out of descriptors once more: each failure waited out, twice as long
        // as the one before, a run begun again after the connection between
        // -- and the client answered on a thread of its own.
        let temporary = workspace("accepting");
        let at = temporary.path();
        let terms = handed(at, Protocol::Rfc2136, "ns1.example.net", "AAECAw==");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let mut client = std::net::TcpStream::connect(listener.local_addr().expect("its address"))
            .expect("connected");
        let asked = question("example.com", 6);
        let length = u16::try_from(asked.len()).expect("short");
        client
            .write_all(&[&length.to_be_bytes()[..], &asked].concat())
            .expect("asked");
        let (accepted, _) = listener.accept().expect("the client's connection");
        let out_of_descriptors = || Err(std::io::Error::from_raw_os_error(24));
        let mut paused = Vec::new();
        conversing(
            vec![
                out_of_descriptors(),
                out_of_descriptors(),
                Ok(accepted),
                out_of_descriptors(),
            ],
            "127.0.0.1:53",
            &terms,
            at,
            |pause| paused.push(pause.as_millis()),
        );
        assert_eq!(paused, [10, 20, 10]);
        let mut client = Uninterrupted::new(client, Timeout::Answer.duration());
        let mut length = [0_u8; 2];
        client.read_exact(&mut length).expect("the answer's length");
        let mut reply = vec![0_u8; usize::from(u16::from_be_bytes(length))];
        client.read_exact(&mut reply).expect("the answer");
        assert_eq!(&reply[..2], &asked[..2], "the question's own id");
        assert_eq!(reply[3] & 0x0f, 0, "the zone's SOA, answered");
    }

    #[test]
    fn the_zone_is_answered_for_and_an_unsigned_update_is_refused() {
        let temporary = workspace("rfc2136");
        let at = temporary.path();
        let terms = handed(at, Protocol::Rfc2136, "ns1.example.net", "AAECAw==");
        let rcode = |reply: &[u8]| reply[3] & 0x0f;
        let counts =
            |reply: &[u8]| [6, 8, 10].map(|at| u16::from_be_bytes([reply[at], reply[at + 1]]));
        // The zone's SOA, where the zone is asked for; in the authority
        // section, where a name in it is -- as nsupdate finds the zone.
        let zone = answer(&question("example.com", 6), &terms, at, 0).expect("an answer");
        assert_eq!((rcode(&zone), counts(&zone)), (0, [1, 0, 0]));
        let domain = answer(&question("office.example.com", 6), &terms, at, 0).expect("one");
        assert_eq!((rcode(&domain), counts(&domain)), (0, [0, 1, 0]));
        let missing = answer(&question("shop.example.com", 1), &terms, at, 0).expect("one");
        assert_eq!((rcode(&missing), counts(&missing)), (3, [0, 1, 0]));
        let elsewhere = answer(&question("example.net", 6), &terms, at, 0).expect("one");
        assert_eq!((rcode(&elsewhere), counts(&elsewhere)), (5, [0, 0, 0]));
        // The domain's address, once there is one.
        std::fs::write(at.join(super::RECORD), "203.0.113.10\n").expect("written");
        let address = answer(&question("office.example.com", 1), &terms, at, 0).expect("one");
        assert_eq!((rcode(&address), counts(&address)), (0, [1, 0, 0]));
        assert!(address.ends_with(&[0, 4, 203, 0, 113, 10]));
        // An update nobody signed is refused, and changes nothing.
        let mut unsigned = question("example.com", 6);
        unsigned[2] = 5 << 3;
        let refused = answer(&unsigned, &terms, at, 0).expect("an answer");
        assert_eq!(rcode(&refused), 5);
        assert_eq!(refused[2] >> 3 & 0x0f, 5, "an update's answer");
        // One signed with a key the provider does not know is told so, and
        // answered without a signature it could not make.
        let mut stranger = unsigned.clone();
        stranger[11] = 1;
        let mut data = super::wire("hmac-sha256");
        data.extend_from_slice(&[0, 0, 0, 0, 0, 1, 1, 44, 0, 0, 0x12, 0x34, 0, 0, 0, 0]);
        stranger.extend_from_slice(&super::rr("someone-else", 250, 255, 0, &data));
        let told = answer(&stranger, &terms, at, 0).expect("an answer");
        assert_eq!(rcode(&told), 9, "NOTAUTH");
        assert!(told.ends_with(&[0x12, 0x34, 0, 17, 0, 0]), "BADKEY");
        assert_eq!(record(at), [Ipv4Addr::new(203, 0, 113, 10)], "unchanged");
        // dyndns2's provider is no zone server.
        let temporary_other = workspace("rfc2136-dyndns2");
        let other = temporary_other.path();
        let dyndns2 = handed(other, Protocol::Dyndns2, "https://d.example.net/u", "a");
        assert!(answer(&question("example.com", 6), &dyndns2, other, 0).is_none());
    }
}
