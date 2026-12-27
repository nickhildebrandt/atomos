// SPDX-License-Identifier: Apache-2.0

//! The provider a machine keeps its domain with, as the prober stands for it
//! in a test (Q-135, Q-170): dyndns2's update and the address `address_from`
//! asks for, over HTTPS this daemon serves itself ([`Https`]) -- with the
//! world's certificate, which only a test image trusts -- and the zone's
//! primary server, which takes an RFC 2136 update signed with the key the
//! test's copy of the vault holds (TSIG, RFC 8945), its MAC computed by
//! OpenSSL, which this daemon links for its TLS checker, over DNS over TLS
//! alone (RFC 7858), under the world's certificate again: a client that
//! asks it in the clear is told nothing.
//!
//! What the provider was told it keeps in one file, `record`: the addresses
//! the domain is at, a line each -- what the claim that the record is kept
//! asks. The secret is in `terms`, beside it, which only root reads.

use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use atomos_cryptography::tls::{Server, Stream, Uninterrupted};
use atomos_dns::message::{
    self, CLASS_ANY, CLASS_IN, CLASS_NONE, Data, Flag, Flags, HEADER, Message, OPCODE_QUERY,
    OPCODE_UPDATE, Question, RCODE_FORMERR, RCODE_NOERROR, RCODE_NOTAUTH, RCODE_NOTIMP,
    RCODE_NXDOMAIN, RCODE_REFUSED, RCODE_SERVFAIL, Record, TYPE_A, TYPE_ANY, TYPE_SOA,
};
use atomos_dns::name::Name;
use atomos_dns::tsig::{self, BADKEY, BADSIG, BADTIME, Signature, Signed};
use atomos_http::Request;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};
use atomos_uri::{Query, Reference};

use crate::dns::unhex;

/// What the provider holds to, as `atomos test` hands it: the domain, the
/// update it takes and how, and where it is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Terms {
    /// The domain it keeps.
    pub(crate) domain: Name,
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
        zone: Name,
        /// The key's name.
        key: Name,
        /// The key's secret, hex.
        secret: String,
        /// The server's own name, as the zone's SOA names its primary.
        primary: Name,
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

/// How far apart two clocks may be, in seconds, as RFC 8945 §5.2.3
/// recommends.
const FUDGE: u16 = 300;

impl Terms {
    /// As `terms` writes them: `domain` and the name; `dyndns2`, the path
    /// and the authorization, or `rfc2136`, the zone, the key's name, its
    /// secret in hex and the primary's name; and for each place it is asked,
    /// `serve`, `update` or `address`, the host and the port -- a line each,
    /// the fields apart by tabs. A line with a name that is no domain name
    /// is refused, as a line of no kind is.
    pub(crate) fn read(text: &str) -> Result<Self, String> {
        let mut domain = None;
        let mut update = None;
        let mut serves = Vec::new();
        for line in text.lines().filter(|line| !line.is_empty()) {
            let fields: Vec<&str> = line.split('\t').collect();
            // The field and its value alone: a line of `rfc2136` holds the
            // key's secret, which no error says (§6).
            let named = |field: &str, name: &str| {
                name.parse::<Name>().map_err(|error| {
                    format!(
                        "the provider's terms: the {field} {name:?} is no name: {}",
                        atomos_error::said(&error)
                    )
                })
            };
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
                ["domain", name] => domain = Some(named("domain", name)?),
                ["dyndns2", path, authorization] => {
                    update = Some(Update::Dyndns2 {
                        path: path.to_owned(),
                        authorization: authorization.to_owned(),
                    });
                }
                ["rfc2136", zone, key, secret, primary] if unhex(secret).is_some() => {
                    update = Some(Update::Rfc2136 {
                        zone: named("zone", zone)?,
                        key: named("key's name", key)?,
                        secret: secret.to_ascii_lowercase(),
                        primary: named("primary", primary)?,
                    });
                }
                // Its kind alone, as above: the line may hold a secret.
                _ => {
                    return Err(format!(
                        "the provider's terms: a line of {:?} is none of them",
                        fields[0]
                    ));
                }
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
fn keep(directory: &Path, addresses: &[Ipv4Addr]) -> Result<(), std::io::Error> {
    let written = addresses.iter().fold(String::new(), |mut out, address| {
        let _ = writeln!(out, "{address}");
        out
    });
    replace(
        &directory.join(RECORD),
        Attributes::mode(0o644),
        Existing::Replaced,
        |mut file| file.write_all(written.as_bytes()),
    )
}

/// The TLS a request of one of the world's servers over HTTPS comes over.
type Held = Stream<Uninterrupted<TcpStream>>;

/// What answers such a request: read from and answered on the TLS it came
/// over, from the IPv4 address it came from, where it came from one.
type Answering = dyn Fn(&mut Held, Option<Ipv4Addr>) -> Result<(), std::io::Error> + Send + Sync;

/// One of the world's servers over HTTPS -- its provider's ([`https`]) and
/// its pages' ([`crate::page::answer`]) -- bound at its address and port:
/// each connection on a thread of its own, held over the TLS every server
/// of atomos's speaks to the outside
/// (`atomos_cryptography::policy::TLS_SERVING`, D-20261227-1555-8) under
/// the world's certificate, and its one request answered. A machine's
/// client, which asks the outside for the highest key exchange or the
/// middle one, is so served as a server that has them serves it.
pub(crate) struct Https {
    /// The address and port, as written.
    at: String,
    /// What it accepts on.
    listener: TcpListener,
    /// The TLS it holds with each client.
    server: Arc<Server>,
    /// What answers each request.
    answer: Arc<Answering>,
}

impl Https {
    /// Bound at `at`, presenting the world's certificate and its key the
    /// prober wrote into `directory`, each request answered by `answer`.
    ///
    /// # Errors
    ///
    /// The certificate or its key could not be read, or the address could
    /// not be had.
    pub(crate) fn bound(
        at: &str,
        directory: &Path,
        answer: impl Fn(&mut Held, Option<Ipv4Addr>) -> Result<(), std::io::Error>
        + Send
        + Sync
        + 'static,
    ) -> Result<Self, String> {
        let (certificate, key) = (
            directory.join(crate::probe::CERTIFICATE),
            directory.join(crate::probe::KEY),
        );
        let server = crate::dns::presented((&certificate, &key))?;
        let listener = TcpListener::bind(at)
            .map_err(|error| format!("{at}: {}", atomos_error::said(&error)))?;
        Ok(Self {
            at: at.to_owned(),
            listener,
            server: Arc::new(server),
            answer: Arc::new(answer),
        })
    }

    /// Each connection accepted answered, until stopped, and one that was
    /// not -- a handshake refused among them -- said in the journal with
    /// why: one that could not be accepted waited out and said, as every
    /// server of atomos's waits it out ([`atomos_serving::accepting`]).
    pub(crate) fn serve(self) {
        let Self {
            at,
            listener,
            server,
            answer,
        } = self;
        #[expect(
            clippy::disallowed_methods,
            reason = "the accept loop's backoff (atomos_serving::accepting): a process out of \
                      descriptors is let time pass before it accepts again, and nothing says \
                      when a descriptor is closed"
        )]
        atomos_serving::accepting::serve(
            listener.incoming(),
            &at,
            |stream| {
                let (server, answer, at) = (Arc::clone(&server), Arc::clone(&answer), at.clone());
                std::thread::spawn(move || {
                    if let Err(why) = exchanged(stream, &server, &*answer) {
                        crate::say(
                            atomos_journal::Priority::Info,
                            &format!(
                                "{at}: a request is not answered: {}",
                                atomos_error::said(&why)
                            ),
                        );
                    }
                });
            },
            std::thread::sleep,
            |priority, _, line| crate::say(priority, line),
        );
    }
}

/// The one request on `stream`, over the TLS `server` holds with it,
/// answered by `answer` with the address it came from: TLS's closure after
/// an answer written whole, never after one that failed (decision 0261,
/// amended 2026-12-23).
fn exchanged(stream: TcpStream, server: &Server, answer: &Answering) -> Result<(), std::io::Error> {
    let peer = match stream.peer_addr()? {
        SocketAddr::V4(peer) => Some(*peer.ip()),
        SocketAddr::V6(_) => None,
    };
    let mut tls = server
        .accept(Uninterrupted::new(stream, PATIENCE))
        .map_err(std::io::Error::other)?;
    answer(&mut tls, peer)?;
    tls.close();
    Ok(())
}

/// `serve-provider <address:port> <directory> [address]`: the provider's
/// HTTPS at the address and port, under the world's certificate and its key
/// the prober wrote into the directory -- dyndns2's update and, with
/// `address`, the address a request came from wherever else it asks, as
/// [`https`] answers them from the terms there.
///
/// # Errors
///
/// Other arguments, or a server that could not be bound ([`Https::bound`]).
pub(crate) fn serving(arguments: &[String]) -> Result<Https, String> {
    let (at, directory, address) = match arguments {
        [at, directory] => (at, directory, false),
        [at, directory, address] if address == "address" => (at, directory, true),
        _ => {
            return Err(
                "its arguments are the address and port, the provider's directory and \
                 `address`, or not"
                    .to_owned(),
            );
        }
    };
    let answered = PathBuf::from(directory);
    Https::bound(at, Path::new(directory), move |stream, peer| {
        https(&answered, address, peer, stream)
    })
}

/// One request, read from `stream` once the TLS is held, answered on it
/// ([`crate::page::answered_once`]): dyndns2's update where it is one,
/// `address` where the provider says where a machine asks from -- `peer` --
/// and 404 otherwise.
pub(crate) fn https(
    directory: &Path,
    address: bool,
    peer: Option<Ipv4Addr>,
    stream: impl Read + Write,
) -> Result<(), std::io::Error> {
    let terms = std::fs::read_to_string(directory.join(TERMS))
        .map_err(std::io::Error::other)
        .and_then(|text| Terms::read(&text).map_err(std::io::Error::other))?;
    crate::page::answered_once(stream, |request| {
        answered(request, &terms, address, peer, directory)
    })
}

/// What `request` is answered with: dyndns2's return codes, as Dyn's Remote
/// Access API documents them, or the address asked from. The target is
/// read by atomos-uri's one reader of URI references, its query's names
/// and values decoded by its one reader of a query; a query that does not
/// decode to UTF-8 names nothing.
fn answered(
    request: &Request,
    terms: &Terms,
    address: bool,
    peer: Option<Ipv4Addr>,
    directory: &Path,
) -> Result<(u16, String), std::io::Error> {
    let target = if request.method() == "GET" {
        request.target()
    } else {
        ""
    };
    let target = Reference::read(target).ok();
    let header = |name: &str| request.fields().text(name);
    if let Update::Dyndns2 {
        path: updated,
        authorization,
    } = &terms.update
        && target.as_ref().map(Reference::path) == Some(updated.as_str())
    {
        if header("Authorization") != Some(authorization.as_str()) {
            return Ok((401, "badauth".to_owned()));
        }
        let query = target
            .as_ref()
            .and_then(Reference::query)
            .and_then(|query| Query::read(query).ok())
            .unwrap_or_default();
        let field = |name: &'static str| query.values(name).next();
        let Some(hostname) = field("hostname") else {
            return Ok((200, "notfqdn".to_owned()));
        };
        if hostname.parse::<Name>().ok().as_ref() != Some(&terms.domain) {
            return Ok((200, "nohost".to_owned()));
        }
        // Where it says none, the address it asked from, as Dyn takes it.
        let Some(asked) = field("myip").map_or(peer, |myip| myip.parse().ok()) else {
            return Ok((200, "dnserr".to_owned()));
        };
        if record(directory) == [asked] {
            return Ok((200, format!("nochg {asked}")));
        }
        keep(directory, &[asked])?;
        return Ok((200, format!("good {asked}")));
    }
    match (address, peer) {
        (true, Some(peer)) => Ok((200, peer.to_string())),
        _ => Ok((404, "nothing here".to_owned())),
    }
}

/// Answer the zone's questions and take its updates over TLS at `at` --
/// DNS over TLS (RFC 7858), presenting the world's certificate and its key
/// the prober wrote into `directory` -- from the terms there: bound first
/// ([`zone_bound`]), then served for as long as connections come
/// ([`zone_serving`]). A listener of the kernel's takes them for good, so it
/// ends only by a failure.
///
/// # Errors
///
/// The terms, the certificate or its key could not be read, or the address
/// could not be had.
pub(crate) fn serve(at: &str, directory: &Path) -> Result<std::convert::Infallible, String> {
    let (listener, terms) = zone_bound(at, directory)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "debt (ci/listeners.tsv): testd's provider servers, accepted by loops of their \
                  own; the accept loop is atomos_serving::accepting's"
    )]
    let connections = listener.incoming();
    zone_serving(connections, at, &terms, directory)
}

/// What the zone's server at `at` serves by, before it answers anything:
/// the provider's terms in `directory`, read, and a listener had at `at`
/// -- or why either could not be.
///
/// # Errors
///
/// The terms could not be read, or the address could not be had.
fn zone_bound(at: &str, directory: &Path) -> Result<(TcpListener, Terms), String> {
    let terms = std::fs::read_to_string(directory.join(TERMS))
        .map_err(|error| format!("the provider's terms: {}", atomos_error::said(&error)))
        .and_then(|text| Terms::read(&text))?;
    let listener =
        TcpListener::bind(at).map_err(|error| format!("{at}: {}", atomos_error::said(&error)))?;
    Ok((listener, terms))
}

/// Answer the zone's questions and take its updates over TLS on the
/// `connections` of the socket `at` -- presenting the world's certificate
/// and its key the prober wrote into `directory` -- from the `terms` there:
/// a client a thread, its messages answered one after the other, for as
/// long as connections come.
///
/// # Errors
///
/// The certificate or its key could not be read, or the connections ended.
fn zone_serving(
    connections: impl IntoIterator<Item = Result<TcpStream, std::io::Error>>,
    at: &str,
    terms: &Terms,
    directory: &Path,
) -> Result<std::convert::Infallible, String> {
    let (certificate, key) = (
        directory.join(crate::probe::CERTIFICATE),
        directory.join(crate::probe::KEY),
    );
    let server = Arc::new(crate::dns::presented((&certificate, &key))?);
    #[expect(
        clippy::disallowed_methods,
        reason = "the accept loop's backoff (atomos_serving::accepting): a process out of \
                  descriptors is let time pass before it accepts again, and nothing says when a \
                  descriptor is closed"
    )]
    conversing(
        connections,
        (at, &server),
        terms,
        directory,
        std::thread::sleep,
    );
    Err(format!("{at}: no more connections are taken"))
}

/// Each of `connections` a conversation on a thread of its own, from the
/// `terms` in `directory`, for as long as they come: one that could not be
/// accepted waited out by `pause` and said, as [`atomos_serving::accepting`]
/// has it -- never asked again at once, which spins at a whole core while the
/// process is out of descriptors.
fn conversing(
    connections: impl IntoIterator<Item = Result<TcpStream, std::io::Error>>,
    (socket, server): (&str, &Arc<Server>),
    terms: &Terms,
    directory: &Path,
    pause: impl FnMut(Duration),
) {
    let kept = Arc::new(Mutex::new(()));
    atomos_serving::accepting::serve(
        connections,
        socket,
        |stream| {
            let (server, terms, directory, kept) = (
                Arc::clone(server),
                terms.clone(),
                directory.to_owned(),
                kept.clone(),
            );
            std::thread::spawn(move || {
                let _ = conversation(stream, &server, &terms, &directory, &kept);
            });
        },
        pause,
        |priority, _, line| crate::say(priority, line),
    );
}

/// One client's messages over the TLS `server` holds with it, each after
/// its length, until it stops: none from a client that speaks no TLS.
fn conversation(
    stream: TcpStream,
    server: &Server,
    terms: &Terms,
    directory: &Path,
    kept: &Mutex<()>,
) -> Result<(), std::io::Error> {
    let mut stream = server
        .accept(Uninterrupted::new(stream, PATIENCE))
        .map_err(std::io::Error::other)?;
    while let Some(message) = atomos_dns::tcp::read(&mut stream)? {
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
        atomos_dns::tcp::write(&mut stream, &answer)?;
    }
    Ok(())
}

/// What the zone server answers from: the zone, the primary its SOA names,
/// the domain it keeps and the directory the domain's addresses are kept in.
struct Authority<'a> {
    zone: &'a Name,
    primary: &'a Name,
    domain: &'a Name,
    directory: &'a Path,
}

/// The answer to `message`, from the provider's `terms` and what it holds
/// in `directory`, at `now`: a question for the zone's SOA or the domain's
/// address, or an update signed with the key. A message signed with the key
/// is answered signed, as a client that signs believes no other answer; one
/// signed with another key, or wrongly, is answered with TSIG's error alone.
/// A message that cannot be read is answered FORMERR with its id and
/// operation and nothing else, as BIND answers it; none for what has no
/// header to echo, and none from a provider that is no zone server.
fn answer(message: &[u8], terms: &Terms, directory: &Path, now: u64) -> Option<Vec<u8>> {
    let Update::Rfc2136 {
        zone,
        key,
        secret,
        primary,
    } = &terms.update
    else {
        return None;
    };
    let read = message::read(message)
        .and_then(|request| tsig::read(message).map(|signed| (request, signed)));
    let Ok((request, signed)) = read else {
        let header = message.get(..HEADER)?;
        let opcode = Flags::from_bits(u16::from_be_bytes([header[2], header[3]])).opcode();
        return Message {
            id: u16::from_be_bytes([header[0], header[1]]),
            flags: flags(opcode, RCODE_FORMERR),
            ..Message::default()
        }
        .bytes()
        .ok();
    };
    let authority = Authority {
        zone,
        primary,
        domain: &terms.domain,
        directory,
    };
    replied(&request, signed.as_ref(), (key, secret), &authority, now).ok()
}

/// The reply to `request`, read whole, `signed` with the signature it
/// ended in where it ended in one, from `authority` at `now`.
fn replied(
    request: &Message,
    signed: Option<&Signed>,
    (key, secret): (&Name, &str),
    authority: &Authority<'_>,
    now: u64,
) -> Result<Vec<u8>, atomos_dns::Error> {
    let Some(asked) = request.questions.first() else {
        return reply(request, RCODE_FORMERR).bytes();
    };
    // Believed, where it is signed: TSIG's errors answered unsigned but
    // BADTIME, which is signed with the provider's own time.
    let verified = match signed {
        None => None,
        Some(signed) => {
            let told = |error: u16| {
                let unsigned = reply(request, RCODE_NOTAUTH).bytes()?;
                tsig::signed(
                    &unsigned,
                    &signed.key,
                    &Signature {
                        algorithm: tsig::hmac_sha256(),
                        signed: signed.signature.signed,
                        fudge: FUDGE,
                        mac: Vec::new(),
                        original_id: request.id,
                        error,
                        other: Vec::new(),
                    },
                )
            };
            if signed.key != *key || signed.signature.algorithm != tsig::hmac_sha256() {
                return told(BADKEY);
            }
            // A MAC that cannot be made is none the key made; one that can
            // is compared whole, in constant time (RFC 8945 section 5.2.2).
            let held = tsig::covered(None, &signed.unsigned, &signed.key, &signed.signature)
                .ok()
                .and_then(|covered| {
                    keyed(secret)?
                        .verify::<{ atomos_cryptography::mac::LENGTH }>(
                            &covered,
                            &signed.signature.mac,
                        )
                        .ok()
                });
            if held != Some(true) {
                return told(BADSIG);
            }
            if signed.signature.signed.abs_diff(now) > u64::from(signed.signature.fudge) {
                let time = now.to_be_bytes()[2..].to_vec();
                return signing(
                    (key, secret),
                    &signed.signature.mac,
                    &reply(request, RCODE_NOTAUTH),
                    (now, BADTIME, time),
                );
            }
            Some(signed.signature.mac.as_slice())
        }
    };
    let body = match request.flags.opcode() {
        OPCODE_QUERY => {
            let (rcode, answers, authorities) = questioned(asked, authority)?;
            Message {
                answers,
                authorities,
                ..reply(request, rcode)
            }
        }
        // An update is taken signed with the key, or not at all.
        OPCODE_UPDATE if verified.is_none() => reply(request, RCODE_REFUSED),
        OPCODE_UPDATE => reply(request, updated(request, authority)),
        _ => reply(request, RCODE_NOTIMP),
    };
    match verified {
        Some(request_mac) => signing(
            (key, secret),
            request_mac,
            &body,
            (now, u16::from(RCODE_NOERROR), Vec::new()),
        ),
        None => body.bytes(),
    }
}

/// A reply's flags: a response of the operation `opcode`, said with
/// authority, with `rcode`.
fn flags(opcode: u8, rcode: u8) -> Flags {
    Flags::default()
        .with(Flag::Response, true)
        .with(Flag::Authoritative, true)
        .with_opcode(opcode)
        .with_rcode(rcode)
}

/// The reply to `request` with `rcode` and no records: its id, its first
/// question echoed as it was asked.
fn reply(request: &Message, rcode: u8) -> Message {
    Message {
        id: request.id,
        flags: flags(request.flags.opcode(), rcode),
        questions: request.questions.iter().take(1).cloned().collect(),
        ..Message::default()
    }
}

/// What a question `asked` is answered with from `authority`: its response
/// code, and its answer and authority sections -- the zone's SOA, for
/// whoever is finding the zone, and the domain's addresses.
fn questioned(
    asked: &Question,
    authority: &Authority<'_>,
) -> Result<(u8, Vec<Record>, Vec<Record>), atomos_dns::Error> {
    // The zone's SOA: its primary, its hostmaster, and numbers a minute's
    // record needs.
    let soa = Record {
        name: authority.zone.clone(),
        class: CLASS_IN,
        ttl: 3600,
        data: Data::StartOfAuthority {
            primary: authority.primary.clone(),
            mailbox: Name::below(b"hostmaster", authority.zone)?,
            serial: 1,
            refresh: 3600,
            retry: 600,
            expire: 86_400,
            minimum: 60,
        },
    };
    let held = record(authority.directory);
    let name = &asked.name;
    Ok(match (name.is_within(authority.zone), asked.kind) {
        (false, _) => (RCODE_REFUSED, Vec::new(), Vec::new()),
        (true, TYPE_SOA) if name == authority.zone => (RCODE_NOERROR, vec![soa], Vec::new()),
        (true, TYPE_A) if name == authority.domain && !held.is_empty() => (
            RCODE_NOERROR,
            held.iter()
                .map(|address| Record {
                    name: authority.domain.clone(),
                    class: CLASS_IN,
                    ttl: 60,
                    data: Data::Address4(*address),
                })
                .collect(),
            Vec::new(),
        ),
        (true, _) if name == authority.domain || name == authority.zone => {
            (RCODE_NOERROR, Vec::new(), vec![soa])
        }
        (true, _) => (RCODE_NXDOMAIN, Vec::new(), vec![soa]),
    })
}

/// What an update the key signed comes to: the domain's addresses changed as
/// it says, where it is an update of the zone that changes them and nothing
/// else, and its response code.
fn updated(request: &Message, authority: &Authority<'_>) -> u8 {
    if !matches!(
        &request.questions[..],
        [zone] if zone.kind == TYPE_SOA && zone.name == *authority.zone
    ) {
        return RCODE_NOTAUTH;
    }
    // Nothing is assumed of what is there: an update that asks something of
    // it first is one this provider does not take.
    if !request.answers.is_empty() {
        return RCODE_NOTIMP;
    }
    let mut addresses = record(authority.directory);
    for update in &request.authorities {
        // The key keeps the domain's address, and nothing else.
        if update.name != *authority.domain || !matches!(update.kind(), TYPE_A | TYPE_ANY) {
            return RCODE_REFUSED;
        }
        match (update.class, &update.data) {
            (CLASS_IN, Data::Address4(address)) if update.ttl > 0 => {
                if !addresses.contains(address) {
                    addresses.push(*address);
                }
            }
            (CLASS_ANY, Data::Other { data, .. }) if data.is_empty() => addresses.clear(),
            (CLASS_NONE, Data::Address4(address)) => addresses.retain(|kept| kept != address),
            _ => return RCODE_FORMERR,
        }
    }
    if keep(authority.directory, &addresses).is_err() {
        return RCODE_SERVFAIL;
    }
    RCODE_NOERROR
}

/// `reply`, signed with the key over the request's MAC `request` (RFC 8945
/// section 4.3.1): its TSIG record, at `now`, with `error` and `other` data.
fn signing(
    (key, secret): (&Name, &str),
    request: &[u8],
    reply: &Message,
    (now, error, other): (u64, u16, Vec<u8>),
) -> Result<Vec<u8>, atomos_dns::Error> {
    let unsigned = reply.bytes()?;
    let mut signature = Signature {
        algorithm: tsig::hmac_sha256(),
        signed: now,
        fudge: FUDGE,
        mac: Vec::new(),
        original_id: reply.id,
        error,
        other,
    };
    let covered = tsig::covered(Some(request), &unsigned, key, &signature)?;
    signature.mac = mac(secret, &covered).unwrap_or_default();
    tsig::signed(&unsigned, key, &signature)
}

/// The key of the secret `secret`, hex, of the policy's MAC, HMAC-SHA256,
/// at the length the terms give it: a provider's TSIG secret, whose length
/// is the provider's, not atomos's (EX-5, the policy's row of the MAC).
/// None where the secret is not hex, or the key is refused.
fn keyed(secret: &str) -> Option<atomos_cryptography::mac::Key> {
    let secret = atomos_secret::bytes(&unhex(secret)?);
    atomos_cryptography::mac::Key::over(
        atomos_cryptography::digest::Sha2::Sha256,
        secret.expose_secret(),
    )
    .ok()
}

/// HMAC-SHA256 of `data` with the key `secret`, hex: a reply's MAC. None
/// where the secret is not hex, or the MAC is refused.
fn mac(secret: &str, data: &[u8]) -> Option<Vec<u8>> {
    let tag: [u8; atomos_cryptography::mac::LENGTH] = keyed(secret)?.sign(data).ok()?;
    Some(tag.to_vec())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::net::Ipv4Addr;
    use std::path::Path;

    use atomos_config::expectations::wire::Keeper;
    use atomos_config::schema::dyndns::Protocol;
    use atomos_dns::message::{
        self, CLASS_ANY, CLASS_IN, CLASS_NONE, Data, Flag, Flags, Message, OPCODE_QUERY,
        OPCODE_UPDATE, Question, RCODE_FORMERR, RCODE_NOERROR, RCODE_NOTAUTH, RCODE_NOTIMP,
        RCODE_NXDOMAIN, RCODE_REFUSED, RCODE_SERVFAIL, Record, TYPE_A, TYPE_AAAA, TYPE_ANY,
        TYPE_SOA,
    };
    use atomos_dns::name::Name;
    use atomos_dns::tsig::{self, BADKEY, BADSIG, BADTIME, Signature};

    use super::{
        Https, RECORD, Served, TERMS, Terms, Update, answer, conversation, conversing, https, mac,
        record, serve, serving, zone_bound, zone_serving,
    };

    /// The secret of the key `atomos test` hands the provider in these
    /// tests, `AAECAw==`, as the terms write it: hex.
    const SECRET: &str = "00010203";

    /// When the provider is asked, in seconds since 1970.
    const NOW: u64 = 1_800_000_000;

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
            zone: name("example.net"),
            key: name("update"),
            secret: "68756e74657232".to_owned(),
            primary: name("ns1.example.net"),
        };
        assert_eq!(
            format!("{rfc2136:?}"),
            "Rfc2136 { zone: Name(\"example.net\"), key: Name(\"update\"), \
             primary: Name(\"ns1.example.net\"), .. }"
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

    /// `text`, a name.
    fn name(text: &str) -> Name {
        text.parse().expect("a name")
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
        assert_eq!(signed.domain, name("office.example.com"));
        assert_eq!(
            signed.update,
            Update::Rfc2136 {
                zone: name("example.com"),
                key: name("office"),
                secret: SECRET.to_owned(),
                primary: name("ns1.example.net"),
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
            let why = Terms::read(refused).expect_err(refused);
            assert!(!why.contains("not hex"), "{why}");
        }
    }

    #[test]
    fn a_terms_line_whose_name_is_no_domain_name_is_refused_with_why() {
        // A secret no error may say (§6), on every line of `rfc2136`.
        let secret = "5ec2e75ec2e7";
        let rfc2136 = format!("rfc2136\texample.com\toffice\t{secret}\tns1.example.net\n");
        assert!(Terms::read(&format!("domain\toffice.example.com.\n{rfc2136}")).is_ok());
        for (text, field, said) in [
            (
                format!("domain\toffice..example.com\n{rfc2136}"),
                "domain",
                "office..example.com",
            ),
            (
                format!(
                    "domain\toffice.example.com\nrfc2136\texample..com\toffice\t{secret}\tns1\n"
                ),
                "zone",
                "example..com",
            ),
            (
                format!(
                    "domain\toffice.example.com\nrfc2136\texample.com\t{}\t{secret}\tns1\n",
                    "k".repeat(64)
                ),
                "key's name",
                &"k".repeat(64),
            ),
            (
                format!(
                    "domain\toffice.example.com\nrfc2136\texample.com\toffice\t{secret}\tns1\\\n"
                ),
                "primary",
                "ns1\\",
            ),
        ] {
            let why = Terms::read(&text).expect_err(&text);
            assert!(
                why.starts_with(&format!(
                    "the provider's terms: the {field} {said:?} is no name: "
                )),
                "{why}"
            );
            assert!(!why.contains(secret), "{why}");
        }
    }

    /// `request` answered as the provider in `at` answers it from `peer`.
    fn asked(at: &Path, address: bool, request: &str) -> String {
        let mut exchange = Exchange::of(request.as_bytes());
        https(
            at,
            address,
            Some(Ipv4Addr::new(203, 0, 113, 10)),
            &mut exchange,
        )
        .expect("answered");
        String::from_utf8(exchange.answered).expect("text")
    }

    /// A connection as a test holds it: what it is asked, read from
    /// `asked`, and what it was answered.
    pub(crate) struct Exchange<R> {
        /// Where what it is asked is read.
        pub(crate) asked: R,
        /// What was written to it.
        pub(crate) answered: Vec<u8>,
    }

    impl<'a> Exchange<&'a [u8]> {
        /// A connection asked `asked`, answered nothing yet.
        pub(crate) fn of(asked: &'a [u8]) -> Self {
            Self {
                asked,
                answered: Vec::new(),
            }
        }
    }

    impl<R: std::io::Read> std::io::Read for Exchange<R> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.asked.read(buffer)
        }
    }

    impl<R> std::io::Write for Exchange<R> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.answered.write(bytes)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.answered.flush()
        }
    }

    /// A request that cannot be read: its connection broken.
    pub(crate) struct Broken;

    impl std::io::Read for Broken {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::ConnectionReset.into())
        }
    }

    #[test]
    fn a_request_the_provider_cannot_read_is_said_and_never_answered() {
        let temporary = workspace("broken");
        let _ = handed(
            temporary.path(),
            Protocol::Dyndns2,
            "https://dyndns.example.net/nic/update",
            "pass:word",
        );
        let mut broken = Exchange {
            asked: Broken,
            answered: Vec::new(),
        };
        let refused = https(temporary.path(), false, None, &mut broken).expect_err("unread");
        assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionReset);
        assert_eq!(broken.answered, b"");
    }

    /// The world's certificate for `host` and its key, written into `at`
    /// as the prober writes them, and the world's authority, PEM.
    pub(crate) fn certified(at: &Path, host: &str) -> String {
        let world = atomos_engine::world::signed(std::time::SystemTime::now(), &[host.to_owned()])
            .expect("the world");
        let key_at = world
            .clock
            .find("-----BEGIN PRIVATE KEY-----")
            .expect("a key");
        std::fs::write(at.join(crate::probe::CERTIFICATE), &world.clock[..key_at])
            .expect("written");
        std::fs::write(at.join(crate::probe::KEY), &world.clock[key_at..]).expect("written");
        atomos_engine::world::authority().expect("the world's authority")
    }

    /// `request` asked of `server`, serving on a thread of its own, as a
    /// machine's client asks a server of the outside for `host`, trusting
    /// `authority` -- the highest key exchange or the middle one, and no
    /// declared exception (D-20261227-1555-8) -- and what it was answered.
    pub(crate) fn asked_over_tls(
        server: Https,
        (host, authority): (&str, &str),
        request: &str,
    ) -> String {
        use std::io::{Read as _, Write as _};

        use atomos_cryptography::tls::{Certified, Client, Exceptions, NtsServer};
        use atomos_testkit::timeout::Timeout;

        let at = server.listener.local_addr().expect("its address");
        std::thread::spawn(move || server.serve());
        // The client's own certificate, which nothing here asks for: that
        // constructor's, a client of a server of the outside's.
        let (shown, key) = NtsServer::self_certified("office.test").expect("credentials");
        let certified = Certified::read(
            shown.as_bytes(),
            &atomos_secret::bytes(key.expose_secret().as_bytes()),
        )
        .expect("read");
        let mut tls = Client::trusting_authority_presenting(
            authority.as_bytes(),
            &certified,
            &Exceptions::default(),
        )
        .expect("a client")
        .connect(
            host,
            atomos_cryptography::tls::Uninterrupted::new(
                std::net::TcpStream::connect(at).expect("connected"),
                Timeout::Answer.duration(),
            ),
        )
        .expect("the world's TLS, at the highest exchange or the middle one");
        tls.write_all(request.as_bytes()).expect("asked");
        let mut answered = String::new();
        tls.read_to_string(&mut answered).expect("answered");
        answered
    }

    #[test]
    fn the_provider_serves_its_https_as_a_server_of_the_outside_speaks_tls() {
        // Requirement: the provider's dyndns2 update and its address are
        // served over the TLS every server of atomos's speaks to the
        // outside, which a machine's strict client reaches without an
        // exception (D-20261227-1555-8); the address it answers is the one
        // asked from, and a client that speaks no TLS is answered nothing.
        // Technique: one connection per class; oracle: the answers.
        let temporary = workspace("https");
        let at = temporary.path();
        let _ = handed(
            at,
            Protocol::Dyndns2,
            "https://dyndns.example.net/nic/update",
            "pass:word",
        );
        let authority = certified(at, "dyndns.example.net");
        let directory = at.display().to_string();
        let bound = |listening: &str| {
            serving(&[
                listening.to_owned(),
                directory.clone(),
                "address".to_owned(),
            ])
            .expect("bound")
        };
        let answered = asked_over_tls(
            bound("127.0.0.1:0"),
            ("dyndns.example.net", &authority),
            "GET / HTTP/1.1\r\nHost: dyndns.example.net\r\n\r\n",
        );
        assert!(
            answered.starts_with("HTTP/1.1 200 OK\r\n") && answered.ends_with("\r\n\r\n127.0.0.1"),
            "{answered}"
        );
        // Asked from IPv6's loopback: no IPv4 address to answer with.
        let answered = asked_over_tls(
            bound("[::1]:0"),
            ("dyndns.example.net", &authority),
            "GET / HTTP/1.1\r\nHost: dyndns.example.net\r\n\r\n",
        );
        assert!(
            answered.starts_with("HTTP/1.1 404 Not Found\r\n"),
            "{answered}"
        );
        // A request in the clear: what a TLS server says to what is no
        // handshake is an alert, if anything (RFC 9846 section 6).
        let clear = bound("127.0.0.1:0");
        let to = clear.listener.local_addr().expect("its address");
        std::thread::spawn(move || clear.serve());
        let mut client = atomos_cryptography::tls::Uninterrupted::new(
            std::net::TcpStream::connect(to).expect("connected"),
            atomos_testkit::timeout::Timeout::Answer.duration(),
        );
        std::io::Write::write_all(&mut client, b"GET / HTTP/1.1\r\n\r\n").expect("asked");
        let mut back = Vec::new();
        let _ = std::io::Read::read_to_end(&mut client, &mut back);
        assert!(back.is_empty() || back.first() == Some(&21), "{back:?}");
    }

    /// Requirement: the world's HTTPS takes dyndns2's update and says the
    /// address asked from to a client of another's that offers one hybrid
    /// key exchange alone -- the highest level's, and the middle level's --
    /// and refuses one that offers a classical key alone, keeping nothing
    /// it sent (D-20261227-1555-8). Technique: equivalence partitioning,
    /// one group offered each time. Oracle: OpenSSL's own client, Debian's
    /// pinned (decision 0077) -- the group it says it agreed, the alert it
    /// was refused with (`handshake_failure`, RFC 8446 section 6.2) -- and
    /// the provider's answer and record.
    #[test]
    #[ignore = "an oracle: needs the pinned openssl, and unshare, and the mechanism stage runs it"]
    fn the_provider_serves_openssl_s_client_over_either_hybrid_and_refuses_a_classical_key() {
        let temporary = workspace("foreign");
        let at = temporary.path();
        let _ = handed(
            at,
            Protocol::Dyndns2,
            "https://dyndns.example.net/nic/update",
            "pass:word",
        );
        let authority = at.join("authority.pem");
        std::fs::write(&authority, certified(at, "dyndns.example.net")).expect("written");
        let asked = |group: &str, request: &str| {
            let server = serving(&[
                "127.0.0.1:0".to_owned(),
                at.display().to_string(),
                "address".to_owned(),
            ])
            .expect("bound");
            let to = server.listener.local_addr().expect("its address");
            std::thread::spawn(move || server.serve());
            // The request is typed by the run's own thread: a client the
            // server refused may end before it reads its input, and the
            // write of a request nobody reads any more is no failure -- the
            // client's output says what it did. The client is the pinned
            // environment's, an oracle's, never the machine's.
            let words = atomos_testkit::oracle::words("openssl");
            let (program, first) = words.split_first().expect("a program");
            let ran = atomos_testkit::run::Run::new(program)
                .args(first)
                .args(["s_client", "-connect", &to.to_string()])
                .args(["-servername", "dyndns.example.net", "-groups", group])
                .args(["-tls1_3", "-verify_return_error", "-ign_eof", "-CAfile"])
                .args([&authority])
                .stdin(request.as_bytes().to_vec())
                .output()
                .expect("it ends");
            format!(
                "{}{}",
                String::from_utf8_lossy(&ran.stdout),
                String::from_utf8_lossy(&ran.stderr)
            )
        };
        // office:pass:word, as Basic authentication writes it.
        let update = |address: Ipv4Addr| {
            format!(
                "GET /nic/update?hostname=office.example.com&myip={address} HTTP/1.1\r\n\
                 Host: dyndns.example.net\r\nAuthorization: Basic b2ZmaWNlOnBhc3M6d29yZA==\r\n\r\n"
            )
        };
        for (group, address) in [
            ("SecP384r1MLKEM1024", Ipv4Addr::new(203, 0, 113, 7)),
            ("X25519MLKEM768", Ipv4Addr::new(203, 0, 113, 8)),
        ] {
            let kept = asked(group, &update(address));
            assert!(
                kept.contains(&format!("Negotiated TLS1.3 group: {group}\n")),
                "{kept}"
            );
            assert!(kept.contains("HTTP/1.1 200 OK\r\n"), "{kept}");
            assert!(kept.contains(&format!("\r\n\r\ngood {address}")), "{kept}");
            assert_eq!(record(at), [address]);
            let said = asked(group, "GET / HTTP/1.1\r\nHost: dyndns.example.net\r\n\r\n");
            assert!(said.contains("\r\n\r\n127.0.0.1"), "{said}");
        }
        // A classical key alone: refused at the handshake, the update unread.
        let refused = asked("X25519", &update(Ipv4Addr::new(192, 0, 2, 9)));
        assert!(refused.contains("SSL alert number 40"), "{refused}");
        assert_eq!(record(at), [Ipv4Addr::new(203, 0, 113, 8)]);
    }

    #[test]
    fn the_provider_is_bound_as_its_arguments_say() {
        let temporary = workspace("serve");
        let at = temporary.path();
        let directory = at.display().to_string();
        for wrong in [
            Vec::new(),
            vec!["127.0.0.1:0".to_owned()],
            vec![
                "127.0.0.1:0".to_owned(),
                directory.clone(),
                "addresses".to_owned(),
            ],
            vec![
                "127.0.0.1:0".to_owned(),
                directory.clone(),
                "address".to_owned(),
                "more".to_owned(),
            ],
        ] {
            assert_eq!(
                serving(&wrong).err().as_deref(),
                Some(
                    "its arguments are the address and port, the provider's directory and \
                     `address`, or not"
                ),
                "{wrong:?}"
            );
        }
        // No certificate the prober wrote.
        let certificate = at.join(crate::probe::CERTIFICATE);
        let why = serving(&["127.0.0.1:0".to_owned(), directory.clone()])
            .err()
            .unwrap_or_default();
        assert!(
            why.starts_with(&format!("{}: ", certificate.display())),
            "{why}"
        );
        let _ = certified(at, "dyndns.example.net");
        // 192.0.2.1 is TEST-NET-1 (RFC 5737): no machine has it.
        let why = serving(&["192.0.2.1:443".to_owned(), directory])
            .err()
            .unwrap_or_default();
        assert!(
            why.starts_with("192.0.2.1:443: ") && why.ends_with("(os error 99)"),
            "{why}"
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
        // Where it says no address, the one it asked from, as Dyn takes it;
        // its names and values decoded.
        assert!(update("hostname=Office.Example.com.", basic).ends_with("nochg 203.0.113.10"));
        assert!(
            update("hostname=office%2Eexample.com&myip=203.0.113.%31%30", basic)
                .ends_with("nochg 203.0.113.10")
        );
        for (query, authorization, said) in [
            (
                "hostname=office.example.com&myip=192.0.2.9",
                "Basic b3RoZXI6b25l",
                "badauth",
            ),
            ("hostname=shop.example.com&myip=192.0.2.9", basic, "nohost"),
            (
                "hostname=office..example.com&myip=192.0.2.9",
                basic,
                "nohost",
            ),
            ("myip=192.0.2.9", basic, "notfqdn"),
            // A query that decodes to no UTF-8 names nothing.
            ("hostname=%FF&myip=192.0.2.9", basic, "notfqdn"),
            ("hostname=office.example.com&myip=nowhere", basic, "dnserr"),
            // An IPv6 address, decoded whole: no address of the record's.
            (
                "hostname=office.example.com&myip=2001%3Adb8%3A%3A1",
                basic,
                "dnserr",
            ),
        ] {
            assert!(
                update(query, authorization).ends_with(said),
                "{query} {said}"
            );
        }
        assert_eq!(record(at), [Ipv4Addr::new(203, 0, 113, 10)], "unchanged");
        // An update is asked by GET alone: the same target posted is none.
        let posted = asked(
            at,
            false,
            &format!(
                "POST /nic/update?hostname=office.example.com&myip=192.0.2.9 HTTP/1.1\r\n\
                 Host: dyndns.example.net\r\nauthorization: {basic}\r\n\
                 content-length: 0\r\n\r\n"
            ),
        );
        assert!(posted.starts_with("HTTP/1.1 404"), "{posted}");
        assert_eq!(record(at), [Ipv4Addr::new(203, 0, 113, 10)], "unchanged");
        // Anything else is nothing here, unless it says where a machine
        // asks from.
        let other = "GET /ip HTTP/1.1\r\nHost: checkip.example.net\r\n\r\n";
        assert!(asked(at, false, other).starts_with("HTTP/1.1 404"));
        assert!(asked(at, true, other).ends_with("\r\n\r\n203.0.113.10"));
    }

    /// A message of `opcode` asking for `asked`, of `kind`, in the class of
    /// the internet: the id 0x1234, no records.
    fn asking(opcode: u8, asked: &str, kind: u16) -> Message {
        Message {
            id: 0x1234,
            flags: Flags::default().with_opcode(opcode),
            questions: vec![Question {
                name: name(asked),
                kind,
                class: CLASS_IN,
            }],
            ..Message::default()
        }
    }

    /// A question for `asked`, of `kind`, unsigned, on the wire.
    fn question(asked: &str, kind: u16) -> Vec<u8> {
        asking(OPCODE_QUERY, asked, kind)
            .bytes()
            .expect("a message")
    }

    /// `request` on the wire, signed as nsupdate signs it: by the key
    /// `key`, with `secret`, hex, by `algorithm`, at `signed`. The message
    /// and its MAC.
    fn signed_by(
        request: &Message,
        (key, secret, algorithm): (&str, &str, &str),
        signed: u64,
    ) -> (Vec<u8>, Vec<u8>) {
        let unsigned = request.bytes().expect("a message");
        let mut signature = Signature {
            algorithm: name(algorithm),
            signed,
            fudge: 300,
            mac: Vec::new(),
            original_id: request.id,
            error: 0,
            other: Vec::new(),
        };
        let covered =
            tsig::covered(None, &unsigned, &name(key), &signature).expect("what is covered");
        signature.mac = mac(secret, &covered).expect("a MAC");
        let message = tsig::signed(&unsigned, &name(key), &signature).expect("signed");
        (message, signature.mac)
    }

    /// `request`, signed with the provider's own key now.
    fn signed(request: &Message) -> (Vec<u8>, Vec<u8>) {
        signed_by(request, ("office", SECRET, "hmac-sha256"), NOW)
    }

    /// The reply `bytes` to a request whose MAC was `request`: held to be
    /// signed with the provider's key over it (RFC 8945 section 4.3.1), and
    /// read -- what it says, and its signature.
    fn verified(bytes: &[u8], request: &[u8]) -> (Message, Signature) {
        let signed = tsig::read(bytes).expect("a message").expect("signed");
        assert_eq!(signed.key, name("office"), "the provider's key");
        let covered = tsig::covered(
            Some(request),
            &signed.unsigned,
            &signed.key,
            &signed.signature,
        )
        .expect("what is covered");
        assert_eq!(
            mac(SECRET, &covered).as_deref(),
            Some(signed.signature.mac.as_slice()),
            "the key's MAC over the request's"
        );
        (
            message::read(&signed.unsigned).expect("a message"),
            signed.signature,
        )
    }

    /// The reply `bytes` read, and the signature it ends in, which no key
    /// made.
    fn told(bytes: &[u8]) -> (Message, Signature) {
        let signed = tsig::read(bytes).expect("a message").expect("a signature");
        assert!(signed.signature.mac.is_empty(), "no MAC");
        (
            message::read(&signed.unsigned).expect("a message"),
            signed.signature,
        )
    }

    /// The response code, and the counts of the answer, authority and
    /// additional sections, of the reply `bytes`.
    fn said(bytes: &[u8]) -> (u8, [usize; 3]) {
        let reply = message::read(bytes).expect("a message");
        (
            reply.flags.rcode(),
            [
                reply.answers.len(),
                reply.authorities.len(),
                reply.additionals.len(),
            ],
        )
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_connection_not_accepted_is_waited_out_and_the_next_conversed_with() {
        use atomos_cryptography::tls::Uninterrupted;
        use atomos_testkit::timeout::Timeout;

        // Out of descriptors twice, then a client asking for the zone over
        // TLS, then out of descriptors once more: each failure waited out,
        // twice as long as the one before, a run begun again after the
        // connection between -- and the client answered on a thread of its
        // own.
        let temporary = workspace("accepting");
        let at = temporary.path();
        let terms = handed(at, Protocol::Rfc2136, "ns1.example.net", "AAECAw==");
        let server = std::sync::Arc::new(
            atomos_cryptography::tls::Server::self_certified("ns1.example.net")
                .expect("a certificate"),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let client = std::net::TcpStream::connect(listener.local_addr().expect("its address"))
            .expect("connected");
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
            ("127.0.0.1:853", &server),
            &terms,
            at,
            |pause| paused.push(pause.as_millis()),
        );
        assert_eq!(paused, [10, 20, 10]);
        let mut client =
            atomos_cryptography::tls::Client::trusting_only(server.certificate().as_bytes())
                .expect("a client")
                .connect(
                    "ns1.example.net",
                    Uninterrupted::new(client, Timeout::Answer.duration()),
                )
                .expect("the zone server's TLS");
        let asked = question("example.com", TYPE_SOA);
        atomos_dns::tcp::write(&mut client, &asked).expect("asked");
        let reply = atomos_dns::tcp::read(&mut client)
            .expect("the answer")
            .expect("one before the end");
        assert_eq!(&reply[..2], &asked[..2], "the question's own id");
        assert_eq!(said(&reply).0, RCODE_NOERROR, "the zone's SOA, answered");
    }

    /// Technique: state-transition. Oracle: specification.
    ///
    /// The zone server answers the zone's questions over TLS at the address it is told, under
    /// the world's certificate the prober wrote beside the terms (`zone_bound`'s and
    /// `zone_serving`'s documentation).
    ///
    /// The cases: from the terms read and the address had to a question answered.
    ///
    /// Decided by: the answer echoes the question's id and says NOERROR for the zone's SOA, as
    /// `answer` does.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_zone_server_answers_the_zone_s_questions_at_its_address() {
        use atomos_cryptography::tls::Uninterrupted;
        use atomos_testkit::timeout::Timeout;

        let temporary = workspace("served");
        let at = temporary.path().to_owned();
        let _ = handed(&at, Protocol::Rfc2136, "ns1.example.net", "AAECAw==");
        let authority = certified(&at, "ns1.example.net");
        // Told port 0, the listener's port is the one the kernel gave it at
        // its own bind, and read from it: its own by construction (§5d rule
        // 37), and listening before anything connects.
        let (listener, terms) = zone_bound("127.0.0.1:0", &at).expect("the terms and a port");
        let port = listener.local_addr().expect("its address").port();
        let client = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connected");
        // The one connection, in the listener's queue since the connect, is
        // all the server is handed: it hands it a conversation of its own and
        // ends, no thread of the test's left behind it.
        let accepted = std::iter::once(listener.accept().map(|(stream, _)| stream));
        let Err(ended) = zone_serving(accepted, "127.0.0.1:0", &terms, &at);
        assert_eq!(ended, "127.0.0.1:0: no more connections are taken");
        let mut client = atomos_cryptography::tls::Client::trusting_only(authority.as_bytes())
            .expect("a client")
            .connect(
                "ns1.example.net",
                Uninterrupted::new(client, Timeout::Answer.duration()),
            )
            .expect("the zone server's TLS");
        let asked = question("example.com", TYPE_SOA);
        atomos_dns::tcp::write(&mut client, &asked).expect("asked");
        let reply = atomos_dns::tcp::read(&mut client)
            .expect("the answer")
            .expect("one before the end");
        assert_eq!(&reply[..2], &asked[..2], "the question's own id");
        assert_eq!(said(&reply).0, RCODE_NOERROR, "the zone's SOA, answered");
    }

    /// Technique: boundary. Oracle: specification.
    ///
    /// The zone server ends only by a failure: connections that end are said, never taken for a
    /// server done (`zone_serving`).
    ///
    /// The cases: no connection at all.
    ///
    /// Decided by: `zone_serving`'s documentation, the socket named in the failure.
    #[test]
    fn a_zone_server_whose_connections_end_says_so() {
        let temporary = workspace("ended");
        let at = temporary.path();
        let terms = handed(at, Protocol::Rfc2136, "ns1.example.net", "AAECAw==");
        let _ = certified(at, "ns1.example.net");
        let ended: Vec<std::io::Result<std::net::TcpStream>> = Vec::new();
        let Err(why) = zone_serving(ended, "127.0.0.1:5300", &terms, at);
        assert_eq!(why, "127.0.0.1:5300: no more connections are taken");
    }

    /// Technique: fault-injection. Oracle: specification.
    ///
    /// A request whose answer cannot be written is said (`https`'s errors).
    ///
    /// The cases: a connection that is asked a request and takes nothing back.
    ///
    /// Decided by: the connection's own error is handed on.
    #[test]
    fn an_answer_that_cannot_be_written_is_said() {
        /// A connection asked what it holds, which takes nothing written to
        /// it.
        struct Refusing<'a>(&'a [u8]);

        impl std::io::Read for Refusing<'_> {
            fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
                std::io::Read::read(&mut self.0, buffer)
            }
        }

        impl std::io::Write for Refusing<'_> {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let temporary = workspace("unwritten");
        let at = temporary.path();
        let _ = handed(
            at,
            Protocol::Dyndns2,
            "https://dyndns.example.net/nic/update",
            "pass:word",
        );
        let unwritten = https(
            at,
            false,
            None,
            Refusing("GET /elsewhere HTTP/1.1\r\n\r\n".as_bytes()),
        )
        .expect_err("nothing taken");
        assert_eq!(unwritten.kind(), std::io::ErrorKind::BrokenPipe);
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_zone_server_answers_a_question_in_the_clear_with_nothing() {
        use std::io::Read as _;

        use atomos_cryptography::tls::Uninterrupted;
        use atomos_testkit::timeout::Timeout;

        // Requirement: the world's primary speaks DNS over TLS alone (RFC
        // 7858), as the machine's claim that nothing leaves it in the clear
        // needs a world that takes nothing so. Technique: the question as a
        // client in the clear asks it; oracle: the connection ends, and not a
        // byte of DNS came back.
        let temporary = workspace("clear");
        let at = temporary.path();
        let terms = handed(at, Protocol::Rfc2136, "ns1.example.net", "AAECAw==");
        let server = std::sync::Arc::new(
            atomos_cryptography::tls::Server::self_certified("ns1.example.net")
                .expect("a certificate"),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let mut client = std::net::TcpStream::connect(listener.local_addr().expect("its address"))
            .expect("connected");
        let asked = question("example.com", TYPE_SOA);
        atomos_dns::tcp::write(&mut client, &asked).expect("asked");
        let (accepted, _) = listener.accept().expect("the client's connection");
        conversing(
            vec![Ok(accepted)],
            ("127.0.0.1:853", &server),
            &terms,
            at,
            |_| {},
        );
        let mut client = Uninterrupted::new(client, Timeout::Answer.duration());
        let mut back = Vec::new();
        let _ = client.read_to_end(&mut back);
        // What a TLS server says to what is no handshake is an alert, if
        // anything (RFC 9846 section 6): never a DNS message's length.
        assert!(back.is_empty() || back.first() == Some(&21), "{back:?}");
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_conversation_ends_where_its_client_closes_or_asks_what_has_no_answer() {
        use std::io::{Read as _, Write as _};

        use atomos_cryptography::tls::Uninterrupted;
        use atomos_testkit::timeout::Timeout;

        // Requirement: the zone server answers each message of a client in
        // turn, and its conversation ends without an error where the client
        // closes its TLS after its question, or sends what is shorter than a
        // header and so has no answer (RFC 1035 section 4.1.1). Technique:
        // equivalence classes of a conversation's end, one connection each;
        // oracle: the answer to the question, and each conversation's end.
        let temporary = workspace("conversation");
        let at = temporary.path().to_owned();
        let terms = handed(&at, Protocol::Rfc2136, "ns1.example.net", "AAECAw==");
        let server = atomos_cryptography::tls::Server::self_certified("ns1.example.net")
            .expect("a certificate");
        let certificate = server.certificate().to_owned();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = listener.local_addr().expect("its address");
        let conversed = std::thread::spawn(move || {
            let kept = std::sync::Mutex::new(());
            [(); 2].map(|()| {
                let (accepted, _) = listener.accept().expect("the client's connection");
                conversation(accepted, &server, &terms, &at, &kept)
                    .map_err(|error| atomos_error::said(&error))
            })
        });
        let client = || {
            atomos_cryptography::tls::Client::trusting_only(certificate.as_bytes())
                .expect("a client")
                .connect(
                    "ns1.example.net",
                    Uninterrupted::new(
                        std::net::TcpStream::connect(address).expect("connected"),
                        Timeout::Answer.duration(),
                    ),
                )
                .expect("the zone server's TLS")
        };
        let mut asking = client();
        let asked = question("example.com", TYPE_SOA);
        let length = u16::try_from(asked.len()).expect("short");
        asking
            .write_all(&[&length.to_be_bytes()[..], &asked].concat())
            .expect("asked");
        let mut length = [0_u8; 2];
        asking.read_exact(&mut length).expect("the answer's length");
        let mut reply = vec![0_u8; usize::from(u16::from_be_bytes(length))];
        asking.read_exact(&mut reply).expect("the answer");
        assert_eq!(said(&reply).0, RCODE_NOERROR, "the zone's SOA, answered");
        asking.close();
        // Eleven octets, one short of a header: nothing to answer.
        let mut cut = client();
        cut.write_all(&[&11_u16.to_be_bytes()[..], &asked[..11]].concat())
            .expect("sent");
        let mut back = Vec::new();
        let _ = cut.read_to_end(&mut back);
        assert_eq!(back, Vec::<u8>::new(), "not a byte of an answer");
        assert_eq!(
            conversed.join().expect("conversed"),
            [Ok(()), Ok(())],
            "each conversation's end"
        );
    }

    #[test]
    fn a_zone_server_reports_terms_it_cannot_read_and_an_address_it_cannot_have() {
        let temporary = workspace("serving");
        let at = temporary.path();
        let why = zone_bound("127.0.0.1:0", at).expect_err("no terms");
        assert!(why.starts_with("the provider's terms: "), "{why}");
        let Err(why) = serve("127.0.0.1:0", at);
        assert!(why.starts_with("the provider's terms: "), "{why}");
        let terms = handed(at, Protocol::Rfc2136, "ns1.example.net", "AAECAw==");
        // 192.0.2.1 is TEST-NET-1 (RFC 5737): no machine has it.
        let why = zone_bound("192.0.2.1:853", at).expect_err("no address to bind");
        assert!(
            why.starts_with("192.0.2.1:853: ") && why.ends_with("(os error 99)"),
            "{why}"
        );
        // The terms, and no certificate the prober wrote beside them: said
        // before a connection is taken -- and so by the server bound at a
        // port the kernel gives it.
        let certificate = at.join(crate::probe::CERTIFICATE);
        let none: Vec<std::io::Result<std::net::TcpStream>> = Vec::new();
        let Err(why) = zone_serving(none, "127.0.0.1:853", &terms, at);
        assert!(
            why.starts_with(&format!("{}: ", certificate.display())),
            "{why}"
        );
        let Err(why) = serve("127.0.0.1:0", at);
        assert!(
            why.starts_with(&format!("{}: ", certificate.display())),
            "{why}"
        );
    }

    #[test]
    fn the_zone_is_answered_for_and_an_unsigned_update_is_refused() {
        let temporary = workspace("rfc2136");
        let at = temporary.path();
        let terms = handed(at, Protocol::Rfc2136, "ns1.example.net", "AAECAw==");
        let asked = |asked: &str, kind: u16| {
            answer(&question(asked, kind), &terms, at, NOW).expect("an answer")
        };
        // The zone's SOA, where the zone is asked for; in the authority
        // section, where a name in it is -- as nsupdate finds the zone.
        let zone = asked("example.com", TYPE_SOA);
        assert_eq!(said(&zone), (RCODE_NOERROR, [1, 0, 0]));
        assert_eq!(
            message::read(&zone).expect("a message").answers[0].data,
            Data::StartOfAuthority {
                primary: name("ns1.example.net"),
                mailbox: name("hostmaster.example.com"),
                serial: 1,
                refresh: 3600,
                retry: 600,
                expire: 86_400,
                minimum: 60,
            },
            "its primary and its hostmaster"
        );
        assert_eq!(
            said(&asked("office.example.com", TYPE_SOA)),
            (RCODE_NOERROR, [0, 1, 0])
        );
        assert_eq!(
            said(&asked("example.com", TYPE_A)),
            (RCODE_NOERROR, [0, 1, 0])
        );
        assert_eq!(
            said(&asked("shop.example.com", TYPE_A)),
            (RCODE_NXDOMAIN, [0, 1, 0])
        );
        assert_eq!(
            said(&asked("example.net", TYPE_SOA)),
            (RCODE_REFUSED, [0, 0, 0])
        );
        // The domain's address, once there is one.
        assert_eq!(
            said(&asked("office.example.com", TYPE_A)),
            (RCODE_NOERROR, [0, 1, 0]),
            "none yet"
        );
        std::fs::write(at.join(RECORD), "203.0.113.10\n").expect("written");
        let address = asked("office.example.com", TYPE_A);
        assert_eq!(said(&address), (RCODE_NOERROR, [1, 0, 0]));
        assert!(address.ends_with(&[0, 4, 203, 0, 113, 10]));
        // Every reply a response of its query, said with authority, its
        // question echoed as it was asked, its case kept.
        let mixed = asking(OPCODE_QUERY, "Office.EXAMPLE.com", TYPE_A);
        let reply = message::read(
            &answer(&mixed.bytes().expect("a message"), &terms, at, NOW).expect("an answer"),
        )
        .expect("a message");
        assert_eq!(reply.id, 0x1234, "the question's own id");
        assert!(reply.flags.has(Flag::Response) && reply.flags.has(Flag::Authoritative));
        assert_eq!(reply.flags.opcode(), OPCODE_QUERY);
        assert_eq!(reply.questions, mixed.questions);
        assert_eq!(
            reply.questions[0].name.wire(),
            mixed.questions[0].name.wire()
        );
        // An update nobody signed is refused, and changes nothing.
        let update = asking(OPCODE_UPDATE, "example.com", TYPE_SOA);
        let refused =
            answer(&update.bytes().expect("a message"), &terms, at, NOW).expect("an answer");
        assert_eq!(said(&refused).0, RCODE_REFUSED);
        assert_eq!(
            message::read(&refused).expect("a message").flags.opcode(),
            OPCODE_UPDATE,
            "an update's answer"
        );
        // One signed with a key the provider does not know is told so, and
        // answered without a signature it could not make.
        let (stranger, _) = signed_by(&update, ("someone-else", SECRET, "hmac-sha256"), NOW);
        let reply = answer(&stranger, &terms, at, NOW).expect("an answer");
        assert_eq!(said(&reply).0, RCODE_NOTAUTH);
        assert!(reply.ends_with(&[0x12, 0x34, 0, 17, 0, 0]), "BADKEY");
        let (_, signature) = told(&reply);
        assert_eq!(
            (signature.error, signature.signed, signature.original_id),
            (BADKEY, NOW, 0x1234),
            "the request's time and id"
        );
        assert_eq!(
            tsig::read(&reply).expect("a message").expect("signed").key,
            name("someone-else"),
            "the request's key"
        );
        assert_eq!(record(at), [Ipv4Addr::new(203, 0, 113, 10)], "unchanged");
        // dyndns2's provider is no zone server.
        let temporary_other = workspace("rfc2136-dyndns2");
        let other = temporary_other.path();
        let dyndns2 = handed(other, Protocol::Dyndns2, "https://d.example.net/u", "a");
        assert!(answer(&question("example.com", TYPE_SOA), &dyndns2, other, NOW).is_none());
    }

    #[test]
    fn what_cannot_be_read_is_answered_formerr_with_its_id_and_operation_alone() {
        let temporary = workspace("formerr");
        let at = temporary.path();
        let terms = handed(at, Protocol::Rfc2136, "ns1.example.net", "AAECAw==");
        // A header that counts a question that is not there.
        let mut cut = asking(OPCODE_UPDATE, "example.com", TYPE_SOA)
            .bytes()
            .expect("a message");
        cut.truncate(14);
        let reply =
            message::read(&answer(&cut, &terms, at, NOW).expect("an answer")).expect("a message");
        assert_eq!(
            (reply.id, reply.flags.opcode(), reply.flags.rcode()),
            (0x1234, OPCODE_UPDATE, RCODE_FORMERR)
        );
        assert!(reply.flags.has(Flag::Response));
        assert_eq!(
            reply,
            Message {
                flags: reply.flags,
                id: 0x1234,
                ..Message::default()
            },
            "no sections"
        );
        // A message of no question.
        let none = Message {
            id: 0x5678,
            ..Message::default()
        };
        let reply = answer(&none.bytes().expect("a message"), &terms, at, NOW).expect("one");
        assert_eq!(said(&reply), (RCODE_FORMERR, [0, 0, 0]));
        assert_eq!(&reply[..2], &[0x56, 0x78]);
        // Shorter than a header: nothing to echo, and nothing said.
        assert_eq!(answer(&cut[..11], &terms, at, NOW), None);
    }

    #[test]
    fn an_operation_other_than_a_query_or_an_update_is_not_implemented() {
        let temporary = workspace("notimp");
        let at = temporary.path();
        let terms = handed(at, Protocol::Rfc2136, "ns1.example.net", "AAECAw==");
        // NOTIFY (RFC 1996).
        let notify = asking(4, "example.com", TYPE_SOA);
        let reply =
            answer(&notify.bytes().expect("a message"), &terms, at, NOW).expect("an answer");
        assert_eq!(said(&reply), (RCODE_NOTIMP, [0, 0, 0]));
        assert_eq!(message::read(&reply).expect("a message").flags.opcode(), 4);
    }

    /// An update of the zone `example.com` that changes `updates`.
    fn changing(updates: Vec<Record>) -> Message {
        Message {
            authorities: updates,
            ..asking(OPCODE_UPDATE, "example.com", TYPE_SOA)
        }
    }

    /// `data` of the domain, of `class`, kept for `ttl`.
    fn domain_s(class: u16, ttl: u32, data: Data) -> Record {
        Record {
            name: name("office.example.com"),
            class,
            ttl,
            data,
        }
    }

    /// The response code the provider of `terms` in `at` answers `request`
    /// with, signed with its key: an answer held to be signed with the key
    /// too, without a signature's error, and to echo the update's first
    /// zone, as the provider echoes one question or zone alone.
    fn answered_signed(request: &Message, terms: &Terms, at: &Path) -> u8 {
        let (bytes, request_mac) = signed(request);
        let (reply, signature) = verified(
            &answer(&bytes, terms, at, NOW).expect("an answer"),
            &request_mac,
        );
        assert_eq!(
            (signature.error, signature.signed, signature.original_id),
            (0, NOW, 0x1234)
        );
        assert_eq!(reply.flags.opcode(), OPCODE_UPDATE);
        assert_eq!(reply.questions, request.questions[..1]);
        reply.flags.rcode()
    }

    #[test]
    fn an_update_signed_with_the_key_changes_the_domain_s_addresses_and_is_answered_signed() {
        let temporary = workspace("signed");
        let at = temporary.path();
        let terms = handed(at, Protocol::Rfc2136, "ns1.example.net", "AAECAw==");
        let first = Ipv4Addr::new(203, 0, 113, 10);
        let second = Ipv4Addr::new(198, 51, 100, 7);
        let updated = |request: &Message| answered_signed(request, &terms, at);
        let added = changing(vec![
            domain_s(CLASS_IN, 60, Data::Address4(first)),
            domain_s(CLASS_IN, 60, Data::Address4(second)),
            domain_s(CLASS_IN, 60, Data::Address4(first)),
        ]);
        assert_eq!(updated(&added), RCODE_NOERROR);
        assert_eq!(record(at), [first, second], "each once");
        // A question signed is answered signed.
        let (bytes, request_mac) = signed(&asking(OPCODE_QUERY, "office.example.com", TYPE_A));
        let (reply, _) = verified(
            &answer(&bytes, &terms, at, NOW).expect("an answer"),
            &request_mac,
        );
        assert_eq!(
            reply
                .answers
                .iter()
                .map(|answer| answer.data.clone())
                .collect::<Vec<_>>(),
            [Data::Address4(first), Data::Address4(second)]
        );
        let removed = changing(vec![domain_s(CLASS_NONE, 0, Data::Address4(first))]);
        assert_eq!(updated(&removed), RCODE_NOERROR);
        assert_eq!(record(at), [second], "one removed");
        for kind in [TYPE_A, TYPE_ANY] {
            std::fs::write(at.join(RECORD), "198.51.100.7\n").expect("written");
            let cleared = changing(vec![domain_s(
                CLASS_ANY,
                0,
                Data::Other {
                    kind,
                    data: Vec::new(),
                },
            )]);
            assert_eq!(updated(&cleared), RCODE_NOERROR);
            assert!(record(at).is_empty(), "every address taken away");
        }
    }

    #[test]
    fn an_update_signed_with_the_key_that_the_provider_does_not_take_changes_nothing() {
        let temporary = workspace("untaken");
        let at = temporary.path();
        let terms = handed(at, Protocol::Rfc2136, "ns1.example.net", "AAECAw==");
        let updated = |request: &Message| answered_signed(request, &terms, at);
        let first = Ipv4Addr::new(203, 0, 113, 10);
        let second = Ipv4Addr::new(198, 51, 100, 7);
        std::fs::write(at.join(RECORD), "198.51.100.7\n").expect("written");
        let elsewhere = Record {
            name: name("shop.example.com"),
            ..domain_s(CLASS_IN, 60, Data::Address4(first))
        };
        let prerequisite = Message {
            answers: vec![domain_s(
                CLASS_ANY,
                0,
                Data::Other {
                    kind: TYPE_A,
                    data: Vec::new(),
                },
            )],
            ..changing(vec![domain_s(CLASS_IN, 60, Data::Address4(first))])
        };
        let other_zone = Message {
            authorities: vec![domain_s(CLASS_IN, 60, Data::Address4(first))],
            ..asking(OPCODE_UPDATE, "example.net", TYPE_SOA)
        };
        let not_a_zone = Message {
            authorities: vec![domain_s(CLASS_IN, 60, Data::Address4(first))],
            ..asking(OPCODE_UPDATE, "example.com", TYPE_A)
        };
        let mut two_zones = changing(vec![domain_s(CLASS_IN, 60, Data::Address4(first))]);
        two_zones.questions.push(two_zones.questions[0].clone());
        for (request, rcode, why) in [
            (changing(vec![elsewhere]), RCODE_REFUSED, "another name"),
            (
                changing(vec![domain_s(
                    CLASS_IN,
                    60,
                    Data::Address6(std::net::Ipv6Addr::LOCALHOST),
                )]),
                RCODE_REFUSED,
                "another type",
            ),
            (
                changing(vec![
                    domain_s(CLASS_IN, 60, Data::Address4(first)),
                    domain_s(CLASS_IN, 0, Data::Address4(first)),
                ]),
                RCODE_FORMERR,
                "an address kept for no time",
            ),
            (
                changing(vec![domain_s(
                    CLASS_ANY,
                    0,
                    Data::Other {
                        kind: TYPE_AAAA,
                        data: Vec::new(),
                    },
                )]),
                RCODE_REFUSED,
                "a set of another type",
            ),
            (
                changing(vec![domain_s(
                    CLASS_NONE,
                    0,
                    Data::Other {
                        kind: TYPE_A,
                        data: Vec::new(),
                    },
                )]),
                RCODE_FORMERR,
                "an address to remove that is none",
            ),
            (prerequisite, RCODE_NOTIMP, "a prerequisite"),
            (other_zone, RCODE_NOTAUTH, "another zone"),
            (not_a_zone, RCODE_NOTAUTH, "a zone asked as no SOA"),
            (two_zones, RCODE_NOTAUTH, "two zones"),
        ] {
            assert_eq!(updated(&request), rcode, "{why}");
            assert_eq!(record(at), [second], "unchanged by {why}");
        }
        // A record it could not keep fails the server: its directory one
        // no file is made in.
        let mode = |mode| {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(at, std::fs::Permissions::from_mode(mode)).expect("a mode");
        };
        let added = changing(vec![domain_s(CLASS_IN, 60, Data::Address4(first))]);
        mode(0o555);
        let unkept = updated(&added);
        mode(0o755);
        assert_eq!(unkept, RCODE_SERVFAIL);
        assert_eq!(record(at), [second], "unchanged");
    }

    #[test]
    fn an_update_signed_wrongly_is_told_badsig_or_badkey_unsigned_and_changes_nothing() {
        let temporary = workspace("badsig");
        let at = temporary.path();
        let terms = handed(at, Protocol::Rfc2136, "ns1.example.net", "AAECAw==");
        let update = changing(vec![domain_s(
            CLASS_IN,
            60,
            Data::Address4(Ipv4Addr::new(203, 0, 113, 10)),
        )]);
        for (signer, refusal) in [
            (("office", "0a0b0c0d", "hmac-sha256"), BADSIG),
            (("Office.", SECRET, "hmac-sha1"), BADKEY),
        ] {
            let (bytes, _) = signed_by(&update, signer, NOW - 5);
            let reply = answer(&bytes, &terms, at, NOW).expect("an answer");
            let (read, signature) = told(&reply);
            assert_eq!(read.flags.rcode(), RCODE_NOTAUTH, "{refusal}");
            assert_eq!(
                (
                    signature.error,
                    signature.signed,
                    signature.original_id,
                    signature.algorithm
                ),
                (refusal, NOW - 5, 0x1234, tsig::hmac_sha256()),
                "the request's time and id"
            );
            assert!(record(at).is_empty(), "unchanged");
        }
    }

    /// Verifies: a request's MAC is compared whole, in constant time.
    /// Technique: boundary (the MAC right but for its last byte), the
    /// breaker of a comparison of its first byte alone. Oracle: RFC 8945
    /// section 5.2.2: a MAC that does not hold is answered BADSIG, and the
    /// update changes nothing; the same request with its MAC whole is
    /// taken.
    #[test]
    fn an_update_whose_mac_differs_in_its_last_byte_alone_is_told_badsig_and_changes_nothing() {
        let temporary = workspace("lastbyte");
        let at = temporary.path();
        let terms = handed(at, Protocol::Rfc2136, "ns1.example.net", "AAECAw==");
        let update = changing(vec![domain_s(
            CLASS_IN,
            60,
            Data::Address4(Ipv4Addr::new(203, 0, 113, 10)),
        )]);
        let (bytes, made) = signed_by(&update, ("office", SECRET, "hmac-sha256"), NOW - 5);
        let read = tsig::read(&bytes).expect("a message").expect("signed");
        let mut signature = read.signature;
        assert_eq!(signature.mac, made);
        let last = signature.mac.len() - 1;
        signature.mac[last] ^= 1;
        let forged = tsig::signed(&read.unsigned, &read.key, &signature).expect("signed");
        let reply = answer(&forged, &terms, at, NOW).expect("an answer");
        let (refused, unsigned) = told(&reply);
        assert_eq!(refused.flags.rcode(), RCODE_NOTAUTH);
        assert_eq!(unsigned.error, BADSIG);
        assert!(record(at).is_empty(), "unchanged");
        let reply = answer(&bytes, &terms, at, NOW).expect("an answer");
        assert_eq!(said(&reply).0, RCODE_NOERROR);
        assert_eq!(record(at), [Ipv4Addr::new(203, 0, 113, 10)]);
    }

    #[test]
    fn an_update_signed_outside_the_fudge_is_told_badtime_signed_with_the_provider_s_time() {
        let temporary = workspace("badtime");
        let at = temporary.path();
        let terms = handed(at, Protocol::Rfc2136, "ns1.example.net", "AAECAw==");
        let update = changing(vec![domain_s(
            CLASS_IN,
            60,
            Data::Address4(Ipv4Addr::new(203, 0, 113, 10)),
        )]);
        for late in [NOW - 301, NOW + 301] {
            let (bytes, request_mac) = signed_by(&update, ("office", SECRET, "hmac-sha256"), late);
            let reply = answer(&bytes, &terms, at, NOW).expect("an answer");
            let (read, signature) = verified(&reply, &request_mac);
            assert_eq!(read.flags.rcode(), RCODE_NOTAUTH);
            assert_eq!(
                (signature.error, signature.signed, signature.fudge),
                (BADTIME, NOW, 300)
            );
            assert_eq!(
                signature.other,
                NOW.to_be_bytes()[2..],
                "the provider's time"
            );
            assert!(record(at).is_empty(), "unchanged");
        }
        // Within the fudge, taken.
        let (bytes, _) = signed_by(&update, ("office", SECRET, "hmac-sha256"), NOW - 300);
        let reply = answer(&bytes, &terms, at, NOW).expect("an answer");
        assert_eq!(said(&reply).0, RCODE_NOERROR);
        assert_eq!(record(at), [Ipv4Addr::new(203, 0, 113, 10)]);
    }
}
