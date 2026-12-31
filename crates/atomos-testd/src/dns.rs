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
//! A zone the root delegates -- an owner with an NS set -- is answered
//! beneath its cut as that zone's own server answers it: from the records
//! the world holds there, a wildcard standing for every name it covers (RFC
//! 4592), unsigned whatever the query asks, and its DS at the cut as the
//! root has it, proven absent: a zone delegated insecurely (RFC 4035, 5.2).
//! Every question for a name beneath a cut is noted as it arrives -- its
//! transport, the port it came from, its ID and its name, a line each in
//! the file [`serve`] is given -- which the prober reads for what the
//! machine's resolver showed of its questions (`unpredictable`, RFC 5452).
//!
//! It answers as a resolver of the world is asked: over UDP on port 53, over
//! TCP there too (RFC 7766) -- where an answer too long for a datagram sends
//! a client -- and, where the resolver proves a name, over TLS on port 853
//! (RFC 7858), with the certificate the world's authority signed for the run
//! (Q-150): what a machine asks Quad9 with since its resolvers prove their
//! names by default. On a stream each message is after its length (RFC
//! 1035, 4.2.2; [`atomos_dns::tcp`]), a client's messages answered in
//! the order they came, whole up to the 65535 octets a length says, on a
//! thread a connection -- unbounded in number, as a world of one machine
//! under test needs no more; one that says nothing for [`IDLE`] is closed,
//! as a resolver closes one it keeps no longer (RFC 7766, 6.2.3). Every
//! transport is answered by the one [`answer`], from the one zone.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener, UdpSocket};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use atomos_cryptography::tls::{Server, Uninterrupted};
use atomos_dns::edns::Edns;
use atomos_dns::message::{
    self, CLASS_IN, Data, Flag, Message, Question, RCODE_FORMERR, RCODE_NXDOMAIN, Record, TYPE_A,
    TYPE_NS, TYPE_NSEC, TYPE_RRSIG, TYPE_SOA,
};
use atomos_dns::name::Name;
use atomos_error::said;

/// How long a connection may say nothing -- its handshake, a length, the
/// rest of a message, or room for an answer -- before it is closed: longer
/// than any client waits between two questions it sends at once, and short
/// enough that a client gone without a word holds no thread for long.
const IDLE: Duration = Duration::from_secs(10);

/// The largest answer sent to a client that did not say it takes more, and
/// to one that did: what DNS over UDP fits in without fragments (RFC 1035;
/// the 2020 DNS flag day's 1232).
const PLAIN: usize = 512;
const EXTENDED: u16 = 1232;

/// A delegation signer's type (RFC 4034, 5): the one type the parent
/// answers at a zone cut.
const TYPE_DS: u16 = 43;

/// A set of records, by its owner and its type.
type Owned = (Name, u16);

/// How long the records of a set may be kept, and each one's data.
type Set = (u32, Vec<Vec<u8>>);

/// The world, as the prober is handed it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Zone {
    /// Each owner's sets, by type.
    sets: BTreeMap<Owned, Set>,
    /// The signature over each set, by its owner and the type it covers.
    signatures: BTreeMap<Owned, (u32, Vec<u8>)>,
    /// Every owner of the root zone's own, in DNSSEC's canonical order:
    /// none beneath a cut, which the root's chain does not cover.
    owners: Vec<Name>,
    /// The zone cuts: every owner but the root that holds an NS set.
    cuts: Vec<Name>,
}

impl Zone {
    /// The zone as the machine that signed it writes it: a record a line,
    /// `<owner> <type> <ttl> <data in hex>`, the owner with its final dot.
    ///
    /// # Errors
    ///
    /// The first line that is no record, its owner no name among them.
    pub(crate) fn read(text: &str) -> Result<Self, String> {
        let mut zone = Self::default();
        for (index, line) in text
            .lines()
            .enumerate()
            .filter(|(_, line)| !line.is_empty())
        {
            let fields: Vec<&str> = line.split(' ').collect();
            let record = match fields[..] {
                [owner, kind, ttl, data] => owner
                    .parse::<Name>()
                    .ok()
                    .zip(kind.parse::<u16>().ok())
                    .zip(ttl.parse::<u32>().ok())
                    .zip(unhex(data))
                    .map(|(((owner, kind), ttl), data)| (owner, kind, ttl, data)),
                _ => None,
            };
            let Some((owner, kind, ttl, data)) = record else {
                return Err(format!(
                    "zone, line {}: a record is its owner, its type, how long it is kept and \
                     its data in hex",
                    index + 1
                ));
            };
            if kind == TYPE_RRSIG {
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
        // A name's own order is DNSSEC's canonical order (RFC 4034, 6.1).
        zone.cuts = zone
            .sets
            .keys()
            .filter(|(owner, kind)| *kind == TYPE_NS && !owner.is_root())
            .map(|(owner, _)| owner.clone())
            .collect();
        let cuts = zone.cuts.clone();
        zone.owners
            .retain(|owner| !cuts.iter().any(|cut| below(owner, cut)));
        zone.owners.sort();
        zone.owners.dedup();
        Ok(zone)
    }

    /// The cut `name` is beneath, if it is beneath one: a name of the zone
    /// delegated there, which its own server answers.
    fn beneath(&self, name: &Name) -> Option<&Name> {
        self.cuts.iter().find(|cut| below(name, cut))
    }

    /// The records of type `kind` the zone delegated at `cut` answers
    /// `name` with: its own, or those of the wildcard of the closest name
    /// above it that has one, down to the cut (RFC 4592, 3.3.1) -- owned by
    /// `name` as it was asked. None where it has neither; and whether the
    /// name is there at all, of any type.
    fn delegated(&self, name: &Name, kind: u16, cut: &Name) -> (Vec<Record>, bool) {
        let own = |owner: &Name| -> (Vec<Record>, bool) {
            let records =
                self.sets
                    .get(&(owner.lowercased(), kind))
                    .map_or_else(Vec::new, |(ttl, set)| {
                        set.iter()
                            .map(|data| record(name, kind, *ttl, data))
                            .collect()
                    });
            let there = self
                .sets
                .keys()
                .any(|(held, _)| *held == owner.lowercased());
            (records, there)
        };
        let (records, there) = own(name);
        if there {
            return (records, true);
        }
        let mut above = name.parent();
        while let Some(closer) = above.filter(|closer| closer.is_within(cut)) {
            // A wildcard beneath a name that stands is never too long: it
            // is no longer than the name it was asked for.
            if let Ok(wildcard) = Name::below(b"*", &closer)
                && let (records, true) = own(&wildcard)
            {
                return (records, true);
            }
            above = closer.parent();
        }
        (Vec::new(), false)
    }

    /// The address the zone gives `name`, where it gives one.
    pub(crate) fn address_of(&self, name: &str) -> Option<Ipv4Addr> {
        let owner = name.parse::<Name>().ok()?;
        self.sets
            .get(&(owner, TYPE_A))
            .and_then(|(_, data)| data.first())
            .and_then(|address| <[u8; 4]>::try_from(address.as_slice()).ok())
            .map(Ipv4Addr::from)
    }

    /// Whether a record is owned by `name` or by a name under it: a name
    /// with nothing of its own between the root and a name that has
    /// something exists all the same (RFC 4592, 2.2.2).
    fn has(&self, name: &Name) -> bool {
        self.owners.iter().any(|owner| owner.is_within(name))
    }

    /// The NSEC whose span holds `name`: its owner before it and the next
    /// name after it, in canonical order -- the last one's span running past
    /// the end to the first.
    fn covering(&self, name: &Name) -> Option<&Name> {
        self.owners
            .iter()
            .rev()
            .find(|owner| *owner < name)
            .or_else(|| self.owners.last())
    }

    /// The records of `sets`, each set's owner as the zone writes it, and --
    /// `signed` -- each set's signature after it.
    fn records(&self, sets: &[Owned], signed: bool) -> Vec<Record> {
        let mut out = Vec::new();
        for held in sets {
            if let Some(((owner, kind), (ttl, set))) = self.sets.get_key_value(held) {
                for data in set {
                    out.push(record(owner, *kind, *ttl, data));
                }
                if signed && let Some((ttl, signature)) = self.signatures.get(held) {
                    out.push(record(owner, TYPE_RRSIG, *ttl, signature));
                }
            }
        }
        out
    }
}

/// Whether `name` is strictly beneath `cut`.
fn below(name: &Name, cut: &Name) -> bool {
    name.label_count() > cut.label_count() && name.is_within(cut)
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
/// is no query at all: a response, or fewer bytes than a header. A query
/// atomos-dns cannot read, one of other than one question, and one with two
/// OPTs or an OPT that does not read are answered FORMERR and nothing else.
pub(crate) fn answer(query: &[u8], zone: &Zone, carried: Carried) -> Option<Vec<u8>> {
    let header = message::header(query).ok()?;
    if header.flags.has(Flag::Response) {
        return None;
    }
    // One question, and what the query says of EDNS (RFC 6891), where it
    // says anything: how much it takes over UDP, and whether it asks for
    // DNSSEC's records, its DO bit -- its OPT the additional record of that
    // type owned by the root. A query with two OPTs is answered FORMERR
    // (RFC 6891 section 6.1.1).
    let read = message::read(query)
        .ok()
        .filter(|query| query.questions.len() == 1)
        .and_then(|query| Edns::of(&query).ok().map(|edns| (query, edns)));
    let Some((query, edns)) = read else {
        // Said from the header alone, as the rest does not read: its id, a
        // response, its opcode, its wish for recursion and its checking
        // disabled, recursion available, and no section.
        let mut reply = Message::reply_to(&Message {
            id: header.id,
            flags: header.flags,
            ..Message::default()
        });
        reply.flags = reply
            .flags
            .with(Flag::RecursionAvailable, true)
            .with_rcode(RCODE_FORMERR);
        return reply.bytes().ok();
    };
    // The query's id and its question as it was asked, its case kept -- a
    // client that varies the case of its question's letters (DNS 0x20)
    // holds the answer to them -- a response, the query's opcode, its wish
    // for recursion and its checking disabled, recursion available: what a
    // recursive resolver of the world says.
    let mut reply = Message::reply_to(&query);
    reply.flags = reply.flags.with(Flag::RecursionAvailable, true);
    let question = &query.questions[0];
    let name = &question.name;
    let signed = edns.as_ref().is_some_and(|asked| asked.dnssec_ok);

    if as_delegated(zone, &mut reply, question, edns.is_some())? {
        return reply.bytes().ok();
    }
    let mut answers: Vec<Owned> = Vec::new();
    let mut authority: Vec<Owned> = Vec::new();
    if question.class == CLASS_IN && zone.sets.contains_key(&(name.clone(), question.kind)) {
        answers.push((name.clone(), question.kind));
    } else if zone.has(name) {
        // There, and nothing of that type: the zone's SOA, which says how
        // long to remember that (RFC 2308), and -- signed -- the NSEC that
        // lists what the name has, or that holds a name with nothing of its
        // own.
        authority.push((Name::root(), TYPE_SOA));
        if signed {
            let nsec = if zone.owners.contains(name) {
                Some(name.clone())
            } else {
                zone.covering(name).cloned()
            };
            authority.extend(nsec.map(|owner| (owner, TYPE_NSEC)));
        }
    } else {
        // Not there: and -- signed -- the NSEC whose span holds it, and the
        // one that holds the wildcard of the name closest above it that is,
        // which shows nothing stood in for it.
        reply.flags = reply.flags.with_rcode(RCODE_NXDOMAIN);
        authority.push((Name::root(), TYPE_SOA));
        if signed {
            let mut above = name.clone();
            while let Some(parent) = above.parent().filter(|_| !zone.has(&above)) {
                above = parent;
            }
            // The wildcard is always a name: `above` is a label shorter than
            // the name asked, at the least, and `*` takes two bytes.
            for held in std::iter::once(name.clone()).chain(Name::below(b"*", &above).ok()) {
                if let Some(owner) = zone.covering(&held)
                    && !authority.contains(&(owner.clone(), TYPE_NSEC))
                {
                    authority.push((owner.clone(), TYPE_NSEC));
                }
            }
        }
    }
    reply.answers = zone.records(&answers, signed);
    reply.authorities = zone.records(&authority, signed);
    if edns.is_some() {
        // EDNS again (RFC 6891): this much over UDP, and DNSSEC's bit as it
        // was asked.
        let said = Edns {
            payload: EXTENDED,
            extended_rcode: 0,
            version: 0,
            dnssec_ok: signed,
            attributes: Vec::new(),
        };
        reply.additionals.push(said.record().ok()?);
    }
    // Longer than the client takes: the question alone, and that there was
    // more, for it to ask again over TCP.
    let room = match carried {
        Carried::Datagram => edns.map_or(PLAIN, |asked| {
            usize::from(asked.payload.clamp(512, EXTENDED))
        }),
        Carried::Stream => message::LONGEST,
    };
    let whole = reply.bytes().ok()?;
    if whole.len() <= room {
        return Some(whole);
    }
    reply.flags = reply.flags.with(Flag::Truncated, true);
    reply.answers.clear();
    reply.authorities.clear();
    reply.additionals.clear();
    reply.bytes().ok()
}

/// `question` answered in `reply` -- its header the query's -- as the zone
/// delegated at a cut of `zone` answers it, where it is beneath the cut, or
/// at it for anything but its DS: as that zone's own server answers it,
/// unsigned whatever was asked, with EDNS's record where the query had one
/// (`extended`). False, and `reply` untouched, where the question is the
/// zone's own; none where EDNS's record could not be written.
fn as_delegated(
    zone: &Zone,
    reply: &mut Message,
    question: &Question,
    extended: bool,
) -> Option<bool> {
    let name = &question.name;
    let Some(cut) = zone.beneath(name).cloned().or_else(|| {
        zone.cuts
            .iter()
            .find(|cut| *cut == name && question.kind != TYPE_DS)
            .cloned()
    }) else {
        return Some(false);
    };
    let (records, there) = zone.delegated(name, question.kind, &cut);
    if !there {
        reply.flags = reply.flags.with_rcode(RCODE_NXDOMAIN);
    }
    reply.questions.push(question.clone());
    reply.answers = records;
    if extended {
        reply.additionals.push(unsigned_opt().record().ok()?);
    }
    Some(true)
}

/// EDNS's record of an answer from a zone delegated unsigned (RFC 6891):
/// this much over UDP, and no DNSSEC's records, whatever was asked.
const fn unsigned_opt() -> Edns {
    Edns {
        payload: EXTENDED,
        extended_rcode: 0,
        version: 0,
        dnssec_ok: false,
        attributes: Vec::new(),
    }
}

/// The line a question for a name beneath a cut of `zone` is noted as,
/// with the `transport` and the `port` it came by: those, its ID and its
/// name as it was asked, tab-separated. None for any other message, and
/// for bytes that are no query.
pub(crate) fn noted(query: &[u8], zone: &Zone, (transport, port): (&str, u16)) -> Option<String> {
    let read = message::read(query).ok()?;
    if read.flags.has(Flag::Response) {
        return None;
    }
    let [question] = read.questions.as_slice() else {
        return None;
    };
    zone.beneath(&question.name)?;
    Some(format!(
        "{transport}\t{port}\t{}\t{}\n",
        read.id, question.name
    ))
}

/// The beginning of the name of the file beside the zone's that
/// `serve-dns` notes every question beneath a zone cut in ([`noted`]),
/// after a dash the address it answers at: one file a resolver, each
/// written by its one process, which the prober's world reads together.
pub(crate) const QUESTIONS: &str = "questions";

/// Where the resolver at `address` answering from the zone in the file
/// `zone` notes its questions beneath a cut: beside it, `questions-` and
/// the address.
pub(crate) fn noted_beside(zone: &Path, address: Ipv4Addr) -> std::path::PathBuf {
    zone.with_file_name(format!("{QUESTIONS}-{address}"))
}

/// Where the questions beneath a cut are noted: the file [`serve`] is
/// given, made anew once, each line written whole -- one write a line,
/// which the threads of one process share the file's offset for -- and
/// where it is, for what is said when a line could not be written, and
/// where that is said: the program's own writer of its standard error,
/// which the prober's console shows.
#[derive(Debug, Clone)]
struct Noting {
    file: Arc<File>,
    path: Arc<Path>,
    said: fn(&str),
}

impl Noting {
    /// The file at `path`, made anew: what an earlier run noted there is
    /// no question of this one's; a line lost told to `say`.
    fn at(path: &Path, say: fn(&str)) -> Result<Self, String> {
        File::create(path)
            .map(|file| Self {
                file: Arc::new(file),
                path: Arc::from(path),
                said: say,
            })
            .map_err(|error| format!("{}: {}", path.display(), said(&error)))
    }

    /// `query`, come by `transport` from `port`, noted where it asks for a
    /// name beneath a cut of `zone` ([`Noting::noting`]); a line that could
    /// not be written told to its `said` -- on standard error, which the
    /// prober's console shows -- so that a claim judged on the notes that
    /// fails for a line lost names the prober, not the resolver it asked.
    fn note(&self, query: &[u8], zone: &Zone, came: (&str, u16)) {
        if let Err(why) = self.noting(query, zone, came) {
            (self.said)(&why);
        }
    }

    /// `query` noted as [`Noting::note`] notes it: a line written whole,
    /// in one write, so that lines written beside each other by the threads
    /// of streams never mix.
    ///
    /// # Errors
    ///
    /// The line could not be written: the file and the reason, the
    /// question's line lost.
    fn noting(&self, query: &[u8], zone: &Zone, came: (&str, u16)) -> Result<(), String> {
        let Some(line) = noted(query, zone, came) else {
            return Ok(());
        };
        (&*self.file).write_all(line.as_bytes()).map_err(|error| {
            format!(
                "serve-dns: a question beneath a cut not noted in {}: {}; a claim judged on \
                 the notes misses it",
                self.path.display(),
                said(&error)
            )
        })
    }
}

/// One record of the zone's: its owner's, of the class of the internet,
/// its data as the zone holds it.
fn record(owner: &Name, kind: u16, ttl: u32, data: &[u8]) -> Record {
    Record {
        name: owner.clone(),
        class: CLASS_IN,
        ttl,
        data: Data::Other {
            kind,
            data: data.to_vec(),
        },
    }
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
    plain: atomos_dns::PORT,
    tls: atomos_dns::TLS_PORT,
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
/// authority signed and its key, PEM, each a file -- over TLS on port 853;
/// every question beneath a cut noted in the file `questions` names
/// ([`noted`], [`noted_beside`]), a line it could not write told to
/// `said`.
/// The certificate is read, the file opened and every socket had, before
/// anything is answered.
///
/// # Errors
///
/// The world, the certificate or its key could not be read, the file
/// opened, or an address or a port could not be had.
pub(crate) fn serve(
    address: Ipv4Addr,
    (zone, questions): (&str, &Path),
    certified: Option<(&Path, &Path)>,
    said: fn(&str),
) -> Result<(), String> {
    let zone = Arc::new(Zone::read(zone)?);
    let noting = Noting::at(questions, said)?;
    let server = certified.map(presented).transpose()?;
    answering(bound(address, PORTS, server)?, &zone, &noting)
}

/// The server over TLS, presenting the certificate and its key in the
/// files named: the world's resolvers', and its provider's zone server's.
pub(crate) fn presented((certificate, key): (&Path, &Path)) -> Result<Server, String> {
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
fn answering(listening: Listening, zone: &Arc<Zone>, noting: &Noting) -> Result<(), String> {
    let Listening {
        address,
        ports,
        datagrams,
        streams,
        tls,
    } = listening;
    let (answered, noted) = (Arc::clone(zone), noting.clone());
    std::thread::spawn(move || {
        conversing(
            &streams,
            &format!("{address}:{}", ports.plain),
            (&answered, &noted),
            None,
        );
    });
    if let Some((listener, server)) = tls {
        let (answered, noted) = (Arc::clone(zone), noting.clone());
        let server = Arc::new(server);
        std::thread::spawn(move || {
            conversing(
                &listener,
                &format!("{address}:{}", ports.tls),
                (&answered, &noted),
                Some(&server),
            );
        });
    }
    let mut query = [0u8; 4096];
    loop {
        let (length, from) = datagrams
            .recv_from(&mut query)
            .map_err(|error| format!("reading: {}", said(&error)))?;
        noting.note(&query[..length], zone, ("udp", from.port()));
        if let Some(reply) = answer(&query[..length], zone, Carried::Datagram) {
            let _ = datagrams.send_to(&reply, from);
        }
    }
}

/// Each connection `listener` accepts conversed with on a thread of its own
/// -- over TLS where `server` is given -- for as long as they come: one that
/// could not be accepted waited out and said, as every server of atomos's
/// waits it out ([`atomos_serving::accepting`]).
fn conversing(
    listener: &TcpListener,
    socket: &str,
    (zone, noting): (&Arc<Zone>, &Noting),
    server: Option<&Arc<Server>>,
) {
    #[expect(
        clippy::disallowed_methods,
        reason = "the accept loop's backoff (atomos_serving::accepting): a process out of \
                  descriptors is let time pass before it accepts again, and nothing says when \
                  a descriptor is closed"
    )]
    atomos_serving::accepting::serve(
        listener.incoming(),
        socket,
        |stream: std::net::TcpStream| {
            let (zone, server, noting) = (Arc::clone(zone), server.map(Arc::clone), noting.clone());
            // The port it came from, for what is noted of its questions:
            // none where the kernel no longer knows it.
            let port = stream.peer_addr().map_or(0, |peer| peer.port());
            std::thread::spawn(move || {
                let stream = Uninterrupted::new(stream, IDLE);
                let _ = match server {
                    None => conversation(stream, &zone, (&noting, ("tcp", port))),
                    Some(server) => server
                        .accept(stream)
                        .map_err(|error| std::io::Error::other(said(&error)))
                        .and_then(|mut tls| {
                            // TLS's closure after the last reply written
                            // whole, never after a conversation that failed
                            // (decision 0261, amended 2026-12-23).
                            let ended = conversation(&mut tls, &zone, (&noting, ("tls", port)));
                            if ended.is_ok() {
                                tls.close();
                            }
                            ended
                        }),
                };
            });
        },
        std::thread::sleep,
        crate::program::said_accepting(&mut atomos_journal::Process),
    );
}

/// One client's queries on `stream`, each after its length, answered in the
/// order they came, until it stops, says nothing for [`IDLE`], or sends
/// what is no query -- each noted by `noting` as it `came`.
///
/// # Errors
///
/// The stream was cut within a message, or could not be read or written.
fn conversation(
    mut stream: impl Read + Write,
    zone: &Zone,
    (noting, came): (&Noting, (&str, u16)),
) -> Result<(), std::io::Error> {
    while let Some(query) = atomos_dns::tcp::read(&mut stream)? {
        noting.note(&query, zone, came);
        let Some(reply) = answer(&query, zone, Carried::Stream) else {
            return Ok(());
        };
        atomos_dns::tcp::write(&mut stream, &reply)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::io::{Read as _, Write as _};
    use std::sync::Arc;

    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    use atomos_cryptography::tls::{Server, Uninterrupted};
    use atomos_dns::edns::{Attribute, Edns, REPORT_CHANNEL};
    use atomos_dns::message::{
        self, CLASS_IN, Data, Flag, Flags, Message, Question, RCODE_FORMERR, RCODE_NOERROR, Record,
        TYPE_OPT,
    };
    use atomos_dns::name::Name;
    use atomos_testkit::listening::{self, Transport};
    use atomos_testkit::timeout::Timeout;

    use super::{Carried, Zone, answer, serve};

    /// The response code `reply`'s header says, read as the program reads a
    /// header.
    fn rcode(reply: &[u8]) -> u8 {
        message::header(reply).expect("a header").flags.rcode()
    }

    /// How many answers `reply`'s header says follow.
    fn answers(reply: &[u8]) -> u16 {
        message::header(reply).expect("a header").counts[1]
    }

    /// Whether `reply`'s header says it was cut short (TC).
    fn truncated(reply: &[u8]) -> bool {
        message::header(reply)
            .expect("a header")
            .flags
            .has(Flag::Truncated)
    }

    /// The world as `atomos test` signs it.
    fn world() -> (Zone, String) {
        let world =
            atomos_engine::world::signed(std::time::SystemTime::now(), &[]).expect("signed");
        (Zone::read(&world.zone).expect("read"), world.anchor)
    }

    /// EDNS's record, taking `payload` octets over UDP, asking for DNSSEC's
    /// records where `dnssec_ok`.
    fn edns(payload: u16, dnssec_ok: bool) -> Record {
        Edns {
            payload,
            extended_rcode: 0,
            version: 0,
            dnssec_ok,
            attributes: Vec::new(),
        }
        .record()
        .expect("an OPT")
    }

    /// A query for one name, of one type, with recursion wished for -- and,
    /// `signed`, EDNS's record asking for DNSSEC's, taking 1232 octets over
    /// UDP.
    fn asking(name: &str, kind: u16, signed: bool) -> Message {
        Message {
            id: 0x1234,
            flags: Flags::default().with(Flag::RecursionDesired, true),
            questions: vec![Question {
                name: name.parse().expect("a name"),
                kind,
                class: CLASS_IN,
            }],
            additionals: if signed {
                vec![edns(1232, true)]
            } else {
                Vec::new()
            },
            ..Message::default()
        }
    }

    /// [`asking`], on the wire.
    fn query(name: &str, kind: u16, signed: bool) -> Vec<u8> {
        asking(name, kind, signed).bytes().expect("a message")
    }

    /// The types of the records in a reply's answer and authority sections,
    /// in order.
    fn types(reply: &[u8]) -> Vec<u16> {
        let reply = message::read(reply).expect("a message");
        reply
            .answers
            .iter()
            .chain(&reply.authorities)
            .map(Record::kind)
            .collect()
    }

    #[test]
    fn a_world_served_where_this_machine_has_no_address_says_why_it_cannot() {
        // 192.0.2.1 is TEST-NET-1 (RFC 5737): no machine has it.
        let world =
            atomos_engine::world::signed(std::time::SystemTime::now(), &[]).expect("signed");
        let noted = tempfile::NamedTempFile::new().expect("a file of the test's own");
        let why = serve(
            std::net::Ipv4Addr::new(192, 0, 2, 1),
            (&world.zone, noted.path()),
            None,
            |_| (),
        )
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
        let said = message::header(&reply).expect("a header");
        assert_eq!(said.id, 0x1234, "the query's id");
        assert!(said.flags.has(Flag::Response), "a response");
        assert!(
            said.flags.has(Flag::RecursionDesired),
            "recursion as it was wished for"
        );
        assert_eq!(
            (
                said.flags.has(Flag::RecursionAvailable),
                said.flags.has(Flag::AuthenticData),
                said.flags.has(Flag::CheckingDisabled),
                said.flags.rcode(),
            ),
            (true, false, false, RCODE_NOERROR),
            "recursion available, no error"
        );
        assert_eq!(said.counts[..2], [1, 1], "one question, one answer");
        assert_eq!(
            &reply[12..asked.len()],
            &asked[12..],
            "the question as it was asked"
        );
        assert_eq!(&reply[reply.len() - 4..], &[198, 41, 0, 4]);
        // And so to the prober, whatever case it names it in.
        let address = Some(std::net::Ipv4Addr::new(198, 41, 0, 4));
        assert_eq!(zone.address_of("A.Root-Servers.NET."), address);
        assert_eq!(zone.address_of("a.root-servers.net"), address);
        assert_eq!(zone.address_of("a..root-servers.net"), None, "no name");
        assert_eq!(zone.address_of("b.root-servers.net.example"), None);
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
        assert_eq!(answers(&reply), 1, "one answer");
        assert_eq!(&reply[reply.len() - 4..], &[192, 168, 1, 5]);
    }

    #[test]
    fn a_name_the_world_does_not_know_does_not_exist_and_how_long_to_remember() {
        let (zone, _) = world();
        let asked = query("nowhere.invalid", 1, false);
        let reply = answer(&asked, &zone, Carried::Datagram).expect("an answer");
        assert_eq!(rcode(&reply), 3, "NXDOMAIN");
        assert_eq!(answers(&reply), 0, "and no answer");
        assert_eq!(types(&reply), [6], "the zone's SOA alone");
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
        assert_eq!(rcode(&reply), 0);
        assert_eq!(answers(&reply), 0);
        // And a name with nothing of its own, above one that has: there.
        let reply = answer(&query("net", 1, false), &zone, Carried::Datagram).expect("an answer");
        assert_eq!(rcode(&reply), 0, "no error for a name above a name");
    }

    #[test]
    fn asked_for_dnssec_every_answer_is_signed_and_every_absence_proven() {
        let (zone, _) = world();
        let types_of = |name: &str, kind: u16| {
            let asked = query(name, kind, true);
            let reply = answer(&asked, &zone, Carried::Datagram).expect("an answer");
            (rcode(&reply), types(&reply))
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
        assert_eq!(rcode(&reply), 1, "FORMERR");
        // Said as a resolver of the world says it: the query's id, a
        // response, its wish for recursion, recursion available, and
        // nothing else.
        let read = message::read(&reply).expect("a message");
        assert_eq!(read.id, 0x1234);
        assert!(read.flags.has(Flag::Response) && read.flags.has(Flag::RecursionAvailable));
        assert!(
            read.flags.has(Flag::RecursionDesired),
            "as it was wished for"
        );
        assert_eq!(read.flags.rcode(), RCODE_FORMERR);
        assert_eq!(
            read,
            Message {
                id: 0x1234,
                flags: read.flags,
                ..Message::default()
            },
            "no sections"
        );
        let mut two = query("a.root-servers.net", 1, false);
        two[5] = 2;
        assert_eq!(
            rcode(&answer(&two, &zone, Carried::Datagram).expect("an answer")),
            1,
            "a second question counted and not there"
        );
        let mut both = asking("a.root-servers.net", 1, false);
        both.questions.push(both.questions[0].clone());
        assert_eq!(
            rcode(
                &answer(&both.bytes().expect("a message"), &zone, Carried::Datagram)
                    .expect("an answer")
            ),
            1,
            "two questions are one too many"
        );
        let none = Message {
            id: 0x1234,
            ..Message::default()
        };
        assert_eq!(
            rcode(
                &answer(&none.bytes().expect("a message"), &zone, Carried::Datagram)
                    .expect("an answer")
            ),
            1,
            "and none too few"
        );
        let mut trailing = query("a.root-servers.net", 1, false);
        trailing.push(0);
        assert_eq!(
            rcode(&answer(&trailing, &zone, Carried::Datagram).expect("an answer")),
            1,
            "bytes after the last record are no query, as BIND reads them"
        );
    }

    #[test]
    fn edns_is_the_root_s_opt_and_is_answered_with_the_size_and_the_dnssec_bit() {
        let (zone, _) = world();
        let opt = |reply: &[u8]| message::read(reply).expect("a message").additionals;
        let answered = |asked: &Message| {
            answer(&asked.bytes().expect("a message"), &zone, Carried::Datagram).expect("an answer")
        };
        let signed = asking("a.root-servers.net", 1, true);
        let mut unsigned = signed.clone();
        unsigned.additionals[0] = edns(1232, false);
        for (asked, bit, kinds) in [(&signed, true, vec![1, 46]), (&unsigned, false, vec![1])] {
            let reply = answered(asked);
            assert_eq!(opt(&reply), [edns(1232, bit)]);
            assert_eq!(types(&reply), kinds, "signed as DNSSEC's bit asks");
        }
        // An OPT owned by another name is no EDNS: answered without, and
        // nothing signed.
        let mut elsewhere = signed.clone();
        elsewhere.additionals[0].name = "example".parse().expect("a name");
        let reply = answered(&elsewhere);
        assert_eq!(opt(&reply), [], "no OPT");
        assert_eq!(types(&reply), [1]);
        // Two OPTs are no query (RFC 6891 section 6.1.1): FORMERR, and no
        // record but the header.
        let mut twice = signed.clone();
        twice.additionals.push(signed.additionals[0].clone());
        let reply = message::read(&answered(&twice)).expect("a message");
        assert_eq!(reply.flags.rcode(), RCODE_FORMERR);
        assert!(reply.questions.is_empty() && reply.additionals.is_empty());
        // Nor is one whose OPT does not read: an attribute said nine octets
        // long, with none after it (RFC 6891 section 6.1.2).
        let mut cut = signed.clone();
        cut.additionals[0].data = Data::Other {
            kind: TYPE_OPT,
            data: vec![0, 15, 0, 9],
        };
        let reply = message::read(&answered(&cut)).expect("a message");
        assert_eq!(reply.flags.rcode(), RCODE_FORMERR);
        assert!(reply.questions.is_empty() && reply.additionals.is_empty());
    }

    #[test]
    fn checking_disabled_is_copied_into_the_answer_and_into_a_formerr() {
        // RFC 4035 section 3.2.2: the CD bit copied into the response -- to
        // a query answered, and to one answered FORMERR from its header.
        let (zone, _) = world();
        let mut asked = asking("a.root-servers.net", 1, true);
        asked.flags = asked.flags.with(Flag::CheckingDisabled, true);
        let mut query = asked.bytes().expect("a message");
        let answered = answer(&query, &zone, Carried::Datagram).expect("an answer");
        query.truncate(20);
        let refused = answer(&query, &zone, Carried::Datagram).expect("an answer");
        for (reply, rcode) in [(answered, RCODE_NOERROR), (refused, RCODE_FORMERR)] {
            let read = message::read(&reply).expect("a message");
            assert!(read.flags.has(Flag::CheckingDisabled), "{read:?}");
            assert_eq!(read.flags.rcode(), rcode);
        }
    }

    #[test]
    fn an_empty_world_says_every_name_is_not_there_and_ends() {
        // No owner at all, not even the root: the closest name above one
        // asked for is sought up to the root, and no further.
        let zone = Zone::read("").expect("read");
        let reply = answer(&query("nowhere.invalid", 1, true), &zone, Carried::Datagram)
            .expect("an answer");
        assert_eq!(rcode(&reply), 3, "NXDOMAIN");
        assert!(types(&reply).is_empty(), "and nothing to prove it with");
    }

    #[test]
    fn an_answer_too_long_for_a_datagram_is_truncated_there_and_whole_on_a_stream() {
        // A name with a hundred addresses: 1600 octets of answer, its names
        // compressed, longer than the 512 a client without EDNS takes, and
        // than the 1232 a datagram carries without fragments.
        let zone = Zone::read(&(1..=100_u8).fold(String::new(), |mut zone, last| {
            // 198.51.100.<last>, TEST-NET-2 (RFC 5737).
            let _ = writeln!(zone, "many.example. 1 3600 c63364{last:02x}");
            zone
        }))
        .expect("read");
        // And one that says it takes 4096: held to what fits without
        // fragments all the same.
        let mut greedy = asking("many.example", 1, true);
        greedy.additionals[0] = edns(4096, true);
        let greedy = greedy.bytes().expect("a message");
        for asked in [
            query("many.example", 1, false),
            query("many.example", 1, true),
            greedy,
        ] {
            let datagram = answer(&asked, &zone, Carried::Datagram).expect("an answer");
            assert!(truncated(&datagram), "truncated, to be asked over TCP");
            assert_eq!(&datagram[6..12], &[0; 6], "and nothing but the question");
            let streamed = answer(&asked, &zone, Carried::Stream).expect("an answer");
            assert!(!truncated(&streamed), "whole");
            assert_eq!(answers(&streamed), 100, "every address");
            assert!(streamed.len() > 1232, "{}", streamed.len());
        }
    }

    /// The world's resolver conversing on a port of the loopback's, which
    /// the test binds and holds (§5d rule 37) -- over TLS, where `server`
    /// is given: the port.
    fn conversed(zone: Zone, server: Option<Server>) -> u16 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = listener.local_addr().expect("its address").port();
        let (zone, server) = (Arc::new(zone), server.map(Arc::new));
        let noting = nowhere();
        std::thread::spawn(move || {
            super::conversing(&listener, "127.0.0.1", (&zone, &noting), server.as_ref());
        });
        port
    }

    /// Noting into the void: what a test that asks nothing beneath a cut
    /// notes nothing into.
    fn nowhere() -> super::Noting {
        super::Noting::at(std::path::Path::new("/dev/null"), |_| ()).expect("the void opens")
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
        atomos_dns::tcp::write(&mut both, &first).expect("framed");
        atomos_dns::tcp::write(&mut both, &second).expect("framed");
        client.write_all(&both).expect("asked");
        for asked in [&first, &second] {
            let reply = atomos_dns::tcp::read(&mut client)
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
        atomos_dns::tcp::write(&mut client, &response).expect("sent");
        assert_eq!(atomos_dns::tcp::read(&mut client).expect("closed"), None);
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
        let client = atomos_cryptography::tls::Client::trusting_only(
            authority.as_bytes(),
            atomos_cryptography::tls::revocation::Authority::Project,
            Checked::Not(Unchecked::TestAuthority),
        )
        .expect("a client");
        let mut tls = client
            .connect("dns.quad9.net", connected(port))
            .expect("the world's resolver, proven");
        let asked = query("a.root-servers.net", 1, true);
        atomos_dns::tcp::write(&mut tls, &asked).expect("asked");
        let reply = atomos_dns::tcp::read(&mut tls)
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
        atomos_dns::tcp::write(&mut plain, &asked).expect("asked");
        let unanswered = atomos_dns::tcp::read(&mut plain);
        assert!(
            !matches!(unanswered, Ok(Some(_))),
            "a plain query over TLS's port: {unanswered:?}"
        );
    }

    /// Decision 0261 as amended (the coordinator's ruling of 2026-12-23
    /// 22:42): the resolver over TLS closes after its last reply written
    /// whole, and after nothing else. A client that closes in the midst of
    /// a query is told nothing: what comes after its own closure, read off
    /// the socket itself, is the end of the connection, no `close_notify`
    /// before it. One whose conversation ended whole reads the resolver's
    /// closure. Oracle: the ruling, and RFC 9846 section 6.1.
    #[test]
    fn a_resolver_over_tls_closes_after_a_whole_conversation_and_never_after_a_cut_one() {
        let (zone, server, authority) = certified_for("dns.quad9.net");
        let port = conversed(zone, Some(server));
        let client = atomos_cryptography::tls::Client::trusting_only(
            authority.as_bytes(),
            atomos_cryptography::tls::revocation::Authority::Project,
            Checked::Not(Unchecked::TestAuthority),
        )
        .expect("a client");
        let asked = query("a.root-servers.net", 1, true);
        let mut framed = Vec::new();
        atomos_dns::tcp::write(&mut framed, &asked).expect("framed");
        // Cut: half a query, then the client's closure.
        let stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connected");
        let socket = stream.try_clone().expect("the socket");
        let mut tls = client
            .connect(
                "dns.quad9.net",
                Uninterrupted::new(stream, Timeout::Answer.duration()),
            )
            .expect("the world's resolver, proven");
        tls.write_all(&framed[..framed.len() / 2])
            .expect("half a query");
        tls.close();
        let mut socket = Uninterrupted::new(socket, Timeout::Answer.duration());
        let mut after = Vec::new();
        socket
            .read_to_end(&mut after)
            .expect("the end of the connection");
        assert_eq!(
            after,
            Vec::<u8>::new(),
            "no record after the client's closure"
        );
        // Whole: the query answered, then what is no query, which ends the
        // conversation -- and the resolver's closure.
        let mut tls = client
            .connect("dns.quad9.net", connected(port))
            .expect("the world's resolver, proven");
        tls.write_all(&framed).expect("asked");
        atomos_dns::tcp::read(&mut tls)
            .expect("read")
            .expect("an answer");
        let mut response = asked;
        response[2] |= 0x80;
        atomos_dns::tcp::write(&mut tls, &response).expect("sent");
        let mut rest = Vec::new();
        tls.read_to_end(&mut rest)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(rest.is_empty(), "{rest:02x?}");
    }

    /// Ports of the loopback drawn: DNS's, over UDP and TCP both,
    /// and DNS over TLS's (`listening::candidate`, the one place a test
    /// finds one).
    #[expect(
        clippy::disallowed_methods,
        reason = "the resolver binds its ports by number; a refusal is asked again on others (CONTRIBUTING.md §5d rule 37)"
    )]
    fn candidates() -> super::Ports {
        super::Ports {
            plain: listening::candidate(),
            tls: listening::candidate(),
        }
    }

    /// The world's resolver had on the loopback at ports of its own -- over
    /// TLS as well, certified for `proven` -- and answering on a thread: the
    /// ports, the zone and the world's authority. Found ports are asked
    /// again until every socket is had (a candidate is never a
    /// reservation).
    fn answering_on_the_loopback(
        proven: &str,
        noted: &std::path::Path,
    ) -> (super::Ports, Zone, String) {
        let until = std::time::Instant::now() + Timeout::Start.duration();
        loop {
            let (zone, server, authority) = certified_for(proven);
            let ports = candidates();
            match super::bound(std::net::Ipv4Addr::LOCALHOST, ports, Some(server)) {
                Ok(listening) => {
                    let answered = Arc::new(zone.clone());
                    let noting =
                        super::Noting::at(noted, |_| ()).expect("a file of the test's own");
                    std::thread::spawn(move || super::answering(listening, &answered, &noting));
                    return (ports, zone, authority);
                }
                Err(why) => assert!(std::time::Instant::now() < until, "{why}"),
            }
        }
    }

    #[test]
    fn a_resolver_answers_over_udp_tcp_and_tls_from_one_zone_as_one_answer() {
        // And notes each question beneath a cut as it came: its transport,
        // the port it came from, its ID and its name -- and nothing else.
        let noted = tempfile::NamedTempFile::new().expect("a file of the test's own");
        let (ports, zone, authority) = answering_on_the_loopback("dns.quad9.net", noted.path());
        let beneath = "Q1.Unsigned.Example";
        for name in ["a.root-servers.net", beneath] {
            let asked = query(name, 1, true);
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
            atomos_dns::tcp::write(&mut plain, &asked).expect("asked");
            assert_eq!(
                atomos_dns::tcp::read(&mut plain).expect("read"),
                expected,
                "over TCP"
            );
            // And over TLS on the other, proving the name.
            let stream = connected(ports.tls);
            let tls_port = stream.get_ref().local_addr().expect("its address").port();
            let mut tls = atomos_cryptography::tls::Client::trusting_only(
                authority.as_bytes(),
                atomos_cryptography::tls::revocation::Authority::Project,
                Checked::Not(Unchecked::TestAuthority),
            )
            .expect("a client")
            .connect("dns.quad9.net", stream)
            .expect("proven");
            atomos_dns::tcp::write(&mut tls, &asked).expect("asked");
            assert_eq!(
                atomos_dns::tcp::read(&mut tls).expect("read"),
                expected,
                "over TLS"
            );
            let lines = std::fs::read_to_string(noted.path()).expect("noted");
            let udp_port = client.local_addr().expect("its address").port();
            let tcp_port = plain.get_ref().local_addr().expect("its address").port();
            if name == beneath {
                assert_eq!(
                    lines,
                    format!(
                        "udp\t{udp_port}\t4660\t{beneath}\ntcp\t{tcp_port}\t4660\t{beneath}\n\
                         tls\t{tls_port}\t4660\t{beneath}\n"
                    )
                );
            } else {
                assert_eq!(lines, "", "nothing above a cut is noted");
            }
        }
    }

    /// Verifies: REQ-TEST-898. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_question_that_could_not_be_noted_is_said_with_the_file_it_was_lost_from() {
        // Technique: fault injection -- the notes' file a device that is
        // always full (`/dev/full`, ENOSPC), as a full /run is. Oracle: the
        // requirement: a line lost is said with its file, the server
        // answering on.
        let (zone, _) = world();
        let full =
            super::Noting::at(std::path::Path::new("/dev/full"), |_| ()).expect("the device opens");
        let came = ("udp", 40_000);
        let why = full
            .noting(&query("q7.unsigned.example", 1, false), &zone, came)
            .expect_err("nothing is written to a full device");
        assert!(
            why.contains("not noted in /dev/full"),
            "the file it was lost from: {why}"
        );
        // A question above the cut is no line: nothing lost.
        assert_eq!(
            full.noting(&query("a.root-servers.net", 1, false), &zone, came),
            Ok(())
        );
        // Said, and nothing more: the server goes on.
        full.note(&query("q7.unsigned.example", 1, false), &zone, came);
    }

    /// Verifies: REQ-TEST-898. Technique: partition. Oracle: specification.
    #[test]
    fn beneath_a_cut_the_world_answers_as_the_zone_delegated_unsigned_and_notes_the_question() {
        // Technique: decision table over where a name stands -- beneath
        // the cut, at it, at it for its DS -- and how it is asked. Oracle:
        // RFC 4035 5.2 and RFC 4592 3.3.1: a wildcard answers every name
        // beneath the cut that is not there, unsigned whatever DNSSEC's
        // bit says; the cut's DS is the root's to deny, signed.
        let (zone, _) = world();
        let (name, address) = atomos_config::expectations::world::UNSIGNED;
        for signed in [false, true] {
            for asked in [format!("q7.{name}"), format!("A.B.{name}")] {
                let reply =
                    answer(&query(&asked, 1, signed), &zone, Carried::Datagram).expect("an answer");
                let read = message::read(&reply).expect("a message");
                assert_eq!(read.flags.rcode(), 0, "{asked}");
                assert_eq!(read.answers.len(), 1, "{asked}: one address, no signature");
                assert_eq!(
                    read.answers[0].name.to_string(),
                    asked,
                    "owned as it was asked"
                );
                assert_eq!(
                    read.answers[0].data,
                    Data::Address4(std::net::Ipv4Addr::from(address))
                );
                assert_eq!(read.authorities, Vec::<Record>::new());
                assert_eq!(
                    read.additionals
                        .iter()
                        .map(|opt| opt.ttl)
                        .collect::<Vec<_>>(),
                    if signed { vec![0] } else { vec![] },
                    "EDNS answered, DNSSEC's bit not set"
                );
                // Of another type: there, and nothing of it.
                let reply = answer(&query(&asked, 28, signed), &zone, Carried::Datagram)
                    .expect("an answer");
                assert_eq!(types(&reply), Vec::<u16>::new());
                assert_eq!(reply[3] & 0x0f, 0, "NODATA");
            }
            // At the cut: its NS, unsigned; any other type nothing.
            let reply =
                answer(&query(name, 2, signed), &zone, Carried::Datagram).expect("an answer");
            assert_eq!(types(&reply), [2]);
            let reply =
                answer(&query(name, 48, signed), &zone, Carried::Datagram).expect("an answer");
            assert_eq!(types(&reply), Vec::<u16>::new());
        }
        // And its DS denied by the root, signed: the SOA and the cut's NSEC.
        let reply = answer(&query(name, 43, true), &zone, Carried::Datagram).expect("an answer");
        assert_eq!(reply[3] & 0x0f, 0);
        assert_eq!(types(&reply), [6, 46, 47, 46]);
        // A wildcard of the zone's own is no name of the root's: a name
        // after it in the root's order is proven absent by the root's chain.
        let reply =
            answer(&query("zz.example", 1, true), &zone, Carried::Datagram).expect("an answer");
        assert_eq!(reply[3] & 0x0f, 3, "NXDOMAIN");
        assert!(
            types(&reply).contains(&47),
            "proven by an NSEC of the root's"
        );
        // A zone with a cut and nothing beneath it: every name there absent.
        let bare = Zone::read(". 6 3600 00\nbare.example. 2 3600 00\n").expect("read");
        let reply =
            answer(&query("x.bare.example", 1, true), &bare, Carried::Datagram).expect("an answer");
        assert_eq!(reply[3] & 0x0f, 3, "NXDOMAIN");
        assert_eq!(types(&reply), Vec::<u16>::new(), "unsigned");
        // Noted: a question beneath the cut, never one above it, a
        // response, a message of two questions or what is no message.
        let came = ("udp", 40_000);
        assert_eq!(
            super::noted(&query("q7.unsigned.example", 1, false), &zone, came),
            Some("udp\t40000\t4660\tq7.unsigned.example\n".to_owned())
        );
        assert_eq!(super::noted(&query(name, 43, false), &zone, came), None);
        assert_eq!(
            super::noted(&query("a.root-servers.net", 1, false), &zone, came),
            None
        );
        let mut response = asking("q7.unsigned.example", 1, false);
        response.flags = response.flags.with(Flag::Response, true);
        assert_eq!(
            super::noted(&response.bytes().expect("a message"), &zone, came),
            None
        );
        let mut two = asking("q7.unsigned.example", 1, false);
        two.questions.push(two.questions[0].clone());
        assert_eq!(
            super::noted(&two.bytes().expect("a message"), &zone, came),
            None
        );
        assert_eq!(super::noted(&[1, 2, 3], &zone, came), None);
    }

    /// Verifies: brief 03-dnsonce2 (the configuration's probe held to
    /// testd's resolver): the world's resolver is one the check step's
    /// probe finds answering, over TCP, as a build meets a resolver.
    /// Technique: use case. Oracle: `atomos_config::advisories::answers`.
    #[test]
    fn the_configuration_s_probe_finds_the_world_s_resolver_answering() {
        let noted = tempfile::NamedTempFile::new().expect("a file of the test's own");
        let (ports, _, _) = answering_on_the_loopback("dns.quad9.net", noted.path());
        assert!(atomos_config::advisories::answers(
            std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, ports.plain))
        ));
    }

    #[test]
    fn a_port_another_holds_is_said_with_its_transport_and_nothing_is_answered() {
        // DNS's port over TCP held by another: the datagram socket is had,
        // the listener is not, and the resolver says which.
        let held = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let taken = held.local_addr().expect("its address").port();
        let until = std::time::Instant::now() + Timeout::Start.duration();
        let refused = loop {
            #[expect(
                clippy::disallowed_methods,
                reason = "the resolver binds its ports by number; a refusal of the drawn one is asked again on another (CONTRIBUTING.md §5d rule 37)"
            )]
            let ports = super::Ports {
                plain: taken,
                tls: listening::candidate(),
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
            #[expect(
                clippy::disallowed_methods,
                reason = "the resolver binds its ports by number; a refusal of the drawn one is asked again on another (CONTRIBUTING.md §5d rule 37)"
            )]
            let ports = super::Ports {
                plain: listening::candidate(),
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
        let noted = temporary.path().join("questions");
        let why = serve(
            address,
            (&world.zone, &noted),
            Some((&certificate, &key)),
            |_| (),
        )
        .expect_err("none");
        assert!(
            why.starts_with(&format!("{}: ", certificate.display()))
                && why.ends_with("(os error 2)"),
            "{why}"
        );
        std::fs::write(&certificate, "no certificate").expect("written");
        std::fs::write(&key, "no key").expect("written");
        let why = serve(
            address,
            (&world.zone, &noted),
            Some((&certificate, &key)),
            |_| (),
        )
        .expect_err("none");
        assert!(
            why.starts_with(&format!(
                "the world's certificate, {}: ",
                certificate.display()
            )),
            "{why}"
        );
        // Nowhere to note the questions, before the certificate.
        let nowhere = temporary.path().join("none").join("questions");
        let why = serve(
            address,
            (&world.zone, &nowhere),
            Some((&certificate, &key)),
            |_| (),
        )
        .expect_err("none");
        assert!(
            why.starts_with(&format!("{}: ", nowhere.display())) && why.ends_with("(os error 2)"),
            "{why}"
        );
        // A zone that is none, before either.
        assert_eq!(
            serve(address, ("nothing\n", &noted), None, |_| ()),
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
            (". 6 3600 00\na..b. 1 3600 c0000201\n", 2),
            (format!("{}. 1 3600 c0000201\n", "a".repeat(64)).as_str(), 1),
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

    /// The agent the world's forged answer names for reports of the errors
    /// it causes (RFC 9567's Report-Channel), under `.example`.
    const AGENT: &str = "agent.example";

    /// The world served as [`served`] serves it, but for the forged answer,
    /// which names [`AGENT`] in its EDNS (option 18, the agent's name in
    /// wire form, RFC 9567 section 6.2) as an authoritative server that
    /// wants reports does; and every name it is asked, in lower case, said
    /// on the channel returned.
    fn served_naming_an_agent(zone: Zone) -> (u16, std::sync::mpsc::Receiver<String>) {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("a port");
        let port = socket.local_addr().expect("its address").port();
        let (said, asked) = std::sync::mpsc::channel();
        // The agent's name in wire form (RFC 9567 section 6.2).
        let agent = AGENT
            .parse::<atomos_dns::name::Name>()
            .expect("a name")
            .wire()
            .to_vec();
        std::thread::spawn(move || {
            let mut query = [0u8; 4096];
            while let Ok((length, from)) = socket.recv_from(&mut query) {
                let Some(reply) = answer(&query[..length], &zone, Carried::Datagram) else {
                    continue;
                };
                let Ok(mut read) = message::read(&reply) else {
                    continue;
                };
                let name = read.questions[0].name.to_string().to_ascii_lowercase();
                let _ = said.send(name.clone());
                if name == atomos_engine::world::BOGUS {
                    for record in &mut read.additionals {
                        let Ok(mut edns) = Edns::read(record) else {
                            continue;
                        };
                        edns.attributes.push(Attribute {
                            code: REPORT_CHANNEL,
                            value: agent.clone(),
                        });
                        if let Ok(named) = edns.record() {
                            *record = named;
                        }
                    }
                }
                if let Ok(reply) = read.bytes() {
                    let _ = socket.send_to(&reply, from);
                }
            }
        });
        (port, asked)
    }

    #[test]
    #[ignore = "an oracle: needs the pinned unbound and dig, and unshare, and the mechanism stage runs it"]
    fn unbound_validates_and_reports_a_refusal_to_no_agent_its_answer_names() {
        // Nobody but the client learns what was asked (roadmap M5.199, RFC
        // 9567): the forged answer names an agent for error reports, the
        // resolver every machine runs refuses it and says why to the client
        // -- and the world is asked for nothing but the names the client's
        // questions needed, the forged one, the one asked after it, and the
        // zones above them, and the resolver's signal of its keys. Broken by `dns-error-reporting: yes`: the report
        // of the refusal, the name asked and the reason's code in its name,
        // goes to the agent through the world.
        let world =
            atomos_engine::world::signed(std::time::SystemTime::now(), &[]).expect("signed");
        let temporary = tempfile::Builder::new()
            .prefix("atomos-testd-reports-")
            .tempdir()
            .expect("a directory of the test's own");
        let asked_with = |told: &str| {
            let (upstream, asked) = served_naming_an_agent(Zone::read(&world.zone).expect("read"));
            let (mut unbound, port) = started(temporary.path(), upstream, told);
            let refused = dig(port, atomos_engine::world::BOGUS);
            // A name asked after it, answered: by then the resolver has done
            // what it does after a refusal.
            let after = dig(port, atomos_config::expectations::world::REACHED.0);
            let _ = unbound.kill();
            let _ = unbound.wait();
            assert!(
                refused.contains(atomos_config::expectations::world::FORGERY_REASON),
                "{refused}"
            );
            assert!(after.contains("status: NOERROR"), "{after}");
            asked.try_iter().collect::<Vec<String>>()
        };
        let needed: Vec<String> = [
            atomos_engine::world::BOGUS,
            atomos_config::expectations::world::REACHED.0,
        ]
        .iter()
        .flat_map(|name| {
            std::iter::successors(Some(name.parse::<Name>().expect("a name")), Name::parent)
        })
        .map(|name| name.to_string())
        .collect();
        // Or the resolver's own signal of the root keys it trusts, a name of
        // one label under the root (`_ta-<key tags>`, RFC 8145), which
        // names no question.
        let signal = |name: &str| name.starts_with("_ta-") && !name.contains('.');
        let quiet = asked_with(&world.anchor);
        assert!(
            quiet
                .iter()
                .all(|name| needed.contains(name) || signal(name)),
            "{quiet:?} beside {needed:?}"
        );
        let reported = asked_with(&format!(
            "{}server:\n    dns-error-reporting: yes\n",
            world.anchor
        ));
        let report = format!("_er.1.{}.6._er.{AGENT}", atomos_engine::world::BOGUS);
        assert!(reported.contains(&report), "{reported:?}");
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
        let out = atomos_testkit::run::command("delv")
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
            let out = atomos_testkit::run::command("delv")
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
        let out = atomos_testkit::run::command("delv")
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
                root: atomos_modules::unbound::Root::Upstream(atomos_modules::unbound::Resolvers {
                    addresses: vec![format!("127.0.0.1@{upstream}")],
                    tls: None,
                }),
                refuse_rebinding: true,
                validate: true,
                protected: true,
                project: Vec::new(),
                served: None,
                project_root: None,
            }),
        )
        .expect("a writable temporary directory");
        std::fs::write(
            configuration.join("atomos.d/90-contained.conf"),
            format!(
                "{told}server:\n    port: {port}\n    pidfile: \"\"\n    \
                 use-syslog: no\n    do-not-query-localhost: no\n    so-reuseport: no\n"
            ),
        )
        .expect("a writable temporary directory");
        atomos_testkit::run::command("unshare")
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
    /// name, after the options it is asked with, if any -- once, waiting
    /// for the answer up to [`Timeout::Start`], the time the resolver is
    /// given to start: the image's, laid over this machine's. Asked of an
    /// Unbound [`started`] proved to hold the port, whose socket keeps the
    /// question until Unbound reads it, so that its answer is the event
    /// waited for and nothing is asked twice.
    fn dig(port: u16, query: &str) -> String {
        let out = atomos_testkit::run::command("unshare")
            .args(["--user", "--map-root-user", "--mount", "sh", "-c"])
            .arg(format!(
                "{}; exec dig @127.0.0.1 -p {port} +dnssec +tries=1 +time={} {query}",
                atomos_testkit::oracle::laid_over(),
                Timeout::Start.duration().as_secs()
            ))
            .output()
            .expect("dig runs");
        String::from_utf8_lossy(&out.stdout).into_owned()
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
            |port| Ok(validating(at, port, upstream, told)),
            std::process::Child::id,
        )
        .expect("Unbound listens on a port of its own")
    }

    /// The forgery asked of a resolver that has asked nothing yet, in the
    /// order `dns:refuses_forgeries` asks it: with checking disabled first
    /// -- the forgery comes through, and is in its cache unchecked -- and
    /// then as a client asks, which is refused all the same: what failed
    /// validation goes only to a client that disabled checking (RFC 4035,
    /// 3.2.2), whatever the cache holds -- and asked once more as
    /// `dns:explains_refusals` asks it after them, from the cache, where the
    /// refusal must still carry its reason. What the three said.
    fn asked_in_the_claims_order(
        at: &std::path::Path,
        upstream: u16,
        anchor: &str,
    ) -> (String, String, String) {
        let (mut fresh, port) = started(at, upstream, anchor);
        let cached = dig(port, &format!("+cd {}", atomos_engine::world::BOGUS));
        let refused = dig(port, atomos_engine::world::BOGUS);
        let explained = dig(port, atomos_engine::world::BOGUS);
        let _ = fresh.kill();
        let _ = fresh.wait();
        (cached, refused, explained)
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

    /// The validating resolver told what breaks each claim its oracle reads
    /// answers so that the claim catches it -- see the comment of each.
    fn claims_catch_their_breakers(at: &std::path::Path, upstream: u16, anchor: &str) {
        let rebinding = atomos_config::expectations::world::REBINDING.0;
        // And told what breaks `dns:refuses_rebinding` -- the name let
        // through as one the resolver may rebind -- the claim's own question,
        // unchecked, is answered with the address: the claim catches the
        // breaker, and is not held by a stripping that happens whatever the
        // resolver is told.
        let (mut unbound, port) = started(
            at,
            upstream,
            &format!("{anchor}server:\n    private-domain: \"{rebinding}\"\n"),
        );
        let leaked = dig(port, &format!("+cd {rebinding}"));
        let _ = unbound.kill();
        let _ = unbound.wait();
        let read = crate::probe::lookup::dug(&leaked).expect("an answer");
        let address = std::net::Ipv4Addr::from(atomos_config::expectations::world::REBINDING.1);
        assert_eq!(
            (read.status.as_str(), read.addresses.as_slice()),
            ("NOERROR", &[address][..]),
            "{leaked}"
        );
        // And told what breaks `dns:explains_refusals` -- no reason said,
        // validation kept -- the forgery is refused as before, and the
        // claim's question finds no reason in the answer: the claim catches
        // its breaker.
        let (mut unbound, port) = started(at, upstream, &format!("{anchor}server:\n    ede: no\n"));
        let unexplained = dig(port, atomos_engine::world::BOGUS);
        let _ = unbound.kill();
        let _ = unbound.wait();
        assert_eq!(
            crate::probe::lookup::dug(&unexplained)
                .expect("an answer")
                .status,
            "SERVFAIL",
            "{unexplained}"
        );
        assert!(
            !unexplained.contains(atomos_config::expectations::world::FORGERY_REASON),
            "the claim held under its breaker: {unexplained}"
        );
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
            let asked = |name: &str| dig(port, name);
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
            let (cached, refused, explained) =
                asked_in_the_claims_order(temporary.path(), upstream, anchor);
            // `dns:explains_refusals`, asked after `dns:refuses_forgeries`:
            // the refusal answered from the cache still says why.
            assert!(
                explained.contains(atomos_config::expectations::world::FORGERY_REASON),
                "{explained}"
            );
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
            // The bogus name it refuses, whichever key it trusts, and tells
            // the client why in the answer itself (RFC 8914, roadmap M5.199).
            assert!(bogus.contains("status: SERVFAIL"), "{bogus}");
            assert!(
                bogus.contains(atomos_config::expectations::world::FORGERY_REASON),
                "{bogus}"
            );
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
                // The rebinding answer, its private address stripped, is
                // refused for the signatures it then lacks, and says so.
                assert!(
                    stripped_checked.contains("\n; EDE: 10 (RRSIGs Missing)\n"),
                    "{stripped_checked}"
                );
            } else {
                assert!(address.contains("status: SERVFAIL"), "{address}");
            }
        }
        claims_catch_their_breakers(temporary.path(), upstream, &world.anchor);
    }

    /// The world served as [`served`] serves it, every question it is
    /// asked noted as `serve-dns` notes it ([`super::noted`]) and said on
    /// the channel returned.
    fn served_noting(zone: Zone) -> (u16, std::sync::mpsc::Receiver<String>) {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("a port");
        let port = socket.local_addr().expect("its address").port();
        let (said, noted) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut query = [0u8; 4096];
            while let Ok((length, from)) = socket.recv_from(&mut query) {
                if let Some(line) = super::noted(&query[..length], &zone, ("udp", from.port())) {
                    let _ = said.send(line);
                }
                if let Some(reply) = answer(&query[..length], &zone, Carried::Datagram) {
                    let _ = socket.send_to(&reply, from);
                }
            }
        });
        (port, noted)
    }

    /// `dig` asking the resolver on `port` for each of `names`' addresses,
    /// one after the other, as the prober's `unpredictable` asks them.
    fn dug_each(port: u16, names: &[String]) {
        let asked: Vec<String> = names.iter().map(|name| format!("{name} A")).collect();
        let out = atomos_testkit::run::command("unshare")
            .args(["--user", "--map-root-user", "--mount", "sh", "-c"])
            .arg(format!(
                "{}; exec dig @127.0.0.1 -p {port} +tries=1 +time={} {}",
                atomos_testkit::oracle::laid_over(),
                Timeout::Start.duration().as_secs(),
                asked.join(" ")
            ))
            .output()
            .expect("dig runs");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Verifies: M3.384, REQ-NET-867. Technique: scenario. Oracle: observation.
    #[test]
    #[ignore = "an oracle: needs the pinned unbound and dig, and unshare, and the mechanism stage runs it"]
    fn unbound_asks_the_world_unpredictably_and_passes_on_what_it_validated() {
        // The validator every machine runs, on the module's configuration:
        // asked for 200 names never asked before beneath the world's zone
        // that is delegated and not signed, it asks the world for each --
        // no signed denial it holds covers them, the NSEC at the cut being
        // the parent's -- from source ports and with IDs a forger cannot
        // guess (RFC 5452), as `atomos_dns::forgery::judged` judges them
        // against the ports the module lets it use. Told its breaker -- one
        // source port alone -- it falls short. And the signed names a
        // client is given, an address and DANE's TLSA, it passes on with
        // their signatures and marked authenticated, which without its
        // validator (the claim's breaker) it does not.
        use atomos_config::expectations::world;
        use atomos_dns::forgery::{self, Seen};
        let signed =
            atomos_engine::world::signed(std::time::SystemTime::now(), &[]).expect("signed");
        let zone = Zone::read(&signed.zone).expect("read");
        let temporary = tempfile::Builder::new()
            .prefix("atomos-testd-questions-")
            .tempdir()
            .expect("a directory of the test's own");
        let ports = atomos_config::schema::dns::QUESTION_PORTS;
        let sampled = |told: &str, label: &str| -> Vec<Seen> {
            let (upstream, noted) = served_noting(zone.clone());
            let (mut unbound, port) = started(temporary.path(), upstream, told);
            let names: Vec<String> = (0..200)
                .map(|at| format!("q{at}.{label}.{}", world::UNSIGNED.0))
                .collect();
            for burst in names.chunks(50) {
                dug_each(port, burst);
            }
            let _ = unbound.kill();
            let _ = unbound.wait();
            let beneath = format!(".{label}.");
            noted
                .try_iter()
                .filter_map(
                    |line| match line.trim_end().split('\t').collect::<Vec<_>>()[..] {
                        ["udp", port, id, name] if name.to_ascii_lowercase().contains(&beneath) => {
                            Some(Seen {
                                port: port.parse().ok()?,
                                id: id.parse().ok()?,
                            })
                        }
                        _ => None,
                    },
                )
                .collect()
        };
        let drawn = sampled(&signed.anchor, "drawn");
        assert!(
            drawn.len() >= 200,
            "each name asked of the world: {}",
            drawn.len()
        );
        let shortfalls = forgery::judged(&drawn, 200, &ports);
        assert!(shortfalls.is_empty(), "{shortfalls:?}: {drawn:?}");
        let pinned = sampled(
            &format!(
                "{}{}\n",
                signed.anchor,
                atomos_config::schema::dns::one_question_port().join("\n")
            ),
            "pinned",
        );
        assert!(
            pinned.len() >= 200 && pinned.iter().all(|seen| seen.port == *ports.start()),
            "{pinned:?}"
        );
        assert_ne!(
            forgery::judged(&pinned, 200, &ports),
            Vec::<forgery::Shortfall>::new()
        );
        // The signed names, as `dns:authenticated` reads them -- and
        // without the validator, as its breaker leaves the resolver.
        let upstream = served(zone.clone());
        for (told, holds) in [
            (signed.anchor.clone(), true),
            (
                format!(
                    "{}server:\n    module-config: \"respip iterator\"\n",
                    signed.anchor
                ),
                false,
            ),
        ] {
            let (mut unbound, port) = started(temporary.path(), upstream, &told);
            let answers = [(world::DANE.0, "A"), (world::CERTIFIED, "TLSA")]
                .map(|(name, kind)| (kind, dig(port, &format!("{name} {kind}"))));
            // A name beneath the cut: the delegation proven insecure, its
            // answer passed on and not authenticated -- never bogus, which
            // would leave every name asked there a SERVFAIL.
            let beneath = dig(port, &format!("proof.{}", world::UNSIGNED.0));
            let _ = unbound.kill();
            let _ = unbound.wait();
            let insecure = crate::probe::lookup::dug(&beneath).expect("an answer");
            assert_eq!(
                (
                    insecure.status.as_str(),
                    insecure.addresses.as_slice(),
                    insecure.authenticated
                ),
                (
                    "NOERROR",
                    &[std::net::Ipv4Addr::from(world::UNSIGNED.1)][..],
                    false
                ),
                "{beneath}"
            );
            for (kind, said) in answers {
                let answer = crate::probe::lookup::authenticated_answer(&said, kind, kind);
                assert_eq!(!answer.fails(), holds, "{kind}: {answer:?}\n{said}");
            }
        }
    }
}
