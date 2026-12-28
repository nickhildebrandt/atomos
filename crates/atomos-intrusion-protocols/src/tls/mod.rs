// SPDX-License-Identifier: Apache-2.0

//! TLS as an observer reads it: the records of each direction joined
//! however the stream splits them (RFC 8446 section 5.1), the handshake
//! messages joined across records, the two hellos read ([`hello`]), and
//! TLS 1.2's certificates read by OpenSSL's X.509 reader through
//! `atomos-cryptography`, their bytes bounded before the call.
//!
//! What the observer cannot read it says and stops reading: a direction
//! is read until its handshake is encrypted -- after its
//! `ChangeCipherSpec`, after a server's hello that chose TLS 1.3, and
//! for a client of TLS 1.3 after its hello -- and application data is
//! counted, never read. A record of a type TLS does not have, one longer
//! than TLS allows, and a handshake message longer than the flow's bound
//! end the direction's reading with an [`Event`]; so does an exhausted
//! budget. An SSL 2.0 hello is said, not read.

pub mod hello;

use atomos_budget::Budget;
use atomos_cryptography::certificate::Certificate;

use crate::event::Event;
use crate::{Direction, Holding, append, grown};
use hello::{ClientHello, ServerHello};

/// A record's content type: `change_cipher_spec`.
const CHANGE_CIPHER_SPEC: u8 = 20;
/// A record's content type: `alert`.
const ALERT: u8 = 21;
/// A record's content type: `handshake`.
const HANDSHAKE: u8 = 22;
/// A record's content type: `application_data`.
const APPLICATION_DATA: u8 = 23;
/// A record's content type: `heartbeat` (RFC 6520).
const HEARTBEAT: u8 = 24;

/// A handshake message's type: `client_hello`.
const CLIENT_HELLO: u8 = 1;
/// A handshake message's type: `server_hello`.
const SERVER_HELLO: u8 = 2;
/// A handshake message's type: `certificate`.
const CERTIFICATE: u8 = 11;

/// How long a record's header is: type, version, length.
pub const RECORD_HEADER: usize = 5;
/// The longest record TLS allows: 2^14 bytes of plaintext and 2,048 of
/// expansion (RFC 5246 section 6.2.3; TLS 1.3's 256 is within it).
pub const LONGEST_RECORD: usize = (1 << 14) + 2048;

/// What a TLS observer of one flow may hold and read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// The longest handshake message it joins; a longer one ends the
    /// direction's reading. A server's chain of certificates is the
    /// longest message of a handshake in the clear.
    pub message: usize,
    /// The most certificates of a chain it hands OpenSSL.
    pub certificates: usize,
}

impl Bounds {
    /// A message of 64 KiB and ten certificates: more than the chains of
    /// the web's servers, whose certificates are a few kilobytes each.
    pub const STANDARD: Self = Self {
        message: 64 << 10,
        certificates: 10,
    };
}

/// One certificate of a chain, as the rules inspect it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// Its DER bytes (`tls.certs`).
    pub der: Vec<u8>,
    /// Its subject, as `tls.cert_subject` reads it: each attribute's short
    /// name and value, in the certificate's order, apart by `", "`.
    pub subject: String,
    /// Its issuer, written as its subject is (`tls.cert_issuer`).
    pub issuer: String,
    /// Its serial number's content octets as two upper-case hexadecimal
    /// digits each, apart by colons (`tls.cert_serial`).
    pub serial: String,
}

/// What one direction of a TLS flow has said so far.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Said {
    /// The client's hello.
    pub client_hello: Option<ClientHello>,
    /// The server's hello.
    pub server_hello: Option<ServerHello>,
    /// The server's certificates, its own first, each that OpenSSL read.
    pub certificates: Vec<Seen>,
    /// How many bytes of application data passed.
    pub application_data: u64,
}

/// Where a direction's reading stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Reading {
    /// Records are read.
    Clear,
    /// The handshake is encrypted: records are counted, no more read.
    Encrypted,
    /// Reading ended: what came is not TLS, or a bound was met.
    Ended,
}

/// One direction of a TLS flow.
#[derive(Debug)]
struct Side {
    /// Bytes of a record not yet whole, its header first.
    record: Vec<u8>,
    /// Bytes of handshake messages not yet whole.
    messages: Vec<u8>,
    /// The memory `record` and `messages` hold, reserved of the budget.
    held: Holding,
    reading: Reading,
    /// The bytes of an encrypted record's body still to pass over: passed
    /// over, never held nor read.
    skip: usize,
    /// Whether the record passed over is application data.
    skipping_data: bool,
}

impl Side {
    fn new(budget: &Budget) -> Self {
        Self {
            record: Vec::new(),
            messages: Vec::new(),
            held: Holding::new(budget),
            reading: Reading::Clear,
            skip: 0,
            skipping_data: false,
        }
    }
}

/// A TLS flow, as an observer of both its directions reads it.
#[derive(Debug)]
pub struct Observer {
    budget: Budget,
    bounds: Bounds,
    client: Side,
    server: Side,
    said: Said,
    /// The memory what was said holds, reserved of the budget as it is
    /// kept: the hellos and the certificates.
    keeping: Holding,
    /// The bytes `keeping` holds.
    kept: usize,
    /// Whether the server's certificates came: a second message of them is
    /// not read.
    certified: bool,
    /// The version the server chose, once its hello came.
    chosen: Option<u16>,
}

impl Observer {
    /// An observer of one flow whose memory and work `budget` bounds.
    #[must_use]
    pub fn new(budget: Budget, bounds: Bounds) -> Self {
        Self {
            client: Side::new(&budget),
            server: Side::new(&budget),
            keeping: Holding::new(&budget),
            budget,
            bounds,
            said: Said::default(),
            kept: 0,
            certified: false,
            chosen: None,
        }
    }

    /// What the flow said so far.
    #[must_use]
    pub fn said(&self) -> &Said {
        &self.said
    }

    fn side(&mut self, direction: Direction) -> &mut Side {
        match direction {
            Direction::ToServer => &mut self.client,
            Direction::ToClient => &mut self.server,
        }
    }

    /// The next bytes of `direction`, in order; what they made it see said
    /// into `events`.
    pub fn read(&mut self, direction: Direction, mut bytes: &[u8], events: &mut Vec<Event>) {
        while !bytes.is_empty() {
            let side = self.side(direction);
            if side.reading == Reading::Ended {
                return;
            }
            if side.skip > 0 {
                let skipped = side.skip.min(bytes.len());
                side.skip -= skipped;
                bytes = &bytes[skipped..];
                if side.skipping_data {
                    self.said.application_data += skipped as u64;
                }
                continue;
            }
            // A record's header first, then its body.
            let wanted = if side.record.len() < RECORD_HEADER {
                RECORD_HEADER - side.record.len()
            } else {
                RECORD_HEADER + usize::from(u16::from_be_bytes([side.record[3], side.record[4]]))
                    - side.record.len()
            };
            let taken = wanted.min(bytes.len());
            if self.budget.spend(taken as u64).is_err() {
                events.push(Event::Exhausted);
                self.end(direction);
                return;
            }
            let side = self.side(direction);
            // What the record and the messages may come to, reserved before
            // they are held: a record's body joins the messages whole.
            let ahead = side.record.len() + taken;
            let reserved = grown(side.record.capacity(), ahead)
                + grown(side.messages.capacity(), side.messages.len() + ahead);
            if !side.held.to(reserved) {
                events.push(Event::Exhausted);
                self.end(direction);
                return;
            }
            let side = self.side(direction);
            append(&mut side.record, &bytes[..taken]);
            bytes = &bytes[taken..];
            if side.record.len() == RECORD_HEADER {
                if !self.header(direction, events) {
                    return;
                }
                // An encrypted record's body is passed over: its length
                // counted, none of it read.
                let side = self.side(direction);
                if side.reading == Reading::Encrypted {
                    side.skip = usize::from(u16::from_be_bytes([side.record[3], side.record[4]]));
                    side.skipping_data = side.record[0] == APPLICATION_DATA;
                    side.record.clear();
                    continue;
                }
            }
            let side = self.side(direction);
            if side.record.len() >= RECORD_HEADER
                && side.record.len()
                    == RECORD_HEADER
                        + usize::from(u16::from_be_bytes([side.record[3], side.record[4]]))
            {
                let record = std::mem::take(&mut side.record);
                self.record(direction, record[0], &record[RECORD_HEADER..], events);
            }
            self.hold(direction);
        }
    }

    /// The reservation of `direction` made what it holds now, never more
    /// than was reserved before it was taken.
    fn hold(&mut self, direction: Direction) {
        let side = self.side(direction);
        let held = side.record.capacity() + side.messages.capacity();
        side.held.settle(held);
    }

    /// Whether the record header just whole may begin a record TLS has.
    fn header(&mut self, direction: Direction, events: &mut Vec<Event>) -> bool {
        let side = self.side(direction);
        let header = &side.record;
        if header[0] & 0x80 != 0 && header[2] == CLIENT_HELLO {
            events.push(Event::TlsVersion2Hello);
            self.end(direction);
            return false;
        }
        if !matches!(
            header[0],
            CHANGE_CIPHER_SPEC | ALERT | HANDSHAKE | APPLICATION_DATA | HEARTBEAT
        ) {
            events.push(Event::TlsRecordType);
            self.end(direction);
            return false;
        }
        if header[1] != 3 {
            events.push(Event::TlsRecordVersion);
        }
        if usize::from(u16::from_be_bytes([header[3], header[4]])) > LONGEST_RECORD {
            events.push(Event::TlsRecordLength);
            self.end(direction);
            return false;
        }
        true
    }

    /// A whole record of `kind` with `body`, read: a record in the clear,
    /// for an encrypted one's body is passed over unread.
    fn record(&mut self, direction: Direction, kind: u8, body: &[u8], events: &mut Vec<Event>) {
        match kind {
            APPLICATION_DATA => {
                // Application data before the handshake ended: a client of
                // TLS 1.3 sends its next flight so, and its early data if
                // its hello said it would; so does a peer that hides
                // another protocol.
                let early = self
                    .said
                    .client_hello
                    .as_ref()
                    .is_some_and(|hello| hello.extension(hello::EARLY_DATA).is_some());
                if !(direction == Direction::ToServer
                    && (self.chosen == Some(hello::TLS_1_3) || early))
                {
                    events.push(Event::TlsDataBeforeHandshake);
                }
                self.side(direction).reading = Reading::Encrypted;
                self.said.application_data += body.len() as u64;
            }
            CHANGE_CIPHER_SPEC => {
                // TLS 1.3's compatibility mode sends one too (RFC 8446
                // appendix D.4); either way what follows is encrypted --
                // but for a server's after its `HelloRetryRequest`, before
                // the hello that chooses (section 4.1.4).
                if direction == Direction::ToServer || self.said.server_hello.is_some() {
                    self.side(direction).reading = Reading::Encrypted;
                }
            }
            HANDSHAKE => {
                let side = self.side(direction);
                append(&mut side.messages, body);
                self.messages(direction, events);
            }
            HEARTBEAT => events.push(Event::TlsHeartbeatInClear),
            // An alert in the clear: nothing a rule of the carried set reads.
            _ => {}
        }
    }

    /// The handshake messages `direction` holds whole, read where they lie,
    /// and taken off what it holds.
    fn messages(&mut self, direction: Direction, events: &mut Vec<Event>) {
        let held = std::mem::take(&mut self.side(direction).messages);
        let mut at = 0;
        while let [kind, high, middle, low, ..] = held[at..] {
            let length = usize::from(high) << 16 | usize::from(middle) << 8 | usize::from(low);
            if length > self.bounds.message {
                events.push(Event::TlsMessageLength);
                self.end(direction);
                return;
            }
            let Some(body) = held.get(at + 4..at + 4 + length) else {
                break;
            };
            self.message(direction, kind, body, events);
            at += 4 + length;
            if self.side(direction).reading != Reading::Clear {
                break;
            }
        }
        let side = self.side(direction);
        if side.reading != Reading::Ended && at < held.len() {
            side.messages = held;
            side.messages.drain(..at);
        }
    }

    /// The whole handshake message of `kind` with `body`, read.
    fn message(&mut self, direction: Direction, kind: u8, body: &[u8], events: &mut Vec<Event>) {
        match (direction, kind) {
            (Direction::ToServer, CLIENT_HELLO) => {
                if self.said.client_hello.is_some() {
                    // A second hello in the clear answers a server's
                    // HelloRetryRequest; the first is the one fingerprinted.
                    return;
                }
                let most = hello::most_held(body.len());
                if !self.keep(direction, most, events) {
                    return;
                }
                let read = hello::read_client_hello(body);
                let Ok(hello) = read else {
                    self.release(most);
                    events.push(Event::TlsHelloMalformed);
                    self.end(direction);
                    return;
                };
                if hello.repeats_an_extension() {
                    events.push(Event::TlsExtensionRepeated);
                }
                if hello.extension(hello::SERVER_NAME).is_some() && hello.server_name().is_none() {
                    events.push(Event::TlsServerNameMalformed);
                }
                self.rekeep(most, hello.held());
                self.said.client_hello = Some(hello);
            }
            // The hello that chooses, once: a `HelloRetryRequest` before it
            // chooses nothing, and a hello after it is none a server sends.
            (Direction::ToClient, SERVER_HELLO) if self.said.server_hello.is_none() => {
                let most = hello::most_held(body.len());
                if !self.keep(direction, most, events) {
                    return;
                }
                match hello::read_server_hello(body) {
                    Ok(hello) if hello.retries() => self.release(most),
                    Ok(hello) => {
                        if hello.repeats_an_extension() {
                            events.push(Event::TlsExtensionRepeated);
                        }
                        let chosen = hello.chosen_version();
                        self.rekeep(most, hello.held());
                        self.chosen = Some(chosen);
                        self.said.server_hello = Some(hello);
                        if chosen == hello::TLS_1_3 {
                            self.side(direction).reading = Reading::Encrypted;
                        }
                    }
                    Err(_) => {
                        self.release(most);
                        events.push(Event::TlsHelloMalformed);
                        self.end(direction);
                    }
                }
            }
            (Direction::ToClient, CERTIFICATE) if !self.certified => {
                self.certified = true;
                self.certificates(body, events);
            }
            _ => {}
        }
    }

    /// `bytes` more of what was said kept, reserved of the budget first:
    /// false where it has no more, the direction read no further.
    fn keep(&mut self, direction: Direction, bytes: usize, events: &mut Vec<Event>) -> bool {
        if self.keeping.to(self.kept + bytes) {
            self.kept += bytes;
            return true;
        }
        self.keeping.settle(self.kept);
        events.push(Event::Exhausted);
        self.end(direction);
        false
    }

    /// `reserved` bytes kept for a reading given back.
    fn release(&mut self, reserved: usize) {
        self.kept -= reserved;
        self.keeping.settle(self.kept);
    }

    /// Of `reserved` bytes kept for a reading, the `held` it made kept
    /// instead, which is never more: [`hello::most_held`] bounds what a
    /// hello holds, so that what was reserved before it was read is only
    /// ever given back.
    fn rekeep(&mut self, reserved: usize, held: usize) {
        self.kept = self.kept + held - reserved;
        self.keeping.settle(self.kept);
    }

    /// TLS 1.2's certificates, each read by OpenSSL within the bounds, the
    /// chain's bytes bounded by a message's before OpenSSL is asked.
    fn certificates(&mut self, body: &[u8], events: &mut Vec<Event>) {
        // The list's copies of the certificates reserved before they are
        // made, and given back once each is read; OpenSSL's own memory
        // while it reads one is bounded by the message's bound alone.
        let most = hello::most_listed(body.len());
        if !self.keep(Direction::ToClient, most, events) {
            return;
        }
        self.listed(body, events);
        self.release(most);
    }

    /// The certificates of `body`, read and kept within the budget.
    fn listed(&mut self, body: &[u8], events: &mut Vec<Event>) {
        let Ok(list) = hello::read_certificates(body) else {
            events.push(Event::TlsCertificateMalformed);
            return;
        };
        if list.len() > self.bounds.certificates {
            events.push(Event::TlsCertificatesMany);
        }
        for der in list.into_iter().take(self.bounds.certificates) {
            match seen(der) {
                Some(seen) => {
                    let held = std::mem::size_of::<Seen>()
                        + seen.der.capacity()
                        + seen.subject.capacity()
                        + seen.issuer.capacity()
                        + seen.serial.capacity();
                    if !self.keep(Direction::ToClient, held, events) {
                        return;
                    }
                    // Grown by the one kept, as it was counted.
                    self.said.certificates.reserve_exact(1);
                    self.said.certificates.push(seen);
                }
                None => events.push(Event::TlsCertificateMalformed),
            }
        }
    }

    /// Reading of `direction` ended, its memory given back.
    fn end(&mut self, direction: Direction) {
        let side = self.side(direction);
        side.reading = Reading::Ended;
        side.record = Vec::new();
        side.messages = Vec::new();
        side.held.release();
    }
}

/// The certificate `der` is, as the rules inspect it; none where OpenSSL
/// reads no certificate from it.
fn seen(der: Vec<u8>) -> Option<Seen> {
    let certificate = Certificate::read_der(&der).ok()?;
    Some(Seen {
        subject: certificate.subject_text(),
        issuer: certificate.issuer_text(),
        serial: certificate
            .serial()
            .ok()?
            .iter()
            .map(|byte| hex::encode_upper([*byte]))
            .collect::<Vec<_>>()
            .join(":"),
        der,
    })
}

#[cfg(test)]
pub(crate) mod tests;
