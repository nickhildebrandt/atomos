// SPDX-License-Identifier: Apache-2.0

//! The provider's side of its sessions, frame by frame: discovery, LCP, PAP
//! or CHAP, and IPCP until a session is up, and then the IP it carries -- and
//! the ugly cases a real one has (Q-157): it hangs up, and every session after
//! one that came up is a new one, with a new address. It reads and writes
//! what it exchanges with the crate's one codec, as the client does.

use std::net::Ipv4Addr;
use std::sync::PoisonError;

use atomos_cryptography::chap as md5;
use atomos_pppoe::discovery::{self, Code, Tag, tag};
use atomos_pppoe::ppp::control::{self, code};
use atomos_pppoe::ppp::{self, Method, chap, options, pap, protocol};
use atomos_pppoe::{ethernet, session};
use atomos_secret::SecretBox;

use crate::{BEYOND, MACHINE, PROVIDER, Proof, Seen};

/// The concentrator's own hardware address on the machine's wire: locally
/// administered.
pub(crate) const OURS: [u8; 6] = [0x52, 0x54, 0x00, 0x00, 0x0f, 0x01];

/// The first session's id; each after it is the next.
pub(crate) const SESSION: u16 = 0x0001;

/// The magic number its LCP says it has.
const MAGIC: [u8; 4] = *b"ATOM";

/// The name it gives itself in a CHAP challenge.
const NAME: &[u8] = b"atomos-test";

/// LCP's Authentication-Protocol and Magic-Number options' types.
const AUTHENTICATION: u8 = 3;
const MAGIC_NUMBER: u8 = 5;

/// IPCP's IP-Address option's type, and the name servers' (RFC 1877).
const ADDRESS: u8 = 3;
const PRIMARY_DNS: u8 = 129;
const SECONDARY_DNS: u8 = 131;

/// What the provider sends where: a frame to the machine, or an IP packet the
/// session carried, for the world beyond.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Out {
    Machine(Vec<u8>),
    Beyond(Vec<u8>),
}

/// The provider's side of the machine's sessions.
pub(crate) struct Provider {
    account: Vec<u8>,
    password: SecretBox<[u8]>,
    proof: Proof,
    seen: Seen,
    /// The machine's card, once it asked for a session.
    machine: Option<[u8; 6]>,
    /// The session it runs, once one was asked for: none before the first.
    session: Option<u16>,
    /// Whether the machine took our LCP request: how it is to prove who it
    /// is, and our magic.
    taken: bool,
    /// Whether we took the machine's.
    theirs: bool,
    /// The challenge of ours a CHAP response answers, once it was sent.
    challenge: Option<(u8, [u8; 16])>,
    /// Whether IPCP is up: the session carries IP.
    up: bool,
    /// The address this session hands the machine: [`MACHINE`] until a
    /// session was handed one, and after each that was the next.
    address: Ipv4Addr,
    /// The address the last session that came up was handed, once one did.
    handed: Option<Ipv4Addr>,
    /// The identifier of the next request of ours.
    next: u8,
}

/// The method a provider asking for `proof` names in LCP.
fn method(proof: Proof) -> Method {
    match proof {
        Proof::Pap | Proof::PapAlone => Method::Pap,
        Proof::Chap => Method::ChapMd5,
        Proof::MsChapV1 => Method::MsChapV1,
        Proof::EapMd5 => Method::Eap,
    }
}

impl Provider {
    /// A provider that knows the machine by `account` and `password` and asks it
    /// to prove itself by `proof`, before any machine asked for a session.
    pub(crate) fn new(account: &str, password: SecretBox<[u8]>, proof: Proof, seen: Seen) -> Self {
        Self {
            account: account.as_bytes().to_vec(),
            password,
            proof,
            seen,
            machine: None,
            session: None,
            taken: false,
            theirs: false,
            challenge: None,
            up: false,
            address: MACHINE,
            handed: None,
            next: 1,
        }
    }

    fn saw(&self, what: String) {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .say(what);
    }

    /// The address the session hands the machine: the first session's that
    /// comes up is [`MACHINE`], and each after it the next, as a provider
    /// hands a new one when a line is dialled again. A session refused before
    /// IPCP was handed none, as a provider's pool hands an address to a line
    /// that proved who it is alone: the session after it hands the same.
    pub(crate) fn address(&self) -> Ipv4Addr {
        self.address
    }

    /// The machine's address while a session carries IP.
    pub(crate) fn carrying(&self) -> Option<Ipv4Addr> {
        self.up.then(|| self.address())
    }

    /// What answers `frame`: nothing, where it is not one of ours.
    pub(crate) fn answer(&mut self, frame: &[u8]) -> Vec<Out> {
        let Ok(read) = ethernet::read(frame) else {
            return Vec::new();
        };
        match read.ethertype {
            ethernet::DISCOVERY => self
                .discovery(read.source, read.payload)
                .into_iter()
                .map(Out::Machine)
                .collect(),
            ethernet::SESSION => self.session(read.source, read.payload),
            _ => Vec::new(),
        }
    }

    /// What a provider whose line is dead hears of `frame`: nothing it
    /// answers, but what it was is seen -- the machine looking for it again,
    /// or asking whether it is still there.
    pub(crate) fn unheard(&self, frame: &[u8]) {
        let Ok(read) = ethernet::read(frame) else {
            return;
        };
        let what = match read.ethertype {
            ethernet::DISCOVERY => match discovery::read(read.payload).map(|packet| packet.code) {
                Ok(code @ (Code::Initiation | Code::Request | Code::Termination)) => code.word(),
                _ => return,
            },
            ethernet::SESSION => match lcp_code(read.payload) {
                Some(code::ECHO_REQUEST) => "LCP echo",
                Some(code::TERMINATE_REQUEST) => "LCP terminate",
                _ => return,
            },
            _ => return,
        };
        let line = format!("unanswered: {what}");
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        if seen.lines().last() != Some(&line) {
            seen.say(line);
        }
    }

    /// The provider ends the session, as one does at night or when its line
    /// is cut: LCP told, then the session ended. Nothing where none is up.
    /// The session dialled next is asked to prove itself by `asking` first,
    /// where it is given -- as a provider whose methods changed does -- and
    /// by what this one settled on otherwise.
    pub(crate) fn hang_up(&mut self, asking: Option<Proof>) -> Vec<Vec<u8>> {
        if let Some(asking) = asking {
            self.proof = asking;
        }
        let (Some(machine), Some(session)) = (self.machine, self.session) else {
            return Vec::new();
        };
        self.saw(format!("hung up session {session}"));
        let terminate = self.ours(machine, protocol::LCP, code::TERMINATE_REQUEST, b"");
        self.up = false;
        self.taken = false;
        self.theirs = false;
        self.challenge = None;
        vec![
            terminate,
            discovery_frame(machine, Code::Termination, session, &[]),
        ]
    }

    /// An IP packet from the world beyond, as the session carries it to the
    /// machine: none while the session is not up.
    pub(crate) fn carried(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let machine = self.machine.filter(|_| self.up)?;
        Some(session_frame(
            machine,
            self.session?,
            &ppp::write(protocol::IPV4, packet),
        ))
    }

    fn discovery(&mut self, source: [u8; 6], payload: &[u8]) -> Vec<Vec<u8>> {
        let Ok(asked) = discovery::read(payload) else {
            return Vec::new();
        };
        // The service asked for and the client's own tag, echoed as asked.
        let echoed: Vec<Tag<'_>> = asked
            .tags
            .iter()
            .filter(|tag| matches!(tag.kind, tag::SERVICE_NAME | tag::HOST_UNIQ))
            .copied()
            .collect();
        match asked.code {
            Code::Initiation => {
                self.saw("PADI".to_owned());
                let mut answer = vec![Tag {
                    kind: tag::AC_NAME,
                    value: b"atomos-test",
                }];
                answer.extend(echoed);
                vec![discovery_frame(source, Code::Offer, 0, &answer)]
            }
            Code::Request => {
                // A new session each time, as a provider's sessions are.
                let session = self
                    .session
                    .map_or(SESSION, |last| last.wrapping_add(1).max(SESSION));
                self.saw(format!("PADR: session {session}"));
                self.address = self.handed.map_or(MACHINE, |last| {
                    Ipv4Addr::from(u32::from(last).saturating_add(1))
                });
                self.machine = Some(source);
                self.session = Some(session);
                self.taken = false;
                self.theirs = false;
                self.challenge = None;
                self.up = false;
                vec![discovery_frame(
                    source,
                    Code::Confirmation,
                    session,
                    &echoed,
                )]
            }
            Code::Termination if Some(asked.session) == self.session => {
                self.saw("PADT".to_owned());
                self.up = false;
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn session(&mut self, source: [u8; 6], payload: &[u8]) -> Vec<Out> {
        let Ok(packet) = session::read(payload) else {
            return Vec::new();
        };
        if Some(packet.session) != self.session {
            return Vec::new();
        }
        let Ok(ppp::Packet {
            protocol,
            information,
        }) = ppp::read(packet.ppp)
        else {
            return Vec::new();
        };
        if protocol == protocol::IPV4 {
            return if self.up && self.machine == Some(source) {
                vec![Out::Beyond(information.to_vec())]
            } else {
                Vec::new()
            };
        }
        let Ok(control::Packet {
            code,
            identifier,
            data,
        }) = control::read(information)
        else {
            return Vec::new();
        };
        let to = |frame: Vec<u8>| Out::Machine(frame);
        match (protocol, code) {
            (protocol::LCP, _) => self.lcp(source, code, identifier, data),
            (protocol::PAP, pap::code::REQUEST) => self.pap(source, identifier, data),
            (protocol::CHAP, chap::code::RESPONSE) => self.chap(source, identifier, data),
            (protocol::IPCP, code::CONFIGURE_REQUEST) => {
                vec![to(self.ipcp(source, identifier, data))]
            }
            (protocol::IPCP, code::CONFIGURE_ACK) => {
                self.saw("IPCP acknowledged".to_owned());
                Vec::new()
            }
            (protocol::PAP | protocol::CHAP | protocol::IPCP, _) => Vec::new(),
            // IPv6, compression, anything else: not here.
            (other, _) => {
                let mut rejected = other.to_be_bytes().to_vec();
                rejected.extend(information);
                vec![to(self.ours(
                    source,
                    protocol::LCP,
                    code::PROTOCOL_REJECT,
                    &rejected,
                ))]
            }
        }
    }

    /// The answer to the machine's Configure-Nak of our LCP request, its
    /// options `data`.
    fn naked(&mut self, source: [u8; 6], data: &[u8]) -> Vec<Out> {
        let to = |frame: Vec<u8>| Out::Machine(frame);
        // The one thing of ours the machine can want otherwise is how
        // to prove who it is, option 3: the other way, where it asks
        // for that one, as a provider's concentrator takes either --
        // and CHAP, the provider's own next, where it declines one it
        // must and asks for one this does not speak, MS-CHAPv2. A Nak
        // without option 3 declines no method, and is said as what
        // it is: nothing follows it here.
        let Some(method) = options::read(data).ok().and_then(|naked| {
            naked
                .into_iter()
                .find(|option| option.kind == AUTHENTICATION)
                .map(|option| Method::of(option.value))
        }) else {
            self.saw("LCP Configure-Nak without the method".to_owned());
            return Vec::new();
        };
        let asked = match method {
            Some(Method::Pap) => Some(Proof::Pap),
            Some(Method::ChapMd5) => Some(Proof::Chap),
            _ => None,
        };
        let declined = self.proof.declined();
        if declined {
            self.saw(format!("LCP declined {}", self.proof));
        }
        // A concentrator that insists on PAP asks for it again,
        // whatever was suggested, until the machine agrees or rejects
        // it (RFC 1661 section 5.3 leaves that to the sender).
        if self.proof == Proof::PapAlone {
            self.saw("LCP asked for PAP again".to_owned());
            return vec![to(self.ours(
                source,
                protocol::LCP,
                code::CONFIGURE_REQUEST,
                &lcp_request(Proof::PapAlone),
            ))];
        }
        let other = match asked.filter(|other| *other != self.proof) {
            Some(other) => {
                self.saw(format!("LCP asked for {other} instead"));
                Some(other)
            }
            None if declined => Some(Proof::Chap),
            None => None,
        };
        if let Some(other) = other {
            self.proof = other;
            vec![to(self.ours(
                source,
                protocol::LCP,
                code::CONFIGURE_REQUEST,
                &lcp_request(other),
            ))]
        } else {
            self.saw(format!("LCP refused {}", self.proof));
            Vec::new()
        }
    }

    /// The answer to one of the machine's LCP packets, `code` and `id` and
    /// `data` after them.
    fn lcp(&mut self, source: [u8; 6], code: u8, id: u8, data: &[u8]) -> Vec<Out> {
        let to = |frame: Vec<u8>| Out::Machine(frame);
        match code {
            code::CONFIGURE_REQUEST => {
                self.saw("LCP request".to_owned());
                let mut answer = vec![to(self.control(
                    source,
                    protocol::LCP,
                    code::CONFIGURE_ACK,
                    id,
                    data,
                ))];
                self.theirs = true;
                // Ours with it, and again while the machine has not taken
                // it: how it is to prove who it is.
                if !self.taken {
                    let ours = lcp_request(self.proof);
                    answer.push(to(self.ours(
                        source,
                        protocol::LCP,
                        code::CONFIGURE_REQUEST,
                        &ours,
                    )));
                }
                answer.extend(self.challenged(source).map(to));
                answer
            }
            code::CONFIGURE_ACK => {
                self.saw("LCP acknowledged".to_owned());
                if self.proof.declined() {
                    // What the machine must never do: nothing follows, and
                    // the session never comes up.
                    self.saw(format!("LCP: the machine agreed to {}", self.proof));
                }
                self.taken = true;
                self.challenged(source).map(to).into_iter().collect()
            }
            code::CONFIGURE_NAK => self.naked(source, data),
            code::CONFIGURE_REJECT => {
                // Not to prove who it is at all: nothing else would do.
                self.saw(format!("LCP refused {}", self.proof));
                Vec::new()
            }
            code::ECHO_REQUEST => {
                let mut reply = MAGIC.to_vec();
                reply.extend(data.get(4..).unwrap_or_default());
                vec![to(self.control(
                    source,
                    protocol::LCP,
                    code::ECHO_REPLY,
                    id,
                    &reply,
                ))]
            }
            code::TERMINATE_REQUEST => {
                self.saw("LCP terminated".to_owned());
                self.up = false;
                vec![to(self.control(
                    source,
                    protocol::LCP,
                    code::TERMINATE_ACK,
                    id,
                    &[],
                ))]
            }
            _ => Vec::new(),
        }
    }

    /// The challenge, once LCP is open both ways, where the machine proves
    /// who it is by CHAP: once a session.
    fn challenged(&mut self, source: [u8; 6]) -> Option<Vec<u8>> {
        if self.proof != Proof::Chap || !self.taken || !self.theirs || self.challenge.is_some() {
            return None;
        }
        let mut value = [0_u8; 16];
        // A challenge nobody could have known: a provider's are random.
        atomos_cryptography::random::public(&mut value).ok()?;
        let data = chap::write(chap::Exchange {
            value: &value,
            name: NAME,
        });
        let id = self.take();
        let frame = self.control(source, protocol::CHAP, chap::code::CHALLENGE, id, &data);
        self.challenge = Some((id, value));
        self.saw("CHAP challenged".to_owned());
        Some(frame)
    }

    /// The answer to the machine's PAP request: in, with the account and the
    /// password it was told, and out with anything else -- or with PAP at all
    /// where CHAP was asked for.
    fn pap(&mut self, source: [u8; 6], id: u8, data: &[u8]) -> Vec<Out> {
        let pap::Request { account, password } = pap::read(data).unwrap_or(pap::Request {
            account: b"",
            password: b"",
        });
        if matches!(self.proof, Proof::Pap | Proof::PapAlone)
            && account == self.account.as_slice()
            && atomos_cryptography::secret::equal(password, self.password.expose_secret())
        {
            self.saw("PAP accepted".to_owned());
            return self.accepted(source, protocol::PAP, id);
        }
        self.saw(format!(
            "PAP refused: account {:?}, a password of {} bytes",
            String::from_utf8_lossy(account),
            password.len()
        ));
        vec![Out::Machine(self.control(
            source,
            protocol::PAP,
            pap::code::NAK,
            id,
            &pap::write_message(b"wrong"),
        ))]
    }

    /// The answer to the machine's CHAP response: in, where it is the
    /// account's and the MD5 of the identifier, the password and the
    /// challenge -- as RFC 1994 hashes them -- and out with anything else.
    fn chap(&mut self, source: [u8; 6], id: u8, data: &[u8]) -> Vec<Out> {
        let chap::Exchange { value, name } = chap::read(data).unwrap_or(chap::Exchange {
            value: b"",
            name: b"",
        });
        let right = self
            .challenge
            .filter(|(challenged, _)| *challenged == id)
            .is_some_and(|(_, challenge)| {
                md5::verified(id, &self.password, &challenge, value).unwrap_or(false)
            });
        if name == self.account.as_slice() && right {
            self.saw("CHAP accepted".to_owned());
            return self.accepted(source, protocol::CHAP, id);
        }
        self.saw(format!(
            "CHAP refused: account {:?}",
            String::from_utf8_lossy(name)
        ));
        vec![Out::Machine(self.control(
            source,
            protocol::CHAP,
            chap::code::FAILURE,
            id,
            b"wrong",
        ))]
    }

    /// In: said so as `protocol` says it, and our IPCP request with it.
    fn accepted(&mut self, source: [u8; 6], protocol: u16, id: u8) -> Vec<Out> {
        let (code, message) = if protocol == protocol::PAP {
            (pap::code::ACK, pap::write_message(b"welcome"))
        } else {
            (chap::code::SUCCESS, b"welcome".to_vec())
        };
        let request = ip_option(ADDRESS, PROVIDER);
        vec![
            Out::Machine(self.control(source, protocol, code, id, &message)),
            Out::Machine(self.ours(source, protocol::IPCP, code::CONFIGURE_REQUEST, &request)),
        ]
    }

    /// The answer to the machine's IPCP request: its address and the name
    /// servers' as they are to be -- the world beyond's -- every other option
    /// refused.
    fn ipcp(&mut self, source: [u8; 6], id: u8, data: &[u8]) -> Vec<u8> {
        let mut wrong = Vec::new();
        let mut unknown = Vec::new();
        for option in options::read(data).unwrap_or_default() {
            let wanted = match option.kind {
                ADDRESS => self.address(),
                PRIMARY_DNS | SECONDARY_DNS => BEYOND,
                _ => {
                    unknown.extend(options::write(option.kind, option.value));
                    continue;
                }
            };
            if option.value != wanted.octets() {
                wrong.extend(ip_option(option.kind, wanted));
            }
        }
        if !unknown.is_empty() {
            return self.control(source, protocol::IPCP, code::CONFIGURE_REJECT, id, &unknown);
        }
        if !wrong.is_empty() {
            return self.control(source, protocol::IPCP, code::CONFIGURE_NAK, id, &wrong);
        }
        self.saw(format!("IPCP up, the machine at {}", self.address()));
        self.up = true;
        self.handed = Some(self.address);
        self.control(source, protocol::IPCP, code::CONFIGURE_ACK, id, data)
    }

    /// A control packet in the session.
    fn control(&self, to: [u8; 6], protocol: u16, code: u8, id: u8, data: &[u8]) -> Vec<u8> {
        session_frame(
            to,
            self.session.unwrap_or(SESSION),
            &ppp::write(protocol, &control::write(code, id, data)),
        )
    }

    /// A request of ours, with the next identifier.
    fn ours(&mut self, peer: [u8; 6], protocol: u16, code: u8, data: &[u8]) -> Vec<u8> {
        let id = self.take();
        self.control(peer, protocol, code, id, data)
    }

    fn take(&mut self) -> u8 {
        let id = self.next;
        self.next = self.next.wrapping_add(1);
        id
    }
}

/// The LCP code of the session packet `payload`, where it carries one.
fn lcp_code(payload: &[u8]) -> Option<u8> {
    let packet = session::read(payload).ok()?;
    let ppp = ppp::read(packet.ppp).ok()?;
    (ppp.protocol == protocol::LCP).then_some(())?;
    control::read(ppp.information)
        .ok()
        .map(|packet| packet.code)
}

/// Our LCP request: how the machine is to prove who it is, and a magic
/// number.
fn lcp_request(proof: Proof) -> Vec<u8> {
    let mut data = options::write(AUTHENTICATION, &method(proof).value());
    data.extend(options::write(MAGIC_NUMBER, &MAGIC));
    data
}

fn ip_option(kind: u8, address: Ipv4Addr) -> Vec<u8> {
    options::write(kind, &address.octets())
}

fn discovery_frame(to: [u8; 6], code: Code, session: u16, answer: &[Tag<'_>]) -> Vec<u8> {
    ethernet::write(
        to,
        OURS,
        ethernet::DISCOVERY,
        &discovery::write(code, session, answer),
    )
}

/// A PPP packet in `session`.
fn session_frame(to: [u8; 6], session: u16, ppp: &[u8]) -> Vec<u8> {
    ethernet::write(to, OURS, ethernet::SESSION, &session::write(session, ppp))
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use atomos_cryptography::chap as md5;
    use atomos_pppoe::discovery::{Code, Tag, tag};
    use atomos_pppoe::ppp::control::code::{
        CONFIGURE_ACK, CONFIGURE_NAK, CONFIGURE_REJECT, CONFIGURE_REQUEST, ECHO_REPLY,
        ECHO_REQUEST, PROTOCOL_REJECT, TERMINATE_ACK, TERMINATE_REQUEST,
    };
    use atomos_pppoe::ppp::protocol::{CHAP, IPCP, IPV4 as IP, LCP, PAP};
    use atomos_pppoe::ppp::{chap, control, options as codec_options};
    use atomos_pppoe::{discovery, ethernet, header, ppp};
    use atomos_secret::SecretBox;

    use super::{MAGIC, NAME, OURS, Out, Provider, SESSION, ip_option};
    use crate::{BEYOND, MACHINE, PROVIDER, Proof, Seen};

    const DISCOVERY: u16 = ethernet::DISCOVERY;
    const SESSION_STAGE: u16 = ethernet::SESSION;
    const PADI: u8 = Code::Initiation.byte();
    const PADO: u8 = Code::Offer.byte();
    const PADR: u8 = Code::Request.byte();
    const PADS: u8 = Code::Confirmation.byte();
    const PADT: u8 = Code::Termination.byte();
    const SERVICE_NAME: u16 = tag::SERVICE_NAME;
    const AC_NAME: u16 = tag::AC_NAME;
    const HOST_UNIQ: u16 = tag::HOST_UNIQ;
    const CHAP_MD5: u8 = 0x05;
    const CHALLENGE: u8 = chap::code::CHALLENGE;
    const RESPONSE: u8 = chap::code::RESPONSE;
    const SUCCESS: u8 = chap::code::SUCCESS;
    const FAILURE: u8 = chap::code::FAILURE;

    // The frames as these tests write and read them, each layer through the
    // crate's codec.
    fn ethernet_frame(to: [u8; 6], from: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
        ethernet::write(to, from, ethertype, payload)
    }

    fn ethernet(frame: &[u8]) -> Option<([u8; 6], u16, &[u8])> {
        let read = ethernet::read(frame).ok()?;
        Some((read.source, read.ethertype, read.payload))
    }

    fn pppoe_packet(code: u8, session: u16, body: &[u8]) -> Vec<u8> {
        header::write(code, session, body)
    }

    fn header(payload: &[u8]) -> Option<(u8, u16, &[u8])> {
        header::read(payload).ok()
    }

    fn tags(written: &[(u16, &[u8])]) -> Vec<u8> {
        let written: Vec<Tag<'_>> = written
            .iter()
            .map(|(kind, value)| Tag { kind: *kind, value })
            .collect();
        discovery::write(Code::Initiation, 0, &written)[6..].to_vec()
    }

    /// A discovery packet read: its code, its session and its tags.
    type Discovered<'a> = (u8, u16, Vec<(u16, &'a [u8])>);

    fn pppoe(payload: &[u8]) -> Option<Discovered<'_>> {
        let packet = discovery::read(payload).ok()?;
        let read = packet
            .tags
            .iter()
            .map(|tag| (tag.kind, tag.value))
            .collect();
        Some((packet.code.byte(), packet.session, read))
    }

    fn control_packet(protocol: u16, code: u8, id: u8, data: &[u8]) -> Vec<u8> {
        ppp::write(protocol, &control::write(code, id, data))
    }

    fn control(packet: &[u8]) -> Option<(u16, u8, u8, &[u8])> {
        let read = ppp::read(packet).ok()?;
        let control = control::read(read.information).ok()?;
        Some((
            read.protocol,
            control.code,
            control.identifier,
            control.data,
        ))
    }

    fn option(kind: u8, value: &[u8]) -> Vec<u8> {
        codec_options::write(kind, value)
    }

    fn options(data: &[u8]) -> Vec<(u8, &[u8])> {
        codec_options::read(data)
            .unwrap_or_default()
            .into_iter()
            .map(|option| (option.kind, option.value))
            .collect()
    }

    const CARD: [u8; 6] = [0x52, 0x54, 0x00, 0x00, 0x03, 0x01];

    fn provider(proof: Proof) -> Provider {
        Provider::new(
            "atomos",
            SecretBox::new(Box::from(&b"the ISP's password"[..])),
            proof,
            Seen::default(),
        )
    }

    fn seen(provider: &Provider) -> Vec<String> {
        provider
            .seen
            .lock()
            .map_or_default(|seen| seen.lines().to_vec())
    }

    /// A frame as the machine sends it.
    fn from_machine(ethertype: u16, code: u8, session: u16, body: &[u8]) -> Vec<u8> {
        ethernet_frame(OURS, CARD, ethertype, &pppoe_packet(code, session, body))
    }

    /// A control packet as the machine sends it in `session`.
    fn ppp_in(session: u16, protocol: u16, code: u8, id: u8, data: &[u8]) -> Vec<u8> {
        from_machine(
            SESSION_STAGE,
            0,
            session,
            &control_packet(protocol, code, id, data),
        )
    }

    fn ppp(protocol: u16, code: u8, id: u8, data: &[u8]) -> Vec<u8> {
        ppp_in(SESSION, protocol, code, id, data)
    }

    /// The frames among `out` that go to the machine.
    fn to_machine(out: Vec<Out>) -> Vec<Vec<u8>> {
        out.into_iter()
            .filter_map(|out| match out {
                Out::Machine(frame) => Some(frame),
                Out::Beyond(_) => None,
            })
            .collect()
    }

    /// The PPP control packets among `frames`, in `session`: protocol, code,
    /// identifier, data.
    fn controls_in(session: u16, frames: &[Vec<u8>]) -> Vec<(u16, u8, u8, Vec<u8>)> {
        frames
            .iter()
            .filter_map(|frame| {
                let (_, ethertype, payload) = ethernet(frame)?;
                assert_eq!(&frame[..6], &CARD, "to the machine");
                (ethertype == SESSION_STAGE).then_some(())?;
                let (_, in_session, packet) = header(payload)?;
                assert_eq!(in_session, session);
                let (protocol, code, id, data) = control(packet)?;
                Some((protocol, code, id, data.to_vec()))
            })
            .collect()
    }

    fn controls(out: Vec<Out>) -> Vec<(u16, u8, u8, Vec<u8>)> {
        controls_in(SESSION, &to_machine(out))
    }

    fn pap_request(account: &[u8], password: &[u8]) -> Vec<u8> {
        let mut data = vec![u8::try_from(account.len()).unwrap_or(0)];
        data.extend(account);
        data.push(u8::try_from(password.len()).unwrap_or(0));
        data.extend(password);
        ppp(PAP, 1, 3, &data)
    }

    /// What the machine asks for by IPCP once it knows: `address`, and the
    /// world beyond as its name server.
    fn asked_for(address: Ipv4Addr) -> Vec<u8> {
        [
            ip_option(3, address),
            ip_option(129, BEYOND),
            ip_option(131, BEYOND),
        ]
        .concat()
    }

    /// A provider whose first session with the machine is up.
    fn up() -> Provider {
        let mut provider = provider(Proof::Pap);
        let _ = provider.answer(&from_machine(DISCOVERY, PADR, 0, &[]));
        let _ = provider.answer(&pap_request(b"atomos", b"the ISP's password"));
        let _ = provider.answer(&ppp(IPCP, CONFIGURE_REQUEST, 6, &asked_for(MACHINE)));
        provider
    }

    #[test]
    fn discovery_offers_and_confirms_one_session_echoing_what_the_machine_sent() {
        let mut provider = provider(Proof::Pap);
        let body = tags(&[(SERVICE_NAME, &b""[..]), (HOST_UNIQ, &b"\x01\x02"[..])]);
        let offer = to_machine(provider.answer(&from_machine(DISCOVERY, PADI, 0, &body)));
        assert_eq!(offer.len(), 1);
        let (_, ethertype, payload) = ethernet(&offer[0]).expect("a frame");
        assert_eq!(ethertype, DISCOVERY);
        let (code, session, tags) = pppoe(payload).expect("a discovery packet");
        assert_eq!((code, session), (PADO, 0));
        assert!(tags.contains(&(AC_NAME, &b"atomos-test"[..])), "{tags:?}");
        assert!(tags.contains(&(SERVICE_NAME, &b""[..])), "{tags:?}");
        assert!(tags.contains(&(HOST_UNIQ, &b"\x01\x02"[..])), "{tags:?}");

        let confirmed = to_machine(provider.answer(&from_machine(DISCOVERY, PADR, 0, &body)));
        let (_, _, payload) = ethernet(&confirmed[0]).expect("a frame");
        let (code, session, tags) = pppoe(payload).expect("a discovery packet");
        assert_eq!((code, session), (PADS, SESSION));
        assert!(tags.contains(&(HOST_UNIQ, &b"\x01\x02"[..])), "{tags:?}");
        assert_eq!(seen(&provider), ["PADI", "PADR: session 1"]);
    }

    #[test]
    fn a_session_comes_up_with_the_password_it_was_told_and_no_other() {
        let mut provider = provider(Proof::Pap);
        let _ = provider.answer(&from_machine(DISCOVERY, PADR, 0, &[]));
        // LCP: the machine's options taken as they are, ours -- PAP -- asked
        // for with them, and again until the machine takes it.
        let request = [option(1, &1492_u16.to_be_bytes()), option(5, b"mmmm")].concat();
        let answered = controls(provider.answer(&ppp(LCP, CONFIGURE_REQUEST, 7, &request)));
        assert_eq!(answered[0], (LCP, CONFIGURE_ACK, 7, request.clone()));
        assert_eq!((answered[1].0, answered[1].1), (LCP, CONFIGURE_REQUEST));
        assert_eq!(
            options(&answered[1].3),
            [(3, &PAP.to_be_bytes()[..]), (5, &MAGIC[..])]
        );
        assert_eq!(
            controls(provider.answer(&ppp(LCP, CONFIGURE_REQUEST, 8, &request))).len(),
            2,
            "asked again, not yet taken"
        );
        assert_eq!(
            provider
                .answer(&ppp(LCP, CONFIGURE_ACK, answered[1].2, &answered[1].3))
                .len(),
            0,
            "no challenge where PAP proves who it is"
        );
        assert_eq!(
            controls(provider.answer(&ppp(LCP, CONFIGURE_REQUEST, 9, &request))).len(),
            1,
            "taken: not asked again"
        );

        // PAP: the account and the password, each after its length.
        let refused = controls(provider.answer(&pap_request(b"atomos", b"not it")));
        assert_eq!((refused[0].0, refused[0].1), (PAP, 3), "a wrong password");
        let refused = controls(provider.answer(&pap_request(b"someone", b"the ISP's password")));
        assert_eq!((refused[0].0, refused[0].1), (PAP, 3), "a wrong account");
        let accepted = controls(provider.answer(&pap_request(b"atomos", b"the ISP's password")));
        assert_eq!((accepted[0].0, accepted[0].1), (PAP, 2));
        assert_eq!((accepted[1].0, accepted[1].1), (IPCP, CONFIGURE_REQUEST));
        assert_eq!(options(&accepted[1].3), [(3, &PROVIDER.octets()[..])]);

        // IPCP: the address and the name servers as they are to be -- the
        // world beyond's -- anything else refused, and what is right taken.
        let asked = [
            option(3, &[0; 4]),
            option(129, &[0; 4]),
            option(131, &[0; 4]),
        ]
        .concat();
        let corrected = controls(provider.answer(&ppp(IPCP, CONFIGURE_REQUEST, 4, &asked)));
        assert_eq!(corrected[0].1, CONFIGURE_NAK);
        assert_eq!(
            options(&corrected[0].3),
            [
                (3, &MACHINE.octets()[..]),
                (129, &BEYOND.octets()[..]),
                (131, &BEYOND.octets()[..])
            ]
        );
        let compressed = [ip_option(3, MACHINE), option(2, &[0x00, 0x2d, 0x0f, 0x01])].concat();
        let rejected = controls(provider.answer(&ppp(IPCP, CONFIGURE_REQUEST, 5, &compressed)));
        assert_eq!(rejected[0].1, CONFIGURE_REJECT);
        assert_eq!(
            options(&rejected[0].3),
            [(2, &[0x00, 0x2d, 0x0f, 0x01][..])]
        );
        let taken =
            controls(provider.answer(&ppp(IPCP, CONFIGURE_REQUEST, 6, &asked_for(MACHINE))));
        assert_eq!(taken[0], (IPCP, CONFIGURE_ACK, 6, asked_for(MACHINE)));
        assert_eq!(provider.carrying(), Some(MACHINE));
        let seen = seen(&provider);
        assert!(seen.contains(&"PAP accepted".to_owned()), "{seen:?}");
        assert!(
            seen.contains(&"IPCP up, the machine at 203.0.113.2".to_owned()),
            "{seen:?}"
        );
        assert!(
            seen.iter().all(|line| !line.contains("the ISP's password")),
            "what it saw never says the password: {seen:?}"
        );
    }

    #[test]
    fn where_chap_proves_who_it_is_the_password_answers_a_challenge() {
        let mut provider = provider(Proof::Chap);
        let _ = provider.answer(&from_machine(DISCOVERY, PADR, 0, &[]));
        // CHAP with MD5 asked for; the challenge once LCP is open both ways,
        // and not before.
        let request = option(5, b"mmmm");
        let answered = controls(provider.answer(&ppp(LCP, CONFIGURE_REQUEST, 1, &request)));
        assert_eq!(answered.len(), 2, "acknowledged, and ours: {answered:?}");
        assert_eq!(
            options(&answered[1].3),
            [(3, &[0xc2, 0x23, CHAP_MD5][..]), (5, &MAGIC[..])]
        );
        let challenged =
            controls(provider.answer(&ppp(LCP, CONFIGURE_ACK, answered[1].2, &answered[1].3)));
        assert_eq!(challenged.len(), 1);
        let (protocol, code, id, data) = challenged[0].clone();
        assert_eq!((protocol, code, data[0]), (CHAP, CHALLENGE, 16));
        assert_eq!(&data[17..], NAME);
        let value = &data[1..17];

        // PAP is no answer to a challenge.
        let refused = controls(provider.answer(&pap_request(b"atomos", b"the ISP's password")));
        assert_eq!((refused[0].0, refused[0].1), (PAP, 3));

        // The response: MD5 of the identifier, the password and the value,
        // and the account's name after it.
        let response = |password: &[u8], name: &[u8]| {
            let digest = md5::response(id, &atomos_secret::bytes(password), value).expect("MD5");
            let mut data = vec![16];
            data.extend(digest);
            data.extend(name);
            ppp(CHAP, RESPONSE, id, &data)
        };
        let wrong = controls(provider.answer(&response(b"not it", b"atomos")));
        assert_eq!((wrong[0].0, wrong[0].1), (CHAP, FAILURE));
        let somebody = controls(provider.answer(&response(b"the ISP's password", b"someone")));
        assert_eq!((somebody[0].0, somebody[0].1), (CHAP, FAILURE));
        let right = controls(provider.answer(&response(b"the ISP's password", b"atomos")));
        assert_eq!((right[0].0, right[0].1, right[0].2), (CHAP, SUCCESS, id));
        assert_eq!((right[1].0, right[1].1), (IPCP, CONFIGURE_REQUEST));
        let seen = seen(&provider);
        assert!(seen.contains(&"CHAP accepted".to_owned()), "{seen:?}");
        assert!(
            seen.iter().all(|line| !line.contains("the ISP's password")),
            "{seen:?}"
        );
    }

    #[test]
    fn a_machine_that_will_not_prove_it_one_way_is_asked_the_other() {
        // PAP asked first, and refused: CHAP asked instead, and challenged
        // once LCP is open -- as pppd refusing PAP asks for it.
        let mut asking = provider(Proof::Pap);
        let _ = asking.answer(&from_machine(DISCOVERY, PADR, 0, &[]));
        let answered =
            controls(asking.answer(&ppp(LCP, CONFIGURE_REQUEST, 1, &option(5, b"mmmm"))));
        let chap = option(3, &[0xc2, 0x23, CHAP_MD5]);
        let again = controls(asking.answer(&ppp(LCP, CONFIGURE_NAK, answered[1].2, &chap)));
        assert_eq!((again[0].0, again[0].1), (LCP, CONFIGURE_REQUEST));
        assert_eq!(options(&again[0].3)[0], (3, &[0xc2, 0x23, CHAP_MD5][..]));
        let challenged = controls(asking.answer(&ppp(LCP, CONFIGURE_ACK, again[0].2, &again[0].3)));
        assert_eq!((challenged[0].0, challenged[0].1), (CHAP, CHALLENGE));
        // Asked for nothing it takes, or refused outright: nothing more.
        let mut refused = provider(Proof::Chap);
        let _ = refused.answer(&from_machine(DISCOVERY, PADR, 0, &[]));
        assert_eq!(
            refused.answer(&ppp(LCP, CONFIGURE_NAK, 1, &option(3, &[0xc2, 0x27]))),
            []
        );
        assert_eq!(refused.answer(&ppp(LCP, CONFIGURE_REJECT, 2, &chap)), []);
        assert_eq!(
            seen(&refused)[1..],
            ["LCP refused CHAP", "LCP refused CHAP"]
        );
    }

    /// REQ: A-7, Q-547's answer -- a test needs a concentrator that takes PAP
    /// and nothing else. Technique: state transition (asked, Naked toward
    /// CHAP, asked again; Rejected; agreed). Oracle: RFC 1661 section 5.3,
    /// RFC 1334.
    #[test]
    fn a_concentrator_that_insists_on_pap_asks_for_it_again_and_takes_nothing_else() {
        let start = || {
            let mut provider = provider(Proof::PapAlone);
            let _ = provider.answer(&from_machine(DISCOVERY, PADR, 0, &[]));
            let answered =
                controls(provider.answer(&ppp(LCP, CONFIGURE_REQUEST, 1, &option(5, b"mmmm"))));
            assert_eq!(options(&answered[1].3)[0], (3, &PAP.to_be_bytes()[..]));
            (provider, answered[1].2)
        };
        // Naked toward CHAP, as a machine that refuses PAP Naks it: PAP
        // asked for again, never CHAP.
        let (mut provider, id) = start();
        let chap = option(3, &[0xc2, 0x23, CHAP_MD5]);
        let again = controls(provider.answer(&ppp(LCP, CONFIGURE_NAK, id, &chap)));
        assert_eq!((again[0].0, again[0].1), (LCP, CONFIGURE_REQUEST));
        assert_eq!(options(&again[0].3)[0], (3, &PAP.to_be_bytes()[..]));
        // And again, however often the machine Naks it.
        let twice = controls(provider.answer(&ppp(LCP, CONFIGURE_NAK, again[0].2, &chap)));
        assert_eq!(options(&twice[0].3)[0], (3, &PAP.to_be_bytes()[..]));
        // A CHAP response it never challenged is refused.
        let refused = controls(provider.answer(&ppp(CHAP, RESPONSE, 7, b"\x10")));
        assert_eq!((refused[0].0, refused[0].1), (CHAP, FAILURE));
        // Rejected: nothing follows, and the line never comes up.
        assert_eq!(
            provider.answer(&ppp(LCP, CONFIGURE_REJECT, twice[0].2, &twice[0].3)),
            []
        );
        assert_eq!(
            seen(&provider)[1..],
            [
                "LCP request",
                "LCP asked for PAP again",
                "LCP asked for PAP again",
                "CHAP refused: account \"\"",
                "LCP refused PAP alone"
            ]
        );
        assert_eq!(provider.carrying(), None);
        // Agreed to, by a machine that admits PAP: the account and its
        // password let in.
        let (mut provider, id) = start();
        let _ = provider.answer(&ppp(LCP, CONFIGURE_ACK, id, &option(3, &PAP.to_be_bytes())));
        let _ = provider.answer(&pap_request(b"atomos", b"the ISP's password"));
        assert!(
            seen(&provider).contains(&"PAP accepted".to_owned()),
            "{:?}",
            seen(&provider)
        );
        assert_eq!(Proof::PapAlone.to_string(), "PAP alone");
        assert!(!Proof::PapAlone.declined());
    }

    #[test]
    fn a_method_the_machine_must_decline_is_asked_first_and_never_held_to() {
        // MS-CHAPv1 and EAP-MD5, each asked for first as a provider that
        // offers it does, on the wire as RFC 2433 and RFC 3748 name them.
        for (proof, asked) in [
            (Proof::MsChapV1, &[0xc2, 0x23, 0x80][..]),
            (Proof::EapMd5, &[0xc2, 0x27][..]),
        ] {
            assert!(proof.declined());
            let start = |proof: Proof| {
                let mut provider = provider(proof);
                let _ = provider.answer(&from_machine(DISCOVERY, PADR, 0, &[]));
                let answered =
                    controls(provider.answer(&ppp(LCP, CONFIGURE_REQUEST, 1, &option(5, b"mmmm"))));
                assert_eq!(options(&answered[1].3)[0], (3, asked), "{proof}");
                (provider, answered[1].2)
            };

            // Declined for PAP, which the machine asks for: PAP asked next.
            let (mut provider, id) = start(proof);
            let pap = option(3, &PAP.to_be_bytes());
            let again = controls(provider.answer(&ppp(LCP, CONFIGURE_NAK, id, &pap)));
            assert_eq!(options(&again[0].3)[0], (3, &PAP.to_be_bytes()[..]));
            assert_eq!(
                seen(&provider)[1..],
                [
                    "LCP request".to_owned(),
                    format!("LCP declined {proof}"),
                    "LCP asked for PAP instead".to_owned()
                ]
            );

            // Declined for MS-CHAPv2, which this does not speak: CHAP, the
            // provider's own next, and challenged once taken.
            let (mut provider, id) = start(proof);
            let v2 = option(3, &[0xc2, 0x23, 0x81]);
            let again = controls(provider.answer(&ppp(LCP, CONFIGURE_NAK, id, &v2)));
            assert_eq!(options(&again[0].3)[0], (3, &[0xc2, 0x23, CHAP_MD5][..]));
            let challenged =
                controls(provider.answer(&ppp(LCP, CONFIGURE_ACK, again[0].2, &again[0].3)));
            assert_eq!((challenged[0].0, challenged[0].1), (CHAP, CHALLENGE));
            assert_eq!(seen(&provider)[2], format!("LCP declined {proof}"));

            // Agreed to: said so, and nothing follows -- no challenge, no
            // session.
            let (mut provider, id) = start(proof);
            let _ = provider.answer(&ppp(LCP, CONFIGURE_REQUEST, 2, &option(5, b"mmmm")));
            let nothing = provider.answer(&ppp(LCP, CONFIGURE_ACK, id, asked));
            assert_eq!(nothing, []);
            assert!(
                seen(&provider).contains(&format!("LCP: the machine agreed to {proof}")),
                "{:?}",
                seen(&provider)
            );
            assert_eq!(provider.carrying(), None);

            // A Nak of the magic number alone declines no method: not said
            // to be a decline, and no other method asked for.
            let (mut provider, id) = start(proof);
            let magic = option(5, b"mmmm");
            assert_eq!(provider.answer(&ppp(LCP, CONFIGURE_NAK, id, &magic)), []);
            assert_eq!(
                seen(&provider)[1..],
                [
                    "LCP request".to_owned(),
                    "LCP Configure-Nak without the method".to_owned()
                ]
            );
        }
        for (proof, word) in [
            (Proof::Pap, "PAP"),
            (Proof::PapAlone, "PAP alone"),
            (Proof::Chap, "CHAP"),
            (Proof::MsChapV1, "MS-CHAPv1"),
            (Proof::EapMd5, "EAP-MD5"),
        ] {
            assert_eq!(proof.to_string(), word);
            assert_eq!(proof.declined(), word.contains('-'), "{word}");
        }
    }

    #[test]
    fn once_up_the_session_carries_ip_both_ways_and_not_before() {
        let packet = b"\x45an IPv4 packet";
        let mut ip = IP.to_be_bytes().to_vec();
        ip.extend(packet);
        let carried = from_machine(SESSION_STAGE, 0, SESSION, &ip);
        // Not before IPCP is up: nothing goes anywhere.
        let mut early = provider(Proof::Pap);
        let _ = early.answer(&from_machine(DISCOVERY, PADR, 0, &[]));
        assert_eq!(early.answer(&carried), []);
        assert_eq!(early.carried(packet), None);
        assert_eq!(early.carrying(), None);

        let mut provider = up();
        assert_eq!(provider.answer(&carried), [Out::Beyond(packet.to_vec())]);
        assert_eq!(to_machine(provider.answer(&carried)), [] as [Vec<u8>; 0]);
        let back = provider.carried(packet).expect("into the session");
        let (_, ethertype, payload) = ethernet(&back).expect("a frame");
        assert_eq!((&back[..6], ethertype), (&CARD[..], SESSION_STAGE));
        let (code, session, ppp) = header(payload).expect("a session packet");
        assert_eq!((code, session), (0, SESSION));
        assert_eq!(&ppp[..2], &IP.to_be_bytes());
        assert_eq!(&ppp[2..], packet);

        // Ended by the machine: nothing more, either way.
        let _ = provider.answer(&from_machine(DISCOVERY, PADT, SESSION, &[]));
        assert_eq!(provider.answer(&carried), []);
        assert_eq!(provider.carried(packet), None);
    }

    #[test]
    fn hung_up_the_session_ends_and_the_next_is_a_new_one_with_the_next_address() {
        // Nothing to hang up before a session was asked for.
        assert_eq!(provider(Proof::Pap).hang_up(None), Vec::<Vec<u8>>::new());
        let mut provider = up();
        let ended = provider.hang_up(None);
        assert_eq!(ended.len(), 2);
        let told = controls_in(SESSION, &ended[..1]);
        assert_eq!((told[0].0, told[0].1), (LCP, TERMINATE_REQUEST));
        let (_, ethertype, payload) = ethernet(&ended[1]).expect("a frame");
        assert_eq!(ethertype, DISCOVERY);
        assert_eq!(
            pppoe(payload).map(|(code, session, _)| (code, session)),
            Some((PADT, SESSION))
        );
        assert_eq!(provider.carrying(), None);

        // Dialed again: another session, whose frames are the only ones
        // answered, and the next address.
        let confirmed = to_machine(provider.answer(&from_machine(DISCOVERY, PADR, 0, &[])));
        let (_, _, payload) = ethernet(&confirmed[0]).expect("a frame");
        let second = SESSION + 1;
        assert_eq!(
            pppoe(payload).map(|(code, session, _)| (code, session)),
            Some((PADS, second))
        );
        assert_eq!(
            provider.answer(&ppp(LCP, ECHO_REQUEST, 1, b"mmmm")),
            [],
            "the first session's is over"
        );
        let mut pap = vec![6];
        pap.extend(b"atomos");
        pap.push(18);
        pap.extend(b"the ISP's password");
        let _ = provider.answer(&ppp_in(second, PAP, 1, 3, &pap));
        let next = Ipv4Addr::new(203, 0, 113, 3);
        let corrected = controls_in(
            second,
            &to_machine(provider.answer(&ppp_in(
                second,
                IPCP,
                CONFIGURE_REQUEST,
                4,
                &asked_for(MACHINE),
            ))),
        );
        assert_eq!(corrected[0].1, CONFIGURE_NAK);
        assert_eq!(options(&corrected[0].3), [(3, &next.octets()[..])]);
        let _ = provider.answer(&ppp_in(
            second,
            IPCP,
            CONFIGURE_REQUEST,
            5,
            &asked_for(next),
        ));
        assert_eq!(provider.carrying(), Some(next));
        let seen = seen(&provider);
        assert!(seen.contains(&"hung up session 1".to_owned()), "{seen:?}");
        assert!(
            seen.contains(&"IPCP up, the machine at 203.0.113.3".to_owned()),
            "{seen:?}"
        );
    }

    #[test]
    fn a_session_refused_before_ipcp_is_handed_no_address_and_moves_none() {
        // A machine that dials before it knows its password -- its secret
        // not yet given to the dialler -- is refused session after session;
        // the first that proves who it is and comes up is handed the first
        // address, as the world beyond expects it there.
        let mut provider = provider(Proof::Pap);
        for session in SESSION..SESSION + 3 {
            let _ = provider.answer(&from_machine(DISCOVERY, PADR, 0, &[]));
            let refused = controls_in(
                session,
                &to_machine(provider.answer(&ppp_in(
                    session,
                    PAP,
                    1,
                    3,
                    &[&[6][..], b"atomos", &[0]].concat(),
                ))),
            );
            assert_eq!((refused[0].0, refused[0].1), (PAP, 3), "refused");
            let _ = provider.answer(&from_machine(DISCOVERY, PADT, session, &[]));
        }
        let fourth = SESSION + 3;
        let _ = provider.answer(&from_machine(DISCOVERY, PADR, 0, &[]));
        let mut pap = vec![6];
        pap.extend(b"atomos");
        pap.push(18);
        pap.extend(b"the ISP's password");
        let _ = provider.answer(&ppp_in(fourth, PAP, 1, 3, &pap));
        let taken = controls_in(
            fourth,
            &to_machine(provider.answer(&ppp_in(
                fourth,
                IPCP,
                CONFIGURE_REQUEST,
                4,
                &asked_for(MACHINE),
            ))),
        );
        assert_eq!(taken[0], (IPCP, CONFIGURE_ACK, 4, asked_for(MACHINE)));
        assert_eq!(provider.carrying(), Some(MACHINE));
        let seen = seen(&provider);
        assert!(seen.contains(&"PADR: session 4".to_owned()), "{seen:?}");
        assert!(
            seen.contains(&"IPCP up, the machine at 203.0.113.2".to_owned()),
            "{seen:?}"
        );
    }

    #[test]
    fn a_dead_line_answers_nothing_and_what_reached_it_is_seen_once_in_a_row() {
        let provider = up();
        for _ in 0..3 {
            provider.unheard(&ppp(LCP, ECHO_REQUEST, 1, b"mmmm"));
        }
        provider.unheard(&from_machine(DISCOVERY, PADT, SESSION, &[]));
        provider.unheard(&from_machine(DISCOVERY, PADI, 0, &[]));
        provider.unheard(&from_machine(DISCOVERY, PADR, 0, &[]));
        provider.unheard(&from_machine(DISCOVERY, PADO, 0, &[]));
        provider.unheard(&ppp(LCP, TERMINATE_REQUEST, 2, b""));
        provider.unheard(&ppp(IPCP, CONFIGURE_REQUEST, 3, b""));
        provider.unheard(&[0; 10]);
        provider.unheard(&from_machine(0x0800, 0, 0, b""));
        let seen = seen(&provider);
        assert_eq!(
            seen[seen.len() - 5..],
            [
                "unanswered: LCP echo",
                "unanswered: PADT",
                "unanswered: PADI",
                "unanswered: PADR",
                "unanswered: LCP terminate"
            ]
        );
    }

    #[test]
    fn echoes_are_answered_and_other_protocols_rejected() {
        let mut provider = provider(Proof::Pap);
        let _ = provider.answer(&from_machine(DISCOVERY, PADR, 0, &[]));
        let echoed = controls(provider.answer(&ppp(LCP, ECHO_REQUEST, 11, b"mmmmdata")));
        assert_eq!(
            echoed[0],
            (LCP, ECHO_REPLY, 11, [&MAGIC[..], b"data"].concat())
        );
        let ipv6 =
            controls(provider.answer(&ppp(0x8057, CONFIGURE_REQUEST, 1, b"\x01\x0a12345678")));
        assert_eq!((ipv6[0].0, ipv6[0].1), (LCP, PROTOCOL_REJECT));
        assert_eq!(&ipv6[0].3[..2], &0x8057_u16.to_be_bytes());
        let ended = controls(provider.answer(&ppp(LCP, TERMINATE_REQUEST, 12, b"")));
        assert_eq!(ended[0], (LCP, TERMINATE_ACK, 12, Vec::new()));
        // Not ours at all: nothing.
        assert_eq!(provider.answer(&[0; 10]), []);
        assert_eq!(provider.answer(&from_machine(0x0800, 0, 0, b"")), []);
        assert_eq!(
            provider.answer(&from_machine(SESSION_STAGE, 0, 9, b"\xc0\x21")),
            []
        );
    }

    #[test]
    fn what_the_provider_cannot_read_or_does_not_expect_it_answers_nothing() {
        let mut session = up();
        // A discovery packet too short to be one, or one the machine does
        // not send; a session packet with a code, or too short for PPP.
        for frame in [
            ethernet_frame(OURS, CARD, DISCOVERY, b"\x11"),
            from_machine(DISCOVERY, PADO, 0, &[]),
            from_machine(DISCOVERY, PADT, SESSION + 1, &[]),
            from_machine(SESSION_STAGE, 7, SESSION, b"\xc0\x21"),
            from_machine(SESSION_STAGE, 0, SESSION, b"\xc0\x21\x01"),
            // A protocol field no protocol has.
            from_machine(SESSION_STAGE, 0, SESSION, b"\x00"),
            // LCP's codes it has no part in, and what it does not ask for.
            ppp(LCP, 99, 1, b""),
            ppp(PAP, 2, 1, b""),
        ] {
            assert!(controls(session.answer(&frame)).is_empty(), "{frame:02x?}");
        }
        assert_eq!(session.carrying(), Some(MACHINE), "still up");
        // The machine's acknowledgement of its address is seen.
        let _ = session.answer(&ppp(IPCP, CONFIGURE_ACK, 7, b""));
        assert_eq!(
            seen(&session).last().map(String::as_str),
            Some("IPCP acknowledged")
        );
        // A Nak of something other than how it proves who it is: said as
        // that, and no other way offered.
        let mut refusing = provider(Proof::Pap);
        let _ = refusing.answer(&from_machine(DISCOVERY, PADR, 0, &[]));
        let nak = controls(refusing.answer(&ppp(LCP, CONFIGURE_NAK, 2, b"\x01\x04\x05\xd4")));
        assert!(nak.is_empty(), "{nak:?}");
        assert_eq!(
            seen(&refusing).last().map(String::as_str),
            Some("LCP Configure-Nak without the method")
        );
        // PAP, which the machine need not decline, Naked for MS-CHAPv2,
        // which this does not speak: refused, no other way to offer.
        let v2 =
            controls(refusing.answer(&ppp(LCP, CONFIGURE_NAK, 3, &option(3, &[0xc2, 0x23, 0x81]))));
        assert!(v2.is_empty(), "{v2:?}");
        assert_eq!(
            seen(&refusing).last().map(String::as_str),
            Some("LCP refused PAP")
        );
    }
}
