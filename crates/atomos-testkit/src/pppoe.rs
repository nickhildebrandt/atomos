// SPDX-License-Identifier: Apache-2.0

//! A provider's access concentrator for a machine under test: as much of
//! PPPoE (RFC 2516) and PPP -- LCP (RFC 1661), PAP (RFC 1334), IPCP (RFC 1332)
//! -- as a session needs to come up, and the one thing a provider checks, the
//! account and its password.
//!
//! It answers the frames of one card, which QEMU hands to a datagram socket
//! (`-netdev dgram`) rather than to a network: no bridge, no tap device and
//! no root, and nothing but the machine under test ever reaches it. A session
//! comes up only with the account and the password it was told, so a machine
//! whose session is up was handed the right password -- by whatever hands it
//! one.

use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

/// The concentrator's own hardware address: locally administered.
const OURS: [u8; 6] = [0x52, 0x54, 0x00, 0x00, 0x0f, 0x01];

/// The addresses it hands out: itself, and the machine -- TEST-NET-3, which
/// nothing routes (RFC 5737).
const SERVER: [u8; 4] = [203, 0, 113, 1];
const CLIENT: [u8; 4] = [203, 0, 113, 2];

/// The one session it runs.
const SESSION: u16 = 0x0001;

/// The magic number its LCP says it has.
const MAGIC: [u8; 4] = *b"ATOM";

const DISCOVERY: u16 = 0x8863;
const SESSION_STAGE: u16 = 0x8864;
const PADI: u8 = 0x09;
const PADO: u8 = 0x07;
const PADR: u8 = 0x19;
const PADS: u8 = 0x65;
const PADT: u8 = 0xa7;
const SERVICE_NAME: u16 = 0x0101;
const AC_NAME: u16 = 0x0102;
const HOST_UNIQ: u16 = 0x0103;
const LCP: u16 = 0xc021;
const PAP: u16 = 0xc023;
const IPCP: u16 = 0x8021;
const CONFIGURE_REQUEST: u8 = 1;
const CONFIGURE_ACK: u8 = 2;
const CONFIGURE_NAK: u8 = 3;
const CONFIGURE_REJECT: u8 = 4;
const TERMINATE_REQUEST: u8 = 5;
const TERMINATE_ACK: u8 = 6;
const PROTOCOL_REJECT: u8 = 8;
const ECHO_REQUEST: u8 = 9;
const ECHO_REPLY: u8 = 10;

/// What the concentrator saw: the line a test reads to say why a session did
/// not come up.
pub type Seen = Arc<Mutex<Vec<String>>>;

/// A concentrator answering one card, for as long as it lives.
#[derive(Debug)]
pub struct Concentrator {
    netdev: String,
    seen: Seen,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    sockets: [PathBuf; 2],
}

impl Concentrator {
    /// One for a card whose sockets go into `workspace`, letting in `account`
    /// with `password` and nobody else.
    ///
    /// # Panics
    ///
    /// Where the socket cannot be made: a test that cannot have its provider
    /// cannot say anything about its session.
    #[must_use]
    pub fn start(workspace: &Path, account: &str, password: &str) -> Self {
        let ours = workspace.join("isp.sock");
        let card = workspace.join("card.sock");
        let _ = std::fs::remove_file(&ours);
        let _ = std::fs::remove_file(&card);
        let socket =
            UnixDatagram::bind(&ours).unwrap_or_else(|error| panic!("{}: {error}", ours.display()));
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap_or_else(|error| panic!("a timeout on the provider's socket: {error}"));
        let seen = Seen::default();
        let stop = Arc::new(AtomicBool::new(false));
        let mut provider = Provider::new(account, password, Arc::clone(&seen));
        let worker = {
            let stop = Arc::clone(&stop);
            let card = card.clone();
            std::thread::spawn(move || {
                let mut frame = [0_u8; 2048];
                while !stop.load(Ordering::Relaxed) {
                    let Ok(length) = socket.recv(&mut frame) else {
                        continue;
                    };
                    for reply in provider.answer(&frame[..length]) {
                        let _ = socket.send_to(&reply, &card);
                    }
                }
            })
        };
        Self {
            netdev: format!(
                "dgram,local.type=unix,local.path={},remote.type=unix,remote.path={}",
                card.display(),
                ours.display()
            ),
            seen,
            stop,
            worker: Some(worker),
            sockets: [ours, card],
        }
    }

    /// The QEMU network a card is put on to reach it.
    #[must_use]
    pub fn netdev(&self) -> &str {
        &self.netdev
    }

    /// What it saw, a line a step.
    #[must_use]
    pub fn seen(&self) -> Vec<String> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Drop for Concentrator {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
        for socket in &self.sockets {
            let _ = std::fs::remove_file(socket);
        }
    }
}

/// The provider's side of one session, frame by frame.
struct Provider {
    account: Vec<u8>,
    password: Vec<u8>,
    seen: Seen,
    /// Whether the machine took our LCP request: PAP, and our magic.
    taken: bool,
    /// The identifier of the next request of ours.
    next: u8,
}

impl Provider {
    fn new(account: &str, password: &str, seen: Seen) -> Self {
        Self {
            account: account.as_bytes().to_vec(),
            password: password.as_bytes().to_vec(),
            seen,
            taken: false,
            next: 1,
        }
    }

    fn saw(&self, what: String) {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(what);
    }

    /// The frames that answer `frame`: none, where it is not one of ours.
    fn answer(&mut self, frame: &[u8]) -> Vec<Vec<u8>> {
        let Some((source, ethertype, payload)) = ethernet(frame) else {
            return Vec::new();
        };
        match ethertype {
            DISCOVERY => self.discovery(source, payload),
            SESSION_STAGE => self.session(source, payload),
            _ => Vec::new(),
        }
    }

    fn discovery(&mut self, source: [u8; 6], payload: &[u8]) -> Vec<Vec<u8>> {
        let Some((code, _session, tags)) = pppoe(payload) else {
            return Vec::new();
        };
        // The service asked for and the client's own tag, echoed as asked.
        let echoed: Vec<(u16, &[u8])> = tags
            .iter()
            .filter(|(kind, _)| matches!(*kind, SERVICE_NAME | HOST_UNIQ))
            .copied()
            .collect();
        match code {
            PADI => {
                self.saw("PADI".to_owned());
                let mut answer = vec![(AC_NAME, &b"atomos-test"[..])];
                answer.extend(echoed);
                vec![discovery_frame(source, PADO, 0, &answer)]
            }
            PADR => {
                self.saw("PADR".to_owned());
                self.taken = false;
                vec![discovery_frame(source, PADS, SESSION, &echoed)]
            }
            PADT => {
                self.saw("PADT".to_owned());
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn session(&mut self, source: [u8; 6], payload: &[u8]) -> Vec<Vec<u8>> {
        let Some((0, SESSION, ppp)) = pppoe_session(payload) else {
            return Vec::new();
        };
        let Some((protocol, code, id, data)) = control(ppp) else {
            return Vec::new();
        };
        match (protocol, code) {
            (LCP, CONFIGURE_REQUEST) => {
                self.saw("LCP request".to_owned());
                let mut answer = vec![session_frame(source, LCP, CONFIGURE_ACK, id, data)];
                // Ours with it, and again while the machine has not taken
                // it: PAP is how it is to prove who it is.
                if !self.taken {
                    answer.push(self.ours(source, LCP, CONFIGURE_REQUEST, &lcp_request()));
                }
                answer
            }
            (LCP, CONFIGURE_ACK) => {
                self.saw("LCP acknowledged".to_owned());
                self.taken = true;
                Vec::new()
            }
            (LCP, CONFIGURE_NAK | CONFIGURE_REJECT) => {
                // The one thing a refusal of ours can be is PAP: refused,
                // nothing else would do.
                self.saw("LCP refused PAP".to_owned());
                Vec::new()
            }
            (LCP, ECHO_REQUEST) => {
                let mut reply = MAGIC.to_vec();
                reply.extend(data.get(4..).unwrap_or_default());
                vec![session_frame(source, LCP, ECHO_REPLY, id, &reply)]
            }
            (LCP, TERMINATE_REQUEST) => {
                self.saw("LCP terminated".to_owned());
                vec![session_frame(source, LCP, TERMINATE_ACK, id, &[])]
            }
            (PAP, 1) => {
                let (account, password) = pap(data).unwrap_or_default();
                if account == self.account && password == self.password {
                    self.saw("PAP accepted".to_owned());
                    vec![
                        session_frame(source, PAP, 2, id, b"\x07welcome"),
                        self.ours(source, IPCP, CONFIGURE_REQUEST, &ip_option(3, SERVER)),
                    ]
                } else {
                    self.saw(format!(
                        "PAP refused: account {:?}, a password of {} bytes",
                        String::from_utf8_lossy(&account),
                        password.len()
                    ));
                    vec![session_frame(source, PAP, 3, id, b"\x05wrong")]
                }
            }
            (IPCP, CONFIGURE_REQUEST) => vec![self.ipcp(source, id, data)],
            (IPCP, CONFIGURE_ACK) => {
                self.saw("IPCP acknowledged".to_owned());
                Vec::new()
            }
            (LCP | PAP | IPCP, _) => Vec::new(),
            // IPv6, compression, anything else: not here.
            (other, _) => {
                let mut rejected = other.to_be_bytes().to_vec();
                rejected.extend(&ppp[2..]);
                let id = self.take();
                vec![session_frame(source, LCP, PROTOCOL_REJECT, id, &rejected)]
            }
        }
    }

    /// The answer to the machine's IPCP request: its address and the name
    /// servers' as they are to be, every other option refused.
    fn ipcp(&self, source: [u8; 6], id: u8, data: &[u8]) -> Vec<u8> {
        let mut wrong = Vec::new();
        let mut unknown = Vec::new();
        for (kind, value) in options(data) {
            let wanted = match kind {
                3 => CLIENT,
                129 | 131 => SERVER,
                _ => {
                    unknown.extend(option(kind, value));
                    continue;
                }
            };
            if value != wanted {
                wrong.extend(ip_option(kind, wanted));
            }
        }
        if !unknown.is_empty() {
            return session_frame(source, IPCP, CONFIGURE_REJECT, id, &unknown);
        }
        if !wrong.is_empty() {
            return session_frame(source, IPCP, CONFIGURE_NAK, id, &wrong);
        }
        self.saw("IPCP up".to_owned());
        session_frame(source, IPCP, CONFIGURE_ACK, id, data)
    }

    /// A request of ours, with the next identifier.
    fn ours(&mut self, peer: [u8; 6], protocol: u16, code: u8, data: &[u8]) -> Vec<u8> {
        let id = self.take();
        session_frame(peer, protocol, code, id, data)
    }

    fn take(&mut self) -> u8 {
        let id = self.next;
        self.next = self.next.wrapping_add(1);
        id
    }
}

/// An Ethernet frame's source, type and payload.
fn ethernet(frame: &[u8]) -> Option<([u8; 6], u16, &[u8])> {
    let source = frame.get(6..12)?.try_into().ok()?;
    let ethertype = u16::from_be_bytes(frame.get(12..14)?.try_into().ok()?);
    Some((source, ethertype, frame.get(14..)?))
}

/// A discovery packet's tags, each its kind and value.
type Tags<'a> = Vec<(u16, &'a [u8])>;

/// A PPPoE discovery packet's code, session and tags.
fn pppoe(payload: &[u8]) -> Option<(u8, u16, Tags<'_>)> {
    let (code, session, body) = header(payload)?;
    let mut tags = Vec::new();
    let mut rest = body;
    while rest.len() >= 4 {
        let kind = u16::from_be_bytes([rest[0], rest[1]]);
        let length = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        let value = rest.get(4..4 + length)?;
        tags.push((kind, value));
        rest = &rest[4 + length..];
    }
    Some((code, session, tags))
}

/// A PPPoE session packet's code, session and PPP packet.
fn pppoe_session(payload: &[u8]) -> Option<(u8, u16, &[u8])> {
    header(payload)
}

/// A PPPoE header: version and type one, the code, the session, and the body
/// as long as its length says.
fn header(payload: &[u8]) -> Option<(u8, u16, &[u8])> {
    if *payload.first()? != 0x11 {
        return None;
    }
    let code = *payload.get(1)?;
    let session = u16::from_be_bytes(payload.get(2..4)?.try_into().ok()?);
    let length = usize::from(u16::from_be_bytes(payload.get(4..6)?.try_into().ok()?));
    Some((code, session, payload.get(6..6 + length)?))
}

/// A PPP control packet's protocol, code, identifier and data.
fn control(ppp: &[u8]) -> Option<(u16, u8, u8, &[u8])> {
    let protocol = u16::from_be_bytes(ppp.get(0..2)?.try_into().ok()?);
    let code = *ppp.get(2)?;
    let id = *ppp.get(3)?;
    let length = usize::from(u16::from_be_bytes(ppp.get(4..6)?.try_into().ok()?));
    Some((protocol, code, id, ppp.get(6..length.checked_add(2)?)?))
}

/// The options of a configure packet, each kind and value.
fn options(data: &[u8]) -> Vec<(u8, &[u8])> {
    let mut found = Vec::new();
    let mut rest = data;
    while rest.len() >= 2 {
        let length = usize::from(rest[1]);
        if length < 2 || length > rest.len() {
            break;
        }
        found.push((rest[0], &rest[2..length]));
        rest = &rest[length..];
    }
    found
}

/// An option, written.
fn option(kind: u8, value: &[u8]) -> Vec<u8> {
    let mut written = vec![kind, u8::try_from(value.len() + 2).unwrap_or(u8::MAX)];
    written.extend(value);
    written
}

fn ip_option(kind: u8, address: [u8; 4]) -> Vec<u8> {
    option(kind, &address)
}

/// What a PAP request says: the account and the password.
fn pap(data: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let account_length = usize::from(*data.first()?);
    let account = data.get(1..1 + account_length)?.to_vec();
    let password_length = usize::from(*data.get(1 + account_length)?);
    let start = 2 + account_length;
    let password = data.get(start..start + password_length)?.to_vec();
    Some((account, password))
}

/// Our LCP request: PAP, and a magic number.
fn lcp_request() -> Vec<u8> {
    let mut data = option(3, &PAP.to_be_bytes());
    data.extend(option(5, &MAGIC));
    data
}

fn discovery_frame(to: [u8; 6], code: u8, session: u16, tags: &[(u16, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    for (kind, value) in tags {
        body.extend(kind.to_be_bytes());
        body.extend(u16::try_from(value.len()).unwrap_or(u16::MAX).to_be_bytes());
        body.extend(*value);
    }
    frame(to, DISCOVERY, code, session, &body)
}

fn session_frame(to: [u8; 6], protocol: u16, code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    let mut ppp = protocol.to_be_bytes().to_vec();
    ppp.push(code);
    ppp.push(id);
    ppp.extend(
        u16::try_from(data.len() + 4)
            .unwrap_or(u16::MAX)
            .to_be_bytes(),
    );
    ppp.extend(data);
    frame(to, SESSION_STAGE, 0, SESSION, &ppp)
}

fn frame(to: [u8; 6], ethertype: u16, code: u8, session: u16, body: &[u8]) -> Vec<u8> {
    let mut frame = to.to_vec();
    frame.extend(OURS);
    frame.extend(ethertype.to_be_bytes());
    frame.extend([0x11, code]);
    frame.extend(session.to_be_bytes());
    frame.extend(u16::try_from(body.len()).unwrap_or(u16::MAX).to_be_bytes());
    frame.extend(body);
    frame
}

#[cfg(test)]
mod tests {
    use super::*;

    const MACHINE: [u8; 6] = [0x52, 0x54, 0x00, 0x00, 0x03, 0x01];

    fn provider() -> Provider {
        Provider::new("atomos", "the ISP's password", Seen::default())
    }

    /// A frame as the machine sends it.
    fn from_machine(ethertype: u16, code: u8, session: u16, body: &[u8]) -> Vec<u8> {
        let mut sent = frame(MACHINE, ethertype, code, session, body);
        // From the machine, to us: the addresses the other way round.
        sent[..6].copy_from_slice(&OURS);
        sent[6..12].copy_from_slice(&MACHINE);
        sent
    }

    fn ppp(protocol: u16, code: u8, id: u8, data: &[u8]) -> Vec<u8> {
        let mut packet = protocol.to_be_bytes().to_vec();
        packet.extend([code, id]);
        packet.extend(u16::try_from(data.len() + 4).unwrap_or(0).to_be_bytes());
        packet.extend(data);
        from_machine(SESSION_STAGE, 0, SESSION, &packet)
    }

    /// The PPP control packets among `frames`: protocol, code, identifier,
    /// data.
    fn controls(frames: &[Vec<u8>]) -> Vec<(u16, u8, u8, Vec<u8>)> {
        frames
            .iter()
            .filter_map(|frame| {
                let (_, ethertype, payload) = ethernet(frame)?;
                assert_eq!(&frame[..6], &MACHINE, "to the machine");
                (ethertype == SESSION_STAGE).then_some(())?;
                let (_, session, packet) = header(payload)?;
                assert_eq!(session, SESSION);
                let (protocol, code, id, data) = control(packet)?;
                Some((protocol, code, id, data.to_vec()))
            })
            .collect()
    }

    #[test]
    fn discovery_offers_and_confirms_one_session_echoing_what_the_machine_sent() {
        let mut provider = provider();
        let tags = [(SERVICE_NAME, &b""[..]), (HOST_UNIQ, &b"\x01\x02"[..])];
        let mut body = Vec::new();
        for (kind, value) in tags {
            body.extend(kind.to_be_bytes());
            body.extend(u16::try_from(value.len()).unwrap_or(0).to_be_bytes());
            body.extend(value);
        }
        let offer = provider.answer(&from_machine(DISCOVERY, PADI, 0, &body));
        assert_eq!(offer.len(), 1);
        let (_, ethertype, payload) = ethernet(&offer[0]).expect("a frame");
        assert_eq!(ethertype, DISCOVERY);
        let (code, session, tags) = pppoe(payload).expect("a discovery packet");
        assert_eq!((code, session), (PADO, 0));
        assert!(tags.contains(&(AC_NAME, &b"atomos-test"[..])), "{tags:?}");
        assert!(tags.contains(&(SERVICE_NAME, &b""[..])), "{tags:?}");
        assert!(tags.contains(&(HOST_UNIQ, &b"\x01\x02"[..])), "{tags:?}");

        let confirmed = provider.answer(&from_machine(DISCOVERY, PADR, 0, &body));
        let (_, _, payload) = ethernet(&confirmed[0]).expect("a frame");
        let (code, session, tags) = pppoe(payload).expect("a discovery packet");
        assert_eq!((code, session), (PADS, SESSION));
        assert!(tags.contains(&(HOST_UNIQ, &b"\x01\x02"[..])), "{tags:?}");
        assert_eq!(provider.seen.lock().map_or(0, |seen| seen.len()), 2);
    }

    #[test]
    fn a_session_comes_up_with_the_password_it_was_told_and_no_other() {
        let mut provider = provider();
        // LCP: the machine's options taken as they are, ours -- PAP -- asked
        // for with them, and again until the machine takes it.
        let request = [option(1, &1492_u16.to_be_bytes()), option(5, b"mmmm")].concat();
        let answered = controls(&provider.answer(&ppp(LCP, CONFIGURE_REQUEST, 7, &request)));
        assert_eq!(answered[0], (LCP, CONFIGURE_ACK, 7, request.clone()));
        assert_eq!((answered[1].0, answered[1].1), (LCP, CONFIGURE_REQUEST));
        assert_eq!(
            options(&answered[1].3),
            [(3, &PAP.to_be_bytes()[..]), (5, &MAGIC[..])]
        );
        assert_eq!(
            controls(&provider.answer(&ppp(LCP, CONFIGURE_REQUEST, 8, &request))).len(),
            2,
            "asked again, not yet taken"
        );
        assert_eq!(
            provider
                .answer(&ppp(LCP, CONFIGURE_ACK, answered[1].2, &answered[1].3))
                .len(),
            0
        );
        assert_eq!(
            controls(&provider.answer(&ppp(LCP, CONFIGURE_REQUEST, 9, &request))).len(),
            1,
            "taken: not asked again"
        );

        // PAP: the account and the password, each after its length.
        let pap_request = |account: &[u8], password: &[u8]| {
            let mut data = vec![u8::try_from(account.len()).unwrap_or(0)];
            data.extend(account);
            data.push(u8::try_from(password.len()).unwrap_or(0));
            data.extend(password);
            ppp(PAP, 1, 3, &data)
        };
        let refused = controls(&provider.answer(&pap_request(b"atomos", b"not it")));
        assert_eq!((refused[0].0, refused[0].1), (PAP, 3), "a wrong password");
        let refused = controls(&provider.answer(&pap_request(b"someone", b"the ISP's password")));
        assert_eq!((refused[0].0, refused[0].1), (PAP, 3), "a wrong account");
        let accepted = controls(&provider.answer(&pap_request(b"atomos", b"the ISP's password")));
        assert_eq!((accepted[0].0, accepted[0].1), (PAP, 2));
        assert_eq!((accepted[1].0, accepted[1].1), (IPCP, CONFIGURE_REQUEST));
        assert_eq!(options(&accepted[1].3), [(3, &SERVER[..])]);

        // IPCP: the address and the name servers as they are to be, anything
        // else refused, and what is right taken.
        let asked = [
            ip_option(3, [0; 4]),
            ip_option(129, [0; 4]),
            ip_option(131, [0; 4]),
        ]
        .concat();
        let corrected = controls(&provider.answer(&ppp(IPCP, CONFIGURE_REQUEST, 4, &asked)));
        assert_eq!(corrected[0].1, CONFIGURE_NAK);
        assert_eq!(
            options(&corrected[0].3),
            [(3, &CLIENT[..]), (129, &SERVER[..]), (131, &SERVER[..])]
        );
        let compressed = [ip_option(3, CLIENT), option(2, &[0x00, 0x2d, 0x0f, 0x01])].concat();
        let rejected = controls(&provider.answer(&ppp(IPCP, CONFIGURE_REQUEST, 5, &compressed)));
        assert_eq!(rejected[0].1, CONFIGURE_REJECT);
        assert_eq!(
            options(&rejected[0].3),
            [(2, &[0x00, 0x2d, 0x0f, 0x01][..])]
        );
        let right = [
            ip_option(3, CLIENT),
            ip_option(129, SERVER),
            ip_option(131, SERVER),
        ]
        .concat();
        let taken = controls(&provider.answer(&ppp(IPCP, CONFIGURE_REQUEST, 6, &right)));
        assert_eq!(taken[0], (IPCP, CONFIGURE_ACK, 6, right));
        let seen = provider
            .seen
            .lock()
            .map(|seen| seen.clone())
            .unwrap_or_default();
        assert!(seen.contains(&"PAP accepted".to_owned()), "{seen:?}");
        assert!(seen.contains(&"IPCP up".to_owned()), "{seen:?}");
        assert!(
            seen.iter().all(|line| !line.contains("the ISP's password")),
            "what it saw never says the password: {seen:?}"
        );
    }

    #[test]
    fn echoes_are_answered_and_other_protocols_rejected() {
        let mut provider = provider();
        let echoed = controls(&provider.answer(&ppp(LCP, ECHO_REQUEST, 11, b"mmmmdata")));
        assert_eq!(
            echoed[0],
            (LCP, ECHO_REPLY, 11, [&MAGIC[..], b"data"].concat())
        );
        let ipv6 =
            controls(&provider.answer(&ppp(0x8057, CONFIGURE_REQUEST, 1, b"\x01\x0a12345678")));
        assert_eq!((ipv6[0].0, ipv6[0].1), (LCP, PROTOCOL_REJECT));
        assert_eq!(&ipv6[0].3[..2], &0x8057_u16.to_be_bytes());
        let ended = controls(&provider.answer(&ppp(LCP, TERMINATE_REQUEST, 12, b"")));
        assert_eq!(ended[0], (LCP, TERMINATE_ACK, 12, Vec::new()));
        // Not ours at all: nothing.
        assert_eq!(provider.answer(&[0; 10]).len(), 0);
        assert_eq!(provider.answer(&from_machine(0x0800, 0, 0, b"")).len(), 0);
        assert_eq!(
            provider
                .answer(&from_machine(SESSION_STAGE, 0, 9, b"\xc0\x21"))
                .len(),
            0
        );
    }
}
