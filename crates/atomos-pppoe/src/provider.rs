// SPDX-License-Identifier: Apache-2.0

//! The provider's side of one session, frame by frame: discovery, LCP, PAP and
//! IPCP until the session is up, and then the IP it carries.

use std::sync::PoisonError;

use secrecy::{ExposeSecret as _, SecretBox};

use crate::frame::{
    control, control_packet, ethernet, ethernet_frame, header, option, options, pap, pppoe,
    pppoe_packet, tags,
};
use crate::{BEYOND, MACHINE, PROVIDER, Seen};

/// The concentrator's own hardware address on the machine's wire: locally
/// administered.
pub(crate) const OURS: [u8; 6] = [0x52, 0x54, 0x00, 0x00, 0x0f, 0x01];

/// The one session it runs.
pub(crate) const SESSION: u16 = 0x0001;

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
/// IPv4, carried in the session once IPCP is up.
const IP: u16 = 0x0021;
const CONFIGURE_REQUEST: u8 = 1;
const CONFIGURE_ACK: u8 = 2;
const CONFIGURE_NAK: u8 = 3;
const CONFIGURE_REJECT: u8 = 4;
const TERMINATE_REQUEST: u8 = 5;
const TERMINATE_ACK: u8 = 6;
const PROTOCOL_REJECT: u8 = 8;
const ECHO_REQUEST: u8 = 9;
const ECHO_REPLY: u8 = 10;

/// What the provider sends where: a frame to the machine, or an IP packet the
/// session carried, for the world beyond.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Out {
    Machine(Vec<u8>),
    Beyond(Vec<u8>),
}

/// The provider's side of one session.
pub(crate) struct Provider {
    account: Vec<u8>,
    password: SecretBox<[u8]>,
    seen: Seen,
    /// The machine's card, once it asked for the session.
    machine: Option<[u8; 6]>,
    /// Whether the machine took our LCP request: PAP, and our magic.
    taken: bool,
    /// Whether IPCP is up: the session carries IP.
    up: bool,
    /// The identifier of the next request of ours.
    next: u8,
}

impl Provider {
    pub(crate) fn new(account: &str, password: SecretBox<[u8]>, seen: Seen) -> Self {
        Self {
            account: account.as_bytes().to_vec(),
            password,
            seen,
            machine: None,
            taken: false,
            up: false,
            next: 1,
        }
    }

    fn saw(&self, what: String) {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(what);
    }

    /// What answers `frame`: nothing, where it is not one of ours.
    pub(crate) fn answer(&mut self, frame: &[u8]) -> Vec<Out> {
        let Some((source, ethertype, payload)) = ethernet(frame) else {
            return Vec::new();
        };
        match ethertype {
            DISCOVERY => self
                .discovery(source, payload)
                .into_iter()
                .map(Out::Machine)
                .collect(),
            SESSION_STAGE => self.session(source, payload),
            _ => Vec::new(),
        }
    }

    /// An IP packet from the world beyond, as the session carries it to the
    /// machine: none while the session is not up.
    pub(crate) fn carried(&self, packet: &[u8]) -> Option<Vec<u8>> {
        let machine = self.machine.filter(|_| self.up)?;
        let mut ppp = IP.to_be_bytes().to_vec();
        ppp.extend(packet);
        Some(session_frame(machine, &ppp))
    }

    fn discovery(&mut self, source: [u8; 6], payload: &[u8]) -> Vec<Vec<u8>> {
        let Some((code, _session, asked)) = pppoe(payload) else {
            return Vec::new();
        };
        // The service asked for and the client's own tag, echoed as asked.
        let echoed: Vec<(u16, &[u8])> = asked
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
                self.machine = Some(source);
                self.taken = false;
                self.up = false;
                vec![discovery_frame(source, PADS, SESSION, &echoed)]
            }
            PADT => {
                self.saw("PADT".to_owned());
                self.up = false;
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn session(&mut self, source: [u8; 6], payload: &[u8]) -> Vec<Out> {
        let Some((0, SESSION, ppp)) = header(payload) else {
            return Vec::new();
        };
        if ppp.get(..2) == Some(&IP.to_be_bytes()[..]) {
            return if self.up && self.machine == Some(source) {
                vec![Out::Beyond(ppp[2..].to_vec())]
            } else {
                Vec::new()
            };
        }
        let Some((protocol, code, id, data)) = control(ppp) else {
            return Vec::new();
        };
        let to = |frame: Vec<u8>| Out::Machine(frame);
        match (protocol, code) {
            (LCP, CONFIGURE_REQUEST) => {
                self.saw("LCP request".to_owned());
                let mut answer = vec![to(control_frame(source, LCP, CONFIGURE_ACK, id, data))];
                // Ours with it, and again while the machine has not taken
                // it: PAP is how it is to prove who it is.
                if !self.taken {
                    answer.push(to(self.ours(
                        source,
                        LCP,
                        CONFIGURE_REQUEST,
                        &lcp_request(),
                    )));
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
                vec![to(control_frame(source, LCP, ECHO_REPLY, id, &reply))]
            }
            (LCP, TERMINATE_REQUEST) => {
                self.saw("LCP terminated".to_owned());
                self.up = false;
                vec![to(control_frame(source, LCP, TERMINATE_ACK, id, &[]))]
            }
            (PAP, 1) => self.pap(source, id, data),
            (IPCP, CONFIGURE_REQUEST) => vec![to(self.ipcp(source, id, data))],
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
                vec![to(control_frame(
                    source,
                    LCP,
                    PROTOCOL_REJECT,
                    id,
                    &rejected,
                ))]
            }
        }
    }

    /// The answer to the machine's PAP request: in, with the account and the
    /// password it was told, and out with anything else.
    fn pap(&mut self, source: [u8; 6], id: u8, data: &[u8]) -> Vec<Out> {
        let (account, password) = pap(data).unwrap_or_default();
        if account == self.account.as_slice() && password == self.password.expose_secret() {
            self.saw("PAP accepted".to_owned());
            vec![
                Out::Machine(control_frame(source, PAP, 2, id, b"\x07welcome")),
                Out::Machine(self.ours(source, IPCP, CONFIGURE_REQUEST, &ip_option(3, PROVIDER))),
            ]
        } else {
            self.saw(format!(
                "PAP refused: account {:?}, a password of {} bytes",
                String::from_utf8_lossy(account),
                password.len()
            ));
            vec![Out::Machine(control_frame(
                source,
                PAP,
                3,
                id,
                b"\x05wrong",
            ))]
        }
    }

    /// The answer to the machine's IPCP request: its address and the name
    /// servers' as they are to be -- the world beyond's -- every other option
    /// refused.
    fn ipcp(&mut self, source: [u8; 6], id: u8, data: &[u8]) -> Vec<u8> {
        let mut wrong = Vec::new();
        let mut unknown = Vec::new();
        for (kind, value) in options(data) {
            let wanted = match kind {
                3 => MACHINE,
                129 | 131 => BEYOND,
                _ => {
                    unknown.extend(option(kind, value));
                    continue;
                }
            };
            if value != wanted.octets() {
                wrong.extend(ip_option(kind, wanted));
            }
        }
        if !unknown.is_empty() {
            return control_frame(source, IPCP, CONFIGURE_REJECT, id, &unknown);
        }
        if !wrong.is_empty() {
            return control_frame(source, IPCP, CONFIGURE_NAK, id, &wrong);
        }
        self.saw("IPCP up".to_owned());
        self.up = true;
        control_frame(source, IPCP, CONFIGURE_ACK, id, data)
    }

    /// A request of ours, with the next identifier.
    fn ours(&mut self, peer: [u8; 6], protocol: u16, code: u8, data: &[u8]) -> Vec<u8> {
        let id = self.take();
        control_frame(peer, protocol, code, id, data)
    }

    fn take(&mut self) -> u8 {
        let id = self.next;
        self.next = self.next.wrapping_add(1);
        id
    }
}

/// Our LCP request: PAP, and a magic number.
fn lcp_request() -> Vec<u8> {
    let mut data = option(3, &PAP.to_be_bytes());
    data.extend(option(5, &MAGIC));
    data
}

fn ip_option(kind: u8, address: std::net::Ipv4Addr) -> Vec<u8> {
    option(kind, &address.octets())
}

fn discovery_frame(to: [u8; 6], code: u8, session: u16, answer: &[(u16, &[u8])]) -> Vec<u8> {
    ethernet_frame(
        to,
        OURS,
        DISCOVERY,
        &pppoe_packet(code, session, &tags(answer)),
    )
}

/// A control packet in the session.
fn control_frame(to: [u8; 6], protocol: u16, code: u8, id: u8, data: &[u8]) -> Vec<u8> {
    session_frame(to, &control_packet(protocol, code, id, data))
}

/// A PPP packet in the session.
fn session_frame(to: [u8; 6], ppp: &[u8]) -> Vec<u8> {
    ethernet_frame(to, OURS, SESSION_STAGE, &pppoe_packet(0, SESSION, ppp))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CARD: [u8; 6] = [0x52, 0x54, 0x00, 0x00, 0x03, 0x01];

    fn provider() -> Provider {
        Provider::new(
            "atomos",
            SecretBox::new(Box::from(&b"the ISP's password"[..])),
            Seen::default(),
        )
    }

    /// A frame as the machine sends it.
    fn from_machine(ethertype: u16, code: u8, session: u16, body: &[u8]) -> Vec<u8> {
        ethernet_frame(OURS, CARD, ethertype, &pppoe_packet(code, session, body))
    }

    fn ppp(protocol: u16, code: u8, id: u8, data: &[u8]) -> Vec<u8> {
        from_machine(
            SESSION_STAGE,
            0,
            SESSION,
            &control_packet(protocol, code, id, data),
        )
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

    /// The PPP control packets among `frames`: protocol, code, identifier,
    /// data.
    fn controls(out: Vec<Out>) -> Vec<(u16, u8, u8, Vec<u8>)> {
        to_machine(out)
            .iter()
            .filter_map(|frame| {
                let (_, ethertype, payload) = ethernet(frame)?;
                assert_eq!(&frame[..6], &CARD, "to the machine");
                (ethertype == SESSION_STAGE).then_some(())?;
                let (_, session, packet) = header(payload)?;
                assert_eq!(session, SESSION);
                let (protocol, code, id, data) = control(packet)?;
                Some((protocol, code, id, data.to_vec()))
            })
            .collect()
    }

    fn pap_request(account: &[u8], password: &[u8]) -> Vec<u8> {
        let mut data = vec![u8::try_from(account.len()).unwrap_or(0)];
        data.extend(account);
        data.push(u8::try_from(password.len()).unwrap_or(0));
        data.extend(password);
        ppp(PAP, 1, 3, &data)
    }

    /// A provider whose session with the machine is up.
    fn up() -> Provider {
        let mut provider = provider();
        let _ = provider.answer(&from_machine(DISCOVERY, PADR, 0, &[]));
        let _ = provider.answer(&pap_request(b"atomos", b"the ISP's password"));
        let right = [
            ip_option(3, MACHINE),
            ip_option(129, BEYOND),
            ip_option(131, BEYOND),
        ]
        .concat();
        let _ = provider.answer(&ppp(IPCP, CONFIGURE_REQUEST, 6, &right));
        provider
    }

    #[test]
    fn discovery_offers_and_confirms_one_session_echoing_what_the_machine_sent() {
        let mut provider = provider();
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
        assert_eq!(provider.seen.lock().map_or(0, |seen| seen.len()), 2);
    }

    #[test]
    fn a_session_comes_up_with_the_password_it_was_told_and_no_other() {
        let mut provider = provider();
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
            0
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
        let right = [
            ip_option(3, MACHINE),
            ip_option(129, BEYOND),
            ip_option(131, BEYOND),
        ]
        .concat();
        let taken = controls(provider.answer(&ppp(IPCP, CONFIGURE_REQUEST, 6, &right)));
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
    fn once_up_the_session_carries_ip_both_ways_and_not_before() {
        let packet = b"\x45an IPv4 packet";
        let mut ip = IP.to_be_bytes().to_vec();
        ip.extend(packet);
        let carried = from_machine(SESSION_STAGE, 0, SESSION, &ip);
        // Not before IPCP is up: nothing goes anywhere.
        let mut early = provider();
        let _ = early.answer(&from_machine(DISCOVERY, PADR, 0, &[]));
        assert_eq!(early.answer(&carried), []);
        assert_eq!(early.carried(packet), None);

        let mut provider = up();
        assert_eq!(provider.answer(&carried), [Out::Beyond(packet.to_vec())]);
        let back = provider.carried(packet).expect("into the session");
        let (_, ethertype, payload) = ethernet(&back).expect("a frame");
        assert_eq!((&back[..6], ethertype), (&CARD[..], SESSION_STAGE));
        let (code, session, ppp) = header(payload).expect("a session packet");
        assert_eq!((code, session), (0, SESSION));
        assert_eq!(&ppp[..2], &IP.to_be_bytes());
        assert_eq!(&ppp[2..], packet);

        // Ended: nothing more, either way.
        let _ = provider.answer(&from_machine(DISCOVERY, PADT, SESSION, &[]));
        assert_eq!(provider.answer(&carried), []);
        assert_eq!(provider.carried(packet), None);
    }

    #[test]
    fn echoes_are_answered_and_other_protocols_rejected() {
        let mut provider = provider();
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
}
