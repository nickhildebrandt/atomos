// SPDX-License-Identifier: Apache-2.0

//! What the client's tests share: randomness that is the same every run, the
//! settings a client dials with, a harness that feeds it events and keeps
//! what it said and armed, the frames an access concentrator sends, and a
//! driver that runs a client over a wire of real frames, in real time.

pub(crate) mod driver;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::time::Duration;

use atomos_network_plan::Authentication;
use atomos_network_pppoe::{
    Action, Client, Established, Event, Fact, Failure, LeftBehind, Randomness, Settings, Timer,
    Watch,
};
use atomos_packet::ethernet::{self, Address};
use atomos_pppoe::discovery::{self, Code, Tag, tag};
use atomos_pppoe::ppp::control::{Code as ControlCode, code};
use atomos_pppoe::ppp::protocol::{CHAP, IPCP};
use atomos_pppoe::ppp::{self, Protocol, chap, control, options};
use atomos_pppoe::session;
use atomos_syscall_process::random::Seeded;

/// The client's card.
pub(crate) const HOST: Address = [0x52, 0x54, 0x00, 0x00, 0x03, 0x01];

/// The concentrator's card.
pub(crate) const AC: Address = [0x52, 0x54, 0x00, 0x00, 0x0f, 0x01];

/// Another concentrator on the segment.
pub(crate) const ROGUE: Address = [0x52, 0x54, 0x00, 0x00, 0x0f, 0x66];

/// The account and its password.
pub(crate) const ACCOUNT: &[u8] = b"atomos";
pub(crate) const PASSWORD: &[u8] = b"the ISP's password";

/// The session the concentrator confirms.
pub(crate) const SESSION: session::Id = session::Id::fixed::<0x0042>();

/// How long the watch waits for traffic before an Echo-Request.
pub(crate) fn interval() -> Duration {
    Duration::from_secs(30)
}

/// Randomness the same every run: the workspace's one seeded stream, eight
/// bytes a draw.
#[derive(Debug, Clone)]
pub(crate) struct SeededRandomness(Seeded);

impl SeededRandomness {
    /// From `seed`.
    pub(crate) fn new(seed: u64) -> Self {
        Self(Seeded::new(seed))
    }
}

impl Randomness for SeededRandomness {
    fn fill(&mut self, bytes: &mut [u8]) {
        for chunk in bytes.chunks_mut(8) {
            for (byte, drawn) in chunk.iter_mut().zip(self.0.draw().to_be_bytes()) {
                *byte = drawn;
            }
        }
    }
}

/// The settings a client dials with: PAP refused, no larger payload.
pub(crate) fn settings() -> Settings {
    Settings {
        hardware: HOST,
        service: Vec::new(),
        concentrator: None,
        preferred: None,
        left_behind: None,
        larger_payload: false,
        account: ACCOUNT.to_vec(),
        password: atomos_secret::bytes(PASSWORD),
        authentication: Authentication::Chap,
        watch: Watch {
            interval: interval(),
            failures: 3,
        },
    }
}

/// A session left behind, for settings that end one.
pub(crate) fn left_behind() -> LeftBehind {
    LeftBehind {
        session: session::Id::fixed::<0x77>(),
        concentrator: AC,
    }
}

/// A discovery packet the client sent: its destination, code, session and
/// tags.
pub(crate) type Sent = (Address, Code, u16, Vec<(u16, Vec<u8>)>);

/// A client fed events, and what it did: the frames and packets it sent,
/// the timers it has armed, the facts it reported.
pub(crate) struct Harness {
    pub(crate) client: Client,
    /// What each step draws from.
    pub(crate) random: SeededRandomness,
    pub(crate) discovery: Vec<Vec<u8>>,
    pub(crate) ppp: Vec<Vec<u8>>,
    pub(crate) armed: BTreeMap<String, (Timer, Duration)>,
    pub(crate) facts: Vec<Fact>,
    /// Every action as `Debug` prints it: what a failing test or a
    /// driver's log would show.
    pub(crate) printed: String,
    /// The driver's clock: moved on by each timer fired, as long as it was
    /// armed for, and by [`Harness::wait`].
    pub(crate) now: Duration,
}

impl Harness {
    /// A client of `settings`, not started.
    pub(crate) fn new(settings: Settings) -> Self {
        Self {
            client: Client::new(settings).expect("settings a client takes"),
            random: SeededRandomness::new(7),
            discovery: Vec::new(),
            ppp: Vec::new(),
            armed: BTreeMap::new(),
            facts: Vec::new(),
            printed: String::new(),
            now: Duration::ZERO,
        }
    }

    /// The clock moved on by `period`.
    pub(crate) fn wait(&mut self, period: Duration) {
        self.now += period;
    }

    /// `event`, fed: what it did kept, and the actions returned.
    pub(crate) fn feed(&mut self, event: Event<'_>) -> Vec<Action> {
        let actions = self.client.step(self.now, event, &mut self.random);
        self.record(actions)
    }

    /// The session `established` resumed: what it did kept, and the
    /// actions returned.
    pub(crate) fn resume(&mut self, established: Established) -> Vec<Action> {
        let actions = self.client.resume(self.now, established, &mut self.random);
        self.record(actions)
    }

    /// What `actions` did, kept; and they, returned.
    fn record(&mut self, actions: Vec<Action>) -> Vec<Action> {
        write!(self.printed, "{actions:?}").expect("a string takes what is written");
        for action in &actions {
            match action {
                Action::SendDiscovery(frame) => self.discovery.push(frame.clone()),
                Action::SendPpp(packet) => self.ppp.push(packet.bytes().to_vec()),
                Action::Arm(timer, after) => {
                    self.armed.insert(format!("{timer:?}"), (*timer, *after));
                }
                Action::Disarm(timer) => {
                    self.armed.remove(&format!("{timer:?}"));
                }
                Action::Report(fact) => self.facts.push(fact.clone()),
            }
        }
        actions
    }

    /// `timer` expired, where it is armed: whether it was.
    pub(crate) fn fire(&mut self, timer: Timer) -> bool {
        let Some((_, after)) = self.armed.remove(&format!("{timer:?}")) else {
            return false;
        };
        self.now += after;
        if timer == Timer::Echo {
            self.feed(Event::EchoDue {
                received_idle: Duration::MAX,
            });
        } else {
            self.feed(Event::Expired(timer));
        }
        true
    }

    /// How long `timer` is armed for.
    pub(crate) fn armed_for(&self, timer: Timer) -> Option<Duration> {
        self.armed
            .get(&format!("{timer:?}"))
            .map(|(_, after)| *after)
    }

    /// A frame of the discovery socket.
    pub(crate) fn discovered(&mut self, frame: &[u8]) -> Vec<Action> {
        self.feed(Event::Discovery(frame))
    }

    /// A PPP control packet of `protocol` from the concentrator.
    pub(crate) fn control(
        &mut self,
        protocol: Protocol,
        code: ControlCode,
        identifier: u8,
        data: &[u8],
    ) -> Vec<Action> {
        let packet = ppp::write(protocol, &control::write(code, identifier, data));
        self.feed(Event::Ppp(&packet))
    }

    /// The control packets of `protocol` the client sent since `from`:
    /// code, identifier, data.
    pub(crate) fn sent(&self, protocol: Protocol, from: usize) -> Vec<(ControlCode, u8, Vec<u8>)> {
        self.ppp[from..]
            .iter()
            .filter_map(|packet| {
                let read = ppp::read(packet).expect("a PPP packet");
                (read.protocol == protocol).then_some(())?;
                let packet = control::read(read.information).expect("a control packet");
                Some((packet.code, packet.identifier, packet.data.to_vec()))
            })
            .collect()
    }

    /// The last control packet of `protocol` the client sent.
    pub(crate) fn last(&self, protocol: Protocol) -> (ControlCode, u8, Vec<u8>) {
        self.sent(protocol, 0)
            .pop()
            .expect("a packet of the protocol")
    }

    /// The discovery packets it sent: destination, code, tags.
    pub(crate) fn discovery_sent(&self) -> Vec<Sent> {
        self.discovery
            .iter()
            .map(|frame| {
                let read = ethernet::read(frame).expect("a frame");
                assert_eq!(read.source, HOST, "from our card");
                assert_eq!(read.ethertype, ethernet::PPPOE_DISCOVERY);
                let packet = discovery::read(read.payload).expect("a discovery packet");
                let tags = packet
                    .tags
                    .iter()
                    .map(|tag| (tag.kind, tag.value.to_vec()))
                    .collect();
                (read.destination, packet.code, packet.session, tags)
            })
            .collect()
    }

    /// The Host-Uniq of the last PADI or PADR.
    pub(crate) fn host_uniq(&self) -> Vec<u8> {
        let (_, _, _, tags) = self.discovery_sent().pop().expect("a PADI");
        tags.into_iter()
            .find(|(kind, _)| *kind == tag::HOST_UNIQ)
            .map(|(_, value)| value)
            .expect("a Host-Uniq")
    }

    /// The failure the last session ended with, and its redial.
    pub(crate) fn ended(&self) -> Option<(Failure, Option<Duration>)> {
        self.facts.iter().rev().find_map(|fact| match fact {
            Fact::Ended {
                failure, redial, ..
            } => Some((failure.clone(), *redial)),
            _ => None,
        })
    }

    /// A session brought up to the authentication phase: discovery by `AC`,
    /// LCP agreed with the concentrator asking for `method` (its option's
    /// value; none for no authentication).
    pub(crate) fn established(settings: Settings, method: Option<&[u8]>) -> Self {
        let mut harness = Self::confirmed(settings);
        harness.lcp_open(method);
        harness
    }

    /// A session `AC` confirmed, LCP's first request sent.
    pub(crate) fn confirmed(settings: Settings) -> Self {
        let mut harness = Self::new(settings);
        harness.feed(Event::Start);
        let uniq = harness.host_uniq();
        harness.discovered(&offer(AC, &uniq, &[]));
        assert!(harness.fire(Timer::Offers));
        let uniq = harness.host_uniq();
        harness.discovered(&confirmation(AC, SESSION.get(), &uniq, &[]));
        harness
    }

    /// LCP brought to Opened: the client's request acknowledged and the
    /// concentrator's, asking for `method`, sent.
    pub(crate) fn lcp_open(&mut self, method: Option<&[u8]>) {
        let (_, identifier, data) = self.last(ppp::protocol::LCP);
        self.control(
            ppp::protocol::LCP,
            control::code::CONFIGURE_ACK,
            identifier,
            &data,
        );
        let mut request = option_written(5, b"ATOM");
        if let Some(method) = method {
            request.extend(option_written(3, method));
        }
        self.control(
            ppp::protocol::LCP,
            control::code::CONFIGURE_REQUEST,
            0x40,
            &request,
        );
    }
}

/// A frame of the concentrator `from` to our card in discovery.
pub(crate) fn from_concentrator(
    from: Address,
    code: Code,
    session: u16,
    tags: &[Tag<'_>],
) -> Vec<u8> {
    ethernet::write(
        HOST,
        from,
        ethernet::PPPOE_DISCOVERY,
        &discovery::write(code, session, tags),
    )
}

/// A PADO from `from`, echoing `uniq`, with its name and `more`.
pub(crate) fn offer(from: Address, uniq: &[u8], more: &[Tag<'_>]) -> Vec<u8> {
    let mut tags = vec![
        Tag {
            kind: tag::AC_NAME,
            value: b"BNG-1",
        },
        Tag {
            kind: tag::SERVICE_NAME,
            value: b"",
        },
        Tag {
            kind: tag::HOST_UNIQ,
            value: uniq,
        },
    ];
    tags.extend_from_slice(more);
    from_concentrator(from, Code::Offer, 0, &tags)
}

/// A PADS from `from` of `session`, echoing `uniq`, with `more`.
pub(crate) fn confirmation(from: Address, session: u16, uniq: &[u8], more: &[Tag<'_>]) -> Vec<u8> {
    let mut tags = vec![
        Tag {
            kind: tag::SERVICE_NAME,
            value: b"",
        },
        Tag {
            kind: tag::HOST_UNIQ,
            value: uniq,
        },
    ];
    tags.extend_from_slice(more);
    from_concentrator(from, Code::Confirmation, session, &tags)
}

/// A PADT from `from` of `session`.
pub(crate) fn termination(from: Address, session: u16) -> Vec<u8> {
    from_concentrator(from, Code::Termination, session, &[])
}

/// The configuration option `kind` with `value`, as the codec writes it: a
/// value of the test's own, which fits an option.
pub(crate) fn option_written(kind: u8, value: &[u8]) -> Vec<u8> {
    options::write(
        kind,
        options::Value::new(value).expect("a value that fits an option"),
    )
}

/// CHAP with MD5, PAP, MS-CHAPv1, MS-CHAPv2 and EAP as LCP names them.
pub(crate) const CHAP_MD5: &[u8] = &[0xc2, 0x23, 0x05];
pub(crate) const PAP_METHOD: &[u8] = &[0xc0, 0x23];
pub(crate) const MS_CHAP_V1: &[u8] = &[0xc2, 0x23, 0x80];
pub(crate) const MS_CHAP_V2: &[u8] = &[0xc2, 0x23, 0x81];
pub(crate) const EAP_METHOD: &[u8] = &[0xc2, 0x27];

/// The concentrator's request: its magic number and `more`.
pub(crate) fn concentrator_request(more: &[u8]) -> Vec<u8> {
    [option_written(5, b"ATOM"), more.to_vec()].concat()
}

/// Whether `duration` is `around`, spread by up to `percent` either way.
pub(crate) fn spread(duration: Duration, around: Duration, percent: u32) -> bool {
    duration >= around * (100 - percent) / 100 && duration <= around * (100 + percent) / 100
}

/// A session through CHAP to the network phase: the challenge answered and
/// the concentrator's Success taken.
pub(crate) fn authenticated() -> Harness {
    let mut harness = Harness::established(settings(), Some(CHAP_MD5));
    challenge(&mut harness, 0x21);
    harness.control(CHAP, chap::code::SUCCESS, 0x21, b"welcome");
    harness
}

/// A challenge of `identifier`, sent.
pub(crate) fn challenge(harness: &mut Harness, identifier: u8) -> [u8; 16] {
    let value = [identifier; 16];
    let data = chap::write(chap::Value::fixed(&value), chap::Name::fixed(b"BNG-1"));
    harness.control(CHAP, chap::code::CHALLENGE, identifier, &data);
    value
}

/// IPCP brought up: the concentrator's Nak of the address and the name
/// servers, its Ack, its request.
pub(crate) fn ipv4_up(harness: &mut Harness) {
    let (_, identifier, _) = harness.last(IPCP);
    let suggested = [
        option_written(3, &[203, 0, 113, 2]),
        option_written(129, &[198, 51, 100, 53]),
        option_written(131, &[198, 51, 100, 54]),
    ]
    .concat();
    harness.control(IPCP, code::CONFIGURE_NAK, identifier, &suggested);
    let (_, identifier, data) = harness.last(IPCP);
    assert_eq!(data, suggested, "asked as suggested");
    harness.control(IPCP, code::CONFIGURE_ACK, identifier, &data);
    harness.control(
        IPCP,
        code::CONFIGURE_REQUEST,
        0x50,
        &option_written(3, &[203, 0, 113, 1]),
    );
}

/// A control packet's bytes: code, identifier, length and `data`.
pub(crate) fn control_write(code: ControlCode, identifier: u8, data: &[u8]) -> Vec<u8> {
    atomos_pppoe::ppp::control::write(code, identifier, data)
}
