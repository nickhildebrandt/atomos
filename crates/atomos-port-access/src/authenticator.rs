// SPDX-License-Identifier: Apache-2.0

//! The authenticator of one port (decision 0433), as a state machine that
//! decides and does nothing: the program that runs it hands it what the
//! port heard, whether its link operates, what the server answered and
//! when, and does what it answers -- sends a PDU to a station, asks the
//! server, opens or closes the port to a station, wakes it.
//!
//! ## One session per station
//!
//! A port may carry several stations behind an unmanaged switch (research
//! network-isolation, section 3.2): each is authenticated on its own,
//! keyed by its address, and the port opens to it alone -- the kernel's
//! locked bridge port and the station's forwarding entry, written by the
//! machine's one writer of the bridge (M5.72). Each session is
//! authenticating, authenticated or held, with RFC 4137's backend in
//! pass-through beneath it: every EAP response goes to the server, every
//! request the server makes goes to the station, and the server's verdict
//! decides. After the port's own first Request/Identity to the PAE group
//! address, every PDU goes to the station's own address: with several
//! stations on a port, each conversation is the station's alone (a
//! departure from research network-isolation section 3.2's
//! `use_pae_group_addr`, decision 0433 item 3). The machine was not read
//! against IEEE 802.1X-2020; that reading is the program's precondition
//! (decision 0433).
//!
//! - **A station seen is asked.** The locked bridge port's notice of a
//!   source it does not know ([`Input::Seen`]) begins a session to that
//!   station at once, bounded as any newcomer is: the port's group request
//!   goes out only while it knows no station, and a supplicant that waits
//!   to be asked, or that stopped sending EAPOL-Start, is not left out
//!   beside an admitted one.
//!
//! - **Opened only by an Accept.** [`Output::Authorised`] follows an
//!   [`Answer::Accept`] of the session's own attempt and nothing else; an
//!   answer for an attempt that is no longer the session's is ignored.
//! - **The link lost is every station's logoff.** A port whose link stops
//!   operating closes to every station ([`Closure::LinkDown`]), so that a
//!   supplicant stopped while unplugged never leaves its port open.
//! - **The server lost.** An authentication the server does not answer
//!   within [`Timers::server`] fails and is held. A *re*authentication it
//!   does not answer keeps the station's port open and asks again after
//!   [`Timers::held`]: admitted sessions are kept while RADIUS is down, and
//!   nothing is ever opened without an Accept (research network-isolation,
//!   section 3.2: no fail-open VLAN).
//! - **Reauthentication** after [`Timers::reauthentication`], or after the
//!   Session-Timeout the Accept carried with Termination-Action
//!   RADIUS-Request; a Session-Timeout without it ends the session at that
//!   very time, whatever reauthentication is under way (RFC 3580's
//!   Session-Timeout and Termination-Action). An EAPOL-Start from an authenticated station
//!   reauthenticates it, the port open meanwhile.
//! - **A held failure stays held.** While a failure is held, the station's
//!   EAPOL-Start, EAPOL-Logoff and responses are disregarded: none of them
//!   cuts the hold short.
//! - **Every attempt the server was asked of ends once**, in exactly one
//!   of [`Output::Authorised`], [`Output::Failed`] and [`Output::Withdraw`],
//!   so that the program drops what it keeps for it.
//! - **A Disconnect** (RFC 5176) closes the port to the station and begins
//!   its authentication again at once: a wired supplicant hears nothing of
//!   a Disconnect, so the authenticator asks it, and a station whose
//!   standing changed is admitted again without a person.
//! - **Bounded.** A port holds at most [`Configuration::most_stations`]
//!   sessions; a new station takes the place of the oldest one not
//!   authorised, and finds none where every one is. A packet the server
//!   sends is at most [`EAP_LONGEST`] octets, an identity one to
//!   [`eap::IDENTITY_LONGEST`]; a station that stops answering is
//!   forgotten.
//!
//! ## Its times
//!
//! The defaults ([`Timers::default`]) are the machine's own (decision 0433
//! item 3): an EAP request retransmitted after one second, doubling, four
//! times -- the last unanswered 31 seconds after the first, as RFC 3748
//! section 4.3 leaves the schedule to the authenticator -- a server answer
//! awaited 30 seconds, a failure held 60 seconds, the port's own
//! Request/Identity repeated every 30 seconds while no station is known,
//! and a station reauthenticated every 3,600 seconds (the period
//! D-20261225-0427 set where a site answers its own ports, roadmap
//! M18.16). None was read against IEEE 802.1X-2020's timers.

use std::collections::BTreeMap;
use std::time::Duration;

use crate::eap::{self, Code};
use crate::eapol::{self, Kind, PAE_GROUP, Pdu, Station};

/// The most octets of an EAP packet the authenticator passes to a station:
/// an Ethernet frame's 1,500 octets of payload, less EAPOL's header. The
/// program asks the server for no larger ones (RADIUS's Framed-MTU).
pub const EAP_LONGEST: usize = 1500 - eapol::HEADER;

/// What a port's authenticator is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Configuration {
    /// Its times.
    pub timers: Timers,
    /// The most stations it keeps a session of at once.
    pub most_stations: usize,
}

impl Default for Configuration {
    /// The machine's times, and 32 stations: more than an unmanaged switch
    /// behind a port carries, few enough that a flood of forged addresses
    /// holds a bounded few kilobytes.
    fn default() -> Self {
        Self {
            timers: Timers::default(),
            most_stations: 32,
        }
    }
}

/// The times of a port's authenticator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timers {
    /// How long an EAP request to a station waits before it is sent again,
    /// doubled at each retransmission.
    pub retransmission: Duration,
    /// How many times a request is sent again before the station is said
    /// to be silent.
    pub retransmissions: u32,
    /// How long an answer of the server is awaited.
    pub server: Duration,
    /// How long a failed authentication is held before the station is asked
    /// again; and how long a reauthentication the server did not answer
    /// waits before it is tried again.
    pub held: Duration,
    /// How often the port's own Request/Identity goes to the PAE group
    /// address while no station is known.
    pub initiation: Duration,
    /// How long a station stays authenticated before it is asked again,
    /// where the server named no Session-Timeout.
    pub reauthentication: Duration,
    /// The least time a Session-Timeout with Termination-Action
    /// RADIUS-Request puts between reauthentications: a shorter one is
    /// raised to it, so that no server makes a station authenticate over
    /// and over. A Session-Timeout that ends the session is kept as given:
    /// it is the most service the server grants (RFC 3580's Session-Timeout).
    pub least_lifetime: Duration,
}

impl Default for Timers {
    fn default() -> Self {
        Self {
            retransmission: Duration::from_secs(1),
            retransmissions: 4,
            server: Duration::from_secs(30),
            held: Duration::from_secs(60),
            initiation: Duration::from_secs(30),
            reauthentication: Duration::from_secs(3600),
            least_lifetime: Duration::from_secs(60),
        }
    }
}

/// One authentication of a station: what a request to the server and its
/// answer are matched by. A new attempt makes every earlier one's answer
/// void.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Attempt(pub u64);

/// What the server answered an attempt's request: RFC 4137's AAA interface,
/// which the program speaks to RADIUS (RFC 3579).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// An Access-Challenge: the EAP request it carried, for the station
    /// (`aaaEapReq`).
    Challenge(Vec<u8>),
    /// An Access-Accept (`aaaSuccess`): the EAP Success it carried, if it
    /// carried one, and how long the session lasts.
    Accept {
        /// The EAP packet it carried.
        eap: Option<Vec<u8>>,
        /// How long the session lasts.
        lifetime: Lifetime,
    },
    /// An Access-Reject (`aaaFail`): the EAP Failure it carried, if any.
    Reject {
        /// The EAP packet it carried.
        eap: Option<Vec<u8>>,
    },
    /// No server could be asked: its connection failed or was refused
    /// before an answer (`aaaTimeout`, said at once).
    Unreachable,
}

/// How long an accepted session lasts (RFC 3580's Session-Timeout and
/// Termination-Action).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lifetime {
    /// The server named no Session-Timeout: the station is reauthenticated
    /// after [`Timers::reauthentication`].
    Configured,
    /// A Session-Timeout with Termination-Action RADIUS-Request: the
    /// station is reauthenticated after it.
    Reauthenticate(Duration),
    /// A Session-Timeout without Termination-Action RADIUS-Request: the
    /// session ends after it, reauthenticated meanwhile after
    /// [`Timers::reauthentication`] where it is longer.
    End(Duration),
}

/// What the authenticator is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Input<'a> {
    /// The port's link operates: it can carry frames (IEEE 802.1X's
    /// `portEnabled`).
    Enabled,
    /// The port's link stopped operating.
    Disabled,
    /// An EAPOL PDU heard on the port: the frame's source and its payload
    /// after the `EtherType`.
    Received {
        /// The frame's source.
        from: Station,
        /// Its payload.
        octets: &'a [u8],
    },
    /// The server answered the request of `attempt`.
    Answered {
        /// Whose.
        station: Station,
        /// Which attempt's.
        attempt: Attempt,
        /// What.
        answer: Answer,
    },
    /// The time it asked to be woken at came.
    Woken,
    /// The server asked the station's session ended (RFC 5176's
    /// Disconnect-Request).
    Disconnect(Station),
    /// The server asked the station authenticated again (RFC 5176's
    /// CoA-Request to reauthenticate).
    Reauthenticate(Station),
    /// A station was seen on the port's link by other than EAPOL -- the
    /// locked bridge port's notice of a source it does not know: a
    /// station the port holds no session of is asked for its identity at
    /// once, so that a supplicant that waits to be asked, or that stopped
    /// sending EAPOL-Start, is not left out while other stations keep the
    /// port's group request from going out.
    Seen(Station),
}

/// Why an attempt failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// The server refused it.
    Rejected,
    /// No answer of the server came, or none could be asked.
    Unreachable,
    /// The server answered with no EAP packet a station may be sent: no
    /// request in a challenge, or one longer than [`EAP_LONGEST`].
    Malformed,
    /// The station did not answer a request it was sent again and again.
    Silent,
    /// The station's identity was empty, or longer than RADIUS's User-Name
    /// carries: one to 253 octets (RFC 2865, section 5.1).
    Identity,
}

/// Why the port closed to a station it was open to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Closure {
    /// Its reauthentication failed.
    Failed(Failure),
    /// The station logged off.
    Logoff,
    /// The port's link stopped operating.
    LinkDown,
    /// The server disconnected it.
    Disconnected,
    /// Its Session-Timeout ended it.
    Expired,
}

/// Why a PDU heard, or a station seen, was not acted on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disregard {
    /// The port's link does not operate.
    Disabled,
    /// The frame came from, or the notice named, a group address, which
    /// no station is.
    Group,
    /// The octets are no EAPOL PDU.
    Pdu(eapol::Error),
    /// A PDU of a kind an authenticator in pass-through does not act on.
    Kind(Kind),
    /// The body is no EAP packet.
    Eap(eap::Error),
    /// An EAP packet that is no response.
    Code(Code),
    /// A response to no request outstanding, or to another than the one
    /// outstanding.
    Unexpected,
    /// The station's failure is held: its Start, Logoff and responses wait
    /// for the hold's end.
    Held,
    /// The port holds as many sessions as it may, each authorised.
    Full,
    /// A Logoff from a station the port holds no session of.
    Unknown,
}

/// What the authenticator asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Output {
    /// Send this EAPOL PDU to `to`: a station, or the PAE group address.
    Transmit {
        /// Where.
        to: Station,
        /// The PDU.
        pdu: Vec<u8>,
    },
    /// Ask the server this EAP response of the station's (`aaaEapResp`),
    /// with the identity it gave (RADIUS's User-Name, RFC 2865 section
    /// 5.1) and the attempt its answer is to name.
    Ask {
        /// Whose.
        station: Station,
        /// Which attempt.
        attempt: Attempt,
        /// The identity the station gave.
        identity: Vec<u8>,
        /// The EAP response.
        eap: Vec<u8>,
    },
    /// The attempt is over without its answer: whatever the program keeps
    /// for it -- RADIUS's State, a request still on its way -- is dropped.
    /// Every attempt the server was asked of ends in exactly one of this,
    /// [`Output::Authorised`] and [`Output::Failed`].
    Withdraw {
        /// Whose.
        station: Station,
        /// Which attempt.
        attempt: Attempt,
    },
    /// Open the port to the station, by what the server's Accept of
    /// `attempt` carried: given at every Accept, a reauthentication's too.
    Authorised {
        /// Whose.
        station: Station,
        /// Whose Accept.
        attempt: Attempt,
    },
    /// Close the port to the station.
    Unauthorised {
        /// Whose.
        station: Station,
        /// Why.
        closure: Closure,
    },
    /// An attempt failed: where the server was asked of it, whatever the
    /// program keeps for it is dropped as at [`Output::Withdraw`].
    Failed {
        /// Whose.
        station: Station,
        /// Which attempt.
        attempt: Attempt,
        /// Why.
        failure: Failure,
    },
    /// A reauthentication the server did not answer: the station stays
    /// admitted, and is asked again after [`Timers::held`].
    Kept {
        /// Whose.
        station: Station,
    },
    /// Wake it at this time.
    Wake(Duration),
    /// A PDU heard, or a station seen, was not acted on, and why.
    Disregarded {
        /// Whose.
        from: Station,
        /// Why.
        disregard: Disregard,
    },
}

/// Where a session's authentication waits.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Waiting {
    /// For the station's response to `request`, sent `sent` times, until
    /// `until`.
    Station {
        /// The EAP request.
        request: Vec<u8>,
        /// Its identifier, which the response repeats.
        identifier: u8,
        /// How many times it was sent.
        sent: u32,
        /// When it is sent again, or the station is silent.
        until: Duration,
    },
    /// For the server's answer, until `until`.
    Server {
        /// When the server is given up.
        until: Duration,
    },
}

/// Where a session is (the states of the authenticator's port access
/// control).
#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    /// An authentication going.
    Authenticating {
        /// Its attempt.
        attempt: Attempt,
        /// The identity the station gave, once it gave one.
        identity: Option<Vec<u8>>,
        /// What it waits for.
        waiting: Waiting,
    },
    /// Authenticated, until `until`, when it is reauthenticated.
    Authenticated {
        /// When.
        until: Duration,
    },
    /// A failure held until `until`, when the station is asked again.
    Held {
        /// When.
        until: Duration,
    },
}

/// One station's session.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Session {
    /// Where it is.
    state: State,
    /// Whether the port is open to the station: from an Accept until a
    /// closure, a reauthentication included.
    authorised: bool,
    /// When the session ends, where its last Accept's Session-Timeout came
    /// without Termination-Action RADIUS-Request: only while authorised.
    ends: Option<Duration>,
    /// When it began, which orders the sessions a newcomer may take the
    /// place of.
    began: Duration,
    /// The identifier of the next request the authenticator makes itself.
    identifier: u8,
}

/// The authenticator of one port.
#[derive(Debug, Clone)]
pub struct Port {
    configuration: Configuration,
    /// Whether the link operates.
    enabled: bool,
    /// The sessions, by station.
    sessions: BTreeMap<Station, Session>,
    /// The next attempt's number.
    attempts: u64,
    /// When the port's own Request/Identity goes to the group address
    /// next, while no station is known.
    initiation: Option<Duration>,
    /// The identifier of the port's own Request/Identity.
    identifier: u8,
}

impl Port {
    /// The authenticator of `configuration`, its link not operating.
    #[must_use]
    pub fn new(configuration: Configuration) -> Self {
        Self {
            configuration,
            enabled: false,
            sessions: BTreeMap::new(),
            attempts: 0,
            initiation: None,
            identifier: 0,
        }
    }

    /// Whether the port is open to `station`.
    #[must_use]
    pub fn authorised(&self, station: Station) -> bool {
        self.sessions
            .get(&station)
            .is_some_and(|session| session.authorised)
    }

    /// How many stations the port holds a session of.
    #[must_use]
    pub fn stations(&self) -> usize {
        self.sessions.len()
    }

    /// What `input` at `now` asks.
    pub fn step(&mut self, now: Duration, input: Input<'_>) -> Vec<Output> {
        let timers = self.configuration.timers;
        let mut out = Vec::new();
        match input {
            Input::Enabled => {
                if !self.enabled {
                    self.enabled = true;
                    self.initiate(now, &mut out);
                }
            }
            Input::Disabled => self.disable(&mut out),
            Input::Received { from, octets } => self.received(now, from, octets, &mut out),
            Input::Answered {
                station,
                attempt,
                answer,
            } => {
                if let Some(session) = self.sessions.get_mut(&station) {
                    session.answered(now, station, attempt, answer, &timers, &mut out);
                }
            }
            Input::Woken => self.woken(now, &mut out),
            Input::Disconnect(station) => {
                // The session ends, and a new one asks the station at once
                // in the place it left.
                if self.close(station, Closure::Disconnected, &mut out) {
                    let mut session = Session::new(now);
                    session.begin(now, station, next(&mut self.attempts), &timers, &mut out);
                    self.sessions.insert(station, session);
                }
            }
            Input::Reauthenticate(station) => {
                let admitted = self
                    .sessions
                    .get_mut(&station)
                    .filter(|session| session.authorised);
                if let Some(session) = admitted {
                    session.begin(now, station, next(&mut self.attempts), &timers, &mut out);
                }
            }
            Input::Seen(station) => self.seen(now, station, &mut out),
        }
        if self.enabled && self.sessions.is_empty() && self.initiation.is_none() {
            self.initiation = Some(now.saturating_add(timers.initiation));
        }
        if let Some(wake) = self.wake() {
            out.push(Output::Wake(wake));
        }
        out
    }

    /// The link stopped operating: every station's session ends.
    fn disable(&mut self, out: &mut Vec<Output>) {
        self.enabled = false;
        self.initiation = None;
        for (station, session) in std::mem::take(&mut self.sessions) {
            withdraw(station, &session, out);
            if session.authorised {
                out.push(Output::Unauthorised {
                    station,
                    closure: Closure::LinkDown,
                });
            }
        }
    }

    /// The port's own Request/Identity to the group address, which a
    /// supplicant that sent no EAPOL-Start answers.
    fn initiate(&mut self, now: Duration, out: &mut Vec<Output>) {
        self.identifier = self.identifier.wrapping_add(1);
        transmit(PAE_GROUP, &eap::request_identity(self.identifier), out);
        self.initiation = Some(now.saturating_add(self.configuration.timers.initiation));
    }

    /// Whether the port may act on `from`: its link operates and `from`
    /// is an individual station's address. Where not, why is said.
    fn admissible(&self, from: Station, out: &mut Vec<Output>) -> bool {
        let disregard = if !self.enabled {
            Disregard::Disabled
        } else if !from.individual() {
            Disregard::Group
        } else {
            return true;
        };
        out.push(Output::Disregarded { from, disregard });
        false
    }

    /// A station seen on the link: one the port holds no session of is
    /// asked for its identity, as a newcomer.
    fn seen(&mut self, now: Duration, station: Station, out: &mut Vec<Output>) {
        if !self.admissible(station, out) || self.sessions.contains_key(&station) {
            return;
        }
        let timers = self.configuration.timers;
        let Some(session) = admit(&mut self.sessions, &self.configuration, now, station, out)
        else {
            return;
        };
        session.begin(now, station, next(&mut self.attempts), &timers, out);
        self.initiation = None;
    }

    /// A PDU heard from `from`.
    fn received(&mut self, now: Duration, from: Station, octets: &[u8], out: &mut Vec<Output>) {
        let disregard = |disregard| Output::Disregarded { from, disregard };
        if !self.admissible(from, out) {
            return;
        }
        let pdu = match Pdu::read(octets) {
            Ok(pdu) => pdu,
            Err(error) => {
                out.push(disregard(Disregard::Pdu(error)));
                return;
            }
        };
        match pdu.kind() {
            Kind::Start => self.started(now, from, out),
            Kind::Logoff => {
                if self.held(from) {
                    out.push(disregard(Disregard::Held));
                } else if !self.close(from, Closure::Logoff, out) {
                    out.push(disregard(Disregard::Unknown));
                }
            }
            Kind::Eap => match eap::Packet::read(pdu.body()) {
                Ok(packet) if packet.code() == Code::Response => {
                    self.responded(now, from, &packet, out);
                }
                Ok(packet) => out.push(disregard(Disregard::Code(packet.code()))),
                Err(error) => out.push(disregard(Disregard::Eap(error))),
            },
            other => out.push(disregard(Disregard::Kind(other))),
        }
    }

    /// An EAPOL-Start: a station asks to be authenticated, or
    /// reauthenticated.
    fn started(&mut self, now: Duration, from: Station, out: &mut Vec<Output>) {
        let timers = self.configuration.timers;
        if self.held(from) {
            out.push(Output::Disregarded {
                from,
                disregard: Disregard::Held,
            });
            return;
        }
        let session = if self.sessions.contains_key(&from) {
            self.sessions.get_mut(&from)
        } else {
            admit(&mut self.sessions, &self.configuration, now, from, out)
        };
        let Some(session) = session else {
            return;
        };
        session.begin(now, from, next(&mut self.attempts), &timers, out);
        self.initiation = None;
    }

    /// Whether a failure of `station`'s is held.
    fn held(&self, station: Station) -> bool {
        self.sessions
            .get(&station)
            .is_some_and(|session| matches!(session.state, State::Held { .. }))
    }

    /// An EAP response from `from`.
    fn responded(
        &mut self,
        now: Duration,
        from: Station,
        packet: &eap::Packet<'_>,
        out: &mut Vec<Output>,
    ) {
        let timers = self.configuration.timers;
        if let Some(session) = self.sessions.get_mut(&from) {
            session.respond(now, from, packet, &timers, out);
            return;
        }
        let Some(session) = admit(&mut self.sessions, &self.configuration, now, from, out) else {
            return;
        };
        self.initiation = None;
        let attempt = next(&mut self.attempts);
        if packet.identity().is_some() && packet.identifier() == self.identifier {
            // An answer to the port's own Request/Identity: the session's
            // first attempt is that request's.
            session.ask_identity(now, from, attempt, self.identifier, &timers, out);
            session.respond(now, from, packet, &timers, out);
        } else {
            // A supplicant that missed its start: begun as though it had
            // sent an EAPOL-Start.
            session.begin(now, from, attempt, &timers, out);
        }
    }

    /// The session of `station` ends for `closure`: its attempt withdrawn,
    /// the port closed to it where it was open. Whether the port held a
    /// session of it.
    fn close(&mut self, station: Station, closure: Closure, out: &mut Vec<Output>) -> bool {
        let Some(session) = self.sessions.remove(&station) else {
            return false;
        };
        withdraw(station, &session, out);
        if session.authorised {
            out.push(Output::Unauthorised { station, closure });
        }
        true
    }

    /// The time came: every deadline that passed is acted on.
    fn woken(&mut self, now: Duration, out: &mut Vec<Output>) {
        if !self.enabled {
            return;
        }
        if self.initiation.is_some_and(|at| at <= now) {
            self.initiate(now, out);
        }
        let timers = self.configuration.timers;
        let mut ended = Vec::new();
        for (station, session) in &mut self.sessions {
            if deadline(session) <= now
                && session.due(now, *station, &mut self.attempts, &timers, out)
            {
                ended.push(*station);
            }
        }
        for station in ended {
            self.sessions.remove(&station);
        }
    }

    /// The earliest time it is to be woken at.
    fn wake(&self) -> Option<Duration> {
        if !self.enabled {
            return None;
        }
        self.sessions
            .values()
            .map(deadline)
            .chain(self.initiation)
            .min()
    }
}

impl Session {
    /// A session begun at `now`, asked nothing yet.
    fn new(now: Duration) -> Self {
        Self {
            state: State::Held { until: now },
            authorised: false,
            ends: None,
            began: now,
            identifier: 0,
        }
    }

    /// A new attempt, `attempt`: the station asked for its identity, every
    /// earlier attempt withdrawn.
    fn begin(
        &mut self,
        now: Duration,
        station: Station,
        attempt: Attempt,
        timers: &Timers,
        out: &mut Vec<Output>,
    ) {
        let identifier = self.identifier.wrapping_add(1);
        transmit(station, &eap::request_identity(identifier), out);
        self.ask_identity(now, station, attempt, identifier, timers, out);
    }

    /// A new attempt, `attempt`, whose Request/Identity of `identifier` is
    /// on its way.
    fn ask_identity(
        &mut self,
        now: Duration,
        station: Station,
        attempt: Attempt,
        identifier: u8,
        timers: &Timers,
        out: &mut Vec<Output>,
    ) {
        withdraw(station, self, out);
        self.identifier = identifier;
        self.state = State::Authenticating {
            attempt,
            identity: None,
            waiting: Waiting::Station {
                request: eap::request_identity(identifier).to_vec(),
                identifier,
                sent: 1,
                until: now.saturating_add(timers.retransmission),
            },
        };
    }

    /// An EAP response of the station's.
    fn respond(
        &mut self,
        now: Duration,
        station: Station,
        packet: &eap::Packet<'_>,
        timers: &Timers,
        out: &mut Vec<Output>,
    ) {
        let disregard = |disregard| Output::Disregarded {
            from: station,
            disregard,
        };
        let State::Authenticating {
            attempt,
            identity,
            waiting,
        } = &mut self.state
        else {
            out.push(disregard(if matches!(self.state, State::Held { .. }) {
                Disregard::Held
            } else {
                Disregard::Unexpected
            }));
            return;
        };
        let attempt = *attempt;
        match waiting {
            Waiting::Station { identifier, .. } if packet.identifier() == *identifier => {}
            Waiting::Station { .. } | Waiting::Server { .. } => {
                out.push(disregard(Disregard::Unexpected));
                return;
            }
        }
        if identity.is_none() {
            match packet.identity() {
                Some(said) if (1..=eap::IDENTITY_LONGEST).contains(&said.len()) => {
                    *identity = Some(said.to_vec());
                }
                Some(_) => {
                    self.refuse(now, station, attempt, None, Failure::Identity, timers, out);
                    return;
                }
                None => {
                    out.push(disregard(Disregard::Unexpected));
                    return;
                }
            }
        }
        *waiting = Waiting::Server {
            until: now.saturating_add(timers.server),
        };
        out.push(Output::Ask {
            station,
            attempt,
            identity: identity.clone().unwrap_or_default(),
            eap: packet.octets().to_vec(),
        });
    }

    /// The server's answer to `attempt`: acted on only where the session
    /// awaits the server for that very attempt.
    fn answered(
        &mut self,
        now: Duration,
        station: Station,
        attempt: Attempt,
        answer: Answer,
        timers: &Timers,
        out: &mut Vec<Output>,
    ) {
        let State::Authenticating {
            attempt: current,
            waiting: waiting @ Waiting::Server { .. },
            ..
        } = &mut self.state
        else {
            return;
        };
        if *current != attempt {
            return;
        }
        match answer {
            Answer::Challenge(request) => match eap::Packet::read(&request) {
                Ok(packet) if packet.code() == Code::Request && request.len() <= EAP_LONGEST => {
                    let identifier = packet.identifier();
                    let request = packet.octets().to_vec();
                    transmit(station, &request, out);
                    *waiting = Waiting::Station {
                        request,
                        identifier,
                        sent: 1,
                        until: now.saturating_add(timers.retransmission),
                    };
                    self.identifier = identifier;
                }
                _ => self.refuse(now, station, attempt, None, Failure::Malformed, timers, out),
            },
            Answer::Accept { eap, lifetime } => {
                let success = outcome(eap.as_deref(), Code::Success)
                    .unwrap_or_else(|| eap::success(self.identifier).to_vec());
                transmit(station, &success, out);
                let (period, ends) = match lifetime {
                    Lifetime::Configured => (timers.reauthentication, None),
                    Lifetime::Reauthenticate(period) => (period.max(timers.least_lifetime), None),
                    Lifetime::End(period) => (
                        period.min(timers.reauthentication),
                        Some(now.saturating_add(period)),
                    ),
                };
                self.state = State::Authenticated {
                    until: now.saturating_add(period),
                };
                self.ends = ends;
                self.authorised = true;
                out.push(Output::Authorised { station, attempt });
            }
            Answer::Reject { eap } => {
                let failure = outcome(eap.as_deref(), Code::Failure);
                self.refuse(
                    now,
                    station,
                    attempt,
                    failure,
                    Failure::Rejected,
                    timers,
                    out,
                );
            }
            Answer::Unreachable => self.unreachable(now, station, attempt, timers, out),
        }
    }

    /// The server could not be asked, or did not answer, of `attempt`: an
    /// admitted station is kept and asked again after the hold; any other
    /// fails.
    fn unreachable(
        &mut self,
        now: Duration,
        station: Station,
        attempt: Attempt,
        timers: &Timers,
        out: &mut Vec<Output>,
    ) {
        if self.authorised {
            out.push(Output::Withdraw { station, attempt });
            self.state = State::Authenticated {
                until: now.saturating_add(timers.held),
            };
            out.push(Output::Kept { station });
        } else {
            self.refuse(
                now,
                station,
                attempt,
                None,
                Failure::Unreachable,
                timers,
                out,
            );
        }
    }

    /// `attempt` failed for `failure`: the station is sent `eap`, or a
    /// Failure of the authenticator's own, the port closes to it, and the
    /// failure is held.
    #[expect(
        clippy::too_many_arguments,
        reason = "the session's attempt, its verdict and where it is said are each one, and a struct of them would be built at every call for this call alone"
    )]
    fn refuse(
        &mut self,
        now: Duration,
        station: Station,
        attempt: Attempt,
        eap: Option<Vec<u8>>,
        failure: Failure,
        timers: &Timers,
        out: &mut Vec<Output>,
    ) {
        let eap = eap.unwrap_or_else(|| eap::failure(self.identifier).to_vec());
        transmit(station, &eap, out);
        out.push(Output::Failed {
            station,
            attempt,
            failure,
        });
        self.state = State::Held {
            until: now.saturating_add(timers.held),
        };
        self.ends = None;
        if std::mem::take(&mut self.authorised) {
            out.push(Output::Unauthorised {
                station,
                closure: Closure::Failed(failure),
            });
        }
    }

    /// Its deadline passed: whether the session ends with it.
    fn due(
        &mut self,
        now: Duration,
        station: Station,
        attempts: &mut u64,
        timers: &Timers,
        out: &mut Vec<Output>,
    ) -> bool {
        if self.ends.is_some_and(|end| end <= now) {
            // The Session-Timeout ends it, whatever reauthentication is
            // under way.
            withdraw(station, self, out);
            out.push(Output::Unauthorised {
                station,
                closure: Closure::Expired,
            });
            return true;
        }
        match &mut self.state {
            State::Authenticating {
                attempt,
                waiting:
                    Waiting::Station {
                        request,
                        sent,
                        until,
                        ..
                    },
                ..
            } => {
                if *sent <= timers.retransmissions {
                    transmit(station, request, out);
                    let wait = timers
                        .retransmission
                        .saturating_mul(2_u32.saturating_pow(*sent));
                    *until = now.saturating_add(wait);
                    *sent += 1;
                    return false;
                }
                let attempt = *attempt;
                // A station that never answered is gone: forgotten, its
                // place free; an admitted one is held.
                let gone = !self.authorised;
                self.refuse(now, station, attempt, None, Failure::Silent, timers, out);
                gone
            }
            State::Authenticating {
                attempt,
                waiting: Waiting::Server { .. },
                ..
            } => {
                let attempt = *attempt;
                self.unreachable(now, station, attempt, timers, out);
                false
            }
            State::Authenticated { .. } | State::Held { .. } => {
                self.begin(now, station, next(attempts), timers, out);
                false
            }
        }
    }
}

/// The next attempt's number, counted in `attempts`.
fn next(attempts: &mut u64) -> Attempt {
    *attempts += 1;
    Attempt(*attempts)
}

/// Room in `sessions` for a session of `station`, which they hold none of:
/// the place of the oldest session not authorised where they are full, and
/// none where every one is.
fn admit<'a>(
    sessions: &'a mut BTreeMap<Station, Session>,
    configuration: &Configuration,
    now: Duration,
    station: Station,
    out: &mut Vec<Output>,
) -> Option<&'a mut Session> {
    if sessions.len() >= configuration.most_stations {
        let oldest = sessions
            .iter()
            .filter(|(_, session)| !session.authorised)
            .min_by_key(|(_, session)| session.began)
            .map(|(station, _)| *station);
        let Some((oldest, session)) = oldest.and_then(|oldest| sessions.remove_entry(&oldest))
        else {
            out.push(Output::Disregarded {
                from: station,
                disregard: Disregard::Full,
            });
            return None;
        };
        withdraw(oldest, &session, out);
    }
    Some(sessions.entry(station).or_insert(Session::new(now)))
}

/// When a session is due: its state's deadline, or its end where that is
/// sooner.
fn deadline(session: &Session) -> Duration {
    let until = match session.state {
        State::Authenticating {
            waiting: Waiting::Station { until, .. } | Waiting::Server { until },
            ..
        }
        | State::Authenticated { until }
        | State::Held { until } => until,
    };
    session.ends.map_or(until, |end| end.min(until))
}

/// The session's attempt withdrawn, where the server was asked of it: an
/// attempt asks the server from the identity on, whether it then awaits
/// the server or the station's response to a challenge.
fn withdraw(station: Station, session: &Session, out: &mut Vec<Output>) {
    if let State::Authenticating {
        attempt,
        identity: Some(_),
        ..
    } = session.state
    {
        out.push(Output::Withdraw { station, attempt });
    }
}

/// The EAP packet `eap` where it is an outcome of `code`, its octets
/// exactly; none where the server sent none, or another.
fn outcome(eap: Option<&[u8]>, code: Code) -> Option<Vec<u8>> {
    let packet = eap::Packet::read(eap?).ok()?;
    (packet.code() == code).then(|| packet.octets().to_vec())
}

/// An EAPOL-EAP PDU carrying `packet` to `to`: every packet the
/// authenticator sends is at most [`EAP_LONGEST`] octets, which a PDU's
/// length always counts.
fn transmit(to: Station, packet: &[u8], out: &mut Vec<Output>) {
    out.extend(eapol::write(Kind::Eap, packet).map(|pdu| Output::Transmit { to, pdu }));
}
