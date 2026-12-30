// SPDX-License-Identifier: Apache-2.0

//! The host's side of PPPoE's discovery (RFC 2516 sections 5 and 8, RFC
//! 4638 section 4): the PADI broadcast and sent again, waiting twice as
//! long each time; the offers gathered for a moment and one chosen; the
//! PADR, sent again a few times; and the session its PADS confirms.
//!
//! Every answer is held to the Host-Uniq this discovery drew -- eight
//! random bytes, where pppd sends its process number -- so that a host on
//! the segment that did not see our PADI cannot offer itself (quirk Q-3:
//! no longer, as some concentrators refuse a long one). An offer must come
//! from one card to ours, name its concentrator, and carry the service
//! asked for where one is asked for (quirk Q-4: any, where none is); one
//! with an error tag is no offer, and is said once a concentrator a round:
//! anyone on the segment sees the PADI, and could refuse without end. A
//! refusing PADS -- from the concentrator asked alone -- ends the attempt
//! as a refusal, which is dialled again after the waits of one: a
//! concentrator that refuses the session at once is not asked again at
//! once. The concentrator that worked last is taken the moment it offers
//! (quirk Q-1), whatever payload it agrees to; otherwise, of the offers
//! that came within [`CHOOSING`] of the first, one that agrees to a larger
//! payload where it was offered, then the first. A PADS from anybody but
//! the concentrator chosen, or without our Host-Uniq, is passed by. An
//! offer carries the service asked for in any of its Service-Name tags
//! (RFC 2516 section 5.2).

use std::time::Duration;

use atomos_packet::ethernet::{self, Address};
use atomos_pppoe::discovery::{self, Code, Tag, tag};
use atomos_pppoe::session;

use crate::{Action, Fact, Failure, LeftBehind, Notice, Randomness, Timer, drawn, escaped};

/// How long offers are gathered after the first.
pub(crate) const CHOOSING: Duration = Duration::from_millis(300);

/// The first wait for an offer; each wait after it is twice the one
/// before (RFC 2516 section 8).
const FIRST_WAIT: Duration = Duration::from_secs(1);

/// The longest wait for an offer.
const LONGEST_WAIT: Duration = Duration::from_secs(30);

/// PADRs sent before discovery starts again with a PADI.
const REQUESTS: u8 = 3;

/// Offers weighed at the most in the window, and refusals said at the most
/// in a round: one a concentrator, and more than a segment has
/// concentrators.
const MOST_OFFERS: usize = 16;

/// The PPP payload a larger MTU asks for (RFC 4638): Ethernet's 1500.
const LARGER_PAYLOAD: u16 = 1500;

/// The session a PADS confirmed: what the reconciler connects the kernel's
/// PPPoE socket with, and keeps to end it after a crash (quirk Q-6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Established {
    /// The session's identifier.
    pub session: session::Id,
    /// The concentrator's hardware address.
    pub concentrator: Address,
    /// Its name, as its AC-Name tag says it, made safe to print.
    pub name: String,
    /// Whether both sides agreed a PPP payload of 1500 bytes (RFC 4638).
    pub larger_payload: bool,
    /// The round trip from the last PADI to the first offer: what the
    /// Restart timer begins at, and a renewal waits for.
    pub round_trip: Duration,
}

impl Established {
    /// The session as a machine that takes over the line must end it
    /// first: what a router pair's master shares with its backup (quirk
    /// Q-6, M21.11).
    #[must_use]
    pub fn left_behind(&self) -> LeftBehind {
        LeftBehind {
            session: self.session,
            concentrator: self.concentrator,
        }
    }
}

/// How discovery ended.
#[derive(Debug)]
pub(crate) enum Outcome {
    /// A concentrator confirmed a session.
    Established(Established),
    /// The concentrator asked refused the session.
    Refused(Failure),
}

/// What discovery is looking for.
#[derive(Debug, Clone)]
pub(crate) struct Wanted {
    /// Our card's hardware address.
    pub(crate) hardware: Address,
    /// The service asked for: empty for any.
    pub(crate) service: Vec<u8>,
    /// The concentrator's name, where only that one will do.
    pub(crate) name: Option<Vec<u8>>,
    /// The concentrator that worked last, preferred.
    pub(crate) preferred: Option<Address>,
    /// Whether a payload of 1500 is offered (RFC 4638): the parent link
    /// carries 1508 bytes.
    pub(crate) larger_payload: bool,
}

/// An offer, as far as a PADR needs it.
#[derive(Debug, Clone)]
struct Offer {
    concentrator: Address,
    name: Vec<u8>,
    cookie: Option<Vec<u8>>,
    relay: Option<Vec<u8>>,
    larger_payload: bool,
}

/// Where discovery stands.
#[derive(Debug)]
enum Phase {
    /// PADI sent; the next wait, should no offer come.
    Initiating { wait: Duration },
    /// Offers gathered since the first.
    Choosing { offers: Vec<Offer>, wait: Duration },
    /// PADR sent to the one chosen.
    Requesting {
        offer: Offer,
        sent: u8,
        wait: Duration,
    },
}

/// One discovery, from its first PADI to its PADS.
#[derive(Debug)]
pub(crate) struct Discovery {
    wanted: Wanted,
    host_uniq: [u8; 8],
    phase: Phase,
    /// The driver's clock, as the event being handled came.
    now: Duration,
    /// When the last PADI was sent.
    initiated: Duration,
    /// The round trip to the first offer, once one came.
    round_trip: Duration,
    /// The concentrators whose refusal was said in this round.
    refusing: Vec<Address>,
}

impl Discovery {
    /// A discovery for `wanted`, its Host-Uniq and the spread of its waits
    /// drawn from `random`: its first PADI sent.
    pub(crate) fn start(
        wanted: Wanted,
        random: &mut dyn Randomness,
        now: Duration,
        actions: &mut Vec<Action>,
    ) -> Self {
        let mut discovery = Self {
            host_uniq: drawn::host_uniq(random),
            wanted,
            phase: Phase::Initiating { wait: FIRST_WAIT },
            now,
            initiated: now,
            round_trip: Duration::ZERO,
            refusing: Vec::new(),
        };
        discovery.initiate(FIRST_WAIT, random, actions);
        discovery
    }

    /// The PADI, and the wait for an offer.
    fn initiate(&mut self, wait: Duration, random: &mut dyn Randomness, actions: &mut Vec<Action>) {
        let frame = self.frame(ethernet::BROADCAST, Code::Initiation, &[]);
        actions.push(Action::SendDiscovery(frame));
        self.initiated = self.now;
        actions.push(Action::Arm(
            Timer::Discovery,
            drawn::spread(random, wait, 10),
        ));
        self.phase = Phase::Initiating {
            wait: (wait * 2).min(LONGEST_WAIT),
        };
    }

    /// The PADR to `offer`.
    fn request(&self, offer: &Offer) -> Vec<u8> {
        let mut tags = Vec::new();
        if let Some(cookie) = &offer.cookie {
            tags.push(Tag {
                kind: tag::AC_COOKIE,
                value: cookie,
            });
        }
        if let Some(relay) = &offer.relay {
            tags.push(Tag {
                kind: tag::RELAY_SESSION_ID,
                value: relay,
            });
        }
        self.frame(offer.concentrator, Code::Request, &tags)
    }

    /// A PADI or a PADR to `to`, with the tags every one has -- the service,
    /// our Host-Uniq, the payload offered -- and `more`.
    fn frame(&self, to: Address, code: Code, more: &[Tag<'_>]) -> Vec<u8> {
        let payload = LARGER_PAYLOAD.to_be_bytes();
        let mut tags = vec![
            Tag {
                kind: tag::SERVICE_NAME,
                value: &self.wanted.service,
            },
            Tag {
                kind: tag::HOST_UNIQ,
                value: &self.host_uniq,
            },
        ];
        if self.wanted.larger_payload {
            tags.push(Tag {
                kind: tag::PPP_MAX_PAYLOAD,
                value: &payload,
            });
        }
        tags.extend_from_slice(more);
        ethernet::write(
            to,
            self.wanted.hardware,
            ethernet::PPPOE_DISCOVERY,
            &discovery::write(code, 0, &tags),
        )
    }

    /// A timer of discovery's expired: the PADI or PADR sent again, or the
    /// offers gathered weighed.
    pub(crate) fn expired(
        &mut self,
        timer: Timer,
        random: &mut dyn Randomness,
        now: Duration,
        actions: &mut Vec<Action>,
    ) {
        self.now = now;
        match (&mut self.phase, timer) {
            (Phase::Initiating { wait }, Timer::Discovery) => {
                let wait = *wait;
                self.initiate(wait, random, actions);
            }
            (Phase::Choosing { offers, wait }, Timer::Offers) => {
                let (offers, wait) = (std::mem::take(offers), *wait);
                let offer = self.choose(offers);
                self.take(offer, wait, random, actions);
            }
            (Phase::Requesting { sent, .. }, Timer::Discovery) if *sent >= REQUESTS => {
                self.restart(random, actions);
            }
            (Phase::Requesting { offer, sent, .. }, Timer::Discovery) => {
                *sent += 1;
                let after = FIRST_WAIT * (1 << (*sent - 1));
                let offer = offer.clone();
                actions.push(Action::SendDiscovery(self.request(&offer)));
                actions.push(Action::Arm(
                    Timer::Discovery,
                    drawn::spread(random, after, 10),
                ));
            }
            _ => {}
        }
    }

    /// `offer` taken: its PADR sent, and its PADS waited for.
    fn take(
        &mut self,
        offer: Offer,
        wait: Duration,
        random: &mut dyn Randomness,
        actions: &mut Vec<Action>,
    ) {
        actions.push(Action::Disarm(Timer::Discovery));
        actions.push(Action::SendDiscovery(self.request(&offer)));
        actions.push(Action::Arm(
            Timer::Discovery,
            drawn::spread(random, FIRST_WAIT, 10),
        ));
        self.phase = Phase::Requesting {
            offer,
            sent: 1,
            wait,
        };
    }

    /// Whether `offer` is the concentrator that worked last: taken the
    /// moment it comes, without waiting for others (quirk Q-1), whatever
    /// payload it agrees to -- a line that never agrees to a larger one
    /// does not wait for it at every renewal, and another on the segment
    /// does not win the session by offering more.
    fn preferred(&self, offer: &Offer) -> bool {
        self.wanted.preferred == Some(offer.concentrator)
    }

    /// Discovery from its PADI again, the wait where it was, with a fresh
    /// Host-Uniq: an answer to the round given up is none to this one.
    fn restart(&mut self, random: &mut dyn Randomness, actions: &mut Vec<Action>) {
        self.host_uniq = drawn::host_uniq(random);
        self.refusing.clear();
        let wait = match &self.phase {
            Phase::Initiating { wait }
            | Phase::Choosing { wait, .. }
            | Phase::Requesting { wait, .. } => *wait,
        };
        actions.push(Action::Disarm(Timer::Offers));
        self.initiate(wait, random, actions);
    }

    /// A concentrator's refusing offer, its error tag and its words: said
    /// where it is the first of that concentrator's in the round, and one
    /// of the first [`MOST_OFFERS`] concentrators to refuse.
    fn refused_offer(
        &mut self,
        concentrator: Address,
        kind: u16,
        text: &[u8],
        actions: &mut Vec<Action>,
    ) {
        if self.refusing.contains(&concentrator) || self.refusing.len() >= MOST_OFFERS {
            return;
        }
        self.refusing.push(concentrator);
        actions.push(refused(concentrator, kind, text));
    }

    /// The offer to request, none of them preferred: one that agrees to a
    /// larger payload where it was offered, then the first.
    fn choose(&self, mut offers: Vec<Offer>) -> Offer {
        let rank = |offer: &Offer| !(self.wanted.larger_payload && offer.larger_payload);
        // A stable sort: the first of a rank stays first.
        offers.sort_by_key(rank);
        offers.swap_remove(0)
    }

    /// A frame of discovery's from the segment: an offer gathered, a
    /// confirmation taken -- what it ended discovery with, where it did.
    pub(crate) fn receive(
        &mut self,
        frame: &[u8],
        random: &mut dyn Randomness,
        now: Duration,
        actions: &mut Vec<Action>,
    ) -> Option<Outcome> {
        self.now = now;
        let ethernet::Frame {
            destination,
            source,
            ethertype: ethernet::PPPOE_DISCOVERY,
            payload,
        } = ethernet::read(frame).ok()?
        else {
            return None;
        };
        if destination != self.wanted.hardware || !ethernet::individual(source) {
            return None;
        }
        let packet = discovery::read(payload).ok()?;
        if packet.tag(tag::HOST_UNIQ) != Some(&self.host_uniq[..]) {
            return None;
        }
        let refusal = [
            tag::SERVICE_NAME_ERROR,
            tag::AC_SYSTEM_ERROR,
            tag::GENERIC_ERROR,
        ]
        .into_iter()
        .find_map(|kind| packet.tag(kind).map(|text| (kind, text)));
        let first = matches!(self.phase, Phase::Initiating { .. });
        if let Some((kind, text)) = refusal
            && packet.code == Code::Offer
            && matches!(
                self.phase,
                Phase::Initiating { .. } | Phase::Choosing { .. }
            )
        {
            self.refused_offer(source, kind, text, actions);
            return None;
        }
        match (packet.code, &mut self.phase) {
            (Code::Offer, Phase::Initiating { wait } | Phase::Choosing { wait, .. }) => {
                let wait = *wait;
                let offered = offer(&self.wanted, source, &packet)?;
                if first {
                    self.round_trip = now.saturating_sub(self.initiated);
                }
                if self.preferred(&offered) {
                    actions.push(Action::Disarm(Timer::Offers));
                    self.take(offered, wait, random, actions);
                } else if let Phase::Choosing { offers, .. } = &mut self.phase {
                    // One offer a concentrator, and a bounded few: anyone on
                    // the segment sees the Host-Uniq and could answer with
                    // offers without end.
                    if offers.len() < MOST_OFFERS
                        && offers
                            .iter()
                            .all(|held| held.concentrator != offered.concentrator)
                    {
                        offers.push(offered);
                    }
                } else {
                    actions.push(Action::Arm(Timer::Offers, CHOOSING));
                    self.phase = Phase::Choosing {
                        offers: vec![offered],
                        wait,
                    };
                }
                None
            }
            (Code::Confirmation, Phase::Requesting { offer, .. })
                if offer.concentrator == source =>
            {
                actions.push(Action::Disarm(Timer::Discovery));
                let session = match confirmed(packet.session, refusal) {
                    Ok(session) => session,
                    Err((kind, text)) => {
                        let (error, text) = (error_name(kind), escaped(text));
                        actions.push(Action::Report(Fact::Noted(Notice::Refused {
                            concentrator: source,
                            error,
                            text: text.clone(),
                        })));
                        return Some(Outcome::Refused(Failure::SessionRefused { error, text }));
                    }
                };
                let established = Established {
                    session,
                    concentrator: source,
                    name: escaped(&offer.name),
                    larger_payload: self.wanted.larger_payload
                        && (offer.larger_payload || larger(&packet)),
                    round_trip: self.round_trip,
                };
                Some(Outcome::Established(established))
            }
            _ => None,
        }
    }
}

/// The session a PADS of `session` confirms, or the refusal it is -- its
/// error tag and words: `refusal`, where it carries one, or the words for
/// an identifier that names no session (RFC 2516 section 5.4: a PADS of
/// session 0 confirms none; section 4: 0xffff is reserved).
fn confirmed(session: u16, refusal: Option<(u16, &[u8])>) -> Result<session::Id, (u16, &[u8])> {
    match (refusal, session::Id::new(session)) {
        (None, Some(confirmed)) => Ok(confirmed),
        (Some(refusal), _) => Err(refusal),
        (None, None) if session == 0 => Err((tag::GENERIC_ERROR, b"a PADS of session 0")),
        (None, None) => Err((
            tag::GENERIC_ERROR,
            b"a PADS of session 0xffff, which RFC 2516 reserves",
        )),
    }
}

/// The offer `packet` from `source` makes, where it is one that will do for
/// `wanted`.
fn offer(wanted: &Wanted, source: Address, packet: &discovery::Packet<'_>) -> Option<Offer> {
    let name = packet.tag(tag::AC_NAME)?;
    if wanted.name.as_deref().is_some_and(|wanted| wanted != name) {
        return None;
    }
    let offers_service = packet
        .tags
        .iter()
        .any(|tag| tag.kind == tag::SERVICE_NAME && tag.value == wanted.service);
    if !wanted.service.is_empty() && !offers_service {
        return None;
    }
    Some(Offer {
        concentrator: source,
        name: name.to_vec(),
        cookie: packet.tag(tag::AC_COOKIE).map(<[u8]>::to_vec),
        relay: packet.tag(tag::RELAY_SESSION_ID).map(<[u8]>::to_vec),
        larger_payload: larger(packet),
    })
}

/// Whether `packet` agrees to a PPP payload of 1500 bytes (RFC 4638).
fn larger(packet: &discovery::Packet<'_>) -> bool {
    packet
        .tag(tag::PPP_MAX_PAYLOAD)
        .and_then(|value| <[u8; 2]>::try_from(value).ok())
        .is_some_and(|value| u16::from_be_bytes(value) >= LARGER_PAYLOAD)
}

/// An error tag, as RFC 2516 names it.
fn error_name(kind: u16) -> &'static str {
    match kind {
        tag::SERVICE_NAME_ERROR => "Service-Name-Error",
        tag::AC_SYSTEM_ERROR => "AC-System-Error",
        _ => "Generic-Error",
    }
}

/// The notice of a concentrator's refusal: its error tag and its words.
fn refused(concentrator: Address, kind: u16, text: &[u8]) -> Action {
    Action::Report(Fact::Noted(Notice::Refused {
        concentrator,
        error: error_name(kind),
        text: escaped(text),
    }))
}

/// The PADT that ends `session` with `concentrator`, from `hardware`.
pub(crate) fn termination(
    hardware: Address,
    concentrator: Address,
    session: session::Id,
) -> Vec<u8> {
    ethernet::write(
        concentrator,
        hardware,
        ethernet::PPPOE_DISCOVERY,
        &discovery::write(Code::Termination, session.get(), &[]),
    )
}

/// Whether `frame` is the PADT that ends `established` for `hardware`:
/// from its concentrator, to us, of its session -- any other is somebody
/// else's, or a forgery.
pub(crate) fn terminates(frame: &[u8], hardware: Address, established: &Established) -> bool {
    let Ok(read) = ethernet::read(frame) else {
        return false;
    };
    read.ethertype == ethernet::PPPOE_DISCOVERY
        && read.destination == hardware
        && read.source == established.concentrator
        && discovery::read(read.payload).is_ok_and(|packet| {
            packet.code == Code::Termination && packet.session == established.session.get()
        })
}
