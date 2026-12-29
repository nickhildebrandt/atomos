// SPDX-License-Identifier: GPL-3.0-or-later

//! The `PulseAudio` protocol spoken to the sound server, without a socket
//! (decision 0241): the bytes to send ([`Session::outgoing`]), and what the
//! bytes received say ([`Session::received`]). [`super::connection`] moves
//! the bytes; everything the server can make the daemon do is decided here,
//! and tested and fuzzed without one.
//!
//! **Opening.** The client authenticates at [`atomos_pulseaudio::VERSION`],
//! names itself, subscribes to the devices, the server's defaults, the
//! cards and the recordings, and reads the state whole: one request after another, as the
//! server takes them in order, sent at once.
//!
//! **Reading.** The state is read whole -- the server's defaults, its sinks,
//! its sources, its cards, its recordings -- and published only once every part has
//! come, so that no state is ever half one reading's and half another's.
//! An event while a reading runs asks one more after it, however many come;
//! an event with none running starts one. The server sends no change
//! unasked, so nothing is polled (rulebook R22.4).
//!
//! **Changes.** A change is sent as its requests, and taken into the state
//! shown at once ([`super::Snapshot::apply`]). The server acknowledges a
//! change before it has taken it -- PipeWire's sets a node's properties
//! after its answer --, so a reading may still say the state from before
//! it: each change is held over every reading until one shows a change that
//! is a word that the server took it -- it, and every change before it,
//! then let go, but a port the reading does not show yet, as PipeWire may
//! move the default before the port -- or until it is older than the bound
//! the connection judges by ([`Session::settle`]), when the server's word
//! is shown whatever it says. A change is such a word only where it asked
//! what neither the server's last word nor a change of its kind sent
//! before it and not yet let go already asked: a reading from before the
//! change, or from before the server took it, may show those too. A
//! change replaces the one held of its kind and direction, so a slider
//! dragged holds one change, not each step. So the slider is not pulled
//! back under the person's hand by a reading older than the change, and
//! what is shown is the server's again within the bound. A change the
//! server refuses is said, every change held let go, and the state read
//! again.
//!
//! **Bounds.** Every request is answered within the [`super::connection`]'s
//! deadline, judged by [`Session::oldest`]; a packet is bounded by its
//! descriptor before it is read ([`atomos_pulseaudio::LIMIT`]); what waits to
//! be sent is bounded by [`QUEUE`], a server that reads none of it ending
//! the session. A reply to nothing asked breaks the protocol, and ends it.

use std::collections::BTreeMap;
use std::time::Instant;

use atomos_pulseaudio::{self as pulse, DESCRIPTOR, Direction, Events, Packet, Request};

use super::{Published, Snapshot};

/// The most bytes that wait to be sent: a request is a few dozen, a
/// person's changes a few at a time; a server that reads none of 64 KiB ends
/// the session here, before the queue grows without end.
pub const QUEUE: usize = 64 * 1024;

/// The name the client gives itself, as the server lists its clients.
pub const NAME: &str = "atomos-settingsd";

/// Why the session ended.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// What came breaks the protocol.
    #[error("the sound server's packet breaks the protocol")]
    Protocol(#[from] pulse::Error),
    /// The server answered a request of the session's own with an error:
    /// [`pulse::ACCESS`] where it refuses the client.
    #[error("the sound server answered error {0}")]
    Failed(u32),
    /// A reply, or an error, to a request never sent or answered already.
    #[error("the sound server answered tag {0}, which nothing waits for")]
    Unexpected(u32),
    /// More than [`QUEUE`] bytes waited to be sent.
    #[error("more than {QUEUE} bytes waited for the sound server to read them")]
    Flooded,
}

/// What a request waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Asked {
    /// The version, which says how the devices are written.
    Authenticate,
    /// The client's index, read for its form alone.
    Name,
    /// An acknowledgement of the subscription.
    Subscribe,
    /// A part of a reading.
    Part(Part),
    /// An acknowledgement of a change.
    Change,
}

/// A part of a reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Part {
    /// The server's defaults.
    Server,
    /// The devices of a direction.
    Devices(Direction),
    /// The cards, which name the devices' entries.
    Cards,
    /// The recordings.
    Recordings,
}

impl Part {
    /// Every part, in the order they are asked.
    const ALL: [Self; 5] = [
        Self::Server,
        Self::Devices(Direction::Output),
        Self::Devices(Direction::Input),
        Self::Cards,
        Self::Recordings,
    ];

    /// Its request.
    const fn request(self) -> Request {
        match self {
            Self::Server => Request::Server,
            Self::Devices(direction) => Request::Devices(direction),
            Self::Cards => Request::Cards,
            Self::Recordings => Request::Recordings,
        }
    }
}

/// A change sent and not yet shown by a reading.
#[derive(Debug)]
struct Held {
    /// The change.
    request: Request,
    /// When it was sent.
    sent: Instant,
    /// The changes of its kind and direction it replaced, and those they
    /// replaced, each once: sent before it and not yet let go, the server
    /// may take them after the reading that shows it.
    replaced: Vec<Request>,
    /// Whether it asked what neither the state last read said nor a change
    /// it replaced asked: only then is a reading that shows it a word that
    /// the server took it.
    told: bool,
}

/// What the session heard, for the daemon to act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Heard {
    /// A reading came whole: the state is new.
    Read,
    /// The server refused a change, with its error's number.
    Refused(u32),
}

/// A session with the server.
#[derive(Debug)]
pub struct Session {
    /// The next request's tag.
    tag: u32,
    /// What each request sent and not answered waits for, and when it was
    /// sent.
    waiting: BTreeMap<u32, (Asked, Instant)>,
    /// What waits to be sent.
    outgoing: Vec<u8>,
    /// What came and is not yet a whole packet.
    incoming: Vec<u8>,
    /// The parts the reading running still waits for; none where no reading
    /// runs.
    reading: Vec<Part>,
    /// Whether an event came while a reading ran: one more is asked after
    /// it.
    again: bool,
    /// The changes sent and not yet shown by a reading, oldest first: at
    /// most one of each kind and direction.
    held: Vec<Held>,
    /// The state the reading running fills.
    filling: Snapshot,
    /// The state last read whole, as the server said it; none before the
    /// first reading.
    read: Option<Snapshot>,
    /// What is shown: `read` with the changes held taken into it.
    snapshot: Option<Snapshot>,
}

impl Session {
    /// A session opening at `now`: its authentication, its name, its
    /// subscription and its first reading waiting to be sent.
    #[must_use]
    pub fn new(now: Instant) -> Self {
        let mut session = Self {
            tag: 0,
            waiting: BTreeMap::new(),
            outgoing: Vec::new(),
            incoming: Vec::new(),
            reading: Vec::new(),
            again: false,
            held: Vec::new(),
            filling: Snapshot::default(),
            read: None,
            snapshot: None,
        };
        let mut properties = BTreeMap::new();
        properties.insert(String::from("application.name"), NAME.to_owned());
        properties.insert(
            String::from("application.id"),
            String::from("de.ts13.atomos.SettingsDaemon"),
        );
        session.send(&Request::Authenticate, Asked::Authenticate, now);
        session.send(&Request::Name(properties), Asked::Name, now);
        session.send(
            &Request::Subscribe(Events::DEVICES.and(Events::CARDS).and(Events::RECORDINGS)),
            Asked::Subscribe,
            now,
        );
        session.read(now);
        session
    }

    /// `request` sent at `now`, waiting for `asked`.
    fn send(&mut self, request: &Request, asked: Asked, now: Instant) {
        let tag = self.tag;
        // A tag of the protocol's own, `INVALID`, is never one of a request.
        self.tag = tag.wrapping_add(1) % pulse::INVALID;
        self.waiting.insert(tag, (asked, now));
        self.outgoing.extend(pulse::packet(request, tag));
    }

    /// A reading of the state whole started at `now`.
    fn read(&mut self, now: Instant) {
        self.again = false;
        self.filling = Snapshot::default();
        self.reading = Part::ALL.to_vec();
        for part in Part::ALL {
            self.send(&part.request(), Asked::Part(part), now);
        }
    }

    /// What waits to be sent.
    #[must_use]
    pub fn outgoing(&self) -> &[u8] {
        &self.outgoing
    }

    /// `count` bytes of what waited were sent.
    pub fn sent(&mut self, count: usize) {
        self.outgoing.drain(..count.min(self.outgoing.len()));
    }

    /// When the request waiting longest for its answer was sent; none where
    /// every request is answered.
    #[must_use]
    pub fn oldest(&self) -> Option<Instant> {
        self.waiting.values().map(|(_, sent)| *sent).min()
    }

    /// The state last read whole, with the changes held taken into it; none
    /// before the first reading came.
    #[must_use]
    pub const fn snapshot(&self) -> Option<&Snapshot> {
        self.snapshot.as_ref()
    }

    /// `requests` sent at `now`, each taken into the state shown and held
    /// over the readings until one shows it, in the place of the change held
    /// of its kind and direction.
    ///
    /// # Errors
    ///
    /// [`Error::Flooded`] where more than [`QUEUE`] bytes wait to be sent.
    pub fn change(&mut self, requests: &[Request], now: Instant) -> Result<(), Error> {
        for request in requests {
            self.send(request, Asked::Change, now);
            let mut replaced = Vec::new();
            self.held.retain_mut(|older| {
                if !replaces(request, &older.request) {
                    return true;
                }
                for earlier in older.replaced.drain(..).chain([older.request.clone()]) {
                    if !replaced.contains(&earlier) {
                        replaced.push(earlier);
                    }
                }
                false
            });
            let told = !replaced.contains(request)
                && self.read.as_ref().is_none_or(|read| !shows(read, request));
            self.held.push(Held {
                request: request.clone(),
                sent: now,
                replaced,
                told,
            });
        }
        self.shown();
        self.bounded()
    }

    /// When the change held longest was sent; none where none is held.
    #[must_use]
    pub fn held(&self) -> Option<Instant> {
        self.held.first().map(|held| held.sent)
    }

    /// Every change sent before `before` let go, what the server said last
    /// shown in its place. Whether what is shown changed.
    pub fn settle(&mut self, before: Instant) -> bool {
        let shown = Published::of(self.snapshot.as_ref());
        self.held.retain(|held| held.sent >= before);
        self.shown();
        Published::of(self.snapshot.as_ref()) != shown
    }

    /// What is shown made again: the state read, the changes held taken into
    /// it in order.
    fn shown(&mut self) {
        self.snapshot = self.read.clone().map(|mut snapshot| {
            for held in &self.held {
                snapshot.apply(&held.request);
            }
            snapshot
        });
    }

    /// Whether what waits to be sent is within [`QUEUE`].
    fn bounded(&self) -> Result<(), Error> {
        if self.outgoing.len() > QUEUE {
            return Err(Error::Flooded);
        }
        Ok(())
    }

    /// `bytes` the server sent, at `now`: what each whole packet among them
    /// says, the rest kept for the next.
    ///
    /// # Errors
    ///
    /// [`Error`] where the server breaks the protocol, refuses a request of
    /// the session's own, or more than [`QUEUE`] bytes wait to be sent: the
    /// session ends.
    pub fn received(&mut self, bytes: &[u8], now: Instant) -> Result<Vec<Heard>, Error> {
        self.incoming.extend_from_slice(bytes);
        let mut heard = Vec::new();
        while let Some(packet) = self.packet()? {
            if let Some(said) = self.took(packet, now)? {
                heard.push(said);
            }
        }
        self.bounded()?;
        Ok(heard)
    }

    /// The next whole packet of what came, taken out of it; none where it
    /// has not all come.
    fn packet(&mut self) -> Result<Option<Packet>, Error> {
        let Some(descriptor) = self.incoming.first_chunk::<DESCRIPTOR>() else {
            return Ok(None);
        };
        let length = pulse::length(descriptor)?;
        let end = DESCRIPTOR + length;
        if self.incoming.len() < end {
            return Ok(None);
        }
        let packet = pulse::read(&self.incoming[DESCRIPTOR..end])?;
        self.incoming.drain(..end);
        Ok(Some(packet))
    }

    /// What `packet` says, taken at `now`.
    fn took(&mut self, packet: Packet, now: Instant) -> Result<Option<Heard>, Error> {
        let (tag, answer) = match packet {
            Packet::Event => {
                if self.reading.is_empty() {
                    self.read(now);
                } else {
                    self.again = true;
                }
                return Ok(None);
            }
            // The daemon opens no stream: a stream's word is no answer.
            Packet::Other(_) | Packet::Request { .. } | Packet::Killed { .. } => return Ok(None),
            Packet::Reply { tag, values } => (tag, Ok(values)),
            Packet::Failed { tag, code } => (tag, Err(code)),
        };
        let (asked, _) = self.waiting.remove(&tag).ok_or(Error::Unexpected(tag))?;
        let values = match (asked, answer) {
            (Asked::Change, Err(code)) => {
                // What is shown goes back to the server's word.
                self.held.clear();
                self.shown();
                if self.reading.is_empty() {
                    self.read(now);
                } else {
                    self.again = true;
                }
                return Ok(Some(Heard::Refused(code)));
            }
            (_, Err(code)) => return Err(Error::Failed(code)),
            (_, Ok(values)) => values,
        };
        match asked {
            Asked::Authenticate => {
                pulse::version(&values)?;
            }
            Asked::Name => {
                pulse::named(&values)?;
            }
            Asked::Subscribe | Asked::Change => pulse::acknowledged(&values)?,
            Asked::Part(part) => return self.part(part, &values, now),
        }
        Ok(None)
    }

    /// The part `part` of the reading running read from `values`, at `now`:
    /// the reading done where it was its last.
    fn part(&mut self, part: Part, values: &[u8], now: Instant) -> Result<Option<Heard>, Error> {
        match part {
            Part::Server => self.filling.defaults = pulse::defaults(values)?,
            Part::Devices(Direction::Output) => {
                self.filling.outputs = pulse::devices(values, Direction::Output)?;
            }
            Part::Devices(Direction::Input) => {
                self.filling.inputs = pulse::devices(values, Direction::Input)?;
            }
            Part::Cards => self.filling.cards = pulse::cards::cards(values)?,
            Part::Recordings => self.filling.recordings = pulse::streams::streams(values, true)?,
        }
        self.reading.retain(|waited| *waited != part);
        if !self.reading.is_empty() {
            return Ok(None);
        }
        let read = std::mem::take(&mut self.filling);
        // The newest change the reading shows that asked what neither the
        // server's last word nor a change it replaced asked, and every change
        // before it, let go: the server took them, as it takes them, in
        // order -- but a port, which the server may take after the default
        // asked behind it, only by a reading of its own. One that asked what
        // was already said -- as an unmuting does of a device the last
        // reading saw unmuted, before the muting held with it was taken, or
        // a muting again after a muting and an unmuting not yet taken -- is
        // shown by a reading from before it too, and lets nothing go.
        if let Some(seen) = self
            .held
            .iter()
            .rposition(|held| held.told && shows(&read, &held.request))
        {
            let mut place = 0;
            self.held.retain(|held| {
                let kept = place > seen
                    || (matches!(held.request, Request::Port(..)) && !shows(&read, &held.request));
                place += 1;
                kept
            });
        }
        self.read = Some(read);
        self.shown();
        if self.again {
            self.read(now);
        }
        Ok(Some(Heard::Read))
    }
}

/// Whether `newer` replaces `older` among the changes held: the same kind of
/// change to the same direction, the newer saying what is shown.
fn replaces(newer: &Request, older: &Request) -> bool {
    match (newer, older) {
        (Request::Volume(newer, ..), Request::Volume(older, ..))
        | (Request::Mute(newer, ..), Request::Mute(older, ..))
        | (Request::Default(newer, _), Request::Default(older, _)) => newer == older,
        (Request::Port(newer, device, _), Request::Port(older, earlier, _)) => {
            newer == older && device == earlier
        }
        _ => false,
    }
}

/// Whether `read` shows `request` taken: what it publishes is the same with
/// the request taken into it. A change of a device nobody is shown shows
/// at once -- but a port, which the default asked after it shows: it shows
/// where the device's active port is the one asked, or the device is gone.
fn shows(read: &Snapshot, request: &Request) -> bool {
    if let Request::Port(direction, name, port) = request {
        return read
            .devices(*direction)
            .find(|device| device.name == *name)
            .is_none_or(|device| device.port.as_ref() == Some(port));
    }
    let mut taken = read.clone();
    taken.apply(request);
    Published::of(Some(&taken)) == Published::of(Some(read))
}
