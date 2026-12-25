// SPDX-License-Identifier: Apache-2.0

//! The switch on a segment of a project's test world
//! ([the plan](../../../../docs/planning/the-project-test-world.md)): the
//! cards of every machine on one wire, and the prober's, joined as a switch
//! on a desk joins them -- on every wire of the machine under test, the
//! prober's alone beside it, and a provider's, whose port is patched into
//! the provider's own end.
//!
//! QEMU's socket networks join two ends and no more, so the test runs the
//! switch itself, as it runs a PPPoE provider: a datagram socket per port,
//! each card QEMU's end of one; a thread per port that takes in, and one
//! that sends out. It learns which port a source address came in on, sends
//! a frame for an address it knows to that port alone, floods broadcast,
//! multicast and frames for an address it does not know to every other
//! port, and never sends a frame back where it came from. A VLAN tag is
//! part of the frame, passed as it is.
//!
//! Each port queues what goes out of it, [`QUEUED`] frames at most, as a
//! switch's port does: a card that does not read -- a machine stopped where
//! it is -- fills its own queue and loses what comes after, and every other
//! port goes on. Sent straight from the port a frame came in on, one card
//! that took nothing would stop every frame behind it.
//!
//! Its links are degraded and cleared as the [`Conditions`] it is handed
//! say ([`super::impairment`], M3.175): each frame a port sends on is held,
//! or lost, by that port's line, and a held frame is sent by the line out, a
//! thread of its own, when it is to leave. A clear link queues it at once
//! where it goes.
//!
//! Its sockets are bound and sent to through the run's directory's
//! descriptor ([`atomos_qemu::directory`]), as a run's directory under a
//! deep cache and a long network name together are longer than a socket's
//! address holds.

use std::collections::{HashMap, VecDeque};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;
use atomos_qemu::directory::Directory;
use atomos_qemu::machine::Network;

use super::impairment::{Conditions, Line};

/// How long a port waits for a frame before it looks whether it is to stop.
const LOOKING: Duration = Duration::from_millis(100);

/// How many frames wait at a port for its card to take them: a switch's
/// queue at a port, past which what comes is dropped.
const QUEUED: usize = 256;

/// The longest frame a card sends: a full Ethernet frame with a VLAN tag,
/// and room.
const LONGEST: usize = 2048;

/// A hardware address, as a frame carries it.
type Address = [u8; 6];

/// One segment's switch, running until it is dropped.
pub(crate) struct Switch {
    /// Each port's ends: the card's, which QEMU binds -- or, patched, the
    /// end the switch sends to, which is not its own -- and the switch's.
    ends: Vec<(PathBuf, PathBuf)>,
    /// Which ports are patched.
    patched: Vec<bool>,
    stop: Arc<AtomicBool>,
    /// Woken to stop: the line out, which waits for its next frame's time.
    shared: Arc<Ports>,
    workers: Vec<JoinHandle<()>>,
}

impl std::fmt::Debug for Switch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Switch")
            .field("ports", &self.ends.len())
            .finish_non_exhaustive()
    }
}

/// What every port reads and writes: its own socket, and where each card is
/// -- its address, through the directory held with it.
struct Ports {
    sockets: Vec<UnixDatagram>,
    cards: Vec<PathBuf>,
    /// What goes out of each port, waiting for its card.
    queues: Vec<SyncSender<Vec<u8>>>,
    _directory: Directory,
    /// Which port each source address was last seen on.
    learned: Mutex<HashMap<Address, usize>>,
    /// The links of the segment, degraded or clear.
    conditions: Arc<Conditions>,
    /// Each port's line out, and the frames held on it.
    held: Mutex<Held>,
    /// Told when a frame is held, or the switch stops.
    waiting: Condvar,
}

/// Each port's line out, and the frames held on it until they leave, in
/// the order they came: a frame stays here until it is sent, so that one
/// after it is held behind it rather than sent past it.
struct Held {
    lines: Vec<Line>,
    frames: Vec<VecDeque<(Instant, Vec<u8>)>>,
}

impl Ports {
    /// Where `frame`, in on `from`, goes: the port its destination was seen
    /// on, or every other one.
    fn onward(&self, from: usize, frame: &[u8]) -> Vec<usize> {
        let (Some(destination), Some(source)) = (address(frame, 0), address(frame, 6)) else {
            return Vec::new();
        };
        let mut learned = self.learned.lock().unwrap_or_else(PoisonError::into_inner);
        // A multicast source is no card's address.
        if source[0] & 1 == 0 {
            learned.insert(source, from);
        }
        match learned.get(&destination) {
            // Group addresses -- broadcast among them -- are never learned.
            Some(&to) if destination[0] & 1 == 0 => {
                if to == from {
                    Vec::new()
                } else {
                    vec![to]
                }
            }
            _ => (0..self.cards.len()).filter(|port| *port != from).collect(),
        }
    }

    fn held(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// `frame`, in at `now`, sent on to each of `onward` as its line lets
    /// it: at once where nothing holds it, held where the link holds it or
    /// a frame before it still is, or lost.
    fn forward(&self, onward: &[usize], frame: &[u8], now: Instant) {
        let mut at_once = Vec::with_capacity(onward.len());
        {
            let mut held = self.held();
            for &to in onward {
                match self.conditions.departure(&mut held.lines[to], now) {
                    None => {}
                    Some(leaves) if leaves <= now && held.frames[to].is_empty() => {
                        at_once.push(to);
                    }
                    Some(leaves) => {
                        held.frames[to].push_back((leaves, frame.to_vec()));
                        self.waiting.notify_one();
                    }
                }
            }
        }
        for to in at_once {
            self.send(to, frame);
        }
    }

    /// Queued at the port `to` for its card: a port whose queue is full
    /// drops the frame, as a switch's does.
    fn send(&self, to: usize, frame: &[u8]) {
        let _ = self.queues[to].try_send(frame.to_vec());
    }

    /// The line out, until `stop`: each held frame sent when it is to leave,
    /// and taken off its line only once it is sent.
    #[expect(
        clippy::disallowed_methods,
        reason = "the line out waits until its next held frame is due to leave, the delay the switch lays on the line, or for a change before it"
    )]
    fn line_out(&self, stop: &AtomicBool) {
        let mut held = self.held();
        // Ordering: Relaxed -- a stop flag that is only polled and publishes no data: on
        // seeing it the line out only ends, reading nothing the stopper wrote before it.
        // Ordering: Relaxed -- a stop flag looked for between frames; it publishes no data,
        // and on seeing it the thread only ends.
        while !stop.load(Ordering::Relaxed) {
            let now = Instant::now();
            let due: Vec<(usize, Vec<u8>)> = held
                .frames
                .iter()
                .enumerate()
                .flat_map(|(to, frames)| {
                    frames
                        .iter()
                        .take_while(|(leaves, _)| *leaves <= now)
                        .map(move |(_, frame)| (to, frame.clone()))
                })
                .collect();
            if due.is_empty() {
                let next = held
                    .frames
                    .iter()
                    .filter_map(|frames| frames.front().map(|(leaves, _)| *leaves))
                    .min()
                    .map_or(LOOKING, |leaves| leaves.saturating_duration_since(now));
                held = self
                    .waiting
                    .wait_timeout(held, next.min(LOOKING))
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
                continue;
            }
            drop(held);
            for (to, frame) in &due {
                self.send(*to, frame);
            }
            held = self.held();
            for (to, _) in &due {
                held.frames[*to].pop_front();
            }
        }
    }
}

/// The port `port`'s queue, `outgoing`, sent to its card until `stop`.
#[expect(
    clippy::disallowed_methods,
    reason = "the test world's switch forwards a frame to the datagram socket of the QEMU card its port joins (ci/datagram-senders.tsv)"
)]
fn sending_out(shared: &Ports, port: usize, outgoing: &Receiver<Vec<u8>>, stop: &AtomicBool) {
    // A card that takes nothing for LOOKING loses the frame; the stop is
    // looked for between frames.
    let mut socket = Uninterrupted::new(&shared.sockets[port], LOOKING);
    // Ordering: Relaxed -- a stop flag looked for between frames; it publishes no data, and
    // on seeing it the thread only ends.
    while !stop.load(Ordering::Relaxed) {
        #[expect(
            clippy::disallowed_methods,
            reason = "the port's queue taken a frame at a time, the stop looked for between frames: the switch's own pace"
        )]
        let Ok(frame) = outgoing.recv_timeout(LOOKING) else {
            continue;
        };
        // Sent to by name, from the port the card is on: a card QEMU has
        // not bound yet, or no longer has, loses the frame, as a cable not
        // plugged in does.
        let _ = socket.sent(|socket| socket.send_to(&frame, &shared.cards[port]));
    }
}

/// The six bytes at `at` of `frame`, where it is long enough to hold them.
fn address(frame: &[u8], at: usize) -> Option<Address> {
    frame.get(at..at + 6)?.try_into().ok()
}

/// A port of a switch: one a card is to be plugged into, or one patched
/// into a datagram end that is there already -- a provider's, which sends
/// to the card's socket and listens at its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Port {
    /// A card's, its ends named after the switch.
    Card,
    /// Patched into what a card would have been plugged into: the switch
    /// binds the card's end and sends to the other.
    Patched(Network),
}

impl Switch {
    /// A switch of `ports`, its sockets in `at`, named after `name` -- each
    /// card's port's end `<name>-<port>.switch.sock`, the card's
    /// `<name>-<port>.card.sock` -- its links as `conditions` say.
    ///
    /// # Errors
    ///
    /// Where `at` cannot be opened, or a socket not be made or has no
    /// address, or a patched port's end is no datagram one.
    pub(crate) fn start(
        at: &Path,
        name: &str,
        ports: &[Port],
        conditions: Arc<Conditions>,
    ) -> Result<Self, std::io::Error> {
        let directory = Directory::open(at)?;
        let address = |socket: &Path| directory.address(socket).map_err(std::io::Error::from);
        let mut sockets = Vec::with_capacity(ports.len());
        let mut cards = Vec::with_capacity(ports.len());
        let mut ends = Vec::with_capacity(ports.len());
        for (index, port) in ports.iter().enumerate() {
            let (ours, card) = match port {
                Port::Card => (
                    at.join(format!("{name}-{index}.switch.sock")),
                    at.join(format!("{name}-{index}.card.sock")),
                ),
                Port::Patched(Network::Datagram { local, remote }) => {
                    (local.clone(), remote.clone())
                }
                Port::Patched(other) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("a switch's port is patched into a datagram end, not {other:?}"),
                    ));
                }
            };
            // Neither left over from an earlier run; a patched port's other
            // end is the provider's own.
            let _ = std::fs::remove_file(&ours);
            if *port == Port::Card {
                let _ = std::fs::remove_file(&card);
            }
            let socket = UnixDatagram::bind(address(&ours)?)?;
            cards.push(address(&card)?);
            ends.push((card, ours));
            sockets.push(socket);
        }
        // Each line's draws seeded apart, from the system's randomness: no
        // machine under test can guess which of its frames are lost.
        let mut lines = Vec::with_capacity(ports.len());
        for _ in ports {
            let seed =
                atomos_cryptography::random::public_array::<8>().map_err(std::io::Error::other)?;
            lines.push(Line::seeded(u64::from_le_bytes(seed)));
        }
        let (queues, outgoing): (Vec<_>, Vec<_>) = (0..ports.len())
            .map(|_| std::sync::mpsc::sync_channel(QUEUED))
            .unzip();
        let shared = Arc::new(Ports {
            sockets,
            cards,
            queues,
            _directory: directory,
            learned: Mutex::new(HashMap::new()),
            conditions,
            held: Mutex::new(Held {
                lines,
                frames: vec![VecDeque::new(); ports.len()],
            }),
            waiting: Condvar::new(),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let mut workers: Vec<JoinHandle<()>> = (0..ports.len())
            .map(|port| {
                let (shared, stop) = (Arc::clone(&shared), Arc::clone(&stop));
                std::thread::spawn(move || {
                    let mut frame = [0_u8; LONGEST];
                    // Looked for at least every LOOKING, for the stop; a
                    // signal never ends a wait sooner.
                    let mut socket = Uninterrupted::new(&shared.sockets[port], LOOKING);
                    // Ordering: Relaxed -- a stop flag that is only polled and publishes no
                    // data: on seeing it the port only ends, reading nothing written before it.
                    while !stop.load(Ordering::Relaxed) {
                        let Ok(length) = socket.received(|socket| socket.recv(&mut frame)) else {
                            continue;
                        };
                        let frame = &frame[..length];
                        shared.forward(&shared.onward(port, frame), frame, Instant::now());
                    }
                })
            })
            .collect();
        for (port, outgoing) in outgoing.into_iter().enumerate() {
            let (sending, stopped) = (Arc::clone(&shared), Arc::clone(&stop));
            workers.push(std::thread::spawn(move || {
                sending_out(&sending, port, &outgoing, &stopped);
            }));
        }
        {
            let (shared, stop) = (Arc::clone(&shared), Arc::clone(&stop));
            workers.push(std::thread::spawn(move || shared.line_out(&stop)));
        }
        Ok(Self {
            ends,
            patched: ports.iter().map(|port| *port != Port::Card).collect(),
            stop,
            shared,
            workers,
        })
    }

    /// What the card on `port`, a card's, is plugged into: its end, sending
    /// to the switch's.
    pub(crate) fn network(&self, port: usize) -> Network {
        let (card, ours) = &self.ends[port];
        Network::Datagram {
            local: card.clone(),
            remote: ours.clone(),
        }
    }
}

impl Drop for Switch {
    fn drop(&mut self) {
        // Ordering: Relaxed -- a stop flag that publishes no data: the workers that poll it
        // only end, reading nothing written here before it; `join` below synchronises.
        self.stop.store(true, Ordering::Relaxed);
        {
            // Under the line's lock, so that the line out is either before
            // its look at the stop or waiting, and so told.
            let _held = self.shared.held();
            self.shared.waiting.notify_all();
        }
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
        // A patched port's other end is the provider's, to take away.
        for ((card, ours), patched) in self.ends.iter().zip(&self.patched) {
            if !patched {
                let _ = std::fs::remove_file(card);
            }
            let _ = std::fs::remove_file(ours);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use atomos_cryptography::tls::Uninterrupted;
    use atomos_qemu::directory::Directory;
    use atomos_qemu::machine::Network;
    use atomos_statistics::{Level, Sample};
    use atomos_testkit::timeout::Timeout;

    use super::super::impairment::{Conditions, Counted, Impairment};
    use super::{Port, Switch};

    /// A switch of `ports` cards' ports whose links nothing degrades.
    fn clear(at: &std::path::Path, name: &str, ports: usize) -> std::io::Result<Switch> {
        Switch::start(
            at,
            name,
            &vec![Port::Card; ports],
            Arc::new(Conditions::default()),
        )
    }

    /// A card on a port, as QEMU's end of it is: bound where the switch
    /// sends to it, sending to the switch's end -- each by its address
    /// through the directory, as QEMU started there names them.
    struct Card {
        socket: UnixDatagram,
        switch: PathBuf,
    }

    impl Card {
        fn on(directory: &Directory, name: &str, port: usize) -> Self {
            let at = |end: &str| {
                directory
                    .address(&directory.path().join(format!("{name}-{port}.{end}.sock")))
                    .expect("an address")
            };
            Self {
                socket: UnixDatagram::bind(at("card")).expect("a card's end"),
                switch: at("switch"),
            }
        }

        #[expect(
            clippy::disallowed_methods,
            reason = "the test world's switch forwards a frame to the datagram socket of the QEMU card its port joins (ci/datagram-senders.tsv)"
        )]
        fn send(&self, frame: &[u8]) {
            self.socket.send_to(frame, &self.switch).expect("sent");
        }

        /// The next frame that arrives within `patience` -- a stop and a
        /// continue of the test's process never cutting the wait short --
        /// or none.
        fn within(&self, patience: Duration) -> Option<Vec<u8>> {
            let mut frame = [0_u8; 2048];
            let length = Uninterrupted::new(&self.socket, patience)
                .received(|socket| socket.recv(&mut frame))
                .ok()?;
            Some(frame[..length].to_vec())
        }

        /// A frame that is to arrive: waited for long enough that a loaded
        /// machine is not taken for a switch that lost it.
        fn heard(&self) -> Option<Vec<u8>> {
            self.within(Timeout::Answer.duration())
        }

        /// The next frame already queued for the card, without waiting; none
        /// where nothing is.
        fn queued(&self) -> Option<Vec<u8>> {
            self.socket.set_nonblocking(true).expect("not waiting");
            let mut frame = [0_u8; 2048];
            let received = self.socket.recv(&mut frame);
            self.socket.set_nonblocking(false).expect("waiting again");
            match received {
                Ok(length) => Some(frame[..length].to_vec()),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => None,
                Err(error) => panic!("{}", atomos_error::said(&error)),
            }
        }
    }

    /// A broadcast from `source` that marks the end of what came before it.
    fn marker(source: [u8; 6]) -> Vec<u8> {
        frame(BROADCAST, source, b"\x88\xb5marker")
    }

    /// Holds that the frames `cards[from]` sent reached no card but as the
    /// test heard them: a [`marker`] from `source`, the card's address, sent
    /// behind them is the next frame of every other card, and nothing is
    /// queued for the sender's. A port's thread forwards what comes in on it
    /// one frame after another, every send of a frame made before it takes
    /// the next, and a datagram sent to a card is in the card's queue when
    /// its send returns: whatever the frames before the marker sent any card
    /// is there ahead of it once it is heard.
    fn nothing_more(cards: &[Card], from: usize, source: [u8; 6]) {
        let marker = marker(source);
        cards[from].send(&marker);
        for (index, card) in cards.iter().enumerate() {
            if index != from {
                assert_eq!(
                    card.heard().as_deref(),
                    Some(marker.as_slice()),
                    "nothing ahead of the marker on card {index}"
                );
            }
        }
        assert_eq!(cards[from].queued(), None, "nothing back to the sender");
    }

    /// A frame from `source` to `destination`, of `kind` and a payload.
    fn frame(destination: [u8; 6], source: [u8; 6], rest: &[u8]) -> Vec<u8> {
        [&destination[..], &source[..], rest].concat()
    }

    const A: [u8; 6] = [0x52, 0x54, 0, 0, 0, 0xa];
    const B: [u8; 6] = [0x52, 0x54, 0, 0, 0, 0xb];
    const C: [u8; 6] = [0x52, 0x54, 0, 0, 0, 0xc];
    const BROADCAST: [u8; 6] = [0xff; 6];

    /// Partition of the frames a switch is handed -- broadcast, unicast to an
    /// address learned and to one not, tagged, a runt; oracle IEEE 802.1Q's
    /// forwarding (flood what is not learned, never back where it came
    /// from). That a frame did not reach a card is held behind a marker
    /// ([`nothing_more`]), never after a while.
    #[test]
    fn a_switch_floods_what_it_does_not_know_and_sends_the_rest_where_it_learned() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-switch-")
            .tempdir()
            .expect("a directory of the test's own");
        // A run's directory under a deep cache, and a network of the longest
        // name a network has, a label's 63 bytes: every socket's path longer
        // than a socket's address holds.
        let at = atomos_testkit::qemu::deeper_than_an_address(temporary.path());
        let at = at.as_path();
        let name = "l".repeat(63);
        let switch = clear(at, &name, 3).expect("a switch");
        assert_eq!(
            switch.network(2),
            Network::Datagram {
                local: at.join(format!("{name}-2.card.sock")),
                remote: at.join(format!("{name}-2.switch.sock")),
            }
        );
        let directory = Directory::open(at).expect("the run's directory");
        let cards: Vec<Card> = (0..3)
            .map(|port| Card::on(&directory, &name, port))
            .collect();

        // A broadcast from A, an ARP request's: to B and to C, not back.
        let asked = frame(BROADCAST, A, b"\x08\x06who-has");
        cards[0].send(&asked);
        assert_eq!(cards[1].heard().as_deref(), Some(asked.as_slice()));
        assert_eq!(cards[2].heard().as_deref(), Some(asked.as_slice()));
        // Never back where it came from.
        nothing_more(&cards, 0, A);

        // B answers A, whom the switch learned is on port 0: to A alone.
        let answered = frame(A, B, b"\x08\x06is-at");
        cards[1].send(&answered);
        assert_eq!(cards[0].heard().as_deref(), Some(answered.as_slice()));
        // A unicast for A is A's.
        nothing_more(&cards, 1, B);

        // To an address nobody has sent from: flooded, as a switch does.
        let unknown = frame(C, A, b"\x08\x00hello");
        cards[0].send(&unknown);
        assert_eq!(cards[1].heard().as_deref(), Some(unknown.as_slice()));
        assert_eq!(cards[2].heard().as_deref(), Some(unknown.as_slice()));

        // C speaks, and is learned: A's next frame to it goes to C alone.
        cards[2].send(&frame(BROADCAST, C, b"\x08\x06gratuitous"));
        let _ = (cards[0].heard(), cards[1].heard());
        cards[0].send(&unknown);
        assert_eq!(cards[2].heard().as_deref(), Some(unknown.as_slice()));
        nothing_more(&cards, 0, A);

        // A tagged frame is passed as it is, its tag and all.
        let tagged = frame(BROADCAST, B, b"\x81\x00\x00\x14\x08\x06tagged");
        cards[1].send(&tagged);
        assert_eq!(cards[0].heard().as_deref(), Some(tagged.as_slice()));
        assert_eq!(cards[2].heard().as_deref(), Some(tagged.as_slice()));

        // To B from B's own port, where B was learned: back nowhere, as a
        // switch filters a frame for the segment it came from. A port's
        // frames go on in the order they came, so the broadcast B sends
        // next is the first frame either other port hears.
        cards[1].send(&frame(B, [0x02, 0, 0, 0, 0, 0x0d], b"\x08\x00local"));
        let after = frame(BROADCAST, B, b"\x08\x00after");
        cards[1].send(&after);
        assert_eq!(
            cards[0].heard().as_deref(),
            Some(after.as_slice()),
            "filtered"
        );
        assert_eq!(
            cards[2].heard().as_deref(),
            Some(after.as_slice()),
            "filtered"
        );

        // A group address as the source is no card's: the frame is sent on
        // as its destination says, its source never learned, so a frame to
        // the group is flooded as one to any group is.
        let group = [0x01, 0x00, 0x5e, 0x00, 0x00, 0x01];
        let from_a_group = frame(BROADCAST, group, b"\x08\x00odd");
        cards[2].send(&from_a_group);
        assert_eq!(cards[0].heard().as_deref(), Some(from_a_group.as_slice()));
        assert_eq!(cards[1].heard().as_deref(), Some(from_a_group.as_slice()));
        assert!(
            !switch
                .shared
                .learned
                .lock()
                .expect("unpoisoned")
                .contains_key(&group),
            "a group source is never learned"
        );
        let to_the_group = frame(group, A, b"\x08\x00to the group");
        cards[0].send(&to_the_group);
        assert_eq!(cards[1].heard().as_deref(), Some(to_the_group.as_slice()));
        assert_eq!(cards[2].heard().as_deref(), Some(to_the_group.as_slice()));

        // A runt is nobody's frame.
        cards[0].send(b"short");
        nothing_more(&cards, 0, A);
        assert_eq!(format!("{switch:?}"), "Switch { ports: 3, .. }");
        drop(switch);
        assert!(
            !at.join(format!("{name}-0.switch.sock")).exists(),
            "its sockets go with it"
        );
    }

    #[test]
    fn a_card_that_takes_nothing_loses_its_own_frames_and_the_others_go_on() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-switch-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let switch = clear(at, "lan", 3).expect("a switch");
        let directory = Directory::open(at).expect("the run's directory");
        let cards: Vec<Card> = (0..3)
            .map(|port| Card::on(&directory, "lan", port))
            .collect();
        // C speaks, and is learned; then it takes nothing more -- a machine
        // stopped where it is -- while A sends it far more than its queue
        // and its socket's hold.
        cards[2].send(&frame(BROADCAST, C, b"\x08\x06gratuitous"));
        let _ = (cards[0].heard(), cards[1].heard());
        let flood = frame(C, A, b"\x08\x00for-c");
        for _ in 0..4 * (super::QUEUED + 1024) {
            cards[0].send(&flood);
        }
        // A and B still reach each other, each way, through the ports
        // that sent C everything it would not take.
        let to_b = frame(B, A, b"\x08\x00to-b");
        cards[0].send(&to_b);
        assert_eq!(cards[1].heard().as_deref(), Some(to_b.as_slice()));
        let to_a = frame(A, B, b"\x08\x00to-a");
        cards[1].send(&to_a);
        assert_eq!(cards[0].heard().as_deref(), Some(to_a.as_slice()));
        // And C, reading again, is given what its queue held.
        assert_eq!(cards[2].heard().as_deref(), Some(flood.as_slice()));
        drop(switch);
    }

    #[test]
    fn a_switch_whose_directory_is_none_or_whose_sockets_have_no_address_is_not_started() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let missing = clear(&temporary.path().join("missing"), "lan", 1).expect_err("no directory");
        assert_eq!(missing.kind(), std::io::ErrorKind::NotFound);
        // A name so long that even the directory's descriptor leaves its
        // socket no address.
        let unaddressed = clear(temporary.path(), &"l".repeat(90), 1).expect_err("no address");
        assert_eq!(unaddressed.kind(), std::io::ErrorKind::InvalidInput);
        assert!(
            unaddressed
                .to_string()
                .contains("and a socket's address holds 107"),
            "{}",
            atomos_error::said(&unaddressed)
        );
    }

    /// The run's directory of a switch test, and a directory held on it.
    fn directory_of(temporary: &tempfile::TempDir) -> Directory {
        Directory::open(temporary.path()).expect("the run's directory")
    }

    /// The `index`th frame of a stream, a broadcast from A that says its
    /// place.
    fn numbered(index: u32) -> Vec<u8> {
        frame(
            BROADCAST,
            A,
            &[b"\x88\xb5".as_slice(), &index.to_be_bytes()].concat(),
        )
    }

    /// Once the switch has taken `frames` frames while the links are
    /// degraded -- the event a test waits for before it clears them, so that
    /// none is cleared before the switch saw it -- within the patience an
    /// answer is given.
    fn taken(conditions: &Conditions, frames: u64) {
        let deadline = Instant::now() + Timeout::Answer.duration();
        while conditions.counted().frames < frames {
            assert!(Instant::now() < deadline, "the switch took no frame");
            std::thread::yield_now();
        }
    }

    /// The place a frame of [`numbered`] says.
    fn place(frame: &[u8]) -> u32 {
        u32::from_be_bytes(frame[14..18].try_into().expect("four bytes"))
    }

    #[test]
    fn a_degraded_switch_holds_or_loses_each_frame_and_a_cleared_one_passes_them_in_order() {
        // Requirement: M3.175, every frame held by the delay and dropped by
        // the loss, and every frame passed once the link is clear, none
        // overtaking one held. Technique: a scenario over the switch's real
        // sockets; oracle: the profile's least delay, a lower bound that
        // load only lengthens (CONTRIBUTING rule 45), and the order sent. A
        // lost frame is held lost behind a marker sent once the link is
        // clear, which comes behind every frame before it, never after a
        // while.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let conditions = Arc::new(Conditions::default());
        let switch = Switch::start(
            temporary.path(),
            "lan",
            &[Port::Card, Port::Card],
            Arc::clone(&conditions),
        )
        .expect("a switch");
        let directory = directory_of(&temporary);
        let (a, b) = (
            Card::on(&directory, "lan", 0),
            Card::on(&directory, "lan", 1),
        );

        // Everything lost.
        conditions.impose(Impairment::Loss {
            per_million: 1_000_000,
        });
        a.send(&numbered(0));
        taken(&conditions, 1);
        let counted = conditions.clear();
        let marker = marker(A);
        a.send(&marker);
        assert_eq!(
            b.heard().as_deref(),
            Some(marker.as_slice()),
            "a lost frame never arrives"
        );
        assert_eq!((counted.frames, counted.lost), (1, 1));

        // Each held for its least at the least, all in the order sent.
        let least = Duration::from_millis(400);
        conditions.impose(Impairment::Delay {
            least,
            spread: Duration::from_millis(30),
        });
        let sent: Vec<Instant> = (0..10)
            .map(|index| {
                let at = Instant::now();
                a.send(&numbered(index));
                at
            })
            .collect();
        for (index, at) in sent.iter().enumerate() {
            let heard = b.heard().expect("a held frame arrives");
            assert!(at.elapsed() >= least, "held {:?}", at.elapsed());
            assert_eq!(place(&heard), u32::try_from(index).expect("a place"));
        }
        let counted = conditions.clear();
        assert_eq!((counted.frames, counted.lost), (10, 0));
        assert!(counted.shortest >= Some(least), "{counted:?}");

        // Cleared while a frame is held: the next one comes behind it.
        conditions.impose(Impairment::Delay {
            least,
            spread: Duration::ZERO,
        });
        let held = Instant::now();
        a.send(&numbered(20));
        taken(&conditions, 1);
        conditions.clear();
        a.send(&numbered(21));
        let first = b.heard().expect("passed");
        assert!(held.elapsed() >= least, "the first was held");
        let second = b.heard().expect("passed");
        assert_eq!(
            [place(&first), place(&second)],
            [20, 21],
            "none overtakes one held"
        );
        // And a clear link passes what comes after, untouched.
        let after = numbered(22);
        a.send(&after);
        assert_eq!(b.heard().as_deref(), Some(after.as_slice()));
        drop(switch);
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the test world's switch forwards a frame to the datagram socket of the QEMU card its port joins (ci/datagram-senders.tsv)"
    )]
    fn a_port_patched_into_a_provider_s_end_joins_a_card_to_it() {
        // Requirement: the provider's wire runs through the switch, its port
        // bound where the provider sends to the card, sending where the
        // provider listens. Technique: a scenario with a stand-in
        // provider's socket; oracle: the frames each side sent.
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let directory = directory_of(&temporary);
        let at = |name: &str| temporary.path().join(name);
        let provider =
            UnixDatagram::bind(directory.address(&at("provider.sock")).expect("an address"))
                .expect("the provider's end");
        let switch = Switch::start(
            temporary.path(),
            "wire",
            &[
                Port::Card,
                Port::Patched(Network::Datagram {
                    local: at("card.sock"),
                    remote: at("provider.sock"),
                }),
            ],
            Arc::new(Conditions::default()),
        )
        .expect("a switch");
        let card = Card::on(&directory, "wire", 0);
        let asked = frame(BROADCAST, A, b"\x88\x63padi");
        card.send(&asked);
        let mut heard = [0_u8; 2048];
        let length = Uninterrupted::new(&provider, Timeout::Answer.duration())
            .received(|socket| socket.recv(&mut heard))
            .expect("the provider hears the card");
        assert_eq!(&heard[..length], asked.as_slice());
        let offered = frame(A, B, b"\x88\x63pado");
        provider
            .send_to(
                &offered,
                directory.address(&at("card.sock")).expect("an address"),
            )
            .expect("sent");
        assert_eq!(card.heard().as_deref(), Some(offered.as_slice()));
        drop(switch);
        assert!(!at("card.sock").exists(), "its own end goes with it");
        assert!(at("provider.sock").exists(), "the provider's stays");

        // Patched into anything but a datagram end: refused.
        let refused = Switch::start(
            temporary.path(),
            "wire",
            &[Port::Patched(Network::Stream {
                socket: at("stream.sock"),
                listens: false,
            })],
            Arc::new(Conditions::default()),
        )
        .expect_err("no datagram end");
        assert_eq!(refused.kind(), std::io::ErrorKind::InvalidInput);
    }

    /// The place of the frame that ends a run of the switch's measurement:
    /// no frame of the run is numbered so.
    const END: u32 = u32::MAX;

    /// One run of the measurement over the cards `a` and `b`: `frames`
    /// frames sent from `a`, one every half a millisecond, each heard at
    /// `b` with when it arrived; where the link is `impaired`, the run's
    /// end sent once the switch has taken every frame. What `b` heard --
    /// each frame's place and arrival --, when each was sent, and what the
    /// switch counted.
    fn a_run(
        (a, b): (&Card, &Card),
        conditions: &Conditions,
        impaired: bool,
        frames: u32,
    ) -> (Vec<(u32, Instant)>, Vec<Instant>, Counted) {
        std::thread::scope(|scope| {
            let receiving = scope.spawn(|| {
                let mut heard = Vec::new();
                loop {
                    let frame = b.heard().expect("the run's end arrives");
                    if place(&frame) == END {
                        break heard;
                    }
                    heard.push((place(&frame), Instant::now()));
                }
            });
            let start = Instant::now();
            let sent: Vec<Instant> = (0..frames)
                .map(|index| {
                    let due = start + Duration::from_micros(500) * index;
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "the case's pacing: a measurement's stream of frames sent at its spacing, 500 microseconds apart, the profile's subject"
                    )]
                    std::thread::sleep(due.saturating_duration_since(Instant::now()));
                    let at = Instant::now();
                    a.send(&numbered(index));
                    at
                })
                .collect();
            if impaired {
                taken(conditions, u64::from(frames));
            }
            let counted = conditions.clear();
            a.send(&numbered(END));
            (receiving.join().expect("received"), sent, counted)
        })
    }

    #[test]
    #[ignore = "a measurement: run it with --ignored when the switch's line out or a profile changes"]
    fn the_switch_holds_each_profile_over_a_run_of_frames() {
        // Measurement 0199 (M3.175): 60,000 frames a run, one every half a
        // millisecond, through a switch's real sockets and threads -- on a
        // clear link, for the switch's own time, then delayed, then lossy --
        // each frame's time from its send to its arrival, and the share
        // lost, against the profile's bounds and the binomial bound. A run
        // ends with a frame of its own place, sent once the switch has taken
        // every frame and the link is clear: it comes behind every frame
        // held, and no frame comes after it.
        const FRAMES: u32 = 60_000;
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let conditions = Arc::new(Conditions::default());
        let _switch = Switch::start(
            temporary.path(),
            "lan",
            &[Port::Card, Port::Card],
            Arc::clone(&conditions),
        )
        .expect("a switch");
        let directory = directory_of(&temporary);
        let (a, b) = (
            Card::on(&directory, "lan", 0),
            Card::on(&directory, "lan", 1),
        );
        for impairment in [None, Some(Impairment::DELAY), Some(Impairment::LOSS)] {
            if let Some(impairment) = impairment {
                conditions.impose(impairment);
            }
            let (heard, sent, counted) = a_run((&a, &b), &conditions, impairment.is_some(), FRAMES);
            let held: Vec<f64> = heard
                .iter()
                .map(|(index, at)| {
                    at.duration_since(sent[usize::try_from(*index).expect("a place")])
                        .as_secs_f64()
                        * 1e3
                })
                .collect();
            let in_order = heard.windows(2).all(|pair| pair[0].0 < pair[1].0);
            // In milliseconds, each quantile by the one definition
            // (Hyndman and Fan's eighth).
            let sample = Sample::new(&held).expect("a frame arrived");
            let quantile = |level: f64| sample.quantile(Level::new(level).expect("a level"));
            let arrived = f64::from(u32::try_from(held.len()).expect("a count"));
            let mean = held.iter().sum::<f64>() / arrived;
            println!(
                "{}: {FRAMES} sent, {} arrived ({} of {} lost by the switch's count), in order: \
                 {in_order}; ms from send to arrival: least {:.3}, median {:.3}, mean \
                 {mean:.3}, 99 % {:.3}, 99.9 % {:.3}, most {:.3}",
                impairment.map_or("clear", Impairment::source),
                heard.len(),
                counted.lost,
                counted.frames,
                sample.least(),
                sample.median(),
                quantile(0.99),
                quantile(0.999),
                sample.most()
            );
            assert!(in_order);
            match impairment {
                None => assert_eq!(heard.len(), sent.len()),
                Some(Impairment::Delay { least, spread }) => {
                    assert_eq!(counted.lost, 0);
                    assert!(sample.least() >= least.as_secs_f64() * 1e3);
                    // The profile's longest, and what the host's scheduler
                    // adds to the line out's sends.
                    assert!(quantile(0.999) <= (least + spread).as_secs_f64() * 1e3 + 5.0);
                    // The course's mean: as good as half its draws, each
                    // the uniform's deviation.
                    let draws = f64::from(FRAMES) * 0.5 / 50.0 / 2.0;
                    let deviation = 50.0 / 12_f64.sqrt() / draws.sqrt();
                    assert!((mean - 100.0).abs() <= 6.1 * deviation, "{mean}");
                }
                Some(Impairment::Loss { per_million }) => {
                    assert_eq!(
                        u64::try_from(heard.len()).expect("a count"),
                        counted.frames - counted.lost
                    );
                    let frames = f64::from(FRAMES);
                    let kept = 1.0 - f64::from(per_million) / 1e6;
                    let deviation = (frames * kept * (1.0 - kept)).sqrt();
                    assert!((arrived - frames * kept).abs() <= 6.1 * deviation);
                }
            }
        }
    }
}
