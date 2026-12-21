// SPDX-License-Identifier: Apache-2.0

//! The switch on a segment of a project's test world
//! ([the plan](../../../../docs/planning/the-project-test-world.md)): the
//! cards of every machine on one wire, and the prober's, joined as a switch
//! on a desk joins them.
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
//! Its sockets are bound and sent to through the run's directory's
//! descriptor ([`atomos_qemu::directory`]), as a run's directory under a
//! deep cache and a long network name together are longer than a socket's
//! address holds.

use std::collections::HashMap;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_cryptography::tls::Uninterrupted;
use atomos_qemu::directory::Directory;
use atomos_qemu::machine::Network;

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
    /// Each port's ends: the card's, which QEMU binds, and the switch's.
    ends: Vec<(PathBuf, PathBuf)>,
    stop: Arc<AtomicBool>,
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
}

/// The six bytes at `at` of `frame`, where it is long enough to hold them.
fn address(frame: &[u8], at: usize) -> Option<Address> {
    frame.get(at..at + 6)?.try_into().ok()
}

impl Switch {
    /// A switch of `ports` ports, its sockets in `at`, named after `name`:
    /// each port's end `<name>-<port>.switch.sock`, the card's
    /// `<name>-<port>.card.sock`.
    ///
    /// # Errors
    ///
    /// Where `at` cannot be opened, or a socket not be made or has no
    /// address.
    pub(crate) fn start(at: &Path, name: &str, ports: usize) -> std::io::Result<Self> {
        let directory = Directory::open(at)?;
        let address = |socket: &Path| directory.address(socket).map_err(std::io::Error::from);
        let mut sockets = Vec::with_capacity(ports);
        let mut cards = Vec::with_capacity(ports);
        let mut ends = Vec::with_capacity(ports);
        for port in 0..ports {
            let ours = at.join(format!("{name}-{port}.switch.sock"));
            let card = at.join(format!("{name}-{port}.card.sock"));
            // Neither left over from an earlier run.
            let _ = std::fs::remove_file(&ours);
            let _ = std::fs::remove_file(&card);
            let socket = UnixDatagram::bind(address(&ours)?)?;
            cards.push(address(&card)?);
            ends.push((card, ours));
            sockets.push(socket);
        }
        let (queues, outgoing): (Vec<_>, Vec<_>) = (0..ports)
            .map(|_| std::sync::mpsc::sync_channel(QUEUED))
            .unzip();
        let shared = Arc::new(Ports {
            sockets,
            cards,
            queues,
            _directory: directory,
            learned: Mutex::new(HashMap::new()),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let mut workers = Vec::with_capacity(2 * ports);
        for (port, outgoing) in outgoing.into_iter().enumerate() {
            let (taking, stopped) = (Arc::clone(&shared), Arc::clone(&stop));
            workers.push(std::thread::spawn(move || {
                taking_in(&taking, port, &stopped);
            }));
            let (sending, stopped) = (Arc::clone(&shared), Arc::clone(&stop));
            workers.push(std::thread::spawn(move || {
                sending_out(&sending, port, &outgoing, &stopped);
            }));
        }
        Ok(Self {
            ends,
            stop,
            workers,
        })
    }

    /// What the card on `port` is plugged into: its end, sending to the
    /// switch's.
    pub(crate) fn network(&self, port: usize) -> Network {
        let (card, ours) = &self.ends[port];
        Network::Datagram {
            local: card.clone(),
            remote: ours.clone(),
        }
    }
}

/// The port `port`'s frames taken in and queued where each goes, until
/// `stop`: a frame for a port whose queue is full is dropped.
fn taking_in(shared: &Ports, port: usize, stop: &AtomicBool) {
    let mut frame = [0_u8; LONGEST];
    // Looked for at least every LOOKING, for the stop; a signal never ends a
    // wait sooner.
    let mut socket = Uninterrupted::new(&shared.sockets[port], LOOKING);
    while !stop.load(Ordering::Relaxed) {
        let Ok(length) = socket.received(|socket| socket.recv(&mut frame)) else {
            continue;
        };
        for to in shared.onward(port, &frame[..length]) {
            let _ = shared.queues[to].try_send(frame[..length].to_vec());
        }
    }
}

/// The port `port`'s queue, `outgoing`, sent to its card until `stop`.
fn sending_out(shared: &Ports, port: usize, outgoing: &Receiver<Vec<u8>>, stop: &AtomicBool) {
    // A card that takes nothing for LOOKING loses the frame; the stop is
    // looked for between frames.
    let mut socket = Uninterrupted::new(&shared.sockets[port], LOOKING);
    while !stop.load(Ordering::Relaxed) {
        let Ok(frame) = outgoing.recv_timeout(LOOKING) else {
            continue;
        };
        // Sent to by name, from the port the card is on: a card QEMU has
        // not bound yet, or no longer has, loses the frame, as a cable not
        // plugged in does.
        let _ = socket.sent(|socket| socket.send_to(&frame, &shared.cards[port]));
    }
}

impl Drop for Switch {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
        for (card, ours) in &self.ends {
            let _ = std::fs::remove_file(card);
            let _ = std::fs::remove_file(ours);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;
    use std::path::PathBuf;
    use std::time::Duration;

    use atomos_cryptography::tls::Uninterrupted;
    use atomos_qemu::directory::Directory;
    use atomos_qemu::machine::Network;
    use atomos_testkit::timeout::Timeout;

    use super::Switch;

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

        /// Whether nothing arrives for a while: what a frame not sent here
        /// looks like.
        fn silent(&self) -> bool {
            self.within(Duration::from_millis(300)).is_none()
        }
    }

    /// A frame from `source` to `destination`, of `kind` and a payload.
    fn frame(destination: [u8; 6], source: [u8; 6], rest: &[u8]) -> Vec<u8> {
        [&destination[..], &source[..], rest].concat()
    }

    const A: [u8; 6] = [0x52, 0x54, 0, 0, 0, 0xa];
    const B: [u8; 6] = [0x52, 0x54, 0, 0, 0, 0xb];
    const C: [u8; 6] = [0x52, 0x54, 0, 0, 0, 0xc];
    const BROADCAST: [u8; 6] = [0xff; 6];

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
        let switch = Switch::start(at, &name, 3).expect("a switch");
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
        assert!(cards[0].silent(), "never back where it came from");

        // B answers A, whom the switch learned is on port 0: to A alone.
        let answered = frame(A, B, b"\x08\x06is-at");
        cards[1].send(&answered);
        assert_eq!(cards[0].heard().as_deref(), Some(answered.as_slice()));
        assert!(cards[2].silent(), "a unicast for A is A's");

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
        assert!(cards[1].silent());

        // A tagged frame is passed as it is, its tag and all.
        let tagged = frame(BROADCAST, B, b"\x81\x00\x00\x14\x08\x06tagged");
        cards[1].send(&tagged);
        assert_eq!(cards[0].heard().as_deref(), Some(tagged.as_slice()));
        assert_eq!(cards[2].heard().as_deref(), Some(tagged.as_slice()));

        // A runt is nobody's frame.
        cards[0].send(b"short");
        assert!(cards[1].silent());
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
        let switch = Switch::start(at, "lan", 3).expect("a switch");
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
        let missing =
            Switch::start(&temporary.path().join("missing"), "lan", 1).expect_err("no directory");
        assert_eq!(missing.kind(), std::io::ErrorKind::NotFound);
        // A name so long that even the directory's descriptor leaves its
        // socket no address.
        let unaddressed =
            Switch::start(temporary.path(), &"l".repeat(90), 1).expect_err("no address");
        assert_eq!(unaddressed.kind(), std::io::ErrorKind::InvalidInput);
        assert!(
            unaddressed
                .to_string()
                .contains("and a socket's address holds 107"),
            "{}",
            atomos_journal::said(&unaddressed)
        );
    }
}
