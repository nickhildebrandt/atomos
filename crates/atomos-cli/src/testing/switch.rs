// SPDX-License-Identifier: Apache-2.0

//! The switch on a segment of a project's test world
//! ([the plan](../../../../docs/planning/the-project-test-world.md)): the
//! cards of every machine on one wire, and the prober's, joined as a switch
//! on a desk joins them.
//!
//! QEMU's socket networks join two ends and no more, so the test runs the
//! switch itself, as it runs a PPPoE provider: a datagram socket per port,
//! each card QEMU's end of one; a thread per port. It learns which port a
//! source address came in on, sends a frame for an address it knows to that
//! port alone, floods broadcast, multicast and frames for an address it does
//! not know to every other port, and never sends a frame back where it came
//! from. A VLAN tag is part of the frame, passed as it is.

use std::collections::HashMap;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_cryptography::tls::Uninterrupted;

/// How long a port waits for a frame before it looks whether it is to stop.
const LOOKING: Duration = Duration::from_millis(100);

/// The longest frame a card sends: a full Ethernet frame with a VLAN tag,
/// and room.
const LONGEST: usize = 2048;

/// A hardware address, as a frame carries it.
type Address = [u8; 6];

/// One segment's switch, running until it is dropped.
pub(crate) struct Switch {
    netdevs: Vec<String>,
    sockets: Vec<PathBuf>,
    stop: Arc<AtomicBool>,
    workers: Vec<JoinHandle<()>>,
}

impl std::fmt::Debug for Switch {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Switch")
            .field("ports", &self.netdevs.len())
            .finish_non_exhaustive()
    }
}

/// What every port reads and writes: its own socket, and where each card is.
struct Ports {
    sockets: Vec<UnixDatagram>,
    cards: Vec<PathBuf>,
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
    /// Where a socket cannot be made.
    pub(crate) fn start(at: &Path, name: &str, ports: usize) -> std::io::Result<Self> {
        let mut sockets = Vec::with_capacity(ports);
        let mut cards = Vec::with_capacity(ports);
        let mut netdevs = Vec::with_capacity(ports);
        let mut paths = Vec::with_capacity(ports * 2);
        for port in 0..ports {
            let ours = at.join(format!("{name}-{port}.switch.sock"));
            let card = at.join(format!("{name}-{port}.card.sock"));
            // Neither left over from an earlier run.
            let _ = std::fs::remove_file(&ours);
            let _ = std::fs::remove_file(&card);
            let socket = UnixDatagram::bind(&ours)?;
            netdevs.push(netdev(&card, &ours));
            paths.extend([ours, card.clone()]);
            sockets.push(socket);
            cards.push(card);
        }
        let shared = Arc::new(Ports {
            sockets,
            cards,
            learned: Mutex::new(HashMap::new()),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let workers = (0..ports)
            .map(|port| {
                let (shared, stop) = (Arc::clone(&shared), Arc::clone(&stop));
                std::thread::spawn(move || {
                    let mut frame = [0_u8; LONGEST];
                    // Looked for at least every LOOKING, for the stop; a
                    // signal never ends a wait sooner.
                    let mut socket = Uninterrupted::new(&shared.sockets[port], LOOKING);
                    while !stop.load(Ordering::Relaxed) {
                        let Ok(length) = socket.received(|socket| socket.recv(&mut frame)) else {
                            continue;
                        };
                        for to in shared.onward(port, &frame[..length]) {
                            // Sent to by name, from the port the card is on:
                            // a card QEMU has not bound yet, or no longer
                            // has, loses the frame, as a cable not plugged
                            // in does.
                            let _ = shared.sockets[to].send_to(&frame[..length], &shared.cards[to]);
                        }
                    }
                })
            })
            .collect();
        Ok(Self {
            netdevs,
            sockets: paths,
            stop,
            workers,
        })
    }

    /// The QEMU network of the card on `port`.
    pub(crate) fn netdev(&self, port: usize) -> &str {
        &self.netdevs[port]
    }
}

impl Drop for Switch {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
        for socket in &self.sockets {
            let _ = std::fs::remove_file(socket);
        }
    }
}

/// The QEMU network of a card whose end is `local`, talking to `remote`:
/// each path with its commas doubled, which is how a comma that ends no
/// option is written to QEMU.
fn netdev(local: &Path, remote: &Path) -> String {
    let quoted = |path: &Path| path.display().to_string().replace(',', ",,");
    format!(
        "dgram,local.type=unix,local.path={},remote.type=unix,remote.path={}",
        quoted(local),
        quoted(remote)
    )
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixDatagram;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use atomos_cryptography::tls::Uninterrupted;
    use atomos_testkit::timeout::Timeout;

    use super::Switch;

    /// A card on a port, as QEMU's end of it is: bound where the switch
    /// sends to it, sending to the switch's end.
    struct Card {
        socket: UnixDatagram,
        switch: PathBuf,
    }

    impl Card {
        fn on(at: &Path, name: &str, port: usize) -> Self {
            let socket = UnixDatagram::bind(at.join(format!("{name}-{port}.card.sock")))
                .expect("a card's end");
            Self {
                socket,
                switch: at.join(format!("{name}-{port}.switch.sock")),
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
        let at = temporary.path();
        let switch = Switch::start(at, "lan", 3).expect("a switch");
        assert!(
            switch
                .netdev(0)
                .starts_with("dgram,local.type=unix,local.path=")
        );
        assert!(switch.netdev(2).contains("lan-2.switch.sock"));
        let cards: Vec<Card> = (0..3).map(|port| Card::on(at, "lan", port)).collect();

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
            !at.join("lan-0.switch.sock").exists(),
            "its sockets go with it"
        );
    }
}
