// SPDX-License-Identifier: Apache-2.0

//! A line on the loopback to a real server, metered and, where a test asks,
//! cut: each client's connection relayed to the server, the bytes each
//! sends the server counted, and the first connection that sends more than
//! a bound cut there, both ways, as a network that drops in the middle of a
//! transfer cuts it. What a test stands between a client and a server to
//! ask how much went over the line -- a transfer taken up again carries the
//! rest alone -- and to break one in its middle (roadmap M9.82). Each
//! connection is relayed in a thread of its own until either side ends it;
//! the line stops taking connections when it is dropped.

use std::io::{Read as _, Write as _};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use atomos_cryptography::tls::Uninterrupted;
use atomos_testkit::timeout::Timeout;

/// A metered line to a server, until this is dropped.
#[derive(Debug)]
pub struct Line {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    carried: Arc<Mutex<Vec<u64>>>,
}

impl Line {
    /// A line to the loopback's `upstream` port, the first connection that
    /// sends the server more than `cut` bytes, where one is given, cut once
    /// it sent that many.
    ///
    /// # Panics
    ///
    /// If no port on the loopback can be had.
    #[must_use]
    #[expect(
        clippy::disallowed_methods,
        reason = "a debt of ci/listeners.tsv, 06-servingusers6's to move (decision 0381)"
    )]
    pub fn start(upstream: u16, cut: Option<u64>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port on the loopback");
        let address = listener.local_addr().expect("the port it was given");
        let stop = Arc::new(AtomicBool::new(false));
        let carried = Arc::new(Mutex::new(Vec::new()));
        let cut = Arc::new(Mutex::new(cut));
        std::thread::spawn({
            let (stop, carried) = (Arc::clone(&stop), Arc::clone(&carried));
            move || {
                let clients = listener
                    .incoming()
                    .take_while(|_| !stop.load(Ordering::SeqCst))
                    .flatten();
                for client in clients {
                    let (carried, cut) = (Arc::clone(&carried), Arc::clone(&cut));
                    // A server that is not there is the client's to find
                    // out: its connection is closed.
                    std::thread::spawn(move || relay(client, upstream, &carried, &cut));
                }
            }
        });
        Self {
            address,
            stop,
            carried,
        }
    }

    /// The port a client asks the line on.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.address.port()
    }

    /// How many bytes each connection sent the server so far, in the order
    /// they came.
    ///
    /// # Panics
    ///
    /// If a relaying thread panicked holding the count.
    #[must_use]
    pub fn carried(&self) -> Vec<u64> {
        self.carried.lock().expect("the count").clone()
    }
}

impl Drop for Line {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // The listener is waiting for a connection; this is the one it gets,
        // and with it the word to stop.
        let _ = TcpStream::connect(self.address);
    }
}

/// `client` relayed to the loopback's `upstream` port to its end -- or
/// until a side has been silent for longer than a server of the test's own
/// answers in, [`Timeout::Answer`] -- what it sends the server counted in
/// `carried`, and cut where it is the first to send more than `cut`.
fn relay(client: TcpStream, upstream: u16, carried: &Mutex<Vec<u64>>, cut: &Mutex<Option<u64>>) {
    let Ok(server) = TcpStream::connect(("127.0.0.1", upstream)) else {
        return;
    };
    let index = {
        let mut carried = carried.lock().expect("the count");
        carried.push(0);
        carried.len() - 1
    };
    let _ = relayed((client, server), index, carried, cut);
}

/// [`relay`]'s connection `client` to `server` once it is counted at
/// `index` of `carried`: to its end, or a failure of either side.
fn relayed(
    (client, server): (TcpStream, TcpStream),
    index: usize,
    carried: &Mutex<Vec<u64>>,
    cut: &Mutex<Option<u64>>,
) -> Result<(), std::io::Error> {
    let (back_from, back_to) = (server.try_clone()?, client.try_clone()?);
    let back = std::thread::spawn(move || {
        let mut from = Uninterrupted::new(back_from, Timeout::Answer.duration());
        let mut to = back_to;
        let _ = std::io::copy(&mut from, &mut to);
        let _ = to.shutdown(Shutdown::Write);
    });
    let mut from = Uninterrupted::new(client, Timeout::Answer.duration());
    let mut to = server;
    let mut buffer = vec![0u8; 1 << 16];
    let sent_on = (|| {
        while let Ok(read) = from.read(&mut buffer) {
            if read == 0 {
                break;
            }
            let sent = carried.lock().expect("the count")[index];
            // What passes, decided under the bound's lock and the bound
            // taken where this connection is the one cut -- and the lock let
            // go before the write, which a server slow to read holds up:
            // every other connection goes on meanwhile.
            let passing = {
                let mut bound = cut.lock().expect("the bound");
                let passed = match *bound {
                    Some(bound) => {
                        usize::try_from(bound.saturating_sub(sent)).unwrap_or(usize::MAX)
                    }
                    None => read,
                };
                let passing = read.min(passed);
                if passing < read {
                    // The bound passed: the line whole again for every
                    // later connection.
                    *bound = None;
                }
                passing
            };
            to.write_all(&buffer[..passing])?;
            carried.lock().expect("the count")[index] = sent + passing as u64;
            if passing < read {
                // This connection cut, both ways.
                let _ = to.shutdown(Shutdown::Both);
                let _ = from.get_ref().shutdown(Shutdown::Both);
                break;
            }
        }
        Ok(())
    })();
    let _ = to.shutdown(Shutdown::Write);
    let _ = back.join();
    sent_on
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};

    use atomos_cryptography::tls::Uninterrupted;
    use atomos_testkit::timeout::Timeout;

    use super::Line;

    /// A server that takes `connections` connections in turn and reads each
    /// to its end, answering with how many bytes it read: what it read of
    /// each.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn counting(connections: usize) -> (u16, std::thread::JoinHandle<Vec<usize>>) {
        let server = TcpListener::bind("127.0.0.1:0").expect("a port");
        let port = server.local_addr().expect("its address").port();
        let reading = std::thread::spawn(move || {
            (0..connections)
                .map(|_| {
                    let (mut accepted, _) = server.accept().expect("a connection");
                    let mut read = Vec::new();
                    let _ = accepted.read_to_end(&mut read);
                    let _ = accepted.write_all(&read.len().to_be_bytes());
                    read.len()
                })
                .collect()
        });
        (port, reading)
    }

    /// Verifies: REQ-UPDATE-219. Technique: boundary. Oracle: specification.
    #[test]
    fn what_each_client_sends_is_counted_and_the_first_past_the_bound_is_cut_there() {
        let (upstream, reading) = counting(3);
        let line = Line::start(upstream, Some(100_000));
        let sent = |bytes: usize| {
            let mut client = TcpStream::connect(("127.0.0.1", line.port())).expect("connected");
            // Written in pieces, as far as the line takes them.
            let mut written = 0;
            for piece in vec![7u8; bytes].chunks(4096) {
                if client.write_all(piece).is_err() {
                    break;
                }
                written += piece.len();
            }
            let _ = client.shutdown(std::net::Shutdown::Write);
            let mut heard = Vec::new();
            let _ = client.read_to_end(&mut heard);
            (written, heard)
        };
        // Below the bound: through, and answered.
        let (_, heard) = sent(1000);
        assert_eq!(heard, 1000usize.to_be_bytes());
        // Past it: cut at it, and nothing of the server's comes back.
        let (_, heard) = sent(300_000);
        assert_eq!(heard, b"");
        // The line whole again.
        let (_, heard) = sent(200_000);
        assert_eq!(heard, 200_000usize.to_be_bytes());
        assert_eq!(
            reading.join().expect("the server"),
            [1000, 100_000, 200_000]
        );
        assert_eq!(line.carried(), [1000, 100_000, 200_000]);
    }

    /// Verifies: REQ-UPDATE-219. Technique: fault-injection. Oracle: specification.
    ///
    /// A connection whose server does not read holds up no other: the line
    /// relays a second client's bytes whole while the first's write to a
    /// server that stopped reading waits. The fault: a server that accepts
    /// the first connection and never reads it.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_connection_whose_server_stops_reading_holds_up_no_other() {
        const SECOND: usize = 64 << 20;
        let server = TcpListener::bind("127.0.0.1:0").expect("a port");
        let line = Line::start(server.local_addr().expect("its address").port(), None);
        // The first: written until the line takes no more, its server
        // reading nothing -- what the line relays waits on that server.
        let mut first = TcpStream::connect(("127.0.0.1", line.port())).expect("connected");
        let (unread, _) = server.accept().expect("the first, relayed");
        first.set_nonblocking(true).expect("nonblocking");
        let piece = vec![1u8; 1 << 16];
        while first.write(&piece).is_ok() {}
        // The second, sent whole and read whole by its server meanwhile.
        let second = TcpStream::connect(("127.0.0.1", line.port())).expect("connected");
        let (accepted, _) = server.accept().expect("the second, relayed");
        let answer = Timeout::Answer.duration();
        let mut read = Uninterrupted::new(accepted, answer);
        let mut second = Uninterrupted::new(second, answer);
        let reading = std::thread::spawn(move || {
            let mut bytes = 0;
            let mut buffer = vec![0u8; 1 << 16];
            while let Ok(got) = read.read(&mut buffer) {
                if got == 0 {
                    break;
                }
                bytes += got;
            }
            bytes
        });
        let written = second.write_all(&vec![2u8; SECOND]).is_ok();
        let _ = second.get_ref().shutdown(std::net::Shutdown::Write);
        let read = reading.join().expect("the second's server");
        // The first's server gone: its write ends.
        drop(unread);
        assert!(written);
        assert_eq!(read, SECOND);
    }

    /// Verifies: REQ-UPDATE-219. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_client_whose_server_is_not_there_is_closed_and_counted_nowhere() {
        let (_held, upstream) = crate::listening::refusing();
        let line = Line::start(upstream.port(), None);
        let mut client = TcpStream::connect(("127.0.0.1", line.port())).expect("connected");
        let mut heard = Vec::new();
        client.read_to_end(&mut heard).expect("closed");
        assert_eq!(heard, b"");
        assert_eq!(line.carried(), [0u64; 0]);
    }
}
