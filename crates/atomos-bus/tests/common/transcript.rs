// SPDX-License-Identifier: Apache-2.0

//! A client's transcript: every byte a real client sent the bus on one
//! connection, and every byte the bus wrote back -- recorded once by a
//! relay between the client and the bus (`tests/clients.rs`, blessed with
//! `ATOMOS_BLESS=1`) and replayed into a broker of no socket since
//! (`tests/transcripts.rs`): the clients' libraries as a standing oracle
//! without the programs (the broker design's §6, A-3).
//!
//! A transcript is a text file under `tests/golden/transcripts/`: what it
//! shows on its first line, the user and the process both ends were
//! (the bus and the relay are one test process), and the two streams in
//! hexadecimal, 64 digits a line, `>` the client's and `<` the bus's.

use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use atomos_bus::broker::{Broker, Credentials, Limits, Monitoring, Options};
use atomos_bus_policy::{Policy, Scope};

use super::bus::GUID;

/// A transcript.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Transcript {
    /// What it shows.
    pub(crate) shows: String,
    /// The user both ends were.
    pub(crate) uid: u32,
    /// The process both ends were.
    pub(crate) pid: u32,
    /// Every byte the client sent.
    pub(crate) client: Vec<u8>,
    /// Every byte the bus wrote back.
    pub(crate) bus: Vec<u8>,
}

impl Transcript {
    /// The transcript `text` writes.
    pub(crate) fn read(text: &str) -> Self {
        Self::parsed(text).unwrap_or_else(|why| panic!("{why}"))
    }

    /// The transcript `text` writes, or why it is none: a line that is no
    /// key and value, a number or a run of bytes that does not read, a key a
    /// transcript has not.
    pub(crate) fn parsed(text: &str) -> Result<Self, String> {
        let mut transcript = Self::default();
        for (number, line) in (1..).zip(text.lines()) {
            let unread = |what: &str| format!("line {number} of the transcript is no {what}");
            let (key, value) = line
                .split_once(' ')
                .ok_or_else(|| unread("key and value"))?;
            match key {
                "#" => value.clone_into(&mut transcript.shows),
                "uid" => transcript.uid = value.parse().map_err(|_| unread("user"))?,
                "pid" => transcript.pid = value.parse().map_err(|_| unread("process"))?,
                ">" => transcript.client.extend(
                    atomos_hexadecimal::decode::<Vec<u8>>(value)
                        .map_err(|_| unread("hexadecimal"))?,
                ),
                "<" => transcript.bus.extend(
                    atomos_hexadecimal::decode::<Vec<u8>>(value)
                        .map_err(|_| unread("hexadecimal"))?,
                ),
                other => return Err(format!("a transcript has no key {other}")),
            }
        }
        Ok(transcript)
    }

    /// The transcript written.
    pub(crate) fn write(&self) -> String {
        let mut text = format!("# {}\nuid {}\npid {}\n", self.shows, self.uid, self.pid);
        for (mark, bytes) in [('>', &self.client), ('<', &self.bus)] {
            for line in bytes.chunks(32) {
                let _ = writeln!(text, "{mark} {}", atomos_hexadecimal::encode(line));
            }
        }
        text
    }

    /// The options of the bus it was recorded with.
    pub(crate) fn options(&self) -> Options {
        Options {
            guid: GUID,
            machine_id: None,
            monitoring: Monitoring::Refused,
            policy: Policy::of(Scope::Session),
            limits: Limits::default(),
            activatable: std::collections::BTreeSet::new(),
            own_uid: self.uid,
            own_pid: self.pid,
        }
    }

    /// What a broker of no socket writes back for the client's bytes,
    /// handed in at once: the bus's half, made again.
    pub(crate) fn replayed(&self) -> Vec<u8> {
        // A broker of no socket: the number the product runs with.
        let mut broker = Broker::new(self.options(), atomos_bus::program::DESCRIPTORS);
        let peer = broker
            .connect(Credentials {
                uid: self.uid,
                gids: atomos_bus_policy::Groups::default(),
                pid: Some(self.pid),
                pidfd: None,
            })
            .expect("admitted");
        broker.identify(peer, Ok(atomos_bus::identity::Identity::default()));
        // A client that ends its connection ends it after its last bytes:
        // what it sent is taken, whether the bus ends it or not.
        let _ = broker.receive(peer, &self.client, Vec::new());
        let mut written = Vec::new();
        if let Some(outbox) = broker.outbox(peer) {
            while let Some(chunk) = outbox.chunk() {
                written.extend_from_slice(chunk.bytes);
                let count = chunk.bytes.len();
                outbox.written(count);
            }
        }
        written
    }
}

/// The golden transcript `name`.
pub(crate) fn golden(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/transcripts")
        .join(format!("{name}.txt"))
}

/// A relay between one client and the bus at `path`, listening on its own
/// socket: every byte each way kept.
pub(crate) struct Relay {
    /// Where the client is to connect, as an address.
    pub(crate) address: String,
    recorded: Arc<Mutex<(Vec<u8>, Vec<u8>)>>,
    ended: std::thread::JoinHandle<()>,
    _directory: atomos_testkit::shallow::Directory,
}

impl Relay {
    /// A relay to the bus at `bus`, listening once this returns.
    pub(crate) fn start(bus: PathBuf) -> Self {
        let (directory, listener) = super::bus::listening("bus-relay");
        let recorded = Arc::new(Mutex::new((Vec::new(), Vec::new())));
        let kept = Arc::clone(&recorded);
        let ended = std::thread::spawn(move || relay(&listener, &bus, &kept));
        Self {
            address: format!("unix:path={}", directory.path().join("bus").display()),
            recorded,
            ended,
            _directory: directory,
        }
    }

    /// What passed, once the client and the bus both hung up.
    pub(crate) fn recorded(self) -> (Vec<u8>, Vec<u8>) {
        self.ended.join().expect("the relay ended");
        let recorded = self.recorded.lock().expect("not poisoned");
        recorded.clone()
    }
}

/// One connection accepted on `listener` relayed to the bus at `bus`, both
/// ways, every byte kept in `recorded`.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn relay(listener: &UnixListener, bus: &PathBuf, recorded: &Arc<Mutex<(Vec<u8>, Vec<u8>)>>) {
    let (client, _) = listener.accept().expect("a client");
    let server = UnixStream::connect(bus).expect("the bus");
    let to_bus = {
        let (from, to) = (
            client.try_clone().expect("a copy"),
            server.try_clone().expect("a copy"),
        );
        let recorded = Arc::clone(recorded);
        std::thread::spawn(move || copy(from, to, &recorded, true))
    };
    copy(server, client, recorded, false);
    to_bus.join().expect("relayed");
}

/// Every byte of `from` written to `to` and kept, the client's where
/// `client`; `to` shut for writing at the end.
fn copy(
    mut from: UnixStream,
    mut to: UnixStream,
    recorded: &Arc<Mutex<(Vec<u8>, Vec<u8>)>>,
    client: bool,
) {
    let mut buffer = vec![0; 65536];
    loop {
        let count = from.read(&mut buffer).unwrap_or(0);
        if count == 0 {
            let _ = to.shutdown(std::net::Shutdown::Write);
            return;
        }
        {
            let mut kept = recorded.lock().expect("not poisoned");
            let side = if client { &mut kept.0 } else { &mut kept.1 };
            side.extend_from_slice(&buffer[..count]);
        }
        if to.write_all(&buffer[..count]).is_err() {
            return;
        }
    }
}
