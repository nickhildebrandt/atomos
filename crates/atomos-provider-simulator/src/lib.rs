// SPDX-License-Identifier: Apache-2.0

//! The provider a machine under test dials, simulated (Q-157, CONTRIBUTING
//! §7): test code, run on the host by `atomos test` and the acceptance
//! tests, never shipped. Its access concentrator speaks the protocol of
//! `atomos-pppoe`, the one codec the product's client reads too, so that
//! neither drifts from the other: as much of PPPoE (RFC 2516) and PPP --
//! LCP (RFC 1661), PAP (RFC 1334) or CHAP (RFC 1994), IPCP (RFC 1332) --
//! as a session needs to come up, the one thing a provider checks, the
//! account and its password, and the IP the session carries, to and from
//! the world beyond the provider.
//!
//! ## The ugly cases
//!
//! A simulator that behaves more nicely than the original gives green tests
//! and false confidence, so it does what a provider does to a line: it hangs
//! up ([`Concentrator::hang_up`]), its line goes dead and comes back
//! ([`Concentrator::go_silent`], [`Concentrator::speak_again`]), and every
//! session after the first is a new one, with a new address.
//!
//! ## Two wires, no network
//!
//! It answers the frames of a machine's card, which QEMU hands to a datagram
//! socket ([`Network::Datagram`]) rather than to a network: no bridge, no
//! tap device and no root, and nothing but the machine under test ever
//! reaches it. Where
//! there is a world beyond -- the prober `atomos test` runs -- a second card,
//! on a second pair of sockets, is the world's side of the provider: the
//! concentrator answers there for the machine's address, and hands what the
//! session carries to the world and the world's answers to the session.
//!
//! Its sockets are bound and sent to through their directory's descriptor
//! ([`atomos_qemu::directory`]): a run's directory under a deep cache is
//! longer than a socket's address holds.
//!
//! The addresses are the specification's
//! ([`docs/boot/testd.md`](../../../docs/boot/testd.md)), and the
//! prober's are the same: [`PROVIDER`], [`MACHINE`] and [`BEYOND`], in
//! TEST-NET-3, which nothing routes (RFC 5737).

#![forbid(unsafe_code)]

mod beyond;
mod provider;

use std::net::Ipv4Addr;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;
use atomos_qemu::directory::Directory;
use atomos_qemu::machine::Network;
use atomos_secret::SecretBox;

use crate::beyond::Beyond;
use crate::provider::{Out, Provider};

/// The provider's own address on the session: the far end of the machine's
/// link.
pub const PROVIDER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1);

/// The address the provider hands the machine in its first session that comes
/// up; each session after it gets the next, and none refused before IPCP moves
/// it.
pub const MACHINE: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 2);

/// The world beyond the provider, where there is one: the prober, which is
/// also the name server the provider hands out.
pub const BEYOND: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 254);

/// What the concentrator saw, a line a step, shared by its wires' threads:
/// what a test reads to say why a session did not come up. Never a
/// password.
pub type Seen = Arc<Mutex<Said>>;

/// The lines the concentrator said, and the listener each is told to as it
/// is said, where one listens ([`Concentrator::lines_said`]).
#[derive(Debug, Default)]
pub struct Said {
    /// Every line said, the first first.
    lines: Vec<String>,
    /// Who is told each line as it is said, where one listens.
    listener: Option<Sender<String>>,
}

impl Said {
    /// `line` said: kept, and told to the listener, where there is one --
    /// one that is gone is not told, and nothing else follows from it.
    pub(crate) fn say(&mut self, line: String) {
        if let Some(listener) = &self.listener {
            let _ = listener.send(line.clone());
        }
        self.lines.push(line);
    }

    /// The lines said, the first first.
    pub(crate) fn lines(&self) -> &[String] {
        &self.lines
    }

    /// Each line said from now on told to `listener` too, in place of the
    /// listener before it.
    fn listened(&mut self, listener: Sender<String>) {
        self.listener = Some(listener);
    }
}

/// How long a socket is waited on before the concentrator looks whether it is
/// to stop.
const LOOKING: Duration = Duration::from_millis(100);

/// How the provider has the machine prove who it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proof {
    /// The account and the password, as they are (RFC 1334).
    Pap,
    /// PAP and nothing else: a concentrator that insists on it, asking for
    /// PAP again whatever the machine suggests instead -- the line a
    /// machine that does not admit PAP never comes up on (A-7, Q-547's
    /// answer).
    PapAlone,
    /// The password's MD5 over a challenge of the provider's (RFC 1994).
    Chap,
    /// Microsoft's first CHAP (RFC 2433), which no machine of atomos's may
    /// agree to: asked for first, as a provider that offers it does, and
    /// never checked -- the provider moves to the machine's choice or to
    /// CHAP where the machine declines it.
    MsChapV1,
    /// EAP (RFC 3748) for its MD5 challenge, which no machine of atomos's
    /// may agree to either: asked for first, and never checked, as
    /// [`Proof::MsChapV1`] is.
    EapMd5,
}

impl Proof {
    /// Whether it is one of the two a machine of atomos's must decline: a
    /// session that agreed to one is held to nothing here, and never comes
    /// up.
    #[must_use]
    pub fn declined(self) -> bool {
        matches!(self, Self::MsChapV1 | Self::EapMd5)
    }
}

/// As PPP names it.
impl std::fmt::Display for Proof {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Pap => "PAP",
            Self::PapAlone => "PAP alone",
            Self::Chap => "CHAP",
            Self::MsChapV1 => "MS-CHAPv1",
            Self::EapMd5 => "EAP-MD5",
        })
    }
}

/// What a provider lets a machine in with.
#[derive(Debug)]
pub struct Terms {
    /// The account it lets in, and nobody else.
    pub account: String,
    /// The account's password.
    pub password: SecretBox<[u8]>,
    /// How the machine is asked first to prove it is the account's: the
    /// other way is taken where it asks for that one instead, and CHAP
    /// where it declines one it must ([`Proof::declined`]).
    pub proof: Proof,
    /// Whether a second card stands for the world beyond the provider.
    pub beyond: bool,
}

/// The provider's side of a session and of the world beyond it, which both
/// wires' threads answer through.
struct Concentrated {
    provider: Provider,
    beyond: Beyond,
}

/// The provider's side, and beside it the word that a frame of the
/// machine's was answered on a line that is not dead: where a session
/// comes up, and so what a wait for one is woken by.
struct Shared {
    state: Mutex<Concentrated>,
    /// Told under `state`'s lock by the thread that answers the machine.
    changed: Condvar,
    /// The same word as a datagram, for a wait on descriptors
    /// ([`Concentrator::told`]): read there, sent here, neither blocking --
    /// a word sent while its queue is full is one more of what is unread.
    told: UnixDatagram,
    /// Where the word is sent from.
    telling: UnixDatagram,
}

impl Shared {
    /// A provider that lets `account` in with `password`, asking `proof`
    /// first, before any session, saying what it sees on `seen`; nobody
    /// waiting on it yet.
    fn new(
        account: &str,
        password: SecretBox<[u8]>,
        proof: Proof,
        seen: &Seen,
    ) -> Result<Self, std::io::Error> {
        let (told, telling) = UnixDatagram::pair()?;
        told.set_nonblocking(true)?;
        telling.set_nonblocking(true)?;
        Ok(Self {
            state: Mutex::new(Concentrated {
                provider: Provider::new(account, password, proof, Arc::clone(seen)),
                beyond: Beyond::new(Arc::clone(seen)),
            }),
            changed: Condvar::new(),
            told,
            telling,
        })
    }

    /// A frame of the machine's answered: every waiter told, on the
    /// condition variable and by a word to [`Concentrator::told`].
    fn tell(&self) {
        self.changed.notify_all();
        // Full, the queue holds words unread already, which say as much.
        let _ = self.telling.send(&[1]);
    }

    /// The provider's side, held; as it was where a thread that held it
    /// panicked.
    fn locked(&self) -> MutexGuard<'_, Concentrated> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What a card on a concentrator is plugged into: a datagram network, the
/// card's own end, which the hypervisor binds, sending to the
/// concentrator's -- said as the machine's description says it, which
/// tells it to QEMU.
fn plugged(local: PathBuf, remote: PathBuf) -> Network {
    Network::Datagram { local, remote }
}

/// A concentrator answering one card, for as long as it lives.
pub struct Concentrator {
    card_network: Network,
    beyond_network: Option<Network>,
    seen: Seen,
    stop: Arc<AtomicBool>,
    /// Whether its line is dead: nothing the machine sends is answered, and
    /// nothing reaches it.
    silent: Arc<AtomicBool>,
    shared: Arc<Shared>,
    /// Its end of the machine's wire, and the card's address, for what it
    /// says unasked.
    to_machine: UnixDatagram,
    card: PathBuf,
    workers: Vec<JoinHandle<()>>,
    sockets: Vec<PathBuf>,
    /// The directory its sockets are in, held open while their addresses
    /// are used: until its workers are joined.
    _directory: Directory,
}

impl std::fmt::Debug for Concentrator {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Concentrator")
            .field("card", &self.card_network)
            .field("beyond", &self.beyond_network)
            .finish_non_exhaustive()
    }
}

impl Concentrator {
    /// One for a card whose sockets go into `at`, on `terms`.
    ///
    /// # Errors
    ///
    /// Where `at` cannot be opened, or a socket not be made or has no
    /// address: a provider a machine cannot reach.
    pub fn start(at: &Path, terms: Terms) -> Result<Self, std::io::Error> {
        let Terms {
            account,
            password,
            proof,
            beyond,
        } = terms;
        let seen = Seen::default();
        let stop = Arc::new(AtomicBool::new(false));
        let silent = Arc::new(AtomicBool::new(false));
        let (directory, machine, world) = ends(at, beyond)?;
        let sockets = machine
            .paths()
            .into_iter()
            .chain(world.iter().flat_map(Pair::paths))
            .collect();
        let (machine_side, card_at) = (machine.socket, machine.theirs_at);
        let world_card = world.as_ref().map(|pair| pair.theirs_at.clone());
        let shared = Arc::new(Shared::new(&account, password, proof, &seen)?);

        let mut workers = Vec::new();
        let to_world = world
            .as_ref()
            .map(|pair| pair.socket.try_clone())
            .transpose()?;
        let to_machine = machine_side.try_clone()?;
        let unasked = machine_side.try_clone()?;
        {
            let (stop, silent) = (Arc::clone(&stop), Arc::clone(&silent));
            let (shared, card) = (Arc::clone(&shared), card_at.clone());
            workers.push(std::thread::spawn(move || {
                listen(&machine_side, &stop, |frame| {
                    let mut state = shared.locked();
                    // Ordering: Relaxed -- only the flag's own value is read; what is done
                    // on it reads the state behind its mutex, not data the flag publishes.
                    if silent.load(Ordering::Relaxed) {
                        state.provider.unheard(frame);
                        return;
                    }
                    for out in state.provider.answer(frame) {
                        match out {
                            Out::Machine(reply) => {
                                let _ = machine_side.send_to(&reply, &card);
                            }
                            Out::Beyond(packet) => {
                                if let (Some(world), Some(world_card)) = (&to_world, &world_card) {
                                    for frame in state.beyond.out(&packet) {
                                        let _ = world.send_to(&frame, world_card);
                                    }
                                }
                            }
                        }
                    }
                    shared.tell();
                });
            }));
        }
        let beyond_network = match world {
            Some(Pair {
                socket: world_side,
                ours,
                theirs,
                theirs_at: world_card,
            }) => {
                let (stop, silent) = (Arc::clone(&stop), Arc::clone(&silent));
                let shared = Arc::clone(&shared);
                let card = card_at.clone();
                workers.push(std::thread::spawn(move || {
                    listen(&world_side, &stop, |frame| {
                        let mut state = shared.locked();
                        let carrying = state.provider.carrying();
                        let (replies, packets) = state.beyond.answer(frame, carrying);
                        for reply in replies {
                            let _ = world_side.send_to(&reply, &world_card);
                        }
                        // Not down a dead line.
                        // Ordering: Relaxed -- only the flag's own value is read; what is
                        // done on it reads the state behind its mutex, not data the flag
                        // publishes.
                        if silent.load(Ordering::Relaxed) {
                            return;
                        }
                        for packet in packets {
                            if let Some(frame) = state.provider.carried(&packet) {
                                let _ = to_machine.send_to(&frame, &card);
                            }
                        }
                    });
                }));
                Some(plugged(theirs, ours))
            }
            None => None,
        };
        Ok(Self {
            card_network: plugged(machine.theirs, machine.ours),
            beyond_network,
            seen,
            stop,
            silent,
            shared,
            to_machine: unasked,
            card: card_at,
            workers,
            sockets,
            _directory: directory,
        })
    }

    /// End the session, as a provider does at night or when it cuts a
    /// line: LCP told and the session ended. The machine is to dial again,
    /// and gets the next address.
    pub fn hang_up(&self) {
        self.ended(None);
    }

    /// End the session as [`Concentrator::hang_up`] does, and ask the
    /// session dialled next to prove itself by `proof` first: how one boot
    /// is held to declining both of the methods [`Proof::declined`] names.
    pub fn hang_up_asking(&self, proof: Proof) {
        self.ended(Some(proof));
    }

    fn ended(&self, asking: Option<Proof>) {
        let ending = self.shared.locked().provider.hang_up(asking);
        for frame in ending {
            let _ = self.to_machine.send_to(&frame, &self.card);
        }
    }

    /// The line goes dead: from now on nothing the machine sends is
    /// answered -- not even whether the line is still there -- and nothing
    /// reaches it. What reaches the provider is seen all the same.
    pub fn go_silent(&self) {
        self.said("the line went dead");
        // Ordering: Relaxed -- the flag publishes no data: what is seen is behind its own
        // mutex, and the workers read only the flag's value.
        self.silent.store(true, Ordering::Relaxed);
    }

    /// The line is back: what the machine sends from now on is answered.
    pub fn speak_again(&self) {
        // Ordering: Relaxed -- the flag publishes no data: the workers read only its
        // value, and the state they answer from is behind its mutex.
        self.silent.store(false, Ordering::Relaxed);
        self.said("the line is back");
    }

    fn said(&self, what: &str) {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .say(what.to_owned());
    }

    /// What the machine's card is plugged into to reach it.
    #[must_use]
    pub fn card(&self) -> &Network {
        &self.card_network
    }

    /// What the world's card is plugged into, where there is one.
    #[must_use]
    pub fn beyond(&self) -> Option<&Network> {
        self.beyond_network.as_ref()
    }

    /// The machine's address while a session carries IP -- where the world
    /// reaches it, which a session dialled again moves to the next.
    #[must_use]
    pub fn machine_at(&self) -> Option<std::net::Ipv4Addr> {
        self.shared.locked().provider.carrying()
    }

    /// The concentrator's word that it answered a frame of the machine's,
    /// where a session comes up, as a descriptor a wait on descriptors is
    /// woken by: a socket of datagrams, set not to block, each word one,
    /// which the waiter reads away (`atomos_qemu::serial::Log::until`).
    #[must_use]
    pub fn told(&self) -> std::os::fd::BorrowedFd<'_> {
        std::os::fd::AsFd::as_fd(&self.shared.told)
    }

    /// The machine's address once a session carries IP, waited for until
    /// `deadline`: woken each time the concentrator answered a frame of the
    /// machine's, where a session comes up. `None` where none carries IP by
    /// then.
    #[expect(
        clippy::disallowed_methods,
        reason = "the concentrator's word of each frame it answered, until the deadline its caller keeps"
    )]
    #[must_use]
    pub fn machine_at_by(&self, deadline: Instant) -> Option<std::net::Ipv4Addr> {
        let (state, _) = self
            .shared
            .changed
            .wait_timeout_while(
                self.shared.locked(),
                deadline.saturating_duration_since(Instant::now()),
                |state| state.provider.carrying().is_none(),
            )
            .unwrap_or_else(PoisonError::into_inner);
        state.provider.carrying()
    }

    /// What it saw, a line a step.
    #[must_use]
    pub fn seen(&self) -> Vec<String> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .lines()
            .to_vec()
    }

    /// Each line it says from this call on, as it says it, in the order it
    /// says them: what a test waits on for the concentrator's word that it
    /// has handled a frame, rather than reading [`Concentrator::seen`] again
    /// and again. One listener at a time: a second call's receiver takes the
    /// first's place, which is told nothing more. A receiver dropped is
    /// simply not told.
    #[must_use]
    pub fn lines_said(&self) -> Receiver<String> {
        let (listener, receiver) = std::sync::mpsc::channel();
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .listened(listener);
        receiver
    }
}

impl Drop for Concentrator {
    fn drop(&mut self) {
        // Ordering: Relaxed -- the stop flag publishes no data; the joins below
        // synchronise with the workers.
        self.stop.store(true, Ordering::Relaxed);
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
        for socket in &self.sockets {
            let _ = std::fs::remove_file(socket);
        }
    }
}

/// The concentrator's ends in `at`, a directory held open: the machine's
/// wire's, and the world's where there is a world `beyond`.
fn ends(at: &Path, beyond: bool) -> Result<(Directory, Pair, Option<Pair>), std::io::Error> {
    let directory = Directory::open(at)?;
    let machine = Pair::bound(&directory, "provider.sock", "card.sock")?;
    let world = beyond
        .then(|| Pair::bound(&directory, "beyond.sock", "world.sock"))
        .transpose()?;
    Ok((directory, machine, world))
}

/// The concentrator's end of a wire and a card's, both in one directory.
struct Pair {
    /// Its end, bound.
    socket: UnixDatagram,
    /// Where its end is.
    ours: PathBuf,
    /// Where the card's is, which QEMU binds.
    theirs: PathBuf,
    /// The card's end's address, sent to by name: QEMU binds it when it
    /// starts, which is after this.
    theirs_at: PathBuf,
}

impl Pair {
    /// Its end bound as `ours` in `directory`, through its descriptor, for
    /// a card whose end QEMU binds as `theirs` -- neither left over from an
    /// earlier run.
    fn bound(directory: &Directory, ours: &str, theirs: &str) -> Result<Self, std::io::Error> {
        let (ours, theirs) = (directory.path().join(ours), directory.path().join(theirs));
        let _ = std::fs::remove_file(&ours);
        let _ = std::fs::remove_file(&theirs);
        Ok(Self {
            socket: UnixDatagram::bind(directory.address(&ours)?)?,
            theirs_at: directory.address(&theirs)?,
            ours,
            theirs,
        })
    }

    /// Both its ends, each a path, taken away when the concentrator goes.
    fn paths(&self) -> [PathBuf; 2] {
        [self.ours.clone(), self.theirs.clone()]
    }
}

/// Hand every frame `socket` receives to `answer`, until `stop`: looked for
/// at least every [`LOOKING`], a signal never ending a wait sooner.
fn listen(socket: &UnixDatagram, stop: &AtomicBool, mut answer: impl FnMut(&[u8])) {
    let mut frame = [0_u8; 2048];
    let mut socket = Uninterrupted::new(socket, LOOKING);
    // Ordering: Relaxed -- a stop flag that is only polled; on seeing it the worker ends
    // and reads nothing the stopper wrote before setting it.
    while !stop.load(Ordering::Relaxed) {
        if let Ok(length) = socket.received(|socket| socket.recv(&mut frame)) {
            answer(&frame[..length]);
        }
    }
}
