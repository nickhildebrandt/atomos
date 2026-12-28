// SPDX-License-Identifier: Apache-2.0

//! The provider a machine under test dials, simulated (Q-157, CONTRIBUTING
//! §7): test code, run on the host by `atomos test` and the acceptance
//! tests, never shipped. Its access concentrator speaks the protocol of
//! `atomos-pppoe`, the one codec the product's client reads too, so that
//! neither drifts from the other: as much of PPPoE (RFC 2516) and PPP --
//! LCP (RFC 1661), PAP (RFC 1334) or CHAP (RFC 1994), IPCP (RFC 1332) --
//! as a session needs to come up, LCP and IPCP negotiated on the crate's
//! one automaton with its concentrator's options (roadmap M21.34); the one
//! thing a provider checks, the account and its password; and the IP the
//! session carries, to and from the world beyond the provider.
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
use atomos_pppoe::ppp::Method;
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
    /// answer) -- and meeting the machine's refusal of it as the
    /// [`Refusal`] says.
    PapAlone(Refusal),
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

/// How a concentrator that insists on PAP meets a machine's
/// Configure-Reject of it (RFC 1661 section 5.4): providers do either, and
/// a machine's line stays down under both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// LCP opened without a method, and closed at once by a
    /// Terminate-Request (section 5.5), as pppd lets go of a peer that
    /// refused to authenticate.
    Terminated,
    /// The Configure-Reject answered by nothing: the request sent again on
    /// the Restart timer until LCP gives up (section 4.6), and the machine
    /// left to end its attempt by its own timer.
    Unanswered,
}

/// The methods the provider verifies, in the order it falls back to them
/// where a machine declines one it does not: CHAP, the provider's own next,
/// and PAP. A session that agreed to any other -- [`Proof::MsChapV1`] or
/// [`Proof::EapMd5`], which a machine of atomos's must decline -- is held to
/// nothing here, and never comes up.
pub(crate) const VERIFIED: [Method; 2] = [Method::ChapMd5, Method::Pap];

impl Proof {
    /// Every proof a provider asks for.
    const ALL: [Self; 4] = [Self::Pap, Self::Chap, Self::MsChapV1, Self::EapMd5];

    /// The proof LCP's `method` is, where a provider asks for it.
    pub(crate) fn of(method: Method) -> Option<Self> {
        Self::ALL.into_iter().find(|proof| proof.method() == method)
    }

    /// The methods a provider asking for it verifies: PAP alone where it
    /// insists on PAP, and every one of [`VERIFIED`] otherwise.
    pub(crate) fn verified(self) -> Vec<Method> {
        match self {
            Self::PapAlone(_) => vec![Method::Pap],
            Self::Pap | Self::Chap | Self::MsChapV1 | Self::EapMd5 => VERIFIED.to_vec(),
        }
    }

    /// How a machine's refusal of the method is met: as
    /// [`Refusal::Terminated`] says, where the provider does not insist.
    pub(crate) fn refusal(self) -> Refusal {
        match self {
            Self::PapAlone(refusal) => refusal,
            Self::Pap | Self::Chap | Self::MsChapV1 | Self::EapMd5 => Refusal::Terminated,
        }
    }

    /// The method LCP names it by: what a session is asked for first.
    pub(crate) fn method(self) -> Method {
        match self {
            Self::Pap | Self::PapAlone(_) => Method::Pap,
            Self::Chap => Method::ChapMd5,
            Self::MsChapV1 => Method::MsChapV1,
            Self::EapMd5 => Method::Eap,
        }
    }
}

/// As PPP names it.
impl std::fmt::Display for Proof {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Pap => "PAP",
            Self::PapAlone(_) => "PAP alone",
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
    /// where it declines one the provider does not verify -- one it must
    /// decline.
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

impl Concentrated {
    /// What the machine's `frame` -- or, with none, the time `now` alone --
    /// has the provider send down a line `silent` or not: the frames to the
    /// machine's card, and to the world's where there is a `world`.
    fn answer_machine(
        &mut self,
        frame: Option<&[u8]>,
        now: Instant,
        silent: bool,
        world: bool,
    ) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let mut outs = match frame {
            Some(frame) if silent => {
                self.provider.unheard(frame, now);
                Vec::new()
            }
            Some(frame) => self.provider.answer(frame, now),
            None => Vec::new(),
        };
        // The Restart timers run on, and what they send down a dead line
        // is lost.
        let expired = self.provider.expired(now);
        if !silent {
            outs.extend(expired);
        }
        let (mut to_card, mut to_world) = (Vec::new(), Vec::new());
        for out in outs {
            match out {
                Out::Machine(reply) => to_card.push(reply),
                Out::Beyond(packet) if world => to_world.extend(self.beyond.out(&packet)),
                Out::Beyond(_) => {}
            }
        }
        (to_card, to_world)
    }

    /// What the world's `frame` has the provider answer it with, and
    /// carry into the session -- nothing down a line `silent`.
    fn answer_world(&mut self, frame: &[u8], silent: bool) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let carrying = self.provider.carrying();
        let (replies, packets) = self.beyond.answer(frame, carrying);
        if silent {
            return (replies, Vec::new());
        }
        let into = packets
            .iter()
            .filter_map(|packet| self.provider.carried(packet))
            .collect();
        (replies, into)
    }
}

/// The provider's side, and beside it the word that a frame of the
/// machine's was answered on a line that is not dead: where a session
/// comes up, and so what a wait for one is woken by.
struct Shared {
    state: Mutex<Concentrated>,
    /// Told under `state`'s lock by the thread that answers the machine,
    /// each time it heard a frame of the machine's, the line dead or not:
    /// what a wait for a session, a verdict or a look is woken by.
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
    #[expect(
        clippy::disallowed_methods,
        reason = "the simulated provider forwards a frame to the datagram socket of a QEMU card (ci/datagram-senders.tsv)"
    )]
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
                listen(&machine_side, &stop, |frame, now| {
                    let mut state = shared.locked();
                    // Ordering: Relaxed -- only the flag's own value is read; what is done
                    // on it reads the state behind its mutex, not data the flag publishes.
                    let silent = silent.load(Ordering::Relaxed);
                    let (to_card, to_world_card) =
                        state.answer_machine(frame, now, silent, to_world.is_some());
                    for reply in to_card {
                        let _ = machine_side.send_to(&reply, &card);
                    }
                    if let (Some(world), Some(world_card)) = (&to_world, &world_card) {
                        for frame in to_world_card {
                            let _ = world.send_to(&frame, world_card);
                        }
                    }
                    // Answered on a line that is not dead: every waiter told.
                    // Heard on a dead one: the waiters on the condition
                    // variable alone, since what the machine sent is kept
                    // all the same (its looks for a provider), and no
                    // session comes up there.
                    if silent {
                        shared.changed.notify_all();
                    } else {
                        shared.tell();
                    }
                    state.provider.deadline()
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
                    listen(&world_side, &stop, |frame, _| {
                        let mut state = shared.locked();
                        // Ordering: Relaxed -- only the flag's own value is read; what is
                        // done on it reads the state behind its mutex, not data the flag
                        // publishes.
                        let silent = silent.load(Ordering::Relaxed);
                        let (replies, into) = state.answer_world(frame?, silent);
                        for reply in replies {
                            let _ = world_side.send_to(&reply, &world_card);
                        }
                        for frame in into {
                            let _ = to_machine.send_to(&frame, &card);
                        }
                        // The world's side runs no timer.
                        None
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
    /// session dialled next to prove itself by `proof` first, held to it as
    /// `proof` holds a machine: how one boot is held to declining both
    /// [`Proof::MsChapV1`] and [`Proof::EapMd5`], and another to PAP alone.
    pub fn hang_up_asking(&self, proof: Proof) {
        self.ended(Some(proof));
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "the simulated provider forwards a frame to the datagram socket of a QEMU card (ci/datagram-senders.tsv)"
    )]
    fn ended(&self, asking: Option<Proof>) {
        let ending = self.shared.locked().provider.hang_up(asking);
        for frame in ending {
            let _ = self.to_machine.send_to(&frame, &self.card);
        }
    }

    /// The provider refuses the account from now on, whatever its
    /// password: what a machine meets where its password is wrong, the
    /// provider's authentication server refuses it, or it locked the account
    /// out. A machine is to wait longer before each new try (quirk Q-11).
    pub fn refuse_the_account(&self) {
        self.said("the account is refused");
        self.shared.locked().provider.refuse(true);
    }

    /// The provider lets the account in again with its password.
    pub fn take_the_account_again(&self) {
        self.shared.locked().provider.refuse(false);
        self.said("the account is taken again");
    }

    /// Its verdicts on the account, in the order it gave them: when each
    /// was given, and whether it let the account in -- the times a test
    /// counts a machine's tries by, at the provider.
    #[must_use]
    pub fn verdicts(&self) -> Vec<(Instant, bool)> {
        self.shared.locked().provider.verdicts().to_vec()
    }

    /// Its verdict numbered `number` in the order it gave them, from
    /// nought, as [`Concentrator::verdicts`] says it: waited for up to
    /// `within`, woken each time the machine's wire was answered. None
    /// where it gave none by then.
    #[must_use]
    pub fn verdict(&self, number: usize, within: Duration) -> Option<(Instant, bool)> {
        self.waited(number, within, Provider::verdicts)
    }

    /// When the machine looked for a provider, in order: each PADI it sent,
    /// answered or not, the line dead or not -- the times a test counts a
    /// machine's dials by where no password is reached.
    #[must_use]
    pub fn looks(&self) -> Vec<Instant> {
        self.shared.locked().provider.looked().to_vec()
    }

    /// Its look numbered `number` in the order they came, from nought, as
    /// [`Concentrator::looks`] says it: waited for up to `within`, woken
    /// each time the machine's wire was heard. None where none came by
    /// then.
    #[must_use]
    pub fn look(&self, number: usize, within: Duration) -> Option<Instant> {
        self.waited(number, within, Provider::looked)
    }

    /// The item numbered `number` of what `kept` reads of the provider,
    /// waited for up to `within`, woken each time the machine's wire was
    /// heard.
    #[expect(
        clippy::disallowed_methods,
        reason = "the concentrator's word of each frame it heard, within the bound its caller keeps"
    )]
    fn waited<T: Copy>(
        &self,
        number: usize,
        within: Duration,
        kept: impl Fn(&Provider) -> &[T],
    ) -> Option<T> {
        let (state, _) = self
            .shared
            .changed
            .wait_timeout_while(self.shared.locked(), within, |state| {
                kept(&state.provider).len() <= number
            })
            .unwrap_or_else(PoisonError::into_inner);
        kept(&state.provider).get(number).copied()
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

/// Hand every frame `socket` receives to `answer`, with the time it came,
/// until `stop` -- and nothing, at the time `answer` last said it is to be
/// woken at: a Restart timer's expiry. `stop` is looked for at least every
/// [`LOOKING`], a signal never ending a wait sooner.
fn listen(
    socket: &UnixDatagram,
    stop: &AtomicBool,
    mut answer: impl FnMut(Option<&[u8]>, Instant) -> Option<Instant>,
) {
    let mut frame = [0_u8; 2048];
    let mut socket = Uninterrupted::new(socket, LOOKING);
    // Ordering: Relaxed -- a stop flag that is only polled; on seeing it the worker ends
    // and reads nothing the stopper wrote before setting it.
    while !stop.load(Ordering::Relaxed) {
        let received = socket.received(|socket| socket.recv(&mut frame)).ok();
        let woken = answer(received.map(|length| &frame[..length]), Instant::now());
        socket.set_deadline(woken);
    }
}
