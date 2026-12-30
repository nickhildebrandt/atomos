// SPDX-License-Identifier: Apache-2.0

//! The engines the reconciler hosts (research atomos-network-manager,
//! section 4.4; roadmap M21.6): one for each link the plan hears
//! neighbours on ([`atomos_network_plan::Plan::neighbours_heard`]), while
//! the kernel has the link and it is up.
//!
//! **An engine's life, as the reconciler leads it.** For a link that is up,
//! the reconciler connects to the engines' socket
//! ([`crate::engine::interface::SOCKET`]), where systemd starts an engine
//! for the connection (`Accept=yes`); it makes the link's sockets itself --
//! for the neighbours, a packet socket of LLDP's protocol bound to the
//! card, its filter ([`lldp_filter`]) attached and locked before the bind,
//! its calls not waiting -- and sends the engine's one call with them
//! beside it ([`crate::engine::interface::serve_call`]). From then on it
//! only reads: each reply is read by [`reply::read`], the one reader of
//! what an engine says, and what it tells becomes facts of that link --
//! the link the reconciler served the connection for, never one a reply
//! names. The reconciler hands descriptors beside its one call alone and
//! takes none from an engine (decision 0139, amended 2026-12-24): its end
//! of the connection refuses any, and ends the connection where one comes.
//!
//! **When an engine ends.** An engine whose connection ended, which
//! refused its call, or whose reply broke its interface is said once at
//! `warning` -- its next ends are not said again until one serves --, and
//! everything it told of its link is gone. Another is started by a new
//! connection after [`FIRST_RESTART`], twice as long after each that ends
//! again, [`LAST_RESTART`] at most; one that answered and served at least
//! that long starts the waits anew. A link that is gone, down or made again
//! under another index ends its engine at once, with no wait and nothing
//! said: that is no failure; no restart waits while it is not up, and a
//! link that comes back is served at once.
//!
//! **What an engine may cost the reconciler.** It holds no more neighbours
//! than an engine's table does ([`MOST`]): one more present at once breaks
//! the interface. A round of the reconciler's loop reads one reply of
//! each engine ([`Engines::read`]): an engine that sends without pause
//! waits its turn behind the kernel, the model's callers and the other
//! links, as a caller of the model waits behind a round's share. And what
//! a link's engine tells reaches the model at most once every [`PACE`]:
//! the reconciler keeps what the engine tells now beside what it last
//! handed the model, and hands over their difference -- each neighbour's
//! last value, the neighbours gone since -- when the link's last was at
//! least [`PACE`] ago, [`MOST_A_TRANSACTION`] facts at most. A link whose
//! neighbours change on every frame -- anyone on it can send such frames
//! -- so brings one transaction a second, never the model's history's
//! whole length of neighbours' churn, which would push the network's own
//! history out of it (CONTRIBUTING §12, a bound on every rate).
//!
//! **No polling.** The connections are waited on with the reconciler's
//! other sources (`crate::program`); the next restart and the next
//! hand-over of a link's neighbours are deadlines of the same wait
//! ([`Engines::due`]), a reply read whole and not yet taken makes the wait
//! none ([`Engines::ready`]), and no time passes for any other reason.

pub mod reply;

use std::collections::BTreeMap;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use atomos_journal::message::network_manager::{
    NETWORK_MANAGER_ENGINE_ENDED, NETWORK_MANAGER_ENGINE_SERVES,
};
use atomos_journal::{Priority, Said};
use atomos_netlink::route::Observed;
use atomos_network_plan::InterfaceName;
use atomos_syscall::event::PollFlags;
use atomos_syscall::net::filter::{Filter, Instruction, Size};
use atomos_syscall::net::{self, SocketAddrLink, SocketType, Waiting, eth};
use atomos_syscall_process::Errno;
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::Message;

use crate::control::Fact;
use crate::engine::interface::serve_call;
use crate::engine::lldp::{NEAREST_BRIDGE, NEAREST_CUSTOMER_BRIDGE, NEAREST_NON_TPMR_BRIDGE};
use crate::engine::neighbours::MOST;
use crate::engine::serve::UNSENT;
use crate::engine::slot::Slot;
use reply::{Broken, Neighbour, NeighbourKey, Told};

/// How long after an engine ended the first time another is started.
pub const FIRST_RESTART: Duration = Duration::from_secs(1);

/// How long at most after an engine ended another is started: LLDP's
/// interval between two frames of a neighbour's, `msgTxInterval`, by
/// default (IEEE 802.1AB-2016, clause 9.2.5.7). An engine started again
/// within it misses at most one frame of each neighbour, whose time to live
/// is four of them by default (`msgTxHold`, clause 9.2.5.6), so no
/// neighbour is aged out by an engine's restart -- and at most one
/// connection per link is made in that time, far below the starts systemd
/// allows a socket (`TriggerLimitBurst=`, 200 in 2 s for `Accept=yes`).
pub const LAST_RESTART: Duration = Duration::from_secs(30);

/// The longest reply the reconciler reads of an engine: the most an
/// engine holds unsent before it ends itself, since the reconciler reads no
/// more ([`UNSENT`]). One reply of the most facts there are is far below
/// it -- 43,179 bytes for 32 neighbours of the fullest frames, measured on
/// 2026-12-25 (`tests/engine.rs`).
pub const LONGEST_REPLY: usize = UNSENT;

/// How often at most a link's neighbours reach the model: once a second,
/// the fastest rate at which a neighbour sends its frames, LLDP's
/// `msgFastTx` (IEEE 802.1AB-2016, clause 9.2.5.5), so that no neighbour's
/// own change waits longer than its next frame would.
pub const PACE: Duration = Duration::from_secs(1);

/// The most facts one hand-over of a link's neighbours brings: each of the
/// [`MOST`] the model holds of it gone, and [`MOST`] others present.
pub const MOST_A_TRANSACTION: usize = 2 * MOST;

/// The sockets a link's engine is served.
const SLOTS: [Slot; 1] = [Slot::Neighbours];

/// What the reconciler makes for its engines: their connections, and the
/// links' sockets it hands them.
pub trait Host {
    /// A connection to the engines' socket, for a new engine.
    ///
    /// # Errors
    ///
    /// Where none can be made: nothing listens, or systemd refused it.
    fn connect(&mut self) -> Result<UnixStream, std::io::Error>;

    /// The socket of `slot` on the card of `index`.
    ///
    /// # Errors
    ///
    /// What the kernel answered: [`Errno::PERM`] without `CAP_NET_RAW`,
    /// [`Errno::NODEV`] for a card gone.
    fn socket(&mut self, slot: Slot, index: u32) -> Result<OwnedFd, Errno>;
}

/// The machine: the engines' socket at its place, and packet sockets made
/// of the kernel.
#[derive(Debug, Clone)]
pub struct Machine {
    /// Where systemd listens for the engines' connections.
    pub socket: PathBuf,
}

impl Host for Machine {
    fn connect(&mut self) -> Result<UnixStream, std::io::Error> {
        UnixStream::connect(&self.socket)
    }

    fn socket(&mut self, slot: Slot, index: u32) -> Result<OwnedFd, Errno> {
        match slot {
            Slot::Neighbours => net::packet_socket(
                SocketType::RAW,
                &SocketAddrLink::new(eth::LLDP, index, [0; 6]),
                &Filter::new(&lldp_filter()).map_err(|_| Errno::INVAL)?,
                Waiting::Returns,
            ),
        }
    }
}

/// The program of a link's LLDP socket's filter: a frame to one of LLDP's
/// three group addresses (IEEE 802.1AB-2016, table 7-1) kept whole, any
/// other refused before it is queued. The socket is bound to LLDP's
/// protocol, so the kernel queues no frame of another.
#[must_use]
pub fn lldp_filter() -> [Instruction; 8] {
    let [a, b, c, d, _, _] = NEAREST_BRIDGE;
    let last = |group: [u8; 6]| u32::from(u16::from_be_bytes([group[4], group[5]]));
    [
        // The destination's first four octets, the same in every group.
        Instruction::load(Size::Word, 0),
        Instruction::jump_if_equal(u32::from_be_bytes([a, b, c, d]), 0, 5),
        // Its last two: one of the three groups'.
        Instruction::load(Size::Half, 4),
        Instruction::jump_if_equal(last(NEAREST_BRIDGE), 2, 0),
        Instruction::jump_if_equal(last(NEAREST_NON_TPMR_BRIDGE), 1, 0),
        Instruction::jump_if_equal(last(NEAREST_CUSTOMER_BRIDGE), 0, 1),
        Instruction::accept(),
        Instruction::reject(),
    ]
}

/// An engine served on a connection.
#[derive(Debug)]
struct Serving {
    /// The index of the card it serves.
    index: u32,
    connection: Connection,
    /// When it was started.
    since: Instant,
    /// Whether it answered its call.
    answered: bool,
}

/// What the reconciler keeps of a link's engine.
#[derive(Debug)]
struct Hosted {
    /// Its connection, while one serves.
    serving: Option<Serving>,
    /// When the next is started, where the last ended.
    restart: Option<Instant>,
    /// The wait before the next after the last end.
    wait: Duration,
    /// Whether the run of ends it is in was said.
    said: bool,
    /// The neighbours its engine tells present now, each as last told.
    told: BTreeMap<NeighbourKey, Neighbour>,
    /// The neighbours as the model was last handed them.
    handed: BTreeMap<NeighbourKey, Neighbour>,
    /// When the model was last handed them.
    handed_at: Option<Instant>,
}

impl Default for Hosted {
    fn default() -> Self {
        Self {
            serving: None,
            restart: None,
            wait: FIRST_RESTART,
            said: false,
            told: BTreeMap::new(),
            handed: BTreeMap::new(),
            handed_at: None,
        }
    }
}

impl Hosted {
    /// Its engine's state put back to its start, what was handed to the
    /// model kept: the neighbours the engine told are gone with it, and
    /// reach the model at the next hand-over.
    fn reset(&mut self) {
        *self = Self {
            handed: std::mem::take(&mut self.handed),
            handed_at: self.handed_at,
            ..Self::default()
        };
    }

    /// When its neighbours are next handed to the model, where they differ
    /// from what was handed last: [`PACE`] after the last hand-over, since
    /// a link's first neighbours are handed at once.
    fn hand_over_at(&self) -> Option<Instant> {
        self.handed_at
            .filter(|_| self.told != self.handed)
            .map(|at| at + PACE)
    }

    /// Its neighbours handed to the model at `now` as facts of `link`,
    /// where they differ from what was handed last and that was at least
    /// [`PACE`] ago: each neighbour gone since, then each present whose
    /// last value the model does not hold.
    fn hand_over(&mut self, link: &InterfaceName, now: Instant, facts: &mut Vec<Fact>) {
        if self.told == self.handed || self.handed_at.is_some_and(|at| now < at + PACE) {
            return;
        }
        facts.extend(
            self.handed
                .keys()
                .filter(|key| !self.told.contains_key(*key))
                .map(|key| Fact::NeighbourGone {
                    link: link.clone(),
                    key: key.clone(),
                }),
        );
        facts.extend(
            self.told
                .iter()
                .filter(|(key, neighbour)| self.handed.get(*key) != Some(*neighbour))
                .map(|(_, neighbour)| Fact::Neighbour {
                    link: link.clone(),
                    neighbour: neighbour.clone(),
                }),
        );
        self.handed.clone_from(&self.told);
        self.handed_at = Some(now);
    }
}

/// Why an engine ended, or could not be started: what its end says.
#[derive(Debug, thiserror::Error)]
enum End {
    /// Nothing answered the connection to the engines' socket.
    #[error("no engine could be reached")]
    Unreached(#[source] std::io::Error),
    /// The link's socket could not be made.
    #[error("its socket could not be made")]
    Unsocketed(#[source] Errno),
    /// The connection could not be read or written.
    #[error("its connection failed")]
    Failed(#[source] atomos_varlink::connection::Error),
    /// The connection ended.
    #[error("its connection ended")]
    Closed,
    /// It sent a call where only replies come.
    #[error("it sent a call, which no engine sends")]
    Called,
    /// A reply broke its interface, or refused its call.
    #[error(transparent)]
    Broke(#[from] Broken),
    /// It told more neighbours present at once than its table holds.
    #[error("it told more than {MOST} neighbours at once, which no engine holds")]
    Crowded,
}

/// What an engine's end, a step, or a reply left the reconciler to say and
/// to learn.
#[derive(Debug, PartialEq, Eq, Default)]
pub struct Heard {
    /// The facts its engines told, and those their ends took away.
    pub facts: Vec<Fact>,
    /// What the journal is to hear, each with the link whose engine it is
    /// about.
    pub said: Vec<(Said, InterfaceName)>,
}

/// The engines of a machine's links.
pub struct Engines {
    host: Box<dyn Host>,
    /// Each link that hears neighbours, as the plan says them, and its
    /// engine.
    hosted: BTreeMap<InterfaceName, Hosted>,
}

impl std::fmt::Debug for Engines {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Engines")
            .field("hosted", &self.hosted)
            .finish_non_exhaustive()
    }
}

impl Engines {
    /// The engines of `heard`, the links the plan hears neighbours on,
    /// made by `host`; none started yet.
    #[must_use]
    pub fn new(host: Box<dyn Host>, heard: impl IntoIterator<Item = InterfaceName>) -> Self {
        let hosted = heard
            .into_iter()
            .map(|link| (link, Hosted::default()))
            .collect();
        Self { host, hosted }
    }

    /// The links whose engine serves now.
    #[must_use]
    pub fn serving(&self) -> Vec<&InterfaceName> {
        self.hosted
            .iter()
            .filter(|(_, hosted)| hosted.serving.is_some())
            .map(|(link, _)| link)
            .collect()
    }

    /// What is waited on for the engines: each connection, to be read, and
    /// to be written where its call is still on its way.
    #[must_use]
    pub fn watched(&self) -> Vec<(BorrowedFd<'_>, PollFlags)> {
        self.hosted
            .values()
            .filter_map(|hosted| hosted.serving.as_ref())
            .map(|serving| {
                let events = if serving.connection.queued() > 0 {
                    PollFlags::IN | PollFlags::OUT
                } else {
                    PollFlags::IN
                };
                (serving.connection.as_fd(), events)
            })
            .collect()
    }

    /// Whether an engine's reply was read whole and not yet taken: one
    /// past a round's reply, which the next round takes at once.
    #[must_use]
    pub fn ready(&self) -> bool {
        self.hosted
            .values()
            .filter_map(|hosted| hosted.serving.as_ref())
            .any(|serving| serving.connection.holds_message())
    }

    /// When the engines are next to be steered or read: the next engine's
    /// start, where one waits for its restart -- only ever for a link that
    /// is up --, or the next hand-over of a link's neighbours to the model
    /// ([`PACE`]).
    #[must_use]
    pub fn due(&self) -> Option<Instant> {
        self.hosted
            .values()
            .flat_map(|hosted| [hosted.restart, hosted.hand_over_at()])
            .flatten()
            .min()
    }

    /// Every link's engine as the kernel's links in `observed` ask at
    /// `now`: one started for each link that is up and has none, where its
    /// restart is due; ended for each that is gone, down, or under another
    /// index.
    pub fn steer(&mut self, observed: &Observed, now: Instant) -> Heard {
        let mut heard = Heard::default();
        for (link, hosted) in &mut self.hosted {
            let up = observed
                .link(link.word())
                .filter(|found| found.up)
                .map(|found| found.index);
            // The link went, went down or was made again: no failure of the
            // engine's.
            if hosted
                .serving
                .take_if(|serving| Some(serving.index) != up)
                .is_some()
            {
                hosted.reset();
            }
            if let Some(index) = up {
                if hosted.serving.is_none() && hosted.restart.is_none_or(|at| at <= now) {
                    start(self.host.as_mut(), link, hosted, index, now, &mut heard);
                }
            } else {
                // Nothing to serve, and no restart to wait for: the link is
                // served at once when it is up again.
                hosted.reset();
            }
            hosted.hand_over(link, now, &mut heard.facts);
        }
        heard
    }

    /// What the engines sent since the last read, read at `now`: the calls
    /// still on their way sent on, a reply of each read into facts -- one
    /// a round, the rest left for the next ([`Engines::ready`]) --, and
    /// each engine that ended or broke its interface ended.
    pub fn read(&mut self, now: Instant) -> Heard {
        let mut heard = Heard::default();
        for (link, hosted) in &mut self.hosted {
            if let Some(serving) = &mut hosted.serving {
                match exchanged(serving, &mut hosted.told) {
                    Ok(()) => {
                        if serving.answered && hosted.said {
                            hosted.said = false;
                            heard.said.push((
                                (
                                    Priority::Notice,
                                    &NETWORK_MANAGER_ENGINE_SERVES,
                                    format!("the engine of {link} serves again"),
                                ),
                                link.clone(),
                            ));
                        }
                    }
                    Err(end) => ended(link, hosted, now, &end, &mut heard),
                }
            }
            hosted.hand_over(link, now, &mut heard.facts);
        }
        heard
    }
}

/// An engine started for `link`, on the card of `index`: its slots'
/// sockets made, then connected, the sockets handed beside its call; or,
/// where any of it fails, ended as an engine that ends is. The sockets
/// come first: a connection makes systemd start an engine, which a socket
/// that cannot be made would leave to end at once.
fn start(
    host: &mut dyn Host,
    link: &InterfaceName,
    hosted: &mut Hosted,
    index: u32,
    now: Instant,
    heard: &mut Heard,
) {
    let started = SLOTS
        .iter()
        .map(|slot| host.socket(*slot, index))
        .collect::<Result<Vec<_>, _>>()
        .map_err(End::Unsocketed)
        .and_then(|sockets| {
            let stream = host.connect().map_err(End::Unreached)?;
            Ok((sockets, stream))
        })
        .map(|(sockets, stream)| {
            let mut connection = Connection::new(stream, LONGEST_REPLY, Descriptors::Refused);
            connection.send(&serve_call(link, &SLOTS).json(), sockets);
            connection
        });
    match started {
        Ok(connection) => {
            hosted.restart = None;
            hosted.serving = Some(Serving {
                index,
                connection,
                since: now,
                answered: false,
            });
        }
        Err(end) => ended(link, hosted, now, &end, heard),
    }
}

/// One reply of what `serving` sent, read into `told`, the neighbours its
/// engine tells present, where one came; its call sent on where it waits.
/// Why it ends, where it does.
fn exchanged(
    serving: &mut Serving,
    told: &mut BTreeMap<NeighbourKey, Neighbour>,
) -> Result<(), End> {
    serving.connection.flush().map_err(End::Failed)?;
    loop {
        if let Some(received) = serving.connection.received().map_err(End::Failed)? {
            let Message::Reply(answer) = received.message else {
                return Err(End::Called);
            };
            let facts = reply::read(&answer)?;
            serving.answered = true;
            for fact in facts {
                match fact {
                    Told::Present(neighbour) => {
                        if !told.contains_key(&neighbour.key) && told.len() >= MOST {
                            return Err(End::Crowded);
                        }
                        told.insert(neighbour.key.clone(), neighbour);
                    }
                    Told::Gone(key) => {
                        told.remove(&key);
                    }
                }
            }
            return Ok(());
        }
        match serving.connection.fill().map_err(End::Failed)? {
            Filled::Read => {}
            Filled::Waiting => return Ok(()),
            Filled::Ended => return Err(End::Closed),
        }
    }
}

/// `hosted`, the engine of `link`, ended at `now` for `end`: what it told
/// gone, its end said where its run of ends was not, and its restart set
/// after its wait -- the first again where it had answered and served
/// [`LAST_RESTART`].
fn ended(link: &InterfaceName, hosted: &mut Hosted, now: Instant, end: &End, heard: &mut Heard) {
    let served_long = hosted.serving.take().is_some_and(|serving| {
        serving.answered && now.saturating_duration_since(serving.since) >= LAST_RESTART
    });
    hosted.told.clear();
    if served_long {
        hosted.wait = FIRST_RESTART;
    }
    if !hosted.said {
        hosted.said = true;
        heard.said.push((
            (
                Priority::Warning,
                &NETWORK_MANAGER_ENGINE_ENDED,
                format!(
                    "the engine of {link} ended -- {} -- and another is started after waits \
                     from {FIRST_RESTART:?} to {LAST_RESTART:?}",
                    atomos_error::said(end)
                ),
            ),
            link.clone(),
        ));
    }
    hosted.restart = Some(now + hosted.wait);
    hosted.wait = (hosted.wait * 2).min(LAST_RESTART);
}
