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
//! the interface. A round of the reconciler's loop reads one reply of each
//! engine ([`Engines::read`]): an engine that sends without pause waits its
//! turn behind the kernel, the model's callers and the other links, as a
//! caller of the model waits behind a round's share. And what a link's
//! engine tells reaches the model at most once every [`PACE`]: the
//! reconciler keeps what the engine tells now beside what it last handed
//! the model, and hands over their difference -- each neighbour's last
//! value, the neighbours gone since -- when the link's last was at least
//! [`PACE`] ago, twice [`MOST`] facts at most. A link whose neighbours
//! change on every frame -- anyone on it can send such frames -- so brings
//! one transaction a second, never the model's history's whole length of
//! neighbours' churn, which would push the network's own history out of it
//! (CONTRIBUTING §12, a bound on every rate).
//!
//! **A line's engine.** Each `PPPoE` session of the plan
//! ([`atomos_network_plan::Plan::sessions`]) is dialled by an engine of its
//! own on the link it is dialled over, while the kernel has that link and it
//! is up: a line's client and a link's neighbours fail apart, and two
//! sessions over one card are two engines. Its call names the line, and its
//! descriptors are the line's four ([`Slot::LINE`]): a packet socket of
//! PPPoE's discovery and one of its sessions -- whose filter
//! ([`session_filter`]) passes the PPP control protocols alone, the data
//! the kernel's unit carries never reaching the engine --, a copy of the
//! line's unit, which the engine only asks how long nothing came
//! (decision 0145 as amended 2026-12-30), and its password as the keyring
//! answered it (below). The line's kernel side
//! ([`line::Line`]) is the reconciler's: made with its unit before the first
//! engine starts, kept across every engine that ends -- the next takes up
//! the session the kernel still carries in place of a dial -- and every
//! fact a line's engine tells is carried out on it ([`line::steps`]). The
//! concentrator that last carried IP is offered first by each next engine
//! (quirk Q-1). A link gone, down or made again ends its session in the
//! kernel: its unit drops IPv4, and its next engine dials anew.
//!
//! **A line's secret.** No engine of a line is started before its
//! password is there: the reconciler asks the keyring for the secret of
//! the line's network before each engine it starts, and hands the sealed
//! memory file the keyring answers with at the engine's slot `secret`,
//! unread ([`secret`], roadmap M21.25) -- the dial waits for it.
//!
//! **No polling.** The connections are waited on with the reconciler's
//! other sources (`crate::program`); the next restart and the next
//! hand-over of a link's neighbours are deadlines of the same wait
//! ([`Engines::due`]), a reply read whole and not yet taken makes the wait
//! none ([`Engines::ready`]), and no time passes for any other reason.

pub mod kept;
pub mod line;
pub mod reply;
pub mod secret;

use std::collections::BTreeMap;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use atomos_journal::message::network_manager::{
    NETWORK_MANAGER_ENGINE_ENDED, NETWORK_MANAGER_ENGINE_SERVES, NETWORK_MANAGER_LINE_IPV4,
    NETWORK_MANAGER_LINE_LET_GO, NETWORK_MANAGER_LINE_NOTICE, NETWORK_MANAGER_LINE_RECORD_UNREAD,
    NETWORK_MANAGER_LINE_SECRET_WITHHELD, NETWORK_MANAGER_LINE_SESSION,
    NETWORK_MANAGER_LINE_SESSION_ENDED, NETWORK_MANAGER_LINE_STEP_REFUSED,
    NETWORK_MANAGER_LINE_TAKEN_UP, NETWORK_MANAGER_LINE_UNIT_MADE_ANEW,
};
use atomos_journal::notify::notify_with;
use atomos_journal::{Priority, Said};
use atomos_netlink::route::{KernelLink, Observed};
use atomos_network_plan::{InterfaceName, Secret, Session};
use atomos_network_pppoe::{Established, LeftBehind};
use atomos_syscall::event::PollFlags;
use atomos_syscall::net::filter::{Filter, Instruction, PacketType, Size};
use atomos_syscall::net::{self, SocketAddrLink, SocketType, Waiting, eth};
use atomos_syscall_process::Errno;
use atomos_varlink::connection::{Connection, Descriptors, Filled};
use atomos_varlink::message::Message;

use crate::control::Fact;
use crate::engine::interface::{self, serve_call};
use crate::engine::lldp::{NEAREST_BRIDGE, NEAREST_CUSTOMER_BRIDGE, NEAREST_NON_TPMR_BRIDGE};
use crate::engine::neighbours::MOST;
use crate::engine::serve::UNSENT;
use crate::engine::slot::Slot;
use reply::{Broken, Neighbour, NeighbourKey, Told};
use secret::{Asked, Looked};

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

/// How long the reconciler waits at most for the keyring to take a
/// connection: one [`PACE`] of its loop, so that a keyring whose queue of
/// connections stays full holds no link's neighbours longer than their
/// pace (decision 0136 point 2, as D-20261230-1153 amends it for
/// connect(2)). Made by atomos-syscall's one bounded connect, which
/// atomos-varlink's client connects by too; passed, the keyring is not
/// asked, and the engine ends as one whose keyring refused it.
pub const KEYRING_WITHIN: Duration = PACE;

/// The sockets a link's engine of its neighbours is served.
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

    /// A line's kernel side dialled over the card `card`: its unit made.
    ///
    /// # Errors
    ///
    /// What the kernel answered: [`Errno::NOENT`] where it has no PPP.
    fn line(&mut self, card: &str) -> Result<Box<dyn line::Line>, Errno>;

    /// A line's kernel side dialled over the card `card` as a restart of
    /// the reconciler found it kept: its unit `unit`, and the session
    /// `session` with its socket ([`line::Carried::taken_up`]).
    ///
    /// # Errors
    ///
    /// What the kernel answered: no unit is handed.
    fn kept_line(
        &mut self,
        card: &str,
        unit: OwnedFd,
        session: Option<(Established, OwnedFd)>,
    ) -> Result<Box<dyn line::Line>, Errno>;

    /// A connection to the keyring's socket, where a line's secret is
    /// asked ([`secret`]).
    ///
    /// # Errors
    ///
    /// Where none can be made: the socket not there yet, or nothing
    /// listening on it ([`secret::not_listening`]), or the kernel refused.
    fn keyring(&mut self) -> Result<UnixStream, std::io::Error>;

    /// A watch told when the keyring's socket's file changes, as a
    /// keyring that comes to listen there, or starts anew, changes it
    /// ([`secret::KeyringWatch`]).
    ///
    /// # Errors
    ///
    /// [`secret::Unwatched`]: what the watch's loop was refused where the
    /// socket cannot be watched.
    fn keyring_watched(&mut self) -> Result<Box<dyn secret::Watch>, secret::Unwatched>;

    /// `descriptor` kept in systemd's store under `name` ([`kept`]), what
    /// the store held under the name removed first; nothing kept where
    /// `descriptor` is none.
    ///
    /// # Errors
    ///
    /// Where systemd's notification socket cannot be reached.
    fn keep(
        &mut self,
        name: &str,
        descriptor: Option<BorrowedFd<'_>>,
    ) -> Result<(), std::io::Error>;
}

/// The machine: the engines' socket at its place, the keyring's at its
/// own, and packet sockets made of the kernel.
#[derive(Debug, Clone)]
pub struct Machine {
    /// Where systemd listens for the engines' connections.
    pub socket: PathBuf,
    /// Where the keyring answers a line's secret: [`secret::KEYRING`].
    pub keyring: PathBuf,
    /// systemd's notification socket, `NOTIFY_SOCKET`'s value, where its
    /// file-descriptor store is reached: none where systemd does not
    /// listen.
    pub notify: Option<String>,
}

impl Host for Machine {
    fn connect(&mut self) -> Result<UnixStream, std::io::Error> {
        UnixStream::connect(&self.socket)
    }

    fn keyring(&mut self) -> Result<UnixStream, std::io::Error> {
        net::SocketAddrUnix::new(&self.keyring)
            .and_then(|address| net::sockopt::connect_unix_stream_within(&address, KEYRING_WITHIN))
            .map_err(std::io::Error::from)
    }

    fn keyring_watched(&mut self) -> Result<Box<dyn secret::Watch>, secret::Unwatched> {
        secret::KeyringWatch::new(&self.keyring)
            .map(|watch| Box::new(watch) as Box<dyn secret::Watch>)
    }

    fn socket(&mut self, slot: Slot, index: u32) -> Result<OwnedFd, Errno> {
        match slot {
            Slot::Neighbours => net::packet_socket(
                SocketType::RAW,
                &SocketAddrLink::new(eth::LLDP, index, [0; 6]),
                &Filter::new(&lldp_filter()).map_err(|_| Errno::INVAL)?,
                Waiting::Returns,
            ),
            // Every frame of discovery: the client reads which are its own.
            Slot::Discovery => net::packet_socket(
                SocketType::RAW,
                &SocketAddrLink::new(eth::PPP_DISC, index, [0; 6]),
                &Filter::new(&[Instruction::accept()]).map_err(|_| Errno::INVAL)?,
                Waiting::Returns,
            ),
            Slot::Session => net::packet_socket(
                SocketType::RAW,
                &SocketAddrLink::new(eth::PPP_SES, index, [0; 6]),
                &Filter::new(&session_filter()).map_err(|_| Errno::INVAL)?,
                Waiting::Returns,
            ),
            // A line's unit is made with the line, and its secret is the
            // keyring's answer: neither is made for a slot.
            Slot::Unit | Slot::Secret => Err(Errno::INVAL),
        }
    }

    fn line(&mut self, card: &str) -> Result<Box<dyn line::Line>, Errno> {
        Ok(Box::new(line::Carried::new(line::Machine, card)?))
    }

    fn kept_line(
        &mut self,
        card: &str,
        unit: OwnedFd,
        session: Option<(Established, OwnedFd)>,
    ) -> Result<Box<dyn line::Line>, Errno> {
        Ok(Box::new(line::Carried::taken_up(
            line::Machine,
            card,
            unit,
            session,
        )?))
    }

    fn keep(
        &mut self,
        name: &str,
        descriptor: Option<BorrowedFd<'_>>,
    ) -> Result<(), std::io::Error> {
        let socket = self.notify.as_deref();
        notify_with(socket, &format!("FDSTOREREMOVE=1\nFDNAME={name}"), &[])?;
        match descriptor {
            Some(descriptor) => {
                notify_with(socket, &format!("FDSTORE=1\nFDNAME={name}"), &[descriptor])
            }
            None => Ok(()),
        }
    }
}

/// The program of a line's session socket's filter: a frame whose PPP
/// protocol is a control protocol's -- a network control protocol's,
/// `0x8000` to `0xbfff`, or a link layer control protocol's such as LCP's
/// and an authentication's, `0xc000` and above (RFC 1661, section 2) --
/// kept whole, a frame of data (below `0x8000`) refused before it is
/// queued: what the session carries is the kernel's unit's, and an engine
/// reads none of it. The protocol follows the 14 bytes of the Ethernet header and
/// the 6 of PPPoE's (RFC 2516, section 4). The socket is bound to PPPoE's
/// session stage, so the kernel queues no frame of another.
#[must_use]
pub fn session_filter() -> [Instruction; 4] {
    [
        Instruction::load(Size::Half, 14 + 6),
        Instruction::jump_if_at_least(0x8000, 0, 1),
        Instruction::accept(),
        Instruction::reject(),
    ]
}

/// The program of a link's LLDP socket's filter: a frame to one of LLDP's
/// three group addresses (IEEE 802.1AB-2016, table 7-1) kept whole, any
/// other refused before it is queued. The socket is bound to LLDP's
/// protocol, so the kernel queues no frame of another.
///
/// A frame tagged for a VLAN the card carries no interface of is refused
/// first: the kernel takes its tag off before it hands it to a socket
/// bound to one protocol and marks it for another host
/// ([`PacketType::OtherHost`]), where an untagged frame, a priority-tagged
/// one and one of a VLAN the card carries keep the group's own type
/// (measurement 0593). Otherwise anyone on such a VLAN of the switch's
/// would be counted among the link's neighbours (D-20261230-2010-6).
#[must_use]
pub fn lldp_filter() -> [Instruction; 10] {
    let [a, b, c, d, _, _] = NEAREST_BRIDGE;
    let last = |group: [u8; 6]| u32::from(u16::from_be_bytes([group[4], group[5]]));
    [
        // A frame of a VLAN the card does not carry.
        Instruction::load_packet_type(),
        Instruction::jump_if_equal(PacketType::OtherHost.value(), 7, 0),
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

/// What an engine serves: a link's neighbours, or a line.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum Served {
    /// The neighbours heard on the link of this name.
    Neighbours(InterfaceName),
    /// The line of the network of this name.
    Line(InterfaceName),
}

impl std::fmt::Display for Served {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Neighbours(link) => write!(formatter, "{link}"),
            Self::Line(network) => write!(formatter, "the line {network}"),
        }
    }
}

/// A card as an engine is served it: its index, and its hardware address
/// where it has one. Either changed, the card is another to its engine --
/// and the kernel ended every PPPoE session over it.
type Card = (u32, Option<[u8; 6]>);

/// An engine served on a connection.
#[derive(Debug)]
struct Serving {
    /// The card it serves: its index and its hardware address.
    card: Card,
    connection: Connection,
    /// When it was started.
    since: Instant,
    /// Whether it answered its call.
    answered: bool,
}

/// What the reconciler keeps of a line beside its engine.
#[derive(Debug)]
struct Lined {
    /// The session, as the plan says it.
    session: Session,
    /// Its kernel side, once made: kept across every engine that ends.
    carried: Option<Box<dyn line::Line>>,
    /// The card its engine was last served, where one was: a session
    /// connected is the kernel's over that card alone.
    card: Option<Card>,
    /// The concentrator that last carried IP (quirk Q-1).
    preferred: Option<[u8; 6]>,
    /// The session the kernel lost while its concentrator may hold it
    /// still: the next engine ends it with its PADT before it dials (quirk
    /// Q-6), so that a concentrator of one session a line answers its PADI.
    left_behind: Option<LeftBehind>,
    /// The hardware address of the card its engine was last served, kept
    /// with its record: a restart that finds the card with another loses
    /// the session kept.
    hardware: Option<[u8; 6]>,
    /// The hardware address of the card a restart found its session kept
    /// on: a card found with another loses it.
    kept_hardware: Option<[u8; 6]>,
    /// Whether its unit is in systemd's store.
    unit_kept: bool,
    /// Whether what systemd's store holds of it is to be kept anew.
    changed: bool,
    /// Where its secret stands for its next engine ([`secret`]).
    secret: Asked,
}

impl Lined {
    /// The line of `session`, nothing of it made or learnt yet.
    const fn new(session: Session) -> Self {
        Self {
            session,
            carried: None,
            card: None,
            preferred: None,
            left_behind: None,
            hardware: None,
            kept_hardware: None,
            unit_kept: false,
            changed: false,
            secret: Asked::Unasked,
        }
    }

    /// The call its next engine is made, its card's hardware address
    /// `hardware`.
    fn asked(&self, hardware: [u8; 6]) -> interface::Line {
        interface::Line {
            network: self.session.network.clone(),
            hardware,
            account: self.session.username.clone(),
            authentication: self.session.authentication,
            // The plan says no card's MTU yet: no larger payload is
            // offered (RFC 4638) until it does.
            larger_payload: false,
            preferred: self.preferred,
            resumed: self
                .carried
                .as_ref()
                .and_then(|carried| carried.session().cloned()),
            left_behind: self.left_behind,
        }
    }

    /// Its session ended in the kernel, where one was: its card went, went
    /// down, was made again or changed, or the kernel ended it otherwise.
    /// The session is left behind for the next engine's PADT.
    fn lost(&mut self, served: &Served, said: &mut Vec<(Said, InterfaceName)>) {
        let (left_behind, over) = (&mut self.left_behind, &self.session.over);
        self.changed |= self
            .carried
            .as_deref_mut()
            .map(|carried| left(carried, left_behind, (served, over), said))
            .is_some();
        self.card = None;
    }

    /// What systemd's store holds of it kept anew, where it changed: its
    /// unit once, its session's socket, and its record, the call its next
    /// engine is made ([`kept`]). What cannot be kept is said: a restart
    /// then finds what was kept before.
    fn keep(
        &mut self,
        host: &mut dyn Host,
        link: &InterfaceName,
        said: &mut Vec<(Said, InterfaceName)>,
    ) {
        let (Some(carried), Some(hardware)) = (&self.carried, self.hardware) else {
            return;
        };
        if !std::mem::take(&mut self.changed) {
            return;
        }
        let [unit, session, record] = kept::names(&self.session.network);
        let recorded = atomos_syscall::fs::memfd_sealed(
            c"atomos-network-manager-line",
            &kept::record(link, &self.asked(hardware)),
        )
        .map_err(std::io::Error::from);
        let kept = [
            (!self.unit_kept).then(|| host.keep(&unit, Some(carried.unit()))),
            Some(host.keep(&session, carried.session_socket())),
            Some(recorded.and_then(|memfd| host.keep(&record, Some(memfd.as_fd())))),
        ];
        self.unit_kept |= kept[0].as_ref().is_some_and(Result::is_ok);
        for outcome in kept.into_iter().flatten() {
            if let Err(unkept) = outcome {
                said.push((
                    (
                        Priority::Warning,
                        crate::journal::line_not_kept(),
                        format!(
                            "what the line {} keeps across a restart could not be kept: {}",
                            self.session.network,
                            atomos_error::said(&unkept)
                        ),
                    ),
                    link.clone(),
                ));
            }
        }
    }
}

/// The session `carried` holds ended in the kernel: kept in `left_behind`
/// for the next engine's PADT, IPv4 dropped and the session let go, each
/// step the kernel refused said of the line `served` over the link `over`.
fn left(
    carried: &mut dyn line::Line,
    left_behind: &mut Option<LeftBehind>,
    (served, over): (&Served, &InterfaceName),
    said: &mut Vec<(Said, InterfaceName)>,
) {
    if let Some(session) = carried.session() {
        *left_behind = Some(LeftBehind {
            session: session.session,
            concentrator: session.concentrator,
        });
    }
    refused((served, over), carried.lost(), said);
}

/// What the reconciler keeps of an engine.
#[derive(Debug)]
struct Hosted {
    /// The link it serves.
    link: InterfaceName,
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
    /// The line it dials, where it is a line's.
    line: Option<Lined>,
}

impl Hosted {
    /// An engine of `link`, dialling `lined` where it is a line's; none
    /// started yet.
    const fn new(link: InterfaceName, lined: Option<Lined>) -> Self {
        Self {
            link,
            serving: None,
            restart: None,
            wait: FIRST_RESTART,
            said: false,
            told: BTreeMap::new(),
            handed: BTreeMap::new(),
            handed_at: None,
            line: lined,
        }
    }

    /// Its engine's state put back to its start, what was handed to the
    /// model and the line kept: the neighbours the engine told are gone
    /// with it, and reach the model at the next hand-over.
    fn reset(&mut self) {
        self.serving = None;
        self.restart = None;
        self.wait = FIRST_RESTART;
        self.said = false;
        self.told.clear();
    }

    /// When its neighbours are next handed to the model, where they differ
    /// from what was handed last: [`PACE`] after the last hand-over, since
    /// a link's first neighbours are handed at once.
    fn hand_over_at(&self) -> Option<Instant> {
        self.handed_at
            .filter(|_| self.told != self.handed)
            .map(|at| at + PACE)
    }

    /// Its neighbours handed to the model at `now` as facts of its link,
    /// where they differ from what was handed last and that was at least
    /// [`PACE`] ago: each neighbour gone since, then each present whose
    /// last value the model does not hold.
    fn hand_over(&mut self, now: Instant, facts: &mut Vec<Fact>) {
        if self.told == self.handed || self.handed_at.is_some_and(|at| now < at + PACE) {
            return;
        }
        let link = &self.link;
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

atomos_error::error! {
    /// Why an engine ended, or could not be started: what its end says.
    #[derive(Debug)]
    enum End {
        /// Nothing answered the connection to the engines' socket.
        #[error("no engine could be reached")]
        Unreached(#[source] std::io::Error),
        /// The keyring could not be asked for its line's secret.
        #[error("the keyring could not be asked for its line's secret")]
        Unasked(#[source] std::io::Error),
        /// The keyring's socket could not be watched.
        #[error("the keyring's socket could not be watched")]
        Unwatched(#[source] secret::Unwatched),
        /// The keyring's connection failed or ended before its answer.
        #[error("the keyring did not answer its line's secret")]
        Unanswered(#[source] atomos_varlink::connection::Error),
        /// The keyring refused its line's secret, for this reason.
        #[error("the keyring refused its line's secret: {0}")]
        Refused(String),
        /// The link's socket could not be made.
        #[error("its socket could not be made")]
        Unsocketed(#[source] Errno),
        /// The line's unit could not be made, or not copied for the engine.
        #[error("its line's unit could not be made")]
        Unlined(#[source] Errno),
        /// The kernel refused a step of what it told of its line: it ends,
        /// and the next takes up what the kernel still carries.
        #[error("the kernel refused a step of its line")]
        Unstepped,
        /// The kernel ended its line's session: it ends, and the next dials
        /// anew.
        #[error("the kernel ended its line's session")]
        Dropped(#[source] Errno),
        /// The card has no hardware address to dial from.
        #[error("its card has no hardware address")]
        Unaddressed,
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
        /// It told a fact of what it does not serve: a line's where it serves
        /// neighbours, a neighbour where it dials a line.
        #[error("it told a fact of what it does not serve")]
        Strayed,
    }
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

/// The engines of a machine's links and lines.
pub struct Engines {
    host: Box<dyn Host>,
    /// Each link that hears neighbours, as the plan says them, and each
    /// line it dials, and their engines.
    hosted: BTreeMap<Served, Hosted>,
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
    /// The engines of `heard`, the links the plan hears neighbours on, and
    /// of `sessions`, the lines it dials, made by `host`; none started yet.
    #[must_use]
    pub fn new(
        host: Box<dyn Host>,
        heard: impl IntoIterator<Item = InterfaceName>,
        sessions: impl IntoIterator<Item = Session>,
    ) -> Self {
        let mut hosted: BTreeMap<Served, Hosted> = heard
            .into_iter()
            .map(|link| (Served::Neighbours(link.clone()), Hosted::new(link, None)))
            .collect();
        hosted.extend(sessions.into_iter().map(|session| {
            (
                Served::Line(session.network.clone()),
                Hosted::new(session.over.clone(), Some(Lined::new(session))),
            )
        }));
        Self { host, hosted }
    }

    /// The lines' kernel sides a restart found kept in systemd's store,
    /// `kept` -- the descriptors it handed in under a line's names
    /// ([`kept`]) -- taken up: each line's unit, and its session where its
    /// record names it and the kernel still carries it, resumed by its next
    /// engine -- one it no longer carries left behind for that engine's
    /// PADT --, its preferred concentrator kept. What is no line of the plan
    /// is let go, and what systemd held of it removed. What it did is said,
    /// each with the link its line is dialled over, where it is a line of
    /// the plan's.
    pub fn take_up(&mut self, kept: Vec<(String, OwnedFd)>) -> Vec<(Said, Option<InterfaceName>)> {
        let mut said = Vec::new();
        let mut kept: BTreeMap<String, OwnedFd> = kept.into_iter().collect();
        for (served, hosted) in &mut self.hosted {
            let Some(line) = &mut hosted.line else {
                continue;
            };
            let [unit, session, record] = kept::names(&line.session.network);
            let (unit, socket, record) = (
                kept.remove(&unit),
                kept.remove(&session),
                kept.remove(&record),
            );
            let Some(unit) = unit else {
                continue;
            };
            let recorded = match record.map(kept::read).transpose() {
                Ok(recorded) => recorded,
                Err(unread) => {
                    said.push((
                        (
                            Priority::Warning,
                            &NETWORK_MANAGER_LINE_RECORD_UNREAD,
                            format!(
                                "{served} is taken up without the session a restart kept: {}",
                                atomos_error::said(&unread)
                            ),
                        ),
                        Some(hosted.link.clone()),
                    ));
                    None
                }
            };
            let resumed = recorded
                .as_ref()
                .and_then(|recorded| recorded.resumed.clone());
            let carried =
                match self
                    .host
                    .kept_line(hosted.link.word(), unit, resumed.clone().zip(socket))
                {
                    Ok(carried) => carried,
                    Err(errno) => {
                        said.push((
                            (
                                Priority::Warning,
                                &NETWORK_MANAGER_LINE_UNIT_MADE_ANEW,
                                format!(
                                    "{served}'s unit kept could not be taken up, and a new one \
                                     is made: {}",
                                    atomos_error::said(&errno)
                                ),
                            ),
                            Some(hosted.link.clone()),
                        ));
                        continue;
                    }
                };
            if let Some(recorded) = recorded {
                line.preferred = recorded.preferred;
                line.hardware = Some(recorded.hardware);
                line.kept_hardware = Some(recorded.hardware);
                line.left_behind = recorded.left_behind;
            }
            // A session the record named that the kernel no longer carries:
            // ended by the next engine's PADT.
            if let Some(lost) = resumed.filter(|_| carried.session().is_none()) {
                line.left_behind = Some(LeftBehind {
                    session: lost.session,
                    concentrator: lost.concentrator,
                });
            }
            said.push((
                (
                    Priority::Info,
                    &NETWORK_MANAGER_LINE_TAKEN_UP,
                    match carried.session() {
                        Some(session) => format!(
                            "{served} is taken up as a restart kept it: its unit, and its \
                             session {:#06x}",
                            session.session.get()
                        ),
                        None => format!("{served} is taken up as a restart kept it: its unit"),
                    },
                ),
                Some(hosted.link.clone()),
            ));
            line.carried = Some(carried);
            line.unit_kept = true;
            line.changed = true;
        }
        let_go(self.host.as_mut(), kept, &mut said);
        said
    }

    /// The links whose engine of their neighbours serves now.
    #[must_use]
    pub fn serving(&self) -> Vec<&InterfaceName> {
        self.hosted
            .iter()
            .filter(|(_, hosted)| hosted.serving.is_some())
            .filter_map(|(served, _)| match served {
                Served::Neighbours(link) => Some(link),
                Served::Line(_) => None,
            })
            .collect()
    }

    /// The networks whose line's engine serves now.
    #[must_use]
    pub fn dialling(&self) -> Vec<&InterfaceName> {
        self.hosted
            .iter()
            .filter(|(_, hosted)| hosted.serving.is_some())
            .filter_map(|(served, _)| match served {
                Served::Line(network) => Some(network),
                Served::Neighbours(_) => None,
            })
            .collect()
    }

    /// What is waited on for the engines: each connection, to be read, and
    /// to be written where its call is still on its way.
    #[must_use]
    pub fn watched(&self) -> Vec<(BorrowedFd<'_>, PollFlags)> {
        self.hosted
            .values()
            .filter_map(|hosted| hosted.serving.as_ref())
            .map(|serving| (serving.connection.as_fd(), serving.connection.interest()))
            .chain(
                self.hosted
                    .values()
                    .filter_map(|hosted| hosted.line.as_ref())
                    .filter_map(|line| secret::watched(&line.secret))
                    .map(|descriptor| (descriptor, PollFlags::IN)),
            )
            .collect()
    }

    /// Whether an engine's reply was read whole and not yet taken: one
    /// past a round's reply, which the next round takes at once.
    #[must_use]
    pub fn ready(&self) -> bool {
        self.hosted.values().any(|hosted| {
            hosted
                .serving
                .as_ref()
                .is_some_and(|serving| serving.connection.holds_message())
                || hosted.line.as_ref().is_some_and(|line| {
                    matches!(&line.secret, Asked::Asking(connection) if connection.holds_message())
                })
        })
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

    /// Every engine as the kernel's links in `observed` ask at `now`: one
    /// started for each link that is up and has none, where its restart is
    /// due; ended for each that is gone, down, or under another index --
    /// and a line's session over it ended in the kernel.
    pub fn steer(&mut self, observed: &Observed, now: Instant) -> Heard {
        let mut heard = Heard::default();
        for (served, hosted) in &mut self.hosted {
            let found = observed.link(hosted.link.word()).filter(|found| found.up);
            let card: Option<Card> = found.map(|found| (found.index, found.hardware));
            // The link went, went down, was made again or changed its
            // address: no failure of the engine's.
            if hosted
                .serving
                .take_if(|serving| Some(serving.card) != card)
                .is_some()
            {
                hosted.reset();
            }
            if let Some(line) = &mut hosted.line
                && line.card.is_some()
                && line.card != card
            {
                line.lost(served, &mut heard.said);
            }
            // A session the kernel ended under an engine that serves: the
            // engine ends, and the next dials anew.
            if hosted.serving.is_some()
                && let Some(line) = &mut hosted.line
                && let Some(Err(errno)) = line.carried.as_mut().map(|carried| carried.check())
            {
                line.lost(served, &mut heard.said);
                ended(served, hosted, now, &End::Dropped(errno), &mut heard);
            }
            if let Some(found) = found {
                if hosted.serving.is_none()
                    && hosted.restart.is_none_or(|at| at <= now)
                    && let Some(secret) =
                        secret_there(self.host.as_mut(), served, hosted, now, &mut heard)
                {
                    start(
                        self.host.as_mut(),
                        served,
                        hosted,
                        found,
                        secret,
                        now,
                        &mut heard,
                    );
                }
            } else {
                // Nothing to serve, and no restart to wait for: the link is
                // served at once when it is up again -- and a line's secret
                // asked for anew then, none held meanwhile.
                hosted.reset();
                if let Some(line) = &mut hosted.line {
                    line.secret = Asked::Unasked;
                }
            }
            if let Some(line) = &mut hosted.line {
                line.keep(self.host.as_mut(), &hosted.link, &mut heard.said);
            }
            hosted.hand_over(now, &mut heard.facts);
        }
        heard
    }

    /// What the engines sent since the last read, read at `now`: the calls
    /// still on their way sent on, a reply of each read into facts -- one
    /// a round, the rest left for the next ([`Engines::ready`]) --, and
    /// each engine that ended or broke its interface ended.
    pub fn read(&mut self, now: Instant) -> Heard {
        let mut heard = Heard::default();
        for (served, hosted) in &mut self.hosted {
            asked(self.host.as_mut(), served, hosted, now, &mut heard);
            if let Some(serving) = &mut hosted.serving {
                match exchanged(
                    served,
                    serving,
                    &mut hosted.told,
                    hosted.line.as_mut(),
                    &mut heard.said,
                ) {
                    Ok(()) => {
                        if serving.answered && hosted.said {
                            hosted.said = false;
                            heard.said.push((
                                (
                                    Priority::Notice,
                                    &NETWORK_MANAGER_ENGINE_SERVES,
                                    format!("the engine of {served} serves again"),
                                ),
                                hosted.link.clone(),
                            ));
                        }
                    }
                    Err(end) => ended(served, hosted, now, &end, &mut heard),
                }
            }
            if let Some(line) = &mut hosted.line {
                line.keep(self.host.as_mut(), &hosted.link, &mut heard.said);
            }
            hosted.hand_over(now, &mut heard.facts);
        }
        heard
    }
}

/// What a restart kept, `kept`, that is no line of the plan's: let go,
/// and taken out of systemd's store by `host`, each said.
fn let_go(
    host: &mut dyn Host,
    kept: BTreeMap<String, OwnedFd>,
    said: &mut Vec<(Said, Option<InterfaceName>)>,
) {
    for name in kept.into_keys() {
        said.push((
            (
                Priority::Notice,
                &NETWORK_MANAGER_LINE_LET_GO,
                format!("{name}, which a restart kept, is no line of the plan's, and is let go"),
            ),
            None,
        ));
        if let Err(unkept) = host.keep(&name, None) {
            said.push((
                (
                    Priority::Warning,
                    crate::journal::line_not_kept(),
                    format!(
                        "{name}, which a restart kept, could not be taken out of systemd's \
                         store: {}",
                        atomos_error::said(&unkept)
                    ),
                ),
                None,
            ));
        }
    }
}

/// Whether the next engine of `served`, `hosted`, may start, and the
/// secret it is handed: a link's at once, with none; a line's once the
/// keyring answered its secret, which is taken for it -- asked where it is
/// not yet ([`ask`]). A call is looked at once as it is sent, as
/// [`Engines::read`] looks: a keyring that answered at once starts the
/// engine in the same round: the descriptors to hand beside its call --
/// none for a link's. None while it waits; an ask that fails ends the
/// engine as an engine that ends does -- but where the keyring's socket
/// cannot be watched, which holds the line ([`hold`]).
fn secret_there(
    host: &mut dyn Host,
    served: &Served,
    hosted: &mut Hosted,
    now: Instant,
    heard: &mut Heard,
) -> Option<Vec<OwnedFd>> {
    let Some(line) = &mut hosted.line else {
        return Some(Vec::new());
    };
    if matches!(line.secret, Asked::Unasked) {
        match ask(host, &line.session.network) {
            Ok(asking) => line.secret = asking,
            Err(End::Unwatched(unwatched)) => {
                let words = unwatchable(served, &unwatched);
                hold(hosted, Asked::Held, words, heard);
                return None;
            }
            Err(end) => {
                ended(served, hosted, now, &end, heard);
                return None;
            }
        }
        asked(host, served, hosted, now, heard);
    }
    let line = hosted.line.as_mut()?;
    match std::mem::take(&mut line.secret) {
        Asked::Answered(memory) => Some(vec![memory]),
        waiting => {
            // Its event ends this wait, not a clock: a restart due stays
            // no due of the loop's while it waits -- but for a secret not
            // asked, which its wait asks.
            hosted.restart = hosted.restart.filter(|_| matches!(waiting, Asked::Unasked));
            line.secret = waiting;
            None
        }
    }
}

/// The keyring asked for `network`'s secret ([`secret`]), on a connection
/// to its socket; where that does not listen yet ([`secret::not_listening`]),
/// its file watched and tried once more -- so that whatever makes it listen
/// after the first try is told -- and waited for by that watch where it
/// still does not. A watch is made only where it is needed.
fn ask(host: &mut dyn Host, network: &InterfaceName) -> Result<Asked, End> {
    let first = match host.keyring() {
        Ok(stream) => return asking(stream, network),
        Err(error) => error,
    };
    if !secret::not_listening(&first) {
        return Err(End::Unasked(first));
    }
    let watch = host.keyring_watched().map_err(End::Unwatched)?;
    match host.keyring() {
        Ok(stream) => asking(stream, network),
        Err(error) if secret::not_listening(&error) => Ok(Asked::Waiting(watch)),
        Err(error) => Err(End::Unasked(error)),
    }
}

/// `network`'s secret asked on `stream`, a connection to the keyring
/// ([`secret::asked`]).
fn asking(stream: UnixStream, network: &InterfaceName) -> Result<Asked, End> {
    secret::asked(stream, network)
        .map(Asked::Asking)
        .map_err(End::Unanswered)
}

/// What the keyring answered of `hosted`'s line's secret, where it asked
/// ([`secret::look`]): a watch told asks again, and an answer is held for
/// the next engine; a refusal for now, and a connection that ended before
/// its answer, end the engine as an engine that ends does -- said once,
/// and asked again after its wait, by which a device vault its pool opened
/// since is open. A refusal that stands while the keyring runs holds the
/// line, said once, on a watch of the keyring's socket by `host`: asked
/// again once that changes, as a keyring started anew changes it -- or,
/// where that socket cannot be watched, only when the reconciler starts
/// anew ([`hold`]).
fn asked(
    host: &mut dyn Host,
    served: &Served,
    hosted: &mut Hosted,
    now: Instant,
    heard: &mut Heard,
) {
    let Some(line) = &mut hosted.line else {
        return;
    };
    let end = match secret::look(&mut line.secret, Secret::Password) {
        Looked::Still => return,
        Looked::Again => {
            line.secret = Asked::Unasked;
            return;
        }
        Looked::Answered(memory) => {
            line.secret = Asked::Answered(memory);
            return;
        }
        Looked::Refused(reason) => {
            line.secret = Asked::Unasked;
            End::Refused(reason)
        }
        Looked::Withheld(reason) => {
            let (secret, words) = match host.keyring_watched() {
                Ok(watch) => (
                    Asked::Waiting(watch),
                    format!(
                        "the keyring withholds the secret of {served} for as long as it runs: \
                         {reason} -- the line waits, and asks again once the keyring starts anew"
                    ),
                ),
                Err(unwatched) => (Asked::Held, unwatchable(served, &unwatched)),
            };
            hold(hosted, secret, words, heard);
            return;
        }
        Looked::Failed(failed) => {
            line.secret = Asked::Unasked;
            End::Unanswered(failed)
        }
    };
    ended(served, hosted, now, &end, heard);
}

/// `hosted`'s line held by `secret` -- a watch of the keyring's socket, or
/// none where that cannot be watched ([`Asked::Held`]) -- with no restart
/// due, `words` said once as a warning: a refusal that stands, which no
/// clock asks again.
fn hold(hosted: &mut Hosted, secret: Asked, words: String, heard: &mut Heard) {
    let Some(line) = &mut hosted.line else {
        return;
    };
    line.secret = secret;
    hosted.restart = None;
    heard.said.push((
        (
            Priority::Warning,
            &NETWORK_MANAGER_LINE_SECRET_WITHHELD,
            words,
        ),
        hosted.link.clone(),
    ));
}

/// What is said where the keyring's socket cannot be watched for `served`,
/// `unwatched` why: the line held until the reconciler starts anew.
fn unwatchable(served: &Served, unwatched: &secret::Unwatched) -> String {
    format!(
        "the keyring's socket cannot be watched for {served}: {} -- its directory is outside \
         the reconciler's view until its unit's grant (roadmap M21.27); the line waits, and \
         asks again once the reconciler starts anew",
        atomos_error::said(unwatched)
    )
}

/// An engine started for `served`, on the card `found`: its slots' sockets
/// made -- and a line's kernel side, where it has none yet --, then
/// connected, the sockets handed beside its call; or, where any of it
/// fails, ended as an engine that ends is. The sockets come first: a
/// connection makes systemd start an engine, which a socket that cannot be
/// made would leave to end at once.
fn start(
    host: &mut dyn Host,
    served: &Served,
    hosted: &mut Hosted,
    found: &KernelLink,
    secret: Vec<OwnedFd>,
    now: Instant,
    heard: &mut Heard,
) {
    let started = called(host, served, hosted, found, secret, &mut heard.said)
        .and_then(|(call, sockets)| {
            let stream = host.connect().map_err(End::Unreached)?;
            Ok((call, sockets, stream))
        })
        .map(|(call, sockets, stream)| {
            let mut connection = Connection::new(stream, LONGEST_REPLY, Descriptors::Refused);
            connection.send(&call.json(), sockets);
            connection
        });
    match started {
        Ok(connection) => {
            hosted.restart = None;
            hosted.serving = Some(Serving {
                card: (found.index, found.hardware),
                connection,
                since: now,
                answered: false,
            });
        }
        Err(end) => ended(served, hosted, now, &end, heard),
    }
}

/// The call an engine of `served` on the card `found` is made, and the
/// descriptors beside it: a link's socket of its neighbours; or a line's
/// two sockets and a copy of its unit, the line's kernel side made where it
/// has none, its session taken up where the kernel carries one still.
fn called(
    host: &mut dyn Host,
    served: &Served,
    hosted: &mut Hosted,
    found: &KernelLink,
    secret: Vec<OwnedFd>,
    said: &mut Vec<(Said, InterfaceName)>,
) -> Result<(atomos_varlink::message::Call, Vec<OwnedFd>), End> {
    let Some(line) = &mut hosted.line else {
        let sockets = SLOTS
            .iter()
            .map(|slot| host.socket(*slot, found.index))
            .collect::<Result<Vec<_>, _>>()
            .map_err(End::Unsocketed)?;
        return Ok((serve_call(&hosted.link, &SLOTS, None), sockets));
    };
    let hardware = found.hardware.ok_or(End::Unaddressed)?;
    let mut sockets = [Slot::Discovery, Slot::Session]
        .iter()
        .map(|slot| host.socket(*slot, found.index))
        .collect::<Result<Vec<_>, _>>()
        .map_err(End::Unsocketed)?;
    let carried = match line.carried.take() {
        Some(carried) => carried,
        None => host.line(hosted.link.word()).map_err(End::Unlined)?,
    };
    let carried = line.carried.insert(carried);
    sockets.push(atomos_syscall::io::dup(carried.unit()).map_err(End::Unlined)?);
    // The memory file of its password, as the keyring answered: handed on
    // unread, and held no longer ([`secret`]).
    sockets.extend(secret);
    // A session the kernel ended since the last engine -- its
    // concentrator's PADT, while no engine heard it --, or one a restart
    // found kept on a card that is another now, is not taken up: the next
    // dials anew, the session left behind for its PADT.
    let other_card = line
        .kept_hardware
        .take()
        .is_some_and(|kept| Some(kept) != found.hardware);
    if other_card || carried.check().is_err() {
        left(
            carried.as_mut(),
            &mut line.left_behind,
            (served, &hosted.link),
            said,
        );
    }
    line.card = Some((found.index, found.hardware));
    line.hardware = Some(hardware);
    let asked = line.asked(hardware);
    line.left_behind = None;
    line.changed = true;
    Ok((serve_call(&hosted.link, &Slot::LINE, Some(&asked)), sockets))
}

/// One reply of what `serving`, the engine of `served`, sent, read into
/// `told`, the neighbours its engine tells present, or carried out on
/// `line`, the line it dials, where one came; its call sent on where it
/// waits. Why it ends, where it does.
fn exchanged(
    served: &Served,
    serving: &mut Serving,
    told: &mut BTreeMap<NeighbourKey, Neighbour>,
    mut line: Option<&mut Lined>,
    said: &mut Vec<(Said, InterfaceName)>,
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
                match (fact, line.as_deref_mut()) {
                    (Told::Present(neighbour), None) => {
                        if !told.contains_key(&neighbour.key) && told.len() >= MOST {
                            return Err(End::Crowded);
                        }
                        told.insert(neighbour.key.clone(), neighbour);
                    }
                    (Told::Gone(key), None) => {
                        told.remove(&key);
                    }
                    (Told::Line(fact), Some(line)) => carried_out(served, line, &fact, said)?,
                    (Told::Present(_) | Told::Gone(_), Some(_)) | (Told::Line(_), None) => {
                        return Err(End::Strayed);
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

/// `fact`, which the engine of `served` told of its line, carried out on
/// `line`'s kernel side, and said: the concentrator of a session that
/// carries IP preferred from then on (quirk Q-1). A step the kernel
/// refused is said, and ends the engine ([`End::Unstepped`]): its line
/// would go on as if the kernel carried what it does not.
fn carried_out(
    served: &Served,
    line: &mut Lined,
    fact: &atomos_network_pppoe::Fact,
    said: &mut Vec<(Said, InterfaceName)>,
) -> Result<(), End> {
    use atomos_network_pppoe::Fact as LineFact;
    // An engine of a line is started on its kernel side alone: what it
    // tells is carried out there.
    let refusals = line
        .carried
        .as_deref_mut()
        .map_or_else(Vec::new, |carried| carried.apply(fact));
    // What a restart is to find: the session connected or gone, the
    // concentrator preferred.
    line.changed |= matches!(
        fact,
        LineFact::Discovered(_) | LineFact::Ipv4(_) | LineFact::Ended { .. }
    ) || !refusals.is_empty();
    let over = &line.session.over;
    if !refusals.is_empty() {
        refused((served, over), refusals, said);
        return Err(End::Unstepped);
    }
    let saying: Option<Said> = match fact {
        LineFact::Discovered(established) => Some((
            Priority::Info,
            &NETWORK_MANAGER_LINE_SESSION,
            format!(
                "{served} has the session {:#06x} of the concentrator {:?}",
                established.session.get(),
                established.name
            ),
        )),
        LineFact::Ipv4(_) => {
            line.preferred = line
                .carried
                .as_deref()
                .and_then(line::Line::session)
                .map(|session| session.concentrator);
            Some((
                Priority::Info,
                &NETWORK_MANAGER_LINE_IPV4,
                // Never its address: the provider's, which tells where the
                // line is, and which `ip address` shows.
                format!("{served} carries IPv4"),
            ))
        }
        LineFact::Ended {
            failure, redial, ..
        } => Some((
            Priority::Notice,
            &NETWORK_MANAGER_LINE_SESSION_ENDED,
            match redial {
                Some(wait) => {
                    format!("{served}'s session ended ({failure:?}); dialled again after {wait:?}")
                }
                None => format!("{served}'s session ended ({failure:?}); not dialled again"),
            },
        )),
        LineFact::Noted(notice) => Some((
            Priority::Info,
            &NETWORK_MANAGER_LINE_NOTICE,
            format!("{served}: {notice:?}"),
        )),
        LineFact::Link { .. } | LineFact::Authenticated { .. } | LineFact::Withdrawn => None,
    };
    said.extend(saying.map(|saying| (saying, over.clone())));
    Ok(())
}

/// Each step the kernel `refused` of the line `served`, dialled over the
/// link `over`, said.
fn refused(
    (served, over): (&Served, &InterfaceName),
    refused: Vec<(line::Step, Errno)>,
    said: &mut Vec<(Said, InterfaceName)>,
) {
    said.extend(refused.into_iter().map(|(step, errno)| {
        (
            (
                Priority::Warning,
                &NETWORK_MANAGER_LINE_STEP_REFUSED,
                format!(
                    "the kernel refused {served} the step {step:?}: {}",
                    atomos_error::said(&errno)
                ),
            ),
            over.clone(),
        )
    }));
}

/// `hosted`, the engine of `served`, ended at `now` for `end`: what it told
/// gone, its end said where its run of ends was not, and its restart set
/// after its wait -- the first again where it had answered and served
/// [`LAST_RESTART`].
fn ended(served: &Served, hosted: &mut Hosted, now: Instant, end: &End, heard: &mut Heard) {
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
                    "the engine of {served} ended -- {} -- and another is started after waits \
                     from {FIRST_RESTART:?} to {LAST_RESTART:?}",
                    atomos_error::said(end)
                ),
            ),
            hosted.link.clone(),
        ));
    }
    hosted.restart = Some(now + hosted.wait);
    hosted.wait = (hosted.wait * 2).min(LAST_RESTART);
}
