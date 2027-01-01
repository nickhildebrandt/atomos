// SPDX-License-Identifier: Apache-2.0

//! One run of `atomos-ingress` that loads or attaches the program, as its
//! units start it (decision 0086). Each runs to its end and leaves what it
//! made pinned in the ingress program's own BPF filesystem
//! ([`PINS`](layout::PINS)), so that no process holds
//! `CAP_BPF` once they are done:
//!
//! - `load`, by [`UNIT`]: the program read from the verified system
//!   ([`OBJECT`]), loaded -- the kernel's verifier its first judge -- its
//!   budgets written, and the program and its maps pinned. Whatever an
//!   earlier run left pinned is taken away first.
//! - `unload`, as [`UNIT`] stops: every pin taken away, and with the links'
//!   pins the program off every port.
//! - `attach <attachment> [carded]`, by the network's [`instance`],
//!   told [`CARDED`] where its bond's cards have units of their own
//!   ([`card_instance`]): the network
//!   entered in the program's table for where its frames arrive -- its port,
//!   and its VLAN there; on a bond, each of the bond's cards
//!   ([`ports::cards`]) -- and a link made on each where none runs the
//!   program there yet, natively where the driver can and generically
//!   where it cannot; then the statement that the program protects the
//!   network on that port ([`protected`]), which the boot's
//!   assessment reads ([`crate::assessment`]). A link is pinned by the
//!   index of the interface it runs on: every network there shares it, and
//!   it goes with the last of them. Every other entry of the network's is
//!   taken away, but one its cards' units keep (`the_cards_own`).
//! - `detach <attachment> [carded]`, as the instance stops: the
//!   statement first, then the network's entries -- but the ones its
//!   cards' units keep -- then each link no network needs any more.
//! - `attach-card <card> <attachment>...`, by the card's
//!   [`card_instance`], one for each card of a bond the machine's binding
//!   names, started as the card appears ([`RULES`]), the card named by its
//!   first network and its number there ([`card_name`]), whose socket it
//!   looks up among the attachments ([`card_socket`]): every network on the
//!   bond entered in the program's table for the card -- its index, and
//!   each network's VLAN -- and a link made on it where none runs the
//!   program there yet. What a card that went left -- its entries, its
//!   link's pin -- is taken away with it. Nothing of the bond's is
//!   restarted: its networks, and their Kea, run on.
//! - `detach-card <card> <attachment>...`, as the card's instance stops:
//!   the networks' entries for the card, or for a card that went, and each
//!   link no network needs any more.
//!
//! Attaching and detaching hold a lock on the pins' directory for their
//! run: two instances of two networks on one port, or of a network and a
//! card, started at once, see each other's entries whole.
//!
//! A failure is the run's end and its unit's failure, said: the ruleset
//! still holds every rule it held, and the network's Kea, bound to the
//! unit, does not serve it.
//!
//! [`OBJECT`]: layout::OBJECT
//! [`UNIT`]: atomos_ingress_definition::units::UNIT
//! [`instance`]: atomos_ingress_definition::units::instance
//! [`card_instance`]: atomos_ingress_definition::units::card_instance
//! [`card_name`]: atomos_ingress_definition::units::card_name
//! [`card_socket`]: atomos_ingress_definition::units::card_socket
//! [`RULES`]: atomos_ingress_definition::units::RULES
//! [`CARDED`]: atomos_ingress_definition::units::CARDED

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use atomos_arguments::Invocation;
use atomos_error::said;
use atomos_ingress_definition::attachment::Attachment;
use atomos_ingress_definition::units::{CARD_REFUSED, NO_CARD_YET, card_socket};
use atomos_ingress_definition::{layout, leases, protected};
use atomos_journal::Priority;
use atomos_journal::message::ingress::{
    CARD_ATTACHED, CARD_DETACHED, CARD_NOT_ATTACHED, CARD_NOT_DETACHED, INGRESS_ASKED_WRONGLY,
    INGRESS_LOADED, INGRESS_NOT_LOADED, INGRESS_NOT_UNLOADED, INGRESS_UNLOADED, NETWORK_ATTACHED,
    NETWORK_DETACHED, NETWORK_NOT_ATTACHED, NETWORK_NOT_DETACHED,
};

use crate::command_line::{self, Carded, Written};
use crate::statement;
use crate::xdp::{Mode, ports};

/// Where a run finds what it needs and writes what it states.
#[derive(Debug, Clone)]
pub struct Context {
    /// The ingress program's object.
    pub object: PathBuf,
    /// Where the program, its maps and its links are pinned.
    pub pins: PathBuf,
    /// The kernel's interfaces, one directory each.
    pub interfaces: PathBuf,
    /// Where each network the program protects is stated
    /// ([`protected`]).
    pub protected: PathBuf,
    /// Where a card whose run was refused states it
    /// ([`protected::CARDS`]).
    pub cards: PathBuf,
    /// Kea's state directory, where each network's Kea keeps its leases
    /// ([`leases::of`]), and whose owner Kea runs as.
    pub kea: PathBuf,
    /// The kernel's list of the packet sockets of the network namespace, as
    /// packet(7)'s `/proc/net/packet`: the interface each is bound to and
    /// its owner's user -- where a network's Kea is found to serve it.
    pub packets: PathBuf,
}

impl Context {
    /// The machine's own.
    #[must_use]
    pub fn of_the_machine() -> Self {
        Self {
            object: PathBuf::from(layout::OBJECT),
            pins: PathBuf::from(layout::PINS),
            interfaces: PathBuf::from(ports::INTERFACES),
            protected: PathBuf::from(protected::DIRECTORY),
            cards: PathBuf::from(protected::CARDS),
            kea: PathBuf::from(leases::STATE),
            packets: PathBuf::from(PACKETS),
        }
    }
}

/// Where a process finds the packet sockets of its network namespace: under
/// its own process, which a process table of its own still shows.
pub const PACKETS: &str = "/proc/self/net/packet";

/// What loads the program and makes its links: the kernel through
/// [`Pinned`](crate::xdp::loader::Pinned), or a test's stand-in.
pub trait Kernel {
    /// What it fails with.
    type Error: std::error::Error + 'static;

    /// The object loaded, its budgets written, and the program and its maps
    /// pinned: the tag the kernel gave the program.
    ///
    /// # Errors
    ///
    /// Where the kernel takes it not.
    fn load(&mut self, object: &[u8]) -> Result<u64, Self::Error>;

    /// Every pin taken away.
    ///
    /// # Errors
    ///
    /// Where one stays.
    fn unload(&mut self) -> Result<(), Self::Error>;

    /// The program's table of networks: where frames arrive -- the port's
    /// index and the VLAN's number -- to the bits of what is asked there
    /// and the network's number.
    ///
    /// # Errors
    ///
    /// Where the kernel does not say it.
    fn entries(&mut self) -> Result<BTreeMap<[u32; 2], [u32; 2]>, Self::Error>;

    /// One entry of the table written.
    ///
    /// # Errors
    ///
    /// Where the kernel does not write it.
    fn enter(&mut self, at: [u32; 2], network: [u32; 2]) -> Result<(), Self::Error>;

    /// One entry of the table taken away; one not there is no failure.
    ///
    /// # Errors
    ///
    /// Where the kernel does not take it away.
    fn remove(&mut self, at: [u32; 2]) -> Result<(), Self::Error>;

    /// Each link pinned, by the port it was made on, to the interface the
    /// kernel runs it on now: nought where it runs nowhere -- its port gone.
    ///
    /// # Errors
    ///
    /// Where the kernel does not say it.
    fn linked(&mut self) -> Result<BTreeMap<u32, u32>, Self::Error>;

    /// A link made on the interface `port` and pinned: natively where the
    /// driver can, and generically where it cannot.
    ///
    /// # Errors
    ///
    /// Where the kernel attaches it neither way.
    fn link(&mut self, port: u32) -> Result<Mode, Self::Error>;

    /// The link of the port `port` unpinned, which takes the program off
    /// the port; one not pinned is no failure.
    ///
    /// # Errors
    ///
    /// Where its pin stays.
    fn unlink(&mut self, port: u32) -> Result<(), Self::Error>;
}

atomos_error::error! {
    /// What is wrong with what the program was asked, beyond what its tree
    /// reads ([`command_line`]).
    #[derive(Debug, PartialEq, Eq)]
    pub enum Asked {
        /// No run this function makes, or no attachment where one is taken:
        /// an invocation its tree never gives.
        #[error("atomos-ingress was asked no run of its units, which its tree never asks")]
        Usage,
        /// An attachment a card is given whose network does not arrive on the
        /// card: the card is none of its sockets.
        #[error("`{0}` does not arrive on the card `{1}`: it is none of its sockets")]
        Elsewhere(String, String),
        /// A card's name that names no card of the attachments it is given:
        /// the first network that arrives on the card, a `-`, and the card's
        /// number among that network's sockets.
        #[error("`{0}` names no card of a bond the networks given arrive on")]
        Unnamed(String),
        /// One network in two attachments, or one interface named twice. The
        /// networks are written by the build (`atomos_ingress_definition::units`),
        /// never typed by a person: a network named twice is a fault of the
        /// units, not of the usage -- the run fails, saying so (the
        /// coordinator's ruling of 2026-12-27 on the review of M3.222, finding
        /// 4).
        #[error("the units of this build name `{0}` twice")]
        Twice(String),
    }
}

/// Says why `invocation` is not run to `journal` at error, and gives its
/// status: the usage status for an invocation its tree never gives, the
/// status of a failed run for what the units' words ask beyond the tree --
/// a network named twice, a card the networks given do not arrive on.
pub fn unrun(why: &Asked, journal: &mut dyn atomos_journal::Journal) -> u8 {
    journal.say(Priority::Error, &INGRESS_ASKED_WRONGLY, said(why));
    match why {
        Asked::Usage => command_line::COMMAND_LINE.usage,
        Asked::Elsewhere(..) | Asked::Unnamed(_) | Asked::Twice(_) => {
            atomos_arguments::FAILURE.status
        }
    }
}

/// The attachments `invocation` names at the operand `place`, the tree's
/// reading of the command line, each read where it stood.
///
/// # Errors
///
/// [`Asked::Usage`] where it names none, which the tree never gives;
/// [`Asked::Twice`] where one network's number is in two.
pub fn attachments_at(invocation: &Invocation, place: usize) -> Result<Vec<Attachment>, Asked> {
    let attachments: Vec<Attachment> = invocation
        .operand::<Written>(place)
        .unwrap_or_default()
        .into_iter()
        .map(|Written(attachment)| attachment)
        .collect();
    if attachments.is_empty() {
        return Err(Asked::Usage);
    }
    let mut numbers = BTreeSet::new();
    for attachment in &attachments {
        if !numbers.insert(attachment.number) {
            return Err(Asked::Twice(attachment.to_string()));
        }
    }
    Ok(attachments)
}

/// The attachments of a network's command `invocation` names -- `attach`,
/// `detach`, `clients` or `assess` -- as [`attachments_at`] reads them.
///
/// # Errors
///
/// [`attachments_at`]'s.
pub fn attachments(invocation: &Invocation) -> Result<Vec<Attachment>, Asked> {
    attachments_at(invocation, command_line::ATTACHMENTS)
}

/// Run as `invocation` asks -- `load`, `unload`, `attach`, `detach`,
/// `attach-card` or `detach-card`, as its tree read the command line --
/// through `kernel`, saying what it does to `journal`: 0 where it did it, 1
/// where it did not or where the units' words ask what cannot be
/// ([`unrun`]), [`NO_CARD_YET`] where a card's run found no card its
/// socket; the usage status, said, for an invocation of none of them,
/// which `main` never hands it.
pub fn run<K: Kernel>(
    invocation: &Invocation,
    context: &Context,
    kernel: &mut K,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    let command = invocation.command();
    let is = |named: &atomos_arguments::Command| std::ptr::eq(command, named);
    if is(&command_line::LOAD) {
        return load(context, kernel, journal);
    }
    if is(&command_line::UNLOAD) {
        return unload(context, kernel, journal);
    }
    let asked = if is(&command_line::ATTACH) || is(&command_line::DETACH) {
        let carded = invocation
            .operand::<Carded>(command_line::CARDED_PLACE)
            .is_ok_and(|given| !given.is_empty());
        attachments(invocation).and_then(|mut attachments| match attachments.pop() {
            Some(attachment) if attachments.is_empty() => Ok(if is(&command_line::ATTACH) {
                attach(&attachment, carded, context, kernel, journal)
            } else {
                detach(&attachment, carded, context, kernel, journal)
            }),
            _ => Err(Asked::Usage),
        })
    } else if is(&command_line::ATTACH_CARD) || is(&command_line::DETACH_CARD) {
        let card = invocation
            .operand::<String>(command_line::CARD)
            .ok()
            .and_then(|mut names| names.pop());
        match card {
            Some(card) => attachments_at(invocation, command_line::CARD_ATTACHMENTS)
                .and_then(|attachments| on_the_card(&card, attachments))
                .map(|(socket, attachments)| {
                    if is(&command_line::ATTACH_CARD) {
                        attach_card(
                            (card.as_str(), socket.as_str()),
                            &attachments,
                            context,
                            kernel,
                            journal,
                        )
                    } else {
                        detach_card(&socket, &attachments, context, kernel, journal)
                    }
                }),
            None => Err(Asked::Usage),
        }
    } else {
        Err(Asked::Usage)
    };
    asked.unwrap_or_else(|wrongly| unrun(&wrongly, journal))
}

/// The socket of the card `card` -- its name ([`card_socket`]) -- and the
/// attachments it is given, each of a network that arrives on the card --
/// the socket one of its sockets -- and no interface twice.
fn on_the_card(
    card: &str,
    attachments: Vec<Attachment>,
) -> Result<(String, Vec<Attachment>), Asked> {
    for (at, attachment) in attachments.iter().enumerate() {
        if attachments
            .iter()
            .take(at)
            .any(|given| given.interface == attachment.interface)
        {
            return Err(Asked::Twice(attachment.to_string()));
        }
    }
    let socket = card_socket(card, &attachments).ok_or_else(|| Asked::Unnamed(card.to_owned()))?;
    for attachment in &attachments {
        if !attachment.sockets.contains(&socket) {
            return Err(Asked::Elsewhere(attachment.to_string(), socket));
        }
    }
    Ok((socket, attachments))
}

/// `load`: the object read, what an earlier run left taken away, and the
/// object loaded and pinned.
fn load<K: Kernel>(
    context: &Context,
    kernel: &mut K,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    let object = match std::fs::read(&context.object) {
        Ok(object) => object,
        Err(error) => {
            journal.say(
                Priority::Error,
                &INGRESS_NOT_LOADED,
                format_args!(
                    "the ingress program at {} cannot be read: {}",
                    context.object.display(),
                    said(&error)
                ),
            );
            return 1;
        }
    };
    if let Err(error) = kernel.unload() {
        journal.say(
            Priority::Error,
            &INGRESS_NOT_LOADED,
            format_args!(
                "what an earlier load left pinned at {} cannot be taken away, and the program is \
                 not loaded again over it: {}",
                context.pins.display(),
                said(&error)
            ),
        );
        return 1;
    }
    match kernel.load(&object) {
        Ok(tag) => {
            journal.say(
                Priority::Info,
                &INGRESS_LOADED,
                format_args!(
                    "the ingress program is loaded and pinned at {}, tag {tag:016x}",
                    context.pins.display()
                ),
            );
            0
        }
        Err(error) => {
            journal.say(
                Priority::Error,
                &INGRESS_NOT_LOADED,
                format_args!("the ingress program is not loaded: {}", said(&error)),
            );
            1
        }
    }
}

/// `unload`: every pin taken away.
fn unload<K: Kernel>(
    context: &Context,
    kernel: &mut K,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    match kernel.unload() {
        Ok(()) => {
            journal.say(
                Priority::Notice,
                &INGRESS_UNLOADED,
                format_args!(
                    "the ingress program's pins at {} are taken away, and it runs on no port",
                    context.pins.display()
                ),
            );
            0
        }
        Err(error) => {
            journal.say(
                Priority::Error,
                &INGRESS_NOT_UNLOADED,
                format_args!(
                    "the ingress program at {} is not unloaded whole: {}",
                    context.pins.display(),
                    said(&error)
                ),
            );
            1
        }
    }
}

atomos_error::error! {
    /// Why a network is not protected.
    #[derive(Debug)]
    pub(crate) enum Unprotected<E: std::error::Error + 'static> {
        /// Its interface is not there.
        Absent(String),
        /// A VLAN's interface linked to no port.
        Portless(String),
        /// No card is the socket a card's unit is for.
        Cardless(String),
        /// The lock of the pins' directory.
        Locked(String, #[source] std::io::Error),
        /// What the kernel refused.
        #[error(transparent)]
        Kernel(E),
        /// The statement that it is protected.
        Stated(#[source] std::io::Error),
    }
}

impl<E: std::error::Error + 'static> std::fmt::Display for Unprotected<E> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Absent(text) => write!(formatter, "its interface {text} is not there"),
            Self::Portless(text) => write!(formatter, "its interface {text} is on no port"),
            Self::Cardless(text) => write!(formatter, "no card is the socket {text}"),
            Self::Locked(text, ..) => write!(formatter, "the pins at {text} cannot be locked"),
            Self::Kernel(inner) => std::fmt::Display::fmt(inner, formatter),
            Self::Stated(..) => {
                formatter.write_str("the statement that it is protected is not written")
            }
        }
    }
}

/// Where the frames of the network of `attachment` arrive, as the kernel
/// lists interfaces under `interfaces` now: its port -- its interface, the
/// one its VLAN is on, or the one its link above a port of VLANs is on --
/// and the interfaces the program judges its frames on: the port, or each
/// card of a port that is a bond.
pub(crate) fn arrivals<E: std::error::Error>(
    attachment: &Attachment,
    interfaces: &Path,
) -> Result<(u32, BTreeSet<u32>), Unprotected<E>> {
    let interface = &attachment.interface;
    let ifindex = ports::index(interfaces, interface)
        .ok_or_else(|| Unprotected::Absent(interface.clone()))?;
    let port = match attachment.vlan {
        None => ports::port(interfaces, interface).unwrap_or(ifindex),
        Some(_) => ports::port(interfaces, interface)
            .ok_or_else(|| Unprotected::Portless(interface.clone()))?,
    };
    let judged = match ports::bond(interfaces, port) {
        Some(bond) => ports::cards(interfaces, &bond, &attachment.sockets),
        None => BTreeSet::from([port]),
    };
    Ok((port, judged))
}

/// The pins' directory locked for the run, until what is returned is
/// dropped.
fn locked<E: std::error::Error>(
    pins: &Path,
) -> Result<atomos_syscall_process::locked::Locked, Unprotected<E>> {
    let unlockable = |error| Unprotected::Locked(pins.display().to_string(), error);
    let directory = std::fs::File::open(pins).map_err(unlockable)?;
    atomos_syscall_process::locked::Locked::exclusive(directory).map_err(unlockable)
}

/// The key the program's table judges a frame of the network of
/// `attachment` under, arriving on the interface `at`: the interface's
/// index, and the VLAN's number -- 0 for what arrives untagged.
fn key(attachment: &Attachment, at: u32) -> [u32; 2] {
    [at, u32::from(attachment.vlan.unwrap_or(0))]
}

/// `attach`: the network protected on its port, and stated -- or the
/// unit's start failed, and its Kea, bound to the unit, not started.
fn attach<K: Kernel>(
    attachment: &Attachment,
    carded: bool,
    context: &Context,
    kernel: &mut K,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    match attached(attachment, carded, context, kernel) {
        Ok((port, made)) => {
            let judged = if made.is_empty() {
                "none of its cards there yet".to_owned()
            } else {
                linked_said(&made)
            };
            journal.say(
                Priority::Notice,
                &NETWORK_ATTACHED,
                format_args!(
                    "the ingress program protects {attachment} on the port {port} ({judged})"
                ),
            );
            0
        }
        Err(error) => {
            journal.say(
                Priority::Error,
                &NETWORK_NOT_ATTACHED,
                format!(
                    "the ingress program does not protect the network of {}, and its Kea does \
                     not serve it; the firewall still holds every rule: {}",
                    attachment.interface,
                    said(&error)
                ),
            );
            1
        }
    }
}

/// Each interface a network's frames are judged on, with the mode of the
/// link made there: none where one ran there already.
type Linked = Vec<(u32, Option<Mode>)>;

/// What [`Linked`] says, interface by interface.
fn linked_said(made: &Linked) -> String {
    let said: Vec<String> = made
        .iter()
        .map(|(at, mode)| {
            mode.map_or_else(
                || format!("{at}, a link there already"),
                |mode| format!("{at}, a link made there, {}", mode.word()),
            )
        })
        .collect();
    said.join("; ")
}

/// Where the entries of a network are its cards' units' and not its own
/// unit's to take away, as the kernel lists interfaces under `interfaces`:
/// where it is `carded` -- its bond's cards have units of their own
/// ([`CARDED`](atomos_ingress_definition::units::CARDED)) -- every card
/// there ([`ports::every_card`]),
/// whether a bond holds it, is taking it or none does. A card's unit
/// enters the card for every network on its bond as the card appears, and
/// takes its entries away as it goes: they are its own from the card's
/// appearing to its going, and what a bond does with the card meanwhile
/// changes nothing of them. Nothing where it is not: a network on a
/// card that is in no bond, or on a bond whose cards the machine's binding
/// does not name, has no card's unit beside it.
///
/// Which card is the bond's, or which is a socket, is not asked: a bond
/// taking a card moves both in steps a run reads one file at a time
/// ([`ports::every_card`]). The way before asked them, and a network's
/// start that read the taking's first steps for the card's bond and its
/// last for its socket took the entry the card's unit had made away, for
/// as long as the machine ran (the router's red of 2026-12-29). What this
/// keeps beyond the cards' units' own is an entry on a card with no unit
/// that the bond held and let go -- a port made by hand beside atomos's
/// profiles, which find each card by its socket -- until that card goes:
/// the program judges its frames as the network's, which only drops more
/// (decision 0086, amended 2026-12-29).
fn the_cards_own(carded: bool, interfaces: &Path) -> BTreeSet<u32> {
    if carded {
        ports::every_card(interfaces)
    } else {
        BTreeSet::new()
    }
}

/// The network protected: its port, and each interface its frames are
/// judged on ([`Linked`]).
///
/// The network's entries are made for every interface its frames are
/// judged on now, and every other it had before is taken away -- under
/// another VLAN, on a port it was on before, on an interface that went --
/// but the ones on an interface that is [`the_cards_own`] and that it does
/// not judge now: a card there, where its bond's cards have units of their
/// own, which made them and take them away as the cards go.
fn attached<K: Kernel>(
    attachment: &Attachment,
    carded: bool,
    context: &Context,
    kernel: &mut K,
) -> Result<(u32, Linked), Unprotected<K::Error>> {
    let _lock = locked(&context.pins)?;
    let (port, judged) = arrivals(attachment, &context.interfaces)?;
    let keys: BTreeSet<[u32; 2]> = judged.iter().map(|at| key(attachment, *at)).collect();
    let own = the_cards_own(carded, &context.interfaces);
    let entries = kernel.entries().map_err(Unprotected::Kernel)?;
    let before: Vec<[u32; 2]> = entries
        .iter()
        .filter(|([at, vlan], value)| {
            value[1] == attachment.number
                && !keys.contains(&[*at, *vlan])
                && (judged.contains(at) || !own.contains(at))
        })
        .map(|(at, _)| *at)
        .collect();
    for at in &before {
        kernel.remove(*at).map_err(Unprotected::Kernel)?;
    }
    for at in &keys {
        kernel
            .enter(*at, [attachment.bits(), attachment.number])
            .map_err(Unprotected::Kernel)?;
    }
    let linked = kernel.linked().map_err(Unprotected::Kernel)?;
    let made = linked_on(kernel, &judged, &linked)?;
    let left: BTreeSet<u32> = before.iter().map(|[at, _]| *at).collect();
    unlinked(kernel, &left, &linked)?;
    statement::state(&context.protected, &attachment.interface, port)
        .map_err(Unprotected::Stated)?;
    Ok((port, made))
}

/// A link made on each of `judged` that no live link of `linked` runs the
/// program on -- the pin of one that runs nowhere, its port gone, taken
/// away first: each with the mode of the link made, none where one ran
/// there already.
fn linked_on<K: Kernel>(
    kernel: &mut K,
    judged: &BTreeSet<u32>,
    linked: &BTreeMap<u32, u32>,
) -> Result<Linked, Unprotected<K::Error>> {
    let mut made = Vec::new();
    for at in judged {
        if linked.get(at) == Some(at) {
            made.push((*at, None));
            continue;
        }
        if linked.contains_key(at) {
            kernel.unlink(*at).map_err(Unprotected::Kernel)?;
        }
        made.push((*at, Some(kernel.link(*at).map_err(Unprotected::Kernel)?)));
    }
    Ok(made)
}

/// Each of `ports` that no entry of the table names any more, and that
/// `linked` says a link is pinned for, unlinked: the program off a port no
/// network of the machine's is on.
fn unlinked<K: Kernel>(
    kernel: &mut K,
    ports: &BTreeSet<u32>,
    linked: &BTreeMap<u32, u32>,
) -> Result<(), Unprotected<K::Error>> {
    if ports.is_empty() {
        return Ok(());
    }
    let entries = kernel.entries().map_err(Unprotected::Kernel)?;
    for port in ports {
        let needed = entries.keys().any(|[at, _]| at == port);
        if !needed && linked.contains_key(port) {
            kernel.unlink(*port).map_err(Unprotected::Kernel)?;
        }
    }
    Ok(())
}

/// `detach`: the statement withdrawn, the network's entries taken away, and
/// each link no network needs any more with them.
fn detach<K: Kernel>(
    attachment: &Attachment,
    carded: bool,
    context: &Context,
    kernel: &mut K,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    match detached(attachment, carded, context, kernel) {
        Ok(()) => {
            journal.say(
                Priority::Notice,
                &NETWORK_DETACHED,
                format_args!(
                    "the ingress program no longer protects the network of {}",
                    attachment.interface
                ),
            );
            0
        }
        Err(error) => {
            journal.say(
                Priority::Error,
                &NETWORK_NOT_DETACHED,
                format_args!(
                    "what the ingress program protected of the network of {} is not taken away \
                     whole: {}",
                    attachment.interface,
                    said(&error)
                ),
            );
            1
        }
    }
}

/// The network no longer protected: its entries taken away, but the ones
/// on an interface that is [`the_cards_own`], which the cards' units take
/// away as the cards go. A bond made again stops its networks' units, and
/// its cards' units do not run again: the entries they keep are the ones
/// that judge a card the bond takes back inside its network's next attach,
/// which finds it nowhere.
fn detached<K: Kernel>(
    attachment: &Attachment,
    carded: bool,
    context: &Context,
    kernel: &mut K,
) -> Result<(), Unprotected<K::Error>> {
    statement::withdraw(&context.protected, &attachment.interface).map_err(Unprotected::Stated)?;
    let _lock = locked(&context.pins)?;
    let own = the_cards_own(carded, &context.interfaces);
    let entries = kernel.entries().map_err(Unprotected::Kernel)?;
    let mine: Vec<[u32; 2]> = entries
        .iter()
        .filter(|([at, _], value)| value[1] == attachment.number && !own.contains(at))
        .map(|(key, _)| *key)
        .collect();
    for key in &mine {
        kernel.remove(*key).map_err(Unprotected::Kernel)?;
    }
    let linked = kernel.linked().map_err(Unprotected::Kernel)?;
    let ports: BTreeSet<u32> = mine.iter().map(|[port, _]| *port).collect();
    unlinked(kernel, &ports, &linked)
}

/// The networks of `attachments`, by their interfaces, as a card's run says
/// them.
fn networks_said(attachments: &[Attachment]) -> String {
    let names: Vec<&str> = attachments
        .iter()
        .map(|attachment| attachment.interface.as_str())
        .collect();
    names.join(", ")
}

/// `attach-card`: every network of `attachments` judged on the card
/// `name`, whose socket is `socket`, and what a card that went left taken
/// away.
fn attach_card<K: Kernel>(
    (name, socket): (&str, &str),
    attachments: &[Attachment],
    context: &Context,
    kernel: &mut K,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    let networks = networks_said(attachments);
    match card_attached(socket, attachments, context, kernel) {
        Ok((made, held)) => {
            let held = if held {
                "the bond's already"
            } else {
                "not the bond's yet"
            };
            journal.say(
                Priority::Notice,
                &CARD_ATTACHED,
                format_args!(
                    "the ingress program judges the card {socket} for {networks} ({}; {held})",
                    linked_said(&made)
                ),
            );
            0
        }
        Err(error) => {
            let cardless = matches!(error, Unprotected::Cardless(_));
            let reason = said(&error);
            // A refusal is stated for as long as the unit stays done -- of
            // the card the socket names, where one does -- in the unit's
            // directory, by the card's name.
            let stated = if cardless {
                String::new()
            } else {
                match ports::card(&context.interfaces, socket)
                    .map(|card| statement::refuse(&context.cards, name, card, &reason))
                {
                    Some(Ok(())) => String::new(),
                    Some(Err(unwritten)) => {
                        format!("; the refusal is not stated: {}", said(&unwritten))
                    }
                    None => "; no card is the socket to state it of".to_owned(),
                }
            };
            let then = if cardless {
                "its unit is started again"
            } else {
                "its unit is done until the card goes and comes back"
            };
            journal.say(
                Priority::Error,
                &CARD_NOT_ATTACHED,
                format_args!(
                    "the ingress program does not judge the card {socket} for {networks}: what \
                     the card takes in for them reaches its bond unjudged; the firewall still \
                     holds every rule, and {then}: {reason}{stated}"
                ),
            );
            if cardless { NO_CARD_YET } else { CARD_REFUSED }
        }
    }
}

/// The networks of `attachments` judged on the card `socket`: each entered
/// for the card under its VLAN, a link made on the card where none runs the
/// program there, and the networks' entries on an interface that went --
/// the card's before it went -- taken away with their links. The link made,
/// and whether a bond held the card already.
fn card_attached<K: Kernel>(
    socket: &str,
    attachments: &[Attachment],
    context: &Context,
    kernel: &mut K,
) -> Result<(Linked, bool), Unprotected<K::Error>> {
    let _lock = locked(&context.pins)?;
    let interfaces = &context.interfaces;
    let card =
        ports::card(interfaces, socket).ok_or_else(|| Unprotected::Cardless(socket.to_owned()))?;
    let gone = went(attachments, interfaces, kernel)?;
    for at in &gone {
        kernel.remove(*at).map_err(Unprotected::Kernel)?;
    }
    for attachment in attachments {
        kernel
            .enter(
                key(attachment, card),
                [attachment.bits(), attachment.number],
            )
            .map_err(Unprotected::Kernel)?;
    }
    let linked = kernel.linked().map_err(Unprotected::Kernel)?;
    let made = linked_on(kernel, &BTreeSet::from([card]), &linked)?;
    let left: BTreeSet<u32> = gone.iter().map(|[at, _]| *at).collect();
    unlinked(kernel, &left, &linked)?;
    Ok((made, ports::held(interfaces, card)))
}

/// The entries of the networks of `attachments` on an interface that is
/// gone, as the kernel lists interfaces under `interfaces` now.
fn went<K: Kernel>(
    attachments: &[Attachment],
    interfaces: &Path,
    kernel: &mut K,
) -> Result<Vec<[u32; 2]>, Unprotected<K::Error>> {
    let entries = kernel.entries().map_err(Unprotected::Kernel)?;
    Ok(entries
        .iter()
        .filter(|(at, value)| {
            attachments
                .iter()
                .any(|attachment| attachment.number == value[1])
                && !ports::exists(interfaces, at[0])
        })
        .map(|(at, _)| *at)
        .collect())
}

/// `detach-card`: the networks of `attachments` no longer judged on the
/// card `socket`.
fn detach_card<K: Kernel>(
    socket: &str,
    attachments: &[Attachment],
    context: &Context,
    kernel: &mut K,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    let networks = networks_said(attachments);
    match card_detached(socket, attachments, context, kernel) {
        Ok(()) => {
            journal.say(
                Priority::Notice,
                &CARD_DETACHED,
                format_args!(
                    "the ingress program no longer judges the card {socket} for {networks}"
                ),
            );
            0
        }
        Err(error) => {
            journal.say(
                Priority::Error,
                &CARD_NOT_DETACHED,
                format_args!(
                    "what the ingress program judged of {networks} on the card {socket} is not \
                     taken away whole: {}",
                    said(&error)
                ),
            );
            1
        }
    }
}

/// The networks of `attachments` no longer judged on the card `socket`:
/// their entries for the card, where it is there still, and on an
/// interface that went -- the card, where it went -- taken away, and each
/// link no network needs any more with them.
fn card_detached<K: Kernel>(
    socket: &str,
    attachments: &[Attachment],
    context: &Context,
    kernel: &mut K,
) -> Result<(), Unprotected<K::Error>> {
    let _lock = locked(&context.pins)?;
    let interfaces = &context.interfaces;
    let mut mine = went(attachments, interfaces, kernel)?;
    if let Some(card) = ports::card(interfaces, socket) {
        mine.extend(attachments.iter().map(|attachment| key(attachment, card)));
    }
    for at in &mine {
        kernel.remove(*at).map_err(Unprotected::Kernel)?;
    }
    let linked = kernel.linked().map_err(Unprotected::Kernel)?;
    let ports: BTreeSet<u32> = mine.iter().map(|[port, _]| *port).collect();
    unlinked(kernel, &ports, &linked)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fmt::Write as _;
    use std::path::Path;

    use atomos_arguments::Invocation;
    use atomos_journal::message::Message;
    use atomos_journal::message::ingress::{
        CARD_NOT_ATTACHED, INGRESS_ASKED_WRONGLY, INGRESS_LOADED, INGRESS_NOT_LOADED,
        INGRESS_NOT_UNLOADED, INGRESS_UNLOADED, NETWORK_ATTACHED, NETWORK_DETACHED,
        NETWORK_NOT_ATTACHED, NETWORK_NOT_DETACHED,
    };
    use atomos_journal::{Priority, Recording};

    use super::{Asked, Context, Kernel, Unprotected, run};
    use crate::command_line::COMMAND_LINE;
    use crate::xdp::Mode;

    /// A stand-in for the kernel: its table, its links and what it refuses.
    #[derive(Debug, Default)]
    struct Stand {
        entries: BTreeMap<[u32; 2], [u32; 2]>,
        /// Each pinned link, by its port, to where it runs.
        links: BTreeMap<u32, u32>,
        /// Each link made, by the interface it was made on.
        made: Vec<u32>,
        /// The interfaces whose drivers run no program of their own.
        generic: BTreeSet<u32>,
        unlinked: Vec<u32>,
        loaded: bool,
        unloaded: u32,
        /// What it refuses: `load`, `unload`, `entries`, `enter`, `remove`,
        /// `linked`, `link`, `unlink`.
        refusing: BTreeSet<&'static str>,
    }

    atomos_error::error! {
        #[error("{0}")]
        #[derive(Debug)]
        struct Refused(String);
    }

    impl Stand {
        fn refuses(&self, what: &'static str) -> Result<(), Refused> {
            if self.refusing.contains(what) {
                return Err(Refused(format!("{what} refused")));
            }
            Ok(())
        }
    }

    impl Kernel for Stand {
        type Error = Refused;

        fn load(&mut self, object: &[u8]) -> Result<u64, Refused> {
            self.refuses("load")?;
            self.loaded = !object.is_empty();
            Ok(0x3b18_5187_f185_5c4c)
        }

        fn unload(&mut self) -> Result<(), Refused> {
            self.refuses("unload")?;
            self.unloaded += 1;
            self.links.clear();
            self.entries.clear();
            Ok(())
        }

        fn entries(&mut self) -> Result<BTreeMap<[u32; 2], [u32; 2]>, Refused> {
            self.refuses("entries")?;
            Ok(self.entries.clone())
        }

        fn enter(&mut self, at: [u32; 2], network: [u32; 2]) -> Result<(), Refused> {
            self.refuses("enter")?;
            self.entries.insert(at, network);
            Ok(())
        }

        fn remove(&mut self, at: [u32; 2]) -> Result<(), Refused> {
            self.refuses("remove")?;
            self.entries.remove(&at);
            Ok(())
        }

        fn linked(&mut self) -> Result<BTreeMap<u32, u32>, Refused> {
            self.refuses("linked")?;
            Ok(self.links.clone())
        }

        fn link(&mut self, port: u32) -> Result<Mode, Refused> {
            self.refuses("link")?;
            self.made.push(port);
            self.links.insert(port, port);
            Ok(if self.generic.contains(&port) {
                Mode::Generic
            } else {
                Mode::Native
            })
        }

        fn unlink(&mut self, port: u32) -> Result<(), Refused> {
            self.refuses("unlink")?;
            self.unlinked.push(port);
            self.links.remove(&port);
            Ok(())
        }
    }

    /// A machine's directories, in `root`: the pins', the interfaces' --
    /// `lan` at 3, a port, `voice` at 7 on it, `bond` at 4 a bond holding
    /// the card `eth1` at 5, `guests` at 8 on the bond, and the card `eth2`
    /// at 6, `52:54:00:00:00:02`, not held yet -- the statements', and the
    /// object.
    fn machine(root: &Path) -> Context {
        let context = Context {
            object: root.join("ingress.o"),
            pins: root.join("bpf"),
            interfaces: root.join("net"),
            protected: root.join("protected"),
            cards: root.join("cards"),
            kea: root.join("kea"),
            packets: root.join("packet"),
        };
        std::fs::create_dir_all(&context.pins).expect("the pins");
        for (name, ifindex, iflink) in [
            ("lan", 3, 3),
            ("voice", 7, 3),
            ("bond", 4, 4),
            ("guests", 8, 4),
            ("eth1", 5, 5),
            ("eth2", 6, 6),
        ] {
            let at = context.interfaces.join(name);
            std::fs::create_dir_all(&at).expect("an interface");
            std::fs::write(at.join("ifindex"), format!("{ifindex}\n")).expect("its index");
            std::fs::write(at.join("iflink"), format!("{iflink}\n")).expect("its link");
        }
        for (card, address) in [("eth1", "52:54:00:00:00:01"), ("eth2", "52:54:00:00:00:02")] {
            let device = root.join("devices").join(card);
            std::fs::create_dir_all(&device).expect("a card");
            let at = context.interfaces.join(card);
            std::os::unix::fs::symlink(&device, at.join("device")).expect("its device");
            std::fs::write(at.join("address"), format!("{address}\n")).expect("its address");
        }
        std::fs::create_dir(context.interfaces.join("bond").join("bonding")).expect("a bond");
        std::os::unix::fs::symlink(
            "../eth1",
            context.interfaces.join("bond").join("lower_eth1"),
        )
        .expect("a card the bond holds");
        for name in ["lan", "voice", "bond", "guests", "gone"] {
            std::fs::create_dir_all(context.protected.join(name)).expect("a runtime directory");
        }
        std::fs::write(&context.object, b"\x7fELF").expect("the object");
        context
    }

    /// The program run with `words`, as its tree reads them: its status and
    /// what it said.
    fn ran(words: &[&str], context: &Context, kernel: &mut Stand) -> (u8, Recording) {
        let invocation = atomos_testkit::command_line::started(&COMMAND_LINE, words)
            .unwrap_or_else(|why| panic!("{why}"));
        let mut journal = Recording::default();
        let code = run(&invocation, context, kernel, &mut journal);
        (code, journal)
    }

    /// What `journal` was told, each entry a line as a stream carries it:
    /// its message's name, then its text.
    fn written(journal: &Recording) -> String {
        journal
            .entries
            .iter()
            .fold(String::new(), |mut lines, entry| {
                let name = entry.message.map_or("", |message| message.name);
                writeln!(lines, "[{name}] {}", entry.text).expect("a string takes every line");
                lines
            })
    }

    /// The text of the one entry `journal` holds, asserted an instance of
    /// `message` said at `priority`: every run says one.
    fn only(journal: &Recording, message: &Message, priority: Priority) -> String {
        assert_eq!(journal.said(), [message.name], "{journal:?}");
        assert_eq!(journal.entries[0].priority, priority, "{journal:?}");
        journal.entries[0].text.clone()
    }

    fn stated(context: &Context, interface: &str) -> Option<String> {
        std::fs::read_to_string(context.protected.join(interface).join("port")).ok()
    }

    #[test]
    fn the_machine_s_context_is_where_the_image_lays_the_program_and_its_pins() {
        let machine = Context::of_the_machine();
        assert_eq!(machine.pins, Path::new("/run/atomos-ingress/bpf"));
        assert_eq!(machine.object, Path::new("/usr/lib/atomos/xdp/ingress.o"));
    }

    #[test]
    fn a_load_takes_away_what_was_pinned_and_pins_the_program() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        let mut kernel = Stand::default();
        let (code, journal) = ran(&["load"], &context, &mut kernel);
        assert_eq!(code, 0, "{journal:?}");
        assert!(kernel.loaded);
        assert_eq!(kernel.unloaded, 1);
        let said = only(&journal, &INGRESS_LOADED, Priority::Info);
        assert!(said.contains("3b185187f1855c4c"), "{said}");
        assert!(said.contains(&context.pins.display().to_string()), "{said}");
    }

    #[test]
    fn a_load_that_fails_says_so_and_fails_its_unit() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        for refusing in ["unload", "load"] {
            let mut kernel = Stand {
                refusing: BTreeSet::from([refusing]),
                ..Stand::default()
            };
            let (code, journal) = ran(&["load"], &context, &mut kernel);
            assert_eq!(code, 1, "{journal:?}");
            let said = only(&journal, &INGRESS_NOT_LOADED, Priority::Error);
            assert!(said.ends_with(&format!(": {refusing} refused")), "{said}");
            assert!(!kernel.loaded);
        }
        std::fs::remove_file(&context.object).expect("the object gone");
        let (code, journal) = ran(&["load"], &context, &mut Stand::default());
        assert_eq!(code, 1);
        let said = only(&journal, &INGRESS_NOT_LOADED, Priority::Error);
        assert!(
            said.contains(&context.object.display().to_string()),
            "{said}"
        );
    }

    #[test]
    fn an_unload_takes_every_pin_away() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        let mut kernel = Stand {
            links: BTreeMap::from([(3, 3)]),
            ..Stand::default()
        };
        let (code, journal) = ran(&["unload"], &context, &mut kernel);
        assert_eq!(code, 0, "{journal:?}");
        assert!(kernel.links.is_empty());
        only(&journal, &INGRESS_UNLOADED, Priority::Notice);
        kernel.refusing.insert("unload");
        let (code, journal) = ran(&["unload"], &context, &mut kernel);
        assert_eq!(code, 1);
        let said = only(&journal, &INGRESS_NOT_UNLOADED, Priority::Error);
        assert!(said.ends_with(": unload refused"), "{said}");
    }

    #[test]
    fn a_network_and_its_vlan_share_their_port_s_link() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        let mut kernel = Stand::default();
        let (code, journal) = ran(&["attach", "1:lan=early,storm"], &context, &mut kernel);
        assert_eq!(code, 0, "{journal:?}");
        let said = only(&journal, &NETWORK_ATTACHED, Priority::Notice);
        assert!(said.contains("1:lan=early,storm"), "{said}");
        assert!(
            said.ends_with(" 3 (3, a link made there, native)"),
            "{said}"
        );
        let (code, journal) = ran(
            &["attach", "2:voice/30=early,dhcp@10.30.0.0"],
            &context,
            &mut kernel,
        );
        assert_eq!(code, 0, "{journal:?}");
        let said = only(&journal, &NETWORK_ATTACHED, Priority::Notice);
        assert!(said.ends_with(" 3 (3, a link there already)"), "{said}");
        assert_eq!(
            kernel.entries,
            BTreeMap::from([([3, 0], [5, 1]), ([3, 30], [3, 2])])
        );
        assert_eq!(kernel.made, [3]);
        assert_eq!(stated(&context, "lan").as_deref(), Some("3\n"));
        assert_eq!(stated(&context, "voice").as_deref(), Some("3\n"));
        // The untagged network detached: the VLAN still needs the link.
        let (code, journal) = ran(&["detach", "1:lan=early,storm"], &context, &mut kernel);
        assert_eq!(code, 0, "{journal:?}");
        let said = only(&journal, &NETWORK_DETACHED, Priority::Notice);
        assert!(said.ends_with(" lan"), "{said}");
        assert_eq!(stated(&context, "lan"), None);
        assert_eq!(kernel.entries, BTreeMap::from([([3, 30], [3, 2])]));
        assert_eq!(kernel.unlinked, [] as [u32; 0]);
        // The last network on the port detached: the link goes with it.
        let (code, _) = ran(
            &["detach", "2:voice/30=early,dhcp@10.30.0.0"],
            &context,
            &mut kernel,
        );
        assert_eq!(code, 0);
        assert!(kernel.entries.is_empty());
        assert_eq!(kernel.unlinked, [3]);
        // Detached again, nothing is there to take away.
        let (code, _) = ran(&["detach", "1:lan=early"], &context, &mut kernel);
        assert_eq!(code, 0);
        assert_eq!(kernel.unlinked, [3]);
    }

    #[test]
    fn a_network_on_a_link_above_a_port_of_vlans_is_judged_on_the_port() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        // The port carries `office` untagged and `phones` tagged: `office`
        // is a link of its own above it, named as the network, the port
        // `office_port` (measurement 0487).
        for (name, ifindex, iflink) in [
            ("office_port", 11, 11),
            ("office", 12, 11),
            ("phones", 13, 11),
        ] {
            let at = context.interfaces.join(name);
            std::fs::create_dir_all(&at).expect("an interface");
            std::fs::write(at.join("ifindex"), format!("{ifindex}\n")).expect("its index");
            std::fs::write(at.join("iflink"), format!("{iflink}\n")).expect("its link");
            std::fs::create_dir_all(context.protected.join(name)).expect("a runtime directory");
        }
        let mut kernel = Stand::default();
        let (code, journal) = ran(&["attach", "1:office=early,storm"], &context, &mut kernel);
        assert_eq!(code, 0, "{journal:?}");
        let said = only(&journal, &NETWORK_ATTACHED, Priority::Notice);
        assert!(
            said.ends_with(" 11 (11, a link made there, native)"),
            "{said}"
        );
        let (code, journal) = ran(
            &["attach", "2:phones/40=early,dhcp@10.40.0.0"],
            &context,
            &mut kernel,
        );
        assert_eq!(code, 0, "{journal:?}");
        let said = only(&journal, &NETWORK_ATTACHED, Priority::Notice);
        assert!(said.ends_with(" 11 (11, a link there already)"), "{said}");
        assert_eq!(
            kernel.entries,
            BTreeMap::from([([11, 0], [5, 1]), ([11, 40], [3, 2])]),
            "the link's frames judged on the port as untagged ones"
        );
        assert_eq!(kernel.made, [11]);
        assert_eq!(stated(&context, "office").as_deref(), Some("11\n"));
    }

    #[test]
    fn a_network_made_again_on_another_port_leaves_the_old_one() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        // The VLAN was on the port 9, which went with its card; the link
        // pinned for it runs nowhere.
        let mut kernel = Stand {
            entries: BTreeMap::from([([9, 30], [3, 2]), ([3, 0], [1, 1])]),
            links: BTreeMap::from([(9, 0), (3, 3)]),
            ..Stand::default()
        };
        let (code, journal) = ran(
            &["attach", "2:voice/30=early,dhcp@10.30.0.0"],
            &context,
            &mut kernel,
        );
        assert_eq!(code, 0, "{journal:?}");
        assert_eq!(
            kernel.entries,
            BTreeMap::from([([3, 0], [1, 1]), ([3, 30], [3, 2])])
        );
        assert_eq!(kernel.unlinked, [9]);
        assert_eq!(kernel.made, [] as [u32; 0]);
    }

    #[test]
    fn a_port_whose_link_runs_nowhere_is_linked_anew() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        // The card went and came back at the same index: the pin is the
        // gone card's link. Its driver runs no program: the kernel's.
        let mut kernel = Stand {
            links: BTreeMap::from([(3, 0)]),
            generic: BTreeSet::from([3]),
            ..Stand::default()
        };
        let (code, journal) = ran(&["attach", "1:lan=early"], &context, &mut kernel);
        assert_eq!(code, 0, "{journal:?}");
        let said = only(&journal, &NETWORK_ATTACHED, Priority::Notice);
        assert!(
            said.ends_with(" 3 (3, a link made there, generic)"),
            "{said}"
        );
        assert_eq!(kernel.unlinked, [3]);
        assert_eq!(kernel.made, [3]);
    }

    #[test]
    fn a_network_on_a_bond_and_its_vlan_are_judged_on_the_bond_s_cards() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        // The bond's own network: on the card it holds, and on the one its
        // binding names that it holds not yet -- never on the bond, where a
        // VLAN's frames arrive with their tags taken off.
        let mut kernel = Stand::default();
        let (code, journal) = ran(
            &["attach", "3:bond+52:54:00:00:00:02=early"],
            &context,
            &mut kernel,
        );
        assert_eq!(code, 0, "{journal:?}");
        let said = only(&journal, &NETWORK_ATTACHED, Priority::Notice);
        assert!(
            said.ends_with(" 4 (5, a link made there, native; 6, a link made there, native)"),
            "{said}"
        );
        // Its VLAN, told none of the bond's sockets: on the card it holds.
        let (code, journal) = ran(&["attach", "4:guests/20=early"], &context, &mut kernel);
        assert_eq!(code, 0, "{journal:?}");
        let said = only(&journal, &NETWORK_ATTACHED, Priority::Notice);
        assert!(said.ends_with(" 4 (5, a link there already)"), "{said}");
        assert_eq!(
            kernel.entries,
            BTreeMap::from([([5, 0], [1, 3]), ([5, 20], [1, 4]), ([6, 0], [1, 3])])
        );
        assert_eq!(kernel.made, [5, 6]);
        assert_eq!(stated(&context, "guests").as_deref(), Some("4\n"));
        // A bond with no card there: protected on none, and said.
        std::fs::remove_file(context.interfaces.join("bond").join("lower_eth1")).expect("let go");
        let (code, journal) = ran(&["attach", "3:bond=early"], &context, &mut Stand::default());
        assert_eq!(code, 0, "{journal:?}");
        let said = only(&journal, &NETWORK_ATTACHED, Priority::Notice);
        assert!(said.ends_with(" 4 (none of its cards there yet)"), "{said}");
    }

    /// The bond's own network and its VLAN, each arriving on both cards the
    /// binding names.
    const ON_THE_BOND: [&str; 2] = [
        "3:bond+52:54:00:00:00:01+52:54:00:00:00:02=early",
        "4:guests/20+52:54:00:00:00:01+52:54:00:00:00:02=early,dhcp@10.20.0.0",
    ];

    /// `verb` of the card `socket`, for the networks of [`ON_THE_BOND`],
    /// by its name as its unit is given it: `bond-1` or `bond-2`.
    fn carded(verb: &str, socket: &str, context: &Context, kernel: &mut Stand) -> (u8, Recording) {
        let attachments = ON_THE_BOND
            .map(|written| atomos_ingress_definition::attachment::read(written).expect("one"));
        let name = atomos_ingress_definition::units::card_name(&attachments, socket)
            .expect("a card of the bond");
        let mut words = vec![verb, name.as_str()];
        words.extend(ON_THE_BOND);
        ran(&words, context, kernel)
    }

    /// Verifies: REQ-FIREWALL-219. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_card_that_appears_is_judged_for_every_network_on_its_bond() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        // eth2, at 6, not the bond's yet: both networks entered for it, each
        // under its VLAN, and the program linked on it -- whatever else of
        // the table is there, another network's at an index that went among
        // it, is left.
        let mut kernel = Stand {
            entries: BTreeMap::from([([9, 0], [1, 1])]),
            ..Stand::default()
        };
        let (code, journal) = carded("attach-card", "52:54:00:00:00:02", &context, &mut kernel);
        assert_eq!(code, 0, "{journal:?}");
        assert!(
            written(&journal).contains(
                "[ingress-card-attached] the ingress program judges the card 52:54:00:00:00:02 \
                 for bond, guests (6, a link made there, native; not the bond's yet)"
            ),
            "{journal:?}"
        );
        assert_eq!(
            kernel.entries,
            BTreeMap::from([([6, 0], [1, 3]), ([6, 20], [3, 4]), ([9, 0], [1, 1])])
        );
        assert_eq!(kernel.made, [6]);
        // No statement is a card's: the networks' units state theirs.
        assert_eq!(stated(&context, "bond"), None);
        // The card went and came back at 6 -- the bond's now -- while its
        // networks' entries of the card before it, at 10, are left: they go,
        // and the pin of the link that ran there with them.
        std::os::unix::fs::symlink("../bond", context.interfaces.join("eth2").join("master"))
            .expect("the bond's");
        kernel
            .entries
            .extend([([10, 0], [1, 3]), ([10, 20], [3, 4])]);
        kernel.links.insert(10, 0);
        let (code, journal) = carded("attach-card", "52:54:00:00:00:02", &context, &mut kernel);
        assert_eq!(code, 0, "{journal:?}");
        assert!(
            written(&journal).contains("(6, a link there already; the bond's already)"),
            "{journal:?}"
        );
        assert_eq!(
            kernel.entries,
            BTreeMap::from([([6, 0], [1, 3]), ([6, 20], [3, 4]), ([9, 0], [1, 1])])
        );
        assert_eq!(kernel.unlinked, [10]);
        assert_eq!(kernel.made, [6]);
    }

    /// Verifies: REQ-FIREWALL-219. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_card_the_bond_is_taking_fails_its_run_until_the_bond_keeps_its_own_address() {
        // A bond taking a card gives it the bond's address -- eth1's, which
        // the bond keeps of eth1 -- opens it, and only then keeps the card's
        // own (`bond_enslave`, Linux 6.12). A run inside that window finds
        // no card by the socket and ends with a status of its own, on which
        // systemd starts the unit again; eth1's unit, run then, still finds
        // eth1 and not the card that has its address.
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        let eth1 = context.interfaces.join("eth1").join("bonding_slave");
        std::fs::create_dir(&eth1).expect("held by the bond");
        std::fs::write(eth1.join("perm_hwaddr"), "52:54:00:00:00:01\n").expect("its own");
        let eth2 = context.interfaces.join("eth2");
        std::fs::write(eth2.join("address"), "52:54:00:00:00:01\n").expect("the bond's");
        let mut kernel = Stand::default();
        let (code, journal) = carded("attach-card", "52:54:00:00:00:02", &context, &mut kernel);
        assert_eq!(code, super::NO_CARD_YET, "{journal:?}");
        assert!(
            written(&journal).contains("no card is the socket 52:54:00:00:00:02"),
            "{journal:?}"
        );
        assert_eq!(kernel.entries, BTreeMap::new());
        assert_eq!(kernel.made, [] as [u32; 0]);
        let (code, journal) = carded("attach-card", "52:54:00:00:00:01", &context, &mut kernel);
        assert_eq!(code, 0, "{journal:?}");
        assert_eq!(
            kernel.entries,
            BTreeMap::from([([5, 0], [1, 3]), ([5, 20], [3, 4])])
        );
        // The bond keeps eth2's own address and holds it: the run started
        // again judges it.
        std::fs::create_dir(eth2.join("bonding_slave")).expect("held by the bond");
        std::fs::write(
            eth2.join("bonding_slave").join("perm_hwaddr"),
            "52:54:00:00:00:02\n",
        )
        .expect("its own");
        std::os::unix::fs::symlink("../bond", eth2.join("master")).expect("the bond's");
        let (code, journal) = carded("attach-card", "52:54:00:00:00:02", &context, &mut kernel);
        assert_eq!(code, 0, "{journal:?}");
        assert!(
            written(&journal).contains("the bond's already"),
            "{journal:?}"
        );
        assert_eq!(
            kernel.entries,
            BTreeMap::from([
                ([5, 0], [1, 3]),
                ([5, 20], [3, 4]),
                ([6, 0], [1, 3]),
                ([6, 20], [3, 4])
            ])
        );
    }

    /// Verifies: REQ-FIREWALL-219. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_card_s_unit_that_stops_takes_what_it_judged_with_it() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        // eth2 there, its unit stopped: its networks' entries for it go, and
        // its link with them; another network's entry for the card, and so
        // the link it needs, stay.
        let mut kernel = Stand {
            entries: BTreeMap::from([([6, 0], [1, 3]), ([6, 20], [3, 4]), ([5, 0], [1, 3])]),
            links: BTreeMap::from([(6, 6), (5, 5)]),
            ..Stand::default()
        };
        let (code, journal) = carded("detach-card", "52:54:00:00:00:02", &context, &mut kernel);
        assert_eq!(code, 0, "{journal:?}");
        assert!(
            written(&journal).contains(
                "[ingress-card-detached] the ingress program no longer judges the card \
                 52:54:00:00:00:02 for bond, guests"
            ),
            "{journal:?}"
        );
        assert_eq!(kernel.entries, BTreeMap::from([([5, 0], [1, 3])]));
        assert_eq!(kernel.unlinked, [6]);
        // The card taken away: its unit, stopped as its device goes, finds
        // no card of the socket, and takes the networks' entries at the
        // index that went.
        let mut gone = Stand {
            entries: BTreeMap::from([([6, 0], [1, 3]), ([6, 20], [3, 4]), ([6, 30], [3, 7])]),
            links: BTreeMap::from([(6, 0)]),
            ..Stand::default()
        };
        std::fs::remove_dir_all(context.interfaces.join("eth2")).expect("taken away");
        let (code, journal) = carded("detach-card", "52:54:00:00:00:02", &context, &mut gone);
        assert_eq!(code, 0, "{journal:?}");
        // Another network's entry there is no card's to take: it stays, and
        // the link's pin with it, until that network's unit is started.
        assert_eq!(gone.entries, BTreeMap::from([([6, 30], [3, 7])]));
        assert_eq!(gone.unlinked, [] as [u32; 0]);
        // And a card that is not there is judged for nothing, its run ending
        // as one inside a bond's taking does.
        let (code, journal) = carded("attach-card", "52:54:00:00:00:02", &context, &mut gone);
        assert_eq!(code, super::NO_CARD_YET);
        assert!(
            written(&journal).contains(
                "[ingress-card-not-attached] the ingress program does not judge the card \
                 52:54:00:00:00:02 for bond, guests: what the card takes in for them reaches its \
                 bond unjudged; the firewall still holds every rule, and its unit is started \
                 again: no card is the socket 52:54:00:00:00:02"
            ),
            "{journal:?}"
        );
    }

    /// A card `name` at `ifindex` that a bond is taking, under `context`'s
    /// interfaces: the bond's address `address` given it, its
    /// `bonding_slave` made, no address of its own kept in it yet.
    fn being_taken(context: &Context, name: &str, ifindex: u32, address: &str) {
        let at = context.interfaces.join(name);
        std::fs::create_dir_all(at.join("bonding_slave")).expect("a card being taken");
        std::fs::write(at.join("ifindex"), format!("{ifindex}\n")).expect("its index");
        std::fs::write(at.join("iflink"), format!("{ifindex}\n")).expect("its link");
        std::fs::write(at.join("address"), format!("{address}\n")).expect("the bond's address");
        let device = context.interfaces.join("..").join("devices").join(name);
        std::fs::create_dir_all(&device).expect("its device");
        std::os::unix::fs::symlink(&device, at.join("device")).expect("a card's device");
    }

    /// Verifies: REQ-FIREWALL-219. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_network_s_start_leaves_an_entry_only_where_a_card_s_unit_owns_it() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        // eth3, at 10, inside a bond's taking with eth1's address.
        being_taken(&context, "eth3", 10, "52:54:00:00:00:01");
        let entries = || {
            BTreeMap::from([
                ([3, 0], [1, 3]),
                ([5, 20], [1, 3]),
                ([9, 0], [1, 3]),
                ([10, 0], [1, 3]),
            ])
        };
        // The bond's cards 02 (eth2) and 09, each with a unit of its own:
        // eth3 is a card there, and its entry stays, whichever socket it is.
        // The ones on lan, at 3, no card, under another VLAN on 5 and at 9,
        // which went, go; eth1 and eth2 are judged.
        let mut kernel = Stand {
            entries: entries(),
            links: BTreeMap::from([(3, 3), (9, 0), (10, 10)]),
            ..Stand::default()
        };
        let (code, journal) = ran(
            &[
                "attach",
                "3:bond+52:54:00:00:00:02+52:54:00:00:00:09=early",
                "carded",
            ],
            &context,
            &mut kernel,
        );
        assert_eq!(code, 0, "{journal:?}");
        assert_eq!(
            kernel.entries,
            BTreeMap::from([([5, 0], [1, 3]), ([6, 0], [1, 3]), ([10, 0], [1, 3])])
        );
        assert_eq!(kernel.unlinked, [3, 9]);
        // A bond whose cards have no units of their own: nothing is a card
        // unit's, and every entry the network does not make now goes.
        let mut kernel = Stand {
            entries: entries(),
            links: BTreeMap::from([(3, 3), (9, 0), (10, 10)]),
            ..Stand::default()
        };
        let (code, journal) = ran(&["attach", "3:bond=early"], &context, &mut kernel);
        assert_eq!(code, 0, "{journal:?}");
        assert_eq!(kernel.entries, BTreeMap::from([([5, 0], [1, 3])]));
        assert_eq!(kernel.unlinked, [3, 9, 10]);
        assert_eq!(kernel.made, [5]);
    }

    /// Verifies: REQ-FIREWALL-219. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_network_s_stop_leaves_an_entry_only_where_a_card_s_unit_owns_it() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        std::os::unix::fs::symlink("../bond", context.interfaces.join("eth1").join("master"))
            .expect("eth1's bond");
        let both = "3:bond+52:54:00:00:00:01+52:54:00:00:00:02=early";
        // eth1, at 5, held, and eth2, at 6, out of every bond, are cards
        // there with units of their own: their entries stay, and their
        // links. The entry at 4, on the bond, which is no card, goes.
        let mut kernel = Stand {
            entries: BTreeMap::from([([4, 0], [1, 3]), ([5, 0], [1, 3]), ([6, 0], [1, 3])]),
            links: BTreeMap::from([(5, 5), (6, 6)]),
            ..Stand::default()
        };
        let (code, journal) = ran(&["detach", both, "carded"], &context, &mut kernel);
        assert_eq!(code, 0, "{journal:?}");
        assert_eq!(
            kernel.entries,
            BTreeMap::from([([5, 0], [1, 3]), ([6, 0], [1, 3])])
        );
        assert_eq!(kernel.unlinked, [] as [u32; 0]);
        // The same network told no card with a unit of its own: every entry
        // of its goes.
        let mut kernel = Stand {
            entries: BTreeMap::from([([5, 0], [1, 3]), ([6, 0], [1, 3])]),
            links: BTreeMap::from([(5, 5), (6, 6)]),
            ..Stand::default()
        };
        let (code, journal) = ran(&["detach", both], &context, &mut kernel);
        assert_eq!(code, 0, "{journal:?}");
        assert!(kernel.entries.is_empty());
        assert_eq!(kernel.unlinked, [5, 6]);
        // A VLAN on a card in no bond whose interface went: the card is
        // there, no bond holds it, and no card's unit is beside the
        // network's -- its entry on the card goes, and the link with it.
        let mut kernel = Stand {
            entries: BTreeMap::from([([6, 30], [2, 9])]),
            links: BTreeMap::from([(6, 6)]),
            ..Stand::default()
        };
        let (code, journal) = ran(
            &["detach", "9:gone/30+52:54:00:00:00:02=early"],
            &context,
            &mut kernel,
        );
        assert_eq!(code, 0, "{journal:?}");
        assert!(kernel.entries.is_empty());
        assert_eq!(kernel.unlinked, [6]);
        // The bond itself gone, as one made again goes first: its entry on
        // eth2 stays; the one at 9, an interface that went, goes; and eth3,
        // a card there inside a bond's taking, keeps its own.
        being_taken(&context, "eth3", 10, "52:54:00:00:00:01");
        let mut kernel = Stand {
            entries: BTreeMap::from([([6, 0], [1, 3]), ([9, 0], [1, 3]), ([10, 0], [1, 3])]),
            links: BTreeMap::from([(6, 6), (9, 0), (10, 10)]),
            ..Stand::default()
        };
        let (code, journal) = ran(
            &[
                "detach",
                "3:gone+52:54:00:00:00:02+52:54:00:00:00:09=early",
                "carded",
            ],
            &context,
            &mut kernel,
        );
        assert_eq!(code, 0, "{journal:?}");
        assert_eq!(
            kernel.entries,
            BTreeMap::from([([6, 0], [1, 3]), ([10, 0], [1, 3])])
        );
        assert_eq!(kernel.unlinked, [9]);
    }

    /// A step of a bond's taking of a card: its name, and what lays it on
    /// the card under the interfaces given.
    type Step = (&'static str, fn(&Path));

    /// The steps of a bond's taking of eth2, in the kernel's order
    /// (`bond_enslave`, Linux 6.12, measurement 0532 --
    /// [`crate::xdp::ports::every_card`]).
    const STEPS: [Step; 4] = [
        ("its bonding_slave made", taking_begun),
        ("the bond's address given it", bond_s_address_given),
        ("linked to the bond", linked_to_the_bond),
        ("its own address kept", own_address_kept),
    ];

    /// A picture of a card a bond takes: its name, and the steps that lay
    /// it.
    type Picture = (&'static str, Vec<fn(&Path)>);

    /// eth2 as a network's run may read it while a bond takes it, each
    /// picture by its name and its steps. First what the start of the
    /// router's red of 2026-12-29 read, as one picture: the bond's address
    /// on the card and nothing else of the taking -- its first reads of the
    /// card's bond met the taking before it was linked, and its next of
    /// the card's socket met it done. Then the taking after each of its
    /// [`STEPS`], from none.
    fn pictures() -> Vec<Picture> {
        let mut out: Vec<Picture> =
            vec![("as the red's start read it", vec![bond_s_address_given])];
        out.push(("not the bond's yet", Vec::new()));
        for taken in 1..=STEPS.len() {
            out.push((
                STEPS[taken - 1].0,
                STEPS[..taken].iter().map(|(_, step)| *step).collect(),
            ));
        }
        out
    }

    fn taking_begun(net: &Path) {
        std::fs::create_dir(net.join("eth2").join("bonding_slave")).expect("being taken");
    }

    fn bond_s_address_given(net: &Path) {
        std::fs::write(net.join("eth2").join("address"), "52:54:00:00:00:01\n")
            .expect("the bond's address");
    }

    fn linked_to_the_bond(net: &Path) {
        std::os::unix::fs::symlink("../bond", net.join("eth2").join("master")).expect("its bond");
        std::os::unix::fs::symlink("../eth2", net.join("bond").join("lower_eth2"))
            .expect("the bond's card");
    }

    fn own_address_kept(net: &Path) {
        std::fs::write(
            net.join("eth2").join("bonding_slave").join("perm_hwaddr"),
            "52:54:00:00:00:02\n",
        )
        .expect("its own kept");
    }

    /// Verifies: REQ-FIREWALL-222. Technique: state-transition. Oracle: reference.
    #[test]
    fn a_network_s_start_and_stop_leave_a_card_s_entries_at_every_step_of_its_bond_s_taking() {
        for (step, laid) in pictures() {
            let root = tempfile::tempdir().expect("a directory");
            let context = machine(root.path());
            // eth1 the bond's whole, as the kernel leaves a card it holds.
            let eth1 = context.interfaces.join("eth1");
            std::fs::create_dir(eth1.join("bonding_slave")).expect("held by the bond");
            std::fs::write(
                eth1.join("bonding_slave").join("perm_hwaddr"),
                "52:54:00:00:00:01\n",
            )
            .expect("its own kept");
            std::os::unix::fs::symlink("../bond", eth1.join("master")).expect("its bond");
            // eth2's unit judges it before the bond takes it.
            let mut kernel = Stand::default();
            let (code, journal) = carded("attach-card", "52:54:00:00:00:02", &context, &mut kernel);
            assert_eq!(code, 0, "{journal:?}");
            assert_eq!(
                kernel.entries,
                BTreeMap::from([([6, 0], [1, 3]), ([6, 20], [3, 4])])
            );
            // The bond's networks started and stopped while the bond takes
            // it: what eth2's unit made stays, and its link.
            for lay in laid {
                lay(&context.interfaces);
            }
            for verb in ["attach", "detach", "attach"] {
                for network in ON_THE_BOND {
                    let words = [verb, network, "carded"];
                    let (code, journal) = ran(&words, &context, &mut kernel);
                    assert_eq!(code, 0, "{step}, {words:?}: {journal:?}");
                    assert_eq!(
                        (kernel.entries.get(&[6, 0]), kernel.entries.get(&[6, 20])),
                        (Some(&[1, 3]), Some(&[3, 4])),
                        "{step}, {words:?}: {journal:?}"
                    );
                }
            }
            assert!(!kernel.unlinked.contains(&6), "{step}: {kernel:?}");
            assert_eq!(kernel.links.get(&6), Some(&6), "{step}: {kernel:?}");
        }
    }

    /// Verifies: REQ-FIREWALL-222. Technique: syntax. Oracle: specification
    /// (the tree reads `carded` alone and once beside the attachment, and
    /// refuses anything else before the run: `command_line`'s refusals).
    #[test]
    fn a_network_s_unit_is_told_carded_alone_and_once_beside_its_attachment() {
        let bonded = "3:bond+52:54:00:00:00:02=early";
        for words in [
            vec!["attach", bonded, "nonsense"],
            vec!["detach", bonded, "52:54:00:00:00:02"],
            vec!["attach", bonded, "carded", "carded"],
            vec!["detach", bonded, "carded", "nonsense"],
            vec!["attach", "bond=early", "carded"],
        ] {
            assert!(
                atomos_testkit::command_line::started(&COMMAND_LINE, &words).is_err(),
                "{words:?}"
            );
        }
    }

    /// Verifies: REQ-FIREWALL-221. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_card_s_run_the_kernel_refuses_is_said_once_stated_and_done() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        let stated = context.cards.join("bond-2");
        for refusing in ["entries", "remove", "enter", "linked", "link", "unlink"] {
            std::fs::create_dir_all(&stated).expect("the card unit's runtime directory");
            let mut kernel = Stand {
                entries: BTreeMap::from([([9, 0], [1, 3])]),
                links: BTreeMap::from([(9, 0), (6, 0)]),
                refusing: BTreeSet::from([refusing]),
                ..Stand::default()
            };
            let (code, journal) = carded("attach-card", "52:54:00:00:00:02", &context, &mut kernel);
            // Done, said once, and stated of eth2, at 6, with the kernel's
            // reason: no failure of the unit, which is not run again.
            assert_eq!(code, super::CARD_REFUSED, "{refusing}: {journal:?}");
            assert_eq!(journal.entries.len(), 1, "{journal:?}");
            assert!(
                journal.said() == [CARD_NOT_ATTACHED.name]
                    && journal.entries[0].priority == Priority::Error
                    && written(&journal).contains(&format!("{refusing} refused"))
                    && written(&journal)
                        .contains("its unit is done until the card goes and comes back"),
                "{journal:?}"
            );
            let refusal =
                std::fs::read_to_string(stated.join(atomos_ingress_definition::protected::REFUSED))
                    .expect("stated");
            assert_eq!(
                atomos_ingress_definition::protected::read_refusal(&refusal)
                    .map(|(card, reason)| (card, reason.contains(&format!("{refusing} refused")))),
                Ok((6, true)),
                "{refusal}"
            );
            std::fs::remove_dir_all(&stated).expect("the unit stopped");
        }
        // No runtime directory to state it in: said, all the same, once.
        let mut kernel = Stand {
            refusing: BTreeSet::from(["link"]),
            ..Stand::default()
        };
        let (code, journal) = carded("attach-card", "52:54:00:00:00:02", &context, &mut kernel);
        assert_eq!(code, super::CARD_REFUSED, "{journal:?}");
        assert_eq!(journal.entries.len(), 1, "{journal:?}");
        assert!(
            written(&journal).contains("; the refusal is not stated: "),
            "{journal:?}"
        );
        for refusing in ["entries", "remove", "linked", "unlink"] {
            let mut kernel = Stand {
                entries: BTreeMap::from([([6, 0], [1, 3])]),
                links: BTreeMap::from([(6, 6)]),
                refusing: BTreeSet::from([refusing]),
                ..Stand::default()
            };
            let (code, journal) = carded("detach-card", "52:54:00:00:00:02", &context, &mut kernel);
            assert_eq!(code, 1, "{refusing}: {journal:?}");
            assert!(
                written(&journal).contains(
                    "what the ingress program judged of bond, guests on the card \
                     52:54:00:00:00:02 is not taken away whole"
                ),
                "{journal:?}"
            );
        }
        // The pins' directory not there to lock.
        let mut elsewhere = context;
        elsewhere.pins = root.path().join("none");
        for (verb, ended) in [("attach-card", super::CARD_REFUSED), ("detach-card", 1)] {
            let (code, journal) =
                carded(verb, "52:54:00:00:00:02", &elsewhere, &mut Stand::default());
            assert_eq!(code, ended, "{verb}");
            assert!(
                written(&journal).contains("cannot be locked"),
                "{journal:?}"
            );
        }
        // Nor a card by the socket to state the refusal of.
        std::fs::remove_dir_all(elsewhere.interfaces.join("eth2")).expect("taken away");
        let (code, journal) = carded(
            "attach-card",
            "52:54:00:00:00:02",
            &elsewhere,
            &mut Stand::default(),
        );
        assert_eq!(code, super::CARD_REFUSED, "{journal:?}");
        assert!(
            written(&journal).contains("; no card is the socket to state it of"),
            "{journal:?}"
        );
    }

    /// Verifies: REQ-FIREWALL-219, REQ-ARG-17. Technique: syntax. Oracle:
    /// specification (what the tree cannot see is a failed run, said in one
    /// sentence at error; what it refuses never runs).
    #[test]
    fn a_card_asked_wrongly_is_said_and_refused() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        let refused = |words: &[&str]| {
            let mut kernel = Stand::default();
            let (code, journal) = ran(words, &context, &mut kernel);
            assert_eq!(code, 1, "{words:?}: {journal:?}");
            assert!(kernel.entries.is_empty() && kernel.made.is_empty());
            only(&journal, &INGRESS_ASKED_WRONGLY, Priority::Error)
        };
        // No card, or no network for it, or an attachment that does not
        // read: the tree's to refuse.
        for words in [
            &["attach-card"][..],
            &["detach-card", "bond-2"],
            &["attach-card", "bond-2", "bond=early"],
        ] {
            assert!(
                atomos_testkit::command_line::started(&COMMAND_LINE, words).is_err(),
                "{words:?}"
            );
        }
        // A name that is no card's of the networks given: an interface, a
        // socket, a number the network has no socket at, a network that is
        // not the first on the card.
        for (card, given) in [
            ("eth2", &ON_THE_BOND[..]),
            ("52:54:00:00:00:02", &ON_THE_BOND[..]),
            ("bond-3", &ON_THE_BOND[..]),
            ("guests-2", &ON_THE_BOND[..]),
            ("bond-2", &ON_THE_BOND[1..]),
        ] {
            let mut words = vec!["attach-card", card];
            words.extend(given);
            assert_eq!(
                refused(&words),
                Asked::Unnamed(card.to_owned()).to_string(),
                "{words:?}"
            );
        }
        // A network that does not arrive on the card.
        assert!(
            refused(&["attach-card", "bond-2", ON_THE_BOND[0], "1:lan=early"])
                .contains("`1:lan=early` does not arrive on the card `52:54:00:00:00:02`")
        );
        // One network twice, by its number or by its interface.
        for twice in [
            "3:other+52:54:00:00:00:02=early",
            "5:bond+52:54:00:00:00:02=early",
        ] {
            assert_eq!(
                refused(&["detach-card", "bond-2", ON_THE_BOND[0], twice]),
                format!("the units of this build name `{twice}` twice")
            );
        }
    }

    #[test]
    fn a_network_not_protected_says_why_and_fails_its_unit() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        // Each says the network's interface and why, with the cause under
        // it: the cause's own words, as its error says them.
        let refused = |journal: &Recording, interface: &str, why: &Unprotected<Refused>| {
            let said = only(journal, &NETWORK_NOT_ATTACHED, Priority::Error);
            assert!(
                said.contains(&format!(
                    " {interface}, and its Kea does not serve it; the firewall still holds every \
                     rule: {why}"
                )),
                "{said}"
            );
        };
        let (code, journal) = ran(&["attach", "1:gone=early"], &context, &mut Stand::default());
        assert_eq!(code, 1);
        refused(&journal, "gone", &Unprotected::Absent("gone".to_owned()));
        // Tagged, and a port of its own: on no port.
        let (code, journal) = ran(
            &["attach", "1:lan/30=early"],
            &context,
            &mut Stand::default(),
        );
        assert_eq!(code, 1);
        refused(&journal, "lan", &Unprotected::Portless("lan".to_owned()));
        for refusing in ["entries", "enter", "remove", "linked", "link", "unlink"] {
            let mut kernel = Stand {
                entries: BTreeMap::from([([9, 0], [1, 1])]),
                links: BTreeMap::from([(9, 9), (3, 0)]),
                refusing: BTreeSet::from([refusing]),
                ..Stand::default()
            };
            let (code, journal) = ran(&["attach", "1:lan=early"], &context, &mut kernel);
            assert_eq!(code, 1, "{refusing}: {journal:?}");
            refused(
                &journal,
                "lan",
                &Unprotected::Kernel(Refused(format!("{refusing} refused"))),
            );
            // Nothing is stated where the program does not protect.
            assert_eq!(stated(&context, "lan"), None, "{refusing}");
        }
        // The pins' directory not there to lock.
        let mut elsewhere = context.clone();
        elsewhere.pins = root.path().join("none");
        let (code, journal) = ran(
            &["attach", "1:lan=early"],
            &elsewhere,
            &mut Stand::default(),
        );
        assert_eq!(code, 1);
        refused(
            &journal,
            "lan",
            &Unprotected::Locked(
                elsewhere.pins.display().to_string(),
                std::io::Error::other("none"),
            ),
        );
        // Its statement's place not there.
        std::fs::remove_dir(context.protected.join("lan")).expect("no runtime directory");
        let (code, journal) = ran(&["attach", "1:lan=early"], &context, &mut Stand::default());
        assert_eq!(code, 1);
        refused(
            &journal,
            "lan",
            &Unprotected::Stated(std::io::Error::other("none")),
        );
    }

    #[test]
    fn a_detach_that_fails_says_what_stays() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        for refusing in ["entries", "remove", "linked", "unlink"] {
            let mut kernel = Stand {
                entries: BTreeMap::from([([3, 0], [1, 1])]),
                links: BTreeMap::from([(3, 3)]),
                refusing: BTreeSet::from([refusing]),
                ..Stand::default()
            };
            let (code, journal) = ran(&["detach", "1:lan=early"], &context, &mut kernel);
            assert_eq!(code, 1, "{refusing}: {journal:?}");
            let said = only(&journal, &NETWORK_NOT_DETACHED, Priority::Error);
            assert!(said.ends_with(&format!(": {refusing} refused")), "{said}");
        }
        let mut elsewhere = context;
        elsewhere.pins = root.path().join("none");
        let (code, journal) = ran(
            &["detach", "1:lan=early"],
            &elsewhere,
            &mut Stand::default(),
        );
        assert_eq!(code, 1);
        let said = only(&journal, &NETWORK_NOT_DETACHED, Priority::Error);
        let locked = Unprotected::<Refused>::Locked(
            elsewhere.pins.display().to_string(),
            std::io::Error::other("none"),
        );
        assert!(said.contains(&format!(": {locked}")), "{said}");
    }

    /// Verifies: REQ-ARG-17. Technique: boundary -- an invocation of no
    /// command, which only a hand-made one is, and the commands this run
    /// does not make, and units naming one network twice. Oracle:
    /// specification (the tree's usage status, said; a network named twice
    /// a failed run, its one sentence at error).
    #[test]
    fn what_is_asked_wrongly_is_said_and_refused() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        let none = Invocation {
            path: vec![COMMAND_LINE.root],
            given: Vec::new(),
            operands: Vec::new(),
            assigned: Vec::new(),
        };
        let mut journal = Recording::default();
        assert_eq!(run(&none, &context, &mut Stand::default(), &mut journal), 2);
        let said = only(&journal, &INGRESS_ASKED_WRONGLY, Priority::Error);
        assert_eq!(said, Asked::Usage.to_string());
        for words in [
            &["assess", "1:lan=early"][..],
            &["clients", "1:lan=dhcp@192.168.10.0"],
        ] {
            let (code, journal) = ran(words, &context, &mut Stand::default());
            assert_eq!(code, 2, "{words:?}");
            let said = only(&journal, &INGRESS_ASKED_WRONGLY, Priority::Error);
            assert_eq!(said, Asked::Usage.to_string());
        }
        let twice = atomos_testkit::command_line::started(
            &COMMAND_LINE,
            &["assess", "1:lan=early", "1:voice=early"],
        )
        .unwrap_or_else(|why| panic!("{why}"));
        assert_eq!(
            super::attachments(&twice),
            Err(Asked::Twice("1:voice=early".to_owned()))
        );
        let mut journal = Recording::default();
        assert_eq!(
            super::unrun(&Asked::Twice("1:voice=early".to_owned()), &mut journal),
            1
        );
        assert_eq!(
            only(&journal, &INGRESS_ASKED_WRONGLY, Priority::Error),
            "the units of this build name `1:voice=early` twice"
        );
    }
}
