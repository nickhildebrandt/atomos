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
//! - `join <attachment>`, by the network's [`cards`] unit, before its
//!   `attach`: where the network is on a bond, the wait for each card the
//!   machine's binding names to be the bond's -- heard on route netlink
//!   ([`joined`]), with no capability -- until [`SETTLING`]; a card still
//!   missing then said as a fault of the hardware.
//! - `attach <attachment>`, by the network's [`instance`]: the network
//!   entered in the program's table for where its frames arrive -- its port,
//!   and its VLAN there; on a bond, each of the bond's cards
//!   ([`ports::cards`]) -- and a link made on each where none runs the
//!   program there yet, natively where the driver can and generically
//!   where it cannot; then the statement that the program protects the
//!   network on that port ([`protected`]), which the boot's
//!   assessment reads ([`crate::assessment`]). A link is pinned by the
//!   index of the interface it runs on: every network there shares it, and
//!   it goes with the last of them.
//! - `reattach <attachment>`, as the instance reloads -- a card of its bond
//!   come back: `attach` again in place, the network's entries and links
//!   made to match the cards there now, and nothing detached first. A
//!   reload that fails stops nothing, so it says that the network's Kea
//!   serves on.
//! - `detach <attachment>`, as the instance stops: the statement first,
//!   then the network's entries, then each link no network needs any more.
//!
//! Attaching and detaching hold a lock on the pins' directory for their
//! run: two instances of two networks on one port, started at once, see
//! each other's entries whole.
//!
//! A failure is the run's end and its unit's failure, said: the ruleset
//! still holds every rule it held, and the network's Kea, bound to the
//! unit, does not serve it.
//!
//! [`OBJECT`]: layout::OBJECT
//! [`UNIT`]: atomos_ingress_definition::units::UNIT
//! [`instance`]: atomos_ingress_definition::units::instance
//! [`cards`]: atomos_ingress_definition::units::cards

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_error::said;
use atomos_ingress_definition::attachment::{Attachment, read};
use atomos_ingress_definition::{layout, leases, protected};
use atomos_journal::Priority;
use atomos_journal::message::ingress::{
    BOND_CARD_MISSING, BOND_NOT_WAITED, INGRESS_ASKED_WRONGLY, INGRESS_LOADED, INGRESS_NOT_LOADED,
    INGRESS_NOT_UNLOADED, INGRESS_UNLOADED, NETWORK_ATTACHED, NETWORK_DETACHED,
    NETWORK_NOT_ATTACHED, NETWORK_NOT_DETACHED,
};

use crate::joined::{self, Links};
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
    /// Kea's state directory, where each network's Kea keeps its leases
    /// ([`leases::of`]), and whose owner Kea runs as.
    pub kea: PathBuf,
    /// The kernel's list of the packet sockets of the network namespace, as
    /// packet(7)'s `/proc/net/packet`: the interface each is bound to and
    /// its owner's user -- where a network's Kea is found to serve it.
    pub packets: PathBuf,
    /// How long a network on a bond waits for each card the machine's
    /// binding names to be the bond's before it is attached for.
    pub settling: Duration,
    /// What the kernel says of its links, and of their changes, for that
    /// wait ([`joined`]): opened only where a network is on a bond.
    pub links: Opened,
}

/// What opens the kernel's links for the wait for a bond's cards: route
/// netlink ([`joined::Rtnetlink`]), or a test's stand-in.
pub type Opened = fn() -> Result<Box<dyn Links<Error = joined::Error>>, joined::Error>;

/// The kernel's links over route netlink.
fn rtnetlink() -> Result<Box<dyn Links<Error = joined::Error>>, joined::Error> {
    Ok(Box::new(joined::Rtnetlink::new()?))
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
            kea: PathBuf::from(leases::STATE),
            packets: PathBuf::from(PACKETS),
            settling: SETTLING,
            links: rtnetlink,
        }
    }
}

/// Where a process finds the packet sockets of its network namespace: under
/// its own process, which a process table of its own still shows.
pub const PACKETS: &str = "/proc/self/net/packet";

/// How long a network on a bond waits for its cards to be the bond's, the
/// wait's one deadline: NetworkManager makes them the bond's one after
/// another within a second of the bond, and a card missing -- a fault of
/// the hardware, said as one (Q-499) -- delays its networks by this much,
/// well within systemd's wait for a start.
pub const SETTLING: Duration = Duration::from_secs(30);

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

/// What is wrong with the words the program was started with.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Asked {
    /// None of the program's ways to be started.
    #[error(
        "atomos-ingress is started by its units as `load`, `unload`, `join <attachment>`, \
         `attach <attachment>`, `reattach <attachment>`, `detach <attachment>`, `clients \
         <attachment>...` or `assess <attachment>...`"
    )]
    Usage,
    /// An attachment that does not read.
    #[error(transparent)]
    Unread(#[from] atomos_ingress_definition::attachment::Error),
    /// One network in two attachments, or one interface named twice.
    #[error("`{0}` is given twice")]
    Twice(String),
    /// An attachment `clients` is given that limits no DHCP.
    #[error("`{0}` limits no DHCP, and so knows no clients")]
    Unlimited(String),
}

/// Run as `words` asks -- `load`, `unload`, `attach`, `reattach` or
/// `detach` -- through `kernel`, saying what it does to `journal`: 0 where
/// it did it, 1 where it did not, 2 where it was asked wrongly.
pub fn run<K: Kernel>(
    words: &[String],
    context: &Context,
    kernel: &mut K,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["load"] => load(context, kernel, journal),
        ["unload"] => unload(context, kernel, journal),
        [verb @ ("join" | "attach" | "reattach" | "detach"), written] => match read(written) {
            Ok(attachment) if *verb == "join" => join(&attachment, context, journal),
            Ok(attachment) if *verb == "attach" => {
                attach(&attachment, Attaching::Started, context, kernel, journal)
            }
            Ok(attachment) if *verb == "reattach" => {
                attach(&attachment, Attaching::Renewed, context, kernel, journal)
            }
            Ok(attachment) => detach(&attachment, context, kernel, journal),
            Err(error) => {
                journal.say(
                    Priority::Error,
                    &INGRESS_ASKED_WRONGLY,
                    said(&Asked::from(error)),
                );
                2
            }
        },
        _ => {
            journal.say(Priority::Error, &INGRESS_ASKED_WRONGLY, Asked::Usage);
            2
        }
    }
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

/// Why a network is not protected.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Unprotected<E: std::error::Error + 'static> {
    /// Its interface is not there.
    #[error("its interface {0} is not there")]
    Absent(String),
    /// A VLAN's interface linked to no port.
    #[error("its interface {0} is on no port")]
    Portless(String),
    /// The lock of the pins' directory.
    #[error("the pins at {0} cannot be locked")]
    Locked(String, #[source] std::io::Error),
    /// What the kernel refused.
    #[error(transparent)]
    Kernel(E),
    /// The statement that it is protected.
    #[error("the statement that it is protected is not written")]
    Stated(#[source] std::io::Error),
}

/// Where the frames of the network of `attachment` arrive, as the kernel
/// lists interfaces under `interfaces` now: its port -- its interface, or
/// the one its VLAN is on -- and the interfaces the program judges its
/// frames on: the port, or each card of a port that is a bond.
pub(crate) fn arrivals<E: std::error::Error>(
    attachment: &Attachment,
    interfaces: &Path,
) -> Result<(u32, BTreeSet<u32>), Unprotected<E>> {
    let interface = &attachment.interface;
    let ifindex = ports::index(interfaces, interface)
        .ok_or_else(|| Unprotected::Absent(interface.clone()))?;
    let port = match attachment.vlan {
        None => ifindex,
        Some(_) => ports::port(interfaces, interface)
            .ok_or_else(|| Unprotected::Portless(interface.clone()))?,
    };
    let judged = match ports::bond(interfaces, port) {
        Some(bond) => ports::cards(interfaces, &bond, &attachment.sockets),
        None => BTreeSet::from([port]),
    };
    Ok((port, judged))
}

/// Returned once the network of `attachment` is on no bond, or its bond
/// holds a card of each socket the machine's binding names, or
/// `context.settling` is over -- the sockets of none then, each a fault of
/// the hardware: a card being made the bond's carries the bond's address,
/// not its own, and attached for then, the program would judge the network
/// on one card of the two and not the other (the router's boot,
/// 2026-12-16). The kernel is heard, never polled ([`joined`]): its links'
/// announcements are subscribed to before it is first asked.
fn settled(attachment: &Attachment, context: &Context) -> Result<Vec<String>, joined::Error> {
    let interfaces = &context.interfaces;
    let deadline = Instant::now() + context.settling;
    let bond = ports::index(interfaces, &attachment.interface)
        .and_then(|ifindex| match attachment.vlan {
            None => Some(ifindex),
            Some(_) => ports::port(interfaces, &attachment.interface),
        })
        .filter(|port| ports::bond(interfaces, *port).is_some());
    match bond {
        Some(bond) if !attachment.sockets.is_empty() => {
            let mut links = (context.links)()?;
            joined::waited(&attachment.sockets, bond, &mut *links, interfaces, deadline)
        }
        _ => Ok(Vec::new()),
    }
}

/// `join`: the wait for the cards of the bond the network of `attachment`
/// is on, as its own run, before the network's `attach` -- with no
/// capability, netlink its one family: each card the bond holds none of
/// at the wait's end said as the fault of the hardware it is, and the
/// network attached for all the same, on the cards there.
fn join(
    attachment: &Attachment,
    context: &Context,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    match settled(attachment, context) {
        Ok(unheld) => {
            for socket in &unheld {
                journal.say(
                    Priority::Critical,
                    &BOND_CARD_MISSING,
                    format_args!(
                        "the card {socket}, which the machine's binding gives the bond of {}, \
                         is not the bond's after {} s -- a fault of the hardware: the network is \
                         protected on the bond's other cards, and on this one once it is the bond's",
                        attachment.interface,
                        context.settling.as_secs()
                    ),
                );
            }
            0
        }
        Err(error) => {
            journal.say(
                Priority::Error,
                &BOND_NOT_WAITED,
                format_args!(
                    "the cards of the bond of {} cannot be waited for, and the network is attached \
                     for on the cards there are: {}",
                    attachment.interface,
                    said(&error)
                ),
            );
            1
        }
    }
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

/// Whether the network's unit is started or, running, reloaded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Attaching {
    /// `attach`: the unit's start, which fails where the program does not
    /// protect the network -- and its Kea, bound to the unit, is not
    /// started.
    Started,
    /// `reattach`: the running unit's reload, as a card of the network's
    /// bond comes back -- the network attached anew in place, its entries
    /// and links made to match the cards there now. A reload that fails
    /// leaves the unit running and its Kea serving: systemd stops nothing
    /// for it, so the program says so.
    Renewed,
}

/// `attach` and `reattach`: the network protected on its port, and stated.
fn attach<K: Kernel>(
    attachment: &Attachment,
    attaching: Attaching,
    context: &Context,
    kernel: &mut K,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    match attached(attachment, context, kernel) {
        Ok((port, made)) => {
            let linked: Vec<String> = made
                .iter()
                .map(|(at, mode)| {
                    mode.map_or_else(
                        || format!("{at}, a link there already"),
                        |mode| format!("{at}, a link made there, {}", mode.word()),
                    )
                })
                .collect();
            let judged = if linked.is_empty() {
                "none of its cards there yet".to_owned()
            } else {
                linked.join("; ")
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
            let interface = &attachment.interface;
            let what = match attaching {
                Attaching::Started => format!(
                    "the ingress program does not protect the network of {interface}, and its \
                     Kea does not serve it"
                ),
                Attaching::Renewed => format!(
                    "the ingress program could not attach the network of {interface} anew as a \
                     card of it came back, and its Kea serves on: a frame on a card the program \
                     is not linked to goes unjudged"
                ),
            };
            journal.say(
                Priority::Error,
                &NETWORK_NOT_ATTACHED,
                format_args!("{what}: {}", said(&error)),
            );
            1
        }
    }
}

/// Each interface a network's frames are judged on, with the mode of the
/// link made there: none where one ran there already.
type Linked = Vec<(u32, Option<Mode>)>;

/// The network protected: its port, and each interface its frames are
/// judged on ([`Linked`]).
fn attached<K: Kernel>(
    attachment: &Attachment,
    context: &Context,
    kernel: &mut K,
) -> Result<(u32, Linked), Unprotected<K::Error>> {
    let _lock = locked(&context.pins)?;
    let (port, judged) = arrivals(attachment, &context.interfaces)?;
    let vid = u32::from(attachment.vlan.unwrap_or(0));
    let keys: BTreeSet<[u32; 2]> = judged.iter().map(|at| [*at, vid]).collect();
    let entries = kernel.entries().map_err(Unprotected::Kernel)?;
    // The network's entries where its frames no longer arrive: an interface
    // it was on before it, or its port, was made again, or a card its bond
    // no longer holds.
    let before: Vec<[u32; 2]> = entries
        .iter()
        .filter(|(key, value)| value[1] == attachment.number && !keys.contains(*key))
        .map(|(key, _)| *key)
        .collect();
    for key in &before {
        kernel.remove(*key).map_err(Unprotected::Kernel)?;
    }
    for key in &keys {
        kernel
            .enter(*key, [attachment.bits(), attachment.number])
            .map_err(Unprotected::Kernel)?;
    }
    let linked = kernel.linked().map_err(Unprotected::Kernel)?;
    let mut made = Vec::new();
    for at in &judged {
        if linked.get(at) == Some(at) {
            made.push((*at, None));
            continue;
        }
        if linked.contains_key(at) {
            kernel.unlink(*at).map_err(Unprotected::Kernel)?;
        }
        made.push((*at, Some(kernel.link(*at).map_err(Unprotected::Kernel)?)));
    }
    let left: BTreeSet<u32> = before.iter().map(|[at, _]| *at).collect();
    unlinked(kernel, &left, &linked)?;
    statement::state(&context.protected, &attachment.interface, port)
        .map_err(Unprotected::Stated)?;
    Ok((port, made))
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
    context: &Context,
    kernel: &mut K,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    match detached(attachment, context, kernel) {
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

/// The network no longer protected.
fn detached<K: Kernel>(
    attachment: &Attachment,
    context: &Context,
    kernel: &mut K,
) -> Result<(), Unprotected<K::Error>> {
    statement::withdraw(&context.protected, &attachment.interface).map_err(Unprotected::Stated)?;
    let _lock = locked(&context.pins)?;
    let entries = kernel.entries().map_err(Unprotected::Kernel)?;
    let mine: Vec<[u32; 2]> = entries
        .iter()
        .filter(|(_, value)| value[1] == attachment.number)
        .map(|(key, _)| *key)
        .collect();
    for key in &mine {
        kernel.remove(*key).map_err(Unprotected::Kernel)?;
    }
    let linked = kernel.linked().map_err(Unprotected::Kernel)?;
    let ports: BTreeSet<u32> = mine.iter().map(|[port, _]| *port).collect();
    unlinked(kernel, &ports, &linked)
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;
    use std::time::{Duration, Instant};

    use atomos_journal::message::Message;
    use atomos_journal::message::ingress::{
        BOND_CARD_MISSING, BOND_NOT_WAITED, INGRESS_ASKED_WRONGLY, INGRESS_LOADED,
        INGRESS_NOT_LOADED, INGRESS_NOT_UNLOADED, INGRESS_UNLOADED, NETWORK_ATTACHED,
        NETWORK_DETACHED, NETWORK_NOT_ATTACHED, NETWORK_NOT_DETACHED,
    };
    use atomos_journal::{Priority, Recording};

    use super::{Asked, Context, Kernel, Unprotected, run};
    use crate::joined::{self, Links, Member};
    use crate::xdp::Mode;

    /// The kernel's links as a test's machine has them ([`machine`]): the
    /// bond at 4, holding `eth1` at 5 by `52:54:00:00:00:01`, and `eth2` at
    /// 6 the bond's where `both`; no change announced.
    #[derive(Debug)]
    struct Heard {
        both: bool,
    }

    impl Links for Heard {
        type Error = joined::Error;

        fn members(&mut self) -> Result<Vec<Member>, joined::Error> {
            let card = |index: u32, held: bool| Member {
                index,
                name: format!("eth{}", index - 4),
                master: held.then_some(4),
                held: held.then(|| vec![0x52, 0x54, 0, 0, 0, u8::try_from(index - 4).unwrap_or(0)]),
            };
            Ok(vec![card(5, true), card(6, self.both)])
        }

        fn announced(&mut self, _until: Instant) -> Result<(), joined::Error> {
            Ok(())
        }
    }

    type Opened = Result<Box<dyn Links<Error = joined::Error>>, joined::Error>;

    #[expect(
        clippy::unnecessary_wraps,
        reason = "the signature of `Context::links`, whose opening of the kernel's links can fail"
    )]
    fn eth1_alone() -> Opened {
        Ok(Box::new(Heard { both: false }))
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "the signature of `Context::links`, whose opening of the kernel's links can fail"
    )]
    fn eth1_and_eth2() -> Opened {
        Ok(Box::new(Heard { both: true }))
    }

    fn refused() -> Opened {
        Err(joined::Error::Socket(
            "a socket",
            atomos_syscall_process::Errno::ACCESS,
        ))
    }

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

    #[derive(Debug, thiserror::Error)]
    #[error("{0}")]
    struct Refused(String);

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
            kea: root.join("kea"),
            packets: root.join("packet"),
            settling: Duration::ZERO,
            links: eth1_alone,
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

    fn ran(words: &[&str], context: &Context, kernel: &mut Stand) -> (u8, Recording) {
        let words: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
        let mut journal = Recording::default();
        let code = run(&words, context, kernel, &mut journal);
        (code, journal)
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
        // The kernel's links over route netlink, in the test's own network.
        let mut links = (machine.links)().expect("route netlink");
        assert_ne!(links.members().expect("the links"), Vec::new());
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

    #[test]
    fn a_network_on_a_bond_waits_for_the_cards_its_binding_names_to_be_the_bond_s() {
        let root = tempfile::tempdir().expect("a directory");
        let mut context = machine(root.path());
        // eth2, which the binding names, not the bond's when the wait ends:
        // a fault of the hardware, said, the run done -- and no link made,
        // which the network's `attach` makes after it, on both cards.
        let fault = "the card 52:54:00:00:00:02, which the machine's binding gives the bond of \
                     bond, is not the bond's after 0 s -- a fault of the hardware";
        let mut kernel = Stand::default();
        let (code, journal) = ran(
            &["join", "3:bond+52:54:00:00:00:02=early"],
            &context,
            &mut kernel,
        );
        assert_eq!(code, 0, "{journal:?}");
        let said = only(&journal, &BOND_CARD_MISSING, Priority::Critical);
        assert!(said.starts_with(fault), "{said}");
        assert_eq!(kernel.made, Vec::<u32>::new());
        // A VLAN on the bond waits for the same cards.
        let (code, journal) = ran(
            &["join", "4:guests/20+52:54:00:00:00:02=early"],
            &context,
            &mut Stand::default(),
        );
        assert_eq!(code, 0, "{journal:?}");
        let said = only(&journal, &BOND_CARD_MISSING, Priority::Critical);
        assert!(
            said.contains(
                "52:54:00:00:00:02, which the machine's binding gives the bond of guests"
            ),
            "{said}"
        );
        // The bond's, by the address it came with: nothing said.
        context.links = eth1_and_eth2;
        let (code, journal) = ran(
            &["join", "3:bond+52:54:00:00:00:02=early"],
            &context,
            &mut Stand::default(),
        );
        assert_eq!(code, 0, "{journal:?}");
        assert!(journal.entries.is_empty(), "{journal:?}");
        // A network on no bond, or on a bond the machine's binding gives no
        // card, asks the kernel's links nothing; nor does its `attach`.
        context.links = refused;
        for attachment in ["1:lan=early", "3:bond=early"] {
            let (code, journal) = ran(&["join", attachment], &context, &mut Stand::default());
            assert_eq!(code, 0, "{journal:?}");
            assert!(journal.entries.is_empty(), "{journal:?}");
        }
        let (code, journal) = ran(
            &["attach", "3:bond+52:54:00:00:00:02=early"],
            &context,
            &mut Stand::default(),
        );
        assert_eq!(code, 0, "{journal:?}");
        // Links that cannot be heard: said, and the run failed; the
        // network's `attach` is not held back by it.
        let (code, journal) = ran(
            &["join", "3:bond+52:54:00:00:00:02=early"],
            &context,
            &mut Stand::default(),
        );
        assert_eq!(code, 1);
        let said = only(&journal, &BOND_NOT_WAITED, Priority::Error);
        assert_eq!(
            said,
            "the cards of the bond of bond cannot be waited for, and the network is attached for \
             on the cards there are: route netlink's socket refused a socket: Permission denied \
             (os error 13)"
        );
    }

    #[test]
    fn a_network_not_protected_says_why_and_fails_its_unit() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        // Each says the network's interface and why, with the cause under
        // it: the cause's own words, as its error says them.
        let refused = |journal: &Recording, interface: &str, why: &Unprotected<Refused>| {
            let said = only(journal, &NETWORK_NOT_ATTACHED, Priority::Error);
            assert!(said.contains(&format!(" {interface}: {why}")), "{said}");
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

    /// Verifies: REQ-FIREWALL-198. Technique: scenario, the reload of a
    /// network's running unit. Oracle: specification (decision 0086 as
    /// amended 2026-12-24).
    #[test]
    fn a_reattach_renews_the_network_in_place_and_one_that_fails_says_its_kea_serves_on() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        // Its entry on a port it no longer arrives on, the link there kept
        // for nothing else: taken away, and the network entered and linked
        // where it arrives now -- nothing detached first.
        let mut kernel = Stand {
            entries: BTreeMap::from([([9, 0], [5, 1])]),
            links: BTreeMap::from([(9, 9)]),
            ..Stand::default()
        };
        let (code, journal) = ran(&["reattach", "1:lan=early,storm"], &context, &mut kernel);
        assert_eq!(code, 0, "{journal}");
        assert!(
            journal.contains("protects 1:lan=early,storm on the port 3"),
            "{journal}"
        );
        assert_eq!(kernel.entries, BTreeMap::from([([3, 0], [5, 1])]));
        assert_eq!(kernel.made, [3]);
        assert_eq!(kernel.unlinked, [9]);
        // Asked again with nothing changed, it changes nothing.
        let (code, journal) = ran(&["reattach", "1:lan=early,storm"], &context, &mut kernel);
        assert_eq!(code, 0, "{journal}");
        assert!(journal.contains("(3, a link there already)"), "{journal}");
        assert_eq!(kernel.made, [3]);
        // One that fails says the unit runs on and its Kea with it.
        let (code, journal) = ran(&["reattach", "1:gone=early"], &context, &mut kernel);
        assert_eq!(code, 1);
        assert!(
            journal.contains(
                "<3>atomos-ingress: the ingress program could not attach the network of gone \
                 anew as a card of it came back, and its Kea serves on: a frame on a card the \
                 program is not linked to goes unjudged; the firewall still holds every rule: \
                 its interface gone is not there"
            ),
            "{journal}"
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

    #[test]
    fn what_is_asked_wrongly_is_said_and_refused() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        for words in [
            &[][..],
            &["xdp"],
            &["load", "now"],
            &["attach"],
            &["attach", "a", "b"],
        ] {
            let (code, journal) = ran(words, &context, &mut Stand::default());
            assert_eq!(code, 2, "{words:?}");
            let said = only(&journal, &INGRESS_ASKED_WRONGLY, Priority::Error);
            assert_eq!(said, Asked::Usage.to_string());
        }
        let (code, journal) = ran(&["attach", "lan=early"], &context, &mut Stand::default());
        assert_eq!(code, 2);
        let said = only(&journal, &INGRESS_ASKED_WRONGLY, Priority::Error);
        let unread = super::read("lan=early").expect_err("no attachment");
        assert_eq!(said, atomos_error::said(&Asked::from(unread)));
        assert_eq!(
            Asked::Twice("lan".to_owned()).to_string(),
            "`lan` is given twice"
        );
        assert_eq!(
            Asked::Unlimited("1:lan=early".to_owned()).to_string(),
            "`1:lan=early` limits no DHCP, and so knows no clients"
        );
    }
}
