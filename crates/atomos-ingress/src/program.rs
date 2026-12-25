// SPDX-License-Identifier: Apache-2.0

//! One run of `atomos-ingress` that loads or attaches the program, as its
//! units start it (decision 0086). Each runs to its end and leaves what it
//! made pinned in the ingress program's own BPF filesystem
//! ([`PINS`](crate::xdp::layout::PINS)), so that no process holds
//! `CAP_BPF` once they are done:
//!
//! - `load`, by [`UNIT`]: the program read from the verified system
//!   ([`OBJECT`]), loaded -- the kernel's verifier its first judge -- its
//!   budgets written, and the program and its maps pinned. Whatever an
//!   earlier run left pinned is taken away first.
//! - `unload`, as [`UNIT`] stops: every pin taken away, and with the links'
//!   pins the program off every port.
//! - `attach <attachment>`, by the network's [`instance`]: the network
//!   entered in the program's table for where its frames arrive -- its port,
//!   and its VLAN there; on a bond, each of the bond's cards
//!   ([`ports::cards`]) -- and a link made on each where none runs the
//!   program there yet, natively where the driver can and generically
//!   where it cannot; then the statement that the program protects the
//!   network on that port ([`crate::protected`]), which the boot's
//!   assessment reads ([`crate::assessment`]). A link is pinned by the
//!   index of the interface it runs on: every network there shares it, and
//!   it goes with the last of them.
//! - `detach <attachment>`, as the instance stops: the statement first,
//!   then the network's entries, then each link no network needs any more.
//! - `attach-card <socket> <attachment>...`, by the card's
//!   [`card_instance`], one for each card of a bond the machine's binding
//!   names, started as the card appears ([`RULES`]): every network on the
//!   bond entered in the program's table for the card -- its index, and
//!   each network's VLAN -- and a link made on it where none runs the
//!   program there yet. What a card that went left -- its entries, its
//!   link's pin -- is taken away with it. Nothing of the bond's is
//!   restarted: its networks, and their Kea, run on.
//! - `detach-card <socket> <attachment>...`, as the card's instance stops:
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
//! [`OBJECT`]: crate::xdp::layout::OBJECT

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use atomos_error::said;
use atomos_journal::Priority;

use crate::xdp::{Attachment, Mode, layout, leases, ports, read};

/// The unit that loads and pins the program.
pub const UNIT: &str = "atomos-ingress.service";

/// The unit that writes the clients that hold a lease into the program's
/// table ([`crate::clients`]).
pub const CLIENTS: &str = "atomos-ingress-clients.service";

/// The account the program is loaded and attached as: the owner of what is
/// pinned, which outlives each run.
pub const ACCOUNT: &str = "atomos-ingress";

/// Where the program is on the machine: beside the other programs atomos
/// ships, in the verified system.
pub const PROGRAM: &str = atomos_programs::INGRESS.path;

/// The rules of udev's, which the build writes, that name each card of a
/// bond by the socket the machine's binding gives it: an alias of the
/// card's device's unit ([`card_device`]), which upholds the card's unit
/// ([`card_instance`]). They name; they run nothing.
pub const RULES: &str = "/etc/udev/rules.d/90-atomos-ingress.rules";

/// The path the card `socket` is named by among systemd's devices: the
/// alias udev gives the card's device (`SYSTEMD_ALIAS`, systemd.device(5)),
/// in a directory of the program's own beside systemd's own names of the
/// network devices, so that no interface's name is ever one of them.
#[must_use]
pub fn card_alias(socket: &str) -> String {
    format!("/sys/subsystem/net/atomos-cards/{socket}")
}

/// The unit systemd has for the card `socket`, by its alias
/// ([`card_alias`]): the path escaped as systemd escapes one -- a `/` a
/// `-`, a `-` `\x2d`; a socket has no other character systemd escapes.
#[must_use]
pub fn card_device(socket: &str) -> String {
    let path = card_alias(socket);
    let escaped: Vec<String> = path
        .trim_start_matches('/')
        .split('/')
        .map(|part| part.replace('-', "\\x2d"))
        .collect();
    format!("{}.device", escaped.join("-"))
}

/// The drop-in by which the card `socket`'s device upholds the card's unit
/// ([`card_instance`]), as [`upholding`] is a network's.
#[must_use]
pub fn card_upholding(socket: &str) -> String {
    format!(
        "/etc/systemd/system/{}.d/10-atomos-upholds.conf",
        card_device(socket)
    )
}

/// The unit that judges the networks on a bond on its card `socket`: one
/// for each card of a bond the machine's binding names, started as the
/// card appears.
#[must_use]
pub fn card_instance(socket: &str) -> String {
    format!("atomos-ingress-card@{socket}.service")
}

/// The unit systemd has for the network device `interface`, its name
/// escaped as systemd escapes a path's: a `-` is `\x2d`.
#[must_use]
pub fn device(interface: &str) -> String {
    format!(
        "sys-subsystem-net-devices-{}.device",
        interface.replace('-', "\\x2d")
    )
}

/// The drop-in by which the device of `interface` upholds the network's
/// unit (`Upholds=`): while the device is there, systemd starts the unit
/// whenever it finds it stopped -- at boot, as the interface appears anew,
/// and once a stop the interface's going queued has run, though the
/// interface came back before it did.
#[must_use]
pub fn upholding(interface: &str) -> String {
    format!(
        "/etc/systemd/system/{}.d/10-atomos-upholds.conf",
        device(interface)
    )
}

/// The unit that protects the network whose interface is `interface`: one
/// for each network, started as its interface appears.
#[must_use]
pub fn instance(interface: &str) -> String {
    format!("atomos-ingress@{interface}.service")
}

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
    /// ([`crate::protected`]).
    pub protected: PathBuf,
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
            protected: PathBuf::from(crate::protected::DIRECTORY),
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

/// What is wrong with the words the program was started with.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Asked {
    /// None of the program's ways to be started.
    #[error(
        "atomos-ingress is started by its units as `load`, `unload`, `attach <attachment>`, \
         `detach <attachment>`, `attach-card <socket> <attachment>...`, \
         `detach-card <socket> <attachment>...`, `clients <attachment>...` or \
         `assess <attachment>...`"
    )]
    Usage,
    /// An attachment that does not read.
    #[error(transparent)]
    Unread(#[from] crate::xdp::Error),
    /// An attachment a card is given whose network does not arrive on the
    /// card: the card is none of its sockets.
    #[error("`{0}` does not arrive on the card `{1}`: it is none of its sockets")]
    Elsewhere(String, String),
    /// One network in two attachments, or one interface named twice.
    #[error("`{0}` is given twice")]
    Twice(String),
    /// An attachment `clients` is given that limits no DHCP.
    #[error("`{0}` limits no DHCP, and so knows no clients")]
    Unlimited(String),
}

/// Run as `words` asks -- `load`, `unload`, `attach`, `detach`,
/// `attach-card` or `detach-card` -- through `kernel`, saying what it does
/// to `journal`: 0 where it did it, 1 where it did not, 2 where it was
/// asked wrongly.
pub fn run<K: Kernel>(
    words: &[String],
    context: &Context,
    kernel: &mut K,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    let words: Vec<&str> = words.iter().map(String::as_str).collect();
    let asked = match words.as_slice() {
        ["load"] => return load(context, kernel, journal),
        ["unload"] => return unload(context, kernel, journal),
        [verb @ ("attach" | "detach"), written] => {
            read(written).map_err(Asked::from).map(|attachment| {
                if *verb == "attach" {
                    attach(&attachment, context, kernel, journal)
                } else {
                    detach(&attachment, context, kernel, journal)
                }
            })
        }
        [verb @ ("attach-card" | "detach-card"), socket, written @ ..] if !written.is_empty() => {
            on_the_card(socket, written).map(|attachments| {
                if *verb == "attach-card" {
                    attach_card(socket, &attachments, context, kernel, journal)
                } else {
                    detach_card(socket, &attachments, context, kernel, journal)
                }
            })
        }
        _ => Err(Asked::Usage),
    };
    asked.unwrap_or_else(|wrongly| {
        say(journal, Priority::Error, said(&wrongly));
        2
    })
}

/// The attachments `written` a card is given, each of a network that
/// arrives on the card `socket` -- one of its sockets -- and none twice.
fn on_the_card(socket: &str, written: &[&str]) -> Result<Vec<Attachment>, Asked> {
    if !crate::xdp::socket_named(socket) {
        return Err(crate::xdp::Error::Socket(socket.to_owned()).into());
    }
    let mut attachments: Vec<Attachment> = Vec::new();
    for word in written {
        let attachment = read(word)?;
        if !attachment.sockets.iter().any(|named| named == socket) {
            return Err(Asked::Elsewhere((*word).to_owned(), socket.to_owned()));
        }
        if attachments.iter().any(|given| {
            given.number == attachment.number || given.interface == attachment.interface
        }) {
            return Err(Asked::Twice((*word).to_owned()));
        }
        attachments.push(attachment);
    }
    Ok(attachments)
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
            say(
                journal,
                Priority::Error,
                format!(
                    "the ingress program at {} cannot be read, and no network is protected by \
                     it; the firewall still holds every rule: {}",
                    context.object.display(),
                    said(&error)
                ),
            );
            return 1;
        }
    };
    if let Err(error) = kernel.unload() {
        say(
            journal,
            Priority::Error,
            format!(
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
            say(
                journal,
                Priority::Info,
                format!(
                    "the ingress program is loaded and pinned at {}, tag {tag:016x}",
                    context.pins.display()
                ),
            );
            0
        }
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format!(
                    "the ingress program is not loaded, and no network is protected by it; the \
                     firewall still holds every rule: {}",
                    said(&error)
                ),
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
            say(
                journal,
                Priority::Notice,
                "the ingress program is unloaded, and runs on no port",
            );
            0
        }
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format!(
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
    /// No card is the socket a card's unit is for.
    #[error("no card is the socket {0}")]
    Cardless(String),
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

/// `attach`: the network protected on its port, and stated.
fn attach<K: Kernel>(
    attachment: &Attachment,
    context: &Context,
    kernel: &mut K,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    match attached(attachment, context, kernel) {
        Ok((port, made)) => {
            let judged = if made.is_empty() {
                "none of its cards there yet".to_owned()
            } else {
                linked_said(&made)
            };
            say(
                journal,
                Priority::Notice,
                format!("the ingress program protects {attachment} on the port {port} ({judged})"),
            );
            0
        }
        Err(error) => {
            say(
                journal,
                Priority::Error,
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

/// The network protected: its port, and each interface its frames are
/// judged on ([`Linked`]).
///
/// The network's entries are made for every interface its frames are
/// judged on now; of those it had before, the ones on an interface judged
/// under another VLAN now, and the ones on an interface that went -- the
/// port it was on before it, or its port, was made again -- are taken away.
/// An entry on a card that is there and that its bond does not hold now is
/// left: the card's own unit ([`card_instance`]) made it, before the bond
/// held the card, and takes it away as the card goes.
fn attached<K: Kernel>(
    attachment: &Attachment,
    context: &Context,
    kernel: &mut K,
) -> Result<(u32, Linked), Unprotected<K::Error>> {
    let _lock = locked(&context.pins)?;
    let (port, judged) = arrivals(attachment, &context.interfaces)?;
    let keys: BTreeSet<[u32; 2]> = judged.iter().map(|at| key(attachment, *at)).collect();
    let entries = kernel.entries().map_err(Unprotected::Kernel)?;
    let before: Vec<[u32; 2]> = entries
        .iter()
        .filter(|(at, value)| {
            value[1] == attachment.number
                && !keys.contains(*at)
                && (judged.contains(&at[0]) || !ports::exists(&context.interfaces, at[0]))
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
    crate::protected::state(&context.protected, &attachment.interface, port)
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
    context: &Context,
    kernel: &mut K,
    journal: &mut dyn atomos_journal::Journal,
) -> u8 {
    match detached(attachment, context, kernel) {
        Ok(()) => {
            say(
                journal,
                Priority::Notice,
                format!(
                    "the ingress program no longer protects the network of {}",
                    attachment.interface
                ),
            );
            0
        }
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format!(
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
    crate::protected::withdraw(&context.protected, &attachment.interface)
        .map_err(Unprotected::Stated)?;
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
/// `socket`, and what a card that went left taken away.
fn attach_card<K: Kernel>(
    socket: &str,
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
            say(
                journal,
                Priority::Notice,
                format!(
                    "the ingress program judges the card {socket} for {networks} ({}; {held})",
                    linked_said(&made)
                ),
            );
            0
        }
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format!(
                    "the ingress program does not judge the card {socket} for {networks}: what \
                     the card takes in for them reaches its bond unjudged; the firewall still \
                     holds every rule: {}",
                    said(&error)
                ),
            );
            1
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
            say(
                journal,
                Priority::Notice,
                format!("the ingress program no longer judges the card {socket} for {networks}"),
            );
            0
        }
        Err(error) => {
            say(
                journal,
                Priority::Error,
                format!(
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

/// Say `text` to the journal at `priority`.
#[track_caller]
pub(crate) fn say(
    journal: &mut dyn atomos_journal::Journal,
    priority: Priority,
    text: impl std::fmt::Display,
) {
    journal.record(&atomos_journal::entry::Entry::new(
        priority,
        &format!("atomos-ingress: {text}"),
    ));
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::path::Path;

    use super::{
        Asked, Context, Kernel, card_alias, card_device, card_instance, card_upholding, instance,
        run,
    };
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

    fn ran(words: &[&str], context: &Context, kernel: &mut Stand) -> (u8, String) {
        let words: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
        let mut journal = Vec::new();
        let code = run(&words, context, kernel, &mut journal);
        (code, String::from_utf8(journal).expect("text"))
    }

    fn stated(context: &Context, interface: &str) -> Option<String> {
        std::fs::read_to_string(context.protected.join(interface).join("port")).ok()
    }

    #[test]
    fn each_network_has_a_unit_of_its_own() {
        assert_eq!(instance("lan"), "atomos-ingress@lan.service");
        // A card of a bond by its socket, its device by the alias udev gives
        // it, escaped as systemd-escape --path escapes it.
        assert_eq!(
            card_instance("52:54:00:00:01:02"),
            "atomos-ingress-card@52:54:00:00:01:02.service"
        );
        assert_eq!(
            card_alias("pci-0000:00:10.0"),
            "/sys/subsystem/net/atomos-cards/pci-0000:00:10.0"
        );
        assert_eq!(
            card_device("pci-0000:00:10.0"),
            "sys-subsystem-net-atomos\\x2dcards-pci\\x2d0000:00:10.0.device"
        );
        assert_eq!(
            card_device("52:54:00:00:01:02"),
            "sys-subsystem-net-atomos\\x2dcards-52:54:00:00:01:02.device"
        );
        assert_eq!(
            card_upholding("52:54:00:00:01:02"),
            "/etc/systemd/system/sys-subsystem-net-atomos\\x2dcards-52:54:00:00:01:02.device.d/\
             10-atomos-upholds.conf"
        );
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
        assert_eq!(code, 0, "{journal}");
        assert!(kernel.loaded);
        assert_eq!(kernel.unloaded, 1);
        assert!(
            journal.contains("<6>atomos-ingress: the ingress program is loaded and pinned at"),
            "{journal}"
        );
        assert!(journal.contains("tag 3b185187f1855c4c"), "{journal}");
    }

    #[test]
    fn a_load_that_fails_says_so_and_fails_its_unit() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        for (refusing, said) in [
            ("unload", "cannot be taken away"),
            ("load", "the ingress program is not loaded"),
        ] {
            let mut kernel = Stand {
                refusing: BTreeSet::from([refusing]),
                ..Stand::default()
            };
            let (code, journal) = ran(&["load"], &context, &mut kernel);
            assert_eq!(code, 1, "{journal}");
            assert!(journal.contains(said), "{journal}");
            assert!(
                journal.contains(&format!("{refusing} refused")),
                "{journal}"
            );
        }
        std::fs::remove_file(&context.object).expect("the object gone");
        let (code, journal) = ran(&["load"], &context, &mut Stand::default());
        assert_eq!(code, 1);
        assert!(journal.contains("cannot be read"), "{journal}");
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
        assert_eq!(code, 0, "{journal}");
        assert!(kernel.links.is_empty());
        assert!(journal.contains("<5>atomos-ingress: the ingress program is unloaded"));
        kernel.refusing.insert("unload");
        let (code, journal) = ran(&["unload"], &context, &mut kernel);
        assert_eq!(code, 1);
        assert!(
            journal.contains("is not unloaded whole: unload refused"),
            "{journal}"
        );
    }

    #[test]
    fn a_network_and_its_vlan_share_their_port_s_link() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        let mut kernel = Stand::default();
        let (code, journal) = ran(&["attach", "1:lan=early,storm"], &context, &mut kernel);
        assert_eq!(code, 0, "{journal}");
        assert!(
            journal.contains(
                "protects 1:lan=early,storm on the port 3 (3, a link made there, native)"
            ),
            "{journal}"
        );
        let (code, journal) = ran(
            &["attach", "2:voice/30=early,dhcp@10.30.0.0"],
            &context,
            &mut kernel,
        );
        assert_eq!(code, 0, "{journal}");
        assert!(journal.contains("(3, a link there already)"), "{journal}");
        assert_eq!(
            kernel.entries,
            BTreeMap::from([([3, 0], [5, 1]), ([3, 30], [3, 2])])
        );
        assert_eq!(kernel.made, [3]);
        assert_eq!(stated(&context, "lan").as_deref(), Some("3\n"));
        assert_eq!(stated(&context, "voice").as_deref(), Some("3\n"));
        // The untagged network detached: the VLAN still needs the link.
        let (code, journal) = ran(&["detach", "1:lan=early,storm"], &context, &mut kernel);
        assert_eq!(code, 0, "{journal}");
        assert!(
            journal.contains("no longer protects the network of lan"),
            "{journal}"
        );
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
        assert_eq!(code, 0, "{journal}");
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
        assert_eq!(code, 0, "{journal}");
        assert!(
            journal.contains("(3, a link made there, generic)"),
            "{journal}"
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
        assert_eq!(code, 0, "{journal}");
        assert!(
            journal.contains(
                "on the port 4 (5, a link made there, native; 6, a link made there, native)"
            ),
            "{journal}"
        );
        // Its VLAN, told none of the bond's sockets: on the card it holds.
        let (code, journal) = ran(&["attach", "4:guests/20=early"], &context, &mut kernel);
        assert_eq!(code, 0, "{journal}");
        assert!(
            journal.contains("on the port 4 (5, a link there already)"),
            "{journal}"
        );
        assert_eq!(
            kernel.entries,
            BTreeMap::from([([5, 0], [1, 3]), ([5, 20], [1, 4]), ([6, 0], [1, 3])])
        );
        assert_eq!(kernel.made, [5, 6]);
        assert_eq!(stated(&context, "guests").as_deref(), Some("4\n"));
        // A bond with no card there: protected on none, and said.
        std::fs::remove_file(context.interfaces.join("bond").join("lower_eth1")).expect("let go");
        let (code, journal) = ran(&["attach", "3:bond=early"], &context, &mut Stand::default());
        assert_eq!(code, 0, "{journal}");
        assert!(
            journal.contains("(none of its cards there yet)"),
            "{journal}"
        );
    }

    /// The bond's own network and its VLAN, each arriving on both cards the
    /// binding names.
    const ON_THE_BOND: [&str; 2] = [
        "3:bond+52:54:00:00:00:01+52:54:00:00:00:02=early",
        "4:guests/20+52:54:00:00:00:01+52:54:00:00:00:02=early,dhcp@10.20.0.0",
    ];

    /// `verb` of the card `socket`, for the networks of [`ON_THE_BOND`].
    fn carded(verb: &str, socket: &str, context: &Context, kernel: &mut Stand) -> (u8, String) {
        let mut words = vec![verb, socket];
        words.extend(ON_THE_BOND);
        ran(&words, context, kernel)
    }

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
        assert_eq!(code, 0, "{journal}");
        assert!(
            journal.contains(
                "<5>atomos-ingress: the ingress program judges the card 52:54:00:00:00:02 for \
                 bond, guests (6, a link made there, native; not the bond's yet)"
            ),
            "{journal}"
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
        assert_eq!(code, 0, "{journal}");
        assert!(
            journal.contains("(6, a link there already; the bond's already)"),
            "{journal}"
        );
        assert_eq!(
            kernel.entries,
            BTreeMap::from([([6, 0], [1, 3]), ([6, 20], [3, 4]), ([9, 0], [1, 1])])
        );
        assert_eq!(kernel.unlinked, [10]);
        assert_eq!(kernel.made, [6]);
    }

    #[test]
    fn a_card_the_bond_is_taking_fails_its_run_until_the_bond_keeps_its_own_address() {
        // A bond taking a card gives it the bond's address -- eth1's, which
        // the bond keeps of eth1 -- opens it, and only then keeps the card's
        // own (`bond_enslave`, Linux 6.12). A run inside that window finds
        // no card by the socket and fails, so that systemd starts the unit
        // again (the module's restart); eth1's unit, run then, still finds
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
        assert_eq!(code, 1, "{journal}");
        assert!(
            journal.contains("no card is the socket 52:54:00:00:00:02"),
            "{journal}"
        );
        assert_eq!(kernel.entries, BTreeMap::new());
        assert_eq!(kernel.made, [] as [u32; 0]);
        let (code, journal) = carded("attach-card", "52:54:00:00:00:01", &context, &mut kernel);
        assert_eq!(code, 0, "{journal}");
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
        assert_eq!(code, 0, "{journal}");
        assert!(journal.contains("the bond's already"), "{journal}");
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
        assert_eq!(code, 0, "{journal}");
        assert!(
            journal.contains(
                "<5>atomos-ingress: the ingress program no longer judges the card \
                 52:54:00:00:00:02 for bond, guests"
            ),
            "{journal}"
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
        assert_eq!(code, 0, "{journal}");
        // Another network's entry there is no card's to take: it stays, and
        // the link's pin with it, until that network's unit is started.
        assert_eq!(gone.entries, BTreeMap::from([([6, 30], [3, 7])]));
        assert_eq!(gone.unlinked, [] as [u32; 0]);
        // And a card that is not there is judged for nothing.
        let (code, journal) = carded("attach-card", "52:54:00:00:00:02", &context, &mut gone);
        assert_eq!(code, 1);
        assert!(
            journal.contains(
                "<3>atomos-ingress: the ingress program does not judge the card \
                 52:54:00:00:00:02 for bond, guests: what the card takes in for them reaches its \
                 bond unjudged; the firewall still holds every rule: no card is the socket \
                 52:54:00:00:00:02"
            ),
            "{journal}"
        );
    }

    #[test]
    fn a_network_s_unit_leaves_what_a_card_s_unit_judges_on_a_card_its_bond_does_not_hold() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        // The bond's network told no socket: judged on the card it holds,
        // eth1 at 5. Its entry for eth2, at 6, which eth2's unit made, stays;
        // its entry under another VLAN on 5 and its entry at 9, which went,
        // go.
        let mut kernel = Stand {
            entries: BTreeMap::from([([6, 0], [1, 3]), ([5, 20], [1, 3]), ([9, 0], [1, 3])]),
            links: BTreeMap::from([(6, 6), (9, 0)]),
            ..Stand::default()
        };
        let (code, journal) = ran(&["attach", "3:bond=early"], &context, &mut kernel);
        assert_eq!(code, 0, "{journal}");
        assert_eq!(
            kernel.entries,
            BTreeMap::from([([5, 0], [1, 3]), ([6, 0], [1, 3])])
        );
        assert_eq!(kernel.unlinked, [9]);
        assert_eq!(kernel.made, [5]);
    }

    #[test]
    fn a_card_s_run_the_kernel_refuses_says_what_and_fails_its_unit() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        for refusing in ["entries", "remove", "enter", "linked", "link", "unlink"] {
            let mut kernel = Stand {
                entries: BTreeMap::from([([9, 0], [1, 3])]),
                links: BTreeMap::from([(9, 0), (6, 0)]),
                refusing: BTreeSet::from([refusing]),
                ..Stand::default()
            };
            let (code, journal) = carded("attach-card", "52:54:00:00:00:02", &context, &mut kernel);
            assert_eq!(code, 1, "{refusing}: {journal}");
            assert!(
                journal.contains(&format!("{refusing} refused")),
                "{journal}"
            );
        }
        for refusing in ["entries", "remove", "linked", "unlink"] {
            let mut kernel = Stand {
                entries: BTreeMap::from([([6, 0], [1, 3])]),
                links: BTreeMap::from([(6, 6)]),
                refusing: BTreeSet::from([refusing]),
                ..Stand::default()
            };
            let (code, journal) = carded("detach-card", "52:54:00:00:00:02", &context, &mut kernel);
            assert_eq!(code, 1, "{refusing}: {journal}");
            assert!(
                journal.contains(
                    "what the ingress program judged of bond, guests on the card \
                     52:54:00:00:00:02 is not taken away whole"
                ),
                "{journal}"
            );
        }
        // The pins' directory not there to lock.
        let mut elsewhere = context;
        elsewhere.pins = root.path().join("none");
        for verb in ["attach-card", "detach-card"] {
            let (code, journal) =
                carded(verb, "52:54:00:00:00:02", &elsewhere, &mut Stand::default());
            assert_eq!(code, 1, "{verb}");
            assert!(journal.contains("cannot be locked"), "{journal}");
        }
    }

    #[test]
    fn a_card_asked_wrongly_is_said_and_refused() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        let refused = |words: &[&str]| {
            let mut kernel = Stand::default();
            let (code, journal) = ran(words, &context, &mut kernel);
            assert_eq!(code, 2, "{words:?}: {journal}");
            assert!(kernel.entries.is_empty() && kernel.made.is_empty());
            journal
        };
        // No socket, or no network for it.
        for words in [&["attach-card"][..], &["detach-card", "52:54:00:00:00:02"]] {
            assert!(refused(words).contains(&Asked::Usage.to_string()));
        }
        // A socket no binding names.
        assert!(refused(&["attach-card", "eth2", ON_THE_BOND[0]]).contains("`eth2` is no socket"));
        // A network that does not arrive on the card.
        assert!(
            refused(&["attach-card", "52:54:00:00:00:02", "1:lan=early"])
                .contains("`1:lan=early` does not arrive on the card `52:54:00:00:00:02`")
        );
        // One network twice, by its number or by its interface.
        for twice in [
            "3:other+52:54:00:00:00:02=early",
            "5:bond+52:54:00:00:00:02=early",
        ] {
            assert!(
                refused(&["detach-card", "52:54:00:00:00:02", ON_THE_BOND[0], twice])
                    .contains(&format!("`{twice}` is given twice"))
            );
        }
        // An attachment that does not read.
        assert!(
            refused(&["attach-card", "52:54:00:00:00:02", "bond=early"])
                .contains("is no attachment")
        );
    }

    #[test]
    fn a_network_not_protected_says_why_and_fails_its_unit() {
        let root = tempfile::tempdir().expect("a directory");
        let context = machine(root.path());
        let (code, journal) = ran(&["attach", "1:gone=early"], &context, &mut Stand::default());
        assert_eq!(code, 1);
        assert!(
            journal.contains(
                "<3>atomos-ingress: the ingress program does not protect the network of gone, \
                 and its Kea does not serve it; the firewall still holds every rule: its \
                 interface gone is not there"
            ),
            "{journal}"
        );
        // Tagged, and a port of its own: on no port.
        let (code, journal) = ran(
            &["attach", "1:lan/30=early"],
            &context,
            &mut Stand::default(),
        );
        assert_eq!(code, 1);
        assert!(
            journal.contains("its interface lan is on no port"),
            "{journal}"
        );
        for refusing in ["entries", "enter", "remove", "linked", "link", "unlink"] {
            let mut kernel = Stand {
                entries: BTreeMap::from([([9, 0], [1, 1])]),
                links: BTreeMap::from([(9, 9), (3, 0)]),
                refusing: BTreeSet::from([refusing]),
                ..Stand::default()
            };
            let (code, journal) = ran(&["attach", "1:lan=early"], &context, &mut kernel);
            assert_eq!(code, 1, "{refusing}: {journal}");
            assert!(
                journal.contains(&format!("{refusing} refused")),
                "{journal}"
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
        assert!(journal.contains("cannot be locked"), "{journal}");
        // Its statement's place not there.
        std::fs::remove_dir(context.protected.join("lan")).expect("no runtime directory");
        let (code, journal) = ran(&["attach", "1:lan=early"], &context, &mut Stand::default());
        assert_eq!(code, 1);
        assert!(
            journal.contains("the statement that it is protected is not written"),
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
            assert_eq!(code, 1, "{refusing}: {journal}");
            assert!(journal.contains("is not taken away whole"), "{journal}");
        }
        let mut elsewhere = context;
        elsewhere.pins = root.path().join("none");
        let (code, journal) = ran(
            &["detach", "1:lan=early"],
            &elsewhere,
            &mut Stand::default(),
        );
        assert_eq!(code, 1);
        assert!(journal.contains("cannot be locked"), "{journal}");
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
            assert!(journal.contains(&Asked::Usage.to_string()), "{journal}");
        }
        let (code, journal) = ran(&["attach", "lan=early"], &context, &mut Stand::default());
        assert_eq!(code, 2);
        assert!(journal.contains("is no attachment"), "{journal}");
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
