// SPDX-License-Identifier: Apache-2.0

//! A network card of a test's own network namespace, waited for until a
//! frame sent out of it leaves it ([`transmitting`]); and the cards a test
//! makes there, down: a wire's two ends ([`wire`]) and a card of a kind
//! that needs nothing but its name ([`made`]); an address put on one
//! ([`addressed`]), one brought up ([`up`]), its MTU set ([`mtu`]), and
//! one renamed to any bytes ([`renamed`]).
//!
//! **Why a test waits.** A card up says `IFF_RUNNING` before it has a queue
//! its frames leave by. A wire's end (veth(4)) is made with its carrier on,
//! has it taken away, and gets it back once both ends are up; the kernel's
//! link watch, a worker of its own, then writes its operational state and
//! gives it the queue -- for the end brought up first once the worker
//! runs, which a loaded machine delays. Until then a frame sent out of it
//! is dropped, counted as the card's, and its send succeeds; and
//! `IFF_RUNNING` reads the unknown state the card is made in as running.
//! A test whose one packet went out in that moment failed for nothing,
//! now and then: how often is the machine's load's to say, not the test's.
//!
//! **How.** The test's thread joins the kernel's announcements of links
//! ([`atomos_netlink::route::LINK_ANNOUNCEMENTS`]) before it asks the card's
//! state, so that no change is missed between the two; it asks again after
//! each announcement, until the card transmits as the one rule of atomos
//! says ([`atomos_netlink::route::KernelLink::transmits`]): never polled,
//! never slept. The link watch writes the state and gives the queue under
//! the routing lock, and a reader may see the state before the queue is
//! given; so once the card transmits, one request that takes the routing
//! lock -- the card brought up, which it is -- is answered only after the
//! link watch let the lock go, and then the queue is the card's.
//!
//! **An address, too.** An address of IPv6 put on a card is there at once
//! -- a socket binds it -- but what is sent to it is delivered only once
//! the kernel's worker of address configuration made its local route, a
//! worker of every namespace of the machine that a loaded machine delays
//! as well; so [`addressed`] waits for the announcement of that route
//! (`crate::network_namespace`'s `Rtnetlink::addressed`).
//!
//! Everything here acts in the calling thread's network namespace and
//! needs `CAP_NET_ADMIN` there: a test that runs itself again as root of a
//! user and network namespace of its own, or a target whose `main` is
//! [`crate::network_namespace::administered`].

use std::io::{BufRead as _, BufReader, ErrorKind, Read as _, Seek as _, SeekFrom, Write as _};
use std::net::IpAddr;
use std::os::unix::process::CommandExt as _;
use std::process::{Child, Command, ExitStatus, Output, Stdio};

use atomos_netlink::route::{self, KernelLink, LINK_ANNOUNCEMENTS};
use atomos_syscall::fs::MemfdFlags;
use atomos_syscall_process::Errno;
use atomos_syscall_process::process::{Pid, Signal};
use netlink_packet_core::{DefaultNla, NLM_F_CREATE, NLM_F_EXCL};
use netlink_packet_route::address::{AddressAttribute, AddressHeaderFlags, AddressMessage};
use netlink_packet_route::link::{
    InfoData, InfoKind, InfoVeth, LinkAttribute, LinkInfo, LinkMessage,
};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};

use crate::network_namespace::{self, Rtnetlink};
use crate::timeout::Timeout;

/// How long a card is waited for: its link watch runs about a second after
/// its carrier at the latest where the routing lock is free, well within
/// the bound of an answer.
pub const WITHIN: Timeout = Timeout::Answer;

/// Why a card does not transmit, or was not made: the card, the step that
/// failed, and what the kernel said -- or, for a card that never came to
/// transmit, the state it was last seen in.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the card {card}: {step}: {why}")]
pub struct Error {
    /// The card's name.
    pub card: String,
    /// What was asked.
    pub step: String,
    /// What the kernel answered.
    pub why: String,
}

/// What turns a failure of `step` on `card` into an [`Error`].
fn failed<E: std::error::Error>(card: &str, step: &str) -> impl Fn(E) -> Error {
    let (card, step) = (card.to_owned(), step.to_owned());
    move |error| Error {
        card: card.clone(),
        step: step.clone(),
        why: atomos_error::said(&error),
    }
}

/// Waits until a frame sent out of the card `name` leaves it: the kernel
/// says it transmits ([`KernelLink::transmits`]), and the routing lock its
/// link watch held is let go. A card that already transmits is answered at
/// once, after the one request under the lock.
///
/// # Errors
///
/// [`Error`] where the announcements cannot be joined, the card is not
/// there, it does not transmit within [`WITHIN`] -- said with the state it
/// was last seen in --, or the request under the routing lock is refused.
pub fn transmitting(name: &str) -> Result<(), Error> {
    transmitting_within(name, WITHIN.duration())
}

/// [`transmitting`], waiting at most `within`.
///
/// # Errors
///
/// As [`transmitting`], the card not transmitting within `within`.
pub fn transmitting_within(name: &str, within: std::time::Duration) -> Result<(), Error> {
    let announced = network_namespace::announcements(LINK_ANNOUNCEMENTS)
        .map_err(failed(name, "the kernel's announcements of links joined"))?;
    let mut kernel = Rtnetlink::new().map_err(failed(name, "a route netlink socket"))?;
    let mut seen = None;
    // The card asked again after each announcement, whatever it says.
    let transmitting = network_namespace::heard_until(
        &announced,
        within,
        |_| {
            let card = asked(&mut kernel, name)?;
            let index = card.transmits().then_some(card.index);
            seen = Some(card);
            Ok(index)
        },
        failed(name, "the announcements waited for"),
    )?;
    let Some(index) = transmitting else {
        return Err(Error {
            card: name.to_owned(),
            step: format!("transmitting within {within:?}"),
            why: seen.as_ref().map_or_else(String::new, said),
        });
    };
    // The request under the routing lock: the card brought up, which it
    // is, answered once the link watch let the lock go.
    kernel
        .asked(
            RouteNetlinkMessage::SetLink(network_namespace::up(index)),
            0,
            drop,
        )
        .map_err(failed(name, "a request under the routing lock"))
}

/// The card `name`, as the kernel says it now.
///
/// # Errors
///
/// [`Error`] where no card of the name is there, or the kernel cannot be
/// asked.
pub fn observed(name: &str) -> Result<KernelLink, Error> {
    let mut kernel = Rtnetlink::new().map_err(failed(name, "a route netlink socket"))?;
    asked(&mut kernel, name)
}

/// The card `name`, as `kernel` says it now: an answer without it is the
/// refusal of a card not there (`ENODEV`).
fn asked(kernel: &mut Rtnetlink, name: &str) -> Result<KernelLink, Error> {
    let mut message = LinkMessage::default();
    message
        .attributes
        .push(LinkAttribute::IfName(name.to_owned()));
    let mut found = None;
    kernel
        .asked(RouteNetlinkMessage::GetLink(message), 0, |answer| {
            found = route::link_in(&answer).or(found.take());
        })
        .and_then(|()| found.ok_or_else(|| Errno::NODEV.into()))
        .map_err(failed(name, "its state asked"))
}

/// What `card` was last seen as: up or down, its carrier, its state.
fn said(card: &KernelLink) -> String {
    format!(
        "{}, its carrier {}, its operational state {:?}",
        if card.up { "up" } else { "down" },
        if card.carrier { "on" } else { "off" },
        card.state
    )
}

/// What a script run by [`scripted`] says, as a line of its own, to have
/// cards waited for: this word, then the cards' names, each after a space.
pub const ASKED: &str = "transmitting:";

/// `command` -- a script whose own network namespace is the calling
/// thread's -- run to its end, its standard output read line by line: a
/// line [`ASKED`] is answered, once each card it names transmits
/// ([`transmitting`]), with a line on the script's standard input, which
/// it reads before it sends out of them --
/// `echo 'transmitting: a x b'; read -r _` --; every other line is what it
/// said. So a test whose wires a script makes waits for them with the one
/// wait there is, never by a loop of the script's.
///
/// The script's standard output is read to its end: a program it leaves
/// running that holds it keeps the read waiting, so such a script is run
/// as the first process of a PID namespace of its own, whose end ends them.
///
/// # Errors
///
/// Where the script could not be started or read, or a card it named did
/// not come to transmit ([`Error`], said whole): the script is then ended
/// with every process of its group -- its own, which it is the first of --
/// and reaped.
pub fn scripted(command: &mut Command) -> Result<Output, std::io::Error> {
    // What the script says on its standard error, kept in memory of its own
    // until it ends: read then, with no reader beside the conversation.
    let mut complaints = std::fs::File::from(atomos_syscall::fs::memfd_create(
        "standard error",
        MemfdFlags::empty(),
    )?);
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(complaints.try_clone()?)
        .process_group(0)
        .spawn()?;
    let (status, stdout) = conversed(&mut child).inspect_err(|_| {
        // The script's group -- it and what it started -- ended whole, and
        // the script reaped: nothing it made outlives the failure.
        let _ = Pid::from_child(child.id())
            .map(|group| atomos_syscall_process::process::kill_process_group(group, Signal::KILL));
        let _ = child.wait();
    })?;
    let mut stderr = Vec::new();
    complaints.seek(SeekFrom::Start(0))?;
    complaints.read_to_end(&mut stderr)?;
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

/// How `child`, a script [`scripted`] started, ended, and what it said on
/// its standard output, each line [`ASKED`] answered once its cards
/// transmit.
fn conversed(child: &mut Child) -> Result<(ExitStatus, Vec<u8>), std::io::Error> {
    let mut answers = child.stdin.take().ok_or(ErrorKind::BrokenPipe)?;
    let said = child.stdout.take().ok_or(ErrorKind::BrokenPipe)?;
    let mut stdout = Vec::new();
    let mut lines = BufReader::new(said);
    let mut line = Vec::new();
    while lines.read_until(b'\n', &mut line)? > 0 {
        if let Some(cards) = line.strip_prefix(ASKED.as_bytes()) {
            let cards = String::from_utf8_lossy(cards).into_owned();
            cards
                .split_whitespace()
                .try_for_each(transmitting)
                .map_err(std::io::Error::other)?;
            answers.write_all(b"\n")?;
        } else {
            stdout.append(&mut line);
        }
        line.clear();
    }
    drop(answers);
    Ok((child.wait()?, stdout))
}

/// Two cards made in the calling thread's network namespace, the ends of
/// one wire (veth(4)), `one` and `other`, both down. The end brought [`up`]
/// second, when its peer already is, has its queue at once; the end
/// brought up first has it from the link watch ([`transmitting`]).
///
/// # Errors
///
/// [`Error`] where the kernel refused to make the wire: a name taken.
pub fn wire(one: &str, other: &str) -> Result<(), Error> {
    let mut peer = LinkMessage::default();
    peer.attributes
        .push(LinkAttribute::IfName(other.to_owned()));
    let information = vec![
        LinkInfo::Kind(InfoKind::Veth),
        LinkInfo::Data(InfoData::Veth(InfoVeth::Peer(peer))),
    ];
    created(one, information, Vec::new())
}

/// A card of `kind` -- one that needs nothing but its name: a dummy card,
/// a `WireGuard` card, a wire's end whose peer the kernel names -- made
/// down in the calling thread's network namespace under `name`.
///
/// # Errors
///
/// [`Error`] where the kernel refused to make it: a name taken, or a kind
/// whose module the kernel has not loaded and cannot load (`EOPNOTSUPP`).
pub fn made(name: &str, kind: InfoKind) -> Result<(), Error> {
    created(name, vec![LinkInfo::Kind(kind)], Vec::new())
}

/// A card of `information` (`IFLA_LINKINFO`) made over the card `lower`
/// -- a VLAN device, a macvlan link -- down in the calling thread's
/// network namespace under `name`.
///
/// # Errors
///
/// [`Error`] where `lower` is not there, or the kernel refused to make the
/// card: a name taken, information its kind does not take.
pub fn made_over(name: &str, lower: &str, information: Vec<LinkInfo>) -> Result<(), Error> {
    let lower = observed(lower)?;
    created(name, information, vec![LinkAttribute::Link(lower.index)])
}

/// The card `member` made a port of the card `controller` -- a bridge's
/// port, a bond's member, which is down while it joins.
///
/// # Errors
///
/// [`Error`] where either card is not there, or the kernel refused.
pub fn attached(member: &str, controller: &str) -> Result<(), Error> {
    let mut kernel = Rtnetlink::new().map_err(failed(member, "a route netlink socket"))?;
    let card = asked(&mut kernel, member)?;
    let controlling = asked(&mut kernel, controller)?;
    let mut message = LinkMessage::default();
    message.header.index = card.index;
    message
        .attributes
        .push(LinkAttribute::Controller(controlling.index));
    kernel
        .asked(RouteNetlinkMessage::SetLink(message), 0, drop)
        .map_err(failed(member, &format!("made a port of {controller}")))
}

/// The card `name`'s MTU set to `mtu`: a change of the card that the
/// kernel announces, and nothing else of it changed.
///
/// # Errors
///
/// [`Error`] where no card of the name is there, or the kernel refused the
/// MTU: one past what the card carries.
pub fn mtu(name: &str, mtu: u32) -> Result<(), Error> {
    let mut kernel = Rtnetlink::new().map_err(failed(name, "a route netlink socket"))?;
    let card = asked(&mut kernel, name)?;
    let mut message = LinkMessage::default();
    message.header.index = card.index;
    message.attributes.push(LinkAttribute::Mtu(mtu));
    kernel
        .asked(RouteNetlinkMessage::SetLink(message), 0, drop)
        .map_err(failed(name, &format!("its MTU set to {mtu}")))
}

/// `IFLA_IFNAME` (`linux/if_link.h`): the attribute a card's name is
/// given in.
const NAME_ATTRIBUTE: u16 = 3;

/// The card whose index is `index` renamed to `name`: the bytes handed to
/// the kernel as they are, a NUL after them (`IFLA_IFNAME`), whatever they
/// are -- so that an oracle test asks the kernel of a name a reader
/// refuses as well, a byte no text has among them.
///
/// # Errors
///
/// What the kernel answered: `EINVAL` for a name it refuses, `EEXIST` for
/// one another card of the namespace has, `ENODEV` for no card of the
/// index.
pub fn renamed(index: u32, name: &[u8]) -> Result<(), std::io::Error> {
    let mut kernel = Rtnetlink::new()?;
    let mut message = LinkMessage::default();
    message.header.index = index;
    let mut value = name.to_vec();
    value.push(0);
    message
        .attributes
        .push(LinkAttribute::Other(DefaultNla::new(NAME_ATTRIBUTE, value)));
    kernel.asked(RouteNetlinkMessage::SetLink(message), 0, drop)
}

/// The card `name` brought up.
///
/// # Errors
///
/// [`Error`] where no card of the name is there, or the kernel refused.
pub fn up(name: &str) -> Result<(), Error> {
    let mut kernel = Rtnetlink::new().map_err(failed(name, "a route netlink socket"))?;
    let card = asked(&mut kernel, name)?;
    kernel
        .asked(
            RouteNetlinkMessage::SetLink(network_namespace::up(card.index)),
            0,
            drop,
        )
        .map_err(failed(name, "brought up"))
}

/// `address` with its prefix of `length` bits put on the card `name`, and
/// waited for until what is sent to it is delivered here -- until the
/// kernel announces its local route --: one of IPv6 without duplicate
/// detection, a card of a test's own having no other holder to find.
///
/// # Errors
///
/// [`Error`] where no card of the name is there, the kernel refused the
/// address -- one there already, a length past the family's --, or its
/// local route was not announced within [`WITHIN`] (`TimedOut`).
pub fn addressed(name: &str, address: IpAddr, length: u8) -> Result<(), Error> {
    let mut kernel = Rtnetlink::new().map_err(failed(name, "a route netlink socket"))?;
    let card = asked(&mut kernel, name)?;
    let mut message = AddressMessage::default();
    message.header.index = card.index;
    message.header.prefix_len = length;
    message.header.family = match address {
        IpAddr::V4(_) => AddressFamily::Inet,
        IpAddr::V6(_) => {
            message.header.flags = AddressHeaderFlags::Nodad;
            AddressFamily::Inet6
        }
    };
    message.attributes.push(AddressAttribute::Local(address));
    message.attributes.push(AddressAttribute::Address(address));
    kernel
        .addressed(address, message)
        .map_err(failed(name, &format!("{address}/{length} put on it")))
}

/// The card `name` made with `information` (`IFLA_LINKINFO`) and the
/// attributes `beside` it, refused where one of the name is there.
fn created(
    name: &str,
    information: Vec<LinkInfo>,
    beside: Vec<LinkAttribute>,
) -> Result<(), Error> {
    let mut kernel = Rtnetlink::new().map_err(failed(name, "a route netlink socket"))?;
    let mut message = LinkMessage::default();
    message
        .attributes
        .push(LinkAttribute::IfName(name.to_owned()));
    message
        .attributes
        .push(LinkAttribute::LinkInfo(information));
    message.attributes.extend(beside);
    kernel
        .asked(
            RouteNetlinkMessage::NewLink(message),
            NLM_F_CREATE | NLM_F_EXCL,
            drop,
        )
        .map_err(failed(name, "made"))
}
