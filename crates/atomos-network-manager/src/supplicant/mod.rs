// SPDX-License-Identifier: Apache-2.0

//! `wpa_supplicant`, spoken to over a card's own control socket -- hostap
//! 2.12.2's per-interface datagram protocol (`ctrl_iface_unix.c`), never
//! `fi.w1.wpa_supplicant1` (decision 0243, point 1 as amended 2027-01-02):
//! the one way the Network Manager reaches the program that holds all of
//! Wi-Fi's cryptography (research atomos-network-manager, sections 4.4 and
//! 6; measurement 0539).
//!
//! - [`Supplicant`]: the requests atomos makes -- the interface's settings,
//!   scans, the one network block joined, what it holds of a BSS, its
//!   state and capabilities -- and the events it keeps.
//! - [`request`]: each request made of typed parts alone.
//! - [`answer`]: each answer read into a typed record.
//! - [`event`]: what the supplicant says unasked, read into typed events.
//! - [`elements`]: the information elements a BSS announces.
//! - [`network`]: the network block, made of typed parts alone.
//!
//! **Two sockets, made by the reconciler** ([`connect`]): each an
//! `AF_UNIX` datagram socket the kernel names (its autobind) and connects
//! to the card's control socket, one for requests and their answers, one
//! that asked for the events (`ATTACH`) -- so an answer and an event are
//! never taken for each other. Both are handed into the card's engine,
//! which makes no socket, connects nowhere and sends only on what it was
//! handed (the engines' pattern, roadmap M21.6).
//!
//! **Whom it hears is the kernel's to say.** A connected datagram socket
//! takes datagrams from its peer alone (`unix_may_send`): no other process
//! can hand the client an answer or an event, however it addresses it, so
//! no sender is checked and no name's owner followed.
//!
//! **The supplicant gone.** One that ends says `CTRL-EVENT-TERMINATING`;
//! one that crashes, or remakes its socket on a full queue of events, says
//! nothing, and the next request finds its socket gone (`ECONNREFUSED`):
//! both are [`Error::Gone`], after which the reconciler makes the sockets
//! anew once the card's supplicant is there again.
//!
//! **What it never asks.** No request names a path, an engine or a module
//! ([`request`]): nothing handed to `wpa_supplicant` can make it load code
//! (CVE-2024-5290's class).

pub mod answer;
pub mod elements;
pub mod event;
pub mod network;
pub mod request;

use std::convert::Infallible;
use std::io;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::time::Duration;

use atomos_event_loop::{EventLoop, Generic, PostAction};
use atomos_syscall::net::{self, AddressFamily, RecvFlags, SendFlags, SocketAddrUnix, SocketType};
use atomos_syscall_process::Errno;

use crate::supplicant::answer::{Bss, LONGEST_ANSWER, Reply, Status};
use crate::supplicant::event::Event;
use crate::supplicant::network::Block;
use crate::supplicant::request::{Capability, Mask, Request, Scan, Setting, Support, Which};

/// How old a BSS not seen again may be before it is forgotten, in seconds,
/// and after how many scans without it: NetworkManager's values.
pub const BSS_EXPIRY: (u32, u32) = (250, 2);

/// Where each card's supplicant keeps its control socket: a directory of
/// the card's beneath, the socket named for the card
/// (`atomos-wpa-supplicant@<card>.service`, decision 0243, point 9).
pub const CONTROL: &str = "/run/atomos-wpa-supplicant";

/// Why a request of the supplicant's failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A socket failed.
    #[error("the control socket failed")]
    Socket(#[source] io::Error),
    /// The wait for a datagram failed.
    #[error("the wait on the control socket failed")]
    Waiting(#[source] atomos_event_loop::Error),
    /// The supplicant is gone: its socket refuses what is sent to it, or it
    /// said it ends.
    #[error("wpa_supplicant is gone")]
    Gone,
    /// No answer came in time.
    #[error("wpa_supplicant did not answer {command} in time")]
    Unanswered {
        /// The request's command.
        command: &'static str,
    },
    /// The supplicant refused the request.
    #[error("wpa_supplicant refused {command}: {reply}")]
    Refused {
        /// The request's command.
        command: &'static str,
        /// What it said.
        reply: Reply,
    },
    /// An answer that cannot be read.
    #[error("wpa_supplicant's answer to {command} cannot be read")]
    Answer {
        /// The request's command.
        command: &'static str,
        /// Why.
        #[source]
        source: answer::Error,
    },
    /// A request that could not be made.
    #[error("a request of wpa_supplicant's could not be made")]
    Request(#[from] request::Error),
}

impl From<Errno> for Error {
    fn from(errno: Errno) -> Self {
        if errno == Errno::CONNREFUSED || errno == Errno::NOENT {
            Self::Gone
        } else {
            Self::Socket(errno.into())
        }
    }
}

/// A card's two sockets to its supplicant, each connected to its control
/// socket: one for requests, one for events.
#[derive(Debug)]
pub struct Sockets {
    /// Requests and their answers.
    pub requests: OwnedFd,
    /// The events, once it asked for them.
    pub events: OwnedFd,
}

/// The card's two sockets to the supplicant whose control socket is
/// `control`: each an `AF_UNIX` datagram socket the kernel names itself
/// (its autobind: an abstract name of the namespace it is made in, which
/// the supplicant answers to), connected to `control`, and closed when the
/// process executes a program. The reconciler's to call, which hands both
/// into the card's engine.
///
/// # Errors
///
/// [`Error::Gone`] where no supplicant is there, [`Error::Socket`] for any
/// other refusal -- `EACCES` for a caller not in its socket's group.
pub fn connect(control: &Path) -> Result<Sockets, Error> {
    let address = SocketAddrUnix::new(control)?;
    Ok(Sockets {
        requests: connected(&address)?,
        events: connected(&address)?,
    })
}

/// A datagram socket connected to `address`, then named by the kernel:
/// connected first, so that from the moment it has a name nobody but its
/// peer can send to it.
fn connected(address: &SocketAddrUnix) -> Result<OwnedFd, Error> {
    let socket = net::socket(AddressFamily::UNIX, SocketType::DGRAM, None)?;
    net::connect(&socket, address)?;
    net::bind(&socket, &SocketAddrUnix::autobind())?;
    Ok(socket)
}

/// The control socket of the card `card`'s supplicant.
#[must_use]
pub fn control(card: &str) -> std::path::PathBuf {
    Path::new(CONTROL).join(card).join(card)
}

/// `wpa_supplicant`, on a card's two sockets to it.
#[derive(Debug)]
pub struct Supplicant {
    requests: OwnedFd,
    events: OwnedFd,
    /// What waits for an answer.
    answers: Waiting,
    /// What waits for an event.
    heard: Waiting,
    within: Duration,
    /// Whether a request went unanswered, whose answer may come yet.
    late: bool,
}

/// What waits for a datagram on one socket: atomos-event-loop's loop
/// (decision 0149) over a copy of that socket alone, so that an event
/// waiting to be read never wakes the wait for an answer.
#[derive(Debug)]
struct Waiting(EventLoop<bool>);

impl Waiting {
    /// The wait on `socket`.
    fn on(socket: &OwnedFd) -> Result<Self, Error> {
        let event_loop = EventLoop::new().map_err(Error::Waiting)?;
        let copy = socket.try_clone().map_err(Error::Socket)?;
        event_loop
            .handle()
            .insert_source(
                Generic::<OwnedFd, Infallible>::new(copy),
                |_, ready: &mut bool| {
                    *ready = true;
                    Ok(PostAction::Continue)
                },
            )
            .map_err(Error::Waiting)?;
        Ok(Self(event_loop))
    }

    /// Whether the socket has a datagram to read within `within`.
    fn within(&mut self, within: Duration) -> Result<bool, Error> {
        let mut ready = false;
        self.0
            .dispatch(Some(within), &mut ready)
            .map_err(Error::Waiting)?;
        Ok(ready)
    }
}

impl Supplicant {
    /// The supplicant on `sockets`, each request waited for `within`: the
    /// events asked for on their socket.
    ///
    /// # Errors
    ///
    /// [`Error`] where the supplicant refused or did not answer.
    pub fn new(sockets: Sockets, within: Duration) -> Result<Self, Error> {
        let Sockets { requests, events } = sockets;
        let mut supplicant = Self {
            answers: Waiting::on(&requests)?,
            heard: Waiting::on(&events)?,
            requests,
            events,
            within,
            late: false,
        };
        let answer = supplicant.ask_on(Socket::Events, &Request::Attach)?;
        done(&Request::Attach, &answer)?;
        Ok(supplicant)
    }

    /// The socket the events come on, for an event loop to wait on.
    #[must_use]
    pub fn events(&self) -> BorrowedFd<'_> {
        self.events.as_fd()
    }

    /// The interface given the settings every join needs: management frames
    /// protected where offered (`pmf 1`), BSSs kept as NetworkManager keeps
    /// them (`BSS_EXPIRE_AGE`, `BSS_EXPIRE_COUNT`), and each scan's probes
    /// sent from a random address of the driver's making
    /// (`MAC_RAND_SCAN`, the card's own address untouched). Never a random
    /// address of the supplicant's own before association (`mac_addr`,
    /// `preassoc_mac_addr`): it then sets one on the card itself before a
    /// scan and puts back the one it found at its start before it
    /// associates (`wpas_update_random_addr_disassoc`,
    /// `wpas_restore_permanent_mac_addr`). Whether each scan's address is
    /// random: a card whose driver cannot randomise them (the supplicant
    /// refuses `MAC_RAND_SCAN`) scans from the random address it holds
    /// between networks ([`crate::wifi::address::Custody`]). How SAE finds
    /// its password element is each join's ([`Supplicant::join`]).
    ///
    /// # Errors
    ///
    /// [`Error`] where the supplicant refused a setting other than the
    /// random scans.
    pub fn configure(&mut self) -> Result<bool, Error> {
        self.order(&Request::Set(Setting::ProtectedFrames))?;
        self.order(&Request::BssExpireAge(BSS_EXPIRY.0))?;
        self.order(&Request::BssExpireCount(BSS_EXPIRY.1))?;
        match self.order(&Request::RandomScanAddress) {
            Err(Error::Refused { .. }) => Ok(false),
            set => set.map(|()| true),
        }
    }

    /// What `STATUS` says of the interface.
    ///
    /// # Errors
    ///
    /// [`Error`] where the supplicant did not answer, or answered otherwise.
    pub fn status(&mut self) -> Result<Status, Error> {
        let request = Request::Status;
        let answer = self.ask(&request)?;
        answer::read_status(&answer).map_err(|source| unreadable(&request, source))
    }

    /// A scan, as `scan` asks.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] where the supplicant refused it -- a scan already
    /// running is [`Reply::Busy`].
    pub fn scan(&mut self, scan: &Scan) -> Result<(), Error> {
        self.order(&Request::Scan(scan))
    }

    /// The interface told to join `block` and nothing else: every network it
    /// held removed, SAE's password element found as the block asks, the
    /// block added, its fields set, and selected. The block's number.
    ///
    /// SAE's password element (`sae_pwe`, which the supplicant holds for the
    /// interface alone): by hashing to it alone where the block asks (1:
    /// H2E, IEEE 802.11-2020 section 12.4.4.2.3, whose time tells nothing,
    /// unlike the looping Dragonblood broke), else by either as the access
    /// point offers (2) -- its offer is its RSN extension element, which the
    /// four-way handshake proves, so it cannot be taken away unnoticed.
    ///
    /// # Errors
    ///
    /// [`Error`] where the supplicant refused a step.
    pub fn join(&mut self, block: &Block) -> Result<u32, Error> {
        self.leave()?;
        self.order(&Request::Set(if block.hash_to_element_only() {
            Setting::HashToElementAlone
        } else {
            Setting::HashToElementOrLooping
        }))?;
        let request = Request::AddNetwork;
        let answer = self.ask(&request)?;
        let id = answer::read_network(&answer)
            .map_err(|source| unreadable(&request, source))?
            .map_err(|reply| Error::Refused {
                command: request.command(),
                reply,
            })?;
        for field in block.fields()? {
            self.order(&Request::SetNetwork { id, field })?;
        }
        self.order(&Request::SelectNetwork(id))?;
        Ok(id)
    }

    /// The interface told to leave what it joined and to join nothing:
    /// every network removed.
    ///
    /// # Errors
    ///
    /// [`Error`] where the supplicant refused.
    pub fn leave(&mut self) -> Result<(), Error> {
        self.order(&Request::RemoveNetworks)
    }

    /// The record of the BSS `which` names, without its elements: `None`
    /// where the supplicant holds none -- one gone, or none after the last.
    ///
    /// # Errors
    ///
    /// [`Error`] where the supplicant did not answer, or answered otherwise.
    pub fn bss(&mut self, which: Which) -> Result<Option<Bss>, Error> {
        let request = Request::Bss {
            which,
            mask: Mask::Record,
        };
        let answer = self.ask(&request)?;
        answer::read_bss(&answer).map_err(|source| unreadable(&request, source))
    }

    /// The information elements of the BSS `id`, asked for alone: `None`
    /// where the answer is empty -- a BSS gone, or one whose elements do not
    /// fit in an answer, whose announcement is unreadable (decision 0243,
    /// point 1).
    ///
    /// # Errors
    ///
    /// [`Error`] where the supplicant did not answer, or answered otherwise.
    pub fn elements(&mut self, id: u32) -> Result<Option<Vec<u8>>, Error> {
        let request = Request::Bss {
            which: Which::Id(id),
            mask: Mask::Elements,
        };
        let answer = self.ask(&request)?;
        answer::read_elements(&answer).map_err(|source| unreadable(&request, source))
    }

    /// What the supplicant derived the card can do of `capability`, from
    /// its driver: its words.
    ///
    /// # Errors
    ///
    /// [`Error`] where the supplicant refused, or answered otherwise.
    pub fn capability(&mut self, capability: Capability) -> Result<Vec<String>, Error> {
        let request = Request::Capability(capability);
        let answer = self.ask(&request)?;
        refused(&request, &answer)?;
        answer::read_capability(&answer).map_err(|source| unreadable(&request, source))
    }

    /// Whether the supplicant derived the card can do `support`, from its
    /// driver.
    ///
    /// # Errors
    ///
    /// [`Error`] where the supplicant refused, or answered otherwise.
    pub fn supports(&mut self, support: Support) -> Result<bool, Error> {
        let request = Request::Supports(support);
        let answer = self.ask(&request)?;
        refused(&request, &answer)?;
        answer::read_supported(&answer).map_err(|source| unreadable(&request, source))
    }

    /// The next event that came, within `within`: `None` where none came in
    /// time.
    ///
    /// # Errors
    ///
    /// [`Error::Socket`] where the socket failed; a datagram that cannot
    /// be read is no error of the socket's, and is the [`event::Error`]
    /// inside the `Some`; `CTRL-EVENT-TERMINATING` is read as
    /// [`Event::Terminating`].
    pub fn receive(
        &mut self,
        within: Duration,
    ) -> Result<Option<Result<Option<Event>, event::Error>>, Error> {
        let Some(datagram) = self.next(Socket::Events, within)? else {
            return Ok(None);
        };
        Ok(Some(event::read(&datagram)))
    }

    /// `request`, whose answer is `OK`, made.
    fn order(&mut self, request: &Request<'_>) -> Result<(), Error> {
        let answer = self.ask(request)?;
        done(request, &answer)
    }

    /// `request` asked on the requests' socket: its answer.
    fn ask(&mut self, request: &Request<'_>) -> Result<Vec<u8>, Error> {
        self.ask_on(Socket::Requests, request)
    }

    /// `request` asked on `socket`: its answer, the next datagram that came
    /// there within the client's wait -- a `PONG` passed over, as no request
    /// but `PING` is answered so. After a request went unanswered, the
    /// supplicant is caught up with first ([`Supplicant::caught_up`]), so
    /// that no answer is taken for another's. A request the socket has no
    /// room for -- a supplicant that reads nothing any more -- is
    /// unanswered too, and never waited on.
    fn ask_on(&mut self, socket: Socket, request: &Request<'_>) -> Result<Vec<u8>, Error> {
        if socket == Socket::Requests && self.late {
            self.caught_up()?;
        }
        self.sent(socket, request)?;
        let answer = loop {
            match self.next(socket, self.within)? {
                Some(datagram) if datagram == answer::PONG => {}
                answer => break answer,
            }
        };
        self.late = answer.is_none() && socket == Socket::Requests;
        answer.ok_or(Error::Unanswered {
            command: request.command(),
        })
    }

    /// Every answer to an earlier request read and passed over: a `PING`
    /// sent, and what comes before the first `PONG` read as the earlier
    /// requests' answers -- the supplicant answers in order, however late.
    /// While the client is late it sends nothing but these `PING`s, one for
    /// each request, so that a supplicant gone is found by the next one's
    /// refusal ([`Error::Gone`]), as ever; what comes after the first
    /// `PONG` is the other `PING`s' `PONG`s alone, each passed over where it
    /// is read ([`Supplicant::ask_on`]). Any `PONG` will do: one the
    /// supplicant could not hand over -- the client's queue full, so that
    /// `sendto` failed and it dropped it -- is never waited for.
    fn caught_up(&mut self) -> Result<(), Error> {
        self.sent(Socket::Requests, &Request::Ping)?;
        loop {
            let answer = self
                .next(Socket::Requests, self.within)?
                .ok_or(Error::Unanswered {
                    command: Request::Ping.command(),
                })?;
            if answer == answer::PONG {
                self.late = false;
                return Ok(());
            }
        }
    }

    /// `request` sent on `socket`, never waiting for room: no room is the
    /// request unanswered.
    fn sent(&self, socket: Socket, request: &Request<'_>) -> Result<(), Error> {
        let text = request.text()?;
        match net::sendmsg(
            self.socket(socket),
            text.expose_secret(),
            &[],
            SendFlags::DONTWAIT,
        ) {
            Err(errno) if errno == Errno::AGAIN => Err(Error::Unanswered {
                command: request.command(),
            }),
            sent => sent.map(drop).map_err(Error::from),
        }
    }

    /// The next datagram on `socket`, within `within`: `None` where none
    /// came. One longer than any answer is read as cut, and refused by its
    /// reader.
    fn next(&mut self, socket: Socket, within: Duration) -> Result<Option<Vec<u8>>, Error> {
        if let Some(datagram) = self.take(socket)? {
            return Ok(Some(datagram));
        }
        let waiting = match socket {
            Socket::Requests => &mut self.answers,
            Socket::Events => &mut self.heard,
        };
        if !waiting.within(within)? {
            return Ok(None);
        }
        self.take(socket)
    }

    /// The datagram `socket` holds now, if any.
    fn take(&self, socket: Socket) -> Result<Option<Vec<u8>>, Error> {
        let mut buffer = vec![0_u8; LONGEST_ANSWER + 1];
        match net::recv(self.socket(socket), &mut buffer, RecvFlags::DONTWAIT) {
            Ok((length, _)) => {
                buffer.truncate(length);
                Ok(Some(buffer))
            }
            Err(errno) if errno == Errno::AGAIN => Ok(None),
            Err(errno) => Err(errno.into()),
        }
    }

    /// The descriptor of `socket`.
    fn socket(&self, socket: Socket) -> BorrowedFd<'_> {
        match socket {
            Socket::Requests => self.requests.as_fd(),
            Socket::Events => self.events.as_fd(),
        }
    }
}

/// Which of the two sockets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Socket {
    /// Requests and their answers.
    Requests,
    /// The events.
    Events,
}

/// `answer` read as `OK`, or the refusal it is.
fn done(request: &Request<'_>, answer: &[u8]) -> Result<(), Error> {
    match answer::read_reply(answer).map_err(|source| unreadable(request, source))? {
        Reply::Done => Ok(()),
        reply => Err(Error::Refused {
            command: request.command(),
            reply,
        }),
    }
}

/// `answer` to `request`, which answers with what it asks: a reply instead
/// -- `FAIL` for a capability the build has no word of -- is its refusal.
fn refused(request: &Request<'_>, answer: &[u8]) -> Result<(), Error> {
    match answer::read_reply(answer) {
        Ok(reply) => Err(Error::Refused {
            command: request.command(),
            reply,
        }),
        Err(_) => Ok(()),
    }
}

/// The error of an answer to `request` that cannot be read.
fn unreadable(request: &Request<'_>, source: answer::Error) -> Error {
    Error::Answer {
        command: request.command(),
        source,
    }
}
