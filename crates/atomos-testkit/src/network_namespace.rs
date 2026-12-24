// SPDX-License-Identifier: Apache-2.0

//! A network of a test process's own: the loopback alone, the world's
//! resolvers a configuration names stood in for on it, and no route to
//! anything else.
//!
//! **Why.** `atomos validate` asks each resolver a configuration names
//! whether it answers -- one query over TCP to port 53, atomos-config's
//! advisories -- and says a note where one does not. On the machine's own
//! network that is the internet: where Quad9 did not answer a build machine
//! within the probe's patience, a note stood in a transcript the
//! documentation shows, and the test of the transcripts failed by chance
//! (2026-12-23, in nine lanes' gates). A test reaches nothing beyond the machine
//! (CONTRIBUTING §5d rule 33). The probe is still to run as it runs for a
//! reader, and its answer is to be the same in every run: so the network
//! the test's programs ask is one the test holds whole, never a switch in
//! the program and never a filter on what it says.
//!
//! **What [`entered`] makes.** The calling process is given a user
//! namespace and a network namespace of its own, and in that network:
//!
//! - the loopback up, with each resolver's address on it beside
//!   `127.0.0.1` and `::1`, and each address the target names as the
//!   machine's own ([`run_holding`]) -- an address a machine holds on its
//!   card on a network, which a program binds and nothing else reaches;
//! - no other card and no route: a connection to any other address is
//!   refused by the kernel at once (`ENETUNREACH`), so a test that reaches
//!   past the machine fails where it does so, every time, and never waits
//!   on the world;
//! - at each resolver's address a stand-in on TCP port 53, a thread of the
//!   process: [`Resolver::Answering`] answers as a recursive resolver of the
//!   world answers ([`answer`]), [`Resolver::Silent`] takes the connection
//!   and never says a word -- the case a probe's patience is for.
//!
//! The process's user and group are mapped to themselves: a program the
//! test starts runs as the user it is, and with no capability, since the
//! kernel gives a program executed by any user but root none of the
//! namespace's. The process itself is given what a user namespace gives its
//! creator, and only over the namespace; it uses it to bring the loopback
//! up, put the addresses on it and bind port 53, and then gives every
//! capability up, before its first thread: a test's own process holds no
//! more than it would on the machine, and a refusal it expects -- a file
//! of mode 000 -- is still a refusal. A process run as root is mapped to
//! root and keeps root's; the tests run as a user, as every gate does.
//! In it the machine's other users and groups are nobody, as in the network
//! every test program of a gate runs in, one like this one made by the
//! gate's runner (`ci/test-programs.py`): a test that needs the machine's
//! own network or another user's files is no test for a target that enters
//! one.
//!
//! **What the kernel requires.** A process with more than one thread is
//! refused a user namespace (`unshare(2)`), and libtest's harness starts
//! its threads before any test runs. A target whose programs are to run
//! here is therefore `harness = false`, and [`run`] is its `main`: it enters
//! the network on the one thread there is, then hands libtest's arguments
//! and the target's tests to the harness of decision 0104, `libtest-mimic`.
//! Listing the tests (`--list`) enters nothing.
//!
//! **A network a test administers.** A target whose tests make cards and
//! wait for them ([`crate::card`]) needs what a user namespace gives its
//! creator over the network, `CAP_NET_ADMIN`, for as long as they run: its
//! `main` is [`administered`], which enters a network of the same kind --
//! the loopback up, nothing else -- and keeps it. It holds no resolver:
//! such a target asks nothing beyond its cards.

use std::io::{ErrorKind, Read as _, Write as _};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::process::ExitCode;
use std::str::FromStr as _;
use std::thread::JoinHandle;
use std::time::Duration;

use atomos_cryptography::tls::Uninterrupted;
use atomos_dns::message::{
    self, CLASS_IN, Data, Flag, Flags, Message, Question, RCODE_REFUSED, Record, TYPE_NS,
};
use atomos_dns::name::Name;
use atomos_netlink::{Answer, Heard, Requests};
use atomos_syscall::net::netlink::{self, SocketAddrNetlink};
use atomos_syscall::net::{AddressFamily as SocketFamily, RecvFlags, SocketType, Waiting};
use atomos_syscall_process::thread::UnshareFlags;
use libtest_mimic::{Arguments, Failed, Trial};
use netlink_packet_core::{NLM_F_ACK, NLM_F_CREATE, NLM_F_EXCL};
use netlink_packet_route::address::{AddressAttribute, AddressHeaderFlags, AddressMessage};
use netlink_packet_route::link::{LinkFlags, LinkMessage};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};

/// The port a resolver is asked on (RFC 1035, 4.2).
pub const PORT: u16 = 53;

/// How long an answering stand-in keeps a connection nobody asks on, as a
/// resolver closes one it keeps no longer (RFC 7766, 6.2.3).
const IDLE: Duration = Duration::from_secs(10);

/// The root's name servers, as every resolver of the world knows them
/// (the root zone's `NS` set, `a` to `m`).
const ROOT_SERVERS: [&str; 13] = [
    "a.root-servers.net.",
    "b.root-servers.net.",
    "c.root-servers.net.",
    "d.root-servers.net.",
    "e.root-servers.net.",
    "f.root-servers.net.",
    "g.root-servers.net.",
    "h.root-servers.net.",
    "i.root-servers.net.",
    "j.root-servers.net.",
    "k.root-servers.net.",
    "l.root-servers.net.",
    "m.root-servers.net.",
];

/// How long the root's name servers may be kept: the root zone's own.
const ROOT_TTL: u32 = 518_400;

/// A resolver the network holds, at its address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolver {
    /// It answers as a recursive resolver of the world does ([`answer`]).
    Answering(IpAddr),
    /// It takes a connection and never says a word, until the asker gives
    /// up and closes it.
    Silent(IpAddr),
}

impl Resolver {
    /// Its address.
    #[must_use]
    pub const fn address(self) -> IpAddr {
        match self {
            Self::Answering(address) | Self::Silent(address) => address,
        }
    }
}

/// Why the process has no network of its own: the step that failed, and
/// what the kernel said.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("no network of the process's own: {step}: {why}")]
pub struct Error {
    /// What was asked: the namespaces, a map of `/proc/self`, the loopback
    /// up, an address on it, port 53 at an address.
    pub step: String,
    /// What the kernel answered.
    pub why: String,
}

/// What turns a failure of `step` into an [`Error`].
fn failed<E: std::error::Error>(step: impl Into<String>) -> impl FnOnce(E) -> Error {
    let step = step.into();
    move |error| Error {
        step,
        why: atomos_error::said(&error),
    }
}

/// One test of a target [`run`] runs: its name, as libtest lists it, and its
/// body, which panics where it fails.
#[derive(Debug, Clone, Copy)]
pub struct Test {
    /// Its name.
    pub name: &'static str,
    /// What it does.
    pub body: fn(),
}

/// The `main` of a `harness = false` target whose `tests` run in a network
/// of their own with `resolvers` in it: libtest's arguments read, the
/// network [`entered`] -- unless the tests are only listed -- and the tests
/// run by the harness, each failing with the reason where the network could
/// not be made, never run on the machine's.
pub fn run(resolvers: &[Resolver], tests: &[Test]) -> ExitCode {
    run_holding(resolvers, &[], tests)
}

/// As [`run`], with `own` on the loopback too: addresses of the machine's
/// own, as a machine on a network holds its card's, which a test takes as
/// the machine's where no route out names one.
pub fn run_holding(resolvers: &[Resolver], own: &[IpAddr], tests: &[Test]) -> ExitCode {
    harnessed(tests, || entered(resolvers, own))
}

/// The `main` of a `harness = false` target whose `tests` make the cards
/// of a network of their own and administer them ([`crate::card`]): the
/// network [`administered`] -- unless the tests are only listed -- and the
/// tests run by the harness, each failing with the reason where the
/// network could not be made, never run on the machine's.
pub fn administered(tests: &[Test]) -> ExitCode {
    harnessed(tests, administering)
}

/// libtest's arguments read, the network `entered` -- unless the tests are
/// only listed -- and `tests` run by the harness of decision 0104.
fn harnessed(tests: &[Test], entered: impl FnOnce() -> Result<(), Error>) -> ExitCode {
    let arguments = Arguments::from_args();
    let entered = if arguments.list { Ok(()) } else { entered() };
    let trials = tests
        .iter()
        .map(|test| {
            let (entered, body) = (entered.clone(), test.body);
            Trial::test(test.name, move || {
                entered.map_err(|why| Failed::from(atomos_error::said(&why)))?;
                body();
                Ok(())
            })
        })
        .collect();
    libtest_mimic::run(&arguments, trials).exit_code()
}

/// The calling process, which has no other thread yet, given a user and a
/// network namespace of its own, the loopback up with `resolvers` and `own`
/// on it -- addresses of the machine's own, on which nothing listens --
/// and each resolver's stand-in listening on port 53 at its address.
///
/// # Errors
///
/// [`Error`] at the step that failed: the namespaces, for a process with
/// threads, before anything else is changed; the map of its user or group;
/// the loopback; an address on it -- one given twice among them -- port
/// 53 at it, or the capabilities given up.
pub fn entered(resolvers: &[Resolver], own: &[IpAddr]) -> Result<(), Error> {
    let (mut kernel, loopback) = loopback_up()?;
    for address in resolvers
        .iter()
        .map(|resolver| resolver.address())
        .chain(own.iter().copied())
    {
        kernel
            .asked(
                RouteNetlinkMessage::NewAddress(on_the_loopback(loopback, address)),
                NLM_F_CREATE | NLM_F_EXCL,
                drop,
            )
            .map_err(failed(format!("{address} on the loopback")))?;
    }
    let mut listening = Vec::with_capacity(resolvers.len());
    for &resolver in resolvers {
        let at = SocketAddr::new(resolver.address(), PORT);
        let listener = TcpListener::bind(at).map_err(failed(format!("{at} bound")))?;
        listening.push((listener, resolver));
    }
    // Every capability given up while this is the one thread, so that the
    // threads made below hold none either: accepting needs none.
    let none = atomos_syscall::thread::CapabilitySet::empty();
    atomos_syscall::thread::set_capabilities(atomos_syscall::thread::CapabilitySets {
        effective: none,
        permitted: none,
        inheritable: none,
    })
    .map_err(failed("its capabilities given up"))?;
    for (listener, resolver) in listening {
        std::thread::spawn(move || served(&listener, resolver));
    }
    Ok(())
}

/// The calling process, which has no other thread yet, given a user and a
/// network namespace of its own with the loopback up, keeping what the
/// user namespace gives its creator over them -- `CAP_NET_ADMIN` among it
/// --, so that its tests make cards there ([`crate::card`]) and bring them
/// up. Its user and group are mapped to themselves, as [`entered`] maps
/// them: a program it starts holds none of it.
///
/// # Errors
///
/// [`Error`] at the step that failed: the namespaces, for a process with
/// threads, before anything else is changed; the map of its user or group;
/// the loopback.
fn administering() -> Result<(), Error> {
    loopback_up().map(drop)
}

/// The calling process given a user and a network namespace of its own,
/// its user and group mapped to themselves, and the loopback brought up:
/// the kernel of the namespace, asked over route netlink, and the
/// loopback's index.
fn loopback_up() -> Result<(Rtnetlink, u32), Error> {
    let (user, group) = (
        atomos_syscall::process::geteuid().as_raw(),
        atomos_syscall::process::getegid().as_raw(),
    );
    atomos_syscall_process::thread::unshare(UnshareFlags::NEWUSER | UnshareFlags::NEWNET)
        .map_err(failed("a user and a network namespace"))?;
    for (file, written) in [
        ("/proc/self/setgroups", "deny".to_owned()),
        ("/proc/self/uid_map", format!("{user} {user} 1")),
        ("/proc/self/gid_map", format!("{group} {group} 1")),
    ] {
        std::fs::write(file, written).map_err(failed(file))?;
    }
    let mut kernel = Rtnetlink::new().map_err(failed("a route netlink socket"))?;
    let loopback = atomos_syscall::net::socket(SocketFamily::INET, SocketType::DGRAM, None)
        .and_then(|asking| atomos_syscall_process::netdevice::name_to_index(asking, "lo"))
        .map_err(failed("the loopback's index"))?;
    kernel
        .asked(RouteNetlinkMessage::SetLink(up(loopback)), 0, drop)
        .map_err(failed("the loopback up"))?;
    Ok((kernel, loopback))
}

/// The link `index` brought up: the loopback, or a card a test made.
pub(crate) fn up(index: u32) -> LinkMessage {
    let mut message = LinkMessage::default();
    message.header.index = index;
    message.header.flags = LinkFlags::Up;
    message.header.change_mask = LinkFlags::Up;
    message
}

/// `address` alone -- a prefix of its whole length -- on the loopback,
/// `index`: reached from the namespace, and routing nothing else there.
fn on_the_loopback(index: u32, address: IpAddr) -> AddressMessage {
    let mut message = AddressMessage::default();
    message.header.index = index;
    let (family, length) = match address {
        IpAddr::V4(_) => (AddressFamily::Inet, 32),
        IpAddr::V6(_) => {
            // Never a duplicate on a card of one: no detection to wait for.
            message.header.flags = AddressHeaderFlags::Nodad;
            (AddressFamily::Inet6, 128)
        }
    };
    message.header.family = family;
    message.header.prefix_len = length;
    message.attributes.push(AddressAttribute::Local(address));
    message.attributes.push(AddressAttribute::Address(address));
    message
}

/// The kernel of the calling thread's network namespace, asked over route
/// netlink (rtnetlink(7)), each request framed and its answer read by the
/// one netlink layer (decision 0312): the requests of this module and of
/// [`crate::card`].
pub(crate) struct Rtnetlink {
    socket: std::os::fd::OwnedFd,
    requests: Requests,
}

impl Rtnetlink {
    /// A route netlink socket of the calling thread's network namespace.
    pub(crate) fn new() -> Result<Self, std::io::Error> {
        let socket = netlink::socket(netlink::ROUTE, Waiting::Blocks)?;
        Ok(Self {
            socket,
            requests: Requests::default(),
        })
    }

    /// `message` asked of the kernel with `flags` and `NLM_F_ACK`, each
    /// message of its answer handed to `each`, and its acknowledgement
    /// waited for. The kernel answers a request within the `sendto` that
    /// sends it (`netlink_unicast` runs its handler in the sender's
    /// context), so no receive waits for more than the kernel queued.
    pub(crate) fn asked(
        &mut self,
        message: RouteNetlinkMessage,
        flags: u16,
        mut each: impl FnMut(RouteNetlinkMessage),
    ) -> Result<(), std::io::Error> {
        let request = self.requests.framed(message, NLM_F_ACK | flags);
        atomos_syscall::net::sendto(&self.socket, request.bytes(), &SocketAddrNetlink::new(0, 0))?;
        // The acknowledgement, or the error that stands for it; anything
        // of no request of this socket's is passed over.
        let mut answer = request.answer();
        let mut heard = vec![0; 16 * 1024];
        loop {
            let (size, _) =
                atomos_syscall::net::recv(&self.socket, &mut heard, RecvFlags::empty())?;
            if acknowledged(&mut answer, &heard[..size], &mut each)? {
                return Ok(());
            }
        }
    }
}

/// Whether `heard` ends `answer` with the kernel's acknowledgement, each
/// message of the answer before it handed to `each`: `false` where it says
/// nothing of its end, which is waited on past.
///
/// # Errors
///
/// The kernel's refusal, an answer that cannot be read, or the end of a
/// dump, which no request of this socket's asks for.
fn acknowledged(
    answer: &mut Answer,
    heard: &[u8],
    each: impl FnMut(RouteNetlinkMessage),
) -> Result<bool, std::io::Error> {
    match answer
        .read::<RouteNetlinkMessage>(heard, each)
        .map_err(std::io::Error::from)?
    {
        Heard::Acknowledged => Ok(true),
        Heard::Continues => Ok(false),
        Heard::Dumped => Err(std::io::Error::other(
            "the end of a dump, where an acknowledgement was asked for",
        )),
    }
}

/// Each connection `listener` takes, served as `resolver` serves one, for
/// as long as the process lives.
fn served(listener: &TcpListener, resolver: Resolver) -> ! {
    loop {
        taken(listener.accept(), resolver);
    }
}

/// What `accept(2)` handed over, served as `resolver` serves one on a
/// thread of its own. An error is no connection, and the next is waited
/// for: Linux passes a connection's own network error on as `accept`'s,
/// for it to be tried again (accept(2), "Error handling").
fn taken(
    accepted: Result<(TcpStream, SocketAddr), std::io::Error>,
    resolver: Resolver,
) -> Option<JoinHandle<Result<(), std::io::Error>>> {
    let (connection, _) = accepted.ok()?;
    Some(std::thread::spawn(move || match resolver {
        Resolver::Answering(_) => answered(connection),
        Resolver::Silent(_) => held(connection),
    }))
}

/// A connection held without a word until the asker closes it: what it
/// sends is read and dropped.
fn held(mut connection: TcpStream) -> Result<(), std::io::Error> {
    std::io::copy(&mut connection, &mut std::io::sink()).map(drop)
}

/// Each query on `connection` answered in the order it came, each after
/// its length (RFC 1035, 4.2.2), until the asker closes the connection,
/// sends what is no query, or says nothing for [`IDLE`].
fn answered(connection: TcpStream) -> Result<(), std::io::Error> {
    let mut connection = Uninterrupted::new(connection, IDLE);
    loop {
        let mut length = [0_u8; 2];
        connection.read_exact(&mut length)?;
        let mut query = vec![0; usize::from(u16::from_be_bytes(length))];
        connection.read_exact(&mut query)?;
        let reply = answer(&query).ok_or(ErrorKind::InvalidData)?;
        let framed = u16::try_from(reply.len()).map_err(std::io::Error::other)?;
        connection.write_all(&framed.to_be_bytes())?;
        connection.write_all(&reply)?;
    }
}

/// What a recursive resolver of the world answers `query` with, as far as a
/// stand-in knows the world: the root's name servers, asked for -- the one
/// question every resolver answers from what it holds -- and any other
/// question refused (`REFUSED`), never a guess that would pass a claim the
/// world fails. A response, or what is no message, is not answered.
#[must_use]
pub fn answer(query: &[u8]) -> Option<Vec<u8>> {
    let query = message::read(query).ok()?;
    if query.flags.has(Flag::Response) {
        return None;
    }
    let flags = Flags::default()
        .with(Flag::Response, true)
        .with_opcode(query.flags.opcode())
        .with(
            Flag::RecursionDesired,
            query.flags.has(Flag::RecursionDesired),
        )
        .with(Flag::RecursionAvailable, true);
    let roots = Question {
        name: Name::root(),
        kind: TYPE_NS,
        class: CLASS_IN,
    };
    let known = query.flags.opcode() == message::OPCODE_QUERY && query.questions == [roots];
    let answers = if known {
        ROOT_SERVERS
            .iter()
            .filter_map(|server| Name::from_str(server).ok())
            .map(|server| Record {
                name: Name::root(),
                class: CLASS_IN,
                ttl: ROOT_TTL,
                data: Data::NameServer(server),
            })
            .collect()
    } else {
        Vec::new()
    };
    Message {
        id: query.id,
        flags: if known {
            flags
        } else {
            flags.with_rcode(RCODE_REFUSED)
        },
        questions: query.questions,
        answers,
        ..Message::default()
    }
    .bytes()
    .ok()
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use atomos_dns::message::{
        self, CLASS_IN, Data, Flag, Flags, Message, OPCODE_UPDATE, Question, RCODE_NOERROR,
        RCODE_REFUSED, TYPE_A, TYPE_NS,
    };
    use atomos_dns::name::Name;
    use atomos_netlink::Requests;
    use netlink_packet_core::{
        DoneMessage, ErrorMessage, NLM_F_ACK, NetlinkHeader, NetlinkMessage, NetlinkPayload,
    };
    use netlink_packet_route::address::{AddressAttribute, AddressHeaderFlags};
    use netlink_packet_route::link::{LinkFlags, LinkMessage};
    use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};

    use super::{
        Error, ROOT_SERVERS, Resolver, Rtnetlink, acknowledged, answer, entered, on_the_loopback,
        taken, up,
    };

    /// A query for `name`'s records of `kind`, with recursion desired.
    fn query(name: Name, kind: u16) -> Message {
        Message {
            id: 0xa705,
            flags: Flags::default().with(Flag::RecursionDesired, true),
            questions: vec![Question {
                name,
                kind,
                class: CLASS_IN,
            }],
            ..Message::default()
        }
    }

    #[test]
    fn the_root_s_name_servers_are_answered_as_a_resolver_of_the_world_answers_them() {
        let asked = query(Name::root(), TYPE_NS);
        let said = message::read(&answer(&asked.bytes().expect("a query")).expect("an answer"))
            .expect("a message");
        assert_eq!(said.id, asked.id, "the identifier echoed");
        assert!(said.flags.has(Flag::Response));
        assert!(said.flags.has(Flag::RecursionDesired), "the wish echoed");
        assert!(said.flags.has(Flag::RecursionAvailable));
        assert_eq!(said.flags.rcode(), RCODE_NOERROR);
        assert_eq!(said.questions, asked.questions, "the question echoed");
        let servers: Vec<Name> = said
            .answers
            .iter()
            .map(|record| {
                assert_eq!(record.name, Name::root(), "{record:?}");
                match &record.data {
                    Data::NameServer(server) => server.clone(),
                    other => panic!("no name server: {other:?}"),
                }
            })
            .collect();
        let known: Vec<Name> = ROOT_SERVERS
            .iter()
            .map(|server| server.parse().expect("a name"))
            .collect();
        assert_eq!(servers, known, "a. to m.root-servers.net, in order");
    }

    #[test]
    fn any_other_question_is_refused_and_never_guessed() {
        let name: Name = "example.org.".parse().expect("a name");
        for asked in [
            query(name.clone(), TYPE_A),
            query(Name::root(), TYPE_A),
            Message {
                flags: Flags::default().with_opcode(OPCODE_UPDATE),
                ..query(Name::root(), TYPE_NS)
            },
            Message {
                questions: Vec::new(),
                ..query(name, TYPE_A)
            },
        ] {
            let said = message::read(&answer(&asked.bytes().expect("a query")).expect("an answer"))
                .expect("a message");
            assert_eq!(said.flags.rcode(), RCODE_REFUSED, "{asked:?}");
            assert!(said.answers.is_empty(), "{said:?}");
            assert_eq!(said.questions, asked.questions);
            assert_eq!(
                said.flags.has(Flag::RecursionDesired),
                asked.flags.has(Flag::RecursionDesired),
                "the wish echoed, whatever it was"
            );
        }
    }

    #[test]
    fn a_response_or_what_is_no_message_is_not_answered() {
        let response = Message {
            flags: Flags::default().with(Flag::Response, true),
            ..query(Name::root(), TYPE_NS)
        };
        assert_eq!(answer(&response.bytes().expect("a response")), None);
        assert_eq!(answer(&[0xa7, 0x05, 0x01]), None, "cut short");
    }

    #[test]
    fn the_loopback_is_brought_up_and_each_address_put_on_it_alone() {
        let raised = up(1);
        assert_eq!(raised.header.index, 1);
        assert_eq!(raised.header.flags, LinkFlags::Up);
        assert_eq!(raised.header.change_mask, LinkFlags::Up, "that flag alone");

        let four = IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9));
        let message = on_the_loopback(1, four);
        assert_eq!(
            (message.header.family, message.header.prefix_len),
            (AddressFamily::Inet, 32)
        );
        assert_eq!(
            message.attributes,
            [
                AddressAttribute::Local(four),
                AddressAttribute::Address(four)
            ]
        );
        let six = IpAddr::V6(Ipv6Addr::new(0x2620, 0xfe, 0, 0, 0, 0, 0, 0xfe));
        let message = on_the_loopback(1, six);
        assert_eq!(
            (message.header.family, message.header.prefix_len),
            (AddressFamily::Inet6, 128)
        );
        assert_eq!(message.header.flags, AddressHeaderFlags::Nodad);
    }

    /// What the kernel answers request `sequence` with: `payload`.
    fn answered(sequence: u32, payload: NetlinkPayload<RouteNetlinkMessage>) -> Vec<u8> {
        let mut header = NetlinkHeader::default();
        header.sequence_number = sequence;
        let mut packet = NetlinkMessage::<RouteNetlinkMessage>::new(header, payload);
        packet.finalize();
        let mut bytes = vec![0; packet.buffer_len()];
        packet.serialize(&mut bytes);
        bytes
    }

    /// The kernel's error message with `code`, nought for an
    /// acknowledgement.
    fn error(code: i32) -> NetlinkPayload<RouteNetlinkMessage> {
        let mut error = ErrorMessage::default();
        error.code = std::num::NonZeroI32::new(code);
        NetlinkPayload::Error(error)
    }

    #[test]
    fn the_kernel_s_acknowledgement_of_the_request_is_its_yes_and_anything_else_a_no() {
        let mut requests = Requests::default();
        let first = requests.framed(RouteNetlinkMessage::SetLink(up(1)), NLM_F_ACK);
        let second = requests.framed(RouteNetlinkMessage::SetLink(up(1)), NLM_F_ACK);
        assert!(
            acknowledged(
                &mut second.answer(),
                &answered(second.sequence(), error(0)),
                drop
            )
            .expect("read")
        );
        let refused = acknowledged(
            &mut second.answer(),
            &answered(second.sequence(), error(-17)),
            drop,
        )
        .expect_err("refused");
        assert_eq!(
            refused.raw_os_error(),
            Some(17),
            "EEXIST, the address there"
        );
        assert!(
            !acknowledged(
                &mut second.answer(),
                &answered(first.sequence(), error(0)),
                drop
            )
            .expect("passed over"),
            "another request's answer says nothing of this one's"
        );
        let undecodable =
            acknowledged(&mut second.answer(), &[1, 2, 3], drop).expect_err("no message");
        assert_eq!(
            atomos_error::said(&undecodable),
            "the kernel's answer cannot be read as netlink messages of its family"
        );
        let dumped = acknowledged(
            &mut second.answer(),
            &answered(
                second.sequence(),
                NetlinkPayload::Done(DoneMessage::default()),
            ),
            drop,
        )
        .expect_err("a dump's end");
        assert_eq!(
            dumped.to_string(),
            "the end of a dump, where an acknowledgement was asked for"
        );
    }

    #[test]
    fn what_the_kernel_answers_before_its_acknowledgement_is_waited_past() {
        // A request the kernel answers with a message of its own and then,
        // as NLM_F_ACK asks, its acknowledgement: the loopback's link, asked
        // of the namespace the test runs in, where the loopback is always
        // the first interface (rtnetlink(7)).
        let mut kernel = Rtnetlink::new().expect("a route netlink socket");
        let loopback = || {
            let mut asked = LinkMessage::default();
            asked.header.index = 1;
            RouteNetlinkMessage::GetLink(asked)
        };
        kernel
            .asked(loopback(), 0, drop)
            .expect("acknowledged after the link");
        // Nothing of the first answer is left for the next request's.
        kernel
            .asked(loopback(), 0, drop)
            .expect("acknowledged again");
    }

    #[test]
    fn an_error_accept_passes_on_is_no_connection_and_serves_nothing() {
        let refused = std::io::Error::from(std::io::ErrorKind::ConnectionAborted);
        let silent = Resolver::Silent(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)));
        assert!(taken(Err(refused), silent).is_none());
    }

    #[test]
    fn a_process_with_threads_is_given_no_network_and_says_why() {
        // libtest's harness runs this test on a thread of its own.
        let made = entered(
            &[Resolver::Silent(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 53)))],
            &[],
        );
        assert!(
            matches!(
                &made,
                Err(Error { step, why })
                    if step == "a user and a network namespace" && why.contains("Invalid argument")
            ),
            "{made:?}"
        );
        assert_eq!(
            made.map_err(|error| error.to_string()),
            Err(
                "no network of the process's own: a user and a network namespace: Invalid \
                 argument (os error 22)"
                    .to_owned()
            )
        );
    }
}
