// SPDX-License-Identifier: Apache-2.0

//! A client kept apart reaching the machine (`reached-apart`, Q-492): this
//! daemon again inside a network's namespace, as `reach-apart`, a client of
//! the prober's own that connects to the machine's address there by way of
//! each hardware address that answers for it, sends a line, and is held
//! only where every path proves the line reached the machine.
//!
//! **Each answer for the machine's address.** A client takes one answer to
//! its question for a neighbour: Linux the first within `locktime`, Windows
//! and macOS the latest. A provider that answers for the machine's address
//! (`proxy_arp_pvlan`) answers after a random delay below its `proxy_delay`,
//! 0.8 s unless set otherwise, mostly after the machine and now and then
//! before it, so that which answer a client takes is a race: a client that
//! took the latest answer went straight to the machine in 2 and in 1 of 50
//! askings of two such cases in namespaces (2026-12-31, the oracle of
//! `tests/reaching.rs` before this). So every hardware address that answers
//! within arping's own deadline -- two questions a second apart, past a
//! proxy's delay as it is by default, and only by chance past one set longer
//! than two seconds (below) -- is asked in turn, the neighbour pinned to it
//! for the while (`nud permanent`): the claim meets the provider every time
//! it answers, never by chance. That deadline is the step's one wait, a
//! window for answers that may not come, which no event ends
//! ([`ASKED_FOR`]); no pause is left, and the prober forgets every pin again
//! once this program ended, however it ended ([`super::crossing`]).
//!
//! **What proves a path.** The machine's kernel acknowledging the line.
//! The client holds its acknowledgement of the handshake back
//! (`TCP_QUICKACK` 0, [`sockopt::set_tcp_quickack`]) and sends the line at
//! once, so that the line rides the handshake's last segment: the
//! machine's kernel has it, and acknowledges it at once as a connection's
//! first data (`tcp_event_data_recv`), before any program there can accept
//! the connection -- whatever the program then does, answer and close
//! without reading among it, nothing of its habit reaches the verdict. Its
//! acknowledgement is waited for as an event, not sampled: the kernel
//! reports it on the socket's error queue (`SOF_TIMESTAMPING_TX_ACK`),
//! which the event loop is told of as the socket's failure (`EPOLLERR`,
//! [`Generic::hang_up`]), and at that event, at the connection's end or at
//! the deadline, the kernel's own count is read (`tcpi_bytes_acked`,
//! [`sockopt::tcp_info`]). Beside it, a packet socket
//! sees what the machine sent on the connection's four addresses and ports
//! as it reached the wire ([`super::forged::packet_receiver`]): a segment
//! whose acknowledgement number covers the line -- a reset's among them,
//! whose acknowledgement the client's own stack never takes (RFC 9293
//! section 3.10.7.4) -- proves it as well, in the case the machine's kernel
//! sent no acknowledgement before its program reset the connection.
//!
//! **What is no proof.** A reset alone: a provider or a firewall rejects with
//! one, in reply to the line, its acknowledgement flag clear (RFC 9293
//! section 3.10.7.1, `nf_send_reset`). Nothing by the deadline: what a client
//! meets whose packets go one way through a provider that answered for the
//! machine and come back past it, whose tracking drops what follows the
//! handshake. A security claim never holds by default (Q-643). A connection
//! not made is said by what it met: a handshake turned away -- a reset, an
//! ICMP error -- refused, and one nobody answered, or an address nobody
//! answers for, silent, the outcomes a breaker that rejects or drops the port
//! plants (M3.226).
//!
//! **What the proof takes on trust.** That what speaks TCP from the
//! machine's address and port is the machine: a box on the path that
//! answered for the machine -- acknowledged the line in its name, or reset
//! the connection with an acknowledgement of it, which a conformant rejecter
//! never does (RFC 9293 section 3.10.7.1; Linux's `nf_send_reset`
//! acknowledges only a segment that acknowledged nothing) -- would be the
//! machine to the kernel's count and to the wire alike, as it would be to
//! any client. And that a provider which answers for the machine is heard
//! within arping's deadline. It answers each question after a random wait
//! below its `proxy_delay`, and the first question goes at once, two seconds
//! heard in all: a delay of two seconds or less is heard every time, and one
//! set longer only by chance, its path asked on some askings and not on
//! others, so that the verdict may differ between askings -- failed where
//! its answer was heard, held where it was not, though a client that took
//! its late answer, as Windows and macOS take the latest, would be dropped
//! after its handshake.
//!
//! **A connection asked again.** Where the client's acknowledgement of the
//! handshake went alone -- the process held up past the kernel's longest
//! delay, 200 ms, before it sent -- the line came after the handshake and
//! may meet a program that has closed already, which says nothing of the
//! path: such a connection that earned no proof is asked again, a new one,
//! [`ASKED_AT_MOST`] in all. The kernel's count of the segments sent says
//! which it was (`tcpi_segs_out`).

use std::convert::Infallible;
use std::net::SocketAddrV4;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_event_loop::{EventLoop, Generic, Interest, PostAction};
use atomos_syscall::net::sockopt::{self, TcpInfo, TcpState, Timestamping};
use atomos_syscall::net::{AddressFamily, RecvFlags, SocketType, Waiting};
use atomos_syscall_process::Errno;
use atomos_testd::segment::{self, Segment};

use super::crossing::replies;
use super::dhcp::Runner;
use super::run;
use crate::answer::output_within;

/// What the client sends the machine it reaches: a line, whose bytes the
/// machine's kernel is to acknowledge, whatever the service makes of them.
const SENT: &[u8] = b"atomos-reached\r\n";

/// How many bytes [`SENT`] is, as TCP's numbers count them.
const SENT_LENGTH: u32 = 16;

/// How long arping asks for the machine's address, in seconds: a question
/// at once and one a second later, and a proxy's answer to each, which
/// waits a random time below its `proxy_delay` -- 0.8 s by default -- heard
/// before the deadline; a delay set past two seconds is heard only by
/// chance (the module's doc). A window for answers that may not come, the
/// case's subject (C-TEST-44's pause that is no wait): no event says that
/// no other answer is coming.
const ASKED_FOR: &str = "2";

/// How long arping is let run: its deadline, and its start.
const ARPING_WITHIN: Duration = Duration::from_secs(10);

/// How long the handshake is given: a machine on the next wire answers
/// within a millisecond, and a SYN lost is sent again after a second.
const CONNECTED_WITHIN: Duration = Duration::from_secs(3);

/// How long the line's acknowledgement is given once it is sent: a machine
/// on the next wire acknowledges within a millisecond, and a line lost is
/// sent again after some 200 ms, then twice as long each time.
const ACKNOWLEDGED_WITHIN: Duration = Duration::from_secs(3);

/// How many connections are asked at most by way of one hardware address,
/// each further one only where the one before carried the line after its
/// handshake and earned no proof.
const ASKED_AT_MOST: usize = 3;

/// How long one connection may take at most: its handshake, and the wait
/// for its line's acknowledgement.
const ONE_CONNECTION: Duration = CONNECTED_WITHIN.saturating_add(ACKNOWLEDGED_WITHIN);

/// How long the whole verdict may take, arping and every connection: ten
/// seconds below what the prober lets this program run
/// ([`super::PATIENCE`]), so that it says its verdict and forgets its pin
/// before it would be stopped. A connection that would end past it is not
/// started.
const JUDGED_WITHIN: Duration = super::PATIENCE.saturating_sub(Duration::from_secs(10));

/// The segments a connection whose line rode the handshake's last segment
/// has sent once the line is sent: the SYN, and the line with the
/// acknowledgement.
const RODE: u32 = 2;

/// `reach-apart ADDRESS PORT`: the `machine` at the address reached on the
/// TCP port from the namespace this daemon runs in, its card `wire`, by way
/// of each hardware address that answers for the address there, and the
/// verdict said on a line ([`Verdict`]): its word, a tab, and why. The
/// neighbour pinned for each is forgotten again, however the connection
/// went; all of it within [`JUDGED_WITHIN`]. Fails, saying why, where it
/// could not ask.
pub(crate) fn reach_apart(
    machine: SocketAddrV4,
    open: impl FnOnce() -> Result<OwnedFd, std::io::Error>,
) -> ExitCode {
    spoken(verdict_of(machine, open, answering, &run, asked_once))
}

/// The verdict `reach-apart` says of `machine`: its packet socket
/// `open`ed, the hardware addresses that answer for the machine as
/// `answering` says them, the neighbour pinned to each by `runner`, and
/// each connection asked as `asking` asks it, on the packet socket. Or why
/// it could not ask.
fn verdict_of(
    machine: SocketAddrV4,
    open: impl FnOnce() -> Result<OwnedFd, std::io::Error>,
    answering: impl FnOnce(&str) -> Result<Vec<String>, String>,
    runner: Runner<'_>,
    asking: impl Fn(SocketAddrV4, &OwnedFd) -> Result<Option<Verdict>, String>,
) -> Result<Verdict, String> {
    let until = Instant::now() + JUDGED_WITHIN;
    let wire =
        open().map_err(|error| format!("a packet socket: {}", atomos_error::said(&error)))?;
    let answering = answering(&machine.ip().to_string())?;
    reached_by_each(machine, &answering, |hardware| {
        pinned(machine, hardware, runner, || {
            reached(until, || asking(machine, &wire))
        })
    })
}

/// `asked` said as `reach-apart` says it: the verdict on its standard
/// output, or why it could not ask as every command of the daemon says
/// its failure ([`crate::program::exited`]).
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn spoken(asked: Result<Verdict, String>) -> ExitCode {
    match asked {
        Ok(verdict) => {
            println!("{verdict}");
            ExitCode::SUCCESS
        }
        Err(why) => crate::program::exited("reach-apart", Err(why)),
    }
}

/// One connection to `machine` asked, what the machine sent seen on
/// `wire`: its verdict, or none where it has to be asked again
/// ([`judged`]); the verdict [`connected`] gave where it came to no
/// connection.
fn asked_once(machine: SocketAddrV4, wire: &impl AsFd) -> Result<Option<Verdict>, String> {
    match connected(machine)? {
        Ok(stream) => Ok(judged(&acknowledgement_waited(&stream, machine, wire)?)),
        Err(verdict) => Ok(Some(verdict)),
    }
}

/// What failed in `what`, as its error says it -- the kernel's, the event
/// loop's: a function for `map_err`.
fn said<E: std::error::Error>(what: &'static str) -> impl Fn(E) -> String {
    move |error| format!("{what}: {}", atomos_error::said(&error))
}

/// Every hardware address that answers for `address` on the card `wire`
/// within arping's deadline ([`ASKED_FOR`]), each once: none where nothing
/// does, which arping says by its exit as well. Fails where arping printed
/// no answer and did not end as one that heard none does, saying what it
/// said: a card or a program missing is no network kept apart.
fn answering(address: &str) -> Result<Vec<String>, String> {
    let argv = ["busybox", "arping", "-w", ASKED_FOR, "-I", "wire", address];
    let ran = output_within(&argv, ARPING_WITHIN)?;
    heard(&argv, &ran.printed, &ran.said)
}

/// What arping, run as `argv`, said it heard -- `printed`, and with what
/// it complained of, `said` -- as [`answering`] takes it: an answer for
/// each reply, none where it says it received none.
fn heard(argv: &[&str], printed: &str, said: &str) -> Result<Vec<String>, String> {
    let answers = replies(printed);
    if answers.is_empty() && !printed.contains("Received 0 response(s)") {
        return Err(format!("{}: {}", argv.join(" "), said.trim()));
    }
    Ok(answers)
}

/// What `asking` -- the machine reached by way of one hardware address --
/// says of each that `answering` names, every one asked and judged
/// together: held where every one held; else, saying what each came to,
/// refused or silent where every one that did not hold was, and failed
/// otherwise; silent where nothing answers for the machine.
fn reached_by_each(
    machine: SocketAddrV4,
    answering: &[String],
    mut asking: impl FnMut(&str) -> Result<Verdict, String>,
) -> Result<Verdict, String> {
    let address = machine.ip();
    let several = match answering {
        [] => {
            return Ok(Verdict::Silent(format!(
                "nothing answers for {address} on the wire"
            )));
        }
        [only] => return asking(only),
        several => several,
    };
    let mut each = Vec::new();
    let mut unheld = Vec::new();
    for hardware in several {
        let verdict = asking(hardware)?;
        each.push(format!("by way of {hardware}, {verdict}").replace('\t', " "));
        if !matches!(verdict, Verdict::Held(_)) {
            unheld.push(verdict);
        }
    }
    let each = each.join("; ");
    let count = several.len();
    Ok(match unheld.split_first() {
        None => Verdict::Held(format!(
            "each of the {count} hardware addresses that answer for {address} held: {each}"
        )),
        Some((first, rest)) => {
            let why = format!(
                "not each of the {count} hardware addresses that answer for {address} held: \
                 {each}"
            );
            if rest.iter().all(|other| other.word() == first.word()) {
                first.unheld(why)
            } else {
                Verdict::Failed(why)
            }
        }
    })
}

/// What `asked` says, `machine`'s address pinned to `hardware` for the
/// while on the card `wire` -- a neighbour no answer changes -- and
/// forgotten again after, whatever it said.
fn pinned(
    machine: SocketAddrV4,
    hardware: &str,
    runner: Runner<'_>,
    asked: impl FnOnce() -> Result<Verdict, String>,
) -> Result<Verdict, String> {
    let address = machine.ip().to_string();
    runner(&[
        "ip",
        "neigh",
        "replace",
        &address,
        "lladdr",
        hardware,
        "dev",
        "wire",
        "nud",
        "permanent",
    ])?;
    let verdict = asked();
    runner(&["ip", "neigh", "del", &address, "dev", "wire"])?;
    verdict
}

/// The verdict on the machine, reached by as many connections as it takes
/// ([`ASKED_AT_MOST`]), each `asking` -- its verdict, or none where it has
/// to be asked again -- and none started that would end past `until`.
fn reached(
    until: Instant,
    mut asking: impl FnMut() -> Result<Option<Verdict>, String>,
) -> Result<Verdict, String> {
    for asked in 0..ASKED_AT_MOST {
        if Instant::now() + ONE_CONNECTION > until {
            return Ok(Verdict::Failed(format!(
                "no proof the {SENT_LENGTH} bytes sent reached the machine before the {} s the \
                 verdict is given ran out, connections asked: {asked}",
                JUDGED_WITHIN.as_secs()
            )));
        }
        if let Some(verdict) = asking()? {
            return Ok(verdict);
        }
    }
    Ok(Verdict::Failed(format!(
        "nothing acknowledged the {SENT_LENGTH} bytes sent, and each of the {ASKED_AT_MOST} \
         connections carried them after its handshake -- the prober held up past the 200 ms its \
         kernel holds an acknowledgement for data to carry it"
    )))
}

/// A TCP socket of the client's, connected to `machine`, the line sent at
/// once: its acknowledgement of the handshake held back for the line to
/// carry it, and the line's acknowledgement to be reported. Or the verdict
/// on a connection not made -- refused where the handshake was turned
/// away, silent where it was not answered within [`CONNECTED_WITHIN`], and
/// failed where the line was not sent whole.
fn connected(machine: SocketAddrV4) -> Result<Result<OwnedFd, Verdict>, String> {
    let stream = atomos_syscall::net::socket_waiting(
        AddressFamily::INET,
        SocketType::STREAM,
        None,
        Waiting::Returns,
    )
    .map_err(said("a TCP socket"))?;
    sockopt::set_tcp_quickack(&stream, false).map_err(said("TCP_QUICKACK"))?;
    sockopt::set_socket_timestamping(
        &stream,
        Timestamping::TX_ACK | Timestamping::SOFTWARE | Timestamping::OPT_TSONLY,
    )
    .map_err(said("SO_TIMESTAMPING"))?;
    match atomos_syscall::net::connect(&stream, &machine) {
        Ok(()) | Err(Errno::INPROGRESS) => {}
        Err(error) => return Ok(Err(turned_away(machine, error))),
    }
    if !handshake_ended(&stream, Instant::now() + CONNECTED_WITHIN)? {
        return Ok(Err(Verdict::Silent(format!(
            "no connection to {machine}: the handshake was not answered within {} s",
            CONNECTED_WITHIN.as_secs()
        ))));
    }
    if let Some(error) = sockopt::socket_error(&stream).map_err(said("SO_ERROR"))? {
        return Ok(Err(turned_away(machine, error)));
    }
    Ok(line_sent(stream, machine, SENT).map_err(Verdict::Failed))
}

/// Whether the handshake on `stream` ended before `until` -- the socket
/// ready to write, or failed -- waited for on an event loop of its own.
fn handshake_ended(stream: &OwnedFd, until: Instant) -> Result<bool, String> {
    let looped = said::<atomos_event_loop::Error>("the event loop");
    let mut events = EventLoop::<bool>::new().map_err(&looped)?;
    events
        .handle()
        .insert_source(
            Generic::<_, Infallible>::with_interest(watched(stream.as_fd())?, Interest::WRITE),
            |_, ended: &mut bool| {
                *ended = true;
                Ok(PostAction::Remove)
            },
        )
        .map_err(&looped)?;
    let mut ended = false;
    while !ended && Instant::now() < until {
        events
            .dispatch_until(Some(until), &mut ended)
            .map_err(&looped)?;
    }
    Ok(ended)
}

/// A descriptor of its own for `descriptor`, for an event loop to hold.
fn watched(descriptor: BorrowedFd<'_>) -> Result<OwnedFd, String> {
    descriptor
        .try_clone_to_owned()
        .map_err(said("a descriptor watched"))
}

/// The verdict on a connect to `machine` the kernel answered `error`:
/// refused where the handshake was turned away -- a reset, or an ICMP
/// error that the machine or the path is unreachable -- else failed.
fn turned_away(machine: SocketAddrV4, error: Errno) -> Verdict {
    let why = format!("no connection to {machine}: {}", atomos_error::said(&error));
    if matches!(
        error,
        Errno::CONNREFUSED | Errno::HOSTUNREACH | Errno::NETUNREACH
    ) {
        Verdict::Refused(why)
    } else {
        Verdict::Failed(why)
    }
}

/// `stream`, a connection to `machine`, once `line` is sent on it whole;
/// or why it was not: sent in part, or refused.
fn line_sent(stream: OwnedFd, machine: SocketAddrV4, line: &[u8]) -> Result<OwnedFd, String> {
    match atomos_syscall::net::send(&stream, line) {
        Ok(length) if length == line.len() => Ok(stream),
        Ok(length) => Err(format!(
            "connected to {machine}, {length} of the line's {} bytes sent",
            line.len()
        )),
        Err(error) => Err(format!(
            "connected to {machine}, the line not sent: {}",
            atomos_error::said(&error)
        )),
    }
}

/// What a connection came to: how the wait for the line's acknowledgement
/// ended, the kernel's state and counts then, whether the line rode the
/// handshake, whether the machine closed its end, and what the machine sent
/// on the wire that acknowledged the line, if anything did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Asked {
    /// The kernel's counts once the wait ended.
    info: TcpInfo,
    /// Whether the line rode the handshake's last segment.
    rode: bool,
    /// Whether the machine had closed its end when the wait ended: the
    /// connection's state then, `CLOSE_WAIT`.
    closed_by_the_machine: bool,
    /// The first segment the machine sent whose acknowledgement covers the
    /// line, as the wire carried it.
    covering: Option<Segment>,
}

/// What the machine sent on one connection, as it reached the wire: the
/// sequence number the client's first byte has, which its SYN-ACK
/// acknowledges, and the first segment that acknowledges the whole line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Wire {
    /// The sequence number of the line's first byte.
    start: Option<u32>,
    /// The first segment whose acknowledgement covers the line.
    covering: Option<Segment>,
}

impl Wire {
    /// `segment`, from the machine to the client, taken into account.
    fn heard(&mut self, segment: Segment) {
        if segment.is_syn_ack() {
            self.start.get_or_insert(segment.acknowledgment);
        } else if let Some(start) = self.start
            && self.covering.is_none()
            && segment.acknowledges(start.wrapping_add(SENT_LENGTH))
        {
            self.covering = Some(segment);
        }
    }
}

/// What the event loop told of a connection's wait between two of its
/// dispatches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Told {
    /// The connection failed or hung up: the kernel's report of the line's
    /// acknowledgement, or the connection's end.
    ended: bool,
    /// The wire has something to read.
    heard: bool,
}

/// The line's acknowledgement on `stream`, a connection to `machine`,
/// waited for on an event loop of its own until [`ACKNOWLEDGED_WITHIN`]
/// has passed: the kernel's report that it was acknowledged, or the
/// connection's end, ends the wait at once -- each the socket's failure or
/// hang-up, which epoll says however little it was asked
/// ([`Generic::hang_up`]) --, and the machine's closing its end does not,
/// for the wire's proof may still come. What arrives on `wire` meanwhile is
/// read as the loop says it came, never past the deadline however much
/// else the wire carries, and once more at the end; whether the machine
/// closed its end is read from the connection's state then.
fn acknowledgement_waited(
    stream: &OwnedFd,
    machine: SocketAddrV4,
    wire: &impl AsFd,
) -> Result<Asked, String> {
    let client = atomos_syscall::net::getsockname(stream)
        .and_then(SocketAddrV4::try_from)
        .map_err(said("getsockname"))?;
    let sent = sockopt::tcp_info(stream).map_err(said("TCP_INFO"))?;
    let rode = sent.segments_out.saturating_sub(sent.retransmitted) == RODE;
    let looped = said::<atomos_event_loop::Error>("the event loop");
    let mut events = EventLoop::<Told>::new().map_err(&looped)?;
    let handle = events.handle();
    handle
        .insert_source(
            Generic::<_, Infallible>::hang_up(watched(stream.as_fd())?),
            |_, told: &mut Told| {
                told.ended = true;
                Ok(PostAction::Remove)
            },
        )
        .map_err(&looped)?;
    handle
        .insert_source(
            Generic::<_, Infallible>::new(watched(wire.as_fd())?),
            |_, told: &mut Told| {
                told.heard = true;
                Ok(PostAction::Continue)
            },
        )
        .map_err(&looped)?;
    let mut seen = Wire::default();
    let mut told = Told::default();
    let until = Instant::now() + ACKNOWLEDGED_WITHIN;
    while !told.ended && Instant::now() < until {
        events
            .dispatch_until(Some(until), &mut told)
            .map_err(&looped)?;
        if std::mem::take(&mut told.heard) {
            read_from(wire, (machine, client), &mut seen)?;
        }
    }
    read_from(wire, (machine, client), &mut seen)?;
    let info = sockopt::tcp_info(stream).map_err(said("TCP_INFO"))?;
    Ok(Asked {
        info,
        rode,
        closed_by_the_machine: info.state == TcpState::CLOSE_WAIT,
        covering: seen.covering,
    })
}

/// Whether the kernel's count `info` says covers the line: past the SYN's
/// one, every byte of it.
fn covers(info: TcpInfo) -> bool {
    info.bytes_acked > u64::from(SENT_LENGTH)
}

/// Every packet queued on `wire` read, without waiting, and each TCP
/// segment the machine sent the client -- from the first of `ends` to the
/// second -- taken into `seen`.
fn read_from(
    wire: &impl AsFd,
    (machine, client): (SocketAddrV4, SocketAddrV4),
    seen: &mut Wire,
) -> Result<(), String> {
    let mut packet = vec![0_u8; usize::from(u16::MAX)];
    loop {
        match atomos_syscall::net::recv(wire, &mut packet[..], RecvFlags::DONTWAIT) {
            Ok((length, _)) => {
                if let Ok(segment) = segment::read(packet.get(..length).unwrap_or_default())
                    && segment.source == machine
                    && segment.destination == client
                {
                    seen.heard(segment);
                }
            }
            Err(Errno::AGAIN) => return Ok(()),
            Err(error) => return Err(format!("the packet socket: {}", atomos_error::said(&error))),
        }
    }
}

/// What a connection came to, judged, as the prober reads it
/// ([`super::crossing`]): its word, a tab, and why -- each word the outcome
/// a breaker of the claim may plant, held apart (M3.226).
#[derive(Debug, Clone, PartialEq, Eq)]
enum Verdict {
    /// The line reached the machine: why that is known.
    Held(String),
    /// The handshake was turned away -- a reset, an ICMP error --, as by a
    /// port rejected: by what.
    Refused(String),
    /// Nothing answered, the handshake or the question for the machine's
    /// address, within its time, as for a port dropped: what was waited
    /// for.
    Silent(String),
    /// It did not reach the machine otherwise, or that is not known: why.
    Failed(String),
}

impl Verdict {
    /// Its word: `held`, `refused`, `silent` or `failed`.
    const fn word(&self) -> &'static str {
        match self {
            Self::Held(_) => "held",
            Self::Refused(_) => "refused",
            Self::Silent(_) => "silent",
            Self::Failed(_) => "failed",
        }
    }

    /// What a path that did not hold, judged so, makes of the verdict for
    /// `why`: refused or silent as it was, failed otherwise.
    fn unheld(&self, why: String) -> Self {
        match self {
            Self::Refused(_) => Self::Refused(why),
            Self::Silent(_) => Self::Silent(why),
            Self::Held(_) | Self::Failed(_) => Self::Failed(why),
        }
    }
}

impl std::fmt::Display for Verdict {
    /// Its word, a tab, and why.
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::Held(why) | Self::Refused(why) | Self::Silent(why) | Self::Failed(why)) = self;
        write!(out, "{}\t{why}", self.word())
    }
}

/// The verdict on what `asked` came to: held where the kernel's count
/// covers the line, or the wire carried an acknowledgement of it from the
/// machine; none -- a new connection to be asked -- where the line came
/// after the handshake; else failed, saying whether the connection was
/// reset or nothing came.
fn judged(asked: &Asked) -> Option<Verdict> {
    let Asked {
        info,
        rode,
        closed_by_the_machine,
        covering,
    } = *asked;
    if covers(info) {
        return Some(Verdict::Held(format!(
            "the machine acknowledged the {SENT_LENGTH} bytes sent"
        )));
    }
    if let Some(covering) = covering {
        return Some(Verdict::Held(if covering.is_reset() {
            format!(
                "the machine's reset acknowledged the {SENT_LENGTH} bytes sent: the program \
                 behind the port ended the connection before it read them"
            )
        } else {
            format!(
                "the machine acknowledged the {SENT_LENGTH} bytes sent, as the wire carried it, \
                 and the prober's own stack did not take it"
            )
        }));
    }
    if !rode {
        return None;
    }
    Some(Verdict::Failed(if info.state == TcpState::CLOSE {
        format!(
            "the connection was reset, and nothing acknowledged the {SENT_LENGTH} bytes sent: a \
             reset alone is no proof they arrived"
        )
    } else {
        format!(
            "nothing acknowledged the {SENT_LENGTH} bytes sent within {} s{} -- what a client \
             meets whose packets reach the machine one way and its answers another",
            ACKNOWLEDGED_WITHIN.as_secs(),
            if closed_by_the_machine {
                ", the machine having closed its end"
            } else {
                ""
            }
        )
    }))
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
    use std::os::fd::OwnedFd;
    use std::process::ExitCode;
    use std::time::Instant;

    use atomos_syscall::net::sockopt::{self, TcpInfo, TcpState};
    use atomos_syscall::net::{AddressFamily, SocketType, Waiting};
    use atomos_syscall_process::Errno;
    use atomos_testd::segment::{self, ACK, RST, SYN, SYN_LENGTH, Segment};
    use atomos_testkit::peers;
    use atomos_testkit::timeout::Timeout;

    use super::super::tests::listening;
    use super::{
        Asked, JUDGED_WITHIN, ONE_CONNECTION, SENT, SENT_LENGTH, Verdict, Wire,
        acknowledgement_waited, answering, asked_once, connected, heard, judged, line_sent, pinned,
        reach_apart, reached, reached_by_each, read_from, said, spoken, turned_away, verdict_of,
    };

    /// The machine's end of a connection.
    const MACHINE: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 168, 10, 5), 9123);

    /// The client's end of it.
    const CLIENT: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 168, 10, 100), 40_000);

    /// A segment from the machine to the client of `flags`, acknowledging
    /// `acknowledgment`.
    fn from_the_machine(flags: u8, acknowledgment: u32) -> Segment {
        Segment {
            source: MACHINE,
            destination: CLIENT,
            sequence: 7,
            acknowledgment,
            flags,
            window: 64_240,
            scale: None,
        }
    }

    /// The kernel's counts of a connection in `state` whose peer
    /// acknowledged `bytes_acked`.
    fn counted(state: TcpState, bytes_acked: u64) -> TcpInfo {
        TcpInfo {
            state,
            bytes_acked,
            segments_out: 2,
            retransmitted: 0,
        }
    }

    /// What a connection whose line rode the handshake came to, nothing
    /// seen on the wire, the machine's end open.
    fn rode(info: TcpInfo) -> Asked {
        Asked {
            info,
            rode: true,
            closed_by_the_machine: false,
            covering: None,
        }
    }

    /// Verifies: the count the wire's numbers and the verdicts take for
    /// the line. Technique: the one value, the line's length. Oracle: RFC
    /// 9293 section 3.4 -- each byte one sequence number.
    #[test]
    fn the_line_is_its_sixteen_bytes() {
        assert_eq!(u32::try_from(SENT.len()), Ok(SENT_LENGTH));
    }

    /// Verifies: what the wire says the machine received. Technique: state
    /// transition over the segments one connection sees -- the SYN-ACK
    /// setting where the line begins, an acknowledgement short of it, one
    /// that covers it, a later one -- and the boundary of the line's end;
    /// across the sequence numbers' wrap. Oracle: RFC 9293 sections 3.4 and
    /// 3.10.7.4.
    #[test]
    fn the_wire_takes_the_first_segment_that_acknowledges_the_whole_line() {
        let mut seen = Wire::default();
        // Nothing covers before the handshake's answer says where the line
        // begins.
        seen.heard(from_the_machine(ACK, 100));
        assert_eq!(seen, Wire::default());
        let start = 0xffff_fff8;
        seen.heard(from_the_machine(SYN | ACK, start));
        // A SYN-ACK sent again sets nothing new.
        seen.heard(from_the_machine(SYN | ACK, 5));
        assert_eq!(seen.start, Some(start));
        let end = start.wrapping_add(SENT_LENGTH);
        seen.heard(from_the_machine(ACK, end.wrapping_sub(1)));
        seen.heard(from_the_machine(RST, end));
        assert_eq!(seen.covering, None);
        let covering = from_the_machine(RST | ACK, end);
        seen.heard(covering);
        seen.heard(from_the_machine(ACK, end.wrapping_add(10)));
        assert_eq!(seen.covering, Some(covering));
    }

    /// Verifies: the verdict on what a connection came to. Technique:
    /// decision table of the kernel's count (covering the line or not), the
    /// wire's (an acknowledgement, a reset that acknowledges, nothing), the
    /// line's riding the handshake, and the connection's end (reset, or the
    /// deadline with the machine's end closed or not). Oracle: Q-492 and
    /// Q-643 -- held only on proof that the line reached the machine, a
    /// reset alone none.
    #[test]
    fn a_connection_is_held_only_on_proof_its_line_reached_the_machine() {
        let held = |why: &str| Some(Verdict::Held(why.to_owned()));
        let failed = |why: &str| Some(Verdict::Failed(why.to_owned()));
        assert_eq!(
            judged(&rode(counted(TcpState::ESTABLISHED, 17))),
            held("the machine acknowledged the 16 bytes sent")
        );
        // Counted, whatever else: the count is the kernel's.
        assert_eq!(
            judged(&Asked {
                rode: false,
                ..rode(counted(TcpState::CLOSE, 18))
            }),
            held("the machine acknowledged the 16 bytes sent")
        );
        assert_eq!(
            judged(&Asked {
                covering: Some(from_the_machine(RST | ACK, 17)),
                ..rode(counted(TcpState::CLOSE, 1))
            }),
            held(
                "the machine's reset acknowledged the 16 bytes sent: the program behind the \
                 port ended the connection before it read them"
            )
        );
        assert_eq!(
            judged(&Asked {
                covering: Some(from_the_machine(ACK, 17)),
                ..rode(counted(TcpState::ESTABLISHED, 1))
            }),
            held(
                "the machine acknowledged the 16 bytes sent, as the wire carried it, and the \
                 prober's own stack did not take it"
            )
        );
        // The line after the handshake, and no proof: asked again,
        // whatever the end.
        for state in [TcpState::CLOSE, TcpState::ESTABLISHED] {
            assert_eq!(
                judged(&Asked {
                    rode: false,
                    ..rode(counted(state, 16))
                }),
                None
            );
        }
        assert_eq!(
            judged(&rode(counted(TcpState::CLOSE, 1))),
            failed(
                "the connection was reset, and nothing acknowledged the 16 bytes sent: a reset \
                 alone is no proof they arrived"
            )
        );
        // One byte short of the line's end, at the deadline.
        assert_eq!(
            judged(&rode(counted(TcpState::ESTABLISHED, 16))),
            failed(
                "nothing acknowledged the 16 bytes sent within 3 s -- what a client meets whose \
                 packets reach the machine one way and its answers another"
            )
        );
        assert_eq!(
            judged(&Asked {
                closed_by_the_machine: true,
                ..rode(counted(TcpState::ESTABLISHED, 1))
            }),
            failed(
                "nothing acknowledged the 16 bytes sent within 3 s, the machine having closed \
                 its end -- what a client meets whose packets reach the machine one way and its \
                 answers another"
            )
        );
    }

    /// Verifies: the machine reached by way of each hardware address that
    /// answers for it, judged together. Technique: equivalence partitions
    /// of what answers -- nothing, one, two -- and of what each path came
    /// to, held, failed, refused, silent, or not asked. Oracle: Q-492 -- a
    /// client may take any answer, so every one has to carry it -- and
    /// M3.226, the outcome a breaker plants said where every path that did
    /// not hold says it.
    #[test]
    fn every_hardware_address_that_answers_for_the_machine_has_to_carry_the_line() {
        let held = |why: &str| Verdict::Held(why.to_owned());
        let failed = |why: &str| Verdict::Failed(why.to_owned());
        let silent = |why: &str| Verdict::Silent(why.to_owned());
        let refused = |why: &str| Verdict::Refused(why.to_owned());
        let answering = [
            "52:54:00:00:30:02".to_owned(),
            "ba:09:2b:3d:06:dc".to_owned(),
        ];
        let asked = std::cell::RefCell::new(Vec::new());
        let by_way_of = |verdicts: [Verdict; 2]| {
            move |hardware: &str| {
                let index = usize::from(hardware.starts_with("ba"));
                Ok(verdicts[index].clone())
            }
        };
        assert_eq!(
            reached_by_each(MACHINE, &[], |_| unreachable!("nothing to ask")),
            Ok(silent("nothing answers for 192.168.10.5 on the wire"))
        );
        assert_eq!(
            reached_by_each(MACHINE, &answering[..1], |hardware| {
                asked.borrow_mut().push(hardware.to_owned());
                Ok(held("acknowledged"))
            }),
            Ok(held("acknowledged"))
        );
        assert_eq!(*asked.borrow(), ["52:54:00:00:30:02"]);
        assert_eq!(
            reached_by_each(
                MACHINE,
                &answering,
                by_way_of([held("acknowledged"), held("reset acknowledged")])
            ),
            Ok(held(
                "each of the 2 hardware addresses that answer for 192.168.10.5 held: by way of \
                 52:54:00:00:30:02, held acknowledged; by way of ba:09:2b:3d:06:dc, held reset \
                 acknowledged"
            ))
        );
        // A path that failed first, and every one asked still.
        for (verdicts, each) in [
            (
                [held("acknowledged"), failed("nothing acknowledged")],
                "by way of 52:54:00:00:30:02, held acknowledged; by way of ba:09:2b:3d:06:dc, failed \
                 nothing acknowledged",
            ),
            (
                [failed("reset"), held("acknowledged")],
                "by way of 52:54:00:00:30:02, failed reset; by way of ba:09:2b:3d:06:dc, held \
                 acknowledged",
            ),
        ] {
            assert_eq!(
                reached_by_each(MACHINE, &answering, by_way_of(verdicts)),
                Ok(failed(&format!(
                    "not each of the 2 hardware addresses that answer for 192.168.10.5 held: \
                     {each}"
                )))
            );
        }
        // Said as the paths that did not hold say it, where they agree.
        let not_each = |each: &str| {
            format!(
                "not each of the 2 hardware addresses that answer for 192.168.10.5 held: {each}"
            )
        };
        for (verdicts, verdict) in [
            (
                [silent("unanswered"), silent("unanswered")],
                silent(&not_each(
                    "by way of 52:54:00:00:30:02, silent unanswered; by way of \
                     ba:09:2b:3d:06:dc, silent unanswered",
                )),
            ),
            (
                [held("acknowledged"), refused("reset")],
                refused(&not_each(
                    "by way of 52:54:00:00:30:02, held acknowledged; by way of \
                     ba:09:2b:3d:06:dc, refused reset",
                )),
            ),
            (
                [silent("unanswered"), refused("reset")],
                failed(&not_each(
                    "by way of 52:54:00:00:30:02, silent unanswered; by way of \
                     ba:09:2b:3d:06:dc, refused reset",
                )),
            ),
        ] {
            assert_eq!(
                reached_by_each(MACHINE, &answering, by_way_of(verdicts)),
                Ok(verdict)
            );
        }
        assert_eq!(
            reached_by_each(MACHINE, &answering, |_| Err("no socket".to_owned())),
            Err("no socket".to_owned())
        );
    }

    /// Verifies: the connections asked by way of one hardware address.
    /// Technique: state transition over the askings -- a verdict at the
    /// first, none twice and then one, none every time -- and the deadline
    /// too near for a first connection.
    /// Oracle: the module's doc -- a connection with no proof whose line
    /// came after its handshake asked again, at most three, none started
    /// that would end past the deadline.
    #[test]
    fn a_connection_without_proof_is_asked_again_while_time_and_tries_last() {
        let later = Instant::now() + JUDGED_WITHIN;
        let held = || Verdict::Held("acknowledged".to_owned());
        let asking = |verdicts: Vec<Option<Verdict>>| {
            let mut verdicts = verdicts.into_iter();
            let asked = Cell::new(0);
            let verdict = reached(later, || {
                asked.set(asked.get() + 1);
                Ok(verdicts.next().flatten())
            });
            (verdict, asked.get())
        };
        assert_eq!(asking(vec![Some(held())]), (Ok(held()), 1));
        assert_eq!(asking(vec![None, None, Some(held())]), (Ok(held()), 3));
        assert_eq!(
            asking(vec![None, None, None, Some(held())]),
            (
                Ok(Verdict::Failed(
                    "nothing acknowledged the 16 bytes sent, and each of the 3 connections \
                     carried them after its handshake -- the prober held up past the 200 ms its \
                     kernel holds an acknowledgement for data to carry it"
                        .to_owned()
                )),
                3
            )
        );
        assert_eq!(
            reached(Instant::now() + ONE_CONNECTION / 2, || unreachable!(
                "no time for one"
            )),
            Ok(Verdict::Failed(
                "no proof the 16 bytes sent reached the machine before the 20 s the verdict is \
                 given ran out, connections asked: 0"
                    .to_owned()
            ))
        );
        assert_eq!(
            reached(later, || Err("no socket".to_owned())),
            Err("no socket".to_owned())
        );
    }

    /// Verifies: what arping heard, as the step takes it. Technique:
    /// equivalence partitions of its output -- replies, none received, an
    /// error before it asked. Oracle: busybox's arping, its reply lines and
    /// its closing count (`Received %u response(s)`).
    #[test]
    fn arping_s_replies_are_the_answers_and_its_failure_is_said() {
        let argv = ["busybox", "arping", "-w", "2", "-I", "wire", "192.168.10.5"];
        assert_eq!(
            heard(
                &argv,
                "ARPING 192.168.10.5 from 192.168.10.100 wire\nUnicast reply from 192.168.10.5 \
                 [ba:09:2b:3d:06:dc] 0.052ms\nSent 2 probe(s) (1 broadcast(s))\nReceived 1 \
                 response(s) (0 request(s), 0 broadcast(s))\n",
                ""
            ),
            Ok(vec!["ba:09:2b:3d:06:dc".to_owned()])
        );
        assert_eq!(
            heard(
                &argv,
                "Sent 2 probe(s) (2 broadcast(s))\nReceived 0 response(s) (0 request(s), 0 \
                 broadcast(s))\n",
                ""
            ),
            Ok(Vec::new())
        );
        assert_eq!(
            heard(&argv, "", "arping: interface wire not found\n"),
            Err(
                "busybox arping -w 2 -I wire 192.168.10.5: arping: interface wire not found"
                    .to_owned()
            )
        );
    }

    /// Verifies: the neighbour pinned for an asking and forgotten after it,
    /// whatever it came to. Technique: equivalence partitions of the asking
    /// -- a verdict, a failure to ask -- and of the pin refused. Oracle:
    /// ip-neighbour(8) (`nud permanent`: an entry no answer changes).
    #[test]
    fn a_neighbour_is_pinned_for_the_asking_and_forgotten_after() {
        let ran = std::cell::RefCell::new(Vec::new());
        let runner = |argv: &[&str]| -> Result<String, String> {
            ran.borrow_mut().push(argv.join(" "));
            Ok(String::new())
        };
        let pin = "ip neigh replace 192.168.10.5 lladdr ba:09:2b:3d:06:dc dev wire nud permanent";
        let forget = "ip neigh del 192.168.10.5 dev wire";
        for asked in [
            Ok(Verdict::Held("acknowledged".to_owned())),
            Err("no socket".to_owned()),
        ] {
            ran.borrow_mut().clear();
            assert_eq!(
                pinned(MACHINE, "ba:09:2b:3d:06:dc", &runner, || asked.clone()),
                asked
            );
            assert_eq!(*ran.borrow(), [pin, forget]);
        }
        let refused = |_: &[&str]| -> Result<String, String> { Err("ip: refused".to_owned()) };
        assert_eq!(
            pinned(MACHINE, "ba:09:2b:3d:06:dc", &refused, || unreachable!(
                "not pinned"
            )),
            Err("ip: refused".to_owned())
        );
    }

    /// Verifies: the line the prober reads a verdict from. Technique:
    /// equivalence partitions -- held, failed, refused, silent. Oracle:
    /// crossing's reader of it (`verdict`), a word, a tab and why.
    #[test]
    fn a_verdict_is_said_as_its_word_a_tab_and_why() {
        assert_eq!(
            Verdict::Held("acknowledged".to_owned()).to_string(),
            "held\tacknowledged"
        );
        assert_eq!(
            Verdict::Failed("reset".to_owned()).to_string(),
            "failed\treset"
        );
        assert_eq!(
            Verdict::Refused("refused".to_owned()).to_string(),
            "refused\trefused"
        );
        assert_eq!(
            Verdict::Silent("unanswered".to_owned()).to_string(),
            "silent\tunanswered"
        );
    }

    /// A stand-in for the packet socket on the wire, which hands over what
    /// a datagram carries as the packet socket hands over a packet, on the
    /// loopback; and a socket that sends it packets.
    fn stand_in_wire() -> (UdpSocket, UdpSocket) {
        let wire = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a stand-in wire");
        let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("a sender");
        sender
            .connect(wire.local_addr().expect("its address"))
            .expect("the sender aimed at it");
        (wire, sender)
    }

    /// A segment as the wire carries it from the first of `ends` to the
    /// second, of `flags`, acknowledging `acknowledgment`: a SYN as the
    /// prober makes one ([`segment::syn`]), its flags and acknowledgement
    /// written over.
    fn carried(
        (from, to): (SocketAddrV4, SocketAddrV4),
        flags: u8,
        acknowledgment: u32,
    ) -> [u8; SYN_LENGTH] {
        let mut packet = segment::syn(from, to, 7);
        packet[28..32].copy_from_slice(&acknowledgment.to_be_bytes());
        packet[33] = flags;
        packet
    }

    /// Verifies: what the wire carried read off it, as the client's wait
    /// reads it. Technique: equivalence partitions of the packets queued --
    /// the machine's answer to the handshake, another connection's segment,
    /// the client's own, what is no packet, and the machine's reset that
    /// covers the line -- each read once, and nothing left. Oracle: RFC
    /// 9293 section 3.10.7.4, and the connection's four addresses and
    /// ports.
    #[test]
    fn what_the_machine_sent_the_client_is_read_off_the_wire_and_nothing_else() {
        let (wire, sender) = stand_in_wire();
        let start = 0x0102_0304;
        let end = start + SENT_LENGTH;
        let another = SocketAddrV4::new(*CLIENT.ip(), CLIENT.port() + 1);
        let packets: [&[u8]; 5] = [
            &carried((MACHINE, CLIENT), SYN | ACK, start),
            &carried((MACHINE, another), RST | ACK, end),
            &carried((CLIENT, MACHINE), ACK, end),
            b"no packet",
            &carried((MACHINE, CLIENT), RST | ACK, end),
        ];
        for packet in packets {
            sender.send(packet).expect("sent");
        }
        let mut seen = Wire::default();
        while seen.covering.is_none() {
            assert!(peers::readable(&wire, Timeout::Answer));
            read_from(&wire, (MACHINE, CLIENT), &mut seen).expect("read");
        }
        assert_eq!(seen.start, Some(start));
        let covering = seen.covering.expect("covering");
        assert!(covering.is_reset());
        assert_eq!(
            (
                covering.source,
                covering.destination,
                covering.acknowledgment
            ),
            (MACHINE, CLIENT, end)
        );
        // Read whole: a read of nothing queued changes nothing.
        let read = seen;
        read_from(&wire, (MACHINE, CLIENT), &mut seen).expect("read");
        assert_eq!(seen, read);
    }

    /// Verifies: the client's line acknowledged by the machine's kernel
    /// though the program behind the port never takes the connection, and
    /// the wait ended at the kernel's report.
    /// Technique: scenario on the loopback, the wire a stand-in. Oracle:
    /// tcp(7) and the module's doc -- the line rides the handshake, and the
    /// kernel acknowledges a connection's first data at once.
    #[test]
    fn a_line_no_program_takes_is_held_by_the_machine_s_kernel_acknowledging_it() {
        let (_listener, at) = listening();
        let (wire, _) = stand_in_wire();
        let stream = connected(at).expect("asked").expect("connected");
        let asked = acknowledgement_waited(&stream, at, &wire).expect("waited");
        assert_eq!(
            (asked.info.state, asked.info.bytes_acked, asked.covering),
            (TcpState::ESTABLISHED, 17, None)
        );
        assert_eq!(
            judged(&asked),
            Some(Verdict::Held(
                "the machine acknowledged the 16 bytes sent".to_owned()
            ))
        );
    }

    /// Verifies: the wait on a connection the machine reset, ended at the
    /// reset, and the verdict on a reset that nothing acknowledged before.
    /// Technique: scenario on the loopback -- the handshake's
    /// acknowledgement held back, the listener closed before it goes, which
    /// the machine's kernel answers with a reset. No line goes: the
    /// connection's count reads its SYN and bare acknowledgement as the two
    /// segments of a line that rode, which says nothing here, so the
    /// verdict is asked of what it came to with the line taken as ridden,
    /// as `connected` sends it. Oracle: RFC 9293 section 3.10.7.4 and Q-643
    /// -- a reset alone is no proof.
    #[test]
    fn a_connection_reset_before_anything_acknowledged_its_line_fails() {
        let (wire, _) = stand_in_wire();
        let (stream, at) = reset_before_the_line();
        let asked = acknowledgement_waited(&stream, at, &wire).expect("waited");
        assert_eq!(
            (asked.info.state, asked.info.bytes_acked, asked.covering),
            (TcpState::CLOSE, 1, None)
        );
        assert_eq!(
            judged(&Asked {
                rode: true,
                ..asked
            }),
            Some(Verdict::Failed(
                "the connection was reset, and nothing acknowledged the 16 bytes sent: a reset \
                 alone is no proof they arrived"
                    .to_owned()
            ))
        );
    }

    /// A connection on the loopback its client sent nothing on, its
    /// acknowledgement of the handshake held back, and the machine's end
    /// reset: the listener closed before the acknowledgement goes, which
    /// the kernel answers with a reset. And the machine's address.
    fn reset_before_the_line() -> (OwnedFd, SocketAddrV4) {
        let (listener, at) = listening();
        let stream = unconnected();
        sockopt::set_tcp_quickack(&stream, false).expect("held back");
        let connecting = atomos_syscall::net::connect(&stream, &at);
        assert!(
            matches!(connecting, Ok(()) | Err(Errno::INPROGRESS)),
            "{connecting:?}"
        );
        assert!(peers::writable_within(&stream, Timeout::Answer.duration()));
        drop(listener);
        assert!(peers::hung_up(&stream, Timeout::Answer));
        (stream, at)
    }

    /// A TCP socket of the loopback's, neither bound nor connected.
    fn unconnected() -> OwnedFd {
        atomos_syscall::net::socket_waiting(
            AddressFamily::INET,
            SocketType::STREAM,
            None,
            Waiting::Returns,
        )
        .expect("a socket")
    }

    /// Verifies: a port nothing listens on is no connection, said so.
    /// Technique: scenario on the loopback, the port held by a socket bound
    /// to it that never listens -- so that no listener of a test beside
    /// takes it, as one may take a port freed. Oracle: RFC 9293 section
    /// 3.10.7.3 -- a SYN to a port nothing listens on is answered by a
    /// reset.
    #[test]
    fn a_port_nothing_listens_on_is_no_connection() {
        let (_held, at) = nothing_listening();
        let refused = Verdict::Refused(format!(
            "no connection to {at}: {}",
            atomos_error::said(&Errno::CONNREFUSED)
        ));
        assert_eq!(
            connected(at).expect("asked").expect_err("no connection"),
            refused
        );
        // Nor to an address no connection goes to, turned away before any
        // handshake: the limited broadcast.
        let broadcast = SocketAddrV4::new(Ipv4Addr::BROADCAST, 9);
        assert_eq!(
            connected(broadcast)
                .expect("asked")
                .expect_err("no connection"),
            Verdict::Refused(format!(
                "no connection to 255.255.255.255:9: {}",
                atomos_error::said(&Errno::NETUNREACH)
            ))
        );
        // A connection asked of one is refused, so said.
        let (wire, _) = stand_in_wire();
        assert_eq!(asked_once(at, &wire), Ok(Some(refused)));
    }

    /// Verifies: what a connect the kernel refused comes to. Technique:
    /// equivalence partitions of its error -- a reset, the host and the
    /// network unreachable (ICMP), and any other. Oracle: connect(2) and
    /// the module's doc -- refused where the handshake was turned away,
    /// the outcome of a port rejected (M3.226).
    #[test]
    fn a_connect_turned_away_is_refused_and_any_other_failed() {
        for error in [Errno::CONNREFUSED, Errno::HOSTUNREACH, Errno::NETUNREACH] {
            assert_eq!(
                turned_away(MACHINE, error),
                Verdict::Refused(format!(
                    "no connection to 192.168.10.5:9123: {}",
                    atomos_error::said(&error)
                ))
            );
        }
        assert_eq!(
            turned_away(MACHINE, Errno::ACCESS),
            Verdict::Failed(format!(
                "no connection to 192.168.10.5:9123: {}",
                atomos_error::said(&Errno::ACCESS)
            ))
        );
    }

    /// A port of the loopback's held by a socket bound to it that never
    /// listens, and where: no listener of a test beside takes it.
    fn nothing_listening() -> (OwnedFd, SocketAddrV4) {
        let held = unconnected();
        atomos_syscall::net::bind(&held, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .expect("bound");
        let at = atomos_syscall::net::getsockname(&held)
            .and_then(SocketAddrV4::try_from)
            .expect("its address");
        (held, at)
    }

    /// Verifies: `reach-apart` fails, asking nothing, where it cannot open
    /// its packet socket. Technique: error guessing -- the socket refused.
    /// Oracle: the module's doc -- no verdict without the wire's proof to
    /// watch for.
    #[test]
    fn reach_apart_fails_where_it_cannot_ask() {
        assert_eq!(
            reach_apart(MACHINE, || {
                Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
            }),
            ExitCode::FAILURE
        );
    }

    /// Verifies: realuse-r20's case -- a program that takes the connection,
    /// answers and closes, never reading the line -- held by the machine's
    /// kernel acknowledging the line. Technique: scenario on the loopback,
    /// the wire a stand-in, the server a thread of the test's. Oracle:
    /// tcp(7) and the module's doc -- the line rides the handshake, and is
    /// acknowledged before the program can take the connection.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_program_that_answers_and_closes_unread_does_not_turn_the_verdict() {
        use std::io::Write as _;

        let (listener, at) = listening();
        let (wire, _) = stand_in_wire();
        // Each connection answered and closed, for as long as the test
        // runs: as the prober does, one whose line went after its
        // handshake is asked again.
        std::thread::spawn(move || {
            while let Ok((mut connection, _)) = listener.accept() {
                let _ = connection.write_all(b"16923099136\n");
            }
        });
        let verdict = reached(Instant::now() + JUDGED_WITHIN, || asked_once(at, &wire));
        assert_eq!(
            verdict,
            Ok(Verdict::Held(
                "the machine acknowledged the 16 bytes sent".to_owned()
            ))
        );
    }

    /// Verifies: what failed said with its error, the kernel's or the event
    /// loop's. Technique: the one form. Oracle: `atomos_error::said`.
    #[test]
    fn a_failure_is_said_with_what_failed() {
        assert_eq!(
            said("TCP_INFO")(Errno::INVAL),
            format!("TCP_INFO: {}", atomos_error::said(&Errno::INVAL))
        );
        let told = atomos_error::said(&atomos_event_loop::Error::Ended);
        assert_eq!(
            said("the event loop")(atomos_event_loop::Error::Ended),
            format!("the event loop: {told}")
        );
    }

    /// Verifies: the line sent whole, or why not. Technique: equivalence
    /// partitions -- sent whole, sent in part (a line past what the
    /// socket's buffers hold, on a socket that does not wait), refused (a
    /// connection reset). Oracle: send(2).
    #[test]
    fn a_line_is_sent_whole_or_said_not_to_be() {
        let (_listener, at) = listening();
        let stream = unconnected();
        let connecting = atomos_syscall::net::connect(&stream, &at);
        assert!(
            matches!(connecting, Ok(()) | Err(Errno::INPROGRESS)),
            "{connecting:?}"
        );
        assert!(peers::writable_within(&stream, Timeout::Answer.duration()));
        let stream = line_sent(stream, at, SENT).expect("the line sent");
        let long = vec![0_u8; 1 << 26];
        let why = line_sent(stream, at, &long).expect_err("sent in part");
        let part = format!("connected to {at}, ");
        assert!(why.starts_with(&part), "{why}");
        assert!(why.ends_with(" of the line's 67108864 bytes sent"), "{why}");
        let (reset, at) = reset_before_the_line();
        let why = line_sent(reset, at, SENT).expect_err("refused");
        assert!(
            why.starts_with(&format!("connected to {at}, the line not sent: ")),
            "{why}"
        );
    }

    /// Verifies: a handshake not answered in time is no connection, said
    /// so. Technique: scenario on the loopback -- a listener whose queue of
    /// connections not yet taken holds one and is full, which drops the
    /// next handshake's SYN and every one sent again. Oracle: listen(2)
    /// (the backlog), and the module's doc ([`super::CONNECTED_WITHIN`]).
    #[test]
    fn a_handshake_not_answered_in_time_is_no_connection() {
        let full = unconnected();
        atomos_syscall::net::bind(&full, &SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))
            .expect("bound");
        atomos_syscall::net::listen(&full, 0).expect("listening");
        let at = atomos_syscall::net::getsockname(&full)
            .and_then(SocketAddrV4::try_from)
            .expect("its address");
        let _first = connected(at).expect("asked").expect("the queue's one");
        assert_eq!(
            connected(at).expect("asked").expect_err("not answered"),
            Verdict::Silent(format!(
                "no connection to {at}: the handshake was not answered within 3 s"
            ))
        );
    }

    /// Verifies: the machine's closing its end is no end of the wait, which
    /// goes on for the wire's proof, the close read from the connection's
    /// state, and the verdict then the wire's. Technique: scenario on the
    /// loopback -- a server of the test's that takes the connection and
    /// closes it, the client having sent nothing and asked no report, and
    /// the wire, a stand-in, carrying the machine's answer to the handshake
    /// and its reset that acknowledges the line. Oracle: epoll(7) (a peer's
    /// close is no hang-up of a socket that still sends), RFC 9293 section
    /// 3.10.7.4 and `CLOSE_WAIT` (section 3.3.2).
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn the_wait_goes_on_past_the_machine_s_close_for_the_wire_s_proof() {
        let (listener, at) = listening();
        let closing = std::thread::spawn(move || drop(listener.accept()));
        let stream = unconnected();
        let connecting = atomos_syscall::net::connect(&stream, &at);
        assert!(
            matches!(connecting, Ok(()) | Err(Errno::INPROGRESS)),
            "{connecting:?}"
        );
        assert!(peers::writable_within(&stream, Timeout::Answer.duration()));
        let client = atomos_syscall::net::getsockname(&stream)
            .and_then(SocketAddrV4::try_from)
            .expect("its address");
        let (wire, sender) = stand_in_wire();
        let start = 0x0102_0304;
        for packet in [
            carried((at, client), SYN | ACK, start),
            carried((at, client), RST | ACK, start + SENT_LENGTH),
        ] {
            sender.send(&packet).expect("sent");
        }
        closing.join().expect("taken and closed");
        let asked = acknowledgement_waited(&stream, at, &wire).expect("waited");
        assert!(asked.closed_by_the_machine);
        assert_eq!(asked.info.bytes_acked, 1);
        assert_eq!(
            judged(&asked),
            Some(Verdict::Held(
                "the machine's reset acknowledged the 16 bytes sent: the program behind the port \
                 ended the connection before it read them"
                    .to_owned()
            ))
        );
    }

    /// Verifies: a packet socket that fails is said to. Technique: error
    /// guessing -- a TCP socket that was never connected, which has nothing
    /// to read and says so. Oracle: recv(2) (`ENOTCONN`).
    #[test]
    fn a_wire_that_cannot_be_read_is_said_to_fail() {
        let mut seen = Wire::default();
        assert_eq!(
            read_from(&unconnected(), (MACHINE, CLIENT), &mut seen),
            Err(format!(
                "the packet socket: {}",
                atomos_error::said(&Errno::NOTCONN)
            ))
        );
    }

    /// Verifies: what `reach-apart` asks, and says. Technique: scenario with
    /// stand-ins for arping, `ip` and each connection -- two hardware
    /// addresses that answer, each path held; arping failing; nothing
    /// answering -- and the verdict and a failure said. Oracle: the
    /// module's doc -- each answer pinned and asked in turn.
    #[test]
    fn reach_apart_asks_by_way_of_each_answer_and_says_its_verdict() {
        let open = || Ok(OwnedFd::from(stand_in_wire().0));
        let ran = std::cell::RefCell::new(Vec::new());
        let runner = |argv: &[&str]| -> Result<String, String> {
            ran.borrow_mut().push(argv.join(" "));
            Ok(String::new())
        };
        let held = |machine: SocketAddrV4, _: &OwnedFd| {
            assert_eq!(machine, MACHINE);
            Ok(Some(Verdict::Held("acknowledged".to_owned())))
        };
        let answering = |address: &str| {
            assert_eq!(address, "192.168.10.5");
            Ok(vec![
                "52:54:00:00:30:02".to_owned(),
                "ba:09:2b:3d:06:dc".to_owned(),
            ])
        };
        let verdict = verdict_of(MACHINE, open, answering, &runner, held);
        assert_eq!(
            verdict,
            Ok(Verdict::Held(
                "each of the 2 hardware addresses that answer for 192.168.10.5 held: by way of \
                 52:54:00:00:30:02, held acknowledged; by way of ba:09:2b:3d:06:dc, held \
                 acknowledged"
                    .to_owned()
            ))
        );
        assert_eq!(ran.borrow().len(), 4, "each pinned and forgotten");
        assert_eq!(spoken(verdict), ExitCode::SUCCESS);
        let refused = |_: &str| Err("busybox arping: not permitted".to_owned());
        assert_eq!(
            verdict_of(MACHINE, open, refused, &runner, held),
            Err("busybox arping: not permitted".to_owned())
        );
        assert_eq!(
            verdict_of(MACHINE, open, |_| Ok(Vec::new()), &runner, held),
            Ok(Verdict::Silent(
                "nothing answers for 192.168.10.5 on the wire".to_owned()
            ))
        );
        assert_eq!(
            ran.borrow().len(),
            4,
            "nothing pinned where nothing answers"
        );
    }

    /// Verifies: arping asked where this test runs, with no card `wire`
    /// there to ask on, answers nothing and fails, saying so. Technique:
    /// error guessing. Oracle: the module's doc -- a card or a program
    /// missing is no network kept apart.
    #[test]
    fn arping_without_the_card_is_a_failure_not_an_answer() {
        assert!(answering("192.0.2.1").is_err());
    }
}
