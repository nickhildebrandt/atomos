// SPDX-License-Identifier: Apache-2.0

//! The world's clock (decision 0132): the time the world the prober stands
//! for keeps, which its time servers serve, its certificates and signatures
//! are judged by, and a flood's budget is counted in.
//!
//! On the real clock that is the prober's own, which follows the host's as
//! the machine's does, and nothing here runs: the prober's chrony keeps it,
//! the world's time servers answer as they always did, and a span is counted
//! by the prober's monotonic clock ([`counting`]). On the virtual clock no
//! clock outside the machine keeps pace with the machine's own, which leaps
//! to its next timer whenever it idles and runs at its instructions' pace
//! while it works (measurement 0108): the world keeps the machine's. The harness answers it on a port of
//! the prober's own, [`PORT`] -- the host's clock less how far the machine's
//! is behind it (measurement 0120) -- and the prober sets its own clock to
//! each answer: at every time request it serves, before the world's server
//! reads its clock for it, and every [`RESET`] besides, its own chrony
//! stopped. Between two, the prober's clock runs at the host's pace and the
//! machine's at its own; a time server reads the world's time to the
//! millisecond, and everything else behind the machine's by at most what the
//! machine's clock runs in a second of the host's (measurement 0120: under a
//! second where it works, up to a minute where it idles).
//!
//! The daemon keeps it and answers it at [`SOCKET`], to itself run again in
//! a network's namespace, in the line the harness answers it in
//! (`atomos_test_world::clock`): a numbered question, and the nanoseconds since
//! the Unix epoch answered under its number, or `!` and why there are none.
//!
//! The world's time servers are chronyd, which speaks NTS and serves the
//! clock of the kernel it runs on (`super::world`). Each listens at
//! [`SERVED_AT`] behind this daemon run again as `serve-time`, which answers
//! at every address of the world's time servers in its namespace: a time
//! request has the world's clock set and is handed on, its answer handed
//! back; a key exchange is handed on as it is.

use std::io::{BufRead as _, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;
use atomos_error::said;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::time::{ClockId, Timespec, clock_settime};
use atomos_test_world::clock::{question, read, serve};

/// Where the harness answers the machine's time, on the virtual clock: the
/// port QEMU's virtio console names `org.atomos.clock`, which udev links
/// here.
pub(crate) const PORT: &str = "/dev/virtio-ports/org.atomos.clock";

/// Where the daemon answers the world's time.
pub(crate) const SOCKET: &str = "/run/atomos-probe/time.sock";

/// Where the world's clock is kept: the harness's port, the daemon's socket,
/// and how the prober's clock is set to it.
pub(super) type Keeping = (&'static str, &'static str, fn(u128) -> Result<(), String>);

/// The prober's: [`PORT`], [`SOCKET`] and [`set`].
pub(super) const PROBER: Keeping = (PORT, SOCKET, set);

/// What is said of a port the harness closed: its QEMU ended.
const CLOSED: &str = "the world's clock closed its port";

/// How long the harness is given to answer: it asks the machine's
/// hypervisor, which walks the code it translated first (59 ms at the
/// median over a long run, 325 ms at the most: measurement 0120).
const ANSWERING: Duration = Duration::from_secs(5);

/// How often the prober's clock is set to the world's between the time
/// requests it serves: what else it judges by its clock -- a certificate's
/// dates, a signature's time -- is then behind the machine's by at most what
/// its clock runs in a second of the host's.
const RESET: Duration = Duration::from_secs(1);

/// Where the world's time servers listen in each namespace the prober is
/// the world in, behind `serve-time`.
pub(crate) const SERVED_AT: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 123);

/// NTP's port (RFC 5905).
const NTP: u16 = 123;

/// NTS key exchange's port (RFC 8915).
const NTS_KE: u16 = 4460;

/// How long a time server is given to answer a request handed on.
const SERVED_WITHIN: Duration = Duration::from_secs(2);

/// The world's clock as the daemon keeps it on the virtual clock: asked on
/// the harness's port, each question numbered anew, and the prober's clock
/// set to each answer.
struct Keeper<P> {
    port: Mutex<Lines<P>>,
    asked: AtomicU64,
    set: fn(u128) -> Result<(), String>,
}

impl<P: Read + Write + AsFd> Keeper<P> {
    /// The world's clock asked on `port`, the prober's clock set by `set`.
    fn new(port: P, set: fn(u128) -> Result<(), String>) -> Self {
        Self {
            port: Mutex::new(Lines::new(port)),
            asked: AtomicU64::new(0),
            set,
        }
    }

    /// The world's time now, the prober's clock set to it.
    fn now(&self) -> Result<u128, String> {
        // The port held until the clock is set: a time read before
        // another's is never set after it.
        let mut port = self.port.lock().unwrap_or_else(PoisonError::into_inner);
        let number = self.asked.fetch_add(1, Ordering::Relaxed) + 1;
        let time = asked(&mut *port, number, ANSWERING)?;
        (self.set)(time)?;
        Ok(time)
    }
}

/// Whether the world keeps the machine's clock: the harness answers it at
/// `port`, which a prober has on the virtual clock alone.
pub(crate) fn on_the_machine_s(port: &Path) -> bool {
    port.exists()
}

/// Whether the machine's processor is emulated: it keeps the virtual clock,
/// which the prober's [`PORT`] tells.
pub(crate) fn emulated() -> bool {
    on_the_machine_s(Path::new(PORT))
}

/// The prober's monotonic clock, in nanoseconds since this program first
/// read it: what a span is counted by on the real clock.
#[expect(
    clippy::unnecessary_wraps,
    reason = "a clock a span is counted by, as the world's, which can fail"
)]
pub(crate) fn monotonic() -> Result<u128, String> {
    static FIRST: OnceLock<Instant> = OnceLock::new();
    Ok(FIRST.get_or_init(Instant::now).elapsed().as_nanos())
}

/// The clock a span the prober counts is counted by: the world's -- the
/// machine's -- where the harness answers it at `port`, and the prober's
/// monotonic clock otherwise, as on the real clock a span always was.
pub(crate) fn counting(port: &Path) -> fn() -> Result<u128, String> {
    if on_the_machine_s(port) {
        now
    } else {
        monotonic
    }
}

/// The harness's port, read in whole lines, the protocol's own frame
/// (`atomos_test_world::clock`): what came after the last line read is kept
/// for the next. A read ends wherever the port's bytes have come to, which
/// is not where a line does: a late answer's head read before a question
/// and its tail after it, the tail taken for a line of its own, failed that
/// reading as "no answer" -- at every byte the answer was cut at, while
/// what came before a question was thrown away.
struct Lines<P> {
    port: P,
    pending: Vec<u8>,
}

/// The longest line the harness's port is read for: an answer is a
/// question's number and a time -- forty-odd bytes -- or `!` and a why of a
/// line, far shorter.
const LONGEST_LINE: usize = 4_096;

impl<P> Lines<P> {
    /// `port`, nothing read of it yet.
    fn new(port: P) -> Self {
        Self {
            port,
            pending: Vec::new(),
        }
    }

    /// `bytes`, read off the port, after what came before them -- a head
    /// grown past [`LONGEST_LINE`] with no line break let go: no answer's,
    /// and what is kept stays bounded.
    fn took(&mut self, bytes: &[u8]) {
        self.pending.extend_from_slice(bytes);
        if self.pending.len() > LONGEST_LINE && !self.pending.contains(&b'\n') {
            self.pending.clear();
        }
    }

    /// The first whole line that came, its line break with it, where one
    /// has; a line's head stays until its tail comes.
    fn line(&mut self) -> Option<String> {
        let end = self.pending.iter().position(|&byte| byte == b'\n')?;
        let line = String::from_utf8_lossy(&self.pending[..=end]).into_owned();
        self.pending.drain(..=end);
        Some(line)
    }
}

/// The world's time asked on `port` as question `number`, the harness's
/// answer waited for `patience`: what earlier questions' answers left passed
/// over first, and a late answer to one after.
fn asked(
    port: &mut Lines<impl Read + Write + AsFd>,
    number: u64,
    patience: Duration,
) -> Result<u128, String> {
    let answer = exchanged(port, number, Instant::now() + patience).map_err(|error| {
        match error.kind() {
            std::io::ErrorKind::TimedOut => format!(
                "the world's clock did not answer within {} ms",
                patience.as_millis()
            ),
            // Gone with what it was asked unread, or while it was asked.
            std::io::ErrorKind::UnexpectedEof
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::BrokenPipe => CLOSED.to_owned(),
            _ => format!("asking the world's clock: {}", said(&error)),
        }
    })?;
    time_of(&answer, number)
}

/// The time `line` answers question `number` with.
///
/// # Errors
///
/// It is no answer, answers another question, or says why it has no time.
fn time_of(line: &str, number: u64) -> Result<u128, String> {
    let answer = read(line).map_err(|error| said(&error))?;
    if answer.number != number {
        return Err(format!(
            "the world's clock answered question {}, not {number}",
            answer.number
        ));
    }
    answer.time.map_err(|why| said(&why))
}

/// The line `port` answers question `number` with, by `until`: the whole
/// lines earlier questions' answers left passed over first -- a line's head
/// kept, which its tail completes -- and an answer to another question that
/// comes after: one given up on, answered late. `TimedOut` where it takes no
/// question or gives no answer in time, `UnexpectedEof` where its other side
/// is gone.
///
/// A virtio port whose host side is not connected blocks a write for as long
/// as it stays so and says so by a hang-up (`virtio_console`): it is asked
/// only once it takes a write, and a hang-up is a closed port.
fn exchanged(
    port: &mut Lines<impl Read + Write + AsFd>,
    number: u64,
    until: Instant,
) -> Result<String, std::io::Error> {
    use std::io::ErrorKind::{TimedOut, UnexpectedEof};

    let ready = |port: std::os::fd::BorrowedFd<'_>, flags, left: Duration| {
        let mut polled = [PollFd::new(&port, flags)];
        poll(&mut polled, Some(&Timespec::from(left)))?;
        std::io::Result::Ok(polled[0].revents())
    };
    let left = || until.saturating_duration_since(Instant::now());
    let mut chunk = [0_u8; 64];
    while !ready(port.port.as_fd(), PollFlags::IN, Duration::ZERO)?.is_empty() {
        let read = port.port.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        port.took(&chunk[..read]);
    }
    // Every whole line before this question is asked answers an earlier one.
    while port.line().is_some() {}
    let writable = ready(port.port.as_fd(), PollFlags::OUT, left())?;
    if writable.contains(PollFlags::HUP) {
        return Err(UnexpectedEof.into());
    }
    if !writable.contains(PollFlags::OUT) {
        return Err(TimedOut.into());
    }
    port.port.write_all(question(number).as_bytes())?;
    loop {
        while let Some(line) = port.line() {
            match read(&line) {
                Ok(answer) if answer.number != number => {}
                _ => return Ok(line),
            }
        }
        if left().is_zero() || ready(port.port.as_fd(), PollFlags::IN, left())?.is_empty() {
            return Err(TimedOut.into());
        }
        let read = port.port.read(&mut chunk)?;
        if read == 0 {
            return Err(UnexpectedEof.into());
        }
        port.took(&chunk[..read]);
    }
}

/// The harness's port at `port`, opened, where the prober has one -- on the
/// virtual clock.
///
/// # Errors
///
/// It is there and cannot be opened.
pub(super) fn opened(port: &Path) -> Result<Option<std::fs::File>, String> {
    if !port.exists() {
        return Ok(None);
    }
    std::fs::File::options()
        .read(true)
        .write(true)
        .open(port)
        .map(Some)
        .map_err(|error| format!("{}: {}", port.display(), said(&error)))
}

/// The machine's clock kept as the world's, and answered at `socket`: asked
/// of the harness on `port`, the prober's clock set to each answer by
/// `setting`, and every [`RESET`] besides -- until the port closes.
///
/// # Errors
///
/// The socket cannot be made.
#[expect(
    clippy::print_stderr,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(super) fn kept<P: Read + Write + AsFd + Send + 'static>(
    port: P,
    socket: &Path,
    setting: fn(u128) -> Result<(), String>,
) -> Result<(), String> {
    let keeper = Arc::new(Keeper::new(port, setting));
    answering(socket, &keeper)?;
    std::thread::spawn(move || {
        loop {
            match keeper.now() {
                Err(why) if why == CLOSED => return,
                Err(why) => eprintln!("{why}"),
                Ok(_) => {}
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "the prober's clock set to the world's every RESET: it drifts from the \
                          world's all the time, and nothing marks a drift"
            )]
            std::thread::sleep(RESET);
        }
    });
    Ok(())
}

/// The prober's clock set to `time`, nanoseconds since the Unix epoch: what
/// [`kept`] sets it with on the virtual clock.
///
/// # Errors
///
/// The time is beyond the kernel's, or the daemon may not set the clock.
fn set(time: u128) -> Result<(), String> {
    let beyond = |error: std::num::TryFromIntError| {
        format!("setting the prober's clock to {time} ns: {}", said(&error))
    };
    let seconds = i64::try_from(time / 1_000_000_000).map_err(beyond)?;
    let nanoseconds = i64::try_from(time % 1_000_000_000).map_err(beyond)?;
    clock_settime(
        ClockId::Realtime,
        Timespec {
            tv_sec: seconds,
            tv_nsec: nanoseconds,
        },
    )
    .map_err(|error| format!("setting the prober's clock: {}", said(&error)))
}

/// `keeper`'s time answered at `socket`, from a thread of its own: a
/// socket left from before taken away first.
fn answering<P: Read + Write + AsFd + Send + 'static>(
    socket: &Path,
    keeper: &Arc<Keeper<P>>,
) -> Result<(), String> {
    let _ = std::fs::remove_file(socket);
    let listener = UnixListener::bind(socket)
        .map_err(|error| format!("{}: {}", socket.display(), said(&error)))?;
    let keeper = Arc::clone(keeper);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let _ = answered(stream, &keeper);
        }
    });
    Ok(())
}

/// Each question `stream` asks answered with `keeper`'s time, until it
/// closes.
fn answered<P: Read + Write + AsFd>(
    stream: UnixStream,
    keeper: &Keeper<P>,
) -> Result<(), std::io::Error> {
    serve(BufReader::new(stream.try_clone()?), stream, || keeper.now())
}

/// The world's time, as the daemon keeps it at `socket` -- the prober's
/// clock set to it where it is the machine's -- in nanoseconds since the
/// Unix epoch.
///
/// # Errors
///
/// The daemon could not be asked, or had no time to answer.
pub(crate) fn now_at(socket: &Path) -> Result<u128, String> {
    let asking = || -> std::io::Result<String> {
        let mut stream = Uninterrupted::new(UnixStream::connect(socket)?, ANSWERING * 2);
        stream.write_all(question(1).as_bytes())?;
        let mut answer = String::new();
        BufReader::new(stream).read_line(&mut answer)?;
        Ok(answer)
    };
    asking()
        .map_err(|error| {
            format!(
                "the world's clock at {}: {}",
                socket.display(),
                said(&error)
            )
        })
        .and_then(|answer| time_of(&answer, 1))
}

/// [`now_at`] the daemon's [`SOCKET`].
///
/// # Errors
///
/// As [`now_at`].
pub(crate) fn now() -> Result<u128, String> {
    now_at(Path::new(SOCKET))
}

/// `serve-time <address>...`: the world's time servers' requests answered
/// at each address, NTP's and NTS key exchange's ports, by the servers at
/// [`SERVED_AT`] -- a time request after the world's clock was set
/// ([`now`]).
pub(crate) fn serve_time(arguments: &[String]) -> ExitCode {
    let served = |port| SocketAddr::V4(SocketAddrV4::new(SERVED_AT, port));
    serving(arguments, (NTP, NTS_KE), (served(NTP), served(NTS_KE)), now)
}

/// [`serve_time`] on the `ports` of time requests and key exchanges, the
/// requests handed on to `servers` once `now` set the world's clock: until
/// every thread of its ended, a failure where one panicked.
#[expect(
    clippy::print_stderr,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn serving(
    arguments: &[String],
    ports: (u16, u16),
    servers: (SocketAddr, SocketAddr),
    now: fn() -> Result<u128, String>,
) -> ExitCode {
    let addresses: Option<Vec<Ipv4Addr>> = arguments
        .iter()
        .map(|address| address.parse().ok())
        .collect();
    let Some(addresses) = addresses.filter(|addresses| !addresses.is_empty()) else {
        eprintln!("serve-time <address>...");
        return ExitCode::FAILURE;
    };
    match handing_on(&addresses, ports, servers, now) {
        Ok(handed) => joined(handed.threads),
        Err(why) => {
            eprintln!("serve-time: {why}");
            ExitCode::FAILURE
        }
    }
}

/// Every one of `threads` ended: a failure where one panicked.
fn joined(threads: Vec<std::thread::JoinHandle<()>>) -> ExitCode {
    let panicked = threads
        .into_iter()
        .map(std::thread::JoinHandle::join)
        .fold(false, |panicked, joined| panicked | joined.is_err());
    ExitCode::from(u8::from(panicked))
}

/// What [`handing_on`] serves: its threads, and the addresses it bound --
/// each address's time requests' and key exchanges'.
struct Handed {
    threads: Vec<std::thread::JoinHandle<()>>,
    bound: Vec<(SocketAddr, SocketAddr)>,
}

/// At each of `addresses`, on the ports of time requests and key exchanges,
/// every request handed on to the server of its kind -- `time_server`,
/// `key_exchange` -- each of those a thread of its own: a time request after
/// `now` set the world's clock.
fn handing_on(
    addresses: &[Ipv4Addr],
    (ntp, nts_ke): (u16, u16),
    (time_server, key_exchange): (SocketAddr, SocketAddr),
    now: fn() -> Result<u128, String>,
) -> Result<Handed, String> {
    let mut handed = Handed {
        threads: Vec::new(),
        bound: Vec::new(),
    };
    for address in addresses {
        let at = |port| SocketAddr::V4(SocketAddrV4::new(*address, port));
        let refused = |port| move |error: std::io::Error| format!("{}: {}", at(port), said(&error));
        let requests = UdpSocket::bind(at(ntp)).map_err(refused(ntp))?;
        let exchanges = TcpListener::bind(at(nts_ke)).map_err(refused(nts_ke))?;
        handed.bound.push((
            requests.local_addr().map_err(refused(ntp))?,
            exchanges.local_addr().map_err(refused(nts_ke))?,
        ));
        handed.threads.push(std::thread::spawn(move || {
            timed(&requests, time_server, now);
        }));
        handed.threads.push(std::thread::spawn(move || {
            for client in exchanges.incoming().flatten() {
                std::thread::spawn(move || piped(client, key_exchange));
            }
        }));
    }
    Ok(handed)
}

/// Every time request at `requests` handed on to the server at `to` once
/// `now` set the world's clock, and its answer handed back -- one that is
/// not answered in [`SERVED_WITHIN`] left, as a time server's client leaves
/// one lost. One the world's clock could not be set for is left too, and
/// said why: answered, it would carry a time no world keeps.
#[expect(
    clippy::print_stderr,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn timed(requests: &UdpSocket, to: SocketAddr, now: fn() -> Result<u128, String>) {
    let mut request = [0_u8; 1_500];
    while let Ok((length, client)) = requests.recv_from(&mut request) {
        if let Err(why) = now() {
            eprintln!("serve-time: a time request left unanswered: {why}");
            continue;
        }
        if let Some(answer) = answered_by(&request[..length], to) {
            let _ = requests.send_to(&answer, client);
        }
    }
}

/// `request` handed to the server at `to` from a socket of its own, and the
/// answer to it: the one whose origin is the request's transmit time (RFC
/// 5905, 7.3) -- none where nothing answered in [`SERVED_WITHIN`].
fn answered_by(request: &[u8], to: SocketAddr) -> Option<Vec<u8>> {
    let transmitted = request.get(40..48)?;
    let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).ok()?;
    sender.connect(to).ok()?;
    sender.send(request).ok()?;
    // Another's answer, or one to a request given up on, is passed over
    // within the same bound.
    let mut waiting = Uninterrupted::new(&sender, SERVED_WITHIN);
    waiting.set_deadline(Some(Instant::now() + SERVED_WITHIN));
    let mut answer = [0_u8; 1_500];
    loop {
        let length = waiting.received(|sender| sender.recv(&mut answer)).ok()?;
        if answer.get(24..32) == Some(transmitted) {
            return Some(answer[..length].to_vec());
        }
    }
}

/// `client`, a key exchange, piped to and from the server at `to` until
/// either closes.
///
/// # Errors
///
/// The server cannot be reached, or either stream not shared between the
/// two directions.
fn piped(client: TcpStream, to: SocketAddr) -> Result<(), std::io::Error> {
    let server = TcpStream::connect(to)?;
    let (mut from_client, mut to_server) = (client.try_clone()?, server.try_clone()?);
    let (mut to_client, mut from_server) = (client, server);
    let upstream = std::thread::spawn(move || {
        let _ = std::io::copy(&mut from_client, &mut to_server);
        to_server.shutdown(std::net::Shutdown::Write)
    });
    let _ = std::io::copy(&mut from_server, &mut to_client);
    let _ = to_client.shutdown(std::net::Shutdown::Write);
    let _ = upstream.join();
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
    use std::os::unix::net::UnixStream;
    use std::process::ExitCode;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use atomos_cryptography::tls::Uninterrupted;
    use atomos_test_world::clock;
    use atomos_testkit::timeout::Timeout;

    use super::{
        Keeper, LONGEST_LINE, Lines, answered_by, answering, asked, counting, emulated, handing_on,
        joined, kept, now_at, on_the_machine_s, opened, piped, serving, set,
    };

    #[test]
    fn a_span_is_counted_by_the_machine_s_clock_where_the_harness_answers_it_alone() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        // No port, as on the real clock: the prober's monotonic clock.
        let absent = directory.path().join("absent");
        assert!(!on_the_machine_s(&absent));
        // A host that tests has no port: its processor is no emulated one.
        assert!(!emulated());
        let counted = counting(&absent);
        let (first, second) = (counted(), counted());
        assert!(first <= second, "{first:?} then {second:?}");
        // A port, as on the virtual clock: the world's, which the daemon
        // keeps -- here none does.
        let port = directory.path().join("port");
        std::fs::write(&port, "").expect("a port");
        assert!(on_the_machine_s(&port));
        assert!(counting(&port)().is_err_and(|why| {
            why.starts_with(&format!("the world's clock at {}: ", super::SOCKET))
        }));
    }

    /// A port that says, on a channel, how many bytes each read of it took:
    /// what a harness waits for that writes its next bytes only once the
    /// port has read the ones before.
    struct Noticed {
        port: UnixStream,
        reads: std::sync::mpsc::Sender<usize>,
    }

    impl std::io::Read for Noticed {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let read = self.port.read(buffer)?;
            let _ = self.reads.send(read);
            Ok(read)
        }
    }

    impl std::io::Write for Noticed {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.port.write(bytes)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.port.flush()
        }
    }

    impl std::os::fd::AsFd for Noticed {
        fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
            self.port.as_fd()
        }
    }

    #[test]
    fn the_harness_is_asked_on_the_port_and_a_late_answer_passed_over() {
        let (port, harness) = UnixStream::pair().expect("a pair");
        let (reads, read) = std::sync::mpsc::channel();
        let mut port = Lines::new(Noticed { port, reads });
        let mut harness_writer = harness.try_clone().expect("cloned");
        // An answer to a question that was given up on, still there.
        let left = b"9 17\n";
        harness_writer.write_all(left).expect("left");
        let (given_up, told) = std::sync::mpsc::channel();
        let answering = std::thread::spawn(move || {
            let mut reader = BufReader::new(harness);
            let mut line = String::new();
            let mut asked = |line: &mut String| {
                line.clear();
                reader.read_line(line).expect("asked");
            };
            asked(&mut line);
            assert_eq!(line, "now 1\n");
            // Answered in two pieces: the second once the port has read
            // the first, which is then a head with no line in it.
            let head = b"1 18000000";
            harness_writer.write_all(head).expect("said");
            let mut taken = 0;
            while taken < left.len() + head.len() {
                taken += read
                    .recv_timeout(Timeout::Answer.duration())
                    .expect("the port read what it was sent");
            }
            harness_writer.write_all(b"00\n").expect("said");
            // The answer to the first, late, before the second's.
            asked(&mut line);
            harness_writer
                .write_all(b"1 99\n2 !not yet\n")
                .expect("said");
            asked(&mut line);
            harness_writer.write_all(b"soon\n").expect("said");
            asked(&mut line);
            // Never answered, then gone, once the question was given up on.
            told.recv_timeout(Timeout::Answer.duration())
                .expect("the question given up on");
        });
        assert_eq!(
            asked(&mut port, 1, Timeout::Answer.duration()),
            Ok(1_800_000_000)
        );
        assert_eq!(
            asked(&mut port, 2, Timeout::Answer.duration()),
            Err("the world's clock: not yet".to_owned())
        );
        assert_eq!(
            asked(&mut port, 3, Timeout::Answer.duration()),
            Err("the world's clock answered \"soon\", which is no answer".to_owned())
        );
        assert_eq!(
            asked(&mut port, 4, Duration::from_millis(100)),
            Err("the world's clock did not answer within 100 ms".to_owned())
        );
        given_up.send(()).expect("the harness's side waits for it");
        answering.join().expect("the harness's side");
        assert_eq!(
            asked(&mut port, 5, Timeout::Answer.duration()),
            Err("the world's clock closed its port".to_owned())
        );
    }

    #[test]
    fn a_late_answer_split_around_the_next_question_is_passed_over_whole() {
        // Its head came before question 8 was asked, its tail after: at
        // every byte it may be split at, question 8 is answered its own
        // time -- the tail never taken for a line of its own.
        let late = b"7 1799999999000000000\n";
        for head in 1..late.len() {
            let (port, harness) = UnixStream::pair().expect("a pair");
            let mut port = Lines::new(port);
            (&harness).write_all(&late[..head]).expect("its head");
            let answering = std::thread::spawn(move || {
                let mut line = String::new();
                BufReader::new(&harness)
                    .read_line(&mut line)
                    .expect("asked");
                assert_eq!(line, "now 8\n");
                (&harness).write_all(&late[head..]).expect("its tail");
                (&harness)
                    .write_all(b"8 1800000000000000000\n")
                    .expect("answered");
            });
            assert_eq!(
                asked(&mut port, 8, Timeout::Answer.duration()),
                Ok(1_800_000_000_000_000_000),
                "split after {head} bytes"
            );
            answering.join().expect("the harness's side");
        }
    }

    #[test]
    fn lines_read_the_same_wherever_the_reads_end() {
        // A late answer and the awaited one, as the port's reads may cut
        // them: once, twice, or not at all -- every cut, the same lines.
        let came = b"7 99\n8 !not yet\n";
        let whole = ["7 99\n", "8 !not yet\n"];
        for first in 0..=came.len() {
            for second in first..=came.len() {
                let mut lines = Lines::new(());
                let mut read = Vec::new();
                for piece in [&came[..first], &came[first..second], &came[second..]] {
                    lines.took(piece);
                    read.extend(std::iter::from_fn(|| lines.line()));
                }
                assert_eq!(read, whole, "cut after {first} and {second} bytes");
                assert_eq!(lines.pending, b"");
            }
        }
        // A head with no tail yet stays, and is no line.
        let mut lines = Lines::new(());
        lines.took(b"9 1");
        assert_eq!(lines.line(), None);
        lines.took(b"7\n");
        assert_eq!(lines.line().as_deref(), Some("9 17\n"));
        // A head longer than any answer, with no line break, is let go;
        // the next line reads whole.
        lines.took(&[b'9'; LONGEST_LINE]);
        assert_eq!(lines.pending.len(), LONGEST_LINE);
        lines.took(b"9");
        assert_eq!(lines.pending, b"");
        lines.took(b"3 5\n");
        assert_eq!(lines.line().as_deref(), Some("3 5\n"));
    }

    /// A port whose writes fail, as a device's may.
    struct Unwritable(UnixStream);

    impl std::io::Read for Unwritable {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            self.0.read(buffer)
        }
    }

    impl std::io::Write for Unwritable {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("unplugged"))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl std::os::fd::AsFd for Unwritable {
        fn as_fd(&self) -> std::os::fd::BorrowedFd<'_> {
            self.0.as_fd()
        }
    }

    #[test]
    fn a_port_that_takes_no_question_says_so_rather_than_waiting() {
        // Full, as a virtio port whose host side is not there blocks a
        // write: given up on within the patience.
        let (mut port, _harness) = UnixStream::pair().expect("a pair");
        port.set_nonblocking(true).expect("non-blocking");
        while port.write(&[0_u8; 4_096]).is_ok() {}
        port.set_nonblocking(false).expect("blocking");
        assert_eq!(
            asked(&mut Lines::new(port), 1, Duration::from_millis(100)),
            Err("the world's clock did not answer within 100 ms".to_owned())
        );
        // A write that fails, said.
        let (port, _harness) = UnixStream::pair().expect("a pair");
        assert_eq!(
            asked(
                &mut Lines::new(Unwritable(port)),
                1,
                Timeout::Answer.duration()
            ),
            Err("asking the world's clock: unplugged".to_owned())
        );
    }

    #[test]
    fn the_daemon_answers_the_world_s_time_and_sets_its_clock_where_it_is_the_machine_s() {
        static SET: Mutex<Vec<u128>> = Mutex::new(Vec::new());
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        // The machine's: the harness answers, and the clock is set to it.
        let (port, harness) = UnixStream::pair().expect("a pair");
        let setting = |time| {
            SET.lock().expect("the list").push(time);
            if time == 2 {
                Err("not permitted".to_owned())
            } else {
                Ok(())
            }
        };
        let keeper = Arc::new(Keeper::new(port, setting));
        let socket = directory.path().join("time.sock");
        answering(&socket, &keeper).expect("answering");
        let harness = std::thread::spawn(move || {
            let mut writer = harness.try_clone().expect("cloned");
            let mut reader = BufReader::new(harness);
            for time in [1_800_000_000_000_000_000, 2] {
                let mut line = String::new();
                reader.read_line(&mut line).expect("asked");
                let number = clock::asked(&line).expect("a question");
                writer
                    .write_all(clock::answer(number, Ok(time)).as_bytes())
                    .expect("said");
            }
        });
        assert_eq!(now_at(&socket), Ok(1_800_000_000_000_000_000));
        assert_eq!(
            now_at(&socket),
            Err("the world's clock: not permitted".to_owned())
        );
        harness.join().expect("the harness's side");
        assert_eq!(
            *SET.lock().expect("the list"),
            [1_800_000_000_000_000_000, 2]
        );
        // What is not asked for, said so.
        let mut stream = UnixStream::connect(&socket).expect("connected");
        stream.write_all(b"when\n").expect("asked");
        let mut answer = String::new();
        BufReader::new(stream)
            .read_line(&mut answer)
            .expect("answered");
        assert_eq!(
            answer,
            "0 !\"when\" is not asked here: `now` and a number is\n"
        );
        // A daemon that answers another question than it was asked.
        let other = directory.path().join("other.sock");
        let listener = std::os::unix::net::UnixListener::bind(&other).expect("bound");
        let answering_another = std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("asked");
            let mut line = String::new();
            BufReader::new(&stream)
                .read_line(&mut line)
                .expect("a question");
            (&stream).write_all(b"2 5\n").expect("said");
        });
        assert_eq!(
            now_at(&other),
            Err("the world's clock answered question 2, not 1".to_owned())
        );
        answering_another.join().expect("the other daemon");
        // A daemon that is not there, and a socket that cannot be made.
        assert!(
            now_at(&directory.path().join("nobody.sock"))
                .is_err_and(|why| why.starts_with("the world's clock at "))
        );
        assert!(answering(&directory.path().join("no/such/time.sock"), &keeper).is_err());
    }

    #[test]
    fn a_time_request_is_handed_on_after_the_clock_was_set_and_a_key_exchange_piped() {
        static ASKED: Mutex<usize> = Mutex::new(0);
        // The time server: answers each request with its transmit time as
        // the origin, after an answer to somebody else's.
        let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bound");
        let time_server = server.local_addr().expect("its address");
        std::thread::spawn(move || {
            let mut request = [0_u8; 1_500];
            while let Ok((length, client)) = server.recv_from(&mut request) {
                let mut answer = request[..length].to_vec();
                answer[0] = 0x24;
                server.send_to(&answer, client).expect("another's");
                answer[24..32].copy_from_slice(&request[40..48]);
                server.send_to(&answer, client).expect("answered");
            }
        });
        // The key exchange's server: says what it heard, back.
        let exchange = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bound");
        let key_exchange = exchange.local_addr().expect("its address");
        std::thread::spawn(move || {
            for stream in exchange.incoming().flatten() {
                let mut reading = stream.try_clone().expect("cloned");
                let mut heard = Vec::new();
                reading.read_to_end(&mut heard).expect("heard");
                (&stream).write_all(&heard).expect("said back");
            }
        });
        // Its own ports, which the kernel picks as it binds them; the
        // world's clock cannot be read for the first request, and is set
        // for every one after.
        let handed = handing_on(
            &[Ipv4Addr::LOCALHOST],
            (0, 0),
            (time_server, key_exchange),
            || {
                let mut asked = ASKED.lock().expect("counted");
                *asked += 1;
                if *asked == 1 {
                    Err("no account".to_owned())
                } else {
                    Ok(0)
                }
            },
        )
        .expect("handing on");
        let (ntp, nts_ke) = handed.bound[0];
        let client = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bound");
        let mut request = [0_u8; 48];
        request[0] = 0x23;
        for transmit in [b"unset at", b"transmit"] {
            request[40..48].copy_from_slice(transmit);
            client.send_to(&request, ntp).expect("asked");
        }
        let mut answer = [0_u8; 1_500];
        let length = Uninterrupted::new(&client, Timeout::Answer.duration())
            .received(|client| client.recv(&mut answer))
            .expect("answered");
        assert_eq!(&answer[24..32], b"transmit", "the first left unanswered");
        assert_eq!(length, 48);
        assert_eq!(
            *ASKED.lock().expect("counted"),
            2,
            "the clock asked for each"
        );
        // The key exchange, piped both ways.
        let mut exchanged = Uninterrupted::new(
            TcpStream::connect(nts_ke).expect("connected"),
            Timeout::Answer.duration(),
        );
        exchanged.write_all(b"ntske/1").expect("said");
        exchanged
            .get_ref()
            .shutdown(std::net::Shutdown::Write)
            .expect("ended");
        let mut heard = Vec::new();
        exchanged.read_to_end(&mut heard).expect("heard");
        assert_eq!(heard, b"ntske/1");
        // An address that is taken already, by what it handed on, refused.
        assert!(
            handing_on(
                &[Ipv4Addr::LOCALHOST],
                (ntp.port(), nts_ke.port()),
                (time_server, key_exchange),
                || Ok(0)
            )
            .is_err_and(|why| why.starts_with(&format!("{ntp}: ")))
        );
        // A request waiting at a socket that is given up on after it: handed
        // on, answered, and the relay ended with the socket.
        let ending = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bound");
        let at = ending.local_addr().expect("its address");
        // One too short to be a request first, which nothing answers.
        client.send_to(&request[..8], at).expect("said");
        request[40..48].copy_from_slice(b"the last");
        client.send_to(&request, at).expect("asked");
        ending
            .set_nonblocking(true)
            .expect("given up on when nothing waits");
        super::timed(&ending, time_server, || Ok(0));
        let length = Uninterrupted::new(&client, Timeout::Answer.duration())
            .received(|client| client.recv(&mut answer))
            .expect("answered");
        assert_eq!(&answer[24..length.min(32)], b"the last");
        // A server that never answers, and a request too short to be one.
        let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bound");
        let silent_at: SocketAddr = silent.local_addr().expect("its address");
        assert_eq!(answered_by(&request, silent_at), None);
        assert_eq!(answered_by(&request[..8], time_server), None);
    }

    #[test]
    fn the_machine_s_clock_is_kept_until_its_port_closes() {
        static SET: Mutex<Vec<u128>> = Mutex::new(Vec::new());
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (port, harness) = UnixStream::pair().expect("a pair");
        // The harness answers a time, then why it has none, then closes.
        let answering = std::thread::spawn(move || {
            let mut writer = harness.try_clone().expect("cloned");
            let mut reader = BufReader::new(harness);
            for (number, time) in [(1, Ok(1_800_000_000_000_000_000)), (2, Err("busy"))] {
                let mut line = String::new();
                reader.read_line(&mut line).expect("asked");
                assert_eq!(line, clock::question(number));
                writer
                    .write_all(clock::answer(number, time).as_bytes())
                    .expect("said");
            }
        });
        let socket = directory.path().join("time.sock");
        let setting = |time| {
            SET.lock().expect("the list").push(time);
            Ok(())
        };
        assert_eq!(kept(port, &socket, setting), Ok(()));
        answering.join().expect("the harness's side");
        assert_eq!(*SET.lock().expect("the list"), [1_800_000_000_000_000_000]);
        // Asked of the daemon now, the port closed.
        assert_eq!(
            now_at(&socket),
            Err("the world's clock: the world's clock closed its port".to_owned())
        );
        // A socket that cannot be made.
        let (port, _harness) = UnixStream::pair().expect("a pair");
        assert!(kept(port, &directory.path().join("no/time.sock"), setting).is_err());
    }

    #[test]
    fn a_port_is_opened_where_there_is_one_and_a_clock_set_only_to_a_time_the_kernel_keeps() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        assert!(matches!(opened(&directory.path().join("absent")), Ok(None)));
        let port = directory.path().join("port");
        std::fs::write(&port, "").expect("a port");
        assert!(matches!(opened(&port), Ok(Some(_))));
        assert!(
            opened(directory.path())
                .is_err_and(|why| why.starts_with(&format!("{}: ", directory.path().display())))
        );
        // Beyond what the kernel's clock counts, whoever sets it: no clock
        // set by the test.
        assert!(set(u128::MAX).is_err_and(|why| {
            why.starts_with(&format!("setting the prober's clock to {} ns: ", u128::MAX))
        }));
        assert!(
            set(u128::from(i64::MAX.unsigned_abs()) * 1_000_000_000)
                .is_err_and(|why| why.starts_with("setting the prober's clock: "))
        );
    }

    #[test]
    fn serve_time_is_handed_addresses_and_fails_where_it_cannot_serve_them() {
        let unset = || Err("unset".to_owned());
        let servers = (
            SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
        );
        assert_eq!(serving(&[], (0, 0), servers, unset), ExitCode::FAILURE);
        assert_eq!(super::serve_time(&[]), ExitCode::FAILURE, "no address");
        // The daemon's own clock, where no daemon runs: why, said.
        assert!(
            super::now().is_err_and(
                |why| why.starts_with(&format!("the world's clock at {}: ", super::SOCKET))
            ),
            "a daemon answered at {}",
            super::SOCKET
        );
        assert_eq!(
            serving(&["nowhere".to_owned()], (0, 0), servers, unset),
            ExitCode::FAILURE
        );
        let taken = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bound");
        let port = taken.local_addr().expect("its address").port();
        assert_eq!(
            serving(&["127.0.0.1".to_owned()], (port, 0), servers, unset),
            ExitCode::FAILURE
        );
        // Served, on ports of its own, for as long as its threads run: a
        // failure would have ended it at once, and said so within the
        // window watched.
        let (ended, said) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = ended.send(serving(&["127.0.0.1".to_owned()], (0, 0), servers, unset));
        });
        assert_eq!(
            said.recv_timeout(Duration::from_millis(200)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout),
            "serve-time ended"
        );
        // Threads that ended, one of them by a panic.
        assert_eq!(joined(vec![std::thread::spawn(|| {})]), ExitCode::SUCCESS);
        assert_eq!(
            joined(vec![
                std::thread::spawn(|| panic!("ended")),
                std::thread::spawn(|| {})
            ]),
            ExitCode::FAILURE
        );
    }

    #[test]
    fn a_key_exchange_to_a_server_that_is_not_there_is_not_piped() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bound");
        let client =
            TcpStream::connect(listener.local_addr().expect("its address")).expect("connected");
        let (_held, refusing) = atomos_testkit::listening::refusing();
        assert!(piped(client, SocketAddr::V4(refusing)).is_err());
    }
}
