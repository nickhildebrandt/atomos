// SPDX-License-Identifier: Apache-2.0

//! The world's clock (decision 0132): the time the world the prober stands
//! for keeps, which its time servers serve, its certificates and signatures
//! are judged by, and a flood's budget is counted in.
//!
//! The prober runs no keeper of its own clock: this daemon holds it to a
//! true clock itself, one way on either clock -- stepped by how far the
//! true clock is ahead of it at every time request it serves and every
//! [`RESET`] besides, the kernel's clock marked synchronised, and the
//! synchronisation the world's time servers serve published anew
//! ([`INTERFACE`]) -- the prober's own `atomos-time.service` stopped first,
//! which would steer it as well.
//! Stepped by a length, not set to a time read before: the kernel adds it
//! to the clock as it is when the step is made, so that a prober held off
//! its processor after its clock was read against the true one -- as a
//! host running many machines holds one for milliseconds -- is not left
//! behind by that long (inferred, not reproduced, to be the cause of the
//! clocked tests' step a poll late, 2026-12-28; M5.276). Which clock is
//! true is the one thing that differs:
//!
//! - On the real clock, the hypervisor's ([`HYPERVISOR`], read by the
//!   daemon's own reader, [`Ptp`]): the host's, which the machine's follows
//!   too. Between two steps the prober's clock runs at
//!   the hypervisor's pace, and a span is counted by its monotonic clock
//!   ([`counting`]). The two are read against each other in one call, so
//!   the step is whole however long the prober is held.
//! - On the virtual clock, no clock outside the machine keeps pace with the
//!   machine's own, which leaps to its next timer whenever it idles and runs
//!   at its instructions' pace while it works (measurement 0108): the world
//!   keeps the machine's. The harness answers it on a port of the prober's
//!   own, [`PORT`] -- the host's clock less how far the machine's is behind
//!   it (measurement 0120). Between two steps, the prober's clock runs at
//!   the host's pace and the machine's at its own; a time server reads the
//!   world's time to the millisecond, and everything else behind the
//!   machine's by at most what the machine's clock runs in a second of the
//!   host's (measurement 0120: under a second where it works, up to a minute
//!   where it idles). The answer is read against the prober's clock as it
//!   comes: a hold between its coming and that reading still leaves the
//!   clock behind by it, as how late the answer came does (the harness's
//!   query of QEMU, up to 325 ms in measurement 0120).
//!
//! The daemon keeps it and answers it at [`SOCKET`], to itself run again in
//! a network's namespace, in the line the harness answers it in
//! (`atomos_test_world::clock`): a numbered question, and the nanoseconds since
//! the Unix epoch answered under its number, or `!` and why there are none.
//!
//! The world's time servers are atomos's own, `atomos-time serve`, which
//! speaks NTS and serves the clock of the kernel it runs on as this daemon
//! says it is kept: over the time service's own interface,
//! `de.ts13.atomos.Time`, served at [`INTERFACE`] by the interface's one
//! server ([`atomos_time_interface::server`]) as the time service serves
//! its own, which every server it starts follows (`atomos-time serve
//! INTERFACE`, `super::world`). On the virtual clock each listens at
//! [`SERVED_AT`] behind this daemon run again as `serve-time`, which answers
//! at every address of the world's time servers in its namespace: a time
//! request has the world's clock stepped and is handed on, its answer handed
//! back; a key exchange is handed on as it is, from the address it was
//! asked at, so that the server takes each world server's exchanges as a
//! peer's of its own. On the real clock no request needs the clock stepped
//! before it is answered -- it runs at the hypervisor's pace between two
//! steps -- and the servers listen at their addresses
//! themselves.

use std::fs::File;
use std::io::{BufRead as _, BufReader, ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsFd;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::ExitCode;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;
use atomos_error::said;
use atomos_syscall::event::{PollFd, PollFlags, poll};
use atomos_syscall::net::{self, AddressFamily, SocketType};
use atomos_syscall::ptp::{OffsetSample, narrowest, ptp_sys_offset};
use atomos_syscall::time::{
    ClockId, Timespec, Timex, TimexModes, TimexStatus, clock_adjtime, clock_gettime,
};
use atomos_syscall_process::Errno;
use atomos_test_world::clock::{question, read, serve};
use atomos_time_interface::server::Product;
use atomos_time_interface::serving::Serving;
use atomos_time_interface::{LeapSecond, Standing, Synchronisation};

/// Where the harness answers the machine's time, on the virtual clock: the
/// port QEMU's virtio console names `de.ts13.atomos.clock`, which udev links
/// here.
pub(crate) const PORT: &str = concat!(
    "/dev/virtio-ports/",
    atomos_namespace::reverse_domain!("clock")
);

/// Where the daemon answers the world's time.
pub(crate) const SOCKET: &str = "/run/atomos-probe/time.sock";

/// Where the daemon serves the world's clock's synchronisation, which the
/// world's time servers answer with (`atomos-time serve INTERFACE`): the
/// time service's own interface, `de.ts13.atomos.Time`
/// ([`atomos_time_interface::INTERFACE`], whose name the socket bears, as
/// the time service's own does), published anew at every step.
pub(crate) const INTERFACE: &str = "/run/atomos-probe/clock/de.ts13.atomos.Time";

/// Where udev names KVM's clock, the hypervisor's: a PTP clock the guest
/// reads alone, which the host keeps.
pub(crate) const HYPERVISOR: &str = "/dev/ptp_kvm";

/// How many readings of the hypervisor's clock one request asks for, of
/// which the narrowest is taken: a reading the processor was taken from in
/// the middle of is wide, and one of five is not.
const SAMPLES: usize = 5;

/// Nanoseconds in a second.
const NANOSECONDS: i128 = 1_000_000_000;

/// How closely the prober's clock is kept to the true one, which the
/// synchronisation says as its root dispersion and the kernel as its
/// errors: the relay's milliseconds on the virtual clock, between the
/// harness's answer and the server's reading of the clock (decision 0132)
/// -- far more than a reading of the hypervisor's clock is off on the real
/// one, some microseconds. One bound for both, the worse one's.
pub(crate) const KEPT_WITHIN: Duration = Duration::from_millis(10);

/// Where the world's clock is kept from and answered: the harness's port,
/// the hypervisor's clock, the daemon's socket, the interface its
/// synchronisation is served on, and how the prober's clock is stepped and
/// read.
pub(super) struct Keeping {
    /// The harness's port, which a prober on the virtual clock alone has.
    pub(super) port: &'static str,
    /// The hypervisor's clock, which a prober on KVM has.
    pub(super) hypervisor: &'static str,
    /// Where the daemon answers the world's time.
    pub(super) socket: &'static str,
    /// Where the world's clock's synchronisation is served.
    pub(super) interface: &'static str,
    /// How the prober's clock is stepped by a length, in nanoseconds.
    pub(super) step: fn(i128) -> Result<(), String>,
    /// How the prober's clock is read.
    pub(super) wall: fn() -> Result<Timespec, Errno>,
    /// How far the world's time is ahead of the true clock, in nanoseconds:
    /// the world file's `offset`, nought where it has none.
    pub(super) ahead: i64,
}

/// The prober's: [`PORT`], [`HYPERVISOR`], [`SOCKET`], [`INTERFACE`],
/// [`step`] and [`wall`].
pub(super) const PROBER: Keeping = Keeping {
    port: PORT,
    hypervisor: HYPERVISOR,
    socket: SOCKET,
    interface: INTERFACE,
    step,
    wall,
    ahead: 0,
};

impl Keeping {
    /// The prober's ([`PROBER`]) with the world's time `ahead` of the true
    /// clock by that many nanoseconds: the world file's `offset`.
    pub(super) const fn prober_ahead(ahead: i64) -> Self {
        Self { ahead, ..PROBER }
    }

    /// The true clock the prober's is kept to: the harness's, where its port
    /// is there -- on the virtual clock -- and else the hypervisor's, where
    /// its clock is; none where neither is.
    ///
    /// # Errors
    ///
    /// The harness's port or the hypervisor's clock is there and cannot be
    /// opened.
    pub(super) fn truth(&self) -> Result<Option<Box<dyn Truth>>, String> {
        if let Some(port) = opened(Path::new(self.port))? {
            return Ok(Some(Box::new(Harness::new(port, Arc::new(self.wall)))));
        }
        let hypervisor = Path::new(self.hypervisor);
        if !hypervisor.exists() {
            return Ok(None);
        }
        let clock = File::open(hypervisor)
            .map_err(|error| format!("{}: {}", hypervisor.display(), said(&error)))?;
        Ok(Some(Box::new(Hypervisor(Ptp(clock)))))
    }
}

/// How the prober's clock is read: shared by the harness, which compares
/// its answers with it, and the keeper, which reads it after a step.
pub(super) type Wall = Arc<dyn Fn() -> Result<Timespec, Errno> + Send + Sync>;

/// How the prober's clock is stepped by a length, in nanoseconds.
pub(super) type Step = Arc<dyn Fn(i128) -> Result<(), String> + Send + Sync>;

/// A true clock, which the prober's is kept to.
pub(super) trait Truth: Send {
    /// How far the true clock is ahead of the prober's now, in
    /// nanoseconds, behind where negative.
    ///
    /// # Errors
    ///
    /// Why it has no reading.
    fn ahead(&mut self) -> Result<i128, String>;

    /// Its kind, as a server of stratum 1 names its reference clock (RFC
    /// 5905, 7.3, "Reference ID"): up to four ASCII letters, padded with
    /// noughts.
    fn reference(&self) -> [u8; 4];
}

/// The harness, asked on its port, each question numbered anew: the
/// machine's time on the virtual clock, against the prober's clock read by
/// `wall` as the answer came.
struct Harness<P> {
    port: Lines<P>,
    asked: u64,
    wall: Wall,
}

impl<P> Harness<P> {
    /// The harness at `port`, asked nothing yet, its answers compared with
    /// the clock `wall` reads.
    fn new(port: P, wall: Wall) -> Self {
        Self {
            port: Lines::new(port),
            asked: 0,
            wall,
        }
    }
}

impl<P: Read + Write + AsFd + Send> Truth for Harness<P> {
    /// The harness's time less the prober's clock read as its answer came.
    /// A hold of the prober after that reading is no part of it; a hold
    /// between the answer's coming and the reading is, as how late the
    /// answer came after the harness read the machine's time (the
    /// harness's own, measurement 0120).
    fn ahead(&mut self) -> Result<i128, String> {
        self.asked += 1;
        let time = asked(&mut self.port, self.asked, ANSWERING)?;
        let wall =
            (self.wall)().map_err(|error| format!("the prober's clock: {}", said(&error)))?;
        // A time the protocol carries is under 2^64 ns.
        Ok(i128::try_from(time).unwrap_or(i128::MAX) - nanoseconds(wall))
    }

    /// `QEMU`: the time its hypervisor accounts the machine's clock at.
    fn reference(&self) -> [u8; 4] {
        *b"QEMU"
    }
}

/// The hypervisor's clock: the host's, on the real clock.
struct Hypervisor<C>(C);

impl<C: Ahead + Send> Truth for Hypervisor<C> {
    /// How far the hypervisor's clock is ahead of the prober's, as one
    /// reading of both says it.
    fn ahead(&mut self) -> Result<i128, String> {
        self.0
            .ahead()
            .map(i128::from)
            .map_err(|error| format!("the hypervisor's clock: {}", said(&error)))
    }

    /// `PHC`: a PTP hardware clock, as the kernel names the hypervisor's.
    fn reference(&self) -> [u8; 4] {
        *b"PHC\0"
    }
}

/// The prober's wall clock, as the kernel reads it.
fn wall() -> Result<Timespec, Errno> {
    clock_gettime(ClockId::Realtime)
}

/// A clock read against the prober's wall clock.
trait Ahead {
    /// How far it is ahead of the wall clock now, in nanoseconds.
    ///
    /// # Errors
    ///
    /// The kernel's, where it could not be read.
    fn ahead(&mut self) -> Result<i64, Errno>;
}

/// The hypervisor's clock, open: a PTP clock, read by `PTP_SYS_OFFSET`,
/// which every PTP clock's driver answers -- readings of the device each
/// between two of the wall clock, of which the narrowest is taken. The time
/// service asks KVM's cross-timestamp first, which has no window at all
/// (`atomos-time`'s `hypervisor`); here a window of microseconds is far
/// inside the bound the prober's clock is kept to, [`KEPT_WITHIN`], and the
/// smallest reader that holds it is the one every driver answers.
struct Ptp(File);

impl Ahead for Ptp {
    fn ahead(&mut self) -> Result<i64, Errno> {
        ahead_by(&ptp_sys_offset(&self.0, SAMPLES)?)
    }
}

/// How far the device is ahead of the wall clock by `samples`: by the
/// sample of the narrowest window ([`narrowest`]), its uncertainty far
/// inside [`KEPT_WITHIN`].
///
/// # Errors
///
/// [`Errno::NODATA`] where no window closed after it opened.
fn ahead_by(samples: &[OffsetSample]) -> Result<i64, Errno> {
    narrowest(samples)
        .map(|reading| reading.offset)
        .ok_or(Errno::NODATA)
}

/// `time` in nanoseconds since 1970.
fn nanoseconds(time: Timespec) -> i128 {
    i128::from(time.tv_sec) * 1_000_000_000 + i128::from(time.tv_nsec)
}

/// What is said of a port the harness closed: its QEMU ended.
const CLOSED: &str = "the world's clock closed its port";

/// How long the harness is given to answer: it asks the machine's
/// hypervisor, which walks the code it translated first (59 ms at the
/// median over a long run, 325 ms at the most: measurement 0120).
const ANSWERING: Duration = Duration::from_secs(5);

/// How often the prober's clock is stepped to the world's between the time
/// requests it serves: what else it judges by its clock -- a certificate's
/// dates, a signature's time -- is then behind the machine's by at most what
/// its clock runs in a second of the host's.
const RESET: Duration = Duration::from_secs(1);

/// Where the world's time servers listen in each namespace the prober is
/// the world in, behind `serve-time`.
pub(crate) const SERVED_AT: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 123);

/// NTP's port (RFC 5905).
pub(crate) const NTP: u16 = 123;

/// NTS key exchange's port (RFC 8915).
pub(crate) const NTS_KE: u16 = 4460;

/// How long a time server is given to answer a request handed on.
const SERVED_WITHIN: Duration = Duration::from_secs(2);

/// The world's clock as the daemon keeps it: how far the true clock is
/// ahead of the prober's, and the world ahead of that, the prober's clock
/// stepped by both by `step` and read back by `wall`, and the world's
/// clock's synchronisation published anew by `serving`.
struct Keeper {
    truth: Mutex<Box<dyn Truth>>,
    ahead: i64,
    step: Step,
    wall: Wall,
    serving: Serving,
}

impl Keeper {
    /// The world's clock read from `truth`, `ahead` nanoseconds ahead of
    /// it, the prober's clock stepped by `step` and read by `wall`, its
    /// synchronisation published by `serving`.
    fn new(
        (truth, ahead): (Box<dyn Truth>, i64),
        (step, wall): (Step, Wall),
        serving: Serving,
    ) -> Self {
        Self {
            truth: Mutex::new(truth),
            ahead,
            step,
            wall,
            serving,
        }
    }

    /// The world's time now: the prober's clock stepped by how far the
    /// world's is ahead of it, read back, and its synchronisation published
    /// with that one reading, so that the prober's clock, what its time
    /// servers serve and every date the prober judges move together. A step, not a
    /// time set: however long the prober is held between the reading and
    /// the step, the kernel adds the length to the clock as it is then.
    fn now(&self) -> Result<u128, String> {
        // The true clock held until the clock is stepped: two readings
        // never step it at once.
        let mut truth = self.truth.lock().unwrap_or_else(PoisonError::into_inner);
        (self.step)(truth.ahead()? + i128::from(self.ahead))?;
        let read =
            (self.wall)().map_err(|error| format!("the prober's clock: {}", said(&error)))?;
        let time = u128::try_from(nanoseconds(read))
            .map_err(|_| "the prober's clock reads a time before 1970".to_owned())?;
        self.serving
            .publish(synchronisation(time, truth.reference()));
        Ok(time)
    }
}

/// The world's clock's synchronisation, set to `time` from the true clock
/// of the kind `reference` names, as the time service says its own:
/// synchronised, kept to within [`KEPT_WITHIN`] at stratum 1, with no leap
/// second ahead (RFC 5905, 7.3), updated at `time`.
fn synchronisation(time: u128, reference: [u8; 4]) -> Synchronisation {
    Synchronisation {
        standing: Standing::Synchronised,
        stratum: 1,
        reference: u32::from_be_bytes(reference),
        root_delay: Some(0),
        root_dispersion: i64::try_from(KEPT_WITHIN.as_nanos()).ok(),
        updated: i64::try_from(time).ok(),
        leap: LeapSecond::None,
        ..Synchronisation::default()
    }
}

/// What the daemon says it is, serving the world's clock's synchronisation
/// (`org.varlink.service.GetInfo`).
const PRODUCT: Product = Product {
    name: "atomos-testd",
    version: atomos_version::STATED,
};

/// The interface's socket bound at `interface`, in a directory made for it
/// where there is none -- a socket left from before taken away first --
/// and everyone's to connect to (0666): the world's time servers run under
/// an account systemd makes for each (`DynamicUser=`).
///
/// # Errors
///
/// The directory or the socket could not be made.
pub(crate) fn bound(interface: &Path) -> Result<UnixListener, String> {
    let failed = |error: std::io::Error| format!("{}: {}", interface.display(), said(&error));
    std::fs::create_dir_all(interface.parent().unwrap_or(Path::new("/"))).map_err(failed)?;
    match std::fs::remove_file(interface) {
        Err(error) if error.kind() != ErrorKind::NotFound => return Err(failed(error)),
        _ => {}
    }
    let listener = UnixListener::bind(interface).map_err(failed)?;
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the world's socket, just bound, everyone's to connect to as the time \
                  service's own socket unit makes its socket (0666); granted to this file by \
                  D-20270101-2139"
    )]
    std::fs::set_permissions(interface, std::fs::Permissions::from_mode(0o666)).map_err(failed)?;
    Ok(listener)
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
#[expect(
    clippy::disallowed_methods,
    reason = "a wait of its own over poll(2), standing when the row came, granted until 08-onebackoff takes it onto `poll_until`, by 2027-03-26 (ci/owners.tsv, decision 0149)"
)]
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

/// The world's clock kept from `truth`, and answered at `socket`: the
/// prober's clock stepped by each of its readings and read back by
/// `clock`'s two, and its synchronisation served at `interface` and
/// published anew, at every time asked and every [`RESET`] besides -- until
/// the harness closes its port.
///
/// # Errors
///
/// A socket cannot be made.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(super) fn kept(
    truth: (Box<dyn Truth>, i64),
    (socket, interface): (&Path, &Path),
    clock: (Step, Wall),
) -> Result<(), String> {
    // A clock unset until the keeper's first step, served by the
    // interface's one server on a thread of its own; what it says goes to
    // the console the daemon's lines go to.
    let started = Serving::started(
        bound(interface)?,
        PRODUCT,
        Synchronisation::default(),
        Box::new(|(_, _, note): atomos_journal::Said| {
            eprintln!("the world's clock's interface: {note}");
        }),
    );
    let serving = started.map_err(|error| format!("{}: {}", interface.display(), said(&error)))?;
    let keeper = Arc::new(Keeper::new(truth, clock, serving));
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
                reason = "sampling: the prober's clock stepped to the world's every RESET: it drifts from \
                          the world's all the time, and nothing marks a drift"
            )]
            std::thread::sleep(RESET);
        }
    });
    Ok(())
}

/// The prober's clock stepped by `length` nanoseconds, back where
/// negative, and marked synchronised: what [`kept`] steps it with,
/// `clock_adjtime(2)` of the wall clock twice.
///
/// # Errors
///
/// As [`settled`].
fn step(length: i128) -> Result<(), String> {
    settled(length, adjusted)
}

/// `asked` made of the wall clock's discipline, `clock_adjtime(2)`: the
/// discipline as the call left it. The daemon's one call of it: the
/// prober's clock marked synchronised here, a machine's marked
/// unsynchronised by `mark-unsynchronised` (`crate::unsynchronised`).
///
/// # Errors
///
/// The kernel's: `EPERM` for a write without `CAP_SYS_TIME`.
pub(crate) fn adjusted(asked: &Timex) -> Result<Timex, Errno> {
    clock_adjtime(asked).map(|(_, now)| now)
}

/// The wall clock stepped by `length` nanoseconds (`ADJ_SETOFFSET`), and
/// then marked synchronised ([`marked`]), each by `adjusting`. A step drops
/// what the kernel's loop and an `adjtime(3)` still had to slew, and marks
/// the clock unsynchronised with a maximum error of 16 s (`ntp_clear`, as
/// setting it does), so the mark comes after.
///
/// # Errors
///
/// The step is longer than the clock holds, or the kernel refused either
/// call -- a step to a moment it cannot hold among them (`EINVAL`): the
/// daemon may not step the clock.
fn settled(
    length: i128,
    mut adjusting: impl FnMut(&Timex) -> Result<Timex, Errno>,
) -> Result<(), String> {
    let seconds = i64::try_from(length.div_euclid(NANOSECONDS))
        .map_err(|_| format!("stepping the prober's clock by {length} ns: beyond the clock"))?;
    let stepping = Timex {
        modes: TimexModes::SETOFFSET,
        time: Timespec {
            tv_sec: seconds,
            // Under a second, which an i64 holds.
            tv_nsec: i64::try_from(length.rem_euclid(NANOSECONDS)).unwrap_or(0),
        },
        ..Timex::READ
    };
    let refused = |error: Errno| format!("stepping the prober's clock: {}", said(&error));
    adjusting(&stepping).map_err(refused)?;
    adjusting(&marked()).map(drop).map_err(refused)
}

/// What marks the wall clock synchronised: its status rewritten whole and
/// empty -- `STA_UNSYNC` cleared, no leap second ahead, and the kernel's own
/// discipline (`STA_PLL`, `STA_FLL`, the pulse's) taken off -- any frequency
/// correction the time service left taken off too, as the prober's clock is
/// stepped, never steered, and its errors [`KEPT_WITHIN`], in microseconds. A
/// clock marked so stays marked between two steps: the kernel marks it
/// unsynchronised only once its maximum error, grown by 500 parts per
/// million a second, passes 16 s.
fn marked() -> Timex {
    let within = i64::try_from(KEPT_WITHIN.as_micros()).unwrap_or(i64::MAX);
    Timex {
        modes: TimexModes::STATUS
            | TimexModes::FREQUENCY
            | TimexModes::MAXERROR
            | TimexModes::ESTERROR,
        status: TimexStatus::empty(),
        freq: 0,
        maxerror: within,
        esterror: within,
        ..Timex::READ
    }
}

/// `keeper`'s time answered at `socket`, from a thread of its own: a
/// socket left from before taken away first.
#[expect(
    clippy::disallowed_methods,
    reason = "a debt of ci/listeners.tsv, 06-servingusers6's to move (decision 0381)"
)]
fn answering(socket: &Path, keeper: &Arc<Keeper>) -> Result<(), String> {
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
fn answered(stream: UnixStream, keeper: &Keeper) -> Result<(), std::io::Error> {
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

/// `serve-time ADDRESS...`: the world's time servers' requests answered
/// at each address, NTP's and NTS key exchange's ports, by the servers at
/// [`SERVED_AT`] -- a time request after the world's clock was set
/// ([`now`]).
pub(crate) fn serve_time(addresses: &[Ipv4Addr]) -> ExitCode {
    let served = |port| SocketAddr::V4(SocketAddrV4::new(SERVED_AT, port));
    serving(addresses, (NTP, NTS_KE), (served(NTP), served(NTS_KE)), now)
}

/// [`serve_time`] on the `ports` of time requests and key exchanges, the
/// requests handed on to `servers` once `now` set the world's clock: until
/// every thread of its ended, a failure where one panicked.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn serving(
    addresses: &[Ipv4Addr],
    ports: (u16, u16),
    servers: (SocketAddr, SocketAddr),
    now: fn() -> Result<u128, String>,
) -> ExitCode {
    match handing_on(addresses, ports, servers, now) {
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
#[expect(
    clippy::disallowed_methods,
    reason = "a debt of ci/listeners.tsv, 06-servingusers6's to move (decision 0381)"
)]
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
    clippy::disallowed_macros,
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
/// either closes -- from the address the client asked at, so that the
/// server hears each of the world's servers as a peer of its own:
/// `atomos-time serve` takes four exchanges from one address at a time
/// (its `PER_PEER`), and a router asks all its servers at once, six on the
/// long run's (measurement 0414, roadmap M5.239).
///
/// # Errors
///
/// The server cannot be reached from that address, or either stream not
/// shared between the two directions.
fn piped(client: TcpStream, to: SocketAddr) -> Result<(), std::io::Error> {
    let server = connected_from(client.local_addr()?.ip(), to)?;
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

/// A connection to `to` from the address `from`, its port the kernel's
/// choice: `connect(2)` after `bind(2)`, which the standard library's
/// streams do not offer.
///
/// # Errors
///
/// `from` is no address of this machine's, or nothing listens at `to`.
fn connected_from(from: IpAddr, to: SocketAddr) -> Result<TcpStream, std::io::Error> {
    let family = match to {
        SocketAddr::V4(_) => AddressFamily::INET,
        SocketAddr::V6(_) => AddressFamily::INET6,
    };
    let socket = net::socket(family, SocketType::STREAM, None)?;
    net::bind(&socket, &SocketAddr::new(from, 0))?;
    net::connect(&socket, &to)?;
    Ok(TcpStream::from(socket))
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
    use std::os::unix::net::UnixStream;
    use std::process::ExitCode;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use atomos_cryptography::tls::Uninterrupted;
    use atomos_syscall::ptp::OffsetSample;
    use atomos_syscall::time::{Timespec, Timex, TimexModes, TimexStatus};
    use atomos_syscall_process::Errno;
    use atomos_test_world::clock;
    use atomos_testkit::timeout::Timeout;
    use atomos_time_interface::client::Client;
    use atomos_time_interface::serving::Serving;
    use atomos_time_interface::{LeapSecond, Synchronisation};

    use super::{
        Harness, Keeper, Keeping, LONGEST_LINE, Lines, Truth, answered_by, answering, asked, bound,
        counting, emulated, handing_on, joined, kept, now_at, on_the_machine_s, opened, piped,
        serving, step, synchronisation, wall,
    };

    /// The world's clock's interface served at `interface`, as the daemon
    /// serves it: a clock unset until a synchronisation is published.
    fn served_at(interface: &std::path::Path) -> Serving {
        Serving::started(
            bound(interface).expect("bound"),
            super::PRODUCT,
            Synchronisation::default(),
            Box::new(drop),
        )
        .expect("served")
    }

    /// What the world's clock's interface at `interface` says now, asked
    /// by the interface's one client as the world's time servers ask it.
    fn said_at(interface: &std::path::Path) -> Synchronisation {
        Client::connect(interface)
            .and_then(|mut client| client.status(Timeout::Answer.duration()))
            .expect("answered")
    }

    /// The harness at `port`, as a true clock, its answers compared with
    /// `clock`.
    fn harnessed(port: UnixStream, clock: &Simulated) -> Box<dyn Truth> {
        Box::new(Harness::new(port, clock.wall()))
    }

    /// The prober's clock as a test keeps it: a wall clock, in nanoseconds
    /// since 1970, which a step moves and the test moves on, and every step
    /// asked of it. Like the kernel's, it refuses a step to a moment before
    /// 1970 (`EINVAL`), and here one of a length the test names.
    #[derive(Clone)]
    struct Simulated(Arc<Mutex<(i128, Vec<i128>)>>);

    impl Simulated {
        /// A clock at `time`.
        fn at(time: i128) -> Self {
            Self(Arc::new(Mutex::new((time, Vec::new()))))
        }

        /// Its time now.
        fn time(&self) -> i128 {
            self.0.lock().expect("the clock").0
        }

        /// Its time moved on by `span`, as time passes.
        fn passed(&self, span: i128) {
            self.0.lock().expect("the clock").0 += span;
        }

        /// The steps asked of it, taken or refused.
        fn steps(&self) -> Vec<i128> {
            self.0.lock().expect("the clock").1.clone()
        }

        /// How it is read.
        fn wall(&self) -> super::Wall {
            let clock = self.clone();
            Arc::new(move || {
                let time = clock.time();
                Ok(Timespec {
                    tv_sec: i64::try_from(time.div_euclid(1_000_000_000)).expect("seconds"),
                    tv_nsec: i64::try_from(time.rem_euclid(1_000_000_000)).expect("nanoseconds"),
                })
            })
        }

        /// How it is stepped, a step of `refused` refused.
        fn step(&self, refused: Option<i128>) -> super::Step {
            let clock = self.clone();
            Arc::new(move |length| {
                let mut held = clock.0.lock().expect("the clock");
                held.1.push(length);
                if Some(length) == refused {
                    return Err("not permitted".to_owned());
                }
                if held.0 + length < 0 {
                    return Err("Invalid argument".to_owned());
                }
                held.0 += length;
                Ok(())
            })
        }

        /// Its reading and its stepping, as the keeper takes them.
        fn kept(&self, refused: Option<i128>) -> (super::Step, super::Wall) {
            (self.step(refused), self.wall())
        }
    }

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
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn the_daemon_answers_the_world_s_time_and_sets_its_clock_where_it_is_the_machine_s() {
        let directory = atomos_testkit::shallow::directory("testd-clock").expect("a directory");
        // The machine's: the harness answers, and the clock is stepped by
        // how far that is ahead of it -- its second answer's step refused.
        let (port, harness) = UnixStream::pair().expect("a pair");
        let (prober, machine) = (1_700_000_000_000_000_000_i128, 1_800_000_000_000_000_000);
        let clock = Simulated::at(prober);
        let interface = directory.path().join("de.ts13.atomos.Time");
        let keeper = Arc::new(Keeper::new(
            (harnessed(port, &clock), 0),
            clock.kept(Some(2 - machine)),
            served_at(&interface),
        ));
        let socket = directory.path().join("time.sock");
        answering(&socket, &keeper).expect("answering");
        let harness = std::thread::spawn(move || {
            let mut writer = harness.try_clone().expect("cloned");
            let mut reader = BufReader::new(harness);
            for (asked, time) in [(1, 1_800_000_000_000_000_000), (2, 2)] {
                let mut line = String::new();
                reader.read_line(&mut line).expect("asked");
                let number = clock::asked(&line).expect("a question");
                assert_eq!(number, asked, "each question numbered anew");
                writer
                    .write_all(clock::answer(number, Ok(time)).as_bytes())
                    .expect("said");
            }
        });
        assert_eq!(now_at(&socket), Ok(1_800_000_000_000_000_000));
        // The synchronisation the world's time servers serve, as the time
        // service says its own: synchronised at stratum 1 to the machine's
        // clock as its hypervisor accounts it, kept within the bound, no
        // leap second ahead, updated at the time it was set to (RFC 5905,
        // 7.3).
        assert_eq!(
            said_at(&interface),
            Synchronisation {
                standing: atomos_time_interface::Standing::Synchronised,
                stratum: 1,
                reference: u32::from_be_bytes(*b"QEMU"),
                root_delay: Some(0),
                root_dispersion: Some(10_000_000),
                updated: Some(1_800_000_000_000_000_000),
                leap: LeapSecond::None,
                ..Synchronisation::default()
            }
        );
        assert_eq!(
            now_at(&socket),
            Err("the world's clock: not permitted".to_owned())
        );
        assert_eq!(
            said_at(&interface).updated,
            Some(1_800_000_000_000_000_000),
            "a time the clock was not set to is not published"
        );
        harness.join().expect("the harness's side");
        assert_eq!(clock.steps(), [machine - prober, 2 - machine]);
        assert_eq!(
            clock.time(),
            machine,
            "the second answer's step refused, the clock where the first left it"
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
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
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
        let clock = Simulated::at(1_700_000_000_000_000_000);
        let directory = atomos_testkit::shallow::directory("testd-clock").expect("a directory");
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
        let interface = directory.path().join("clock").join("de.ts13.atomos.Time");
        assert_eq!(
            kept(
                (harnessed(port, &clock), 0),
                (&socket, &interface),
                clock.kept(None)
            ),
            Ok(())
        );
        answering.join().expect("the harness's side");
        assert_eq!(clock.steps(), [100_000_000_000_000_000]);
        assert_eq!(clock.time(), 1_800_000_000_000_000_000);
        // The time it was stepped to, served on the time service's
        // interface as the world's time servers ask it: published before
        // the next question was asked, and so before any call after it.
        assert_eq!(
            said_at(&interface),
            synchronisation(1_800_000_000_000_000_000, *b"QEMU")
        );
        // Asked of the daemon now, the port closed.
        assert_eq!(
            now_at(&socket),
            Err("the world's clock: the world's clock closed its port".to_owned())
        );
        // Sockets that cannot be made: the daemon's, and the interface's
        // beneath a file.
        let (port, _harness) = UnixStream::pair().expect("a pair");
        let elsewhere = directory
            .path()
            .join("elsewhere")
            .join("de.ts13.atomos.Time");
        assert!(
            kept(
                (harnessed(port, &clock), 0),
                (&directory.path().join("no/time.sock"), &elsewhere),
                clock.kept(None)
            )
            .is_err_and(|why| why.contains("no/time.sock: "))
        );
        let (port, _harness) = UnixStream::pair().expect("a pair");
        std::fs::write(directory.path().join("a-file"), "").expect("a file");
        let beneath = directory.path().join("a-file").join("de.ts13.atomos.Time");
        assert!(
            kept(
                (harnessed(port, &clock), 0),
                (&socket, &beneath),
                clock.kept(None)
            )
            .is_err_and(|why| why.starts_with(&format!("{}: ", beneath.display())))
        );
    }

    #[test]
    fn the_world_s_synchronisation_is_served_to_everyone_and_each_one_published_is_told() {
        // Requirement: the world's time servers follow the world's clock
        // on the time service's own interface, under an account systemd
        // makes for each. Technique: state transitions of the served
        // synchronisation -- none published, one, the same again, a later
        // one; oracle: what a watcher is told, by the interface's one
        // client, and the socket's mode.
        let directory = atomos_testkit::shallow::directory("testd-clock")
            .expect("a directory of the test's own");
        let interface = directory.path().join("clock").join("de.ts13.atomos.Time");
        // A socket left from before, taken away.
        std::fs::create_dir_all(interface.parent().expect("a directory")).expect("made");
        drop(std::os::unix::net::UnixListener::bind(&interface).expect("left"));
        let listener = bound(&interface).expect("bound");
        // A directory in its place is not taken away, and said.
        let in_the_way = directory.path().join("in-the-way");
        std::fs::create_dir(&in_the_way).expect("a directory");
        assert!(
            bound(&in_the_way)
                .is_err_and(|why| why.starts_with(&format!("{}: ", in_the_way.display())))
        );
        let mode = std::fs::metadata(&interface)
            .expect("its file")
            .permissions();
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&mode) & 0o777,
            0o666
        );
        // A prober's clock that stands still, and a true clock read as
        // nought ahead, then nought again, then a nanosecond ahead.
        let clock = Simulated::at(1);
        let keeper = Keeper::new(
            (Box::new(Told(vec![0, 0, 1])), 0),
            clock.kept(None),
            Serving::started(
                listener,
                super::PRODUCT,
                Synchronisation::default(),
                Box::new(drop),
            )
            .expect("served"),
        );
        let within = Timeout::Answer.duration();
        let mut watching = Client::connect(&interface)
            .and_then(|client| client.watch(within))
            .expect("watched");
        // Nothing published yet: a clock unset, which no server serves.
        assert_eq!(
            watching.next(within).expect("told"),
            Synchronisation::default()
        );
        assert_eq!(keeper.now(), Ok(1));
        assert_eq!(
            watching.next(within).expect("told"),
            synchronisation(1, *b"TEST")
        );
        // The same again is no change; a later one is told once.
        assert_eq!(keeper.now(), Ok(1));
        assert_eq!(keeper.now(), Ok(2));
        assert_eq!(
            watching.next(within).expect("told"),
            synchronisation(2, *b"TEST")
        );
        assert!(
            watching
                .next(Duration::from_millis(100))
                .is_err_and(|error| error.timed_out())
        );
        assert!(super::INTERFACE.ends_with(&format!("/{}", atomos_time_interface::INTERFACE)));
    }

    /// A true clock that tells how far ahead of the prober's it is, one of
    /// the lengths it holds at each reading.
    struct Told(Vec<i128>);

    impl Truth for Told {
        fn ahead(&mut self) -> Result<i128, String> {
            Ok(self.0.remove(0))
        }

        fn reference(&self) -> [u8; 4] {
            *b"TEST"
        }
    }

    /// Verifies: REQ-TEST-886. Technique: partition. Oracle: specification.
    #[test]
    fn the_harness_s_time_is_taken_against_the_prober_s_clock_read_as_it_came() {
        // The harness's answer less the prober's clock read as it came,
        // either way; and a prober's clock that cannot be read, said.
        let (port, harness) = UnixStream::pair().expect("a pair");
        let answering = std::thread::spawn(move || {
            let mut writer = harness.try_clone().expect("cloned");
            let mut reader = BufReader::new(harness);
            for number in 1..=3 {
                let mut line = String::new();
                reader.read_line(&mut line).expect("asked");
                writer
                    .write_all(clock::answer(number, Ok(1_800_000_000_000_000_000)).as_bytes())
                    .expect("said");
            }
        });
        let clock = Simulated::at(1_799_999_999_000_000_000);
        let mut truth = Harness::new(port, clock.wall());
        assert_eq!(truth.ahead(), Ok(1_000_000_000));
        clock.passed(3_000_000_000);
        assert_eq!(truth.ahead(), Ok(-2_000_000_000));
        truth.wall = Arc::new(|| Err(Errno::PERM));
        assert_eq!(
            truth.ahead(),
            Err(format!(
                "the prober's clock: {}",
                atomos_error::said(&Errno::PERM)
            ))
        );
        answering.join().expect("the harness's side");
    }

    /// A true clock `ahead` nanoseconds ahead of the prober's `clock`, which
    /// is held off its processor for `hold` nanoseconds after each reading,
    /// before the keeper steps it -- as a host running many machines holds
    /// a prober for milliseconds.
    struct Held {
        ahead: i128,
        clock: Simulated,
        hold: i128,
    }

    impl Truth for Held {
        fn ahead(&mut self) -> Result<i128, String> {
            self.clock.passed(self.hold);
            Ok(self.ahead)
        }

        fn reference(&self) -> [u8; 4] {
            *b"TEST"
        }
    }

    #[test]
    fn the_world_s_time_is_the_true_time_moved_by_the_offset_its_test_hands_it() {
        // Decision 0207's saved time, a machine off for longer than its
        // image is old: the world dated later than the host by the world
        // file's `offset`. Technique: equivalence classes of the offset --
        // nought, ahead, behind -- and the boundary of 1970; oracle: the
        // true time plus the offset, read back from what the daemon
        // returns, steps the prober's clock to and publishes for its time
        // servers alike.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let interface = |name: &str| directory.path().join(name);
        let (prober, truth) = (1_800_000_000_000_000_000_i128, 5_000_000_000);
        let day = 86_400_000_000_000_i64;
        for ahead in [0, 91 * day, -day] {
            let clock = Simulated::at(prober);
            let true_clock = Held {
                ahead: truth,
                clock: clock.clone(),
                hold: 0,
            };
            let served = interface(&ahead.to_string());
            let keeper = Keeper::new(
                (Box::new(true_clock), ahead),
                clock.kept(None),
                served_at(&served),
            );
            let world = prober + truth + i128::from(ahead);
            assert_eq!(keeper.now(), Ok(u128::try_from(world).expect("after 1970")));
            assert_eq!(clock.steps(), [truth + i128::from(ahead)], "{ahead}");
            assert_eq!(clock.time(), world, "{ahead}");
            assert_eq!(
                said_at(&served).updated,
                i64::try_from(world).ok(),
                "{ahead}"
            );
        }
        // No world's time before 1970: the step refused as the kernel
        // refuses it, nothing published.
        let served = interface("before-1970");
        let clock = Simulated::at(1);
        let true_clock = Held {
            ahead: 0,
            clock: clock.clone(),
            hold: 0,
        };
        let keeper = Keeper::new(
            (Box::new(true_clock), -2),
            clock.kept(None),
            served_at(&served),
        );
        assert_eq!(keeper.now(), Err("Invalid argument".to_owned()));
        assert_eq!(clock.time(), 1);
        assert_eq!(
            said_at(&served),
            Synchronisation::default(),
            "nothing published"
        );
        // A prober's clock that reads before 1970, or cannot be read: said,
        // nothing published.
        let served = interface("unread");
        let clock = Simulated::at(prober);
        let true_clock = Held {
            ahead: 0,
            clock: clock.clone(),
            hold: 0,
        };
        let before: super::Wall = Arc::new(|| {
            Ok(Timespec {
                tv_sec: -1,
                tv_nsec: 0,
            })
        });
        let keeper = Keeper::new(
            (Box::new(true_clock), 0),
            (clock.step(None), before),
            served_at(&served),
        );
        assert_eq!(
            keeper.now(),
            Err("the prober's clock reads a time before 1970".to_owned())
        );
        let true_clock = Held {
            ahead: 0,
            clock: clock.clone(),
            hold: 0,
        };
        let unreadable: super::Wall = Arc::new(|| Err(Errno::PERM));
        let unread = interface("unreadable");
        let keeper = Keeper::new(
            (Box::new(true_clock), 0),
            (clock.step(None), unreadable),
            served_at(&unread),
        );
        assert_eq!(
            keeper.now(),
            Err(format!(
                "the prober's clock: {}",
                atomos_error::said(&Errno::PERM)
            ))
        );
        assert_eq!(
            said_at(&served),
            Synchronisation::default(),
            "nothing published"
        );
        assert_eq!(
            said_at(&unread),
            Synchronisation::default(),
            "nothing published"
        );
    }

    /// Verifies: REQ-TEST-886, M5.276. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_prober_held_between_its_reading_and_its_step_is_not_left_behind() {
        // The clocked tests' step a poll late (2026-12-28, 21 machines at
        // once on one host): two servers of the world, one prober's clock,
        // answered 23 ms apart, and the prober stepped between them to a
        // time read before it was held. Technique: fault injection of the
        // hold, nought to a quarter of a second; oracle: the prober's clock
        // after the step is the true clock, whatever the hold -- a time set
        // instead of a length stepped by would leave it behind by the hold.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (prober, truth) = (1_800_000_000_000_000_000_i128, 3_000_000);
        for held in [0, 1, 15_000_000, 250_000_000] {
            let clock = Simulated::at(prober);
            let true_clock = Held {
                ahead: truth,
                clock: clock.clone(),
                hold: held,
            };
            let served = directory.path().join(held.to_string());
            let keeper = Keeper::new(
                (Box::new(true_clock), 0),
                clock.kept(None),
                served_at(&served),
            );
            // The true clock when the step is made: the prober's then,
            // which the hold moved on, and how far ahead it was read.
            let true_time = prober + held + truth;
            assert_eq!(
                keeper.now(),
                Ok(u128::try_from(true_time).expect("after 1970")),
                "held {held} ns"
            );
            assert_eq!(clock.time(), true_time, "held {held} ns");
        }
    }

    /// The hypervisor's clock as a test stands it: ahead of the wall clock
    /// by `ahead` nanoseconds, or with no reading.
    struct Standing(Option<i64>);

    impl super::Ahead for Standing {
        fn ahead(&mut self) -> Result<i64, Errno> {
            self.0.ok_or(Errno::NODATA)
        }
    }

    /// Verifies: REQ-TEST-886. Technique: partition. Oracle: specification.
    #[test]
    fn on_the_real_clock_the_true_clock_is_the_hypervisor_s() {
        // How far the hypervisor's clock is ahead of the prober's, as one
        // reading of both says it, either way; and a clock that cannot be
        // read, said.
        let hour = 3_600_000_000_000_i64;
        for ahead in [hour, -hour, 0] {
            let mut hypervisor = super::Hypervisor(Standing(Some(ahead)));
            assert_eq!(hypervisor.ahead(), Ok(i128::from(ahead)));
            assert_eq!(&hypervisor.reference(), b"PHC\0");
        }
        assert_eq!(
            super::Hypervisor(Standing(None)).ahead(),
            Err(format!(
                "the hypervisor's clock: {}",
                atomos_error::said(&Errno::NODATA)
            ))
        );
    }

    /// A kernel's time of `seconds` and `nanoseconds`.
    const fn at(seconds: i64, nanoseconds: i64) -> Timespec {
        Timespec {
            tv_sec: seconds,
            tv_nsec: nanoseconds,
        }
    }

    #[test]
    fn the_hypervisor_s_clock_is_ahead_by_its_narrowest_window_or_has_no_reading() {
        // Two readings: the narrower, 200 ns wide, is taken, the wall clock
        // at its middle, 10.000_002_100 s, and the device 1,100 ns behind
        // it (the window's arithmetic is `atomos_syscall::ptp`'s, tested
        // there).
        let samples = [
            OffsetSample {
                before: at(10, 0),
                device: at(10, 900),
                after: at(10, 1_000),
            },
            OffsetSample {
                before: at(10, 2_000),
                device: at(10, 1_000),
                after: at(10, 2_200),
            },
        ];
        assert_eq!(super::ahead_by(&samples), Ok(-1_100));
        // No window that closed after it opened: no reading, said.
        let backwards = OffsetSample {
            before: at(10, 5_000),
            device: at(10, 4_000),
            after: at(10, 0),
        };
        assert_eq!(super::ahead_by(&[backwards]), Err(Errno::NODATA));
        // A file that is no PTP clock answers no request: the kernel's
        // refusal, said.
        let mut null = super::Ptp(std::fs::File::open("/dev/null").expect("opened"));
        assert_eq!(super::Ahead::ahead(&mut null), Err(Errno::NOTTY));
    }

    #[test]
    fn the_true_clock_is_the_harness_s_where_its_port_is_and_else_the_hypervisor_s() {
        let directory = atomos_testkit::shallow::directory("testd-clock").expect("a directory");
        let at = |name: &str| -> &'static str {
            Box::leak(
                directory
                    .path()
                    .join(name)
                    .to_string_lossy()
                    .into_owned()
                    .into_boxed_str(),
            )
        };
        let keeping = |port, hypervisor| Keeping {
            port,
            hypervisor,
            socket: at("time.sock"),
            interface: at("de.ts13.atomos.Time"),
            step,
            wall,
            ahead: 0,
        };
        let reference = |truth: Option<Box<dyn Truth>>| truth.map(|truth| truth.reference());
        // Neither: no true clock.
        let truth = keeping(at("no-port"), at("no-clock")).truth();
        assert!(matches!(truth, Ok(None)));
        // The hypervisor's clock alone: the real clock.
        std::fs::write(at("ptp"), "").expect("a clock");
        let truth = keeping(at("no-port"), at("ptp")).truth().expect("read");
        assert_eq!(reference(truth), Some(*b"PHC\0"));
        // The harness's port beside it: the virtual clock, which the
        // harness keeps.
        std::fs::write(at("port"), "").expect("a port");
        let truth = keeping(at("port"), at("ptp")).truth().expect("read");
        assert_eq!(reference(truth), Some(*b"QEMU"));
        // A port that cannot be opened.
        let truth = keeping(
            Box::leak(directory.path().display().to_string().into_boxed_str()),
            at("ptp"),
        )
        .truth();
        assert!(truth.is_err());
        // A hypervisor's clock that is there and cannot be opened -- a
        // socket, which open(2) refuses with ENXIO: said with its place.
        let _bound = std::os::unix::net::UnixListener::bind(at("socket")).expect("bound");
        let truth = keeping(at("no-port"), at("socket")).truth();
        assert!(
            truth.is_err_and(|why| why.starts_with(&format!("{}: ", at("socket")))),
            "a clock that cannot be opened is said"
        );
    }

    /// Verifies: REQ-TEST-886, M5.276. Technique: partition. Oracle: specification.
    #[test]
    fn the_prober_s_clock_is_stepped_by_a_length_and_then_marked_synchronised() {
        // Stepped by a length (ADJ_SETOFFSET), a second and a half back --
        // whole seconds back and nanoseconds forward, as the kernel takes
        // it -- then marked: its status rewritten whole and empty --
        // STA_UNSYNC, a leap second and the kernel's own discipline cleared
        // -- no frequency correction, and its errors the bound it is kept
        // to, in microseconds.
        let mut asked = Vec::new();
        assert_eq!(
            super::settled(-1_500_000_250, |timex| {
                asked.push(*timex);
                Ok(*timex)
            }),
            Ok(())
        );
        let [stepping, marking] = asked[..] else {
            panic!("a step and a mark: {asked:?}");
        };
        assert_eq!(
            stepping,
            Timex {
                modes: TimexModes::SETOFFSET,
                time: at(-2, 499_999_750),
                ..Timex::READ
            },
            "nothing else written with the step"
        );
        assert_eq!(
            marking,
            Timex {
                modes: TimexModes::STATUS
                    | TimexModes::FREQUENCY
                    | TimexModes::MAXERROR
                    | TimexModes::ESTERROR,
                status: TimexStatus::empty(),
                freq: 0,
                maxerror: 10_000,
                esterror: 10_000,
                ..Timex::READ
            },
            "nothing else written with the mark"
        );
        // The step refused: said, and the clock not marked.
        let said_perm = atomos_error::said(&Errno::PERM);
        let mut calls = 0;
        assert_eq!(
            super::settled(1, |_| {
                calls += 1;
                Err(Errno::PERM)
            }),
            Err(format!("stepping the prober's clock: {said_perm}"))
        );
        assert_eq!(calls, 1, "not marked after a refused step");
        // The mark refused: said.
        let mut calls = 0;
        assert_eq!(
            super::settled(1, |timex| {
                calls += 1;
                if timex.modes == TimexModes::SETOFFSET {
                    Ok(*timex)
                } else {
                    Err(Errno::PERM)
                }
            }),
            Err(format!("stepping the prober's clock: {said_perm}"))
        );
        assert_eq!(calls, 2);
    }

    #[test]
    fn a_port_is_opened_where_there_is_one_and_a_clock_stepped_only_by_a_length_the_kernel_keeps() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        assert!(matches!(opened(&directory.path().join("absent")), Ok(None)));
        let port = directory.path().join("port");
        std::fs::write(&port, "").expect("a port");
        assert!(matches!(opened(&port), Ok(Some(_))));
        assert!(
            opened(directory.path())
                .is_err_and(|why| why.starts_with(&format!("{}: ", directory.path().display())))
        );
        // Longer than the clock holds, whoever steps it: no clock stepped
        // by the test.
        assert_eq!(
            step(i128::MAX),
            Err(format!(
                "stepping the prober's clock by {} ns: beyond the clock",
                i128::MAX
            ))
        );
        // A step of nothing, which a test may not make: the kernel's
        // refusal, said.
        assert!(step(0).is_err_and(|why| why.starts_with("stepping the prober's clock: ")));
        // The prober's clock, which anybody reads.
        assert!(wall().is_ok_and(|read| read.tv_sec > 0));
        // The discipline asked of the kernel: a record that writes nothing
        // is a read, which needs no privilege.
        assert!(super::adjusted(&Timex::READ).is_ok_and(|read| read.maxerror >= 0));
    }

    /// Verifies: M0.64. Technique: error guessing -- a port taken, no
    /// daemon. Oracle: specification (a failure where it cannot serve).
    #[test]
    fn serve_time_fails_where_it_cannot_serve_its_addresses() {
        let unset = || Err("unset".to_owned());
        let servers = (
            SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
            SocketAddr::from((Ipv4Addr::LOCALHOST, 1)),
        );
        // The daemon's own clock, where no daemon runs: why, said.
        assert!(
            super::now().is_err_and(
                |why| why.starts_with(&format!("the world's clock at {}: ", super::SOCKET))
            ),
            "a daemon answered at {}",
            super::SOCKET
        );
        let taken = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bound");
        let port = taken.local_addr().expect("its address").port();
        assert_eq!(
            serving(&[Ipv4Addr::LOCALHOST], (port, 0), servers, unset),
            ExitCode::FAILURE
        );
        // Served, on ports of its own, for as long as its threads run: a
        // failure would have ended it at once, and said so within the
        // window watched.
        let (ended, said) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = ended.send(serving(&[Ipv4Addr::LOCALHOST], (0, 0), servers, unset));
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

    /// Verifies: M5.239. Technique: scenario. Oracle: observation.
    ///
    /// The world's relay hands a key exchange on from the address it was
    /// asked at, so that a router asking its six servers at once is never
    /// cut by the server's bound of four exchanges from one address
    /// (measurement 0414): six relay addresses asked at once, a key
    /// exchange each, held open while all six are heard, each heard from
    /// the address the kernel says the server accepted it from.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn each_world_server_s_key_exchanges_reach_the_server_from_its_own_address() {
        let exchange = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bound");
        let key_exchange = exchange.local_addr().expect("its address");
        let (heard, hearing) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for stream in exchange.incoming().flatten().take(6) {
                let peer = stream.peer_addr().expect("its peer").ip();
                if heard.send((stream, peer)).is_err() {
                    break;
                }
            }
        });
        let addresses: Vec<Ipv4Addr> = (11..=16)
            .map(|last| Ipv4Addr::new(127, 0, 0, last))
            .collect();
        let handed = handing_on(&addresses, (0, 0), (key_exchange, key_exchange), || Ok(0))
            .expect("handing on");
        let held: Vec<TcpStream> = handed
            .bound
            .iter()
            .map(|(_, nts_ke)| TcpStream::connect(nts_ke).expect("connected"))
            .collect();
        let mut heard_from: Vec<IpAddr> = (0..held.len())
            .map(|_| {
                hearing
                    .recv_timeout(Timeout::Answer.duration())
                    .expect("piped on")
                    .1
            })
            .collect();
        heard_from.sort_unstable();
        let asked: Vec<IpAddr> = addresses.into_iter().map(IpAddr::V4).collect();
        assert_eq!(heard_from, asked);
        drop(held);
    }

    /// Verifies: M5.239. Technique: partition. Oracle: observation.
    ///
    /// The relay connects from the address it names, and from no other:
    /// from an address of TEST-NET-1 (RFC 5737), which no machine of the
    /// tests holds, the kernel refuses the bind -- as it does wherever
    /// `net.ipv4.ip_nonlocal_bind` is 0, its default, which no test world
    /// of atomos changes -- and from the IPv6 loopback to a server there
    /// the connection is made from that address, the other family's way.
    #[test]
    fn a_connection_is_made_from_the_address_named_and_never_from_one_not_the_machine_s() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bound");
        let at = listener.local_addr().expect("its address");
        assert_eq!(
            super::connected_from(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), at)
                .expect_err("not the machine's")
                .kind(),
            std::io::ErrorKind::AddrNotAvailable
        );
        let six = TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, 0)).expect("bound");
        let connected = super::connected_from(
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            six.local_addr().expect("its address"),
        )
        .expect("connected");
        assert_eq!(
            connected.local_addr().expect("its address").ip(),
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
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

    #[test]
    fn the_prober_s_keeping_differs_from_its_own_by_the_world_s_offset_alone() {
        // Requirement: the world file's `offset` moves the world's time and
        // nothing else of how the prober's clock is kept. Technique:
        // equivalence classes -- none, ahead, behind. Oracle: the fields.
        for ahead in [0, 5_284_625_300_000_000, -1] {
            let keeping = Keeping::prober_ahead(ahead);
            assert_eq!(keeping.ahead, ahead);
            assert_eq!(
                (
                    keeping.port,
                    keeping.hypervisor,
                    keeping.socket,
                    keeping.interface
                ),
                (
                    super::PROBER.port,
                    super::PROBER.hypervisor,
                    super::PROBER.socket,
                    super::PROBER.interface
                )
            );
            assert!(std::ptr::fn_addr_eq(keeping.step, super::PROBER.step));
            assert!(std::ptr::fn_addr_eq(keeping.wall, super::PROBER.wall));
        }
    }
}
