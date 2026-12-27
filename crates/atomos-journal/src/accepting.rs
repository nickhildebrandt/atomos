// SPDX-License-Identifier: Apache-2.0

//! A serving loop that could not accept a connection: what it says, and how
//! long it waits before it asks again.
//!
//! `accept(2)` that fails for want of a descriptor -- `EMFILE`, the process's
//! own limit, or `ENFILE`, the machine's -- fails again at once, as long as
//! nothing is closed: a loop that only goes round spins at a whole core, and
//! one that says each failure fills the journal as fast. So each failure in a
//! row waits twice as long as the one before, from [`FIRST_PAUSE`] to
//! [`LONGEST_PAUSE`] at most, and a run of them is said at its first, second,
//! fourth, eighth failure and on -- a line for every doubling, never one for
//! every failure; the next connection accepted ends the run, and says so, as
//! does the next answer that none waits ([`Backoff::nothing_waiting`]): one
//! rule, whichever loop asks.
//!
//! The decision is here, where every program of atomos's that serves a socket
//! can reach it; the waiting and the saying are the program's own, handed in,
//! so that a test decides both.
//!
//! **The pause is the loop's own event.** A program whose loop waits in
//! `poll(2)` accepts through [`Listening`]: after a failure its socket is
//! left out of what the loop polls until the pause has passed, and what is
//! left of the pause bounds the poll's wait -- the connections already
//! accepted are served all the while, and nothing sleeps. A thread that
//! serves its socket and nothing else polls it by [`Listening::wait`], the
//! same rule with nothing else in the set.

use std::io;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::{Duration, Instant};

use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;

use crate::Priority;

/// How long the first failure in a row waits.
pub const FIRST_PAUSE: Duration = Duration::from_millis(10);

/// How long a failure waits at most, however many came before it.
pub const LONGEST_PAUSE: Duration = Duration::from_secs(1);

/// `ENFILE`, `ENOMEM`, `EMFILE` and `ENOBUFS`, as Linux numbers them: the
/// failures that are the machine's or the process's want of something, which
/// nothing but time or a person mends -- said at the error level; any other
/// at the warning level.
const WANTING: [i32; 4] = [23, 12, 24, 105];

/// A run of failures to accept, as long as it lasts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Backoff {
    /// How many failed in a row.
    failed: u32,
}

impl Backoff {
    /// The failure `error` to accept on `socket`: how long to wait before
    /// accepting again, and the line to say -- where this failure is one of
    /// a run's that are said.
    pub fn failed(&mut self, socket: &str, error: &std::io::Error) -> (Duration, Option<Said>) {
        self.failed = self.failed.saturating_add(1);
        let doublings = self.failed - 1;
        let pause = FIRST_PAUSE
            .checked_mul(1 << doublings.min(16))
            .map_or(LONGEST_PAUSE, |pause| pause.min(LONGEST_PAUSE));
        let priority = if error
            .raw_os_error()
            .is_some_and(|code| WANTING.contains(&code))
        {
            Priority::Error
        } else {
            Priority::Warning
        };
        let said = self.failed.is_power_of_two().then(|| {
            (
                priority,
                format!(
                    "{socket}: a connection could not be accepted, {} time(s) in a row: {}; \
                     asked again in {} ms",
                    self.failed,
                    atomos_error::said(&error),
                    pause.as_millis()
                ),
            )
        });
        (pause, said)
    }

    /// A connection accepted on `socket`: the line that says a run of
    /// failures ended, where there was one.
    pub fn accepted(&mut self, socket: &str) -> Option<Said> {
        self.ended(socket)
    }

    /// `accept(2)` on `socket` answered that no connection waits
    /// (`EAGAIN`): the line that says a run of failures ended, where there
    /// was one -- the same as [`Backoff::accepted`]'s. Linux takes the new
    /// descriptor before it looks whether a connection waits, so it answers
    /// so only where it had a descriptor to give: what the failures wanted
    /// is to be had again. Nothing waiting is no failure, and is not told
    /// otherwise.
    ///
    /// ```
    /// use atomos_journal::Priority;
    /// use atomos_journal::accepting::Backoff;
    ///
    /// let mut backoff = Backoff::default();
    /// // Nothing waiting with no run of failures before it says nothing.
    /// assert_eq!(backoff.nothing_waiting("socket"), None);
    /// let out_of_descriptors = std::io::Error::from_raw_os_error(24);
    /// backoff.failed("socket", &out_of_descriptors);
    /// backoff.failed("socket", &out_of_descriptors);
    /// assert_eq!(
    ///     backoff.nothing_waiting("socket"),
    ///     Some((
    ///         Priority::Info,
    ///         "socket: accepting again, after 2 failure(s) in a row".to_owned()
    ///     ))
    /// );
    /// // The run ended: the next failure is the first of a new one.
    /// let (pause, _) = backoff.failed("socket", &out_of_descriptors);
    /// assert_eq!(pause, atomos_journal::accepting::FIRST_PAUSE);
    /// ```
    pub fn nothing_waiting(&mut self, socket: &str) -> Option<Said> {
        self.ended(socket)
    }

    /// The end of the run of failures on `socket`, however it was learned
    /// that a descriptor is to be had again: the one rule that ends a run,
    /// and the line that says so where there was one.
    fn ended(&mut self, socket: &str) -> Option<Said> {
        let failed = std::mem::take(&mut self.failed);
        (failed > 0).then(|| {
            (
                Priority::Info,
                format!("{socket}: accepting again, after {failed} failure(s) in a row"),
            )
        })
    }
}

/// A line to say, at its priority: what [`Backoff`] and [`Listening`] hand
/// the program, whose journal it is.
///
/// ```
/// use atomos_journal::Priority;
/// use atomos_journal::accepting::{Backoff, Said};
///
/// // Out of descriptors: the first failure of a run is said, at the error
/// // level.
/// let out_of_descriptors = std::io::Error::from_raw_os_error(24);
/// let (_, said): (_, Option<Said>) = Backoff::default().failed("socket", &out_of_descriptors);
/// assert!(matches!(
///     said,
///     Some((Priority::Error, line))
///         if line.starts_with("socket: a connection could not be accepted, 1 time(s) in a row: ")
/// ));
/// ```
pub type Said = (Priority, String);

/// A listening Unix socket that a loop waiting in `poll(2)` accepts from,
/// paused after a failure to accept for as long as [`Backoff`] has it: out
/// of the loop's poll while the pause runs ([`Listening::watched`]), the
/// pause bounding the poll's wait ([`Listening::left`]), and asked again
/// once it has passed. Every time is the loop's `now`, handed in.
///
/// While the process is at its limit of descriptors, `accept(2)` fails
/// before it looks whether a connection waits -- Linux takes the new
/// descriptor first --, so a loop that accepts at every round counts such
/// a round as a failure whether a client waits or not: the process out of
/// descriptors is said either way.
///
/// A loop's round polls [`Listening::watched`] with the rest of what it
/// waits on, for no longer than [`Listening::left`] -- where the socket is
/// not watched, the pause is what ends the wait -- and then accepts:
///
/// ```
/// use std::os::fd::OwnedFd;
/// use std::os::unix::net::{UnixDatagram, UnixListener};
/// use std::time::Instant;
///
/// use atomos_journal::accepting::{FIRST_PAUSE, Listening};
///
/// // A socket every accept(2) of which fails: it is no stream socket.
/// let refusing = UnixListener::from(OwnedFd::from(UnixDatagram::unbound()?));
/// let mut listening = Listening::new(refusing, "socket")?;
/// let now = Instant::now();
/// // Before a failure: watched, and no bound on the wait.
/// assert!(listening.watched(now).is_some());
/// assert_eq!(listening.left(now), None);
/// let (stream, said) = listening.accept(now);
/// assert!(stream.is_none());
/// assert!(said.is_some_and(|(_, line)| line.ends_with("; asked again in 10 ms")));
/// // Paused: out of the poll, the pause the longest the poll may wait, and
/// // the kernel not asked until it has passed.
/// assert!(listening.watched(now).is_none());
/// assert_eq!(listening.left(now), Some(FIRST_PAUSE));
/// let (stream, said) = listening.accept(now);
/// assert!(stream.is_none() && said.is_none());
/// // Passed: watched again.
/// assert!(listening.watched(now + FIRST_PAUSE).is_some());
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Debug)]
pub struct Listening {
    listener: UnixListener,
    /// What the lines call the socket.
    name: String,
    backoff: Backoff,
    /// When the pause after the last failure ends, while one runs.
    resumes: Option<Instant>,
}

impl Listening {
    /// `listener`, called `name` in what is said of it, made not to wait:
    /// an `accept(2)` with nothing waiting answers at once.
    ///
    /// # Errors
    ///
    /// Where the listener cannot be made not to wait.
    pub fn new(listener: UnixListener, name: &str) -> Result<Self, io::Error> {
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            name: name.to_owned(),
            backoff: Backoff::default(),
            resumes: None,
        })
    }

    /// Whether a pause runs at `now`.
    fn paused(&self, now: Instant) -> bool {
        self.resumes.is_some_and(|resumes| now < resumes)
    }

    /// The listener for the loop's poll at `now`, to be waited on for a
    /// connection (`POLLIN`): none while a pause runs.
    #[must_use]
    pub fn watched(&self, now: Instant) -> Option<BorrowedFd<'_>> {
        (!self.paused(now)).then(|| self.listener.as_fd())
    }

    /// The longest the loop's poll may wait at `now`: what is left of the
    /// pause that runs; none where none runs -- the socket is watched then
    /// ([`Listening::watched`]): one of the two, always.
    #[must_use]
    pub fn left(&self, now: Instant) -> Option<Duration> {
        self.resumes
            .filter(|resumes| now < *resumes)
            .map(|resumes| resumes - now)
    }

    /// The next connection waiting at `now`, accepted: none where none
    /// waits (`EAGAIN`, the end of a drain), while a pause runs -- the
    /// kernel not asked --, or where it failed, which pauses the socket.
    /// With it, the line to say, where there is one: a failure of a run's
    /// that are said, or the run's end -- a connection accepted, or none
    /// waiting, which the kernel answers only where it had a descriptor to
    /// give.
    pub fn accept(&mut self, now: Instant) -> (Option<UnixStream>, Option<Said>) {
        if self.paused(now) {
            return (None, None);
        }
        self.resumes = None;
        // accept4(2) without the peer's address, which nobody reads.
        match atomos_syscall::net::accept(&self.listener).map_err(io::Error::from) {
            Ok(stream) => (
                Some(UnixStream::from(stream)),
                self.backoff.accepted(&self.name),
            ),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                (None, self.backoff.nothing_waiting(&self.name))
            }
            Err(error) => {
                let (pause, said) = self.backoff.failed(&self.name, &error);
                self.resumes = Some(now + pause);
                (None, said)
            }
        }
    }

    /// Waits at `now` until a connection waits, or a pause has passed: the
    /// loop of a thread that serves the socket and nothing else, the
    /// listener polled -- not while a pause runs -- and the pause the
    /// poll's timeout. A signal that interrupts it is waited through, up to
    /// the pause's end as it stood: the poll asked again with what is left
    /// of the pause, never with the whole pause again.
    ///
    /// # Errors
    ///
    /// What `poll(2)` answered.
    pub fn wait(&self, now: Instant) -> Result<(), io::Error> {
        self.waited(now, Instant::now, |polled, timeout| {
            atomos_syscall::event::poll(polled, timeout).map_err(io::Error::from)
        })
    }

    /// [`Listening::wait`], the clock read by `clock` and the poll asked of
    /// `poll`.
    fn waited(
        &self,
        now: Instant,
        mut clock: impl FnMut() -> Instant,
        mut poll: impl FnMut(&mut [PollFd<'_>], Option<&Timespec>) -> Result<usize, io::Error>,
    ) -> Result<(), io::Error> {
        let watched = self.watched(now);
        let mut polled: Vec<PollFd<'_>> = watched
            .iter()
            .map(|listener| PollFd::new(listener, PollFlags::IN))
            .collect();
        // The pause's end, read once: what an interrupted wait waits for.
        let deadline = self.left(now).map(|left| now + left);
        let mut timeout = self.left(now);
        loop {
            match poll(&mut polled, timeout.map(Timespec::from).as_ref()) {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    if let Some(deadline) = deadline {
                        let left = deadline.saturating_duration_since(clock());
                        if left.is_zero() {
                            return Ok(());
                        }
                        timeout = Some(left);
                    }
                }
                answered => return answered.map(drop),
            }
        }
    }
}

/// Each of `connections` answered by `answer`, in turn, for as long as they
/// come: one that could not be accepted waited for by `pause`, as
/// [`Backoff`] has it, and said by `say`. Each of `connections` waits for
/// a connection; one that answers that none came (`EAGAIN`, a listener's
/// receive timeout passed) is no failure, ends a run of them
/// ([`Backoff::nothing_waiting`]), and is asked again at once.
pub fn serve<S>(
    connections: impl IntoIterator<Item = Result<S, std::io::Error>>,
    socket: &str,
    mut answer: impl FnMut(S),
    mut pause: impl FnMut(Duration),
    mut say: impl FnMut(Priority, &str),
) {
    let mut backoff = Backoff::default();
    for connection in connections {
        match connection {
            Ok(stream) => {
                if let Some((priority, line)) = backoff.accepted(socket) {
                    say(priority, &line);
                }
                answer(stream);
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if let Some((priority, line)) = backoff.nothing_waiting(socket) {
                    say(priority, &line);
                }
            }
            Err(error) => {
                let (waited, said) = backoff.failed(socket, &error);
                if let Some((priority, line)) = said {
                    say(priority, &line);
                }
                pause(waited);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;
    use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
    use std::time::{Duration, Instant};

    use atomos_testkit::descriptors::Full;
    use atomos_testkit::run::Run;
    use atomos_testkit::timeout::Timeout;

    use super::{Backoff, FIRST_PAUSE, LONGEST_PAUSE, Listening, serve};
    use crate::Priority;

    /// A listening socket of the test's own, bound in `directory`, and
    /// its path.
    fn bound(directory: &tempfile::TempDir) -> (UnixListener, std::path::PathBuf) {
        let path = directory.path().join("socket");
        let listener = UnixListener::bind(&path).expect("bound");
        (listener, path)
    }

    /// A socket every `accept(2)` of which fails, as it is no stream
    /// socket: `EOPNOTSUPP`.
    fn refusing() -> Listening {
        let datagram = OwnedFd::from(UnixDatagram::unbound().expect("a datagram socket"));
        Listening::new(UnixListener::from(datagram), "refusing").expect("made not to wait")
    }

    #[test]
    fn a_failure_takes_the_socket_out_of_the_poll_for_its_pause_and_then_asks_again() {
        let mut listening = refusing();
        let start = Instant::now();
        let at = |milliseconds: u64| start + Duration::from_millis(milliseconds);
        // Watched, and no pause, before the first failure.
        assert!(listening.watched(at(0)).is_some());
        assert_eq!(listening.left(at(0)), None);
        let (stream, said) = listening.accept(at(0));
        assert!(stream.is_none());
        let (priority, line) = said.expect("the first failure said");
        assert_eq!(priority, Priority::Warning);
        assert!(
            line.starts_with("refusing: a connection could not be accepted, 1 time(s) in a row: ")
                && line.ends_with("; asked again in 10 ms"),
            "{line}"
        );
        // Out of the poll while the pause runs, the pause bounding its wait;
        // the kernel is not asked: the second failure is still the second.
        assert!(listening.watched(at(4)).is_none());
        assert_eq!(listening.left(at(4)), Some(Duration::from_millis(6)));
        assert_eq!(listening.accept(at(4)).1, None);
        assert_eq!(listening.left(at(9)), Some(Duration::from_millis(1)));
        // Passed: watched again, and no bound on the wait, before it is
        // asked again.
        assert!(listening.watched(at(10)).is_some());
        assert_eq!(listening.left(at(10)), None);
        let (_, said) = listening.accept(at(12));
        let (_, line) = said.expect("the second failure said");
        assert!(line.contains(", 2 time(s) in a row: "), "{line}");
        assert_eq!(listening.left(at(12)), Some(Duration::from_millis(20)));
        // The third is not one of those said, and waits twice as long again.
        assert_eq!(listening.accept(at(32)).1, None);
        assert_eq!(listening.left(at(32)), Some(Duration::from_millis(40)));
    }

    #[test]
    fn a_socket_with_nothing_waiting_answers_at_once_and_one_waiting_is_taken() {
        let directory = tempfile::tempdir().expect("a directory");
        let (listener, path) = bound(&directory);
        let mut listening = Listening::new(listener, "socket").expect("made not to wait");
        let now = Instant::now();
        let (stream, said) = listening.accept(now);
        assert!(stream.is_none() && said.is_none());
        assert_eq!(listening.left(now), None);
        assert!(listening.watched(now).is_some());
        let _client = UnixStream::connect(&path).expect("connected");
        // A connection waits: the wait ends at once, and it is taken.
        listening.wait(now).expect("waited");
        let (stream, said) = listening.accept(now);
        assert!(stream.is_some());
        assert_eq!(said, None);
    }

    #[test]
    fn a_thread_s_wait_while_paused_ends_with_the_pause() {
        let mut listening = refusing();
        let now = Instant::now();
        assert!(listening.accept(now).1.is_some());
        // Nothing in the poll, the pause its timeout: it ends, and the
        // socket is asked again after it.
        listening.wait(now).expect("waited the pause out");
        let after = Instant::now();
        assert!(after >= now + FIRST_PAUSE, "{:?}", after - now);
        assert!(listening.watched(after).is_some());
    }

    #[test]
    fn an_interrupted_wait_asks_again_with_what_is_left_of_the_pause_and_ends_with_it() {
        let mut listening = refusing();
        let start = Instant::now();
        assert!(listening.accept(start).1.is_some());
        let millis = Duration::from_millis;
        // Two signals: the first 4 ms into the pause, the second past its
        // end, as the clock reads after each.
        let mut read = vec![start + millis(4), start + millis(12)].into_iter();
        let mut asked = Vec::new();
        let waited = listening.waited(
            start,
            || read.next().expect("a reading after each signal"),
            |polled, timeout| {
                asked.push((
                    polled.len(),
                    timeout.map(|timeout| (timeout.tv_sec, timeout.tv_nsec)),
                ));
                Err(std::io::Error::from(std::io::ErrorKind::Interrupted))
            },
        );
        assert!(waited.is_ok());
        // Nothing polled while the pause runs: the whole pause, then what
        // was left of it after the first signal; none after the second.
        assert_eq!(
            asked,
            [(0, Some((0, 10_000_000))), (0, Some((0, 6_000_000)))]
        );
    }

    #[test]
    fn an_interrupted_wait_for_a_connection_waits_on_and_a_failed_one_is_told() {
        let directory = tempfile::tempdir().expect("a directory");
        let (listener, _) = bound(&directory);
        let listening = Listening::new(listener, "socket").expect("made not to wait");
        let now = Instant::now();
        let mut asked = Vec::new();
        let mut answers = vec![
            Err(std::io::Error::from(std::io::ErrorKind::Interrupted)),
            Ok(1),
        ]
        .into_iter();
        let waited = listening.waited(now, Instant::now, |polled, timeout| {
            asked.push((polled.len(), timeout.is_some()));
            answers.next().expect("an answer")
        });
        assert!(waited.is_ok());
        // The listener polled, without a bound, before and after the signal.
        assert_eq!(asked, [(1, false), (1, false)]);
        let failed = listening.waited(now, Instant::now, |_, _| {
            Err(std::io::Error::from_raw_os_error(12))
        });
        assert_eq!(failed.map_err(|error| error.raw_os_error()), Err(Some(12)));
    }

    /// The test that runs alone in a child, its table of descriptors full.
    const CHILD: &str = "ATOMOS_JOURNAL_ACCEPTING_CHILD";

    #[test]
    fn a_process_out_of_descriptors_pauses_says_it_at_the_error_level_and_takes_the_freed_one() {
        let name = "accepting::tests::a_process_out_of_descriptors_pauses_says_it_at_the_error_level_and_takes_the_freed_one";
        if std::env::var_os(CHILD).is_none() {
            let output = Run::new(std::env::current_exe().expect("the test binary"))
                .args(["--exact", name, "--test-threads=1"])
                .env(CHILD, "1")
                .timeout(Timeout::Answer)
                .stderr_to_stdout()
                .output()
                .expect("the test again");
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stdout)
            );
            return;
        }
        let directory = tempfile::tempdir().expect("a directory");
        let (listener, path) = bound(&directory);
        let mut listening = Listening::new(listener, "socket").expect("made not to wait");
        let clients: Vec<UnixStream> = (0..3)
            .map(|_| UnixStream::connect(&path).expect("connected"))
            .collect();
        let mut full = Full::held();
        let start = Instant::now();
        let (stream, said) = listening.accept(start);
        assert!(stream.is_none());
        let (priority, line) = said.expect("said");
        assert_eq!(priority, Priority::Error);
        assert!(line.contains("os error 24"), "{line}");
        full.free();
        let after = start + FIRST_PAUSE;
        let (stream, said) = listening.accept(after);
        let _taken = stream.expect("the freed descriptor's connection taken");
        assert_eq!(
            said,
            Some((
                Priority::Info,
                "socket: accepting again, after 1 failure(s) in a row".to_owned()
            ))
        );
        // Full again: a new run, from the first pause.
        let (_, said) = listening.accept(after);
        assert!(said.is_some_and(|(_, line)| line.contains(", 1 time(s) in a row: ")));
        assert_eq!(listening.left(after), Some(FIRST_PAUSE));
        // The table as it was: the two clients left taken, the run's end
        // said with the first.
        drop(full);
        let later = after + FIRST_PAUSE;
        let (second, said) = listening.accept(later);
        assert!(second.is_some() && said.is_some());
        let (third, said) = listening.accept(later);
        assert!(third.is_some() && said.is_none());
        // A run with nothing waiting -- the kernel refuses before it looks
        // -- ends with the first answer that nothing waits: a descriptor
        // was to be had again.
        let mut full = Full::held();
        assert!(listening.accept(later).1.is_some());
        full.free();
        let (none, said) = listening.accept(later + FIRST_PAUSE);
        assert!(none.is_none());
        assert_eq!(
            said,
            Some((
                Priority::Info,
                "socket: accepting again, after 1 failure(s) in a row".to_owned()
            ))
        );
        drop(full);
        drop((clients, second, third));
    }

    /// What a process out of descriptors is told.
    fn out_of_descriptors() -> std::io::Error {
        std::io::Error::from_raw_os_error(24)
    }

    #[test]
    fn each_failure_in_a_row_waits_twice_as_long_up_to_a_second() {
        let mut backoff = Backoff::default();
        let waited: Vec<u128> = (0..10)
            .map(|_| backoff.failed("keep", &out_of_descriptors()).0.as_millis())
            .collect();
        assert_eq!(waited, [10, 20, 40, 80, 160, 320, 640, 1000, 1000, 1000]);
        // However long the run, never past the longest, and never nought.
        let mut long = Backoff::default();
        for _ in 0..100_000 {
            let (pause, _) = long.failed("keep", &out_of_descriptors());
            assert!(pause >= FIRST_PAUSE && pause <= LONGEST_PAUSE);
        }
        // A connection accepted begins again from the first pause.
        assert!(backoff.accepted("keep").is_some());
        assert_eq!(backoff.failed("keep", &out_of_descriptors()).0, FIRST_PAUSE);
    }

    #[test]
    fn a_run_is_said_at_each_doubling_and_its_end_once() {
        let mut backoff = Backoff::default();
        let said: Vec<u32> = (1..=20)
            .filter(|_| backoff.failed("keep", &out_of_descriptors()).1.is_some())
            .collect();
        // Five lines for twenty failures: the first, second, fourth, eighth
        // and sixteenth.
        assert_eq!(said.len(), 5);
        let (priority, line) = backoff.accepted("keep").expect("the run's end said");
        assert_eq!(priority, Priority::Info);
        assert_eq!(line, "keep: accepting again, after 20 failure(s) in a row");
        // Nothing to say of a connection after another.
        assert_eq!(backoff.accepted("keep"), None);
    }

    #[test]
    fn wanting_a_descriptor_is_an_error_and_anything_else_a_warning() {
        let mut backoff = Backoff::default();
        let (_, said) = backoff.failed("/run/atomos-keyring/keep", &out_of_descriptors());
        let (priority, line) = said.expect("the first is said");
        assert_eq!(priority, Priority::Error);
        assert_eq!(
            line,
            format!(
                "/run/atomos-keyring/keep: a connection could not be accepted, 1 time(s) in a \
                 row: {}; asked again in 10 ms",
                out_of_descriptors()
            )
        );
        for code in [23, 12, 105] {
            let (_, said) =
                Backoff::default().failed("keep", &std::io::Error::from_raw_os_error(code));
            assert_eq!(said.map(|(priority, _)| priority), Some(Priority::Error));
        }
        let aborted = std::io::Error::from(std::io::ErrorKind::ConnectionAborted);
        let (_, said) = Backoff::default().failed("keep", &aborted);
        assert_eq!(said.map(|(priority, _)| priority), Some(Priority::Warning));
    }

    #[test]
    fn a_loop_waits_out_its_failures_says_them_and_answers_the_next() {
        // Three failures, a connection, a failure again, a connection: each
        // answered, each failure waited for -- the second run from the first
        // pause again -- and said, the first run's end too.
        let connections = vec![
            Err(out_of_descriptors()),
            Err(out_of_descriptors()),
            Err(out_of_descriptors()),
            Ok(1),
            Err(out_of_descriptors()),
            Ok(2),
        ];
        let (mut answered, mut paused, mut said) = (Vec::new(), Vec::new(), Vec::new());
        serve(
            connections,
            "keep",
            |stream| answered.push(stream),
            |pause: Duration| paused.push(pause.as_millis()),
            |priority, line: &str| said.push((priority, line.to_owned())),
        );
        assert_eq!(answered, [1, 2]);
        assert_eq!(paused, [10, 20, 40, 10]);
        let priorities: Vec<Priority> = said.iter().map(|(priority, _)| *priority).collect();
        assert_eq!(
            priorities,
            [
                // The first and second of the first run, not its third.
                Priority::Error,
                Priority::Error,
                Priority::Info,
                Priority::Error,
                Priority::Info,
            ]
        );
        assert!(
            said[2].1.ends_with("after 3 failure(s) in a row"),
            "{said:?}"
        );
    }

    #[test]
    fn a_loop_told_nothing_came_asks_again_at_once_and_ends_a_run_of_failures() {
        // Nothing came, with no run to end; two failures; nothing came --
        // a descriptor was to be had --; a failure, the first of a new run.
        let nothing = || Err(std::io::Error::from(std::io::ErrorKind::WouldBlock));
        let connections: Vec<Result<u8, std::io::Error>> = vec![
            nothing(),
            Err(out_of_descriptors()),
            Err(out_of_descriptors()),
            nothing(),
            Err(out_of_descriptors()),
        ];
        let (mut paused, mut said) = (Vec::new(), Vec::new());
        serve(
            connections,
            "keep",
            drop,
            |pause: Duration| paused.push(pause.as_millis()),
            |priority, line: &str| said.push((priority, line.to_owned())),
        );
        // Only the failures waited out.
        assert_eq!(paused, [10, 20, 10]);
        assert_eq!(said.len(), 4, "{said:?}");
        assert_eq!(
            said[2],
            (
                Priority::Info,
                "keep: accepting again, after 2 failure(s) in a row".to_owned()
            )
        );
        assert!(said[3].1.contains(", 1 time(s) in a row: "), "{said:?}");
    }
}
