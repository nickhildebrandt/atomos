// SPDX-License-Identifier: Apache-2.0

//! The program around [`crate::service::Service`]: the socket systemd hands
//! it, a thread for each connection on it, and the end once nobody has
//! connected for [`IDLE`], or once it served [`LONGEST_RUN`].
//!
//! **Each start sweeps the cache first** ([`Service::new`]), before any
//! call is accepted, so that nothing writes beside the sweep; the hourly
//! timer and the longest run make a start at least once an hour. **Each
//! end keeps the state** ([`Service::stopped`]) where a change of it could
//! not be kept when it was made.
//!
//! **One thread waits for connections**, in poll(2), on the socket alone;
//! with none open it waits at most what is left of [`IDLE`] since the last
//! ended, and then the program ends -- socket activation starts it again
//! for the next. Past [`LONGEST_RUN`] it accepts nothing more, and ends
//! once the connections open ended; a connection that came meanwhile waits
//! in the socket for the next start. **Each connection is answered on a thread of its own**, at
//! most [`CONNECTIONS`] at once and [`CONNECTIONS_A_USER`] of one user's --
//! the user the kernel names as the socket's peer: one more, or one whose
//! thread cannot be started, is answered `TooMany` at once and closed. A
//! connection's calls are answered in turn, for its user; one that sends a
//! message longer than [`crate::interface::LONGEST`], no Varlink message,
//! or a reply, is ended, and so is one that says nothing for [`QUIET`] or
//! does not take its reply within [`SENDING`]. A call that wants no reply
//! is given none, and asks nothing of the service.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use atomos_cryptography::tls::revocation::Checked;
use atomos_error::said;
use atomos_forecasts_interface::ceilings::{CONNECTIONS, CONNECTIONS_A_USER};
use atomos_forecasts_interface::reply::Refusal;
use atomos_journal::Priority;
use atomos_journal::message::forecasts::{
    FORECASTS_CONNECTION_TURNED_AWAY, FORECASTS_SERVICE_NOT_STARTED,
};
use atomos_syscall::event::{PollFd, PollFlags};
use atomos_syscall::time::Timespec;
use atomos_syscall_process::Errno;
use atomos_varlink::connection::{self, Connection, Descriptors, Filled};
use atomos_varlink::message::Message;
use atomos_varlink::service::Info;

use crate::accounts::Accounts;
use crate::cache::Cache;
use crate::fetch::Fetcher;
use crate::interface::{self, LONGEST};
use crate::service::{Journal, Service, machine_clock};

/// How long the program waits for a connection before it ends.
pub const IDLE: Duration = Duration::from_secs(60);

/// The longest the program serves before it ends -- accepting nothing more
/// and letting the calls it has end -- so that the next connection, which
/// waits in the socket systemd holds, starts it again, and that start
/// sweeps the cache ([`Service::new`]) however busy the socket is.
pub const LONGEST_RUN: Duration = Duration::from_secs(3_600);

/// How long a run of the program serves: until nobody connected for
/// `idle`, and no longer than `longest`.
#[derive(Debug, Clone, Copy)]
pub struct Serving {
    /// How long it waits for a connection before it ends.
    pub idle: Duration,
    /// The longest it serves.
    pub longest: Duration,
}

/// How long a run of the program serves on a machine.
pub const SERVING: Serving = Serving {
    idle: IDLE,
    longest: LONGEST_RUN,
};

/// How long a connection may say nothing before it is ended.
pub const QUIET: Duration = Duration::from_secs(60);

/// How long a caller may take to take its reply.
pub const SENDING: Duration = Duration::from_secs(10);

/// The socket systemd listens on for the service and hands it as its
/// standard input (`StandardInput=socket`, the desktop module's unit), as
/// a listener: a Unix socket, or an error saying what it is not.
///
/// # Errors
///
/// What the kernel said of `socket`, or that it is no Unix socket.
pub fn listener(socket: OwnedFd) -> Result<UnixListener, std::io::Error> {
    if atomos_syscall::net::sockopt::socket_domain(&socket)?
        != atomos_syscall::net::AddressFamily::UNIX
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "it is no Unix socket",
        ));
    }
    Ok(UnixListener::from(socket))
}

/// The program, on `listener`, with its cache in `cache` (systemd's
/// `STATE_DIRECTORY`) for the persons of the accounts `passwd` holds
/// ([`crate::accounts::PASSWD`] on a machine), ended once nobody connected
/// for `idle` ([`IDLE`] on a machine): the exit status. It asks MET itself,
/// by the machine's clock, its chain judged as `checked` says -- the
/// machine's revocation source, made once in its `main`. Accounts that
/// cannot be read end it before it sweeps: read as none, they would take
/// every person's forecasts away.
#[must_use]
pub fn run(
    listener: &UnixListener,
    (cache, passwd): (Option<PathBuf>, &Path),
    serving: Serving,
    checked: Checked,
    journal: &Journal,
) -> u8 {
    let Some(cache) = cache else {
        journal.lock().say(
            Priority::Error,
            &FORECASTS_SERVICE_NOT_STARTED,
            "it keeps its forecasts in the state directory systemd names, and systemd named none \
             (STATE_DIRECTORY)",
        );
        return 1;
    };
    // Read lossily: a byte of no UTF-8 spoils its line alone.
    let accounts = match std::fs::read(passwd) {
        Ok(passwd) => Accounts::read(&String::from_utf8_lossy(&passwd)),
        Err(why) => {
            journal.lock().say(
                Priority::Error,
                &FORECASTS_SERVICE_NOT_STARTED,
                format_args!(
                    "it holds forecasts for the persons of the machine's accounts, and the \
                     accounts' file could not be read: {}",
                    why.kind()
                ),
            );
            return 1;
        }
    };
    let service = Service::new(
        Cache::new(cache, accounts),
        Fetcher::met(checked),
        machine_clock(),
        journal.clone(),
    );
    let service = Arc::new(service);
    serve(listener, &service, serving, journal);
    service.stopped();
    0
}

/// What the program says of itself to `org.varlink.service.GetInfo`.
fn info() -> Info {
    Info::of(
        "atomos-forecasts",
        &[atomos_forecasts_interface::DEFINITION],
    )
}

/// Whether `ready` became ready for `events` within `timeout`.
fn ready(
    ready: &impl std::os::fd::AsFd,
    events: PollFlags,
    timeout: Duration,
) -> Result<bool, Errno> {
    let count = atomos_syscall::event::poll(
        &mut [PollFd::new(ready, events)],
        Some(&Timespec::from(timeout)),
    )?;
    Ok(count > 0)
}

/// The connections open, all and by user, and when the last of them
/// ended.
#[derive(Debug)]
struct Open {
    all: usize,
    users: BTreeMap<u32, usize>,
    ended: Instant,
}

/// The connections open, shared by the loop and each connection's thread,
/// and when the run began.
#[derive(Debug)]
struct Opened {
    open: Mutex<Open>,
    closed: Condvar,
    began: Instant,
}

impl Opened {
    fn new() -> Self {
        Self {
            open: Mutex::new(Open {
                all: 0,
                users: BTreeMap::new(),
                ended: Instant::now(),
            }),
            closed: Condvar::new(),
            began: Instant::now(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Open> {
        self.open.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Once no connection is open.
    fn drained(&self) {
        let mut open = self.lock();
        while open.all > 0 {
            open = self
                .closed
                .wait(open)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// A connection of `uid`'s counted, where it is within
    /// [`CONNECTIONS`] and [`CONNECTIONS_A_USER`]: whether it was.
    fn admitted(&self, uid: u32) -> bool {
        let mut open = self.lock();
        let users = open.users.get(&uid).copied().unwrap_or(0);
        if open.all >= CONNECTIONS || users >= CONNECTIONS_A_USER {
            return false;
        }
        open.all += 1;
        open.users.insert(uid, users + 1);
        true
    }

    /// A connection of `uid`'s ended, now.
    fn left(&self, uid: u32) {
        let mut open = self.lock();
        open.ended = Instant::now();
        open.all -= 1;
        open.users.entry(uid).and_modify(|users| *users -= 1);
        open.users.retain(|_, users| *users > 0);
        self.closed.notify_all();
    }

    /// How long to wait for the next connection, ended after `idle` with
    /// none open: none where that is over.
    fn timeout(&self, idle: Duration) -> Option<Duration> {
        let open = self.lock();
        if open.all > 0 {
            return Some(idle);
        }
        let left = (open.ended + idle).saturating_duration_since(Instant::now());
        (!left.is_zero()).then_some(left)
    }
}

/// The next connection on `listener`, or why none could be had: none once
/// nobody connected for `serving`'s idle time, or once its longest run is
/// over and the connections open ended.
#[expect(
    clippy::disallowed_methods,
    reason = "a debt of ci/listeners.tsv, 03-servingusers3's to move (decision 0381)"
)]
fn next(
    listener: &UnixListener,
    open: &Opened,
    serving: Serving,
) -> Option<Result<UnixStream, std::io::Error>> {
    loop {
        let left = serving.longest.saturating_sub(open.began.elapsed());
        if left.is_zero() {
            open.drained();
            return None;
        }
        let timeout = open.timeout(serving.idle)?.min(left);
        // A Unix socket keeps a connection its client gave up on in its
        // queue, so the accept after a wait that found one never waits; a
        // failure of either is the serving loop's to say and wait out.
        let accepted = ready(listener, PollFlags::IN, timeout)
            .map_err(std::io::Error::from)
            .and_then(|ready| {
                ready
                    .then(|| listener.accept().map(|(stream, _)| stream))
                    .transpose()
            });
        if let Some(accepted) = accepted.transpose() {
            return Some(accepted);
        }
    }
}

/// A thread's work: a connection's.
type Work = Box<dyn FnOnce() + Send>;

/// The thread starter of the program: a thread of its own for `work`.
fn thread(work: Work) -> Result<(), std::io::Error> {
    std::thread::Builder::new()
        .name("connection".to_owned())
        .spawn(work)
        .map(drop)
}

/// Serve `listener` with `service` for as long as `serving` says. A
/// connection that could not be accepted is waited out and said in
/// `journal` as every serving loop of atomos's
/// ([`atomos_serving::accepting`]).
pub fn serve(listener: &UnixListener, service: &Arc<Service>, serving: Serving, journal: &Journal) {
    let open = Arc::new(Opened::new());
    #[expect(
        clippy::disallowed_methods,
        reason = "a failed accept's backoff (atomos_serving::accepting): the descriptor or the \
                  memory it wanted comes back when something is closed, which no event says"
    )]
    atomos_serving::accepting::serve(
        std::iter::from_fn(|| next(listener, &open, serving)),
        "its socket",
        |stream: UnixStream| {
            admit(
                Connection::new(stream, LONGEST, Descriptors::Refused),
                service,
                &open,
                journal,
                thread,
            );
        },
        std::thread::sleep,
        |priority, message, line| journal.lock().say(priority, message, line),
    );
}

/// `connection` answered on a thread `start` starts, where its user --
/// the kernel's peer of its socket -- is within the bounds of [`Opened`];
/// otherwise, or where no thread could be started, which is said in
/// `journal`, answered `TooMany` and closed.
fn admit(
    connection: Connection,
    service: &Arc<Service>,
    open: &Arc<Opened>,
    journal: &Journal,
    start: impl FnOnce(Work) -> Result<(), std::io::Error>,
) {
    // Who connected, as the kernel says (`atomos-peer`, decision 0216): the
    // user its calls are answered for, which is all this service judges.
    let user = match atomos_peer::User::of(&connection) {
        Ok(user) => user,
        Err(error) => {
            journal.lock().say(
                Priority::Warning,
                &FORECASTS_CONNECTION_TURNED_AWAY,
                format_args!("a caller could not be named: {}", said(&error)),
            );
            return refused(connection);
        }
    };
    let uid = user.uid();
    if !open.admitted(uid) {
        return refused(connection);
    }
    // The connection reaches the thread once it was started, so that one
    // that could not be is answered here.
    let (handing, taking) = std::sync::mpsc::sync_channel::<Connection>(1);
    let (service, opened) = (Arc::clone(service), Arc::clone(open));
    let started = start(Box::new(move || {
        // The one connection handed to it: the hand is gone after it.
        for connection in taking {
            answered(connection, user, &service, QUIET, SENDING);
        }
        opened.left(uid);
    }));
    match started {
        Ok(()) => {
            // The thread takes it unless it ended first.
            let _ = handing.send(connection);
        }
        Err(error) => {
            journal.lock().say(
                Priority::Warning,
                &FORECASTS_CONNECTION_TURNED_AWAY,
                format_args!("a caller's thread could not be started: {}", said(&error)),
            );
            open.left(uid);
            refused(connection);
        }
    }
}

/// A connection past the bounds, answered `TooMany` as far as its socket
/// takes it at once, and closed.
fn refused(mut connection: Connection) {
    connection.send(&Refusal::TooMany.reply().json(), Vec::new());
    let _ = connection.flush();
}

/// Each call `connection` sends answered for `user` -- the user the
/// kernel named at its other end, which only the kernel makes --, in turn,
/// until it ends, breaks the protocol, is quiet for `quiet` or does not
/// take a reply within `sending`.
fn answered(
    mut connection: Connection,
    user: atomos_peer::User,
    service: &Service,
    quiet: Duration,
    sending: Duration,
) {
    let Err(Over) = conversed(&mut connection, user, service, quiet, sending);
}

/// A connection not answered further: it ended, broke the protocol, was
/// quiet, took no reply in time, or its socket failed -- each ends it
/// alike, and none is said, as none is the service's failure.
#[derive(Debug)]
struct Over;

impl From<connection::Error> for Over {
    fn from(_: connection::Error) -> Self {
        Self
    }
}

/// The calls of `connection` answered for `uid`, until it is [`Over`].
fn conversed(
    connection: &mut Connection,
    user: atomos_peer::User,
    service: &Service,
    quiet: Duration,
    sending: Duration,
) -> Result<Infallible, Over> {
    loop {
        if let Some(received) = connection.received()? {
            let Message::Call(call) = received.message else {
                return Err(Over);
            };
            if call.oneway {
                continue;
            }
            let reply = info().answer(&call).unwrap_or_else(|| {
                interface::called(&call).map_or_else(
                    |failure| failure.reply(),
                    |request| service.answer(request, user.uid()).reply(),
                )
            });
            connection.send(&reply.json(), Vec::new());
            sent(connection, sending)?;
            continue;
        }
        match connection.fill()? {
            Filled::Read => {}
            Filled::Waiting => {
                if !ready(connection, PollFlags::IN, quiet).map_err(connection::Error::Socket)? {
                    return Err(Over);
                }
            }
            Filled::Ended => return Err(Over),
        }
    }
}

/// What `connection` has queued sent whole within `within`.
fn sent(connection: &mut Connection, within: Duration) -> Result<(), Over> {
    let deadline = Instant::now() + within;
    while !connection.flush()? {
        let left = deadline.saturating_duration_since(Instant::now());
        if !ready(connection, PollFlags::OUT, left).map_err(connection::Error::Socket)? {
            return Err(Over);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::os::unix::net::UnixStream;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, mpsc};
    use std::time::{Duration, Instant};

    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    use atomos_journal::message::forecasts::FORECASTS_CONNECTION_TURNED_AWAY;
    use atomos_journal::{Priority, Recorded, Recording, Sending};
    use atomos_testkit::timeout::Timeout;
    use atomos_varlink::connection::{Connection, Descriptors};

    use super::{CONNECTIONS, CONNECTIONS_A_USER, Opened, Over, admit, answered, listener, sent};
    use crate::accounts::Accounts;
    use crate::cache::Cache;
    use crate::fetch::Fetcher;
    use crate::service::{Journal, Service};

    /// How long a test lets a quiet caller or a slow reader be.
    const SHORT: Duration = Duration::from_millis(50);

    /// A service of the cache in `directory` that reaches nothing, and how
    /// often it read its clock -- once for each call it answered.
    fn service(directory: &std::path::Path) -> (Service, Arc<AtomicUsize>) {
        let read = Arc::new(AtomicUsize::new(0));
        let counting = Arc::clone(&read);
        let service = Service::new(
            Cache::new(
                directory.to_owned(),
                Accounts::read("user:x:1000:1000::/:/bin/sh\nother:x:2000:2000::/:/bin/sh\n"),
            ),
            Fetcher::new(
                atomos_https::Client::new(
                    atomos_http_agent::policy::FORECASTS,
                    Checked::Not(Unchecked::TestAuthority),
                ),
                "https://localhost:1",
            ),
            Arc::new(move || {
                counting.fetch_add(1, Ordering::SeqCst);
                1_000
            }),
            Journal::new(Recording::default()),
        );
        // Its start read it once.
        read.store(0, Ordering::SeqCst);
        (service, read)
    }

    fn connection(stream: UnixStream) -> Connection {
        Connection::new(stream, crate::interface::LONGEST, Descriptors::Refused)
    }

    #[test]
    fn a_caller_quiet_for_too_long_is_ended_after_the_quiet_time() {
        let directory = tempfile::tempdir().expect("a directory");
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        let (service, read) = service(directory.path());
        let began = Instant::now();
        let user = atomos_peer::User::of(&ours).expect("named");
        answered(connection(ours), user, &service, SHORT, SHORT);
        assert!(began.elapsed() >= SHORT);
        // Ended: its caller reads the end, and nothing was asked.
        let mut rest = Vec::new();
        theirs.read_to_end(&mut rest).expect("read");
        assert_eq!(rest, Vec::<u8>::new());
        assert_eq!(read.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn a_caller_gone_before_its_reply_is_ended_its_call_answered() {
        let directory = tempfile::tempdir().expect("a directory");
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        theirs
            .write_all(
                b"{\"method\":\"de.ts13.atomos.Forecasts.Held\",\"parameters\":{\"latitude\":0,\
                  \"longitude\":0}}\0",
            )
            .expect("written");
        drop(theirs);
        let (service, read) = service(directory.path());
        let began = Instant::now();
        let user = atomos_peer::User::of(&ours).expect("named");
        answered(
            connection(ours),
            user,
            &service,
            Timeout::Answer.duration(),
            SHORT,
        );
        // The call reached the service, and its end was not waited for.
        assert_eq!(read.load(Ordering::SeqCst), 1);
        assert!(began.elapsed() < Timeout::Answer.duration());
    }

    #[test]
    fn a_reply_its_caller_does_not_take_in_time_is_not_sent() {
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        let mut connection = Connection::new(ours, 16, Descriptors::Refused);
        // More than any socket's buffer, and nobody reads it.
        connection.send(&vec![b' '; 8 << 20], Vec::new());
        let began = Instant::now();
        assert!(matches!(sent(&mut connection, SHORT), Err(Over)));
        assert!(began.elapsed() >= SHORT);
        drop(theirs);
        assert!(matches!(sent(&mut connection, SHORT), Err(Over)));
        let (ours, _theirs) = UnixStream::pair().expect("a pair");
        let mut connection = Connection::new(ours, 16, Descriptors::Refused);
        connection.send(b"{}", Vec::new());
        assert!(sent(&mut connection, SHORT).is_ok());
    }

    #[test]
    fn a_reply_longer_than_the_socket_holds_is_sent_as_its_caller_takes_it() {
        let (ours, mut theirs) = UnixStream::pair().expect("a pair");
        let mut connection = Connection::new(ours, 16, Descriptors::Refused);
        connection.send(&vec![b' '; 8 << 20], Vec::new());
        let reading = std::thread::spawn(move || {
            let mut taken = Vec::new();
            theirs.read_to_end(&mut taken).expect("read");
            taken.len()
        });
        assert!(sent(&mut connection, Timeout::Answer.duration()).is_ok());
        drop(connection);
        assert_eq!(reading.join().expect("read"), (8 << 20) + 1);
    }

    #[test]
    fn connections_are_bounded_in_all_and_for_each_user() {
        let open = Opened::new();
        for _ in 0..CONNECTIONS_A_USER {
            assert!(open.admitted(1_000));
        }
        assert!(!open.admitted(1_000));
        for _ in 0..CONNECTIONS - CONNECTIONS_A_USER {
            assert!(open.admitted(1_001));
        }
        assert!(!open.admitted(1_002));
        open.left(1_000);
        assert!(open.admitted(1_002));
        assert!(!open.admitted(1_000));
        for _ in 0..CONNECTIONS_A_USER {
            open.left(1_001);
        }
        assert!(!open.lock().users.contains_key(&1_001));
        assert_eq!(open.lock().all, CONNECTIONS - CONNECTIONS_A_USER);
    }

    /// What the caller of `theirs` was answered, to the end.
    fn answer_of(mut theirs: UnixStream) -> String {
        let mut answer = Vec::new();
        theirs.read_to_end(&mut answer).expect("read");
        String::from_utf8_lossy(&answer).into_owned()
    }

    #[test]
    fn a_caller_whose_thread_cannot_be_started_is_answered_too_many_and_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        let (sender, heard) = mpsc::channel::<Recorded>();
        let open = Arc::new(Opened::new());
        admit(
            connection(ours),
            &Arc::new(service(directory.path()).0),
            &open,
            &Journal::new(Sending(sender)),
            |_| Err(std::io::Error::from_raw_os_error(11)),
        );
        assert!(answer_of(theirs).contains("de.ts13.atomos.Forecasts.TooMany"));
        let said = Recording {
            entries: heard.try_iter().collect(),
        };
        assert_eq!(said.said(), [FORECASTS_CONNECTION_TURNED_AWAY.name]);
        let turned = &said.of(&FORECASTS_CONNECTION_TURNED_AWAY)[0];
        assert_eq!(turned.priority, Priority::Warning);
        // Said with why: the thread's start, and its cause.
        assert!(
            turned.text.ends_with(&format!(
                "thread could not be started: {}",
                std::io::Error::from_raw_os_error(11)
            )),
            "{turned:?}"
        );
        assert_eq!(open.lock().all, 0);
        assert!(open.lock().users.is_empty());
    }

    /// The variable that makes this test binary a run that connects to a
    /// socket and hands its connection over (`atomos_testkit::peers`).
    const HANDING: &str = "ATOMOS_FORECASTS_TEST_HANDING";

    /// The run's part: connect as its variable says, hand the connection
    /// over, and end.
    #[test]
    fn a_run_hands_its_connection_over_where_its_variable_says() {
        atomos_testkit::peers::hand_over_where_asked(HANDING);
    }

    // Requirement: a connection is counted and answered for the user that
    // made it, as the kernel named it when it connected (decision 0206,
    // decision 0216 amended 2026-12-22), never by whichever process holds
    // its number now. Technique: a connection whose process ended and was
    // waited for before it was admitted; oracle: getuid(2) -- it is admitted
    // as the test's own user, and a thread is started for it.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_connection_whose_process_ended_is_admitted_as_its_user_s() {
        let directory = tempfile::tempdir().expect("a directory");
        // Shallow (§5d rule 31): the run connects to the socket by its path.
        let at = atomos_testkit::shallow::directory("forecasts").expect("a directory");
        let path = at.path().join("s");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bound");
        let (_handed, _) = atomos_testkit::peers::handed_over(
            (
                "program::tests::a_run_hands_its_connection_over_where_its_variable_says",
                HANDING,
            ),
            &path,
            None,
            at.path(),
        );
        let (taken, _) = listener.accept().expect("its connection");
        let (sender, heard) = mpsc::channel::<Recorded>();
        let open = Arc::new(Opened::new());
        let mut started = false;
        admit(
            connection(taken),
            &Arc::new(service(directory.path()).0),
            &open,
            &Journal::new(Sending(sender)),
            |_| {
                started = true;
                Ok(())
            },
        );
        let said = Recording {
            entries: heard.try_iter().collect(),
        };
        assert!(started, "{said:?}");
        let own = atomos_syscall::process::getuid().as_raw();
        assert_eq!(open.lock().users.get(&own), Some(&1));
        assert_eq!(said, Recording::default());
    }

    #[test]
    fn a_caller_the_kernel_cannot_name_is_answered_too_many_and_said() {
        let directory = tempfile::tempdir().expect("a directory");
        // A file where a socket would be: it has no peer.
        let file = std::fs::File::create(directory.path().join("file")).expect("a file");
        let stream = UnixStream::from(std::os::fd::OwnedFd::from(file));
        let (sender, heard) = mpsc::channel::<Recorded>();
        let open = Arc::new(Opened::new());
        admit(
            connection(stream),
            &Arc::new(service(directory.path()).0),
            &open,
            &Journal::new(Sending(sender)),
            |_| panic!("no thread for a caller not named"),
        );
        let said = Recording {
            entries: heard.try_iter().collect(),
        };
        assert_eq!(said.said(), [FORECASTS_CONNECTION_TURNED_AWAY.name]);
        assert_eq!(
            said.of(&FORECASTS_CONNECTION_TURNED_AWAY)[0].priority,
            Priority::Warning
        );
        assert_eq!(open.lock().all, 0);
    }

    #[test]
    fn a_caller_past_its_user_s_bound_is_answered_too_many() {
        let directory = tempfile::tempdir().expect("a directory");
        let open = Arc::new(Opened::new());
        for _ in 0..CONNECTIONS_A_USER {
            assert!(open.admitted(atomos_syscall::process::getuid().as_raw()));
        }
        let (ours, theirs) = UnixStream::pair().expect("a pair");
        admit(
            connection(ours),
            &Arc::new(service(directory.path()).0),
            &open,
            &Journal::new(Recording::default()),
            |_| panic!("no thread past the bound"),
        );
        assert!(answer_of(theirs).contains("de.ts13.atomos.Forecasts.TooMany"));
    }

    // Requirement: the service serves on the Unix socket systemd hands it
    // as its standard input and on nothing else (decision 0206 as amended
    // 2026-12-29). Technique: equivalence partitioning -- a Unix listener,
    // a socket of another family, a descriptor of no socket. Oracle:
    // socket(7) and unix(7), what each descriptor is.
    #[test]
    fn a_unix_socket_alone_is_taken_as_its_listener() {
        let at = atomos_testkit::shallow::directory("forecasts").expect("a directory");
        let path = at.path().join("s");
        let bound = std::os::unix::net::UnixListener::bind(&path).expect("bound");
        let taken = listener(std::os::fd::OwnedFd::from(bound)).expect("taken");
        assert_eq!(
            taken
                .local_addr()
                .expect("its address")
                .as_pathname()
                .map(std::path::Path::to_path_buf),
            Some(path)
        );
        let other = std::net::UdpSocket::bind("127.0.0.1:0").expect("bound");
        let refused = listener(std::os::fd::OwnedFd::from(other)).expect_err("refused");
        assert_eq!(refused.to_string(), "it is no Unix socket");
        let file = std::fs::File::open("/dev/null").expect("a file");
        let refused = listener(std::os::fd::OwnedFd::from(file)).expect_err("refused");
        assert_eq!(
            refused.raw_os_error(),
            Some(88),
            "ENOTSOCK: {}",
            atomos_error::said(&refused)
        );
    }
}
