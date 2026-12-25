// SPDX-License-Identifier: Apache-2.0

//! TLS while the test's own process is stopped and continued -- what
//! `Ctrl-Z` and `fg`, a debugger or a cgroup's freezer does to a process --
//! on both sides of a connection (CONTRIBUTING.md §5d rule 38).
//!
//! - Over a bare socket with a timeout, OpenSSL takes the interrupted read
//!   for a failed one: a server's handshake ends while it waits for the
//!   client's hello, and a client's while it waits for the server's.
//! - Over atomos-cryptography's `tls::Uninterrupted`, neither does: a
//!   `tls::Server`'s handshake is made, and so is a fetch of this crate's
//!   client, which reads through it, while it waits for the server's hello.
//!   Many fetches at once from the harness's HTTPS publisher, under a storm
//!   of stops, are all made.
//!
//! The breaker is a shell of the test's own, [`Stopper`], which stops the
//! test's process and lets it continue, with no handler installed: a stop
//! and a continue are the one way to interrupt a read without one
//! (signal(7)) -- SIGCHLD and SIGALRM, measured, interrupt nothing or end
//! the process. Stopping the process stops every test running in it, so
//! these are a binary of their own, and its tests run one at a time
//! ([`alone`]).

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, ChildStdin, ChildStdout, Stdio};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::time::Duration;

use atomos_cryptography::tls::{Client, Server, Uninterrupted};
use atomos_http::{Limits, Request};
use atomos_testkit::own_time::Within;
use atomos_testkit::port::Port;
use atomos_testkit::published::{Document, Published};
use atomos_testkit::timeout::Timeout;

/// The one client, trusting the roots `pem` holds alone, each fetch given
/// `within` in all: a policy that reaches any host, its steps given no
/// time of their own -- a stop, not the network, is what the test makes
/// them wait through.
#[expect(
    clippy::disallowed_methods,
    reason = "a fetch given the harness's bound, which a stopped process needs (CONTRIBUTING.md §5d rule 38)"
)]
fn https_client(within: Timeout, pem: &str) -> atomos_https::Client {
    atomos_https::Client::trusting_only(
        atomos_https::policy::REGISTRY.within(within.duration()),
        pem,
    )
    .expect("a client")
}

/// The page at `url`, fetched by `client` and read whole, as text; or the
/// failure, said whole.
fn fetched(client: &atomos_https::Client, url: &str) -> Result<String, String> {
    let answer = client
        .get(url)
        .steps(atomos_https::policy::Steps::NONE)
        .call(atomos_https::Bound::new(
            1 << 10,
            Timeout::Answer.duration(),
        ))
        .map_err(|error| atomos_error::said(&error))?;
    let body = answer.read().map_err(|error| atomos_error::said(&error))?;
    String::from_utf8(body).map_err(|error| atomos_error::said(&error))
}

/// A thread of the test's own process, as the kernel lists it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Thread {
    /// `/proc/<pid>/task/<tid>`.
    task: PathBuf,
}

/// The system call a thread blocked in a read on a socket waits in:
/// `recvfrom`, which the standard library's `recv` is, numbered as x86-64
/// numbers it -- the one architecture atomos builds for (§5).
const RECVFROM: &str = "45";

impl Thread {
    /// The thread that asks.
    ///
    /// # Panics
    ///
    /// Where `/proc` is not the kernel's.
    #[must_use]
    fn current() -> Self {
        let task = std::fs::read_link("/proc/thread-self").expect("the kernel's /proc");
        Self {
            task: PathBuf::from("/proc").join(task),
        }
    }

    /// Whether it is blocked in a read on a socket now, as its
    /// `/proc/<pid>/task/<tid>/syscall` says.
    #[must_use]
    fn waits_to_read(&self) -> bool {
        std::fs::read_to_string(self.task.join("syscall"))
            .is_ok_and(|said| said.split_whitespace().next() == Some(RECVFROM))
    }

    /// Returns once it waits to read on a socket, or has ended.
    ///
    /// The kernel tells no one when a thread blocks in a system call: its
    /// `syscall` file (`proc_pid_syscall(5)`) says it at the moment it is
    /// read, and neither inotify, which `/proc` does not serve, nor a
    /// pidfd, readable only at the thread's end, says when it changes; only
    /// what intercepts the call -- a tracer, a seccomp filter's listener --
    /// is told of it, and that is no wait of a test's beside the code. The
    /// thread is the code under test -- `ureq` and OpenSSL reading -- which
    /// says nothing of a read it begins either. So the file is read again,
    /// a millisecond apart, bounded on the process's own time (§5d rule 44).
    ///
    /// # Panics
    ///
    /// Where it does neither within [`Timeout::Answer`] of the process's
    /// own time.
    fn awaited(&self) {
        let within = Within::new(Timeout::Answer.duration());
        while !self.waits_to_read() && self.task.exists() {
            assert!(!within.passed(), "{self:?} never came to read");
            #[expect(
                clippy::disallowed_methods,
                reason = "a wait where the kernel says nothing: a thread blocked in its read is \
                        listed in its /proc syscall file, which the kernel announces by no \
                        event an unprivileged test can wait on without intercepting the call \
                        (proc_pid_syscall(5); inotify(7) does not serve /proc), so the file is \
                        read again"
            )]
            std::thread::sleep(Duration::from_millis(1));
        }
    }
}

/// What the shell of a [`Stopper`] runs: for each line it is sent, the
/// process `$1` stopped until one of its threads is seen stopped (`T` in
/// its `/proc/<pid>/task/<tid>/stat`), then continued, and a line said
/// back.
///
/// The look is what makes a stop a stop. The kernel wakes one thread to
/// stop the process, and that thread wakes every other before it stops
/// itself: once one is seen stopped, a thread waiting to read has been
/// woken, and its read fails. A continue sent before then takes the stop
/// back unseen. A stop not seen within a thousand looks is sent again: a
/// process that watches this one -- `timeout`, which continues a command it
/// sees stopped -- may continue it between two looks.
const STOPPING: &str = r#"while read -r _; do
    seen=
    while [ -z "$seen" ]; do
        kill -STOP "$1" || exit
        looks=0
        while [ -z "$seen" ] && [ "$looks" -lt 1000 ]; do
            for task in /proc/"$1"/task/*/stat; do
                { read -r stat < "$task"; } 2>/dev/null || continue
                case "${stat##*) }" in T*) seen=yes ;; esac
            done
            looks=$((looks + 1))
        done
    done
    kill -CONT "$1" && echo || exit
done"#;

/// The shell, by the path Debian installs it at: never looked up.
const SHELL: &str = "/bin/sh";

/// A shell of the test's own that stops the test's process and lets it
/// continue, each time it is asked, until this is dropped.
///
/// A process cannot do it to itself -- a thread that stops its process is
/// stopped with it, and none is left to continue it -- so a process of its
/// own does it. It is asked over a pipe and says back when the process
/// continued; dropped, it is sent no more and ends once the one it does is
/// done, so that the test's process is never left stopped. A test starts
/// one at most, and the tests run one at a time ([`alone`]): a continue
/// takes back every stop sent before it, so that two would take back each
/// other's. It is test code, as §3 has a program started only there: the
/// harness's library starts one only where `ci/legacy.sh` grants its file
/// by name.
#[derive(Debug)]
struct Stopper {
    shell: Child,
    asking: Option<ChildStdin>,
    told: BufReader<ChildStdout>,
}

impl Stopper {
    /// A stopper of the test's own process.
    ///
    /// # Panics
    ///
    /// Where [`SHELL`] cannot be started.
    #[must_use]
    fn start() -> Self {
        let mut shell = atomos_testkit::run::command(SHELL)
            .args(["-c", STOPPING, "sh", &std::process::id().to_string()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("the shell runs");
        let asking = shell.stdin.take();
        let told = BufReader::new(shell.stdout.take().expect("its output, piped"));
        Self {
            shell,
            asking,
            told,
        }
    }

    /// The test's process stopped and continued once; this returns once it
    /// continued.
    ///
    /// # Panics
    ///
    /// Where the shell has ended.
    fn stop_and_continue(&mut self) {
        let asking = self.asking.as_mut().expect("asked only until dropped");
        asking.write_all(b"\n").expect("the shell is asked");
        let mut said = String::new();
        let read = self.told.read_line(&mut said).expect("the shell says");
        assert_eq!((read, said.as_str()), (1, "\n"), "the shell continued it");
    }

    /// The test's process stopped and continued [`STOPS_WHILE_READING`]
    /// times, each once `thread` waits to read on a socket -- or has ended.
    ///
    /// A stop wakes a thread waiting to read nearly always, and not always:
    /// one in about fifty left a read on a bare socket waiting, measured
    /// over two hundred runs (2026-12-14). Several make it certain enough.
    ///
    /// # Panics
    ///
    /// Where `thread` neither comes to wait nor ends within
    /// [`Timeout::Answer`], or the shell has ended.
    fn when_reading(&mut self, thread: &Thread) {
        for _ in 0..STOPS_WHILE_READING {
            thread.awaited();
            self.stop_and_continue();
        }
    }
}

/// How often a thread waiting to read is stopped, for one stop that ends a
/// bare read to be all but certain among them.
const STOPS_WHILE_READING: usize = 8;

impl Drop for Stopper {
    fn drop(&mut self) {
        // The shell reads to the end of what it is sent: it finishes a stop
        // it began, continuing the process, before it ends.
        drop(self.asking.take());
        let _ = atomos_testkit::run::reaped(&mut self.shell, Timeout::Answer);
    }
}

/// Held by the test that runs: a stop stops every test of the process.
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

/// This test alone in the process, once the one before it is done.
fn alone() -> MutexGuard<'static, ()> {
    // A test that panicked holding it held nothing a next one needs.
    ONE_AT_A_TIME.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The name the server is certified for.
const HOST: &str = "localhost";

/// A server certified for [`HOST`] by a key of its own, and a client that
/// trusts that certificate alone.
fn server_and_client() -> (Arc<Server>, Client) {
    let server = Server::self_certified(HOST).expect("a server");
    let client = Client::trusting_only(server.certificate().as_bytes()).expect("a client");
    (Arc::new(server), client)
}

/// A connection to `listener`, and the one it accepted.
fn connected(listener: &TcpListener) -> (TcpStream, TcpStream) {
    let listening = Port::of_listener(listener).expect("its port");
    let client = TcpStream::connect(listening.address()).expect("connected");
    let (accepted, _) = listener.accept().expect("accepted");
    (client, accepted)
}

/// `stream` given [`Timeout::Answer`] for each read, as a timeout is set
/// by hand: the flaw.
#[expect(
    clippy::disallowed_methods,
    reason = "the breaker: OpenSSL's handshake over a bare socket with a timeout, ended by a stop (CONTRIBUTING.md §5d rule 38)"
)]
fn bare(stream: TcpStream) -> TcpStream {
    stream
        .set_read_timeout(Some(Timeout::Answer.duration()))
        .expect("a timeout");
    stream
}

/// `stream` read through [`Uninterrupted`], within [`Timeout::Answer`].
fn uninterrupted(stream: TcpStream) -> Uninterrupted<TcpStream> {
    Uninterrupted::new(stream, Timeout::Answer.duration())
}

/// Whether a handshake's failure, as atomos-cryptography says it, is
/// OpenSSL's word that a read was interrupted.
fn interrupted(failed: &str) -> bool {
    failed.contains("Interrupted system call")
}

#[test]
fn a_stop_ends_a_handshake_over_a_bare_socket_on_either_side() {
    let _alone = alone();
    let (server, client) = server_and_client();
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let mut stopper = Stopper::start();

    // The server's side: it waits for the client's hello.
    let (asking, accepted) = connected(&listener);
    let (said, heard) = mpsc::channel();
    let serving = std::thread::spawn({
        let server = Arc::clone(&server);
        move || {
            said.send(Thread::current()).expect("said");
            server
                .accept(bare(accepted))
                .map(drop)
                .map_err(|error| atomos_error::said(&error))
        }
    });
    let thread =
        atomos_testkit::waited::received(&heard, Timeout::Answer).expect("the server's thread");
    stopper.when_reading(&thread);
    let server_said = serving.join().expect("the server's thread ends");
    // The server has ended; what the client makes of that is its own.
    let _ = client.connect(HOST, uninterrupted(asking));

    // The client's side: it waits for the server's hello, which is held
    // back until the stops are done.
    let (asking, accepted) = connected(&listener);
    let (said, heard) = mpsc::channel();
    let asked = std::thread::spawn(move || {
        said.send(Thread::current()).expect("said");
        client
            .connect(HOST, bare(asking))
            .map(drop)
            .map_err(|error| atomos_error::said(&error))
    });
    let thread =
        atomos_testkit::waited::received(&heard, Timeout::Answer).expect("the client's thread");
    stopper.when_reading(&thread);
    drop(accepted);
    let answered = asked.join().expect("the client's thread ends");

    assert!(
        server_said
            .as_ref()
            .is_err_and(|failed| interrupted(failed)),
        "the server's handshake ended at the stop: {server_said:?}"
    );
    assert!(
        answered.as_ref().is_err_and(|failed| interrupted(failed)),
        "the client's handshake ended at the stop: {answered:?}"
    );
}

#[test]
fn a_stop_ends_no_handshake_over_an_uninterrupted_socket_on_either_side() {
    let _alone = alone();
    let (server, client) = server_and_client();
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let mut stopper = Stopper::start();

    // A tls::Server's side, waiting for the client's hello: the handshake
    // made, and a word passed over it.
    let (asking, accepted) = connected(&listener);
    let (said, heard) = mpsc::channel();
    let serving = std::thread::spawn({
        let server = Arc::clone(&server);
        move || {
            said.send(Thread::current()).expect("said");
            let mut tls = server.accept(uninterrupted(accepted)).map_err(|error| {
                format!("the server's handshake: {}", atomos_error::said(&error))
            })?;
            tls.write_all(b"made")
                .map_err(|error| format!("the server's word: {}", atomos_error::said(&error)))?;
            tls.close();
            Ok::<_, String>(())
        }
    });
    let thread =
        atomos_testkit::waited::received(&heard, Timeout::Answer).expect("the server's thread");
    stopper.when_reading(&thread);
    let mut word = [0_u8; 4];
    let asked = client
        .connect(HOST, uninterrupted(asking))
        .map_err(|error| format!("the client's handshake: {}", atomos_error::said(&error)))
        .and_then(|mut tls| {
            tls.read_exact(&mut word)
                .map_err(|error| format!("the client's read: {}", atomos_error::said(&error)))
        });
    // The server's word first: it is the side the stops were made at.
    serving
        .join()
        .expect("the server's thread ends")
        .expect("the server's side is made");
    asked.expect("the client's side is made");
    assert_eq!(&word, b"made");

    // This crate's client, waiting for the server's hello, which is held
    // back until the stops are done: the page fetched.
    let listening = Port::of_listener(&listener).expect("its port");
    let port = listening.number();
    let https = https_client(Timeout::Answer, server.certificate());
    let (said, heard) = mpsc::channel();
    let fetching = std::thread::spawn(move || {
        said.send(Thread::current()).expect("said");
        fetched(&https, &format!("https://{HOST}:{port}/"))
            .map_err(|why| format!("the fetch: {why}"))
    });
    let thread =
        atomos_testkit::waited::received(&heard, Timeout::Answer).expect("the client's thread");
    let (accepted, _) = listener.accept().expect("the client's connection");
    stopper.when_reading(&thread);
    let server_said = server
        .accept(uninterrupted(accepted))
        .map_err(|error| format!("the server's handshake: {}", atomos_error::said(&error)))
        .and_then(|mut tls| {
            // The request's head, read by the one reader of HTTP/1.1's
            // heads.
            atomos_http::receive::<Request>(&mut tls, &Limits::STANDARD)
                .map_err(|error| format!("the request: {}", atomos_error::said(&error)))?
                .ok_or("the request: the connection ended before it")?;
            tls.write_all(
                b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nfetched",
            )
            .map_err(|error| format!("the answer: {}", atomos_error::said(&error)))?;
            tls.close();
            Ok(())
        });
    // The client's word first: it is the side the stops were made at.
    let fetched = fetching.join().expect("the client's thread ends");
    assert_eq!(
        fetched.as_deref(),
        Ok("fetched"),
        "the client's side; the server's: {server_said:?}"
    );
    server_said.expect("the server's side is made");
}

#[test]
fn many_fetches_at_once_are_all_made_while_the_process_is_stopped_over_and_over() {
    /// How many fetches are made at once.
    const FETCHES: usize = 32;
    /// How often the process is stopped while every fetch waits in its
    /// read, and for each fetch that ends after: paced by the work, so that
    /// the time it is stopped grows with the fetches made rather than with
    /// how much of the machine the storm is given (stage 3 at 0637d332
    /// stopped it 10723 times on four loaded cores, unpaced, and ran out of
    /// time at fetch 18). Each fetch's end is told by its own thread, which
    /// the storm waits on: the stops after the last meet no read, those
    /// after each other the fetches that still wait for the publisher.
    const STOPS: usize = 8;
    let _alone = alone();
    let published = Published::start();
    for page in 0..FETCHES {
        published.publish(
            &format!("/{page}"),
            Document {
                body: format!("page {page}").into_bytes(),
                ..Document::default()
            },
        );
    }
    // A server of the test's own working through every request in turn,
    // stopped over and over: the wait of a start, not of one answer.
    let https = https_client(Timeout::Start, published.pem());
    // The publisher, which answers one connection at a time, held by one
    // that says nothing: it is accepted first, and every fetch after it
    // waits in its read for the server's hello until it is let go.
    let port = published
        .url("")
        .rsplit(':')
        .next()
        .and_then(|port| port.parse::<u16>().ok())
        .expect("the publisher's port");
    let holding = TcpStream::connect(("127.0.0.1", port)).expect("the publisher is reached");
    let (answers, made) = std::thread::scope(|scope| {
        let (said, waiting) = mpsc::channel();
        // Each fetch tells of its end, made or failed, as its thread's
        // last word: the storm's pace.
        let (ended, ends) = mpsc::channel();
        let fetches: Vec<_> = (0..FETCHES)
            .map(|page| {
                let (https, url, said, ended) = (
                    https.clone(),
                    published.url(&format!("/{page}")),
                    said.clone(),
                    ended.clone(),
                );
                scope.spawn(move || {
                    said.send(Thread::current()).expect("the test listens");
                    let fetched = fetched(&https, &url).map_err(|why| format!("{url}: {why}"));
                    ended.send(()).expect("the storm listens");
                    fetched
                })
            })
            .collect();
        drop(ended);
        let threads: Vec<Thread> = waiting.iter().take(FETCHES).collect();
        // Every fetch stopped in its read, STOPS times: none can leave it
        // while the publisher is held.
        for thread in &threads {
            thread.awaited();
        }
        let mut stopper = Stopper::start();
        for _ in 0..STOPS {
            stopper.stop_and_continue();
        }
        drop(stopper);
        // Each back in its read, the interruption taken for none: a fetch
        // that took it for a failure has ended.
        for thread in &threads {
            thread.awaited();
            assert!(thread.task.exists(), "{thread:?} ended while held");
        }
        // And stopped again for each fetch that ends once it is let go,
        // while the others wait for the publisher, to the last: the storm
        // ends when every fetch has told of its end.
        let storm = scope.spawn(move || {
            let mut stopper = Stopper::start();
            let mut made = 0;
            for () in ends {
                for _ in 0..STOPS {
                    stopper.stop_and_continue();
                    made += 1;
                }
            }
            made
        });
        drop(holding);
        let answers: Vec<_> = fetches
            .into_iter()
            .map(|fetch| fetch.join().expect("a fetch's thread ends"))
            .collect();
        (answers, storm.join().expect("the stops"))
    });
    for (page, fetched) in answers.into_iter().enumerate() {
        assert_eq!(
            fetched,
            Ok(format!("page {page}")),
            "after {made} stops more"
        );
    }
    assert_eq!(published.heard().len(), FETCHES);
    assert_eq!(made, STOPS * FETCHES, "paced by the fetches' ends");
}
