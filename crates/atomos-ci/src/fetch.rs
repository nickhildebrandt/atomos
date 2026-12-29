// SPDX-License-Identifier: Apache-2.0

//! The driver's one fetch over the network: a `GET` through the one HTTPS
//! client, `atomos_https::Client` (Q-237, decision 0405; CONTRIBUTING.md
//! §5d rule 38), by the policy the caller's client was made with --
//! `atomos_http_agent::policy::DRIVER` for every fetch of the toolchain's
//! snapshot, the watch and the lists of compromised passwords, and
//! `BENCH_ARCHIVE` for the bench's copy of Debian's archive (decision
//! 0200, amended 2026-12-29).
//!
//! What a fetch states, and what it is held to:
//!
//! - **The address** is asked as it is written: never read as a pattern of
//!   many, and through no proxy the environment names (`atomos-https` takes
//!   none it was not handed). A redirect is followed as the policy says --
//!   under `DRIVER` to an HTTPS address alone, refused before anything is
//!   sent to a plain one -- and the address the answer came from, after
//!   every redirect, is the caller's ([`Fetched::at`]).
//! - **The status** is the caller's to judge ([`Fetched::status`]): a `404`
//!   or a `410` is an answer, told apart from a fetch that failed. Only a
//!   `200` carries the representation asked for (RFC 9110 section 15.3.1),
//!   so only its body is taken; any other answer's is never read.
//! - **The body** goes where the caller says ([`Body`]) -- into a file made
//!   anew, into memory, or nowhere, unread -- and is read within the most
//!   bytes the caller takes ([`Fetch::new`]): one byte more fails the fetch,
//!   whatever its `Content-Length` said.
//! - **The time** is the caller's for the whole of the request, its body
//!   included ([`Fetch::new`]), each step within it bounded by the
//!   policy's own; a server that stalls is given up when the time is out.
//! - **A validator** the caller kept ([`Fetch::validated`]) is asked by
//!   (`If-None-Match`, RFC 9110 section 13.1.2): a `304` answers that
//!   nothing changed and sends nothing ([`Fetched::unchanged`]); a `200`'s
//!   own validator, its `ETag`, is the caller's to keep
//!   ([`Fetched::validator`]).
//! - **A stop** the caller hands in ([`Fetch::until`]) is the request's
//!   own ([`atomos_http_agent::Request::until`]): heard within each step
//!   it waits in -- the connection, TLS's handshake, the sending, the
//!   answer, each read of the body -- whatever is left of the step's time,
//!   and a fetch that fails once it is set fails as stopped: a job asked to
//!   end ends its fetch at once, and its file with it.
//!
//! A fetch that fails leaves nothing of its file behind.
//!
//! **A server's chain** is judged as the product's programs judge it: by
//! the machine's revocation source ([`checked`]), made once a run and
//! handed to every client the driver makes (decision 0415 item 5). It
//! links no journal: what it tells -- no list, a late one, a part unread
//! -- the driver says once a run as its own output (D-20270102-1014).

use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use atomos_cryptography::tls::revocation::Checked;
use atomos_http_agent::{Bound, Failure, Unread};
use atomos_https::Client;
use atomos_revocation_reader::machine::{Machine, Unopened};

/// How much of a body is read and written at once.
const PIECE: usize = 64 << 10;

/// The status of an answer that carries the representation asked for.
const OK: u16 = 200;

/// Where a fetched body goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Body<'a> {
    /// Into the file at the path, made anew; removed where the fetch fails.
    File(&'a Path),
    /// Into memory: [`Fetched::body`].
    Memory,
    /// Nowhere: the answer is asked for where it comes from, not for what
    /// it says, and its body is never read.
    Unread,
}

/// A fetch: its address, the time its whole is given, the most bytes its
/// body may hold, and what it says or heeds beside.
#[derive(Debug, Clone, Copy)]
pub struct Fetch<'a> {
    address: &'a str,
    within: Duration,
    most: u64,
    agent: Option<&'a str>,
    validator: Option<&'a str>,
    stop: Option<&'a Arc<AtomicBool>>,
}

impl<'a> Fetch<'a> {
    /// A `GET` of `address`, all of it within `within`, its body at most
    /// `most` bytes.
    #[must_use]
    pub const fn new(address: &'a str, within: Duration, most: u64) -> Self {
        Self {
            address,
            within,
            most,
            agent: None,
            validator: None,
            stop: None,
        }
    }

    /// The same, naming itself `agent` in its `User-Agent`, as a service's
    /// terms ask a client to (crates.io's), in place of the system's.
    #[must_use]
    pub const fn agent(self, agent: &'a str) -> Self {
        Self {
            agent: Some(agent),
            ..self
        }
    }

    /// The same, asked by `validator`, an entity tag a `200` of the same
    /// address came with (`If-None-Match`): answered `304` where nothing
    /// changed since.
    #[must_use]
    pub const fn validated(self, validator: &'a str) -> Self {
        Self {
            validator: Some(validator),
            ..self
        }
    }

    /// The same, ended once `stop` is set: within the step the request
    /// waits in, or between the reads of its body; a failure once it is set
    /// is its.
    #[must_use]
    pub const fn until(self, stop: &'a Arc<AtomicBool>) -> Self {
        Self {
            stop: Some(stop),
            ..self
        }
    }

    /// Whether it was asked to end.
    fn stopped(&self) -> bool {
        self.stop.is_some_and(|stop| stop.load(Ordering::SeqCst))
    }
}

/// What a fetch was answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fetched {
    /// The answer's status.
    pub status: u16,
    /// The address it came from, after every redirect: the one asked where
    /// none was followed.
    pub at: String,
    /// Its body, where it went into memory and the status is `200`; empty
    /// otherwise.
    pub body: Vec<u8>,
    /// The validator a `200` came with, its `ETag`, where it came with
    /// one: what a later fetch of the address is asked by
    /// ([`Fetch::validated`]).
    pub validator: Option<String>,
}

impl Fetched {
    /// Whether the server says it holds nothing at the address: `404`, or
    /// `410`, gone for good (RFC 9110 sections 15.5.5 and 15.5.11).
    #[must_use]
    pub const fn absent(&self) -> bool {
        matches!(self.status, 404 | 410)
    }

    /// Whether the server says nothing changed since the validator it was
    /// asked by: `304` (RFC 9110 section 15.4.5).
    #[must_use]
    pub const fn unchanged(&self) -> bool {
        self.status == 304
    }

    /// Whether it carries the representation asked for: `200`.
    #[must_use]
    pub const fn held(&self) -> bool {
        self.status == OK
    }
}

/// Why a fetch did not come to an answer read as it was asked.
#[derive(Debug, thiserror::Error)]
pub enum Unfetched {
    /// No answer came: the client's failure, said without the address
    /// (§6).
    #[error("it was not answered")]
    Unanswered(#[source] Box<Failure>),
    /// The answer's body was not read: longer than the fetch takes, late,
    /// cut short, or its connection failed.
    #[error("its answer was not read")]
    Unread(#[source] Box<Unread>),
    /// The body could not be written to its file.
    #[error("{} could not be written", path.display())]
    Unwritten {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The fetch was asked to end ([`Fetch::until`]).
    #[error("it was asked to end")]
    Stopped,
}

/// How the driver's clients judge a server's chain: by the machine's
/// revocation source, the one of the run -- made by the first to ask, and
/// handed to every later one -- as a product's program makes it in its
/// main (decision 0415 item 5). What the source tells is said by `say`
/// of the first to ask, the driver's own output, each change once a run:
/// where the machine holds no list, `no revocation list: certificates of
/// the public web are taken, their revocation not known`, at the first
/// chain of the public web it judges (D-20270102-1014).
///
/// # Errors
///
/// [`Unopened`] where the source's thread could not be started.
pub fn checked(mut say: impl FnMut(&str) + Send + 'static) -> Result<Checked, Unopened> {
    /// The run's source, once made.
    static SOURCE: Mutex<Option<Arc<Machine>>> = Mutex::new(None);
    let mut source = SOURCE.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(machine) = &*source {
        return Ok(Checked::By(Arc::<Machine>::clone(machine)));
    }
    let machine = Machine::open(move |event| say(&event.to_string()))?;
    *source = Some(Arc::clone(&machine));
    Ok(Checked::By(machine))
}

/// `fetch` made through `client`, its body taken where its answer is a
/// `200` and put where `body` says.
///
/// # Errors
///
/// [`Unfetched`]: no answer came, its body was not read whole within the
/// fetch's bounds or could not be written, or the fetch was asked to end.
/// Nothing of a file is left where it fails.
pub fn fetched(client: &Client, fetch: &Fetch<'_>, body: Body<'_>) -> Result<Fetched, Unfetched> {
    answered(client, fetch, body).map_err(|error| {
        if fetch.stopped() {
            Unfetched::Stopped
        } else {
            error
        }
    })
}

/// [`fetched`], its failures as they came.
fn answered(client: &Client, fetch: &Fetch<'_>, body: Body<'_>) -> Result<Fetched, Unfetched> {
    if fetch.stopped() {
        return Err(Unfetched::Stopped);
    }
    let mut request = client.get(fetch.address).within(fetch.within);
    if let Some(agent) = fetch.agent {
        request = request.header("User-Agent", agent);
    }
    if let Some(validator) = fetch.validator {
        request = request.header("If-None-Match", validator);
    }
    if let Some(stop) = fetch.stop {
        request = request.until(Arc::clone(stop));
    }
    let answer = request
        .call(Bound::new(fetch.most, fetch.within))
        .map_err(|failure| Unfetched::Unanswered(Box::new(failure)))?;
    let status = answer.status();
    // The addresses asked hold the first one at least: the last is the
    // one the answer came from.
    let at = answer.redirects().pop().unwrap_or_default();
    let mut fetched = Fetched {
        status,
        at,
        body: Vec::new(),
        validator: (status == OK)
            .then(|| answer.header("ETag").map(str::to_owned))
            .flatten(),
    };
    if status != OK {
        return Ok(fetched);
    }
    match body {
        Body::Unread => {}
        Body::Memory => {
            let mut reading = answer.reader().map_err(unread)?;
            read_into(&mut reading, fetch, |piece| {
                fetched.body.extend_from_slice(piece);
                Ok(())
            })?;
        }
        Body::File(path) => {
            let written = File::create(path)
                .map_err(|source| unwritten(path, source))
                .and_then(|mut file| {
                    let mut reading = answer.reader().map_err(unread)?;
                    read_into(&mut reading, fetch, |piece| {
                        file.write_all(piece)
                            .map_err(|source| unwritten(path, source))
                    })?;
                    file.sync_all().map_err(|source| unwritten(path, source))
                });
            if let Err(error) = written {
                let _ = std::fs::remove_file(path);
                return Err(error);
            }
        }
    }
    Ok(fetched)
}

/// `reading` read to its end, each piece handed to `take`, `fetch`'s stop
/// heard between the reads.
fn read_into(
    reading: &mut impl std::io::Read,
    fetch: &Fetch<'_>,
    mut take: impl FnMut(&[u8]) -> Result<(), Unfetched>,
) -> Result<(), Unfetched> {
    let mut piece = vec![0; PIECE];
    loop {
        if fetch.stopped() {
            return Err(Unfetched::Stopped);
        }
        let read = reading
            .read(&mut piece)
            .map_err(|error| unread(Unread::from(error)))?;
        if read == 0 {
            return Ok(());
        }
        take(&piece[..read])?;
    }
}

/// The failure to read an answer's body, for `why`.
fn unread(why: Unread) -> Unfetched {
    Unfetched::Unread(Box::new(why))
}

/// The failure to write `path`, for `source`.
fn unwritten(path: &Path, source: std::io::Error) -> Unfetched {
    Unfetched::Unwritten {
        path: path.to_owned(),
        source,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    //! The one fetch against a world of the test's own: a server of
    //! atomos-testkit's over TLS on the loopback, certified by its own key,
    //! which the client is told to trust alone -- every answer the server
    //! gives, as each test asks it.

    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::time::Duration;

    use atomos_cryptography::tls;
    use atomos_cryptography::tls::revocation::{Authority, Checked, Unchecked};
    use atomos_http_agent::policy;
    use atomos_testkit::http::{self, Answer, Asked, Cut, Greeting, Origin, Settings};
    use atomos_testkit::timeout::Timeout;

    use super::{Body, Fetch, Unfetched, fetched};

    /// A server over TLS whose answers `answer` gives.
    pub(crate) struct Tls<F> {
        tls: Arc<tls::Server>,
        answer: F,
    }

    impl<F: Fn(&Asked<'_>) -> Answer + Send + Sync + 'static> Origin for Tls<F> {
        fn answer(&self, asked: &Asked<'_>) -> Answer {
            (self.answer)(asked)
        }

        fn greeting(&self) -> Greeting {
            Greeting::Tls(Arc::clone(&self.tls))
        }
    }

    /// A world of HTTPS on the loopback: its server, and a client of the
    /// driver's policy trusting the server's certificate alone.
    pub(crate) struct World<F: Fn(&Asked<'_>) -> Answer + Send + Sync + 'static> {
        pub(crate) server: http::Server<Tls<F>>,
        pub(crate) client: atomos_https::Client,
    }

    impl<F: Fn(&Asked<'_>) -> Answer + Send + Sync + 'static> World<F> {
        /// A world whose server answers as `answer` says, its connections
        /// kept, as the hosts the driver asks keep them.
        pub(crate) fn start(answer: F) -> Self {
            let tls = tls::Server::self_certified("localhost").expect("a server");
            let pem = tls.certificate().to_owned();
            let server = http::Server::start(
                Tls {
                    tls: Arc::new(tls),
                    answer,
                },
                Settings {
                    persistent: true,
                    ..Settings::closing("the driver's fetches' world")
                },
            );
            let client = atomos_https::Client::trusting_only(
                policy::DRIVER,
                &pem,
                Authority::Named("the driver's fetches' world"),
                Checked::Not(Unchecked::TestAuthority),
            )
            .expect("a client trusting the world");
            Self { server, client }
        }

        /// The address of `path` in it.
        pub(crate) fn url(&self, path: &str) -> String {
            format!("https://localhost:{}{path}", self.server.address().port())
        }
    }

    /// An answer of `status` whose body is `body`.
    pub(crate) fn answered(status: u16, body: &[u8]) -> Answer {
        Answer::new(status).with_body(body.to_vec())
    }

    /// An answer moving the asker to `to`.
    pub(crate) fn moved(to: &str) -> Answer {
        Answer::new(301).with("Location", to)
    }

    /// The path a request asks for.
    pub(crate) fn path(asked: &Asked<'_>) -> String {
        asked.request().target().to_owned()
    }

    /// The time every fetch of these tests is given.
    fn within() -> Duration {
        Timeout::Answer.duration()
    }

    /// Verifies: Q-237 (CONTRIBUTING.md §5d rule 38). Technique: partition
    /// of the answers -- a body into a file, into memory and nowhere; a
    /// `404` and a `410`, answers and no failures, their bodies never
    /// read nor written; a `500` handed on. Oracle: RFC 9110 sections
    /// 15.3.1, 15.5.5 and 15.5.11, and the module's rules.
    #[test]
    fn a_body_goes_where_it_is_asked_and_a_missing_one_is_an_answer() {
        let world = World::start(|asked: &Asked<'_>| match path(asked).as_str() {
            "/file" => answered(200, b"a list"),
            "/gone" => answered(410, b"gone for good"),
            "/broken" => answered(500, b"broken"),
            _ => answered(404, b"nothing here"),
        });
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let into = directory.path().join("fetched");
        let url = world.url("/file");
        let fetch = Fetch::new(&url, within(), 1 << 10);
        let got = fetched(&world.client, &fetch, Body::File(&into)).expect("fetched");
        assert_eq!((got.status, got.held(), got.absent()), (200, true, false));
        assert_eq!(
            (got.at.as_str(), got.body.as_slice()),
            (url.as_str(), &b""[..])
        );
        assert_eq!(std::fs::read(&into).expect("written"), b"a list");
        let got = fetched(&world.client, &fetch, Body::Memory).expect("fetched");
        assert_eq!(got.body, b"a list");
        let got = fetched(&world.client, &fetch, Body::Unread).expect("fetched");
        assert_eq!((got.status, got.body.as_slice()), (200, &b""[..]));
        for (path, status) in [("/nothing", 404), ("/gone", 410)] {
            let url = world.url(path);
            let missing = directory.path().join(path.trim_start_matches('/'));
            let got = fetched(
                &world.client,
                &Fetch::new(&url, within(), 1 << 10),
                Body::File(&missing),
            )
            .expect("an answer");
            assert_eq!(
                (got.status, got.absent(), got.held()),
                (status, true, false)
            );
            assert!(!missing.exists(), "{path}: nothing written");
        }
        let url = world.url("/broken");
        let got = fetched(
            &world.client,
            &Fetch::new(&url, within(), 1 << 10),
            Body::Memory,
        )
        .expect("an answer");
        assert_eq!((got.status, got.absent(), got.body.len()), (500, false, 0));
    }

    /// Verifies: Q-237 (CONTRIBUTING.md §5d rule 38). Technique: scenario
    /// -- two redirects, the second to a relative address, then the page;
    /// a redirect to a plain HTTP address. Oracle: RFC 9110 section 15.4
    /// and the driver's policy: the address it came from after both, and a
    /// plain one refused before anything is sent to it, as curl's
    /// `--proto-redir =https` refused it.
    #[test]
    fn redirects_are_followed_to_https_alone_and_the_last_address_said() {
        let port = Arc::new(std::sync::OnceLock::<u16>::new());
        let known = Arc::clone(&port);
        let world = World::start(move |asked: &Asked<'_>| {
            let port = known.get().copied().unwrap_or_default();
            match path(asked).as_str() {
                "/first" => moved(&format!("https://localhost:{port}/second")),
                "/second" => moved("/third"),
                "/plain" => moved(&format!("http://localhost:{port}/third")),
                _ => answered(200, b"here"),
            }
        });
        port.set(world.server.address().port()).expect("set once");
        let url = world.url("/first");
        let got = fetched(
            &world.client,
            &Fetch::new(&url, within(), 1 << 10),
            Body::Memory,
        )
        .expect("answered");
        assert_eq!((got.status, got.body.as_slice()), (200, &b"here"[..]));
        assert_eq!(got.at, world.url("/third"));
        let url = world.url("/plain");
        let refused = fetched(
            &world.client,
            &Fetch::new(&url, within(), 1 << 10),
            Body::Unread,
        )
        .expect_err("refused");
        assert!(
            matches!(
                &refused,
                Unfetched::Unanswered(failure)
                    if matches!(**failure, atomos_http_agent::Failure::Insecure { .. })
            ),
            "{refused:?}"
        );
        let asked: Vec<String> = world.server.record(|record| {
            record
                .exchanges
                .iter()
                .map(|exchange| exchange.request.target().to_owned())
                .collect()
        });
        assert_eq!(asked, ["/first", "/second", "/third", "/plain"]);
    }

    /// Verifies: Q-237 (CONTRIBUTING.md §5d rule 38). Technique: boundary
    /// values of the body's bound -- as long as it and one byte past it, by
    /// its `Content-Length` and in chunks alike, into a file and into
    /// memory (`atomos_testkit::bound::holds`). Oracle: the module's rules:
    /// a body as long as the bound read whole, one past it refused for its
    /// length, and nothing of its file left.
    #[test]
    fn a_body_past_its_bound_fails_the_fetch_and_leaves_nothing() {
        let world = World::start(|asked: &Asked<'_>| {
            let asked = path(asked);
            let length = |prefix: &str| {
                asked
                    .strip_prefix(prefix)
                    .and_then(|length| length.parse::<usize>().ok())
            };
            match (length("/bytes/"), length("/chunks/")) {
                (_, Some(length)) => answered(200, &vec![b'a'; length]).chunked(),
                (length, None) => answered(200, &vec![b'a'; length.unwrap_or_default()]),
            }
        });
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let into = directory.path().join("fetched");
        let most = 3 * 1024;
        let oversized = |error: &Unfetched| {
            matches!(
                error,
                Unfetched::Unread(unread)
                    if matches!(**unread, atomos_http_agent::Unread::Oversized { most: 3072, .. })
            ) && !into.exists()
        };
        for framing in ["/bytes/", "/chunks/"] {
            let to_file = atomos_testkit::bound::holds(
                most,
                |length| {
                    let url = world.url(&format!("{framing}{length}"));
                    fetched(
                        &world.client,
                        &Fetch::new(&url, within(), most),
                        Body::File(&into),
                    )
                },
                oversized,
            );
            assert_eq!(to_file.status, 200);
            let in_memory = atomos_testkit::bound::holds(
                most,
                |length| {
                    let url = world.url(&format!("{framing}{length}"));
                    fetched(
                        &world.client,
                        &Fetch::new(&url, within(), most),
                        Body::Memory,
                    )
                },
                oversized,
            );
            assert_eq!(in_memory.body, vec![b'a'; 3072], "{framing}");
        }
    }

    /// Verifies: Q-237 (CONTRIBUTING.md §5d rule 38). Technique: fault
    /// injection -- a server that sends part of a body and then nothing; a
    /// fetch asked to end before it begins and as it reads; a file that
    /// cannot be made. Oracle: the module's rules: a stalled body past the
    /// fetch's time, a stopped fetch and an unwritten file fail, said, and
    /// leave no file; a stopped fetch asks nothing.
    #[test]
    fn a_stalled_server_a_stop_and_an_unwritable_file_fail_the_fetch() {
        let world = World::start(|asked: &Asked<'_>| match path(asked).as_str() {
            "/stalled" => answered(200, &[0; 64]).cut_after(8, Cut::Still),
            _ => answered(200, &vec![0; 4 * super::PIECE]),
        });
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let into = directory.path().join("fetched");
        let stalled = world.url("/stalled");
        let short = Duration::from_millis(500);
        let refused = fetched(
            &world.client,
            &Fetch::new(&stalled, short, 1 << 10),
            Body::File(&into),
        )
        .expect_err("stalled");
        // Given up when its time is out: by the body's bound or the
        // request's whole deadline as its body comes, whichever ends first,
        // or -- on a machine slow enough to spend the time before the head
        // -- as it waits for it.
        assert!(
            match &refused {
                Unfetched::Unread(unread) => matches!(
                    **unread,
                    atomos_http_agent::Unread::Late { .. }
                        | atomos_http_agent::Unread::Broken(atomos_http_agent::Failure::Late(_))
                ),
                Unfetched::Unanswered(failure) => {
                    matches!(**failure, atomos_http_agent::Failure::Late(_))
                }
                _ => false,
            },
            "{refused:?}"
        );
        assert!(!into.exists());
        // A fetch stopped before it begins asks nothing: its address, one
        // of its own, is never heard -- whether the stalled request above
        // reached the server before its time was out is that fetch's
        // affair, not this one's.
        let stopped = Arc::new(AtomicBool::new(true));
        let unasked = world.url("/unasked");
        let refused = fetched(
            &world.client,
            &Fetch::new(&unasked, within(), 1 << 10).until(&stopped),
            Body::Memory,
        )
        .expect_err("stopped");
        assert!(matches!(refused, Unfetched::Stopped), "{refused:?}");
        assert!(
            world.server.record(|record| {
                record
                    .exchanges
                    .iter()
                    .all(|exchange| exchange.request.target() != "/unasked")
            }),
            "a stopped fetch asks nothing"
        );
        // Stopped as it reads: after its first piece of four.
        let long = world.url("/long");
        let stop = Arc::new(AtomicBool::new(false));
        let fetch = Fetch::new(&long, within(), 1 << 20).until(&stop);
        let mut reads = 0;
        let mut reading = std::io::Cursor::new(vec![0; 4 * super::PIECE]);
        let ended = super::read_into(&mut reading, &fetch, |_| {
            reads += 1;
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            Ok(())
        });
        assert!(matches!(ended, Err(Unfetched::Stopped)), "{ended:?}");
        assert_eq!(reads, 1);
        let unwritable = directory.path().join("nowhere/fetched");
        let refused = fetched(
            &world.client,
            &Fetch::new(&long, within(), 1 << 20).until(&Arc::new(AtomicBool::new(false))),
            Body::File(&unwritable),
        )
        .expect_err("unwritable");
        assert!(
            atomos_error::said(&refused)
                .starts_with(&format!("{} could not be written: ", unwritable.display())),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Verifies: Q-237 (CONTRIBUTING.md §5d rule 38); the coordinator's
    /// ruling on cifetch (2026-12-29, decision 1). Technique: state
    /// transition -- a server that sends eight bytes of a body and then
    /// nothing, the fetch given ten minutes, and a stop set once the
    /// request is heard. Oracle: the module's rules: the fetch ends as
    /// stopped at once -- long before any of its times -- and nothing of
    /// its file is left.
    #[test]
    fn a_stop_while_the_body_stalls_ends_the_fetch_at_once_and_leaves_no_file() {
        let world =
            World::start(|_: &Asked<'_>| answered(200, &[b'a'; 64]).cut_after(8, Cut::Still));
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let into = directory.path().join("fetched");
        let url = world.url("/stalled");
        let stop = Arc::new(AtomicBool::new(false));
        let given = Timeout::Build.duration();
        std::thread::scope(|scope| {
            let fetching = scope.spawn(|| {
                fetched(
                    &world.client,
                    &Fetch::new(&url, given, 1 << 10).until(&stop),
                    Body::File(&into),
                )
            });
            let heard = world.server.record_when(
                |record| record.exchanges.len() == 1,
                Timeout::Answer,
                |record| record.exchanges.len(),
            );
            assert_eq!(heard, 1, "the request heard");
            let asked = std::time::Instant::now();
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
            let refused = fetching
                .join()
                .expect("the fetch's thread")
                .expect_err("stopped");
            assert!(matches!(refused, Unfetched::Stopped), "{refused:?}");
            assert!(
                asked.elapsed() < Timeout::Answer.duration(),
                "ended at once, not by its {given:?}"
            );
        });
        assert!(!into.exists(), "nothing of the file is left");
    }

    /// Verifies: Q-237 (CONTRIBUTING.md §5d rule 38). Technique: fault
    /// injection -- a file made where the body goes that takes no byte: a
    /// link of the test's own to `/dev/full`, which refuses every write
    /// for want of room. Oracle: the module's rules: the fetch fails, said
    /// with the file, and its file -- the link, never what it names -- is
    /// removed.
    #[test]
    fn a_file_that_takes_no_byte_fails_the_fetch_and_is_removed() {
        let world = World::start(|_: &Asked<'_>| answered(200, b"a body"));
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let full = directory.path().join("full");
        std::os::unix::fs::symlink("/dev/full", &full).expect("linked");
        let url = world.url("/");
        let refused = fetched(
            &world.client,
            &Fetch::new(&url, within(), 1 << 10),
            Body::File(&full),
        )
        .expect_err("unwritten");
        assert!(
            atomos_error::said(&refused)
                .starts_with(&format!("{} could not be written: ", full.display())),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(
            std::fs::symlink_metadata(&full).is_err(),
            "the link is removed"
        );
        assert!(std::path::Path::new("/dev/full").exists());
    }

    /// Verifies: Q-237 (CONTRIBUTING.md §5d rule 38). Technique: state
    /// transition -- a fetch asked to end while it is under way: once as
    /// its answer comes, and once as it follows a redirect to a host that
    /// refuses it. Oracle: the module's rules: the first ends before its
    /// body is read, and the second's failure, coming after the stop, is
    /// the stop's, not the host's.
    #[test]
    fn a_fetch_asked_to_end_while_under_way_fails_as_stopped() {
        let (_held, refusing) = atomos_testkit::listening::refusing();
        let elsewhere = format!("https://localhost:{}/", refusing.port());
        let stop = Arc::new(AtomicBool::new(false));
        let asked_to_end = Arc::clone(&stop);
        let world = World::start(move |asked: &Asked<'_>| {
            asked_to_end.store(true, std::sync::atomic::Ordering::SeqCst);
            match path(asked).as_str() {
                "/body" => answered(200, b"a body never read"),
                _ => moved(&elsewhere),
            }
        });
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let into = directory.path().join("fetched");
        for (path, body) in [("/body", Body::File(&into)), ("/moved", Body::Memory)] {
            stop.store(false, std::sync::atomic::Ordering::SeqCst);
            let url = world.url(path);
            let refused = fetched(
                &world.client,
                &Fetch::new(&url, within(), 1 << 10).until(&stop),
                body,
            )
            .expect_err("stopped");
            assert!(matches!(refused, Unfetched::Stopped), "{path}: {refused:?}");
        }
        assert!(!into.exists(), "nothing of the file is left");
        assert_eq!(world.server.record(|record| record.exchanges.len()), 2);
    }

    /// Verifies: Q-237 (CONTRIBUTING.md §5d rule 38). Technique: example
    /// -- the `User-Agent` a fetch names, and the system's where it names
    /// none; a host nobody answers at. Oracle: RFC 9110 section 10.1.5,
    /// the client's own name, `atomos/<version>`, unless a fetch states its
    /// own; a refused connection a failure, said by the client with the
    /// host and port it was refused at (`Failure::Unconnected`).
    #[test]
    fn a_fetch_names_its_agent_and_a_host_that_refuses_fails_it() {
        let world = World::start(|_: &Asked<'_>| answered(200, b""));
        let url = world.url("/");
        fetched(
            &world.client,
            &Fetch::new(&url, within(), 0).agent("atomos-ci-upstream-watch"),
            Body::Unread,
        )
        .expect("answered");
        fetched(&world.client, &Fetch::new(&url, within(), 0), Body::Unread).expect("answered");
        let agents: Vec<String> = world.server.record(|record| {
            record
                .exchanges
                .iter()
                .filter_map(|exchange| {
                    exchange
                        .request
                        .fields()
                        .text("User-Agent")
                        .map(str::to_owned)
                })
                .collect()
        });
        assert_eq!(
            agents,
            ["atomos-ci-upstream-watch", atomos_http_agent::USER_AGENT]
        );
        let (_held, refusing) = atomos_testkit::listening::refusing();
        let nobody = format!("https://localhost:{}/", refusing.port());
        let refused = fetched(
            &world.client,
            &Fetch::new(&nobody, within(), 0),
            Body::Unread,
        )
        .expect_err("refused");
        assert!(matches!(refused, Unfetched::Unanswered(_)), "{refused:?}");
        // The client says the host and port no connection was made to
        // (atomos-http-agent's `Failure::Unconnected`), beneath the fetch's
        // own words.
        let said = atomos_error::said(&refused);
        let host = format!(
            "no connection to localhost:{} could be made",
            refusing.port()
        );
        assert!(
            said.starts_with("it was not answered: ") && said.contains(&host),
            "{said}"
        );
    }

    /// Verifies: Q-237 (CONTRIBUTING.md §5d rule 38). Technique:
    /// state-transition -- the run's revocation source asked for twice.
    /// Oracle: specification -- decision 0415 item 5 and D-20270102-1014:
    /// one source a process, made by the first to ask and handed to every
    /// later one, never refused as a second; what it tells said by the
    /// first's say alone.
    #[test]
    fn the_run_s_revocation_source_is_made_once_and_handed_to_every_asker() {
        let first = super::checked(|_| {}).expect("made");
        let second = super::checked(|_| panic!("a second source's say")).expect("handed");
        match (first, second) {
            (Checked::By(first), Checked::By(second)) => {
                assert!(std::ptr::addr_eq(Arc::as_ptr(&first), Arc::as_ptr(&second)));
            }
            other => panic!("{other:?}"),
        }
    }
}
