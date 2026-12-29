// SPDX-License-Identifier: Apache-2.0

//! A directory's files, served over HTTP to a machine on QEMU's network, or
//! to a test's own process on the loopback.
//!
//! A kiosk shows a page and goes to others (Q-113): the harness serves them
//! from the host, which a guest on QEMU's own network reaches at `10.0.2.2`,
//! as the intranet the kiosk stands in would. No machine boots from here:
//! every one starts from its disk (decision 0063). And a test's archive is
//! served to a build in the test's own process, as a mirror of Debian's
//! serves its `dists/` and its `pool/`.
//!
//! Not a web server: a configuration of the harness's one server
//! ([`crate::http`]) that answers `GET` and `HEAD`, as every general-purpose
//! server does (RFC 9110 section 9.3), of a regular file at any depth below
//! the directory, under its path there -- no segment of which is empty,
//! `.` or `..` -- one request per connection, and anything else 404: another
//! method, a directory. The directory is read when a
//! request comes, so a file put there after the server started -- a page
//! whose address had to be known first -- is served too. It stops when it
//! is dropped. A test of a slow line has every body sent at a steady rate
//! ([`Served::paced`]).
//!
//! What was fetched is a page's word too: a page that fetches a file once
//! something happened says so, and a test waits for that fetch as it is
//! answered ([`Served::next_of`]), told by the server's thread, never asked
//! again.

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::http::{self, Answer, Asked, Origin, Record, Settings};
use crate::timeout::Timeout;

/// Where a guest on QEMU's user network finds the host: the address QEMU
/// gives this host's loopback there. What a guest sends to the network's
/// name server, `10.0.2.3`, QEMU asks this host's resolver, and what it
/// sends outside the network QEMU sends on from this host.
pub const THE_HOST: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);

/// One request per connection, as a guest's fetch makes it; a body is none
/// of a `GET`'s or a `HEAD`'s, and read only to be passed over.
const SETTINGS: Settings = Settings::closing("the served directory");

/// A directory being served, until this is dropped.
#[derive(Debug)]
pub struct Served {
    server: http::Server<Directory>,
}

impl Served {
    /// Serve the files below `directory`, each under its path there.
    ///
    /// # Panics
    ///
    /// If no port on the loopback can be had.
    #[must_use]
    pub fn start(directory: &Path) -> Self {
        Self::serving(Directory {
            root: directory.to_owned(),
            pace: None,
        })
    }

    /// Serve the files below `directory`, each under its path there, every
    /// body at no more than `bytes` a second: an archive on a slow, steady
    /// line.
    ///
    /// # Panics
    ///
    /// If no port on the loopback can be had.
    #[must_use]
    pub fn paced(directory: &Path, bytes: usize) -> Self {
        Self::serving(Directory {
            root: directory.to_owned(),
            pace: Some(bytes),
        })
    }

    fn serving(directory: Directory) -> Self {
        Self {
            server: http::Server::start(directory, SETTINGS),
        }
    }

    /// Where a guest on QEMU's user network fetches the file of this name:
    /// its path below the directory.
    #[must_use]
    pub fn url(&self, name: &str) -> String {
        format!("http://{THE_HOST}:{}/{name}", self.port())
    }

    /// The port it serves at, at [`THE_HOST`] as a guest reaches it.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.server.address().port()
    }

    /// Where a client on the host -- the test's own process -- finds the
    /// directory: `http://127.0.0.1:<port>`, each file's path below it
    /// after a `/`.
    #[must_use]
    pub fn root(&self) -> String {
        format!("http://{}", self.server.address())
    }

    /// How many times the file of this name -- its path below the
    /// directory -- was fetched whole: a `GET` answered to the end.
    #[must_use]
    pub fn fetched(&self, name: &str) -> usize {
        self.server.record(|record| {
            fetched(record)
                .iter()
                .filter(|&fetched| fetched == name)
                .count()
        })
    }

    /// Every file fetched whole, by its path below the directory, and how
    /// many times it was: a `GET` answered to the end, in no order that
    /// matters.
    #[must_use]
    pub fn every_fetched(&self) -> std::collections::BTreeMap<String, usize> {
        self.server.record(|record| {
            let mut counted = std::collections::BTreeMap::new();
            for path in fetched(record) {
                *counted.entry(path).or_insert(0) += 1;
            }
            counted
        })
    }

    /// How many files were fetched whole so far, of any name: where a wait
    /// for the next one begins ([`Self::next_of`]).
    #[must_use]
    pub fn fetches(&self) -> usize {
        self.server.record(|record| fetched(record).len())
    }

    /// The name of the first file fetched whole after the first `since`
    /// fetches that is one of `names`, waited for within `patience`: told
    /// by the server's threads as they answer each, never asked again. None
    /// where none was fetched within it.
    ///
    /// Its bound is a category, never a bare duration (CONTRIBUTING.md
    /// §5d rule 35): this compiles,
    ///
    /// ```
    /// # use std::time::{Duration, Instant};
    /// # use atomos_testkit::served::Served;
    /// # use atomos_testkit::timeout::{Deadline, Timeout};
    /// let _waited = |served: &Served| served.next_of(0, &["ready"], Timeout::Answer);
    /// ```
    ///
    /// and the same with a bare duration in its place does not:
    ///
    /// ```compile_fail
    /// # use std::time::{Duration, Instant};
    /// # use atomos_testkit::served::Served;
    /// # use atomos_testkit::timeout::{Deadline, Timeout};
    /// let _waited = |served: &Served| served.next_of(0, &["ready"], Duration::ZERO);
    /// ```
    #[must_use]
    pub fn next_of(&self, since: usize, names: &[&str], patience: Timeout) -> Option<String> {
        self.next_of_by(since, names, patience.duration())
    }

    /// [`Served::next_of`] with a patience of any length: its tests show a
    /// patience of none, which no category is.
    pub(crate) fn next_of_by(
        &self,
        since: usize,
        names: &[&str],
        patience: Duration,
    ) -> Option<String> {
        let first = |record: &Record| {
            fetched(record)
                .into_iter()
                .skip(since)
                .find(|fetched| names.contains(&fetched.as_str()))
        };
        self.server
            .record_when_by(|record| first(record).is_some(), patience, first)
    }

    /// Where it is served on the host, for a test of the server itself.
    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.server.address()
    }

    /// Gone from its port until it is dropped, as an archive or a site that
    /// was there and is not: nobody answers there -- the kernel refuses a
    /// connection -- and no other server is given the port, which it keeps
    /// ([`http::Server::away`]).
    ///
    /// # Panics
    ///
    /// If its port could not be kept.
    pub fn away(&mut self) {
        self.server.away();
    }
}

/// The directory a server answers from.
#[derive(Debug)]
struct Directory {
    root: PathBuf,
    /// How many bytes a second each body is sent at, at the most, where
    /// it is held to a rate.
    pace: Option<usize>,
}

impl Origin for Directory {
    /// The file a `GET` or a `HEAD` names, or 404. A connection that went
    /// wrong is the guest's to retry, and what it made of that is in what
    /// it says.
    fn answer(&self, asked: &Asked<'_>) -> Answer {
        let request = asked.request();
        let file = match request.method() {
            "GET" | "HEAD" => named(&self.root, request.target()),
            _ => None,
        };
        let Some((name, bytes)) =
            file.and_then(|(name, path)| Some((name, std::fs::read(path).ok()?)))
        else {
            return Answer::new(404);
        };
        let answer = Answer::new(200)
            .with("Content-Type", content_type(&name))
            .with_body(bytes);
        match self.pace {
            Some(bytes) => answer.paced(bytes),
            None => answer,
        }
    }
}

/// Every file `record` holds fetched whole, by its path below the
/// directory, in the order each was: a `GET` answered 200 and written to
/// its end.
fn fetched(record: &Record) -> Vec<String> {
    record
        .exchanges
        .iter()
        .filter(|exchange| {
            exchange.written && exchange.status == 200 && exchange.request.method() == "GET"
        })
        .filter_map(|exchange| exchange.request.target().strip_prefix('/'))
        .map(str::to_owned)
        .collect()
}

/// The file a request's target names below `root`, by its path there and
/// where it is: a path of one segment or more, none of them empty, `.` or
/// `..`, to a regular file.
fn named(root: &Path, target: &str) -> Option<(String, PathBuf)> {
    let name = target.strip_prefix('/')?;
    if !name
        .split('/')
        .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
    {
        return None;
    }
    let path = root.join(name);
    path.is_file().then(|| (name.to_owned(), path))
}

/// What a file is, by its name: a page, or bytes.
fn content_type(name: &str) -> &'static str {
    match Path::new(name)
        .extension()
        .and_then(|extension| extension.to_str())
    {
        Some("html") => "text/html; charset=utf-8",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::TcpStream;
    use std::sync::atomic::AtomicBool;
    use std::time::{Duration, Instant};

    use atomos_http::{Head as _, Limits, Response};

    use super::{Directory, SETTINGS, Served, fetched};
    use crate::http::Serving;
    use crate::timeout::Timeout;

    fn asked(served: &Served, request: &str) -> Vec<u8> {
        let mut connection = TcpStream::connect(served.address()).expect("the server is there");
        connection
            .write_all(request.as_bytes())
            .expect("the request goes out");
        let mut answer = Vec::new();
        connection
            .read_to_end(&mut answer)
            .expect("the answer comes back");
        answer
    }

    /// Verifies: M0.454 (an archive that was there and is not is answered by
    /// nobody at its address while the test asks (atomos-engine's offline
    /// builds)). Technique: state transition -- served, away. Oracle: tcp(7): a
    /// port bound and listened on by nobody is answered with a reset
    /// (`ECONNREFUSED`), at the address its root names.
    #[test]
    fn a_directory_served_and_gone_is_refused_at_its_address() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-served-")
            .tempdir()
            .expect("a directory of the test's own");
        std::fs::write(temporary.path().join("file"), b"here").expect("a file");
        let mut served = Served::start(temporary.path());
        assert!(asked(&served, "GET /file HTTP/1.1\r\nHost: localhost\r\n\r\n").ends_with(b"here"));
        let root = served.root();
        served.away();
        assert_eq!(served.root(), root);
        assert_eq!(
            TcpStream::connect(served.address())
                .map(drop)
                .map_err(|error| error.kind()),
            Err(std::io::ErrorKind::ConnectionRefused)
        );
    }

    #[test]
    fn each_file_is_served_whole_under_its_path_and_nothing_else_is() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-served-")
            .tempdir()
            .expect("a directory of the test's own");
        let directory = temporary.path();
        std::fs::create_dir_all(directory.join("inner")).expect("a directory");
        std::fs::write(directory.join("inner/hidden"), b"no").expect("a file one level down");
        let served = Served::start(directory);
        // A guest reaches it at the host's address, at the port it listens at.
        assert_eq!(
            served.url("data.bin"),
            format!("http://10.0.2.2:{}/data.bin", served.address().port())
        );
        assert_eq!(served.root(), format!("http://{}", served.address()));

        // Put there after the server started, as a page whose address had to
        // be known first is.
        let bytes: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(directory.join("data.bin"), &bytes).expect("the bytes");
        std::fs::write(directory.join("page.html"), b"<p>hello</p>").expect("the page");

        let head = asked(&served, "HEAD /data.bin HTTP/1.1\r\nHost: x\r\n\r\n");
        let head = String::from_utf8(head).expect("headers are text");
        assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
        assert!(
            head.contains("Content-Type: application/octet-stream\r\n"),
            "{head}"
        );
        assert!(head.contains("Content-Length: 300000\r\n"), "{head}");
        assert!(head.ends_with("\r\n\r\n"), "a HEAD has no body: {head:?}");

        let get = asked(&served, "GET /data.bin HTTP/1.1\r\nHost: x\r\n\r\n");
        // Its head read by the one reader of heads; the rest is the body.
        let whole = Response::read(&get, &Limits::STANDARD)
            .expect("a head that reads")
            .expect("the head whole");
        assert_eq!(whole.head.status(), 200);
        assert_eq!(&get[whole.length..], &bytes[..]);
        let page = asked(
            &served,
            "GET /page.html HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        let page = String::from_utf8(page).expect("text");
        assert!(page.contains("text/html; charset=utf-8"), "{page}");
        assert!(page.ends_with("<p>hello</p>"), "{page}");
        // A file below the directory, at its path there: as an archive's
        // `dists/` and `pool/` are served.
        let inner = asked(
            &served,
            "GET /inner/hidden HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        assert!(inner.starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert!(inner.ends_with(b"\r\n\r\nno"));

        for elsewhere in [
            "GET /other.bin",
            "GET /../served",
            "GET /inner/../data.bin",
            "GET /./data.bin",
            "GET /inner//hidden",
            "GET /inner/",
            "GET /inner",
            "GET /",
            "GET /.",
            "PUT /data.bin",
        ] {
            let answer = asked(
                &served,
                &format!("{elsewhere} HTTP/1.1\r\nHost: localhost\r\n\r\n"),
            );
            assert!(answer.starts_with(b"HTTP/1.1 404"), "{elsewhere}");
        }

        assert_eq!(served.fetched("data.bin"), 1, "one GET, answered whole");
        assert_eq!(served.fetched("page.html"), 1);
        assert_eq!(served.fetched("inner/hidden"), 1);
        drop(served);
    }

    /// Verifies: STD-TEST-12. Technique: state-transition. Oracle:
    /// observation.
    ///
    /// A wait for a page's word is woken by the fetch it waits for: a file
    /// fetched before the wait began, and one of another name, are passed
    /// over, and the one waited for, fetched while the wait goes on, ends
    /// it -- long before its patience, which is never spent. A wait with no
    /// patience answers what was fetched already, or nothing.
    #[test]
    fn a_wait_for_a_fetch_is_woken_by_the_fetch_it_waits_for_and_by_no_other() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-served-")
            .tempdir()
            .expect("a directory of the test's own");
        for name in ["ready", "other", "answered"] {
            std::fs::write(temporary.path().join(name), b"").expect("the file");
        }
        let served = Served::start(temporary.path());
        assert_eq!(served.fetches(), 0);
        asked(&served, "GET /ready HTTP/1.1\r\nHost: localhost\r\n\r\n");
        // The server's thread notes a fetch before it closes the
        // connection: a client that read its answer to the end finds it
        // counted at once, and a wait for it ends at once.
        assert_eq!(served.fetches(), 1, "counted before the answer ended");
        let patience = Timeout::Answer;
        assert_eq!(
            served.next_of(0, &["ready"], patience).as_deref(),
            Some("ready")
        );
        let since = served.fetches();
        assert_eq!(since, 1);
        // Fetched before the wait began, and its patience none: nothing.
        assert_eq!(
            served.next_of_by(since, &["ready", "answered"], Duration::ZERO),
            None
        );
        // A HEAD fetches nothing whole, and a file of no such name is no
        // fetch.
        asked(
            &served,
            "HEAD /answered HTTP/1.1\r\nHost: localhost\r\n\r\n",
        );
        asked(&served, "GET /missing HTTP/1.1\r\nHost: localhost\r\n\r\n");
        assert_eq!(served.fetches(), 1);
        let waited = Instant::now();
        let woken = std::thread::scope(|scope| {
            let waiting = scope.spawn(|| served.next_of(since, &["ready", "answered"], patience));
            asked(&served, "GET /other HTTP/1.1\r\nHost: localhost\r\n\r\n");
            asked(&served, "GET /answered HTTP/1.1\r\nHost: localhost\r\n\r\n");
            waiting.join().expect("the wait ends")
        });
        assert_eq!(woken.as_deref(), Some("answered"));
        assert!(
            waited.elapsed() < patience.duration(),
            "{:?}",
            waited.elapsed()
        );
        assert_eq!(served.fetches(), 3);
        // Asked again from the same place, the same fetch answers at once;
        // from after it, nothing has come.
        assert_eq!(
            served
                .next_of_by(since, &["answered"], Duration::ZERO)
                .as_deref(),
            Some("answered")
        );
        assert_eq!(
            served.next_of_by(3, &["ready", "answered"], Duration::ZERO),
            None
        );
    }

    /// Verifies: STD-TEST-12. Technique: boundary value. Oracle: the
    /// pace's own arithmetic.
    ///
    /// A paced directory sends each body whole, and no faster than its
    /// rate: 60,000 bytes at 100,000 a second take 0.6 s at the least.
    #[test]
    fn a_paced_directory_sends_each_body_whole_at_its_rate() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-served-")
            .tempdir()
            .expect("a directory of the test's own");
        let bytes: Vec<u8> = (0..60_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(temporary.path().join("data.bin"), &bytes).expect("the bytes");
        let served = Served::paced(temporary.path(), 100_000);
        let started = Instant::now();
        let get = asked(&served, "GET /data.bin HTTP/1.1\r\nHost: localhost\r\n\r\n");
        let took = started.elapsed();
        let whole = Response::read(&get, &Limits::STANDARD)
            .expect("a head that reads")
            .expect("the head whole");
        assert_eq!(&get[whole.length..], &bytes[..]);
        assert!(took >= Duration::from_millis(600), "{took:?}");
        assert_eq!(served.fetched("data.bin"), 1);
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn a_connection_not_accepted_is_waited_out_and_the_next_answered() {
        // Out of descriptors twice, then a request for a file, then out of
        // descriptors once more: each failure waited out, twice as long as
        // the one before, a run begun again after the connection between --
        // and the connection answered, the file fetched whole.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-served-")
            .tempdir()
            .expect("a directory of the test's own");
        std::fs::write(temporary.path().join("page.html"), b"MZ").expect("the page");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a port");
        let mut guest =
            TcpStream::connect(listener.local_addr().expect("its address")).expect("connected");
        guest
            .write_all(b"GET /page.html HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .expect("the request goes out");
        let (accepted, _) = listener.accept().expect("the guest's connection");
        let out_of_descriptors = || Err(std::io::Error::from_raw_os_error(24));
        let serving = Serving::new(
            Directory {
                root: temporary.path().to_owned(),
                pace: None,
            },
            SETTINGS,
        );
        let mut paused = Vec::new();
        serving.accepting(
            vec![
                out_of_descriptors(),
                out_of_descriptors(),
                Ok(accepted),
                out_of_descriptors(),
            ],
            &AtomicBool::new(false),
            |pause| paused.push(pause.as_millis()),
        );
        assert_eq!(paused, [10, 20, 10]);
        assert_eq!(serving.record(fetched), ["page.html"]);
        let mut answer = Vec::new();
        guest
            .read_to_end(&mut answer)
            .expect("the answer comes back");
        assert!(answer.starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert!(answer.ends_with(b"\r\n\r\nMZ"));
    }
}
