// SPDX-License-Identifier: Apache-2.0

//! A directory's files, served over HTTP to a machine on QEMU's network.
//!
//! A kiosk shows a page and goes to others (Q-113): the harness serves them
//! from the host, which a guest on QEMU's own network reaches at `10.0.2.2`,
//! as the intranet the kiosk stands in would. No machine boots from here:
//! every one starts from its disk (decision 0063).
//!
//! Not a web server: the files directly in one directory, each under its own
//! name, `HEAD` and `GET`, one request per connection, and anything else
//! answered 404. The directory is read when a request comes, so a file put
//! there after the server started -- a page whose address had to be known
//! first -- is served too. It stops when it is dropped.
//!
//! What was fetched is a page's word too: a page that fetches a file once
//! something happened says so, and a test waits for that fetch as it is
//! answered ([`Served::next_of`]), told by the server's thread, never asked
//! again.

use std::fs::File;
use std::io::{BufRead as _, BufReader, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use atomos_cryptography::tls::Uninterrupted;

use crate::timeout::Timeout;

/// Where a guest on QEMU's user network finds the host.
const THE_HOST: &str = "10.0.2.2";

/// A directory being served, until this is dropped.
#[derive(Debug)]
pub struct Served {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    fetched: Arc<Fetched>,
    thread: Option<JoinHandle<()>>,
}

/// Every file fetched whole, by name, in the order it was, and the word to
/// whoever waits for the next.
#[derive(Debug, Default)]
struct Fetched {
    names: Mutex<Vec<String>>,
    arrived: Condvar,
}

impl Served {
    /// Serve the files directly in `directory`, each under its own name.
    ///
    /// # Panics
    ///
    /// If no port on the loopback can be had.
    #[must_use]
    pub fn start(directory: &Path) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port on the loopback");
        let address = listener.local_addr().expect("the port it was given");
        let directory = directory.to_owned();
        let stop = Arc::new(AtomicBool::new(false));
        let fetched = Arc::new(Fetched::default());
        let thread = std::thread::spawn({
            let stop = Arc::clone(&stop);
            let fetched = Arc::clone(&fetched);
            move || {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "a refused accept's backoff: while no descriptor is free (EMFILE) the listener stays readable, and nothing says when one is free"
                )]
                serving(
                    listener
                        .incoming()
                        .take_while(|_| !stop.load(Ordering::SeqCst)),
                    &directory,
                    &fetched,
                    std::thread::sleep,
                );
            }
        });
        Self {
            address,
            stop,
            fetched,
            thread: Some(thread),
        }
    }

    /// Where a guest on QEMU's user network fetches the file of this name.
    #[must_use]
    pub fn url(&self, name: &str) -> String {
        format!("http://{THE_HOST}:{}/{name}", self.address.port())
    }

    /// How many times the file of this name was fetched whole: a `GET`
    /// answered to the end.
    #[must_use]
    pub fn fetched(&self, name: &str) -> usize {
        self.fetched
            .names
            .lock()
            .map_or(0, |fetched| fetched.iter().filter(|&n| n == name).count())
    }

    /// How many files were fetched whole so far, of any name: where a wait
    /// for the next one begins ([`Self::next_of`]).
    #[must_use]
    pub fn fetches(&self) -> usize {
        self.fetched.names.lock().map_or(0, |fetched| fetched.len())
    }

    /// The name of the first file fetched whole after the first `since`
    /// fetches that is one of `names`, waited for within `patience`: told
    /// by the server's thread as it answers each, never asked again. None
    /// where none was fetched within it.
    #[must_use]
    pub fn next_of(&self, since: usize, names: &[&str], patience: Duration) -> Option<String> {
        let deadline = Instant::now() + patience;
        let mut fetched = self
            .fetched
            .names
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Whether the patience is spent: the fetches are looked at once
        // more, then none has come.
        let mut spent = false;
        loop {
            if let Some(name) = fetched
                .iter()
                .skip(since)
                .find(|fetched| names.contains(&fetched.as_str()))
            {
                return Some(name.clone());
            }
            if spent {
                return None;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            // A server thread that panicked holding the names left them
            // whole: each is pushed in one step.
            let waited;
            (fetched, waited) = self
                .fetched
                .arrived
                .wait_timeout(fetched, left)
                .unwrap_or_else(PoisonError::into_inner);
            spent = waited.timed_out();
        }
    }

    /// Where it is served on the host, for a test of the server itself.
    #[must_use]
    pub fn address(&self) -> SocketAddr {
        self.address
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // The listener is waiting for a connection; this is the one it gets.
        let _ = TcpStream::connect(self.address);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Each of `connections` answered from `directory`, a file fetched whole
/// noted in `fetched` and told to whoever waits, for as long as they come. One that could not be
/// accepted is waited out by `pause`, as [`atomos_journal::accepting`] has
/// it, rather than asked again at once -- a process out of descriptors would
/// otherwise spin at a whole core -- and is not said: the harness prints
/// nothing (§6b), and a guest that fetched nothing says so itself. A
/// connection that went wrong after is the guest's to retry, and what it made
/// of that is in what it says.
fn serving(
    connections: impl IntoIterator<Item = Result<TcpStream, std::io::Error>>,
    directory: &Path,
    fetched: &Fetched,
    pause: impl FnMut(Duration),
) {
    atomos_journal::accepting::serve(
        connections,
        "the served directory",
        |mut connection| {
            // Noted while the connection is still open: a client that reads
            // its answer to the end sees the end only once the fetch counts.
            if let Ok(Some(name)) = answer(&mut connection, directory)
                && let Ok(mut names) = fetched.names.lock()
            {
                names.push(name);
                fetched.arrived.notify_all();
            }
            drop(connection);
        },
        pause,
        |_, _| {},
    );
}

/// The file a request names, if it names one directly in the directory: one
/// path segment, and not `.` or `..`.
fn named(directory: &Path, target: &str) -> Option<(String, PathBuf)> {
    let name = target.strip_prefix('/')?;
    if name.is_empty() || name.contains(['/', '\\']) || name == "." || name == ".." {
        return None;
    }
    let path = directory.join(name);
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

/// Answer one request, its head read within [`Timeout::Answer`], leaving
/// the connection open for the caller to close. The name of the file, for
/// a `GET` of one answered to the end.
fn answer(connection: &mut TcpStream, directory: &Path) -> Result<Option<String>, std::io::Error> {
    let mut reader = BufReader::new(Uninterrupted::new(
        connection.try_clone()?,
        Timeout::Answer.duration(),
    ));
    let mut request = String::new();
    reader.read_line(&mut request)?;
    // The headers say nothing this server needs.
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header)? == 0 || header.trim().is_empty() {
            break;
        }
    }

    let mut words = request.split_whitespace();
    let (Some(method @ ("GET" | "HEAD")), Some((name, path))) = (
        words.next(),
        words.next().and_then(|target| named(directory, target)),
    ) else {
        write!(
            connection,
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )?;
        return Ok(None);
    };
    let length = std::fs::metadata(&path)?.len();
    write!(
        connection,
        "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nContent-Length: {length}\r\n\
         Connection: close\r\n\r\n",
        content_type(&name)
    )?;
    if method == "HEAD" {
        return Ok(None);
    }
    std::io::copy(&mut File::open(&path)?, connection)?;
    Ok(Some(name))
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::TcpStream;
    use std::time::{Duration, Instant};

    use super::{Fetched, Served, serving};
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

    #[test]
    fn each_file_is_served_whole_under_its_name_and_nothing_else_is() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-served-")
            .tempdir()
            .expect("a directory of the test's own");
        let directory = temporary.path();
        std::fs::create_dir_all(directory.join("inner")).expect("a directory");
        std::fs::write(directory.join("inner/hidden"), b"no").expect("a file one level down");
        let served = Served::start(directory);
        assert!(
            served.url("data.bin").starts_with("http://10.0.2.2:"),
            "{}",
            served.url("data.bin")
        );
        assert!(served.url("data.bin").ends_with("/data.bin"));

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
        let body = get
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .map(|end| &get[end + 4..])
            .expect("headers, then the body");
        assert_eq!(body, &bytes[..]);
        let page = asked(&served, "GET /page.html HTTP/1.1\r\n\r\n");
        let page = String::from_utf8(page).expect("text");
        assert!(page.contains("text/html; charset=utf-8"), "{page}");
        assert!(page.ends_with("<p>hello</p>"), "{page}");

        for elsewhere in [
            "GET /other.bin",
            "GET /inner/hidden",
            "GET /../served",
            "GET /",
            "GET /.",
            "PUT /data.bin",
        ] {
            let answer = asked(&served, &format!("{elsewhere} HTTP/1.1\r\n\r\n"));
            assert!(answer.starts_with(b"HTTP/1.1 404"), "{elsewhere}");
        }

        assert_eq!(served.fetched("data.bin"), 1, "one GET, answered whole");
        assert_eq!(served.fetched("page.html"), 1);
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
        asked(&served, "GET /ready HTTP/1.1\r\n\r\n");
        // The server's thread notes a fetch before it closes the
        // connection: a client that read its answer to the end finds it
        // counted at once, and a wait for it ends at once.
        assert_eq!(served.fetches(), 1, "counted before the answer ended");
        let patience = Timeout::Answer.duration();
        assert_eq!(
            served.next_of(0, &["ready"], patience).as_deref(),
            Some("ready")
        );
        let since = served.fetches();
        assert_eq!(since, 1);
        // Fetched before the wait began, and its patience none: nothing.
        assert_eq!(
            served.next_of(since, &["ready", "answered"], Duration::ZERO),
            None
        );
        // A HEAD fetches nothing whole, and a file of no such name is no
        // fetch.
        asked(&served, "HEAD /answered HTTP/1.1\r\n\r\n");
        asked(&served, "GET /missing HTTP/1.1\r\n\r\n");
        assert_eq!(served.fetches(), 1);
        let waited = Instant::now();
        let woken = std::thread::scope(|scope| {
            let waiting = scope.spawn(|| served.next_of(since, &["ready", "answered"], patience));
            asked(&served, "GET /other HTTP/1.1\r\n\r\n");
            asked(&served, "GET /answered HTTP/1.1\r\n\r\n");
            waiting.join().expect("the wait ends")
        });
        assert_eq!(woken.as_deref(), Some("answered"));
        assert!(waited.elapsed() < patience, "{:?}", waited.elapsed());
        assert_eq!(served.fetches(), 3);
        // Asked again from the same place, the same fetch answers at once;
        // from after it, nothing has come.
        assert_eq!(
            served
                .next_of(since, &["answered"], Duration::ZERO)
                .as_deref(),
            Some("answered")
        );
        assert_eq!(
            served.next_of(3, &["ready", "answered"], Duration::ZERO),
            None
        );
    }

    #[test]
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
            .write_all(b"GET /page.html HTTP/1.1\r\n\r\n")
            .expect("the request goes out");
        let (accepted, _) = listener.accept().expect("the guest's connection");
        let out_of_descriptors = || Err(std::io::Error::from_raw_os_error(24));
        let fetched = Fetched::default();
        let mut paused = Vec::new();
        serving(
            vec![
                out_of_descriptors(),
                out_of_descriptors(),
                Ok(accepted),
                out_of_descriptors(),
            ],
            temporary.path(),
            &fetched,
            |pause| paused.push(pause.as_millis()),
        );
        assert_eq!(paused, [10, 20, 10]);
        assert_eq!(
            *fetched.names.lock().expect("held by nobody else"),
            ["page.html"]
        );
        let mut answer = Vec::new();
        guest
            .read_to_end(&mut answer)
            .expect("the answer comes back");
        assert!(answer.starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert!(answer.ends_with(b"\r\n\r\nMZ"));
    }
}
