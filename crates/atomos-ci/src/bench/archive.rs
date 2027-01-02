// SPDX-License-Identifier: Apache-2.0

//! The archive as the bench found it, served to both versions alike
//! (roadmap M15.49): a forward proxy on the loopback, which every `atomos`
//! the bench runs fetches its plain-HTTP addresses through (`http_proxy`,
//! as a build's fetching reads it, the manual's "How a build fetches"), and
//! which keeps the first answer it had for each address, for the rest of
//! the bench.
//!
//! **Why.** Debian publishes several times a day, and a bench takes hours.
//! An archive that moved between the version before's seed and the
//! candidate's, or between two rounds, would hand the versions different
//! work -- packages resolved anew, a prober built again (measurement
//! 0191) -- or send a `--locked` run to snapshot.debian.org for what moved
//! on, where its failure would read as the candidate's. Served from here,
//! the archive does not move while the bench runs: the first seed's
//! fetches fix the state -- the release files, their indexes, the packages
//! -- and every later run, of either version, is answered from what they
//! fetched.
//!
//! **What it keeps.** Every address is answered once from the archive and
//! then from the copy kept under `store`: `dists/<suite>/InRelease`, the
//! one file that moves, and every other, which a moving archive may delete
//! (a package superseded) but never changes. An answer other than 200 is
//! handed on and not kept. Nothing is trusted for being kept here: every
//! byte is still held to the signed index by the `atomos` that asked, as
//! from any mirror (docs/build/packages.md).
//!
//! **What it is not.** The project's own mirror is a fact of the builder
//! (Q-635, roadmap M15.58, not built); this one lives as long as a bench,
//! answers the loopback alone and Debian's archive's host alone, and
//! fetches with `curl`, which the build
//! machines have (ci/tools.tsv). HTTPS addresses are not asked of it: they
//! go to their hosts, through the machine's own proxy where it names one.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead as _, BufReader, Read as _, Seek as _, SeekFrom, Write as _};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_uri::Reference;

use crate::process::Program;

/// The longest the archive may take to send one file: a package of the
/// pool, a gigabyte at the slowest the build machines have seen it.
const FETCHING: Duration = Duration::from_mins(30);

/// The one host whose addresses the archive answers: Debian's archive, the
/// plain-HTTP host every build fetches its packages from (the manual's
/// "How a build fetches"); snapshot.debian.org and every other host are
/// asked over HTTPS, past the archive.
const ARCHIVE: &str = "deb.debian.org";

/// The most a request's head may be: an address and a few headers.
const HEAD: u64 = 64 * 1024;

atomos_error::error! {
    /// Why the archive could not be served.
    #[derive(Debug)]
    pub enum Error {
        /// The loopback refused a socket, or its address.
        #[error("the bench's archive could not listen on the loopback")]
        Unbound(#[source] std::io::Error),
        /// Its directory could not be made.
        #[error("{} could not be made for the bench's archive", .0.display())]
        Unmade(PathBuf, #[source] std::io::Error),
    }
}

/// The archive served on the loopback while it lives; taken down when it
/// is dropped.
#[derive(Debug)]
pub struct Archive {
    /// Where it listens.
    address: SocketAddr,
    /// Set when it is to stop listening.
    stopping: Arc<AtomicBool>,
    /// The thread that listens, waited for when it stops.
    listening: Option<std::thread::JoinHandle<()>>,
    /// What it answered, counted.
    counted: Arc<Counted>,
}

/// What the archive answered, counted.
#[derive(Debug, Default)]
pub struct Counted {
    /// Files fetched from the archive and kept.
    fetched: AtomicU64,
    /// Answers given from what was kept.
    kept: AtomicU64,
}

/// What the archive is asked from and kept in: shared by every connection.
struct Served {
    /// Where the first answers are kept, by host and path.
    store: PathBuf,
    /// The address each request's is fetched from: its own, or a test's.
    origin: Box<dyn Fn(&str) -> String + Send + Sync>,
    /// The program that fetches it: `curl`, or a test's that is not there.
    fetcher: &'static str,
    /// A lock an address, so that two asking for one file at once fetch it
    /// once.
    fetching: Mutex<BTreeMap<PathBuf, Arc<Mutex<()>>>>,
    /// What it answered.
    counted: Arc<Counted>,
}

impl Archive {
    /// The archive, its copies kept under `store`, each address fetched
    /// from where it names.
    ///
    /// # Errors
    ///
    /// [`Error`], where the store or the socket could not be made.
    pub fn served(store: &Path) -> Result<Self, Error> {
        Self::served_from(store, str::to_owned)
    }

    /// The archive, each address fetched from where `origin` says: the
    /// address itself, or a test's stand-in.
    #[expect(
        clippy::disallowed_methods,
        reason = "a debt of ci/listeners.tsv, 06-servingusers6's to move (decision 0381)"
    )]
    fn served_from(
        store: &Path,
        origin: impl Fn(&str) -> String + Send + Sync + 'static,
    ) -> Result<Self, Error> {
        std::fs::create_dir_all(store).map_err(|error| Error::Unmade(store.to_owned(), error))?;
        let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(Error::Unbound)?;
        let address = listener.local_addr().map_err(Error::Unbound)?;
        let stopping = Arc::new(AtomicBool::new(false));
        let counted = Arc::new(Counted::default());
        let served = Arc::new(Served {
            store: store.to_owned(),
            origin: Box::new(origin),
            fetcher: "curl",
            fetching: Mutex::new(BTreeMap::new()),
            counted: Arc::clone(&counted),
        });
        let stop = Arc::clone(&stopping);
        let listening = std::thread::spawn(move || {
            // A connection that could not be taken is the client's to
            // retry: its fetcher asks again.
            for stream in listener.incoming().flatten() {
                // Ordering: Acquire -- pairs with the Release store in `Archive::drop`; the flag
                // publishes no data -- on seeing it the listener only stops.
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let served = Arc::clone(&served);
                std::thread::spawn(move || served.connection(&stream));
            }
        });
        Ok(Self {
            address,
            stopping,
            listening: Some(listening),
            counted,
        })
    }

    /// The value of `http_proxy` that sends a program's fetches here.
    #[must_use]
    pub fn proxy(&self) -> String {
        format!("http://{}", self.address)
    }

    /// What it answered: files fetched from the archive, and answers given
    /// from what was kept.
    #[must_use]
    pub fn counted(&self) -> (u64, u64) {
        // Ordering: Relaxed -- two statistics whose own values are all that is read; no
        // other data is published through them.
        (
            self.counted.fetched.load(Ordering::Relaxed),
            self.counted.kept.load(Ordering::Relaxed),
        )
    }
}

impl Drop for Archive {
    fn drop(&mut self) {
        // Ordering: Release -- pairs with the Acquire load in the listening thread of
        // `served_from`; the flag publishes no data -- on seeing it the listener only stops.
        self.stopping.store(true, Ordering::Release);
        // The listener waits for a connection: one, to hear it is to stop.
        let _ = TcpStream::connect(self.address);
        let _ = self.listening.take().map(std::thread::JoinHandle::join);
    }
}

/// A request read: its method, its address and the range it asks for.
struct Request {
    /// `GET` or `HEAD`.
    head_only: bool,
    /// The address, `http://host/path`.
    address: String,
    /// Where the copy of it is kept, under the store.
    kept: PathBuf,
    /// The first byte asked for, where a range is.
    from: Option<u64>,
    /// The last, where the range names one.
    to: Option<u64>,
    /// Whether the client closes the connection after it.
    closing: bool,
}

/// An answer that is no file.
struct Refused {
    /// Its status line's code and words.
    status: &'static str,
    /// Why, said in its body.
    why: String,
}

impl Served {
    /// One client's requests, one after another, until it closes, asks
    /// what no answer serves, or cannot be written to.
    fn connection(&self, stream: &TcpStream) -> Result<(), std::io::Error> {
        let mut writer = stream.try_clone()?;
        let mut reader = BufReader::new(stream.try_clone()?);
        let ended = loop {
            let request = match read_request(&mut reader) {
                Ok(Some(request)) => request,
                Ok(None) => break Ok(()),
                Err(refused) => break refuse(&mut writer, &refused),
            };
            match self.kept(&request) {
                Ok(()) => self.answer(&mut writer, &request)?,
                Err(refused) => refuse(&mut writer, &refused)?,
            }
            if request.closing {
                break Ok(());
            }
        };
        stream.shutdown(Shutdown::Both).and(ended)
    }

    /// The kept file `request` asks for: whole, or the one range it names
    /// (RFC 9110 section 14), as the fetcher asks a large file in ranges.
    fn answer(
        &self,
        writer: &mut impl std::io::Write,
        request: &Request,
    ) -> Result<(), std::io::Error> {
        let mut file = File::open(self.store.join(&request.kept))?;
        let size = file.metadata()?.len();
        let (status, first, length) = match (request.from, request.to) {
            (None, _) => ("200 OK", 0, size),
            (Some(from), to) if from < size => {
                let last = to.map_or(size - 1, |to| to.min(size - 1));
                if last < from {
                    // A range that ends before it begins is no range: the
                    // whole file (RFC 9110 section 14.1.1).
                    ("200 OK", 0, size)
                } else {
                    ("206 Partial Content", from, last - from + 1)
                }
            }
            (Some(_), _) => {
                return write!(
                    writer,
                    "HTTP/1.1 416 Range Not Satisfiable\r\nContent-Range: bytes */{size}\r\n\
                     Content-Length: 0\r\n\r\n"
                );
            }
        };
        write!(
            writer,
            "HTTP/1.1 {status}\r\nContent-Type: application/octet-stream\r\n\
             Accept-Ranges: bytes\r\nContent-Length: {length}\r\n"
        )?;
        if status.starts_with("206") {
            write!(
                writer,
                "Content-Range: bytes {first}-{}/{size}\r\n",
                first + length - 1
            )?;
        }
        writer.write_all(b"\r\n")?;
        if !request.head_only {
            file.seek(SeekFrom::Start(first))?;
            std::io::copy(&mut file.take(length), writer)?;
        }
        writer.flush()
    }

    /// The file `request` asks for, kept: fetched from the archive the
    /// first time, and taken from the store every time after.
    fn kept(&self, request: &Request) -> Result<(), Refused> {
        let lock = {
            let mut fetching = self.fetching.lock().unwrap_or_else(PoisonError::into_inner);
            Arc::clone(fetching.entry(request.kept.clone()).or_default())
        };
        let _held = lock.lock().unwrap_or_else(PoisonError::into_inner);
        let kept = self.store.join(&request.kept);
        if kept.is_file() {
            // Ordering: Relaxed -- a statistic whose own value is all that is read
            // (`Archive::counted`); no other data is published through it.
            self.counted.kept.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        let place = kept.parent().unwrap_or(&self.store);
        std::fs::create_dir_all(place).map_err(|error| gateway(place, &error))?;
        let mut arriving = kept.clone().into_os_string();
        arriving.push(".arriving");
        let arriving = PathBuf::from(arriving);
        let origin = (self.origin)(&request.address);
        let fetched = Program::new(self.fetcher)
            // `--globoff`: an address is fetched as it is, never read as
            // curl's pattern of many (`[1-9]`, `{a,b}`).
            .args(["--silent", "--show-error", "--globoff", "--noproxy", "*"])
            .arg("--max-time")
            .arg(FETCHING.as_secs().to_string())
            .args(["--write-out", "%{http_code}", "--output"])
            .arg(&arriving)
            .arg(&origin)
            .output(FETCHING + Duration::from_secs(60))
            .map_err(|error| gateway(Path::new(&origin), &error))?;
        let code = String::from_utf8_lossy(&fetched.output).trim().to_owned();
        if !fetched.exit.success() || code != "200" {
            let _ = std::fs::remove_file(&arriving);
            return Err(Refused {
                status: if code == "404" {
                    "404 Not Found"
                } else {
                    "502 Bad Gateway"
                },
                why: format!(
                    "{origin} answered {code}: {}",
                    String::from_utf8_lossy(&fetched.errors).trim()
                ),
            });
        }
        moved(Name::path(&arriving), Name::path(&kept), Existing::Replaced)
            .map_err(|error| gateway(&kept, &error))?;
        // Ordering: Relaxed -- a statistic whose own value is all that is read
        // (`Archive::counted`); no other data is published through it.
        self.counted.fetched.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

/// The next request of a connection: none where the client closed it.
fn read_request(reader: &mut BufReader<TcpStream>) -> Result<Option<Request>, Refused> {
    let mut lines = Vec::new();
    let mut limited = reader.by_ref().take(HEAD);
    loop {
        let mut line = String::new();
        let read = limited.read_line(&mut line).map_err(|error| Refused {
            status: "400 Bad Request",
            why: format!("the request does not read: {}", atomos_error::said(&error)),
        })?;
        if read == 0 {
            if lines.is_empty() {
                return Ok(None);
            }
            return Err(Refused {
                status: "400 Bad Request",
                why: "the request's head ends before its empty line".to_owned(),
            });
        }
        let line = line.trim_end_matches(['\r', '\n']).to_owned();
        if line.is_empty() {
            break;
        }
        lines.push(line);
    }
    let mut first = lines.first().map_or("", String::as_str).split(' ');
    let (method, address) = (first.next().unwrap_or(""), first.next().unwrap_or(""));
    let head_only = match method {
        "GET" => false,
        "HEAD" => true,
        other => {
            return Err(Refused {
                status: "405 Method Not Allowed",
                why: format!("{other}: the archive is only read"),
            });
        }
    };
    let kept = kept_as(address).ok_or_else(|| Refused {
        status: "400 Bad Request",
        why: format!(
            "{address}: a forward proxy is asked for an address in absolute form, \
             http://host/path, without a query or a step up"
        ),
    })?;
    // Debian's archive alone: the loopback is every user's of the machine,
    // and a proxy that fetched any host for them would reach what only the
    // machine should.
    if !kept.starts_with(ARCHIVE) {
        return Err(Refused {
            status: "403 Forbidden",
            why: format!(
                "{address}: the bench's archive is Debian's, {ARCHIVE}, and no other host"
            ),
        });
    }
    let header = |name: &str| {
        lines.iter().skip(1).find_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.trim()
                .eq_ignore_ascii_case(name)
                .then(|| value.trim().to_owned())
        })
    };
    let (from, to) = header("Range")
        .and_then(|range| {
            let (from, to) = range.strip_prefix("bytes=")?.split_once('-')?;
            Some((from.parse().ok()?, to.parse().ok()))
        })
        .map_or((None, None), |(from, to)| (Some(from), to));
    Ok(Some(Request {
        head_only,
        address: address.to_owned(),
        kept,
        from,
        to,
        closing: header("Connection").is_some_and(|value| value.eq_ignore_ascii_case("close")),
    }))
}

/// Where the copy of `address` is kept under the store: its authority, then
/// its path -- none for an address that is no plain-HTTP one in absolute
/// form, read by the one reader of URI references (RFC 3986), or names no
/// host, a user, a query or a fragment, or steps up out of its host's
/// place. Its host is read canonical, a name of labels or an address, and
/// its port's `:` kept as `_`, so that the copy's place is always under
/// the store -- a host of `..` would step out of it -- and one place for
/// every spelling of one address.
fn kept_as(address: &str) -> Option<PathBuf> {
    let address = Reference::read(address).ok()?;
    let authority = address.authority()?;
    if address.scheme() != Some("http")
        || authority.host().is_none()
        || authority.userinfo().is_some()
        || address.query().is_some()
        || address.fragment().is_some()
    {
        return None;
    }
    let path = Path::new(address.path().strip_prefix('/')?);
    if path.as_os_str().is_empty()
        || !path
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
    {
        return None;
    }
    Some(Path::new(&authority.to_string().replace(':', "_")).join(path))
}

/// The answer where the archive's file could not be had or kept: what, and
/// why.
fn gateway(what: &Path, error: &dyn std::error::Error) -> Refused {
    Refused {
        status: "502 Bad Gateway",
        why: format!("{}: {}", what.display(), atomos_error::said(error)),
    }
}

/// An answer that is no file, its why its body.
fn refuse(writer: &mut TcpStream, refused: &Refused) -> Result<(), std::io::Error> {
    write!(
        writer,
        "HTTP/1.1 {}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
        refused.status,
        refused.why.len(),
        refused.why
    )
}

#[cfg(test)]
mod tests {
    //! The archive asked as `atomos`'s fetcher asks a forward proxy, of a
    //! stand-in archive on the loopback whose release file moves with every
    //! request: what it answers, keeps and hands on, held to RFC 9112's
    //! absolute form and RFC 9110's ranges.

    use std::collections::BTreeMap;
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex, PoisonError};

    use super::{Archive, Counted, Request, Served, kept_as};

    /// A file of the stand-in's pool: a hundred bytes, each its offset.
    fn pool() -> Vec<u8> {
        (0_u8..100).collect()
    }

    /// The stand-in archive: its address, and how often each path was
    /// asked of it.
    #[expect(
        clippy::disallowed_methods,
        reason = "a test's own server accepts its own client (decision 0381)"
    )]
    fn archive() -> (String, Arc<Mutex<BTreeMap<String, usize>>>) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).expect("a socket");
        let address = listener.local_addr().expect("its address").to_string();
        let asked: Arc<Mutex<BTreeMap<String, usize>>> = Arc::default();
        let counting = Arc::clone(&asked);
        std::thread::spawn(move || {
            for mut stream in listener.incoming().flatten() {
                let mut line = String::new();
                let mut reader = BufReader::new(stream.try_clone().expect("a stream"));
                reader.read_line(&mut line).expect("a request");
                while reader.read_line(&mut String::new()).expect("a header") > 2 {}
                let path = line.split(' ').nth(1).unwrap_or("").to_owned();
                let times = {
                    let mut asked = counting.lock().unwrap_or_else(PoisonError::into_inner);
                    let times = asked.entry(path.clone()).or_default();
                    *times += 1;
                    *times
                };
                let (status, body) = match path.as_str() {
                    "/debian/dists/trixie/InRelease" => {
                        ("200 OK", format!("state {times}").into_bytes())
                    }
                    "/debian/pool/a.deb" => ("200 OK", pool()),
                    "/debian/broken" => ("500 Internal Server Error", Vec::new()),
                    _ => ("404 Not Found", Vec::new()),
                };
                let _ = write!(
                    stream,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(&body);
            }
        });
        (address, asked)
    }

    /// An answer: its status line, its headers in lower case, its body.
    struct Answered {
        status: String,
        headers: BTreeMap<String, String>,
        body: Vec<u8>,
    }

    /// `request` asked over `stream`, and its answer read: its body as
    /// long as its `Content-Length` says, none for a `HEAD`.
    fn asked(stream: &mut BufReader<TcpStream>, request: &str) -> Answered {
        stream
            .get_mut()
            .write_all(request.as_bytes())
            .expect("asked");
        let mut status = String::new();
        stream.read_line(&mut status).expect("a status line");
        let mut headers = BTreeMap::new();
        loop {
            let mut line = String::new();
            stream.read_line(&mut line).expect("a header");
            let Some((name, value)) = line.trim_end().split_once(':') else {
                break;
            };
            headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
        }
        let length: usize = headers["content-length"].parse().expect("a length");
        let mut body = vec![
            0;
            if request.starts_with("HEAD") {
                0
            } else {
                length
            }
        ];
        stream.read_exact(&mut body).expect("its body");
        Answered {
            status: status.trim_end().to_owned(),
            headers,
            body,
        }
    }

    /// A connection to `archive`, read through a buffer.
    fn connected(archive: &Archive) -> BufReader<TcpStream> {
        let address = archive.proxy();
        BufReader::new(
            TcpStream::connect(address.trim_start_matches("http://")).expect("connected"),
        )
    }

    #[test]
    fn the_first_answer_of_an_address_is_kept_and_a_moved_archive_does_not_reach_it() {
        // Technique: state transition -- the stand-in's release file moves
        // with every request -- over one kept-alive connection and a second
        // one. Oracle: the module's rule, the first 200 an address had is
        // every later answer, and the archive is asked it once.
        let (origin, asked_of) = archive();
        let store = tempfile::tempdir().expect("a directory");
        let served = Archive::served_from(store.path(), move |address| {
            address.replace("http://deb.debian.org", &format!("http://{origin}"))
        })
        .expect("served");
        let release = "GET http://deb.debian.org/debian/dists/trixie/InRelease HTTP/1.1\r\n\
                       Host: deb.debian.org\r\n\r\n";
        let mut first = connected(&served);
        for _ in 0..2 {
            let answered = asked(&mut first, release);
            assert_eq!(answered.status, "HTTP/1.1 200 OK");
            assert_eq!(answered.body, b"state 1");
        }
        let mut second = connected(&served);
        assert_eq!(asked(&mut second, release).body, b"state 1");
        let mut closing = connected(&served);
        let last = asked(
            &mut closing,
            "GET http://deb.debian.org/debian/dists/trixie/InRelease HTTP/1.1\r\n\
             Connection: close\r\n\r\n",
        );
        assert_eq!(last.body, b"state 1");
        let mut rest = Vec::new();
        closing.read_to_end(&mut rest).expect("ended");
        assert_eq!(rest, b"", "closed after its answer, as it asked");
        let head = asked(
            &mut second,
            "HEAD http://deb.debian.org/debian/dists/trixie/InRelease HTTP/1.1\r\n\r\n",
        );
        assert_eq!(head.headers["content-length"], "7");
        assert_eq!(head.body, b"");
        assert_eq!(
            asked_of.lock().unwrap_or_else(PoisonError::into_inner)["/debian/dists/trixie/InRelease"],
            1
        );
        assert_eq!(served.counted(), (1, 4));
        assert_eq!(
            std::fs::read(
                store
                    .path()
                    .join("deb.debian.org/debian/dists/trixie/InRelease")
            )
            .expect("kept"),
            b"state 1"
        );
    }

    #[test]
    fn an_address_that_reads_as_curl_s_pattern_is_fetched_as_it_is() {
        // Technique: example, an address in the form of curl's globbing --
        // braces naming the pool's file and another -- written as RFC 3986
        // has a brace, escaped, and as it does not. Oracle: the module's
        // rule, one address fetched as itself: the archive asked that path
        // alone, never the pool's file the pattern would name; a brace
        // unescaped is no address (RFC 3986 section 3.3), refused and asked
        // of no one.
        let (origin, asked_of) = archive();
        let store = tempfile::tempdir().expect("a directory");
        let served = Archive::served_from(store.path(), move |address| {
            address.replace("deb.debian.org", &origin)
        })
        .expect("served");
        let refused = asked(
            &mut connected(&served),
            "GET http://deb.debian.org/debian/pool/{a,b}.deb HTTP/1.1\r\n\r\n",
        );
        assert_eq!(refused.status, "HTTP/1.1 400 Bad Request");
        let answered = asked(
            &mut connected(&served),
            "GET http://deb.debian.org/debian/pool/%7Ba,b%7D.deb HTTP/1.1\r\n\r\n",
        );
        assert_eq!(answered.status, "HTTP/1.1 404 Not Found");
        let asked_of = asked_of.lock().unwrap_or_else(PoisonError::into_inner);
        assert_eq!(
            asked_of.keys().collect::<Vec<_>>(),
            ["/debian/pool/%7Ba,b%7D.deb"],
            "{asked_of:?}"
        );
    }

    #[test]
    fn what_the_archive_has_not_got_is_handed_on_and_never_kept() {
        // Technique: fault injection, the archive answering 404 and 500,
        // and a file kept where a directory of another address's would go.
        // Oracle: the module's rule -- an answer other than 200 is handed
        // on and not kept -- and RFC 9110's 404 and 502 for a gateway.
        let (origin, asked_of) = archive();
        let store = tempfile::tempdir().expect("a directory");
        let served = Archive::served_from(store.path(), move |address| {
            address.replace("deb.debian.org", &origin)
        })
        .expect("served");
        let mut stream = connected(&served);
        for _ in 0..2 {
            let answered = asked(
                &mut stream,
                "GET http://deb.debian.org/debian/nothing HTTP/1.1\r\n\r\n",
            );
            assert_eq!(answered.status, "HTTP/1.1 404 Not Found");
            assert!(String::from_utf8_lossy(&answered.body).contains("answered 404"));
        }
        let broken = asked(
            &mut stream,
            "GET http://deb.debian.org/debian/broken HTTP/1.1\r\n\r\n",
        );
        assert_eq!(broken.status, "HTTP/1.1 502 Bad Gateway");
        assert_eq!(
            asked_of.lock().unwrap_or_else(PoisonError::into_inner)["/debian/nothing"],
            2,
            "asked again: nothing kept"
        );
        assert_eq!(
            asked(
                &mut stream,
                "GET http://deb.debian.org/debian/pool/a.deb HTTP/1.1\r\n\r\n"
            )
            .body,
            pool()
        );
        let under = asked(
            &mut stream,
            "GET http://deb.debian.org/debian/pool/a.deb/b HTTP/1.1\r\n\r\n",
        );
        assert_eq!(under.status, "HTTP/1.1 502 Bad Gateway");
        assert!(!store.path().join("deb.debian.org/debian/nothing").exists());
    }

    #[test]
    fn a_range_is_answered_as_rfc_9110_asks() {
        // Technique: boundary values of a range over a hundred bytes --
        // inside, open-ended, ending past the end, ending before it begins,
        // beginning past the end. Oracle: RFC 9110 section 14 -- 206 with
        // its Content-Range, the whole for no range, 416 past the end --
        // as the fetcher asks a large file in ranges.
        let (origin, _) = archive();
        let store = tempfile::tempdir().expect("a directory");
        let served = Archive::served_from(store.path(), move |address| {
            address.replace("deb.debian.org", &origin)
        })
        .expect("served");
        let mut stream = connected(&served);
        let ranged = |stream: &mut BufReader<TcpStream>, range: &str| {
            asked(
                stream,
                &format!(
                    "GET http://deb.debian.org/debian/pool/a.deb HTTP/1.1\r\nrange: bytes={range}\r\n\r\n"
                ),
            )
        };
        let inside = ranged(&mut stream, "10-19");
        assert_eq!(inside.status, "HTTP/1.1 206 Partial Content");
        assert_eq!(inside.headers["content-range"], "bytes 10-19/100");
        assert_eq!(inside.body, pool()[10..20]);
        let open = ranged(&mut stream, "90-");
        assert_eq!(open.body, pool()[90..]);
        assert_eq!(ranged(&mut stream, "95-500").body, pool()[95..]);
        let backwards = ranged(&mut stream, "20-10");
        assert_eq!(backwards.status, "HTTP/1.1 200 OK");
        assert_eq!(backwards.body.len(), 100);
        let past = ranged(&mut stream, "100-");
        assert_eq!(past.status, "HTTP/1.1 416 Range Not Satisfiable");
        assert_eq!(past.headers["content-range"], "bytes */100");
    }

    #[test]
    fn every_spelling_of_one_address_is_kept_in_one_place_under_its_authority() {
        // Technique: partition -- the scheme's and the host's case, a
        // trailing dot, an empty port, a port, an IPv6 address. Oracle: RFC
        // 3986's equivalence (section 6.2.2.1 and 6.2.3) and its host
        // (section 3.2.2).
        for (address, kept) in [
            ("http://deb.debian.org/debian/a", "deb.debian.org/debian/a"),
            ("HTTP://Deb.Debian.ORG./debian/a", "deb.debian.org/debian/a"),
            ("http://deb.debian.org:/debian/a", "deb.debian.org/debian/a"),
            ("http://deb.debian.org:8080/a", "deb.debian.org_8080/a"),
            ("http://[2001:DB8::1]:80/a", "[2001_db8__1]_80/a"),
        ] {
            assert_eq!(kept_as(address), Some(PathBuf::from(kept)), "{address}");
        }
    }

    #[test]
    fn a_request_that_is_no_read_of_an_address_in_absolute_form_is_refused() {
        // Technique: equivalence classes of a request -- another method, an
        // address in origin form, a step up, a query, a fragment, a user, a
        // host of `..` or `.` (a step out of the store), an empty label, a
        // port not a number, a backslash, an IPv6 literal left open, a head
        // cut off, bytes that are no text -- and a host that is not
        // Debian's archive, an IPv6 address among them, each on a
        // connection of its own, which it ends. Oracle: RFC 9112 section
        // 3.2.2 (a forward proxy is asked in absolute form), RFC 3986's
        // grammar and host (section 3.2.2), the module's one host, and RFC
        // 9110's 400, 403 and 405; the store untouched.
        let store = tempfile::tempdir().expect("a directory");
        let served = Archive::served_from(store.path(), str::to_owned).expect("served");
        for (method, target, status) in [
            (
                "POST",
                "http://deb.debian.org/debian",
                "405 Method Not Allowed",
            ),
            ("GET", "/debian/dists/trixie/InRelease", "400 Bad Request"),
            (
                "GET",
                "http://deb.debian.org/debian/../etc",
                "400 Bad Request",
            ),
            ("GET", "http://deb.debian.org/debian/a?b", "400 Bad Request"),
            ("GET", "http://deb.debian.org/", "400 Bad Request"),
            ("GET", "http://user@deb.debian.org/a", "400 Bad Request"),
            ("GET", "http://../outside", "400 Bad Request"),
            ("GET", "http://./outside", "400 Bad Request"),
            ("GET", "http://deb..debian.org/a", "400 Bad Request"),
            ("GET", "http://deb.debian.org:8x/a", "400 Bad Request"),
            ("GET", "http://deb\\debian.org/a", "400 Bad Request"),
            ("GET", "http://169.254.169.254/metadata", "403 Forbidden"),
            ("GET", "http://[2001:db8::1]:80/debian", "403 Forbidden"),
            ("GET", "http://[2001:db8::1/debian", "400 Bad Request"),
            ("GET", "http://deb.debian.org/a#b", "400 Bad Request"),
            ("GET", "http://deb.debian.org.elsewhere/a", "403 Forbidden"),
            ("GET", "http://deb.debian.org:8080/a", "403 Forbidden"),
        ] {
            let request = format!("{method} {target} HTTP/1.1\r\n\r\n");
            let mut stream = connected(&served);
            let answered = asked(&mut stream, &request);
            assert_eq!(answered.status, format!("HTTP/1.1 {status}"), "{request}");
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).expect("ended");
            assert!(rest.is_empty(), "{request}: the connection ended");
        }
        for request in [
            &b"GET http://deb.debian.org/a HTTP/1.1\r\n"[..],
            b"GET \xff\r\n\r\n",
        ] {
            let mut stream = connected(&served);
            stream.get_mut().write_all(request).expect("asked");
            stream
                .get_mut()
                .shutdown(std::net::Shutdown::Write)
                .expect("ended");
            let mut said = String::new();
            stream.read_to_string(&mut said).expect("an answer");
            assert!(said.starts_with("HTTP/1.1 400 Bad Request"), "{said}");
        }
        // A client that closes at once, and one that asks to close after
        // its answer: each connection ended, nothing more said.
        let mut silent = connected(&served);
        silent
            .get_mut()
            .shutdown(std::net::Shutdown::Write)
            .expect("closed");
        let mut rest = Vec::new();
        silent.read_to_end(&mut rest).expect("ended");
        assert_eq!(rest, b"");
        let mut closing = connected(&served);
        let refused = asked(
            &mut closing,
            "GET http://deb.debian.org/a?b HTTP/1.1\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(refused.status, "HTTP/1.1 400 Bad Request");
        assert_eq!(std::fs::read_dir(store.path()).expect("read").count(), 0);
        assert_eq!(served.counted(), (0, 0));
    }

    #[test]
    fn an_archive_that_cannot_keep_its_copies_is_not_served() {
        // Technique: fault injection, the store under a file. Oracle: §6a,
        // the error says the place it could not make.
        let root = tempfile::tempdir().expect("a directory");
        std::fs::write(root.path().join("file"), "x").expect("written");
        let refused = Archive::served(&root.path().join("file/store")).expect_err("refused");
        assert!(
            atomos_error::said(&refused).contains("file/store could not be made"),
            "{}",
            atomos_error::said(&refused)
        );
    }

    #[test]
    fn a_copy_that_cannot_take_its_place_is_not_served() {
        // Technique: fault injection, a directory not empty standing where
        // the fetched copy is to be kept, which no move of a file replaces
        // (EISDIR). Oracle: the module's rule, a copy not kept is not
        // served; RFC 9110's 502 for a gateway, its why naming the place;
        // the directory left as it was.
        let (origin, _) = archive();
        let store = tempfile::tempdir().expect("a directory");
        let standing = store.path().join("deb.debian.org/debian/pool/a.deb");
        std::fs::create_dir_all(standing.join("held")).expect("a directory in its place");
        let served = Archive::served_from(store.path(), move |address| {
            address.replace("deb.debian.org", &origin)
        })
        .expect("served");
        let answered = asked(
            &mut connected(&served),
            "GET http://deb.debian.org/debian/pool/a.deb HTTP/1.1\r\n\r\n",
        );
        assert_eq!(answered.status, "HTTP/1.1 502 Bad Gateway");
        let why = String::from_utf8_lossy(&answered.body);
        assert!(why.contains("debian/pool/a.deb"), "{why}");
        assert!(standing.join("held").is_dir());
    }

    /// A client that takes `left` bytes and is gone after them.
    struct Gone {
        left: usize,
    }

    impl std::io::Write for Gone {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.left == 0 {
                return Err(std::io::ErrorKind::BrokenPipe.into());
            }
            let taken = bytes.len().min(self.left);
            self.left -= taken;
            Ok(taken)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_fetcher_that_cannot_start_and_a_client_gone_mid_head_end_the_answer() {
        // Technique: fault injection -- a fetcher that is not there, and a
        // client gone before its status line and before its Content-Range.
        // Oracle: RFC 9110's 502 for a gateway that could not ask, naming
        // the address; a write that failed is the connection's end, said
        // as the kernel said it, and nothing kept.
        let store = tempfile::tempdir().expect("a directory");
        let served = Served {
            store: store.path().to_owned(),
            origin: Box::new(str::to_owned),
            fetcher: "atomos-bench-no-such-fetcher",
            fetching: std::sync::Mutex::default(),
            counted: Arc::new(Counted::default()),
        };
        let request = |from: Option<u64>| Request {
            head_only: false,
            address: "http://deb.debian.org/debian/pool/a.deb".to_owned(),
            kept: "deb.debian.org/debian/pool/a.deb".into(),
            from,
            to: Some(19),
            closing: false,
        };
        let Err(refused) = served.kept(&request(None)) else {
            panic!("fetched without a fetcher");
        };
        assert_eq!(refused.status, "502 Bad Gateway");
        assert!(
            refused
                .why
                .starts_with("http://deb.debian.org/debian/pool/a.deb: "),
            "{}",
            refused.why
        );
        let kept = store.path().join("deb.debian.org/debian/pool/a.deb");
        assert!(!kept.exists());
        std::fs::write(&kept, pool()).expect("kept");
        let whole = served
            .answer(&mut Gone { left: 0 }, &request(None))
            .expect_err("gone before its status line");
        assert_eq!(whole.kind(), std::io::ErrorKind::BrokenPipe);
        let head = "HTTP/1.1 206 Partial Content\r\nContent-Type: application/octet-stream\r\n\
                    Accept-Ranges: bytes\r\nContent-Length: 10\r\n";
        let ranged = served
            .answer(&mut Gone { left: head.len() }, &request(Some(10)))
            .expect_err("gone before its Content-Range");
        assert_eq!(ranged.kind(), std::io::ErrorKind::BrokenPipe);
        let mut whole = Vec::new();
        served
            .answer(&mut whole, &request(Some(10)))
            .expect("answered");
        assert!(whole.starts_with(head.as_bytes()));
        assert!(whole.ends_with(&pool()[10..20]));
    }
}
