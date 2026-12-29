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
//! **How it speaks.** Each request is read, and each answer written, by
//! atomos-http's server machine (decision 0395), the one every server of
//! atomos reads and writes by: a head held to the standard limits, a
//! request with content refused, `Host` required, a request it cannot read
//! answered as the machine refuses it and the connection closed, a
//! connection kept while its client keeps it. A range of a kept file is
//! read by atomos-http's one reader of a `Range` (RFC 9110 section 14) --
//! a `GET`'s alone, and none beside an `If-Range`, the server keeping no
//! validators; `206` with its `Content-Range`, `416` past the end, the
//! whole for any range a server passes over -- as `atomos`'s fetcher asks
//! a large file in ranges. Each address is fetched from the archive through the one
//! HTTPS client by the register's policy for it,
//! `atomos_http_agent::policy::BENCH_ARCHIVE`: Debian's host alone, over
//! plain HTTP as every build asks it, no redirect followed, through no
//! proxy the environment names -- the client takes none it was not handed
//! -- and the address asked as it is written.
//!
//! **What it is not.** The project's own mirror is a fact of the builder
//! (Q-635, roadmap M15.58, not built); this one lives as long as a bench,
//! answers the loopback alone and Debian's archive's host alone. HTTPS
//! addresses are not asked of it: they go to their hosts, through the
//! machine's own proxy where it names one.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read as _, Seek as _, SeekFrom, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use atomos_cryptography::tls::Uninterrupted;
use atomos_cryptography::tls::revocation::Checked;
use atomos_http::range::Held;
use atomos_http::server::{self as machine, After, Heard, Inbound, Next, Responded};
use atomos_http::{Fields, Framing, Limits, MessageLimits, Response, Scheme, StatusLine, Target};
use atomos_http_agent::policy;
use atomos_https::Client;
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_uri::Reference;

use crate::fetch::{self, Body, Fetch};

/// The longest the archive may take to send one file: a package of the
/// pool, a gigabyte at the slowest the build machines have seen it -- the
/// policy's own deadline, `BENCH_ARCHIVE`.
const FETCHING: Duration = Duration::from_mins(30);

/// How long a client's socket waits for each read and each write: a client
/// of the bench, an `atomos` on the loopback, that says nothing for this
/// long between its requests, or takes nothing of an answer for as long,
/// is gone.
const IDLE: Duration = Duration::from_mins(5);

/// The largest file the archive is taken from: a package of the pool, the
/// largest of which Debian 13 ships is under a gigabyte, four times that.
const LARGEST: u64 = 4 << 30;

/// The one host whose addresses the archive answers: Debian's archive, the
/// plain-HTTP host every build fetches its packages from (the manual's
/// "How a build fetches"); snapshot.debian.org and every other host are
/// asked over HTTPS, past the archive.
const ARCHIVE: &str = "deb.debian.org";

/// What a request is read within: the standard head, and no content -- the
/// archive is only read, and a request with content of any length is
/// refused by the machine before it is read.
const LIMITS: MessageLimits = MessageLimits {
    head: Limits::STANDARD,
    length: 0,
    extension: 0,
    trailers: 0,
    interim: 0,
};

/// How much of a connection is read, and of a kept file sent, at once.
const PIECE: usize = 64 << 10;

/// Why the archive could not be served.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The loopback refused a socket, or its address.
    #[error("the bench's archive could not listen on the loopback")]
    Unbound(#[source] std::io::Error),
    /// Its directory could not be made.
    #[error("{} could not be made for the bench's archive", .0.display())]
    Unmade(PathBuf, #[source] std::io::Error),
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
    /// The client each is fetched through, by the bench's archive's
    /// policy.
    client: Client,
    /// A lock an address, so that two asking for one file at once fetch it
    /// once.
    fetching: Mutex<BTreeMap<PathBuf, Arc<Mutex<()>>>>,
    /// What it answered.
    counted: Arc<Counted>,
}

impl Archive {
    /// The archive, its copies kept under `store`, each address fetched
    /// from where it names, each server's chain judged as `checked` says:
    /// by the run's revocation source ([`crate::fetch::checked`]).
    ///
    /// # Errors
    ///
    /// [`Error`], where the store or the socket could not be made.
    pub fn served(store: &Path, checked: Checked) -> Result<Self, Error> {
        Self::served_from(
            store,
            Client::new(policy::BENCH_ARCHIVE, checked),
            str::to_owned,
        )
    }

    /// The archive, each address fetched through `client` from where
    /// `origin` says: the address itself, or a test's stand-in, which the
    /// test's client reaches.
    #[expect(
        clippy::disallowed_methods,
        reason = "a debt of ci/listeners.tsv, 06-servingusers6's to move (decision 0381)"
    )]
    fn served_from(
        store: &Path,
        client: Client,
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
            client,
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
                std::thread::spawn(move || served.connection(stream));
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

/// An answer that is no file: its status, why -- said in its body -- and
/// whether the connection closes after it: after a request the archive
/// does not take, whose client asks what no later answer serves.
struct Refused {
    /// Its status.
    status: u16,
    /// Why.
    why: String,
    /// Whether the connection closes after it.
    closing: bool,
}

impl Refused {
    /// The request refused for `why` with `status`, the connection closed
    /// after it.
    fn request(status: u16, why: String) -> Self {
        Self {
            status,
            why,
            closing: true,
        }
    }
}

/// What a request is answered with.
enum Reply {
    /// The copy kept under the store, at the path.
    Kept(PathBuf),
    /// No file.
    Refused(Refused),
}

impl Served {
    /// One client's requests, one after another, until it closes, asks
    /// what no answer serves, or cannot be written to. A client that ends
    /// inside a request's head is not answered: no request came that an
    /// answer could be matched to. The socket is read and written through
    /// `Uninterrupted` (CONTRIBUTING.md §5d rule 38), each read and write
    /// waiting [`IDLE`] at most: a client silent that long between its
    /// requests, or taking nothing of an answer for as long, is gone.
    fn connection(&self, stream: TcpStream) -> Result<(), std::io::Error> {
        let mut socket = Uninterrupted::new(stream, IDLE);
        let ended = self.conversed(&mut socket);
        socket.get_ref().shutdown(Shutdown::Both).and(ended)
    }

    /// The requests `stream` brings answered to it, until one ends the
    /// connection or the client does.
    fn conversed(&self, stream: &mut (impl std::io::Read + Write)) -> Result<(), std::io::Error> {
        let mut held: Vec<u8> = Vec::new();
        let mut receiving = machine::Receiving::new(LIMITS, Scheme::Http);
        loop {
            let arrival = match receiving.read(&held) {
                Err(refused) => return stream.write_all(&refused.answer()),
                Ok(Heard::Waiting(waiting)) => {
                    if !more(stream, &mut held)? {
                        return Ok(());
                    }
                    receiving = waiting;
                    continue;
                }
                Ok(Heard::Arrived(arrival)) => arrival,
            };
            held.drain(..arrival.taken);
            // A request with content is refused by its length before it
            // arrives; one in chunks is answered without its content being
            // waited for, and the connection closes after it.
            let to_answer = match arrival.next {
                Next::Answer(answer) => answer,
                Next::Expecting(expecting) => expecting.answer(),
                Next::Content(content) => content.answer(),
            };
            match self.answer(stream, to_answer, &arrival.request)?.next() {
                After::Next(next) => receiving = next,
                After::Discarding(_) | After::Close(_) => return Ok(()),
            }
        }
    }

    /// `request` answered through `to_answer` to `writer`: the kept file
    /// it asks for -- whole, or the one range it names (RFC 9110 section
    /// 14), as the fetcher asks a large file in ranges -- or why not. The
    /// exchange done.
    fn answer(
        &self,
        writer: &mut impl Write,
        to_answer: machine::Answer,
        request: &Inbound,
    ) -> Result<machine::Done, std::io::Error> {
        let kept = match self.reply(request) {
            Reply::Kept(kept) => kept,
            Reply::Refused(refused) => return refuse(writer, to_answer, &refused),
        };
        let mut file = File::open(self.store.join(kept))?;
        let size = file.metadata()?.len();
        let held = atomos_http::range::taken(request.head()).map(|range| range.of(size));
        let mut out = Vec::new();
        let (response, first, length) = match held {
            None | Some(Held::Whole) => (response(200)?, 0, size),
            Some(Held::Part(span)) => (
                response(206)?
                    .with("Content-Range", span.content_range(size))
                    .map_err(std::io::Error::other)?,
                span.first(),
                span.length(),
            ),
            Some(Held::Unsatisfied) => {
                let unsatisfied = response(416)?
                    .with("Content-Range", atomos_http::range::unsatisfied(size))
                    .map_err(std::io::Error::other)?;
                return sent(writer, to_answer, &unsatisfied, &[]);
            }
        };
        let response = response
            .with("Content-Type", "application/octet-stream")
            .and_then(|response| response.with("Accept-Ranges", "bytes"))
            .map_err(std::io::Error::other)?;
        let mut sending = match to_answer
            .respond(&response, Framing::Length(length), &mut out)
            .map_err(std::io::Error::other)?
        {
            Responded::Done(done) => {
                writer.write_all(&out)?;
                writer.flush()?;
                return Ok(done);
            }
            Responded::Sending(sending) => sending,
        };
        writer.write_all(&out)?;
        file.seek(SeekFrom::Start(first))?;
        let mut piece = vec![0; PIECE];
        let mut file = file.take(length);
        loop {
            let read = file.read(&mut piece)?;
            if read == 0 {
                break;
            }
            out.clear();
            sending
                .write(&piece[..read], &mut out)
                .map_err(std::io::Error::other)?;
            writer.write_all(&out)?;
        }
        out.clear();
        // Fewer bytes than its length said -- a kept file cut while it was
        // sent -- fail here, and the connection closes.
        let done = sending
            .finish(&Fields::default(), &mut out)
            .map_err(std::io::Error::other)?;
        writer.write_all(&out)?;
        writer.flush()?;
        Ok(done)
    }

    /// What `request` is answered with: the kept copy of the address it
    /// asks, fetched from the archive the first time; or why not.
    fn reply(&self, request: &Inbound) -> Reply {
        let head = request.head();
        let method = head.method();
        if !matches!(method, "GET" | "HEAD") {
            return Reply::Refused(Refused::request(
                405,
                format!("{method}: the archive is only read"),
            ));
        }
        let address = head.target();
        // A plain-HTTP address in absolute form alone, as the machine read
        // its target; then its text, held to a place under the store.
        let absolute = matches!(
            request.target(),
            Target::Absolute {
                scheme: Scheme::Http,
                ..
            }
        );
        let Some(kept) = kept_as(address).filter(|_| absolute) else {
            return Reply::Refused(Refused::request(
                400,
                format!(
                    "{address}: a forward proxy is asked for an address in absolute form, \
                     http://host/path, without a query or a step up"
                ),
            ));
        };
        // Debian's archive alone: the loopback is every user's of the
        // machine, and a proxy that fetched any host for them would reach
        // what only the machine should.
        if !kept.starts_with(ARCHIVE) {
            return Reply::Refused(Refused::request(
                403,
                format!("{address}: the bench's archive is Debian's, {ARCHIVE}, and no other host"),
            ));
        }
        match self.kept(address, &kept) {
            Ok(()) => Reply::Kept(kept),
            Err(refused) => Reply::Refused(refused),
        }
    }

    /// The file `address` names, kept at `kept` under the store: fetched
    /// from the archive the first time, and taken from the store every time
    /// after.
    fn kept(&self, address: &str, kept: &Path) -> Result<(), Refused> {
        let lock = {
            let mut fetching = self.fetching.lock().unwrap_or_else(PoisonError::into_inner);
            Arc::clone(fetching.entry(kept.to_owned()).or_default())
        };
        let _held = lock.lock().unwrap_or_else(PoisonError::into_inner);
        let path = self.store.join(kept);
        if path.is_file() {
            // Ordering: Relaxed -- a statistic whose own value is all that is read
            // (`Archive::counted`); no other data is published through it.
            self.counted.kept.fetch_add(1, Ordering::Relaxed);
            return Ok(());
        }
        let place = path.parent().unwrap_or(&self.store);
        std::fs::create_dir_all(place).map_err(|error| gateway(place, &error))?;
        let mut arriving = path.clone().into_os_string();
        arriving.push(".arriving");
        let arriving = PathBuf::from(arriving);
        let origin = (self.origin)(address);
        // A fetch that fails leaves nothing of its file; one answered
        // other than 200 writes none.
        let fetched = fetch::fetched(
            &self.client,
            &Fetch::new(&origin, FETCHING, LARGEST),
            Body::File(&arriving),
        )
        .map_err(|error| gateway(Path::new(&origin), &error))?;
        if !fetched.held() {
            return Err(Refused {
                status: if fetched.status == 404 { 404 } else { 502 },
                why: format!("{origin} answered {}", fetched.status),
                closing: false,
            });
        }
        moved(Name::path(&arriving), Name::path(&path), Existing::Replaced).map_err(|error| {
            let _ = std::fs::remove_file(&arriving);
            gateway(&path, &error)
        })?;
        // Ordering: Relaxed -- a statistic whose own value is all that is read
        // (`Archive::counted`); no other data is published through it.
        self.counted.fetched.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

/// How much of a request's head is read at once: a request line and a few
/// fields.
const HEAD_PIECE: usize = 4 << 10;

/// More of a connection read from `reader` onto `held`: whether any came
/// before its end.
fn more(reader: &mut impl std::io::Read, held: &mut Vec<u8>) -> Result<bool, std::io::Error> {
    let mut piece = [0; HEAD_PIECE];
    let read = reader.read(&mut piece)?;
    held.extend_from_slice(&piece[..read]);
    Ok(read > 0)
}

/// An answer of `status` in HTTP/1.1, its reason phrase RFC 9110's.
fn response(status: u16) -> Result<Response, std::io::Error> {
    StatusLine::new(status)
        .map(Response::new)
        .map_err(std::io::Error::other)
}

/// `refused` answered through `to_answer`, its why its body as text; for a
/// method the archive does not take, the ones it does (RFC 9110 section
/// 15.5.6).
fn refuse(
    writer: &mut impl Write,
    to_answer: machine::Answer,
    refused: &Refused,
) -> Result<machine::Done, std::io::Error> {
    let mut answer = response(refused.status)?
        .with("Content-Type", "text/plain")
        .map_err(std::io::Error::other)?;
    if refused.status == 405 {
        answer = answer
            .with("Allow", "GET, HEAD")
            .map_err(std::io::Error::other)?;
    }
    let to_answer = if refused.closing {
        to_answer.closing()
    } else {
        to_answer
    };
    sent(writer, to_answer, &answer, refused.why.as_bytes())
}

/// `response` with `body` written through `to_answer` to `writer`, and
/// flushed: the exchange done.
fn sent(
    writer: &mut impl Write,
    to_answer: machine::Answer,
    response: &Response,
    body: &[u8],
) -> Result<machine::Done, std::io::Error> {
    let mut out = Vec::new();
    let framing = if body.is_empty() {
        Framing::Empty
    } else {
        Framing::Length(body.len() as u64)
    };
    let done = match to_answer
        .respond(response, framing, &mut out)
        .map_err(std::io::Error::other)?
    {
        Responded::Done(done) => done,
        Responded::Sending(mut sending) => {
            sending
                .write(body, &mut out)
                .map_err(std::io::Error::other)?;
            sending
                .finish(&Fields::default(), &mut out)
                .map_err(std::io::Error::other)?
        }
    };
    writer.write_all(&out)?;
    writer.flush()?;
    Ok(done)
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
        status: 502,
        why: format!("{}: {}", what.display(), atomos_error::said(error)),
        closing: false,
    }
}

#[cfg(test)]
mod tests {
    //! The archive asked as `atomos`'s fetcher asks a forward proxy, of a
    //! stand-in archive on the loopback -- a server of atomos-testkit's --
    //! whose release file moves with every request: what it answers, keeps
    //! and hands on, held to RFC 9112's absolute form and RFC 9110's
    //! ranges.

    use std::collections::BTreeMap;
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};
    use std::net::TcpStream;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex, PoisonError};

    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    use atomos_http_agent::policy;
    use atomos_https::Client;
    use atomos_testkit::http::{self, Answer, Asked, Origin, Settings};

    use super::{Archive, Counted, Served, kept_as};

    /// How a test's archive judges a server's chain: by none, its servers
    /// the test's own world's.
    fn unchecked() -> Checked {
        Checked::Not(Unchecked::TestAuthority)
    }

    /// A file of the stand-in's pool: a hundred bytes, each its offset.
    fn pool() -> Vec<u8> {
        (0_u8..100).collect()
    }

    /// How often each path was asked of the stand-in.
    type Counts = Arc<Mutex<BTreeMap<String, usize>>>;

    /// The stand-in archive, its address, and how often each path was
    /// asked of it.
    fn archive() -> (http::Server<impl Origin>, String, Counts) {
        let asked: Counts = Arc::default();
        let counting = Arc::clone(&asked);
        let server = http::Server::start(
            move |request: &Asked<'_>| {
                let path = request.request().target().to_owned();
                let times = {
                    let mut asked = counting.lock().unwrap_or_else(PoisonError::into_inner);
                    let times = asked.entry(path.clone()).or_default();
                    *times += 1;
                    *times
                };
                match path.as_str() {
                    "/debian/dists/trixie/InRelease" => {
                        Answer::new(200).with_body(format!("state {times}").into_bytes())
                    }
                    "/debian/pool/a.deb" => Answer::new(200).with_body(pool()),
                    "/debian/broken" => Answer::new(500),
                    _ => Answer::new(404),
                }
            },
            Settings::closing("the bench's stand-in archive"),
        );
        let address = server.address().to_string();
        (server, address, asked)
    }

    /// The archive kept in `store`, each address fetched from the stand-in
    /// at `origin`, which its client reaches.
    fn served(store: &std::path::Path, origin: &str) -> Archive {
        let client = Client::new(
            policy::BENCH_ARCHIVE,
            Checked::Not(Unchecked::TestAuthority),
        )
        .reaching(&format!("http://{origin}/"));
        let origin = origin.to_owned();
        Archive::served_from(store, client, move |address| {
            address.replace("deb.debian.org", &origin)
        })
        .expect("served")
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

    /// A `GET` of `path` of Debian's archive, as a forward proxy is asked.
    fn get(path: &str) -> String {
        format!("GET http://deb.debian.org/debian/{path} HTTP/1.1\r\nHost: deb.debian.org\r\n\r\n")
    }

    #[test]
    fn the_first_answer_of_an_address_is_kept_and_a_moved_archive_does_not_reach_it() {
        // Technique: state transition -- the stand-in's release file moves
        // with every request -- over one kept-alive connection and a second
        // one. Oracle: the module's rule, the first 200 an address had is
        // every later answer, and the archive is asked it once.
        let (_origin, origin, asked_of) = archive();
        let store = tempfile::tempdir().expect("a directory");
        let served = served(store.path(), &origin);
        let release = get("dists/trixie/InRelease");
        let mut first = connected(&served);
        for _ in 0..2 {
            let answered = asked(&mut first, &release);
            assert_eq!(answered.status, "HTTP/1.1 200 OK");
            assert_eq!(answered.body, b"state 1");
        }
        let mut second = connected(&served);
        assert_eq!(asked(&mut second, &release).body, b"state 1");
        let mut closing = connected(&served);
        let last = asked(
            &mut closing,
            "GET http://deb.debian.org/debian/dists/trixie/InRelease HTTP/1.1\r\n\
             Host: deb.debian.org\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(last.body, b"state 1");
        let mut rest = Vec::new();
        closing.read_to_end(&mut rest).expect("ended");
        assert_eq!(rest, b"", "closed after its answer, as it asked");
        let head = asked(
            &mut second,
            "HEAD http://deb.debian.org/debian/dists/trixie/InRelease HTTP/1.1\r\n\
             Host: deb.debian.org\r\n\r\n",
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
    fn an_address_is_fetched_as_it_is_written() {
        // Technique: example, an address in the form of curl's globbing --
        // braces naming the pool's file and another -- written as RFC 3986
        // has a brace, escaped, and as it does not. Oracle: the module's
        // rule, one address fetched as itself: the archive asked that path,
        // as written, alone, never the pool's file the pattern would name; a
        // brace unescaped is no address (RFC 3986 section 3.3), refused and
        // asked of no one.
        let (_origin, origin, asked_of) = archive();
        let store = tempfile::tempdir().expect("a directory");
        let served = served(store.path(), &origin);
        let refused = asked(&mut connected(&served), &get("pool/{a,b}.deb"));
        assert_eq!(refused.status, "HTTP/1.1 400 Bad Request");
        let answered = asked(&mut connected(&served), &get("pool/%7Ba,b%7D.deb"));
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
        let (_origin, origin, asked_of) = archive();
        let store = tempfile::tempdir().expect("a directory");
        let served = served(store.path(), &origin);
        let mut stream = connected(&served);
        for _ in 0..2 {
            let answered = asked(&mut stream, &get("nothing"));
            assert_eq!(answered.status, "HTTP/1.1 404 Not Found");
            assert!(String::from_utf8_lossy(&answered.body).contains("answered 404"));
        }
        let broken = asked(&mut stream, &get("broken"));
        assert_eq!(broken.status, "HTTP/1.1 502 Bad Gateway");
        assert_eq!(
            asked_of.lock().unwrap_or_else(PoisonError::into_inner)["/debian/nothing"],
            2,
            "asked again: nothing kept"
        );
        assert_eq!(asked(&mut stream, &get("pool/a.deb")).body, pool());
        let under = asked(&mut stream, &get("pool/a.deb/b"));
        assert_eq!(under.status, "HTTP/1.1 502 Bad Gateway");
        assert!(!store.path().join("deb.debian.org/debian/nothing").exists());
    }

    #[test]
    fn a_range_is_answered_as_rfc_9110_asks() {
        // Technique: boundary values of a range over a hundred bytes --
        // inside, open-ended, ending past the end, the last five, ending
        // before it begins, beginning past the end; decision table of the
        // method and an If-Range beside it. Oracle: RFC 9110 section 14
        // and 13.1.5 -- 206 with its Content-Range, the whole for no range,
        // for a HEAD's and beside an If-Range, 416 past the end -- as the
        // fetcher asks a large file in ranges.
        let (_origin, origin, _) = archive();
        let store = tempfile::tempdir().expect("a directory");
        let served = served(store.path(), &origin);
        let mut stream = connected(&served);
        let ranged = |stream: &mut BufReader<TcpStream>, range: &str| {
            asked(
                stream,
                &format!(
                    "GET http://deb.debian.org/debian/pool/a.deb HTTP/1.1\r\nHost: deb.debian.org\r\n\
                     range: bytes={range}\r\n\r\n"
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
        let last = ranged(&mut stream, "-5");
        assert_eq!(last.headers["content-range"], "bytes 95-99/100");
        assert_eq!(last.body, pool()[95..]);
        let past = ranged(&mut stream, "100-");
        assert_eq!(past.status, "HTTP/1.1 416 Range Not Satisfiable");
        assert_eq!(past.headers["content-range"], "bytes */100");
        for (method, beside) in [("HEAD", ""), ("GET", "if-range: \"v1\"\r\n")] {
            let whole = asked(
                &mut stream,
                &format!(
                    "{method} http://deb.debian.org/debian/pool/a.deb HTTP/1.1\r\n\
                     Host: deb.debian.org\r\nrange: bytes=10-19\r\n{beside}\r\n"
                ),
            );
            assert_eq!(whole.status, "HTTP/1.1 200 OK", "{method} {beside}");
            assert_eq!(whole.headers["content-length"], "100");
            assert!(!whole.headers.contains_key("content-range"));
        }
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
        // port not a number, a backslash, an IPv6 literal left open, no Host
        // -- and a host that is not Debian's archive, an IPv6 address among
        // them, each on a connection of its own, which it ends. Oracle: RFC
        // 9112 sections 3.2 and 3.2.2 (a forward proxy is asked in absolute
        // form, every request names its Host), RFC 3986's grammar and host
        // (section 3.2.2), the module's one host, and RFC 9110's 400, 403
        // and 405; the store untouched.
        let store = tempfile::tempdir().expect("a directory");
        let served = Archive::served(store.path(), unchecked()).expect("served");
        refused_and_ended(
            &served,
            "GET http://deb.debian.org/a HTTP/1.1\r\n\r\n",
            "400 Bad Request",
        );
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
            let request = format!("{method} {target} HTTP/1.1\r\nHost: deb.debian.org\r\n\r\n");
            refused_and_ended(&served, &request, status);
        }
        assert_eq!(std::fs::read_dir(store.path()).expect("read").count(), 0);
        assert_eq!(served.counted(), (0, 0));
    }

    /// `request` asked of `served` on a connection of its own: answered
    /// `status` -- a refusal of a method naming the ones it takes -- and
    /// the connection ended after it.
    fn refused_and_ended(served: &Archive, request: &str, status: &str) {
        let mut stream = connected(served);
        let answered = asked(&mut stream, request);
        assert_eq!(answered.status, format!("HTTP/1.1 {status}"), "{request}");
        if status.starts_with("405") {
            assert_eq!(answered.headers["allow"], "GET, HEAD");
        }
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).expect("ended");
        assert!(rest.is_empty(), "{request}: the connection ended");
    }

    #[test]
    fn a_request_with_content_a_head_cut_off_or_no_text_is_refused_or_left() {
        // Technique: equivalence classes of a request the archive does not
        // read -- content by its length, in chunks and expecting to be let
        // send them; bytes that are no text; a head cut off by its client's
        // end; a client that closes at once, and one that asks to close
        // after its answer. Oracle: RFC 9110's 405 and 413, RFC 9112
        // sections 8 and 9.6: content is refused by its length before it
        // comes, and answered without it otherwise; a head that does not
        // read refused; no request came that an answer could be matched
        // to where a head was cut off, and the connection ends unanswered;
        // the store untouched.
        let store = tempfile::tempdir().expect("a directory");
        let served = Archive::served(store.path(), unchecked()).expect("served");
        let with_host = |line: &str| format!("{line}\r\nHost: deb.debian.org\r\n\r\n");
        for (request, status) in [
            (
                with_host("POST http://deb.debian.org/debian HTTP/1.1\r\nContent-Length: 5"),
                "413 Content Too Large",
            ),
            (
                with_host(
                    "POST http://deb.debian.org/debian HTTP/1.1\r\nTransfer-Encoding: chunked",
                ),
                "405 Method Not Allowed",
            ),
            (
                with_host(
                    "POST http://deb.debian.org/debian HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\
                     Expect: 100-continue",
                ),
                "405 Method Not Allowed",
            ),
        ] {
            refused_and_ended(&served, &request, status);
        }
        // Bytes that are no text: refused by the machine. A head cut off
        // by its client's end: no request came to answer, and the
        // connection ends unanswered (RFC 9112 section 8).
        for (request, said) in [
            (&b"GET \xff\r\n\r\n"[..], "HTTP/1.1 400 Bad Request"),
            (b"GET http://deb.debian.org/a HTTP/1.1\r\n", ""),
        ] {
            let mut stream = connected(&served);
            stream.get_mut().write_all(request).expect("asked");
            stream
                .get_mut()
                .shutdown(std::net::Shutdown::Write)
                .expect("ended");
            let mut answer = String::new();
            stream.read_to_string(&mut answer).expect("an answer");
            assert!(
                answer.starts_with(said) && (said.is_empty() == answer.is_empty()),
                "{answer}"
            );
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
            "GET http://deb.debian.org/a?b HTTP/1.1\r\nHost: deb.debian.org\r\nConnection: close\r\n\r\n",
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
        let refused =
            Archive::served(&root.path().join("file/store"), unchecked()).expect_err("refused");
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
        // the directory left as it was, and nothing of the fetch beside it.
        let (_origin, origin, _) = archive();
        let store = tempfile::tempdir().expect("a directory");
        let standing = store.path().join("deb.debian.org/debian/pool/a.deb");
        std::fs::create_dir_all(standing.join("held")).expect("a directory in its place");
        let served = served(store.path(), &origin);
        let answered = asked(&mut connected(&served), &get("pool/a.deb"));
        assert_eq!(answered.status, "HTTP/1.1 502 Bad Gateway");
        let why = String::from_utf8_lossy(&answered.body);
        assert!(why.contains("debian/pool/a.deb"), "{why}");
        assert!(standing.join("held").is_dir());
        assert!(
            !store
                .path()
                .join("deb.debian.org/debian/pool/a.deb.arriving")
                .exists()
        );
    }

    /// A client's side of a connection: what it asks, read from `asked`;
    /// what it is answered, written to `answered`.
    struct Talk<W> {
        asked: std::io::Cursor<Vec<u8>>,
        answered: W,
    }

    impl<W> std::io::Read for Talk<W> {
        fn read(&mut self, into: &mut [u8]) -> std::io::Result<usize> {
            self.asked.read(into)
        }
    }

    impl<W: std::io::Write> std::io::Write for Talk<W> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.answered.write(bytes)
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.answered.flush()
        }
    }

    /// A conversation of one request of a range, its answer written to
    /// `answered`.
    fn talk<W>(answered: W) -> Talk<W> {
        Talk {
            asked: std::io::Cursor::new(
                b"GET http://deb.debian.org/debian/pool/a.deb HTTP/1.1\r\nHost: deb.debian.org\r\n\
                  Range: bytes=10-19\r\n\r\n"
                    .to_vec(),
            ),
            answered,
        }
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
    fn an_archive_that_cannot_be_reached_and_a_client_gone_mid_answer_end_the_answer() {
        // Technique: fault injection -- an archive at a port that refuses
        // every connection, and a client gone before the status line and
        // inside the body. Oracle: RFC 9110's 502 for a gateway that could
        // not ask, naming the address; a write that failed is the
        // connection's end, said as the kernel said it, and nothing kept.
        let (_held, refusing) = atomos_testkit::listening::refusing();
        let origin = format!("http://{refusing}/debian/pool/a.deb");
        let store = tempfile::tempdir().expect("a directory");
        let served = Served {
            store: store.path().to_owned(),
            origin: Box::new(move |_| format!("http://{refusing}/debian/pool/a.deb")),
            client: Client::new(
                policy::BENCH_ARCHIVE,
                Checked::Not(Unchecked::TestAuthority),
            )
            .reaching(&origin),
            fetching: std::sync::Mutex::default(),
            counted: Arc::new(Counted::default()),
        };
        let kept = std::path::Path::new("deb.debian.org/debian/pool/a.deb");
        let refused = served
            .kept("http://deb.debian.org/debian/pool/a.deb", kept)
            .expect_err("fetched from nobody");
        assert_eq!(refused.status, 502);
        assert!(
            refused.why.starts_with(&format!("{origin}: ")),
            "{}",
            refused.why
        );
        assert!(!store.path().join(kept).exists());
        std::fs::create_dir_all(store.path().join(kept).parent().expect("a place")).expect("made");
        std::fs::write(store.path().join(kept), pool()).expect("kept");
        let whole = served
            .conversed(&mut talk(Gone { left: 0 }))
            .expect_err("gone before its status line");
        assert_eq!(whole.kind(), std::io::ErrorKind::BrokenPipe);
        let mut answered = talk(Vec::new());
        served.conversed(&mut answered).expect("answered");
        let written = answered.answered;
        let text = String::from_utf8_lossy(&written);
        assert!(
            text.starts_with("HTTP/1.1 206 Partial Content\r\n")
                && text.contains("\r\nContent-Range: bytes 10-19/100\r\n"),
            "{text}"
        );
        assert!(written.ends_with(&pool()[10..20]));
        let cut = served
            .conversed(&mut talk(Gone {
                left: written.len() - 5,
            }))
            .expect_err("gone inside its body");
        assert_eq!(cut.kind(), std::io::ErrorKind::BrokenPipe);
    }
}
