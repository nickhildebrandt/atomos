// SPDX-License-Identifier: Apache-2.0

//! Documents published over HTTPS on the loopback, as a publisher of feeds
//! publishes them: what the tests of `atomos scan` fetch its feeds from in
//! place of Debian's, OSV's, NVD's, CISA's and FIRST's servers.
//!
//! TLS as atomos-cryptography's [`Server`] speaks it -- the policy's server
//! profile: TLS 1.3 alone, a hybrid group, a 256-bit suite -- under a
//! certificate for `localhost` its own key signs, which a client is handed
//! to trust ([`Published::pem`]) and nothing else does. Each path answers its document with its entity tag and its date,
//! and `304 Not Modified` to a request that names either -- gzip-encoded
//! where the request takes it and the document has that form -- or the
//! status and the place it was published with: a redirect, a failure.
//! Every request is heard, with how it was answered. One request per
//! connection; it stops when it is dropped.

use std::collections::BTreeMap;
use std::io::{BufRead as _, BufReader, Read, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;

use atomos_cryptography::tls::Server;

use crate::timeout::Timeout;

/// A document as a path publishes it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Document {
    /// What a request is answered with.
    pub body: Vec<u8>,
    /// The same, gzip-compressed: what a request that takes gzip is
    /// answered with, `Content-Encoding: gzip`, where it is given.
    pub gzip: Option<Vec<u8>>,
    /// Its entity tag, quoted as HTTP writes one.
    pub entity_tag: Option<String>,
    /// Its date, as `Last-Modified` writes one.
    pub modified: Option<String>,
    /// The status it is answered with, where it is not 200: with
    /// [`Document::location`], a redirect.
    pub status: Option<u16>,
    /// Where a redirect sends the request.
    pub location: Option<String>,
    /// Whether the answer is cut short: its whole length said, and the
    /// connection closed halfway through its body, as a connection lost on
    /// the way ends one.
    pub cut: bool,
}

/// A request, as it was heard and answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heard {
    /// The path it asked for.
    pub path: String,
    /// Whether it asked whether the document changed: `If-None-Match` or
    /// `If-Modified-Since`.
    pub conditional: bool,
    /// The status it was answered with.
    pub status: u16,
}

/// The years of NVD's feeds [`Published::feeds`] publishes.
pub const YEARS: [u16; 3] = [2008, 2024, 2026];

/// Documents published on the loopback, until this is dropped.
#[derive(Debug)]
pub struct Published {
    port: u16,
    pem: String,
    documents: Arc<Mutex<BTreeMap<String, Document>>>,
    heard: Arc<Mutex<Vec<Heard>>>,
    stop: Arc<AtomicBool>,
    serving: Option<JoinHandle<()>>,
}

impl Published {
    /// A publisher of nothing yet, on a port of the loopback.
    ///
    /// # Panics
    ///
    /// If no port, key or certificate can be had.
    #[must_use]
    pub fn start() -> Self {
        let server = Server::self_certified("localhost").expect("a server of the policy's");
        let pem = server.certificate().to_owned();
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port on the loopback");
        let port = listener.local_addr().expect("its address").port();
        let documents = Arc::new(Mutex::new(BTreeMap::new()));
        let heard = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let serving = std::thread::spawn({
            let (documents, heard, stop) = (
                Arc::clone(&documents),
                Arc::clone(&heard),
                Arc::clone(&stop),
            );
            move || {
                serving(
                    listener
                        .incoming()
                        .take_while(|_| !stop.load(Ordering::SeqCst)),
                    &server,
                    (&documents, &heard),
                    std::thread::sleep,
                );
            }
        });
        Self {
            port,
            pem,
            documents,
            heard,
            stop,
            serving: Some(serving),
        }
    }

    /// The feeds of `atomos scan`'s fixtures in `directory` --
    /// `crates/atomos-scan/data/feeds`, whose `make-fixtures.py`
    /// says what each holds -- each published as its publisher publishes
    /// it: the tracker at `/tracker/data/json`, gzip-encoded where a request
    /// takes it; OSV's records of Debian 13 at `/osv/Debian:13/all.zip`;
    /// NVD's feed of each of [`YEARS`] and its `.meta` under `/nvd/`; CISA's
    /// catalogue at `/kev.json`, dated and untagged; FIRST's current scores
    /// at `/epss/current.csv.gz`, a redirect to the day's. Every other is
    /// tagged.
    ///
    /// # Panics
    ///
    /// If a fixture cannot be read.
    #[must_use]
    pub fn feeds(directory: &Path) -> Self {
        let fixture = |name: &str| std::fs::read(directory.join(name)).expect("a fixture");
        let tagged = |body: Vec<u8>, tag: &str| Document {
            body,
            entity_tag: Some(format!("\"{tag}\"")),
            ..Document::default()
        };
        let published = Self::start();
        published.publish(
            "/tracker/data/json",
            Document {
                gzip: Some(fixture("tracker.json.gz")),
                ..tagged(fixture("tracker.json"), "tracker-1")
            },
        );
        published.publish(
            "/osv/Debian:13/all.zip",
            tagged(fixture("osv-debian-13.zip"), "osv-1"),
        );
        for year in YEARS {
            published.publish(
                &format!("/nvd/nvdcve-2.0-{year}.json.gz"),
                tagged(
                    fixture(&format!("nvdcve-2.0-{year}.json.gz")),
                    &format!("nvd-{year}"),
                ),
            );
            published.publish(
                &format!("/nvd/nvdcve-2.0-{year}.meta"),
                Document {
                    body: fixture(&format!("nvdcve-2.0-{year}.meta")),
                    ..Document::default()
                },
            );
        }
        published.publish(
            "/kev.json",
            Document {
                body: fixture("kev.json"),
                modified: Some("Fri, 11 Dec 2026 20:18:40 GMT".to_owned()),
                ..Document::default()
            },
        );
        published.publish(
            "/epss/current.csv.gz",
            Document {
                status: Some(302),
                location: Some("/epss/epss_scores-2026-12-13.csv.gz".to_owned()),
                ..Document::default()
            },
        );
        published.publish(
            "/epss/epss_scores-2026-12-13.csv.gz",
            tagged(fixture("epss.csv.gz"), "epss-1"),
        );
        published
    }

    /// Publish `document` at `path`, in place of what was there.
    pub fn publish(&self, path: &str, document: Document) {
        self.documents
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(path.to_owned(), document);
    }

    /// The address of `path`: `https://localhost:<port><path>`.
    #[must_use]
    pub fn url(&self, path: &str) -> String {
        format!("https://localhost:{}{path}", self.port)
    }

    /// The certificate a client is to trust, alone, as PEM.
    #[must_use]
    pub fn pem(&self) -> &str {
        &self.pem
    }

    /// Every request heard so far, in the order it was.
    #[must_use]
    pub fn heard(&self) -> Vec<Heard> {
        self.heard
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Drop for Published {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // The listener is waiting for a connection; this is the one it gets.
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        // Taken once, here: a publisher is dropped once.
        let _ = self.serving.take().map(JoinHandle::join);
    }
}

/// The documents and what was heard, as a publisher's thread shares them.
type Shared<'a> = (&'a Mutex<BTreeMap<String, Document>>, &'a Mutex<Vec<Heard>>);

/// Each of `connections` answered over TLS by `server` from `documents`,
/// and heard, for as long as they come. One that could not be accepted is
/// waited out by `pause`, as every server of atomos's waits it out, and
/// heard with status 0, its path what the journal would say of it.
fn serving(
    connections: impl IntoIterator<Item = std::io::Result<TcpStream>>,
    server: &Server,
    (documents, heard): Shared<'_>,
    pause: impl FnMut(std::time::Duration),
) {
    let note = |heard_one: Heard| {
        heard
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(heard_one);
    };
    atomos_journal::accepting::serve(
        connections,
        "the publisher",
        |stream: TcpStream| {
            let _ = stream.set_read_timeout(Some(Timeout::Answer.duration()));
            let Ok(mut tls) = server.accept(Uninterrupted(stream)) else {
                return;
            };
            let Some(request) = request(&mut tls) else {
                return;
            };
            let published = documents
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&request.path)
                .cloned();
            let (status, answer) = answered(&request, published.as_ref());
            note(Heard {
                path: request.path,
                conditional: request.validators.is_some(),
                status,
            });
            let _ = tls.write_all(&answer);
            tls.close();
        },
        pause,
        |_, line| {
            note(Heard {
                path: line.to_owned(),
                conditional: false,
                status: 0,
            });
        },
    );
}

/// A stream whose reads and writes a signal does not end: one interrupted
/// is made again, as `std`'s `read_exact` and `write_all` make theirs.
///
/// OpenSSL takes an interrupted read from its stream for a failed one and
/// ends the handshake, and a socket with a read timeout is never restarted
/// after a signal (signal(7)) -- so a signal to a test process, among its
/// forking tests, would end a connection the client never ended.
///
/// This publisher's own, and minimal: the one retrying stream of
/// atomos-testkit's, which every server of the harness is to take, replaces
/// it when it lands (fix/testkit-eintr).
#[derive(Debug)]
struct Uninterrupted<S>(S);

impl<S: Read> Read for Uninterrupted<S> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        loop {
            match self.0.read(buffer) {
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                read => return read,
            }
        }
    }
}

impl<S: std::io::Write> std::io::Write for Uninterrupted<S> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        loop {
            match self.0.write(bytes) {
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                written => return written,
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

/// A request's path, what it asks of its document's form, and the
/// validators it names.
struct Request {
    path: String,
    gzip: bool,
    validators: Option<(Option<String>, Option<String>)>,
}

/// The request `stream` brings, its head read to its end.
fn request(stream: &mut impl Read) -> Option<Request> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let path = line.split_whitespace().nth(1)?.to_owned();
    let (mut gzip, mut tag, mut modified) = (false, None, None);
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header).ok()? == 0 || header.trim().is_empty() {
            break;
        }
        let Some((name, value)) = header.split_once(':') else {
            continue;
        };
        let value = value.trim().to_owned();
        match name.to_ascii_lowercase().as_str() {
            "accept-encoding" => gzip = value.contains("gzip"),
            "if-none-match" => tag = Some(value),
            "if-modified-since" => modified = Some(value),
            _ => {}
        }
    }
    let validators = (tag.is_some() || modified.is_some()).then_some((tag, modified));
    Some(Request {
        path,
        gzip,
        validators,
    })
}

/// What `request` is answered with, of `published`: its status, and the
/// answer as it goes on the wire, the connection closed after it.
fn answered(request: &Request, published: Option<&Document>) -> (u16, Vec<u8>) {
    let Some(document) = published else {
        return (404, wire(404, &[], b""));
    };
    if let Some(status) = document.status {
        let location: Vec<(&str, &str)> = document
            .location
            .iter()
            .map(|location| ("Location", location.as_str()))
            .collect();
        return (status, wire(status, &location, b""));
    }
    let mut headers = Vec::new();
    if let Some(tag) = &document.entity_tag {
        headers.push(("ETag", tag.as_str()));
    }
    if let Some(modified) = &document.modified {
        headers.push(("Last-Modified", modified.as_str()));
    }
    let unchanged = request.validators.as_ref().is_some_and(|(tag, modified)| {
        (tag.is_some() && *tag == document.entity_tag)
            || (modified.is_some() && *modified == document.modified)
    });
    if unchanged {
        return (304, wire(304, &headers, b""));
    }
    let body = match (&document.gzip, request.gzip) {
        (Some(gzip), true) => {
            headers.push(("Content-Encoding", "gzip"));
            gzip
        }
        _ => &document.body,
    };
    let mut answer = wire(200, &headers, body);
    if document.cut {
        answer.truncate(answer.len() - body.len() / 2);
    }
    (200, answer)
}

/// An answer as it goes on the wire.
fn wire(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
    use std::fmt::Write as _;
    let mut head = format!("HTTP/1.1 {status} Said\r\nConnection: close\r\n");
    for (name, value) in headers {
        let _ = write!(head, "{name}: {value}\r\n");
    }
    let _ = write!(head, "Content-Length: {}\r\n\r\n", body.len());
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::{Read as _, Write as _};
    use std::sync::Mutex;

    use atomos_cryptography::tls::{Client, Server};

    use super::{Document, Published, Request, Uninterrupted, answered, request, serving};

    /// A stream each of whose reads and writes is interrupted once before
    /// it is made, and whose every flush is counted.
    #[derive(Default)]
    struct Signalled {
        interrupted: bool,
        written: Vec<u8>,
        flushed: usize,
    }

    impl Signalled {
        fn interrupted_once(&mut self) -> bool {
            self.interrupted = !self.interrupted;
            self.interrupted
        }
    }

    impl std::io::Read for Signalled {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            if self.interrupted_once() {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            buffer[..2].copy_from_slice(b"ok");
            Ok(2)
        }
    }

    impl std::io::Write for Signalled {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.interrupted_once() {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            self.written.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.flushed += 1;
            Ok(())
        }
    }

    #[test]
    fn a_read_or_write_a_signal_interrupts_is_made_again() {
        let mut stream = Uninterrupted(Signalled::default());
        let mut buffer = [0_u8; 4];
        assert_eq!(
            std::io::Read::read(&mut stream, &mut buffer).expect("read"),
            2
        );
        assert_eq!(&buffer[..2], b"ok");
        assert_eq!(
            std::io::Write::write(&mut stream, b"said").expect("written"),
            4
        );
        assert_eq!(stream.0.written, b"said");
        std::io::Write::flush(&mut stream).expect("flushed");
        assert_eq!(stream.0.flushed, 1);
    }

    fn asked(gzip: bool, tag: Option<&str>, modified: Option<&str>) -> Request {
        Request {
            path: "/a".to_owned(),
            gzip,
            validators: (tag.is_some() || modified.is_some())
                .then(|| (tag.map(str::to_owned), modified.map(str::to_owned))),
        }
    }

    #[test]
    fn a_request_is_answered_by_its_document_its_validators_and_its_encoding() {
        let document = Document {
            body: b"plain".to_vec(),
            gzip: Some(b"packed".to_vec()),
            entity_tag: Some("\"1\"".to_owned()),
            modified: Some("Sun, 13 Dec 2026 21:04:24 GMT".to_owned()),
            ..Document::default()
        };
        assert_eq!(answered(&asked(false, None, None), None).0, 404);
        let (status, wire) = answered(&asked(false, None, None), Some(&document));
        assert_eq!(status, 200);
        assert!(wire.ends_with(b"\r\n\r\nplain"));
        assert!(String::from_utf8_lossy(&wire).contains("ETag: \"1\"\r\n"));
        let (_, wire) = answered(&asked(true, None, None), Some(&document));
        assert!(wire.ends_with(b"packed"));
        assert!(String::from_utf8_lossy(&wire).contains("Content-Encoding: gzip"));
        assert_eq!(
            answered(&asked(true, Some("\"1\""), None), Some(&document)).0,
            304
        );
        assert_eq!(
            answered(
                &asked(false, None, Some("Sun, 13 Dec 2026 21:04:24 GMT")),
                Some(&document)
            )
            .0,
            304
        );
        assert_eq!(
            answered(&asked(false, Some("\"2\""), None), Some(&document)).0,
            200
        );
        let cut = Document {
            cut: true,
            ..document.clone()
        };
        let (status, wire) = answered(&asked(false, None, None), Some(&cut));
        assert_eq!(status, 200);
        assert!(String::from_utf8_lossy(&wire).contains("Content-Length: 5\r\n"));
        assert!(
            wire.ends_with(b"\r\n\r\npla"),
            "half of it, the length said whole"
        );
        let moved = Document {
            status: Some(302),
            location: Some("/b".to_owned()),
            ..Document::default()
        };
        let (status, wire) = answered(&asked(false, None, None), Some(&moved));
        assert_eq!(status, 302);
        assert!(String::from_utf8_lossy(&wire).contains("Location: /b\r\n"));
    }

    #[test]
    fn a_connection_that_could_not_be_accepted_is_waited_out_and_heard() {
        let server = Server::self_certified("localhost").expect("a server");
        let (documents, heard) = (Mutex::new(BTreeMap::new()), Mutex::new(Vec::new()));
        let mut paused = Vec::new();
        serving(
            [Err(std::io::Error::other("no descriptors left"))],
            &server,
            (&documents, &heard),
            |waited| paused.push(waited),
        );
        assert_eq!(paused.len(), 1);
        let heard = heard.into_inner().expect("heard");
        assert_eq!(heard.len(), 1);
        assert_eq!(heard[0].status, 0);
        assert!(heard[0].path.contains("the publisher"), "{}", heard[0].path);
    }

    #[test]
    fn a_connection_that_never_asks_is_closed_and_not_heard() {
        let published = Published::start();
        // No TLS at all: the handshake fails.
        let mut plain =
            std::net::TcpStream::connect(("127.0.0.1", published.port)).expect("a port");
        plain.write_all(b"GET / HTTP/1.1\r\n\r\n").expect("written");
        let _ = plain.read_to_end(&mut Vec::new());
        // TLS, and nothing asked: the client's half closed, and its end
        // waited for, the publisher's.
        let client = Client::trusting_only(published.pem().as_bytes()).expect("a client");
        let stream = std::net::TcpStream::connect(("127.0.0.1", published.port)).expect("a port");
        let mut tls = client
            .connect("localhost", Uninterrupted(stream))
            .expect("a handshake");
        tls.get_mut()
            .0
            .shutdown(std::net::Shutdown::Write)
            .expect("its half closed");
        let _ = tls.read_to_end(&mut Vec::new());
        assert_eq!(published.heard(), [], "no request, nothing heard");
    }

    #[test]
    fn a_requests_head_is_read_for_its_path_encoding_and_validators() {
        let read = request(
            &mut &b"GET /feed HTTP/1.1\r\nHost: x\r\nno colon\r\nAccept-Encoding: gzip\r\n\
                    If-None-Match: \"1\"\r\n\r\n"[..],
        )
        .expect("a request");
        assert_eq!(read.path, "/feed");
        assert!(read.gzip);
        assert_eq!(read.validators, Some((Some("\"1\"".to_owned()), None)));
        let plain = request(&mut &b"GET /\r\nIf-Modified-Since: d\r\n"[..]).expect("a request");
        assert_eq!(plain.validators, Some((None, Some("d".to_owned()))));
        assert!(request(&mut &b"GET\r\n"[..]).is_none());
    }
}
