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
//! A document may ask what a TAXII 2.1 server asks of a request (OASIS
//! TAXII 2.1, sections 1.6.8 and 1.6.8.1): its credentials, refused 401
//! without them, and its media type, refused 406 where the request does not
//! accept it -- and is answered as that type ([`Published::collection`]).
//! Every request is heard, with how it was answered. One request per
//! connection; it stops when it is dropped.

use std::collections::BTreeMap;
use std::io::{BufRead as _, BufReader, Read, Write as _};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::SystemTime;

use atomos_cryptography::tls::{Server, Uninterrupted};
use atomos_secret::SecretString;

use crate::timeout::Timeout;

/// A document as a path publishes it.
#[derive(Debug, Clone, Default)]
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
    /// What an answer of [`Document::status`] says in `Retry-After`: how
    /// long a publisher asks to be left alone (RFC 9110, 10.2.3).
    pub retry_after: Option<String>,
    /// Whether the answer is cut short: its whole length said, and the
    /// connection closed halfway through its body, as a connection lost on
    /// the way ends one.
    pub cut: bool,
    /// The `Authorization` a request has to say to be answered: one that
    /// says another, or none, is answered 401, as HTTP Basic has it
    /// (RFC 7617). A secret, never printed.
    pub authorization: Option<SecretString>,
    /// The media type a request has to accept, which the answer is of: one
    /// that accepts another is answered 406 (RFC 9110, 15.5.7).
    pub media_type: Option<String>,
    /// The headers an answer of 200 says besides its own.
    pub headers: Vec<(String, String)>,
}

/// A request, as it was heard and answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Heard {
    /// The path it asked for.
    pub path: String,
    /// Whether it asked whether the document changed: `If-None-Match` or
    /// `If-Modified-Since`.
    pub conditional: bool,
    /// Its headers, each its name as written and its value, in the order
    /// they came -- `Authorization`'s value withheld, empty, as a secret
    /// is never kept where a test prints it.
    pub headers: Vec<(String, String)>,
    /// The status it was answered with.
    pub status: u16,
    /// Whether its connection resumed a session the publisher gave an
    /// earlier one rather than agreeing a key anew. A server of the
    /// policy's issues no session ticket (decision 0261), so it never
    /// does; that a client of atomos's offers none either is held against
    /// OpenSSL's own server in `atomos-cryptography`'s `tls::server`.
    pub resumed: bool,
}

/// How many objects a page of a collection [`Published::collection`]
/// publishes holds at the most, as a TAXII server's own limit has it.
pub const PAGE: usize = 10;

/// The years of NVD's feeds [`Published::feeds`] publishes.
pub const YEARS: [u16; 3] = [2008, 2024, 2026];

/// The media type of TAXII 2.1's answers (section 1.6.8).
pub const TAXII: &str = "application/taxii+json;version=2.1";

/// How the pages of a collection say the next is asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Paging {
    /// By its number, in `next`.
    Next,
    /// After the moment the page before's last object was added.
    Dated,
    /// After a moment that never moves on.
    Circling,
}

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
                #[expect(
                    clippy::disallowed_methods,
                    reason = "a refused accept's backoff: while no descriptor is free (EMFILE) the listener stays readable, and nothing says when one is free"
                )]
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

    /// The feeds of `atomos scan`'s fixtures in `directory`, current now
    /// ([`Published::feeds_at`]).
    ///
    /// # Panics
    ///
    /// If a fixture cannot be read.
    #[must_use]
    pub fn feeds(directory: &Path) -> Self {
        Self::feeds_at(directory, SystemTime::now())
    }

    /// The feeds of `atomos scan`'s fixtures in `directory` --
    /// `crates/atomos-scan/data/feeds`, whose `make-fixtures.py`
    /// says what each holds -- each published as its publisher publishes
    /// it, current at `at`, truncated to the second: the tracker at
    /// `/tracker/data/json`, gzip-encoded where a request takes it, its
    /// `Last-Modified` `at`; OSV's archive of Debian's records at
    /// `/osv/Debian/all.zip`, the fixtures' records and one modified `at`;
    /// OSV's archive of the crates' at `/osv/crates.io/all.zip`, alike;
    /// NVD's feed of each of
    /// [`YEARS`] and its `.meta` under `/nvd/`, and the `.meta` of its feed
    /// of recent changes, last modified `at`; CISA's catalogue at
    /// `/kev.json`, released `at`, dated and untagged; FIRST's current scores
    /// at `/epss/current.csv.gz`, a redirect to the day's, scored `at`.
    /// Every other is tagged.
    ///
    /// A live publisher's content is current: what each says of when it is
    /// of is `at`, so that a scan judges the fixtures by their content as it
    /// judges the publishers'.
    ///
    /// # Panics
    ///
    /// If a fixture cannot be read, or is not of its form.
    #[must_use]
    pub fn feeds_at(directory: &Path, at: SystemTime) -> Self {
        // To the second it is in, never the next: a moment of the past.
        let at = jiff::Timestamp::try_from(at)
            .expect("a moment after 1970")
            .round(
                jiff::TimestampRound::new()
                    .smallest(jiff::Unit::Second)
                    .mode(jiff::RoundMode::Trunc),
            )
            .expect("truncated");
        let moment = SystemTime::try_from(at).expect("a moment after 1970");
        let http = jiff::fmt::rfc2822::DateTimePrinter::new()
            .timestamp_to_rfc9110_string(&at)
            .expect("a moment an HTTP date writes");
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
                modified: Some(http.clone()),
                ..tagged(fixture("tracker.json"), "tracker-1")
            },
        );
        published.publish_osv(directory, moment);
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
        // As NVD writes it: in its own zone.
        let eastern = at.to_zoned_datetime(jiff::tz::TimeZone::fixed(jiff::tz::offset(-5)));
        published.publish(
            "/nvd/nvdcve-2.0-modified.meta",
            Document {
                body: format!(
                    "lastModifiedDate:{}\r\nsize:1\r\nzipSize:1\r\ngzSize:1\r\nsha256:{}\r\n",
                    eastern.strftime("%Y-%m-%dT%H:%M:%S%:z"),
                    "0".repeat(64)
                )
                .into_bytes(),
                ..Document::default()
            },
        );
        // Released `at`: the fixture's one release, written anew.
        let catalogue = String::from_utf8(fixture("kev.json")).expect("the catalogue");
        let released = "\"dateReleased\": \"2026-12-11T20:18:40.5654Z\"";
        assert!(catalogue.contains(released), "the fixture's release");
        let catalogue = catalogue.replace(released, &format!("\"dateReleased\": \"{at}\""));
        published.publish(
            "/kev.json",
            Document {
                body: catalogue.into_bytes(),
                modified: Some(http),
                ..Document::default()
            },
        );
        let day = at.strftime("%Y-%m-%d");
        published.publish(
            "/epss/current.csv.gz",
            Document {
                status: Some(302),
                location: Some(format!("/epss/epss_scores-{day}.csv.gz")),
                ..Document::default()
            },
        );
        let mut scores = String::new();
        flate2::read::GzDecoder::new(fixture("epss.csv.gz").as_slice())
            .read_to_string(&mut scores)
            .expect("the scores");
        let (first, rest) = scores.split_once('\n').expect("a first line");
        let model = first
            .split(',')
            .find(|pair| pair.starts_with("#model_version:"))
            .expect("the model");
        published.publish(
            &format!("/epss/epss_scores-{day}.csv.gz"),
            tagged(
                gzipped(format!("{model},score_date:{at}\n{rest}").as_bytes()),
                "epss-1",
            ),
        );
        published
    }

    /// OSV's archives of the fixtures in `directory`, current at `at`:
    /// Debian's at `/osv/Debian/all.zip`, the crates' at
    /// `/osv/crates.io/all.zip`, each tagged.
    fn publish_osv(&self, directory: &Path, at: SystemTime) {
        for (path, archive, tag) in [
            ("/osv/Debian/all.zip", osv_archive(directory, at), "osv-1"),
            (
                "/osv/crates.io/all.zip",
                crates_archive(directory, at),
                "osv-crates-1",
            ),
        ] {
            self.publish(
                path,
                Document {
                    body: archive,
                    entity_tag: Some(format!("\"{tag}\"")),
                    ..Document::default()
                },
            );
        }
    }

    /// A TAXII 2.1 collection at `collection`, the path of its URL --
    /// `/<api root>/collections/<id>/` -- holding `objects`, each the JSON of
    /// a STIX object, answered to a request that says `authorization` and
    /// accepts TAXII 2.1's media type alone: its indicators, as the request
    /// for them asks (`objects/?match[type]=indicator`), in envelopes of
    /// [`PAGE`] objects each, every page but the last saying there is more
    /// and naming the next by its number (section 3.7). What a page holds
    /// is published as it is: an object of another type, which a server
    /// that filters by type would not send, is left in, so that the reader's
    /// own handling of it is what a test sees.
    pub fn collection(&self, collection: &str, objects: &[String], authorization: &str) {
        self.paged(collection, objects, authorization, Paging::Next);
    }

    /// [`Published::collection`], paged as a server pages that names no
    /// `next` (section 3.7): every page but the last saying there is more
    /// and when its last object was added (`X-TAXII-Date-Added-Last`), the
    /// next page asked after that moment (`added_after`). `circling`: each
    /// page says the same moment, as a server that pages in a circle would.
    pub fn collection_by_date(
        &self,
        collection: &str,
        objects: &[String],
        (authorization, circling): (&str, bool),
    ) {
        let paging = if circling {
            Paging::Circling
        } else {
            Paging::Dated
        };
        self.paged(collection, objects, authorization, paging);
    }

    /// The collection's pages, as `paging` says.
    fn paged(&self, collection: &str, objects: &[String], authorization: &str, paging: Paging) {
        let pages: Vec<&[String]> = if objects.is_empty() {
            vec![&[]]
        } else {
            objects.chunks(PAGE).collect()
        };
        let asked = format!("{collection}objects/?match%5Btype%5D=indicator");
        // When the last object of page `index` was added: a second a page.
        let moment = |index: usize| match paging {
            Paging::Circling => "2026-12-23T00:00:00.000Z".to_owned(),
            Paging::Next | Paging::Dated => {
                format!("2026-12-23T00:{:02}:{:02}.000Z", index / 60, index % 60)
            }
        };
        for (index, page) in pages.iter().enumerate() {
            // A circling server's pages after the first are all asked at
            // one place, which keeps the second: it says there is more.
            if paging == Paging::Circling && index > 1 {
                break;
            }
            let more = index + 1 < pages.len();
            let next = if more && paging == Paging::Next {
                format!(r#", "next": "{}""#, index + 1)
            } else {
                String::new()
            };
            let path = match (index, paging) {
                (0, _) => asked.clone(),
                (_, Paging::Next) => format!("{asked}&next={index}"),
                // Only `:` of a STIX timestamp is no unreserved character.
                (_, Paging::Dated | Paging::Circling) => format!(
                    "{asked}&added_after={}",
                    moment(index - 1).replace(':', "%3A")
                ),
            };
            let headers = if more && paging != Paging::Next {
                vec![("X-TAXII-Date-Added-Last".to_owned(), moment(index))]
            } else {
                Vec::new()
            };
            self.publish(
                &path,
                Document {
                    body: format!(
                        r#"{{"more": {more}{next}, "objects": [{}]}}"#,
                        page.join(",")
                    )
                    .into_bytes(),
                    authorization: Some(SecretString::from(authorization)),
                    media_type: Some(TAXII.to_owned()),
                    headers,
                    ..Document::default()
                },
            );
        }
    }

    /// Publish `document` at `path`, in place of what was there.
    pub fn publish(&self, path: &str, document: Document) {
        self.documents
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(path.to_owned(), document);
    }

    /// What `path` publishes, where it publishes anything.
    #[must_use]
    pub fn document(&self, path: &str) -> Option<Document> {
        self.documents
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(path)
            .cloned()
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

/// OSV's archive of Debian's records as it is published at `at`: the
/// records of the fixtures in `directory`, each a file of `osv-debian/` --
/// every Debian release's, as OSV's one archive of Debian holds them -- and
/// OSV's record of the issue the tracker took up last, modified at `at`, of
/// a package of Debian 13 an image of the fixtures does not hold: a live
/// archive's newest record is hours old, and the fixtures' are of the past.
/// Each file under its name, in the order of the names.
///
/// # Panics
///
/// If the fixtures' records cannot be read.
fn osv_archive(directory: &Path, at: SystemTime) -> Vec<u8> {
    let at = jiff::Timestamp::try_from(at).expect("a moment after 1970");
    let mut files = records(&directory.join("osv-debian"));
    files.push((
        "DEBIAN-CVE-2026-7.json".to_owned(),
        format!(
            concat!(
                r#"{{"id": "DEBIAN-CVE-2026-7", "schema_version": "1.6.0", "modified": "{}", "#,
                r#""details": "Taken up by the tracker last.", "#,
                r#""affected": [{{"package": {{"name": "nginx", "ecosystem": "Debian:13"}}, "#,
                r#""ranges": [{{"type": "ECOSYSTEM", "events": [{{"introduced": "0"}}]}}]}}]}}"#
            ),
            at
        )
        .into_bytes(),
    ));
    files.sort();
    archive(&files)
}

/// OSV's archive of the crates of `crates.io` as it is published at `at`:
/// the records of the fixtures in `directory`, each a file of
/// `osv-crates/` -- RustSec's, GitHub's and OpenSSF's, as OSV's archive
/// held them -- and RustSec's advisory published last, modified at `at`,
/// of a crate an image of the fixtures does not hold. Each file under its
/// name, in the order of the names.
///
/// # Panics
///
/// If the fixtures' records cannot be read.
fn crates_archive(directory: &Path, at: SystemTime) -> Vec<u8> {
    let at = jiff::Timestamp::try_from(at).expect("a moment after 1970");
    let mut files = records(&directory.join("osv-crates"));
    files.push((
        "RUSTSEC-2026-9999.json".to_owned(),
        format!(
            concat!(
                r#"{{"id": "RUSTSEC-2026-9999", "schema_version": "1.7.3", "modified": "{}", "#,
                r#""summary": "Published by RustSec last.", "#,
                r#""affected": [{{"package": {{"name": "unheld", "ecosystem": "crates.io"}}, "#,
                r#""ranges": [{{"type": "SEMVER", "events": [{{"introduced": "0.0.0-0"}}]}}]}}]}}"#
            ),
            at
        )
        .into_bytes(),
    ));
    files.sort();
    archive(&files)
}

/// Every file of `directory`, by its name, and its bytes.
///
/// # Panics
///
/// If the directory or a file of it cannot be read.
fn records(directory: &Path) -> Vec<(String, Vec<u8>)> {
    std::fs::read_dir(directory)
        .expect("the fixture's records")
        .map(|entry| {
            let path = entry.expect("a record").path();
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .expect("a record's name")
                .to_owned();
            (name, std::fs::read(&path).expect("a record"))
        })
        .collect()
}

/// A ZIP archive of `files`, as OSV's publisher writes one, by atomos's
/// own writer (decision 0135): each file deflated, and every second one
/// stored, so that a reader meets both.
///
/// # Panics
///
/// If the writer refuses a file: a name ZIP cannot hold.
#[must_use]
pub fn archive(files: &[(String, Vec<u8>)]) -> Vec<u8> {
    use atomos_archive::zip::{Header, Method, Writer};
    let mut writer = Writer::new(std::io::Cursor::new(Vec::new())).expect("a writer");
    for (index, (name, bytes)) in files.iter().enumerate() {
        let method = if index % 2 == 0 {
            Method::Deflated
        } else {
            Method::Stored
        };
        let size = u64::try_from(bytes.len()).expect("a file's size");
        writer
            .put(
                &Header {
                    method,
                    ..Header::file(name)
                },
                &mut bytes.as_slice(),
                size,
            )
            .expect("written");
    }
    writer.finish().expect("finished").into_inner()
}

/// `bytes`, gzip-compressed.
fn gzipped(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    encoder.write_all(bytes).expect("compressed");
    encoder.finish().expect("compressed")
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
    connections: impl IntoIterator<Item = Result<TcpStream, std::io::Error>>,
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
            let Ok(mut tls) = server.accept(Uninterrupted::new(stream, Timeout::Answer.duration()))
            else {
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
                headers: request.headers,
                status,
                resumed: tls.resumed(),
            });
            let _ = tls.write_all(&answer);
            tls.close();
        },
        pause,
        |_, line| {
            note(Heard {
                path: line.to_owned(),
                conditional: false,
                headers: Vec::new(),
                status: 0,
                resumed: false,
            });
        },
    );
}

/// A request's path, what it asks of its document's form, the
/// validators it names, and its headers as [`Heard`] keeps them.
struct Request {
    path: String,
    gzip: bool,
    validators: Option<(Option<String>, Option<String>)>,
    authorization: Option<String>,
    accept: Option<String>,
    headers: Vec<(String, String)>,
}

/// The request `stream` brings, its head read to its end.
fn request(stream: &mut impl Read) -> Option<Request> {
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    let path = line.split_whitespace().nth(1)?.to_owned();
    let (mut gzip, mut tag, mut modified) = (false, None, None);
    let (mut authorization, mut accept) = (None, None);
    let mut headers = Vec::new();
    loop {
        let mut header = String::new();
        if reader.read_line(&mut header).ok()? == 0 || header.trim().is_empty() {
            break;
        }
        let Some((name, value)) = header.split_once(':') else {
            continue;
        };
        let value = value.trim().to_owned();
        let secret = name.eq_ignore_ascii_case("authorization");
        headers.push((
            name.to_owned(),
            if secret { String::new() } else { value.clone() },
        ));
        match name.to_ascii_lowercase().as_str() {
            "accept-encoding" => gzip = value.contains("gzip"),
            "if-none-match" => tag = Some(value),
            "if-modified-since" => modified = Some(value),
            "authorization" => authorization = Some(value),
            "accept" => accept = Some(value),
            _ => {}
        }
    }
    let validators = (tag.is_some() || modified.is_some()).then_some((tag, modified));
    Some(Request {
        path,
        gzip,
        validators,
        authorization,
        accept,
        headers,
    })
}

/// What `request` is answered with, of `published`: its status, and the
/// answer as it goes on the wire, the connection closed after it.
fn answered(request: &Request, published: Option<&Document>) -> (u16, Vec<u8>) {
    let Some(document) = published else {
        return (404, wire(404, &[], b""));
    };
    if let Some(status) = document.status {
        let headers: Vec<(&str, &str)> = document
            .location
            .iter()
            .map(|location| ("Location", location.as_str()))
            .chain(
                document
                    .retry_after
                    .iter()
                    .map(|after| ("Retry-After", after.as_str())),
            )
            .collect();
        return (status, wire(status, &headers, b""));
    }
    if document
        .authorization
        .as_ref()
        .is_some_and(|wanted| request.authorization.as_deref() != Some(wanted.expose_secret()))
    {
        return (
            401,
            wire(401, &[("WWW-Authenticate", "Basic realm=\"taxii\"")], b""),
        );
    }
    if let Some(media_type) = &document.media_type
        && request.accept.as_ref() != Some(media_type)
    {
        return (406, wire(406, &[], b""));
    }
    let mut headers: Vec<(&str, &str)> = document
        .headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    if let Some(media_type) = &document.media_type {
        headers.push(("Content-Type", media_type.as_str()));
    }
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

    use atomos_cryptography::tls::{Client, Server, Uninterrupted};

    use super::{Document, Published, Request, answered, request, serving};
    use crate::timeout::Timeout;

    fn asked(gzip: bool, tag: Option<&str>, modified: Option<&str>) -> Request {
        Request {
            path: "/a".to_owned(),
            gzip,
            validators: (tag.is_some() || modified.is_some())
                .then(|| (tag.map(str::to_owned), modified.map(str::to_owned))),
            authorization: None,
            accept: None,
            headers: Vec::new(),
        }
    }

    #[test]
    fn a_collection_s_page_asks_its_credentials_and_media_type_and_says_its_type() {
        let page = Document {
            body: b"{}".to_vec(),
            authorization: Some(atomos_secret::SecretString::from("Basic YTpi")),
            media_type: Some(super::TAXII.to_owned()),
            ..Document::default()
        };
        let mut request = asked(false, None, None);
        assert_eq!(answered(&request, Some(&page)).0, 401);
        request.authorization = Some("Basic YTpi".to_owned());
        assert_eq!(answered(&request, Some(&page)).0, 406);
        request.accept = Some("application/json".to_owned());
        assert_eq!(answered(&request, Some(&page)).0, 406);
        request.accept = Some(super::TAXII.to_owned());
        let (status, wire) = answered(&request, Some(&page));
        assert_eq!(status, 200);
        assert!(
            String::from_utf8_lossy(&wire)
                .contains("Content-Type: application/taxii+json;version=2.1\r\n")
        );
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
            .connect(
                "localhost",
                Uninterrupted::new(stream, Timeout::Answer.duration()),
            )
            .expect("a handshake");
        tls.get_mut()
            .get_ref()
            .shutdown(std::net::Shutdown::Write)
            .expect("its half closed");
        let _ = tls.read_to_end(&mut Vec::new());
        assert_eq!(published.heard(), [], "no request, nothing heard");
    }

    #[test]
    fn a_requests_head_is_read_for_its_path_encoding_validators_and_headers() {
        let read = request(
            &mut &b"GET /feed HTTP/1.1\r\nHost: x\r\nno colon\r\nAccept-Encoding: gzip\r\n\
                    If-None-Match: \"1\"\r\n\r\n"[..],
        )
        .expect("a request");
        assert_eq!(read.path, "/feed");
        assert!(read.gzip);
        assert_eq!(read.validators, Some((Some("\"1\"".to_owned()), None)));
        let named = |pairs: &[(&str, &str)]| {
            pairs
                .iter()
                .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            read.headers,
            named(&[
                ("Host", "x"),
                ("Accept-Encoding", "gzip"),
                ("If-None-Match", "\"1\"")
            ])
        );
        let credentialed =
            request(&mut &b"GET /\r\nauthorization: Basic YTpi\r\n\r\n"[..]).expect("a request");
        assert_eq!(credentialed.authorization.as_deref(), Some("Basic YTpi"));
        assert_eq!(credentialed.headers, named(&[("authorization", "")]));
        let plain = request(&mut &b"GET /\r\nIf-Modified-Since: d\r\n"[..]).expect("a request");
        assert_eq!(plain.validators, Some((None, Some("d".to_owned()))));
        assert!(request(&mut &b"GET\r\n"[..]).is_none());
    }
}
