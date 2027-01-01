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
//! connection and one connection at a time, as a feed's publisher behind a
//! queue answers them, served by the harness's one server ([`crate::http`])
//! over TLS; it stops when it is dropped.

use std::collections::BTreeMap;
use std::io::{Read, Write as _};
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use atomos_archive_decoder::{Bounds, Decoder, PRESET_MEMORY};
use atomos_archive_encoder::{Encoder, Encoding};
use atomos_archive_methods::Gzip;
use atomos_cryptography::tls::Server;
use atomos_http::coding::{self, Coding};
use atomos_secret::SecretString;

use crate::http::{self, Answer, Asked, Cut, Greeting, Origin, Record, Settings};

/// One request per connection, as a feed's fetch makes it, and one
/// connection at a time, so that a client holding one holds every fetch
/// after it; a body is none of a fetch's, and read only to be passed over.
const SETTINGS: Settings = Settings {
    at_once: 1,
    ..Settings::closing("the publisher")
};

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
    /// The bytes a second an answer of 200 sends its body at, where it is
    /// paced: a publisher slower than its client, which its client's own
    /// bound of time ends.
    pub pace: Option<usize>,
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

/// Where [`Published::feeds`] publishes Google's release dashboard: the
/// path the scan's `Addresses::chromiumdash` names, on the publisher.
pub const CHROMIUMDASH: &str = "/chromiumdash";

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
    pem: String,
    server: http::Server<Publisher>,
}

/// What a publisher answers from: its TLS, and the documents of each path.
#[derive(Debug)]
struct Publisher {
    tls: Arc<Server>,
    documents: Mutex<BTreeMap<String, Document>>,
}

impl Origin for Publisher {
    fn greeting(&self) -> Greeting {
        Greeting::Tls(Arc::clone(&self.tls))
    }

    fn answer(&self, asked: &Asked<'_>) -> Answer {
        let request = request(asked.request());
        let published = self
            .documents
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&request.path)
            .cloned();
        answered(&request, published.as_ref())
    }
}

impl Published {
    /// A publisher of nothing yet, on a port of the loopback.
    ///
    /// # Panics
    ///
    /// If no port, key or certificate can be had.
    #[must_use]
    pub fn start() -> Self {
        let tls = Server::self_certified("localhost").expect("a server of the policy's");
        let pem = tls.certificate().to_owned();
        let publisher = Publisher {
            tls: Arc::new(tls),
            documents: Mutex::default(),
        };
        Self {
            pem,
            server: http::Server::start(publisher, SETTINGS),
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
    /// OSV's archive of Go's modules at `/osv/Go/all.zip`, alike;
    /// NVD's feed of each of
    /// [`YEARS`] and its `.meta` under `/nvd/`, and the `.meta` of its feed
    /// of recent changes, last modified `at`; CISA's catalogue at
    /// `/kev.json`, released `at`, dated and untagged; FIRST's current scores
    /// at `/epss/current.csv.gz`, a redirect to the day's, scored `at`;
    /// Google's listing of Chromium's Stable releases for Linux at
    /// [`CHROMIUMDASH`]'s `fetch_releases`, untagged, as Google serves it,
    /// each release moved by the same whole days, so that the newest came
    /// out the day before `at`'s, at the time of day it came out. Every
    /// other is tagged.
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
        // A fixture of a few hundred bytes: a mebibyte is past it.
        let bounds = Bounds {
            expanded_bytes: 1 << 20,
            memory_bytes: PRESET_MEMORY,
        };
        Decoder::new(Gzip::default(), fixture("epss.csv.gz").as_slice(), bounds)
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
        published.publish_releases(directory, at);
        published
    }

    /// Google's listing of Chromium's releases in `directory`, current at
    /// `at` ([`releases_moved`]), where the scan asks for it under
    /// [`CHROMIUMDASH`].
    fn publish_releases(&self, directory: &Path, at: jiff::Timestamp) {
        let listed = std::fs::read(directory.join("chromium-releases.json")).expect("a fixture");
        self.publish(
            &atomos_intake::chromiumdash::address(
                CHROMIUMDASH,
                atomos_intake::chromiumdash::STABLE_LINUX,
            ),
            Document {
                body: releases_moved(&listed, at),
                ..Document::default()
            },
        );
    }

    /// OSV's archives of the fixtures in `directory`, current at `at`:
    /// Debian's at `/osv/Debian/all.zip`, the crates' at
    /// `/osv/crates.io/all.zip`, Go's modules' at `/osv/Go/all.zip`, each
    /// tagged.
    fn publish_osv(&self, directory: &Path, at: SystemTime) {
        for (path, archive, tag) in [
            ("/osv/Debian/all.zip", osv_archive(directory, at), "osv-1"),
            (
                "/osv/crates.io/all.zip",
                crates_archive(directory, at),
                "osv-crates-1",
            ),
            ("/osv/Go/all.zip", go_archive(directory, at), "osv-go-1"),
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
        self.server
            .origin()
            .documents
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(path.to_owned(), document);
    }

    /// What `path` publishes, where it publishes anything.
    #[must_use]
    pub fn document(&self, path: &str) -> Option<Document> {
        self.server
            .origin()
            .documents
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(path)
            .cloned()
    }

    /// The address of `path`: `https://localhost:<port><path>`.
    #[must_use]
    pub fn url(&self, path: &str) -> String {
        format!("https://localhost:{}{path}", self.server.address().port())
    }

    /// The certificate a client is to trust, alone, as PEM.
    #[must_use]
    pub fn pem(&self) -> &str {
        &self.pem
    }

    /// Every request heard so far, in the order it was, after each
    /// connection that could not be accepted.
    #[must_use]
    pub fn heard(&self) -> Vec<Heard> {
        self.server.record(heard)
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

/// OSV's archive of Go's modules as it is published at `at`: the records
/// of the fixtures in `directory`, each a file of `osv-go/` -- planted in
/// the form of Go's vulnerability database's, as OSV's archive holds them --
/// and the record Go published last, modified at `at`, of a module an image
/// of the fixtures does not hold. Each file under its name, in the order of
/// the names.
///
/// # Panics
///
/// If the fixtures' records cannot be read.
fn go_archive(directory: &Path, at: SystemTime) -> Vec<u8> {
    let at = jiff::Timestamp::try_from(at).expect("a moment after 1970");
    let mut files = records(&directory.join("osv-go"));
    files.push((
        "GO-2026-9999.json".to_owned(),
        format!(
            concat!(
                r#"{{"id": "GO-2026-9999", "schema_version": "1.3.1", "modified": "{}", "#,
                r#""summary": "Published by Go last.", "#,
                r#""affected": [{{"package": {{"name": "example.com/unheld", "ecosystem": "Go"}}, "#,
                r#""ranges": [{{"type": "SEMVER", "events": [{{"introduced": "0"}}]}}]}}]}}"#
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

/// How many CVEs [`nvd_year`] holds where a test reads NVD's largest year:
/// some three hundred megabytes of JSON, half the real largest, which holds
/// fewer CVEs with more of each said.
pub const LARGEST_YEAR: u32 = 120_000;

/// How many records [`osv_whole`] holds where a test reads OSV's whole
/// archive of Debian: about as many as the real one.
pub const WHOLE_ARCHIVE: u32 = 50_000;

/// NVD's feed of a year of `count` CVEs, each said at some length as NVD
/// writes them and assessed by CVSS 3.1, gzip-packed: what the scan's
/// reader of its feeds is traced on and read by at the size of the real
/// feed (`atomos-scan`'s and `atomos-cli`'s tests, one document both).
///
/// # Panics
///
/// If the encoder fails.
#[must_use]
pub fn nvd_year(count: u32) -> Vec<u8> {
    use std::fmt::Write as _;
    let said = "a description of the kind NVD writes at length. ".repeat(48);
    let mut text = format!(
        "{{\"resultsPerPage\": {count}, \"startIndex\": 0, \"totalResults\": {count}, \
         \"format\": \"NVD_CVE\", \"version\": \"2.0\", \
         \"timestamp\": \"2026-12-10T03:04:12.000\", \"vulnerabilities\": ["
    );
    for at in 0..count {
        if at > 0 {
            text.push(',');
        }
        let _ = write!(
            text,
            "{{\"cve\": {{\"id\": \"CVE-2026-{at}\", \"vulnStatus\": \"Analyzed\", \
             \"descriptions\": [{{\"lang\": \"en\", \"value\": \"{said}\"}}], \
             \"metrics\": {{\"cvssMetricV31\": [{{\"source\": \"nvd@nist.gov\", \
             \"type\": \"Primary\", \"cvssData\": {{\"version\": \"3.1\", \
             \"vectorString\": \"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H\", \
             \"baseScore\": 9.8}}}}]}}}}}}"
        );
    }
    text.push_str("]}");
    let mut encoder = Encoder::new(Encoding::Gzip(Gzip(1)), Vec::new()).expect("an encoder");
    encoder.write_all(text.as_bytes()).expect("compressed");
    encoder.finish().expect("compressed")
}

/// OSV's archive of Debian of `count` records of the fixtures' form, each
/// of `openssh` in `Debian:13` ([`archive`]): the reader's work at the
/// size of OSV's real archive, as [`nvd_year`] is NVD's.
#[must_use]
pub fn osv_whole(count: u32) -> Vec<u8> {
    let records: Vec<(String, Vec<u8>)> = (0..count)
        .map(|at| {
            let record = format!(
                "{{\"affected\": [{{\"package\": {{\"ecosystem\": \"Debian:13\", \
                 \"name\": \"openssh\"}}, \"ranges\": [{{\"events\": [{{\"introduced\": \
                 \"0\"}}, {{\"fixed\": \"1:9.7p1-{at}\"}}], \"type\": \"ECOSYSTEM\"}}]}}], \
                 \"details\": \"A record of OSV's whole archive.\", \
                 \"id\": \"DEBIAN-CVE-2026-{at}\", \"modified\": \"2026-12-01T00:00:00Z\", \
                 \"schema_version\": \"1.6.0\", \"upstream\": [\"CVE-2026-{at}\"]}}"
            );
            (format!("DEBIAN-CVE-2026-{at}.json"), record.into_bytes())
        })
        .collect();
    archive(&records)
}

/// `bytes`, gzip-compressed.
fn gzipped(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = Encoder::new(Encoding::Gzip(Gzip(9)), Vec::new()).expect("an encoder");
    encoder.write_all(bytes).expect("compressed");
    encoder.finish().expect("compressed")
}

/// What `record` holds heard: each connection that could not be accepted
/// first, heard with status 0, its path what the journal would say of it;
/// then every request, in the order it was.
fn heard(record: &Record) -> Vec<Heard> {
    let unaccepted = record.unaccepted.iter().map(|line| Heard {
        path: line.clone(),
        conditional: false,
        headers: Vec::new(),
        status: 0,
        resumed: false,
    });
    let asked = record.exchanges.iter().map(|exchange| {
        let request = request(&exchange.request);
        Heard {
            path: request.path,
            conditional: request.validators.is_some(),
            headers: request.headers,
            status: exchange.status,
            resumed: exchange.resumed,
        }
    });
    unaccepted.chain(asked).collect()
}

/// A request's path, what it asks of its document's form, the
/// validators it names, and its headers as [`Heard`] keeps them.
#[derive(Debug, Clone)]
struct Request {
    path: String,
    gzip: bool,
    validators: Option<(Option<String>, Option<String>)>,
    authorization: Option<SecretString>,
    accept: Option<String>,
    headers: Vec<(String, String)>,
}

/// What the publisher reads of `head`: its path, whether it takes gzip, the
/// validators it names, `If-None-Match` and `If-Modified-Since`, what it
/// says of its credentials and the media type it accepts, and its headers
/// -- `Authorization`'s value withheld, empty.
fn request(head: &atomos_http::Request) -> Request {
    let text = |name| head.fields().text(name).map(str::to_owned);
    let (tag, modified) = (text("If-None-Match"), text("If-Modified-Since"));
    Request {
        path: head.target().to_owned(),
        gzip: takes_gzip(head.fields()),
        validators: (tag.is_some() || modified.is_some()).then_some((tag, modified)),
        authorization: head.fields().text("Authorization").map(SecretString::from),
        accept: text("Accept"),
        headers: head
            .fields()
            .iter()
            .map(|field| {
                let value = if field.named("Authorization") {
                    String::new()
                } else {
                    String::from_utf8_lossy(field.value()).into_owned()
                };
                (field.name().to_owned(), value)
            })
            .collect(),
    }
}

/// Whether a request with `fields` takes gzip, as a server that codes
/// only where asked reads it: its `Accept-Encoding` stated, read by
/// atomos-http's one table, and gzip's weight in it above 0 -- `gzip;q=0`
/// and `identity` refuse it (RFC 9110 section 12.5.3).
fn takes_gzip(fields: &atomos_http::Fields) -> bool {
    fields.count(coding::ACCEPT_ENCODING) > 0
        && coding::Acceptance::read(fields.all(coding::ACCEPT_ENCODING))
            .is_ok_and(|acceptance| acceptance.quality(Coding::Gzip) > 0)
}

/// What `request` is answered with, of `published`: 404 where nothing is
/// published at its path, the status it was published with, `304 Not
/// Modified` where a validator it names is the document's, 401 or 406 where
/// it lacks the credentials or the media type the document asks, or the
/// document -- of its media type and with its headers, gzip-encoded where
/// the request takes it and the document has that form, sent at its pace
/// where it has one, and cut short halfway through its body where it is to
/// be.
fn answered(request: &Request, published: Option<&Document>) -> Answer {
    let Some(document) = published else {
        return worded(404, &[], Vec::new());
    };
    if let Some(status) = document.status {
        let fields: Vec<(&str, &str)> = document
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
        return worded(status, &fields, Vec::new());
    }
    if document.authorization.as_ref().is_some_and(|wanted| {
        !request
            .authorization
            .as_ref()
            .is_some_and(|given| atomos_cryptography::secret::equal_held(given, wanted))
    }) {
        return worded(
            401,
            &[("WWW-Authenticate", "Basic realm=\"taxii\"")],
            Vec::new(),
        );
    }
    if let Some(media_type) = &document.media_type
        && request.accept.as_ref() != Some(media_type)
    {
        return worded(406, &[], Vec::new());
    }
    let mut fields: Vec<(&str, &str)> = document
        .headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    if let Some(media_type) = &document.media_type {
        fields.push(("Content-Type", media_type.as_str()));
    }
    if let Some(tag) = &document.entity_tag {
        fields.push(("ETag", tag.as_str()));
    }
    if let Some(modified) = &document.modified {
        fields.push(("Last-Modified", modified.as_str()));
    }
    let unchanged = request.validators.as_ref().is_some_and(|(tag, modified)| {
        (tag.is_some() && *tag == document.entity_tag)
            || (modified.is_some() && *modified == document.modified)
    });
    if unchanged {
        return worded(304, &fields, Vec::new());
    }
    let body = match (&document.gzip, request.gzip) {
        (Some(gzip), true) => {
            fields.push(("Content-Encoding", "gzip"));
            gzip
        }
        _ => &document.body,
    };
    let mut answer = worded(200, &fields, body.clone());
    if let Some(pace) = document.pace {
        answer = answer.paced(pace);
    }
    if document.cut {
        answer.cut_after(body.len() - body.len() / 2, Cut::Closed)
    } else {
        answer
    }
}

/// An answer of `status`, `fields` and `body`.
fn worded(status: u16, fields: &[(&str, &str)], body: Vec<u8>) -> Answer {
    fields
        .iter()
        .fold(Answer::new(status), |answer, (name, value)| {
            answer.with(name, value)
        })
        .with_body(body)
}

/// Google's listing `listed`, each release's `time` -- milliseconds since
/// the epoch, written `"time":<digits>` as Google writes it -- moved by the
/// same whole days, so that the newest came out on the day before `at`'s,
/// in UTC, at the time of day it came out: the days between releases, and
/// their times of day, as Google listed them, and every release of the
/// past. Nothing else of the listing changes.
///
/// # Panics
///
/// If `listed` is no text, or names no release's time.
fn releases_moved(listed: &[u8], at: jiff::Timestamp) -> Vec<u8> {
    // The milliseconds of a whole day the times move by.
    const DAY: i64 = 86_400_000;
    const TIME: &str = "\"time\":";
    let text = std::str::from_utf8(listed).expect("a listing of text");
    let mut parts = text.split(TIME);
    let first = parts.next().unwrap_or_default();
    let timed: Vec<(i64, &str)> = parts
        .map(|part| {
            let digits = part.bytes().take_while(u8::is_ascii_digit).count();
            (part[..digits].parse().expect("a time"), &part[digits..])
        })
        .collect();
    let newest = timed
        .iter()
        .map(|(time, _)| *time)
        .max()
        .expect("a release");
    // The days between, jiff's calendar's (decision 0107): the date in UTC
    // the newest release came out on, and the day before `at`'s.
    let date = |moment: jiff::Timestamp| jiff::tz::Offset::UTC.to_datetime(moment).date();
    let newest = jiff::Timestamp::from_millisecond(newest).expect("a release's time jiff holds");
    let yesterday = date(at).yesterday().expect("a day before the one asked at");
    let days = (yesterday - date(newest)).get_days();
    let moved = i64::from(days) * DAY;
    let mut written = first.to_owned();
    for (time, rest) in timed {
        written.push_str(TIME);
        written.push_str(&(time + moved).to_string());
        written.push_str(rest);
    }
    written.into_bytes()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::{Read as _, Write as _};
    use std::sync::atomic::AtomicBool;
    use std::sync::{Arc, Mutex};

    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    use atomos_cryptography::tls::{Client, Server, Uninterrupted};
    use atomos_http::{Head as _, Limits};
    use atomos_secret::SecretString;

    use super::{
        Bounds, Decoder, Document, Gzip, PRESET_MEMORY, Published, Publisher, Request, SETTINGS,
        answered, archive, heard, nvd_year, osv_whole, request,
    };
    use crate::http::Serving;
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

    /// The head `bytes` hold, read as the server reads one.
    fn head(bytes: &[u8]) -> atomos_http::Request {
        atomos_http::Request::read(bytes, &Limits::STANDARD)
            .expect("a head that reads")
            .expect("whole")
            .head
    }

    /// Verifies: REQ-SCAN-150. The publisher's listing is current at the
    /// moment it publishes, its releases as Google listed them -- the days
    /// between and each release's time of day kept. Technique: boundary.
    /// Oracle: specification, the moments by hand.
    #[test]
    fn google_s_listing_is_moved_by_whole_days_to_end_the_day_before() {
        let at = jiff::Timestamp::from_second(1_798_416_000 + 3_600).expect("2026-12-28T01:00Z");
        let moved = super::releases_moved(
            br#"[{"time":1797536254705,"version":"2"},{"time":1797371115040,"version":"1"}]"#,
            at,
        );
        // 2026-12-17T19:37:34.705Z ten days on: 2026-12-27, the day before.
        assert_eq!(
            String::from_utf8(moved).expect("text"),
            r#"[{"time":1798400254705,"version":"2"},{"time":1798235115040,"version":"1"}]"#
        );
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
        assert_eq!(answered(&request, Some(&page)).status(), 401);
        request.authorization = Some(atomos_secret::SecretString::from("Basic YTpi"));
        assert_eq!(answered(&request, Some(&page)).status(), 406);
        request.accept = Some("application/json".to_owned());
        assert_eq!(answered(&request, Some(&page)).status(), 406);
        request.accept = Some(super::TAXII.to_owned());
        let answer = answered(&request, Some(&page));
        assert_eq!(answer.status(), 200);
        assert!(
            String::from_utf8_lossy(&answer.written(true))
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
        assert_eq!(answered(&asked(false, None, None), None).status(), 404);
        let answer = answered(&asked(false, None, None), Some(&document));
        assert_eq!(answer.status(), 200);
        let wire = answer.written(true);
        assert!(wire.ends_with(b"\r\n\r\nplain"));
        assert!(String::from_utf8_lossy(&wire).contains("ETag: \"1\"\r\n"));
        let wire = answered(&asked(true, None, None), Some(&document)).written(true);
        assert!(wire.ends_with(b"packed"));
        assert!(String::from_utf8_lossy(&wire).contains("Content-Encoding: gzip"));
        assert_eq!(
            answered(&asked(true, Some("\"1\""), None), Some(&document)).status(),
            304
        );
        assert_eq!(
            answered(
                &asked(false, None, Some("Sun, 13 Dec 2026 21:04:24 GMT")),
                Some(&document)
            )
            .status(),
            304
        );
        assert_eq!(
            answered(&asked(false, Some("\"2\""), None), Some(&document)).status(),
            200
        );
        let cut = Document {
            cut: true,
            ..document.clone()
        };
        let answer = answered(&asked(false, None, None), Some(&cut));
        assert_eq!(answer.status(), 200);
        let wire = answer.written(true);
        assert!(String::from_utf8_lossy(&wire).contains("Content-Length: 5\r\n"));
        assert!(
            wire.ends_with(b"\r\n\r\npla"),
            "half of it, the length said whole"
        );
        // Paced, it is the same answer, sent at its pace.
        let paced = Document {
            pace: Some(3),
            ..document.clone()
        };
        assert_eq!(
            answered(&asked(false, None, None), Some(&paced)),
            answered(&asked(false, None, None), Some(&document)).paced(3)
        );
        let moved = Document {
            status: Some(302),
            location: Some("/b".to_owned()),
            retry_after: Some("60".to_owned()),
            ..Document::default()
        };
        let answer = answered(&asked(false, None, None), Some(&moved));
        assert_eq!(answer.status(), 302);
        let wire = String::from_utf8_lossy(&answer.written(true)).into_owned();
        assert!(wire.contains("Location: /b\r\n"), "{wire}");
        assert!(wire.contains("Retry-After: 60\r\n"), "{wire}");
    }

    #[test]
    fn a_connection_that_could_not_be_accepted_is_waited_out_and_heard() {
        let publisher = Publisher {
            tls: Arc::new(Server::self_certified("localhost").expect("a server")),
            documents: Mutex::new(BTreeMap::new()),
        };
        let serving = Serving::new(publisher, SETTINGS);
        let mut paused = Vec::new();
        serving.accepting(
            [Err(std::io::Error::other("no descriptors left"))],
            &AtomicBool::new(false),
            |waited| paused.push(waited),
        );
        assert_eq!(paused.len(), 1);
        let heard = serving.record(heard);
        assert_eq!(heard.len(), 1);
        assert_eq!(heard[0].status, 0);
        assert!(heard[0].path.contains("the publisher"), "{}", heard[0].path);
    }

    #[test]
    fn osv_s_archive_of_go_holds_the_fixtures_records_and_the_one_go_published_last() {
        // Requirement: a live publisher's content is current -- OSV's
        // archive of Go holds the fixtures' records and the record Go
        // published last, modified at the moment published -- beside the
        // archives of Debian and of `crates.io`, each tagged (roadmap
        // M4.82). Technique: example, one record of the fixtures'. Oracle:
        // the record written by hand, and the archive of both by their
        // names.
        let directory = tempfile::tempdir().expect("a directory");
        for kept in ["osv-debian", "osv-crates", "osv-go"] {
            std::fs::create_dir(directory.path().join(kept)).expect("made");
        }
        let record = br#"{"id": "GO-2026-0001", "modified": "2026-01-01T00:00:00Z"}"#;
        std::fs::write(directory.path().join("osv-go/GO-2026-0001.json"), record).expect("written");
        let at = std::time::SystemTime::try_from(
            "2026-12-30T21:04:25Z"
                .parse::<jiff::Timestamp>()
                .expect("a moment"),
        )
        .expect("a moment after 1970");
        let published = Published::start();
        published.publish_osv(directory.path(), at);
        let last = concat!(
            r#"{"id": "GO-2026-9999", "schema_version": "1.3.1", "#,
            r#""modified": "2026-12-30T21:04:25Z", "summary": "Published by Go last.", "#,
            r#""affected": [{"package": {"name": "example.com/unheld", "ecosystem": "Go"}, "#,
            r#""ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}]}]}]}"#
        );
        let go = published.document("/osv/Go/all.zip").expect("published");
        assert_eq!(
            go.body,
            archive(&[
                ("GO-2026-0001.json".to_owned(), record.to_vec()),
                ("GO-2026-9999.json".to_owned(), last.as_bytes().to_vec()),
            ])
        );
        assert_eq!(go.entity_tag.as_deref(), Some("\"osv-go-1\""));
        for (path, tag) in [
            ("/osv/Debian/all.zip", "\"osv-1\""),
            ("/osv/crates.io/all.zip", "\"osv-crates-1\""),
        ] {
            let other = published.document(path).expect("published");
            assert_eq!(other.entity_tag.as_deref(), Some(tag));
        }
    }

    #[test]
    fn a_connection_that_never_asks_is_closed_and_not_heard() {
        let published = Published::start();
        let port = published.server.address().port();
        // No TLS at all: the handshake fails.
        let mut plain = std::net::TcpStream::connect(("127.0.0.1", port)).expect("a port");
        plain
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .expect("written");
        let _ = plain.read_to_end(&mut Vec::new());
        // TLS, and nothing asked: the client's half closed, and its end
        // waited for, the publisher's.
        let client = Client::trusting_only(
            published.pem().as_bytes(),
            atomos_cryptography::tls::revocation::Authority::Project,
            Checked::Not(Unchecked::TestAuthority),
        )
        .expect("a client");
        let stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("a port");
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
        let read = request(&head(
            b"GET /feed HTTP/1.1\r\nHost: x\r\nAccept-Encoding: gzip\r\n\
              If-None-Match: \"1\"\r\n\r\n",
        ));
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
        let credentialed = request(&head(
            b"GET / HTTP/1.1\r\nauthorization: Basic YTpi\r\n\r\n",
        ));
        assert_eq!(
            credentialed
                .authorization
                .as_ref()
                .map(SecretString::expose_secret),
            Some("Basic YTpi")
        );
        assert_eq!(credentialed.headers, named(&[("authorization", "")]));
        // gzip refused by its weight, by `identity` alone, or by a field
        // that does not read; taken by `*` and among others.
        for (said, gzip) in [
            ("gzip;q=0", false),
            ("identity", false),
            ("gzip;q=2", false),
            ("*", true),
            ("zstd, GZIP;q=0.5", true),
        ] {
            let asked = format!("GET / HTTP/1.1\r\nAccept-Encoding: {said}\r\n\r\n");
            assert_eq!(request(&head(asked.as_bytes())).gzip, gzip, "{said}");
        }
        let plain = request(&head(b"GET / HTTP/1.1\r\nIf-Modified-Since: d\r\n\r\n"));
        assert_eq!(plain.validators, Some((None, Some("d".to_owned()))));
        assert!(!plain.gzip);
        let bare = request(&head(b"GET / HTTP/1.1\r\n\r\n"));
        assert_eq!(bare.validators, None);
        assert!(bare.authorization.is_none(), "no credentials said");
        assert_eq!(bare.accept, None);
        let taxii = request(&head(
            b"GET / HTTP/1.1\r\nAuthorization: Basic YTpi\r\nAccept: application/taxii+json;version=2.1\r\n\r\n",
        ));
        assert_eq!(
            taxii
                .authorization
                .as_ref()
                .map(atomos_secret::SecretString::expose_secret),
            Some("Basic YTpi")
        );
        assert_eq!(taxii.accept.as_deref(), Some(super::TAXII));
    }

    /// NVD's year and OSV's whole archive the scan's reader is traced and
    /// read on, one document for every crate that reads it: as many CVEs
    /// and records as asked, each of its own name.
    #[test]
    fn the_largest_feeds_hold_as_many_as_asked() {
        let mut text = String::new();
        let bounds = Bounds {
            expanded_bytes: 1 << 20,
            memory_bytes: PRESET_MEMORY,
        };
        Decoder::new(Gzip::default(), nvd_year(3).as_slice(), bounds)
            .read_to_string(&mut text)
            .expect("NVD's year");
        assert_eq!(text.matches("\"cve\": {").count(), 3);
        assert!(text.contains("\"totalResults\": 3"), "{text}");
        assert!(text.contains("\"id\": \"CVE-2026-2\""), "{text}");
        let archive = osv_whole(4);
        for at in 0..4 {
            let name = format!("DEBIAN-CVE-2026-{at}.json");
            assert!(
                archive
                    .windows(name.len())
                    .any(|window| window == name.as_bytes()),
                "{name}"
            );
        }
    }
}
