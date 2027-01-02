// SPDX-License-Identifier: Apache-2.0

//! Fetching the feeds, keeping them, and taking them again.
//!
//! **Fetched live**, always but to reproduce a report (round 16: the
//! sources are fetched live, no offline database is kept): each feed from
//! its publisher, over the one HTTPS client of the scan's policy
//! ([`atomos_http_agent::policy::SCAN`]), which reaches the publishers it names
//! alone, asked whether it changed since it was last fetched -- by its
//! entity tag and its date -- so that an unchanged feed costs a question and
//! not a download. NVD's feed is held to the size and SHA-256 its `.meta` file
//! says before it is taken; a feed and its `.meta` that disagree are asked
//! for once more, since NVD may have changed both between the two
//! requests. Every wait is bounded: half a minute to connect, a quarter of
//! an hour for a feed of hundreds of megabytes to arrive.
//!
//! **Kept** in a store of the cache (`atomos-cache`), under the SHA-256
//! the scan takes of its document as its publisher sent it -- JSON sent as
//! it is gzip-packed, anything else as it came -- written as it arrives,
//! never held whole in memory; no name in the store comes from anything a
//! reader says. **Read** by the feeds' reader alone ([`crate::confined`],
//! decision 0139 as amended 2027-01-01): the scan hands it the file a
//! document is kept in and never reads a byte of a document for what it
//! means -- not even to unpack it: what a gzip file a publisher sent
//! unpacks to, which NVD's `.meta` holds its feed to, is the reader's word,
//! kept beside the document and held to what a reader says of it later.
//! Before each read the scan hashes the store's bytes itself and holds them
//! to what it took of them, and then holds what the reader says it read to
//! that, or to the reader's word (`document`). What the last fetch took
//! of each feed is kept beside: what the next fetch asks whether it still
//! is. And what this machine knows of each document ([`Taken`]):
//! when its publisher last confirmed it current, and the moment its content
//! is of, read as it is taken ([`Feed::dating`]) -- how old a report's
//! feeds are is this machine's knowledge, never the report's word. Each of
//! these records of the scan's own is kept sealed, as a build's step is,
//! by the store's seal form (`atomos_engine::store::sealed`), and read back
//! only where it holds: one that does not is a miss.
//!
//! **Taken again** exactly as an earlier report names them
//! ([`Taking::Pinned`]), by their digests, nothing fetched: the same images
//! and the same feeds make the same report -- a reproduction, which a scan
//! says it is.
//!
//! What a year's NVD feed says of each CVE's CVSS is kept too, under the
//! feed's digest: a few megabytes read in place of hundreds. An entry this
//! version cannot read, or whose seal does not hold, is made again from the
//! feed.

mod arrival;
mod document;

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, SystemTime};

use atomos_cache::usage::Usage;
use atomos_cache::{Payload, Store};
use atomos_intake::chromiumdash::Published;
use atomos_security_documents::osv;
use serde::{Deserialize, Serialize};

use self::arrival::{Received, Unreceived};
use crate::confined::answer::Answer;
use crate::confined::request::Work;
use crate::confined::{NotRead, Reader, Unanswered};
use crate::feeds::nvd::{self, Assessment, Scored};
use crate::feeds::osv::archive::Ecosystem;
use crate::feeds::{ARRIVING, Addresses, Feed, Form, Kept, epss, kev, tracker};

/// How long a feed may take to arrive -- the scan's policy's deadline:
/// NVD's largest year is tens of megabytes compressed, its tracker's export
/// a hundred unpacked.
const ARRIVE: Duration = atomos_http_agent::policy::SCAN.deadline();

/// The bound the `.meta` beside an NVD feed is read within: a few lines of
/// text, in the time a feed is given.
const META: atomos_http_agent::Bound = atomos_http_agent::Bound::new(1 << 16, ARRIVE);

/// How many of NVD's years are fetched at once.
const AT_ONCE: usize = 4;

/// How a scan takes its feeds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Taking {
    /// Each fetched from its publisher where it changed, and kept.
    Live,
    /// Exactly these, by their digests, as they are kept; nothing fetched:
    /// a reproduction of the report that names them.
    Pinned(Vec<Kept>),
}

/// A feed as it was taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Taken {
    /// The feed.
    pub feed: Feed,
    /// What a report names of it.
    pub kept: Kept,
    /// Whether it is what was kept already: unchanged at its publisher, or
    /// not fetched at all.
    pub current: bool,
    /// When its publisher last said it was current, as this machine knows
    /// it: now, for a feed fetched; for one taken again, the last time a
    /// fetch here took it or found it unchanged -- none where no fetch here
    /// ever did.
    pub confirmed: Option<SystemTime>,
    /// The moment its content is of, as [`Feed::dating`] says where it is
    /// read, as this machine read it when its publisher last confirmed it:
    /// none where its content says no credible one, where no fetch here
    /// ever took it, or where a fetch took it unread -- [`Keeper::take`]
    /// alone, which reads nothing; [`Keeper::feeds`] and
    /// [`Keeper::assessments`] read what they take.
    pub dated: Option<SystemTime>,
}

/// What this machine knows of a feed's document, kept under the feed's
/// name and the document's digest ([`known_key`]): when its publisher last
/// confirmed it current, as RFC 3339 says the moment, and the moment the
/// feed's content is of, where it says one. By the feed as well as the
/// digest: one archive of OSV's is the document of every release of its
/// ecosystem, each release's content of a moment of its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Known {
    confirmed: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dated: Option<String>,
}

/// Why a feed could not be taken.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The store the feeds are kept in.
    #[error("the store of the feeds")]
    Store(#[from] atomos_cache::Error),
    /// The publisher could not be asked.
    #[error("{feed} could not be fetched from {url}: {why}")]
    Fetch {
        /// The feed.
        feed: String,
        /// Where it was asked for.
        url: String,
        /// What went wrong.
        why: String,
    },
    /// The publisher answered with a status that is no feed.
    #[error("{feed}: {url} answered {status}")]
    Status {
        /// The feed.
        feed: String,
        /// Where it was asked for.
        url: String,
        /// The status.
        status: u16,
    },
    /// A document that does not unpack, or is not what NVD's `.meta` says.
    #[error("{feed} is not what its publisher says it is: {why}")]
    Unlike {
        /// The feed.
        feed: String,
        /// What is unlike.
        why: String,
    },
    /// A feed the report a scan is pinned to does not name.
    #[error("the report the scan is to take its feeds from names no {feed}, which it needs")]
    Unpinned {
        /// The feed.
        feed: String,
    },
    /// A feed's document that is no longer kept, not as the scan keeps one,
    /// or whose bytes are not what the scan took of them.
    #[error(
        "{feed} of SHA-256 {sha256} is not kept here (any more): only a scan that fetches anew \
         can take {feed}"
    )]
    Unkept {
        /// The feed.
        feed: String,
        /// The digest it is named by.
        sha256: String,
    },
    /// What the feeds' reader says of a document is not what the scan holds
    /// it to: that it read another than the one it was handed -- whose
    /// bytes the scan held to its own digest first --, or that a document
    /// unpacks to another than a reader said it does before. A reader taken
    /// over by that document, now or before, or broken. Nothing it said of
    /// the feed is taken, and nothing in the store is named by it.
    #[error("{feed}: what its reader says of its document is not what the scan holds it to: {why}")]
    Misread {
        /// The feed.
        feed: String,
        /// What the reader said, and what the scan held it to.
        why: String,
    },
    /// A document that does not read.
    #[error("{feed} does not read: {why}")]
    Unread {
        /// The feed.
        feed: String,
        /// What its reader said.
        why: String,
    },
    /// The feeds' reader could not be asked of a feed's document: the
    /// scan could not seal its request, or what it held of the feed -- NVD's
    /// `.meta` --, into the memory file it hands the reader. No reader was
    /// started; nothing of the feed is taken.
    #[error("{feed}'s reader could not be asked")]
    Request {
        /// The feed.
        feed: String,
        /// Why the request, or what the scan held, could not be sealed.
        #[source]
        source: NotRead,
    },
    /// The feeds' reader did not answer of a feed's document: it could
    /// not be started, ended -- its filter's end said as such -- or was
    /// ended at its deadline before its answer was whole, or broke its
    /// protocol. Nothing it said of the feed is taken.
    #[error("{feed} could not be read")]
    Reader {
        /// The feed.
        feed: String,
        /// How the reader failed.
        #[source]
        failure: Box<Unanswered>,
    },
}

/// The feeds a scan matches against, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Feeds {
    /// Debian's security tracker, of the source packages wanted.
    pub tracker: tracker::Tracker,
    /// OSV's records of the release's ecosystem, of the source packages
    /// wanted.
    pub records: Vec<osv::Record>,
    /// OSV's records of `crates.io`, of the crates wanted.
    pub crates: Vec<osv::Record>,
    /// OSV's records of `Go`, of the modules wanted -- Go's standard library
    /// among them -- by their paths.
    pub modules: Vec<osv::Record>,
    /// CISA's catalogue of known exploited vulnerabilities.
    pub catalogue: kev::Catalogue,
    /// FIRST's scores.
    pub scores: epss::Scores,
    /// Each as it was taken, in the order of [`Feed`]: OSV's of the
    /// release's ecosystem, then of `crates.io`, then of `Go`.
    pub taken: Vec<Taken>,
}

/// NVD's assessments of each CVE wanted, and each of its feeds as it was
/// taken.
pub type Assessed = (BTreeMap<String, Vec<Assessment>>, Vec<Taken>);

/// Google's releases of Chromium's Stable channel for Linux, read, and the
/// feed as it was taken: what an image's browser is held to
/// ([`crate::browser`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Releases {
    /// Every release listed, the oldest version first.
    pub listed: Vec<Published>,
    /// The feed, as it was taken.
    pub taken: Taken,
}

/// Where the feeds are fetched from and kept, and who reads them.
#[derive(Debug)]
pub struct Keeper {
    store: Store,
    client: atomos_https::Client,
    addresses: Addresses,
    reader: Reader,
}

impl Keeper {
    /// A keeper of the feeds in `directory`, noting in `usage` every feed it
    /// takes from there or keeps -- what the scan's root in the machine's
    /// cache reaches -- fetching with `client` from `addresses`, and
    /// reading each by `reader`: a client of the scan's policy
    /// ([`atomos_http_agent::policy::SCAN`]), which reaches the publishers of
    /// [`Addresses::default`] -- on a machine one that trusts the machine's
    /// store (decision 0066's floor and groups) --, and the feeds' reader,
    /// the program the scan runs in ([`crate::confined`]).
    ///
    /// # Errors
    ///
    /// [`Error::Store`], where the directory cannot be a store.
    pub fn open(
        directory: &std::path::Path,
        usage: &Usage,
        client: atomos_https::Client,
        addresses: Addresses,
        reader: Reader,
    ) -> Result<Self, Error> {
        Ok(Self {
            store: Store::noted(directory, usage, atomos_cache::places::SCAN)?,
            client,
            addresses,
            reader,
        })
    }

    /// The record of the scan's own kept under `key`, where it is kept and
    /// its seal holds: a miss otherwise, as one another version wrote.
    fn record<T: serde::de::DeserializeOwned>(&self, key: &str) -> Option<T> {
        let bytes = self.store.get(key).ok().flatten()?;
        atomos_json::from_slice(atomos_engine::store::opened(key, &bytes)?).ok()
    }

    /// `record`, kept under `key`, sealed.
    fn keep<T: Serialize>(&self, key: &str, record: &T) -> Result<(), Error> {
        // Strings, numbers and booleans: it serialises.
        let text = atomos_json::to_vec(record).unwrap_or_default();
        Ok(self
            .store
            .put(key, &atomos_engine::store::sealed(key, &text))?)
    }

    /// `feed` as the last fetch kept it, where one did.
    #[must_use]
    pub fn latest(&self, feed: &Feed) -> Option<Kept> {
        self.record(&latest_key(feed))
    }

    /// What this machine knows of `feed`'s document of digest `sha256`:
    /// when a fetch here last found it current, and the moment the feed's
    /// content is of -- none of either where no fetch here took it.
    fn known(&self, feed: &str, sha256: &str) -> (Option<SystemTime>, Option<SystemTime>) {
        let known = self.record::<Known>(&known_key(feed, sha256));
        known.map_or((None, None), |known| {
            (
                atomos_engine::moment::of_recorded(&known.confirmed),
                known
                    .dated
                    .as_deref()
                    .and_then(atomos_engine::moment::of_recorded),
            )
        })
    }

    /// `kept`, just fetched or found unchanged, remembered as the latest of
    /// `feed`: what the next fetch asks whether it still is. Under a key of
    /// its own, written whole, as every record here: two scans at once in
    /// one cache, in one process or two, lose nothing of each other's.
    fn remembered(&self, feed: &Feed, kept: &Kept) -> Result<(), Error> {
        self.keep(&latest_key(feed), kept)
    }

    /// `taken`, just fetched or found unchanged and read, remembered as
    /// confirmed current when it was fetched, its content of the moment it
    /// says.
    fn confirmed(&self, taken: &Taken) -> Result<(), Error> {
        let known = Known {
            confirmed: taken.kept.fetched.clone(),
            dated: taken.kept.dated.clone(),
        };
        self.keep(&known_key(&taken.kept.feed, &taken.kept.sha256), &known)
    }

    /// `feed`, taken as `taking` says.
    ///
    /// # Errors
    ///
    /// [`Error`], for a feed that could not be fetched, or that the report
    /// a scan is pinned to does not name.
    pub fn take(&self, feed: &Feed, taking: &Taking) -> Result<Taken, Error> {
        match taking {
            Taking::Pinned(pinned) => {
                let name = feed.to_string();
                let mut kept = pinned
                    .iter()
                    .find(|kept| kept.feed == name)
                    .cloned()
                    .ok_or(Error::Unpinned { feed: name })?;
                // This machine's knowledge, never the report's word.
                let (confirmed, dated) = self.known(&kept.feed, &kept.sha256);
                kept.dated = dated.map(atomos_engine::moment::recorded);
                Ok(Taken {
                    feed: feed.clone(),
                    kept,
                    current: true,
                    confirmed,
                    dated,
                })
            }
            Taking::Live => {
                let url = feed.url(&self.addresses);
                let last = self
                    .latest(feed)
                    .filter(|last| last.url == url)
                    .filter(|last| self.store.reader(&last.sha256).ok().flatten().is_some());
                self.fetched(feed, last.as_ref())
            }
        }
    }

    /// `feed`, taken as `taking` says, and its document read by `read`,
    /// which says too the moment its content is of: a document found
    /// unchanged at its publisher and not as it was kept is fetched again,
    /// whole, and read again. A document fetched, or found unchanged, and
    /// read is remembered as confirmed current, of the moment it says where
    /// that is credible ([`crate::feeds::credible`]); one taken again is of
    /// the moment this machine remembers, whatever it says.
    fn read<T>(
        &self,
        feed: &Feed,
        taking: &Taking,
        read: impl Fn(&Taken) -> Result<(T, Option<SystemTime>), Error>,
    ) -> Result<(T, Taken), Error> {
        let taken = self.take(feed, taking)?;
        let ((value, dated), mut taken) = match read(&taken) {
            Err(Error::Unkept { .. }) if *taking == Taking::Live && taken.current => {
                let again = self.fetched(feed, None)?;
                (read(&again)?, again)
            }
            read => (read?, taken),
        };
        if *taking == Taking::Live {
            // To the second, as a report says it and as it is remembered.
            taken.kept.dated = crate::feeds::credible(dated, SystemTime::now())
                .map(atomos_engine::moment::recorded);
            taken.dated = taken
                .kept
                .dated
                .as_deref()
                .and_then(atomos_engine::moment::of_recorded);
            self.confirmed(&taken)?;
        }
        Ok((value, taken))
    }

    /// `feed`, fetched -- asked whether it changed since `last` -- kept,
    /// and remembered as the latest.
    fn fetched(&self, feed: &Feed, last: Option<&Kept>) -> Result<Taken, Error> {
        let (mut kept, current) = match self.answered(feed, last)? {
            Fetched::Unchanged(kept) => (kept, true),
            Fetched::Kept(kept) => (kept, false),
        };
        // To the second, as a report says it and as it is remembered.
        kept.fetched = atomos_engine::moment::recorded(SystemTime::now());
        let taken = Taken {
            feed: feed.clone(),
            confirmed: atomos_engine::moment::of_recorded(&kept.fetched),
            kept,
            current,
            dated: None,
        };
        self.remembered(feed, &taken.kept)?;
        Ok(taken)
    }

    /// What `feed`'s publisher answers, asked whether it changed since
    /// `last`: unchanged, or the feed, received and kept -- NVD's held to
    /// its `.meta`, and asked for once more where the two disagree.
    fn answered(&self, feed: &Feed, last: Option<&Kept>) -> Result<Fetched, Error> {
        let name = feed.to_string();
        let url = feed.url(&self.addresses);
        let mut attempt = 0;
        loop {
            attempt += 1;
            let failed = |why: String| Error::Fetch {
                feed: name.clone(),
                url: url.clone(),
                why,
            };
            // A JSON feed is taken gzip-packed, as it is kept: its coding
            // read by the one table, the bytes kept as they came.
            let json = feed.form() == Form::Json;
            let mut request = self.client.get(&url);
            if json {
                request = request.accepting(
                    atomos_http::coding::Accepted::identity()
                        .and(atomos_archive_methods::Gzip::default()),
                );
            }
            if let Some(last) = last {
                if let Some(tag) = &last.entity_tag {
                    request = request.header("If-None-Match", tag);
                }
                if let Some(modified) = &last.modified {
                    request = request.header("If-Modified-Since", modified);
                }
            }
            let answer = request
                .call(atomos_http_agent::Bound::new(ARRIVING, ARRIVE))
                .map_err(|error| failed(atomos_error::said(&error)))?;
            let status = answer.status();
            if let (304, Some(last)) = (status, last) {
                return Ok(Fetched::Unchanged(last.clone()));
            }
            if status != 200 {
                return Err(Error::Status {
                    feed: name,
                    url,
                    status,
                });
            }
            let said = |header: &str| answer.header(header).map(str::to_owned);
            let (entity_tag, modified) = (said("etag"), said("last-modified"));
            let encoded = json
                && answer
                    .coding()
                    .map_err(|error| failed(atomos_error::said(&error)))?
                    == atomos_http::coding::Coding::Gzip;
            let nvd = matches!(feed, Feed::Nvd(_));
            let (packing, asked) = arrival::handled(feed.form(), encoded, nvd);
            let mut body = answer.undecoded();
            let received = arrival::received(&mut body, self.store.writing()?, packing, ARRIVING)
                .map_err(|unreceived| self.unreceived(feed, unreceived))?;
            let Received {
                mut writing,
                body,
                packed,
            } = received;
            let unpacked = if asked {
                Some(self.unpacked(feed, writing.payload())?)
            } else {
                None
            };
            if nvd {
                let meta = self.meta(&name, &url)?;
                if unpacked.as_ref() != Some(&(meta.sha256.clone(), meta.size)) {
                    if attempt < 2 {
                        continue;
                    }
                    return Err(Error::Unlike {
                        feed: name,
                        why: format!(
                            "unpacked, it is not the {} bytes of SHA-256 {} its .meta says",
                            meta.size, meta.sha256
                        ),
                    });
                }
            }
            // Under the scan's own digest of what its publisher sent; what
            // the reader said it unpacks to is kept beside, as its word.
            let (sha256, size) = body;
            let keeping = document::Stored {
                packed: packed.map(document::Digested::from),
                unpacked: unpacked.map(document::Digested::from),
            };
            self.as_said_before(&name, &sha256, &keeping)?;
            writing.keep(&sha256)?;
            // A document read as it came needs no record: its bytes are
            // held to its name.
            if keeping != document::Stored::default() {
                self.keep(&stored(&sha256), &keeping)?;
            }
            return Ok(Fetched::Kept(Kept {
                feed: name,
                url,
                sha256,
                size,
                // Said once it is taken, and once it is read.
                fetched: String::new(),
                modified,
                entity_tag,
                dated: None,
            }));
        }
    }

    /// What the gzip file written unpacks to, as the feeds' reader says it
    /// of its `payload` -- what is written, read again
    /// ([`atomos_cache::Writing::payload`]): its digest and size, the
    /// reader's word, which names nothing in the store.
    ///
    /// # Errors
    ///
    /// [`Error::Unlike`], where it does not unpack; [`Error::Reader`],
    /// where the reader did not answer; [`Error::Store`], where what was
    /// written could not be read again.
    fn unpacked(
        &self,
        feed: &Feed,
        payload: Result<Payload, std::io::Error>,
    ) -> Result<(String, u64), Error> {
        let payload = payload.map_err(|source| self.unreceived(feed, Unreceived::Store(source)))?;
        match self
            .reader
            .read::<()>(document::document(&payload), Work::Unpacked)
        {
            Ok(Answer::Read { held, .. }) => Ok((held.sha256, held.size)),
            Ok(Answer::Refused { .. }) => Err(self.unreceived(feed, Unreceived::Unpacked)),
            Err(failure) => Err(not_read(&feed.to_string(), failure)),
        }
    }

    /// That what the reader says the document of digest `sha256` unpacks to,
    /// as `keeping` holds it, is what a reader said of it when it was
    /// fetched before, where one did: a reader's word is held to another's
    /// of the same bytes.
    ///
    /// # Errors
    ///
    /// [`Error::Misread`], where the two differ.
    fn as_said_before(
        &self,
        feed: &str,
        sha256: &str,
        keeping: &document::Stored,
    ) -> Result<(), Error> {
        let before = self
            .record::<document::Stored>(&stored(sha256))
            .and_then(|before| before.unpacked);
        match (&keeping.unpacked, before) {
            (Some(now), Some(before)) if *now != before => Err(Error::Misread {
                feed: feed.to_owned(),
                why: format!(
                    "the reader said it unpacks to the {} bytes of SHA-256 {}, not the {} \
                     bytes of SHA-256 {} a reader said when it was fetched before",
                    now.size, now.sha256, before.size, before.sha256
                ),
            }),
            _ => Ok(()),
        }
    }

    /// Why `feed`'s answer could not be received, as a scan says it.
    fn unreceived(&self, feed: &Feed, unreceived: Unreceived) -> Error {
        let name = feed.to_string();
        match unreceived {
            Unreceived::Body(error) => Error::Fetch {
                feed: name,
                url: feed.url(&self.addresses),
                why: error.to_string(),
            },
            Unreceived::Unpacked => Error::Unlike {
                feed: name,
                why: "its gzip does not unpack, or unpacks to more than a feed may be".to_owned(),
            },
            Unreceived::Store(source) => Error::Store(atomos_cache::Error::Unusable {
                path: self.store.path().display().to_string(),
                source,
            }),
        }
    }

    /// What the `.meta` beside NVD's feed at `url` says.
    fn meta(&self, name: &str, url: &str) -> Result<nvd::meta::Meta, Error> {
        let meta_url = format!("{}.meta", url.trim_end_matches(".json.gz"));
        let failed = |why: String| Error::Fetch {
            feed: name.to_owned(),
            url: meta_url.clone(),
            why,
        };
        let answer = self
            .client
            .get(&meta_url)
            .call(META)
            .map_err(|error| failed(atomos_error::said(&error)))?;
        if answer.status() != 200 {
            return Err(Error::Status {
                feed: name.to_owned(),
                url: meta_url,
                status: answer.status(),
            });
        }
        let text = answer
            .read()
            .map_err(|error| failed(atomos_error::said(&error)))?;
        // Handed to the reader as a sealed memory file; what it read of it
        // is held to what was handed.
        let answer = self
            .reader
            .read_held::<nvd::meta::Meta>(&text, Work::Meta)
            .map_err(|failure| not_read(name, failure))?;
        let sha256 = atomos_hexadecimal::encode(atomos_cryptography::digest::content(&text));
        let unlike = |why: String| Error::Unlike {
            feed: name.to_owned(),
            why,
        };
        match document::held_to(answer, &sha256, text.len() as u64) {
            document::HeldTo::Handed(outcome) => outcome.map_err(|refusal| {
                if refusal.why == crate::confined::child::NO_TEXT {
                    failed(refusal.why)
                } else {
                    unlike(refusal.why)
                }
            }),
            document::HeldTo::Another(_) => Err(unlike(
                "the feeds' reader read another .meta than it was handed".to_owned(),
            )),
        }
    }

    /// The tracker and OSV's records of `ecosystem` -- a release's,
    /// `Debian:13`, from OSV's archive of every release's -- each of the
    /// source packages `wanted` alone, OSV's records of `crates.io` of the
    /// crates `crates` alone, OSV's records of `Go` of the modules
    /// `modules` alone, by their paths, CISA's catalogue and FIRST's
    /// scores, taken as `taking` says -- the six at once, none waiting for
    /// another -- and read as they stream from the store, each dated as
    /// [`Feed::dating`] says. OSV's crates and Go's modules are taken
    /// whether or not any is wanted: a scan names the same feeds whatever
    /// its images hold.
    ///
    /// # Errors
    ///
    /// [`Error`], for a feed that could not be taken or does not read.
    pub fn feeds(
        &self,
        ecosystem: &str,
        wanted: &BTreeSet<String>,
        crates: &BTreeSet<String>,
        modules: &BTreeSet<String>,
        taking: &Taking,
    ) -> Result<Feeds, Error> {
        let osv = Feed::Osv(ecosystem.to_owned());
        let registry = Feed::Osv(osv::CRATES_IO.to_owned());
        let go = Feed::Osv(osv::GO.to_owned());
        let records = |feed: &Feed, ecosystem: &str, wanted: &BTreeSet<String>| {
            self.read(feed, taking, |taken| {
                let work = Work::Osv {
                    ecosystem: ecosystem.to_owned(),
                    wanted: wanted.clone(),
                    now: SystemTime::now(),
                };
                let records = self.document::<Ecosystem>(taken, work)?;
                Ok((records.records, records.newest))
            })
        };
        let (tracker, osv, registry, go, kev, epss) = std::thread::scope(|scope| {
            let osv = scope.spawn(|| records(&osv, ecosystem, wanted));
            let registry = scope.spawn(|| records(&registry, osv::CRATES_IO, crates));
            let go = scope.spawn(|| records(&go, osv::GO, modules));
            let kev = scope.spawn(|| {
                self.read(&Feed::Kev, taking, |taken| {
                    let catalogue = self.document::<kev::Catalogue>(taken, Work::Kev)?;
                    let released = catalogue.released;
                    Ok((catalogue, Some(released)))
                })
            });
            let epss = scope.spawn(|| {
                self.read(&Feed::Epss, taking, |taken| {
                    let scores = self.document::<epss::Scores>(taken, Work::Epss)?;
                    let moment = scores.scored;
                    Ok((scores, Some(moment)))
                })
            });
            // Its export says no date of its own: its publisher's
            // Last-Modified, as a fetch here received it.
            let tracker = self.read(&Feed::Tracker, taking, |taken| {
                let work = Work::Tracker {
                    wanted: wanted.clone(),
                };
                let tracker = self.document::<tracker::Tracker>(taken, work)?;
                let modified = taken
                    .kept
                    .modified
                    .as_deref()
                    .and_then(crate::feeds::of_http_date);
                Ok((tracker, modified))
            });
            (
                tracker,
                joined(osv),
                joined(registry),
                joined(go),
                joined(kev),
                joined(epss),
            )
        });
        let (
            (tracker, tracker_taken),
            (records, osv_taken),
            (crates, registry_taken),
            (modules, go_taken),
            (catalogue, kev_taken),
            (scores, epss_taken),
        ) = (tracker?, osv?, registry?, go?, kev?, epss?);
        Ok(Feeds {
            tracker,
            records,
            crates,
            modules,
            catalogue,
            scores,
            taken: vec![
                tracker_taken,
                osv_taken,
                registry_taken,
                go_taken,
                kev_taken,
                epss_taken,
            ],
        })
    }

    /// NVD's assessments of each CVE of `wanted`, from the feed of each of
    /// its years -- four years at once -- and each feed as it was taken,
    /// dated by NVD's newest publication, which a fetch asks of NVD once.
    ///
    /// # Errors
    ///
    /// [`Error`], for a feed that could not be taken or does not read.
    pub fn assessments(
        &self,
        wanted: &BTreeSet<String>,
        years: &BTreeSet<u16>,
        taking: &Taking,
    ) -> Result<Assessed, Error> {
        let years: Vec<u16> = years.iter().copied().collect();
        let published = match taking {
            Taking::Live if !years.is_empty() => Some(self.newest_publication()?),
            _ => None,
        };
        let mut assessed = BTreeMap::new();
        let mut taken = Vec::new();
        for batch in years.chunks(AT_ONCE) {
            let done: Vec<Result<(Vec<Scored>, Taken), Error>> = std::thread::scope(|scope| {
                let running: Vec<_> = batch
                    .iter()
                    .map(|year| scope.spawn(move || self.scored(*year, taking, published)))
                    .collect();
                running.into_iter().map(joined).collect()
            });
            for result in done {
                let (scored, took) = result?;
                assessed.extend(
                    scored
                        .into_iter()
                        .filter(|scored| wanted.contains(&scored.id))
                        .map(|scored| (scored.id, scored.assessments)),
                );
                taken.push(took);
            }
        }
        Ok((assessed, taken))
    }

    /// Google's releases of Chromium's Stable channel for Linux
    /// ([`Feed::Chromium`]), taken as `taking` says and read by the
    /// listing's one reader ([`atomos_intake::chromiumdash::read`]) in the
    /// feeds' reader ([`crate::confined`]), dated by the newest
    /// release it lists ([`crate::feeds::Dating::NewestRelease`]).
    ///
    /// # Errors
    ///
    /// [`Error`], for a feed that could not be taken or does not read.
    pub fn releases(&self, taking: &Taking) -> Result<Releases, Error> {
        let (listed, taken) = self.read(&Feed::Chromium, taking, |taken| {
            let listed = self.document::<Vec<Published>>(taken, Work::Chromium)?;
            let newest = listed
                .iter()
                .map(|one| one.at)
                .max()
                .and_then(|at| SystemTime::try_from(at).ok());
            Ok((listed, newest))
        })?;
        Ok(Releases { listed, taken })
    }

    /// When NVD last published, as the `.meta` of its feed of recent
    /// changes says: rewritten every two hours, it says whether NVD still
    /// publishes, which a year's own feed, changed only when a CVE of that
    /// year is, cannot ([`crate::feeds::Dating::NewestPublication`]).
    fn newest_publication(&self) -> Result<SystemTime, Error> {
        let modified = format!("{}/nvdcve-2.0-modified.json.gz", self.addresses.nvd);
        Ok(self.meta("nvd-modified", &modified)?.modified)
    }

    /// What NVD's feed of `year` says of every CVE of it: kept under its
    /// digest, or read from it and kept; of the moment NVD last `published`
    /// where a fetch asked it.
    fn scored(
        &self,
        year: u16,
        taking: &Taking,
        published: Option<SystemTime>,
    ) -> Result<(Vec<Scored>, Taken), Error> {
        self.read(&Feed::Nvd(year), taking, |taken| {
            let reduced = reduced(&taken.kept.sha256);
            if let Some(scored) = self.record::<Vec<Scored>>(&reduced) {
                return Ok((scored, published));
            }
            let scored = self.document::<Vec<Scored>>(taken, Work::Nvd)?;
            self.keep(&reduced, &scored)?;
            Ok((scored, published))
        })
    }

    /// `taken`'s document, read by the feeds' reader as `work` says and
    /// held to what the scan took of it, as its record beside it says
    /// ([`document::read`]).
    fn document<T: crate::confined::answer::Answered>(
        &self,
        taken: &Taken,
        work: Work,
    ) -> Result<T, Error> {
        let kept_as = self.record::<document::Stored>(&stored(&taken.kept.sha256));
        document::read(
            &self.store,
            &self.reader,
            &taken.kept,
            kept_as.as_ref(),
            work,
        )
    }
}

/// Why `feed` was not read by the feeds' reader, as a scan says it: its
/// request not made ([`Error::Request`]), or the reader not answering
/// ([`Error::Reader`]).
pub(crate) fn not_read(feed: &str, not_read: NotRead) -> Error {
    match not_read {
        NotRead::Unanswered(failure) => Error::Reader {
            feed: feed.to_owned(),
            failure: Box::new(failure),
        },
        request @ NotRead::Request(_) => Error::Request {
            feed: feed.to_owned(),
            source: request,
        },
    }
}

/// What a publisher answered.
enum Fetched {
    /// The feed is unchanged since it was last fetched, as it was kept.
    Unchanged(Kept),
    /// The feed, received and kept.
    Kept(Kept),
}

/// What a thread of a scope returned; a panic in it, carried on.
fn joined<T>(thread: std::thread::ScopedJoinHandle<'_, T>) -> T {
    thread
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

/// The key `feed` is remembered under as the last fetch kept it.
fn latest_key(feed: &Feed) -> String {
    named("atomos scan latest", &[feed.to_string().as_bytes()])
}

/// The key what this machine knows of `feed`'s document of digest `sha256`
/// is kept under ([`Known`]).
fn known_key(feed: &str, sha256: &str) -> String {
    named("atomos scan known", &[feed.as_bytes(), sha256.as_bytes()])
}

/// The key what the scan took of the document of digest `sha256` as it
/// kept it is kept under, beside the document: the digest and size of
/// what the scan packed of it, or what the feeds' reader said it unpacks
/// to. A JSON feed is read only where it is there.
#[must_use]
pub fn stored(sha256: &str) -> String {
    named("atomos scan stored", &[sha256.as_bytes()])
}

/// The key NVD's assessments of the feed of digest `sha256` are kept under,
/// reduced: the digest of what they are, and of the code that reduced them
/// (the epoch `REDUCED` its build script derives) -- so that a form another
/// version keeps is kept beside, never read as this one.
#[must_use]
pub fn reduced(sha256: &str) -> String {
    named(
        "atomos scan reduced",
        &[&crate::epoch::REDUCED, sha256.as_bytes()],
    )
}

/// Every entry of a scan's store the feeds `pinned` are kept under --
/// each document, what the scan took of it as it kept it, what is known of
/// it, and NVD's assessments of it reduced -- as references of the
/// machine's cache: what a root of the report that names them reaches
/// (`atomos cache keep`).
#[must_use]
pub fn references(pinned: &[Kept]) -> std::collections::BTreeSet<atomos_cache::usage::Reference> {
    let place = atomos_cache::places::SCAN;
    pinned
        .iter()
        .flat_map(|kept| {
            [
                kept.sha256.clone(),
                stored(&kept.sha256),
                known_key(&kept.feed, &kept.sha256),
                reduced(&kept.sha256),
            ]
        })
        .map(|name| atomos_cache::usage::Reference::new(place, &name))
        .collect()
}

/// A key in the scan's store: the framed digest of what kind of key it is
/// and the fields it is made of, in lowercase hexadecimal.
fn named(domain: &str, fields: &[&[u8]]) -> String {
    atomos_hexadecimal::encode(atomos_cryptography::digest::framed(domain, fields))
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::tls::revocation::{Checked, Unchecked};

    use super::arrival::Unreceived;
    use super::{Error, Keeper, joined, known_key, latest_key, named, reduced, references, stored};
    use crate::confined::Reader;
    use crate::feeds::{Addresses, Feed, Kept};

    /// A keeper in `directory` whose reader is never started.
    fn keeper(directory: &std::path::Path) -> Keeper {
        Keeper::open(
            directory,
            &atomos_cache::usage::Usage::new(),
            atomos_https::Client::new(
                atomos_http_agent::policy::SCAN,
                Checked::Not(Unchecked::TestAuthority),
            ),
            Addresses::default(),
            Reader::at("/nonexistent/atomos"),
        )
        .expect("a keeper")
    }

    /// Verifies: M4.341 (a packed feed's digest of what it unpacks to is
    /// the reader's answer, of what was written). Technique: fault
    /// injection (what was written cannot be read again). Oracle:
    /// specification (the store's failure, and no reader asked: one would
    /// fail to start).
    #[test]
    fn a_feed_written_that_cannot_be_read_again_is_the_store_s_failure_and_asks_no_reader() {
        let directory = tempfile::tempdir().expect("a directory");
        let keeper = keeper(directory.path());
        let unpacked = keeper.unpacked(
            &Feed::Nvd(2026),
            Err(std::io::Error::other("no longer the file written")),
        );
        assert!(
            matches!(
                &unpacked,
                Err(Error::Store(atomos_cache::Error::Unusable { source, .. }))
                    if source.to_string() == "no longer the file written"
            ),
            "{unpacked:?}"
        );
    }

    /// Verifies: the search for forgotten work's J0413 (B2-F05): what the
    /// scan keeps of its own is kept with a digest of its bytes and read
    /// back only where it holds. Technique: state transitions of a record
    /// -- kept, read, its bytes altered, kept under another key. Oracle:
    /// the record kept.
    #[test]
    fn a_record_of_the_scan_s_own_is_read_back_only_where_its_seal_holds() {
        let directory = tempfile::tempdir().expect("a directory");
        let keeper = keeper(directory.path());
        let kept = Kept {
            feed: "cisa-kev".to_owned(),
            url: "https://example.invalid/kev.json".to_owned(),
            sha256: "ab".repeat(32),
            size: 1,
            fetched: "2026-12-15T09:00:00Z".to_owned(),
            modified: None,
            entity_tag: None,
            dated: None,
        };
        assert_eq!(keeper.latest(&Feed::Kev), None);
        keeper.remembered(&Feed::Kev, &kept).expect("kept");
        assert_eq!(keeper.latest(&Feed::Kev), Some(kept.clone()));

        let store = atomos_cache::Store::open(directory.path()).expect("the store");
        let key = latest_key(&Feed::Kev);
        let sealed = store.get(&key).expect("read").expect("there");
        // The same record under another key: not that key's.
        store
            .put(&latest_key(&Feed::Epss), &sealed)
            .expect("put elsewhere");
        assert_eq!(keeper.latest(&Feed::Epss), None);
        // Its last byte altered where it lies: a miss.
        let mut altered = sealed;
        if let Some(last) = altered.last_mut() {
            *last ^= 1;
        }
        store.put(&key, &altered).expect("altered");
        assert_eq!(keeper.latest(&Feed::Kev), None);
        // Bytes with no seal at all: a miss.
        store.put(&key, b"{}").expect("unsealed");
        assert_eq!(keeper.latest(&Feed::Kev), None);
    }

    #[test]
    fn a_report_s_feeds_reach_their_documents_and_what_is_kept_of_them() {
        let kept = Kept {
            feed: "kev".to_owned(),
            url: "https://example.invalid/kev.json".to_owned(),
            sha256: "ab".repeat(32),
            size: 1,
            fetched: "2026-12-15T09:00:00Z".to_owned(),
            modified: None,
            entity_tag: None,
            dated: None,
        };
        let reached: Vec<String> = references(std::slice::from_ref(&kept))
            .into_iter()
            .map(|reference| {
                assert_eq!(reference.place, "scan");
                reference.name
            })
            .collect();
        let mut expected = vec![
            kept.sha256.clone(),
            stored(&kept.sha256),
            known_key(&kept.feed, &kept.sha256),
            reduced(&kept.sha256),
        ];
        expected.sort();
        assert_eq!(reached, expected);
    }

    #[test]
    fn an_answer_not_received_is_said_by_what_failed_and_where() {
        let directory = tempfile::tempdir().expect("a directory");
        let keeper = keeper(directory.path());
        let said = |unreceived| keeper.unreceived(&Feed::Kev, unreceived).to_string();
        assert!(
            said(Unreceived::Body(std::io::Error::other("reset")))
                .starts_with("cisa-kev could not be fetched from https://www.cisa.gov/"),
            "{}",
            said(Unreceived::Body(std::io::Error::other("reset")))
        );
        assert!(said(Unreceived::Unpacked).contains("its gzip does not unpack"));
        let full = keeper.unreceived(
            &Feed::Kev,
            Unreceived::Store(std::io::ErrorKind::StorageFull.into()),
        );
        assert!(
            matches!(
                &full,
                Error::Store(atomos_cache::Error::Unusable { path, .. })
                    if path == &directory.path().display().to_string()
            ),
            "{full:?}"
        );
    }

    #[test]
    fn a_panic_in_a_thread_of_the_fetch_is_carried_on_to_its_caller() {
        let carried = std::panic::catch_unwind(|| {
            std::thread::scope(|scope| joined(scope.spawn(|| -> u8 { panic!("a reader's fault") })))
        });
        let panic = carried.expect_err("carried on");
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"a reader's fault"));
    }

    #[test]
    fn a_key_is_the_framed_digest_of_its_kind_and_fields_in_lowercase_hexadecimal() {
        // Technique: known answer; oracle: the framed digest as
        // atomos-cryptography specifies it, written as lowercase hex.
        assert_eq!(
            named("atomos scan latest", &[b"kev"]),
            atomos_hexadecimal::encode(atomos_cryptography::digest::framed(
                "atomos scan latest",
                &[b"kev"]
            ))
        );
        assert!(
            named("", &[])
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        );
        // Each kind of key under its own domain: what is known of a feed is
        // never the key of what it reduces to, nor of the latest of one.
        let (feed, digest) = ("nvd-2024", "ab");
        let keys = [
            known_key(feed, digest),
            reduced(digest),
            latest_key(&crate::feeds::Feed::Kev),
            stored(digest),
        ];
        assert_ne!(keys[0], keys[1]);
        assert_ne!(keys[1], keys[2]);
        assert_ne!(keys[3], keys[1]);
        assert_ne!(keys[3], digest, "never the document's own name");
        // A field's bytes moved into its neighbour are another key, as the
        // formatted string the key was once could not tell.
        assert_ne!(known_key("nvd-2024a", "b"), known_key("nvd-2024", "ab"));
    }
}
