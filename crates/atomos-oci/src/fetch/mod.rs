// SPDX-License-Identifier: Apache-2.0

//! The one fetch scheduler: everything a build takes from the network goes
//! through it, by one queue a host (the performance research of
//! 2026-12-17, §6). An invocation has one [`Scheduler`]; each build asks
//! through a [`Fetcher`] of its own. A file whose SHA-256 and size the
//! build knows beforehand -- a Debian package, a pinned download, a
//! recipe's source -- is fetched into the place it is kept at
//! ([`Fetcher::ahead`], [`Fetcher::have`]); a small file no hash names
//! beforehand -- a release file, whose signature its reader checks, a list
//! of snapshot.debian.org's imports, an index -- is answered as bytes over
//! the same connections, within the same bound, retried as a file is
//! ([`Fetcher::bytes`]).
//!
//! - **Asked for ahead, waited for when needed.** A build names what it
//!   will need as soon as it knows -- every package of every step that will
//!   run, as the resolver chooses them once the indexes are read -- and a
//!   step waits only for its own files, most of which have arrived by then.
//! - **Ordered by need.** What an earlier step needs first, and within one
//!   step the largest file first: the longest transfer starts first, so the
//!   step's last file arrives soonest (longest processing time first).
//!   Waiting for a file moves it to the front.
//! - **A queue per host, as many connections as the line carries.**
//!   HTTP/1.1 over kept connections, sixteen to a host from the start; a
//!   host that asks for restraint -- snapshot.debian.org -- has its own
//!   small number. A host that refuses as too many (`429`, `503`), or whose
//!   transfers are lost beyond a stated share, is given half, after the
//!   pause its `Retry-After` names, and probed back after a quiet
//!   ([`controller`]). No HTTP/2: measured slower on both lines, one TCP
//!   connection being the bound.
//! - **Large files in ranges at once** ([`range`]): a file of sixteen
//!   mebibytes or more is cut into four ranges, each a request of its own.
//!   A host's answers are untrusted: one that answers a range with the
//!   whole file, or with another range than the one asked, gives no ranges
//!   one can rely on, and every file is fetched whole from it from then on.
//! - **Streamed, then verified as it is on disk.** Every range is written
//!   to a partial file beside its place, never held in memory; a file of
//!   several ranges is joined into a file of its own. Once its last byte is
//!   written, the file is hashed as it is on disk -- what will be used, not
//!   what arrived -- and only a file whose size and SHA-256 are the ones
//!   asked for, and whose lock is still held, is renamed into its place;
//!   whoever has it opens that file (the private module `files`).
//! - **One writer of a file, across builds.** Two builds at once share the
//!   cache (§14): a file's lock -- the cache's own,
//!   `atomos_cache::arriving` -- is held by the one fetching it, from its
//!   first byte to its rename, and another build that wants it waits and
//!   takes what the first kept -- or goes on from where it stopped. The
//!   cache's collection takes part in the lock: what a killed build left is
//!   taken away only by a collection that holds the file's lock itself.
//! - **Resumed.** A transfer cut short is asked again from its last byte
//!   (`Range: bytes=n-`), up to [`Settings::attempts`] times with a pause
//!   doubling from [`Settings::pause`] -- where its bytes came at its share
//!   of the slowest line until it was cut, at once and spending no attempt:
//!   a line whose host ends slow responses still gains, and each such
//!   attempt carries its time's worth of bytes; its partial files are left for a
//!   later build to go on with, and still held to the whole file's hash at
//!   the end. A resumed file whose hash comes out wrong is fetched once
//!   more from its first byte.
//! - **Alternatives.** A file names the places it is at in order -- the
//!   archive, then snapshot.debian.org's imports of it -- and one that
//!   answers that it has not got it hands the file to the next.
//! - **Redirects, few and never down.** At most [`REDIRECTS`]; never from
//!   HTTPS to plain HTTP; and from one scheme to another only for a file a
//!   hash holds.
//! - **A clean stop, for the build that asked.** A file a build asked for
//!   ahead that cannot be had stops that build's fetching -- its waits end
//!   with the cause, and its transfers nobody else wants stop at their next
//!   read -- so that it says so before it does work it would throw away
//!   (§13). Every other build of the invocation fetches on, and a later ask
//!   for the file tries it again. A fetcher dropped -- its build ended --
//!   withdraws what it asked for the same way.
//! - **Every wait ends.** A wait for a file ends when neither the file nor
//!   its host's queue has moved for as long as any of its transfers may
//!   take ([`Error::Stalled`]); a wait for another build that holds a file
//!   ends when that build has written nothing for as long as all its
//!   attempts may take ([`Error::Held`]).
//!
//! Synchronous, with threads (§14): a worker thread per connection, each a
//! blocking request of the one HTTPS client.

pub mod controller;
mod files;
pub mod range;
mod transfer;
mod waits;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use crate::client::body_budget_at;
use controller::{Controller, Ending};
use files::{Hashed, Identity, Lock};
use range::Span;
use waits::Waiting;

pub use waits::{Wait, Waited, Waits};

/// Why a file could not be had.
#[derive(Debug, Clone, thiserror::Error)]
pub enum Error {
    /// The last place it is at answered with something that is not it.
    #[error("{url} answered {status}")]
    Refused {
        /// What was asked for.
        url: String,
        /// What it said.
        status: u16,
    },
    /// None of the places it is at gave it.
    #[error("no place it is at gave it: {}", each(tried))]
    Nowhere {
        /// What each place came to, in the order they were asked.
        tried: Vec<Error>,
    },
    /// Nothing usable came back from the last place it is at.
    #[error("{url}: {why}")]
    Unfetched {
        /// What was asked for.
        url: String,
        /// What went wrong, in words.
        why: String,
    },
    /// What came back is not the file asked for: other bytes, or more.
    #[error("{url} is not the file asked for: {why}")]
    NotNamed {
        /// Where it was fetched from.
        url: String,
        /// How it differs.
        why: String,
    },
    /// What was asked for cannot be a file of the cache: its SHA-256 is no
    /// sixty-four lower-case hexadecimal digits, or it names no place.
    #[error("{sha256} cannot name a file of the cache at {}", into.display())]
    Unnameable {
        /// Its SHA-256, as given.
        sha256: String,
        /// Where it was to be kept.
        into: PathBuf,
    },
    /// A file this build asked for ahead could not be had, and its
    /// fetching stopped.
    #[error("stopped: {why}")]
    Stopped {
        /// What stopped it, said whole.
        why: String,
    },
    /// Neither the file nor its host's queue moved for longer than any of
    /// its transfers may take: a transfer that never ended.
    #[error("{url}: nothing moved for {quiet:?}, longer than a transfer may take")]
    Stalled {
        /// Where it was being fetched from.
        url: String,
        /// How long nothing moved.
        quiet: Duration,
    },
    /// Another build holds the file's lock and wrote nothing to it for
    /// longer than all its attempts may take: stopped, or frozen.
    #[error(
        "{} is held by another build that wrote nothing of it for {quiet:?}",
        into.display()
    )]
    Held {
        /// Where the file is kept.
        into: PathBuf,
        /// How long nothing was written.
        quiet: Duration,
    },
    /// It was redirected where atomos follows no redirect: from HTTPS to
    /// plain HTTP, or to another scheme for a file no hash holds.
    #[error("{from} was redirected to {to}: {}", crossed(*downgrade))]
    Redirected {
        /// The address redirected: what was asked for, or a redirect's.
        from: String,
        /// Where it was redirected to.
        to: String,
        /// Whether the redirect left HTTPS for plain HTTP.
        downgrade: bool,
    },
    /// A file of the cache could not be written or read.
    #[error("{}", path.display())]
    Io {
        /// Where.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: Arc<std::io::Error>,
    },
}

impl Error {
    /// Whether a place said it has not got the file -- `404 Not Found` or
    /// `410 Gone` -- which hands it to the next place: the one rule every
    /// reader of a refusal goes by.
    #[must_use]
    pub fn absent(&self) -> bool {
        matches!(
            self,
            Self::Refused {
                status: 404 | 410,
                ..
            }
        )
    }
}

/// The line a redirect atomos refuses crossed: down from HTTPS to plain
/// HTTP, where it was a `downgrade`, or from one scheme to another.
const fn crossed(downgrade: bool) -> &'static str {
    if downgrade {
        "down from HTTPS to plain HTTP, which atomos never follows"
    } else {
        "another scheme for a file no hash holds, which atomos does not follow"
    }
}

/// What each place came to, as [`Error::Nowhere`] says them.
fn each(tried: &[Error]) -> String {
    tried
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

/// A file to have: where it is at, what it is, and where the cache keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wanted {
    /// The places it is at, in the order they are asked: a place that
    /// answers that it has not got it (404, 410) hands it to the next.
    pub sources: Vec<String>,
    /// Its SHA-256, sixty-four lower-case hexadecimal digits.
    pub sha256: String,
    /// Its size, in bytes.
    pub size: u64,
    /// Where it is kept, once it is the file named: its partial files and
    /// its lock are beside it, their names starting with a dot.
    pub into: PathBuf,
    /// When it is needed: what is needed sooner is fetched first -- the
    /// plan's position of the first step that needs it. A file waited for
    /// is needed now.
    pub need: u32,
}

/// What a scheduler is told of the lines it fetches over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The most connections a host is given, and what it starts with
    /// ([`controller::MOST`]).
    pub most: usize,
    /// Hosts given a number of their own, fixed: snapshot.debian.org asks
    /// for restraint, and two it is given.
    pub restrained: BTreeMap<String, usize>,
    /// How many times one place is asked for a file before the next is.
    pub attempts: u32,
    /// How long is waited before the second attempt; twice that before
    /// each later one.
    pub pause: Duration,
    /// The slowest transfer waited out, in bytes a second: a body may take
    /// its size over this, and never less than [`Settings::body_at_least`].
    pub slowest: u64,
    /// The least a body is given, however small.
    pub body_at_least: Duration,
    /// From which size a file is fetched in ranges ([`range::RANGED`]).
    pub ranged: u64,
    /// The proxy a plain-HTTP address is asked through, where the operator
    /// gives one: `http_proxy`'s.
    pub http_proxy: Option<atomos_https::Proxy>,
    /// The proxy an HTTPS address is asked through: `https_proxy`'s.
    pub https_proxy: Option<atomos_https::Proxy>,
    /// How long a host may send nothing -- before its answer begins or
    /// within its body -- before the transfer is given up as standing
    /// still and asked again ([`STILL`]).
    pub still: Duration,
}

/// How long a host may send nothing before a transfer is given up as
/// standing still: as long as a host is given to begin its answer by the
/// archive's policy ([`atomos_https::policy::ARCHIVE`]), one figure for one
/// silence. Measured on a build machine, idle and beside twice its cores in
/// load (2026-12-26, 60 bodies of db-ip, GitHub and deb.debian.org): the
/// longest gap between two reads was 60.7 ms, none reached 100 ms; thirty
/// seconds outlast seven losses of one segment in a row at TCP's least
/// retransmission timeout.
/// A body that comes steadily, however slowly, never stands still this
/// long: at `client::SLOWEST` a TLS record of 16 KiB arrives every
/// eighth of a second.
pub const STILL: Duration = atomos_https::policy::ARCHIVE
    .step_times()
    .answer
    .expect("the archive's policy gives an answer a time of its own");

impl Default for Settings {
    fn default() -> Self {
        Self {
            most: controller::MOST,
            restrained: BTreeMap::from([("snapshot.debian.org".to_owned(), 2)]),
            attempts: 4,
            pause: Duration::from_secs(1),
            slowest: crate::client::SLOWEST,
            body_at_least: crate::client::BODY_AT_LEAST,
            ranged: range::RANGED,
            http_proxy: None,
            https_proxy: None,
            still: STILL,
        }
    }
}

impl Settings {
    /// The longest a request waits on a host that does not answer -- its
    /// name not looked up, no connection made, no answer begun -- before it
    /// is given up and, after the first pause, asked again: what a stage
    /// that fetches allows for beside its own work, so that a request lost
    /// on the way is asked again before the stage's limit ends the build.
    #[must_use]
    pub fn unanswered(&self) -> Duration {
        one_hop() + self.pause
    }

    /// The longest one request takes to be answered -- its name looked
    /// up, a connection made, the request sent, the answer begun -- where
    /// it is not lost: an answer without a body, a 404, is had within it.
    #[must_use]
    pub fn answered(&self) -> Duration {
        one_hop()
    }

    /// The longest [`Fetcher::bytes`] takes for a file of at most `limit`
    /// bytes, all its attempts together: one request lost on the way and
    /// asked again ([`Settings::unanswered`]), and one that is answered and
    /// read whole at the slowest rate waited out ([`Settings::slowest`]).
    /// `bytes` asks no more once this has passed, and gives up the attempt
    /// it is in when it does: a stage that fetches such a file allows this
    /// for it, and its limit never ends a build before the fetch has said
    /// why it failed.
    #[must_use]
    pub fn longest(&self, limit: u64) -> Duration {
        self.unanswered()
            .saturating_add(one_hop())
            .saturating_add(body_budget_at(limit, self.slowest, self.body_at_least))
    }

    /// The slowest a transfer is waited out at where the line is shared by
    /// `shared` connections, to every host: its share of
    /// [`Settings::slowest`], which is the slowest *line* a build waits out,
    /// never each connection's (packagefloor: sixteen transfers each held to
    /// the whole floor gave a steady 2 Mbit/s line up, 229 KiB/s coming in,
    /// measured 2026-12-27).
    #[must_use]
    pub fn shared(&self, shared: usize) -> u64 {
        (self.slowest / u64::try_from(shared.max(1)).unwrap_or(u64::MAX)).max(1)
    }

    /// The most transfers any host carries at once: [`Settings::most`], or
    /// a restrained host's own number where it is more: the share a host's
    /// longest attempt is reckoned at, which a wait for a host whose queue
    /// stands still waits out ([`Error::Stalled`]).
    #[must_use]
    pub fn most_at_once(&self) -> usize {
        self.restrained
            .values()
            .copied()
            .fold(self.most, usize::max)
    }

    /// The pause before attempt `attempt + 1`: doubling from
    /// [`Settings::pause`], and at least what a host named, up to
    /// [`RETRY_AFTER_MOST`].
    #[must_use]
    pub fn paused(&self, attempt: u32, after: Option<Duration>) -> Duration {
        let pause = self.pause * 2u32.saturating_pow(attempt.saturating_sub(1));
        pause.max(after.unwrap_or_default().min(RETRY_AFTER_MOST))
    }

    /// The longest the fetching of a file at `sources` places goes without
    /// a byte of it and still fetches it: each attempt at each place, and
    /// one more that waits for a connection of its host's, with a request
    /// and each of its redirects unanswered for as long as one hop may
    /// take, its body then standing still for [`Settings::still`], and the
    /// longest pause before the next. Past it the fetcher has given its
    /// word on the file -- had, or why not -- so a stage that waits for it
    /// holds no silence longer than this against the build
    /// (`atomos_engine::watchdog`), and a build that waits for another's
    /// writing gives it as long ([`Error::Held`]).
    #[must_use]
    pub fn silence(&self, sources: usize) -> Duration {
        let attempts = u32::try_from(sources.max(1))
            .unwrap_or(u32::MAX)
            .saturating_mul(self.attempts)
            .saturating_add(1);
        one_hop()
            .saturating_mul(1 + REDIRECTS)
            .saturating_add(self.still)
            .saturating_add(self.paused(self.attempts, Some(RETRY_AFTER_MOST)))
            .saturating_mul(attempts)
    }
}

/// The longest one hop of a request waits for an answer to begin: its
/// name looked up, a connection made and the request sent, the answer
/// begun -- the archive's policy's steps together.
fn one_hop() -> Duration {
    atomos_https::policy::ARCHIVE.step_times().total()
}

/// The longest one attempt whose body is given `body` may take: each hop
/// of its redirects ([`one_hop`]), and its body. The whole each request is
/// given ([`atomos_https::Request::within`]), so that a request ends by
/// the time the scheduler waits it out for.
fn attempt(body: Duration) -> Duration {
    one_hop() * (1 + REDIRECTS) + body
}

/// What a scheduler did, for a build's summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Totals {
    /// How many files it fetched: each file asked for, and each answer
    /// read whole.
    pub files: usize,
    /// How many bytes arrived, every range and every resumed transfer
    /// counted.
    pub bytes: u64,
    /// How many of those were a transfer going on from where an earlier
    /// one stopped.
    pub resumed: usize,
    /// How long some transfer was in flight, all told.
    pub busy: Duration,
    /// The most connections in flight at once.
    pub peak: usize,
}

impl Totals {
    /// What was done since the totals were `earlier`: files, bytes,
    /// resumed transfers and busy time the difference; the peak the most at
    /// once of the whole, which no difference says.
    #[must_use]
    pub fn since(self, earlier: Self) -> Self {
        Self {
            files: self.files.saturating_sub(earlier.files),
            bytes: self.bytes.saturating_sub(earlier.bytes),
            resumed: self.resumed.saturating_sub(earlier.resumed),
            busy: self.busy.saturating_sub(earlier.busy),
            peak: self.peak,
        }
    }
}

/// How many redirects a request follows, at most: the archive's policy's
/// number.
pub const REDIRECTS: u32 = atomos_https::policy::ARCHIVE.redirects();

/// The longest pause a `Retry-After` is followed for: a host that asks for
/// more is asked again after this, as a failed attempt is.
pub const RETRY_AFTER_MOST: Duration = Duration::from_secs(60);

/// How often a file another build holds is looked at again.
const BUSY_PAUSE: Duration = Duration::from_millis(100);

/// What is read of a body at once.
const CHUNK: usize = 256 << 10;

/// The one fetch scheduler of an invocation: every build of it fetches
/// through a [`Fetcher`] of this one, every machine of a project and the
/// prober alike, so that a file two of them want is fetched once and the
/// hosts' connections are shared.
#[derive(Debug, Clone, Default)]
pub struct Scheduler {
    inner: Arc<Inner>,
}

impl Scheduler {
    /// A scheduler with `settings`.
    #[must_use]
    pub fn new(settings: Settings) -> Self {
        Self {
            inner: Arc::new(Inner {
                settings,
                state: Mutex::default(),
                changed: Condvar::new(),
            }),
        }
    }

    /// A fetcher of one build's own: what it asks for is its own, and stops
    /// with it.
    #[must_use]
    pub fn fetcher(&self) -> Fetcher {
        let mut state = self.inner.lock();
        state.sequence += 1;
        let asker = state.sequence;
        state.askers.insert(asker, None);
        let begun = state.totals;
        drop(state);
        Fetcher {
            inner: Arc::clone(&self.inner),
            asker,
            begun,
        }
    }

    /// What it was made with: the proxies the build's summary names.
    #[must_use]
    pub fn settings(&self) -> &Settings {
        &self.inner.settings
    }

    /// What it did so far, for every build of it.
    #[must_use]
    pub fn totals(&self) -> Totals {
        self.inner.totals()
    }

    /// How many connections each host is given now, by host.
    #[must_use]
    pub fn connections(&self) -> BTreeMap<String, usize> {
        self.inner
            .lock()
            .lanes
            .iter()
            .map(|(host, lane)| (host.clone(), lane.controller.bound()))
            .collect()
    }

    /// Whether every transfer of its builds has ended within `within`:
    /// none in flight -- a range's, a small file's -- and so none writing a
    /// partial file any more. A file whose last range arrived may still be
    /// joined from its ranges meanwhile; a file nobody wants any more never
    /// is. Told by each transfer's end, as a build's own wait for its file
    /// is told, never looked at again after a pause: for whoever needs what
    /// a dropped fetcher's transfers left to stand still.
    #[must_use]
    pub fn transfers_ended_within(&self, within: Duration) -> bool {
        self.inner.transfers_ended(self.inner.lock(), within)
    }
}

/// One build's way to the invocation's scheduler. Dropped, it withdraws
/// what it asked for: a transfer nobody else wants stops.
#[derive(Debug)]
pub struct Fetcher {
    inner: Arc<Inner>,
    asker: u64,
    /// The scheduler's totals when it was made.
    begun: Totals,
}

impl Default for Fetcher {
    /// A fetcher of a scheduler of its own, with the default settings.
    fn default() -> Self {
        Scheduler::default().fetcher()
    }
}

impl Drop for Fetcher {
    fn drop(&mut self) {
        let mut state = self.inner.lock();
        self.inner.withdraw(&mut state, self.asker);
        state.askers.remove(&self.asker);
        state.waits.remove(&self.asker);
        drop(state);
        self.inner.changed.notify_all();
    }
}

impl Fetcher {
    /// Start fetching `wanted` -- each that is not in its place at its size
    /// already -- and return at once. A file asked for ahead that cannot be
    /// had stops this fetcher: whatever asked for it will need it.
    pub fn ahead(&self, wanted: impl IntoIterator<Item = Wanted>) {
        let wanted: Vec<Wanted> = wanted
            .into_iter()
            .filter(|one| nameable(one) && !files::present(one))
            .collect();
        if wanted.is_empty() {
            return;
        }
        let mut state = self.inner.lock();
        if Inner::stopped(&state, self.asker).is_some() {
            return;
        }
        for one in wanted {
            self.inner.enqueue(&mut state, one, (self.asker, true));
        }
    }

    /// The file `wanted` names, opened at its start: from its place where
    /// it is there and its size and SHA-256 are the ones named, else
    /// fetched first -- now, ahead of everything still queued -- and kept
    /// there. A file whose fetch failed before is tried again.
    ///
    /// # Errors
    ///
    /// [`Error`]: it cannot be had from any of its places, what they
    /// answer is not it, it cannot be kept, nothing moved for longer than a
    /// transfer may take, or this fetcher stopped.
    pub fn have(&self, wanted: &Wanted) -> Result<File, Error> {
        let mut in_wait = false;
        let had = self.had(wanted, &mut in_wait);
        if in_wait {
            Inner::wait_ended(&mut self.inner.lock(), self.asker, &wanted.sha256);
        }
        had
    }

    /// What this build's waits for its files come to, for whoever holds a
    /// stage that waits to its limit ([`Waits`]).
    #[must_use]
    pub fn waits(&self) -> Waits {
        Waits {
            inner: Arc::clone(&self.inner),
            asker: self.asker,
        }
    }

    /// [`Fetcher::have`], `in_wait` set once it waits for the file.
    fn had(&self, wanted: &Wanted, in_wait: &mut bool) -> Result<File, Error> {
        if !nameable(wanted) {
            return Err(Error::Unnameable {
                sha256: wanted.sha256.clone(),
                into: wanted.into.clone(),
            });
        }
        // Waited for: needed now, ahead of everything still queued -- queued
        // so where it is not yet, moved to the front where it is.
        let now = Wanted {
            need: 0,
            ..wanted.clone()
        };
        let asker = (self.asker, false);
        let mut state = self.inner.lock();
        let mut queued = false;
        loop {
            if let Some(stop) = Inner::stopped(&state, self.asker) {
                return Err(stop);
            }
            let status = state
                .files
                .get(&wanted.sha256)
                .map(|entry| entry.status.clone());
            match status {
                None => {
                    drop(state);
                    if let Some(file) = files::held(wanted) {
                        return Ok(file);
                    }
                    state = self.inner.lock();
                    self.inner.enqueue(&mut state, now.clone(), asker);
                    queued = true;
                }
                Some(Status::Failed(error)) if queued => return Err(error),
                Some(Status::Failed(_)) => {
                    self.inner.enqueue(&mut state, now.clone(), asker);
                    queued = true;
                }
                Some(Status::Kept(identity)) => {
                    // Opened and looked at -- no byte read -- with the state
                    // held, so that what is forgotten is this file alone.
                    if let Some(file) = files::identified(&wanted.into, identity) {
                        return Ok(file);
                    }
                    // Taken away since -- a collection, by hand -- or
                    // replaced: held to its hash where it is, or fetched.
                    state.files.remove(&wanted.sha256);
                }
                Some(Status::Pending) => {
                    self.inner.enqueue(&mut state, now.clone(), asker);
                    queued = true;
                    if !*in_wait {
                        self.inner
                            .wait_began(&mut state, self.asker, &wanted.sha256);
                        *in_wait = true;
                    }
                    state = self.inner.waited(state, &wanted.sha256);
                }
            }
        }
    }

    /// A file of at most `limit` bytes whose hash nobody knows beforehand
    /// -- a release file, whose signature its reader checks, a list of
    /// snapshot.debian.org's imports, an index its release file names --
    /// fetched on the caller's thread over a connection of its host's, one
    /// of the number the host is given, queued again as a file is where it
    /// was cut short. A redirect to another scheme is refused: no hash
    /// holds what comes back.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] for an answer that is not the file -- a 404 for a
    /// suite that does not exist -- [`Error::Unfetched`] for no answer, a
    /// slow one, one longer than `limit` or a redirect refused, and
    /// [`Error::Stopped`] where this fetcher stopped.
    pub fn bytes(&self, url: &str, limit: u64) -> Result<Vec<u8>, Error> {
        self.bytes_within(url, limit, self.inner.settings.longest(limit))
    }

    /// [`Fetcher::bytes`], had within `longest` from now, every attempt
    /// and its wait for a connection of its host's among it: where a
    /// connection comes with nothing of it left, no request is made.
    fn bytes_within(&self, url: &str, limit: u64, longest: Duration) -> Result<Vec<u8>, Error> {
        let host = host_of(url);
        let ends = Instant::now() + longest;
        let mut attempt = 0;
        loop {
            attempt += 1;
            let client = self.inner.slot(self.asker, &host, url, limit)?;
            // Dated once it has its slot: asked at the number then.
            let started = Instant::now();
            let left = ends.saturating_duration_since(started);
            if left.is_zero() {
                self.inner.unslot(&host, (started, None), false);
                return Err(Error::Unfetched {
                    url: url.to_owned(),
                    why: format!(
                        "not had in the {longest:?} a file of at most {limit} bytes is given"
                    ),
                });
            }
            let answer = self.inner.answer(&client, &host, url, (limit, left));
            let ending = answer
                .as_ref()
                .map_or_else(transfer::Again::ending, |_| Some(Ending::Answered));
            self.inner.unslot(&host, (started, ending), answer.is_ok());
            match answer {
                Err(transfer::Again::Again { why, after, .. })
                    if attempt < self.inner.settings.attempts =>
                {
                    tracing::debug!("GET {url}: {why}; asked again");
                    if let Some(stop) = self.inner.paused(self.asker, attempt, after) {
                        return Err(stop);
                    }
                }
                Err(transfer::Again::Again { why, .. }) => {
                    return Err(Error::Unfetched {
                        url: url.to_owned(),
                        why,
                    });
                }
                Err(transfer::Again::Final(error)) => return Err(error),
                Ok(bytes) => return Ok(bytes),
            }
        }
    }

    /// What the scheduler did since this fetcher was made: for a build's
    /// summary, the files and bytes of every build of the invocation that
    /// fetched meanwhile among them.
    #[must_use]
    pub fn totals(&self) -> Totals {
        self.inner.totals().since(self.begun)
    }
}

#[derive(Debug, Default)]
struct Inner {
    settings: Settings,
    state: Mutex<State>,
    changed: Condvar,
}

#[derive(Debug, Default)]
struct State {
    lanes: BTreeMap<String, Lane>,
    files: BTreeMap<String, Entry>,
    /// Every fetcher of the scheduler's, and what stopped it, where
    /// something did.
    askers: BTreeMap<u64, Option<Error>>,
    /// What numbers fetchers, jobs and a file's cuts: never the same twice.
    sequence: u64,
    /// The partial files a transfer is writing: one writer of each, a
    /// transfer of a cut superseded included, until it ends.
    writing: BTreeSet<PathBuf>,
    totals: Totals,
    in_flight: usize,
    /// Since when some transfer has been in flight.
    busy_since: Option<Instant>,
    /// Each fetcher's waits for its files, by fetcher.
    waits: BTreeMap<u64, Waiting>,
}

/// One host's queue, its connections and the search for their number.
#[derive(Debug)]
struct Lane {
    client: atomos_https::Client,
    queue: Vec<Job>,
    workers: usize,
    active: usize,
    controller: Controller,
    /// Whether the host gives ranges one can rely on: until it answers one
    /// with something else.
    ranges: bool,
    /// When a transfer of the host's last carried a byte or ended.
    moved: Instant,
    /// The longest one attempt of a transfer begun on it may take.
    longest: Duration,
}

/// One range of one file, waiting for a connection.
#[derive(Debug, Clone)]
struct Job {
    sha256: String,
    part: usize,
    /// The file's cut the range is of: a job of an earlier one is spent.
    cut: u64,
    sequence: u64,
    not_before: Option<Instant>,
}

/// One file asked for.
#[derive(Debug)]
struct Entry {
    wanted: Wanted,
    /// The fetchers that asked for it, each with whether it asked ahead:
    /// its failure stops those.
    askers: BTreeMap<u64, bool>,
    /// Which of its places is asked now.
    source: usize,
    /// The ranges it is fetched in, as cut last: a new cut -- the whole
    /// file from a host that gives no ranges, the next place, a fetch anew
    /// -- is numbered anew, and what a transfer of an earlier cut comes to
    /// is no longer its.
    parts: Vec<Part>,
    cut: u64,
    /// Set for the transfers of a cut that is no longer the file's -- or of
    /// a file nobody wants any more -- to stop at their next read.
    superseded: Arc<AtomicBool>,
    status: Status,
    /// Whether some of its bytes came from an earlier transfer.
    resumed: bool,
    /// Whether it was fetched from its first byte again already, after a
    /// resumed transfer came out wrong.
    refetched: bool,
    /// What each place asked before the one asked now came to.
    tried: Vec<Error>,
    /// Its lock, held from its first transfer until it is kept or given up.
    lock: Option<Arc<Lock>>,
    /// When a transfer of it last carried a byte or ended.
    moved: Instant,
    /// Where another build holds its lock: how much that one had written,
    /// and since when no more.
    foreign: Option<(u64, Instant)>,
}

#[derive(Debug, Clone)]
enum Status {
    Pending,
    /// In its place, held to its hash on the way.
    Kept(Identity),
    Failed(Error),
}

#[derive(Debug, Clone)]
struct Part {
    span: Span,
    state: PartState,
    attempts: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PartState {
    /// A range after the first, until the first answer says the place
    /// gives ranges.
    Unasked,
    Queued,
    Active,
    Done,
}

/// What one transfer of one range came to.
#[derive(Debug)]
enum Outcome {
    /// The range is in its partial file.
    Done,
    /// The whole file arrived where one range was asked for, and was
    /// hashed: kept, as the file it is now, or another file. Whether a
    /// range was asked and the whole file given.
    Whole { kept: Hashed, ignored_range: bool },
    /// A file of its size was in its place already: another build put it
    /// there, and its hash is held when it is had.
    Present,
    /// Another build holds the file's lock; its partial files hold so many
    /// bytes.
    Busy(u64),
    /// An answer to ask again for -- a `5xx`, a `416` -- not before the
    /// pause the host named.
    Again {
        why: String,
        after: Option<Duration>,
    },
    /// `429` or `503`: the host asks for fewer connections.
    Throttled {
        status: u16,
        after: Option<Duration>,
    },
    /// No answer, or not all of it -- the connection refused or reset, a
    /// timeout, a body cut short: asked again from where it stopped, and
    /// counted against the host's number. Whether its bytes `gained`: came
    /// at its share of the slowest line until it ended.
    Lost { why: String, gained: bool },
    /// A range answered with something other than it: the place gives no
    /// ranges one can rely on.
    Unranged,
    /// The place has not got the file.
    Missing(u16),
    /// The place refused, or answered with what cannot be the file.
    Refused(Error),
    /// The transfer's cut was superseded.
    Stopped,
}

impl Outcome {
    /// What the transfer says of its host's number of connections: none
    /// where no request was judged -- the lock held elsewhere, the file in
    /// its place, the cut superseded, a refusal of the transfer's own.
    fn ending(&self) -> Option<Ending> {
        match self {
            Self::Done
            | Self::Whole { .. }
            | Self::Again { .. }
            | Self::Unranged
            | Self::Missing(_) => Some(Ending::Answered),
            Self::Lost { .. } => Some(Ending::Lost),
            Self::Throttled { status, after } => Some(Ending::Refused {
                status: *status,
                retry_after: after.is_some(),
            }),
            Self::Present | Self::Busy(_) | Self::Refused(_) | Self::Stopped => None,
        }
    }
}

/// What a worker needs of a job, taken while the state is held.
#[derive(Debug)]
struct Task {
    url: String,
    wanted: Wanted,
    /// The cut of the file its range is of.
    cut: u64,
    span: Span,
    /// Its range's partial file, which it alone writes until it ends.
    path: PathBuf,
    /// When its worker took it: what its ending is evidence of is the
    /// number of connections from then.
    started: Instant,
    /// Whether the file is fetched in several ranges.
    ranged: bool,
    /// Whether its host gives ranges one can rely on.
    ranges: bool,
    /// How many transfers share the line as its worker took it, every
    /// host's, itself among them ([`sharing`]): the share its body is
    /// bounded at ([`Settings::shared`]).
    shared: usize,
    lock: Option<Arc<Lock>>,
    superseded: Arc<AtomicBool>,
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn totals(&self) -> Totals {
        let state = self.lock();
        let mut totals = state.totals;
        if let Some(since) = state.busy_since {
            totals.busy += since.elapsed();
        }
        totals
    }

    /// What stopped fetcher `asker`, where something did.
    fn stopped(state: &State, asker: u64) -> Option<Error> {
        state.askers.get(&asker).cloned().flatten()
    }

    /// `host`'s lane of `lanes`, begun where it has none yet.
    fn lane<'s>(&self, lanes: &'s mut BTreeMap<String, Lane>, host: &str) -> &'s mut Lane {
        let settings = &self.settings;
        lanes.entry(host.to_owned()).or_insert_with(|| {
            let name = host
                .split_once("://")
                .map_or(host, |(_, rest)| rest.split(':').next().unwrap_or(rest));
            let now = Instant::now();
            let most = settings
                .restrained
                .get(name)
                .copied()
                .unwrap_or(settings.most);
            let controller = Controller::new(most, now);
            let https = host.starts_with("https://");
            // Both: each request takes its own scheme's, a redirect's too.
            let proxies = atomos_https::Proxies {
                http: settings.http_proxy.clone(),
                https: settings.https_proxy.clone(),
            };
            Lane {
                client: transfer::client(
                    controller::MOST.max(settings.most),
                    proxies,
                    (https, settings.still),
                ),
                queue: Vec::new(),
                workers: 0,
                active: 0,
                controller,
                ranges: true,
                moved: now,
                longest: Duration::ZERO,
            }
        })
    }

    /// The next number of the scheduler's.
    fn next(state: &mut State) -> u64 {
        state.sequence += 1;
        state.sequence
    }

    /// `wanted`, asked for by `asker` -- ahead or not -- queued where it is
    /// not yet, or asked again where it failed: its first range, its other
    /// ranges once the first answer says the place gives them.
    fn enqueue(self: &Arc<Self>, state: &mut State, wanted: Wanted, (asker, ahead): (u64, bool)) {
        if let Some(entry) = state.files.get_mut(&wanted.sha256)
            && !matches!(entry.status, Status::Failed(_))
        {
            *entry.askers.entry(asker).or_default() |= ahead;
            entry.wanted.need = entry.wanted.need.min(wanted.need);
            return;
        }
        let sha256 = wanted.sha256.clone();
        let host = host_of(&wanted.sources[0]);
        let ranges = self.lane(&mut state.lanes, &host).ranges;
        let parts = fresh(&wanted, self.settings.ranged, ranges);
        let cut = Self::next(state);
        state.files.insert(
            sha256.clone(),
            Entry {
                wanted,
                askers: BTreeMap::from([(asker, ahead)]),
                source: 0,
                parts,
                cut,
                superseded: Arc::default(),
                status: Status::Pending,
                resumed: false,
                refetched: false,
                tried: Vec::new(),
                lock: None,
                moved: Instant::now(),
                foreign: None,
            },
        );
        self.push(state, &host, &sha256, (0, cut), None);
    }

    /// Put range `part` of `sha256`'s cut `cut` in `host`'s queue, and see
    /// that the host has the workers its queue and its number of
    /// connections call for.
    fn push(
        self: &Arc<Self>,
        state: &mut State,
        host: &str,
        sha256: &str,
        (part, cut): (usize, u64),
        not_before: Option<Instant>,
    ) {
        let sequence = Self::next(state);
        let job = Job {
            sha256: sha256.to_owned(),
            part,
            cut,
            sequence,
            not_before,
        };
        self.lane(&mut state.lanes, host).queue.push(job);
        self.staff(state, host);
    }

    /// As many workers for `host` as it has connections and work for.
    fn staff(self: &Arc<Self>, state: &mut State, host: &str) {
        let lane = self.lane(&mut state.lanes, host);
        let before = lane.controller.bound();
        let bound = lane.controller.probed(Instant::now());
        if bound != before {
            tracing::debug!("{host}: {bound} connections, from {before} after a quiet");
        }
        let wanted = bound.min(lane.queue.len() + lane.active);
        while lane.workers < wanted {
            lane.workers += 1;
            let inner = Arc::clone(self);
            let host = host.to_owned();
            std::thread::spawn(move || inner.work(&host));
        }
    }

    /// The order a lane takes its jobs in: sooner needed first, then the
    /// larger file, then the earlier asked.
    fn rank(files: &BTreeMap<String, Entry>, job: &Job) -> (u32, std::cmp::Reverse<u64>, u64) {
        let (need, size) = files.get(&job.sha256).map_or((u32::MAX, 0), |entry| {
            (entry.wanted.need, entry.wanted.size)
        });
        (need, std::cmp::Reverse(size), job.sequence)
    }

    /// One worker of `host`'s: a job at a time, while there are jobs and
    /// its host's number of connections has room for it.
    #[expect(
        clippy::disallowed_methods,
        reason = "the worker waits until the earliest queued job's pause has passed, a time the fetch keeps itself, or for a change before it"
    )]
    fn work(self: &Arc<Self>, host: &str) {
        let mut working = Working {
            inner: self,
            host,
            counted: true,
            flying: None,
        };
        let mut state = self.lock();
        loop {
            let now = Instant::now();
            let State { lanes, files, .. } = &mut *state;
            let lane = self.lane(lanes, host);
            if lane.active >= lane.controller.bound() || lane.queue.is_empty() {
                // Counted out under the same lock it found no work under:
                // a job queued once it lets go finds the worker missing
                // and staffs one.
                lane.workers -= 1;
                working.counted = false;
                break;
            }
            let ready = lane
                .queue
                .iter()
                .enumerate()
                .filter(|(_, job)| job.not_before.is_none_or(|at| at <= now))
                .min_by_key(|(_, job)| Self::rank(files, job))
                .map(|(index, _)| index);
            let Some(index) = ready else {
                // Every job waits out a pause: the earliest's end.
                let earliest = lane
                    .queue
                    .iter()
                    .filter_map(|job| job.not_before)
                    .min()
                    .map_or(BUSY_PAUSE, |at| at.saturating_duration_since(now));
                state = self
                    .changed
                    .wait_timeout(state, earliest)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
                continue;
            };
            let job = lane.queue.swap_remove(index);
            lane.active += 1;
            let client = lane.client.clone();
            state.in_flight += 1;
            state.totals.peak = state.totals.peak.max(state.in_flight);
            state.busy_since.get_or_insert(now);
            let Some(task) = self.task(&mut state, &job, host) else {
                self.done_in_flight(&mut state, host);
                continue;
            };
            working.flying = Some(task.path.clone());
            drop(state);
            let (outcome, lock) = self.transfer(&client, host, &task);
            state = self.lock();
            self.done_in_flight(&mut state, host);
            state.writing.remove(&task.path);
            working.flying = None;
            if let Some(ending) = outcome.ending() {
                self.ended(&mut state, host, task.started, ending);
            }
            // Removed only under the lock this transfer held: no other
            // build writes the name meanwhile.
            // Ordering: Relaxed -- read with the state mutex held, under which every
            // store to the flag is made; the flag publishes no data of its own.
            if lock.is_some()
                && task.superseded.load(Ordering::Relaxed)
                && Self::outgrown(state.files.get(&job.sha256), task.span.start)
            {
                let _ = std::fs::remove_file(&task.path);
            }
            if let Some((spans, lock)) = self.settle(&mut state, (host, &job), outcome, lock) {
                // The last range is in: joined outside the state, the
                // other transfers going on meanwhile, the lock held.
                drop(state);
                let joined = files::joined(&task.wanted, &spans, &lock);
                drop(lock);
                state = self.lock();
                self.joined(&mut state, &job, joined, &task.url);
            }
            self.changed.notify_all();
        }
        drop(state);
    }

    /// What a worker needs of `job`, its range marked as in flight: none
    /// where the job is spent -- its file kept, given up or cut anew -- or
    /// where a transfer of an earlier cut still writes its partial file,
    /// which it is queued again to wait for.
    fn task(self: &Arc<Self>, state: &mut State, job: &Job, host: &str) -> Option<Task> {
        let State {
            lanes,
            files,
            writing,
            in_flight,
            ..
        } = &mut *state;
        let shared = sharing(lanes, *in_flight);
        let lane = self.lane(lanes, host);
        let entry = files.get_mut(&job.sha256)?;
        if entry.cut != job.cut || !matches!(entry.status, Status::Pending) {
            return None;
        }
        let part = entry
            .parts
            .get(job.part)
            .filter(|part| part.state == PartState::Queued)?;
        let span = part.span;
        let path = files::partial(&entry.wanted, span.start);
        if writing.contains(&path) {
            let at = Instant::now() + BUSY_PAUSE;
            self.push(state, host, &job.sha256, (job.part, job.cut), Some(at));
            return None;
        }
        writing.insert(path.clone());
        entry.parts[job.part].state = PartState::Active;
        let crowded = self.settings.most_at_once();
        lane.longest = lane.longest.max(self.attempt_budget(span.len(), crowded));
        Some(Task {
            url: entry.wanted.sources.get(entry.source)?.clone(),
            wanted: entry.wanted.clone(),
            cut: job.cut,
            span,
            path,
            started: Instant::now(),
            ranged: entry.parts.len() > 1,
            ranges: lane.ranges,
            shared,
            lock: entry.lock.clone(),
            superseded: Arc::clone(&entry.superseded),
        })
    }

    /// Whether the partial file at `start` of a cut superseded while its
    /// transfer was in flight is of no further use: its file kept, or cut
    /// anew -- the lock still held, so no other build writes it -- into
    /// ranges none of which begins there. A file given up keeps its partial
    /// files for whoever asks for it next.
    fn outgrown(entry: Option<&Entry>, start: u64) -> bool {
        entry.is_some_and(|entry| match entry.status {
            Status::Kept(_) => true,
            Status::Pending => {
                entry.lock.is_some() && entry.parts.iter().all(|part| part.span.start != start)
            }
            Status::Failed(_) => false,
        })
    }

    fn done_in_flight(&self, state: &mut State, host: &str) {
        let lane = self.lane(&mut state.lanes, host);
        lane.active -= 1;
        lane.moved = Instant::now();
        Self::landed(state);
    }

    /// One transfer fewer in flight: the time some was, counted when the
    /// last ends.
    fn landed(state: &mut State) {
        state.in_flight -= 1;
        if state.in_flight == 0
            && let Some(since) = state.busy_since.take()
        {
            state.totals.busy += since.elapsed();
        }
    }

    /// What a transfer of `job` came to, applied to its file and its host,
    /// with the file's lock where the transfer took it: the ranges to join
    /// and the lock to hold meanwhile, where it was the last of a file's.
    fn settle(
        self: &Arc<Self>,
        state: &mut State,
        (host, job): (&str, &Job),
        outcome: Outcome,
        lock: Option<Arc<Lock>>,
    ) -> Option<(Vec<Span>, Arc<Lock>)> {
        self.settle_at(state, (host, job), (outcome, lock), Instant::now())
    }

    /// [`Inner::settle`], at `now`.
    fn settle_at(
        self: &Arc<Self>,
        state: &mut State,
        (host, job): (&str, &Job),
        (outcome, lock): (Outcome, Option<Arc<Lock>>),
        now: Instant,
    ) -> Option<(Vec<Span>, Arc<Lock>)> {
        let State { lanes, files, .. } = &mut *state;
        let lane = self.lane(lanes, host);
        let entry = files
            .get_mut(&job.sha256)
            .filter(|entry| entry.cut == job.cut && matches!(entry.status, Status::Pending))?;
        if entry.lock.is_none() {
            entry.lock = lock;
        }
        entry.moved = now;
        let url = entry.wanted.sources[entry.source].clone();
        match outcome {
            Outcome::Stopped => {}
            Outcome::Present => {
                // Another build put it in its place: no file of this one's
                // until it is had, and held to its hash then.
                // Ordering: Relaxed -- a stop flag the transfer only polls; what it does
                // on seeing it reads nothing written here before the state mutex is taken.
                entry.superseded.store(true, Ordering::Relaxed);
                files.remove(&job.sha256);
                self.changed.notify_all();
            }
            Outcome::Busy(held) => {
                // What the other build wrote since it was looked at last:
                // bytes that still come, for whoever waits for the file.
                let (quiet, grown) = match entry.foreign {
                    Some((before, since)) if before == held => {
                        (now.saturating_duration_since(since), 0)
                    }
                    before => {
                        entry.foreign = Some((held, now));
                        let grown = before.map_or(0, |(before, _)| held.saturating_sub(before));
                        (Duration::ZERO, grown)
                    }
                };
                let bound = self.settings.silence(entry.wanted.sources.len());
                if quiet > bound {
                    let into = entry.wanted.into.clone();
                    self.failed(state, &job.sha256, Error::Held { into, quiet });
                    return None;
                }
                if let Some(part) = entry.parts.get_mut(job.part) {
                    part.state = PartState::Queued;
                }
                if grown > 0 {
                    Self::heard(state, (None, Some(&job.sha256)), grown, now);
                }
                let at = now + BUSY_PAUSE;
                self.push(state, host, &job.sha256, (job.part, job.cut), Some(at));
            }
            Outcome::Whole {
                kept,
                ignored_range,
            } => {
                if ignored_range {
                    lane.ranges = false;
                }
                self.verified(state, &job.sha256, kept, &url);
            }
            Outcome::Done => return self.done(state, host, job),
            Outcome::Unranged => {
                // The place gives no ranges one can rely on: whatever its
                // ranges hold is not taken, and every file is fetched
                // whole from it from now on.
                tracing::debug!("{host}: its ranges are not to be relied on; whole files from now");
                lane.ranges = false;
                files::discard(&entry.wanted);
                self.recut(state, &job.sha256);
            }
            Outcome::Throttled { status, after } => {
                let why = format!("answered {status}");
                self.again(state, (host, job), why, (after, false));
            }
            Outcome::Again { why, after } => {
                self.again(state, (host, job), why, (after, false));
            }
            Outcome::Lost { why, gained } => self.again(state, (host, job), why, (None, gained)),
            Outcome::Missing(status) => {
                self.next_source(state, &job.sha256, Error::Refused { url, status });
            }
            Outcome::Refused(error) => self.failed(state, &job.sha256, error),
        }
        None
    }

    /// A range is in: the others asked where it was the first, or the file
    /// joined where it was the last.
    fn done(
        self: &Arc<Self>,
        state: &mut State,
        host: &str,
        job: &Job,
    ) -> Option<(Vec<Span>, Arc<Lock>)> {
        let entry = state.files.get_mut(&job.sha256)?;
        entry.parts.get_mut(job.part)?.state = PartState::Done;
        if job.part == 0 {
            // In without an answer to judge -- a partial file of an earlier
            // transfer held all of it -- the others now; with one, they were
            // asked for when it came, and may all be in before it.
            self.unasked(state, host, (&job.sha256, job.cut));
        }
        let entry = state.files.get(&job.sha256)?;
        if !entry.parts.iter().all(|part| part.state == PartState::Done) {
            return None;
        }
        let spans = entry.parts.iter().map(|part| part.span).collect();
        Some((spans, Arc::clone(entry.lock.as_ref()?)))
    }

    /// The first range of `sha256`'s cut `cut` came as the range asked:
    /// the place gives ranges, and the file's other ranges are asked for
    /// now, each on a connection of its own, under the file's `lock` the
    /// first range's transfer holds -- not once the first is in, which on
    /// the home line held the kernel's three others back by 3.5 to 17 s
    /// (measurement 0101).
    fn ranges_given(self: &Arc<Self>, host: &str, (sha256, cut): (&str, u64), lock: &Arc<Lock>) {
        let mut state = self.lock();
        if let Some(entry) = state
            .files
            .get_mut(sha256)
            .filter(|entry| entry.cut == cut && entry.lock.is_none())
        {
            entry.lock = Some(Arc::clone(lock));
        }
        self.unasked(&mut state, host, (sha256, cut));
        drop(state);
        self.changed.notify_all();
    }

    /// The ranges of `sha256`'s cut `cut` not yet asked for, queued.
    fn unasked(self: &Arc<Self>, state: &mut State, host: &str, (sha256, cut): (&str, u64)) {
        let Some(entry) = state
            .files
            .get_mut(sha256)
            .filter(|entry| entry.cut == cut && matches!(entry.status, Status::Pending))
        else {
            return;
        };
        let unasked: Vec<usize> = (0..entry.parts.len())
            .filter(|&index| entry.parts[index].state == PartState::Unasked)
            .collect();
        for &part in &unasked {
            entry.parts[part].state = PartState::Queued;
        }
        for part in unasked {
            self.push(state, host, sha256, (part, cut), None);
        }
    }

    /// What joining the ranges of `job`'s file came to.
    fn joined(
        self: &Arc<Self>,
        state: &mut State,
        job: &Job,
        joined: Result<Hashed, Error>,
        url: &str,
    ) {
        let current = state
            .files
            .get(&job.sha256)
            .is_some_and(|entry| entry.cut == job.cut && matches!(entry.status, Status::Pending));
        if !current {
            return;
        }
        match joined {
            Ok(kept) => self.verified(state, &job.sha256, kept, url),
            Err(error) => self.failed(state, &job.sha256, error),
        }
    }

    /// Range `job.part` asked again, after its pause and not before the
    /// one its host named -- or, its attempts spent, the file's next place.
    /// One whose bytes `gained` until it was cut is asked again at once and
    /// spends no attempt: every such attempt carried its time's worth of
    /// the range at the line's floor, so they end with the range.
    fn again(
        self: &Arc<Self>,
        state: &mut State,
        (host, job): (&str, &Job),
        why: String,
        (after, gained): (Option<Duration>, bool),
    ) {
        let Some(entry) = state.files.get_mut(&job.sha256) else {
            return;
        };
        let url = entry.wanted.sources[entry.source].clone();
        let Some(part) = entry.parts.get_mut(job.part) else {
            return;
        };
        if gained {
            tracing::debug!("GET {url}: {why}; its bytes came at the line's floor: asked again");
            part.state = PartState::Queued;
            self.push(state, host, &job.sha256, (job.part, job.cut), None);
            return;
        }
        part.attempts += 1;
        if part.attempts >= self.settings.attempts {
            self.next_source(state, &job.sha256, Error::Unfetched { url, why });
            return;
        }
        tracing::debug!("GET {url}: {why}; asked again");
        part.state = PartState::Queued;
        let pause = self.pause(part.attempts, after);
        let at = Instant::now() + pause;
        self.push(state, host, &job.sha256, (job.part, job.cut), Some(at));
    }

    /// The pause before attempt `attempt + 1` ([`Settings::paused`]).
    fn pause(&self, attempt: u32, after: Option<Duration>) -> Duration {
        self.settings.paused(attempt, after)
    }

    /// The file cut anew -- its ranges as its host gives them now, its
    /// partial files taken away before -- and its first range queued.
    fn recut(self: &Arc<Self>, state: &mut State, sha256: &str) {
        let cut = Self::next(state);
        let State { lanes, files, .. } = &mut *state;
        let Some(entry) = files.get_mut(sha256) else {
            return;
        };
        let host = host_of(&entry.wanted.sources[entry.source]);
        let ranges = self.lane(lanes, &host).ranges;
        // Ordering: Relaxed -- a stop flag the transfer only polls; what it does on
        // seeing it reads nothing written here before the state mutex is taken.
        entry.superseded.store(true, Ordering::Relaxed);
        entry.superseded = Arc::default();
        entry.cut = cut;
        entry.parts = fresh(&entry.wanted, self.settings.ranged, ranges);
        self.push(state, &host, sha256, (0, cut), None);
    }

    /// Whether the file came out as named: kept, or -- for one that went on
    /// from an earlier transfer -- fetched once more from its first byte.
    fn verified(self: &Arc<Self>, state: &mut State, sha256: &str, kept: Hashed, url: &str) {
        let Some(entry) = state.files.get_mut(sha256) else {
            return;
        };
        let found = match kept {
            Hashed::Other(found) => found,
            Hashed::Kept(identity) => {
                entry.status = Status::Kept(identity);
                entry.lock = None;
                // Ordering: Relaxed -- a stop flag the transfer only polls; what it does
                // on seeing it reads nothing written here before the state mutex is taken.
                entry.superseded.store(true, Ordering::Relaxed);
                state.totals.files += 1;
                if entry.resumed {
                    state.totals.resumed += 1;
                }
                self.changed.notify_all();
                return;
            }
        };
        files::discard(&entry.wanted);
        if entry.resumed && !entry.refetched {
            tracing::debug!("{url}: an earlier transfer's bytes were not its own; anew");
            entry.refetched = true;
            entry.resumed = false;
            self.recut(state, sha256);
            return;
        }
        let error = Error::NotNamed {
            url: url.to_owned(),
            why: format!("its SHA-256 is {found}, not {sha256}"),
        };
        self.failed(state, sha256, error);
    }

    /// The file's next place, with what is in its partial files kept --
    /// the same bytes wherever they come from -- or, at its last, the end.
    fn next_source(self: &Arc<Self>, state: &mut State, sha256: &str, error: Error) {
        let cut = Self::next(state);
        let Some(entry) = state.files.get_mut(sha256) else {
            return;
        };
        tracing::debug!("{}", atomos_error::said(&error));
        entry.tried.push(error);
        // The last place's answer is the file's: one place's as itself,
        // several as each.
        if entry.source + 1 >= entry.wanted.sources.len() {
            let mut tried = std::mem::take(&mut entry.tried);
            let error = match tried.len() {
                1 => tried.remove(0),
                _ => Error::Nowhere { tried },
            };
            self.failed(state, sha256, error);
            return;
        }
        entry.source += 1;
        // The ranges kept are another place's bytes: a file that comes out
        // wrong is fetched once more from its first byte.
        entry.resumed |= entry.parts.iter().any(|part| part.state == PartState::Done);
        // Ordering: Relaxed -- a stop flag the transfer only polls; what it does on
        // seeing it reads nothing written here before the state mutex is taken.
        entry.superseded.store(true, Ordering::Relaxed);
        entry.superseded = Arc::default();
        entry.cut = cut;
        // The new place says anew whether it gives ranges.
        for (index, part) in entry.parts.iter_mut().enumerate() {
            part.attempts = 0;
            if index == 0 {
                part.state = PartState::Queued;
            } else if part.state != PartState::Done {
                part.state = PartState::Unasked;
            }
        }
        let host = host_of(&entry.wanted.sources[entry.source]);
        self.push(state, &host, sha256, (0, cut), None);
    }

    /// The file cannot be had: said to whoever waits, its lock released,
    /// and every fetcher that asked for it ahead stopped.
    fn failed(&self, state: &mut State, sha256: &str, error: Error) {
        let Some(entry) = state.files.get_mut(sha256) else {
            return;
        };
        let why = atomos_error::said(&error);
        tracing::debug!("{}: {why}", entry.wanted.sources[entry.source]);
        let ahead: Vec<u64> = entry
            .askers
            .iter()
            .filter_map(|(&asker, &ahead)| ahead.then_some(asker))
            .collect();
        entry.status = Status::Failed(error);
        entry.lock = None;
        // Ordering: Relaxed -- a stop flag the transfer only polls; what it does on
        // seeing it reads nothing written here before the state mutex is taken.
        entry.superseded.store(true, Ordering::Relaxed);
        // Each is withdrawn from every file as it is stopped: none that
        // asked for this one is stopped already.
        for asker in ahead {
            state
                .askers
                .insert(asker, Some(Error::Stopped { why: why.clone() }));
            self.withdraw(state, asker);
        }
        self.changed.notify_all();
    }

    /// What fetcher `asker` asked for, no longer asked for by it: a file
    /// nobody else wants is let go, its queued ranges taken out and those
    /// in flight stopped at their next read; its partial files stay, for a
    /// later build to go on with.
    fn withdraw(&self, state: &mut State, asker: u64) {
        let State { lanes, files, .. } = state;
        let mut abandoned = Vec::new();
        for (sha256, entry) in files.iter_mut() {
            if entry.askers.remove(&asker).is_some()
                && entry.askers.is_empty()
                && matches!(entry.status, Status::Pending)
            {
                // Ordering: Relaxed -- a stop flag the transfer only polls; what it does
                // on seeing it reads nothing written here before the state mutex is taken.
                entry.superseded.store(true, Ordering::Relaxed);
                abandoned.push((sha256.clone(), host_of(&entry.wanted.sources[entry.source])));
            }
        }
        for (sha256, host) in abandoned {
            files.remove(&sha256);
            self.lane(lanes, &host)
                .queue
                .retain(|job| job.sha256 != sha256);
        }
    }

    /// Wait for a change to the file `sha256`, which is pending: or, where
    /// neither it nor its host's queue moved for longer than one of their
    /// transfers may take, its end as stalled.
    #[expect(
        clippy::disallowed_methods,
        reason = "a pending file is waited for until it would have been quiet for longer than a transfer of it may take, the fetch's own bound on a stall"
    )]
    fn waited<'s>(
        &'s self,
        mut state: MutexGuard<'s, State>,
        sha256: &str,
    ) -> MutexGuard<'s, State> {
        let Some(entry) = state.files.get(sha256) else {
            return state;
        };
        let host = host_of(&entry.wanted.sources[entry.source]);
        let (moved, size, url) = (
            entry.moved,
            entry.wanted.size,
            entry.wanted.sources[entry.source].clone(),
        );
        let lane = self.lane(&mut state.lanes, &host);
        let bound = lane.longest.max(self.attempt_budget(size, 1)) + self.longest_pause();
        let quiet = moved.max(lane.moved).elapsed();
        if quiet > bound {
            self.failed(&mut state, sha256, Error::Stalled { url, quiet });
            return state;
        }
        self.changed
            .wait_timeout(state, bound.saturating_sub(quiet))
            .unwrap_or_else(PoisonError::into_inner)
            .0
    }

    /// The longest one attempt of a transfer of `size` bytes may take on a
    /// line `shared` connections share: each hop of its redirects
    /// ([`one_hop`]), and its body at its share of the slowest line
    /// ([`Settings::shared`], [`attempt`]).
    fn attempt_budget(&self, size: u64, shared: usize) -> Duration {
        attempt(body_budget_at(
            size,
            self.settings.shared(shared),
            self.settings.body_at_least,
        ))
    }

    /// The longest a range waits before it is asked again.
    fn longest_pause(&self) -> Duration {
        self.pause(self.settings.attempts, Some(RETRY_AFTER_MOST))
    }

    /// The pause before attempt `attempt + 1` of fetcher `asker`'s, waited
    /// out unless it stops first: what stopped it, where something did.
    fn paused(&self, asker: u64, attempt: u32, after: Option<Duration>) -> Option<Error> {
        let pause = self.pause(attempt, after);
        let state = self.lock();
        #[expect(
            clippy::disallowed_methods,
            reason = "the pause before the next attempt, the fetch's own backoff, ended early once the fetch stops"
        )]
        let (state, _) = self
            .changed
            .wait_timeout_while(state, pause, |state| Self::stopped(state, asker).is_none())
            .unwrap_or_else(PoisonError::into_inner);
        Self::stopped(&state, asker)
    }

    /// [`Scheduler::transfers_ended_within`], from `state` held: a transfer
    /// can end only once the wait has let it go.
    #[expect(
        clippy::disallowed_methods,
        reason = "the transfers in flight waited for as each ends, within the scheduler's own bound"
    )]
    fn transfers_ended(&self, state: MutexGuard<'_, State>, within: Duration) -> bool {
        let (state, _) = self
            .changed
            .wait_timeout_while(state, within, |state| state.in_flight > 0)
            .unwrap_or_else(PoisonError::into_inner);
        state.in_flight == 0
    }

    /// A connection of `host`'s for fetcher `asker` to ask `url` over, one
    /// of the number the host is given, counted in flight until
    /// [`Inner::unslot`]: waited for while the host's queue moves.
    #[expect(
        clippy::disallowed_methods,
        reason = "a connection of the host's is waited for until its queue would have been quiet for longer than a transfer may take, the fetch's own bound on a stall"
    )]
    fn slot(
        &self,
        asker: u64,
        host: &str,
        url: &str,
        limit: u64,
    ) -> Result<atomos_https::Client, Error> {
        let budget = self.attempt_budget(limit, 1);
        let mut state = self.lock();
        loop {
            if let Some(stop) = Self::stopped(&state, asker) {
                return Err(stop);
            }
            let lane = self.lane(&mut state.lanes, host);
            if lane.active < lane.controller.bound() {
                lane.active += 1;
                lane.longest = lane.longest.max(budget);
                let client = lane.client.clone();
                state.in_flight += 1;
                state.totals.peak = state.totals.peak.max(state.in_flight);
                state.busy_since.get_or_insert_with(Instant::now);
                return Ok(client);
            }
            let bound = lane.longest.max(budget) + self.longest_pause();
            let quiet = lane.moved.elapsed();
            if quiet > bound {
                return Err(Error::Stalled {
                    url: url.to_owned(),
                    quiet,
                });
            }
            state = self
                .changed
                .wait_timeout(state, bound.saturating_sub(quiet))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// The connection [`Inner::slot`] gave back at its transfer's `ending`,
    /// a body it carried counted: its host's queue staffed again.
    fn unslot(
        self: &Arc<Self>,
        host: &str,
        (started, ending): (Instant, Option<Ending>),
        carried: bool,
    ) {
        let mut state = self.lock();
        self.done_in_flight(&mut state, host);
        if carried {
            state.totals.files += 1;
        }
        if let Some(ending) = ending {
            self.ended(&mut state, host, started, ending);
        }
        self.staff(&mut state, host);
        drop(state);
        self.changed.notify_all();
    }

    /// Bytes arrived for `host`, of the file `sha256` where they are one's:
    /// counted, and the file and its host marked as moving. How many
    /// transfers the scheduler carries now, every host's: they share one
    /// line.
    fn arrived(&self, host: &str, sha256: Option<&str>, bytes: u64) -> usize {
        let now = Instant::now();
        let mut state = self.lock();
        state.totals.bytes += bytes;
        if let Some(entry) = sha256.and_then(|sha256| state.files.get_mut(sha256)) {
            entry.moved = now;
        }
        Self::heard(&mut state, (Some(host), sha256), bytes, now);
        self.lane(&mut state.lanes, host).moved = now;
        state.in_flight
    }

    /// A transfer of `host`'s begun at `started` ended as `ending`: judged
    /// by its host's controller, and the host staffed anew -- probed where
    /// its count has ended.
    fn ended(self: &Arc<Self>, state: &mut State, host: &str, started: Instant, ending: Ending) {
        let controller = &mut self.lane(&mut state.lanes, host).controller;
        let before = controller.bound();
        let after = controller.ended(started, ending, Instant::now());
        if after != before {
            tracing::debug!("{host}: {after} connections, from {before} ({ending:?})");
        }
        // Judged first; then whether its count ended, and a probe with it.
        self.staff(state, host);
    }

    /// The file `sha256` went on from an earlier transfer's bytes.
    fn mark_resumed(&self, sha256: &str) {
        if let Some(entry) = self.lock().files.get_mut(sha256) {
            entry.resumed = true;
        }
    }
}

/// A worker, counted in its host's lane until it ends -- however it ends:
/// a transfer that panics, under a profile that unwinds, gives its
/// connection and its partial file back and leaves no worker counted that
/// is not there.
struct Working<'a> {
    inner: &'a Arc<Inner>,
    host: &'a str,
    /// Whether it still counts among its host's workers: until it leaves
    /// for want of work, or a panic unwinds it.
    counted: bool,
    /// The partial file of its transfer in flight, where one is: only
    /// ever while it counts.
    flying: Option<PathBuf>,
}

impl Drop for Working<'_> {
    fn drop(&mut self) {
        // Left for want of work: counted out already, nothing in flight.
        if !self.counted {
            return;
        }
        let mut state = self.inner.lock();
        self.inner.lane(&mut state.lanes, self.host).workers -= 1;
        if let Some(path) = self.flying.take() {
            self.inner.done_in_flight(&mut state, self.host);
            state.writing.remove(&path);
        }
        drop(state);
        self.inner.changed.notify_all();
    }
}

/// The ranges of a file fetched anew: the first queued, the rest unasked
/// until the first answer says the place gives ranges -- one range from a
/// host that gives none one can rely on.
fn fresh(wanted: &Wanted, ranged: u64, reliable: bool) -> Vec<Part> {
    let ranged = if reliable { ranged } else { u64::MAX };
    range::split(wanted.size, ranged)
        .into_iter()
        .enumerate()
        .map(|(index, span)| Part {
            span,
            state: if index == 0 {
                PartState::Queued
            } else {
                PartState::Unasked
            },
            attempts: 0,
        })
        .collect()
}

/// Whether a wanted file can name a file of the cache: sixty-four
/// lower-case hexadecimal digits, a place, and somewhere to fetch it.
fn nameable(wanted: &Wanted) -> bool {
    wanted.sha256.len() == 64
        && wanted
            .sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        && wanted.into.file_name().is_some()
        && !wanted.sources.is_empty()
}

/// The host of `url` with its scheme and port: what a queue is kept for.
fn host_of(url: &str) -> String {
    let (scheme, rest) = url.split_once("://").unwrap_or(("http", url));
    let authority = rest.split('/').next().unwrap_or(rest);
    format!("{scheme}://{authority}")
}

/// How many transfers share the line as one begins: those in flight, every
/// host's, and those queued that their hosts' connections start at once. A
/// body is bounded once, as it is asked ([`atomos_https::Bound`]), so the
/// first of a burst is bounded at the share the whole burst leaves it; one
/// that more join later is cut by its bound and asked again at once where
/// it kept pace (`Outcome::Lost`'s `gained`).
fn sharing(lanes: &BTreeMap<String, Lane>, in_flight: usize) -> usize {
    let starting: usize = lanes
        .values()
        .map(|lane| {
            lane.queue
                .len()
                .min(lane.controller.bound().saturating_sub(lane.active))
        })
        .sum();
    (in_flight + starting).max(1)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::Read as _;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Condvar, Mutex, MutexGuard};
    use std::time::{Duration, Instant};

    use atomos_syscall::fs::inotify::WatchFlags;
    use atomos_syscall_process::replacement::{Existing, Name, moved};
    use atomos_testkit::hosted::{Fault, Hosted};
    use atomos_testkit::own_time::own_time;
    use atomos_testkit::timeout::Timeout;

    use super::controller::Ending;
    use super::files::{self, Hashed, Identity};
    use super::{
        BUSY_PAUSE, Error, Fetcher, Inner, Job, Outcome, PartState, RETRY_AFTER_MOST, Scheduler,
        Settings, State, Status, Totals, Waited, Waits, Wanted, Working, controller, host_of,
    };
    use crate::client::body_budget_at;

    /// The host the files of these tests are at: never asked, no worker
    /// being staffed for it but where a test runs one itself.
    const HOST: &str = "http://archive.test";

    fn scheduler(settings: Settings) -> Arc<Inner> {
        Arc::new(Inner {
            settings,
            state: Mutex::default(),
            changed: Condvar::new(),
        })
    }

    fn scratch() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-fetch-scheduler-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    fn wanted_in(directory: &Path, content: &[u8]) -> Wanted {
        let sha256 = hex::encode(atomos_cryptography::digest::sha256(content));
        Wanted {
            sources: vec![format!("{HOST}/a.deb")],
            into: directory.join(format!("{sha256}.deb")),
            sha256,
            size: content.len() as u64,
            need: 1,
        }
    }

    /// `HOST`'s lane, counted as having every worker it could want: what
    /// is queued on it stays queued.
    fn unstaffed(inner: &Inner, state: &mut State) {
        inner.lane(&mut state.lanes, HOST).workers = usize::MAX;
    }

    /// `wanted` asked for by fetcher `asker`, ahead where it says, on an
    /// unstaffed lane: its first range's job, taken off the queue.
    fn asked(
        inner: &Arc<Inner>,
        state: &mut State,
        wanted: &Wanted,
        (asker, ahead): (u64, bool),
    ) -> Job {
        unstaffed(inner, state);
        state.askers.entry(asker).or_default();
        inner.enqueue(state, wanted.clone(), (asker, ahead));
        state
            .lanes
            .get_mut(HOST)
            .and_then(|lane| lane.queue.pop())
            .expect("its first range queued")
    }

    /// The identity of `content`, kept in `wanted`'s place.
    fn kept(directory: &Path, wanted: &Wanted, content: &[u8]) -> Identity {
        let path = directory.join("arrived");
        std::fs::write(&path, content).expect("arrived");
        // Over whatever is there, as a fetch keeps a file.
        moved(
            Name::path(&path),
            Name::path(&wanted.into),
            Existing::Replaced,
        )
        .expect("kept");
        let file = std::fs::File::open(&wanted.into).expect("opened");
        Identity::of(&file, &wanted.into).expect("looked at")
    }

    #[test]
    fn a_refusal_of_404_or_410_alone_says_the_place_has_not_got_it() {
        let refused = |status| Error::Refused {
            url: format!("{HOST}/a.deb"),
            status,
        };
        assert!(refused(404).absent() && refused(410).absent());
        assert!(!refused(403).absent() && !refused(500).absent());
        let stopped = Error::Stopped {
            why: "a file it needs cannot be had".to_owned(),
        };
        assert!(!stopped.absent());
    }

    #[test]
    fn a_redirect_refused_says_which_line_it_crossed() {
        let redirected = |downgrade| {
            Error::Redirected {
                from: "https://a.test/f".to_owned(),
                to: "http://b.test/f".to_owned(),
                downgrade,
            }
            .to_string()
        };
        assert_eq!(
            redirected(true),
            "https://a.test/f was redirected to http://b.test/f: \
             down from HTTPS to plain HTTP, which atomos never follows"
        );
        assert!(
            redirected(false).ends_with(
                ": another scheme for a file no hash holds, which atomos does not follow"
            )
        );
    }

    #[test]
    fn a_scheduler_says_what_it_was_made_with_and_what_it_did() {
        let settings = Settings {
            most: 2,
            ..Settings::default()
        };
        let scheduler = Scheduler::new(settings.clone());
        assert_eq!(scheduler.settings(), &settings);
        assert_eq!(scheduler.totals(), Totals::default());
        assert!(scheduler.connections().is_empty());
        assert_eq!(Fetcher::default().totals(), Totals::default());
    }

    #[test]
    fn a_restrained_host_gets_its_own_number_and_each_scheme_a_lane_of_its_own() {
        let scheduler = Scheduler::new(Settings::default());
        let mut state = scheduler.inner.lock();
        for host in [
            "http://snapshot.debian.org",
            "https://snapshot.debian.org:443",
            "https://archive.test",
        ] {
            scheduler.inner.lane(&mut state.lanes, host);
        }
        drop(state);
        assert_eq!(
            scheduler.connections(),
            BTreeMap::from([
                ("http://snapshot.debian.org".to_owned(), 2),
                ("https://archive.test".to_owned(), controller::MOST),
                ("https://snapshot.debian.org:443".to_owned(), 2),
            ])
        );
    }

    #[test]
    fn a_fetcher_stopped_asks_for_nothing_more_ahead() {
        let directory = scratch();
        let scheduler = Scheduler::new(Settings::default());
        let fetcher = scheduler.fetcher();
        let stop = Error::Stopped {
            why: "a file it needs cannot be had".to_owned(),
        };
        scheduler
            .inner
            .lock()
            .askers
            .insert(fetcher.asker, Some(stop));
        fetcher.ahead([wanted_in(directory.path(), b"never asked")]);
        let state = scheduler.inner.lock();
        assert!(state.files.is_empty() && state.lanes.is_empty());
    }

    #[test]
    fn a_fetcher_dropped_lets_go_of_what_nobody_else_asked_for() {
        let directory = scratch();
        let scheduler = Scheduler::new(Settings::default());
        let (leaving, staying) = (scheduler.fetcher(), scheduler.fetcher());
        let alone = wanted_in(directory.path(), b"asked for by the build that ends");
        let shared = wanted_in(directory.path(), b"asked for by both builds");
        let inner = &scheduler.inner;
        let mut state = inner.lock();
        asked(inner, &mut state, &alone, (leaving.asker, true));
        let first = asked(inner, &mut state, &shared, (leaving.asker, false));
        inner.enqueue(&mut state, shared.clone(), (staying.asker, false));
        // Both queued again, as a worker would leave them waiting.
        let again = Job {
            sha256: alone.sha256.clone(),
            ..first.clone()
        };
        state
            .lanes
            .get_mut(HOST)
            .expect("its lane")
            .queue
            .extend([again, first]);
        let superseded = Arc::clone(&state.files[&alone.sha256].superseded);
        drop(state);
        drop(leaving);
        let state = inner.lock();
        // Ordering: Relaxed -- the store was made on this thread, under the state mutex
        // taken again here; only the flag's own value is read.
        assert!(
            superseded.load(Ordering::Relaxed),
            "stopped at its next read"
        );
        assert_eq!(state.files.keys().collect::<Vec<_>>(), [&shared.sha256]);
        let queue = &state.lanes[HOST].queue;
        assert!(queue.len() == 1 && queue[0].sha256 == shared.sha256);
        assert_eq!(
            state.files[&shared.sha256]
                .askers
                .keys()
                .collect::<Vec<_>>(),
            [&staying.asker]
        );
    }

    #[test]
    fn the_totals_count_a_transfer_still_in_flight_as_busy() {
        let inner = scheduler(Settings::default());
        inner.lock().busy_since = Instant::now().checked_sub(BUSY_PAUSE);
        assert!(inner.totals().busy >= BUSY_PAUSE);
    }

    #[test]
    fn a_range_whose_partial_file_an_earlier_transfer_still_writes_waits_its_turn() {
        let directory = scratch();
        let inner = scheduler(Settings::default());
        let wanted = wanted_in(directory.path(), b"written by another transfer");
        let mut state = inner.lock();
        let job = asked(&inner, &mut state, &wanted, (1, false));
        let path = files::partial(&wanted, 0);
        state.writing.insert(path.clone());
        assert!(inner.task(&mut state, &job, HOST).is_none());
        let again = state.lanes[HOST].queue.clone();
        assert_eq!(again.len(), 1, "queued again");
        assert!(again[0].not_before.is_some() && again[0].cut == job.cut);
        assert_eq!(
            state.files[&wanted.sha256].parts[0].state,
            PartState::Queued
        );
        // Once that transfer ends, the range is this one's.
        state.writing.clear();
        let task = inner.task(&mut state, &again[0], HOST).expect("its task");
        assert_eq!(task.path, path);
        assert!(state.writing.contains(&path));
        assert_eq!(
            state.files[&wanted.sha256].parts[0].state,
            PartState::Active
        );
    }

    #[test]
    fn a_partial_file_of_a_cut_superseded_is_taken_away_only_where_nothing_needs_it() {
        let directory = scratch();
        let inner = scheduler(Settings::default());
        let content = b"cut anew while a range was in flight";
        let wanted = wanted_in(directory.path(), content);
        let mut state = inner.lock();
        asked(&inner, &mut state, &wanted, (1, false));
        assert!(
            !Inner::outgrown(None, 0),
            "a file nobody asks for keeps its own"
        );
        let entry = state.files.get_mut(&wanted.sha256).expect("asked");
        // No lock held: another build may be writing it.
        assert!(!Inner::outgrown(Some(&*entry), 7));
        let lock = files::locked(&wanted).expect("looked").expect("free");
        entry.lock = Some(Arc::new(lock));
        assert!(
            Inner::outgrown(Some(&*entry), 7),
            "no range of the cut begins there"
        );
        assert!(
            !Inner::outgrown(Some(&*entry), 0),
            "the cut's own first range"
        );
        entry.status = Status::Failed(Error::Stopped {
            why: "given up".to_owned(),
        });
        assert!(
            !Inner::outgrown(Some(&*entry), 7),
            "kept for whoever asks next"
        );
        entry.lock = None;
        entry.status = Status::Kept(kept(directory.path(), &wanted, content));
        assert!(Inner::outgrown(Some(&*entry), 0));
    }

    #[test]
    fn what_a_transfer_comes_to_is_applied_to_its_own_cut_alone() {
        let directory = scratch();
        let inner = scheduler(Settings::default());
        let wanted = wanted_in(directory.path(), b"settled");
        let mut state = inner.lock();
        let job = asked(&inner, &mut state, &wanted, (1, false));
        // A transfer of another cut: nothing of this one's changes.
        let earlier = Job {
            cut: job.cut + 100,
            ..job.clone()
        };
        assert!(
            inner
                .settle(&mut state, (HOST, &earlier), Outcome::Done, None)
                .is_none()
        );
        assert_eq!(
            state.files[&wanted.sha256].parts[0].state,
            PartState::Queued
        );
        // Stopped: only when the file last moved.
        let before = state.files[&wanted.sha256].moved;
        assert!(
            inner
                .settle(&mut state, (HOST, &job), Outcome::Stopped, None)
                .is_none()
        );
        let entry = &state.files[&wanted.sha256];
        assert!(entry.moved >= before && matches!(entry.status, Status::Pending));
        // Present: another build kept it, and nothing of this one's is left
        // until it is had.
        let superseded = Arc::clone(&entry.superseded);
        assert!(
            inner
                .settle(&mut state, (HOST, &job), Outcome::Present, None)
                .is_none()
        );
        assert!(!state.files.contains_key(&wanted.sha256));
        // Ordering: Relaxed -- the store was made on this thread, so program order
        // suffices; only the flag's own value is read.
        assert!(superseded.load(Ordering::Relaxed));
    }

    #[test]
    fn another_build_holding_the_file_is_waited_for_then_given_up_as_held() {
        let directory = scratch();
        let inner = scheduler(Settings::default());
        let wanted = wanted_in(directory.path(), b"held by another build");
        let mut state = inner.lock();
        let job = asked(&inner, &mut state, &wanted, (1, true));
        let busy = |state: &mut State, written| {
            inner.settle(state, (HOST, &job), Outcome::Busy(written), None);
        };
        busy(&mut state, 5);
        let entry = &state.files[&wanted.sha256];
        assert!(matches!(entry.foreign, Some((5, _))));
        assert_eq!(entry.parts[0].state, PartState::Queued);
        let queue = &state.lanes[HOST].queue;
        assert!(
            queue.len() == 1 && queue[0].not_before.is_some(),
            "looked at again"
        );
        // It wrote more: waited for anew, and heard by a wait for it.
        inner.wait_began(&mut state, 1, &wanted.sha256);
        busy(&mut state, 9);
        assert!(matches!(state.files[&wanted.sha256].foreign, Some((9, _))));
        assert_eq!(
            state.waits[&1].current.as_ref().map(|wait| wait.came),
            Some(4),
            "what the other build wrote since it was looked at"
        );
        assert!(matches!(
            state.files[&wanted.sha256].status,
            Status::Pending
        ));
        // Nothing more for as long as a fetch of it goes without a byte
        // (`Settings::silence`): still waited for. A moment past it: given
        // up, and the build that asked for it ahead stopped.
        let silence = inner.settings.silence(wanted.sources.len());
        let (_, since) = state.files[&wanted.sha256]
            .foreign
            .expect("its holder's last write");
        let busy_at = |state: &mut State, at| {
            inner.settle_at(state, (HOST, &job), (Outcome::Busy(9), None), at);
        };
        busy_at(&mut state, since + silence);
        assert!(matches!(
            state.files[&wanted.sha256].status,
            Status::Pending
        ));
        busy_at(&mut state, since + silence + Duration::from_millis(1));
        assert!(matches!(
            &state.files[&wanted.sha256].status,
            Status::Failed(Error::Held { into, quiet }) if *into == wanted.into && !quiet.is_zero()
        ));
        assert!(matches!(state.askers[&1], Some(Error::Stopped { .. })));
    }

    #[test]
    fn what_comes_of_a_file_nobody_asks_for_any_more_changes_nothing() {
        let directory = scratch();
        let inner = scheduler(Settings::default());
        let gone = "0".repeat(64);
        let job = Job {
            sha256: gone.clone(),
            part: 0,
            cut: 1,
            sequence: 1,
            not_before: None,
        };
        let url = format!("{HOST}/gone.deb");
        let mut state = inner.lock();
        unstaffed(&inner, &mut state);
        inner.joined(&mut state, &job, Ok(Hashed::Other(String::new())), &url);
        inner.again(
            &mut state,
            (HOST, &job),
            "cut short".to_owned(),
            (None, false),
        );
        inner.recut(&mut state, &gone);
        inner.verified(&mut state, &gone, Hashed::Other(String::new()), &url);
        let missing = Error::Refused { url, status: 404 };
        inner.next_source(&mut state, &gone, missing.clone());
        inner.failed(&mut state, &gone, missing);
        let mut state = inner.waited(state, &gone);
        assert!(state.files.is_empty() && state.lanes[HOST].queue.is_empty());
        // A range no cut of a file has: nothing of the file's changes.
        let wanted = wanted_in(directory.path(), b"one range");
        let first = asked(&inner, &mut state, &wanted, (1, false));
        let beyond = Job { part: 9, ..first };
        inner.again(
            &mut state,
            (HOST, &beyond),
            "cut short".to_owned(),
            (None, false),
        );
        inner.settle(&mut state, (HOST, &beyond), Outcome::Busy(0), None);
        let entry = &state.files[&wanted.sha256];
        assert!(entry.parts.len() == 1 && entry.parts[0].attempts == 0);
        drop(state);
        inner.mark_resumed(&gone);
        assert!(!inner.lock().files.contains_key(&gone));
    }

    /// A range cut short after bytes that came at its share of the floor is
    /// queued again at once, its attempts as they were; one that did not
    /// gain spends one and waits its pause.
    #[test]
    fn a_range_cut_short_spends_an_attempt_only_where_its_bytes_did_not_gain() {
        let directory = scratch();
        let inner = scheduler(Settings::default());
        let mut state = inner.lock();
        let wanted = wanted_in(directory.path(), b"one range");
        let lost = |gained| Outcome::Lost {
            why: "cut short after 9 bytes".to_owned(),
            gained,
        };
        let queued = |state: &mut State| {
            state
                .lanes
                .get_mut(HOST)
                .and_then(|lane| lane.queue.pop())
                .expect("its range queued again")
        };
        let job = asked(&inner, &mut state, &wanted, (1, false));
        inner.settle(&mut state, (HOST, &job), lost(true), None);
        let part = &state.files[&wanted.sha256].parts[0];
        assert_eq!((part.attempts, part.state), (0, PartState::Queued));
        let again = queued(&mut state);
        assert_eq!(again.not_before, None, "asked again at once");
        inner.settle(&mut state, (HOST, &again), lost(false), None);
        let part = &state.files[&wanted.sha256].parts[0];
        assert_eq!((part.attempts, part.state), (1, PartState::Queued));
        assert!(queued(&mut state).not_before.is_some(), "after its pause");
    }

    #[test]
    fn ranges_given_for_a_file_gone_recut_or_no_longer_pending_ask_for_nothing() {
        let directory = scratch();
        let inner = scheduler(Settings {
            ranged: 1,
            ..Settings::default()
        });
        let content: Vec<u8> = (0..=255u8).cycle().take(400).collect();
        let wanted = wanted_in(directory.path(), &content);
        let lock = Arc::new(files::locked(&wanted).expect("looked").expect("free"));
        let first = {
            let mut state = inner.lock();
            asked(&inner, &mut state, &wanted, (1, false))
        };
        // What is queued, and each range's state.
        let seen = |inner: &Inner| {
            let state = inner.lock();
            let parts: Vec<PartState> = state
                .files
                .get(&wanted.sha256)
                .map_or_else(Vec::new, |entry| {
                    entry.parts.iter().map(|part| part.state).collect()
                });
            (state.lanes[HOST].queue.len(), parts)
        };
        let before = seen(&inner);
        assert_eq!(
            before,
            (
                0,
                vec![
                    PartState::Queued,
                    PartState::Unasked,
                    PartState::Unasked,
                    PartState::Unasked
                ]
            ),
            "the first range taken, the others unasked"
        );
        // A file no entry is held for any more.
        let gone = "0".repeat(64);
        inner.ranges_given(HOST, (&gone, first.cut), &lock);
        assert!(
            !inner.lock().files.contains_key(&gone),
            "nothing made for it"
        );
        assert_eq!(seen(&inner), before);
        // An answer to a cut the file no longer has.
        inner.ranges_given(HOST, (&wanted.sha256, first.cut + 1), &lock);
        assert_eq!(seen(&inner), before);
        assert!(
            inner.lock().files[&wanted.sha256].lock.is_none(),
            "no lock taken on"
        );
        // The file, of this cut, failed meanwhile.
        inner
            .lock()
            .files
            .get_mut(&wanted.sha256)
            .expect("asked")
            .status = Status::Failed(Error::Refused {
            url: wanted.sources[0].clone(),
            status: 404,
        });
        inner.ranges_given(HOST, (&wanted.sha256, first.cut), &lock);
        assert_eq!(seen(&inner), before);
        // Pending again, of this cut: its three other ranges asked for.
        inner
            .lock()
            .files
            .get_mut(&wanted.sha256)
            .expect("asked")
            .status = Status::Pending;
        inner.ranges_given(HOST, (&wanted.sha256, first.cut), &lock);
        assert_eq!(seen(&inner), (3, vec![PartState::Queued; 4]));
    }

    #[test]
    fn a_wait_for_a_file_ends_as_stalled_where_nothing_moved_for_longer_than_a_transfer_may_take() {
        let directory = scratch();
        let inner = scheduler(Settings::default());
        let wanted = wanted_in(directory.path(), b"never moved");
        let mut state = inner.lock();
        asked(&inner, &mut state, &wanted, (1, false));
        let bound = inner.attempt_budget(wanted.size, 1) + inner.longest_pause();
        let long_ago = Instant::now()
            .checked_sub(bound + BUSY_PAUSE)
            .expect("a machine up longer than a transfer may take");
        if let Some(entry) = state.files.get_mut(&wanted.sha256) {
            entry.moved = long_ago;
        }
        inner.lane(&mut state.lanes, HOST).moved = long_ago;
        let state = inner.waited(state, &wanted.sha256);
        assert!(matches!(
            &state.files[&wanted.sha256].status,
            Status::Failed(Error::Stalled { url, quiet }) if *url == wanted.sources[0] && *quiet > bound
        ));
    }

    #[test]
    fn a_small_file_waits_for_a_connection_of_its_hosts_and_a_host_that_frees_none_is_stalled() {
        let inner = scheduler(Settings {
            most: 1,
            ..Settings::default()
        });
        let url = format!("{HOST}/InRelease");
        {
            let mut state = inner.lock();
            state.askers.insert(1, None);
            inner.lane(&mut state.lanes, HOST).active = 1;
            state.in_flight = 1;
        }
        std::thread::scope(|scope| {
            let freeing = scope.spawn(|| {
                inner.unslot(HOST, (Instant::now(), Some(Ending::Answered)), false);
            });
            let slot = inner.slot(1, HOST, &url, 64);
            freeing.join().expect("the freeing thread");
            assert!(slot.is_ok(), "the connection freed is its");
        });
        // The one connection taken, and nothing moving for longer than any
        // transfer of the host's may take: at once where it moved that
        // long ago, and after waiting where it is a moment short of it.
        let bound = inner.attempt_budget(64, 1) + inner.longest_pause();
        for (ago, waits) in [
            (bound + BUSY_PAUSE, false),
            (bound.saturating_sub(BUSY_PAUSE), true),
        ] {
            let mut state = inner.lock();
            let lane = inner.lane(&mut state.lanes, HOST);
            let moved = Instant::now()
                .checked_sub(ago)
                .expect("a machine up longer than a transfer may take");
            lane.moved = moved;
            drop(state);
            // "At once" is counted in the asking thread's own time, which
            // holds a wait on the host's queue and not a loaded machine's
            // run queue: on the clock it was a budget of 50 ms (§5d rule
            // 45). The wait is held by the clock from when the host last
            // moved, a lower bound that load only lengthens.
            let (slotted, took) = own_time(|| inner.slot(1, HOST, &url, 64));
            let returned = Instant::now();
            assert!(matches!(
                slotted,
                Err(Error::Stalled { url: stalled, .. }) if stalled == url
            ));
            if waits {
                assert!(returned >= moved + bound, "stalled before its bound");
            } else {
                assert!(took < BUSY_PAUSE / 2, "{took:?}");
            }
        }
    }

    #[test]
    fn the_end_of_every_transfer_is_told_to_whoever_waits_for_it_and_one_in_flight_is_not() {
        let scheduler = Scheduler::new(Settings::default());
        let inner = &scheduler.inner;
        assert!(
            scheduler.transfers_ended_within(Duration::ZERO),
            "none ever began"
        );
        {
            let mut state = inner.lock();
            inner.lane(&mut state.lanes, HOST).active = 1;
            state.in_flight = 1;
        }
        // One in flight that does not end: the bound, the case's subject,
        // passes and says so.
        let waited = Instant::now();
        assert!(!scheduler.transfers_ended_within(BUSY_PAUSE));
        assert!(waited.elapsed() >= BUSY_PAUSE, "{:?}", waited.elapsed());
        // Its end, as a small file's transfer gives its connection back,
        // wakes the wait: made only while the wait waits, since the state
        // is held from before the transfer's thread starts until the wait
        // lets it go -- and long before the wait's own bound.
        std::thread::scope(|scope| {
            let state = inner.lock();
            scope.spawn(|| inner.unslot(HOST, (Instant::now(), Some(Ending::Answered)), false));
            let (ended, took) =
                own_time(|| inner.transfers_ended(state, Timeout::Start.duration()));
            assert!(ended, "told of the end");
            assert!(
                took < Timeout::Answer.duration(),
                "woken by its end: {took:?}"
            );
        });
        assert_eq!(inner.lock().in_flight, 0);
    }

    /// What is logged on this thread while `run` runs, at every level --
    /// tracing's own lines among them, which no build shows but `-v`.
    fn traced(run: impl FnOnce()) -> Vec<String> {
        #[derive(Default)]
        struct Lines(Mutex<Vec<String>>);
        struct Message<'a>(&'a mut String);
        impl tracing::field::Visit for Message<'_> {
            fn record_debug(&mut self, _: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                use std::fmt::Write as _;
                let _ = write!(self.0, "{value:?}");
            }
        }
        impl tracing::Subscriber for &'static Lines {
            fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }
            fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
            fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
            fn event(&self, event: &tracing::Event<'_>) {
                let mut line = String::new();
                event.record(&mut Message(&mut line));
                self.0.lock().expect("the lines").push(line);
            }
            fn enter(&self, _: &tracing::span::Id) {}
            fn exit(&self, _: &tracing::span::Id) {}
        }
        let lines: &'static Lines = Box::leak(Box::default());
        // Heard whichever test of the process reached a line first
        // (`atomos_testkit::heard::unheard_known`).
        atomos_testkit::heard::unheard_known();
        tracing::subscriber::with_default(lines, run);
        lines.0.lock().expect("the lines").clone()
    }

    #[test]
    fn a_hosts_number_halves_when_it_refuses_comes_back_after_a_quiet_and_each_change_is_said() {
        let inner = scheduler(Settings::default());
        let refused = Ending::Refused {
            status: 429,
            retry_after: false,
        };
        let lines = traced(|| {
            let mut state = inner.lock();
            // Begun once the host's lane was: one begun before its epoch is
            // no evidence.
            let before = Instant::now()
                .checked_sub(BUSY_PAUSE)
                .expect("a machine up longer than a pause");
            inner.lane(&mut state.lanes, HOST);
            inner.ended(&mut state, HOST, before, refused);
            assert_eq!(state.lanes[HOST].controller.bound(), 16);
            let started = Instant::now();
            inner.ended(&mut state, HOST, started, refused);
            assert_eq!(state.lanes[HOST].controller.bound(), 8);
            // An answer changes nothing, and says nothing.
            inner.ended(&mut state, HOST, started, Ending::Answered);
            // Refused a quiet ago, and eight answered at eight since: sixteen
            // again once its host is staffed.
            let long_ago = Instant::now()
                .checked_sub(controller::QUIET_MOST * 2)
                .expect("a machine up longer than two quiets");
            let lane = inner.lane(&mut state.lanes, HOST);
            lane.controller = controller::Controller::new(16, long_ago);
            lane.controller.ended(long_ago, refused, long_ago);
            for _ in 0..controller::LOSS_SAMPLE {
                lane.controller.ended(long_ago, Ending::Answered, long_ago);
            }
            assert_eq!(lane.controller.bound(), 8);
            inner.staff(&mut state, HOST);
            assert_eq!(state.lanes[HOST].controller.bound(), 16);
            assert_eq!(state.lanes[HOST].workers, 0, "nothing queued, no worker");
        });
        assert_eq!(
            lines,
            [
                format!("{HOST}: 8 connections, from 16 ({refused:?})"),
                format!("{HOST}: 16 connections, from 8 after a quiet"),
            ]
        );
    }

    #[test]
    fn a_worker_however_it_ends_gives_back_its_count_its_connection_and_its_partial_file() {
        let inner = scheduler(Settings::default());
        let path = PathBuf::from(".0000.0.partial");
        {
            let mut state = inner.lock();
            let lane = inner.lane(&mut state.lanes, HOST);
            lane.workers = 2;
            lane.active = 1;
            state.in_flight = 1;
            state.writing.insert(path.clone());
        }
        // Left for want of work: counted out already, nothing in flight.
        drop(Working {
            inner: &inner,
            host: HOST,
            counted: false,
            flying: None,
        });
        assert_eq!(inner.lock().lanes[HOST].workers, 2);
        // Unwound between two transfers: its count alone.
        drop(Working {
            inner: &inner,
            host: HOST,
            counted: true,
            flying: None,
        });
        let state = inner.lock();
        let lane = &state.lanes[HOST];
        assert_eq!((lane.workers, lane.active), (1, 1));
        drop(state);
        // Unwound by a panic in the middle of a transfer.
        let unwound = std::panic::catch_unwind(|| {
            let _working = Working {
                inner: &inner,
                host: HOST,
                counted: true,
                flying: Some(path.clone()),
            };
            panic!("a transfer that panics");
        });
        assert!(unwound.is_err());
        let state = inner.lock();
        let lane = &state.lanes[HOST];
        assert_eq!((lane.workers, lane.active, state.in_flight), (0, 0, 0));
        assert!(state.writing.is_empty());
    }

    #[test]
    fn a_worker_waits_out_a_pause_and_passes_over_spent_jobs() {
        let inner = scheduler(Settings {
            most: 1,
            ..Settings::default()
        });
        let spent = |sequence, not_before| Job {
            sha256: "0".repeat(64),
            part: 0,
            cut: 1,
            sequence,
            not_before,
        };
        {
            let mut state = inner.lock();
            let lane = inner.lane(&mut state.lanes, HOST);
            lane.workers = 1;
            lane.queue.push(spent(1, None));
            lane.queue.push(spent(2, Some(Instant::now() + BUSY_PAUSE)));
        }
        let started = Instant::now();
        inner.work(HOST);
        assert!(started.elapsed() >= BUSY_PAUSE, "the pause waited out");
        let state = inner.lock();
        let lane = &state.lanes[HOST];
        assert!(lane.queue.is_empty(), "both passed over");
        assert_eq!((lane.workers, lane.active, state.in_flight), (0, 0, 0));
    }

    #[test]
    fn a_file_kept_and_replaced_since_is_held_to_its_hash_where_it_is() {
        let directory = scratch();
        let content = b"kept, then replaced by the same bytes";
        let wanted = wanted_in(directory.path(), content);
        let scheduler = Scheduler::new(Settings::default());
        let fetcher = scheduler.fetcher();
        let identity = kept(directory.path(), &wanted, content);
        {
            let mut state = scheduler.inner.lock();
            asked(
                &scheduler.inner,
                &mut state,
                &wanted,
                (fetcher.asker, false),
            );
            if let Some(entry) = state.files.get_mut(&wanted.sha256) {
                entry.status = Status::Kept(identity);
            }
        }
        std::fs::remove_file(&wanted.into).expect("taken away");
        std::fs::write(&wanted.into, content).expect("another file of the same bytes");
        let mut read = Vec::new();
        fetcher
            .have(&wanted)
            .expect("held to its hash")
            .read_to_end(&mut read)
            .expect("read");
        assert_eq!(read, content);
        assert!(!scheduler.inner.lock().files.contains_key(&wanted.sha256));
    }

    #[test]
    fn a_transfer_of_a_cut_superseded_in_flight_stops_and_takes_its_partial_file_away() {
        let hosted = Hosted::start();
        let directory = scratch();
        let content: Vec<u8> = (0..=255u8).cycle().take(400).collect();
        // A byte every twentieth of a second: in flight until stopped.
        let fault = Fault {
            slow: Some(20),
            ..Fault::default()
        };
        hosted.host("/large.deb", content.clone(), fault);
        let url = hosted.url("/large.deb");
        let host = host_of(&url);
        let wanted = Wanted {
            sources: vec![url],
            ..wanted_in(directory.path(), &content)
        };
        // One connection: the ranges its first answer has asked for are
        // left to the test's worker, which finds them spent.
        let inner = scheduler(Settings {
            ranged: 1,
            most: 1,
            ..Settings::default()
        });
        let lock = Arc::new(files::locked(&wanted).expect("looked").expect("free"));
        {
            let mut state = inner.lock();
            // The one worker is the test's own.
            inner.lane(&mut state.lanes, &host).workers = 1;
            inner.enqueue(&mut state, wanted.clone(), (1, false));
            let entry = state.files.get_mut(&wanted.sha256).expect("asked");
            assert_eq!(entry.parts.len(), 4);
            entry.lock = Some(Arc::clone(&lock));
        }
        let partial = files::partial(&wanted, 0);
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| inner.work(&host));
            // In flight: its first byte written to its partial file, as
            // the kernel tells of each write in the file's directory.
            let writes = WatchFlags::CREATE | WatchFlags::MODIFY;
            let streaming =
                atomos_testkit::watched::until(directory.path(), writes, Timeout::Answer, || {
                    std::fs::metadata(&partial).is_ok_and(|metadata| metadata.len() > 0)
                });
            assert!(
                streaming,
                "its first range never arrived: {:?}",
                hosted.heard()
            );
            // Kept meanwhile, as far as this transfer knows by another.
            let identity = kept(directory.path(), &wanted, &content);
            let mut state = inner.lock();
            let entry = state.files.get_mut(&wanted.sha256).expect("asked");
            // Ordering: Relaxed -- a stop flag the transfer only polls; the worker reads
            // the status written next only under the state mutex, held here.
            entry.superseded.store(true, Ordering::Relaxed);
            entry.status = Status::Kept(identity);
            drop(state);
            worker.join().expect("the worker");
        });
        assert!(!partial.exists(), "nothing left of the cut");
        assert_eq!(std::fs::read(&wanted.into).expect("kept"), content);
        let state = inner.lock();
        assert!(state.writing.is_empty() && state.in_flight == 0);
    }

    #[test]
    fn a_request_nobody_answers_is_given_up_after_one_hop_and_asked_again_after_the_pause() {
        // Each wait a lost request runs into before it is asked again: the
        // name not looked up (20 s), no connection (10), the request not
        // taken (10), no answer begun (30) -- then the pause before the
        // second attempt.
        let hop = 20 + 10 + 10 + 30;
        let settings = Settings {
            pause: Duration::from_secs(3),
            ..Settings::default()
        };
        assert_eq!(settings.unanswered().as_secs(), hop + 3);
        assert_eq!(Settings::default().unanswered(), Duration::from_secs(71));
        // One attempt's budget is that hop at the first request and at each
        // of five redirects, and its body.
        let inner = scheduler(Settings::default());
        assert_eq!(
            inner.attempt_budget(64, 1).as_secs(),
            hop * 6 + crate::client::BODY_AT_LEAST.as_secs()
        );
    }

    /// Requirement: a small file's bytes are had within the time they are
    /// given, every wait for a connection among it; a connection that
    /// comes with none of it left makes no request and is given back.
    /// Technique: boundary value, no time left. Oracle: the host hears no
    /// request, and the one connection it is given serves the next fetch.
    #[test]
    fn a_fetch_with_no_time_left_once_it_has_its_connection_asks_nothing_and_gives_it_back() {
        let hosted = Hosted::start();
        hosted.host("/InRelease", b"release".to_vec(), Fault::default());
        let url = hosted.url("/InRelease");
        let fetcher = Scheduler::new(Settings {
            most: 1,
            ..Settings::default()
        })
        .fetcher();
        let refused = fetcher.bytes_within(&url, 64, Duration::ZERO);
        assert!(
            matches!(&refused, Err(Error::Unfetched { why, .. })
                if why == "not had in the 0ns a file of at most 64 bytes is given"),
            "{refused:?}"
        );
        assert!(hosted.heard().is_empty(), "asked: {:?}", hosted.heard());
        assert_eq!(
            fetcher.bytes(&url, 64).expect("had with its time"),
            b"release"
        );
        assert_eq!(hosted.heard().len(), 1);
    }

    #[test]
    fn a_body_is_given_its_share_of_the_slowest_line_and_a_fetch_its_longest_silence() {
        let settings = Settings::default();
        assert_eq!(settings.shared(1), 128 << 10);
        assert_eq!(settings.shared(16), 8 << 10);
        assert_eq!(settings.shared(0), 128 << 10, "never shared by none");
        let crawling = Settings {
            slowest: 3,
            ..Settings::default()
        };
        assert_eq!(crawling.shared(16), 1, "never nothing a second");
        // The least share: of the most any host carries at once.
        assert_eq!(settings.most_at_once(), controller::MOST);
        let restrained = Settings {
            restrained: BTreeMap::from([("http://a.test".to_owned(), 40)]),
            ..Settings::default()
        };
        assert_eq!(restrained.most_at_once(), 40);
        assert_eq!(settings.paused(1, None), Duration::from_secs(1));
        assert_eq!(settings.paused(3, None), Duration::from_secs(4));
        assert_eq!(
            settings.paused(1, Some(Duration::from_secs(600))),
            RETRY_AFTER_MOST
        );
        // Four attempts at one place and one that waits for a connection,
        // each six hops of 70 s, 30 s standing still and a minute's pause.
        assert_eq!(settings.silence(1), Duration::from_secs(5 * 510));
        assert_eq!(settings.silence(2), Duration::from_secs(9 * 510));
        assert_eq!(
            settings.silence(0),
            settings.silence(1),
            "a file is at a place"
        );
    }

    #[test]
    fn a_wait_hears_its_files_and_their_host_and_is_credited_once_its_last_thread_ends() {
        let directory = scratch();
        let inner = scheduler(Settings::default());
        let wanted = wanted_in(directory.path(), b"waited for");
        let later = Wanted {
            sources: vec![format!("{HOST}/later.deb")],
            ..wanted_in(directory.path(), b"waited for later")
        };
        let waits = Waits {
            inner: Arc::clone(&inner),
            asker: 1,
        };
        assert_eq!(waits.read(), Waited::default(), "nothing waited for yet");
        let mut state = inner.lock();
        asked(&inner, &mut state, &wanted, (1, true));
        asked(&inner, &mut state, &later, (1, true));
        // Two threads of the fetcher's wait for one file, a third for
        // another: one wait.
        inner.wait_began(&mut state, 1, &wanted.sha256);
        inner.wait_began(&mut state, 1, &wanted.sha256);
        inner.wait_began(&mut state, 1, &later.sha256);
        // A file nobody asked for is waited for by nobody.
        inner.wait_began(&mut state, 1, "not asked");
        drop(state);
        inner.arrived(HOST, Some(&wanted.sha256), 5);
        inner.arrived(HOST, Some(&later.sha256), 7);
        // A small file's bytes from the host of a file waited for: its
        // queue moves. Another host's: no wait's.
        inner.arrived(HOST, None, 100);
        inner.arrived("http://elsewhere.test", None, 1_000);
        let read = waits.read();
        let current = read.current.clone().expect("under way");
        // Named by the file waited for the longest.
        assert_eq!(current.url, wanted.sources[0]);
        assert_eq!((current.size, current.came), (wanted.size, 112));
        assert_eq!(current.silence, Settings::default().silence(1));
        assert!(current.quiet <= current.lasted, "{current:?}");
        assert!(read.credited <= current.lasted, "{read:?}");
        // Another fetcher's: nothing.
        let other = Waits {
            inner: Arc::clone(&inner),
            asker: 2,
        };
        assert_eq!(other.read(), Waited::default());
        // The first given up: named by the one still fetched; both, by the
        // longest waited for; neither known any more, by none.
        let named = |state: MutexGuard<'_, State>| {
            drop(state);
            waits.read().current.map(|wait| wait.url)
        };
        let failed = |wanted: &Wanted| {
            Status::Failed(Error::Stalled {
                url: wanted.sources[0].clone(),
                quiet: Duration::ZERO,
            })
        };
        let mut state = inner.lock();
        state.files.get_mut(&wanted.sha256).expect("asked").status = failed(&wanted);
        assert_eq!(named(state), Some(later.sources[0].clone()));
        let mut state = inner.lock();
        state.files.get_mut(&later.sha256).expect("asked").status = failed(&later);
        assert_eq!(named(state), Some(wanted.sources[0].clone()));
        let mut state = inner.lock();
        state.files.clear();
        assert_eq!(named(state), None);
        let mut state = inner.lock();
        Inner::wait_ended(&mut state, 1, &wanted.sha256);
        Inner::wait_ended(&mut state, 1, &later.sha256);
        assert!(state.waits[&1].current.is_some(), "a thread waits still");
        Inner::wait_ended(&mut state, 1, &wanted.sha256);
        let ended = &state.waits[&1];
        assert!(ended.current.is_none() && ended.files.is_empty());
        let credited = ended.credited;
        // A thread that waits no more where none did: nothing.
        Inner::wait_ended(&mut state, 1, &wanted.sha256);
        Inner::wait_ended(&mut state, 2, &wanted.sha256);
        assert_eq!(state.waits[&1].credited, credited);
        drop(state);
        assert!(
            credited >= current.lasted,
            "the wait's whole time, its bytes still came"
        );
        assert_eq!(
            waits.read(),
            Waited {
                credited,
                current: None
            }
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// On a line at the slowest rate waited out, shared alike by as
        /// many transfers as its host is given, no body is given up:
        /// each body's budget holds its length at its share -- for every
        /// size the catalogue may give a package (packagefloor).
        #[test]
        fn no_body_is_given_up_on_a_line_at_the_floor_however_many_share_it(
            size in 0u64..(1 << 40),
            shared in 1usize..=(2 * controller::MOST),
        ) {
            let settings = Settings::default();
            let budget = body_budget_at(size, settings.shared(shared), settings.body_at_least);
            // Its time at an equal share, in microseconds, rounded up.
            let takes = (u128::from(size) * shared as u128 * 1_000_000)
                .div_ceil(u128::from(settings.slowest));
            proptest::prop_assert!(budget.as_micros() + 1 >= takes, "{budget:?} for {size} bytes among {shared}");
        }
    }
}
