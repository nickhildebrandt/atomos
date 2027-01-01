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

use atomos_cryptography::tls::revocation::Checked;
use atomos_journal::entry::FieldName;
use atomos_uri::Reference;

use crate::client::body_budget_at;
use controller::{Controller, Ending};
use files::{Hashed, Identity, Lock};
use range::Span;
use waits::Waiting;

pub use waits::{Wait, Waited, Waits};

atomos_error::error! {
    /// Why a file could not be had.
    #[derive(Debug, Clone)]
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

/// One request whose answer is read as it arrives, never kept whole by the
/// fetcher ([`Fetcher::exchange`]): Git's protocol, whose answer to a POST
/// is a pack the reader streams into its file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exchange<'a> {
    /// Where it is asked: an HTTPS address.
    pub url: &'a str,
    /// Its headers beside the client's own, each its name and its value.
    pub headers: &'a [(&'a str, &'a str)],
    /// Its body and the body's media type, for a POST; none for a GET.
    pub body: Option<(&'a str, &'a [u8])>,
    /// The most bytes its answer's body may be.
    pub limit: u64,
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
/// archive's policy ([`atomos_http_agent::policy::ARCHIVE`]), one figure for one
/// silence. Measured on a build machine, idle and beside twice its cores in
/// load (2026-12-26, 60 bodies of db-ip, GitHub and deb.debian.org): the
/// longest gap between two reads was 60.7 ms, none reached 100 ms; thirty
/// seconds outlast seven losses of one segment in a row at TCP's least
/// retransmission timeout.
/// A body that comes steadily, however slowly, never stands still this
/// long: at `client::SLOWEST` a TLS record of 16 KiB arrives every
/// eighth of a second.
pub const STILL: Duration = atomos_http_agent::policy::ARCHIVE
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
    atomos_http_agent::policy::ARCHIVE.step_times().total()
}

/// The longest one attempt whose body is given `body` may take: each hop
/// of its redirects ([`one_hop`]), and its body. The whole each request is
/// given ([`atomos_http_agent::Request::within`]), so that a request ends by
/// the time the scheduler waits it out for.
fn attempt(body: Duration) -> Duration {
    one_hop() * (1 + REDIRECTS) + body
}

/// A place a file was asked at and not taken from -- other bytes than the
/// file named, or none -- the file asked at its next place instead.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassedOver {
    /// The address asked.
    pub place: String,
    /// Why it was not taken, said whole.
    pub why: String,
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
pub const REDIRECTS: u32 = atomos_http_agent::policy::ARCHIVE.redirects();

/// The longest pause a `Retry-After` is followed for: a host that asks for
/// more is asked again after this, as a failed attempt is.
pub const RETRY_AFTER_MOST: Duration = Duration::from_secs(60);

/// How often a file another build holds is looked at again.
const BUSY_PAUSE: Duration = Duration::from_millis(100);

/// What is read of a body at once.
const CHUNK: usize = 256 << 10;

/// What the fetcher says at debug of a host whose ranges cannot be relied
/// on, of which whole files are fetched from then on: the host in its
/// [`HOST`] field.
const HOST_RANGES_NOT_RELIED_ON: &str = "a host's ranges not relied on";

/// What the fetcher says at debug of a range cut short after its bytes
/// came at the line's floor, asked again at once: its address ([`URL`])
/// and why it was cut short ([`REASON`]).
const TRANSFER_TOO_SLOW: &str = "a transfer at the line's floor asked again";

/// What the fetcher says at debug of a file that went on from an earlier
/// transfer's bytes, which were not its own, fetched anew: its address
/// ([`URL`]).
const TRANSFER_BEGUN_ANEW: &str = "a transfer begun anew";

/// What the fetcher says at debug of a place that served other bytes than
/// the file named, passed over for the next: its address ([`URL`]) and the
/// error ([`REASON`]).
const SOURCE_SERVED_OTHER_BYTES: &str = "a source served other bytes";

/// What the fetcher says at debug of a file's last place failed: its error,
/// which names the place ([`REASON`]).
const LAST_SOURCE_FAILED: &str = "the last source failed";

/// What the fetcher says at debug of a place of a file failed, passed over
/// for the next: its error, which names the place ([`REASON`]).
const SOURCE_FAILED: &str = "a source failed";

/// What the fetcher says at debug of a file that cannot be had: the place
/// it was last asked of ([`URL`]) and why ([`REASON`]).
const FILE_NOT_HAD: &str = "a file not had";

/// What the fetcher says at debug of a transfer that failed in a way that
/// may pass, asked again: its address ([`URL`]) and why it failed
/// ([`REASON`]).
pub const TRANSFER_ASKED_AGAIN: &str = "a transfer asked again";

/// What the fetcher says at debug of a host asked over another number of
/// connections: the host ([`HOST`]), the number now ([`CONNECTIONS`]) and
/// before ([`CONNECTIONS_BEFORE`]), and why ([`REASON`]).
const HOST_CONNECTIONS_CHANGED: &str = "a host's connections changed";

/// A host, as its files' lanes key it: scheme and authority.
const HOST: FieldName = FieldName::new("ATOMOS_HOST");

/// The address asked.
const URL: FieldName = FieldName::new("ATOMOS_URL");

/// Why: an error, or what was answered.
const REASON: FieldName = FieldName::new("ATOMOS_REASON");

/// How many connections a host is asked over now.
const CONNECTIONS: FieldName = FieldName::new("ATOMOS_CONNECTIONS");

/// How many connections a host was asked over before.
const CONNECTIONS_BEFORE: FieldName = FieldName::new("ATOMOS_CONNECTIONS_BEFORE");

/// How many bytes of a transfer came.
const BYTES: FieldName = FieldName::new("ATOMOS_BYTES");

/// How long a transfer took.
const TOOK: FieldName = FieldName::new("ATOMOS_TOOK");

/// The bytes of a file a transfer asked for, `from-to`, or `whole`.
const RANGE: FieldName = FieldName::new("ATOMOS_RANGE");

/// The one fetch scheduler of an invocation: every build of it fetches
/// through a [`Fetcher`] of this one, every machine of a project and the
/// prober alike, so that a file two of them want is fetched once and the
/// hosts' connections are shared.
#[derive(Debug, Clone)]
pub struct Scheduler {
    inner: Arc<Inner>,
}

impl Scheduler {
    /// A scheduler with `settings`, every HTTPS host's chain judged as
    /// `checked` says: the program's revocation source, made once in its
    /// `main`.
    #[must_use]
    pub fn new(settings: Settings, checked: Checked) -> Self {
        Self {
            inner: Arc::new(Inner {
                settings,
                checked,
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
    /// A fetcher of a scheduler of its own, with the default settings,
    /// every HTTPS host's chain judged as `checked` says: the program's
    /// revocation source, made once in its `main`.
    #[must_use]
    pub fn alone(checked: Checked) -> Self {
        Scheduler::new(Settings::default(), checked).fetcher()
    }

    /// Another fetcher of the same scheduler, of its own: what a thread that
    /// may outlive its asker fetches with -- a race's candidate, which
    /// nobody waits for once another has won -- counted on the same
    /// connections per host and the same totals.
    #[must_use]
    pub fn sibling(&self) -> Self {
        Scheduler {
            inner: Arc::clone(&self.inner),
        }
        .fetcher()
    }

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
        self.attempted(url, limit, longest, &mut |client, host, left| {
            self.inner.answer(client, host, url, (limit, left))
        })
    }

    /// `exchange` asked of its host on the caller's thread, over a
    /// connection of the host's, one of the number the host is given, and
    /// its answer's body handed to `read` as it arrives -- bounded as
    /// [`Fetcher::bytes`] bounds a body, within its limit, and asked again
    /// from its start where it was lost, `read` called anew, within the
    /// time a body of its limit is given all told ([`Settings::longest`]).
    /// A redirect to another scheme is refused.
    ///
    /// # Errors
    ///
    /// [`Error::Refused`] for an answer that is not 200, [`Error::Unfetched`]
    /// for no answer, a slow one, one longer than its limit or a redirect
    /// refused, [`Error::NotNamed`] where `read` refused what came, and
    /// [`Error::Stopped`] where this fetcher stopped.
    pub fn exchange(
        &self,
        exchange: &Exchange<'_>,
        read: &mut dyn FnMut(&mut dyn std::io::Read) -> Result<(), std::io::Error>,
    ) -> Result<(), Error> {
        let longest = self.inner.settings.longest(exchange.limit);
        self.attempted(
            exchange.url,
            exchange.limit,
            longest,
            &mut |client, host, left| {
                self.inner
                    .exchanged(client, host, exchange, (left, &mut *read))
            },
        )
    }

    /// One request of `url`, of an answer of at most `limit` bytes, made by
    /// `once` over a connection of its host's with the time left to it --
    /// asked again where it was lost, up to [`Settings::attempts`], all
    /// within `longest` from now, every attempt and its wait for a
    /// connection among it: where a connection comes with nothing of it
    /// left, no request is made.
    fn attempted<T>(
        &self,
        url: &str,
        limit: u64,
        longest: Duration,
        once: &mut dyn FnMut(&atomos_https::Client, &str, Duration) -> Result<T, transfer::Again>,
    ) -> Result<T, Error> {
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
            let answer = once(&client, &host, left);
            let ending = answer
                .as_ref()
                .map_or_else(transfer::Again::ending, |_| Some(Ending::Answered));
            self.inner.unslot(&host, (started, ending), answer.is_ok());
            match answer {
                Err(transfer::Again::Again { why, after, .. })
                    if attempt < self.inner.settings.attempts =>
                {
                    asked_again(url, &why);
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
                Ok(answered) => return Ok(answered),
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

    /// Every place a file this fetcher asked for was passed over at, in
    /// the order it was: what a build names of a mirror that tampered with
    /// a file or lost it.
    #[must_use]
    pub fn passed_over(&self) -> Vec<PassedOver> {
        self.inner
            .lock()
            .passed_over
            .iter()
            .filter(|(askers, _)| askers.contains(&self.asker))
            .map(|(_, passed)| passed.clone())
            .collect()
    }

    /// Stop this fetcher for `why`: what it waits for -- a connection, a
    /// pause before asking again, a file -- ends at once with
    /// [`Error::Stopped`], and so does all it asks after; a transfer in
    /// flight ends with its own request. What a race's losers fetch.
    pub fn stop(&self, why: &str) {
        let mut state = self.inner.lock();
        state.askers.insert(
            self.asker,
            Some(Error::Stopped {
                why: why.to_owned(),
            }),
        );
        self.inner.withdraw(&mut state, self.asker);
        drop(state);
        self.inner.changed.notify_all();
    }
}

#[derive(Debug)]
struct Inner {
    settings: Settings,
    /// How every host's chain is judged ([`Scheduler::new`]).
    checked: Checked,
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
    /// Each place passed over for a file, with the fetchers that asked for
    /// it then.
    passed_over: Vec<(BTreeSet<u64>, PassedOver)>,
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

    /// [`Scheduler::transfers_ended_within`], from `state` held: a transfer
    /// can end only once the wait has let it go.
    fn transfers_ended(&self, state: MutexGuard<'_, State>, within: Duration) -> bool {
        let (state, _) = self
            .changed
            .wait_timeout_while(state, within, |state| state.in_flight > 0)
            .unwrap_or_else(PoisonError::into_inner);
        state.in_flight == 0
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

    /// `host`'s lane of `lanes`, begun where it has none yet: `host` is a
    /// scheme and an authority ([`host_of`]), read again by atomos-uri's
    /// one reader of URI references for the host its restraint is looked
    /// up by -- an IPv6 address in its brackets, as an authority writes
    /// it -- and whether its scheme is `https`.
    fn lane<'s>(&self, lanes: &'s mut BTreeMap<String, Lane>, host: &str) -> &'s mut Lane {
        let settings = &self.settings;
        lanes.entry(host.to_owned()).or_insert_with(|| {
            let reference = Reference::read(host).ok();
            let name = reference
                .as_ref()
                .and_then(Reference::authority)
                .and_then(atomos_uri::Authority::host)
                .map(ToString::to_string);
            let now = Instant::now();
            let most = name
                .and_then(|name| settings.restrained.get(&name))
                .copied()
                .unwrap_or(settings.most);
            let controller = Controller::new(most, now);
            let https = reference.as_ref().and_then(Reference::scheme) == Some("https");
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
                    self.checked.clone(),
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
            connections_changed(host, (before, bound), &"after a quiet");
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
                atomos_journal::event!(Debug, fields = &[(HOST, host)], HOST_RANGES_NOT_RELIED_ON);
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
            atomos_journal::event!(
                Debug,
                fields = &[(URL, url.as_str()), (REASON, why.as_str())],
                TRANSFER_TOO_SLOW
            );
            part.state = PartState::Queued;
            self.push(state, host, &job.sha256, (job.part, job.cut), None);
            return;
        }
        part.attempts += 1;
        if part.attempts >= self.settings.attempts {
            self.next_source(state, &job.sha256, Error::Unfetched { url, why });
            return;
        }
        asked_again(&url, &why);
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
            atomos_journal::event!(Debug, fields = &[(URL, url)], TRANSFER_BEGUN_ANEW);
            entry.refetched = true;
            entry.resumed = false;
            self.recut(state, sha256);
            return;
        }
        let error = Error::NotNamed {
            url: url.to_owned(),
            why: format!("its SHA-256 is {found}, not {sha256}"),
        };
        // A place that serves other bytes than the file named -- a mirror
        // that tampered, or lost it -- hands it to the next, from its first
        // byte: nothing of the discarded transfer is kept.
        if entry.source + 1 < entry.wanted.sources.len() {
            let why = atomos_error::said(&error);
            atomos_journal::event!(
                Debug,
                fields = &[(URL, url), (REASON, why.as_str())],
                SOURCE_SERVED_OTHER_BYTES
            );
            let passed = PassedOver {
                place: url.to_owned(),
                why,
            };
            state
                .passed_over
                .push((entry.askers.keys().copied().collect(), passed));
            entry.tried.push(error);
            entry.source += 1;
            entry.resumed = false;
            entry.refetched = false;
            self.recut(state, sha256);
            return;
        }
        let error = if entry.tried.is_empty() {
            error
        } else {
            let mut tried = std::mem::take(&mut entry.tried);
            tried.push(error);
            Error::Nowhere { tried }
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
        // The last place's answer is the file's: one place's as itself,
        // several as each.
        if entry.source + 1 >= entry.wanted.sources.len() {
            // The error names the place, as every place's does.
            let why = atomos_error::said(&error);
            atomos_journal::event!(
                Debug,
                fields = &[(REASON, why.as_str())],
                LAST_SOURCE_FAILED
            );
            entry.tried.push(error);
            let mut tried = std::mem::take(&mut entry.tried);
            let error = match tried.len() {
                1 => tried.remove(0),
                _ => Error::Nowhere { tried },
            };
            self.failed(state, sha256, error);
            return;
        }
        entry.tried.push(error);
        let passed = PassedOver {
            place: entry
                .wanted
                .sources
                .get(entry.source)
                .cloned()
                .unwrap_or_default(),
            why: entry
                .tried
                .last()
                .map_or_else(String::new, |error| atomos_error::said(error)),
        };
        atomos_journal::event!(
            Debug,
            fields = &[(REASON, passed.why.as_str())],
            SOURCE_FAILED
        );
        let askers = entry.askers.keys().copied().collect();
        entry.source += 1;
        state.passed_over.push((askers, passed));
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
        atomos_journal::event!(
            Debug,
            fields = &[
                (URL, entry.wanted.sources[entry.source].as_str()),
                (REASON, why.as_str()),
            ],
            FILE_NOT_HAD
        );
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
        let (state, _) = self
            .changed
            .wait_timeout_while(state, pause, |state| Self::stopped(state, asker).is_none())
            .unwrap_or_else(PoisonError::into_inner);
        Self::stopped(&state, asker)
    }

    /// A connection of `host`'s for fetcher `asker` to ask `url` over, one
    /// of the number the host is given, counted in flight until
    /// [`Inner::unslot`]: waited for while the host's queue moves.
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
            connections_changed(host, (before, after), &format_args!("({ending:?})"));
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
/// `url` is read by atomos-uri's one reader of URI references, its scheme
/// and host canonical -- one queue for every spelling of a host -- and its
/// user information dropped; an address that reads as no URI with an
/// authority is a queue's key as it is, and refused where it is asked.
fn host_of(url: &str) -> String {
    let key = |reference: Reference| {
        let authority = reference.authority()?.without_userinfo();
        Some(format!("{}://{authority}", reference.scheme()?))
    };
    Reference::read(url)
        .ok()
        .and_then(key)
        .unwrap_or_else(|| url.to_owned())
}

/// A GET of `url` that failed as `why` says, in a way that may pass: said
/// as asked again ([`TRANSFER_ASKED_AGAIN`]) -- the one place the fetcher
/// says so, of a file of one transfer or of a range.
fn asked_again(url: &str, why: &str) {
    atomos_journal::event!(
        Debug,
        fields = &[(URL, url), (REASON, why)],
        TRANSFER_ASKED_AGAIN
    );
}

/// `host` asked over `after` connections, not `before`, for `why`: said
/// ([`HOST_CONNECTIONS_CHANGED`]) -- the one place the fetcher says so, of
/// a host probed after a quiet or judged as a transfer ended.
fn connections_changed(host: &str, (before, after): (usize, usize), why: &dyn std::fmt::Display) {
    atomos_journal::event!(
        Debug,
        fields = &[
            (HOST, host),
            (CONNECTIONS, after.to_string().as_str()),
            (CONNECTIONS_BEFORE, before.to_string().as_str()),
            (REASON, why.to_string().as_str()),
        ],
        HOST_CONNECTIONS_CHANGED
    );
}

/// How many transfers share the line as one begins: those in flight, every
/// host's, and those queued that their hosts' connections start at once. A
/// body is bounded once, as it is asked ([`atomos_http_agent::Bound`]), so the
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
mod tests;
