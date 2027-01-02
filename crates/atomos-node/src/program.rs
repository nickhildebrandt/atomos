// SPDX-License-Identifier: Apache-2.0

//! `atomos-node ship-journal`: the machine's journal shipped to the
//! project's receiver, for as long as the machine runs (roadmap M7.5) --
//! and `atomos-node ship-security`, the same program in a unit of its own:
//! the security events alone to the project's security receiver (roadmap
//! M7.55; [`Selection`]).
//!
//! It starts from what its unit gives it:
//!
//! - its settings, [`Selection::settings`]: the receiver and the journal's
//!   directory;
//! - its certificate, the chain and the key the internal CA issued the
//!   machine, as the credential [`settings::CREDENTIAL`] the keyring gives
//!   it from the vault (decision 0033) -- shown to the receiver, which
//!   takes nothing from a client without one;
//! - its state directory, which keeps the cursor ([`Selection::cursor`]).
//!
//! Each round looks at the journal's directory again, reads up to
//! [`MOST`] entries after the cursor ([`Journal::after`]), leaves out what
//! the selection keeps from its receiver ([`Selection::admits`]), sends the
//! rest as one request of OpenTelemetry's logs, and keeps the cursor once
//! the receiver took them ([`shipping`]). A round that found nothing waits
//! until journald writes again ([`Watch`]), and then [`LINGER`], so that a
//! burst of lines goes as one request -- or [`LOOK`] at the most, after
//! which it looks all the same. A receiver that does not take a
//! batch is asked again after the backoff, and the entries wait in the
//! journal meanwhile: nothing is lost while it is away, unless journald
//! removes a file before its entries were shipped, which is said, at
//! error, with how many.
//!
//! It tells systemd it is ready after its first round (`READY=1`), and
//! keeps systemd's watch ([`atomos_journal::notify::Watch`]): alive within
//! its rounds and its pauses at every half of the watchdog's time; at rest
//! once an idle wait for journald ran half of it out, and watched again
//! before the round journald's write or its own look brings. Where the directory cannot be
//! watched it looks every [`POLL`], work of its own, and never rests.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use atomos_cryptography::tls;
use atomos_cryptography::tls::revocation::Checked;
use atomos_error::said;
use atomos_journal::Priority;
use atomos_journal::notify::{self, Supervisor, Systemd};
use atomos_journal::reader::LARGEST;
use atomos_syscall_process::kept::Directory;

use crate::journal::cursor::Cursor;
use crate::journal::file::ENTRY_LARGEST;
use crate::journal::{Bound, Journal};
use crate::records::{self, Machine};
use crate::selection::{Selection, Withheld};
use crate::settings::{self, RENEWED_WITHIN, Settings};
use crate::shipping::{self, Backoff, Outcome};
use crate::watching::Watch;

/// The most entries one request carries.
pub const MOST: usize = 1000;

/// The most bytes one request carries: a batch whose request is larger is
/// sent in halves.
pub const LARGEST_REQUEST: usize = 8 << 20;

/// The most bytes one round reads and unpacks of the journal, the entries
/// it passes over counted with those it ships -- the first entry always
/// read, however large: twice what one request carries, so that a round
/// fills a request, and no more, whoever wrote what it reads. A journal
/// that is long behind, or one a person filled with what nobody ships, is
/// read a round at a time, the cursor moved after each.
pub const BUDGET: u64 = 2 * LARGEST_REQUEST as u64;

/// What sending one request holds beside the round that made it, which
/// holds its entries and records meanwhile: the request coded -- at most
/// [`LARGEST_REQUEST`] and what a coding adds to bytes it cannot make
/// smaller, in a buffer sized to that once
/// (`atomos_archive_encoder::longest`) -- and the encoder's own state,
/// Zstandard's at level 3 the larger, its window of 2 MiB and its tables.
/// Twice what a request carries holds both: measured (2026-12-27, on
/// atomos-build3, a request of noise at the bound coded through [`Https`]
/// in a process of its own), 12.0 MiB beside it for Zstandard and 8.6 MiB
/// for gzip.
pub const CODED: u64 = 2 * LARGEST_REQUEST as u64;

/// The most memory the shipper may hold, as its unit's `MemoryMax=` says it
/// (the `telemetry` module): what one round holds at its largest, what
/// sending its request holds beside it ([`CODED`]), and the program's own.
/// A round holds the fields of the entries it read -- fewer
/// than [`BUDGET`] bytes charged before its last entry, and at most
/// [`ENTRY_LARGEST`] of that one, which the reader bounds whatever the
/// files say -- twice: as the entries, and as the request's records made of
/// them. Each field was charged at least the 64 bytes of its data object's
/// header and its payload; holding it, as entry and as record, takes its
/// bytes twice and a name and a value each time, some 230 bytes on a 64-bit
/// machine: less than four times the least a field is charged. So four
/// times the fields' bound, `4 * (BUDGET + ENTRY_LARGEST)`, holds a round of
/// the smallest fields, and [`LARGEST`] more holds the entry object read
/// and the program's own -- its libraries and OpenSSL. Measured
/// (2026-12-23, on atomos-build): one round over the largest entries of
/// large, small -- in a compact file and in a wide one -- and unpacked
/// fields, each in a process of its own, holds 181, 249, 270 and 196 MiB
/// at its peak, the test's own making of the files included, its receiver
/// a scripted one in the process, not a TLS connection. Not bounded here:
/// the entry array each open file keeps, of at most [`LARGEST`] each, and
/// as many as there are files -- some kilobytes each of the files journald
/// writes, and bounded per file only where the reader is (roadmap M7.59).
pub const MEMORY: u64 = 4 * (BUDGET + ENTRY_LARGEST) + LARGEST + CODED;

// A whole number of mebibytes, as the unit's `MemoryMax=` writes it.
const _: () = assert!(MEMORY.is_multiple_of(1 << 20));

/// How long a round that found something new waits for more before it
/// reads: a burst of lines goes as one request.
pub const LINGER: Duration = Duration::from_secs(1);

/// How often the directory is looked at where it cannot be watched.
pub const POLL: Duration = Duration::from_secs(10);

/// The longest an idle shipper waits for journald before it looks at the
/// journal all the same, watched by systemd or not and at rest too: a
/// change inotify missed is found by the next look (REQ-OBSERVE-354). Ten
/// minutes (the coordinator, 2026-12-30, on block watchdogatrest's review):
/// at rest six looks an hour, each a wake at which systemd watches the
/// shipper again and one half its watchdog's time later at which it rests
/// again -- twelve wakes of the shipper and twelve words to systemd an hour,
/// where its beat at each half of the watchdog's three minutes was forty.
pub const LOOK: Duration = Duration::from_mins(10);

/// A beat where systemd does not watch: how long the observer of isolation
/// pauses after a wait for the kernel failed
/// ([`crate::isolation::program`]), and the longest the sampler sleeps at
/// once ([`crate::sampling`]).
pub(crate) const BEAT: Duration = Duration::from_secs(60);

/// The journal shipper's cursor's file in the state directory
/// ([`Selection::cursor`]).
pub const CURSOR: &str = "cursor";

/// What the name of the cursor a round is keeping begins with until it
/// takes [`CURSOR`]: the journal shipper's own, which its next start takes
/// away where a stop left it ([`Selection::staging`]).
pub const CURSOR_STAGING: &str = ".cursor-";

/// The file the machine's ID is in.
pub const MACHINE_ID: &str = "/etc/machine-id";

/// Why the program could not start.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file it needs could not be read.
    #[error("{} cannot be read", path.display())]
    Unread {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// Its credential could not be read by the one reader of a credential.
    #[error("{} cannot be read", path.display())]
    Uncredentialed {
        /// The credential's file.
        path: PathBuf,
        /// Why.
        #[source]
        source: atomos_secret::credential::Error,
    },
    /// Its settings are not.
    #[error("{} is not the shipper's settings", path.display())]
    Unsettled {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: settings::Malformed,
    },
    /// systemd gave it no credentials, or no state directory.
    #[error(
        "systemd gave the program no {0}; its unit gives it one, and it runs as its unit runs it"
    )]
    Ungiven(&'static str),
    /// The credential is no certificate and key the shipper can show.
    #[error("the credential {} is no certificate and key to show", path.display())]
    Uncertified {
        /// The credential's file.
        path: PathBuf,
        /// Why.
        #[source]
        source: tls::Error,
    },
    /// The machine's ID is not one.
    #[error("{MACHINE_ID} holds no machine ID")]
    Unidentified,
    /// The kernel did not say the machine's name.
    #[error("the kernel does not say the machine's name")]
    Unnamed(#[source] atomos_syscall_process::Errno),
    /// The state directory systemd named could not be opened.
    #[error("the state directory cannot be opened")]
    Stateless(#[source] std::io::Error),
    /// No client could be made to show the certificate with.
    #[error("no client to ship with")]
    Clientless(#[source] tls::Error),
}

/// Where the program finds what its unit gives it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Context {
    /// What it ships.
    pub selection: Selection,
    /// Its settings.
    pub settings: PathBuf,
    /// The directory systemd put its credentials in
    /// (`$CREDENTIALS_DIRECTORY`).
    pub credentials: Option<PathBuf>,
    /// Its state directory (`$STATE_DIRECTORY`).
    pub state: Option<PathBuf>,
    /// The file the machine's ID is in.
    pub machine_id: PathBuf,
}

impl Context {
    /// As the unit of `selection` runs it.
    #[must_use]
    pub fn of_the_process(selection: Selection) -> Self {
        Self {
            selection,
            settings: PathBuf::from(selection.settings()),
            credentials: atomos_secret::credential::directory(),
            // systemd names one directory per `StateDirectory=` line, colon
            // apart; the unit names one.
            state: std::env::var_os("STATE_DIRECTORY").map(PathBuf::from),
            machine_id: PathBuf::from(MACHINE_ID),
        }
    }
}

/// What a receiver is to the shipper: something a request is sent to.
pub trait Receiver {
    /// `body` sent at `now`, seconds since 1970: what came of it.
    fn sent(&mut self, body: &[u8], now: u64) -> Outcome;
}

/// The project's receiver, over HTTPS with the machine's certificate shown.
#[derive(Debug)]
pub struct Https {
    /// What sends: a client of the shipper's policy
    /// ([`atomos_http_agent::policy::NODE`]) that reaches `url`'s host.
    pub client: atomos_https::Client,
    /// Where the logs go.
    pub url: String,
    /// What every request is coded in, as the settings say
    /// ([`crate::settings::Settings::coding`]).
    pub coding: atomos_http::coding::Coding,
}

impl Receiver for Https {
    fn sent(&mut self, body: &[u8], now: u64) -> Outcome {
        shipping::sent(&self.client, &self.url, body, self.coding, now)
    }
}

/// What a round came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Round {
    /// It shipped a full batch, or halved one: the next at once.
    Again,
    /// It shipped what there was: the next once journald writes again.
    Idle,
    /// The receiver did not take the batch: the next after the wait.
    Wait(Duration),
}

/// The shipper, between rounds.
#[derive(Debug)]
pub struct Shipper<R> {
    /// Where requests go.
    pub receiver: R,
    /// The machine the entries come from.
    pub machine: Machine,
    /// The journal's directory, looked at every round.
    pub journal: Journal,
    /// What is shipped of each file.
    pub cursor: Cursor,
    /// The state directory the cursor is kept in, as its selection's
    /// ([`Selection::cursor`]).
    pub kept: Directory,
    /// What it sends: [`Selection::Journal`] unless it is told otherwise.
    pub selection: Selection,
    /// The most entries the next request carries: [`MOST`], or fewer after
    /// a request that was too large.
    pub most: usize,
    /// The most bytes a request carries: [`LARGEST_REQUEST`].
    pub largest: usize,
    /// The most bytes a round reads and unpacks of the journal: [`BUDGET`].
    pub budget: u64,
    /// The waits after batches not taken.
    pub backoff: Backoff,
    /// Why the receiver last did not take a batch, while it does not: said
    /// once, when it begins, and its end once.
    pub away: Option<String>,
    /// What was said of the journal's files that could not be read, so that
    /// each is said once while it lasts.
    pub unreadable: BTreeSet<String>,
    /// What the last batch said it passed over or waits for, so that each
    /// is said once while it lasts.
    pub passed: BTreeSet<String>,
    /// When the certificate the machine shows the receiver ends, in
    /// seconds since 1970, where it is known.
    pub ends: Option<i64>,
    /// Whether its end was said near: once, from [`RENEWED_WITHIN`] days
    /// before it.
    pub ending_said: bool,
    /// The units whose every line stays on the machine, as its settings
    /// name them: none, until they are read.
    pub withheld: Withheld,
    /// The crash records of the kernel's kept on the machine that were said
    /// to lie there, each by its name ([`records::uid`]), so that each is
    /// said once.
    pub crash_records: BTreeSet<String>,
}

/// A day, in seconds.
const DAY: i64 = 24 * 60 * 60;

/// Say `text` to the journal at `priority`.
#[track_caller]
#[expect(
    clippy::disallowed_methods,
    reason = "free text of a program not yet converted to the journal's catalogue: a debt of ci/journal-unidentified.tsv (CONTRIBUTING.md §5d rule 27)"
)]
pub fn say(
    journal: &mut dyn atomos_journal::Journal,
    priority: Priority,
    text: impl std::fmt::Display,
) {
    // One line, whatever it holds: what a
    // receiver answered is in some of them, and a line break in it would
    // begin a line of the receiver's own, at a priority it chose.
    let text = text.to_string().replace(['\n', '\r'], " ");
    journal.record(&atomos_journal::entry::Entry::unidentified(
        priority,
        &format!("atomos-node: {text}"),
    ));
}

impl<R: Receiver> Shipper<R> {
    /// A shipper of the journal in `directory` to `receiver`, from the
    /// cursor kept as [`CURSOR`] in the state directory `kept`, if one is:
    /// one that cannot be read is said, and everything the journal holds is
    /// shipped again -- twice rather than not at all. What a round a stop
    /// cut short left there under [`CURSOR_STAGING`] is taken away first.
    pub fn new(
        receiver: R,
        machine: Machine,
        directory: &Path,
        kept: Directory,
        out: &mut dyn atomos_journal::Journal,
    ) -> Self {
        Self::selecting(Selection::Journal, receiver, machine, directory, kept, out)
    }

    /// As [`Shipper::new`], a shipper of what `selection` sends, from its
    /// own cursor ([`Selection::cursor`]): what a round of it a stop cut
    /// short left is taken away first ([`Selection::staging`]), and the
    /// other shipper's, in the same state directory, left to it.
    pub fn selecting(
        selection: Selection,
        receiver: R,
        machine: Machine,
        directory: &Path,
        kept: Directory,
        out: &mut dyn atomos_journal::Journal,
    ) -> Self {
        let shown = kept.shown(OsStr::new(selection.cursor())).to_string();
        if let Err(error) = kept.swept(selection.staging()) {
            say(
                out,
                Priority::Error,
                format_args!(
                    "what a stopped round left beside the cursor {shown} cannot be taken away: \
                     {}",
                    said(&error)
                ),
            );
        }
        let read = kept.read(OsStr::new(selection.cursor())).and_then(|bytes| {
            String::from_utf8(bytes)
                .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
        });
        let cursor = match read {
            Ok(text) => Cursor::read(&text).unwrap_or_else(|error| {
                say(
                    out,
                    Priority::Error,
                    format_args!(
                        "the cursor {shown} is not one, and the journal is shipped from its \
                         beginning: {}",
                        said(&error)
                    ),
                );
                Cursor::default()
            }),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Cursor::default(),
            Err(error) => {
                say(
                    out,
                    Priority::Error,
                    format_args!(
                        "the cursor {shown} cannot be read, and the journal is shipped from its \
                         beginning: {}",
                        said(&error)
                    ),
                );
                Cursor::default()
            }
        };
        Self {
            receiver,
            machine,
            journal: Journal::of(directory),
            cursor,
            kept,
            selection,
            most: MOST,
            largest: LARGEST_REQUEST,
            budget: BUDGET,
            backoff: Backoff::default(),
            away: None,
            unreadable: BTreeSet::new(),
            passed: BTreeSet::new(),
            ends: None,
            ending_said: false,
            withheld: Withheld::default(),
            crash_records: BTreeSet::new(),
        }
    }

    /// The certificate's end said, once, where `now` is within
    /// [`RENEWED_WITHIN`] days of it or past it: a build issues it anew in
    /// that time, and a machine not built is refused by the receiver once
    /// it ends -- its journal waiting on the machine meanwhile.
    fn ending(&mut self, out: &mut dyn atomos_journal::Journal, now: u64) {
        let Some(ends) = self.ends else {
            return;
        };
        let left = ends.saturating_sub(i64::try_from(now).unwrap_or(i64::MAX));
        if self.ending_said || left >= RENEWED_WITHIN * DAY {
            return;
        }
        self.ending_said = true;
        if left <= 0 {
            say(
                out,
                Priority::Error,
                format_args!(
                    "the machine's certificate for the receiver ended {} days ago: the receiver \
                     refuses it, and the journal waits on the machine until the machine is built \
                     again, which issues it anew",
                    -left / DAY
                ),
            );
        } else {
            say(
                out,
                Priority::Warning,
                format_args!(
                    "the machine's certificate for the receiver ends in {} days: build the \
                     machine again, which issues it anew, or the receiver refuses it then",
                    left / DAY
                ),
            );
        }
    }

    /// One round at `now`, seconds since 1970, `draw` placing a wait in
    /// the backoff, what it says said to `out`, `alive` told as it reads.
    pub fn round(
        &mut self,
        out: &mut dyn atomos_journal::Journal,
        (now, draw): (u64, f64),
        alive: &mut dyn FnMut(),
    ) -> Round {
        self.ending(out, now);
        let unreadable: BTreeSet<String> = self.journal.looked_at().into_iter().collect();
        for line in unreadable.difference(&self.unreadable) {
            say(out, Priority::Warning, format_args!("not shipped: {line}"));
        }
        self.unreadable = unreadable;
        let selection = self.selection;
        let kept = std::cell::RefCell::new(Vec::new());
        let batch = self.journal.after_within(
            &self.cursor,
            Bound {
                entries: self.most,
                bytes: self.budget,
            },
            &|entry| {
                let admitted = selection.admits(entry, &self.withheld);
                if !admitted && self.withheld.keeps_a_crash_record(entry) {
                    kept.borrow_mut().push(records::uid(entry));
                }
                admitted
            },
            alive,
        );
        // A crash record kept on the machine is said to lie there, once,
        // without a word of its text: the crashed boot's kernel log, which
        // names the networks it joined (the coordinator, 2027-01-01).
        for name in kept.into_inner() {
            if self.crash_records.insert(name) {
                say(
                    out,
                    Priority::Warning,
                    "a crash record of the kernel lies on the machine, kept from the receiver \
                     as the machine learns networks: journalctl SYSLOG_IDENTIFIER=systemd-pstore",
                );
            }
        }
        // What a batch passed over or waits for is said once while it
        // lasts: a batch the receiver did not take is read again, and an
        // entry journald is still writing is waited for, round after round.
        let passed: BTreeSet<String> = batch.said.iter().cloned().collect();
        for line in passed.difference(&self.passed) {
            say(out, Priority::Warning, line);
        }
        self.passed = passed;
        for (name, count) in &batch.lost {
            say(
                out,
                Priority::Error,
                format_args!(
                    "{count} entries of {name} were removed by journald before they were \
                     shipped: the receiver was away longer than the machine keeps its journal"
                ),
            );
        }
        if batch.vanished > 0 {
            say(
                out,
                Priority::Warning,
                format_args!(
                    "{} files the cursor names were removed by journald while the shipper was \
                     not running: what of them it had not shipped is lost",
                    batch.vanished
                ),
            );
        }
        if batch.entries.is_empty() {
            self.moved(out, batch.cursor);
            // Everything read was passed over: the next at once, where the
            // batch ended at its bound.
            return if batch.more {
                Round::Again
            } else {
                Round::Idle
            };
        }
        let full = batch.more;
        let request = records::request(&self.machine, &batch.entries);
        if request.written_len() > self.largest && batch.entries.len() > 1 {
            self.most = batch.entries.len() / 2;
            return Round::Again;
        }
        let outcome = if request.written_len() > self.largest {
            Outcome::TooLarge
        } else {
            self.receiver.sent(&request.written(), now)
        };
        self.answered(out, outcome, batch, full, request.written_len(), draw)
    }

    /// What `outcome`, the receiver's answer to `batch` -- which was `full`, and
    /// whose request was `size` bytes -- means for the cursor and the next round.
    fn answered(
        &mut self,
        out: &mut dyn atomos_journal::Journal,
        outcome: Outcome,
        batch: crate::journal::Batch,
        full: bool,
        size: usize,
        draw: f64,
    ) -> Round {
        match outcome {
            Outcome::Taken { refused } => {
                if let Some(why) = self.away.take() {
                    say(
                        out,
                        Priority::Notice,
                        format_args!("the receiver takes the journal again, after: {why}"),
                    );
                }
                if let Some((count, why)) = refused {
                    say(
                        out,
                        Priority::Warning,
                        format_args!("the receiver refused {count} of the entries it took: {why}"),
                    );
                }
                self.backoff.taken();
                self.most = (self.most * 2).min(MOST);
                self.moved(out, batch.cursor);
                if full { Round::Again } else { Round::Idle }
            }
            Outcome::Malformed { why } => {
                say(
                    out,
                    Priority::Error,
                    format_args!(
                        "the receiver refused {} entries as malformed, and they are not \
                         shipped: {why}",
                        batch.entries.len()
                    ),
                );
                self.moved(out, batch.cursor);
                Round::Again
            }
            Outcome::Faulted { why } => {
                say(
                    out,
                    Priority::Error,
                    format_args!(
                        "the receiver did not read the request of {} entries, a fault of the \
                         path and not of the entries, and they are not shipped: {why}",
                        batch.entries.len()
                    ),
                );
                self.moved(out, batch.cursor);
                Round::Again
            }
            Outcome::TooLarge if batch.entries.len() > 1 => {
                self.most = batch.entries.len() / 2;
                Round::Again
            }
            Outcome::TooLarge => {
                say(
                    out,
                    Priority::Error,
                    format_args!(
                        "an entry of {size} bytes is larger than the receiver takes, and is \
                         not shipped"
                    ),
                );
                self.moved(out, batch.cursor);
                Round::Again
            }
            Outcome::Later { after, why } => {
                if self.away.is_none() {
                    say(
                        out,
                        Priority::Warning,
                        format_args!(
                            "the receiver did not take the journal, which waits on the machine \
                             until it does: {why}"
                        ),
                    );
                }
                self.away = Some(why);
                // The receiver's wait where it asks for one, but never less
                // than the backoff: a `Retry-After: 0` from an overloaded
                // receiver is no reason to ask it again at once.
                let backoff = self.backoff.failed(draw);
                Round::Wait(after.map_or(backoff, |after| after.max(backoff)))
            }
        }
    }

    /// The cursor moved to `cursor`, and kept where it changed.
    fn moved(&mut self, out: &mut dyn atomos_journal::Journal, cursor: Cursor) {
        if cursor == self.cursor {
            return;
        }
        self.cursor = cursor;
        let (name, staging) = (
            OsStr::new(self.selection.cursor()),
            self.selection.staging(),
        );
        if let Err(error) = self.cursor.keep(&self.kept, name, staging) {
            say(
                out,
                Priority::Error,
                format_args!(
                    "the cursor cannot be kept at {}, and what was shipped since it last was \
                     is shipped again after a restart: {}",
                    self.kept.shown(name),
                    said(&error)
                ),
            );
        }
    }
}

/// What wakes an idle shipper: journald writing its directory; and the
/// clock it waits by.
pub trait Woken {
    /// Until journald writes, or `longest` passes where it is one: whether
    /// it wrote.
    ///
    /// # Errors
    ///
    /// Where the waiting itself failed.
    fn woken(&mut self, longest: Option<Duration>) -> Result<bool, std::io::Error>;

    /// The moment now, on the clock the waits are measured by.
    fn now(&self) -> Instant;
}

impl Woken for Watch {
    fn woken(&mut self, longest: Option<Duration>) -> Result<bool, std::io::Error> {
        Ok(!self.waited(longest)?.is_empty())
    }

    fn now(&self) -> Instant {
        Instant::now()
    }
}

/// Seconds since 1970, now.
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// `wait` waited out, systemd told the shipper is alive at every half of
/// the watchdog's time in it (`watched`): first as it begins, where the
/// round before it took the half -- a send that waited for its receiver
/// --, then each time the half comes, never a whole half after it.
pub(crate) fn waited(supervisor: &mut dyn Supervisor, watched: &mut notify::Watch, wait: Duration) {
    let mut left = wait;
    let now = Instant::now();
    // The first step ends at the half since systemd last heard, which the
    // round before may have taken a part of, or all; each after it is a
    // half.
    let mut first = watched
        .until(supervisor, now, None)
        .map(|until| until.saturating_duration_since(now))
        .filter(|first| !first.is_zero());
    while !left.is_zero() {
        let step = first
            .take()
            .or_else(|| watched.beat())
            .map_or(left, |step| left.min(step));
        #[expect(
            clippy::disallowed_methods,
            reason = "the shipper's pauses, cut into the watchdog's beats: a retry's backoff, \
                      the linger that lets journald write the rest, a look where the journal's \
                      directory cannot be watched; and the isolation observer's after a wait \
                      that failed -- each a time chosen, which no event ends"
        )]
        std::thread::sleep(step);
        left = left.saturating_sub(step);
        watched.alive(supervisor, Instant::now());
    }
}

/// How an idle shipper waits: for journald, every `poll` where the
/// directory is not watched, and `linger` after it wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pace {
    /// [`POLL`], as a test may shorten it.
    pub poll: Duration,
    /// [`LINGER`], as a test may shorten it.
    pub linger: Duration,
}

impl Default for Pace {
    fn default() -> Self {
        Self {
            poll: POLL,
            linger: LINGER,
        }
    }
}

/// `shipper`'s rounds, for ever -- or for `rounds`, a test's -- woken by
/// `watch` where the journal's directory is watched, paced by `pace`.
pub fn serve<R: Receiver>(
    shipper: &mut Shipper<R>,
    mut watch: Option<&mut dyn Woken>,
    supervisor: &mut dyn Supervisor,
    (out, pace): (&mut dyn atomos_journal::Journal, Pace),
    rounds: Option<u64>,
) {
    let mut watched = notify::Watch::of(supervisor, Instant::now());
    let mut round = 0;
    loop {
        // From the first round on that systemd watches: it watches from
        // READY=1, told after it. Told it is alive within a round too, as a
        // round of a journal that is long behind reads for a while.
        let watching = round > 0;
        let came = shipper.round(out, (now(), shipping::draw()), &mut || {
            if watching {
                watched.alive(supervisor, Instant::now());
            }
        });
        round += 1;
        if round == 1 {
            supervisor.tell("READY=1");
        }
        if rounds.is_some_and(|rounds| round >= rounds) {
            return;
        }
        match came {
            Round::Again => {}
            Round::Wait(wait) => waited(supervisor, &mut watched, wait),
            Round::Idle => idle(watch.as_deref_mut(), supervisor, &mut watched, (out, pace)),
        }
    }
}

/// A round that found nothing new waited out: until journald writes again,
/// then the linger -- a wait that runs out with nothing written brings no
/// round, and may begin a rest (`watched`) --, or [`LOOK`] after the round,
/// the look of its own, which has no linger as nothing was written; or the
/// pace's poll where the directory is not watched, then the linger.
fn idle<W: Woken + ?Sized>(
    watch: Option<&mut W>,
    supervisor: &mut dyn Supervisor,
    watched: &mut notify::Watch,
    (out, pace): (&mut dyn atomos_journal::Journal, Pace),
) {
    if let Some(watch) = watch {
        let look = watch.now().checked_add(LOOK);
        loop {
            let now = watch.now();
            let longest = watched
                .until(supervisor, now, look)
                .into_iter()
                .chain(look)
                .min()
                .map(|until| until.saturating_duration_since(now));
            let woken = watch.woken(longest);
            let after = watch.now();
            let looks = look.is_some_and(|look| after >= look);
            watched.woken(supervisor, after, looks || !matches!(woken, Ok(false)));
            match woken {
                Ok(true) => break,
                Ok(false) if looks => return,
                Ok(false) => {}
                Err(error) => {
                    say(
                        out,
                        Priority::Warning,
                        format_args!(
                            "the journal's directory cannot be waited on, and is looked at again \
                             in {} seconds: {}",
                            pace.poll.as_secs(),
                            said(&error)
                        ),
                    );
                    waited(supervisor, watched, pace.poll);
                    break;
                }
            }
        }
    } else {
        waited(supervisor, watched, pace.poll);
    }
    waited(supervisor, watched, pace.linger);
}

/// A file read, or why not.
fn read(path: &Path) -> Result<Vec<u8>, Error> {
    std::fs::read(path).map_err(|source| Error::Unread {
        path: path.to_path_buf(),
        source,
    })
}

/// What the program starts from.
#[derive(Debug)]
pub struct Started {
    /// Its settings.
    pub settings: Settings,
    /// The certificate it shows the receiver, the chain above it and its
    /// key.
    pub certified: tls::Certified,
    /// The one authority the receiver is taken by, in PEM, as the file its
    /// settings name holds it: the project's root for a receiver under the
    /// project's domain, the authority the project names for one outside
    /// it.
    pub root: Vec<u8>,
    /// The machine.
    pub machine: Machine,
    /// Its state directory, which systemd made: where `ship-journal` and
    /// `ship-security` keep their cursors ([`Selection::cursor`]) and
    /// `ship-metrics` its buffer.
    pub state: PathBuf,
}

/// What the program starts from, as `context` names it: its settings, the
/// certificate it shows, the project's root its settings name, the machine,
/// and its state directory -- where `ship-journal` and `ship-security` keep
/// their cursors ([`Selection::cursor`]) and `ship-metrics` its buffer
/// ([`crate::buffer`]).
///
/// # Errors
///
/// [`Error`], naming what is missing or not as it must be.
pub fn started(context: &Context) -> Result<Started, Error> {
    let text = read(&context.settings)?;
    let settings = Settings::read(&text).map_err(|source| Error::Unsettled {
        path: context.settings.clone(),
        source,
    })?;
    let credentials = context
        .credentials
        .as_ref()
        .ok_or(Error::Ungiven("credentials"))?;
    let state = context
        .state
        .as_ref()
        .ok_or(Error::Ungiven("state directory"))?;
    let path = credentials.join(settings::CREDENTIAL);
    // The chain and the key, in one file, read by the one reader of a
    // credential straight into a secret's box: the certificates read from
    // it, and the key, which is held as a secret from here on.
    let pem = atomos_secret::credential::bytes(Some(credentials), settings::CREDENTIAL).map_err(
        |source| Error::Uncredentialed {
            path: path.clone(),
            source,
        },
    )?;
    let certified = tls::Certified::read(pem.expose_secret(), &pem)
        .map_err(|source| Error::Uncertified { path, source })?;
    let id = String::from_utf8_lossy(&read(&context.machine_id)?)
        .trim()
        .to_owned();
    if id.len() != 32 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Error::Unidentified);
    }
    let name =
        String::from_utf8_lossy(&atomos_syscall::system::nodename().map_err(Error::Unnamed)?)
            .into_owned();
    let root = read(Path::new(&settings.root))?;
    Ok(Started {
        settings,
        certified,
        root,
        machine: Machine { name, id },
        state: state.clone(),
    })
}

/// The journal's directory watched, or nothing where it cannot be -- said,
/// and looked at every [`POLL`] instead.
#[must_use]
pub fn watched(directory: &Path, out: &mut dyn atomos_journal::Journal) -> Option<Watch> {
    Watch::of(directory)
        .map_err(|error| {
            say(
                out,
                Priority::Warning,
                format_args!(
                    "{} cannot be watched, and is looked at every {} seconds: {}",
                    directory.display(),
                    POLL.as_secs(),
                    said(&error)
                ),
            );
        })
        .ok()
}

/// The client both of `atomos-node`'s shippers send with, of their policy
/// ([`atomos_http_agent::policy::NODE`]): it shows the receiver `certified` and
/// takes the receiver by the one authority `root` holds, in PEM, and by
/// none the machine's store holds besides (decision 0122, item 7). A
/// receiver under the project's domain, by the project's root, is asked as
/// atomos's machines ask each other; one `outside` it, by the authority the
/// project names, as every server that is not atomos's is -- as the
/// machine's declared exception for it allows, where one names it
/// (decision 0066 as amended by D-20261227-1555-8). It reaches no host
/// until handed one ([`atomos_https::Client::reaching`]). The receiver's
/// chain is judged as `checked` says: the machine's revocation source,
/// made once in the program's `main`.
///
/// # Errors
///
/// [`tls::Error`] where `root` holds no certificate OpenSSL reads, or the
/// machine's declared exceptions cannot be read.
pub(crate) fn client(
    (root, outside): (&[u8], bool),
    certified: &tls::Certified,
    checked: Checked,
) -> Result<atomos_https::Client, tls::Error> {
    let root = String::from_utf8_lossy(root);
    if outside {
        return atomos_https::Client::trusting_authority_presenting(
            atomos_http_agent::policy::NODE,
            &root,
            certified,
            &tls::Exceptions::machine()?,
            atomos_cryptography::tls::revocation::Authority::Public,
            checked,
        );
    }
    atomos_https::Client::trusting_only_presenting(
        atomos_http_agent::policy::NODE,
        &root,
        certified,
        atomos_cryptography::tls::revocation::Authority::Project,
        checked,
    )
}

/// The shipper `context` names, sending with a client that shows the
/// receiver the machine's certificate and takes the receiver by the one
/// authority its settings name alone -- the project's root, where the
/// receiver is the project's own service, certified by its CA (§12f); the
/// authority the project names, where it is outside the domain -- and not
/// by any other the machine's store holds: a certificate another authority
/// issued for its name, by mistake or by force, would otherwise be shown
/// every machine's journal (decision 0122, item 7); or why not, said.
///
/// # Errors
///
/// Where it could not start: [`Error`] -- [`Error::Clientless`] where no
/// client could be made of the root and the certificate -- said to `out` as
/// well.
pub fn shipper(
    context: &Context,
    out: &mut dyn atomos_journal::Journal,
    checked: Checked,
) -> Result<(Shipper<Https>, PathBuf), Error> {
    let refused = |out: &mut dyn atomos_journal::Journal, error: Error| {
        say(out, Priority::Error, said(&error));
        error
    };
    let Started {
        settings,
        certified,
        root,
        machine,
        state,
    } = started(context).map_err(|error| refused(out, error))?;
    let kept = Directory::state(Some(state.as_os_str()))
        .map_err(|error| refused(out, Error::Stateless(error)))?;
    let url = settings.logs();
    let client = client((&root, settings.outside), &certified, checked)
        .map_err(|error| refused(out, Error::Clientless(error)))?
        .reaching(&url);
    let directory = Path::new(&settings.journal).join(&machine.id);
    say(
        out,
        Priority::Info,
        format_args!(
            "shipping {}{} to {} as {}",
            match context.selection {
                Selection::Journal => "",
                Selection::Security => "the security events of ",
            },
            directory.display(),
            settings.to,
            machine.name
        ),
    );
    let ends = certified.ends();
    say(
        out,
        Priority::Info,
        format_args!(
            "the machine's certificate for the receiver ends in {} days",
            ends.saturating_sub(i64::try_from(now()).unwrap_or(i64::MAX)) / DAY
        ),
    );
    let https = Https {
        client,
        url,
        coding: settings.coding,
    };
    let mut shipper = Shipper::selecting(context.selection, https, machine, &directory, kept, out);
    shipper.ends = Some(ends);
    shipper.withheld = settings.withheld;
    Ok((shipper, directory))
}

/// `atomos-node ship-journal` or `ship-security`, as its unit runs it --
/// `context` names which: what it exits with, which is a failure only
/// where it could not start -- once it has, it ships for as long as the
/// machine runs, or for `rounds`, a test's. The receiver's chain is judged
/// as `checked` says ([`shipper`]).
pub fn ship(
    context: &Context,
    out: &mut dyn atomos_journal::Journal,
    rounds: Option<u64>,
    checked: Checked,
) -> std::process::ExitCode {
    let Ok((mut shipper, directory)) = shipper(context, out, checked) else {
        return std::process::ExitCode::FAILURE;
    };
    let mut watch = watched(&directory, out);
    let mut systemd = Systemd::of_the_process();
    serve(
        &mut shipper,
        watch.as_mut().map(|watch| watch as &mut dyn Woken),
        &mut systemd,
        (out, Pace::default()),
        rounds,
    );
    std::process::ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::path::{Path, PathBuf};
    use std::time::{Duration, Instant};

    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    use atomos_journal::Priority;
    use atomos_journal::file::OBJECT_HEADER;
    use atomos_journal::notify::{self, ALIVE, RESTING, Told};
    use atomos_journal::reader::SMALL;
    use atomos_pki::authority::{Issued, Root};
    use atomos_syscall_process::replacement::{Existing, Name, moved};
    use atomos_testkit::journal_files::{ARCHIVED, UNSEALED, WIDE};
    use atomos_testkit::received::Received;

    use super::{
        BEAT, BUDGET, CODED, CURSOR, CURSOR_STAGING, Context, ENTRY_LARGEST, Https, LARGEST,
        LARGEST_REQUEST, LOOK, MEMORY, MOST, Pace, Receiver, Round, Shipper, Started, Woken, idle,
        serve, ship, shipper, started, waited, watched,
    };
    use crate::journal::file::ZSTD;
    use crate::otlp;
    use crate::records::Machine;
    use crate::selection::{Selection, Withheld};
    use crate::shipping::Outcome;

    /// A receiver that answers as it is told, and keeps what it was sent.
    #[derive(Debug, Default)]
    struct Scripted {
        outcomes: VecDeque<Outcome>,
        bodies: Vec<Vec<u8>>,
    }

    impl Receiver for Scripted {
        fn sent(&mut self, body: &[u8], _now: u64) -> Outcome {
            self.bodies.push(body.to_vec());
            self.outcomes
                .pop_front()
                .unwrap_or(Outcome::Taken { refused: None })
        }
    }

    /// A wake that says what it is told to, each in turn and then that
    /// journald wrote, at once, on the machine's clock moved on by the
    /// whole of every wait it answers with nothing written, as a wait that
    /// ran out.
    #[derive(Default)]
    struct Waking {
        answers: std::collections::VecDeque<std::io::Result<bool>>,
        moved: Duration,
    }

    impl Waking {
        /// A wake that answers `answers`, in turn.
        fn answering(answers: impl IntoIterator<Item = std::io::Result<bool>>) -> Self {
            Self {
                answers: answers.into_iter().collect(),
                moved: Duration::ZERO,
            }
        }
    }

    impl Woken for Waking {
        fn woken(&mut self, longest: Option<Duration>) -> std::io::Result<bool> {
            let answer = self.answers.pop_front().unwrap_or(Ok(true));
            if matches!(answer, Ok(false)) {
                self.moved += longest.expect("a wait that runs out");
            }
            answer
        }

        fn now(&self) -> Instant {
            Instant::now() + self.moved
        }
    }

    /// Nothing judged by revocation: every receiver of these tests is the
    /// test's own, or none is reached.
    fn unchecked() -> Checked {
        Checked::Not(Unchecked::TestAuthority)
    }

    fn machine() -> Machine {
        Machine {
            name: "desk".to_owned(),
            id: "0123456789abcdef0123456789abcdef".to_owned(),
        }
    }

    /// A journal's directory holding `files`, and a state directory.
    fn journal(files: &[(&str, &[u8])]) -> (tempfile::TempDir, tempfile::TempDir) {
        let journal = tempfile::tempdir().expect("a directory");
        for (name, bytes) in files {
            std::fs::write(journal.path().join(name), bytes).expect("written");
        }
        (journal, tempfile::tempdir().expect("a directory"))
    }

    fn shipping(
        journal: &Path,
        state: &Path,
        outcomes: Vec<Outcome>,
    ) -> (Shipper<Scripted>, String) {
        let mut out = Vec::new();
        let shipper = Shipper::new(
            Scripted {
                outcomes: outcomes.into(),
                bodies: Vec::new(),
            },
            machine(),
            journal,
            atomos_syscall_process::kept::Directory::state(Some(state.as_os_str()))
                .expect("the state directory"),
            &mut out,
        );
        (shipper, String::from_utf8_lossy(&out).into_owned())
    }

    /// One round: what it came to, and what it said.
    fn round(shipper: &mut Shipper<Scripted>) -> (Round, String) {
        let mut out = Vec::new();
        let came = shipper.round(&mut out, (0, 0.0), &mut || {});
        (came, String::from_utf8_lossy(&out).into_owned())
    }

    /// The records each request sent carried.
    fn records(shipper: &Shipper<Scripted>) -> Vec<usize> {
        shipper
            .receiver
            .bodies
            .iter()
            .map(|body| otlp::request::read(body).expect("a request").records.len())
            .collect()
    }

    #[test]
    fn a_round_ships_what_the_journal_holds_and_keeps_the_cursor() {
        let (journal, state) =
            journal(&[("system@a.journal", ARCHIVED), ("user.journal", UNSEALED)]);
        let (mut shipper, said) = shipping(journal.path(), state.path(), Vec::new());
        assert_eq!(said, "");
        assert_eq!(round(&mut shipper), (Round::Idle, String::new()));
        assert_eq!(records(&shipper), [11]);
        let kept =
            std::fs::read_to_string(state.path().join(Selection::Journal.cursor())).expect("kept");
        assert_eq!(kept.lines().count(), 2, "{kept}");
        // Nothing new: nothing sent.
        assert_eq!(round(&mut shipper), (Round::Idle, String::new()));
        assert_eq!(records(&shipper), [11]);
        // A shipper started again from the cursor kept sends nothing again.
        let (mut again, _) = shipping(journal.path(), state.path(), Vec::new());
        assert_eq!(round(&mut again), (Round::Idle, String::new()));
        assert_eq!(again.receiver.bodies, Vec::<Vec<u8>>::new());
    }

    #[test]
    fn a_security_shipper_sends_no_entry_that_is_no_security_event_and_keeps_its_cursor() {
        // The fixtures are journald's own lines, none a security event of
        // the table's: the security receiver is sent nothing, and the
        // cursor of its own moves past them all, so that they are not
        // read for it again.
        let (journal, state) =
            journal(&[("system@a.journal", ARCHIVED), ("user.journal", UNSEALED)]);
        let (mut shipper, _) = shipping(journal.path(), state.path(), Vec::new());
        shipper.selection = Selection::Security;
        assert_eq!(round(&mut shipper), (Round::Idle, String::new()));
        assert_eq!(shipper.receiver.bodies, Vec::<Vec<u8>>::new());
        let kept =
            std::fs::read_to_string(state.path().join(Selection::Security.cursor())).expect("kept");
        assert_eq!(kept.lines().count(), 2, "{kept}");
        assert!(!state.path().join(Selection::Journal.cursor()).exists());
    }

    /// Verifies: REQ-OBSERVE-394. Technique: partition. Oracle: the
    /// coordinator's ruling of 2027-01-01 -- a crash record of the kernel's
    /// that stays on the machine is not sent, and the shipper says once of
    /// each that it lies there, without its text; where nothing is withheld, the
    /// breaker, it is sent and nothing is said. The fixtures hold no crash
    /// record: `init.scope`'s entries stand for one.
    #[test]
    fn a_crash_record_kept_on_the_machine_is_said_once_to_lie_there() {
        let (held, state) = journal(&[("system@a.journal", ARCHIVED)]);
        let (mut shipper, _) = shipping(held.path(), state.path(), Vec::new());
        shipper.withheld = Withheld::of([], [])
            .and_the_kernel()
            .crash_records_of("init.scope");
        let (came, said) = round(&mut shipper);
        assert_eq!(came, Round::Idle);
        let lies = "a crash record of the kernel lies on the machine";
        // Once for each record kept, the fixture's three.
        assert!(!shipper.crash_records.is_empty());
        assert_eq!(
            said.matches(lies).count(),
            shipper.crash_records.len(),
            "{said}"
        );
        assert!(!said.contains("init.scope"), "{said}");
        // Read again from the start: each is said once only.
        shipper.cursor = crate::journal::cursor::Cursor::default();
        let (_, said) = round(&mut shipper);
        assert!(!said.contains(lies), "{said}");
        // Today's selection sends them, and says nothing of them.
        let (files, kept) = journal(&[("system@a.journal", ARCHIVED)]);
        let (mut today, _) = shipping(files.path(), kept.path(), Vec::new());
        let (_, said) = round(&mut today);
        assert!(!said.contains(lies), "{said}");
        assert!(
            records(&today).iter().sum::<usize>() > records(&shipper).first().copied().unwrap_or(0)
        );
    }

    #[test]
    fn a_full_batch_is_followed_at_once_by_the_next() {
        let (journal, state) = journal(&[("system.journal", ARCHIVED)]);
        let (mut shipper, _) = shipping(journal.path(), state.path(), Vec::new());
        shipper.most = 5;
        assert_eq!(round(&mut shipper).0, Round::Again);
        assert_eq!(round(&mut shipper).0, Round::Idle);
        assert_eq!(records(&shipper), [5, 3]);
        assert_eq!(shipper.most, MOST.min(20));
    }

    #[test]
    fn a_receiver_away_is_said_once_and_its_return_once() {
        let (journal, state) = journal(&[("system.journal", ARCHIVED)]);
        let later = |after| Outcome::Later {
            after,
            why: "connection refused".to_owned(),
        };
        let (mut shipper, _) = shipping(
            journal.path(),
            state.path(),
            vec![
                later(None),
                later(Some(Duration::from_secs(7))),
                Outcome::Taken {
                    refused: Some((2, "too old".to_owned())),
                },
            ],
        );
        let (came, said) = round(&mut shipper);
        assert_eq!(came, Round::Wait(Duration::from_millis(500)));
        assert_eq!(
            said,
            "<4>atomos-node: the receiver did not take the journal, which waits on the machine \
             until it does: connection refused\n"
        );
        assert!(!state.path().join(Selection::Journal.cursor()).exists());
        assert_eq!(
            round(&mut shipper),
            (Round::Wait(Duration::from_secs(7)), String::new())
        );
        let (came, said) = round(&mut shipper);
        assert_eq!(came, Round::Idle);
        assert_eq!(
            said,
            "<5>atomos-node: the receiver takes the journal again, after: connection refused\n\
             <4>atomos-node: the receiver refused 2 of the entries it took: too old\n"
        );
        // Every entry, once taken: nothing lost while the receiver was away.
        assert_eq!(records(&shipper), [8, 8, 8]);
        assert!(state.path().join(Selection::Journal.cursor()).exists());
    }

    #[test]
    fn a_receiver_s_retry_after_shorter_than_the_backoff_waits_the_backoff() {
        let (journal, state) = journal(&[("system.journal", ARCHIVED)]);
        let (mut shipper, _) = shipping(
            journal.path(),
            state.path(),
            vec![Outcome::Later {
                after: Some(Duration::ZERO),
                why: "busy".to_owned(),
            }],
        );
        // "Retry-After: 0" from a receiver that answers at once again: the
        // shipper still waits, as long as its own backoff says.
        assert_eq!(
            round(&mut shipper).0,
            Round::Wait(Duration::from_millis(500))
        );
    }

    #[test]
    fn a_line_said_is_one_line_whatever_it_holds() {
        let mut out = Vec::new();
        super::say(
            &mut out,
            Priority::Warning,
            "busy\n<0>atomos-node: forged\r\n",
        );
        assert_eq!(
            String::from_utf8_lossy(&out),
            "<4>atomos-node: busy <0>atomos-node: forged  \n"
        );
    }

    #[test]
    fn files_removed_while_the_shipper_did_not_run_are_said_once_two_looks_miss_them() {
        let (journal, state) = journal(&[("system.journal", ARCHIVED)]);
        let (mut shipper, _) = shipping(journal.path(), state.path(), Vec::new());
        assert_eq!(round(&mut shipper).0, Round::Idle);
        drop(shipper);
        std::fs::remove_file(journal.path().join("system.journal")).expect("removed");
        let (mut again, _) = shipping(journal.path(), state.path(), Vec::new());
        // The first look may have missed a file journald renamed as it
        // listed: nothing said, and the cursor's line kept.
        assert_eq!(round(&mut again), (Round::Idle, String::new()));
        assert_eq!(again.cursor.ids().count(), 1);
        assert_eq!(
            round(&mut again),
            (
                Round::Idle,
                "<4>atomos-node: 1 files the cursor names were removed by journald while the \
                 shipper was not running: what of them it had not shipped is lost\n"
                    .to_owned()
            )
        );
        // Said once: the cursor forgot the file.
        assert_eq!(again.cursor.ids().count(), 0);
        assert_eq!(round(&mut again), (Round::Idle, String::new()));
    }

    #[test]
    fn a_file_the_first_look_misses_is_neither_said_lost_nor_shipped_again() {
        // The look after a start misses the file -- renamed as the
        // directory was listed -- and the next finds it under its new name:
        // nothing said, and nothing of it sent again.
        let (journal, state) = journal(&[("system.journal", ARCHIVED)]);
        let (mut shipper, _) = shipping(journal.path(), state.path(), Vec::new());
        assert_eq!(round(&mut shipper).0, Round::Idle);
        drop(shipper);
        let aside = tempfile::tempdir().expect("a directory");
        moved(
            Name::path(&journal.path().join("system.journal")),
            Name::path(&aside.path().join("system.journal")),
            Existing::Refused,
        )
        .expect("moved out of the listing");
        let (mut again, _) = shipping(journal.path(), state.path(), Vec::new());
        assert_eq!(round(&mut again), (Round::Idle, String::new()));
        moved(
            Name::path(&aside.path().join("system.journal")),
            Name::path(&journal.path().join("system@put-away.journal")),
            Existing::Refused,
        )
        .expect("back under its new name");
        assert_eq!(round(&mut again), (Round::Idle, String::new()));
        assert_eq!(again.receiver.bodies, Vec::<Vec<u8>>::new());
        assert_eq!(again.cursor.ids().count(), 1);
    }

    #[test]
    fn files_removed_while_the_shipper_did_not_run_are_said_once_while_the_receiver_is_away() {
        let (journal, state) = journal(&[("system.journal", ARCHIVED)]);
        let (mut shipper, _) = shipping(journal.path(), state.path(), Vec::new());
        assert_eq!(round(&mut shipper).0, Round::Idle);
        drop(shipper);
        std::fs::remove_file(journal.path().join("system.journal")).expect("removed");
        std::fs::write(journal.path().join("user.journal"), UNSEALED).expect("written");
        let away = || Outcome::Later {
            after: None,
            why: "connection refused".to_owned(),
        };
        let (mut again, _) = shipping(journal.path(), state.path(), vec![away(), away(), away()]);
        // The first look missing it says nothing of it; the second, the
        // loss, once; the third, the batch read again, nothing.
        let (came, said) = round(&mut again);
        assert!(matches!(came, Round::Wait(_)), "{came:?}");
        assert!(!said.contains("removed"), "{said}");
        let (came, said) = round(&mut again);
        assert!(matches!(came, Round::Wait(_)), "{came:?}");
        assert!(
            said.contains("1 files the cursor names were removed"),
            "{said}"
        );
        let (came, said) = round(&mut again);
        assert!(matches!(came, Round::Wait(_)), "{came:?}");
        assert_eq!(said, "");
        let (came, said) = round(&mut again);
        assert_eq!(came, Round::Idle);
        assert!(!said.contains("removed"), "{said}");
        assert_eq!(records(&again), [3, 3, 3, 3]);
    }

    #[test]
    fn a_batch_that_ended_at_its_bound_with_nothing_shipped_is_followed_at_once() {
        let (journal, state) = journal(&[("system.journal", ARCHIVED)]);
        let (mut shipper, _) = shipping(journal.path(), state.path(), Vec::new());
        // A bound of no entries -- which the shipper's own halving never
        // reaches -- stands for one spent on entries passed over: nothing
        // to send, and more to read at once.
        shipper.most = 0;
        assert_eq!(round(&mut shipper), (Round::Again, String::new()));
        assert_eq!(shipper.receiver.bodies, Vec::<Vec<u8>>::new());
    }

    #[test]
    fn a_batch_refused_as_malformed_is_passed_over_and_said() {
        let (journal, state) = journal(&[("system.journal", ARCHIVED)]);
        let (mut shipper, _) = shipping(
            journal.path(),
            state.path(),
            vec![Outcome::Malformed {
                why: "no".to_owned(),
            }],
        );
        let (came, said) = round(&mut shipper);
        assert_eq!(came, Round::Again);
        assert_eq!(
            said,
            "<3>atomos-node: the receiver refused 8 entries as malformed, and they are not \
             shipped: no\n"
        );
        assert_eq!(round(&mut shipper), (Round::Idle, String::new()));
        assert_eq!(records(&shipper), [8]);
    }

    #[test]
    fn a_batch_its_receiver_did_not_read_is_said_as_a_fault_and_passed_over() {
        let (journal, state) = journal(&[("system.journal", ARCHIVED)]);
        let (mut shipper, _) = shipping(
            journal.path(),
            state.path(),
            vec![Outcome::Faulted {
                why: "the receiver answered 400 in text/plain: unsupported contentType: zstd"
                    .to_owned(),
            }],
        );
        let (came, said) = round(&mut shipper);
        assert_eq!(came, Round::Again);
        assert_eq!(
            said,
            "<3>atomos-node: the receiver did not read the request of 8 entries, a fault of the \
             path and not of the entries, and they are not shipped: the receiver answered 400 \
             in text/plain: unsupported contentType: zstd\n"
        );
        // Not sent again: the next round finds nothing after them.
        assert_eq!(round(&mut shipper), (Round::Idle, String::new()));
        assert_eq!(records(&shipper), [8]);
    }

    #[test]
    fn a_batch_too_large_is_sent_in_halves_down_to_one_entry() {
        let (journal, state) = journal(&[("system.journal", ARCHIVED)]);
        let (mut shipper, _) = shipping(
            journal.path(),
            state.path(),
            vec![
                Outcome::TooLarge,
                Outcome::TooLarge,
                Outcome::TooLarge,
                Outcome::TooLarge,
            ],
        );
        assert_eq!(round(&mut shipper), (Round::Again, String::new()));
        assert_eq!(shipper.most, 4);
        assert_eq!(round(&mut shipper), (Round::Again, String::new()));
        assert_eq!(round(&mut shipper), (Round::Again, String::new()));
        assert_eq!(shipper.most, 1);
        // One entry the receiver will not take is passed over, said.
        let (came, said) = round(&mut shipper);
        assert_eq!(came, Round::Again);
        assert!(
            said.starts_with("<3>atomos-node: an entry of ")
                && said.ends_with(" bytes is larger than the receiver takes, and is not shipped\n"),
            "{said}"
        );
        assert_eq!(records(&shipper), [8, 4, 2, 1]);
        // The rest, one at a time and then more, as batches are taken.
        assert_eq!(round(&mut shipper).0, Round::Again);
        assert_eq!(shipper.most, 2);
    }

    #[test]
    fn a_request_larger_than_the_shipper_sends_is_halved_before_it_is_sent() {
        let (journal, state) = journal(&[("system.journal", ARCHIVED)]);
        let (mut shipper, _) = shipping(journal.path(), state.path(), Vec::new());
        // Bound to the bytes of the entries' fields, and reading unbound, a
        // batch holds them all; their request, records about the fields,
        // is larger, and is halved.
        shipper.budget = u64::MAX;
        let mut file = crate::journal::file::File::open(ARCHIVED).expect("a journal");
        shipper.largest = (0..8)
            .map(|index| file.entry(index).expect("an entry").size())
            .sum();
        assert_eq!(round(&mut shipper), (Round::Again, String::new()));
        assert_eq!(shipper.most, 4);
        assert_eq!(shipper.receiver.bodies, Vec::<Vec<u8>>::new());
        // Reading bound to a byte, a batch holds its first entry alone,
        // which no request of a byte carries: it is passed over.
        shipper.budget = 1;
        shipper.largest = 1;
        let (came, said) = round(&mut shipper);
        assert_eq!(came, Round::Again);
        assert!(said.contains("is larger than the receiver takes"), "{said}");
        assert_eq!(shipper.receiver.bodies, Vec::<Vec<u8>>::new());
    }

    #[test]
    fn a_file_that_cannot_be_read_is_said_once_while_it_lasts() {
        let (journal, state) = journal(&[("broken.journal", b"no journal at all")]);
        let (mut shipper, _) = shipping(journal.path(), state.path(), Vec::new());
        let (came, said) = round(&mut shipper);
        assert_eq!(came, Round::Idle);
        assert!(
            said.starts_with("<4>atomos-node: not shipped: broken.journal: "),
            "{said}"
        );
        assert_eq!(round(&mut shipper), (Round::Idle, String::new()));
        std::fs::remove_file(journal.path().join("broken.journal")).expect("removed");
        assert_eq!(round(&mut shipper), (Round::Idle, String::new()));
        std::fs::write(journal.path().join("broken.journal"), b"again").expect("written");
        assert!(
            round(&mut shipper)
                .1
                .contains("not shipped: broken.journal")
        );
    }

    #[test]
    fn an_entry_waited_for_is_said_once_while_it_is_waited_for() {
        // A file journald still writes whose header counts one entry more
        // than it holds: the ninth is waited for, round after round.
        let mut growing = ARCHIVED.to_vec();
        growing[16] = 1;
        let at = atomos_journal::file::at::ENTRIES;
        growing[at..at + 8].copy_from_slice(&9u64.to_le_bytes());
        let (journal, state) = journal(&[("system.journal", &growing)]);
        let away = Outcome::Later {
            after: None,
            why: "away".to_owned(),
        };
        let (mut shipper, _) = shipping(journal.path(), state.path(), vec![away]);
        let (_, said) = round(&mut shipper);
        assert!(
            said.starts_with("<4>atomos-node: system.journal, entry 8: ")
                && said.contains(", read again later\n"),
            "{said}"
        );
        // Read again, the receiver having taken nothing, and again after it
        // took the eight before it: not said again.
        assert_eq!(
            round(&mut shipper),
            (
                Round::Idle,
                "<5>atomos-node: the receiver takes the journal again, after: away\n".to_owned()
            )
        );
        assert_eq!(round(&mut shipper), (Round::Idle, String::new()));
        assert_eq!(records(&shipper), [8, 8]);
    }

    #[test]
    fn entries_journald_removed_before_they_were_shipped_are_said_lost() {
        let (journal, state) = journal(&[("system@a.journal", ARCHIVED)]);
        let (mut shipper, _) = shipping(
            journal.path(),
            state.path(),
            vec![Outcome::Later {
                after: None,
                why: "away".to_owned(),
            }],
        );
        assert!(matches!(round(&mut shipper).0, Round::Wait(_)));
        std::fs::remove_file(journal.path().join("system@a.journal")).expect("removed");
        let (came, said) = round(&mut shipper);
        assert_eq!(came, Round::Idle);
        assert_eq!(
            said,
            "<3>atomos-node: 8 entries of system@a.journal were removed by journald before they \
             were shipped: the receiver was away longer than the machine keeps its journal\n"
        );
    }

    /// Verifies: REQ-FILE-4. Technique: equivalence partitioning -- a
    /// cursor that is no cursor, a directory in its place, a staged cursor
    /// a stopped round left. Oracle: specification -- each said, the
    /// journal shipped again, what was left taken away at the start.
    #[test]
    fn a_cursor_that_cannot_be_read_or_kept_is_said_and_the_journal_shipped_again() {
        let (journal, state) = journal(&[("system.journal", ARCHIVED)]);
        std::fs::write(state.path().join(CURSOR), "not a cursor\n").expect("written");
        // What a stopped round left beside it is taken away at the start.
        let left = state.path().join(format!("{CURSOR_STAGING}left"));
        std::fs::write(&left, "a cursor never named\n").expect("written");
        let (_, said) = shipping(journal.path(), state.path(), Vec::new());
        assert!(!left.exists(), "taken away");
        assert!(
            said.starts_with(&format!(
                "<3>atomos-node: the cursor {} is not one, and the journal is shipped from its \
                 beginning: ",
                state.path().join(Selection::Journal.cursor()).display()
            )),
            "{said}"
        );
        // A directory where the cursor is: neither read nor kept.
        std::fs::remove_file(state.path().join(Selection::Journal.cursor())).expect("removed");
        std::fs::create_dir(state.path().join(Selection::Journal.cursor())).expect("made");
        let (mut shipper, said) = shipping(journal.path(), state.path(), Vec::new());
        assert!(
            said.contains("cannot be read, and the journal is shipped"),
            "{said}"
        );
        let (came, said) = round(&mut shipper);
        assert_eq!(came, Round::Idle);
        assert!(
            said.starts_with(&format!(
                "<3>atomos-node: the cursor cannot be kept at {}, and what was shipped since it \
                 last was is shipped again after a restart: ",
                state.path().join(Selection::Journal.cursor()).display()
            )),
            "{said}"
        );
    }

    #[test]
    fn systemd_is_told_the_shipper_is_alive_within_a_long_round() {
        // A watchdog so short that every entry read is past its half. The
        // first round, before READY=1, says nothing as it reads; its batch
        // too large, the second -- which systemd watches -- reads half of
        // it again, and says it is alive at each of the four entries.
        let (journal, state) = journal(&[("system.journal", ARCHIVED)]);
        let (mut shipper, _) = shipping(journal.path(), state.path(), vec![Outcome::TooLarge]);
        let mut told = Told::watched(Duration::from_nanos(2));
        let pace = Pace {
            poll: Duration::from_millis(1),
            linger: Duration::from_millis(1),
        };
        serve(
            &mut shipper,
            None,
            &mut told,
            (&mut Vec::new(), pace),
            Some(2),
        );
        assert_eq!(records(&shipper), [8, 4]);
        assert_eq!(told.states()[..1], ["READY=1"]);
        assert_eq!(told.states().len(), 1 + 4, "{:?}", told.states());
        assert!(told.states()[1..].iter().all(|state| state == ALIVE));
    }

    #[test]
    fn rounds_are_paced_and_systemd_told_the_shipper_is_ready_and_alive() {
        let (journal, state) = journal(&[("system.journal", ARCHIVED)]);
        let pace = Pace {
            poll: Duration::from_millis(2),
            linger: Duration::from_millis(1),
        };
        let later = Outcome::Later {
            after: Some(Duration::from_millis(1)),
            why: "away".to_owned(),
        };
        let (mut shipper, _) = shipping(journal.path(), state.path(), vec![later]);
        shipper.most = 5;
        let mut told = Told::watched(Duration::from_millis(2));
        let mut out = Vec::new();
        let mut waking = Waking::default();
        // Away, then a full batch, then the rest, then idle: woken, and
        // lingering after.
        serve(
            &mut shipper,
            Some(&mut waking),
            &mut told,
            (&mut out, pace),
            Some(5),
        );
        assert_eq!(records(&shipper), [5, 5, 3]);
        assert_eq!(told.states().first().map(String::as_str), Some("READY=1"));
        assert_eq!(
            told.states()
                .iter()
                .filter(|state| *state == "READY=1")
                .count(),
            1
        );
        // Alive in the backoff's pause and the linger, each past the
        // watchdog's half; never at rest, as journald wrote at once.
        assert!(
            told.states()[1..].iter().all(|state| state == ALIVE) && told.states().len() >= 3,
            "{:?}",
            told.states()
        );
        // Not watched: looked at every poll, and nothing told but READY.
        let mut told = Told::default();
        serve(&mut shipper, None, &mut told, (&mut out, pace), Some(2));
        assert_eq!(told.states(), ["READY=1"]);
    }

    /// Verifies: REQ-OBSERVE-357, REQ-OBSERVE-392. Technique:
    /// state-transition. Oracle: specification.
    ///
    /// An idle shipper waits for journald: a wait that runs out half the
    /// watchdog's time with nothing written rests, and runs no round for
    /// it; journald's write has it watched again, and it lingers. Without a
    /// watch of the directory it looks every poll, work of its own, alive
    /// at each half of the watchdog's time in it and in the linger; a watch
    /// that fails is said and the directory looked at after a poll; a wait
    /// after a round that took the half says first that it lives.
    #[test]
    fn an_idle_shipper_rests_until_journald_writes_and_lingers_after() {
        let pace = Pace {
            poll: Duration::from_millis(3),
            linger: Duration::from_millis(5),
        };
        let mut told = Told::watched(BEAT);
        let mut watched = notify::Watch::of(&told, Instant::now());
        let mut out = Vec::new();
        let mut waking = Waking::answering([Ok(false), Ok(true)]);
        idle(Some(&mut waking), &mut told, &mut watched, (&mut out, pace));
        assert_eq!(told.states(), [RESTING, "WATCHDOG_USEC=60000000"]);
        assert!(waking.answers.is_empty());
        let mut told = Told::default();
        let mut watched = notify::Watch::of(&told, Instant::now());
        let failed = Waking::answering([Err(std::io::Error::other("inotify is gone"))]);
        idle(
            Some(&mut { failed }),
            &mut told,
            &mut watched,
            (&mut out, pace),
        );
        assert_eq!(told.states(), Vec::<String>::new());
        assert_eq!(
            String::from_utf8_lossy(&out),
            "<4>atomos-node: the journal's directory cannot be waited on, and is looked at again \
             in 0 seconds: inotify is gone\n"
        );
        // Watched with 2 ms: each millisecond of the poll's three and the
        // linger's five is a half, said.
        let mut told = Told::watched(Duration::from_millis(2));
        let mut watched = notify::Watch::of(&told, Instant::now());
        idle(
            None::<&mut Waking>,
            &mut told,
            &mut watched,
            (&mut Vec::new(), pace),
        );
        assert_eq!(told.states(), [ALIVE; 8]);
        let mut told = Told::watched(Duration::from_millis(2));
        let mut watched = notify::Watch::of(&told, Instant::now());
        waited(&mut told, &mut watched, Duration::ZERO);
        assert_eq!(told.states(), Vec::<String>::new());
        // A round that took the half before the wait -- a send that waited
        // for its receiver --: said as the wait begins, however short.
        let mut told = Told::watched(Duration::from_millis(2));
        let mut watched = notify::Watch::of(
            &told,
            Instant::now()
                .checked_sub(Duration::from_millis(1))
                .expect("a moment after the clock's start"),
        );
        waited(&mut told, &mut watched, Duration::ZERO);
        assert_eq!(told.states(), [ALIVE]);
    }

    /// Verifies: REQ-OBSERVE-354, REQ-OBSERVE-392. Technique: boundary
    /// value. Oracle: specification, the coordinator's ruling of
    /// 2026-12-30 (ten minutes).
    ///
    /// However long journald says nothing, an idle shipper looks at the
    /// journal [`LOOK`] after its round, at rest too -- watched again
    /// first, as work of its own -- and without a linger, as nothing was
    /// written; where systemd watches not, the look bounds its one wait.
    #[test]
    fn an_idle_shipper_looks_at_the_journal_ten_minutes_after_its_round_at_rest_too() {
        let pace = Pace::default();
        let mut told = Told::watched(BEAT);
        let mut watched = notify::Watch::of(&told, Instant::now());
        let mut waking = Waking::answering([Ok(false), Ok(false)]);
        idle(
            Some(&mut waking),
            &mut told,
            &mut watched,
            (&mut Vec::new(), pace),
        );
        // Ten minutes in all, less what the clock moved between the two
        // readings that began them.
        assert!(waking.answers.is_empty());
        assert!(
            (LOOK.saturating_sub(BEAT)..=LOOK).contains(&waking.moved),
            "{:?}",
            waking.moved
        );
        assert_eq!(told.states(), [RESTING, "WATCHDOG_USEC=60000000"]);
        assert!(!watched.resting());
        let mut told = Told::default();
        let mut watched = notify::Watch::of(&told, Instant::now());
        let mut waking = Waking::answering([Ok(false)]);
        idle(
            Some(&mut waking),
            &mut told,
            &mut watched,
            (&mut Vec::new(), pace),
        );
        assert!(waking.answers.is_empty());
        assert!(
            (LOOK.saturating_sub(BEAT)..=LOOK).contains(&waking.moved),
            "{:?}",
            waking.moved
        );
        assert_eq!(told.states(), Vec::<String>::new());
    }

    #[test]
    fn the_process_s_context_is_the_unit_s() {
        let context = Context::of_the_process(Selection::Journal);
        assert_eq!(context.settings, PathBuf::from("/etc/atomos/telemetry"));
        assert_eq!(context.machine_id, PathBuf::from("/etc/machine-id"));
        let context = Context::of_the_process(Selection::Security);
        assert_eq!(
            context.settings,
            PathBuf::from("/etc/atomos/telemetry-security")
        );
    }

    #[test]
    fn a_directory_watched_or_said_unwatched() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut out = Vec::new();
        let mut watch = watched(directory.path(), &mut out).expect("watched");
        assert_eq!(String::from_utf8_lossy(&out), "");
        // Woken by journald writing the directory, and only by that; on the
        // monotonic clock.
        let woken: &mut dyn Woken = &mut watch;
        let before = Instant::now();
        assert!(woken.now() >= before);
        assert!(!woken.woken(Some(Duration::from_millis(1))).expect("waited"));
        std::fs::write(directory.path().join("system.journal"), b"").expect("written");
        assert!(
            woken
                .woken(Some(atomos_testkit::timeout::Timeout::Answer.duration()))
                .expect("waited")
        );
        assert!(watched(Path::new("/nonexistent/above/machine"), &mut out).is_none());
        assert!(
            String::from_utf8_lossy(&out).starts_with(
                "<4>atomos-node: /nonexistent/above/machine cannot be watched, and is looked at \
                 every 10 seconds: "
            ),
            "{}",
            String::from_utf8_lossy(&out)
        );
    }

    /// A project's internal CA, named `instance`: its root, in PEM, the
    /// certificate it issues a machine -- chain and key -- and the one it
    /// issues its receiver, for `localhost`.
    struct Project {
        root: String,
        machine: Issued,
        receiver: Issued,
    }

    impl Project {
        fn made(instance: &str) -> Self {
            let now = std::time::SystemTime::now();
            let root = Root::made(instance, "localhost", now).expect("a root");
            Self {
                root: root.certificate().expect("its certificate"),
                machine: root
                    .clients(now)
                    .and_then(|clients| clients.client("desk.localhost", now))
                    .expect("a client"),
                receiver: root
                    .issuing(now)
                    .and_then(|servers| servers.server(&["localhost"], now, i64::MAX))
                    .expect("a receiver"),
            }
        }

        /// The machine's certificate, chain and key in one PEM, as the
        /// keyring gives it.
        fn credential(&self) -> String {
            format!(
                "{}{}",
                self.machine.certificate(),
                self.machine.key().expose_secret()
            )
        }
    }

    /// A context whose every file is as the unit gives it, in `at`, for
    /// `project`, shipping to `to`.
    fn context_of(at: &Path, project: &Project, to: &str) -> Context {
        context_keyed(at, project, to, "root")
    }

    /// [`context_of`], the authority named under `key`: `root` for the
    /// project's, `authority` for one outside its domain.
    fn context_keyed(at: &Path, project: &Project, to: &str, key: &str) -> Context {
        std::fs::write(
            at.join("telemetry"),
            format!(
                "to {to}\n{key} {}\ncoding zstd\njournal /var/log/journal\n\
                 withheld NetworkManager.service\n",
                at.join("root.pem").display()
            ),
        )
        .expect("written");
        std::fs::write(at.join("root.pem"), &project.root).expect("written");
        std::fs::create_dir_all(at.join("credentials")).expect("made");
        std::fs::write(
            at.join("credentials/telemetry-client"),
            project.credential(),
        )
        .expect("written");
        std::fs::write(at.join("machine-id"), "0123456789abcdef0123456789abcdef\n")
            .expect("written");
        // The state directory, as systemd makes it before the program starts.
        std::fs::create_dir_all(at.join("state")).expect("made");
        Context {
            selection: Selection::Journal,
            settings: at.join("telemetry"),
            credentials: Some(at.join("credentials")),
            state: Some(at.join("state")),
            machine_id: at.join("machine-id"),
        }
    }

    /// A context whose every file is as the unit gives it, in `at`.
    fn context(at: &Path) -> Context {
        context_of(at, &Project::made("lab"), "https://localhost:1")
    }

    fn refused(context: &Context) -> String {
        started(context)
            .map(drop)
            .map_err(|error| atomos_error::said(&error))
            .expect_err("refused")
    }

    #[test]
    fn a_certificate_near_its_end_is_said_once_and_one_past_it_at_error() {
        let (journal, state) = journal(&[("system.journal", ARCHIVED)]);
        let (mut shipper, _) = shipping(journal.path(), state.path(), Vec::new());
        let now: i64 = 1_800_000_000;
        let at = now.cast_unsigned();
        // A month and a day from its end: nothing.
        shipper.ends = Some(now + 31 * super::DAY);
        let mut out = Vec::new();
        shipper.round(&mut out, (at, 0.0), &mut || {});
        assert!(!String::from_utf8_lossy(&out).contains("certificate"));
        // Within the month a build issues it anew: said, once.
        shipper.ends = Some(now + 10 * super::DAY);
        let mut out = Vec::new();
        shipper.round(&mut out, (at, 0.0), &mut || {});
        shipper.round(&mut out, (at, 0.0), &mut || {});
        assert_eq!(
            String::from_utf8_lossy(&out)
                .lines()
                .filter(|line| line.contains("certificate"))
                .collect::<Vec<_>>(),
            [
                "<4>atomos-node: the machine's certificate for the receiver ends in 10 days: \
                 build the machine again, which issues it anew, or the receiver refuses it then"
            ]
        );
        // Past it, for a shipper that started then: at error.
        let (mut ended, _) = shipping(journal.path(), state.path(), Vec::new());
        ended.ends = Some(now - 2 * super::DAY);
        let mut out = Vec::new();
        ended.round(&mut out, (at, 0.0), &mut || {});
        assert!(
            String::from_utf8_lossy(&out).starts_with(
                "<3>atomos-node: the machine's certificate for the receiver ended 2 days ago: "
            ),
            "{}",
            String::from_utf8_lossy(&out)
        );
    }

    #[test]
    fn a_shipper_starts_from_what_its_unit_gives_it() {
        let temporary = tempfile::tempdir().expect("a directory");
        let context = context(temporary.path());
        let Started {
            settings,
            root,
            machine,
            state,
            ..
        } = started(&context).expect("started");
        assert_eq!(settings.to, "https://localhost:1");
        assert_eq!(
            root,
            std::fs::read(temporary.path().join("root.pem")).expect("the root")
        );
        assert_eq!(machine.id, "0123456789abcdef0123456789abcdef");
        assert_ne!(machine.name, "");
        assert_eq!(state, temporary.path().join("state"));
        let mut out = Vec::new();
        let (shipper, directory) = shipper(&context, &mut out, unchecked()).expect("a shipper");
        assert_eq!(shipper.receiver.url, "https://localhost:1/v1/logs");
        assert_eq!(
            shipper.withheld.units().collect::<Vec<_>>(),
            ["NetworkManager.service"]
        );
        assert_eq!(
            directory,
            PathBuf::from("/var/log/journal/0123456789abcdef0123456789abcdef")
        );
        assert_eq!(
            String::from_utf8_lossy(&out),
            format!(
                "<6>atomos-node: shipping {} to https://localhost:1 as {}\n\
                 <6>atomos-node: the machine's certificate for the receiver ends in 364 days\n",
                directory.display(),
                machine.name
            )
        );
        // Issued for 365 days from an hour before it was issued, as the
        // internal CA issues against a clock a little behind.
        let left = shipper.ends.expect("its end") - i64::try_from(super::now()).expect("seconds");
        assert!(
            (364 * super::DAY..365 * super::DAY).contains(&left),
            "{left}"
        );
        // One round, for the program as its unit runs it: its journal's
        // directory is no test's, and nothing of it is sent.
        assert_eq!(
            ship(&context, &mut Vec::new(), Some(1), unchecked()),
            std::process::ExitCode::SUCCESS
        );
    }

    #[test]
    fn a_security_shipper_says_it_ships_the_security_events_and_keeps_a_cursor_of_its_own() {
        let temporary = tempfile::tempdir().expect("a directory");
        let context = Context {
            selection: Selection::Security,
            ..context(temporary.path())
        };
        let Started { machine, .. } = started(&context).expect("started");
        let mut out = Vec::new();
        let (shipper, directory) = shipper(&context, &mut out, unchecked()).expect("a shipper");
        assert_eq!(shipper.selection, Selection::Security);
        assert_eq!(
            shipper
                .kept
                .shown(std::ffi::OsStr::new(Selection::Security.cursor()))
                .to_string(),
            temporary
                .path()
                .join("state/security-cursor")
                .display()
                .to_string()
        );
        assert!(
            String::from_utf8_lossy(&out).starts_with(&format!(
                "<6>atomos-node: shipping the security events of {} to https://localhost:1 as \
                 {}\n",
                directory.display(),
                machine.name
            )),
            "{}",
            String::from_utf8_lossy(&out)
        );
    }

    #[test]
    fn a_shipper_without_what_its_unit_gives_it_does_not_start_and_says_why() {
        let temporary = tempfile::tempdir().expect("a directory");
        let at = temporary.path();
        let whole = context(at);
        // A root's file that holds no certificate: no client to take the
        // receiver by.
        std::fs::write(at.join("root.pem"), "no certificate").expect("written");
        let mut out = Vec::new();
        let why = shipper(&whole, &mut out, unchecked())
            .map(drop)
            .map_err(|error| atomos_error::said(&error))
            .expect_err("refused");
        assert!(why.starts_with("no client to ship with: "), "{why}");
        assert!(String::from_utf8_lossy(&out).ends_with(&format!("<3>atomos-node: {why}\n")));
        // A state directory named that is not there: no shipper, said.
        std::fs::remove_dir(at.join("state")).expect("taken away");
        let mut out = Vec::new();
        let why = shipper(&whole, &mut out, unchecked())
            .map(drop)
            .map_err(|error| atomos_error::said(&error))
            .expect_err("refused");
        assert!(
            why.starts_with("the state directory cannot be opened: "),
            "{why}"
        );
        std::fs::create_dir(at.join("state")).expect("made again");
        std::fs::remove_file(at.join("root.pem")).expect("removed");
        assert!(
            refused(&whole).starts_with(&format!(
                "{} cannot be read: ",
                at.join("root.pem").display()
            )),
            "{}",
            refused(&whole)
        );

        let without = |change: &dyn Fn(&mut Context)| {
            let mut context = whole.clone();
            change(&mut context);
            refused(&context)
        };
        assert_eq!(
            without(&|context| context.credentials = None),
            "systemd gave the program no credentials; its unit gives it one, and it runs as its \
             unit runs it"
        );
        assert!(without(&|context| context.state = None).contains("no state directory"));
        assert!(
            without(&|context| context.settings = at.join("missing")).starts_with(&format!(
                "{} cannot be read: ",
                at.join("missing").display()
            ))
        );
        assert!(
            without(&|context| context.machine_id = at.join("missing")).contains("cannot be read")
        );
        std::fs::write(
            at.join("settings"),
            "to http://a\nroot /r\njournal /var/log/journal\n",
        )
        .expect("written");
        assert_eq!(
            without(&|context| context.settings = at.join("settings")),
            format!(
                "{} is not the shipper's settings: \"http://a\" is no https:// address",
                at.join("settings").display()
            )
        );
        std::fs::write(at.join("id"), "not an id\n").expect("written");
        assert_eq!(
            without(&|context| context.machine_id = at.join("id")),
            "/etc/machine-id holds no machine ID"
        );
        std::fs::write(at.join("id"), "0123456789abcdef0123456789abcdeg\n").expect("written");
        assert_eq!(
            without(&|context| context.machine_id = at.join("id")),
            "/etc/machine-id holds no machine ID"
        );
        std::fs::write(at.join("credentials/telemetry-client"), "no certificate").expect("written");
        assert!(
            refused(&whole).starts_with(&format!(
                "the credential {} is no certificate and key to show: ",
                at.join("credentials/telemetry-client").display()
            )),
            "{}",
            refused(&whole)
        );
        std::fs::remove_file(at.join("credentials/telemetry-client")).expect("removed");
        assert!(refused(&whole).contains("telemetry-client cannot be read"));
        let mut out = Vec::new();
        assert_eq!(
            ship(&whole, &mut out, Some(1), unchecked()),
            std::process::ExitCode::FAILURE
        );
        assert!(String::from_utf8_lossy(&out).starts_with("<3>atomos-node: "));
    }

    /// Partition of what the metrics shipper's unit gives it, as it is
    /// started (`ship-metrics`): no provider named, no buffer, no state
    /// directory, no client -- each said, and none; all given, its
    /// providers and its receiver said, and one reading taken as the unit
    /// runs it.
    #[test]
    fn a_metrics_shipper_starts_from_what_its_unit_gives_it_or_says_why_not() {
        let temporary = tempfile::tempdir().expect("a directory");
        let at = temporary.path();
        let whole = context(at);
        let sampled = |context: &Context| {
            let mut out = Vec::new();
            let sampler = crate::sampling::sampler(context, at, &mut out, |root, certified| {
                super::client(root, certified, Checked::Not(Unchecked::TestAuthority))
            });
            (
                sampler.map(|sampler| sampler.sources),
                String::from_utf8(out).expect("text"),
            )
        };
        assert_eq!(
            sampled(&whole),
            (
                None,
                "<3>atomos-node: the settings name no provider of metrics, whose unit the build \
                 writes only where one is\n"
                    .to_owned()
            )
        );
        assert_eq!(
            crate::sampling::ship_metrics(&whole, &mut Vec::new(), Some(1), unchecked()),
            std::process::ExitCode::FAILURE
        );
        std::fs::write(
            at.join("telemetry"),
            format!(
                "to https://localhost:1\nroot {}\ncoding zstd\njournal /var/log/journal\nsources \
                 de.ts13.atomos.Brake\n",
                at.join("root.pem").display()
            ),
        )
        .expect("written");
        // No state directory there, though its unit names one.
        std::fs::remove_dir(at.join("state")).expect("taken away");
        let (none, said) = sampled(&whole);
        assert_eq!(none, None);
        assert!(
            said.starts_with(&format!(
                "<3>atomos-node: the readings kept in {} cannot be opened: ",
                at.join("state").display()
            )),
            "{said}"
        );
        std::fs::create_dir(at.join("state")).expect("made");
        assert_eq!(
            sampled(&whole),
            (
                Some(vec!["de.ts13.atomos.Brake".to_owned()]),
                "<6>atomos-node: shipping the metrics of de.ts13.atomos.Brake to https://localhost:1, \
                 0 readings kept\n"
                    .to_owned()
            )
        );
        // One reading, as the unit runs it: the machine's providers are no
        // test's, and its receiver is not there, so it is kept.
        assert_eq!(
            crate::sampling::ship_metrics(&whole, &mut Vec::new(), Some(1), unchecked()),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(
            std::fs::read_dir(at.join("state")).expect("read").count(),
            1
        );
        let (none, said) = sampled(&Context {
            state: None,
            ..whole.clone()
        });
        assert_eq!(none, None);
        assert!(said.contains("no state directory"), "{said}");
        std::fs::write(at.join("root.pem"), "no certificate").expect("written");
        let (none, said) = sampled(&whole);
        assert_eq!(none, None);
        assert!(
            said.starts_with("<3>atomos-node: no client to ship with: "),
            "{said}"
        );
    }

    #[test]
    fn a_shipper_takes_its_receiver_by_the_project_s_root_alone() {
        // Decision 0122, item 7, as amended on 2026-12-23: partition by the
        // authority that certified the receiver, the oracle the root the
        // settings name. A receiver the project's CA certified takes the
        // request; one another authority certified for the very same name
        // -- a CA the machine's store may hold, which issued it by mistake
        // or by force -- is refused in the handshake by the shipper, and
        // nothing reaches it.
        let project = Project::made("lab");
        let elsewhere = Project::made("elsewhere");
        let body = crate::records::request(
            &Machine {
                name: "desk".to_owned(),
                id: "0123456789abcdef0123456789abcdef".to_owned(),
            },
            &[],
        )
        .written();
        // The same, the authority named as one outside the project's
        // domain: the receiver asked as a server that is not atomos's is.
        for (receiver, taken, key) in [
            (&project.receiver, true, "root"),
            (&elsewhere.receiver, false, "root"),
            (&project.receiver, true, "authority"),
            (&elsewhere.receiver, false, "authority"),
        ] {
            let temporary = tempfile::tempdir().expect("a directory");
            let received = Received::start(
                receiver.certificate().as_bytes(),
                receiver.key().expose_secret().as_bytes(),
                project.root.as_bytes(),
            );
            let to = format!("https://localhost:{}", received.address().port());
            let context = context_keyed(temporary.path(), &project, &to, key);
            let (mut shipper, _) =
                shipper(&context, &mut Vec::new(), unchecked()).expect("a shipper");
            let outcome = shipper.receiver.sent(&body, 0);
            if taken {
                assert_eq!(outcome, Outcome::Taken { refused: None });
                assert_eq!(
                    received.bodies(crate::settings::LOGS),
                    [(200, body.clone())]
                );
                // Sent coded as the shipper codes every request.
                assert_eq!(
                    received.codings(crate::settings::LOGS),
                    [Some(atomos_http::coding::Coding::Zstd)]
                );
            } else {
                let Outcome::Later { after: None, why } = outcome else {
                    panic!("taken by a receiver another authority certified: {outcome:?}");
                };
                assert!(why.contains("certificate verify failed"), "{why}");
                assert_eq!(
                    received.bodies(crate::settings::LOGS),
                    Vec::<(u16, Vec<u8>)>::new()
                );
            }
        }
    }

    /// Set in the process a measured round runs alone in, to the kind of
    /// fields it is measured over.
    const MEASURED: &str = "ATOMOS_NODE_MEASURED_ROUND";

    /// The kinds of fields a round is measured over: as large as a field
    /// is read, as small as one is -- in a compact file, and in a wide one,
    /// whose data objects' headers are smaller -- and unpacked to as large.
    const MEASURED_KINDS: [&str; 4] = ["large", "small", "small-wide", "unpacked"];

    /// What is left below [`BUDGET`] by the oldest entry of a measured round,
    /// for its object and its fields' headers.
    const BELOW_BUDGET: u64 = 1 << 20;

    /// A payload `F=` and as many bytes after it as make it `size`.
    fn sized(size: u64) -> Vec<u8> {
        let mut payload = b"F=".to_vec();
        payload.resize(usize::try_from(size).expect("a size"), b'f');
        payload
    }

    /// The items of an entry whose fields, of `kind`, take every byte of
    /// `fields` as the reader charges them, each item `share` of it
    /// besides, none unread: appended to `bytes`, the archived file -- or
    /// the wide one, for the small fields.
    fn charged_to(bytes: &mut Vec<u8>, kind: &str, (fields, share): (u64, u64)) -> Vec<u64> {
        use crate::journal::tests::forging::{appended, data};
        // The data objects of the archived file, which is compact: their
        // payload after 72 bytes.
        let (each, object) = match kind {
            // Fields of LARGEST, each one's header read before the selection.
            "large" => (
                LARGEST + OBJECT_HEADER,
                data(bytes, 0, &sized(LARGEST - 72)),
            ),
            "small" | "small-wide" => {
                let tiny = data(bytes, 0, b"F=1");
                (tiny.len() as u64, tiny)
            }
            // Fields unpacked to LARGEST, each one's object and what it
            // unpacks to read to SMALL before the selection, and whole after
            // it.
            _ => {
                let packed = atomos_archive_encoder::zstd_frame(
                    atomos_archive_methods::Zstd(0),
                    &sized(LARGEST),
                )
                .expect("compressed");
                let packed = data(bytes, ZSTD, &packed);
                (SMALL + packed.len() as u64 + LARGEST, packed)
            }
        };
        // Each item taking `share` of `fields` besides: its place in the
        // entry's object, where that counts.
        let whole = fields / (each + share);
        let at = appended(bytes, &object);
        let mut items = vec![at; usize::try_from(whole).expect("a count")];
        let last = fields - whole * (each + share);
        if last >= 72 + OBJECT_HEADER + 2 + share {
            // The rest a plain field, its header read before the selection.
            let rest = data(bytes, 0, &sized(last - share - OBJECT_HEADER - 72));
            items.push(appended(bytes, &rest));
        }
        items
    }

    /// A journal of two files whose first entries make a round at its
    /// largest, of fields of `kind`: the oldest entry's fields just within
    /// [`BUDGET`], the next one's every byte of [`ENTRY_LARGEST`], none unread,
    /// so that it is shipped and the round holds both.
    fn largest_round(kind: &str) -> (tempfile::TempDir, tempfile::TempDir) {
        let journal = tempfile::tempdir().expect("a directory");
        let wide = kind == "small-wide";
        // The oldest entry's object counts toward BUDGET with its fields:
        // each item four bytes of it in a compact file, sixteen in a wide
        // one. ENTRY_LARGEST bounds the next one's fields alone.
        let item = if wide { 16 } else { 4 };
        for (file, fields) in [
            (0u8, (BUDGET - BELOW_BUDGET, item)),
            (1, (ENTRY_LARGEST, 0)),
        ] {
            let mut bytes = if wide { WIDE } else { ARCHIVED }.to_vec();
            // Identities in the order the entries are to be read in: both
            // first entries were received at the same moment.
            bytes[24] = file;
            let items = charged_to(&mut bytes, kind, fields);
            crate::journal::tests::forging::naming(&mut bytes, &items);
            std::fs::write(journal.path().join(format!("system@{file}.journal")), bytes)
                .expect("written");
        }
        (journal, tempfile::tempdir().expect("a directory"))
    }

    /// The most this process held at once, in bytes: its resident memory's
    /// peak, as the kernel counts it (`VmHWM`, proc(5)).
    fn peak() -> u64 {
        let status = std::fs::read_to_string("/proc/self/status").expect("its status");
        let kibibytes = status
            .lines()
            .find_map(|line| line.strip_prefix("VmHWM:"))
            .and_then(|value| value.trim().strip_suffix("kB"))
            .and_then(|value| value.trim().parse::<u64>().ok())
            .expect("its peak");
        kibibytes << 10
    }

    #[test]
    #[expect(
        clippy::disallowed_macros,
        reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
    )]
    fn a_round_at_its_largest_holds_less_than_the_unit_s_ceiling() {
        // Budget (class B), the oracle the unit's ceiling, MEMORY: one
        // round over the largest entries the reader takes -- the oldest
        // just within BUDGET, the next every byte of ENTRY_LARGEST -- of
        // fields as large as one is read, as small as one is, and unpacked,
        // each in a process of its own, whose peak is the round's and the
        // program's.
        let name = "program::tests::a_round_at_its_largest_holds_less_than_the_unit_s_ceiling";
        let Some(kind) = std::env::var_os(MEASURED) else {
            apart(name, &MEASURED_KINDS);
            return;
        };
        let kind = kind.to_string_lossy();
        let (journal, state) = largest_round(&kind);
        let (mut shipper, _) = shipping(journal.path(), state.path(), Vec::new());
        let before = peak();
        let (came, _) = round(&mut shipper);
        let held = peak();
        // Both entries read and shipped, and their request too large to
        // send whole: halved, for the next round.
        assert_eq!(came, Round::Again);
        assert_eq!(shipper.most, 1);
        eprintln!(
            "a round at its largest, {kind} fields: {} MiB at its peak, {} MiB before it; the \
             ceiling {} MiB",
            held >> 20,
            before >> 20,
            MEMORY >> 20
        );
        assert!(held < MEMORY, "{kind}: {held} bytes at the peak");
    }

    /// The test `name` run again in a process of its own for each of
    /// `kinds`, told which by [`MEASURED`], so that each one's peak is its
    /// own: each passed, and what it said shown.
    #[expect(
        clippy::disallowed_macros,
        reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
    )]
    fn apart(name: &str, kinds: &[&str]) {
        for kind in kinds {
            let ran = atomos_testkit::run::Run::new(std::env::current_exe().expect("a test"))
                .args(["--exact", name, "--test-threads=1", "--nocapture"])
                .env(MEASURED, kind)
                .timeout(atomos_testkit::timeout::Timeout::Start)
                .output()
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let said = String::from_utf8_lossy(&ran.stderr);
            assert!(
                ran.status.success() && String::from_utf8_lossy(&ran.stdout).contains("1 passed"),
                "{kind}: {said}{}",
                String::from_utf8_lossy(&ran.stdout)
            );
            eprintln!("{}", said.trim_end());
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_macros,
        reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
    )]
    fn a_request_at_its_largest_coded_holds_less_than_coded_counts() {
        // Budget (class B), the oracle CODED: a request of LARGEST_REQUEST
        // bytes of noise, which no coding makes smaller, sent through the
        // receiver over HTTPS in each coding the shipper codes in -- coded
        // whole before the connection, which nothing answers -- each in a
        // process of its own, its peak before the sending and after it.
        let name = "program::tests::a_request_at_its_largest_coded_holds_less_than_coded_counts";
        let Some(word) = std::env::var_os(MEASURED) else {
            apart(name, &["zstd", "gzip"]);
            return;
        };
        let coding = atomos_http::coding::Coding::ALL
            .into_iter()
            .find(|coding| std::ffi::OsStr::new(coding.word()) == word)
            .expect("a coding");
        // The workspace's one seeded stream, SplitMix64, whose every byte is
        // as good as random.
        let mut stream = atomos_syscall_process::random::Seeded::new(0);
        let noise: Vec<u8> = (0..LARGEST_REQUEST)
            .map(|_| stream.draw().to_le_bytes()[7])
            .collect();
        let url = "https://127.0.0.1:1/v1/logs";
        let mut https = Https {
            client: atomos_https::Client::new(atomos_http_agent::policy::NODE, unchecked())
                .reaching(url),
            url: url.to_owned(),
            coding,
        };
        let before = peak();
        let outcome = https.sent(&noise, 0);
        let held = peak() - before;
        assert!(matches!(outcome, Outcome::Later { .. }), "{outcome:?}");
        eprintln!(
            "a request of {} MiB coded {coding}: {} KiB held beside it; CODED {} MiB",
            LARGEST_REQUEST >> 20,
            held >> 10,
            CODED >> 20
        );
        assert!(held < CODED, "{coding}: {held} bytes held");
    }

    #[test]
    fn the_https_receiver_sends_where_it_is_told() {
        let url = "https://127.0.0.1:1/v1/logs";
        let https = Https {
            client: atomos_https::Client::new(atomos_http_agent::policy::NODE, unchecked())
                .reaching(url),
            url: url.to_owned(),
            coding: atomos_http::coding::Coding::Zstd,
        };
        let mut https = https;
        assert!(matches!(
            https.sent(b"", 0),
            Outcome::Later { after: None, .. }
        ));
    }
}
