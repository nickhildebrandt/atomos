// SPDX-License-Identifier: Apache-2.0

//! The machine's revocation source (decision 0415 items 4 to 7): the one a
//! program makes in its `main` and hands every TLS constructor that
//! verifies a peer, as `atomos_cryptography::tls::revocation::Checked::By`
//! -- the cryptography crate holds the check, this module the parts it
//! asks (the coordinator's ruling of 2026-12-30, which turned the edge
//! between the two crates round).
//!
//! **Where the parts come from.** The machine's list and the register's
//! table lie each in a directory of its own, written, synced and renamed
//! into place by its one writer alone, so that neither writer can put the
//! other's part in place: the list in [`crate::list::DIRECTORY`] by the
//! fetcher (04-revocationfetch), the table in
//! [`crate::standing::DIRECTORY`] by the register's answers
//! (47-registeranswer), each read in its own directory alone (the
//! coordinator's ruling of 2026-12-29 23:52). The image's list
//! ([`crate::list::FLOOR`]) is the floor, read once at the start, as it
//! cannot change while the machine runs; no list older than the one taken
//! -- the floor's, or the machine's -- is taken, so that nothing rolls the
//! check back. The project's root, which tells a chain to it apart, is a
//! part too, read again at each change of it.
//!
//! **How a new part is taken.** The parts are read when the source is
//! made, in the program's `main`, and again at each event of their
//! directories (inotify(7), one instance watching every directory) --
//! never inside a handshake: a list of Mozilla's size takes about 21 ms to
//! read (measured 2026-12-30, foldtrainb11's hand-over). A program without
//! an event loop of its own has the reading done on a thread of the
//! source's ([`Machine::open`]), which waits on the events and nothing
//! else; a program with a loop takes the events as a source of its loop
//! and renews the parts from it ([`Machine::open_in_loop`], [`Renewal`]).
//! A renewal reads at most K events into one fixed buffer: where the
//! kernel lost events, or more than K may wait, every part is read anew --
//! never "nothing changed" where a change may be unread. Only a regular
//! file is read, opened without waiting. A part that does not read, or is
//! removed, keeps the last that did, and the refusal is kept to be said
//! ([`Machine::unread`]); a directory not there yet is waited for through
//! the directory above it.
//!
//! **What a judgement costs.** What was read is published whole -- the
//! list's file, kept open, with OneCRL's tables and where each filter's
//! parts lie; the standing as followed from table to table; the roots --
//! and a judgement takes it under a lock held for the copy of one pointer,
//! never while a part is read. For a chain of the public web it searches
//! OneCRL's tables by halves, in memory, for each certificate, and asks the
//! CRLite filters by the leaf's moments: a filter that covers none of them
//! is answered from its coverage, in memory; one that covers a moment is
//! asked where it lies, a few bytes a read by position from the page cache
//! every program shares -- the issuer's block found in one table of the
//! issuers all filters name, kept in memory, then the block's fields in one
//! read, one window of each column the block is asked in, and the
//! exceptions whose length is the serial's. For a chain to the project's
//! root or a key, one search by halves of the table for each key. It reads
//! no whole file, holds no copy of the filters, and allocates nothing. Its
//! reads are bounded by the filters, the block's rank and its exceptions:
//! for each filter one of the fields, one a column and one an exception --
//! on Mozilla's channel of 2026-12-30 (57 filters, ranks at most 28, the
//! full filter's exceptions at most 25) at most some 1,800 reads, and in
//! 2,000 questions of that list 59 reads and 2.9 KB a question at the
//! median, 202 at most, 0.09 ms at the median and 0.44 ms at most warm,
//! against 21.6 ms for a list read again in the handshake. A program's
//! resident memory grew by 4.2 MiB at the opening, the allocator's keep of
//! the opening's per-filter tables counted, against 18.8 MiB for a copy of
//! the list.
//!
//! **One standing.** Every client and server of a process shares the one
//! source, so that one standing is followed from table to table
//! ([`crate::standing::Standing::follow`]): what a table carried in by hand
//! takes away acts at once, what it grants waits. A program makes it once
//! ([`Unopened::Twice`]).
//!
//! **A list missing or late** refuses nothing for its absence or its age:
//! a chain of the public web is taken, its verdict said not known or late
//! on the connection, so that the machine is never cut off from the server
//! it would fetch a newer list from; what a late list lists stays revoked.
//! The source tells it once -- [`Event::ListMissing`],
//! [`Event::ListLate`] -- at its program's first judgement that rests on
//! it, and [`Event::ListCurrent`] when it judges by a current list again.
//!
//! **What it tells** is handed to the program as a value, an [`Event`],
//! and the program says it: the product in its journal, with the way out
//! (`atomos-revocation`'s `journaled`), the build program as its own
//! output. The source links no journal, so that the build program judges a
//! certificate as the product does and links none (D-20270102-1014); the
//! text of each is the event's alone.
//!
//! **A server's own chain** is judged by the same function as a peer's
//! ([`Machine::presented`]): followed at the server's load and at each
//! change of the parts ([`OwnChain`]), each change of how it stands said
//! once, and the server serving on -- its clients refuse it by themselves
//! (the coordinator's ruling of 2026-12-29 19:15).

mod reader;

use std::fmt;
use std::os::fd::BorrowedFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use atomos_cryptography::tls::revocation::{
    Description, Digest, Judgement, Late, Moment, Reason, Revocation, Roots, Source, Verdict,
};
use atomos_syscall::event::{PollFd, PollFlags, poll};

use self::reader::Reader;
use crate::standing::Standing;
use crate::{Anchor, Chain};

/// Where the parts are read from: two directories, each written by its one
/// writer alone, so that neither writer can put the other's part in place
/// (the coordinator's ruling of 2026-12-29 23:52).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Place {
    /// The list's directory, the fetcher's, whose events are watched: its
    /// list alone is read there.
    pub(crate) lists: PathBuf,
    /// The table's directory, the register's writer's, whose events are
    /// watched: its table alone is read there.
    pub(crate) standing: PathBuf,
    /// The image's list, the floor.
    pub(crate) floor: PathBuf,
    /// The project's root, which tells a chain to it from one of the public
    /// web's, read again at each change of it; none where a test's world
    /// gives its roots once.
    pub(crate) root: Option<PathBuf>,
}

impl Place {
    /// The machine's: [`crate::list::DIRECTORY`],
    /// [`crate::standing::DIRECTORY`], [`crate::list::FLOOR`] and the
    /// project's root where Debian's `ca-certificates` takes a local one
    /// from (`atomos_cryptography::tls::trust::PROJECT_ROOT`).
    fn machine() -> Self {
        Self {
            lists: PathBuf::from(crate::list::DIRECTORY),
            standing: PathBuf::from(crate::standing::DIRECTORY),
            floor: PathBuf::from(crate::list::FLOOR),
            root: Some(PathBuf::from(atomos_cryptography::tls::trust::PROJECT_ROOT)),
        }
    }
}

/// A part that did not read: kept to be said, while the last that read
/// answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unread {
    /// The file, or the directory.
    pub path: PathBuf,
    /// Why, as the reader or the system said it.
    pub why: String,
}

impl fmt::Display for Unread {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.path.display(), self.why)
    }
}

/// The parts as published for the judgements: what one renewal read.
#[derive(Debug, Clone, Default)]
pub(crate) struct View {
    /// The list: the image's floor, or a newer one of the machine's.
    pub(crate) list: Option<Arc<reader::Listed>>,
    /// The standing, as followed up to this renewal.
    pub(crate) standing: Option<Arc<Standing>>,
    /// The project's roots.
    pub(crate) roots: Arc<Roots>,
    /// The organisations' roots the project trusts.
    pub(crate) organisation: Arc<Roots>,
}

impl View {
    /// The root a chain ends at, by its key digest `root`.
    fn anchor(&self, root: &Digest) -> Anchor {
        if self.roots.holds(root) {
            Anchor::Project
        } else if self.organisation.holds(root) {
            Anchor::Organisation
        } else {
            Anchor::Public
        }
    }

    /// The standing's clock, where it is late at `now`.
    fn stale(&self, now: Moment) -> Option<Late> {
        self.standing
            .as_deref()
            .filter(|standing| standing.stale(now))
            .map(|standing| Late::Standing {
                as_of: standing.moment(),
            })
    }

    /// `chain` judged at `now`: the one function every path judges a peer
    /// by. A list whose file is no longer the one read -- cut short or
    /// written over in place since -- answers not known, as no list does,
    /// but for what OneCRL's tables, held in memory, list
    /// ([`reader::Opened::intact`]). And whether the list was so found
    /// unreadable where it lies.
    fn judged(&self, chain: &Chain<'_>, now: Moment) -> (Judgement, bool) {
        let anchor = chain.anchor;
        let list = self.list.as_deref();
        let late = match anchor {
            Anchor::Public => list.filter(|list| list.late(now)).map(|list| Late::List {
                as_of: list.crlite_moment(),
            }),
            Anchor::Project => self.stale(now),
            Anchor::Organisation => None,
        };
        let verdict = crate::judge(list, self.standing.as_deref(), chain);
        let changed = anchor == Anchor::Public && list.is_some_and(|list| !list.place().intact());
        let unreadable = changed
            || matches!(
                verdict,
                Verdict::Unknown {
                    reason: Reason::Unreadable
                }
            );
        let verdict = match verdict {
            Verdict::Revoked {
                source: Source::OneCrl,
                ..
            } => verdict,
            _ if changed => Verdict::Unknown {
                reason: Reason::Unreadable,
            },
            verdict => verdict,
        };
        (Judgement { verdict, late }, unreadable)
    }

    /// The subject whose key is `key` judged by the register's standing at
    /// `now`.
    fn standing_of(&self, key: &Digest, now: Moment) -> Judgement {
        Judgement {
            verdict: self.standing.as_deref().map_or(
                Verdict::Unknown {
                    reason: Reason::NoList,
                },
                |standing| standing.judge([key]),
            ),
            late: self.stale(now),
        }
    }
}

/// How the list was last told, by its value in [`Machine::said`].
const SAID_CURRENT: u8 = 0;
/// The list said missing.
const SAID_MISSING: u8 = 1;
/// The list said late.
const SAID_LATE: u8 = 2;
/// The list said unreadable where it lies.
const SAID_UNREADABLE: u8 = 3;

/// Whether a source was made in this process: the one standing a process
/// follows ([`Unopened::Twice`]).
static OPENED: AtomicBool = AtomicBool::new(false);

/// Why no source was made.
#[derive(Debug, thiserror::Error)]
pub enum Unopened {
    /// The process made one before: every client and server of a process
    /// judges by the one source, so that one standing is followed.
    #[error("the machine's revocation source is made once a program, and was made before")]
    Twice,
    /// The thread that renews the parts could not be started.
    #[error("the thread that renews the revocation list could not be started")]
    Thread(#[source] std::io::Error),
}

/// The reader of the parts ended -- its wait failed, or the kernel gave it
/// nothing to wait on --, so that no change of them will be told.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the revocation list's reader ended: {why}")]
pub struct Ended {
    /// Why.
    pub why: String,
}

/// What the source tells its program, handed to it as a value for it to
/// say (D-20270102-1014): each change of how the list stands at a
/// judgement of the public web, once; a part that did not read; the
/// reader's end. Its text is its [`fmt::Display`], the one copy of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// No list: a chain of the public web is taken, its revocation not
    /// known.
    ListMissing,
    /// The list of this moment could not be read where it lies, or changed
    /// in place since it was read: a chain of the public web is taken, its
    /// revocation not known.
    ListUnreadable(Moment),
    /// The list of this moment is late: still used, and revocations since
    /// it not known.
    ListLate(Moment),
    /// The list of this moment is current, after it was told missing,
    /// unreadable or late.
    ListCurrent(Moment),
    /// A part did not read, and the part read before it answers.
    PartUnread(Unread),
    /// The reader ended, so that no change of the parts will be told.
    Ended(Ended),
}

impl fmt::Display for Event {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ListMissing => formatter.write_str(
                "no revocation list: certificates of the public web are taken, their \
                 revocation not known",
            ),
            Self::ListUnreadable(moment) => write!(
                formatter,
                "the revocation list of {} (milliseconds since 1970) could not be read where it \
                 lies, or changed in place since it was read: certificates of the public web \
                 are taken, their revocation not known",
                moment.0
            ),
            Self::ListLate(moment) => write!(
                formatter,
                "the revocation list of {} (milliseconds since 1970) is late: it is still used, \
                 and revocations since it are not known",
                moment.0
            ),
            Self::ListCurrent(moment) => write!(
                formatter,
                "the revocation list of {} (milliseconds since 1970) is current",
                moment.0
            ),
            Self::PartUnread(part) => write!(formatter, "{part}: the part read before it answers"),
            Self::Ended(ended) => write!(formatter, "{ended}"),
        }
    }
}

/// Where the source hands what it tells: the program's, which says it.
type Teller = Box<dyn FnMut(Event) + Send>;

/// What the renewals have published so far: how many, and whether the
/// reader ended.
#[derive(Debug, Default)]
struct Renewed {
    /// How many renewals were published.
    count: u64,
    /// Why the reader ended, where it did.
    ended: Option<Ended>,
}

/// The machine's revocation source: the parts its renewals publish, asked
/// by every judgement of the program's, and what of them did not read.
pub struct Machine {
    /// The parts as last published.
    view: Mutex<Arc<View>>,
    /// What did not read, as last published.
    unread: Mutex<Vec<Unread>>,
    /// The renewals published, which a waiter is woken by.
    renewed: (Mutex<Renewed>, Condvar),
    /// How the list was last said ([`SAID_CURRENT`], [`SAID_MISSING`],
    /// [`SAID_LATE`], [`SAID_UNREADABLE`]).
    said: AtomicU8,
    /// Where what it tells is handed: the program's, which says it.
    told: Mutex<Teller>,
}

impl fmt::Debug for Machine {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Machine")
            .field("unread", &self.unread())
            .finish_non_exhaustive()
    }
}

impl Machine {
    /// The machine's source for a program without an event loop of its
    /// own, made once in its `main`: the parts read now, and renewed on a
    /// thread of its own that waits on their directories' events and on
    /// nothing else. The thread makes the process one of two: a step that
    /// needs it alone -- unshare(2) of a user namespace, which refuses a
    /// process of more threads (`EINVAL`), or the taking of systemd's
    /// descriptors -- comes first, or the program takes the loop form
    /// ([`Machine::open_in_loop`]), which starts none. What it tells is
    /// handed to `tell`, which says it ([`Event`]).
    ///
    /// # Errors
    ///
    /// [`Unopened::Twice`] where the program made one before;
    /// [`Unopened::Thread`] where its thread could not be started.
    pub fn open(tell: impl FnMut(Event) + Send + 'static) -> Result<Arc<Self>, Unopened> {
        let (machine, renewal) = Self::open_in_loop(tell)?;
        let spawned = std::thread::Builder::new().name("revocation".to_owned());
        spawned
            .spawn(move || renewal.renewing())
            .map_err(Unopened::Thread)?;
        Ok(machine)
    }

    /// The machine's source for a program with an event loop, made once in
    /// its `main`: the parts read now, and the [`Renewal`] its loop takes as
    /// a source, renewing the parts at each event of their directories.
    /// What it tells is handed to `tell`, which says it ([`Event`]).
    ///
    /// # Errors
    ///
    /// [`Unopened::Twice`] where the program made one before.
    pub fn open_in_loop(
        tell: impl FnMut(Event) + Send + 'static,
    ) -> Result<(Arc<Self>, Renewal), Unopened> {
        // Ordering: AcqRel -- one swap of the flag decides the one caller that
        // opens the source; it publishes no other data.
        if OPENED.swap(true, Ordering::AcqRel) {
            return Err(Unopened::Twice);
        }
        let reader = Reader::new(Place::machine(), Roots::default());
        let machine = Arc::new(Self::over(&reader, Box::new(tell)));
        let renewal = Renewal {
            reader,
            machine: Arc::clone(&machine),
        };
        Ok((machine, renewal))
    }

    /// The source publishing what `reader` read, handing what it tells to
    /// `told`.
    fn over(reader: &Reader, told: Teller) -> Self {
        Self {
            view: Mutex::new(Arc::new(reader.view())),
            unread: Mutex::new(reader.unread().to_vec()),
            renewed: (Mutex::default(), Condvar::new()),
            said: AtomicU8::new(SAID_CURRENT),
            told: Mutex::new(told),
        }
    }

    /// What `reader` read published: every judgement from now on takes it,
    /// and every waiter is woken.
    fn publish(&self, reader: &Reader) {
        *lock(&self.view) = Arc::new(reader.view());
        let unread = reader.unread().to_vec();
        let before = std::mem::replace(&mut *lock(&self.unread), unread.clone());
        for part in unread.iter().filter(|part| !before.contains(part)) {
            self.tell(Event::PartUnread(part.clone()));
        }
        let (renewed, woken) = &self.renewed;
        lock(renewed).count += 1;
        woken.notify_all();
    }

    /// The reader's end published: every waiter is woken and told.
    fn end(&self, ended: Ended) {
        self.tell(Event::Ended(ended.clone()));
        let (renewed, woken) = &self.renewed;
        lock(renewed).ended = Some(ended);
        woken.notify_all();
    }

    /// The parts as last published: one pointer copied under the lock.
    fn view(&self) -> Arc<View> {
        Arc::clone(&lock(&self.view))
    }

    /// The refusals of the parts that did not read, the newest of each
    /// file, as last renewed: what a program says while the last part that
    /// read answers.
    #[must_use]
    pub fn unread(&self) -> Vec<Unread> {
        lock(&self.unread).clone()
    }

    /// The list's moment, where the source holds one, and whether it is
    /// late at `now`.
    #[must_use]
    pub fn list(&self, now: SystemTime) -> Option<(Moment, bool)> {
        let view = self.view();
        let list = view.list.as_ref()?;
        Some((list.crlite_moment(), list.late(Moment::at(now))))
    }

    /// How many renewals were published: what [`Machine::changed_since`]
    /// is handed.
    #[must_use]
    pub fn renewals(&self) -> u64 {
        lock(&self.renewed.0).count
    }

    /// Waits until a renewal after the `seen`th is published -- what a
    /// program that holds connections open waits for, to judge each again
    /// ([`atomos_cryptography::tls::Stream::judged_again`]) and close those
    /// no longer standing (decision 0379 item 6) --: how many there are
    /// now.
    ///
    /// # Errors
    ///
    /// [`Ended`] where the reader ended, so that none will come.
    pub fn changed_since(&self, seen: u64) -> Result<u64, Ended> {
        let (renewed, woken) = &self.renewed;
        let mut renewed = lock(renewed);
        loop {
            if renewed.count > seen {
                return Ok(renewed.count);
            }
            if let Some(ended) = &renewed.ended {
                return Err(ended.clone());
            }
            renewed = woken.wait(renewed).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// The chain a server presents, `pem` -- its own certificate first,
    /// then those above it -- judged by the one function, as a peer's
    /// handshake judges it: what a server asks of its own chain at its load
    /// and at each change of the parts ([`OwnChain`]; decision 0415 item 5,
    /// the coordinator's ruling of 2026-12-29 19:15). A chain the project's
    /// root issued is completed by that root, as a peer's verification
    /// finds it; any other is told by the last certificate it holds.
    ///
    /// # Errors
    ///
    /// `Unmade` where `pem` holds no certificate, or OpenSSL cannot read or
    /// describe one.
    pub fn presented(&self, pem: &[u8]) -> Result<Judgement, atomos_cryptography::tls::Error> {
        let view = self.view();
        let described = Description::presented(pem, &view.roots)?;
        Ok(self.judged(&view, &described, SystemTime::now()))
    }

    /// `chain` judged by `view` at `now`, its root told by `view`
    /// ([`Machine::described`]).
    fn judged(&self, view: &View, chain: &Description, now: SystemTime) -> Judgement {
        let anchor = view.anchor(chain.root());
        self.described(view, &Chain::described(anchor, chain), now)
    }

    /// `chain`, as its description and its root make it, judged by `view`
    /// at `now`, and the list said where a chain of the public web is
    /// judged by a list missing, unreadable or late.
    fn described(&self, view: &View, chain: &Chain<'_>, now: SystemTime) -> Judgement {
        let now = Moment::at(now);
        let (judgement, unreadable) = view.judged(chain, now);
        if chain.anchor == Anchor::Public {
            self.say_list(view.list.as_deref(), unreadable, now);
        }
        judgement
    }

    /// How `list` stands at `now` said once, where that changed since it
    /// was last said: missing, unreadable where it lies -- a judgement by
    /// it found so --, late, or current again after any of them.
    fn say_list(&self, list: Option<&reader::Listed>, unreadable: bool, now: Moment) {
        let state = match list {
            Some(_) if unreadable => SAID_UNREADABLE,
            None => SAID_MISSING,
            Some(list) if list.late(now) => SAID_LATE,
            Some(_) => SAID_CURRENT,
        };
        // Told apart before anything is made, so that a judgement whose
        // list stands as it was last said allocates nothing.
        // Ordering: AcqRel -- the swap alone decides which judgement says a
        // change of the list's state; no other data rides on it.
        if self.said.swap(state, Ordering::AcqRel) == state {
            return;
        }
        self.tell(match list {
            Some(list) if unreadable => Event::ListUnreadable(list.crlite_moment()),
            None => Event::ListMissing,
            Some(list) if list.late(now) => Event::ListLate(list.crlite_moment()),
            Some(list) => Event::ListCurrent(list.crlite_moment()),
        });
    }

    /// `event` handed to the program, which says it.
    fn tell(&self, event: Event) {
        let mut told = lock(&self.told);
        (*told)(event);
    }
}

impl Revocation for Machine {
    /// `chain` judged by the parts as last published. Its bound: one
    /// pointer copied under a lock no reading holds, then the query in
    /// place -- for the public web two searches by halves for each
    /// certificate, one query of each filter by a few reads by position
    /// and one `fstat(2)` of the list's file, for the project's chains one
    /// search by halves for each key --; no file read whole, no allocation.
    fn judge(&self, chain: &Description, now: SystemTime) -> Judgement {
        self.judged(&self.view(), chain, now)
    }

    /// The subject whose key is `key` judged by the register's standing as
    /// last published, as [`Revocation::judge`] judges a chain to the
    /// project's root: one search by halves of the table.
    fn standing_of(&self, key: &Digest, now: SystemTime) -> Judgement {
        self.view().standing_of(key, Moment::at(now))
    }
}

/// The parts' renewal for a program with an event loop: its loop waits on
/// [`Renewal::events`] becoming readable, and calls [`Renewal::renew`].
#[derive(Debug)]
pub struct Renewal {
    /// The parts and their directories' events.
    reader: Reader,
    /// The source it publishes to.
    machine: Arc<Machine>,
}

impl Renewal {
    /// The descriptor that becomes readable at each change of the parts'
    /// directories, for the loop to wait on; none where the kernel gave no
    /// inotify instance, which [`Machine::unread`] says.
    #[must_use]
    pub fn events(&self) -> Option<BorrowedFd<'_>> {
        self.reader.events()
    }

    /// The parts renewed by what their directories told, and published:
    /// what the loop calls once the events are readable. It waits for
    /// nothing; a list read anew takes the loop's turn for as long as its
    /// reading takes.
    pub fn renew(&mut self) {
        self.reader.renewed();
        self.machine.publish(&self.reader);
    }

    /// Renewed at each event of the directories, on the source's own
    /// thread ([`Machine::open`]), until its wait fails or there is nothing
    /// to wait on: then that is published as the reader's end.
    #[expect(
        clippy::disallowed_methods,
        reason = "a wait of its own over poll(2), standing when the row came, granted by 2027-03-26; no brief moves it yet, which is the coordinator's to name (ci/owners.tsv, decision 0149)"
    )]
    fn renewing(mut self) {
        let ended = loop {
            let Some(events) = self.reader.events() else {
                break "the kernel gave no inotify instance to wait on".to_owned();
            };
            let waited = poll(&mut [PollFd::new(&events, PollFlags::IN)], None);
            match ended_by(waited) {
                Some(why) => break why,
                None => self.renew(),
            }
        };
        self.machine.end(Ended { why: ended });
    }
}

/// Why a wait on the directories' events that answered `waited` ends the
/// renewing: none where it was told of events, or interrupted by a signal,
/// so that the parts are renewed -- a renewal that finds nothing waits for
/// nothing.
fn ended_by(waited: Result<usize, atomos_syscall_process::Errno>) -> Option<String> {
    match waited {
        Ok(_) | Err(atomos_syscall_process::Errno::INTR) => None,
        Err(errno) => Some(format!("its wait failed: {}", atomos_error::said(&errno))),
    }
}

/// How a server's own chain stands, as it was last judged: what a
/// server says of each change by a message of its own, so that the
/// machine's status raises an alert at one and clears it at the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Own {
    /// Not revoked, or not known to be.
    Standing,
    /// Revoked.
    Revoked,
    /// Not to be asked of the list at all.
    Unjudged,
}

/// A server's own chain (decision 0415 item 5, the coordinator's ruling of
/// 2026-12-29 19:15): judged by [`Machine::presented`] at the server's
/// load and at each renewal of the parts, and said once at each change of
/// how it stands. A server goes on serving while it says so -- refusing
/// would take its service from every client at once --; its clients refuse
/// a revoked certificate by themselves.
#[derive(Debug)]
pub struct OwnChain {
    /// The source it is judged by.
    machine: Arc<Machine>,
    /// The chain, as the server presents it.
    pem: Vec<u8>,
    /// The server's certificate, by its subject's name.
    subject: String,
    /// The renewals seen.
    seen: u64,
    /// How it stood when last judged; none before the first judgement.
    last: Option<Own>,
}

impl OwnChain {
    /// The chain `pem` -- the server's own certificate first -- judged by
    /// `machine`.
    ///
    /// # Errors
    ///
    /// What the cryptography crate refused where `pem` holds no
    /// certificate it reads.
    pub fn of(machine: Arc<Machine>, pem: &[u8]) -> Result<Self, atomos_cryptography::Refused> {
        let certificate = atomos_cryptography::certificate::Certificate::read_pem(pem)?;
        let subject = certificate
            .subject_common_name()
            .unwrap_or_else(|| certificate.subject_text());
        Ok(Self {
            seen: machine.renewals(),
            machine,
            pem: pem.to_vec(),
            subject,
            last: None,
        })
    }

    /// The chain judged again: how it stands now and what is to be said,
    /// where that changed since it was last judged -- revoked, standing
    /// again, or not to be asked of the list -- and nothing where it did
    /// not; at the first judgement, nothing where it stands.
    pub fn judged(&mut self) -> Option<(Own, String)> {
        let subject = &self.subject;
        let (now, said) = match self.machine.presented(&self.pem) {
            Ok(Judgement {
                verdict: Verdict::Revoked { source, as_of },
                ..
            }) => (
                Own::Revoked,
                format!(
                    "the server's own certificate of {subject} is revoked, as {} said, as of {} \
                     (milliseconds since 1970): it is still served, and its clients refuse it",
                    source.said(),
                    as_of.0
                ),
            ),
            Ok(_) => (
                Own::Standing,
                format!(
                    "the server's own certificate of {subject} stands again: not revoked, or not \
                     known to be"
                ),
            ),
            Err(error) => (
                Own::Unjudged,
                format!(
                    "the server's own certificate of {subject} could not be asked of the \
                     revocation list: {}",
                    atomos_error::said(&error)
                ),
            ),
        };
        let before = self.last.replace(now);
        (before != Some(now) && (before.is_some() || now != Own::Standing)).then_some((now, said))
    }

    /// Waits until the parts are renewed after the last it saw.
    ///
    /// # Errors
    ///
    /// [`Ended`] where the source's reader ended, so that no renewal will
    /// come.
    pub fn wait(&mut self) -> Result<(), Ended> {
        self.seen = self.machine.changed_since(self.seen)?;
        Ok(())
    }
}

/// `mutex` locked, whatever a thread that panicked holding it left.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests;
