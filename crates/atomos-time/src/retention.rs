// SPDX-License-Identifier: Apache-2.0

//! The journal kept for `retention.security_evidence` days by the clock as the time
//! service set it (decision 0295): `atomos-time retain-journal`, in place
//! of journald's `MaxRetentionSec=`.
//!
//! ## Why journald's own retention cannot be kept
//!
//! journald judges an archived file's age by the stamp of its oldest
//! entry, and stamps an entry by the clock as it reads at that moment
//! (systemd 257, `journal_directory_vacuum`). A machine whose clock starts
//! wrong -- a dead battery, a clock systemd raised only to the date of its
//! own build -- stamps the boot's first entries wrong until the time
//! service steps the clock, once, before it first sets it (decision 0207).
//! Measured on 2026-12-22, a machine started a year behind: at the first
//! entry after a step of +253 days journald found its file's oldest entry
//! older than `MaxFileSec=`, archived it, and its vacuum removed the
//! archive at once by `MaxRetentionSec=90d` -- the kernel's lines and the
//! boot's first units. Moving the journal to the pool only once the clock
//! is set changes nothing: journald copies each entry with its stamps
//! (`journal_file_copy_entry`).
//!
//! ## What the journal itself says of its stamps
//!
//! journald stamps every entry twice, by the wall clock and by the boot's
//! monotonic clock, which no step moves, and numbers it in its sequence,
//! which goes on from boot to boot. The steerer records in the journal each
//! step it makes and each state of the clock it is told ([`crate::record`]),
//! an entry of the catalogue's message, said by journald's native protocol
//! and read from a field of its own, never from its prose. An entry is a
//! record by three fields journald gives it itself ([`Steerer`]): the
//! steerer's unit, the way it came, and the steerer's account's number. The
//! number journald takes from the socket's own credentials, which the
//! kernel fills with the writer's user, and which only a process with the
//! right to change its user (`CAP_SETUID`) can set otherwise -- where any
//! process may say an entry of the records' messages, or their fields, and
//! the unit is no proof alone (decision 0295, amended 2026-12-26). Root with
//! every right can remove the journal itself: this is no wall against it.
//! Each such record of a boot that changed or set its clock -- a step, or
//! the first state that says it synchronised -- carries the offset between
//! the two clocks from then on, and is itself stamped by the clock as set.
//!
//! - An entry of a boot so recorded, stamped before such a record, is
//!   dated by its monotonic stamp and the offset of the first record after
//!   it: where the clock was stepped between, by the clock as the step set
//!   it; where it was not, by its own wall-clock stamp, as both offsets are
//!   one. Only a suspend between the entry and the record moves the offset
//!   more, and dates the entry later by that suspend. An entry after the
//!   boot's last record is dated by its stamp: the clock was set. The
//!   step's own line is not needed: where journald lost it, the state after
//!   it dates the entries as well.
//! - An entry of a boot no record says was set -- its clock never set while
//!   it ran -- is dated by the first record that follows it in its sequence,
//!   of whichever later boot: it was written before that record, and
//!   nothing tells how long before. Where none follows yet, it is not dated,
//!   and its file waits.
//!
//! Each way, an entry is dated at its moment or later, never earlier: kept
//! longer, never removed early.
//!
//! ## What is removed
//!
//! Every archived file -- journald's archives, and the files it put aside
//! as damaged -- whose newest entry was written more than `retention.security_evidence`
//! days ago by that dating, oldest first: an entry goes once its days have
//! passed and at most its file's span later, which the journal module
//! bounds to a tenth of the days (`MaxFileSec=`). An active file is
//! journald's to archive, which it does only when it writes to it: one of
//! an earlier boot past its days is named ([`Judgement::unarchived`]). A
//! file that cannot be read is never dated by the moment its name says --
//! a stamp of the clock journald had then, perhaps a wrong one, and the
//! cause perhaps passing: a file that could not be opened is kept; one
//! that is damaged is dated only by a bound the time service set, the first
//! of its records in its sequence after the file that followed it, and is
//! kept until one comes. A file not dated waits, and where its stamps, or
//! its name, say its days have passed it is named ([`Judgement::waiting`]),
//! with why. In ordinary running, with no step, every date is the stamp.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use atomos_journal::file::at;
use atomos_journal::identity;
use atomos_journal::reader::{Reader, Source, Stamp};

use crate::record::{self, Record};

/// The unit the steerer's records come from: journald's own field of the
/// unit an entry came from, by which the records are found in a file's hash
/// tables beside their messages' identifiers -- and which is no proof alone
/// ([`Steerer`]).
pub const STEERER_UNIT: &[u8] = b"_SYSTEMD_UNIT=atomos-time-steer.service";

/// The account the steerer runs as, an account of its own, whose number is
/// the one its name leads to on every machine (decision 0295).
pub const STEERER_ACCOUNT: &str = "atomos-time-steer";

/// The number of the steerer's account: the one its name leads to among
/// the service accounts (atomos-config's `accounts::derived`, which the
/// time module's tests hold equal to this), kept by every image and every
/// update (decision 0295, amended 2026-12-26). A record of an older boot was
/// taken by the number of its day; a machine whose accounts give the
/// steerer another judges nothing ([`Steerer::in_passwd`]), as an old
/// record would then count for no one and the files it dates would go by
/// the moment their names say.
pub const STEERER_NUMBER: u32 = 469;

/// The way a record comes: by journald's native protocol
/// (`_TRANSPORT=journal`), the only way the steerer says an entry, which
/// carries the record's datum in a field of its own.
const BY_ITS_SOCKET: &[u8] = b"journal";

/// Whose entries are the clock's records: an entry of [`STEERER_UNIT`], come
/// by journald's native protocol (`_TRANSPORT=journal`), whose user is the
/// steerer's account's number. Each of the three journald gives an entry
/// itself; the number it takes from the socket's credentials (systemd
/// 257.13, journald-context.c:209-213), which the kernel fills with the
/// writer's user and lets only a process that may change its user set
/// otherwise (`CAP_SETUID`, `scm_check_creds`) -- where the unit is taken
/// from a process's control group, which a writer of root's may share or
/// have left (journald-context.c:276-293).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Steerer {
    /// The account's number.
    uid: u32,
}

impl Steerer {
    /// The steerer whose account is numbered `uid`.
    #[must_use]
    pub const fn numbered(uid: u32) -> Self {
        Self { uid }
    }

    /// The steerer as `passwd`, the machine's `/etc/passwd`, numbers its
    /// account ([`STEERER_ACCOUNT`]), read by the one reader of the
    /// database (decision 0290).
    ///
    /// # Errors
    ///
    /// [`Unnumbered::Absent`] where it has no such account, and
    /// [`Unnumbered::Renumbered`] where it gives it a number other than
    /// [`STEERER_NUMBER`].
    pub fn in_passwd(passwd: &str) -> Result<Self, Unnumbered> {
        let id = atomos_accounts::Database::Passwd
            .identities(passwd)
            .find(|identity| identity.name == STEERER_ACCOUNT)
            .ok_or(Unnumbered::Absent)?
            .id;
        if id == STEERER_NUMBER {
            Ok(Self::numbered(id))
        } else {
            Err(Unnumbered::Renumbered(id))
        }
    }

    /// Whether the entry at `entry` of `reader`, one of [`STEERER_UNIT`],
    /// came by journald's native protocol from the steerer's account.
    fn wrote<S: Source>(
        self,
        reader: &Reader<S>,
        entry: u64,
    ) -> Result<bool, atomos_journal::reader::Error> {
        Ok(
            reader.field(entry, "_TRANSPORT")?.as_deref() == Some(BY_ITS_SOCKET)
                && reader.field(entry, "_UID")?.as_deref() == Some(self.uid.to_string().as_bytes()),
        )
    }
}

/// Why a machine's accounts give no steerer to take records by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unnumbered {
    /// No account is named [`STEERER_ACCOUNT`].
    Absent,
    /// The account has this number, not [`STEERER_NUMBER`].
    Renumbered(u32),
}

/// Microseconds in a day, as journald stamps.
pub const DAY: u64 = 86_400_000_000;

/// What journald names a file of the journal: an active one ends so, an
/// archived one too, after its sequence's ID, number and stamp.
const ACTIVE_OR_ARCHIVED: &str = ".journal";

/// And one it put aside as damaged, renamed without closing it, after the
/// moment it did and a random number.
const PUT_ASIDE: &str = ".journal~";

/// The active file every boot's own lines go to, first of all systemd's.
const SYSTEM: &str = "system.journal";

/// A moment a boot's clock was changed or set at, as a record of the
/// steerer's says it: from then on, the clock is the monotonic clock and
/// this offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Change {
    /// The record's monotonic stamp, in microseconds of its boot.
    monotonic: u64,
    /// Its wall-clock stamp less its monotonic one, in microseconds.
    offset: i128,
}

impl Change {
    /// The change the record stamped `at` says.
    fn at(at: &Stamp) -> Self {
        Self {
            monotonic: at.monotonic,
            offset: i128::from(at.realtime) - i128::from(at.monotonic),
        }
    }
}

/// How a boot's clock was first set, as the steerer recorded it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Setting {
    /// The record's stamp, by the clock as set, in microseconds since 1970.
    pub realtime: u64,
    /// The step it was, in nanoseconds; none where the clock was found
    /// right and said synchronised.
    pub stepped: Option<i64>,
}

/// What the journal records of the clocks of its boots.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Clocks {
    /// Each boot's steps, by its ID.
    steps: BTreeMap<[u8; 16], Vec<Change>>,
    /// The first state each boot's clock was said synchronised in.
    settings: BTreeMap<[u8; 16], Change>,
    /// The first record of each boot that set its clock.
    firsts: BTreeMap<[u8; 16], (u64, Setting)>,
    /// Every record that set a clock, by its sequence and its number there:
    /// its stamp, by the clock as set.
    records: BTreeMap<[u8; 16], BTreeMap<u64, u64>>,
}

/// When an entry was written, by the clock as the time service set it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dated {
    /// Its stamp: its boot's clock was set, and not changed after it; or
    /// nothing records the clock, which is then judged as it runs.
    Stamped(u64),
    /// Its stamp moved to its monotonic stamp and the offset its boot's
    /// clock had from the first change or setting after it.
    Moved {
        /// The stamp.
        stamp: u64,
        /// What it was moved by, in microseconds.
        by: i128,
    },
    /// Its boot's clock was never recorded set: the stamp of the first
    /// record that follows it in its sequence, of a later boot's.
    Followed {
        /// Its own stamp, by a clock never set.
        stamp: u64,
        /// The record's, by the clock as set.
        record: u64,
    },
    /// The file could not be read as journald's format says: the stamp of
    /// the first record that follows the file after it in its sequence --
    /// every entry of the damaged one written before it.
    Damaged {
        /// The moment its name says, by the clock journald had then.
        named: u64,
        /// The record's, by the clock as set.
        record: u64,
    },
}

impl Dated {
    /// The moment, in microseconds since 1970.
    #[must_use]
    pub fn moment(self) -> u64 {
        match self {
            Self::Stamped(moment)
            | Self::Followed { record: moment, .. }
            | Self::Damaged { record: moment, .. } => moment,
            Self::Moved { stamp, by } => {
                u64::try_from((i128::from(stamp) + by).max(0)).unwrap_or(u64::MAX)
            }
        }
    }
}

impl Clocks {
    /// The record `record`, found at the entry stamped `at`. A record read
    /// twice -- from the journal in memory and from the pool, which journald
    /// copies it to -- says the same change twice, which changes nothing.
    pub fn recorded(&mut self, at: Stamp, record: Record) {
        if !record.sets() {
            return;
        }
        let change = Change::at(&at);
        let stepped = match record {
            Record::Stepped(nanoseconds) => {
                let steps = self.steps.entry(at.boot_id).or_default();
                if !steps.contains(&change) {
                    steps.push(change);
                }
                Some(nanoseconds)
            }
            Record::Now(_) => {
                self.settings
                    .entry(at.boot_id)
                    .and_modify(|first| {
                        if change.monotonic < first.monotonic {
                            *first = change;
                        }
                    })
                    .or_insert(change);
                None
            }
        };
        let setting = Setting {
            realtime: at.realtime,
            stepped,
        };
        self.firsts
            .entry(at.boot_id)
            .and_modify(|first| {
                if at.monotonic < first.0 {
                    *first = (at.monotonic, setting);
                }
            })
            .or_insert((at.monotonic, setting));
        self.records
            .entry(at.sequence)
            .or_default()
            .insert(at.seqnum, at.realtime);
    }

    /// Whether the clock of the boot `boot` was set while the journal
    /// recorded it.
    #[must_use]
    pub fn set(&self, boot: &[u8; 16]) -> bool {
        self.firsts.contains_key(boot)
    }

    /// How the clock of the boot `boot` was first set, where a record says.
    #[must_use]
    pub fn first(&self, boot: &[u8; 16]) -> Option<Setting> {
        self.firsts.get(boot).map(|(_, setting)| *setting)
    }

    /// The stamp of the first record in the sequence `sequence` at its
    /// number `from` or later, by the clock as set.
    #[must_use]
    pub fn recorded_from(&self, sequence: &[u8; 16], from: u64) -> Option<u64> {
        self.records
            .get(sequence)?
            .range(from..)
            .next()
            .map(|(_, record)| *record)
    }

    /// When the entry stamped `stamp` was written; none where its boot was
    /// never recorded set and no record follows it in its sequence yet.
    #[must_use]
    pub fn dated(&self, stamp: &Stamp) -> Option<Dated> {
        if !self.set(&stamp.boot_id) {
            return self
                .records
                .get(&stamp.sequence)?
                .range(stamp.seqnum.saturating_add(1)..)
                .next()
                .map(|(_, record)| Dated::Followed {
                    stamp: stamp.realtime,
                    record: *record,
                });
        }
        let after = self
            .steps
            .get(&stamp.boot_id)
            .into_iter()
            .flatten()
            .chain(self.settings.get(&stamp.boot_id))
            .filter(|change| change.monotonic > stamp.monotonic)
            .min_by_key(|change| change.monotonic);
        let by = after.map_or(0, |change| {
            change.offset - (i128::from(stamp.realtime) - i128::from(stamp.monotonic))
        });
        Some(if by == 0 {
            Dated::Stamped(stamp.realtime)
        } else {
            Dated::Moved {
                stamp: stamp.realtime,
                by,
            }
        })
    }
}

/// How the files are dated.
#[derive(Debug, Clone, Copy)]
pub enum Dating<'a> {
    /// By the clock as the steerer recorded it set.
    Recorded(&'a Clocks),
    /// By their stamps: where chrony keeps the clock, which records none,
    /// or nothing can set it.
    Stamped,
}

/// The newest of a file's entries, as the retention knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Newest {
    /// Read from the file.
    Entry(Stamp),
    /// The file could not be read: the moment its name says, and why.
    Unread {
        /// The moment its name says, by the clock journald had then.
        named: u64,
        /// Why it could not be read.
        why: Unreadable,
    },
}

/// Why a file of the journal could not be read, as the retention judges it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unreadable {
    /// It could not be opened -- perhaps for a while only (`EMFILE`, `EIO`,
    /// a permission): it is never dated, and so never removed.
    Opened,
    /// It is not as journald's format says: dated only by a record of the
    /// time service after it.
    Damaged,
}

/// Where a file begins in the sequence of its kind: journald numbers the
/// entries of one sequence across all its files, a person's and the
/// system's alike, and begins a file of one kind where the one before it
/// ended -- so the head of the next file of a kind bounds every entry of
/// the one before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Began {
    /// Its kind: the name before the `@`, or before `.journal` (`system`,
    /// `user-1000`).
    pub kind: String,
    /// Its sequence's ID.
    pub sequence: [u8; 16],
    /// Its first entry's number there.
    pub seqnum: u64,
}

impl Newest {
    /// Its stamp, or the moment the name says: as the clock read then.
    #[must_use]
    pub fn stamped(self) -> u64 {
        match self {
            Self::Entry(stamp) => stamp.realtime,
            Self::Unread { named, .. } => named,
        }
    }
}

/// One file of the journal, as the retention reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// Where it is.
    pub path: PathBuf,
    /// Whether journald put it away: archived, or put aside as damaged.
    /// Only such a file is removed; journald archives an active one.
    pub archived: bool,
    /// Its newest entry.
    pub newest: Newest,
    /// How many bytes it takes, as its length says.
    pub size: u64,
    /// Where it begins in its sequence, where its header or its name says.
    pub began: Option<Began>,
}

impl Kept {
    /// Whether its newest entry is of the boot `boot`.
    fn of(&self, boot: Option<[u8; 16]>) -> bool {
        match self.newest {
            Newest::Entry(newest) => Some(newest.boot_id) == boot,
            Newest::Unread { .. } => false,
        }
    }

    /// When its newest entry was written, by `dating`, beside the files of
    /// its directory `kept`; none where it waits for a record. A file that
    /// could not be read is dated only where it is damaged, by the first
    /// record after the head of the next file of its kind in its sequence
    /// -- never by its name, a stamp of a clock that may have been wrong.
    #[must_use]
    pub fn dated(&self, kept: &[Kept], dating: Dating<'_>) -> Option<Dated> {
        match (self.newest, dating) {
            (Newest::Entry(stamp), Dating::Stamped) => Some(Dated::Stamped(stamp.realtime)),
            (Newest::Entry(stamp), Dating::Recorded(clocks)) => clocks.dated(&stamp),
            (
                Newest::Unread {
                    named,
                    why: Unreadable::Damaged,
                },
                Dating::Recorded(clocks),
            ) => {
                let began = self.began.as_ref()?;
                let next = kept
                    .iter()
                    .filter_map(|file| file.began.as_ref())
                    .filter(|other| {
                        other.kind == began.kind
                            && other.sequence == began.sequence
                            && other.seqnum > began.seqnum
                    })
                    .map(|other| other.seqnum)
                    .min()?;
                clocks
                    .recorded_from(&began.sequence, next)
                    .map(|record| Dated::Damaged { named, record })
            }
            (Newest::Unread { .. }, _) => None,
        }
    }

    /// Why it could not be read, where it could not.
    fn unread(&self) -> Option<Unreadable> {
        match self.newest {
            Newest::Entry(_) => None,
            Newest::Unread { why, .. } => Some(why),
        }
    }
}

/// A file to remove, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expired {
    /// The file.
    pub path: PathBuf,
    /// When its newest entry was written, as it is dated.
    pub dated: Dated,
}

/// An archived file that is kept although its stamps say its days have
/// passed: its clock not dated yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiting {
    /// The file.
    pub path: PathBuf,
    /// Its newest entry's stamp, or the moment its name says.
    pub stamped: u64,
    /// How many bytes it takes.
    pub size: u64,
    /// Why it could not be read, where it could not.
    pub unread: Option<Unreadable>,
}

/// What the retention finds of a directory's files at a moment.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Judgement {
    /// The archived files whose newest entry was written more than the
    /// days kept ago, oldest first.
    pub expired: Vec<Expired>,
    /// The archived files not dated, whose stamps say their days have
    /// passed, or lie after the clock as set: a clock that was ahead.
    pub waiting: Vec<Waiting>,
    /// The active files of an earlier boot than the running one whose
    /// newest entry was written more than the days kept ago: journald
    /// begins a new file only when it writes to one -- a person's who no
    /// longer logs in stays active -- and the retention removes no file
    /// journald may still write to.
    pub unarchived: Vec<Waiting>,
}

/// The files of `kept` judged at `now`, where an entry is kept for `keep`
/// microseconds, dated by `dating`, the boot `running` writing the journal
/// where it is known.
#[must_use]
pub fn judged(
    kept: &[Kept],
    dating: Dating<'_>,
    now: u64,
    keep: u64,
    running: Option<[u8; 16]>,
) -> Judgement {
    let mut judgement = Judgement::default();
    for file in kept {
        match (file.archived, file.dated(kept, dating)) {
            (true, Some(dated)) if now.saturating_sub(dated.moment()) > keep => {
                judgement.expired.push(Expired {
                    path: file.path.clone(),
                    dated,
                });
            }
            (false, Some(dated))
                if now.saturating_sub(dated.moment()) > keep && !file.of(running) =>
            {
                judgement.unarchived.push(Waiting {
                    path: file.path.clone(),
                    stamped: file.newest.stamped(),
                    size: file.size,
                    unread: file.unread(),
                });
            }
            (true, None) => judgement
                .waiting
                .extend(past(file, now, keep).or_else(|| ahead(file, now))),
            _ => {}
        }
    }
    judgement.expired.sort_by(|one, other| {
        (one.dated.moment(), &one.path).cmp(&(other.dated.moment(), &other.path))
    });
    judgement
}

/// The archived files of `kept` whose stamps say their days have passed
/// at `now`: what a clock not yet set holds.
#[must_use]
pub fn past_by_their_stamps(kept: &[Kept], now: u64, keep: u64) -> Vec<Waiting> {
    kept.iter()
        .filter(|file| file.archived)
        .filter_map(|file| past(file, now, keep))
        .collect()
}

/// `file`, where its stamps say its days have passed at `now`.
fn past(file: &Kept, now: u64, keep: u64) -> Option<Waiting> {
    let stamped = file.newest.stamped();
    (now.saturating_sub(stamped) > keep).then(|| Waiting {
        path: file.path.clone(),
        stamped,
        size: file.size,
        unread: file.unread(),
    })
}

/// `file`, where its stamps lie after `now`, a clock that is set: they
/// were made by a clock that was ahead, and will never say its days passed.
fn ahead(file: &Kept, now: u64) -> Option<Waiting> {
    let stamped = file.newest.stamped();
    (stamped > now).then(|| Waiting {
        path: file.path.clone(),
        stamped,
        size: file.size,
        unread: file.unread(),
    })
}

/// The boot that writes the journal now: the boot of the newest entry of
/// the active `system.journal` -- where every boot's first lines go, and the
/// starting of this very unit's -- in the last of the `journals`, each a
/// directory and its files read, where one lies at all. The directories are
/// named the pool's first and memory's last: where journald still writes
/// to memory, the pool's file is an earlier boot's, and memory's, made
/// anew at each boot, is this one's. None where that file could not be
/// read or holds no entry yet -- never an earlier directory's instead,
/// whose boot may be another.
#[must_use]
pub fn running(journals: &[(PathBuf, Vec<Kept>)]) -> Option<[u8; 16]> {
    let (_, kept) = journals
        .iter()
        .rev()
        .find(|(directory, _)| directory.join(SYSTEM).exists())?;
    kept.iter()
        .find(|file| !file.archived && file.path.file_name().is_some_and(|name| name == SYSTEM))
        .and_then(|file| match file.newest {
            Newest::Entry(newest) => Some(newest.boot_id),
            Newest::Unread { .. } => None,
        })
}

/// The moment the name of a file of the journal says, in microseconds since
/// 1970, as journald names one it put away: an archive
/// `<prefix>@<sequence>-<number>-<oldest entry's stamp>.journal`, a file put
/// aside `<prefix>@<the moment it did>-<random>.journal~`, each part in
/// hexadecimal.
#[must_use]
pub fn named(name: &str) -> Option<u64> {
    let (_, parts) = name.rsplit_once('@')?;
    let parts = parts
        .strip_suffix(PUT_ASIDE)
        .map(|parts| (parts, 2))
        .or_else(|| {
            parts
                .strip_suffix(ACTIVE_OR_ARCHIVED)
                .map(|parts| (parts, 3))
        });
    let (parts, count) = parts?;
    let parts: Vec<&str> = parts.split('-').collect();
    if parts.len() != count {
        return None;
    }
    let moment = if count == 2 { parts[0] } else { parts[2] };
    if moment.len() != 16 {
        return None;
    }
    u64::from_str_radix(moment, 16).ok()
}

/// The kind of a file of the journal by its name: what comes before the
/// `@` of one put away, or before `.journal` of an active one.
fn kind(name: &str) -> Option<&str> {
    name.split_once('@')
        .map(|(kind, _)| kind)
        .or_else(|| name.strip_suffix(ACTIVE_OR_ARCHIVED))
        .filter(|kind| !kind.is_empty())
}

/// Where an archive begins in its sequence, as its name says it:
/// `<kind>@<sequence>-<number>-<stamp>.journal`. None for any other name --
/// a file put aside as damaged names no sequence.
#[must_use]
pub fn began_named(name: &str) -> Option<Began> {
    let (kind, parts) = name.split_once('@')?;
    let parts: Vec<&str> = parts.strip_suffix(ACTIVE_OR_ARCHIVED)?.split('-').collect();
    let [sequence, seqnum, _] = parts[..] else {
        return None;
    };
    if kind.is_empty() || sequence.len() != 32 || seqnum.len() != 16 {
        return None;
    }
    let mut bytes = [0u8; 16];
    for (byte, pair) in bytes.iter_mut().zip(sequence.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(Began {
        kind: kind.to_owned(),
        sequence: bytes,
        seqnum: u64::from_str_radix(seqnum, 16).ok()?,
    })
}

/// The files of the journal in `directory`, each file's newest entry and
/// length, with the records of `steerer`, where the machine's clock has
/// one, they hold added to `clocks` -- the
/// records of every directory of the machine's journal date the files of
/// each, as journald moves a boot's entries from memory to the pool -- and
/// a line for each file that could not be read, which is kept: never dated
/// by its name, and where it is damaged dated only by a record after it.
pub fn read(
    directory: &Path,
    steerer: Option<Steerer>,
    clocks: &mut Clocks,
) -> (Vec<Kept>, Vec<String>) {
    let mut kept = Vec::new();
    let mut unread = Vec::new();
    let names = match std::fs::read_dir(directory) {
        Ok(names) => names,
        Err(error) => {
            unread.push(format!(
                "{} could not be listed: {}",
                directory.display(),
                atomos_error::said(&error)
            ));
            return (kept, unread);
        }
    };
    let mut paths: Vec<(PathBuf, String)> = names
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            (name.ends_with(ACTIVE_OR_ARCHIVED) || name.ends_with(PUT_ASIDE))
                .then(|| (entry.path(), name))
        })
        .collect();
    paths.sort();
    for (path, name) in paths {
        match file(&path, &name, steerer, clocks) {
            Ok(Some(file)) => kept.push(file),
            // No entry: journald removes an empty archive itself.
            Ok(None) => {}
            Err(error) => match named(&name) {
                Some(moment) => {
                    let why = match error {
                        Unread::Opened(_) => Unreadable::Opened,
                        Unread::Format(_) => Unreadable::Damaged,
                    };
                    unread.push(format!(
                        "{} could not be read: {}; it is kept{}",
                        path.display(),
                        atomos_error::said(&error),
                        match why {
                            Unreadable::Opened => "",
                            Unreadable::Damaged => {
                                " until a record of the time service after it in its sequence \
                                 dates it"
                            }
                        }
                    ));
                    let size = std::fs::metadata(&path).map_or(0, |metadata| metadata.len());
                    kept.push(Kept {
                        path,
                        archived: true,
                        newest: Newest::Unread { named: moment, why },
                        size,
                        began: began_named(&name),
                    });
                }
                None => unread.push(format!(
                    "{} could not be read: {}; it is kept",
                    path.display(),
                    atomos_error::said(&error)
                )),
            },
        }
    }
    (kept, unread)
}

/// Why a file of the journal could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// It could not be opened.
    #[error("it could not be opened")]
    Opened(#[source] std::io::Error),
    /// It, or a part of it the retention reads, is not as journald's format
    /// says.
    #[error("it is not as journald's format says")]
    Format(#[source] atomos_journal::reader::Error),
}

/// The file at `path`, named `name`, the records of `steerer` it holds
/// added to `clocks`; none where it holds no entry.
fn file(
    path: &Path,
    name: &str,
    steerer: Option<Steerer>,
    clocks: &mut Clocks,
) -> Result<Option<Kept>, Unread> {
    let opened = std::fs::File::open(path).map_err(Unread::Opened)?;
    let size = opened.metadata().map_err(Unread::Opened)?.len();
    let mut reader = Reader::open(opened).map_err(Unread::Format)?;
    let Some(last) = reader.entries().checked_sub(1) else {
        return Ok(None);
    };
    let at = reader.entry_offset(last).map_err(Unread::Format)?;
    let newest = reader.stamp(at).map_err(Unread::Format)?;
    if let Some(steerer) = steerer {
        // Each kind of record found by its message's identifier, through the
        // file's hash table, its identity read back through the journal's
        // one judge of it (`atomos_journal::identity`), and taken where the
        // steerer wrote it. A record holds its datum in a field of its own,
        // which only journald's native protocol carries: an entry of the
        // message said as text on a stream holds none, and records nothing,
        // so the field's form is the only one a record comes in.
        let units: BTreeSet<u64> = reader
            .holding(STEERER_UNIT)
            .map_err(Unread::Format)?
            .into_iter()
            .collect();
        for (message, field) in record::KINDS {
            let identified = format!("MESSAGE_ID={}", message.id());
            for entry in reader
                .holding(identified.as_bytes())
                .map_err(Unread::Format)?
            {
                if !units.contains(&entry)
                    || !steerer.wrote(&reader, entry).map_err(Unread::Format)?
                {
                    continue;
                }
                let id = reader.field(entry, "MESSAGE_ID").map_err(Unread::Format)?;
                let read = identity::Read {
                    id: id.as_deref().and_then(|id| std::str::from_utf8(id).ok()),
                    identifier: None,
                    text: "",
                };
                if !identity::is(&read, message) {
                    continue;
                }
                let at = reader.stamp(entry).map_err(Unread::Format)?;
                let value = reader.field(entry, field.word()).map_err(Unread::Format)?;
                // An entry of the message without its datum, or one that
                // does not read, records nothing.
                if let Some(record) = value.and_then(|value| Record::read(message, &value).ok()) {
                    clocks.recorded(at, record);
                }
            }
        }
    }
    // journald names every file it put away with an `@`, and renames it
    // before it marks it archived: a file renamed and never closed -- the
    // power lost between -- is put away all the same.
    let archived = name.contains('@') || name.ends_with(PUT_ASIDE);
    let header = reader.header();
    let mut sequence = [0u8; 16];
    sequence.copy_from_slice(header.header_bytes(at::SEQNUM_ID, at::SEQNUM_ID + 16));
    let began = kind(name).map(|kind| Began {
        kind: kind.to_owned(),
        sequence,
        seqnum: header.field(at::HEAD_ENTRY_SEQNUM),
    });
    Ok(Some(Kept {
        path: path.to_owned(),
        archived,
        newest: Newest::Entry(newest),
        size,
        began,
    }))
}

/// What became of a file the retention removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Removal {
    /// Removed.
    Removed,
    /// Gone already: journald's own guard of its share of the disk took
    /// it between the reading and the removal.
    Gone,
}

/// The file at `path` removed.
///
/// # Errors
///
/// What the system said, where it could not be removed and is there.
pub fn remove(path: &Path) -> Result<Removal, std::io::Error> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(Removal::Removed),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Removal::Gone),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;

    use atomos_journal::reader::Stamp;
    use proptest::prelude::*;

    use super::{
        Began, Clocks, DAY, Dated, Dating, Expired, Kept, Newest, Removal, Setting, Unreadable,
        Waiting, began_named, judged, named, past_by_their_stamps, remove, running,
    };
    use crate::record::Record;
    use crate::steering::Leap;

    /// The sequence every entry of these tests is numbered in, and another.
    const SEQUENCE: [u8; 16] = [7; 16];
    const ANOTHER: [u8; 16] = [8; 16];

    /// The boot of the year-behind machine, and one before it.
    const BOOT: [u8; 16] = [1; 16];
    const EARLIER: [u8; 16] = [2; 16];

    /// The moment systemd raised the year-behind machine's clock to, its
    /// own build's date, in microseconds since 1970: 2026-04-13.
    const RAISED: u64 = 1_776_100_000_000_000;

    /// The step that machine was stepped by on 2026-12-22, in nanoseconds
    /// (the clocked test's boot, `atomos-time`'s own line).
    const FORWARD: i64 = 21_869_450_160_035_716;

    /// That step in microseconds.
    const MOVED: u64 = 21_869_450_160_035;

    /// A second, in microseconds.
    const SECOND: u64 = 1_000_000;

    /// How long every file of these tests is.
    const SIZE: u64 = 8 << 20;

    /// An entry of `boot`, numbered `seqnum`, stamped `realtime` at
    /// `monotonic` microseconds of its boot.
    fn stamp(boot: [u8; 16], seqnum: u64, realtime: u64, monotonic: u64) -> Stamp {
        Stamp {
            sequence: SEQUENCE,
            seqnum,
            realtime,
            monotonic,
            boot_id: boot,
        }
    }

    /// The year-behind boot: its clock started at `RAISED`, stepped at
    /// 18.2 s, said synchronised at 18.21 s. The records' stamps.
    fn year_behind() -> (Stamp, Stamp) {
        let step = stamp(BOOT, 900, RAISED + 18_200_000 + MOVED, 18_200_000);
        let set = stamp(BOOT, 901, RAISED + 18_210_000 + MOVED, 18_210_000);
        (step, set)
    }

    /// Its clocks, from both records or only the second.
    fn stepped_forward(with_the_step: bool) -> Clocks {
        let (step, set) = year_behind();
        let mut clocks = Clocks::default();
        if with_the_step {
            clocks.recorded(step, Record::Stepped(FORWARD));
        }
        clocks.recorded(set, Record::Now(Leap::None));
        clocks
    }

    /// The moment `stamp` is dated at by `clocks`.
    fn moment(clocks: &Clocks, stamp: &Stamp) -> u64 {
        clocks.dated(stamp).expect("dated").moment()
    }

    #[test]
    fn an_entry_stamped_before_its_boot_s_step_is_dated_by_the_clock_the_step_set() {
        // Requirement: decision 0295 -- the boot's early entries are dated
        // by the clock as the time service set it. Technique: partition
        // (before the step, in the window after it, after its records,
        // a kernel line read after the step). Oracle: decision 0207's step,
        // which moves the wall clock by its nanoseconds and the monotonic
        // clock not at all.
        let clocks = stepped_forward(true);
        let (step, set) = year_behind();
        let kernel = stamp(BOOT, 1, RAISED, 0);
        assert_eq!(
            clocks.dated(&kernel),
            Some(Dated::Moved {
                stamp: RAISED,
                by: i128::from(MOVED),
            })
        );
        assert_eq!(moment(&clocks, &kernel), RAISED + MOVED);
        // Stamped after the step, received before its record: its offset
        // is the record's.
        let window = stamp(BOOT, 899, step.realtime - 300_000, step.monotonic - 300_000);
        assert_eq!(clocks.dated(&window), Some(Dated::Stamped(window.realtime)));
        // After both records.
        let later = stamp(BOOT, 902, set.realtime + SECOND, set.monotonic + SECOND);
        assert_eq!(clocks.dated(&later), Some(Dated::Stamped(later.realtime)));
        // A line of the kernel's journald read after the step: stamped by
        // the clock as it read then, at the moment the kernel logged it.
        let read_late = stamp(BOOT, 899, step.realtime - 18_000_000, 200_000);
        assert_eq!(
            clocks.dated(&read_late),
            Some(Dated::Stamped(read_late.realtime))
        );
    }

    #[test]
    fn the_state_after_a_step_dates_the_boot_where_the_step_s_line_was_lost() {
        // journald dropped the step's own line in a sealed journal
        // (measured 2026-12-22, "Suppressing rotation ... Giving up"): the
        // state the steerer was told after it carries the clock as set, and
        // dates every entry as the step's line would have.
        let with = stepped_forward(true);
        let without = stepped_forward(false);
        for monotonic in [0, SECOND, 18_199_999] {
            let early = stamp(BOOT, 5, RAISED + monotonic, monotonic);
            assert_eq!(
                moment(&without, &early),
                moment(&with, &early),
                "{monotonic}"
            );
        }
    }

    #[test]
    fn an_entry_stamped_before_a_step_back_is_dated_back_by_it() {
        // A clock three days ahead, stepped back (the clocked test's other
        // boot).
        let back: i64 = -259_126_000_000_000;
        let ahead = RAISED + 259_126 * SECOND;
        let mut clocks = Clocks::default();
        clocks.recorded(
            stamp(BOOT, 50, RAISED + 18 * SECOND, 18 * SECOND),
            Record::Stepped(back),
        );
        let early = stamp(BOOT, 3, ahead + SECOND, SECOND);
        assert_eq!(moment(&clocks, &early), RAISED + SECOND);
        let after = stamp(BOOT, 51, RAISED + 19 * SECOND, 19 * SECOND);
        assert_eq!(clocks.dated(&after), Some(Dated::Stamped(after.realtime)));
    }

    #[test]
    fn a_step_back_under_a_second_dates_what_came_before_it_back_by_it() {
        // Requirement: decision 0207, amended 2026-12-24 -- the first step
        // takes the whole offset, under a second too, so a boot's clock
        // may go back by less than a second before it is set; entries
        // stamped before such a step are dated by it, as before one of
        // days, and entries after by their stamps, earlier though some of
        // them are than entries before. Technique: boundary values (a
        // microsecond, the offsets the RTC's whole seconds leave a guest,
        // gw-hamburg's 0.22 s and gw-berlin's 1.02 s). Oracle: the step's
        // nanoseconds, which move the wall clock and not the monotonic one.
        for nanoseconds in [-1_000, -220_000_000, -600_000_000, -1_020_000_000] {
            let mut clocks = Clocks::default();
            let at = RAISED + 18 * SECOND;
            let back = u64::try_from(nanoseconds / -1000).expect("back");
            clocks.recorded(
                stamp(BOOT, 50, at - back, 18 * SECOND),
                Record::Stepped(nanoseconds),
            );
            let early = stamp(BOOT, 49, at - 1, 18 * SECOND - 1);
            assert_eq!(moment(&clocks, &early), at - 1 - back, "{nanoseconds}");
            let after = stamp(BOOT, 51, at - back + 1, 18 * SECOND + 1);
            assert_eq!(
                clocks.dated(&after),
                Some(Dated::Stamped(after.realtime)),
                "{nanoseconds}"
            );
            assert!(moment(&clocks, &early) < moment(&clocks, &after));
        }
    }

    #[test]
    fn a_boot_said_synchronised_and_never_stepped_is_dated_by_its_stamps() {
        // A clock right at boot: the state dates the entries before it by
        // their own stamps.
        let mut clocks = Clocks::default();
        let set = stamp(EARLIER, 10, RAISED + 20 * SECOND, 20 * SECOND);
        clocks.recorded(set, Record::Now(Leap::Insert));
        let early = stamp(EARLIER, 1, RAISED + SECOND, SECOND);
        assert_eq!(clocks.dated(&early), Some(Dated::Stamped(early.realtime)));
        assert!(clocks.set(&EARLIER));
    }

    #[test]
    fn a_suspend_before_the_clock_was_set_dates_an_entry_later_never_earlier() {
        // Technique: boundary of the method's one error -- the monotonic
        // clock stops in a suspend and the wall clock does not. An entry
        // before an hour's suspend, the clock right throughout: dated an
        // hour late, so kept an hour longer.
        let hour = 3_600 * SECOND;
        let mut clocks = Clocks::default();
        clocks.recorded(
            stamp(BOOT, 10, RAISED + hour + 20 * SECOND, 20 * SECOND),
            Record::Now(Leap::None),
        );
        let early = stamp(BOOT, 1, RAISED + SECOND, SECOND);
        assert_eq!(moment(&clocks, &early), RAISED + hour + SECOND);
        assert!(moment(&clocks, &early) >= early.realtime);
    }

    #[test]
    fn a_boot_never_set_is_dated_by_the_first_record_that_follows_it_in_its_sequence() {
        // Requirement: decision 0295's one rule -- an entry of a boot no
        // record says was set was written before the first record that
        // follows it in its sequence, and is dated by that: kept longer,
        // never removed early. Technique: partition (a record after it in
        // its sequence; only before it; only in another sequence; a state
        // that sets nothing; none at all).
        let mut clocks = Clocks::default();
        let offline = stamp(EARLIER, 20, RAISED - 365 * DAY, SECOND);
        assert_eq!(clocks.dated(&offline), None);
        // Told only that it is unsynchronised: no setting, no record.
        clocks.recorded(
            stamp(EARLIER, 21, RAISED - 365 * DAY, 2 * SECOND),
            Record::Now(Leap::Unsynchronised),
        );
        assert_eq!(clocks.dated(&offline), None);
        assert!(!clocks.set(&EARLIER));
        // A record in another sequence follows nothing of this one.
        clocks.recorded(
            Stamp {
                sequence: ANOTHER,
                ..stamp(BOOT, 900, RAISED + DAY, 18 * SECOND)
            },
            Record::Now(Leap::None),
        );
        assert_eq!(clocks.dated(&offline), None);
        // A record before it in its sequence: none follows it yet.
        clocks.recorded(
            stamp(BOOT, 10, RAISED - 400 * DAY, 18 * SECOND),
            Record::Now(Leap::None),
        );
        assert_eq!(clocks.dated(&offline), None);
        // The next boot stepped: the first record after it dates it, the
        // later one does not.
        let (step, set) = year_behind();
        clocks.recorded(set, Record::Now(Leap::None));
        clocks.recorded(step, Record::Stepped(FORWARD));
        assert_eq!(
            clocks.dated(&offline),
            Some(Dated::Followed {
                stamp: offline.realtime,
                record: step.realtime,
            })
        );
        assert_eq!(moment(&clocks, &offline), step.realtime);
    }

    #[test]
    fn a_boot_s_first_setting_says_how_its_clock_was_set() {
        // What the run says of the boot that writes the journal: the first
        // record by the boot's monotonic clock, whatever order it was read
        // in -- a step with its nanoseconds, or a state with none.
        let (step, set) = year_behind();
        let mut clocks = Clocks::default();
        clocks.recorded(set, Record::Now(Leap::None));
        clocks.recorded(step, Record::Stepped(FORWARD));
        assert_eq!(
            clocks.first(&BOOT),
            Some(Setting {
                realtime: step.realtime,
                stepped: Some(FORWARD),
            })
        );
        let synchronised = stamp(EARLIER, 3, RAISED, 20 * SECOND);
        clocks.recorded(synchronised, Record::Now(Leap::Delete));
        assert_eq!(
            clocks.first(&EARLIER),
            Some(Setting {
                realtime: RAISED,
                stepped: None,
            })
        );
        assert_eq!(clocks.first(&[9; 16]), None);
    }

    /// Verifies: decision 0295 as amended by 0256's of 2026-12-25 -- a
    /// record is read from its field, and an entry of the steerer's of the
    /// step's message without that field records nothing. Technique: a
    /// fixture holding one (`atomos_testkit::stepped::STEPPED`), read
    /// through the file's own reading. Oracle: the one step and the one
    /// state of the clock the file records.
    #[test]
    fn an_entry_of_a_record_s_message_without_its_datum_records_nothing() {
        let directory = tempfile::tempdir().expect("a directory");
        let name = "system@stepped.journal";
        std::fs::write(
            directory.path().join(name),
            atomos_testkit::stepped::STEPPED,
        )
        .expect("written");
        let mut clocks = Clocks::default();
        super::file(
            &directory.path().join(name),
            name,
            Some(super::Steerer::numbered(super::STEERER_NUMBER)),
            &mut clocks,
        )
        .expect("read");
        let boot = [0xb0; 16];
        let steps = clocks.steps.get(&boot).map_or(0, Vec::len);
        assert_eq!(steps, 1, "{clocks:?}");
        assert_eq!(
            clocks.records.values().map(BTreeMap::len).sum::<usize>(),
            2,
            "the step and the state it set, and nothing of the entry without its step: {clocks:?}"
        );
        assert_eq!(
            clocks.first(&boot).and_then(|setting| setting.stepped),
            Some(atomos_testkit::stepped::STEP)
        );
    }

    #[test]
    fn a_record_read_twice_changes_nothing() {
        // The journal in memory and the one on the pool hold a record
        // journald copied.
        let once = stepped_forward(true);
        let mut twice = stepped_forward(true);
        let (step, set) = year_behind();
        twice.recorded(step, Record::Stepped(FORWARD));
        twice.recorded(set, Record::Now(Leap::None));
        assert_eq!(twice, once);
        // The first setting read last: the earliest is the one kept.
        let later = stamp(BOOT, 7_003, set.realtime + DAY, set.monotonic + DAY);
        let mut first_last = Clocks::default();
        first_last.recorded(later, Record::Now(Leap::None));
        first_last.recorded(step, Record::Stepped(FORWARD));
        first_last.recorded(set, Record::Now(Leap::None));
        twice.recorded(later, Record::Now(Leap::None));
        assert_eq!(first_last, twice);
        // A later state of the clock is no setting of it.
        for monotonic in [0, 18_205_000, 18_300_000] {
            let entry = stamp(BOOT, 1, RAISED + monotonic, monotonic);
            assert_eq!(twice.dated(&entry), once.dated(&entry), "{monotonic}");
        }
    }

    #[test]
    fn a_later_change_of_the_clock_dates_what_was_stamped_before_it() {
        // A clock moved forward once more after it was set: what was
        // stamped between is dated by the clock as the change left it.
        let mut clocks = stepped_forward(true);
        let (_, set) = year_behind();
        let raised_by = 5 * SECOND;
        let raise = stamp(
            BOOT,
            950,
            set.realtime + 100 * SECOND + raised_by,
            set.monotonic + 100 * SECOND,
        );
        clocks.recorded(raise, Record::Stepped(5_000_000_000));
        let between = stamp(
            BOOT,
            930,
            set.realtime + 50 * SECOND,
            set.monotonic + 50 * SECOND,
        );
        assert_eq!(moment(&clocks, &between), between.realtime + raised_by);
        let after = stamp(BOOT, 960, raise.realtime + SECOND, raise.monotonic + SECOND);
        assert_eq!(clocks.dated(&after), Some(Dated::Stamped(after.realtime)));
    }

    /// A file at `name`, archived or not, its newest entry `newest`.
    fn file(name: &str, archived: bool, newest: Stamp) -> Kept {
        Kept {
            path: PathBuf::from(name),
            archived,
            newest: Newest::Entry(newest),
            size: SIZE,
            began: None,
        }
    }

    /// Ninety days, as `retention.security_evidence` recommends.
    const KEEP: u64 = 90 * DAY;

    #[test]
    fn the_year_behind_boot_keeps_its_beginning_where_its_stamps_say_it_is_old() {
        // Requirement: the brief's scenario -- the boot's earlier lines
        // kept. The stamps say 253 days, more than the ninety kept; by the
        // clock as set, minutes.
        let clocks = stepped_forward(true);
        let (step, _) = year_behind();
        let now = step.realtime + 600 * SECOND;
        let kept = [
            file(
                "system@a.journal",
                true,
                stamp(BOOT, 3, RAISED + SECOND, SECOND),
            ),
            file(
                "system.journal",
                false,
                stamp(BOOT, 881, step.realtime - 1, step.monotonic - 1),
            ),
        ];
        assert_eq!(
            judged(&kept, Dating::Recorded(&clocks), now, KEEP, Some(BOOT)),
            super::Judgement::default()
        );
        // By its stamps alone it would have gone.
        assert_eq!(
            judged(&kept, Dating::Stamped, now, KEEP, Some(BOOT))
                .expired
                .len(),
            1
        );
    }

    #[test]
    fn an_archive_is_removed_once_its_newest_entry_is_older_than_the_days_kept() {
        // Requirement: the security evidence's promise -- gone once the days have
        // passed. Technique: boundary value analysis at exactly the days
        // kept, a microsecond past them.
        let mut clocks = Clocks::default();
        clocks.recorded(
            stamp(EARLIER, 2, RAISED - SECOND, SECOND),
            Record::Now(Leap::None),
        );
        let kept = [file(
            "system@old.journal",
            true,
            stamp(EARLIER, 3, RAISED, 2 * SECOND),
        )];
        let dating = Dating::Recorded(&clocks);
        assert_eq!(
            judged(&kept, dating, RAISED + KEEP, KEEP, None).expired,
            Vec::<Expired>::new()
        );
        assert_eq!(
            judged(&kept, dating, RAISED + KEEP + 1, KEEP, None).expired,
            vec![Expired {
                path: PathBuf::from("system@old.journal"),
                dated: Dated::Stamped(RAISED),
            }]
        );
    }

    #[test]
    fn active_files_stay_and_archives_go_oldest_first() {
        // An active file older than the days kept is journald's to
        // archive; every archive past them goes, the oldest first -- but
        // one known only by its name, never dated by it, waits.
        let kept = [
            file(
                "user-1000.journal",
                false,
                stamp(EARLIER, 1, RAISED, SECOND),
            ),
            file(
                "system@b.journal",
                true,
                stamp(EARLIER, 3, RAISED + 2 * SECOND, 3 * SECOND),
            ),
            Kept {
                path: PathBuf::from("system@named.journal~"),
                archived: true,
                newest: Newest::Unread {
                    named: RAISED + SECOND,
                    why: Unreadable::Damaged,
                },
                size: SIZE,
                began: None,
            },
            file(
                "system@young.journal",
                true,
                stamp(EARLIER, 4, RAISED + KEEP, 4 * SECOND),
            ),
        ];
        let judgement = judged(
            &kept,
            Dating::Stamped,
            RAISED + KEEP + DAY,
            KEEP,
            Some(BOOT),
        );
        let gone: Vec<PathBuf> = judgement
            .expired
            .into_iter()
            .map(|file| file.path)
            .collect();
        assert_eq!(gone, [PathBuf::from("system@b.journal")]);
        assert_eq!(
            judgement.waiting,
            vec![Waiting {
                path: PathBuf::from("system@named.journal~"),
                stamped: RAISED + SECOND,
                size: SIZE,
                unread: Some(Unreadable::Damaged),
            }]
        );
        // The active file of an earlier boot -- a person's who no longer
        // logs in, which journald archives only when it writes to it -- is
        // named, never removed; the running boot's own is journald's.
        assert_eq!(
            judgement.unarchived,
            vec![Waiting {
                path: PathBuf::from("user-1000.journal"),
                stamped: RAISED,
                size: SIZE,
                unread: None,
            }]
        );
        assert_eq!(
            judged(
                &kept,
                Dating::Stamped,
                RAISED + KEEP + DAY,
                KEEP,
                Some(EARLIER)
            )
            .unarchived,
            Vec::<Waiting>::new()
        );
    }

    #[test]
    fn a_damaged_active_file_dated_by_a_record_is_of_no_boot() {
        // An active file that is damaged, dated by a record after the
        // file that followed it, is of no boot, the running one's least:
        // named past its days whichever boot runs, never taken for the
        // running boot's own.
        let began = |seqnum| {
            Some(Began {
                kind: "system".to_owned(),
                sequence: SEQUENCE,
                seqnum,
            })
        };
        let damaged = [
            Kept {
                path: PathBuf::from("system.journal"),
                archived: false,
                newest: Newest::Unread {
                    named: RAISED,
                    why: Unreadable::Damaged,
                },
                size: SIZE,
                began: began(1),
            },
            Kept {
                began: began(40),
                ..file(
                    "system@next.journal",
                    true,
                    stamp(EARLIER, 60, RAISED + KEEP + DAY, 4 * SECOND),
                )
            },
        ];
        let mut clocks = Clocks::default();
        clocks.recorded(
            stamp(EARLIER, 50, RAISED + DAY, 2 * SECOND),
            Record::Now(Leap::None),
        );
        for running in [Some(BOOT), Some(EARLIER), None] {
            assert_eq!(
                judged(
                    &damaged,
                    Dating::Recorded(&clocks),
                    RAISED + KEEP + 2 * DAY,
                    KEEP,
                    running
                )
                .unarchived,
                vec![Waiting {
                    path: PathBuf::from("system.journal"),
                    stamped: RAISED,
                    size: SIZE,
                    unread: Some(Unreadable::Damaged),
                }],
                "{running:?}"
            );
        }
    }

    #[test]
    fn a_file_of_a_boot_never_set_waits_and_is_named_once_its_stamps_say_its_days_passed() {
        // Requirement: decision 0295 and the ruling of 2026-12-23 -- kept
        // until a record dates it, never removed by its stamps; named where
        // the stamps say its days passed, with its length, and only those.
        // Technique: partition (past by its stamps, not past, dated by a
        // record that follows, active).
        let mut clocks = Clocks::default();
        let now = RAISED + KEEP + DAY;
        let past = file(
            "system@past.journal",
            true,
            stamp(EARLIER, 1, RAISED, SECOND),
        );
        let young = file(
            "system@young.journal",
            true,
            stamp(EARLIER, 2, now - DAY, 2 * SECOND),
        );
        let active = file(
            "system.journal",
            false,
            stamp(EARLIER, 3, RAISED, 3 * SECOND),
        );
        let kept = [past.clone(), young.clone(), active.clone()];
        let judgement = judged(&kept, Dating::Recorded(&clocks), now, KEEP, Some(BOOT));
        assert_eq!(judgement.expired, Vec::<Expired>::new());
        assert_eq!(
            judgement.waiting,
            vec![Waiting {
                path: PathBuf::from("system@past.journal"),
                stamped: RAISED,
                size: SIZE,
                unread: None,
            }]
        );
        // A later boot set: both are dated by its record, which is a day
        // old -- kept, and none waits.
        clocks.recorded(
            stamp(BOOT, 10, now - DAY, 18 * SECOND),
            Record::Stepped(FORWARD),
        );
        assert_eq!(
            judged(&kept, Dating::Recorded(&clocks), now, KEEP, Some(BOOT)),
            super::Judgement::default()
        );
        // Stamped after a clock that is set: a clock that was ahead, whose
        // stamps would never say the days passed -- named too.
        let ahead = file(
            "system@ahead.journal",
            true,
            stamp(EARLIER, 30, now + DAY, 4 * SECOND),
        );
        assert_eq!(
            judged(
                std::slice::from_ref(&ahead),
                Dating::Recorded(&Clocks::default()),
                now,
                KEEP,
                Some(BOOT)
            )
            .waiting,
            vec![Waiting {
                path: PathBuf::from("system@ahead.journal"),
                stamped: now + DAY,
                size: SIZE,
                unread: None,
            }]
        );
    }

    #[test]
    fn a_clock_not_set_holds_every_archive_and_names_those_its_stamps_say_are_past() {
        let now = RAISED + KEEP + DAY;
        let kept = [
            file("system@past.journal", true, stamp(BOOT, 1, RAISED, SECOND)),
            file(
                "system@young.journal",
                true,
                stamp(BOOT, 2, now, 2 * SECOND),
            ),
            file("system.journal", false, stamp(BOOT, 3, RAISED, 3 * SECOND)),
            Kept {
                path: PathBuf::from("system@x.journal~"),
                archived: true,
                newest: Newest::Unread {
                    named: RAISED,
                    why: Unreadable::Opened,
                },
                size: 1,
                began: None,
            },
        ];
        let held: Vec<PathBuf> = past_by_their_stamps(&kept, now, KEEP)
            .into_iter()
            .map(|file| file.path)
            .collect();
        assert_eq!(
            held,
            [
                PathBuf::from("system@past.journal"),
                PathBuf::from("system@x.journal~")
            ]
        );
    }

    #[test]
    fn the_running_boot_is_the_newest_of_the_last_directory_s_system_file() {
        // Partition: memory's system file before the pool's; the pool's
        // alone; a memory whose system file could not be read or holds
        // nothing (review 4: never the pool's instead, an earlier boot's);
        // an archive, another active file, a file dated by its name.
        let directory = tempfile::TempDir::new().expect("a directory");
        let (pool, memory) = (
            directory.path().join("pool"),
            directory.path().join("memory"),
        );
        for at in [&pool, &memory] {
            std::fs::create_dir(at).expect("a directory");
        }
        std::fs::write(pool.join("system.journal"), b"").expect("written");
        let pooled = file("system.journal", false, stamp(EARLIER, 1, RAISED, 0));
        let held = file("system.journal", false, stamp(BOOT, 1, RAISED, 0));
        assert_eq!(
            running(&[
                (pool.clone(), vec![pooled.clone()]),
                (memory.clone(), vec![])
            ]),
            Some(EARLIER)
        );
        std::fs::write(memory.join("system.journal"), b"").expect("written");
        assert_eq!(
            running(&[
                (pool.clone(), vec![pooled.clone()]),
                (memory.clone(), vec![held])
            ]),
            Some(BOOT)
        );
        assert_eq!(
            running(&[
                (pool.clone(), vec![pooled.clone()]),
                (memory.clone(), vec![])
            ]),
            None
        );
        let archived = file("system@x.journal", true, stamp(BOOT, 1, RAISED, 0));
        let other = file("user-1000.journal", false, stamp(BOOT, 1, RAISED, 0));
        let unsaid = Kept {
            newest: Newest::Unread {
                named: RAISED,
                why: Unreadable::Damaged,
            },
            ..pooled
        };
        assert_eq!(running(&[(pool, vec![archived, other, unsaid])]), None);
    }

    #[test]
    fn a_name_journald_gave_a_file_it_put_away_says_its_moment() {
        // Oracle: systemd 257's names -- an archive's
        // (`journal_file_archive`) and a file put aside (`journal_file_dispose`).
        assert_eq!(
            named(
                "system@245f71371b704b20982b3c559762bc7d-0000000000000008-000662b590ce2375.journal"
            ),
            Some(0x0006_62b5_90ce_2375)
        );
        assert_eq!(
            named("user-1000@000662b590ce2375-1a2b3c4d5e6f7081.journal~"),
            Some(0x0006_62b5_90ce_2375)
        );
        assert_eq!(
            named(
                "system@245f71371b704b20982b3c559762bc7d-0000000000000008-000662b590ce2375\
                 @000662b590ce2399-1a2b3c4d5e6f7081.journal~"
            ),
            Some(0x0006_62b5_90ce_2399)
        );
        for name in [
            "system.journal",
            "system@0000000000000008-000662b590ce2375.journal",
            "system@245f-0000000000000008-000662b590ce2375-00.journal",
            "system@245f-0000000000000008-662b590ce2375.journal",
            "system@245f-0000000000000008-00066zb590ce2375.journal",
            "system@000662b590ce2375.journal~",
            "system@000662b590ce2375-1-2.journal~",
            "notes@1-2-3",
        ] {
            assert_eq!(named(name), None, "{name}");
        }
    }

    #[test]
    fn an_archive_s_name_says_where_it_began_and_a_file_put_aside_says_nowhere() {
        // Oracle: systemd 257's archive name (`journal_file_archive`):
        // `<kind>@<sequence>-<head seqnum>-<head realtime>.journal`.
        let mut sequence = [0u8; 16];
        sequence.copy_from_slice(&[
            0x24, 0x5f, 0x71, 0x37, 0x1b, 0x70, 0x4b, 0x20, 0x98, 0x2b, 0x3c, 0x55, 0x97, 0x62,
            0xbc, 0x7d,
        ]);
        assert_eq!(
            began_named(
                "user-1000@245f71371b704b20982b3c559762bc7d-0000000000000008-000662b590ce2375.journal"
            ),
            Some(Began {
                kind: "user-1000".to_owned(),
                sequence,
                seqnum: 8,
            })
        );
        for name in [
            "system.journal",
            "user-1000@000662b590ce2375-1a2b3c4d5e6f7081.journal~",
            "system@245f71371b704b20982b3c559762bc7d-0000000000000008-000662b590ce2375\
             @000662b590ce2399-1a2b3c4d5e6f7081.journal~",
            "@245f71371b704b20982b3c559762bc7d-0000000000000008-000662b590ce2375.journal",
            "system@245f71371b704b20982b3c559762bc7-0000000000000008-000662b590ce2375.journal",
            "system@245f71371b704b20982b3c559762bc7d-08-000662b590ce2375.journal",
            "system@zz5f71371b704b20982b3c559762bc7d-0000000000000008-000662b590ce2375.journal",
            "system@245f71371b704b20982b3c559762bc7d-000000000000000z-000662b590ce2375.journal",
            "system@245f71371b704b20982b3c559762bc7d-0000000000000008.journal",
        ] {
            assert_eq!(began_named(name), None, "{name}");
        }
    }

    #[test]
    fn a_file_not_read_is_never_dated_by_its_name_and_a_damaged_one_only_by_a_later_record() {
        // Requirement: the security review of 2026-12-23 -- a file that
        // could not be read is never removed by the moment its name says, a
        // stamp of a clock that may have been wrong, for a cause that may
        // pass. Technique: partition (could not be opened; damaged with no
        // later file of its kind; with one but no record after it; a record
        // only of another kind's later head; a record after the next head;
        // each under both datings). Oracle: journald numbers one sequence
        // across all its files and begins a file of a kind where the one
        // before it ended.
        let now = RAISED + KEEP + 2 * DAY;
        let began = |kind: &str, seqnum| {
            Some(Began {
                kind: kind.to_owned(),
                sequence: SEQUENCE,
                seqnum,
            })
        };
        let unread = |why| Kept {
            path: PathBuf::from("system@old.journal"),
            archived: true,
            newest: Newest::Unread { named: RAISED, why },
            size: SIZE,
            began: began("system", 1),
        };
        let held = |why| Waiting {
            path: PathBuf::from("system@old.journal"),
            stamped: RAISED,
            size: SIZE,
            unread: Some(why),
        };
        // A person's file begins at 20, the system's next at 40; records at
        // 30 and at 45, each a day after RAISED.
        let person = Kept {
            began: began("user-1000", 20),
            ..file("user-1000@p.journal", true, stamp(EARLIER, 25, now, SECOND))
        };
        let next = Kept {
            began: began("system", 40),
            ..file("system@next.journal", true, stamp(EARLIER, 41, now, SECOND))
        };
        let mut clocks = Clocks::default();
        clocks.recorded(
            stamp(EARLIER, 30, RAISED + DAY, 2 * SECOND),
            Record::Now(Leap::None),
        );
        for why in [Unreadable::Opened, Unreadable::Damaged] {
            for dating in [Dating::Stamped, Dating::Recorded(&clocks)] {
                // Alone, or beside a person's file only: nothing bounds it.
                for kept in [
                    vec![unread(why)],
                    vec![unread(why), person.clone()],
                    vec![unread(why), person.clone(), next.clone()],
                ] {
                    // The other files are dated as their entries are; only
                    // the unread one is asked after.
                    let judgement = judged(&kept, dating, now, KEEP, Some(BOOT));
                    assert!(
                        judgement
                            .expired
                            .iter()
                            .all(|file| file.path != unread(why).path),
                        "{why:?} {kept:?}"
                    );
                    assert!(judgement.waiting.contains(&held(why)), "{why:?} {kept:?}");
                }
            }
        }
        // A record at or after the next system file's head bounds every
        // entry of the damaged one: dated by it, a day after RAISED.
        clocks.recorded(
            stamp(EARLIER, 45, RAISED + DAY + SECOND, 3 * SECOND),
            Record::Now(Leap::None),
        );
        let kept = [unread(Unreadable::Damaged), person, next];
        let judgement = judged(&kept, Dating::Recorded(&clocks), now, KEEP, Some(BOOT));
        assert!(
            judgement.expired.contains(&Expired {
                path: PathBuf::from("system@old.journal"),
                dated: Dated::Damaged {
                    named: RAISED,
                    record: RAISED + DAY + SECOND,
                },
            }),
            "{judgement:?}"
        );
        assert_eq!(
            Dated::Damaged {
                named: RAISED,
                record: RAISED + DAY + SECOND
            }
            .moment(),
            RAISED + DAY + SECOND
        );
        // Not yet past its days by that record: kept, and not named.
        let judgement = judged(
            &kept,
            Dating::Recorded(&clocks),
            RAISED + KEEP + DAY,
            KEEP,
            Some(BOOT),
        );
        let old = PathBuf::from("system@old.journal");
        assert!(
            judgement.expired.iter().all(|file| file.path != old)
                && judgement.waiting.iter().all(|file| file.path != old),
            "{judgement:?}"
        );
        // One that could not be opened stays, whatever record comes.
        let kept = [unread(Unreadable::Opened), kept[1].clone(), kept[2].clone()];
        let judgement = judged(&kept, Dating::Recorded(&clocks), now, KEEP, Some(BOOT));
        assert!(
            judgement.expired.iter().all(|file| file.path != old)
                && judgement.waiting.contains(&held(Unreadable::Opened)),
            "{judgement:?}"
        );
    }

    #[test]
    fn a_file_gone_already_is_said_gone_and_one_that_cannot_go_is_an_error() {
        let directory = tempfile::TempDir::new().expect("a directory");
        let path = directory.path().join("system@x.journal");
        std::fs::write(&path, b"x").expect("written");
        assert_eq!(remove(&path).expect("removed"), Removal::Removed);
        assert_eq!(remove(&path).expect("gone"), Removal::Gone);
        // A directory is no file to remove.
        assert!(remove(directory.path()).is_err());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Property (metamorphic): for any step of a second or more either
        /// way, every entry stamped before it is dated by its stamp moved
        /// by the step, and every entry after its record by its stamp --
        /// wherever the boot's clock started, and whether the step's own
        /// line or only the state after it is kept.
        #[test]
        fn every_entry_is_dated_on_the_side_of_the_step_it_was_stamped_on(
            started in 1_000_000_000_000_000u64..2_000_000_000_000_000,
            seconds in 1i64..400_000_000,
            back in any::<bool>(),
            before in 0u64..10_000_000,
            gap in 1u64..60_000_000,
            after in 1u64..1_000_000_000,
            the_line_kept in any::<bool>(),
        ) {
            let nanoseconds = (if back { -seconds } else { seconds }) * 1_000_000_000;
            let moved = i128::from(nanoseconds / 1000);
            let step_at = before + gap;
            let set = u64::try_from(i128::from(started) + moved).unwrap_or(0) + step_at;
            let mut clocks = Clocks::default();
            if the_line_kept {
                clocks.recorded(stamp(BOOT, 1_000, set, step_at), Record::Stepped(nanoseconds));
            }
            clocks.recorded(stamp(BOOT, 1_001, set + 10, step_at + 10), Record::Now(Leap::None));
            let early = stamp(BOOT, 10, started + before, before);
            prop_assert_eq!(
                i128::from(moment(&clocks, &early)),
                i128::from(started + before) + moved
            );
            let late = stamp(BOOT, 1_002, set + after, step_at + after);
            prop_assert_eq!(clocks.dated(&late), Some(Dated::Stamped(set + after)));
        }

        /// Property (never early): an entry of a boot never set, at any place
        /// in its sequence among records of later and earlier boots -- each
        /// record stamped by a set clock, later in the sequence later in
        /// time -- is dated by the first record after it, which was written
        /// after it, whatever its own clock said; and not at all where none
        /// follows.
        #[test]
        fn a_boot_never_set_is_never_dated_before_it_was_written(
            gaps in proptest::collection::vec(1u64..1_000_000_000_000, 1..8),
            place in 0usize..8,
            said in 0u64..3_000_000_000_000_000,
        ) {
            let mut clocks = Clocks::default();
            let mut at = RAISED;
            let mut records = Vec::new();
            for (index, gap) in gaps.iter().enumerate() {
                at += gap;
                let seqnum = 10 * u64::try_from(index).unwrap_or(0) + 10;
                let boot = [u8::try_from(index).unwrap_or(0) + 100; 16];
                clocks.recorded(stamp(boot, seqnum, at, 18 * SECOND), Record::Now(Leap::None));
                records.push((seqnum, at));
            }
            let place = place.min(records.len());
            let (seqnum, truly) = if place == 0 {
                (5, RAISED)
            } else {
                (records[place - 1].0 + 5, records[place - 1].1 + 1)
            };
            let entry = stamp(EARLIER, seqnum, said, SECOND);
            if let Some(&(_, record)) = records.get(place) {
                prop_assert_eq!(moment(&clocks, &entry), record);
                prop_assert!(record >= truly);
            } else {
                prop_assert_eq!(clocks.dated(&entry), None);
            }
        }

        /// Property (never early): a damaged file of the system's, begun at
        /// `head` in its sequence and followed by the next of its kind at
        /// `head + span`, among records of the sequence each stamped by a
        /// set clock -- later in the sequence later in time -- is dated by
        /// the first record at or after that next head, which every entry
        /// of the damaged file was written before; not at all where none
        /// lies there; and one that could not be opened never.
        #[test]
        fn a_damaged_file_is_never_dated_before_its_last_entry_was_written(
            gaps in proptest::collection::vec(1u64..1_000_000_000_000, 1..8),
            head in 0u64..60,
            span in 1u64..60,
        ) {
            let mut clocks = Clocks::default();
            let mut at = RAISED;
            let mut records = Vec::new();
            for (index, gap) in gaps.iter().enumerate() {
                at += gap;
                let seqnum = 10 * u64::try_from(index).unwrap_or(0) + 10;
                let boot = [u8::try_from(index).unwrap_or(0) + 100; 16];
                clocks.recorded(stamp(boot, seqnum, at, 18 * SECOND), Record::Now(Leap::None));
                records.push((seqnum, at));
            }
            let began = |seqnum| {
                Some(Began {
                    kind: "system".to_owned(),
                    sequence: SEQUENCE,
                    seqnum,
                })
            };
            let next = Kept {
                began: began(head + span),
                ..file("system@next.journal", true, stamp(BOOT, head + span, at, SECOND))
            };
            for why in [Unreadable::Opened, Unreadable::Damaged] {
                let damaged = Kept {
                    path: PathBuf::from("system@damaged.journal"),
                    archived: true,
                    newest: Newest::Unread { named: 0, why },
                    size: SIZE,
                    began: began(head),
                };
                let dated = damaged.dated(&[damaged.clone(), next.clone()], Dating::Recorded(&clocks));
                let bound = records.iter().find(|(seqnum, _)| *seqnum >= head + span);
                if let (Unreadable::Damaged, Some(&(seqnum, record))) = (why, bound) {
                    prop_assert!(seqnum >= head + span);
                    prop_assert_eq!(dated.map(Dated::moment), Some(record));
                } else {
                    prop_assert_eq!(dated, None);
                }
            }
        }

        /// Property: what is removed by the stamps is exactly the archives
        /// whose newest entry is older than the days kept, oldest first.
        #[test]
        fn what_is_removed_is_exactly_the_archives_older_than_the_days_kept(
            files in proptest::collection::vec((any::<bool>(), 0u64..400), 0..12),
            now in 200u64..800,
            days in 1u64..200,
        ) {
            let kept: Vec<Kept> = files
                .iter()
                .enumerate()
                .map(|(index, (archived, day))| {
                    let boot = [u8::try_from(index).unwrap_or(0); 16];
                    let seqnum = u64::try_from(index).unwrap_or(0);
                    let newest = stamp(boot, seqnum, RAISED + day * DAY, SECOND);
                    file(&format!("{index}"), *archived, newest)
                })
                .collect();
            let now = RAISED + now * DAY;
            let gone = judged(&kept, Dating::Stamped, now, days * DAY, None).expired;
            let wanted: Vec<&Kept> = kept
                .iter()
                .filter(|file| {
                    file.archived && now.saturating_sub(file.newest.stamped()) > days * DAY
                })
                .collect();
            prop_assert_eq!(gone.len(), wanted.len());
            for removed in &gone {
                prop_assert!(wanted.iter().any(|file| file.path == removed.path));
            }
            prop_assert!(
                gone.windows(2).all(|pair| pair[0].dated.moment() <= pair[1].dated.moment())
            );
        }
    }
}
