// SPDX-License-Identifier: Apache-2.0

//! The executor's ledger: every act it decided, and how, an entry each --
//! the leaves of a log of the one log engine, `atomos-ledger` (decision
//! 0307, amending 0097): a leaf's place in the log is the entry's, the log's
//! Merkle tree what binds each entry to every other, its checkpoint what is
//! signed and what the anchor in the TPM records (`anchored`).
//!
//! The counts are a function of the ledger and the clock alone
//! ([`crate::decision`]): there is no counter beside it to reset, and a
//! restart reads what was written before it. An act's entry says what was
//! done (`act`): its class, its actor, its weight, the objects it touched
//! -- the administrators added or removed, the version published, the
//! limits raised -- the SHA-256 of the statement it came in and the outcome:
//! executed, executed as a response ([`Outcome::Responded`]), executed past
//! a limit by an administrator of full rights ([`Outcome::Exceeded`]),
//! planned or released by an approval, or blocked -- by the actor's own
//! count, or for a consent ([`Block`]). A statement executed past a limit
//! stays open until a second administrator acknowledges it
//! (`acknowledged`, [`Record::Acknowledged`]). An entry is a leaf, its
//! clocks first:
//!
//! ```text
//! 1734300000000 nts 5e9a...2e3f:912000 13673142 act publications nick 1 20261216t0100z 9f86...0a08 executed
//! 1734300000000 nts 5e9a...2e3f:912000 13673142 act administrator_grants nick 2 anna,ben 9f86...0a08 blocked consent
//! 1734300900000 nts 5e9a...2e3f:1812000 14573142 act administrator_grants nick 2 anna,ben 9f86...0a08 released cleo,nick
//! 1734301800000 nts 5e9a...2e3f:2712000 15473142 act publications nick 1 20261216T0200Z 3c1e...7b20 exceeded
//! 1734302700000 nts 5e9a...2e3f:3612000 16373142 acknowledged 3c1e...7b20 cleo
//! ```
//!
//! **Never taken for one with nothing in it.** A ledger that does not
//! read, one that its anchor in the TPM shows cut, and one whose TPM clock
//! went back, each begins an epoch with an entry that says why (`broken`):
//! until a day has passed since, the longest window any count looks back
//! over, every act counted is taken as past its limit -- an owner's executed
//! and alerted, anyone else's held for an approval -- and every entry before
//! it counts as made no later than it ([`Ledger::ages`]).
//!
//! **Written only as it reads.** An entry is appended only where its leaf
//! reads back as the entry itself ([`Ledger::append`]): an approval
//! recorded with nobody who signed it, a weight of nought, a name with a
//! space -- each refused before it is kept, rather than kept as a leaf the
//! next pass cannot read, which would begin an epoch.
//!
//! **Kept for the security evidence's period, by authenticated time.** Its
//! entries are of that retention class (decision 0160: the ledgers'
//! records, `DataKind::LedgerRecords` in atomos-config), and its keeper
//! ([`Ledger::kept`]) takes away only what is past the project's period
//! for it by a wall clock NTS set both when the entry was made and now --
//! never by a clock that was not authenticated, which a person could have
//! set forward -- and past every window the brake counts by its own clocks,
//! so that no count changes -- but while an epoch is a day old or less,
//! which dates every entry before it at itself and holds every act
//! whatever the counts, and under a wall clock set back past the period,
//! which dates them now. The last decision of a statement still blocked,
//! and the acts of one executed past a limit that nobody acknowledged, are
//! carried forward first (`carried`), never counted again -- so that
//! waiting is no release, and no acknowledgement, past any period. The log
//! takes away whole tiles of 256 leaves alone; so
//! a tile is closed with padding -- empty leaves -- once its first entry is
//! a tenth of the period old, and no entry outlives its period by more than
//! that tenth.
//!
//! The project's record of what it published ([`Ledger::text`]) is the
//! same entries, a leaf a line, under a first line of its own and over the
//! SHA-256 of them: advice the command line keeps, no log of the engine.

use std::fmt::Write as _;

use atomos_dns::name::{LONGEST_LABEL, is_name};

use crate::class::Class;
use crate::clock::{Reading, authenticated, elapsed};
use crate::limits::Window;
use crate::names;

/// The first line of the project's record of a machine: what it is, by
/// its name alone -- no number of a form, as none is written before 1.0
/// (Q-535).
pub const FIRST_LINE: &str = "atomos-brake-record";

/// What the last line of the project's record begins with, before the
/// SHA-256 of every line above it: a record changed by hand -- a line
/// edited, a merge that kept both sides -- reads as such, and is taken back
/// from the repository rather than counted. No proof against a person who
/// sums again: the record is advice, and the repository its history.
pub const SUMMED: &str = "sha256";

/// The name the recovery key signs and is replaced under, in an approval's
/// signers and among an act's objects: no name of the project's, which is
/// lowercase letters, digits and hyphens alone.
pub const RECOVERY: &str = "+recovery";

/// Who signed, `by`, said for a person: each administrator by name, the
/// recovery key as such, joined by `and`.
#[must_use]
pub fn signers_said(by: &[String]) -> String {
    by.iter()
        .map(|name| {
            if name == RECOVERY {
                "the recovery key"
            } else {
                name.as_str()
            }
        })
        .collect::<Vec<_>>()
        .join(" and ")
}

/// One entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its place, from nought: its leaf's index in the log.
    pub index: u64,
    /// When it was made.
    pub at: Reading,
    /// What it records.
    pub record: Record,
}

/// What an entry records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Record {
    /// Acts of one class, by one actor, in one statement, and what was
    /// decided of them.
    Act(Acted),
    /// An act's decision carried forward from an entry its keeper takes
    /// away: what was decided of a statement, never counted again.
    Carried(Acted),
    /// An epoch begun: no count before it is known.
    Broken(Cause),
    /// A statement executed past a limit, acknowledged: its alert closed by
    /// an approval naming it, signed by a second person
    /// ([`crate::approval::Approvers::acknowledge`]).
    Acknowledged {
        /// The SHA-256 of the statement.
        statement: [u8; 32],
        /// Who signed the approval, by name, [`RECOVERY`] for the recovery
        /// key.
        by: Vec<String>,
    },
}

/// Why an epoch was begun.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cause {
    /// The ledger did not read, and was put aside: the SHA-256 of its
    /// head as it was found.
    Unread {
        /// The SHA-256 of what was put aside.
        ledger: [u8; 32],
    },
    /// The ledger's last anchor is behind its counter in the TPM, or ahead
    /// of it by more than the one count a pass makes: a tail cut, or the
    /// ledger put back to an earlier copy.
    Anchor,
    /// The TPM's clock went back, by which every entry was measured.
    Clock,
}

impl Cause {
    /// The words the ledger writes it with, after `broken`.
    fn written(&self) -> String {
        match self {
            Self::Unread { ledger } => format!("unread {}", hex::encode(ledger)),
            Self::Anchor => "anchor".to_owned(),
            Self::Clock => "clock".to_owned(),
        }
    }

    /// Why, said for a person.
    #[must_use]
    pub fn said(&self) -> &'static str {
        match self {
            Self::Unread { .. } => "the ledger did not read, and was put aside",
            Self::Anchor => "the ledger disagrees with its anchor in the TPM",
            Self::Clock => "the TPM's clock went back",
        }
    }
}

/// Acts of one class, by one actor, in one statement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Acted {
    /// Their class.
    pub class: Class,
    /// Who made them: an administrator, by name.
    pub actor: String,
    /// How many objects they affect.
    pub weight: u64,
    /// The objects, by name, in the order the executor found them: none
    /// where the executor names none.
    pub objects: Vec<String>,
    /// The SHA-256 of the statement they came in, as it was handed over.
    pub statement: [u8; 32],
    /// What was decided.
    pub outcome: Outcome,
}

/// What was decided of acts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Executed, and counted.
    Executed,
    /// Executed as a response -- a key revoked by its own holder, a
    /// containment -- counted, and never blocked.
    Responded,
    /// Executed past a limit, or while an epoch left the count unknown, by
    /// an administrator of full rights, whom no count blocks (the owner,
    /// 2026-12-24 14:52): counted, said, and an alert open until a second
    /// administrator acknowledges it ([`Record::Acknowledged`]).
    Exceeded,
    /// Executed under an approval signed before any block: a plan.
    Planned {
        /// Who signed it, by name, [`RECOVERY`] for the recovery key.
        by: Vec<String>,
    },
    /// Executed under an approval signed after a block: a release.
    Released {
        /// Who signed it, by name, [`RECOVERY`] for the recovery key.
        by: Vec<String>,
    },
    /// Not executed, waiting for an approval: why.
    Blocked(Block),
}

/// Why acts were blocked: by the actor's own count -- an actor of scoped
/// rights, a service or a device, as no count blocks an administrator of
/// full rights -- or for a consent: one the acts want by their kind, an
/// approval wanted past the project's count, which every actor's acts
/// fill, or past an epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Block {
    /// The actor's own count past a limit, in either window.
    Count,
    /// A consent wanted: four eyes or the recovery key, by the acts' kind,
    /// by the project's count, or by an epoch begun.
    Consent,
}

impl Block {
    /// The word the ledger writes it with, after `blocked`.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Count => "count",
            Self::Consent => "consent",
        }
    }
}

impl Outcome {
    /// Every word, in the order the metrics expose them.
    pub const WORDS: [&str; 6] = [
        "executed",
        "responded",
        "exceeded",
        "planned",
        "released",
        "blocked",
    ];

    /// The word the ledger and the metrics write it with.
    #[must_use]
    pub fn word(&self) -> &'static str {
        match self {
            Self::Executed => "executed",
            Self::Responded => "responded",
            Self::Exceeded => "exceeded",
            Self::Planned { .. } => "planned",
            Self::Released { .. } => "released",
            Self::Blocked(_) => "blocked",
        }
    }

    /// Whether the acts were done, and so count: every outcome but a block.
    #[must_use]
    pub fn done(&self) -> bool {
        !self.blocked()
    }

    /// Whether the acts were blocked, by count or for a consent.
    #[must_use]
    pub fn blocked(&self) -> bool {
        matches!(self, Self::Blocked(_))
    }
}

impl Acted {
    /// Its fields as an entry writes them, after `act` or `carried`.
    fn written(&self) -> String {
        let objects = if self.objects.is_empty() {
            "-".to_owned()
        } else {
            self.objects.join(",")
        };
        let mut line = format!(
            "{} {} {} {objects} {} {}",
            self.class.word(),
            self.actor,
            self.weight,
            hex::encode(self.statement),
            self.outcome.word()
        );
        match &self.outcome {
            Outcome::Planned { by } | Outcome::Released { by } => {
                let _ = write!(line, " {}", by.join(","));
            }
            Outcome::Blocked(block) => {
                let _ = write!(line, " {}", block.word());
            }
            Outcome::Executed | Outcome::Responded | Outcome::Exceeded => {}
        }
        line
    }
}

impl Entry {
    /// Its leaf, as the log holds it: its clocks, then its record.
    #[must_use]
    pub fn leaf(&self) -> String {
        let record = match &self.record {
            Record::Act(acted) => format!("act {}", acted.written()),
            Record::Carried(acted) => format!("carried {}", acted.written()),
            Record::Broken(cause) => format!("broken {}", cause.written()),
            Record::Acknowledged { statement, by } => {
                format!("acknowledged {} {}", hex::encode(statement), by.join(","))
            }
        };
        format!("{} {record}", self.at.written())
    }

    /// The acts it records as decided -- carried forward or not.
    #[must_use]
    pub fn acted(&self) -> Option<&Acted> {
        match &self.record {
            Record::Act(acted) | Record::Carried(acted) => Some(acted),
            Record::Broken(_) | Record::Acknowledged { .. } => None,
        }
    }
}

/// An executor's ledger, as a pass reads it from its log and adds to it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ledger {
    /// Its entries, oldest first: those read, then those appended.
    entries: Vec<Entry>,
    /// The place of the first leaf read: the minimum the log's head signs,
    /// below which nothing is read.
    from: u64,
    /// How many leaves the log has, padding among them, with the ones
    /// appended.
    size: u64,
    /// The leaves appended since it was read, in order: each entry's, and
    /// the padding's.
    appended: Vec<Vec<u8>>,
    /// The count the log's last checkpoint anchors it at, where one does.
    anchored: Option<u64>,
}

impl Ledger {
    /// The ledger whose log's leaves from the place `from` on are `leaves`,
    /// its last checkpoint anchored at `anchored`: an empty leaf is padding,
    /// any other an entry.
    ///
    /// # Errors
    ///
    /// [`Error::Leaf`] for a leaf that is no entry in its one way of being
    /// written.
    pub fn of_leaves(from: u64, leaves: &[Vec<u8>], anchored: Option<u64>) -> Result<Self, Error> {
        let mut entries = Vec::new();
        for (index, leaf) in (from..).zip(leaves) {
            if leaf.is_empty() {
                continue;
            }
            entries.push(entry(index, leaf).ok_or(Error::Leaf { index })?);
        }
        Ok(Self {
            entries,
            from,
            size: from + leaves.len() as u64,
            appended: Vec::new(),
            anchored,
        })
    }

    /// A ledger begun anew where the one before, whose head was `broken`,
    /// did not read: its one entry says so, made `at`.
    #[must_use]
    pub fn anew(broken: &[u8], at: Reading) -> Self {
        let mut ledger = Self::default();
        // An epoch's entry is digits and a digest alone, and always reads
        // back (the round trip's property test).
        let cause = Record::Broken(Cause::Unread {
            ledger: atomos_cryptography::digest::content(broken),
        });
        let _ = ledger.append(at, cause);
        ledger
    }

    /// Its entries, oldest first.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// How many leaves its log has had, padding among them: one above the
    /// last one's place, nought for none.
    #[must_use]
    pub fn length(&self) -> u64 {
        self.size
    }

    /// The place of the first leaf it read: the minimum its log's head
    /// signs.
    #[must_use]
    pub fn from(&self) -> u64 {
        self.from
    }

    /// The leaves appended since it was read, in order: what its keeper
    /// appends to the log, as one checkpoint.
    #[must_use]
    pub fn appended(&self) -> &[Vec<u8>] {
        &self.appended
    }

    /// The count its log's last checkpoint anchors it at: none where it was
    /// never anchored.
    #[must_use]
    pub fn anchor(&self) -> Option<u64> {
        self.anchored
    }

    /// The reading of its last entry: none where it has none.
    #[must_use]
    pub fn last_reading(&self) -> Option<&Reading> {
        self.entries.last().map(|entry| &entry.at)
    }

    /// `record` added, made `at`, at the next place -- where its leaf reads
    /// back as the entry itself, so that the ledger kept is always one its
    /// next reader reads as it is.
    ///
    /// # Errors
    ///
    /// [`Error::Unwritable`] for a record the ledger cannot say in its one
    /// way of being written: an approval recorded with nobody who signed
    /// it, a weight of nought, an actor or a signer that is no name of the
    /// project's, an object with a space or a comma. Nothing is added.
    pub fn append(&mut self, at: Reading, record: Record) -> Result<(), Error> {
        let entry = Entry {
            index: self.size,
            at,
            record,
        };
        let leaf = entry.leaf();
        if self::entry(entry.index, leaf.as_bytes()).as_ref() != Some(&entry) {
            return Err(Error::Unwritable { leaf });
        }
        self.entries.push(entry);
        self.appended.push(leaf.into_bytes());
        self.size += 1;
        Ok(())
    }

    /// What was decided last of `class`'s acts in the statement whose
    /// SHA-256 is `statement`: none where it was never decided here.
    #[must_use]
    pub fn decided(&self, statement: &[u8; 32], class: Class) -> Option<&Outcome> {
        self.entries.iter().rev().find_map(|entry| {
            entry
                .acted()
                .filter(|acted| acted.statement == *statement && acted.class == class)
                .map(|acted| &acted.outcome)
        })
    }

    /// Whom `actor` added, gave another key or extended the days of, in
    /// acts done a day ago or less as of `now`: no co-signer of `actor`'s,
    /// as a door a key made for itself opens no second pair of eyes
    /// ([`crate::approval::Approvers::consent`]).
    #[must_use]
    pub fn granted(&self, actor: &str, now: &Reading) -> Vec<String> {
        let mut granted: Vec<String> = Vec::new();
        for (entry, age) in self.entries.iter().zip(self.ages(now)) {
            if let Record::Act(acted) = &entry.record
                && acted.class == Class::AdministratorGrants
                && acted.actor == actor
                && acted.outcome.done()
                && age < Window::Day.milliseconds()
            {
                for object in &acted.objects {
                    if !granted.contains(object) {
                        granted.push(object.clone());
                    }
                }
            }
        }
        granted
    }

    /// The acts executed past a limit whose statement no approval
    /// acknowledged since, oldest first: each an alert open until a second
    /// administrator acknowledges it (the owner, 2026-12-24 14:52; Q-353's
    /// "open until a second person acknowledges it").
    #[must_use]
    pub fn unacknowledged(&self) -> Vec<&Acted> {
        self.entries
            .iter()
            .enumerate()
            .filter_map(|(place, entry)| Some((place, entry.acted()?)))
            .filter(|(place, acted)| {
                acted.outcome == Outcome::Exceeded
                    && self.acknowledgement(*place, &acted.statement).is_none()
            })
            .map(|(_, acted)| acted)
            .collect()
    }

    /// Who acknowledged the statement `statement` in the entries after
    /// `place`, the first who did: none where its alert is open. Nothing
    /// else closes it -- not a later act of the statement (the security
    /// review, finding 12).
    fn acknowledgement(&self, place: usize, statement: &[u8; 32]) -> Option<&[String]> {
        self.entries[place + 1..]
            .iter()
            .find_map(|later| match &later.record {
                Record::Acknowledged { statement: of, by } if of == statement => {
                    Some(by.as_slice())
                }
                _ => None,
            })
    }

    /// Who acknowledged the statement `statement`, executed past a limit,
    /// where anyone did: the signers of the first acknowledgement after its
    /// last act past a limit -- none where it is open, as
    /// [`Ledger::unacknowledged`] says, or was never past a limit.
    #[must_use]
    pub fn acknowledged(&self, statement: &[u8; 32]) -> Option<&[String]> {
        let place = self.entries.iter().rposition(|entry| {
            entry.acted().is_some_and(|acted| {
                acted.statement == *statement && acted.outcome == Outcome::Exceeded
            })
        })?;
        self.acknowledgement(place, statement)
    }

    /// The same as it was before the entry at `place`: its entries before
    /// it, as an act there was judged against them, its log as long as it
    /// was then, nothing appended.
    #[must_use]
    pub(crate) fn before(&self, place: usize) -> Self {
        let place = place.min(self.entries.len());
        Self {
            entries: self.entries[..place].to_vec(),
            from: self.from,
            size: self
                .entries
                .get(place)
                .map_or(self.size, |entry| entry.index),
            appended: Vec::new(),
            anchored: self.anchored,
        }
    }

    /// How long ago each entry was made as of `now`, in the order of the
    /// entries: the least the clocks say ([`elapsed`]), and no less than
    /// the last epoch begun after it -- an entry before a `broken` one is
    /// measured by no clock that was sound, and counts as made then.
    #[must_use]
    pub fn ages(&self, now: &Reading) -> Vec<u64> {
        let mut ages = vec![0; self.entries.len()];
        let mut epoch: u64 = 0;
        for (place, entry) in self.entries.iter().enumerate().rev() {
            let age = elapsed(&entry.at, now).max(epoch);
            if matches!(entry.record, Record::Broken(_)) {
                epoch = epoch.max(age);
            }
            ages[place] = age;
        }
        ages
    }

    /// How long ago each entry was made at least as of `now`, by
    /// authenticated time alone, in the order of the entries: the wall
    /// clock NTS set both when it or a later entry was made and now
    /// ([`authenticated`]) -- an entry was made no later than every entry
    /// after it -- and none where no such reading exists.
    #[must_use]
    pub fn authenticated_ages(&self, now: &Reading) -> Vec<Option<u64>> {
        let mut ages = vec![None; self.entries.len()];
        let mut later: Option<u64> = None;
        for (place, entry) in self.entries.iter().enumerate().rev() {
            later = later.max(authenticated(&entry.at, now));
            ages[place] = later;
        }
        ages
    }

    /// The epoch begun a day ago or less, by every clock, as of `now`:
    /// while one was, no count can be known.
    #[must_use]
    pub fn unsound(&self, now: &Reading) -> Option<Cause> {
        self.entries
            .iter()
            .zip(self.ages(now))
            .rev()
            .find_map(|(entry, age)| match entry.record {
                Record::Broken(cause) if age < Window::Day.milliseconds() => Some(cause),
                _ => None,
            })
    }

    /// The ledger kept for `period` milliseconds as of `now`, its log's
    /// tiles `width` leaves wide: what its keeper appends -- padding, then
    /// the entries carried forward -- and the place below which its log
    /// takes every entry away, the minimum it signs.
    ///
    /// 1. **The open tile closed** where its first entry is a tenth of
    ///    `period` old by authenticated time ([`Ledger::authenticated_ages`]):
    ///    padding fills it, so that the log can take it away whole a tenth
    ///    of the period after its last entry's.
    /// 2. **The minimum**: the place of the first entry not both past
    ///    `period` by authenticated time and past the day by the brake's
    ///    own clocks ([`Ledger::ages`]) -- out of every window -- or the
    ///    ledger's end where every entry is.
    /// 3. **Carried forward**, made `now`, from the entries below it: the
    ///    last decision of a statement still blocked, and every act of one
    ///    executed past a limit that nobody acknowledged.
    ///
    /// Without authenticated time nothing is past its period, and the
    /// minimum stays where it is.
    ///
    /// # Errors
    ///
    /// As [`Ledger::append`], for an entry carried that it refuses -- none
    /// that was appended or read: nothing is carried then, the padding
    /// stays appended.
    pub fn kept(&mut self, now: &Reading, (period, width): (u64, u64)) -> Result<u64, Error> {
        let open = self.size % width.max(1);
        let tenth = period / 10;
        let opened = self.size - open;
        let first = self.entries.iter().position(|entry| entry.index >= opened);
        let authenticated = self.authenticated_ages(now);
        if open > 0
            && first
                .and_then(|place| authenticated[place])
                .is_some_and(|age| age >= tenth)
        {
            for _ in open..width {
                self.appended.push(Vec::new());
            }
            self.size += width - open;
        }
        let ages = self.ages(now);
        let past = authenticated
            .iter()
            .zip(&ages)
            .take_while(|(authenticated, age)| {
                authenticated.is_some_and(|age| age >= period)
                    && **age >= Window::Day.milliseconds()
            })
            .count();
        let minimum = self
            .entries
            .get(past)
            .map_or(self.size, |entry| entry.index)
            .max(self.from);
        let mut carried: Vec<Acted> = Vec::new();
        for (place, entry) in self.entries[..past].iter().enumerate() {
            let Some(acted) = entry.acted() else { continue };
            let later = &self.entries[place + 1..];
            let last = !later.iter().any(|later| {
                later.acted().is_some_and(|other| {
                    other.statement == acted.statement && other.class == acted.class
                })
            });
            let open = acted.outcome == Outcome::Exceeded
                && self.acknowledgement(place, &acted.statement).is_none();
            if (last && acted.outcome.blocked()) || open {
                carried.push(acted.clone());
            }
        }
        let mut carrying = self.clone();
        for acted in carried {
            carrying.append(*now, Record::Carried(acted))?;
        }
        *self = carrying;
        Ok(minimum)
    }

    /// The project's record of a machine, as it is written: its first line,
    /// each entry's leaf, and the SHA-256 of all that ([`SUMMED`]).
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = format!("{FIRST_LINE}\n");
        for entry in &self.entries {
            let _ = writeln!(text, "{}", entry.leaf());
        }
        let sum = hex::encode(atomos_cryptography::digest::content(text.as_bytes()));
        let _ = writeln!(text, "{SUMMED} {sum}");
        text
    }

    /// The project's record `bytes` hold, as [`Ledger::text`] writes it:
    /// its entries at the places of their lines, from nought.
    ///
    /// # Errors
    ///
    /// [`Error::Text`] for what is not text, [`Error::Form`] for a first
    /// line that is not a record's, [`Error::Sum`] for a last line that is
    /// not the SHA-256 of what is before it, and [`Error::Line`] for an
    /// entry that is not in its one way of being written.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let text = std::str::from_utf8(bytes).map_err(|_| Error::Text)?;
        let mut lines = text.split_inclusive('\n');
        if lines.next() != Some(&format!("{FIRST_LINE}\n")) {
            return Err(Error::Form);
        }
        let (summed, sum) = text
            .strip_suffix('\n')
            .and_then(|text| text.rsplit_once('\n'))
            .ok_or(Error::Sum)?;
        let summed = &text[..=summed.len()];
        if sum
            != format!(
                "{SUMMED} {}",
                hex::encode(atomos_cryptography::digest::content(summed.as_bytes()))
            )
        {
            return Err(Error::Sum);
        }
        let mut entries: Vec<Entry> = Vec::new();
        let leaves = summed[FIRST_LINE.len() + 1..].split_inclusive('\n');
        for (index, line) in (0..).zip(leaves) {
            let entry = line
                .strip_suffix('\n')
                .and_then(|leaf| entry(index, leaf.as_bytes()))
                .ok_or(Error::Line {
                    line: usize::try_from(index)
                        .unwrap_or(usize::MAX)
                        .saturating_add(2),
                })?;
            entries.push(entry);
        }
        Ok(Self {
            size: entries.len() as u64,
            entries,
            ..Self::default()
        })
    }
}

/// The entry at `index` whose leaf is `leaf`, in its one way of being
/// written.
fn entry(index: u64, leaf: &[u8]) -> Option<Entry> {
    let line = std::str::from_utf8(leaf).ok()?;
    let words: Vec<&str> = line.split(' ').collect();
    let (&[wall, synchronised, boot, tpm, kind], rest) = words.split_first_chunk::<5>()?;
    let at = Reading::of_fields([wall, synchronised, boot, tpm])?;
    let record = match (kind, rest) {
        ("act", fields) => Record::Act(acted(fields)?),
        ("carried", fields) => Record::Carried(acted(fields)?),
        ("broken", &["unread", ledger]) => Record::Broken(Cause::Unread {
            ledger: names::digest(ledger)?,
        }),
        ("broken", &["anchor"]) => Record::Broken(Cause::Anchor),
        ("broken", &["clock"]) => Record::Broken(Cause::Clock),
        ("acknowledged", &[statement, by]) => Record::Acknowledged {
            statement: names::digest(statement)?,
            by: signers(by)?,
        },
        _ => return None,
    };
    Some(Entry { index, at, record })
}

/// The acts `fields` say, after `act` or `carried`.
fn acted(fields: &[&str]) -> Option<Acted> {
    let &[
        class,
        actor,
        weight,
        objects,
        statement,
        outcome,
        ref approvers @ ..,
    ] = fields
    else {
        return None;
    };
    let by = signers;
    let outcome = match (outcome, approvers) {
        ("executed", []) => Outcome::Executed,
        ("responded", []) => Outcome::Responded,
        ("exceeded", []) => Outcome::Exceeded,
        ("blocked", &["count"]) => Outcome::Blocked(Block::Count),
        ("blocked", &["consent"]) => Outcome::Blocked(Block::Consent),
        ("planned", &[written]) => Outcome::Planned { by: by(written)? },
        ("released", &[written]) => Outcome::Released { by: by(written)? },
        _ => return None,
    };
    let objects = match objects {
        "-" => Vec::new(),
        written => written
            .split(',')
            .map(|object| names::is_object(object).then(|| object.to_owned()))
            .collect::<Option<Vec<String>>>()?,
    };
    Some(Acted {
        class: class.parse().ok()?,
        actor: is_name(actor, LONGEST_LABEL).then(|| actor.to_owned())?,
        weight: count(weight)?,
        objects,
        statement: names::digest(statement)?,
        outcome,
    })
}

/// Who signed, as `written` names them: one at least, each a signer's name,
/// none twice.
fn signers(written: &str) -> Option<Vec<String>> {
    let by = written
        .split(',')
        .map(|name| names::is_signer(name).then(|| name.to_owned()))
        .collect::<Option<Vec<String>>>()?;
    let unique = by
        .iter()
        .enumerate()
        .all(|(place, name)| !by[..place].contains(name));
    unique.then_some(by)
}

/// A count, written without a leading nought, of one at least.
fn count(written: &str) -> Option<u64> {
    let parsed: u64 = written.parse().ok()?;
    (parsed >= 1 && parsed.to_string() == written).then_some(parsed)
}

/// Why a ledger or a record does not read, or an entry is not kept.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Not text.
    #[error("the brake's record is not text")]
    Text,
    /// Not a record.
    #[error("the brake's record does not begin with {FIRST_LINE:?}")]
    Form,
    /// A record whose last line is not the SHA-256 of what is before it.
    #[error(
        "the brake's record does not end with {SUMMED:?} and the SHA-256 of every line above \
         it"
    )]
    Sum,
    /// A line of a record not in its one way of being written.
    #[error("line {line} of the brake's record is no entry")]
    Line {
        /// Its number, from one.
        line: usize,
    },
    /// A leaf of the log that is neither padding nor an entry.
    #[error("leaf {index} of the brake's ledger is no entry")]
    Leaf {
        /// Its place in the log.
        index: u64,
    },
    /// A record the ledger cannot write as it reads.
    #[error(
        "the brake's ledger cannot keep {leaf:?}: it would not read back as the entry it is \
         -- an approval or an acknowledgement with nobody who signed it, a weight of nought, \
         or a name that is none"
    )]
    Unwritable {
        /// The leaf it would be.
        leaf: String,
    },
}

#[cfg(test)]
mod tests {

    use super::{
        Acted, Block, Cause, Entry, Error, FIRST_LINE, Ledger, Outcome, RECOVERY, Record, SUMMED,
    };
    use crate::class::Class;
    use crate::clock::{Boot, Reading};
    use crate::decision::counted;
    use crate::limits::Window;

    const DAY: u64 = 86_400_000;

    /// The tiles of atomos-ledger, 256 leaves wide.
    const WIDTH: u64 = 256;

    fn at(since: u64) -> Reading {
        Reading {
            wall: 1_734_300_000_000 + i64::try_from(since).expect("small"),
            synchronised: true,
            boot: Some(Boot { id: [7; 16], since }),
            tpm: Some(since),
        }
    }

    fn acted(class: Class, statement: u8, outcome: Outcome) -> Acted {
        Acted {
            class,
            actor: "nick".to_owned(),
            weight: 3,
            objects: vec!["anna".to_owned(), "ben".to_owned(), "cleo".to_owned()],
            statement: [statement; 32],
            outcome,
        }
    }

    fn act(class: Class, statement: u8, outcome: Outcome) -> Record {
        Record::Act(acted(class, statement, outcome))
    }

    fn ledger() -> Ledger {
        let mut ledger = Ledger::default();
        ledger
            .append(
                at(1_000),
                act(Class::AdministratorGrants, 1, Outcome::Executed),
            )
            .expect("appended");
        ledger
            .append(
                at(2_000),
                act(
                    Class::AdministratorGrants,
                    2,
                    Outcome::Blocked(Block::Count),
                ),
            )
            .expect("appended");
        ledger
            .append(
                at(3_000),
                act(
                    Class::AdministratorGrants,
                    2,
                    Outcome::Released {
                        by: vec!["anna".to_owned(), RECOVERY.to_owned()],
                    },
                ),
            )
            .expect("appended");
        ledger
    }

    /// The ledger its log holds once `ledger`'s appended leaves were
    /// appended to `leaves` -- every leaf the log ever had -- and its head
    /// signs `minimum`: what the next pass reads.
    fn logged(leaves: &mut Vec<Vec<u8>>, ledger: &Ledger, minimum: u64) -> Ledger {
        leaves.extend(ledger.appended().iter().cloned());
        let from = usize::try_from(minimum).expect("small");
        Ledger::of_leaves(minimum, &leaves[from..], ledger.anchor()).expect("it reads")
    }

    #[test]
    fn the_recovery_key_is_said_as_such_among_who_signed() {
        assert_eq!(
            super::signers_said(&["anna".to_owned(), super::RECOVERY.to_owned()]),
            "anna and the recovery key"
        );
        assert_eq!(super::signers_said(&["anna".to_owned()]), "anna");
    }

    /// Verifies: REQ-UPDATE-101. Technique: syntax. Oracle: relation (the round trip).
    #[test]
    fn a_ledger_s_leaves_read_back_as_its_entries_at_their_places() {
        let mut ledger = ledger();
        ledger
            .append(
                at(5_000),
                Record::Carried(acted(
                    Class::Publications,
                    3,
                    Outcome::Planned {
                        by: vec!["anna".to_owned()],
                    },
                )),
            )
            .expect("appended");
        ledger
            .append(at(6_000), act(Class::Weakenings, 4, Outcome::Responded))
            .expect("appended");
        let leaves = ledger.appended().to_vec();
        assert_eq!(leaves.len(), 5);
        let released = String::from_utf8(leaves[2].clone()).expect("text");
        assert_eq!(
            released,
            format!(
                "1734300003000 nts {}:3000 3000 act administrator_grants nick 3 anna,ben,cleo {} \
                 released anna,+recovery",
                "07".repeat(16),
                "02".repeat(32)
            )
        );
        assert!(
            String::from_utf8_lossy(&leaves[3]).contains(" carried publications nick 3 "),
            "{leaves:?}"
        );
        // Read back from its log, padding between, anchored: the same
        // entries at the same places, nothing appended yet.
        let mut logged = leaves.clone();
        logged.insert(2, Vec::new());
        let read = Ledger::of_leaves(40, &logged, Some(17)).expect("it reads");
        let places: Vec<u64> = read.entries().iter().map(|entry| entry.index).collect();
        assert_eq!(places, [40, 41, 43, 44, 45]);
        assert_eq!(
            read.entries()
                .iter()
                .map(|entry| (&entry.at, &entry.record))
                .collect::<Vec<_>>(),
            ledger
                .entries()
                .iter()
                .map(|entry| (&entry.at, &entry.record))
                .collect::<Vec<_>>()
        );
        assert_eq!(
            (read.length(), read.from(), read.anchor()),
            (46, 40, Some(17))
        );
        assert_eq!(read.appended(), Vec::<Vec<u8>>::new());
        assert_eq!(read.last_reading(), Some(&at(6_000)));
        assert_eq!(ledger.entries()[4].index, 4);
        assert_eq!(Ledger::default().length(), 0);
        assert_eq!(Ledger::default().anchor(), None);
        assert_eq!(Ledger::default().last_reading(), None);
        // An act that names no objects writes a dash.
        let mut bare = Ledger::default();
        let mut nothing = acted(Class::Deletions, 1, Outcome::Executed);
        nothing.objects.clear();
        bare.append(at(0), Record::Act(nothing)).expect("appended");
        assert!(
            String::from_utf8_lossy(&bare.appended()[0]).contains(" deletions nick 3 - "),
            "{:?}",
            bare.appended()
        );
        assert_eq!(
            Ledger::of_leaves(0, bare.appended(), None)
                .expect("reads")
                .entries(),
            bare.entries()
        );
    }

    #[test]
    fn the_project_s_record_reads_back_as_it_was_written() {
        let ledger = ledger();
        let text = ledger.text();
        assert!(
            text.starts_with(&format!("{FIRST_LINE}\n1734300001000 nts ")),
            "{text}"
        );
        assert_eq!(text.lines().count(), 5);
        let read = Ledger::read(text.as_bytes()).expect("it reads");
        assert_eq!(read.entries(), ledger.entries());
        assert_eq!(read.length(), 3);
        let empty = Ledger::default().text();
        assert_eq!(
            empty,
            format!(
                "{FIRST_LINE}\n{SUMMED} {}\n",
                hex::encode(atomos_cryptography::digest::content(
                    format!("{FIRST_LINE}\n").as_bytes()
                ))
            )
        );
        assert_eq!(Ledger::read(empty.as_bytes()).expect("empty").entries(), []);
        assert!(matches!(Ledger::read(b"ledger\n"), Err(Error::Form)));
        assert!(matches!(Ledger::read(&[0xff]), Err(Error::Text)));
        // A line changed by hand, a sum cut short, a sum missing, the last
        // line's end missing: refused by the sum.
        for spoilt in [
            text.replacen("nick", "eve", 1),
            format!("{}x\n", text.trim_end()),
            format!("{FIRST_LINE}\n"),
            text.trim_end().to_owned(),
        ] {
            assert!(
                matches!(Ledger::read(spoilt.as_bytes()), Err(Error::Sum)),
                "{spoilt}"
            );
        }
        // A line summed again that is no entry.
        let summed = |body: String| {
            let sum = hex::encode(atomos_cryptography::digest::content(body.as_bytes()));
            format!("{body}{SUMMED} {sum}\n")
        };
        let body = text.rsplit_once(SUMMED).expect("summed").0.to_owned();
        assert!(matches!(
            Ledger::read(summed(body.replacen(" executed\n", " done\n", 1)).as_bytes()),
            Err(Error::Line { line: 2 })
        ));
        assert!(matches!(
            Ledger::read(summed(format!("{body}x\n")).as_bytes()),
            Err(Error::Line { line: 5 })
        ));
        assert_eq!(
            Error::Sum.to_string(),
            "the brake's record does not end with \"sha256\" and the SHA-256 of every line \
             above it"
        );
        assert_eq!(Error::Text.to_string(), "the brake's record is not text");
        assert_eq!(
            Error::Form.to_string(),
            "the brake's record does not begin with \"atomos-brake-record\""
        );
        assert_eq!(
            Error::Line { line: 2 }.to_string(),
            "line 2 of the brake's record is no entry"
        );
    }

    /// Verifies: REQ-UPDATE-102. Technique: partition. Oracle: specification.
    #[test]
    fn what_was_decided_last_of_a_statement_is_its_outcome() {
        let ledger = ledger();
        assert_eq!(
            ledger.decided(&[1; 32], Class::AdministratorGrants),
            Some(&Outcome::Executed)
        );
        assert!(matches!(
            ledger.decided(&[2; 32], Class::AdministratorGrants),
            Some(Outcome::Released { .. })
        ));
        assert_eq!(ledger.decided(&[2; 32], Class::AdministratorRemovals), None);
        assert_eq!(ledger.decided(&[3; 32], Class::AdministratorGrants), None);
        let broken = Ledger::anew(b"garbage", at(0));
        assert_eq!(broken.decided(&[1; 32], Class::AdministratorGrants), None);
        assert_eq!(
            Outcome::WORDS,
            [
                Outcome::Executed,
                Outcome::Responded,
                Outcome::Exceeded,
                Outcome::Planned { by: Vec::new() },
                Outcome::Released { by: Vec::new() },
                Outcome::Blocked(Block::Count)
            ]
            .map(|outcome| outcome.word())
        );
        assert!(Outcome::Responded.done() && !Outcome::Blocked(Block::Consent).done());
        // Executed past a limit is done, and counts.
        assert!(Outcome::Exceeded.done() && !Outcome::Exceeded.blocked());
        assert!(Outcome::Blocked(Block::Count).blocked() && !Outcome::Executed.blocked());
    }

    /// Requirement: the owner, 2026-12-24 14:52 -- an act a full
    /// administrator made past a limit stays an alert until a second person
    /// acknowledges it. Technique: state transitions of one statement
    /// (exceeded, acknowledged; exceeded, decided again; another's
    /// acknowledgement). Oracle: the owner's words.
    #[test]
    fn an_act_past_a_limit_stays_open_until_its_statement_is_acknowledged() {
        let mut ledger = ledger();
        ledger
            .append(at(4_000), act(Class::Publications, 5, Outcome::Exceeded))
            .expect("appended");
        ledger
            .append(at(4_001), act(Class::Weakenings, 5, Outcome::Exceeded))
            .expect("appended");
        ledger
            .append(at(4_002), act(Class::Publications, 6, Outcome::Exceeded))
            .expect("appended");
        let open = |ledger: &Ledger| {
            ledger
                .unacknowledged()
                .iter()
                .map(|acted| (acted.class, acted.statement[0]))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            open(&ledger),
            [
                (Class::Publications, 5),
                (Class::Weakenings, 5),
                (Class::Publications, 6)
            ]
        );
        // An acknowledgement closes every act of its statement, and no
        // other statement's; it is written with who signed it, and reads
        // back.
        ledger
            .append(
                at(5_000),
                Record::Acknowledged {
                    statement: [5; 32],
                    by: vec!["anna".to_owned(), RECOVERY.to_owned()],
                },
            )
            .expect("appended");
        assert_eq!(open(&ledger), [(Class::Publications, 6)]);
        let leaf =
            String::from_utf8_lossy(ledger.appended().last().expect("appended")).into_owned();
        assert!(
            leaf.ends_with(&format!(" acknowledged {} anna,+recovery", "05".repeat(32))),
            "{leaf}"
        );
        assert_eq!(
            Ledger::of_leaves(0, ledger.appended(), None)
                .expect("reads")
                .entries(),
            ledger.entries()
        );
        assert_eq!(
            Ledger::read(ledger.text().as_bytes())
                .expect("reads")
                .entries(),
            ledger.entries()
        );
        assert_eq!(ledger.entries().last().and_then(Entry::acted), None);
        // Acknowledged by nobody: refused, as the ledger could not read it.
        let before = ledger.clone();
        assert!(matches!(
            ledger.append(
                at(5_001),
                Record::Acknowledged {
                    statement: [6; 32],
                    by: Vec::new(),
                },
            ),
            Err(Error::Unwritable { .. })
        ));
        assert_eq!(ledger, before);
        // The acts executed past a limit count, as any act done.
        assert!(
            ledger
                .decided(&[6; 32], Class::Publications)
                .is_some_and(Outcome::done)
        );
        // The word each block is written with.
        assert_eq!(
            [Block::Count, Block::Consent].map(Block::word),
            ["count", "consent"]
        );
    }

    /// Verifies: REQ-UPDATE-101. Technique: partition. Oracle: specification.
    #[test]
    fn a_record_that_would_not_read_back_as_itself_is_refused_and_nothing_added() {
        // The security review, finding 4: an approval recorded with nobody
        // who signed it was written as a line no pass could read.
        let unsigned = [
            Outcome::Planned { by: Vec::new() },
            Outcome::Released { by: Vec::new() },
            Outcome::Released {
                by: vec!["anna".to_owned(), "anna".to_owned()],
            },
            Outcome::Planned {
                by: vec!["Anna".to_owned()],
            },
        ];
        let mut ledger = ledger();
        let before = ledger.clone();
        for outcome in unsigned {
            let refused = ledger
                .append(at(4_000), act(Class::Publications, 4, outcome.clone()))
                .expect_err("refused");
            assert!(matches!(refused, Error::Unwritable { .. }), "{outcome:?}");
            assert_eq!(ledger, before, "{outcome:?}");
        }
        let unwritable = [
            Acted {
                weight: 0,
                ..acted(Class::Publications, 4, Outcome::Executed)
            },
            Acted {
                actor: "an na".to_owned(),
                ..acted(Class::Publications, 4, Outcome::Executed)
            },
            Acted {
                actor: String::new(),
                ..acted(Class::Publications, 4, Outcome::Executed)
            },
            // No name of the project's: a digit first, a hyphen last.
            Acted {
                actor: "2nick".to_owned(),
                ..acted(Class::Publications, 4, Outcome::Executed)
            },
            Acted {
                actor: "nick-".to_owned(),
                ..acted(Class::Publications, 4, Outcome::Executed)
            },
            Acted {
                objects: vec!["a b".to_owned()],
                ..acted(Class::Publications, 4, Outcome::Executed)
            },
            Acted {
                objects: vec!["-".to_owned()],
                ..acted(Class::Publications, 4, Outcome::Executed)
            },
            Acted {
                objects: vec!["a,b".to_owned()],
                ..acted(Class::Publications, 4, Outcome::Executed)
            },
        ];
        for acted in unwritable {
            let refused = ledger
                .append(at(4_000), Record::Carried(acted.clone()))
                .expect_err("refused");
            assert!(
                atomos_error::said(&refused).contains("would not read back"),
                "{acted:?}"
            );
            assert_eq!(ledger, before, "{acted:?}");
        }
        // Signed by somebody: kept, and read back.
        ledger
            .append(
                at(4_000),
                act(
                    Class::Publications,
                    4,
                    Outcome::Planned {
                        by: vec![RECOVERY.to_owned()],
                    },
                ),
            )
            .expect("appended");
        assert_eq!(
            Ledger::of_leaves(0, ledger.appended(), None)
                .expect("reads")
                .entries(),
            ledger.entries()
        );
    }

    #[test]
    fn whom_an_actor_granted_in_the_last_day_is_known() {
        let mut ledger = ledger();
        ledger
            .append(
                at(4_000),
                act(Class::AdministratorRemovals, 3, Outcome::Executed),
            )
            .expect("appended");
        // Statement 1 executed, 2 blocked then released: each of the three.
        assert_eq!(ledger.granted("nick", &at(5_000)), ["anna", "ben", "cleo"]);
        assert_eq!(ledger.granted("anna", &at(5_000)), Vec::<String>::new());
        // A day on, no longer.
        assert_eq!(
            ledger.granted("nick", &at(DAY + 3_000)),
            Vec::<String>::new()
        );
        let mut blocked = Ledger::default();
        blocked
            .append(
                at(0),
                act(
                    Class::AdministratorGrants,
                    1,
                    Outcome::Blocked(Block::Consent),
                ),
            )
            .expect("appended");
        assert_eq!(blocked.granted("nick", &at(1)), Vec::<String>::new());
    }

    /// Verifies: REQ-UPDATE-101. Technique: syntax. Oracle: specification.
    #[test]
    fn a_leaf_that_is_no_entry_is_refused_at_its_place() {
        let leaves = ledger().appended().to_vec();
        let leaf = String::from_utf8(leaves[1].clone()).expect("text");
        let refused = |from: &str, to: &str| {
            let changed = leaf.replacen(from, to, 1);
            assert_ne!(changed, leaf, "{from:?}");
            let mut spoilt = leaves.clone();
            spoilt[1] = changed.into_bytes();
            match Ledger::of_leaves(9, &spoilt, None) {
                Err(Error::Leaf { index }) => index,
                other => panic!("{to:?}: {other:?}"),
            }
        };
        for (from, to) in [
            (" act administrator_grants", " act admin_grants"),
            (" act administrator_grants", " deed administrator_grants"),
            (" act administrator_grants", " anchored 17"),
            (" nick 3 ", " Nick 3 "),
            (" nick 3 ", "  3 "),
            (" nick 3 ", " nick 0 "),
            (" 3 anna,ben,cleo ", " "),
            (" 3 anna,ben,cleo ", " 3 anna,,cleo "),
            (" 3 anna,ben,cleo ", " 3 anna,-,cleo "),
            (" blocked count", " blocked anna"),
            (" blocked count", " blocked"),
            (" blocked count", " done"),
            (" blocked count", " exceeded anna"),
            (" 0202", " 02G2"),
            (" 0202", " 0A02"),
            ("1734300002000 ", "1734300002000x "),
            (" nts ", " NTS "),
            ("1734300002000 nts ", ""),
        ] {
            assert_eq!(refused(from, to), 10, "{to:?}");
        }
        let mut released = leaves.clone();
        released[2] = String::from_utf8(leaves[2].clone())
            .expect("text")
            .replacen(" released anna,+recovery", " released anna,anna", 1)
            .into_bytes();
        assert!(matches!(
            Ledger::of_leaves(0, &released, None),
            Err(Error::Leaf { index: 2 })
        ));
        assert!(matches!(
            Ledger::of_leaves(0, &[vec![0xff]], None),
            Err(Error::Leaf { index: 0 })
        ));
        // An acknowledgement of no statement, by nobody, or by one twice.
        let clocks = leaf.split(" act ").next().expect("its clocks");
        let statement = "05".repeat(32);
        for record in [
            "acknowledged 17 anna".to_owned(),
            format!("acknowledged {statement}"),
            format!("acknowledged {statement} "),
            format!("acknowledged {statement} anna,anna"),
            format!("acknowledged {statement} anna extra"),
        ] {
            assert!(
                matches!(
                    Ledger::of_leaves(0, &[format!("{clocks} {record}").into_bytes()], None),
                    Err(Error::Leaf { index: 0 })
                ),
                "{record}"
            );
        }
        let acknowledged = format!("{clocks} acknowledged {statement} anna");
        assert!(Ledger::of_leaves(0, &[acknowledged.into_bytes()], None).is_ok());
        assert_eq!(
            Error::Leaf { index: 7 }.to_string(),
            "leaf 7 of the brake's ledger is no entry"
        );
    }

    /// Verifies: REQ-UPDATE-102. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn an_epoch_holds_every_count_unknown_for_a_day_and_ages_what_came_before() {
        let broken = Ledger::anew(b"what did not read", at(1_000));
        let leaf = String::from_utf8(broken.appended()[0].clone()).expect("text");
        assert!(leaf.contains(" broken unread "), "{leaf}");
        assert_eq!(
            Ledger::of_leaves(0, broken.appended(), None)
                .expect("reads")
                .entries(),
            broken.entries()
        );
        assert!(matches!(
            broken.unsound(&at(1_000)),
            Some(Cause::Unread { .. })
        ));
        assert!(broken.unsound(&at(DAY)).is_some());
        assert_eq!(broken.unsound(&at(DAY + 1_000)), None);
        assert_eq!(ledger().unsound(&at(0)), None);
        assert!(matches!(
            Ledger::of_leaves(
                0,
                &[leaf
                    .replacen(" broken unread ", " broken unread x", 1)
                    .into_bytes()],
                None
            ),
            Err(Error::Leaf { index: 0 })
        ));
        // Every cause reads back, and is said.
        for cause in [Cause::Anchor, Cause::Clock] {
            let mut ledger = ledger();
            ledger
                .append(at(5_000), Record::Broken(cause))
                .expect("appended");
            assert_eq!(
                Ledger::of_leaves(0, ledger.appended(), None)
                    .expect("reads")
                    .entries(),
                ledger.entries()
            );
            assert_eq!(ledger.unsound(&at(6_000)), Some(cause));
            assert_ne!(cause.said(), "");
        }
        assert_ne!(Cause::Unread { ledger: [0; 32] }.said(), "");
        // An entry made later by a clock gone back is as old as the epoch
        // after it: the TPM reset, the epoch a day old, the act before it
        // is out of every window.
        let mut reset = Ledger::default();
        reset
            .append(
                at(DAY * 5),
                act(Class::AdministratorGrants, 1, Outcome::Executed),
            )
            .expect("appended");
        reset
            .append(at(10), Record::Broken(Cause::Clock))
            .expect("appended");
        assert_eq!(reset.ages(&at(20)), [10, 10]);
        assert_eq!(reset.ages(&at(DAY + 20)), [DAY + 10, DAY + 10]);
        assert_eq!(reset.unsound(&at(DAY + 20)), None);
    }

    /// Verifies: REQ-UPDATE-103. Technique: partition over readings NTS
    /// set and not, before and after. Oracle: an entry was made no later
    /// than every entry after it.
    #[test]
    fn authenticated_ages_are_the_newest_nts_reading_at_or_after_each_entry() {
        let unset = |since: u64| Reading {
            synchronised: false,
            ..at(since)
        };
        let mut ledger = Ledger::default();
        for reading in [unset(0), at(1_000), unset(2_000), unset(3_000)] {
            ledger
                .append(reading, act(Class::Deletions, 1, Outcome::Executed))
                .expect("appended");
        }
        // The first was made before the second, which NTS dated; the last
        // two after the last authenticated reading: no time known.
        assert_eq!(
            ledger.authenticated_ages(&at(10_000)),
            [Some(9_000), Some(9_000), None, None]
        );
        assert_eq!(ledger.authenticated_ages(&unset(10_000)), [None; 4]);
    }

    /// A ledger of acts made `gap` apart from `since` on, each its own
    /// statement.
    fn made(count: u64, since: u64, gap: u64) -> Ledger {
        let mut ledger = Ledger::default();
        for step in 0..count {
            ledger
                .append(
                    at(since + step * gap),
                    act(
                        Class::Deletions,
                        u8::try_from(step % 200).expect("a byte"),
                        Outcome::Executed,
                    ),
                )
                .expect("appended");
        }
        ledger
    }

    /// Verifies: REQ-UPDATE-103. Technique: boundary -- an entry a
    /// millisecond short of its period, the tile's first a tenth past it.
    /// Oracle: decision 0160, the period counted by authenticated time.
    #[test]
    fn what_is_past_its_period_by_authenticated_time_and_every_window_goes() {
        let period = 3 * DAY;
        let mut leaves = Vec::new();
        let mut ledger = logged(&mut leaves, &made(10, 0, DAY), 0);
        assert_eq!(ledger.length(), 10);
        // A moment before day 12: the entries of days 0 to 8 are three
        // days old or more, the one of day 9 is not -- three days to the
        // millisecond would be.
        let now = at(12 * DAY - 1);
        let minimum = ledger.kept(&now, (period, WIDTH)).expect("kept");
        assert_eq!(minimum, 10 - 1);
        // Nothing carried, and the open tile's first entry, twelve days
        // old, is more than a tenth of the period: the tile is closed.
        assert_eq!(ledger.appended().len(), 256 - 10);
        assert!(ledger.appended().iter().all(Vec::is_empty));
        let read = logged(&mut leaves, &ledger, minimum);
        assert_eq!(read.length(), 256);
        assert_eq!(read.entries().len(), 1);
        assert_eq!(read.entries()[0].index, 9);
        // Asked again, nothing more: the minimum stays, nothing is added.
        let mut again = read.clone();
        assert_eq!(again.kept(&now, (period, WIDTH)).expect("kept"), 9);
        assert_eq!(again.appended(), Vec::<Vec<u8>>::new());
        // Once every entry is past it: the minimum is the end.
        let mut all = read.clone();
        assert_eq!(all.kept(&at(30 * DAY), (period, WIDTH)).expect("kept"), 256);
    }

    /// Verifies: REQ-UPDATE-103. Technique: scenario, against the whole
    /// history. Oracle: [`Ledger::ages`] -- the least of the clocks, an
    /// epoch's age the least an entry before it has.
    ///
    /// The coordinator's ruling of 2026-12-23 ("what the brake counts must not
    /// change") -- the two ways an entry taken away comes back into a window
    /// of the whole history: an epoch, which dates every entry before it at
    /// itself for its first day, while every act is held for an approval
    /// whatever the counts; and a wall clock set back, which makes the whole
    /// history count an act its other clocks date days ago. Neither lets the
    /// ledger count less than its clocks honestly say.
    #[test]
    fn an_entry_taken_away_counts_again_only_where_an_epoch_holds_every_act_or_a_clock_lies() {
        let (period, day) = (3 * DAY, Window::Day);
        let whole = made(1, 0, DAY);
        let mut leaves = Vec::new();
        let mut ledger = logged(&mut leaves, &whole, 0);
        let minimum = ledger.kept(&at(4 * DAY), (period, WIDTH)).expect("kept");
        assert_eq!(minimum, WIDTH);
        let ledger = logged(&mut leaves, &ledger, minimum);
        assert_eq!(ledger.entries(), []);
        // The TPM's clock reset, an epoch: the whole history counts the act
        // again for a day, both hold every act.
        let reset = Reading {
            boot: Some(Boot {
                id: [8; 16],
                since: 0,
            }),
            tpm: Some(0),
            ..at(4 * DAY)
        };
        let (mut after, mut kept) = (whole.clone(), ledger.clone());
        for ledger in [&mut after, &mut kept] {
            ledger
                .append(reset, Record::Broken(Cause::Clock))
                .expect("appended");
        }
        assert_eq!(counted(&after, Class::Deletions, None, day, &reset), 3);
        assert_eq!(counted(&kept, Class::Deletions, None, day, &reset), 0);
        assert_eq!(after.unsound(&reset), Some(Cause::Clock));
        assert_eq!(kept.unsound(&reset), Some(Cause::Clock));
        // A day on, the same again.
        let on = Reading {
            boot: Some(Boot {
                id: [8; 16],
                since: DAY,
            }),
            tpm: Some(DAY),
            ..at(5 * DAY)
        };
        assert_eq!(counted(&after, Class::Deletions, None, day, &on), 0);
        assert_eq!(counted(&kept, Class::Deletions, None, day, &on), 0);
        assert_eq!((after.unsound(&on), kept.unsound(&on)), (None, None));
        // The wall clock set back ten days, its other clocks five days on:
        // the whole history counts the act as made now; the ledger as the
        // boot and the TPM say, out of every window.
        let back = Reading {
            wall: at(0).wall - i64::try_from(10 * DAY).expect("small"),
            synchronised: false,
            ..at(5 * DAY)
        };
        assert_eq!(counted(&whole, Class::Deletions, None, day, &back), 3);
        assert_eq!(counted(&ledger, Class::Deletions, None, day, &back), 0);
    }

    /// Verifies: REQ-UPDATE-103. Technique: partition -- the clock not set
    /// by NTS now, and entries NTS never dated. Oracle: the coordinator's
    /// ruling of 2026-12-23, "by authenticated time only".
    #[test]
    fn without_authenticated_time_nothing_is_taken_away_however_old_the_stamps() {
        let unset = |since: u64| Reading {
            synchronised: false,
            ..at(since)
        };
        let mut ledger = made(10, 0, DAY);
        // The clock now not set by NTS: a clock set forward ten years
        // takes nothing.
        let ten_years = 3_650 * DAY;
        assert_eq!(
            ledger
                .kept(&unset(ten_years), (3 * DAY, WIDTH))
                .expect("kept"),
            0
        );
        assert!(ledger.appended().len() == 10, "{:?}", ledger.appended());
        // Entries NTS never dated, nor anything after them: held too.
        let mut unsynchronised = Ledger::default();
        unsynchronised
            .append(unset(0), act(Class::Deletions, 1, Outcome::Executed))
            .expect("appended");
        assert_eq!(
            unsynchronised
                .kept(&at(ten_years), (3 * DAY, WIDTH))
                .expect("kept"),
            0
        );
    }

    /// Verifies: REQ-UPDATE-103, REQ-UPDATE-104. Technique: scenario -- the
    /// period passed by NTS, an hour by the TPM's clock. Oracle:
    /// [`Ledger::ages`], the least of the clocks.
    #[test]
    fn an_entry_still_in_a_window_by_the_brake_s_clocks_stays_past_its_period() {
        // Made at day 0, a day of the period passed by NTS -- and the
        // machine off for all of it, so that the TPM's clock, which the
        // brake counts by, says an hour: the act still counts, and stays.
        let mut ledger = Ledger::default();
        ledger
            .append(at(0), act(Class::Deletions, 1, Outcome::Executed))
            .expect("appended");
        let now = Reading {
            wall: at(0).wall + i64::try_from(2 * DAY).expect("small"),
            synchronised: true,
            boot: Some(Boot {
                id: [8; 16],
                since: 3_600_000,
            }),
            tpm: Some(3_600_000),
        };
        assert_eq!(ledger.ages(&now), [3_600_000]);
        assert_eq!(ledger.kept(&now, (DAY, WIDTH)).expect("kept"), 0);
    }

    /// Verifies: REQ-UPDATE-103. Technique: state transition -- a publish
    /// blocked for a consent, then released. Oracle: decision 0097 (an
    /// approval releases; only a block still waiting is carried).
    #[test]
    fn a_block_released_since_is_let_go_with_its_release() {
        let mut ledger = Ledger::default();
        for outcome in [
            Outcome::Blocked(Block::Consent),
            Outcome::Released {
                by: vec!["ada".to_owned(), "nick".to_owned()],
            },
        ] {
            ledger
                .append(at(0), act(Class::Publications, 4, outcome))
                .expect("appended");
        }
        let now = at(5 * DAY);
        let minimum = ledger.kept(&now, (2 * DAY, WIDTH)).expect("kept");
        assert_eq!(minimum, WIDTH);
        let mut leaves = Vec::new();
        let after = logged(&mut leaves, &ledger, minimum);
        assert_eq!(after.entries(), []);
        assert_eq!(after.decided(&[4; 32], Class::Publications), None);
    }

    /// Verifies: REQ-UPDATE-103. Technique: state transition over two
    /// rounds. Oracle: decision 0097 (waiting is no release, and no
    /// acknowledgement) and the windows, which count no carried entry.
    #[test]
    fn a_block_still_waiting_is_carried_once() {
        let mut ledger = Ledger::default();
        for record in [
            // Executed past a limit: 6 never acknowledged, 5 acknowledged.
            act(Class::Weakenings, 6, Outcome::Exceeded),
            act(Class::Weakenings, 5, Outcome::Exceeded),
            Record::Acknowledged {
                statement: [5; 32],
                by: vec!["anna".to_owned()],
            },
            act(
                Class::AdministratorGrants,
                9,
                Outcome::Blocked(Block::Consent),
            ),
            act(Class::Publications, 8, Outcome::Executed),
            act(Class::Deletions, 7, Outcome::Blocked(Block::Consent)),
            act(Class::Deletions, 7, Outcome::Executed),
        ] {
            ledger.append(at(0), record).expect("appended");
        }
        ledger
            .append(at(5 * DAY), act(Class::Deletions, 6, Outcome::Executed))
            .expect("appended");
        let mut leaves = Vec::new();
        let mut read = logged(&mut leaves, &ledger, 0);
        let now = at(5 * DAY);
        let minimum = read.kept(&now, (2 * DAY, WIDTH)).expect("kept");
        assert_eq!(minimum, 7);
        let carried: Vec<(Class, u8)> = read
            .entries()
            .iter()
            .filter_map(|entry| match &entry.record {
                Record::Carried(acted) => Some((acted.class, acted.statement[0])),
                _ => None,
            })
            .collect();
        // The act past a limit nobody acknowledged and the block still
        // unreleased; the act of 5, acknowledged, the block of 7, decided
        // since, and the publish done, not -- nor the acknowledgement.
        assert_eq!(
            carried,
            [(Class::Weakenings, 6), (Class::AdministratorGrants, 9)]
        );
        assert!(
            !read.entries()[8..]
                .iter()
                .any(|entry| matches!(entry.record, Record::Acknowledged { .. }))
        );
        // Made now, never counted again: the windows still see nothing of
        // them.
        assert!(read.entries()[8..].iter().all(|entry| entry.at == now));
        assert_eq!(
            counted(&read, Class::AdministratorGrants, None, Window::Day, &now),
            0
        );
        let after = logged(&mut leaves, &read, minimum);
        assert_eq!(
            after.decided(&[9; 32], Class::AdministratorGrants),
            Some(&Outcome::Blocked(Block::Consent))
        );
        assert_eq!(
            after
                .unacknowledged()
                .iter()
                .map(|acted| acted.statement[0])
                .collect::<Vec<_>>(),
            [6]
        );
        // Kept again much later: carried again -- once -- as the copies are
        // past the period themselves.
        let mut later = after.clone();
        let much = at(30 * DAY);
        let minimum = later.kept(&much, (2 * DAY, WIDTH)).expect("kept");
        let again = logged(&mut leaves, &later, minimum);
        let copies = again
            .entries()
            .iter()
            .filter(|entry| matches!(&entry.record, Record::Carried(acted) if acted.class == Class::AdministratorGrants))
            .count();
        assert_eq!(copies, 1);
        // Asked twice at the same moment, nothing is carried twice: the
        // copies are above the minimum.
        let mut twice = again.clone();
        let before = twice.length();
        twice.kept(&much, (2 * DAY, WIDTH)).expect("kept");
        assert_eq!(twice.length(), before);
    }

    /// Verifies: REQ-UPDATE-103. Technique: fault injection -- a carried
    /// act the ledger cannot write. Oracle: [`Ledger::append`]'s refusal,
    /// the ledger as it was.
    #[test]
    fn a_carried_entry_the_ledger_refuses_leaves_nothing_carried() {
        // An act read from a record of another writer, whose objects no
        // leaf of this ledger can say: refused, nothing carried.
        let mut ledger = made(1, 0, DAY);
        ledger.entries[0].record = Record::Act(Acted {
            objects: vec!["a b".to_owned()],
            ..acted(Class::Deletions, 1, Outcome::Blocked(Block::Count))
        });
        let before = ledger.clone();
        assert!(matches!(
            ledger.kept(&at(9 * DAY), (DAY, WIDTH)),
            Err(Error::Unwritable { .. })
        ));
        assert_eq!(ledger.entries(), before.entries());
    }

    /// Requirement: REQ-UPDATE-192 -- an act past a limit stays open until
    /// an acknowledgement of its statement follows it, and nothing else
    /// closes it (the security review, finding 12). Technique: state
    /// transition. Oracle: the rule.
    #[test]
    fn only_an_acknowledgement_after_it_closes_an_act_past_a_limit() {
        let mut ledger = Ledger::default();
        let acknowledgement = Record::Acknowledged {
            statement: [4; 32],
            by: vec!["bert".to_owned()],
        };
        ledger
            .append(at(0), acknowledgement.clone())
            .expect("appended");
        ledger
            .append(at(1), act(Class::Publications, 4, Outcome::Exceeded))
            .expect("appended");
        ledger
            .append(at(2), act(Class::Publications, 4, Outcome::Executed))
            .expect("appended");
        assert_eq!(ledger.unacknowledged().len(), 1);
        // The acknowledgement before it is no acknowledgement of it.
        assert_eq!(ledger.acknowledged(&[4; 32]), None);
        assert_eq!(ledger.acknowledged(&[3; 32]), None);
        ledger.append(at(3), acknowledgement).expect("appended");
        assert_eq!(ledger.unacknowledged(), Vec::<&Acted>::new());
        assert_eq!(
            ledger.acknowledged(&[4; 32]),
            Some(["bert".to_owned()].as_slice())
        );
    }

    /// Verifies: REQ-UPDATE-101. Technique: partition. Oracle: specification (the leaf as
    /// written).
    #[test]
    fn an_entry_s_leaf_is_its_clocks_then_its_record() {
        let entry = Entry {
            index: 3,
            at: at(5),
            record: Record::Broken(Cause::Unread { ledger: [9; 32] }),
        };
        assert_eq!(
            entry.leaf(),
            format!(
                "1734300000005 nts {}:5 5 broken unread {}",
                "07".repeat(16),
                "09".repeat(32)
            )
        );
        assert_eq!(entry.acted(), None);
        let acknowledged = Entry {
            record: Record::Acknowledged {
                statement: [9; 32],
                by: vec!["anna".to_owned(), RECOVERY.to_owned()],
            },
            ..entry
        };
        assert!(
            acknowledged.leaf().ends_with(&format!(
                " 5 acknowledged {} anna,+recovery",
                "09".repeat(32)
            )),
            "{}",
            acknowledged.leaf()
        );
        assert_eq!(acknowledged.acted(), None);
    }

    /// One step of a history: how long after the one before, and what.
    #[derive(Debug, Clone)]
    enum Step {
        /// An act of the class, by the actor, executed or blocked by count.
        Act(usize, usize, bool),
        /// The last statement blocked, released.
        Released,
        /// The TPM's clock reset: an epoch.
        Reset,
        /// The keeper's round.
        Kept,
        /// The wall clock set this many days ahead by someone at the
        /// console, NTS no longer setting it -- or, at nought, NTS setting
        /// it back to the time.
        Skew(u8),
    }

    fn step() -> impl proptest::strategy::Strategy<Value = (u64, Step)> {
        use proptest::prelude::*;
        let what = prop_oneof![
            4 => (0usize..3, 0usize..3, proptest::bool::ANY)
                .prop_map(|(class, actor, blocked)| Step::Act(class, actor, blocked)),
            1 => Just(Step::Released),
            1 => Just(Step::Reset),
            3 => Just(Step::Kept),
            1 => (0u8..31).prop_map(Step::Skew),
        ];
        (0u64..(36 * 3_600_000), what)
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_bytes_read_as_leaves_or_a_record_or_are_refused(bytes: Vec<u8>) {
            // §7: a reader panics on nothing.
            let _ = Ledger::read(&bytes);
            let _ = Ledger::of_leaves(0, &[bytes], None);
        }

        /// Verifies: REQ-UPDATE-101. Technique: property. Oracle: relation (the round trip).
        #[test]
        fn any_ledger_reads_back_as_written(
            weights in proptest::collection::vec(1u64..1_000_000, 0..20),
            actor in "[a-z]([a-z0-9-]{0,19}[a-z0-9])?",
            object in "[A-Za-z0-9:+.-]{2,20}",
        ) {
            let mut ledger = Ledger::default();
            for (step, weight) in weights.into_iter().enumerate() {
                let class = Class::ALL[step % Class::ALL.len()];
                ledger.append(at(step as u64), Record::Act(Acted {
                    class,
                    actor: actor.clone(),
                    weight,
                    objects: vec![object.clone()],
                    statement: [u8::try_from(step % 256).expect("a byte"); 32],
                    outcome: Outcome::Executed,
                })).expect("appended");
            }
            let read = Ledger::of_leaves(0, ledger.appended(), None).expect("reads");
            proptest::prop_assert_eq!(read.entries(), ledger.entries());
            let record = Ledger::read(ledger.text().as_bytes()).expect("reads");
            proptest::prop_assert_eq!(record.entries(), ledger.entries());
        }

        /// Verifies: REQ-UPDATE-101. Technique: syntax, property. Oracle: specification (the
        /// first line is the format's name alone).
        #[test]
        fn a_record_begins_with_its_name_alone_and_nothing_else_reads_as_one(
            first in proptest::prop_oneof![proptest::strategy::Just("atomos-brake-record".to_owned()), "[ -~]{0,30}"],
        ) {
            // Q-535: the first line is the format's name, with no number
            // of a form; the reader takes exactly that line.
            let text = ledger().text();
            proptest::prop_assert_eq!(text.lines().next(), Some("atomos-brake-record"));
            let rest = text.split_once('\n').map_or("", |(_, rest)| rest);
            let other = format!("{first}\n{rest}");
            if first == FIRST_LINE {
                let (read, expected) = (Ledger::read(other.as_bytes()).expect("reads"), ledger());
                proptest::prop_assert_eq!(read.entries(), expected.entries());
            } else {
                proptest::prop_assert!(matches!(Ledger::read(other.as_bytes()), Err(Error::Form)));
            }
        }

        /// Verifies: REQ-UPDATE-101. Technique: property. Oracle: relation (the round trip,
        /// both ways).
        #[test]
        fn a_record_is_appended_exactly_where_it_reads_back_as_itself(
            actor in "[ -~]{0,8}",
            weight in 0u64..4,
            objects in proptest::collection::vec("[ -~]{0,6}", 0..3),
            by in proptest::collection::vec("[a-z+, A-Z-]{0,8}", 0..3),
            outcome in 0usize..7,
            carried: bool,
        ) {
            // The round trip, both ways (the security review, finding 4):
            // what append keeps reads back as it is, and what it refuses
            // leaves the ledger as it was -- whatever the fields hold.
            let outcome = match outcome {
                0 => Outcome::Executed,
                1 => Outcome::Responded,
                2 => Outcome::Planned { by },
                3 => Outcome::Released { by },
                4 => Outcome::Blocked(Block::Count),
                5 => Outcome::Exceeded,
                _ => Outcome::Blocked(Block::Consent),
            };
            let acted = Acted {
                class: Class::Deletions,
                actor,
                weight,
                objects,
                statement: [5; 32],
                outcome,
            };
            let record = if carried {
                Record::Carried(acted.clone())
            } else {
                Record::Act(acted.clone())
            };
            let mut ledger = ledger();
            let before = ledger.clone();
            if ledger.append(at(9_000), record.clone()).is_ok() {
                let read = Ledger::of_leaves(0, ledger.appended(), None).expect("reads");
                proptest::prop_assert_eq!(read.entries(), ledger.entries());
                let last = read.entries().last().expect("appended");
                proptest::prop_assert_eq!(&last.record, &record);
                proptest::prop_assert_eq!(last.acted(), Some(&acted));
            } else {
                proptest::prop_assert_eq!(ledger, before);
            }
        }

        /// Verifies: REQ-UPDATE-101. Technique: property. Oracle: relation (the round trip).
        #[test]
        fn every_record_of_names_and_signers_is_appended_and_reads_back(
            actor in "[a-z]([a-z0-9-]{0,10}[a-z0-9])?",
            weight in 1u64..u64::MAX,
            objects in proptest::collection::vec("[!-+--~]{2,12}", 0..4),
            by in proptest::collection::btree_set("[a-z]([a-z0-9-]{0,6}[a-z0-9])?", 1..4),
            recovery: bool,
            released: bool,
        ) {
            let mut by: Vec<String> = by.into_iter().collect();
            if recovery {
                by.push(RECOVERY.to_owned());
            }
            let outcome = if released {
                Outcome::Released { by }
            } else {
                Outcome::Planned { by }
            };
            let acted = Acted {
                class: Class::AdministratorGrants,
                actor,
                weight,
                objects,
                statement: [6; 32],
                outcome,
            };
            let mut ledger = Ledger::default();
            ledger.append(at(1), Record::Act(acted.clone())).expect("appended");
            let read = Ledger::of_leaves(0, ledger.appended(), None).expect("reads");
            proptest::prop_assert_eq!(read.entries()[0].acted(), Some(&acted));
        }

    }

    /// What the brake counts of `ledger`, as its keeper left it, against
    /// the whole history's, `whole`, as of `now` -- every class, window and
    /// scope, which alerts are open, what each actor granted: the same -- or,
    /// while an epoch is a day old or less, no more, and a grant the kept
    /// log does not count only one the keeper took away:
    /// an epoch dates every entry before it at itself ([`Ledger::ages`]),
    /// the ones taken away among them in the whole history, and every act
    /// is held for an approval then whatever the counts
    /// ([`Ledger::unsound`]), which both say alike.
    fn counts_held(
        ledger: &Ledger,
        whole: &Ledger,
        now: &Reading,
    ) -> Result<(), proptest::test_runner::TestCaseError> {
        let unsound = whole.unsound(now);
        proptest::prop_assert_eq!(ledger.unsound(now), unsound);
        // Which acts past a limit are open: the same, carried or not; and
        // whom each actor granted a day ago or less: the same, or, while an
        // epoch is, among the whole's.
        let open = |ledger: &Ledger| {
            let mut open: Vec<(Class, [u8; 32])> = ledger
                .unacknowledged()
                .iter()
                .map(|acted| (acted.class, acted.statement))
                .collect();
            open.sort_unstable_by_key(|(class, statement)| (class.word(), *statement));
            open.dedup();
            open
        };
        proptest::prop_assert_eq!(open(ledger), open(whole));
        for actor in ["ada", "ben", "cleo"] {
            let (granted, all) = (ledger.granted(actor, now), whole.granted(actor, now));
            if unsound.is_none() {
                proptest::prop_assert_eq!(granted, all);
                continue;
            }
            proptest::prop_assert!(granted.iter().all(|object| all.contains(object)));
            // The one exception (decision 0097, amended 2026-12-26): a
            // co-signer the whole history excludes and the kept log
            // accepts is one an entry the keeper took away granted --
            // past the period by authenticated time -- which a fresh epoch
            // dates at itself in the whole history. Nothing else.
            for object in all.iter().filter(|object| !granted.contains(object)) {
                let taken = whole.entries().iter().any(|entry| {
                    entry.acted().is_some_and(|acted| {
                        acted.class == Class::AdministratorGrants
                            && acted.actor == actor
                            && acted.objects.contains(object)
                    }) && !ledger
                        .entries()
                        .iter()
                        .any(|kept| kept.at == entry.at && kept.record == entry.record)
                });
                proptest::prop_assert!(taken, "{actor} granted {object}, and the kept log lost it");
            }
        }
        for class in [
            Class::AdministratorGrants,
            Class::Publications,
            Class::Deletions,
        ] {
            for window in Window::ALL {
                for actor in [None, Some("ada"), Some("ben"), Some("cleo")] {
                    let kept = counted(ledger, class, actor, window, now);
                    let all = counted(whole, class, actor, window, now);
                    if unsound.is_some() {
                        proptest::prop_assert!(kept <= all, "{class} {window:?} {actor:?}");
                    } else {
                        proptest::prop_assert_eq!(kept, all, "{} {:?} {:?}", class, window, actor);
                    }
                }
            }
        }
        Ok(())
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::with_cases(
            48,
            "fewer than the tier's: each case runs up to 80 steps with a keeper's round every \
             hour of gaps of up to 36 hours -- thousands of rounds, each reading the log back \
             and counting it whole against the history never pruned"
        ))]

        /// Verifies: REQ-UPDATE-103, REQ-UPDATE-226. Technique: property over histories of
        /// acts, blocks, releases, epochs and rounds. Oracle: the whole
        /// history, never pruned.
        ///
        /// The keeper over any history: what the brake counts is what the
        /// whole history counts, at every round ([`counts_held`]); nothing
        /// within the period is lost; and nothing outlives it by more than
        /// a tenth of it and two rounds -- the tile closed a round late,
        /// taken away a round late (decision 0160; the coordinator's
        /// ruling of 2026-12-23).
        #[test]
        fn the_keeper_changes_no_count_loses_nothing_of_the_period_and_leaves_nothing_past_it(
            steps in proptest::collection::vec(step(), 1..80),
            days in 1u64..6,
        ) {
            let period = days * DAY;
            let round = 3_600_000;
            let classes = [Class::AdministratorGrants, Class::Publications, Class::Deletions];
            let actors = ["ada", "ben", "cleo"];
            // The whole history, never pruned, and the log as the keeper
            // leaves it.
            let mut whole = Ledger::default();
            // The same history made by a clock always set: the oracle of
            // what is lost, judged by the time itself.
            let mut truth = Ledger::default();
            let mut leaves: Vec<Vec<u8>> = Vec::new();
            let mut ledger = Ledger::default();
            let mut minimum = 0;
            let (mut wall, mut tpm) = (0u64, 0u64);
            let mut blocked: Option<(u8, Class)> = None;
            // The wall clock `skew` ahead of the time, NTS setting it only
            // where it is not.
            let reading = |wall: u64, tpm: u64, skew: u64| Reading {
                wall: 1_734_300_000_000 + i64::try_from(wall + skew).expect("small"),
                synchronised: skew == 0,
                boot: None,
                tpm: Some(tpm),
            };
            let (mut skew, mut most, mut unset) = (0u64, 0u64, 0u64);
            for (statement, (gap, step)) in (0u8..).zip(steps) {
                // Rounds every hour through the gap, as the timer runs.
                let mut moving = 0;
                while moving + round <= gap {
                    moving += round;
                    let now = reading(wall + moving, tpm + moving, skew);
                    minimum = ledger.kept(&now, (period, WIDTH)).expect("kept");
                    ledger = logged(&mut leaves, &ledger, minimum);
                    counts_held(&ledger, &whole, &now)?;
                }
                wall += gap;
                tpm += gap;
                if skew > 0 {
                    unset += gap;
                }
                let now = reading(wall, tpm, skew);
                let record = match step {
                    Step::Act(class, actor, block) => {
                        let outcome = if block { Outcome::Blocked(Block::Count) } else { Outcome::Executed };
                        if block {
                            blocked = Some((statement, classes[class]));
                        }
                        Record::Act(Acted {
                            class: classes[class],
                            actor: actors[actor].to_owned(),
                            weight: 1,
                            objects: vec![format!("o{statement}")],
                            statement: [statement; 32],
                            outcome,
                        })
                    }
                    Step::Released => match blocked.take() {
                        Some((earlier, class)) => Record::Act(acted(
                            class,
                            earlier,
                            Outcome::Released { by: vec!["ada".to_owned()] },
                        )),
                        None => continue,
                    },
                    Step::Reset => {
                        tpm = 0;
                        Record::Broken(Cause::Clock)
                    }
                    Step::Kept => {
                        minimum = ledger.kept(&now, (period, WIDTH)).expect("kept");
                        ledger = logged(&mut leaves, &ledger, minimum);
                        counts_held(&ledger, &whole, &now)?;
                        continue;
                    }
                    Step::Skew(days) => {
                        skew = u64::from(days) * DAY;
                        most = most.max(skew);
                        continue;
                    }
                };
                let now = reading(wall, tpm, skew);
                whole.append(now, record.clone()).expect("appended");
                truth.append(reading(wall, tpm, 0), record.clone()).expect("appended");
                ledger.append(now, record).expect("appended");
                ledger = logged(&mut leaves, &ledger, minimum);
            }
            let now = reading(wall, tpm, skew);
            minimum = ledger.kept(&now, (period, WIDTH)).expect("kept");
            ledger = logged(&mut leaves, &ledger, minimum);
            // Every count as the whole history's, and what the decisions ask
            // of the ledger.
            counts_held(&ledger, &whole, &now)?;
            // What is judged lost or left is judged by the time itself.
            let now = reading(wall, tpm, 0);
            for entry in whole.entries() {
                if let Some(acted) = entry.acted() {
                    let last = whole.decided(&acted.statement, acted.class);
                    if last.is_some_and(Outcome::blocked) {
                        proptest::prop_assert_eq!(ledger.decided(&acted.statement, acted.class), last);
                    }
                }
            }
            // Nothing of the period lost: every entry of the whole history
            // younger than the period by the time itself is read. Not by
            // the whole history's own authenticated ages: an entry the
            // keeper carried forward, which that history lacks, proves an
            // entry made before it while the clock was unset as old as
            // the carried one at least -- truly.
            proptest::prop_assert_eq!(truth.entries().len(), whole.entries().len());
            let ages = truth.authenticated_ages(&now);
            for (entry, age) in whole.entries().iter().zip(ages) {
                if age.is_none_or(|age| age < period) {
                    proptest::prop_assert!(
                        ledger.entries().iter().any(|kept| kept.at == entry.at && kept.record == entry.record),
                        "{entry:?} lost"
                    );
                }
            }
            // Nothing left past it: every leaf of a tile the log still
            // holds is younger than the period, a tenth and two rounds --
            // and the time NTS did not set the clock, when nothing is taken
            // away, and the most the clock was set ahead, which dates an
            // entry made then in every window until the time passes it.
            // Where the entry at the minimum still counts in a window by
            // the brake's own clocks -- an epoch a day old or less dates
            // every entry before it then -- it holds itself and every entry
            // after it, whatever their age.
            let held = (minimum / WIDTH) * WIDTH;
            let present = Ledger::of_leaves(held, &leaves[usize::try_from(held).expect("small")..], None).expect("reads");
            let counting = ledger
                .entries()
                .iter()
                .zip(ledger.ages(&now))
                .find(|(entry, _)| entry.index >= minimum)
                .is_some_and(|(_, age)| age < Window::Day.milliseconds());
            let bound = period + period / 10 + 2 * round + unset + most;
            for (entry, age) in present.entries().iter().zip(present.authenticated_ages(&now)) {
                // None: made after NTS last set the clock -- never taken.
                if let Some(age) = age {
                    proptest::prop_assert!(age < bound || counting, "{entry:?} is {age} ms old");
                }
            }
        }
    }
}
