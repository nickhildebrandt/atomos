// SPDX-License-Identifier: Apache-2.0

//! The executor's ledger: every act it decided, and how, a line each,
//! chained by SHA-256 -- each entry names the digest of the one before it --
//! so that an entry changed, taken out or put in between breaks the chain
//! at that line (decision 0097).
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
//! (`acknowledged`, [`Record::Acknowledged`]).
//!
//! ```text
//! atomos-brake-ledger
//! 1 0000…0000 1734300000000 nts 5e9a…2e3f:912000 13673142 act publications nick 1 20261216T0100Z 9f86…0a08 executed
//! 2 41c3…77d2 1734300000000 nts 5e9a…2e3f:912000 13673142 act administrator_grants nick 2 anna,ben 9f86…0a08 blocked consent
//! 3 8d0e…5a11 1734300900000 nts 5e9a…2e3f:1812000 14573142 act administrator_grants nick 2 anna,ben 9f86…0a08 released cleo,nick
//! 4 77aa…0c3e 1734300900000 nts 5e9a…2e3f:1812000 14573142 anchored 412
//! 5 0b6f…91d4 1734301800000 nts 5e9a…2e3f:2712000 15473142 act publications nick 1 20261216T0200Z 3c1e…7b20 exceeded
//! 6 e2a7…44c9 1734302700000 nts 5e9a…2e3f:3612000 16373142 acknowledged 3c1e…7b20 cleo
//! ```
//!
//! **Never taken for one with nothing in it.** A ledger that does not
//! read, one that lost what the machine's history says it holds, one that
//! its anchor in the TPM shows cut, and one whose TPM clock went back, each
//! begins an epoch with an entry that says why (`broken`): until a day has
//! passed since, the longest window any count looks back over, every act
//! counted is taken as past its limit -- an owner's executed and alerted,
//! anyone else's held for an approval -- and every entry before it counts
//! as made no
//! later than it ([`Ledger::ages`]).
//!
//! **Written only as it reads.** An entry is appended only where its line
//! reads back as the entry itself ([`Ledger::append`]): an approval
//! recorded with nobody who signed it, a weight of nought, a name with a
//! space -- each refused before it is kept, rather than kept as a line the
//! next pass cannot read, which would begin an epoch.
//!
//! **Anchored where the TPM answers.** After every pass that added to it,
//! the executor appends the count its counter in the TPM is to reach
//! (`anchored`), and the units count the counter there -- `anchored 0` where
//! the TPM holds none yet, which the units then begin. A ledger whose last
//! anchor is behind the counter lost its tail, or the whole of it; one
//! with none while the TPM holds a counter was taken away or emptied.
//!
//! **Compacted, never forgetting a block or an open alert.** Once it holds
//! more than [`KEPT`] entries, the oldest a day old by every clock are let
//! go; the last decision of a statement still blocked, the acts of one
//! executed past a limit that nobody acknowledged, and the publish of the
//! version that runs, are carried forward first (`carried`), never counted
//! again -- so that waiting is no release, and no acknowledgement, even
//! past compaction.
//!
//! **Security evidence.** Its entries are of that retention class (decision
//! 0160: the ledgers' records, `DataKind::LedgerRecords` in atomos-config).
//! What it keeps is set by compaction alone, not by the class's period of
//! the project: at least its last [`KEPT`] entries however old they are,
//! and beyond them none older than a day. Both depart from the class's one
//! period; the block 02-brakeledger ends that, keeping the brake's
//! decisions as leaves of an atomos-ledger log for the evidence's period by
//! authenticated time (the coordinator's ruling of 2026-12-23).

use std::fmt::Write as _;

use atomos_cryptography::digest::sha256;

use crate::class::Class;
use crate::clock::{Reading, elapsed};
use crate::limits::Window;
use crate::names;

/// The first line of a ledger: what it is, by its name alone -- no
/// number of a form, as none is written before 1.0 (Q-535).
pub const FIRST_LINE: &str = "atomos-brake-ledger";

/// How many entries a ledger keeps before its oldest, a day old by every
/// clock, are let go ([`Ledger::compacted`]).
pub const KEPT: usize = 1024;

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
    /// Its place, from one: how many entries the ledger has had to it.
    pub sequence: u64,
    /// The SHA-256 of the entry before it, its line as written; nought for
    /// the first entry a ledger ever had.
    pub previous: [u8; 32],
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
    /// An act's decision carried forward from an entry compaction let go:
    /// what was decided of a statement, never counted again.
    Carried(Acted),
    /// An epoch begun: no count before it is known.
    Broken(Cause),
    /// The count the ledger's counter in the TPM is to reach once the
    /// entries before it are kept.
    Anchored {
        /// The count.
        count: u64,
    },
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
    /// The ledger did not read, and was put aside: its SHA-256.
    Unread {
        /// The SHA-256 of what was put aside.
        ledger: [u8; 32],
    },
    /// The ledger was not there, or did not hold what the machine's
    /// history says it holds: the publish of the version it runs.
    Lost,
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
            Self::Lost => "lost".to_owned(),
            Self::Anchor => "anchor".to_owned(),
            Self::Clock => "clock".to_owned(),
        }
    }

    /// Why, said for a person.
    #[must_use]
    pub fn said(&self) -> &'static str {
        match self {
            Self::Unread { .. } => "the ledger did not read, and was put aside",
            Self::Lost => {
                "the ledger was not there or lost what this machine's history says it holds"
            }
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
    /// Its line, as the ledger writes it, without the line's end.
    #[must_use]
    pub fn line(&self) -> String {
        let record = match &self.record {
            Record::Act(acted) => format!("act {}", acted.written()),
            Record::Carried(acted) => format!("carried {}", acted.written()),
            Record::Broken(cause) => format!("broken {}", cause.written()),
            Record::Anchored { count } => format!("anchored {count}"),
            Record::Acknowledged { statement, by } => {
                format!("acknowledged {} {}", hex::encode(statement), by.join(","))
            }
        };
        format!(
            "{} {} {} {record}",
            self.sequence,
            hex::encode(self.previous),
            self.at.written()
        )
    }

    /// The SHA-256 of its line: what the next entry names.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        sha256(self.line().as_bytes())
    }

    /// The acts it records as decided -- carried forward or not.
    #[must_use]
    pub fn acted(&self) -> Option<&Acted> {
        match &self.record {
            Record::Act(acted) | Record::Carried(acted) => Some(acted),
            Record::Broken(_) | Record::Anchored { .. } | Record::Acknowledged { .. } => None,
        }
    }
}

/// An executor's ledger.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ledger {
    /// Its entries, oldest first, each chained to the one before.
    entries: Vec<Entry>,
}

impl Ledger {
    /// A ledger begun anew where the one before, `broken`, did not read: its
    /// one entry says so, made `at`.
    #[must_use]
    pub fn anew(broken: &[u8], at: Reading) -> Self {
        let mut ledger = Self::default();
        // An epoch's entry is digits and a digest alone, and always reads
        // back (the round trip's property test).
        let entry = ledger.next(
            at,
            Record::Broken(Cause::Unread {
                ledger: sha256(broken),
            }),
        );
        ledger.entries.push(entry);
        ledger
    }

    /// Its entries, oldest first.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    /// How many entries it has had: the last one's place, nought for none.
    #[must_use]
    pub fn length(&self) -> u64 {
        self.entries.last().map_or(0, |entry| entry.sequence)
    }

    /// The count its last anchor names: none where it was never anchored.
    #[must_use]
    pub fn anchor(&self) -> Option<u64> {
        self.entries
            .iter()
            .rev()
            .find_map(|entry| match entry.record {
                Record::Anchored { count } => Some(count),
                _ => None,
            })
    }

    /// The reading of its last entry: none where it has none.
    #[must_use]
    pub fn last_reading(&self) -> Option<&Reading> {
        self.entries.last().map(|entry| &entry.at)
    }

    /// `record` added, made `at`, chained to the last entry -- where its
    /// line reads back as the entry itself, so that the ledger written is
    /// always one [`Ledger::read`] reads as it is.
    ///
    /// # Errors
    ///
    /// [`Error::Unwritable`] for a record the ledger cannot say in its one
    /// way of being written: an approval recorded with nobody who signed
    /// it, a weight of nought, an actor or a signer that is no name of the
    /// project's, an object with a space or a comma. Nothing is added.
    pub fn append(&mut self, at: Reading, record: Record) -> Result<(), Error> {
        let entry = self.next(at, record);
        let line = entry.line();
        if self::entry(&line).as_ref() != Some(&entry) {
            return Err(Error::Unwritable { line });
        }
        self.entries.push(entry);
        Ok(())
    }

    /// The entry `record` makes, made `at`, chained to the last entry.
    fn next(&self, at: Reading, record: Record) -> Entry {
        let (sequence, previous) = self
            .entries
            .last()
            .map_or((1, [0; 32]), |last| (last.sequence + 1, last.digest()));
        Entry {
            sequence,
            previous,
            at,
            record,
        }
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

    /// Whether `class`'s acts made `object` -- an administrator added, a
    /// version published -- and were done: what the history of a machine
    /// says its ledger holds.
    #[must_use]
    pub fn holds(&self, class: Class, object: &str) -> bool {
        self.entries.iter().any(|entry| {
            entry.acted().is_some_and(|acted| {
                acted.class == class
                    && acted.outcome.done()
                    && acted.objects.iter().any(|named| named == object)
            })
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
    /// it, as an act there was judged against them.
    #[must_use]
    pub(crate) fn before(&self, place: usize) -> Self {
        Self {
            entries: self.entries[..place.min(self.entries.len())].to_vec(),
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

    /// The same, compacted as of `now` while it holds more than [`KEPT`]
    /// entries: its oldest entries a day old let go -- no count looks back
    /// further, and the ESP's room is not the ledger's to fill. The last
    /// decision of a statement still blocked, the acts of one executed past a
    /// limit and not acknowledged, every act `kept` asks to keep
    /// -- the publish of the version that runs, its acknowledgement after it
    /// where one past a limit was acknowledged -- and the last anchor are
    /// carried forward first, as entries made `now` that count nothing. The
    /// entries kept still chain; the first kept names the one let go before
    /// it, as a tail cut off would.
    ///
    /// # Errors
    ///
    /// As [`Ledger::append`], for an entry carried that it refuses -- none
    /// that was appended or read: nothing is let go then.
    pub fn compacted(&mut self, now: &Reading, kept: impl Fn(&Acted) -> bool) -> Result<(), Error> {
        let ages = self.ages(now);
        let past = ages
            .iter()
            .take(self.entries.len().saturating_sub(KEPT))
            .take_while(|age| **age >= Window::Day.milliseconds())
            .count();
        let mut carried: Vec<Record> = Vec::new();
        for (place, entry) in self.entries[..past].iter().enumerate() {
            let Some(acted) = entry.acted() else { continue };
            let last = !self.entries[place + 1..].iter().any(|later| {
                later.acted().is_some_and(|other| {
                    other.statement == acted.statement && other.class == acted.class
                })
            });
            let blocked = last && acted.outcome.blocked();
            let exceeded = acted.outcome == Outcome::Exceeded;
            let acknowledgement = self
                .acknowledgement(place, &acted.statement)
                .filter(|_| exceeded);
            if blocked || (exceeded && acknowledgement.is_none()) || kept(acted) {
                carried.push(Record::Carried(acted.clone()));
                // Carried after its acknowledgement, an act past a limit
                // would read as open again: its acknowledgement follows it
                // (the security review, finding 1).
                if let Some(by) = acknowledgement {
                    carried.push(Record::Acknowledged {
                        statement: acted.statement,
                        by: by.to_vec(),
                    });
                }
            }
        }
        if past == 0 {
            return Ok(());
        }
        let anchor = self.entries[..past]
            .iter()
            .rev()
            .find(|entry| matches!(entry.record, Record::Anchored { .. }))
            .filter(|_| {
                !self.entries[past..]
                    .iter()
                    .any(|entry| matches!(entry.record, Record::Anchored { .. }))
            })
            .map(|entry| entry.record.clone());
        let mut compacted = self.clone();
        for record in carried {
            compacted.append(*now, record)?;
        }
        if let Some(record) = anchor {
            compacted.append(*now, record)?;
        }
        compacted.entries.drain(..past);
        *self = compacted;
        Ok(())
    }

    /// The ledger as it is written: its first line, then each entry's.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = format!("{FIRST_LINE}\n");
        for entry in &self.entries {
            let _ = writeln!(text, "{}", entry.line());
        }
        text
    }

    /// The ledger `bytes` hold, as [`Ledger::text`] writes it.
    ///
    /// # Errors
    ///
    /// [`Error::Text`] for what is not text, [`Error::Form`] for a first
    /// line that is not a ledger's, [`Error::Line`] for an entry that is not
    /// in its one way of being written, and [`Error::Chain`] for one that
    /// does not follow the one before it -- its place not the next, or the
    /// digest it names not that entry's.
    pub fn read(bytes: &[u8]) -> Result<Self, Error> {
        let text = std::str::from_utf8(bytes).map_err(|_| Error::Text)?;
        let mut lines = text.split_inclusive('\n');
        if lines.next() != Some(&format!("{FIRST_LINE}\n")) {
            return Err(Error::Form);
        }
        let mut entries: Vec<Entry> = Vec::new();
        for (index, line) in lines.enumerate() {
            let number = index + 2;
            let entry = line
                .strip_suffix('\n')
                .and_then(entry)
                .ok_or(Error::Line { line: number })?;
            let follows = match entries.last() {
                Some(last) => {
                    entry.sequence == last.sequence + 1 && entry.previous == last.digest()
                }
                None => entry.sequence > 1 || entry.previous == [0; 32],
            };
            if !follows {
                return Err(Error::Chain { line: number });
            }
            entries.push(entry);
        }
        Ok(Self { entries })
    }
}

/// The entry `line` says, in its one way of being written.
fn entry(line: &str) -> Option<Entry> {
    let words: Vec<&str> = line.split(' ').collect();
    let (&[sequence, previous, wall, synchronised, boot, tpm, kind], rest) =
        words.split_first_chunk::<7>()?;
    let sequence = count(sequence)?;
    let previous = names::digest(previous)?;
    let at = Reading::of_fields([wall, synchronised, boot, tpm])?;
    let record = match (kind, rest) {
        ("act", fields) => Record::Act(acted(fields)?),
        ("carried", fields) => Record::Carried(acted(fields)?),
        ("broken", &["unread", ledger]) => Record::Broken(Cause::Unread {
            ledger: names::digest(ledger)?,
        }),
        ("broken", &["lost"]) => Record::Broken(Cause::Lost),
        ("broken", &["anchor"]) => Record::Broken(Cause::Anchor),
        ("broken", &["clock"]) => Record::Broken(Cause::Clock),
        // Nought: the counter asked to be begun.
        ("anchored", &["0"]) => Record::Anchored { count: 0 },
        ("anchored", &[written]) => Record::Anchored {
            count: count(written)?,
        },
        ("acknowledged", &[statement, by]) => Record::Acknowledged {
            statement: names::digest(statement)?,
            by: signers(by)?,
        },
        _ => return None,
    };
    Some(Entry {
        sequence,
        previous,
        at,
        record,
    })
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
        actor: names::is_token(actor).then(|| actor.to_owned())?,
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

/// Why a ledger does not read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Not text.
    #[error("the brake's ledger is not text")]
    Text,
    /// Not a ledger.
    #[error("the brake's ledger does not begin with {FIRST_LINE:?}")]
    Form,
    /// An entry not in its one way of being written.
    #[error("line {line} of the brake's ledger is no entry")]
    Line {
        /// Its number, from one.
        line: usize,
    },
    /// A record the ledger cannot write as it reads.
    #[error(
        "the brake's ledger cannot keep {line:?}: it would not read back as the entry it is \
         -- an approval or an acknowledgement with nobody who signed it, a weight of nought, \
         or a name that is none"
    )]
    Unwritable {
        /// The line it would be.
        line: String,
    },
    /// An entry that does not follow the one before it.
    #[error(
        "line {line} of the brake's ledger does not follow the entry before it: an entry was \
         changed, taken out or put in"
    )]
    Chain {
        /// Its number, from one.
        line: usize,
    },
}

#[cfg(test)]
mod tests {
    use super::{
        Acted, Block, Cause, Entry, Error, FIRST_LINE, KEPT, Ledger, Outcome, RECOVERY, Record,
    };
    use crate::class::Class;
    use crate::clock::{Boot, Reading};

    const DAY: u64 = 86_400_000;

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
    fn a_ledger_reads_back_as_it_was_written_each_entry_chained() {
        let mut ledger = ledger();
        ledger
            .append(at(4_000), Record::Anchored { count: 17 })
            .expect("appended");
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
        let text = ledger.text();
        assert!(text.starts_with(&format!("{FIRST_LINE}\n1 0000")), "{text}");
        assert!(
            text.contains(&format!(
                " act administrator_grants nick 3 anna,ben,cleo {} released anna,+recovery\n",
                "02".repeat(32)
            )),
            "{text}"
        );
        assert!(text.contains(" 1734300004000 nts "), "{text}");
        assert!(text.contains(" anchored 17\n"), "{text}");
        assert!(text.contains(" carried publications nick 3 "), "{text}");
        assert_eq!(Ledger::read(text.as_bytes()).expect("it reads"), ledger);
        assert_eq!(ledger.length(), 6);
        assert_eq!(ledger.anchor(), Some(17));
        assert_eq!(ledger.last_reading(), Some(&at(6_000)));
        assert_eq!(ledger.entries()[1].previous, ledger.entries()[0].digest());
        assert_eq!(Ledger::default().length(), 0);
        assert_eq!(Ledger::default().anchor(), None);
        assert_eq!(Ledger::default().last_reading(), None);
        assert_eq!(
            Ledger::read(format!("{FIRST_LINE}\n").as_bytes()).expect("empty"),
            Ledger::default()
        );
        // An act that names no objects writes a dash.
        let mut bare = Ledger::default();
        let mut nothing = acted(Class::Deletions, 1, Outcome::Executed);
        nothing.objects.clear();
        bare.append(at(0), Record::Act(nothing)).expect("appended");
        assert!(
            bare.text().contains(" deletions nick 3 - "),
            "{}",
            bare.text()
        );
        assert_eq!(Ledger::read(bare.text().as_bytes()).expect("reads"), bare);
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
        // What the history says it holds: an object of acts done.
        assert!(ledger.holds(Class::AdministratorGrants, "ben"));
        assert!(!ledger.holds(Class::AdministratorGrants, "dora"));
        assert!(!ledger.holds(Class::Publications, "ben"));
        let mut blocked = Ledger::default();
        blocked
            .append(
                at(0),
                act(Class::Publications, 1, Outcome::Blocked(Block::Consent)),
            )
            .expect("appended");
        assert!(!blocked.holds(Class::Publications, "anna"));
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
        let text = ledger.text();
        assert!(
            text.contains(&format!(
                " acknowledged {} anna,+recovery\n",
                "05".repeat(32)
            )),
            "{text}"
        );
        assert_eq!(Ledger::read(text.as_bytes()).expect("reads"), ledger);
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
        assert!(ledger.holds(Class::Publications, "anna"));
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
            Ledger::read(ledger.text().as_bytes()).expect("reads"),
            ledger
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

    /// Verifies: REQ-UPDATE-101. Technique: partition. Oracle: specification.
    #[test]
    fn an_entry_changed_taken_out_or_put_in_breaks_the_chain_at_its_line() {
        let text = ledger().text();
        let lines: Vec<&str> = text.lines().collect();
        // Taken out.
        let without = format!("{}\n{}\n{}\n", lines[0], lines[1], lines[3]);
        assert!(matches!(
            Ledger::read(without.as_bytes()),
            Err(Error::Chain { line: 3 })
        ));
        // Changed: a weight of three made one.
        let changed = text.replacen(
            " nick 3 anna,ben,cleo 0101",
            " nick 1 anna,ben,cleo 0101",
            1,
        );
        assert_ne!(changed, text);
        assert!(matches!(
            Ledger::read(changed.as_bytes()),
            Err(Error::Chain { line: 3 })
        ));
        // Put in.
        let doubled = format!("{}\n{}\n{}\n{}\n", lines[0], lines[1], lines[1], lines[2]);
        assert!(matches!(
            Ledger::read(doubled.as_bytes()),
            Err(Error::Chain { line: 3 })
        ));
        // A first entry that claims to be the first and names a digest.
        let mut first = Ledger::default();
        first
            .append(at(0), act(Class::Deletions, 1, Outcome::Executed))
            .expect("appended");
        let forged = first.text().replacen(&"0".repeat(64), &"1".repeat(64), 1);
        let error = Ledger::read(forged.as_bytes()).expect_err("refused");
        assert!(
            matches!(error, Error::Chain { line: 2 }),
            "{}",
            atomos_error::said(&error)
        );
        assert!(atomos_error::said(&error).contains("changed, taken out or put in"));
    }

    /// Verifies: REQ-UPDATE-101. Technique: syntax. Oracle: specification.
    #[test]
    fn what_is_no_entry_is_refused_at_its_line() {
        let mut ledger = ledger();
        ledger
            .append(at(4_000), Record::Anchored { count: 17 })
            .expect("appended");
        let text = ledger.text();
        let refused = |from: &str, to: &str| {
            let changed = text.replacen(from, to, 1);
            assert_ne!(changed, text, "{from:?}");
            match Ledger::read(changed.as_bytes()) {
                Err(Error::Line { line }) => line,
                other => panic!("{to:?}: {other:?}"),
            }
        };
        let released = " released anna,+recovery\n";
        for (from, to, line) in [
            ("\n1 0000", "\n0 0000", 2),
            ("\n1 0000", "\n01 0000", 2),
            (" act administrator_grants", " act admin_grants", 2),
            (" act administrator_grants", " deed administrator_grants", 2),
            (" nick 3 ", " Nick 3 ", 2),
            (" nick 3 ", "  3 ", 2),
            (" nick 3 ", " nick 0 ", 2),
            (" 3 anna,ben,cleo ", " ", 2),
            (" 3 anna,ben,cleo ", " 3 anna,,cleo ", 2),
            (" 3 anna,ben,cleo ", " 3 anna,-,cleo ", 2),
            (" executed\n", " done\n", 2),
            (" executed\n", " executed anna\n", 2),
            (" blocked count\n", " blocked anna\n", 3),
            (" blocked count\n", " blocked\n", 3),
            (released, " released\n", 4),
            (released, " released anna,,nick\n", 4),
            (released, " released Anna\n", 4),
            (released, " released anna,anna\n", 4),
            (released, " released +other\n", 4),
            (" anchored 17\n", " anchored 00\n", 5),
            (" anchored 17\n", " anchored 17 18\n", 5),
            (" anchored 17\n", " acknowledged 17 anna\n", 5),
            (" executed\n", " exceeded anna\n", 2),
            (" 0101", " 01G1", 2),
            (" 0101", " 0A01", 2),
            ("\n1 0000", "\n1 00G0", 2),
            ("\n1 0000", "\n1", 2),
            (" 1734300001000 ", " 1734300001000x ", 2),
            (" 1734300001000 nts ", " 1734300001000 NTS ", 2),
        ] {
            assert_eq!(refused(from, to), line, "{to:?}");
        }
        let cut = format!("{}x", text.trim_end());
        assert!(matches!(
            Ledger::read(cut.as_bytes()),
            Err(Error::Line { line: 5 })
        ));
        assert!(matches!(Ledger::read(b"ledger\n"), Err(Error::Form)));
        assert!(matches!(Ledger::read(&[0xff]), Err(Error::Text)));
        assert_eq!(Error::Text.to_string(), "the brake's ledger is not text");
        assert_eq!(
            Error::Form.to_string(),
            "the brake's ledger does not begin with \"atomos-brake-ledger\""
        );
    }

    /// Verifies: REQ-UPDATE-102. Technique: boundary, partition. Oracle: specification.
    #[test]
    fn an_epoch_holds_every_count_unknown_for_a_day_and_ages_what_came_before() {
        let broken = Ledger::anew(b"what did not read", at(1_000));
        let text = broken.text();
        assert!(text.contains(" broken unread "), "{text}");
        assert_eq!(Ledger::read(text.as_bytes()).expect("reads"), broken);
        assert!(matches!(
            broken.unsound(&at(1_000)),
            Some(Cause::Unread { .. })
        ));
        assert!(broken.unsound(&at(DAY)).is_some());
        assert_eq!(broken.unsound(&at(DAY + 1_000)), None);
        assert_eq!(ledger().unsound(&at(0)), None);
        assert_eq!(
            Ledger::read(
                text.replacen(" broken unread ", " broken unread x", 1)
                    .as_bytes()
            )
            .map_err(|error| error.to_string())
            .expect_err("refused"),
            "line 2 of the brake's ledger is no entry"
        );
        // Every cause reads back, and is said.
        for cause in [Cause::Lost, Cause::Anchor, Cause::Clock] {
            let mut ledger = ledger();
            ledger
                .append(at(5_000), Record::Broken(cause))
                .expect("appended");
            assert_eq!(
                Ledger::read(ledger.text().as_bytes()).expect("reads"),
                ledger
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

    /// Verifies: REQ-UPDATE-103. Technique: boundary. Oracle: specification.
    #[test]
    fn the_oldest_entries_go_once_the_ledger_is_full_and_they_are_a_day_old() {
        let mut ledger = Ledger::default();
        for since in 0..(KEPT as u64 + 10) {
            ledger
                .append(at(since), act(Class::Deletions, 1, Outcome::Executed))
                .expect("appended");
        }
        // Nothing a day old: everything kept.
        let mut kept = ledger.clone();
        kept.compacted(&at(KEPT as u64 + 10), |_| false)
            .expect("compacted");
        assert_eq!(kept, ledger);
        // A day on: down to what is kept, still chained, its places kept.
        let mut compacted = ledger.clone();
        compacted
            .compacted(&at(DAY + 5), |_| false)
            .expect("compacted");
        assert_eq!(compacted.entries().len(), KEPT + 4);
        compacted
            .compacted(&at(2 * DAY), |_| false)
            .expect("compacted");
        assert_eq!(compacted.entries().len(), KEPT);
        assert_eq!(compacted.length(), ledger.length());
        assert_eq!(compacted.entries()[0].sequence, 11);
        let read = Ledger::read(compacted.text().as_bytes()).expect("still chained");
        assert_eq!(read, compacted);
    }

    /// Verifies: REQ-UPDATE-103. Technique: partition. Oracle: specification.
    #[test]
    fn compaction_carries_a_block_the_kept_acts_and_the_anchor_forward_uncounted() {
        let mut ledger = Ledger::default();
        // Executed past a limit: 6 never acknowledged, 5 acknowledged.
        ledger
            .append(at(0), act(Class::Weakenings, 6, Outcome::Exceeded))
            .expect("appended");
        ledger
            .append(at(0), act(Class::Weakenings, 5, Outcome::Exceeded))
            .expect("appended");
        ledger
            .append(
                at(0),
                Record::Acknowledged {
                    statement: [5; 32],
                    by: vec!["anna".to_owned()],
                },
            )
            .expect("appended");
        ledger
            .append(
                at(0),
                act(
                    Class::AdministratorGrants,
                    9,
                    Outcome::Blocked(Block::Consent),
                ),
            )
            .expect("appended");
        ledger
            .append(at(1), act(Class::Publications, 8, Outcome::Executed))
            .expect("appended");
        ledger
            .append(
                at(2),
                act(Class::Deletions, 7, Outcome::Blocked(Block::Consent)),
            )
            .expect("appended");
        ledger
            .append(at(3), act(Class::Deletions, 7, Outcome::Executed))
            .expect("appended");
        ledger
            .append(at(4), Record::Anchored { count: 3 })
            .expect("appended");
        for since in 5..(KEPT as u64 + 10) {
            ledger
                .append(at(since), act(Class::Deletions, 1, Outcome::Executed))
                .expect("appended");
        }
        let now = at(3 * DAY);
        // Kept: the publications, and the act of 5 -- the version that runs
        // past a limit and acknowledged.
        ledger
            .compacted(&now, |acted| {
                acted.class == Class::Publications || acted.statement == [5; 32]
            })
            .expect("compacted");
        let carried: Vec<(&str, u8)> = ledger
            .entries()
            .iter()
            .filter_map(|entry| match &entry.record {
                Record::Carried(acted) => Some((acted.class.word(), acted.statement[0])),
                Record::Acknowledged { statement, .. } => Some(("acknowledged", statement[0])),
                _ => None,
            })
            .collect();
        // The act past a limit nobody acknowledged; the one acknowledged,
        // asked for, with its acknowledgement after it; the block still
        // unreleased; the act asked for; the block of 7, decided since, not.
        assert_eq!(
            carried,
            [
                (Class::Weakenings.word(), 6),
                (Class::Weakenings.word(), 5),
                ("acknowledged", 5),
                (Class::AdministratorGrants.word(), 9),
                (Class::Publications.word(), 8)
            ]
        );
        assert_eq!(
            ledger.acknowledged(&[5; 32]),
            Some(["anna".to_owned()].as_slice())
        );
        assert_eq!(
            ledger
                .unacknowledged()
                .iter()
                .map(|acted| acted.statement[0])
                .collect::<Vec<_>>(),
            [6]
        );
        assert_eq!(
            ledger.decided(&[9; 32], Class::AdministratorGrants),
            Some(&Outcome::Blocked(Block::Consent))
        );
        assert!(ledger.holds(Class::Publications, "anna"));
        assert_eq!(ledger.anchor(), Some(3));
        assert_eq!(ledger.entries().last().map(|entry| entry.at), Some(now));
        assert_eq!(
            Ledger::read(ledger.text().as_bytes()).expect("chained"),
            ledger
        );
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

    /// Verifies: REQ-UPDATE-101. Technique: partition. Oracle: specification (the SHA-256 of
    /// the line as written).
    #[test]
    fn an_entry_s_line_is_what_its_digest_is_over() {
        let entry = Entry {
            sequence: 1,
            previous: [0; 32],
            at: at(5),
            record: Record::Broken(Cause::Unread { ledger: [9; 32] }),
        };
        assert_eq!(
            entry.digest(),
            atomos_cryptography::digest::sha256(entry.line().as_bytes())
        );
        assert_eq!(entry.acted(), None);
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_bytes_read_as_a_ledger_or_are_refused(bytes: Vec<u8>) {
            // §7: a reader panics on nothing.
            let _ = Ledger::read(&bytes);
        }

        /// Verifies: REQ-UPDATE-101. Technique: property. Oracle: relation (the round trip).
        #[test]
        fn any_ledger_reads_back_as_written(
            weights in proptest::collection::vec(1u64..1_000_000, 0..20),
            actor in "[a-z][a-z0-9-]{0,20}",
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
            proptest::prop_assert_eq!(Ledger::read(ledger.text().as_bytes()).expect("reads"), ledger);
        }

        /// Verifies: REQ-UPDATE-101. Technique: syntax, property. Oracle: specification (the
        /// first line is the format's name alone).
        #[test]
        fn a_ledger_begins_with_its_name_alone_and_nothing_else_reads_as_one(
            first in proptest::prop_oneof![proptest::strategy::Just("atomos-brake-ledger".to_owned()), "[ -~]{0,30}"],
        ) {
            // Q-535: the first line is the format's name, with no number
            // of a form; the reader takes exactly that line.
            let text = ledger().text();
            proptest::prop_assert_eq!(text.lines().next(), Some("atomos-brake-ledger"));
            let rest = text.split_once('\n').map_or("", |(_, rest)| rest);
            let other = format!("{first}\n{rest}");
            if first == FIRST_LINE {
                proptest::prop_assert_eq!(Ledger::read(other.as_bytes()).expect("reads"), ledger());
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
                let read = Ledger::read(ledger.text().as_bytes()).expect("reads");
                proptest::prop_assert_eq!(&read, &ledger);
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
            actor in "[a-z0-9-]{1,12}",
            weight in 1u64..u64::MAX,
            objects in proptest::collection::vec("[!-+--~]{2,12}", 0..4),
            by in proptest::collection::btree_set("[a-z0-9-]{1,8}", 1..4),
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
            let read = Ledger::read(ledger.text().as_bytes()).expect("reads");
            proptest::prop_assert_eq!(read.entries()[0].acted(), Some(&acted));
        }
    }
}
