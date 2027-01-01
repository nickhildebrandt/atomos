// SPDX-License-Identifier: Apache-2.0

//! A log's anchor in the TPM, held as `atomos_ledger::anchor` asks: its
//! counter and the record of the count it was begun at beside it (decision
//! 0094), read -- the record filled where a begin left it unwritten under a
//! counted counter, the count read being the first, as no raise comes
//! before the record is written -- and begun or raised. The one holder of
//! every anchor of atomos (coretech-r3: one anti-rollback protocol; one
//! holder, coretech-r82): the velocity brake's ledger's (decision 0097 as
//! amended, its clock unit), the ESP's machine record's (decision 0304 §3,
//! its writer), the sites' agreement member's (decision 0081 as amended
//! 2026-12-31, its start, `atomos-node sites-member`), the device vault's
//! (decision 0019 as amended 2026-12-31, the keyring) and the persons'
//! records' (decision 0316 as amended 2026-12-31, the login daemon), one
//! writer each: the one protocol's invariant holds per anchor (the
//! coordinator's answer to 03-ledgergeneration's question (a), 2026-12-30).
//!
//! **A store's anchor, and no generation.** What a store carries of its
//! anchor is the count it asked the counter to reach as it was last written
//! (`anchored`, as the ledger's checkpoint says it): a count of the TPM's
//! choosing, never a generation -- neither replication's fencing token, nor
//! the hub's chain-break generation of a dataset, nor the project vault's
//! recovery key's --, as it counts nothing of the store's own and orders
//! only its copies, the newest one the counter reaches.
//!
//! atomos Setup defines both indices of each pair unwritten
//! ([`crate::nv::provision`]); nothing here defines one. A raise comes only
//! over a written record of the begin: under an unwritten one the first
//! count is not known, and a copy anchored before the begin would read as
//! counting on (the security review of decision 0097, finding 3).

use atomos_cryptography::tpm::{NvWriter, Tpm};
use atomos_cryptography::tpm_policy::nv::{Counter, Record};
use atomos_ledger::anchor::{Asked, First, Reading};

use crate::Error;
use crate::nv::{self, Held};
use crate::parent::StorageParent;

/// A log's counter and the record of its begin beside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Anchor {
    /// The counter.
    pub counter: Counter,
    /// The record of the count it was begun at.
    pub begun: Record,
}

impl Anchor {
    /// The velocity brake's ledger's: `0x01A70003` and `0x01A70004`.
    pub const LEDGER: Self = Self {
        counter: Counter::LedgerAnchor,
        begun: Record::AnchorBegun,
    };

    /// The ESP's machine record's: `0x01A7000A` and `0x01A7000B`.
    pub const MACHINE_RECORD: Self = Self {
        counter: Counter::RecordAnchor,
        begun: Record::RecordBegun,
    };

    /// The device vault's file's: `0x01A70012` and `0x01A70013`.
    pub const DEVICE_VAULT: Self = Self {
        counter: Counter::DeviceVaultAnchor,
        begun: Record::DeviceVaultBegun,
    };

    /// The persons' records' manifest's: `0x01A70010` and `0x01A70011`.
    pub const PERSONS: Self = Self {
        counter: Counter::PersonsAnchor,
        begun: Record::PersonsBegun,
    };

    /// The sites' agreement member's: `0x01A7000E` and `0x01A7000F`.
    pub const MEMBER: Self = Self {
        counter: Counter::MemberAnchor,
        begun: Record::MemberBegun,
    };
}

/// Why what a log asked of its anchor was not done.
#[derive(Debug, thiserror::Error)]
pub enum Unanchored {
    /// The TPM, or an index of it, refused.
    #[error(transparent)]
    Tpm(#[from] Error),
    /// A raise was asked, and the record of the begin holds no count: a
    /// raise before it would leave a begun counter read as counted on.
    #[error(
        "a raise of {} was asked, and {} holds no count: the counter is raised only over the \
         record of its begin",
        .0.counter.index(),
        .0.begun.index()
    )]
    Unbegun(Anchor),
}

/// `anchor` as the TPM holds it now, the record of its begin filled where
/// it is unwritten under a counted counter. Never counted:
/// [`Reading::Undefined`], which the log asks to begin.
///
/// # Errors
///
/// [`Error::Missing`] where either index is missing, [`Error::Foreign`]
/// where one is another's, [`Error::Tpm`] where the TPM refused.
pub fn read(tpm: &mut Tpm, parent: &StorageParent, anchor: Anchor) -> Result<Reading, Error> {
    let counter = anchor.counter.index();
    let count = match nv::held(tpm, parent, counter, &[])? {
        Held::Written(count) => count,
        Held::Unwritten => return Ok(Reading::Undefined),
        Held::Absent | Held::Unbound => return Err(Error::Missing(counter)),
    };
    let first = match nv::held(tpm, parent, anchor.begun.index(), &[])? {
        Held::Written(first) => First::Holds(first),
        Held::Unwritten => {
            nv::write(tpm, parent, anchor.begun, &[], &NvWriter::Own, count)?;
            First::Holds(count)
        }
        Held::Absent | Held::Unbound => return Err(Error::Missing(anchor.begun.index())),
    };
    Ok(atomos_ledger::anchor::counter(count, first))
}

/// The first of a begin's two acts: `anchor`'s counter counted for the
/// first time, the TPM setting it above every count it ever had.
///
/// # Errors
///
/// [`Error::Missing`] where the counter is missing, [`Error::Foreign`]
/// where it is another's, [`Error::Tpm`] where the TPM refused.
pub fn begun(tpm: &mut Tpm, parent: &StorageParent, anchor: Anchor) -> Result<(), Error> {
    nv::increment(tpm, parent, anchor.counter)
}

/// The second of a begin's two acts: the count `anchor`'s counter reads
/// written into the record of its begin, over whatever that held -- one
/// written before the begin, by whoever holds its empty authorization,
/// would otherwise stand beside the first count, and every pass after it
/// begin an epoch (the ledger's model check, `BeginKeepsTheRecord`).
///
/// # Errors
///
/// [`Error::Missing`] where either index is missing or the counter was
/// never counted, [`Error::Foreign`] where one is another's, [`Error::Tpm`]
/// where the TPM refused.
pub fn recorded(tpm: &mut Tpm, parent: &StorageParent, anchor: Anchor) -> Result<(), Error> {
    let counter = anchor.counter.index();
    let count = nv::held(tpm, parent, counter, &[])?
        .written()
        .ok_or(Error::Missing(counter))?;
    nv::write(tpm, parent, anchor.begun, &[], &NvWriter::Own, count)
}

/// What a log `asked` of `anchor` done: begun -- counted for the first
/// time, the TPM setting it above every count it ever had, and the count
/// it reads written into the record of its begin, over whatever that
/// held -- or raised to the count asked over a written record; nothing for
/// [`Asked::Nothing`].
///
/// # Errors
///
/// [`Unanchored::Tpm`] where the TPM refused, [`Unanchored::Unbegun`]
/// where a raise finds the record unwritten.
pub fn asked(
    tpm: &mut Tpm,
    parent: &StorageParent,
    anchor: Anchor,
    asked: Asked,
) -> Result<(), Unanchored> {
    match asked {
        Asked::Nothing => Ok(()),
        Asked::Begin => {
            begun(tpm, parent, anchor)?;
            recorded(tpm, parent, anchor)?;
            Ok(())
        }
        Asked::Raise(target) => {
            match nv::held(tpm, parent, anchor.begun.index(), &[])? {
                Held::Written(_) => {}
                Held::Unwritten | Held::Absent | Held::Unbound => {
                    return Err(Unanchored::Unbegun(anchor));
                }
            }
            nv::raised(tpm, parent, anchor.counter, target)?;
            Ok(())
        }
    }
}

/// A store's anchor as its one writer reaches it: read, and what the
/// store asks of it done. On a machine [`OnDevice`]; a test's stands in
/// with a counter of its own.
pub trait Holder: Send {
    /// The anchor as the TPM holds it now ([`read`]).
    ///
    /// # Errors
    ///
    /// As [`read`].
    fn read(&mut self) -> Result<Reading, Error>;

    /// What the store asked of it done ([`asked`]).
    ///
    /// # Errors
    ///
    /// As [`asked`].
    fn asked(&mut self, asked: Asked) -> Result<(), Unanchored>;
}

/// `anchor` in the TPM at `device`, opened and its storage parent taken
/// for each act, so that its writer holds no session with it between.
#[derive(Debug, Clone, Copy)]
pub struct OnDevice {
    /// The TPM.
    pub device: atomos_cryptography::tpm::Device,
    /// The anchor.
    pub anchor: Anchor,
}

impl OnDevice {
    /// The TPM opened and its storage parent taken: the one opening of the
    /// TPM for an anchor, which [`crate::nv::seat`] lays a seat's indices
    /// by as well, the lay's first start ([`nv::first_start`]) among them
    /// (the coordinator's ruling of 2027-01-01, coretech-r142 7 (a)).
    ///
    /// # Errors
    ///
    /// [`Error::Tpm`] where the TPM is not reached; what
    /// [`crate::parent::take`] refuses.
    pub(crate) fn opened(self) -> Result<(Tpm, StorageParent), Error> {
        let mut tpm = Tpm::open(self.device)?;
        let parent = crate::parent::take(&mut tpm)?;
        Ok((tpm, parent))
    }
}

impl Holder for OnDevice {
    fn read(&mut self) -> Result<Reading, Error> {
        let (mut tpm, parent) = self.opened()?;
        read(&mut tpm, &parent, self.anchor)
    }

    fn asked(&mut self, done: Asked) -> Result<(), Unanchored> {
        if done == Asked::Nothing {
            return Ok(());
        }
        let (mut tpm, parent) = self.opened()?;
        asked(&mut tpm, &parent, self.anchor, done)
    }
}

/// Why a store was not taken, or its next copy not anchored.
#[derive(Debug, thiserror::Error)]
pub enum Unheld {
    /// The store is behind its anchor: a copy put back, the TPM cleared,
    /// or the counter raised from another system -- refused, and taken
    /// again only by an act that names its cause ([`Anew`]).
    #[error(
        "it is anchored at {}, and its anchor in the TPM reads {}: it is behind it -- a copy put \
         back, the TPM cleared, or the counter raised from another system --, refused, and \
         taken again only by an act that names its cause",
        said_anchored(*.anchored),
        said_reading(*.reading)
    )]
    Behind {
        /// The count the store carries.
        anchored: Option<u64>,
        /// The anchor as it was read.
        reading: Reading,
    },
    /// The anchor stands at the most a TPM counts: no copy is anchored
    /// above it.
    #[error(
        "its anchor in the TPM reads {}, the most a TPM counts: no copy is anchored above it",
        said_reading(*.reading)
    )]
    Spent {
        /// The anchor as it was read.
        reading: Reading,
    },
    /// The anchor could not be read, begun or raised.
    #[error(transparent)]
    Unanchored(#[from] Unanchored),
}

impl From<Error> for Unheld {
    fn from(error: Error) -> Self {
        Self::Unanchored(Unanchored::Tpm(error))
    }
}

/// A count a store carries, as a sentence says it.
fn said_anchored(anchored: Option<u64>) -> String {
    anchored.map_or_else(|| "nothing".to_owned(), |count| count.to_string())
}

/// An anchor as it was read, as a sentence says it.
fn said_reading(reading: Reading) -> String {
    match reading {
        Reading::Counted(count) => format!("{count}"),
        Reading::Begun(count) => format!("{count}, as it was begun"),
        Reading::Undefined => "never begun".to_owned(),
    }
}

/// Why a store's anchor is begun anew under it: the act that names it --
/// never the reader, which only ever finds a store behind. The machine
/// recovered under the administrator's key that recovers it -- the same
/// chip cleared (05-recovervault's `atomos machine recover` on a known
/// chip), or a new one (06-recoverchip's) --, whose counter is defined anew
/// and reads as never begun under every store that was anchored before.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Anew {
    /// The machine recovered under the administrator's key `by` (its
    /// fingerprint), on the chip `chip` says.
    Recovered {
        /// The chip it was recovered on.
        chip: Chip,
        /// The fingerprint of the administrator's key that recovered it.
        by: String,
    },
}

/// The chip a machine was recovered on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Chip {
    /// The chip the register knows, cleared -- by a firmware update, or in
    /// the firmware's menu.
    Known,
    /// A new chip: the mainboard or the TPM replaced.
    New,
}

impl std::fmt::Display for Anew {
    /// As the journal says the cause beside the store kept anew.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Recovered { chip, by } => write!(
                f,
                "the machine recovered on {} under the administrator's key {by}",
                match chip {
                    Chip::Known => "its own chip, cleared",
                    Chip::New => "a new chip",
                }
            ),
        }
    }
}

/// A store's next copy as its writer is to anchor it: the count it
/// records, and the anchor as it was read before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Next {
    /// The count the copy records ([`atomos_ledger::anchor::recorded`]).
    pub count: u64,
    /// The anchor as it was read before the copy.
    pub reading: Reading,
}

/// Whether a store anchored at `anchored` is taken, its anchor held by
/// `holder`: held to it ([`atomos_ledger::anchor::refused`]), and what an
/// earlier write asked of the anchor and did not see done -- a raise cut
/// off -- done, then the anchor read again. A store behind is refused,
/// never repaired (D-20261223-0423-2); and so is one that carries an
/// anchor under a counter never begun, or the begin itself -- or, under a
/// counter never raised, the count it was begun at: only the act that
/// makes a store begins its anchor, before its first copy, one count below
/// it.
///
/// # Errors
///
/// [`Unheld::Behind`], or what reading, beginning or raising the anchor
/// refused.
pub fn taken(holder: &mut dyn Holder, anchored: Option<u64>) -> Result<Reading, Unheld> {
    let reading = holder.read()?;
    // A store is begun only by the act that makes it ([`next`]): one that
    // carries an anchor under a counter never begun -- its index taken
    // away and laid again, the machine set back to its first start -- is
    // never begun over (the coordinator's answer (d) to
    // 03-ledgergeneration, 2026-12-31).
    if atomos_ledger::anchor::refused(anchored, reading) {
        return Err(Unheld::Behind { anchored, reading });
    }
    let asked = atomos_ledger::anchor::asked(anchored, Some(reading));
    if asked == Asked::Nothing {
        return Ok(reading);
    }
    holder.asked(asked)?;
    Ok(holder.read()?)
}

/// The count a store's next copy records over one anchored at `anchored`,
/// its anchor held by `holder`: one count above the counter as it is read
/// ([`atomos_ledger::anchor::recorded`]), whatever the store was anchored
/// at. Without an act, [`taken`] reads it first -- a store behind its
/// counter refused, and a raise an earlier write left undone done, so that
/// no two copies share a count; where the act `anew` names its cause, the
/// counter is read as it stands and `anchored` is not looked at, the store
/// behind among it. A counter the TPM counts on and never back is set to
/// no count a store chose: the copy takes the count above it. Where the
/// counter was never begun -- the store's making, or a recovery on a
/// counter laid anew -- it is begun first, so that the copy records the
/// count above the one it was begun at and never
/// [`atomos_ledger::anchor::BEGUN`], which no store is taken at: the record
/// of the begin is written by its own empty authorization, and whoever
/// writes it could make a copy anchored at the begin read as not yet
/// raised past (the review of 2026-12-31, finding 1). A making cut after
/// its begin is made again over it ([`atomos_ledger::anchor::refused`]).
///
/// # Errors
///
/// [`Unheld::Behind`] where the store is behind and no act names a cause;
/// [`Unheld::Spent`] at the counter's last count; what reading, beginning
/// or raising the anchor refused.
pub fn next(
    holder: &mut dyn Holder,
    anchored: Option<u64>,
    anew: Option<&Anew>,
) -> Result<Next, Unheld> {
    let reading = match anew {
        None => taken(holder, anchored)?,
        Some(_) => holder.read()?,
    };
    let reading = match reading {
        Reading::Undefined => {
            holder.asked(Asked::Begin)?;
            holder.read()?
        }
        reading => reading,
    };
    let count = atomos_ledger::anchor::recorded(Some(reading)).ok_or(Unheld::Spent { reading })?;
    Ok(Next { count, reading })
}

/// What a store's copy `next` asks of its anchor once the copy is kept --
/// synced -- done: the anchor raised to its count.
///
/// # Errors
///
/// What beginning or raising the anchor refused: the copy is kept all the
/// same, and the store's next open or write does it ([`taken`]).
pub fn raised(holder: &mut dyn Holder, next: Next) -> Result<(), Unanchored> {
    holder.asked(atomos_ledger::anchor::asked(
        Some(next.count),
        Some(next.reading),
    ))
}

#[cfg(test)]
mod tests {
    use atomos_ledger::anchor::{Asked, BEGUN, Reading};

    use super::{Anchor, Anew, Chip, Holder, Next, Unanchored, Unheld, next, raised, taken};
    use crate::Error;

    /// A counter of the test's own, as a TPM counts one: begun above every
    /// count it ever had, raised one count at a time; and what it was
    /// asked, in order. Where `refuses`, every act is refused.
    #[derive(Debug, Default)]
    struct Counter {
        reading: Option<Reading>,
        asked: Vec<Asked>,
        refuses: bool,
    }

    impl Counter {
        fn at(reading: Reading) -> Self {
            Self {
                reading: Some(reading),
                ..Self::default()
            }
        }
    }

    impl Holder for Counter {
        fn read(&mut self) -> Result<Reading, Error> {
            if self.refuses {
                return Err(Error::Missing(Anchor::DEVICE_VAULT.counter.index()));
            }
            Ok(self.reading.unwrap_or(Reading::Undefined))
        }

        fn asked(&mut self, asked: Asked) -> Result<(), Unanchored> {
            if self.refuses {
                return Err(Unanchored::Unbegun(Anchor::DEVICE_VAULT));
            }
            self.asked.push(asked);
            self.reading = match (asked, self.reading) {
                (Asked::Begin, _) => Some(Reading::Begun(40)),
                (Asked::Raise(count), _) => Some(Reading::Counted(count)),
                (Asked::Nothing, reading) => reading,
            };
            Ok(())
        }
    }

    /// Verifies: REQ-VAULT-363. Technique: partition and boundary -- a
    /// store's anchor against its counter: none and never begun, one behind
    /// (a raise cut off), equal, two behind, ahead, and never begun under an
    /// anchor. Oracle:
    /// specification (`atomos_ledger::anchor::behind`).
    #[test]
    fn a_store_is_taken_at_its_count_or_one_above_and_refused_otherwise() {
        // Equal: nothing to do.
        let mut counter = Counter::at(Reading::Counted(41));
        assert_eq!(
            taken(&mut counter, Some(41)).ok(),
            Some(Reading::Counted(41))
        );
        assert_eq!(counter.asked, []);
        // Asked nothing, the counter reads as it did.
        counter.asked(Asked::Nothing).expect("nothing asked");
        assert_eq!(counter.read().ok(), Some(Reading::Counted(41)));
        // One above: a raise cut off, done now and read again.
        let mut counter = Counter::at(Reading::Counted(41));
        assert_eq!(
            taken(&mut counter, Some(42)).ok(),
            Some(Reading::Counted(42))
        );
        assert_eq!(counter.asked, [Asked::Raise(42)]);
        // Nothing anchored, the counter never begun, or begun and never
        // raised: a store not made yet, or a making cut after its begin,
        // taken as it is -- its making begins the counter, or made over it.
        for reading in [Reading::Undefined, Reading::Begun(40)] {
            let mut counter = Counter::at(reading);
            assert_eq!(taken(&mut counter, None).ok(), Some(reading));
            assert_eq!(counter.asked, []);
        }
        // Behind: one copy back, two, ahead of what was asked, the TPM
        // cleared, the store taken away.
        for (anchored, reading) in [
            (Some(40), Reading::Counted(41)),
            (Some(39), Reading::Counted(41)),
            (Some(43), Reading::Counted(41)),
            (Some(41), Reading::Undefined),
            // Anchored at the begin, whatever the counter reads: no copy is
            // written before the begin, and the begin's record says what
            // its writer made it say.
            (Some(BEGUN), Reading::Undefined),
            (Some(BEGUN), Reading::Begun(41)),
            (Some(BEGUN), Reading::Counted(41)),
            // Anchored at the begin's own count: a copy from before it,
            // the counter begun again beside it.
            (Some(41), Reading::Begun(41)),
            (None, Reading::Counted(41)),
        ] {
            let mut counter = Counter::at(reading);
            assert!(
                matches!(
                    taken(&mut counter, anchored),
                    Err(Unheld::Behind { anchored: a, reading: r }) if a == anchored && r == reading
                ),
                "{anchored:?} under {reading:?}"
            );
            assert_eq!(counter.asked, [], "refused, never repaired");
        }
    }

    /// Verifies: REQ-VAULT-363. Technique: state transition -- a store's
    /// writes, each cut before its raise. Oracle: specification: the next
    /// copy records one count above the counter's, after any raise left
    /// undone is done, so that no two copies share a count.
    #[test]
    fn each_copy_records_its_own_count_and_raises_the_anchor_to_it() {
        let mut counter = Counter::default();
        // The making begins the counter before its first copy, which records
        // one above the begin -- never the begin itself.
        let first = next(&mut counter, None, None).expect("the first copy");
        assert_eq!(
            first,
            Next {
                count: 41,
                reading: Reading::Begun(40)
            }
        );
        assert_ne!(first.count, BEGUN);
        assert_eq!(counter.asked, [Asked::Begin]);
        // Its raise cut off: the second copy does it first, and records one
        // above, its own raise cut off.
        let second = next(&mut counter, Some(first.count), None).expect("the second");
        assert_eq!(second.count, 42);
        // The third, over the second: the raise left undone done first, so
        // that the third records 43, never 42 again.
        let third = next(&mut counter, Some(second.count), None).expect("the third");
        assert_eq!(
            (third.count, counter.reading),
            (43, Some(Reading::Counted(42)))
        );
        raised(&mut counter, third).expect("raised");
        assert_eq!(
            counter.asked,
            [
                Asked::Begin,
                Asked::Raise(41),
                Asked::Raise(42),
                Asked::Raise(43)
            ]
        );
        // The second put back under the third's count: behind -- and so is
        // the first, whatever the begin's record is made to hold.
        for (put_back, reading) in [(42, Reading::Counted(43)), (41, Reading::Begun(43))] {
            counter.reading = Some(reading);
            assert!(matches!(
                next(&mut counter, Some(put_back), None),
                Err(Unheld::Behind { .. })
            ));
        }
    }

    /// Verifies: REQ-VAULT-363. Technique: state transition -- a counter
    /// defined anew by a recovery act under stores anchored before, or
    /// counted on past them, under and above them. Oracle: specification
    /// (decisions-r41 R41-2, decisions-r53 R53-1): kept by the act's cause
    /// alone, at one count above the counter as it is read -- above the
    /// begin where it was never begun -- whatever the store was anchored
    /// at, the next write then anchored and taken; with no act, behind and
    /// refused.
    #[test]
    fn a_store_behind_a_counter_defined_anew_is_kept_only_by_the_recovery_s_cause() {
        for chip in [Chip::Known, Chip::New] {
            let cause = Anew::Recovered {
                chip,
                by: "SHA256:administrator".to_owned(),
            };
            let mut counter = Counter::default();
            // No act: behind.
            assert!(matches!(
                next(&mut counter, Some(7), None),
                Err(Unheld::Behind {
                    anchored: Some(7),
                    reading: Reading::Undefined
                })
            ));
            // The act's cause: the counter begun first, the store's copy
            // anchored one above the begin, not at the count it carried.
            let kept = next(&mut counter, Some(7), Some(&cause)).expect("kept by the cause");
            assert_eq!(kept.count, 41);
            assert_eq!(counter.asked, [Asked::Begin]);
            // Its raise cut off: the store kept anew is taken all the same,
            // the raise done then; and a copy from before the recovery,
            // anchored at the begin, is behind it.
            assert_eq!(
                taken(&mut counter, Some(41)).ok(),
                Some(Reading::Counted(41))
            );
            assert!(matches!(
                taken(&mut counter, Some(BEGUN)),
                Err(Unheld::Behind { .. })
            ));
            // A write after it is taken, one above.
            let after = next(&mut counter, Some(kept.count), None).expect("the write after");
            assert_eq!(after.count, 42);
            raised(&mut counter, after).expect("raised");
            assert_eq!(
                taken(&mut counter, Some(42)).ok(),
                Some(Reading::Counted(42))
            );
            // On a known chip whose counter counted on past the store, or
            // a store anchored above the counter or at none: kept one above
            // the counter, nothing begun -- the count the store carried is
            // not looked at.
            for anchored in [Some(7), Some(500), None] {
                let mut moved_on = Counter::at(Reading::Counted(90));
                let kept = next(&mut moved_on, anchored, Some(&cause)).expect("kept by the cause");
                assert_eq!((kept.count, moved_on.asked.as_slice()), (91, &[][..]));
            }
        }
        assert_eq!(
            Anew::Recovered {
                chip: Chip::Known,
                by: "SHA256:a".to_owned()
            }
            .to_string(),
            "the machine recovered on its own chip, cleared under the administrator's key SHA256:a"
        );
        assert_eq!(
            Anew::Recovered {
                chip: Chip::New,
                by: "SHA256:a".to_owned()
            }
            .to_string(),
            "the machine recovered on a new chip under the administrator's key SHA256:a"
        );
    }

    /// Verifies: REQ-VAULT-363. Technique: error guessing -- a TPM that
    /// refuses, and a counter at the most a TPM counts. Oracle:
    /// specification: nothing is taken or anchored unread.
    #[test]
    fn a_counter_unread_or_spent_takes_and_anchors_nothing() {
        let mut refusing = Counter {
            refuses: true,
            ..Counter::default()
        };
        assert!(matches!(
            taken(&mut refusing, Some(4)),
            Err(Unheld::Unanchored(Unanchored::Tpm(Error::Missing(_))))
        ));
        assert!(matches!(
            raised(
                &mut refusing,
                Next {
                    count: 5,
                    reading: Reading::Counted(4)
                }
            ),
            Err(Unanchored::Unbegun(_))
        ));
        let mut spent = Counter::at(Reading::Counted(u64::MAX));
        let refused = next(&mut spent, Some(u64::MAX), None).expect_err("spent");
        assert!(matches!(refused, Unheld::Spent { .. }), "{refused:?}");
        assert_eq!(
            refused.to_string(),
            format!(
                "its anchor in the TPM reads {}, the most a TPM counts: no copy is anchored \
                 above it",
                u64::MAX
            )
        );
        assert_eq!(
            Unheld::Behind {
                anchored: None,
                reading: Reading::Begun(3)
            }
            .to_string(),
            "it is anchored at nothing, and its anchor in the TPM reads 3, as it was begun: it is \
             behind it -- a copy put back, the TPM cleared, or the counter raised from another \
             system --, refused, and taken again only by an act that names its cause"
        );
        assert!(
            Unheld::Behind {
                anchored: Some(2),
                reading: Reading::Undefined
            }
            .to_string()
            .contains("anchored at 2, and its anchor in the TPM reads never begun")
        );
    }
}
