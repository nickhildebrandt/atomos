// SPDX-License-Identifier: Apache-2.0

//! A log's anchor in the TPM, held as `atomos_ledger::anchor` asks: its
//! counter and the record of the count it was begun at beside it (decision
//! 0094), read -- the record filled where a begin left it unwritten under a
//! counted counter, the count read being the first, as no raise comes
//! before the record is written -- and begun or raised. The one holder of
//! every anchor of atomos (coretech-r3: one anti-rollback protocol; one
//! holder, coretech-r82): the velocity brake's ledger's (decision 0097 as
//! amended, its clock unit), the ESP's machine record's (decision 0304 §3,
//! its writer) and the sites' agreement member's (decision 0081 as amended
//! 2026-12-31, its start, `atomos-node sites-member`).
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

    /// The sites' agreement member's: `0x01A7000E` and `0x01A7000F`.
    pub const MEMBER: Self = Self {
        counter: Counter::MemberAnchor,
        begun: Record::MemberBegun,
    };
}

atomos_error::error! {
    /// Why what a log asked of its anchor was not done.
    #[derive(Debug)]
    pub enum Unanchored {
        /// The TPM, or an index of it, refused.
        #[error(transparent)]
        Tpm(#[from] Error),
        /// A raise was asked, and the record of the begin holds no count: a
        /// raise before it would leave a begun counter read as counted on.
        #[error(
            "a raise of {} was asked, and {} holds no count: the counter is raised only over the \
             record of its begin", .0.counter.index(), .0.begun.index()
        )]
        Unbegun(Anchor),
    }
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
    /// by as well.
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
