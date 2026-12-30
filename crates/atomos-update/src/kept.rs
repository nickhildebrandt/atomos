// SPDX-License-Identifier: Apache-2.0

//! What the updater keeps in the machine's TPM, asked through `atomos-tpm`
//! (roadmap M18.4; decisions 0078 and 0094): the minimum version's counter
//! ([`NvIndex::Minimum`]) and the record of the last version marked good
//! beside it ([`NvIndex::Proven`]), each held to its Name before anything
//! is asked of it. Read once a start into
//! [`atomos_image::floor::DIRECTORY`] ([`left`]), where the writer and the
//! reporter, which reach no TPM, read it; counted up to the version marked
//! good ([`Kept::raise`]) and recorded ([`Kept::record`]) by the raise's
//! unit. atomos Setup defines both as it installs the machine
//! (`atomos_tpm::nv::lay`): nothing here defines, takes away or
//! begins an index -- one that is missing, never counted or another's is
//! said, and the check fails closed (D-20261223-0423-2).
//!
//! And the velocity brake's ledger anchor ([`NvIndex::LedgerAnchor`]) with
//! the record of the count it was begun at beside it
//! ([`NvIndex::AnchorBegun`], decision 0097 as amended): read, begun and
//! raised as the ledger asks (`atomos_ledger::anchor`) by the brake's
//! clock unit before each writer's pass ([`Kept::anchor`],
//! [`Kept::anchor_asked`]), and left in [`atomos_brake::clock::ANCHOR`] for
//! the pass ([`left_anchor`], [`anchor_left`]). Setup defines both
//! unwritten; the begin counts the counter for the first time and writes
//! the count it reads into the record, so that an unwritten record under a
//! counted counter holds the first count, as no raise comes before it is
//! written.

use std::path::Path;

use atomos_cryptography::tpm::{Device, NvWriter, Tpm};
use atomos_image::floor::Floor;
use atomos_ledger::anchor::{Asked, First, Reading};
use atomos_tpm::nv::{self, Held};
use atomos_tpm::parent::StorageParent;
use atomos_tpm_model::{Counter, NvIndex, Record};
use atomos_vault::administrator::Day;

use crate::floor::{Lost, Proven};

/// Why the TPM's indices were not read, raised or recorded.
#[derive(Debug, thiserror::Error)]
pub enum Unkept {
    /// The TPM, or an index of it, refused.
    #[error(transparent)]
    Tpm(#[from] atomos_tpm::Error),
    /// The minimum's counter, defined by atomos Setup and counted by it to
    /// the installed version's day, was never counted.
    #[error(
        "{} was never counted: atomos Setup counts it to the installed version's day as it \
         installs the machine, and nothing counts it here for the first time",
        NvIndex::Minimum
    )]
    Uncounted,
    /// The TPM answered no value for PCR 7.
    #[error("the TPM answered no value for PCR 7, which the record's write policy is bound to")]
    Pcr7,
    /// The ledger anchor's begin record holds no count where the ledger
    /// asks for a raise: a raise before it would leave a begun counter read
    /// as counted on.
    #[error(
        "{} holds no count yet, and {} is not raised before it does",
        NvIndex::AnchorBegun,
        NvIndex::LedgerAnchor
    )]
    Unbegun,
    /// The TPM was not reached: what every reading of a start then says.
    #[error("{0}")]
    Unopened(String),
    /// The record of the last version marked good is not one a version is
    /// written into: missing -- atomos Setup defines it --, of its shape
    /// under another write policy, which is never taken away, or not read.
    #[error("{index} is not written: {0}", index = NvIndex::Proven)]
    Unrecordable(Lost),
}

impl From<atomos_cryptography::tpm::Error> for Unkept {
    fn from(error: atomos_cryptography::tpm::Error) -> Self {
        Self::Tpm(atomos_tpm::Error::Tpm(error))
    }
}

/// What the check of the minimum reads of the TPM: the minimum and the
/// record of the last version marked good beside it, each held to the Name
/// atomos defines it with, or why not ([`read`]).
pub type Read = (Result<Floor, Unkept>, Result<Proven, Unkept>);

/// The minimum and the record beside it read from the TPM on `device`
/// ([`Kept::minimum`], [`Kept::proven`]), or why not: where the TPM is not
/// reached, its cause for both. Nothing is defined, counted or written.
pub fn read(device: Device) -> Read {
    match Kept::open(device) {
        Ok(mut kept) => (kept.minimum(), kept.proven()),
        Err(error) => {
            let said = atomos_error::said(&error);
            (Err(error), Err(Unkept::Unopened(said)))
        }
    }
}

/// The machine's TPM, opened for the updater, with its storage parent.
#[derive(Debug)]
pub struct Kept {
    /// The TPM.
    tpm: Tpm,
    /// Its storage parent, which every session is salted by.
    parent: StorageParent,
}

impl Kept {
    /// The TPM on `device` and its storage parent.
    ///
    /// # Errors
    ///
    /// [`Unkept::Tpm`] where it is not reached, or keeps no storage parent.
    pub fn open(device: Device) -> Result<Self, Unkept> {
        let mut tpm = Tpm::open(device)?;
        let parent = atomos_tpm::parent::take(&mut tpm)?;
        Ok(Self { tpm, parent })
    }

    /// The minimum version the TPM holds.
    ///
    /// # Errors
    ///
    /// [`Unkept::Tpm`] where the counter is missing, another's or not read;
    /// [`Unkept::Uncounted`] where it was never counted.
    pub fn minimum(&mut self) -> Result<Floor, Unkept> {
        match nv::held(&mut self.tpm, &self.parent, NvIndex::Minimum, &[])? {
            Held::Written(count) => Ok(Floor { count }),
            Held::Absent => Err(atomos_tpm::Error::Missing(NvIndex::Minimum).into()),
            Held::Unwritten | Held::Unbound => Err(Unkept::Uncounted),
        }
    }

    /// The record of the last version marked good, held to the write policy
    /// this start's PCR 7 makes ([`nv::proven_policy`]): a day, or why there
    /// is none a version may be held to.
    ///
    /// # Errors
    ///
    /// [`Unkept::Tpm`] where it is another's index, or not read.
    pub fn proven(&mut self) -> Result<Proven, Unkept> {
        let policy = nv::proven_policy(&self.pcr_7()?);
        Ok(
            match nv::held(&mut self.tpm, &self.parent, NvIndex::Proven, &policy)? {
                Held::Written(count) => atomos_image::floor::proven::Record { count }
                    .day()
                    .map_or(Proven::Lost(Lost::Empty), |day| {
                        Proven::Of(Day::at(0).days_later(day))
                    }),
                Held::Unwritten => Proven::Lost(Lost::Empty),
                Held::Unbound => Proven::Lost(Lost::Unbound),
                Held::Absent => Proven::Lost(Lost::Absent),
            },
        )
    }

    /// The minimum counted up to `target` (`atomos_tpm::nv::raised`): the
    /// count it holds at the end.
    ///
    /// # Errors
    ///
    /// [`Unkept::Tpm`] where the TPM refused, or was busy -- the next start
    /// counts on.
    pub fn raise(&mut self, target: u64) -> Result<u64, Unkept> {
        Ok(nv::raised(
            &mut self.tpm,
            &self.parent,
            Counter::Minimum,
            target,
        )?)
    }

    /// The record of the last version marked good written as `day`'s count,
    /// under its write policy: PCR 7 as this start measured it
    /// ([`nv::proven_written`], the one write of it: asked again in a new
    /// session where a PCR measured beside it failed one, PCR 7 held to the
    /// value read here).
    ///
    /// # Errors
    ///
    /// [`Unkept::Tpm`] where the TPM refused: PCR 7 not the one the record
    /// was defined for, or changed during the write, the index missing or
    /// another's, a PCR measured during every session.
    pub fn record(&mut self, day: Day) -> Result<(), Unkept> {
        let pcr_7 = self.pcr_7()?;
        nv::proven_written(
            &mut self.tpm,
            &self.parent,
            &pcr_7,
            atomos_image::floor::count(day.number()),
        )?;
        Ok(())
    }

    /// The velocity brake's ledger anchor as the TPM holds it now, the
    /// record of the count it was begun at beside it filled where it is
    /// unwritten under a counted counter -- a begin cut off before it wrote
    /// it: the count read is the first, as no raise comes before the record
    /// is written. Never counted: [`Reading::Undefined`], which the ledger
    /// asks to begin.
    ///
    /// # Errors
    ///
    /// [`Unkept::Tpm`] where either index is missing or another's, or the
    /// TPM refused.
    pub fn anchor(&mut self) -> Result<Reading, Unkept> {
        let count = match nv::held(&mut self.tpm, &self.parent, NvIndex::LedgerAnchor, &[])? {
            Held::Written(count) => count,
            Held::Unwritten => return Ok(Reading::Undefined),
            Held::Absent | Held::Unbound => {
                return Err(atomos_tpm::Error::Missing(NvIndex::LedgerAnchor).into());
            }
        };
        let first = match nv::held(&mut self.tpm, &self.parent, NvIndex::AnchorBegun, &[])? {
            Held::Written(first) => First::Holds(first),
            Held::Unwritten => {
                nv::write(
                    &mut self.tpm,
                    &self.parent,
                    Record::AnchorBegun,
                    &[],
                    &NvWriter::Own,
                    count,
                )?;
                First::Holds(count)
            }
            Held::Absent | Held::Unbound => {
                return Err(atomos_tpm::Error::Missing(NvIndex::AnchorBegun).into());
            }
        };
        Ok(atomos_ledger::anchor::counter(count, first))
    }

    /// The ledger's anchor kept as a ledger anchored at `anchored` asks
    /// ([`atomos_ledger::anchor::asked`]) -- begun or raised where it asks,
    /// and read again -- before a pass judges by it: what was read first,
    /// what was asked, and what is read now. What the brake's clock unit does
    /// before each pass on a machine that runs, and atomos Setup before it
    /// writes the version a stick brings into one that does not
    /// ([`crate::installed`]).
    ///
    /// # Errors
    ///
    /// As [`Kept::anchor`] and [`Kept::anchor_asked`].
    pub fn anchor_kept(
        &mut self,
        anchored: Option<u64>,
    ) -> Result<(Reading, Asked, Reading), Unkept> {
        let read = self.anchor()?;
        let asked = atomos_ledger::anchor::asked(anchored, Some(read));
        if asked == Asked::Nothing {
            return Ok((read, asked, read));
        }
        self.anchor_asked(asked)?;
        Ok((read, asked, self.anchor()?))
    }

    /// What the ledger asked of its anchor done ([`atomos_ledger::anchor::asked`]):
    /// begun -- counted for the first time, the TPM setting it above every
    /// count it ever had, and the count it reads written into the record
    /// beside it, over whatever that held -- or raised to the count asked, its record read written
    /// first; nothing for [`Asked::Nothing`].
    ///
    /// # Errors
    ///
    /// [`Unkept::Tpm`] where the TPM refused, [`Unkept::Unbegun`] where a
    /// raise finds the record unwritten.
    pub fn anchor_asked(&mut self, asked: Asked) -> Result<(), Unkept> {
        match asked {
            Asked::Nothing => Ok(()),
            Asked::Begin => {
                nv::increment(&mut self.tpm, &self.parent, Counter::LedgerAnchor)?;
                // Read back and recorded whatever the record holds: one
                // written before the begin -- by whoever holds its empty
                // authorization -- would otherwise stand beside the first
                // count, and every pass after it begin an epoch (the model
                // check's `BeginKeepsTheRecord`).
                let count = nv::held(&mut self.tpm, &self.parent, NvIndex::LedgerAnchor, &[])?
                    .written()
                    .ok_or(atomos_tpm::Error::Missing(NvIndex::LedgerAnchor))?;
                nv::write(
                    &mut self.tpm,
                    &self.parent,
                    Record::AnchorBegun,
                    &[],
                    &NvWriter::Own,
                    count,
                )?;
                Ok(())
            }
            Asked::Raise(target) => {
                match nv::held(&mut self.tpm, &self.parent, NvIndex::AnchorBegun, &[])? {
                    Held::Written(_) => {}
                    _ => return Err(Unkept::Unbegun),
                }
                nv::raised(&mut self.tpm, &self.parent, Counter::LedgerAnchor, target)?;
                Ok(())
            }
        }
    }

    /// What PCR 7 holds now.
    fn pcr_7(&mut self) -> Result<[u8; 32], Unkept> {
        self.tpm.pcrs(&[7])?.into_iter().next().ok_or(Unkept::Pcr7)
    }
}

/// What was read of the TPM, `minimum` and `proven`, left in `directory`
/// for the writer and the reporter, which reach no TPM -- each file there
/// before taken away first, so that what is there is this reading's: the
/// counter's eight bytes ([`atomos_image::floor::COUNT`]) or why it was not
/// read ([`atomos_image::floor::FAILED`]); the record's eight bytes, the
/// mark of why there is none, or why it was not read
/// ([`atomos_image::floor::proven`]).
///
/// # Errors
///
/// What the file system said, where a file could not be written or taken
/// away.
pub fn left(
    directory: &Path,
    minimum: &Result<Floor, Unkept>,
    proven: &Result<Proven, Unkept>,
) -> Result<(), std::io::Error> {
    left_minimum(directory, minimum)?;
    left_proven(directory, proven)
}

/// `bytes` written whole into `path`, replacing what is there: a reader
/// finds the file whole or not at all (CONTRIBUTING 5d rule 52).
fn written_whole(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    atomos_syscall_process::replacement::replace(
        path,
        atomos_syscall_process::replacement::Attributes::mode(0o644),
        atomos_syscall_process::replacement::Existing::Replaced,
        |mut written| std::io::Write::write_all(&mut written, bytes),
    )
}

/// `files` of `directory` taken away, where there.
fn taken_away(directory: &Path, files: &[&str]) -> Result<(), std::io::Error> {
    for file in files {
        match std::fs::remove_file(directory.join(file)) {
            Err(error) if error.kind() != std::io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
    }
    Ok(())
}

/// The check's pass taken away from `directory`
/// ([`atomos_image::floor::HELD`]), where there: what the check does
/// before it reads anything, so that a pass an earlier run left never
/// stands for this one's.
///
/// # Errors
///
/// What the file system said.
pub fn unheld(directory: &Path) -> Result<(), std::io::Error> {
    taken_away(directory, &[atomos_image::floor::HELD])
}

/// The check's pass left in `directory` ([`atomos_image::floor::HELD`]),
/// whole: `running`, the version held to the minimum, and a line's end --
/// what `boot-complete.target` asserts, left on a passing verdict alone.
///
/// # Errors
///
/// What the file system said.
pub fn held(directory: &Path, running: &str) -> Result<(), std::io::Error> {
    std::fs::create_dir_all(directory)?;
    written_whole(
        &directory.join(atomos_image::floor::HELD),
        format!("{running}\n").as_bytes(),
    )
}

/// The minimum as it was read, or why not, left in `directory` ([`left`]).
///
/// # Errors
///
/// What the file system said.
pub fn left_minimum(
    directory: &Path,
    minimum: &Result<Floor, Unkept>,
) -> Result<(), std::io::Error> {
    use atomos_image::floor::{COUNT, FAILED};
    std::fs::create_dir_all(directory)?;
    taken_away(directory, &[COUNT, FAILED])?;
    match minimum {
        Ok(floor) => written_whole(&directory.join(COUNT), &floor.count.to_be_bytes()),
        Err(why) => written_whole(&directory.join(FAILED), atomos_error::said(why).as_bytes()),
    }
}

/// The record of the last version marked good as it was read, or why not,
/// left in `directory` ([`left`]).
///
/// # Errors
///
/// What the file system said.
pub fn left_proven(
    directory: &Path,
    proven: &Result<Proven, Unkept>,
) -> Result<(), std::io::Error> {
    use atomos_image::floor::proven::{ABSENT, FAILED, UNBOUND, UNWRITTEN, VALUE};
    std::fs::create_dir_all(directory)?;
    taken_away(directory, &[VALUE, ABSENT, UNWRITTEN, UNBOUND, FAILED])?;
    let at = |file: &str| directory.join(file);
    match proven {
        Ok(Proven::Of(day)) => written_whole(
            &at(VALUE),
            &atomos_image::floor::count(day.number()).to_be_bytes(),
        ),
        Ok(Proven::Lost(Lost::Absent)) => written_whole(&at(ABSENT), b""),
        Ok(Proven::Lost(Lost::Empty)) => written_whole(&at(UNWRITTEN), b""),
        Ok(Proven::Lost(Lost::Unbound)) => written_whole(&at(UNBOUND), b""),
        Ok(Proven::Lost(Lost::Unread)) => {
            written_whole(&at(FAILED), Lost::Unread.to_string().as_bytes())
        }
        Err(why) => written_whole(&at(FAILED), atomos_error::said(why).as_bytes()),
    }
}

/// The file of [`atomos_brake::clock::ANCHOR`] the brake's clock unit
/// leaves the anchor's reading in: `counted <count>`, `begun <count>` or
/// `undefined`.
pub const ANCHOR_READING: &str = "reading";

/// The file of [`atomos_brake::clock::ANCHOR`] the brake's clock unit leaves
/// why the anchor was not read in, said.
pub const ANCHOR_FAILED: &str = "failed";

/// The anchor as it was read, or why not, left in `directory` for the
/// writer's pass, which reaches no TPM ([`anchor_left`]): what was there
/// before taken away first, and the new file put in place whole, by the
/// one replacement (§5d rule 52).
///
/// # Errors
///
/// What the file system said.
pub fn left_anchor(
    directory: &Path,
    anchor: &Result<Reading, Unkept>,
) -> Result<(), std::io::Error> {
    std::fs::create_dir_all(directory)?;
    taken_away(directory, &[ANCHOR_READING, ANCHOR_FAILED])?;
    let (file, text) = match anchor {
        Ok(Reading::Counted(count)) => (ANCHOR_READING, format!("counted {count}\n")),
        Ok(Reading::Begun(count)) => (ANCHOR_READING, format!("begun {count}\n")),
        Ok(Reading::Undefined) => (ANCHOR_READING, "undefined\n".to_owned()),
        Err(why) => (ANCHOR_FAILED, format!("{}\n", atomos_error::said(why))),
    };
    written_whole(&directory.join(file), text.as_bytes())
}

/// What an earlier run left of the anchor in `directory` taken away, as a
/// run begins: a pass that reads while the TPM is asked reads nothing
/// rather than the reading before ([`left_anchor`] writes this run's at its
/// end).
///
/// # Errors
///
/// What the file system said.
pub fn anchor_taken_away(directory: &Path) -> Result<(), std::io::Error> {
    taken_away(directory, &[ANCHOR_READING, ANCHOR_FAILED])
}

/// Why what the brake's clock unit left of the anchor is no reading.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Unleft {
    /// The unit could not read the anchor, as it said.
    #[error("the TPM's ledger anchor was not read: {0}")]
    Refused(String),
    /// What it left does not read as a reading.
    #[error("{0:?} is no reading of the ledger's anchor")]
    Unread(String),
}

/// The reading [`left_anchor`] left, `reading` the text of
/// [`ANCHOR_READING`] and `failed` that of [`ANCHOR_FAILED`], where there.
///
/// # Errors
///
/// [`Unleft::Refused`] where the unit said why it read nothing,
/// [`Unleft::Unread`] where the reading is not one.
pub fn anchor_left(reading: Option<&str>, failed: Option<&str>) -> Result<Reading, Unleft> {
    if let Some(failed) = failed {
        return Err(Unleft::Refused(failed.trim_end().to_owned()));
    }
    let text = reading.unwrap_or_default();
    let unread = || Unleft::Unread(text.to_owned());
    let mut words = text.split_ascii_whitespace();
    let reading = match (words.next(), words.next(), words.next()) {
        (Some("undefined"), None, None) => Reading::Undefined,
        (Some("counted"), Some(count), None) => {
            Reading::Counted(count.parse().map_err(|_| unread())?)
        }
        (Some("begun"), Some(count), None) => Reading::Begun(count.parse().map_err(|_| unread())?),
        _ => return Err(unread()),
    };
    Ok(reading)
}

#[cfg(test)]
mod tests {
    use atomos_image::floor::proven::{ABSENT, FAILED, UNBOUND, UNWRITTEN, VALUE};
    use atomos_ledger::anchor::Reading;

    use super::{
        ANCHOR_FAILED, ANCHOR_READING, Lost, Proven, Unkept, Unleft, anchor_left,
        anchor_taken_away, left_anchor, left_proven,
    };

    /// Requirement: decision 0097 as amended -- what the brake's clock unit
    /// leaves of the anchor is read back as it was. Oracle: the readings
    /// themselves, written and read through the file system (round trip).
    /// Technique: partition -- each reading, and a refusal.
    #[test]
    fn an_anchor_left_reads_back_as_it_was() {
        let directory = tempfile::tempdir().expect("a directory");
        for reading in [Reading::Undefined, Reading::Begun(7), Reading::Counted(9)] {
            left_anchor(directory.path(), &Ok(reading)).expect("left");
            let text = std::fs::read_to_string(directory.path().join(ANCHOR_READING)).ok();
            assert!(!directory.path().join(ANCHOR_FAILED).exists());
            assert_eq!(anchor_left(text.as_deref(), None), Ok(reading));
        }
        left_anchor(directory.path(), &Err(Unkept::Unbegun)).expect("left");
        assert!(!directory.path().join(ANCHOR_READING).exists());
        let failed = std::fs::read_to_string(directory.path().join(ANCHOR_FAILED)).ok();
        assert!(matches!(
            anchor_left(None, failed.as_deref()),
            Err(Unleft::Refused(said)) if said.contains("0x01a70004")
        ));
        // A run that begins takes away what the one before left, a reading
        // or a refusal, and leaves nothing where nothing was.
        anchor_taken_away(directory.path()).expect("taken away");
        left_anchor(directory.path(), &Ok(Reading::Counted(9))).expect("left");
        anchor_taken_away(directory.path()).expect("taken away");
        assert!(!directory.path().join(ANCHOR_READING).exists());
        assert!(!directory.path().join(ANCHOR_FAILED).exists());
    }

    /// Requirement: decision 0097 as amended -- a reading left half, or by
    /// another, is no reading. Oracle: the grammar `left_anchor` writes.
    /// Technique: boundary -- nothing, an extra word, a count that is not
    /// one, past `u64`.
    #[test]
    fn what_is_no_reading_is_said() {
        for text in [
            "",
            "counted",
            "counted 1 2",
            "begun x",
            "counted 18446744073709551616",
            "Undefined",
        ] {
            assert_eq!(
                anchor_left(Some(text), None),
                Err(Unleft::Unread(text.to_owned())),
                "{text:?}"
            );
        }
        assert_eq!(anchor_left(None, None), Err(Unleft::Unread(String::new())));
    }

    /// Requirement: decision 0094 as amended -- what was read of the record
    /// is left as one file, each reason it holds no day under its own name,
    /// what was there before taken away. Oracle: specification. Technique:
    /// partition -- every reason there is no record.
    #[test]
    fn each_reason_the_record_holds_no_day_is_left_under_its_own_name() {
        let directory = tempfile::tempdir().expect("a directory");
        for (lost, file) in [
            (Lost::Absent, ABSENT),
            (Lost::Empty, UNWRITTEN),
            (Lost::Unbound, UNBOUND),
            (Lost::Unread, FAILED),
        ] {
            left_proven(directory.path(), &Ok(Proven::Lost(lost))).expect("left");
            let left: Vec<_> = [VALUE, ABSENT, UNWRITTEN, UNBOUND, FAILED]
                .into_iter()
                .filter(|name| directory.path().join(name).exists())
                .collect();
            assert_eq!(left, [file], "{lost:?}");
        }
        let said = std::fs::read_to_string(directory.path().join(FAILED)).expect("left");
        assert_eq!(said, Lost::Unread.to_string());
    }
}
