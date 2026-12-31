// SPDX-License-Identifier: Apache-2.0

//! The ESP's machine record written (decision 0304 §3, REQ-BOOT-251): one
//! write onto every ESP of the boot set, its steps in the order
//! `atomos_machine_record::write::steps` gives -- the order the model check
//! of every cut drives -- over the verdicts of the one anti-rollback
//! protocol (`atomos_ledger::anchor`) on the record's counter, which the
//! one holder of an anchor keeps ([`crate::anchor`], whose reading fills
//! the record of a begin cut short before anything else).
//!
//! A write reads both copies of every ESP, holds each to its checksum and
//! its tag under the record's key the vault derives, and takes the newest
//! that counts -- tagged, its anchor not behind the counter -- as what it
//! changes; gives its copies the generation one above every tagged copy
//! and the anchor the protocol keeps; writes on each ESP the copy that does
//! not count, else the older, and reads it back; and only then begins or
//! raises the counter as the protocol asks. A write that takes no copy on
//! any ESP moves no counter. A write that does not begin the record anew
//! -- every write but the installation's -- refuses where no copy counts:
//! it would begin it from nothing, the vault's files lost with the rest.

use std::ops::Range;

use atomos_cryptography::tpm::Tpm;
use atomos_fat::medium::Medium;
use atomos_ledger::anchor::{self as protocol, Behind};
use atomos_machine_record::copy::{Checked, Header, Long, Message, Parsed};
use atomos_machine_record::record::{Record, Unput};
use atomos_machine_record::region::{Region, Small};
use atomos_machine_record::{chosen, write};
use atomos_vault::RecordKey;

use crate::Error;
use crate::anchor::{self, Anchor, Unanchored};
use crate::parent::StorageParent;

/// One ESP of the boot set as a write reaches it: its partition, read and
/// written by position, its unique GUID and its length.
pub struct Esp<M> {
    /// What names it where a write says it: its device.
    pub name: String,
    /// Its partition.
    pub medium: M,
    /// Its unique partition GUID, as its GPT entry holds it.
    pub partition: [u8; 16],
    /// Its length in bytes.
    pub length: u64,
}

impl<M> std::fmt::Debug for Esp<M> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Esp")
            .field("name", &self.name)
            .field("partition", &self.partition)
            .field("length", &self.length)
            .finish_non_exhaustive()
    }
}

/// Why a write wrote nothing, or moved no counter.
#[derive(Debug, thiserror::Error)]
pub enum Unwritten {
    /// The record's counter could not be read.
    #[error("the record's counter could not be read from the TPM")]
    Tpm(#[from] Error),
    /// What the protocol asked of the counter was not done, after the
    /// copies were written.
    #[error("the record's counter in the TPM was not moved after the copies were written")]
    Unanchored(#[from] Unanchored),
    /// The newest copy that counts is behind the counter, and the write
    /// does not begin the record anew.
    #[error("the machine record's newest copy that counts")]
    Behind(#[from] Behind),
    /// No copy counts, and the write does not begin the record anew: it
    /// would begin it from nothing.
    #[error(
        "no copy of the machine record counts on any ESP, and only the installation begins it \
         anew: nothing is written"
    )]
    NoneCounts,
    /// The generations are at their last.
    #[error("the machine record's generation is at its last: nothing is written")]
    Last,
    /// The change was refused.
    #[error(transparent)]
    Changed(#[from] Unput),
    /// The record is longer than a copy's room.
    #[error(transparent)]
    Long(#[from] Long),
    /// No tag could be made under the record's key.
    #[error("the machine record's tag could not be made: {0}")]
    Untagged(String),
    /// No ESP took its copy: the counter is left where it was.
    #[error(
        "none of the {0} ESPs took its copy of the machine record: the record's counter is left \
         as it was"
    )]
    Nowhere(usize),
}

/// Why one ESP did not take its copy.
#[derive(Debug, thiserror::Error)]
pub enum Untaken {
    /// Its partition is too short for the record's rooms.
    #[error(transparent)]
    Small(#[from] Small),
    /// It could not be written or read back: what the disk said.
    #[error("it could not be written or read back")]
    Disk(#[from] std::io::Error),
    /// What was read back is not the copy written.
    #[error("what it holds after the write is not the copy written")]
    Changed,
}

/// What a write did.
#[derive(Debug)]
pub struct Written {
    /// The generation its copies carry.
    pub generation: u64,
    /// The anchor its copies carry.
    pub anchored: Option<u64>,
    /// Each ESP, in the order handed, by its name: the region its copy
    /// took, or why it took none.
    pub esps: Vec<(String, Result<Region, Untaken>)>,
}

/// Both copies of `esp` that hold their checksum: each its region and,
/// where its room holds one, the copy.
fn read<M: Medium>(esp: &Esp<M>) -> Vec<(Region, Checked)> {
    Region::BOTH
        .into_iter()
        .filter_map(|region| {
            let range = region.within(esp.length).ok()?;
            let room = loaded(&esp.medium, &range).ok()?;
            let parsed = Parsed::read(&room, esp.partition).ok()?;
            let checksum = atomos_cryptography::digest::content(parsed.message());
            Some((region, parsed.checked(checksum).ok()?))
        })
        .collect()
}

/// The bytes of `medium` over `range`.
fn loaded(medium: &impl Medium, range: &Range<u64>) -> Result<Vec<u8>, std::io::Error> {
    let length = usize::try_from(range.end - range.start).map_err(std::io::Error::other)?;
    let mut bytes = vec![0; length];
    medium.load(&mut bytes, range.start)?;
    Ok(bytes)
}

/// The record written onto `esps` -- every ESP of the boot set -- as
/// `change` makes it of the newest copy that counts, its counter in `tpm`
/// under `parent` kept as the protocol asks; the record begun anew where
/// `anew`, as the installation begins it.
///
/// # Errors
///
/// [`Unwritten`]: the counter unread, the record behind it or none
/// counting where the write does not begin it anew, the generations at
/// their last, the change refused, the record too long, no tag; no ESP
/// that took its copy; and what the TPM refused of the counter once the
/// copies were written.
pub fn written<M: Medium>(
    (tpm, parent): (&mut Tpm, &StorageParent),
    key: &RecordKey,
    esps: &[Esp<M>],
    anew: bool,
    change: impl FnOnce(&mut Record) -> Result<(), Unput>,
) -> Result<Written, Unwritten> {
    let found: Vec<Vec<(Region, Checked)>> = esps.iter().map(read).collect();
    // The reading fills the record of a begin cut short: the first step.
    let reading = anchor::read(tpm, parent, Anchor::MACHINE_RECORD)?;
    // A tag that cannot be checked holds not: the copy is one that does
    // not count, as a forged one is.
    let holds = |copy: &Checked| key.holds(copy.message(), copy.tag()).unwrap_or(false);
    let counts = |copy: &Checked| holds(copy) && !protocol::behind(copy.header().anchored, reading);
    let every: Vec<Checked> = found
        .iter()
        .flatten()
        .map(|(_, copy)| copy.clone())
        .collect();
    let trusted = chosen::trusted(&every, holds, |anchored| {
        protocol::behind(anchored, reading)
    });
    if trusted.is_none() && !anew {
        return Err(Unwritten::NoneCounts);
    }
    let anchored = protocol::kept(
        trusted.and_then(|copy| copy.header().anchored),
        Some(reading),
        anew,
    )?;
    let generation = chosen::generation(&every, holds).ok_or(Unwritten::Last)?;
    let mut record = trusted.map_or_else(Record::new, |copy| copy.record().clone());
    change(&mut record)?;
    let asked = match protocol::asked(anchored, Some(reading)) {
        protocol::Asked::Nothing => write::Asked::Nothing,
        protocol::Asked::Begin => write::Asked::Begin,
        protocol::Asked::Raise(count) => write::Asked::Raise(count),
    };
    let mut taken: Vec<(String, Result<Region, Untaken>)> = Vec::new();
    for step in write::steps(esps.len(), false, asked) {
        match step {
            write::Step::Copy { esp: at } => {
                let (esp, found) = (&esps[at], &found[at]);
                let generation_of = |region: Region| {
                    found
                        .iter()
                        .find(|(held, copy)| *held == region && counts(copy))
                        .map(|(_, copy)| copy.header().generation)
                };
                let region =
                    chosen::written(generation_of(Region::Reserved), generation_of(Region::Tail));
                let header = Header {
                    partition: esp.partition,
                    generation,
                    anchored,
                };
                let message = Message::of(&header, &record)?;
                let checksum = atomos_cryptography::digest::content(message.bytes());
                let tag = key
                    .tag(message.bytes())
                    .map_err(|why| Unwritten::Untagged(why.to_string()))?;
                let bytes = message.sealed(checksum, tag);
                let put = put(esp, region, &bytes, (&header, &record)).map(|()| region);
                taken.push((esp.name.clone(), put));
            }
            // Past the copies: none taken anywhere moves no counter.
            write::Step::Begin | write::Step::Recorded | write::Step::Raise(_)
                if !taken.iter().any(|(_, put)| put.is_ok()) =>
            {
                return Err(Unwritten::Nowhere(esps.len()));
            }
            write::Step::Begin => anchor::begun(tpm, parent, Anchor::MACHINE_RECORD)?,
            write::Step::Recorded => anchor::recorded(tpm, parent, Anchor::MACHINE_RECORD)?,
            write::Step::Raise(count) => anchor::asked(
                tpm,
                parent,
                Anchor::MACHINE_RECORD,
                protocol::Asked::Raise(count),
            )?,
            // Done by the reading, before anything else.
            write::Step::Fill => {}
        }
    }
    if !taken.iter().any(|(_, put)| put.is_ok()) {
        return Err(Unwritten::Nowhere(esps.len()));
    }
    Ok(Written {
        generation,
        anchored,
        esps: taken,
    })
}

/// The copy `bytes` of `(header, record)` written into `region` of `esp`,
/// past every cache, and read back as written.
fn put<M: Medium>(
    esp: &Esp<M>,
    region: Region,
    bytes: &[u8],
    (header, record): (&Header, &Record),
) -> Result<(), Untaken> {
    let range = region.within(esp.length)?;
    esp.medium.store(bytes, range.start)?;
    esp.medium.settled()?;
    let room = loaded(&esp.medium, &range)?;
    let back = Parsed::read(&room, esp.partition).map_err(|_| Untaken::Changed)?;
    let checksum = atomos_cryptography::digest::content(back.message());
    match back.checked(checksum) {
        Ok(copy) if copy.header() == *header && copy.record() == record => Ok(()),
        _ => Err(Untaken::Changed),
    }
}
