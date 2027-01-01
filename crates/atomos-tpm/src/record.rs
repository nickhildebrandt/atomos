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
//! A copy is written only on an ESP whose FAT volume leaves the record's
//! rooms, as its boot sector says: one laid before them keeps its file
//! system, and is said as an ESP that took no copy.

use std::ops::Range;

use atomos_cryptography::tpm::Tpm;
use atomos_fat::boot::{Geometry, Unusable};
use atomos_fat::medium::Medium;
use atomos_ledger::anchor::{self as protocol, Behind};
use atomos_machine_record::copy::{Checked, Header, Long, Message, Parsed};
use atomos_machine_record::record::{Record, Unput};
use atomos_machine_record::region::{RESERVED, Region, Small, TAIL};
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

atomos_error::error! {
    /// Why a write wrote nothing, or moved no counter.
    #[derive(Debug)]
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
}

atomos_error::error! {
    /// Why one ESP did not take its copy.
    #[derive(Debug)]
    pub enum Untaken {
        /// Its partition is too short for the record's rooms.
        #[error(transparent)]
        Small(#[from] Small),
        /// Its boot sector describes no FAT volume: nothing tells where its
        /// file system lies, so no copy is written around it.
        #[error("its boot sector describes no FAT volume: {0}")]
        Unlaid(Unusable),
        /// Its FAT volume, as its boot sector says, leaves not the record's
        /// rooms: an ESP laid before them, whose file system a copy would
        /// overwrite.
        #[error(
            "its FAT volume keeps {reserved} reserved bytes and ends {beyond} bytes before its \
             partition's end, where the machine record's copies take {} and {}: it was laid \
             before them, and no copy is written over its file system",
            RESERVED,
            TAIL
        )]
        Roomless {
            /// The bytes its reserved sectors take.
            reserved: u64,
            /// The bytes of its partition past its volume's end, or nought
            /// where its volume says it is larger than its partition.
            beyond: u64,
        },
        /// It could not be written or read back: what the disk said.
        #[error("it could not be written or read back")]
        Disk(#[from] std::io::Error),
        /// What was read back is not the copy written.
        #[error("what it holds after the write is not the copy written")]
        Changed,
    }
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

/// Whether the FAT volume on `esp` leaves the record's rooms, as its boot
/// sector says: its reserved sectors at least [`RESERVED`] bytes, its end at
/// least [`TAIL`] bytes before its partition's (decision 0304 §3). The rooms
/// are found from the partition's length alone; a copy is written into them
/// only where the volume keeps out of them, so that an ESP laid before them
/// keeps its file system.
fn roomy<M: Medium>(esp: &Esp<M>) -> Result<(), Untaken> {
    let mut boot = [0; 512];
    esp.medium.load(&mut boot, 0)?;
    let geometry = Geometry::of(&boot, esp.length).map_err(Untaken::Unlaid)?;
    let sector = u64::from(geometry.sector);
    let reserved = u64::from(geometry.reserved) * sector;
    let beyond = esp
        .length
        .saturating_sub(u64::from(geometry.sectors) * sector);
    if reserved < RESERVED || beyond < TAIL {
        return Err(Untaken::Roomless { reserved, beyond });
    }
    Ok(())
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
    roomy(esp)?;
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

#[cfg(test)]
mod tests {
    use atomos_fat::medium::{Medium, Memory};
    use atomos_fat::write::{self, Format, Layout, Room};
    use atomos_machine_record::copy::Header;
    use atomos_machine_record::record::Record;
    use atomos_machine_record::region::{RESERVED, Region};

    use super::{Esp, Untaken, put, roomy};

    /// An ESP's length here: both rooms and 32 mebibytes between.
    const LENGTH: u64 = 40 << 20;

    /// An ESP of [`LENGTH`] bytes holding a FAT volume laid as `room` asks,
    /// or nothing where none.
    fn esp(room: Option<Room>) -> Esp<Memory> {
        let medium = Memory::new(LENGTH);
        if let Some(room) = room {
            let layout = Layout {
                hidden: 2_048,
                sectors: u32::try_from(LENGTH / 512).expect("a u32"),
                sector: atomos_fat::boot::Sector::Bytes512,
            };
            let format = Format {
                kind: None,
                cluster: None,
                room,
                ..Format::ESP
            };
            let volume = write::write(&[], layout, &format).expect("a volume");
            for piece in &volume.pieces {
                medium.store(&piece.bytes, piece.at).expect("stored");
            }
        }
        Esp {
            name: "/dev/vda1".to_owned(),
            medium,
            partition: [1; 16],
            length: LENGTH,
        }
    }

    /// Verifies: REQ-BOOT-247, REQ-BOOT-251. Requirement: decision 0304 §3
    /// -- a writer writes a copy only on an ESP whose volume leaves the
    /// room, as atomos-fat reads its boot sector; an ESP laid before keeps
    /// its file system. Technique: partition (a volume that leaves the
    /// rooms, one laid before them, none). Oracle: specification.
    #[test]
    fn a_copy_is_written_only_where_the_volume_leaves_the_rooms() {
        assert!(roomy(&esp(Some(Room::MachineRecord))).is_ok());
        let before = esp(Some(Room::Whole));
        let laid = before.medium.blocks();
        let header = Header {
            partition: [1; 16],
            generation: 1,
            anchored: Some(0),
        };
        for region in Region::BOTH {
            let refused = put(&before, region, &[0xA5; 512], (&header, &Record::new()))
                .expect_err("laid before the rooms");
            let Untaken::Roomless { reserved, beyond } = refused else {
                panic!("{refused:?}");
            };
            assert!(reserved < RESERVED, "{reserved}");
            assert_eq!(beyond, 0);
            assert_eq!(
                atomos_error::said(&refused),
                format!(
                    "its FAT volume keeps {reserved} reserved bytes and ends 0 bytes before its \
                     partition's end, where the machine record's copies take 4194304 and \
                     4194304: it was laid before them, and no copy is written over its file \
                     system"
                )
            );
        }
        assert_eq!(before.medium.blocks(), laid, "its file system kept");
        let blank = esp(None);
        let refused = roomy(&blank).expect_err("no volume");
        assert!(matches!(refused, Untaken::Unlaid(_)), "{refused:?}");
        assert_eq!(
            atomos_error::said(&refused),
            "its boot sector describes no FAT volume: its boot sector has no signature"
        );
        assert_eq!(blank.medium.blocks(), Vec::new(), "nothing written");
    }
}
