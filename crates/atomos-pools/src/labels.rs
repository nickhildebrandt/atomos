// SPDX-License-Identifier: Apache-2.0

//! ZFS's labels on a member, as the check reads them: where the four are,
//! and what they say the member holds -- nothing, a creation cut short, a
//! pool and whose, or anything else -- and the import's look for them on
//! every other device (Q-370).

use std::io::{Read as _, Seek as _, SeekFrom};
use std::path::Path;

use atomos_pool_members::tables::partitioned;
use atomos_pool_members::{Unread, at, number_in};

use crate::Machine;
use crate::configuration::{self, Identity};

/// How large one of ZFS's labels is: `vdev_label_t`.
pub const LABEL: u64 = 256 << 10;

/// The first part of a label, `vl_pad1`, which ZFS never writes: noughts in
/// a label of a creation cut short.
const PAD: std::ops::Range<usize> = 0..(8 << 10);

/// The label's boot environment, `vl_be`: noughts, or noughts with the
/// checksum `zpool create` writes at their end.
const BOOT_ENVIRONMENT: std::ops::Range<usize> = (8 << 10)..(16 << 10);

/// The label's configuration, `vl_vdev_phys`: a packed list of names and
/// values, checksummed at its end.
const CONFIGURATION: std::ops::Range<usize> = (16 << 10)..(128 << 10);

/// Where in a label its ring of uberblocks is, `vl_uberblock`, and how long
/// it is: written whole by `zpool create`, checksummed at its end, and
/// after that one uberblock at a time.
const RING: std::ops::Range<usize> = (128 << 10)..(256 << 10);

/// How long an embedded checksum is, `zio_eck_t`: its magic, and the four
/// words of the checksum.
const EMBEDDED: usize = 40;

/// The magic of an embedded checksum, `ZEC_MAGIC`: in the byte order of the
/// machine that wrote it.
const CHECKSUM_MAGIC: u64 = 0x0210_da7a_b10c_7a11;

/// The smallest slot of the ring: each uberblock starts at a multiple of it.
const SLOT: usize = 1 << 10;

/// An uberblock's magic, `UBERBLOCK_MAGIC`, its first eight bytes.
const UBERBLOCK_MAGIC: u64 = 0x00ba_b10c;

/// What a member holds, as its labels say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    /// Noughts where ZFS keeps its labels: nothing.
    Empty,
    /// Labels of a pool whose creation never committed a transaction: what
    /// a crash leaves of `zpool create`, holding nothing.
    Unfinished,
    /// A pool's labels, committed: a pool, and whose, as the
    /// configuration of each committed label says alike.
    Pool(Identity),
    /// Anything else -- another file system, data -- which is never taken:
    /// with the format [`signatures`](crate::signatures) knows it by, where it does.
    Other(Option<&'static str>),
}

/// Where a device of `bytes` keeps ZFS's four labels: two at its start, two
/// at its end, the end taken to a whole label as ZFS takes it. Nothing for a
/// device too small for four.
#[must_use]
pub fn label_places(bytes: u64) -> Option<[u64; 4]> {
    let whole = bytes / LABEL * LABEL;
    (whole >= 4 * LABEL).then(|| [0, LABEL, whole - 2 * LABEL, whole - LABEL])
}

/// The first eight bytes of `bytes`, which has as many.
fn eight(bytes: &[u8]) -> [u8; 8] {
    let mut out = [0u8; 8];
    out.copy_from_slice(&bytes[..8]);
    out
}

/// What one of a member's four places holds.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Place {
    /// Noughts.
    Nothing,
    /// A label whose configuration's checksum holds and says whose pool it
    /// is, with an uberblock of a transaction group past the first: a
    /// pool's.
    Committed(Identity),
    /// A label as `zpool create` writes it before the pool commits: noughts
    /// where ZFS writes nothing, and its boot environment, configuration
    /// and ring each as their checksums say they were written, the ring
    /// holding no uberblock of a transaction group past nought.
    Uncommitted,
    /// Anything else.
    Else,
}

/// Whether `bytes` are all noughts.
fn nothing_in(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| *byte == 0)
}

/// Whether the block `range` of `label`, the label at `at` on its device,
/// carries ZFS's embedded checksum, and the checksum holds: `ZEC_MAGIC` in
/// its last 40 bytes, and after it the SHA-256 of the block -- those four
/// words replaced by the block's place on the device, as OpenZFS's
/// `zio_checksum_label_verifier` says -- each word the digest's next eight
/// bytes read big-endian, in the order the magic is in. The digest is
/// OpenSSL's.
fn checksummed(label: &[u8], range: std::ops::Range<usize>, at: u64) -> bool {
    let Some(block) = label.get(range.clone()) else {
        return false;
    };
    // Every block checked is kilobytes long: its checksum is its last bytes.
    let end = block.len().saturating_sub(EMBEDDED);
    let magic = eight(&block[end..]);
    let little = if u64::from_le_bytes(magic) == CHECKSUM_MAGIC {
        true
    } else if u64::from_be_bytes(magic) == CHECKSUM_MAGIC {
        false
    } else {
        return false;
    };
    let ordered = |word: u64| {
        if little {
            word.to_le_bytes()
        } else {
            word.to_be_bytes()
        }
    };
    let place = at + u64::try_from(range.start).unwrap_or(u64::MAX);
    let mut verified = block.to_vec();
    for (index, word) in [place, 0, 0, 0].into_iter().enumerate() {
        let from = end + 8 + index * 8;
        verified[from..from + 8].copy_from_slice(&ordered(word));
    }
    let sum = atomos_cryptography::digest::standard(
        atomos_cryptography::digest::Standard::ZfsLabelChecksum,
        &verified,
    );
    let expected = &block[end + 8..];
    sum.as_chunks::<8>()
        .0
        .iter()
        .zip(expected.as_chunks::<8>().0)
        .all(|(computed, stored)| ordered(u64::from_be_bytes(*computed)) == *stored)
}

/// Whether the ring of `label` holds an uberblock of a transaction group
/// past nought, in either byte order: whatever its checksum.
fn committed(label: &[u8]) -> bool {
    label
        .get(RING)
        .unwrap_or_default()
        .as_chunks::<SLOT>()
        .0
        .iter()
        .any(|slot| {
            let txg = eight(&slot[16..]);
            (u64::from_le_bytes(eight(slot)) == UBERBLOCK_MAGIC && u64::from_le_bytes(txg) > 0)
                || (u64::from_be_bytes(eight(slot)) == UBERBLOCK_MAGIC
                    && u64::from_be_bytes(txg) > 0)
        })
}

/// What the place at `at` holds, `label` read from it.
fn place(at: u64, label: &[u8]) -> Place {
    if nothing_in(label) {
        return Place::Nothing;
    }
    if committed(label) {
        let identity = label
            .get(CONFIGURATION)
            .filter(|_| checksummed(label, CONFIGURATION, at))
            .and_then(configuration::identity);
        return identity.map_or(Place::Else, Place::Committed);
    }
    let uncommitted = label.get(PAD).is_some_and(nothing_in)
        && checksummed(label, CONFIGURATION, at)
        && (label.get(BOOT_ENVIRONMENT).is_some_and(nothing_in)
            || checksummed(label, BOOT_ENVIRONMENT, at))
        && checksummed(label, RING, at);
    if uncommitted {
        Place::Uncommitted
    } else {
        Place::Else
    }
}

/// What a member holds, from what is at its four places: each `(at,
/// label)`, the place on the device and what is there.
///
/// A pool where one place holds a label whose configuration's checksum
/// holds and whose ring has an uberblock past the first transaction group
/// -- whose, as every such label's configuration says alike: labels that
/// disagree are something else;
/// nothing where every place is noughts; a creation cut short only where
/// every place is noughts or a label `zpool create` wrote whole, at least
/// one is, and no uberblock anywhere is past the first transaction group.
/// Anything else -- a stray magic, a checksum that does not hold, data
/// beside a label -- is something else, never cleared and never taken.
#[must_use]
pub fn content(labels: &[(u64, &[u8])]) -> Content {
    let places: Vec<Place> = labels.iter().map(|(at, label)| place(*at, label)).collect();
    let mut whose = places.iter().filter_map(|one| match one {
        Place::Committed(identity) => Some(identity),
        _ => None,
    });
    if let Some(first) = whose.next() {
        if whose.all(|identity| identity == first) {
            Content::Pool(first.clone())
        } else {
            Content::Other(None)
        }
    } else if places.iter().all(|one| *one == Place::Nothing) {
        Content::Empty
    } else if places
        .iter()
        .all(|one| matches!(one, Place::Nothing | Place::Uncommitted))
    {
        Content::Unfinished
    } else {
        Content::Other(None)
    }
}

/// What the four labels of the device at `device`, of `bytes`, say it holds
/// ([`content`]), and nothing else of it: empty where it is too small to
/// hold them.
///
/// # Errors
///
/// [`Unread`] for a device that cannot be read.
pub(crate) fn on(device: &Path, bytes: u64) -> Result<Content, Unread> {
    let Some(places) = label_places(bytes) else {
        return Ok(Content::Empty);
    };
    let mut file = std::fs::File::open(device).map_err(at(device))?;
    let mut labels = Vec::with_capacity(4);
    for place in places {
        let mut label = vec![0u8; usize::try_from(LABEL).unwrap_or(0)];
        file.seek(SeekFrom::Start(place)).map_err(at(device))?;
        file.read_exact(&mut label).map_err(at(device))?;
        labels.push(label);
    }
    let labels: Vec<(u64, &[u8])> = places
        .into_iter()
        .zip(labels.iter().map(Vec::as_slice))
        .collect();
    Ok(content(&labels))
}

/// Why the pool `pool` is not imported, where a block device `machine` shows
/// other than its `members` carries ZFS's labels of the pool of the GUID
/// `guid`: a partition, or a disk with none, that is not empty -- a member
/// copied onto a stick under another partition GUID, which ZFS, looking at
/// every device, would take into the pool. Read-only: each one's four
/// labels, and nothing else of it.
///
/// # Errors
///
/// [`Unread`] for one whose labels cannot be read: a pool is never imported
/// beside a device ZFS could open and nobody looked at.
pub(crate) fn elsewhere(
    machine: &Machine,
    (pool, guid): (&str, u64),
    members: &[String],
) -> Result<Option<String>, Unread> {
    let Ok(listing) = std::fs::read_dir(&machine.places.block) else {
        return Ok(None);
    };
    let mut names: Vec<String> = listing
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| !members.contains(name))
        .collect();
    names.sort();
    for name in names {
        let here = machine.places.block.join(&name);
        // A disk's own labels are its partitions': a disk with partitions is
        // looked at through them.
        if !here.join("partition").exists() && partitioned(&here) {
            continue;
        }
        // Nothing in it -- an empty drive, an unused loop device -- holds no
        // label.
        let bytes = number_in(&here.join("size")).unwrap_or(0) * 512;
        if bytes == 0 {
            continue;
        }
        // One the unit's device policy keeps it from opening -- a
        // device-mapper target, a loop device, an optical drive -- is one
        // ZFS, run in the same unit, cannot open either: passed. Any other
        // that cannot be read refuses the import.
        let content = match on(&machine.places.dev.join(&name), bytes) {
            Err(unread) if unread.source.kind() == std::io::ErrorKind::PermissionDenied => {
                continue;
            }
            read => read?,
        };
        if let Content::Pool(identity) = content
            && identity.guid == guid
        {
            return Ok(Some(format!(
                "/dev/{name} carries the labels of the pool {pool}, {guid}, and is none of its \
                 members: a copy of one, which ZFS would take into the pool -- the pool is not \
                 imported while it is there, and which is the machine's is a person's to say"
            )));
        }
    }
    Ok(None)
}
