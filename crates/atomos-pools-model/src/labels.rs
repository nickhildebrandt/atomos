// SPDX-License-Identifier: Apache-2.0

//! ZFS's labels on a member, as the check reads them: where the four are,
//! and what they say the member holds -- nothing, a creation cut short, a
//! pool and whose, or anything else -- and the import's look for them on
//! every other device (Q-370).

use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::Path;

use crate::configuration::{self, Identity};
use crate::tables::partitioned;
use crate::{Machine, Unread, at, number_in};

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

/// The slots of the ring an uberblock may take, by their size: one of
/// `1 << ashift` within 1 KiB and 8 KiB (`VDEV_UBERBLOCK_SHIFT`), each
/// starting at a multiple of it, checksummed at its end.
const SLOTS: [usize; 4] = [1 << 10, 2 << 10, 4 << 10, 8 << 10];

/// An uberblock's magic, `UBERBLOCK_MAGIC`, its first eight bytes.
const UBERBLOCK_MAGIC: u64 = 0x00ba_b10c;

/// A sector: what a device writes whole, or not at all -- the one thing a
/// clearing cut by a lost power is taken to keep.
const SECTOR: usize = 512;

/// One step of writes to a device: each at its place, made durable
/// together before the next step's.
pub(crate) type Step = Vec<(u64, Vec<u8>)>;

/// The magic of atomos writing a member -- clearing it, or creating a pool
/// on it -- the first bytes of its marker.
const WRITING: &[u8; 16] = b"atomos-writing\0\0";

/// What a member holds, as its labels say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Content {
    /// Noughts where ZFS keeps its labels: nothing.
    Empty,
    /// Labels of a pool whose creation never committed a transaction: what
    /// a crash leaves of `zpool create`, holding nothing -- or what a crash
    /// leaves of their clearing (`clearing`).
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
    /// A place atomos is writing, clearing it or creating a pool on it: its
    /// marker at its start ([`marker`]), and beneath it what [`place`]
    /// takes as that writing's.
    Writing,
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

/// Whether the ring of `label`, the label at `at` on its device, holds an
/// uberblock of a transaction group past nought, in either byte order,
/// whose own checksum holds: a sync written whole -- one torn by a lost
/// power commits nothing.
fn committed(at: u64, label: &[u8]) -> bool {
    SLOTS.iter().any(|size| {
        (RING.start..RING.end).step_by(*size).any(|start| {
            let Some(slot) = label.get(start..start + size) else {
                return false;
            };
            let txg = eight(&slot[16..]);
            let past = (u64::from_le_bytes(eight(slot)) == UBERBLOCK_MAGIC
                && u64::from_le_bytes(txg) > 0)
                || (u64::from_be_bytes(eight(slot)) == UBERBLOCK_MAGIC
                    && u64::from_be_bytes(txg) > 0);
            past && checksummed(label, start..start + size, at)
        })
    })
}

/// Whether `label`, read from the place at `at`, starts with that place's
/// marker ([`marker`]).
fn marked(at: u64, label: &[u8]) -> bool {
    label.get(..SECTOR).is_some_and(|first| first == marker(at))
}

/// Whether `label`, read from the place at `at`, is a label as `zpool
/// create` writes it before the pool commits ([`Place::Uncommitted`]).
fn uncommitted(at: u64, label: &[u8]) -> bool {
    label.get(PAD).is_some_and(nothing_in)
        && checksummed(label, CONFIGURATION, at)
        && (label.get(BOOT_ENVIRONMENT).is_some_and(nothing_in)
            || checksummed(label, BOOT_ENVIRONMENT, at))
        && checksummed(label, RING, at)
}

/// What the place at `at` holds, `label` read from it, `every` whether all
/// four places of its member carry their markers. A marked place is one
/// atomos is clearing where beneath its marker are noughts or the label it
/// cleared -- or anything, but only where every place is marked: the
/// clearing writes noughts only once all four markers are flushed, and
/// whoever writes on over a clearing cut short -- a file system made on the
/// partition -- takes one away wherever it writes over a place.
fn place(at: u64, label: &[u8], every: bool) -> Place {
    if nothing_in(label) {
        return Place::Nothing;
    }
    if committed(at, label) {
        let identity = label
            .get(CONFIGURATION)
            .filter(|_| checksummed(label, CONFIGURATION, at))
            .and_then(configuration::identity);
        return identity.map_or(Place::Else, Place::Committed);
    }
    if marked(at, label) {
        let beneath = || {
            let mut beneath = label.to_vec();
            beneath[..SECTOR].fill(0);
            nothing_in(&beneath) || uncommitted(at, &beneath)
        };
        return if every || beneath() {
            Place::Writing
        } else {
            Place::Else
        };
    }
    if uncommitted(at, label) {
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
    let every = labels.len() == 4 && labels.iter().all(|(at, label)| marked(*at, label));
    let places: Vec<Place> = labels
        .iter()
        .map(|(at, label)| place(*at, label, every))
        .collect();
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
        .all(|one| matches!(one, Place::Nothing | Place::Uncommitted | Place::Writing))
    {
        Content::Unfinished
    } else {
        Content::Other(None)
    }
}

/// The marker of the place at `at` being written: [`WRITING`], the place
/// as eight bytes little-endian, noughts, and the SHA-256 of all that in
/// the sector's last 32 bytes -- one sector, written whole or not at all.
/// Only atomos writes it, and only on a place it found to hold labels of a
/// creation cut short, to clear them, or noughts, to create a pool there --
/// which was so when it was written, not necessarily when it is read: what
/// may lie beneath it is [`place`]'s. ZFS never writes where it is, the
/// label's first 8 KiB (`vl_pad1`); a pool made has them taken away
/// before its GUID is kept ([`unmarking`]).
fn marker(at: u64) -> [u8; SECTOR] {
    let mut sector = [0u8; SECTOR];
    sector[..WRITING.len()].copy_from_slice(WRITING);
    sector[WRITING.len()..WRITING.len() + 8].copy_from_slice(&at.to_le_bytes());
    let sum = atomos_cryptography::digest::content(&sector[..SECTOR - 32]);
    sector[SECTOR - 32..].copy_from_slice(&sum);
    sector
}

/// The writes that clear the labels a creation cut short left at the four
/// places `places`, in three steps, each made durable before the next: the
/// marker at the start of each place; noughts over the rest of each; and
/// noughts over each marker. A power lost at any sector of them leaves each
/// place noughts or the labels it held, under its marker or not -- or, once
/// every place is marked, its marker before whatever the noughts made of
/// the rest -- each of which [`content`] reads as [`Content::Unfinished`]
/// or [`Content::Empty`], so that the next start clears again, never
/// refusing the member.
pub(crate) fn clearing(places: [u64; 4]) -> [Step; 3] {
    let after = u64::try_from(SECTOR).unwrap_or(u64::MAX);
    let rest = vec![0u8; usize::try_from(LABEL).unwrap_or(0) - SECTOR];
    [
        marking(places),
        places.map(|at| (at + after, rest.clone())).to_vec(),
        unmarking(places),
    ]
}

/// The writes that take the markers of the four places `places` away: the
/// clearing's last step, and the creation's, once its pool committed and
/// before its GUID is kept -- so that a member of a pool made carries no
/// marker that could vouch for its labels should they fail one day. A
/// power lost before it leaves a pool committed beneath its markers, a
/// pool's still ([`content`]), whose markers the next start takes away
/// as it keeps the GUID ([`crate::Decided::Made`]).
pub(crate) fn unmarking(places: [u64; 4]) -> Step {
    places.map(|at| (at, vec![0u8; SECTOR])).to_vec()
}

/// Each member of `seen` on `machine` written with what `writes` makes of
/// its four places, made durable.
///
/// # Errors
///
/// [`Unread`] for a device that could not be written.
pub(crate) fn each(
    machine: &Machine,
    seen: &[crate::Seen],
    writes: fn([u64; 4]) -> Step,
) -> Result<(), Unread> {
    for one in seen {
        let places = label_places(one.bytes).unwrap_or_default();
        written(&machine.dev.join(&one.device), &[writes(places)])?;
    }
    Ok(())
}

/// The writes that mark the four places `places` before a pool is created
/// on their member: what `zpool create` then writes, its labels at once and
/// flushed only as the pool commits, is the creation's beneath a marker at
/// every place -- so that a power lost while it writes them, a label torn
/// within a block, leaves what the next start clears and creates again.
pub(crate) fn marking(places: [u64; 4]) -> Step {
    places.map(|at| (at, marker(at).to_vec())).to_vec()
}

/// The device at `device` written with each of `steps` in turn, its writes
/// made durable before the next step's.
///
/// # Errors
///
/// [`Unread`] for a device that could not be written.
pub(crate) fn written(device: &Path, steps: &[Step]) -> Result<(), Unread> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .open(device)
        .map_err(at(device))?;
    for step in steps {
        for (place, bytes) in step {
            file.seek(SeekFrom::Start(*place)).map_err(at(device))?;
            file.write_all(bytes).map_err(at(device))?;
        }
        file.sync_all().map_err(at(device))?;
    }
    Ok(())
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
    let Ok(listing) = std::fs::read_dir(&machine.block) else {
        return Ok(None);
    };
    let mut names: Vec<String> = listing
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| !members.contains(name))
        .collect();
    names.sort();
    for name in names {
        let here = machine.block.join(&name);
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
        let content = match on(&machine.dev.join(&name), bytes) {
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

#[cfg(test)]
pub(crate) mod tests {
    use std::path::Path;
    use std::time::Instant;

    use atomos_zfs_model::vdev::{Top, Tree};
    use proptest::prelude::*;

    use super::{
        Content, LABEL, SECTOR, Step, WRITING, clearing, content, label_places, marker, marking,
        unmarking,
    };
    use crate::MEMBER_TYPE_STORED;
    use crate::tests::{
        Faked, MIB, answered, arguments, committed_of, cut_short, ours, written_entry,
    };

    /// Whether the device at `device` is cleared and marked for a creation:
    /// noughts but for each place's marker.
    pub(crate) fn readied(device: &Path) -> bool {
        let bytes = std::fs::read(device).expect("read");
        let places = label_places(u64::try_from(bytes.len()).expect("small")).expect("places");
        let at = |place: u64| usize::try_from(place).expect("small");
        let marked = places
            .iter()
            .all(|place| bytes[at(*place)..][..SECTOR] == marker(*place));
        let rest = bytes.iter().enumerate().all(|(index, byte)| {
            *byte == 0
                || places
                    .iter()
                    .any(|place| (at(*place)..at(*place) + SECTOR).contains(&index))
        });
        marked && rest
    }

    /// The labels of a member of `bytes` whose creation was cut short and
    /// whose clearing then was cut `sectors` sectors into its writes.
    fn cut(bytes: u64, sectors: usize) -> Vec<(u64, Vec<u8>)> {
        let mut labels = cut_short(bytes, 4);
        let each = clearing(label_places(bytes).expect("places"))
            .into_iter()
            .flatten()
            .flat_map(|(at, bytes)| {
                let chunks: Vec<Vec<u8>> = bytes.chunks(SECTOR).map(<[u8]>::to_vec).collect();
                chunks.into_iter().enumerate().map(move |(n, sector)| {
                    (at + u64::try_from(n * SECTOR).expect("small"), sector)
                })
            });
        for (at, sector) in each.take(sectors) {
            written(&mut labels, at, &sector);
        }
        labels
    }

    /// What `labels` -- each place and the label there -- holds.
    fn holds(labels: &[(u64, Vec<u8>)]) -> Content {
        let read: Vec<(u64, &[u8])> = labels.iter().map(|(at, l)| (*at, l.as_slice())).collect();
        content(&read)
    }

    /// `labels` with `bytes` written at `at` of the device.
    fn written(labels: &mut [(u64, Vec<u8>)], at: u64, bytes: &[u8]) {
        let (place, label) = labels
            .iter_mut()
            .find(|(place, _)| (*place..*place + LABEL).contains(&at))
            .expect("within a label");
        let from = usize::try_from(at - *place).expect("small");
        label[from..from + bytes.len()].copy_from_slice(bytes);
    }

    #[test]
    fn a_clearing_cut_at_any_sector_is_cleared_again_at_the_next_start() {
        // Every sector of the clearing, in order, and the second step's
        // backwards too, as a device's cache may write them: after each,
        // the member is a creation cut short or empty -- cleared again by
        // the next start, never refused -- and empty at the end.
        let bytes = 80 * MIB;
        let places = label_places(bytes).expect("places");
        let steps = clearing(places);
        let sectors = |step: &Vec<(u64, Vec<u8>)>| -> Vec<(u64, Vec<u8>)> {
            step.iter()
                .flat_map(|(at, bytes)| {
                    bytes.chunks(SECTOR).enumerate().map(move |(n, sector)| {
                        (
                            at + u64::try_from(n * SECTOR).expect("small"),
                            sector.to_vec(),
                        )
                    })
                })
                .collect()
        };
        for backwards in [false, true] {
            let mut labels = cut_short(bytes, 4);
            assert_eq!(holds(&labels), Content::Unfinished);
            for (index, step) in steps.iter().enumerate() {
                let mut each = sectors(step);
                if backwards && index == 1 {
                    each.reverse();
                }
                for (at, sector) in each {
                    written(&mut labels, at, &sector);
                    let held = holds(&labels);
                    assert!(
                        matches!(held, Content::Unfinished | Content::Empty),
                        "cut at {at} of step {index}: {held:?}"
                    );
                }
            }
            assert_eq!(holds(&labels), Content::Empty);
        }
    }

    #[test]
    fn a_creation_cut_while_zpool_create_writes_its_labels_is_cleared_again() {
        // Marked before the creation, its labels torn mid-block beneath the
        // markers: the creation's, cleared again; committed beneath them,
        // the markers kept in the pad: a pool.
        let bytes = 80 * MIB;
        let places = label_places(bytes).expect("places");
        let mut torn = cut_short(bytes, 4);
        for (at, sector) in marking(places) {
            written(&mut torn, at, &sector);
        }
        written(&mut torn, places[2] + (64 << 10), &[0u8; 4096]);
        assert_eq!(holds(&torn), Content::Unfinished);
        let mut made = committed_of(bytes, &ours());
        for (at, sector) in marking(places) {
            written(&mut made, at, &sector);
        }
        assert_eq!(holds(&made), Content::Pool(ours()));
    }

    #[test]
    fn only_atomos_s_own_marker_at_its_place_makes_a_place_one_it_clears() {
        let bytes = 80 * MIB;
        let places = label_places(bytes).expect("places");
        // A marker moved to another place, one byte of it changed, or the
        // right one while the other places carry none, beside what is not a
        // label: something else, never cleared.
        let other = vec![0x5a_u8; usize::try_from(LABEL).expect("small")];
        let mut changed = marker(places[0]).to_vec();
        changed[WRITING.len()] ^= 1;
        for sector in [
            marker(places[1]).to_vec(),
            changed,
            marker(places[0]).to_vec(),
        ] {
            let mut labels: Vec<(u64, Vec<u8>)> =
                places.iter().map(|at| (*at, other.clone())).collect();
            written(&mut labels, places[0], &sector);
            assert_eq!(holds(&labels), Content::Other(None));
        }
        // A pool's labels, committed, are a pool's, marker or none.
        let mut labels = committed_of(bytes, &ours());
        written(&mut labels, places[0], &marker(places[0]));
        assert_eq!(holds(&labels), Content::Pool(ours()));
    }

    #[test]
    fn a_file_system_made_over_a_clearing_cut_short_is_refused_by_name() {
        // Cut in the middle of the noughts, every place marked: an ext4, an
        // XFS or a GPT laid over it is what the partition holds now, never
        // cleared, never created on.
        let bytes = 80 * MIB;
        let middle = 4 + 2 * (usize::try_from(LABEL).expect("small") / SECTOR);
        for (at, magic, format) in [
            (
                1080,
                &[0x53_u8, 0xef][..],
                "an ext2, ext3 or ext4 file system",
            ),
            (0, b"XFSB", "an XFS file system"),
            (512, b"EFI PART", "a GPT"),
        ] {
            let faked = Faked::new();
            faked.disk("vdb", &[written_entry(MEMBER_TYPE_STORED, "data:1")]);
            faked.partition("vdb", ("vdb1", 1), bytes, &[]);
            let mut labels = cut(bytes, middle);
            written(&mut labels, at, magic);
            faked.labelled("vdb1", &labels);
            let asked = arguments(&["data", "1", "0", "internal"]);
            let why = answered(&asked, &faked.machine(), Instant::now())
                .expect_err("refused")
                .to_string();
            assert!(why.contains(&format!("holds {format}")), "{why}");
            let still = std::fs::read(faked.device("vdb1")).expect("read");
            assert!(still.starts_with(&labels[0].1), "nothing cleared");
        }
        // Unknown bytes over the place 1 alone: something else.
        let mut labels = cut(bytes, middle);
        labels[1].1.fill(0x5a);
        assert_eq!(holds(&labels), Content::Other(None));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_place_of_a_clearing_cut_anywhere_written_over_is_never_cleared(
            sectors in 0..=4 * (1 + (256_usize << 10) / 512 + 1),
            place in 0..4_usize,
            byte in 1..=255_u8,
        ) {
            let mut labels = cut(80 * MIB, sectors);
            labels[place].1.fill(byte);
            prop_assert_ne!(holds(&labels), Content::Unfinished);
        }
    }

    /// Verifies: REQ-ZFS-2. Technique: state transition, the creation
    /// killed -- `SIGKILL`, a power lost -- between each two of its steps,
    /// and within the marking and the unmarking after each of their
    /// writes: the clearing's three, the marking, `zpool create`'s labels
    /// written and not committed, the commit, the unmarking, the GUID kept.
    /// Oracle:
    /// specification (decision 0054, Q-370): the next start finishes it --
    /// creates again what is not committed, keeps the GUID of what is --
    /// and once it is kept, says it as recorded.
    #[test]
    fn a_creation_killed_between_any_two_of_its_steps_is_finished_by_the_next_start() {
        let bytes = 80 * MIB;
        let places = label_places(bytes).expect("places");
        let asked = arguments(&["data", "1", "0", "internal"]);
        let guid = ours().guid;
        // A machine whose one member holds `labels` with each of `steps`
        // written over them, its GUID kept nowhere: the next start's answer,
        // and the machine.
        let started = |labels: &[(u64, Vec<u8>)], steps: &[Step]| {
            let faked = Faked::new();
            faked.disk("vdb", &[written_entry(MEMBER_TYPE_STORED, "data:1")]);
            faked.partition("vdb", ("vdb1", 1), bytes, &[]);
            faked.labelled("vdb1", labels);
            for step in steps {
                faked.labelled("vdb1", step);
            }
            let said = answered(&asked, &faked.machine(), Instant::now());
            (said.map_err(|why| why.to_string()), faked)
        };
        let create = Ok("create /dev/vdb1".to_owned());
        // Killed while it clears what a creation cut short left, after each
        // of the clearing's steps: cleared again, marked, and created.
        let clearing = clearing(places);
        for done in 0..=clearing.len() {
            let (said, faked) = started(&cut_short(bytes, 4), &clearing[..done]);
            assert_eq!(said, create, "after {done} of the clearing's steps");
            assert!(readied(&faked.device("vdb1")), "after {done} steps");
        }
        // Killed while it marks, after each of the marking's writes, the
        // clearing done: cleared again, marked, and created.
        let marking_of = marking(places);
        for done in 0..=marking_of.len() {
            let mut steps = clearing.to_vec();
            steps.push(marking_of[..done].to_vec());
            let (said, faked) = started(&cut_short(bytes, 4), &steps);
            assert_eq!(said, create, "after {done} of the marking's writes");
            assert!(readied(&faked.device("vdb1")), "after {done} writes");
        }
        // Killed once marked, before `zpool create` wrote, and while it wrote
        // labels it never committed: cleared again and created.
        let marked = [marking(places)];
        for labels in [Vec::new(), cut_short(bytes, 4)] {
            let (said, faked) = started(&labels, &marked);
            assert_eq!(said, create);
            assert!(readied(&faked.device("vdb1")), "cleared and marked again");
        }
        // Killed once committed, its markers on, and once unmarked, its GUID
        // not kept: the pool is the machine's, its GUID kept now and its
        // markers gone -- and the start after says it recorded.
        // So too while it unmarks, after each of the unmarking's writes.
        let unmarking_of = unmarking(places);
        let unmarked_to = (0..=unmarking_of.len())
            .map(|done| vec![marking(places), unmarking_of[..done].to_vec()]);
        for steps in std::iter::once(vec![marking(places)]).chain(unmarked_to) {
            let (said, faked) = started(&committed_of(bytes, &ours()), &steps);
            assert_eq!(said, Ok(format!("made {guid}")));
            let device = std::fs::read(faked.device("vdb1")).expect("read");
            for at in places {
                let at = usize::try_from(at).expect("small");
                assert!(device[at..at + SECTOR].iter().all(|byte| *byte == 0));
            }
            assert_eq!(
                answered(&asked, &faked.machine(), Instant::now()).map_err(|why| why.to_string()),
                Ok(format!("recorded {guid} /dev/vdb1"))
            );
        }
    }

    /// Verifies: REQ-ZFS-2. Technique: state transition, a mirror's
    /// creation killed between its members: the members are marked one
    /// after the other and unmarked one after the other, so one may be
    /// cleared and marked while the other still holds what a creation cut
    /// short left, and one unmarked while the other is marked still.
    /// Oracle: specification (decision 0054, Q-370): the next start clears
    /// and creates again what is not committed, keeps the GUID of what is,
    /// and leaves no marker on either member.
    #[test]
    fn a_mirror_s_creation_killed_between_its_members_is_finished_by_the_next_start() {
        let bytes = 80 * MIB;
        let places = label_places(bytes).expect("places");
        let asked = arguments(&["data", "2", "1", "internal"]);
        let guid = ours().guid;
        let members = ["vdb1", "vdb2"];
        // A machine whose members hold `first` and `second`, its GUID kept
        // nowhere: the next start's answer, and the machine.
        let started = |first: &[Step], second: &[Step]| {
            let faked = Faked::new();
            let entries = [1, 2].map(|n| written_entry(MEMBER_TYPE_STORED, &format!("data:{n}")));
            faked.disk("vdb", &entries);
            for (number, (member, steps)) in (1..).zip(members.into_iter().zip([first, second])) {
                faked.partition("vdb", (member, number), bytes, &[]);
                for step in steps {
                    faked.labelled(member, step);
                }
            }
            let said = answered(&asked, &faked.machine(), Instant::now());
            (said.map_err(|why| why.to_string()), faked)
        };
        // The first cleared and marked, the second as a creation cut short
        // left it, or cleared and not marked yet.
        let mut readied_first = vec![cut_short(bytes, 4)];
        readied_first.extend(clearing(places));
        readied_first.push(marking(places));
        let mut cleared_second = vec![cut_short(bytes, 4)];
        cleared_second.extend(clearing(places));
        for second in [vec![cut_short(bytes, 4)], cleared_second] {
            let (said, faked) = started(&readied_first, &second);
            assert_eq!(said, Ok("create mirror /dev/vdb1 /dev/vdb2".to_owned()));
            for member in members {
                assert!(readied(&faked.device(member)), "{member} readied");
            }
        }
        // Committed on both, the first unmarked and the second marked still:
        // made, both unmarked, and the start after says it recorded.
        let committed = committed_of(bytes, &ours());
        let (said, faked) = started(
            &[committed.clone(), marking(places), unmarking(places)],
            &[committed, marking(places)],
        );
        assert_eq!(said, Ok(format!("made {guid}")));
        for member in members {
            let device = std::fs::read(faked.device(member)).expect("read");
            for at in places {
                let at = usize::try_from(at).expect("small");
                assert!(
                    device[at..at + SECTOR].iter().all(|byte| *byte == 0),
                    "{member} unmarked"
                );
            }
        }
        assert_eq!(
            answered(&asked, &faked.machine(), Instant::now()).map_err(|why| why.to_string()),
            Ok(format!("recorded {guid} /dev/vdb1 /dev/vdb2"))
        );
    }

    #[test]
    fn a_pool_made_keeps_no_marker_and_a_cut_before_it_is_still_a_pool() {
        // Committed beneath its markers -- a power lost between the commit
        // and the unmarking -- a pool's; unmarked, noughts where they were.
        let bytes = 80 * MIB;
        let places = label_places(bytes).expect("places");
        let mut made = committed_of(bytes, &ours());
        for (at, sector) in marking(places) {
            written(&mut made, at, &sector);
        }
        assert_eq!(holds(&made), Content::Pool(ours()));
        let faked = Faked::new();
        faked.disk("vdb", &[written_entry(MEMBER_TYPE_STORED, "data:1")]);
        faked.partition("vdb", ("vdb1", 1), bytes, &[]);
        faked.labelled("vdb1", &made);
        let tree = Tree {
            top: vec![Top::Partition("/dev/vdb1".to_owned())],
        };
        crate::unmarked(&faked.machine(), &tree).expect("unmarked");
        let device = std::fs::read(faked.device("vdb1")).expect("read");
        for at in places {
            let at = usize::try_from(at).expect("small");
            assert!(device[at..at + SECTOR].iter().all(|byte| *byte == 0));
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_member_of_a_pool_made_is_never_cleared_however_its_labels_fail(
            failed in proptest::collection::vec((0..LABEL, 1..LABEL, 0..=255_u8), 4),
        ) {
            // Marked, created, committed, unmarked: then each label written
            // over somewhere, with anything.
            let bytes = 80 * MIB;
            let places = label_places(bytes).expect("places");
            let mut labels = committed_of(bytes, &ours());
            for (at, sector) in marking(places).into_iter().chain(unmarking(places)) {
                written(&mut labels, at, &sector);
            }
            for ((_, label), (from, long, byte)) in labels.iter_mut().zip(failed) {
                let from = usize::try_from(from).expect("small");
                let to = (from + usize::try_from(long).expect("small")).min(label.len());
                label[from..to].fill(byte);
            }
            prop_assert_ne!(holds(&labels), Content::Unfinished);
        }
    }
}
