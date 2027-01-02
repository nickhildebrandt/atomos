// SPDX-License-Identifier: Apache-2.0

//! ZFS's labels on a member, as the check reads them: where the four are,
//! and what they say the member holds -- nothing, a creation cut short, a
//! pool and whose, or anything else -- and the import's look for them on
//! every other device (Q-370).

use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::Path;

use atomos_pool_members::tables::partitioned;
use atomos_pool_members::{Unread, at, number_in};
use atomos_syscall::fs::{Mode, OFlags};
use atomos_syscall_process::Errno;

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
/// atomos is writing where beneath its marker are noughts or a label as
/// `zpool create` writes it whole -- or, only where every place is marked,
/// a label torn ([`torn`]): the clearing writes its noughts only once all
/// four markers are flushed, and the creation its labels, each block of
/// which a lost power may leave in part. Nothing else beneath a marker is
/// either's: a place whose marker another writer left -- a file system
/// made on the partition from its byte 512 on -- is something else.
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
        let mut beneath = label.to_vec();
        beneath[..SECTOR].fill(0);
        let whole = nothing_in(&beneath) || uncommitted(at, &beneath);
        return if whole || (every && torn(&beneath)) {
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

/// Whether `beneath`, a marked place with its marker's sector taken as
/// noughts, is what the clearing or the creation may leave of it torn by a
/// lost power: the rest of the label's first 8 KiB, `vl_pad1`, noughts --
/// ZFS writes its boot environment, configuration and uberblock ring there
/// and never the pad (`vdev_label_init()`, `module/zfs/vdev_label.c`,
/// OpenZFS 2.4.5), the clearing writes the pad's noughts, and nobody writes
/// it but these -- and the three blocks beyond anything a block written in
/// part leaves. A format written over the place from its byte 512 on
/// writes the pad; one that leaves it noughts, as Btrfs or ISO 9660 does,
/// has its magic further in, where [`signatures`](crate::signatures) look.
fn torn(beneath: &[u8]) -> bool {
    beneath.get(PAD).is_some_and(nothing_in)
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
/// the rest, its pad noughts ([`torn`]) -- each of which [`content`] reads as [`Content::Unfinished`]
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
/// its four places, made durable -- each only where it is found `holding`,
/// as [`written`] looks.
///
/// # Errors
///
/// [`Unread`] for a device that could not be written, or does not hold what
/// it was looked at as.
pub(crate) fn each(
    machine: &Machine,
    seen: &[crate::Seen],
    (holding, writes): (Holding, fn([u64; 4]) -> Step),
) -> Result<(), Unread> {
    for one in seen {
        let places = label_places(one.bytes).unwrap_or_default();
        written(
            &machine.places.dev.join(&one.device),
            holding,
            &[writes(places)],
        )?;
    }
    Ok(())
}

/// What a member must be found holding, looked at through the descriptor
/// it is then written through -- or, before `zpool_create()`, handed to
/// libzfs on -- for the write to go on (decision 0054: nothing is written
/// over without a look). libzfs looks at nothing a device holds: the look
/// for a file system or a pool on a device is `zpool create`'s own
/// (`is_device_in_use()`, `check_device()`, `cmd/zpool/zpool_vdev.c` and
/// `cmd/zpool/os/linux/zpool_vdev_os.c`, OpenZFS 2.4.5), and
/// `zpool_create()` refuses a device only where the kernel finds it held.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Holding {
    /// Noughts at its four places, and no format's signature: a member a
    /// pool is to be created on, marked.
    Nothing,
    /// What a creation cut short left ([`Content::Unfinished`]), and no
    /// format's signature: cleared.
    Unfinished,
    /// Its own marker and noughts beneath it at each of its four places, and
    /// no format's signature: a member as the marking left it, handed to
    /// `zpool_create()`.
    Readied,
    /// atomos's own marker or noughts in the first sector of each of its four
    /// places, which alone the unmarking writes noughts over: a pool's
    /// member, committed beneath its markers or unmarked already.
    Markers,
}

/// Why the device at `device` is not written: `why`, said as an error of
/// the system's kind `kind`.
fn refused(device: &Path, kind: std::io::ErrorKind, why: &str) -> Unread {
    Unread {
        path: device.to_owned(),
        source: std::io::Error::new(kind, format!("{why}: it is not written over")),
    }
}

/// The device at `device` opened as `flags` say and for this program alone
/// (`O_EXCL`), as `zpool create` opens a disk it looks at: the kernel
/// refuses it where a file system on it is mounted or another program
/// holds it so, and then nothing is written.
///
/// # Errors
///
/// [`Unread`]: it could not be opened, or is held.
pub(crate) fn alone(device: &Path, flags: OFlags) -> Result<std::fs::File, Unread> {
    atomos_syscall::fs::open(device, flags | OFlags::EXCL, Mode::empty())
        .map(std::fs::File::from)
        .map_err(|errno| unopened(device, errno))
}

/// Why the device at `device` was not opened for this program alone, the
/// kernel's `errno` said: held, where it is busy -- mounted, or opened so by
/// another program -- and else as the system says it.
fn unopened(device: &Path, errno: Errno) -> Unread {
    if errno == Errno::BUSY {
        refused(
            device,
            std::io::ErrorKind::ResourceBusy,
            "is in use -- mounted, or held by another program alone",
        )
    } else {
        at(device)(std::io::Error::from(errno))
    }
}

/// Whether `file`, the device at `device`, holds what `holding` says, its
/// four places and the signatures looked at through it.
///
/// # Errors
///
/// [`Unread`]: it could not be read, or holds anything else.
pub(crate) fn looked(
    file: &mut std::fs::File,
    device: &Path,
    holding: Holding,
) -> Result<(), Unread> {
    let bytes = file.seek(SeekFrom::End(0)).map_err(at(device))?;
    let Some(places) = label_places(bytes) else {
        return Err(refused(
            device,
            std::io::ErrorKind::InvalidData,
            &format!("is {bytes} bytes, too small to hold a pool's four labels"),
        ));
    };
    let labels = read(file, device, places)?;
    let read: Vec<(u64, &[u8])> = places
        .into_iter()
        .zip(labels.iter().map(Vec::as_slice))
        .collect();
    // A pool's own data may carry any magic; the look for one is the
    // labels', as it was when the member was first looked at. Anything
    // else is named by its format where the signatures know it.
    if holding != Holding::Markers
        && let Some(format) = crate::signatures::on(file, bytes).map_err(at(device))?
    {
        return Err(refused(
            device,
            std::io::ErrorKind::InvalidData,
            &format!("holds {format} now, by its signature"),
        ));
    }
    let found = content(&read);
    let holds = match holding {
        Holding::Nothing => found == Content::Empty,
        Holding::Unfinished => found == Content::Unfinished,
        Holding::Readied => read
            .iter()
            .all(|(at, label)| marked(*at, label) && nothing_in(&label[SECTOR..])),
        Holding::Markers => read.iter().all(|(at, label)| {
            label
                .get(..SECTOR)
                .is_some_and(|first| nothing_in(first) || first == marker(*at))
        }),
    };
    if !holds {
        return Err(refused(
            device,
            std::io::ErrorKind::InvalidData,
            &format!("holds {found} at its labels' places now"),
        ));
    }
    Ok(())
}

/// What a member holds, as a refusal names it.
impl std::fmt::Display for Content {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Empty => formatter.write_str("nothing"),
            Self::Unfinished => formatter.write_str("what a creation cut short leaves"),
            Self::Pool(identity) => write!(formatter, "the pool {}", identity.name),
            Self::Other(Some(format)) => formatter.write_str(format),
            Self::Other(None) => formatter.write_str("something that is no pool"),
        }
    }
}

/// The four labels at `places` of `file`, the device at `device`.
fn read(file: &mut std::fs::File, device: &Path, places: [u64; 4]) -> Result<Vec<Vec<u8>>, Unread> {
    let mut labels = Vec::with_capacity(4);
    for place in places {
        let mut label = vec![0u8; usize::try_from(LABEL).unwrap_or(0)];
        file.seek(SeekFrom::Start(place)).map_err(at(device))?;
        file.read_exact(&mut label).map_err(at(device))?;
        labels.push(label);
    }
    Ok(labels)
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
/// made durable before the next step's -- once it is opened for this
/// program alone ([`alone`]) and found `holding` through that descriptor
/// ([`looked`]), so that nothing written on it since it was first looked
/// at is ever written over. The unmarking alone opens it beside its
/// holder: it follows the creation, whose pool ZFS holds imported, and
/// writes noughts only over sectors its look found its own markers or
/// noughts already, in the pad ZFS never writes.
///
/// # Errors
///
/// [`Unread`] for a device that could not be written, is held, or does not
/// hold what it was looked at as.
pub(crate) fn written(device: &Path, holding: Holding, steps: &[Step]) -> Result<(), Unread> {
    let mut file = if holding == Holding::Markers {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(device)
            .map_err(at(device))?
    } else {
        alone(device, OFlags::RDWR)?
    };
    looked(&mut file, device, holding)?;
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
    let labels = read(&mut file, device, places)?;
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

#[cfg(test)]
pub(crate) mod tests {
    use std::io::{Seek as _, SeekFrom, Write as _};
    use std::path::Path;
    use std::time::Instant;

    use atomos_pool_members::MEMBER_TYPE_STORED;
    use atomos_zfs_model::vdev::{Top, Tree};
    use proptest::prelude::*;

    use super::{
        Content, LABEL, SECTOR, Step, WRITING, clearing, content, label_places, marker, marking,
        unmarking,
    };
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

        /// Verifies: REQ-ZFS-2. Technique: property, a format written over
        /// one place of a member every place of which carries atomos's
        /// marker -- a clearing cut anywhere after its markers, or a
        /// creation marked before `zpool create` wrote -- from the place's
        /// byte 512 on, its marker's sector kept, any length of any bytes.
        /// Oracle: specification (decision 0054, the owner's of 2026-12-26:
        /// nothing is overwritten without a check): never what the next
        /// start clears.
        #[test]
        fn a_format_written_from_byte_512_on_beneath_every_marker_is_never_cleared(
            sectors in 4..=4 * (1 + (256_usize << 10) / 512 + 1),
            creating in any::<bool>(),
            place in 0..4_usize,
            long in 1..(256_usize << 10) - 512,
            byte in 1..=255_u8,
        ) {
            let bytes = 80 * MIB;
            let mut labels = if creating {
                let places = label_places(bytes).expect("places");
                let mut marked: Vec<(u64, Vec<u8>)> = places
                    .iter()
                    .map(|at| (*at, vec![0u8; usize::try_from(LABEL).expect("small")]))
                    .collect();
                for (at, sector) in marking(places) {
                    written(&mut marked, at, &sector);
                }
                marked
            } else {
                cut(bytes, sectors)
            };
            labels[place].1[SECTOR..SECTOR + long].fill(byte);
            prop_assert!(
                matches!(holds(&labels), Content::Other(_)),
                "{:?}",
                holds(&labels)
            );
        }
    }

    /// What a refusal of the device `name` of `faked` says, and whether it
    /// left the device as it was.
    fn refused_untouched(
        faked: &Faked,
        name: &str,
        refused: Result<(), atomos_pool_members::Unread>,
        before: &[u8],
    ) -> String {
        let why = atomos_error::said(&refused.expect_err("refused"));
        let after = std::fs::read(faked.device(name)).expect("read");
        assert!(after == before, "{name} was written: {why}");
        why
    }

    /// Verifies: REQ-ZFS-2. Technique: equivalence partitioning of what a
    /// member may hold once it is marked and before `zpool_create()` is
    /// handed it -- as the marking left it; an ext4 made on it; a pool's
    /// labels, as an exported pool's member carries them; a format written
    /// from its byte 512 on, every marker kept -- for a partition alone and
    /// for each member of a mirror; and of what each write finds before it
    /// writes: the marking a member that is no longer empty, the clearing
    /// one that is no longer a creation cut short, the unmarking a place
    /// whose first sector is not atomos's. Oracle: specification (decision
    /// 0054, the owner's of 2026-12-26: nothing is written over without a
    /// check; `zpool create`'s own look, `is_device_in_use()`, OpenZFS
    /// 2.4.5, which libzfs's `zpool_create()` does not make): each is
    /// refused, naming the device and what it holds, and nothing of it is
    /// written.
    #[test]
    fn nothing_written_on_a_member_since_it_was_looked_at_is_ever_written_over() {
        let bytes = 80 * MIB;
        let places = label_places(bytes).expect("places");
        let readied_labels: Vec<(u64, Vec<u8>)> = marking(places)
            .into_iter()
            .map(|(at, sector)| {
                let mut label = vec![0u8; usize::try_from(LABEL).expect("small")];
                label[..SECTOR].copy_from_slice(&sector);
                (at, label)
            })
            .collect();
        let member = |faked: &Faked, name: &str, number: u32, labels: &[(u64, Vec<u8>)]| {
            faked.partition("vdb", (name, number), bytes, &[]);
            faked.labelled(name, labels);
        };
        let tree = |members: &[&str]| Tree {
            top: vec![Top::Mirror(
                members.iter().map(|one| format!("/dev/{one}")).collect(),
            )],
        };
        // As the marking left them: taken, both members of a mirror.
        let faked = Faked::new();
        faked.disk("vdb", &[]);
        member(&faked, "vdb1", 1, &readied_labels);
        member(&faked, "vdb2", 2, &readied_labels);
        crate::readied(&faked.machine(), &tree(&["vdb1", "vdb2"])).expect("readied");
        // Written over since: an ext4, a pool's labels, a format from byte
        // 512 on -- on the second member of the mirror, the first as the
        // marking left it.
        let mut ext4 = readied_labels.clone();
        ext4[0].1[1080..1082].copy_from_slice(&[0x53, 0xef]);
        let mut beneath = readied_labels.clone();
        beneath[0].1[SECTOR..SECTOR + 4096].fill(0x5a);
        for (written_over, holds) in [
            (
                ext4,
                "holds an ext2, ext3 or ext4 file system now, by its signature",
            ),
            (
                committed_of(bytes, &ours()),
                "holds the pool data at its labels' places now",
            ),
            (
                beneath,
                "holds something that is no pool at its labels' places now",
            ),
        ] {
            let faked = Faked::new();
            faked.disk("vdb", &[]);
            member(&faked, "vdb1", 1, &readied_labels);
            member(&faked, "vdb2", 2, &written_over);
            let before = std::fs::read(faked.device("vdb2")).expect("read");
            let why = refused_untouched(
                &faked,
                "vdb2",
                crate::readied(&faked.machine(), &tree(&["vdb1", "vdb2"])),
                &before,
            );
            assert!(why.contains("vdb2") && why.contains(holds), "{why}");
            assert!(why.ends_with("it is not written over"), "{why}");
        }
        // Each write looks before it writes, through what it writes with:
        // the marking and the clearing at an ext4 made since, the unmarking
        // at a first sector that is not atomos's marker.
        let mut made_ext4 = vec![(0, vec![0u8; usize::try_from(LABEL).expect("small")])];
        made_ext4[0].1[1080..1082].copy_from_slice(&[0x53, 0xef]);
        let mut unmarked_over = readied_labels.clone();
        unmarked_over[3].1[..SECTOR].fill(0x5a);
        for (holding, steps, labels) in [
            (super::Holding::Nothing, vec![marking(places)], &made_ext4),
            (
                super::Holding::Unfinished,
                clearing(places).to_vec(),
                &made_ext4,
            ),
            (
                super::Holding::Markers,
                vec![unmarking(places)],
                &unmarked_over,
            ),
        ] {
            let faked = Faked::new();
            faked.disk("vdb", &[]);
            member(&faked, "vdb1", 1, labels);
            let device = faked.device("vdb1");
            let before = std::fs::read(&device).expect("read");
            let why = refused_untouched(
                &faked,
                "vdb1",
                super::written(&device, holding, &steps),
                &before,
            );
            assert!(why.contains("it is not written over"), "{holding:?}: {why}");
        }
        // What each write expects, it writes.
        let faked = Faked::new();
        faked.disk("vdb", &[]);
        member(&faked, "vdb1", 1, &[]);
        let device = faked.device("vdb1");
        super::written(&device, super::Holding::Nothing, &[marking(places)]).expect("marked");
        assert!(readied(&device), "marked");
        super::written(&device, super::Holding::Markers, &[unmarking(places)]).expect("unmarked");
        assert!(
            std::fs::read(&device)
                .expect("read")
                .iter()
                .all(|byte| *byte == 0),
            "unmarked"
        );
    }

    /// Verifies: REQ-ZFS-2. Technique: equivalence partitioning of what
    /// keeps a look from passing before it is written -- a device the kernel
    /// finds busy as it is opened for this program alone, one it fails to
    /// open otherwise, one too small for a pool's four labels -- and of each
    /// content a refusal names. Oracle: specification (decision 0054, the
    /// owner's of 2026-12-26: a refusal names the device and what it holds,
    /// and nothing of it is written).
    #[test]
    fn a_refusal_names_the_device_and_what_keeps_it_from_being_written() {
        let device = Path::new("/dev/vdb1");
        let busy = atomos_error::said(&super::unopened(device, super::Errno::BUSY));
        assert!(
            busy.contains("/dev/vdb1")
                && busy.contains(
                    "is in use -- mounted, or held by another program alone: \
                     it is not written over"
                ),
            "{busy}"
        );
        let missing = atomos_error::said(&super::unopened(device, super::Errno::NOENT));
        assert!(
            missing.contains("/dev/vdb1") && !missing.contains("it is not written over"),
            "{missing}"
        );
        let directory = tempfile::tempdir().expect("a directory");
        let gone = directory.path().join("vdd");
        let unopened = atomos_error::said(
            &super::alone(&gone, super::OFlags::RDONLY).expect_err("no device there"),
        );
        assert!(
            unopened.contains("vdd") && !unopened.contains("it is not written over"),
            "{unopened}"
        );
        let small = directory.path().join("vdc");
        std::fs::write(&small, vec![0u8; 4096]).expect("written");
        let mut file = std::fs::File::open(&small).expect("opened");
        let why = atomos_error::said(
            &super::looked(&mut file, &small, super::Holding::Nothing).expect_err("refused"),
        );
        assert!(
            why.contains(
                "is 4096 bytes, too small to hold a pool's four labels: it is not written over"
            ),
            "{why}"
        );
        assert_eq!(std::fs::read(&small).expect("read"), vec![0u8; 4096]);
        for (content, said) in [
            (Content::Empty, "nothing"),
            (Content::Unfinished, "what a creation cut short leaves"),
            (
                Content::Other(Some("an ext2, ext3 or ext4 file system")),
                "an ext2, ext3 or ext4 file system",
            ),
            (Content::Other(None), "something that is no pool"),
        ] {
            assert_eq!(content.to_string(), said);
        }
    }

    /// Verifies: REQ-ZFS-2. Technique: equivalence partitioning of what the
    /// look right before `zpool_create()` meets besides a member written
    /// over -- a member that is not there, one too small to hold a pool's
    /// four labels, one that holds nothing, one a creation cut short.
    /// Oracle: specification (decision 0054, the owner's of 2026-12-26: nothing is
    /// written over without a check, and a refusal names what the disk
    /// holds): each is refused, naming the device and what it holds, and
    /// the create act says the pool is not created.
    #[test]
    fn a_member_missing_too_small_or_not_as_marked_is_refused_by_what_it_holds() {
        let bytes = 80 * MIB;
        let tree = |member: &str| Tree {
            top: vec![Top::Partition(format!("/dev/{member}"))],
        };
        let faked = Faked::new();
        faked.disk("vdb", &[]);
        faked.partition("vdb", ("vdb1", 1), 3 * LABEL, &[]);
        faked.partition("vdb", ("vdb2", 2), bytes, &[]);
        faked.partition("vdb", ("vdb3", 3), bytes, &[]);
        faked.labelled("vdb3", &cut_short(bytes, 4));
        for (member, holds) in [
            ("vdb9", "No such file or directory"),
            ("vdb1", "too small to hold a pool's four labels"),
            ("vdb2", "holds nothing at its labels' places now"),
            (
                "vdb3",
                "holds what a creation cut short leaves at its labels' places now",
            ),
        ] {
            let why = crate::readied(&faked.machine(), &tree(member))
                .map_err(crate::unreadied("data"))
                .expect_err("refused");
            assert!(
                why.starts_with("the pool data is not created: a member is not as it was marked")
                    && why.contains(member)
                    && why.contains(holds),
                "{why}"
            );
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

    /// The variable a machine where ZFS is hands its scratch disks in, as
    /// `atomos-zfs`'s tests on pools of their own are handed them: paths a
    /// space between, which nothing keeps.
    const SCRATCH: &str = "ATOMOS_ZFS_SCRATCH";

    /// What `zpool` says to `arguments`, and whether it did it: the test's
    /// setting up of an exported pool's member, and its clearing away.
    fn zpool(arguments: &[&str]) -> (bool, String) {
        let output = atomos_testkit::run::Run::new("zpool")
            .args(arguments)
            .timeout(atomos_testkit::timeout::Timeout::Scenario)
            .stderr_to_stdout()
            .output()
            .unwrap_or_else(|why| panic!("zpool {arguments:?}: {}", atomos_error::said(&why)));
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stdout).into_owned(),
        )
    }

    /// The four places of the device at `device`, noughts.
    fn emptied(device: &Path, places: [u64; 4]) {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(device)
            .expect("opened");
        for at in places {
            file.seek(SeekFrom::Start(at)).expect("sought");
            file.write_all(&vec![0u8; usize::try_from(LABEL).expect("small")])
                .expect("written");
        }
        file.sync_all().expect("flushed");
    }

    /// `bytes` written at `at` of the device at `device`.
    fn written_on(device: &Path, at: u64, bytes: &[u8]) {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(device)
            .expect("opened");
        file.seek(SeekFrom::Start(at)).expect("sought");
        file.write_all(bytes).expect("written");
        file.sync_all().expect("flushed");
    }

    /// The four places of the device at `device`, as they are.
    fn places_of(device: &Path, places: [u64; 4]) -> Vec<Vec<u8>> {
        let mut file = std::fs::File::open(device).expect("opened");
        super::read(&mut file, device, places).expect("read")
    }

    /// Verifies: REQ-ZFS-2. Technique: equivalence partitioning on a real
    /// disk of the pooled machine's: one as the marking left it, taken; one
    /// whose pad a format was written over from byte 512 on, every marker
    /// kept; one carrying an ext4 superblock's magic; the member of a pool
    /// imported, held by ZFS; the member of a pool exported. Oracle:
    /// specification (decision 0054, the owner's of 2026-12-26: nothing is
    /// written over without a check) and the kernel's own `O_EXCL`: each
    /// but the first refused before any write, naming what it holds, and
    /// nothing of it written. On a machine without scratch disks it returns
    /// at once, having asked nothing, once it held that ZFS is not there.
    #[test]
    fn a_real_disk_holding_anything_since_it_was_looked_at_is_never_written_over() {
        let Some(handed) = std::env::var_os(SCRATCH) else {
            assert!(
                !Path::new("/dev/zfs").exists(),
                "this machine has ZFS: hand scratch disks, which nothing keeps, in {SCRATCH}"
            );
            return;
        };
        let handed = handed.to_string_lossy().into_owned();
        let disk = handed.split(' ').next().expect("a scratch disk").to_owned();
        let device = Path::new(&disk);
        let bytes = std::fs::File::open(device)
            .and_then(|mut file| file.seek(SeekFrom::End(0)))
            .expect("its size");
        let places = label_places(bytes).expect("room for four");
        let machine = crate::Machine::this();
        let tree = Tree {
            top: vec![Top::Partition(disk.clone())],
        };
        let refused = |result: Result<(), atomos_pool_members::Unread>, holds: &str| {
            let before = places_of(device, places);
            let why = atomos_error::said(&result.expect_err("refused"));
            assert!(why.contains(holds), "{why}");
            assert!(places_of(device, places) == before, "written over: {why}");
        };
        // Emptied, marked through the look, and taken as marked.
        emptied(device, places);
        super::written(device, super::Holding::Nothing, &[marking(places)]).expect("marked");
        crate::readied(&machine, &tree).expect("as the marking left it");
        // A format from byte 512 on, the markers kept.
        written_on(device, places[0] + 512, &[0x5a; 4096]);
        refused(
            crate::readied(&machine, &tree),
            "holds something that is no pool at its labels' places now",
        );
        // An ext4 superblock's magic.
        emptied(device, places);
        written_on(device, 1080, &[0x53, 0xef]);
        refused(
            super::written(device, super::Holding::Nothing, &[marking(places)]),
            "holds an ext2, ext3 or ext4 file system now, by its signature",
        );
        // A pool imported on it, held by ZFS: the kernel refuses it alone;
        // exported, its labels are a pool's.
        emptied(device, places);
        let pool = "atomos-scratch-looked-at";
        let (made, said) = zpool(&["create", "-o", "cachefile=none", pool, &disk]);
        assert!(made, "{said}");
        let member = format!("{disk}-part1");
        let member = Path::new(&member);
        let member_places = label_places(
            std::fs::File::open(member)
                .and_then(|mut file| file.seek(SeekFrom::End(0)))
                .expect("its size"),
        )
        .expect("room for four");
        let held = super::written(member, super::Holding::Nothing, &[marking(member_places)]);
        let (exported, said) = zpool(&["export", pool]);
        assert!(exported, "{said}");
        let why = atomos_error::said(&held.expect_err("held"));
        assert!(why.contains("is in use"), "{why}");
        let before = places_of(member, member_places);
        let why = atomos_error::said(
            &super::written(member, super::Holding::Nothing, &[marking(member_places)])
                .expect_err("refused"),
        );
        assert!(
            why.contains(&format!("holds the pool {pool} at its labels' places now")),
            "{why}"
        );
        assert!(
            places_of(member, member_places) == before,
            "written over: {why}"
        );
        // Cleared away: the pool's labels, and the disk's table.
        zpool(&["labelclear", "-f", &member.display().to_string()]);
        emptied(device, places);
    }

    /// A pool's creation on a real disk killed -- `SIGKILL`, the test's, of
    /// the process that ran it -- between each two of its acts, and the
    /// next start finishing it (roadmap M24.79: Debian's systemd 257 may
    /// kill the creating unit's program at any instant of a stop).
    mod killed {
        use std::io::{BufRead as _, BufReader, Seek as _, SeekFrom};
        use std::os::unix::process::ExitStatusExt as _;
        use std::path::{Path, PathBuf};
        use std::process::Stdio;

        use atomos_zfs_model::vdev::{Top, Tree};

        use super::super::{Holding, Step, clearing, label_places, marking, unmarking, written};
        use super::{SCRATCH, emptied, places_of, written_on, zpool};
        use crate::datasets::{BEGUN, PROPERTY, Record};
        use crate::tests::cut_short;
        use crate::{Machine, Pool, Seen, Verdict};

        /// What names the test alone among its program's: the killed
        /// creation is this program run for it alone.
        const NAME: &str = "labels::tests::killed::a_creation_on_a_real_disk_killed_between";

        /// The variable the creation the test kills is started with: how
        /// many of its acts it does before it waits to be killed, its
        /// member's device, and the ESP's stand-in its GUID is kept on, a
        /// tab between.
        const KILLED_AFTER: &str = "ATOMOS_POOLS_KILLED_AFTER";

        /// The pool the test creates, on a partition of a scratch disk.
        const POOL: &str = "atomos-scratch-killed";

        /// What the creation says once it did its acts, then waiting to be
        /// killed.
        const DONE: &str = "atomos-scratch-killed: acts done, waiting for the kill";

        /// How many acts a creation on one member does, in the creating
        /// unit's order (`atomos-pools`'s `acted/create.rs`): the clearing
        /// of what a creation cut short left, a write at a time (three
        /// steps of four); the marking (four writes); `zpool create`; the
        /// unmarking (four writes); the GUID kept.
        const ACTS: usize = 12 + 4 + 1 + 4 + 1;

        /// The acts after which the pool is created: the clearing's and the
        /// marking's writes, and `zpool create`.
        const CREATED_AFTER: usize = 12 + 4 + 1;

        /// What the next start made of a creation killed.
        #[derive(Debug, PartialEq, Eq)]
        enum Started {
            /// The GUID was kept: nothing done.
            Recorded(u64),
            /// The pool committed, not kept: its markers taken away and its
            /// GUID kept.
            Made(u64),
            /// Nothing committed: what the cut left cleared, the member
            /// marked, and the pool created and kept.
            Created(u64),
        }

        /// The machine the test creates on: this one's disks and host ID,
        /// the GUIDs kept on the ESP's stand-in at `esp`.
        fn machine(esp: &Path) -> Machine {
            let mut machine = Machine::this();
            machine.places.esp = esp.to_owned();
            machine
        }

        /// How large the device at `device` is.
        fn size(device: &Path) -> u64 {
            std::fs::File::open(device)
                .and_then(|mut file| file.seek(SeekFrom::End(0)))
                .expect("its size")
        }

        /// The four places of the device at `device`, noughts.
        fn cleared_away(device: &Path) {
            emptied(device, label_places(size(device)).expect("room for four"));
        }

        /// The GUID of [`POOL`], imported, as ZFS says it.
        fn guid() -> u64 {
            let (read, said) = zpool(&["get", "-H", "-p", "-o", "value", "guid", POOL]);
            assert!(read, "{said}");
            said.trim().parse().expect("a GUID")
        }

        /// The first `left` writes of `steps` -- whole steps, and the last
        /// one cut where `left` ends -- written on `device` as a creation
        /// writes them, found `holding`; `left` lessened by them. Whether
        /// each of the steps was written whole.
        fn wrote(device: &Path, holding: Holding, steps: &[Step], left: &mut usize) -> bool {
            let mut cut: Vec<Step> = Vec::new();
            for step in steps {
                if *left == 0 {
                    break;
                }
                let taken: Step = step.iter().take(*left).cloned().collect();
                *left -= taken.len();
                cut.push(taken);
            }
            if !cut.is_empty() {
                written(device, holding, &cut).expect("written");
            }
            cut.iter().map(Vec::len).sum::<usize>() == steps.iter().map(Vec::len).sum::<usize>()
        }

        /// [`POOL`] created on the member `device` of `machine` as the act
        /// creates it: its block shift its disk's, the member looked at
        /// once more, its root carrying the record of its datasets and the
        /// pool its mark -- set in the same act right after, as `zpool
        /// create` takes no user property of a pool, which libzfs's
        /// `zpool_create()`, the act's, writes in the creating
        /// transaction.
        fn created(machine: &Machine, device: &str) {
            let tree = Tree {
                top: vec![Top::Partition(device.to_owned())],
            };
            let shift = crate::ashift(machine, &tree).expect("its block shift");
            crate::readied(machine, &tree).expect("as the marking left it");
            let record = Record::begun(POOL).written();
            let begun = Record::created(POOL, &[])
                .expect("a creation's record")
                .written();
            let (made, said) = zpool(&[
                "create",
                "-o",
                "cachefile=none",
                "-o",
                &format!("ashift={shift}"),
                "-m",
                "none",
                "-O",
                &format!("{PROPERTY}={record}"),
                POOL,
                device,
            ]);
            assert!(made, "{said}");
            let (marked, said) = zpool(&["set", &format!("{BEGUN}={begun}"), POOL]);
            assert!(marked, "{said}");
        }

        /// The first `acts` acts of a creation on the member `device` of
        /// `machine`, which holds what a creation cut short left.
        fn acted(acts: usize, device: &str, machine: &Machine) {
            let path = Path::new(device);
            let places = label_places(size(path)).expect("room for four");
            let mut left = acts;
            if !wrote(path, Holding::Unfinished, &clearing(places), &mut left)
                || !wrote(path, Holding::Nothing, &[marking(places)], &mut left)
                || left == 0
            {
                return;
            }
            created(machine, device);
            left -= 1;
            if !wrote(path, Holding::Markers, &[unmarking(places)], &mut left) || left == 0 {
                return;
            }
            crate::kept(machine, POOL, guid()).expect("kept");
        }

        /// The creation run by this program, asked by [`KILLED_AFTER`]: its
        /// acts done, it says so and waits for its kill, which ends it.
        fn killed_here(asked: &str) {
            let mut fields = asked.split('\t');
            let (Some(acts), Some(device), Some(esp)) =
                (fields.next(), fields.next(), fields.next())
            else {
                panic!("{KILLED_AFTER} asks for no creation: {asked:?}");
            };
            acted(
                acts.parse().expect("a number of acts"),
                device,
                &machine(Path::new(esp)),
            );
            println!("{DONE}");
            // Killed here: nothing is ever written to it.
            let mut nothing = String::new();
            let _ = std::io::stdin().read_line(&mut nothing);
            panic!("the creation was never killed");
        }

        /// A creation on the member `device` started by this program, run
        /// to its first `acts` acts and killed there by `SIGKILL`, its
        /// GUID kept on the ESP's stand-in at `esp`.
        fn killed_after(acts: usize, device: &str, esp: &Path) {
            let program = std::env::current_exe().expect("this test's program");
            let mut child = atomos_testkit::run::command(program)
                .args([NAME, "--test-threads=1", "--nocapture"])
                .env(KILLED_AFTER, format!("{acts}\t{device}\t{}", esp.display()))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .expect("the creation started");
            // Each of its acts is bounded by its own wait (`zpool`'s): it
            // says it is done, or ends. The harness writes the test's name
            // before what the test says, on the same line.
            let said = child.stdout.take().expect("its output");
            let done = BufReader::new(said)
                .lines()
                .map_while(Result::ok)
                .any(|line| line.ends_with(DONE));
            let killed = child.kill();
            let ended = child.wait().expect("reaped");
            assert!(done, "the creation did not do its {acts} acts: {ended}");
            killed.expect("killed");
            assert_eq!(ended.signal(), Some(9), "{ended}");
        }

        /// The next start's creation of [`POOL`] on the member `device` of
        /// `machine`, whose host ID is `hostid`, as `decided` and the act
        /// go on from their look at the members, which reads what each
        /// holds as this one does (`content_of`): nothing where the GUID is
        /// kept; a pool committed kept, its markers taken away; else what a
        /// cut left cleared, the member marked, and the pool created and
        /// kept. The pool a killed creation left imported is let go first,
        /// as the machine's stop lets it go.
        fn started(machine: &Machine, device: &str, hostid: u32) -> Started {
            if zpool(&["list", POOL]).0 {
                let (exported, said) = zpool(&["export", POOL]);
                assert!(exported, "{said}");
            }
            let esp = crate::record::place(&machine.places.esp).expect("the ESP's stand-in");
            if let Some(guid) = crate::record::recorded(&esp, POOL).expect("read") {
                return Started::Recorded(guid);
            }
            let name = device.trim_start_matches("/dev/");
            let bytes = size(Path::new(device));
            let mut seen = vec![Seen {
                number: 1,
                device: name.to_owned(),
                bytes,
                content: crate::content_of(Path::new(device), bytes).expect("its labels"),
            }];
            let pool = Pool {
                name: POOL.to_owned(),
                disks: 1,
                survives: 0,
                external: false,
            };
            match crate::verdict(&pool, hostid, &seen) {
                Verdict::Create(tree) => {
                    crate::cleared(machine, &mut seen).expect("cleared");
                    super::super::each(machine, &seen, (Holding::Nothing, marking))
                        .expect("marked");
                    assert_eq!(tree.devices(), [device]);
                    created(machine, device);
                    let guid = guid();
                    crate::committed(machine, POOL, &tree, || Ok::<_, std::io::Error>(guid))
                        .expect("committed");
                    Started::Created(guid)
                }
                Verdict::Made(guid) => {
                    super::super::each(machine, &seen, (Holding::Markers, unmarking))
                        .expect("unmarked");
                    crate::kept(machine, POOL, guid).expect("kept");
                    Started::Made(guid)
                }
                other => panic!("the next start found the creation killed so: {other:?}"),
            }
        }

        /// That [`POOL`] on the member `device` is whole, its GUID `kept`:
        /// no marker left at its places; imported, never forced, by that
        /// GUID; and its root's record of its datasets the one it was
        /// created with.
        fn whole(device: &str, kept: u64) {
            let path = Path::new(device);
            let places = label_places(size(path)).expect("room for four");
            for (at, label) in places.iter().zip(places_of(path, places)) {
                assert!(
                    label[..super::super::SECTOR].iter().all(|byte| *byte == 0),
                    "a marker left at {at}"
                );
            }
            if !zpool(&["list", POOL]).0 {
                let (imported, said) =
                    zpool(&["import", "-d", device, "-N", "-o", "cachefile=none", POOL]);
                assert!(imported, "{said}");
            }
            assert_eq!(guid(), kept);
            let made = atomos_testkit::run::Run::new("zfs")
                .args(["get", "-H", "-o", "value", PROPERTY, POOL])
                .timeout(atomos_testkit::timeout::Timeout::Scenario)
                .output()
                .expect("zfs get");
            assert_eq!(
                String::from_utf8_lossy(&made.stdout).trim(),
                Record::begun(POOL).written()
            );
            // The pool's mark, a property of the pool's own: the record a
            // creation begins with.
            let begun = atomos_testkit::run::Run::new("zpool")
                .args(["get", "-H", "-o", "value", BEGUN, POOL])
                .timeout(atomos_testkit::timeout::Timeout::Scenario)
                .output()
                .expect("zpool get");
            assert_eq!(
                Record::begun_with(POOL, String::from_utf8_lossy(&begun.stdout).trim()),
                Record::created(POOL, &[])
            );
        }

        /// The member `device` holding what a creation cut short left, and
        /// nothing else at its places; no GUID kept in `record`.
        fn as_a_cut_left_it(device: &str, record: &Path) {
            if zpool(&["list", POOL]).0 {
                let (destroyed, said) = zpool(&["destroy", POOL]);
                assert!(destroyed, "{said}");
            }
            let path = Path::new(device);
            let bytes = size(path);
            emptied(path, label_places(bytes).expect("room for four"));
            for (at, label) in cut_short(bytes, 4) {
                written_on(path, at, &label);
            }
            let _ = std::fs::remove_file(record);
        }

        /// Verifies: REQ-ZFS-2. Technique: state transition on a real disk
        /// of the pooled machine's, through OpenZFS itself: a creation on a
        /// partition run in a process of its own and killed by `SIGKILL`
        /// after each of its acts -- each write of the clearing, the
        /// marking and the unmarking, `zpool create`, the GUID kept --
        /// started on a member holding what a creation cut short left.
        /// Oracle: specification (decision 0054, Q-370): the next start
        /// finishes it -- creates again what is not committed, keeps the
        /// GUID of what is, never creating it again, nothing of it lost --
        /// and the start after finds it recorded; the pool imports, never
        /// forced, of the GUID kept, its root's record whole. On a machine
        /// without scratch disks it returns at once, having asked nothing,
        /// once it held that ZFS is not there.
        #[test]
        fn a_creation_on_a_real_disk_killed_between_any_two_acts_is_finished_by_the_next_start() {
            if let Some(asked) = std::env::var_os(KILLED_AFTER) {
                killed_here(&asked.to_string_lossy());
                return;
            }
            let Some(handed) = std::env::var_os(SCRATCH) else {
                assert!(
                    !Path::new("/dev/zfs").exists(),
                    "this machine has ZFS: hand scratch disks, which nothing keeps, in {SCRATCH}"
                );
                return;
            };
            let handed = handed.to_string_lossy().into_owned();
            let disk = handed
                .split(' ')
                .nth(1)
                .expect("a second scratch disk")
                .to_owned();
            // A partition of its own, as a member is: `zpool create` lays
            // one out on a whole disk, and its pool is destroyed again.
            cleared_away(Path::new(&disk));
            let parted = "atomos-scratch-parted";
            let (made, said) = zpool(&[
                "create",
                "-o",
                "cachefile=none",
                "-m",
                "none",
                parted,
                &disk,
            ]);
            assert!(made, "{said}");
            let (destroyed, said) = zpool(&["destroy", parted]);
            assert!(destroyed, "{said}");
            let device: PathBuf =
                std::fs::canonicalize(format!("{disk}-part1")).expect("its first partition");
            let device = device.display().to_string();
            let directory = tempfile::tempdir().expect("the ESP's stand-in");
            std::fs::create_dir_all(directory.path().join(atomos_syscall_process::kept::ESP))
                .expect("its atomos directory");
            let record = directory
                .path()
                .join(atomos_syscall_process::kept::ESP)
                .join(crate::record::FILE);
            let machine = machine(directory.path());
            let hostid = crate::hostid(&machine).expect("this machine's host ID");
            for acts in 0..=ACTS {
                as_a_cut_left_it(&device, &record);
                killed_after(acts, &device, directory.path());
                let made = zpool(&["list", POOL]).0.then(guid);
                let next = started(&machine, &device, hostid);
                let committed = (CREATED_AFTER..ACTS).contains(&acts);
                let guid = match (&next, made) {
                    (Started::Created(guid), None) if acts < CREATED_AFTER => *guid,
                    (Started::Made(guid), Some(made)) if committed => {
                        assert_eq!(*guid, made, "created again after {acts} acts");
                        made
                    }
                    (Started::Recorded(guid), Some(made)) if acts == ACTS => {
                        assert_eq!(*guid, made, "another GUID kept after {acts} acts");
                        made
                    }
                    (next, made) => {
                        panic!("after {acts} acts, the next start: {next:?} ({made:?})")
                    }
                };
                assert_eq!(
                    started(&machine, &device, hostid),
                    Started::Recorded(guid),
                    "the start after the next, {acts} acts killed"
                );
                whole(&device, guid);
            }
            as_a_cut_left_it(&device, &record);
            cleared_away(Path::new(&device));
            cleared_away(Path::new(&disk));
        }
    }
}
