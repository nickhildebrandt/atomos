// SPDX-License-Identifier: Apache-2.0

//! The system's root, read through dm-verity from its slot ([decision 0061]):
//! what the signed command line says of it, and what the kernel's
//! device-mapper is told -- each a pure function, so that what PID 1 hands
//! the kernel is tested without a machine.
//!
//! The command line carries the root hash and every parameter in the words
//! `veritytab(5)` uses: `roothash=` and `systemd.verity_root_options=` with
//! the salt, the block counts and where the tree and the parity lie. It
//! names no partition: a version lies in whichever slot an update wrote it
//! into, and the slots' identifiers are the disk's, set once. The slot is
//! the one whose verity partition's top block -- at the tree's offset --
//! hashes with the salt to the root hash ([`Root::tops`]): the one the root
//! hash is the digest of. Nothing else on the disk is believed: the
//! superblock is not read, and every number the table names is the signed
//! line's.
//!
//! [decision 0061]: ../../../docs/decisions/0061-the-system-on-partitions-of-its-own.md

/// The size of a block of the image and of the tree, the one size atomos
/// writes (`atomos_image::verity::BLOCK`).
pub const BLOCK: u64 = 4096;

/// The name the device-mapper gives the verified root, as systemd names it.
pub const NAME: &str = "root";

/// The drivers the verified root needs beyond the disk's own, in the order
/// they load: the device-mapper, its buffered reads, the parity's codes,
/// dm-verity itself, and the kernel's hash for programs, which the slot is
/// told by its top block with. A module built into the kernel is not there to
/// load, and is no error.
pub const MODULES: &[&str] = &[
    "dm-mod",
    "dm-bufio",
    "reed_solomon",
    "dm-verity",
    "af_alg",
    "algif_hash",
];

/// The command line's words for the root.
const ROOT_HASH: &str = "roothash";
const OPTIONS: &str = "systemd.verity_root_options";

/// A root partition's type, x86-64's -- `4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709`
/// -- as a table stores it, its first three groups little-endian: what a
/// slot's system partition is (the Discoverable Partitions Specification).
const ROOT_TYPE: [u8; 16] = [
    0xE3, 0xBC, 0x68, 0x4F, 0xCD, 0xE8, 0xB1, 0x4D, 0x96, 0xE7, 0xFB, 0xCA, 0xF9, 0x84, 0xB7, 0x09,
];

/// Its verity partition's type, `2C7357ED-EBD2-46D9-AEC1-23D437EC2BF5`, as
/// a table stores it.
const ROOT_VERITY_TYPE: [u8; 16] = [
    0xED, 0x57, 0x73, 0x2C, 0xD2, 0xEB, 0xD9, 0x46, 0xAE, 0xC1, 0x23, 0xD4, 0x37, 0xEC, 0x2B, 0xF5,
];

/// How the root is read: the root hash, and the tree's and the parity's
/// parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Root {
    /// The root hash, as hexadecimal.
    pub root_hash: String,
    /// The salt, as hexadecimal.
    pub salt: String,
    /// How many blocks the image is.
    pub data_blocks: u64,
    /// Where the tree begins on its partition, in bytes.
    pub hash_offset: u64,
    /// The parity, where there is one: its offset in bytes on the verity
    /// partition, and its roots.
    pub parity: Option<(u64, u8)>,
}

/// A command line that names a verified root and says it wrong.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// One of the words is not there.
    #[error("the command line names a root hash and not {0}")]
    Missing(&'static str),
    /// An option atomos does not write, or one with a value it does not.
    #[error("{OPTIONS}: {0} is not an option atomos writes")]
    Option(String),
    /// A hash, a salt or a number that is not one.
    #[error("{0} is not what it should be")]
    Value(&'static str),
    /// A command line that names no verified root: every machine reads its
    /// system from its slot, and there is no other place to start one from
    /// (decision 0063).
    #[error(
        "the command line names no verified root, and every machine reads its system from its slot"
    )]
    Unnamed,
}

/// The system's root, as the signed command line names it: read from its
/// slot through dm-verity, or not at all (decisions 0061 and 0063). The line
/// alone decides it -- nothing in the initramfs, which carries no system, is
/// looked at.
///
/// # Errors
///
/// [`Error`] for a line that names a root wrong, and [`Error::Unnamed`] for
/// one that names none.
pub fn system(cmdline: &str) -> Result<Root, Error> {
    read(cmdline)?.ok_or(Error::Unnamed)
}

/// The verified root the command line names, or nothing for one that names
/// none.
///
/// # Errors
///
/// [`Error`] for a line that names a root hash and says the rest wrong: a
/// machine never starts from a root it was told of only in part.
pub fn read(cmdline: &str) -> Result<Option<Root>, Error> {
    let mut words = std::collections::BTreeMap::new();
    for word in cmdline.split_ascii_whitespace() {
        if let Some((name, value)) = word.split_once('=')
            && [ROOT_HASH, OPTIONS].contains(&name)
        {
            words.insert(name, value);
        }
    }
    let Some(root_hash) = words.get(ROOT_HASH) else {
        return Ok(None);
    };
    let digest = |text: &str, what| {
        (text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .then(|| text.to_ascii_lowercase())
            .ok_or(Error::Value(what))
    };
    let options = words.get(OPTIONS).ok_or(Error::Missing(OPTIONS))?;
    let mut root = Root {
        root_hash: digest(root_hash, "the root hash")?,
        salt: String::new(),
        data_blocks: 0,
        hash_offset: 0,
        parity: None,
    };
    let (mut fec_offset, mut fec_roots) = (None, None);
    let number = |value: &str, what| value.parse::<u64>().map_err(|_| Error::Value(what));
    for option in options.split(',') {
        let (name, value) = option.split_once('=').unwrap_or((option, ""));
        match (name, value) {
            ("superblock", "false")
            | ("format", "1")
            | ("hash", "sha256")
            | ("data-block-size" | "hash-block-size", "4096") => {}
            ("data-blocks", value) => root.data_blocks = number(value, "data-blocks")?,
            ("hash-offset", value) => root.hash_offset = number(value, "hash-offset")?,
            ("salt", value) => root.salt = digest(value, "the salt")?,
            ("fec-offset", value) => fec_offset = Some(number(value, "fec-offset")?),
            ("fec-roots", value) => {
                fec_roots = Some(
                    value
                        .parse::<u8>()
                        .ok()
                        .filter(|roots| (2..=24).contains(roots))
                        .ok_or(Error::Value("fec-roots"))?,
                );
            }
            _ => return Err(Error::Option(option.to_owned())),
        }
    }
    if root.data_blocks == 0 {
        return Err(Error::Missing("data-blocks"));
    }
    if root.salt.is_empty() {
        return Err(Error::Missing("salt"));
    }
    if root.hash_offset == 0 || !root.hash_offset.is_multiple_of(BLOCK) {
        return Err(Error::Value("hash-offset"));
    }
    root.parity = match (fec_offset, fec_roots) {
        (Some(offset), Some(roots)) if offset.is_multiple_of(BLOCK) => Some((offset, roots)),
        (None, None) => None,
        _ => return Err(Error::Value("fec-offset and fec-roots")),
    };
    Ok(Some(root))
}

impl Root {
    /// Whether `digest` is the root hash: the SHA-256 of the salt and the
    /// top block ([`Root::top`]) of the verity partition it was read from,
    /// as a slot holding this system has it.
    #[must_use]
    pub fn tops(&self, digest: &[u8; 32]) -> bool {
        hex::encode(digest) == self.root_hash
    }

    /// What is hashed to tell this system's slot: the salt, then `top`, the
    /// block at [`Root::hash_offset`] of a slot's verity partition.
    #[must_use]
    pub fn top(&self, top: &[u8]) -> Vec<u8> {
        let mut hashed = hex::decode(&self.salt).unwrap_or_default();
        hashed.extend_from_slice(top);
        hashed
    }

    /// How large the image is, in the 512-byte sectors a table counts.
    #[must_use]
    pub fn sectors(&self) -> u64 {
        self.data_blocks * (BLOCK / 512)
    }

    /// The table line dm-verity is loaded with, `data` and `hash` the two
    /// partitions' devices: format 1, SHA-256, the tree after the
    /// superblock, and the parity on the verity partition, covering the
    /// image and the tree -- the blocks the tree's end leaves before it.
    #[must_use]
    pub fn table(&self, data: &str, hash: &str) -> String {
        let start = self.hash_offset / BLOCK;
        let line = format!(
            "1 {data} {hash} {BLOCK} {BLOCK} {} {start} sha256 {} {}",
            self.data_blocks, self.root_hash, self.salt
        );
        match self.parity {
            // The parity covers the image and the tree, which ends where it
            // begins.
            Some((offset, roots)) => format!(
                "{line} 8 use_fec_from_device {hash} fec_roots {roots} fec_blocks {} fec_start {}",
                self.data_blocks + offset / BLOCK - start,
                offset / BLOCK
            ),
            None => line,
        }
    }
}

/// The slots `entries` of `size` bytes each hold, by the partition numbers
/// the kernel gives them: each a root partition and the verity partition
/// that begins where it ends -- as every disk atomos writes lays them out --
/// in the order they lie. A table of another system's has none.
#[must_use]
pub fn slots(entries: &[u8], size: usize) -> Vec<(u32, u32)> {
    let (root, verity) = (ROOT_TYPE, ROOT_VERITY_TYPE);
    if size < 128 {
        return Vec::new();
    }
    let lba = |entry: &[u8], at: usize| {
        entry
            .get(at..at + 8)
            .and_then(|bytes| bytes.try_into().ok())
            .map(u64::from_le_bytes)
    };
    let held: Vec<(u32, &[u8], u64, u64)> = entries
        .chunks_exact(size)
        .zip(1..)
        .filter_map(|(entry, number)| {
            Some((number, entry.get(..16)?, lba(entry, 32)?, lba(entry, 40)?))
        })
        .collect();
    let mut found: Vec<(u64, u32, u32)> = held
        .iter()
        .filter(|(_, kind, ..)| **kind == root[..])
        .filter_map(|(number, _, first, last)| {
            let (after, ..) = held.iter().find(|(_, kind, start, _)| {
                **kind == verity[..] && Some(*start) == last.checked_add(1)
            })?;
            Some((*first, *number, *after))
        })
        .collect();
    found.sort_unstable();
    found
        .into_iter()
        .map(|(_, system, verity)| (system, verity))
        .collect()
}

/// Which of the slots found holding the system is the one the machine runs,
/// each found by whether it lies on the disk the machine started from:
/// [`Holding`].
#[must_use]
pub fn holding<T>(found: Vec<(bool, T)>, booted_known: bool) -> Holding<T> {
    let (booted, others): (Vec<_>, Vec<_>) = found
        .into_iter()
        .partition(|(on_the_booted_disk, _)| *on_the_booted_disk);
    let mut booted = booted.into_iter().map(|(_, slot)| slot);
    match (booted.next(), booted.next()) {
        (Some(_), Some(_)) => return Holding::Twice,
        (Some(slot), None) => return Holding::Found(slot),
        (None, _) => {}
    }
    let mut others = others.into_iter().map(|(_, slot)| slot);
    match (booted_known, others.next(), others.next()) {
        (_, None, _) => Holding::Waiting,
        (true, Some(_), _) => Holding::Elsewhere,
        (false, Some(slot), None) => Holding::Found(slot),
        (false, Some(slot), Some(_)) => Holding::Unnamed(slot),
    }
}

/// What [`holding`] finds of the slots holding the system.
#[derive(Debug, PartialEq, Eq)]
pub enum Holding<T> {
    /// The one the machine runs: the one on the disk it started from -- the
    /// disk of the ESP systemd-boot names -- whatever another disk holds; or,
    /// where the firmware names none, the one slot that holds it on any disk.
    Found(T),
    /// None yet: a disk may still come.
    Waiting,
    /// One on another disk than the one the machine started from, and none on
    /// that one: an installation medium of the same build, or a disk taken
    /// from another machine -- never the one this machine runs, and never
    /// the one an update writes.
    Elsewhere,
    /// More than one on the disks the firmware names -- two copies of one
    /// image, whose ESPs carry one GUID, a medium and the disk it was
    /// written to: which this machine started from is not known, and
    /// neither is chosen, as an update would write the other.
    Twice,
    /// Where the firmware names no disk, the first of several, by the order
    /// the kernel lists them: each holds the system the root hash verifies,
    /// so whichever runs, it is the one the command line names -- a machine
    /// whose disks mirror each other runs. With no disk named, it has no
    /// ESP of its own mounted, and is not updated.
    Unnamed(T),
}

/// `struct dm_ioctl`'s size: what every request to the device-mapper begins
/// with.
pub const HEADER: usize = 312;

/// `struct dm_target_spec`'s size.
const TARGET: usize = 40;

/// `DM_READONLY_FLAG`.
const READ_ONLY: u32 = 1;

/// A request to the device-mapper's control device for the device `name`:
/// its header, version 4, `flags`, and `body` after it.
fn request(name: &str, flags: u32, targets: u32, body: &[u8]) -> Vec<u8> {
    let size = (HEADER + body.len()).next_multiple_of(8);
    let mut out = vec![0u8; size];
    out[0..4].copy_from_slice(&4u32.to_ne_bytes());
    out[12..16].copy_from_slice(&u32::try_from(size).unwrap_or(u32::MAX).to_ne_bytes());
    out[16..20].copy_from_slice(&u32::try_from(HEADER).unwrap_or(u32::MAX).to_ne_bytes());
    out[20..24].copy_from_slice(&targets.to_ne_bytes());
    out[28..32].copy_from_slice(&flags.to_ne_bytes());
    let name = name.as_bytes();
    out[48..48 + name.len().min(127)].copy_from_slice(&name[..name.len().min(127)]);
    out[HEADER..HEADER + body.len()].copy_from_slice(body);
    out
}

/// `DM_DEV_CREATE`'s request: a device of this name, read-only.
#[must_use]
pub fn create(name: &str) -> Vec<u8> {
    request(name, READ_ONLY, 0, &[])
}

/// `DM_TABLE_LOAD`'s request: one verity target of `sectors` with `table`.
#[must_use]
pub fn load(name: &str, sectors: u64, table: &str) -> Vec<u8> {
    let mut parameters = table.as_bytes().to_vec();
    parameters.push(0);
    let length = (TARGET + parameters.len()).next_multiple_of(8);
    let mut target = vec![0u8; length];
    target[8..16].copy_from_slice(&sectors.to_ne_bytes());
    target[20..24].copy_from_slice(&u32::try_from(length).unwrap_or(u32::MAX).to_ne_bytes());
    target[24..30].copy_from_slice(b"verity");
    target[TARGET..TARGET + parameters.len()].copy_from_slice(&parameters);
    request(name, READ_ONLY, 1, &target)
}

/// `DM_DEV_SUSPEND`'s request without the suspend flag: the loaded table
/// made live.
#[must_use]
pub fn resume(name: &str) -> Vec<u8> {
    request(name, 0, 0, &[])
}

#[cfg(test)]
mod tests {
    use super::{Error, HEADER, Holding, Root, create, holding, load, read, resume, slots};

    /// What a build of atomos writes, for an image of 60,251 blocks: the
    /// words of `atomos_image::verity::Verity::cmdline`.
    const WRITTEN: &str = "quiet roothash=3F0C7A0B5E6D4C3B2A1908F7E6D5C4B3A29180F7E6D5C4B3A29180F7E6D5C4B3 \
        systemd.verity_root_options=superblock=false,format=1,hash=sha256,data-block-size=4096,\
hash-block-size=4096,data-blocks=60251,hash-offset=4096,\
salt=0909090909090909090909090909090909090909090909090909090909090909,\
fec-offset=1953792,fec-roots=2 console=ttyS0";

    fn root() -> Root {
        read(WRITTEN).expect("read").expect("a verified root")
    }

    #[test]
    fn the_root_the_build_names_is_read_as_it_wrote_it() {
        let root = root();
        assert_eq!(
            root.root_hash,
            "3f0c7a0b5e6d4c3b2a1908f7e6d5c4b3a29180f7e6d5c4b3a29180f7e6d5c4b3"
        );
        assert_eq!(root.data_blocks, 60_251);
        assert_eq!(root.hash_offset, 4096);
        assert_eq!(root.parity, Some((1_953_792, 2)));
        assert_eq!(root.sectors(), 60_251 * 8);
        // Its slot is told by the salt and the top block hashing to it.
        let top = root.top(b"the top block");
        assert_eq!(&top[..32], &[9; 32]);
        assert_eq!(&top[32..], b"the top block");
        let mut digest = [0u8; 32];
        hex::decode_to_slice(&root.root_hash, &mut digest).expect("hexadecimal");
        assert!(root.tops(&digest));
        digest[0] ^= 1;
        assert!(!root.tops(&digest));
    }

    /// A table's entry of `size` bytes: its type, and its first and last
    /// sectors.
    fn entry(kind: &str, first: u64, last: u64, size: usize) -> Vec<u8> {
        let mut entry = vec![0u8; size];
        entry[..16].copy_from_slice(&crate::esp::guid(kind).expect("a type"));
        entry[16] = 1;
        entry[32..40].copy_from_slice(&first.to_le_bytes());
        entry[40..48].copy_from_slice(&last.to_le_bytes());
        entry
    }

    #[test]
    fn the_slots_of_a_table_are_each_root_and_the_verity_partition_after_it() {
        let (root, verity) = (
            "4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709",
            "2C7357ED-EBD2-46D9-AEC1-23D437EC2BF5",
        );
        // The types as the table stores them are these GUIDs'.
        assert_eq!(crate::esp::guid(root), Some(super::ROOT_TYPE));
        assert_eq!(crate::esp::guid(verity), Some(super::ROOT_VERITY_TYPE));
        let esp = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B";
        // The ESP, then slot B before slot A in the array, a pool's partition,
        // and a root partition whose verity partition does not follow it.
        let entries: Vec<u8> = [
            entry(esp, 2048, 4095, 128),
            entry(root, 30_000, 39_999, 128),
            entry(verity, 40_000, 40_999, 128),
            entry(root, 4096, 13_999, 128),
            entry(verity, 14_000, 14_999, 128),
            vec![0; 128],
            entry(root, 50_000, 59_999, 128),
            entry(verity, 61_000, 61_999, 128),
        ]
        .concat();
        assert_eq!(
            slots(&entries, 128),
            [(4, 5), (2, 3)],
            "in the order they lie"
        );
        // Entries of 256 bytes are read as such.
        let wide: Vec<u8> = [entry(root, 10, 19, 256), entry(verity, 20, 29, 256)].concat();
        assert_eq!(slots(&wide, 256), [(1, 2)]);
        assert!(slots(&entries, 64).is_empty(), "no entry is that small");
        assert_eq!(slots(&[entry(esp, 1, 2, 128)].concat(), 128), []);
    }

    #[test]
    fn a_line_without_a_root_hash_names_no_verified_root() {
        assert_eq!(read("quiet console=ttyS0"), Ok(None));
    }

    #[test]
    fn a_root_named_in_part_or_wrong_is_refused_and_never_half_believed() {
        let without = |word: &str| {
            WRITTEN
                .split(' ')
                .filter(|part| !part.starts_with(word))
                .collect::<Vec<_>>()
                .join(" ")
        };
        assert_eq!(
            read(&without("systemd.verity_root_options")),
            Err(Error::Missing("systemd.verity_root_options"))
        );
        for (from, to) in [
            ("hash=sha256", "hash=sha1"),
            ("format=1", "format=0"),
            ("superblock=false", "superblock=true"),
            ("fec-offset=", "fec-device=PARTUUID=a29180f7,fec-offset="),
        ] {
            assert!(
                matches!(read(&WRITTEN.replace(from, to)), Err(Error::Option(_))),
                "{to}"
            );
        }
        for (from, to, what) in [
            ("roothash=3F0C", "roothash=XF0C", "the root hash"),
            ("salt=09", "salt=X9", "the salt"),
            ("data-blocks=60251", "data-blocks=many", "data-blocks"),
            ("hash-offset=4096", "hash-offset=100", "hash-offset"),
            ("hash-offset=4096", "hash-offset=x", "hash-offset"),
            ("fec-roots=2", "fec-roots=1", "fec-roots"),
            ("fec-offset=1953792", "fec-offset=x", "fec-offset"),
            (
                "fec-offset=1953792",
                "fec-offset=100",
                "fec-offset and fec-roots",
            ),
            (",fec-roots=2", "", "fec-offset and fec-roots"),
        ] {
            assert_eq!(
                read(&WRITTEN.replace(from, to)),
                Err(Error::Value(what)),
                "{to}"
            );
        }
        assert_eq!(
            read(&WRITTEN.replace("data-blocks=60251,", "")),
            Err(Error::Missing("data-blocks"))
        );
        let saltless = WRITTEN.replace(
            "salt=0909090909090909090909090909090909090909090909090909090909090909,",
            "",
        );
        assert_eq!(read(&saltless), Err(Error::Missing("salt")));
        // Without parity at all, a root still reads: an image made before it.
        let plain = WRITTEN.replace(",fec-offset=1953792,fec-roots=2", "");
        assert_eq!(read(&plain).expect("read").expect("a root").parity, None);
    }

    #[test]
    fn the_table_is_dm_verity_s_with_the_parity_over_the_image_and_the_tree() {
        let table = root().table("/dev/vda2", "/dev/vda3");
        // The tree after the superblock's block; the parity at block 477,
        // after the 476 blocks of the tree, covering the image and the tree.
        assert_eq!(
            table,
            "1 /dev/vda2 /dev/vda3 4096 4096 60251 1 sha256 \
             3f0c7a0b5e6d4c3b2a1908f7e6d5c4b3a29180f7e6d5c4b3a29180f7e6d5c4b3 \
             0909090909090909090909090909090909090909090909090909090909090909 \
             8 use_fec_from_device /dev/vda3 fec_roots 2 fec_blocks 60727 fec_start 477"
        );
        let mut plain = root();
        plain.parity = None;
        assert!(plain.table("a", "b").ends_with("0909"));
    }

    #[test]
    fn each_request_is_a_device_mapper_header_with_its_name_and_its_body() {
        let created = create("root");
        assert_eq!(created.len(), HEADER);
        assert_eq!(&created[..4], &4u32.to_ne_bytes(), "version 4");
        assert_eq!(&created[28..32], &1u32.to_ne_bytes(), "read-only");
        assert_eq!(&created[48..53], b"root\0");
        let loaded = load("root", 64, "1 a b");
        assert_eq!(loaded.len() % 8, 0);
        assert_eq!(
            &loaded[12..16],
            &u32::try_from(loaded.len()).expect("small").to_ne_bytes()
        );
        assert_eq!(&loaded[20..24], &1u32.to_ne_bytes(), "one target");
        let target = &loaded[HEADER..];
        assert_eq!(
            &target[8..16],
            &64u64.to_ne_bytes(),
            "its length in sectors"
        );
        assert_eq!(&target[24..31], b"verity\0");
        assert_eq!(&target[40..46], b"1 a b\0");
        assert_eq!(
            &resume("root")[28..32],
            &0u32.to_ne_bytes(),
            "not suspended"
        );
    }

    #[test]
    fn the_slot_on_the_disk_the_machine_started_from_is_the_one_it_runs() {
        // An installation medium of the same build beside the disk: the
        // disk's, in whatever order the kernel lists them.
        assert_eq!(
            holding(vec![(false, "usb"), (true, "disk")], true),
            Holding::Found("disk")
        );
        assert_eq!(
            holding(vec![(true, "disk"), (false, "usb")], true),
            Holding::Found("disk")
        );
        // The medium alone, the disk not there yet, or never: not it.
        assert_eq!(holding(vec![(false, "usb")], true), Holding::Elsewhere);
        assert_eq!(holding(Vec::<(bool, &str)>::new(), true), Holding::Waiting);
        // Two copies of one image, both carrying the ESP the firmware
        // names: neither, whatever else is there.
        assert_eq!(
            holding(vec![(true, "disk"), (false, "other"), (true, "usb")], true),
            Holding::Twice
        );
        // Where the firmware names no disk: the one slot there is, and the
        // first of two -- each holds what the root hash verifies.
        assert_eq!(
            holding(vec![(false, "disk")], false),
            Holding::Found("disk")
        );
        assert_eq!(
            holding(vec![(false, "disk"), (false, "mirror")], false),
            Holding::Unnamed("disk")
        );
        assert_eq!(holding(Vec::<(bool, &str)>::new(), false), Holding::Waiting);
    }
}
