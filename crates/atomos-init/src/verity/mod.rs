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
//! [decision 0061]: ../../../../docs/decisions/0061-the-system-on-partitions-of-its-own.md

pub mod device;
pub mod identifier;

use atomos_image_names::{ROOT_HASH, parameter};
use atomos_journal::Priority;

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

/// The option of dm-verity's table that reads the parity from the verity
/// partition, which [`Root::table`] names in every table it writes.
const PARITY_OPTION: &str = "use_fec_from_device";

/// The settings of the kernel's own configuration that the table
/// [`Root::table`] writes needs, each with what it is for: settings no
/// module carries, so the build asks them of the kernel it installs
/// (`deliver::BUILT_IN`), as it asks [`MODULES`] of its module tree. The
/// parity's: forward error correction is a part of dm-verity, and one built
/// without it refuses a table that names the parity, so the machine
/// stops before its system is mounted (decision 0061).
pub const SETTINGS: &[(&str, &str)] = &[(
    "CONFIG_DM_VERITY_FEC",
    "read the system's slot, which dm-verity reads with its parity (forward error correction, \
     decision 0061)",
)];

/// The option of the command line that names the hash, as [`read`]
/// requires it: the one place [`HASH`] is written.
const HASH_OPTION: &str = "hash=sha256";

/// The hash of every block and of the tree, as the build's superblock and
/// command line name it (`atomos_image::verity`) and the kernel's crypto API
/// knows it.
pub const HASH: &str = HASH_OPTION.split_at("hash=".len()).1;

/// The names the kernel's crypto API asks a module implementing `hash` by,
/// where it has none registered (`crypto_larval_lookup` in `crypto/api.c`):
/// `crypto-<hash>`, which every implementation declares, and
/// `crypto-<hash>-all`, which one that needs a fallback declares instead --
/// the driver of VIA's hash engine, `padlock_sha`. What `atomos-init`
/// loads, through the aliases the initramfs carries, before dm-verity takes
/// its table: the kernel's generic SHA-256 is built in, so it never asks,
/// and dm-verity keeps the driver it found when its table was loaded for as
/// long as the root is mounted. Each module registers the implementations
/// the processor runs -- SHA-NI, AVX2, AVX, SSSE3 -- or refuses to load
/// where it runs none, and the kernel hands dm-verity the one of the
/// highest priority.
#[must_use]
pub fn implementations(hash: &str) -> [String; 2] {
    [format!("crypto-{hash}"), format!("crypto-{hash}-all")]
}

/// Every implementation of `hash` among the modules `aliases` names -- the
/// initramfs's `modules.alias`, read by the one reader of the kernel's
/// module files (`atomos-kernel-modules`) -- loaded by `load` before
/// dm-verity takes its table: each module named for a name the kernel's
/// crypto API asks one by ([`implementations`]), once, matched as `modprobe`
/// matches a name. And what `atomos-init` says of them, once a boot: the
/// modules loaded, the kernel handing dm-verity the best implementation
/// they register. One the kernel refuses with `ENODEV` -- written for
/// hardware the machine does not have: a processor without the
/// instructions it uses, or VIA's hash engine (`padlock_sha`) on every
/// processor but VIA's and Zhaoxin's -- is left unsaid. Any other refusal
/// makes the line a warning, and is no reason to stop: the kernel's generic
/// implementation is built in, and hashes where nothing better is there.
pub fn load_implementations(
    hash: &str,
    aliases: &atomos_kernel_modules::aliases::Aliases,
    mut load: impl FnMut(&str) -> Result<(), std::io::Error>,
) -> (Priority, String) {
    let absent = Some(atomos_syscall_process::Errno::NODEV.raw_os_error());
    let mut named = std::collections::BTreeSet::new();
    let (mut loaded, mut refused) = (Vec::new(), Vec::new());
    for name in implementations(hash) {
        for module in aliases.modules(&name) {
            if !named.insert(module.as_str()) {
                continue;
            }
            match load(module.as_str()) {
                Ok(()) => loaded.push(module.as_str()),
                Err(why) if why.raw_os_error() == absent => {}
                Err(why) => refused.push(format!("{module}: {why}")),
            }
        }
    }
    let loaded = if loaded.is_empty() {
        format!("no implementation of {hash} beside the kernel's own")
    } else {
        format!("the implementations of {hash} in {}", loaded.join(", "))
    };
    if refused.is_empty() {
        return (
            Priority::Info,
            format!("atomos-init: {loaded} loaded for dm-verity"),
        );
    }
    (
        Priority::Warning,
        format!(
            "atomos-init: {loaded} loaded for dm-verity, and the system is hashed by the best \
             the kernel has without what it refused: {}",
            refused.join("; ")
        ),
    )
}

/// The command line's word for the root's parameters, beside its hash
/// ([`atomos_image_names::ROOT_HASH`]).
const OPTIONS: &str = "systemd.verity_root_options";

/// The options atomos writes the same for every image
/// (`atomos_image::verity::Verity::cmdline`), each required as written:
/// format 1 without a superblock, SHA-256, blocks of 4096 bytes.
const FIXED: [&str; 5] = [
    "superblock=false",
    "format=1",
    HASH_OPTION,
    "data-block-size=4096",
    "hash-block-size=4096",
];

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
/// parameters. Made by [`read`] alone, so that each holds what the reader
/// holds it to: a digest and a salt of 64 hexadecimal digits, an image whose
/// sectors a `u64` counts, the tree at a whole block after the superblock,
/// and the parity at a whole block at or after the tree's beginning -- and the
/// table and the sectors made of it are numbers that never overflow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Root {
    hash: String,
    salt: String,
    data_blocks: u64,
    hash_offset: u64,
    parity: (u64, u8),
}

atomos_error::error! {
    /// A command line that names a verified root and says it wrong.
    #[derive(Debug, Clone, PartialEq, Eq)]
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
    let Some(named) = parameter(cmdline, ROOT_HASH) else {
        return Ok(None);
    };
    let digest = |text: &str, what| {
        (text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit()))
            .then(|| text.to_ascii_lowercase())
            .ok_or(Error::Value(what))
    };
    let options = parameter(cmdline, OPTIONS).ok_or(Error::Missing(OPTIONS))?;
    let mut root = Root {
        hash: digest(named, "the root hash")?,
        salt: String::new(),
        data_blocks: 0,
        hash_offset: 0,
        parity: (0, 0),
    };
    let (mut fec_offset, mut fec_roots) = (None, None);
    let mut fixed = [false; FIXED.len()];
    let number = |value: &str, what| value.parse::<u64>().map_err(|_| Error::Value(what));
    for option in options.split(',') {
        if let Some(at) = FIXED.iter().position(|written| *written == option) {
            fixed[at] = true;
            continue;
        }
        let (name, value) = option.split_once('=').unwrap_or((option, ""));
        match (name, value) {
            // As many as the table's 512-byte sectors can count.
            ("data-blocks", value) => {
                root.data_blocks = number(value, "data-blocks")?;
                if root.data_blocks.checked_mul(BLOCK / 512).is_none() {
                    return Err(Error::Value("data-blocks"));
                }
            }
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
    // Each of the options atomos always writes is said: where one is not,
    // veritytab(5)'s default would describe another layout (`superblock=`
    // is true by default), and a line atomos never writes is not read.
    if let Some((written, _)) = FIXED.iter().zip(fixed).find(|(_, said)| !said) {
        return Err(Error::Missing(written));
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
        // At or after the tree's beginning: the tree ends where the parity
        // begins, and an image of one block has a tree of none (its root
        // hash is that block's digest).
        (Some(offset), Some(roots))
            if offset.is_multiple_of(BLOCK) && offset >= root.hash_offset =>
        {
            (offset, roots)
        }
        (None, None) => return Err(Error::Missing("fec-offset and fec-roots")),
        _ => return Err(Error::Value("fec-offset and fec-roots")),
    };
    Ok(Some(root))
}

impl Root {
    /// The root hash, as lower-case hexadecimal.
    #[must_use]
    pub fn root_hash(&self) -> &str {
        &self.hash
    }

    /// The identifier the verified root's device is made with:
    /// [`identifier::PREFIX`] and the root hash its table is loaded with
    /// ([`Root::table`]) -- one value both are written from, so that what
    /// the kernel shows of the mapping is what dm-verity verifies against
    /// ([`identifier::read`]).
    #[must_use]
    pub fn identifier(&self) -> String {
        format!("{}{}", identifier::PREFIX, self.hash)
    }

    /// The salt, as lower-case hexadecimal.
    #[must_use]
    pub fn salt(&self) -> &str {
        &self.salt
    }

    /// How many blocks the image is.
    #[must_use]
    pub fn data_blocks(&self) -> u64 {
        self.data_blocks
    }

    /// Where the tree begins on its partition, in bytes.
    #[must_use]
    pub fn hash_offset(&self) -> u64 {
        self.hash_offset
    }

    /// The parity: its offset in bytes on the verity partition, and its
    /// roots.
    #[must_use]
    pub fn parity(&self) -> (u64, u8) {
        self.parity
    }

    /// Whether `digest` is the root hash: the SHA-256 of the salt and the
    /// top block ([`Root::top`]) of the verity partition it was read from,
    /// as a slot holding this system has it.
    #[must_use]
    pub fn tops(&self, digest: &[u8; 32]) -> bool {
        atomos_hexadecimal::encode(digest) == self.hash
    }

    /// What is hashed to tell this system's slot, read from the verity
    /// partition at `verity`: the salt, then its block at
    /// [`Root::hash_offset`] ([`Root::top`]) -- the one reader of a slot's
    /// top, for PID 1 finding the slot it starts and for atomos Setup
    /// finding the slot an installed machine marks good, each hashing it
    /// with its own SHA-256 to ask [`Root::tops`].
    ///
    /// # Errors
    ///
    /// The partition not opened, or shorter than its tree's offset and a
    /// block.
    pub fn top_of(&self, verity: &std::path::Path) -> Result<Vec<u8>, std::io::Error> {
        use std::os::unix::fs::FileExt as _;
        let mut top = vec![0u8; usize::try_from(BLOCK).unwrap_or(4096)];
        std::fs::File::open(verity)?.read_exact_at(&mut top, self.hash_offset)?;
        Ok(self.top(&top))
    }

    /// What is hashed to tell this system's slot: the salt, then `top`, the
    /// block at [`Root::hash_offset`] of a slot's verity partition.
    #[must_use]
    pub fn top(&self, top: &[u8]) -> Vec<u8> {
        let mut hashed = atomos_hexadecimal::decode::<Vec<u8>>(&self.salt).unwrap_or_default();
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
            "1 {data} {hash} {BLOCK} {BLOCK} {} {start} {HASH} {} {}",
            self.data_blocks, self.hash, self.salt
        );
        // The parity covers the image and the tree, which ends where it
        // begins.
        let (offset, roots) = self.parity;
        format!(
            "{line} 8 {PARITY_OPTION} {hash} fec_roots {roots} fec_blocks {} fec_start {}",
            self.data_blocks + (offset / BLOCK - start),
            offset / BLOCK
        )
    }
}

/// The slots `entries` of `size` bytes each hold, by the partition numbers
/// the kernel gives them: each a root partition and the verity partition
/// that begins where it ends -- as every disk atomos writes lays them out --
/// in the order they lie. A table of another system's has none, and an
/// entry whose last sector is before its first is no partition (the UEFI
/// Specification 2.11, 5.3.3), of a slot or any other.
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
        .filter(|(_, _, first, last)| first <= last)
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

/// Where `struct dm_ioctl` holds the device's name, `name[128]`.
const NAMED: usize = 48;

/// Where it holds the device's identifier, `uuid[129]`.
const IDENTIFIED: usize = 176;

/// The most of a name or an identifier written into the header: `name[128]`
/// holds 127 bytes before its nought (`uuid[129]` would hold 128, and the
/// identifier `atomos-init` writes is 78).
const LONGEST: usize = 127;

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
    written(&mut out, NAMED, name);
    out[HEADER..HEADER + body.len()].copy_from_slice(body);
    out
}

/// `text` into the header `out` at `at`, cut at [`LONGEST`] bytes: the
/// nought after it is the header's own.
fn written(out: &mut [u8], at: usize, text: &str) {
    let text = &text.as_bytes()[..text.len().min(LONGEST)];
    out[at..at + text.len()].copy_from_slice(text);
}

/// `DM_DEV_CREATE`'s request: a device of this name and this identifier,
/// read-only ([`Root::identifier`]).
#[must_use]
pub fn create(name: &str, identifier: &str) -> Vec<u8> {
    let mut out = request(name, READ_ONLY, 0, &[]);
    written(&mut out, IDENTIFIED, identifier);
    out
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

/// `DM_DEV_REMOVE`'s request: the device taken away.
#[must_use]
pub fn remove(name: &str) -> Vec<u8> {
    request(name, 0, 0, &[])
}

#[cfg(test)]
mod tests {
    use super::{
        Error, HASH, HEADER, Holding, Root, create, holding, identifier, implementations, load,
        load_implementations, read, resume, slots,
    };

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

    /// Verifies: REQ-BOOT-49, REQ-UPDATE-160. Technique: boundary. Oracle: specification.
    #[test]
    fn a_slot_s_top_is_read_at_its_tree_s_offset_behind_the_salt() {
        let root = root();
        let directory = tempfile::tempdir().expect("a directory");
        let verity = directory.path().join("verity");
        // A block before the tree, then the tree's top block.
        let mut partition = vec![0xaa_u8; 4096];
        partition.extend((0..4096_u32).map(|at| u8::try_from(at % 251).unwrap_or(0)));
        std::fs::write(&verity, &partition).expect("written");
        let top = root.top_of(&verity).expect("read");
        assert_eq!(top, root.top(&partition[4096..]));
        // One byte short of the block: no top.
        partition.pop();
        std::fs::write(&verity, &partition).expect("written");
        assert_eq!(
            root.top_of(&verity).expect_err("short").kind(),
            std::io::ErrorKind::UnexpectedEof
        );
        assert_eq!(
            root.top_of(&directory.path().join("none"))
                .expect_err("not there")
                .kind(),
            std::io::ErrorKind::NotFound
        );
    }

    #[test]
    fn a_root_hash_said_twice_is_verified_as_said_last() {
        // Requirement: the root is verified against the hash every other
        // program reads a line to name (`atomos_image_names::parameter`).
        // Technique: the hash said twice, each order. Oracle: the last.
        let first = "0".repeat(64);
        assert_eq!(
            read(&format!("roothash={first} {WRITTEN}")),
            Ok(Some(root()))
        );
        let last = read(&format!("{WRITTEN} roothash={first}"))
            .expect("read")
            .expect("a verified root");
        assert_eq!(last.root_hash(), first);
    }

    #[test]
    fn the_root_the_build_names_is_read_as_it_wrote_it() {
        let root = root();
        assert_eq!(
            root.root_hash(),
            "3f0c7a0b5e6d4c3b2a1908f7e6d5c4b3a29180f7e6d5c4b3a29180f7e6d5c4b3"
        );
        assert_eq!(root.data_blocks(), 60_251);
        assert_eq!(root.hash_offset(), 4096);
        assert_eq!(root.parity(), (1_953_792, 2));
        assert_eq!(root.sectors(), 60_251 * 8);
        // Its slot is told by the salt and the top block hashing to it.
        let top = root.top(b"the top block");
        assert_eq!(&top[..32], &[9; 32]);
        assert_eq!(&top[32..], b"the top block");
        let mut digest: [u8; 32] =
            atomos_hexadecimal::decode(root.root_hash()).expect("hexadecimal");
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

    /// The lines of Debian's 6.12 `modules.alias` for the modules that
    /// implement SHA-256 beside the generic one, built in, in part: SHA-NI,
    /// AVX2, AVX and SSSE3 in one, asked for by `crypto-sha256`; VIA's hash
    /// engine's, which needs a fallback, by `crypto-sha256-all` -- here by
    /// both -- and a disk's driver, which is none of them.
    fn debian_s_aliases() -> atomos_kernel_modules::aliases::Aliases {
        atomos_kernel_modules::aliases::read(
            "alias crypto-sha256-ni sha256_ssse3\n\
             alias crypto-sha256 sha256_ssse3\n\
             alias sha256 sha256_ssse3\n\
             alias cpu:type:x86,ven*fam*mod*:feature:*013D* sha256_ssse3\n\
             alias crypto-sha256 padlock_sha\n\
             alias crypto-sha256-all padlock_sha\n\
             alias cpu:type:x86,ven*fam*mod*:feature:*00AA* padlock_sha\n\
             alias virtio:d00000002v* virtio_blk\n",
        )
        .expect("modules.alias")
    }

    #[test]
    fn each_implementation_is_loaded_once_and_one_for_hardware_the_machine_lacks_is_unsaid() {
        // A processor with SSSE3 or better, not VIA's: `padlock_sha`
        // answers ENODEV, as its initialisation does there.
        let mut asked = Vec::new();
        let (priority, said) = load_implementations(HASH, &debian_s_aliases(), |module| {
            asked.push(module.to_owned());
            match module {
                "sha256_ssse3" => Ok(()),
                _ => Err(atomos_syscall_process::Errno::NODEV.into()),
            }
        });
        assert_eq!(asked, ["sha256_ssse3", "padlock_sha"]);
        assert_eq!(
            (priority, said.as_str()),
            (
                atomos_journal::Priority::Info,
                "atomos-init: the implementations of sha256 in sha256_ssse3 loaded for dm-verity"
            )
        );
    }

    #[test]
    fn a_refusal_for_another_reason_is_a_warning_and_the_rest_are_loaded_all_the_same() {
        let (priority, said) =
            load_implementations(HASH, &debian_s_aliases(), |module| match module {
                "sha256_ssse3" => Err(atomos_syscall_process::Errno::PERM.into()),
                _ => Ok(()),
            });
        assert_eq!(priority, atomos_journal::Priority::Warning);
        assert_eq!(
            said,
            format!(
                "atomos-init: the implementations of sha256 in padlock_sha loaded for dm-verity, \
                 and the system is hashed by the best the kernel has without what it refused: \
                 sha256_ssse3: {}",
                std::io::Error::from(atomos_syscall_process::Errno::PERM)
            )
        );
    }

    #[test]
    fn modules_that_implement_no_hash_leave_the_kernel_s_own_and_say_so() {
        // An initramfs that carries none, as the test kit's guests: the
        // kernel's generic implementation hashes.
        let disks = atomos_kernel_modules::aliases::read("alias virtio:d00000002v* virtio_blk\n")
            .expect("modules.alias");
        let (priority, said) =
            load_implementations(HASH, &disks, |module| panic!("{module} implements no hash"));
        assert_eq!(
            (priority, said.as_str()),
            (
                atomos_journal::Priority::Info,
                "atomos-init: no implementation of sha256 beside the kernel's own loaded for \
                 dm-verity"
            )
        );
    }

    #[test]
    fn the_hash_s_implementations_are_asked_for_by_the_names_the_crypto_api_requests() {
        // As `crypto_larval_lookup` asks for a module, and as Debian's
        // 6.12 declares them: `sha256_ssse3` by the first, VIA's
        // `padlock_sha` by the second.
        assert_eq!(
            implementations(HASH),
            ["crypto-sha256", "crypto-sha256-all"]
        );
    }

    #[test]
    fn an_entry_that_ends_before_it_begins_is_no_part_of_a_slot() {
        // Boundary (the UEFI Specification 2.11, 5.3.3: a partition from
        // its first sector to its last): one sector, first = last, is a
        // partition; first = last + 1 is none, whichever of the pair it is.
        let (root, verity) = (
            "4F68BCE3-E8CD-4DB1-96E7-FBCAF984B709",
            "2C7357ED-EBD2-46D9-AEC1-23D437EC2BF5",
        );
        let one = [entry(root, 100, 100, 128), entry(verity, 101, 101, 128)].concat();
        assert_eq!(slots(&one, 128), [(1, 2)], "a sector each");
        let reversed_root = [entry(root, 100, 99, 128), entry(verity, 100, 109, 128)].concat();
        assert_eq!(slots(&reversed_root, 128), []);
        let reversed_verity = [entry(root, 100, 109, 128), entry(verity, 110, 109, 128)].concat();
        assert_eq!(slots(&reversed_verity, 128), []);
        // The last sector a number counts: no successor, so no verity
        // partition after it, and no overflow looking for one.
        let last = [entry(root, 100, u64::MAX, 128), entry(verity, 0, 0, 128)].concat();
        assert_eq!(slots(&last, 128), []);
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
        // Each option atomos always writes is required: veritytab(5)'s
        // default for a missing one describes another layout.
        for fixed in super::FIXED {
            assert_eq!(
                read(&WRITTEN.replace(&format!("{fixed},"), "")),
                Err(Error::Missing(fixed)),
                "{fixed}"
            );
        }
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
        // Without parity at all: every image atomos builds has one.
        let plain = WRITTEN.replace(",fec-offset=1953792,fec-roots=2", "");
        assert_eq!(
            read(&plain),
            Err(Error::Missing("fec-offset and fec-roots"))
        );
    }

    /// Boundary values of the two numbers the table is computed from
    /// (decision 0061; dm-verity's table counts the image in 512-byte
    /// sectors as a `u64`, and its parity covers the image and the tree,
    /// which ends where the parity begins): the largest image a `u64` of
    /// sectors counts is read, one block more is not; a parity at the
    /// tree's beginning is refused, one block after it read.
    #[test]
    fn a_root_whose_table_could_not_be_counted_is_refused_at_its_bounds() {
        let most = u64::MAX / (super::BLOCK / 512);
        let with_blocks =
            |blocks: u64| WRITTEN.replace("data-blocks=60251", &format!("data-blocks={blocks}"));
        let largest = read(&with_blocks(most))
            .expect("read")
            .expect("a verified root");
        assert_eq!(largest.sectors(), most * 8);
        assert!(
            largest
                .table("d", "h")
                .contains(&format!(" {most} 1 sha256 "))
        );
        assert_eq!(
            read(&with_blocks(most + 1)),
            Err(Error::Value("data-blocks"))
        );
        assert_eq!(
            read(&with_blocks(u64::MAX)),
            Err(Error::Value("data-blocks"))
        );
        let parity_at =
            |offset: u64| WRITTEN.replace("fec-offset=1953792", &format!("fec-offset={offset}"));
        assert_eq!(
            read(&parity_at(0)),
            Err(Error::Value("fec-offset and fec-roots")),
            "a parity before the tree, at 4096"
        );
        // A parity at the tree's beginning: a tree of no block, as the
        // build writes for an image of one block (its root hash is that
        // block's digest).
        let none = read(&parity_at(4096))
            .expect("read")
            .expect("a verified root");
        assert!(
            none.table("d", "h")
                .ends_with("fec_blocks 60251 fec_start 1"),
            "a tree of no block: {}",
            none.table("d", "h")
        );
        let next = read(&parity_at(8192))
            .expect("read")
            .expect("a verified root");
        assert!(
            next.table("d", "h")
                .ends_with("fec_blocks 60252 fec_start 2"),
            "a tree of one block: {}",
            next.table("d", "h")
        );
    }

    /// The canonical words of `root`, in `veritytab(5)`'s spelling as
    /// [`read`] reads them: what a line that read as `root` says again.
    fn words_of(root: &Root) -> String {
        format!(
            "roothash={} systemd.verity_root_options=superblock=false,format=1,hash=sha256,\
             data-block-size=4096,hash-block-size=4096,data-blocks={},hash-offset={},salt={},\
             fec-offset={},fec-roots={}",
            root.root_hash(),
            root.data_blocks(),
            root.hash_offset(),
            root.salt(),
            root.parity().0,
            root.parity().1
        )
    }

    /// The parts a line naming a root is made of, each drawn from its
    /// partition's valid values most of the time and otherwise from the
    /// values at and past its bounds: the root hash and the salt, the
    /// image's blocks, the tree's offset, the parity's offset as blocks
    /// from the tree's (-1 to 3), its roots, the order the options are
    /// written in, and which one is left out, if any.
    #[derive(Debug, Clone)]
    struct Parts {
        hash: String,
        salt: String,
        data_blocks: u64,
        hash_offset: u64,
        parity_after: i8,
        roots: u16,
        order: Vec<usize>,
        left_out: Option<usize>,
    }

    /// How many options [`Parts::line`] writes.
    const OPTIONS_WRITTEN: usize = 11;

    impl Parts {
        fn fec_offset(&self) -> u64 {
            let blocks = u64::from(self.parity_after.unsigned_abs()) * super::BLOCK;
            if self.parity_after < 0 {
                self.hash_offset.saturating_sub(blocks)
            } else {
                self.hash_offset.saturating_add(blocks)
            }
        }

        /// The line, its options in [`Parts::order`] but the one left out.
        fn line(&self) -> String {
            let options = [
                "superblock=false".to_owned(),
                "format=1".to_owned(),
                "hash=sha256".to_owned(),
                "data-block-size=4096".to_owned(),
                "hash-block-size=4096".to_owned(),
                format!("data-blocks={}", self.data_blocks),
                format!("hash-offset={}", self.hash_offset),
                format!("salt={}", self.salt),
                format!("fec-offset={}", self.fec_offset()),
                format!("fec-roots={}", self.roots),
                // Written twice: the last of a name is the one read.
                format!("data-blocks={}", self.data_blocks),
            ];
            let written: Vec<&str> = self
                .order
                .iter()
                .filter(|&&at| Some(at) != self.left_out)
                .map(|&at| options[at].as_str())
                .collect();
            format!(
                "quiet roothash={} systemd.verity_root_options={} console=ttyS0",
                self.hash,
                written.join(",")
            )
        }

        /// What `veritytab(5)` and decision 0061 make of the parts, as
        /// [`read`] is to answer: whether they name a root it reads.
        fn names_a_root(&self) -> bool {
            let hexadecimal =
                |text: &str| text.len() == 64 && text.bytes().all(|byte| byte.is_ascii_hexdigit());
            let fec_offset = self.fec_offset();
            // One of the two data-blocks may be left out, as the other says
            // it; nothing else -- the fixed options are written by atomos
            // for every image, and veritytab(5)'s defaults differ.
            let kept = self.left_out.is_none_or(|at| at == 5 || at == 10);
            kept && hexadecimal(&self.hash)
                && hexadecimal(&self.salt)
                && (1..=u64::MAX / 8).contains(&self.data_blocks)
                && self.hash_offset > 0
                && self.hash_offset.is_multiple_of(super::BLOCK)
                && fec_offset >= self.hash_offset
                && fec_offset.is_multiple_of(super::BLOCK)
                && (2..=24).contains(&self.roots)
        }
    }

    fn some_parts() -> impl proptest::strategy::Strategy<Value = Parts> {
        use proptest::prelude::*;
        let digest = prop_oneof![
            4 => "[0-9a-f]{64}",
            1 => "[0-9A-F]{64}",
            1 => "[0-9a-fA-Fx]{62,66}",
        ];
        let blocks = prop_oneof![
            4 => 1u64..1_000_000,
            1 => Just(0u64),
            1 => Just(u64::MAX / 8),
            1 => Just(u64::MAX / 8 + 1),
            1 => Just(u64::MAX),
        ];
        let offset = prop_oneof![
            4 => (1u64..8).prop_map(|blocks| blocks * super::BLOCK),
            1 => Just(0u64),
            1 => Just(100u64),
            1 => Just(u64::MAX / super::BLOCK * super::BLOCK),
        ];
        let roots =
            prop_oneof![4 => 2u16..=24, 1 => Just(1u16), 1 => Just(25u16), 1 => Just(256u16)];
        let order = Just((0..OPTIONS_WRITTEN).collect::<Vec<_>>()).prop_shuffle();
        let left_out = prop_oneof![3 => Just(None), 1 => (0..OPTIONS_WRITTEN).prop_map(Some)];
        (
            digest.clone(),
            digest,
            blocks,
            offset,
            -1i8..=3,
            roots,
            order,
            left_out,
        )
            .prop_map(
                |(hash, salt, data_blocks, hash_offset, parity_after, roots, order, left_out)| {
                    Parts {
                        hash,
                        salt,
                        data_blocks,
                        hash_offset,
                        parity_after,
                        roots,
                        order,
                        left_out,
                    }
                },
            )
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Round trip with the writer (decision 0061): whatever image the
        /// build holds -- any digest, salt and sizes it can write -- the
        /// words `atomos_image::verity::Verity::cmdline` writes read back as
        /// that root among any other words, and its table's parity covers
        /// the image and the tree.
        #[test]
        fn the_words_the_build_writes_read_back_as_its_root(
            digest in proptest::array::uniform32(proptest::num::u8::ANY),
            salt in proptest::array::uniform32(proptest::num::u8::ANY),
            data_blocks in 1..=u64::MAX / 8,
            hash_blocks in 0..u64::MAX / 4096,
            before in "x[a-z.=]{0,12}",
            after in "x[a-z.=]{0,12}",
        ) {
            let written = atomos_image::verity::Verity {
                root: digest,
                salt,
                data_blocks,
                hash_blocks,
                parity_blocks: 0,
            };
            let line = format!("{before} {} {after}", written.cmdline());
            let root = read(&line)
                .map_err(|error| proptest::test_runner::TestCaseError::fail(atomos_error::said(&error)))?
                .ok_or_else(|| proptest::test_runner::TestCaseError::fail("no root"))?;
            proptest::prop_assert_eq!(root.root_hash(), written.root_hash());
            proptest::prop_assert_eq!(root.salt(), atomos_hexadecimal::encode(salt));
            proptest::prop_assert_eq!(root.data_blocks(), data_blocks);
            proptest::prop_assert_eq!(root.hash_offset(), written.hash_offset());
            proptest::prop_assert_eq!(
                root.parity(),
                (written.parity_offset(), u8::try_from(atomos_image::verity::ROOTS).unwrap_or(0))
            );
            let parity = format!(
                "fec_blocks {} fec_start {}",
                data_blocks + hash_blocks,
                written.parity_offset() / super::BLOCK
            );
            proptest::prop_assert!(root.table("d", "h").ends_with(&parity));
            // The identifier the device is made with names the root hash
            // the table is loaded with, as the kernel shows it.
            proptest::prop_assert_eq!(
                identifier::read(&format!("{}\n", root.identifier())),
                Ok(digest)
            );
            proptest::prop_assert!(root.table("d", "h").contains(&atomos_hexadecimal::encode(digest)));
        }

        /// Partitions of every part against `veritytab(5)` and decision
        /// 0061 as the oracle, combined at random: a line names a root
        /// exactly where every part is in its valid partition -- whatever
        /// the options' order, a name said twice and one of the two left out --
        /// and the root read is those parts, in lower case; its sectors and
        /// table are counted without an overflow, the parity covering the
        /// image and the tree, and its canonical words read as it again.
        /// Anything else is refused, never a panic (§7; PID 1).
        #[test]
        fn a_line_names_a_root_exactly_where_each_part_is_in_its_partition(parts in some_parts()) {
            let answer = read(&parts.line());
            proptest::prop_assert_eq!(matches!(answer, Ok(Some(_))), parts.names_a_root(), "{:?}", answer);
            if let Ok(Some(root)) = answer {
                proptest::prop_assert_eq!(root.root_hash(), parts.hash.to_ascii_lowercase());
                proptest::prop_assert_eq!(root.salt(), parts.salt.to_ascii_lowercase());
                proptest::prop_assert_eq!(root.data_blocks(), parts.data_blocks);
                proptest::prop_assert_eq!(root.hash_offset(), parts.hash_offset);
                proptest::prop_assert_eq!(root.parity(), (parts.fec_offset(), u8::try_from(parts.roots).unwrap_or(0)));
                proptest::prop_assert_eq!(
                    Some(root.sectors()),
                    root.data_blocks().checked_mul(super::BLOCK / 512)
                );
                let (offset, _) = root.parity();
                let covered = root.data_blocks() + (offset - root.hash_offset()) / super::BLOCK;
                let parity = format!("fec_blocks {covered} fec_start {}", offset / super::BLOCK);
                proptest::prop_assert!(root.table("d", "h").ends_with(&parity));
                proptest::prop_assert_eq!(read(&words_of(&root)), Ok(Some(root)));
            }
        }

        /// Totality (§7; PID 1 never panics): any text at all is a root, no
        /// root, or a refusal.
        #[test]
        fn any_text_is_read_without_a_panic(line in "\\PC*") {
            let _ = read(&line);
        }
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
    }

    #[test]
    fn each_request_is_a_device_mapper_header_with_its_name_and_its_body() {
        // `struct dm_ioctl` (include/uapi/linux/dm-ioctl.h): `name[128]` at
        // 48, `uuid[129]` at 176, each ended by a nought.
        let created = create("root", &root().identifier());
        assert_eq!(created.len(), HEADER);
        assert_eq!(&created[..4], &4u32.to_ne_bytes(), "version 4");
        assert_eq!(&created[28..32], &1u32.to_ne_bytes(), "read-only");
        assert_eq!(&created[48..53], b"root\0");
        let identifier =
            b"ATOMOS-VERITY-3f0c7a0b5e6d4c3b2a1908f7e6d5c4b3a29180f7e6d5c4b3a29180f7e6d5c4b3\0";
        assert_eq!(&created[176..176 + identifier.len()], identifier);
        // A name or an identifier longer than the header holds is cut,
        // the nought after it kept: never written over the next field.
        let long = "x".repeat(200);
        let created = create(&long, &long);
        assert_eq!(&created[48..175], &long.as_bytes()[..127]);
        assert_eq!(created[175], 0);
        assert_eq!(&created[176..303], &long.as_bytes()[..127]);
        assert_eq!(created[303..].iter().filter(|byte| **byte != 0).count(), 0);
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
