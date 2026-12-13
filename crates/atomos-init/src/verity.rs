// SPDX-License-Identifier: Apache-2.0

//! The system's root, read through dm-verity from its slot ([decision 0061]):
//! what the signed command line says of it, and what the kernel's
//! device-mapper is told -- each a pure function, so that what PID 1 hands
//! the kernel is tested without a machine.
//!
//! The command line carries the root hash and every parameter in the words
//! `systemd-veritysetup-generator(8)` and `veritytab(5)` use: `roothash=`,
//! `systemd.verity_root_data=PARTUUID=…`, `systemd.verity_root_hash=PARTUUID=…`
//! and `systemd.verity_root_options=` with the salt, the block counts and
//! where the tree and the parity lie. Nothing on the disk is believed: the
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
/// and dm-verity itself. A module built into the kernel is not there to
/// load, and is no error.
pub const MODULES: &[&str] = &["dm-mod", "dm-bufio", "reed_solomon", "dm-verity"];

/// The command line's words for the root.
const ROOT_HASH: &str = "roothash";
const DATA: &str = "systemd.verity_root_data";
const HASH: &str = "systemd.verity_root_hash";
const OPTIONS: &str = "systemd.verity_root_options";

/// How the root is read: the root hash, the two partitions by their GUIDs as
/// a table stores them, and the tree's and the parity's parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Root {
    /// The root hash, as hexadecimal.
    pub root_hash: String,
    /// The salt, as hexadecimal.
    pub salt: String,
    /// The system image's partition.
    pub data: [u8; 16],
    /// Its verity partition: the tree, and the parity after it.
    pub hash: [u8; 16],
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
    /// A partition named otherwise than by `PARTUUID=` and a GUID.
    #[error("{word}={value}: not PARTUUID= and a partition's GUID")]
    Partition {
        /// The word.
        word: &'static str,
        /// What it said.
        value: String,
    },
    /// An option atomos does not write, or one with a value it does not.
    #[error("{OPTIONS}: {0} is not an option atomos writes")]
    Option(String),
    /// A hash, a salt or a number that is not one.
    #[error("{0} is not what it should be")]
    Value(&'static str),
    /// A command line that names a verified root, and an initramfs that
    /// carries a system as well: never built so, and so never chosen between.
    #[error("the command line names a verified root, and the initramfs carries a system too")]
    Both,
    /// A command line that names no verified root, and an initramfs that
    /// carries no system.
    #[error("the initramfs carries no system, and the command line names no verified root")]
    Neither,
}

/// Where a machine's system comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum System {
    /// Its slot, every block read through dm-verity against the root hash on
    /// the signed command line (decision 0061).
    Verified(Root),
    /// The copy its initramfs carries, inside the signed UKI: a machine
    /// booted over the network, whose command line names no verified root
    /// (Q-404).
    Carried,
}

/// Where the system comes from, as the signed command line says: from its
/// slot where the line names a verified root, from the initramfs's copy where
/// it names none. What the initramfs holds never decides it -- a line that
/// names a root is read through dm-verity or not at all.
///
/// # Errors
///
/// [`Error`] for a line that names a root wrong, [`Error::Both`] where the
/// initramfs carries a system beside a line naming a root, and
/// [`Error::Neither`] where there is no system either way.
pub fn system(cmdline: &str, carried: bool) -> Result<System, Error> {
    match (read(cmdline)?, carried) {
        (Some(_), true) => Err(Error::Both),
        (Some(root), false) => Ok(System::Verified(root)),
        (None, true) => Ok(System::Carried),
        (None, false) => Err(Error::Neither),
    }
}

/// The verified root the command line names, or nothing for one that names
/// none -- an image whose system travels in its initramfs, a machine's booted
/// over the network (Q-404).
///
/// # Errors
///
/// [`Error`] for a line that names a root hash and says the rest wrong: a
/// machine never starts from a root it was told of only in part.
pub fn read(cmdline: &str) -> Result<Option<Root>, Error> {
    let mut words = std::collections::BTreeMap::new();
    for word in cmdline.split_ascii_whitespace() {
        if let Some((name, value)) = word.split_once('=')
            && [ROOT_HASH, DATA, HASH, OPTIONS].contains(&name)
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
    let partition = |word: &'static str| {
        let value = words.get(word).ok_or(Error::Missing(word))?;
        value
            .strip_prefix("PARTUUID=")
            .and_then(crate::esp::guid)
            .ok_or_else(|| Error::Partition {
                word,
                value: (*value).to_owned(),
            })
    };
    let (data, hash) = (partition(DATA)?, partition(HASH)?);
    let options = words.get(OPTIONS).ok_or(Error::Missing(OPTIONS))?;
    let mut root = Root {
        root_hash: digest(root_hash, "the root hash")?,
        salt: String::new(),
        data,
        hash,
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
            ("fec-device", value)
                if value.strip_prefix("PARTUUID=").and_then(crate::esp::guid) == Some(hash) => {}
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
    use super::{Error, HEADER, Root, create, load, read, resume};

    /// What a build of atomos writes, for an image of 60,251 blocks: the
    /// words of `atomos_image::verity::Verity::cmdline`.
    const WRITTEN: &str = "quiet roothash=3F0C7A0B5E6D4C3B2A1908F7E6D5C4B3A29180F7E6D5C4B3A29180F7E6D5C4B3 \
        systemd.verity_root_data=PARTUUID=3f0c7a0b-5e6d-4c3b-2a19-08f7e6d5c4b3 \
        systemd.verity_root_hash=PARTUUID=a29180f7-e6d5-c4b3-a291-80f7e6d5c4b3 \
        systemd.verity_root_options=superblock=false,format=1,hash=sha256,data-block-size=4096,\
hash-block-size=4096,data-blocks=60251,hash-offset=4096,\
salt=0909090909090909090909090909090909090909090909090909090909090909,\
fec-device=PARTUUID=a29180f7-e6d5-c4b3-a291-80f7e6d5c4b3,fec-offset=1953792,fec-roots=2 console=ttyS0";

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
        // The partitions as a table stores their GUIDs.
        assert_eq!(
            root.data,
            crate::esp::guid("3f0c7a0b-5e6d-4c3b-2a19-08f7e6d5c4b3").expect("a guid")
        );
        assert_eq!(root.sectors(), 60_251 * 8);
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
            read(&without("systemd.verity_root_data")),
            Err(Error::Missing("systemd.verity_root_data"))
        );
        assert_eq!(
            read(&without("systemd.verity_root_options")),
            Err(Error::Missing("systemd.verity_root_options"))
        );
        assert!(matches!(
            read(&WRITTEN.replace("root_data=PARTUUID=", "root_data=/dev/")),
            Err(Error::Partition { .. })
        ));
        for (from, to) in [
            ("hash=sha256", "hash=sha1"),
            ("format=1", "format=0"),
            ("superblock=false", "superblock=true"),
            (
                "fec-device=PARTUUID=a29180f7",
                "fec-device=PARTUUID=b29180f7",
            ),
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
        let plain = WRITTEN.replace(
            ",fec-device=PARTUUID=a29180f7-e6d5-c4b3-a291-80f7e6d5c4b3,fec-offset=1953792,fec-roots=2",
            "",
        );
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
}
