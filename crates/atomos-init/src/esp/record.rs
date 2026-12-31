// SPDX-License-Identifier: Apache-2.0

//! The ESP's machine record as PID 1 reads it before the vault opens
//! (decision 0304 §3, REQ-BOOT-249): both copies of every ESP the kernel
//! shows -- the one the machine started from first --, each held to its
//! checksum by the kernel's SHA-256, since PID 1 links no cryptography;
//! every distinct set of the vault's files among the copies that hold
//! handed on, newest first, to the unit that opens the vault, which tries
//! them until the TPM unseals one; and what was found of each copy left
//! beside them ([`atomos_machine_record::handed`]). No tag is checked here:
//! the TPM is the authority, and a forged newer copy keeps nothing shut.
//!
//! An ESP of another system's disk is read as one of the boot set: a copy
//! holds the unique GUID of the partition it was written on, so a copy of
//! another machine's names its own ESP and is that ESP's, and its seal is
//! one this TPM refuses.

use std::fmt::Display;
use std::path::Path;

use atomos_fat::medium::Source;
use atomos_machine_record::chosen;
use atomos_machine_record::copy::{Checked, Parsed, Unread};
use atomos_machine_record::handed;
use atomos_machine_record::region::{Region, Small};

/// The type of an ESP in a GPT entry, `C12A7328-F81F-11D2-BA4B-00A0C93EC93B`
/// as the entry holds it, its first three fields little-endian (UEFI 2.10,
/// §5.3.3).
pub const ESP_TYPE: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];

/// Every ESP among a GPT's `entries`, `size` bytes each: its number, from
/// one as the kernel counts, and its unique GUID.
#[must_use]
pub fn esps(entries: &[u8], size: u32) -> Vec<(u32, [u8; 16])> {
    // An entry too short to hold its unique GUID is no table's.
    let size = match usize::try_from(size) {
        Ok(size) if size >= 32 => size,
        _ => return Vec::new(),
    };
    entries
        .chunks_exact(size)
        .zip(1..)
        .filter(|(entry, _)| entry[..16] == ESP_TYPE)
        .map(|(entry, number)| {
            let mut guid = [0; 16];
            guid.copy_from_slice(&entry[16..32]);
            (number, guid)
        })
        .collect()
}

/// Why a region yields no copy that counts before the vault opens.
#[derive(Debug, thiserror::Error)]
pub enum Missing {
    /// The partition is too short to hold the record's rooms.
    #[error(transparent)]
    Small(#[from] Small),
    /// The region could not be read: what the disk said.
    #[error("it could not be read")]
    Unread(#[source] std::io::Error),
    /// The region holds no copy, or one that does not read.
    #[error(transparent)]
    Refused(#[from] Unread),
    /// The kernel took no SHA-256 of it: what it said.
    #[error("the kernel took no SHA-256 of it: {0}")]
    Unhashed(String),
}

/// What was read of one copy: its region, and the copy or why none.
pub type Copy = (Region, Result<Checked, Missing>);

/// Both copies of the ESP on `medium`, whose unique GUID is `partition`
/// and which is `length` bytes long, each held to its checksum by `sha256`.
pub fn copies<E: Display>(
    medium: &impl Source,
    partition: [u8; 16],
    length: u64,
    sha256: impl Fn(&[u8]) -> Result<[u8; 32], E>,
) -> [Copy; 2] {
    Region::BOTH.map(|region| (region, copy(medium, partition, length, region, &sha256)))
}

/// The copy in `region` of the ESP on `medium`.
fn copy<E: Display>(
    medium: &impl Source,
    partition: [u8; 16],
    length: u64,
    region: Region,
    sha256: impl Fn(&[u8]) -> Result<[u8; 32], E>,
) -> Result<Checked, Missing> {
    let range = region.within(length)?;
    // The room is a few mebibytes, within every bound; a length no
    // `usize` holds is none.
    let bytes = usize::try_from(range.end - range.start).unwrap_or(0);
    let mut room = vec![0; bytes];
    medium
        .load(&mut room, range.start)
        .map_err(Missing::Unread)?;
    let parsed = Parsed::read(&room, partition)?;
    let checksum = sha256(parsed.message()).map_err(|why| Missing::Unhashed(why.to_string()))?;
    Ok(parsed.checked(checksum)?)
}

/// Both copies of an ESP whose device could not be opened, or its length
/// not read, `why`: none, each as the disk said.
pub fn unopened(why: std::io::Error) -> [Copy; 2] {
    let [reserved, tail] = Region::BOTH;
    let again = std::io::Error::new(why.kind(), why.to_string());
    [
        (reserved, Err(Missing::Unread(why))),
        (tail, Err(Missing::Unread(again))),
    ]
}

/// What [`hand`] handed on.
#[derive(Debug, PartialEq, Eq)]
pub struct Handed {
    /// How many sets of the vault's files.
    pub sets: usize,
    /// How many there were among the copies, past those handed.
    pub left: usize,
    /// What was found, one line each, as [`handed::FINDINGS`] holds it.
    pub findings: Vec<String>,
}

/// Every distinct set of the vault's files among `read` -- each ESP its
/// device's name and its two copies, the one the machine started from
/// first -- handed on below `root`, newest first and [`handed::MOST`] at
/// most, and what was found of every copy left beside them: what a set
/// holds, written whole, readable by root alone. Nothing, and nothing
/// written, where the machine keeps no record: every room of every ESP
/// empty, or none fitting its ESP.
///
/// # Errors
///
/// What the file system said, where a directory or a file could not be
/// written.
pub fn hand(root: &Path, read: &[(String, [Copy; 2])]) -> Result<Option<Handed>, std::io::Error> {
    if !kept(read) {
        return Ok(None);
    }
    let counted: Vec<Checked> = read
        .iter()
        .flat_map(|(_, copies)| copies.iter())
        .filter_map(|(_, copy)| copy.as_ref().ok().cloned())
        .collect();
    let vaults = chosen::vaults(&counted);
    let mut findings: Vec<String> = read
        .iter()
        .flat_map(|(esp, copies)| {
            copies.iter().map(move |(region, copy)| match copy {
                Ok(copy) => format!(
                    "{esp} {region}: generation {}{}",
                    copy.header().generation,
                    if copy.record().vault().is_some() {
                        ", a set of the vault's files"
                    } else {
                        ""
                    }
                ),
                Err(why) => format!("{esp} {region}: none, as {}", atomos_error::said(why)),
            })
        })
        .collect();
    if vaults.len() > 1 {
        findings.push(format!(
            "{} distinct sets of the vault's files among the copies: a trace of tampering, or of \
             a write cut short",
            vaults.len()
        ));
    }
    let left = vaults.len().saturating_sub(handed::MOST);
    if left > 0 {
        findings.push(format!(
            "{left} sets past the {} handed on are not",
            handed::MOST
        ));
    }
    let under = |path: &str| root.join(path.trim_start_matches('/'));
    for (number, vault) in vaults.iter().take(handed::MOST).enumerate() {
        let set = under(&handed::set(number + 1));
        private_directory(&set)?;
        for (name, bytes) in handed::files(vault) {
            written(&set.join(name), bytes)?;
        }
    }
    let mut text = findings.join("\n");
    text.push('\n');
    let at = under(handed::FINDINGS);
    if let Some(directory) = at.parent() {
        private_directory(directory)?;
    }
    written(&at, text.as_bytes())?;
    Ok(Some(Handed {
        sets: vaults.len() - left,
        left,
        findings,
    }))
}

/// Whether the machine keeps a record on any ESP of `read`: a copy there,
/// or a room whose bytes are not empty, or one that could not be read or
/// held to its checksum. A machine without a vault keeps none -- every room
/// empty, or none fitting its ESP -- and nothing is said of it: a record
/// without the vault's tag would be a way round the tag (the coordinator,
/// 2026-12-30).
fn kept(read: &[(String, [Copy; 2])]) -> bool {
    read.iter()
        .flat_map(|(_, copies)| copies.iter())
        .any(|(_, copy)| {
            !matches!(
                copy,
                Err(Missing::Small(_)
                    | Missing::Refused(atomos_machine_record::copy::Unread::Absent))
            )
        })
}

/// `directory` and every one above it made, where none is, root's alone.
fn private_directory(directory: &Path) -> Result<(), std::io::Error> {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
}

/// `bytes` written into a new file at `path`, readable by root alone: on
/// `/run` before anything else starts, so that no file is there before.
fn written(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(bytes)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use atomos_fat::medium::Source;
    use atomos_machine_record::copy::{Header, Message, Unread};
    use atomos_machine_record::entry::{Entry, File};
    use atomos_machine_record::handed;
    use atomos_machine_record::record::Record;
    use atomos_machine_record::region::Region;

    use super::{ESP_TYPE, Missing, copies, esps, hand, unopened};

    /// A disk in memory, read by position.
    struct Disk(Vec<u8>);

    impl Source for Disk {
        fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
            self.0.load(bytes, at)
        }
    }

    /// The length of the ESPs here: the rooms and a mebibyte between.
    const LENGTH: usize = 9 << 20;

    /// The messages these tests hash, each beside its SHA-256 as
    /// `sha256sum` took it; `machine_id`'s test holds the kernel's SHA-256,
    /// which PID 1 hashes by, to every row.
    mod known {
        include!("known_digests.rs");
    }

    /// The SHA-256 of `bytes`, a message of [`known::KNOWN`]: its digest
    /// there, as `sha256sum` took it -- never one this crate computes.
    fn sha256(bytes: &[u8]) -> [u8; 32] {
        let (_, digest) = known::KNOWN
            .iter()
            .find(|(message, _)| known::bytes_of(message) == bytes)
            .unwrap_or_else(|| panic!("no digest is known of the message {bytes:02x?}"));
        known::bytes_of(digest).try_into().expect("32 bytes")
    }

    /// [`sha256`] as [`copies`] asks a hash: one that never fails.
    fn hashing() -> impl Fn(&[u8]) -> Result<[u8; 32], std::convert::Infallible> {
        |bytes| Ok(sha256(bytes))
    }

    /// A copy of a record holding the seal `seal`, of `generation`, for the
    /// ESP `partition`, laid into `disk` at `region`.
    fn laid(disk: &mut [u8], partition: [u8; 16], region: Region, generation: u64, seal: u8) {
        let mut record = Record::new();
        record
            .put(Entry::File(File::VaultSeal, vec![seal; 3]))
            .expect("bounded");
        record
            .put(Entry::File(File::VaultMaster, vec![seal; 2]))
            .expect("bounded");
        let header = Header {
            partition,
            generation,
            anchored: None,
        };
        let message = Message::of(&header, &record).expect("fits");
        let checksum = sha256(message.bytes());
        let bytes = message.sealed(checksum, [0; 32]);
        let range = region.within(LENGTH as u64).expect("room");
        let at = usize::try_from(range.start).expect("small");
        disk[at..at + bytes.len()].copy_from_slice(&bytes);
    }

    /// Verifies: REQ-BOOT-249. Technique: partition (an ESP, another
    /// partition, a second ESP; entries too short to hold a GUID). Oracle:
    /// specification (UEFI 2.10, §5.3.3: the ESP's type GUID).
    #[test]
    fn every_esp_of_a_table_is_found_by_its_type() {
        let mut entries = vec![0; 3 * 128];
        for (number, kind) in [(0, ESP_TYPE), (1, [7; 16]), (2, ESP_TYPE)] {
            entries[number * 128..number * 128 + 16].copy_from_slice(&kind);
            entries[number * 128 + 16..number * 128 + 32]
                .fill(u8::try_from(number).expect("small"));
        }
        assert_eq!(esps(&entries, 128), [(1, [0; 16]), (3, [2; 16])]);
        assert_eq!(esps(&entries, 16), []);
        // The GUID's text, as `esp::guid` reads it.
        assert_eq!(
            crate::esp::guid("C12A7328-F81F-11D2-BA4B-00A0C93EC93B"),
            Some(ESP_TYPE)
        );
    }

    /// Verifies: REQ-BOOT-249. Technique: partition (two ESPs: a set in
    /// each copy of the first, the second's copy A the first's newest set
    /// again and its copy B damaged). Oracle: specification (every distinct
    /// set of the copies whose checksum holds, newest first; what was found
    /// of each copy said).
    #[test]
    fn every_distinct_set_of_the_vault_is_handed_on_newest_first_root_s_alone() {
        let (first, second) = ([1; 16], [2; 16]);
        let mut one = vec![0; LENGTH];
        laid(&mut one, first, Region::Reserved, 4, 0xA);
        laid(&mut one, first, Region::Tail, 3, 0xB);
        let mut two = vec![0; LENGTH];
        laid(&mut two, second, Region::Reserved, 4, 0xA);
        laid(&mut two, second, Region::Tail, 2, 0xC);
        let tail = Region::Tail.within(LENGTH as u64).expect("room").start;
        two[usize::try_from(tail).expect("small") + 60] ^= 1;
        let read = [
            (
                "/dev/vda1".to_owned(),
                copies(&Disk(one), first, LENGTH as u64, hashing()),
            ),
            (
                "/dev/vdb1".to_owned(),
                copies(&Disk(two), second, LENGTH as u64, hashing()),
            ),
        ];
        let root = tempfile::tempdir().expect("a directory");
        let handed = hand(root.path(), &read)
            .expect("handed")
            .expect("a record kept");
        assert_eq!(handed.sets, 2);
        assert_eq!(handed.left, 0);
        assert_eq!(
            handed.findings,
            [
                "/dev/vda1 copy A: generation 4, a set of the vault's files",
                "/dev/vda1 copy B: generation 3, a set of the vault's files",
                "/dev/vdb1 copy A: generation 4, a set of the vault's files",
                "/dev/vdb1 copy B: none, as its checksum does not hold",
                "2 distinct sets of the vault's files among the copies: a trace of tampering, or \
                 of a write cut short",
            ]
        );
        let under = |path: &str| root.path().join(path.trim_start_matches('/'));
        for (number, seal) in [(1, 0xA), (2, 0xB)] {
            let set = under(&handed::set(number));
            assert_eq!(
                std::fs::read(set.join("vault.tpm")).expect("a seal"),
                [seal; 3]
            );
            assert_eq!(
                std::fs::read(set.join("master")).expect("a wrap"),
                [seal; 2]
            );
            assert!(!set.join("escrow").exists());
            let mode = std::fs::metadata(set.join("vault.tpm"))
                .expect("there")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            let mode = std::fs::metadata(&set).expect("there").permissions().mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        assert!(!under(&handed::set(3)).exists());
        let findings = std::fs::read_to_string(under(handed::FINDINGS)).expect("written");
        assert_eq!(findings, format!("{}\n", handed.findings.join("\n")));
        // Handed once: a second hand finds the files there, and refuses.
        assert!(hand(root.path(), &read).is_err());
    }

    /// Verifies: REQ-BOOT-249. Technique: boundary (one set past the most
    /// handed). Oracle: specification (the most handed, the rest counted).
    #[test]
    fn sets_past_the_most_are_counted_and_not_handed() {
        let mut read = Vec::new();
        for number in 0..=handed::MOST {
            let partition = [u8::try_from(number).expect("small"); 16];
            let mut disk = vec![0; LENGTH];
            laid(
                &mut disk,
                partition,
                Region::Reserved,
                u64::try_from(number).expect("small"),
                u8::try_from(number).expect("small"),
            );
            read.push((
                format!("/dev/vd{number}"),
                copies(&Disk(disk), partition, LENGTH as u64, hashing()),
            ));
        }
        let root = tempfile::tempdir().expect("a directory");
        let handed = hand(root.path(), &read)
            .expect("handed")
            .expect("a record kept");
        assert_eq!((handed.sets, handed.left), (handed::MOST, 1));
        assert_eq!(
            handed.findings.last().map(String::as_str),
            Some("1 sets past the 6 handed on are not")
        );
        // The newest first: the last ESP's, generation six.
        let newest = root
            .path()
            .join(handed::set(1).trim_start_matches('/'))
            .join("vault.tpm");
        assert_eq!(std::fs::read(newest).expect("a seal"), [6; 3]);
    }

    /// Verifies: REQ-BOOT-249. Technique: partition (each cause of no
    /// copy). Oracle: specification (each said, none a reason to stop).
    #[test]
    fn a_region_that_holds_no_copy_says_why() {
        let short = copies(&Disk(vec![0; 1 << 20]), [1; 16], 1 << 20, hashing());
        assert!(matches!(short[0].1, Err(Missing::Small(_))));
        let past = copies(&Disk(vec![0; 1 << 20]), [1; 16], LENGTH as u64, hashing());
        assert!(matches!(past[0].1, Err(Missing::Unread(_))));
        let empty = copies(&Disk(vec![0; LENGTH]), [1; 16], LENGTH as u64, hashing());
        assert!(matches!(empty[1].1, Err(Missing::Refused(Unread::Absent))));
        let mut disk = vec![0; LENGTH];
        laid(&mut disk, [1; 16], Region::Reserved, 1, 1);
        let unhashed = copies(&Disk(disk), [1; 16], LENGTH as u64, |_| {
            Err::<[u8; 32], _>("no sha256")
        });
        assert!(matches!(&unhashed[0].1, Err(Missing::Unhashed(why)) if why == "no sha256"));
        let unopened = unopened(std::io::ErrorKind::NotFound.into());
        assert!(
            unopened
                .iter()
                .all(|(_, copy)| matches!(copy, Err(Missing::Unread(why)) if why.kind() == std::io::ErrorKind::NotFound))
        );
        for (missing, said) in [
            (&short[0].1, "holds no machine record"),
            (&past[0].1, "could not be read"),
            (
                &unhashed[0].1,
                "the kernel took no SHA-256 of it: no sha256",
            ),
        ] {
            let said_now = atomos_error::said(missing.as_ref().map(|_| ()).expect_err("missing"));
            assert!(said_now.contains(said), "{said_now}");
        }
        // A disk that does not read: nothing to hand, the findings alone.
        let root = tempfile::tempdir().expect("a directory");
        let handed = hand(root.path(), &[("/dev/vda1".to_owned(), past)])
            .expect("handed")
            .expect("a record kept, or a disk that does not say");
        assert_eq!(handed.sets, 0);
        assert_eq!(handed.findings.len(), 2);
        // A root that is a file: nothing can be written below it.
        let file = root.path().join("file");
        std::fs::write(&file, b"").expect("written");
        let unread = super::unopened(std::io::ErrorKind::NotFound.into());
        assert!(hand(&file, &[("/dev/vda1".to_owned(), unread)]).is_err());
    }

    /// Verifies: REQ-BOOT-249. Technique: partition (a machine that keeps
    /// no record: every room empty, a room no ESP fits; against one copy
    /// that does not read). Oracle: the coordinator's ruling of 2026-12-30
    /// -- a machine without a vault keeps no record, and nothing is said
    /// of it, nor written.
    #[test]
    fn a_machine_that_keeps_no_record_is_said_nothing_of() {
        let empty = copies(&Disk(vec![0; LENGTH]), [1; 16], LENGTH as u64, hashing());
        let small = copies(&Disk(vec![0; 1 << 20]), [2; 16], 1 << 20, hashing());
        let root = tempfile::tempdir().expect("a directory");
        let none = hand(
            root.path(),
            &[
                ("/dev/vda1".to_owned(), empty),
                ("/dev/vdb1".to_owned(), small),
            ],
        )
        .expect("nothing to write");
        assert_eq!(none, None);
        assert_eq!(
            std::fs::read_dir(root.path()).expect("the root").count(),
            0,
            "nothing written"
        );
        // One room that holds the record's bytes and does not read: said.
        let mut disk = vec![0; LENGTH];
        laid(&mut disk, [1; 16], Region::Reserved, 1, 1);
        disk[usize::try_from(Region::Reserved.within(LENGTH as u64).expect("room").start)
            .expect("small")
            + 60] ^= 1;
        let spoiled = copies(&Disk(disk), [1; 16], LENGTH as u64, hashing());
        let said = hand(root.path(), &[("/dev/vda1".to_owned(), spoiled)])
            .expect("handed")
            .expect("a trace of a record is said");
        assert_eq!(said.sets, 0);
        assert_eq!(
            said.findings,
            [
                "/dev/vda1 copy A: none, as its checksum does not hold",
                "/dev/vda1 copy B: none, as it holds no machine record",
            ]
        );
    }
}
