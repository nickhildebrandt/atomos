// SPDX-License-Identifier: Apache-2.0

//! The ESP's machine record as PID 1 reads it before the vault opens
//! (decision 0304 §3, REQ-BOOT-249): both copies of each ESP the kernel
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
//! one this TPM refuses. Such a disk pushes nothing of the machine's own
//! out: the sets of the ESP the machine started from are handed first and
//! never counted against the others' ([`hand`]), and no more ESPs, and no
//! more bytes of each and in all, are read than [`ESPS`] and [`BYTES`]
//! bound ([`read`]; the coordinator, 2026-12-31).

use std::fmt::Display;
use std::path::Path;

use atomos_fat::medium::Source;
use atomos_machine_record::chosen;
use atomos_machine_record::copy::{Checked, Parsed, Unread};
use atomos_machine_record::handed;
use atomos_machine_record::region::{MOST as ROOM, Region, Small};

/// The type of an ESP in a GPT entry, `C12A7328-F81F-11D2-BA4B-00A0C93EC93B`
/// as the entry holds it, its first three fields little-endian (UEFI 2.10,
/// §5.3.3).
pub const ESP_TYPE: [u8; 16] = [
    0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B,
];

/// The most ESPs whose record is read before the vault opens, the one the
/// machine started from among them: a boot set's three (decision 0003),
/// and room for as many disks again beside them.
pub const ESPS: usize = 6;

// Each ESP read gives a set of its own a place among those handed.
const _: () = assert!(ESPS <= handed::MOST);

/// The most bytes read of the ESPs' records in all: both rooms of each of
/// [`ESPS`], each read no further than the
/// [`atomos_machine_record::region::MOST`] bytes a copy holds.
pub const BYTES: u64 = ESPS as u64 * 2 * ROOM;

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

atomos_error::error! {
    /// Why a region yields no copy that counts before the vault opens.
    #[derive(Debug)]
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

/// What was read of the ESPs' records ([`read`]).
#[derive(Debug, Default)]
pub struct Read {
    /// The ESP the machine started from: its device's name and both its
    /// copies; none where it is not known, and each ESP that carries its
    /// GUID where several do -- a disk copied, or one forged to pass as
    /// it --, each taken as the machine's own and the doubling said.
    pub booted: Vec<(String, [Copy; 2])>,
    /// Every other ESP read, in the kernel's order.
    pub others: Vec<(String, [Copy; 2])>,
    /// How many ESPs past [`ESPS`] were not read.
    pub past: usize,
}

impl Read {
    /// Every ESP read, the one the machine started from first.
    fn esps(&self) -> impl Iterator<Item = &(String, [Copy; 2])> {
        self.booted.iter().chain(&self.others)
    }
}

/// The records of the ESPs `found`, each beside whether the machine
/// started from it, read by `reading`: those the machine started from --
/// each that carries its GUID -- before any other, then the others in
/// their order, [`ESPS`] in all -- those past it counted, not read. Each
/// ESP's two rooms are read no further than a copy holds ([`copies`]), so
/// that no more than [`BYTES`] are read in all.
pub fn read<D>(found: Vec<(bool, D)>, mut reading: impl FnMut(D) -> (String, [Copy; 2])) -> Read {
    let mut found = found;
    // Those the machine started from first, each group in its order.
    found.sort_by_key(|(started, _)| !*started);
    let mut read = Read {
        past: found.len().saturating_sub(ESPS),
        ..Read::default()
    };
    for (started, esp) in found.into_iter().take(ESPS) {
        if started {
            read.booted.push(reading(esp));
        } else {
            read.others.push(reading(esp));
        }
    }
    read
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

/// Every distinct set of the vault's files among `read` handed on below
/// `root`, [`handed::MOST`] at most, and what was found of every copy left
/// beside them: what a set holds, written whole, readable by root alone.
/// The sets of the ESP the machine started from come first, newest first,
/// and are never pushed out -- where several ESPs carry its GUID, each in
/// turn, its newest set first: each ESP's sets are its two copies' at most,
/// and the other ESPs' sets, newest first, take only the places the
/// machine's own leave -- a disk that brings sets of a higher generation
/// leaves the machine starting from its own. Nothing, and nothing written,
/// where the machine keeps no record: every room of every ESP empty, or
/// none fitting its ESP.
///
/// # Errors
///
/// What the file system said, where a directory or a file could not be
/// written.
pub fn hand(root: &Path, read: &Read) -> Result<Option<Handed>, std::io::Error> {
    if !kept(read) {
        return Ok(None);
    }
    // Each ESP of the booted one's GUID in turn, its newest set first, so
    // that ESPs forged to carry that GUID cannot crowd out the machine's
    // own: no more of them are read than sets are handed ([`ESPS`]).
    let own: Vec<Vec<_>> = read
        .booted
        .iter()
        .map(|esp| chosen::vaults(&checked([esp])))
        .collect();
    let mut vaults = Vec::new();
    for round in 0..own.iter().map(Vec::len).max().unwrap_or(0) {
        for vault in own.iter().filter_map(|sets| sets.get(round)) {
            if !vaults.contains(vault) {
                vaults.push(vault.clone());
            }
        }
    }
    for vault in chosen::vaults(&checked(&read.others)) {
        if !vaults.contains(&vault) {
            vaults.push(vault);
        }
    }
    let mut findings: Vec<String> = read
        .esps()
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
    if read.booted.len() > 1 {
        findings.push(format!(
            "{} ESPs carry the GUID of the one the machine started from, each read as its own: \
             a disk copied, or a trace of tampering",
            read.booted.len()
        ));
    }
    if read.past > 0 {
        findings.push(format!(
            "{} ESPs past the {ESPS} read are not read: no more are read before the vault \
             opens, nor more than {BYTES} bytes of them in all",
            read.past
        ));
    }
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

/// Every copy of `esps` whose checksum holds.
fn checked<'a>(esps: impl IntoIterator<Item = &'a (String, [Copy; 2])>) -> Vec<Checked> {
    esps.into_iter()
        .flat_map(|(_, copies)| copies.iter())
        .filter_map(|(_, copy)| copy.as_ref().ok().cloned())
        .collect()
}

/// Whether the machine keeps a record on any ESP of `read`: a copy there,
/// or a room whose bytes are not empty, or one that could not be read or
/// held to its checksum. A machine without a vault keeps none -- every room
/// empty, or none fitting its ESP -- and nothing is said of it: a record
/// without the vault's tag would be a way round the tag (the coordinator,
/// 2026-12-30).
fn kept(read: &Read) -> bool {
    read.esps()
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
    use std::cell::Cell;
    use std::os::unix::fs::PermissionsExt as _;

    use atomos_fat::medium::Source;
    use atomos_machine_record::copy::{Header, Message, Unread};
    use atomos_machine_record::entry::{Entry, File};
    use atomos_machine_record::handed;
    use atomos_machine_record::record::Record;
    use atomos_machine_record::region::{MOST as ROOM, Region};

    use super::{BYTES, ESP_TYPE, ESPS, Missing, Read, copies, esps, hand, read, unopened};

    /// A disk in memory, read by position.
    struct Disk(Vec<u8>);

    impl Source for Disk {
        fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
            self.0.load(bytes, at)
        }
    }

    /// A disk of `length` bytes that holds `head` from its first byte and
    /// noughts past it, counting the bytes asked of it.
    struct Counted {
        head: Vec<u8>,
        length: u64,
        asked: Cell<u64>,
    }

    impl Source for Counted {
        fn load(&self, bytes: &mut [u8], at: u64) -> Result<(), std::io::Error> {
            let end = at
                .checked_add(bytes.len() as u64)
                .filter(|end| *end <= self.length)
                .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::UnexpectedEof))?;
            self.asked.set(self.asked.get() + (end - at));
            for (byte, at) in bytes.iter_mut().zip(at..) {
                *byte = usize::try_from(at)
                    .ok()
                    .and_then(|at| self.head.get(at))
                    .copied()
                    .unwrap_or(0);
            }
            Ok(())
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

    /// The one ESP read, `/dev/vda1`, the machine started from, `copies`
    /// its copies.
    fn alone(copies: [super::Copy; 2]) -> Read {
        Read {
            booted: vec![("/dev/vda1".to_owned(), copies)],
            ..Read::default()
        }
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
        let read = Read {
            booted: vec![(
                "/dev/vda1".to_owned(),
                copies(&Disk(one), first, LENGTH as u64, hashing()),
            )],
            others: vec![(
                "/dev/vdb1".to_owned(),
                copies(&Disk(two), second, LENGTH as u64, hashing()),
            )],
            past: 0,
        };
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
        let read = Read {
            others: read,
            ..Read::default()
        };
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
        let handed = hand(root.path(), &alone(past))
            .expect("handed")
            .expect("a record kept, or a disk that does not say");
        assert_eq!(handed.sets, 0);
        assert_eq!(handed.findings.len(), 2);
        // A root that is a file: nothing can be written below it.
        let file = root.path().join("file");
        std::fs::write(&file, b"").expect("written");
        let unread = super::unopened(std::io::ErrorKind::NotFound.into());
        assert!(hand(&file, &alone(unread)).is_err());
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
        let read = Read {
            booted: vec![("/dev/vda1".to_owned(), empty)],
            others: vec![("/dev/vdb1".to_owned(), small)],
            past: 0,
        };
        let none = hand(root.path(), &read).expect("nothing to write");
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
        let said = hand(root.path(), &alone(spoiled))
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

    /// Verifies: REQ-BOOT-249. Technique: attack (a second disk of three
    /// ESPs whose six copies are six sets of a generation above the
    /// machine's own). Oracle: the coordinator's ruling of 2026-12-31 --
    /// the sets of the ESP the machine started from come first and are
    /// never pushed out by another disk's.
    #[test]
    fn a_disk_of_six_forged_newer_sets_leaves_the_machine_starting_from_its_own() {
        let own = [1; 16];
        let mut disk = vec![0; LENGTH];
        laid(&mut disk, own, Region::Reserved, 4, 0xA);
        let mut others = Vec::new();
        for (esp, seals) in [
            (0x21, [0x21, 0x22]),
            (0x22, [0x23, 0x24]),
            (0x23, [0x25, 0x26]),
        ] {
            let partition = [esp; 16];
            let mut forged = vec![0; LENGTH];
            for (region, seal) in Region::BOTH.into_iter().zip(seals) {
                laid(&mut forged, partition, region, 9, seal);
            }
            others.push((
                format!("/dev/sdb{}", esp - 0x20),
                copies(&Disk(forged), partition, LENGTH as u64, hashing()),
            ));
        }
        let read = Read {
            booted: vec![(
                "/dev/vda1".to_owned(),
                copies(&Disk(disk), own, LENGTH as u64, hashing()),
            )],
            others,
            past: 0,
        };
        let root = tempfile::tempdir().expect("a directory");
        let handed = hand(root.path(), &read)
            .expect("handed")
            .expect("a record kept");
        assert_eq!((handed.sets, handed.left), (handed::MOST, 1));
        let seal = |number: usize| {
            let set = root
                .path()
                .join(handed::set(number).trim_start_matches('/'));
            std::fs::read(set.join(handed::SEAL)).expect("a seal")
        };
        // The machine's own first: the one the unit that opens the vault
        // tries first.
        assert_eq!(seal(1), [0xA; 3]);
        // The other disk's after it, newest first in their order; its
        // sixth counted, not handed.
        for number in 2..=handed::MOST {
            let forged = 0x1F + u8::try_from(number).expect("small");
            assert_eq!(seal(number), [forged; 3]);
        }
    }

    /// Verifies: REQ-BOOT-248. Technique: attack (an ESP of four gibibytes
    /// whose copy A says a body of a gibibyte). Oracle: the coordinator's
    /// ruling of 2026-12-31 -- a record of a gigabyte is refused after the
    /// bound, not read, the bound named in the refusal.
    #[test]
    fn a_record_of_a_gibibyte_is_refused_after_the_bound_not_read() {
        let mut head = vec![0; LENGTH];
        laid(&mut head, [1; 16], Region::Reserved, 4, 0xA);
        let at = Region::Reserved.within(LENGTH as u64).expect("room").start;
        let at = usize::try_from(at).expect("small");
        // The body's length, bytes 49 to 53 of the head.
        head[at + 49..at + 53].copy_from_slice(&(1_u32 << 30).to_le_bytes());
        let disk = Counted {
            head,
            length: 4 << 30,
            asked: Cell::new(0),
        };
        let read = copies(&disk, [1; 16], 4 << 30, hashing());
        assert!(
            matches!(
                read[0].1,
                Err(Missing::Refused(Unread::Long {
                    length: 0x4000_0000
                }))
            ),
            "{:?}",
            read[0].1
        );
        // Each of the two rooms read no further than a copy holds.
        assert_eq!(disk.asked.get(), 2 * ROOM);
        let said = atomos_error::said(read[0].1.as_ref().map(|_| ()).expect_err("refused"));
        assert!(
            said.contains("the 3932160 bytes a copy holds at most"),
            "{said}"
        );
    }

    /// Verifies: REQ-BOOT-249. Technique: boundary (two ESPs past the most
    /// read, the one the machine started from last in the kernel's order).
    /// Oracle: the coordinator's ruling of 2026-12-31 -- the ESPs read and
    /// the bytes read of them in all are bounded, the bound named; and the
    /// ESP the machine started from is read first, whatever the order.
    #[test]
    fn esps_past_the_most_are_counted_not_read_the_machine_s_own_first() {
        let asked = Cell::new(0);
        let mut order = Vec::new();
        let found: Vec<(bool, u8)> = [2, 3, 4, 5, 6, 7, 8, 1]
            .into_iter()
            .map(|esp| (esp == 1, esp))
            .collect();
        assert_eq!(found.len(), ESPS + 2);
        let esps = read(found, |esp| {
            let mut head = Vec::new();
            if esp == 1 {
                head = vec![0; LENGTH];
                laid(&mut head, [1; 16], Region::Reserved, 4, 0xA);
            }
            let disk = Counted {
                head,
                length: LENGTH as u64,
                asked: Cell::new(0),
            };
            let read = copies(&disk, [esp; 16], LENGTH as u64, hashing());
            asked.set(asked.get() + disk.asked.get());
            order.push(esp);
            (format!("/dev/sd{esp}"), read)
        });
        assert_eq!(order, [1, 2, 3, 4, 5, 6]);
        assert_eq!(
            esps.booted
                .iter()
                .map(|(device, _)| device.as_str())
                .collect::<Vec<_>>(),
            ["/dev/sd1"]
        );
        assert_eq!((esps.others.len(), esps.past), (ESPS - 1, 2));
        assert_eq!(asked.get(), BYTES);
        let root = tempfile::tempdir().expect("a directory");
        let handed = hand(root.path(), &esps)
            .expect("handed")
            .expect("a record kept");
        assert_eq!(handed.sets, 1);
        assert!(
            handed.findings.contains(
                &"2 ESPs past the 6 read are not read: no more are read before the vault \
                  opens, nor more than 47185920 bytes of them in all"
                    .to_owned()
            ),
            "{:?}",
            handed.findings
        );
    }

    /// Verifies: REQ-BOOT-249. Technique: attack (three ESPs listed first
    /// that carry the GUID of the one the machine started from, six sets
    /// newer than its own in them, beside an ESP of another GUID). Oracle:
    /// the coordinator's ruling of 2026-12-31 -- each ESP of that GUID is
    /// taken as the machine's own, and the doubling said; and the
    /// machine's own set is still handed.
    #[test]
    fn an_esp_that_carries_the_machine_s_own_guid_is_read_as_its_own_and_said() {
        let own = [1; 16];
        let mut found = Vec::new();
        for (number, seals) in [(1, [0x31, 0x32]), (2, [0x33, 0x34]), (3, [0x35, 0x36])] {
            let mut cloned = vec![0; LENGTH];
            for (region, seal) in Region::BOTH.into_iter().zip(seals) {
                laid(&mut cloned, own, region, 9, seal);
            }
            found.push((true, (format!("/dev/sd{number}"), cloned)));
        }
        found.push((false, ("/dev/sdb1".to_owned(), vec![0; LENGTH])));
        let mut disk = vec![0; LENGTH];
        laid(&mut disk, own, Region::Reserved, 3, 0xB);
        found.push((true, ("/dev/vda1".to_owned(), disk)));
        let esps = read(found, |(device, bytes)| {
            let guid = if device == "/dev/sdb1" { [2; 16] } else { own };
            let copies = copies(&Disk(bytes), guid, LENGTH as u64, hashing());
            (device, copies)
        });
        let devices = |esps: &[(String, [super::Copy; 2])]| -> Vec<String> {
            esps.iter().map(|(device, _)| device.clone()).collect()
        };
        assert_eq!(
            devices(&esps.booted),
            ["/dev/sd1", "/dev/sd2", "/dev/sd3", "/dev/vda1"]
        );
        assert_eq!(devices(&esps.others), ["/dev/sdb1"]);
        let root = tempfile::tempdir().expect("a directory");
        let handed = hand(root.path(), &esps)
            .expect("handed")
            .expect("a record kept");
        assert_eq!((handed.sets, handed.left), (handed::MOST, 1));
        let seal = |number: usize| {
            let set = root
                .path()
                .join(handed::set(number).trim_start_matches('/'));
            std::fs::read(set.join(handed::SEAL)).expect("a seal")
        };
        // Each ESP's newest in turn: the machine's own fourth, handed.
        for (number, seal_of) in [
            (1, 0x31),
            (2, 0x33),
            (3, 0x35),
            (4, 0xB),
            (5, 0x32),
            (6, 0x34),
        ] {
            assert_eq!(seal(number), [seal_of; 3]);
        }
        assert!(
            handed.findings.contains(
                &"4 ESPs carry the GUID of the one the machine started from, each read as its \
                  own: a disk copied, or a trace of tampering"
                    .to_owned()
            ),
            "{:?}",
            handed.findings
        );
    }
}
