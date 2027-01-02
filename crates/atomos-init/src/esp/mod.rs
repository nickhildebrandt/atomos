// SPDX-License-Identifier: Apache-2.0

//! The machine's ID, kept on the ESP it booted from (Q-130): everything PID 1
//! decides about it, without a syscall.
//!
//! The firmware loaded the UKI from a partition, and systemd-stub names it in
//! an EFI variable, `LoaderDevicePartUUID`, by the partition's GUID in the
//! GPT. There is no udev in the initramfs to say which disk that is, so PID 1
//! loads the drivers for whatever stores data on this machine -- the image's
//! own, matched by the aliases its kernel's modules declare -- reads each
//! disk's GPT itself, and finds the partition. The ID lives there in a file of
//! its own: read at every boot, made where there is none.
//!
//! The ID is no secret -- it is in the journal's own file names -- so a FAT
//! file costs nothing, and it is open on a machine whose pool is encrypted.
//!
//! The ESP is read and written in place by the one FAT implementation's
//! editor ([`atomos_fat::edit`], D-20261223-0355): what `atomos install
//! --beside` puts on another system's ESP, and what PID 1 repairs before
//! the volume is mounted -- one file under two names, which the kernel's
//! driver leaves when a power cut stops a rename (decision 0067). And the
//! ESP's machine record, read off every ESP before the vault opens and
//! handed on to the unit that opens it ([`record`], decision 0304 §3), and
//! the partition behind a mounted ESP, which the record's writer reaches
//! its rooms by ([`partition`](atomos_init_interface::partition)).

pub mod boot_count;
pub mod record;
pub mod trial;

use atomos_uefi_variables::Value;

/// Where the running machine finds the ESP it booted from, mounted once
/// in the initramfs, where its ID is read or made, and kept mounted: root's
/// alone, nothing on it to execute. What the
/// machine keeps of itself before a pool is imported is there, beside the
/// ID -- the GUID of each pool it created, `atomos-pools`' record (Q-370) --
/// and the UKIs an update writes and `systemd-bless-boot` marks good, at the
/// path the Boot Loader Specification names for the ESP (decision 0061).
pub const RUNNING_AT: &str = atomos_image_names::ESP;

/// The options the running machine's ESP is mounted with: its files root's
/// alone.
pub const RUNNING_OPTIONS: &str = "umask=0077";

/// Where on the ESP the ID is kept: beside the boot loader's directory, under
/// one of atomos's own, the one name the installer writes it by and this
/// reads it by (Q-130, V4). Spelt in capitals, an eight-and-three name, so
/// that atomos's one FAT spelling writes that name alone, no long name
/// beside an alias; FAT finds a name in whichever case. In [`DIRECTORY`],
/// spelt as it spells it.
pub const ID_FILE: &str = atomos_image_names::ESP_MACHINE_ID;

/// [`ID_FILE`]'s name in [`DIRECTORY`], as the running machine reaches it
/// through its kept place's handle.
pub const ID: &str = "MACHINE.ID";

/// Where on the ESP the GUID of each pool the machine created is kept,
/// beside its ID: `atomos-pools`' record (Q-370), a line `<pool> <guid>` for
/// each, written once its pool is created -- and so only by a machine that
/// ran, whose ID was kept before it (`atomos_pool_members::record`).
pub const POOLS_FILE: &str = "EFI/ATOMOS/pools.id";

/// [`POOLS_FILE`]'s name in [`DIRECTORY`], as it is read through its kept
/// place's handle.
pub const POOLS: &str = "pools.id";

/// The most of [`POOLS_FILE`] that is read to tell whether it names a pool:
/// a whole line is there once a newline is, and every line is shorter.
const POOLS_LONGEST: u64 = 4096;

/// Whether the ESP mounted at `at` records a pool the machine created: its
/// [`POOLS_FILE`] holds a whole line -- one a crash cut short is no record
/// (`atomos_pool_members::record::read`). A machine whose ESP does ran
/// before, so an ID it lacks there is lost, never a first start's to make
/// (the owner's D-20261225-0413-3).
///
/// # Errors
///
/// What the system said where the file is there and could not be read.
pub fn names_a_pool(at: &std::path::Path) -> Result<bool, std::io::Error> {
    use std::io::Read as _;
    let mut text = Vec::new();
    let kept = atomos_syscall_process::kept::Directory::on_esp(at);
    match kept.and_then(|kept| kept.open(std::ffi::OsStr::new(POOLS))) {
        Ok(file) => {
            file.take(POOLS_LONGEST).read_to_end(&mut text)?;
            Ok(text.contains(&b'\n'))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// atomos's own directory on the ESP, which [`ID_FILE`] is in: what the
/// machine keeps of itself before a pool is imported -- its ID, the GUID of
/// each pool it created, the versions an update does not try again. A kept
/// place, reached through its one handle
/// ([`atomos_syscall_process::kept::Directory::on_esp`]), whose table holds
/// it ([`atomos_syscall_process::kept::ESP`], the same spelling).
///
/// The one spelling of it, as atomos's FAT writer lays it -- an
/// eight-and-three name in capitals, no long name -- and as every path to
/// it through the kernel's mount and every unit names it. The kernel's FAT
/// driver finds the directory in any case, but names it, in
/// the kernel's mount table too, as the first lookup spelt it: PID 1's, by
/// [`ID_FILE`]. systemd compares a unit's `ReadWritePaths=` with that name
/// byte for byte as it makes the rest of the unit's namespace read-only
/// (`ProtectSystem=strict`), so a place spelt otherwise is left read-only
/// and every write there fails with `EROFS` ([`spelt_otherwise`]).
pub const DIRECTORY: &str = atomos_image_names::ESP_DIRECTORY;

/// [`DIRECTORY`] where the running machine finds it, misnamed by the
/// kernel: one of the mount `points` -- a process's, as the kernel's
/// mount table names them (`atomos_mounts::table`) -- at or below it,
/// named in another case, the kernel having looked the directory up by
/// another spelling first, or again after it let go of PID 1's. Nothing
/// where every mount there is named as [`DIRECTORY`] spells it, or none is
/// there. What a writer there says when it is refused as on a read-only
/// file system: the cause, which nothing on the machine mends -- an
/// installation lays the directory anew.
#[must_use]
pub fn spelt_otherwise<'a>(
    points: impl IntoIterator<Item = &'a std::path::Path>,
) -> Option<Misspelt> {
    let owned = format!("{RUNNING_AT}/{DIRECTORY}");
    points.into_iter().find_map(|point| {
        let point = point.to_str()?;
        let named = point.get(..owned.len())?;
        let below = point.get(owned.len()..)?;
        let at_or_below = below.is_empty() || below.starts_with('/');
        (at_or_below && named != owned && named.eq_ignore_ascii_case(&owned)).then(|| Misspelt {
            named: named.to_owned(),
        })
    })
}

/// The first path in `text` -- a unit, a profile, a program's words --
/// that names [`DIRECTORY`] where the running machine finds it in another
/// case than its one spelling: nothing where every such path spells it so.
/// What every unit atomos writes is held to (the modules' goldens, and the
/// build's audit of the finished image), so that no place is written by
/// hand that systemd would leave read-only ([`DIRECTORY`]).
#[must_use]
pub fn named_otherwise(text: &str) -> Option<String> {
    let owned = format!("{RUNNING_AT}/{DIRECTORY}");
    let folded = text.to_ascii_lowercase();
    folded
        .match_indices(&owned.to_ascii_lowercase())
        .find_map(|(at, _)| {
            let named = text.get(at..at + owned.len())?;
            // A whole name: what follows is no part of it.
            let whole = text
                .as_bytes()
                .get(at + owned.len())
                .is_none_or(|next| !(next.is_ascii_alphanumeric() || b"._-~".contains(next)));
            (whole && named != owned).then(|| named.to_owned())
        })
}

/// [`DIRECTORY`] named otherwise by the kernel ([`spelt_otherwise`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "the kernel names atomos's directory on the ESP {named}, and every unit {esp}/{directory}, \
     which systemd compares with it byte for byte, so it left the directory read-only for the \
     unit: the directory was looked up by the disk's other spelling before PID 1 or after the \
     kernel let go of PID 1's lookup. Nothing on the machine mends it: an installation lays the \
     directory anew, as {directory}",
    esp = RUNNING_AT,
    directory = DIRECTORY
)]
pub struct Misspelt {
    /// The directory, as the kernel names it.
    pub named: String,
}

/// What the name of a file the running machine writes into the ESP's
/// [`STAGED_IN`] -- [`DIRECTORY`] or [`ENTRIES`] -- begins with until it
/// takes its own: the one replacement's name of its own (CONTRIBUTING.md
/// §5d rule 52), which a FAT volume, without unnamed files, always writes
/// under -- a name atomos's own FAT writer writes too, no dot before it. A
/// rename that a cut power stopped leaves it
/// on the clusters of the name it was given, so it is never taken away
/// through the kernel's driver, which would give those clusters back while
/// the other name still holds them (decision 0067): PID 1 forgets every
/// name of this form before the volume is mounted, its clusters kept where
/// another name holds them, given back where none does.
pub const STAGING_PREFIX: &str = atomos_syscall_process::kept::ESP_STAGING;

/// Where on the ESP the running machine writes by the one replacement
/// under [`STAGING_PREFIX`], each with whether the directories beneath it
/// are written too: atomos's own [`DIRECTORY`] -- the velocity brake's
/// ledger's tree beneath it -- and systemd-boot's [`ENTRIES`], where an
/// update writes a version's entries and the hardware harness a trial
/// entry. PID 1 forgets every name of that form in each before the volume
/// is mounted.
pub const STAGED_IN: &[(&str, bool)] = &[(DIRECTORY, true), (ENTRIES, false)];

/// The deepest a directory beneath one of [`STAGED_IN`] is looked into:
/// below the brake's ledger's deepest tile (`brake/tile/<level>/x<..>/..`,
/// C2SP's tlog-tiles), and a bound on a volume whose directories, damaged,
/// name one above them.
pub const STAGED_DEPTH: usize = 16;

/// Whether `name`, in one of [`STAGED_IN`] -- [`DIRECTORY`] or
/// [`ENTRIES`] -- is a file the running machine was writing when it
/// stopped: one of [`STAGING_PREFIX`]'s form, matched as FAT matches names,
/// in any case.
#[must_use]
pub fn staged(name: &str) -> bool {
    name.get(..STAGING_PREFIX.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(STAGING_PREFIX))
}

/// Whether `name`, in [`ENTRIES`], is a file an entry's write left under a
/// name of its own: one [`staged`] says, or the alias FAT gives one -- no
/// extension, FAT's `~<number>` at its end, `ATOMOS~1` or `AT3F2A~1` -- all
/// such a file is named where a cut power lost the pieces of its long name.
/// Every entry is a `.conf`, whose alias keeps its extension
/// (`ATOMOS~1.CON`), so no entry is named so.
#[must_use]
pub fn staged_in_entries(name: &str) -> bool {
    staged(name)
        || (!name.contains('.')
            && name.rsplit_once('~').is_some_and(|(_, number)| {
                !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
            }))
}

/// The most of [`ID_FILE`] that is read: a machine ID's 32 characters and
/// its newline, as [`machine_id`] takes one. A larger file is no machine ID,
/// and nothing of it is read -- on another volume it may say any size.
pub const ID_LONGEST: u32 = 33;

/// The drivers that read the ESP once its disk is there: FAT, its long names,
/// and the two character sets Debian's kernel mounts it with by default.
pub const FAT_MODULES: &[&str] = &["nls_cp437", "nls_ascii", "fat", "vfat"];

/// The driver that shows EFI variables as files, which Debian builds as a
/// module.
pub const EFIVARS_MODULE: &str = "efivarfs";

/// The partition GUID `variable` holds -- `LoaderDevicePartUUID`, its GUID
/// as systemd's text ([`Value::text`]) -- in the order a GPT stores it; or
/// nothing for a variable that is not one.
#[must_use]
pub fn partition_guid(variable: &Value) -> Option<[u8; 16]> {
    guid(&variable.text()?)
}

/// A GUID written as text, `C12A7328-F81F-11D2-BA4B-00A0C93EC93B` in either
/// case, in the order a GPT stores it: the first three groups little-endian,
/// the last two as written.
#[must_use]
pub fn guid(text: &str) -> Option<[u8; 16]> {
    let groups: Vec<&str> = text.trim().split('-').collect();
    let [time_low, time_mid, time_high, sequence, node] = groups[..] else {
        return None;
    };
    let lengths = [time_low, time_mid, time_high, sequence, node].map(str::len);
    if lengths != [8, 4, 4, 4, 12] {
        return None;
    }
    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&u32::from_str_radix(time_low, 16).ok()?.to_le_bytes());
    out[4..6].copy_from_slice(&u16::from_str_radix(time_mid, 16).ok()?.to_le_bytes());
    out[6..8].copy_from_slice(&u16::from_str_radix(time_high, 16).ok()?.to_le_bytes());
    let tail = format!("{sequence}{node}");
    for (index, byte) in out[8..].iter_mut().enumerate() {
        *byte = u8::from_str_radix(tail.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// The number of the partition whose unique GUID is `wanted`, counted from
/// one as the kernel counts them, among `entries` of `size` bytes each --
/// none where an entry of that size cannot hold its unique GUID.
#[must_use]
pub fn partition_number(entries: &[u8], size: u32, wanted: [u8; 16]) -> Option<u32> {
    // An entry too short to hold its unique GUID is no table's.
    let size = usize::try_from(size).ok().filter(|size| *size >= 32)?;
    entries
        .chunks_exact(size)
        .position(|entry| entry.get(16..32) == Some(&wanted[..]))
        .and_then(|index| u32::try_from(index + 1).ok())
}

/// The partitions carrying the GUID the firmware names
/// (`LoaderDevicePartUUID`) on a machine's disks, each as `P` -- its
/// device, or its disk and number -- and the one of them the running
/// machine uses as its ESP ([`carried`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Carried<P> {
    /// The ESP the machine runs with; nothing where no carrier is the
    /// machine's.
    pub own: Option<P>,
    /// Every other partition carrying the GUID, in the order its disk was
    /// given: on another disk -- a copy of the disk, or one made to pass for
    /// it, the GUID being no secret -- and never mounted, read or written.
    pub others: Vec<P>,
}

/// Of `carriers` -- each partition carrying the GUID the firmware names,
/// with its disk, in whatever order the kernel lists the disks -- which is
/// the machine's ESP: the one on `started`, the disk of the slot whose root
/// hash was verified at this start (decision 0067, amended 2026-12-31),
/// whatever another disk carries and wherever the kernel lists it. A USB
/// stick (`sdb`) or an SD card (`mmcblk0`) lists before a SATA or USB disk
/// (`sda`) or a virtual one (`vda`), by the hash of the names, so the first
/// carrier listed is no answer.
pub fn carried<D: PartialEq, P>(
    started: &D,
    carriers: impl IntoIterator<Item = (D, P)>,
) -> Carried<P> {
    let mut carriers: Vec<(D, P)> = carriers.into_iter().collect();
    let own = carriers
        .iter()
        .position(|(disk, _)| disk == started)
        .map(|at| carriers.remove(at).1);
    Carried {
        own,
        others: carriers.into_iter().map(|(_, carrier)| carrier).collect(),
    }
}

/// The partitions carrying the GUID the firmware names, each as `P`, where
/// a look found two slots the root hash verifies on disks carrying it
/// ([`Seen::Twice`]), told apart by [`two_slots`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwoSlots<P> {
    /// The carriers on the disks holding those slots: two copies of one
    /// image, or one disk with the image in both its slots.
    pub slots: Vec<P>,
    /// Every other carrier, on a disk holding neither slot -- a stick made
    /// to pass for the disk, the GUID being no secret: no cause of the two
    /// slots, and never read.
    pub others: Vec<P>,
}

/// Of `carriers` -- each partition carrying the GUID the firmware names,
/// with its disk -- those on `slots`, the disks of the slots the root hash
/// verifies, apart from the others, each in the order given: a carrier
/// whose disk holds neither slot is never named as one of the slots'.
#[must_use]
pub fn two_slots<D: PartialEq, P>(
    slots: &[D],
    carriers: impl IntoIterator<Item = (D, P)>,
) -> TwoSlots<P> {
    let (on_the_slots, others): (Vec<_>, Vec<_>) = carriers
        .into_iter()
        .partition(|(disk, _)| slots.contains(disk));
    TwoSlots {
        slots: on_the_slots
            .into_iter()
            .map(|(_, carrier)| carrier)
            .collect(),
        others: others.into_iter().map(|(_, carrier)| carrier).collect(),
    }
}

/// What one look of the search for the system's slot saw of `carriers` --
/// each partition carrying the GUID the firmware names, with its disk, in
/// the order the look read them. Where the look found two slots the root
/// hash verifies on disks carrying the GUID (`twice`; `slots`, their
/// disks), every disk it read showed itself and which the machine started
/// from is not known: the carriers on the slots' disks apart from any other
/// ([`Seen::Twice`], told apart by [`two_slots`]). Else every carrier it
/// read, a disk still to show itself perhaps carrying the GUID too
/// ([`Seen::Looking`]).
#[must_use]
pub fn looked<D: PartialEq + Clone, P: Clone>(
    twice: bool,
    slots: &[D],
    carriers: &[(D, P)],
) -> Seen<P> {
    if twice {
        Seen::Twice(two_slots(slots, carriers.iter().cloned()))
    } else {
        Seen::Looking(
            carriers
                .iter()
                .map(|(_, carrier)| carrier.clone())
                .collect(),
        )
    }
}

/// What the search for the system's slot saw, by the time a start stopped,
/// of the partitions carrying the GUID the firmware names, each as `P`:
/// what the trial of a start that failed reads the ESP's names by
/// ([`Seen::for_the_trial`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Seen<P> {
    /// The start stopped before any disk was looked at.
    #[default]
    Unlooked,
    /// The search stopped before its patience was spent: the carriers its
    /// last look showed. A disk still to show itself could carry the GUID
    /// too.
    Looking(Vec<P>),
    /// The patience was spent and no slot verified: the carriers every disk
    /// that showed itself by then carries.
    Spent(Vec<P>),
    /// Two slots the root hash verifies were found on disks carrying the
    /// GUID -- two copies of one image, or one image in both its slots --
    /// and neither was taken for the machine's: the carriers that look
    /// showed, those on the slots' disks apart from the others.
    Twice(TwoSlots<P>),
    /// A slot was verified: the carriers as [`carried`] tells them apart.
    Verified(Carried<P>),
}

/// Why the trial of a start that failed reads no ESP ([`Seen::for_the_trial`]).
#[derive(Debug, PartialEq, Eq)]
pub enum Unread<'seen, P> {
    /// The start stopped before any disk was looked at.
    Unlooked,
    /// The search for the slot stopped before its patience was spent, so
    /// which disk the machine started from is not known: the carriers it
    /// had seen, none read.
    Looking(&'seen [P]),
    /// No disk showed a carrier within the patience.
    NoneShown,
    /// More than one disk carries the GUID and no slot was verified to tell
    /// which the machine started from: none of them is read.
    Several(&'seen [P]),
    /// The disk of the verified slot carries no partition with the GUID:
    /// the carriers on other disks, none read.
    NotOnTheStartedDisk(&'seen [P]),
    /// Two slots the root hash verifies lie on disks carrying the GUID, and
    /// neither was taken for the machine's: the search stopped there, before
    /// its patience was spent, so none is read -- the carriers it saw, those
    /// on the slots' disks apart from the others.
    Twice(&'seen TwoSlots<P>),
}

impl<P> Seen<P> {
    /// The ESP whose names the trial of a start that failed reads: the one
    /// on the disk of the slot verified at this start, or -- none verified
    /// once the patience was spent, every disk there by then -- the one
    /// carrier where a single disk carries the GUID. Never one seen before
    /// the patience was spent -- where a disk still to show itself could
    /// carry the GUID too, or where the search stopped at two slots the
    /// root hash verifies -- nor one of two: a GUID found on a disk is no
    /// answer to which disk the machine started from (decision 0067,
    /// amended 2026-12-31).
    ///
    /// # Errors
    ///
    /// Why none is read, with the carriers left unread.
    pub fn for_the_trial(&self) -> Result<&P, Unread<'_, P>> {
        match self {
            Self::Unlooked => Err(Unread::Unlooked),
            Self::Looking(carriers) => Err(Unread::Looking(carriers)),
            Self::Twice(held) => Err(Unread::Twice(held)),
            Self::Spent(carriers) => match carriers.as_slice() {
                [] => Err(Unread::NoneShown),
                [alone] => Ok(alone),
                several => Err(Unread::Several(several)),
            },
            Self::Verified(Carried { own, others }) => {
                own.as_ref().ok_or(Unread::NotOnTheStartedDisk(others))
            }
        }
    }
}

/// A machine ID as `machine-id(5)` writes one -- 32 lowercase hexadecimal
/// characters and a newline -- read out of what the ESP holds, or nothing for
/// a file that is not one. All noughts is not an ID.
#[must_use]
pub fn machine_id(content: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(content).ok()?;
    let id = text.strip_suffix('\n').unwrap_or(text);
    let valid = id.len() == 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        && id.bytes().any(|byte| byte != b'0');
    valid.then(|| id.to_owned())
}

/// A new machine ID out of sixteen random bytes, as systemd makes one: a
/// version 4, variant 1 UUID, written without its dashes.
#[must_use]
pub fn fresh_machine_id(mut random: [u8; 16]) -> String {
    random[6] = (random[6] & 0x0F) | 0x40;
    random[8] = (random[8] & 0x3F) | 0x80;
    // In lower case, as `machine-id(5)` writes one.
    atomos_hexadecimal::encode(random)
}

/// Whether a device, by its modalias, is one the ESP can be behind: what
/// stores data, and what such a thing hangs off.
///
/// By class rather than by driver, so that a controller nobody listed is
/// still found: on PCI a mass-storage controller (class `01`), a USB
/// controller (`0c03`) and an SD host (`0805`); a virtio block or SCSI
/// device; a USB interface of the mass-storage class (`08`); a SCSI disk; an
/// MMC card. Nothing else is loaded before the root is entered -- a graphics
/// card's driver wants firmware the initramfs does not have.
#[must_use]
pub fn holds_storage(modalias: &str) -> bool {
    if let Some(pci) = modalias.strip_prefix("pci:") {
        let class = pci.find("bc").and_then(|at| pci.get(at + 2..at + 4));
        let subclass = pci.find("sc").and_then(|at| pci.get(at + 2..at + 4));
        return match (class, subclass) {
            (Some("01"), _) => true,
            (Some(class), Some(subclass)) => {
                matches!((class, subclass), ("0C" | "0c", "03") | ("08", "05"))
            }
            _ => false,
        };
    }
    if let Some(virtio) = modalias.strip_prefix("virtio:d") {
        return matches!(virtio.get(..8), Some("00000002" | "00000008"));
    }
    if let Some(usb) = modalias.strip_prefix("usb:") {
        return usb
            .find("ic")
            .and_then(|at| usb.get(at + 2..at + 4))
            .is_some_and(|class| class == "08");
    }
    modalias == "scsi:t-0x00" || modalias.starts_with("mmc:block")
}

/// Where the versions' UKIs lie on the ESP, and where an update stages one
/// before it puts it in place (decision 0067): atomos's own directory,
/// outside `EFI/Linux`, where systemd-boot would list an entry of its own
/// for each (roadmap M8.32). A UKI's name never changes once in place.
pub const BOOT_IMAGES: &str = DIRECTORY;

/// Where the versions' boot entries lie on the ESP, two of each version's
/// UKI -- its system's, whose name counts the version's tries, and atomos
/// Setup's, which counts none (`atomos_image::entries`, roadmap M8.32).
pub const ENTRIES: &str = "loader/entries";

/// What atomos Setup's entry of a version is named after the version's
/// name, before the ending: `atomos_<version>-setup.conf`.
pub const SETUP_ENTRY: &str = "-setup";

/// Whether `text` is a version as a build writes one (Q-325): its build's
/// moment, UTC to the minute, `20261209t0130z` -- eight digits of the day,
/// `t`, four of the hour and minute, `z` -- in small letters alone. The one
/// reader of the spelling, here in the lowest crate every side reaches: the
/// build that writes it, the update that compares it, PID 1 that reads it
/// from the entry systemd-boot started.
///
/// Small letters because systemd-boot 257 folds every name it is told to
/// start (`LoaderEntryOneShot`, `LoaderEntryDefault`, `loader.conf`'s
/// `default`) to small letters and matches it case-sensitively, while the
/// entry of a UKI that counts its tries keeps its file name's case
/// (`boot_entry_parse_tries`, src/boot/boot.c:1362; mended in systemd 263,
/// 1402519771a4): a version on trial written with capitals could never be
/// named to it. ISO 8601's basic form, its designators in small letters as
/// RFC 3339 (5.6) allows them in its profile of it. A UKI's file name is read
/// in any case before it is held to this ([`crate::slot::version`]), as FAT
/// holds the same file under every case of its name.
#[must_use]
pub fn is_version(text: &str) -> bool {
    let bytes = text.as_bytes();
    let digits = |range: std::ops::Range<usize>| {
        bytes
            .get(range)
            .is_some_and(|digits| digits.iter().all(u8::is_ascii_digit))
    };
    bytes.len() == 14
        && digits(0..8)
        && bytes.get(8) == Some(&b't')
        && digits(9..13)
        && bytes.get(13) == Some(&b'z')
}

/// What systemd-boot says it started this boot, as [`forgotten`] reads it:
/// the version of the entry it chose (`LoaderEntrySelected`), and the entry
/// whose tries it counts, by its file's name (`LoaderBootCountPath`) --
/// none where the entry it started counts none.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Started {
    /// The version of the entry started, as [`crate::slot::version`] reads
    /// it.
    pub version: Option<String>,
    /// The name of the file whose tries are counted, as
    /// [`crate::slot::counted_file`] reads it.
    pub counted: Option<String>,
}

/// The version a staged UKI's name says, `<version>.new` as an update
/// writes it -- a version ([`is_version`]), `.new` in small letters:
/// nothing for any other name.
#[must_use]
pub fn staged_version(name: &str) -> Option<&str> {
    name.strip_suffix(".new")
        .filter(|version| is_version(version))
}

/// The names in [`ENTRIES`] an install stages a version's entry under
/// before it renames it in place (`atomos install --beside`, which
/// `atomos_image::entries::STAGED` names by their paths): no entry
/// systemd-boot lists, and, where a cut left one alone, a stray the update
/// would refuse to write beside for ever ([`stray`]), which the repair
/// before the ESP is mounted takes away.
pub const STAGED_ENTRIES: [&str; 1] = ["SYSTEM.NEW"];

/// Whether `name`, in [`ENTRIES`], is one of [`STAGED_ENTRIES`], in any
/// case, as FAT matches names.
#[must_use]
pub fn staged_entry(name: &str) -> bool {
    STAGED_ENTRIES
        .iter()
        .any(|staged| staged.eq_ignore_ascii_case(name))
}

/// Whether `name` is the alias FAT gives a staged UKI, `.new` in any case,
/// under no version's name ([`staged_version`]) and with FAT's `~<number>`
/// after what is left of it: an alias a cut power left, the pieces of its
/// long name lost -- `20261~1.NEW`. Only that: [`BOOT_IMAGES`] is atomos's
/// own directory and holds other staged files too, each under a name of
/// its own that fits FAT whole -- the ledger's `brake.new`, `atomos install
/// --beside`'s `UKI.NEW` -- which are no update's.
#[must_use]
pub fn stray(name: &str) -> bool {
    let aliased = name.rsplit_once('.').is_some_and(|(stem, _)| {
        stem.rsplit_once('~').is_some_and(|(_, number)| {
            !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
        })
    });
    aliased && extension(name).as_deref() == Some("new") && staged_version(name).is_none()
}

/// Whether `name` is the alias FAT gives a version's UKI, `atomos_...efi`,
/// or a version's entry, `atomos_...conf` -- `ATOMOS~1.EFI`, `ATOMOS~1.CON`,
/// or where six letters and a number no longer tell it apart, two and four
/// hexadecimal digits, `AT3F2A~1.EFI`, as Linux and EDK2 both make one, in
/// any case -- which is all such a file is named where a cut power wrote
/// the entry of a rename's new name and not every piece of its long name
/// before it: a version's UKI whose version is lost, or its entry whose
/// version and count are, which systemd-boot lists no more. In a set of
/// names on one chain it is the one forgotten ([`forgotten`]); alone, the
/// update writes nothing while it is there, as whose file it is no name
/// says.
#[must_use]
pub fn alias_of_atomos_s(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    let Some((basis, tail)) = lower
        .strip_suffix(".efi")
        .or_else(|| lower.strip_suffix(".con"))
        .and_then(|stem| stem.split_once('~'))
    else {
        return false;
    };
    let hashed = basis.len() == 6
        && basis.starts_with("at")
        && basis[2..].bytes().all(|byte| byte.is_ascii_hexdigit());
    basis.len() + 1 + tail.len() <= 8
        && !tail.is_empty()
        && tail.bytes().all(|byte| byte.is_ascii_digit())
        && (basis.len() >= 2 && "atomos".starts_with(basis) || hashed)
}

/// Whether, of the names in [`ENTRIES`], a version's system entry is one
/// systemd-boot would start with a try left -- counting none, marked good,
/// or with tries left to count (`+2-1`) -- rather than only ones that have
/// none left (`+0-3`). atomos Setup's entries count no try and are sorted
/// after every system's, and an entry's alias is no entry systemd-boot
/// lists: neither is one. On a boot that is counted, where none is,
/// starting the machine again starts no system with a try: the boot that
/// runs, or one no better. A version on trial then stays where it is,
/// said, rather than restart for ever (decision 0067).
#[must_use]
pub fn a_try_left(names: &[String]) -> bool {
    names
        .iter()
        // An entry's name, never a UKI's, which starts nothing by itself.
        .filter(|name| name.to_ascii_lowercase().ends_with(boot_count::ENDING))
        .any(|name| match named(name) {
            Some(Named::Version(left)) => left > 0,
            Some(Named::Staged | Named::Aside | Named::Alias) | None => false,
        })
}

/// A name in [`BOOT_IMAGES`] or [`ENTRIES`], as an update, systemd-boot and
/// `systemd-bless-boot` write them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Named {
    /// A version's UKI, which counts nothing, or its system's entry, the
    /// boots it has left -- all of them, uncounted.
    Version(u64),
    /// An update's staged UKI, `<version>.new` -- or the alias a cut power
    /// left it, in any case.
    Staged,
    /// A UKI the update renamed aside, `<version>.doubled`.
    Aside,
    /// A version's UKI or entry under its alias alone
    /// ([`alias_of_atomos_s`]).
    Alias,
}

/// What `name` is of [`Named`], in any case: nothing for a name that is
/// not atomos's -- atomos Setup's entry among them, which nothing renames,
/// so that a set of names on one chain holding it is never repaired.
fn named(name: &str) -> Option<Named> {
    let lower = name.to_ascii_lowercase();
    if alias_of_atomos_s(name) {
        return Some(Named::Alias);
    }
    if lower.starts_with("atomos_") {
        if let Some(stem) = lower.strip_suffix(".efi") {
            // A UKI's name never carries a count.
            return (!stem.contains('+')).then_some(Named::Version(u64::MAX));
        }
        if let Ok(named) = boot_count::read(&lower) {
            // A `+` systemd-boot reads no count after is no version's name.
            return match named.count() {
                Some(count) => Some(Named::Version(u64::from(count.left()))),
                None => (!named.stem().contains('+') && !named.stem().ends_with(SETUP_ENTRY))
                    .then_some(Named::Version(u64::MAX)),
            };
        }
    }
    match extension(name).as_deref() {
        Some("new") => Some(Named::Staged),
        Some("doubled") => Some(Named::Aside),
        _ => None,
    }
}

/// What follows the last dot of `name`, in small letters, where something
/// precedes it.
fn extension(name: &str) -> Option<String> {
    std::path::Path::new(name)
        .extension()
        .and_then(|extension| extension.to_str())
        .map(str::to_ascii_lowercase)
}

/// Of a set of names in [`BOOT_IMAGES`] or in [`ENTRIES`] whose directory
/// entries point at one chain -- what a rename a cut power stopped leaves
/// on FAT: the update's of a staged UKI (`<version>.new`) or of one it
/// renames aside (`<version>.doubled`), or systemd-boot's, the update's and
/// `systemd-bless-boot`'s of a system entry's count -- those to forget, so
/// that one is left, `started` saying what systemd-boot started:
///
/// - the file systemd-boot counts this boot's try in, where it is one of
///   them: `systemd-bless-boot` marks it;
/// - otherwise a version's UKI that counts nothing, where that version was
///   started counting nothing: the one it started, a mark of good cut
///   short taken as made;
/// - otherwise the version's UKI with the fewest boots left: a count cut
///   short is counted as the lower, and a version marked bad stays bad;
/// - with no UKI among them, the staged name, which the update takes away
///   whole -- and with none, a name aside; a UKI's alias
///   ([`alias_of_atomos_s`]) last of all, as it says nothing of its version.
///
/// What is kept never starts more often than either name would have. A
/// set holding a name that is not atomos's is left as it is: it is not
/// atomos's to repair. Names are compared as FAT does, without case, so a
/// name that differs from the kept one only in case is never forgotten.
#[must_use]
pub fn forgotten(sharing: &[String], started: &Started) -> Vec<String> {
    let Some(names) = sharing
        .iter()
        .map(|name| Some((name, named(name)?)))
        .collect::<Option<Vec<_>>>()
    else {
        return Vec::new();
    };
    let of_started = |name: &str| {
        let lower = name.to_ascii_lowercase();
        started
            .version
            .as_ref()
            .is_some_and(|version| lower == format!("atomos_{version}.conf"))
    };
    let counted = names.iter().find(|(name, _)| {
        started
            .counted
            .as_ref()
            .is_some_and(|counted| counted.eq_ignore_ascii_case(name))
    });
    let blessed = names.iter().find(|(name, named)| {
        started.counted.is_none() && *named == Named::Version(u64::MAX) && of_started(name)
    });
    let fewest = names
        .iter()
        .filter_map(|(name, named)| match named {
            Named::Version(left) => Some((*left, *name)),
            Named::Staged | Named::Aside | Named::Alias => None,
        })
        .min_by_key(|(left, _)| *left)
        .map(|(_, name)| name);
    let first = |kind: Named| {
        names
            .iter()
            .find(|(_, named)| *named == kind)
            .map(|(name, _)| *name)
    };
    let Some(kept) = counted
        .or(blessed)
        .map(|(name, _)| *name)
        .or(fewest)
        .or_else(|| first(Named::Staged))
        .or_else(|| first(Named::Aside))
        .or_else(|| first(Named::Alias))
    else {
        return Vec::new();
    };
    // FAT compares names without case: a name that differs from the one
    // kept only in case is that file, and forgetting it would remove it.
    sharing
        .iter()
        .filter(|name| !name.eq_ignore_ascii_case(kept))
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use atomos_uefi_variables::{Attributes, Value};

    use super::{
        Carried, Seen, Started, TwoSlots, Unread, a_try_left, alias_of_atomos_s, carried,
        forgotten, fresh_machine_id, guid, holds_storage, is_version, looked, machine_id,
        names_a_pool, partition_guid, partition_number, staged, staged_entry, staged_in_entries,
        staged_version, stray, two_slots,
    };

    /// Verifies: an entry's write cut short is known in `loader/entries/`
    /// by its name of its own or the alias FAT gives it, and no entry is.
    /// Technique: partition -- the long name in any case, an alias of
    /// Linux's two forms, an entry and its alias, other aliases. Oracle:
    /// specification (Microsoft's FAT specification, the short name).
    #[test]
    fn an_entry_s_write_cut_short_is_known_in_the_entries() {
        for staged in [
            "atomos-staging-0011223344556677",
            "ATOMOS-STAGING-0011223344556677",
            "ATOMOS~1",
            "atomos~12",
            "AT3F2A~1",
        ] {
            assert!(staged_in_entries(staged), "{staged}");
        }
        for not in [
            "atomos_20261213t1200z+3-0.conf",
            "ATOMOS~1.CON",
            "ATOMOS~",
            "ATOMOS~X",
            "README",
            "SYSTEM.NEW",
            "",
        ] {
            assert!(!staged_in_entries(not), "{not}");
        }
    }

    /// Verifies: an install's staged entry is known by its name in any case,
    /// and no other name is (setupentry review, finding 5). Technique:
    /// partition -- the name, in other case, Setup's staged name no install
    /// writes, a version's entry, a staged UKI. Oracle: specification.
    #[test]
    fn an_install_s_staged_entry_is_known_by_its_name_in_any_case() {
        for staged in ["SYSTEM.NEW", "system.new", "System.New"] {
            assert!(staged_entry(staged), "{staged}");
        }
        for not in [
            "SETUP.NEW",
            "SYSTEM.NEW.conf",
            "atomos_1.conf",
            "20261213t1200z.new",
            "",
        ] {
            assert!(!staged_entry(not), "{not}");
        }
    }

    /// `names` as the directory lists them.
    fn set(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// Verifies: REQ-FILE-1. Technique: equivalence partitioning -- the
    /// ID's path on the volume, as the installer and atomos's own FAT code
    /// name it, and its name in the kept place the running machine reaches
    /// it through. Oracle: specification -- one file, said two ways that
    /// agree.
    #[test]
    fn the_id_s_path_is_its_name_in_atomos_s_own_directory() {
        assert_eq!(
            super::ID_FILE,
            format!("{}/{}", super::DIRECTORY, super::ID)
        );
        assert_eq!(
            super::POOLS_FILE,
            format!("{}/{}", super::DIRECTORY, super::POOLS)
        );
        assert_eq!(super::DIRECTORY, atomos_syscall_process::kept::ESP);
    }

    /// Verifies: REQ-FILE-4. Technique: equivalence partitioning -- where
    /// on the ESP the machine writes, as PID 1 forgets it and as the
    /// writers name it. Oracle: specification -- systemd-boot's entries as
    /// the installer lays them, atomos's own directory with what is beneath
    /// it, the one prefix every writer of the ESP stages under.
    #[test]
    fn where_the_machine_writes_on_the_esp_is_where_pid_1_forgets_what_a_stop_left() {
        assert_eq!(super::ENTRIES, atomos_image::entries::ENTRIES);
        assert_eq!(
            super::STAGED_IN,
            [(super::DIRECTORY, true), (super::ENTRIES, false)]
        );
        assert_eq!(
            super::STAGING_PREFIX,
            atomos_syscall_process::kept::ESP_STAGING
        );
        assert!(super::staged("Atomos-Staging-tile"));
    }

    /// Verifies: D-20261225-0413-3. Technique: equivalence partitioning of
    /// the record on a real file system -- none, one line whole, one cut
    /// short, a path that cannot be opened. Oracle: the owner's rule -- a
    /// machine whose ESP records a pool it created ran before -- and
    /// open(2)'s ENOTDIR, said, never taken for no record.
    #[test]
    fn a_pool_is_named_by_a_whole_line_and_a_record_unread_is_said() {
        let at = tempfile::tempdir().expect("a directory");
        assert!(!names_a_pool(at.path()).expect("no record"));
        std::fs::create_dir_all(at.path().join(super::DIRECTORY)).expect("its directory");
        let record = at.path().join(super::POOLS_FILE);
        std::fs::write(&record, "data 1234").expect("written");
        assert!(!names_a_pool(at.path()).expect("read"), "a line cut short");
        std::fs::write(&record, "data 1234\n").expect("written");
        assert!(names_a_pool(at.path()).expect("read"));
        // Its directory a file: the record cannot be opened, which is said.
        let file = tempfile::tempdir().expect("a directory");
        std::fs::create_dir_all(file.path().join("EFI")).expect("EFI");
        std::fs::write(file.path().join(super::DIRECTORY), "").expect("a file");
        assert_eq!(
            names_a_pool(file.path()).expect_err("unread").kind(),
            std::io::ErrorKind::NotADirectory
        );
    }

    /// Verifies: REQ-BOOT-207. Technique: syntax. Oracle: specification.
    #[test]
    fn a_version_is_its_minute_in_digits_and_small_letters_alone() {
        for version in ["20261209t0130z", "00000000t0000z", "99999999t9999z"] {
            assert!(is_version(version), "{version}");
        }
        for none in [
            "20261209T0130Z",
            "20261209t0130Z",
            "20261209T0130z",
            "20261209t0130",
            "20261209t013z",
            "2026120at0130z",
            "20261209t01a0z",
            "20261209x0130z",
            "20261209t0130x",
            "20261209t0130zz",
            "",
        ] {
            assert!(!is_version(none), "{none}");
        }
    }

    /// Requirement: the ID's file is in atomos's directory spelt as every
    /// unit spells it, byte for byte. Technique: example. Oracle: systemd
    /// 257's namespace, which leaves writable only a mount whose
    /// mount-table path begins with a place given, byte for byte,
    /// and the kernel's FAT driver, which names the directory by PID 1's
    /// lookup through [`super::ID_FILE`] (the `EROFS` of
    /// `atomos-pool-create-data` on d28b778dd4c, whose two spellings
    /// differed).
    #[test]
    fn the_id_s_file_is_in_atomos_s_directory_as_every_unit_spells_it() {
        let (directory, name) = super::ID_FILE.rsplit_once('/').expect("a directory");
        assert_eq!(directory, super::DIRECTORY);
        assert_eq!(name, "MACHINE.ID");
        assert_eq!(super::DIRECTORY, super::DIRECTORY.to_ascii_uppercase());
    }

    /// Requirement: a writer refused under atomos's directory as on a
    /// read-only file system says the directory as the kernel names it,
    /// against its one spelling. Technique: equivalence partitioning of the
    /// mount points -- none there, the directory as spelt, below it, in
    /// another case, a place below it in another case, a place only
    /// beginning like it, one shorter. Oracle: the mount table of the unit
    /// `atomos-pool-create-data` on d28b778dd4c (qemu run diag1), which
    /// named its bind `/efi/EFI/ATOMOS` against the place `/efi/EFI/atomos`.
    #[test]
    fn the_directory_named_otherwise_by_the_kernel_is_found_and_never_one_spelt_as_its_own() {
        use std::path::Path;
        let found = |points: &[&str]| {
            super::spelt_otherwise(points.iter().map(Path::new)).map(|found| found.named)
        };
        assert_eq!(found(&[]), None);
        assert_eq!(found(&["/", "/efi"]), None);
        assert_eq!(found(&["/efi", "/efi/EFI/ATOMOS"]), None);
        assert_eq!(found(&["/efi/EFI/ATOMOS/ssh"]), None);
        assert_eq!(
            found(&["/efi", "/efi/EFI/atomos"]).as_deref(),
            Some("/efi/EFI/atomos")
        );
        assert_eq!(
            found(&["/efi/EFI/Atomos/ssh"]).as_deref(),
            Some("/efi/EFI/Atomos")
        );
        assert_eq!(found(&["/efi/EFI/atomosx", "/efi/EFI/atomo"]), None);
        let said = super::spelt_otherwise([Path::new("/efi/EFI/atomos")])
            .expect("named otherwise")
            .to_string();
        assert!(
            said.starts_with(
                "the kernel names atomos's directory on the ESP /efi/EFI/atomos, and every unit \
                 /efi/EFI/ATOMOS,"
            ),
            "{said}"
        );
    }

    /// Requirement: no unit or profile names atomos's directory on the
    /// running machine's ESP in another case than its one spelling.
    /// Technique: equivalence partitioning -- none, the spelling itself,
    /// below it, in small letters, in mixed ones, below it so, a longer name
    /// beginning like it, under another root. Oracle: systemd 257's
    /// byte-for-byte comparison of a unit's places with the kernel's name.
    #[test]
    fn a_path_naming_atomos_s_directory_in_another_case_is_found() {
        assert_eq!(super::named_otherwise(""), None);
        assert_eq!(
            super::named_otherwise("ReadWritePaths=/efi/EFI/ATOMOS /efi/loader"),
            None
        );
        assert_eq!(
            super::named_otherwise("RequiresMountsFor=/efi/EFI/ATOMOS/ssh\n"),
            None
        );
        assert_eq!(
            super::named_otherwise("ReadWritePaths=-/efi/EFI/atomos\n").as_deref(),
            Some("/efi/EFI/atomos")
        );
        assert_eq!(
            super::named_otherwise("x /efi/EFI/ATOMOS y \"/efi/efi/Atomos/pools.id\"").as_deref(),
            Some("/efi/efi/Atomos")
        );
        assert_eq!(
            super::named_otherwise("/efi/EFI/atomosx /efi/EFI/atomos.d"),
            None
        );
        assert_eq!(
            super::named_otherwise("/mnt/merged/efi/EFI/atomos/MACHINE.ID").as_deref(),
            Some("/efi/EFI/atomos")
        );
    }

    /// Verifies: REQ-FILE-1. Technique: equivalence partitioning -- a name
    /// of the replacement's own in either case, its prefix alone, a file of
    /// the directory's own, a name shorter than the prefix. Oracle:
    /// specification -- the prefix, matched as FAT matches names.
    #[test]
    fn a_name_of_a_write_s_own_is_told_by_its_prefix_in_any_case() {
        assert!(staged("atomos-staging-0123456789abcdef"));
        assert!(staged("ATOMOS-STAGING-0123456789ABCDEF"));
        assert!(staged("atomos-staging-"));
        assert!(!staged("machine.id"));
        assert!(!staged("atomos"));
        assert!(!staged("pools.id"));
    }

    #[test]
    fn a_staged_name_is_a_version_s_or_a_stray_alias() {
        assert_eq!(staged_version("20261213t1200z.new"), Some("20261213t1200z"));
        for none in [
            "20261~1.NEW",
            "20261~1.new",
            ".new",
            "1.NEW",
            "1.doubled",
            "a-b.new",
        ] {
            assert_eq!(staged_version(none), None, "{none}");
        }
        for stray_one in ["20261~1.NEW", "20261~1.new", "202612~12.NEW"] {
            assert!(stray(stray_one), "{stray_one}");
        }
        // Not an alias of a staged UKI: a version's, another file's, and the
        // staged files of others in the same directory, whose names fit FAT
        // whole.
        for not in [
            "20261213t1200z.new",
            "atomos_1.efi",
            "1.doubled",
            ".new",
            "1.NEW",
            "brake.new",
            "UKI.NEW",
            "SETTINGS.NEW",
            "a~.new",
            "a~x.new",
            "20261~1.efi",
        ] {
            assert!(!stray(not), "{not}");
        }
    }

    #[test]
    fn an_alias_of_a_uki_or_an_entry_is_told_apart_from_every_other_name() {
        for alias in [
            "ATOMOS~1.EFI",
            "atomo~12.efi",
            "ATOMO~1.EFI",
            "AT~1.EFI",
            "AT3F2A~1.EFI",
            "at3f2a~9.Efi",
            "ATOMOS~1.CON",
            "AT3F2A~2.con",
        ] {
            assert!(alias_of_atomos_s(alias), "{alias}");
        }
        for not in [
            "atomos_1.efi",
            "ATOMOS~1.NEW",
            "ATOMOS~.EFI",
            "ATOMOS~X.EFI",
            "ATOMOS~12.EFI",
            "FEDORA~1.EFI",
            "A~1.EFI",
            "ATZZZZ~1.EFI",
            "ATOMOSX~1.EFI",
            "ATOMOS.EFI",
            "~1.EFI",
            "ATOMOS~1.CONF",
            "atomos_1.conf",
        ] {
            assert!(!alias_of_atomos_s(not), "{not}");
        }
    }

    #[test]
    fn a_try_is_left_where_a_system_entry_counts_none_or_has_tries_to_count() {
        let left = |names: &[&str]| a_try_left(&set(names));
        // The new version on its last try, and the version before beside it
        // counting none: a restart starts the version before.
        assert!(left(&["atomos_2+0-3.conf", "atomos_1.conf"]));
        assert!(left(&["atomos_2+2-1.conf"]));
        assert!(left(&["atomos_1.conf", "atomos_2+0-3.conf"]));
        // Every version out of tries -- the one before as
        // `systemd-bless-boot bad` leaves it, which atomos never runs -- and
        // the rest no system's entry: atomos Setup's, which counts none, an
        // entry's alias, which systemd-boot lists as no entry, and no entry
        // at all: no restart starts a system with a try.
        assert!(!left(&["atomos_2+0-4.conf", "atomos_1+0-1.conf"]));
        assert!(!left(&[
            "atomos_2+0-3.conf",
            "atomos_2-setup.conf",
            "atomos_1-setup.conf",
            "ATOMOS~1.CON",
            "2.new",
            "1.doubled",
            "BOOTX64.EFI",
            "atomos_1+x-1.conf",
            "atomos_1.efi"
        ]));
        assert!(!left(&[]));
    }

    #[test]
    fn a_name_that_differs_from_the_kept_one_only_in_case_is_never_forgotten() {
        // FAT holds one file for both spellings: forgetting the other
        // removes the file systemd-boot counts this try in (the proptest
        // seed of 2026-12-18).
        let counting = Started {
            version: None,
            counted: Some("AT3F2A~3.con".to_owned()),
        };
        assert_eq!(
            forgotten(&set(&["AT3F2A~3.CON", "AT3F2A~3.con"]), &counting),
            Vec::<String>::new()
        );
        // Beside a name of another file, only that one is forgotten.
        assert_eq!(
            forgotten(
                &set(&["AT3F2A~3.CON", "AT3F2A~3.con", "atomos_1+3-0.conf"]),
                &counting
            ),
            ["atomos_1+3-0.conf"]
        );
    }

    #[test]
    fn of_names_on_one_chain_the_one_that_starts_least_often_is_kept() {
        let none = Started::default();
        // An update's staged UKI and the name it was put in place under.
        assert_eq!(
            forgotten(
                &set(&["20261213t1200z.new", "atomos_20261213t1200z.efi"]),
                &none
            ),
            ["20261213t1200z.new"]
        );
        // systemd-boot's count of a system entry, the lower kept; an entry
        // marked good, tried once more where nothing says it started; one
        // marked bad, bad; in any case.
        assert_eq!(
            forgotten(&set(&["ATOMOS_1+3-0.CONF", "atomos_1+2-1.conf"]), &none),
            ["ATOMOS_1+3-0.CONF"]
        );
        assert_eq!(
            forgotten(&set(&["atomos_1.conf", "atomos_1+2-1.conf"]), &none),
            ["atomos_1.conf"]
        );
        assert_eq!(
            forgotten(&set(&["atomos_1+0-3.conf", "atomos_1+2-1.conf"]), &none),
            ["atomos_1+2-1.conf"]
        );
        // The file systemd-boot counts this try in, which is marked next.
        let counting = Started {
            version: Some("1".to_owned()),
            counted: Some("ATOMOS_1+2-1.CONF".to_owned()),
        };
        assert_eq!(
            forgotten(&set(&["atomos_1+3-0.conf", "atomos_1+2-1.conf"]), &counting),
            ["atomos_1+3-0.conf"]
        );
        // A mark of good cut short, the version started counting nothing:
        // the name it started is kept, and nothing is on trial.
        let blessed = Started {
            version: Some("1".to_owned()),
            counted: None,
        };
        assert_eq!(
            forgotten(&set(&["atomos_1+2-1.conf", "atomos_1.conf"]), &blessed),
            ["atomos_1+2-1.conf"]
        );
        // Another version started: the fewest boots left, as with nothing.
        let other = Started {
            version: Some("2".to_owned()),
            counted: None,
        };
        assert_eq!(
            forgotten(&set(&["atomos_1+2-1.conf", "atomos_1.conf"]), &other),
            ["atomos_1.conf"]
        );
        // A UKI renamed aside and its staged copy, a rename cut short: the
        // staged one kept, which the update takes away whole. One aside and
        // its UKI: the UKI. Two aside: the first.
        assert_eq!(
            forgotten(&set(&["1.doubled", "1.new"]), &none),
            ["1.doubled"]
        );
        assert_eq!(
            forgotten(&set(&["1.DOUBLED", "atomos_1.efi"]), &none),
            ["1.DOUBLED"]
        );
        assert_eq!(
            forgotten(&set(&["1.doubled", "2.doubled"]), &none),
            ["2.doubled"]
        );
        // A staged name whose long name a cut power left deleted: its
        // alias, in any case.
        assert_eq!(
            forgotten(&set(&["20261~1.NEW", "atomos_1.efi"]), &none),
            ["20261~1.NEW"]
        );
        // A UKI's or an entry's own name and the alias a cut power left
        // beside it on its chain: the alias goes, whatever counts -- the
        // name says which version it is. Two aliases: the first kept.
        for (alias, kept) in [
            ("ATOMOS~1.CON", "atomos_1+2-1.conf"),
            ("ATOMOS~1.CON", "atomos_1.conf"),
            ("ATOMOS~1.EFI", "atomos_1.efi"),
            ("ATOMOS~1.EFI", "1.new"),
            ("ATOMOS~1.EFI", "1.doubled"),
        ] {
            assert_eq!(forgotten(&set(&[alias, kept]), &none), [alias]);
        }
        assert_eq!(
            forgotten(&set(&["ATOMOS~1.EFI", "ATOMOS~2.EFI"]), &none),
            ["ATOMOS~2.EFI"]
        );
        // No names at all: nothing.
        assert_eq!(forgotten(&[], &none), Vec::<String>::new());
        // Not atomos's: left as it is.
        for odd in [
            ["atomos_1.efi", "BOOTX64.EFI"],
            ["atomos_1+x-0.conf", "1.new"],
            // A UKI's name never counts, and Setup's entry is never renamed.
            ["atomos_1+3-0.efi", "atomos_1.efi"],
            ["atomos_1-setup.conf", "atomos_1.conf"],
            // Named as atomos's, and neither a UKI nor an entry.
            ["atomos_1.txt", "atomos_1.efi"],
            ["a.ne", "atomos_1.efi"],
            [".new", "atomos_1.efi"],
            [".doubled", "atomos_1.efi"],
            // A name of characters FAT's long names carry, no panic.
            ["\u{e9}\u{e9}.n", "atomos_1.efi"],
        ] {
            assert_eq!(forgotten(&set(&odd), &none), Vec::<String>::new());
        }
    }

    /// A name in `EFI/atomos/` or `loader/entries/` of every kind
    /// [`forgotten`] tells apart, and some of none.
    fn a_name() -> impl proptest::strategy::Strategy<Value = String> {
        proptest::prop_oneof![
            "(atomos|ATOMOS)_[0-9]{1,2}\\.(efi|EFI)",
            "(atomos|ATOMOS)_[0-9]{1,2}(\\+[0-9]-[0-9]|-setup)?\\.(conf|CONF)",
            "[0-9]{1,2}\\.(new|NEW|doubled|DOUBLED)",
            "[0-9]{1,6}~[0-9]\\.NEW",
            "(ATOMOS|atomos|AT3F2A)~[0-9]\\.(EFI|efi|CON|con)",
            "[A-Za-z0-9_.+~-]{0,12}",
        ]
    }

    /// Disks a machine shows, in an order the kernel could list them in:
    /// their names, the number of the partition each carrying the GUID the
    /// firmware names has -- none for one that carries none -- and the
    /// place in the order of the disk the verified slot is on.
    fn disks_shown()
    -> impl proptest::strategy::Strategy<Value = (Vec<&'static str>, Vec<Option<usize>>, usize)>
    {
        use proptest::strategy::Strategy as _;
        proptest::sample::subsequence(
            &["sda", "sdb", "sdc", "mmcblk0", "nvme0n1", "nvme1n1", "vda"][..],
            1..=7,
        )
        .prop_flat_map(|disks| {
            let count = disks.len();
            (
                proptest::strategy::Just(disks).prop_shuffle(),
                proptest::collection::vec(proptest::option::of(1..=4_usize), count),
                0..count,
            )
        })
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn of_a_set_on_one_chain_one_name_is_kept_or_none_is_forgotten(
            names in proptest::collection::btree_set(a_name(), 2..5),
            version in proptest::option::of("[0-9]{1,2}"),
            counted in proptest::option::of(a_name()),
        ) {
            let sharing: Vec<String> = names.into_iter().collect();
            let started = Started { version, counted };
            let forgot = forgotten(&sharing, &started);
            // Nothing a set does not hold, and one of it kept -- or, a
            // name of it not atomos's, nothing forgotten.
            // FAT holds one file for names that differ only in case, so
            // what is left is the names of one file.
            proptest::prop_assert!(forgot.iter().all(|name| sharing.contains(name)));
            let left: Vec<&String> = sharing.iter().filter(|name| !forgot.contains(name)).collect();
            proptest::prop_assert!(
                forgot.is_empty() || left.iter().all(|name| name.eq_ignore_ascii_case(left[0])),
                "{sharing:?} {forgot:?}"
            );
            // The file systemd-boot counts this try in is never forgotten,
            // by any spelling of its name.
            if let Some(counted) = &started.counted {
                proptest::prop_assert!(!forgot.iter().any(|name| name.eq_ignore_ascii_case(counted)));
            }
        }

        #[test]
        fn whatever_the_firmware_or_a_disk_holds_is_read_without_a_panic(
            bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..2048),
        ) {
            // A variable, a header, a table, a file: a reading ends in an
            // answer or in nothing. A panic in PID 1 is a machine that stops.
            if let Ok(Some(variable)) = Value::read(&bytes) {
                let _ = partition_guid(&variable);
            }
            let _ = atomos_init_interface::partition::entries(&bytes, 512);
            let _ = partition_number(&bytes, 128, [0; 16]);
            let _ = machine_id(&bytes);
        }

        /// Verifies: REQ-BOOT-268. Technique: property, over the disks a
        /// machine shows -- which carry the GUID, which holds the verified
        /// slot -- in every order the kernel could list them. Oracle:
        /// decision 0067 as amended 2026-12-31.
        #[test]
        fn the_esp_is_the_started_disk_s_carrier_in_every_order_of_the_disks(
            disks in disks_shown(),
        ) {
            let (order, carrying, started) = disks;
            let started = order[started];
            let tables: Vec<(&str, Vec<u8>, u32)> = order
                .iter()
                .zip(&carrying)
                .map(|(disk, carrying)| (*disk, table_of(4, *carrying), 128))
                .collect();
            let found = carried(&started, numbered(tables));
            let numbered = |disk: &&str| {
                order
                    .iter()
                    .position(|listed| listed == disk)
                    .and_then(|at| carrying[at])
                    .and_then(|number| u32::try_from(number).ok())
            };
            proptest::prop_assert_eq!(
                found.own,
                numbered(&started).map(|number| (started, number))
            );
            let others: Vec<(&str, u32)> = order
                .iter()
                .filter(|disk| **disk != started)
                .filter_map(|disk| numbered(disk).map(|number| (*disk, number)))
                .collect();
            proptest::prop_assert_eq!(found.others, others);
        }

        #[test]
        fn a_guid_written_as_text_reads_back_as_the_bytes_it_was_made_of(
            bytes in proptest::array::uniform16(proptest::num::u8::ANY),
            upper in proptest::bool::ANY,
        ) {
            // Written the way the specification writes one: the first three
            // groups as numbers, which a GPT stores backwards.
            let number = |range: std::ops::Range<usize>| {
                atomos_hexadecimal::encode(bytes[range].iter().rev().copied().collect::<Vec<u8>>())
            };
            let rest = atomos_hexadecimal::encode(&bytes[8..]);
            let text = format!(
                "{}-{}-{}-{}-{}",
                number(0..4),
                number(4..6),
                number(6..8),
                &rest[..4],
                &rest[4..]
            );
            let text = if upper { text.to_ascii_uppercase() } else { text };
            proptest::prop_assert_eq!(guid(&text), Some(bytes));
        }

        #[test]
        fn every_fresh_id_is_one_a_later_boot_reads_back(
            random in proptest::array::uniform16(proptest::num::u8::ANY),
        ) {
            let made = fresh_machine_id(random);
            proptest::prop_assert_eq!(machine_id(format!("{made}\n").as_bytes()), Some(made));
        }
    }

    /// The ESP's type GUID, which every document writes the same way.
    const ESP: &str = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B";
    const ESP_BYTES: [u8; 16] = [
        0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9,
        0x3B,
    ];

    /// The variable holding `text` as systemd sets one.
    fn variable(text: &str) -> Value {
        Value::text_of(Attributes::PERSISTENT_RUNTIME, text)
    }

    #[test]
    fn a_guid_is_stored_with_its_first_three_groups_backwards() {
        assert_eq!(guid(ESP), Some(ESP_BYTES));
        assert_eq!(guid(&ESP.to_ascii_lowercase()), Some(ESP_BYTES));
        for wrong in [
            "",
            "C12A7328F81F11D2BA4B00A0C93EC93B",
            "C12A7328-F81F-11D2-BA4B-00A0C93EC93",
            "G12A7328-F81F-11D2-BA4B-00A0C93EC93B",
        ] {
            assert_eq!(guid(wrong), None, "{wrong:?}");
        }
    }

    #[test]
    fn the_variable_systemd_stub_sets_is_read_as_the_partition_s_guid() {
        assert_eq!(partition_guid(&variable(ESP)), Some(ESP_BYTES));
        assert_eq!(partition_guid(&variable("not a guid")), None);
        // An odd byte at the end, or a text with no nought: what is there is
        // still read.
        let mut odd = variable(ESP).into_data();
        odd.push(0x41);
        assert_eq!(
            partition_guid(&Value::new(Attributes::PERSISTENT_RUNTIME, odd)),
            Some(ESP_BYTES)
        );
        // No UTF-16.
        assert_eq!(
            partition_guid(&Value::new(
                Attributes::PERSISTENT_RUNTIME,
                vec![0x00, 0xd8]
            )),
            None
        );
    }

    #[test]
    fn a_partition_is_found_by_its_own_guid_and_counted_from_one() {
        let mut table = vec![0u8; 4 * 128];
        table[128 + 16..128 + 32].copy_from_slice(&[9; 16]);
        table[3 * 128 + 16..3 * 128 + 32].copy_from_slice(&ESP_BYTES);
        assert_eq!(partition_number(&table, 128, ESP_BYTES), Some(4));
        assert_eq!(partition_number(&table, 128, [9; 16]), Some(2));
        assert_eq!(partition_number(&table, 128, [1; 16]), None);
        // The type GUID is the first sixteen bytes, and is not what is asked.
        let mut typed = vec![0u8; 128];
        typed[..16].copy_from_slice(&ESP_BYTES);
        assert_eq!(partition_number(&typed, 128, ESP_BYTES), None);
        // An entry too short for its unique GUID is no table's: no entry,
        // whatever the bytes hold -- not a chunk of nothing (a crash the
        // fuzz target read_esp found).
        let mut short = vec![0u8; 64];
        short[16..32].copy_from_slice(&ESP_BYTES);
        assert_eq!(partition_number(&short, 32, ESP_BYTES), Some(1));
        for size in [0, 1, 16, 31] {
            assert_eq!(partition_number(&short, size, ESP_BYTES), None, "{size}");
        }
    }

    /// The GUID the firmware names, as a disk's table stores it.
    const NAMED: [u8; 16] = [0x16; 16];

    /// A disk's table of `entries` of 128 bytes, its partition numbered
    /// `carrying` holding [`NAMED`] where one does.
    fn table_of(entries: usize, carrying: Option<usize>) -> Vec<u8> {
        let mut table = vec![0u8; entries * 128];
        for (index, entry) in table.as_chunks_mut::<128>().0.iter_mut().enumerate() {
            entry[16..32].copy_from_slice(&[u8::try_from(index).expect("few"); 16]);
            if carrying == Some(index + 1) {
                entry[16..32].copy_from_slice(&NAMED);
            }
        }
        table
    }

    /// Verifies: REQ-BOOT-268. Technique: example, of the orders the kernel
    /// lists disks in. Oracle: decision 0067 as amended 2026-12-31, and the
    /// kernel's order of `/sys/block` by the hash of the names
    /// (fs/kernfs/dir.c, `kernfs_name_hash`: nvme0n1, sdb, mmcblk0, sdc,
    /// nvme1n1, sda, vda), in which attack-r42's stick on `sdb` was taken
    /// for the ESP of a machine started from `sda`.
    #[test]
    fn the_esp_is_the_carrier_on_the_started_disk_wherever_the_kernel_lists_another() {
        let disks = |order: &[(&'static str, Option<usize>)]| {
            order
                .iter()
                .map(|(disk, carrying)| (*disk, table_of(4, *carrying), 128))
                .collect::<Vec<_>>()
        };
        // The stick before the machine's own disk, as the kernel lists them.
        for (order, started, own, others) in [
            (
                vec![("sdb", Some(1)), ("sda", Some(1))],
                "sda",
                ("sda", 1),
                vec![("sdb", 1)],
            ),
            (
                vec![("mmcblk0", Some(2)), ("sda", Some(1)), ("vda", None)],
                "sda",
                ("sda", 1),
                vec![("mmcblk0", 2)],
            ),
            (
                vec![("sdb", Some(3)), ("mmcblk0", Some(1)), ("vda", Some(1))],
                "vda",
                ("vda", 1),
                vec![("sdb", 3), ("mmcblk0", 1)],
            ),
            // The started disk first, the stick after it.
            (
                vec![("nvme0n1", Some(1)), ("sdb", Some(1))],
                "nvme0n1",
                ("nvme0n1", 1),
                vec![("sdb", 1)],
            ),
            // No second carrier.
            (
                vec![("sdc", None), ("sda", Some(1))],
                "sda",
                ("sda", 1),
                vec![],
            ),
        ] {
            assert_eq!(
                carried(&started, numbered(disks(&order))),
                Carried {
                    own: Some(own),
                    others: others.clone()
                },
                "{order:?}"
            );
        }
        // The started disk carrying none is no ESP, whatever another
        // carries.
        assert_eq!(
            carried(&"sda", numbered(disks(&[("sdb", Some(1)), ("sda", None)]))),
            Carried {
                own: None,
                others: vec![("sdb", 1)]
            }
        );
    }

    /// Verifies: REQ-BOOT-268. Technique: equivalence partitioning of where
    /// the two slots lie -- both on one disk, one on each of two -- with a
    /// carrier on a disk holding neither, in either order. Oracle: the
    /// rule a carrier is named as one of the slots' only where its disk
    /// holds one (bootedesp's interdiff review 2, finding 2).
    #[test]
    fn a_carrier_on_a_disk_holding_neither_slot_is_named_apart_from_the_slots() {
        // Both slots on sda, the stick sdb on the next port: the stick is
        // no disk of the slots, whichever the kernel lists first.
        let stick = vec![("sdb", "/dev/sdb1"), ("sda", "/dev/sda1")];
        let held = two_slots(&["sda", "sda"], stick.clone());
        assert_eq!(
            held,
            TwoSlots {
                slots: vec!["/dev/sda1"],
                others: vec!["/dev/sdb1"],
            }
        );
        let reversed: Vec<_> = stick.into_iter().rev().collect();
        assert_eq!(two_slots(&["sda"], reversed), held);
        // A slot on each of two disks, the stick beside: the two disks'
        // carriers, in the order given, and the stick apart.
        assert_eq!(
            two_slots(
                &["sda", "nvme0n1"],
                [
                    ("nvme0n1", "/dev/nvme0n1p1"),
                    ("sdb", "/dev/sdb1"),
                    ("sda", "/dev/sda1"),
                ],
            ),
            TwoSlots {
                slots: vec!["/dev/nvme0n1p1", "/dev/sda1"],
                others: vec!["/dev/sdb1"],
            }
        );
        // No carrier beside the slots': none apart.
        assert_eq!(
            two_slots(&["sda"], [("sda", "/dev/sda1")]),
            TwoSlots {
                slots: vec!["/dev/sda1"],
                others: Vec::new(),
            }
        );
    }

    /// Verifies: REQ-BOOT-268. Technique: equivalence partitioning of a
    /// look's verdict -- two slots the root hash verifies on disks carrying
    /// the GUID, or any other -- with a stick carrying the GUID listed
    /// before the slots' disk and after it. Oracle: bootedesp's interdiff
    /// review 2, finding 3, and review 3, finding 1: a look that found two
    /// slots left no disk to show itself, so the trial of the start it
    /// stops is told so (`Unread::Twice`), never sent after a disk "still
    /// to show itself"; a look taken as `Looking` whatever it found fails
    /// it.
    #[test]
    fn a_look_that_found_two_slots_is_seen_as_twice_and_any_other_as_looking() {
        for carriers in [
            vec![("sdb", "/dev/sdb1"), ("sda", "/dev/sda1")],
            vec![("sda", "/dev/sda1"), ("sdb", "/dev/sdb1")],
        ] {
            let twice = looked(true, &["sda", "sda"], &carriers);
            let held = TwoSlots {
                slots: vec!["/dev/sda1"],
                others: vec!["/dev/sdb1"],
            };
            assert_eq!(twice, Seen::Twice(held.clone()));
            assert_eq!(twice.for_the_trial(), Err(Unread::Twice(&held)));
            let every: Vec<&str> = carriers.iter().map(|(_, carrier)| *carrier).collect();
            let looking = looked(false, &["sda"], &carriers);
            assert_eq!(looking, Seen::Looking(every.clone()));
            assert_eq!(looking.for_the_trial(), Err(Unread::Looking(&every[..])));
        }
        // A slot on each of two disks, a stick beside: both disks' carriers
        // the slots', the stick apart.
        assert_eq!(
            looked(
                true,
                &["sda", "nvme0n1"],
                &[
                    ("nvme0n1", "/dev/nvme0n1p1"),
                    ("sdb", "/dev/sdb1"),
                    ("sda", "/dev/sda1"),
                ],
            ),
            Seen::Twice(TwoSlots {
                slots: vec!["/dev/nvme0n1p1", "/dev/sda1"],
                others: vec!["/dev/sdb1"],
            })
        );
    }

    /// Verifies: REQ-BOOT-268. Technique: equivalence partitioning of what
    /// the search for the slot saw when a start stopped -- no look, a look
    /// before the patience was spent, the patience spent, a slot verified --
    /// and of how many disks carry the GUID. Oracle: the rule a carrier is
    /// read for the trial only where which disk the machine started from is
    /// known, by the verified slot or by the one carrier once every disk had
    /// the patience to show itself (decision 0067 as amended 2026-12-31).
    #[test]
    fn a_failed_start_s_trial_reads_an_esp_only_once_the_disk_it_started_from_is_known() {
        // A slot verified: its disk's carrier, whatever another carries.
        let verified = Seen::Verified(Carried {
            own: Some("/dev/sda1"),
            others: vec!["/dev/sdb1"],
        });
        assert_eq!(verified.for_the_trial(), Ok(&"/dev/sda1"));
        let elsewhere = Seen::Verified(Carried {
            own: None,
            others: vec!["/dev/sdb1"],
        });
        assert_eq!(
            elsewhere.for_the_trial(),
            Err(Unread::NotOnTheStartedDisk(&["/dev/sdb1"][..]))
        );
        // No slot verified, the patience spent: one carrier alone is read,
        // of two none, and none shown is none.
        assert_eq!(
            Seen::Spent(vec!["/dev/sda1"]).for_the_trial(),
            Ok(&"/dev/sda1")
        );
        // The search stopped at two slots the root hash verifies, before
        // its patience was spent: none read, whether two disks carry the
        // GUID or one holds both slots.
        let two_disks = TwoSlots {
            slots: vec!["/dev/sdb1", "/dev/sda1"],
            others: Vec::new(),
        };
        assert_eq!(
            Seen::Twice(two_disks.clone()).for_the_trial(),
            Err(Unread::Twice(&two_disks))
        );
        let one_disk = TwoSlots {
            slots: vec!["/dev/sda1"],
            others: vec!["/dev/sdb1"],
        };
        assert_eq!(
            Seen::Twice(one_disk.clone()).for_the_trial(),
            Err(Unread::Twice(&one_disk))
        );
        let several = Seen::Spent(vec!["/dev/sdb1", "/dev/sda1"]);
        assert_eq!(
            several.for_the_trial(),
            Err(Unread::Several(&["/dev/sdb1", "/dev/sda1"][..]))
        );
        assert_eq!(
            Seen::<&str>::Spent(vec![]).for_the_trial(),
            Err(Unread::NoneShown)
        );
        // Before the patience was spent, a lone carrier is not read: the
        // stick seen first, the machine's own disk still to show itself
        // (attack-r42-1).
        let early = Seen::Looking(vec!["/dev/sdb1"]);
        assert_eq!(
            early.for_the_trial(),
            Err(Unread::Looking(&["/dev/sdb1"][..]))
        );
        assert_eq!(
            Seen::<&str>::Looking(vec![]).for_the_trial(),
            Err(Unread::Looking(&[][..]))
        );
        assert_eq!(
            Seen::<&str>::default().for_the_trial(),
            Err(Unread::Unlooked)
        );
    }

    /// Each disk of `tables` carrying [`NAMED`] with its carrier, as its
    /// disk and the number of its partition, as the search for the slot
    /// gives them to [`carried`].
    fn numbered(
        tables: Vec<(&'static str, Vec<u8>, u32)>,
    ) -> Vec<(&'static str, (&'static str, u32))> {
        tables
            .into_iter()
            .filter_map(|(disk, entries, size)| {
                partition_number(&entries, size, NAMED).map(|number| (disk, (disk, number)))
            })
            .collect()
    }

    #[test]
    fn a_machine_id_is_thirty_two_lowercase_hex_digits_and_not_all_noughts() {
        let id = "4f2a9c1e7b3d4e5f8a6b0c1d2e3f4a5b";
        assert_eq!(
            machine_id(format!("{id}\n").as_bytes()),
            Some(id.to_owned())
        );
        assert_eq!(machine_id(id.as_bytes()), Some(id.to_owned()));
        for refused in [
            "4F2A9C1E7B3D4E5F8A6B0C1D2E3F4A5B\n",
            "4f2a9c1e7b3d4e5f8a6b0c1d2e3f4a5\n",
            "4f2a9c1e7b3d4e5f8a6b0c1d2e3f4a5bb\n",
            "00000000000000000000000000000000\n",
            "uninitialized\n",
            "",
            "4f2a9c1e-7b3d-4e5f-8a6b-0c1d2e3f\n",
        ] {
            assert_eq!(machine_id(refused.as_bytes()), None, "{refused:?}");
        }
        assert_eq!(machine_id(&[0xff; 32]), None);
    }

    #[test]
    fn a_fresh_machine_id_is_a_version_four_uuid_of_its_random_bytes() {
        let made = fresh_machine_id([0xff; 16]);
        assert_eq!(made, "ffffffffffff4fffbfffffffffffffff");
        assert_eq!(machine_id(made.as_bytes()), Some(made.clone()));
        let nought = fresh_machine_id([0; 16]);
        assert_eq!(nought, "00000000000040008000000000000000");
        assert!(machine_id(nought.as_bytes()).is_some(), "never all noughts");
    }

    #[test]
    fn what_stores_data_is_told_apart_from_what_does_not_by_its_class() {
        for storage in [
            "pci:v00001AF4d00001001sv00001AF4sd00000002bc01sc00i00",
            "pci:v0000144Dd0000A808sv0000144Dsd0000A801bc01sc08i02",
            "pci:v00008086d00002922sv00001AF4sd00001100bc01sc06i01",
            "pci:v00001B36d0000000Dsv00001AF4sd00001100bc0Csc03i30",
            "pci:v00001180d00000822sv0000103Csd00003088bc08sc05i01",
            "virtio:d00000002v00001AF4",
            "virtio:d00000008v00001AF4",
            "usb:v0781p5567d0100dc00dsc00dp00ic08isc06ip50in00",
            "scsi:t-0x00",
            "mmc:block",
        ] {
            assert!(holds_storage(storage), "{storage}");
        }
        for other in [
            "pci:v00001AF4d00001000sv00001AF4sd00000001bc02sc00i00",
            "pci:v00001234d00001111sv00001AF4sd00001100bc03sc00i00",
            "pci:v00008086d00007000sv00001AF4sd00001100bc06sc01i00",
            "virtio:d00000001v00001AF4",
            "usb:v0627p0001d0000dc00dsc00dp00ic03isc01ip02in00",
            "scsi:t-0x05",
            "acpi:PNP0303:",
            // No class at all, which no kernel writes: nothing to load for.
            "pci:v00001AF4d00001001sv00001AF4sd00000002",
        ] {
            assert!(!holds_storage(other), "{other}");
        }
    }
}
