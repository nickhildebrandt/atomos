// SPDX-License-Identifier: Apache-2.0

//! The hardware a machine has, read from what its kernel and its processor
//! say of it -- never from a tool, and never from what the firmware claims
//! beside the kernel: each dimension a requirement names, read the way that
//! measures it as the requirement means it.
//!
//! | Dimension | Read from | Why there |
//! | --- | --- | --- |
//! | Memory | `/sys/devices/system/memory`: the blocks online, times the block's size | What the firmware hands the operating system, as a virtual machine's memory is given and a machine's installed memory is: `MemTotal` of `/proc/meminfo` is that less what the kernel keeps for itself, so a machine with exactly the memory an image was measured in would read short of it. A block partly populated -- at the end of a machine's memory, where blocks are two gibibytes past 64 GiB -- counts whole, and a balloon a hypervisor inflated takes nothing off: both read more, never less |
//! | Processors | `/sys/devices/system/cpu/online` | The logical processors the scheduler runs on |
//! | The processor's capabilities | the CPUID instruction ([`crate::cpuid`]) | The processor's own answer, which needs no file of the kernel's |
//! | Virtualisation | `/sys/class/misc/kvm` | The kernel registers `/dev/kvm` only where VT-x or AMD-V is there and the firmware left it on |
//! | An IOMMU | an entry in `/sys/kernel/iommu_groups` | The kernel makes groups only where it uses an IOMMU -- none where the firmware describes none or the command line turns it off. Debian's kernel uses Intel's and AMD's by default, and groups Intel's integrated GPU too, in a one-to-one domain |
//! | TPM 2.0 | `tpm_version_major` of a TPM in `/sys/class/tpm` | The kernel's own word on the TPM's version |
//! | UEFI | `/sys/firmware/efi` | The kernel makes it where UEFI started it |
//! | Secure Boot | the variables `SecureBoot` and `SetupMode` in efivarfs | The firmware's word on whether it has Secure Boot, and whether it enforces it ([`SecureBoot`]) |
//! | Disks | `/sys/block`: each with a device under it, fixed in the machine, by its size and which disk it is -- its serial as udev spells it ([`crate::serial`]), else its kernel's name, and an `NVMe` namespace's own NGUID, EUI-64 or number beside it ([`Disk::identity`], [`Disk::namespace`]) -- and what it is: its class, sectors, write cache, zone model, error recovery control, RAID, controller, place and model ([`crate::disk`]) | A disk of the machine's own: a loop, a RAM disk, a mapped device, and a disk anybody can put in or take out -- on USB, an SD card, Thunderbolt, IEEE 1394, or removable, as the installer and the pools tell it ([`crate::transport`]) -- are none. A disk is on `NVMe` by the controller above it in sysfs, never by its name, and only where that controller is on PCI Express: a namespace lent over a fabric is another machine's disk ([`crate::transport::nvme`]) |
//! | Network ports | `/sys/class/net`: each with a device under it, Ethernet, not wireless, no modem, no virtual function, no switch's conduit | A wired socket of the machine's own: a bridge, a bond, a VLAN, a radio, a mobile modem's interface (`DEVTYPE=wwan`), an SR-IOV virtual function (`device/physfn`) and the interface a DSA switch hangs off (`dsa`) are none -- the switch's own ports are |
//! | Graphics cards | `/sys/bus/pci/devices`: each function of the display class, by its vendor and device, and its model where udev's hardware database named it ([`crate::graphics`]) | The configuration space's own identifiers, which say the card whether a driver took it or not -- an NVIDIA card has none on atomos (decision 0407) -- and the capability `graphics` where one of them is not NVIDIA's or there is none |
//!
//! The files are read under a root, `/` on a machine, so that a test can
//! lay out a machine of its own; what the kernel writes in each is read by
//! [`crate::sysfs`], which is fuzzed.
//!
//! What is read is recorded as text, a line a dimension, a disk or a port
//! a line of its own, which [`read`] reads and nothing else -- where a
//! program confined from the hardware, the updater's writer, holds a
//! version to what a program that sees it read. A name the kernel was
//! given in any bytes is written with each byte that is no printable ASCII
//! -- and the backslash -- as `\xNN`:
//!
//! ```text
//! memory 2147483648
//! cores 2
//! capabilities x86-64-v3,aes,tpm-2.0,uefi,secure-boot,graphics
//! secure-boot on
//! disk vda 21474836480 vd-serial-1 virtual host host host host host controller=0000:00:05.0
//! disk nvme0n1 256060514304 S6EUNX0R123456 nvme 512/512 write-back not-reported not-reported no-raid namespace=1 controller=0000:00:04.0 port=pci-0000:00:04.0-nvme-1 model=Samsung\x20SSD\x20980\x20PRO\x20256GB
//! port enp0s2
//! graphics 0000:00:02.0 8086:a7a0
//! ```

use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::capability::Capability;
use crate::disk::Disk;
use crate::sysfs::SecureBoot;

/// Where a machine's hardware is recorded for a program confined from it --
/// the updater's writer, which holds a version to it: the runtime directory
/// of the unit that reads it (`atomos-update hardware`).
pub const RECORDED: &str = "/run/atomos-update-hardware";

/// The record's name in [`RECORDED`].
pub const RECORD: &str = "inventory";

/// Where the kernel lists the memory blocks, under the root.
const MEMORY: &str = "sys/devices/system/memory";

/// The processors online, under the root.
const ONLINE: &str = "sys/devices/system/cpu/online";

/// The device the kernel registers as `/dev/kvm`, under the root.
const KVM: &str = "sys/class/misc/kvm";

/// The IOMMU groups the kernel made, under the root.
const IOMMU_GROUPS: &str = "sys/kernel/iommu_groups";

/// The TPMs the kernel found, under the root.
pub(crate) const TPMS: &str = "sys/class/tpm";

/// Where the kernel says UEFI started it, under the root.
const EFI: &str = "sys/firmware/efi";

/// The EFI global variables that say whether the firmware has Secure Boot
/// and enforces it, under the root.
const SECURE_BOOT: [&str; 2] = [
    "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c",
    "sys/firmware/efi/efivars/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c",
];

/// The block devices, under the root.
pub(crate) const BLOCKS: &str = "sys/block";

/// The network interfaces, under the root.
const INTERFACES: &str = "sys/class/net";

/// `ARPHRD_ETHER`, an interface's `type` for Ethernet.
const ETHERNET: u64 = 1;

/// The most of any one of these files read: none is a page.
pub(crate) const LARGEST_FILE: u64 = 64 << 10;

/// What a machine has.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Inventory {
    /// The memory the firmware hands the operating system, in bytes.
    pub memory: u64,
    /// The logical processors online.
    pub cores: u32,
    /// What the processor and the platform can do.
    pub capabilities: BTreeSet<Capability>,
    /// Whether the firmware has Secure Boot, and enforces it: the
    /// capability [`Capability::SecureBoot`] wherever it is not
    /// [`SecureBoot::Absent`].
    pub secure_boot: SecureBoot,
    /// Its disks, by name.
    pub disks: Vec<Disk>,
    /// Its wired network ports, by the kernel's name for each.
    pub ports: Vec<String>,
    /// Its graphics cards, by their PCI addresses: the capability
    /// [`Capability::Graphics`] wherever one of them is drawn on
    /// ([`crate::graphics::drawn_on`]).
    pub graphics: Vec<crate::graphics::Card>,
}

/// Nothing: what a machine whose hardware was not read is known to have.
impl Default for Inventory {
    fn default() -> Self {
        Self {
            memory: 0,
            cores: 0,
            capabilities: BTreeSet::new(),
            secure_boot: SecureBoot::Absent,
            disks: Vec::new(),
            ports: Vec::new(),
            graphics: Vec::new(),
        }
    }
}

/// Why a machine's hardware was not read.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// A file or directory of the kernel's that could not be read.
    #[error("{} cannot be read", path.display())]
    File {
        /// Where.
        path: PathBuf,
        /// Why not.
        #[source]
        source: std::io::Error,
    },
    /// What the kernel wrote there is not what the kernel writes.
    #[error("{} says {said:?}, which is not what the kernel writes there", path.display())]
    Malformed {
        /// Where.
        path: PathBuf,
        /// What it says.
        said: String,
    },
    /// An SMBIOS structure the firmware handed over that is no whole
    /// Memory Device ([`crate::smbios`]).
    #[error("{} is no memory device as SMBIOS describes one", path.display())]
    MemoryDevice {
        /// Where.
        path: PathBuf,
        /// Why not.
        #[source]
        source: crate::smbios::Error,
    },
    /// A Secure Boot variable whose data is no run of signature lists
    /// ([`crate::signatures`]).
    #[error("{} holds no signature lists as UEFI lays them out", path.display())]
    SignatureLists {
        /// Where.
        path: PathBuf,
        /// Why not.
        #[source]
        source: crate::signatures::Error,
    },
    /// A part whose key or a value is longer than a record of the parts
    /// writes one ([`crate::parts`]).
    #[error("{} says more of a part than a record of the parts writes", path.display())]
    Oversized {
        /// Where.
        path: PathBuf,
        /// Which part.
        #[source]
        source: crate::parts::Oversized,
    },
}

impl Unread {
    /// The file it names.
    #[must_use]
    pub fn path(&self) -> &Path {
        match self {
            Self::File { path, .. }
            | Self::Malformed { path, .. }
            | Self::MemoryDevice { path, .. }
            | Self::SignatureLists { path, .. }
            | Self::Oversized { path, .. } => path,
        }
    }
}

impl Inventory {
    /// Its lines, the one way each is written: what [`read`] reads.
    #[must_use]
    pub fn lines(&self) -> String {
        use std::fmt::Write as _;
        let capabilities: Vec<&str> = self
            .capabilities
            .iter()
            .map(|capability| capability.word())
            .collect();
        let mut text = format!(
            "memory {}\ncores {}\ncapabilities {}\nsecure-boot {}\n",
            self.memory,
            self.cores,
            if capabilities.is_empty() {
                "none".to_owned()
            } else {
                capabilities.join(",")
            },
            self.secure_boot.word()
        );
        for disk in &self.disks {
            let _ = writeln!(text, "{}", disk.line());
        }
        for port in &self.ports {
            let _ = writeln!(text, "port {port}");
        }
        for card in &self.graphics {
            let _ = writeln!(text, "graphics {}", card.words());
        }
        text
    }

    /// What it has, as a level of what an image needs is said: its memory
    /// (the boot's among it), processors, capabilities, disks by size, the
    /// largest first, the largest on `NVMe`, and ports counted -- what
    /// [`crate::judged`] holds a level to.
    #[must_use]
    pub fn level(&self) -> crate::requirements::Level {
        let mut disks: Vec<u64> = self.disks.iter().map(|disk| disk.bytes).collect();
        disks.sort_unstable_by(|one, another| another.cmp(one));
        crate::requirements::Level {
            boot: self.memory,
            memory: self.memory,
            cores: self.cores,
            capabilities: self.capabilities.clone(),
            disks,
            nvme: self
                .disks
                .iter()
                .filter(|disk| disk.on_nvme())
                .map(|disk| disk.bytes)
                .max()
                .unwrap_or(0),
            ports: u32::try_from(self.ports.len()).unwrap_or(u32::MAX),
        }
    }

    /// Its rows as a summary shows them, a dimension a row, in the order of
    /// [`Requirements::rows`](crate::requirements::Requirements::rows), and
    /// Secure Boot's state last: what it has rounded down, never past it.
    #[must_use]
    pub fn rows(&self) -> Vec<[String; 2]> {
        let or_none = |listed: Vec<String>| {
            if listed.is_empty() {
                "none".to_owned()
            } else {
                listed.join(", ")
            }
        };
        let disks = self
            .disks
            .iter()
            .map(|disk| {
                format!(
                    "{} of {}{}",
                    disk.name,
                    crate::requirements::gigabytes_down(disk.bytes),
                    if disk.on_nvme() { " on NVMe" } else { "" }
                )
            })
            .collect();
        vec![
            [
                "Memory".to_owned(),
                crate::requirements::mebibytes_down(self.memory),
            ],
            ["Processors".to_owned(), self.cores.to_string()],
            [
                "Capabilities".to_owned(),
                or_none(self.capabilities.iter().map(ToString::to_string).collect()),
            ],
            ["Disks".to_owned(), or_none(disks)],
            ["Network ports".to_owned(), or_none(self.ports.clone())],
            [
                "Graphics cards".to_owned(),
                or_none(self.graphics.iter().map(ToString::to_string).collect()),
            ],
            ["Secure Boot".to_owned(), self.secure_boot.to_string()],
        ]
    }

    /// What the machine whose root is `root` has, its processor offering
    /// `processor` ([`crate::cpuid::capabilities`] on a machine).
    ///
    /// # Errors
    ///
    /// [`Unread`], naming the file, for any dimension that could not be
    /// read: a machine whose hardware is not known is never judged to meet
    /// a requirement.
    pub fn of(root: &Path, processor: BTreeSet<Capability>) -> Result<Self, Unread> {
        let secure_boot = secure_boot(root)?;
        let graphics = crate::graphics::cards(root)?;
        let platform = [
            (Capability::Virtualisation, root.join(KVM).exists()),
            (
                Capability::Iommu,
                !entries(&root.join(IOMMU_GROUPS), true)?.is_empty(),
            ),
            (Capability::Tpm2, tpm2(&root.join(TPMS))?),
            (Capability::Uefi, root.join(EFI).is_dir()),
            (Capability::SecureBoot, secure_boot != SecureBoot::Absent),
            (Capability::Graphics, crate::graphics::drawn_on(&graphics)),
        ];
        let mut capabilities = processor;
        capabilities.extend(
            platform
                .into_iter()
                .filter_map(|(capability, has)| has.then_some(capability)),
        );
        let online = root.join(ONLINE);
        let said = text(&online)?;
        let cores = crate::cpulist::read(&said).map_err(|_| malformed(&online, &said))?;
        Ok(Self {
            memory: memory(root)?,
            cores,
            capabilities,
            secure_boot,
            disks: crate::disk::disks(root)?,
            ports: ports(&root.join(INTERFACES))?,
            graphics,
        })
    }
}

/// Why a recorded inventory does not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A line that is not the one expected there.
    #[error("line {line} of the hardware's record is not {expected}")]
    Line {
        /// Its number, from one.
        line: usize,
        /// What was expected there.
        expected: &'static str,
    },
}

/// The longest record read: a line a disk and a port, and a machine with a
/// thousand of each well inside it.
pub const LARGEST: usize = 256 << 10;

/// The inventory `text` records: its memory, processors, capabilities and
/// Secure Boot's state, then each disk as [`Disk::line`] writes it, each
/// port and each graphics card, in the order they were read, each line in
/// its one way of being written. A card is recorded by its identifiers
/// alone, never its model; the capability `graphics` is read as the
/// capabilities' line says it, which is what a machine is judged by.
///
/// # Errors
///
/// [`Error::Line`] for the first line that is not what is expected there,
/// or a record longer than [`LARGEST`].
pub fn read(text: &str) -> Result<Inventory, Error> {
    let refused = |line, expected| Error::Line { line, expected };
    if text.len() > LARGEST {
        return Err(refused(1, "within the bound of a record"));
    }
    // Each line by its number, none for one with no end; an empty text is
    // a first line with none.
    let all: Vec<Option<&str>> = text
        .split_inclusive('\n')
        .map(|line| line.strip_suffix('\n'))
        .collect();
    let mut lines = (1..).zip(all.iter().copied());
    let mut header = 0;
    let mut value = |key: &str, expected: &'static str| {
        header += 1;
        let (line, whole) = lines.next().unwrap_or((header, None));
        whole
            .and_then(|whole| whole.strip_prefix(key))
            .and_then(|rest| rest.strip_prefix(' '))
            .ok_or(refused(line, expected))
            .map(|rest| (line, rest))
    };
    let (line, memory) = value("memory", "the memory, `memory <bytes>`")?;
    let memory = number(memory).ok_or(refused(line, "the memory, `memory <bytes>`"))?;
    let (line, cores) = value("cores", "the processors, `cores <count>`")?;
    let cores = number(cores)
        .and_then(|cores| u32::try_from(cores).ok())
        .ok_or(refused(line, "the processors, `cores <count>`"))?;
    let expected = "the capabilities, `capabilities <word,...>` in their order";
    let (line, capabilities) = value("capabilities", expected)?;
    let capabilities: BTreeSet<Capability> = if capabilities == "none" {
        BTreeSet::new()
    } else {
        capabilities
            .split(',')
            .map(|word| word.parse().ok())
            .collect::<Option<Vec<Capability>>>()
            .filter(|read| read.windows(2).all(|pair| pair[0] < pair[1]))
            .ok_or(refused(line, expected))?
            .into_iter()
            .collect()
    };
    let expected = "Secure Boot's state, `secure-boot <absent|setup-mode|off|on>`, which the \
                    capability secure-boot is listed with wherever it is not absent";
    let (line, state) = value("secure-boot", expected)?;
    let secure_boot = SecureBoot::ALL
        .into_iter()
        .find(|known| known.word() == state)
        .filter(|known| {
            (*known != SecureBoot::Absent) == capabilities.contains(&Capability::SecureBoot)
        })
        .ok_or(refused(line, expected))?;
    let mut inventory = Inventory {
        memory,
        cores,
        capabilities,
        secure_boot,
        disks: Vec::new(),
        ports: Vec::new(),
        graphics: Vec::new(),
    };
    listed(&mut inventory, &all)?;
    Ok(inventory)
}

/// The disks, ports and graphics cards of a record after its four lines of
/// the machine, into `inventory`: each kind after the one before it, each
/// line in its one way of being written.
///
/// # Errors
///
/// [`Error::Line`] for the first line that is not what is expected there.
fn listed(inventory: &mut Inventory, all: &[Option<&str>]) -> Result<(), Error> {
    let refused = |line, expected| Error::Line { line, expected };
    for (line, whole) in (1..).zip(all.iter().copied()).skip(4) {
        let expected = "a disk, `disk <name> <bytes> <identity> <class> <logical>/<physical> \
                        <cache> <zones> <recovery> <raid> [<key>=<value>...]`, a port after \
                        them, `port <name>`, or a graphics card after those, `graphics \
                        <address> <vendor>:<device>`";
        let whole = whole.ok_or(refused(line, expected))?;
        if let Some(card) = whole
            .strip_prefix("graphics ")
            .and_then(crate::graphics::Card::read)
        {
            inventory.graphics.push(card);
            continue;
        }
        if let Some(port) = whole
            .strip_prefix("port ")
            .filter(|port| named(port) && inventory.graphics.is_empty())
        {
            inventory.ports.push(port.to_owned());
            continue;
        }
        let disk = whole
            .strip_prefix("disk ")
            .filter(|_| inventory.ports.is_empty() && inventory.graphics.is_empty())
            .and_then(Disk::from_line)
            .ok_or(refused(line, expected))?;
        inventory.disks.push(disk);
    }
    Ok(())
}

/// Whether `name` is a name as [`escaped`] writes one: printable ASCII, no
/// space, each backslash the start of an escape `\xNN` of two small
/// hexadecimal digits, at most a page.
pub(crate) fn named(name: &str) -> bool {
    let bytes = name.as_bytes();
    let mut at = 0;
    while let Some(byte) = bytes.get(at) {
        if *byte == b'\\' {
            let escape = bytes.get(at + 1..at + 4);
            let hexadecimal = |digit: &u8| digit.is_ascii_digit() || (b'a'..=b'f').contains(digit);
            if !escape
                .is_some_and(|escape| escape[0] == b'x' && escape[1..].iter().all(hexadecimal))
            {
                return false;
            }
            at += 4;
        } else if byte.is_ascii_graphic() {
            at += 1;
        } else {
            return false;
        }
    }
    !name.is_empty() && name.len() <= 4096
}

/// `name` as a record writes it: each byte that is no printable ASCII, and
/// the backslash, as `\xNN` -- the kernel names an interface in any bytes
/// but `/`, `:` and white space, and a disk as its driver likes.
#[must_use]
pub fn escaped(name: &OsStr) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for byte in name.as_bytes() {
        if byte.is_ascii_graphic() && *byte != b'\\' {
            out.push(char::from(*byte));
        } else {
            let _ = write!(out, "\\x{byte:02x}");
        }
    }
    out
}

/// The bytes `text`, a name as [`escaped`] writes one, stands for: each
/// `\xNN` the byte it names, every other byte itself.
#[must_use]
pub fn unescaped(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while let Some(byte) = bytes.get(at) {
        let escape = bytes
            .get(at + 2..at + 4)
            .filter(|_| *byte == b'\\' && bytes.get(at + 1) == Some(&b'x'))
            .and_then(|digits| std::str::from_utf8(digits).ok())
            .and_then(|digits| u8::from_str_radix(digits, 16).ok());
        if let Some(escaped) = escape {
            out.push(escaped);
            at += 4;
        } else {
            out.push(*byte);
            at += 1;
        }
    }
    out
}

/// A decimal number written without a leading nought.
pub(crate) fn number(text: &str) -> Option<u64> {
    let canonical = !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    canonical.then(|| text.parse().ok()).flatten()
}

/// The memory the machine whose root is `root` was given: what the blocks
/// under its `/sys/devices/system/memory` hold that are online -- the
/// memory its hardware is judged by, which the acceptance runs read too
/// (measurement 0240).
///
/// # Errors
///
/// [`Unread`], naming the file.
pub fn memory(root: &Path) -> Result<u64, Unread> {
    let memory = root.join(MEMORY);
    let size_at = memory.join("block_size_bytes");
    let said = text(&size_at)?;
    let size = crate::sysfs::block_size(&said).ok_or_else(|| malformed(&size_at, &said))?;
    let mut online: u64 = 0;
    for block in entries(&memory, false)? {
        let Some(number) = block.to_str().and_then(|name| name.strip_prefix("memory")) else {
            continue;
        };
        if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let state_at = memory.join(&block).join("online");
        let state = text(&state_at)?;
        if crate::sysfs::switch(&state).ok_or_else(|| malformed(&state_at, &state))? {
            online += 1;
        }
    }
    Ok(online.saturating_mul(size))
}

/// Whether a TPM under `tpms` says it is a TPM 2.0.
fn tpm2(tpms: &Path) -> Result<bool, Unread> {
    for tpm in entries(tpms, true)? {
        let at = tpms.join(&tpm).join("tpm_version_major");
        if !at.is_file() {
            continue;
        }
        if crate::sysfs::count(&text(&at)?) == Some(2) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether the firmware of the machine under `root` has Secure Boot and
/// enforces it, as its variables say.
pub(crate) fn secure_boot(root: &Path) -> Result<SecureBoot, Unread> {
    let [enforced, setup] = SECURE_BOOT.map(|variable| {
        let at = root.join(variable);
        match std::fs::read(&at) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(Unread::File { path: at, source }),
        }
    });
    let (enforced, setup) = (enforced?, setup?);
    crate::sysfs::secure_boot(enforced.as_deref(), setup.as_deref()).ok_or_else(|| {
        malformed(
            &root.join(SECURE_BOOT[0]),
            &format!("{enforced:?} and SetupMode {setup:?}"),
        )
    })
}

/// Whether the block device at `at` is a disk of the machine's own: one
/// with a device under it, fixed in the machine.
pub(crate) fn mine(at: &Path) -> bool {
    at.join("device").exists() && crate::transport::external(at, at).is_none()
}

/// How many bytes the disk at `at` holds: the kernel's size is in sectors
/// of 512 bytes, whatever the disk's own sector is
/// (`Documentation/ABI/stable/sysfs-block`).
pub(crate) fn bytes_of(at: &Path) -> Result<u64, Unread> {
    let size_at = at.join("size");
    let said = text(&size_at)?;
    let sectors = crate::sysfs::count(&said).ok_or_else(|| malformed(&size_at, &said))?;
    Ok(sectors.saturating_mul(512))
}

/// The bytes of the file at `path`; none where there is none, and refused
/// where it is longer than [`LARGEST_FILE`], which no file read here is.
pub(crate) fn bytes(path: &Path) -> Result<Option<Vec<u8>>, Unread> {
    use std::io::Read as _;
    let unread = |source| Unread::File {
        path: path.to_path_buf(),
        source,
    };
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(unread(error)),
    };
    let mut read = Vec::new();
    file.take(LARGEST_FILE + 1)
        .read_to_end(&mut read)
        .map_err(unread)?;
    if u64::try_from(read.len()).unwrap_or(u64::MAX) > LARGEST_FILE {
        return Err(malformed(path, &format!("more than {LARGEST_FILE} bytes")));
    }
    Ok(Some(read))
}

/// What the file at `path` says, as a value: without its line's end and
/// the padding at either end; none where there is no file or it says
/// nothing.
pub(crate) fn said(path: &Path) -> Result<Option<Vec<u8>>, Unread> {
    Ok(bytes(path)?.and_then(|mut read| {
        if read.last() == Some(&b'\n') {
            read.pop();
        }
        trimmed(&read)
    }))
}

/// `value` without the spaces padding it at either end; none where nothing
/// is left.
pub(crate) fn trimmed(value: &[u8]) -> Option<Vec<u8>> {
    let kept = value.trim_ascii();
    (!kept.is_empty()).then(|| kept.to_vec())
}

/// The wired ports under `interfaces`: each with a device under it,
/// Ethernet, and no radio, no modem, no virtual function and no switch's
/// conduit.
fn ports(interfaces: &Path) -> Result<Vec<String>, Unread> {
    let mut ports = Vec::new();
    for name in entries(interfaces, true)? {
        let at = interfaces.join(&name);
        let other = ["wireless", "phy80211", "dsa", "device/physfn"]
            .iter()
            .any(|marks| at.join(marks).exists());
        if !at.join("device").exists() || other {
            continue;
        }
        let uevent_at = at.join("uevent");
        if uevent_at.is_file() && crate::sysfs::device_type(&text(&uevent_at)?) == Some("wwan") {
            continue;
        }
        let type_at = at.join("type");
        let said = text(&type_at)?;
        if crate::sysfs::count(&said).ok_or_else(|| malformed(&type_at, &said))? == ETHERNET {
            ports.push(escaped(&name));
        }
    }
    Ok(ports)
}

/// The names in `directory`, in their order; none where it is not there
/// and `may_lack` says a machine may lack it.
pub(crate) fn entries(directory: &Path, may_lack: bool) -> Result<Vec<OsString>, Unread> {
    let unread = |source| Unread::File {
        path: directory.to_path_buf(),
        source,
    };
    let listed = match std::fs::read_dir(directory) {
        Ok(listed) => listed,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && may_lack => {
            return Ok(Vec::new());
        }
        Err(error) => return Err(unread(error)),
    };
    let mut names = Vec::new();
    for entry in listed {
        names.push(entry.map_err(unread)?.file_name());
    }
    names.sort();
    Ok(names)
}

/// The text of the kernel's file at `path`.
pub(crate) fn text(path: &Path) -> Result<String, Unread> {
    use std::io::Read as _;
    let unread = |source| Unread::File {
        path: path.to_path_buf(),
        source,
    };
    let mut said = String::new();
    std::fs::File::open(path)
        .map_err(unread)?
        .take(LARGEST_FILE)
        .read_to_string(&mut said)
        .map_err(unread)?;
    Ok(said)
}

/// [`Unread::Malformed`] for `said` at `path`.
pub(crate) fn malformed(path: &Path, said: &str) -> Unread {
    Unread::Malformed {
        path: path.to_path_buf(),
        said: said.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use proptest::prelude::*;

    use super::{Disk, Inventory, SecureBoot, Unread};
    use crate::capability::Capability;
    use crate::disk::Class;
    use crate::disk::tests::plain;

    /// What the processor of every test machine offers.
    fn processor() -> std::collections::BTreeSet<Capability> {
        [Capability::MicroarchitectureLevel, Capability::Aes].into()
    }

    /// Writes `contents` at `path` under `root`, its directories made.
    fn put(root: &Path, path: &str, contents: impl AsRef<[u8]>) {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("a parent")).expect("directories");
        std::fs::write(at, contents).expect("written");
    }

    /// An `NVMe` namespace of 256 GB, nvme0n1, beneath its controller, nvme0,
    /// a device of the class nvme, as sysfs nests them, and linked from
    /// sys/block.
    fn namespace(at: &Path) {
        let controller = "sys/devices/pci0000:00/0000:00:04.0/nvme/nvme0";
        put(
            at,
            &format!("{controller}/nvme0n1/device/vendor"),
            "0x1b36\n",
        );
        put(at, &format!("{controller}/nvme0n1/size"), "500118192\n");
        put(at, &format!("{controller}/nvme0n1/removable"), "0\n");
        // QEMU's NVMe controller, a PCI function of the class NVMe, with a
        // volatile write cache: QEMU's `write-cache` is on by default.
        crate::disk::tests::link(
            at,
            "sys/bus/pci",
            "sys/devices/pci0000:00/0000:00:04.0/subsystem",
        );
        put(
            at,
            "sys/devices/pci0000:00/0000:00:04.0/class",
            "0x010802\n",
        );
        atomos_testkit::disks::queue(
            at,
            &format!("{controller}/nvme0n1"),
            (false, 512, 512),
            ("write back", "none"),
        );
        // On PCI Express, a disk of the machine's own (decision 0099).
        put(at, &format!("{controller}/transport"), "pcie\n");
        std::fs::create_dir_all(at.join("sys/class/nvme")).expect("made");
        std::os::unix::fs::symlink(
            at.join("sys/class/nvme"),
            at.join(controller).join("subsystem"),
        )
        .expect("linked");
        std::os::unix::fs::symlink(
            at.join(controller).join("nvme0n1"),
            at.join("sys/block/nvme0n1"),
        )
        .expect("linked");
    }

    /// The virtio disks `vda` and `vdb` under `at`, beneath their virtio
    /// devices on the bus virtio, each beneath its PCI function, as sysfs
    /// nests them.
    fn virtio_disks(at: &Path) {
        for (slot, name) in [(5, "vda"), (6, "vdb")] {
            let function = format!("sys/devices/pci0000:00/0000:00:0{slot}.0");
            let device = format!("{function}/virtio{slot}/block/{name}");
            crate::disk::tests::link(
                at,
                "sys/bus/virtio",
                &format!("{function}/virtio{slot}/subsystem"),
            );
            crate::disk::tests::link(at, "sys/bus/pci", &format!("{function}/subsystem"));
            put(at, &format!("{function}/class"), "0x010000\n");
            crate::disk::tests::link(at, &device, &format!("sys/block/{name}"));
            atomos_testkit::disks::queue(at, &device, (true, 512, 512), ("write back", "none"));
        }
    }

    /// A hybrid laptop's two graphics cards under `at`, and the NVIDIA
    /// card's HDMI audio, which is no graphics card.
    fn functions(at: &Path) {
        for (function, class, vendor, device) in [
            ("0000:00:02.0", "0x030000", "0x8086", "0xa7a0"),
            ("0000:01:00.0", "0x030200", "0x10de", "0x25a2"),
            ("0000:01:00.1", "0x040300", "0x10de", "0x2291"),
        ] {
            for (file, said) in [("class", class), ("vendor", vendor), ("device", device)] {
                put(
                    at,
                    &format!("sys/bus/pci/devices/{function}/{file}"),
                    format!("{said}\n"),
                );
            }
        }
    }

    /// A machine as QEMU's Q35 with OVMF under Secure Boot, KVM, an IOMMU, a
    /// vTPM, an `NVMe` namespace of 256 GB, two virtio disks, a removable
    /// disk, a disk on USB, two virtio cards, a bridge, a radio, a modem, a
    /// virtual function, a switch's conduit and a port of a name in UTF-8
    /// shows it to Linux.
    fn machine() -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("a directory");
        let at = root.path();
        put(at, "sys/devices/system/cpu/online", "0-1\n");
        put(
            at,
            "sys/devices/system/memory/block_size_bytes",
            "8000000\n",
        );
        for (block, online) in [(0, "1"), (1, "1"), (2, "0"), (10, "1")] {
            put(
                at,
                &format!("sys/devices/system/memory/memory{block}/online"),
                format!("{online}\n"),
            );
        }
        put(
            at,
            "sys/devices/system/memory/auto_online_blocks",
            "online\n",
        );
        std::fs::create_dir_all(at.join("sys/devices/system/memory/memoryx")).expect("made");
        std::fs::create_dir_all(at.join("sys/devices/system/memory/memory")).expect("made");
        put(at, "sys/class/misc/kvm/dev", "10:232\n");
        std::fs::create_dir_all(at.join("sys/kernel/iommu_groups/0/devices")).expect("made");
        put(at, "sys/class/tpm/tpm0/tpm_version_major", "2\n");
        std::fs::create_dir_all(at.join("sys/class/tpm/tpmrm0")).expect("made");
        put(at, super::SECURE_BOOT[0], b"\x06\0\0\0\x01");
        put(at, super::SECURE_BOOT[1], b"\x06\0\0\0\0");
        virtio_disks(at);
        functions(at);
        for (name, sectors, removable) in [
            ("vda", "41943040", "0"),
            ("vdb", "83886080", "0"),
            ("sda", "1000", "1"),
            ("sdb", "2000", "0"),
        ] {
            put(at, &format!("sys/block/{name}/device/vendor"), "0x1af4\n");
            put(
                at,
                &format!("sys/block/{name}/size"),
                format!("{sectors}\n"),
            );
            put(
                at,
                &format!("sys/block/{name}/removable"),
                format!("{removable}\n"),
            );
        }
        // vda says its serial, as virtio's driver does; vdb says none.
        put(at, "sys/block/vda/serial", "vd-serial-1\n");
        // sdb on USB: a disk anybody can take out, though not removable.
        std::fs::create_dir_all(at.join("bus/usb")).expect("made");
        std::os::unix::fs::symlink(at.join("bus/usb"), at.join("sys/block/sdb/subsystem"))
            .expect("linked");
        put(at, "sys/block/loop0/size", "0\n");
        namespace(at);
        for (name, kind, device, marks) in [
            ("enp0s2", "1", true, None),
            ("enp0s3", "1", true, None),
            ("br0", "1", false, None),
            ("wlan0", "1", true, Some("phy80211/name")),
            ("wwan0", "1", true, Some("uevent")),
            ("enp1s0v0", "1", true, Some("device/physfn/vendor")),
            ("eth0", "1", true, Some("dsa/tagging")),
            ("ib0", "32", true, None),
            ("lo", "772", false, None),
        ] {
            put(
                at,
                &format!("sys/class/net/{name}/type"),
                format!("{kind}\n"),
            );
            if device {
                put(
                    at,
                    &format!("sys/class/net/{name}/device/vendor"),
                    "0x1af4\n",
                );
            }
            if let Some(marks) = marks {
                let said = if marks == "uevent" {
                    "INTERFACE=wwan0\nDEVTYPE=wwan\n"
                } else {
                    "x\n"
                };
                put(at, &format!("sys/class/net/{name}/{marks}"), said);
            }
        }
        // A port renamed in UTF-8, and one whose uevent names no modem.
        let utf8 = at.join("sys/class/net/w\u{e4}n");
        std::fs::create_dir_all(utf8.join("device")).expect("made");
        std::fs::write(utf8.join("type"), "1\n").expect("written");
        std::fs::write(utf8.join("uevent"), "INTERFACE=w\u{e4}n\n").expect("written");
        root
    }

    #[test]
    fn a_machine_is_read_as_its_kernel_shows_it() {
        let root = machine();
        let read = Inventory::of(root.path(), processor())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            read,
            Inventory {
                memory: 3 * (128 << 20),
                cores: 2,
                capabilities: [
                    Capability::MicroarchitectureLevel,
                    Capability::Aes,
                    Capability::Virtualisation,
                    Capability::Iommu,
                    Capability::Tpm2,
                    Capability::Uefi,
                    Capability::SecureBoot,
                    Capability::Graphics,
                ]
                .into(),
                secure_boot: SecureBoot::On,
                disks: vec![
                    Disk {
                        controller: Some("0000:00:04.0".to_owned()),
                        ..plain("nvme0n1", 256_060_514_304, Class::Nvme)
                    },
                    Disk {
                        identity: crate::disk::Identity::Serial("vd-serial-1".to_owned()),
                        controller: Some("0000:00:05.0".to_owned()),
                        ..plain("vda", 20 << 30, Class::Virtual)
                    },
                    Disk {
                        controller: Some("0000:00:06.0".to_owned()),
                        ..plain("vdb", 40 << 30, Class::Virtual)
                    },
                ],
                ports: vec![
                    "enp0s2".to_owned(),
                    "enp0s3".to_owned(),
                    "w\\xc3\\xa4n".to_owned()
                ],
                graphics: vec![
                    crate::graphics::Card {
                        address: "0000:00:02.0".to_owned(),
                        vendor: 0x8086,
                        device: 0xa7a0,
                        model: None,
                    },
                    crate::graphics::Card {
                        address: "0000:01:00.0".to_owned(),
                        vendor: 0x10de,
                        device: 0x25a2,
                        model: None,
                    },
                ],
            }
        );
        // As a level, the disks the largest first, and the largest on NVMe.
        let level = read.level();
        assert_eq!(level.disks, [256_060_514_304, 40 << 30, 20 << 30]);
        assert_eq!(level.nvme, 256_060_514_304);
        assert_eq!(
            (level.memory, level.boot, level.ports),
            (3 << 27, 3 << 27, 3)
        );
    }

    #[test]
    fn a_platform_without_a_tpm_2_0_or_uefi_lacks_them() {
        let root = machine();
        let at = root.path();
        std::fs::remove_dir_all(at.join("sys/firmware")).expect("removed");
        put(at, "sys/class/tpm/tpm0/tpm_version_major", "1\n");
        std::fs::remove_dir_all(at.join("sys/kernel/iommu_groups/0")).expect("removed");
        std::fs::remove_dir_all(at.join("sys/class/misc")).expect("removed");
        let read = Inventory::of(at, processor()).expect("read");
        for lacking in [
            Capability::Tpm2,
            Capability::Uefi,
            Capability::SecureBoot,
            Capability::Iommu,
            Capability::Virtualisation,
        ] {
            assert!(!read.capabilities.contains(&lacking), "{lacking}");
        }
        assert_eq!(read.secure_boot, SecureBoot::Absent);
        // No TPM at all, no disk and no network: none of each.
        std::fs::remove_dir_all(at.join("sys/class/tpm")).expect("removed");
        std::fs::remove_dir_all(at.join("sys/block")).expect("removed");
        std::fs::remove_dir_all(at.join("sys/class/net")).expect("removed");
        std::fs::remove_dir_all(at.join("sys/kernel/iommu_groups")).expect("removed");
        let read = Inventory::of(at, processor()).expect("read");
        assert!(read.disks.is_empty() && read.ports.is_empty());
    }

    #[test]
    fn secure_boot_off_or_in_setup_mode_is_had_and_said() {
        let root = machine();
        put(root.path(), super::SECURE_BOOT[0], b"\x06\0\0\0\0");
        let read = Inventory::of(root.path(), processor()).expect("read");
        assert_eq!(read.secure_boot, SecureBoot::Off);
        assert!(read.capabilities.contains(&Capability::SecureBoot));
        put(root.path(), super::SECURE_BOOT[1], b"\x06\0\0\0\x01");
        let read = Inventory::of(root.path(), processor()).expect("read");
        assert_eq!(read.secure_boot, SecureBoot::SetupMode);
    }

    #[test]
    fn what_the_kernel_never_writes_is_refused_naming_the_file() {
        for (path, contents, named) in [
            (
                "sys/devices/system/memory/block_size_bytes",
                "0\n",
                "block_size_bytes",
            ),
            (
                "sys/devices/system/memory/block_size_bytes",
                "z\n",
                "block_size_bytes",
            ),
            (
                "sys/devices/system/memory/memory1/online",
                "2\n",
                "memory1/online",
            ),
            ("sys/devices/system/cpu/online", "1-0\n", "cpu/online"),
            ("sys/block/vdb/size", "-1\n", "vdb/size"),
            ("sys/class/net/enp0s2/type", "ether\n", "enp0s2/type"),
            (super::SECURE_BOOT[0], "\x06\0\0\0\x02", "SecureBoot-"),
        ] {
            let root = machine();
            put(root.path(), path, contents);
            let error = Inventory::of(root.path(), processor()).expect_err(path);
            assert!(matches!(error, Unread::Malformed { .. }), "{path}");
            assert!(
                error.to_string().contains(named),
                "{}",
                atomos_error::said(&error)
            );
            assert!(
                error
                    .to_string()
                    .contains("which is not what the kernel writes there")
            );
        }
        for gone in ["sys/devices/system/memory", "sys/devices/system/cpu/online"] {
            let root = machine();
            let at = root.path().join(gone);
            if at.is_dir() {
                std::fs::remove_dir_all(&at).expect("removed");
            } else {
                std::fs::remove_file(&at).expect("removed");
            }
            let error = Inventory::of(root.path(), processor()).expect_err(gone);
            assert!(matches!(error, Unread::File { .. }), "{gone}");
            assert!(
                error.to_string().ends_with("cannot be read"),
                "{}",
                atomos_error::said(&error)
            );
        }
        // A directory that is a file does not list, whether a machine may
        // lack it or not; nor does a variable that is a directory read.
        for listed in ["sys/block", "sys/class/tpm", super::SECURE_BOOT[1]] {
            let root = machine();
            let at = root.path().join(listed);
            if at.is_dir() {
                std::fs::remove_dir_all(&at).expect("removed");
                std::fs::write(&at, "").expect("written");
            } else {
                std::fs::remove_file(&at).expect("removed");
                std::fs::create_dir_all(&at).expect("made");
            }
            let error = Inventory::of(root.path(), processor()).expect_err(listed);
            assert!(matches!(error, Unread::File { .. }), "{listed}");
            assert!(
                error.to_string().contains(listed),
                "{}",
                atomos_error::said(&error)
            );
        }
        // A file that is a directory does not read.
        let root = machine();
        std::fs::remove_file(root.path().join("sys/devices/system/cpu/online")).expect("removed");
        std::fs::create_dir_all(root.path().join("sys/devices/system/cpu/online")).expect("made");
        assert!(matches!(
            Inventory::of(root.path(), processor()),
            Err(Unread::File { .. })
        ));
    }

    #[test]
    fn an_inventory_is_recorded_and_read_back_line_for_line() {
        let root = machine();
        let read = Inventory::of(root.path(), processor()).expect("read");
        let lines = read.lines();
        assert_eq!(
            lines,
            "memory 402653184\ncores 2\ncapabilities \
             x86-64-v3,aes,virtualisation,iommu,tpm-2.0,uefi,secure-boot,graphics\nsecure-boot on\n\
             disk nvme0n1 256060514304 [nvme0n1] nvme 512/512 write-back not-reported \
             not-reported no-raid controller=0000:00:04.0\n\
             disk vda 21474836480 vd-serial-1 virtual host host host host host \
             controller=0000:00:05.0\n\
             disk vdb 42949672960 [vdb] virtual host host host host host \
             controller=0000:00:06.0\nport enp0s2\nport enp0s3\nport w\\xc3\\xa4n\n\
             graphics 0000:00:02.0 8086:a7a0\ngraphics 0000:01:00.0 10de:25a2\n"
        );
        assert_eq!(super::read(&lines), Ok(read));
        let bare = Inventory::default();
        assert_eq!(
            bare.lines(),
            "memory 0\ncores 0\ncapabilities none\nsecure-boot absent\n"
        );
        assert_eq!(super::read(&bare.lines()), Ok(bare));
    }

    #[test]
    fn a_name_in_any_bytes_is_written_escaped() {
        use std::os::unix::ffi::OsStrExt as _;
        let said = |bytes: &[u8]| super::escaped(std::ffi::OsStr::from_bytes(bytes));
        assert_eq!(said(b"eno1"), "eno1");
        assert_eq!(said(b"a\\b"), "a\\x5cb");
        assert_eq!(said(b"\xff\x7f"), "\\xff\\x7f");
        for name in ["eno1", "a\\x5cb", "\\xff\\x7f"] {
            assert!(super::named(name), "{name}");
        }
        for name in ["", "a b", "a\\", "a\\x5", "a\\x5C", "a\\y5c", "\u{e4}"] {
            assert!(!super::named(name), "{name:?}");
        }
        assert!(!super::named(&"a".repeat(4097)));
    }

    #[test]
    fn an_inventory_is_shown_a_dimension_a_row_never_rounded_past_it() {
        let read = Inventory::of(machine().path(), processor()).expect("read");
        assert_eq!(
            read.rows(),
            [
                ["Memory", "384 MiB"],
                ["Processors", "2"],
                [
                    "Capabilities",
                    "x86-64-v3, AES-NI, VT-x or AMD-V enabled, an IOMMU enabled, TPM 2.0, UEFI, \
                     Secure Boot, graphics atomos 1.0 draws on (a card other than NVIDIA's, or \
                     none)"
                ],
                [
                    "Disks",
                    "nvme0n1 of 256.0 GB on NVMe, vda of 21.4 GB, vdb of 42.9 GB"
                ],
                ["Network ports", "enp0s2, enp0s3, w\\xc3\\xa4n"],
                [
                    "Graphics cards",
                    "Intel's card 8086:a7a0 at 0000:00:02.0, NVIDIA's card 10de:25a2 at \
                     0000:01:00.0"
                ],
                ["Secure Boot", "on"],
            ]
            .map(|[name, said]| [name.to_owned(), said.to_owned()])
        );
        let bare = Inventory::default().rows();
        assert_eq!(
            bare.iter()
                .map(|[_, said]| said.as_str())
                .collect::<Vec<_>>(),
            [
                "0 MiB",
                "0",
                "none",
                "none",
                "none",
                "none",
                "not in the firmware"
            ]
        );
    }

    /// The diskinventory brief's identity (its addendum, 2026-12-23, as
    /// amended 2026-12-27 by the coordinator's ruling, option B): a disk's
    /// serial, as each transport's driver says it and udev spells it, its
    /// kernel's name, marked, where it says none, and an `NVMe` namespace's
    /// NGUID, else its EUI-64, else its number beside its controller's
    /// serial -- partitioned by transport and by what a namespace says; the
    /// oracle the kernel's ABI (`sysfs-block`, `drivers/nvme/host/sysfs.c`'s
    /// `%pU` and `%8ph`), SPC-5's page 0x80 and udev's spelling
    /// ([`crate::serial::spelled`]).
    #[test]
    fn a_disk_is_named_by_its_serial_and_its_namespace_s_own_identifier() {
        let root = tempfile::tempdir().expect("a directory");
        let blocks = root.path().join("sys/block");
        let disk = |name: &str, files: &[(&str, &[u8])]| {
            put(&blocks, &format!("{name}/size"), "8\n");
            put(&blocks, &format!("{name}/removable"), "0\n");
            std::fs::create_dir_all(blocks.join(name).join("device")).expect("made");
            atomos_testkit::disks::queue(&blocks, name, (true, 512, 512), ("write back", "none"));
            for (file, contents) in files {
                put(&blocks, &format!("{name}/{file}"), contents);
            }
        };
        disk("vda", &[("serial", b"  vd 1  \n")]);
        disk("sda", &[("device/vpd_pg80", b"\0\x80\0\x06 WD-01")]);
        disk(
            "nvme0n1",
            &[
                ("device/serial", b"S64P\n"),
                ("nsid", b"1\n"),
                ("nguid", b"0025385b-2140-1234-0000-000000000001\n"),
                ("eui", b"00 25 38 5b 21 40 12 34\n"),
            ],
        );
        disk(
            "nvme0n2",
            &[
                ("device/serial", b"S64P\n"),
                ("nsid", b"2\n"),
                ("eui", b"00 25 38 5b 21 40 12 35\n"),
            ],
        );
        disk(
            "nvme1n1",
            &[("device/serial", b"QEMU1\n"), ("nsid", b"1\n")],
        );
        disk("vdb", &[]);
        // A serial longer than a record writes says nothing of the disk.
        disk("vdc", &[("serial", "x".repeat(5000).as_bytes())]);
        let mut identities: Vec<(String, String, Option<String>)> = crate::disk::disks(root.path())
            .expect("read")
            .into_iter()
            .map(|disk| (disk.name, disk.identity.word(), disk.namespace))
            .collect();
        identities.sort();
        assert_eq!(
            identities,
            [
                (
                    "nvme0n1",
                    "S64P",
                    Some("0025385b-2140-1234-0000-000000000001")
                ),
                ("nvme0n2", "S64P", Some("0025385b21401235")),
                ("nvme1n1", "QEMU1", Some("1")),
                ("sda", "WD-01", None),
                ("vda", "vd_1", None),
                ("vdb", "[vdb]", None),
                ("vdc", "[vdc]", None),
            ]
            .map(|(name, identity, namespace)| (
                name.to_owned(),
                identity.to_owned(),
                namespace.map(str::to_owned)
            ))
        );
        // What the kernel never writes there is refused, naming the file.
        for (file, contents) in [
            ("nguid", &b"0025385b\n"[..]),
            ("eui", b"00 25\n"),
            ("device/vpd_pg80", b"\0\x83\0\x01x"),
        ] {
            let root = tempfile::tempdir().expect("a directory");
            let blocks = root.path().join("sys/block");
            put(&blocks, "nvme0n1/size", "8\n");
            if file != "device/vpd_pg80" {
                put(&blocks, "nvme0n1/device/serial", "S\n");
            }
            put(&blocks, &format!("nvme0n1/{file}"), contents);
            let error = crate::disk::disks(root.path()).expect_err("refused");
            assert!(error.path().ends_with(file), "{}", error.path().display());
        }
    }

    /// Verifies: REQ-PLANE-30. Technique: partition, syntax. Oracle: specification.
    #[test]
    fn a_record_s_graphics_cards_come_last_by_their_identifiers() {
        let refused = |text: &str| match super::read(text) {
            Err(super::Error::Line { line, .. }) => line,
            Ok(read) => panic!("{text:?} read as {read:?}"),
        };
        let good = "memory 1\ncores 1\ncapabilities aes,graphics\nsecure-boot absent\ndisk sda 2 \
                    sda hdd 512/512 write-back not-reported not-reported no-raid\nport eno1\n";
        // Graphics cards after the ports, by their identifiers alone.
        let beside = "graphics 0000:01:00.0 10de:2520\ngraphics 0000:02:00.0 1a03:2000\n";
        let read = super::read(&format!("{good}{beside}")).expect("read");
        assert_eq!(
            read.graphics
                .iter()
                .map(crate::graphics::Card::words)
                .collect::<Vec<_>>(),
            ["0000:01:00.0 10de:2520", "0000:02:00.0 1a03:2000"]
        );
        assert!(read.graphics.iter().all(|card| card.model.is_none()));
        assert_eq!(read.lines(), format!("{good}{beside}"));
        // The capability is read as its line says it, which the machine is
        // judged by.
        let nvidia = format!(
            "{}graphics 0000:01:00.0 10de:2520\n",
            good.replace("aes,graphics", "aes")
        );
        let read = super::read(&nvidia).expect("read");
        assert!(!read.capabilities.contains(&Capability::Graphics));
        assert_eq!(read.lines(), nvidia);
        assert_eq!(
            refused(&format!(
                "{good}graphics 0000:00:02.0 8086:a7a0\nport eno2\n"
            )),
            8
        );
        assert_eq!(
            refused(&format!(
                "{good}graphics 0000:00:02.0 8086:a7a0\ndisk sdb 2 sdb hdd 512/512 write-back \
                 not-reported not-reported no-raid\n"
            )),
            8
        );
        assert_eq!(refused(&format!("{good}graphics 0000:00:02.0 8086\n")), 7);
    }

    #[test]
    fn a_record_out_of_its_one_way_is_refused_at_its_line() {
        let refused = |text: &str| match super::read(text) {
            Err(super::Error::Line { line, .. }) => line,
            Ok(read) => panic!("{text:?} read as {read:?}"),
        };
        let disk = "disk sda 2 sda hdd 512/512 write-back not-reported not-reported no-raid";
        let good =
            format!("memory 1\ncores 1\ncapabilities aes\nsecure-boot absent\n{disk}\nport eno1\n");
        let good = good.as_str();
        assert!(super::read(good).is_ok());
        assert_eq!(refused(""), 1);
        assert_eq!(refused("memory 01\n"), 1);
        assert_eq!(refused("memory 1"), 1);
        assert_eq!(refused("memory 1\n"), 2);
        assert_eq!(refused("memory 1\ncores 4294967296\n"), 2);
        assert_eq!(refused("memory 1\ncores 1\ncapabilities uefi,aes\n"), 3);
        assert_eq!(refused("memory 1\ncores 1\ncapabilities avx\n"), 3);
        assert_eq!(refused("memory 1\ncores 1\nprocessors 1\n"), 3);
        assert_eq!(refused("memory 1\ncores 1\ncapabilities aes\n"), 4);
        assert_eq!(
            refused(&good.replace("secure-boot absent", "secure-boot on")),
            4
        );
        assert_eq!(
            refused(&good.replace("secure-boot absent", "secure-boot maybe")),
            4
        );
        assert_eq!(
            refused(&good.replace(
                "aes\nsecure-boot absent",
                "aes,secure-boot\nsecure-boot absent"
            )),
            4
        );
        assert!(
            super::read(&good.replace(
                "aes\nsecure-boot absent",
                "aes,secure-boot\nsecure-boot off"
            ))
            .is_ok()
        );
        // A disk's line as Disk::line writes it, or refused at its line;
        // each of its words is held in crate::disk's own tests.
        assert_eq!(refused(&good.replace(disk, "disk sda 2 sda")), 5);
        assert_eq!(refused(&good.replace(disk, "disk sda 2 sda nvme")), 5);
        assert_eq!(refused(&good.replace(" hdd ", " NVMe ")), 5);
        assert_eq!(refused(&format!("{good}{disk}\n")), 7);
        assert_eq!(refused(&format!("{good}port\n")), 7);
        assert_eq!(refused(&format!("{good}port eno1")), 7);
        assert_eq!(refused(&format!("{good}port w\u{e4}n\n")), 7);
        assert_eq!(refused(&"x".repeat(super::LARGEST + 1)), 1);
        assert_eq!(
            super::Error::Line {
                line: 3,
                expected: "it"
            }
            .to_string(),
            "line 3 of the hardware's record is not it"
        );
    }

    // Q-513, amended by Q-622: a machine hosting the plane has
    // an NVMe disk of a size -- the largest of its disks on NVMe is the one
    // held to it, a disk on any other bus never. Technique: partition (none
    // on NVMe, one, two, the largest disk not on NVMe). Oracle:
    // specification.
    /// Verifies: REQ-PLANE-15. Technique: partition. Oracle: specification.
    #[test]
    fn the_largest_disk_on_nvme_is_the_machine_s_nvme_disk() {
        let disk = |name: &str, bytes, nvme: bool| {
            plain(name, bytes, if nvme { Class::Nvme } else { Class::Ssd })
        };
        let nvme = |disks| {
            Inventory {
                disks,
                ..Inventory::default()
            }
            .level()
            .nvme
        };
        assert_eq!(nvme(vec![]), 0);
        assert_eq!(nvme(vec![disk("sda", 512, false)]), 0);
        assert_eq!(
            nvme(vec![disk("sda", 512, false), disk("nvme0n1", 128, true)]),
            128
        );
        assert_eq!(
            nvme(vec![
                disk("nvme0n1", 128, true),
                disk("nvme1n1", 256, true),
                disk("sda", 512, false)
            ]),
            256
        );
    }

    fn disks() -> impl Strategy<Value = Vec<Disk>> {
        proptest::collection::vec(crate::disk::tests::any_disk(), 0..6)
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        // decision 0099: the record a machine's hardware is
        // left in for the updater's writer is read back as it was written,
        // each disk with whether it is on NVMe. Technique: property.
        // Oracle: relation, the round trip.
        /// Verifies: REQ-PLANE-15. Technique: property. Oracle: relation.
        #[test]
        fn any_disks_are_recorded_and_read_back(disks in disks()) {
            let inventory = Inventory { disks, ports: vec!["eno1".to_owned()], ..Inventory::default() };
            prop_assert_eq!(super::read(&inventory.lines()), Ok(inventory.clone()));
            let nvme = inventory.level().nvme;
            prop_assert!(inventory.disks.iter().all(|disk| !disk.on_nvme() || disk.bytes <= nvme));
            prop_assert!(nvme == 0 || inventory.disks.iter().any(|disk| disk.on_nvme() && disk.bytes == nvme));
        }
    }

    #[test]
    fn this_machine_s_own_hardware_reads() {
        if !Path::new("/sys/devices/system/memory/block_size_bytes").is_file() {
            return;
        }
        let read = Inventory::of(Path::new("/"), crate::cpuid::capabilities())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(read.memory > 0 && read.cores > 0, "{read:?}");
        assert!(
            read.capabilities
                .contains(&Capability::MicroarchitectureLevel),
            "{read:?}"
        );
        // A record carries a card's identifiers, never its model.
        let mut recorded = read.clone();
        for card in &mut recorded.graphics {
            card.model = None;
        }
        assert_eq!(super::read(&read.lines()), Ok(recorded));
    }

    /// The fuzz target's seeds are read, each by the reader its first byte
    /// chooses, so that its runs start from what a machine says.
    #[test]
    fn the_fuzzers_seeds_are_read() {
        let seed = |name: &str| {
            let bytes = std::fs::read(format!(
                "{}/../../fuzz/corpus/read_hardware/{name}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .expect("a seed");
            String::from_utf8(bytes[1..].to_vec()).expect("UTF-8")
        };
        assert_eq!(
            crate::sysfs::block_size(&seed("block-size.bin")),
            Some(128 << 20)
        );
        assert_eq!(crate::cpulist::read(&seed("online.bin")), Ok(7));
        assert_eq!(
            crate::sysfs::write_cache(&seed("write-cache.bin")),
            Some(crate::disk::WriteCache::WriteThrough)
        );
        assert_eq!(
            crate::sysfs::zone_capability(&seed("zoned-cap.bin")),
            Some(crate::sysfs::ZoneCapability::DriveManaged)
        );
        assert_eq!(
            crate::sysfs::ata_identify(&seed("ata-identify.bin")).map(|words| words[206]),
            Some(0x003d)
        );
        for name in ["record.bin", "record-nvme.bin", "record-unread.bin"] {
            let record = seed(name);
            assert_eq!(super::read(&record).map(|read| read.lines()), Ok(record));
        }
    }
}
