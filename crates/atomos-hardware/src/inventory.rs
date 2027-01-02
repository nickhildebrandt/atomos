// SPDX-License-Identifier: Apache-2.0

//! The hardware a machine has, read from what its kernel and its processor
//! say of it -- never from a tool, and never from what the firmware claims
//! beside the kernel: each dimension a requirement names, read the way that
//! measures it as the requirement means it.
//!
//! | Dimension | Read from | Why there |
//! | --- | --- | --- |
//! | Memory, as it is judged | `/sys/devices/system/memory`: the blocks online, times the block's size ([`judged_memory`]) | What the firmware hands the operating system, as a virtual machine's memory is given: `MemTotal` of `/proc/meminfo` is that less what the kernel keeps for itself, so a machine with exactly the memory an image was measured in would read short of it. A block partly populated -- at the end of a machine's memory, where blocks are two gibibytes past 64 GiB -- counts whole, and a balloon a hypervisor inflated takes nothing off: both read more, never less, which is right against an image's minimum and wrong as the figure a person reads as the machine's memory -- 258 GiB on a machine of 256. The rows a person reads say the memory installed instead ([`crate::installed::Said`]) |
//! | Processors | `/sys/devices/system/cpu/online` | The logical processors the scheduler runs on |
//! | The processor's capabilities | the CPUID instruction ([`crate::cpuid`]) | The processor's own answer, which needs no file of the kernel's |
//! | Virtualisation | `/sys/class/misc/kvm` | The kernel registers `/dev/kvm` only where VT-x or AMD-V is there and the firmware left it on |
//! | An IOMMU | an entry in `/sys/kernel/iommu_groups` | The kernel makes groups only where it uses an IOMMU -- none where the firmware describes none or the command line turns it off. Debian's kernel uses Intel's and AMD's by default, and groups Intel's integrated GPU too, in a one-to-one domain |
//! | TPM 2.0 | `tpm_version_major` of a TPM in `/sys/class/tpm` | The kernel's own word on the TPM's version |
//! | UEFI | `/sys/firmware/efi` | The kernel makes it where UEFI started it |
//! | Secure Boot | the variables `SecureBoot` and `SetupMode` in efivarfs | The firmware's word on whether it has Secure Boot, and whether it enforces it ([`SecureBoot`]) |
//! | The processor's flaws | `/sys/devices/system/cpu/vulnerabilities` ([`crate::vulnerability`]) | The kernel's word on each flaw and its mitigation; a virtual machine's are its host's ([`crate::hypervisor`]) |
//! | Memory encryption | CPUID, the kernel's CPU modalias `/sys/devices/system/cpu/modalias`, and the platform security processor's `tsme_status` ([`crate::memory_encryption`]) | The processor's word that it can, the kernel's that the firmware or the kernel switched it on; a virtual machine's is its host's |
//! | The kernel's use of AMD's SME | the kernel's CPU modalias, corroborated by CPUID ([`crate::memory_encryption`]) | What amdgpu refuses Raven's graphics under; a virtual machine's is its host's |
//! | Disks | `/sys/block`: each with a device under it, fixed in the machine, by its size and which disk it is -- its serial as udev spells it ([`crate::serial`]), else its kernel's name, and an `NVMe` namespace's own NGUID, EUI-64 or number beside it ([`Disk::identity`], [`Disk::namespace`]) -- and what it is: its class, sectors, write cache, zone model, error recovery control, RAID, controller, place and model ([`crate::disk`]) | A disk of the machine's own: a loop, a RAM disk, a mapped device, and a disk anybody can put in or take out -- on USB, an SD card, Thunderbolt, IEEE 1394, or removable, as the installer and the pools tell it ([`crate::transport`]) -- are none. A disk is on `NVMe` by the controller above it in sysfs, never by its name, and only where that controller is on PCI Express: a namespace lent over a fabric is another machine's disk ([`crate::transport::nvme`]) |
//! | Network ports | `/sys/class/net`: each with a device under it, Ethernet, not wireless, no modem, no virtual function, no switch's conduit | A wired socket of the machine's own: a bridge, a bond, a VLAN, a radio, a mobile modem's interface (`DEVTYPE=wwan`), an SR-IOV virtual function (`device/physfn`) and the interface a DSA switch hangs off (`dsa`) are none -- the switch's own ports are |
//! | Graphics cards | `/sys/bus/pci/devices`: each function of the display class, by its vendor and device, and its model where udev's hardware database named it ([`crate::graphics`]) | The configuration space's own identifiers, which say the card whether a driver took it or not -- an NVIDIA card has none on atomos (decision 0407) -- and the capability `graphics` where one of them is not NVIDIA's or there is none; AMD's Raven family among them, which amdgpu refuses under SME |
//!
//! Each capability, and the processor's flaws, is a fact in one of four
//! states ([`crate::fact`]): known, not reported, unread, or a virtual
//! machine's host's. Every reader here knows what it reads but the flaws
//! in a virtual machine; a capability not known is judged neither met nor
//! short ([`crate::judged`]).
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
//! capabilities-not-known none
//! secure-boot on
//! flaws known spec_store_bypass:Vulnerable
//! memory-encryption known tme-off
//! kernel-sme known not-offered
//! disk vda 21474836480 vd-serial-1 virtual host host host host host controller=0000:00:05.0
//! disk nvme0n1 256060514304 S6EUNX0R123456 nvme 512/512 write-back not-reported:the\x20disk\x20declares\x20no\x20zones\x2c\x20and\x20its\x20model\x20is\x20on\x20no\x20maker's\x20list not-reported:only\x20ATA's\x20IDENTIFY\x20says\x20it\x2c\x20and\x20the\x20disk\x20is\x20no\x20ATA\x20disk no-raid namespace=1 controller=0000:00:04.0 port=pci-0000:00:04.0-nvme-1 model=Samsung\x20SSD\x20980\x20PRO\x20256GB
//! port enp0s2
//! graphics 0000:00:02.0 8086:a7a0
//! ```
//!
//! `capabilities` lists those known there; `capabilities-not-known` each
//! capability not known, `<capability>:<state>` with `:<why>` where its
//! state has a reason (`not-reported`, `error`, `host`); every other
//! capability is known not to be there. `flaws` is the flaws' reading, the
//! same way, and where known each flaw unmitigated, `<name>:<what the
//! kernel says>`, comma after comma. `memory-encryption` is the reading of
//! whether the processor encrypts memory the same way, where known its
//! state's word ([`MemoryEncryption::word`]); `kernel-sme` the kernel's use
//! of AMD's SME the same way ([`KernelSme::word`]). A field's colon,
//! comma, equals sign, backslash and every byte that is no printable ASCII
//! are written `\xNN`.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use atomos_quantity_notation::{Notation, Rounding, Stored};
use atomos_syscall_process::bounded;
use atomos_uefi_identifiers::Variable;
use atomos_uefi_variables::Variables;
use serde::Serialize;

use crate::capability::Capability;
use crate::cpuid::Processor;
use crate::disk::Disk;
use crate::fact::{Known, Reading};
use crate::memory_encryption::{KernelSme, MemoryEncryption};
use crate::sysfs::SecureBoot;
use crate::vulnerability::Vulnerability;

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
    /// The memory the firmware hands the operating system, in bytes, as a
    /// machine is judged against an image's minimum ([`judged_memory`]):
    /// never the figure a person reads as the machine's memory, which is
    /// the memory installed ([`crate::installed`]).
    pub judged_memory: u64,
    /// The logical processors online.
    pub cores: u32,
    /// What the processor and the platform can do: every capability, each
    /// as it was read.
    pub capabilities: BTreeMap<Capability, Reading<bool>>,
    /// Whether the firmware has Secure Boot, and enforces it: the
    /// capability [`Capability::SecureBoot`] wherever it is not
    /// [`SecureBoot::Absent`].
    pub secure_boot: SecureBoot,
    /// Its disks, by name.
    pub disks: Vec<Disk>,
    /// Its wired network ports, by the kernel's name for each.
    pub ports: Vec<String>,
    /// The processor's flaws the kernel says are unmitigated
    /// ([`crate::vulnerability`]).
    pub flaws: Reading<Vec<Vulnerability>>,
    /// Whether the processor encrypts the machine's memory
    /// ([`crate::memory_encryption`]).
    pub memory_encryption: Reading<MemoryEncryption>,
    /// The kernel's use of AMD's SME ([`crate::memory_encryption`]).
    pub kernel_sme: Reading<KernelSme>,
    /// Its graphics cards, by their PCI addresses: the capability
    /// [`Capability::Graphics`] wherever one of them is drawn on
    /// ([`crate::graphics::drawn_on`]).
    pub graphics: Vec<crate::graphics::Card>,
}

/// Nothing: a machine of no memory, processor, capability, disk or port --
/// every capability known absent, no way to encrypt memory known offered,
/// so no SME the kernel could use, and no graphics card, the facts a
/// default asserts, which is what a test builds a machine from and nothing
/// outside tests takes -- and whose flaws, which nobody read, are not
/// reported ([`crate::fact`]).
impl Default for Inventory {
    fn default() -> Self {
        Self {
            judged_memory: 0,
            cores: 0,
            capabilities: Capability::ALL
                .into_iter()
                .map(|capability| (capability, Reading::Known(Known::read(false))))
                .collect(),
            secure_boot: SecureBoot::Absent,
            disks: Vec::new(),
            ports: Vec::new(),
            flaws: Reading::NotReported("not read".into()),
            memory_encryption: Reading::Known(Known::read(MemoryEncryption::None)),
            kernel_sme: Reading::Known(Known::read(KernelSme::NotOffered)),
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
    /// A variable of the firmware's that could not be read
    /// ([`atomos_uefi_variables`]).
    #[error(transparent)]
    Variable(#[from] atomos_uefi_variables::Error),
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
    /// The image's driver tables, one of which could not be read or is of
    /// no form its reader knows ([`crate::drivers`]).
    #[error("the driver tables in {} could not be read", path.display())]
    Tables {
        /// Where.
        path: PathBuf,
        /// Which, and why not.
        #[source]
        source: crate::drivers::Error,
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
            | Self::Oversized { path, .. }
            | Self::Tables { path, .. } => path,
            Self::Variable(error) => error.path(),
        }
    }
}

impl Inventory {
    /// Its lines, the one way each is written: what [`read`] reads.
    #[must_use]
    pub fn lines(&self) -> String {
        use std::fmt::Write as _;
        let listed = |fields: Vec<String>| {
            if fields.is_empty() {
                "none".to_owned()
            } else {
                fields.join(",")
            }
        };
        let had = self
            .had()
            .into_iter()
            .map(|capability| capability.word().to_owned());
        let not_known = self
            .capabilities
            .iter()
            .filter(|(_, reading)| reading.known().is_none())
            .map(|(capability, reading)| format!("{}:{}", capability.word(), state(reading)));
        let flaws = match self.flaws.known() {
            Some(flaws) if !flaws.is_empty() => format!(
                "known {}",
                flaws
                    .iter()
                    .map(|flaw| format!("{}:{}", field(&flaw.name), field(&flaw.said)))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            _ => state(&self.flaws),
        };
        let memory_encryption = match self.memory_encryption.known() {
            Some(state) => format!("known {}", state.word()),
            None => state(&self.memory_encryption),
        };
        let kernel_sme = match self.kernel_sme.known() {
            Some(state) => format!("known {}", state.word()),
            None => state(&self.kernel_sme),
        };
        let mut text = format!(
            "memory {}\ncores {}\ncapabilities {}\ncapabilities-not-known {}\nsecure-boot {}\n\
             flaws {flaws}\nmemory-encryption {memory_encryption}\nkernel-sme {kernel_sme}\n",
            self.judged_memory,
            self.cores,
            listed(had.collect()),
            listed(not_known.collect()),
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

    /// The capabilities it is known to have.
    #[must_use]
    pub fn had(&self) -> BTreeSet<Capability> {
        self.capabilities
            .iter()
            .filter(|(_, reading)| reading.known() == Some(&true))
            .map(|(capability, _)| *capability)
            .collect()
    }

    /// What it has, as a level of what an image needs is said: its memory
    /// (the boot's among it), processors, the capabilities it is known to
    /// have, disks by size, the largest first, the largest on `NVMe`, and
    /// ports counted -- what
    /// [`crate::judged`] holds a level to.
    #[must_use]
    pub fn level(&self) -> crate::requirements::Level {
        let mut disks: Vec<u64> = self.disks.iter().map(|disk| disk.bytes).collect();
        disks.sort_unstable_by(|one, another| another.cmp(one));
        crate::requirements::Level {
            boot: self.judged_memory,
            memory: self.judged_memory,
            cores: self.cores,
            capabilities: self.had(),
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
    /// [`Requirements::rows`](crate::requirements::Requirements::rows), then
    /// Secure Boot's state, the processor's flaws and whether it encrypts
    /// memory: what it has rounded down, never past it, and each
    /// capability not known with why. Its memory is the memory `memory`
    /// says, as a person reads the machine's -- installed, or what the
    /// system can use where that is not known ([`crate::installed::said`])
    /// --, written as every page writes it
    /// ([`crate::installed::Said::written`], to the nearest), and not known
    /// where neither was read; never the blocks' sum it is judged by.
    #[must_use]
    pub fn rows(&self, memory: Option<crate::installed::Said>) -> Vec<[String; 2]> {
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
                    Stored(disk.bytes).written_rounded(Rounding::Down, &Notation::ENGLISH),
                    if disk.on_nvme() { " on NVMe" } else { "" }
                )
            })
            .collect();
        vec![
            [
                "Memory".to_owned(),
                memory.map_or_else(
                    || atomos_quantity_notation::NOT_KNOWN.to_owned(),
                    |memory| memory.written(&Notation::ENGLISH),
                ),
            ],
            ["Processors".to_owned(), self.cores.to_string()],
            [
                "Capabilities".to_owned(),
                or_none(
                    self.capabilities
                        .iter()
                        .filter_map(|(capability, reading)| match reading.why_not() {
                            None => {
                                (reading.known() == Some(&true)).then(|| capability.to_string())
                            }
                            Some(why) => Some(format!("{capability} ({why})")),
                        })
                        .collect(),
                ),
            ],
            ["Disks".to_owned(), or_none(disks)],
            ["Network ports".to_owned(), or_none(self.ports.clone())],
            [
                "Graphics cards".to_owned(),
                or_none(self.graphics.iter().map(ToString::to_string).collect()),
            ],
            ["Secure Boot".to_owned(), self.secure_boot.to_string()],
            [
                "Processor flaws".to_owned(),
                match (self.flaws.known(), self.flaws.why_not()) {
                    (Some(flaws), _) if flaws.is_empty() => "none unmitigated".to_owned(),
                    (Some(flaws), _) => flaws
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", "),
                    (None, why) => why.unwrap_or_default(),
                },
            ],
            [
                "Memory encryption".to_owned(),
                match self.memory_encryption.known() {
                    Some(state) => state.to_string(),
                    None => self.memory_encryption.why_not().unwrap_or_default(),
                },
            ],
        ]
    }

    /// What the machine whose root is `root` has, its processor answering
    /// as `processor` says ([`Processor::detected`] on a machine), and the
    /// kernel's command line at `command_line`, `None` where the reader was
    /// handed none: [`crate::vulnerability::COMMAND_LINE`] below the root,
    /// where the whole of `/proc` is seen, or the file a unit's manager
    /// read from there for it, since `ProcSubset=pid` hides it from the
    /// unit.
    ///
    /// # Errors
    ///
    /// [`Unread`], naming the file, for any dimension that could not be
    /// read: a machine whose hardware is not known is never judged to meet
    /// a requirement. The processor's flaws are a reading of their own,
    /// which says where they could not be read ([`Reading::Unread`]).
    pub fn of(
        root: &Path,
        command_line: Option<&Path>,
        processor: &Processor,
    ) -> Result<Self, Unread> {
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
        // Every capability is known: the processor answers for its own,
        // and the kernel's files say the platform's as they are.
        let mut capabilities: BTreeMap<Capability, Reading<bool>> = Capability::ALL
            .into_iter()
            .map(|capability| {
                let had = processor.capabilities.contains(&capability);
                (capability, Reading::Known(Known::read(had)))
            })
            .collect();
        for (capability, has) in platform {
            capabilities.insert(capability, Reading::Known(Known::read(has)));
        }
        let signs = crate::hypervisor::signs(root, processor.hypervisor);
        let online = root.join(ONLINE);
        let said = text(&online)?;
        let cores = crate::cpulist::read(&said).map_err(|_| malformed(&online, &said))?;
        let encryption = crate::memory_encryption::read(root, processor, &signs);
        Ok(Self {
            judged_memory: judged_memory(root)?,
            cores,
            capabilities,
            secure_boot,
            disks: crate::disk::disks(root)?,
            ports: ports(&root.join(INTERFACES))?,
            flaws: crate::vulnerability::read(root, command_line, &signs),
            memory_encryption: encryption.memory,
            kernel_sme: encryption.kernel_sme,
            graphics,
        })
    }
}

/// A reading that is not known, as a record writes it: its state's word,
/// and where it has one, a colon and its reason as a [`field`].
pub(crate) fn state<T>(reading: &Reading<T>) -> String {
    match reading {
        Reading::NotReported(why) | Reading::Unread(why) => {
            format!("{}:{}", reading.word(), field(why))
        }
        Reading::Known(_) | Reading::Host => reading.word().to_owned(),
    }
}

/// The reading a record's `said` writes, its known value read by `known`
/// from what follows the word `known` and a space -- nothing where none
/// follows -- or none where it is no reading as [`state`] writes one.
fn reading<T>(said: &str, known: impl Fn(Option<&str>) -> Option<T>) -> Option<Reading<T>> {
    if let Some(rest) = said.strip_prefix("known") {
        let value = match rest.strip_prefix(' ') {
            Some(value) => known(Some(value))?,
            None if rest.is_empty() => known(None)?,
            None => return None,
        };
        return Some(Reading::Known(Known::read(value)));
    }
    if said == "host" {
        return Some(Reading::Host);
    }
    let (word, why) = said.split_once(':')?;
    let why = unfielded(why)?.into_boxed_str();
    match word {
        "not-reported" => Some(Reading::NotReported(why)),
        "error" => Some(Reading::Unread(why)),
        _ => None,
    }
}

/// `text` as a record writes a field: as [`escaped`] writes a name, and its
/// colons, commas and equals signs as `\xNN` too -- what separates fields --
/// and no longer than [`LONGEST_NAME`], so that the record's reader reads
/// back every field it writes.
fn field(text: &str) -> String {
    let mut written = String::new();
    let mut character = [0; 4];
    for each in text.chars() {
        let one = escaped(OsStr::new(each.encode_utf8(&mut character)))
            .replace(':', "\\x3a")
            .replace(',', "\\x2c")
            .replace('=', "\\x3d");
        if written.len() + one.len() > LONGEST_NAME {
            break;
        }
        written.push_str(&one);
    }
    written
}

/// The text a field as [`field`] writes it stands for; none where it is no
/// field written that one way, or stands for no UTF-8.
pub(crate) fn unfielded(written: &str) -> Option<String> {
    let text = String::from_utf8(unescaped(written)).ok()?;
    (named(written) && field(&text) == written).then_some(text)
}

/// The reason `why` as a record carries it: whole where its [`field`] fits
/// in [`LONGEST_NAME`], else cut at the last character that does -- so
/// that a reading holds the reason its record reads back, and a reader
/// says each reason in this form.
pub(crate) fn recordable(why: &str) -> Box<str> {
    unfielded(&field(why)).unwrap_or_default().into_boxed_str()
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

/// What a record's line of whether the processor encrypts memory is.
const MEMORY_ENCRYPTION_LINE: &str = "whether the processor encrypts memory, `memory-encryption \
                                      <known <state>|not-reported:why|error:why|host>`";

/// What a record's line of the kernel's use of AMD's SME is.
const KERNEL_SME_LINE: &str = "the kernel's use of AMD's SME, `kernel-sme <known \
                               <not-offered|unused|used>|not-reported:why|error:why|host>`";

/// The inventory `text` records: its memory, processors, capabilities --
/// those it has, then those not known -- Secure Boot's state and the
/// processor's flaws, whether it encrypts memory and the kernel's use of
/// AMD's SME, then each disk as [`Disk::line`] writes it, each port and
/// each graphics card, in the order they were read, each line in its one
/// way of being written. A card is recorded by its identifiers alone,
/// never its model; the capability `graphics` is read as the capabilities'
/// lines say it, which is what a machine is judged by.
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
    let had: Vec<Capability> = if capabilities == "none" {
        Vec::new()
    } else {
        capabilities
            .split(',')
            .map(|word| word.parse().ok())
            .collect::<Option<Vec<Capability>>>()
            .filter(|read| read.windows(2).all(|pair| pair[0] < pair[1]))
            .ok_or(refused(line, expected))?
    };
    let expected = "the capabilities not known, `capabilities-not-known \
                    <capability:state[:why],...>` in their order, none of those had";
    let (line, not_known) = value("capabilities-not-known", expected)?;
    let capabilities = capabilities_read(&had, not_known).ok_or(refused(line, expected))?;
    let expected = "Secure Boot's state, `secure-boot <absent|setup-mode|off|on>`, which the \
                    capability secure-boot is listed with wherever it is not absent";
    let (line, state) = value("secure-boot", expected)?;
    let secure_boot = SecureBoot::ALL
        .into_iter()
        .find(|known| known.word() == state)
        .filter(|known| (*known != SecureBoot::Absent) == had.contains(&Capability::SecureBoot))
        .ok_or(refused(line, expected))?;
    let expected = "the processor's flaws, `flaws <known [name:said,...]|not-reported:why|\
                    error:why|host>`";
    let (line, flaws) = value("flaws", expected)?;
    let flaws = flaws_read(flaws).ok_or(refused(line, expected))?;
    let (line, said) = value("memory-encryption", MEMORY_ENCRYPTION_LINE)?;
    let memory_encryption = reading(said, |state| state.and_then(MemoryEncryption::of_word))
        .ok_or(refused(line, MEMORY_ENCRYPTION_LINE))?;
    let (line, said) = value("kernel-sme", KERNEL_SME_LINE)?;
    let kernel_sme = reading(said, |state| state.and_then(KernelSme::of_word))
        .ok_or(refused(line, KERNEL_SME_LINE))?;
    let mut inventory = Inventory {
        judged_memory: memory,
        cores,
        capabilities,
        secure_boot,
        disks: Vec::new(),
        ports: Vec::new(),
        flaws,
        memory_encryption,
        kernel_sme,
        graphics: Vec::new(),
    };
    listed(&mut inventory, &all)?;
    Ok(inventory)
}

/// The disks, ports and graphics cards of a record after its eight lines of
/// the machine, into `inventory`: each kind after the one before it, each
/// line in its one way of being written.
///
/// # Errors
///
/// [`Error::Line`] for the first line that is not what is expected there.
fn listed(inventory: &mut Inventory, all: &[Option<&str>]) -> Result<(), Error> {
    let refused = |line, expected| Error::Line { line, expected };
    for (line, whole) in (1..).zip(all.iter().copied()).skip(8) {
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

/// Each capability's reading, `had` those known there and `not_known` the
/// rest as a record's `capabilities-not-known` writes them -- each in its
/// order, none of `had` -- every other known not there; none where
/// `not_known` is not written so.
fn capabilities_read(
    had: &[Capability],
    not_known: &str,
) -> Option<BTreeMap<Capability, Reading<bool>>> {
    let mut capabilities: BTreeMap<Capability, Reading<bool>> = Capability::ALL
        .into_iter()
        .map(|capability| {
            let there = had.contains(&capability);
            (capability, Reading::Known(Known::read(there)))
        })
        .collect();
    if not_known == "none" {
        return Some(capabilities);
    }
    let mut last = None;
    for said in not_known.split(',') {
        let (word, state) = said.split_once(':')?;
        let capability: Capability = word.parse().ok()?;
        let read = reading(state, |_| None::<bool>)?;
        if last.is_some_and(|last| last >= capability) || had.contains(&capability) {
            return None;
        }
        last = Some(capability);
        capabilities.insert(capability, read);
    }
    Some(capabilities)
}

/// The processor's flaws as a record's `flaws` writes them; none where
/// `said` is not written so.
fn flaws_read(said: &str) -> Option<Reading<Vec<Vulnerability>>> {
    reading(said, |listed| {
        listed.map_or(Some(Vec::new()), |listed| {
            listed
                .split(',')
                .map(|flaw| {
                    let (name, said) = flaw.split_once(':')?;
                    Some(Vulnerability {
                        name: unfielded(name)?,
                        said: unfielded(said)?,
                    })
                })
                .collect()
        })
    })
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
    !name.is_empty() && name.len() <= LONGEST_NAME
}

/// The longest name, or field, a record writes: a longer text -- an error
/// that quotes what a file said -- is written cut at a whole character.
const LONGEST_NAME: usize = 4096;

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

/// The memory the machine whose root is `root` was given, as it is judged
/// against an image's minimum: what the blocks under its
/// `/sys/devices/system/memory` hold that are online, which the acceptance
/// runs read too (measurement 0240) -- a whole block above the machine's
/// memory where the last is partly populated, so never the figure a
/// person reads as the machine's memory ([`crate::installed`]).
///
/// # Errors
///
/// [`Unread`], naming the file.
pub fn judged_memory(root: &Path) -> Result<u64, Unread> {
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
    let variables = Variables::under(root);
    let enforced = variables.read(&Variable::SECURE_BOOT)?;
    let setup = variables.read(&Variable::SETUP_MODE)?;
    crate::sysfs::secure_boot(enforced.as_ref(), setup.as_ref()).ok_or_else(|| {
        malformed(
            &variables.file(&Variable::SECURE_BOOT),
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

/// The bytes of the file at `path`, read through the one bounded read
/// (`atomos_syscall_process::bounded`); none where there is none, and
/// refused where it is longer than [`LARGEST_FILE`], which no file read
/// here is.
pub(crate) fn bytes(path: &Path) -> Result<Option<Vec<u8>>, Unread> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(Unread::File {
                path: path.to_path_buf(),
                source: error,
            });
        }
    };
    match bounded::read(file, LARGEST_FILE) {
        Err(bounded::Error::Longer { .. }) => {
            Err(malformed(path, &format!("more than {LARGEST_FILE} bytes")))
        }
        read => read.map(Some).map_err(|error| Unread::File {
            path: path.to_path_buf(),
            source: error.into(),
        }),
    }
}

/// What `reader` reads in the kernel's file at `path`; none where there is
/// no file -- a device gone while it was read among them; refused, naming
/// the file, where it says what the kernel never writes there.
pub(crate) fn parsed<T>(
    path: &Path,
    reader: impl Fn(&str) -> Option<T>,
) -> Result<Option<T>, Unread> {
    let Some(read) = bytes(path)? else {
        return Ok(None);
    };
    let said = String::from_utf8_lossy(&read);
    reader(&said)
        .map(Some)
        .ok_or_else(|| malformed(path, &said))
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
///
/// # Errors
///
/// The directory, or an entry of it, that could not be read
/// ([`Unread::File`]).
pub fn entries(directory: &Path, may_lack: bool) -> Result<Vec<OsString>, Unread> {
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

/// The names in `directory`, a device's that a listing of its class named;
/// none where it left between the two listings, as a device taken out
/// does.
pub(crate) fn present(directory: &Path) -> Result<Option<Vec<OsString>>, Unread> {
    match entries(directory, false) {
        Ok(names) => Ok(Some(names)),
        Err(Unread::File { source, .. }) if source.kind() == std::io::ErrorKind::NotFound => {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

/// The text of the kernel's file at `path`: its first [`LARGEST_FILE`]
/// bytes, the one bounded read's prefix (`atomos_syscall_process::bounded`),
/// nothing past them read. A file of sysfs holds a page at most; of `/proc`,
/// `/proc/stat` grows with the processors and the interrupts it counts --
/// its processors' lines first, the counts of interrupts after them, which
/// a machine of hundreds of processors writes past the bound -- and what
/// is read here of it is its beginning.
pub(crate) fn text(path: &Path) -> Result<String, Unread> {
    let unread = |source| Unread::File {
        path: path.to_path_buf(),
        source,
    };
    let file = std::fs::File::open(path).map_err(unread)?;
    let bytes = bounded::prefix(file, LARGEST_FILE).map_err(unread)?;
    String::from_utf8(bytes)
        .map_err(|error| unread(std::io::Error::new(std::io::ErrorKind::InvalidData, error)))
}

/// The name of what the link at `path` points to -- a driver's, a bus
/// device's; none where there is no link.
pub(crate) fn linked(path: &Path) -> Result<Option<Vec<u8>>, Unread> {
    match std::fs::read_link(path) {
        Ok(target) => Ok(target
            .file_name()
            .map(|name| name.as_encoded_bytes().to_vec())),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(Unread::File {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// [`Unread::Malformed`] for `said` at `path`.
pub(crate) fn malformed(path: &Path, said: &str) -> Unread {
    Unread::Malformed {
        path: path.to_path_buf(),
        said: said.to_owned(),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeMap;
    use std::path::Path;

    use atomos_uefi_identifiers::Variable;
    use proptest::prelude::*;

    use super::{Disk, Inventory, KernelSme, MemoryEncryption, SecureBoot, Unread};
    use crate::capability::Capability;
    use crate::cpuid::Processor;
    use crate::disk::Class;
    use crate::disk::tests::plain;
    use crate::fact::{Known, Reading};

    /// What the machine whose root is `root` has, read as one that sees
    /// the whole of `/proc` reads it: the kernel's command line under the
    /// root.
    fn read_under_its_root(root: &Path, processor: &Processor) -> Result<Inventory, Unread> {
        Inventory::of(
            root,
            Some(&crate::vulnerability::command_line_under(root)),
            processor,
        )
    }

    /// What the processor of every test machine offers, a machine of its
    /// own.
    fn processor() -> Processor {
        Processor {
            capabilities: [Capability::MicroarchitectureLevel, Capability::Aes].into(),
            ..Processor::default()
        }
    }

    /// Every capability known, those of `had` there and the others not.
    pub(crate) fn known(had: &[Capability]) -> BTreeMap<Capability, Reading<bool>> {
        Capability::ALL
            .into_iter()
            .map(|capability| {
                let there = had.contains(&capability);
                (capability, Reading::Known(Known::read(there)))
            })
            .collect()
    }

    /// What a machine whose kernel lists no flaws is read to say of them.
    pub(crate) fn unlisted() -> Reading<Vec<crate::vulnerability::Vulnerability>> {
        Reading::NotReported(
            "the kernel lists no flaws of the processor (it lists them on x86 since 4.15)".into(),
        )
    }

    /// Where `variable` is under a machine's root.
    fn variable(variable: &Variable) -> String {
        format!("sys/firmware/efi/efivars/{variable}")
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
        put(at, &variable(&Variable::SECURE_BOOT), b"\x06\0\0\0\x01");
        put(at, &variable(&Variable::SETUP_MODE), b"\x06\0\0\0\0");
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
        let read = read_under_its_root(root.path(), &processor())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            read,
            Inventory {
                judged_memory: 3 * (128 << 20),
                cores: 2,
                capabilities: known(&Capability::ALL),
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
                flaws: unlisted(),
                memory_encryption: Reading::Known(Known::read(MemoryEncryption::None)),
                kernel_sme: Reading::Known(Known::read(KernelSme::NotOffered)),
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
        let read = read_under_its_root(at, &processor()).expect("read");
        for lacking in [
            Capability::Tpm2,
            Capability::Uefi,
            Capability::SecureBoot,
            Capability::Iommu,
            Capability::Virtualisation,
        ] {
            assert!(!read.had().contains(&lacking), "{lacking}");
        }
        assert_eq!(read.secure_boot, SecureBoot::Absent);
        // No TPM at all, no disk and no network: none of each.
        std::fs::remove_dir_all(at.join("sys/class/tpm")).expect("removed");
        std::fs::remove_dir_all(at.join("sys/block")).expect("removed");
        std::fs::remove_dir_all(at.join("sys/class/net")).expect("removed");
        std::fs::remove_dir_all(at.join("sys/kernel/iommu_groups")).expect("removed");
        let read = read_under_its_root(at, &processor()).expect("read");
        assert!(read.disks.is_empty() && read.ports.is_empty());
    }

    #[test]
    fn secure_boot_off_or_in_setup_mode_is_had_and_said() {
        let root = machine();
        put(
            root.path(),
            &variable(&Variable::SECURE_BOOT),
            b"\x06\0\0\0\0",
        );
        let read = read_under_its_root(root.path(), &processor()).expect("read");
        assert_eq!(read.secure_boot, SecureBoot::Off);
        assert!(read.had().contains(&Capability::SecureBoot));
        put(
            root.path(),
            &variable(&Variable::SETUP_MODE),
            b"\x06\0\0\0\x01",
        );
        let read = read_under_its_root(root.path(), &processor()).expect("read");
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
            (
                variable(&Variable::SECURE_BOOT).as_str(),
                "\x06\0\0\0\x02",
                "SecureBoot-",
            ),
        ] {
            let root = machine();
            put(root.path(), path, contents);
            let error = read_under_its_root(root.path(), &processor()).expect_err(path);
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
            let error = read_under_its_root(root.path(), &processor()).expect_err(gone);
            assert!(matches!(error, Unread::File { .. }), "{gone}");
            assert!(
                error.to_string().ends_with("cannot be read"),
                "{}",
                atomos_error::said(&error)
            );
        }
        // A directory that is a file does not list, whether a machine may
        // lack it or not.
        for listed in ["sys/block", "sys/class/tpm"] {
            let root = machine();
            let at = root.path().join(listed);
            if at.is_dir() {
                std::fs::remove_dir_all(&at).expect("removed");
                std::fs::write(&at, "").expect("written");
            } else {
                std::fs::remove_file(&at).expect("removed");
                std::fs::create_dir_all(&at).expect("made");
            }
            let error = read_under_its_root(root.path(), &processor()).expect_err(listed);
            assert!(matches!(error, Unread::File { .. }), "{listed}");
            assert!(
                error.to_string().contains(listed),
                "{}",
                atomos_error::said(&error)
            );
        }
        // Nor does a variable that is a directory read.
        let root = machine();
        let setup = root.path().join(variable(&Variable::SETUP_MODE));
        std::fs::remove_file(&setup).expect("removed");
        std::fs::create_dir_all(&setup).expect("made");
        let error = read_under_its_root(root.path(), &processor()).expect_err("a directory");
        assert!(
            matches!(
                error,
                Unread::Variable(atomos_uefi_variables::Error::Read { .. })
            ),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(error.path(), setup);
        // A file that is a directory does not read.
        let root = machine();
        std::fs::remove_file(root.path().join("sys/devices/system/cpu/online")).expect("removed");
        std::fs::create_dir_all(root.path().join("sys/devices/system/cpu/online")).expect("made");
        assert!(matches!(
            read_under_its_root(root.path(), &processor()),
            Err(Unread::File { .. })
        ));
    }

    #[test]
    fn an_inventory_is_recorded_and_read_back_line_for_line() {
        let root = machine();
        let read = read_under_its_root(root.path(), &processor()).expect("read");
        let lines = read.lines();
        assert_eq!(
            lines,
            "memory 402653184\ncores 2\ncapabilities \
             x86-64-v3,aes,virtualisation,iommu,tpm-2.0,uefi,secure-boot,graphics\n\
             capabilities-not-known none\nsecure-boot on\nflaws \
             not-reported:the\\x20kernel\\x20lists\\x20no\\x20flaws\\x20of\\x20the\\x20processor\\x20(it\\x20lists\\x20them\\x20on\\x20x86\\x20since\\x204.15)\n\
             memory-encryption known none\nkernel-sme known not-offered\n\
             disk nvme0n1 256060514304 [nvme0n1] nvme 512/512 write-back \
             not-reported:the\\x20disk\\x20declares\\x20no\\x20zones\\x2c\\x20and\\x20its\\x20model\\x20is\\x20on\\x20no\\x20maker's\\x20list \
             not-reported:only\\x20ATA's\\x20IDENTIFY\\x20says\\x20it\\x2c\\x20and\\x20the\\x20disk\\x20is\\x20no\\x20ATA\\x20disk \
             no-raid controller=0000:00:04.0\n\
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
            "memory 0\ncores 0\ncapabilities none\ncapabilities-not-known none\nsecure-boot \
             absent\nflaws not-reported:not\\x20read\nmemory-encryption known none\n\
             kernel-sme known not-offered\n"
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
        let read = read_under_its_root(machine().path(), &processor()).expect("read");
        // The memory as a person reads it, installed: never the blocks'
        // 384 MiB the machine is judged by.
        let installed = Some(crate::installed::Said::Installed(512 << 20));
        assert_eq!(
            read.rows(installed),
            [
                ["Memory", "512\u{a0}MiB"],
                ["Processors", "2"],
                [
                    "Capabilities",
                    "x86-64-v3, AES-NI, VT-x or AMD-V enabled, an IOMMU enabled, TPM 2.0, UEFI, \
                     Secure Boot, graphics atomos 1.0 draws on (a card other than NVIDIA's, or \
                     none)"
                ],
                [
                    "Disks",
                    "nvme0n1 of 256\u{a0}GB on NVMe, vda of 21.4\u{a0}GB, vdb of 42.9\u{a0}GB"
                ],
                ["Network ports", "enp0s2, enp0s3, w\\xc3\\xa4n"],
                [
                    "Graphics cards",
                    "Intel's card 8086:a7a0 at 0000:00:02.0, NVIDIA's card 10de:25a2 at \
                     0000:01:00.0"
                ],
                ["Secure Boot", "on"],
                [
                    "Processor flaws",
                    "not reported: the kernel lists no flaws of the processor (it lists them on \
                     x86 since 4.15)"
                ],
                [
                    "Memory encryption",
                    "none: the processor offers no way to encrypt memory"
                ],
            ]
            .map(|[name, said]| [name.to_owned(), said.to_owned()])
        );
        let bare = Inventory::default().rows(None);
        assert_eq!(
            bare.iter()
                .map(|[_, said]| said.as_str())
                .collect::<Vec<_>>(),
            [
                atomos_quantity_notation::NOT_KNOWN,
                "0",
                "none",
                "none",
                "none",
                "none",
                "not in the firmware",
                "not reported: not read",
                "none: the processor offers no way to encrypt memory"
            ]
        );
    }

    /// Requirement: D-20261224-0220 -- a summary says each capability not
    /// known with why, and each flaw unmitigated with the kernel's words.
    /// Technique: equivalence partitioning over the flaws' states. Oracle:
    /// [`crate::fact::Reading::why_not`] and the kernel's lines.
    #[test]
    fn a_summary_says_what_is_not_known_and_each_flaw() {
        let read = super::read(
            "memory 0\ncores 1\ncapabilities none\ncapabilities-not-known uefi:host\nsecure-boot \
             absent\nflaws known tsa:Vulnerable,mds:Vulnerable\nmemory-encryption host\n\
             kernel-sme host\n",
        )
        .expect("read");
        let rows = read.rows(Some(crate::installed::Said::Usable(31 << 30)));
        assert_eq!(rows[0][1], "31\u{a0}GiB usable");
        assert_eq!(
            rows[2][1],
            "UEFI (a virtual machine: its host has it, and lets the guest see it only in part)"
        );
        assert_eq!(
            rows[7],
            ["Processor flaws", "tsa (Vulnerable), mds (Vulnerable)"]
        );
        assert_eq!(
            rows[8],
            [
                "Memory encryption",
                "a virtual machine: its host has it, and lets the guest see it only in part"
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
            // A namespace's device is its controller, of the class `nvme`,
            // whose serial udev reads (roadmap M19.67).
            if name.starts_with("nvme") {
                let class = root.path().join("sys/class/nvme");
                std::fs::create_dir_all(&class).expect("made");
                std::os::unix::fs::symlink(&class, blocks.join(name).join("device/subsystem"))
                    .expect("a link");
            }
        };
        disk("vda", &[("serial", b"  vd 1  \n")]);
        disk(
            "sda",
            &[
                ("device/vendor", b"ATA     \n"),
                ("device/vpd_pg80", b"\0\x80\0\x06 WD-01"),
            ],
        );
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
        // A page 0x80 is asked of a SCSI disk alone, as udev asks it.
        for (disk, file, contents) in [
            ("nvme0n1", "nguid", &b"0025385b\n"[..]),
            ("nvme0n1", "eui", b"00 25\n"),
            ("sda", "device/vpd_pg80", b"\0\x83\0\x01x"),
        ] {
            let root = tempfile::tempdir().expect("a directory");
            let blocks = root.path().join("sys/block");
            put(&blocks, &format!("{disk}/size"), "8\n");
            if file != "device/vpd_pg80" {
                put(&blocks, &format!("{disk}/device/serial"), "S\n");
            }
            put(&blocks, &format!("{disk}/{file}"), contents);
            let error = crate::disk::disks(root.path()).expect_err("refused");
            assert!(error.path().ends_with(file), "{}", error.path().display());
        }
    }

    /// A record every line of which is in its one way.
    const GOOD: &str = "memory 1\ncores 1\ncapabilities aes\ncapabilities-not-known none\n\
                        secure-boot absent\nflaws known\nmemory-encryption known none\n\
                        kernel-sme known not-offered\n\
                        disk sda 2 sda hdd 512/512 write-back not-reported:none not-reported:none no-raid\n\
                        port eno1\n";

    /// The line the record `text` is refused at.
    fn refused(text: &str) -> usize {
        match super::read(text) {
            Err(super::Error::Line { line, .. }) => line,
            Ok(read) => panic!("{text:?} read as {read:?}"),
        }
    }

    /// Verifies: REQ-PLANE-30. Technique: partition, syntax. Oracle: specification.
    #[test]
    fn a_record_s_graphics_cards_come_last_by_their_identifiers() {
        let good = GOOD.replace("capabilities aes\n", "capabilities aes,graphics\n");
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
        // The capability is read as its lines say it, which the machine is
        // judged by.
        let nvidia = format!("{GOOD}graphics 0000:01:00.0 10de:2520\n");
        let read = super::read(&nvidia).expect("read");
        assert_eq!(
            read.capabilities[&Capability::Graphics],
            Reading::Known(Known::read(false))
        );
        assert_eq!(read.lines(), nvidia);
        assert_eq!(
            refused(&format!(
                "{good}graphics 0000:00:02.0 8086:a7a0\nport eno2\n"
            )),
            12
        );
        assert_eq!(
            refused(&format!(
                "{good}graphics 0000:00:02.0 8086:a7a0\ndisk sdb 2 sdb hdd 512/512 write-back \
                 not-reported:none not-reported:none no-raid\n"
            )),
            12
        );
        assert_eq!(refused(&format!("{good}graphics 0000:00:02.0 8086\n")), 11);
    }

    #[test]
    fn a_record_out_of_its_one_way_is_refused_at_its_line() {
        let good = GOOD;
        let disk =
            "disk sda 2 sda hdd 512/512 write-back not-reported:none not-reported:none no-raid";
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
            5
        );
        assert_eq!(
            refused(&good.replace("secure-boot absent", "secure-boot maybe")),
            5
        );
        assert_eq!(
            refused(&good.replace(
                "aes\ncapabilities-not-known none\nsecure-boot absent",
                "aes,secure-boot\ncapabilities-not-known none\nsecure-boot absent"
            )),
            5
        );
        assert!(
            super::read(&good.replace(
                "aes\ncapabilities-not-known none\nsecure-boot absent",
                "aes,secure-boot\ncapabilities-not-known none\nsecure-boot off"
            ))
            .is_ok()
        );
        // A disk's line as Disk::line writes it, or refused at its line;
        // each of its words is held in crate::disk's own tests.
        assert_eq!(refused(&good.replace(disk, "disk sda 2 sda")), 9);
        assert_eq!(refused(&good.replace(disk, "disk sda 2 sda nvme")), 9);
        assert_eq!(refused(&good.replace(" hdd ", " NVMe ")), 9);
        assert_eq!(refused(&format!("{good}{disk}\n")), 11);
        assert_eq!(refused(&format!("{good}port\n")), 11);
        assert_eq!(refused(&format!("{good}port eno1")), 11);
        assert_eq!(refused(&format!("{good}port w\u{e4}n\n")), 11);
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

    /// Requirement: decision 0099 as amended 2026-12-24 -- the record writes
    /// each capability not known and the flaws in their state, and its
    /// reader reads them back or refuses them at their line. Technique:
    /// equivalence partitioning over the four states, and boundary values
    /// of each field's form. Oracle: the record's grammar in the module's
    /// documentation.
    #[test]
    fn a_reading_in_each_state_reads_back_and_is_refused_at_its_line() {
        let good = GOOD;
        let not_known = |said: &str| {
            good.replace(
                "capabilities-not-known none",
                &format!("capabilities-not-known {said}"),
            )
        };
        // Each state but known, by its word and its reason where it has one,
        // in the capabilities' order, none of them had.
        let read = super::read(&not_known(
            "uefi:host,secure-boot:not-reported:none\\x3a\\x20said",
        ))
        .expect("read");
        assert_eq!(read.capabilities[&Capability::Uefi], Reading::Host);
        assert_eq!(
            read.capabilities[&Capability::SecureBoot],
            Reading::NotReported("none: said".into())
        );
        assert_eq!(super::read(&read.lines()), Ok(read));
        let read = super::read(&not_known("tpm-2.0:error:sys/class/tpm")).expect("read");
        assert_eq!(
            read.capabilities[&Capability::Tpm2],
            Reading::Unread("sys/class/tpm".into())
        );
        for refused_at_4 in [
            "",
            "aes:host",
            "uefi:known",
            "uefi:maybe:x",
            "uefi",
            "avx:host",
            "uefi:host,tpm-2.0:host",
            "uefi:host,uefi:host",
            "uefi:not-reported:a:b",
            "uefi:not-reported:a\\x3A",
            "uefi:not-reported:\\xff",
            "uefi:host:x",
        ] {
            assert_eq!(refused(&not_known(refused_at_4)), 4, "{refused_at_4:?}");
        }
        // The flaws, in each state, and each refused at their line.
        let flaws = |said: &str| good.replace("flaws known", &format!("flaws {said}"));
        let read = super::read(&flaws(
            "known tsa:Vulnerable\\x3a\\x20Safe\\x20RET\\x2c\\x20no\\x20microcode,mds:Vulnerable",
        ))
        .expect("read");
        assert_eq!(
            read.flaws,
            Reading::Known(Known::read(vec![
                crate::fitness::tests::flaw("tsa", "Vulnerable: Safe RET, no microcode"),
                crate::fitness::tests::flaw("mds", "Vulnerable"),
            ]))
        );
        assert_eq!(super::read(&read.lines()), Ok(read));
        for state in ["host", "not-reported:none", "error:sys"] {
            let read = super::read(&flaws(state)).expect(state);
            assert_eq!(read.flaws.word(), state.split(':').next().expect("a word"));
            assert_eq!(super::read(&read.lines()), Ok(read));
        }
        for refused_at_6 in [
            "known ",
            "knownx",
            "known tsa",
            "known tsa:",
            "known :x",
            "known tsa:a,",
            "known tsa:a b",
            "maybe",
            "host:x",
        ] {
            assert_eq!(refused(&flaws(refused_at_6)), 6, "{refused_at_6:?}");
        }
        // A why longer than a field -- an error quoting what a file said --
        // is written cut at a whole character, and reads back.
        let long = Inventory {
            flaws: Reading::Unread("a b".repeat(2000).into_boxed_str()),
            ..Inventory::default()
        };
        let back = super::read(&long.lines()).expect("read back");
        let (whole, cut) = (
            long.flaws.why_not().expect("not known"),
            back.flaws.why_not().expect("not known"),
        );
        assert!(cut.len() < whole.len() && whole.starts_with(&cut), "{cut}");
    }

    /// Verifies: M4.202. Technique: partition. Oracle: specification.
    ///
    /// M4.202 -- the record writes whether the processor encrypts memory and the kernel's use
    /// of AMD's SME in their states, and its reader reads them back or refuses them at their
    /// line. Inputs: each state and each known value's words. Decided by: the record's grammar
    /// in the module's documentation.
    #[test]
    fn memory_encryption_and_the_kernel_s_sme_read_back_and_are_refused_at_their_lines() {
        let good = GOOD;
        // Whether the processor encrypts memory, in each state, and each
        // refused at its line.
        let encryption = |said: &str| {
            good.replace(
                "memory-encryption known none",
                &format!("memory-encryption {said}"),
            )
        };
        for state in MemoryEncryption::ALL {
            let read = super::read(&encryption(&format!("known {}", state.word()))).expect("read");
            assert_eq!(read.memory_encryption, Reading::Known(Known::read(state)));
            assert_eq!(super::read(&read.lines()), Ok(read));
        }
        for state in ["host", "not-reported:none", "error:sys"] {
            let read = super::read(&encryption(state)).expect(state);
            assert_eq!(
                read.memory_encryption.word(),
                state.split(':').next().expect("a word")
            );
            assert_eq!(super::read(&read.lines()), Ok(read));
        }
        for refused_at_7 in [
            "known",
            "known ",
            "known tme",
            "known tme-off ",
            "known tsme-off",
            "known sme-off-tsme-unsaid",
            "maybe",
            "host:x",
        ] {
            assert_eq!(refused(&encryption(refused_at_7)), 7, "{refused_at_7:?}");
        }
        assert_eq!(refused(&good.replace("memory-encryption", "encryption")), 7);
        // The kernel's use of AMD's SME, the same way at its line.
        let sme = |said: &str| {
            good.replace(
                "kernel-sme known not-offered",
                &format!("kernel-sme {said}"),
            )
        };
        for state in KernelSme::ALL {
            let read = super::read(&sme(&format!("known {}", state.word()))).expect("read");
            assert_eq!(read.kernel_sme, Reading::Known(Known::read(state)));
            assert_eq!(super::read(&read.lines()), Ok(read));
        }
        for state in ["host", "not-reported:none", "error:sys"] {
            let read = super::read(&sme(state)).expect(state);
            assert_eq!(
                read.kernel_sme.word(),
                state.split(':').next().expect("a word")
            );
            assert_eq!(super::read(&read.lines()), Ok(read));
        }
        for refused_at_8 in ["known", "known used ", "known none", "maybe"] {
            assert_eq!(refused(&sme(refused_at_8)), 8, "{refused_at_8:?}");
        }
        assert_eq!(refused(&good.replace("kernel-sme", "sme")), 8);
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
        let read = read_under_its_root(Path::new("/"), &Processor::detected())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(read.judged_memory > 0 && read.cores > 0, "{read:?}");
        assert!(
            read.had().contains(&Capability::MicroarchitectureLevel),
            "{read:?}"
        );
        // A record carries a card's identifiers, never its model.
        let mut recorded = read.clone();
        for card in &mut recorded.graphics {
            card.model = None;
        }
        assert_eq!(super::read(&read.lines()), Ok(recorded));
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Requirement: the record is the hardware unit's to write and the
        /// updater's to read (decision 0099): every reading written reads
        /// back -- a why that quotes a file's whole contents as well, cut to
        /// the longest field. Technique: property-based, write then read,
        /// over any text. Oracle: the reading written, its why a prefix of
        /// the one written where that was longer than a field.
        #[test]
        fn every_reading_written_reads_back(
            why in "\\PC{1,2000}",
            name in "\\PC{1,64}",
            said in "\\PC{1,128}",
            unread in proptest::bool::ANY,
        ) {
            let flaws = if unread {
                Reading::Unread(why.clone().into_boxed_str())
            } else {
                Reading::NotReported(why.clone().into_boxed_str())
            };
            let mut capabilities = known(&[]);
            let aes = match &flaws {
                Reading::Unread(why) => Reading::Unread(why.clone()),
                _ => Reading::NotReported(why.clone().into_boxed_str()),
            };
            capabilities.insert(Capability::Aes, aes);
            let written = Inventory { capabilities, flaws, ..Inventory::default() };
            let read = super::read(&written.lines()).expect("read back");
            for (back, whole) in [
                (read.flaws.why_not(), written.flaws.why_not()),
                (read.capabilities[&Capability::Aes].why_not(), written.capabilities[&Capability::Aes].why_not()),
            ] {
                let (back, whole) = (back.expect("not known"), whole.expect("not known"));
                proptest::prop_assert!(whole.starts_with(&back), "{back:?}");
            }
            let listed = Inventory {
                flaws: Reading::Known(Known::read(vec![
                    crate::vulnerability::Vulnerability { name, said },
                ])),
                ..Inventory::default()
            };
            proptest::prop_assert_eq!(super::read(&listed.lines()), Ok(listed));
        }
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
        assert_eq!(
            crate::sysfs::line(&seed("flaw-line.bin")),
            Some("Vulnerable: Safe RET, no microcode")
        );
        for name in [
            "record.bin",
            "record-nvme.bin",
            "record-unread.bin",
            "record-graphics.bin",
            "record-graphics-nvidia-alone.bin",
        ] {
            let record = seed(name);
            assert_eq!(super::read(&record).map(|read| read.lines()), Ok(record));
        }
        assert_eq!(
            crate::sysfs::cpu_modalias(&seed("cpu-modalias.bin")).map(|said| said.features.len()),
            Some(10)
        );
    }

    /// Verifies: REQ-CLI-122. Technique: partition. Oracle: specification.
    /// A reason with a cause and one without, each line written out by hand.
    /// What a reading that could not be made says of itself is the one
    /// line every error is said by: the file, then the kernel's answer.
    #[test]
    fn an_unread_fact_says_its_file_and_every_cause_under_it() {
        let file = Unread::File {
            path: Path::new("/sys/a").into(),
            source: std::io::Error::from_raw_os_error(13),
        };
        assert_eq!(
            atomos_error::said(&file),
            "/sys/a cannot be read: Permission denied (os error 13)"
        );
        let malformed = Unread::Malformed {
            path: Path::new("/sys/b").into(),
            said: "x".to_owned(),
        };
        assert_eq!(
            atomos_error::said(&malformed),
            "/sys/b says \"x\", which is not what the kernel writes there"
        );
    }

    /// Verifies: REQ-FILE-11, REQ-FILE-12. Technique: boundary. Oracle:
    /// specification. A source without end, `/dev/zero`, read as a kernel's
    /// file is: as its bytes, refused at [`super::LARGEST_FILE`], saying
    /// the bound, rather than filling the memory -- the refusal an
    /// assurance drill that dropped the bound did not meet; as its text,
    /// its first [`super::LARGEST_FILE`] bytes and no more.
    #[test]
    fn a_file_without_end_is_refused_as_bytes_and_read_to_its_bound_as_text() {
        let endless = Path::new("/dev/zero");
        let error = super::bytes(endless).expect_err("a file without end");
        assert!(matches!(error, Unread::Malformed { .. }));
        assert!(
            error
                .to_string()
                .contains(&format!("more than {} bytes", super::LARGEST_FILE)),
            "{}",
            atomos_error::said(&error)
        );
        let text = super::text(endless).expect("its beginning");
        assert_eq!(text.len() as u64, super::LARGEST_FILE);
        assert!(text.bytes().all(|byte| byte == 0));
    }

    /// Verifies: REQ-FILE-11. Technique: partition -- a directory, which
    /// opens and is no file to read, and a file whose bytes are no UTF-8.
    /// Oracle: specification. A kernel's file that cannot be read, or that
    /// is no text, is unread by its path, the second as data.
    #[test]
    fn a_kernel_file_that_cannot_be_read_or_is_no_text_is_unread_by_its_path() {
        let unread = super::text(Path::new("/"));
        assert!(matches!(&unread, Err(Unread::File { path, .. }) if path == Path::new("/")));
        // A file whose bytes are no UTF-8 is no text: unread, as data.
        let directory = tempfile::tempdir().expect("a directory");
        let garbled = directory.path().join("garbled");
        std::fs::write(&garbled, [0xff, 0xfe]).expect("written");
        let unread = super::text(&garbled);
        assert!(matches!(
            &unread,
            Err(Unread::File { path, source })
                if *path == garbled && source.kind() == std::io::ErrorKind::InvalidData
        ));
    }
}
