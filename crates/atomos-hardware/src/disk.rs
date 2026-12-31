// SPDX-License-Identifier: Apache-2.0

//! One disk of the machine's own, and what the plan of its pools, atomos
//! Setup's storage screen and `atomos test` need to know of it (Q-507,
//! roadmap M19.16; research zfs-tuning §3.1): which class of device it is,
//! its sectors, its write cache, its zone model, whether it can bound its
//! error recovery, whether a RAID controller stands between it and the
//! machine, the controller and the place it hangs off, and its maker and
//! model --
//! each read from the file the kernel writes it in, never from a tool, and
//! never guessed: each fact is a [`Reading`], the one reading of a
//! machine's facts (decision 0099 as amended 2026-12-24), in its four
//! states -- known, not reported, unread (`error`) or the host's -- each
//! not known with its reason. Only what names a disk -- its size, its
//! identity -- is required of it; a fact whose file cannot be read is
//! unread, its reason the file and its error and never what the file or
//! another says, and the rest are read all the same.
//!
//! | Fact | Read from | Why there |
//! | --- | --- | --- |
//! | Class ([`Class`]) | an `NVMe` controller on PCI Express above it ([`crate::transport::nvme`]); a paravirtual transport above it -- virtio, Xen, Hyper-V's `VMBus`, VMware's PVSCSI -- or an `NVMe` controller on a fabric ([`crate::transport::virtualised`]); else `queue/rotational` | The kernel's own word on the medium: `sd` clears `rotational` only where the disk's Block Device Characteristics page says it does not rotate (libata answers it from IDENTIFY word 217), so a disk that says nothing is counted rotating, as the kernel counts it. A disk another machine provides is never a medium of the machine's own, whatever it says it is |
//! | Sectors ([`Sectors`]) | `queue/logical_block_size`, `queue/physical_block_size` | The sectors the kernel addresses the disk in and the ones it writes atomically: a pool's `ashift` and the installer's layout (decision 0133) |
//! | Write cache ([`WriteCache`]) | `queue/write_cache` | `write through` where the disk has no volatile write cache, so that every write it completes is on its medium: `nvme` sets it from the controller's VWC bit, `sd` from the caching page's WCE bit. Power-loss protection itself is in no standard a disk answers and no file of the kernel's: it is not read (study hardwarefitness §8.1) |
//! | Zone model ([`ZoneModel`]) | `queue/zoned`; the SCSI disk's `zoned_cap`; [`DRIVE_MANAGED`], a maker's own list | `queue/zoned` says `host-managed` or `none` and nothing else in 6.12 and 7.3 (`queue_zoned_show`): a host-aware disk is used as a regular one, and a drive-managed one hides its zones. `sd` reads both from the Block Device Characteristics page -- libata from IDENTIFY word 69 -- into `zoned_cap`; a drive-managed disk that does not say so is known only by its model, from its maker's list, and is otherwise not reported |
//! | Error recovery control ([`ErrorRecovery`]) | IDENTIFY word 206, which libata shows as the ATA device's `id` | Bits 0 and 3: the SCT command transport and its Error Recovery Control command (ACS-3; `include/linux/ata.h`). Only ATA's IDENTIFY says it; any other disk's is not reported |
//! | RAID ([`Raid`]) | a PCI function of the class RAID bus controller (01 04) above it; a logical volume by its controller's driver ([`VOLUMES`]) | A controller in RAID mode -- Intel's RST and VMD, a RAID adapter -- is named by its class, and a volume it presents in place of the disks is told by where its driver puts volumes: no file says it for every driver |
//! | Controller | the nearest PCI function of the class mass storage controller (01) above it -- under `NVMe`'s native multipath, above the first controller of its subsystem | The controller is a fault domain: every disk on it goes when it does |
//! | Place ([`Place`]) | the enclosure slot the SCSI enclosure services link it from (`enclosure_device:<slot>`); else the longest link of `/dev/disk/by-path` that names it | The bay a person pulls a disk from, by the enclosure's own identifier and its slot's name; where there is no enclosure, the port, as udev names it for every disk it handled -- by its own scheme where it keeps an older one beside it |
//! | Maker | a SCSI device's `vendor`, but SAT's `ATA` | Who made the disk, in words: the T10 vendor identification a SCSI device answers in its standard INQUIRY data (SPC-5), a word T10 assigns its maker -- `SEAGATE`, a USB bridge's `SanDisk`. A disk on ATA answers `ATA` through a SCSI-to-ATA translation (SAT-4's standard INQUIRY data; libata's `ata_scsiop_inq_std` writes it), which names no maker; a virtio disk's `vendor` is its PCI vendor's number and an `NVMe` controller has none: their makers are in their models, never guessed from a number |
//! | Model | `device/model` | What the disk's driver says it is: SCSI's and ATA's INQUIRY product, `NVMe`'s controller model |
//!
//! Which disk it is ([`Identity`]) is its serial as udev spells it -- the
//! one string the record, atomos Setup's description of a disk, the
//! installer and a settings file all show ([`crate::serial`]; the
//! coordinator's ruling of 2026-12-27, option B) -- or, where it shows
//! none, its kernel's name, marked, which no settings file names a disk
//! by. An `NVMe` namespace shares its controller's serial and is told apart
//! by its own identifier beside it ([`Disk::namespace`]).
//!
//! A disk reached by several paths -- a SAS disk on two ports, an `NVMe`
//! namespace on two controllers without native multipath, each a disk of
//! the kernel's -- is one disk: the paths that name one identity, one
//! namespace and one world-wide name (a namespace's `wwid`, a SCSI
//! device's `device/wwid`) are its paths ([`Disk::paths`]); never on ATA,
//! one link to one disk.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::fact::{Known, Reading};
use crate::inventory::{Unread, entries, escaped, named, recordable, said, unescaped};

/// Where udev links each disk it handled by the port it hangs off, under
/// the root.
const BY_PATH: &str = "dev/disk/by-path";

/// The class a PCI function's `class` says for a mass storage controller,
/// its base class.
const MASS_STORAGE: u32 = 0x01;

/// The class and sub-class a PCI function's `class` says for a RAID bus
/// controller.
const RAID_BUS: u32 = 0x0104;

/// The drives their makers list as recording by drive-managed shingles,
/// each by the model number its maker gives: Western Digital's "WD Internal
/// Client HDD Recording Technology -- SMR Drives by Capacity" of 2020-07-07
/// (<https://blog.westerndigital.com/wp-content/uploads/2020/07/WD_SMR_SKUs_vDS.pdf>),
/// read by the study hardwarefitness: WD Red 3.5", WD Blue 3.5" and 2.5",
/// WD Black 2.5". The one list of exact model numbers a maker published:
/// Seagate's and Toshiba's lists name families and capacities, of which a
/// model of the same family and capacity may record conventionally
/// (ST4000DM000 beside ST4000DM004), so none of theirs is here.
pub const DRIVE_MANAGED: [&str; 10] = [
    "WD20EFAX",
    "WD30EFAX",
    "WD40EFAX",
    "WD60EFAX",
    "WD20EZAZ",
    "WD60EZAZ",
    "WD10SPZX",
    "WD20SPZX",
    "WD5000LPSX",
    "WD10SPSX",
];

/// Where each RAID controller's driver puts the logical volumes it
/// presents, by the driver's name, as the kernel's sources of 6.12 and 7.3
/// say it: the SCSI channel of its volumes, or its device's `raid_level`,
/// which says `N/A` for a disk passed through.
pub const VOLUMES: [(&str, Volumes); 5] = [
    // drivers/scsi/megaraid/megaraid_sas.h: MEGASAS_IS_LOGICAL, a channel
    // at or past MEGASAS_MAX_PD_CHANNELS (2).
    ("megaraid_sas", Volumes::ChannelFrom(2)),
    // drivers/scsi/mpt3sas/mpt3sas_scsih.c: RAID_CHANNEL (1).
    ("mpt3sas", Volumes::Channel(1)),
    // drivers/scsi/aacraid/linit.c: "all containers are on the virtual
    // channel 0 (CONTAINER_CHANNEL)".
    ("aacraid", Volumes::Channel(0)),
    // drivers/scsi/hpsa.c: raid_level_show, `N/A` but for a logical drive.
    ("hpsa", Volumes::RaidLevel),
    // drivers/scsi/smartpqi/smartpqi_init.c: pqi_raid_level_show, alike.
    ("smartpqi", Volumes::RaidLevel),
];

/// How a RAID controller's driver tells a logical volume from a disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Volumes {
    /// Its volumes are on this SCSI channel.
    Channel(u32),
    /// Its volumes are on this SCSI channel and past it.
    ChannelFrom(u32),
    /// Its volumes say a RAID level in their device's `raid_level`.
    RaidLevel,
}

/// One disk of the machine's own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Disk {
    /// The kernel's name for it: `sda`, `nvme0n1`, `vda`.
    pub name: String,
    /// How many bytes it holds.
    pub bytes: u64,
    /// Which disk it is: its serial, or its kernel name where it shows
    /// none. The kernel names disks in the order they answer, which may
    /// change from one start to the next; a disk is the one its identity
    /// -- and, for an `NVMe` namespace, its namespace -- says
    /// ([`crate::parts`]).
    pub identity: Identity,
    /// What tells an `NVMe` namespace apart from the others of its
    /// controller, whose serial they share ([`crate::serial::namespace`]):
    /// its NGUID, else its EUI-64, else its number; none for a disk that
    /// is no namespace.
    pub namespace: Option<String>,
    /// The class of device it is.
    pub class: Reading<Class>,
    /// Its sectors.
    pub sectors: Reading<Sectors>,
    /// Whether it caches what it is written in volatile memory.
    pub cache: Reading<WriteCache>,
    /// Its zone model: whether it records in shingles, and who manages
    /// them.
    pub zones: Reading<ZoneModel>,
    /// Whether it can be told to give up on a sector it cannot read in
    /// time.
    pub recovery: Reading<ErrorRecovery>,
    /// Whether a RAID controller stands between it and the machine.
    pub raid: Reading<Raid>,
    /// The PCI address of the controller it hangs off, `0000:00:17.0`:
    /// none where no mass storage controller is above it.
    pub controller: Option<String>,
    /// Where it is: its bay, or its port; none where neither is said.
    pub place: Option<Place>,
    /// Who made it, in words, as its SCSI device answers it -- its T10
    /// vendor word, never SAT's `ATA` nor a bus's number -- written as
    /// [`escaped`] writes a name; none where nothing names its maker in
    /// words.
    pub maker: Option<String>,
    /// Its model as its driver says it, written as [`escaped`] writes a
    /// name; none where its driver says none.
    pub model: Option<String>,
    /// The kernel's names of its other paths, where it is reached by
    /// several: none for a disk reached by one.
    pub paths: Vec<String>,
}

/// Which disk a disk is, as a record writes it and a settings file names
/// it (the coordinator's ruling of 2026-12-27, option B).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identity {
    /// Its serial, as udev spells it ([`crate::serial::spelled`]): the one
    /// string the record, atomos Setup's description of the disk, the
    /// installer's readers and a settings file all show.
    Serial(String),
    /// Its kernel's name, as [`escaped`] writes a name, where it shows no
    /// serial of its own -- written `[<name>]`, which udev spells no serial
    /// as, so that no settings file names a disk by it.
    Name(String),
}

impl Identity {
    /// The longest serial a record writes: a page.
    const LONGEST: usize = 4096;

    /// Which disk the one at `at`, the kernel's `name`, is: its serial
    /// ([`crate::serial::of_the_disk`]), else its name -- also where its
    /// serial is longer than a record writes.
    ///
    /// # Errors
    ///
    /// A file of its serial's that cannot be read, or says what its driver
    /// never writes.
    pub fn read(at: &Path, name: &OsStr) -> Result<Self, Unread> {
        Ok(crate::serial::of_the_disk(at)?
            .filter(|serial| serial.len() <= Self::LONGEST)
            .map_or_else(|| Self::Name(escaped(name)), Self::Serial))
    }

    /// Its word in a record: the serial, or `[<name>]`.
    #[must_use]
    pub fn word(&self) -> String {
        match self {
            Self::Serial(serial) => serial.clone(),
            Self::Name(name) => format!("[{name}]"),
        }
    }

    /// The identity a record's word `word` says, as [`Identity::word`]
    /// writes it; none where it is not so.
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        match word
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            Some(name) => canonical(name).then(|| Self::Name(name.to_owned())),
            None => (crate::serial::is_spelled(word) && word.len() <= Self::LONGEST)
                .then(|| Self::Serial(word.to_owned())),
        }
    }
}

impl Serialize for Identity {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.word())
    }
}

/// Why a disk's zone model is not reported: no file of the kernel's says
/// it, the disk declares none, and its model is on no maker's list.
const ZONES_NOT_REPORTED: &str = "the disk declares no zones, and its model is on no maker's list";

/// Why a disk's error recovery control is not reported: only ATA's
/// IDENTIFY says it.
const RECOVERY_NOT_REPORTED: &str = "only ATA's IDENTIFY says it, and the disk is no ATA disk";

/// A fact the kernel says, known: what this module's readers read.
fn known<T>(fact: T) -> Reading<T> {
    Reading::Known(Known::read(fact))
}

/// The word a record writes `reading` with: the fact's, by `word`, where
/// it is known; else its state's, `not-reported:<why>`, `error:<why>` or
/// `host`, as the inventory writes every reading ([`crate::inventory`]).
fn word<T>(reading: &Reading<T>, word: impl Fn(&T) -> String) -> String {
    match reading {
        Reading::Known(fact) => word(fact.value()),
        Reading::NotReported(_) | Reading::Unread(_) | Reading::Host => {
            crate::inventory::state(reading)
        }
    }
}

/// The reading a record's word `said` says, as [`word`] writes it, its
/// fact read by `fact`. No fact's word holds a colon or is `host`, so none
/// is ever read as a state, nor a state as a fact.
fn from_word<T>(said: &str, fact: impl Fn(&str) -> Option<T>) -> Option<Reading<T>> {
    if said == "host" {
        return Some(Reading::Host);
    }
    match said.split_once(':') {
        Some((state, why)) => {
            let why = crate::inventory::unfielded(why)?.into_boxed_str();
            match state {
                "not-reported" => Some(Reading::NotReported(why)),
                "error" => Some(Reading::Unread(why)),
                _ => None,
            }
        }
        None => fact(said).map(known),
    }
}

/// The class of device a disk is (research zfs-tuning §3.1), which the plan
/// never mixes in one vdev.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Class {
    /// A rotating disk.
    Hdd,
    /// Flash on SATA or SAS: a disk that does not rotate, not on `NVMe`.
    Ssd,
    /// A namespace of a local `NVMe` controller, on PCI Express
    /// ([`crate::transport::nvme`]): what a machine hosting the atomos
    /// Management Plane needs one of, of a size (Q-513, amended by Q-622).
    Nvme,
    /// A disk another machine provides: a hypervisor's paravirtual disk, or
    /// an `NVMe` namespace lent over a fabric. Its medium and its redundancy
    /// are that machine's (research zfs-tuning §4.4).
    Virtual,
}

impl Class {
    /// Every class, in its order.
    pub const ALL: [Self; 4] = [Self::Hdd, Self::Ssd, Self::Nvme, Self::Virtual];

    /// The word a record writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Hdd => "hdd",
            Self::Ssd => "ssd",
            Self::Nvme => "nvme",
            Self::Virtual => "virtual",
        }
    }
}

/// A disk's sectors, in bytes: each a power of two of 512 bytes or more.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Sectors {
    /// The smallest unit the kernel addresses it in.
    pub logical: u32,
    /// The smallest unit it writes atomically: as large as the logical
    /// sector, or larger -- 4096 behind 512 on a disk of 512-byte emulation.
    pub physical: u32,
}

/// Whether a disk caches what it is written in volatile memory, as the
/// kernel says it (`queue/write_cache`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum WriteCache {
    /// It does: a write it completed may be lost with its power until the
    /// kernel has it flushed.
    WriteBack,
    /// It does not: what it completed is on its medium.
    WriteThrough,
}

impl WriteCache {
    /// Every state, in its order.
    pub const ALL: [Self; 2] = [Self::WriteBack, Self::WriteThrough];

    /// The word a record writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::WriteBack => "write-back",
            Self::WriteThrough => "write-through",
        }
    }
}

/// A disk's zone model (ZBC, ZAC): whether it records in zones of shingled
/// tracks, and who manages them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ZoneModel {
    /// Zones only the host writes, in order: the kernel uses it as a zoned
    /// device (`queue/zoned`), an `NVMe` zoned namespace among them.
    HostManaged,
    /// Zones the host may manage, which the kernel uses as a regular disk.
    HostAware,
    /// Zones the disk manages itself, behind a regular disk's commands, as
    /// the disk declares it.
    DriveManaged,
    /// Zones the disk manages itself, by its model on its maker's list
    /// ([`DRIVE_MANAGED`]).
    DriveManagedListed,
}

impl ZoneModel {
    /// Every model, in its order.
    pub const ALL: [Self; 4] = [
        Self::HostManaged,
        Self::HostAware,
        Self::DriveManaged,
        Self::DriveManagedListed,
    ];

    /// The word a record writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::HostManaged => "host-managed",
            Self::HostAware => "host-aware",
            Self::DriveManaged => "drive-managed",
            Self::DriveManagedListed => "drive-managed-listed",
        }
    }
}

/// Whether a disk can be told how long to try a sector it cannot read
/// before it gives up and says so -- SCT Error Recovery Control -- so that
/// a pool repairs the sector from its copies rather than waiting minutes on
/// the disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ErrorRecovery {
    /// The disk says it can.
    Supported,
    /// The disk says it cannot.
    Unsupported,
}

impl ErrorRecovery {
    /// Every state, in its order.
    pub const ALL: [Self; 2] = [Self::Supported, Self::Unsupported];

    /// The word a record writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Supported => "supported",
            Self::Unsupported => "unsupported",
        }
    }
}

/// Whether a RAID controller stands between a disk and the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Raid {
    /// None does.
    Absent,
    /// A controller in RAID mode is above it -- Intel's RST or VMD, a RAID
    /// adapter -- and passes it through as a disk.
    Mode,
    /// It is no disk but a logical volume a RAID controller presents in the
    /// place of its disks, which the pool cannot see or repair.
    Volume,
}

impl Raid {
    /// Every state, in its order.
    pub const ALL: [Self; 3] = [Self::Absent, Self::Mode, Self::Volume];

    /// The word a record writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Absent => "no-raid",
            Self::Mode => "raid-mode",
            Self::Volume => "raid-volume",
        }
    }
}

/// Where a disk is, as a person finds it to pull it (the diskreplace
/// design, §7.1): each part written as [`escaped`] writes a name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Place {
    /// A bay of an enclosure its SCSI enclosure services describe -- whose
    /// fault and locate lights the kernel offers for each bay (`fault`,
    /// `locate` of `drivers/misc/enclosure.c`, which `ses` drives).
    Bay {
        /// The enclosure's logical identifier, as its `id` says it, or the
        /// kernel's name for it where it says none.
        enclosure: String,
        /// The bay's name: its element's descriptor, or its number.
        slot: String,
    },
    /// The port it hangs off, as udev's `by-path` link names it.
    Port(String),
}

impl Disk {
    /// What it is called, as a person reads it: its maker and its model in
    /// words, each as its record has it with its blanks shown as blanks and
    /// runs of them made one, the maker left out where the model begins with
    /// it -- `SEAGATE ST20000NM007D`, `QEMU HARDDISK` -- none where the
    /// record names neither. A byte no person reads stays as the record
    /// writes it, `\x1b`.
    #[must_use]
    pub fn product(&self) -> Option<String> {
        let words = |written: &str| -> String {
            let read = unescaped(written);
            let mut out = String::new();
            for byte in read {
                if byte == b' ' {
                    out.push(' ');
                } else {
                    out.push_str(&escaped(OsStr::from_bytes(&[byte])));
                }
            }
            out.split_whitespace().collect::<Vec<_>>().join(" ")
        };
        let maker = self
            .maker
            .as_deref()
            .map(words)
            .filter(|maker| !maker.is_empty());
        let model = self
            .model
            .as_deref()
            .map(words)
            .filter(|model| !model.is_empty());
        match (maker, model) {
            (Some(maker), Some(model))
                if model
                    .split(' ')
                    .next()
                    .is_some_and(|first| first.eq_ignore_ascii_case(&maker)) =>
            {
                Some(model)
            }
            (Some(maker), Some(model)) => Some(format!("{maker} {model}")),
            (one, other) => one.or(other),
        }
    }

    /// Whether it is on `NVMe`: a namespace of a local `NVMe` controller,
    /// on PCI Express.
    #[must_use]
    pub fn on_nvme(&self) -> bool {
        self.class.known() == Some(&Class::Nvme)
    }

    /// Its line of a record, without the line's end: the name, the bytes,
    /// the identity, then each fact in its order by its word -- the class,
    /// `<logical>/<physical>`, the write cache, the zone model, the error
    /// recovery control and RAID, each `not-reported:<why>`, `error:<why>`
    /// or `host` where it is not known, as the inventory writes every
    /// reading ([`crate::inventory`]) -- then what is said of it, each
    /// `<key>=<value>`: `namespace=`, `controller=`, `enclosure=` and
    /// `bay=` or `port=`, `maker=`, `model=`, and `path=` for each other
    /// path.
    #[must_use]
    pub fn line(&self) -> String {
        let mut line = format!(
            "disk {} {} {} {} {} {} {} {} {}",
            self.name,
            self.bytes,
            self.identity.word(),
            word(&self.class, |class| class.word().to_owned()),
            word(&self.sectors, |sectors| format!(
                "{}/{}",
                sectors.logical, sectors.physical
            )),
            word(&self.cache, |cache| cache.word().to_owned()),
            word(&self.zones, |zones| zones.word().to_owned()),
            word(&self.recovery, |recovery| recovery.word().to_owned()),
            word(&self.raid, |raid| raid.word().to_owned())
        );
        let mut said = |key: &str, value: &str| {
            line.push(' ');
            line.push_str(key);
            line.push('=');
            line.push_str(value);
        };
        if let Some(namespace) = &self.namespace {
            said("namespace", namespace);
        }
        if let Some(controller) = &self.controller {
            said("controller", controller);
        }
        match &self.place {
            Some(Place::Bay { enclosure, slot }) => {
                said("enclosure", enclosure);
                said("bay", slot);
            }
            Some(Place::Port(port)) => said("port", port),
            None => {}
        }
        if let Some(maker) = &self.maker {
            said("maker", maker);
        }
        if let Some(model) = &self.model {
            said("model", model);
        }
        for path in &self.paths {
            said("path", path);
        }
        line
    }

    /// The disk a record's line says after its `disk `, as [`Disk::line`]
    /// writes it -- every name in its one way of being written, each key in
    /// its order and once but `path` -- none where it is not so.
    #[must_use]
    pub fn from_line(rest: &str) -> Option<Self> {
        let mut words = rest.split(' ');
        let mut next = || words.next();
        let name = next().filter(|name| canonical(name))?.to_owned();
        let bytes = crate::inventory::number(next()?)?;
        let identity = Identity::from_word(next()?)?;
        let class = from_word(next()?, |said| worded(said, Class::ALL, Class::word))?;
        let sectors = from_word(next()?, |said| {
            let (logical, physical) = said.split_once('/')?;
            let sectors = Sectors {
                logical: sector(logical)?,
                physical: sector(physical)?,
            };
            (sectors.physical >= sectors.logical).then_some(sectors)
        })?;
        let cache = from_word(next()?, |said| {
            worded(said, WriteCache::ALL, WriteCache::word)
        })?;
        let zones = from_word(next()?, |said| {
            worded(said, ZoneModel::ALL, ZoneModel::word)
        })?;
        let recovery = from_word(next()?, |said| {
            worded(said, ErrorRecovery::ALL, ErrorRecovery::word)
        })?;
        let raid = from_word(next()?, |said| worded(said, Raid::ALL, Raid::word))?;
        let mut disk = Self {
            name,
            bytes,
            identity,
            namespace: None,
            class,
            sectors,
            cache,
            zones,
            recovery,
            raid,
            controller: None,
            place: None,
            maker: None,
            model: None,
            paths: Vec::new(),
        };
        // Each key in its order and once, but `path`, which closes the line
        // and may be said again; `bay` right after `enclosure`, and either
        // they or `port`.
        let mut from = 0;
        let mut enclosure = None;
        for pair in words {
            let (key, value) = pair.split_once('=')?;
            let at = KEYS.iter().position(|known| *known == key)?;
            if at < from || !canonical(value) || enclosure.is_some() != (key == "bay") {
                return None;
            }
            from = if key == "path" { at } else { at + 1 };
            let value = value.to_owned();
            match key {
                "namespace" => disk.namespace = Some(value),
                "controller" => disk.controller = Some(value),
                "enclosure" => enclosure = Some(value),
                "bay" => {
                    disk.place = Some(Place::Bay {
                        enclosure: enclosure.take()?,
                        slot: value,
                    });
                }
                "port" if disk.place.is_none() => disk.place = Some(Place::Port(value)),
                "maker" => disk.maker = Some(value),
                "model" => disk.model = Some(value),
                "path" => disk.paths.push(value),
                _ => return None,
            }
        }
        enclosure.is_none().then_some(disk)
    }
}

/// The keys a disk's line may say after its facts, in their order.
const KEYS: [&str; 8] = [
    "namespace",
    "controller",
    "enclosure",
    "bay",
    "port",
    "maker",
    "model",
    "path",
];

/// The variant of `all` whose word is `said`.
fn worded<T: Copy, const N: usize>(
    said: &str,
    all: [T; N],
    word: fn(T) -> &'static str,
) -> Option<T> {
    all.into_iter().find(|each| word(*each) == said)
}

/// A sector's size as a record writes it: decimal, a power of two of 512
/// bytes or more.
fn sector(said: &str) -> Option<u32> {
    crate::inventory::number(said)
        .and_then(|bytes| u32::try_from(bytes).ok())
        .filter(|bytes| bytes.is_power_of_two() && *bytes >= 512)
}

/// Whether `value` is a name in its one way of being written.
fn canonical(value: &str) -> bool {
    named(value) && escaped(OsStr::from_bytes(&unescaped(value))) == value
}

/// The disk at `at` -- its directory under `root`'s `sys/block`, or the
/// kernel's link to it by its numbers in `sys/dev/block` -- whatever
/// carries it, one a person plugs in among them, its kernel's name the
/// last part of where `at` leads: what a disk an installation writes is
/// described by ([`Disk::product`]), read as every disk of the record is --
/// but for its other paths, which only the record of every disk knows
/// ([`disks`]).
///
/// # Errors
///
/// A directory that leads nowhere, or a disk whose size or identity cannot
/// be read: what names a disk is required.
pub fn one(root: &Path, at: &Path) -> Result<Disk, Unread> {
    let real = std::fs::canonicalize(at).map_err(|source| Unread::File {
        path: at.to_path_buf(),
        source,
    })?;
    let name = real
        .file_name()
        .ok_or_else(|| crate::inventory::malformed(at, "a disk's directory without a name"))?;
    read(root, at, name)
}

/// Who made the disk at `at`, in words, as its record writes a name
/// ([`escaped`]): the T10 vendor identification its SCSI device answers in
/// its standard INQUIRY data (SPC-5), `device/vendor` of a device on the
/// SCSI bus -- never `ATA`, which a SCSI-to-ATA translation answers for any
/// ATA disk (SAT-4; libata's `ata_scsiop_inq_std`) and which names no
/// maker. None for a disk on no SCSI bus: a virtio disk's `device/vendor`
/// is its PCI vendor's number, `0x1af4`, and an `NVMe` controller says
/// none -- their makers are in their models, never guessed from a number.
fn maker(at: &Path) -> Option<String> {
    let on_scsi = std::fs::read_link(at.join("device/subsystem"))
        .is_ok_and(|bus| bus.file_name() == Some(OsStr::new("scsi")));
    if !on_scsi {
        return None;
    }
    said(&at.join("device/vendor"))
        .ok()
        .flatten()
        .filter(|vendor| vendor.as_slice() != SAT_VENDOR)
        .map(|vendor| escaped(OsStr::from_bytes(&vendor)))
        .filter(|vendor| named(vendor))
}

/// The vendor identification every SCSI-to-ATA translation answers for an
/// ATA disk, its padding trimmed.
const SAT_VENDOR: &[u8] = b"ATA";

/// The disks under `root`'s `sys/block`: each with a device under it,
/// fixed in the machine -- on no bus a person plugs disks into, not
/// removable -- of some size, with what it is; a disk reached by several
/// paths once, by the first of its names, the others its paths.
///
/// # Errors
///
/// `sys/block` that cannot be listed, or a disk whose size or identity
/// cannot be read: what names a disk is required.
pub fn disks(root: &Path) -> Result<Vec<Disk>, Unread> {
    let blocks = root.join(crate::inventory::BLOCKS);
    let mut disks: Vec<(Disk, Option<Vec<u8>>)> = Vec::new();
    for name in entries(&blocks, true)? {
        let at = blocks.join(&name);
        if !crate::inventory::mine(&at) {
            continue;
        }
        let disk = read(root, &at, &name)?;
        // A namespace of no size -- formatted in a way the kernel cannot
        // use -- holds nothing, and is no candidate (the diskreplace
        // design, §9).
        if disk.bytes == 0 {
            continue;
        }
        let wwid = world_wide_name(root, &at);
        let reached = wwid.as_ref().and_then(|wwid| {
            disks.iter_mut().find(|(other, theirs)| {
                theirs.as_ref() == Some(wwid)
                    && other.identity == disk.identity
                    && other.namespace == disk.namespace
            })
        });
        match reached {
            Some((first, _)) => first.paths.push(disk.name),
            None => disks.push((disk, wwid)),
        }
    }
    Ok(disks.into_iter().map(|(disk, _)| disk).collect())
}

/// The class of the disk sysfs keeps at `at` (its directory under
/// `/sys/class/block`): an `NVMe` namespace on PCI Express, a disk another
/// machine provides, or else what `queue/rotational` says -- the one reading
/// of a disk's class, which the inventory and the pools' acts take.
#[must_use]
pub fn class(at: &Path) -> Reading<Class> {
    if crate::transport::nvme(at) {
        known(Class::Nvme)
    } else if crate::transport::virtualised(at) {
        known(Class::Virtual)
    } else {
        match fact(&at.join("queue/rotational"), crate::sysfs::switch) {
            Ok(true) => known(Class::Hdd),
            Ok(false) => known(Class::Ssd),
            Err(why) => Reading::Unread(why),
        }
    }
}

/// What the disk at `at`, the kernel's `name`, under `root`, is: refused
/// only where what names it -- its size, its identity -- cannot be read;
/// any other fact the kernel's file does not say is [`Reading::Unread`],
/// for the file and its error ([`fact`]).
fn read(root: &Path, at: &Path, name: &OsStr) -> Result<Disk, Unread> {
    let bytes = crate::inventory::bytes_of(at)?;
    let identity = Identity::read(at, name)?;
    let namespace = crate::serial::namespace(at)?;
    let queue = |file: &str| at.join("queue").join(file);
    let class = class(at);
    let provided = class.known() == Some(&Class::Virtual);
    let model = said(&at.join("device/model")).ok().flatten();
    let ancestry = ancestry(root, at);
    let controller = controller(&ancestry);
    let mut disk = Disk {
        name: escaped(name),
        bytes,
        identity,
        namespace,
        class,
        sectors: Reading::Host,
        cache: Reading::Host,
        zones: zones(at, model.as_deref()),
        recovery: Reading::Host,
        raid: Reading::Host,
        controller: controller.as_deref().and_then(Path::file_name).map(escaped),
        place: place(root, at, name),
        maker: maker(at),
        model: model
            .map(|model| escaped(OsStr::from_bytes(&model)))
            .filter(|model| named(model)),
        paths: Vec::new(),
    };
    // A disk another machine provides: its medium, its cache and its
    // redundancy are the host's; only zones the guest's kernel enforces
    // are the guest's to know.
    if provided {
        if disk.zones.known() != Some(&ZoneModel::HostManaged) {
            disk.zones = Reading::Host;
        }
        return Ok(disk);
    }
    let logical = fact(&queue("logical_block_size"), crate::sysfs::sector_size);
    let physical = fact(&queue("physical_block_size"), crate::sysfs::sector_size);
    disk.sectors = match (logical, physical) {
        (Ok(logical), Ok(physical)) if physical >= logical => known(Sectors { logical, physical }),
        (Ok(_), Ok(_)) => Reading::Unread(recordable(&format!(
            "{} says what no kernel of 6.12 or 7.3 writes there beside {}",
            queue("physical_block_size").display(),
            queue("logical_block_size").display()
        ))),
        (Err(why), _) | (_, Err(why)) => Reading::Unread(why),
    };
    disk.cache =
        fact(&queue("write_cache"), crate::sysfs::write_cache).map_or_else(Reading::Unread, known);
    disk.recovery = recovery(at, &ancestry);
    disk.raid = raid(at, &ancestry, controller.as_deref());
    Ok(disk)
}

/// What the kernel's file at `path` says, read by `reader`; else why the
/// fact is unread, as a record carries it: the file and its error, or that
/// it says what the kernel never writes there -- never what it says, so
/// that nothing read beside the fact, a serial among it, is in its reason.
fn fact<T>(path: &Path, reader: impl Fn(&str) -> Option<T>) -> Result<T, Box<str>> {
    let said =
        crate::inventory::text(path).map_err(|unread| recordable(&atomos_error::said(&unread)))?;
    reader(&said).ok_or_else(|| {
        recordable(&format!(
            "{} says what no kernel of 6.12 or 7.3 writes there",
            path.display()
        ))
    })
}

/// A directory of the kernel's that could not be listed, as a reason.
fn unlisted<T>(unread: &Unread) -> Reading<T> {
    Reading::Unread(recordable(&atomos_error::said(unread)))
}

/// The directories above the disk at `at` under `root`, as sysfs nests its
/// devices, the nearest first, none above `root`: none where it leads
/// nowhere. A disk of `NVMe`'s native multipath hangs off its subsystem,
/// which is no device of a bus: above the subsystem, the directories of
/// the first of its controllers in byte order and those above it, where
/// its controller, its RAID mode and its place are.
fn ancestry(root: &Path, at: &Path) -> Vec<PathBuf> {
    let top = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let above = |real: &Path| -> Vec<PathBuf> {
        real.ancestors()
            .take_while(|above| above.starts_with(&top))
            .map(Path::to_path_buf)
            .collect()
    };
    std::fs::canonicalize(at).map_or_default(|real| {
        let mut ancestry: Vec<PathBuf> = above(&real).into_iter().skip(1).collect();
        let subsystem = ancestry.iter().find(|above| {
            crate::transport::class(above).is_some_and(|class| class == "nvme-subsystem")
        });
        if let Some(first) = subsystem
            .and_then(|subsystem| crate::transport::controllers(subsystem).into_iter().next())
        {
            ancestry.extend(above(&first));
        }
        ancestry
    })
}

/// The disk's zone model: the kernel's zoned device, the disk's own
/// declaration, or its model on its maker's list; not reported where none
/// says it.
fn zones(at: &Path, model: Option<&[u8]>) -> Reading<ZoneModel> {
    match fact(&at.join("queue/zoned"), crate::sysfs::zoned) {
        Ok(true) => return known(ZoneModel::HostManaged),
        Ok(false) => {}
        Err(why) => return Reading::Unread(why),
    }
    // `sd` writes `zoned_cap` for every SCSI disk (`sd_disk_attrs`).
    let scsi_disks = match entries(&at.join("device/scsi_disk"), true) {
        Ok(scsi_disks) => scsi_disks,
        Err(unread) => return unlisted(&unread),
    };
    for scsi_disk in scsi_disks {
        let declared_at = at
            .join("device/scsi_disk")
            .join(scsi_disk)
            .join("zoned_cap");
        match fact(&declared_at, crate::sysfs::zone_capability) {
            Ok(crate::sysfs::ZoneCapability::HostManaged) => {
                return known(ZoneModel::HostManaged);
            }
            Ok(crate::sysfs::ZoneCapability::HostAware) => {
                return known(ZoneModel::HostAware);
            }
            Ok(crate::sysfs::ZoneCapability::DriveManaged) => {
                return known(ZoneModel::DriveManaged);
            }
            Ok(crate::sysfs::ZoneCapability::None) => {}
            Err(why) => return Reading::Unread(why),
        }
    }
    if model.is_some_and(listed) {
        known(ZoneModel::DriveManagedListed)
    } else {
        Reading::NotReported(ZONES_NOT_REPORTED.into())
    }
}

/// Whether `model`, as a disk's driver says it, is one of
/// [`DRIVE_MANAGED`]: a word of it that is a listed model number, alone or
/// before a hyphen and the variant the maker adds -- `WDC WD40EFAX-68J`,
/// as libata's INQUIRY cuts IDENTIFY's `WDC WD40EFAX-68JH4N0` -- never a
/// number that only begins as one does.
#[must_use]
pub fn listed(model: &[u8]) -> bool {
    model.split(|byte| *byte == b' ').any(|word| {
        let number = word.split(|byte| *byte == b'-').next().unwrap_or(word);
        DRIVE_MANAGED
            .iter()
            .any(|listed| listed.as_bytes() == number)
    })
}

/// Whether the disk at `at`, its directories above it `ancestry`, says it
/// can bound its error recovery: an ATA disk's IDENTIFY, as libata shows it
/// for the ATA device behind the SCSI device it simulates.
fn recovery(at: &Path, ancestry: &[PathBuf]) -> Reading<ErrorRecovery> {
    let Some(identify) = identify(at, ancestry) else {
        return Reading::NotReported(RECOVERY_NOT_REPORTED.into());
    };
    // Word 206: bit 0 the SCT command transport, bit 3 its Error Recovery
    // Control command.
    fact(&identify, crate::sysfs::ata_identify).map_or_else(Reading::Unread, |words| {
        known(if words[206] & 0b1001 == 0b1001 {
            ErrorRecovery::Supported
        } else {
            ErrorRecovery::Unsupported
        })
    })
}

/// The ATA device's `id` behind the disk at `at`, where libata simulates
/// its SCSI device: beneath the port `ata<n>` above it, the device of the
/// link the SCSI address names -- on a port multiplier, `link<n>.<channel>`
/// and its `dev<n>.<channel>.0`; else `link<n>` and its `dev<n>.<target>`
/// (`__ata_scsi_find_dev` in libata-scsi.c, the names libata-transport.c
/// gives).
fn identify(at: &Path, ancestry: &[PathBuf]) -> Option<PathBuf> {
    let (directory, number) = ancestry
        .iter()
        .find_map(|above| Some((above, ata_port(above)?)))?;
    let address = std::fs::canonicalize(at.join("device")).ok()?;
    let (_, channel, target, lun) = crate::sysfs::scsi_address(address.file_name()?.to_str()?)?;
    let multiplied = directory.join(format!("link{number}.{channel}")).is_dir();
    let device = match (channel, target, lun) {
        (_, 0, 0) if multiplied => format!("link{number}.{channel}/dev{number}.{channel}.0"),
        (0, _, 0) => format!("link{number}/dev{number}.{target}"),
        _ => return None,
    };
    let name = device.rsplit('/').next()?.to_owned();
    let id = directory
        .join(device)
        .join("ata_device")
        .join(name)
        .join("id");
    id.is_file().then_some(id)
}

/// The number of libata's port at `device`, where it is one: `ata<n>`
/// (`ata_tport_add`, drivers/ata/libata-transport.c).
fn ata_port(device: &Path) -> Option<u32> {
    let number = device.file_name()?.to_str()?.strip_prefix("ata")?;
    (!number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| number.parse().ok())
        .flatten()
}

/// Whether a RAID controller stands between the disk at `at` and the
/// machine, its directories above it `ancestry` and its controller
/// `controller`: a volume its controller presents by its driver's rule, or
/// a RAID bus controller above it; unread where a file it is told by
/// cannot be read.
fn raid(at: &Path, ancestry: &[PathBuf], controller: Option<&Path>) -> Reading<Raid> {
    match controller.map_or(Ok(false), |controller| volume(at, controller)) {
        Ok(true) => return known(Raid::Volume),
        Ok(false) => {}
        Err(why) => return Reading::Unread(why),
    }
    let mut raid = known(Raid::Absent);
    for above in ancestry {
        match pci_class(above) {
            Some(Ok(class)) if class >> 8 == RAID_BUS => return known(Raid::Mode),
            Some(Err(why)) => raid = Reading::Unread(why),
            Some(Ok(_)) | None => {}
        }
    }
    raid
}

/// Whether the disk at `at` is a logical volume the controller at
/// `controller` presents, by its driver's rule ([`VOLUMES`]); why not --
/// unread -- where its `raid_level` cannot be read -- `hpsa` answers ENODEV
/// while the device goes -- or says no level.
fn volume(at: &Path, controller: &Path) -> Result<bool, Box<str>> {
    let Some(driver) = std::fs::read_link(controller.join("driver"))
        .ok()
        .and_then(|driver| driver.file_name().map(OsStr::to_owned))
    else {
        return Ok(false);
    };
    let Some((_, rule)) = VOLUMES.iter().find(|(named, _)| *named == driver) else {
        return Ok(false);
    };
    let channel = || {
        std::fs::canonicalize(at.join("device"))
            .ok()
            .and_then(|address| {
                crate::sysfs::scsi_address(address.file_name()?.to_str()?)
                    .map(|(_, channel, _, _)| channel)
            })
    };
    match rule {
        Volumes::Channel(volumes) => Ok(channel() == Some(*volumes)),
        Volumes::ChannelFrom(volumes) => Ok(channel().is_some_and(|channel| channel >= *volumes)),
        Volumes::RaidLevel => fact(&at.join("device/raid_level"), crate::sysfs::raid_level),
    }
}

/// The nearest of `ancestry` that is a PCI function of the class mass
/// storage controller: a function whose class cannot be read is none.
fn controller(ancestry: &[PathBuf]) -> Option<PathBuf> {
    ancestry
        .iter()
        .find(|above| {
            pci_class(above)
                .and_then(Result::ok)
                .is_some_and(|class| class >> 16 == MASS_STORAGE)
        })
        .cloned()
}

/// The class of the device at `device`, or why it cannot be read, where it
/// is a PCI function -- one on the bus `pci`, with its `class`; none where
/// it is none.
fn pci_class(device: &Path) -> Option<Result<u32, Box<str>>> {
    let on_pci = std::fs::read_link(device.join("subsystem"))
        .is_ok_and(|bus| bus.file_name() == Some(OsStr::new("pci")));
    on_pci.then(|| fact(&device.join("class"), crate::sysfs::pci_class))
}

/// Where the disk at `at`, the kernel's `name`, under `root`, is: the bay
/// the enclosure services link it from, else the port udev names it by.
fn place(root: &Path, at: &Path, name: &OsStr) -> Option<Place> {
    let device = at.join("device");
    // The first slot the disk is linked from, with its enclosure's
    // directory and the kernel's name for the enclosure.
    let slot = entries(&device, true)
        .unwrap_or_default()
        .into_iter()
        .find_map(|entry| {
            let slot = escaped(OsStr::from_bytes(
                entry.as_bytes().strip_prefix(b"enclosure_device:")?,
            ));
            let component = std::fs::canonicalize(device.join(&entry)).ok()?;
            let enclosure = component.parent()?;
            Some((
                slot,
                enclosure.to_path_buf(),
                escaped(enclosure.file_name()?),
            ))
        });
    if let Some((slot, enclosure, kernel_name)) = slot {
        let enclosure = said(&enclosure.join("id"))
            .ok()
            .flatten()
            .map(|id| escaped(OsStr::from_bytes(&id)))
            .filter(|id| named(id))
            .unwrap_or(kernel_name);
        return Some(Place::Bay { enclosure, slot });
    }
    // The longest of the links that lead to the disk: where udev keeps a
    // link of an older scheme beside its own -- systemd 252's
    // `-ata-<port>` beside `-ata-<port>.<device>` -- its own names the
    // device further.
    let by_path = root.join(BY_PATH);
    let mut port: Option<std::ffi::OsString> = None;
    for link in entries(&by_path, true).unwrap_or_default() {
        let leads = std::fs::read_link(by_path.join(&link)).ok();
        if leads.as_deref().and_then(Path::file_name) == Some(name)
            && port.as_ref().is_none_or(|port| link.len() > port.len())
        {
            port = Some(link);
        }
    }
    port.map(|port| Place::Port(escaped(&port)))
}

/// The world-wide name of the disk at `at` under `root`, by which its
/// paths are told one disk: an `NVMe` namespace's own `wwid`, else its SCSI
/// device's; none where it has none, or the device answers no
/// identification page, which `sdev_show_wwid` answers with the error of
/// `scsi_vpd_lun_id` -- one disk's paths are then each a disk, as the
/// kernel lists them. None for a disk on an ATA port: ATA is one link to
/// one disk, and libata makes its identification page of the model and
/// the serial, which two disks may share.
fn world_wide_name(root: &Path, at: &Path) -> Option<Vec<u8>> {
    if ancestry(root, at)
        .iter()
        .any(|above| ata_port(above).is_some())
    {
        return None;
    }
    ["wwid", "device/wwid"]
        .iter()
        .find_map(|file| said(&at.join(file)).ok().flatten())
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::Path;

    use proptest::prelude::*;

    use super::{
        Class, Disk, ErrorRecovery, Identity, Place, Raid, Reading, Sectors, WriteCache, ZoneModel,
        known,
    };

    /// A disk of `bytes` named `name` and identified by it, of `class`, of
    /// 512-byte sectors and a volatile write cache, said nothing else of --
    /// or, where its class is `virtual`, every fact of its medium the
    /// host's: the disk other modules' tests are built of.
    pub(crate) fn plain(name: &str, bytes: u64, class: Class) -> Disk {
        Disk {
            name: name.to_owned(),
            bytes,
            identity: Identity::Name(name.to_owned()),
            namespace: None,
            class: known(class),
            sectors: if class == Class::Virtual {
                Reading::Host
            } else {
                known(Sectors {
                    logical: 512,
                    physical: 512,
                })
            },
            cache: if class == Class::Virtual {
                Reading::Host
            } else {
                known(WriteCache::WriteBack)
            },
            zones: if class == Class::Virtual {
                Reading::Host
            } else {
                Reading::NotReported(super::ZONES_NOT_REPORTED.into())
            },
            recovery: if class == Class::Virtual {
                Reading::Host
            } else {
                Reading::NotReported(super::RECOVERY_NOT_REPORTED.into())
            },
            raid: if class == Class::Virtual {
                Reading::Host
            } else {
                known(Raid::Absent)
            },
            controller: None,
            place: None,
            maker: None,
            model: None,
            paths: Vec::new(),
        }
    }

    /// Writes `contents` at `path` under `root`, its directories made.
    pub(crate) fn put(root: &Path, path: &str, contents: impl AsRef<[u8]>) {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("a parent")).expect("directories");
        std::fs::write(at, contents).expect("written");
    }

    /// Links `link` under `root` to `target` under it, its directory made.
    pub(crate) fn link(root: &Path, target: &str, link: &str) {
        let at = root.join(link);
        std::fs::create_dir_all(at.parent().expect("a parent")).expect("directories");
        std::fs::create_dir_all(root.join(target)).expect("the target");
        std::os::unix::fs::symlink(root.join(target), at).expect("linked");
    }

    /// Any reason a reading is not known for, as a reader says it: any
    /// text -- spaces, line ends, colons, commas, equals signs, backslashes
    /// and every character among them -- as a record carries it.
    pub(crate) fn any_reason() -> impl Strategy<Value = Box<str>> {
        any::<String>()
            .prop_filter("a reason", |why| !why.is_empty())
            .prop_map(|why| crate::inventory::recordable(&why))
    }

    /// Any reading of a fact `fact` draws: each of the four states, each
    /// not known with any reason.
    fn any_reading<T: Clone + std::fmt::Debug>(
        fact: impl Strategy<Value = T>,
    ) -> impl Strategy<Value = Reading<T>> {
        prop_oneof![
            fact.prop_map(known),
            any_reason().prop_map(Reading::NotReported),
            any_reason().prop_map(Reading::Unread),
            Just(Reading::Host),
        ]
    }

    /// Any disk a record may hold: every fact in each of its states, and
    /// what is said of it or not.
    pub(crate) fn any_disk() -> impl Strategy<Value = Disk> {
        // Any bytes, as escaped writes them: escapes among the rest.
        let name = proptest::collection::vec(any::<u8>(), 1..16).prop_map(|bytes| {
            use std::os::unix::ffi::OsStrExt as _;
            crate::inventory::escaped(std::ffi::OsStr::from_bytes(&bytes))
        });
        let sector = (9u32..=16).prop_map(|power| 1 << power);
        let sectors = (sector.clone(), sector).prop_map(|(one, other)| Sectors {
            logical: one.min(other),
            physical: one.max(other),
        });
        // A serial as udev spells any bytes by any of its rules, or a
        // kernel's name.
        let rule = proptest::sample::select(crate::serial::Rule::ALL.to_vec());
        let identity = prop_oneof![
            (proptest::collection::vec(any::<u8>(), 1..24), rule)
                .prop_filter_map("a serial", |(bytes, rule)| {
                    crate::serial::spelled(&bytes, rule)
                })
                .prop_map(Identity::Serial),
            name.clone().prop_map(Identity::Name),
        ];
        let place = prop_oneof![
            Just(None),
            (name.clone(), name.clone())
                .prop_map(|(enclosure, slot)| Some(Place::Bay { enclosure, slot })),
            name.clone().prop_map(|port| Some(Place::Port(port))),
        ];
        (
            (
                name.clone(),
                any::<u64>(),
                (identity, proptest::option::of(name.clone())),
                any_reading(proptest::sample::select(Class::ALL.to_vec())),
            ),
            any_reading(sectors),
            (
                any_reading(proptest::sample::select(WriteCache::ALL.to_vec())),
                any_reading(proptest::sample::select(ZoneModel::ALL.to_vec())),
                any_reading(proptest::sample::select(ErrorRecovery::ALL.to_vec())),
                any_reading(proptest::sample::select(Raid::ALL.to_vec())),
            ),
            (
                proptest::option::of(name.clone()),
                place,
                (
                    proptest::option::of(name.clone()),
                    proptest::option::of(name.clone()),
                ),
                proptest::collection::vec(name, 0..3),
            ),
        )
            .prop_map(
                |(
                    (name, bytes, (identity, namespace), class),
                    sectors,
                    (cache, zones, recovery, raid),
                    (controller, place, (maker, model), paths),
                )| Disk {
                    name,
                    bytes,
                    identity,
                    namespace,
                    class,
                    sectors,
                    cache,
                    zones,
                    recovery,
                    raid,
                    controller,
                    place,
                    maker,
                    model,
                    paths,
                },
            )
    }

    /// IDENTIFY DEVICE data as libata shows it in an ATA device's `id`, its
    /// word 206 `sct` and every other word nought.
    fn identify(sct: u16) -> String {
        let mut words = [0u16; 256];
        words[206] = sct;
        crate::sysfs::tests::id_file(&words)
    }

    /// A PCI function at `function` under `root`, of `class`, bound to
    /// `driver`.
    fn function(root: &Path, function: &str, class: &str, driver: &str) {
        link(root, "sys/bus/pci", &format!("{function}/subsystem"));
        link(
            root,
            &format!("sys/bus/pci/drivers/{driver}"),
            &format!("{function}/driver"),
        );
        put(root, &format!("{function}/class"), format!("{class}\n"));
    }

    /// A SCSI disk `name` of `sectors` at `device` -- its SCSI device's
    /// directory, on the SCSI bus -- under `root`, its serial `serial` in
    /// its page 0x80, its vendor `vendor` and its model `model` as INQUIRY
    /// answers them, padded as SCSI pads them, its world-wide name `wwid`,
    /// and its queue as `queue` says: linked from sys/block.
    fn scsi(
        root: &Path,
        (device, name): (&str, &str),
        ((vendor, serial), model, wwid): ((&str, &str), &str, Option<&str>),
        queue: ((bool, u32, u32), (&str, &str)),
    ) {
        link(root, "sys/bus/scsi", &format!("{device}/subsystem"));
        // libata's vendor `ATA` of every disk it drives (`ata_id`'s rule);
        // a USB bridge's own word for a stick.
        put(root, &format!("{device}/vendor"), format!("{vendor:<8}\n"));
        let block = format!("{device}/block/{name}");
        put(root, &format!("{block}/size"), "7814037168\n");
        put(root, &format!("{block}/removable"), "0\n");
        link(root, device, &format!("{block}/device"));
        let length = u8::try_from(serial.len()).expect("short");
        put(
            root,
            &format!("{device}/vpd_pg80"),
            [&[0, 0x80, 0, length][..], serial.as_bytes()].concat(),
        );
        put(root, &format!("{device}/model"), format!("{model}\n"));
        if let Some(wwid) = wwid {
            put(root, &format!("{device}/wwid"), format!("{wwid}\n"));
        }
        atomos_testkit_machines::disks::queue(root, &block, queue.0, queue.1);
        link(root, &block, &format!("sys/block/{name}"));
    }

    /// A machine with a disk of each class of the research's §12.1 and of
    /// each fact's states, as Linux 6.12 and 7.3 lay them out in sysfs (the
    /// paths of drivers/ata/libata-transport.c, drivers/scsi, drivers/nvme
    /// and drivers/misc/enclosure.c), each disk's expected reading beside
    /// it.
    #[expect(
        clippy::too_many_lines,
        reason = "a fixture of fourteen disks, each beside its expected reading"
    )]
    fn machine() -> (tempfile::TempDir, Vec<Disk>) {
        let root = tempfile::tempdir().expect("a directory");
        let at = root.path();
        let mut expected = Vec::new();
        // An AHCI controller: a rotating disk of 512-byte emulation on its
        // first port, which says it bounds its error recovery and is on
        // Western Digital's list; a disk of flash on its second, which says
        // it cannot, and declares itself drive-managed.
        let ahci = "sys/devices/pci0000:00/0000:00:1f.2";
        function(at, ahci, "0x010601", "ahci");
        // Each answers SAT's vendor, `ATA`, which names no maker.
        for (port, name, rotational, sct, model) in [
            (1, "sda", true, 0x0009, "WDC WD40EFAX-68J"),
            (2, "sdb", false, 0x0001, "Samsung SSD 870"),
        ] {
            let host = port - 1;
            let device = format!("{ahci}/ata{port}/host{host}/target{host}:0:0/{host}:0:0:0");
            let sectors = if rotational { (512, 4096) } else { (512, 512) };
            scsi(
                at,
                (&device, name),
                (("ATA", &format!("S{port}")), model, None),
                ((rotational, sectors.0, sectors.1), ("write back", "none")),
            );
            put(
                at,
                &format!("{ahci}/ata{port}/link{port}/dev{port}.0/ata_device/dev{port}.0/id"),
                identify(sct),
            );
            let declared = if rotational { "none" } else { "drive-managed" };
            put(
                at,
                &format!("{device}/scsi_disk/{host}:0:0:0/zoned_cap"),
                format!("{declared}\n"),
            );
            link(
                at,
                &format!("sys/block/{name}"),
                &format!("dev/disk/by-path/pci-0000:00:1f.2-ata-{port}"),
            );
            put(
                at,
                &format!("dev/disk/by-path/pci-0000:00:1f.2-ata-{port}-part1"),
                "",
            );
            expected.push(Disk {
                identity: Identity::Serial(format!("S{port}")),
                sectors: known(Sectors {
                    logical: sectors.0,
                    physical: sectors.1,
                }),
                zones: if rotational {
                    known(ZoneModel::DriveManagedListed)
                } else {
                    known(ZoneModel::DriveManaged)
                },
                recovery: if rotational {
                    known(ErrorRecovery::Supported)
                } else {
                    known(ErrorRecovery::Unsupported)
                },
                controller: Some("0000:00:1f.2".to_owned()),
                place: Some(Place::Port(format!("pci-0000:00:1f.2-ata-{port}"))),
                model: Some(model.replace(' ', "\\x20")),
                ..plain(
                    name,
                    4_000_787_030_016,
                    if rotational { Class::Hdd } else { Class::Ssd },
                )
            });
        }
        // An NVMe namespace of native 4 KiB sectors on PCI Express, with no
        // volatile write cache, zoned.
        let nvme = "sys/devices/pci0000:00/0000:00:04.0";
        function(at, nvme, "0x010802", "nvme");
        let controller = format!("{nvme}/nvme/nvme0");
        link(at, "sys/class/nvme", &format!("{controller}/subsystem"));
        put(at, &format!("{controller}/transport"), "pcie\n");
        put(at, &format!("{controller}/model"), "QEMU NVMe Ctrl\n");
        let namespace = format!("{controller}/nvme0n1");
        put(at, &format!("{namespace}/size"), "7814037168\n");
        put(at, &format!("{namespace}/removable"), "0\n");
        link(at, &controller, &format!("{namespace}/device"));
        atomos_testkit_machines::disks::queue(
            at,
            &namespace,
            (false, 4096, 4096),
            ("write through", "host-managed"),
        );
        link(at, &namespace, "sys/block/nvme0n1");
        expected.push(Disk {
            sectors: known(Sectors {
                logical: 4096,
                physical: 4096,
            }),
            cache: known(WriteCache::WriteThrough),
            zones: known(ZoneModel::HostManaged),
            controller: Some("0000:00:04.0".to_owned()),
            model: Some("QEMU\\x20NVMe\\x20Ctrl".to_owned()),
            ..plain("nvme0n1", 4_000_787_030_016, Class::Nvme)
        });
        // A zoned namespace lent over TCP: another machine's, but for the
        // zones this machine's kernel enforces.
        let fabric = "sys/devices/virtual/nvme-fabrics/ctl/nvme1";
        link(at, "sys/class/nvme", &format!("{fabric}/subsystem"));
        put(at, &format!("{fabric}/transport"), "tcp\n");
        put(at, &format!("{fabric}/nvme1n1/size"), "7814037168\n");
        put(at, &format!("{fabric}/nvme1n1/removable"), "0\n");
        link(at, fabric, &format!("{fabric}/nvme1n1/device"));
        atomos_testkit_machines::disks::queue(
            at,
            &format!("{fabric}/nvme1n1"),
            (false, 512, 512),
            ("write back", "host-managed"),
        );
        link(at, &format!("{fabric}/nvme1n1"), "sys/block/nvme1n1");
        expected.push(Disk {
            zones: known(ZoneModel::HostManaged),
            ..plain("nvme1n1", 4_000_787_030_016, Class::Virtual)
        });
        // A virtio disk, which says it rotates, as virtio_blk leaves it.
        let virtio = "sys/devices/pci0000:00/0000:00:05.0";
        function(at, virtio, "0x010000", "virtio-pci");
        link(at, "sys/bus/virtio", &format!("{virtio}/virtio2/subsystem"));
        let vda = format!("{virtio}/virtio2/block/vda");
        put(at, &format!("{vda}/size"), "7814037168\n");
        put(at, &format!("{vda}/removable"), "0\n");
        link(at, &format!("{virtio}/virtio2"), &format!("{vda}/device"));
        atomos_testkit_machines::disks::queue(at, &vda, (true, 512, 512), ("write back", "none"));
        link(at, &vda, "sys/block/vda");
        expected.push(Disk {
            controller: Some("0000:00:05.0".to_owned()),
            ..plain("vda", 4_000_787_030_016, Class::Virtual)
        });
        // A SAS HBA: a disk in the second bay of an enclosure its SES
        // device describes, reached by two ports, each a disk of the
        // kernel's; and a RAID volume of mpt3sas's on channel 1.
        let hba = "sys/devices/pci0000:00/0000:01:00.0";
        function(at, hba, "0x010700", "mpt3sas");
        let enclosure = format!(
            "{hba}/host1/port-1:0/expander-1:0/end_device-1:0:1/target1:0:1/1:0:1:0/enclosure/1:0:1:0"
        );
        put(at, &format!("{enclosure}/id"), "0x500605b0000272bf\n");
        for (target, name) in [(2, "sdc"), (3, "sdd")] {
            let device = format!(
                "{hba}/host1/port-1:{target}/end_device-1:{target}/target1:0:{target}/1:0:{target}:0"
            );
            scsi(
                at,
                (&device, name),
                (
                    ("ATA", "ZL2A3"),
                    "ST20000NM007D",
                    Some("naa.5000c500a1b2c3d4"),
                ),
                ((true, 512, 4096), ("write back", "none")),
            );
            link(
                at,
                &format!("{enclosure}/SLOT 02"),
                &format!("{device}/enclosure_device:SLOT 02"),
            );
        }
        expected.push(Disk {
            identity: Identity::Serial("ZL2A3".to_owned()),
            sectors: known(Sectors {
                logical: 512,
                physical: 4096,
            }),
            controller: Some("0000:01:00.0".to_owned()),
            place: Some(Place::Bay {
                enclosure: "0x500605b0000272bf".to_owned(),
                slot: "SLOT\\x2002".to_owned(),
            }),
            model: Some("ST20000NM007D".to_owned()),
            paths: vec!["sdd".to_owned()],
            ..plain("sdc", 4_000_787_030_016, Class::Hdd)
        });
        scsi(
            at,
            (&format!("{hba}/host1/target1:1:0/1:1:0:0"), "sde"),
            (
                ("ATA", "V1"),
                "Logical Volume",
                Some("naa.600508b1001c0000"),
            ),
            ((false, 512, 512), ("write through", "none")),
        );
        expected.push(Disk {
            identity: Identity::Serial("V1".to_owned()),
            cache: known(WriteCache::WriteThrough),
            raid: known(Raid::Volume),
            controller: Some("0000:01:00.0".to_owned()),
            model: Some("Logical\\x20Volume".to_owned()),
            ..plain("sde", 4_000_787_030_016, Class::Ssd)
        });
        // A SAS disk on the same HBA, as servers are bought with them: its
        // own T10 vendor word, `SEAGATE`, which names its maker -- no SAT
        // between it and the HBA to answer `ATA` for it.
        scsi(
            at,
            (
                &format!("{hba}/host1/port-1:4/end_device-1:4/target1:0:4/1:0:4:0"),
                "sdn",
            ),
            (("SEAGATE", "ZC1A2B3C"), "ST4000NM0035", None),
            ((true, 512, 512), ("write back", "none")),
        );
        expected.push(Disk {
            maker: Some("SEAGATE".to_owned()),
            controller: Some("0000:01:00.0".to_owned()),
            model: Some("ST4000NM0035".to_owned()),
            ..plain("sdn", 4_000_787_030_016, Class::Hdd)
        });
        // A RAID adapter of megaraid_sas's, a RAID bus controller: a volume
        // on its channel 2, and a disk it passes through on channel 0.
        let megaraid = "sys/devices/pci0000:00/0000:02:00.0";
        function(at, megaraid, "0x010400", "megaraid_sas");
        for (channel, name, raid) in [
            (2, "sdf", known(Raid::Volume)),
            (0, "sdg", known(Raid::Mode)),
        ] {
            scsi(
                at,
                (
                    &format!("{megaraid}/host2/target2:{channel}:0/2:{channel}:0:0"),
                    name,
                ),
                (("ATA", name), "PERC H730", None),
                ((true, 512, 512), ("write back", "none")),
            );
            expected.push(Disk {
                identity: Identity::Serial(name.to_owned()),
                raid,
                controller: Some("0000:02:00.0".to_owned()),
                model: Some("PERC\\x20H730".to_owned()),
                ..plain(name, 4_000_787_030_016, Class::Hdd)
            });
        }
        // An adapter of hpsa's: a volume says its RAID level, a disk passed
        // through `N/A`.
        let hpsa = "sys/devices/pci0000:00/0000:03:00.0";
        function(at, hpsa, "0x010400", "hpsa");
        for (target, name, level, raid) in [
            (0, "sdh", "RAID 5", known(Raid::Volume)),
            (1, "sdi", "N/A", known(Raid::Mode)),
        ] {
            let device = format!("{hpsa}/host3/target3:0:{target}/3:0:{target}:0");
            scsi(
                at,
                (&device, name),
                (("ATA", name), "LOGICAL VOLUME", None),
                ((true, 512, 512), ("write back", "none")),
            );
            put(at, &format!("{device}/raid_level"), format!("{level}\n"));
            expected.push(Disk {
                identity: Identity::Serial(name.to_owned()),
                raid,
                controller: Some("0000:03:00.0".to_owned()),
                model: Some("LOGICAL\\x20VOLUME".to_owned()),
                ..plain(name, 4_000_787_030_016, Class::Hdd)
            });
        }
        // A disk on USB: anybody's, no disk of the machine's own.
        let usb = "sys/devices/pci0000:00/0000:00:14.0/usb2/2-1";
        link(at, "sys/bus/usb", &format!("{usb}/subsystem"));
        // SanDisk's USB vendor number, which makes it a USB device.
        put(at, &format!("{usb}/idVendor"), "0781\n");
        scsi(
            at,
            (&format!("{usb}/2-1:1.0/host9/target9:0:0/9:0:0:0"), "sdz"),
            (("SanDisk", "U1"), "Cruzer", None),
            ((true, 512, 512), ("write back", "none")),
        );
        expected.sort_by(|one, another| one.name.cmp(&another.name));
        (root, expected)
    }

    /// Verifies: REQ-STORAGE-341, REQ-STORAGE-342, REQ-STORAGE-343, REQ-STORAGE-344, REQ-STORAGE-345, REQ-STORAGE-346. Technique: partition. Oracle: specification.
    ///
    /// Each disk of the machine's own read with its class, sectors, write
    /// cache, zone model, error recovery control, RAID, controller, place
    /// and model, one disk once whatever its paths. The partition is over the research's §12.1 classes (a rotating
    /// disk and flash on AHCI, `NVMe` on PCI Express and over a fabric,
    /// virtio, SAS behind an HBA), the sectors (512, 512e, 4Kn), the write
    /// cache (back, through), the zone model (host-managed, drive-managed
    /// declared and listed, none), error recovery (supported, unsupported,
    /// not on ATA), RAID (absent, mode, volume by channel and by level),
    /// the place (a bay, a port, neither) and paths (one, two). Oracle: the
    /// kernel's sources of 6.12 and 7.3 (block/blk-sysfs.c, drivers/scsi/sd.c,
    /// drivers/ata/libata-transport.c, drivers/misc/enclosure.c, the RAID
    /// drivers' channels) and ACS-3's word 206.
    #[test]
    fn each_disk_is_read_as_its_kernel_shows_its_class_and_facts() {
        let (root, expected) = machine();
        let read = super::disks(root.path()).expect("read");
        assert_eq!(read.len(), expected.len(), "{read:#?}");
        for (read, expected) in read.iter().zip(&expected) {
            assert_eq!(read, expected);
        }
    }

    /// Verifies: REQ-STORAGE-344, REQ-STORAGE-345, REQ-STORAGE-346. Technique: partition. Oracle: specification.
    ///
    /// The layouts the first machine does not have, each read by its
    /// kernel's rule: an ATA disk behind a port multiplier
    /// (`linkN.C/devN.C.0`) and a second device on its port (`devN.1`), a
    /// logical unit past the first, which libata never simulates
    /// (`__ata_scsi_find_dev`), declaring host-managed zones the kernel
    /// does not zone; two ATA disks of one model and serial, which
    /// libata gives one identification page, kept two -- ATA is one link
    /// to one disk; a port udev links twice, by its own scheme and an older
    /// one, placed by its own; a namespace of `NVMe`'s native multipath
    /// behind Intel's VMD, by the controller beneath its subsystem; one
    /// namespace reached by two controllers without native multipath, one
    /// disk by its own `wwid`; a bay of an enclosure that says no
    /// identifier, by the kernel's name for it, its slot named in bytes
    /// that are no UTF-8.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "a fixture of seven disks, each beside its expected reading"
    )]
    fn each_layout_is_read_by_its_kernel_s_rule() {
        use std::os::unix::ffi::OsStrExt as _;
        let root = tempfile::tempdir().expect("a directory");
        let at = root.path();
        let ahci = "sys/devices/pci0000:00/0000:00:17.0";
        function(at, ahci, "0x010601", "ahci");
        let twin = (
            ("ATA", "TWIN"),
            "Crucial MX500",
            Some("t10.ATA     Crucial MX500                           TWIN"),
        );
        let multiplied = format!("{ahci}/ata3/host2/target2:1:0/2:1:0:0");
        scsi(
            at,
            (&multiplied, "sdj"),
            twin,
            ((false, 512, 512), ("write back", "none")),
        );
        put(
            at,
            &format!("{ahci}/ata3/link3.1/dev3.1.0/ata_device/dev3.1.0/id"),
            identify(0x0009),
        );
        for link_name in ["pci-0000:00:17.0-ata-3", "pci-0000:00:17.0-ata-3.1"] {
            link(
                at,
                "sys/block/sdj",
                &format!("dev/disk/by-path/{link_name}"),
            );
        }
        let second = format!("{ahci}/ata4/host3/target3:0:1/3:0:1:0");
        scsi(
            at,
            (&second, "sdk"),
            twin,
            ((true, 512, 512), ("write back", "none")),
        );
        put(
            at,
            &format!("{ahci}/ata4/link4/dev4.1/ata_device/dev4.1/id"),
            identify(0x0001),
        );
        put(
            at,
            &format!("{second}/scsi_disk/3:0:1:0/zoned_cap"),
            "host-aware\n",
        );
        let unit = format!("{ahci}/ata5/host4/target4:0:0/4:0:0:1");
        scsi(
            at,
            (&unit, "sdl"),
            (("ATA", "L1"), "ST1000", None),
            ((true, 512, 512), ("write back", "none")),
        );
        put(
            at,
            &format!("{ahci}/ata5/link5/dev5.0/ata_device/dev5.0/id"),
            identify(0x0009),
        );
        // A disk that declares host-managed zones the kernel does not zone.
        put(
            at,
            &format!("{unit}/scsi_disk/4:0:0:1/zoned_cap"),
            "host-managed\n",
        );
        // Native multipath behind VMD: the namespace beneath its subsystem.
        let vmd = "sys/devices/pci0000:00/0000:00:0e.0";
        function(at, vmd, "0x010400", "vmd");
        let behind = format!("{vmd}/pci10000:e0/10000:e0:06.0/10000:e1:00.0");
        function(at, &behind, "0x010802", "nvme");
        let controller = format!("{behind}/nvme/nvme4");
        link(at, "sys/class/nvme", &format!("{controller}/subsystem"));
        put(at, &format!("{controller}/transport"), "pcie\n");
        let subsystem = "sys/devices/virtual/nvme-subsystem/nvme-subsys4";
        link(
            at,
            "sys/class/nvme-subsystem",
            &format!("{subsystem}/subsystem"),
        );
        link(at, &controller, &format!("{subsystem}/nvme4"));
        put(at, &format!("{subsystem}/serial"), "NS4\n");
        put(at, &format!("{subsystem}/model"), "Micron 7450\n");
        let head = format!("{subsystem}/nvme4n1");
        put(at, &format!("{head}/size"), "7814037168\n");
        put(at, &format!("{head}/removable"), "0\n");
        put(at, &format!("{head}/nsid"), "1\n");
        link(at, subsystem, &format!("{head}/device"));
        atomos_testkit_machines::disks::queue(
            at,
            &head,
            (false, 512, 4096),
            ("write through", "none"),
        );
        link(at, &head, "sys/block/nvme4n1");
        // One namespace reached by two controllers, without native multipath.
        for (number, address) in [(5, "0000:00:10.0"), (6, "0000:00:11.0")] {
            let pci = format!("sys/devices/pci0000:00/{address}");
            function(at, &pci, "0x010802", "nvme");
            let controller = format!("{pci}/nvme/nvme{number}");
            link(at, "sys/class/nvme", &format!("{controller}/subsystem"));
            put(at, &format!("{controller}/transport"), "pcie\n");
            put(at, &format!("{controller}/serial"), "DUAL\n");
            let namespace = format!("{controller}/nvme{number}n1");
            put(at, &format!("{namespace}/size"), "7814037168\n");
            put(at, &format!("{namespace}/removable"), "0\n");
            put(at, &format!("{namespace}/nsid"), "1\n");
            put(at, &format!("{namespace}/wwid"), "eui.0025388b91c0e1f2\n");
            link(at, &controller, &format!("{namespace}/device"));
            atomos_testkit_machines::disks::queue(
                at,
                &namespace,
                (false, 512, 512),
                ("write back", "none"),
            );
            link(at, &namespace, &format!("sys/block/nvme{number}n1"));
        }
        // A bay of an enclosure with no identifier, its slot not UTF-8.
        let hba = "sys/devices/pci0000:00/0000:04:00.0";
        function(at, hba, "0x010700", "mpt3sas");
        let device = format!("{hba}/host6/target6:0:0/6:0:0:0");
        scsi(
            at,
            (&device, "sdm"),
            (("ATA", "E1"), "ST20000NM007D", Some("naa.5000c500a1b2c3e5")),
            ((true, 512, 4096), ("write back", "none")),
        );
        let enclosure = at.join(format!("{hba}/host6/target6:0:9/6:0:9:0/enclosure/6:0:9:0"));
        let slot = std::ffi::OsStr::from_bytes(b"Slot\xff1");
        std::fs::create_dir_all(enclosure.join(slot)).expect("made");
        let mut named = b"enclosure_device:".to_vec();
        named.extend_from_slice(slot.as_bytes());
        std::os::unix::fs::symlink(
            enclosure.join(slot),
            at.join(&device).join(std::ffi::OsStr::from_bytes(&named)),
        )
        .expect("linked");
        let sata = |name: &str, class: Class| Disk {
            identity: Identity::Serial("TWIN".to_owned()),
            controller: Some("0000:00:17.0".to_owned()),
            model: Some("Crucial\\x20MX500".to_owned()),
            ..plain(name, 4_000_787_030_016, class)
        };
        let expected = vec![
            Disk {
                identity: Identity::Serial("NS4".to_owned()),
                namespace: Some("1".to_owned()),
                sectors: known(Sectors {
                    logical: 512,
                    physical: 4096,
                }),
                cache: known(WriteCache::WriteThrough),
                raid: known(Raid::Mode),
                controller: Some("10000:e1:00.0".to_owned()),
                model: Some("Micron\\x207450".to_owned()),
                ..plain("nvme4n1", 4_000_787_030_016, Class::Nvme)
            },
            Disk {
                identity: Identity::Serial("DUAL".to_owned()),
                namespace: Some("1".to_owned()),
                controller: Some("0000:00:10.0".to_owned()),
                paths: vec!["nvme6n1".to_owned()],
                ..plain("nvme5n1", 4_000_787_030_016, Class::Nvme)
            },
            Disk {
                recovery: known(ErrorRecovery::Supported),
                place: Some(Place::Port("pci-0000:00:17.0-ata-3.1".to_owned())),
                ..sata("sdj", Class::Ssd)
            },
            Disk {
                zones: known(ZoneModel::HostAware),
                recovery: known(ErrorRecovery::Unsupported),
                ..sata("sdk", Class::Hdd)
            },
            Disk {
                identity: Identity::Serial("L1".to_owned()),
                zones: known(ZoneModel::HostManaged),
                controller: Some("0000:00:17.0".to_owned()),
                model: Some("ST1000".to_owned()),
                ..plain("sdl", 4_000_787_030_016, Class::Hdd)
            },
            Disk {
                identity: Identity::Serial("E1".to_owned()),
                sectors: known(Sectors {
                    logical: 512,
                    physical: 4096,
                }),
                controller: Some("0000:04:00.0".to_owned()),
                place: Some(Place::Bay {
                    enclosure: "6:0:9:0".to_owned(),
                    slot: "Slot\\xff1".to_owned(),
                }),
                model: Some("ST20000NM007D".to_owned()),
                ..plain("sdm", 4_000_787_030_016, Class::Hdd)
            },
        ];
        let read = super::disks(at).expect("read");
        assert_eq!(read.len(), expected.len(), "{read:#?}");
        for (read, expected) in read.iter().zip(&expected) {
            assert_eq!(read, expected);
        }
    }

    /// Why `reading` is unread; none where it is in another state.
    fn reason<T>(reading: &Reading<T>) -> Option<Box<str>> {
        match reading {
            Reading::Unread(why) => Some(why.clone()),
            Reading::Known(_) | Reading::NotReported(_) | Reading::Host => None,
        }
    }

    /// What a reason of an unread fact says after its file, where the file
    /// says what no kernel writes.
    const NEVER: &str = " says what no kernel of 6.12 or 7.3 writes there";

    /// The AHCI controller's port of the test machine, and the SCSI device
    /// of its first disk, `sda`.
    const AHCI: &str = "sys/devices/pci0000:00/0000:00:1f.2/ata1";

    /// The SCSI device of the test machine's first disk, `sda`.
    fn sda() -> String {
        format!("{AHCI}/host0/target0:0:0/0:0:0:0")
    }

    /// Whether the path a reason `why` begins with -- up to what it says of
    /// it -- is the file `file` under `root`, by whichever of its links.
    fn names_the_file(why: &str, root: &Path, file: &str) -> bool {
        let said = why
            .split(NEVER)
            .next()
            .and_then(|head| head.split(" cannot be read: ").next())
            .unwrap_or_default();
        let real = |path: &Path| {
            let parent = std::fs::canonicalize(path.parent()?).ok()?;
            Some(parent.join(path.file_name()?))
        };
        real(Path::new(said)).is_some() && real(Path::new(said)) == real(&root.join(file))
    }

    /// The disk `name` of the test machine read after `edit`: its fact
    /// `fact` -- taken from what is read into what is expected, its reason
    /// returned -- unread for the file `file` and its error alone, never for
    /// what the file or another says, and every other fact and disk as
    /// before. The reason is returned.
    fn unread_alone(
        name: &str,
        edit: &dyn Fn(&Path),
        file: &str,
        fact: &dyn Fn(&Disk, &mut Disk) -> Option<Box<str>>,
    ) -> Box<str> {
        let (root, mut expected) = machine();
        edit(root.path());
        let read = super::disks(root.path()).expect("read");
        let disk = expected
            .iter_mut()
            .find(|disk| disk.name == name)
            .expect("a disk of the machine");
        let found = read
            .iter()
            .find(|disk| disk.name == name)
            .expect("the disk read");
        let why = fact(found, disk).unwrap_or_else(|| panic!("{file}: not unread"));
        assert!(names_the_file(&why, root.path(), file), "{file}: {why}");
        assert!(
            why.contains(NEVER) || why.contains(" cannot be read: "),
            "{file}: {why}"
        );
        assert_eq!(read, expected);
        why
    }

    /// `said` written at `path` under a root.
    fn written(path: String, said: &'static str) -> impl Fn(&Path) {
        move |root: &Path| put(root, &path, said)
    }

    /// Verifies: REQ-STORAGE-342. Technique: partition, fault-injection. Oracle: specification.
    ///
    /// The kernel's files read in their one way, the inventory never
    /// guessed: a file of the block layer's queue that says what the kernel
    /// never writes, or cannot be read, makes its fact unread for that file
    /// and its error and leaves every other fact and disk read, a file
    /// each, as the readers of [`crate::sysfs`] specify it; what names the
    /// disk is required.
    #[test]
    fn what_the_kernel_never_writes_of_a_fact_is_unread_and_the_rest_read() {
        let device = sda();
        let file = format!("{device}/block/sda/queue/rotational");
        let said = unread_alone(
            "sda",
            &written(file.clone(), "2\n"),
            &file,
            &|read, disk| {
                disk.class = read.class.clone();
                reason(&read.class)
            },
        );
        assert!(said.ends_with(NEVER), "{said}");
        // Sectors no kernel writes: each size alone, and physical sectors
        // smaller than the logical ones beside them.
        let sectors = |read: &Disk, disk: &mut Disk| {
            disk.sectors = read.sectors.clone();
            reason(&read.sectors)
        };
        for (file, said) in [
            ("queue/logical_block_size", "500\n"),
            ("queue/physical_block_size", "256\n"),
        ] {
            let file = format!("{device}/block/sda/{file}");
            unread_alone("sda", &written(file.clone(), said), &file, &sectors);
        }
        let logical = format!("{device}/block/sda/queue/logical_block_size");
        let physical = format!("{device}/block/sda/queue/physical_block_size");
        let said = unread_alone(
            "sda",
            &written(logical.clone(), "8192\n"),
            &physical,
            &sectors,
        );
        assert!(said.contains(" beside "), "{said}");
        // A word no kernel of 6.12 or 7.3 writes, and no file at all: the
        // file and its error.
        let file = format!("{device}/block/sda/queue/write_cache");
        let cache = |read: &Disk, disk: &mut Disk| {
            disk.cache = read.cache.clone();
            reason(&read.cache)
        };
        unread_alone(
            "sda",
            &written(file.clone(), "write around\n"),
            &file,
            &cache,
        );
        let gone = file.clone();
        let edit = move |root: &Path| std::fs::remove_file(root.join(&gone)).expect("removed");
        let said = unread_alone("sda", &edit, &file, &cache);
        assert!(said.contains(" cannot be read: "), "{said}");
        // What names the disk is required: a size the kernel never writes
        // refuses the reading, naming the file.
        let (root, _) = machine();
        put(root.path(), &format!("{device}/block/sda/size"), "a lot\n");
        let error = super::disks(root.path()).expect_err("a size");
        assert!(matches!(error, crate::inventory::Unread::Malformed { .. }));
        assert!(error.path().ends_with("size"), "{}", error.path().display());
    }

    /// Verifies: REQ-STORAGE-343, REQ-STORAGE-344, REQ-STORAGE-345. Technique: partition. Oracle: specification.
    ///
    /// A disk's zones, error recovery and RAID unread for the one file that
    /// says what the kernel never writes, or cannot be read or listed --
    /// its reason that file and its error -- and every other fact and disk
    /// read all the same.
    #[test]
    fn a_fact_told_by_a_device_s_files_is_unread_for_the_file_alone() {
        let device = sda();
        let hpsa = "sys/devices/pci0000:00/0000:03:00.0/host3/target3:0:0/3:0:0:0";
        let zones = |read: &Disk, disk: &mut Disk| {
            disk.zones = read.zones.clone();
            reason(&read.zones)
        };
        for (file, said) in [
            ("block/sda/queue/zoned", "host-aware\n"),
            ("scsi_disk/0:0:0:0/zoned_cap", "drive managed\n"),
        ] {
            let file = format!("{device}/{file}");
            unread_alone("sda", &written(file.clone(), said), &file, &zones);
        }
        // SCSI's directory of its disk that cannot be listed.
        let listed = format!("{device}/scsi_disk");
        let gone = listed.clone();
        let edit = move |root: &Path| {
            std::fs::remove_dir_all(root.join(&gone)).expect("removed");
            put(root, &gone, "");
        };
        unread_alone("sda", &edit, &listed, &zones);
        // A controller's class that cannot be read: no controller known,
        // and its disks' RAID unread for that file.
        let (root, mut expected) = machine();
        let class = "sys/devices/pci0000:00/0000:00:1f.2/class";
        put(root.path(), class, "0xzz\n");
        let read = super::disks(root.path()).expect("read");
        for disk in expected
            .iter_mut()
            .filter(|disk| ["sda", "sdb"].contains(&disk.name.as_str()))
        {
            let found = read
                .iter()
                .find(|each| each.name == disk.name)
                .expect("read");
            let why = reason(&found.raid).expect("unread");
            assert!(names_the_file(&why, root.path(), class), "{why}");
            assert!(why.ends_with(NEVER), "{why}");
            disk.controller = None;
            disk.raid = found.raid.clone();
        }
        assert_eq!(read, expected);
        let file = format!("{AHCI}/link1/dev1.0/ata_device/dev1.0/id");
        unread_alone(
            "sda",
            &written(file.clone(), "0000\n"),
            &file,
            &|read, disk| {
                disk.recovery = read.recovery.clone();
                reason(&read.recovery)
            },
        );
        // A raid_level that is no RAID level's, and one that cannot be read,
        // as hpsa's while its device goes (ENODEV).
        let raid = |read: &Disk, disk: &mut Disk| {
            disk.raid = read.raid.clone();
            reason(&read.raid)
        };
        let level = format!("{hpsa}/raid_level");
        unread_alone("sdh", &written(level.clone(), "five\n"), &level, &raid);
        let gone = level.clone();
        let edit = move |root: &Path| {
            std::fs::remove_file(root.join(&gone)).expect("removed");
            std::fs::create_dir(root.join(&gone)).expect("made");
        };
        unread_alone("sdh", &edit, &level, &raid);
    }

    /// Verifies: REQ-STORAGE-341. Technique: boundary. Oracle: specification.
    ///
    /// A namespace of no size -- one the kernel cannot use, formatted with
    /// metadata it does not handle -- is no disk of the machine's: at 0
    /// bytes left out, at one sector listed.
    #[test]
    fn a_disk_of_no_size_is_no_candidate() {
        let namespace = "sys/devices/pci0000:00/0000:00:04.0/nvme/nvme0/nvme0n1";
        for (sectors, listed) in [("0\n", false), ("1\n", true)] {
            let (root, _) = machine();
            put(root.path(), &format!("{namespace}/size"), sectors);
            let read = super::disks(root.path()).expect("read");
            assert_eq!(
                read.iter().any(|disk| disk.name == "nvme0n1"),
                listed,
                "{sectors:?}"
            );
        }
    }

    /// Verifies: REQ-STORAGE-343. Technique: partition, boundary. Oracle: specification.
    ///
    /// A drive-managed disk known by its model only where its maker lists
    /// that model number: a listed number alone, with its variant, cut by
    /// INQUIRY; a number that only begins as one does; one of another
    /// maker's family -- by Western Digital's list of 2020-07-07 and the
    /// study hardwarefitness §3.3 (WD80EFAX records conventionally).
    #[test]
    fn a_drive_managed_disk_is_known_by_its_maker_s_exact_model_number() {
        for model in [
            "WDC WD40EFAX-68JH4N0",
            "WDC WD40EFAX-68J",
            "WD20EFAX",
            "WDC WD5000LPSX-08A6WT0",
            "WDC WD10SPSX-22A6WT0",
        ] {
            assert!(super::listed(model.as_bytes()), "{model}");
        }
        for model in [
            "WDC WD80EFAX-68KNBN0",
            "WDC WD40EFRX-68N32N0",
            "WDC WD40EFAXX",
            "ST4000DM004-2CV104",
            "WD40EFA",
            "",
        ] {
            assert!(!super::listed(model.as_bytes()), "{model}");
        }
    }

    /// Verifies: REQ-STORAGE-347. Technique: syntax. Oracle: specification.
    ///
    /// A disk's line read back only in its one way of being written: each
    /// field's production, and each mutated once.
    #[test]
    fn a_disk_s_line_out_of_its_one_way_is_refused() {
        let good = "sda 2 S hdd 512/4096 write-back drive-managed-listed supported raid-mode \
                    controller=0000:00:17.0 enclosure=0x5 bay=SLOT\\x2002 maker=WDC model=WD path=sdb \
                    path=sdc";
        let disk = Disk::from_line(good).expect("read");
        assert_eq!(disk.line(), format!("disk {good}"));
        let port = "sda 2 S ssd 512/512 write-through not-reported:none not-reported:none no-raid port=pci-1";
        assert_eq!(
            Disk::from_line(port).map(|disk| disk.place),
            Some(Some(Place::Port("pci-1".to_owned())))
        );
        for wrong in [
            "sda 2 S",
            "sda 2 S hdd",
            "sda 02 S hdd 512/512 write-back not-reported:none not-reported:none no-raid",
            "sda 2 a/b hdd 512/512 write-back not-reported:none not-reported:none no-raid",
            "sda 2 [] hdd 512/512 write-back not-reported:none not-reported:none no-raid",
            "sda 2 S HDD 512/512 write-back not-reported:none not-reported:none no-raid",
            "sda 2 S hdd 512 write-back not-reported:none not-reported:none no-raid",
            "sda 2 S hdd 500/512 write-back not-reported:none not-reported:none no-raid",
            "sda 2 S hdd 512/256 write-back not-reported:none not-reported:none no-raid",
            "sda 2 S hdd 4096/512 write-back not-reported:none not-reported:none no-raid",
            "\\x73da 2 S hdd 512/512 write-back not-reported:none not-reported:none no-raid",
            "sda 2 S hdd 512/512 write back not-reported:none not-reported:none no-raid",
            "sda 2 S hdd 512/512 write-back smr not-reported:none no-raid",
            "sda 2 S hdd 512/512 write-back not-reported:none erc no-raid",
            "sda 2 S hdd 512/512 write-back not-reported:none not-reported:none raid",
            "sda 2 S hdd 512/512 write-back not-reported:none not-reported:none no-raid model",
            "sda 2 S hdd 512/512 write-back not-reported:none not-reported:none no-raid colour=red",
            "sda 2 S hdd 512/512 write-back not-reported:none not-reported:none no-raid model=a controller=b",
            "sda 2 S hdd 512/512 write-back not-reported:none not-reported:none no-raid model=a model=b",
            "sda 2 S hdd 512/512 write-back not-reported:none not-reported:none no-raid enclosure=e",
            "sda 2 S hdd 512/512 write-back not-reported:none not-reported:none no-raid bay=s",
            "sda 2 S hdd 512/512 write-back not-reported:none not-reported:none no-raid enclosure=e model=m",
            "sda 2 S hdd 512/512 write-back not-reported:none not-reported:none no-raid enclosure=e bay=s port=p",
            "sda 2 S hdd 512/512 write-back not-reported:none not-reported:none no-raid path=a model=b",
            "sda 2 S hdd 512/512 write-back not-reported:none not-reported:none no-raid model=b maker=a",
            "sda 2 S hdd 512/512 write-back not-reported:none not-reported:none no-raid maker=",
            "sda 2 S hdd 512/512 write-back not-reported:none not-reported:none no-raid model=",
            "sda 2 S hdd 512/512 write-back not-reported:none not-reported:none no-raid model=\\x41",
            "sda 2 S hdd 512/512 write-back not-reported:none not-reported:none no-raid  model=a",
            "sda 2 S hdd 512/512 write-back not-reported:none not-reported:none no-raid ",
            // A state out of its one way: the old word, no reason, a reason
            // out of its one way of being written, a state no reading has.
            "sda 2 S hdd 512/512 write-back unread not-reported:none no-raid",
            "sda 2 S hdd 512/512 write-back not-reported not-reported:none no-raid",
            "sda 2 S hdd 512/512 write-back not-reported: not-reported:none no-raid",
            "sda 2 S hdd 512/512 write-back error:a:b not-reported:none no-raid",
            "sda 2 S hdd 512/512 write-back error:\\x41 not-reported:none no-raid",
            "sda 2 S hdd 512/512 write-back known not-reported:none no-raid",
            "sda 2 S hdd 512/512 write-back host:a not-reported:none no-raid",
            "sda 2 S hdd 512/512 write-back unknown:a not-reported:none no-raid",
        ] {
            assert_eq!(Disk::from_line(wrong), None, "{wrong}");
        }
    }

    /// Roadmap M8.50, the one description of a disk: one disk read whatever
    /// carries it -- on virtio, on SATA, on `NVMe` and on USB, which the
    /// record of the machine's own disks leaves out -- as the record reads
    /// every disk, its maker named only by the word a SCSI device answers
    /// for it. Technique: partition, by the bus a disk hangs off. Oracle:
    /// the record's own reading of the same machine ([`super::disks`]),
    /// and the USB disk's facts as the fixture lays them.
    #[test]
    fn one_disk_is_read_as_the_record_reads_it_whatever_carries_it() {
        let (root, _) = machine();
        let at = root.path();
        let record = super::disks(at).expect("the record");
        for name in ["vda", "sda", "nvme0n1", "sdc"] {
            let one = super::one(at, &at.join("sys/block").join(name)).expect("read");
            let recorded = record
                .iter()
                .find(|disk| disk.name == name)
                .expect("in the record");
            // Its other paths aside, which only the whole record knows.
            let recorded = Disk {
                paths: Vec::new(),
                ..recorded.clone()
            };
            assert_eq!(one, recorded, "{name}");
        }
        // Linked by its numbers, as `/sys/dev/block` names it.
        link(at, "sys/block/vda", "sys/dev/block/252:0");
        assert_eq!(
            super::one(at, &at.join("sys/dev/block/252:0")).expect("read"),
            *record
                .iter()
                .find(|disk| disk.name == "vda")
                .expect("in the record")
        );
        // The stick on USB, which the record leaves out: its maker its
        // bridge's answer, its serial its own.
        let stick = super::one(at, &at.join("sys/block/sdz")).expect("read");
        assert!(record.iter().all(|disk| disk.name != "sdz"));
        assert_eq!(stick.identity, Identity::Serial("U1".to_owned()));
        assert_eq!(stick.maker.as_deref(), Some("SanDisk"));
        assert_eq!(stick.product().as_deref(), Some("SanDisk Cruzer"));
        // The SAS disk on the HBA: its maker the vendor its SCSI device
        // answers itself, SAT's `ATA` nowhere between.
        let sas = super::one(at, &at.join("sys/block/sdn")).expect("read");
        assert_eq!(sas.maker.as_deref(), Some("SEAGATE"));
        assert_eq!(sas.product().as_deref(), Some("SEAGATE ST4000NM0035"));
        assert_eq!(
            Some(&sas),
            record.iter().find(|disk| disk.name == "sdn"),
            "as the record reads it"
        );
        // A directory that leads nowhere is refused, saying where.
        // The root names no disk: no name to read it by.
        let unnamed = super::one(at, Path::new("/")).expect_err("no name");
        assert!(
            atomos_error::said(&unnamed).contains("without a name"),
            "{}",
            atomos_error::said(&unnamed)
        );
        let gone = super::one(at, &at.join("sys/block/sdy")).expect_err("nothing there");
        let said = atomos_error::said(&gone);
        assert!(said.contains("sys/block/sdy"), "{said}");
    }

    /// Roadmap M8.50: a disk named as a person reads it -- its maker and
    /// its model in words, the maker once where the model begins with it.
    /// Technique: partition -- both, the maker in the model, either alone,
    /// neither, blanks and an unreadable byte. Oracle: the words written
    /// out.
    #[test]
    fn a_disk_is_called_by_its_maker_and_its_model_in_words() {
        let called = |maker: Option<&str>, model: Option<&str>| {
            Disk {
                maker: maker.map(str::to_owned),
                model: model.map(str::to_owned),
                ..plain("sda", 1, Class::Hdd)
            }
            .product()
        };
        assert_eq!(
            called(Some("SEAGATE"), Some("ST20000NM007D")).as_deref(),
            Some("SEAGATE ST20000NM007D")
        );
        assert_eq!(
            called(Some("QEMU"), Some("QEMU\\x20HARDDISK")).as_deref(),
            Some("QEMU HARDDISK")
        );
        assert_eq!(
            called(Some("WDC"), Some("wdc\\x20\\x20WD40EFAX")).as_deref(),
            Some("wdc WD40EFAX")
        );
        assert_eq!(
            called(None, Some("Samsung\\x20SSD")).as_deref(),
            Some("Samsung SSD")
        );
        assert_eq!(called(Some("SanDisk"), None).as_deref(), Some("SanDisk"));
        assert_eq!(called(None, None), None);
        assert_eq!(called(None, Some("\\x20")), None);
        assert_eq!(called(None, Some("A\\x1bB")).as_deref(), Some("A\\x1bB"));
    }

    /// Verifies: REQ-STORAGE-347. Technique: exhaustive. Oracle: specification.
    ///
    /// Each word a record writes a fact with is its own, over every
    /// variant, as the module's table names them.
    #[test]
    fn every_fact_has_its_one_word() {
        let words = |all: &[&'static str]| all.to_vec();
        assert_eq!(
            words(&Class::ALL.map(Class::word)),
            ["hdd", "ssd", "nvme", "virtual"]
        );
        assert_eq!(
            words(&WriteCache::ALL.map(WriteCache::word)),
            ["write-back", "write-through"]
        );
        assert_eq!(
            words(&ZoneModel::ALL.map(ZoneModel::word)),
            [
                "host-managed",
                "host-aware",
                "drive-managed",
                "drive-managed-listed"
            ]
        );
        assert_eq!(
            words(&ErrorRecovery::ALL.map(ErrorRecovery::word)),
            ["supported", "unsupported"]
        );
        assert_eq!(
            words(&Raid::ALL.map(Raid::word)),
            ["no-raid", "raid-mode", "raid-volume"]
        );
        let states = [
            Reading::NotReported("none said".into()),
            Reading::Unread("sys/x cannot be read".into()),
            Reading::Host,
            known(Raid::Absent),
        ];
        let raid = |said: &str| super::worded(said, Raid::ALL, Raid::word);
        assert_eq!(
            states
                .each_ref()
                .map(|state| super::word(state, |raid| raid.word().to_owned())),
            [
                "not-reported:none\\x20said",
                "error:sys/x\\x20cannot\\x20be\\x20read",
                "host",
                "no-raid"
            ]
        );
        for state in states {
            let word = super::word(&state, |raid| raid.word().to_owned());
            assert_eq!(super::from_word(&word, raid), Some(state));
        }
        // The old word is no reading, and no fact's word is read as a state:
        // none holds a colon, and none is `host`.
        assert_eq!(super::from_word("unread", raid), None);
        let facts: Vec<&str> = Class::ALL
            .map(Class::word)
            .into_iter()
            .chain(WriteCache::ALL.map(WriteCache::word))
            .chain(ZoneModel::ALL.map(ZoneModel::word))
            .chain(ErrorRecovery::ALL.map(ErrorRecovery::word))
            .chain(Raid::ALL.map(Raid::word))
            .collect();
        for fact in facts {
            assert!(!fact.contains(':') && fact != "host", "{fact}");
        }
        assert!(plain("nvme0n1", 1, Class::Nvme).on_nvme());
        assert!(!plain("sda", 1, Class::Ssd).on_nvme());
        let mut unread = plain("nvme0n1", 1, Class::Nvme);
        unread.class = Reading::Unread("sys/x cannot be read".into());
        assert!(!unread.on_nvme());
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-STORAGE-347. Technique: property. Oracle: relation.
        ///
        /// A disk recorded is read back as it was: the round trip.
        #[test]
        fn any_disk_s_line_is_read_back_as_it_was_written(disk in any_disk()) {
            let line = disk.line();
            let rest = line.strip_prefix("disk ").expect("a disk's line");
            prop_assert_eq!(Disk::from_line(rest), Some(disk));
        }

        /// Verifies: REQ-STORAGE-347. Technique: property. Oracle: relation.
        ///
        /// A fact's state and its reason, and what is said of a disk, are
        /// never read as one another: a reason of any text -- a space, a
        /// line end, the line's separators -- is read back whole where a
        /// record carries it whole, and a longer one is carried cut, the
        /// cut read back as it was; a model that reads as a state, `host`
        /// or `error:<x>`, comes back as that model.
        #[test]
        fn a_reason_and_a_model_come_back_as_what_they_are(
            why in any::<String>(),
            model in "(host|error:[a-z]{1,8}|not-reported:[a-z]{1,8}|known)",
        ) {
            let carried = crate::inventory::recordable(&why);
            prop_assert!(why.starts_with(&*carried));
            if why.len() <= 512 && !why.is_empty() {
                prop_assert_eq!(&*carried, why.as_str());
            }
            let mut disk = plain("sda", 1, Class::Ssd);
            disk.model = Some(model);
            if !carried.is_empty() {
                disk.zones = Reading::NotReported(carried.clone());
                disk.recovery = Reading::Unread(carried);
            }
            let line = disk.line();
            prop_assert_eq!(line.lines().count(), 1);
            let rest = line.strip_prefix("disk ").expect("a disk's line");
            prop_assert_eq!(Disk::from_line(rest), Some(disk));
        }
    }
}
