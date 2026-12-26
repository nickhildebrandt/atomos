// SPDX-License-Identifier: Apache-2.0

//! One disk of the machine's own, and what the plan of its pools, atomos
//! Setup's storage screen and `atomos test` need to know of it (Q-507,
//! roadmap M19.16; research zfs-tuning §3.1): which class of device it is,
//! its sectors, its write cache, its zone model, whether it can bound its
//! error recovery, whether a RAID controller stands between it and the
//! machine, the controller and the place it hangs off, and its model --
//! each read from the file the kernel writes it in, never from a tool, and
//! never guessed: each fact is known, not reported, unread or the host's
//! ([`Reading`], the hostintake addendum). Only what names a disk -- its
//! size, its identity -- is required of it; a fact whose file cannot be
//! read is unread, and the rest are read all the same.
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

use crate::inventory::{Unread, entries, escaped, named, said, unescaped};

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

    /// Its serial; none for a disk named by its kernel's name.
    #[must_use]
    pub fn serial(&self) -> Option<&str> {
        match self {
            Self::Serial(serial) => Some(serial),
            Self::Name(_) => None,
        }
    }
}

impl Serialize for Identity {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.word())
    }
}

/// What the kernel says of one fact of a disk, in the four states of the
/// hostintake addendum (D-20261224-0220): the fact, or why there is none.
/// Only what names the disk -- its name, its size, its identity -- is
/// required of a disk; a fact whose file cannot be read is `Unread`, and
/// the record holds the rest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Reading<T> {
    /// The kernel says it.
    Known(T),
    /// Nothing the kernel shows says it: the disk is asked in no way the
    /// kernel offers, or it answers nothing.
    NotReported,
    /// The file that says it could not be read, or said what no kernel of
    /// 6.12 or 7.3 writes.
    Unread,
    /// It is the host's: a disk another machine provides, whose medium the
    /// guest's kernel never sees.
    #[serde(rename = "host")]
    Hosts,
}

impl<T: Copy> Reading<T> {
    /// The fact, where the kernel says it.
    #[must_use]
    pub fn known(self) -> Option<T> {
        match self {
            Self::Known(fact) => Some(fact),
            Self::NotReported | Self::Unread | Self::Hosts => None,
        }
    }

    /// The word a record writes it with: the fact's, by `word`, or the
    /// state's.
    fn word(self, word: impl Fn(T) -> String) -> String {
        match self {
            Self::Known(fact) => word(fact),
            Self::NotReported => "not-reported".to_owned(),
            Self::Unread => "unread".to_owned(),
            Self::Hosts => "host".to_owned(),
        }
    }

    /// The reading a record's word `said` says, its fact read by `fact`.
    fn from_word(said: &str, fact: impl Fn(&str) -> Option<T>) -> Option<Self> {
        match said {
            "not-reported" => Some(Self::NotReported),
            "unread" => Some(Self::Unread),
            "host" => Some(Self::Hosts),
            other => fact(other).map(Self::Known),
        }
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
    /// Whether it is on `NVMe`: a namespace of a local `NVMe` controller,
    /// on PCI Express.
    #[must_use]
    pub fn on_nvme(&self) -> bool {
        self.class == Reading::Known(Class::Nvme)
    }

    /// Its line of a record, without the line's end: the name, the bytes,
    /// the identity, then each fact in its order by its word -- the class,
    /// `<logical>/<physical>`, the write cache, the zone model, the error
    /// recovery control and RAID, each `not-reported`, `unread` or `host`
    /// where it is not known ([`Reading`]) -- then what is said of it, each
    /// `<key>=<value>`: `namespace=`, `controller=`, `enclosure=` and
    /// `bay=` or `port=`, `model=`, and `path=` for each other path.
    #[must_use]
    pub fn line(&self) -> String {
        let mut line = format!(
            "disk {} {} {} {} {} {} {} {} {}",
            self.name,
            self.bytes,
            self.identity.word(),
            self.class.word(|class| class.word().to_owned()),
            self.sectors
                .word(|sectors| format!("{}/{}", sectors.logical, sectors.physical)),
            self.cache.word(|cache| cache.word().to_owned()),
            self.zones.word(|zones| zones.word().to_owned()),
            self.recovery.word(|recovery| recovery.word().to_owned()),
            self.raid.word(|raid| raid.word().to_owned())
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
        let class = Reading::from_word(next()?, |said| worded(said, Class::ALL, Class::word))?;
        let sectors = Reading::from_word(next()?, |said| {
            let (logical, physical) = said.split_once('/')?;
            let sectors = Sectors {
                logical: sector(logical)?,
                physical: sector(physical)?,
            };
            (sectors.physical >= sectors.logical).then_some(sectors)
        })?;
        let cache = Reading::from_word(next()?, |said| {
            worded(said, WriteCache::ALL, WriteCache::word)
        })?;
        let zones = Reading::from_word(next()?, |said| {
            worded(said, ZoneModel::ALL, ZoneModel::word)
        })?;
        let recovery = Reading::from_word(next()?, |said| {
            worded(said, ErrorRecovery::ALL, ErrorRecovery::word)
        })?;
        let raid = Reading::from_word(next()?, |said| worded(said, Raid::ALL, Raid::word))?;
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
                "model" => disk.model = Some(value),
                "path" => disk.paths.push(value),
                _ => return None,
            }
        }
        enclosure.is_none().then_some(disk)
    }
}

/// The keys a disk's line may say after its facts, in their order.
const KEYS: [&str; 7] = [
    "namespace",
    "controller",
    "enclosure",
    "bay",
    "port",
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

/// What the disk at `at`, the kernel's `name`, under `root`, is: refused
/// only where what names it -- its size, its identity -- cannot be read;
/// any other fact the kernel's file does not say is [`Reading::Unread`].
fn read(root: &Path, at: &Path, name: &OsStr) -> Result<Disk, Unread> {
    let bytes = crate::inventory::bytes_of(at)?;
    let identity = Identity::read(at, name)?;
    let namespace = crate::serial::namespace(at)?;
    let queue = |file: &str| at.join("queue").join(file);
    let class = if crate::transport::nvme(at) {
        Reading::Known(Class::Nvme)
    } else if crate::transport::virtualised(at) {
        Reading::Known(Class::Virtual)
    } else {
        match reading(&queue("rotational"), crate::sysfs::switch) {
            Some(true) => Reading::Known(Class::Hdd),
            Some(false) => Reading::Known(Class::Ssd),
            None => Reading::Unread,
        }
    };
    let model = said(&at.join("device/model")).ok().flatten();
    let ancestry = ancestry(root, at);
    let controller = controller(&ancestry);
    let mut disk = Disk {
        name: escaped(name),
        bytes,
        identity,
        namespace,
        class,
        sectors: Reading::Hosts,
        cache: Reading::Hosts,
        zones: zones(at, model.as_deref()),
        recovery: Reading::Hosts,
        raid: Reading::Hosts,
        controller: controller.as_deref().and_then(Path::file_name).map(escaped),
        place: place(root, at, name),
        model: model
            .map(|model| escaped(OsStr::from_bytes(&model)))
            .filter(|model| named(model)),
        paths: Vec::new(),
    };
    // A disk another machine provides: its medium, its cache and its
    // redundancy are the host's; only zones the guest's kernel enforces
    // are the guest's to know.
    if class == Reading::Known(Class::Virtual) {
        let zoned = disk.zones == Reading::Known(ZoneModel::HostManaged);
        disk.zones = if zoned { disk.zones } else { Reading::Hosts };
        return Ok(disk);
    }
    let logical = reading(&queue("logical_block_size"), crate::sysfs::sector_size);
    let physical = reading(&queue("physical_block_size"), crate::sysfs::sector_size);
    disk.sectors = match (logical, physical) {
        (Some(logical), Some(physical)) if physical >= logical => {
            Reading::Known(Sectors { logical, physical })
        }
        _ => Reading::Unread,
    };
    disk.cache = reading(&queue("write_cache"), crate::sysfs::write_cache)
        .map_or(Reading::Unread, Reading::Known);
    disk.recovery = recovery(at, &ancestry);
    disk.raid = raid(at, &ancestry, controller.as_deref());
    Ok(disk)
}

/// What the kernel's file at `path` says, read by `reader`: none -- the
/// fact unread -- where it is not there, cannot be read, or says what the
/// kernel never writes.
fn reading<T>(path: &Path, reader: impl Fn(&str) -> Option<T>) -> Option<T> {
    crate::inventory::text(path)
        .ok()
        .and_then(|said| reader(&said))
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
    match reading(&at.join("queue/zoned"), crate::sysfs::zoned) {
        Some(true) => return Reading::Known(ZoneModel::HostManaged),
        Some(false) => {}
        None => return Reading::Unread,
    }
    // `sd` writes `zoned_cap` for every SCSI disk (`sd_disk_attrs`).
    let Ok(scsi_disks) = entries(&at.join("device/scsi_disk"), true) else {
        return Reading::Unread;
    };
    for scsi_disk in scsi_disks {
        let declared_at = at
            .join("device/scsi_disk")
            .join(scsi_disk)
            .join("zoned_cap");
        match reading(&declared_at, crate::sysfs::zone_capability) {
            Some(crate::sysfs::ZoneCapability::HostManaged) => {
                return Reading::Known(ZoneModel::HostManaged);
            }
            Some(crate::sysfs::ZoneCapability::HostAware) => {
                return Reading::Known(ZoneModel::HostAware);
            }
            Some(crate::sysfs::ZoneCapability::DriveManaged) => {
                return Reading::Known(ZoneModel::DriveManaged);
            }
            Some(crate::sysfs::ZoneCapability::None) => {}
            None => return Reading::Unread,
        }
    }
    if model.is_some_and(listed) {
        Reading::Known(ZoneModel::DriveManagedListed)
    } else {
        Reading::NotReported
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
        return Reading::NotReported;
    };
    // Word 206: bit 0 the SCT command transport, bit 3 its Error Recovery
    // Control command.
    reading(&identify, crate::sysfs::ata_identify).map_or(Reading::Unread, |words| {
        Reading::Known(if words[206] & 0b1001 == 0b1001 {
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
    match controller.map_or(Some(false), |controller| volume(at, controller)) {
        Some(true) => return Reading::Known(Raid::Volume),
        Some(false) => {}
        None => return Reading::Unread,
    }
    let mut raid = Reading::Known(Raid::Absent);
    for above in ancestry {
        match pci_class(above) {
            Reading::Known(class) if class >> 8 == RAID_BUS => return Reading::Known(Raid::Mode),
            Reading::Unread => raid = Reading::Unread,
            _ => {}
        }
    }
    raid
}

/// Whether the disk at `at` is a logical volume the controller at
/// `controller` presents, by its driver's rule ([`VOLUMES`]): none -- unread -- where
/// its `raid_level` cannot be read -- `hpsa` answers ENODEV while the
/// device goes -- or says no level.
fn volume(at: &Path, controller: &Path) -> Option<bool> {
    let Some(driver) = std::fs::read_link(controller.join("driver"))
        .ok()
        .and_then(|driver| driver.file_name().map(OsStr::to_owned))
    else {
        return Some(false);
    };
    let Some((_, rule)) = VOLUMES.iter().find(|(named, _)| *named == driver) else {
        return Some(false);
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
        Volumes::Channel(volumes) => Some(channel() == Some(*volumes)),
        Volumes::ChannelFrom(volumes) => Some(channel().is_some_and(|channel| channel >= *volumes)),
        Volumes::RaidLevel => reading(&at.join("device/raid_level"), crate::sysfs::raid_level),
    }
}

/// The nearest of `ancestry` that is a PCI function of the class mass
/// storage controller: a function whose class cannot be read is none.
fn controller(ancestry: &[PathBuf]) -> Option<PathBuf> {
    ancestry
        .iter()
        .find(|above| {
            pci_class(above)
                .known()
                .is_some_and(|class| class >> 16 == MASS_STORAGE)
        })
        .cloned()
}

/// The class of the device at `device`, where it is a PCI function -- one
/// on the bus `pci`, with its `class` -- not reported where it is none.
fn pci_class(device: &Path) -> Reading<u32> {
    let on_pci = std::fs::read_link(device.join("subsystem"))
        .is_ok_and(|bus| bus.file_name() == Some(OsStr::new("pci")));
    if on_pci {
        reading(&device.join("class"), crate::sysfs::pci_class)
            .map_or(Reading::Unread, Reading::Known)
    } else {
        Reading::NotReported
    }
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
            class: Reading::Known(class),
            sectors: if class == Class::Virtual {
                Reading::Hosts
            } else {
                Reading::Known(Sectors {
                    logical: 512,
                    physical: 512,
                })
            },
            cache: if class == Class::Virtual {
                Reading::Hosts
            } else {
                Reading::Known(WriteCache::WriteBack)
            },
            zones: if class == Class::Virtual {
                Reading::Hosts
            } else {
                Reading::NotReported
            },
            recovery: if class == Class::Virtual {
                Reading::Hosts
            } else {
                Reading::NotReported
            },
            raid: if class == Class::Virtual {
                Reading::Hosts
            } else {
                Reading::Known(Raid::Absent)
            },
            controller: None,
            place: None,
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

    /// Any reading of a fact `fact` draws: each of the four states.
    fn any_reading<T: Copy + std::fmt::Debug>(
        fact: impl Strategy<Value = T>,
    ) -> impl Strategy<Value = Reading<T>> {
        prop_oneof![
            fact.prop_map(Reading::Known),
            Just(Reading::NotReported),
            Just(Reading::Unread),
            Just(Reading::Hosts),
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
        // A serial as udev spells any bytes, or a kernel's name.
        let identity = prop_oneof![
            proptest::collection::vec(any::<u8>(), 1..24)
                .prop_map(|bytes| crate::serial::spelled(&bytes))
                .prop_filter("a serial", |serial| !serial.is_empty())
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
                proptest::option::of(name.clone()),
                proptest::collection::vec(name, 0..3),
            ),
        )
            .prop_map(
                |(
                    (name, bytes, (identity, namespace), class),
                    sectors,
                    (cache, zones, recovery, raid),
                    (controller, place, model, paths),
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
    /// directory -- under `root`, its serial `serial` in its page 0x80, its
    /// model `model`, its world-wide name `wwid`, and its queue as `queue`
    /// says: linked from sys/block.
    fn scsi(
        root: &Path,
        (device, name): (&str, &str),
        (serial, model, wwid): (&str, &str, Option<&str>),
        queue: ((bool, u32, u32), (&str, &str)),
    ) {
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
        atomos_testkit::disks::queue(root, &block, queue.0, queue.1);
        link(root, &block, &format!("sys/block/{name}"));
    }

    /// A machine with a disk of each class of the research's §12.1 and of
    /// each fact's states, as Linux 6.12 and 7.3 lay them out in sysfs (the
    /// paths of drivers/ata/libata-transport.c, drivers/scsi, drivers/nvme
    /// and drivers/misc/enclosure.c), each disk's expected reading beside
    /// it.
    #[expect(
        clippy::too_many_lines,
        reason = "a fixture of thirteen disks, each beside its expected reading"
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
                (&format!("S{port}"), model, None),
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
                sectors: Reading::Known(Sectors {
                    logical: sectors.0,
                    physical: sectors.1,
                }),
                zones: if rotational {
                    Reading::Known(ZoneModel::DriveManagedListed)
                } else {
                    Reading::Known(ZoneModel::DriveManaged)
                },
                recovery: if rotational {
                    Reading::Known(ErrorRecovery::Supported)
                } else {
                    Reading::Known(ErrorRecovery::Unsupported)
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
        atomos_testkit::disks::queue(
            at,
            &namespace,
            (false, 4096, 4096),
            ("write through", "host-managed"),
        );
        link(at, &namespace, "sys/block/nvme0n1");
        expected.push(Disk {
            sectors: Reading::Known(Sectors {
                logical: 4096,
                physical: 4096,
            }),
            cache: Reading::Known(WriteCache::WriteThrough),
            zones: Reading::Known(ZoneModel::HostManaged),
            controller: Some("0000:00:04.0".to_owned()),
            model: Some("QEMU\\x20NVMe\\x20Ctrl".to_owned()),
            ..plain("nvme0n1", 4_000_787_030_016, Class::Nvme)
        });
        // A namespace lent over TCP: another machine's.
        let fabric = "sys/devices/virtual/nvme-fabrics/ctl/nvme1";
        link(at, "sys/class/nvme", &format!("{fabric}/subsystem"));
        put(at, &format!("{fabric}/transport"), "tcp\n");
        put(at, &format!("{fabric}/nvme1n1/size"), "7814037168\n");
        put(at, &format!("{fabric}/nvme1n1/removable"), "0\n");
        link(at, fabric, &format!("{fabric}/nvme1n1/device"));
        atomos_testkit::disks::queue(
            at,
            &format!("{fabric}/nvme1n1"),
            (false, 512, 512),
            ("write back", "none"),
        );
        link(at, &format!("{fabric}/nvme1n1"), "sys/block/nvme1n1");
        expected.push(plain("nvme1n1", 4_000_787_030_016, Class::Virtual));
        // A virtio disk, which says it rotates, as virtio_blk leaves it.
        let virtio = "sys/devices/pci0000:00/0000:00:05.0";
        function(at, virtio, "0x010000", "virtio-pci");
        link(at, "sys/bus/virtio", &format!("{virtio}/virtio2/subsystem"));
        let vda = format!("{virtio}/virtio2/block/vda");
        put(at, &format!("{vda}/size"), "7814037168\n");
        put(at, &format!("{vda}/removable"), "0\n");
        link(at, &format!("{virtio}/virtio2"), &format!("{vda}/device"));
        atomos_testkit::disks::queue(at, &vda, (true, 512, 512), ("write back", "none"));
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
                ("ZL2A3", "ST20000NM007D", Some("naa.5000c500a1b2c3d4")),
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
            sectors: Reading::Known(Sectors {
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
            ("V1", "Logical Volume", Some("naa.600508b1001c0000")),
            ((false, 512, 512), ("write through", "none")),
        );
        expected.push(Disk {
            identity: Identity::Serial("V1".to_owned()),
            cache: Reading::Known(WriteCache::WriteThrough),
            raid: Reading::Known(Raid::Volume),
            controller: Some("0000:01:00.0".to_owned()),
            model: Some("Logical\\x20Volume".to_owned()),
            ..plain("sde", 4_000_787_030_016, Class::Ssd)
        });
        // A RAID adapter of megaraid_sas's, a RAID bus controller: a volume
        // on its channel 2, and a disk it passes through on channel 0.
        let megaraid = "sys/devices/pci0000:00/0000:02:00.0";
        function(at, megaraid, "0x010400", "megaraid_sas");
        for (channel, name, raid) in [
            (2, "sdf", Reading::Known(Raid::Volume)),
            (0, "sdg", Reading::Known(Raid::Mode)),
        ] {
            scsi(
                at,
                (
                    &format!("{megaraid}/host2/target2:{channel}:0/2:{channel}:0:0"),
                    name,
                ),
                (name, "PERC H730", None),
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
            (0, "sdh", "RAID 5", Reading::Known(Raid::Volume)),
            (1, "sdi", "N/A", Reading::Known(Raid::Mode)),
        ] {
            let device = format!("{hpsa}/host3/target3:0:{target}/3:0:{target}:0");
            scsi(
                at,
                (&device, name),
                (name, "LOGICAL VOLUME", None),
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
        scsi(
            at,
            (&format!("{usb}/2-1:1.0/host9/target9:0:0/9:0:0:0"), "sdz"),
            ("U1", "Cruzer", None),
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
            "TWIN",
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
            ("L1", "ST1000", None),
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
        atomos_testkit::disks::queue(at, &head, (false, 512, 4096), ("write through", "none"));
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
            atomos_testkit::disks::queue(at, &namespace, (false, 512, 512), ("write back", "none"));
            link(at, &namespace, &format!("sys/block/nvme{number}n1"));
        }
        // A bay of an enclosure with no identifier, its slot not UTF-8.
        let hba = "sys/devices/pci0000:00/0000:04:00.0";
        function(at, hba, "0x010700", "mpt3sas");
        let device = format!("{hba}/host6/target6:0:0/6:0:0:0");
        scsi(
            at,
            (&device, "sdm"),
            ("E1", "ST20000NM007D", Some("naa.5000c500a1b2c3e5")),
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
                sectors: Reading::Known(Sectors {
                    logical: 512,
                    physical: 4096,
                }),
                cache: Reading::Known(WriteCache::WriteThrough),
                raid: Reading::Known(Raid::Mode),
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
                recovery: Reading::Known(ErrorRecovery::Supported),
                place: Some(Place::Port("pci-0000:00:17.0-ata-3.1".to_owned())),
                ..sata("sdj", Class::Ssd)
            },
            Disk {
                zones: Reading::Known(ZoneModel::HostAware),
                recovery: Reading::Known(ErrorRecovery::Unsupported),
                ..sata("sdk", Class::Hdd)
            },
            Disk {
                identity: Identity::Serial("L1".to_owned()),
                zones: Reading::Known(ZoneModel::HostManaged),
                controller: Some("0000:00:17.0".to_owned()),
                model: Some("ST1000".to_owned()),
                ..plain("sdl", 4_000_787_030_016, Class::Hdd)
            },
            Disk {
                identity: Identity::Serial("E1".to_owned()),
                sectors: Reading::Known(Sectors {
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

    /// Verifies: REQ-STORAGE-342. Technique: partition, fault-injection. Oracle: specification.
    ///
    /// The kernel's files read in their one way, the inventory never
    /// guessed: a file that says what the kernel never writes, or cannot
    /// be read, makes its fact unread and leaves every other fact and disk
    /// read, a file each, as the readers of [`crate::sysfs`] specify it;
    /// what names the disk is required.
    #[test]
    fn what_the_kernel_never_writes_of_a_fact_is_unread_and_the_rest_read() {
        let ahci = "sys/devices/pci0000:00/0000:00:1f.2/ata1";
        let device = format!("{ahci}/host0/target0:0:0/0:0:0:0");
        let hpsa = "sys/devices/pci0000:00/0000:03:00.0/host3/target3:0:0/3:0:0:0";
        let unread = |name: &str, edit: &dyn Fn(&Path), fact: &dyn Fn(&mut Disk)| {
            let (root, mut expected) = machine();
            edit(root.path());
            let disk = expected
                .iter_mut()
                .find(|disk| disk.name == name)
                .expect("a disk of the machine");
            fact(disk);
            assert_eq!(super::disks(root.path()).expect("read"), expected);
        };
        let written = |path: String, said: &'static str| move |root: &Path| put(root, &path, said);
        let edit = written(format!("{device}/block/sda/queue/rotational"), "2\n");
        unread("sda", &edit, &|disk| disk.class = Reading::Unread);
        for (file, said) in [
            ("queue/logical_block_size", "500\n"),
            ("queue/physical_block_size", "256\n"),
        ] {
            let edit = written(format!("{device}/block/sda/{file}"), said);
            unread("sda", &edit, &|disk| disk.sectors = Reading::Unread);
        }
        // A word no kernel of 6.12 or 7.3 writes, and no file at all.
        let edit = written(
            format!("{device}/block/sda/queue/write_cache"),
            "write around\n",
        );
        unread("sda", &edit, &|disk| disk.cache = Reading::Unread);
        let gone = format!("{device}/block/sda/queue/write_cache");
        let edit = move |root: &Path| std::fs::remove_file(root.join(&gone)).expect("removed");
        unread("sda", &edit, &|disk| disk.cache = Reading::Unread);
        for (file, said) in [
            ("block/sda/queue/zoned", "host-aware\n"),
            ("scsi_disk/0:0:0:0/zoned_cap", "drive managed\n"),
        ] {
            let edit = written(format!("{device}/{file}"), said);
            unread("sda", &edit, &|disk| disk.zones = Reading::Unread);
        }
        // SCSI's directory of its disk that cannot be listed.
        let listed = format!("{device}/scsi_disk");
        let edit = move |root: &Path| {
            std::fs::remove_dir_all(root.join(&listed)).expect("removed");
            put(root, &listed, "");
        };
        unread("sda", &edit, &|disk| disk.zones = Reading::Unread);
        // A controller's class that cannot be read: no controller known,
        // and its disks' RAID unread.
        let (root, mut expected) = machine();
        put(
            root.path(),
            "sys/devices/pci0000:00/0000:00:1f.2/class",
            "0xzz\n",
        );
        for disk in expected
            .iter_mut()
            .filter(|disk| ["sda", "sdb"].contains(&disk.name.as_str()))
        {
            disk.controller = None;
            disk.raid = Reading::Unread;
        }
        assert_eq!(super::disks(root.path()).expect("read"), expected);
        let edit = written(
            format!("{ahci}/link1/dev1.0/ata_device/dev1.0/id"),
            "0000\n",
        );
        unread("sda", &edit, &|disk| disk.recovery = Reading::Unread);
        // A raid_level that is no RAID level's, and one that cannot be read,
        // as hpsa's while its device goes (ENODEV).
        let edit = written(format!("{hpsa}/raid_level"), "five\n");
        unread("sdh", &edit, &|disk| disk.raid = Reading::Unread);
        let level = format!("{hpsa}/raid_level");
        let edit = move |root: &Path| {
            std::fs::remove_file(root.join(&level)).expect("removed");
            std::fs::create_dir(root.join(&level)).expect("made");
        };
        unread("sdh", &edit, &|disk| disk.raid = Reading::Unread);
        // What names the disk is required: a size the kernel never writes
        // refuses the reading, naming the file.
        let (root, _) = machine();
        put(root.path(), &format!("{device}/block/sda/size"), "a lot\n");
        let error = super::disks(root.path()).expect_err("a size");
        assert!(matches!(error, crate::inventory::Unread::Malformed { .. }));
        assert!(error.path().ends_with("size"), "{}", error.path().display());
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
                    controller=0000:00:17.0 enclosure=0x5 bay=SLOT\\x2002 model=WD path=sdb path=sdc";
        let disk = Disk::from_line(good).expect("read");
        assert_eq!(disk.line(), format!("disk {good}"));
        let port = "sda 2 S ssd 512/512 write-through not-reported not-reported no-raid port=pci-1";
        assert_eq!(
            Disk::from_line(port).map(|disk| disk.place),
            Some(Some(Place::Port("pci-1".to_owned())))
        );
        for wrong in [
            "sda 2 S",
            "sda 2 S hdd",
            "sda 02 S hdd 512/512 write-back not-reported not-reported no-raid",
            "sda 2 a/b hdd 512/512 write-back not-reported not-reported no-raid",
            "sda 2 [] hdd 512/512 write-back not-reported not-reported no-raid",
            "sda 2 S HDD 512/512 write-back not-reported not-reported no-raid",
            "sda 2 S hdd 512 write-back not-reported not-reported no-raid",
            "sda 2 S hdd 500/512 write-back not-reported not-reported no-raid",
            "sda 2 S hdd 512/256 write-back not-reported not-reported no-raid",
            "sda 2 S hdd 4096/512 write-back not-reported not-reported no-raid",
            "\\x73da 2 S hdd 512/512 write-back not-reported not-reported no-raid",
            "sda 2 S hdd 512/512 write back not-reported not-reported no-raid",
            "sda 2 S hdd 512/512 write-back smr not-reported no-raid",
            "sda 2 S hdd 512/512 write-back not-reported erc no-raid",
            "sda 2 S hdd 512/512 write-back not-reported not-reported raid",
            "sda 2 S hdd 512/512 write-back not-reported not-reported no-raid model",
            "sda 2 S hdd 512/512 write-back not-reported not-reported no-raid colour=red",
            "sda 2 S hdd 512/512 write-back not-reported not-reported no-raid model=a controller=b",
            "sda 2 S hdd 512/512 write-back not-reported not-reported no-raid model=a model=b",
            "sda 2 S hdd 512/512 write-back not-reported not-reported no-raid enclosure=e",
            "sda 2 S hdd 512/512 write-back not-reported not-reported no-raid bay=s",
            "sda 2 S hdd 512/512 write-back not-reported not-reported no-raid enclosure=e model=m",
            "sda 2 S hdd 512/512 write-back not-reported not-reported no-raid enclosure=e bay=s port=p",
            "sda 2 S hdd 512/512 write-back not-reported not-reported no-raid path=a model=b",
            "sda 2 S hdd 512/512 write-back not-reported not-reported no-raid model=",
            "sda 2 S hdd 512/512 write-back not-reported not-reported no-raid model=\\x41",
            "sda 2 S hdd 512/512 write-back not-reported not-reported no-raid  model=a",
            "sda 2 S hdd 512/512 write-back not-reported not-reported no-raid ",
        ] {
            assert_eq!(Disk::from_line(wrong), None, "{wrong}");
        }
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
            Reading::NotReported,
            Reading::Unread,
            Reading::Hosts,
            Reading::Known(Raid::Absent),
        ];
        assert_eq!(
            states.map(|state| state.word(|raid| raid.word().to_owned())),
            ["not-reported", "unread", "host", "no-raid"]
        );
        for state in states {
            let word = state.word(|raid| raid.word().to_owned());
            assert_eq!(
                Reading::from_word(&word, |said| super::worded(said, Raid::ALL, Raid::word)),
                Some(state)
            );
        }
        assert!(plain("nvme0n1", 1, Class::Nvme).on_nvme());
        assert!(!plain("sda", 1, Class::Ssd).on_nvme());
        let mut unread = plain("nvme0n1", 1, Class::Nvme);
        unread.class = Reading::Unread;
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
    }
}
