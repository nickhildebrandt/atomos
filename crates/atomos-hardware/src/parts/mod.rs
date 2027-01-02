// SPDX-License-Identifier: Apache-2.0

//! The parts a machine is made of, as its kernel and its firmware name
//! them: the record of its hardware every machine keeps, every part with
//! its serial number where it has one (Q-594, roadmap M17.3), and what
//! changed between two of them.
//!
//! Where [`crate::inventory`] reads what a requirement measures -- how much
//! memory, how many processors -- this reads what each part *is*: the
//! platform's maker, model and serials, each processor package and its
//! microcode, each memory module, PCI function, USB device, disk, battery
//! and TPM, the Secure Boot databases and the generation
//! of Microsoft's authorities they hold, the firmware the platform reports
//! as updatable, and the settings the firmware exposes, read and never
//! written (the owner, 2026-12-18). What a part *does* -- a battery's
//! remaining capacity, a disk's wear, a temperature -- is a reading of its
//! health (M7.3, M17.13), not a fact about which part it is, and is no
//! part of this record: a record that changed with every reading would
//! report changes that are none.
//!
//! | Kind | One part per | Read from (under the root) | Why there |
//! | --- | --- | --- | --- |
//! | `system` | machine | `sys/class/dmi/id/*`, and Secure Boot's state from efivarfs | SMBIOS types 0 to 3 as the kernel hands them over; its serials and UUID are root's (mode 0400) |
//! | `processor` | package (`topology/physical_package_id` of a processor online) | CPUID ([`crate::cpuid::Identity`]), the microcode of the package's first processor (`cpu<N>/microcode/version`) | The processor's own name for itself; the microcode the kernel loaded. How many of its threads are online is the kernel's choice, and no fact of the part |
//! | `memory` | SMBIOS Memory Device with a module in it | `sys/firmware/dmi/entries/17-<n>/raw` ([`crate::smbios`]) | The only place a module's serial and part number are, root's |
//! | `pci` | function | `sys/bus/pci/devices/<address>` | The configuration space's identifiers and the driver bound -- a network card among them, by its class |
//! | `usb` | device on a port the firmware does not call `removable`, its root hubs none | `sys/bus/usb/devices/<port path>` | A device a person plugs in is theirs, not the machine's, as an external disk is no disk of the machine's ([`crate::transport`]); a root hub is the controller's, and names the kernel's version: it would change with every update |
//! | `disk` | disk of the machine's own ([`crate::transport`]), by its serial -- with its namespace's number for `NVMe` -- or its name where it has none | `sys/block/<name>`: `device/model`, the serial of `NVMe`'s controller, virtio's `serial` or SCSI's page 0x80, the firmware's revision | Where each transport's driver puts its identify data; the kernel names disks in the order they answer, which may change from one start to the next, and a disk is the one its serial says |
//! | `battery` | battery of the system's -- its device placed in the machine by its firmware ([`atomos_device_place`]), and `scope` not `Device` -- that is in its slot (`present` not `0`) | `sys/class/power_supply/<name>` | A battery a person plugs in, pairs or tunnels, and a mouse's or a headset's, is a peripheral's, and comes and goes with it; an empty slot answers nothing but `present` |
//! | `tpm` | TPM | `sys/class/tpm/tpm<n>` | Its version and the interface's driver; its manufacturer and endorsement certificate are the TPM's to answer (M18.4) |
//! | `signature-database` | `PK`, `KEK`, `db`, `dbx` | efivarfs ([`crate::signatures`]) | The SHA-256 of each, so that a fleet tells a current `dbx` from an old one, and Microsoft's authorities by generation |
//! | `firmware` | ESRT entry, by its class's GUID | `sys/firmware/efi/esrt/entries/entry<n>` | The firmware's own table of what it can update, the GUIDs LVFS keys its releases by: firmware versions read from the kernel, without fwupd |
//! | `setting` | firmware attribute | `sys/class/firmware-attributes/<device>/attributes/<name>/current_value` | The settings Dell's, Lenovo's and HP's drivers expose; read, never written |
//!
//! A value is the file's text without its line's end and without the
//! spaces that pad it at either end -- `NVMe`'s, ATA's and SMBIOS's strings
//! are fixed fields padded with spaces -- and a value that is empty is no
//! value: the part does not have it.
//!
//! The record is text, a line a value, each line `<kind> <key> <field>
//! <value>`, the key and the value written as [`crate::inventory::escaped`]
//! writes a name, in one order -- kinds as [`Kind`] lists them, keys by
//! their bytes, fields as [`Kind::fields`] lists them -- so that one
//! machine's parts are written one way, and [`read`] reads them back:
//!
//! ```text
//! system system vendor LENOVO
//! system system serial PF2ABCDE
//! processor 0 brand 13th\x20Gen\x20Intel(R)\x20Core(TM)\x20i7-1370P
//! pci 0000:00:02.0 vendor 8086
//! ```

mod bill;
mod kernel;

use std::collections::BTreeMap;

use crate::inventory::{escaped, named, unescaped};

pub use kernel::{Reading, Warning};

/// What kind of part a line is of.
///
/// Ordered as declared: the order a record writes them in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// The machine itself: its maker, model, board, chassis and firmware.
    System,
    /// A processor package.
    Processor,
    /// A memory module.
    Memory,
    /// A PCI function.
    Pci,
    /// A USB device.
    Usb,
    /// A disk.
    Disk,
    /// A battery.
    Battery,
    /// A TPM.
    Tpm,
    /// A Secure Boot signature database.
    SignatureDatabase,
    /// A firmware the platform can update, as its ESRT lists it.
    Firmware,
    /// A setting of the firmware's.
    Setting,
}

impl Kind {
    /// Every kind, in its order.
    pub const ALL: [Self; 11] = [
        Self::System,
        Self::Processor,
        Self::Memory,
        Self::Pci,
        Self::Usb,
        Self::Disk,
        Self::Battery,
        Self::Tpm,
        Self::SignatureDatabase,
        Self::Firmware,
        Self::Setting,
    ];

    /// The word a record writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Processor => "processor",
            Self::Memory => "memory",
            Self::Pci => "pci",
            Self::Usb => "usb",
            Self::Disk => "disk",
            Self::Battery => "battery",
            Self::Tpm => "tpm",
            Self::SignatureDatabase => "signature-database",
            Self::Firmware => "firmware",
            Self::Setting => "setting",
        }
    }

    /// The fields a part of this kind may have, in the order a record
    /// writes them.
    #[must_use]
    pub fn fields(self) -> &'static [Field] {
        use Field as F;
        match self {
            Self::System => &[
                F::Vendor,
                F::Product,
                F::Version,
                F::Family,
                F::Sku,
                F::Serial,
                F::Uuid,
                F::BoardVendor,
                F::BoardProduct,
                F::BoardVersion,
                F::BoardSerial,
                F::BoardAssetTag,
                F::ChassisVendor,
                F::ChassisType,
                F::ChassisVersion,
                F::ChassisSerial,
                F::ChassisAssetTag,
                F::BiosVendor,
                F::BiosVersion,
                F::BiosDate,
                F::BiosRelease,
                F::ControllerRelease,
                F::SecureBoot,
                F::Unread,
            ],
            Self::Processor => &[
                F::Vendor,
                F::Brand,
                F::Family,
                F::Model,
                F::Stepping,
                F::Microcode,
                F::Unread,
            ],
            Self::Memory => &[
                F::Locator,
                F::Bank,
                F::Bytes,
                F::Type,
                F::Speed,
                F::Manufacturer,
                F::Serial,
                F::Part,
                F::Unread,
            ],
            Self::Pci => &[
                F::Vendor,
                F::Device,
                F::SubsystemVendor,
                F::SubsystemDevice,
                F::Class,
                F::Revision,
                F::Driver,
                F::Unread,
            ],
            Self::Usb => &[
                F::Vendor,
                F::Product,
                F::Release,
                F::Class,
                F::Manufacturer,
                F::Model,
                F::Serial,
                F::Removable,
                F::Unread,
            ],
            Self::Disk => &[F::Model, F::Serial, F::Firmware, F::Bytes, F::Unread],
            Self::Battery => &[
                F::Manufacturer,
                F::Model,
                F::Serial,
                F::Technology,
                F::DesignEnergy,
                F::DesignCharge,
                F::Unread,
            ],
            Self::Tpm => &[F::Version, F::Driver, F::Unread],
            Self::SignatureDatabase => &[
                F::Sha256,
                F::Entries,
                F::Certificates,
                F::Microsoft,
                F::Unread,
            ],
            Self::Firmware => &[
                F::Type,
                F::Version,
                F::LowestVersion,
                F::LastAttemptVersion,
                F::LastAttemptStatus,
                F::Unread,
            ],
            Self::Setting => &[F::Value, F::Unread],
        }
    }
}

impl std::fmt::Display for Kind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.word())
    }
}

/// One field of a part. Which fields a kind has, and in which order, is
/// [`Kind::fields`]'s.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Field {
    /// Who made it, as its identifier or its name says.
    Vendor,
    /// The product: SMBIOS's product name, a USB device's identifier.
    Product,
    /// Its version, or a firmware's.
    Version,
    /// Its family.
    Family,
    /// SMBIOS's stock keeping unit.
    Sku,
    /// Its serial number.
    Serial,
    /// SMBIOS's UUID of the system.
    Uuid,
    /// The board's maker.
    BoardVendor,
    /// The board's product name.
    BoardProduct,
    /// The board's version.
    BoardVersion,
    /// The board's serial number.
    BoardSerial,
    /// The board's asset tag.
    BoardAssetTag,
    /// The chassis' maker.
    ChassisVendor,
    /// The chassis' type, SMBIOS's code (7.4.1): 3 a desktop, 10 a
    /// notebook, 23 a rack mount chassis.
    ChassisType,
    /// The chassis' version.
    ChassisVersion,
    /// The chassis' serial number.
    ChassisSerial,
    /// The chassis' asset tag.
    ChassisAssetTag,
    /// The system firmware's maker.
    BiosVendor,
    /// The system firmware's version.
    BiosVersion,
    /// The system firmware's date, as SMBIOS writes it: `MM/DD/YYYY`.
    BiosDate,
    /// The system firmware's release, `major.minor`.
    BiosRelease,
    /// The embedded controller's firmware release, `major.minor`.
    ControllerRelease,
    /// Secure Boot's state: [`crate::sysfs::SecureBoot::word`].
    SecureBoot,
    /// A processor's brand, as it names itself.
    Brand,
    /// A model: a processor's number, a disk's, a USB device's or a
    /// battery's name.
    Model,
    /// A processor's stepping.
    Stepping,
    /// The microcode's revision, in hexadecimal.
    Microcode,
    /// Where a memory module sits.
    Locator,
    /// The bank a memory module is in.
    Bank,
    /// How many bytes it holds.
    Bytes,
    /// Its type: a memory module's ([`crate::smbios::type_word`]), a
    /// firmware's (`system`, `device`, `uefi-driver`, `unknown`).
    Type,
    /// A memory module's speed, in megatransfers a second.
    Speed,
    /// Who made it, as its own string says.
    Manufacturer,
    /// A memory module's part number.
    Part,
    /// A PCI function's device identifier.
    Device,
    /// A PCI function's subsystem vendor.
    SubsystemVendor,
    /// A PCI function's subsystem device.
    SubsystemDevice,
    /// The class code, in hexadecimal.
    Class,
    /// A PCI function's revision.
    Revision,
    /// The kernel's driver bound to it.
    Driver,
    /// A USB device's release, `bcdDevice`.
    Release,
    /// Whether a USB device sits in a port a person reaches, as the
    /// platform's firmware describes the port: `removable`, `fixed` or
    /// `unknown`.
    Removable,
    /// A disk's firmware revision.
    Firmware,
    /// A battery's chemistry.
    Technology,
    /// A battery's capacity as designed, in microwatt-hours.
    DesignEnergy,
    /// A battery's capacity as designed, in microampere-hours, where it
    /// says no energy.
    DesignCharge,
    /// The SHA-256 of a variable's data, in hexadecimal.
    Sha256,
    /// How many signatures a database holds.
    Entries,
    /// How many of them are certificates.
    Certificates,
    /// The generations of Microsoft's authorities among them, in order,
    /// a comma between: `2011,2023` -- trusted where the database is `PK`,
    /// `KEK` or `db`, and revoked where it is `dbx`.
    Microsoft,
    /// The lowest version a firmware accepts.
    LowestVersion,
    /// The version of the last update attempted.
    LastAttemptVersion,
    /// The status of the last update attempted, the UEFI's code (23.4.1:
    /// 0 a success).
    LastAttemptStatus,
    /// A setting's current value.
    Value,
    /// Where a part could not be read: the path, under the root, of the
    /// file that failed. A part so marked has the fields it had before
    /// where the program keeps them ([`Parts::keeping`]), and is never
    /// reported removed or changed ([`changes`]); under an empty key, every
    /// part of its kind is so marked.
    Unread,
}

impl Field {
    /// The word a record writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Vendor => "vendor",
            Self::Product => "product",
            Self::Version => "version",
            Self::Family => "family",
            Self::Sku => "sku",
            Self::Serial => "serial",
            Self::Uuid => "uuid",
            Self::BoardVendor => "board-vendor",
            Self::BoardProduct => "board-product",
            Self::BoardVersion => "board-version",
            Self::BoardSerial => "board-serial",
            Self::BoardAssetTag => "board-asset-tag",
            Self::ChassisVendor => "chassis-vendor",
            Self::ChassisType => "chassis-type",
            Self::ChassisVersion => "chassis-version",
            Self::ChassisSerial => "chassis-serial",
            Self::ChassisAssetTag => "chassis-asset-tag",
            Self::BiosVendor => "bios-vendor",
            Self::BiosVersion => "bios-version",
            Self::BiosDate => "bios-date",
            Self::BiosRelease => "bios-release",
            Self::ControllerRelease => "controller-release",
            Self::SecureBoot => "secure-boot",
            Self::Brand => "brand",
            Self::Model => "model",
            Self::Stepping => "stepping",
            Self::Microcode => "microcode",
            Self::Locator => "locator",
            Self::Bank => "bank",
            Self::Bytes => "bytes",
            Self::Type => "type",
            Self::Speed => "speed",
            Self::Manufacturer => "manufacturer",
            Self::Part => "part",
            Self::Device => "device",
            Self::SubsystemVendor => "subsystem-vendor",
            Self::SubsystemDevice => "subsystem-device",
            Self::Class => "class",
            Self::Revision => "revision",
            Self::Driver => "driver",
            Self::Release => "release",
            Self::Removable => "removable",
            Self::Firmware => "firmware",
            Self::Technology => "technology",
            Self::DesignEnergy => "design-energy",
            Self::DesignCharge => "design-charge",
            Self::Sha256 => "sha256",
            Self::Entries => "entries",
            Self::Certificates => "certificates",
            Self::Microsoft => "microsoft",
            Self::LowestVersion => "lowest-version",
            Self::LastAttemptVersion => "last-attempt-version",
            Self::LastAttemptStatus => "last-attempt-status",
            Self::Value => "value",
            Self::Unread => "unread",
        }
    }

    /// Whether it says which unit of a kind this is, rather than what the
    /// unit is like: what a change names besides what changed, so that a
    /// part replaced by one of the same model is told apart (Q-594: every
    /// change with its serial numbers).
    #[must_use]
    pub fn identifies(self) -> bool {
        matches!(
            self,
            Self::Serial | Self::Uuid | Self::BoardSerial | Self::ChassisSerial
        )
    }
}

impl std::fmt::Display for Field {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.word())
    }
}

/// The key of the one part of [`Kind::System`] a machine has.
pub const SYSTEM: &str = "system";

/// The longest a key or a value is written: a page, as for a name of
/// [`crate::inventory`]'s.
pub const LONGEST: usize = 4096;

/// The longest record read: a machine with a thousand parts of ten fields
/// each well inside it.
pub const LARGEST: usize = 4 << 20;

/// The parts of a machine.
///
/// Its invariant: every key and value is written as
/// [`crate::inventory::escaped`] writes it, and no longer than
/// [`LONGEST`]; the one part of [`Kind::System`] is under [`SYSTEM`]; each
/// part has a value for at least one field, one slot for each of
/// [`Kind::fields`]. [`Parts::of`] and [`read`] make one, and
/// nothing else does.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Parts {
    parts: BTreeMap<(Kind, String), Vec<Option<String>>>,
}

/// One part, as a record's lines say it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Part<'a> {
    /// Its kind.
    pub kind: Kind,
    /// Its key, unique within its kind on the machine, written as a record
    /// writes it.
    pub key: &'a str,
    /// The fields it has, in its kind's order, each value written as a
    /// record writes it.
    pub fields: Vec<(Field, &'a str)>,
}

impl<'a> Part<'a> {
    /// The value of `field`, where the part has it.
    #[must_use]
    pub fn value(&self, field: Field) -> Option<&'a str> {
        self.fields
            .iter()
            .find(|(has, _)| *has == field)
            .map(|(_, value)| *value)
    }
}

/// As a person reads it: the kind and the key, then each field and its
/// value, the bytes the record escapes said as the record says them.
impl std::fmt::Display for Part<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} {}", self.kind, self.key)?;
        for (at, (field, value)) in self.fields.iter().enumerate() {
            let between = if at == 0 { ": " } else { ", " };
            write!(formatter, "{between}{field} {value}")?;
        }
        Ok(())
    }
}

atomos_error::error! {
    /// Why a part could not be taken into the record: its key or a value is
    /// longer than [`LONGEST`] once written.
    #[error("a {kind}'s key or value is longer than a record writes one")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Oversized {
        /// The kind of the part.
        pub kind: Kind,
    }
}

impl Parts {
    /// Takes in a part of `kind` under `key`, its fields' values as bytes,
    /// in any order, an empty value as none; nothing where it has no value
    /// at all. Each key is the collector's once.
    pub(crate) fn insert(
        &mut self,
        kind: Kind,
        key: &[u8],
        values: impl IntoIterator<Item = (Field, Option<Vec<u8>>)>,
    ) -> Result<(), Oversized> {
        let written = |bytes: &[u8]| {
            use std::os::unix::ffi::OsStrExt as _;
            let text = escaped(std::ffi::OsStr::from_bytes(bytes));
            (text.len() <= LONGEST)
                .then_some(text)
                .ok_or(Oversized { kind })
        };
        let key = written(key)?;
        let mut slots: Vec<Option<String>> = vec![None; kind.fields().len()];
        for (field, value) in values {
            let Some(value) = value.filter(|value| !value.is_empty()) else {
                continue;
            };
            if let Some(at) = kind.fields().iter().position(|has| *has == field) {
                slots[at] = Some(written(&value)?);
            }
        }
        if key.is_empty() || slots.iter().all(Option::is_none) {
            return Ok(());
        }
        self.parts.insert((kind, key), slots);
        Ok(())
    }

    /// Every part, in the record's order.
    pub fn iter(&self) -> impl Iterator<Item = Part<'_>> {
        self.parts.iter().map(|((kind, key), slots)| Part {
            kind: *kind,
            key,
            fields: kind
                .fields()
                .iter()
                .zip(slots)
                .filter_map(|(field, value)| value.as_deref().map(|value| (*field, value)))
                .collect(),
        })
    }

    /// The part of `kind` under `key`, where the machine has it.
    #[must_use]
    pub fn part(&self, kind: Kind, key: &str) -> Option<Part<'_>> {
        self.parts
            .get_key_value(&(kind, key.to_owned()))
            .map(|((kind, key), slots)| Part {
                kind: *kind,
                key,
                fields: kind
                    .fields()
                    .iter()
                    .zip(slots)
                    .filter_map(|(field, value)| value.as_deref().map(|value| (*field, value)))
                    .collect(),
            })
    }

    /// Its lines, the one way each is written: what [`read`] reads.
    #[must_use]
    pub fn lines(&self) -> String {
        use std::fmt::Write as _;
        let mut text = String::new();
        for part in self.iter() {
            for (field, value) in &part.fields {
                let _ = writeln!(text, "{} {} {field} {value}", part.kind, part.key);
            }
        }
        text
    }

    /// Marks the part of `kind` under `key` -- every part of the kind,
    /// where there is none, or the key is longer than a record writes one
    /// -- unread at `path`, written as a record writes it: the key it is
    /// marked under, none for the whole kind.
    pub(crate) fn unread(&mut self, kind: Kind, key: Option<&[u8]>, path: &[u8]) -> Option<String> {
        use std::os::unix::ffi::OsStrExt as _;
        let written = |bytes: &[u8]| {
            let text = escaped(std::ffi::OsStr::from_bytes(bytes));
            (text.len() <= LONGEST).then_some(text)
        };
        let key = key.and_then(written);
        let slots = self
            .parts
            .entry((kind, key.clone().unwrap_or_default()))
            .or_insert_with(|| vec![None; kind.fields().len()]);
        let last = slots.len() - 1;
        // A path longer than a page said by its end, the file's own name
        // at its end; an empty one as the root's.
        let tail = &path[path.len().saturating_sub(LONGEST / 4)..];
        slots[last] = written(path)
            .or_else(|| written(tail))
            .filter(|written| !written.is_empty())
            .or_else(|| Some(".".to_owned()));
        key
    }

    /// These parts, each part marked unread with the fields `last` had of
    /// it -- every part of a kind marked unread as a whole among them --
    /// so that a part read before and not now stays as it was, marked
    /// (the owner, 2026-12-23: detect and warn).
    #[must_use]
    pub fn keeping(mut self, last: &Self) -> Self {
        let whole: Vec<Kind> = self
            .parts
            .keys()
            .filter(|(_, key)| key.is_empty())
            .map(|(kind, _)| *kind)
            .collect();
        for ((kind, key), was) in &last.parts {
            let unread = kind.fields().len() - 1;
            let kept: Vec<Option<String>> = was[..unread].to_vec();
            if key.is_empty() || kept.iter().all(Option::is_none) {
                continue;
            }
            match self.parts.get_mut(&(*kind, key.clone())) {
                Some(now) if now[unread].is_some() => now[..unread].clone_from_slice(&kept),
                None if whole.contains(kind) => {
                    let mut slots = kept;
                    slots.push(None);
                    self.parts.insert((*kind, key.clone()), slots);
                }
                _ => {}
            }
        }
        self
    }

    /// Whether the part of `kind` under `key` is marked unread, by itself
    /// or with its whole kind.
    fn unread_at(&self, kind: Kind, key: &str) -> bool {
        let marked = |key: &str| {
            self.part(kind, key)
                .is_some_and(|part| part.value(Field::Unread).is_some())
        };
        marked(key) || marked("")
    }
}

atomos_error::error! {
    /// Why a record of parts does not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A line that is not the one expected there.
        #[error("line {line} of the hardware's parts is not {expected}")]
        Line {
            /// Its number, from one.
            line: usize,
            /// What was expected there.
            expected: &'static str,
        },
    }
}

/// The parts `text` records, each line in its one way of being written and
/// its place in the one order.
///
/// # Errors
///
/// [`Error::Line`] for the first line that is not a part's field after the
/// one before it, or a record longer than [`LARGEST`].
pub fn read(text: &str) -> Result<Parts, Error> {
    const EXPECTED: &str = "`<kind> <key> <field> <value>`, a field of its kind, each word in \
                            its one way of being written, after the line before it in the \
                            record's order";
    let refused = |line| Error::Line {
        line,
        expected: EXPECTED,
    };
    if text.len() > LARGEST {
        return Err(Error::Line {
            line: 1,
            expected: "within the bound of a record",
        });
    }
    let mut parts = Parts::default();
    let mut last: Option<(Kind, &str, usize)> = None;
    for (line, whole) in (1..).zip(text.split_inclusive('\n')) {
        let whole = whole.strip_suffix('\n').ok_or(refused(line))?;
        let mut words = whole.split(' ');
        let (Some(kind), Some(key), Some(field), Some(value), None) = (
            words.next(),
            words.next(),
            words.next(),
            words.next(),
            words.next(),
        ) else {
            return Err(refused(line));
        };
        let kind = Kind::ALL
            .into_iter()
            .find(|known| known.word() == kind)
            .ok_or(refused(line))?;
        let at = kind
            .fields()
            .iter()
            .position(|known| known.word() == field)
            .ok_or(refused(line))?;
        let sole = kind != Kind::System || key == SYSTEM;
        // An empty key marks a whole kind unread, and says nothing else.
        let whole = key.is_empty() && kind != Kind::System && field == Field::Unread.word();
        if !sole || !(whole || canonical(key)) || !canonical(value) {
            return Err(refused(line));
        }
        let after = last.is_none_or(|(was_kind, was_key, was_at)| {
            (was_kind, was_key) < (kind, key) || ((was_kind, was_key) == (kind, key) && was_at < at)
        });
        if !after {
            return Err(refused(line));
        }
        last = Some((kind, key, at));
        parts
            .parts
            .entry((kind, key.to_owned()))
            .or_insert_with(|| vec![None; kind.fields().len()])[at] = Some(value.to_owned());
    }
    Ok(parts)
}

/// Whether `text` is a key or a value as a record writes one: a name as
/// [`escaped`] writes it, no longer than [`LONGEST`] -- each escape one
/// [`escaped`] writes, so that the bytes it stands for are written one way.
fn canonical(text: &str) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    text.len() <= LONGEST
        && named(text)
        && escaped(std::ffi::OsStr::from_bytes(&unescaped(text))) == text
}

/// What changed of a machine's parts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change<'a> {
    /// A part the machine did not have before, with all it says.
    Added(Part<'a>),
    /// A part the machine no longer has, with all it said.
    Removed(Part<'a>),
    /// A field of a part the machine has before and after: what it was,
    /// what it is, and the part as it is now -- whose serial says which
    /// one it is.
    Changed {
        /// The part, as it is now.
        part: Part<'a>,
        /// The field.
        field: Field,
        /// Its value before, none where it had none.
        before: Option<&'a str>,
        /// Its value now, none where it has none.
        after: Option<&'a str>,
    },
}

/// As a person reads it, a line: what changed, and how to tell which part
/// it is.
impl std::fmt::Display for Change<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Added(part) => write!(formatter, "added {part}"),
            Self::Removed(part) => write!(formatter, "removed {part}"),
            Self::Changed {
                part,
                field,
                before,
                after,
            } => {
                let mut identifying = part
                    .fields
                    .iter()
                    .filter(|(identifies, _)| identifies.identifies() && identifies != field);
                write!(
                    formatter,
                    "changed {} {}: {field} {} to {}",
                    part.kind,
                    part.key,
                    before.unwrap_or("(none)"),
                    after.unwrap_or("(none)")
                )
                .and_then(|()| {
                    identifying
                        .try_for_each(|(field, value)| write!(formatter, ", {field} {value}"))
                })
            }
        }
    }
}

/// What changed from `before` to `after`: each part removed, in the
/// record's order, then each part added and each field that differs of a
/// part both have, in the record's order. Nothing where they are the same,
/// and nothing of a part `after` marks unread: a part that could not be
/// read is not gone, and was read as it was (the owner, 2026-12-23).
#[must_use]
pub fn changes<'a>(before: &'a Parts, after: &'a Parts) -> Vec<Change<'a>> {
    // A part marked unread says nothing of itself; one that was says what
    // it was, where it was read before.
    let read = |part: &Part<'_>| part.fields.iter().any(|(field, _)| *field != Field::Unread);
    let mut changes = Vec::new();
    for part in before.iter().filter(read) {
        if !after
            .part(part.kind, part.key)
            .is_some_and(|now| read(&now))
            && !after.unread_at(part.kind, part.key)
        {
            changes.push(Change::Removed(part));
        }
    }
    for part in after.iter().filter(read) {
        if after.unread_at(part.kind, part.key) {
            continue;
        }
        let Some(was) = before.part(part.kind, part.key).filter(read) else {
            changes.push(Change::Added(part));
            continue;
        };
        for field in part
            .kind
            .fields()
            .iter()
            .filter(|field| **field != Field::Unread)
        {
            let (then, now) = (was.value(*field), part.value(*field));
            if then != now {
                changes.push(Change::Changed {
                    part: part.clone(),
                    field: *field,
                    before: then,
                    after: now,
                });
            }
        }
    }
    changes
}

#[cfg(test)]
pub(crate) mod tests {
    use proptest::prelude::*;

    use super::{Change, Error, Field, Kind, LARGEST, LONGEST, Part, Parts, changes, read};

    /// Parts of every kind, each with a key and its fields' values as
    /// bytes: what a generated machine is made of.
    pub(crate) fn generated() -> impl Strategy<Value = Parts> {
        let part = (
            0..Kind::ALL.len(),
            proptest::collection::vec(any::<u8>(), 1..12),
            proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..20), 1..24),
        );
        proptest::collection::vec(part, 0..24).prop_map(|parts| {
            let mut machine = Parts::default();
            for (kind, key, values) in parts {
                let kind = Kind::ALL[kind];
                let key = if kind == Kind::System {
                    super::SYSTEM.as_bytes().to_vec()
                } else {
                    key
                };
                // A reading marks a part unread; a generated machine was
                // read whole.
                let fields = kind
                    .fields()
                    .iter()
                    .copied()
                    .filter(|field| *field != Field::Unread)
                    .zip(values.into_iter().map(Some));
                machine.insert(kind, &key, fields).expect("short");
            }
            machine
        })
    }

    /// A laptop's parts, a few of each kind.
    pub(crate) fn laptop() -> Parts {
        let mut parts = Parts::default();
        let mut put = |kind, key: &str, fields: &[(Field, &str)]| {
            parts
                .insert(
                    kind,
                    key.as_bytes(),
                    fields
                        .iter()
                        .map(|(field, value)| (*field, Some(value.as_bytes().to_vec()))),
                )
                .expect("short");
        };
        put(
            Kind::System,
            "system",
            &[
                (Field::Vendor, "LENOVO"),
                (Field::Product, "21HM0042GE"),
                (Field::Serial, "PF4ABCDE"),
                (Field::BiosVersion, "N3XET59W (1.34 )"),
                (Field::SecureBoot, "on"),
            ],
        );
        put(
            Kind::Disk,
            "S64PNX0T123456/1",
            &[
                (Field::Model, "SAMSUNG MZVL21T0HCLR-00BL7"),
                (Field::Serial, "S64PNX0T123456"),
                (Field::Firmware, "SL2QGXA7"),
                (Field::Bytes, "1024209543168"),
            ],
        );
        put(
            Kind::Pci,
            "0000:00:02.0",
            &[
                (Field::Vendor, "8086"),
                (Field::Device, "a7a0"),
                (Field::Driver, "i915"),
            ],
        );
        parts
    }

    /// Requirement: M17.3 -- the record is written one way and read back
    /// as it was. Technique: worked example, and every way a value is
    /// written (spaces, bytes beyond ASCII, a backslash). Oracle: the
    /// record's grammar in the module's documentation.
    #[test]
    fn parts_are_written_a_line_a_value_and_read_back() {
        let parts = laptop();
        let lines = parts.lines();
        assert_eq!(
            lines,
            "system system vendor LENOVO\n\
             system system product 21HM0042GE\n\
             system system serial PF4ABCDE\n\
             system system bios-version N3XET59W\\x20(1.34\\x20)\n\
             system system secure-boot on\n\
             pci 0000:00:02.0 vendor 8086\n\
             pci 0000:00:02.0 device a7a0\n\
             pci 0000:00:02.0 driver i915\n\
             disk S64PNX0T123456/1 model SAMSUNG\\x20MZVL21T0HCLR-00BL7\n\
             disk S64PNX0T123456/1 serial S64PNX0T123456\n\
             disk S64PNX0T123456/1 firmware SL2QGXA7\n\
             disk S64PNX0T123456/1 bytes 1024209543168\n"
        );
        assert_eq!(read(&lines), Ok(parts));
        assert_eq!(read(""), Ok(Parts::default()));
        let mut odd = Parts::default();
        odd.insert(
            Kind::Setting,
            b"thinklmi/Boot Order",
            [(Field::Value, Some(b"\\\xc3\xa4".to_vec()))],
        )
        .expect("short");
        assert_eq!(
            odd.lines(),
            "setting thinklmi/Boot\\x20Order value \\x5c\\xc3\\xa4\n"
        );
        assert_eq!(read(&odd.lines()), Ok(odd));
    }

    /// Requirement: §7 -- a line out of the record's one way is refused at
    /// its line. Technique: equivalence classes of every way a line can be
    /// wrong, each in a record otherwise good. Oracle: the grammar.
    #[test]
    fn a_line_out_of_the_record_s_one_way_is_refused_where_it_stands() {
        let good = laptop().lines();
        let refused = |text: &str| match read(text) {
            Err(Error::Line { line, .. }) => line,
            Ok(parts) => panic!("{text:?} read as {parts:?}"),
        };
        for (wrong, line) in [
            ("system system vendor LENOVO", 1),
            ("system system vendor\n", 1),
            ("system system vendor LENOVO extra\n", 1),
            ("machine system vendor LENOVO\n", 1),
            ("pci 0000:00:02.0 serial X\n", 1),
            ("system system vendor LEN OVO\n", 1),
            ("system system vendor \\x41\n", 1),
            ("system system vendor \\x4\n", 1),
            ("system system vendor \u{e4}\n", 1),
            ("system  vendor x\n", 1),
            ("system system vendor \n", 1),
            ("system machine vendor x\n", 1),
        ] {
            assert_eq!(refused(wrong), line, "{wrong:?}");
        }
        // Out of order: a field before the one before it, a line twice, a
        // kind before the one before it.
        let lines: Vec<&str> = good.lines().collect();
        for (first, second) in [(1, 0), (0, 0), (5, 0), (8, 5)] {
            let swapped = format!("{}\n{}\n", lines[first], lines[second]);
            assert_eq!(refused(&swapped), 2, "{swapped:?}");
        }
        assert_eq!(refused(&format!("{}\n", "x".repeat(LARGEST))), 1);
        let long = format!("setting a value {}\n", "x".repeat(LONGEST + 1));
        assert_eq!(refused(&long), 1);
        assert_eq!(
            Error::Line {
                line: 2,
                expected: "it"
            }
            .to_string(),
            "line 2 of the hardware's parts is not it"
        );
    }

    /// Requirement: M17.3 -- only what a part has is recorded. Technique:
    /// boundary values: an empty value, a part with no value, a key or a
    /// value at and past the bound. Oracle: the module's documentation (an
    /// empty value is no value) and [`LONGEST`].
    #[test]
    fn a_part_has_what_it_says_and_nothing_longer_than_a_page() {
        let mut parts = Parts::default();
        parts
            .insert(Kind::Tpm, b"tpm0", [(Field::Version, Some(Vec::new()))])
            .expect("short");
        parts
            .insert(Kind::Tpm, b"tpm1", [(Field::Version, None)])
            .expect("short");
        parts
            .insert(Kind::Tpm, b"", [(Field::Version, Some(b"2".to_vec()))])
            .expect("short");
        // A field its kind does not have is not taken.
        parts
            .insert(Kind::Tpm, b"tpm2", [(Field::Serial, Some(b"x".to_vec()))])
            .expect("short");
        assert_eq!(parts, Parts::default());
        let page = vec![b'x'; LONGEST];
        parts
            .insert(Kind::Setting, &page, [(Field::Value, Some(page.clone()))])
            .expect("a page");
        assert_eq!(read(&parts.lines()), Ok(parts.clone()));
        let past = vec![b' '; LONGEST / 4 + 1];
        let error = parts
            .insert(Kind::Setting, b"a", [(Field::Value, Some(past))])
            .expect_err("longer");
        assert_eq!(
            error.to_string(),
            "a setting's key or value is longer than a record writes one"
        );
        assert!(parts.insert(Kind::Setting, &vec![0; LONGEST], []).is_err());
    }

    /// Requirement: M17.3 -- each kind's fields are written in one order
    /// and named one way. Technique: exhaustive over the kinds. Oracle:
    /// the invariant [`read`] relies on: no field twice in a kind, every
    /// word distinct and of lowercase letters and hyphens.
    #[test]
    fn every_kind_lists_its_fields_once_each_by_a_word_of_its_own() {
        let mut words = std::collections::BTreeSet::new();
        for kind in Kind::ALL {
            let fields = kind.fields();
            let distinct: std::collections::BTreeSet<_> = fields.iter().collect();
            assert_eq!(distinct.len(), fields.len(), "{kind}");
            for field in fields {
                words.insert(field.word());
                assert!(
                    field.word().bytes().all(|byte| byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || byte == b'-'),
                    "{field}"
                );
            }
            assert_eq!(kind.to_string(), kind.word());
        }
        let kinds: std::collections::BTreeSet<_> =
            Kind::ALL.iter().map(|kind| kind.word()).collect();
        assert_eq!(kinds.len(), Kind::ALL.len());
        let mut sorted = Kind::ALL;
        sorted.sort();
        assert_eq!(sorted, Kind::ALL);
        assert!(words.contains("serial") && words.len() > 50);
    }

    /// Requirement: Q-594 -- every change is reported with the serial of
    /// the part it is of. Technique: state transitions of one part: added,
    /// removed, a field changed, gained and lost. Oracle: the owner's
    /// decision (every change with its serial numbers).
    #[test]
    fn a_change_is_said_with_the_serials_of_its_part() {
        let before = laptop();
        let mut after = laptop();
        // The disk replaced by one of its model: another serial, so another
        // key, as [`Parts::of`] keys a disk.
        after
            .parts
            .remove(&(Kind::Disk, "S64PNX0T123456/1".to_owned()));
        after
            .insert(
                Kind::Disk,
                b"S64PNX0T999999/1",
                [
                    (Field::Model, Some(b"SAMSUNG MZVL21T0HCLR-00BL7".to_vec())),
                    (Field::Serial, Some(b"S64PNX0T999999".to_vec())),
                    (Field::Bytes, Some(b"1024209543168".to_vec())),
                ],
            )
            .expect("short");
        after
            .insert(
                Kind::Battery,
                b"BAT0",
                [(Field::Serial, Some(b"1234".to_vec()))],
            )
            .expect("short");
        // The firmware updated: a field of a part both have, said with the
        // part's serial.
        after
            .insert(
                Kind::System,
                b"system",
                [
                    (Field::Vendor, Some(b"LENOVO".to_vec())),
                    (Field::Product, Some(b"21HM0042GE".to_vec())),
                    (Field::Serial, Some(b"PF4ABCDE".to_vec())),
                    (Field::BiosVersion, Some(b"N3XET60W (1.35 )".to_vec())),
                    (Field::SecureBoot, Some(b"on".to_vec())),
                ],
            )
            .expect("short");
        after.parts.remove(&(Kind::Pci, "0000:00:02.0".to_owned()));
        let said: Vec<String> = changes(&before, &after)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            said,
            [
                "removed pci 0000:00:02.0: vendor 8086, device a7a0, driver i915",
                "removed disk S64PNX0T123456/1: model SAMSUNG\\x20MZVL21T0HCLR-00BL7, serial \
                 S64PNX0T123456, firmware SL2QGXA7, bytes 1024209543168",
                "changed system system: bios-version N3XET59W\\x20(1.34\\x20) to \
                 N3XET60W\\x20(1.35\\x20), serial PF4ABCDE",
                "added disk S64PNX0T999999/1: model SAMSUNG\\x20MZVL21T0HCLR-00BL7, serial \
                 S64PNX0T999999, bytes 1024209543168",
                "added battery BAT0: serial 1234",
            ]
        );
        assert_eq!(changes(&before, &before), []);
    }

    /// Requirement: decision 5(b) of the review (the owner, 2026-12-23:
    /// detect and warn) -- a part marked unread, by itself or with its
    /// kind, is never reported removed or changed, a part first seen unread
    /// is not reported added, and the program keeps what it had of it.
    /// Technique: state transitions: read, unread, unread as a kind, kept,
    /// read again. Oracle: the decision's words.
    #[test]
    fn an_unread_part_is_neither_gone_nor_changed_and_keeps_what_it_had() {
        let before = laptop();
        let mut after = laptop();
        after.parts.remove(&(Kind::Pci, "0000:00:02.0".to_owned()));
        assert_eq!(
            after.unread(
                Kind::Pci,
                Some(b"0000:00:02.0"),
                b"sys/bus/pci/devices/0000:00:02.0/vendor"
            ),
            Some("0000:00:02.0".to_owned())
        );
        after
            .parts
            .remove(&(Kind::Disk, "S64PNX0T123456/1".to_owned()));
        assert_eq!(after.unread(Kind::Disk, None, b"sys/block"), None);
        assert_eq!(
            after.unread(
                Kind::Battery,
                Some(b"BAT0"),
                b"sys/class/power_supply/BAT0/x"
            ),
            Some("BAT0".to_owned())
        );
        assert_eq!(changes(&before, &after), []);
        let lines = after.lines();
        assert!(
            lines.contains("pci 0000:00:02.0 unread sys/bus/pci/devices/0000:00:02.0/vendor\n")
                && lines.contains("disk  unread sys/block\n"),
            "{lines}"
        );
        assert_eq!(read(&lines), Ok(after.clone()));
        // Kept from a record of marks alone: nothing to fill in.
        assert_eq!(after.clone().keeping(&after), after);
        let kept = after.keeping(&before);
        assert_eq!(changes(&before, &kept), []);
        let read_lines: String = kept
            .lines()
            .split_inclusive('\n')
            .filter(|line| line.split(' ').nth(2) != Some("unread"))
            .collect();
        assert_eq!(read_lines, before.lines());
        // Read again, whole: the marks go, and nothing changed.
        assert_eq!(changes(&kept, &before), []);
        // A key longer than a record writes marks the whole kind.
        let mut long = Parts::default();
        assert_eq!(long.unread(Kind::Usb, Some(&[b'x'; 5000]), b"p"), None);
        assert!(long.lines().starts_with("usb  unread p\n"));
        // A path longer than a page is said by its end, an empty one as
        // the root: a record its reader reads either way.
        let mut odd = Parts::default();
        let deep = [b"a/".repeat(3000), b"file".to_vec()].concat();
        odd.unread(Kind::Tpm, Some(b"tpm0"), &deep);
        odd.unread(Kind::Tpm, Some(b"tpm1"), b"");
        let tpm = |key| {
            odd.part(Kind::Tpm, key)
                .and_then(|part| part.value(Field::Unread))
                .map(str::len)
        };
        assert_eq!(tpm("tpm0"), Some(LONGEST / 4));
        assert_eq!(tpm("tpm1"), Some(1));
        assert_eq!(read(&odd.lines()), Ok(odd.clone()));
        // An empty key is a whole kind's mark, and nothing else.
        assert!(read("pci  vendor 8086\n").is_err());
        assert!(read("system  unread p\n").is_err());
    }

    /// The fuzz target's seeds are read, each by the reader its first byte
    /// chooses, so that its runs start from what a machine says.
    ///
    /// Requirement: §7 -- every parser's target starts from valid inputs.
    /// Technique: one seed a reader. Oracle: what each seed was written to
    /// say.
    #[test]
    fn the_fuzzer_s_seeds_are_read_by_the_reader_each_chooses() {
        let seed = |name: &str| {
            let bytes = std::fs::read(format!(
                "{}/../../fuzz/corpus/read_hardware_parts/{name}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .expect("a seed");
            bytes[1..].to_vec()
        };
        let text = |name: &str| String::from_utf8(seed(name)).expect("UTF-8");
        let record = text("record.bin");
        let parts = read(&record).expect("the record");
        assert_eq!(parts.lines(), record);
        assert_eq!(parts.iter().count(), 11);
        let device = crate::smbios::read(&seed("memory-device.bin")).expect("a memory device");
        assert_eq!(device.serial, b"4A2B9C01");
        let lists = seed("signature-lists.bin");
        assert_eq!(
            crate::signatures::read(&lists).map(|read| read.len()),
            Ok(2)
        );
        assert_eq!(crate::sysfs::pci_word(&text("pci-word.bin")), Some(0x8086));
        assert_eq!(crate::sysfs::pci_byte(&text("pci-byte.bin")), Some(4));
        assert_eq!(crate::sysfs::usb_word(&text("usb-word.bin")), Some(0x06cb));
        assert_eq!(
            crate::sysfs::microcode(&text("microcode.bin")),
            Some(0x4129)
        );
        assert!(crate::sysfs::guid(&text("guid.bin")).is_some());
        assert_eq!(
            crate::sysfs::unit_serial(&seed("unit-serial.bin")),
            Some(&b"WD-01"[..])
        );
    }

    /// The lines of `parts`, each as a value of one field of one part.
    fn facts(parts: &Parts) -> std::collections::BTreeSet<(Kind, String, Field, String)> {
        parts
            .iter()
            .flat_map(|Part { kind, key, fields }| {
                fields
                    .into_iter()
                    .map(move |(field, value)| (kind, key.to_owned(), field, value.to_owned()))
            })
            .collect()
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Requirement: M17.3 -- a record is read back as it was written,
        /// and written back as it was read. Technique: property, over
        /// generated machines. Oracle: identity both ways.
        #[test]
        fn a_record_reads_back_to_its_parts_and_writes_back_to_its_text(parts in generated()) {
            let lines = parts.lines();
            let read_back = read(&lines);
            prop_assert_eq!(read_back.as_ref(), Ok(&parts));
            prop_assert_eq!(read_back.map(|parts| parts.lines()), Ok(lines));
        }

        /// Requirement: Q-594 -- the changes are exactly the difference of
        /// two records, nothing reported that did not change and nothing
        /// changed left out. Technique: metamorphic property: the facts
        /// before, less what the changes took away, with what they brought,
        /// are the facts after; and the changes the other way round mirror
        /// them. Oracle: set difference.
        #[test]
        fn the_changes_take_one_record_to_the_other(before in generated(), after in generated()) {
            let mut facts_now = facts(&before);
            let found = changes(&before, &after);
            for change in &found {
                match change {
                    Change::Removed(part) => {
                        for (field, value) in &part.fields {
                            prop_assert!(facts_now.remove(&(part.kind, part.key.to_owned(), *field, (*value).to_owned())));
                        }
                    }
                    Change::Added(part) => {
                        for (field, value) in &part.fields {
                            prop_assert!(facts_now.insert((part.kind, part.key.to_owned(), *field, (*value).to_owned())));
                        }
                    }
                    Change::Changed { part, field, before: then, after: now } => {
                        prop_assert_ne!(then, now);
                        if let Some(then) = then {
                            prop_assert!(facts_now.remove(&(part.kind, part.key.to_owned(), *field, (*then).to_owned())));
                        }
                        if let Some(now) = now {
                            prop_assert!(facts_now.insert((part.kind, part.key.to_owned(), *field, (*now).to_owned())));
                        }
                    }
                }
            }
            prop_assert_eq!(facts_now, facts(&after));
            let back = changes(&after, &before);
            prop_assert_eq!(back.len(), found.len());
            prop_assert_eq!(
                back.iter().filter(|change| matches!(change, Change::Added(_))).count(),
                found.iter().filter(|change| matches!(change, Change::Removed(_))).count()
            );
            prop_assert!(changes(&after, &after).is_empty());
        }
    }
}
