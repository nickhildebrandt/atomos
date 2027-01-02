// SPDX-License-Identifier: Apache-2.0

//! Each kind of part read from the kernel's files under a root, as the
//! table of [`super`] says where and why.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use atomos_uefi_variables::{Variable, Variables};

use super::{Field, Kind, LARGEST, Parts, SYSTEM};
use crate::cpuid::Identity;
use crate::inventory::{
    BLOCKS, TPMS, Unread, bytes, entries, escaped, malformed, parsed, said, text, trimmed,
    unescaped,
};
use crate::smbios::{self, Size};
use crate::sysfs;

/// The files of `sys/class/dmi/id` a system's fields are read from.
const SYSTEM_FILES: [(&str, Field); 22] = [
    ("sys_vendor", Field::Vendor),
    ("product_name", Field::Product),
    ("product_version", Field::Version),
    ("product_family", Field::Family),
    ("product_sku", Field::Sku),
    ("product_serial", Field::Serial),
    ("product_uuid", Field::Uuid),
    ("board_vendor", Field::BoardVendor),
    ("board_name", Field::BoardProduct),
    ("board_version", Field::BoardVersion),
    ("board_serial", Field::BoardSerial),
    ("board_asset_tag", Field::BoardAssetTag),
    ("chassis_vendor", Field::ChassisVendor),
    ("chassis_type", Field::ChassisType),
    ("chassis_version", Field::ChassisVersion),
    ("chassis_serial", Field::ChassisSerial),
    ("chassis_asset_tag", Field::ChassisAssetTag),
    ("bios_vendor", Field::BiosVendor),
    ("bios_version", Field::BiosVersion),
    ("bios_date", Field::BiosDate),
    ("bios_release", Field::BiosRelease),
    ("ec_firmware_release", Field::ControllerRelease),
];

/// The Secure Boot signature databases, each its variable: `PK` and `KEK`
/// of the global variables' vendor, `db` and `dbx` of the image security
/// database's (UEFI 2.11, 3.3 and 32.7.1).
const DATABASES: [Variable; 4] = [
    Variable::PLATFORM_KEY,
    Variable::KEY_EXCHANGE_KEYS,
    Variable::SIGNATURES,
    Variable::FORBIDDEN_SIGNATURES,
];

/// A machine's parts as read, and what the reading has to say of them.
#[derive(Debug)]
pub struct Reading {
    /// The parts, a part that could not be read marked so
    /// ([`Field::Unread`]).
    pub parts: Parts,
    /// Each part that could not be read, and each identity two disks say:
    /// what the program warns of (the owner, 2026-12-23: detect and warn).
    pub warnings: Vec<Warning>,
}

/// What a reading warns of.
#[derive(Debug, thiserror::Error)]
pub enum Warning {
    /// A part that could not be read: marked unread, never reported
    /// removed ([`super::changes`]).
    #[error("the {kind} {key} could not be read, and is marked unread")]
    Unread {
        /// Its kind.
        kind: Kind,
        /// Its key, written as a record writes it.
        key: String,
        /// Why.
        #[source]
        source: Unread,
    },
    /// A kind whose parts could not be listed: each of them marked unread
    /// as a whole.
    #[error("no {kind} could be listed, and every {kind} is marked unread")]
    Kind {
        /// The kind.
        kind: Kind,
        /// Why.
        #[source]
        source: Unread,
    },
    /// Disks that say one identity -- two disks given one serial, or two
    /// of a vendor's default: each kept under its identity and its kernel
    /// name, `<identity>@<name>`, neither in the other's place.
    #[error("the disks {} each say they are {identity}", names.join(", "))]
    Repeated {
        /// The identity, written as a record writes it.
        identity: String,
        /// The disks' kernel names.
        names: Vec<String>,
    },
}

impl Parts {
    /// The parts of the machine whose root is `root`, its processor naming
    /// itself `processor` ([`Identity::detected`] on a machine), each
    /// signature database's digest and each certificate's fingerprint
    /// taken with `sha256` -- the one cryptography library's, which this
    /// crate, a leaf, is handed rather than reaches.
    ///
    /// A part a file of which could not be read, or says what its writer
    /// never writes, is marked unread with the file's path, and a kind
    /// whose directory could not be listed as a whole, each with a
    /// [`Warning`]: one odd file leaves the rest of the record standing.
    ///
    /// # Errors
    ///
    /// [`Unread`] for a machine whose record would be longer than
    /// [`LARGEST`]: a record its reader would refuse.
    pub fn of(
        root: &Path,
        processor: &Identity,
        sha256: impl Fn(&[u8]) -> [u8; 32],
    ) -> Result<Reading, Unread> {
        // Every path said under the root as the kernel resolves it, so
        // that what a link leads to is said under the root too.
        let canonical = std::fs::canonicalize(root);
        let root = canonical.as_deref().unwrap_or(root);
        let mut found = Found::default();
        system(root, &mut found);
        databases(root, &sha256, &mut found);
        // Each kind whose parts are listed from a directory: unread as a
        // whole where the directory, or what tells its parts apart, is.
        let listed = [
            (Kind::Processor, processors(root, processor, &mut found)),
            (Kind::Memory, memory(root, &mut found)),
            (Kind::Pci, pci(root, &mut found)),
            (Kind::Usb, usb(root, &mut found)),
            (Kind::Disk, disks(root, &mut found)),
            (Kind::Battery, batteries(root, &mut found)),
            (Kind::Tpm, tpms(root, &mut found)),
            (Kind::Firmware, firmware(root, &mut found)),
            (Kind::Setting, settings(root, &mut found)),
        ];
        for (kind, listed) in listed {
            if let Err(source) = listed {
                found.unread.push((kind, None, source));
            }
        }
        let mut parts = Self::default();
        let mut warnings = found.warnings;
        for Taken {
            at,
            kind,
            key,
            values,
        } in found.taken
        {
            if let Err(source) = parts.insert(kind, &key, values) {
                found
                    .unread
                    .push((kind, Some(key), Unread::Oversized { path: at, source }));
            }
        }
        for (kind, key, source) in found.unread {
            let path = source.path().strip_prefix(root).unwrap_or(source.path());
            let marked = parts.unread(kind, key.as_deref(), path.as_os_str().as_bytes());
            warnings.push(match marked {
                Some(key) => Warning::Unread { kind, key, source },
                None => Warning::Kind { kind, source },
            });
        }
        Ok(Reading {
            parts: recordable(root, parts)?,
            warnings,
        })
    }
}

/// `parts`, where their record is within [`LARGEST`], as [`super::read`]
/// reads one: a machine whose record could not be read back is said.
fn recordable(root: &Path, parts: Parts) -> Result<Parts, Unread> {
    let written = parts.lines().len();
    if written > LARGEST {
        return Err(malformed(
            root,
            &format!("parts whose record is {written} bytes, past the {LARGEST} a record holds"),
        ));
    }
    Ok(parts)
}

/// A part as read, with the place it was read from.
struct Taken {
    at: PathBuf,
    kind: Kind,
    key: Vec<u8>,
    values: Vec<(Field, Option<Vec<u8>>)>,
}

/// What the collectors found: the parts read, each to be taken into the
/// record once every part is read; the parts -- by kind and key, or a
/// whole kind -- that could not be; and what else is to be said.
#[derive(Default)]
struct Found {
    taken: Vec<Taken>,
    unread: Vec<(Kind, Option<Vec<u8>>, Unread)>,
    warnings: Vec<Warning>,
}

impl Found {
    /// The part of `kind` under `key` read at `at` by `read`, or marked
    /// unread where a file of it could not be.
    fn part(
        &mut self,
        at: &Path,
        kind: Kind,
        key: &[u8],
        read: impl FnOnce() -> Result<Vec<(Field, Option<Vec<u8>>)>, Unread>,
    ) {
        match read() {
            Ok(values) => self.taken.push(Taken {
                at: at.to_path_buf(),
                kind,
                key: key.to_vec(),
                values,
            }),
            Err(source) => self.unread.push((kind, Some(key.to_vec()), source)),
        }
    }
}

/// The machine's maker, model, board, chassis and firmware, and Secure
/// Boot's state.
fn system(root: &Path, found: &mut Found) {
    let at = root.join("sys/class/dmi/id");
    found.part(&at, Kind::System, SYSTEM.as_bytes(), || {
        let mut values = Vec::new();
        for (file, field) in SYSTEM_FILES {
            values.push((field, said(&at.join(file))?));
        }
        let state = crate::inventory::secure_boot(root)?;
        values.push((Field::SecureBoot, Some(state.word().into())));
        Ok(values)
    });
}

/// Each processor package with a processor online: the microcode its first
/// one runs, and the processor's name for itself -- CPUID's answer on the
/// processor the reading ran on, which every package is given: a board of
/// several sockets holds one model in each, and each socket's own answer
/// waits for a reader pinned to it (decision 0308).
fn processors(root: &Path, processor: &Identity, found: &mut Found) -> Result<(), Unread> {
    let at = root.join("sys/devices/system/cpu");
    // Each package's first processor by number.
    let mut packages: BTreeMap<u64, PathBuf> = BTreeMap::new();
    let mut numbered: Vec<(u64, OsString)> = entries(&at, true)?
        .into_iter()
        .filter_map(|name| {
            let number = name.to_str()?.strip_prefix("cpu")?;
            let canonical = sysfs::count(&format!("{number}\n"))?;
            Some((canonical, name))
        })
        .collect();
    numbered.sort();
    for (_, name) in numbered {
        let cpu = at.join(name);
        let Some(package) = parsed(&cpu.join("topology/physical_package_id"), sysfs::count)? else {
            continue;
        };
        packages.entry(package).or_insert(cpu);
    }
    for (package, cpu) in packages {
        found.part(
            &cpu,
            Kind::Processor,
            package.to_string().as_bytes(),
            || {
                let microcode = parsed(&cpu.join("microcode/version"), sysfs::microcode)?;
                Ok(vec![
                    (Field::Vendor, Some(processor.vendor.clone())),
                    (Field::Brand, Some(processor.brand.clone())),
                    (Field::Family, Some(processor.family.to_string().into())),
                    (Field::Model, Some(processor.model.to_string().into())),
                    (Field::Stepping, Some(processor.stepping.to_string().into())),
                    (
                        Field::Microcode,
                        microcode.map(|revision| format!("{revision:#x}").into()),
                    ),
                ])
            },
        );
    }
    Ok(())
}

/// Each memory module, as the firmware's Memory Devices describe them: a
/// slot with none in it is no part.
fn memory(root: &Path, found: &mut Found) -> Result<(), Unread> {
    let at = root.join("sys/firmware/dmi/entries");
    // The firmware's tables are the kernel's own; their entries are the
    // module dmi-sysfs's, which a kernel may not have loaded: modules not
    // read, not gone.
    if !at.is_dir() && root.join("sys/firmware/dmi/tables").is_dir() {
        return Err(Unread::File {
            path: at,
            source: std::io::ErrorKind::NotFound.into(),
        });
    }
    for name in entries(&at, true)? {
        if !name.to_str().is_some_and(|name| name.starts_with("17-")) {
            continue;
        }
        let raw_at = at.join(&name).join("raw");
        let device = match bytes(&raw_at) {
            Ok(None) => continue,
            Ok(Some(raw)) => smbios::read(&raw).map_err(|source| Unread::MemoryDevice {
                path: raw_at.clone(),
                source,
            }),
            Err(error) => Err(error),
        };
        if matches!(&device, Ok(device) if matches!(device.size, Size::Empty)) {
            continue;
        }
        found.part(&raw_at, Kind::Memory, name.as_encoded_bytes(), || {
            let device = device?;
            let size = match device.size {
                Size::Bytes(bytes) => Some(bytes.to_string().into()),
                Size::Empty | Size::Unknown => None,
            };
            let kind = smbios::type_word(device.kind).map_or_else(
                || format!("0x{}", atomos_hexadecimal::encode([device.kind])),
                str::to_owned,
            );
            Ok(vec![
                (Field::Locator, trimmed(&device.locator)),
                (Field::Bank, trimmed(&device.bank)),
                (Field::Bytes, size),
                (Field::Type, Some(kind.into())),
                (
                    Field::Speed,
                    device.speed.map(|speed| speed.to_string().into()),
                ),
                (Field::Manufacturer, trimmed(&device.manufacturer)),
                (Field::Serial, trimmed(&device.serial)),
                (Field::Part, trimmed(&device.part)),
            ])
        });
    }
    Ok(())
}

/// Whether the device at `at` is none of the machine's own: gone while it
/// was read, or below -- or itself -- a PCI function or a USB port the
/// kernel marks `removable`, as a Thunderbolt or USB4 dock's bridges, its
/// controllers, the cards and devices on them and an external graphics
/// card all are, the platform's firmware describing the port they are on
/// as one a person reaches ([`crate::transport`] reads a disk alike).
fn plugged(root: &Path, at: &Path) -> Result<bool, Unread> {
    let real = match std::fs::canonicalize(at) {
        Ok(real) => real,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(true),
        Err(source) => {
            return Err(Unread::File {
                path: at.to_path_buf(),
                source,
            });
        }
    };
    let top = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    for above in real
        .ancestors()
        .take_while(|above| above.starts_with(&top) && *above != top)
    {
        if said(&above.join("removable"))?.as_deref() == Some(b"removable") {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Each PCI function of the machine's own ([`plugged`]), by its address,
/// read by the one reader of them ([`crate::pci`]).
fn pci(root: &Path, found: &mut Found) -> Result<(), Unread> {
    let hexadecimal = |read: Result<Option<u16>, Unread>| -> Result<Option<Vec<u8>>, Unread> {
        Ok(read?.map(|value| atomos_hexadecimal::encode(value.to_be_bytes()).into()))
    };
    for function in crate::pci::listed(root)? {
        let plugged = plugged(root, &function.at);
        if matches!(plugged, Ok(true)) {
            continue;
        }
        found.part(
            &function.at,
            Kind::Pci,
            function.address.as_encoded_bytes(),
            || {
                plugged?;
                Ok(vec![
                    (Field::Vendor, hexadecimal(function.vendor())?),
                    (Field::Device, hexadecimal(function.device())?),
                    (
                        Field::SubsystemVendor,
                        hexadecimal(function.subsystem_vendor())?,
                    ),
                    (
                        Field::SubsystemDevice,
                        hexadecimal(function.subsystem_device())?,
                    ),
                    (
                        Field::Class,
                        function.class()?.map(|class| {
                            let [_, high, middle, low] = class.to_be_bytes();
                            atomos_hexadecimal::encode([high, middle, low]).into()
                        }),
                    ),
                    (
                        Field::Revision,
                        function
                            .revision()?
                            .map(|revision| atomos_hexadecimal::encode([revision]).into()),
                    ),
                    (Field::Driver, linked(&function.at.join("driver"))?),
                ])
            },
        );
    }
    Ok(())
}

/// Each USB device of the machine's own ([`plugged`]), by its port path:
/// not an interface of one (a name with a colon), and not a controller's
/// root hub (`usb<n>`).
fn usb(root: &Path, found: &mut Found) -> Result<(), Unread> {
    let at = root.join("sys/bus/usb/devices");
    for name in entries(&at, true)? {
        let bytes = name.as_encoded_bytes();
        if bytes.contains(&b':') || bytes.starts_with(b"usb") {
            continue;
        }
        let device = at.join(&name);
        let plugged = plugged(root, &device);
        if matches!(plugged, Ok(true)) {
            continue;
        }
        let word = |file: &str| -> Result<Option<Vec<u8>>, Unread> {
            Ok(parsed(&device.join(file), sysfs::usb_word)?
                .map(|value| atomos_hexadecimal::encode(value.to_be_bytes()).into()))
        };
        found.part(&device, Kind::Usb, bytes, || {
            plugged?;
            Ok(vec![
                (Field::Vendor, word("idVendor")?),
                (Field::Product, word("idProduct")?),
                (Field::Release, word("bcdDevice")?),
                (
                    Field::Class,
                    parsed(&device.join("bDeviceClass"), sysfs::byte)?
                        .map(|class| atomos_hexadecimal::encode([class]).into()),
                ),
                (Field::Manufacturer, said(&device.join("manufacturer"))?),
                (Field::Model, said(&device.join("product"))?),
                (Field::Serial, said(&device.join("serial"))?),
                (Field::Removable, said(&device.join("removable"))?),
            ])
        });
    }
    Ok(())
}

/// Each disk of the machine's own, as [`crate::inventory`] tells one, by
/// which disk it is ([`crate::disk::Identity`]: its serial as udev spells
/// it, an `NVMe` namespace's with its namespace after a `/`, else its
/// kernel's name) -- two disks
/// saying one identity each by it and its kernel name, and warned of: its
/// model, serial and firmware where its transport's driver says them, and
/// its size. A disk whose identity cannot be read leaves the disks unread
/// as a whole: it cannot be told which of them it is.
fn disks(root: &Path, found: &mut Found) -> Result<(), Unread> {
    let blocks = root.join(BLOCKS);
    let mut disks: Vec<(OsString, PathBuf, String)> = Vec::new();
    for name in entries(&blocks, true)? {
        let at = blocks.join(&name);
        if crate::inventory::mine(&at) {
            let identity = match crate::disk::Identity::read(&at, &name)? {
                crate::disk::Identity::Serial(serial) => match crate::serial::namespace(&at)? {
                    Some(namespace) => format!("{serial}/{namespace}"),
                    None => serial,
                },
                crate::disk::Identity::Name(name) => name,
            };
            disks.push((name, at, identity));
        }
    }
    let mut named: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for (name, _, identity) in &disks {
        named.entry(identity).or_default().push(escaped(name));
    }
    for (identity, names) in &named {
        if names.len() > 1 {
            found.warnings.push(Warning::Repeated {
                identity: (*identity).to_owned(),
                names: names.clone(),
            });
        }
    }
    for (name, at, identity) in &disks {
        let mut key = unescaped(identity);
        if named[identity.as_str()].len() > 1 {
            key.push(b'@');
            key.extend_from_slice(name.as_encoded_bytes());
        }
        found.part(at, Kind::Disk, &key, || {
            let firmware = match said(&at.join("device/firmware_rev"))? {
                Some(firmware) => Some(firmware),
                None => said(&at.join("device/rev"))?,
            };
            Ok(vec![
                (Field::Model, said(&at.join("device/model"))?),
                (
                    Field::Serial,
                    crate::serial::of_the_disk(at)?.map(String::into_bytes),
                ),
                (Field::Firmware, firmware),
                (
                    Field::Bytes,
                    Some(crate::inventory::bytes_of(at)?.to_string().into()),
                ),
            ])
        });
    }
    Ok(())
}

/// Each battery of the system's in its slot: a peripheral's (`scope`
/// `Device`) none, and an empty slot -- `present` `0`, every other file of
/// it refused by the driver -- none.
fn batteries(root: &Path, found: &mut Found) -> Result<(), Unread> {
    let at = root.join("sys/class/power_supply");
    for name in entries(&at, true)? {
        let supply = at.join(&name);
        let system = (|| -> Result<bool, Unread> {
            Ok(said(&supply.join("type"))?.as_deref() == Some(b"Battery")
                && said(&supply.join("scope"))?.as_deref() != Some(b"Device")
                && said(&supply.join("present"))?.as_deref() != Some(b"0"))
        })();
        if matches!(system, Ok(false)) {
            continue;
        }
        let design = |file: &str| -> Result<Option<Vec<u8>>, Unread> {
            Ok(parsed(&supply.join(file), sysfs::count)?.map(|value| value.to_string().into()))
        };
        found.part(&supply, Kind::Battery, name.as_encoded_bytes(), || {
            system?;
            Ok(vec![
                (Field::Manufacturer, said(&supply.join("manufacturer"))?),
                (Field::Model, said(&supply.join("model_name"))?),
                (Field::Serial, said(&supply.join("serial_number"))?),
                (Field::Technology, said(&supply.join("technology"))?),
                (Field::DesignEnergy, design("energy_full_design")?),
                (Field::DesignCharge, design("charge_full_design")?),
            ])
        });
    }
    Ok(())
}

/// Each TPM, its resource manager's node (`tpmrm<n>`) none of its own.
fn tpms(root: &Path, found: &mut Found) -> Result<(), Unread> {
    let at = root.join(TPMS);
    for name in entries(&at, true)? {
        let bytes = name.as_encoded_bytes();
        if !bytes.starts_with(b"tpm") || bytes.starts_with(b"tpmrm") {
            continue;
        }
        let tpm = at.join(&name);
        found.part(&tpm, Kind::Tpm, bytes, || {
            Ok(vec![
                (
                    Field::Version,
                    parsed(&tpm.join("tpm_version_major"), sysfs::count)?
                        .map(|version| version.to_string().into()),
                ),
                (Field::Driver, linked(&tpm.join("device/driver"))?),
            ])
        });
    }
    Ok(())
}

/// Each Secure Boot signature database the firmware has: its data's
/// SHA-256, how many signatures and certificates it holds, and the
/// generations of Microsoft's authorities among them.
fn databases(root: &Path, sha256: &impl Fn(&[u8]) -> [u8; 32], found: &mut Found) {
    let variables = Variables::under(root);
    for variable in &DATABASES {
        let at = variables.file(variable);
        let value = match variables.read(variable) {
            Ok(None) => continue,
            Ok(Some(value)) => Ok(value),
            Err(error) => Err(Unread::from(error)),
        };
        let name = variable.name().as_str();
        found.part(&at, Kind::SignatureDatabase, name.as_bytes(), || {
            let value = value?;
            let data = value.data();
            let signatures =
                crate::signatures::read(data).map_err(|source| Unread::SignatureLists {
                    path: at.clone(),
                    source,
                })?;
            let certificates: Vec<&[u8]> = signatures
                .iter()
                .filter(|signature| signature.kind == crate::signatures::Kind::Certificate)
                .map(|signature| signature.data)
                .collect();
            let generations: std::collections::BTreeSet<u16> = certificates
                .iter()
                .filter_map(|certificate| {
                    crate::signatures::microsoft(&atomos_hexadecimal::encode(sha256(certificate)))
                })
                .map(|authority| authority.generation)
                .collect();
            let microsoft = generations
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join(",");
            Ok(vec![
                (
                    Field::Sha256,
                    Some(atomos_hexadecimal::encode(sha256(data)).into()),
                ),
                (Field::Entries, Some(signatures.len().to_string().into())),
                (
                    Field::Certificates,
                    Some(certificates.len().to_string().into()),
                ),
                (Field::Microsoft, Some(microsoft.into())),
            ])
        });
    }
}

/// Each firmware the platform's ESRT lists, by its class: the kernel
/// writes each field of an entry as a decimal count but the class
/// (`drivers/firmware/efi/esrt.c`), and only root reads them (0400). Two
/// entries of one class -- which the UEFI forbids -- are both unread.
fn firmware(root: &Path, found: &mut Found) -> Result<(), Unread> {
    let at = root.join("sys/firmware/efi/esrt/entries");
    let mut classes: BTreeMap<String, Vec<PathBuf>> = BTreeMap::new();
    for name in entries(&at, true)? {
        let entry = at.join(&name);
        let class_at = entry.join("fw_class");
        let said = text(&class_at)?;
        let class = sysfs::guid(&said).ok_or_else(|| malformed(&class_at, &said))?;
        classes.entry(class.to_owned()).or_default().push(entry);
    }
    for (class, entries) in classes {
        let [entry] = entries.as_slice() else {
            let class_at = entries[0].join("fw_class");
            found.unread.push((
                Kind::Firmware,
                Some(class.into_bytes()),
                malformed(&class_at, "a class another entry has"),
            ));
            continue;
        };
        let decimal = |file: &str| -> Result<Option<Vec<u8>>, Unread> {
            Ok(parsed(&entry.join(file), sysfs::count)?.map(|value| value.to_string().into()))
        };
        found.part(entry, Kind::Firmware, class.as_bytes(), || {
            // UEFI 2.11, 23.4: ESRT's firmware types.
            let kind = parsed(&entry.join("fw_type"), sysfs::count)?.map(|kind| {
                match kind {
                    0 => "unknown".to_owned(),
                    1 => "system".to_owned(),
                    2 => "device".to_owned(),
                    3 => "uefi-driver".to_owned(),
                    other => other.to_string(),
                }
                .into()
            });
            Ok(vec![
                (Field::Type, kind),
                (Field::Version, decimal("fw_version")?),
                (
                    Field::LowestVersion,
                    decimal("lowest_supported_fw_version")?,
                ),
                (Field::LastAttemptVersion, decimal("last_attempt_version")?),
                (Field::LastAttemptStatus, decimal("last_attempt_status")?),
            ])
        });
    }
    Ok(())
}

/// Each setting the firmware's attributes class exposes, by its device's
/// and its own name: its current value, read and never written.
fn settings(root: &Path, found: &mut Found) -> Result<(), Unread> {
    let at = root.join("sys/class/firmware-attributes");
    for device in entries(&at, true)? {
        let attributes = at.join(&device).join("attributes");
        for name in entries(&attributes, true)? {
            let setting = attributes.join(&name);
            // `pending_reboot` beside them is a file, and no setting.
            if !setting.is_dir() {
                continue;
            }
            let mut key = device.as_encoded_bytes().to_vec();
            key.push(b'/');
            key.extend_from_slice(name.as_encoded_bytes());
            found.part(&setting, Kind::Setting, &key, || {
                Ok(vec![(Field::Value, said(&setting.join("current_value"))?)])
            });
        }
    }
    Ok(())
}

/// The name of what the link at `path` points to -- a driver's, a bus
/// device's; none where there is no link.
fn linked(path: &Path) -> Result<Option<Vec<u8>>, Unread> {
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

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::DATABASES;
    use crate::cpuid::Identity;
    use crate::inventory::Unread;
    use crate::parts::{Field, Kind, Parts, Warning};
    use crate::signatures::tests::list;
    use crate::signatures::{CERTIFICATE, DIGEST, MICROSOFT};

    /// Writes `contents` at `path` under `root`, its directories made.
    fn put(root: &Path, path: &str, contents: impl AsRef<[u8]>) {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("a parent")).expect("directories");
        std::fs::write(at, contents).expect("written");
    }

    /// Links `path` under `root` to `target`, as sysfs links a device and
    /// its driver.
    fn link(root: &Path, path: &str, target: &str) {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("a parent")).expect("directories");
        std::fs::create_dir_all(root.join(target)).expect("the target");
        std::os::unix::fs::symlink(root.join(target), at).expect("linked");
    }

    /// The processor every test machine names itself as.
    fn processor() -> Identity {
        Identity {
            vendor: b"GenuineIntel".to_vec(),
            brand: b"Intel(R) Xeon(R) Platinum 8573C".to_vec(),
            family: 6,
            model: 207,
            stepping: 2,
        }
    }

    /// The fingerprint `authority` is known by, as bytes.
    fn fingerprint(hexadecimal: &str) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        for (at, byte) in bytes.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hexadecimal[at * 2..at * 2 + 2], 16).expect("hex");
        }
        bytes
    }

    /// The one cryptography library's SHA-256 -- but for the certificates
    /// a test stands in for Microsoft's, whose fingerprints it answers.
    fn sha256(bytes: &[u8]) -> [u8; 32] {
        match bytes {
            b"kek-2011" => fingerprint(MICROSOFT[0].fingerprint),
            b"kek-2023" => fingerprint(MICROSOFT[3].fingerprint),
            b"uefi-2023" => fingerprint(MICROSOFT[5].fingerprint),
            other => atomos_cryptography::digest::content(other),
        }
    }

    /// A machine as the Azure build VM's kernel shows it (read 2026-12-23,
    /// its serials and UUID replaced), with what a laptop adds: memory
    /// modules, a PCI function with no driver, USB, a SATA and an `NVMe`
    /// disk, batteries, a radio, a TPM's resource manager, the ESRT and a
    /// firmware's settings -- and beside each kind what is none of it.
    #[expect(
        clippy::too_many_lines,
        reason = "a machine laid out file by file, each kind beside what is none of it"
    )]
    fn machine() -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("a directory");
        let at = root.path();
        for (file, said) in [
            ("bios_date", "04/22/2026\n"),
            ("bios_release", "4.1\n"),
            ("bios_vendor", "Microsoft Corporation\n"),
            ("bios_version", "Hyper-V UEFI Release v4.1\n"),
            ("board_asset_tag", "None\n"),
            ("board_name", "Virtual Machine\n"),
            ("board_serial", "0000-0000-0000-0000-0000-0000-00\n"),
            ("board_vendor", "Microsoft Corporation\n"),
            ("chassis_type", "3\n"),
            ("chassis_vendor", "Microsoft Corporation\n"),
            ("product_family", "Virtual Machine\n"),
            ("product_name", "Virtual Machine\n"),
            ("product_serial", "0000-0001-0002-0003-0004-0005-06\n"),
            ("product_uuid", "00000000-0000-4000-8000-000000000001\n"),
            ("product_sku", "\n"),
            ("sys_vendor", "Microsoft Corporation\n"),
            ("modalias", "dmi:bvnMicrosoftCorporation:\n"),
        ] {
            put(at, &format!("sys/class/dmi/id/{file}"), said);
        }
        put(
            at,
            "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c",
            b"\x07\0\0\0\x01",
        );
        put(
            at,
            "sys/firmware/efi/efivars/SetupMode-8be4df61-93ca-11d2-aa0d-00e098032b8c",
            b"\x07\0\0\0\0",
        );
        let variable = |lists: &[Vec<u8>]| [b"\x27\0\0\0".to_vec(), lists.concat()].concat();
        put(
            at,
            "sys/firmware/efi/efivars/PK-8be4df61-93ca-11d2-aa0d-00e098032b8c",
            variable(&[list(CERTIFICATE, 0, &[b"platform-key"], 1)]),
        );
        put(
            at,
            "sys/firmware/efi/efivars/KEK-8be4df61-93ca-11d2-aa0d-00e098032b8c",
            variable(&[
                list(CERTIFICATE, 0, &[b"kek-2011"], 2),
                list(CERTIFICATE, 0, &[b"kek-2023"], 2),
            ]),
        );
        put(
            at,
            "sys/firmware/efi/efivars/db-d719b2cb-3d3a-4596-a3bc-dad00e67656f",
            variable(&[
                list(CERTIFICATE, 0, &[b"uefi-2023"], 2),
                list(CERTIFICATE, 0, &[b"project's"], 3),
                list(DIGEST, 0, &[&[5; 32]], 3),
            ]),
        );
        put(
            at,
            "sys/firmware/efi/efivars/dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f",
            variable(&[list(DIGEST, 0, &[&[1; 32], &[2; 32], &[3; 32]], 2)]),
        );
        // Two packages, one of two threads; a processor offline, which has
        // no topology; names of the directory that are no processor.
        for (cpu, package, microcode) in [
            ("cpu0", "0", Some("0x2b000620")),
            ("cpu1", "0", Some("0x2b000620")),
            ("cpu10", "1", Some("0x2b000621")),
        ] {
            put(
                at,
                &format!("sys/devices/system/cpu/{cpu}/topology/physical_package_id"),
                format!("{package}\n"),
            );
            if let Some(microcode) = microcode {
                put(
                    at,
                    &format!("sys/devices/system/cpu/{cpu}/microcode/version"),
                    format!("{microcode}\n"),
                );
            }
        }
        for other in ["cpu2/online", "cpu01/x", "cpuidle/current_driver"] {
            put(at, &format!("sys/devices/system/cpu/{other}"), "1\n");
        }
        // Two slots, one empty, one whose module's size the firmware does
        // not know, an entry with no structure, and one of another type.
        put(
            at,
            "sys/firmware/dmi/entries/17-0/raw",
            crate::smbios::tests::module(),
        );
        put(
            at,
            "sys/firmware/dmi/entries/17-1/raw",
            crate::smbios::tests::structure(0x28, &[], &[]),
        );
        put(
            at,
            "sys/firmware/dmi/entries/17-2/raw",
            crate::smbios::tests::structure(0x28, &[(0x0c, &0xffffu16.to_le_bytes())], &[]),
        );
        put(at, "sys/firmware/dmi/entries/17-3/type", "17\n");
        put(at, "sys/firmware/dmi/entries/16-0/raw", b"\x10\x17");
        // A graphics function with its driver, a bridge without.
        for (function, ids, driver) in [
            (
                "0000:00:02.0",
                ["0x8086", "0xa7a0", "0x17aa", "0x2316", "0x030000", "0x04"],
                Some("i915"),
            ),
            (
                "0000:00:1f.0",
                ["0x8086", "0x519d", "0x17aa", "0x2316", "0x060100", "0x01"],
                None,
            ),
        ] {
            for (file, said) in [
                "vendor",
                "device",
                "subsystem_vendor",
                "subsystem_device",
                "class",
                "revision",
            ]
            .into_iter()
            .zip(ids)
            {
                put(
                    at,
                    &format!("sys/bus/pci/devices/{function}/{file}"),
                    format!("{said}\n"),
                );
            }
            if let Some(driver) = driver {
                link(
                    at,
                    &format!("sys/bus/pci/devices/{function}/driver"),
                    &format!("sys/bus/pci/drivers/{driver}"),
                );
            }
        }
        // A fingerprint reader inside, its interface, and the root hub.
        for (file, said) in [
            ("idVendor", "06cb\n"),
            ("idProduct", "00fc\n"),
            ("bcdDevice", "0000\n"),
            ("bDeviceClass", "ff\n"),
            ("product", "Prometheus MIS Touch Fingerprint Reader\n"),
            ("serial", "        \n"),
            ("removable", "fixed\n"),
        ] {
            put(at, &format!("sys/bus/usb/devices/3-9/{file}"), said);
        }
        put(at, "sys/bus/usb/devices/3-9:1.0/bInterfaceClass", "ff\n");
        // A stick in a port the firmware says a person reaches.
        put(at, "sys/bus/usb/devices/1-2/idVendor", "0781\n");
        put(at, "sys/bus/usb/devices/1-2/serial", "4C530001\n");
        put(at, "sys/bus/usb/devices/1-2/removable", "removable\n");
        put(at, "sys/bus/usb/devices/usb3/idVendor", "1d6b\n");
        // Disks: virtio with its serial, NVMe, SATA through libata, a USB
        // disk, which is no disk of the machine's own.
        put(at, "sys/block/vda/size", "41943040\n");
        put(at, "sys/block/vda/serial", "atomos-root\n");
        put(at, "sys/block/vda/device/vendor", "0x1af4\n");
        put(at, "sys/block/nvme0n1/size", "67108864\n");
        put(
            at,
            "sys/block/nvme0n1/device/model",
            "MSFT NVMe Accelerator v1.0              \n",
        );
        put(at, "sys/block/nvme0n1/device/serial", "SN: 00000\n");
        // Its device is its controller, of the class `nvme`, whose serial
        // udev reads (roadmap M19.67).
        std::fs::create_dir_all(at.join("sys/class/nvme")).expect("made");
        std::os::unix::fs::symlink(
            at.join("sys/class/nvme"),
            at.join("sys/block/nvme0n1/device/subsystem"),
        )
        .expect("a link");
        put(at, "sys/block/nvme0n1/device/firmware_rev", "v1.00000\n");
        put(at, "sys/block/nvme0n1/nsid", "1\n");
        put(at, "sys/block/vdb/size", "2097152\n");
        put(at, "sys/block/vdb/device/vendor", "0x1af4\n");
        put(at, "sys/block/sda/size", "1953525168\n");
        // libata's vendor of every disk it drives (`ata_id`'s rule).
        put(at, "sys/block/sda/device/vendor", "ATA     \n");
        put(at, "sys/block/sda/device/model", "WDC WD10EZEX-08W\n");
        put(at, "sys/block/sda/device/rev", "1A01\n");
        put(
            at,
            "sys/block/sda/device/vpd_pg80",
            b"\x00\x80\x00\x14     WD-WCC6Y0000001",
        );
        put(at, "sys/block/sdb/size", "2000\n");
        put(at, "sys/block/sdb/device/model", "Flash Disk\n");
        std::fs::create_dir_all(at.join("bus/usb")).expect("made");
        std::os::unix::fs::symlink(at.join("bus/usb"), at.join("sys/block/sdb/subsystem"))
            .expect("linked");
        // The system's battery, a mouse's, and the mains.
        for (supply, file, said) in [
            ("BAT0", "type", "Battery\n"),
            ("BAT0", "scope", "System\n"),
            ("BAT0", "manufacturer", "SMP\n"),
            ("BAT0", "model_name", "5B10W51867\n"),
            ("BAT0", "serial_number", " 1234\n"),
            ("BAT0", "technology", "Li-poly\n"),
            ("BAT0", "energy_full_design", "57000000\n"),
            ("BAT0", "energy_full", "51000000\n"),
            ("BAT0", "present", "1\n"),
            ("BAT1", "type", "Battery\n"),
            ("BAT1", "present", "0\n"),
            ("hidpp_battery_0", "type", "Battery\n"),
            ("hidpp_battery_0", "scope", "Device\n"),
            ("AC", "type", "Mains\n"),
        ] {
            put(at, &format!("sys/class/power_supply/{supply}/{file}"), said);
        }
        // What the driver refuses of an empty slot, as a file that does not
        // read.
        std::fs::create_dir_all(at.join("sys/class/power_supply/BAT1/manufacturer")).expect("made");
        // The TPM, and its resource manager's node.
        put(at, "sys/class/tpm/tpm0/tpm_version_major", "2\n");
        link(
            at,
            "sys/class/tpm/tpm0/device/driver",
            "sys/bus/acpi/drivers/tpm_crb",
        );
        put(at, "sys/class/tpm/tpmrm0/dev", "253:65536\n");
        // The ESRT: the system's firmware and a device's.
        for (entry, class, kind, version) in [
            (
                "entry0",
                "6f4f6f49-2a5e-4a27-9a59-4d8a9b1c7a10",
                "1",
                "16777472",
            ),
            ("entry1", "c34e3d2a-1b5f-4f4e-8a9b-0d1c2e3f4a5b", "2", "7"),
            ("entry2", "00000000-0000-0000-0000-000000000002", "0", "1"),
            ("entry3", "00000000-0000-0000-0000-000000000003", "3", "1"),
            ("entry4", "00000000-0000-0000-0000-000000000004", "7", "1"),
        ] {
            for (file, said) in [
                ("fw_class", class),
                ("fw_type", kind),
                ("fw_version", version),
                ("lowest_supported_fw_version", "1"),
                ("capsule_flags", "0x0"),
                ("last_attempt_version", "0"),
                ("last_attempt_status", "0"),
            ] {
                put(
                    at,
                    &format!("sys/firmware/efi/esrt/entries/{entry}/{file}"),
                    format!("{said}\n"),
                );
            }
        }
        // A firmware's settings, and the file beside them that is none.
        put(
            at,
            "sys/class/firmware-attributes/thinklmi/attributes/SecureBoot/current_value",
            "Enable\n",
        );
        put(
            at,
            "sys/class/firmware-attributes/thinklmi/attributes/WakeOnLAN/current_value",
            "ACOnly\n",
        );
        put(
            at,
            "sys/class/firmware-attributes/thinklmi/attributes/pending_reboot",
            "0\n",
        );
        root
    }

    /// Requirement: M17.3 (Q-594, fleet-management-complete §4.1) -- every
    /// kind of part is read from the kernel's files, each with its
    /// serials, and what is none of it left out. Technique: equivalence
    /// partitioning within each kind (a part and each kind of non-part
    /// beside it), over a machine as a real one's kernel shows it. Oracle:
    /// the kernel's ABI documents (`Documentation/ABI/testing/sysfs-*`) and
    /// the format strings their drivers write, the Azure build VM's files
    /// as read, and the module's table of why each is read where.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the machine's record line by line, the oracle written out whole"
    )]
    fn a_machine_s_parts_are_read_as_its_kernel_shows_them() {
        let root = machine();
        let reading = Parts::of(root.path(), &processor(), sha256)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(reading.warnings.is_empty(), "{:?}", reading.warnings);
        let parts = reading.parts;
        let data = |file: &str| {
            let bytes = std::fs::read(root.path().join(file)).expect("there");
            atomos_hexadecimal::encode(atomos_cryptography::digest::content(&bytes[4..]))
        };
        let expected = format!(
            "system system vendor Microsoft\\x20Corporation\n\
             system system product Virtual\\x20Machine\n\
             system system family Virtual\\x20Machine\n\
             system system serial 0000-0001-0002-0003-0004-0005-06\n\
             system system uuid 00000000-0000-4000-8000-000000000001\n\
             system system board-vendor Microsoft\\x20Corporation\n\
             system system board-product Virtual\\x20Machine\n\
             system system board-serial 0000-0000-0000-0000-0000-0000-00\n\
             system system board-asset-tag None\n\
             system system chassis-vendor Microsoft\\x20Corporation\n\
             system system chassis-type 3\n\
             system system bios-vendor Microsoft\\x20Corporation\n\
             system system bios-version Hyper-V\\x20UEFI\\x20Release\\x20v4.1\n\
             system system bios-date 04/22/2026\n\
             system system bios-release 4.1\n\
             system system secure-boot on\n\
             processor 0 vendor GenuineIntel\n\
             processor 0 brand Intel(R)\\x20Xeon(R)\\x20Platinum\\x208573C\n\
             processor 0 family 6\n\
             processor 0 model 207\n\
             processor 0 stepping 2\n\
             processor 0 microcode 0x2b000620\n\
             processor 1 vendor GenuineIntel\n\
             processor 1 brand Intel(R)\\x20Xeon(R)\\x20Platinum\\x208573C\n\
             processor 1 family 6\n\
             processor 1 model 207\n\
             processor 1 stepping 2\n\
             processor 1 microcode 0x2b000621\n\
             memory 17-0 locator Controller0-ChannelA-DIMM0\n\
             memory 17-0 bank BANK\\x200\n\
             memory 17-0 bytes 17179869184\n\
             memory 17-0 type DDR5\n\
             memory 17-0 speed 5600\n\
             memory 17-0 manufacturer Samsung\n\
             memory 17-0 serial 4A2B9C01\n\
             memory 17-0 part M425R2GA3BB0-CWMOD\n\
             memory 17-2 type 0x00\n\
             pci 0000:00:02.0 vendor 8086\n\
             pci 0000:00:02.0 device a7a0\n\
             pci 0000:00:02.0 subsystem-vendor 17aa\n\
             pci 0000:00:02.0 subsystem-device 2316\n\
             pci 0000:00:02.0 class 030000\n\
             pci 0000:00:02.0 revision 04\n\
             pci 0000:00:02.0 driver i915\n\
             pci 0000:00:1f.0 vendor 8086\n\
             pci 0000:00:1f.0 device 519d\n\
             pci 0000:00:1f.0 subsystem-vendor 17aa\n\
             pci 0000:00:1f.0 subsystem-device 2316\n\
             pci 0000:00:1f.0 class 060100\n\
             pci 0000:00:1f.0 revision 01\n\
             usb 3-9 vendor 06cb\n\
             usb 3-9 product 00fc\n\
             usb 3-9 release 0000\n\
             usb 3-9 class ff\n\
             usb 3-9 model Prometheus\\x20MIS\\x20Touch\\x20Fingerprint\\x20Reader\n\
             usb 3-9 removable fixed\n\
             disk SN:_00000/1 model MSFT\\x20NVMe\\x20Accelerator\\x20v1.0\n\
             disk SN:_00000/1 serial SN:_00000\n\
             disk SN:_00000/1 firmware v1.00000\n\
             disk SN:_00000/1 bytes 34359738368\n\
             disk WD-WCC6Y0000001 model WDC\\x20WD10EZEX-08W\n\
             disk WD-WCC6Y0000001 serial WD-WCC6Y0000001\n\
             disk WD-WCC6Y0000001 firmware 1A01\n\
             disk WD-WCC6Y0000001 bytes 1000204886016\n\
             disk atomos-root serial atomos-root\n\
             disk atomos-root bytes 21474836480\n\
             disk vdb bytes 1073741824\n\
             battery BAT0 manufacturer SMP\n\
             battery BAT0 model 5B10W51867\n\
             battery BAT0 serial 1234\n\
             battery BAT0 technology Li-poly\n\
             battery BAT0 design-energy 57000000\n\
             tpm tpm0 version 2\n\
             tpm tpm0 driver tpm_crb\n\
             signature-database KEK sha256 {kek}\n\
             signature-database KEK entries 2\n\
             signature-database KEK certificates 2\n\
             signature-database KEK microsoft 2011,2023\n\
             signature-database PK sha256 {pk}\n\
             signature-database PK entries 1\n\
             signature-database PK certificates 1\n\
             signature-database db sha256 {db}\n\
             signature-database db entries 3\n\
             signature-database db certificates 2\n\
             signature-database db microsoft 2023\n\
             signature-database dbx sha256 {dbx}\n\
             signature-database dbx entries 3\n\
             signature-database dbx certificates 0\n\
             firmware 00000000-0000-0000-0000-000000000002 type unknown\n\
             firmware 00000000-0000-0000-0000-000000000002 version 1\n\
             firmware 00000000-0000-0000-0000-000000000002 lowest-version 1\n\
             firmware 00000000-0000-0000-0000-000000000002 last-attempt-version 0\n\
             firmware 00000000-0000-0000-0000-000000000002 last-attempt-status 0\n\
             firmware 00000000-0000-0000-0000-000000000003 type uefi-driver\n\
             firmware 00000000-0000-0000-0000-000000000003 version 1\n\
             firmware 00000000-0000-0000-0000-000000000003 lowest-version 1\n\
             firmware 00000000-0000-0000-0000-000000000003 last-attempt-version 0\n\
             firmware 00000000-0000-0000-0000-000000000003 last-attempt-status 0\n\
             firmware 00000000-0000-0000-0000-000000000004 type 7\n\
             firmware 00000000-0000-0000-0000-000000000004 version 1\n\
             firmware 00000000-0000-0000-0000-000000000004 lowest-version 1\n\
             firmware 00000000-0000-0000-0000-000000000004 last-attempt-version 0\n\
             firmware 00000000-0000-0000-0000-000000000004 last-attempt-status 0\n\
             firmware 6f4f6f49-2a5e-4a27-9a59-4d8a9b1c7a10 type system\n\
             firmware 6f4f6f49-2a5e-4a27-9a59-4d8a9b1c7a10 version 16777472\n\
             firmware 6f4f6f49-2a5e-4a27-9a59-4d8a9b1c7a10 lowest-version 1\n\
             firmware 6f4f6f49-2a5e-4a27-9a59-4d8a9b1c7a10 last-attempt-version 0\n\
             firmware 6f4f6f49-2a5e-4a27-9a59-4d8a9b1c7a10 last-attempt-status 0\n\
             firmware c34e3d2a-1b5f-4f4e-8a9b-0d1c2e3f4a5b type device\n\
             firmware c34e3d2a-1b5f-4f4e-8a9b-0d1c2e3f4a5b version 7\n\
             firmware c34e3d2a-1b5f-4f4e-8a9b-0d1c2e3f4a5b lowest-version 1\n\
             firmware c34e3d2a-1b5f-4f4e-8a9b-0d1c2e3f4a5b last-attempt-version 0\n\
             firmware c34e3d2a-1b5f-4f4e-8a9b-0d1c2e3f4a5b last-attempt-status 0\n\
             setting thinklmi/SecureBoot value Enable\n\
             setting thinklmi/WakeOnLAN value ACOnly\n",
            pk = data("sys/firmware/efi/efivars/PK-8be4df61-93ca-11d2-aa0d-00e098032b8c"),
            kek = data("sys/firmware/efi/efivars/KEK-8be4df61-93ca-11d2-aa0d-00e098032b8c"),
            db = data("sys/firmware/efi/efivars/db-d719b2cb-3d3a-4596-a3bc-dad00e67656f"),
            dbx = data("sys/firmware/efi/efivars/dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f"),
        );
        assert_eq!(parts.lines(), expected);
        assert_eq!(crate::parts::read(&parts.lines()), Ok(parts));
    }

    /// Requirement: M17.3 -- a machine whose firmware has no SMBIOS, no
    /// EFI and nothing beside its processors has those parts, and Secure
    /// Boot absent. Technique: boundary: the least machine. Oracle: the
    /// module's table: none of a kind where its directory is not there.
    #[test]
    fn a_machine_with_nothing_but_its_kernel_has_the_system_part_alone() {
        let root = tempfile::tempdir().expect("a directory");
        let reading = Parts::of(root.path(), &processor(), sha256).expect("read");
        assert!(reading.warnings.is_empty(), "{:?}", reading.warnings);
        assert_eq!(reading.parts.lines(), "system system secure-boot absent\n");
    }

    /// Requirement: §7, M17.3 and the review's decision 5(b) (the owner,
    /// 2026-12-23: detect and warn) -- what is not what its writer writes,
    /// and a file there that cannot be read, marks its part unread with
    /// the file's path, or its whole kind where its parts cannot be told
    /// apart, and is warned of naming the file; the rest of the record
    /// stands, nothing is reported removed, and the program keeps what it
    /// had. Among them the review's four: a vendor's setting that errs, a
    /// fuel gauge that errs, two ESRT entries of one class, a setting
    /// longer than a record writes. Technique: equivalence classes, one
    /// per reader and per way of failing. Oracle: the readers' formats,
    /// and the decision's words.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one case a reader and a way of failing, each a line"
    )]
    fn what_is_not_what_its_writer_writes_marks_its_part_alone_unread() {
        use Made::{Bytes, Directory, File, Loop};
        const PCI: &str = "0000:00:02.0";
        const SYSTEM_FIRMWARE: &str = "6f4f6f49-2a5e-4a27-9a59-4d8a9b1c7a10";
        let whole = machine();
        let before = Parts::of(whole.path(), &processor(), sha256)
            .expect("read")
            .parts;
        let cases: Vec<(&str, Made, Kind, &str, &str)> = vec![
            (
                "sys/bus/pci/devices/0000:00:02.0/vendor",
                Bytes(b"8086\n".to_vec()),
                Kind::Pci,
                PCI,
                "",
            ),
            (
                "sys/bus/pci/devices/0000:00:02.0/class",
                Bytes(b"0x0300\n".to_vec()),
                Kind::Pci,
                PCI,
                "",
            ),
            (
                "sys/bus/pci/devices/0000:00:02.0/revision",
                Bytes(b"4\n".to_vec()),
                Kind::Pci,
                PCI,
                "",
            ),
            (
                "sys/bus/pci/devices/0000:00:02.0/driver",
                File,
                Kind::Pci,
                PCI,
                "",
            ),
            // A function whose place cannot be resolved: a link to itself.
            (
                "sys/bus/pci/devices/0000:00:09.0",
                Loop,
                Kind::Pci,
                "0000:00:09.0",
                "",
            ),
            (
                "sys/bus/usb/devices/3-9/idVendor",
                Bytes(b"0x06cb\n".to_vec()),
                Kind::Usb,
                "3-9",
                "",
            ),
            (
                "sys/bus/usb/devices/3-9/bDeviceClass",
                Bytes(b"f\n".to_vec()),
                Kind::Usb,
                "3-9",
                "",
            ),
            (
                "sys/devices/system/cpu/cpu0/microcode/version",
                Bytes(b"2b000620\n".to_vec()),
                Kind::Processor,
                "0",
                "",
            ),
            (
                "sys/devices/system/cpu/cpu0/topology/physical_package_id",
                Bytes(b"-1\n".to_vec()),
                Kind::Processor,
                "",
                "",
            ),
            // A processor whose directory is a file: what the kernel never
            // lays out, refused where `exists` would have left it out.
            (
                "sys/devices/system/cpu/cpu1",
                File,
                Kind::Processor,
                "",
                "sys/devices/system/cpu/cpu1/topology/physical_package_id",
            ),
            (
                "sys/firmware/dmi/entries/17-0/raw",
                Bytes(b"\x11\x05".to_vec()),
                Kind::Memory,
                "17-0",
                "",
            ),
            (
                "sys/block/sda/device/vpd_pg80",
                Bytes(b"\x00\x80\x00\x05ab".to_vec()),
                Kind::Disk,
                "",
                "",
            ),
            // A disk's size the kernel never writes: the disk alone,
            // known by its serial.
            (
                "sys/block/sda/size",
                Bytes(b"x\n".to_vec()),
                Kind::Disk,
                "WD-WCC6Y0000001",
                "",
            ),
            (
                "sys/class/power_supply/BAT0/energy_full_design",
                Bytes(b"57 Wh\n".to_vec()),
                Kind::Battery,
                "BAT0",
                "",
            ),
            // The fuel gauge that errs: a file the driver fails to answer.
            (
                "sys/class/power_supply/BAT0/technology",
                Directory,
                Kind::Battery,
                "BAT0",
                "",
            ),
            (
                "sys/class/tpm/tpm0/tpm_version_major",
                Bytes(b"two\n".to_vec()),
                Kind::Tpm,
                "tpm0",
                "",
            ),
            (
                "sys/firmware/efi/efivars/dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f",
                Bytes(b"\x27\0".to_vec()),
                Kind::SignatureDatabase,
                "dbx",
                "",
            ),
            (
                "sys/firmware/efi/efivars/db-d719b2cb-3d3a-4596-a3bc-dad00e67656f",
                Bytes(b"\x27\0\0\0\x01".to_vec()),
                Kind::SignatureDatabase,
                "db",
                "",
            ),
            // A variable longer than any file read here, not cut.
            (
                "sys/firmware/efi/efivars/dbx-d719b2cb-3d3a-4596-a3bc-dad00e67656f",
                Bytes(vec![0u8; 64 * 1024 + 1]),
                Kind::SignatureDatabase,
                "dbx",
                "",
            ),
            // Two ESRT entries of one class: both unread.
            (
                "sys/firmware/efi/esrt/entries/entry9/fw_class",
                Bytes(format!("{SYSTEM_FIRMWARE}\n").into_bytes()),
                Kind::Firmware,
                SYSTEM_FIRMWARE,
                "sys/firmware/efi/esrt/entries/entry0/fw_class",
            ),
            (
                "sys/firmware/efi/esrt/entries/entry1/fw_class",
                Bytes(b"{c34e3d2a}\n".to_vec()),
                Kind::Firmware,
                "",
                "",
            ),
            (
                "sys/firmware/efi/esrt/entries/entry0/fw_version",
                Bytes(b"0x1\n".to_vec()),
                Kind::Firmware,
                SYSTEM_FIRMWARE,
                "",
            ),
            // The vendor's setting that errs.
            (
                "sys/class/firmware-attributes/thinklmi/attributes/SecureBoot/current_value",
                Directory,
                Kind::Setting,
                "thinklmi/SecureBoot",
                "",
            ),
            // A setting longer than a record writes, at its place.
            (
                "sys/class/firmware-attributes/thinklmi/attributes/WakeOnLAN/current_value",
                Bytes(" x".repeat(3000).into_bytes()),
                Kind::Setting,
                "thinklmi/WakeOnLAN",
                "sys/class/firmware-attributes/thinklmi/attributes/WakeOnLAN",
            ),
            (
                "sys/class/dmi/id/product_serial",
                Directory,
                Kind::System,
                "system",
                "",
            ),
            (
                "sys/class/dmi/id",
                File,
                Kind::System,
                "system",
                "sys/class/dmi/id/sys_vendor",
            ),
        ];
        for (path, made, kind, key, named) in cases {
            let named = if named.is_empty() { path } else { named };
            let root = machine();
            let at = root.path().join(path);
            if at.is_dir() {
                std::fs::remove_dir_all(&at).expect("removed");
            } else if at.exists() {
                std::fs::remove_file(&at).expect("removed");
            }
            match made {
                Directory => std::fs::create_dir_all(&at).expect("made"),
                File => std::fs::write(&at, "i915").expect("written"),
                Bytes(bytes) => put(root.path(), path, bytes),
                Loop => std::os::unix::fs::symlink(&at, &at).expect("linked"),
            }
            // Through a link to the root: every path said under it.
            let linked = tempfile::tempdir().expect("a directory");
            std::os::unix::fs::symlink(root.path(), linked.path().join("root")).expect("linked");
            let reading = Parts::of(&linked.path().join("root"), &processor(), sha256).expect(path);
            let marked = reading
                .parts
                .part(kind, key)
                .and_then(|part| part.value(Field::Unread));
            assert_eq!(marked, Some(named), "{path}: {}", reading.parts.lines());
            let [warning] = reading.warnings.as_slice() else {
                panic!("{path}: {:?}", reading.warnings);
            };
            assert!(
                atomos_error::said(warning).contains(named),
                "{path}: {}",
                atomos_error::said(warning)
            );
            // The rest stands; nothing is gone; what was is kept.
            assert!(
                reading.parts.iter().count() > 10,
                "{path}: {}",
                reading.parts.lines()
            );
            assert_eq!(crate::parts::changes(&before, &reading.parts), [], "{path}");
            let kept = reading.parts.keeping(&before);
            assert_eq!(crate::parts::changes(&before, &kept), [], "{path}");
            assert_eq!(crate::parts::read(&kept.lines()), Ok(kept), "{path}");
        }
        // Parts whose record would be longer than a record is read.
        let mut many = Parts::default();
        for setting in 0..1100 {
            many.insert(
                Kind::Setting,
                format!("vendor/{setting}").as_bytes(),
                [(Field::Value, Some(vec![b'x'; 4000]))],
            )
            .expect("short");
        }
        let error = super::recordable(Path::new("/"), many).expect_err("too long");
        assert!(
            atomos_error::said(&error).contains("past the 4194304"),
            "{}",
            atomos_error::said(&error)
        );
    }

    /// Requirement: the review's decision 5(b) and the self-review --
    /// a kernel whose firmware has DMI tables but not the module that
    /// lists their entries (dmi-sysfs) leaves the memory modules unread,
    /// never gone; a kernel without either has none. Technique: boundary
    /// of the module's presence. Oracle: the kernel's split (`dmi_scan`
    /// writes `tables`, `dmi-sysfs` writes `entries`).
    #[test]
    fn memory_without_its_module_is_unread_not_gone() {
        let root = machine();
        let before = Parts::of(root.path(), &processor(), sha256)
            .expect("read")
            .parts;
        std::fs::remove_dir_all(root.path().join("sys/firmware/dmi/entries")).expect("removed");
        std::fs::create_dir_all(root.path().join("sys/firmware/dmi/tables")).expect("made");
        let reading = Parts::of(root.path(), &processor(), sha256).expect("read");
        assert_eq!(
            reading
                .parts
                .part(Kind::Memory, "")
                .and_then(|kind| kind.value(Field::Unread)),
            Some("sys/firmware/dmi/entries")
        );
        assert_eq!(crate::parts::changes(&before, &reading.parts), []);
        assert!(matches!(
            reading.warnings.as_slice(),
            [Warning::Kind {
                kind: Kind::Memory,
                ..
            }]
        ));
    }

    /// What a test puts where a file or a directory was.
    enum Made {
        /// A file of these bytes.
        Bytes(Vec<u8>),
        /// A directory.
        Directory,
        /// A file where the kernel has a directory or a link.
        File,
        /// A link to itself.
        Loop,
    }

    /// Requirement: the coordinator's ruling of 2026-12-23 (own hardware
    /// only) and the review's finding 1 -- nothing below a PCI function or
    /// a USB port the kernel marks `removable` is the machine's: a dock's
    /// bridge, the controller and card behind it, a device on its own
    /// controller whose port says `unknown`. Technique: equivalence
    /// classes: fixed, below a removable function, itself removable.
    /// Oracle: the kernel's `removable` (`Documentation/ABI/testing/
    /// sysfs-devices-removable`), as [`crate::transport`] reads a disk.
    #[test]
    fn a_person_s_dock_and_all_on_it_are_none_of_the_machine_s() {
        let root = machine();
        let at = root.path();
        let port = "sys/devices/pci0000:00/0000:00:07.0";
        let bridge = format!("{port}/0000:20:00.0");
        let card = format!("{bridge}/0000:21:00.0");
        let device = format!("{card}/usb5/5-1");
        for (path, removable) in [
            (port, Some("fixed")),
            (bridge.as_str(), Some("removable")),
            (card.as_str(), None),
        ] {
            put(at, &format!("{path}/vendor"), "0x8086\n");
            if let Some(removable) = removable {
                put(at, &format!("{path}/removable"), format!("{removable}\n"));
            }
            let name = Path::new(path).file_name().expect("a name");
            std::os::unix::fs::symlink(at.join(path), at.join("sys/bus/pci/devices").join(name))
                .expect("linked");
        }
        put(at, &format!("{device}/idVendor"), "0bda\n");
        put(at, &format!("{device}/removable"), "unknown\n");
        std::os::unix::fs::symlink(at.join(&device), at.join("sys/bus/usb/devices/5-1"))
            .expect("linked");
        let parts = Parts::of(at, &processor(), sha256).expect("read").parts;
        assert!(parts.part(Kind::Pci, "0000:00:07.0").is_some());
        for (kind, key) in [
            (Kind::Pci, "0000:20:00.0"),
            (Kind::Pci, "0000:21:00.0"),
            (Kind::Usb, "5-1"),
        ] {
            assert_eq!(parts.part(kind, key), None, "{kind} {key}");
        }
    }

    /// Requirement: M17.3 -- a disk replaced by one of its model is the one
    /// removed and the other added, each with its serial; the same disks
    /// named otherwise by the kernel, and a reading of the same machine,
    /// are no change. Technique: state transitions: a reading again, the
    /// kernel's names swapped, a disk replaced. Oracle: Q-594 (every change
    /// with its serial numbers) and the row (changes alone reported).
    #[test]
    fn a_disk_is_one_by_its_serial_whatever_the_kernel_names_it() {
        let root = machine();
        let before = Parts::of(root.path(), &processor(), sha256)
            .expect("read")
            .parts;
        let again = Parts::of(root.path(), &processor(), sha256)
            .expect("again")
            .parts;
        assert_eq!(crate::parts::changes(&before, &again), []);
        let blocks = root.path().join("sys/block");
        atomos_syscall_process::replacement::moved(
            atomos_syscall_process::replacement::Name::path(&blocks.join("sda")),
            atomos_syscall_process::replacement::Name::path(&blocks.join("sdc")),
            atomos_syscall_process::replacement::Existing::Replaced,
        )
        .expect("renamed");
        let renamed = Parts::of(root.path(), &processor(), sha256)
            .expect("renamed")
            .parts;
        assert_eq!(crate::parts::changes(&before, &renamed), []);
        put(
            root.path(),
            "sys/block/sdc/device/vpd_pg80",
            b"\x00\x80\x00\x0fWD-WCC6Y0000002",
        );
        let after = Parts::of(root.path(), &processor(), sha256)
            .expect("read")
            .parts;
        let said: Vec<String> = crate::parts::changes(&before, &after)
            .iter()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            said,
            [
                "removed disk WD-WCC6Y0000001: model WDC\\x20WD10EZEX-08W, serial \
                 WD-WCC6Y0000001, firmware 1A01, bytes 1000204886016",
                "added disk WD-WCC6Y0000002: model WDC\\x20WD10EZEX-08W, serial \
                 WD-WCC6Y0000002, firmware 1A01, bytes 1000204886016"
            ]
        );
        assert_eq!(
            after
                .part(Kind::Disk, "WD-WCC6Y0000002")
                .and_then(|disk| disk.value(Field::Serial)),
            Some("WD-WCC6Y0000002")
        );
    }

    /// Requirement: the review's decision 4(a) -- two disks that say one
    /// serial are both kept, neither in the other's place, each by its
    /// identity and its kernel name, and the repetition is warned of
    /// naming both. Technique: boundary: two disks of one identity.
    /// Oracle: the decision's words.
    #[test]
    fn two_disks_of_one_serial_are_both_kept_and_said() {
        let root = machine();
        put(root.path(), "sys/block/vdb/serial", "atomos-root\n");
        let reading = Parts::of(root.path(), &processor(), sha256).expect("read");
        let keys: Vec<&str> = reading
            .parts
            .iter()
            .filter(|part| part.kind == Kind::Disk)
            .map(|part| part.key)
            .collect();
        assert!(
            keys.contains(&"atomos-root@vda") && keys.contains(&"atomos-root@vdb"),
            "{keys:?}"
        );
        let said: Vec<String> = reading.warnings.iter().map(ToString::to_string).collect();
        assert_eq!(said, ["the disks vda, vdb each say they are atomos-root"]);
    }

    /// The captured machine `name` (`tests/fixtures/machines`), copied into
    /// a directory of its own with its symbolic links laid there as
    /// `links.tsv` records them, with the directories that hold nothing else:
    /// the repository holds no link, which the compiler would follow and the
    /// rules do not read (§3).
    fn captured(name: &str) -> tempfile::TempDir {
        let machines = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/machines");
        let copy = tempfile::tempdir().expect("a directory");
        atomos_testkit::tree::copied(&machines.join(name), copy.path());
        let links = std::fs::read_to_string(machines.join("links.tsv")).expect("the links");
        for line in links.lines().filter(|line| !line.starts_with('#')) {
            let fields: Vec<&str> = line.split('\t').collect();
            assert_eq!(fields.len(), 3, "{line}");
            if fields[0] == name {
                let link = copy.path().join(fields[1]);
                std::fs::create_dir_all(link.parent().expect("beneath the machine")).expect(line);
                std::os::unix::fs::symlink(fields[2], link).expect(line);
            }
        }
        copy
    }

    /// Requirement: the brief's oracle -- the kernel's own files of real
    /// machines: an Azure build VM and a router's Supermicro board, captured
    /// 2026-12-23 with their serials masked (`tests/fixtures/machines/README.md`),
    /// read as what each is; and the review's finding 6 -- Microsoft's
    /// authorities known by the fingerprints of their published
    /// certificates, as a machine's own `KEK` and `db` hold them. Technique:
    /// real captures; for the certificates, each certificate's SHA-256
    /// against the table, both ways: an authority's name in a certificate
    /// is its subject exactly where the table says the fingerprint is its.
    /// Oracle: the machines as they are (`lspci`'s identifiers, the disks'
    /// models), and the certificates as Microsoft signed them.
    #[test]
    fn real_machines_are_read_as_they_are() {
        let machines = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/machines");
        let read = |name: &str| {
            let machine = captured(name);
            let reading = Parts::of(machine.path(), &processor(), sha256)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            assert!(
                reading.warnings.is_empty(),
                "{name}: {:?}",
                reading.warnings
            );
            assert_eq!(
                crate::parts::read(&reading.parts.lines()),
                Ok(reading.parts.clone())
            );
            reading.parts
        };
        let count = |parts: &Parts, kind| parts.iter().filter(|part| part.kind == kind).count();
        let azure = read("azure-build-vm");
        assert_eq!(count(&azure, Kind::Pci), 6);
        assert!(
            azure
                .iter()
                .filter(|part| part.kind == Kind::Pci)
                .all(|part| part.value(Field::Vendor) == Some("1414"))
        );
        assert_eq!(count(&azure, Kind::Disk), 5);
        assert_eq!(count(&azure, Kind::Usb), 0);
        assert_eq!(count(&azure, Kind::Processor), 1);
        let system = azure.part(Kind::System, "system").expect("the system");
        assert_eq!(system.value(Field::SecureBoot), Some("on"));
        assert_eq!(
            azure
                .part(Kind::Tpm, "tpm0")
                .and_then(|tpm| tpm.value(Field::Driver)),
            Some("tpm_crb")
        );
        let router = read("router");
        assert_eq!(count(&router, Kind::Pci), 43);
        assert_eq!(count(&router, Kind::Memory), 2);
        assert_eq!(count(&router, Kind::Firmware), 1);
        assert_eq!(
            router
                .part(Kind::System, "system")
                .and_then(|system| system.value(Field::SecureBoot)),
            Some("setup-mode")
        );
        assert_eq!(
            router
                .iter()
                .filter(|part| part.kind == Kind::Disk)
                .filter_map(|part| part.value(Field::Model))
                .collect::<Vec<_>>(),
            ["WD\\x20Red\\x20SN700\\x20500GB"]
        );
        // Microsoft's certificates in the VM's own KEK and db.
        let efivars = machines.join("azure-build-vm/sys/firmware/efi/efivars");
        let databases = DATABASES;
        let mut named = Vec::new();
        let variables = atomos_uefi_variables::Variables::under(&machines.join("azure-build-vm"));
        for database in databases.iter().skip(1).take(2) {
            let file = database.name().as_str();
            let value = variables.read(database).expect(file).expect(file);
            let signatures = crate::signatures::read(value.data()).expect(file);
            for signature in signatures
                .iter()
                .filter(|signature| signature.kind == crate::signatures::Kind::Certificate)
            {
                let fingerprint = atomos_hexadecimal::encode(atomos_cryptography::digest::content(
                    signature.data,
                ));
                let known = crate::signatures::microsoft(&fingerprint);
                for authority in &crate::signatures::MICROSOFT {
                    let subject = signature
                        .data
                        .windows(authority.name.len() + 1)
                        .any(|bytes| {
                            bytes[1..] == *authority.name.as_bytes()
                                && usize::from(bytes[0]) == authority.name.len()
                        });
                    assert_eq!(
                        subject,
                        known.is_some_and(|known| known.name == authority.name),
                        "{file}: {fingerprint} and {}",
                        authority.name
                    );
                }
                named.extend(known.map(|known| (file, known.name)));
            }
        }
        assert!(efivars.is_dir());
        assert_eq!(
            named,
            [
                ("KEK", "Microsoft Corporation KEK CA 2011"),
                ("KEK", "Microsoft Corporation KEK 2K CA 2023"),
                ("db", "Microsoft Corporation UEFI CA 2011"),
                ("db", "Microsoft UEFI CA 2023"),
            ]
        );
    }

    /// The test laptop's parts, read from its fixture with no warning, and
    /// its record read back the same.
    fn laptop() -> Parts {
        let machine = captured("laptop");
        let reading = Parts::of(machine.path(), &processor(), sha256)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(reading.warnings.is_empty(), "{:?}", reading.warnings);
        let laptop = reading.parts;
        assert_eq!(crate::parts::read(&laptop.lines()), Ok(laptop.clone()));
        laptop
    }

    /// Requirement: M17.3 -- the test laptop's own kernel files, the
    /// firmware inventory's first physical client machine, read as what it
    /// is. Technique: the files of the harness's captures of 2026-12-22/23
    /// (`firmware`, `devices`, `variables`, `tpm`, `power`), masked and
    /// laid as `tests/fixtures/machines/README.md` says; no disk, which no
    /// capture holds yet. Oracle: the laptop as the
    /// captures and the `laptopcapture1` and `laptopcapture2b` reports say it -- an HP `EliteBook`
    /// 650 G10, 22 PCI functions (`pci.tsv`'s drivers), four fixed USB
    /// devices and a plugged mouse and SSD (`removable`), Secure Boot off
    /// out of setup mode, four ESRT entries, a TPM 2.0, HP's battery --
    /// and the databases' signature lists as counted apart from this
    /// crate (a plain `EFI_SIGNATURE_LIST` walk over the captured variables,
    /// their certificates' SHA-256 against Microsoft's published ones).
    #[test]
    fn the_test_laptop_is_read_as_it_is() {
        let laptop = laptop();
        let count = |kind| laptop.iter().filter(|part| part.kind == kind).count();
        let value = |kind, key: &str, field| {
            laptop
                .part(kind, key)
                .unwrap_or_else(|| panic!("{kind} {key}"))
                .value(field)
        };
        // The machine, its firmware and Secure Boot's state.
        assert_eq!(value(Kind::System, "system", Field::Vendor), Some("HP"));
        assert_eq!(
            value(Kind::System, "system", Field::Product),
            Some("HP\\x20EliteBook\\x20650\\x2015.6\\x20inch\\x20G10\\x20Notebook\\x20PC")
        );
        assert_eq!(
            value(Kind::System, "system", Field::BiosVersion),
            Some("V75\\x20Ver.\\x2001.13.02")
        );
        assert_eq!(value(Kind::System, "system", Field::Serial), None);
        assert_eq!(
            value(Kind::System, "system", Field::SecureBoot),
            Some("off")
        );
        // One package; the microcode its first processor runs.
        assert_eq!(count(Kind::Processor), 1);
        assert_eq!(
            value(Kind::Processor, "0", Field::Microcode),
            Some("0x6134")
        );
        // Every PCI function its own, the NVMe controller behind its port.
        assert_eq!(count(Kind::Pci), 22);
        assert_eq!(
            value(Kind::Pci, "0000:02:00.0", Field::Vendor),
            Some("144d")
        );
        assert_eq!(
            value(Kind::Pci, "0000:02:00.0", Field::Driver),
            Some("nvme")
        );
        assert_eq!(
            value(Kind::Pci, "0000:00:02.0", Field::Driver),
            Some("i915")
        );
        assert_eq!(value(Kind::Pci, "0000:00:08.0", Field::Driver), None);
        // The camera, the Bluetooth radio, the smart card reader and the
        // touchpad; the mouse (3-6) and the SSD (4-1) plugged in, none.
        assert_eq!(
            laptop
                .iter()
                .filter(|part| part.kind == Kind::Usb)
                .map(|part| part.key)
                .collect::<Vec<_>>(),
            ["3-1", "3-10", "3-5", "3-7"]
        );
        assert_eq!(
            value(Kind::Usb, "3-1", Field::Model),
            Some("HP\\x20HD\\x20Camera")
        );
        assert_eq!(value(Kind::Usb, "3-10", Field::Vendor), Some("8087"));
        // The battery, its serial taken out by the capture.
        assert_eq!(count(Kind::Battery), 1);
        assert_eq!(
            value(Kind::Battery, "BAT0", Field::Manufacturer),
            Some("Hewlett-Packard")
        );
        assert_eq!(value(Kind::Battery, "BAT0", Field::Model), Some("Primary"));
        assert_eq!(
            value(Kind::Battery, "BAT0", Field::Technology),
            Some("Li-ion")
        );
        assert_eq!(
            value(Kind::Battery, "BAT0", Field::DesignEnergy),
            Some("51310000")
        );
        assert_eq!(value(Kind::Battery, "BAT0", Field::Serial), None);
        // A TPM 2.0; its driver's link no capture holds.
        assert_eq!(count(Kind::Tpm), 1);
        assert_eq!(value(Kind::Tpm, "tpm0", Field::Version), Some("2"));
    }

    /// Requirement: M17.3 -- the test laptop's firmware as the inventory
    /// reads it. Technique and oracle: as
    /// `the_test_laptop_is_read_as_it_is`'s.
    #[test]
    fn the_test_laptop_s_firmware_is_read_as_it_is() {
        let laptop = laptop();
        let count = |kind| laptop.iter().filter(|part| part.kind == kind).count();
        let value = |kind, key: &str, field| {
            laptop
                .part(kind, key)
                .unwrap_or_else(|| panic!("{kind} {key}"))
                .value(field)
        };
        // The ESRT: the system firmware and three devices'.
        let esrt: Vec<(&str, Option<&str>, Option<&str>)> = laptop
            .iter()
            .filter(|part| part.kind == Kind::Firmware)
            .map(|part| {
                (
                    part.key,
                    part.value(Field::Type),
                    part.value(Field::Version),
                )
            })
            .collect();
        assert_eq!(
            esrt,
            [
                (
                    "25562ed9-dfd2-4f7c-89c5-ac264189dd9c",
                    Some("system"),
                    Some("17629696")
                ),
                (
                    "bae9716c-e96d-6083-96e2-a86da2ac80f6",
                    Some("device"),
                    Some("404094976")
                ),
                (
                    "c7865010-71ac-4bdb-93d2-7fa2e5676a32",
                    Some("device"),
                    Some("1044")
                ),
                (
                    "ca1146a5-1403-4385-9661-619f4e9eefbb",
                    Some("device"),
                    Some("372375552")
                ),
            ]
        );
        // HP's PK, Microsoft's 2011 and 2023 authorities in KEK and db.
        let database = |name: &str| {
            [Field::Entries, Field::Certificates, Field::Microsoft]
                .map(|field| value(Kind::SignatureDatabase, name, field))
        };
        assert_eq!(database("PK")[..2], [Some("1"), Some("1")]);
        assert_eq!(database("KEK"), [Some("3"), Some("3"), Some("2011,2023")]);
        assert_eq!(database("db"), [Some("6"), Some("6"), Some("2011,2023")]);
        assert_eq!(database("dbx")[..2], [Some("486"), Some("0")]);
        // No disk: no capture holds the disks' sizes.
        assert_eq!(count(Kind::Disk), 0);
    }

    /// Requirement: M17.3 and M22.795 item 4 -- the test laptop's memory
    /// modules, read from its SMBIOS table's Memory Devices as `capture
    /// smbios` took them on 2026-12-31, each laid as the kernel's
    /// dmi-sysfs hands it over (`entries/17-<n>/raw`). Technique: a real
    /// machine's structures. Oracle: dmidecode's reading of the captured
    /// table by hand -- two 16 GiB DDR4 SODIMMs of Micron at 3200 MT/s,
    /// `8ATF2G64HZ-3G2FA`, their serials written over by the capture.
    #[test]
    fn the_test_laptop_s_memory_is_read_as_its_smbios_table_says() {
        let laptop = laptop();
        let modules: Vec<Vec<Option<&str>>> = laptop
            .iter()
            .filter(|part| part.kind == Kind::Memory)
            .map(|part| {
                [
                    Field::Bank,
                    Field::Bytes,
                    Field::Type,
                    Field::Speed,
                    Field::Manufacturer,
                    Field::Serial,
                    Field::Part,
                ]
                .map(|field| part.value(field))
                .to_vec()
            })
            .collect();
        let module = |bank| {
            vec![
                Some(bank),
                Some("17179869184"),
                Some("DDR4"),
                Some("3200"),
                Some("Micron"),
                Some("00000000"),
                Some("8ATF2G64HZ-3G2FA"),
            ]
        };
        assert_eq!(
            modules,
            [
                module("Controller0ChannelADimm0"),
                module("Controller1ChannelADimm0")
            ]
        );
    }

    /// Requirement: M17.3 -- the machine the test runs on is read whole,
    /// each part a file of which its account may not read marked unread
    /// and warned of. Technique: a real machine's kernel (the build VM's,
    /// where the gates run). Oracle: the files' modes -- a warning names a
    /// file that is not everyone's to read -- and the record's round trip.
    #[test]
    fn this_machine_s_own_parts_read_or_name_the_file_its_account_may_not() {
        use std::os::unix::fs::PermissionsExt as _;
        let reading = Parts::of(
            Path::new("/"),
            &Identity::detected(),
            atomos_cryptography::digest::content,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            crate::parts::read(&reading.parts.lines()),
            Ok(reading.parts.clone())
        );
        assert!(reading.parts.part(Kind::System, "system").is_some());
        for warning in &reading.warnings {
            let (Warning::Unread {
                source: Unread::File { path, source },
                ..
            }
            | Warning::Kind {
                source: Unread::File { path, source },
                ..
            }) = warning
            else {
                // Two disks of one identity: a machine's, and said.
                assert!(matches!(warning, Warning::Repeated { .. }), "{warning:?}");
                continue;
            };
            assert_eq!(
                source.kind(),
                std::io::ErrorKind::PermissionDenied,
                "{}",
                path.display()
            );
            let mode = std::fs::metadata(path).expect("there").permissions().mode();
            assert_eq!(mode & 0o004, 0, "{} is everyone's", path.display());
        }
    }
}
