// SPDX-License-Identifier: Apache-2.0

//! `capture variables`: the firmware's Secure Boot and boot variables --
//! the decemberplan's #14, for an OVMF variable store in the machine's
//! own key state (`atomos_qemu::variables`, M4.26, M17.3) and the seeds of
//! `read_load_option` and `read_variables`.
//!
//! Read from efivarfs by the one reader of the firmware's variables
//! (`atomos_uefi_variables`), each file the variable's four bytes of
//! attributes and then its data, as the firmware keeps it; an allowlist
//! alone, by name and vendor -- `EFI_GLOBAL_VARIABLE`'s and the image
//! security database's -- so that no vendor's own variable -- and never
//! the Windows product key's table -- is read:
//!
//! - Secure Boot's state: `SecureBoot`, `SetupMode`, `AuditMode`,
//!   `DeployedMode`, `VendorKeys`, `SignatureSupport`;
//! - its keys and databases, `PK`, `KEK`, `db`, `dbx`, `dbt`, `dbr`, and
//!   the firmware's defaults of them: public certificates and hashes,
//!   held to the privacy check as they are -- an identifier in them
//!   refuses the archive, since writing over it would corrupt what the
//!   store is made from;
//! - the boot manager's `BootOrder`, `BootCurrent`, `BootNext`, `Timeout`,
//!   `OsIndicationsSupported`, and every boot entry, `Boot####`: an entry
//!   names the partition it starts from by its unique GUID, a network
//!   entry its adapter by its MAC, a firmware's description may name the
//!   disk by its serial -- the machine's identifiers by the entry's nature,
//!   so each entry is kept with every identifier the check knows taken
//!   out ([`Check::scrubbed`]), and the record counts what was taken, by
//!   kind;
//! - the TCG Memory Overwrite Request, `MemoryOverwriteRequestControl`, and
//!   its lock, `MemoryOverwriteRequestControlLock`, each under its own
//!   vendor (PC Client Platform Reset Attack Mitigation 1.2, sections 4.1
//!   and 4.2): one byte each, said in the record's words ([`request`],
//!   [`lock`]).

use std::collections::BTreeMap;

use atomos_uefi_identifiers::{Name, Variable, Vendor};
use atomos_uefi_variables::{EFIVARS, Value, Variables};

use super::Captured;
use super::archive::Archive;
use super::privacy::{Check, Finding, places_said};
use crate::machine::Machine;

/// The variables of `EFI_GLOBAL_VARIABLE` read, besides the boot entries.
pub const GLOBAL_NAMES: [&str; 18] = [
    "SecureBoot",
    "SetupMode",
    "AuditMode",
    "DeployedMode",
    "VendorKeys",
    "PK",
    "KEK",
    "PKDefault",
    "KEKDefault",
    "dbDefault",
    "dbxDefault",
    "dbtDefault",
    "SignatureSupport",
    "OsIndicationsSupported",
    "BootOrder",
    "BootCurrent",
    "BootNext",
    "Timeout",
];

/// The variables of the image security database read: the signature
/// databases.
pub const SECURITY_NAMES: [&str; 4] = ["db", "dbx", "dbt", "dbr"];

/// The keys and databases whose sizes the record says.
pub const DATABASES: [&str; 4] = ["PK", "KEK", "db", "dbx"];

/// How a variable is read: as it is, or as a boot entry with the
/// machine's identifiers taken out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Read {
    /// Kept as it is, and held to the check.
    Whole,
    /// A boot entry, scrubbed.
    Entry,
}

/// The vendors whose variables are listed: each holds some the allowlist
/// reads ([`read_as`]).
pub const VENDORS: [Vendor; 4] = [
    Vendor::GLOBAL,
    Vendor::IMAGE_SECURITY_DATABASE,
    Vendor::MEMORY_ONLY_RESET_CONTROL,
    Vendor::MEMORY_OVERWRITE_REQUEST_CONTROL_LOCK,
];

/// How `vendor`'s variable `name` is read; none where the allowlist
/// does not hold it. A boot entry's is `Boot` and four hexadecimal digits,
/// in capitals as UEFI writes them (section 3.3).
#[must_use]
pub fn read_as(vendor: Vendor, name: &str) -> Option<Read> {
    for request in [
        Variable::MEMORY_OVERWRITE_REQUEST,
        Variable::MEMORY_OVERWRITE_REQUEST_LOCK,
    ] {
        if vendor == request.vendor() {
            return (name == request.name().as_str()).then_some(Read::Whole);
        }
    }
    if vendor == Vendor::GLOBAL {
        if GLOBAL_NAMES.contains(&name) {
            return Some(Read::Whole);
        }
        return Name::boot_entry_number(name).map(|_| Read::Entry);
    }
    (vendor == Vendor::IMAGE_SECURITY_DATABASE && SECURITY_NAMES.contains(&name))
        .then_some(Read::Whole)
}

/// A state variable's word, from its `value`: `on` or `off` by its one
/// byte of data, `unsaid` where it is not there or holds another.
#[must_use]
pub fn state(value: Option<&Value>) -> &'static str {
    match value.and_then(Value::switch) {
        Some(true) => "on",
        Some(false) => "off",
        None => "unsaid",
    }
}

/// `ClearMemory`, the request's bit 0: the firmware is asked to overwrite
/// memory at the next start (section 4.1.2, table 1).
const CLEAR_MEMORY: u8 = 0x01;

/// `DisableAutoDetect`, the request's bit 4: the firmware may not take a
/// stop it detects as orderly for a cleared request (section 3.3).
const DISABLE_AUTO_DETECT: u8 = 0x10;

/// The Memory Overwrite Request's words, from its `value`: its byte and
/// its two bits -- `ClearMemory`, which asks the firmware to overwrite
/// memory at the next start, and `DisableAutoDetect`, which forbids it to
/// take an orderly stop it detects for a cleared request -- or `not
/// there`, or `unread` where it holds no single byte.
#[must_use]
pub fn request(value: Option<&Value>) -> String {
    match value.map(Value::data) {
        None => "not there".to_owned(),
        Some(&[byte]) => format!(
            "{byte:#04x}: the firmware {} to overwrite memory at the next start, an orderly \
             stop {}",
            if byte & CLEAR_MEMORY == CLEAR_MEMORY {
                "asked"
            } else {
                "not asked"
            },
            if byte & DISABLE_AUTO_DETECT == DISABLE_AUTO_DETECT {
                "never detected by the firmware"
            } else {
                "detected by the firmware where it can"
            }
        ),
        Some(_) => "unread".to_owned(),
    }
}

/// The request's lock's word, from its `value` (section 4.2.2, table 2):
/// `unlocked`, `locked`, `locked with a key`, or `not there`, or `unread`
/// for any other value.
#[must_use]
pub fn lock(value: Option<&Value>) -> &'static str {
    match value.map(Value::data) {
        None => "not there",
        Some(&[0]) => "unlocked",
        Some(&[1]) => "locked",
        Some(&[2]) => "locked with a key",
        Some(_) => "unread",
    }
}

/// What the variables `read` say of the Memory Overwrite Request and its
/// lock ([`request`], [`lock`]).
fn overwrite_said(read: &BTreeMap<(Vendor, String), Value>) -> String {
    let variable =
        |variable: Variable| read.get(&(variable.vendor(), variable.name().as_str().to_owned()));
    format!(
        "the Memory Overwrite Request {}, its lock {}",
        request(variable(Variable::MEMORY_OVERWRITE_REQUEST)),
        lock(variable(Variable::MEMORY_OVERWRITE_REQUEST_LOCK)),
    )
}

/// The variables captured, each boot entry held to `check` and scrubbed.
#[must_use]
pub fn captured(machine: &Machine, check: &Check) -> Captured {
    if !machine.path(EFIVARS).is_dir() {
        return Captured {
            unmet: Some(format!(
                "the machine has no EFI variables ({EFIVARS} is not there)"
            )),
            ..Captured::default()
        };
    }
    let variables = Variables::at(machine.path(EFIVARS));
    let mut archive = Archive::default();
    let mut read: BTreeMap<(Vendor, String), Value> = BTreeMap::new();
    let mut entries = 0;
    let mut unread = Vec::new();
    let mut unlisted = None;
    let mut taken: Vec<Finding> = Vec::new();
    for vendor in VENDORS {
        let names = match variables.names(vendor) {
            Ok(names) => names,
            Err(error) => {
                // The directory's, which the other vendor's listing meets
                // as well.
                unlisted = Some(atomos_error::said(&error));
                break;
            }
        };
        for name in names {
            let Some(how) = read_as(vendor, name.as_str()) else {
                continue;
            };
            let variable = Variable::new(name, vendor);
            let value = match variables.read(&variable) {
                Ok(Some(value)) => value,
                Ok(None) => continue,
                Err(_) => {
                    unread.push(variable.file_name());
                    continue;
                }
            };
            let member = format!("{}/{variable}", EFIVARS.trim_start_matches('/'));
            match how {
                Read::Whole => archive.put(member, value.bytes()),
                Read::Entry => {
                    entries += 1;
                    let (scrubbed, findings) = check.scrubbed(&value.bytes());
                    taken.extend(findings);
                    archive.put(member, scrubbed);
                }
            }
            read.insert((vendor, variable.name().as_str().to_owned()), value);
        }
    }
    let variable = |vendor: Vendor, name: &str| read.get(&(vendor, name.to_owned()));
    let order = variable(Vendor::GLOBAL, "BootOrder").map_or(0, |value| value.data().len() / 2);
    let sizes: Vec<String> = DATABASES
        .iter()
        .map(|name| {
            let vendor = if SECURITY_NAMES.contains(name) {
                Vendor::IMAGE_SECURITY_DATABASE
            } else {
                Vendor::GLOBAL
            };
            variable(vendor, name).map_or_else(
                || format!("{name} not there"),
                |value| format!("{name} {} bytes", value.data().len()),
            )
        })
        .collect();
    let state_of = |name: &str| state(variable(Vendor::GLOBAL, name));
    let mut evidence = vec![
        format!(
            "Secure Boot {}, setup mode {}, audit mode {}, deployed mode {}",
            state_of("SecureBoot"),
            state_of("SetupMode"),
            state_of("AuditMode"),
            state_of("DeployedMode"),
        ),
        format!(
            "{}; {entries} boot entries, {order} in the boot order",
            sizes.join(", ")
        ),
        places_said(&taken).map_or_else(
            || "the boot entries held no identifier of the machine".to_owned(),
            |places| format!("the boot entries: {places}"),
        ),
        overwrite_said(&read),
    ];
    if let Some(why) = unlisted {
        evidence.push(format!("the variables were not listed: {why}"));
    }
    if !unread.is_empty() {
        evidence.push(format!(
            "{} variables are there and were not read: {}",
            unread.len(),
            unread.join(", ")
        ));
    }
    Captured {
        archive,
        evidence,
        unmet: None,
    }
}

#[cfg(test)]
mod tests {
    use atomos_uefi_identifiers::Vendor;
    use atomos_uefi_variables::{Attributes, EFIVARS};

    use super::{Read, captured, lock, read_as, request, state};
    use crate::capture::privacy::{Check, Identifier, Kind, Value};
    use crate::machine::Machine;

    /// `EFI_GLOBAL_VARIABLE`, as efivarfs writes it after a name.
    const GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";

    /// `EFI_IMAGE_SECURITY_DATABASE_GUID`, as efivarfs writes it.
    const SECURITY: &str = "d719b2cb-3d3a-4596-a3bc-dad00e67656f";

    /// A partition's unique GUID, as its text and as an `HD` node holds it.
    const PARTITION: [u8; 16] = [
        0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x47, 0x89, 0x8a, 0xbc, 0xde, 0xf0, 0x12, 0x34, 0x56,
        0x78,
    ];

    /// The bytes of a GUID whose network-order bytes are `uuid`, as UEFI
    /// stores it: its first three fields little-endian.
    fn guid(uuid: [u8; 16]) -> Vec<u8> {
        let mut bytes = uuid.to_vec();
        bytes[..4].reverse();
        bytes[4..6].reverse();
        bytes[6..8].reverse();
        bytes
    }

    /// A boot entry starting `\EFI\BOOT\BOOTX64.EFI` from the GPT
    /// partition of unique GUID `uuid`, described as `description`: its
    /// efivarfs file, attributes first.
    fn entry(description: &str, uuid: [u8; 16]) -> Vec<u8> {
        let mut path = vec![0x04, 0x01, 42, 0];
        path.extend(1_u32.to_le_bytes());
        path.extend(2_048_u64.to_le_bytes());
        path.extend(1_048_576_u64.to_le_bytes());
        path.extend(guid(uuid));
        path.extend([0x02, 0x02]);
        let file: Vec<u8> = "\\EFI\\BOOT\\BOOTX64.EFI\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        path.extend([0x04, 0x04]);
        path.extend(u16::try_from(file.len() + 4).expect("small").to_le_bytes());
        path.extend(file);
        path.extend([0x7f, 0xff, 0x04, 0x00]);
        let mut bytes = 7_u32.to_le_bytes().to_vec();
        bytes.extend(1_u32.to_le_bytes());
        bytes.extend(u16::try_from(path.len()).expect("small").to_le_bytes());
        bytes.extend(
            format!("{description}\0")
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        );
        bytes.extend(path);
        bytes
    }

    /// A machine whose efivarfs holds `variables`, each `(name-vendor,
    /// bytes)`.
    fn firmware(directory: &std::path::Path, variables: &[(String, Vec<u8>)]) -> Machine {
        let machine = Machine::under(directory);
        std::fs::create_dir_all(machine.path(EFIVARS)).expect("laid out");
        for (file, bytes) in variables {
            std::fs::write(machine.path(&format!("{EFIVARS}/{file}")), bytes).expect("written");
        }
        machine
    }

    /// Verifies: M22.33, M4.332. Technique: partition. Oracle: specification.
    #[test]
    fn only_the_allowlist_s_variables_are_read_and_boot_entries_by_four_capital_digits() {
        let (global, security) = (Vendor::GLOBAL, Vendor::IMAGE_SECURITY_DATABASE);
        let (requests, locks) = (
            Vendor::MEMORY_ONLY_RESET_CONTROL,
            Vendor::MEMORY_OVERWRITE_REQUEST_CONTROL_LOCK,
        );
        assert_eq!(
            read_as(requests, "MemoryOverwriteRequestControl"),
            Some(Read::Whole)
        );
        assert_eq!(
            read_as(locks, "MemoryOverwriteRequestControlLock"),
            Some(Read::Whole)
        );
        assert_eq!(read_as(global, "SecureBoot"), Some(Read::Whole));
        assert_eq!(read_as(security, "dbx"), Some(Read::Whole));
        assert_eq!(read_as(global, "Boot0003"), Some(Read::Entry));
        assert_eq!(read_as(global, "Boot000A"), Some(Read::Entry));
        assert_eq!(read_as(global, "BootFFFF"), Some(Read::Entry));
        for (vendor, name) in [
            (global, "Boot000a"),
            (global, "Boot00003"),
            (global, "BootXYZW"),
            (global, "Boot"),
            (global, "Driver0001"),
            (security, "Boot0001"),
            (global, "db"),
            (security, "PK"),
            // A vendor's own: HP's; and systemd-boot's.
            (global, "HpBiosSettings"),
            (Vendor::BOOT_LOADER_INTERFACE, "LoaderEntrySelected"),
            // The request and its lock under each other's vendor, or the
            // global one; and another of the request's vendor.
            (locks, "MemoryOverwriteRequestControl"),
            (requests, "MemoryOverwriteRequestControlLock"),
            (global, "MemoryOverwriteRequestControl"),
            (requests, "MemoryOverwriteRequestControlX"),
        ] {
            assert_eq!(read_as(vendor, name), None, "{name}");
        }
    }

    #[test]
    fn a_state_variable_is_on_off_or_unsaid() {
        let value = |data: &[u8]| {
            atomos_uefi_variables::Value::new(
                Attributes::BOOTSERVICE_ACCESS | Attributes::RUNTIME_ACCESS,
                data.to_vec(),
            )
        };
        assert_eq!(state(Some(&value(&[1]))), "on");
        assert_eq!(state(Some(&value(&[0]))), "off");
        assert_eq!(state(Some(&value(&[2]))), "unsaid");
        assert_eq!(state(Some(&value(&[1, 1]))), "unsaid");
        assert_eq!(state(Some(&value(&[]))), "unsaid");
        assert_eq!(state(None), "unsaid");
    }

    /// Verifies: M4.332. Technique: partition. Oracle: specification.
    #[test]
    fn the_request_says_its_byte_and_both_bits_and_the_lock_its_state() {
        let value = |data: &[u8]| {
            atomos_uefi_variables::Value::new(Attributes::PERSISTENT_RUNTIME, data.to_vec())
        };
        assert_eq!(request(None), "not there");
        for (byte, said) in [
            (
                0x01,
                "0x01: the firmware asked to overwrite memory at the next start, an orderly stop \
                 detected by the firmware where it can",
            ),
            (
                0x00,
                "0x00: the firmware not asked to overwrite memory at the next start, an orderly \
                 stop detected by the firmware where it can",
            ),
            (
                0x11,
                "0x11: the firmware asked to overwrite memory at the next start, an orderly stop \
                 never detected by the firmware",
            ),
            (
                0x10,
                "0x10: the firmware not asked to overwrite memory at the next start, an orderly \
                 stop never detected by the firmware",
            ),
        ] {
            assert_eq!(request(Some(&value(&[byte]))), said);
        }
        assert_eq!(request(Some(&value(&[]))), "unread");
        assert_eq!(request(Some(&value(&[1, 0]))), "unread");
        assert_eq!(lock(None), "not there");
        assert_eq!(lock(Some(&value(&[0]))), "unlocked");
        assert_eq!(lock(Some(&value(&[1]))), "locked");
        assert_eq!(lock(Some(&value(&[2]))), "locked with a key");
        assert_eq!(lock(Some(&value(&[3]))), "unread");
        assert_eq!(lock(Some(&value(&[]))), "unread");
    }

    /// Verifies: M22.33, M4.332. Technique: example. Oracle: specification.
    #[test]
    fn a_boot_entry_is_kept_without_its_partition_s_guid_and_a_database_as_it_is() {
        let directory = tempfile::tempdir().expect("a directory");
        let attributes = 7_u32.to_le_bytes();
        let with = |data: &[u8]| {
            let mut bytes = attributes.to_vec();
            bytes.extend(data);
            bytes
        };
        let database = with(b"a signature list's bytes");
        let machine = firmware(
            directory.path(),
            &[
                (format!("SecureBoot-{GLOBAL}"), with(&[1])),
                (format!("SetupMode-{GLOBAL}"), with(&[0])),
                (format!("BootOrder-{GLOBAL}"), with(&[1, 0, 2, 0])),
                (format!("Boot0001-{GLOBAL}"), entry("atomos", PARTITION)),
                // A firmware that names the disk by its serial.
                (
                    format!("Boot0002-{GLOBAL}"),
                    entry("UEFI - Extreme SSD 4C530001", [0x11; 16]),
                ),
                (format!("PK-{GLOBAL}"), with(&[0x30; 900])),
                (format!("db-{SECURITY}"), database.clone()),
                (format!("MokListRT-{GLOBAL}"), with(b"not read")),
                (
                    atomos_uefi_identifiers::Variable::MEMORY_OVERWRITE_REQUEST.file_name(),
                    with(&[0x11]),
                ),
                (
                    atomos_uefi_identifiers::Variable::MEMORY_OVERWRITE_REQUEST_LOCK.file_name(),
                    with(&[0]),
                ),
            ],
        );
        let check = Check::of(&[
            Identifier::new(Kind::PartitionUuid, Value::Uuid(PARTITION)).expect("an identifier"),
            Identifier::new(Kind::DiskSerial, Value::Text("4C530001".to_owned()))
                .expect("an identifier"),
        ])
        .expect("searchable");
        let captured = captured(&machine, &check);
        assert_eq!(captured.unmet, None);
        let member = |name: &str| {
            captured
                .archive
                .members()
                .find(|(member, _)| member.ends_with(name))
                .map(|(_, bytes)| bytes.to_vec())
        };
        let first = member(&format!("Boot0001-{GLOBAL}")).expect("the entry");
        let mut wanted = entry("atomos", PARTITION);
        let at = wanted
            .windows(16)
            .position(|window| window == guid(PARTITION))
            .expect("the GUID");
        wanted[at..at + 16].fill(0);
        assert_eq!(first, wanted);
        assert_eq!(check.found(&first), None);
        let second = member(&format!("Boot0002-{GLOBAL}")).expect("the entry");
        assert_eq!(check.found(&second), None);
        assert_eq!(second, entry("UEFI - Extreme SSD 00000000", [0x11; 16]));
        assert_eq!(member(&format!("db-{SECURITY}")), Some(database));
        assert_eq!(member("MokListRT"), None);
        assert_eq!(
            member("MemoryOverwriteRequestControl-e20939be-32d4-41be-a150-897f85d49829"),
            Some(with(&[0x11]))
        );
        assert_eq!(captured.archive.len(), 9);
        assert_eq!(
            captured.archive.members().next().map(|(name, _)| name),
            Some("sys/firmware/efi/efivars/Boot0001-8be4df61-93ca-11d2-aa0d-00e098032b8c")
        );
        assert_eq!(
            captured.evidence,
            [
                "Secure Boot on, setup mode off, audit mode unsaid, deployed mode unsaid",
                "PK 900 bytes, KEK not there, db 24 bytes, dbx not there; 2 boot entries, 2 in the boot order",
                "the boot entries: written over where the check found an identifier of the machine, in 2 places: disk serial in 1 place, partition UUID in 1 place",
                "the Memory Overwrite Request 0x11: the firmware asked to overwrite memory at the next start, an orderly stop never detected by the firmware, its lock unlocked",
            ]
        );
    }

    /// Verifies: M22.33, M4.332. Technique: example. Oracle: specification.
    #[test]
    fn entries_without_identifiers_and_a_variable_that_cannot_be_read_are_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = firmware(
            directory.path(),
            &[(format!("Boot0001-{GLOBAL}"), entry("atomos", [0x22; 16]))],
        );
        // A variable efivarfs lists and will not read: a directory stands
        // in for it.
        std::fs::create_dir_all(machine.path(&format!("{EFIVARS}/KEK-{GLOBAL}")))
            .expect("laid out");
        // And one made and not yet written: no variable.
        std::fs::write(machine.path(&format!("{EFIVARS}/PK-{GLOBAL}")), b"").expect("made");
        let captured = captured(&machine, &Check::of(&[]).expect("searchable"));
        assert_eq!(captured.archive.len(), 1);
        assert_eq!(
            captured.evidence,
            [
                "Secure Boot unsaid, setup mode unsaid, audit mode unsaid, deployed mode unsaid",
                "PK not there, KEK not there, db not there, dbx not there; 1 boot entries, 0 in the boot order",
                "the boot entries held no identifier of the machine",
                "the Memory Overwrite Request not there, its lock not there",
                "1 variables are there and were not read: KEK-8be4df61-93ca-11d2-aa0d-00e098032b8c",
            ]
        );
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test's own scratch files, given the modes the case needs"
    )]
    fn variables_that_do_not_list_are_said() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().expect("a directory");
        let machine = firmware(directory.path(), &[]);
        let at = machine.path(EFIVARS);
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o300)).expect("closed");
        let captured = captured(&machine, &Check::of(&[]).expect("searchable"));
        std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o700)).expect("opened");
        assert_eq!(captured.archive.len(), 0);
        assert_eq!(
            captured.evidence.last().map(String::as_str),
            Some(
                format!(
                    "the variables were not listed: listing the firmware's variables in {}: \
                     Permission denied (os error 13)",
                    at.display()
                )
                .as_str()
            )
        );
    }

    #[test]
    fn a_machine_without_efi_variables_is_unmet() {
        let directory = tempfile::tempdir().expect("a directory");
        let captured = captured(
            &Machine::under(directory.path()),
            &Check::of(&[]).expect("searchable"),
        );
        assert_eq!(
            captured.unmet.as_deref(),
            Some("the machine has no EFI variables (/sys/firmware/efi/efivars is not there)")
        );
        assert!(captured.archive.is_empty());
    }
}
