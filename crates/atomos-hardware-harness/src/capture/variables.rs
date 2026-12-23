// SPDX-License-Identifier: Apache-2.0

//! `capture variables`: the firmware's Secure Boot and boot variables --
//! the decemberplan's #14, for an OVMF variable store in the machine's
//! own key state (`atomos_qemu::variables`, M4.26, M17.3) and the seeds of
//! `read_load_option` and `read_variables`.
//!
//! Read from efivarfs, each file the variable's four bytes of attributes
//! and then its data, as the firmware keeps it; an allowlist alone, by
//! name and vendor GUID ([`GLOBAL`], [`SECURITY`]), so that no vendor's
//! own variable -- and never the Windows product key's table -- is read:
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
//!   kind.

use super::Captured;
use super::archive::Archive;
use super::privacy::{Check, Finding, places_said};
use crate::machine::Machine;

/// Where efivarfs is mounted.
pub const DIRECTORY: &str = "/sys/firmware/efi/efivars";

/// `EFI_GLOBAL_VARIABLE`: the vendor GUID of the variables UEFI defines.
pub const GLOBAL: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";

/// `EFI_IMAGE_SECURITY_DATABASE_GUID`: the vendor GUID of the signature
/// databases.
pub const SECURITY: &str = "d719b2cb-3d3a-4596-a3bc-dad00e67656f";

/// The variables of [`GLOBAL`] read, besides the boot entries.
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

/// The variables of [`SECURITY`] read: the signature databases.
pub const SECURITY_NAMES: [&str; 4] = ["db", "dbx", "dbt", "dbr"];

/// The keys and databases whose sizes the record says.
pub const DATABASES: [&str; 4] = ["PK", "KEK", "db", "dbx"];

/// How many bytes of a variable's file are its attributes.
pub const ATTRIBUTES: usize = 4;

/// How an efivarfs file named `file` is read: as it is, as a boot entry
/// with the machine's identifiers taken out, or not at all.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Read {
    /// Kept as it is, and held to the check.
    Whole,
    /// A boot entry, scrubbed.
    Entry,
}

/// How the variable whose efivarfs file is `file` is read; none where it
/// is of no name and vendor the allowlist holds.
#[must_use]
pub fn read_as(file: &str) -> Option<Read> {
    let (name, vendor) = file.split_at_checked(file.len().checked_sub(GLOBAL.len() + 1)?)?;
    let vendor = vendor.strip_prefix('-')?;
    match vendor {
        GLOBAL if GLOBAL_NAMES.contains(&name) => Some(Read::Whole),
        GLOBAL if is_entry(name) => Some(Read::Entry),
        SECURITY if SECURITY_NAMES.contains(&name) => Some(Read::Whole),
        _ => None,
    }
}

/// Whether `name` is a boot entry's: `Boot` and four hexadecimal digits,
/// in capitals as UEFI writes them (section 3.3).
#[must_use]
pub fn is_entry(name: &str) -> bool {
    name.strip_prefix("Boot").is_some_and(|number| {
        number.len() == 4
            && number
                .bytes()
                .all(|digit| digit.is_ascii_digit() || (b'A'..=b'F').contains(&digit))
    })
}

/// A state variable's word, from its file's `bytes`: `on` or `off` by its
/// one byte of data, `unsaid` where it is not there or holds another.
#[must_use]
pub fn state(bytes: Option<&[u8]>) -> &'static str {
    match bytes.and_then(|bytes| bytes.get(ATTRIBUTES..)) {
        Some([1]) => "on",
        Some([0]) => "off",
        _ => "unsaid",
    }
}

/// The variables captured, each boot entry held to `check` and scrubbed.
#[must_use]
pub fn captured(machine: &Machine, check: &Check) -> Captured {
    if !machine.path(DIRECTORY).is_dir() {
        return Captured {
            unmet: Some(format!(
                "the machine has no EFI variables ({DIRECTORY} is not there)"
            )),
            ..Captured::default()
        };
    }
    let mut archive = Archive::default();
    let mut entries = 0;
    let mut unread = Vec::new();
    let mut taken: Vec<Finding> = Vec::new();
    for file in machine.names(DIRECTORY) {
        let Some(read) = read_as(&file) else {
            continue;
        };
        let path = format!("{DIRECTORY}/{file}");
        let Ok(bytes) = std::fs::read(machine.path(&path)) else {
            unread.push(file);
            continue;
        };
        let member = path.trim_start_matches('/').to_owned();
        match read {
            Read::Whole => archive.put(member, bytes),
            Read::Entry => {
                entries += 1;
                let (scrubbed, findings) = check.scrubbed(&bytes);
                taken.extend(findings);
                archive.put(member, scrubbed);
            }
        }
    }
    let variable = |name: &str, vendor: &str| {
        archive
            .members()
            .find(|(member, _)| member.ends_with(&format!("/{name}-{vendor}")))
            .map(|(_, bytes)| bytes.to_vec())
    };
    let order =
        variable("BootOrder", GLOBAL).map_or(0, |bytes| bytes.len().saturating_sub(ATTRIBUTES) / 2);
    let sizes: Vec<String> = DATABASES
        .iter()
        .map(|name| {
            let vendor = if *name == "db" || *name == "dbx" {
                SECURITY
            } else {
                GLOBAL
            };
            variable(name, vendor).map_or_else(
                || format!("{name} not there"),
                |bytes| format!("{name} {} bytes", bytes.len().saturating_sub(ATTRIBUTES)),
            )
        })
        .collect();
    let mut evidence = vec![
        format!(
            "Secure Boot {}, setup mode {}, audit mode {}, deployed mode {}",
            state(variable("SecureBoot", GLOBAL).as_deref()),
            state(variable("SetupMode", GLOBAL).as_deref()),
            state(variable("AuditMode", GLOBAL).as_deref()),
            state(variable("DeployedMode", GLOBAL).as_deref()),
        ),
        format!(
            "{}; {entries} boot entries, {order} in the boot order",
            sizes.join(", ")
        ),
        places_said(&taken).map_or_else(
            || "the boot entries held no identifier of the machine".to_owned(),
            |places| format!("the boot entries: {places}"),
        ),
    ];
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
    use super::{GLOBAL, Read, SECURITY, captured, is_entry, read_as, state};
    use crate::capture::privacy::{Check, Identifier, Kind, Value};
    use crate::machine::Machine;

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
        std::fs::create_dir_all(machine.path(super::DIRECTORY)).expect("laid out");
        for (file, bytes) in variables {
            std::fs::write(machine.path(&format!("{}/{file}", super::DIRECTORY)), bytes)
                .expect("written");
        }
        machine
    }

    #[test]
    fn only_the_allowlist_s_variables_are_read_and_boot_entries_by_four_capital_digits() {
        assert_eq!(read_as(&format!("SecureBoot-{GLOBAL}")), Some(Read::Whole));
        assert_eq!(read_as(&format!("dbx-{SECURITY}")), Some(Read::Whole));
        assert_eq!(read_as(&format!("Boot0003-{GLOBAL}")), Some(Read::Entry));
        assert_eq!(read_as(&format!("Boot000A-{GLOBAL}")), Some(Read::Entry));
        for file in [
            format!("Boot000a-{GLOBAL}"),
            format!("Boot00003-{GLOBAL}"),
            format!("BootXYZW-{GLOBAL}"),
            format!("Boot0001-{SECURITY}"),
            format!("db-{GLOBAL}"),
            format!("PK-{SECURITY}"),
            // A vendor's own: HP's, and the shim's MOK list.
            format!("HpBiosSettings-{GLOBAL}x"),
            "MokListRT-605dab50-e046-4300-abb6-3dd810dd8b23".to_owned(),
            "short".to_owned(),
            format!("SecureBoot_{GLOBAL}"),
        ] {
            assert_eq!(read_as(&file), None, "{file}");
        }
        assert!(is_entry("BootFFFF"));
        assert!(!is_entry("Boot"));
        assert!(!is_entry("Driver0001"));
    }

    #[test]
    fn a_state_variable_is_on_off_or_unsaid() {
        assert_eq!(state(Some(&[6, 0, 0, 0, 1][..])), "on");
        assert_eq!(state(Some(&[6, 0, 0, 0, 0][..])), "off");
        assert_eq!(state(Some(&[6, 0, 0, 0, 2][..])), "unsaid");
        assert_eq!(state(Some(&[6, 0, 0, 0, 1, 1][..])), "unsaid");
        assert_eq!(state(Some(&[6, 0][..])), "unsaid");
        assert_eq!(state(None), "unsaid");
    }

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
        assert_eq!(captured.archive.len(), 7);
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
            ]
        );
    }

    #[test]
    fn entries_without_identifiers_and_a_variable_that_cannot_be_read_are_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = firmware(
            directory.path(),
            &[(format!("Boot0001-{GLOBAL}"), entry("atomos", [0x22; 16]))],
        );
        // A variable efivarfs lists and will not read: a directory stands
        // in for it.
        std::fs::create_dir_all(machine.path(&format!("{}/KEK-{GLOBAL}", super::DIRECTORY)))
            .expect("laid out");
        let captured = captured(&machine, &Check::of(&[]).expect("searchable"));
        assert_eq!(captured.archive.len(), 1);
        assert_eq!(
            captured.evidence,
            [
                "Secure Boot unsaid, setup mode unsaid, audit mode unsaid, deployed mode unsaid",
                "PK not there, KEK not there, db not there, dbx not there; 1 boot entries, 0 in the boot order",
                "the boot entries held no identifier of the machine",
                "1 variables are there and were not read: KEK-8be4df61-93ca-11d2-aa0d-00e098032b8c",
            ]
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
