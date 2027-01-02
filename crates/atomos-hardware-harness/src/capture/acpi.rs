// SPDX-License-Identifier: Apache-2.0

//! `capture acpi`: the firmware's ACPI tables -- the decemberplan's tier
//! 4, #3 -- into the private archive alone, for the machine's description
//! offline once it is gone (the DSDT's and SSDTs' devices, the FADT's
//! flags, the low-power idle states).
//!
//! Each table as the kernel hands it over, the firmware's bytes whole:
//! those of `/sys/firmware/acpi/tables`, the data tables below its `data`
//! and those the firmware loaded since it started below `dynamic`. **The
//! Windows product key's table, MSDM, is left out by name** (decision
//! 0263, amended 2026-12-23): the privacy check does not know the key, so
//! it could not find it; a table whose file is named `MSDM` -- the
//! kernel names the second of a signature `MSDM2` -- or whose own
//! signature, its first four bytes, is `MSDM` is not read at all. Every
//! other table is held to the check as it is, never written over: a
//! table's checksum covers its every byte, and one that holds an
//! identifier is withheld alone.

use super::Captured;
use super::archive::Archive;
use crate::machine::Machine;

/// Where the kernel hands the tables over.
pub const DIRECTORY: &str = "/sys/firmware/acpi/tables";

/// The directories of tables below it: the data tables, and those loaded
/// since the firmware started.
pub const BELOW: [&str; 2] = ["data", "dynamic"];

/// The signature of the table the Windows product key is in.
pub const PRODUCT_KEY: &[u8; 4] = b"MSDM";

/// Whether the table whose file is `name` and whose first bytes are
/// `start` is the product key's: named `MSDM` and its number, or signed
/// so.
#[must_use]
pub fn product_key(name: &str, start: &[u8]) -> bool {
    let named = name
        .strip_prefix("MSDM")
        .is_some_and(|number| number.bytes().all(|digit| digit.is_ascii_digit()));
    named || start.starts_with(PRODUCT_KEY)
}

/// The tables captured, MSDM left out.
#[must_use]
pub fn captured(machine: &Machine) -> Captured {
    if !machine.path(DIRECTORY).is_dir() {
        return Captured {
            unmet: Some(format!(
                "the machine shows no ACPI tables ({DIRECTORY} is not there)"
            )),
            ..Captured::default()
        };
    }
    let mut archive = Archive::default();
    let mut left_out = 0;
    let mut unread = Vec::new();
    let directories = std::iter::once(DIRECTORY.to_owned())
        .chain(BELOW.map(|below| format!("{DIRECTORY}/{below}")));
    for directory in directories {
        for name in machine.names(&directory) {
            let path = format!("{directory}/{name}");
            if machine.path(&path).is_dir() {
                continue;
            }
            // Its name alone first: the product key's file is never opened.
            if product_key(&name, &[]) {
                left_out += 1;
                continue;
            }
            match std::fs::read(machine.path(&path)) {
                Ok(bytes) if product_key(&name, &bytes) => left_out += 1,
                Ok(bytes) => archive.put(path.trim_start_matches('/'), bytes),
                Err(_) => unread.push(path),
            }
        }
    }
    let mut evidence = vec![format!(
        "{} tables, {} bytes; {left_out} left out as the Windows product key's (MSDM)",
        archive.len(),
        archive
            .members()
            .map(|(_, bytes)| bytes.len())
            .sum::<usize>()
    )];
    if !unread.is_empty() {
        evidence.push(format!(
            "{} tables are there and were not read: {}",
            unread.len(),
            unread.join(", ")
        ));
    }
    // Only root reads a table: a run that read none kept nothing.
    let unmet = archive.is_empty().then(|| {
        format!(
            "no ACPI table was read: {} there and unread, {left_out} left out",
            unread.len()
        )
    });
    Captured {
        archive,
        evidence,
        unmet,
    }
}

#[cfg(test)]
mod tests {
    use super::{DIRECTORY, captured, product_key};
    use crate::machine::Machine;

    /// A table of `signature`, `length` bytes long.
    fn table(signature: [u8; 4], length: usize) -> Vec<u8> {
        let mut bytes = signature.to_vec();
        bytes.resize(length, 0x5a);
        bytes
    }

    #[test]
    fn the_product_key_s_table_is_known_by_its_name_or_its_signature() {
        assert!(product_key("MSDM", &[]));
        assert!(product_key("MSDM2", &[]));
        assert!(product_key("SSDT3", b"MSDM\x55\x00\x00\x00"));
        assert!(!product_key("MSDMX", b"SSDT"));
        assert!(!product_key("SSDT1", b"SSDT"));
        assert!(!product_key("FACP", b"MS"));
    }

    #[test]
    fn every_table_is_kept_whole_but_the_product_key_s() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        for below in ["data", "dynamic", "dynamic/nested"] {
            std::fs::create_dir_all(machine.path(&format!("{DIRECTORY}/{below}")))
                .expect("laid out");
        }
        let laid = [
            ("DSDT", table(*b"DSDT", 64)),
            ("FACP", table(*b"FACP", 32)),
            ("SSDT1", table(*b"SSDT", 16)),
            ("MSDM", table(*b"MSDM", 85)),
            // A product key's table under another name, as a firmware
            // could have it.
            ("SSDT9", table(*b"MSDM", 85)),
            ("data/BERT", table(*b"BERT", 8)),
            ("dynamic/SSDT12", table(*b"SSDT", 8)),
        ];
        for (name, bytes) in &laid {
            std::fs::write(machine.path(&format!("{DIRECTORY}/{name}")), bytes).expect("written");
        }
        // A table the kernel lists and will not read: a link to itself
        // stands in for it.
        std::os::unix::fs::symlink("HPET", machine.path(&format!("{DIRECTORY}/HPET")))
            .expect("linked");
        let captured = captured(&machine);
        assert_eq!(captured.unmet, None);
        let kept: Vec<(&str, usize)> = captured
            .archive
            .members()
            .map(|(name, bytes)| (name, bytes.len()))
            .collect();
        assert_eq!(
            kept,
            [
                ("sys/firmware/acpi/tables/DSDT", 64),
                ("sys/firmware/acpi/tables/FACP", 32),
                ("sys/firmware/acpi/tables/SSDT1", 16),
                ("sys/firmware/acpi/tables/data/BERT", 8),
                ("sys/firmware/acpi/tables/dynamic/SSDT12", 8),
            ]
        );
        assert!(
            !captured
                .archive
                .members()
                .any(|(_, bytes)| bytes.starts_with(b"MSDM"))
        );
        assert_eq!(
            captured.evidence,
            [
                "5 tables, 128 bytes; 2 left out as the Windows product key's (MSDM)",
                "1 tables are there and were not read: /sys/firmware/acpi/tables/HPET",
            ]
        );
    }

    #[test]
    fn a_machine_without_acpi_tables_or_whose_tables_were_not_read_is_unmet() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        assert_eq!(
            captured(&machine).unmet.as_deref(),
            Some("the machine shows no ACPI tables (/sys/firmware/acpi/tables is not there)")
        );
        std::fs::create_dir_all(machine.path(DIRECTORY)).expect("laid out");
        std::os::unix::fs::symlink("DSDT", machine.path(&format!("{DIRECTORY}/DSDT")))
            .expect("linked");
        std::fs::write(machine.path(&format!("{DIRECTORY}/MSDM")), b"MSDM").expect("written");
        assert_eq!(
            captured(&machine).unmet.as_deref(),
            Some("no ACPI table was read: 1 there and unread, 1 left out")
        );
    }
}
