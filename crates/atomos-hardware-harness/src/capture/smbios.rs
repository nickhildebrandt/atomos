// SPDX-License-Identifier: Apache-2.0

//! `capture smbios`: the firmware's SMBIOS table whole -- the
//! decemberplan's tier 4, #2 -- for a test machine that QEMU plays with the
//! machine's own structures and the firmware inventory's fixture (M17.3).
//!
//! The kernel hands the table over as the firmware laid it out: its entry
//! point (`smbios_entry_point`, the `_SM3_` or `_SM_` anchor with the
//! version and the table's length) and the structures (`DMI`). The table
//! holds the machine's identifiers by its nature -- the system's UUID, the
//! serial numbers and asset tags of the system, the board, the chassis,
//! the processors, the memory modules and the battery, which the privacy
//! check gathers from it ([`super::identifiers`]) -- so it is kept with
//! every identifier the check knows written over ([`Check::scrubbed`]),
//! each length kept so that it still splits into its structures, and the
//! record counts what was taken, by kind. And every field of a structure
//! the standard says identifies one machine is written over by its place,
//! not by a search ([`TEXTS`], [`NUMBERS`]): a serial or an asset tag too
//! short to search for, the system's UUID, and a portable battery's date of
//! make and its serial number in the Smart Battery Data Specification's
//! form -- a number of two bytes, which the kernel shows as the first word
//! of the battery's serial on some machines, the test laptop's
//! (laptopcapture3, 2027-01-02). A table that does not split into its
//! structures, where no field can be found by its place, is not kept. The
//! entry point holds none, and is held to the check as it is. A vendor's own structure (type 128 and
//! on) is kept as the firmware wrote it: what its fields mean no standard
//! says, so an identifier the check does not know that only such a
//! structure holds is not found (decision 0263, "What it does not catch").

use atomos_hardware::smbios::Structure;

use super::Captured;
use super::archive::Archive;
use super::identifiers::SMBIOS_SERIALS;
use super::privacy::{Check, places_said};
use crate::machine::Machine;

/// Where the kernel hands the firmware's table over.
pub const DIRECTORY: &str = "/sys/firmware/dmi/tables";

/// The table's structures.
pub const TABLE: &str = "/sys/firmware/dmi/tables/DMI";

/// Its entry point.
pub const ENTRY_POINT: &str = "/sys/firmware/dmi/tables/smbios_entry_point";

/// The first type a vendor defines (DSP0134 3.7.0, 7.46).
pub const VENDOR: u8 = 128;

/// The strings written over by their place, by type and offset (DSP0134
/// 3.7.0): every serial number and asset tag the check gathers
/// ([`SMBIOS_SERIALS`]), and a portable battery's date of make (7.23,
/// offset 06h). Each byte of the string becomes `0`, its length kept.
pub const TEXTS: [(u8, usize); 13] = {
    let mut texts = [(22, 0x06); 13];
    let mut at = 0;
    while at < SMBIOS_SERIALS.len() {
        texts[at] = SMBIOS_SERIALS[at];
        at += 1;
    }
    texts
};

/// The numbers written over with noughts by their place, by type, offset
/// and length (DSP0134 3.7.0): the system's UUID (7.2, offset 08h), and a
/// portable battery's serial number and date of make in the Smart Battery
/// Data Specification's form (7.23, offsets 10h and 12h, a word each).
pub const NUMBERS: [(u8, usize, usize); 3] = [(1, 0x08, 16), (22, 0x10, 2), (22, 0x12, 2)];

/// The version the entry point `bytes` says: the 64-bit entry point's
/// (`_SM3_`, its major, minor and document revision at 7, 8 and 9) or the
/// 32-bit one's (`_SM_`, its major and minor at 6 and 7); none for any
/// other bytes.
#[must_use]
pub fn version(bytes: &[u8]) -> Option<String> {
    if let Some([major, minor, revision]) =
        bytes.strip_prefix(b"_SM3_").and_then(|rest| rest.get(2..5))
    {
        return Some(format!("{major}.{minor}.{revision}"));
    }
    let [major, minor] = bytes.strip_prefix(b"_SM_")?.get(2..4)? else {
        return None;
    };
    Some(format!("{major}.{minor}"))
}

/// The table captured, scrubbed through `check`.
#[must_use]
pub fn captured(machine: &Machine, check: &Check) -> Captured {
    let table = match std::fs::read(machine.path(TABLE)) {
        Ok(table) => table,
        Err(error) => {
            return Captured {
                unmet: Some(format!(
                    "the firmware's SMBIOS table was not read from {TABLE} ({})",
                    atomos_error::said(&error)
                )),
                ..Captured::default()
            };
        }
    };
    let mut archive = Archive::default();
    let mut evidence = Vec::new();
    let entry_point = std::fs::read(machine.path(ENTRY_POINT));
    match &entry_point {
        Ok(bytes) => {
            evidence.push(version(bytes).map_or_else(
                || {
                    format!(
                        "the entry point ({} bytes) has no anchor of SMBIOS's",
                        bytes.len()
                    )
                },
                |version| format!("SMBIOS {version}, its entry point {} bytes", bytes.len()),
            ));
            archive.put(member(ENTRY_POINT), bytes.clone());
        }
        Err(error) => evidence.push(format!(
            "the entry point was not read from {ENTRY_POINT} ({})",
            atomos_error::said(error)
        )),
    }
    // The table is split before the check's scrub, which writes some
    // identifiers over with noughts that could end a string set early;
    // the scrub keeps every length, so each place is the scrubbed table's
    // too.
    let (mut scrubbed, taken) = check.scrubbed(&table);
    let places = match atomos_hardware::smbios::structures(&table) {
        Ok(structures) => {
            let mut kinds: Vec<u8> = structures.iter().map(|structure| structure.kind).collect();
            let vendors = kinds.iter().filter(|kind| **kind >= VENDOR).count();
            kinds.sort_unstable();
            kinds.dedup();
            evidence.push(format!(
                "the table: {} bytes, {} structures of {} types, {vendors} of them a vendor's own",
                table.len(),
                structures.len(),
                kinds.len()
            ));
            placed(&structures)
        }
        Err(error) => {
            return Captured {
                archive,
                evidence,
                unmet: Some(format!(
                    "the table ({} bytes) does not split into structures, so that no field is found by its place in it, and is not kept: {}",
                    table.len(),
                    atomos_error::said(&error)
                )),
            };
        }
    };
    let mut written = 0;
    for (range, with) in &places {
        if let Some(bytes) = scrubbed.get_mut(range.clone())
            && !already(bytes, *with)
        {
            bytes.fill(*with);
            written += 1;
        }
    }
    evidence.push(places_said(&taken).map_or_else(
        || "the table held no identifier of the machine".to_owned(),
        |places| format!("the table: {places}"),
    ));
    evidence.push(format!(
        "the table: {written} fields that identify the machine written over by their place: its serials, asset tags and UUID, and its batteries' dates of make and serial numbers in the Smart Battery Data Specification's form"
    ));
    archive.put(member(TABLE), scrubbed);
    Captured {
        archive,
        evidence,
        unmet: None,
    }
}

/// Where in the table each field of [`TEXTS`] and [`NUMBERS`] stands in
/// `structures`, and the byte it is written over with: each that the
/// structure is long enough to hold -- a string a field points past is
/// none (dmidecode's `<BAD INDEX>`).
fn placed(structures: &[Structure<'_>]) -> Vec<(std::ops::Range<usize>, u8)> {
    let mut places = Vec::new();
    for structure in structures {
        for (kind, at) in TEXTS {
            if structure.kind == kind
                && let Ok(Some(place)) = structure.place(at)
            {
                places.push((place, b'0'));
            }
        }
        for (kind, at, length) in NUMBERS {
            if structure.kind == kind && structure.formatted.len() >= at + length {
                places.push((structure.at + at..structure.at + at + length, 0));
            }
        }
    }
    places
}

/// Whether `bytes`, a field's, hold nothing to write over with `with`:
/// noughts already, or -- a string -- `0`s with the punctuation and
/// spaces the check's scrub leaves between them.
fn already(bytes: &[u8], with: u8) -> bool {
    bytes.iter().all(|byte| {
        *byte == with || (with == b'0' && (byte.is_ascii_punctuation() || *byte == b' '))
    })
}

/// The member a machine's file `path` is kept as.
fn member(path: &str) -> String {
    path.trim_start_matches('/').to_owned()
}

#[cfg(test)]
mod tests {
    use super::{ENTRY_POINT, TABLE, captured, version};
    use crate::capture::privacy::{Check, Identifier, Kind, Value};
    use crate::machine::Machine;

    /// A structure of `kind` with `formatted` after its header, then
    /// `strings`.
    fn structure(kind: u8, formatted: &[u8], strings: &[&[u8]]) -> Vec<u8> {
        let mut bytes = vec![
            kind,
            u8::try_from(4 + formatted.len()).expect("short"),
            0,
            0,
        ];
        bytes.extend(formatted);
        for text in strings {
            bytes.extend(*text);
            bytes.push(0);
        }
        if strings.is_empty() {
            bytes.push(0);
        }
        bytes.push(0);
        bytes
    }

    /// The system's structure, its serial and its UUID in a GUID's order.
    fn system(uuid: [u8; 16]) -> Vec<u8> {
        let mut formatted = vec![1, 2, 0, 3];
        let mut mixed = uuid;
        mixed[..4].reverse();
        mixed[4..6].reverse();
        mixed[6..8].reverse();
        formatted.extend(mixed);
        structure(1, &formatted, &[b"HP", b"EliteBook", b"5CD1234ABC"])
    }

    /// The machine's UUID.
    const UUID: [u8; 16] = [
        0x4c, 0x4c, 0x45, 0x44, 0x00, 0x30, 0x10, 0x58, 0x80, 0x31, 0xb2, 0xc0, 0x4f, 0x51, 0x4b,
        0x32,
    ];

    /// Verifies: decision 0263 (tier 4's SMBIOS table, its version said).
    /// Technique: equivalence classes of an entry point -- 64-bit, 32-bit,
    /// cut short, of no anchor. Oracle: DSP0134 3.7.0, 5.2.1 and 5.2.2.
    #[test]
    fn the_entry_point_s_version_is_read_from_either_anchor() {
        let mut three = b"_SM3_".to_vec();
        three.extend([0x00, 0x18, 3, 6, 0, 1]);
        assert_eq!(version(&three).as_deref(), Some("3.6.0"));
        let mut two = b"_SM_".to_vec();
        two.extend([0x00, 0x1f, 2, 8]);
        assert_eq!(version(&two).as_deref(), Some("2.8"));
        assert_eq!(version(b"_SM3_\x00"), None);
        assert_eq!(version(b"_SM_\x00\x1f\x02"), None);
        assert_eq!(version(b"_DMI_"), None);
    }

    /// A portable battery's structure (DSP0134 7.23), its serial number
    /// string none, its date of make the string `made` where one is given,
    /// and its serial number and date of make in the Smart Battery Data
    /// Specification's form `serial` and `date`, as the test laptop's
    /// firmware lays one out.
    fn battery(made: Option<&[u8]>, serial: u16, date: u16) -> Vec<u8> {
        let mut formatted = vec![1, 2, if made.is_some() { 4 } else { 0 }, 0];
        formatted.extend([3, 2, 0x0b, 0x14, 0x3c, 0x2d, 0, 0xff]);
        formatted.extend(serial.to_le_bytes());
        formatted.extend(date.to_le_bytes());
        formatted.extend([0, 0x0a, 0, 0, 0, 0]);
        let mut strings: Vec<&[u8]> = vec![b"Primary", b"Maker", b"CELL-1"];
        strings.extend(made);
        structure(22, &formatted, &strings)
    }

    /// A memory module's structure (DSP0134 7.18), its serial number the
    /// string `serial`.
    fn module(serial: &[u8]) -> Vec<u8> {
        let mut formatted = vec![0; 0x24];
        formatted[0x18 - 4] = 1;
        structure(17, &formatted, &[serial])
    }

    /// The table is kept with every identifier the check knows written
    /// over -- a serial and the UUID -- and every field that identifies the
    /// machine written over by its place, where the check finds none: a
    /// module's serial too short to search for, a battery's date of make
    /// and its serial number and date of two bytes; a field already
    /// written over, nought or not in its structure is not counted, and a
    /// vendor's own structure is kept as it is.
    ///
    /// Verifies: decision 0263 (tier 4's SMBIOS table, amended
    /// 2026-12-31). Technique: error guessing, identifiers planted, the
    /// SBDS serial among them (the test laptop's battery holds one).
    /// Oracle: DSP0134 3.7.0's offsets, by hand.
    #[test]
    fn the_table_is_kept_with_the_machine_s_serials_and_uuid_written_over() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        std::fs::create_dir_all(machine.path(super::DIRECTORY)).expect("laid out");
        let mut table = system(UUID);
        let battery_at = table.len();
        table.extend(battery(Some(b"06/01/2024"), 0x1234, 0x58c1));
        let module_at = table.len();
        table.extend(module(b"AB"));
        table.extend(structure(0xdd, &[1], &[b"a vendor's own"]));
        table.extend(structure(127, &[], &[]));
        std::fs::write(machine.path(TABLE), &table).expect("written");
        let mut entry = b"_SM3_".to_vec();
        entry.extend([0x00, 0x18, 3, 6, 0, 1]);
        std::fs::write(machine.path(ENTRY_POINT), &entry).expect("written");
        let check = Check::of(&[
            Identifier::new(Kind::DmiSerial, Value::Text("5CD1234ABC".to_owned()))
                .expect("an identifier"),
            Identifier::new(Kind::ProductUuid, Value::Uuid(UUID)).expect("an identifier"),
        ])
        .expect("searchable");
        let captured = captured(&machine, &check);
        assert_eq!(captured.unmet, None);
        let kept: Vec<(&str, &[u8])> = captured.archive.members().collect();
        let mut wanted = table.clone();
        let serial = wanted
            .windows(10)
            .position(|window| window == b"5CD1234ABC")
            .expect("the serial");
        wanted[serial..serial + 10].copy_from_slice(b"0000000000");
        wanted[8..24].fill(0);
        assert_eq!(
            &wanted[battery_at + 0x10..battery_at + 0x14],
            [0x34, 0x12, 0xc1, 0x58]
        );
        wanted[battery_at + 0x10..battery_at + 0x14].fill(0);
        let made = wanted
            .windows(10)
            .position(|window| window == b"06/01/2024")
            .expect("the date");
        wanted[made..made + 10].copy_from_slice(b"0000000000");
        let short = module_at + 0x24 + 4;
        assert_eq!(&wanted[short..short + 2], b"AB");
        wanted[short..short + 2].copy_from_slice(b"00");
        assert_eq!(
            kept,
            [
                ("sys/firmware/dmi/tables/DMI", wanted.as_slice()),
                (
                    "sys/firmware/dmi/tables/smbios_entry_point",
                    entry.as_slice()
                ),
            ]
        );
        assert_eq!(
            captured.evidence,
            [
                "SMBIOS 3.6.0, its entry point 11 bytes",
                format!(
                    "the table: {} bytes, 5 structures of 5 types, 1 of them a vendor's own",
                    table.len()
                )
                .as_str(),
                "the table: written over where the check found an identifier of the machine, in 2 places: DMI serial in 1 place, product UUID in 1 place",
                "the table: 4 fields that identify the machine written over by their place: its serials, asset tags and UUID, and its batteries' dates of make and serial numbers in the Smart Battery Data Specification's form",
            ]
        );
        // A battery whose words are nought and that names no date, one
        // whose structure is too short to hold them, and a module whose
        // serial is noughts already have none to write over.
        let mut plain = system(UUID);
        plain.extend(battery(None, 0, 0));
        plain.extend(structure(22, &[1, 2, 0, 0], &[b"Primary", b"Maker"]));
        plain.extend(module(b"0000"));
        std::fs::write(machine.path(TABLE), &plain).expect("written");
        let plainly = super::captured(&machine, &check);
        assert_eq!(
            plainly.evidence[3],
            "the table: 0 fields that identify the machine written over by their place: its serials, asset tags and UUID, and its batteries' dates of make and serial numbers in the Smart Battery Data Specification's form"
        );
    }

    /// Verifies: decision 0263 (a capture says what it could not read,
    /// and keeps no table it cannot write over by place). Technique: error
    /// guessing -- no table, a table cut short, no entry point, one of no
    /// anchor. Oracle: the capture's sentences, by hand.
    #[test]
    fn a_table_without_identifiers_an_odd_entry_point_or_none_and_no_table_are_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let check = Check::of(&[]).expect("searchable");
        assert_eq!(
            captured(&machine, &check).unmet.as_deref(),
            Some(
                "the firmware's SMBIOS table was not read from /sys/firmware/dmi/tables/DMI (No such file or directory (os error 2))"
            )
        );
        std::fs::create_dir_all(machine.path(super::DIRECTORY)).expect("laid out");
        std::fs::write(machine.path(TABLE), b"\x01\x02").expect("written");
        let captured_now = captured(&machine, &check);
        assert_eq!(
            captured_now.evidence,
            [
                "the entry point was not read from /sys/firmware/dmi/tables/smbios_entry_point (No such file or directory (os error 2))",
            ]
        );
        assert_eq!(
            captured_now.unmet.as_deref(),
            Some(
                "the table (2 bytes) does not split into structures, so that no field is found by its place in it, and is not kept: a structure's header or formatted area runs past the table's end"
            )
        );
        assert!(captured_now.archive.is_empty());
        std::fs::write(machine.path(ENTRY_POINT), b"_DMI_").expect("written");
        assert_eq!(
            captured(&machine, &check).evidence[0],
            "the entry point (5 bytes) has no anchor of SMBIOS's"
        );
    }
}
