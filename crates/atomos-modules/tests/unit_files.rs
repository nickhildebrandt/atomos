// SPDX-License-Identifier: Apache-2.0

//! The round trip of the one reader and writer of systemd's unit files
//! (roadmap M3.340): every unit and drop-in an example's image holds --
//! what the modules write and what the stand-in image ships -- and
//! systemd's own units of the packages under `tests/fixtures/units/`, read
//! by `atomos_unit_file::UnitFile` and written again from the typed form,
//! read back as the same sections and the same assignments in them.

mod common;

use atomos_modulekit::rootfs::Content;
use atomos_unit_file::UnitFile;
use atomos_unit_file::written::{Part, Unit};

/// The sections of `file`, each its name and its assignments' keys and
/// values.
fn sections_of(file: &UnitFile) -> Vec<(String, Vec<(String, String)>)> {
    file.sections()
        .iter()
        .map(|section| {
            (
                section.name.clone(),
                section
                    .assignments
                    .iter()
                    .map(|assignment| (assignment.key.clone(), assignment.value.clone()))
                    .collect(),
            )
        })
        .collect()
}

/// `text`, the unit file at `path`, read, written again from its typed
/// form and read back: the same sections and assignments, and nothing
/// systemd would pass over.
fn read_back_through_the_typed_form(path: &str, text: &str) {
    let read = UnitFile::read(text)
        .unwrap_or_else(|refused| panic!("{path}: {}", atomos_error::said(&refused)));
    assert_eq!(read.passed_over(), [], "{path}");
    let mut unit = Unit::new();
    for section in read.sections() {
        let mut part = Part::new(section.name.clone());
        for assignment in &section.assignments {
            part.directive(assignment.key.clone(), assignment.value.clone());
        }
        unit.push(part);
    }
    let written = unit
        .text()
        .unwrap_or_else(|unsayable| panic!("{path}: {}", atomos_error::said(&unsayable)));
    let back = UnitFile::read(&written).expect("what is written is read");
    assert_eq!(sections_of(&back), sections_of(&read), "{path}");
}

/// The writer and the reader of unit files agree on every unit
/// the build makes. Technique: every example's every machine. Oracle: the
/// reader, itself held to the pinned systemd.
#[test]
fn every_unit_an_example_s_image_holds_reads_back_through_the_typed_form() {
    let mut units = 0;
    for machine in &common::every_example_machine() {
        let (_, image) = common::example(machine);
        for (path, entry) in image.entries() {
            let in_units = atomos_config::schema::UNIT_DIRECTORIES
                .iter()
                .any(|directory| {
                    path.strip_prefix(directory.trim_start_matches('/'))
                        .is_some_and(|rest| rest.starts_with('/'))
                });
            if let (true, Content::File(bytes)) = (in_units, &entry.content) {
                read_back_through_the_typed_form(
                    &format!("{machine}: /{path}"),
                    &String::from_utf8_lossy(bytes),
                );
                units += 1;
            }
        }
    }
    // Not vacuous: every example's image holds units of the modules'.
    assert!(units > 100, "{units}");
}

/// systemd's own units, as Debian's packages ship them, read and
/// written again as they are. Technique: every unit of the fixtures.
/// Oracle: the reader, itself held to the pinned systemd.
#[test]
fn systemd_s_own_units_read_back_through_the_typed_form() {
    let units = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/units");
    let mut read = 0;
    for entry in std::fs::read_dir(&units).expect("the fixtures") {
        let path = entry.expect("a fixture").path();
        let text = std::fs::read_to_string(&path).expect("a unit");
        read_back_through_the_typed_form(&path.display().to_string(), &text);
        read += 1;
    }
    assert!(read >= 10, "{read}");
}
