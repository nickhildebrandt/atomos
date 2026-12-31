// SPDX-License-Identifier: Apache-2.0

//! atomos's OVMF as what lays it and what starts it read it: its files where
//! the recipe puts them, the record of its start-up IPI resend beside its
//! firmware, and the commit decision 0300's exception names.

use atomos_modulekit::recipes::Ovmf;

/// Requirement: the record of the resend lies beside the firmware the
/// recipe puts, in the one directory the sysroot takes the firmware's
/// files from, so that the sysroot lays both and a test machine's host
/// finds the record where it finds the firmware (ovmfsipi test (a)).
/// Technique: specification-based. Oracle: the recipe's own list of what
/// it puts.
#[test]
fn the_record_lies_beside_the_firmware_the_recipe_puts() {
    let [(_, firmware), (_, variables)] = Ovmf::MADE;
    assert_eq!(
        atomos_modules::ovmf::RECORD,
        format!(
            "{}.record",
            firmware.strip_suffix(".fd").expect("a flash image")
        )
    );
    for put in [firmware, variables, atomos_modules::ovmf::RECORD] {
        assert_eq!(
            put.rsplit_once('/').map(|(directory, _)| directory),
            Some("usr/share/OVMF"),
            "{put}"
        );
    }
}

/// Requirement: the firmware is built from the last of edk2's three
/// commits decision 0300's exception names, and from no other release
/// (D-20261229-1353-2). Technique: specification-based. Oracle: the
/// ruling's hash, `60c71ec6935d309e7fb85b0ec2342cc44046840a`.
#[test]
fn ovmf_is_the_commit_the_exception_names() {
    assert_eq!(
        atomos_modules::ovmf::VERSION,
        "60c71ec6935d309e7fb85b0ec2342cc44046840a"
    );
    assert_eq!(atomos_modules::ovmf::ID.to_string(), "ovmf");
}
