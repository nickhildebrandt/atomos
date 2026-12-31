// SPDX-License-Identifier: Apache-2.0

//! The packages a file declares, named as Debian names them.

use atomos_config::error::Error;
use indoc::indoc;

use crate::common::projects::alone;
use crate::common::refusals::expect_invalid;

#[test]
fn package_names_that_debian_would_reject_are_rejected() {
    // One rule broken per name: "v" is only too short, "Vim" only uppercase.
    for bad in ["v", "Vim", "vim_extra", "vim/1.2", "-vim", "", "vim>=2"] {
        let invalid = expect_invalid(&format!("packages:\n  - {bad:?}\n"));
        assert_eq!(invalid.field, "packages", "for {bad:?}");
    }
}

#[test]
fn real_package_names_are_accepted() {
    for good in [
        "vim",
        "g++",
        "lib32z1",
        "python3.13",
        "ca-certificates",
        "7zip",
    ] {
        alone(&format!("packages:\n  - {good:?}\n"))
            .unwrap_or_else(|error| panic!("{good} should parse: {}", atomos_error::said(&error)));
    }
}

#[test]
fn a_bad_package_name_names_the_line_it_is_on() {
    let source = indoc! {"
        packages:
          - vim
          - Nope
    "};
    let Error::Invalid(invalid) = alone(source).expect_err("rejected") else {
        panic!("expected a validation error");
    };
    assert_eq!(
        invalid.location.line, 3,
        "the second entry is the bad one: {invalid}"
    );
}

#[test]
fn udisks_beside_polkit_s_daemon_is_refused_at_the_entry_that_makes_the_pair() {
    // Decision 0203, the coordinator's ruling of 2026-12-24: udisks asks
    // polkit one action for a check, a repair and a label alike, so with
    // polkit's daemon a seated person would repair a medium as root.
    for (source, line) in [
        ("packages:\n  - udisks2\n  - vim\n  - polkitd\n", 4),
        ("packages:\n  - polkitd\n  - udisks2\n", 3),
    ] {
        let invalid = expect_invalid(source);
        assert_eq!(invalid.field, "packages", "{source:?}");
        assert_eq!(invalid.location.line, line, "{source:?}");
        assert_eq!(
            invalid.problem,
            format!(
                "udisks2 beside polkitd: {}",
                atomos_config::expectations::UDISKS_BESIDE_POLKIT
            )
        );
        assert!(
            invalid
                .problem
                .contains("e2fsck and fsck.exfat run in udisksd's own context"),
            "{}",
            invalid.problem
        );
        assert_eq!(invalid.expected, "udisks2 or polkitd, not both");
        assert_eq!(
            invalid.remedy,
            "leave out polkitd, so that udisks answers its root alone, or udisks2"
        );
    }
    // Each alone is a machine like any other.
    for alone_one in ["udisks2", "polkitd"] {
        alone(&format!("packages:\n  - {alone_one}\n"))
            .unwrap_or_else(|error| panic!("{alone_one}: {}", atomos_error::said(&error)));
    }
}

/// Verifies: REQ-ENV-42. Technique: partition -- `uidmap` alone, among
/// others, and a name that only begins as it. Oracle: decision 0325 as
/// amended 2026-12-30 -- shadow's `newuidmap` and `newgidmap` are
/// set-user-ID root, and no file of an image raises a privilege.
#[test]
fn debian_s_set_id_mapper_is_refused_at_its_line_naming_the_decision() {
    for (source, line) in [
        ("packages:\n  - uidmap\n", 2),
        ("packages:\n  - vim\n  - git\n  - uidmap\n", 4),
    ] {
        let invalid = expect_invalid(source);
        assert_eq!(invalid.field, "packages", "{source}");
        assert_eq!(invalid.location.line, line, "{source}");
        assert!(
            invalid
                .problem
                .contains("decision 0325 as amended 2026-12-30")
                && invalid.remedy.contains("atomos's own newuidmap"),
            "{invalid:?}"
        );
    }
    alone("packages:\n  - uidmap-tools\n")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}
