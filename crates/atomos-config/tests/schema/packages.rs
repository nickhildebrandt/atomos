// SPDX-License-Identifier: Apache-2.0

//! The packages a file declares, named as Debian names them.

use atomos_config::error::Error;
use atomos_config::read;
use indoc::indoc;

use super::{expect_invalid_body, with_preamble};

#[test]
fn package_names_that_debian_would_reject_are_rejected() {
    // One rule broken per name: "v" is only too short, "Vim" only uppercase.
    for bad in ["v", "Vim", "vim_extra", "vim/1.2", "-vim", "", "vim>=2"] {
        let invalid = expect_invalid_body(&format!("packages:\n  - {bad:?}\n"));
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
        let source = with_preamble(&format!("packages:\n  - {good:?}\n"));
        read("test.yaml", &source).unwrap_or_else(|error| {
            panic!("{good} should parse: {}", atomos_journal::said(&error))
        });
    }
}

#[test]
fn a_bad_package_name_names_the_line_it_is_on() {
    let source = indoc! {"
        name: testbuild
        packages:
          - vim
          - Nope
    "};
    let Error::Invalid(invalid) = read("t.yaml", source).expect_err("rejected") else {
        panic!("expected a validation error");
    };
    assert_eq!(
        invalid.location.line, 4,
        "the second entry is the bad one: {invalid}"
    );
}
