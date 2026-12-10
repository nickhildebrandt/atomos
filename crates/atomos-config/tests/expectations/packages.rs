// SPDX-License-Identifier: Apache-2.0

//! The packages a file declares, claimed installed and whole.

use atomos_config::expectations::{Check, derive};
use indoc::indoc;

use super::config;

#[test]
fn every_declared_package_is_claimed_installed() {
    let source = indoc! {"
        name: gw
        packages:
          - vim
          - tcpdump
    "};
    let expectations = derive(&config(source));
    for package in ["vim", "tcpdump"] {
        assert!(
            expectations
                .iter()
                .any(|expectation| expectation.id == format!("packages:installed/{package}")),
            "no claim for {package}"
        );
    }
    // dpkg's record of the package, by its whole name: `vim` is not found
    // in the record of `vim-common`.
    let listed = expectations
        .iter()
        .find(|expectation| expectation.id == "packages:listed/vim")
        .expect("the listed claim");
    assert_eq!(
        listed.check,
        Check::FileContains {
            path: "/var/lib/dpkg/status".to_owned(),
            needle: "Package: vim\n".to_owned(),
        }
    );
}

#[test]
fn declaring_packages_claims_none_was_left_half_installed() {
    // The negative half. A package left unpacked but unconfigured reports
    // success from apt and breaks at first boot.
    let source = "name: gw\npackages:\n  - vim\n";
    let expectations = derive(&config(source));
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "packages:none_half_installed")
        .expect("the half-installed claim");
    // Every state dpkg leaves a package in half-way, not only `unpacked`:
    // anything that is not installed, removed with its configuration kept,
    // or not there at all.
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("a yes or no: {:?}", claim.check);
    };
    let script = argv.last().expect("a script");
    assert!(script.contains("db:Status-Status"), "{script}");
    assert!(
        script.contains("grep -qvxE 'installed|config-files|not-installed'"),
        "{script}"
    );
}

#[test]
fn a_file_with_no_packages_makes_no_package_claims() {
    let expectations = derive(&config("name: gw\n"));
    assert!(
        !expectations
            .iter()
            .any(|expectation| expectation.id.starts_with("packages:")),
        "claims must follow from declarations, not exist regardless"
    );
}
