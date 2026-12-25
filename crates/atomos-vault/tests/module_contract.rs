// SPDX-License-Identifier: Apache-2.0

//! This crate's half of the module contract (CONTRIBUTING.md, "The module
//! contract"): the tests of it a row of the contract names -- of the k3s
//! module's oracle, OpenSSL reading each cluster authority where it is
//! made -- are here, as `atomos_testkit::module_contract::ELSEWHERE`
//! names them. `atomos-modules`' own test holds each row to that list
//! and reads none of this crate's tests (CONTRIBUTING.md 5d rule 7).

use std::path::Path;

/// Verifies: REQ-CI-50. Technique: partition. Oracle: specification.
///
/// The specification is the module contract's rows, as the harness lists
/// this crate's tests in them.
#[test]
fn every_test_of_this_crate_the_module_contract_names_is_here() {
    let tests = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let absent = atomos_testkit::module_contract::absent(env!("CARGO_PKG_NAME"), &tests);
    assert!(
        absent.is_empty(),
        "tests the module contract names that this crate's tests do not define -- name a \
         renamed one anew in atomos-testkit's module_contract::ELSEWHERE and in atomos-modules' \
         tests/contract.rs: {absent:?}"
    );
}
