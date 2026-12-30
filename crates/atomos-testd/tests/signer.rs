// SPDX-License-Identifier: Apache-2.0

//! `atomos-testd ask-signer`, where no signer listens: what a test's unit
//! says on the console when it cannot ask (roadmap M4.69).

use atomos_testkit::run::Run;

/// Verifies: REQ-TPM-9. Technique: fault-injection. Oracle: specification.
#[test]
fn a_unit_that_cannot_reach_the_signer_says_so_and_fails() {
    assert!(
        !std::path::Path::new(atomos_signer::SOCKET).exists(),
        "a signer listens where the test runs"
    );
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
        .args(["ask-signer", "stranger"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        said.starts_with("SIGNER stranger failed: the signer could not be asked"),
        "{said}"
    );
}

/// Verifies: REQ-TPM-31. Technique: fault-injection. Oracle: specification.
#[test]
fn a_unit_that_cannot_reach_the_signer_to_attest_says_so_and_fails() {
    assert!(
        !std::path::Path::new(atomos_signer::SOCKET).exists(),
        "a signer listens where the test runs"
    );
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
        .args(["ask-signer", "attest", "/run/atomos-test-signer/attesting"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let said = String::from_utf8_lossy(&out.stdout);
    assert!(
        said.starts_with("SIGNER attest failed: the signer could not be asked"),
        "{said}"
    );
}
