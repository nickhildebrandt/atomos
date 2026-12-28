// SPDX-License-Identifier: Apache-2.0

//! What `atomos-resolver-tls --version` says: the one line every atomos
//! program says, through `atomos_version::Identity` (decision 0068).

use atomos_testkit::run::Run;

#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-resolver-tls"))
        .args(["--version"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-resolver-tls"))
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

#[test]
fn a_call_without_unbound_s_address_is_answered_with_the_usage() {
    for arguments in [&[][..], &["no address"], &["127.0.0.1:8853", "more"]] {
        let out = Run::new(env!("CARGO_BIN_EXE_atomos-resolver-tls"))
            .args(arguments)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(out.status.code(), Some(2), "{arguments:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).starts_with("usage: atomos-resolver-tls "),
            "{out:?}"
        );
    }
}
