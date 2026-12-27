// SPDX-License-Identifier: Apache-2.0

//! The test harness's words that take a test's directory away, as the
//! shipped binary reads them. Its warden runs in a namespace of the build
//! sandbox's ids, which `newuidmap` maps from the person's subordinate IDs:
//! a map a user namespace of the test's own refuses. So this target is
//! listed whole in `ci/machine-bound.tsv` and runs on the machine's
//! network, in every stage that runs the tests (§5d rule 33).

#[expect(
    dead_code,
    reason = "the one way a test starts atomos: this target asks only its warden"
)]
mod common;

/// The words the test harness asks `atomos` with to take a test's directory
/// away (`atomos_testkit::qemu::TAKEN_AWAY_BY`), read by the real grammar:
/// the hidden `__sandbox`, a path and `take-away`. The directory is one the
/// tester cannot remove -- a file in a directory nobody may change -- so it
/// is gone only where the shipped binary started its warden, in a namespace
/// where the tester is root. Under `no_new_privs`, where the subordinate ids
/// cannot be mapped, that warden has the tester's own id alone, which is
/// all a tree of the tester's own needs (roadmap M24.6): taken away there
/// too; and asked again, one that is not there taken away already.
#[test]
fn the_harness_s_words_take_a_test_s_directory_away() {
    use std::os::unix::fs::PermissionsExt as _;
    let temporary = tempfile::Builder::new()
        .prefix("atomos-take-away-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let left = temporary.path().join("left");
    std::fs::create_dir_all(left.join("shut")).expect("a directory");
    std::fs::write(left.join("shut/file"), b"x").expect("a file");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test shuts the directory it just made to provoke a refusal"
    )]
    std::fs::set_permissions(left.join("shut"), std::fs::Permissions::from_mode(0o500))
        .expect("shut");
    assert_eq!(
        std::fs::remove_dir_all(&left)
            .expect_err("not the tester's to remove")
            .kind(),
        std::io::ErrorKind::PermissionDenied
    );
    let [sandbox, take_away] = atomos_testkit::qemu::TAKEN_AWAY_BY;
    let path = left.to_str().expect("a path in text");

    let unmapped = atomos_testkit::run::Run::new(atomos_testkit::run::SETPRIV)
        .env(atomos_testkit::run::STATE_HOME, common::state())
        .args([
            std::ffi::OsStr::new("--no-new-privs"),
            common::released::alone().as_os_str(),
            std::ffi::OsStr::new(sandbox),
            std::ffi::OsStr::new(path),
            std::ffi::OsStr::new(take_away),
        ])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        unmapped.status.success(),
        "{}",
        String::from_utf8_lossy(&unmapped.stderr)
    );
    assert!(!left.exists(), "taken away under no_new_privs");

    std::fs::create_dir_all(left.join("shut")).expect("a directory");
    std::fs::write(left.join("shut/file"), b"x").expect("a file");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test shuts the directory it just made so only a warden removes it"
    )]
    std::fs::set_permissions(left.join("shut"), std::fs::Permissions::from_mode(0o500))
        .expect("shut");
    for asked in ["a directory only its warden may remove", "nothing"] {
        let out = common::atomos()
            .args([sandbox, path, take_away])
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(
            out.status.success(),
            "{asked}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(!left.exists(), "{asked}: still there");
    }
}
