// SPDX-License-Identifier: Apache-2.0

//! The sysroot laid from nothing on a machine that has none (zfssysroot,
//! Tests: a clean machine builds from nothing with the one setup step): no
//! store of build results and no sysroot, and the command `cargo xtask
//! setup` runs where the check finds none, `build sysroot`, run as cargo runs
//! it. OpenZFS's userland is built for real in the build sandbox, from
//! Debian's archive at the state `ci/sysroot.lock` names and OpenZFS's own
//! release: behind the network.

use std::path::Path;

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The program cargo built for these tests.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-manual-build");

/// The manual's sources, from where the program finds the workspace.
const MANUAL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../manual");

/// `build sysroot`, with the store under `cache` and the sysroot at `sysroot`:
/// its exit status and what it said.
fn laid(cache: &Path, sysroot: &Path) -> (bool, String) {
    let ran = Run::new(PROGRAM)
        .args(["build", "sysroot"])
        .current_dir(MANUAL)
        .env("XDG_CACHE_HOME", cache)
        .env(atomos_sysroot::VARIABLE, sysroot)
        .timeout(Timeout::Build)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (
        ran.status.success(),
        String::from_utf8_lossy(&ran.stderr).into_owned(),
    )
}

#[test]
fn a_machine_with_no_store_and_no_sysroot_lays_one_as_its_pins_in_one_step() {
    // Requirement: the one setup step lays the sysroot on a machine that
    // has nothing of it, by itself (zfssysroot, item 3 and Tests).
    // Technique: an empty store and no sysroot, the real recipe and the
    // real archive. Oracle: every component's pin, by every file's
    // SHA-256, and what the program said it did.
    let directory = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    let (cache, sysroot) = (
        directory.path().join("cache"),
        directory.path().join("sysroot"),
    );
    let (success, said) = laid(&cache, &sysroot);
    assert!(success, "{said}");
    assert!(
        said.contains(&format!(
            "openzfs {}: built under",
            atomos_modules::zfs::VERSION
        )) && said.contains("laid the sysroot at"),
        "built from nothing: {said}"
    );
    let verified = atomos_sysroot::verified(|name| {
        (name == atomos_sysroot::VARIABLE).then(|| sysroot.clone().into_os_string())
    })
    .unwrap_or_else(|stale| panic!("{}", atomos_error::said(&stale)));
    assert_eq!(verified, sysroot);
    // And found laid, the second time: nothing built.
    let (success, said) = laid(&cache, &sysroot);
    assert!(success, "{said}");
    assert!(said.contains("is every component's pin"), "{said}");
}
