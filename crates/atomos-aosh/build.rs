// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31: the build
// states what the Shell is built for and probes nothing. atomos has one
// target (x86_64 Linux, the GNU C library), so no configuration is
// detected; the places a running Shell finds its files are atomos's
// layout; the version line is atomos-version's, as every program's
// (decision 0068), and no command is run (CONTRIBUTING §3).
// GPLv2 2(a) notice: this file is changed from fish 4.10.0's build.rs.

//! The Shell's build script: states the layout the Shell is installed in,
//! where its sources lie (for a Shell run from its build directory), and
//! the release of fish whose language it speaks, and refuses a statically
//! linked GNU C library.

use std::path::Path;

/// What the image lays out: the program in `/usr/bin`, beneath which the
/// Shell finds its own directories by its own name (the coordinator's
/// ruling 7 of 2026-12-29): the language's data in `/usr/share/aosh` and its
/// system configuration in `/etc/aosh`.
const PATHS: [(&str, &str); 3] = [
    ("SYSCONFDIR", "/etc"),
    ("DATADIR", "/usr/share"),
    ("BINDIR", "/usr/bin"),
];

fn main() {
    for (name, value) in PATHS {
        println!("cargo:rustc-env={name}={value}");
    }
    for (said, given) in [
        ("BUILD_TARGET_TRIPLE", "TARGET"),
        ("BUILD_HOST_TRIPLE", "HOST"),
        ("BUILD_PROFILE", "PROFILE"),
    ] {
        let value = std::env::var(given).unwrap_or_default();
        println!("cargo:rustc-env={said}={value}");
    }

    // The GNU C library linked statically crashes in the calls the Shell
    // makes (upstream's guard, kept): the target is held to dynamic linking.
    let environment = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    let features = std::env::var("CARGO_CFG_TARGET_FEATURE").unwrap_or_default();
    assert!(
        !(environment == "gnu" && features.split(',').any(|feature| feature == "crt-static")),
        "the GNU C library linked statically crashes in the Shell's calls: link it dynamically"
    );

    // A build run from its own directory (the tests) finds the language's
    // files beside its manifest. The build's own directory is the one Cargo
    // builds into, read from where it puts this script's output
    // (`<target>/<profile>/build/<package>/out`), so a relative or
    // configured target directory is found as Cargo found it.
    let manifest = std::env::var("CARGO_MANIFEST_DIR").unwrap_or_default();
    let output = std::env::var("OUT_DIR").unwrap_or_default();
    let target = Path::new(&output).ancestors().nth(4).map_or_else(
        || Path::new(&manifest).join("../../target"),
        Path::to_path_buf,
    );
    // Canonical, as the running Shell's own path is when it is compared
    // with it (a target directory reached through a link).
    let target = target.canonicalize().unwrap_or(target);
    println!(
        "cargo:rustc-env=FISH_RESOLVED_BUILD_DIR={}",
        target.display()
    );
    println!("cargo:rustc-env=AOSH_SOURCE_DIR={manifest}");

    // The language's version, `$FISH_VERSION`, which scripts compare: the
    // release of fish the Shell follows.
    println!("cargo:rustc-env=FISH_BUILD_VERSION=4.10.0");
    println!("cargo:rerun-if-changed=build.rs");
}
