// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29: the build
// states what the Shell is built for and probes nothing. atomos has one
// target (x86_64 Linux, the GNU C library), so no configuration is
// detected; the places a running Shell finds its files are atomos's
// layout; the version is the one atomos states for every program (decision
// 0068, ATOMOS_COMMIT and ATOMOS_COMMIT_DATE, held to their form), and no
// command is run (CONTRIBUTING §3).
// GPLv2 2(a) notice: this file is changed from fish 4.10.0's build.rs.

//! The Shell's build script: states the layout the Shell is installed in,
//! where its sources lie (for a Shell run from its build directory), and
//! its version line, and refuses a statically linked GNU C library.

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

    // The version atomos states for every program (decision 0068): the
    // workspace's, and the commit and its day the tooling states, both or
    // neither, `unknown` where it states none. Each is held to its form
    // (ci/release-identity.ere), so that no value ends a directive to Cargo
    // early or puts anything but a commit and a day into the line.
    println!("cargo:rerun-if-env-changed=ATOMOS_COMMIT");
    println!("cargo:rerun-if-env-changed=ATOMOS_COMMIT_DATE");
    let version = std::env::var("CARGO_PKG_VERSION").unwrap_or_default();
    // A value that is no text is stated and wrong, never taken for unset.
    let stated = |name: &str| {
        std::env::var_os(name).map(|value| {
            value
                .into_string()
                .unwrap_or_else(|value| panic!("{name} {} is no text", value.display()))
        })
    };
    let revision = match (stated("ATOMOS_COMMIT"), stated("ATOMOS_COMMIT_DATE")) {
        (None, None) => "unknown".to_owned(),
        (Some(commit), Some(day)) => {
            assert!(
                is_commit(&commit),
                "ATOMOS_COMMIT {commit:?} is no commit's name: forty hexadecimal digits in lower \
                 case, and `-dirty` after them where the tree was not the commit"
            );
            assert!(
                is_day(&day),
                "ATOMOS_COMMIT_DATE {day:?} is no date: YYYY-MM-DD"
            );
            format!("{commit} {day}")
        }
        _ => panic!(
            "ATOMOS_COMMIT and ATOMOS_COMMIT_DATE state a revision together: one is set without the other"
        ),
    };
    println!("cargo:rustc-env=AOSH_VERSION={version} ({revision})");
    // The language's version, `$FISH_VERSION`, which scripts compare: the
    // release of fish the Shell follows.
    println!("cargo:rustc-env=FISH_BUILD_VERSION=4.10.0");
    println!("cargo:rerun-if-changed=build.rs");
}

/// Whether `written` names a commit: forty hexadecimal digits in lower
/// case, and `-dirty` after them or nothing.
fn is_commit(written: &str) -> bool {
    let name = written.strip_suffix("-dirty").unwrap_or(written);
    name.len() == 40
        && name
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Whether `written` is a day as `YYYY-MM-DD`.
fn is_day(written: &str) -> bool {
    let bytes = written.as_bytes();
    bytes.len() == 10
        && bytes.iter().enumerate().all(|(index, byte)| {
            if index == 4 || index == 7 {
                *byte == b'-'
            } else {
                byte.is_ascii_digit()
            }
        })
}
