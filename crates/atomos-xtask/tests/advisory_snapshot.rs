// SPDX-License-Identifier: Apache-2.0

//! The advisory snapshot's refresh (`cargo xtask schedule run
//! advisory-snapshot`, CONTRIBUTING section 10) keeps, beside the
//! database, crates.io's index entries of the crates adopted code follows:
//! the yanked check of the deps stage reads them, and no fetch of the
//! workspace's brings them. Run end to end by the driver's program, on a
//! home of the test's own, with `cargo-deny` and `cargo-audit` stand-ins
//! that do what the refresh asks of them without the network, and a
//! checkout whose manifests declare two adopted crates and whose
//! `rust-toolchain.toml` pins a release. The cases are those the shell's
//! job was held to (`ci/advisory-snapshot.py`, block laneuids), each kept.

use std::path::{Path, PathBuf};
use std::process::{Child, Output, Stdio};
use std::time::Duration;

use atomos_testkit::timeout::Timeout;

/// The driver's program, as cargo built it for these tests.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-xtask");

/// `cargo-deny fetch db`'s stand-in: one copy of the database, where the
/// configuration's `db-path` names.
const DENY: &str = r#"#!/bin/sh
while [ $# -gt 0 ]; do
    [ "$1" = --config ] && config=$2
    shift
done
db=$(sed -n 's/^db-path = "\(.*\)"$/\1/p' "$config")
mkdir -p "$db/advisory-db-0123456789abcdef/crates"
"#;

/// `cargo audit`'s stand-in: the index entry of every crate of the lock
/// `--file` names, where cargo keeps it under `CARGO_HOME`, and the Rust
/// release it was run with and whether rustup may install one -- or, told
/// so, none, and a failure, as a run without the network ends.
const AUDIT: &str = r#"#!/bin/sh
while [ $# -gt 0 ]; do
    [ "$1" = --file ] && lock=$2
    shift
done
if [ -n "$STAND_IN_OFFLINE" ]; then
    echo "error: couldn't fetch the index" >&2
    exit 1
fi
echo "$RUSTUP_TOOLCHAIN $RUSTUP_AUTO_INSTALL" >"$CARGO_HOME/release"
cache="$CARGO_HOME/registry/index/index.crates.io-1949cf8c6b5b557f/.cache"
sed -n 's/^name = "\(.*\)"$/\1/p' "$lock" | while read -r name; do
    mkdir -p "$cache/st/an" && echo "$name" >"$cache/st/an/$name"
done
"#;

/// The checkout's adopted crates, each its manifest: the versions adopted
/// code follows, as each declares them.
const ADOPTED: [(&str, &str); 2] = [
    (
        "crates/atomos-multiprecision/Cargo.toml",
        "[package]\nname = \"atomos-multiprecision\"\n\n[package.metadata.atomos.origin]\nkind = \"adopted\"\n\n\
         [[package.metadata.atomos.origin.upstream]]\nchecksum = \"0000000000000000000000000000000000000000000000000000000000000000\"\n\
         follows = \"1.28.0\"\nlicence = \"LGPL-3.0+\"\nname = \"rug\"\nsource = \"crates.io\"\nversion = \"1.27.0\"\n",
    ),
    (
        "crates/atomos-event-loop/Cargo.toml",
        "[package]\nname = \"atomos-event-loop\"\n\n[package.metadata.atomos.origin]\nkind = \"adopted\"\n\n\
         [[package.metadata.atomos.origin.upstream]]\nchecksum = \"1111111111111111111111111111111111111111111111111111111111111111\"\n\
         follows = \"0.14.3\"\nlicence = \"MIT\"\nname = \"calloop\"\nsource = \"crates.io\"\nversion = \"0.14.3\"\n",
    ),
];

/// A lock handed to `--adopted`: a crate more, and a newer version of one
/// recorded.
const HANDED: &str = r#"version = 4

[[package]]
name = "gmp-mpfr-sys"
version = "1.6.8"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "rug"
version = "1.29.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;

/// The place the test's refreshes run in: a home, the stand-ins, and a
/// checkout.
struct Place {
    directory: tempfile::TempDir,
}

impl Place {
    /// A home of the test's own, the stand-ins and the checkout made.
    fn new() -> Self {
        let place = Self {
            directory: tempfile::tempdir().expect("a directory of the test's own"),
        };
        for made in [place.home(), place.bin(), place.checkout().join("ci")] {
            std::fs::create_dir_all(made).expect("a directory");
        }
        atomos_testkit::executable::write(place.bin().join("cargo-deny"), DENY, 0o755);
        atomos_testkit::executable::write(place.bin().join("cargo-audit"), AUDIT, 0o755);
        for (manifest, text) in ADOPTED {
            let manifest = place.checkout().join(manifest);
            std::fs::create_dir_all(manifest.parent().expect("a crate's directory"))
                .expect("a crate's directory");
            std::fs::write(manifest, text).expect("a manifest");
        }
        std::fs::write(
            place.checkout().join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.100.1\"\n",
        )
        .expect("rust-toolchain.toml");
        place
    }

    /// The test's home.
    fn home(&self) -> PathBuf {
        self.directory.path().join("home")
    }

    /// Where the stand-ins are, first on the `PATH`.
    fn bin(&self) -> PathBuf {
        self.directory.path().join("bin")
    }

    /// The checkout.
    fn checkout(&self) -> PathBuf {
        self.directory.path().join("checkout")
    }

    /// The snapshot's place.
    fn snapshot(&self) -> PathBuf {
        self.home().join(".cargo/advisory-dbs")
    }

    /// The refresh with `arguments` after `schedule run
    /// advisory-snapshot`, started: the home the test's, the stand-ins
    /// first on the `PATH`, cargo audit offline where `offline` says.
    fn start(&self, arguments: &[&Path], offline: bool) -> Child {
        let mut command = atomos_testkit::run::command(PROGRAM);
        command
            .args(["schedule", "run", "advisory-snapshot"])
            .args(arguments)
            .current_dir(self.directory.path())
            .env("HOME", self.home())
            .env(
                "PATH",
                format!(
                    "{}:{}",
                    self.bin().display(),
                    std::env::var("PATH").unwrap_or_default()
                ),
            )
            .env_remove("CARGO_HOME")
            .env_remove("RUSTUP_HOME")
            .env_remove("STAND_IN_OFFLINE")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if offline {
            command.env("STAND_IN_OFFLINE", "1");
        }
        command.spawn().expect("the program starts")
    }

    /// The refresh with `arguments`, run to its end within a minute: its
    /// status and what it said.
    fn run(&self, arguments: &[&Path], offline: bool) -> (i32, String) {
        let child = self.start(arguments, offline);
        assert!(
            atomos_testkit::run::ended(&child, Timeout::Start).expect("the refresh is waited for"),
            "the refresh did not end within {:?}",
            Timeout::Start.duration()
        );
        said(&child.wait_with_output().expect("the refresh is reaped"))
    }
}

/// A run's status and everything it said.
fn said(out: &Output) -> (i32, String) {
    (
        out.status.code().expect("the refresh ends by itself"),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// The refreshed entries' directories in `place`, by name.
fn kept(place: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(place)
        .expect("the snapshot's place reads")
        .map(|entry| entry.expect("an entry reads").file_name())
        .filter_map(|name| name.into_string().ok())
        .filter(|name| name.starts_with(".atomos-index-"))
        .collect();
    names.sort();
    names
}

/// Where the link `atomos-index` points, by name.
fn linked(place: &Path) -> String {
    std::fs::read_link(place.join("atomos-index"))
        .expect("atomos-index is a link")
        .into_os_string()
        .into_string()
        .expect("a name in UTF-8")
}

/// The file `name` of the entries now linked, read.
fn entry(place: &Path, name: &str) -> String {
    std::fs::read_to_string(place.join("atomos-index").join(name))
        .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)))
}

/// Verifies: REQ-CI-1, REQ-CI-2, REQ-CI-3, REQ-CI-4, REQ-CI-6, REQ-CI-7.
/// Technique: scenario -- a refresh given a checkout, the timer's refresh,
/// a lock and a release handed over, a release that is none, a fetch
/// without the network. Oracle: specification -- a refresh given a
/// checkout fetches the index entries of its adopted crates with the Rust
/// release it pins, and records both; the timer's refresh, which has no
/// checkout, fetches the recorded ones anew with the release recorded; a
/// lock and a release handed over are merged in, a version given replacing
/// one recorded; the link is replaced whole, the entries before it kept
/// for a reader still in them and older ones removed; a fetch that brings
/// no entry fails, naming the crates, and leaves the link where it was --
/// and the database stamped.
#[test]
fn the_refresh_keeps_the_index_entries_the_yanked_check_reads() {
    let at = Place::new();
    let place = at.snapshot();
    let checkout = at.checkout();
    let calloop = "registry/index/index.crates.io-1949cf8c6b5b557f/.cache/st/an/calloop";

    let (status, said) = at.run(&[&checkout], false);
    assert_eq!(status, 0, "{said}");
    let recorded =
        std::fs::read_to_string(place.join("atomos-index.lock")).expect("the recorded crates");
    assert!(
        recorded.starts_with("# toolchain = \"1.100.1\"\n")
            && recorded.contains("name = \"calloop\"\nversion = \"0.14.3\"")
            && recorded.contains("name = \"rug\"\nversion = \"1.28.0\""),
        "{recorded}"
    );
    let first = linked(&place);
    assert_eq!(entry(&place, calloop), "calloop\n");
    assert_eq!(
        entry(&place, "release"),
        "1.100.1 0\n",
        "fetched with the release pinned"
    );
    assert_eq!(kept(&place), std::slice::from_ref(&first));
    assert!(place.join("atomos-refreshed").is_file(), "no stamp");
    assert!(
        said.contains("the index entries of 2 crate(s) refreshed"),
        "{said}"
    );

    // The timer's refresh: no checkout, the recorded crates and release.
    let (status, said) = at.run(&[], false);
    assert_eq!(status, 0, "{said}");
    let second = linked(&place);
    assert_ne!(second, first);
    assert_eq!(entry(&place, "release"), "1.100.1 0\n");
    let mut both = vec![first.clone(), second.clone()];
    both.sort();
    assert_eq!(kept(&place), both, "the entries before are kept");

    // A lock and a release handed over, as a gate host's account is.
    let handed = at.directory.path().join("handed.lock");
    std::fs::write(&handed, HANDED).expect("the handed lock");
    let (status, said) = at.run(
        &[Path::new("--adopted"), &handed, Path::new("1.101.0")],
        false,
    );
    assert_eq!(status, 0, "{said}");
    let recorded =
        std::fs::read_to_string(place.join("atomos-index.lock")).expect("the recorded crates");
    assert!(
        recorded.starts_with("# toolchain = \"1.101.0\"\n")
            && recorded.contains("name = \"calloop\"\nversion = \"0.14.3\"")
            && recorded.contains("name = \"gmp-mpfr-sys\"\nversion = \"1.6.8\"")
            && recorded.contains("name = \"rug\"\nversion = \"1.29.0\""),
        "{recorded}"
    );
    assert_eq!(entry(&place, "release"), "1.101.0 0\n");
    let third = linked(&place);
    let mut last = vec![second.clone(), third.clone()];
    last.sort();
    assert_eq!(kept(&place), last, "older entries go");
    // A release that is none: a usage error, §10's exit code.
    let (status, said) = at.run(&[Path::new("--adopted"), &handed, Path::new("1.x")], false);
    assert_eq!(status, 3, "{said}");
    assert!(said.contains("1.x is no Rust release"), "{said}");
    // A lock handed over that is not there: the refresh fails, naming it.
    let (status, said) = at.run(
        &[
            Path::new("--adopted"),
            &at.directory.path().join("missing.lock"),
            Path::new("1.101.0"),
        ],
        false,
    );
    assert_eq!(status, 1, "{said}");
    assert!(said.contains("missing.lock could not be written"), "{said}");

    // Offline: the database stamped, the entries' fetch failed and said.
    std::fs::remove_file(place.join("atomos-refreshed")).expect("the stamp removed");
    let (status, said) = at.run(&[], true);
    assert_eq!(status, 1, "{said}");
    assert!(
        said.contains("the index entries of calloop, gmp-mpfr-sys, rug could not be fetched"),
        "{said}"
    );
    assert!(
        place.join("atomos-refreshed").is_file(),
        "the database is stamped all the same"
    );
    assert_eq!(linked(&place), third, "a failed fetch leaves the link");
    assert_eq!(kept(&place), last, "a failed fetch leaves nothing");

    // A checkout that gives nothing: said, and the recorded crates
    // refreshed.
    std::fs::write(
        checkout.join("crates/atomos-event-loop/Cargo.toml"),
        "[package]\nname = \"atomos-event-loop\"\n",
    )
    .expect("a manifest");
    let (status, said) = at.run(&[&checkout], false);
    assert_eq!(status, 0, "{said}");
    assert!(
        said.contains("gives no adopted crates or no Rust release (the checkout's adopted code could not be read: the register of adopted code could not be derived")
            && said.contains("the origin crates/atomos-event-loop/Cargo.toml declares could not be read: declares no \
                 [package.metadata.atomos.origin]")
            && said.contains("): the crates recorded are refreshed")
            && said.contains("the index entries of 3 crate(s) refreshed"),
        "{said}"
    );
}

/// Verifies: REQ-CI-5. Technique: state transition -- the lock held by
/// another process, then let go. Oracle: specification -- two refreshes
/// never run at once: the second waits for the first's lock -- a sweep of
/// one would remove the entries the other is filling -- and runs once it
/// is let go.
#[test]
fn a_refresh_waits_for_the_one_running() {
    let at = Place::new();
    std::fs::create_dir_all(at.snapshot()).expect("the snapshot's place");
    // The lock held by another process, util-linux's flock, until its
    // standard input closes; the mark says it holds it.
    let taken = at.directory.path().join("taken");
    let mut holder = atomos_testkit::run::command("/usr/bin/flock")
        .arg(at.snapshot().join(".atomos-refresh.lock"))
        .args(["sh", "-c", "touch \"$0\"; read -r _; exit 0"])
        .arg(&taken)
        .stdin(Stdio::piped())
        .spawn()
        .expect("flock starts");
    // The mark made in the directory, which inotify says.
    assert!(
        atomos_testkit::watched::made(&taken, Timeout::Start.duration()),
        "flock took no lock within {:?}",
        Timeout::Start.duration()
    );
    let mut waiting = at.start(&[&at.checkout()], false);
    #[expect(
        clippy::disallowed_methods,
        reason = "the case's subject: two seconds in which the refresh waiting for the lock is not to end, an absence no event tells"
    )]
    std::thread::sleep(Duration::from_secs(2));
    assert!(
        waiting.try_wait().expect("the refresh asked").is_none(),
        "a refresh ran beside the one holding the lock"
    );
    assert!(
        !at.snapshot().join("atomos-refreshed").exists(),
        "stamped beside it"
    );
    drop(holder.stdin.take());
    assert!(
        atomos_testkit::run::ended(&holder, Timeout::Start).expect("flock is waited for"),
        "flock did not end within {:?}",
        Timeout::Start.duration()
    );
    assert!(
        holder.wait().expect("flock is reaped").success(),
        "flock failed"
    );
    assert!(
        atomos_testkit::run::ended(&waiting, Timeout::Start).expect("the refresh is waited for"),
        "the refresh did not end within {:?} of the lock let go",
        Timeout::Start.duration()
    );
    let (status, said) = said(&waiting.wait_with_output().expect("the refresh is reaped"));
    assert_eq!(status, 0, "{said}");
    assert!(at.snapshot().join("atomos-refreshed").is_file(), "no stamp");
}
