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
/// `--file` names, where cargo keeps it under `CARGO_HOME` for its name and
/// in cargo's layout, holding the version the lock names; and the Rust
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
awk -F '"' '/^name = /{name=$2} /^version = "/{print name, $2}' "$lock" | while read -r name version; do
    case ${#name} in
        1|2) at=${#name}/$name ;;
        3) at=3/$(printf %.1s "$name")/$name ;;
        *) at=$(printf %.2s "$name")/$(printf %s "$name" | cut -c3-4)/$name ;;
    esac
    mkdir -p "$cache/${at%/*}" && printf '\003\002\000\000\000r\000%s\000{}\000' "$version" >"$cache/$at"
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

/// Line G's manifests on 2026-12-24: rug followed at a newer release, and
/// three crates the line adopts that no gate host's snapshot kept yet.
const LINE_G: [(&str, &str); 2] = [
    (
        "crates/atomos-multiprecision/Cargo.toml",
        "[package]\nname = \"atomos-multiprecision\"\n\n[package.metadata.atomos.origin]\nkind = \"adopted\"\n\n\
         [[package.metadata.atomos.origin.upstream]]\nchecksum = \"0000000000000000000000000000000000000000000000000000000000000000\"\n\
         follows = \"1.29.0\"\nlicence = \"LGPL-3.0+\"\nname = \"rug\"\nsource = \"crates.io\"\nversion = \"1.27.0\"\n",
    ),
    (
        "crates/atomos-openssl/Cargo.toml",
        "[package]\nname = \"atomos-openssl\"\n\n[package.metadata.atomos.origin]\nkind = \"adopted\"\n\n\
         [[package.metadata.atomos.origin.upstream]]\nchecksum = \"5afbb421262f92493420c49d81f59a59357241666f42859ed77403785685df51\"\n\
         follows = \"0.10.83\"\nlicence = \"Apache-2.0\"\nname = \"openssl\"\nsource = \"crates.io\"\nversion = \"0.10.83\"\n\n\
         [[package.metadata.atomos.origin.upstream]]\nchecksum = \"d737d9aa519fb7b749cbc3b962edcf310a8dd1f4b67c91c4f83975dbdd17d965\"\n\
         follows = \"0.5.0\"\nlicence = \"MIT\"\nname = \"foreign-types\"\nsource = \"crates.io\"\nversion = \"0.3.2\"\n\n\
         [[package.metadata.atomos.origin.upstream]]\nchecksum = \"aa9a19cbb55df58761df49b23516a86d432839add4af60fc256da840f66ed35b\"\n\
         follows = \"0.3.1\"\nlicence = \"MIT\"\nname = \"foreign-types-shared\"\nsource = \"crates.io\"\nversion = \"0.1.1\"\n",
    ),
];

/// A manifest of the checkout's that declares no origin: no register of
/// adopted code can be derived from it.
const UNDECLARED: (&str, &str) = (
    "crates/atomos-event-loop/Cargo.toml",
    "[package]\nname = \"atomos-event-loop\"\n",
);

/// `manifests` written into the checkout at `checkout`, each where it says.
fn declared(checkout: &Path, manifests: &[(&str, &str)]) {
    for (manifest, text) in manifests {
        let manifest = checkout.join(manifest);
        std::fs::create_dir_all(manifest.parent().expect("a crate's directory"))
            .expect("a crate's directory");
        std::fs::write(manifest, text).expect("a manifest");
    }
}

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
        for made in [place.home(), place.bin(), place.checkout()] {
            std::fs::create_dir_all(made).expect("a directory");
        }
        atomos_testkit_programs::executable::write(place.bin().join("cargo-deny"), DENY, 0o755);
        atomos_testkit_programs::executable::write(place.bin().join("cargo-audit"), AUDIT, 0o755);
        declared(&place.checkout(), &ADOPTED);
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

    /// The refresh `schedule run advisory-snapshot`, given each checkout
    /// of `checkouts` by `--checkout`, started: the home the test's, the
    /// stand-ins first on the `PATH`, cargo audit offline where `offline`
    /// says.
    fn start(&self, checkouts: &[&Path], offline: bool) -> Child {
        self.invoked(&["schedule", "run"], checkouts, offline)
    }

    /// `<words> advisory-snapshot` -- `schedule run` or `validate
    /// schedule` -- given each checkout of `checkouts` by `--checkout`,
    /// started as [`Place::start`] starts the refresh.
    fn invoked(&self, words: &[&str], checkouts: &[&Path], offline: bool) -> Child {
        let mut command = atomos_testkit::run::command(PROGRAM);
        command.args(words);
        for checkout in checkouts {
            command.arg("--checkout").arg(checkout);
        }
        command
            .arg("advisory-snapshot")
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
        ended(self.start(arguments, offline))
    }

    /// The check of the snapshot for `checkout`, run to its end within a
    /// minute: its status and what it said.
    fn check(&self, checkout: &Path) -> (i32, String) {
        ended(self.invoked(&["validate", "schedule"], &[checkout], false))
    }
}

/// `child` waited for to its end within a minute: its status and what it
/// said.
fn ended(child: Child) -> (i32, String) {
    assert!(
        atomos_testkit::run::ended(&child, Timeout::Start).expect("the program is waited for"),
        "the program did not end within {:?}",
        Timeout::Start.duration()
    );
    said(&child.wait_with_output().expect("the program is reaped"))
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

/// The versions the index entry of `name`, kept where cargo keeps it for
/// that name, holds.
fn versions(place: &Path, at: &str) -> Vec<String> {
    let path = place
        .join("atomos-index/registry/index/index.crates.io-1949cf8c6b5b557f/.cache")
        .join(at);
    let bytes =
        std::fs::read(&path).unwrap_or_else(|error| panic!("{at}: {}", atomos_error::said(&error)));
    atomos_ci::snapshot::index::read(&bytes)
        .expect("an entry in cargo's layout")
        .into_iter()
        .collect()
}

/// Verifies: REQ-CI-1, REQ-CI-2, REQ-CI-3, REQ-CI-4, REQ-CI-7, REQ-CI-648.
/// Technique: scenario -- a refresh given a checkout, the timer's refresh,
/// a newer checkout, a fetch without the network, a checkout that cannot be
/// read. Oracle: specification -- a refresh given a checkout fetches the
/// index entries of its adopted crates with the Rust release it pins, and
/// records both; the timer's refresh, which has no checkout, fetches the
/// recorded ones anew with the release recorded; a newer checkout's crates
/// are merged in, a version given replacing one recorded; the link is
/// replaced whole, the entries before it kept for a reader still in them
/// and older ones removed; a fetch that brings no entry fails, naming the
/// crates, and leaves the link where it was -- and the database stamped; a
/// checkout whose manifests cannot be read fails the refresh.
#[test]
fn the_refresh_keeps_the_index_entries_the_yanked_check_reads() {
    let at = Place::new();
    let place = at.snapshot();
    let checkout = at.checkout();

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
    assert_eq!(versions(&place, "ca/ll/calloop"), ["0.14.3"]);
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

    // A newer checkout: line G's manifests and a newer release, merged in.
    declared(&checkout, &LINE_G);
    std::fs::write(
        checkout.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.101.0\"\n",
    )
    .expect("rust-toolchain.toml");
    let (status, said) = at.run(&[&checkout], false);
    assert_eq!(status, 0, "{said}");
    let recorded =
        std::fs::read_to_string(place.join("atomos-index.lock")).expect("the recorded crates");
    assert!(
        recorded.starts_with("# toolchain = \"1.101.0\"\n")
            && recorded.contains("name = \"calloop\"\nversion = \"0.14.3\"")
            && recorded.contains("name = \"foreign-types\"\nversion = \"0.5.0\"")
            && recorded.contains("name = \"rug\"\nversion = \"1.29.0\""),
        "{recorded}"
    );
    assert_eq!(versions(&place, "3/r/rug"), ["1.29.0"]);
    assert_eq!(entry(&place, "release"), "1.101.0 0\n");
    let third = linked(&place);
    let mut last = vec![second.clone(), third.clone()];
    last.sort();
    assert_eq!(kept(&place), last, "older entries go");

    // Offline: the database stamped, the entries' fetch failed and said.
    std::fs::remove_file(place.join("atomos-refreshed")).expect("the stamp removed");
    let (status, said) = at.run(&[], true);
    assert_eq!(status, 1, "{said}");
    assert!(
        said.contains("the index entries of calloop 0.14.3, foreign-types 0.5.0, foreign-types-shared 0.3.1, openssl 0.10.83, rug 1.29.0 could not be fetched"),
        "{said}"
    );
    assert!(
        place.join("atomos-refreshed").is_file(),
        "the database is stamped all the same"
    );
    assert_eq!(linked(&place), third, "a failed fetch leaves the link");
    assert_eq!(kept(&place), last, "a failed fetch leaves nothing");

    // A checkout whose manifests the program cannot read -- line G's red
    // on 2026-12-24, where the installed program said so in a note and
    // ended 0 -- fails the refresh, and the record is left as it was.
    declared(&checkout, &[UNDECLARED]);
    let (status, said) = at.run(&[&checkout], false);
    assert_eq!(status, 1, "{said}");
    assert!(
        said.contains(&format!(
            "{} gives no adopted crates or no Rust release: the checkout's adopted code could not be read: the register of adopted code could not be derived",
            checkout.display()
        )) && said.contains("declares no [package.metadata.atomos.origin]"),
        "{said}"
    );
    assert_eq!(
        std::fs::read_to_string(place.join("atomos-index.lock")).expect("the recorded crates"),
        recorded
    );
    assert_eq!(linked(&place), third, "nothing fetched");
}

/// Verifies: REQ-CI-649. Technique: scenario -- line G's red on
/// 2026-12-24, end to end: a host whose snapshot was refreshed with the
/// lines before G, then asked whether it is current for line G's checkout.
/// Oracle: specification -- not current while a version the checkout adopts
/// has no entry, each named with the command that mends it; current once
/// the refresh was given the checkout, each version said; never current for
/// a checkout whose manifests cannot be read.
#[test]
fn the_snapshot_is_not_current_for_a_checkout_whose_adopted_versions_it_lacks() {
    let at = Place::new();
    let place = at.snapshot();
    let checkout = at.checkout();
    let (status, said) = at.run(&[&checkout], false);
    assert_eq!(status, 0, "{said}");
    let (status, said) = at.check(&checkout);
    assert_eq!(status, 0, "{said}");
    assert!(
        said.contains(&format!(
            "it keeps the index entries of every version {} adopts: calloop 0.14.3, rug 1.28.0",
            checkout.display()
        )),
        "{said}"
    );
    // Line G adopts what the host keeps no entry of.
    declared(&checkout, &LINE_G);
    let (status, said) = at.check(&checkout);
    assert_eq!(status, 1, "{said}");
    assert!(
        said.contains(&format!(
            "the advisory snapshot in {} keeps no index entry of foreign-types 0.5.0, foreign-types-shared 0.3.1, openssl 0.10.83, rug 1.29.0, which {} adopts; refresh it with cargo xtask schedule run --checkout {} advisory-snapshot",
            place.display(),
            checkout.display(),
            checkout.display()
        )),
        "{said}"
    );
    // Refreshed with the line's checkout: current for it.
    let (status, said) = at.run(&[&checkout], false);
    assert_eq!(status, 0, "{said}");
    let (status, said) = at.check(&checkout);
    assert_eq!(status, 0, "{said}");
    assert!(
        said.contains(
            "adopts: calloop 0.14.3, foreign-types 0.5.0, foreign-types-shared 0.3.1, openssl 0.10.83, rug 1.29.0"
        ),
        "{said}"
    );
    // Manifests the program cannot read: never current.
    declared(&checkout, &[UNDECLARED]);
    let (status, said) = at.check(&checkout);
    assert_eq!(status, 1, "{said}");
    assert!(
        said.contains(
            "its adopted code could not be read (the register of adopted code could not be derived"
        ) && said.contains("declares no [package.metadata.atomos.origin]"),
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
