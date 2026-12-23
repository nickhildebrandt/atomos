// SPDX-License-Identifier: Apache-2.0

//! The advisory snapshot's refresh (`ci/advisory-snapshot.py refresh`,
//! CONTRIBUTING section 10) keeps, beside the database, crates.io's index
//! entries of the crates adopted code follows: the yanked check of the deps
//! stage reads them, and no fetch of the workspace's brings them. Run on a
//! home of the test's own, with `cargo-deny` and `cargo-audit` stand-ins
//! that do what the refresh asks of them without the network, and a
//! checkout whose `ci/adopted.py` names two crates and whose
//! `rust-toolchain.toml` pins a release.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output};
use std::time::Duration;

use atomos_testkit::timeout::Timeout;

/// The script under test.
const SNAPSHOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/advisory-snapshot.py");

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
/// release it was run with -- or, told so, none, and a failure, as a run
/// without the network ends.
const AUDIT: &str = r#"#!/bin/sh
while [ $# -gt 0 ]; do
    [ "$1" = --file ] && lock=$2
    shift
done
if [ -n "$STAND_IN_OFFLINE" ]; then
    echo "error: couldn't fetch the index" >&2
    exit 1
fi
echo "$RUSTUP_TOOLCHAIN" >"$CARGO_HOME/release"
cache="$CARGO_HOME/registry/index/index.crates.io-1949cf8c6b5b557f/.cache"
sed -n 's/^name = "\(.*\)"$/\1/p' "$lock" | while read -r name; do
    mkdir -p "$cache/st/an" && echo "$name" >"$cache/st/an/$name"
done
"#;

/// The checkout's `ci/adopted.py lock`: the versions adopted code follows.
const ADOPTED: &str = r#"print('''version = 4

[[package]]
name = "rug"
version = "1.28.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "calloop"
version = "0.14.3"
source = "registry+https://github.com/rust-lang/crates.io-index"
''')
"#;

/// A lock handed to `refresh --adopted`: a crate more, and a newer version
/// of one recorded.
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

/// The place the test's refreshes run in.
struct Place {
    home: PathBuf,
    bin: PathBuf,
}

impl Place {
    /// A refresh with `arguments` after `refresh`, started.
    fn start(&self, arguments: &[&Path], offline: bool) -> Child {
        let mut command = Command::new("python3");
        command
            .arg("-I")
            .arg(SNAPSHOT)
            .arg("refresh")
            .args(arguments)
            .env_clear()
            .env("HOME", &self.home)
            .env("PATH", format!("{}:/usr/bin:/bin", self.bin.display()))
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        if offline {
            command.env("STAND_IN_OFFLINE", "1");
        }
        command.spawn().expect("python3 starts")
    }

    /// A refresh with `arguments` after `refresh`, run: its status and
    /// what it said.
    fn run(&self, arguments: &[&Path], offline: bool) -> (i32, String) {
        said(
            &self
                .start(arguments, offline)
                .wait_with_output()
                .expect("the refresh is waited for"),
        )
    }

    /// The snapshot's place.
    fn snapshot(&self) -> PathBuf {
        self.home.join(".cargo").join("advisory-dbs")
    }
}

/// A run's status and standard error.
fn said(out: &Output) -> (i32, String) {
    (
        out.status.code().expect("the refresh ends by itself"),
        String::from_utf8_lossy(&out.stderr).into_owned(),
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

/// A refresh given a checkout fetches the index entries of its adopted
/// crates with the Rust release it pins, and records both; the timer's
/// refresh, which has no checkout, fetches the recorded ones anew with the
/// release recorded; a lock and a release handed over are merged in, a
/// version given replacing one recorded; the link is replaced whole, the
/// entries before it kept for a reader still in them and older ones
/// removed; a fetch that brings no entry fails, naming the crates, and
/// leaves the link where it was -- and the database stamped.
#[test]
fn the_refresh_keeps_the_index_entries_the_yanked_check_reads() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let at = Place {
        home: dir.path().join("home"),
        bin: dir.path().join("bin"),
    };
    let checkout = dir.path().join("checkout");
    for made in [&at.home, &at.bin, &checkout.join("ci")] {
        std::fs::create_dir_all(made).expect("a directory");
    }
    atomos_testkit::executable::write(at.bin.join("cargo-deny"), DENY, 0o755);
    atomos_testkit::executable::write(at.bin.join("cargo-audit"), AUDIT, 0o755);
    std::fs::write(checkout.join("ci").join("adopted.py"), ADOPTED).expect("adopted.py");
    std::fs::write(
        checkout.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.100.1\"\n",
    )
    .expect("rust-toolchain.toml");
    let place = at.snapshot();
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
        "1.100.1\n",
        "fetched with the release pinned"
    );
    assert_eq!(kept(&place), std::slice::from_ref(&first));
    assert!(place.join("atomos-refreshed").is_file(), "no stamp");

    // The timer's refresh: no checkout, the recorded crates and release.
    let (status, said) = at.run(&[], false);
    assert_eq!(status, 0, "{said}");
    let second = linked(&place);
    assert_ne!(second, first);
    assert_eq!(entry(&place, "release"), "1.100.1\n");
    let mut both = vec![first.clone(), second.clone()];
    both.sort();
    assert_eq!(kept(&place), both, "the entries before are kept");

    // A lock and a release handed over, as a gate host's account is.
    let handed = dir.path().join("handed.lock");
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
    assert_eq!(entry(&place, "release"), "1.101.0\n");
    let third = linked(&place);
    let mut last = vec![second.clone(), third.clone()];
    last.sort();
    assert_eq!(kept(&place), last, "older entries go");
    let (status, said) = at.run(&[Path::new("--adopted"), &handed, Path::new("1.x")], false);
    assert_eq!((status, said.as_str()), (2, "'1.x' is no Rust release\n"));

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
}

/// Two refreshes never run at once: the second waits for the first's lock
/// -- a sweep of one would remove the entries the other is filling -- and
/// runs once it is let go.
#[test]
fn a_refresh_waits_for_the_one_running() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let at = Place {
        home: dir.path().join("home"),
        bin: dir.path().join("bin"),
    };
    let checkout = dir.path().join("checkout");
    for made in [&at.bin, &checkout.join("ci"), &at.snapshot()] {
        std::fs::create_dir_all(made).expect("a directory");
    }
    atomos_testkit::executable::write(at.bin.join("cargo-deny"), DENY, 0o755);
    atomos_testkit::executable::write(at.bin.join("cargo-audit"), AUDIT, 0o755);
    std::fs::write(checkout.join("ci").join("adopted.py"), ADOPTED).expect("adopted.py");
    std::fs::write(
        checkout.join("rust-toolchain.toml"),
        "[toolchain]\nchannel = \"1.100.1\"\n",
    )
    .expect("rust-toolchain.toml");
    // The lock held by another process, util-linux's flock, until its
    // standard input closes; the mark says it holds it.
    let taken = dir.path().join("taken");
    let mut holder = Command::new("/usr/bin/flock")
        .arg(at.snapshot().join(".atomos-refresh.lock"))
        .args(["sh", "-c", "touch \"$0\"; read -r _; exit 0"])
        .arg(&taken)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("flock starts");
    // The mark made in the directory, which inotify says.
    assert!(
        atomos_testkit::watched::made(&taken, Timeout::Start.duration()),
        "flock took no lock within {:?}",
        Timeout::Start.duration()
    );
    let mut waiting = at.start(&[&checkout], false);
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
        holder.wait().expect("flock is waited for").success(),
        "flock failed"
    );
    let (status, said) = said(
        &waiting
            .wait_with_output()
            .expect("the refresh is waited for"),
    );
    assert_eq!(status, 0, "{said}");
    assert!(at.snapshot().join("atomos-refreshed").is_file(), "no stamp");
}
