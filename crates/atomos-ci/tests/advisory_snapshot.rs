// SPDX-License-Identifier: Apache-2.0

//! The advisory snapshot's refresh (`ci/advisory-snapshot.py refresh`,
//! CONTRIBUTING section 10): the database fetched, then stamped, one refresh
//! at a time. Run on a home of the test's own, with a `cargo-deny` stand-in
//! that does what the refresh asks of it without the network.

use std::path::PathBuf;
use std::process::{Child, Output};
use std::time::Duration;

use atomos_testkit::timeout::Timeout;

/// The script under test.
const SNAPSHOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/advisory-snapshot.py");

/// `cargo-deny fetch db`'s stand-in: one copy of the database, where the
/// configuration's `db-path` names -- or, told so, none, and a failure, as a
/// run without the network ends.
const DENY: &str = r#"#!/bin/sh
if [ -n "$STAND_IN_OFFLINE" ]; then
    echo "error: couldn't fetch the advisory database" >&2
    exit 1
fi
while [ $# -gt 0 ]; do
    [ "$1" = --config ] && config=$2
    shift
done
db=$(sed -n 's/^db-path = "\(.*\)"$/\1/p' "$config")
mkdir -p "$db/advisory-db-0123456789abcdef/crates"
"#;

/// The place the test's refreshes run in.
struct Place {
    home: PathBuf,
    bin: PathBuf,
}

impl Place {
    /// A refresh, started.
    fn start(&self, offline: bool) -> Child {
        let mut command = atomos_testkit::run::command("python3");
        command
            .arg("-I")
            .arg(SNAPSHOT)
            .arg("refresh")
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

    /// A refresh, run: its status and what it said.
    fn run(&self, offline: bool) -> (i32, String) {
        said(
            &self
                .start(offline)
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

/// A refresh fetches the database and then stamps it with the moment it
/// finished, which `check` reads back as current; a second stamps it anew; a
/// fetch that fails -- no network -- fails the refresh, says so, and writes
/// no stamp, so that `check` refuses the copy.
#[test]
fn the_refresh_stamps_what_it_fetched_and_nothing_it_did_not() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let at = Place {
        home: dir.path().join("home"),
        bin: dir.path().join("bin"),
    };
    for made in [&at.home, &at.bin] {
        std::fs::create_dir_all(made).expect("a directory");
    }
    atomos_testkit::executable::write(at.bin.join("cargo-deny"), DENY, 0o755);
    let place = at.snapshot();
    let stamp = place.join("atomos-refreshed");

    let (status, said) = at.run(false);
    assert_eq!(status, 0, "{said}");
    let first = std::fs::read_to_string(&stamp).expect("the stamp");
    assert!(
        first.len() == "2026-12-23T00:00:00Z\n".len() && first.ends_with("Z\n"),
        "{first:?}"
    );
    assert!(
        place.join("advisory-db-0123456789abcdef").is_dir(),
        "no copy fetched"
    );
    let checked = atomos_testkit::run::command("python3")
        .arg("-I")
        .arg(SNAPSHOT)
        .arg("check")
        .env_clear()
        .env("HOME", &at.home)
        .output()
        .expect("python3 runs");
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&checked.stdout),
        format!("{}\n", place.join("advisory-db-0123456789abcdef").display())
    );

    let (status, said) = at.run(false);
    assert_eq!(status, 0, "{said}");
    assert!(stamp.is_file(), "stamped anew");

    std::fs::remove_file(&stamp).expect("the stamp removed");
    let (status, said) = at.run(true);
    assert_eq!(status, 1, "{said}");
    assert!(
        said.contains("the advisory database could not be fetched into"),
        "{said}"
    );
    assert!(!stamp.exists(), "a failed fetch is stamped");
}

/// Two refreshes never run at once: the second waits for the first's lock
/// -- two fetches into the one place would write the same copy at once --
/// and runs once it is let go.
#[test]
fn a_refresh_waits_for_the_one_running() {
    let dir = tempfile::tempdir().expect("a temporary directory");
    let at = Place {
        home: dir.path().join("home"),
        bin: dir.path().join("bin"),
    };
    for made in [&at.bin, &at.snapshot()] {
        std::fs::create_dir_all(made).expect("a directory");
    }
    atomos_testkit::executable::write(at.bin.join("cargo-deny"), DENY, 0o755);
    // The lock held by another process, util-linux's flock, until its
    // standard input closes; the mark says it holds it.
    let taken = dir.path().join("taken");
    let mut holder = atomos_testkit::run::command("/usr/bin/flock")
        .arg(at.snapshot().join(".atomos-refresh.lock"))
        .args(["sh", "-c", "touch \"$0\"; read -r _; exit 0"])
        .arg(&taken)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .expect("flock starts");
    let deadline = std::time::Instant::now() + Timeout::Start.duration();
    while !taken.exists() {
        assert!(
            std::time::Instant::now() < deadline,
            "flock took no lock within {:?}",
            Timeout::Start.duration()
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut waiting = at.start(false);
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
