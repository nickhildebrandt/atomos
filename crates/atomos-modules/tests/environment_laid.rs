// SPDX-License-Identifier: Apache-2.0

//! A Debian environment laid for real ([`atomos_engine::environment`], the
//! owner's order of 2026-12-24): Debian trixie, as the archive is now, laid
//! by the package module in the real build sandbox, in a user namespace --
//! and held to two oracles; and, by hand, timed against the established
//! tool.
//!
//! - **Debian's own dpkg finds it whole**: `dpkg --verify`, run in the
//!   environment by its own dpkg, finds no file that differs from what its
//!   package says.
//! - **mmdebstrap lays the same packages** (the reference, the newest the
//!   machine has): its `essential` variant and its `buildd` one -- the
//!   essential packages, `apt` and `build-essential` -- hold, by name and
//!   version as their dpkg databases say, exactly what atomos's
//!   [`Variant::Essential`] with nothing named, and with `apt` and
//!   `build-essential` named, holds; and laid again in its store, atomos's
//!   is taken from it, the same environment.
//! - **Timed** (measurement 0330), a measurement run by hand, which the
//!   gates do not run (CONTRIBUTING.md §5d rule 33): each tool, cold --
//!   nothing kept, every package fetched -- and warm -- atomos's from its
//!   store; mmdebstrap's with its packages kept in a directory of its own,
//!   as its manual shows (`sync-in`, `sync-out`) -- `ATOMOS_ROUNDS` times
//!   each (one where it is not set), every time said and the medians at the
//!   end. Said, never asserted: a time is the machine's as much as the
//!   tool's.
//!
//! Behind the `network` feature: it fetches Debian's packages, and asks
//! mmdebstrap, which a gate machine has for the release package's check
//! (`ci/tools.tsv`). Like the apt test, this binary is **both halves** --
//! run with the sentinel it is the inside of a sandbox -- so it has a `main`
//! rather than the usual harness.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_engine::environment::{self, Environment, Means, Wanted};
use atomos_engine::lock::{Lock, Locking, Mode};
use atomos_engine::store::Cache;
use atomos_modulekit::facility::Made;
use atomos_modulekit::packages::Variant;
use atomos_modulekit::rootfs::Rootfs;
use atomos_statistics::Sample;
use atomos_test_harness::{Threads, Trial};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

mod common;

/// What this binary answers to when it is the inside rather than the test.
const SENTINEL: &str = "__sandbox";

/// How much the programs that lay an environment may write, each run
/// (Q-308): the largest is dpkg laying Debian's root, its files unpacked
/// once more over the ones the extractor laid -- the room `apt`'s tests
/// lay that root in.
const ROOM: atomos_modulekit::room::Room = atomos_modulekit::room::Room::large(
    2048,
    262_144,
    "Debian's root laid by dpkg in one run, as an environment is laid",
);

/// mmdebstrap, where Debian installs it.
const MMDEBSTRAP: &str = "/usr/bin/mmdebstrap";

/// The archive both tools lay from, as the package module reads it: the
/// release's three suites, every component.
const SOURCES: [&str; 3] = [
    "deb http://deb.debian.org/debian trixie main contrib non-free non-free-firmware",
    "deb http://deb.debian.org/debian trixie-updates main contrib non-free non-free-firmware",
    "deb http://deb.debian.org/debian-security trixie-security main contrib non-free \
     non-free-firmware",
];

/// The two sets compared: mmdebstrap's variant, and what atomos names on
/// top of its essential packages to hold the same.
const SETS: [(&str, &[&str]); 2] = [("essential", &[]), ("buildd", &["apt", "build-essential"])];

/// Whoever watches the stages of laying an environment, writing down when
/// each began and how long it took.
#[derive(Default)]
struct Timed(std::sync::Mutex<(BTreeMap<usize, Instant>, BTreeMap<usize, Duration>)>);

impl atomos_engine::progress::Progress for Timed {
    fn began(&self, stage: usize) {
        let mut held = self.0.lock().expect("held");
        held.0.insert(stage, Instant::now());
    }

    fn ended(&self, stage: usize, _: atomos_engine::progress::Ended) {
        let mut held = self.0.lock().expect("held");
        let took = held.0[&stage].elapsed();
        held.1.insert(stage, took);
    }
}

/// The essential environment with `names` laid in a store, a sandbox and a
/// pool of packages under `at`, its stages told to `progress`
/// ([`environment::STAGES`]).
fn laid(
    at: &Path,
    names: &[&str],
    progress: &dyn atomos_engine::progress::Progress,
) -> Environment {
    std::fs::create_dir_all(at).expect("a place");
    let registry = atomos_modules::registry().expect("the standard library");
    let cache = Cache::at(at).expect("a store");
    let sandbox = atomos_engine::sandbox::Sandbox::with_helper(
        at.join("sandbox"),
        at.join("packages"),
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox");
    let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
    let locking = Locking {
        at: None,
        lock: Lock::default(),
        image: "environment".to_owned(),
        mode: Mode::Kept,
    };
    environment::laid(
        &Wanted {
            variant: Variant::Essential,
            names: &names,
            locking: &locking,
        },
        &Means {
            registry: &registry,
            cache: &cache,
            sandbox: &sandbox,
            download: &common::debian::downloaded,
            mirrors: &atomos_engine::mirror::Mirrors::network(),
            packages: &atomos_oci::fetch::Fetcher::alone(common::checked()),
            lay: &atomos_modules::apt::lay_environment,
            room: ROOM,
        },
        progress,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// [`laid`], timed: the environment, how long it took, and how long each of
/// its stages took.
fn laid_and_timed(at: &Path, names: &[&str]) -> (Environment, Duration, Vec<Duration>) {
    let timed = Timed::default();
    let started = Instant::now();
    let laid = laid(at, names, &timed);
    let took = started.elapsed();
    let stages = timed
        .0
        .into_inner()
        .expect("held")
        .1
        .into_values()
        .collect();
    (laid, took, stages)
}

/// What mmdebstrap lays of `variant` into the tarball `into`, its packages
/// kept in `kept` where there is one.
fn mmdebstrap(variant: &str, into: &Path, kept: Option<&Path>) {
    let mut arguments = vec![
        "--mode=unshare".to_owned(),
        format!("--variant={variant}"),
        "--quiet".to_owned(),
    ];
    if let Some(kept) = kept {
        // Kept as the tree has them, so that what is synchronised in lays
        // the directory apt keeps them in, which the tree has not yet when
        // the setup hook runs.
        let archives = kept.join("var/cache/apt/archives");
        std::fs::create_dir_all(&archives).expect("a place for its packages");
        arguments.extend([
            "--skip=essential/unlink".to_owned(),
            format!("--setup-hook=sync-in {} /", kept.display()),
            format!(
                "--customize-hook=sync-out /var/cache/apt/archives {}",
                archives.display()
            ),
        ]);
    }
    arguments.extend(["trixie".to_owned(), into.display().to_string()]);
    arguments.extend(SOURCES.iter().map(|source| (*source).to_owned()));
    let ran = Run::new(MMDEBSTRAP)
        .args(&arguments)
        .timeout(Timeout::Build)
        .stderr_to_stdout()
        .output()
        .unwrap_or_else(|error| panic!("mmdebstrap: {}", atomos_error::said(&error)));
    assert!(
        ran.status.success(),
        "mmdebstrap {arguments:?}: {}",
        String::from_utf8_lossy(&ran.stdout)
    );
}

/// [`mmdebstrap`], timed: how long it took.
fn mmdebstrap_timed(variant: &str, into: &Path, kept: Option<&Path>) -> Duration {
    let started = Instant::now();
    mmdebstrap(variant, into, kept);
    started.elapsed()
}

/// Every package `tree`'s dpkg database names installed, by name, with its
/// version, as the build's record reads one.
fn installed(tree: &Rootfs) -> BTreeMap<String, String> {
    atomos_engine::manifest::versions(tree)
        .unwrap_or_else(|error| panic!("a dpkg database: {}", atomos_error::said(&error)))
        .into_iter()
        .map(|((name, _), version)| (name, version))
        .collect()
}

/// A tree holding the dpkg database of the tarball at `path`.
fn status_in(path: &Path) -> Rootfs {
    let file = std::fs::File::open(path).expect("the tarball");
    let mut tar = atomos_archive_read::tar::Reader::new(file);
    while let Some(member) = tar.next_member().expect("a member") {
        let name = String::from_utf8_lossy(&member.name).into_owned();
        if name.trim_start_matches("./") == "var/lib/dpkg/status" {
            let mut tree = Rootfs::new();
            let status = tar.contents(member.size).expect("its bytes");
            tree.write("/var/lib/dpkg/status", &status, 0o644)
                .expect("written");
            return tree;
        }
    }
    panic!("{} holds no dpkg database", path.display());
}

/// The median of `times`, by the one definition of a median
/// ([`Sample::median`]), to the nanosecond.
fn median(times: &[Duration]) -> Duration {
    let nanoseconds: Vec<i64> = times
        .iter()
        .map(|time| i64::try_from(time.as_nanos()).expect("nanoseconds within i64"))
        .collect();
    let median = Sample::of_integers(&nanoseconds)
        .expect("a round or more")
        .median_rounded();
    Duration::from_nanos(u64::try_from(median).expect("a time no less than nought"))
}

#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().collect();
    // The program started again inside the sandbox, by its sentinel: a
    // child mode, no run of tests, its words the sandbox's own; every
    // other start is the harness's, which reads libtest's words.
    if arguments.get(1).map(String::as_str) == Some(SENTINEL) {
        let work = std::path::PathBuf::from(&arguments[2]);
        return match atomos_engine::sandbox::inside(&work, &arguments[3..]) {
            Ok(()) => ExitCode::SUCCESS,
            Err(error) => {
                eprintln!("{}", atomos_error::said(&error));
                ExitCode::FAILURE
            }
        };
    }
    atomos_test_harness::main(Threads::Main, |_| {
        vec![
            Trial::test(
                "an_environment_is_debian_s_own_and_mmdebstrap_s_set",
                || {
                    an_environment_is_debian_s_own_and_mmdebstrap_s_set();
                    Ok(())
                },
            ),
            // A measurement, run by hand: "a measurement: run it with
            // --ignored when the bootstrapper, its reading of the archive
            // or mmdebstrap changes" (measurement 0330).
            Trial::test("an_environment_is_timed_against_mmdebstrap", || {
                an_environment_is_timed_against_mmdebstrap();
                Ok(())
            })
            .with_ignored_flag(true),
        ]
    })
}

/// Each set laid by atomos, laid again from its store, and laid by
/// mmdebstrap: atomos's whole by its own dpkg, and the same packages at the
/// same versions as mmdebstrap's.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn an_environment_is_debian_s_own_and_mmdebstrap_s_set() {
    let root = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    for (variant, names) in SETS {
        let at = root.path().join(variant);
        let store = at.join("atomos");
        let mut laid_first = laid(&store, names, &atomos_engine::progress::Silent);
        assert_eq!(laid_first.made, Made::Built);
        // Laid again: taken from its store, the same environment.
        let again = laid(&store, names, &atomos_engine::progress::Silent);
        assert_eq!(again.made, Made::Kept);
        assert_eq!(again.digest, laid_first.digest);
        let tarball = at.join("mmdebstrap.tar");
        mmdebstrap(variant, &tarball, None);
        whole_by_dpkg(&mut laid_first, &at.join("verify"));
        // The same packages, at the same versions.
        let ours = installed(&laid_first.root);
        let theirs = installed(&status_in(&tarball));
        assert_eq!(
            (only(&ours, &theirs), only(&theirs, &ours)),
            (BTreeSet::new(), BTreeSet::new()),
            "{variant}: (atomos's alone, mmdebstrap's alone)"
        );
        println!("{variant}: {} packages, as mmdebstrap's", ours.len());
        std::fs::remove_file(&tarball).expect("removed");
        std::fs::remove_dir_all(&store).expect("removed");
    }
}

/// What of `one`, by name and version, `other` does not hold.
fn only(one: &BTreeMap<String, String>, other: &BTreeMap<String, String>) -> BTreeSet<String> {
    one.iter()
        .filter(|(name, version)| other.get(*name) != Some(*version))
        .map(|(name, version)| format!("{name} {version}"))
        .collect()
}

/// The times of measurement 0330: each set laid by each tool, cold and
/// warm, `ATOMOS_ROUNDS` times, each time said and the medians at the end.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn an_environment_is_timed_against_mmdebstrap() {
    let root = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let rounds: usize = std::env::var("ATOMOS_ROUNDS")
        .ok()
        .map_or(1, |rounds| rounds.parse().expect("ATOMOS_ROUNDS, a number"));
    let mut table = Vec::new();
    for (variant, names) in SETS {
        let at = root.path().join(variant);
        let mut times: BTreeMap<&str, Vec<Duration>> = BTreeMap::new();
        for round in 0..rounds {
            // Cold: a store of its own, nothing kept; warm: the same again.
            let store = at.join(format!("atomos-{round}"));
            let (cold, took, stages) = laid_and_timed(&store, names);
            assert_eq!(cold.made, Made::Built);
            times.entry("atomos, cold").or_default().push(took);
            println!("{variant}, round {round}, atomos cold by stage: {stages:.1?}");
            let (warm, took, stages) = laid_and_timed(&store, names);
            println!("{variant}, round {round}, atomos warm by stage: {stages:.1?}");
            assert_eq!(warm.made, Made::Kept);
            assert_eq!(warm.digest, cold.digest);
            times.entry("atomos, warm").or_default().push(took);
            let tarball = at.join(format!("mmdebstrap-{round}.tar"));
            let took = mmdebstrap_timed(variant, &tarball, None);
            times.entry("mmdebstrap, cold").or_default().push(took);
            let kept = at.join(format!("mmdebstrap-{round}-packages"));
            mmdebstrap(variant, &at.join("filling.tar"), Some(&kept));
            let took = mmdebstrap_timed(variant, &at.join("warm.tar"), Some(&kept));
            times.entry("mmdebstrap, warm").or_default().push(took);
            println!(
                "{variant}, round {round}: {}",
                times
                    .iter()
                    .map(|(what, all)| format!("{what} {:.1?}", all[round]))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            for path in [&tarball, &at.join("filling.tar"), &at.join("warm.tar")] {
                std::fs::remove_file(path).expect("removed");
            }
            std::fs::remove_dir_all(&store).expect("removed");
            std::fs::remove_dir_all(&kept).expect("removed");
        }
        for (what, all) in &times {
            table.push(format!("| {variant} | {what} | {:.1?} |", median(all)));
        }
    }
    println!("| set | tool | median of {rounds} |\n| --- | --- | --- |");
    for row in table {
        println!("{row}");
    }
}

/// `dpkg --verify`, run in the environment by its own dpkg in a sandbox
/// working in `at`, finds every file as its package says, but those dpkg's
/// filters left out.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn whole_by_dpkg(environment: &mut Environment, at: &Path) {
    let sandbox = atomos_engine::sandbox::Sandbox::with_helper(
        at.join("sandbox"),
        at.join("packages"),
        std::env::current_exe().expect("this binary"),
        SENTINEL,
    )
    .expect("a sandbox");
    // Asked in the engine's sandbox itself: the build facility's door is the
    // module kit's alone, for the questions of its closed list (§15.11), and
    // this is a test's question of the environment, no recipe's.
    let said = sandbox
        .ask(
            &mut environment.root,
            &["/usr/bin/dpkg".to_owned(), "--verify".to_owned()],
            (
                &[("PATH".to_owned(), "/usr/sbin:/usr/bin".to_owned())].into(),
                ROOM,
            ),
        )
        .unwrap_or_else(|error| panic!("dpkg --verify: {}", atomos_error::said(&error)));
    // Each line is a file dpkg's filters left out, which dpkg's database
    // lists all the same, and nothing else: no file whose bytes, mode or
    // owner differ.
    let said = String::from_utf8_lossy(&said);
    for line in said.lines() {
        // `missing`, the file's kind (`c` for a conffile, else a space),
        // then the path, absolute.
        let path = line
            .strip_prefix("missing")
            .and_then(|rest| rest.find('/').map(|at| &rest[at..]));
        assert!(
            path.is_some_and(atomos_modules::apt::left_out),
            "dpkg --verify finds what differs: {line}"
        );
    }
    println!(
        "dpkg --verify: {} files dpkg's filters left out, nothing else",
        said.lines().count()
    );
}
