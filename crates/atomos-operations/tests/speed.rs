// SPDX-License-Identifier: Apache-2.0

//! What the operations service's copy costs against `cp` (decision 0335,
//! the owner's Q-629: no measurable cost in speed): a measurement, run by
//! hand on a build machine, whose numbers go into `docs/measurements/`.
//!
//! Each case is copied three ways -- by `cp -a`; by `cp -a` and then
//! `syncfs(2)` of the destination's file system, so that the copy is on
//! the disk as the service's is before it publishes; and by the service's
//! own way, its program started again as the copy's confined helper, on
//! the folders handed, its journal, staging, barriers and publishing all
//! done -- in turn, five times each, into a fresh destination each time,
//! the file system synced before each so that no way pays for another's
//! writing, the source's pages warm for all: one large file from another
//! file system (`/dev/shm`, where each reads and writes every byte), the
//! same file on the destination's file system (where each may share the
//! blocks), and a tree of many small files. Each line says the case, the
//! way, and the seconds of each run.

use std::fs::{self, File};
use std::io::Write as _;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_operations::copying::{Control, End, Settings};
use atomos_operations::executor;
use atomos_operations::journal::{Boot, Outcome, Owner, Record};
use atomos_operations::journal_store::Journals;
use atomos_operations::running::{Handed, Helpers, Operation, Ran, Request, Runner};
use atomos_operations::work::{Conflict, Copy, Kind, Words, Work};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// How often each way copies each case.
const ROUNDS: usize = 5;

/// How large the large file is.
const LARGE: usize = 2 << 30;

/// How many small files the tree holds, and how large each is.
const SMALL: (usize, usize) = (10_000, 4096);

#[expect(
    clippy::print_stdout,
    reason = "a measurement run by hand says its figures in the test's own lines, no tool's output (CONTRIBUTING.md §6b)"
)]
fn main() -> ExitCode {
    // Only by hand: a measurement is not a test, and takes minutes.
    if std::env::var_os("ATOMOS_MEASURE").is_none() {
        println!("test result: ok. 0 passed; 0 failed; set ATOMOS_MEASURE=1 to measure");
        return ExitCode::SUCCESS;
    }
    let place = tempfile::Builder::new()
        .prefix("atomos-speed-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the measurement's own");
    let shared = tempfile::Builder::new()
        .prefix("atomos-speed-")
        .tempdir_in("/dev/shm")
        .expect("a directory on another file system");
    let cases = [
        ("large-across", written_large(shared.path())),
        ("large-within", written_large(place.path())),
        ("small-tree", written_tree(place.path())),
    ];
    for (case, source) in &cases {
        let mut ours = Vec::new();
        let mut theirs = Vec::new();
        let mut synced = Vec::new();
        for round in 0..ROUNDS {
            let to = place.path().join(format!("{case}-{round}"));
            fs::create_dir(&to).expect("a destination");
            // Each first in turn, so that none always follows another.
            for way in 0..3 {
                settled(place.path());
                match (round + way) % 3 {
                    0 => ours.push(by_the_service(
                        place.path(),
                        source,
                        &to.join("ours"),
                        round,
                    )),
                    1 => theirs.push(by_cp(source, &to.join("theirs"), false)),
                    _ => synced.push(by_cp(source, &to.join("synced"), true)),
                }
            }
            fs::remove_dir_all(&to).expect("removed");
        }
        println!("{case} service {}", seconds(&ours));
        println!("{case} cp {}", seconds(&theirs));
        println!("{case} cp+syncfs {}", seconds(&synced));
    }
    ExitCode::SUCCESS
}

/// The seconds of `runs`, each to the millisecond.
fn seconds(runs: &[Duration]) -> String {
    runs.iter()
        .map(|run| format!("{:.3}", run.as_secs_f64()))
        .collect::<Vec<_>>()
        .join(" ")
}

/// A large file of bytes that do not compress, in `folder`.
fn written_large(folder: &Path) -> PathBuf {
    let path = folder.join("large");
    let mut file = File::create(&path).expect("made");
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut block = vec![0; 1 << 20];
    for _ in 0..LARGE / block.len() {
        for byte in &mut block {
            // xorshift: cheap bytes no file system shrinks.
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            *byte = state.to_le_bytes()[0];
        }
        file.write_all(&block).expect("written");
    }
    file.sync_all().expect("synced");
    path
}

/// A tree of many small files in folders of a hundred, in `folder`.
fn written_tree(folder: &Path) -> PathBuf {
    let root = folder.join("tree");
    for index in 0..SMALL.0 {
        let inner = root.join(format!("{:03}", index / 100));
        fs::create_dir_all(&inner).expect("made");
        fs::write(inner.join(format!("{index}")), vec![7; SMALL.1]).expect("written");
    }
    root
}

/// Everything written to `folder`'s file system on the disk, untimed.
fn settled(folder: &Path) {
    let opened = File::open(folder).expect("opened");
    atomos_syscall::fs::syncfs(&opened).expect("synced");
}

/// `source` copied to `to` by `cp -a`, and the destination's file system
/// synced after it where `synced`: how long it took.
fn by_cp(source: &Path, to: &Path, synced: bool) -> Duration {
    let started = Instant::now();
    let out = Run::new("cp")
        .args(["-a".as_ref(), source.as_os_str(), to.as_os_str()])
        .timeout(Timeout::Build)
        .output()
        .unwrap_or_else(|error| panic!("cp: {}", atomos_error::said(&error)));
    assert!(out.status.success(), "cp: {out:?}");
    if synced {
        settled(to.parent().expect("a folder"));
    }
    started.elapsed()
}

/// `source` copied to `to`'s folder under `to`'s name by the service's
/// helper, as the service runs a copy: how long it took, from the helper's
/// start to its end said.
fn by_the_service(place: &Path, source: &Path, to: &Path, round: usize) -> Duration {
    // The copy publishes under the source's name; `to` names the folder.
    fs::create_dir(to).expect("a destination");
    let work = Work {
        kind: Kind::Copy(Copy {
            sources: vec![source.to_owned()],
            destination: to.to_owned(),
            conflict: Conflict::Refuse,
        }),
        words: Words {
            title: "Copying".to_owned(),
            interrupted: "Copying was interrupted".to_owned(),
            resume: "Resume".to_owned(),
            discard: "Discard".to_owned(),
        },
    };
    let boot = Boot::of(Path::new(Boot::KERNEL)).expect("this boot");
    let journals = Journals::new(place.join("journals"));
    let id = format!("{:016x}", round + 1);
    let begun = Record::Begun {
        boot,
        token: u64::try_from(round + 1).expect("small"),
        owner: Owner::Person,
        work,
    };
    let _ = journals.remove(&id);
    journals
        .begin(&id, &begun.beginning().expect("a beginning"))
        .expect("begun");
    let journal = journals.opened(&id).expect("opened");
    let destination = OwnedFd::from(File::open(to).expect("opened"));
    let folder = OwnedFd::from(File::open(source.parent().expect("a folder")).expect("opened"));
    let folders: [BorrowedFd<'_>; 1] = [folder.as_fd()];
    let helpers = Helpers {
        program: PathBuf::from(env!("CARGO_BIN_EXE_atomos-operations")),
    };
    let started = Instant::now();
    let ran = helpers.run(
        &Handed {
            journal: journal.as_fd(),
            destination: destination.as_fd(),
            folders: &folders,
            proven: Operation::Copy.destination(),
        },
        &Request {
            operation: Operation::Copy,
            resumed: None,
            settings: Settings {
                streams: executor::streams(
                    fs::metadata(to).map_or(0, |meta| std::os::unix::fs::MetadataExt::dev(&meta)),
                ),
                barrier: Some(atomos_operations::copying::BARRIER),
            },
            boot,
        },
        &Control::default(),
    );
    let took = started.elapsed();
    assert_eq!(ran, Ran::Ended(End::Ended(Outcome::Finished)));
    took
}
