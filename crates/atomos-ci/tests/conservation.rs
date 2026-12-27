// SPDX-License-Identifier: Apache-2.0

//! The coverage stage's evaluation of each profile alone
//! (`atomos_ci::conservation`, CONTRIBUTING.md §7, measurement 0180), over a
//! program this toolchain builds with `-C instrument-coverage` and LLVM's own
//! tools: the breaker that shows it can fail, and the guard of what it
//! rests on.
//!
//! The planted program has the shape of atomos-dbus's `Wire::answer`, where
//! the cancellation was found (measurement 0180). One process runs every line of
//! the call; one ends inside it, by `exit` in a callee the call does not
//! know diverges, as a helper killed mid-call ends; its counters put the
//! line that passes over a stranger's answer below zero -- a planted fall in
//! a counter. Summed, as the stage summed before measurement 0180, that
//! fall cancels the other process's count, and the line reads as never run;
//! evaluated alone, the one process is set apart, and the rest, summed,
//! reach the line. A third process races eight threads through one
//! function whose arms count exactly: rustc updates the counters
//! atomically, which a later toolchain could stop doing, and the stage
//! would lose counts with no other sign.
//!
//! A process ended while the profiling runtime writes its profile, before
//! `main`, leaves it torn (measurement 0180, §7): the same program, built
//! as the coverage stage builds it, is ended there by the kernel -- at the
//! write that crosses a file size limit -- and its profiles are set apart
//! and named by its whole one; one of a whole profile's length that LLVM
//! refuses is damage, and fails the run.

use std::path::{Path, PathBuf};

use atomos_ci::conservation::{self, Tools};
use atomos_ci::process::Program;
use atomos_ci::shares;
use atomos_syscall_process::supervision::Exit;
use atomos_testkit::timeout::Timeout;

/// The planted program: `answer` runs the call through, `ended` ends inside
/// it, `race` races eight threads through `classify`.
const PLANTED: &str = r#"
use std::sync::mpsc::{Receiver, TryRecvError};

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Return,
    Error,
    Signal,
}

struct Message {
    kind: Kind,
    reply: u32,
    sender: &'static str,
}

struct Wire {
    incoming: Receiver<Message>,
    queued: Vec<Message>,
}

impl Wire {
    // Nothing sent yet ends the process here, inside `answer`'s call.
    fn next(&mut self) -> Result<Option<Message>, ()> {
        match self.incoming.try_recv() {
            Ok(message) => Ok(Some(message)),
            Err(TryRecvError::Disconnected) => Ok(None),
            Err(TryRecvError::Empty) => std::process::exit(0),
        }
    }

    fn answer(&mut self, serial: u32, callee: Option<&str>) -> Result<u32, ()> {
        loop {
            let Some(message) = self.next()? else {
                return Err(());
            };
            let answers = matches!(message.kind, Kind::Return | Kind::Error) && message.reply == serial;
            if !answers {
                self.queued.push(message);
                continue;
            }
            let stranger = callee.is_some_and(|callee| message.sender != callee);
            if stranger {
                continue;
            }
            if message.kind == Kind::Error {
                return Err(());
            }
            return Ok(message.reply);
        }
    }
}

// The arm a racing thread reaches once in every `calls` values.
fn classify(value: u64, calls: u64) -> u64 {
    if value % calls != calls - 1 {
        value.wrapping_mul(3)
    } else {
        value.wrapping_add(7)
    }
}

fn wire_of(said: &[(Kind, u32, &'static str)]) -> Wire {
    let (send, incoming) = std::sync::mpsc::channel();
    for &(kind, reply, sender) in said {
        send.send(Message { kind, reply, sender }).unwrap();
    }
    std::mem::forget(send);
    Wire { incoming, queued: Vec::new() }
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        Some("answer") => {
            let mut wire = wire_of(&[(Kind::Signal, 0, "a"), (Kind::Return, 1, "b"), (Kind::Return, 1, "a")]);
            assert_eq!(wire.answer(1, Some("a")), Ok(1));
            let mut refused = wire_of(&[(Kind::Error, 1, "a")]);
            assert_eq!(refused.answer(1, None), Err(()));
            let (_, incoming) = std::sync::mpsc::channel();
            assert_eq!(Wire { incoming, queued: Vec::new() }.answer(1, None), Err(()));
        }
        Some("ended") => {
            let _ = wire_of(&[(Kind::Signal, 0, "a")]).answer(1, Some("a"));
        }
        // Eight threads, let go at once, each through 200000 values: the
        // rare arm counts 8 and the other 1599992, every increment kept.
        Some("race") => {
            let barrier = std::sync::Barrier::new(8);
            let sums: Vec<u64> = std::thread::scope(|scope| {
                let threads: Vec<_> = (0..8)
                    .map(|_| {
                        scope.spawn(|| {
                            barrier.wait();
                            (0..200_000).fold(0u64, |sum, value| {
                                sum.wrapping_add(classify(std::hint::black_box(value), 200_000))
                            })
                        })
                    })
                    .collect();
                threads.into_iter().map(|thread| thread.join().unwrap()).collect()
            });
            assert!(sums.windows(2).all(|pair| pair[0] == pair[1]));
        }
        _ => std::process::exit(2),
    }
}
"#;

/// The line of the planted program that holds `text`, counted from 1.
fn line_of(text: &str) -> usize {
    PLANTED
        .lines()
        .position(|line| line.contains(text))
        .unwrap_or_else(|| panic!("the planted program holds no {text:?}"))
        + 1
}

/// What `program` printed; it must end well.
fn printed(program: &Program) -> String {
    let said = program.output(Timeout::Start.duration()).expect("ran");
    assert!(
        said.exit.success(),
        "{}: {}",
        program.said(),
        String::from_utf8_lossy(&said.errors)
    );
    String::from_utf8_lossy(&said.output).into_owned()
}

/// LLVM's tools of the toolchain that builds this workspace, in its
/// `llvm-tools-preview` component (rust-toolchain.toml).
fn tools_directory() -> PathBuf {
    let sysroot = printed(&Program::new("rustc").args(["--print", "sysroot"]));
    let host = printed(&Program::new("rustc").args(["--print", "host-tuple"]));
    Path::new(sysroot.trim())
        .join("lib/rustlib")
        .join(host.trim())
        .join("bin")
}

/// The count of each line of the planted program, in the profiles
/// `profiles` summed and evaluated against `program`, by line.
fn counts(tools: &Tools, program: &Path, profiles: &[PathBuf], merged: &Path) -> Vec<(usize, u64)> {
    printed(
        &Program::new(&tools.profdata)
            .args(["merge", "-sparse"])
            .args(profiles)
            .arg("-o")
            .arg(merged),
    );
    let mut instrumented = std::ffi::OsString::from("-instr-profile=");
    instrumented.push(merged);
    let export = printed(
        &Program::new(&tools.cov)
            .args(["export", "-format=lcov", "-skip-functions"])
            .arg(instrumented)
            .arg(program),
    );
    let mut here = false;
    export
        .lines()
        .filter_map(|line| {
            if let Some(source) = line.strip_prefix("SF:") {
                here = source.ends_with("planted.rs");
                return None;
            }
            let (number, count) = line.strip_prefix("DA:")?.split_once(',')?;
            here.then(|| {
                (
                    number.parse().expect("a line's number"),
                    count.parse().expect("a line's count"),
                )
            })
        })
        .collect()
}

/// The count of line `line` among `counts`.
fn count_of(counts: &[(usize, u64)], line: usize) -> u64 {
    counts
        .iter()
        .find(|(number, _)| *number == line)
        .map_or_else(
            || panic!("line {line} is not measured: {counts:?}"),
            |(_, count)| *count,
        )
}

#[test]
fn a_planted_fall_in_a_counter_is_set_apart_and_racing_threads_lose_no_count() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let tools = Tools::in_directory(&tools_directory());
    let source = directory.path().join("planted.rs");
    std::fs::write(&source, PLANTED).expect("written");
    // The run, as the stage lays one out: its program linked under
    // debug/<n>/, its profiles beside them.
    let run = directory.path().join("measured");
    std::fs::create_dir_all(run.join("debug/1")).expect("made");
    let program = directory.path().join("planted");
    printed(
        &Program::new("rustc")
            .args(["--edition", "2024", "-C", "instrument-coverage", "-o"])
            .arg(&program)
            .arg(&source),
    );
    std::os::unix::fs::symlink(&program, run.join("debug/1/planted")).expect("linked");
    // Each process's profile named for what it did, in the run and not in
    // the coverage run this test is measured by (decision 0139).
    let profile = |mode: &str| run.join(format!("{mode}.profraw"));
    for mode in ["answer", "ended", "race"] {
        printed(
            &Program::new(&program)
                .arg(mode)
                .env("LLVM_PROFILE_FILE", profile(mode)),
        );
    }
    let passed = line_of("if stranger {") + 1;
    let merged = directory.path().join("merged.profdata");

    // Summed, the fall cancels the line the other process ran: the
    // breaker shows the cancellation is there to be found.
    let all = [profile("answer"), profile("ended"), profile("race")];
    let summed = counts(&tools, &program, &all, &merged);
    assert_eq!(count_of(&summed, passed), 0, "{summed:?}");
    let alone = counts(&tools, &program, &[profile("answer")], &merged);
    assert_eq!(count_of(&alone, passed), 1, "{alone:?}");

    // The counters lose no increment between threads.
    let raced = counts(&tools, &program, &[profile("race")], &merged);
    assert_eq!(
        (
            count_of(&raced, line_of("value.wrapping_add(7)")),
            count_of(&raced, line_of("value.wrapping_mul(3)"))
        ),
        (8, 1_599_992),
        "the coverage counters lost increments between threads (measurement 0180): {raced:?}"
    );

    // Evaluated alone, the one process that ended inside the call is set
    // apart, with the lines it counted; the rest, summed, reach the line.
    let out = directory.path().join("lcov.info.apart");
    let found = conservation::apart(
        &run,
        &out,
        &tools,
        &std::sync::Arc::new(atomos_syscall_process::supervision::Stop::new()),
    )
    .expect("evaluated");
    assert_eq!(found.evaluated, 3);
    assert_eq!(
        found.by_program,
        std::collections::BTreeMap::from([("planted".to_owned(), 1)])
    );
    assert!(
        directory
            .path()
            .join("measured.apart/ended.profraw")
            .exists()
    );
    let counted = std::fs::read_to_string(&out).expect("written");
    assert!(
        counted.starts_with("SF:") && counted.contains("planted.rs\n"),
        "{counted}"
    );
    assert!(
        counted.contains(&format!("DA:{},1\n", line_of("std::process::exit(0)"))),
        "{counted}"
    );
    let kept = counts(
        &tools,
        &program,
        &[profile("answer"), profile("race")],
        &merged,
    );
    assert_eq!(count_of(&kept, passed), 1, "{kept:?}");
}

/// The profiles in `run`, each with its length, in order of their names.
fn profiles_in(run: &Path) -> Vec<(PathBuf, u64)> {
    let mut profiles: Vec<(PathBuf, u64)> = std::fs::read_dir(run)
        .expect("listed")
        .map(|entry| entry.expect("listed").path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "profraw")
        })
        .map(|path| {
            let size = std::fs::metadata(&path).expect("its length").len();
            (path, size)
        })
        .collect();
    profiles.sort();
    profiles
}

/// The planted program in `directory`, built as the coverage stage builds
/// it -- continuous mode, whose runtime writes the profile before `main` and
/// then maps its counters (decision 0139) -- and a run beside it, laid out
/// as the stage lays one out, its program linked under `debug/1/`.
fn built_as_the_stage_builds(directory: &Path) -> (PathBuf, PathBuf) {
    let source = directory.join("planted.rs");
    std::fs::write(&source, PLANTED).expect("written");
    let run = directory.join("measured");
    std::fs::create_dir_all(run.join("debug/1")).expect("made");
    let program = directory.join("planted");
    printed(
        &Program::new("rustc")
            .args(["--edition", "2024", "-C", "instrument-coverage"])
            .args(["-C", "llvm-args=-runtime-counter-relocation", "-o"])
            .arg(&program)
            .arg(&source),
    );
    std::os::unix::fs::symlink(&program, run.join("debug/1/planted")).expect("linked");
    (program, run)
}

#[test]
fn a_profile_its_process_s_end_tore_is_set_apart_and_named_and_a_damaged_one_fails_the_run() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let tools = Tools::in_directory(&tools_directory());
    let (program, run) = built_as_the_stage_builds(directory.path());
    let named = run.join("atomos-%p-%m%c.profraw");
    printed(
        &Program::new(&program)
            .arg("answer")
            .env("LLVM_PROFILE_FILE", &named),
    );
    // Ended before the runtime's first write, and within it: the kernel
    // ends a process by SIGXFSZ at the write that crosses its file size
    // limit, as SIGKILL ends one a test kills as it starts.
    for limit in [0, 1024] {
        let said = Program::new("prlimit")
            .arg(format!("--fsize={limit}"))
            .arg("--core=0")
            .arg(&program)
            .arg("answer")
            .env("LLVM_PROFILE_FILE", &named)
            .output(Timeout::Start.duration())
            .expect("ran");
        assert_eq!(said.exit, Exit::Signal(25), "SIGXFSZ at a limit of {limit}");
    }
    let mut profiles = profiles_in(&run);
    profiles.sort_by_key(|(_, size)| *size);
    let [(empty, 0), (cut, 1024), (whole, size)] = profiles.as_slice() else {
        panic!("one whole profile and two torn: {profiles:?}");
    };
    // LLVM's tools refuse them as the red of 2026-12-23 said.
    for (torn, refusal) in [
        (empty, "empty raw profile file"),
        (
            cut,
            "invalid instrumentation profile data (file header is corrupt)",
        ),
    ] {
        let said = Program::new(&tools.profdata)
            .args(["show", "--binary-ids"])
            .arg(torn)
            .output(Timeout::Start.duration())
            .expect("ran");
        assert_eq!(said.exit, Exit::Code(1));
        assert!(
            String::from_utf8_lossy(&said.errors).contains(refusal),
            "{}",
            String::from_utf8_lossy(&said.errors)
        );
    }

    let out = directory.path().join("lcov.info.apart");
    let stop = std::sync::Arc::new(atomos_syscall_process::supervision::Stop::new());
    let found = conservation::apart(&run, &out, &tools, &stop).expect("evaluated");
    let torn = |path: &PathBuf, length| conservation::Torn {
        profile: name_of(path),
        size: length,
        whole: Some(conservation::Whole {
            program: "planted".to_owned(),
            size: *size,
        }),
    };
    let mut set_apart = found.torn.clone();
    set_apart.sort_by_key(|torn| torn.size);
    assert_eq!(set_apart, [torn(empty, 0), torn(cut, 1024)]);
    assert_eq!(found.evaluated, 3);
    assert!(found.by_program.is_empty());
    assert_eq!(std::fs::read_to_string(&out).expect("written"), "");
    assert_eq!(profiles_in(&run), [(whole.clone(), *size)]);

    // A whole profile, its format version changed: refused for what no
    // kill leaves, damage.
    let mut damaged = std::fs::read(whole).expect("read");
    damaged[8] ^= 0x40;
    let at = run.join(name_of(whole).replacen("atomos-", "atomos-1", 1));
    std::fs::write(&at, damaged).expect("written");
    let failed = conservation::apart(&run, &out, &tools, &stop).expect_err("damaged");
    assert!(
        matches!(
            &failed,
            conservation::Error::Damaged {
                why: conservation::Damage::Refusal,
                said,
                ..
            } if said.contains("raw profile version mismatch")
        ),
        "{}",
        atomos_error::said(&failed)
    );
}

#[test]
fn a_machine_s_record_of_no_bytes_is_read_off_its_share_and_set_apart_as_torn() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let tools = Tools::in_directory(&tools_directory());
    let (program, run) = built_as_the_stage_builds(directory.path());
    // A machine's share as `atomos_testkit::measured` makes one: its
    // records named as the machine's runtime names them (`%p-%m%c`), one
    // whole and one of no bytes, of a process ended before its runtime's
    // first write, in an ext4 file system in a file.
    let counted = directory.path().join("counted");
    std::fs::create_dir(&counted).expect("made");
    printed(
        &Program::new(&program)
            .arg("answer")
            .env("LLVM_PROFILE_FILE", counted.join("%p-%m%c.profraw")),
    );
    let [(whole, size)] = profiles_in(&counted).try_into().expect("one record");
    let record = name_of(&whole);
    let signature = record.split_once('-').expect("a process ID").1;
    std::fs::write(counted.join(format!("1-{signature}")), "").expect("written");
    let shares = directory.path().join("shares");
    std::fs::create_dir(&shares).expect("made");
    printed(
        &Program::new("/usr/sbin/mkfs.ext4")
            .args(["-q", "-d"])
            .arg(&counted)
            .arg(shares.join("boot.ext4"))
            .arg("4M"),
    );

    let read = shares::read(&shares, &run, Path::new(shares::DEBUGFS)).expect("read off");
    assert_eq!(read, 2);
    assert!(!shares.join("boot.ext4").exists());
    let stop = std::sync::Arc::new(atomos_syscall_process::supervision::Stop::new());
    let found = conservation::apart(&run, &directory.path().join("lcov"), &tools, &stop)
        .expect("evaluated");
    assert_eq!(
        found.torn,
        [conservation::Torn {
            profile: format!("machine-boot-1-{signature}"),
            size: 0,
            whole: Some(conservation::Whole {
                program: "planted".to_owned(),
                size,
            }),
        }]
    );
    assert_eq!(
        profiles_in(&run),
        [(run.join(format!("machine-boot-{record}")), size)]
    );
}

/// The file name of `path`.
fn name_of(path: &Path) -> String {
    path.file_name()
        .expect("a name")
        .to_string_lossy()
        .into_owned()
}
