// SPDX-License-Identifier: Apache-2.0

//! The coverage stage's settlement of each profile alone
//! (`atomos_ci::conservation`, CONTRIBUTING.md §7, measurements 0180 and
//! 0243), over programs this toolchain builds with `-C instrument-coverage`,
//! read back by LLVM's own tools: the breakers that show it can fail, both
//! ways, and the guard of what it rests on.
//!
//! The planted program has the shape of atomos-dbus's `Wire::answer`, where
//! the cancellation was found (2026-12-22). One process runs every line of
//! the call; one ends inside it, by `exit` in a callee the call does not
//! know diverges, as a helper killed mid-call ends; its counters put the
//! line that passes over a stranger's answer below zero -- a planted fall in
//! a counter. Summed, as the stage summed before measurement 0180, that
//! fall cancels the other process's count, and the line reads as never run;
//! settled, the one function the process never left is set aside in it,
//! and the run, summed, reaches the line. A third process races eight
//! threads through one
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
//!
//! A reaper's loop in small, built as the coverage stage builds, is run to
//! its end through the arm that counts an orphan and killed outright while
//! it waits in its loop: each way the killed process skews the sum of the
//! run is shown to skew it -- llvm-cov, the stage's own reporter, reads the
//! run before it is settled -- and to skew it no more once it is: the
//! orphan's arm, which the ended process reached, reached; the loop's end,
//! which only the killed process seemed to reach, unreached.

use std::io::{BufRead as _, BufReader};
use std::path::{Path, PathBuf};
use std::process::Stdio;

use atomos_ci::conservation;
use atomos_ci::process::Program;
use atomos_ci::shares;
use atomos_syscall::seccomp::SystemCall;
use atomos_syscall_process::supervision::Exit;
use atomos_testkit::blocked::Task;
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// LLVM's tools, by their names in the toolchain's `llvm-tools-preview`.
struct Tools {
    /// `llvm-profdata`.
    profdata: PathBuf,
    /// `llvm-cov`.
    cov: PathBuf,
}

impl Tools {
    /// The tools in `directory`.
    fn in_directory(directory: &Path) -> Self {
        Self {
            profdata: directory.join("llvm-profdata"),
            cov: directory.join("llvm-cov"),
        }
    }
}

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
fn a_planted_fall_in_a_counter_is_set_aside_and_racing_threads_lose_no_count() {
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

    // Settled, the one function the process that ended inside the call
    // never left is set aside in its profile; every profile stays, and
    // summed they reach the line.
    let found = conservation::settle(&run).expect("settled");
    assert_eq!(found.profiles, 3);
    // The one call the process never left, `answer`, is among them.
    let answer = line_of("fn answer(")..line_of("return Ok(message.reply);");
    assert!(
        found
            .set_aside
            .iter()
            .any(|one| one.profile == "ended.profraw"
                && answer.contains(&usize::try_from(one.line).expect("a line"))
                && one.count == -1)
            && found
                .set_aside
                .iter()
                .all(|one| one.profile == "ended.profraw" && one.count < 0),
        "{found:?}"
    );
    let settled = counts(&tools, &program, &all, &merged);
    assert_eq!(count_of(&settled, passed), 1, "{settled:?}");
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

    let found = conservation::settle(&run).expect("settled");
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
    assert_eq!(found.profiles, 1);
    assert_eq!(found.set_aside, []);
    assert_eq!(profiles_in(&run), [(whole.clone(), *size)]);

    // A whole profile, its format version changed: refused for what no
    // kill leaves, damage.
    let mut damaged = std::fs::read(whole).expect("read");
    damaged[8] ^= 0x40;
    let at = run.join(name_of(whole).replacen("atomos-", "atomos-1", 1));
    std::fs::write(&at, damaged).expect("written");
    let failed = conservation::settle(&run).expect_err("damaged");
    assert!(
        matches!(
            &failed,
            conservation::Error::Damaged {
                why: conservation::Damage::Refusal,
                refused: conservation::profile::Malformed::Version(75),
                ..
            }
        ),
        "{}",
        atomos_error::said(&failed)
    );
}

#[test]
fn a_machine_s_record_of_no_bytes_is_read_off_its_share_and_set_apart_as_torn() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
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
    let found = conservation::settle(&run).expect("settled");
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

/// The cargo that built the tests.
const CARGO: &str = env!("CARGO");

/// The fixture's manifest.
const MANIFEST: &str = "[package]\nname = \"reaping\"\nversion = \"0.0.0\"\nedition = \"2024\"\npublish = false\n\n[workspace]\n";

/// Its lock, as cargo writes it for a package of no dependency.
const LOCK: &str = "# This file is automatically @generated by Cargo.\n# It is not intended for manual editing.\nversion = 4\n\n[[package]]\nname = \"reaping\"\nversion = \"0.0.0\"\n";

/// The fixture's program: what it reads, a line a look, decides an arm of
/// the loop -- `orphan`, `end`, or anything else, which it answers with
/// `nothing yet` -- as the driver's reaper decides by `waitid`.
const PROGRAM: &str = r#"fn look(input: &mut impl std::io::BufRead) -> Option<bool> {
    let mut line = String::new();
    let _ = input.read_line(&mut line);
    match line.trim() {
        "end" => Some(true),
        "orphan" => Some(false),
        _ => None,
    }
}

fn reaping(input: &mut impl std::io::BufRead) -> u32 {
    let mut orphans = 0;
    let ended = loop {
        match look(input) {
            Some(true) => break true,
            Some(false) => {
                orphans += 1;
            }
            None => println!("nothing yet"),
        }
    };
    if ended {
        println!("ended after {orphans} orphan(s)");
    }
    orphans
}

fn main() {
    let orphans = reaping(&mut std::io::stdin().lock());
    std::process::exit(i32::try_from(orphans).unwrap_or(i32::MAX));
}
"#;

/// The line of the orphan's arm, which only a process that read `orphan`
/// runs.
const ORPHAN: u32 = 17;

/// The line said at the loop's end, which only a process that read `end`
/// runs.
const END: u32 = 23;

/// The fixture: its crate, built for measuring, and a run's directory as
/// the coverage stage lays one -- the program under `debug/1/`, the
/// profiles beside it.
struct Measured {
    /// The test's directory.
    directory: tempfile::TempDir,
}

impl Measured {
    /// The crate written and built as the coverage stage builds.
    fn built() -> Self {
        let measured = Self {
            directory: tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR"))
                .expect("a directory of the test's own"),
        };
        for (path, text) in [
            ("crate/Cargo.toml", MANIFEST),
            ("crate/Cargo.lock", LOCK),
            ("crate/src/main.rs", PROGRAM),
        ] {
            let path = measured.path(path);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
            std::fs::write(path, text).expect("written");
        }
        // The build of the test's own, never instrumented by a coverage
        // run the test may be part of: no wrapper, the measurement's
        // flags alone.
        let built = Run::new(CARGO)
            .args(["build", "--quiet", "--locked"])
            .current_dir(measured.path("crate"))
            .env("CARGO_TARGET_DIR", measured.path("built"))
            .env("RUSTC_WRAPPER", "")
            .env("RUSTC_WORKSPACE_WRAPPER", "")
            .env_remove("CARGO_ENCODED_RUSTFLAGS")
            .env_remove("LLVM_PROFILE_FILE")
            .env(
                "RUSTFLAGS",
                "-C instrument-coverage -C llvm-args=-runtime-counter-relocation",
            )
            .timeout(Timeout::Build)
            .output()
            .expect("cargo ran");
        assert!(
            built.status.success(),
            "{}",
            String::from_utf8_lossy(&built.stderr)
        );
        std::fs::create_dir_all(measured.path("run/debug/1")).expect("made");
        std::os::unix::fs::symlink(measured.program(), measured.path("run/debug/1/reaping"))
            .expect("linked");
        measured
    }

    /// `path` inside the test's directory.
    fn path(&self, path: &str) -> PathBuf {
        self.directory.path().join(path)
    }

    /// The program, where cargo's dev profile puts it in the build's
    /// directory.
    fn program(&self) -> PathBuf {
        self.path("built").join("debug").join("reaping")
    }

    /// The coverage run's directory, which every process counts into.
    fn run(&self) -> PathBuf {
        self.path("run")
    }

    /// The program run to its end on `input`, counting into the run.
    fn ended(&self, input: &str) {
        let said = Run::new(self.program())
            .env(
                "LLVM_PROFILE_FILE",
                self.run().join("ended-%p-%m%c.profraw"),
            )
            .stdin(input)
            .timeout(Timeout::Start)
            .output()
            .expect("it ran");
        assert_eq!(
            String::from_utf8_lossy(&said.stdout),
            "ended after 1 orphan(s)\n"
        );
    }

    /// The program killed outright while it waits in its loop for a line,
    /// counting into the run: once it has answered a line it had nothing
    /// in and sits in its next read of standard input.
    fn killed(&self) {
        let mut child = atomos_testkit::run::command(self.program())
            .env(
                "LLVM_PROFILE_FILE",
                self.run().join("killed-%p-%m%c.profraw"),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("started");
        let mut input = child.stdin.take().expect("its input");
        std::io::Write::write_all(&mut input, b"idle\n").expect("written");
        let mut answer = String::new();
        BufReader::new(child.stdout.take().expect("its output"))
            .read_line(&mut answer)
            .expect("read");
        assert_eq!(answer, "nothing yet\n");
        // Asleep in the read of its standard input (`read(2)` of descriptor
        // 0), as the kernel has it: inside the loop, the look begun.
        let task = Task::first_of(child.id());
        let read: SystemCall = "read".parse().expect("a call");
        let reading = task.until(Timeout::Start, |now| {
            now.arguments_in(read)
                .is_some_and(|[descriptor, ..]| descriptor == 0)
        });
        assert!(reading.is_ok(), "it never waited for a line: {reading:?}");
        child.kill().expect("killed");
        let ended = child.wait().expect("reaped");
        assert_eq!(
            std::os::unix::process::ExitStatusExt::signal(&ended),
            Some(9)
        );
        drop(input);
    }

    /// Each line of the program's source with its count, as llvm-cov
    /// reports the run's profiles merged.
    fn reported(&self) -> Vec<(u32, u64)> {
        let tools = Tools::in_directory(&tools_directory());
        let profiles: Vec<PathBuf> = std::fs::read_dir(self.run())
            .expect("listed")
            .map(|entry| entry.expect("an entry").path())
            .filter(|path| {
                path.extension()
                    .is_some_and(|extension| extension == "profraw")
            })
            .collect();
        let merged = self.path("merged.profdata");
        let said = Run::new(&tools.profdata)
            .args(["merge", "--sparse", "-o"])
            .args([&merged])
            .args(&profiles)
            .timeout(Timeout::Start)
            .output()
            .expect("llvm-profdata ran");
        assert!(
            said.status.success(),
            "{}",
            String::from_utf8_lossy(&said.stderr)
        );
        let said = Run::new(&tools.cov)
            .args(["export", "--format=lcov", "--instr-profile"])
            .args([&merged, &self.program()])
            .timeout(Timeout::Start)
            .output()
            .expect("llvm-cov ran");
        assert!(
            said.status.success(),
            "{}",
            String::from_utf8_lossy(&said.stderr)
        );
        String::from_utf8_lossy(&said.stdout)
            .lines()
            .filter_map(|line| line.strip_prefix("DA:"))
            .map(|line| {
                let (number, count) = line.split_once(',').expect("a line and its count");
                (
                    number.parse().expect("a line"),
                    count
                        .split(',')
                        .next()
                        .expect("a count")
                        .parse()
                        .expect("a count"),
                )
            })
            .collect()
    }

    /// The count llvm-cov reports of `line`.
    fn count(&self, line: u32) -> u64 {
        self.reported()
            .into_iter()
            .find(|(number, _)| *number == line)
            .map(|(_, count)| count)
            .expect("the line measured")
    }
}

#[test]
fn a_killed_process_takes_nothing_from_a_line_another_process_reached() {
    let measured = Measured::built();
    measured.ended("orphan\nend\n");
    measured.killed();
    // The hazard, as the run is before it is settled: the killed process
    // counts the orphan's arm below zero and cancels the ended one's.
    assert_eq!(measured.count(ORPHAN), 0);
    let settlement = conservation::settle(&measured.run()).expect("settled");
    assert_eq!(settlement.profiles, 2);
    assert_eq!(settlement.set_aside.len(), 1);
    let set_aside = &settlement.set_aside[0];
    assert!(set_aside.profile.starts_with("killed-"), "{set_aside:?}");
    assert_eq!((set_aside.line, set_aside.count), (ORPHAN, -1));
    assert_eq!(measured.count(ORPHAN), 1);
    assert_eq!(
        std::fs::read_to_string(measured.run().join(conservation::SETTLED)).expect("recorded"),
        conservation::recorded(&settlement.set_aside)
    );
}

#[test]
fn a_killed_process_adds_no_line_it_never_ran() {
    let measured = Measured::built();
    measured.killed();
    // The hazard: the loop's end, which the killed process never reached,
    // reads as reached before the run is settled.
    assert_eq!(measured.count(END), 1);
    let settlement = conservation::settle(&measured.run()).expect("settled");
    assert_eq!(
        settlement
            .set_aside
            .iter()
            .map(|one| (one.line, one.count))
            .collect::<Vec<_>>(),
        [(ORPHAN, -1)]
    );
    assert_eq!(measured.count(END), 0);
    assert_eq!(measured.count(ORPHAN), 0);
}

#[test]
fn a_process_that_ended_is_reported_as_it_counted() {
    let measured = Measured::built();
    measured.ended("orphan\nend\n");
    let before = measured.reported();
    let settlement = conservation::settle(&measured.run()).expect("settled");
    assert_eq!(settlement.set_aside, []);
    assert!(settlement.counted >= 3, "{settlement:?}");
    assert_eq!(measured.reported(), before);
    assert!(
        before
            .iter()
            .any(|&(line, count)| line == END && count == 1),
        "{before:?}"
    );
}
