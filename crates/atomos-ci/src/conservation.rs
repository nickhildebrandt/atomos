// SPDX-License-Identifier: Apache-2.0

//! The processes of a coverage run that ended inside a call, each evaluated
//! alone and set apart (CONTRIBUTING.md §7, measurement 0180), as
//! `cargo xtask conservation`, which the coverage stage starts.
//!
//! A program built with `-C instrument-coverage` counts a function's regions
//! with as few counters as flow conservation allows: rustc places a counter
//! on some edges of the function's control-flow graph and states every other
//! region's count as an expression over them -- the count into a block less
//! the counts out of it by its other edges. The expressions hold for a
//! process whose every call returned. A process that ends inside a call --
//! `exit` in a callee the caller does not know diverges, `SIGKILL` from a
//! test, any thread still waiting when the process ends -- counted the way
//! into the call and not the way out, so a region whose count subtracts the
//! way out reads one too many, and one whose count subtracts what leads to
//! it one too few: below zero, which LLVM's lcov export prints as 2^64 less
//! the amount (18.4E) and its JSON export as 2^63 - 1.
//!
//! `llvm-profdata merge` adds the counters of every profile before any
//! expression is evaluated, so such a process's minus one cancels another
//! process's plus one: a line one test runs reads as never run, in whichever
//! run the other process happened to end inside the call (bluetooth1's
//! `connection.rs:497`, 2026-12-22). The counters themselves are exact:
//! rustc updates them atomically (measurement 0180), and no increment is
//! lost; this crate's `tests/conservation.rs` holds every toolchain to both.
//!
//! So each profile of the run is evaluated alone first, by the program its
//! binary ID names: `llvm-profdata merge` of it alone, then `llvm-cov export`
//! of every function's regions against that program. Regions, not lines: a
//! line's count is the largest of the regions that start on it, after
//! regions of one span in a generic's instantiations are added, so a region
//! below zero can stand on a line that reads zero or more (1 of 46 such
//! profiles in a stage-2 run). A profile with a region below zero is moved
//! out of the run's directory, into `<run>.apart/`, where the report of the
//! rest does not read it; the lines it counted, a count above zero and below
//! 2^63, are written as an lcov export of their own, which `ci/coverage.py`
//! joins to the rest's as it joins the machines': it marks lines reached and
//! measures none. Every other profile stays and is summed and reported as
//! before: with no region below zero in any of them, their sum is zero
//! exactly where each one's is, and `ci/coverage.py` fails a summed count
//! below zero as a profile this missed.
//!
//! What stays wrong, and is said rather than mended: a process that ended
//! inside a call also counts the regions after the call once more than they
//! ran, and that count is joined (a line no test reaches can read as
//! reached); and a profile two processes wrote alike -- the same program
//! under the same process ID, in two PID namespaces -- is evaluated as one.
//! Neither is to be told from the counters.
//!
//! The run stops as a whole: its one stop flag is set by the first
//! evaluation that fails, and by the end of the job that started it -- the
//! coverage stage's, whose end reaches this process as a signal to its group,
//! noted ([`noted`]) rather than ending it -- and every tool it runs, each in
//! a group of its own, is ended with it, and said so ([`Waited::Stopped`]);
//! what is left is not started.
//!
//! Every profile must name a program of the run: one that names none could
//! not be evaluated, and fails the run, as does a program without a binary
//! ID. The build's own processes -- build scripts, which cargo runs as it
//! builds and names no program of -- count into a directory of their own
//! (the stage's `coverage_measure`), which no report reads.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::num::NonZeroUsize;
use std::os::fd::OwnedFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use crate::process::{self, Exit, Program, Waited};

/// A count at or above this is one below zero, as LLVM's lcov export prints
/// it.
pub const BELOW_ZERO: u64 = 1 << 63;

/// A count from which LLVM's JSON export, which prints a count below zero
/// as 2^63 - 1, is read as one below zero: 9 x 10^18, which no process
/// counts.
pub const BELOW_ZERO_IN_JSON: u128 = 9_000_000_000_000_000_000;

/// The standard library's sources, which no line of the workspace is in:
/// left out of each evaluation, for its time alone.
pub const STANDARD_LIBRARY: &str = r"/rustc/([0-9a-f]+|[0-9]+\.[0-9]+\.[0-9]+)/";

/// How long one of LLVM's tools may take over one profile or one program:
/// the largest program's export takes seconds on a loaded machine.
pub const DEADLINE: Duration = Duration::from_secs(600);

/// The bytes of what a tool said that its failure is said with: the end of
/// it, where LLVM's tools say why they stopped.
const TAIL: usize = 2048;

/// LLVM's tools, in the toolchain's `llvm-tools-preview` component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tools {
    /// `llvm-profdata`: a profile's binary IDs, a profile merged.
    pub profdata: PathBuf,
    /// `llvm-cov`: a profile exported against its program.
    pub cov: PathBuf,
    /// `llvm-readobj`: a program's binary ID.
    pub readobj: PathBuf,
}

impl Tools {
    /// The tools in `directory`.
    #[must_use]
    pub fn in_directory(directory: &Path) -> Self {
        Self {
            profdata: directory.join("llvm-profdata"),
            cov: directory.join("llvm-cov"),
            readobj: directory.join("llvm-readobj"),
        }
    }
}

/// Why a run's processes could not be evaluated alone.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file or directory of the run could not be read, made or moved.
    #[error("{} could not be read, made or moved", path.display())]
    Io {
        /// It.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// One of LLVM's tools could not be started, or ran past its deadline.
    #[error(transparent)]
    Program(#[from] process::Error),
    /// One of LLVM's tools failed.
    #[error("{program} ended with status {status}: {said}")]
    Failed {
        /// It, with its arguments.
        program: String,
        /// Its status, as a shell says it.
        status: i32,
        /// What it said last.
        said: String,
    },
    /// The run was asked to end before this was evaluated: another
    /// evaluation failed, or the job that started it ended.
    #[error("the run was asked to end before {} was evaluated", before.display())]
    Stopped {
        /// What was left.
        before: PathBuf,
    },
    /// The signals that end the job could not be noted.
    #[error("the signals that end the run could not be noted")]
    Unnoted(#[source] atomos_syscall_process::Errno),
    /// Programs of the run carry no binary ID, which a profile names its
    /// program by.
    #[error(
        "{count} program(s) of the run carry no binary ID, and their processes could not be evaluated alone: {named}"
    )]
    Unnamed {
        /// How many.
        count: usize,
        /// The first three.
        named: String,
    },
    /// Profiles of the run name no program of it.
    #[error(
        "{count} profile(s) name no program of the run by their binary IDs, and could not be evaluated alone: {named}"
    )]
    Foreign {
        /// How many.
        count: usize,
        /// The first three, by their names.
        named: String,
    },
}

impl Error {
    /// Whether it is one the run's stop made, rather than the failure that
    /// set it.
    fn stopped(&self) -> bool {
        matches!(
            self,
            Self::Stopped { .. } | Self::Program(process::Error::Stopped { .. })
        )
    }
}

/// The signals the job that starts the evaluation ends it by, noted rather
/// than ending this process: each [`Started::wait`](process::Started::wait)
/// then ends its tool's group, which the signal to this process's group does
/// not reach, and says so, and the run ends as one.
///
/// # Errors
///
/// [`Error::Unnoted`], where the kernel would not take the handlers.
pub fn noted() -> Result<(), Error> {
    atomos_syscall_process::process::note_signals(&crate::reaper::HANDED_ON).map_err(Error::Unnoted)
}

/// What a run's evaluation found: how many profiles it evaluated, and how
/// many of each program it set apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Apart {
    /// The profiles evaluated.
    pub evaluated: usize,
    /// The profiles set apart, counted by their program's file name.
    pub by_program: BTreeMap<String, usize>,
}

impl Apart {
    /// What the stage says of it, a line each.
    #[must_use]
    pub fn said(&self) -> String {
        let mut said = format!(
            "{} profile(s) evaluated alone: {} of a process that ended inside a call, a region below zero, set apart\n",
            self.evaluated,
            self.by_program.values().sum::<usize>()
        );
        for (program, count) in &self.by_program {
            let _ = writeln!(said, "  set apart: {count} of {program}");
        }
        said
    }
}

/// One profile evaluated alone.
#[derive(Debug)]
struct Evaluated {
    /// The profile.
    profile: PathBuf,
    /// The program that wrote it, where its binary IDs name one of the run.
    program: Option<PathBuf>,
    /// The lines it counted, as an lcov export, where a region of it is
    /// below zero.
    counted: Option<String>,
}

/// The run in `run` evaluated, a profile at a time: each with a region below
/// zero moved to `<run>.apart/`, and the lines those counted written to
/// `out` as an lcov export. `<run>.apart/` is made anew each time; the
/// profiles are merged one at a time in `<run>.merging/`, beside the run on
/// its disk, which is removed after.
///
/// # Errors
///
/// A program of the run without a binary ID, a profile that names no
/// program of the run, a tool that failed or ran past [`DEADLINE`], a file
/// of the run that could not be read, made or moved, or `stop` set: by the
/// first of these, which it is said by, or by the job that started the run.
pub fn apart(
    run: &Path,
    out: &Path,
    tools: &Tools,
    stop: &Arc<AtomicBool>,
) -> Result<Apart, Error> {
    let away = beside(run, "apart");
    let merging = beside(run, "merging");
    emptied(&away)?;
    emptied(&merging)?;
    let mut links = Vec::new();
    for directory in listed(&run.join("debug"))? {
        links.extend(listed(&directory)?);
    }
    let profiles: Vec<PathBuf> = listed(run)?
        .into_iter()
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "profraw")
        })
        .collect();
    let mut programs = BTreeMap::new();
    let mut unnamed = Vec::new();
    let ids = first_failure(each(&links, |link| {
        guarded(stop, link, || build_id(tools, link, stop))
    }))?;
    for (link, id) in links.iter().zip(ids) {
        match id {
            Some(id) => {
                programs.insert(id, link.clone());
            }
            None => unnamed.push(link.display().to_string()),
        }
    }
    if !unnamed.is_empty() {
        return Err(Error::Unnamed {
            count: unnamed.len(),
            named: first_three(unnamed),
        });
    }
    std::fs::create_dir(&merging).map_err(io(&merging))?;
    let results = each(&profiles, |profile| {
        guarded(stop, profile, || {
            evaluated(tools, &merging, &programs, profile, stop)
        })
    });
    std::fs::remove_dir_all(&merging).map_err(io(&merging))?;
    let results = first_failure(results)?;
    let foreign: Vec<String> = results
        .iter()
        .filter(|result| result.program.is_none())
        .map(|result| name_of(&result.profile))
        .collect();
    if !foreign.is_empty() {
        return Err(Error::Foreign {
            count: foreign.len(),
            named: first_three(foreign),
        });
    }
    std::fs::create_dir(&away).map_err(io(&away))?;
    let mut export = String::new();
    let mut by_program = BTreeMap::new();
    for result in results {
        let (Some(program), Some(counted)) = (result.program, result.counted) else {
            continue;
        };
        let moved = away.join(name_of(&result.profile));
        std::fs::rename(&result.profile, &moved).map_err(io(&moved))?;
        export.push_str(&counted);
        *by_program.entry(name_of(&program)).or_insert(0) += 1;
    }
    std::fs::write(out, export).map_err(io(out))?;
    Ok(Apart {
        evaluated: profiles.len(),
        by_program,
    })
}

/// `work` on `what`, unless `stop` is set; a failure sets it, so that the
/// rest of the run ends rather than goes on to no purpose.
fn guarded<T>(
    stop: &AtomicBool,
    what: &Path,
    work: impl FnOnce() -> Result<T, Error>,
) -> Result<T, Error> {
    if stop.load(Ordering::SeqCst) {
        return Err(Error::Stopped {
            before: what.to_owned(),
        });
    }
    let done = work();
    if done.is_err() {
        stop.store(true, Ordering::SeqCst);
    }
    done
}

/// `results`, or the failure that stopped the run: never one its stop made
/// where another made the stop.
fn first_failure<T>(results: Vec<Result<T, Error>>) -> Result<Vec<T>, Error> {
    let mut kept = Vec::with_capacity(results.len());
    let mut stopped = None;
    for result in results {
        match result {
            Ok(value) => kept.push(value),
            Err(error) if error.stopped() => {
                stopped.get_or_insert(error);
            }
            Err(error) => return Err(error),
        }
    }
    stopped.map_or(Ok(kept), Err)
}

/// `run` with `.<suffix>` after its name: a directory beside it.
fn beside(run: &Path, suffix: &str) -> PathBuf {
    let mut name = run.as_os_str().to_owned();
    name.push(".");
    name.push(suffix);
    PathBuf::from(name)
}

/// `directory` removed, where a run before left it.
fn emptied(directory: &Path) -> Result<(), Error> {
    match std::fs::remove_dir_all(directory) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(io(directory)(error)),
        _ => Ok(()),
    }
}

/// What `directory` holds, its paths in order.
fn listed(directory: &Path) -> Result<Vec<PathBuf>, Error> {
    let mut paths = std::fs::read_dir(directory)
        .and_then(|entries| {
            entries
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<std::io::Result<Vec<_>>>()
        })
        .map_err(io(directory))?;
    paths.sort();
    Ok(paths)
}

/// The file name of `path`, as text.
fn name_of(path: &Path) -> String {
    path.file_name()
        .unwrap_or(path.as_os_str())
        .to_string_lossy()
        .into_owned()
}

/// The first three of `named`, said.
fn first_three(named: Vec<String>) -> String {
    named.into_iter().take(3).collect::<Vec<_>>().join(", ")
}

/// The error of a file or directory at `path`.
fn io(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |source| Error::Io {
        path: path.to_owned(),
        source,
    }
}

/// `work` done on each of `items`, as many at once as this process may run
/// on -- which a control group or an affinity can make fewer than the
/// machine has -- its results in the order of `items`.
fn each<I: Sync, T: Send>(items: &[I], work: impl Fn(&I) -> T + Sync) -> Vec<T> {
    let next = AtomicUsize::new(0);
    let workers = std::thread::available_parallelism().map_or(1, NonZeroUsize::get);
    let mut done: Vec<(usize, T)> = std::thread::scope(|scope| {
        let threads: Vec<_> = (0..workers.min(items.len()))
            .map(|_| {
                scope.spawn(|| {
                    let mut done = Vec::new();
                    // Ordering: Relaxed -- a counter that hands out distinct indices; the
                    // read-modify-write alone makes them unique, `items` is shared read-only,
                    // and the results return through `join`, which synchronises.
                    let mut index = next.fetch_add(1, Ordering::Relaxed);
                    while let Some(item) = items.get(index) {
                        done.push((index, work(item)));
                        // Ordering: Relaxed -- as above: only distinct indices are handed out.
                        index = next.fetch_add(1, Ordering::Relaxed);
                    }
                    done
                })
            })
            .collect();
        threads.into_iter().flat_map(joined).collect()
    });
    done.sort_by_key(|(index, _)| *index);
    done.into_iter().map(|(_, result)| result).collect()
}

/// What the thread `thread` returned; its panic, where it panicked, the
/// caller's.
fn joined<T>(thread: std::thread::ScopedJoinHandle<'_, T>) -> T {
    thread
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

/// The program at `program` and its binary ID, or none.
fn build_id(
    tools: &Tools,
    program: &Path,
    stop: &Arc<AtomicBool>,
) -> Result<Option<String>, Error> {
    let notes = said(
        &Program::new(&tools.readobj).arg("--notes").arg(program),
        stop,
    )?;
    Ok(binary_ids(&notes).into_iter().next())
}

/// The profile at `profile`, evaluated alone by its programs -- the one that
/// wrote it and any library it loaded, each named by its binary ID -- in
/// `merging`.
fn evaluated(
    tools: &Tools,
    merging: &Path,
    programs: &BTreeMap<String, PathBuf>,
    profile: &Path,
    stop: &Arc<AtomicBool>,
) -> Result<Evaluated, Error> {
    let ids = binary_ids(&said(
        &Program::new(&tools.profdata)
            .args(["show", "--binary-ids"])
            .arg(profile),
        stop,
    )?);
    let named: Vec<&PathBuf> = ids.iter().filter_map(|id| programs.get(id)).collect();
    let Some((program, libraries)) = named.split_first() else {
        return Ok(Evaluated {
            profile: profile.to_owned(),
            program: None,
            counted: None,
        });
    };
    let merged = merging.join(format!("{}.profdata", name_of(profile)));
    said(
        &Program::new(&tools.profdata)
            .args(["merge", "-sparse"])
            .arg(profile)
            .arg("-o")
            .arg(&merged),
        stop,
    )?;
    let mut instrumented = OsString::from("-instr-profile=");
    instrumented.push(&merged);
    let export = |format: &[&str]| {
        Program::new(&tools.cov)
            .arg("export")
            .args(format)
            .arg(&instrumented)
            .arg(format!("-ignore-filename-regex={STANDARD_LIBRARY}"))
            .arg(program)
            .args(libraries.iter().map(|library| {
                let mut object = OsString::from("-object=");
                object.push(library);
                object
            }))
    };
    let counted = streamed(&export(&["-format=text"]), stop, below_zero).and_then(|below| {
        if below {
            streamed(&export(&["-format=lcov", "-skip-functions"]), stop, reached).map(Some)
        } else {
            Ok(None)
        }
    });
    let removed = std::fs::remove_file(&merged).map_err(io(&merged));
    let counted = counted?;
    removed?;
    Ok(Evaluated {
        profile: profile.to_owned(),
        program: Some((*program).clone()),
        counted,
    })
}

/// What `program` printed, run to its end within [`DEADLINE`], or until
/// `stop` is set.
fn said(program: &Program, stop: &Arc<AtomicBool>) -> Result<String, Error> {
    let said = program.clone().until(Arc::clone(stop)).output(DEADLINE)?;
    if said.exit.success() {
        Ok(String::from_utf8_lossy(&said.output).into_owned())
    } else {
        Err(failed(program, said.exit, &said.errors))
    }
}

/// The failure of `program`, which ended so, having said `said` last.
fn failed(program: &Program, exit: Exit, said: &[u8]) -> Error {
    Error::Failed {
        program: program.said(),
        status: exit.status(),
        said: String::from_utf8_lossy(said).trim().to_owned(),
    }
}

/// What `read` makes of what `program` prints, read as it prints it: an
/// export names every region and line of every source its program was
/// compiled from, tens of megabytes, which are never held whole. Its errors
/// come on the same stream, and the end of it is what its failure is said
/// with. It is ended where `stop` is set while it runs.
fn streamed<T>(
    program: &Program,
    stop: &AtomicBool,
    read: impl FnOnce(&mut dyn BufRead) -> Result<T, std::io::Error>,
) -> Result<T, Error> {
    let (reader, writer) = std::io::pipe().map_err(unstarted(program))?;
    let mut started = program.start(&File::from(OwnedFd::from(writer)), None)?;
    // The pipe's one writer is now the program's: it ends where the program
    // ends, or where its deadline ends it.
    let mut tail = Tail::new(reader);
    let (read, waited) = std::thread::scope(|scope| {
        let waiting = scope.spawn(|| started.wait(DEADLINE, Some(stop)));
        let mut buffered = BufReader::with_capacity(1 << 16, &mut tail);
        // Read to its end whatever `read` left: a program never waits on a
        // pipe no one reads.
        let read = read(&mut buffered)
            .and_then(|read| std::io::copy(&mut buffered, &mut std::io::sink()).map(|_| read));
        (read, joined(waiting))
    });
    let exit = ended(program, waited.map_err(unwaited(program))?, &tail.said)?;
    let read = read.map_err(unwaited(program))?;
    if exit.success() {
        Ok(read)
    } else {
        Err(failed(program, exit, &tail.said))
    }
}

/// How `program` ended, which a wait saw so.
fn ended(program: &Program, waited: Waited, said: &[u8]) -> Result<Exit, Error> {
    match waited {
        Waited::Exited(exit) => Ok(exit),
        Waited::Overran => {
            let said = String::from_utf8_lossy(said);
            Err(process::Error::Overran {
                program: format!("{} (which said {:?})", program.said(), said.trim()),
                within: DEADLINE,
            }
            .into())
        }
        Waited::Interrupted(signal) => Err(process::Error::Interrupted {
            program: program.said(),
            signal,
        }
        .into()),
        Waited::Stopped => Err(process::Error::Stopped {
            program: program.said(),
        }
        .into()),
    }
}

/// The error of a program that could not be started.
fn unstarted(program: &Program) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |source| {
        process::Error::Start {
            program: program.said(),
            source,
        }
        .into()
    }
}

/// The error of a program that could not be waited for, or read.
fn unwaited(program: &Program) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |source| {
        process::Error::Wait {
            program: program.said(),
            source,
        }
        .into()
    }
}

/// A stream read, its last [`TAIL`] bytes kept.
struct Tail<R> {
    /// The stream.
    stream: R,
    /// Its last bytes.
    said: Vec<u8>,
}

impl<R> Tail<R> {
    /// `stream`, nothing read of it yet.
    fn new(stream: R) -> Self {
        Self {
            stream,
            said: Vec::new(),
        }
    }
}

impl<R: Read> Read for Tail<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = self.stream.read(buffer)?;
        self.said.extend_from_slice(&buffer[..read]);
        let over = self.said.len().saturating_sub(TAIL);
        self.said.drain(..over);
        Ok(read)
    }
}

/// Whether LLVM's JSON export, read from `reader` to its end, holds a count
/// below zero: an element of a region's or a branch's array -- a number
/// right after `[` or `,` and right before `]` or `,` -- from
/// [`BELOW_ZERO_IN_JSON`] up. A number inside a name is preceded by a
/// letter, and passed over.
///
/// # Errors
///
/// Where the export could not be read.
pub fn below_zero(reader: &mut dyn BufRead) -> Result<bool, std::io::Error> {
    let mut found = false;
    // The number read since a `[` or a `,`; none where something else came
    // between.
    let mut number: Option<u128> = None;
    loop {
        let buffer = reader.fill_buf()?;
        if buffer.is_empty() {
            return Ok(found);
        }
        for &byte in buffer {
            if byte.is_ascii_digit() {
                number = number.map(|number| {
                    number
                        .saturating_mul(10)
                        .saturating_add(u128::from(byte - b'0'))
                });
            } else {
                found |= matches!(byte, b']' | b',')
                    && number.is_some_and(|number| number >= BELOW_ZERO_IN_JSON);
                number = matches!(byte, b'[' | b',').then_some(0);
            }
        }
        let length = buffer.len();
        reader.consume(length);
    }
}

/// An lcov export, read from `reader` to its end, kept for the lines it
/// counted: its source lines, each with every line whose count is above
/// zero and below [`BELOW_ZERO`]. Whatever else it says -- a tool's
/// warning -- is passed over.
///
/// # Errors
///
/// Where the export could not be read.
pub fn reached(reader: &mut dyn BufRead) -> Result<String, std::io::Error> {
    let mut kept = String::new();
    // The source the lines read are of, until a line of it is kept.
    let mut source: Option<String> = None;
    let mut unkept = false;
    let mut bytes = Vec::new();
    while reader.read_until(b'\n', &mut bytes)? > 0 {
        let read = String::from_utf8_lossy(&bytes);
        let line = read.trim_end_matches('\n');
        if line.starts_with("SF:") {
            source = Some(line.to_owned());
            unkept = true;
        } else if let (Some(counted), Some(source)) = (line.strip_prefix("DA:"), &source) {
            let count = counted
                .split(',')
                .nth(1)
                .and_then(|count| count.parse::<u64>().ok());
            if count.is_some_and(|count| count > 0 && count < BELOW_ZERO) {
                if unkept {
                    kept.push_str(source);
                    kept.push('\n');
                    unkept = false;
                }
                kept.push_str(line);
                kept.push('\n');
            }
        }
        bytes.clear();
    }
    Ok(kept)
}

/// The binary IDs `llvm-profdata show --binary-ids` or `llvm-readobj
/// --notes` says, in their order, in lower case.
#[must_use]
pub fn binary_ids(text: &str) -> Vec<String> {
    let mut ids = Vec::new();
    let mut listing = false;
    for line in text.lines().map(str::trim) {
        if let Some(id) = line.strip_prefix("Build ID:") {
            ids.push(id.trim().to_ascii_lowercase());
        } else if line == "Binary IDs:" {
            listing = true;
        } else if listing && !line.is_empty() && line.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            ids.push(line.to_ascii_lowercase());
        } else {
            listing = false;
        }
    }
    ids
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::io::BufRead;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    use atomos_testkit::timeout::Timeout;

    use super::{
        Apart, BELOW_ZERO, Error, Tail, Tools, apart, below_zero, binary_ids, each, ended,
        first_failure, reached, streamed, unstarted, unwaited,
    };
    use crate::process::{self, Exit, Program, Waited};

    /// A run's stop flag, not set.
    fn go() -> Arc<AtomicBool> {
        Arc::new(AtomicBool::new(false))
    }

    /// A run's stop flag, set.
    fn stopped() -> Arc<AtomicBool> {
        Arc::new(AtomicBool::new(true))
    }

    /// A reader that hands out one byte at a time: a number split across
    /// every read.
    struct Trickle<'a>(&'a [u8]);

    impl std::io::Read for Trickle<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let Some((first, rest)) = self.0.split_first() else {
                return Ok(0);
            };
            buffer[0] = *first;
            self.0 = rest;
            Ok(1)
        }
    }

    #[test]
    fn an_export_s_counted_lines_are_its_counts_above_zero_and_below_two_to_the_sixty_third() {
        for (export, kept) in [
            (
                "SF:/a.rs\nDA:1,0\nDA:2,3\nend_of_record\nSF:/b.rs\nDA:1,0\n",
                "SF:/a.rs\nDA:2,3\n",
            ),
            (
                "SF:/a.rs\nDA:1,18446744073709551615\nDA:2,1\n",
                "SF:/a.rs\nDA:2,1\n",
            ),
            (
                "SF:/a.rs\nDA:1,9223372036854775807\nDA:2,9223372036854775808\n",
                "SF:/a.rs\nDA:1,9223372036854775807\n",
            ),
            // A line before any source, a count that is none, a checksum
            // after the count, and a tool's warning: only the count read.
            (
                "DA:1,4\nwarning: 1 functions have mismatched data\nSF:/c.rs\nDA:1,x\nDA:2,5,abc\n",
                "SF:/c.rs\nDA:2,5,abc\n",
            ),
        ] {
            assert_eq!(
                reached(&mut export.as_bytes()).expect("read"),
                kept,
                "{export:?}"
            );
        }
        assert_eq!(BELOW_ZERO, 9_223_372_036_854_775_808);
    }

    #[test]
    fn a_region_below_zero_is_found_in_the_json_export_and_a_number_in_a_name_is_not() {
        for (export, below) in [
            (
                "\"regions\":[[473,25,473,42,9223372036854775807,0,0,0]]",
                true,
            ),
            (
                "\"regions\":[[473,25,473,42,1,0,0,0],[474,1,474,9,0,0,0,0]]",
                false,
            ),
            (
                "\"branches\":[[12,5,12,9,3,18446744073709551615,0,0,4]]",
                true,
            ),
            (
                "\"name\":\"_RNvCs9223372036854775807_1a\",\"count\":2",
                false,
            ),
            ("[8999999999999999999,1]", false),
            ("[9000000000000000000]", true),
            ("[99999999999999999999999999999999999999999,1]", true),
            ("[,]", false),
        ] {
            assert_eq!(
                below_zero(&mut export.as_bytes()).expect("read"),
                below,
                "{export}"
            );
            let mut trickled = std::io::BufReader::with_capacity(1, Trickle(export.as_bytes()));
            assert_eq!(
                below_zero(&mut trickled).expect("read"),
                below,
                "{export}, a byte at a time"
            );
        }
    }

    #[test]
    fn binary_ids_are_read_from_a_profile_s_listing_and_a_program_s_notes() {
        for (text, ids) in [
            (
                "Instrumentation level: Front-end\nBinary IDs: \nF73C4CC8\nTotal count: 10\n",
                vec!["f73c4cc8"],
            ),
            (
                "Notes [\n  Type: NT_GNU_BUILD_ID\n  Build ID: 0a1B2c\n]\n",
                vec!["0a1b2c"],
            ),
            ("Binary IDs: \nTotal count: 3\n", vec![]),
            ("Binary IDs:\n\nab\n", vec![]),
        ] {
            assert_eq!(binary_ids(text), ids, "{text:?}");
        }
    }

    #[test]
    fn work_done_side_by_side_comes_back_in_order_and_a_worker_s_panic_is_the_caller_s() {
        let items: Vec<u32> = (0..64).rev().collect();
        assert_eq!(
            each(&items, |item| item * 2),
            items.iter().map(|item| item * 2).collect::<Vec<_>>()
        );
        assert_eq!(each(&[] as &[u32], |item| *item), Vec::<u32>::new());
        let caught = std::panic::catch_unwind(|| {
            each(&[1_u8, 2], |item| {
                assert!(*item != 2, "the second item");
                *item
            })
        });
        let panic = caught.expect_err("the worker's panic");
        assert_eq!(
            panic.downcast_ref::<&str>().copied(),
            Some("the second item")
        );
    }

    #[test]
    fn a_tail_keeps_the_last_bytes_of_a_stream() {
        let said: Vec<u8> = b"0123456789".iter().cycle().take(5000).copied().collect();
        let mut tail = Tail::new(said.as_slice());
        let mut buffered = std::io::BufReader::with_capacity(700, &mut tail);
        let mut read = Vec::new();
        while !buffered.fill_buf().expect("read").is_empty() {
            read.extend_from_slice(buffered.buffer());
            let length = buffered.buffer().len();
            buffered.consume(length);
        }
        assert_eq!(read, said);
        assert_eq!(tail.said, said[5000 - super::TAIL..]);
    }

    /// Verifies: REQ-CI-361. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_tool_that_ran_past_its_deadline_or_was_interrupted_is_said_so() {
        let program = Program::new("llvm-cov").arg("export");
        assert_eq!(
            ended(&program, Waited::Exited(Exit::Code(1)), b"").expect("ended"),
            Exit::Code(1)
        );
        let overran = ended(&program, Waited::Overran, b" stuck\n").expect_err("overran");
        assert_eq!(
            atomos_error::said(&overran),
            "llvm-cov export (which said \"stuck\") ran past its deadline of 600 s and was ended"
        );
        let interrupted = ended(&program, Waited::Interrupted(15), b"").expect_err("interrupted");
        assert!(matches!(
            interrupted,
            Error::Program(process::Error::Interrupted { signal: 15, .. })
        ));
        let stopped = ended(&program, Waited::Stopped, b"").expect_err("stopped");
        assert_eq!(
            atomos_error::said(&stopped),
            "llvm-cov export was ended, as the job that started it was asked to end"
        );
        let gone = std::io::Error::other("gone");
        assert!(matches!(
            unstarted(&program)(gone),
            Error::Program(process::Error::Start { .. })
        ));
        let gone = std::io::Error::other("gone");
        assert!(matches!(
            unwaited(&program)(gone),
            Error::Program(process::Error::Wait { .. })
        ));
    }

    /// Fake LLVM tools in `directory`, over profiles written as text: a
    /// profile's first line its binary IDs, in hexadecimal as LLVM's tools
    /// say them, its second its JSON export, the rest its lcov export. A
    /// program's binary ID is its file name, but for one named
    /// `anonymous`, which has none; a profile whose first ID is `fa11ed`
    /// fails its export, and one whose first is `d0d0` its listing.
    fn fake_tools(directory: &Path) -> Tools {
        let bin = directory.join("bin");
        std::fs::create_dir(&bin).expect("made");
        atomos_testkit::executable::write(
            bin.join("llvm-readobj"),
            "#!/bin/sh\nname=$(basename \"$2\")\n\
             [ \"$name\" = anonymous ] || printf 'Notes [\\n  Build ID: %s\\n]\\n' \"$name\"\n",
            0o755,
        );
        atomos_testkit::executable::write(
            bin.join("llvm-profdata"),
            "#!/bin/sh\nif [ \"$1\" = show ]; then\n\
             set -- $(head -n1 \"$3\")\n\
             [ \"$1\" = d0d0 ] && { echo 'the profile is unreadable' >&2; exit 2; }\n\
             printf 'Binary IDs: \\n'; printf '%s\\n' \"$@\"\n\
             else cp \"$3\" \"$5\"; fi\n",
            0o755,
        );
        atomos_testkit::executable::write(
            bin.join("llvm-cov"),
            "#!/bin/sh\nfor argument; do\n\
             case $argument in -instr-profile=*) profile=${argument#-instr-profile=} ;; esac\n\
             done\n\
             set -- $(head -n1 \"$profile\") \"$2\"\n\
             [ \"$1\" = fa11ed ] && { echo 'malformed instrumentation profile data' >&2; exit 1; }\n\
             shift $(($# - 1))\n\
             case $1 in\n\
             -format=text) sed -n 2p \"$profile\" ;;\n\
             *) echo 'warning: 1 functions have mismatched data' >&2; sed -n '3,$p' \"$profile\" ;;\n\
             esac\n",
            0o755,
        );
        Tools::in_directory(&bin)
    }

    /// A run in `directory`: programs by these names, as links under
    /// `debug/<n>/`, and profiles by these names and contents.
    fn run_of(directory: &Path, programs: &[&str], profiles: &[(&str, &str)]) -> PathBuf {
        let run = directory.join("measured");
        for (number, program) in programs.iter().enumerate() {
            let linked = run.join("debug").join(number.to_string());
            std::fs::create_dir_all(&linked).expect("made");
            std::os::unix::fs::symlink("/nonexistent/program", linked.join(program))
                .expect("linked");
        }
        std::fs::create_dir_all(run.join("debug")).expect("made");
        for (name, contents) in profiles {
            std::fs::write(run.join(name), contents).expect("written");
        }
        run
    }

    #[test]
    fn a_profile_with_a_region_below_zero_is_set_apart_with_the_lines_it_counted() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let tools = fake_tools(directory.path());
        let run = run_of(
            directory.path(),
            &["a1fa", "be7a"],
            &[
                (
                    "ended.profraw",
                    "a1fa be7a\n[[1,1,1,9,9223372036854775807]]\nSF:/a.rs\nDA:1,0\nDA:2,1\nDA:3,18446744073709551615\n",
                ),
                ("whole.profraw", "be7a\n[[1,1,1,9,4]]\nSF:/b.rs\nDA:1,4\n"),
                ("also.profraw", "a1fa\n[[2,1,2,9,1]]\nSF:/a.rs\nDA:1,1\n"),
                ("messages.json", "not a profile\n"),
            ],
        );
        // A run before left both directories.
        std::fs::create_dir_all(directory.path().join("measured.apart/old")).expect("made");
        std::fs::create_dir_all(directory.path().join("measured.merging")).expect("made");
        let out = directory.path().join("lcov.info.apart");
        let found = apart(&run, &out, &tools, &go()).expect("evaluated");
        assert_eq!(
            found,
            Apart {
                evaluated: 3,
                by_program: BTreeMap::from([("a1fa".to_owned(), 1)]),
            }
        );
        assert_eq!(
            found.said(),
            "3 profile(s) evaluated alone: 1 of a process that ended inside a call, a region below zero, set apart\n  \
             set apart: 1 of a1fa\n"
        );
        assert_eq!(
            std::fs::read_to_string(&out).expect("written"),
            "SF:/a.rs\nDA:2,1\n"
        );
        let names = |path: &Path| -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(path)
                .expect("listed")
                .map(|entry| {
                    entry
                        .expect("listed")
                        .file_name()
                        .to_string_lossy()
                        .into_owned()
                })
                .collect();
            names.sort();
            names
        };
        assert_eq!(
            names(&directory.path().join("measured.apart")),
            ["ended.profraw"]
        );
        assert_eq!(
            names(&run),
            ["also.profraw", "debug", "messages.json", "whole.profraw"]
        );
        assert!(!directory.path().join("measured.merging").exists());
        // A run with nothing set apart writes an empty export.
        std::fs::remove_file(directory.path().join("measured.apart/ended.profraw"))
            .expect("removed");
        let found = apart(&run, &out, &tools, &go()).expect("evaluated");
        assert!(found.by_program.is_empty());
        assert_eq!(std::fs::read_to_string(&out).expect("written"), "");
    }

    #[test]
    fn a_program_without_a_binary_id_or_a_profile_of_no_program_fails_the_run() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let tools = fake_tools(directory.path());
        let out = directory.path().join("lcov.info.apart");
        let run = run_of(directory.path(), &["a1fa", "anonymous"], &[]);
        let unnamed = apart(&run, &out, &tools, &go()).expect_err("unnamed");
        assert!(
            matches!(&unnamed, Error::Unnamed { count: 1, named } if named.ends_with("/1/anonymous")),
            "{unnamed:?}"
        );
        assert!(
            atomos_error::said(&unnamed).starts_with(
                "1 program(s) of the run carry no binary ID, and their processes could not be evaluated alone: "
            ),
            "{unnamed:?}"
        );
        std::fs::remove_dir_all(run.join("debug/1")).expect("removed");
        for name in ["a", "b", "c", "d"] {
            std::fs::write(run.join(format!("{name}.profraw")), "9a3a\n[]\n").expect("written");
        }
        let foreign = apart(&run, &out, &tools, &go()).expect_err("foreign");
        assert_eq!(
            atomos_error::said(&foreign),
            "4 profile(s) name no program of the run by their binary IDs, and could not be evaluated alone: \
             a.profraw, b.profraw, c.profraw"
        );
    }

    /// Verifies: REQ-CI-361. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_tool_that_failed_fails_the_run_with_what_it_said() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let tools = fake_tools(directory.path());
        let out = directory.path().join("lcov.info.apart");
        let run = run_of(
            directory.path(),
            &["fa11ed", "d0d0"],
            &[("a.profraw", "fa11ed\n[]\n")],
        );
        let failed = apart(&run, &out, &tools, &go()).expect_err("failed");
        assert!(
            matches!(&failed, Error::Failed { status: 1, said, .. } if said == "malformed instrumentation profile data"),
            "{failed:?}"
        );
        assert!(
            atomos_error::said(&failed)
                .ends_with("ended with status 1: malformed instrumentation profile data"),
            "{failed:?}"
        );
        // The merged profile is removed whatever the export did.
        assert!(!directory.path().join("measured.merging").exists());
        std::fs::write(run.join("a.profraw"), "d0d0\n[]\n").expect("written");
        let failed = apart(&run, &out, &tools, &go()).expect_err("failed");
        assert!(
            matches!(&failed, Error::Failed { status: 2, said, .. } if said == "the profile is unreadable"),
            "{failed:?}"
        );
        // A run that is not there, and an export that cannot be written.
        let missing =
            apart(&directory.path().join("none"), &out, &tools, &go()).expect_err("missing");
        assert!(matches!(missing, Error::Io { .. }), "{missing:?}");
        std::fs::remove_file(run.join("a.profraw")).expect("removed");
        let unwritten =
            apart(&run, &directory.path().join("none/lcov"), &tools, &go()).expect_err("unwritten");
        assert!(
            atomos_error::said(&unwritten).contains("none/lcov could not be read, made or moved"),
            "{unwritten:?}"
        );
    }

    #[test]
    fn a_run_left_where_it_cannot_be_removed_is_said() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let tools = fake_tools(directory.path());
        let run = run_of(directory.path(), &[], &[]);
        // A file where the directory beside the run is: not a directory to
        // remove, and not one that is missing.
        std::fs::write(directory.path().join("measured.apart"), "").expect("written");
        let left = apart(&run, &directory.path().join("lcov"), &tools, &go()).expect_err("left");
        assert!(matches!(left, Error::Io { .. }), "{left:?}");
    }

    #[test]
    fn a_stopped_run_ends_the_tool_it_runs_and_says_so() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let ready = directory.path().join("ready");
        let ended = directory.path().join("ended");
        let tool = directory.path().join("llvm-cov");
        // A tool that would run for ten minutes, says when it is listening,
        // and says where it is asked to end.
        atomos_testkit::executable::write(
            &tool,
            format!(
                "#!/bin/sh\ntrap 'echo ended > {}; exit 143' TERM\n: > {}\nsleep 600 &\nwait $!\n",
                ended.display(),
                ready.display()
            ),
            0o755,
        );
        // The stop comes while the tool runs: a stop before its trap is set
        // would end it unheard, and prove nothing about the stop.
        let stop = go();
        let error = std::thread::scope(|scope| {
            scope.spawn(|| {
                let deadline = Instant::now() + Timeout::Start.duration();
                while !ready.exists() {
                    assert!(Instant::now() < deadline, "the tool never ran");
                    #[expect(
                        clippy::disallowed_methods,
                        reason = "debt (ci/pauses.tsv): the tool's ready file looked for every 10 ms; the event it should wait on instead: the file made, watched by inotify as atomos_testkit::run::watched waits"
                    )]
                    std::thread::sleep(Duration::from_millis(10));
                }
                stop.store(true, Ordering::SeqCst);
            });
            streamed(&Program::new(&tool), &stop, super::below_zero).expect_err("stopped")
        });
        assert!(
            matches!(error, Error::Program(process::Error::Stopped { .. })),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            std::fs::read_to_string(&ended).expect("the tool was asked to end"),
            "ended\n"
        );
    }

    #[test]
    fn a_run_stopped_before_it_starts_evaluates_nothing() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let tools = fake_tools(directory.path());
        let run = run_of(directory.path(), &["a1fa"], &[("a.profraw", "a1fa\n[]\n")]);
        let error =
            apart(&run, &directory.path().join("lcov"), &tools, &stopped()).expect_err("stopped");
        assert!(
            atomos_error::said(&error).starts_with("the run was asked to end before ")
                && atomos_error::said(&error).ends_with("/debug/0/a1fa was evaluated"),
            "{}",
            atomos_error::said(&error)
        );
        assert!(run.join("a.profraw").exists());
    }

    #[test]
    fn the_failure_that_stopped_a_run_is_said_rather_than_what_its_stop_ended() {
        let stopped_one = || {
            Err(Error::Stopped {
                before: "b.profraw".into(),
            })
        };
        let failed = || {
            Err(Error::Failed {
                program: "llvm-cov export".to_owned(),
                status: 1,
                said: "malformed".to_owned(),
            })
        };
        assert!(matches!(
            first_failure(vec![Ok(1), stopped_one(), failed()]),
            Err(Error::Failed { status: 1, .. })
        ));
        assert!(matches!(
            first_failure(vec![Ok(1), stopped_one(), stopped_one()]),
            Err(Error::Stopped { .. })
        ));
        assert_eq!(
            first_failure::<u8>(vec![Ok(1), Ok(2)]).expect("all"),
            [1, 2]
        );
    }
}
