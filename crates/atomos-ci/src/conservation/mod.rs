// SPDX-License-Identifier: Apache-2.0

//! A coverage run's profiles settled before they are reported, as
//! `cargo xtask __conservation <run>`, which the coverage stage starts: each
//! process's counts of a function it never left set aside, and a profile
//! its process's end tore set apart (CONTRIBUTING.md §7; measurements 0180
//! and 0243; decision 0139's amendment of 2026-12-23).
//!
//! A program built with `-C instrument-coverage` counts a function's
//! regions with as few counters as flow conservation allows: rustc places a
//! counter on some edges of the function's control-flow graph and states
//! every other region's count as an expression over them -- what enters a
//! block leaves it, so an `else` is the condition's count less the
//! `then`'s. The expressions hold for a process that left each function it
//! entered. A process ended inside one -- `SIGKILL` from a test, `exit` in a
//! callee the caller does not know diverges, a thread still running when
//! the process ends, a forked child that runs a new program -- left a block
//! it entered and never left, and every count derived across that block is
//! off by one either way: below what it ran, even below zero, or above it,
//! on a region it never reached (measurement 0210, section 5). The report
//! adds every process's counters before it evaluates the expressions, so
//! one such process's minus one cancels another's plus one, and a line one
//! test runs reads as never run (atomos-dbus's `connection.rs:497`,
//! 2026-12-22). The counters themselves are exact: rustc adds to them
//! atomically, and no increment is lost between threads (measurement 0180).
//!
//! A count below zero is impossible for a process that left the function:
//! it is the process's own proof that it did not. So each profile is read
//! as its process's alone ([`profile`]) -- its threads', and those of a
//! child forked without a new program, which count into the parent's mapped
//! file --, each function's regions are counted from that process's
//! counters alone by the program's mapping ([`mapping`]), and a function
//! with a region below zero has its counters in that process set to zero in
//! the profile, in place: it contributes nothing, neither what it cancels
//! nor what it adds. Every other function's counts, all at zero or above,
//! stay; the sum llvm-cov then makes of them is positive on a region exactly
//! where one process's own counts are, and [`crate::coverage`] fails a
//! summed count below zero as a profile this missed. What was set aside is written
//! to the run's `settled.tsv`, a line a function a process. No tool is run:
//! the profiles and the programs are read in Rust, each once.
//!
//! What this cannot see, and the measurement names: a process ended inside
//! a block whose derived counts it raised without taking any below zero --
//! blocked in the call of an `if`'s condition, so that the `else`, its
//! count the condition's less the `then`'s, reads as reached -- and the
//! frames below the one set aside: a caller of the function the process
//! never left counts the regions after the call as reached, without a
//! count below zero. Only the function that holds the count below zero is
//! set aside; no count of the profile tells the rest of such a process from
//! one that ran on, and only a process that left its functions is exact. A
//! profile two processes wrote alike -- the same program under the same
//! process ID, in two PID namespaces -- is read as one.
//!
//! Every profile must name a program of the run by its binary IDs, and
//! every program carry one (its GNU build ID): a profile that names none
//! was not measured by this run, and fails it. The build's own processes --
//! build scripts, which cargo runs as it builds and names no program of --
//! count into a directory of their own (the stage's `coverage_measure`),
//! which no report reads.
//!
//! A profile this reader cannot read is either torn or damaged (measurement
//! 0180, §7). Torn: in continuous mode the profiling runtime, before `main`,
//! creates the file, writes the whole profile into it through `stdio`, a
//! block at a time, and only then maps its counters; a process ended in
//! between -- `SIGKILL` from a test that ends a program as it starts --
//! leaves the file empty, or a prefix of the profile, its header whole and
//! the sections it states beyond the file's end. Such a process counted
//! nothing, so the profile is moved to `<run>.apart/`, where the report does
//! not read it, and said: its name, its program and its size. Its program
//! is told by the file's name -- the stage names a profile
//! `atomos-%p-%m%c.profraw`, a machine's `machine-<share>-%p-%m%c.profraw`,
//! and `%m` is the runtime's signature of the program's instrumentation --
//! from the run's whole profiles of the same signature, which every process
//! of one program writes alike and equally long; where the run holds none,
//! it is said so. A refused profile is torn where it is cut off as a kill
//! leaves one and it is shorter than its program's whole profiles; any
//! other is damaged and fails the run with why. More torn profiles in a run
//! than [`TORN_BOUND`] fail it too: a run's kills leave one now and then,
//! and more speak of a cause that is not chance. A later process of the
//! program under the same process ID (in a PID namespace of its own) finds
//! the torn file, which the runtime refuses to merge with, and counts
//! nothing either, unsaid.
//!
//! Nothing of the run is written before every profile is read and judged:
//! a run that fails is left as it was.

pub mod mapping;
pub mod profile;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::ops::Range;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};

use atomos_syscall_process::replacement::{self, Existing, Name};

use mapping::Mapping;

/// The record of what a settlement set aside, in the run's directory.
pub const SETTLED: &str = "settled.tsv";

/// The directory of a run that holds a directory a program, each with a
/// link to the program (`coverage_measure` in `ci/legacy.sh`).
const PROGRAMS: &str = "debug";

/// The most torn profiles a run may leave (measurement 0180, §7): one torn
/// profile in 19 runs of about 3,000 profiles each was seen, whose rate's
/// 95 % upper bound, 0.25 a run, makes more than three in one run a chance
/// of about one in 7,500 runs; a full disk or a program its confinement or
/// its test ends as it starts tears more.
pub const TORN_BOUND: usize = 3;

/// What a settlement found.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Settlement {
    /// The programs whose mappings were read.
    pub programs: usize,
    /// The profiles read and settled, a process each; a torn one is in
    /// [`Settlement::torn`] instead.
    pub profiles: usize,
    /// The functions with counts, a process each, that a mapping counts.
    pub counted: usize,
    /// Those whose counts no program of the run maps: llvm-cov reports
    /// none of them either.
    pub unmapped: usize,
    /// Those whose counters are fewer than their mapping names, which
    /// llvm-cov reports as a mismatch and passes over.
    pub mismatched: usize,
    /// Those set aside, each with what shows it: written to
    /// [`SETTLED`].
    pub set_aside: Vec<SetAside>,
    /// The profiles torn by their process's end, set apart.
    pub torn: Vec<Torn>,
}

/// A function's counts in one process, set aside.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetAside {
    /// The profile, by its file's name.
    pub profile: String,
    /// The hash of the function's name.
    pub name: u64,
    /// Its structural hash.
    pub hash: u64,
    /// Its region with the lowest count: the mapping's number of its file,
    /// its first line.
    pub file: u32,
    /// The region's first line.
    pub line: u32,
    /// The region's count in that process, below zero.
    pub count: i128,
    /// The function's counters in that process, as they were.
    pub counters: Vec<u64>,
    /// Where those counters lie in the profile: the bytes set to zero.
    pub at: Range<usize>,
}

/// A profile its process's end tore in the profiling runtime's first write
/// of it: empty, or a prefix of what its program's whole profiles hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Torn {
    /// Its file name.
    pub profile: String,
    /// Its length in bytes.
    pub size: u64,
    /// Its program's whole profiles, where the run holds any.
    pub whole: Option<Whole>,
}

/// The whole profiles of a torn profile's program: those of the run that
/// share its module signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Whole {
    /// The file name of the program they name; several, should more than
    /// one program share the signature.
    pub program: String,
    /// The longest's length in bytes.
    pub size: u64,
}

atomos_error::error! {
    /// Why a run could not be settled.
    #[derive(Debug)]
    pub enum Error {
        /// A file or directory of the run could not be read, written, made or
        /// moved.
        #[error("{} could not be read, written, made or moved", path.display())]
        Io {
            /// It.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// A program's mapping could not be read.
        #[error(transparent)]
        Mapping(#[from] mapping::Error),
        /// Programs of the run carry no binary ID, which a profile names its
        /// program by.
        #[error(
            "{count} program(s) of the run carry no binary ID, and their processes' profiles could not be told: {named}"
        )]
        Unnamed {
            /// How many.
            count: usize,
            /// The first three.
            named: String,
        },
        /// Profiles of the run name no program of it.
        #[error(
            "{count} profile(s) name no program of the run by their binary IDs, and were not measured by it: {named}"
        )]
        Foreign {
            /// How many.
            count: usize,
            /// The first three, by their names.
            named: String,
        },
        /// A profile this reader refused that is not torn.
        #[error(
            "{profile}, of {size} bytes, could not be read, and is no profile its process's end tore in the runtime's first write -- {why}: {refused}"
        )]
        Damaged {
            /// Its file name.
            profile: String,
            /// Its length in bytes.
            size: u64,
            /// Why it is not torn.
            why: Damage,
            /// Why it could not be read.
            refused: profile::Malformed,
        },
        /// More profiles were torn than a run's kills leave by chance.
        #[error(
            "{count} profile(s) were torn by their process's end in the runtime's first write, more than the {TORN_BOUND} a run's kills leave by chance, which speaks of a cause that is not chance -- a full disk, a program ended as it starts each time: {named}"
        )]
        Torn {
            /// How many.
            count: usize,
            /// The first three, by their names.
            named: String,
        },
    }
}

atomos_error::error! {
    /// Why a profile this reader refused is not torn.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Damage {
        /// It is cut off as no kill leaves one: neither empty nor its header
        /// whole and short of what the header states, or not cut off at all.
        #[error("its refusal is none a process's end leaves")]
        Refusal,
        /// It is not shorter than its program's whole profiles.
        #[error("it is as long as its program's whole profiles, {whole} bytes, or longer")]
        Unshortened {
            /// The longest's length in bytes.
            whole: u64,
        },
    }
}

/// The error of a file or directory at `path`.
fn io(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |source| Error::Io {
        path: path.to_owned(),
        source,
    }
}

/// The entries of the directory `path`, sorted.
fn entries(path: &Path) -> Result<Vec<PathBuf>, Error> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(path).map_err(io(path))? {
        found.push(entry.map_err(io(path))?.path());
    }
    found.sort();
    Ok(found)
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

/// `run` with `.<suffix>` after its name: a directory beside it.
fn beside(run: &Path, suffix: &str) -> PathBuf {
    let mut name = run.as_os_str().to_owned();
    name.push(".");
    name.push(suffix);
    PathBuf::from(name)
}

/// The programs of a run: by its build ID the name of each, and every
/// function's mappings -- by a function's name and structural hash, each
/// distinct mapping a program holds of it; one, where every program was
/// built alike.
#[derive(Debug, Clone, Default)]
pub struct Programs {
    /// The programs read.
    count: usize,
    /// Each program's file name, by its build ID.
    named: BTreeMap<Vec<u8>, String>,
    /// The mappings, by name and hash.
    functions: BTreeMap<(u64, u64), Vec<Mapping>>,
}

impl Programs {
    /// The programs of the run at `run`: each under a directory of its own
    /// in the run's `debug/`.
    ///
    /// # Errors
    ///
    /// The run's programs could not be listed, one of them could not be
    /// read, or some carry no build ID ([`Error::Unnamed`]).
    pub fn of_run(run: &Path) -> Result<Self, Error> {
        let mut paths = Vec::new();
        for directory in entries(&run.join(PROGRAMS))? {
            paths.extend(entries(&directory)?);
        }
        let mut named = BTreeMap::new();
        let mut unnamed = Vec::new();
        let mut found: BTreeMap<(u64, u64), BTreeSet<Mapping>> = BTreeMap::new();
        for path in &paths {
            let program = mapping::program(path)?;
            match program.build_id {
                Some(id) => {
                    named.insert(id, name_of(path));
                }
                None => unnamed.push(path.display().to_string()),
            }
            let Some(section) = program.mapping else {
                continue;
            };
            let functions =
                mapping::read(&section).map_err(|source| mapping::Error::Malformed {
                    path: path.clone(),
                    source,
                })?;
            for function in functions {
                found
                    .entry((function.name, function.hash))
                    .or_default()
                    .insert(function.mapping);
            }
        }
        if !unnamed.is_empty() {
            return Err(Error::Unnamed {
                count: unnamed.len(),
                named: first_three(unnamed),
            });
        }
        Ok(Self {
            count: paths.len(),
            named,
            functions: found
                .into_iter()
                .map(|(key, mappings)| (key, mappings.into_iter().collect()))
                .collect(),
        })
    }

    /// The programs read.
    #[must_use]
    pub fn count(&self) -> usize {
        self.count
    }

    /// The file name of the first program of the run the binary IDs `ids`
    /// name, the one that wrote the profile; none where they name none.
    #[must_use]
    pub fn named(&self, ids: &[Vec<u8>]) -> Option<&str> {
        ids.iter()
            .find_map(|id| self.named.get(id))
            .map(String::as_str)
    }

    /// The mappings of the function of the name's hash `name` and the
    /// structural hash `hash`.
    #[must_use]
    pub fn of_function(&self, name: u64, hash: u64) -> Option<&[Mapping]> {
        self.functions.get(&(name, hash)).map(Vec::as_slice)
    }
}

/// The profile `bytes` of the file named `name`, settled against
/// `programs`: each function whose counts are below zero in a region of
/// any of its mappings is added to `settlement`, with where its counters
/// lie. Nothing is written; [`settle`] sets them to zero.
///
/// # Errors
///
/// The bytes are no raw profile this settlement reads.
pub fn settle_profile(
    name: &str,
    bytes: &[u8],
    programs: &Programs,
    settlement: &mut Settlement,
) -> Result<profile::Profile, profile::Malformed> {
    let read = profile::read(bytes)?;
    settlement.profiles += 1;
    for function in &read.functions {
        let counters = function.counters.values(bytes);
        if counters.iter().all(|counter| *counter == 0) {
            continue;
        }
        let Some(candidates) = programs.of_function(function.name, function.hash) else {
            settlement.unmapped += 1;
            continue;
        };
        let mut lowest: Option<(i128, mapping::Region)> = None;
        let mut counted = false;
        for mapping in candidates {
            let counts = (mapping.counters() <= counters.len())
                .then(|| mapping.counts(&counters))
                .flatten();
            let Some(counts) = counts else {
                continue;
            };
            counted = true;
            for (count, region) in counts.into_iter().zip(&mapping.regions) {
                if count < lowest.map_or(0, |(lowest, _)| lowest) {
                    lowest = Some((count, *region));
                }
            }
        }
        if !counted {
            settlement.mismatched += 1;
            continue;
        }
        settlement.counted += 1;
        if let Some((count, region)) = lowest {
            settlement.set_aside.push(SetAside {
                profile: name.to_owned(),
                name: function.name,
                hash: function.hash,
                file: region.file,
                line: region.line,
                count,
                counters,
                at: function.counters.bytes(),
            });
        }
    }
    Ok(read)
}

/// A profile this reader refused: its path, its length and why.
type Refused = (PathBuf, u64, profile::Malformed);

/// The run at `run` settled: every profile directly in it read against the
/// programs under its `debug/`; once all are judged, the counters of each
/// function set aside set to zero in its profile, each torn profile moved
/// to `<run>.apart/`, which is made anew, and what was set aside written to
/// the run's [`SETTLED`].
///
/// # Errors
///
/// A program or a profile could not be read, a program carries no build
/// ID, a profile names no program of the run, one refused is not torn,
/// more are torn than [`TORN_BOUND`], or a profile or the record could not
/// be written: the run left as it was, but where writing failed.
pub fn settle(run: &Path) -> Result<Settlement, Error> {
    let programs = Programs::of_run(run)?;
    let mut settlement = Settlement {
        programs: programs.count(),
        ..Settlement::default()
    };
    let mut foreign = Vec::new();
    let mut refused: Vec<Refused> = Vec::new();
    // Each signature's whole profiles: the longest's length, and the
    // programs they name.
    let mut whole: BTreeMap<String, (u64, BTreeSet<String>)> = BTreeMap::new();
    for path in entries(run)? {
        if path
            .extension()
            .is_none_or(|extension| extension != "profraw")
        {
            continue;
        }
        let bytes = std::fs::read(&path).map_err(io(&path))?;
        let size = bytes.len() as u64;
        let name = name_of(&path);
        match settle_profile(&name, &bytes, &programs, &mut settlement) {
            Ok(read) => match programs.named(&read.binary_ids) {
                Some(program) => {
                    if let Some(signature) = signature(&path) {
                        let (longest, named) = whole.entry(signature).or_default();
                        *longest = (*longest).max(size);
                        named.insert(program.to_owned());
                    }
                }
                None => foreign.push(name),
            },
            Err(malformed) => refused.push((path, size, malformed)),
        }
    }
    if !foreign.is_empty() {
        return Err(Error::Foreign {
            count: foreign.len(),
            named: first_three(foreign),
        });
    }
    let torn = torn(refused, &whole)?;
    // Each profile to be written, opened for writing before anything of
    // the run is changed: one the settlement may not write -- a profile a
    // test's sandbox left owned by another user -- fails the run as it was.
    let mut by_profile: BTreeMap<&str, Vec<Range<usize>>> = BTreeMap::new();
    for one in &settlement.set_aside {
        by_profile
            .entry(&one.profile)
            .or_default()
            .push(one.at.clone());
    }
    let mut opened = Vec::with_capacity(by_profile.len());
    for (profile, ranges) in by_profile {
        let path = run.join(profile);
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .map_err(io(&path))?;
        opened.push((path, file, ranges));
    }
    let away = beside(run, "apart");
    match std::fs::remove_dir_all(&away) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(io(&away)(error));
        }
        _ => {}
    }
    std::fs::create_dir(&away).map_err(io(&away))?;
    for (path, one) in torn {
        let moved = away.join(&one.profile);
        replacement::moved(Name::path(&path), Name::path(&moved), Existing::Replaced)
            .map_err(io(&moved))?;
        settlement.torn.push(one);
    }
    for (path, file, ranges) in &opened {
        rewritten(path, file, ranges)?;
    }
    let record = run.join(SETTLED);
    std::fs::write(&record, recorded(&settlement.set_aside)).map_err(io(&record))?;
    Ok(settlement)
}

/// The profiles of `refused`, each judged torn by the run's `whole`
/// profiles of its module signature, which name its program; each with its
/// path.
///
/// # Errors
///
/// [`Error::Damaged`], the first refused profile that is not torn, or
/// [`Error::Torn`], more torn than [`TORN_BOUND`].
fn torn(
    refused: Vec<Refused>,
    whole: &BTreeMap<String, (u64, BTreeSet<String>)>,
) -> Result<Vec<(PathBuf, Torn)>, Error> {
    let mut torn = Vec::new();
    for (path, size, malformed) in refused {
        let damaged = |why| Error::Damaged {
            profile: name_of(&path),
            size,
            why,
            refused: malformed.clone(),
        };
        // Empty, or its header whole and the file shorter than the
        // header says: what a write cut off leaves, and nothing else.
        let killed = matches!(
            malformed,
            profile::Malformed::Short { length, .. } if length == 0 || length >= profile::HEADER
        );
        if !killed {
            return Err(damaged(Damage::Refusal));
        }
        let of = signature(&path)
            .and_then(|signature| whole.get(&signature))
            .map(|(longest, programs)| Whole {
                program: programs.iter().cloned().collect::<Vec<_>>().join(" or "),
                size: *longest,
            });
        if let Some(of) = &of
            && size >= of.size
        {
            return Err(damaged(Damage::Unshortened { whole: of.size }));
        }
        torn.push((
            path.clone(),
            Torn {
                profile: name_of(&path),
                size,
                whole: of,
            },
        ));
    }
    if torn.len() > TORN_BOUND {
        return Err(Error::Torn {
            count: torn.len(),
            named: first_three(torn.into_iter().map(|(_, torn)| torn.profile).collect()),
        });
    }
    Ok(torn)
}

/// The module signature in the name of `profile`, as the coverage stage
/// names a profile: `atomos-%p-%m%c.profraw`, or a machine's
/// `machine-<share>-%p-%m%c.profraw`, where the runtime writes `%m`
/// as its signature of the program's instrumentation, `_`, and the index of
/// the file in its pool, and `%c` as nothing.
fn signature(profile: &Path) -> Option<String> {
    let name = profile.file_name()?.to_str()?;
    let (_, merged) = name.strip_suffix(".profraw")?.rsplit_once('-')?;
    let (signature, _) = merged.split_once('_')?;
    (!signature.is_empty() && signature.bytes().all(|byte| byte.is_ascii_digit()))
        .then(|| signature.to_owned())
}

/// The counters at `ranges` set to zero in the profile at `path`, opened
/// for writing as `file`, each where it lies, and nothing else of it: a
/// process still running with the file mapped -- an orphan of a test --
/// counts on into every other counter, and what it counted since the
/// profile was read stays. The file keeps its length, so that no page of it
/// is cut off beneath that process.
///
/// # Errors
///
/// The file could not be written.
fn rewritten(path: &Path, file: &std::fs::File, ranges: &[Range<usize>]) -> Result<(), Error> {
    for range in ranges {
        file.write_all_at(&vec![0; range.len()], range.start as u64)
            .map_err(io(path))?;
    }
    Ok(())
}

/// The record of what was set aside: a heading, then a line a function a
/// process -- its profile, the hashes of its name and its structure, the
/// region found below zero (the mapping's number of its file, its first
/// line, its count), and the counters as they were.
#[must_use]
pub fn recorded(set_aside: &[SetAside]) -> String {
    let mut text = String::from("profile\tname\thash\tfile\tline\tcount\tcounters\n");
    for one in set_aside {
        let counters: Vec<String> = one.counters.iter().map(u64::to_string).collect();
        let _ = writeln!(
            text,
            "{}\t{:016x}\t{:016x}\t{}\t{}\t{}\t{}",
            one.profile,
            one.name,
            one.hash,
            one.file,
            one.line,
            one.count,
            counters.join(",")
        );
    }
    text
}

impl Settlement {
    /// What the stage says of it, a line each.
    #[must_use]
    pub fn said(&self) -> String {
        let processes: BTreeSet<&str> = self
            .set_aside
            .iter()
            .map(|one| one.profile.as_str())
            .collect();
        let mut said = format!(
            "{} profile(s) settled against the mappings of {} program(s): {} function count(s) read, {} of them \
             set aside in {} process(es), each with a region its own counters put below zero -- a function the \
             process never left ({SETTLED}); {} unmapped and {} of too few counters, which llvm-cov passes over too\n",
            self.profiles,
            self.programs,
            self.counted,
            self.set_aside.len(),
            processes.len(),
            self.unmapped,
            self.mismatched,
        );
        for torn in &self.torn {
            let _ = write!(
                said,
                "  set apart, torn by its process's end in the runtime's first write, nothing of it counted: {}, ",
                torn.profile
            );
            let _ = match &torn.whole {
                Some(whole) => writeln!(
                    said,
                    "of {}, {} of its whole {} bytes",
                    whole.program, torn.size, whole.size
                ),
                None => writeln!(
                    said,
                    "{} bytes, of a program no whole profile of the run names",
                    torn.size
                ),
            };
        }
        said
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use super::mapping::tests::{branching, elf, leb, note, section_of};
    use super::mapping::{self, Mapping};
    use super::profile::tests::{BINARY_ID, written};
    use super::profile::{self, HEADER};
    use super::{
        Damage, Error, Programs, SETTLED, SetAside, Settlement, TORN_BOUND, Torn, Whole, recorded,
        rewritten, settle, settle_profile, signature,
    };

    /// The mapping of [`branching`] alone.
    fn branch() -> Mapping {
        mapping::read(&section_of(&[(7, 70, branching())]))
            .expect("read")
            .remove(0)
            .mapping
    }

    /// Programs of `functions` -- each its name's hash, its structural hash
    /// and its mappings -- as read from one program of the ID
    /// [`BINARY_ID`].
    fn programs(functions: &[(u64, u64, Vec<Mapping>)]) -> Programs {
        Programs {
            count: 1,
            named: BTreeMap::from([(BINARY_ID.to_vec(), "program".to_owned())]),
            functions: functions
                .iter()
                .map(|(name, hash, mappings)| ((*name, *hash), mappings.clone()))
                .collect(),
        }
    }

    /// The mapping of one counter and one region counted by `term`.
    fn counted_by(term: u64) -> Mapping {
        let mut bytes = leb(&[1, 0, 1, 1, 0]);
        bytes.extend(leb(&[1, term, 1, 1, 0, 2]));
        mapping::read(&section_of(&[(1, 1, bytes)]))
            .expect("read")
            .remove(0)
            .mapping
    }

    #[test]
    fn a_function_counted_below_zero_is_set_aside_and_every_other_kept() {
        // The branch's code after both arms counted below zero: the
        // process left its condition (counter 0) fewer times than it
        // entered the `then` (counter 1) -- a function it never left.
        let programs = programs(&[(7, 70, vec![branch()]), (8, 80, vec![branch()])]);
        let bytes = written(&[(7, 70, &[0, 1]), (8, 80, &[2, 1]), (9, 90, &[0, 0])]);
        let mut settlement = Settlement::default();
        let read =
            settle_profile("killed.profraw", &bytes, &programs, &mut settlement).expect("settled");
        assert_eq!(read.binary_ids, [BINARY_ID.to_vec()]);
        assert_eq!(programs.named(&read.binary_ids), Some("program"));
        assert_eq!(programs.named(&[vec![9]]), None);
        assert_eq!(
            settlement,
            Settlement {
                programs: 0,
                profiles: 1,
                counted: 2,
                unmapped: 0,
                mismatched: 0,
                set_aside: vec![SetAside {
                    profile: "killed.profraw".to_owned(),
                    name: 7,
                    hash: 70,
                    file: 0,
                    line: 13,
                    count: -1,
                    counters: vec![0, 1],
                    at: read.functions[0].counters.bytes(),
                }],
                torn: Vec::new(),
            }
        );
    }

    #[test]
    fn the_lowest_region_of_every_mapping_of_a_function_is_what_sets_it_aside() {
        // Two programs hold the function mapped two ways; the second counts
        // its region by the first counter less the second.
        let one = programs(&[(1, 1, vec![counted_by(1), counted_by(2)])]);
        let mut settlement = Settlement::default();
        settle_profile("p", &written(&[(1, 1, &[3])]), &one, &mut settlement).expect("settled");
        assert_eq!(settlement.set_aside, []);
        let mut first = leb(&[1, 0, 0, 1]);
        first.extend(leb(&[mapping::tests::counter(1), 1, 1, 0, 2]));
        let mut second = leb(&[
            1,
            0,
            1,
            mapping::tests::counter(0),
            mapping::tests::counter(1),
            1,
        ]);
        second.extend(leb(&[mapping::tests::minus(0), 1, 1, 0, 2]));
        let found: Vec<Mapping> = mapping::read(&section_of(&[(1, 1, first), (1, 1, second)]))
            .expect("read")
            .into_iter()
            .map(|function| function.mapping)
            .collect();
        let two = programs(&[(1, 1, found)]);
        settle_profile("p", &written(&[(1, 1, &[0, 2])]), &two, &mut settlement).expect("settled");
        assert_eq!(
            settlement
                .set_aside
                .iter()
                .map(|one| (one.line, one.count))
                .collect::<Vec<_>>(),
            [(1, -2)]
        );
    }

    #[test]
    fn counts_no_mapping_holds_or_too_few_for_it_are_passed_over_and_counted() {
        let programs = programs(&[(1, 1, vec![branch()])]);
        // Unmapped: no program of the run has the function; too few
        // counters: the mapping names two, the profile has one.
        let mut settlement = Settlement::default();
        settle_profile(
            "p",
            &written(&[(5, 5, &[1]), (1, 1, &[4])]),
            &programs,
            &mut settlement,
        )
        .expect("settled");
        assert_eq!(
            (
                settlement.counted,
                settlement.unmapped,
                settlement.mismatched
            ),
            (0, 1, 1)
        );
        assert_eq!(settlement.set_aside, []);
        assert!(settle_profile("p", &[0; 8], &programs, &mut settlement).is_err());
    }

    /// `bytes`, a profile of [`written`]'s, its binary ID `id`.
    fn of_id(mut bytes: Vec<u8>, id: [u8; 8]) -> Vec<u8> {
        bytes[HEADER + 8..HEADER + 16].copy_from_slice(&id);
        bytes
    }

    /// A program of the build ID `id`, of the mappings `section`.
    fn program_of(id: [u8; 8], section: &[u8]) -> Vec<u8> {
        elf(&[
            (".note.gnu.build-id", 2, &note(3, b"GNU\0", &id)),
            ("__llvm_covfun", 0, section),
        ])
    }

    /// A run in `directory`, `measured/` as the coverage stage lays one
    /// out: `programs`, each its file's name and bytes, under
    /// `debug/<n>/`, and `profiles`, each its file's name and bytes.
    fn laid_out(
        directory: &Path,
        programs: &[(&str, Vec<u8>)],
        profiles: &[(&str, Vec<u8>)],
    ) -> PathBuf {
        let run = directory.join("measured");
        std::fs::create_dir_all(run.join("debug")).expect("made");
        for (number, (name, bytes)) in programs.iter().enumerate() {
            let directory = run.join("debug").join(number.to_string());
            std::fs::create_dir_all(&directory).expect("made");
            std::fs::write(directory.join(name), bytes).expect("written");
        }
        for (name, bytes) in profiles {
            std::fs::write(run.join(name), bytes).expect("written");
        }
        std::fs::write(run.join("tests.log"), "test result: ok\n").expect("written");
        run
    }

    /// The names in `directory`, in order.
    fn names(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(directory)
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
    }

    #[test]
    fn a_run_is_settled_in_place_and_what_was_set_aside_recorded() {
        let directory = tempfile::tempdir().expect("a directory");
        let run = laid_out(
            directory.path(),
            &[
                (
                    "program",
                    program_of(BINARY_ID, &section_of(&[(7, 70, branching())])),
                ),
                // A program built without instrumentation: no mappings.
                (
                    "script",
                    elf(&[(".note.gnu.build-id", 2, &note(3, b"GNU\0", &[9; 8]))]),
                ),
            ],
            &[
                ("atomos-1-1_0.profraw", written(&[(7, 70, &[2, 1])])),
                ("atomos-2-1_0.profraw", written(&[(7, 70, &[0, 1])])),
            ],
        );
        let settlement = settle(&run).expect("settled");
        assert_eq!(
            (settlement.programs, settlement.profiles, settlement.counted),
            (2, 2, 2)
        );
        assert_eq!(
            std::fs::read(run.join("atomos-1-1_0.profraw")).expect("read"),
            written(&[(7, 70, &[2, 1])])
        );
        assert_eq!(
            std::fs::read(run.join("atomos-2-1_0.profraw")).expect("read"),
            written(&[(7, 70, &[0, 0])])
        );
        assert_eq!(
            std::fs::read_to_string(run.join(SETTLED)).expect("read"),
            "profile\tname\thash\tfile\tline\tcount\tcounters\n\
             atomos-2-1_0.profraw\t0000000000000007\t0000000000000046\t0\t13\t-1\t0,1\n"
        );
        // Nothing torn: `<run>.apart/` made, and empty.
        assert_eq!(names(&directory.path().join("measured.apart")), [""; 0]);
        // Settled again, nothing more is set aside: a settled run is
        // settled.
        let again = settle(&run).expect("settled again");
        assert_eq!(again.set_aside, []);
        assert_eq!(
            settlement.said(),
            "2 profile(s) settled against the mappings of 2 program(s): 2 function count(s) read, 1 of \
             them set aside in 1 process(es), each with a region its own counters put below zero -- a \
             function the process never left (settled.tsv); 0 unmapped and 0 of too few counters, which \
             llvm-cov passes over too\n"
        );
        assert_eq!(
            recorded(&[]),
            "profile\tname\thash\tfile\tline\tcount\tcounters\n"
        );
    }

    #[test]
    fn what_a_process_counts_after_its_profile_was_read_is_kept_where_nothing_was_set_aside() {
        // The profile as the settlement read it: function 7 cut off, 8 whole.
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("atomos-1-1_0.profraw");
        let bytes = written(&[(7, 70, &[0, 1]), (8, 80, &[2, 1])]);
        let programs = programs(&[(7, 70, vec![branch()]), (8, 80, vec![branch()])]);
        let mut settlement = Settlement::default();
        settle_profile("p", &bytes, &programs, &mut settlement).expect("settled");
        // The process, still running with its file mapped, counts function
        // 8 on meanwhile: its condition and its `then` once more.
        std::fs::write(&path, written(&[(7, 70, &[0, 1]), (8, 80, &[3, 2])])).expect("counted");
        let ranges: Vec<_> = settlement
            .set_aside
            .iter()
            .map(|one| one.at.clone())
            .collect();
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .expect("opened");
        rewritten(&path, &file, &ranges).expect("rewritten");
        // Function 7 cleared, function 8 as the process counted it last.
        assert_eq!(
            std::fs::read(&path).expect("read"),
            written(&[(7, 70, &[0, 0]), (8, 80, &[3, 2])])
        );
        // A file opened only for reading cannot be written.
        let read = std::fs::File::open(&path).expect("opened");
        assert!(matches!(
            rewritten(&path, &read, &ranges),
            Err(Error::Io { .. })
        ));
    }

    #[test]
    fn a_run_that_cannot_be_read_or_whose_apart_directory_cannot_be_made_anew_says_which_file() {
        let directory = tempfile::tempdir().expect("a directory");
        let run = directory.path().join("measured");
        assert!(matches!(settle(&run), Err(Error::Io { path, .. }) if path == run.join("debug")));
        laid_out(
            directory.path(),
            &[("program", program_of(BINARY_ID, b"\x01"))],
            &[],
        );
        assert!(matches!(
            settle(&run),
            Err(Error::Mapping(mapping::Error::Malformed { .. }))
        ));
        laid_out(
            directory.path(),
            &[(
                "program",
                program_of(BINARY_ID, &section_of(&[(7, 70, branching())])),
            )],
            &[],
        );
        // A file where the directory beside the run is: not a directory to
        // remove, and not one that is missing.
        std::fs::write(directory.path().join("measured.apart"), "").expect("written");
        assert!(
            matches!(settle(&run), Err(Error::Io { path, .. }) if path == directory.path().join("measured.apart"))
        );
    }

    #[test]
    fn a_profile_the_settlement_may_not_write_fails_the_run_as_it_was() {
        use std::os::unix::fs::PermissionsExt as _;
        let directory = tempfile::tempdir().expect("a directory");
        let cut_off = written(&[(7, 70, &[0, 1])]);
        let run = laid_out(
            directory.path(),
            &[(
                "program",
                program_of(BINARY_ID, &section_of(&[(7, 70, branching())])),
            )],
            &[
                ("atomos-1-42_0.profraw", written(&[(7, 70, &[2, 1])])),
                ("atomos-2-42_0.profraw", cut_off.clone()),
                ("atomos-3-42_0.profraw", Vec::new()),
            ],
        );
        // A profile a sandbox left another user's: not to be written.
        let locked = run.join("atomos-2-42_0.profraw");
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test locks a profile its fixture just wrote"
        )]
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o444)).expect("locked");
        let failed = settle(&run).expect_err("not written");
        assert!(
            matches!(&failed, Error::Io { path, .. } if *path == locked),
            "{failed:?}"
        );
        // Nothing moved, nothing written, nothing recorded.
        assert_eq!(std::fs::read(&locked).expect("read"), cut_off);
        assert!(run.join("atomos-3-42_0.profraw").exists());
        assert!(!directory.path().join("measured.apart").exists());
        assert!(!run.join(SETTLED).exists());
    }

    #[test]
    fn a_program_without_a_binary_id_or_a_profile_of_no_program_fails_the_run() {
        let directory = tempfile::tempdir().expect("a directory");
        let section = section_of(&[(7, 70, branching())]);
        let run = laid_out(
            directory.path(),
            &[
                ("a1fa", program_of(BINARY_ID, &section)),
                ("anonymous", elf(&[("__llvm_covfun", 0, &section)])),
            ],
            &[],
        );
        let unnamed = settle(&run).expect_err("unnamed");
        assert!(
            matches!(&unnamed, Error::Unnamed { count: 1, named } if named.ends_with("/1/anonymous")),
            "{unnamed:?}"
        );
        assert!(
            atomos_error::said(&unnamed).starts_with(
                "1 program(s) of the run carry no binary ID, and their processes' profiles could not be told: "
            ),
            "{unnamed:?}"
        );
        std::fs::remove_dir_all(run.join("debug/1")).expect("removed");
        for name in ["a", "b", "c", "d"] {
            std::fs::write(
                run.join(format!("{name}.profraw")),
                of_id(written(&[(7, 70, &[0, 1])]), [9; 8]),
            )
            .expect("written");
        }
        let foreign = settle(&run).expect_err("foreign");
        assert_eq!(
            atomos_error::said(&foreign),
            "4 profile(s) name no program of the run by their binary IDs, and were not measured by it: \
             a.profraw, b.profraw, c.profraw"
        );
        // The run is left as it was: the counts below zero not cleared.
        assert_eq!(
            std::fs::read(run.join("a.profraw")).expect("read"),
            of_id(written(&[(7, 70, &[0, 1])]), [9; 8])
        );
    }

    /// The torn profile `profile`, of `size` bytes, of `whole`'s program
    /// and its whole size.
    fn torn(profile: &str, size: u64, whole: Option<(&str, u64)>) -> Torn {
        Torn {
            profile: profile.to_owned(),
            size,
            whole: whole.map(|(program, size)| Whole {
                program: program.to_owned(),
                size,
            }),
        }
    }

    #[test]
    fn a_torn_profile_is_set_apart_and_named_by_its_program_s_whole_profiles() {
        let directory = tempfile::tempdir().expect("a directory");
        let section = section_of(&[(7, 70, branching())]);
        let [a1fa, be7a, c0de] = [[0xa1; 8], [0xbe; 8], [0xc0; 8]];
        // Two programs of one signature, 77, their whole profiles of one
        // function and of two: both are named, and a torn one is shorter
        // than the longer.
        let short = written(&[(7, 70, &[2, 1])]);
        let long = written(&[(7, 70, &[2, 1]), (8, 80, &[1])]);
        let run = laid_out(
            directory.path(),
            &[
                ("a1fa", program_of(a1fa, &section)),
                ("be7a", program_of(be7a, &section)),
                ("c0de", program_of(c0de, &section)),
            ],
            &[
                ("atomos-10-42_0.profraw", of_id(short.clone(), a1fa)),
                // Torn within the runtime's first write: its header whole.
                ("atomos-12-42_0.profraw", short[..HEADER].to_vec()),
                ("atomos-20-77_0.profraw", of_id(short.clone(), be7a)),
                ("atomos-21-77_0.profraw", of_id(long.clone(), c0de)),
                ("atomos-22-77_0.profraw", long[..short.len()].to_vec()),
                // Torn before it, of a program no whole profile names.
                ("atomos-40-99_0.profraw", Vec::new()),
                // Set aside as before, below zero, and whole.
                (
                    "atomos-30-42_0.profraw",
                    of_id(written(&[(7, 70, &[0, 1])]), a1fa),
                ),
            ],
        );
        let found = settle(&run).expect("settled");
        let (short, long) = (short.len() as u64, long.len() as u64);
        assert_eq!(
            found.torn,
            [
                torn(
                    "atomos-12-42_0.profraw",
                    HEADER as u64,
                    Some(("a1fa", short))
                ),
                torn(
                    "atomos-22-77_0.profraw",
                    short,
                    Some(("be7a or c0de", long))
                ),
                torn("atomos-40-99_0.profraw", 0, None),
            ]
        );
        assert_eq!((found.profiles, found.set_aside.len()), (4, 1), "{found:?}");
        assert_eq!(
            found.said(),
            format!(
                "4 profile(s) settled against the mappings of 3 program(s): 4 function count(s) read, 1 of \
                 them set aside in 1 process(es), each with a region its own counters put below zero -- a \
                 function the process never left (settled.tsv); 1 unmapped and 0 of too few counters, \
                 which llvm-cov passes over too\n  \
                 set apart, torn by its process's end in the runtime's first write, nothing of it counted: \
                 atomos-12-42_0.profraw, of a1fa, {HEADER} of its whole {short} bytes\n  \
                 set apart, torn by its process's end in the runtime's first write, nothing of it counted: \
                 atomos-22-77_0.profraw, of be7a or c0de, {short} of its whole {long} bytes\n  \
                 set apart, torn by its process's end in the runtime's first write, nothing of it counted: \
                 atomos-40-99_0.profraw, 0 bytes, of a program no whole profile of the run names\n"
            )
        );
        // Each torn profile is moved out of the run, which the report then
        // reads whole; the one below zero stays, settled.
        assert_eq!(
            names(&directory.path().join("measured.apart")),
            [
                "atomos-12-42_0.profraw",
                "atomos-22-77_0.profraw",
                "atomos-40-99_0.profraw"
            ]
        );
        assert_eq!(
            names(&run),
            [
                "atomos-10-42_0.profraw",
                "atomos-20-77_0.profraw",
                "atomos-21-77_0.profraw",
                "atomos-30-42_0.profraw",
                "debug",
                SETTLED,
                "tests.log"
            ]
        );
    }

    #[test]
    fn a_refused_profile_that_is_not_torn_fails_the_run_with_why_and_what_was_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let whole = written(&[(7, 70, &[2, 1])]);
        let run = laid_out(
            directory.path(),
            &[(
                "a1fa",
                program_of(BINARY_ID, &section_of(&[(7, 70, branching())])),
            )],
            &[("atomos-10-42_0.profraw", whole.clone())],
        );
        let longer = written(&[(7, 70, &[2, 1]), (8, 80, &[1]), (9, 90, &[1])]);
        for (contents, why, refused) in [
            // Of another version: refused for what no kill leaves.
            (
                {
                    let mut other = whole.clone();
                    other[8] = 10;
                    other
                },
                Damage::Refusal,
                profile::Malformed::Version(10),
            ),
            // Cut off within its header, which no write of the runtime's
            // leaves.
            (
                whole[..40].to_vec(),
                Damage::Refusal,
                profile::Malformed::Short {
                    length: 40,
                    wanted: HEADER as u128,
                },
            ),
            // Cut off as a kill leaves one, but as long as a whole one.
            (
                longer[..whole.len()].to_vec(),
                Damage::Unshortened {
                    whole: whole.len() as u64,
                },
                profile::Malformed::Short {
                    length: whole.len(),
                    wanted: longer.len() as u128,
                },
            ),
        ] {
            let name = "atomos-11-42_0.profraw";
            std::fs::write(run.join(name), &contents).expect("written");
            let damaged = settle(&run).expect_err("damaged");
            assert_eq!(
                atomos_error::said(&damaged),
                format!(
                    "{name}, of {} bytes, could not be read, and is no profile its process's end tore \
                     in the runtime's first write -- {why}: {refused}",
                    contents.len()
                )
            );
            // The run is left as it was.
            assert!(run.join(name).exists());
            std::fs::remove_file(run.join(name)).expect("removed");
        }
    }

    #[test]
    fn more_torn_profiles_than_a_run_s_kills_leave_by_chance_fail_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let mut profiles = vec![(
            "atomos-1-42_0.profraw".to_owned(),
            written(&[(7, 70, &[2, 1])]),
        )];
        profiles.extend(
            (0..TORN_BOUND).map(|pid| (format!("atomos-{}-42_0.profraw", pid + 2), Vec::new())),
        );
        let named: Vec<(&str, Vec<u8>)> = profiles
            .iter()
            .map(|(name, contents)| (name.as_str(), contents.clone()))
            .collect();
        let run = laid_out(
            directory.path(),
            &[(
                "a1fa",
                program_of(BINARY_ID, &section_of(&[(7, 70, branching())])),
            )],
            &named,
        );
        // As many as the bound: set apart.
        let found = settle(&run).expect("settled");
        assert_eq!(found.torn.len(), TORN_BOUND);
        let away = directory.path().join("measured.apart");
        for torn in names(&away) {
            atomos_syscall_process::replacement::moved(
                atomos_syscall_process::replacement::Name::path(&away.join(&torn)),
                atomos_syscall_process::replacement::Name::path(&run.join(&torn)),
                atomos_syscall_process::replacement::Existing::Refused,
            )
            .expect("put back");
        }
        // One more: the run fails, and its profiles stay where they are.
        std::fs::write(run.join("atomos-9-42_0.profraw"), "").expect("written");
        let failed = settle(&run).expect_err("too many");
        assert_eq!(
            atomos_error::said(&failed),
            "4 profile(s) were torn by their process's end in the runtime's first write, more than \
             the 3 a run's kills leave by chance, which speaks of a cause that is not chance -- a full \
             disk, a program ended as it starts each time: \
             atomos-2-42_0.profraw, atomos-3-42_0.profraw, atomos-4-42_0.profraw"
        );
        assert_eq!(names(&run).len(), 8);
    }

    #[test]
    fn a_profile_s_module_signature_is_read_from_the_stage_s_name_alone() {
        use std::os::unix::ffi::OsStrExt as _;
        for (name, expected) in [
            (
                "atomos-2430058-7511624116766293976_0.profraw",
                Some("7511624116766293976"),
            ),
            ("atomos-1-42_3.profraw", Some("42")),
            ("machine-pool-boot-180-42_0.profraw", Some("42")),
            ("atomos-1-42_0.profdata", None),
            ("ended.profraw", None),
            ("atomos-1-42.profraw", None),
            ("atomos-1-_0.profraw", None),
            ("atomos-1-4x_0.profraw", None),
        ] {
            assert_eq!(signature(Path::new(name)).as_deref(), expected, "{name}");
        }
        assert_eq!(signature(Path::new("/")), None);
        let unreadable = std::ffi::OsStr::from_bytes(b"atomos-1-\xff_0.profraw");
        assert_eq!(signature(Path::new(unreadable)), None);
    }

    #[test]
    fn the_task_settles_the_run_it_is_named() {
        // What the task says, kept: the test reads what it wrote.
        let (output, kept) = atomos_output::Output::kept(false);
        let task = |words: &[&str]| {
            crate::task::dispatch(
                ["cargo xtask", "__conservation"]
                    .into_iter()
                    .chain(words.iter().copied())
                    .map(OsString::from)
                    .collect(),
                &output,
            )
        };
        assert_eq!(task(&[]), ExitCode::from(crate::task::USAGE));
        assert!(
            kept.status()
                .starts_with("cargo xtask: missing run operand\n"),
            "{}",
            kept.status()
        );
        let directory = tempfile::tempdir().expect("a directory");
        let run = directory.path().join("measured");
        let named = run.display().to_string();
        assert_eq!(task(&[&named]), ExitCode::FAILURE);
        laid_out(
            directory.path(),
            &[(
                "program",
                program_of(BINARY_ID, &section_of(&[(7, 70, branching())])),
            )],
            &[],
        );
        assert_eq!(task(&[&named]), ExitCode::SUCCESS);
        assert!(run.join(SETTLED).is_file());
    }
}
