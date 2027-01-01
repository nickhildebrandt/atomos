// SPDX-License-Identifier: Apache-2.0

//! A gate's claim on a machine, and the continuous mutation job that
//! yields to it (decision 0059 as amended 2026-12-23; the coordinator's
//! ruling of the same day: "freeze and thaw the job's own units while a
//! slot is claimed").
//!
//! On a machine whose idle processors the continuous job uses, a run of the
//! driver -- a gate -- holds a **claim** for as long as it runs: a file of
//! its own in the directory `ATOMOS_CI_CLAIMS` names, `claim-<ID>`,
//! holding its process's ID and the moment the kernel started it, taken
//! before its first job and removed when it ends ([`Claim`]). The job's
//! side is `cargo xtask __mutation yield <claims>`, which a path unit starts
//! at every change of the directory (docs/ci.md, "Mutation"): while a
//! claim is held -- its process alive, and the process the kernel started
//! at that moment, not another that took its ID since -- the job's slice
//! ([`SLICE`]) is **frozen**, every process of its service and of its
//! copies' scopes stopped where it stands, so that a gate has the
//! processors, the caches and the disk to itself; once none is, it is
//! thawed and goes on where it stood. A frozen copy keeps the memory it
//! holds: its anonymous memory whole, as its scope may not swap
//! (`MemorySwapMax=0`), up to its scope's most
//! ([`crate::mutation::MEMORY_PER_COPY`]); only its file cache can be taken
//! back, which the kernel takes under pressure anyway. Its high mark
//! ([`crate::mutation::MEMORY_HIGH_PER_COPY`]) holds back a running copy
//! alone.
//!
//! The directory is shared by every gate's user, so a claim is made as no
//! other file is followed into: exclusively (`O_CREAT | O_EXCL`), so that
//! a link another planted at its name is never written through but taken
//! away and the claim made anew. What is read there is held to the claim's
//! form, never trusted: a file of the name and the text a claim has,
//! itself and no link, owned by the account its process runs as, is a
//! claim -- opened through no link and never waited for, a FIFO among
//! what is there, and read to a claim's length; anything else is no claim,
//! said by name and counted for nothing, so that what another left there
//! can neither hold the job frozen with a process of someone else's, nor
//! hold the yield waiting, nor stand for a gate. An account can claim the
//! machine only with a process of its own, as each gate's account does. A claim whose process is gone
//! -- a driver killed outright, which could not remove it -- counts for
//! nothing at the next look, and is taken away then.
//!
//! What is frozen is the job's own slice, by its one name: the job's
//! service runs in it (`Slice=` of its unit) and its copies' scopes are
//! started in it ([`crate::mutation::Scope::slice`]), and no other unit
//! is -- a gate's own mutation stage among them, whose scopes are the
//! person's like any other's.

use std::io::Write as _;
use std::os::fd::AsFd as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_syscall_process::bounded;
use atomos_syscall_process::file::{At, OpenHow};

use crate::process::Program;

/// The variable that names the directory of the claims, on a machine the
/// continuous job shares with gates.
pub const CLAIMS: &str = "ATOMOS_CI_CLAIMS";

/// The slice the continuous job's units run in, its service and its
/// copies' scopes, and no other unit: what yields.
pub const SLICE: &str = "atomos-mutation.slice";

/// How a claim's file is named: this, and its process's ID.
const NAMED: &str = "claim-";

/// The most bytes a claim is read to: its ID and its start, two numbers of
/// twenty digits at the most, with a space and a newline.
pub const CLAIM_MOST: u64 = 64;

/// How long the service manager may take to answer.
const ANSWER: Duration = Duration::from_mins(1);

/// A process as a claim names it: its ID, and the moment the kernel
/// started it, in clock ticks after the machine's boot (`/proc/<ID>/stat`'s
/// 22nd field) -- which no later process of the same ID shares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Process {
    /// Its ID.
    pub id: u32,
    /// When it started.
    pub started: u64,
}

impl Process {
    /// The process `id` as the kernel says it in `stat`, the text of its
    /// `/proc/<ID>/stat`: none where the text holds no start.
    #[must_use]
    pub fn of_stat(id: u32, stat: &str) -> Option<Self> {
        // The name in parentheses may hold spaces and parentheses itself:
        // the fields are counted after its last closing one, the state
        // the third field, the start the twenty-second.
        let (_, after) = stat.rsplit_once(')')?;
        let started = after.split_whitespace().nth(19)?.parse().ok()?;
        Some(Self { id, started })
    }

    /// The process `id` as it runs now: none where there is none.
    #[must_use]
    pub fn running(id: u32) -> Option<Self> {
        let stat = std::fs::read_to_string(format!("/proc/{id}/stat")).ok()?;
        Self::of_stat(id, &stat)
    }

    /// The text of its claim.
    #[must_use]
    pub fn written(&self) -> String {
        format!("{} {}\n", self.id, self.started)
    }

    /// The process the claim `name` holding `text` names, where both are a
    /// claim's: the name `claim-<ID>`, the text its ID and its start, the
    /// ID the name's.
    #[must_use]
    pub fn of_claim(name: &str, text: &str) -> Option<Self> {
        let id: u32 = name.strip_prefix(NAMED)?.parse().ok()?;
        let (said, started) = text.strip_suffix('\n')?.split_once(' ')?;
        let process = Self {
            id: said.parse().ok()?,
            started: started.parse().ok()?,
        };
        (process.id == id && process.written() == text).then_some(process)
    }
}

/// A run's claim: its file, removed when it is dropped.
#[derive(Debug)]
pub struct Claim {
    /// The file.
    path: PathBuf,
}

impl Claim {
    /// The claim of `process` taken in `directory`: a file of its own there,
    /// named after it, holding it ([`Process::written`]), made exclusively.
    /// Where something is at its name already -- a file a process of the
    /// same ID left, or a link another planted -- it is taken away and the
    /// claim made exclusively again, once.
    ///
    /// # Errors
    ///
    /// The file could not be made or written: something is at its name
    /// that cannot be taken away, or is put there again at once.
    pub fn taken(directory: &Path, process: Process) -> Result<Self, std::io::Error> {
        let path = directory.join(format!("{NAMED}{}", process.id));
        let made = |path: &Path| {
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
        };
        let mut file = match made(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                // Taken away as itself: a link is removed, never followed.
                std::fs::remove_file(&path)?;
                made(&path)?
            }
            other => other?,
        };
        let claim = Self { path };
        file.write_all(process.written().as_bytes())?;
        Ok(claim)
    }

    /// Its file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The claim of this process, taken where `ATOMOS_CI_CLAIMS` names a
/// directory; none where it names none.
///
/// # Errors
///
/// The claim could not be written, or this process's start could not be
/// read.
pub fn claimed_from_environment() -> Result<Option<Claim>, std::io::Error> {
    let Some(directory) = std::env::var_os(CLAIMS) else {
        return Ok(None);
    };
    Claim::taken(Path::new(&directory), started(std::process::id())?).map(Some)
}

/// The running process `id`, as its claim names it.
///
/// # Errors
///
/// Its start could not be read: it runs no more.
fn started(id: u32) -> Result<Process, std::io::Error> {
    Process::running(id).ok_or_else(|| {
        std::io::Error::other(format!(
            "the start of process {id} could not be read in /proc/{id}/stat"
        ))
    })
}

/// What the claims' directory holds.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Looked {
    /// The claims held, by their files' names.
    pub held: Vec<String>,
    /// What is there and is no claim, by name: counted for nothing.
    pub foreign: Vec<String>,
}

/// What `directory` holds: each claim whose process runs as it names it
/// -- `runs_as` says the account it runs as, none where it does not run so --
/// held, where that account owns the claim; each claim whose process is
/// gone, taken away; each other entry -- a link, a directory, a FIFO, a
/// file of another name or text, a claim of another account's process --
/// no claim. Nothing is followed and nothing waited for: an entry is
/// opened as itself, through no link and at once, and read to
/// [`CLAIM_MOST`] bytes.
///
/// # Errors
///
/// The directory could not be read.
pub fn looked(
    directory: &Path,
    runs_as: impl Fn(Process) -> Option<u32>,
) -> Result<Looked, std::io::Error> {
    let opened = std::fs::File::open(directory)?;
    let mut found = Looked::default();
    for entry in std::fs::read_dir(directory)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        let claim = read(&opened, &name)
            .and_then(|(text, owned)| Some((Process::of_claim(&name, &text)?, owned)));
        match claim.map(|(process, owned)| (runs_as(process), owned)) {
            Some((Some(running), owned)) if running == owned => found.held.push(name),
            Some((None, _)) => {
                let _ = std::fs::remove_file(directory.join(&name));
            }
            Some((Some(_), _)) | None => found.foreign.push(name),
        }
    }
    found.held.sort();
    found.foreign.sort();
    Ok(found)
}

/// The text of the entry `name` of the open directory `directory` and the
/// account that owns it, where it is a file of its own: opened through no
/// link and at once ([`OpenHow::READ_BENEATH_AT_ONCE`]), and read through
/// the one bounded read (`atomos_syscall_process::bounded`) to
/// [`CLAIM_MOST`] bytes: none where it holds more.
fn read(directory: &std::fs::File, name: &str) -> Option<(String, u32)> {
    let path = std::ffi::CString::new(name).ok()?;
    let file = atomos_syscall_process::file::openat2(
        At::Directory(directory.as_fd()),
        &path,
        OpenHow::READ_BENEATH_AT_ONCE,
    )
    .map(std::fs::File::from)
    .ok()?;
    let metadata = file.metadata().ok().filter(std::fs::Metadata::is_file)?;
    let text = bounded::read_text(file, CLAIM_MOST).ok()?;
    Some((text, metadata.uid()))
}

/// The account `process` runs as, where it runs as its claim names it: a
/// process of its ID runs, and the kernel started it at the claim's
/// moment; none where it does not.
#[must_use]
pub fn alive(process: Process) -> Option<u32> {
    let owner = std::fs::metadata(format!("/proc/{}", process.id))
        .ok()?
        .uid();
    (Process::running(process.id) == Some(process)).then_some(owner)
}

atomos_error::error! {
    /// Why the job could not yield or go on.
    #[derive(Debug)]
    pub enum Failure {
        /// The claims could not be read.
        #[error("the claims in {} could not be read", path.display())]
        Claims {
            /// The directory.
            path: PathBuf,
            /// What the file system answered.
            #[source]
            source: std::io::Error,
        },
        /// The service manager could not be asked, or refused.
        #[error("{program} failed: {said}")]
        Manager {
            /// What was asked.
            program: String,
            /// What it said, or why it could not be asked.
            said: String,
        },
    }
}

/// `program` run, `environment` given, and held to succeed: what it said.
fn asked(program: Program, environment: &[(String, String)]) -> Result<String, Failure> {
    let program = environment
        .iter()
        .fold(program, |program, (name, value)| program.env(name, value));
    let failed = |said: String| Failure::Manager {
        program: program.said(),
        said,
    };
    let said = program
        .output(ANSWER)
        .map_err(|error| failed(atomos_error::said(&error)))?;
    if !said.exit.success() {
        return Err(failed(
            String::from_utf8_lossy(&said.errors).trim().to_owned(),
        ));
    }
    Ok(String::from_utf8_lossy(&said.output).into_owned())
}

/// The job yielded to the claims in `directory`, the service manager asked
/// with `environment`: its slice frozen while a claim is held, thawed once
/// none is, where it runs. What was done, said, with what is there and is
/// no claim.
///
/// # Errors
///
/// The claims could not be read, or the service manager could not be
/// asked or refused.
pub fn yielded(directory: &Path, environment: &[(String, String)]) -> Result<String, Failure> {
    let found = looked(directory, alive).map_err(|source| Failure::Claims {
        path: directory.to_owned(),
        source,
    })?;
    let listed = asked(
        Program::new("systemctl").args([
            "--user",
            "list-units",
            "--plain",
            "--no-legend",
            "--state=active",
            SLICE,
        ]),
        environment,
    )?;
    let running = listed
        .lines()
        .any(|line| line.split_whitespace().next() == Some(SLICE));
    let verb = if found.held.is_empty() {
        "thaw"
    } else {
        "freeze"
    };
    if running {
        asked(
            Program::new("systemctl").args(["--user", verb, SLICE]),
            environment,
        )?;
    }
    Ok(format!(
        "{} claim(s) held{}: {verb} {}{}",
        found.held.len(),
        if found.held.is_empty() {
            String::new()
        } else {
            format!(" ({})", found.held.join(", "))
        },
        if running { SLICE } else { "nothing running" },
        if found.foreign.is_empty() {
            String::new()
        } else {
            format!(
                "; no claim, counted for nothing: {}",
                found.foreign.join(", ")
            )
        }
    ))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Claim, Failure, Looked, Process, SLICE, alive, looked, started, yielded};

    /// A process of `id`, started at `started`.
    fn process(id: u32, started: u64) -> Process {
        Process { id, started }
    }

    /// Verifies: REQ-CI-328. Technique: equivalence partitioning of the
    /// kernel's `stat` -- a name with spaces and parentheses, a text cut
    /// short, a start that is no number -- and of a claim's name and text.
    /// Oracle: proc(5), the start the 22nd field, counted after the name's
    /// last parenthesis; the module's form of a claim.
    /// Verifies: REQ-CI-328. Technique: equivalence partitioning of the
    /// processes a claim is made for -- this one, running, and one that
    /// runs no more. Oracle: /proc: the running one named by its start,
    /// the other refused, said with where its start was looked for.
    #[test]
    fn a_claim_is_made_for_a_running_process_alone() {
        let this = started(std::process::id()).expect("this process runs");
        assert_eq!(Some(this), Process::running(std::process::id()));
        let gone = started(u32::MAX).expect_err("no process has the most ID");
        assert_eq!(
            gone.to_string(),
            format!(
                "the start of process {} could not be read in /proc/{}/stat",
                u32::MAX,
                u32::MAX
            )
        );
    }

    #[test]
    fn a_process_is_named_by_its_id_and_its_start() {
        let stat = "4242 (a (b) c) S 1 4242 4242 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 \
                    987654 1000 200 18446744073709551615";
        assert_eq!(Process::of_stat(4242, stat), Some(process(4242, 987_654)));
        assert_eq!(Process::of_stat(1, "1 (init) S 1 1"), None);
        assert_eq!(Process::of_stat(1, "no parenthesis"), None);
        assert_eq!(Process::of_stat(1, &stat.replace("987654", "soon")), None);
        let mine = Process::running(std::process::id()).expect("this process runs");
        assert_eq!(mine.id, std::process::id());
        // Alive, as the account that made this test's files.
        let account = std::os::unix::fs::MetadataExt::uid(
            &std::fs::metadata(tempfile::tempdir().expect("a directory").path())
                .expect("its owner"),
        );
        assert_eq!(alive(mine), Some(account));
        // Another start of the same ID, or an ID nobody has: not alive.
        assert_eq!(alive(process(mine.id, mine.started + 1)), None);
        assert_eq!(alive(process(u32::MAX, 0)), None);
        assert_eq!(Process::running(u32::MAX), None);
        // A claim's form, and what is out of it.
        assert_eq!(process(41, 7).written(), "41 7\n");
        assert_eq!(
            Process::of_claim("claim-41", "41 7\n"),
            Some(process(41, 7))
        );
        for (name, text) in [
            ("claim-41", "42 7\n"),
            ("claim-41", "41 7"),
            ("claim-41", "41\n"),
            ("claim-41", "41  7\n"),
            ("claim-41", "+41 7\n"),
            ("claim-41", "41 07\n"),
            ("claim-x", "41 7\n"),
            ("lock-41", "41 7\n"),
            ("claim-41", "no process\n"),
        ] {
            assert_eq!(Process::of_claim(name, text), None, "{name}: {text:?}");
        }
    }

    /// Verifies: REQ-CI-328. Technique: state transitions of a claim --
    /// taken, read, its process gone, dropped -- beside what is no claim: a
    /// link planted at a claim's name, a file of another text, a
    /// directory, a FIFO no one writes to, a claim of another account's
    /// process, a file larger than a claim. Oracle: the module's
    /// definition: a claim is held while its process runs as the account
    /// that owns it, goes with its run, and is made and read through no
    /// link, never waiting; what is no claim holds nothing and is said.
    #[test]
    fn a_claim_is_held_while_its_run_is_alive_and_goes_with_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let claims = directory.path().join("claims");
        std::fs::create_dir_all(&claims).expect("made");
        // A link planted at the claim's name, to a file of the gate's:
        // the claim is made in its place, and the file is not written.
        let victim = directory.path().join("victim");
        std::fs::write(&victim, "the gate's own\n").expect("written");
        std::os::unix::fs::symlink(&victim, claims.join("claim-41")).expect("planted");
        let claim = Claim::taken(&claims, process(41, 9)).expect("taken");
        assert_eq!(
            std::fs::read_to_string(&victim).expect("read"),
            "the gate's own\n"
        );
        assert!(
            !std::fs::symlink_metadata(claim.path())
                .expect("there")
                .file_type()
                .is_symlink()
        );
        assert_eq!(
            std::fs::read_to_string(claim.path()).expect("written"),
            "41 9\n"
        );
        // A claim of a process gone; one whose ID another took since; what
        // is no claim -- another text, a link to a claim, a directory.
        std::fs::write(claims.join("claim-7"), "7 1\n").expect("written");
        std::fs::write(claims.join("claim-8"), "8 1\n").expect("written");
        std::fs::write(claims.join("unreadable"), "no process\n").expect("written");
        std::fs::write(claims.join("claim-9"), "9 1 extra\n").expect("written");
        std::os::unix::fs::symlink(claim.path(), claims.join("claim-10")).expect("linked");
        std::fs::create_dir(claims.join("claim-11")).expect("made");
        let made = atomos_testkit::run::Run::new("mkfifo")
            .args([claims.join("claim-13")])
            .output()
            .expect("mkfifo ran");
        assert!(made.status.success(), "mkfifo: {made:?}");
        // A claim of a process that runs as another account than the one
        // that owns the claim; a claim's text past its most.
        std::fs::write(claims.join("claim-14"), "14 9\n").expect("written");
        std::fs::write(claims.join("claim-15"), format!("15 {}\n", "9".repeat(80)))
            .expect("written");
        let account = std::os::unix::fs::MetadataExt::uid(
            &std::fs::metadata(claim.path()).expect("its owner"),
        );
        let owner = |process: Process| match (process.id, process.started) {
            (41, 9) | (15, _) => Some(account),
            (14, 9) => Some(account + 1),
            _ => None,
        };
        assert_eq!(
            looked(&claims, owner).expect("read"),
            Looked {
                held: vec!["claim-41".to_owned()],
                foreign: [
                    "claim-10",
                    "claim-11",
                    "claim-13",
                    "claim-14",
                    "claim-15",
                    "claim-9",
                    "unreadable",
                ]
                .map(str::to_owned)
                .to_vec(),
            }
        );
        assert!(!claims.join("claim-7").exists() && !claims.join("claim-8").exists());
        let path = claim.path().to_owned();
        drop(claim);
        assert!(!path.exists());
        assert!(looked(&claims.join("absent"), owner).is_err());
        assert!(Claim::taken(&claims.join("absent"), process(1, 1)).is_err());
        // What cannot be taken away at the claim's name fails the claim.
        std::fs::create_dir(claims.join("claim-12")).expect("made");
        assert!(Claim::taken(&claims, process(12, 1)).is_err());
    }

    /// The service manager as the tests' own: what it is asked, noted in
    /// `calls`; the units `running` names are what runs; it refuses to
    /// freeze or thaw where `refusing`.
    fn manager(bin: &Path, calls: &Path, running: &str, refusing: bool) -> Vec<(String, String)> {
        std::fs::create_dir_all(bin).expect("made");
        atomos_testkit::executable::write(
            bin.join("systemctl"),
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
                 case \"$*\" in *list-units*) printf '{running}' ;; *) exit {} ;; esac\n",
                calls.display(),
                u8::from(refusing)
            ),
            0o755,
        );
        vec![(
            "PATH".to_owned(),
            format!("{}:/usr/bin:/bin", bin.display()),
        )]
    }

    /// Verifies: REQ-CI-328. Technique: equivalence partitioning of the
    /// claims and the job's slice -- a claim held with the slice running,
    /// none held, nothing running, what is no claim beside, a manager that
    /// refuses, claims that cannot be read. Oracle: the coordinator's
    /// ruling of 2026-12-23: the job's units frozen while a claim is held,
    /// thawed once none is; foldq's note of 2026-12-24: the job's own
    /// units, named exactly.
    #[test]
    fn the_job_s_slice_is_frozen_while_a_gate_claims_the_machine() {
        let directory = tempfile::tempdir().expect("a directory");
        let claims = directory.path().join("claims");
        std::fs::create_dir_all(&claims).expect("made");
        let calls = directory.path().join("calls");
        let running = format!("{SLICE} loaded active active x\n");
        let environment = manager(&directory.path().join("bin"), &calls, &running, false);
        let mine = Process::running(std::process::id()).expect("this process runs");
        let claim = Claim::taken(&claims, mine).expect("taken");
        let said = yielded(&claims, &environment).expect("yielded");
        assert_eq!(
            said,
            format!(
                "1 claim(s) held (claim-{}): freeze {SLICE}",
                std::process::id()
            )
        );
        drop(claim);
        std::fs::write(claims.join("claim-1"), "1 1 x\n").expect("written");
        let said = yielded(&claims, &environment).expect("yielded");
        assert_eq!(
            said,
            format!("0 claim(s) held: thaw {SLICE}; no claim, counted for nothing: claim-1")
        );
        let noted = std::fs::read_to_string(&calls).expect("noted");
        assert_eq!(
            noted,
            format!(
                "--user list-units --plain --no-legend --state=active {SLICE}\n\
                 --user freeze {SLICE}\n\
                 --user list-units --plain --no-legend --state=active {SLICE}\n\
                 --user thaw {SLICE}\n"
            )
        );
        std::fs::remove_file(claims.join("claim-1")).expect("removed");
        // Nothing running, or a unit of another name: nothing frozen, said.
        for listed in ["", "atomos-mutation-other.scope loaded active running y\n"] {
            let idle = manager(&directory.path().join("idle"), &calls, listed, false);
            assert_eq!(
                yielded(&claims, &idle).expect("yielded"),
                "0 claim(s) held: thaw nothing running"
            );
        }
        // A manager that refuses, or the claims that cannot be read.
        let refusing = manager(&directory.path().join("refusing"), &calls, &running, true);
        assert!(matches!(
            yielded(&claims, &refusing),
            Err(Failure::Manager { .. })
        ));
        assert!(matches!(
            yielded(&directory.path().join("absent"), &environment),
            Err(Failure::Claims { .. })
        ));
        let nowhere = vec![("PATH".to_owned(), "/nonexistent".to_owned())];
        assert!(matches!(
            yielded(&claims, &nowhere),
            Err(Failure::Manager { .. })
        ));
    }
}
