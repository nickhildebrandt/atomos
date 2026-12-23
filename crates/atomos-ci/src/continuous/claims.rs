// SPDX-License-Identifier: Apache-2.0

//! A gate's claim on a machine, and the continuous mutation job that
//! yields to it (decision 0059 as amended 2026-12-23; the coordinator's
//! ruling of the same day: "freeze and thaw the job's own units while a
//! slot is claimed").
//!
//! On a machine whose idle processors the continuous job uses, a run of the
//! driver -- a gate -- holds a **claim** for as long as it runs: a file of
//! its own in the directory `ATOMOS_CI_CLAIMS` names, holding its process's
//! ID, taken before its first job and removed when it ends ([`Claim`]).
//! The job's side is `cargo xtask continuous yield <claims>`, which a path
//! unit starts at every change of the directory (docs/ci.md, "Mutation"):
//! while a claim is held -- its process alive -- the job's units, its
//! service and the scopes its copies run in, are **frozen**, every process
//! of theirs stopped where it stands, so that a gate has the processors,
//! the caches and the disk to itself; once none is, they are thawed and go
//! on where they stood. What a frozen copy keeps of the memory is held to
//! its high mark ([`crate::mutation::MEMORY_HIGH_PER_COPY`]).
//!
//! A claim whose process is gone -- a driver killed outright, which could
//! not remove it -- counts for nothing at the next look, and is taken away
//! then.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::process::Program;

/// The variable that names the directory of the claims, on a machine the
/// continuous job shares with gates.
pub const CLAIMS: &str = "ATOMOS_CI_CLAIMS";

/// The units of the job that yield: its service, and the scopes its
/// copies run in ([`crate::mutation`]).
pub const UNITS: [&str; 2] = ["atomos-mutation.service", "atomos-mutation-*.scope"];

/// How long the service manager may take to answer.
const ANSWER: Duration = Duration::from_mins(1);

/// A run's claim: its file, removed when it is dropped.
#[derive(Debug)]
pub struct Claim {
    /// The file.
    path: PathBuf,
}

impl Claim {
    /// The claim of the process `process` taken in `directory`: a file of
    /// its own there, named after it, holding its ID.
    ///
    /// # Errors
    ///
    /// The file could not be written.
    pub fn taken(directory: &Path, process: u32) -> Result<Self, std::io::Error> {
        let path = directory.join(format!("claim-{process}"));
        std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&path)
            .and_then(|mut file| writeln!(file, "{process}"))?;
        Ok(Self { path })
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
/// The claim could not be written.
pub fn claimed_from_environment() -> Result<Option<Claim>, std::io::Error> {
    std::env::var_os(CLAIMS)
        .map(|directory| Claim::taken(Path::new(&directory), std::process::id()))
        .transpose()
}

/// The claims in `directory` that are held, by their files' names: each
/// whose file names a process `alive` says is alive. A claim whose process
/// is gone is taken away; a file that holds no process's ID counts as held,
/// as nothing can tell it is not.
///
/// # Errors
///
/// The directory could not be read.
pub fn held(directory: &Path, alive: impl Fn(u32) -> bool) -> Result<Vec<String>, std::io::Error> {
    let mut held = Vec::new();
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let process = std::fs::read_to_string(entry.path())
            .ok()
            .and_then(|text| text.trim().parse::<u32>().ok());
        match process {
            Some(process) if !alive(process) => {
                let _ = std::fs::remove_file(entry.path());
            }
            _ => held.push(name),
        }
    }
    held.sort();
    Ok(held)
}

/// Whether the process `process` is alive: its directory in `/proc` is
/// there.
#[must_use]
pub fn alive(process: u32) -> bool {
    Path::new("/proc").join(process.to_string()).exists()
}

/// Why the job could not yield or go on.
#[derive(Debug, thiserror::Error)]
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
/// with `environment`: its running units frozen while one is held, thawed
/// once none is. What was done, said.
///
/// # Errors
///
/// The claims could not be read, or the service manager could not be
/// asked or refused.
pub fn yielded(directory: &Path, environment: &[(String, String)]) -> Result<String, Failure> {
    let claims = held(directory, alive).map_err(|source| Failure::Claims {
        path: directory.to_owned(),
        source,
    })?;
    let listed = asked(
        Program::new("systemctl")
            .args([
                "--user",
                "list-units",
                "--plain",
                "--no-legend",
                "--state=active",
            ])
            .args(UNITS),
        environment,
    )?;
    let units: Vec<&str> = listed
        .lines()
        .filter_map(|line| line.split_whitespace().next())
        .collect();
    let verb = if claims.is_empty() { "thaw" } else { "freeze" };
    if !units.is_empty() {
        asked(
            Program::new("systemctl")
                .args(["--user", verb])
                .args(&units),
            environment,
        )?;
    }
    Ok(format!(
        "{} claim(s) held{}: {verb} {}",
        claims.len(),
        if claims.is_empty() {
            String::new()
        } else {
            format!(" ({})", claims.join(", "))
        },
        if units.is_empty() {
            "nothing running".to_owned()
        } else {
            units.join(" ")
        }
    ))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Claim, Failure, held, yielded};

    /// Verifies: REQ-CI-328. Technique: state transitions of a claim --
    /// taken, read, its process gone, dropped. Oracle: the module's
    /// definition: a claim is held while its process is alive, and goes
    /// with its run.
    #[test]
    fn a_claim_is_held_while_its_run_is_alive_and_goes_with_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let claims = directory.path();
        let claim = Claim::taken(claims, 41).expect("taken");
        assert_eq!(
            std::fs::read_to_string(claim.path()).expect("written"),
            "41\n"
        );
        std::fs::write(claims.join("claim-7"), "7\n").expect("written");
        std::fs::write(claims.join("unreadable"), "no process\n").expect("written");
        // 7 is gone: its claim counts for nothing, and is taken away.
        let alive = |process: u32| process == 41;
        assert_eq!(
            held(claims, alive).expect("read"),
            ["claim-41", "unreadable"]
        );
        assert!(!claims.join("claim-7").exists());
        let path = claim.path().to_owned();
        drop(claim);
        assert!(!path.exists());
        // This process is alive; one of no directory in /proc is not.
        assert!(super::alive(std::process::id()));
        assert!(!super::alive(u32::MAX));
        assert!(held(&claims.join("absent"), alive).is_err());
        assert!(Claim::taken(&claims.join("absent"), 1).is_err());
    }

    /// The service manager as the tests' own: what it is asked, noted in
    /// `calls`; the units `running` names are what runs.
    fn manager(bin: &Path, calls: &Path, running: &str) -> Vec<(String, String)> {
        std::fs::create_dir_all(bin).expect("made");
        atomos_testkit::executable::write(
            bin.join("systemctl"),
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> '{}'\n\
                 case \"$*\" in *list-units*) printf '{running}' ;; *refuse*) exit 1 ;; esac\n",
                calls.display()
            ),
            0o755,
        );
        vec![(
            "PATH".to_owned(),
            format!("{}:/usr/bin:/bin", bin.display()),
        )]
    }

    /// Verifies: REQ-CI-328. Technique: equivalence partitioning of the
    /// claims and the job's units -- a claim held with the job running,
    /// none held, nothing running, a manager that refuses, claims that
    /// cannot be read. Oracle: the coordinator's ruling of 2026-12-23: the
    /// job's units frozen while a claim is held, thawed once none is.
    #[test]
    fn the_job_is_frozen_while_a_gate_claims_the_machine() {
        let directory = tempfile::tempdir().expect("a directory");
        let claims = directory.path().join("claims");
        std::fs::create_dir_all(&claims).expect("made");
        let calls = directory.path().join("calls");
        let running = "atomos-mutation.service loaded active running x\n\
                       atomos-mutation-atomos-mutants-ab12cd-0.scope loaded active running y\n";
        let environment = manager(&directory.path().join("bin"), &calls, running);
        let claim = Claim::taken(&claims, std::process::id()).expect("taken");
        let said = yielded(&claims, &environment).expect("yielded");
        assert!(
            said.starts_with("1 claim(s) held (claim-")
                && said.ends_with(
                    ": freeze atomos-mutation.service atomos-mutation-atomos-mutants-ab12cd-0.scope"
                ),
            "{said}"
        );
        drop(claim);
        let said = yielded(&claims, &environment).expect("yielded");
        assert!(said.starts_with("0 claim(s) held: thaw "), "{said}");
        let noted = std::fs::read_to_string(&calls).expect("noted");
        assert!(
            noted.contains(
                "--user list-units --plain --no-legend --state=active atomos-mutation.service \
                 atomos-mutation-*.scope"
            ) && noted.contains("--user freeze atomos-mutation.service")
                && noted.contains("--user thaw atomos-mutation.service"),
            "{noted}"
        );
        // Nothing running: nothing to freeze, said.
        let idle = manager(&directory.path().join("idle"), &calls, "");
        assert_eq!(
            yielded(&claims, &idle).expect("yielded"),
            "0 claim(s) held: thaw nothing running"
        );
        // A manager that refuses, or the claims that cannot be read.
        let refusing = manager(
            &directory.path().join("refusing"),
            &calls,
            "refuse.service loaded active running z\n",
        );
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
