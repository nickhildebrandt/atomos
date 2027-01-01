// SPDX-License-Identifier: Apache-2.0

//! A measured run of the acceptance tests (roadmap M0.101): stage 3's
//! coverage boots the machines the tests boot with the programs a release
//! ships built for measuring, and gives every machine a share of its own
//! that its programs keep their counters on ([`atomos_qemu::machine::Measurement`]),
//! which the stage reads afterwards and measures with the host's records.
//!
//! The stage says so in [`VARIABLE`], naming a directory it made: the
//! programs under `programs/` ([`programs`]), and a share for each machine
//! under `shares/`, made here as a machine starts ([`share`]). A run that
//! does not name one is no measured run, and takes the programs where the
//! effect stage builds them.

use std::path::{Path, PathBuf};

use atomos_qemu::machine::{self, Measurement};

use crate::run::Run;
use crate::timeout::Timeout;

/// What tells the tests that their run is measured, and where.
pub const VARIABLE: &str = "ATOMOS_MEASUREMENT";

/// Where the programs are under the measurement's directory.
const PROGRAMS: &str = "programs";

/// Where each machine's share is under it.
const SHARES: &str = "shares";

/// How large a share is, in mebibytes: as many records as a machine's
/// programs write in a test, with room. A record is a process's, each the
/// size of its program's counters, the daemon's 0.7 MiB; the prober's test
/// alone made 462 and 464 on its two machines, 123 and 101 of them torn
/// empty once their shares of 256 MiB were full with 245 MB each
/// (coveredonmachines, 2026-12-27) -- some 330 MB a machine, six times
/// that with room for a machine that asks more claims. A full share is an
/// error, never a lower figure: the records it tore are refused by the
/// coverage stage's conservation, and the run fails. Sparse on the host,
/// which holds only what is written.
const SHARE_SIZE: u64 = 2048;

/// Where e2fsprogs makes the share's file system.
const MAKE_EXT4: &str = "/usr/sbin/mkfs.ext4";

/// The directory of the run's measurement, where it is measured.
#[must_use]
pub fn measurement() -> Option<PathBuf> {
    measurement_named(std::env::var_os(VARIABLE))
}

/// [`measurement`] as [`VARIABLE`] says it, `named`: a directory, where it
/// names one, and none where it is unset or empty.
fn measurement_named(named: Option<std::ffi::OsString>) -> Option<PathBuf> {
    named
        .filter(|directory| !directory.is_empty())
        .map(PathBuf::from)
}

/// Where the programs a release ships are, built the way this run takes
/// them: for measuring in a measured run, and where the effect stage builds
/// them, as a release ships them, in any other.
#[must_use]
pub fn programs() -> PathBuf {
    programs_under(measurement().as_deref())
}

/// The program `name` of atomos's, built the way this run takes it
/// ([`programs`]): one the effect stage builds -- every program an image
/// carries, one no image carries yet that a machine's test runs
/// ([`atomos_programs::Program::built_for_machines`]), and a tool of the
/// build host's that a machine's test runs ([`atomos_programs::Tool`]). What
/// every test that lays a program of atomos's into a machine, or puts one
/// on it, takes it through.
///
/// # Panics
///
/// Where the effect stage builds no such program, named before any machine
/// starts; or where it is not built, with the command that builds it.
#[must_use]
pub fn program(name: &str) -> PathBuf {
    located(name, &programs()).unwrap_or_else(|why| panic!("{}", atomos_error::said(&why)))
}

atomos_error::error! {
    /// Why a test cannot take a program of atomos's as the effect stage builds
    /// it.
    #[derive(Debug, PartialEq, Eq)]
    enum Untaken {
        /// The name is neither a program of the table nor a tool of it.
        #[error(
            "{0} is no program of atomos's table (crates/atomos-programs), and no tool of the \
             host's there: a tool a machine's test runs declares `tested_on_machines = true` \
             beside `host = \"tool\"` in its crate's [package.metadata.atomos]"
        )]
        Unknown(String),
        /// The program is carried by no image and declares no machine's test.
        #[error(
            "{0} is carried by no image and its crate's [package.metadata.atomos] does not declare \
             `tested_on_machines = true`: the effect stage builds it only so"
        )]
        BuiltForNoTest(&'static str),
        /// The effect stage builds it, and it is not there.
        #[error(
            "{} is not there. The effect stage builds it; running this test by hand needs\n  \
             {built_by}",
            path.display()
        )]
        NotBuilt {
            /// Where it was looked for.
            path: PathBuf,
            /// The command that builds it: the release's one entry point
            /// ([`atomos_programs::BUILT_BY`]), which builds a program an image
            /// carries with the rest of the release, and with `--tested` one a
            /// machine's test alone runs, with the release's flags, as the
            /// effect stage builds it.
            built_by: String,
        },
    }
}

/// [`program`] `name` in `directory`, or why it cannot be taken.
fn located(name: &str, directory: &Path) -> Result<PathBuf, Untaken> {
    let built_by = built_for_machines(name)?;
    let path = directory.join(name);
    if path.is_file() {
        Ok(path)
    } else {
        Err(Untaken::NotBuilt { path, built_by })
    }
}

/// The command that builds the program or tool `name` as the effect stage
/// builds it for a machine's test -- the release's one entry point
/// ([`atomos_programs::BUILT_BY`]), with `--tested` for a tool or a program
/// no image carries --; or why it builds none.
fn built_for_machines(name: &str) -> Result<String, Untaken> {
    let tested = || format!("{} --tested", atomos_programs::BUILT_BY);
    if atomos_programs::tested_tool(name).is_some() {
        return Ok(tested());
    }
    let declared =
        atomos_programs::program(name).ok_or_else(|| Untaken::Unknown(name.to_owned()))?;
    if !declared.built_for_machines() {
        Err(Untaken::BuiltForNoTest(declared.name))
    } else if declared.carried() {
        Ok(atomos_programs::BUILT_BY.to_owned())
    } else {
        Ok(tested())
    }
}

/// [`programs`] of the measurement at `measured`, or of none.
fn programs_under(measured: Option<&Path>) -> PathBuf {
    measured.map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/release"),
        |directory| directory.join(PROGRAMS),
    )
}

/// A share of its own for a machine of a measured run, made as the
/// measurement's [`atomos_qemu::machine::Measurement`] says it: an ext4 file
/// system without a journal -- so that what the machine writes is where a
/// reader of the file looks, never in a journal it did not replay -- in a
/// sparse file of `SHARE_SIZE` mebibytes, under a name no other machine of
/// the run has. None in a run that is not measured.
///
/// # Panics
///
/// Where the share cannot be made: the measurement's directory is not
/// writable, or e2fsprogs, which the effect stage checks for, is missing.
#[must_use]
pub fn share() -> Option<Measurement> {
    measurement().map(|directory| made_in(&directory.join(SHARES)))
}

/// `described` as a machine of this run starts: given a share of its own
/// ([`share`]) in a measured run where it is described without one, and as
/// described in any other.
#[must_use]
pub fn shared(described: &machine::Machine) -> machine::Machine {
    given(described, share)
}

/// `described`, given the share `share` makes where it is described without
/// one.
fn given(
    described: &machine::Machine,
    share: impl FnOnce() -> Option<Measurement>,
) -> machine::Machine {
    machine::Machine {
        measurement: described.measurement.clone().or_else(share),
        ..described.clone()
    }
}

/// A share made in `shares`, as [`share`] makes one.
fn made_in(shares: &Path) -> Measurement {
    made_by(MAKE_EXT4, shares)
}

/// A share made in `shares` by the mkfs.ext4 at `maker`.
fn made_by(maker: &str, shares: &Path) -> Measurement {
    std::fs::create_dir_all(shares).unwrap_or_else(|error| {
        panic!(
            "{}, where the measured machines' shares are made: {}",
            shares.display(),
            atomos_error::said(&error)
        )
    });
    let file = named_anew(shares);
    // Within a minute (Timeout::Start): mkfs.ext4 writes a few metadata
    // blocks of a sparse file.
    let made = Run::new(maker)
        .args(["-q", "-F", "-b", "4096", "-m", "0", "-O", "^has_journal"])
        .args([file.as_os_str()])
        .args([format!("{SHARE_SIZE}M")])
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| {
            panic!(
                "{maker} did not make a measured machine's share; the coverage stage checks \
                 for e2fsprogs: {}",
                atomos_error::said(&error)
            )
        });
    assert!(
        made.status.success(),
        "{maker} made no share at {}: {}",
        file.display(),
        String::from_utf8_lossy(&made.stderr)
    );
    Measurement {
        file,
        size: std::num::NonZeroU64::new(SHARE_SIZE).unwrap_or(std::num::NonZeroU64::MIN),
    }
}

/// A file in `shares` of a name no other has, made empty: this process's
/// number and the next count free, so that a test run after another of the
/// same number never takes its share.
fn named_anew(shares: &Path) -> PathBuf {
    let process = std::process::id();
    let mut count = 0_u32;
    loop {
        let file = shares.join(format!("{process}-{count}.ext4"));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&file)
        {
            Ok(_) => return file,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => count += 1,
            Err(error) => panic!(
                "{}, a measured machine's share, cannot be made: {}",
                file.display(),
                atomos_error::said(&error)
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{
        Untaken, given, located, made_by, made_in, measurement_named, named_anew, programs_under,
    };

    #[test]
    fn a_run_is_measured_where_the_variable_names_a_directory_and_only_there() {
        assert_eq!(
            measurement_named(Some("/srv/measured".into())),
            Some(Path::new("/srv/measured").to_path_buf())
        );
        assert_eq!(measurement_named(Some("".into())), None);
        assert_eq!(measurement_named(None), None);
    }

    #[test]
    fn a_measured_run_takes_its_programs_from_the_measurement_and_any_other_from_the_release() {
        assert_eq!(
            programs_under(Some(Path::new("/srv/measured"))),
            Path::new("/srv/measured/programs")
        );
        assert!(programs_under(None).ends_with("../../target/release"));
    }

    /// Requirement: a machine's test takes a program of atomos's only as the
    /// effect stage builds it, and is told by name what is missing.
    /// Technique: equivalence classes -- a program built, one the stage
    /// builds and is not there, one it builds for no test, a tool a
    /// machine's test runs built and not there, a tool no machine's test
    /// runs, no program. Oracle: the table's `atomos-device-signer` (built
    /// for machines' tests), `atomos-init` (carried), `atomos-weather`
    /// (neither), `atomos-hardware-harness` (a tool a machine's test runs)
    /// and the manifests' `atomos-xtask` (a tool of the host's alone), and
    /// the command that builds each.
    #[test]
    fn a_program_is_taken_as_the_effect_stage_builds_it_or_named_with_what_is_missing() {
        let at = tempfile::tempdir().expect("a directory");
        let signer = at.path().join("atomos-device-signer");
        let absent = located("atomos-device-signer", at.path());
        assert_eq!(
            absent,
            Err(Untaken::NotBuilt {
                path: signer.clone(),
                built_by: format!("{} --tested", atomos_programs::BUILT_BY),
            })
        );
        assert!(absent.is_err_and(|why| atomos_error::said(&why).ends_with(
            "atomos-device-signer is not there. The effect stage builds it; running this \
                 test by hand needs\n  cargo xtask release programs --tested"
        )));
        std::fs::write(&signer, b"").expect("written");
        assert_eq!(located("atomos-device-signer", at.path()), Ok(signer));
        // One an image carries is built with the rest of the release, by
        // its one entry point, never alone (decision 0318).
        assert_eq!(
            located("atomos-init", at.path()),
            Err(Untaken::NotBuilt {
                path: at.path().join("atomos-init"),
                built_by: atomos_programs::BUILT_BY.to_owned(),
            })
        );
        std::fs::write(at.path().join("atomos-weather"), b"").expect("written");
        assert_eq!(
            located("atomos-weather", at.path()),
            Err(Untaken::BuiltForNoTest("atomos-weather"))
        );
        assert_eq!(
            located("atomos-nothing", at.path()),
            Err(Untaken::Unknown("atomos-nothing".to_owned()))
        );
        let harness = at.path().join("atomos-hardware-harness");
        let absent = located("atomos-hardware-harness", at.path());
        assert_eq!(
            absent,
            Err(Untaken::NotBuilt {
                path: harness.clone(),
                built_by: format!("{} --tested", atomos_programs::BUILT_BY),
            })
        );
        assert!(absent.is_err_and(|why| atomos_error::said(&why).ends_with(
            "atomos-hardware-harness is not there. The effect stage builds it; running this \
                 test by hand needs\n  cargo xtask release programs --tested"
        )));
        std::fs::write(&harness, b"").expect("written");
        assert_eq!(located("atomos-hardware-harness", at.path()), Ok(harness));
        std::fs::write(at.path().join("atomos-xtask"), b"").expect("written");
        let untested = located("atomos-xtask", at.path());
        assert_eq!(untested, Err(Untaken::Unknown("atomos-xtask".to_owned())));
        assert!(
            untested.is_err_and(|why| atomos_error::said(&why).ends_with(
                "a tool a machine's test runs declares `tested_on_machines = true` beside \
                 `host = \"tool\"` in its crate's [package.metadata.atomos]"
            ))
        );
    }

    /// Requirement: a program the effect stage builds for no test stops the
    /// test that asks for it, named, before it lays anything into a
    /// machine. Technique: error guessing -- a name of no program at all.
    /// Oracle: the table, which holds no `atomos-nothing`.
    #[test]
    #[should_panic(expected = "atomos-nothing is no program of atomos's table")]
    fn a_name_of_no_program_stops_the_test_that_asks_for_it() {
        let _ = super::program("atomos-nothing");
    }

    #[test]
    fn a_machine_described_without_a_share_is_given_one_and_one_described_with_keeps_its_own() {
        let at = Path::new("/run/m");
        let share = |file: &str| atomos_qemu::machine::Measurement {
            file: at.join(file),
            size: std::num::NonZeroU64::MIN,
        };
        let without = crate::qemu::described(at);
        assert_eq!(
            given(&without, || Some(share("given.ext4"))).measurement,
            Some(share("given.ext4"))
        );
        assert_eq!(given(&without, || None), without);
        let with = atomos_qemu::machine::Machine {
            measurement: Some(share("own.ext4")),
            ..without
        };
        assert_eq!(given(&with, || Some(share("given.ext4"))), with);
        // Outside a measured run, which this test is: as described, and the
        // programs where the effect stage builds them.
        assert_eq!(super::shared(&with), with);
        assert!(super::programs().ends_with("../../target/release"));
        assert!(super::share().is_none());
    }

    #[test]
    fn each_share_has_a_name_of_its_own_and_is_an_ext4_file_system_without_a_journal() {
        let at = tempfile::tempdir().expect("a directory");
        let shares = at.path().join("shares");
        let first = made_in(&shares);
        let second = made_in(&shares);
        assert_ne!(first.file, second.file);
        assert_eq!(first.size.get(), super::SHARE_SIZE);
        assert_eq!(
            std::fs::metadata(&first.file).expect("the share").len(),
            super::SHARE_SIZE << 20
        );
        // ext4's superblock at 1 KiB: its magic, and no journal among its
        // compatible features (`has_journal`, 0x4).
        let mut superblock = [0_u8; 1024];
        let mut opened = std::fs::File::open(&first.file).expect("the share is readable");
        std::io::Seek::seek(&mut opened, std::io::SeekFrom::Start(1024)).expect("sought");
        std::io::Read::read_exact(&mut opened, &mut superblock).expect("its superblock");
        assert_eq!(&superblock[0x38..0x3a], &[0x53, 0xef]);
        let compatible = u32::from_le_bytes([
            superblock[0x5c],
            superblock[0x5d],
            superblock[0x5e],
            superblock[0x5f],
        ]);
        assert_eq!(compatible & 0x4, 0, "a journal");
        // A name already taken is passed over, never written over.
        std::fs::write(
            shares.join(format!("{}-2.ext4", std::process::id())),
            b"kept",
        )
        .expect("written");
        let third = named_anew(&shares);
        assert!(third.ends_with(format!("{}-3.ext4", std::process::id())));
        assert_eq!(
            std::fs::read(shares.join(format!("{}-2.ext4", std::process::id()))).expect("read"),
            b"kept"
        );
    }

    #[test]
    #[should_panic(expected = "where the measured machines' shares are made: ")]
    fn shares_under_a_file_are_refused_by_where_they_were_to_be_made() {
        let at = tempfile::tempdir().expect("a directory");
        std::fs::write(at.path().join("file"), b"").expect("written");
        let _ = made_in(&at.path().join("file/shares"));
    }

    #[test]
    #[should_panic(expected = "/nonexistent/mkfs.ext4 did not make a measured machine's share")]
    fn a_mkfs_that_does_not_start_is_said_by_its_path() {
        let at = tempfile::tempdir().expect("a directory");
        let _ = made_by("/nonexistent/mkfs.ext4", at.path());
    }

    #[test]
    #[should_panic(expected = "/bin/false made no share at ")]
    fn a_mkfs_that_fails_is_said_by_its_path_and_the_share() {
        let at = tempfile::tempdir().expect("a directory");
        let _ = made_by("/bin/false", at.path());
    }

    #[test]
    #[should_panic(expected = "a measured machine's share, cannot be made: ")]
    fn a_share_in_no_directory_is_refused_at_once_rather_than_counted_on() {
        let at = tempfile::tempdir().expect("a directory");
        let _ = named_anew(&at.path().join("missing"));
    }
}
