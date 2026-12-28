// SPDX-License-Identifier: Apache-2.0

//! A measured run of the acceptance tests (roadmap M0.101): stage 3's
//! coverage boots the machines the tests boot with the programs a release
//! ships built for measuring, and gives every machine a share of its own
//! that its programs keep their counters on ([`atomos_qemu::machine::Measurement`]),
//! which the stage reads afterwards and measures with the host's records.
//!
//! The stage says so in [`atomos_qemu::share::VARIABLE`], naming a
//! directory it made: the programs under `programs/` ([`programs`]), the
//! blank share made here once ([`blank`]), and a share for each machine
//! under `shares/`, a copy of the blank made as a machine starts ([`share`])
//! -- the harness's machines' and those `atomos test` starts alike
//! ([`atomos_qemu::share`]). A run that does not name one is no measured
//! run, and takes the programs where the effect stage builds them.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use atomos_qemu::machine::{self, Measurement};
use atomos_qemu::share::{BLANK, measurement};
use atomos_syscall_process::replacement::{Existing, Name};

use crate::run::Run;
use crate::timeout::Timeout;

/// Where the programs are under the measurement's directory.
const PROGRAMS: &str = "programs";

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

/// How many blank shares this process began making: each under a name of
/// its own, so that two tests of one process making the blank at once never
/// write one file.
static BEGUN: AtomicU64 = AtomicU64::new(0);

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

/// Why a test cannot take a program of atomos's as the effect stage builds
/// it.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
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

/// A share of its own for a machine of a measured run: a copy of the
/// run's blank ([`blank`], [`atomos_qemu::share::made`]), under a name no
/// other machine of the run has. None in a run that is not measured.
///
/// # Panics
///
/// Where the share cannot be made: the measurement's directory is not
/// writable, or e2fsprogs, which the effect stage checks for, is missing.
#[must_use]
pub fn share() -> Option<Measurement> {
    shared_in(measurement().as_deref())
}

/// [`share`] of the measurement `measurement` names, where it names one.
fn shared_in(measurement: Option<&Path>) -> Option<Measurement> {
    let directory = measurement?;
    blank_in(directory);
    let made = atomos_qemu::share::made(directory);
    Some(made.unwrap_or_else(|why| panic!("{}", atomos_error::said(&why))))
}

/// The blank share of a measured run, made where it is not there yet --
/// before a test starts `atomos test`, which copies it for each machine it
/// starts and makes none (§15.9). Nothing in a run that is not measured.
///
/// # Panics
///
/// As [`share`].
pub fn blank() {
    blank_of(measurement().as_deref());
}

/// [`blank`] of the measurement `measurement` names, where it names one.
fn blank_of(measurement: Option<&Path>) {
    if let Some(directory) = measurement {
        blank_in(directory);
    }
}

/// The blank share in the measurement `directory`, made by mkfs.ext4 as
/// the measurement's [`atomos_qemu::machine::Measurement`] says it, where
/// it is not there: an ext4 file system without a journal -- so that what
/// a machine writes is where a reader of the file looks, never in a journal
/// it did not replay -- in a sparse file of `SHARE_SIZE` mebibytes. Made
/// under a name of its own and put in place whole, so that a test
/// beside it never copies one half made.
fn blank_in(directory: &Path) {
    if !directory.join(BLANK).is_file() {
        made_by(MAKE_EXT4, directory);
    }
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

/// The blank share made in `directory` by the mkfs.ext4 at `maker`, as
/// [`blank_in`] makes it.
fn made_by(maker: &str, directory: &Path) {
    std::fs::create_dir_all(directory).unwrap_or_else(|error| {
        panic!(
            "{}, where the measured machines' blank share is made: {}",
            directory.display(),
            atomos_error::said(&error)
        )
    });
    // Ordering: Relaxed -- a number for a file's name alone, unique by the
    // counter itself; nothing else is read by it.
    let begun = BEGUN.fetch_add(1, Ordering::Relaxed);
    let file = directory.join(format!("{}-{begun}.{BLANK}", std::process::id()));
    std::fs::File::create_new(&file).unwrap_or_else(|error| {
        panic!(
            "{}, a measured run's blank share, cannot be made: {}",
            file.display(),
            atomos_error::said(&error)
        )
    });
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
                "{maker} did not make a measured run's blank share; the coverage stage \
                 checks for e2fsprogs: {}",
                atomos_error::said(&error)
            )
        });
    assert!(
        made.status.success(),
        "{maker} made no blank share at {}: {}",
        file.display(),
        String::from_utf8_lossy(&made.stderr)
    );
    // Put in place whole: a blank another test made meanwhile is the same.
    let blank = directory.join(BLANK);
    atomos_syscall_process::replacement::moved(
        Name::path(&file),
        Name::path(&blank),
        Existing::Replaced,
    )
    .unwrap_or_else(|error| {
        panic!(
            "{}, a measured run's blank share, cannot be put in place: {}",
            file.display(),
            atomos_error::said(&error)
        )
    });
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Untaken, given, located, made_by, programs_under};

    /// `copy` and `original` the same bytes, read a mebibyte at a time: a
    /// share is too large to hold whole.
    fn assert_same_bytes(copy: &Path, original: &Path) {
        use std::io::Read as _;
        let (mut copy, mut original) = (
            std::fs::File::open(copy).expect("the copy"),
            std::fs::File::open(original).expect("the original"),
        );
        let (mut left, mut right) = (vec![0_u8; 1 << 20], vec![0_u8; 1 << 20]);
        loop {
            let read = copy.read(&mut left).expect("the copy read");
            original.read_exact(&mut right[..read]).expect("as long");
            assert!(left[..read] == right[..read], "the same bytes");
            if read == 0 {
                assert_eq!(original.read(&mut right).expect("its end"), 0, "as long");
                return;
            }
        }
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
        super::blank();
    }

    /// Verifies: REQ-TEST-873. Technique: scenario. Oracle: specification.
    /// Roadmap M0.101 and M0.496 -- a measured run's blank
    /// share is an ext4 file system without a journal in a sparse file of
    /// `SHARE_SIZE` mebibytes, made once and put in place whole; each
    /// machine's share is a copy of it. Technique: scenario. Oracle: ext4's
    /// superblock as its on-disk format lays it out (its magic at 0x38, its
    /// compatible features at 0x5c, `has_journal` 0x4), read here
    /// independently of mkfs.
    #[test]
    fn the_blank_share_is_an_ext4_file_system_without_a_journal_made_once() {
        let at = tempfile::tempdir().expect("a directory");
        let directory = at.path().join("measurement");
        super::blank_in(&directory);
        let blank = directory.join(super::BLANK);
        // 2048 MiB, as measurement 4 found a machine's programs need.
        assert_eq!(
            std::fs::metadata(&blank).expect("the blank").len(),
            2048 << 20
        );
        assert_eq!(
            std::fs::read_dir(&directory)
                .expect("the measurement")
                .map(|entry| entry.expect("an entry").file_name())
                .collect::<Vec<_>>(),
            [super::BLANK],
            "put in place whole"
        );
        let mut superblock = [0_u8; 1024];
        let mut opened = std::fs::File::open(&blank).expect("the blank is readable");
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
        // There already: not made again, and each machine's a copy of it.
        let before = std::fs::metadata(&blank)
            .expect("the blank")
            .modified()
            .expect("a time");
        super::blank_in(&directory);
        assert_eq!(
            std::fs::metadata(&blank)
                .expect("the blank")
                .modified()
                .expect("a time"),
            before
        );
        super::blank_of(Some(&directory));
        super::blank_of(None);
        assert_eq!(
            std::fs::metadata(&blank)
                .expect("the blank")
                .modified()
                .expect("a time"),
            before
        );
        let share = super::shared_in(Some(&directory)).expect("a share");
        assert_eq!(share.size.get(), 2048);
        assert_same_bytes(&share.file, &blank);
        let allocated = std::os::unix::fs::MetadataExt::blocks(
            &std::fs::metadata(&share.file).expect("the share"),
        ) * 512;
        assert!(
            allocated < (2048 << 20) / 8,
            "sparse: {allocated} bytes allocated"
        );
        assert!(super::shared_in(None).is_none());
    }

    /// Verifies: REQ-TEST-873. Technique: fault-injection. Oracle: specification.
    /// A share that cannot be made stops the machine's test, named: shares
    /// under a file.
    #[test]
    #[should_panic(expected = "a measured machine's share, cannot be made: ")]
    fn a_share_that_cannot_be_made_stops_the_machine_s_test() {
        let at = tempfile::tempdir().expect("a directory");
        let blank = std::fs::File::create(at.path().join(super::BLANK)).expect("made");
        blank.set_len(1 << 20).expect("sized");
        std::fs::write(at.path().join(atomos_qemu::share::SHARES), b"a file").expect("written");
        let _ = super::shared_in(Some(at.path()));
    }

    /// Verifies: REQ-TEST-873. Technique: fault-injection. Oracle: specification.
    /// A measurement under a file is said by where the blank was to be
    /// made.
    #[test]
    #[should_panic(expected = "where the measured machines' blank share is made: ")]
    fn a_blank_under_a_file_is_refused_by_where_it_was_to_be_made() {
        let at = tempfile::tempdir().expect("a directory");
        std::fs::write(at.path().join("file"), b"").expect("written");
        made_by(super::MAKE_EXT4, &at.path().join("file/measurement"));
    }

    /// Verifies: REQ-TEST-873. Technique: fault-injection. Oracle: specification.
    /// A mkfs.ext4 that does not start is said by its path.
    #[test]
    #[should_panic(expected = "/nonexistent/mkfs.ext4 did not make a measured run's blank share")]
    fn a_mkfs_that_does_not_start_is_said_by_its_path() {
        let at = tempfile::tempdir().expect("a directory");
        made_by("/nonexistent/mkfs.ext4", at.path());
    }

    /// Verifies: REQ-TEST-873. Technique: fault-injection. Oracle: specification.
    /// A mkfs.ext4 that fails is said by its path and the blank's.
    #[test]
    #[should_panic(expected = "/bin/false made no blank share at ")]
    fn a_mkfs_that_fails_is_said_by_its_path_and_the_share() {
        let at = tempfile::tempdir().expect("a directory");
        made_by("/bin/false", at.path());
    }

    /// Verifies: REQ-TEST-873. Technique: fault-injection. Oracle: specification.
    /// A blank in a measurement that cannot be written to is refused
    /// before mkfs.ext4 starts.
    #[test]
    #[should_panic(expected = "a measured run's blank share, cannot be made: ")]
    fn a_blank_in_a_measurement_it_cannot_write_is_refused_at_once() {
        let at = tempfile::tempdir().expect("a directory");
        std::fs::set_permissions(
            at.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o500),
        )
        .expect("made read-only");
        made_by("/bin/true", at.path());
    }

    /// Verifies: REQ-TEST-873. Technique: fault-injection. Oracle: specification.
    /// A directory where the blank belongs is refused, never counted on
    /// as the blank.
    #[test]
    #[should_panic(expected = "a measured run's blank share, cannot be put in place: ")]
    fn a_blank_whose_place_is_a_directory_is_refused_rather_than_counted_on() {
        let at = tempfile::tempdir().expect("a directory");
        std::fs::create_dir_all(at.path().join(super::BLANK).join("held")).expect("made");
        made_by("/bin/true", at.path());
    }
}
