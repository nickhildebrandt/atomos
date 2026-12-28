// SPDX-License-Identifier: Apache-2.0

//! A measured run's shares (roadmap M0.101, M0.496): every machine a
//! measured run starts -- the acceptance tests' harness's, and each that
//! `atomos test` starts in such a run -- is given a share of its own that
//! its programs keep their coverage counters on
//! ([`crate::machine::Measurement`]), which the run reads afterwards.
//!
//! A run is measured where [`VARIABLE`] names a directory: the run's
//! measurement. In it the run that measures lays one blank share,
//! [`BLANK`] -- an ext4 file system without a journal in a sparse file,
//! which that run's own tools make -- and each machine's share is a copy of
//! it under [`SHARES`] ([`made`]), under a name no other machine of the run
//! has. A copy, so that `atomos test`, which starts no program of the
//! host's but QEMU and its TPM (§15.9), gives its machines the same share
//! the harness gives its own: only the blocks the blank holds are copied,
//! and its holes stay holes.

use std::fs::{File, OpenOptions};
use std::io::ErrorKind;
use std::num::NonZeroU64;
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};

use atomos_syscall::fs::SeekFrom;

use crate::machine::Measurement;

/// What tells a run that it is measured, and where: the measurement's
/// directory.
pub const VARIABLE: &str = "ATOMOS_MEASUREMENT";

/// Where each machine's share is, under the measurement.
pub const SHARES: &str = "shares";

/// The blank share every machine's is a copy of, in the measurement.
pub const BLANK: &str = "blank.ext4";

/// How many bytes a mebibyte is: a share's size is a whole number of them.
const MEBIBYTE: u64 = 1 << 20;

/// How many bytes of the blank are copied at a time.
const CHUNK: u64 = MEBIBYTE;

/// Why a machine's share could not be made.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The blank share cannot be read.
    #[error(
        "{}, the blank share a measured run lays for its machines, cannot be read: the run \
         that measures lays it before a machine starts",
        path.display()
    )]
    Blank {
        /// Where it was looked for.
        path: PathBuf,
        /// Why it cannot.
        #[source]
        source: std::io::Error,
    },

    /// The blank share is no whole number of mebibytes, which a machine's
    /// memory map takes it as.
    #[error(
        "{}, the blank share, is {length} bytes long: no whole number of mebibytes, which a \
         machine takes a share in",
        path.display()
    )]
    Size {
        /// The blank share.
        path: PathBuf,
        /// Its length.
        length: u64,
    },

    /// The share cannot be written.
    #[error("{}, a measured machine's share, cannot be made", path.display())]
    Made {
        /// The share.
        path: PathBuf,
        /// Why it cannot.
        #[source]
        source: std::io::Error,
    },
}

/// The directory of the run's measurement, where it is measured: none in
/// any other run.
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

/// A share of its own for a machine of the measured run whose measurement
/// is `measurement`: a copy of its [`BLANK`] under [`SHARES`], its blocks
/// copied and its holes left holes, under a name no other machine of the
/// run has -- this process's number and the next count free, so that a
/// process run after another of the same number never takes its share.
///
/// # Errors
///
/// The blank cannot be read or is no whole number of mebibytes, or the
/// share cannot be written.
pub fn made(measurement: &Path) -> Result<Measurement, Error> {
    let blank = measurement.join(BLANK);
    let unread = |source| Error::Blank {
        path: blank.clone(),
        source,
    };
    let from = File::open(&blank).map_err(unread)?;
    let length = from.metadata().map_err(unread)?.len();
    let size = NonZeroU64::new(length / MEBIBYTE)
        .filter(|_| length % MEBIBYTE == 0)
        .ok_or_else(|| Error::Size {
            path: blank.clone(),
            length,
        })?;
    let shares = measurement.join(SHARES);
    std::fs::create_dir_all(&shares).map_err(|source| Error::Made {
        path: shares.clone(),
        source,
    })?;
    let file = shared(&from, (&blank, length), &shares)?;
    Ok(Measurement { file, size })
}

/// A share in `shares` copied from `from`, the blank at `blank`, `length`
/// bytes long: its file, under a name no other has ([`named_anew`]). One
/// whose copy fails is taken away again, so that no reader of the run's
/// shares meets a file system half made.
///
/// # Errors
///
/// As [`named_anew`] and [`copied`].
fn shared(from: &File, (blank, length): (&Path, u64), shares: &Path) -> Result<PathBuf, Error> {
    let (file, to) = named_anew(shares)?;
    match copied(from, blank, (&file, &to), length) {
        Ok(()) => Ok(file),
        Err(why) => {
            // Gone with the error, which says why: a file that is not there
            // is gone all the same.
            let _ = std::fs::remove_file(&file);
            Err(why)
        }
    }
}

/// A file in `shares` of a name no other has, made empty and opened for
/// writing.
fn named_anew(shares: &Path) -> Result<(PathBuf, File), Error> {
    let process = std::process::id();
    let mut count = 0_u32;
    loop {
        let file = shares.join(format!("{process}-{count}.ext4"));
        match OpenOptions::new().write(true).create_new(true).open(&file) {
            Ok(opened) => return Ok((file, opened)),
            Err(error) if error.kind() == ErrorKind::AlreadyExists => count += 1,
            Err(source) => return Err(Error::Made { path: file, source }),
        }
    }
}

/// `from`, the blank at `blank`, `length` bytes long, copied into `to`, the
/// share at `file`: each run of its data, as `lseek(2)` finds them, and
/// nothing of its holes, which `to` keeps as holes of its own at the same
/// length.
///
/// # Errors
///
/// `from` cannot be read, said as the blank's, or `to` written, said as
/// the share's.
fn copied(from: &File, blank: &Path, (file, to): (&Path, &File), length: u64) -> Result<(), Error> {
    let unread = |source| Error::Blank {
        path: blank.to_owned(),
        source,
    };
    let unwritten = |source| Error::Made {
        path: file.to_owned(),
        source,
    };
    to.set_len(length).map_err(unwritten)?;
    let mut buffer = vec![0; usize::try_from(CHUNK.min(length)).unwrap_or(usize::MAX)];
    let mut at = 0;
    while at < length {
        // Where the blank next holds anything: past its last data `lseek`
        // answers ENXIO, nothing more to copy. A file system that cannot say
        // is taken to hold data here, so that nothing it holds is taken for
        // a hole (as the installer copies an image), and so is one whose
        // answer would not take the copy on. A file's end is a hole
        // (lseek(2)): asked after data, there is one.
        let (data, hole) = match atomos_syscall::fs::seek(from, SeekFrom::Data(at)) {
            Ok(data) => {
                let data = data.max(at);
                let hole = atomos_syscall::fs::seek(from, SeekFrom::Hole(data))
                    .ok()
                    .filter(|hole| *hole > data);
                (data, hole.unwrap_or(length))
            }
            Err(atomos_syscall_process::Errno::NXIO) => break,
            Err(_) => (at, length),
        };
        let hole = hole.min(length);
        let mut offset = data;
        while offset < hole {
            let step = CHUNK.min(hole - offset);
            let chunk = &mut buffer[..usize::try_from(step).unwrap_or(usize::MAX)];
            from.read_exact_at(chunk, offset).map_err(unread)?;
            to.write_all_at(chunk, offset).map_err(unwritten)?;
            offset += step;
        }
        at = hole;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{BLANK, Error, SHARES, copied, made, measurement_named, shared};

    /// Verifies: REQ-TEST-873. Technique: partition. Oracle: specification.
    #[test]
    fn a_run_is_measured_where_the_variable_names_a_directory_and_only_there() {
        // Technique: equivalence partition of the variable's three states.
        // Oracle: the module's statement -- a directory, where it names one.
        assert_eq!(
            measurement_named(Some("/srv/measured".into())),
            Some(Path::new("/srv/measured").to_path_buf())
        );
        assert_eq!(measurement_named(Some("".into())), None);
        assert_eq!(measurement_named(None), None);
    }

    /// The blocks of `file` that hold data, as `lseek(2)` finds them: each
    /// run's first byte and its end.
    fn data_of(file: &Path) -> Vec<(u64, u64)> {
        let opened = std::fs::File::open(file).expect("readable");
        let mut runs = Vec::new();
        let mut at = 0;
        while let Ok(data) =
            atomos_syscall::fs::seek(&opened, atomos_syscall::fs::SeekFrom::Data(at))
        {
            let hole = atomos_syscall::fs::seek(&opened, atomos_syscall::fs::SeekFrom::Hole(data))
                .expect("a hole after");
            runs.push((data, hole));
            at = hole;
        }
        runs
    }

    /// Verifies: REQ-TEST-873. Technique: scenario. Oracle: specification.
    /// Roadmap M0.496 -- each machine of a measured run is
    /// given a share of its own, a copy of the run's blank, whose holes stay
    /// holes and whose data is the blank's byte for byte, under a name no
    /// other share of the run has, one taken passed over. Technique:
    /// scenario over a sparse blank of two runs of data, one more than a
    /// copy's chunk. Oracle: the blank's own bytes and `lseek(2)`'s data
    /// and holes of both files, read independently of the copy.
    #[test]
    fn each_machine_s_share_is_the_blank_s_data_and_holes_under_a_name_of_its_own() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let at = temporary.path();
        let blank = at.join(BLANK);
        let opened = std::fs::File::create(&blank).expect("made");
        opened.set_len(4 << 20).expect("sized");
        let first: Vec<u8> = (0..4096_u32).map(|byte| byte.to_le_bytes()[0]).collect();
        let second = vec![0xa5; (1 << 20) + 8192];
        std::os::unix::fs::FileExt::write_all_at(&opened, &first, 0).expect("written");
        std::os::unix::fs::FileExt::write_all_at(&opened, &second, 2 << 20).expect("written");
        drop(opened);
        let one = made(at).expect("made");
        assert_eq!(one.size.get(), 4);
        assert_eq!(
            one.file,
            at.join(SHARES)
                .join(format!("{}-0.ext4", std::process::id()))
        );
        assert_eq!(
            std::fs::read(&one.file).expect("read"),
            std::fs::read(&blank).expect("read")
        );
        assert_eq!(data_of(&one.file), data_of(&blank));
        // A name already taken is passed over, never written over.
        let taken = at
            .join(SHARES)
            .join(format!("{}-1.ext4", std::process::id()));
        std::fs::write(&taken, b"kept").expect("written");
        let other = made(at).expect("made");
        assert_eq!(
            other.file,
            at.join(SHARES)
                .join(format!("{}-2.ext4", std::process::id()))
        );
        assert_eq!(std::fs::read(&taken).expect("read"), b"kept");
    }

    /// Verifies: REQ-TEST-873. Technique: fault-injection. Oracle: specification.
    /// A share that cannot be made stops the machine's start,
    /// named, rather than starting it unmeasured. Technique: error
    /// guessing -- no blank, a blank of a broken size, shares under a file.
    /// Oracle: the errors' sentences, each naming its file.
    #[test]
    fn a_share_without_its_blank_of_whole_mebibytes_or_its_room_is_not_made() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let at = temporary.path();
        let said = |error: Error| atomos_error::said(&error);
        let missing = said(made(at).expect_err("no blank"));
        assert!(
            missing.starts_with(&format!(
                "{}, the blank share a measured run lays for its machines, cannot be read",
                at.join(BLANK).display()
            )),
            "{missing}"
        );
        std::fs::write(at.join(BLANK), b"short").expect("written");
        assert_eq!(
            said(made(at).expect_err("a broken size")),
            format!(
                "{}, the blank share, is 5 bytes long: no whole number of mebibytes, which a \
                 machine takes a share in",
                at.join(BLANK).display()
            )
        );
        std::fs::write(at.join(BLANK), b"").expect("written");
        assert!(said(made(at).expect_err("empty")).contains("is 0 bytes long"));
        let opened = std::fs::File::create(at.join(BLANK)).expect("made");
        opened.set_len(1 << 20).expect("sized");
        std::fs::write(at.join(SHARES), b"a file").expect("written");
        let roomless = said(made(at).expect_err("no room"));
        assert!(
            roomless.starts_with(&format!(
                "{}, a measured machine's share, cannot be made: ",
                at.join(SHARES).display()
            )),
            "{roomless}"
        );
        // Shares where nothing may be written: the name it was to have.
        std::fs::remove_file(at.join(SHARES)).expect("removed");
        std::fs::create_dir(at.join(SHARES)).expect("made");
        std::fs::set_permissions(
            at.join(SHARES),
            std::os::unix::fs::PermissionsExt::from_mode(0o500),
        )
        .expect("closed");
        let closed = said(made(at).expect_err("closed"));
        assert!(
            closed.starts_with(&format!(
                "{}, a measured machine's share, cannot be made: ",
                at.join(SHARES)
                    .join(format!("{}-0.ext4", std::process::id()))
                    .display()
            )),
            "{closed}"
        );
    }

    /// Verifies: REQ-TEST-873. Technique: fault-injection. Oracle: specification.
    /// A share whose copy cannot be written is said by its
    /// own path, never left half made unsaid. Technique: error guessing --
    /// a share opened for reading alone. Oracle: the error's sentence.
    #[test]
    fn a_share_that_cannot_be_written_is_said_by_its_path() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let blank = temporary.path().join(BLANK);
        std::fs::write(&blank, b"data").expect("written");
        let share = temporary.path().join("share.ext4");
        std::fs::write(&share, b"").expect("written");
        let read_only = std::fs::File::open(&share).expect("opened");
        let from = std::fs::File::open(&blank).expect("opened");
        let refused = copied(&from, &blank, (&share, &read_only), 4).expect_err("not writable");
        assert!(
            atomos_error::said(&refused).starts_with(&format!(
                "{}, a measured machine's share, cannot be made: ",
                share.display()
            )),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Verifies: REQ-TEST-873. Technique: fault-injection. Oracle: specification.
    /// A blank whose file system cannot say where its data is is read
    /// whole, never taken for a hole: a file of the kernel's own that
    /// `lseek(2)` answers EINVAL for its data, and that is read at any
    /// offset (Linux's `seq_file`). Oracle: the file's bytes, read
    /// independently of the copy.
    #[test]
    fn a_blank_whose_file_system_cannot_say_where_its_data_is_is_read_whole() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let kernels = Path::new("/proc/version");
        let bytes = std::fs::read(kernels).expect("the kernel's version");
        let from = std::fs::File::open(kernels).expect("opened");
        assert_eq!(
            atomos_syscall::fs::seek(&from, atomos_syscall::fs::SeekFrom::Data(0)),
            Err(atomos_syscall_process::Errno::INVAL),
            "a file system that cannot say"
        );
        let share = temporary.path().join("share.ext4");
        let to = std::fs::File::create(&share).expect("made");
        let length = u64::try_from(bytes.len()).expect("a length");
        copied(&from, kernels, (&share, &to), length).expect("copied");
        assert_eq!(std::fs::read(&share).expect("the share"), bytes);
    }

    /// Verifies: REQ-TEST-873. Technique: fault-injection. Oracle: specification.
    /// A blank whose `lseek(2)` answers where the copy stands for its data
    /// and its hole alike, which would take the copy nowhere, is read whole
    /// from there: `/dev/zero`, which answers every seek with 0. Oracle:
    /// the device's bytes, all zero, and the copy's end.
    #[test]
    fn a_blank_whose_seeks_would_take_the_copy_nowhere_is_read_whole() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let zeros = Path::new("/dev/zero");
        let from = std::fs::File::open(zeros).expect("opened");
        let share = temporary.path().join("share.ext4");
        std::fs::write(&share, [0xff; 8]).expect("written");
        let to = std::fs::OpenOptions::new()
            .write(true)
            .open(&share)
            .expect("opened");
        copied(&from, zeros, (&share, &to), 8).expect("copied, and ended");
        assert_eq!(std::fs::read(&share).expect("the share"), [0; 8]);
    }

    /// Verifies: REQ-TEST-873. Technique: fault-injection. Oracle: specification.
    /// A share whose blank cannot be read is said by the blank's path, and
    /// taken away, never left half made for the run's reader of shares to
    /// meet: a pipe, which `pread(2)` refuses (ESPIPE). Oracle: the error's
    /// sentence, and the shares' directory, empty again.
    #[test]
    fn a_share_whose_blank_cannot_be_read_is_said_by_the_blank_and_taken_away() {
        let temporary = tempfile::tempdir().expect("a directory of the test's own");
        let blank = temporary.path().join(BLANK);
        let shares = temporary.path().join(SHARES);
        std::fs::create_dir(&shares).expect("made");
        let (reader, _writer) = std::io::pipe().expect("a pipe");
        let from = std::fs::File::from(std::os::fd::OwnedFd::from(reader));
        let refused = shared(&from, (&blank, 4), &shares).expect_err("a pipe is read at no offset");
        assert!(matches!(refused, Error::Blank { ref path, .. } if *path == blank));
        assert!(
            atomos_error::said(&refused).starts_with(&format!(
                "{}, the blank share a measured run lays for its machines, cannot be read",
                blank.display()
            )),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(
            std::fs::read_dir(&shares).expect("the shares").count(),
            0,
            "the half-made share taken away"
        );
    }
}
