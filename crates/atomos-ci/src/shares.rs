// SPDX-License-Identifier: Apache-2.0

//! The records LLVM's runtime wrote on the measured machines' shares, read
//! off into a coverage run's directory (measurement 0180, §7), as `cargo
//! xtask __shares`, which the coverage stage's machines start.
//!
//! Each measured machine counts onto a share of its own, an ext4 file
//! system in a file (`<shares>/<name>.ext4`, `atomos_testkit::measured`).
//! `debugfs` reads it as the machine left it -- no kernel here mounts it,
//! and there is no journal to replay -- and each record is copied into the
//! run as `machine-<name>-<record>`, beside the host's, where
//! [`crate::conservation`] settles it.
//!
//! A record is read whole: of the length the share's directory states for
//! it, which a copy that failed or came out short is not. A record of no
//! bytes is one too -- a process ended before its runtime's first write, or
//! a machine powered off before its file system wrote the data out -- and
//! is copied as it is, for the settlement to judge as torn. Each share is
//! removed once it is read.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_syscall_process::supervision;

use crate::process::Program;

/// Where `debugfs` is: `/usr/sbin`, on no user's path.
pub const DEBUGFS: &str = "/usr/sbin/debugfs";

/// How long `debugfs` may take over one share.
pub const DEADLINE: Duration = Duration::from_secs(600);

atomos_error::error! {
    /// Why the shares could not be read.
    #[derive(Debug)]
    pub enum Error {
        /// A file or directory could not be read, written or removed.
        #[error("{} could not be read, written or removed", path.display())]
        Io {
            /// It.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// `debugfs` could not be started, or ran past [`DEADLINE`].
        #[error(transparent)]
        Program(#[from] supervision::Error),
        /// `debugfs` failed.
        #[error("{program} ended with status {status}: {said}")]
        Failed {
            /// It, with its arguments.
            program: String,
            /// Its status, as a shell says it.
            status: i32,
            /// What it said.
            said: String,
        },
        /// A record was not read off its share whole.
        #[error(
            "{} was not read off its share whole: {stated} byte(s) there, {} here",
            record.display(),
            read.map_or_else(|| "none".to_owned(), |read| read.to_string())
        )]
        Unread {
            /// Where it was to be read to.
            record: PathBuf,
            /// Its length as the share's directory states it.
            stated: u64,
            /// Its length as read, where anything was.
            read: Option<u64>,
        },
    }
}

/// A record on a share: its name, and its length as the share's directory
/// states it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Its file name.
    pub name: String,
    /// Its length in bytes.
    pub length: u64,
}

/// The records `debugfs -R 'ls -p /'` lists: each line
/// `/<inode>/<mode>/<owner>/<group>/<name>/<length>/` of a name ending
/// `.profraw`, in their order. Any other line is passed over.
#[must_use]
pub fn records(listing: &str) -> Vec<Record> {
    listing
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split('/').collect();
            let [_, _, _, _, _, name, length, _] = fields.as_slice() else {
                return None;
            };
            let length = length.parse().ok()?;
            name.ends_with(".profraw").then(|| Record {
                name: (*name).to_owned(),
                length,
            })
        })
        .collect()
}

/// Every share in `shares` read off into `run` by `debugfs`, each removed
/// after: how many records were read. A directory of shares that is not
/// there holds none.
///
/// # Errors
///
/// A share that could not be listed or read, a record not read whole, or
/// a file that could not be read, written or removed: by the first.
pub fn read(shares: &Path, run: &Path, debugfs: &Path) -> Result<usize, Error> {
    let mut found = match std::fs::read_dir(shares) {
        Ok(entries) => entries
            .map(|entry| entry.map(|entry| entry.path()))
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(io(shares))?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(io(shares)(error)),
    };
    found.retain(|path| {
        path.extension()
            .is_some_and(|extension| extension == "ext4")
    });
    found.sort();
    let mut read = 0;
    for share in found {
        read += read_share(&share, run, debugfs)?;
    }
    Ok(read)
}

/// The share at `share` read off into `run`, and removed: how many
/// records it held.
fn read_share(share: &Path, run: &Path, debugfs: &Path) -> Result<usize, Error> {
    let name = share
        .file_stem()
        .unwrap_or(share.as_os_str())
        .to_string_lossy()
        .into_owned();
    let listing = said(&Program::new(debugfs).args(["-R", "ls -p /"]).arg(share))?;
    let records = records(&listing);
    let copies: Vec<PathBuf> = records
        .iter()
        .map(|record| run.join(format!("machine-{name}-{}", record.name)))
        .collect();
    if !records.is_empty() {
        let mut commands = String::new();
        for (record, copy) in records.iter().zip(&copies) {
            let _ = writeln!(commands, "dump \"/{}\" \"{}\"", record.name, copy.display());
        }
        said(
            &Program::new(debugfs)
                .args(["-f", "-"])
                .arg(share)
                .input(commands),
        )?;
    }
    for (record, copy) in records.iter().zip(&copies) {
        let length = std::fs::metadata(copy).ok().map(|metadata| metadata.len());
        if length != Some(record.length) {
            return Err(Error::Unread {
                record: copy.clone(),
                stated: record.length,
                read: length,
            });
        }
    }
    std::fs::remove_file(share).map_err(io(share))?;
    Ok(records.len())
}

/// What `program` printed; it must end well within [`DEADLINE`].
fn said(program: &Program) -> Result<String, Error> {
    let said = program.output(DEADLINE)?;
    if said.exit.success() {
        Ok(String::from_utf8_lossy(&said.output).into_owned())
    } else {
        Err(Error::Failed {
            program: program.said(),
            status: said.exit.status(),
            said: String::from_utf8_lossy(&said.errors).trim().to_owned(),
        })
    }
}

/// The error of a file or directory at `path`.
fn io(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    move |source| Error::Io {
        path: path.to_owned(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Error, Record, read, records};

    #[test]
    fn a_share_s_listing_names_its_records_and_their_lengths() {
        let listing = "/2/040755/0/0/.//\n/11/040700/0/0/lost+found//\n\
                       /13/100664/1000/1000/1-42_0.profraw/3/\n\
                       /14/100664/1000/1000/2-42_0.profraw/0/\n\
                       /15/100664/0/0/notes.txt/9/\n\
                       /16/100664/0/0/3-42_0.profraw/x/\n\n";
        assert_eq!(
            records(listing),
            [
                Record {
                    name: "1-42_0.profraw".to_owned(),
                    length: 3
                },
                Record {
                    name: "2-42_0.profraw".to_owned(),
                    length: 0
                },
            ]
        );
    }

    /// A fake `debugfs` in `directory`, over shares written as text: each
    /// line of a share `<name> <length> <contents>`, the listing stating
    /// `<length>` and a dump writing `<contents>` (`-` for none). A share
    /// whose first name is `broken` fails its listing. A dump it cannot
    /// write is passed over, as `debugfs` passes it over.
    fn fake_debugfs(directory: &Path) -> std::path::PathBuf {
        let program = directory.join("debugfs");
        atomos_testkit::executable::write(
            &program,
            "#!/bin/sh\n\
             if [ \"$1\" = -R ]; then\n\
               read -r first _ < \"$3\"\n\
               [ \"$first\" = broken ] && { echo 'Bad magic number in super-block' >&2; exit 1; }\n\
               while read -r name length _; do printf '/12/100664/0/0/%s/%s/\\n' \"$name\" \"$length\"; done < \"$3\"\n\
               exit 0\n\
             fi\n\
             while read -r _ from to; do\n\
               from=${from#\\\"/}; from=${from%\\\"}; to=${to#\\\"}; to=${to%\\\"}\n\
               contents=$(awk -v n=\"$from\" '$1 == n { print $3 }' \"$3\")\n\
               [ \"$contents\" = - ] && : > \"$to\" || printf '%s' \"$contents\" > \"$to\"\n\
             done 2>/dev/null\n\
             exit 0\n",
            0o755,
        );
        program
    }

    #[test]
    fn every_record_is_read_off_whole_an_empty_one_too_and_each_share_removed() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let debugfs = fake_debugfs(directory.path());
        let shares = directory.path().join("shares");
        let run = directory.path().join("run");
        std::fs::create_dir_all(&shares).expect("made");
        std::fs::create_dir_all(&run).expect("made");
        std::fs::write(
            shares.join("boot.ext4"),
            "1-42_0.profraw 3 abc\n2-42_0.profraw 0 -\n",
        )
        .expect("written");
        std::fs::write(shares.join("idle.ext4"), "").expect("written");
        std::fs::write(shares.join("notes.txt"), "not a share").expect("written");
        assert_eq!(read(&shares, &run, &debugfs).expect("read"), 2);
        assert_eq!(
            std::fs::read(run.join("machine-boot-1-42_0.profraw")).expect("read off"),
            b"abc"
        );
        assert_eq!(
            std::fs::read(run.join("machine-boot-2-42_0.profraw")).expect("read off"),
            b""
        );
        assert!(!shares.join("boot.ext4").exists());
        assert!(!shares.join("idle.ext4").exists());
        assert!(shares.join("notes.txt").exists());
        // Shares that are not there are none.
        assert_eq!(
            read(&directory.path().join("none"), &run, &debugfs).expect("none"),
            0
        );
    }

    #[test]
    fn a_record_not_read_off_whole_or_a_share_that_cannot_be_listed_fails_and_stays() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let debugfs = fake_debugfs(directory.path());
        let shares = directory.path().join("shares");
        let run = directory.path().join("run");
        std::fs::create_dir_all(&shares).expect("made");
        std::fs::create_dir_all(&run).expect("made");
        // Stated 5 bytes, 3 read off.
        std::fs::write(shares.join("short.ext4"), "1-42_0.profraw 5 abc\n").expect("written");
        let short = read(&shares, &run, &debugfs).expect_err("short");
        assert_eq!(
            atomos_error::said(&short),
            format!(
                "{} was not read off its share whole: 5 byte(s) there, 3 here",
                run.join("machine-short-1-42_0.profraw").display()
            )
        );
        assert!(shares.join("short.ext4").exists());
        // Nothing read off at all.
        std::fs::remove_file(run.join("machine-short-1-42_0.profraw")).expect("removed");
        let empty_run = directory.path().join("none");
        let unread = read(&shares, &empty_run, &debugfs).expect_err("unread");
        assert!(
            matches!(
                &unread,
                Error::Unread {
                    stated: 5,
                    read: None,
                    ..
                }
            ),
            "{unread:?}"
        );
        // A share debugfs cannot list.
        std::fs::remove_file(shares.join("short.ext4")).expect("removed");
        std::fs::write(shares.join("broken.ext4"), "broken 0 -\n").expect("written");
        let broken = read(&shares, &run, &debugfs).expect_err("broken");
        assert!(
            matches!(&broken, Error::Failed { status: 1, said, .. } if said == "Bad magic number in super-block"),
            "{broken:?}"
        );
        // A debugfs that cannot be started, and shares that are a file.
        let missing =
            read(&shares, &run, &directory.path().join("no-debugfs")).expect_err("missing");
        assert!(matches!(missing, Error::Program(_)), "{missing:?}");
        let file = read(&shares.join("broken.ext4"), &run, &debugfs).expect_err("a file");
        assert!(
            atomos_error::said(&file).contains("broken.ext4 could not be read, written or removed"),
            "{file:?}"
        );
    }
}
