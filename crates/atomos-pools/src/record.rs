// SPDX-License-Identifier: Apache-2.0

//! The GUID of each pool the machine created, kept on the ESP it booted
//! from (Q-370): what binds a pool to the machine, so that its import takes
//! that pool and no other of the same name.
//!
//! It is kept where the machine's ID is (Q-130), in [`FILE`] beside
//! `machine.id`: the one place of the machine's own that outlasts a boot
//! and is open before any pool is imported -- the root is the image's and
//! forgets, `/etc/hostid` is made from the ID at every boot, and the pool
//! cannot keep what says which pool it is. `atomos-init` mounts the ESP at
//! `/efi` for the running machine, root's alone, and keeps the ID there.
//!
//! A line per pool, `<pool> <guid>`, the GUID as `zpool get guid` and
//! `zpool import` say it, in decimal. A pool is recorded once and never
//! recorded over: a second GUID for it is refused. A line is written whole
//! and synced before the pool is imported; one a crash cut short has no
//! line's end, and is read as never written and written over by the next.
//! Any other line is refused, and with it every pool: a record that cannot
//! be read binds nothing.

use std::fs::{File, OpenOptions};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};

/// Where the running machine keeps the record: on the ESP `atomos-init`
/// mounts at `/efi`, an eight-and-three name beside the machine's ID.
pub const FILE: &str = "/efi/EFI/atomos/pools.id";

/// A whole line of the record that is no pool and its GUID, or a pool's
/// second.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is no pool and its GUID")]
pub struct Malformed(pub String);

/// Why the record could not be read or written.
#[derive(Debug, thiserror::Error)]
pub enum Unrecorded {
    /// The ESP is not where the record is kept.
    #[error(
        "{} is not there, so the ESP the machine booted from is not at /efi, where the GUID of \
         each pool it creates is kept",
        directory.display()
    )]
    NoEsp {
        /// The directory the record is in.
        directory: PathBuf,
    },
    /// The record could not be read or written.
    #[error("{}", path.display())]
    Unread {
        /// The record.
        path: PathBuf,
        /// What the system said.
        source: std::io::Error,
    },
    /// A line of the record is no pool's and its GUID.
    #[error(
        "{} holds {line:?}, which is no pool and its GUID: a record that cannot be read binds no \
         pool",
        path.display()
    )]
    Unreadable {
        /// The record.
        path: PathBuf,
        /// The line.
        line: String,
    },
    /// The pool is recorded already, with another GUID.
    #[error(
        "the pool {pool} is recorded with the GUID {recorded} in {}, and never recorded over \
         with {guid}",
        path.display()
    )]
    Recorded {
        /// The record.
        path: PathBuf,
        /// The pool.
        pool: String,
        /// Its GUID, as recorded.
        recorded: u64,
        /// The GUID it was to be recorded with.
        guid: u64,
    },
}

/// The pools and GUIDs `text` records, in its order: every whole line --
/// a last one without its end is a write a crash cut short, never written.
/// Nothing, with the line, where a whole one is no pool and its GUID, or
/// a pool is recorded twice.
///
/// # Errors
///
/// [`Malformed`]: the first line that is no pool's and its GUID.
pub fn read(text: &str) -> Result<Vec<(&str, u64)>, Malformed> {
    let mut out: Vec<(&str, u64)> = Vec::new();
    let Some(end) = text.rfind('\n') else {
        return Ok(out);
    };
    for line in text[..end].split('\n') {
        let read = line.split_once(' ').and_then(|(pool, written)| {
            // In decimal as `zpool` says it, and nothing else: no sign, no
            // nought before it.
            let guid: u64 = written.parse().ok().filter(|guid| *guid != 0)?;
            let named = !pool.is_empty()
                && pool.len() <= crate::LONGEST_POOL
                && !pool.contains(':')
                && guid.to_string() == written;
            let once = !out.iter().any(|(one, _)| *one == pool);
            (named && once).then_some((pool, guid))
        });
        out.push(read.ok_or_else(|| Malformed(line.to_owned()))?);
    }
    Ok(out)
}

/// `path`'s error, as [`Unrecorded::Unread`].
fn unread(path: &Path) -> impl FnOnce(std::io::Error) -> Unrecorded + '_ {
    move |source| Unrecorded::Unread {
        path: path.to_owned(),
        source,
    }
}

/// The directory `path` is in, which is there where the ESP is.
fn on_the_esp(path: &Path) -> Result<(), Unrecorded> {
    let directory = path.parent().unwrap_or(path);
    if directory.is_dir() {
        Ok(())
    } else {
        Err(Unrecorded::NoEsp {
            directory: directory.to_owned(),
        })
    }
}

/// What the record at `path` holds, whole lines read.
fn held(path: &Path, mut file: &File) -> Result<String, Unrecorded> {
    let mut text = String::new();
    file.read_to_string(&mut text).map_err(unread(path))?;
    Ok(text)
}

/// The GUID the record at `path` keeps for `pool`: nothing where it keeps
/// none -- the machine never created it.
///
/// # Errors
///
/// [`Unrecorded`]: the ESP is not there, the record cannot be read, or a
/// line of it is no pool's.
pub fn recorded(path: &Path, pool: &str) -> Result<Option<u64>, Unrecorded> {
    on_the_esp(path)?;
    let text = match File::open(path) {
        Ok(file) => held(path, &file)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(unread(path)(error)),
    };
    let lines = read(&text).map_err(|Malformed(line)| Unrecorded::Unreadable {
        path: path.to_owned(),
        line,
    })?;
    Ok(lines
        .into_iter()
        .find_map(|(one, guid)| (one == pool).then_some(guid)))
}

/// `pool` recorded at `path` with `guid`, held against every other writer
/// of it while it is, and synced: a line of its own after the whole ones --
/// one a crash cut short written over -- and nothing where it is recorded
/// with that GUID already.
///
/// # Errors
///
/// [`Unrecorded`]: the ESP is not there, the record cannot be read or
/// written, a line of it is no pool's, or the pool is recorded with
/// another GUID.
pub fn record(path: &Path, pool: &str, guid: u64) -> Result<(), Unrecorded> {
    on_the_esp(path)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
        .map_err(unread(path))?;
    // Two pools created at one start write here at once.
    let locked = atomos_syscall_process::locked::Locked::exclusive(file).map_err(unread(path))?;
    let mut file = locked.file();
    let text = held(path, file)?;
    let lines = read(&text).map_err(|Malformed(line)| Unrecorded::Unreadable {
        path: path.to_owned(),
        line,
    })?;
    if let Some((_, recorded)) = lines.iter().find(|(one, _)| *one == pool) {
        return if *recorded == guid {
            Ok(())
        } else {
            Err(Unrecorded::Recorded {
                path: path.to_owned(),
                pool: pool.to_owned(),
                recorded: *recorded,
                guid,
            })
        };
    }
    let whole = text.rfind('\n').map_or(0, |end| end + 1);
    let whole = u64::try_from(whole).unwrap_or(u64::MAX);
    file.set_len(whole).map_err(unread(path))?;
    file.seek(SeekFrom::Start(whole)).map_err(unread(path))?;
    file.write_all(format!("{pool} {guid}\n").as_bytes())
        .map_err(unread(path))?;
    file.sync_all().map_err(unread(path))?;
    // And the directory, which holds the file where it is new.
    let directory = path.parent().unwrap_or(path);
    File::open(directory)
        .and_then(|directory| directory.sync_all())
        .map_err(unread(directory))
}

#[cfg(test)]
mod tests {
    use super::{FILE, Malformed, Unrecorded, read, record, recorded};

    #[test]
    fn the_record_is_on_the_esp_beside_the_machine_s_id() {
        let (directory, _) = atomos_init::esp::ID_FILE
            .rsplit_once('/')
            .expect("a directory");
        // In the ID's directory as FAT names one: in whichever case.
        let beside = format!("{}/{directory}/pools.id", atomos_init::esp::RUNNING_AT);
        assert!(FILE.eq_ignore_ascii_case(&beside), "{FILE} is not {beside}");
        let name = FILE.rsplit('/').next().expect("a name");
        let (stem, extension) = name.split_once('.').expect("eight and three");
        assert!(stem.len() <= 8 && extension.len() <= 3, "{name}");
    }

    #[test]
    fn a_pool_is_read_with_its_guid_and_a_line_cut_short_is_never_written() {
        assert_eq!(read(""), Ok(Vec::new()));
        assert_eq!(
            read("data 17\nsystem 18\n"),
            Ok(vec![("data", 17), ("system", 18)])
        );
        // Cut short by a crash: as never written.
        assert_eq!(read("data 17\nsys"), Ok(vec![("data", 17)]));
        assert_eq!(read("data 1"), Ok(Vec::new()));
        for refused in [
            "data\n",
            "data 0\n",
            "data x\n",
            "data -1\n",
            "data +17\n",
            "data 017\n",
            "data 17 18\n",
            " 17\n",
            "da:ta 17\n",
            "data 17\ndata 18\n",
            "data 17\n\n",
            "\n",
        ] {
            assert!(read(refused).is_err(), "{refused:?}");
        }
        let long = format!("{} 1\n", "l".repeat(33));
        assert_eq!(read(&long), Err(Malformed(long.trim_end().to_owned())));
        assert_eq!(
            Malformed("x".to_owned()).to_string(),
            "\"x\" is no pool and its GUID"
        );
    }

    #[test]
    fn a_pool_is_recorded_once_and_never_over_and_read_back() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("pools.id");
        assert_eq!(recorded(&file, "data").expect("read"), None);
        record(&file, "data", 17).expect("recorded");
        record(&file, "system", 18).expect("recorded");
        record(&file, "data", 17).expect("recorded already");
        assert_eq!(recorded(&file, "data").expect("read"), Some(17));
        assert_eq!(recorded(&file, "system").expect("read"), Some(18));
        assert_eq!(recorded(&file, "other").expect("read"), None);
        let again = record(&file, "data", 19).expect_err("never over");
        assert!(matches!(
            again,
            Unrecorded::Recorded {
                recorded: 17,
                guid: 19,
                ..
            }
        ));
        assert!(
            again
                .to_string()
                .starts_with("the pool data is recorded with the GUID 17 in "),
            "{}",
            atomos_error::said(&again)
        );
        // A line a crash cut short is written over.
        let mut text = std::fs::read_to_string(&file).expect("read");
        text.push_str("back");
        std::fs::write(&file, &text).expect("written");
        record(&file, "backup", 20).expect("recorded");
        assert_eq!(
            std::fs::read_to_string(&file).expect("read"),
            "data 17\nsystem 18\nbackup 20\n"
        );
        // A line that is no pool's binds nothing, read or written.
        std::fs::write(&file, "data 17\nnonsense\n").expect("written");
        for error in [
            recorded(&file, "data").expect_err("unreadable"),
            record(&file, "other", 3).expect_err("unreadable"),
        ] {
            assert!(
                error.to_string().ends_with(
                    "holds \"nonsense\", which is no pool and its GUID: a record that cannot be \
                     read binds no pool"
                ),
                "{}",
                atomos_error::said(&error)
            );
        }
    }

    #[test]
    fn without_the_esp_nothing_is_read_or_recorded() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("EFI/atomos/pools.id");
        for error in [
            recorded(&file, "data").expect_err("no ESP"),
            record(&file, "data", 1).expect_err("no ESP"),
        ] {
            assert!(
                error.to_string().ends_with(
                    "is not there, so the ESP the machine booted from is not at /efi, \
                                where the GUID of each pool it creates is kept"
                ),
                "{}",
                atomos_error::said(&error)
            );
        }
        // A record that is no file to read.
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("pools.id");
        std::fs::create_dir(&file).expect("made");
        assert!(matches!(
            recorded(&file, "data"),
            Err(Unrecorded::Unread { .. })
        ));
        assert!(matches!(
            record(&file, "data", 1),
            Err(Unrecorded::Unread { .. })
        ));
        // And one that cannot be opened at all: a link to itself.
        let looped = directory.path().join("looped.id");
        std::os::unix::fs::symlink(&looped, &looped).expect("linked");
        assert!(matches!(
            recorded(&looped, "data"),
            Err(Unrecorded::Unread { .. })
        ));
    }
}
