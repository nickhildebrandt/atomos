// SPDX-License-Identifier: Apache-2.0

//! Whether the unit that waits for the moment the machine starts again into
//! a version written runs (`atomos-update-restart.service`, M9.63), and,
//! where it does not, its last words: what the report says of a version
//! written ([`crate::report::Waited`]), so that no version stands written
//! as waiting for a restart nothing waits for (the coordinator's choice A
//! of 2027-01-01).
//!
//! The wait marks that it waits in its own runtime directory as it begins
//! ([`crate::machine::WAITING`]), which systemd removes at each of its
//! ends. Where the mark is not there -- a start refused before the program
//! ran, as one for want of its `AppArmor` profile (`231/APPARMOR`), a kill,
//! a failure before systemd starts it again -- what the machine's journal
//! holds last of the unit since the version was written is said: systemd's
//! own words of it (`UNIT=`) and the program's (`_SYSTEMD_UNIT=`), read
//! from journald's files by the journal's one reader of the format
//! ([`atomos_journal::reader`]), through each file's table of fields --
//! never by asking systemd's manager, which a process of root's reaching
//! is root for an administrator. Since the version was written, by the
//! moment its reason was left: the report's process sees no boot's
//! identity (`ProcSubset=pid`), and a reason is of this boot, as `/run`
//! is.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use atomos_journal::reader::{Reader, Stamp};

use crate::machine::Machine;

/// The unit whose last words are said: the wait
/// (`atomos_config::schema::update::RESTARTER`).
pub const UNIT: &str = "atomos-update-restart.service";

/// How many of its last lines are said: what it said before it ended, and
/// systemd's words of the end -- how its process exited, the unit's
/// result, a start failed and what it consumed, one line each, the exit
/// status among them.
pub const LINES: usize = 5;

/// Where journald keeps the machine's journal, under the root: on the pool
/// and in memory, a directory named by the machine's ID in each.
const JOURNALS: [&str; 2] = ["var/log/journal", "run/log/journal"];

/// The machine's ID, under the root, which names its journal's directory.
const MACHINE_ID: &str = "etc/machine-id";

atomos_error::error! {
    /// Why the journal was not read.
    #[derive(Debug)]
    pub enum Unread {
        /// A file or a directory did not read.
        #[error("{} does not read", path.display())]
        Read {
            /// Which.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// The machine's identity is not one.
        #[error("{} holds no identity of 32 hexadecimal digits", path.display())]
        Identity {
            /// Which file.
            path: PathBuf,
        },
    }
}

/// What the report says of a wait that does not run on `machine`: its last
/// [`LINES`] lines in the machine's journal `since` the version was
/// written, one a line, or why none are said.
#[must_use]
pub fn last_words(machine: &Machine, since: SystemTime) -> String {
    let read = || -> Result<Vec<String>, Unread> {
        let machine_id = identity(&machine.path(MACHINE_ID))?;
        let directories: Vec<PathBuf> = JOURNALS
            .iter()
            .map(|journals| {
                machine
                    .path(journals)
                    .join(atomos_hexadecimal::encode(machine_id))
            })
            .collect();
        let since = since.duration_since(UNIX_EPOCH).map_or(0, |since| {
            u64::try_from(since.as_micros()).unwrap_or(u64::MAX)
        });
        said_in(&directories, since, UNIT, LINES)
    };
    match read() {
        Ok(lines) if lines.is_empty() => {
            "the machine's journal holds nothing of it since the version was written".to_owned()
        }
        Ok(lines) => lines.join("\n"),
        Err(unread) => format!("its words were not read: {}", atomos_error::said(&unread)),
    }
}

/// The identity a file at `path` holds: 32 hexadecimal digits and a
/// line's end.
fn identity(path: &Path) -> Result<[u8; 16], Unread> {
    let text = std::fs::read_to_string(path).map_err(|source| Unread::Read {
        path: path.to_owned(),
        source,
    })?;
    atomos_hexadecimal::decode(text.trim_end()).map_err(|_| Unread::Identity {
        path: path.to_owned(),
    })
}

/// The last `most` messages of `unit` journald received at `since`, in
/// microseconds since 1970, or after, that the journal files of
/// `directories` hold -- systemd's of it, `UNIT=` where PID 1 wrote it,
/// and its own, `_SYSTEMD_UNIT=`, none empty -- oldest first, each as it was said once, though
/// journald copied it from memory onto the pool. A directory not there is
/// a journal not kept there; a file journald renamed or removed while it
/// was read, or one no reader can open, holds nothing read.
///
/// # Errors
///
/// [`Unread::Read`] where a directory that is there does not list.
pub fn said_in(
    directories: &[PathBuf],
    since: u64,
    unit: &str,
    most: usize,
) -> Result<Vec<String>, Unread> {
    // Each message by when journald received it, and which entry of which
    // sequence it is, so that one copied is one.
    let mut said: BTreeMap<(u64, [u8; 16], u64), String> = BTreeMap::new();
    // Its own lines by the field journald sets from its control group, and
    // systemd's of it by the field anyone may write, taken only where
    // journald's own field says PID 1 wrote it: a line another process
    // wrote of the unit is none of its words.
    let fields = [
        (format!("UNIT={unit}"), Some(b"1".as_slice())),
        (format!("_SYSTEMD_UNIT={unit}"), None),
    ];
    for directory in directories {
        let listed = match std::fs::read_dir(directory) {
            Ok(listed) => listed,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => continue,
            Err(source) => {
                return Err(Unread::Read {
                    path: directory.clone(),
                    source,
                });
            }
        };
        for entry in listed.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            // A person's own files hold no line of a system's unit.
            if !name.ends_with(".journal") || name.starts_with("user-") {
                continue;
            }
            let Ok(file) = std::fs::File::open(entry.path()) else {
                continue;
            };
            let Ok(reader) = Reader::open(file) else {
                continue;
            };
            for (field, writer) in &fields {
                let Ok(offsets) = reader.holding(field.as_bytes()) else {
                    continue;
                };
                for offset in offsets {
                    let Ok(Stamp {
                        sequence,
                        seqnum,
                        realtime,
                        ..
                    }) = reader.stamp(offset)
                    else {
                        continue;
                    };
                    if realtime < since {
                        continue;
                    }
                    if let Some(writer) = writer
                        && !matches!(reader.field(offset, "_PID"), Ok(Some(pid)) if pid == *writer)
                    {
                        continue;
                    }
                    if let Ok(Some(message)) = reader.field(offset, "MESSAGE")
                        && !message.trim_ascii().is_empty()
                    {
                        said.insert(
                            (realtime, sequence, seqnum),
                            String::from_utf8_lossy(&message).into_owned(),
                        );
                    }
                }
            }
        }
    }
    let skipped = said.len().saturating_sub(most);
    Ok(said.into_values().skip(skipped).collect())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::said_in;

    /// When journald received `set.journal`'s first entry, the kernel's,
    /// in microseconds since 1970: before the two lines of its units.
    const SET_FIRST: u64 = atomos_testkit::stepped::SET_AT;

    /// `bytes` laid as the journal file `name` of a directory of its own
    /// in `at`, the directory named `directory`.
    fn laid(at: &std::path::Path, directory: &str, name: &str, bytes: &[u8]) -> PathBuf {
        let directory = at.join(directory);
        std::fs::create_dir_all(&directory).expect("made");
        std::fs::write(directory.join(name), bytes).expect("written");
        directory
    }

    #[test]
    fn a_unit_s_last_words_are_its_lines_of_the_boot_each_said_once() {
        // Requirement: the coordinator's choice A of 2027-01-01 -- the
        // wait's last words in the report. Technique: equivalence
        // partitioning over the entries a unit's lines are among -- its
        // own and another unit's, received before the moment asked and
        // after it, a file copied onto the pool beside the one in memory,
        // a person's file and a directory not there. Oracle: `journalctl
        // --file=set.journal -o export`, which holds `atomos-node.service`'s
        // one line and `atomos-time-steer.service`'s one, and
        // `early.journal`, which holds `atomos-node.service`'s line of a
        // year before.
        let at = tempfile::tempdir().expect("a directory");
        let memory = laid(
            at.path(),
            "run",
            "system.journal",
            atomos_testkit::stepped::SET,
        );
        let pool = laid(
            at.path(),
            "var",
            "system.journal",
            atomos_testkit::stepped::SET,
        );
        // Another boot's file, and a person's of the same boot: neither
        // holds a line said.
        laid(
            at.path(),
            "var",
            "system@1.journal",
            atomos_testkit::stepped::EARLY,
        );
        laid(
            at.path(),
            "var",
            "user-1000.journal",
            atomos_testkit::stepped::SET,
        );
        let directories = [memory, pool, at.path().join("not-there")];
        assert_eq!(
            said_in(&directories, SET_FIRST, "atomos-node.service", 3).expect("read"),
            ["atomos-set-line"]
        );
        assert_eq!(
            said_in(&directories, SET_FIRST, "atomos-time-steer.service", 3).expect("read"),
            ["the clock is now synchronised, no leap second ahead"]
        );
        assert_eq!(
            said_in(&directories, SET_FIRST, "atomos-update-restart.service", 3).expect("read"),
            Vec::<String>::new()
        );
        assert_eq!(
            said_in(&directories, 0, "atomos-node.service", 3).expect("read"),
            ["atomos-early-line", "atomos-set-line"]
        );
        assert_eq!(
            said_in(&directories, 0, "atomos-node.service", 1).expect("read"),
            ["atomos-set-line"]
        );
        assert_eq!(
            said_in(&directories, u64::MAX, "atomos-node.service", 3).expect("read"),
            Vec::<String>::new()
        );
    }
}
