// SPDX-License-Identifier: Apache-2.0

//! What the backup keeps on the machine itself (Q-454): which datasets it
//! snapshots, how often, and how long each snapshot stays -- read where the
//! backup's own programs read it, so that what Files tells a person of a
//! dataset's earlier versions is what the backup does.
//!
//! The image carries two files for it, below [`DIRECTORY`]: the
//! [`SETTINGS`], which the backup's programs read as `sh` does, a line
//! `name=value` each, the interval among them (`every=`, in days); and, of
//! each pool the backup takes, the list of its datasets below [`DATASETS`],
//! a file named for the pool, a line a dataset -- its name below the pool,
//! a space, where it is mounted, a space, the key that opens it -- that the
//! snapshot program walks as `while read -r name _ _` does, a line beginning
//! with `#` and a blank line skipped. Each snapshot stays
//! [`LOCAL_KEEP_DAYS`] days, a fact of the backup's the snapshot program is
//! written with. A machine whose image carries no settings has no backup
//! and takes no snapshot ([`Keeping::NoBackup`]); a dataset its pool's list
//! does not name is not taken ([`Keeping::Untaken`]), whatever snapshots
//! someone else took of it.

use std::path::{Path, PathBuf};
use std::{fs, io};

/// Where the backup's files lie on a machine.
pub const DIRECTORY: &str = "/etc/atomos/backup";

/// Where the backup's settings are kept, as `sh` reads them: names,
/// addresses, how many days a hub keeps a backup (`keep=`) and the days
/// between two snapshots (`every=`), never a secret.
pub const SETTINGS: &str = "/etc/atomos/backup/settings";

/// Where each pool's datasets the backup takes are listed, a file a pool
/// named for it, a line a dataset: its name, a space, where it is mounted,
/// a space, and the key that opens it -- `pool` or `early`.
pub const DATASETS: &str = "/etc/atomos/backup/datasets";

/// How long a machine keeps its own snapshots, in days: two weeks, the
/// window from which a single file comes back at once, without the hub.
pub const LOCAL_KEEP_DAYS: u64 = 14;

/// The setting of the days between two snapshots, before its `=`.
pub const EVERY: &str = "every";

/// What the backup keeps of a dataset on the machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keeping {
    /// The machine has no backup: it takes no snapshot of any dataset.
    NoBackup,
    /// The backup does not take the dataset.
    Untaken,
    /// The backup snapshots the dataset every `every` days and keeps each
    /// snapshot [`LOCAL_KEEP_DAYS`] days.
    Taken {
        /// The days between two snapshots, one at the least.
        every: u64,
    },
}

/// Why what the backup keeps could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Unread {
    /// A file of the backup's could not be read.
    #[error("{} could not be read", path.display())]
    File {
        /// The file.
        path: PathBuf,
        /// Why.
        #[source]
        source: io::Error,
    },
    /// The settings name no interval of whole days, one at the least,
    /// while a pool's list names the dataset.
    #[error("{} names no interval of whole days (`every=`)", path.display())]
    NoInterval {
        /// The settings.
        path: PathBuf,
    },
}

/// What the backup keeps of the dataset `dataset` -- its whole name, the
/// pool's first, as the mount table names it -- by the backup's files below
/// `directory` ([`DIRECTORY`] on a running machine).
///
/// # Errors
///
/// [`Unread::File`] where the settings or the pool's list are there and
/// cannot be read, and [`Unread::NoInterval`] where the list names the
/// dataset and the settings no interval.
pub fn of(dataset: &str, directory: &Path) -> Result<Keeping, Unread> {
    let settings_path = directory.join(name_in(SETTINGS));
    let Some(settings) = read(&settings_path)? else {
        return Ok(Keeping::NoBackup);
    };
    let Some((pool, below)) = dataset.split_once('/') else {
        // A pool's root is never one the backup lists.
        return Ok(Keeping::Untaken);
    };
    if pool.is_empty() || matches!(pool, "." | "..") {
        return Ok(Keeping::Untaken);
    }
    let list_path = directory.join(name_in(DATASETS)).join(pool);
    let Some(list) = read(&list_path)? else {
        return Ok(Keeping::Untaken);
    };
    if !lists(&list, below) {
        return Ok(Keeping::Untaken);
    }
    every(&settings)
        .map(|every| Keeping::Taken { every })
        .ok_or(Unread::NoInterval {
            path: settings_path,
        })
}

/// The days between two snapshots the settings `settings` name: the last
/// `every=` line's, as `sh` keeps the last of a name it reads, where it is
/// a whole number from one written in ASCII digits alone.
#[must_use]
pub fn every(settings: &str) -> Option<u64> {
    settings
        .lines()
        .filter_map(|line| line.strip_prefix(EVERY)?.strip_prefix('='))
        .next_back()
        .filter(|value| !value.is_empty() && value.bytes().all(|byte| byte.is_ascii_digit()))
        .and_then(|value| value.parse().ok())
        .filter(|&days| days >= 1)
}

/// Whether the list of a pool's datasets `list` names the dataset `below`
/// the pool, as the snapshot program's `while read -r dataset _ _` reads
/// it: each line a line break ends -- `read` takes no last line without
/// one --, its first word, the words split by the shell's blanks, a space
/// or a tab, those before it dropped; and none where that word is empty or
/// begins with `#`.
#[must_use]
pub fn lists(list: &str, below: &str) -> bool {
    list.split_inclusive('\n')
        .filter_map(|line| line.strip_suffix('\n'))
        .filter_map(|line| line.split([' ', '\t']).find(|word| !word.is_empty()))
        .any(|first| first == below && !first.starts_with('#'))
}

/// The last name of `path`, one of this module's: the file below
/// [`DIRECTORY`] it names.
fn name_in(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// The text of the file at `path`, none where it is not there.
fn read(path: &Path) -> Result<Option<String>, Unread> {
    match fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(source) => Err(Unread::File {
            path: path.to_owned(),
            source,
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use proptest::prelude::*;

    use super::{DATASETS, DIRECTORY, Keeping, SETTINGS, Unread, every, lists, of};

    /// Lays the backup's files out below `directory`: the settings, where
    /// given, and each pool's list.
    fn laid_out(directory: &Path, settings: Option<&str>, lists: &[(&str, &str)]) {
        if let Some(settings) = settings {
            fs::write(directory.join("settings"), settings).expect("settings");
        }
        for (pool, list) in lists {
            fs::create_dir_all(directory.join("datasets")).expect("datasets");
            fs::write(directory.join("datasets").join(pool), list).expect("list");
        }
    }

    /// Verifies: REQ-BACKUP-193. Technique: partition. Oracle:
    /// specification -- the files the backup module writes
    /// (`atomos-modules/src/backup/mod.rs`, `install_settings` and
    /// `backed_up`) and the snapshot program's walk of a pool's list.
    #[test]
    fn the_keeping_is_read_from_the_backup_s_own_files() {
        let directory = tempfile::tempdir().expect("scratch");
        assert_eq!(
            of("data/ada", directory.path()).expect("read"),
            Keeping::NoBackup
        );
        // A pool's list left without the settings: no backup, whatever it
        // names.
        laid_out(directory.path(), None, &[("data", "ada /home/ada pool\n")]);
        assert_eq!(
            of("data/ada", directory.path()).expect("read"),
            Keeping::NoBackup
        );
        laid_out(
            directory.path(),
            Some("machine=files\nkeep=90\nevery=7\nhub=10.9.0.2\n"),
            &[("data", "# taken\nsrv /srv pool\nada /home/ada pool\n")],
        );
        assert_eq!(
            of("data/ada", directory.path()).expect("read"),
            Keeping::Taken { every: 7 }
        );
        for untaken in [
            "data/bob",
            "data",
            "other/ada",
            "data/ada/below",
            "../ada",
            "/ada",
        ] {
            assert_eq!(
                of(untaken, directory.path()).expect(untaken),
                Keeping::Untaken,
                "{untaken}"
            );
        }
    }

    /// Verifies: REQ-BACKUP-193. Technique: partition. Oracle:
    /// specification -- a list that names the dataset where the settings
    /// say no interval, and a file that is there and cannot be read, are
    /// refused, never taken for none.
    #[test]
    fn a_keeping_that_cannot_be_read_is_refused() {
        let directory = tempfile::tempdir().expect("scratch");
        laid_out(
            directory.path(),
            Some("machine=files\nkeep=90\n"),
            &[("data", "ada /home/ada pool\n")],
        );
        assert!(matches!(
            of("data/ada", directory.path()),
            Err(Unread::NoInterval { path }) if path == directory.path().join("settings")
        ));
        fs::remove_file(directory.path().join("datasets/data")).expect("removed");
        fs::create_dir(directory.path().join("datasets/data")).expect("a folder");
        assert!(matches!(
            of("data/ada", directory.path()),
            Err(Unread::File { path, .. }) if path == directory.path().join("datasets/data")
        ));
        let unread = Unread::NoInterval {
            path: directory.path().join("settings"),
        };
        assert_eq!(
            unread.to_string(),
            format!(
                "{} names no interval of whole days (`every=`)",
                directory.path().join("settings").display()
            )
        );
    }

    /// Verifies: REQ-BACKUP-193. Technique: boundary. Oracle:
    /// specification -- `sh` keeps a name's last value; the module writes
    /// the days as a whole number from one.
    #[test]
    fn the_interval_is_the_last_whole_number_of_days_from_one() {
        assert_eq!(every("every=1\n"), Some(1));
        assert_eq!(every("every=3\nevery=7\n"), Some(7));
        assert_eq!(every("machine=a\nevery=30"), Some(30));
        for none in [
            "",
            "every=\n",
            "every=0\n",
            "every=-1\n",
            "every=+1\n",
            "every= 1\n",
            "every=1d\n",
            "everyday=1\n",
            " every=1\n",
            "every=99999999999999999999999\n",
            "every=1\nevery=x\n",
        ] {
            assert_eq!(every(none), None, "{none:?}");
        }
    }

    /// Verifies: REQ-BACKUP-193. Technique: partition. Oracle:
    /// specification -- the snapshot program's `while read -r dataset _ _`,
    /// its comments and blank lines skipped.
    #[test]
    fn a_list_names_a_dataset_by_the_first_word_of_a_line() {
        let list = "# srv\n\nsrv /srv pool\natomos-journal /var/log/journal early\n";
        assert!(lists(list, "srv"));
        assert!(lists(list, "atomos-journal"));
        assert!(!lists(list, "# srv"));
        assert!(!lists(list, "/srv"));
        assert!(!lists(list, ""));
        assert!(!lists(list, "pool"));
        // The shell's blanks: tabs as spaces, and blanks before the first
        // word dropped; a line break the only end of a line, and a last
        // line without one not read.
        assert!(lists("ada\t/home/ada pool\n", "ada"));
        assert!(lists(" \t ada  /home/ada\tpool\n", "ada"));
        assert!(!lists("  # ada\n", "# ada"));
        assert!(!lists("  #ada /home/ada pool\n", "#ada"));
        assert!(!lists("ada\r\n", "ada"));
        assert!(!lists("srv /srv pool\nada /home/ada pool", "ada"));
    }

    /// The files below the directory are those the backup module writes.
    #[test]
    fn the_files_lie_below_the_directory() {
        for path in [SETTINGS, DATASETS] {
            assert_eq!(
                Path::new(path).parent(),
                Some(Path::new(DIRECTORY)),
                "{path}"
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-BACKUP-193. Technique: property. Oracle:
        /// round trip -- an interval written as the module writes it, among
        /// any other settings, is read back.
        #[test]
        fn an_interval_written_is_read_back(
            days in 1_u64..=u64::from(u32::MAX),
            before in "[a-z]{1,8}=[a-z0-9.]{0,12}",
        ) {
            let settings = format!("{before}\nevery={days}\nkeep=90\n");
            prop_assert_eq!(every(&settings), Some(days));
        }
    }
}
