// SPDX-License-Identifier: Apache-2.0

//! The keys people confirmed for scanners (decision 0224, SC-14): one line
//! a scanner, its id and the fingerprint of its key, kept in the service's
//! state directory, `/var/lib/atomos-scand/keys` (`StateDirectory=`), which
//! the service alone writes.
//!
//! The file is written whole and put in place by a rename, so that a
//! crash leaves the old file or the new, never half of one; it is read at
//! each scan, so that what one connection confirmed the next takes. A file
//! that does not read is refused whole -- a key the service cannot be sure
//! of is no key -- and the journal says so; until it is written again, no
//! scanner is confirmed.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::str::FromStr as _;
use std::sync::{Mutex, PoisonError};

use atomos_cryptography::tls::Fingerprint;

/// The most scanners the file keeps a key for: more than any office has.
pub const MOST_KEYS: usize = 1024;

/// The keys confirmed, by the scanner's id.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Keys(BTreeMap<String, Fingerprint>);

/// A file of keys that does not read: the line, counted from one, and what
/// is wrong with it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("line {line} of the scanners' keys: {why}")]
pub struct Malformed {
    /// The line.
    pub line: usize,
    /// What is wrong with it.
    pub why: &'static str,
}

/// The keys `input` holds, as [`Keys::text`] writes them.
///
/// # Errors
///
/// [`Malformed`] at the first line that is not an id and a fingerprint, an
/// id named twice, or a key past [`MOST_KEYS`].
pub fn read(input: &str) -> Result<Keys, Malformed> {
    let mut keys = BTreeMap::new();
    for (index, line) in input.lines().enumerate() {
        let refused = |why| Malformed {
            line: index + 1,
            why,
        };
        let (id, fingerprint) = line
            .split_once(' ')
            .ok_or_else(|| refused("not an id and a fingerprint"))?;
        if !crate::found::is_id(id) {
            return Err(refused("no scanner's id"));
        }
        let fingerprint =
            Fingerprint::from_str(fingerprint).map_err(|_| refused("no key's fingerprint"))?;
        if keys.insert(id.to_owned(), fingerprint).is_some() {
            return Err(refused("a scanner named twice"));
        }
        if keys.len() > MOST_KEYS {
            return Err(refused("more scanners than the file keeps"));
        }
    }
    Ok(Keys(keys))
}

impl Keys {
    /// The key confirmed for the scanner `id`.
    #[must_use]
    pub fn of(&self, id: &str) -> Option<Fingerprint> {
        self.0.get(id).copied()
    }

    /// `fingerprint` confirmed for the scanner `id`, in place of any key
    /// before it.
    ///
    /// # Errors
    ///
    /// [`Malformed`] where that would keep more than [`MOST_KEYS`].
    pub fn confirm(&mut self, id: &str, fingerprint: Fingerprint) -> Result<(), Malformed> {
        if !self.0.contains_key(id) && self.0.len() >= MOST_KEYS {
            return Err(Malformed {
                line: MOST_KEYS + 1,
                why: "more scanners than the file keeps",
            });
        }
        self.0.insert(id.to_owned(), fingerprint);
        Ok(())
    }

    /// The file's text: a line a scanner, in the order of their ids.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = String::new();
        for (id, fingerprint) in &self.0 {
            let _ = writeln!(text, "{id} {fingerprint}");
        }
        text
    }
}

/// Where the keys are kept, and the one writer of them: confirmations
/// one after another, so that none undoes another's.
#[derive(Debug)]
pub struct Store {
    /// The file.
    file: PathBuf,
    /// Held while the file is read, changed and written back.
    writing: Mutex<()>,
}

/// Why the keys could not be read or kept.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The file could not be read or written.
    #[error("the scanners' keys at {path}", path = file.display())]
    File {
        /// The file.
        file: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// The file does not read.
    #[error("the scanners' keys at {path} do not read", path = file.display())]
    Malformed {
        /// The file.
        file: PathBuf,
        /// Where and why.
        #[source]
        source: Malformed,
    },
}

/// Where the service keeps the keys on a machine.
pub const FILE: &str = "/var/lib/atomos-scand/keys";

impl Store {
    /// The keys kept in `file`.
    #[must_use]
    pub fn at(file: &Path) -> Self {
        Self {
            file: file.to_owned(),
            writing: Mutex::new(()),
        }
    }

    /// The keys kept: none where the file is not there yet.
    ///
    /// # Errors
    ///
    /// [`Error`] where it cannot be read, or does not read.
    pub fn keys(&self) -> Result<Keys, Error> {
        let text = match std::fs::read_to_string(&self.file) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(source) => {
                return Err(Error::File {
                    file: self.file.clone(),
                    source,
                });
            }
        };
        read(&text).map_err(|source| Error::Malformed {
            file: self.file.clone(),
            source,
        })
    }

    /// `fingerprint` confirmed for the scanner `id` and kept: the file
    /// written whole beside itself, synced, renamed into place, and the
    /// rename synced in its directory. A file left beside by a write that
    /// failed is written over by the next.
    ///
    /// # Errors
    ///
    /// [`Error`] where the keys cannot be read, or the file not written.
    pub fn confirm(&self, id: &str, fingerprint: Fingerprint) -> Result<(), Error> {
        let _writing = self.writing.lock().unwrap_or_else(PoisonError::into_inner);
        let mut keys = self.keys()?;
        keys.confirm(id, fingerprint)
            .map_err(|source| Error::Malformed {
                file: self.file.clone(),
                source,
            })?;
        let failed = |source| Error::File {
            file: self.file.clone(),
            source,
        };
        let mut beside = self.file.clone().into_os_string();
        beside.push(".new");
        let beside = PathBuf::from(beside);
        let mut written = std::fs::File::create(&beside).map_err(failed)?;
        written.write_all(keys.text().as_bytes()).map_err(failed)?;
        written.sync_all().map_err(failed)?;
        std::fs::rename(&beside, &self.file).map_err(failed)?;
        // A file named without a directory is in the working one.
        let directory = self
            .file
            .parent()
            .filter(|directory| !directory.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        std::fs::File::open(directory)
            .and_then(|directory| directory.sync_all())
            .map_err(failed)
    }
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::tls::Fingerprint;
    use proptest::prelude::{any, proptest};

    use super::{Error, Keys, MOST_KEYS, Malformed, Store, read};

    const ID: &str = "uuid:00000000-0000-1000-8000-001912000000";

    #[test]
    fn keys_confirmed_are_written_and_read_back() {
        let mut keys = Keys::default();
        let first = Fingerprint::of(b"first");
        keys.confirm(ID, first).expect("kept");
        keys.confirm("name:00", Fingerprint::of(b"second"))
            .expect("kept");
        assert_eq!(read(&keys.text()), Ok(keys.clone()));
        assert_eq!(keys.of(ID), Some(first));
        assert_eq!(keys.of("name:ff"), None);
        let replaced = Fingerprint::of(b"again");
        keys.confirm(ID, replaced).expect("replaced");
        assert_eq!(keys.of(ID), Some(replaced));
    }

    #[test]
    fn a_file_that_does_not_read_is_refused_at_its_line() {
        let good = format!("{ID} {}", Fingerprint::of(b"key"));
        for (text, line, why) in [
            (format!("{good}\nnothing"), 2, "not an id and a fingerprint"),
            (
                format!("a/b {}", Fingerprint::of(b"key")),
                1,
                "no scanner's id",
            ),
            (format!("{ID} SHA256:short"), 1, "no key's fingerprint"),
            (format!("{good}\n{good}"), 2, "a scanner named twice"),
        ] {
            assert_eq!(read(&text), Err(Malformed { line, why }), "{text}");
        }
    }

    #[test]
    fn no_more_keys_are_kept_than_the_bound() {
        let mut keys = Keys::default();
        for index in 0..MOST_KEYS {
            keys.confirm(&format!("name:{index}"), Fingerprint::of(b"key"))
                .expect("within the bound");
        }
        // A key replaced is no new one.
        keys.confirm("name:0", Fingerprint::of(b"other"))
            .expect("replaced");
        assert_eq!(
            keys.confirm("name:x", Fingerprint::of(b"key")),
            Err(Malformed {
                line: MOST_KEYS + 1,
                why: "more scanners than the file keeps"
            })
        );
        let text = format!("{}name:x {}\n", keys.text(), Fingerprint::of(b"key"));
        assert_eq!(
            read(&text),
            Err(Malformed {
                line: MOST_KEYS + 1,
                why: "more scanners than the file keeps"
            })
        );
    }

    #[test]
    fn the_store_keeps_what_is_confirmed_across_reads() {
        let directory = tempfile::TempDir::new().expect("a directory");
        let store = Store::at(&directory.path().join("keys"));
        assert_eq!(store.keys().expect("none yet"), Keys::default());
        let fingerprint = Fingerprint::of(b"key");
        store.confirm(ID, fingerprint).expect("kept");
        assert_eq!(store.keys().expect("read").of(ID), Some(fingerprint));
        assert!(!directory.path().join("keys.new").exists());
    }

    #[test]
    fn a_store_that_cannot_be_read_or_written_says_where() {
        let directory = tempfile::TempDir::new().expect("a directory");
        // A directory where the file is: it cannot be read as one.
        let store = Store::at(directory.path());
        assert!(matches!(store.keys(), Err(Error::File { .. })));
        // A file that does not read is refused, and not overwritten.
        let file = directory.path().join("keys");
        std::fs::write(&file, "nonsense\n").expect("written");
        let store = Store::at(&file);
        assert!(matches!(store.keys(), Err(Error::Malformed { .. })));
        assert!(matches!(
            store.confirm(ID, Fingerprint::of(b"key")),
            Err(Error::Malformed { .. })
        ));
        assert_eq!(std::fs::read_to_string(&file).expect("kept"), "nonsense\n");
        // A directory that is not there cannot be written in.
        let nowhere = Store::at(&directory.path().join("gone").join("keys"));
        let error = nowhere
            .confirm(ID, Fingerprint::of(b"key"))
            .expect_err("nowhere to write");
        assert!(matches!(error, Error::File { .. }));
        assert!(
            atomos_error::said(&error).contains("the scanners' keys at"),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn a_full_store_refuses_another_scanner() {
        let directory = tempfile::TempDir::new().expect("a directory");
        let file = directory.path().join("keys");
        let mut keys = Keys::default();
        for index in 0..MOST_KEYS {
            keys.confirm(&format!("name:{index}"), Fingerprint::of(b"key"))
                .expect("within the bound");
        }
        std::fs::write(&file, keys.text()).expect("written");
        assert!(matches!(
            Store::at(&file).confirm(ID, Fingerprint::of(b"key")),
            Err(Error::Malformed { .. })
        ));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_text_is_read_or_refused_and_what_reads_is_written_back(input in any::<String>()) {
            if let Ok(keys) = read(&input) {
                proptest::prop_assert_eq!(read(&keys.text()), Ok(keys));
            }
        }
    }
}
