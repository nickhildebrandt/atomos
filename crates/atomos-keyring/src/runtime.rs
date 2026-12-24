// SPDX-License-Identifier: Apache-2.0

//! The machine's runtime vault, where the keyring keeps what the machine makes
//! itself (Q-128, decision 0033): a file on the first pool, in a subvolume of
//! its own -- or, where that pool is not there, in memory for this boot
//! alone, which the keyring says.
//!
//! Beside it, for each entry it holds, an empty file in a directory of
//! marks: what a unit's condition asks before it makes something the vault
//! keeps -- so that the machine's SSH host key is made once, and never again
//! while the vault holds it.

use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use atomos_secret::SecretBox;
use atomos_vault::{Runtime, RuntimeKey, Vault};

/// The runtime vault's file, in its directory on the pool.
pub const FILE: &str = "vault";

/// Where an empty file says the runtime vault holds an entry: what a unit's
/// condition asks before it makes something the vault keeps.
pub const MARKS: &str = "/run/atomos-keyring/kept";

/// Where the runtime vault lives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// In this file, which a first boot makes.
    File(PathBuf),
    /// In memory, for this boot alone.
    Memory,
}

impl Place {
    /// What a failure says it is: its file, or `memory`.
    fn shown(&self) -> PathBuf {
        match self {
            Self::File(path) => path.clone(),
            Self::Memory => PathBuf::from("memory"),
        }
    }
}

/// Why the runtime vault was not opened.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    /// Its file could not be read or written.
    #[error("the runtime vault at {}", path.display())]
    File {
        /// The file.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// It did not open, or could not be made.
    #[error("the runtime vault at {}", path.display())]
    Vault {
        /// The file.
        path: PathBuf,
        /// What the vault said.
        #[source]
        source: atomos_vault::Error,
    },
    /// A name is in both halves, which one of them must give up.
    #[error(
        "{names} {verb} both in the vault this image was built with and in this machine's \
         runtime vault, and a name is in one half or the other (Q-128): take it out of the \
         vault the configuration is built with",
        names = names.join(", "),
        verb = if names.len() == 1 { "is" } else { "are" },
    )]
    BothHalves {
        /// The names.
        names: Vec<String>,
    },
}

/// The runtime vault, open, and where it is written.
pub struct Kept {
    runtime: Runtime,
    place: Place,
    /// Where an empty file says each entry is held, if anywhere.
    marks: Option<PathBuf>,
}

impl std::fmt::Debug for Kept {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Kept")
            .field("place", &self.place)
            .field("runtime", &self.runtime)
            .finish_non_exhaustive()
    }
}

impl Kept {
    /// Opens the runtime vault at `place` with `key` -- or makes it there, on
    /// a first boot -- and refuses it where a name in it is one `vault` holds.
    /// Marks each entry it holds in `marks`.
    ///
    /// # Errors
    ///
    /// [`Failure`]: a file that cannot be read or written, a runtime vault
    /// another vault made or that was changed, a name in both halves.
    pub fn open(
        place: Place,
        key: RuntimeKey,
        vault: &Vault,
        marks: Option<PathBuf>,
    ) -> Result<Self, Failure> {
        // What was written before: nothing in memory, nor on a first boot.
        let written = match &place {
            Place::Memory => None,
            Place::File(path) => match std::fs::read_to_string(path) {
                Ok(written) => Some(written),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(source) => {
                    return Err(Failure::File {
                        path: path.clone(),
                        source,
                    });
                }
            },
        };
        let runtime = if let Some(written) = written {
            Runtime::open(&written, key).map_err(|source| Failure::Vault {
                path: place.shown(),
                source,
            })?
        } else {
            let runtime = Runtime::create(key).map_err(|source| Failure::Vault {
                path: place.shown(),
                source,
            })?;
            if let Place::File(path) = &place {
                write(path, &runtime)?;
            }
            runtime
        };
        let both: Vec<String> = runtime
            .names()
            .filter(|name| vault.holds(name))
            .map(str::to_owned)
            .collect();
        if !both.is_empty() {
            return Err(Failure::BothHalves { names: both });
        }
        let kept = Self {
            runtime,
            place,
            marks,
        };
        for name in kept.runtime.names() {
            kept.mark(name)?;
        }
        Ok(kept)
    }

    /// Where it lives.
    #[must_use]
    pub fn place(&self) -> &Place {
        &self.place
    }

    /// How many entries it holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.runtime.names().count()
    }

    /// Whether it holds none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether it holds an entry by that name.
    #[must_use]
    pub fn holds(&self, name: &str) -> bool {
        self.runtime.holds(name)
    }

    /// One entry.
    ///
    /// # Errors
    ///
    /// As [`Runtime::get`].
    pub fn get(&self, name: &str) -> Result<SecretBox<Vec<u8>>, atomos_vault::Error> {
        self.runtime.get(name)
    }

    /// Keeps `secret` as `name`, written to the pool before this answers.
    ///
    /// # Errors
    ///
    /// What putting it in or writing the file said; the entry is not held
    /// then, in memory either.
    pub fn keep(&mut self, name: &str, secret: &SecretBox<Vec<u8>>) -> Result<(), Failure> {
        let place = |source| Failure::Vault {
            path: self.place.shown(),
            source,
        };
        self.runtime.put(name, secret).map_err(place)?;
        if let Place::File(path) = &self.place
            && let Err(failure) = write(path, &self.runtime)
        {
            self.runtime.remove(name);
            return Err(failure);
        }
        self.mark(name)
    }

    /// Marks `name` as held.
    fn mark(&self, name: &str) -> Result<(), Failure> {
        let Some(marks) = &self.marks else {
            return Ok(());
        };
        let path = marks.join(name);
        std::fs::create_dir_all(marks)
            .and_then(|()| std::fs::write(&path, b""))
            .map_err(|source| Failure::File { path, source })
    }
}

/// Writes `runtime` to `path` so that the file is whole or the old one: to a
/// file beside it, onto the disk, then over it, and the directory onto the
/// disk too. Root's alone.
fn write(path: &Path, runtime: &Runtime) -> Result<(), Failure> {
    let written = runtime.written().map_err(|source| Failure::Vault {
        path: path.to_owned(),
        source,
    })?;
    let fresh = path.with_extension("new");
    let failed = |source| Failure::File {
        path: path.to_owned(),
        source,
    };
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&fresh)
        .map_err(failed)?;
    file.write_all(written.as_bytes()).map_err(failed)?;
    file.sync_all().map_err(failed)?;
    std::fs::rename(&fresh, path).map_err(failed)?;
    let directory = path.parent().unwrap_or(Path::new("."));
    std::fs::File::open(directory)
        .and_then(|directory| directory.sync_all())
        .map_err(failed)
}
