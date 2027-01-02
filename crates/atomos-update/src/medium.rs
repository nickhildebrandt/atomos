// SPDX-License-Identifier: Apache-2.0

//! The installer stick as the writer's source (Q-471, decision 0098): the
//! files a push hands over, answered from where `atomos installer write`
//! laid them for a machine -- the manifest an administrator signed for the
//! version the stick carries, and its approval where the project's
//! velocity brake asked one, in the machine's directory on the stick's ESP
//! ([`atomos_image::installer::directory`]); the version's UKI there
//! beside them; its system and its verity partition on the stick's
//! partitions of the machine. The source changes, not the mechanism: the
//! writer asks it as it asks a push ([`crate::source`]) and believes
//! nothing it hands over -- the manifest held to the installed image's
//! administrators before a line of it is read, every part to the manifest
//! ([`crate::written`]).
//!
//! The stick's partitions are as large as what they hold to the mebibyte;
//! where the system and its verity partition end, the UKI's signed command
//! line says ([`atomos_image::verity::of_command_line`]), so that a part is handed to
//! its end and no further, as a file is.

use std::io::{Read, Seek as _};
use std::path::{Path, PathBuf};

use crate::manifest::Part;
use crate::source::{Request, Source};

atomos_error::error! {
    /// Why the stick's version is not one the writer can be handed.
    #[derive(Debug)]
    pub enum Error {
        /// Its directory, or its UKI, does not read.
        #[error("reading {}", path.display())]
        Read {
            /// What.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// Its directory holds no UKI of a version, or more than one.
        #[error(
            "{} holds {count} UKIs of a version, where the stick carries one for each machine: write \
             the stick again with `atomos installer write`",
            directory.display()
        )]
        Uki {
            /// The machine's directory on the stick's ESP.
            directory: PathBuf,
            /// How many it holds.
            count: usize,
        },
        /// Its UKI says no version, or names no system as a build of atomos
        /// does.
        #[error(
            "{}, the stick's UKI, {why}: write the stick again with `atomos installer write`",
            uki.display()
        )]
        Unsaid {
            /// Where it is.
            uki: PathBuf,
            /// What it says instead.
            why: &'static str,
        },
    }
}

/// The version the installer stick carries for one machine, as the writer
/// asks for its files ([`Source`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Medium {
    /// The machine's directory on the stick's ESP: the manifest, and an
    /// approval.
    directory: PathBuf,
    /// The version.
    version: String,
    /// Its UKI.
    uki: PathBuf,
    /// Its system and its verity partition, each where it is and how long
    /// it is.
    parts: [(PathBuf, u64); 2],
}

impl Medium {
    /// The version the stick's ESP mounted at `esp` carries for `machine`,
    /// its system and its verity partition on the stick's partitions
    /// `system` and `verity`: its version and where they end as its UKI's
    /// signed `.osrel` and command line say -- read, not believed: the
    /// writer holds each to the manifest.
    ///
    /// # Errors
    ///
    /// [`Error::Read`], [`Error::Uki`] and [`Error::Unsaid`].
    pub fn of(esp: &Path, machine: &str, (system, verity): (&Path, &Path)) -> Result<Self, Error> {
        let directory = esp.join(atomos_image::installer::directory(machine));
        let listed = std::fs::read_dir(&directory).map_err(|source| Error::Read {
            path: directory.clone(),
            source,
        })?;
        let ukis: Vec<PathBuf> = listed
            .filter_map(Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .and_then(|name| {
                        name.to_ascii_lowercase()
                            .strip_suffix(".efi")
                            .map(str::to_owned)
                    })
                    .is_some_and(|stem| atomos_image::disk::version_of(&stem).is_some())
            })
            .map(|entry| entry.path())
            .collect();
        let [uki] = ukis.as_slice() else {
            return Err(Error::Uki {
                directory,
                count: ukis.len(),
            });
        };
        let image = std::fs::read(uki).map_err(|source| Error::Read {
            path: uki.clone(),
            source,
        })?;
        let unsaid = |why| Error::Unsaid {
            uki: uki.clone(),
            why,
        };
        let version = crate::release::Stated::of_uki(&image)
            .and_then(|stated| stated.version)
            .ok_or_else(|| unsaid("says no version in its signed os-release"))?;
        let verity_of = atomos_image::uki::carried(&image, atomos_image::uki::Section::Cmdline)
            .ok()
            .map(String::from_utf8_lossy)
            .and_then(|cmdline| atomos_image::verity::of_command_line(&cmdline))
            .ok_or_else(|| unsaid("names no system on its signed command line"))?;
        let block = atomos_image::verity::BLOCK as u64;
        Ok(Self {
            directory,
            version,
            uki: uki.clone(),
            parts: [
                (system.to_path_buf(), verity_of.data_blocks * block),
                (verity.to_path_buf(), verity_of.bytes()),
            ],
        })
    }

    /// The version it carries.
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }

    /// The file or partition a request names, and where it ends: none for
    /// a file, which ends where it ends.
    fn place(&self, request: &Request) -> Result<(PathBuf, Option<u64>, u64), std::io::Error> {
        Ok(match request {
            Request::Manifest | Request::Approval { .. } => {
                (self.directory.join(request.file()), None, 0)
            }
            Request::Quorum => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "the stick carries no word on a cluster's quorum: a machine started from its \
                     stick has left its cluster, and starts again when atomos Setup is done",
                ));
            }
            Request::Part {
                version,
                part,
                from,
            } => {
                if *version != self.version {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::NotFound,
                        format!(
                            "the stick carries {}, and no part of {version}",
                            self.version
                        ),
                    ));
                }
                match part {
                    Part::Uki => (self.uki.clone(), None, *from),
                    Part::System => (self.parts[0].0.clone(), Some(self.parts[0].1), *from),
                    Part::Verity => (self.parts[1].0.clone(), Some(self.parts[1].1), *from),
                }
            }
        })
    }
}

impl Source for Medium {
    fn open(&self, request: &Request) -> Result<Box<dyn Read>, std::io::Error> {
        let (path, ends, from) = self.place(request)?;
        let mut file = std::fs::File::open(&path)?;
        let length = match ends {
            Some(length) => length,
            None => file.metadata()?.len(),
        };
        if from > length {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("asked from byte {from}, past its end at {length}"),
            ));
        }
        file.seek(std::io::SeekFrom::Start(from))?;
        Ok(Box::new(file.take(length - from)))
    }
}
