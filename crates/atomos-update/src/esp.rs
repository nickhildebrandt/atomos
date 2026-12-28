// SPDX-License-Identifier: Apache-2.0

//! The UKI on the ESP the machine started from, mounted at `/efi`: written
//! under a name nothing starts, put in place under its version's name in
//! `EFI/atomos/` beside the version's two boot entries -- atomos Setup's,
//! which counts nothing, and the system's last, with its boots to count
//! (`atomos_image::entries`, roadmap M8.32) -- and the UKIs and entries of
//! versions no slot holds any more taken away (decision 0067). A version's
//! tries are counted in its system entry's name, which systemd-boot,
//! `systemd-bless-boot` and the ranking rename; a UKI's name never changes
//! once in place.
//!
//! Through the mount, and not beneath it as `atomos install --beside` writes
//! a shared ESP (`atomos_init::esp::shared`): here the kernel's FAT driver has
//! the filesystem mounted and keeps its table and directories in its own
//! cache, which would write what it holds over anything written to the
//! partition behind it -- what `--beside` refuses a mounted ESP for. So the
//! order is the same and the writer is the kernel's: the file written whole
//! and synced first, under a name no entry starts, read back past the
//! kernel's cache, then renamed and the directory synced; then the entries,
//! each written whole and synced, the system's last.
//!
//! A rename on FAT is not one step: the driver writes the new name's
//! entries -- a long name takes several -- and then marks the old ones
//! deleted, so a power cut between the two leaves both names, each pointing
//! at the same clusters. The file is whole under either, as it was synced
//! before; but taking one name away would free clusters the other still
//! names. So neither name of such a pair is ever taken away, and its
//! version never staged again -- its UKI is there.
//! A staged file is taken away only where no UKI of its version is beside
//! it; a version with both is left and said ([`Error::Doubled`]), and where
//! its slot is to be written over, its UKI is renamed aside -- a rename
//! frees nothing -- so that it starts nothing ([`DOUBLED`]). The two are
//! made one at the next start, by `atomos-init`, before the ESP is mounted.

use std::io::Read;
use std::path::{Path, PathBuf};

use atomos_image::disk;
use atomos_image::entries::{self, Kind, Version};
use atomos_init::esp::boot_count::{self, Count};
use atomos_init::esp::trial::{self, Trial};
use atomos_syscall_process::replacement::{Existing, Name, moved};

use crate::manifest::Held;
use crate::prefix::{self, Begun, Prefix};
use crate::settled::{Settling, read_back};

/// Where the versions the writer does not try again are kept on the ESP: one
/// a line, each one whose bytes were not the manifest's.
pub const REFUSED: &str = "EFI/atomos/update-refused";

/// The directory [`REFUSED`] is in, and the brake's ledger
/// ([`crate::ledger`]).
pub(crate) const REFUSED_IN: &str = "EFI/atomos";

/// How many of them are kept: the newest.
const REFUSED_KEPT: usize = 16;

/// Where the beginning of a system a push cut short is noted on the ESP
/// ([`crate::prefix`]): which slot holds it, the system it begins, and what
/// of it is written.
pub const PREFIX: &str = "EFI/atomos/update-prefix";

/// What a version's UKI is renamed to, after its version, where it shares
/// its clusters with its staged copy and its slot is to be written over: a
/// name systemd-boot takes for no entry ([`Esp::tidied`]).
pub const DOUBLED: &str = ".doubled";

/// The count of the system entry at `path`, as its name carries it and
/// systemd-boot reads it ([`boot_count::read`]): nothing for a name that
/// counts none.
fn count_of(path: &Path) -> Option<Count> {
    let name = path.file_name()?.to_str()?;
    boot_count::read(name).ok()?.count()
}

/// What the ESP could not do.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The filesystem refused something.
    #[error("{what} {}", path.display())]
    Io {
        /// What was being done.
        what: &'static str,
        /// To what.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// Not the room the UKI takes.
    #[error(
        "the ESP has {free} bytes free, and the UKI takes {bytes} and a mebibyte beside it: \
         nothing is written"
    )]
    Room {
        /// What is free.
        free: u64,
        /// What the UKI takes.
        bytes: u64,
    },
    /// The bytes handed over are not the ones the manifest names.
    #[error(transparent)]
    Unheld(#[from] Unheld),
    /// The source did not hand the UKI over whole: the way to it failed.
    #[error("the UKI was not handed over whole")]
    Asked(#[source] std::io::Error),
    /// A version's UKI and its staged copy both on the ESP.
    #[error(
        "the UKI of {version} is on the ESP under its name and under its staged one, {} -- a \
         rename cut short -- and the two may share their clusters: neither is taken away, as that \
         would give back clusters the other still names; where its slot is written over, its UKI \
         is renamed aside so that it starts nothing, and the machine's next start makes the two \
         one before the ESP is mounted",
        staged.display()
    )]
    Doubled {
        /// The version.
        version: String,
        /// The staged file.
        staged: PathBuf,
    },
    /// A version's system entry under two names -- one counting boots and
    /// one not, or two counts -- a rename cut short.
    #[error(
        "the system entry of {version} is on the ESP as {} and as {} -- a rename cut short -- \
         and the two may share their clusters: neither is renamed or taken away, and the \
         machine's next start makes the two one before the ESP is mounted",
        one.display(),
        other.display()
    )]
    Twice {
        /// The version.
        version: String,
        /// One of its names.
        one: PathBuf,
        /// The other.
        other: PathBuf,
    },
    /// A staged UKI's alias on the ESP ([`Esp::aliased`]).
    #[error(
        "{} is a staged UKI or a version's under the alias a power cut leaves, and whose \
         clusters it shares, or which version it is, is not known through the kernel's driver: \
         nothing is taken away or written until a start repairs the ESP before it is mounted -- \
         the last one could not, as its journal says",
        path.display()
    )]
    Aliased {
        /// It.
        path: PathBuf,
    },
    /// The file the boot loader counts this boot's try in is no version's
    /// entry under a count ([`Esp::trial`]).
    #[error(transparent)]
    Trial(#[from] trial::Error),
    /// A version that is no moment, which names no entry.
    #[error(transparent)]
    Unversioned(#[from] entries::Unversioned),
}

/// What tells systemd-boot to start an entry by its name rather than the
/// newest version by itself ([`Esp::pinned`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    /// Where it is said.
    pub by: String,
    /// The entry, or the pattern of entries, it names.
    pub entry: String,
}

/// Whether `pattern`, as systemd-boot matches an entry's ID to it
/// ([`entries::matched`]), names every version's system entry, the newest
/// among them -- counted, its ID as its name has it, or not, its ID folded
/// to lower case: one that leaves the choice to the versions' order, as
/// atomos's own default ([`entries::DEFAULT`]) does.
fn every_version_s(pattern: &str) -> bool {
    ["atomos_20000101T0000Z.conf", "atomos_99991231T2359Z.conf"]
        .iter()
        .all(|id| {
            entries::matched(pattern, id) && entries::matched(pattern, &id.to_ascii_lowercase())
        })
}

/// Bytes that are not those a manifest holds them to.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Unheld {
    /// More than it says.
    #[error(
        "the {part} came as {came} bytes or more, and the manifest says {bytes}: nothing is \
         written"
    )]
    Size {
        /// Which part.
        part: &'static str,
        /// How many came, at least.
        came: u64,
        /// How many the manifest says.
        bytes: u64,
    },
    /// Another hash.
    #[error(
        "the {part}'s SHA-256 is {came}, and the manifest says {said}: it changed after it was \
         signed, and nothing is written"
    )]
    Hash {
        /// Which part.
        part: &'static str,
        /// The hash of what came.
        came: String,
        /// The hash the manifest says.
        said: String,
    },
}

/// How far into a piece of [`prefix::PIECE`] byte `at` of a part is.
fn offset_in_a_piece(at: u64) -> usize {
    // The remainder is below a piece, which a usize holds.
    usize::try_from(at % prefix::PIECE as u64).unwrap_or(0)
}

/// `reader`'s bytes, written with `write` a piece at a time at the offset
/// each starts at, after what `begun` says is in place already, held to
/// `held` as they come: never more than it says, and at the end exactly its
/// bytes and its SHA-256, those in place before among them. `begun` counts
/// and hashes each piece once it is written: what it says when this ends,
/// however it ends, is what is written.
///
/// # Errors
///
/// [`Unheld`] for bytes that are not the manifest's -- more than it says, or
/// as many with another hash -- what `write` said, and what `reader` said,
/// as `failed` makes it an error: a stream cut short, and one that ended
/// whole with fewer bytes than the manifest says, which is the server's
/// copy not yet all there, as [`std::io::ErrorKind::UnexpectedEof`].
pub fn streamed<E>(
    (part, held): (&'static str, Held),
    begun: &mut Begun,
    reader: &mut dyn Read,
    mut write: impl FnMut(&[u8], u64) -> Result<(), E>,
    failed: impl Fn(std::io::Error) -> E,
) -> Result<(), E>
where
    E: From<Unheld>,
{
    let mut buffer = vec![0u8; prefix::PIECE];
    loop {
        // A whole piece, or what came before the end or a failure: written
        // in pieces that end where a mebibyte of the part does -- the first
        // after a beginning taken up shorter, to meet them -- so that a
        // device past the cache is written in whole blocks; and what came
        // before a failure written too, so that it is kept where a cut
        // keeps a beginning.
        let piece = prefix::PIECE - offset_in_a_piece(begun.bytes);
        let mut filled = 0;
        let mut failure = None;
        while filled < piece {
            match reader.read(&mut buffer[filled..piece]) {
                Ok(0) => break,
                Ok(read) => filled += read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => {
                    failure = Some(error);
                    break;
                }
            }
        }
        let came = begun.bytes + filled as u64;
        if came > held.bytes {
            return Err(Unheld::Size {
                part,
                came,
                bytes: held.bytes,
            }
            .into());
        }
        if filled > 0 {
            write(&buffer[..filled], begun.bytes)?;
            begun.hasher.update(&buffer[..filled]);
            begun.bytes = came;
        }
        if let Some(error) = failure {
            return Err(failed(error));
        }
        if filled < piece {
            break;
        }
    }
    if begun.bytes < held.bytes {
        // Fewer bytes than signed, handed over whole: a server whose copy is
        // not all there yet, and no fault of the version's.
        return Err(failed(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            format!(
                "the {part} came as {} bytes, and the manifest says {}",
                begun.bytes, held.bytes
            ),
        )));
    }
    hash_held(part, held, begun.hasher.clone().finish()).map_err(E::from)
}

/// Whether `digest` is the hash `held` says.
///
/// # Errors
///
/// [`Unheld::Hash`] where it is another.
pub fn hash_held(part: &'static str, held: Held, digest: [u8; 32]) -> Result<(), Unheld> {
    if digest != held.sha256 {
        return Err(Unheld::Hash {
            part,
            came: hex::encode(digest),
            said: hex::encode(held.sha256),
        });
    }
    Ok(())
}

/// What makes what the filesystem said of `path`, doing `what`, an
/// [`Error::Io`].
fn io(what: &'static str, path: &Path) -> impl Fn(std::io::Error) -> Error + use<> {
    let path = path.to_path_buf();
    move |source| Error::Io {
        what,
        path: path.clone(),
        source,
    }
}

/// `text` written whole as a new entry at `path`, and synced; never over a
/// file that is there.
fn entry_written(path: &Path, text: &str) -> Result<(), Error> {
    use std::io::Write as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .and_then(|mut file| {
            file.write_all(text.as_bytes())?;
            file.sync_all()
        })
        .map_err(io("writing the entry", path))
}

/// The ESP mounted at `at`.
#[derive(Debug, Clone)]
pub struct Esp {
    at: PathBuf,
}

impl Esp {
    /// The ESP mounted at `at`.
    #[must_use]
    pub fn at(at: &Path) -> Self {
        Self {
            at: at.to_path_buf(),
        }
    }

    /// The directory the UKIs lie in.
    fn images(&self) -> PathBuf {
        self.at.join(disk::BOOT_IMAGES)
    }

    /// The directory the entries lie in.
    fn entries(&self) -> PathBuf {
        self.at.join(entries::ENTRIES)
    }

    /// Where the UKI of `version` is written before it is put in place:
    /// `EFI/atomos/<version>.new`, which no entry starts.
    #[must_use]
    pub fn staged(&self, version: &str) -> PathBuf {
        self.images().join(format!("{version}.new"))
    }

    /// Where the UKI of `version` lies once in place.
    fn uki(&self, version: &str) -> PathBuf {
        self.at.join(disk::boot_image(version))
    }

    /// Whether there is the room for a UKI of `bytes` beside what is there
    /// once [`Self::tidied`] took away all but `kept`'s, and a mebibyte
    /// more: asked before anything is taken away, so that an update refused
    /// for the room leaves the ESP as it was.
    ///
    /// # Errors
    ///
    /// [`Error::Room`] where there is not, and [`Error::Io`] where the
    /// filesystem could not say.
    pub fn has_room(&self, bytes: u64, kept: [&str; 2]) -> Result<(), Error> {
        let statistics = atomos_syscall::fs::statvfs(&self.at)
            .map_err(std::io::Error::from)
            .map_err(io("asking for the room on", &self.at))?;
        let freed: u64 = self
            .taken_away_by_tidying(kept)
            .iter()
            .filter_map(|path| std::fs::metadata(path).ok())
            .map(|metadata| metadata.len())
            .sum();
        let free = statistics
            .f_bavail
            .saturating_mul(statistics.f_frsize)
            .saturating_add(freed);
        if free < bytes.saturating_add(1 << 20) {
            return Err(Error::Room { free, bytes });
        }
        Ok(())
    }

    /// The UKIs and entries [`Self::tidied`] takes away, keeping `kept`'s:
    /// every entry of a version not kept first, so that nothing starts a
    /// UKI taken away, then its UKI. A system entry under two names
    /// ([`Self::twice_named`]) keeps both, as a UKI and its staged copy do:
    /// its UKI taken away, it starts nothing.
    fn taken_away_by_tidying(&self, kept: [&str; 2]) -> Vec<PathBuf> {
        let staged = self.staged_files();
        let unpaired = |version: &str| !staged.iter().any(|(of, _)| of == version);
        let twice: Vec<PathBuf> = self
            .twice_named()
            .into_iter()
            .flat_map(|(_, names)| names)
            .collect();
        let mut gone: Vec<PathBuf> = self
            .entries_of_versions()
            .unwrap_or_default()
            .into_iter()
            .filter(|(version, path, _)| !kept.contains(&version.as_str()) && !twice.contains(path))
            .map(|(_, path, _)| path)
            .collect();
        gone.extend(
            self.images_of_versions()
                .unwrap_or_default()
                .into_iter()
                .filter(|(version, _)| !kept.contains(&version.as_str()) && unpaired(version))
                .map(|(_, path)| path),
        );
        // A UKI renamed aside whose staged copy is gone -- made one with it
        // at a start, or taken away -- has a name of its own, and goes.
        gone.extend(
            self.aside_files()
                .into_iter()
                .filter(|(version, _)| unpaired(version))
                .map(|(_, path)| path),
        );
        gone
    }

    /// Each version whose system entry is on it under more than one name --
    /// a rename cut short, whose names may share their clusters -- with
    /// those names.
    fn twice_named(&self) -> Vec<(String, Vec<PathBuf>)> {
        let mut found: Vec<(String, Vec<PathBuf>)> = Vec::new();
        for (version, path) in self.system_entries().unwrap_or_default() {
            match found.iter_mut().find(|(of, _)| *of == version) {
                Some((_, names)) => names.push(path),
                None => found.push((version, vec![path])),
            }
        }
        found.retain(|(_, names)| names.len() > 1);
        found
    }

    /// The UKIs renamed aside on it, by version.
    fn aside_files(&self) -> Vec<(String, PathBuf)> {
        let Ok(listed) = std::fs::read_dir(self.images()) else {
            return Vec::new();
        };
        let mut aside: Vec<(String, PathBuf)> = listed
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let name = entry.file_name().into_string().ok()?;
                Some((name.strip_suffix(DOUBLED)?.to_owned(), entry.path()))
            })
            .collect();
        aside.sort();
        aside
    }

    /// `EFI/atomos/` and `loader/entries/` synced: what was taken away from
    /// them, or put in them, is on the disk -- before the slot a UKI taken
    /// away started is written over, and before a version put in place is
    /// said to be. A directory that is not there holds nothing to sync.
    ///
    /// # Errors
    ///
    /// [`Error::Io`].
    pub fn settled(&self) -> Result<(), Error> {
        for directory in [self.images(), self.entries()] {
            match std::fs::File::open(&directory) {
                Ok(opened) => opened.sync_all().map_err(io("syncing", &directory))?,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(source) => return Err(io("syncing", &directory)(source)),
            }
        }
        Ok(())
    }

    /// Whether the system entry of `version` has boots counted on it: a
    /// version on trial, which systemd-boot started counted -- renaming the
    /// entry `+<left>-<done>` as it does -- and `systemd-bless-boot` has not
    /// marked good. While the version that runs is, nothing is written --
    /// the slot it would write is the one the machine falls back to. A count
    /// with no boot on it ([`Count::on_trial`]) -- `+1`, the one
    /// [`Self::ranked_below`] gives the version a new one falls back to, or
    /// `+3-0` -- no boot started so. atomos Setup's start counts none
    /// (roadmap M8.32).
    ///
    /// # Errors
    ///
    /// As [`Self::entries_of_versions`].
    pub fn on_trial(&self, version: &str) -> Result<bool, Error> {
        Ok(self
            .system_entries()?
            .iter()
            .any(|(of, path)| of == version && count_of(path).is_some_and(Count::on_trial)))
    }

    /// The system entry of `version` -- the version that runs, which a new
    /// version falls back to -- given its fallback boot to count,
    /// `atomos_<version>+1.conf` ([`Count::fallback`]), where it is marked
    /// good and so counts none, and the directory synced; nothing where it
    /// counts them already. Done once the new version is in place
    /// ([`Self::put_in_place`]). systemd-boot 257 starts the newest
    /// version's system entry with a try left by itself -- every entry
    /// says its version and atomos's sort key (`atomos_image::entries`) --
    /// so the ranking orders nothing there; what it does is give the
    /// version that runs the one try of its fallback boot, which counts it,
    /// and `systemd-bless-boot` marks it good again once it completes.
    /// Among entries that count, one with no tries left is started last:
    /// the new version three times, then this one.
    ///
    /// Last, as a rename on FAT is two writes the disk may keep in either
    /// order: cut by a power cut between them, the new version is in place
    /// and whole, and the machine starts one or the other -- the running
    /// one, where the rename did not happen, which the next pass ranks
    /// below ([`crate::written::Newest::Unranked`]).
    ///
    /// # Errors
    ///
    /// [`Error::Twice`] where the version's system entry is here under a
    /// name that counts and one that does not -- a rename cut short, which
    /// a start repairs -- and [`Error::Io`]: the directory unread, the
    /// rename or the sync refused.
    pub fn ranked_below(&self, version: &str) -> Result<(), Error> {
        let (uncounted, counted) = self.names_of(version)?;
        let Some(uncounted) = uncounted else {
            return Ok(());
        };
        if let Some(counted) = counted {
            return Err(Error::Twice {
                version: version.to_owned(),
                one: uncounted,
                other: counted,
            });
        }
        let ranked = self.counted_as(version, Some(Count::fallback()))?;
        moved(
            Name::path(&uncounted),
            Name::path(&ranked),
            Existing::Refused,
        )
        .map_err(io("counting the boots of", &ranked))?;
        self.settled()
    }

    /// [`Self::ranked_below`] undone where a write fails after it: the
    /// system entry of `version` counting its one boot and none counted yet
    /// -- `atomos_<version>+1.conf` -- named again as one that counts none,
    /// and the directory synced, so that its next start is no trial.
    /// Nothing where it is named otherwise.
    ///
    /// # Errors
    ///
    /// [`Error::Io`]: the rename or the sync refused.
    pub fn unranked(&self, version: &str) -> Result<(), Error> {
        let ranked = self.counted_as(version, Some(Count::fallback()))?;
        if !ranked.is_file() || self.names_of(version)?.0.is_some() {
            return Ok(());
        }
        let uncounted = self.counted_as(version, None)?;
        moved(
            Name::path(&ranked),
            Name::path(&uncounted),
            Existing::Refused,
        )
        .map_err(io("counting no boots of", &uncounted))?;
        self.settled()
    }

    /// Whether the system entry of `version` is here under a name that
    /// counts no boots: marked good, as the version that runs is until a
    /// new one is put in place and it is ranked below it.
    ///
    /// # Errors
    ///
    /// As [`Self::entries_of_versions`].
    pub fn counts_none(&self, version: &str) -> Result<bool, Error> {
        Ok(self.names_of(version)?.0.is_some())
    }

    /// The system entry of `version` under the name that counts no boots,
    /// and under one that does, where each is here.
    fn names_of(&self, version: &str) -> Result<(Option<PathBuf>, Option<PathBuf>), Error> {
        let mut names = (None, None);
        for (of, path) in self.system_entries()? {
            if of != version {
                continue;
            }
            if count_of(&path).is_some() {
                names.1 = Some(path);
            } else {
                names.0 = Some(path);
            }
        }
        Ok(names)
    }

    /// Where the system entry of `version` is with `count` -- `+3-0`, `+1`,
    /// or none -- in its name.
    ///
    /// # Errors
    ///
    /// [`Error::Unversioned`] for a version that is no moment.
    fn counted_as(&self, version: &str, count: Option<Count>) -> Result<PathBuf, Error> {
        let id = entries::id(Version::new(version)?, Kind::System);
        let count = count.map_or_else(String::new, |count| count.to_string());
        Ok(self.entries().join(format!(
            "{}{count}{}",
            id.trim_end_matches(entries::ENDING),
            entries::ENDING
        )))
    }

    /// The state of the boot that runs as a version on trial, counted in the
    /// entry `counted` names -- systemd-boot's `LoaderBootCountPath`, as
    /// [`atomos_init::slot::counted_file`] reads it, none where the boot is
    /// not counted -- read by the one reader PID 1 and the trial's generator
    /// ask too ([`Trial::of`]) over the names of the versions' entries here:
    /// whether `atomos-update trial` starts the machine again (decision
    /// 0067), and whether `atomos-update marked-good` finds the version
    /// marked good, which the minimum is raised to (decision 0078). An
    /// uncounted boot lists nothing.
    ///
    /// # Errors
    ///
    /// [`Error::Trial`] where the file is no version's entry under a count,
    /// and [`Error::Io`] where the entries' directory does not list.
    pub fn trial(&self, counted: Option<&atomos_init::slot::CountedFile>) -> Result<Trial, Error> {
        let names: Vec<String> = match counted {
            None => Vec::new(),
            Some(_) => std::fs::read_dir(self.entries())
                .map_err(io("listing", &self.entries()))?
                .filter_map(Result::ok)
                .filter_map(|entry| entry.file_name().into_string().ok())
                .collect(),
        };
        Ok(Trial::of(counted, &names)?)
    }

    /// The names in `directory`, each read by `version_of` into its
    /// version and what it is, the version in capitals, by version: nothing
    /// where the directory is not there.
    fn versions_in<T: Ord>(
        directory: &Path,
        version_of: impl Fn(&str) -> Option<(String, T)>,
    ) -> Result<Vec<(String, PathBuf, T)>, Error> {
        let listed = match std::fs::read_dir(directory) {
            Ok(listed) => listed,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(source) => {
                return Err(Error::Io {
                    what: "listing",
                    path: directory.to_path_buf(),
                    source,
                });
            }
        };
        // In any case, as FAT matches names and systemd-boot may write
        // them: a version is a moment, written in capitals.
        let mut found: Vec<(String, PathBuf, T)> = listed
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let name = entry.file_name().into_string().ok()?.to_ascii_lowercase();
                let (version, what) = version_of(&name)?;
                Some((version.to_ascii_uppercase(), entry.path(), what))
            })
            .collect();
        found.sort();
        Ok(found)
    }

    /// The UKIs on it of every version, by version: each file of
    /// `EFI/atomos/` named `atomos_<version>.efi`.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] where the directory could not be read.
    pub fn images_of_versions(&self) -> Result<Vec<(String, PathBuf)>, Error> {
        Ok(Self::versions_in(&self.images(), |name| {
            Some((disk::version_of(name.strip_suffix(".efi")?)?.to_owned(), ()))
        })?
        .into_iter()
        .map(|(version, path, ())| (version, path))
        .collect())
    }

    /// The entries on it of every version, by version, each with its kind:
    /// each file of `loader/entries/` named as a version's system entry is,
    /// with or without its boots to count -- `atomos_<version>.conf`,
    /// `atomos_<version>+3-0.conf` -- or as its Setup entry is,
    /// `atomos_<version>-setup.conf`, which no count is ever written in.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] where the directory could not be read.
    pub fn entries_of_versions(&self) -> Result<Vec<(String, PathBuf, Kind)>, Error> {
        Self::versions_in(&self.entries(), |name| {
            let named = boot_count::read(name).ok()?;
            let setup = named
                .stem()
                .strip_suffix(entries::SETUP)
                .filter(|_| named.count().is_none());
            let (stem, kind) = match setup {
                Some(stem) => (stem, Kind::Setup),
                None => (named.stem(), Kind::System),
            };
            Some((disk::version_of(stem)?.to_owned(), kind))
        })
    }

    /// The system entries on it of every version, by version
    /// ([`Self::entries_of_versions`]).
    ///
    /// # Errors
    ///
    /// As [`Self::entries_of_versions`].
    fn system_entries(&self) -> Result<Vec<(String, PathBuf)>, Error> {
        Ok(self
            .entries_of_versions()?
            .into_iter()
            .filter(|(_, _, kind)| *kind == Kind::System)
            .map(|(version, path, _)| (version, path))
            .collect())
    }

    /// Whether `version` is not tried again: its system entry is here with
    /// no tries left -- it did not start, three times -- or it is one
    /// [`Self::refuse`] noted, whose bytes were not the manifest's.
    ///
    /// # Errors
    ///
    /// As [`Self::entries_of_versions`], and [`Error::Io`] for a list of
    /// refused versions that is there and does not read.
    pub fn failed(&self, version: &str) -> Result<bool, Error> {
        let used_up = self.system_entries()?.iter().any(|(of, path)| {
            of == version && count_of(path).is_some_and(|count| !count.has_a_try())
        });
        Ok(used_up || self.refused()?.iter().any(|refused| refused == version))
    }

    /// The versions [`Self::refuse`] noted.
    fn refused(&self) -> Result<Vec<String>, Error> {
        let path = self.at.join(REFUSED);
        match std::fs::read_to_string(&path) {
            Ok(text) => Ok(text.lines().map(str::to_owned).collect()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(source) => Err(io("reading", &path)(source)),
        }
    }

    /// `version` noted as not to be tried again: its bytes were not the
    /// manifest's, and taking them again would only refuse them again. A
    /// later version is tried as any is.
    ///
    /// # Errors
    ///
    /// [`Error::Io`].
    pub fn refuse(&self, version: &str) -> Result<(), Error> {
        let mut refused = self.refused()?;
        refused.retain(|kept| kept != version);
        refused.push(version.to_owned());
        let from = refused.len().saturating_sub(REFUSED_KEPT);
        let mut text = refused[from..].join("\n");
        text.push('\n');
        self.noted(REFUSED, &text)
    }

    /// The beginning of a system a push cut short, as [`Self::keep_prefix`]
    /// noted it ([`PREFIX`]): none where nothing is noted, and why a note
    /// that is there does not read.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] where the note is there and cannot be read.
    pub fn prefix(&self) -> Result<Option<Result<Prefix, prefix::Unread>>, Error> {
        let path = self.at.join(PREFIX);
        match std::fs::read(&path) {
            Ok(bytes) => Ok(Some(Prefix::read(&bytes))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(io("reading", &path)(source)),
        }
    }

    /// `prefix` noted, written whole and synced, the directory with it: what
    /// the next push takes up. Noted only once the bytes it names are
    /// synced, so that it never names more than the disk holds; one cut
    /// short does not read, and the next pass writes the system whole.
    ///
    /// # Errors
    ///
    /// [`Error::Io`].
    pub fn keep_prefix(&self, prefix: &Prefix) -> Result<(), Error> {
        self.noted(PREFIX, &prefix.text())?;
        self.directory_settled()
    }

    /// The note of a system's beginning taken away, where there is one, and
    /// the directory synced: as a pass begins to write, whatever it takes up,
    /// so that a beginning is taken up once at most.
    ///
    /// # Errors
    ///
    /// [`Error::Io`].
    pub fn forget_prefix(&self) -> Result<(), Error> {
        let path = self.at.join(PREFIX);
        match std::fs::remove_file(&path) {
            Ok(()) => self.directory_settled(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(io("taking away", &path)(source)),
        }
    }

    /// `EFI/atomos/` synced: what was put in it or taken from it is on the
    /// disk.
    fn directory_settled(&self) -> Result<(), Error> {
        let directory = self.at.join(REFUSED_IN);
        std::fs::File::open(&directory)
            .and_then(|opened| opened.sync_all())
            .map_err(io("syncing", &directory))
    }

    /// The brake's ledger held for one writer's pass alone, until what this
    /// returns is dropped: an exclusive lock (`flock(2)`) on the directory
    /// the ledger is in, made where it is not there yet. Every pass that may
    /// keep the ledger reads it and keeps it under the lock, so that no two
    /// passes -- two pushes', a push's and a claim's -- each keep what they
    /// read before the other kept, and an entry of one is lost (decision
    /// 0097) -- the keeper's round as well ([`crate::ledger::kept`]). A
    /// reader that changes nothing reads it without, as the log's head is
    /// renamed into place whole once every tile it covers is written -- the
    /// brake's clock unit among them, which counts the TPM and writes no
    /// ledger. The lock is held for a pass's
    /// judgement, an approval asked of its source included: a second pass
    /// waits at most that source's patience -- on a machine today, where
    /// only the free slot's push writes, a second pass is rare.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] where the directory cannot be made, opened or locked.
    pub fn locked(&self) -> Result<atomos_syscall_process::locked::Locked, Error> {
        let directory = self.at.join(REFUSED_IN);
        std::fs::create_dir_all(&directory)
            .and_then(|()| std::fs::File::open(&directory))
            .and_then(atomos_syscall_process::locked::Locked::exclusive)
            .map_err(io("locking the brake's ledger in", &directory))
    }

    /// `text` written whole at `file` under the ESP, and synced.
    fn noted(&self, file: &str, text: &str) -> Result<(), Error> {
        let path = self.at.join(file);
        std::fs::create_dir_all(self.at.join(REFUSED_IN))
            .map_err(io("making the directory of", &path))?;
        std::fs::write(&path, text)
            .and_then(|()| std::fs::File::open(&path)?.sync_all())
            .map_err(io("writing", &path))
    }

    /// `reader`'s bytes written to [`Self::staged`] for `version`, held to
    /// `held`, settled as they come and read back from the disk, forgotten
    /// as they are ([`crate::settled`]): the file there, whole, and the
    /// bytes it holds -- in the writer's memory alone, never twice in the
    /// kernel's cache beside it (measurement 0240).
    ///
    /// # Errors
    ///
    /// [`Error::Unheld`] where they are not the manifest's, and
    /// [`Error::Io`]; the staged file is taken away again on any of them.
    pub fn stage(
        &self,
        version: &str,
        held: Held,
        reader: &mut dyn Read,
    ) -> Result<Vec<u8>, Error> {
        let path = self.staged(version);
        std::fs::create_dir_all(self.images()).map_err(io("making", &self.images()))?;
        let staged = (|| {
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&path)
                .map_err(io("making", &path))?;
            let mut settling = Settling::of(&file);
            streamed(
                ("UKI", held),
                &mut Begun::default(),
                reader,
                |bytes, at| {
                    settling
                        .store(bytes, at)
                        .map_err(|(step, error)| io(step.word(), &path)(error))
                },
                Error::Asked,
            )?;
            settling.finished().map_err(io("settling", &path))?;
            let mut back = Vec::with_capacity(usize::try_from(held.bytes).unwrap_or_default());
            read_back(&file, held.bytes, |bytes| back.extend_from_slice(bytes))
                .map_err(io("reading back", &path))?;
            hash_held("UKI", held, atomos_cryptography::digest::content(&back))?;
            Ok(back)
        })();
        if staged.is_err() {
            let _ = std::fs::remove_file(&path);
        }
        staged
    }

    /// The staged UKI of `version` put in place as
    /// `EFI/atomos/atomos_<version>.efi`, then its entries written
    /// ([`atomos_image::entries::installed`]) -- atomos Setup's, which counts
    /// nothing, where the ESP is atomos's own ([`Self::owned`]), then the
    /// system's, `atomos_<version>+3-0.conf`, last -- each
    /// whole and synced, and both directories synced: from now on
    /// systemd-boot starts it, the newest version with a try left. An
    /// entry is a file of its own, never renamed into place: one cut short
    /// is no entry this version is in place by ([`Self::in_place`]), and is
    /// taken away by the next pass's tidying. The UKI's path.
    ///
    /// # Errors
    ///
    /// [`Error::Unversioned`] for a version that is no moment, and
    /// [`Error::Io`]; what was put is taken away again -- the entries, and
    /// the UKI under both its names -- and the directories synced: a rename
    /// that went through and a sync that did not leaves nothing that starts
    /// the slot the writer then clears. A name that is taken is never
    /// renamed over -- a UKI of the version there is not written again --
    /// and is left as it is, the staged file taken away.
    pub fn put_in_place(&self, version: &str) -> Result<PathBuf, Error> {
        let named = Version::new(version)?;
        let staged = self.staged(version);
        let uki = self.uki(version);
        let setup = self.entries().join(entries::id(named, Kind::Setup));
        let system = self.counted_as(version, Some(Count::new_version()))?;
        let renamed = moved(Name::path(&staged), Name::path(&uki), Existing::Refused);
        let taken = renamed
            .as_ref()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::AlreadyExists);
        let placed = renamed
            .map_err(io("putting the UKI in place as", &uki))
            .and_then(|()| {
                std::fs::create_dir_all(self.entries()).map_err(io("making", &self.entries()))
            })
            .and_then(|()| {
                if self.owned() {
                    entry_written(&setup, &entries::installed(named, Kind::Setup))
                } else {
                    Ok(())
                }
            })
            .and_then(|()| entry_written(&system, &entries::installed(named, Kind::System)))
            .and_then(|()| self.settled());
        if placed.is_err() {
            let _ = std::fs::remove_file(&system);
            let _ = std::fs::remove_file(&setup);
            let _ = std::fs::remove_file(&staged);
            if !taken {
                let _ = std::fs::remove_file(&uki);
            }
            let _ = self.settled();
        }
        placed.map(|()| uki)
    }

    /// Whether the ESP is atomos's own, the one kind a Setup entry is laid
    /// on: its `loader.conf` names atomos's default ([`entries::guarded`]),
    /// which systemd-boot starts no Setup entry by. An ESP shared with
    /// another system (`atomos install --beside`) has no such `loader.conf`
    /// -- it is the other system's -- and no Setup entry is laid there until
    /// 06-setuprescue answers how Setup is reached on it: one that counts
    /// no try is systemd-boot's default once no system entry has a try left,
    /// and would write over the machine's disks with nobody choosing it.
    #[must_use]
    pub fn owned(&self) -> bool {
        std::fs::read_to_string(self.at.join(entries::LOADER_CONF))
            .is_ok_and(|conf| entries::guarded(&conf))
    }

    /// What [`Self::put_in_place`] put of `version` taken away again --
    /// its system entry first, whatever it counts, then Setup's, then its
    /// UKI -- and the directories synced: where a write fails after it, so
    /// that nothing starts the slot the writer then clears.
    ///
    /// # Errors
    ///
    /// [`Error::Io`]: an entry or the UKI that is there and not taken away,
    /// or the sync refused.
    pub fn taken_away(&self, version: &str) -> Result<(), Error> {
        let mut paths: Vec<PathBuf> = self
            .entries_of_versions()?
            .into_iter()
            .filter(|(of, _, _)| of == version)
            .map(|(_, path, _)| path)
            .collect();
        paths.push(self.uki(version));
        for path in paths {
            match std::fs::remove_file(&path) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(source) => return Err(io("taking away", &path)(source)),
            }
        }
        self.settled()
    }

    /// Whether `version` is in place: its UKI under its name and its system
    /// entry, written last, whole as far as the UKI it starts
    /// ([`entries::starts`]) -- by its `efi` line alone, so that an entry an
    /// older version's writer put there under another title is one. systemd-boot starts the newest version
    /// with tries left by itself; that it did not, the running version
    /// ranked, means another was chosen over it -- `bootctl set-default`,
    /// or a person at its menu -- and writing it again, and starting the
    /// machine again, would only end there again.
    ///
    /// # Errors
    ///
    /// As [`Self::entries_of_versions`], and [`Error::Unversioned`] for a
    /// version that is no moment.
    pub fn in_place(&self, version: &str) -> Result<bool, Error> {
        let named = Version::new(version)?;
        Ok(self.uki(version).is_file()
            && self.system_entries()?.iter().any(|(of, path)| {
                of == version
                    && std::fs::read_to_string(path).is_ok_and(|text| entries::starts(&text, named))
            }))
    }

    /// Whether `version` in place was started: its system entry's boots
    /// counted down, or marked good -- not the name it was put in place
    /// under, all its tries left (`+3-0`), which no boot has counted.
    ///
    /// # Errors
    ///
    /// As [`Self::entries_of_versions`].
    pub fn started(&self, version: &str) -> Result<bool, Error> {
        Ok(self
            .system_entries()?
            .iter()
            .any(|(of, path)| of == version && count_of(path) != Some(Count::new_version())))
    }

    /// Whether the staged UKI of `version` shares the ESP with a name of
    /// its that a cut power may have left on its chain -- its UKI under its
    /// name, or renamed aside ([`DOUBLED`]): where it is, nothing of the
    /// version is written until `atomos-init` makes the two one at the next
    /// start. Writing the staged file would cut the chain the other name
    /// still holds, and the kernel would hand its clusters out again.
    #[must_use]
    pub fn doubled(&self, version: &str) -> bool {
        self.staged(version).exists()
            && (self.images().join(format!("{version}{DOUBLED}")).exists()
                || self.uki(version).exists())
    }

    /// The files of `EFI/atomos/` named as a staged UKI is, `.new` in any
    /// case, but under no version's name ([`atomos_init::esp::stray`]), and
    /// those of it and of `loader/entries/` named as a version's UKI's or
    /// entry's alias is ([`atomos_init::esp::alias_of_atomos_s`]) -- an
    /// alias a cut power left, its long name's pieces lost: whose chain it
    /// shares is not known through the kernel's driver, nor which version
    /// it is, so while one is there nothing is taken away or written.
    /// `atomos-init` makes it one with a name it shares a chain with, or
    /// takes a staged one away where it shares none, at every start; one
    /// here is a repair that could not be made, or a file whose name no
    /// start can know.
    #[must_use]
    pub fn aliased(&self) -> Vec<PathBuf> {
        let mut aliased: Vec<PathBuf> = [self.images(), self.entries()]
            .iter()
            .filter_map(|directory| std::fs::read_dir(directory).ok())
            .flatten()
            .filter_map(Result::ok)
            .filter(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                atomos_init::esp::stray(&name) || atomos_init::esp::alias_of_atomos_s(&name)
            })
            .map(|entry| entry.path())
            .collect();
        aliased.sort();
        aliased
    }

    /// What tells systemd-boot to start an entry other than the newest
    /// version by itself, the firmware's variables read under `efivars`:
    /// the entry it starts the next time alone (`LoaderEntryOneShot`), the
    /// one it starts where nothing is chosen at its menu
    /// (`LoaderEntryDefault`), or `default` in its `loader.conf` on the ESP
    /// -- a name, `@saved`, or a pattern that does not name every version's
    /// UKI. While one does, a version written is not started, or not kept:
    /// systemd-boot starts what it names instead (decision 0067).
    #[must_use]
    pub fn pinned(&self, efivars: &Path) -> Option<Pin> {
        use atomos_init::slot::{LOADER_ENTRY_DEFAULT, LOADER_ENTRY_ONE_SHOT, text};
        for (variable, by) in [
            (LOADER_ENTRY_ONE_SHOT, "LoaderEntryOneShot"),
            (LOADER_ENTRY_DEFAULT, "LoaderEntryDefault"),
        ] {
            let entry = std::fs::read(efivars.join(variable))
                .ok()
                .and_then(|variable| text(&variable))
                .filter(|entry| !entry.is_empty());
            if let Some(entry) = entry.filter(|entry| !every_version_s(entry)) {
                return Some(Pin {
                    by: format!("the firmware's variable {by}"),
                    entry,
                });
            }
        }
        let settings = std::fs::read_to_string(self.at.join(entries::LOADER_CONF)).ok()?;
        let entry = settings
            .lines()
            .filter_map(|line| {
                let mut words = line.split_whitespace();
                (words.next()? == "default").then(|| words.collect::<Vec<_>>().join(" "))
            })
            .next_back()?;
        (!every_version_s(&entry)).then(|| Pin {
            by: format!("`default` in {} on the ESP", entries::LOADER_CONF),
            entry,
        })
    }

    /// The staged UKI of `version` taken away, where there is one.
    pub fn unstaged(&self, version: &str) {
        let _ = std::fs::remove_file(self.staged(version));
    }

    /// Every entry and UKI of a version that is neither of `kept` taken
    /// away -- those of the version the free slot held, which would start
    /// what is written over -- and every staged file of a write cut short:
    /// what each says it took away, or could not. A version with a UKI and a staged file
    /// both -- or a UKI renamed aside, [`DOUBLED`] -- keeps both names, and
    /// is said ([`Error::Doubled`]); where it is not one of `kept`, its UKI
    /// is renamed aside, so that it does not start the slot written over. A
    /// version not kept whose system entry is under two names keeps both,
    /// and is said ([`Error::Twice`]): its UKI taken away, they start
    /// nothing.
    #[must_use]
    pub fn tidied(&self, kept: [&str; 2]) -> Vec<Result<PathBuf, Error>> {
        let Ok(found) = self.images_of_versions() else {
            return Vec::new();
        };
        let taken_away = |path: PathBuf| {
            std::fs::remove_file(&path)
                .map(|()| path.clone())
                .map_err(|source| Error::Io {
                    what: "taking away",
                    path,
                    source,
                })
        };
        let mut said: Vec<Result<PathBuf, Error>> = self
            .taken_away_by_tidying(kept)
            .into_iter()
            .map(taken_away)
            .collect();
        for (version, mut names) in self.twice_named() {
            if kept.contains(&version.as_str()) {
                continue;
            }
            let (one, other) = (names.swap_remove(0), names.swap_remove(0));
            said.push(Err(Error::Twice {
                version,
                one,
                other,
            }));
        }
        for (version, path) in self.staged_files() {
            let aside = self.images().join(format!("{version}{DOUBLED}"));
            let placed: Vec<&PathBuf> = found
                .iter()
                .filter(|(of, _)| *of == version)
                .map(|(_, placed)| placed)
                .collect();
            if placed.is_empty() && !aside.exists() {
                said.push(taken_away(path));
                continue;
            }
            if !kept.contains(&version.as_str()) {
                for placed in placed.into_iter().filter(|_| !aside.exists()) {
                    said.push(
                        moved(Name::path(&placed), Name::path(&aside), Existing::Refused)
                            .map(|()| aside.clone())
                            .map_err(io("renaming aside", placed)),
                    );
                }
            }
            said.push(Err(Error::Doubled {
                version,
                staged: path,
            }));
        }
        said
    }

    /// The staged files on it, by version.
    fn staged_files(&self) -> Vec<(String, PathBuf)> {
        let Ok(listed) = std::fs::read_dir(self.images()) else {
            return Vec::new();
        };
        let mut staged: Vec<(String, PathBuf)> = listed
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let name = entry.file_name().into_string().ok()?;
                Some((
                    atomos_init::esp::staged_version(&name)?.to_owned(),
                    entry.path(),
                ))
            })
            .collect();
        staged.sort();
        staged
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_image::disk;
    use atomos_image::entries::{self, Kind, Version};
    use atomos_init::esp::trial::{self, Trial};
    use atomos_syscall_process::replacement::{Existing, Name, moved};

    use super::{Error, Esp, Unheld, streamed};
    use crate::machine::SlotName;
    use crate::manifest::Held;
    use crate::prefix::{Begun, Prefix};

    fn held(bytes: &[u8]) -> Held {
        Held {
            bytes: bytes.len() as u64,
            sha256: atomos_cryptography::digest::content(bytes),
        }
    }

    #[test]
    fn bytes_are_written_where_each_piece_starts_and_held_to_the_manifest() {
        let bytes = vec![7u8; (1 << 20) + 5];
        let mut written = Vec::new();
        let mut offsets = Vec::new();
        let mut begun = Begun::default();
        streamed::<Error>(
            ("system", held(&bytes)),
            &mut begun,
            &mut bytes.as_slice(),
            |piece, at| {
                written.extend_from_slice(piece);
                offsets.push(at);
                Ok(())
            },
            |source| Error::Io {
                what: "reading",
                path: "x".into(),
                source,
            },
        )
        .expect("held");
        assert_eq!(written, bytes);
        assert_eq!(offsets, [0, 1 << 20]);
        assert_eq!(begun.bytes, bytes.len() as u64);
        // Begun at its sixth byte: the rest written from there, its first
        // piece ending where the part's first mebibyte does and the next
        // starting there, the whole held to the manifest, its beginning
        // hashed before.
        let mut hasher = atomos_cryptography::digest::Hashing::content();
        hasher.update(&bytes[..5]);
        let mut begun = Begun { bytes: 5, hasher };
        let mut offsets = Vec::new();
        streamed::<Error>(
            ("system", held(&bytes)),
            &mut begun,
            &mut &bytes[5..],
            |_, at| {
                offsets.push(at);
                Ok(())
            },
            |source| Error::Io {
                what: "reading",
                path: "x".into(),
                source,
            },
        )
        .expect("held");
        assert_eq!(offsets, [5, 1 << 20]);
        assert_eq!(begun.bytes, bytes.len() as u64);
    }

    /// A reader interrupted once, then gone.
    struct Flaky(u8);

    impl std::io::Read for Flaky {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            self.0 += 1;
            if self.0 == 1 {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            Err(std::io::Error::other("the source went away"))
        }
    }

    #[test]
    fn bytes_that_are_not_the_manifest_s_are_refused() {
        let failed = |source| Error::Io {
            what: "reading",
            path: "x".into(),
            source,
        };
        let run = |bytes: &[u8], held: Held| {
            streamed::<Error>(
                ("system", held),
                &mut Begun::default(),
                &mut &bytes[..],
                |_, _| Ok(()),
                failed,
            )
        };
        let said = |result: Result<(), Error>| match result {
            Err(Error::Unheld(unheld)) => unheld,
            other => panic!("{other:?}"),
        };
        let mut short = held(b"abc");
        short.bytes = 2;
        assert_eq!(
            said(run(b"abc", short)),
            Unheld::Size {
                part: "system",
                came: 3,
                bytes: 2
            }
        );
        // Fewer than it says, handed over whole: the server's copy not all
        // there yet, said as reading said it -- not as other bytes.
        let mut long = held(b"abc");
        long.bytes = 4;
        match run(b"abc", long) {
            Err(Error::Io { source, .. }) => {
                assert_eq!(source.kind(), std::io::ErrorKind::UnexpectedEof);
                assert_eq!(
                    source.to_string(),
                    "the system came as 3 bytes, and the manifest says 4"
                );
            }
            other => panic!("{other:?}"),
        }
        let mut other = held(b"abc");
        other.sha256 = [0; 32];
        let refused = said(run(b"abc", other)).to_string();
        assert!(refused.contains("changed after it was signed"), "{refused}");
        // What reading said, once a read interrupted is read again.
        let failed_read = streamed::<Error>(
            ("system", held(b"")),
            &mut Begun::default(),
            &mut Flaky(0),
            |_, _| Ok(()),
            failed,
        );
        assert!(matches!(failed_read, Err(Error::Io { .. })));
        // Cut after its first piece: what it says is begun is what was
        // written, and no more.
        let bytes = vec![3u8; (1 << 20) + 9];
        let mut begun = Begun::default();
        let cut = streamed::<Error>(
            ("system", held(&bytes)),
            &mut begun,
            &mut std::io::Read::chain(&bytes[..1 << 20], Flaky(1)),
            |_, _| Ok(()),
            failed,
        );
        assert!(matches!(cut, Err(Error::Io { .. })));
        assert_eq!(begun.bytes, 1 << 20);
        assert_eq!(
            begun.hasher.finish(),
            atomos_cryptography::digest::content(&bytes[..1 << 20])
        );
    }

    /// Verifies: REQ-UPDATE-218, REQ-UPDATE-220. Technique: fault-injection, scenario. Oracle: specification.
    #[test]
    fn a_system_s_beginning_is_noted_read_back_and_forgotten() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = Esp::at(directory.path());
        assert!(esp.prefix().expect("read").is_none());
        esp.forget_prefix().expect("nothing to forget");
        let prefix = Prefix {
            slot: SlotName::A,
            system: held(b"the system"),
            written: held(b"the"),
        };
        esp.keep_prefix(&prefix).expect("noted");
        assert_eq!(esp.prefix().expect("read"), Some(Ok(prefix)));
        esp.forget_prefix().expect("forgotten");
        assert!(!directory.path().join(super::PREFIX).exists());
        // A note in a directory nothing may take away from is said; one
        // that cannot be read, too; and one that cannot be written.
        esp.keep_prefix(&prefix).expect("noted");
        let atomos = directory.path().join("EFI/atomos");
        let mode = |mode| {
            std::fs::set_permissions(&atomos, std::os::unix::fs::PermissionsExt::from_mode(mode))
                .expect("its mode");
        };
        mode(0o555);
        let kept = esp.forget_prefix();
        mode(0o755);
        assert!(
            matches!(
                kept,
                Err(Error::Io {
                    what: "taking away",
                    ..
                })
            ),
            "{kept:?}"
        );
        std::fs::remove_file(directory.path().join(super::PREFIX)).expect("taken away");
        std::fs::create_dir_all(directory.path().join(super::PREFIX).join("kept"))
            .expect("a directory in its place");
        assert!(matches!(
            esp.prefix(),
            Err(Error::Io {
                what: "reading",
                ..
            })
        ));
        assert!(matches!(
            esp.keep_prefix(&prefix),
            Err(Error::Io {
                what: "writing",
                ..
            })
        ));
    }

    /// The directories of the ESP at `at` the UKIs and the entries lie in,
    /// made.
    fn laid_out(at: &Path) -> (PathBuf, PathBuf) {
        let (images, entries) = (at.join(disk::BOOT_IMAGES), at.join(entries::ENTRIES));
        std::fs::create_dir_all(&images).expect("made");
        std::fs::create_dir_all(&entries).expect("made");
        (images, entries)
    }

    /// `version`'s UKI and its two entries, as put in place, the system's
    /// counted as `count` says (`+3-0`, `+0-3`, or nothing).
    fn a_version(at: &Path, version: &str, count: &str) {
        let (images, listed) = laid_out(at);
        let named = Version::new(version).expect("a moment");
        std::fs::write(images.join(format!("atomos_{version}.efi")), b"MZ").expect("written");
        std::fs::write(
            listed.join(format!("atomos_{version}{count}.conf")),
            entries::installed(named, Kind::System),
        )
        .expect("written");
        std::fs::write(
            listed.join(entries::id(named, Kind::Setup)),
            entries::installed(named, Kind::Setup),
        )
        .expect("written");
    }

    /// The names in `directory`, sorted.
    fn names_in(directory: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(directory)
            .expect("listed")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .into_string()
                    .expect("text")
            })
            .collect();
        names.sort();
        names
    }

    /// `directory`'s mode set to `mode`.
    fn mode(directory: &Path, mode: u32) {
        std::fs::set_permissions(
            directory,
            std::os::unix::fs::PermissionsExt::from_mode(mode),
        )
        .expect("its mode");
    }

    /// Verifies: REQ-BOOT-225 (roadmap M8.32) -- a version is put in place
    /// as its UKI under `EFI/atomos/`, once, and two entries naming it: atomos
    /// Setup's, which counts nothing, and the system's with its tries to
    /// count. Technique: scenario through the filesystem. Oracle:
    /// specification -- the entries' text is `atomos_image::entries`'.
    #[test]
    fn a_uki_is_staged_and_put_in_place_with_its_two_entries() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = Esp::at(directory.path());
        // An ESP atomos owns, as its installation lays it out.
        std::fs::create_dir_all(directory.path().join("loader")).expect("made");
        std::fs::write(
            directory.path().join(entries::LOADER_CONF),
            entries::loader_conf(),
        )
        .expect("written");
        assert!(esp.owned());
        assert_eq!(esp.images_of_versions().expect("none yet"), []);
        assert_eq!(esp.entries_of_versions().expect("none yet"), []);
        let uki = b"MZ, the new version's UKI".to_vec();
        let back = esp
            .stage("20261213T1200Z", held(&uki), &mut uki.as_slice())
            .expect("staged");
        assert_eq!(back, uki);
        assert!(
            esp.staged("20261213T1200Z")
                .ends_with("EFI/ATOMOS/20261213T1200Z.new")
        );
        // Staged, it is no version systemd-boot starts.
        assert_eq!(esp.images_of_versions().expect("listed"), []);
        assert!(!esp.in_place("20261213T1200Z").expect("asked"));
        let placed = esp.put_in_place("20261213T1200Z").expect("in place");
        assert!(
            placed.ends_with("EFI/ATOMOS/atomos_20261213T1200Z.efi"),
            "{}",
            placed.display()
        );
        assert_eq!(std::fs::read(&placed).expect("there"), uki);
        let (_, listed) = laid_out(directory.path());
        assert_eq!(
            names_in(&listed),
            [
                "atomos_20261213T1200Z+3-0.conf",
                "atomos_20261213T1200Z-setup.conf"
            ]
        );
        let named = Version::new("20261213T1200Z").expect("a moment");
        for (name, kind) in [
            ("atomos_20261213T1200Z+3-0.conf", Kind::System),
            ("atomos_20261213T1200Z-setup.conf", Kind::Setup),
        ] {
            assert_eq!(
                std::fs::read_to_string(listed.join(name)).expect("written"),
                entries::installed(named, kind)
            );
        }
        // In place, all its tries left: neither started, on trial, nor
        // marked good.
        assert!(esp.in_place("20261213T1200Z").expect("asked"));
        assert!(!esp.started("20261213T1200Z").expect("asked"));
        assert!(!esp.on_trial("20261213T1200Z").expect("asked"));
        assert!(!esp.counts_none("20261213T1200Z").expect("asked"));
        // An entry cut short before its `efi` line is no version in place;
        // one an older writer put there, under another title, is.
        std::fs::write(
            listed.join("atomos_20261213T1200Z+3-0.conf"),
            "title atomos\n",
        )
        .expect("written");
        assert!(!esp.in_place("20261213T1200Z").expect("asked"));
        std::fs::write(
            listed.join("atomos_20261213T1200Z+3-0.conf"),
            "title atomos 0.1.0\nefi /EFI/atomos/atomos_20261213T1200Z.efi\n",
        )
        .expect("written");
        assert!(esp.in_place("20261213T1200Z").expect("asked"));
        esp.settled().expect("synced");
    }

    /// Verifies: REQ-BOOT-225 (roadmap M8.32) -- tidying takes away the UKI
    /// and both entries of every version but the ones kept, and nothing of
    /// anybody else's. Technique: scenario through the filesystem. Oracle:
    /// specification.
    #[test]
    fn tidying_takes_away_the_uki_and_both_entries_of_a_version_not_kept() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = Esp::at(directory.path());
        let (images, listed) = laid_out(directory.path());
        // The new version's, the running version's, the one before's in the
        // free slot, a failed one's, and a UKI and an entry of nobody's.
        a_version(directory.path(), "20261213T1200Z", "+3-0");
        a_version(directory.path(), "20261201T0800Z", "");
        a_version(directory.path(), "20261101T0800Z", "");
        a_version(directory.path(), "20261110T0800Z", "+0-3");
        std::fs::write(images.join("other.efi"), b"MZ").expect("written");
        std::fs::write(listed.join("other.conf"), "title other\n").expect("written");
        // And one the ESP will not let go of: a directory under a UKI's name.
        std::fs::create_dir(images.join("atomos_20261001T0800Z.efi")).expect("made");
        assert!(esp.failed("20261110T0800Z").expect("asked"));
        assert!(!esp.failed("20261201T0800Z").expect("asked"));
        let versions: Vec<String> = esp
            .images_of_versions()
            .expect("listed")
            .into_iter()
            .map(|(version, _)| version)
            .collect();
        assert_eq!(
            versions,
            [
                "20261001T0800Z",
                "20261101T0800Z",
                "20261110T0800Z",
                "20261201T0800Z",
                "20261213T1200Z"
            ]
        );
        let kinds: Vec<(String, Kind)> = esp
            .entries_of_versions()
            .expect("listed")
            .into_iter()
            .map(|(version, _, kind)| (version, kind))
            .collect();
        assert_eq!(kinds.len(), 8, "{kinds:?}");
        assert!(kinds.contains(&("20261110T0800Z".to_owned(), Kind::Setup)));
        let tidied = esp.tidied(["20261201T0800Z", "20261213T1200Z"]);
        assert_eq!(tidied.len(), 7, "{tidied:?}");
        assert_eq!(tidied.iter().filter(|tidied| tidied.is_ok()).count(), 6);
        let kept = tidied.iter().find_map(|tidied| tidied.as_ref().err());
        assert!(
            kept.is_some_and(|error| error.to_string().starts_with("taking away")),
            "{kept:?}"
        );
        assert!(images.join("other.efi").exists(), "nobody's is left alone");
        assert!(listed.join("other.conf").exists(), "nobody's is left alone");
        assert_eq!(
            names_in(&listed),
            [
                "atomos_20261201T0800Z-setup.conf",
                "atomos_20261201T0800Z.conf",
                "atomos_20261213T1200Z+3-0.conf",
                "atomos_20261213T1200Z-setup.conf",
                "other.conf"
            ]
        );
        assert!(images.join("atomos_20261201T0800Z.efi").exists());
        assert!(!images.join("atomos_20261101T0800Z.efi").exists());
        let kept = ["20261201T0800Z", "20261213T1200Z"];
        assert!(esp.has_room(1, kept).is_ok());
        let full = esp
            .has_room(u64::MAX - (1 << 19), kept)
            .expect_err("no room");
        assert!(
            full.to_string().contains("nothing is written"),
            "{}",
            atomos_error::said(&full)
        );
        esp.settled().expect("synced");
    }

    /// Verifies: REQ-BOOT-232 (roadmap M8.32) -- on an ESP that is not
    /// atomos's own -- no `loader.conf`, one of another system's, or one
    /// whose default another line overrides -- a version is put in place
    /// with its system entry alone, never a Setup entry, which systemd-boot
    /// would start there by itself once no system entry has a try left.
    /// Technique: partition -- each kind of ESP, atomos's own as the
    /// control. Oracle: specification.
    #[test]
    fn on_an_esp_not_atomos_s_own_no_setup_entry_is_laid() {
        for (conf, owned) in [
            (None, false),
            (Some("default windows*\ntimeout 5\n".to_owned()), false),
            (
                Some(format!("{}default @saved\n", entries::loader_conf())),
                false,
            ),
            (Some(entries::loader_conf()), true),
        ] {
            let directory = tempfile::tempdir().expect("a directory");
            let esp = Esp::at(directory.path());
            if let Some(conf) = &conf {
                std::fs::create_dir_all(directory.path().join("loader")).expect("made");
                std::fs::write(directory.path().join(entries::LOADER_CONF), conf).expect("written");
            }
            assert_eq!(esp.owned(), owned, "{conf:?}");
            let uki = b"MZ".to_vec();
            esp.stage("20261213T1200Z", held(&uki), &mut uki.as_slice())
                .expect("staged");
            esp.put_in_place("20261213T1200Z").expect("in place");
            let (_, listed) = laid_out(directory.path());
            let mut wanted = vec!["atomos_20261213T1200Z+3-0.conf"];
            if owned {
                wanted.push("atomos_20261213T1200Z-setup.conf");
            }
            assert_eq!(names_in(&listed), wanted, "{conf:?}");
            assert!(esp.in_place("20261213T1200Z").expect("asked"));
        }
    }

    /// Verifies: REQ-BOOT-226 (roadmap M8.32) -- the writer's breaker: no
    /// name it writes
    /// carries what systemd-boot reads as a count of tries but the system
    /// entry's, which it means to. Technique: error guessing -- a version
    /// spelled with a count in it, the one way a Setup entry's name could
    /// carry one. Oracle: specification -- refused before anything is
    /// written, and nothing in `loader/entries/`.
    #[test]
    fn a_version_that_would_put_a_count_in_setup_s_entry_is_refused_and_nothing_written() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = Esp::at(directory.path());
        for version in ["20261213T1200Z+3-0", "20261213T1200Z-setup+2-1", ""] {
            let refused = esp.put_in_place(version).expect_err("no moment");
            assert!(
                matches!(refused, Error::Unversioned(_)),
                "{}",
                atomos_error::said(&refused)
            );
            assert!(
                matches!(esp.in_place(version), Err(Error::Unversioned(_))),
                "{version}"
            );
            assert!(
                matches!(esp.unranked(version), Err(Error::Unversioned(_))),
                "{version}"
            );
        }
        assert!(!directory.path().join(entries::ENTRIES).exists());
        // A Setup entry that carries a count anyway -- written by another
        // -- is no version's entry: neither on trial, nor failed, nor taken
        // away as atomos's.
        let (_, listed) = laid_out(directory.path());
        std::fs::write(listed.join("atomos_20261213T1200Z-setup+0-3.conf"), "x").expect("written");
        assert_eq!(esp.entries_of_versions().expect("listed"), []);
        assert!(!esp.failed("20261213T1200Z").expect("asked"));
        assert!(esp.tidied(["a", "b"]).is_empty());
    }

    /// Verifies: what was put in place goes again where putting it fails
    /// part way. Technique: fault injection -- the entries' directory
    /// unmade, an entry's name taken. Oracle: specification -- no UKI and
    /// no entry of the version are left, and a UKI that was there before
    /// is left as it was.
    #[test]
    fn a_version_put_in_place_part_way_is_taken_away_again() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = Esp::at(directory.path());
        let uki = b"MZ, staged".to_vec();
        // Its entries' directory a file: the UKI renamed in place and back
        // out. The ESP atomos's own, so that Setup's entry is written too.
        std::fs::create_dir_all(directory.path().join("loader")).expect("made");
        std::fs::write(
            directory.path().join(entries::LOADER_CONF),
            entries::loader_conf(),
        )
        .expect("written");
        std::fs::write(directory.path().join(entries::ENTRIES), b"").expect("a file");
        esp.stage("20261213T1200Z", held(&uki), &mut uki.as_slice())
            .expect("staged");
        let refused = esp
            .put_in_place("20261213T1200Z")
            .expect_err("no directory");
        assert!(
            refused.to_string().starts_with("making"),
            "{}",
            atomos_error::said(&refused)
        );
        let images = directory.path().join(disk::BOOT_IMAGES);
        assert_eq!(names_in(&images), Vec::<String>::new());
        std::fs::remove_file(directory.path().join(entries::ENTRIES)).expect("taken away");
        // Setup's entry's name taken: neither entry, nor the UKI, is left.
        let (_, listed) = laid_out(directory.path());
        std::fs::write(listed.join("atomos_20261213T1200Z-setup.conf"), "x").expect("written");
        esp.stage("20261213T1200Z", held(&uki), &mut uki.as_slice())
            .expect("staged");
        let refused = esp.put_in_place("20261213T1200Z").expect_err("taken");
        assert!(
            refused.to_string().starts_with("writing the entry"),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(names_in(&images), Vec::<String>::new());
        assert_eq!(names_in(&listed), Vec::<String>::new());
        // Taken away again once in place, as a failed ranking does: every
        // entry of it, whatever it counts, and its UKI; and nothing where
        // there is nothing.
        esp.stage("20261213T1200Z", held(&uki), &mut uki.as_slice())
            .expect("staged");
        esp.put_in_place("20261213T1200Z").expect("in place");
        esp.taken_away("20261213T1200Z").expect("taken away");
        esp.taken_away("20261213T1200Z").expect("nothing there");
        assert_eq!(names_in(&images), Vec::<String>::new());
        assert_eq!(names_in(&listed), Vec::<String>::new());
        // One that cannot be taken away is said.
        a_version(directory.path(), "20261213T1200Z", "+3-0");
        mode(&listed, 0o555);
        let kept = esp.taken_away("20261213T1200Z");
        mode(&listed, 0o755);
        assert!(
            kept.is_err_and(|error| error.to_string().starts_with("taking away")),
            "kept"
        );
    }

    #[test]
    fn the_room_is_asked_before_anything_is_taken_away_counting_what_will_be() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = Esp::at(directory.path());
        let (images, _) = laid_out(directory.path());
        // The UKI of the version the free slot holds: sixteen gibibytes, and
        // none of them taken -- what its length says is what taking it
        // away frees.
        let before = std::fs::File::create(images.join("atomos_20261101T0800Z.efi")).expect("made");
        before.set_len(16 << 30).expect("long");
        let statistics = atomos_syscall::fs::statvfs(directory.path()).expect("asked");
        let free = statistics.f_bavail * statistics.f_frsize;
        let bytes = free + (8 << 30);
        // Room once it is taken away, and none while it is kept.
        esp.has_room(bytes, ["20261201T0800Z", "20261201T0800Z"])
            .expect("room once tidied");
        let refused = esp
            .has_room(bytes, ["20261201T0800Z", "20261101T0800Z"])
            .expect_err("kept");
        assert!(
            matches!(refused, Error::Room { .. }),
            "{}",
            atomos_error::said(&refused)
        );
        // Asking took nothing away.
        assert!(images.join("atomos_20261101T0800Z.efi").exists());
        // Nor is a UKI counted that a staged file of its version is beside:
        // the tidy leaves both.
        std::fs::write(images.join("20261101T0800Z.new"), b"").expect("staged");
        assert!(
            esp.has_room(bytes, ["20261201T0800Z", "20261201T0800Z"])
                .is_err()
        );
        // An ESP with no directories to sync has nothing to sync; one whose
        // directory does not open is said.
        Esp::at(&directory.path().join("nowhere"))
            .settled()
            .expect("nothing to sync");
        mode(&images, 0o000);
        let unsynced = esp.settled();
        mode(&images, 0o755);
        let unsynced = unsynced.expect_err("unopened");
        assert!(
            unsynced.to_string().starts_with("syncing"),
            "{}",
            atomos_error::said(&unsynced)
        );
    }

    #[test]
    fn a_version_that_runs_counted_is_on_trial_and_one_blessed_is_not() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = Esp::at(directory.path());
        let (_, listed) = laid_out(directory.path());
        for name in [
            "atomos_20261213T1200Z+2-1.conf",
            "atomos_20261213T1200Z-setup.conf",
            "atomos_20261201T0800Z.conf",
        ] {
            std::fs::write(listed.join(name), b"title atomos\n").expect("written");
        }
        assert!(esp.on_trial("20261213T1200Z").expect("asked"));
        assert!(!esp.on_trial("20261201T0800Z").expect("asked"));
        assert!(!esp.on_trial("20261101T0800Z").expect("asked"));
        // Ranked below a new version, its boots to count but none counted:
        // not on trial, as no boot started it so.
        esp.ranked_below("20261201T0800Z").expect("ranked");
        assert!(!esp.on_trial("20261201T0800Z").expect("asked"));
        // All its tries and none counted, as put in place, is no trial
        // either; one counted done is, however it is spelled -- and in any
        // case, as FAT keeps what systemd-boot writes.
        for name in [
            "atomos_20261215T1200Z+3-0.conf",
            "atomos_20261216T1200Z+3-01.conf",
            "ATOMOS_20261217T1200Z+1-2.CONF",
        ] {
            std::fs::write(listed.join(name), b"title atomos\n").expect("written");
        }
        assert!(!esp.on_trial("20261215T1200Z").expect("asked"));
        assert!(esp.on_trial("20261216T1200Z").expect("asked"));
        assert!(esp.on_trial("20261217T1200Z").expect("asked"));
        // A directory that does not list is said.
        mode(&listed, 0o300);
        let unlisted = esp.on_trial("20261213T1200Z");
        mode(&listed, 0o755);
        assert!(
            unlisted.is_err_and(|error| error.to_string().starts_with("listing")),
            "unlisted"
        );
    }

    #[test]
    fn a_version_with_no_try_left_is_not_tried_again_however_its_count_is_spelled() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = Esp::at(directory.path());
        let (_, listed) = laid_out(directory.path());
        // As `systemd-bless-boot bad` writes a count with none done, and as
        // systemd-boot reads noughts before a number: ranked last as any
        // count with no try left.
        for name in [
            "atomos_20261111T0800Z+0.conf",
            "atomos_20261112T0800Z+00-3.conf",
            "atomos_20261113T0800Z+1-2.conf",
        ] {
            std::fs::write(listed.join(name), b"title atomos\n").expect("written");
        }
        assert!(esp.failed("20261111T0800Z").expect("asked"));
        assert!(esp.failed("20261112T0800Z").expect("asked"));
        assert!(!esp.failed("20261113T0800Z").expect("asked"));
    }

    #[test]
    fn the_version_that_runs_is_given_one_boot_to_count_below_a_new_one_and_back() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = Esp::at(directory.path());
        let (_, listed) = laid_out(directory.path());
        std::fs::write(listed.join("atomos_20261201T0800Z.conf"), b"title good\n")
            .expect("written");
        assert!(esp.counts_none("20261201T0800Z").expect("asked"));
        esp.ranked_below("20261201T0800Z").expect("ranked");
        assert!(!esp.counts_none("20261201T0800Z").expect("asked"));
        assert_eq!(
            std::fs::read(listed.join("atomos_20261201T0800Z+1.conf")).expect("counted"),
            b"title good\n"
        );
        // Counting already, it is left as it is; and a version with no
        // entry here is nothing to rank.
        esp.ranked_below("20261201T0800Z").expect("as it was");
        esp.ranked_below("20261101T0800Z").expect("nothing");
        assert_eq!(names_in(&listed), ["atomos_20261201T0800Z+1.conf"]);
        // A write that failed after it gives its name back; and nothing
        // where it counted a boot since, or where its name is back already.
        esp.unranked("20261201T0800Z").expect("given back");
        assert_eq!(names_in(&listed), ["atomos_20261201T0800Z.conf"]);
        esp.unranked("20261201T0800Z").expect("as it was");
        std::fs::write(listed.join("atomos_20261101T0800Z+0-1.conf"), b"x").expect("written");
        esp.unranked("20261101T0800Z").expect("counted a boot");
        assert!(listed.join("atomos_20261101T0800Z+0-1.conf").exists());
        // Under both names -- a rename a power cut stopped, which a start
        // makes one: neither is touched.
        std::fs::write(listed.join("atomos_20261201T0800Z+1.conf"), b"x").expect("written");
        let twice = esp.ranked_below("20261201T0800Z").expect_err("both names");
        assert!(
            matches!(twice, Error::Twice { .. }),
            "{}",
            atomos_error::said(&twice)
        );
        assert!(
            twice.to_string().contains("a rename cut short"),
            "{}",
            atomos_error::said(&twice)
        );
        esp.unranked("20261201T0800Z").expect("left");
        assert_eq!(
            names_in(&listed),
            [
                "atomos_20261101T0800Z+0-1.conf",
                "atomos_20261201T0800Z+1.conf",
                "atomos_20261201T0800Z.conf"
            ]
        );
        // A directory it cannot rename in.
        std::fs::write(listed.join("atomos_20261110T0800Z.conf"), b"x").expect("written");
        mode(&listed, 0o555);
        let refused = esp.ranked_below("20261110T0800Z");
        mode(&listed, 0o755);
        let refused = refused.expect_err("read-only");
        assert!(
            refused.to_string().starts_with("counting the boots of"),
            "{}",
            atomos_error::said(&refused)
        );
        moved(
            Name::path(&listed.join("atomos_20261110T0800Z.conf")),
            Name::path(&listed.join("atomos_20261110T0800Z+1.conf")),
            Existing::Refused,
        )
        .expect("renamed");
        mode(&listed, 0o555);
        let refused = esp.unranked("20261110T0800Z");
        mode(&listed, 0o755);
        let refused = refused.expect_err("read-only");
        assert!(
            refused.to_string().starts_with("counting no boots of"),
            "{}",
            atomos_error::said(&refused)
        );
    }

    #[test]
    fn a_staged_uki_s_alias_and_a_version_s_are_aliases_and_nothing_else_is() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = Esp::at(directory.path());
        let (images, listed) = laid_out(directory.path());
        for name in [
            "20261~1.NEW",
            "ATOMOS~1.EFI",
            "atomos_20261201T0800Z.efi",
            "20261201T0800Z.new",
            "FEDORA~1.EFI",
        ] {
            std::fs::write(images.join(name), b"MZ").expect("written");
        }
        for name in ["ATOMOS~1.CON", "atomos_20261201T0800Z.conf", "DEBIAN~1.CON"] {
            std::fs::write(listed.join(name), b"title x\n").expect("written");
        }
        assert_eq!(
            esp.aliased(),
            [
                images.join("20261~1.NEW"),
                images.join("ATOMOS~1.EFI"),
                listed.join("ATOMOS~1.CON")
            ]
        );
    }

    /// Verifies: an install's staged entry a cut left -- the version's UKI
    /// renamed in place, its entry not -- keeps the update from writing,
    /// and once the start's repair takes away the names it takes away
    /// (`atomos_init::esp::STAGED_ENTRIES`), no longer does (setupentry
    /// review, finding 5). Technique: scenario through the filesystem.
    /// Oracle: specification.
    #[test]
    fn an_install_s_staged_entry_keeps_the_update_from_writing_until_a_start_repairs_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = Esp::at(directory.path());
        let (_, listed) = laid_out(directory.path());
        a_version(directory.path(), "20261201T0800Z", "");
        for name in atomos_init::esp::STAGED_ENTRIES {
            std::fs::write(listed.join(name), b"title atomos\n").expect("written");
        }
        assert_eq!(
            esp.aliased(),
            atomos_init::esp::STAGED_ENTRIES
                .map(|name| listed.join(name))
                .to_vec()
        );
        for name in atomos_init::esp::STAGED_ENTRIES {
            std::fs::remove_file(listed.join(name)).expect("taken away, as the start does");
        }
        assert_eq!(esp.aliased(), Vec::<PathBuf>::new());
    }

    /// Requirement: decisions 0067 and 0078 -- the updater reads the
    /// boot's state as a version on trial by the one reader PID 1 and the
    /// trial's generator ask, over the entries the mounted ESP lists.
    /// Technique: state transition through the filesystem -- never counted,
    /// on trial with a try left, on trial with none, marked good, marked
    /// bad, renamed by another -- and the three it cannot be read in.
    /// Oracle: `atomos_init::esp::trial`'s decision table, one row of each
    /// state.
    #[test]
    fn a_boot_s_state_on_trial_is_read_from_the_entries_the_esp_lists() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = Esp::at(directory.path());
        let (_, listed) = laid_out(directory.path());
        let laid = |names: &[&str]| {
            for entry in std::fs::read_dir(&listed).expect("listed") {
                std::fs::remove_file(entry.expect("an entry").path()).expect("taken away");
            }
            for name in names {
                std::fs::write(listed.join(name), b"title atomos\n").expect("written");
            }
        };
        let read = |name: &str| esp.trial(Some(&counted_in("loader\\entries", name)));
        assert_eq!(esp.trial(None).expect("read"), Trial::Uncounted);
        // The new version's last try, the version before ranked below it:
        // the machine starts again into the version before. Setup's entries
        // beside them count nothing.
        laid(&[
            "atomos_2+0-3.conf",
            "atomos_2-setup.conf",
            "atomos_1+1.conf",
        ]);
        assert_eq!(read("atomos_2+0-3.conf").expect("read"), Trial::Restarted);
        // Its fallback boot, its one try counted: none left anywhere --
        // Setup's entry none either.
        laid(&[
            "atomos_2+0-3.conf",
            "atomos_1+0-1.conf",
            "atomos_1-setup.conf",
        ]);
        assert_eq!(read("atomos_1+0-1.conf").expect("read"), Trial::Exhausted);
        laid(&["atomos_2.conf", "atomos_1+1.conf"]);
        assert_eq!(read("atomos_2+2-1.conf").expect("read"), Trial::Good);
        laid(&["atomos_2+0-1.conf"]);
        assert_eq!(read("atomos_2+2-1.conf").expect("read"), Trial::Bad);
        laid(&["atomos_3+3-0.conf", "atomos_2+1.conf"]);
        assert_eq!(read("atomos_2+2-1.conf").expect("read"), Trial::Renamed);
        // A name that carries no count: refused, the reader's reason said.
        let refused = read("atomos_2.conf").expect_err("no count");
        assert!(matches!(
            refused,
            Error::Trial(trial::Error::Countless { .. })
        ));
        assert_eq!(
            refused.to_string(),
            "the boot loader counts this boot's try in /loader/entries/atomos_2.conf, whose name \
             carries no count systemd-boot reads: the boot's state as a version on trial is not \
             known"
        );
        // A file counted elsewhere -- a UKI of its own, as systemd-boot
        // counts one in `/EFI/Linux/` -- is no version's entry.
        let elsewhere = esp
            .trial(Some(&counted_in("EFI\\Linux", "atomos_2+2-1.efi")))
            .expect_err("elsewhere");
        assert!(
            matches!(elsewhere, Error::Trial(trial::Error::Elsewhere { .. })),
            "{}",
            atomos_error::said(&elsewhere)
        );
        // A directory that does not list.
        mode(&listed, 0o300);
        let unlisted = read("atomos_2+0-1.conf");
        mode(&listed, 0o755);
        assert!(
            unlisted.is_err_and(|error| error.to_string().starts_with("listing")),
            "unlisted"
        );
    }

    /// The file `LoaderBootCountPath` names as systemd-boot sets it for
    /// `name` in `directory`: `\<directory>\<name>`.
    fn counted_in(directory: &str, name: &str) -> atomos_init::slot::CountedFile {
        let mut variable = vec![7, 0, 0, 0];
        for unit in format!("\\{directory}\\{name}").encode_utf16().chain([0]) {
            variable.extend_from_slice(&unit.to_le_bytes());
        }
        atomos_init::slot::counted_file(&variable).expect("a file")
    }

    /// Verifies: tidying never takes away either name of a system entry a
    /// cut rename left under two (setupentry review, finding 2): the names
    /// may share their clusters, and taking one away would free what the
    /// other names. Technique: scenario through the filesystem -- uncounted
    /// and counted, and two counts. Oracle: specification -- the module's
    /// rule for a UKI and its staged copy.
    #[test]
    fn a_system_entry_under_two_names_keeps_both_and_is_said() {
        for (one, other) in [("", "+1"), ("+1", "+0-1")] {
            let directory = tempfile::tempdir().expect("a directory");
            let esp = Esp::at(directory.path());
            let (images, listed) = laid_out(directory.path());
            a_version(directory.path(), "20261201T0800Z", "");
            a_version(directory.path(), "20261110T0800Z", one);
            let twice = listed.join(format!("atomos_20261110T0800Z{other}.conf"));
            std::fs::copy(
                listed.join(format!("atomos_20261110T0800Z{one}.conf")),
                &twice,
            )
            .expect("a second name");
            let kept = ["20261201T0800Z", "20261201T0800Z"];
            let tidied = esp.tidied(kept);
            let mut left = vec![
                format!("atomos_20261110T0800Z{one}.conf"),
                format!("atomos_20261110T0800Z{other}.conf"),
                "atomos_20261201T0800Z-setup.conf".to_owned(),
                "atomos_20261201T0800Z.conf".to_owned(),
            ];
            left.sort();
            assert_eq!(names_in(&listed), left);
            // Its UKI taken away, the two names start nothing.
            assert!(!images.join("atomos_20261110T0800Z.efi").exists());
            let said: Vec<String> = tidied
                .iter()
                .filter_map(|tidied| tidied.as_ref().err())
                .map(ToString::to_string)
                .collect();
            assert_eq!(said.len(), 1, "{said:?}");
            assert!(
                said[0].starts_with("the system entry of 20261110T0800Z is on the ESP as"),
                "{said:?}"
            );
            // Kept, it is neither touched nor said.
            let tidied = esp.tidied(["20261110T0800Z", "20261201T0800Z"]);
            assert!(tidied.iter().all(Result::is_ok), "{tidied:?}");
            assert!(twice.exists());
        }
    }

    #[test]
    fn a_staged_file_goes_unless_its_version_s_uki_is_beside_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = Esp::at(directory.path());
        let (images, listed) = laid_out(directory.path());
        // A write cut short before its rename; one cut short in it, both
        // names there; the running version's UKI.
        a_version(directory.path(), "20261110T0800Z", "+3-0");
        a_version(directory.path(), "20261201T0800Z", "");
        for name in ["20261101T0800Z.new", "20261110T0800Z.new"] {
            std::fs::write(images.join(name), b"MZ").expect("written");
        }
        assert!(esp.doubled("20261110T0800Z"));
        assert!(!esp.doubled("20261201T0800Z"));
        // Kept, the pair is left as it is.
        let doubled = |tidied: &[Result<PathBuf, super::Error>]| -> Vec<String> {
            tidied
                .iter()
                .filter_map(|tidied| tidied.as_ref().err())
                .map(ToString::to_string)
                .collect()
        };
        let tidied = esp.tidied(["20261110T0800Z", "20261201T0800Z"]);
        assert!(!images.join("20261101T0800Z.new").exists());
        assert!(images.join("atomos_20261110T0800Z.efi").exists());
        let said = doubled(&tidied);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].starts_with("the UKI of 20261110T0800Z is on the ESP under its name"),
            "{said:?}"
        );
        // Not kept -- its slot about to be written over -- its entries
        // taken away and its UKI renamed aside, neither of the UKI's names
        // taken away; and so again.
        let aside = images.join("20261110T0800Z.doubled");
        for _ in 0..2 {
            let tidied = esp.tidied(["20261201T0800Z", "20261201T0800Z"]);
            assert!(images.join("20261110T0800Z.new").exists(), "left whole");
            assert!(!images.join("atomos_20261110T0800Z.efi").exists());
            assert_eq!(std::fs::read(&aside).expect("aside"), b"MZ");
            assert!(esp.doubled("20261110T0800Z"));
            assert!(images.join("atomos_20261201T0800Z.efi").exists());
            assert_eq!(
                names_in(&listed),
                [
                    "atomos_20261201T0800Z-setup.conf",
                    "atomos_20261201T0800Z.conf"
                ]
            );
            assert_eq!(doubled(&tidied).len(), 1);
        }
        // A UKI that cannot be renamed aside is said.
        std::fs::remove_file(&aside).expect("taken away");
        std::fs::write(images.join("atomos_20261110T0800Z.efi"), b"MZ").expect("written");
        mode(&images, 0o555);
        let tidied = esp.tidied(["20261201T0800Z", "20261201T0800Z"]);
        mode(&images, 0o755);
        let said = doubled(&tidied);
        assert!(
            said.iter().any(|said| said.starts_with("renaming aside")),
            "{said:?}"
        );
    }

    #[test]
    fn a_version_refused_is_not_tried_again_and_the_newest_refusals_are_kept() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = Esp::at(directory.path());
        assert!(!esp.failed("20261213T1200Z").expect("asked"));
        esp.refuse("20261213T1200Z").expect("noted");
        esp.refuse("20261213T1200Z").expect("noted once");
        assert!(esp.failed("20261213T1200Z").expect("asked"));
        assert!(!esp.failed("20261214T1200Z").expect("asked"));
        for day in 10..30 {
            esp.refuse(&format!("202612{day}T0000Z")).expect("noted");
        }
        let kept = std::fs::read_to_string(directory.path().join(super::REFUSED)).expect("there");
        assert_eq!(kept.lines().count(), super::REFUSED_KEPT);
        assert!(
            !esp.failed("20261213T1200Z").expect("asked"),
            "the oldest go"
        );
        assert!(esp.failed("20261229T0000Z").expect("asked"));
        // A list that does not read is said, and nothing written over it.
        let blocked = Esp::at(&directory.path().join("blocked"));
        std::fs::create_dir_all(directory.path().join("blocked").join(super::REFUSED))
            .expect("a directory in its place");
        assert!(blocked.failed("20261213T1200Z").is_err());
        assert!(blocked.refuse("20261213T1200Z").is_err());
        // An ESP with no UKIs' directory: nothing to tidy.
        assert!(
            Esp::at(&directory.path().join("bare"))
                .tidied(["a", "b"])
                .is_empty()
        );
        assert_eq!(
            Path::new(super::REFUSED).parent(),
            Some(Path::new(super::REFUSED_IN))
        );
        // The ESP's own directory, spelled as the UKIs' is: one on FAT,
        // which matches names in any case.
        assert!(super::REFUSED_IN.eq_ignore_ascii_case(disk::BOOT_IMAGES));
        // A directory it cannot write in: read as empty, and not written.
        let shut = directory.path().join("shut");
        std::fs::create_dir_all(shut.join(super::REFUSED_IN)).expect("a directory");
        mode(&shut.join(super::REFUSED_IN), 0o500);
        let unwritten = Esp::at(&shut).refuse("20261213T1200Z");
        mode(&shut.join(super::REFUSED_IN), 0o700);
        assert!(
            matches!(
                unwritten,
                Err(Error::Io {
                    what: "writing",
                    ..
                })
            ),
            "{unwritten:?}"
        );
    }

    /// `text` as efivarfs gives a variable of systemd-boot's holding it.
    fn variable(text: &str) -> Vec<u8> {
        let mut out = vec![7, 0, 0, 0];
        for unit in text.encode_utf16().chain([0]) {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    }

    #[test]
    fn an_entry_named_to_the_boot_loader_other_than_the_newest_is_a_pin() {
        let temporary = tempfile::tempdir().expect("a directory");
        let (esp, efivars) = (temporary.path().join("efi"), temporary.path().join("vars"));
        std::fs::create_dir_all(esp.join("loader")).expect("made");
        std::fs::create_dir_all(&efivars).expect("made");
        let at = Esp::at(&esp);
        assert_eq!(at.pinned(&efivars), None, "nothing named");
        // No directory of UKIs or entries: no alias in them.
        assert_eq!(at.aliased(), Vec::<PathBuf>::new());
        // In loader.conf: the last `default` is the one read.
        let conf = esp.join("loader/loader.conf");
        for (said, pinned) in [
            ("timeout 3\n", None),
            ("default atomos_*\n", None),
            ("default *\n", None),
            // atomos's own: every system entry, never Setup's.
            ("default atomos_*[0-9]?.conf\n", None),
            // Folded to lower case, as systemd-boot folds it, it misses the
            // counted entry of a new version, whose ID keeps its capitals.
            (
                "default ATOMOS_????????T????Z*\n",
                Some("ATOMOS_????????T????Z*"),
            ),
            ("default atomos_*[a-y]?.conf\n", Some("atomos_*[a-y]?.conf")),
            ("default *.conf\n", None),
            ("default @saved\n", Some("@saved")),
            (
                "default atomos_20261201T0800Z.conf\n",
                Some("atomos_20261201T0800Z.conf"),
            ),
            ("default *-setup.conf\n", Some("*-setup.conf")),
            ("default debian*\n", Some("debian*")),
            ("default @saved\ndefault atomos_*\n", None),
            ("default\n", Some("")),
        ] {
            std::fs::write(&conf, said).expect("written");
            assert_eq!(
                at.pinned(&efivars).map(|pin| pin.entry),
                pinned.map(str::to_owned),
                "{said}"
            );
        }
        std::fs::write(&conf, "default @saved\n").expect("written");
        assert!(
            at.pinned(&efivars)
                .expect("pinned")
                .by
                .contains("loader.conf")
        );
        // The firmware's variables come first: the next start's, then the
        // default; one that is empty, or names every version, is none.
        std::fs::remove_file(&conf).expect("taken away");
        let default = efivars.join(atomos_init::slot::LOADER_ENTRY_DEFAULT);
        let one_shot = efivars.join(atomos_init::slot::LOADER_ENTRY_ONE_SHOT);
        std::fs::write(&default, variable("")).expect("written");
        assert_eq!(at.pinned(&efivars), None);
        std::fs::write(&default, variable("atomos_*")).expect("written");
        assert_eq!(at.pinned(&efivars), None);
        std::fs::write(&default, variable("atomos_20261201T0800Z.conf")).expect("written");
        let pin = at.pinned(&efivars).expect("pinned");
        assert_eq!(
            (pin.by.as_str(), pin.entry.as_str()),
            (
                "the firmware's variable LoaderEntryDefault",
                "atomos_20261201T0800Z.conf"
            )
        );
        // atomos Setup started once, as a person asks of systemd-boot: a pin
        // of that one start.
        std::fs::write(&one_shot, variable("atomos_20261201T0800Z-setup.conf")).expect("written");
        assert_eq!(
            at.pinned(&efivars).expect("pinned").entry,
            "atomos_20261201T0800Z-setup.conf"
        );
        std::fs::write(&one_shot, variable("windows.conf")).expect("written");
        assert_eq!(at.pinned(&efivars).expect("pinned").entry, "windows.conf");
        // A variable that holds no text is none.
        std::fs::write(&one_shot, [7, 0, 0]).expect("written");
        assert_eq!(
            at.pinned(&efivars).expect("pinned").entry,
            "atomos_20261201T0800Z.conf"
        );
    }

    #[test]
    fn a_uki_that_is_not_the_manifest_s_leaves_nothing_on_the_esp() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = Esp::at(directory.path());
        let mut wrong = held(b"MZ, signed");
        wrong.sha256 = [0; 32];
        let refused = esp
            .stage("20261213T1200Z", wrong, &mut &b"MZ, signed"[..])
            .expect_err("not the manifest's");
        assert!(
            matches!(refused, Error::Unheld(Unheld::Hash { .. })),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(!esp.staged("20261213T1200Z").exists());
        // A staged name the UKI cannot be written at -- a named pipe, which
        // has no place to write a byte at -- refused naming the step and
        // the file, and taken away.
        let staged = esp.staged("20261213T1200Z");
        std::fs::create_dir_all(esp.images()).expect("made");
        atomos_syscall::fs::mknodat(
            atomos_syscall::fs::CWD,
            &staged,
            atomos_syscall::fs::FileType::Fifo,
            atomos_syscall::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .expect("a FIFO");
        let unwritten = esp
            .stage(
                "20261213T1200Z",
                held(b"MZ, signed"),
                &mut &b"MZ, signed"[..],
            )
            .expect_err("no place to write at");
        assert!(
            unwritten
                .to_string()
                .starts_with(&format!("writing {}", staged.display())),
            "{}",
            atomos_error::said(&unwritten)
        );
        assert!(!staged.exists());
        // Nothing staged, nothing put in place.
        let missing = esp
            .put_in_place("20261213T1200Z")
            .expect_err("nothing staged");
        assert!(
            missing.to_string().contains("putting the UKI in place"),
            "{}",
            atomos_error::said(&missing)
        );
        esp.unstaged("20261213T1200Z");
        // An ESP whose directories cannot be listed: a file where they
        // would be.
        let file = directory.path().join("a-file");
        std::fs::write(&file, b"").expect("a file");
        let blocked = Esp::at(&file);
        assert!(blocked.images_of_versions().is_err());
        assert!(blocked.entries_of_versions().is_err());
        assert!(blocked.tidied(["a", "b"]).is_empty());
        assert!(
            Esp::at(&directory.path().join("nowhere"))
                .has_room(1, ["a", "b"])
                .is_err()
        );
        assert!(
            blocked
                .stage("20261213T1200Z", held(b""), &mut &b""[..])
                .is_err()
        );
    }

    /// Verifies: REQ-FILE-3 for a UKI put in place. Technique: equivalence
    /// partitioning -- the name free and taken. Oracle: specification --
    /// a taken name is refused (`AlreadyExists`), the file there left as it
    /// was, the staged one taken away, and no entry written.
    #[test]
    fn a_uki_is_never_put_in_place_over_one_under_its_name() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = Esp::at(directory.path());
        let uki = b"MZ, staged".to_vec();
        esp.stage("20261213T1200Z", held(&uki), &mut uki.as_slice())
            .expect("staged");
        let there = directory
            .path()
            .join(disk::BOOT_IMAGES)
            .join("atomos_20261213T1200Z.efi");
        std::fs::write(&there, b"MZ, in place").expect("written");
        let refused = esp.put_in_place("20261213T1200Z").expect_err("taken");
        assert!(
            matches!(
                &refused,
                Error::Io { source, .. } if source.kind() == std::io::ErrorKind::AlreadyExists
            ),
            "{}",
            atomos_error::said(&refused)
        );
        // The one there left as it was, the staged one taken away, and no
        // entry made.
        assert_eq!(std::fs::read(&there).expect("there"), b"MZ, in place");
        assert!(!esp.staged("20261213T1200Z").exists());
        assert!(!directory.path().join(entries::ENTRIES).exists());
    }
}
