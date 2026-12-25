// SPDX-License-Identifier: Apache-2.0

//! The UKI on the ESP the machine started from, mounted at `/efi`: written
//! under a name nothing starts, put in place under its version's name with
//! its boots to count, and the UKIs of versions no slot holds any more taken
//! away (decision 0067).
//!
//! Through the mount, and not beneath it as `atomos install --beside` writes
//! a shared ESP (`atomos_init::esp::shared`): here the kernel's FAT driver has
//! the filesystem mounted and keeps its table and directories in its own
//! cache, which would write what it holds over anything written to the
//! partition behind it -- what `--beside` refuses a mounted ESP for. So the
//! order is the same and the writer is the kernel's: the file written whole
//! and synced first, under a name systemd-boot does not take for a UKI, read
//! back past the kernel's cache, then renamed and the directory synced.
//!
//! A rename on FAT is not one step: the driver writes the new name's
//! entries -- a long name takes several -- and then marks the old ones
//! deleted, so a power cut between the two leaves both names, each pointing
//! at the same clusters. The file is whole under either, as it was synced
//! before; but taking one name away would free clusters the other still
//! names. So neither name of such a pair is ever taken away, and its
//! version never staged again -- its UKI is in place ([`Esp::in_place`]).
//! A staged file is taken away only where no UKI of its version is beside
//! it; a version with both is left and said ([`Error::Doubled`]), and where
//! its slot is to be written over, its UKI is renamed aside -- a rename
//! frees nothing -- so that it starts nothing ([`DOUBLED`]). The two are
//! made one at the next start, by `atomos-init`, before the ESP is mounted.

use std::io::{Read, Write as _};
use std::path::{Path, PathBuf};

use atomos_brake::clock::Reading;
use atomos_brake::ledger::Ledger;
use atomos_image::disk;
use atomos_init::esp::boot_count::{self, Count};
use atomos_init::esp::trial::{self, Trial};
use atomos_syscall_process::replacement::{Attributes, Existing, Name, Replacement, moved};

use crate::manifest::Held;
use crate::prefix::{self, Begun, Prefix};

/// Where the versions the writer does not try again are kept on the ESP: one
/// a line, each one whose bytes were not the manifest's.
pub const REFUSED: &str = "EFI/atomos/update-refused";

/// The directory [`REFUSED`] is in.
const REFUSED_IN: &str = "EFI/atomos";

/// Where the velocity brake's ledger is kept on the ESP (decision 0097):
/// every decision this machine made of a publish's acts, chained -- on the
/// ESP, which every machine that takes updates has and the writer alone
/// writes, so that a restart reads it again, a pool or none.
pub const LEDGER: &str = "EFI/atomos/brake-ledger";

/// How the name a new ledger is written under begins, in [`LEDGER`]'s
/// directory, where the file system has no unnamed file -- FAT has none.
pub const LEDGER_STAGING: &str = ".brake-ledger-";

/// Where a ledger that did not read is put aside, as it was.
pub const LEDGER_ASIDE: &str = "EFI/atomos/brake-ledger.unread";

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

/// The count of the UKI at `path`, as its name carries it and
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
    /// A version's UKI under two names, one counting boots and one not.
    #[error(
        "the UKI of {version} is on the ESP as {} and as {} -- a rename cut short -- and the \
         two may share their clusters: neither is renamed or taken away, and the machine's \
         next start makes the two one before the ESP is mounted",
        uncounted.display(),
        counted.display()
    )]
    Twice {
        /// The version.
        version: String,
        /// Its name that counts no boots.
        uncounted: PathBuf,
        /// Its name that does.
        counted: PathBuf,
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
    /// UKI under a count ([`Esp::trial`]).
    #[error(transparent)]
    Trial(#[from] trial::Error),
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

/// Where systemd-boot reads its own settings on the ESP.
const LOADER_CONF: &str = "loader/loader.conf";

/// Whether `pattern`, as systemd-boot matches an entry's name to it -- `*`
/// any run of characters, `?` any one -- names every version's UKI, the
/// newest among them: one that leaves the choice to the versions' order.
fn every_version_s(pattern: &str) -> bool {
    fn matched(pattern: &[u8], name: &[u8]) -> bool {
        match (pattern.split_first(), name.split_first()) {
            (None, None) => true,
            (Some((b'*', rest)), _) => {
                matched(rest, name)
                    || name
                        .split_first()
                        .is_some_and(|(_, name)| matched(pattern, name))
            }
            (Some((b'?', rest)), Some((_, name))) => matched(rest, name),
            (Some((wanted, rest)), Some((found, name))) => {
                wanted.eq_ignore_ascii_case(found) && matched(rest, name)
            }
            _ => false,
        }
    }
    ["atomos_20000101T0000Z.efi", "atomos_99991231T2359Z.efi"]
        .iter()
        .all(|name| matched(pattern.as_bytes(), name.as_bytes()))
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

    /// Where the UKI of `version` is written before it is put in place:
    /// `EFI/Linux/<version>.new`, which systemd-boot does not take for one.
    #[must_use]
    pub fn staged(&self, version: &str) -> PathBuf {
        self.images().join(format!("{version}.new"))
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

    /// The UKIs [`Self::tidied`] takes away, keeping `kept`'s.
    fn taken_away_by_tidying(&self, kept: [&str; 2]) -> Vec<PathBuf> {
        let staged = self.staged_files();
        let unpaired = |version: &str| !staged.iter().any(|(of, _)| of == version);
        let mut gone: Vec<PathBuf> = self
            .images_of_versions()
            .unwrap_or_default()
            .into_iter()
            .filter(|(version, _)| !kept.contains(&version.as_str()) && unpaired(version))
            .map(|(_, path)| path)
            .collect();
        // A UKI renamed aside whose staged copy is gone -- made one with it
        // at a start, or taken away -- has a name of its own, and goes.
        gone.extend(
            self.aside_files()
                .into_iter()
                .filter(|(version, _)| unpaired(version))
                .map(|(_, path)| path),
        );
        // And the manifest of each version whose UKI goes: what proves a
        // version that is no longer there.
        gone.extend(
            self.manifests_of_versions()
                .into_iter()
                .filter(|(version, _)| !kept.contains(&version.as_str()) && unpaired(version))
                .map(|(_, path)| path),
        );
        gone
    }

    /// The manifests on it, by version: each file of `EFI/Linux/` named
    /// `atomos_<version>.manifest` ([`disk::boot_manifest`]), in any case.
    fn manifests_of_versions(&self) -> Vec<(String, PathBuf)> {
        let Ok(listed) = std::fs::read_dir(self.images()) else {
            return Vec::new();
        };
        let ending = format!(".{}", disk::MANIFEST);
        let mut found: Vec<(String, PathBuf)> = listed
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let name = entry.file_name().into_string().ok()?.to_ascii_lowercase();
                let version = disk::version_of(name.strip_suffix(&ending)?)?;
                Some((version.to_ascii_uppercase(), entry.path()))
            })
            .collect();
        found.sort();
        found
    }

    /// The manifest `text` an administrator signed for `version`, kept
    /// beside its UKI ([`disk::boot_manifest`]) and synced, with the
    /// directory: what proves the version the UKI is once it runs
    /// ([`crate::proof`], decision 0078). Written before the UKI is put in
    /// place, under its own name rather than staged and renamed: one cut
    /// short reads as no manifest and proves nothing, and no UKI of the
    /// version is in place beside it yet -- the next pass writes it whole
    /// again. Written over where it is there: a write of the version tried
    /// again.
    ///
    /// # Errors
    ///
    /// [`Error::Io`].
    pub fn keep_manifest(&self, version: &str, text: &str) -> Result<PathBuf, Error> {
        let path = self.at.join(disk::boot_manifest(version));
        std::fs::create_dir_all(self.images()).map_err(io("making", &self.images()))?;
        std::fs::write(&path, text)
            .and_then(|()| std::fs::File::open(&path)?.sync_all())
            .map_err(io("keeping the manifest as", &path))?;
        self.settled()?;
        Ok(path)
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

    /// `EFI/Linux/` synced: what was taken away from it, or put in it, is on
    /// the disk -- before the slot a UKI taken away started is written
    /// over, and before a UKI put in place is said to be.
    ///
    /// # Errors
    ///
    /// [`Error::Io`].
    pub fn settled(&self) -> Result<(), Error> {
        let directory = self.images();
        std::fs::File::open(&directory)
            .and_then(|opened| opened.sync_all())
            .map_err(io("syncing", &directory))
    }

    /// Whether the UKI of `version` has boots counted on it: a version on
    /// trial, which systemd-boot started counted -- renaming it
    /// `+<left>-<done>` as it does -- and `systemd-bless-boot` has not
    /// marked good. While the version that runs is, nothing is written --
    /// the slot it would write is the one the machine falls back to. A count
    /// with no boot on it ([`Count::on_trial`]) -- `+1`, the one
    /// [`Self::ranked_below`] gives the version a new one falls back to, or
    /// `+3-0`, which atomos Setup gives back where its start was the
    /// version's first -- no boot started so.
    ///
    /// # Errors
    ///
    /// As [`Self::images_of_versions`].
    pub fn on_trial(&self, version: &str) -> Result<bool, Error> {
        Ok(self
            .images_of_versions()?
            .iter()
            .any(|(of, path)| of == version && count_of(path).is_some_and(Count::on_trial)))
    }

    /// The UKI of `version` -- the one that runs, which a new version falls
    /// back to -- given its fallback boot to count,
    /// `atomos_<version>+1.efi` ([`Count::fallback`]), where it is marked
    /// good and so counts none, and the directory synced; nothing where it
    /// counts them already. Done once the new version is in place
    /// ([`Self::put_in_place`]), as systemd-boot 257 ranks an entry that
    /// counts no boots above one that does where their sort keys and
    /// versions are the same -- and atomos's UKIs all say Debian's version,
    /// a version of atomos's being in no byte of them (Q-325): the new
    /// version, on trial, would never be started (measured on the stage-3
    /// disk, 2026-12-14). Among entries that count, the newest name is
    /// started first, and one with no tries left last: the new version three
    /// times, then this one. Its fallback boot counts its one try, and
    /// `systemd-bless-boot` marks it good again once it completes.
    ///
    /// Last, as a rename on FAT is two writes the disk may keep in either
    /// order: cut by a power cut between them, the new version's UKI is in
    /// place and whole, and the machine starts one or the other -- the
    /// running one, where the rename did not happen, which the next pass
    /// ranks below ([`crate::written::Newest::Unranked`]).
    ///
    /// # Errors
    ///
    /// [`Error::Twice`] where the version's UKI is here under a name that
    /// counts and one that does not -- a rename cut short, which a start
    /// repairs -- and [`Error::Io`]: the directory unread, the rename or the
    /// sync refused.
    pub fn ranked_below(&self, version: &str) -> Result<(), Error> {
        let (uncounted, counted) = self.names_of(version)?;
        let Some(uncounted) = uncounted else {
            return Ok(());
        };
        if let Some(counted) = counted {
            return Err(Error::Twice {
                version: version.to_owned(),
                uncounted,
                counted,
            });
        }
        let ranked = self.counted_as(version, Some(Count::fallback()));
        moved(
            Name::path(&uncounted),
            Name::path(&ranked),
            Existing::Refused,
        )
        .map_err(io("counting the boots of", &ranked))?;
        self.settled()
    }

    /// [`Self::ranked_below`] undone where a write fails after it: the UKI
    /// of `version` counting its one boot and none counted yet --
    /// `atomos_<version>+1.efi` -- named again as one that counts none, and
    /// the directory synced, so that its next start is no trial. Nothing
    /// where it is named otherwise.
    ///
    /// # Errors
    ///
    /// [`Error::Io`]: the rename or the sync refused.
    pub fn unranked(&self, version: &str) -> Result<(), Error> {
        let ranked = self.counted_as(version, Some(Count::fallback()));
        if !ranked.is_file() || self.names_of(version)?.0.is_some() {
            return Ok(());
        }
        let uncounted = self.counted_as(version, None);
        moved(
            Name::path(&ranked),
            Name::path(&uncounted),
            Existing::Refused,
        )
        .map_err(io("counting no boots of", &uncounted))?;
        self.settled()
    }

    /// Whether the UKI of `version` is here under a name that counts no
    /// boots: marked good, as the version that runs is until a new one is
    /// put in place and it is ranked below it.
    ///
    /// # Errors
    ///
    /// As [`Self::images_of_versions`].
    pub fn counts_none(&self, version: &str) -> Result<bool, Error> {
        Ok(self.names_of(version)?.0.is_some())
    }

    /// The UKI of `version` under the name that counts no boots, and under
    /// one that does, where each is here.
    fn names_of(&self, version: &str) -> Result<(Option<PathBuf>, Option<PathBuf>), Error> {
        let mut names = (None, None);
        for (of, path) in self.images_of_versions()? {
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

    /// Where the UKI of `version` is with `count` -- `+3-0`, `+1`, or none
    /// -- in its name.
    fn counted_as(&self, version: &str, count: Option<Count>) -> PathBuf {
        let name = disk::boot_image(version);
        let count = count.map_or_else(String::new, |count| count.to_string());
        self.at
            .join(format!("{}{count}.efi", name.trim_end_matches(".efi")))
    }

    /// The state of the boot that runs as a version on trial, counted in the
    /// file `counted` names -- systemd-boot's `LoaderBootCountPath`, as
    /// [`atomos_init::slot::counted_file`] reads it, none where the boot is
    /// not counted -- read by the one reader PID 1 and the trial's generator
    /// ask too ([`Trial::of`]) over the names of the versions' UKIs here:
    /// whether `atomos-update trial` starts the machine again (decision
    /// 0067), and whether `atomos-update marked-good` finds the version
    /// marked good, which the minimum is raised to (decision 0078). An
    /// uncounted boot lists nothing.
    ///
    /// # Errors
    ///
    /// [`Error::Trial`] where the file is no version's UKI under a count,
    /// and [`Error::Io`] where the UKIs' directory does not list.
    pub fn trial(&self, counted: Option<&atomos_init::slot::CountedFile>) -> Result<Trial, Error> {
        let names: Vec<String> = match counted {
            None => Vec::new(),
            Some(_) => std::fs::read_dir(self.images())
                .map_err(io("listing", &self.images()))?
                .filter_map(Result::ok)
                .filter_map(|entry| entry.file_name().into_string().ok())
                .collect(),
        };
        Ok(Trial::of(counted, &names)?)
    }

    /// The UKIs on it of every version, by version: each file of
    /// `EFI/Linux/` named `atomos_<version>`, with or without its boots to
    /// count, `.efi`.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] where the directory could not be read.
    pub fn images_of_versions(&self) -> Result<Vec<(String, PathBuf)>, Error> {
        let directory = self.images();
        let listed = match std::fs::read_dir(&directory) {
            Ok(listed) => listed,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(source) => {
                return Err(Error::Io {
                    what: "listing",
                    path: directory,
                    source,
                });
            }
        };
        // In any case, as FAT matches names and systemd-boot may write
        // them: a version is a moment, written in capitals.
        let mut found: Vec<(String, PathBuf)> = listed
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let name = entry.file_name().into_string().ok()?.to_ascii_lowercase();
                let named = boot_count::read(&name).ok()?;
                let version = disk::version_of(named.stem())?;
                Some((version.to_ascii_uppercase(), entry.path()))
            })
            .collect();
        found.sort();
        Ok(found)
    }

    /// Whether `version` is not tried again: its UKI is here with no tries
    /// left -- it did not start, three times -- or it is one [`Self::refuse`]
    /// noted, whose bytes were not the manifest's.
    ///
    /// # Errors
    ///
    /// As [`Self::images_of_versions`], and [`Error::Io`] for a list of
    /// refused versions that is there and does not read.
    pub fn failed(&self, version: &str) -> Result<bool, Error> {
        let used_up = self.images_of_versions()?.iter().any(|(of, path)| {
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

    /// The brake's ledger as the ESP keeps it ([`LEDGER`]), for the writer:
    /// none kept yet reads as a ledger with nothing in it, which the brake
    /// holds to the machine's history and to its anchor in the TPM before
    /// it counts anything ([`crate::braked`]) -- a ledger taken away is
    /// never taken for one with nothing in it -- and one that does not read
    /// is put aside whole ([`LEDGER_ASIDE`]) and begun anew `at`, saying so
    /// ([`Ledger::anew`]), with why it did not read.
    ///
    /// # Errors
    ///
    /// [`Error::Io`].
    pub fn ledger(
        &self,
        at: Reading,
    ) -> Result<(Ledger, Option<atomos_brake::ledger::Error>), Error> {
        let path = self.at.join(LEDGER);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                return Ok((Ledger::default(), None));
            }
            Err(source) => return Err(io("reading", &path)(source)),
        };
        match Ledger::read(&bytes) {
            Ok(ledger) => Ok((ledger, None)),
            Err(unread) => {
                let aside = self.at.join(LEDGER_ASIDE);
                std::fs::write(&aside, &bytes)
                    .and_then(|()| std::fs::File::open(&aside)?.sync_all())
                    .map_err(io("putting aside the ledger that did not read as", &aside))?;
                let anew = Ledger::anew(&bytes, at);
                self.keep_ledger(&anew)?;
                Ok((anew, Some(unread)))
            }
        }
    }

    /// Whether the manifest beside `version`'s UKI is an update's -- the
    /// version written by an update, whose publish the brake's ledger holds
    /// -- rather than a build's proof an installation laid (decision 0097).
    #[must_use]
    pub fn by_update(&self, version: &str) -> bool {
        let first = format!("{}\n", crate::manifest::Purpose::Update.first_line());
        std::fs::read(self.at.join(disk::boot_manifest(version)))
            .is_ok_and(|bytes| bytes.starts_with(first.as_bytes()))
    }

    /// The brake's ledger as the ESP keeps it, for a reader that changes
    /// nothing -- a person, monitoring, the anchor's unit: none kept yet
    /// reads as a ledger with nothing in it, and one that does not read is
    /// said, never put aside.
    ///
    /// # Errors
    ///
    /// [`Error::Io`]; the inner error for a ledger that does not read.
    pub fn read_ledger(&self) -> Result<Result<Ledger, atomos_brake::ledger::Error>, Error> {
        let path = self.at.join(LEDGER);
        match std::fs::read(&path) {
            Ok(bytes) => Ok(Ledger::read(&bytes)),
            Err(source) if source.kind() == std::io::ErrorKind::NotFound => {
                Ok(Ok(Ledger::default()))
            }
            Err(source) => Err(io("reading", &path)(source)),
        }
    }

    /// The brake's ledger held for one writer's pass alone, until what this
    /// returns is dropped: an exclusive lock (`flock(2)`) on the directory
    /// the ledger is in, made where it is not there yet. Every pass that may
    /// keep the ledger reads it and keeps it under the lock, so that no two
    /// passes -- two pushes', a push's and a claim's -- each keep what they
    /// read before the other kept, and an entry of one is lost (decision
    /// 0097). A reader that changes nothing reads it without, as a ledger is
    /// renamed into place whole -- the brake's clock unit among them, which
    /// counts the TPM and writes no ledger. The lock is held for a pass's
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

    /// `ledger` kept on the ESP, under [`Self::locked`]: its content
    /// replaced whole ([`atomos_syscall_process::replacement::Replacement`]) -- written
    /// beside the one kept, synced, renamed over it, and the directory
    /// synced -- so that a power cut leaves the one before or this one, and
    /// only a rename the file system itself cut short a ledger that does not
    /// read, which holds every act until approved. FAT has no unnamed file:
    /// the new content is written under a name of its own beside it,
    /// beginning [`LEDGER_STAGING`], and what a pass cut short left so the
    /// next removes first -- under the lock, no other pass writes one.
    ///
    /// # Errors
    ///
    /// [`Error::Io`].
    pub fn keep_ledger(&self, ledger: &Ledger) -> Result<(), Error> {
        let kept = self.at.join(LEDGER);
        let directory = self.at.join(REFUSED_IN);
        std::fs::create_dir_all(&directory).map_err(io("making the directory of", &kept))?;
        for entry in std::fs::read_dir(&directory)
            .map_err(io("listing", &directory))?
            .flatten()
        {
            if entry
                .file_name()
                .as_encoded_bytes()
                .starts_with(LEDGER_STAGING.as_bytes())
            {
                let left = entry.path();
                std::fs::remove_file(&left).map_err(io("removing a ledger cut short at", &left))?;
            }
        }
        let text = ledger.text();
        // The mode FAT shows is the mount's; this is what a file system
        // with modes keeps.
        let replacement = Replacement::beside_with_prefix(
            &kept,
            Attributes::mode(0o644),
            Existing::Replaced,
            LEDGER_STAGING,
        )
        .map_err(io("keeping the ledger as", &kept))?;
        replacement
            .file()
            .write_all(text.as_bytes())
            .and_then(|()| replacement.commit())
            .map_err(io("keeping the ledger as", &kept))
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
    /// `held`, synced, and read back again: the file there, whole, and the
    /// bytes it holds.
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
            let mut file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(true)
                .open(&path)
                .map_err(io("making", &path))?;
            streamed(
                ("UKI", held),
                &mut Begun::default(),
                reader,
                |bytes, _| file.write_all(bytes).map_err(io("writing", &path)),
                Error::Asked,
            )?;
            file.sync_all().map_err(io("syncing", &path))?;
            // What is read back is the disk's, not what the kernel kept of
            // what was written; and nothing of it is kept once read
            // (measurement 0371): the UKI is in the writer's memory, and the
            // boot loader reads it from the disk.
            let dropped = |file: &std::fs::File| {
                atomos_syscall::fs::fadvise(file, 0, None, atomos_syscall::fs::Advice::DontNeed)
                    .map_err(std::io::Error::from)
                    .map_err(io("dropping from the cache", &path))
            };
            dropped(&file)?;
            let mut back = Vec::new();
            std::io::Seek::rewind(&mut file)
                .and_then(|()| file.read_to_end(&mut back))
                .map_err(io("reading back", &path))?;
            dropped(&file)?;
            hash_held("UKI", held, atomos_cryptography::digest::content(&back))?;
            Ok(back)
        })();
        if staged.is_err() {
            let _ = std::fs::remove_file(&path);
        }
        staged
    }

    /// The staged UKI of `version` put in place as
    /// `EFI/Linux/atomos_<version>+3-0.efi`, and the directory synced: from
    /// now on systemd-boot starts it, once the version that runs is ranked
    /// below it ([`Self::ranked_below`]).
    ///
    /// # Errors
    ///
    /// [`Error::Io`]; the file is taken away again under both its names,
    /// and the directory synced -- a rename that went through and a sync
    /// that did not leaves no UKI that starts the slot the writer then
    /// clears. A name that is taken is never renamed over -- a UKI of the
    /// version in place is not written again ([`Self::in_place`]) -- and is
    /// left as it is, the staged file taken away.
    pub fn put_in_place(&self, version: &str) -> Result<PathBuf, Error> {
        let staged = self.staged(version);
        let path = self.counted_as(version, Some(Count::new_version()));
        let renamed = moved(Name::path(&staged), Name::path(&path), Existing::Refused);
        let taken = renamed
            .as_ref()
            .is_err_and(|error| error.kind() == std::io::ErrorKind::AlreadyExists);
        let placed = renamed
            .map_err(io("putting the UKI in place as", &path))
            .and_then(|()| self.settled());
        if placed.is_err() {
            let _ = std::fs::remove_file(&staged);
            if !taken {
                let _ = std::fs::remove_file(&path);
            }
            let _ = self.settled();
        }
        placed.map(|()| path)
    }

    /// Whether the UKI of `version` is in place -- a file under its name,
    /// with tries left or marked good: written whole, the UKI put in place
    /// last but for the ranking. systemd-boot starts the newest version
    /// with tries left by itself once the running version counts its boots
    /// too ([`Self::ranked_below`]); that it did not, the running version
    /// ranked, means another was chosen over it -- `bootctl set-default`,
    /// or a person at its menu -- and writing it again, and starting the
    /// machine again, would only end there again.
    ///
    /// # Errors
    ///
    /// As [`Self::images_of_versions`].
    pub fn in_place(&self, version: &str) -> Result<bool, Error> {
        Ok(self
            .images_of_versions()?
            .iter()
            .any(|(of, path)| of == version && path.is_file()))
    }

    /// Whether the UKI of `version` that is in place was started: its boots
    /// counted down, or marked good -- not the name it was put in place
    /// under, all its tries left (`+3-0`), which no boot has counted.
    ///
    /// # Errors
    ///
    /// As [`Self::images_of_versions`].
    pub fn started(&self, version: &str) -> Result<bool, Error> {
        Ok(self
            .images_of_versions()?
            .iter()
            .any(|(of, path)| of == version && count_of(path) != Some(Count::new_version())))
    }

    /// Whether the staged UKI of `version` shares the ESP with a name of
    /// its that a cut power may have left on its chain -- its UKI in place,
    /// or renamed aside ([`DOUBLED`]): where it is, nothing of the version
    /// is written until `atomos-init` makes the two one at the next start.
    /// Writing the staged file would cut the chain the other name still
    /// holds, and the kernel would hand its clusters out again.
    #[must_use]
    pub fn doubled(&self, version: &str) -> bool {
        self.staged(version).exists()
            && (self.images().join(format!("{version}{DOUBLED}")).exists()
                || self.in_place(version).unwrap_or(true))
    }

    /// The files of `EFI/Linux/` named as a staged UKI is, `.new` in any
    /// case, but under no version's name ([`atomos_init::esp::stray`]), and
    /// those named as a version's UKI's alias is
    /// ([`atomos_init::esp::alias_of_a_uki`]) -- an alias a cut power left,
    /// its long name's pieces lost: whose chain it shares is not known
    /// through the kernel's driver, nor which version a UKI's is, so while
    /// one is there nothing is taken away or written. `atomos-init` makes
    /// it one with a name it shares a chain with, or takes a staged one away
    /// where it shares none, at every start; one here is a repair that
    /// could not be made, or a UKI whose name no start can know.
    #[must_use]
    pub fn aliased(&self) -> Vec<PathBuf> {
        let Ok(listed) = std::fs::read_dir(self.images()) else {
            return Vec::new();
        };
        let mut aliased: Vec<PathBuf> = listed
            .filter_map(Result::ok)
            .filter(|entry| {
                let name = entry.file_name().to_string_lossy().into_owned();
                atomos_init::esp::stray(&name) || atomos_init::esp::alias_of_a_uki(&name)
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
        let settings = std::fs::read_to_string(self.at.join(LOADER_CONF)).ok()?;
        let entry = settings
            .lines()
            .filter_map(|line| {
                let mut words = line.split_whitespace();
                (words.next()? == "default").then(|| words.collect::<Vec<_>>().join(" "))
            })
            .next_back()?;
        (!every_version_s(&entry)).then(|| Pin {
            by: format!("`default` in {LOADER_CONF} on the ESP"),
            entry,
        })
    }

    /// The staged UKI of `version` taken away, where there is one.
    pub fn unstaged(&self, version: &str) {
        let _ = std::fs::remove_file(self.staged(version));
    }

    /// Every UKI of a version that is neither of `kept` taken away -- those
    /// of the version the free slot held, which would start what is written
    /// over -- and every staged file of a write cut short: what each says
    /// it took away, or could not. A version with a UKI and a staged file
    /// both -- or a UKI renamed aside, [`DOUBLED`] -- keeps both names, and
    /// is said ([`Error::Doubled`]); where it is not one of `kept`, its UKI
    /// is renamed aside, so that it does not start the slot written over.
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

    #[test]
    fn a_uki_is_staged_put_in_place_counted_and_the_rest_tidied() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = Esp::at(directory.path());
        assert_eq!(esp.images_of_versions().expect("none yet"), []);
        let uki = b"MZ, the new version's UKI".to_vec();
        let back = esp
            .stage("20261213T1200Z", held(&uki), &mut uki.as_slice())
            .expect("staged");
        assert_eq!(back, uki);
        assert!(
            esp.staged("20261213T1200Z")
                .ends_with("EFI/Linux/20261213T1200Z.new")
        );
        // Staged, it is no version systemd-boot starts.
        assert_eq!(esp.images_of_versions().expect("listed"), []);
        let placed = esp.put_in_place("20261213T1200Z").expect("in place");
        assert!(
            placed.ends_with("EFI/Linux/atomos_20261213T1200Z+3-0.efi"),
            "{}",
            placed.display()
        );
        assert_eq!(std::fs::read(&placed).expect("there"), uki);
        // The running version's, the one before's in the free slot, a
        // failed one's, and a file of nobody's.
        let linux = directory.path().join("EFI/Linux");
        // And one the ESP will not let go of: a directory under a UKI's name.
        std::fs::create_dir(linux.join("atomos_20261001T0800Z.efi")).expect("made");
        for name in [
            "atomos_20261201T0800Z.efi",
            "atomos_20261101T0800Z.efi",
            "atomos_20261110T0800Z+0-3.efi",
            "other.efi",
        ] {
            std::fs::write(linux.join(name), b"MZ").expect("written");
        }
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
        let tidied = esp.tidied(["20261201T0800Z", "20261213T1200Z"]);
        assert_eq!(tidied.len(), 3);
        assert_eq!(tidied.iter().filter(|tidied| tidied.is_ok()).count(), 2);
        let kept = tidied.iter().find_map(|tidied| tidied.as_ref().err());
        assert!(
            kept.is_some_and(|error| error.to_string().starts_with("taking away")),
            "{kept:?}"
        );
        assert!(linux.join("other.efi").exists(), "nobody's is left alone");
        assert!(linux.join("atomos_20261201T0800Z.efi").exists());
        assert!(!linux.join("atomos_20261101T0800Z.efi").exists());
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

    #[test]
    fn the_room_is_asked_before_anything_is_taken_away_counting_what_will_be() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = Esp::at(directory.path());
        let linux = directory.path().join("EFI/Linux");
        std::fs::create_dir_all(&linux).expect("made");
        // The UKI of the version the free slot holds: sixteen gibibytes, and
        // none of them taken -- what its length says is what taking it
        // away frees.
        let before = std::fs::File::create(linux.join("atomos_20261101T0800Z.efi")).expect("made");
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
        assert!(linux.join("atomos_20261101T0800Z.efi").exists());
        // Nor is a UKI counted that a staged file of its version is beside:
        // the tidy leaves both.
        std::fs::write(linux.join("20261101T0800Z.new"), b"").expect("staged");
        assert!(
            esp.has_room(bytes, ["20261201T0800Z", "20261201T0800Z"])
                .is_err()
        );
        // An ESP with no directory to sync.
        let nowhere = Esp::at(&directory.path().join("nowhere"));
        let unsynced = nowhere.settled().expect_err("nothing there");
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
        let linux = directory.path().join("EFI/Linux");
        std::fs::create_dir_all(&linux).expect("made");
        std::fs::write(linux.join("atomos_20261213T1200Z+2-1.efi"), b"MZ").expect("written");
        std::fs::write(linux.join("atomos_20261201T0800Z.efi"), b"MZ").expect("written");
        assert!(esp.on_trial("20261213T1200Z").expect("asked"));
        assert!(!esp.on_trial("20261201T0800Z").expect("asked"));
        assert!(!esp.on_trial("20261101T0800Z").expect("asked"));
        // Ranked below a new version, its boots to count but none counted:
        // not on trial, as no boot started it so.
        esp.ranked_below("20261201T0800Z").expect("ranked");
        assert!(!esp.on_trial("20261201T0800Z").expect("asked"));
        // All its tries and none counted -- as put in place, or as atomos
        // Setup gave back its own start of it -- is no trial either; one
        // counted done is, however it is spelled.
        std::fs::write(linux.join("atomos_20261215T1200Z+3-0.efi"), b"MZ").expect("written");
        std::fs::write(linux.join("atomos_20261216T1200Z+3-01.efi"), b"MZ").expect("written");
        assert!(!esp.on_trial("20261215T1200Z").expect("asked"));
        assert!(esp.on_trial("20261216T1200Z").expect("asked"));
    }

    #[test]
    fn a_version_with_no_try_left_is_not_tried_again_however_its_count_is_spelled() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = Esp::at(directory.path());
        let linux = directory.path().join("EFI/Linux");
        std::fs::create_dir_all(&linux).expect("made");
        // As `systemd-bless-boot bad` writes a count with none done, and as
        // systemd-boot reads noughts before a number: ranked last as any
        // count with no try left.
        for name in [
            "atomos_20261111T0800Z+0.efi",
            "atomos_20261112T0800Z+00-3.efi",
        ] {
            std::fs::write(linux.join(name), b"MZ").expect("written");
        }
        std::fs::write(linux.join("atomos_20261113T0800Z+1-2.efi"), b"MZ").expect("written");
        assert!(esp.failed("20261111T0800Z").expect("asked"));
        assert!(esp.failed("20261112T0800Z").expect("asked"));
        assert!(!esp.failed("20261113T0800Z").expect("asked"));
    }

    /// The names in `linux`, sorted.
    fn names_in(linux: &std::path::Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(linux)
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

    #[test]
    fn the_version_that_runs_is_given_one_boot_to_count_below_a_new_one_and_back() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = Esp::at(directory.path());
        let linux = directory.path().join("EFI/Linux");
        std::fs::create_dir_all(&linux).expect("made");
        std::fs::write(linux.join("atomos_20261201T0800Z.efi"), b"MZ, good").expect("written");
        assert!(esp.counts_none("20261201T0800Z").expect("asked"));
        esp.ranked_below("20261201T0800Z").expect("ranked");
        assert!(!esp.counts_none("20261201T0800Z").expect("asked"));
        assert_eq!(
            std::fs::read(linux.join("atomos_20261201T0800Z+1.efi")).expect("counted"),
            b"MZ, good"
        );
        // Counting already, it is left as it is; and a version with no UKI
        // here is nothing to rank.
        esp.ranked_below("20261201T0800Z").expect("as it was");
        esp.ranked_below("20261101T0800Z").expect("nothing");
        assert_eq!(names_in(&linux), ["atomos_20261201T0800Z+1.efi"]);
        // A write that failed after it gives its name back; and nothing
        // where it counted a boot since, or where its name is back already.
        esp.unranked("20261201T0800Z").expect("given back");
        assert_eq!(names_in(&linux), ["atomos_20261201T0800Z.efi"]);
        esp.unranked("20261201T0800Z").expect("as it was");
        std::fs::write(linux.join("atomos_20261101T0800Z+0-1.efi"), b"MZ").expect("written");
        esp.unranked("20261101T0800Z").expect("counted a boot");
        assert!(linux.join("atomos_20261101T0800Z+0-1.efi").exists());
        // Under both names -- a rename a power cut stopped, which a start
        // makes one: neither is touched.
        std::fs::write(linux.join("atomos_20261201T0800Z+1.efi"), b"MZ").expect("written");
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
            names_in(&linux),
            [
                "atomos_20261101T0800Z+0-1.efi",
                "atomos_20261201T0800Z+1.efi",
                "atomos_20261201T0800Z.efi"
            ]
        );
        // A directory it cannot rename in.
        std::fs::write(linux.join("atomos_20261110T0800Z.efi"), b"MZ").expect("written");
        let mode = |mode| {
            std::fs::set_permissions(&linux, std::os::unix::fs::PermissionsExt::from_mode(mode))
                .expect("set");
        };
        mode(0o555);
        let refused = esp.ranked_below("20261110T0800Z");
        mode(0o755);
        let refused = refused.expect_err("read-only");
        assert!(
            refused.to_string().starts_with("counting the boots of"),
            "{}",
            atomos_error::said(&refused)
        );
        moved(
            Name::path(&linux.join("atomos_20261110T0800Z.efi")),
            Name::path(&linux.join("atomos_20261110T0800Z+1.efi")),
            Existing::Refused,
        )
        .expect("renamed");
        mode(0o555);
        let refused = esp.unranked("20261110T0800Z");
        mode(0o755);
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
        let linux = directory.path().join("EFI/Linux");
        std::fs::create_dir_all(&linux).expect("made");
        for name in [
            "20261~1.NEW",
            "ATOMOS~1.EFI",
            "atomos_20261201T0800Z.efi",
            "20261201T0800Z.new",
            "FEDORA~1.EFI",
        ] {
            std::fs::write(linux.join(name), b"MZ").expect("written");
        }
        assert_eq!(
            esp.aliased(),
            [linux.join("20261~1.NEW"), linux.join("ATOMOS~1.EFI")]
        );
    }

    /// Requirement: decisions 0067 and 0078 -- the updater reads the
    /// boot's state as a version on trial by the one reader PID 1 and the
    /// trial's generator ask, over the UKIs the mounted ESP lists.
    /// Technique: state transition through the filesystem -- never counted,
    /// on trial with a try left, on trial with none, marked good, marked
    /// bad, renamed by another -- and the two it cannot be read in. Oracle:
    /// `atomos_init::esp::trial`'s decision table, one row of each state.
    #[test]
    fn a_boot_s_state_on_trial_is_read_from_the_uki_s_the_esp_lists() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = Esp::at(directory.path());
        let linux = directory.path().join("EFI/Linux");
        std::fs::create_dir_all(&linux).expect("made");
        let laid = |names: &[&str]| {
            for entry in std::fs::read_dir(&linux).expect("listed") {
                std::fs::remove_file(entry.expect("an entry").path()).expect("taken away");
            }
            for name in names {
                std::fs::write(linux.join(name), b"MZ").expect("written");
            }
        };
        let read = |name: &str| esp.trial(Some(&counted_in(name)));
        assert_eq!(esp.trial(None).expect("read"), Trial::Uncounted);
        // The new version's last try, the version before ranked below it:
        // the machine starts again into the version before.
        laid(&["atomos_2+0-3.efi", "atomos_1+1.efi"]);
        assert_eq!(read("atomos_2+0-3.efi").expect("read"), Trial::Restarted);
        // Its fallback boot, its one try counted: none left anywhere.
        laid(&["atomos_2+0-3.efi", "atomos_1+0-1.efi"]);
        assert_eq!(read("atomos_1+0-1.efi").expect("read"), Trial::Exhausted);
        laid(&["atomos_2.efi", "atomos_1+1.efi"]);
        assert_eq!(read("atomos_2+2-1.efi").expect("read"), Trial::Good);
        laid(&["atomos_2+0-1.efi"]);
        assert_eq!(read("atomos_2+2-1.efi").expect("read"), Trial::Bad);
        laid(&["atomos_3+3-0.efi", "atomos_2+1.efi"]);
        assert_eq!(read("atomos_2+2-1.efi").expect("read"), Trial::Renamed);
        // A name that carries no count: refused, the reader's reason said.
        let refused = read("atomos_2.efi").expect_err("no count");
        assert!(matches!(
            refused,
            Error::Trial(trial::Error::Countless { .. })
        ));
        assert_eq!(
            refused.to_string(),
            "the boot loader counts this boot's try in /EFI/Linux/atomos_2.efi, whose name \
             carries no count systemd-boot reads: the boot's state as a version on trial is not \
             known"
        );
        // A directory that does not list.
        let mode = |mode| {
            std::fs::set_permissions(&linux, std::os::unix::fs::PermissionsExt::from_mode(mode))
                .expect("set");
        };
        mode(0o300);
        let unlisted = read("atomos_2+0-1.efi");
        mode(0o755);
        assert!(
            unlisted.is_err_and(|error| error.to_string().starts_with("listing")),
            "unlisted"
        );
    }

    /// The file `LoaderBootCountPath` names as systemd-boot sets it for a
    /// UKI: `\EFI\Linux\<name>`.
    fn counted_in(name: &str) -> atomos_init::slot::CountedFile {
        let mut variable = vec![7, 0, 0, 0];
        for unit in format!("\\EFI\\Linux\\{name}").encode_utf16().chain([0]) {
            variable.extend_from_slice(&unit.to_le_bytes());
        }
        atomos_init::slot::counted_file(&variable).expect("a file")
    }

    #[test]
    fn a_staged_file_goes_unless_its_version_s_uki_is_beside_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = Esp::at(directory.path());
        let linux = directory.path().join("EFI/Linux");
        std::fs::create_dir_all(&linux).expect("made");
        // A write cut short before its rename; one cut short in it, both
        // names there; the running version's UKI.
        for name in [
            "20261101T0800Z.new",
            "20261110T0800Z.new",
            "atomos_20261110T0800Z+3-0.efi",
            "atomos_20261201T0800Z.efi",
        ] {
            std::fs::write(linux.join(name), b"MZ").expect("written");
        }
        // Kept, the pair is left as it is.
        let doubled = |tidied: &[Result<std::path::PathBuf, super::Error>]| -> Vec<String> {
            tidied
                .iter()
                .filter_map(|tidied| tidied.as_ref().err())
                .map(ToString::to_string)
                .collect()
        };
        let tidied = esp.tidied(["20261110T0800Z", "20261201T0800Z"]);
        assert!(!linux.join("20261101T0800Z.new").exists());
        assert!(linux.join("atomos_20261110T0800Z+3-0.efi").exists());
        let said = doubled(&tidied);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].starts_with("the UKI of 20261110T0800Z is on the ESP under its name"),
            "{said:?}"
        );
        // Not kept -- its slot about to be written over -- its UKI renamed
        // aside, neither name taken away; and so again.
        let aside = linux.join("20261110T0800Z.doubled");
        for _ in 0..2 {
            let tidied = esp.tidied(["20261201T0800Z", "20261201T0800Z"]);
            assert!(linux.join("20261110T0800Z.new").exists(), "left whole");
            assert!(!linux.join("atomos_20261110T0800Z+3-0.efi").exists());
            assert_eq!(std::fs::read(&aside).expect("aside"), b"MZ");
            assert!(linux.join("atomos_20261201T0800Z.efi").exists());
            assert_eq!(doubled(&tidied).len(), 1);
        }
        // A UKI that cannot be renamed aside is said.
        std::fs::remove_file(&aside).expect("taken away");
        std::fs::write(linux.join("atomos_20261110T0800Z+3-0.efi"), b"MZ").expect("written");
        let mode = |mode| {
            std::fs::set_permissions(&linux, std::os::unix::fs::PermissionsExt::from_mode(mode))
                .expect("set");
        };
        mode(0o555);
        let tidied = esp.tidied(["20261201T0800Z", "20261201T0800Z"]);
        mode(0o755);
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
            std::path::Path::new(super::REFUSED).parent(),
            Some(std::path::Path::new(super::REFUSED_IN))
        );
        // A directory it cannot write in: read as empty, and not written.
        let shut = directory.path().join("shut");
        std::fs::create_dir_all(shut.join(super::REFUSED_IN)).expect("a directory");
        let mode = |mode| {
            std::fs::set_permissions(
                shut.join(super::REFUSED_IN),
                std::os::unix::fs::PermissionsExt::from_mode(mode),
            )
            .expect("a mode");
        };
        mode(0o500);
        let unwritten = Esp::at(&shut).refuse("20261213T1200Z");
        mode(0o700);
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
        // No directory of UKIs: no alias in it.
        assert_eq!(at.aliased(), Vec::<std::path::PathBuf>::new());
        // In loader.conf: the last `default` is the one read.
        let conf = esp.join("loader/loader.conf");
        for (said, pinned) in [
            ("timeout 3\n", None),
            ("default atomos_*\n", None),
            ("default *\n", None),
            ("default ATOMOS_????????T????Z*\n", None),
            ("default @saved\n", Some("@saved")),
            (
                "default atomos_20261201T0800Z.efi\n",
                Some("atomos_20261201T0800Z.efi"),
            ),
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
        std::fs::write(&default, variable("atomos_20261201T0800Z.efi")).expect("written");
        let pin = at.pinned(&efivars).expect("pinned");
        assert_eq!(
            (pin.by.as_str(), pin.entry.as_str()),
            (
                "the firmware's variable LoaderEntryDefault",
                "atomos_20261201T0800Z.efi"
            )
        );
        std::fs::write(&one_shot, variable("windows.conf")).expect("written");
        assert_eq!(at.pinned(&efivars).expect("pinned").entry, "windows.conf");
        // A variable that holds no text is none.
        std::fs::write(&one_shot, [7, 0, 0]).expect("written");
        assert_eq!(
            at.pinned(&efivars).expect("pinned").entry,
            "atomos_20261201T0800Z.efi"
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
        // An ESP whose directory of UKIs cannot be listed.
        let blocked = Esp::at(&directory.path().join("EFI/Linux/atomos_x.efi"));
        std::fs::create_dir_all(directory.path().join("EFI/Linux")).expect("made");
        std::fs::write(directory.path().join("EFI/Linux/atomos_x.efi"), b"").expect("a file");
        assert!(blocked.images_of_versions().is_err());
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
    /// was and the staged one taken away.
    #[test]
    fn a_uki_is_never_put_in_place_over_one_under_its_name() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = Esp::at(directory.path());
        let uki = b"MZ, staged".to_vec();
        esp.stage("20261213T1200Z", held(&uki), &mut uki.as_slice())
            .expect("staged");
        let there = directory
            .path()
            .join("EFI/Linux/atomos_20261213T1200Z+3-0.efi");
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
        // The one there left as it was, and the staged one taken away.
        assert_eq!(std::fs::read(&there).expect("there"), b"MZ, in place");
        assert!(!esp.staged("20261213T1200Z").exists());
    }

    /// Verifies: REQ-FILE-4 on the ESP. Technique: state transition -- a
    /// pass cut short on FAT, which has no unnamed file, leaves its ledger
    /// under a name of its own; the next pass keeps one. Oracle:
    /// specification -- what was left is removed, a name of another form
    /// stays, and the ledger kept reads as the one given.
    #[test]
    fn a_ledger_a_pass_left_cut_short_is_removed_by_the_next() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = Esp::at(directory.path());
        let held = directory.path().join(super::REFUSED_IN);
        std::fs::create_dir_all(&held).expect("the directory");
        let left = held.join(format!("{}0123456789abcdef", super::LEDGER_STAGING));
        let other = held.join("brake-ledger.notes");
        std::fs::write(&left, b"half a ledger").expect("left");
        std::fs::write(&other, b"kept").expect("other");
        let _lock = esp.locked().expect("locked");
        esp.keep_ledger(&atomos_brake::ledger::Ledger::default())
            .expect("kept");
        let mut names: Vec<String> = std::fs::read_dir(&held)
            .expect("listed")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        assert_eq!(names, ["brake-ledger", "brake-ledger.notes"]);
        assert_eq!(
            esp.read_ledger().expect("read").expect("a ledger"),
            atomos_brake::ledger::Ledger::default()
        );
    }

    #[test]
    fn a_ledger_not_there_is_an_empty_one_and_one_that_is_no_file_is_unread() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = Esp::at(directory.path());
        let now = atomos_brake::clock::Reading {
            wall: 1_734_300_000_000,
            synchronised: true,
            boot: None,
            tpm: None,
        };
        let read = esp.read_ledger().expect("read").expect("a ledger");
        assert_eq!(read, atomos_brake::ledger::Ledger::default());
        let (ledger, unread) = esp.ledger(now).expect("read");
        assert_eq!(ledger, atomos_brake::ledger::Ledger::default());
        assert!(unread.is_none());
        std::fs::create_dir_all(directory.path().join(super::LEDGER))
            .expect("a directory in its place");
        assert!(matches!(esp.read_ledger(), Err(Error::Io { .. })));
        assert!(matches!(esp.ledger(now), Err(Error::Io { .. })));
    }
}
