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

use atomos_cryptography::digest::Sha256;
use atomos_image::disk;
use atomos_vault::administrator::Day;

use crate::manifest::Held;

/// Where the versions the writer does not try again are kept on the ESP: one
/// a line, each one whose bytes were not the manifest's.
pub const REFUSED: &str = "EFI/atomos/update-refused";

/// The directory [`REFUSED`] is in.
const REFUSED_IN: &str = "EFI/atomos";

/// How many of them are kept: the newest. As many of [`TRIED`].
const REFUSED_KEPT: usize = 16;

/// What a version's UKI is renamed to, after its version, where it shares
/// its clusters with its staged copy and its slot is to be written over: a
/// name systemd-boot takes for no entry ([`Esp::tidied`]).
pub const DOUBLED: &str = ".doubled";

/// Where the versions whose writing failed for what was no fault of theirs
/// are kept on the ESP, each with how many times and the day of the last:
/// what the writer backs off by ([`Esp::waiting`]).
pub const TRIED: &str = "EFI/atomos/update-tried";

/// The most days a version whose writing failed waits to be tried again.
const BACKED_OFF_AT_MOST: i64 = 7;

/// How many tries a new version starts with: three, as systemd-boot's boot
/// counting is set up for every version (decision 0061).
pub const TRIES: u32 = 3;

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
    /// The fetcher did not hand the UKI over whole: the way to it failed.
    #[error("the fetcher did not hand the UKI over whole")]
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
    /// A staged UKI's alias on the ESP ([`Esp::aliased`]).
    #[error(
        "{} is a staged UKI under the alias a power cut leaves, and whose clusters it shares is \
         not known through the kernel's driver: nothing is taken away or written until a start \
         repairs the ESP before it is mounted -- the last one could not, as its journal says",
        path.display()
    )]
    Aliased {
        /// It.
        path: PathBuf,
    },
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

/// `reader`'s bytes, written with `write` a piece at a time at the offset
/// each starts at, held to `held` as they come: never more than it says, and
/// at the end exactly its bytes and its SHA-256.
///
/// # Errors
///
/// [`Unheld`] for bytes that are not the manifest's -- more than it says, or
/// as many with another hash -- what `write` said, and what `reader` said,
/// as `failed` makes it an error: a stream cut short, and one that ended
/// whole with fewer bytes than the manifest says, which is the server's
/// copy not yet all there, as [`std::io::ErrorKind::UnexpectedEof`].
pub fn streamed<E>(
    part: &'static str,
    held: Held,
    reader: &mut dyn Read,
    mut write: impl FnMut(&[u8], u64) -> Result<(), E>,
    failed: impl Fn(std::io::Error) -> E,
) -> Result<(), E>
where
    E: From<Unheld>,
{
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 1 << 20];
    let mut at = 0u64;
    loop {
        let read = match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(failed(error)),
        };
        let came = at + read as u64;
        if came > held.bytes {
            return Err(Unheld::Size {
                part,
                came,
                bytes: held.bytes,
            }
            .into());
        }
        hasher.update(&buffer[..read]);
        write(&buffer[..read], at)?;
        at = came;
    }
    if at < held.bytes {
        // Fewer bytes than signed, handed over whole: a server whose copy is
        // not all there yet, and no fault of the version's.
        return Err(failed(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            format!(
                "the {part} came as {at} bytes, and the manifest says {}",
                held.bytes
            ),
        )));
    }
    hash_held(part, held, hasher.finish()).map_err(E::from)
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
        let statistics = rustix::fs::statvfs(&self.at)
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
        gone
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

    /// Whether the UKI of `version` counts its boots: a version on trial,
    /// which `systemd-bless-boot` has not marked good. While the version
    /// that runs is, nothing is written -- the slot it would write is the
    /// one the machine falls back to.
    ///
    /// # Errors
    ///
    /// As [`Self::images_of_versions`].
    pub fn on_trial(&self, version: &str) -> Result<bool, Error> {
        Ok(self.images_of_versions()?.iter().any(|(of, path)| {
            of == version
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.contains('+'))
        }))
    }

    /// The versions whose writing failed for what was no fault of theirs --
    /// an address cut off, a disk that read back otherwise -- each with how
    /// many times and the day of the last: [`TRIED`], a line each.
    fn tried(&self) -> Result<Vec<(String, u32, Day)>, Error> {
        let path = self.at.join(TRIED);
        let text = match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
            Err(source) => return Err(io("reading", &path)(source)),
        };
        Ok(text
            .lines()
            .filter_map(|line| {
                let mut words = line.split(' ');
                let version = words.next()?.to_owned();
                let failures = words.next()?.parse().ok()?;
                let day = words.next()?.parse().ok()?;
                Some((version, failures, day))
            })
            .collect())
    }

    /// One more failure of writing `version` noted, on `today`.
    ///
    /// # Errors
    ///
    /// [`Error::Io`].
    pub fn failed_once_more(&self, version: &str, today: Day) -> Result<(), Error> {
        let mut tried = self.tried()?;
        let failures = tried
            .iter()
            .find(|(of, ..)| of == version)
            .map_or(0, |(_, failures, _)| *failures);
        tried.retain(|(of, ..)| of != version);
        tried.push((version.to_owned(), failures.saturating_add(1), today));
        let from = tried.len().saturating_sub(REFUSED_KEPT);
        let mut text = tried[from..]
            .iter()
            .map(|(version, failures, day)| format!("{version} {failures} {day}"))
            .collect::<Vec<_>>()
            .join("\n");
        text.push('\n');
        self.noted(TRIED, &text)
    }

    /// The day writing `version` is tried again, where that is after
    /// `today`: its writing failed `n` times, the last on day `d`, and it is
    /// tried again from day `d + 2^(n-1) - 1`, a week at most -- the next
    /// pass after a first failure, a day later after a second, three after a
    /// third -- rather than every slot written whole every pass.
    ///
    /// # Errors
    ///
    /// As [`Self::failed_once_more`].
    pub fn waiting(&self, version: &str, today: Day) -> Result<Option<Day>, Error> {
        Ok(self
            .tried()?
            .into_iter()
            .find(|(of, ..)| of == version)
            .map(|(_, failures, day)| {
                let waited = (1i64 << failures.clamp(1, 4).saturating_sub(1)) - 1;
                day.days_later(waited.min(BACKED_OFF_AT_MOST))
            })
            .filter(|again| *again > today))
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
                let stem = name.strip_suffix(".efi")?;
                let named = stem.split_once('+').map_or(stem, |(named, _)| named);
                let version = disk::version_of(named)?;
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
            of == version
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.contains("+0-"))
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
    /// manifest's, and fetching them every pass would only fetch them
    /// again. A later version is tried as any is.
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
            let mut file = std::fs::File::create(&path).map_err(io("making", &path))?;
            streamed(
                "UKI",
                held,
                reader,
                |bytes, _| file.write_all(bytes).map_err(io("writing", &path)),
                Error::Asked,
            )?;
            file.sync_all().map_err(io("syncing", &path))?;
            // What is read back is the disk's, not what the kernel kept of
            // what was written.
            rustix::fs::fadvise(&file, 0, None, rustix::fs::Advice::DontNeed)
                .map_err(std::io::Error::from)
                .map_err(io("dropping from the cache", &path))?;
            drop(file);
            let back = std::fs::read(&path).map_err(io("reading back", &path))?;
            hash_held("UKI", held, atomos_cryptography::digest::sha256(&back))?;
            Ok(back)
        })();
        if staged.is_err() {
            let _ = std::fs::remove_file(&path);
        }
        staged
    }

    /// The staged UKI of `version` put in place as
    /// `EFI/Linux/atomos_<version>+3-0.efi`, and the directory synced: from
    /// now on systemd-boot starts it.
    ///
    /// # Errors
    ///
    /// [`Error::Io`]; the file is taken away again under both its names,
    /// and the directory synced -- a rename that went through and a sync
    /// that did not leaves no UKI that starts the slot the writer then
    /// clears.
    pub fn put_in_place(&self, version: &str) -> Result<PathBuf, Error> {
        let staged = self.staged(version);
        let name = disk::boot_image(version);
        let path = self
            .at
            .join(format!("{}+{TRIES}-0.efi", name.trim_end_matches(".efi")));
        let placed = std::fs::rename(&staged, &path)
            .map_err(io("putting the UKI in place as", &path))
            .and_then(|()| self.settled());
        if placed.is_err() {
            let _ = std::fs::remove_file(&staged);
            let _ = std::fs::remove_file(&path);
            let _ = self.settled();
        }
        placed.map(|()| path)
    }

    /// Whether the UKI of `version` is in place -- a file under its name,
    /// with tries left or marked good: written whole -- the UKI is put in place last -- and not
    /// started, where another version runs. systemd-boot starts the newest
    /// version with tries left by itself; that it did not means another was
    /// chosen over it -- `bootctl set-default`, or a person at its menu --
    /// and writing it again, and starting the machine again, would only
    /// end there again.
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
        let untried = format!("+{TRIES}-0.efi");
        Ok(self.images_of_versions()?.iter().any(|(of, path)| {
            of == version
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| !name.to_ascii_lowercase().ends_with(&untried))
        }))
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
    /// case, but under no version's name ([`atomos_init::esp::stray`]) -- an
    /// alias a cut power left, its long name's pieces lost: whose chain it
    /// shares is not known through the kernel's driver, so while one is
    /// there nothing is taken away or written. `atomos-init` makes it one
    /// with a name it shares a chain with, or takes it away where it shares
    /// none, at every start; one here is a repair that could not be made.
    #[must_use]
    pub fn aliased(&self) -> Vec<PathBuf> {
        let Ok(listed) = std::fs::read_dir(self.images()) else {
            return Vec::new();
        };
        let mut aliased: Vec<PathBuf> = listed
            .filter_map(Result::ok)
            .filter(|entry| atomos_init::esp::stray(&entry.file_name().to_string_lossy()))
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
                        std::fs::rename(placed, &aside)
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
    use atomos_vault::administrator::Day;

    use super::{Error, Esp, Unheld, streamed};
    use crate::manifest::Held;

    fn held(bytes: &[u8]) -> Held {
        Held {
            bytes: bytes.len() as u64,
            sha256: atomos_cryptography::digest::sha256(bytes),
        }
    }

    #[test]
    fn bytes_are_written_where_each_piece_starts_and_held_to_the_manifest() {
        let bytes = vec![7u8; (1 << 20) + 5];
        let mut written = Vec::new();
        let mut offsets = Vec::new();
        streamed::<Error>(
            "system",
            held(&bytes),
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
    }

    /// A reader interrupted once, then gone.
    struct Flaky(u8);

    impl std::io::Read for Flaky {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            self.0 += 1;
            if self.0 == 1 {
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            Err(std::io::Error::other("the fetcher went away"))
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
            streamed::<Error>("system", held, &mut &bytes[..], |_, _| Ok(()), failed)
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
        let failed_read =
            streamed::<Error>("system", held(b""), &mut Flaky(0), |_, _| Ok(()), failed);
        assert!(matches!(failed_read, Err(Error::Io { .. })));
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
            atomos_journal::said(&full)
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
        let statistics = rustix::fs::statvfs(directory.path()).expect("asked");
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
            atomos_journal::said(&refused)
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
            atomos_journal::said(&unsynced)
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
    }

    #[test]
    fn a_version_whose_writing_failed_waits_longer_each_time_a_week_at_most() {
        let directory = tempfile::tempdir().expect("a directory");
        let esp = Esp::at(directory.path());
        let day: Day = "2026-12-13".parse().expect("a day");
        let version = "20261213T1200Z";
        assert_eq!(esp.waiting(version, day).expect("asked"), None);
        // Each failure on the day it is tried again, and how long it waits
        // after it: the next pass, a day, three, a week, a week.
        let mut today = day;
        for waited in [0, 1, 3, 7, 7] {
            esp.failed_once_more(version, today).expect("noted");
            let again = today.days_later(waited);
            for before in 0..waited {
                assert_eq!(
                    esp.waiting(version, today.days_later(before))
                        .expect("asked"),
                    Some(again),
                    "{waited}"
                );
            }
            assert_eq!(esp.waiting(version, again).expect("asked"), None);
            today = again;
        }
        // Another version's failures are its own; the newest sixteen kept.
        assert_eq!(esp.waiting("20261214T1200Z", day).expect("asked"), None);
        for other in 0..20 {
            esp.failed_once_more(&format!("202611{other:02}T1200Z"), day)
                .expect("noted");
        }
        let kept = std::fs::read_to_string(directory.path().join(super::TRIED)).expect("read");
        assert_eq!(kept.lines().count(), 16, "{kept}");
        assert!(kept.starts_with("20261104T1200Z 1 2026-12-13\n"), "{kept}");
        // A line that does not read is passed over.
        std::fs::write(directory.path().join(super::TRIED), "nonsense\n").expect("written");
        assert_eq!(esp.waiting(version, day).expect("asked"), None);
        // A record that cannot be read or written is said.
        std::fs::remove_file(directory.path().join(super::TRIED)).expect("taken away");
        std::fs::create_dir(directory.path().join(super::TRIED)).expect("in its way");
        assert!(esp.waiting(version, day).is_err());
        let blocked = Esp::at(&directory.path().join("EFI/atomos/update-tried/x"));
        std::fs::write(directory.path().join("EFI/atomos/update-tried/x"), b"").expect("a file");
        assert!(blocked.failed_once_more(version, day).is_err());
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
            atomos_journal::said(&refused)
        );
        assert!(!esp.staged("20261213T1200Z").exists());
        // Nothing staged, nothing put in place.
        let missing = esp
            .put_in_place("20261213T1200Z")
            .expect_err("nothing staged");
        assert!(
            missing.to_string().contains("putting the UKI in place"),
            "{}",
            atomos_journal::said(&missing)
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
}
