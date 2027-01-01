// SPDX-License-Identifier: Apache-2.0

//! The devices' firmware and the processors' microcode, laid from their
//! projects' own releases (roadmap M24.15; decision 0300, point 2) in place
//! of Debian's `firmware-*`, `intel-microcode` and `amd64-microcode`.
//!
//! The releases are unpacked once for every image, never once for each (the
//! coordinator's ruling of 2026-12-27): a recipe kept under this module's
//! epoch and the base line's releases alone ([`Facility::recipe`]) fetches
//! each and holds it to its pin and its project's word
//! ([`Facility::source`]), keeps every file it admits in the build's one
//! store of files by hash ([`Facility::keep_file`]) -- every file but
//! NVIDIA's, which atomos does not take (D-20261227-1051) -- and makes the
//! releases' manifest: each file's path in its release, its SHA-256, size,
//! mode and licence, as `WHENCE` says it or the release's one licence, and
//! each link's target ([`Held`]).
//!
//! What a machine takes is worked out from the manifest each build, from
//! three things:
//!
//! - **the families** its image carries the drivers of
//!   ([`atomos_kernel_firmware::families`]): on every real machine the
//!   network's and the storage's (Q-466), and each hardware category the
//!   configuration names; a `vm` target none, whatever it names (Q-466: "a
//!   `vm` target carries none"), and so no step lays any there;
//! - **what those drivers ask for**: the modules the families carry in the
//!   image's own kernel -- by its `modules.dep` -- each with the firmware its
//!   `.modinfo` names, and what linux-firmware's `WHENCE` keeps for it by
//!   its `Driver:` stanzas ([`atomos_kernel_firmware::selection`]);
//! - **every file asked for**, whatever its licence: every image carries
//!   the proprietary parts its hardware needs (D-20261229-1147-10,
//!   [`atomos_config::proprietary::microcode_and_firmware`]) -- the step
//!   still lays only the free files where it is told so ([`Admitted`],
//!   decision 0118 as amended 2026-12-23: firmware is proprietary by its
//!   licence, file by file) -- and on a real machine the microcode of both
//!   vendors -- Intel's from Intel's release, AMD's from
//!   linux-firmware's `amd-ucode/` -- which the delivery loads early from
//!   the initramfs (`atomos_engine::deliver`). Intel's is held to the
//!   table of the oldest acceptable microcode of the kernel the line
//!   builds ([`minimum`]): an image whose microcode that kernel would call
//!   old is refused.
//!
//! SOF, the audio DSP's firmware, comes from its own release with the
//! audio family, Intel's signed firmware alone (the `sof-bin` finished
//! release says what it leaves).
//!
//! Only the files so named are taken from the store ([`Facility::file`]);
//! where it has lost one, the releases are unpacked again and the file
//! taken from what that keeps. Beside each release's files the step lays
//! its licence table ([`atomos_recipe::finished::TABLE`]): the files of it
//! the image holds, each with its licence, and what was taken -- under
//! `proprietary: false`, that the release's archive was fetched whole and
//! only its free files taken. Beside all of them it writes the record of
//! every file it laid -- [`RECORD`], `sha256sum`'s lines -- which the
//! image's claims hold the running machine to.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use atomos_archive_decoder::{Bounds, Decoder, Encoding, PRESET_MEMORY};
use atomos_archive_methods::{Gzip, Xz};
use atomos_config::expectations::FIRMWARE_RECORD as RECORD;
use atomos_config::schema::Config;
use atomos_config::schema::hardware::{Hardware, chosen};
use atomos_error::said;
use atomos_kernel_firmware::families::{self, Family};
use atomos_kernel_firmware::selection::{Admitted, Selection, select};
use atomos_kernel_firmware::whence::{self, Expression, Licence, NotFree};
use atomos_kernel_modules::{Name, dependencies, modinfo};
use atomos_modulekit::build::Build;
use atomos_modulekit::facility::{Facility, Made};
use atomos_modulekit::limit::Limit;
use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::{Content, Entry, Rootfs};
use atomos_modulekit::step::Step;
use atomos_recipe::finished::{FILES, Finished, Lays, Licensing};
use atomos_recipe::source::{self, Pin};

use super::{ID, unsupported};
use crate::apt::MODULE_TREE;

mod minimum;

/// The step's inputs: the families, what the consent admits, whether the
/// microcode is taken, and the releases' pins.
const FAMILIES: &str = "families";
const ADMITTED: &str = "admitted";
const MICROCODE: &str = "microcode";
const RELEASES: &str = "releases";

/// What the step says of what the consent admits.
const PROPRIETARY: &str = "proprietary";
const FREE: &str = "free";

/// Whether the microcode is taken.
const TAKEN: &str = "taken";
const LEFT_OUT: &str = "left out";

/// The finished releases the step lays from, by their names.
const LINUX_FIRMWARE: &str = "linux-firmware";
const INTEL_MICROCODE: &str = "intel-microcode";
const SOF_BIN: &str = "sof-bin";

/// AMD's microcode, as linux-firmware's `WHENCE` names the driver it keeps
/// it for: the kernel's loader, built in, which no module file is.
const AMD_MICROCODE: &str = "microcode_amd";

/// The directory of linux-firmware's release that holds NVIDIA's files --
/// nouveau's and the GSP's, most of the release's bytes -- which atomos
/// neither keeps nor lays: NVIDIA's graphics are not supported in 1.0
/// (D-20261227-1051).
const NVIDIA: &str = "nvidia/";

/// The permission bits a file is laid with at most: its release's own,
/// never a set-id, sticky or group- or other-writable bit.
const MODE: u32 = 0o755;

/// What the kernel's step is called where it lays firmware too: with the
/// microcode, where it is taken, and without it, where it is left out.
const SUMMARY: &str = "Install Linux kernel, lay its devices' firmware";
const SUMMARY_WITH_MICROCODE: &str =
    "Install Linux kernel, lay its devices' firmware and the microcode";

/// How long the kernel's step may take where it lays firmware: the
/// install's two minutes, fetching the three releases' 717 MB at the
/// 10 MB/s of a slow line, about 72 s, and unpacking them into the store,
/// 14 s for every file on a build VM in the release profile (measurement
/// 0365), with linux-firmware's signature checked over its tar; fetching
/// the kernel's release, about 160 MB, 16 s more, and reading its table
/// of the oldest acceptable microcode out of it with the microcode held
/// to it, under 2 s; a slow machine's fivefold, rounded up. A build that
/// finds the manifest and the table kept fetches and unpacks nothing, and
/// takes only its own files.
const LIMIT: Limit = Limit::minutes(20);

/// The largest file of a release's tar the step holds: linux-firmware's
/// largest is 25 MiB.
const LARGEST_MEMBER: u64 = 256 << 20;

/// The most members and bytes a release's tar may have: linux-firmware
/// 20261124 has about 5,000 entries and 2 GiB; a tar is one volume, and
/// its reader holds no decoder's memory beyond the bound's default.
const LIMITS: atomos_archive_read::limits::Limits = atomos_archive_read::limits::Limits {
    entries: 100_000,
    name_bytes: 4096,
    metadata_bytes: 1 << 20,
    entry_bytes: LARGEST_MEMBER,
    expanded_bytes: 16 << 30,
    ratio: u64::MAX,
    memory: 320 << 20,
    volumes: 1,
};

/// Whether the kernel's step `step` lays firmware, as [`with`] planned it:
/// a real machine's, which asks the build facility for the releases'
/// manifest.
pub(super) fn lays(step: &Step) -> bool {
    step.inputs.contains_key(FAMILIES)
}

/// The kernel's step `step`, with what it lays of firmware where the
/// machine takes any ([`atomos_config::expectations::firmware_laid`]): the
/// families, what the consent admits, whether the microcode is taken, and
/// each release's version and pin, so that one machine's step is never
/// served another's -- and the time laying it takes besides the install.
pub(super) fn with(step: Step, config: &Config) -> Result<Step, Error> {
    if !atomos_config::expectations::firmware_laid(config) {
        return Ok(step);
    }
    let microcode = atomos_config::proprietary::microcode_and_firmware(config);
    let words: Vec<&str> = families_of(config)
        .iter()
        .map(|family| family.word())
        .collect();
    let mut step = step
        .with(FAMILIES, words.join(" "))
        .with(ADMITTED, if microcode { PROPRIETARY } else { FREE })
        .with(MICROCODE, if microcode { TAKEN } else { LEFT_OUT })
        .with(
            RELEASES,
            releases()?
                .iter()
                .map(said_of)
                .collect::<Vec<_>>()
                .join(", "),
        );
    if microcode {
        SUMMARY_WITH_MICROCODE
    } else {
        SUMMARY
    }
    .clone_into(&mut step.summary);
    Ok(step.limited(LIMIT))
}

/// The families a real machine of `config` takes: the network's and the
/// storage's always, and its hardware categories'. A `vm` target takes none
/// and lays no firmware ([`atomos_config::expectations::firmware_laid`]).
fn families_of(config: &Config) -> Vec<Family> {
    let mut taken = vec![Family::Network, Family::Storage];
    taken.extend(
        chosen(&config.hardware)
            .into_iter()
            .map(|hardware| match hardware {
                Hardware::AmdGraphics => Family::AmdGraphics,
                Hardware::IntelGraphics => Family::IntelGraphics,
                Hardware::Audio => Family::Audio,
                Hardware::Wifi => Family::Wifi,
                Hardware::Bluetooth => Family::Bluetooth,
            }),
    );
    taken.sort_unstable();
    taken.dedup();
    taken
}

/// The finished releases the step lays from: the base line's three,
/// linux-firmware, Intel's microcode and sof-bin.
fn releases() -> Result<Vec<Finished>, Error> {
    atomos_base_line::finished().map_err(|error| unread(&error))
}

/// The base line's finished releases, unreadable: said whole.
fn unread(error: &atomos_recipe::Refused) -> Error {
    unsupported(format!(
        "the base line's finished releases: {}",
        said(error)
    ))
}

/// A release as the step's input says it: its name, version and pin's
/// SHA-256 -- its file's, or its content's.
fn said_of(release: &Finished) -> String {
    let (Pin::File { sha256, .. } | Pin::Content(source::Content { sha256, .. })) =
        &release.source.pin;
    format!("{} {} {sha256}", release.name, release.version)
}

/// Lay what the step's inputs say, where they say any.
pub(super) fn lay(step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
    if !lays(step) {
        return Ok(());
    }
    let input = |key: &str| step.inputs.get(key).map_or("", String::as_str);
    let families: Vec<Family> = input(FAMILIES)
        .split_whitespace()
        .map(|word| {
            Family::of_word(word).ok_or_else(|| {
                unsupported(format!(
                    "{word:?} is no family of devices: the planner makes no such step"
                ))
            })
        })
        .collect::<Result<_, _>>()?;
    let admitted = if input(ADMITTED) == PROPRIETARY {
        Admitted::Proprietary
    } else {
        Admitted::Free
    };
    let microcode = input(MICROCODE) == TAKEN;
    let Some(facility) = build.sandbox.facility() else {
        return Err(unsupported(
            "this build gives no build facility, which the firmware's releases are fetched by"
                .to_owned(),
        ));
    };
    let asking = asked(build.image, &families)?;
    let releases = releases()?;
    let wanted = Wanted {
        asking: &asking,
        admitted,
        microcode,
        audio: families.contains(&Family::Audio),
    };
    let key = key(&crate::epochs::of(ID), &releases);
    let (manifest, made) = facility
        .recipe(("the firmware releases' manifest", &key), &mut || {
            unpacked(facility, &releases)
        })?;
    let laid = if let Some(laid) = taken(facility, (&manifest, &releases), &wanted)? {
        laid
    } else {
        atomos_journal::event!(
            Info,
            &atomos_journal::message::build::FIRMWARE_UNPACKED_AGAIN,
            "kernel: a file the firmware releases' manifest names is kept no longer: the \
             releases are unpacked again"
        );
        let again = unpacked(facility, &releases)?;
        taken(facility, (&again, &releases), &wanted)?.ok_or_else(|| {
            unsupported(
                "the firmware's releases were unpacked again, and a file it kept is not given \
                 back by its hash: the build keeps no file it is handed"
                    .to_owned(),
            )
        })?
    };
    let count = laid.entries().len();
    for (path, entry) in laid.into_entries() {
        let path = format!("/{path}");
        // A directory the image holds already, /usr say, stays as it is.
        if matches!(entry.content, Content::Directory)
            && build
                .image
                .entry(&path)
                .is_some_and(|there| matches!(there.content, Content::Directory))
        {
            continue;
        }
        build
            .image
            .put(&path, entry)
            .map_err(|source| Error::tree(ID, "laying the firmware", source))?;
    }
    let how = if made == Made::Kept {
        "kept"
    } else {
        "unpacked"
    };
    let said = format!(
        "kernel: the firmware of {} modules, {count} entries, from the releases' manifest {how} \
         ({})",
        asking.len(),
        atomos_hexadecimal::encode(key)
    );
    atomos_journal::event!(
        Info,
        &atomos_journal::message::build::FIRMWARE_LAID,
        "{said}"
    );
    Ok(())
}

/// What a machine's firmware is laid for.
struct Wanted<'a> {
    /// Each module the families carry, with the firmware it names.
    asking: &'a BTreeMap<Name, Vec<String>>,
    /// What the consent admits.
    admitted: Admitted,
    /// Whether the microcode is taken.
    microcode: bool,
    /// Whether the audio family is, which SOF comes with.
    audio: bool,
}

/// What the releases' manifest is kept under: this module's code and every
/// release's name, version and pin -- nothing of any one machine, so that
/// every image of one base line is served the one manifest, and the
/// warming of the recipes makes it for every machine at once.
fn key(epoch: &[u8; 32], releases: &[Finished]) -> [u8; 32] {
    let mut key = atomos_cryptography::digest::Framed::new("atomos firmware releases");
    key.field(epoch);
    for release in releases {
        key.field(said_of(release).as_bytes());
    }
    key.finish()
}

/// Each module `families` carry in the image's kernel, with the firmware
/// its `.modinfo` names; none where the image has no module tree (a
/// stand-in kernel's).
fn asked(image: &Rootfs, families: &[Family]) -> Result<BTreeMap<Name, Vec<String>>, Error> {
    let tree = MODULE_TREE.trim_start_matches('/');
    let releases: BTreeSet<&str> = image
        .entries()
        .keys()
        .filter_map(|path| {
            path.strip_prefix(tree)?
                .strip_prefix('/')?
                .split('/')
                .next()
        })
        .filter(|release| !release.is_empty())
        .collect();
    let mut asking = BTreeMap::new();
    for release in releases {
        let listed = format!("/{tree}/{release}/{}", dependencies::FILE);
        let Some(text) = image.read(&listed) else {
            let under = format!("{tree}/{release}/");
            if super::module_files(image, release, &under)?.is_empty() {
                // No module tree: what a stand-in kernel leaves.
                continue;
            }
            return Err(unsupported(format!(
                "the kernel's tree holds modules and no {listed}, which depmod writes beside \
                 them: which modules the families carry could not be read"
            )));
        };
        let read = dependencies::read(&String::from_utf8_lossy(text))
            .map_err(|error| unsupported(format!("{listed}: {}", said(&error))))?;
        let carried = families::carried(&read, families);
        for module in carried.iter().filter_map(|name| read.module(name)) {
            let path = format!("/{tree}/{release}/{}", module.path);
            asking.insert(module.name(), firmware_of(image, &path)?);
        }
    }
    Ok(asking)
}

/// The firmware the module at `path` names in its `.modinfo`.
fn firmware_of(image: &Rootfs, path: &str) -> Result<Vec<String>, Error> {
    let file = image
        .read(path)
        .ok_or_else(|| unsupported(format!("{path} is a module that is no regular file")))?;
    let object = super::object(path, file)?;
    modinfo::read(&object)
        .map(|modinfo| modinfo.firmware)
        .map_err(|error| unsupported(format!("{path}: {}", said(&error))))
}

/// What the manifest notes of one file of a release, as its entry's bytes
/// hold it: its SHA-256, which the store keeps it under, its size, eight
/// bytes little-endian, and its licence, the rest, UTF-8 -- `WHENCE`'s
/// SPDX expression for it, or its `Licence:` words where it has none, or
/// the release's one; empty for a text of a licence or `WHENCE` itself.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Held {
    /// The SHA-256 of its bytes.
    sha256: [u8; 32],
    /// How many bytes it has.
    size: u64,
    /// The licence it is under.
    licence: String,
}

impl Held {
    /// What the manifest notes of `bytes`, under `licence`.
    fn of(bytes: &[u8], licence: &str) -> Self {
        Self {
            sha256: atomos_cryptography::digest::content(bytes),
            size: bytes.len() as u64,
            licence: licence.to_owned(),
        }
    }

    /// As the manifest's entry holds it.
    fn written(&self) -> Vec<u8> {
        let mut written = Vec::with_capacity(40 + self.licence.len());
        written.extend_from_slice(&self.sha256);
        written.extend_from_slice(&self.size.to_le_bytes());
        written.extend_from_slice(self.licence.as_bytes());
        written
    }

    /// What `bytes`, a manifest's entry, notes; none where they are not of
    /// its form.
    fn read(bytes: &[u8]) -> Option<Self> {
        let (sha256, rest) = bytes.split_first_chunk::<32>()?;
        let (size, licence) = rest.split_first_chunk::<8>()?;
        Some(Self {
            sha256: *sha256,
            size: u64::from_le_bytes(*size),
            licence: std::str::from_utf8(licence).ok()?.to_owned(),
        })
    }
}

/// The releases' manifest, each release fetched and held to its project's
/// word, every file of it the step admits kept in the store by its hash,
/// and its entry noted: `/<release>/<its path in the release>`, a file's
/// [`Held`] and mode, a link's target.
fn unpacked(facility: &dyn Facility, releases: &[Finished]) -> Result<Rootfs, Error> {
    let mut manifest = Rootfs::new();
    for release in releases {
        let name = release.name.as_str();
        // One release's archive at a time: it goes once its files are kept.
        let archive = facility
            .source(&release.source, (release.tag.as_str(), &release.released))
            .map_err(|refusal| Error::sandboxed(ID, format!("fetching {name}"), refusal))?;
        match &release.lays {
            Lays::Whence(_) => whence_kept(facility, (release, &archive), &mut manifest)?,
            Lays::Directories(_) => {
                directories_kept(facility, (release, &archive), &mut manifest)?;
            }
        }
    }
    Ok(manifest)
}

/// Keep linux-firmware's release, in one pass over its tar: every regular
/// file but NVIDIA's ([`NVIDIA`]) kept by its hash, and noted in `manifest`
/// where its `WHENCE` lists it, with the licence it says, beside every
/// link it lists, `WHENCE` itself and every text of a licence the release
/// holds. Refused: a release without `WHENCE`, or that does not hold a file
/// it lists, as a regular file.
fn whence_kept(
    facility: &dyn Facility,
    (release, archive): (&Finished, &[u8]),
    manifest: &mut Rootfs,
) -> Result<(), Error> {
    let top = format!("{}/", release.directory.as_str());
    // The files are kept on threads of their own while the archive is read
    // on: hashing and writing a release's every file one after the other
    // made the pass a quarter slower than reading it (measurement 0365).
    let ((others, catalogue), files) = kept_beside(facility, |handed| {
        let mut reader = atomos_archive_read::tar::Reader::bounded(members(archive), LIMITS);
        // The paths of what else than a file the release holds there.
        let mut others: BTreeSet<String> = BTreeSet::new();
        let mut catalogue = None;
        while let Some(member) = reader
            .next_member()
            .map_err(|error| in_release(release, said(&error)))?
        {
            let name = String::from_utf8_lossy(&member.name);
            let name = name.trim_end_matches('/').to_owned();
            judged(release, &name, &member)?;
            let Some(inside) = name.strip_prefix(&top) else {
                continue;
            };
            if inside.starts_with(NVIDIA) {
                continue;
            }
            if member.kind != atomos_archive::tar::Kind::Regular {
                others.insert(inside.to_owned());
                continue;
            }
            let bytes = reader
                .contents(LARGEST_MEMBER)
                .map_err(|error| in_release(release, format!("{name}: {}", said(&error))))?;
            if inside == whence::FILE {
                catalogue = Some(bytes.clone());
            }
            handed(inside.to_owned(), member.mode, bytes);
        }
        Ok((others, catalogue))
    })?;
    let named = format!("{top}{}", whence::FILE);
    let Some(text) = catalogue else {
        return Err(unsupported(format!(
            "{} holds no {named}: what of it is whose, and under which licence, is said nowhere",
            release.name
        )));
    };
    let catalogue = whence::read(&String::from_utf8_lossy(&text))
        .map_err(|error| unsupported(format!("{named}: {}", said(&error))))?;
    let place = |path: &str| format!("/{}/{path}", release.name);
    let mut texts = BTreeSet::from([whence::FILE.to_owned()]);
    for (path, entry) in catalogue.entries() {
        if path.starts_with(NVIDIA) {
            continue;
        }
        let licence = catalogue.licence(entry);
        match entry.kind() {
            whence::Kind::File => {
                texts.extend(
                    licence
                        .into_iter()
                        .flat_map(|licence| licence.texts.clone()),
                );
                let Some((held, mode)) = files.get(path) else {
                    return Err(unsupported(if others.contains(path) {
                        format!(
                            "{top}{path} is no regular file of the release, and WHENCE lists it \
                             as one"
                        )
                    } else {
                        format!(
                            "{} lists {path} in its WHENCE, and its tar does not hold it",
                            release.name
                        )
                    }));
                };
                let held = Held {
                    licence: licence.map_or_default(licence_of),
                    ..held.clone()
                };
                noted(manifest, &place(path), &held, *mode)?;
            }
            whence::Kind::Link { written, .. } => {
                if whence::resolved(path, written)
                    .is_some_and(|reached| reached.starts_with(NVIDIA))
                {
                    continue;
                }
                let at = place(path);
                manifest
                    .link(&at, written)
                    .map_err(|source| Error::tree(ID, noting(&at), source))?;
            }
        }
    }
    // The texts the release holds: one a selection names and it does not
    // hold refuses the build that takes it.
    for text in &texts {
        if let Some((held, mode)) = files.get(text) {
            noted(manifest, &place(text), held, *mode)?;
        }
    }
    Ok(())
}

/// How many threads keep a release's files while its archive is read on
/// ([`kept_beside`]): with the reader, as many as hash and write about as
/// fast as one thread decompresses.
const KEEPERS: usize = 4;

/// How many files read wait for a keeper at most: what the reader holds
/// ahead of them, each at most [`LARGEST_MEMBER`].
const WAITING: usize = 16;

/// Each file of a release kept, by its path in the release, with its
/// [`Held`] and its mode.
type KeptFiles = BTreeMap<String, (Held, u32)>;

/// What `read` makes of a release's archive, which hands each file it reads
/// -- its path in the release, its mode, its bytes -- to [`KEEPERS`]
/// threads that keep it in the store by its hash ([`kept`]) meanwhile; and
/// each file kept, by its path, with its mode.
///
/// # Errors
///
/// What `read` refuses; and the first file in the archive's order the
/// store did not keep, before it: a keeper that fails keeps nothing more
/// and the reader goes on to the archive's end, whose files are handed to
/// none that waits.
fn kept_beside<T>(
    facility: &dyn Facility,
    read: impl FnOnce(&mut dyn FnMut(String, u32, Vec<u8>)) -> Result<T, Error>,
) -> Result<(T, KeptFiles), Error> {
    type Handed = (usize, String, u32, Vec<u8>);
    /// What one keeper kept, and the first file it did not keep, by its
    /// place in the archive's order.
    type Keeping = (Vec<(String, (Held, u32))>, Option<(usize, Error)>);
    let (handing, waiting) = std::sync::mpsc::sync_channel::<Handed>(WAITING);
    let waiting = std::sync::Mutex::new(waiting);
    // The next file handed, the receiver held for the taking alone: held
    // while a file is kept, it would let one keeper work at a time.
    let next = || {
        waiting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .recv()
    };
    let keeper = |slot: &mut Keeping| {
        let (kept_here, failed) = slot;
        // Every keeper drains what it is handed to the end, the files
        // after one it did not keep unkept, so that the reader never waits
        // on one that stopped.
        while let Ok((index, inside, mode, bytes)) = next() {
            if failed.is_none() {
                match kept(facility, &bytes, "") {
                    Ok(held) => kept_here.push((inside, (held, mode))),
                    Err(error) => *failed = Some((index, error)),
                }
            }
        }
    };
    let mut slots: Vec<Keeping> = (0..KEEPERS).map(|_| (Vec::new(), None)).collect();
    // Each keeper fills a slot of its own; one that panics is the scope's
    // panic, said where it began.
    let read = std::thread::scope(|scope| {
        let keeper = &keeper;
        for slot in &mut slots {
            scope.spawn(atomos_journal::event::inherited(move || keeper(slot)));
        }
        let mut index = 0;
        let read = read(&mut |inside, mode, bytes| {
            let _ = handing.send((index, inside, mode, bytes));
            index += 1;
        });
        drop(handing);
        read
    });
    // A file the store did not keep came before whatever the reader
    // refused after it.
    let first = slots
        .iter_mut()
        .filter_map(|(_, failed)| failed.take())
        .min_by_key(|(at, _)| *at);
    let files = slots
        .into_iter()
        .flat_map(|(kept_here, _)| kept_here)
        .collect();
    match (first, read) {
        (Some((_, error)), _) | (None, Err(error)) => Err(error),
        (None, Ok(made)) => Ok((made, files)),
    }
}

/// The licence `licence` as the manifest and the licence table say it: its
/// SPDX expression, or its `Licence:` words where it has none.
fn licence_of(licence: &Licence) -> String {
    licence
        .expression
        .as_ref()
        .map_or_else(|| licence.said.clone(), ToString::to_string)
}

/// Keep the directories `release` lays, and its licence texts: each file
/// kept by its hash and noted in `manifest` under the release's one
/// licence, each link noted.
fn directories_kept(
    facility: &dyn Facility,
    (release, archive): (&Finished, &[u8]),
    manifest: &mut Rootfs,
) -> Result<(), Error> {
    let top = format!("{}/", release.directory.as_str());
    let texts: BTreeSet<&str> = release
        .texts
        .iter()
        .map(atomos_recipe::value::Word::as_str)
        .collect();
    let licence = release.licence.expression().unwrap_or_default();
    let mut reader = atomos_archive_read::tar::Reader::bounded(members(archive), LIMITS);
    let mut texts_kept = 0;
    let mut met: BTreeSet<String> = BTreeSet::new();
    while let Some(member) = reader
        .next_member()
        .map_err(|error| in_release(release, said(&error)))?
    {
        let name = String::from_utf8_lossy(&member.name);
        let name = name.trim_end_matches('/').to_owned();
        judged(release, &name, &member)?;
        let inside = name.strip_prefix(&top).unwrap_or_default();
        if texts.contains(inside) {
            texts_kept += 1;
        } else if release.laid(&name).is_some() {
            met.extend(inside.split('/').next().map(str::to_owned));
        } else {
            continue;
        }
        let place = format!("/{}/{inside}", release.name);
        match member.kind {
            atomos_archive::tar::Kind::Regular => {
                let bytes = reader
                    .contents(LARGEST_MEMBER)
                    .map_err(|error| in_release(release, format!("{name}: {}", said(&error))))?;
                let held = kept(facility, &bytes, licence)?;
                noted(manifest, &place, &held, member.mode)?;
            }
            atomos_archive::tar::Kind::Symlink => {
                manifest
                    .link(&place, &String::from_utf8_lossy(&member.link))
                    .map_err(|source| Error::tree(ID, noting(&place), source))?;
            }
            atomos_archive::tar::Kind::Directory => {}
            other => {
                return Err(unsupported(format!(
                    "{name} is a {other:?} in {}'s release, which lays files and links alone",
                    release.name
                )));
            }
        }
    }
    if let Lays::Directories(directories) = &release.lays
        && let Some(unmet) = directories
            .iter()
            .flat_map(|directory| &directory.from)
            .find(|from| !met.contains(from.as_str()))
    {
        return Err(unsupported(format!(
            "{}'s release holds no {unmet}, which it lays: its layout is not the one its \
             finished release describes",
            release.name
        )));
    }
    if texts_kept != texts.len() {
        return Err(unsupported(format!(
            "{}'s release holds {texts_kept} of the {} texts of its licence it names",
            release.name,
            texts.len()
        )));
    }
    Ok(())
}

/// What reading `release`'s archive refused, `what`, said of the release.
fn in_release(release: &Finished, what: impl std::fmt::Display) -> Error {
    unsupported(format!("{}: {what}", release.name))
}

/// `bytes` kept in the build's store by their hash, and what the manifest
/// notes of them under `licence`.
fn kept(facility: &dyn Facility, bytes: &[u8], licence: &str) -> Result<Held, Error> {
    let held = Held::of(bytes, licence);
    facility
        .keep_file(&held.sha256, bytes)
        .map_err(|refusal| Error::sandboxed(ID, "keeping a firmware file by its hash", refusal))?;
    Ok(held)
}

/// Note the file `held` at `place` of `manifest`, with its release's
/// `mode`.
fn noted(manifest: &mut Rootfs, place: &str, held: &Held, mode: u32) -> Result<(), Error> {
    manifest
        .write(place, &held.written(), mode & MODE)
        .map_err(|source| Error::tree(ID, noting(place), source))
}

/// What noting `place` in the manifest is called where it fails.
fn noting(place: &str) -> String {
    format!("noting {place} in the firmware releases' manifest")
}

/// What a release's manifest gives of one of its paths.
enum Taken {
    /// The file: its bytes, from the store, its mode and its licence.
    Given(Vec<u8>, u32, String),
    /// No file: the manifest notes none there.
    Unnoted,
    /// A file the manifest notes, which the store has lost.
    Lost,
}

/// What `wanted` takes of the releases, laid into a tree of their own from
/// their `manifest`: the files, links and licence texts each release's
/// selection names, each file taken from the store by its hash, with each
/// release's licence table and the record, Intel's microcode held to the
/// kernel's table of the oldest acceptable microcode ([`minimum`]) -- or
/// none where the store has lost a file the manifest notes.
fn taken(
    facility: &dyn Facility,
    (manifest, releases): (&Rootfs, &[Finished]),
    wanted: &Wanted<'_>,
) -> Result<Option<Rootfs>, Error> {
    let mut laying = Laying {
        facility,
        manifest,
        tree: Rootfs::new(),
        record: BTreeMap::new(),
    };
    for release in releases {
        if !taken_by(release, wanted)? {
            continue;
        }
        let rows = match &release.lays {
            Lays::Whence(whence) => laying.whence(release, wanted, &whence.to.to_string())?,
            Lays::Directories(_) => laying.directories(release)?,
        };
        let Some(rows) = rows else {
            return Ok(None);
        };
        if release.name.as_str() == INTEL_MICROCODE {
            minimum::held(facility, &laying.tree, (release, &rows))?;
        }
        let table = table(release, wanted.admitted, &rows)?;
        laying.put(&release.table_laid(), table.as_bytes(), 0o644)?;
    }
    let mut lines = String::new();
    for (path, sha256) in &laying.record {
        let _ = writeln!(lines, "{sha256}  {path}");
    }
    written(&mut laying.tree, RECORD, lines.as_bytes(), 0o644)?;
    Ok(Some(laying.tree))
}

/// Whether `wanted` takes `release`: linux-firmware always, the microcode
/// and SOF with the microcode and the audio, where the consent admits
/// them ([`admits`]).
///
/// # Errors
///
/// A release the step does not know by its name, which it would lay with
/// no family, the microcode or the audio; and as [`admits`].
fn taken_by(release: &Finished, wanted: &Wanted<'_>) -> Result<bool, Error> {
    match release.name.as_str() {
        LINUX_FIRMWARE => Ok(true),
        INTEL_MICROCODE => Ok(wanted.microcode && admits(wanted.admitted, release)?),
        SOF_BIN => Ok(wanted.audio && admits(wanted.admitted, release)?),
        name => Err(unsupported(format!(
            "the base line names the finished release {name}, which the firmware's step lays \
             with no family, the microcode or the audio: a release it is to lay is named here \
             first"
        ))),
    }
}

/// A machine's firmware, laid from the releases' manifest.
struct Laying<'a> {
    /// What keeps the files by their hashes.
    facility: &'a dyn Facility,
    /// The releases' manifest.
    manifest: &'a Rootfs,
    /// What is laid.
    tree: Rootfs,
    /// Each path laid, with the SHA-256 of what it reaches.
    record: BTreeMap<String, String>,
}

impl Laying<'_> {
    /// The file the manifest notes at `inside` of `release`.
    fn file(&self, release: &Finished, inside: &str) -> Result<Taken, Error> {
        let key = format!("{}/{inside}", release.name);
        let Some(Entry {
            content: Content::File(noted),
            mode,
            ..
        }) = self.manifest.entries().get(&key)
        else {
            return Ok(Taken::Unnoted);
        };
        Ok(self
            .given(&key, noted, *mode)?
            .map_or(Taken::Lost, |(bytes, mode, licence)| {
                Taken::Given(bytes, mode, licence)
            }))
    }

    /// What the manifest notes at `key`, `noted`, of `mode`: the file from
    /// the store, with its mode and its licence -- none where the store has
    /// lost it.
    fn given(
        &self,
        key: &str,
        noted: &[u8],
        mode: u32,
    ) -> Result<Option<(Vec<u8>, u32, String)>, Error> {
        let held = Held::read(noted).ok_or_else(|| {
            unsupported(format!(
                "the firmware releases' manifest notes /{key} in no form it is written in"
            ))
        })?;
        Ok(self
            .facility
            .file(&held.sha256, held.size)
            .map(|bytes| (bytes, mode, held.licence)))
    }

    /// Lay what `wanted` selects of linux-firmware's `release` under `to`,
    /// with the licence texts of what is laid: each file laid with its
    /// licence, for the table; none where the store has lost one.
    fn whence(
        &mut self,
        release: &Finished,
        wanted: &Wanted<'_>,
        to: &str,
    ) -> Result<Option<Vec<(String, String)>>, Error> {
        let name = release.name.as_str();
        let text = match self.file(release, whence::FILE)? {
            Taken::Given(bytes, ..) => bytes,
            Taken::Lost => return Ok(None),
            Taken::Unnoted => {
                return Err(unsupported(format!(
                    "the firmware releases' manifest notes no {} of {name}, which keeping it \
                     never leaves out",
                    whence::FILE
                )));
            }
        };
        let catalogue = whence::read(&String::from_utf8_lossy(&text))
            .map_err(|error| unsupported(format!("{name}'s {}: {}", whence::FILE, said(&error))))?;
        let mut asking = wanted.asking.clone();
        if wanted.microcode {
            asking.insert(Name::new(AMD_MICROCODE), Vec::new());
        }
        let mut selection = select(&catalogue, &asking, wanted.admitted);
        let nvidia = nvidia_taken_out(&mut selection);
        selection.texts = selection
            .files
            .iter()
            .filter_map(|path| catalogue.entry(path))
            .filter_map(|entry| catalogue.licence(entry))
            .flat_map(|licence| licence.texts.iter().cloned())
            .collect();
        if let Some((path, why)) = selection.unknown.first_key_value() {
            return Err(unsupported(format!(
                "{name}: {path}, which a driver of the image asks for, is not taken: its \
                 licence {why}; under `proprietary: false` a file whose licence is not known to \
                 be free is never taken, nor left out unsaid: take what is proprietary, or \
                 leave out the hardware category that asks for it"
            )));
        }
        let said = format!(
            "kernel: of {name}, {} files and {} links laid; withheld by the consent: {}; asked \
             for and listed nowhere in its WHENCE: {}; NVIDIA's, which atomos does not take \
             (D-20261227-1051): {}",
            selection.files.len(),
            selection.links.len(),
            said_list(&selection.withheld),
            said_list(&selection.unlisted),
            said_list(&nvidia)
        );
        atomos_journal::event!(
            Info,
            &atomos_journal::message::build::FIRMWARE_RELEASE_LAID,
            "{said}"
        );
        let mut rows = Vec::with_capacity(selection.files.len());
        for path in &selection.files {
            let place = format!("{to}/{path}");
            match self.file(release, path)? {
                Taken::Given(bytes, mode, licence) => {
                    self.put(&place, &bytes, mode)?;
                    rows.push((place, licence));
                }
                Taken::Lost => return Ok(None),
                Taken::Unnoted => {
                    return Err(unsupported(format!(
                        "{name} lists {path} in its WHENCE, and the firmware releases' manifest \
                         does not note it"
                    )));
                }
            }
        }
        for text in &selection.texts {
            match self.file(release, text)? {
                Taken::Given(bytes, mode, _) => self.put(&release.text_laid(text), &bytes, mode)?,
                Taken::Lost => return Ok(None),
                Taken::Unnoted => {
                    return Err(unsupported(format!(
                        "{name}'s WHENCE names {text} as the text of a licence of what is laid, \
                         and its tar does not hold it"
                    )));
                }
            }
        }
        let links: Vec<(String, String)> = selection
            .links
            .iter()
            .map(|(link, target)| (format!("{to}/{link}"), target.clone()))
            .collect();
        linked(&mut self.tree, &mut self.record, &links)?;
        Ok(Some(rows))
    }

    /// Lay the directories `release` lays, and its licence texts, as its
    /// manifest notes them: each file laid with its licence, for the table;
    /// none where the store has lost one.
    fn directories(&mut self, release: &Finished) -> Result<Option<Vec<(String, String)>>, Error> {
        let manifest = self.manifest;
        let prefix = format!("{}/", release.name);
        let texts: BTreeSet<&str> = release
            .texts
            .iter()
            .map(atomos_recipe::value::Word::as_str)
            .collect();
        let (mut rows, mut links) = (Vec::new(), Vec::new());
        // What the manifest notes of the release is what keeping it noted:
        // its texts, and what it lays, each at its place.
        let noted = manifest
            .entries()
            .range(prefix.clone()..)
            .map_while(|(key, entry)| Some((key, key.strip_prefix(&prefix)?, entry)))
            .filter_map(|(key, inside, entry)| {
                let text = texts.contains(inside);
                let place = text
                    .then(|| release.text_laid(inside))
                    .or_else(|| release.laid(&format!("{}/{inside}", release.directory)))?;
                Some((key, text, place, entry))
            });
        for (key, text, place, entry) in noted {
            match &entry.content {
                Content::Symlink(target) => links.push((place, target.clone())),
                Content::File(noted) => {
                    let Some((bytes, mode, licence)) = self.given(key, noted, entry.mode)? else {
                        return Ok(None);
                    };
                    self.put(&place, &bytes, mode)?;
                    if !text {
                        rows.push((place, licence));
                    }
                }
                _ => {}
            }
        }
        linked(&mut self.tree, &mut self.record, &links)?;
        Ok(Some(rows))
    }

    /// Lay the file `bytes` at `place`, its release's `mode` held to
    /// [`MODE`], and note it in the record.
    fn put(&mut self, place: &str, bytes: &[u8], mode: u32) -> Result<(), Error> {
        written(&mut self.tree, place, bytes, mode & MODE)?;
        self.record.insert(
            place.to_owned(),
            atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes)),
        );
        Ok(())
    }
}

/// `bytes` laid at `place` of `tree`, of `mode`.
fn written(tree: &mut Rootfs, place: &str, bytes: &[u8], mode: u32) -> Result<(), Error> {
    tree.write(place, bytes, mode)
        .map_err(|source| Error::tree(ID, format!("laying {place}"), source))
}

/// The licence table of `release` ([`atomos_recipe::finished::TABLE`]):
/// what was taken of it under `admitted`, and each file laid of it in
/// `rows` with its licence, apart by a tab.
///
/// # Errors
///
/// A row the table's form ([`FILES`]) cannot hold -- an empty path or
/// licence, a tab or a line's end in one -- refused, named by the
/// release and the row: never written changed.
fn table(
    release: &Finished,
    admitted: Admitted,
    rows: &[(String, String)],
) -> Result<String, Error> {
    let mut table = format!(
        "# {}: the files of the release this image holds, each with its licence\n",
        said_of(release)
    );
    let _ = writeln!(
        table,
        "{}",
        match admitted {
            Admitted::Free =>
                "# free licences alone: the release's archive was fetched whole, and of it only \
                 the files under a free licence were taken",
            Admitted::Proprietary =>
                "# every file the image's drivers ask for was taken, its vendors' own terms \
                 among them (D-20261229-1147-10)",
        }
    );
    if matches!(release.lays, Lays::Whence(_)) {
        let _ = writeln!(
            table,
            "# NVIDIA's files are never taken: atomos does not support NVIDIA's graphics \
             (D-20261227-1051)"
        );
    }
    for (path, licence) in rows {
        let row = FILES
            .write([path, licence])
            .map_err(|why| Error::Unsupported {
                module: ID,
                problem: format!(
                    "{}'s licence table cannot hold the row of {path:?}, licence {licence:?}: \
                 {why} -- the bill of materials reads every file with its licence from \
                 it",
                    release.name
                ),
            })?;
        let _ = writeln!(table, "{row}");
    }
    Ok(table)
}

/// Whether the consent admits `release`, by its one licence: a vendor's
/// own terms where the project consents, and else a licence the reader of
/// `WHENCE` judges free -- not a release whose files are each under their
/// own, whose catalogue judges each. Left out, it is said why.
///
/// # Errors
///
/// Where the consent takes nothing proprietary, a release whose licence is
/// not known to be free ([`NotFree::known`]), or does not read as an SPDX
/// expression: refused, named.
fn admits(admitted: Admitted, release: &Finished) -> Result<bool, Error> {
    if admitted == Admitted::Proprietary {
        return Ok(true);
    }
    let verdict = match &release.licence {
        Licensing::Expression(licensed) => Expression::read(licensed.expression.as_str())
            .map_err(|_| NotFree::Unreadable {
                expression: licensed.expression.as_str().to_owned(),
            })
            .and_then(|read| read.free()),
        Licensing::Whence(_) => Err(NotFree::Unlicensed),
    };
    match verdict {
        Ok(()) => Ok(true),
        Err(why) if why.known() => {
            atomos_journal::event!(
                Info,
                &atomos_journal::message::build::FIRMWARE_RELEASE_LEFT_OUT,
                "kernel: {} left out by the consent: {why}",
                release.name
            );
            Ok(false)
        }
        Err(why) => Err(unsupported(format!(
            "{}: its licence {why}; under `proprietary: false` a release whose licence is not \
             known to be free is never taken, nor left out unsaid",
            release.name
        ))),
    }
}

/// A release's tar, decompressed as its file's first bytes say -- xz, or
/// else gzip -- by the one bounded decoder, to at most what the tar's
/// reader takes ([`LIMITS`]): every member or stream of the file.
fn members(archive: &[u8]) -> Box<dyn std::io::Read + '_> {
    let bounds = Bounds {
        expanded_bytes: LIMITS.expanded_bytes,
        memory_bytes: PRESET_MEMORY,
    };
    if Encoding::of(archive) == Some(Encoding::Xz) {
        Box::new(Decoder::new(Xz::default(), archive, bounds))
    } else {
        Box::new(Decoder::new(Gzip::default(), archive, bounds))
    }
}

/// Hold the member `name` of `release`'s tar to what a path of the release
/// is, before anything of the tar is laid -- the judgement `WHENCE`'s own
/// paths are held to ([`whence::below_the_tree`], [`whence::resolved`]):
/// a relative name of no empty, `.` or `..` part; and a link's target,
/// resolved against the link's own place, within the release's directory.
///
/// # Errors
///
/// The release refused whole, the member named: a name that is absolute
/// or climbs, or a link that is absolute or leaves the release's directory.
fn judged(
    release: &Finished,
    name: &str,
    member: &atomos_archive_read::tar::Member,
) -> Result<(), Error> {
    let refused = |why: String| {
        unsupported(format!(
            "{}: its tar holds {name:?}, {why}: the release is refused whole and nothing of it \
             laid",
            release.name
        ))
    };
    if !whence::below_the_tree(name) {
        return Err(refused(
            "a name that is absolute or has an empty, `.` or `..` part".to_owned(),
        ));
    }
    if member.kind == atomos_archive::tar::Kind::Symlink {
        let target = String::from_utf8_lossy(&member.link);
        let top = release.directory.as_str();
        let within = (!target.starts_with('/'))
            .then(|| whence::resolved(name, &target))
            .flatten()
            .is_some_and(|reached| {
                reached
                    .strip_prefix(top)
                    .is_some_and(|rest| rest.starts_with('/'))
            });
        if !within {
            return Err(refused(format!(
                "a link to {target:?}, which is absolute or leaves the release's directory"
            )));
        }
    }
    Ok(())
}

/// Lay `links`, each a path and its target, and note each in the record
/// with the SHA-256 of the file it reaches, through the links on its way:
/// a link to a directory is no line of `sha256sum`'s. Refused: a link that
/// reaches nothing laid -- a file its release leaves out, or one it does
/// not hold -- which would load no firmware where its device looks.
fn linked(
    tree: &mut Rootfs,
    record: &mut BTreeMap<String, String>,
    links: &[(String, String)],
) -> Result<(), Error> {
    for (path, target) in links {
        tree.link(path, target)
            .map_err(|source| Error::tree(ID, "laying a firmware's link", source))?;
    }
    let mut reaching = Vec::with_capacity(links.len());
    for (path, target) in links {
        let reached = whence::resolved(path.trim_start_matches('/'), target)
            .map(|reached| format!("/{reached}"))
            .filter(|reached| tree.exists(reached))
            .ok_or_else(|| {
                unsupported(format!(
                    "{path} is a link to {target}, which reaches nothing laid of its release"
                ))
            })?;
        reaching.push((path, reached));
    }
    // A link to a link takes its SHA-256 once the other has it: as many
    // rounds as links may stand on a path, as the kernel's loader follows
    // them.
    for _ in 0..atomos_kernel_firmware::selection::LINKS_ON_THE_WAY {
        for (path, reached) in &reaching {
            if let Some(sha256) = record.get(reached).cloned() {
                record.insert((*path).clone(), sha256);
            }
        }
    }
    Ok(())
}

/// NVIDIA's paths `selection` holds, taken out of it: NVIDIA's files are
/// neither kept nor laid, nor a link to one, nor the texts of their
/// licences; nor is one whose licence is unknown judged.
fn nvidia_taken_out(selection: &mut Selection) -> BTreeSet<String> {
    let nvidia: BTreeSet<String> = selection
        .files
        .iter()
        .chain(selection.links.keys())
        .chain(selection.unknown.keys())
        .chain(&selection.withheld)
        .filter(|path| path.starts_with(NVIDIA))
        .cloned()
        .collect();
    selection.files.retain(|path| !path.starts_with(NVIDIA));
    selection.links.retain(|link, target| {
        !link.starts_with(NVIDIA)
            && whence::resolved(link, target).is_none_or(|reached| !reached.starts_with(NVIDIA))
    });
    selection
        .unknown
        .retain(|path, _| !path.starts_with(NVIDIA));
    selection.withheld.retain(|path| !path.starts_with(NVIDIA));
    nvidia
}

/// The paths of `set`, apart by commas, or `none`.
fn said_list(set: &BTreeSet<String>) -> String {
    if set.is_empty() {
        "none".to_owned()
    } else {
        set.iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

#[cfg(test)]
mod tests;
