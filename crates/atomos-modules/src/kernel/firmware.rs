// SPDX-License-Identifier: Apache-2.0

//! The devices' firmware and the processors' microcode, laid from their
//! projects' own releases (roadmap M24.15; decision 0300, point 2) in place
//! of Debian's `firmware-*`, `intel-microcode` and `amd64-microcode`.
//!
//! What a machine takes is worked out once, here, from three things:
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
//! - **the project's consent** ([`atomos_config::proprietary::parts`]):
//!   without it, only the files whose licence is free (decision 0118,
//!   amended 2026-12-23: firmware is proprietary by its licence, file by
//!   file); with it, every file asked for, and on a real machine the
//!   microcode of both vendors -- Intel's from Intel's release, AMD's from
//!   linux-firmware's `amd-ucode/` -- which the delivery loads early from
//!   the initramfs (`atomos_engine::deliver`).
//!
//! SOF, the audio DSP's firmware, comes from its own release with the
//! audio family, Intel's signed firmware alone (the `sof-bin` finished
//! release says what it leaves).
//!
//! Every release is fetched by the build facility and held to its pin and
//! its project's word ([`Facility::source`]); what is laid is kept as a
//! recipe's result under the hash of everything it is made of
//! ([`Facility::recipe`]), so that the next build of the same kernel lays it
//! without fetching or unpacking anything. Beside it the step writes the
//! record of every file it laid -- [`RECORD`], `sha256sum`'s lines -- which
//! the image's claims hold the running machine to.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::Read as _;

use atomos_config::expectations::FIRMWARE_RECORD as RECORD;
use atomos_config::schema::Config;
use atomos_config::schema::hardware::{Hardware, chosen};
use atomos_error::said;
use atomos_kernel_firmware::families::{self, Family};
use atomos_kernel_firmware::selection::{Admitted, Selection, select};
use atomos_kernel_firmware::whence::{self, Catalogue, Expression, NotFree};
use atomos_kernel_modules::{Name, dependencies, modinfo};
use atomos_modulekit::build::Build;
use atomos_modulekit::facility::{Facility, Made};
use atomos_modulekit::limit::Limit;
use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::{Content, Rootfs};
use atomos_modulekit::step::Step;
use atomos_recipe::finished::{Finished, Lays, Licensing};
use atomos_recipe::source::{self, Pin};

use super::{ID, XZ, unsupported};
use crate::apt::MODULE_TREE;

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

/// What the kernel's step is called where it lays firmware too: with the
/// microcode, where it is taken, and without it, where it is left out.
const SUMMARY: &str = "Install Linux kernel, lay its devices' firmware";
const SUMMARY_WITH_MICROCODE: &str =
    "Install Linux kernel, lay its devices' firmware and the microcode";

/// How long the kernel's step may take where it lays firmware: the
/// install's two minutes, fetching the three releases' 717 MB at the
/// 10 MB/s of a slow line, about 72 s, and laying them, 14 s for every
/// family on a build VM in the release profile (measurement 0365, the
/// releases laid whole), with linux-firmware's signature checked over its
/// tar; a slow machine's fivefold, rounded up. A build that finds its
/// result kept fetches and unpacks nothing.
const LIMIT: Limit = Limit::minutes(20);

/// The largest a module is once decompressed, as the kernel step reads one.
const LARGEST_MODULE: u64 = 128 << 20;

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

/// The kernel's step `step`, with what it lays of firmware where the
/// machine takes any ([`atomos_config::expectations::firmware_laid`]): the
/// families, what the consent admits, whether the microcode is taken, and
/// each release's version and pin, so that one machine's step is never
/// served another's -- and the time laying it takes besides the install.
pub(super) fn with(step: Step, config: &Config) -> Result<Step, Error> {
    if !atomos_config::expectations::firmware_laid(config) {
        return Ok(step);
    }
    let parts = atomos_config::proprietary::parts(config);
    let words: Vec<&str> = families_of(config)
        .iter()
        .map(|family| family.word())
        .collect();
    let microcode = parts.microcode_and_firmware;
    let mut step = step
        .with(FAMILIES, words.join(" "))
        .with(
            ADMITTED,
            if parts.microcode_and_firmware {
                PROPRIETARY
            } else {
                FREE
            },
        )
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
                Hardware::NvidiaGraphics => Family::NvidiaGraphics,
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
    atomos_recipe::line::finished().map_err(|error| unread(&error))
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
    if !step.inputs.contains_key(FAMILIES) {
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
    let key = key(crate::epochs::of(ID), &releases, &wanted);
    let (laid, made) = facility.recipe(
        ("the devices' firmware and the microcode", &key),
        &mut || laid(facility, &releases, &wanted),
    )?;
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
    let how = if made == Made::Kept { "kept" } else { "laid" };
    let said = format!(
        "kernel: the firmware of {} modules, {count} entries, {how} ({})",
        asking.len(),
        hex::encode(key)
    );
    tracing::info!("{said}");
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

/// What the laid firmware is kept under: this module's code, every
/// release's pin, and what it is laid for -- every module with the
/// firmware it names, the consent, the microcode, the audio.
fn key(epoch: u64, releases: &[Finished], wanted: &Wanted<'_>) -> [u8; 32] {
    let mut key = atomos_cryptography::digest::Framed::new("atomos firmware");
    key.field(&epoch.to_le_bytes());
    for release in releases {
        key.field(said_of(release).as_bytes());
    }
    for (module, names) in wanted.asking {
        key.field(module.as_str().as_bytes())
            .field(names.join("\n").as_bytes());
    }
    key.field(match wanted.admitted {
        Admitted::Proprietary => PROPRIETARY.as_bytes(),
        Admitted::Free => FREE.as_bytes(),
    })
    .field(&[u8::from(wanted.microcode), u8::from(wanted.audio)]);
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
    let object = if file.starts_with(XZ) {
        let mut object = Vec::new();
        liblzma::read::XzDecoder::new(file)
            .take(LARGEST_MODULE)
            .read_to_end(&mut object)
            .map_err(|error| {
                unsupported(format!(
                    "{path} could not be decompressed: {}",
                    said(&error)
                ))
            })?;
        object
    } else {
        file.to_vec()
    };
    modinfo::read(&object)
        .map(|modinfo| modinfo.firmware)
        .map_err(|error| unsupported(format!("{path}: {}", said(&error))))
}

/// The firmware, the microcode and SOF `wanted` asks for, laid from the
/// releases into a tree of their own, with the licence texts and the
/// record.
fn laid(
    facility: &dyn Facility,
    releases: &[Finished],
    wanted: &Wanted<'_>,
) -> Result<Rootfs, Error> {
    let mut tree = Rootfs::new();
    let mut record: BTreeMap<String, String> = BTreeMap::new();
    for release in releases {
        let name = release.name.as_str();
        let taken = match name {
            LINUX_FIRMWARE => true,
            INTEL_MICROCODE => wanted.microcode && admits(wanted.admitted, release)?,
            SOF_BIN => wanted.audio && admits(wanted.admitted, release)?,
            _ => {
                return Err(unsupported(format!(
                    "the base line names the finished release {name}, which the firmware's step \
                     lays with no family, the microcode or the audio: a release it is to lay is \
                     named here first"
                )));
            }
        };
        if !taken {
            continue;
        }
        let archive = facility
            .source(&release.source, (release.tag.as_str(), &release.released))
            .map_err(|refusal| Error::sandboxed(ID, format!("fetching {name}"), refusal))?;
        match &release.lays {
            Lays::Whence(whence) => {
                let catalogue = catalogue(release, &archive)?;
                let mut asking = wanted.asking.clone();
                if wanted.microcode {
                    asking.insert(Name::new(AMD_MICROCODE), Vec::new());
                }
                let selection = select(&catalogue, &asking, wanted.admitted);
                if let Some((path, why)) = selection.unknown.first_key_value() {
                    return Err(unsupported(format!(
                        "{name}: {path}, which a driver of the image asks for, is not taken: its \
                         licence {why}; under `proprietary: false` a file whose licence is not known to be \
                         free is never taken, nor left out unsaid: take what is proprietary, or \
                         leave out the hardware category that asks for it"
                    )));
                }
                let said = format!(
                    "kernel: of {name}, {} files and {} links laid; withheld by the consent: \
                     {}; asked for and listed nowhere in its WHENCE: {}",
                    selection.files.len(),
                    selection.links.len(),
                    said_list(&selection.withheld),
                    said_list(&selection.unlisted)
                );
                tracing::info!("{said}");
                whence_laid(
                    (release, &archive),
                    &selection,
                    &whence.to.to_string(),
                    (&mut tree, &mut record),
                )?;
            }
            Lays::Directories(_) => {
                directories_laid((release, &archive), (&mut tree, &mut record))?;
            }
        }
    }
    let mut lines = String::new();
    for (path, sha256) in &record {
        let _ = writeln!(lines, "{sha256}  {path}");
    }
    written(&mut tree, RECORD, lines.as_bytes())?;
    Ok(tree)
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
            tracing::info!("kernel: {} left out by the consent: {why}", release.name);
            Ok(false)
        }
        Err(why) => Err(unsupported(format!(
            "{}: its licence {why}; under `proprietary: false` a release whose licence is not \
             known to be free is never taken, nor left out unsaid",
            release.name
        ))),
    }
}

/// A release's tar, decompressed as its file's first bytes say.
fn members(archive: &[u8]) -> Box<dyn std::io::Read + '_> {
    if archive.starts_with(b"\xfd7zXZ\0") {
        Box::new(liblzma::read::XzDecoder::new_multi_decoder(archive))
    } else {
        Box::new(flate2::read::MultiGzDecoder::new(archive))
    }
}

/// The catalogue of linux-firmware's release, its `WHENCE`.
fn catalogue(release: &Finished, archive: &[u8]) -> Result<Catalogue, Error> {
    let wanted = format!("{}/{}", release.directory.as_str(), whence::FILE);
    let mut reader = atomos_archive_read::tar::Reader::bounded(members(archive), LIMITS);
    while let Some(member) = reader
        .next_member()
        .map_err(|error| unsupported(format!("{}: {}", release.name, said(&error))))?
    {
        if member.name == wanted.as_bytes() {
            let text = reader
                .contents(LARGEST_MEMBER)
                .map_err(|error| unsupported(format!("{wanted}: {}", said(&error))))?;
            return whence::read(&String::from_utf8_lossy(&text))
                .map_err(|error| unsupported(format!("{wanted}: {}", said(&error))));
        }
    }
    Err(unsupported(format!(
        "{} holds no {wanted}: what of it is whose, and under which licence, is said nowhere",
        release.name
    )))
}

/// Lay `selection` of linux-firmware's release under `to`, with its
/// `WHENCE` and the licence texts of what is laid. Refused: a file the
/// selection names that the release's tar does not hold, which `WHENCE`
/// says it does.
fn whence_laid(
    (release, archive): (&Finished, &[u8]),
    selection: &Selection,
    to: &str,
    (tree, record): (&mut Rootfs, &mut BTreeMap<String, String>),
) -> Result<(), Error> {
    let top = format!("{}/", release.directory.as_str());
    let mut left: BTreeSet<&str> = selection.files.iter().map(String::as_str).collect();
    let mut reader = atomos_archive_read::tar::Reader::bounded(members(archive), LIMITS);
    let refused =
        |error: &dyn std::error::Error| unsupported(format!("{}: {}", release.name, said(error)));
    while let Some(member) = reader.next_member().map_err(|error| refused(&error))? {
        let name = String::from_utf8_lossy(&member.name);
        let name = name.trim_end_matches('/').to_owned();
        judged(release, &name, &member)?;
        let Some(inside) = name.strip_prefix(&top) else {
            continue;
        };
        let place = if left.remove(inside) {
            format!("{to}/{inside}")
        } else if selection.texts.contains(inside) || inside == whence::FILE {
            release.text_laid(inside)
        } else {
            continue;
        };
        if member.kind != atomos_archive::tar::Kind::Regular {
            return Err(unsupported(format!(
                "{name} is no regular file of the release, and WHENCE lists it as one"
            )));
        }
        let bytes = reader
            .contents(LARGEST_MEMBER)
            .map_err(|error| refused(&error))?;
        put(tree, record, &place, &bytes)?;
    }
    if let Some(missing) = left.first() {
        return Err(unsupported(format!(
            "{} lists {missing} in its WHENCE, and its tar does not hold it",
            release.name
        )));
    }
    if let Some(missing) = selection
        .texts
        .iter()
        .map(String::as_str)
        .chain([whence::FILE])
        .find(|text| !tree.exists(&release.text_laid(text)))
    {
        return Err(unsupported(format!(
            "{}'s WHENCE names {missing} as the text of a licence of what is laid, and its tar \
             does not hold it",
            release.name
        )));
    }
    let links: Vec<(String, String)> = selection
        .links
        .iter()
        .map(|(link, target)| (format!("{to}/{link}"), target.clone()))
        .collect();
    linked(tree, record, &links)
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

/// Lay the directories `release` lays, and its licence texts.
fn directories_laid(
    (release, archive): (&Finished, &[u8]),
    (tree, record): (&mut Rootfs, &mut BTreeMap<String, String>),
) -> Result<(), Error> {
    let top = format!("{}/", release.directory.as_str());
    let texts: BTreeSet<&str> = release
        .texts
        .iter()
        .map(atomos_recipe::value::Word::as_str)
        .collect();
    let mut reader = atomos_archive_read::tar::Reader::bounded(members(archive), LIMITS);
    let refused =
        |error: &dyn std::error::Error| unsupported(format!("{}: {}", release.name, said(error)));
    let mut links = Vec::new();
    let mut texts_laid = 0;
    let mut met: BTreeSet<String> = BTreeSet::new();
    while let Some(member) = reader.next_member().map_err(|error| refused(&error))? {
        let name = String::from_utf8_lossy(&member.name);
        let name = name.trim_end_matches('/').to_owned();
        judged(release, &name, &member)?;
        let inside = name.strip_prefix(&top).unwrap_or_default();
        let place = if texts.contains(inside) {
            texts_laid += 1;
            release.text_laid(inside)
        } else if let Some(place) = release.laid(&name) {
            met.extend(inside.split('/').next().map(str::to_owned));
            place
        } else {
            continue;
        };
        match member.kind {
            atomos_archive::tar::Kind::Regular => {
                let bytes = reader
                    .contents(LARGEST_MEMBER)
                    .map_err(|error| refused(&error))?;
                put(tree, record, &place, &bytes)?;
            }
            atomos_archive::tar::Kind::Symlink => {
                links.push((place, String::from_utf8_lossy(&member.link).into_owned()));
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
    if texts_laid != texts.len() {
        return Err(unsupported(format!(
            "{}'s release holds {texts_laid} of the {} texts of its licence it names",
            release.name,
            texts.len()
        )));
    }
    linked(tree, record, &links)
}

/// Put the file `bytes` at `place`, and note it in the record.
fn put(
    tree: &mut Rootfs,
    record: &mut BTreeMap<String, String>,
    place: &str,
    bytes: &[u8],
) -> Result<(), Error> {
    written(tree, place, bytes)?;
    record.insert(
        place.to_owned(),
        hex::encode(atomos_cryptography::digest::sha256(bytes)),
    );
    Ok(())
}

/// Write the file `bytes` at `place` in `tree`.
fn written(tree: &mut Rootfs, place: &str, bytes: &[u8]) -> Result<(), Error> {
    tree.write(place, bytes, 0o644)
        .map_err(|source| Error::tree(ID, format!("laying {place}"), source))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_kernel_firmware::selection::Admitted;
    use atomos_kernel_modules::Name;
    use atomos_modulekit::facility::{Facility, Made};
    use atomos_modulekit::module::Error;
    use atomos_modulekit::rootfs::{Content, Rootfs};
    use atomos_modulekit::sandbox::Refusal;
    use atomos_recipe::finished::Finished;
    use atomos_recipe::source::Source;
    use atomos_recipe::value::Moment;

    use super::{
        ADMITTED, FAMILIES, Family, INTEL_MICROCODE, LINUX_FIRMWARE, MICROCODE, PROPRIETARY,
        RECORD, SOF_BIN, TAKEN, Wanted, asked, families_of, laid, releases,
    };

    /// A release's members, each a path and its bytes ([`archive`]).
    type Members = Vec<(&'static str, &'static [u8])>;

    /// Requirement: every real machine takes the network's and the
    /// storage's families, and each hardware category's own, each once
    /// (Q-466). Technique: equivalence partitioning -- no category, and
    /// two named. Oracle: Q-466's words.
    #[test]
    fn a_real_machine_takes_network_and_storage_and_its_categories() {
        let read = |source: &str| {
            atomos_config::recommended::on(
                "sites:\n  - name: here\n    timezone: Europe/Vienna\n",
                source,
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        };
        assert_eq!(
            families_of(&read("")),
            vec![Family::Network, Family::Storage]
        );
        assert_eq!(
            families_of(&read("hardware: [wifi, audio]\n")),
            vec![
                Family::Network,
                Family::Storage,
                Family::Wifi,
                Family::Audio
            ]
        );
    }

    /// A release's archive: `members` -- a path below its directory, or
    /// after `/` beside it, and a file's bytes or, after `link:`, a link's
    /// target, after `hard:` another name's path, `dir:` a directory -- as
    /// a tar, xz's or gzip's as its project compresses it, cut short where
    /// a file's bytes say `<CUT>`.
    fn archive(release: &Finished, members: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write as _;

        use atomos_archive::tar::{Format, Header, Writer};
        let mut tar = Writer::new(Vec::new(), Format::Pax);
        for (path, bytes) in members {
            let name = match path.strip_prefix('/') {
                Some(beside) => beside.to_owned(),
                None => format!("{}/{path}", release.directory.as_str()),
            };
            let header = if let Some(target) = bytes.strip_prefix(b"link:") {
                Header::symlink(name.as_bytes(), target)
            } else if let Some(original) = bytes.strip_prefix(b"hard:") {
                Header::hard_link(name.as_bytes(), original)
            } else if *bytes == b"dir:" {
                Header::directory(name.as_bytes())
            } else {
                Header::file(name.as_bytes(), bytes.len() as u64)
            };
            let data: &[u8] = if header.size > 0 { bytes } else { b"" };
            tar.put(&header, &mut &data[..]).expect("a member");
        }
        let mut tar = tar.finish().expect("a tar");
        if let Some(at) = tar.windows(5).position(|window| window == b"<CUT>") {
            tar.truncate(at);
        }
        if std::path::Path::new(&release.source.url.to_string())
            .extension()
            .is_some_and(|extension| extension.eq_ignore_ascii_case("xz"))
        {
            let mut xz = liblzma::write::XzEncoder::new(Vec::new(), 1);
            xz.write_all(&tar).expect("compressed");
            xz.finish().expect("compressed")
        } else {
            let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
            gz.write_all(&tar).expect("compressed");
            gz.finish().expect("compressed")
        }
    }

    /// The three releases, each a few members of its real layout -- or,
    /// for the release a test names, the members it gives instead; or, off
    /// line, none.
    #[derive(Default)]
    struct Releases {
        instead: Option<(&'static str, Members)>,
        offline: bool,
    }

    /// sof-bin's members that lay whole, but for `leaving` and with `adding`.
    fn sof(leaving: &str, adding: &[(&'static str, &'static [u8])]) -> Releases {
        let mut members: Members = vec![
            ("sof/sof-tgl.ri", b"sof"),
            ("sof-ace-tplg", b"link:sof-ipc4-tplg"),
            ("sof-ipc4/tgl/sof-tgl.ri", b"ipc4"),
            ("sof-ipc4-lib/lnl/drc.llext", b"library"),
            ("sof-ipc4-tplg/sof-hda.tplg", b"topology"),
            ("sof-tplg/sof-hda.tplg", b"old topology"),
            ("LICENCE.Intel", b"intel"),
            ("LICENCE.NXP", b"nxp"),
            ("Notice.NXP", b"notice"),
        ];
        members.retain(|(path, _)| !path.starts_with(leaving) || leaving.is_empty());
        members.extend_from_slice(adding);
        Releases {
            instead: Some((SOF_BIN, members)),
            offline: false,
        }
    }

    const WHENCE: &str = "Driver: e1000e - Intel network\n\n\
        File: e1000e/a.bin\n\
        Link: e1000e/b.bin -> a.bin\n\
        Licence: Redistributable. See LICENCE.e1000e for details.\n\
        SPDX-License-Identifier: LicenseRef-LICENCE.e1000e\n\n\
        File: e1000e/free.bin\n\
        Licence: GPLv2. See GPL-2 for details.\n\
        SPDX-License-Identifier: GPL-2.0-only\n\n\
        ----------\n\n\
        Driver: microcode_amd - AMD microcode\n\n\
        RawFile: amd-ucode/microcode_amd_fam19h.bin\n\
        Licence: Redistributable. See LICENSE.amd-ucode for details\n\
        SPDX-License-Identifier: LicenseRef-LICENSE.amd-ucode\n\n\
        ----------\n\n\
        Driver: other - nobody's\n\n\
        File: other.bin\n\
        Licence: Redistributable. See LICENCE.other for details.\n\
        SPDX-License-Identifier: LicenseRef-LICENCE.other\n";

    impl Facility for Releases {
        fn packages(
            &self,
            _: &[String],
        ) -> Result<Vec<atomos_modulekit::facility::Package>, Refusal> {
            Err(Refusal("no index".to_owned()))
        }

        fn kept_environment(
            &self,
            _: (&[String], &[(atomos_modulekit::module::ModuleId, u64)]),
            _: &atomos_modulekit::facility::Lay<'_>,
        ) -> Result<(Rootfs, Made), Error> {
            Err(Error::sandboxed(
                super::ID,
                "laying an environment",
                Refusal("none".to_owned()),
            ))
        }

        fn source(&self, source: &Source, given: (&str, &Moment)) -> Result<Vec<u8>, Refusal> {
            if self.offline {
                return Err(Refusal("off line".to_owned()));
            }
            let release = releases()
                .expect("the line")
                .into_iter()
                .find(|release| release.source == *source)
                .expect("a release of the line");
            // The step hands on the release's own tag and moment, which the
            // one verifier holds its project's word to.
            assert_eq!(
                given,
                (release.tag.as_str(), &release.released),
                "{}",
                release.name
            );
            if let Some((name, members)) = &self.instead
                && *name == release.name.as_str()
            {
                return Ok(archive(&release, members));
            }
            Ok(match release.name.as_str() {
                LINUX_FIRMWARE => archive(
                    &release,
                    &[
                        ("WHENCE", WHENCE.as_bytes()),
                        ("e1000e/a.bin", b"a"),
                        ("e1000e/free.bin", b"free"),
                        ("amd-ucode/microcode_amd_fam19h.bin", b"amd"),
                        ("other.bin", b"other"),
                        ("LICENSES/LICENCE.e1000e", b"terms"),
                        ("LICENSES/GPL-2", b"gpl"),
                        ("LICENSES/LICENSE.amd-ucode", b"amd's terms"),
                    ],
                ),
                INTEL_MICROCODE => archive(
                    &release,
                    &[
                        ("intel-ucode/06-ba-03", b"intel"),
                        ("intel-ucode-with-caveats/06-4f-01", b"caveat"),
                        ("license", b"intel's terms"),
                    ],
                ),
                _ => archive(
                    &release,
                    &[
                        ("sof/intel-signed/sof-tgl.ri", b"signed"),
                        ("sof/sof-tgl.ri", b"link:intel-signed/sof-tgl.ri"),
                        ("sof-ipc4/tgl/intel-signed/sof-tgl.ri", b"ipc4"),
                        ("sof-ipc4/rpl/sof-rpl.ri", b"link:../tgl/sof-tgl.ri"),
                        ("sof-ipc4/tgl/sof-tgl.ri", b"link:intel-signed/sof-tgl.ri"),
                        ("sof-ipc4-lib/lnl/intel-signed/drc.llext", b"library"),
                        ("sof-ipc4-tplg/sof-hda.tplg", b"topology"),
                        ("sof-ace-tplg", b"link:sof-ipc4-tplg"),
                        ("sof-tplg/sof-hda.tplg", b"old topology"),
                        ("sof/community/sof-tgl.ri", b"community"),
                        ("sof/sof-tgl.ldc", b"dictionary"),
                        ("tools/sof-logger", b"tool"),
                        ("LICENCE.Intel", b"intel"),
                        ("LICENCE.NXP", b"nxp"),
                        ("Notice.NXP", b"notice"),
                    ],
                ),
            })
        }

        fn recipe(
            &self,
            _: (&str, &[u8; 32]),
            build: &mut dyn FnMut() -> Result<Rootfs, Error>,
        ) -> Result<(Rootfs, Made), Error> {
            build().map(|built| (built, Made::Built))
        }

        fn sign_module(&self, _: &[u8]) -> Result<Vec<u8>, Refusal> {
            Err(Refusal("no key".to_owned()))
        }

        fn environment(&self) -> &dyn atomos_modulekit::sandbox::Sandbox {
            unreachable!("nothing is built in an environment")
        }
    }

    /// Requirement: what the drivers ask for is laid with its licence's
    /// text, every file in the record and nothing else; a vendor's terms
    /// only with the consent, the microcode and SOF with it alone, SOF's
    /// community firmware and its dictionaries never (M24.15; Q-521;
    /// decision 0118 amended). Technique: equivalence partitioning over
    /// the consent, with releases of a few members each. Oracle: the
    /// releases' members, by hand.
    #[test]
    fn what_the_drivers_ask_is_laid_with_its_texts_and_recorded_and_nothing_else() {
        let asking: BTreeMap<Name, Vec<String>> =
            [(Name::new("e1000e"), vec!["e1000e/b.bin".to_owned()])].into();
        let lay = |admitted, microcode| {
            let wanted = Wanted {
                asking: &asking,
                admitted,
                microcode,
                audio: true,
            };
            laid(
                &Releases::default(),
                &releases().expect("the line"),
                &wanted,
            )
            .expect("laid")
        };
        let files = |tree: &Rootfs| -> Vec<String> {
            tree.entries()
                .iter()
                .filter(|(_, entry)| !matches!(entry.content, Content::Directory))
                .map(|(path, _)| format!("/{path}"))
                .collect()
        };
        let consented = lay(Admitted::Proprietary, true);
        assert_eq!(
            files(&consented),
            [
                "/usr/lib/atomos/firmware",
                "/usr/lib/firmware/amd-ucode/microcode_amd_fam19h.bin",
                "/usr/lib/firmware/e1000e/a.bin",
                "/usr/lib/firmware/e1000e/b.bin",
                "/usr/lib/firmware/e1000e/free.bin",
                "/usr/lib/firmware/intel-ucode/06-ba-03",
                "/usr/lib/firmware/intel/sof-ace-tplg",
                "/usr/lib/firmware/intel/sof-ipc4-lib/lnl/intel-signed/drc.llext",
                "/usr/lib/firmware/intel/sof-ipc4-tplg/sof-hda.tplg",
                "/usr/lib/firmware/intel/sof-ipc4/rpl/sof-rpl.ri",
                "/usr/lib/firmware/intel/sof-ipc4/tgl/intel-signed/sof-tgl.ri",
                "/usr/lib/firmware/intel/sof-ipc4/tgl/sof-tgl.ri",
                "/usr/lib/firmware/intel/sof-tplg/sof-hda.tplg",
                "/usr/lib/firmware/intel/sof/intel-signed/sof-tgl.ri",
                "/usr/lib/firmware/intel/sof/sof-tgl.ri",
                "/usr/share/doc/intel-microcode/license",
                "/usr/share/doc/linux-firmware/LICENSES/GPL-2",
                "/usr/share/doc/linux-firmware/LICENSES/LICENCE.e1000e",
                "/usr/share/doc/linux-firmware/LICENSES/LICENSE.amd-ucode",
                "/usr/share/doc/linux-firmware/WHENCE",
                "/usr/share/doc/sof-bin/LICENCE.Intel",
                "/usr/share/doc/sof-bin/LICENCE.NXP",
                "/usr/share/doc/sof-bin/Notice.NXP",
            ]
        );
        let record =
            String::from_utf8_lossy(consented.read(RECORD).expect("the record")).into_owned();
        // Every file and every link to one is in the record, with the bytes
        // it reaches; the link to a directory is not.
        for path in files(&consented)
            .iter()
            .filter(|path| *path != RECORD && !path.ends_with("sof-ace-tplg"))
        {
            let file = path
                .replace("e1000e/b.bin", "e1000e/a.bin")
                .replace("sof/sof-tgl.ri", "sof/intel-signed/sof-tgl.ri")
                .replace("rpl/sof-rpl.ri", "tgl/intel-signed/sof-tgl.ri")
                .replace("tgl/sof-tgl.ri", "tgl/intel-signed/sof-tgl.ri");
            let bytes = consented.read(&file).expect("a file");
            let line = format!(
                "{}  {path}\n",
                hex::encode(atomos_cryptography::digest::sha256(bytes))
            );
            assert!(record.contains(&line), "{line}: {record}");
        }
        // Without the consent the free file alone, and its text.
        let free = lay(Admitted::Free, false);
        assert_eq!(
            files(&free),
            [
                "/usr/lib/atomos/firmware",
                "/usr/lib/firmware/e1000e/free.bin",
                "/usr/share/doc/linux-firmware/LICENSES/GPL-2",
                "/usr/share/doc/linux-firmware/WHENCE",
            ]
        );
    }

    /// What `releases` lay for e1000e's `b.bin`, with the consent, the
    /// microcode and the audio -- or why they refuse, said whole.
    fn laid_from(releases: &Releases) -> Result<Rootfs, String> {
        let asking: BTreeMap<Name, Vec<String>> =
            [(Name::new("e1000e"), vec!["e1000e/b.bin".to_owned()])].into();
        let wanted = Wanted {
            asking: &asking,
            admitted: Admitted::Proprietary,
            microcode: true,
            audio: true,
        };
        laid(releases, &releases_of_the_line(), &wanted).map_err(|error| atomos_error::said(&error))
    }

    /// Requirement: under a consent that takes nothing proprietary, a file
    /// a driver asks for whose licence is not known to be free refuses the
    /// build, the release and the path named, where a vendor's own terms
    /// are withheld (decision 0118; the coordinator's ruling (c) on
    /// kernelfirmware2's fold). Technique: error guessing, `NOASSERTION`
    /// where linux-firmware writes an identifier. Oracle: the rule's words.
    #[test]
    fn a_file_not_known_to_be_free_refuses_a_build_that_takes_nothing_proprietary() {
        const UNASSERTED: &str = "Driver: e1000e - Intel network\n\n\
            File: e1000e/a.bin\n\
            Link: e1000e/b.bin -> a.bin\n\
            Licence: Unknown.\n\
            SPDX-License-Identifier: NOASSERTION\n";
        let releases = linux_firmware(vec![
            ("WHENCE", UNASSERTED.as_bytes()),
            ("e1000e/a.bin", b"a"),
        ]);
        let asking: BTreeMap<Name, Vec<String>> =
            [(Name::new("e1000e"), vec!["e1000e/b.bin".to_owned()])].into();
        let wanted = Wanted {
            asking: &asking,
            admitted: Admitted::Free,
            microcode: false,
            audio: false,
        };
        let why = laid(&releases, &releases_of_the_line(), &wanted)
            .map(drop)
            .map_err(|error| atomos_error::said(&error))
            .expect_err("refused");
        assert!(
            why.contains(
                "linux-firmware: e1000e/a.bin, which a driver of the image asks for, is not \
                 taken: its licence NOASSERTION is not known to be free"
            ),
            "{why}"
        );
    }

    /// The base line's finished releases.
    fn releases_of_the_line() -> Vec<Finished> {
        releases().expect("the line")
    }

    /// Requirement: under a consent that takes nothing proprietary, a
    /// finished release is taken by its one licence where it is free, left
    /// out, said, where it is its vendor's own terms, and refuses the build,
    /// named, where its licence is not known to be free or does not read
    /// (decision 0118; the coordinator's ruling (c) on kernelfirmware2's
    /// fold). Technique: equivalence partitioning of the verdicts, each
    /// kind of identifier `NOASSERTION`, `NONE`, an unknown one and a form
    /// the reader of `WHENCE` does not read. Oracle: the rule's words.
    #[test]
    fn a_release_is_taken_free_left_out_proprietary_and_refused_not_known_to_be_free() {
        use atomos_recipe::finished::Licensing;

        let line = releases_of_the_line();
        let named = |name: &str| {
            line.iter()
                .find(|release| release.name.as_str() == name)
                .cloned()
                .expect("a release of the line")
        };
        let microcode = named(INTEL_MICROCODE);
        let with = |expression: &str| {
            let mut release = microcode.clone();
            let Licensing::Expression(licensed) = &mut release.licence else {
                panic!("the microcode's one licence");
            };
            licensed.expression = atomos_recipe::value::Licence::try_from(expression.to_owned())
                .expect("an SPDX expression");
            release
        };
        let admits = |admitted, release: &Finished| {
            super::admits(admitted, release).map_err(|error| atomos_error::said(&error))
        };
        assert_eq!(
            admits(Admitted::Proprietary, &with("NOASSERTION")),
            Ok(true)
        );
        assert_eq!(
            admits(Admitted::Free, &with("LicenseRef-x OR MIT")),
            Ok(true)
        );
        assert_eq!(admits(Admitted::Free, &microcode), Ok(false));
        let mut catalogued = microcode.clone();
        catalogued.licence = named(LINUX_FIRMWARE).licence;
        assert_eq!(admits(Admitted::Free, &catalogued), Ok(false));
        for (expression, said) in [
            (
                "NOASSERTION",
                "NOASSERTION is not known to be free: NOASSERTION is none",
            ),
            ("NONE", "NONE is not known to be free"),
            (
                "GPL-2.0-only AND Unheard-1.0",
                "Unheard-1.0 is none of the free licences",
            ),
            ("(MIT)", "\"(MIT)\" is no SPDX expression atomos reads"),
        ] {
            let why = admits(Admitted::Free, &with(expression)).expect_err("refused");
            assert!(
                why.contains("intel-microcode: its licence ") && why.contains(said),
                "{why}"
            );
        }
    }

    /// linux-firmware's release holding `members` instead of its own.
    fn linux_firmware(members: Members) -> Releases {
        Releases {
            instead: Some((LINUX_FIRMWARE, members)),
            offline: false,
        }
    }

    /// linux-firmware's own members, its catalogue and one file, and `more`.
    fn whole(more: &[(&'static str, &'static [u8])]) -> Members {
        let mut members: Members = vec![
            ("WHENCE", WHENCE.as_bytes()),
            ("amd-ucode/microcode_amd_fam19h.bin", b"amd"),
        ];
        members.extend_from_slice(more);
        members
    }

    /// Requirement: a release that is not what its project says -- not
    /// fetched, its tar broken, its catalogue missing or unreadable, a file
    /// or a text the catalogue names not in it, a member of a kind it does
    /// not lay, a link to what it leaves out, a directory it lays not in it
    /// -- refuses the build, saying which (M24.15; detect and warn, never
    /// repair). Technique: fault injection, one fault a release. Oracle:
    /// the refusal's words.
    #[test]
    fn a_release_that_is_not_what_its_project_says_refuses_the_build() {
        const LICENCES: [(&str, &[u8]); 3] = [
            ("LICENSES/LICENCE.e1000e", b"terms"),
            ("LICENSES/GPL-2", b"gpl"),
            ("LICENSES/LICENSE.amd-ucode", b"amd's terms"),
        ];
        let cases: Vec<(Releases, &str)> = vec![
            (
                Releases {
                    instead: None,
                    offline: true,
                },
                "off line",
            ),
            (
                linux_firmware(vec![("e1000e/a.bin", b"<CUT>"), ("WHENCE", b"")]),
                "linux-firmware: ",
            ),
            (linux_firmware(vec![("WHENCE", b"<CUT>")]), "WHENCE: "),
            (
                linux_firmware(vec![("WHENCE", b"File: /etc/passwd\n")]),
                "linux-firmware-20261124/WHENCE: ",
            ),
            (
                linux_firmware(vec![]),
                "holds no linux-firmware-20261124/WHENCE",
            ),
            (
                linux_firmware(whole(&[("e1000e/a.bin", b"link:other.bin")])),
                "is no regular file of the release",
            ),
            (
                linux_firmware(whole(&[("e1000e/a.bin", b"<CUT>")])),
                "linux-firmware: ",
            ),
            (
                linux_firmware(whole(&LICENCES)),
                "lists e1000e/a.bin in its WHENCE, and its tar does not hold it",
            ),
            (
                linux_firmware(whole(&[
                    ("/elsewhere", b"beside the release"),
                    ("e1000e/a.bin", b"a"),
                    ("e1000e/free.bin", b"free"),
                ])),
                "names LICENSES/GPL-2 as the text of a licence",
            ),
            (
                sof(
                    "",
                    &[
                        ("sof/community/x.ri", b"x"),
                        ("sof/x.ri", b"link:community/x.ri"),
                    ],
                ),
                "reaches nothing laid of its release",
            ),
            (
                sof(
                    "",
                    &[
                        ("sof/d", b"dir:"),
                        ("sof/h.ri", b"hard:sof-bin-2026.09.2/sof/sof-tgl.ri"),
                    ],
                ),
                "which lays files and links alone",
            ),
            (sof("", &[("sof/x.ri", b"<CUT>")]), "sof-bin: "),
            (sof("sof-tplg", &[]), "holds no sof-tplg, which it lays"),
            (
                sof("Notice.NXP", &[]),
                "holds 2 of the 3 texts of its licence",
            ),
            (
                sof("", &[("sof/a/b.ri", b"b"), ("sof/a", b"a")]),
                "laying /usr/lib/firmware/intel/sof/a",
            ),
            (
                sof("", &[("sof/a/b.ri", b"b"), ("sof/a", b"link:b.ri")]),
                "laying a firmware's link",
            ),
        ];
        for (releases, expected) in cases {
            let why = laid_from(&releases).expect_err(expected);
            assert!(why.contains(expected), "{expected}: {why}");
        }
    }

    /// Requirement: a member that climbs or is absolute, or a link that is
    /// absolute or leaves the release's directory, resolved from its own
    /// place, refuses the release whole, the member named -- whether the
    /// step would lay it or not (the coordinator's ruling (b) on
    /// kernelfirmware2's fold; M24.15). Technique: fault injection, one
    /// member a release. Oracle: the refusal's words.
    #[test]
    fn a_release_whose_tar_reaches_outside_its_directory_is_refused_whole() {
        let cases: Vec<(Releases, &str)> = vec![
            (
                linux_firmware(whole(&[("/../outside.bin", b"x")])),
                "linux-firmware: its tar holds \"../outside.bin\", a name that is absolute or has \
                 an empty, `.` or `..` part: the release is refused whole",
            ),
            (
                linux_firmware(whole(&[("//etc/outside.bin", b"x")])),
                "its tar holds \"/etc/outside.bin\", a name that is absolute",
            ),
            (
                linux_firmware(whole(&[("e1000e/../../outside.bin", b"x")])),
                "its tar holds \"linux-firmware-20261124/e1000e/../../outside.bin\", a name",
            ),
            (
                linux_firmware(whole(&[("e1000e/out.bin", b"link:../../outside.bin")])),
                "\"linux-firmware-20261124/e1000e/out.bin\", a link to \"../../outside.bin\", which \
                 is absolute or leaves the release's directory",
            ),
            (
                sof("", &[("sof/shadow.ri", b"link:/etc/shadow")]),
                "sof-bin: its tar holds \"sof-bin-2026.09.2/sof/shadow.ri\", a link to \
                 \"/etc/shadow\", which is absolute",
            ),
            (
                sof("", &[("sof/up.ri", b"link:../../sof-tgl.ri")]),
                "a link to \"../../sof-tgl.ri\", which is absolute or leaves the release's directory",
            ),
        ];
        for (releases, expected) in cases {
            let why = laid_from(&releases).expect_err(expected);
            assert!(why.contains(expected), "{expected}: {why}");
        }
    }

    /// A sandbox whose build facility is `0`.
    struct Fetching(Releases);

    impl atomos_modulekit::sandbox::Sandbox for Fetching {
        fn run(&self, _: &mut Rootfs, _: &atomos_modulekit::sandbox::Grant) -> Result<(), Refusal> {
            Ok(())
        }

        fn facility(&self) -> Option<&dyn Facility> {
            Some(&self.0)
        }
    }

    /// The kernel's step laying the firmware `families` ask for, with the
    /// consent and the microcode, into `image`, by `sandbox`.
    fn lay_into(
        families: &str,
        image: &mut Rootfs,
        sandbox: &dyn atomos_modulekit::sandbox::Sandbox,
    ) -> Result<(), String> {
        let mut step = atomos_modulekit::step::Step::new(
            super::ID,
            super::SUMMARY,
            atomos_modulekit::limit::Limit::minutes(1),
        );
        for (key, value) in [
            (FAMILIES, families),
            (ADMITTED, PROPRIETARY),
            (MICROCODE, TAKEN),
        ] {
            step.inputs.insert(key.to_owned(), value.to_owned());
        }
        let sources = atomos_modulekit::sources::Sources::new("/nonexistent");
        let written = atomos_modulekit::written::Written::default();
        super::lay(
            &step,
            &mut atomos_modulekit::build::Build {
                image,
                sources: &sources,
                sandbox,
                written: &written,
            },
        )
        .map_err(|error| atomos_error::said(&error))
    }

    /// Requirement: the step lays what it builds into the image, leaves a
    /// directory the image has as it is, and refuses a family the planner
    /// makes none of, a build without a facility to fetch by, and an image
    /// whose firmware directory is a link (M24.15). Technique: equivalence
    /// partitioning over the step's inputs and the image. Oracle: the
    /// record laid, and each refusal's words.
    #[test]
    fn the_step_lays_its_result_into_the_image_and_refuses_what_it_cannot() {
        let mut image = Rootfs::new();
        image
            .write("/usr/lib/os-release", b"ID=atomos\n", 0o644)
            .expect("a file");
        lay_into(
            "network storage",
            &mut image,
            &Fetching(Releases::default()),
        )
        .expect("laid");
        let record = String::from_utf8_lossy(image.read(RECORD).expect("the record")).into_owned();
        assert!(
            record.contains("  /usr/lib/firmware/amd-ucode/microcode_amd_fam19h.bin\n"),
            "{record}"
        );
        assert!(image.read("/usr/lib/os-release").is_some());

        let refused = |families: &str,
                       image: &mut Rootfs,
                       sandbox: &dyn atomos_modulekit::sandbox::Sandbox,
                       expected: &str| {
            let why = lay_into(families, image, sandbox).expect_err(expected);
            assert!(why.contains(expected), "{expected}: {why}");
        };
        let fetching = Fetching(Releases::default());
        refused(
            "bogus",
            &mut Rootfs::new(),
            &fetching,
            "\"bogus\" is no family of devices",
        );
        refused(
            "network",
            &mut Rootfs::new(),
            &atomos_modulekit::sandbox::Refusing,
            "gives no build facility",
        );
        let mut linked = Rootfs::new();
        linked
            .link("/usr/lib/firmware", "/srv/firmware")
            .expect("a link");
        refused("network", &mut linked, &fetching, "laying the firmware");
        let offline = Fetching(Releases {
            instead: None,
            offline: true,
        });
        // A release that could not be had is named -- the first the step
        // fetches, Intel's microcode, which the consent takes here -- and so
        // is why.
        for expected in ["kernel: fetching intel-microcode", "off line"] {
            refused("network", &mut Rootfs::new(), &offline, expected);
        }

        // A kernel whose network driver asks for its file: laid, and kept
        // under a key that names it.
        let mut machine = tree_of(vec![
            (
                "modules.dep",
                b"kernel/drivers/net/ethernet/intel/e1000e/e1000e.ko:\n".to_vec(),
            ),
            (
                "kernel/drivers/net/ethernet/intel/e1000e/e1000e.ko",
                atomos_testkit::kernel_module::object(&["name=e1000e", "firmware=e1000e/b.bin"]),
            ),
        ]);
        lay_into("network", &mut machine, &fetching).expect("laid");
        assert!(machine.read("/usr/lib/firmware/e1000e/a.bin").is_some());
    }

    /// Requirement: a base line whose finished releases cannot be read
    /// refuses the build, saying why. Technique: error guessing. Oracle:
    /// the recipe reader's refusal, said whole.
    #[test]
    fn a_line_whose_releases_cannot_be_read_says_why() {
        let error = atomos_recipe::finished::read("x", "nonsense").expect_err("no release");
        let said = atomos_error::said(&super::unread(&error));
        assert!(
            said.contains("the base line's finished releases: "),
            "{said}"
        );
    }

    /// The base line's releases as their pins name them, each read from
    /// `directory` by its file's name and held to its pinned size and
    /// SHA-256: what the build facility hands the step once it has checked
    /// each release's own word (`atomos_engine::facility`).
    struct Pinned {
        directory: std::path::PathBuf,
    }

    impl Facility for Pinned {
        fn packages(
            &self,
            _: &[String],
        ) -> Result<Vec<atomos_modulekit::facility::Package>, Refusal> {
            Err(Refusal("no index".to_owned()))
        }

        fn kept_environment(
            &self,
            _: (&[String], &[(atomos_modulekit::module::ModuleId, u64)]),
            _: &atomos_modulekit::facility::Lay<'_>,
        ) -> Result<(Rootfs, Made), Error> {
            Err(Error::sandboxed(
                super::ID,
                "laying an environment",
                Refusal("none".to_owned()),
            ))
        }

        fn source(&self, source: &Source, _: (&str, &Moment)) -> Result<Vec<u8>, Refusal> {
            let url = source.url.to_string();
            let name = url.rsplit('/').next().unwrap_or_default();
            let bytes = std::fs::read(self.directory.join(name))
                .map_err(|error| Refusal(format!("{name}: {}", atomos_error::said(&error))))?;
            let laid = atomos_recipe::source::Pin::File {
                sha256: atomos_recipe::value::Sha256::of(&bytes),
                size: bytes.len() as u64,
            };
            if source.pin != laid {
                return Err(Refusal(format!("{name} is not the file its pin names")));
            }
            Ok(bytes)
        }

        fn recipe(
            &self,
            _: (&str, &[u8; 32]),
            build: &mut dyn FnMut() -> Result<Rootfs, Error>,
        ) -> Result<(Rootfs, Made), Error> {
            build().map(|built| (built, Made::Built))
        }

        fn sign_module(&self, _: &[u8]) -> Result<Vec<u8>, Refusal> {
            Err(Refusal("no key".to_owned()))
        }

        fn environment(&self) -> &dyn atomos_modulekit::sandbox::Sandbox {
            unreachable!("nothing is built in an environment")
        }
    }

    /// Every file below `directory` of the host, written into `image`
    /// under `at`.
    fn loaded(image: &mut Rootfs, directory: &std::path::Path, at: &str) {
        for entry in std::fs::read_dir(directory).expect("a directory") {
            let entry = entry.expect("an entry");
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().into_owned();
            let kind = entry.file_type().expect("its kind");
            if kind.is_dir() {
                loaded(image, &path, &format!("{at}/{name}"));
            } else if kind.is_file() {
                image
                    .write(
                        &format!("{at}/{name}"),
                        &std::fs::read(&path).expect("a file"),
                        0o644,
                    )
                    .expect("written");
            }
        }
    }

    /// A path's environment variable, read.
    fn given(variable: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(
            std::env::var_os(variable).unwrap_or_else(|| panic!("{variable} is not set")),
        )
    }

    /// Requirement: the step lays the base line's pinned releases whole for
    /// every family a real machine can take, with every licence text their
    /// catalogue names and a record that names every file it laid with its
    /// bytes, every line of it laid -- under either consent (M24.15; review
    /// finding 4: the step had been run on archives of a few members
    /// alone). Technique: measurement over the real releases and a real
    /// kernel's module tree, on a build VM. Oracle: the record against the
    /// tree laid, file by file; what it prints -- counts, sizes, time and
    /// the peak resident size -- is read and recorded (measurement 0365).
    #[test]
    #[ignore = "a measurement: run it with --ignored when a kernel or a release of the base line is taken"]
    fn the_pinned_releases_lay_every_family_whole() {
        let modules = given("ATOMOS_FIRMWARE_MODULES");
        let version = modules
            .file_name()
            .expect("the kernel's release")
            .to_string_lossy()
            .into_owned();
        let mut image = Rootfs::new();
        loaded(&mut image, &modules, &format!("/usr/lib/modules/{version}"));
        let asking = asked(&image, &atomos_kernel_firmware::families::ALL).expect("asked");
        let pinned = Pinned {
            directory: given("ATOMOS_FIRMWARE_RELEASES"),
        };
        for (admitted, microcode) in [(Admitted::Proprietary, true), (Admitted::Free, false)] {
            let started = std::time::Instant::now();
            let wanted = Wanted {
                asking: &asking,
                admitted,
                microcode,
                audio: true,
            };
            let tree = laid(&pinned, &releases_of_the_line(), &wanted)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let took = started.elapsed();
            let record: BTreeMap<String, String> =
                String::from_utf8_lossy(tree.read(RECORD).expect("the record"))
                    .lines()
                    .map(|line| {
                        let (sha256, path) = line.split_once("  ").expect("a sha256sum line");
                        (path.to_owned(), sha256.to_owned())
                    })
                    .collect();
            let (mut files, mut links, mut bytes) = (0, 0, 0);
            for (path, entry) in tree.entries() {
                let path = format!("/{path}");
                match &entry.content {
                    Content::File(contents) => {
                        files += 1;
                        bytes += contents.len();
                        if path != RECORD {
                            assert_eq!(
                                record.get(&path),
                                Some(&hex::encode(atomos_cryptography::digest::sha256(contents))),
                                "{path}"
                            );
                        }
                    }
                    Content::Symlink(_) => links += 1,
                    _ => {}
                }
            }
            for path in record.keys() {
                assert!(tree.exists(path), "{path} is recorded and not laid");
            }
            println!(
                "{admitted:?}, microcode {microcode}: modules {}, files {files}, links {links}, \
                 {} KiB, record lines {}, {:.1} s",
                asking.len(),
                bytes >> 10,
                record.len(),
                took.as_secs_f64()
            );
        }
        let status = std::fs::read_to_string("/proc/self/status").expect("its status");
        let peak = status
            .lines()
            .find(|line| line.starts_with("VmHWM:"))
            .unwrap_or("VmHWM: unknown");
        println!("peak resident size: {peak}");
    }

    /// Requirement: the step lays each finished release it knows by its
    /// name, and refuses one it does not, so that a fourth release on the
    /// base line is never laid with the audio unasked (review finding 8).
    /// Technique: error guessing -- sof-bin's release under another name.
    /// Oracle: the refusal's words.
    #[test]
    fn a_release_the_step_does_not_know_refuses_the_build() {
        let mut line = releases_of_the_line();
        let mut unknown = line
            .iter()
            .find(|release| release.name.as_str() == SOF_BIN)
            .expect("sof-bin")
            .clone();
        unknown.name =
            atomos_recipe::value::Name::try_from("sof-other".to_owned()).expect("a name");
        line.push(unknown);
        let asking = BTreeMap::new();
        let wanted = Wanted {
            asking: &asking,
            admitted: Admitted::Proprietary,
            microcode: false,
            audio: false,
        };
        let why = laid(&Releases::default(), &line, &wanted)
            .map(|_| ())
            .map_err(|error| atomos_error::said(&error))
            .expect_err("refused");
        assert!(
            why.contains("the base line names the finished release sof-other"),
            "{why}"
        );
    }

    /// An image whose kernel's module tree holds `files`, each a path below
    /// the release's directory and its bytes.
    fn tree_of(files: Vec<(&str, Vec<u8>)>) -> Rootfs {
        let mut image = Rootfs::new();
        for (path, bytes) in files {
            image
                .write(
                    &format!("/usr/lib/modules/6.12.0-amd64/{path}"),
                    &bytes,
                    0o644,
                )
                .expect("a file");
        }
        image
    }

    /// `bytes`, compressed as Debian's kernel compresses its modules.
    fn xz(bytes: &[u8]) -> Vec<u8> {
        use std::io::Write as _;

        let mut encoder = liblzma::write::XzEncoder::new(Vec::new(), 6);
        encoder.write_all(bytes).expect("compressed");
        encoder.finish().expect("compressed")
    }

    /// Requirement: the firmware asked for is each carried module's own,
    /// read from its `.modinfo`, compressed or not, by `modules.dep`'s
    /// closure; a module tree without `modules.dep`, or a module that
    /// cannot be read, refuses the build (M24.15; the one modules.dep
    /// reader, M15.71). Technique: equivalence partitioning, and fault
    /// injection. Oracle: the objects' `.modinfo`, by hand.
    #[test]
    fn the_firmware_asked_is_each_carried_module_s_own() {
        use atomos_testkit::kernel_module::object;

        let e1000e = "kernel/drivers/net/ethernet/intel/e1000e/e1000e.ko.xz";
        let r8169 = "kernel/drivers/net/ethernet/realtek/r8169.ko";
        let image = tree_of(vec![
            ("modules.dep", format!("{e1000e}:\n{r8169}:\n").into_bytes()),
            (
                e1000e,
                xz(&object(&["name=e1000e", "firmware=e1000e/a.bin"])),
            ),
            (
                r8169,
                object(&["name=r8169", "firmware=rtl_nic/rtl8168h-2.fw"]),
            ),
        ]);
        let asking = asked(&image, &[Family::Network]).expect("asked");
        assert_eq!(
            asking,
            BTreeMap::from([
                (Name::new("e1000e"), vec!["e1000e/a.bin".to_owned()]),
                (Name::new("r8169"), vec!["rtl_nic/rtl8168h-2.fw".to_owned()]),
            ])
        );
        assert!(asked(&image, &[Family::Audio]).expect("asked").is_empty());

        let refused = |files: Vec<(&str, Vec<u8>)>, why: &str| {
            let error = asked(&tree_of(files), &[Family::Network]).expect_err(why);
            let said = atomos_error::said(&error);
            assert!(said.contains(why), "{why}: {said}");
        };
        refused(
            vec![(r8169, object(&["name=r8169"]))],
            "which depmod writes beside them",
        );
        refused(
            vec![("modules.dep", b"nothing of its form\n".to_vec())],
            "modules.dep: ",
        );
        refused(
            vec![("modules.dep", format!("{r8169}:\n").into_bytes())],
            "is a module that is no regular file",
        );
        refused(
            vec![
                ("modules.dep", format!("{e1000e}:\n").into_bytes()),
                (e1000e, b"\xfd7zXZ\0 and then nothing of xz's".to_vec()),
            ],
            "could not be decompressed",
        );
        refused(
            vec![
                ("modules.dep", format!("{r8169}:\n").into_bytes()),
                (r8169, b"no ELF".to_vec()),
            ],
            "r8169.ko: ",
        );
    }
}
