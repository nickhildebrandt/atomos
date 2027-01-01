// SPDX-License-Identifier: Apache-2.0

//! The microcode a real machine takes, held at the build to the table of
//! the oldest acceptable microcode of the kernel the line builds (roadmap
//! M8.45; decision 0416 as amended 2027-01-01): no image carries Intel
//! microcode its own kernel calls old, so that
//! `/sys/devices/system/cpu/vulnerabilities/old_microcode` never reads
//! `Vulnerable` where an atomos image runs, and fitness's
//! `processor-vulnerable` reads that directory whole, with no exception
//! (`atomos_hardware::fitness`).
//!
//! The table is the kernel's own source file
//! ([`atomos_kernel_firmware::minimum::FILE`]) of the line's one kernel
//! recipe (`atomos-base-line`'s `linux`, the kernel every image is to boot:
//! decision 0300), taken out of the release the recipe pins, held to its
//! pin and its signature by the facility's one verifier, and kept under
//! the recipe's version and pin and this module's epoch, so that it is
//! read once for every image of a base line. Each file the Intel release
//! lays is read as the kernel's early loader reads it
//! ([`atomos_kernel_firmware::microcode`]) and judged against the table as
//! the kernel judges a running processor
//! ([`atomos_kernel_firmware::minimum::judge`]): a processor and platform
//! the updates do not bring to the revision the kernel accepts refuses the
//! image, naming both revisions and the two releases.
//!
//! Judged is what can run an image: an Intel processor whose family and
//! model can have the line's processor level ([`BASELINE`], decision 0301;
//! `Level::possible_on_intel`), family 6 from Haswell on and the families
//! above 15. What cannot is left out, and the table holds some of it to
//! what no release of Intel's meets: the Pentium 4 and its Xeons, family
//! 15, to other models' revisions -- its model 0 is the kernel's wildcard
//! (`X86_MODEL_ANY`), so the entries of Willamette's model 0 take every
//! model of the family first -- and the Pentium II's 06-03-02 to an update
//! whose signature is not its own (Intel's microcode-20261110). AMD's
//! processors the kernel judges by no such table, and nothing of AMD's is
//! judged here.

use atomos_archive_read::limits::Limits;
use atomos_error::said;
use atomos_hardware::level::BASELINE;
use atomos_kernel_firmware::{microcode, minimum};
use atomos_modulekit::facility::Facility;
use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::Rootfs;
use atomos_recipe::Recipe;
use atomos_recipe::finished::Finished;
use atomos_recipe::source::{self, Pin};
use atomos_recipe::system::Build;

use super::{ID, LIMITS, members, unsupported};

/// What the kernel's table is kept as, in a person's words.
pub(super) const TABLE: &str = "the kernel's table of the oldest acceptable microcode";

/// The one file of the kept table: the kernel's file, as its release holds
/// it.
const KEPT: &str = "/intel-ucode-defs.h";

/// The bounds the kernel's release is read within: linux-firmware's, with
/// room for the kernel's 102,395 members (Linux 7.3.10) and as many again;
/// the reader stops at the table, about a third of the way in.
const SOURCE_LIMITS: Limits = Limits {
    entries: 250_000,
    ..LIMITS
};

/// The most bytes the table may have: 241 lines of about 150 bytes in
/// Linux 7.3.10, a hundred times that.
const LARGEST_TABLE: u64 = 4 << 20;

/// Hold the updates `laid` -- the files of the Intel release `release`, each
/// laid in `tree` -- to the kernel's table, as [`facility`](Facility)
/// keeps it or takes it out of the kernel's release: said where they hold.
///
/// # Errors
///
/// A processor and platform an image can run on whose newest update is
/// older than its kernel accepts, a debug revision or none, each named; a
/// file the kernel's loader would refuse; a table that cannot be had or
/// read.
pub(super) fn held(
    facility: &dyn Facility,
    tree: &Rootfs,
    (release, laid): (&Finished, &[(String, String)]),
) -> Result<(), Error> {
    let kernel = kernel()?;
    let table = table(facility, &kernel)?;
    let mut updates = Vec::new();
    for (place, _) in laid {
        // A row is a file laid in `tree` just before: one that is not is
        // read as no bytes, which hold no update and are refused.
        let bytes = tree.read(place).unwrap_or_default();
        updates.extend(microcode::read(bytes).map_err(|error| {
            unsupported(format!(
                "{place}, of {} {}, is no file of microcode the kernel loads: {}",
                release.name,
                release.version,
                said(&error)
            ))
        })?);
    }
    let judgement = minimum::judge(&table, &updates, |processor| {
        BASELINE.possible_on_intel(processor.family, processor.model)
    });
    if !judgement.shortfalls.is_empty() {
        let each: Vec<String> = judgement
            .shortfalls
            .iter()
            .map(ToString::to_string)
            .collect();
        return Err(unsupported(format!(
            "the microcode of {} {} is older than Linux {}, the line's kernel, accepts by its \
             table {}, which would say `old_microcode: Vulnerable` on {} processors and \
             platforms: {}; a release of the microcode as new as the kernel's table is taken \
             first (decision 0416 as amended 2027-01-01)",
            release.name,
            release.version,
            kernel.version,
            minimum::FILE,
            each.len(),
            each.join("; ")
        )));
    }
    atomos_journal::event!(
        Info,
        &atomos_journal::message::build::MICROCODE_HELD,
        "kernel: the microcode of {} {} is as new as Linux {} accepts for each of the {} \
         processors and platforms its table names or an update serves; {} more, of processors \
         that cannot have {}, which no atomos image runs on, not judged",
        release.name,
        release.version,
        kernel.version,
        judgement.judged,
        judgement.outside,
        BASELINE.word()
    );
    Ok(())
}

/// The line's kernel: its one recipe of a kernel build ([`the_kernel`]).
fn kernel() -> Result<Recipe, Error> {
    the_kernel(atomos_base_line::recipes().map_err(|error| unread(&error))?)
}

/// The base line's recipes, unreadable: said whole.
pub(super) fn unread(error: &atomos_recipe::Refused) -> Error {
    unsupported(format!("the base line's recipes: {}", said(error)))
}

/// The one recipe of `recipes` that builds a kernel.
///
/// # Errors
///
/// Recipes of no kernel, or of more than one: the microcode is held to one
/// kernel's table.
pub(super) fn the_kernel(recipes: Vec<Recipe>) -> Result<Recipe, Error> {
    let mut kernels: Vec<Recipe> = recipes
        .into_iter()
        .filter(|recipe| matches!(recipe.build, Build::Kernel(_)))
        .collect();
    match kernels.pop() {
        Some(kernel) if kernels.is_empty() => Ok(kernel),
        _ => Err(unsupported(format!(
            "the base line builds {} kernels, and the microcode is held to the table of its one",
            kernels.len() + usize::from(!kernels.is_empty())
        ))),
    }
}

/// Why the table could not be kept: `source`, where its tree refused its
/// file.
pub(super) fn unkept(source: atomos_modulekit::rootfs::Error) -> Error {
    Error::tree(ID, TABLE, source)
}

/// The table of `kernel`, as the facility keeps it, or taken out of its
/// release where none is kept, and read.
fn table(facility: &dyn Facility, kernel: &Recipe) -> Result<minimum::Table, Error> {
    let (kept, _) = facility.recipe((TABLE, &key(kernel)), &mut || taken_out(facility, kernel))?;
    let text = kept.read(KEPT).ok_or_else(|| {
        unsupported(format!(
            "{TABLE} of Linux {} was kept without its file",
            kernel.version
        ))
    })?;
    minimum::read(&String::from_utf8_lossy(text))
        .map_err(|error| unsupported(format!("Linux {}: {}", kernel.version, said(&error))))
}

/// What the table is kept under: this module's code, and the kernel's
/// name, version and pin -- nothing of any one machine.
fn key(kernel: &Recipe) -> [u8; 32] {
    let (Pin::File { sha256, .. } | Pin::Content(source::Content { sha256, .. })) =
        &kernel.source.pin;
    let mut key =
        atomos_cryptography::digest::Framed::new("atomos kernel's table of the oldest microcode");
    key.field(&crate::epochs::of(ID));
    key.field(kernel.name.as_str().as_bytes());
    key.field(kernel.version.as_str().as_bytes());
    key.field(sha256.to_string().as_bytes());
    key.finish()
}

/// The table, taken out of `kernel`'s release: fetched, held to its pin and
/// its project's word by the facility, and read to the member below its
/// top directory at [`minimum::FILE`].
fn taken_out(facility: &dyn Facility, kernel: &Recipe) -> Result<Rootfs, Error> {
    let name = kernel.name.as_str();
    let archive = facility
        .source(&kernel.source, (kernel.tag.as_str(), &kernel.released))
        .map_err(|refusal| Error::sandboxed(ID, format!("fetching {name}"), refusal))?;
    let broken = |error: &dyn std::error::Error| {
        unsupported(format!("{name} {}: {}", kernel.version, said(error)))
    };
    let mut reader = atomos_archive_read::tar::Reader::bounded(members(&archive), SOURCE_LIMITS);
    while let Some(member) = reader.next_member().map_err(|error| broken(&error))? {
        let path = String::from_utf8_lossy(&member.name);
        let table = member.kind == atomos_archive::tar::Kind::Regular
            && path
                .split_once('/')
                .is_some_and(|(_, inside)| inside == minimum::FILE);
        if table {
            let bytes = reader
                .contents(LARGEST_TABLE)
                .map_err(|error| broken(&error))?;
            let mut kept = Rootfs::new();
            kept.write(KEPT, &bytes, 0o644).map_err(unkept)?;
            return Ok(kept);
        }
    }
    Err(unsupported(format!(
        "{name} {}'s release holds no {}, which its table of the oldest acceptable microcode is \
         read from",
        kernel.version,
        minimum::FILE
    )))
}
