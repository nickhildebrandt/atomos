// SPDX-License-Identifier: Apache-2.0

//! One configuration, one image.
//!
//! The four pieces in order, and nothing else: the plan is derived, the steps
//! run -- the first of them laying a root of Debian's packages into a tree
//! that starts empty (Q-375) -- the tree is packed, and the packed tree
//! becomes something a machine can be started from. Each
//! of those is somewhere else and testable on its own; what lives here is only
//! the order they go in.
//!
//! **The tree is data** from the registry to the image
//! ([decision 0010](../../../../docs/decisions/0010-the-tree-is-data.md)): modules
//! write into it, not onto a disk. Two things put it on a disk, both on
//! purpose — the sandbox, for the programs that need a filesystem (§15.5), and
//! the cache, which keeps what the steps did. The caller hands in something to
//! write the image to, and that is the only output.

pub mod accounts;
pub(crate) mod copied;
mod dated;
pub mod downloaded;
mod kept;
pub(crate) mod laid;
pub(crate) mod owned;
pub mod sound;
pub mod udisks;

mod reach;

use std::collections::{BTreeMap, BTreeSet};

use atomos_config::expectations::{self, Claimed};
use atomos_config::project::plane::Management;
use atomos_config::schema::{Config, Target};
use atomos_config::warnings::{self, Said, Warning};
use atomos_gettext::Message;
use atomos_image::disk::OwnedSystem;
use atomos_image::squashfs::Zstd;
use atomos_journal::entry::FieldName;
use atomos_journal::event;
use atomos_modulekit::download::Pin;
use atomos_modulekit::module::{Asking, ModuleId};
use atomos_modulekit::proofs::Kept;
use atomos_modulekit::registry::Registry;
use atomos_modulekit::rootfs::{self, Rootfs};
use atomos_modulekit::sandbox::Sandbox;
use atomos_modulekit::sources::Sources;

use crate::manifest::{self, Manifest};
use crate::material::{self, Material};
use crate::progress::{self, At, Progress, Shifted, Stages};
use crate::store::Cache;
use crate::tmpfiles::set_again;
use crate::upstream::Asked;
use crate::{audit, bootstrap, deliver, plan, run, tooling};

/// The debug line of a plan worked out, how long it took in its field
/// ([`TOOK`]).
pub const PLAN_WORKED_OUT: &str = "the plan worked out";

/// The debug line of a step that installs packages, weighed before it runs:
/// its position ([`POSITION`]), how many packages it installs
/// ([`PACKAGES`]), how much room they take unpacked at most
/// ([`UNPACKED_KIB`]), and how long it may take besides its limit
/// ([`ALLOWANCE`], [`LIMIT`]) and its waits for its downloads.
pub const STEP_WEIGHED: &str = "a step weighed";

/// The debug line of the packages asked for ahead of the steps: how many
/// ([`PACKAGES`]) and from which step on ([`POSITION`]).
pub const PACKAGES_ASKED_AHEAD: &str = "packages asked for ahead of the steps";

/// How long the work a line tells of took.
pub const TOOK: FieldName = FieldName::new("ATOMOS_TOOK");

/// A step's position in the plan, from 1.
pub const POSITION: FieldName = FieldName::new("ATOMOS_STEP_POSITION");

/// How many packages a line tells of.
pub const PACKAGES: FieldName = FieldName::new("ATOMOS_PACKAGES");

/// How many kibibytes a step's packages take unpacked at most.
pub const UNPACKED_KIB: FieldName = FieldName::new("ATOMOS_UNPACKED_KIB");

/// How long a step may take besides its limit, which the build's watchdog
/// grants it.
pub const ALLOWANCE: FieldName = FieldName::new("ATOMOS_STEP_ALLOWANCE");

/// A step's limit.
pub const LIMIT: FieldName = FieldName::new("ATOMOS_STEP_LIMIT");

/// What the steps produced, before anything is made of it.
///
/// The tree, and what a person is told about how it came about. It is a
/// separate answer from [`Built`] because it is a separate question: whether
/// the steps produced the system the configuration describes is one thing, and
/// whether that system can be started is another — and something has to be
/// able to ask the first without the second (§7).
#[derive(Debug)]
pub struct Assembled {
    /// What the build did and did not have to do.
    pub report: run::Report,
    /// What the build found out about the archive it installs from (Q-079).
    pub upstream: Asked,
    /// What the archive's verified indexes say of each package: its
    /// checksum, for the record (Q-084).
    pub catalogue: std::sync::Arc<crate::index::Catalogue>,
    /// What a person has to be told about how this build came about (§6a).
    pub warnings: Vec<Warning>,
    /// What the steps were, for the record (§13).
    pub plan: plan::Plan,
    /// The project's lock list as this build leaves it, for a build that
    /// keeps it: with what the image installs ([`crate::lock::held`]).
    pub lock: Option<crate::lock::Lock>,
    /// The system itself.
    pub rootfs: Rootfs,
    /// The ids of the finished tree's accounts, and the ones the project's
    /// lock list kept for the declared ones as the build started.
    pub ids: accounts::Ids,
    /// The cryptographic material this build produced, which the caller has to
    /// hand to the operator: the image is only half of what a build delivers
    /// (§13).
    pub material: Material,
    /// What this build fetched, for its summary.
    pub fetched: atomos_oci::fetch::Totals,
    /// Where it reached Debian's archives, and how that was chosen, for its
    /// summary: none where it asked nothing of them.
    pub mirror: Option<String>,
    /// The container images of atomos's own services its modules pack,
    /// packed beside its steps ([`crate::containers`]): none where they
    /// pack none.
    pub containers: Option<crate::containers::Packed>,
}

impl Assembled {
    /// Every step of the plan as the build's record writes it
    /// ([`manifest::Step`]): its module, summary and key, beside what became
    /// of it -- from the cache, or run, why as far as the run knew it, what
    /// it cost and the recipes it asked for, none where the report names
    /// none. The one place a record's steps are made.
    #[must_use]
    pub fn steps(&self) -> Vec<manifest::Step> {
        let report = &self.report;
        (self.plan.steps.iter())
            .zip(report.outcomes.iter().zip(&report.costs))
            .enumerate()
            .map(|(at, (planned, (outcome, cost)))| manifest::Step {
                module: planned.module.word(),
                summary: planned.step.summary.clone(),
                key: planned.key.to_string(),
                outcome: outcome.clone(),
                cost: *cost,
                recipes: report.recipes.get(at).cloned().unwrap_or_default(),
            })
            .collect()
    }
}

/// What a build of a configuration's recipes alone found of them
/// ([`recipes`]).
#[derive(Debug, Default)]
pub struct Prebuilt {
    /// How many steps of the plan ran, the first through the last that
    /// builds from source: none where no step does.
    pub steps: usize,
    /// Every recipe a step that ran asked for, in order: what it makes, its
    /// key, and whether it was in the cache or built.
    pub asked: Vec<crate::facility::Asked>,
    /// The steps that build from source whose whole result was in the cache,
    /// as their module and summary: their recipes were asked for by the
    /// build that kept it, not by this one.
    pub kept: Vec<(ModuleId, String)>,
}

/// What a build did.
///
/// Counts rather than contents — it is what a person is told and what a
/// manifest records, and neither wants the image in it — with the one
/// exception a build cannot report as a number: the material the operator has
/// to keep.
#[derive(Debug)]
pub struct Built {
    /// What the build did and did not have to do.
    pub report: run::Report,
    /// What the build found out about the archive it installs from (Q-082).
    pub upstream: Asked,
    /// What a person has to be told about how this build came about — said
    /// last, each with the reason the configuration acknowledged it with
    /// where it did, and written into the record (§6a, decision 0042).
    pub warnings: Vec<Said>,
    /// The Debian release the image's packages are, by its codename:
    /// [`atomos_config::debian::RELEASE`], trixie, the release whose number
    /// `/etc/debian_version` says (the file `base-files` writes) -- the one
    /// this atomos builds on, as a build of any other is refused (round 15's
    /// 3.5, decision 0044).
    pub release: String,
    /// How many paths the finished root filesystem holds.
    pub entries: usize,
    /// How large the packed root filesystem is.
    pub root: u64,
    /// The system image and its verity partition, for slot A of a disk and
    /// for the files beside the image (decision 0061).
    pub system: OwnedSystem,
    /// How large the file a machine boots is.
    pub bytes: u64,
    /// The cryptographic material the operator has to keep, which the caller
    /// writes beside the image (§13). Empty for a configuration that asks for
    /// none, which is most of them.
    pub material: Material,
    /// The record of this build, which the caller writes beside the image
    /// (§13).
    pub manifest: Manifest,
    /// Every file written, as the record names it: the UKI, and the system
    /// for its slot beside it (decisions 0061 and 0141).
    pub outputs: Vec<manifest::Output>,
    /// The project's lock list as this build leaves it, for a build that
    /// keeps it -- which the caller writes where it is kept -- and none for
    /// a build held to it, or from a record ([`crate::lock`]).
    pub lock: Option<crate::lock::Lock>,
    /// What this build fetched: its files, its bytes, how long some
    /// transfer was in flight -- and, of the invocation's scheduler it
    /// shares, the most connections at once.
    pub fetched: atomos_oci::fetch::Totals,
    /// Where this build reached Debian's archives, and how that was chosen
    /// ([`crate::mirror::race::Chosen`]): none where it asked nothing of
    /// them.
    pub mirror: Option<String>,
    /// The container images of atomos's own services the build packed,
    /// their layout the file the record names `containers`, which the
    /// caller writes beside the image ([`crate::containers`]): none where
    /// its modules pack none.
    pub containers: Option<crate::containers::Packed>,
}

/// What can go wrong building.
///
/// One variant per piece, so that a failure says which piece it was
/// before it says anything else (§6).
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The root filesystem could not be turned into what the packer writes.
    #[error(transparent)]
    Tree(#[from] bootstrap::Error),

    /// The configuration could not be turned into a plan.
    #[error(transparent)]
    Plan(#[from] plan::Error),

    /// A finding the build raised holds it (decision 0154): held and not
    /// acknowledged, or refused -- said before anything is packed.
    #[error(transparent)]
    Held(Box<atomos_config::error::Error>),

    /// A declared account's id is held by one the image already had, on a
    /// machine whose files outlive it, or the project's lock list kept
    /// another for it (REQ-PERM-184, REQ-PERM-185) -- said at its line.
    #[error(transparent)]
    Accounts(Box<atomos_config::error::Error>),

    /// The configuration does not hold on the day the build is made on,
    /// its recorded moment: the day raised detail ends is not after it, or
    /// further off than raised detail lasts (decision 0352).
    #[error(transparent)]
    Dated(Box<atomos_config::error::Error>),

    /// A step failed.
    #[error(transparent)]
    Run(#[from] Box<run::Error>),

    /// The container images of atomos's own services could not be packed
    /// ([`crate::containers`]).
    #[error(transparent)]
    Containers(#[from] crate::containers::Error),

    /// A step installs a package the archive does not have (Q-090).
    #[error(
        "the archive has no package called {}: nothing was installed. A name is the package's \
         own, as packages.debian.org shows it",
        .0.iter().map(ToString::to_string).collect::<Vec<_>>().join(", nor ")
    )]
    Unknown(Vec<crate::index::Unknown>),

    /// The image's packages are another Debian than the one this atomos
    /// builds on, or say none (round 15's 3.5, decision 0044): what
    /// `base-files` wrote into [`atomos_config::debian::VERSION_FILE`].
    #[error(
        "the image is {}, and this atomos builds on Debian {} ({}) alone (decision 0044): a new \
         Debian is a port, and the atomos that builds on it the one to build with",
        if .0.is_empty() { format!("no Debian release {} names", atomos_config::debian::VERSION_FILE) } else { format!("Debian {}", .0) },
        atomos_config::debian::NUMBER,
        atomos_config::debian::RELEASE
    )]
    Debian(String),

    /// A stage went past its limit (decision 0051).
    #[error("{0}")]
    Overran(Box<crate::watchdog::Overran>),

    /// A step the cache does not hold installs packages, and the build
    /// sandbox its programs run in cannot be made on this machine: said
    /// before a package of it is fetched. What the cache holds is laid from
    /// it, without the sandbox, all the same (decision 0055).
    #[error(
        "step {position} of {total} ({module}) installs packages and the cache does not hold \
         it, so its programs run in the build sandbox, which cannot be made on this machine"
    )]
    Sandbox {
        /// The step, counted from 1.
        position: usize,
        /// How many steps the plan has.
        total: usize,
        /// The module that installs.
        module: atomos_modulekit::module::ModuleId,
        /// Why the sandbox cannot be made, and what to do.
        #[source]
        refusal: atomos_modulekit::sandbox::Refusal,
    },

    /// The files the way to sleep and back reads could not be listed, or
    /// are more than atomos-resident may hold (decision 0400).
    #[error("the files the way to sleep and back reads")]
    Resident(#[source] crate::resident::Unlisted),

    /// The archive's indexes could not be read, and a step installs
    /// packages, which come only from what a verified index names.
    #[error(
        "the archive's package indexes could not be read ({0}), and a step installs packages: \
         the programs reach no network, and are given only what an index this build verified \
         names (§15.5). Build again once the archive can be reached"
    )]
    IndexesUnread(String),

    /// The tree could not be packed, or the packed tree held by a hash
    /// tree ([`crate::packing`]).
    #[error(transparent)]
    Packing(#[from] crate::packing::Error),

    /// The packed tree could not be made bootable.
    #[error("making it bootable")]
    Deliver(#[from] deliver::Error),

    /// The networks file a test of the image reads is no table of its
    /// form: a field of a network is empty.
    #[error("writing the networks a test of the image reads")]
    Networks(#[source] atomos_tsv::Unwritable),

    /// The system image does not fit its slot (decision 0061).
    #[error("placing the system image in its slot")]
    Slot(#[source] atomos_image::disk::Error),

    /// The cryptographic material could not be produced.
    #[error(transparent)]
    Material(#[from] material::Error),

    /// What a key makes -- a signature, a certificate -- could not be had
    /// of the build's signer (roadmap M15.155).
    #[error("signing it")]
    Signing(#[from] crate::signing::Error),

    /// The image carries something no image may.
    #[error(transparent)]
    Carries(#[from] audit::Carries),

    /// The finished tree's dpkg database, which the record of what it holds
    /// and the notices of what it leaves disabled read, does not read.
    #[error(
        "the finished image's dpkg database, {}, does not read as Debian Policy writes it: a \
         step wrote it after dpkg, or a package's control file holds what the policy does not \
         allow, which dpkg may take",
        atomos_debian::status::PATH
    )]
    Database(#[from] atomos_debian::status::Error),

    /// The image holds an account or a group nothing derives, or lacks one
    /// something does (roadmap M15.108).
    #[error(transparent)]
    Undeclared(#[from] crate::derived::Undeclared),

    /// What the steps' needs resolve to of the base line cannot be taken
    /// into the image (roadmap M24.21).
    #[error(transparent)]
    Taken(Box<crate::taken::Refused>),

    /// No step of the build noted how the image's base was laid
    /// (`run::Report::base`): nothing says which accounts and groups the
    /// base fixes, so none is taken for fixed (roadmap M15.108).
    #[error(
        "no step of the build laid the image's base, so nothing says which accounts and groups \
         it fixes: the `apt` module's root step lays one from Debian's packages"
    )]
    Unbased,

    /// What the store kept of an index holds a package whose relationships
    /// or source do not read, found where the build first read them
    /// ([`crate::index::Entry::relationships`]): no table this build's code
    /// makes, said with the index it was kept for.
    #[error(transparent)]
    Unread(#[from] crate::index::Unread),

    /// The image is to hold udisks, which its configuration does not
    /// install (decision 0203).
    #[error(transparent)]
    Udisks(#[from] udisks::Refusal),
    /// The image is to hold a sound server other than PipeWire (Q-593).
    #[error(transparent)]
    SoundServer(#[from] sound::Refusal),

    /// The package tooling could not be taken out (Q-402).
    #[error(transparent)]
    Tooling(#[from] tooling::Refusal),

    /// The image's caches could not be made over the finished tree
    /// (CONTRIBUTING §15.18, roadmap M15.102).
    #[error(transparent)]
    Caches(#[from] crate::image_caches::Error),

    /// What a build made of the image's caches before, found in the output
    /// index and held to its digest, could not be laid into the tree past
    /// the path it names: the tree is changed part of the way, and made
    /// over it the caches would be made of another tree.
    #[error(
        "laying the image's caches the output index names into the tree stopped at {0}, with \
         the tree changed part of the way"
    )]
    CachesLaid(String),

    /// The UKI could not be written.
    #[error(transparent)]
    Output(#[from] crate::outputs::Error),

    /// The vault could not be put into the image.
    #[error("putting the vault into the image: {0}")]
    Vault(Box<rootfs::Error>),

    /// What the configuration copied could not be recorded: a document
    /// attached to a copy that does not read, or a file of a copy the
    /// finished tree does not hold.
    #[error(transparent)]
    Copied(#[from] copied::Error),

    /// A licence table of the firmware the image holds that is not of its
    /// form: the bill of materials cannot name its files with their
    /// licences (`laid::Unread`).
    #[error(transparent)]
    FirmwareTable(#[from] laid::Unread),

    /// What a step downloaded and laid cannot be named as the finished tree
    /// holds it.
    #[error(transparent)]
    Downloaded(#[from] downloaded::Error),

    /// A program of the finished tree is no component of its bill, or two
    /// claim it (roadmap M15.69).
    #[error(transparent)]
    Owned(#[from] owned::Error),

    /// A program of atomos's own could not be put where the table of
    /// programs places it ([`atomos_programs::Program::path`]).
    #[error("putting {0} into the image: {1}")]
    ProgramLaid(&'static str, Box<rootfs::Error>),

    /// A module the configuration turns on runs a program of atomos's own
    /// ([`atomos_modulekit::module::Module::runs`]) and the build was handed
    /// none of that name, or the build was handed a program no module runs.
    #[error(
        "{}, and the build was handed {}",
        if *.1 { format!("the configuration runs {}", .0) } else { format!("the configuration runs no {}", .0) },
        if *.1 { "none" } else { "one" }
    )]
    Program(String, bool),

    /// A module the configuration turns on runs a component of the atomos
    /// Management Plane ([`atomos_programs::Program::plane`]) on a machine
    /// that is not the plane's: a consumer of a managed project, or a
    /// machine of an image project, which has no plane (Q-511, roadmap
    /// M9.61). REQ-PLANE-29, class C (construction): the build's one laying
    /// path cannot lay it there.
    #[error(
        "plane:consumers-lean: {0} is a component of the atomos Management Plane, which the \
         plane's machine alone carries, and this machine is {1}"
    )]
    PlaneProgram(&'static str, &'static str),

    /// The image carries a command its apps recommend, or a helper such a
    /// command starts ([`atomos_config::commands::laid`]), and the build was
    /// handed none of that name.
    #[error("the image carries {0}, which its apps' commands bring, and the build was handed none")]
    Command(&'static str),

    /// No version for the image: none was asked for, and nothing the build
    /// takes in has a moment -- no archive was asked -- so the image would
    /// say no version, which no machine takes (decision 0078).
    #[error(
        "the image has no version: none was asked for, and nothing this build takes in has a \
         moment of its own -- no archive's release file was read -- to be the version"
    )]
    Unversioned,

    /// A version asked for that is not written as a version is
    /// (`atomos_init::esp::is_version`, REQ-BOOT-207): no image is stamped
    /// with it, as no machine would read it.
    #[error(
        "the version asked for, {0:?}, is no version: a version is its moment to the minute in \
         digits and small letters, 20261209t0130z"
    )]
    Misversioned(String),

    /// The image's `os-release`, or the greeting of a login, could not be
    /// stated in.
    #[error("stating the version in the image's os-release and its greeting")]
    Stated(#[source] Box<rootfs::Error>),

    /// The certificate of the key the build signs with could not be laid
    /// into the image (roadmap M8.51).
    #[error("laying the db certificate the image's UKIs are believed by into the image")]
    Signers(#[source] Box<rootfs::Error>),

    /// The atomos Manual could not be laid where every app's Help opens
    /// it (M12.16).
    #[error("laying the atomos Manual into the image, where Help opens it: {0}")]
    ManualLaid(Box<rootfs::Error>),

    /// The configuration has a desktop session and the build was handed no
    /// atomos Manual for it, or the build was handed one for a configuration
    /// that has none (Q-465).
    #[error(
        "the configuration {}, and the build was handed {}",
        if *.0 { "has a desktop session" } else { "has no desktop session" },
        if *.0 { "no atomos Manual for it" } else { "the atomos Manual for it" }
    )]
    Manual(bool),

    /// The atomos Desktop could not be laid into the image (M12.1).
    #[error("laying the atomos Desktop into the image: {0}")]
    DesktopLaid(Box<rootfs::Error>),

    /// The index of the apps' types cannot be written: an entry's desktop
    /// file ID holds a character no key file writes (decision 0342).
    #[error("the index of the apps' types cannot be written")]
    MimeCache(#[source] atomos_desktop_entry::keyfile::Unwritable),

    /// The configuration shows the atomos Desktop -- a desktop session, or
    /// a kiosk in its compositor -- and the build was handed no atomos
    /// Desktop for it, or the build was handed one for a configuration that
    /// shows none (Q-465).
    #[error(
        "the configuration {}, and the build was handed {}",
        if *.0 {
            "shows the atomos Desktop, a session or a kiosk in its compositor"
        } else {
            "shows no atomos Desktop"
        },
        if *.0 { "no atomos Desktop for it" } else { "the atomos Desktop for it" }
    )]
    Desktop(bool),

    /// The configuration's vault opens at boot, and the build was handed no
    /// vault to carry; or the build was handed one for a configuration that
    /// has no vault that opens at boot.
    #[error(
        "{}, and the build was handed {}",
        if *.0 {
            "the configuration's vault opens at boot"
        } else {
            "the configuration has no vault that opens at boot"
        },
        if *.0 { "no vault for it" } else { "a vault for it" }
    )]
    Vaulting(bool),

    /// The finished image could not be written where it goes.
    #[error("writing the image out")]
    Writing(#[source] std::io::Error),

    /// An input of a build from a record could not be had as recorded
    /// (Q-328).
    #[error(transparent)]
    Recorded(#[from] crate::recorded::Refusal),

    /// An input of a build of a lock list could not be had as it names it,
    /// or the image holds what it does not pin ([`crate::lock`]).
    #[error(transparent)]
    Locked(#[from] crate::lock::Unlocked),

    /// A download a step wants could not be pinned ([`crate::download`]).
    #[error(transparent)]
    Download(#[from] crate::download::Error),
}

/// What a build needs that no configuration can say.
///
/// They are together because they are the same kind of thing: what goes
/// *around* the system the configuration describes. None of them can be a
/// field — the programs this project ships, a property of the run rather than
/// of the system, and what is on the operator's disk: the material, and the
/// vault.
#[derive(Clone, Copy)]
pub struct Delivery<'a> {
    /// The program that becomes PID 1 inside the image.
    pub init: &'a [u8],
    /// The programs of atomos's own the configuration's modules run
    /// ([`atomos_modulekit::registry::Registry::runs`]), by name: each laid
    /// where the table of programs places it, and none other.
    pub programs: &'a deliver::Programs,
    /// The atomos Manual's HTML, for a machine with a desktop session, where
    /// every app's Help opens its page (M12.16, Q-465).
    pub manual: Option<&'a crate::manual::Manual>,
    /// The atomos Desktop's programs and data, for a machine with a desktop
    /// session (M12.1, Q-465).
    pub desktop: Option<&'a crate::desktop::Desktop>,
    /// What the programs handed are built from, each by the list the
    /// release wrote beside it ([`crate::sbom::crates`]): what the record
    /// and the bill of materials name beneath each program the image holds.
    pub crates: &'a crate::sbom::crates::Lists,
    /// The vault as it was written -- every entry sealed, and only the names
    /// in the clear (decision 0012) -- for a configuration whose vault opens
    /// at boot (Q-115).
    pub vault: Option<&'a str>,
    /// Every variable the build filled to read the configuration -- the
    /// machine's file's, the project's and its other machines' -- as the
    /// record writes them ([`crate::variables::written`]).
    pub variables: &'a [manifest::Variable],
    /// The machine's file, as its reader names it: where a finding that
    /// holds the build is said to be (decision 0154).
    pub file: &'a str,
    /// The atomos that builds, as it says itself, for the record: the
    /// commit it was built from as it says it to `--version` -- `-dirty`
    /// after it where its tree could not be shown to be that commit -- none
    /// where it does not know it (decision 0068); and its compiler, where
    /// it was stated (Q-328).
    pub builder: &'a manifest::Builder,
    /// The version asked for, written as one is, `20261209t0130z`
    /// ([`crate::moment::of_version`]): the moment of the build's inputs
    /// where none is (Q-325, amended 2026-12-23) -- two builds of one input
    /// would be one version, which a test of an update cannot have.
    pub version: Option<&'a str>,
    /// Whoever is watching the build happen ([`crate::progress`]).
    pub progress: &'a dyn Progress,
    /// The build's way to its signer, which holds the keys the build never
    /// holds (roadmap M15.155): the Secure Boot db key the UKI, its boot
    /// loader and every kernel module the build makes are signed with
    /// (Q-137) -- every project has its keys, and nothing is built unsigned
    /// (Q-405) -- and the machine's two PCR policy keys, which the UKI's
    /// signed policy is signed with (decision 0065): the first, which the
    /// machine seals its vault to, and the `ready` phase's, which a person's
    /// wraps are sealed to.
    pub signing: &'a crate::signing::Signing,
    /// What ends the build when its own process is stuck past a stage's limit
    /// (decision 0051): the command line says why and exits. None leaves it
    /// to run on, said in the log.
    pub ends: Option<&'a crate::watchdog::Ends<'a>>,
    /// What measures each step's cost for the record
    /// ([`crate::accounting`]): the one the sandbox moves each step's
    /// programs into its group by.
    pub accounting: &'a crate::accounting::Accounting,
    /// For one machine of a run that builds several at once, its seat in
    /// the run and what its steps are expected to cost
    /// ([`crate::actions`]); none for a machine built alone.
    pub beside: Option<run::Beside<'a>>,
    /// The release's base layer the container images of atomos's own
    /// services are packed on (decision 0371 point 8): servicebase's,
    /// roadmap M15.132, which no build makes yet -- none, and a build whose
    /// modules pack an image is refused ([`crate::containers`]).
    pub service_base: Option<&'a atomos_oci::image::Layer>,
    /// What the base line built ([`crate::taken::Line`]): its recipes, and
    /// of each whose output an image may take, the line's build, of which
    /// the build lays the outputs its steps' needs resolve to. Nothing is
    /// compiled for an image: a need a recipe whose build was not handed
    /// meets refuses the build.
    pub line: &'a crate::taken::Line,
}

impl std::fmt::Debug for Delivery<'_> {
    /// The init by its size, which is what a person reading it wants.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Delivery")
            .field("init", &format_args!("{} bytes", self.init.len()))
            .field(
                "programs",
                &self
                    .programs
                    .iter()
                    .map(|(name, bytes)| format!("{name}: {} bytes", bytes.len()))
                    .collect::<Vec<_>>(),
            )
            .field("manual", &self.manual)
            .field("desktop", &self.desktop)
            .field("crates", &self.crates.keys().collect::<Vec<_>>())
            // By size: the vault's names are its own business.
            .field(
                "vault",
                &self.vault.map(|vault| format!("{} bytes", vault.len())),
            )
            .field("variables", &self.variables)
            .field(
                "service_base",
                &self.service_base.map(atomos_oci::image::Layer::digest),
            )
            .field("builder", &self.builder)
            .field("signing", self.signing)
            .finish_non_exhaustive()
    }
}

/// What a build works out before it touches anything: the material it makes,
/// and the plan.
///
/// Apart from the rest because whoever watches a build is told every stage it
/// will go through before the first begins, and the steps of the plan are most
/// of them ([`Prepared::stages`]).
#[derive(Debug)]
pub struct Prepared {
    pub(crate) material: Material,
    /// What every module answered the configuration, which the plan was
    /// derived of: derived again of the same answers once the downloads are
    /// pinned, no module asked a second time ([`crate::download::pinned`]).
    pub(crate) asked: plan::Answers,
    pub(crate) plan: plan::Plan,
    /// What the plan was derived from besides the answers: the plan is
    /// derived again from it once the downloads are pinned
    /// ([`crate::download::pinned`]).
    pub(crate) aux: plan::Auxiliary,
    /// The record whose inputs a build from one takes (Q-328).
    pub(crate) recorded: Option<crate::recorded::Recorded>,
    /// The project's lock list, and how the build takes it.
    pub(crate) locking: Option<crate::lock::Locking>,
    /// The build's own fetcher of the invocation's fetch scheduler, which
    /// its builds share ([`prepare`]).
    pub(crate) fetcher: atomos_oci::fetch::Fetcher,
    /// What the build machine says of where it reaches Debian's archives
    /// (decision 0357): none, for a build that races nothing and takes them
    /// from Debian's network -- a test's.
    pub(crate) reaching: Option<crate::mirror::race::Setting>,
    /// The programs of atomos's own the configuration's modules run
    /// ([`Registry::runs`]) and the commands its apps bring with the
    /// helpers they start ([`atomos_config::commands::laid`]), by name: what
    /// the stage that lays them names.
    pub(crate) programs: Vec<&'static str>,
}

impl Prepared {
    /// The plan: every step, in order, with its key.
    #[must_use]
    pub fn plan(&self) -> &plan::Plan {
        &self.plan
    }

    /// The same build, of the project's lock list where there is one: its
    /// archive's state and its packages taken as `locking` says ([`crate::lock`]). A build from a record takes the record's.
    #[must_use]
    pub fn locked(self, locking: Option<crate::lock::Locking>) -> Self {
        Self { locking, ..self }
    }

    /// The same build, reaching Debian's archives as the build machine's
    /// `setting` says: from the mirrors it names, and the raced archive from
    /// the mirror a race chose ([`crate::mirror::race`]).
    #[must_use]
    pub fn reaching(self, setting: crate::mirror::race::Setting) -> Self {
        Self {
            reaching: Some(setting),
            ..self
        }
    }

    /// The build's waits for its files, which no stage's clock counts
    /// ([`crate::watchdog`]): of its fetcher.
    fn waits(&self) -> atomos_oci::fetch::Waits {
        self.fetcher.waits()
    }

    /// The same build, its plan cut after its last step that builds from
    /// source in the facility (decision 0056): what [`recipes`] runs, whose
    /// [`Prepared::stages`] a command says as they go. None where no step of
    /// the plan builds from source. Cut again, it is the same.
    #[must_use]
    pub fn up_to_its_recipes(mut self, registry: &Registry) -> Option<Self> {
        let last = (self.plan.steps.iter()).rposition(|planned| from_source(registry, planned))?;
        self.plan.steps.truncate(last + 1);
        Some(self)
    }

    /// Every stage a build of this goes through, in order: what [`build`]
    /// says to its [`Progress`] as it goes -- its phases that can wait for
    /// snapshot.debian.org held to the wait where the record or the lock
    /// list it takes names a state ([`crate::lock::waits`]).
    #[must_use]
    pub fn stages(&self, config: &Config) -> Stages {
        let waits = crate::lock::waits(
            (self.recorded.as_ref(), self.locking.as_ref()),
            self.plan.installs(),
        );
        Stages::of(
            &self.plan,
            (&self.programs, config.vault_opened_at_boot().is_some()),
            waits,
        )
    }
}

/// Produce the material and derive the plan.
///
/// The plan, from the material made before it: a module that puts a
/// generated public key into a step is a module whose step cannot be keyed
/// until the key exists -- and a generated `WireGuard` peer's public half is
/// in the configuration's profiles and claims, which is why the material is
/// made by the caller, before the configuration is bound (Q-158). Nothing
/// here reaches the network: a configuration no plan can be derived from
/// should not cost a pull. The lock list of `locking`, where the build takes
/// one, gives the facts a module declares from that are its: the pins of
/// the downloads and the identities of the image's packages
/// ([`plan::Answers::gather`]).
///
/// The build fetches by `fetcher`: its own, of the one fetch scheduler of
/// the invocation, which every build of it shares, so that a file two of
/// them want is fetched once and a host's connections are counted once
/// ([`atomos_oci::fetch`]) -- the scheduler made with the program's
/// revocation source, made once in its `main`. What it asked for ahead and
/// still wants when it ends is let go then.
///
/// # Errors
///
/// [`Error`]: the plan could not be derived.
pub fn prepare(
    asking: &Asking<'_>,
    registry: &Registry,
    sources: &Sources,
    material: Material,
    locking: Option<&crate::lock::Locking>,
    fetcher: atomos_oci::fetch::Fetcher,
) -> Result<Prepared, Error> {
    let started = std::time::Instant::now();
    let config: &Config = asking.claimed();
    let generated = material.generated();
    // Every module asked once: what the steps read is gathered of its
    // answers before the plan, because a plan cannot be keyed without
    // knowing what went into it, and the plan derived of the same answers.
    let asked = plan::Answers::of(asking, registry, &generated)?;
    let aux = asked.gather(registry, sources, locking)?;
    let plan = asked.derive(registry, &aux)?;
    event!(
        Debug,
        fields = &[(TOOK, format!("{:.0?}", started.elapsed()).as_str())],
        PLAN_WORKED_OUT
    );
    Ok(Prepared {
        material,
        asked,
        plan,
        aux,
        recorded: None,
        locking: None,
        fetcher,
        reaching: None,
        programs: {
            let runs: Vec<&'static atomos_programs::Program> = registry
                .runs(config)
                .iter()
                .map(|run| run.program)
                .collect();
            runs.iter()
                .copied()
                .chain(crate::commands::carried(config, &runs))
                .map(|program| program.name)
                .collect()
        },
    })
}

/// Build an image from a configuration, and write it out in every format the
/// configuration names: the configuration, with the modules that build it and
/// the files beside it it names, in the sandbox, on the cache.
///
/// # Errors
///
/// [`Error`], naming which piece failed and what it said.
pub fn build(
    (config, registry, sources): (&Claimed, &Registry, &Sources),
    sandbox: &dyn Sandbox,
    cache: &Cache,
    prepared: Prepared,
    delivery: Delivery<'_>,
    outputs: &mut dyn crate::outputs::Outputs,
) -> Result<Built, Error> {
    let moment = dated::dated(config, delivery.file)?;
    let stages = prepared.stages(config);
    let waits = prepared.waits();
    // What this build's record counts of blocks and tables is its own.
    let cache = &cache.clone().counted_afresh();
    let (built, overran) = crate::watchdog::within(
        stages.bounds(),
        (delivery.progress, sandbox, &waits),
        delivery.ends,
        |watching| {
            let delivery = Delivery {
                progress: watching,
                ..delivery
            };
            held(
                (config, registry, sources),
                (sandbox, cache),
                (prepared, stages.at(), moment),
                &delivery,
                outputs,
            )
        },
    );
    // The stage's own failure is what ending its programs caused: the limit
    // is why.
    overran.map_or(built, |overran| Err(Error::Overran(Box::new(overran))))
}

/// [`build`], every stage held to its limit by whoever watches it.
/// The version of the image: the one `asked` for ([`Delivery::version`]),
/// where one is -- a test that builds two versions of one input -- and
/// otherwise the moment of the build's inputs, the newest date among the
/// release files of the archive's state its lock list holds
/// (`upstream`, [`Asked::newest`]): the same for every build of the same
/// lock, and
/// never a build's clock (Q-325, amended 2026-12-23).
///
/// # Errors
///
/// [`Error::Unversioned`] where neither is there, and
/// [`Error::Misversioned`] where the one asked for is no version.
fn versioned(asked: Option<&str>, upstream: &Asked) -> Result<String, Error> {
    if let Some(version) = asked {
        return atomos_init::esp::is_version(version)
            .then(|| version.to_owned())
            .ok_or_else(|| Error::Misversioned(version.to_owned()));
    }
    upstream
        .newest()
        .map(|seconds| {
            crate::moment::versioned(
                std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds),
            )
        })
        .ok_or(Error::Unversioned)
}

/// The certificate of the db key, which signs the UKI, as `signing`'s
/// signer answers it, laid in the root dm-verity holds: what the running
/// system admits a version by (roadmap M8.51).
///
/// # Errors
///
/// [`Error::Signing`] where the signer could not be asked;
/// [`Error::Signers`]: what the root refused.
fn signers_laid(rootfs: &mut Rootfs, signing: &crate::signing::Signing) -> Result<(), Error> {
    deliver::signers(rootfs, signing.db()?.pem()).map_err(|error| Error::Signers(Box::new(error)))
}

/// The version -- the moment of the build's inputs `upstream`, or the one
/// `asked` -- and the digest of what the image declares of whom its machine
/// trusts and how it brakes, stated in the root's `os-release`, and so in
/// its UKI's signed `.osrel`, before anything reads it (Q-325 and decision
/// 0078, amended 2026-12-23) -- and the version said again in the last
/// line of a login's greeting, where atomos greets (roadmap M18.55).
///
/// # Errors
///
/// [`Error::Unversioned`], [`Error::Misversioned`], or what the root refused.
fn stamped(
    config: &Config,
    (asked, upstream): (Option<&str>, &Asked),
    rootfs: &mut Rootfs,
) -> Result<String, Error> {
    let version = versioned(asked, upstream)?;
    let declaration = config.declaration().map(|declared| declared.release_line());
    deliver::stated(rootfs, &version, declaration.as_deref())
        .and_then(|()| {
            deliver::greeted(
                rootfs,
                &version,
                atomos_config::expectations::greets_with_its_own(config),
            )
        })
        .map_err(|error| Error::Stated(Box::new(error)))?;
    Ok(version)
}

/// With the `version`, the boot loader that starts the system from its
/// slot, signed as the UKI is (decision 0061).
fn booting(
    delivery: &Delivery<'_>,
    ingredients: &deliver::Ingredients,
    version: String,
) -> Result<(String, Vec<u8>), Error> {
    let loader = signed(delivery, ingredients.loader().to_vec())?;
    Ok((version, loader))
}

/// `bytes` signed with the build's db key (Q-137), by its signer.
fn signed(delivery: &Delivery<'_>, bytes: Vec<u8>) -> Result<Vec<u8>, Error> {
    // The signing's phase on a command's timeline (roadmap M15.49).
    let _signing = atomos_journal::span!(Info, "sign");
    delivery.signing.uki(bytes).map_err(Error::from)
}

/// The image's actions after the steps, as a run of several machines
/// takes each in its turn (roadmap M15.79): by its phase's word on the
/// timeline, and what it does.
pub const AFTER: [(&str, &str); 3] = [
    (
        progress::Kind::Assemble.phase(),
        "make the tree ready and judge it",
    ),
    (progress::Kind::Pack.phase(), "pack the image"),
    (
        progress::Kind::Boot.phase(),
        "put the unified kernel image together and sign it",
    ),
];

/// Of [`AFTER`], the tree made ready and judged: the verdict.
const VERDICT: usize = 0;

/// Of [`AFTER`], the packing, whose end lets the tree go.
pub const PACKED: usize = 1;

/// Of [`AFTER`], the UKI.
const SIGNED: usize = 2;

/// The turn of the image's action `at` of [`AFTER`], after the plan's
/// `steps`, where the machine is one of several built at once `beside`
/// each other: its lease, to end when the action has; none for a machine
/// built alone.
///
/// # Errors
///
/// [`Error::Run`] with [`run::Error::Stopped`] where a step of another
/// machine failed first.
fn image_action(
    beside: Option<run::Beside<'_>>,
    steps: usize,
    at: usize,
) -> Result<Option<crate::actions::Lease<'_>>, Error> {
    let total = steps + AFTER.len();
    let (_, summary) = AFTER[at];
    let (lease, _) = run::turned(beside, steps + at, (steps + at + 1, total, summary))
        .map_err(|stopped| Error::Run(Box::new(stopped)))?;
    Ok(lease)
}

/// An image's action ended, where it was taken in its turn.
fn ended(lease: Option<crate::actions::Lease<'_>>) {
    if let Some(lease) = lease {
        lease.ended(false);
    }
}

/// The tree packed and the unified kernel image made of it and signed, each
/// of the image's actions in its turn where the machine is one of several
/// built at once: the root filesystem's size, the system, the UKI, and
/// what the tree held before it was packed -- what the next build of the
/// machine expects it to hold -- with what became of the pack and of the
/// UKI's assembly, each made or found in the output index.
fn packed_and_signed(
    (config, cache): (&Claimed, &Cache),
    (assembled, mut tree): (&mut Assembled, kept::Tree),
    (ingredients, kernel, booting): (deliver::Ingredients, &deliver::Kernel, (String, Vec<u8>)),
    (delivery, at): (&Delivery<'_>, &At),
) -> Result<(u64, OwnedSystem, Vec<u8>, Made), Error> {
    let (watching, steps) = (delivery.progress, assembled.plan.len());
    let tree_bytes = assembled.rootfs.file_bytes();
    let packing = image_action(delivery.beside, steps, PACKED)?;
    watching.began(at.pack);
    let (root, system, pack) = packed(config, (assembled, &mut tree), cache, booting)?;
    watching.ended(at.pack, ended_as(&pack));
    ended(packing);
    let signing = image_action(delivery.beside, steps, SIGNED)?;
    watching.began(at.boot);
    let (bootable, assembly) = bootable(
        config,
        (ingredients, kernel),
        (delivery, cache),
        (&system, &mut assembled.report.unstored),
    )?;
    // Given its PCR policy and signed last, whole, each by every build: the
    // signature covers every byte the firmware loads -- the command line
    // with the system's root hash on it (Q-137, decision 0061) -- and no
    // signature is any action's output (D-20261230-0055-4).
    let policied = deliver::with_policy(&bootable, delivery.signing)?;
    let bootable = signed(delivery, policied)?;
    watching.ended(at.boot, ended_as(&assembly));
    ended(signing);
    Ok((root, system, bootable, (tree_bytes, pack, assembly)))
}

/// What became of the image's actions -- its `caches`, where the plan has
/// their stage, the `pack` and the UKI's `assembly` -- with what `cache`
/// counted of the pack's blocks and the index tables: said, for the record.
fn actions_said(
    cache: &Cache,
    (caches, pack, assembly): (Option<manifest::Action>, manifest::Action, manifest::Action),
) -> manifest::Actions {
    let actions = manifest::Actions {
        caches,
        pack: Some(pack),
        assembly: Some(assembly),
        blocks: cache.counted().blocks(),
        tables: cache.counted().tables(),
    };
    event!(
        Info,
        &atomos_journal::message::build::IMAGE_ACTIONS_DONE,
        "{}",
        actions.said()
    );
    actions
}

/// What became of the pack and of the UKI's assembly, beside what the tree
/// held before it was packed.
type Made = (u64, manifest::Action, manifest::Action);

/// How the stage of `action` ended: laid from the cache where it was
/// found, and done where it was made. Its key is the record's `actions`':
/// the record's times carry a key for a step of the plan's alone.
const fn ended_as(action: &manifest::Action) -> progress::Ended {
    match action.was {
        manifest::Was::Found => progress::Ended::Found,
        manifest::Was::Made => progress::Ended::Done,
    }
}

/// Every finding of a build, raised by the time its tree is whole, each
/// answered with the configuration's acknowledgement, and each
/// acknowledgement nothing answered said -- and the build stopped, before
/// anything is packed or written, at a held one nobody acknowledged or a
/// refused one (decision 0154): what only the tree shows, or an
/// acknowledgement that answers nothing.
fn findings_held(config: &Config, file: &str, raised: Vec<Warning>) -> Result<Vec<Said>, Error> {
    let said = warnings::said(config, raised, Some(atomos_catalogue::Known::Tree));
    warnings::held(file, config, &said).map_err(|error| Error::Held(Box::new(error)))?;
    Ok(said)
}

fn held(
    (config, registry, sources): (&Claimed, &Registry, &Sources),
    (sandbox, cache): (&dyn Sandbox, &Cache),
    (prepared, at, moment): (Prepared, &At, std::time::SystemTime),
    delivery: &Delivery<'_>,
    outputs: &mut dyn crate::outputs::Outputs,
) -> Result<Built, Error> {
    let watching = delivery.progress;
    // What the modules pack beside the steps, held before anything is
    // fetched: a program not handed, or no base to pack on, refuses the
    // build here.
    let packing = asked_to_pack((config, registry), delivery)?;
    let mut assembled = assembled(
        (config, registry, sources),
        (sandbox, delivery.signing),
        (cache, delivery.accounting),
        prepared,
        at,
        (watching, delivery.beside),
        packing.as_ref(),
    )?;
    // The image's actions, each in its turn (roadmap M15.79): the verdict first.
    let judging = image_action(delivery.beside, assembled.plan.len(), VERDICT)?;
    // Before anything is packed: the kernel travels in the UKI's own section,
    // and a second copy inside the root filesystem would be twelve megabytes
    // of every slot that nothing reads.
    let kernel = progress::stage(watching, at.kernel, || {
        deliver::take_the_kernel(&mut assembled.rootfs).map_err(Error::from)
    })?;

    fit_out((config, registry), &mut assembled.rootfs, delivery, at)?;
    let version = stamped(
        config,
        (delivery.version, &assembled.upstream),
        &mut assembled.rootfs,
    )?;
    signers_laid(&mut assembled.rootfs, delivery.signing)?;

    // What the steps' needs resolve to of the base line, laid above the
    // base once every step has run and atomos laid its own, so that a path
    // of theirs a recipe would lay again is refused, and asked before the
    // audit, which reads it with the rest (roadmap M24.21).
    let taken = took(&mut assembled, delivery.line)?;

    // The last moment at which every rule of the audit can be asked: every
    // step has run, the vault is in, and dpkg's database, which a rule reads,
    // is still there. What follows only takes the package tooling out and
    // makes the caches of what is left, each builder held to the paths it
    // declares, and what that lays asked the rules a path answers by itself
    // (roadmap M15.102, CONTRIBUTING §15.18). The journal's rule beside it,
    // which tells a service of a package the person alone added rather than
    // refusing it (CONTRIBUTING section 12d).
    let unlogged = progress::stage(watching, at.audit, || audited(config, &assembled))?;
    assembled.warnings.extend(unlogged);

    // What else is needed of the tree, taken before it is packed and let go.
    let (ingredients, release, packages, placed) = progress::stage(watching, at.inventory, || {
        inventory((config, sources), &assembled, &kernel, delivery)
    })?;
    let (tooling, caches, tree) =
        made_to_ship((sandbox, cache), &mut assembled, &packages, (watching, at))?;
    // Whether the indexes were read, not whether the archive answered: an
    // archive that answered and indexes that could not be fetched are already
    // a warning of their own, and every package would otherwise be said to
    // be missing from indexes nobody has.
    let told = about_the_tree(&packages, seconds_now(), !assembled.catalogue.is_empty());
    let accounts = manifest::Accounts::of(&assembled.rootfs);
    assembled.warnings.extend(told);
    accounts::accounts_held(config, delivery.file, &assembled.ids)?;
    // Every finding is raised by now.
    let raised = std::mem::take(&mut assembled.warnings);
    let said = findings_held(config, delivery.file, raised)?;
    let entries = assembled.rootfs.len();
    // What the workload's units declare of tasks, read before the tree is
    // packed: held to the workload's bound once the image, whose size the
    // least memory counts, is made.
    let tasking = crate::units::workload_tasking(&assembled.rootfs);
    // A unit whose own ceiling of tasks is below what its start holds fails
    // at every start, whatever the memory: refused before the tree is packed.
    starts_within_their_tasks(config, delivery.file, &assembled.rootfs)?;

    let booting = booting(delivery, &ingredients, version)?;
    ended(judging);
    let (root, system, bootable, (tree_bytes, pack, assembly)) = packed_and_signed(
        (config, cache),
        (&mut assembled, tree),
        (ingredients, &kernel, booting),
        (delivery, at),
    )?;
    // Each stage's time is its route's line, and what it spent the
    // watchdog's (crate::spent): this says what was made.
    event!(
        Info,
        &atomos_journal::message::build::IMAGE_PACKED,
        "packed: {entries} paths into a root filesystem of {} bytes and an image of {} bytes",
        root,
        bootable.len(),
    );
    within_the_workload_s_tasks(config, delivery.file, &tasking, &bootable)?;

    let files = written(
        &bootable,
        outputs,
        (at, watching),
        (&system, assembled.containers.as_ref()),
    )?;

    let actions = actions_said(cache, (caches, pack, assembly));
    let manifest = Manifest {
        tree_bytes: Some(tree_bytes),
        taken,
        actions,
        ..the_record(
            (config, registry, moment, &system.version),
            &assembled,
            &said,
            delivery,
            (&bootable, &system.verity.verity),
            files.clone(),
            &release,
            (packages, tooling, placed, accounts),
        )
    };

    Ok(Built {
        containers: assembled.containers,
        report: assembled.report,
        upstream: assembled.upstream,
        warnings: said,
        release,
        entries,
        root,
        system,
        bytes: bootable.len() as u64,
        material: assembled.material,
        manifest,
        outputs: files,
        lock: assembled.lock,
        fetched: assembled.fetched,
        mirror: assembled.mirror,
    })
}

/// The UKI, of every target, written to the outputs: a virtual machine's
/// disk is the installer's (decision 0141). Beside it the files the caller
/// writes: the system for a slot, and the container images' layout where
/// the build packed one.
fn written(
    bootable: &[u8],
    outputs: &mut dyn crate::outputs::Outputs,
    (at, watching): (&At, &dyn Progress),
    (system, containers): (&OwnedSystem, Option<&crate::containers::Packed>),
) -> Result<Vec<manifest::Output>, Error> {
    let mut files = vec![crate::outputs::write(
        bootable,
        outputs,
        &Shifted {
            first: at.outputs,
            to: watching,
        },
    )?];
    event!(
        Info,
        &atomos_journal::message::build::IMAGE_FILES_WRITTEN,
        "wrote {}",
        what_was_written(&files)
    );
    files.extend(recorded(system));
    files.extend(containers.map(laid_out));
    Ok(files)
}

/// The files a build wrote, for the log: each format and its size.
fn what_was_written(files: &[manifest::Output]) -> String {
    files
        .iter()
        .map(|file| format!("{} of {} bytes", file.format, file.bytes))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The system image, its verity partition and its boot loader of `system`
/// as the record names them, files the caller writes beside the image
/// (decision 0061): the first two by their partition's type.
fn recorded(system: &OwnedSystem) -> [manifest::Output; 3] {
    [
        ("root", system.image.as_slice()),
        ("root-verity", system.verity.partition.as_slice()),
        ("loader", system.loader.as_slice()),
    ]
    .map(|(format, bytes)| manifest::Output {
        format,
        bytes: bytes.len() as u64,
        sha256: manifest::digest(bytes),
    })
}

/// The root filesystem packed into the system image and held to its verity
/// partition, refused if it is larger than its slot (decision 0061); with
/// the size of the packed root and what became of the pack. Keyed by the
/// epoch of the code that packs, the content digest of the tree, the moment
/// it is dated with, the compressor and the verity salt (roadmap M15.79):
/// where the output index names what a build packed of the same, the image
/// and its verity partition are read from the cache, each held to its
/// digest, and nothing is compressed.
///
/// The tree is let go once it is packed: the root filesystem, uncompressed,
/// is in the packed image by then, and held until the build returns it would
/// sit beside the image for no reason.
fn packed(
    config: &Config,
    (assembled, tree): (&mut Assembled, &mut kept::Tree),
    cache: &Cache,
    (version, loader): (String, Vec<u8>),
) -> Result<(u64, OwnedSystem, manifest::Action), Error> {
    // Dated as the build stamped every program it ran (Q-277).
    let dated = atomos_config::debian::image_date(assembled.upstream.epoch());
    let (packed, action) = kept::pack_kept(
        cache,
        (&assembled.rootfs, tree),
        (dated, salt(config), &Zstd::default()),
        &mut assembled.report.unstored,
    )?;
    drop(std::mem::take(&mut assembled.rootfs));
    drop(std::mem::take(tree));
    atomos_image::disk::holds(
        packed.image.len() as u64,
        packed.verity.partition.len() as u64,
    )
    .map_err(Error::Slot)?;
    let system = OwnedSystem {
        image: packed.image,
        verity: packed.verity,
        version,
        loader,
    };
    Ok((packed.root, system, action))
}

/// The salt of the verity partition's digests: the configuration's,
/// derived, never drawn, so that the same build is the same partition
/// (§13) and atomos Setup makes it again byte for byte
/// ([`atomos_image::verity::write`]).
fn salt(config: &Config) -> [u8; atomos_image::verity::SALT] {
    atomos_installer::layout::Named(vec![config.name.value.to_string()]).digest("verity salt")
}

/// The file a machine starts from, not yet given its PCR policy nor
/// signed: its kernel, its initramfs and its command line, naming the
/// system in its slot (decision 0061), with what became of its assembly.
/// Keyed by the epoch of the code that lays it out and the digest of each
/// of its ingredients (roadmap M15.79): where the output index names what
/// a build laid out of the same, it is read from the cache, held to its
/// digest.
fn bootable(
    config: &Claimed,
    (ingredients, kernel): (deliver::Ingredients, &deliver::Kernel),
    (delivery, cache): (&Delivery<'_>, &Cache),
    (system, unstored): (&OwnedSystem, &mut Vec<crate::store::Unstored>),
) -> Result<(Vec<u8>, manifest::Action), Error> {
    let claims = expectations::wire::write(config.claims());
    let breakers = expectations::wire::breakers(config.claims());
    let networks = expectations::wire::networks(config).map_err(Error::Networks)?;
    let world = expectations::wire::world(config);
    let named = system.verity.verity.cmdline();
    let assembly = deliver::assembly(
        ingredients,
        kernel,
        delivery.init,
        deliver::Booted {
            virtual_machine: config.target.value == Target::Vm,
            desktop: config.desktop.is_some(),
            ptrace: expectations::PtraceScope::of(config),
            cluster: config.cluster.is_some(),
            verity: &named,
        },
        deliver::Testable {
            claims: &claims,
            networks: &networks,
            world: &world,
            breakers: &breakers,
        },
    )?;
    let key = atomos_composition::key::assembly(&assembly.keyed());
    kept::assembly_kept(cache, &key, || assembly.laid_out(None), unstored)
}

/// The epochs the steps of `plan` are kept under, each with its parts, as
/// the record keeps them: the code's that runs a step, then each module's
/// of the plan, in the order its first step runs.
fn kept_under(plan: &plan::Plan, registry: &Registry) -> Vec<manifest::Epoch> {
    let mut epochs = vec![manifest::Epoch::of(
        manifest::STEP_RUNNER,
        &crate::epoch::STEPS,
        crate::epoch::STEPS_PARTS,
    )];
    for planned in &plan.steps {
        let word = planned.module.word();
        if epochs.iter().any(|epoch| epoch.of == word) {
            continue;
        }
        if let Some((_, derived)) = registry
            .derived()
            .find(|(module, _)| module.id() == planned.module)
        {
            epochs.push(manifest::Epoch::of(
                word,
                &derived.epoch,
                derived.parts.iter().copied(),
            ));
        }
    }
    epochs
}

/// The record of a build (§13): what it was built from, every step and whether
/// it ran, every package, and the image it wrote -- begun as every record is
/// ([`Manifest::of`]), its UKI `uki` holding its system to `verity`.
#[expect(
    clippy::too_many_arguments,
    reason = "every part of the record, and what it was made from"
)]
fn the_record(
    (config, registry, moment, version): (&Config, &Registry, std::time::SystemTime, &str),
    assembled: &Assembled,
    said: &[Said],
    delivery: &Delivery<'_>,
    uki: (&[u8], &atomos_image::verity::Verity),
    outputs: Vec<manifest::Output>,
    release: &str,
    (packages, tooling, (laid, copied, downloaded), accounts): (
        Vec<manifest::Package>,
        manifest::Tooling,
        Placed,
        manifest::Accounts,
    ),
) -> Manifest {
    Manifest {
        commit: delivery.builder.commit.clone(),
        toolchain: delivery.builder.toolchain.clone(),
        release: release.to_owned(),
        archive: manifest::Archive::of(&assembled.upstream),
        variables: delivery.variables.to_vec(),
        steps: assembled.steps(),
        epochs: kept_under(&assembled.plan, registry),
        packages,
        tooling,
        laid,
        copied,
        downloaded,
        accounts,
        warnings: recorded_warnings(said),
        containers: (assembled.containers.as_ref())
            .map(|packed| manifest::Containers::of(packed, delivery.crates)),
        conflicts: atomos_config::conflicts::recorded(config, &assembled.report.taken_over),
        ..Manifest::of(config, (moment, version), uki, outputs)
    }
    .writing()
}

/// The findings the image's record keeps: every one the build said, but
/// what its programs left running ([`left_running`]). That is said of the
/// run, not of the image -- whether a process a program started is still
/// there as the program ends is chance -- and two builds of one
/// configuration share their record; it stays in what the build says and
/// in its log.
fn recorded_warnings(said: &[Said]) -> Vec<manifest::Warning> {
    said.iter()
        .filter(|said| said.warning.id() != warnings::COMMAND_LEFT_A_PROCESS.id)
        .map(manifest::Warning::of)
        .collect()
}

/// A count of the installed packages the archive's current indexes do not
/// name.
const UNINDEXED: Message = Message::counted(
    "%s installed package is not in the archive's current indexes and is recorded without a \
     checksum",
    "%s installed packages are not in the archive's current indexes and are recorded without a \
     checksum",
);

/// A count of the paths of a tree.
const PATHS: Message = Message::counted("%s path", "%s paths");

/// A count of packages.
const PACKAGE_COUNT: Message = Message::counted("%s package", "%s packages");

/// What a person has to be told about the finished tree (§6a): packages the
/// record names without a checksum, when the archive's indexes were read, and
/// an image of another release than the accounts the check step knew.
fn about_the_tree(packages: &[manifest::Package], now: i64, read: bool) -> Vec<Warning> {
    let mut told = Vec::new();
    // A package the indexes do not name -- one a step took from the cache,
    // superseded in the archive since -- is recorded without a checksum.
    let unnamed: Vec<&str> = packages
        .iter()
        .filter(|package| package.sha256.is_none())
        .map(|package| package.name.as_str())
        .collect();
    if !unnamed.is_empty() && read {
        told.push(Warning::new(
            &warnings::PACKAGES_WITHOUT_CHECKSUM,
            format!(
                "{}: {}",
                UNINDEXED.english_counted(unnamed.len() as u64),
                unnamed
                    .iter()
                    .take(10)
                    .copied()
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ));
    }
    // The one Debian this atomos builds on, as its support nears its end
    // (round 15's 3.5): a pin with no end said is a trap nobody sees close.
    if let Some(said) = atomos_config::debian::support_said(now) {
        told.push(Warning::new(&warnings::DEBIAN_SUPPORT_ENDING, said));
    }
    // A systemd before the one whose `ProtectSystem=strict` holds /run
    // (v263's NEWS:43-51): one finding for the image, for the one cause.
    let open = packages.iter().find(|package| {
        package.name == "systemd"
            && package
                .version
                .split(|c: char| !c.is_ascii_digit())
                .next()
                .and_then(|major| major.parse::<u32>().ok())
                .is_some_and(|major| major < WALLS_HOLD_FROM)
    });
    if let Some(systemd) = open {
        told.push(Warning::new(
            &warnings::SYSTEMD_WALLS_OPEN,
            format!(
                "the image's systemd is {}: before {WALLS_HOLD_FROM} a unit under \
                 ProtectSystem=strict can write /run, and /sys where it has no PrivateNetwork=, \
                 until the image takes the line's systemd (roadmap M24.78)",
                systemd.version
            ),
        ));
    }
    told
}

/// The first systemd whose `ProtectSystem=strict` leaves `/run` read-only
/// (v263's release notes): before it, [`warnings::SYSTEMD_WALLS_OPEN`].
const WALLS_HOLD_FROM: u32 = 263;

/// What the steps of `assembled` need of `line` laid above its base
/// ([`crate::taken::taken`]), with the record of each recipe taken.
///
/// # Errors
///
/// [`Error::Taken`], and [`Error::Unbased`] where no step noted the base.
fn took(
    assembled: &mut Assembled,
    line: &crate::taken::Line,
) -> Result<Vec<crate::manifest::Taken>, Error> {
    let stated: Vec<crate::needs::Stated<'_>> = (assembled.plan.steps.iter())
        .map(|planned| crate::needs::Stated {
            module: planned.module,
            step: &planned.step,
        })
        .collect();
    crate::taken::taken(
        &stated,
        based(&assembled.report)?,
        line,
        &mut assembled.rootfs,
    )
    .map_err(|refused| Error::Taken(Box::new(refused)))
}

/// What else is needed of the tree before it is packed: what the UKI is
/// made of -- the early microcode where the machine takes it -- the Debian
/// release, every package installed, udisks held to its declaration and
/// to the one sound stack, what atomos laid itself ([`laid`]), what the
/// configuration copied, with the documents attached to each copy, read
/// from `sources` ([`copied`]), and what a step downloaded and laid
/// ([`downloaded`]) -- every program of the tree held to be exactly one of
/// them or a package's ([`owned`]).
fn inventory(
    (config, sources): (&Config, &Sources),
    assembled: &Assembled,
    kernel: &deliver::Kernel,
    delivery: &Delivery<'_>,
) -> Result<Inventory, Error> {
    let ingredients = deliver::ingredients(
        &assembled.rootfs,
        kernel,
        delivery.init,
        atomos_config::proprietary::microcode_and_firmware(config),
    )?;
    let (rootfs, catalogue) = (&assembled.rootfs, &assembled.catalogue);
    let release = debian(rootfs)?;
    let packages = manifest::installed(rootfs, catalogue, &assembled.report.built)?;
    udisks::held(config, catalogue, &packages)?;
    sound::held(catalogue, &packages)?;
    let laid = laid::laid(
        rootfs,
        delivery.init,
        (delivery.desktop, delivery.manual),
        delivery.crates,
    )?;
    let copied = copied::copied(config, rootfs, sources)?;
    let downloaded = downloaded::downloaded(
        rootfs,
        assembled.plan.steps.iter().map(|planned| &planned.step),
    )?;
    owned::owned(rootfs, &laid, &copied, &downloaded)?;
    Ok((ingredients, release, packages, (laid, copied, downloaded)))
}

/// What [`inventory`] finds: the UKI's ingredients, the Debian release,
/// every package installed, and what was placed into the tree.
type Inventory = (deliver::Ingredients, String, Vec<manifest::Package>, Placed);

/// What was placed into the tree besides the packages: what atomos laid
/// itself ([`laid`]), what the configuration copied ([`copied`]) and what
/// the build downloaded and laid ([`downloaded`]).
type Placed = (
    Vec<manifest::Laid>,
    Vec<manifest::Copied>,
    Vec<manifest::Downloaded>,
);

/// The package tooling taken out of the assembled tree, after the inventory
/// ([`tooling`]), what a step installed by name kept: for the record, what
/// went and what stayed.
fn without_tooling(
    assembled: &mut Assembled,
    packages: &[manifest::Package],
    watching: &dyn Progress,
    at: &progress::At,
) -> Result<manifest::Tooling, Error> {
    let asked: std::collections::BTreeSet<&str> = assembled
        .plan
        .steps
        .iter()
        .flat_map(|planned| planned.step.installs.iter().map(String::as_str))
        .collect();
    let taken = progress::stage(watching, at.tooling, || {
        tooling::take_out(&mut assembled.rootfs, &asked, packages).map_err(Error::from)
    })?;
    event!(
        Info,
        &atomos_journal::message::build::PACKAGE_TOOLING_TAKEN_OUT,
        "took the package tooling out: {} of {} -- {}",
        PATHS.english_counted(taken.paths as u64),
        PACKAGE_COUNT.english_counted(taken.packages.len() as u64),
        taken.packages.join(", ")
    );
    Ok(manifest::Tooling {
        removed: taken.packages,
        kept: taken.kept,
    })
}

/// The tree made ready to ship, once the inventory has read it: the
/// package tooling taken out ([`without_tooling`]) and the caches the
/// image's programs read made from what is left, or found where a build
/// made them of the same tree before ([`caches_built`]); with the tree's
/// content digest as they left it, which the pack's key takes again.
fn made_to_ship(
    (sandbox, cache): (&dyn Sandbox, &Cache),
    assembled: &mut Assembled,
    packages: &[manifest::Package],
    (watching, at): (&dyn Progress, &progress::At),
) -> Result<(manifest::Tooling, Option<manifest::Action>, kept::Tree), Error> {
    // The inventory was the last reader of dpkg's database: the package
    // tooling goes, and the list of what the image carries is written in its
    // place (Q-402).
    let tooling = without_tooling(assembled, packages, watching, at)?;
    // Every file is in, and the tooling out: the caches the image's
    // programs read are made from what is left.
    let epoch = assembled.upstream.epoch();
    // The content digest of the tree as it is handed to each action keyed
    // by it: its files read once, and again where they changed -- the
    // resident's list laid after the caches among them, which the pack's
    // key reads.
    let mut tree = kept::Tree::default();
    let caches = caches_built(
        (sandbox, cache),
        (&mut assembled.rootfs, epoch, &mut tree),
        (at.caches, watching),
        &mut assembled.report.unstored,
    )?;
    // Where the image carries atomos-resident -- every machine of hardware
    // that may sleep --, the files its way to sleep and back reads, listed
    // from the finished tree for it to hold in memory (decision 0400): after
    // the caches, since the loader's is one. Laid after the audit, it is
    // asked the rules a path answers by itself, as the caches are.
    let before = assembled.rootfs.mark();
    crate::resident::laid_for_its_holder(&mut assembled.rootfs).map_err(Error::Resident)?;
    audit::laid_after_fits(
        &assembled.rootfs,
        &assembled.rootfs.since(before).unwrap_or_default(),
    )?;
    Ok((tooling, caches, tree))
}

/// What the caches' action is named by, where the build says it.
const CACHES: &str = "the image's caches";

/// The image's caches made over the finished tree, once the package
/// tooling is out ([`crate::image_caches`]): the image's own cache builders
/// in `sandbox`, the journal's catalogue, the stamps. Keyed by the epochs
/// of the code that makes them and of the sandbox that confines their
/// builders, the content digest of the whole tree they are handed and the
/// date (roadmap M15.79): where the output index names what a build made
/// of the same, the paths it changed are laid from the cache and no
/// builder runs; where not, they are made, and what they changed kept as a
/// layer of its own. The record does not name them among what atomos laid:
/// they are made from the image's own packages, so two images of one
/// project hold two of each, where that list holds one build of every
/// thing (decision 0318). A plan that installs nothing has no package's
/// cache, and no unit the stamps would stop: no phase.
fn caches_built(
    (sandbox, cache): (&dyn Sandbox, &Cache),
    (rootfs, epoch, tree): (&mut Rootfs, Option<u64>, &mut kept::Tree),
    (stage, watching): (Option<usize>, &dyn Progress),
    unstored: &mut Vec<crate::store::Unstored>,
) -> Result<Option<manifest::Action>, Error> {
    let Some(stage) = stage else {
        return Ok(None);
    };
    watching.began(stage);
    let key = kept::kept_key(&atomos_composition::key::caches(
        &atomos_composition::key::Caches {
            program: atomos_composition::key::Program {
                realiser: crate::epoch::CACHES,
                sandbox: crate::epoch::SANDBOX,
            },
            tree: tree.digest(rootfs),
            source_date: epoch,
        },
    ));
    let _held = kept::held(cache, &key);
    let found = kept::found(cache, (CACHES, &key), |output| {
        cache.output_bytes(&output.digest, None)
    });
    if let Some((layer, output)) = found {
        // Read whole before the tree is touched: a layer that does not read
        // leaves it as it was, and the caches are made.
        match crate::layer::apply(rootfs, &layer) {
            Ok(_) => {
                let action = kept::action(&key, &output.digest, manifest::Was::Found);
                watching.ended(stage, ended_as(&action));
                return Ok(Some(action));
            }
            Err(crate::layer::Error::Midway { path, why }) => {
                return Err(Error::CachesLaid(format!("/{path}: {why}")));
            }
            Err(_) => {}
        }
    }
    let started = std::time::Instant::now();
    let before = rootfs.mark();
    let made = crate::image_caches::built(rootfs, sandbox, epoch)?;
    let changed = rootfs.since(before).unwrap_or_default();
    let layer = crate::layer::encode_paths(rootfs, &changed);
    let action = kept::made(
        cache,
        (CACHES, &key),
        &[(atomos_cache::content::Digest::of(&layer), &layer)],
        started.elapsed(),
        unstored,
    );
    let ran: Vec<&str> = made.ran.iter().map(|cache| cache.program()).collect();
    event!(
        Info,
        &atomos_journal::message::build::IMAGE_CACHES_BUILT,
        "built the image's caches: ran {} of the image's cache builders{}{}; wrote {}",
        ran.len(),
        if ran.is_empty() { "" } else { ": " },
        ran.join(", "),
        made.written.join(", ")
    );
    watching.ended(stage, ended_as(&action));
    Ok(Some(action))
}

/// Stop where the workload's units, `tasking`, declare more tasks than the
/// workload's bound holds at the least memory of the image `bootable`
/// (decision 0152 §4): a refused finding of the configuration read from
/// `file`, which nothing acknowledges -- the build of a machine whose own
/// units it cannot bound fails, and says at what memory they fit.
fn within_the_workload_s_tasks(
    config: &Config,
    file: &str,
    tasking: &[atomos_config::requirements::Tasking],
    bootable: &[u8],
) -> Result<(), Error> {
    let least = crate::manifest::needed(config, bootable).minimum.memory;
    let kept = atomos_config::memory::Shares::of(config).kept();
    let own = atomos_config::requirements::own(config);
    let Some(finding) =
        atomos_config::requirements::tasks_beyond_the_bound(tasking, least, kept, &own)
    else {
        return Ok(());
    };
    let said = atomos_config::warnings::said(config, vec![finding], None);
    atomos_config::warnings::held(file, config, &said).map_err(|error| Error::Held(Box::new(error)))
}

/// Stop where a unit of the finished tree `rootfs` has a ceiling of tasks
/// below what its start holds (decision 0152 §4): a refused finding of the
/// configuration read from `file`, which nothing acknowledges.
fn starts_within_their_tasks(config: &Config, file: &str, rootfs: &Rootfs) -> Result<(), Error> {
    let starting = crate::units::below_their_start(rootfs);
    let Some(finding) = atomos_config::requirements::ceilings_below_their_starts(&starting) else {
        return Ok(());
    };
    let said = atomos_config::warnings::said(config, vec![finding], None);
    atomos_config::warnings::held(file, config, &said).map_err(|error| Error::Held(Box::new(error)))
}

/// The warning of a person's own `found`, which sets a persistent place
/// again at every start: about its file or unit.
fn set_again(found: set_again::SetAgain) -> Warning {
    let at = found
        .line
        .map_or_default(|line| format!(", at line {line},"));
    Warning::held(
        &warnings::STATE_SET_AGAIN_AT_START,
        format!("{}{at} {}: {}", found.file, found.said, found.place),
        format!(
            "{}{at} sets the state of {}, {}, again at every start: {}. A place that outlives a \
             start is given its state once, by what makes it, and a departure from it is said, \
             never put right",
            found.file, found.place, found.what, found.said
        ),
    )
    .of(found.file)
}

/// The Debian the image's packages are, out of what `base-files` says in
/// [`atomos_config::debian::VERSION_FILE`]: the one this atomos builds on,
/// by its codename, or refused, naming what the file says (round 15's 3.5,
/// decision 0044). Not out of `os-release`, which the identity module makes
/// atomos's statement of what the system is (M24.56).
fn debian(rootfs: &Rootfs) -> Result<String, Error> {
    let said = rootfs
        .read(atomos_config::debian::VERSION_FILE)
        .map_or_default(String::from_utf8_lossy);
    if atomos_config::debian::is_this_release(&said) {
        Ok(atomos_config::debian::RELEASE.to_owned())
    } else {
        Err(Error::Debian(said.trim().to_owned()))
    }
}

/// The seconds since 1970, now.
fn seconds_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|since| i64::try_from(since.as_secs()).ok())
        .unwrap_or_default()
}

/// What goes into the image once its steps have run and its kernel is out:
/// the programs of atomos's own its modules run and the commands its apps
/// bring ([`programs_laid`]), the
/// atomos Manual and the atomos Desktop -- the Clocks' alarms among its
/// programs -- for one with a desktop session, and the vault, for a vault
/// that opens at boot.
fn fit_out(
    (config, registry): (&Config, &Registry),
    rootfs: &mut Rootfs,
    delivery: &Delivery<'_>,
    at: &progress::At,
) -> Result<(), Error> {
    let mut laid = || programs_laid(config, registry, rootfs, delivery.programs);
    match at.programs {
        Some(stage) => progress::stage(delivery.progress, stage, laid)?,
        None => laid()?,
    }
    crate::manual::written(config, rootfs, delivery.manual)?;
    crate::desktop::written(config, rootfs, delivery.desktop)?;
    init_written(rootfs, delivery.init)?;
    match (delivery.vault, at.vault) {
        (Some(vaulted), Some(stage)) => progress::stage(delivery.progress, stage, || {
            fit_the_vault(config, rootfs, vaulted)
        }),
        (None, None) => Ok(()),
        (_, stage) => Err(Error::Vaulting(stage.is_some())),
    }
}

/// Every program of atomos's own the configuration's modules run
/// ([`Registry::runs`]), and every command its apps bring with the helpers
/// each starts ([`crate::commands`]), written where the table of programs
/// places it, with the mode its module gives it -- less the bits an
/// undumpable program's own mode withholds
/// ([`atomos_programs::Program::mode`]) -- and linked against the image's
/// own libraries (decision 0039) -- or the build stops here rather than the
/// machine at its first start. A program a module runs or the image
/// carries as a command and the build was not handed, or one handed that
/// no module runs nor packs into a container image and no command brings,
/// is the caller's mistake, said. The one way a program of atomos's enters
/// an image beside the Desktop's, which takes none of the plane's: so a
/// component of the Management Plane is laid on the plane's machine alone,
/// and a consumer's image, or an image project's, is refused one
/// (`plane:consumers-lean`, Q-511, roadmap M9.61).
fn programs_laid(
    config: &Config,
    registry: &Registry,
    rootfs: &mut Rootfs,
    handed: &deliver::Programs,
) -> Result<(), Error> {
    let runs = registry.runs(config);
    let machine = match config.management {
        Management::Plane { .. } => None,
        Management::Consumer { .. } => Some("a consumer of the plane another machine runs"),
        Management::Image(_) => Some("a machine of an image project, which has no plane"),
    };
    if let (Some(machine), Some(run)) = (machine, runs.iter().find(|run| run.program.plane)) {
        return Err(Error::PlaneProgram(run.program.name, machine));
    }
    let run: Vec<&'static atomos_programs::Program> = runs.iter().map(|run| run.program).collect();
    // A program an image packs is handed for the image, and laid in no
    // system ([`crate::containers`]).
    let packed = registry.images(config);
    let asked: Vec<&'static atomos_programs::Program> = run
        .iter()
        .copied()
        .chain(packed.iter().map(|image| image.program))
        .collect();
    // The commands the configuration's apps bring, each with its names and
    // completions, and the helpers they start (decision 0409 point 7).
    crate::commands::laid(
        rootfs,
        (&crate::commands::carried(config, &run), &asked),
        handed,
    )?;
    for run in runs {
        let name = run.program.name;
        let program = handed
            .get(name)
            .ok_or_else(|| Error::Program(name.to_owned(), true))?;
        deliver::loadable(rootfs, run.program.path, program, name)?;
        // The module's mode, less what the program's own needs take away:
        // an undumpable program is not readable by those who run it
        // (`Program::mode`, decision 0365).
        rootfs
            .write(run.program.path, program, run.mode & run.program.mode())
            .map_err(|error| Error::ProgramLaid(name, Box::new(error)))?;
    }
    Ok(())
}

/// `atomos-init`, the initramfs's program, in the root of every image as
/// well, root's alone to run and held to the image's libraries first
/// (decision 0039): what emergency and rescue mode run, saying what failed
/// in place of a login no console has (D-20261226-1715,
/// `atomos_init::emergency`; the drop-ins are the `hardening` module's),
/// and, on a machine that shows a compositor, what puts the consoles back
/// on the screen (decision 0269) and holds each session's console
/// (decision 0293, rule 2) -- the `desktop` and `systemd-unit` modules'
/// units.
///
/// # Errors
///
/// [`Error::Deliver`] where the image cannot run `init`;
/// [`Error::ProgramLaid`] where its place is held by something else.
pub(crate) fn init_written(rootfs: &mut Rootfs, init: &[u8]) -> Result<(), Error> {
    let program = &atomos_programs::INIT;
    deliver::loadable(rootfs, program.path, init, program.name)?;
    rootfs
        .write(program.path, init, 0o700)
        .map_err(|error| Error::ProgramLaid(program.name, Box::new(error)))
}

/// The tree that will ship audited (`audit::fit_to_ship`); the kernel as
/// the tree sets it at every boot held to what atomos declares, each file
/// by the step whose module wrote it -- a setting two of atomos's holders
/// give two ways refuses the image, and a component's request a blocked
/// module leaves inert is said as a note
/// (`kernel_set::the_run_sets_the_kernel_as_declared`, decision 0276,
/// roadmap M3.164); nothing in it setting a persistent place of the machine
/// again at every start (`set_again::nothing_set_again_at_start`); what it
/// holds held to what its composition derives: its accounts and groups, by
/// how its base was laid and the modules that ran (roadmap M15.108); and
/// the journal's rule held beside it: what it says of a service of a
/// package the person alone added, which it tells rather than refuses
/// (CONTRIBUTING section 12d). What a person's own file or service sets
/// again is theirs: a warning each, held until acknowledged.
fn audited(config: &Config, assembled: &Assembled) -> Result<Vec<Warning>, Error> {
    let image = &assembled.rootfs;
    audit::fit_to_ship(image)?;
    let mut said = crate::kernel_set::the_run_sets_the_kernel_as_declared(
        &assembled.plan,
        &assembled.report,
        image,
    )?;
    let places = crate::tmpfiles::reach::persistent(config, image);
    let own = set_again::nothing_set_again_at_start(image, &places, &set_again::Own::of(config))?;
    let modules: BTreeSet<&str> = assembled
        .plan
        .steps
        .iter()
        .map(|step| step.module.word())
        .collect();
    crate::derived::accounts(config, &modules, based(&assembled.report)?, image)?;
    let asked = audit::Asked::of(config, &assembled.plan);
    said.extend(audit::every_service_logs_to_the_journal(image, &asked)?);
    said.extend(own.into_iter().map(set_again));
    Ok(said)
}

/// How the image's base was laid, as the step that laid it noted it
/// ([`run::Report::base`]): a build no step of which laid one has nothing
/// its accounts are fixed by, and is refused.
fn based(report: &run::Report) -> Result<&atomos_modulekit::base::Laid, Error> {
    report.base.as_ref().ok_or(Error::Unbased)
}

/// Puts the vault into the image, which the keyring opens at boot (Q-115):
/// the keyring is a program the `keyring` module runs ([`programs_laid`]),
/// and that module writes the units that run it.
fn fit_the_vault(config: &Config, rootfs: &mut Rootfs, vault: &str) -> Result<(), Error> {
    if config.vault_opened_at_boot().is_none() {
        return Err(Error::Vaulting(false));
    }
    // Root's alone: the entries are sealed, and the names are nobody else's
    // business either.
    rootfs
        .write(VAULT, vault.as_bytes(), 0o600)
        .map_err(|error| Error::Vault(Box::new(error)))
}

/// What the build's program actions left running as each ended, one
/// finding each (`command-left-a-process`, roadmap M15.93): ended with the
/// program, and said, so that a step whose work needed it is seen -- said by
/// the build and in its log, never in the image's record, which two builds
/// of one configuration share.
fn left_running(sandbox: &dyn Sandbox) -> Vec<Warning> {
    sandbox
        .left_running()
        .into_iter()
        .map(|said| Warning::new(&warnings::COMMAND_LEFT_A_PROCESS, said))
        .collect()
}

/// What has to be said when a step that installs packages came from the cache
/// and nothing checked whether the archive has moved since.
///
/// The state of the archive is asked of the module that installs from it; a
/// module that installs packages and says nothing about where from leaves a
/// package step served from the cache as old as the build that kept it, and
/// that is not something to do quietly (§6a, §13).
fn unchecked(plan: &plan::Plan, report: &run::Report, upstream: &Asked) -> Option<Warning> {
    let served = plan
        .steps
        .iter()
        .zip(&report.outcomes)
        .any(|(planned, outcome)| planned.installs && outcome.from_the_cache());
    (served && *upstream == Asked::Nothing).then(|| {
        Warning::new(
            &warnings::PACKAGES_NOT_CHECKED,
            "a step that installs packages was taken from the cache, and no module said what it \
             installs from, so whether the archive has changed since was not checked. The \
             packages are as of the build that kept the step; `--fresh` installs today's",
        )
    })
}

/// And the vault, as it was written.
const VAULT: &str = atomos_config::schema::vault::CARRIED;

/// Derive the plan, and run the steps on a tree that starts empty, a step
/// that signs what it installs -- the OpenZFS module (decision 0054) --
/// asking `signing`'s signer for each signature.
///
/// Everything [`build`] does except making something of the result,
/// fetching by a scheduler of its own of the standard settings, every
/// host's chain judged as `checked` says: the program's revocation source,
/// made once in its `main`.
///
/// # Errors
///
/// [`Error`], naming which piece failed and what it said.
pub fn assemble(
    (config, registry, sources): (&Claimed, &Registry, &Sources),
    (sandbox, signing): (&dyn Sandbox, &crate::signing::Signing),
    cache: &Cache,
    given: &material::Given,
    progress: &dyn Progress,
    checked: atomos_cryptography::tls::revocation::Checked,
) -> Result<Assembled, Error> {
    let building = (config, registry, sources);
    assemble_locked(
        building,
        (sandbox, signing),
        cache,
        (given, None),
        progress,
        checked,
    )
}

/// [`assemble`], of the project's lock list `locking` where there is one
/// ([`Prepared::locked`]): the archive's state and the packages taken as
/// it says, and the list as the build leaves it in [`Assembled::lock`] --
/// so that builds held side by side stand on one state of the archive.
///
/// # Errors
///
/// As [`assemble`].
pub fn assemble_locked(
    (config, registry, sources): (&Claimed, &Registry, &Sources),
    (sandbox, signing): (&dyn Sandbox, &crate::signing::Signing),
    cache: &Cache,
    (given, locking): (&material::Given, Option<crate::lock::Locking>),
    progress: &dyn Progress,
    checked: atomos_cryptography::tls::revocation::Checked,
) -> Result<Assembled, Error> {
    let material = Material::produced(&Material::wanted(config), given, signing)?;
    let fetcher = atomos_oci::fetch::Fetcher::alone(checked);
    // A command of its own: no proof made before.
    let prepared = prepare(
        &Asking::new(config, &Kept::new()),
        registry,
        sources,
        material,
        None,
        fetcher,
    )?
    .locked(locking);
    let stages = prepared.stages(config);
    let accounting = crate::accounting::Accounting::of_the_clock_alone(UNRECORDED);
    let waits = prepared.waits();
    let (assembled, overran) = crate::watchdog::within(
        stages.bounds(),
        (progress, sandbox, &waits),
        None,
        |watching| {
            assembled(
                (config, registry, sources),
                (sandbox, signing),
                (cache, &accounting),
                prepared,
                stages.at(),
                (watching, None),
                None,
            )
        },
    );
    overran.map_or(assembled, |overran| Err(Error::Overran(Box::new(overran))))
}

/// Why [`assemble`] and [`recipes`] measure nothing of their steps but
/// their time on the clock: they write no record to keep it in.
const UNRECORDED: &str = "the steps were run for no record of a build";

/// Run the steps of `prepared`'s plan the first through the last that builds
/// from source in the facility (decision 0056) --
/// [`Prepared::up_to_its_recipes`], whose stages `progress` is told of --
/// and say what each recipe they asked for was: in the cache, or built and
/// kept there -- so that a build machine's cache holds them before the
/// builds that need them start. Nothing is made of the result: no image, no
/// record. A plan with no such step runs nothing.
///
/// # Errors
///
/// [`Error`], naming which piece failed and what it said.
pub fn recipes(
    (config, registry, sources): (&Claimed, &Registry, &Sources),
    (sandbox, signing): (&dyn Sandbox, &crate::signing::Signing),
    cache: &Cache,
    prepared: Prepared,
    progress: &dyn Progress,
) -> Result<Prebuilt, Error> {
    let Some(prepared) = prepared.up_to_its_recipes(registry) else {
        return Ok(Prebuilt::default());
    };
    let steps = prepared.plan.steps.len();
    let stages = prepared.stages(config).through_the_steps();
    let accounting = crate::accounting::Accounting::of_the_clock_alone(UNRECORDED);
    let waits = prepared.waits();
    let (assembled, overran) = crate::watchdog::within(
        stages.bounds(),
        (progress, sandbox, &waits),
        None,
        |watching| {
            assembled(
                (config, registry, sources),
                (sandbox, signing),
                (cache, &accounting),
                prepared,
                stages.at(),
                (watching, None),
                None,
            )
        },
    );
    let assembled = overran.map_or(assembled, |overran| Err(Error::Overran(Box::new(overran))))?;
    let kept = (assembled.plan.steps.iter())
        .zip(&assembled.report.outcomes)
        .filter(|(planned, outcome)| outcome.from_the_cache() && from_source(registry, planned))
        .map(|(planned, _)| (planned.module, planned.step.summary.clone()))
        .collect();
    Ok(Prebuilt {
        steps,
        asked: assembled.report.recipes.into_iter().flatten().collect(),
        kept,
    })
}

/// Say to whoever watches what each step that installs packages may take
/// besides its own limit: what they weigh, what an earlier step installs
/// counted there (decision 0051). `first` is the first step's stage. What
/// each step weighs, in the plan's order, which its room grows by as well
/// ([`grown`]).
///
/// The first step that installs is allowed besides every package of the
/// root: it is laid before anything else is installed (Q-375), by whichever
/// step that is -- the apt module's own, in every image this project builds.
///
/// # Errors
///
/// [`Error::Unread`], for relationships of a package it weighs that do not
/// read.
fn allowed(
    plan: &plan::Plan,
    (catalogue, root): (&crate::index::Catalogue, &[String]),
    progress: &dyn Progress,
    first: usize,
) -> Result<Vec<crate::index::Weight>, Error> {
    let mut counted = std::collections::BTreeSet::new();
    let mut laid = Some(root);
    let mut weights = Vec::with_capacity(plan.steps.len());
    for (index, planned) in plan.steps.iter().enumerate() {
        let root = planned
            .installs
            .then(|| laid.take())
            .flatten()
            .unwrap_or_default();
        let installs = planned.step.installs.iter().chain(root).map(String::as_str);
        let weight = catalogue.weight(installs, crate::resolve::ARCHITECTURE, &mut counted)?;
        if weight.packages > 0 {
            let more = crate::watchdog::allowance(weight);
            event!(
                Debug,
                fields = &[
                    (POSITION, (index + 1).to_string().as_str()),
                    (PACKAGES, weight.packages.to_string().as_str()),
                    (UNPACKED_KIB, weight.installed.to_string().as_str()),
                    (ALLOWANCE, format!("{more:.0?}").as_str()),
                    (LIMIT, planned.step.limit.to_string().as_str()),
                ],
                STEP_WEIGHED
            );
            progress.allows(first + index, more);
        }
        weights.push(weight);
    }
    Ok(weights)
}

/// Each step's room grown by what it installs, as its limit is (Q-308): a
/// page and a file for each kibibyte the packages unpack to
/// ([`crate::sandbox::room::grown`]).
fn grown(plan: &mut plan::Plan, weights: &[crate::index::Weight]) {
    for (planned, weight) in plan.steps.iter_mut().zip(weights) {
        planned.step.room = planned
            .step
            .room
            .map(|room| crate::sandbox::room::grown(room, *weight));
    }
}

/// The largest room of the steps that run, from `first` on, held to what
/// `machine` has (Q-308): said before anything is fetched for them, rather
/// than when the step comes. A step served from the cache writes nothing.
///
/// # Errors
///
/// [`Error::Sandbox`] for a room larger than the machine's memory and swap
/// together.
fn held_by(
    machine: crate::sandbox::room::Machine,
    plan: &plan::Plan,
    first: usize,
) -> Result<(), Error> {
    let largest = plan
        .steps
        .iter()
        .enumerate()
        .skip(first)
        .filter_map(|(at, planned)| planned.step.room.map(|room| (room, at, planned.module)))
        .max_by_key(|&(room, _, _)| room);
    largest.map_or(Ok(()), |(room, at, module)| {
        machine.holds(room).map_err(|short| Error::Sandbox {
            position: at + 1,
            total: plan.len(),
            module,
            refusal: atomos_modulekit::sandbox::Refusal(atomos_error::said(&short)),
        })
    })
}

/// Whether the step `planned` builds from source in the facility: one that
/// signs a kernel module it built (decision 0054), compiles a program of
/// atomos's own (decision 0086) or asks for a recipe's result
/// ([`atomos_modulekit::module::Module::builds_from_source`]).
fn from_source(registry: &Registry, planned: &plan::Planned) -> bool {
    registry
        .get(planned.module)
        .is_some_and(|module| module.builds_from_source(&planned.step))
}

/// Whether a step of `plan` builds from source in the facility
/// ([`from_source`]).
fn builds_from_source(plan: &plan::Plan, registry: &Registry) -> bool {
    plan.steps
        .iter()
        .any(|planned| from_source(registry, planned))
}

/// The packages every image's root is laid from ([`Variant::Required`]), by
/// name, as `universe` resolves them: none where it does not resolve them,
/// which the step that lays the root says.
///
/// # Errors
///
/// [`Error::Unread`], for relationships of a package of the root that do
/// not read, which no step mends.
///
/// [`Variant::Required`]: atomos_modulekit::packages::Variant::Required
fn root_names(universe: crate::resolve::Universe<'_>) -> Result<Vec<String>, Error> {
    match crate::resolve::root(&universe, atomos_modulekit::packages::Variant::Required) {
        Ok(root) => Ok(root.all().map(|chosen| chosen.name.clone()).collect()),
        Err(crate::resolve::Error::Unread(unread)) => Err(unread.into()),
        Err(_) => Ok(Vec::new()),
    }
}

/// What the steps of `plan` would install, as the resolver chooses it --
/// asked once, step after step -- held before the first of them runs:
/// udisks to its declaration (decision 0203), and to the one sound stack
/// (Q-593).
///
/// # Errors
///
/// [`Error::Udisks`] and [`Error::SoundServer`], as each refuses, and [`Error::Unread`] for
/// relationships of a package chosen that do not read.
fn held_ahead(
    config: &Config,
    plan: &plan::Plan,
    (catalogue, universe): (&crate::index::Catalogue, &crate::resolve::Universe<'_>),
) -> Result<(), Error> {
    let planned = crate::supply::planned(plan, (catalogue, universe))?;
    udisks::ahead(config, plan, (catalogue, &planned))?;
    sound::ahead(plan, (catalogue, &planned))?;
    Ok(())
}

/// Every warning a build says, in the order its summary shows them: the
/// configuration's; the archive's answer, the places passed over for it and
/// a named mirror behind; the lock list behind the archive and the indexes
/// unread; the record's; the steps kept under an unchecked state; what the
/// packages' scripts enabled; each process a program left running in the
/// sandbox (`left`); each directory laying the packages made below a
/// link that names nothing; and each file of atomos's a copy took over, a
/// conflict held until acknowledged (decision 0276, CD-F1 (a)).
fn warned(
    (config, registry): (&Claimed, &Registry),
    (upstream, passed_over, reach): (&Asked, &[crate::mirror::PassedOver], &reach::Reach),
    (behind, unread, left): (Option<Warning>, Option<Warning>, Vec<Warning>),
    recorded: Option<&crate::recorded::Recorded>,
    (plan, report, rootfs): (&plan::Plan, &run::Report, &Rootfs),
) -> Result<Vec<Warning>, Error> {
    Ok(atomos_config::warnings::of_the_configuration(config)
        .into_iter()
        .chain(upstream.warning())
        .chain(crate::mirror::passed_over_warning(passed_over))
        .chain(reach.behind(upstream))
        .chain(behind)
        .chain(unread)
        .chain(crate::recorded::warning(recorded))
        .chain(unchecked(plan, report, upstream))
        .chain(crate::disabled::notices(config, plan, registry, rootfs)?)
        .chain(left)
        .chain(crate::bootstrap::implied(&report.implied))
        .chain(atomos_config::conflicts::of_the_build(
            config,
            &report.taken_over,
        ))
        .collect())
}

/// Every action of the machine said to the run, before the first, where it
/// is one of several built at once `beside` each other: the plan's steps
/// from `first`, the image's after them, and beside the chain the
/// `packing` of its container images -- keyed, and so taken once by every
/// machine that packs the same, where the store `serves` (roadmap M15.27).
fn said_beside(
    beside: Option<run::Beside<'_>>,
    (plan, registry): (&plan::Plan, &Registry),
    (cache, supplies): (&Cache, &run::Supplies<'_>),
    (first, packing, serves): (usize, Option<&crate::containers::Asked<'_>>, bool),
) {
    if let Some(beside) = beside {
        let aside = (packing.iter())
            .map(|asked| {
                let key = serves.then(|| atomos_hexadecimal::encode(asked.key()));
                (key, crate::actions::UNKNOWN)
            })
            .collect();
        let after = AFTER.map(|(phase, _)| phase);
        let taken = (first, after.as_slice(), Some(PACKED));
        run::said(
            beside,
            plan,
            registry,
            (cache, Some(supplies)),
            taken,
            aside,
        );
    }
}

/// Where the build machine reaches Debian's archives -- raced, where it
/// names no `setting` of the release's mirrors, among the candidates of its
/// own place (decision 0357), by `fetcher` -- and what the plan of a build
/// `taken` as it is installs from there. Nothing is raced by a build that
/// installs nothing, nor by one from a record, which takes
/// snapshot.debian.org's. A machine of a run of several, `beside` the
/// others, races, hears the archive and reads its indexes as the run's
/// first machine to ask alike did (measurement 0564): one state of the
/// archive, one catalogue a run.
///
/// # Errors
///
/// As [`crate::supply::supplied`].
fn supplied(
    (taken, plan): (
        (
            Option<&crate::recorded::Recorded>,
            Option<&crate::lock::Locking>,
        ),
        &plan::Plan,
    ),
    (registry, cache): (&Registry, &Cache),
    (fetcher, setting): (
        &atomos_oci::fetch::Fetcher,
        Option<crate::mirror::race::Setting>,
    ),
    (progress, at, beside): (&dyn Progress, &At, Option<run::Beside<'_>>),
) -> Result<(reach::Reach, crate::supply::Supply), Error> {
    let kept = beside.map(|beside| beside.seat.archive());
    let installs = plan.installs();
    let reach = reach::Reach::of(setting, (registry, cache), (fetcher, kept), installs);
    let files = crate::supply::files_from(fetcher);
    let around = (progress, at, kept);
    let supply = reach.supplied(taken, (registry, cache), plan, &files, around)?;
    Ok((reach, supply))
}

/// What a step of `plan` that builds from source is given besides
/// (decision 0056): the store `cache`, the way to the build's signer
/// `signing`, and its sources fetched over HTTPS as the packages are, as
/// `fetching` fetches -- and what signs the plan's kernel modules,
/// where a step of it signs any: the module certificate's SHA-256, which
/// every step after the first that signs is kept under (be6a091a745,
/// docs/build/cache.md), asked of the signer only then, so that a plan that
/// signs nothing asks no key.
fn recipes_for<'a>(
    (plan, registry): (&plan::Plan, &Registry),
    (cache, signing): (&'a Cache, &'a crate::signing::Signing),
    fetching: &crate::download::Fetching<'a>,
) -> Result<crate::facility::Recipes<'a>, Error> {
    let signs = plan.steps.iter().any(|planned| {
        registry
            .get(planned.module)
            .is_some_and(atomos_modulekit::module::Module::signs_kernel_modules)
    });
    let signed_by = if signs {
        Some(signing.module_signer()?.fingerprint())
    } else {
        None
    };
    let signer = (signing, signed_by);
    let fetched = (fetching.fetch, fetching.files);
    Ok(crate::facility::Recipes::new(cache, signer, fetched))
}

/// [`assemble`], with the plan already derived and every stage's place known.
fn assembled(
    (config, registry, sources): (&Claimed, &Registry, &Sources),
    (sandbox, signing): (&dyn Sandbox, &crate::signing::Signing),
    (cache, accounting): (&Cache, &crate::accounting::Accounting),
    mut prepared: Prepared,
    at: &At,
    (progress, beside): (&dyn Progress, Option<run::Beside<'_>>),
    packing: Option<&crate::containers::Asked<'_>>,
) -> Result<Assembled, Error> {
    let (recorded, locking) = (prepared.recorded.take(), prepared.locking.take());
    let fetcher = prepared.fetcher;
    let (material, asked, plan, aux) = (
        prepared.material,
        prepared.asked,
        prepared.plan,
        prepared.aux,
    );
    let from_source = builds_from_source(&plan, registry);

    // Every root is laid from nothing (Q-375): what the steps make is all
    // there is, and from the first step that installs packages on, it is
    // kept under the state of the archive too -- asked only when some step
    // does install (Q-079).
    let mut rootfs = Rootfs::new();
    let setting = prepared.reaching.take().filter(|_| recorded.is_none());
    let taken = ((recorded.as_ref(), locking.as_ref()), &plan);
    let around = (progress, at, beside);
    let (reach, mut supply) = supplied(taken, (registry, cache), (&fetcher, setting), around)?;
    // A record whose packages the recorded state's indexes do not name so
    // was changed after it was written: refused before any step runs.
    crate::recorded::indexed(recorded.as_ref(), &supply.catalogue)?;
    // What the resolver reads of the indexes: each package's one candidate.
    let universe = crate::resolve::Universe::of(&supply.catalogue);
    let root = root_names(universe)?;
    let weights = allowed(&plan, (&supply.catalogue, &root), progress, at.steps)?;
    // What the steps would install, held before the first of them runs --
    // what they did install is held again once they have.
    held_ahead(config, &plan, (&supply.catalogue, &universe))?;
    let unkeyed = cache;
    let cache = supply.upstream.keying(cache);
    let downloaded = crate::supply::downloads_from(&fetcher);
    let fetching = crate::download::Fetching::new(&cache, (&downloaded, &fetcher));
    let taken = (locking.as_ref(), &fetching);
    let (mut plan, pins) = pinned((&asked, registry), (plan, aux), taken, at, progress)?;
    grown(&mut plan, &weights);
    let admitted = crate::lock::admitted(locking.as_ref());
    let recipes = recipes_for((&plan, registry), (&cache, signing), &fetching)?;
    let supplies = run::Supplies {
        catalogue: &supply.catalogue,
        universe: &universe,
        fetch: &crate::recorded::Taken::new(recorded.as_ref(), &supply.origin, &fetcher),
        epoch: supply.upstream.epoch(),
        admitted: admitted.as_ref(),
        recipes: from_source.then_some(&recipes),
        downloads: Some(&fetching),
        usage: cache.usage(),
    };
    let first = run::first_to_run(&plan, registry, &cache, Some(&supplies));
    held_before_the_steps(&plan, first, (sandbox, beside), (at.sandbox, progress))?;
    // What the sandbox left beside it that it could not take away, said
    // with the build's warnings (decision 0042; roadmap M24.6: a leftover
    // never refuses a build, and never goes unsaid).
    let left = sandbox.left_behind();
    ahead((&plan, sandbox), &supplies, first)?;
    // The steps, and the container images beside them; where the machine
    // is one of several built at once, every action it will take said to
    // the run before the first, the image's after its steps (roadmap
    // M15.79).
    let started = std::time::Instant::now();
    let (mut report, containers) = stepped_beside(
        (&plan, registry, sources, first),
        &mut rootfs,
        (sandbox, &supplies),
        (&cache, unkeyed, accounting),
        (progress, at.steps, beside),
        packing,
    )?;
    // A package a mirror tampered with or lost, taken from the next place:
    // that mirror said and raced again, as one whose release file was.
    supply
        .passed_over
        .extend(reach.mirrors_among(fetcher.passed_over()));
    let mirror = reach.said(unkeyed, plan.installs(), &supply.passed_over);
    let tree = (&rootfs, report.built.as_slice());
    crate::recorded::held(recorded.as_ref(), tree, &supply.catalogue)?;
    crate::recorded::containers_held(recorded.as_ref(), containers.as_ref())?;
    let lock = crate::lock::held(
        locking.as_ref(),
        tree,
        &supply.catalogue,
        (&supply.upstream, &pins),
    )?;
    let (ids, lock) = accounts::of_the_tree(config, &rootfs, locking.as_ref(), lock);
    said_of_the_steps(&report, started.elapsed());
    // What this build could not keep before its steps ran goes with what its
    // steps could not keep: one list, said in one place.
    let unkept = std::mem::take(&mut supply.unkept);
    report.unstored.splice(0..0, unkept);

    let said = (supply.behind.take(), supply.unread.take(), left);
    let built = (&plan, &report, &rootfs);
    let reached = (&supply.upstream, supply.passed_over.as_slice(), &reach);
    let warnings: Vec<Warning> =
        warned((config, registry), reached, said, recorded.as_ref(), built)?
            .into_iter()
            .chain(left_running(sandbox))
            .collect();

    Ok(Assembled {
        report,
        upstream: supply.upstream,
        catalogue: supply.catalogue,
        warnings,
        plan,
        lock,
        rootfs,
        ids,
        material,
        fetched: fetcher.totals(),
        mirror,
        containers,
    })
}

/// Whether the build sandbox can be made here ([`Sandbox::ready`]).
type Ready<'r> = dyn Fn() -> Result<(), atomos_modulekit::sandbox::Refusal> + 'r;

/// The container images `asked` packed beside the machine's steps, in
/// their turn where the machine is one of several built at once `beside`
/// each other: taken from `cache` where another machine packed them.
///
/// # Errors
///
/// [`Error::Containers`] where they cannot be packed -- which stops the
/// run's other starts, as a failed step does -- and [`Error::Run`] with
/// [`run::Error::Stopped`] where the run stopped before their turn.
fn packed_beside(
    asked: &crate::containers::Asked<'_>,
    cache: &Cache,
    beside: Option<run::Beside<'_>>,
) -> Result<crate::containers::Packed, Error> {
    let lease = match beside.map(|beside| beside.seat.turn_beside(0)) {
        Some(crate::actions::Turn::Stopped) => {
            return Err(Error::Run(Box::new(run::Error::Stopped {
                position: 1,
                total: 1,
                summary: PACKING_CONTAINERS.to_owned(),
            })));
        }
        Some(crate::actions::Turn::Take(lease)) => Some(lease),
        Some(crate::actions::Turn::Landed { .. }) | None => None,
    };
    let packed = asked.packed(cache)?;
    ended(lease);
    Ok(packed)
}

/// The format the record names the container images' layout by among the
/// files a build wrote.
pub const CONTAINERS: &str = "containers";

/// What packing the container images is, in a person's words.
const PACKING_CONTAINERS: &str = "packing the container images";

/// The plan's steps from `first` run into `rootfs`, their progress the
/// stages from `steps` on, and the container images it packs beside them
/// on a thread of their own, from the store `unkeyed`: they need nothing
/// the steps make (roadmap M15.27). Where the machine is one of several
/// built at once `beside` each other, every action it will take is said to
/// the run before the first ([`said_beside`]).
fn stepped_beside(
    (plan, registry, sources, first): (&plan::Plan, &Registry, &Sources, usize),
    rootfs: &mut Rootfs,
    (sandbox, supplies): (&dyn Sandbox, &run::Supplies<'_>),
    (cache, unkeyed, accounting): (&Cache, &Cache, &crate::accounting::Accounting),
    (progress, steps, beside): (&dyn Progress, usize, Option<run::Beside<'_>>),
    packing: Option<&crate::containers::Asked<'_>>,
) -> Result<(run::Report, Option<crate::containers::Packed>), Error> {
    let serves = unkeyed.serves();
    said_beside(
        beside,
        (plan, registry),
        (cache, supplies),
        (first, packing, serves),
    );
    let progress = Shifted {
        first: steps,
        to: progress,
    };
    let packing = packing.map(|asked| move || packed_beside(asked, unkeyed, beside));
    let (stepped, containers) = alongside(packing, || {
        run::stepped(
            plan,
            registry,
            rootfs,
            sources,
            (sandbox, Some(supplies)),
            (cache, accounting),
            (&progress, beside),
        )
    });
    first_failure(stepped, containers.transpose())
}

/// What `steps` give, run here, and what `work` gives, where there is
/// any, run on a thread of its own beside them: its panic passed on once
/// the steps have ended.
fn alongside<S, W: Send>(
    work: Option<impl FnOnce() -> W + Send>,
    steps: impl FnOnce() -> S,
) -> (S, Option<W>) {
    std::thread::scope(|threads| {
        let working = work.map(|work| threads.spawn(work));
        let stepped = steps();
        let worked = working.map(std::thread::ScopedJoinHandle::join);
        (
            stepped,
            worked.map(|joined| joined.unwrap_or_else(|panic| std::panic::resume_unwind(panic))),
        )
    })
}

/// What the modules of `config` pack beside the steps, of the programs
/// and on the base `delivery` hands (roadmap M15.27).
fn asked_to_pack<'a>(
    (config, registry): (&Config, &Registry),
    delivery: &Delivery<'a>,
) -> Result<Option<crate::containers::Asked<'a>>, Error> {
    let images = registry.images(config);
    Ok(crate::containers::asked(
        images,
        delivery.programs,
        delivery.service_base,
    )?)
}

/// The layout of container images `packed`, as the record names it among
/// the build's outputs.
fn laid_out(packed: &crate::containers::Packed) -> manifest::Output {
    manifest::Output {
        format: CONTAINERS,
        bytes: packed.archive.bytes.len() as u64,
        sha256: packed.archive.digest.encoded().to_owned(),
    }
}

/// The steps' report and the container images, or the first failure that
/// is a machine's own: a step's before the images', and either before a
/// stop the run made for the other's failure.
fn first_failure(
    stepped: Result<run::Report, run::Error>,
    containers: Result<Option<crate::containers::Packed>, Error>,
) -> Result<(run::Report, Option<crate::containers::Packed>), Error> {
    match (stepped, containers) {
        (Ok(report), Ok(containers)) => Ok((report, containers)),
        (Err(error), _) if !matches!(error, run::Error::Stopped { .. }) => {
            Err(Error::Run(Box::new(error)))
        }
        (_, Err(error)) => Err(error),
        (Err(error), Ok(_)) => Err(Error::Run(Box::new(error))),
    }
}

/// What is held before the steps from `first` on run: their largest room
/// against this machine ([`held_by`]), and, where the plan has the stage
/// `asked`, that the `sandbox` can be made ([`sandbox_asked`]) -- as the
/// run's first machine to ask found, where the machine is one of several
/// built at once `beside` each other ([`crate::actions::Seat::ready`]).
///
/// # Errors
///
/// [`Error::Sandbox`] where either is refused.
fn held_before_the_steps(
    plan: &plan::Plan,
    first: usize,
    (sandbox, beside): (&dyn Sandbox, Option<run::Beside<'_>>),
    (asked, progress): (Option<usize>, &dyn Progress),
) -> Result<(), Error> {
    held_by(crate::sandbox::room::Machine::this(), plan, first)?;
    let ready = || match beside {
        Some(beside) => beside.seat.ready(|| sandbox.ready()),
        None => sandbox.ready(),
    };
    if let Some(stage) = asked {
        progress::stage(progress, stage, || sandbox_asked(plan, first, &ready))?;
    }
    Ok(())
}

/// Whether the sandbox can be made here, as `ready` says, asked once the
/// archive and the pins say which steps of `plan` the cache holds -- all
/// before `first` -- and before a package is fetched: a machine where it
/// cannot builds what the cache holds all the same (decision 0055), and is
/// refused at the first step it does not hold that installs packages.
///
/// # Errors
///
/// [`Error::Sandbox`] for that step.
fn sandbox_asked(plan: &plan::Plan, first: usize, ready: &Ready<'_>) -> Result<(), Error> {
    let Err(refusal) = ready() else {
        return Ok(());
    };
    let said = atomos_error::said(&refusal);
    uncached_installer(plan, first, refusal)?;
    event!(
        Info,
        &atomos_journal::message::build::STEPS_TAKEN_FROM_THE_CACHE,
        "every step that installs packages is taken from the cache, as the build sandbox \
         cannot be made here: {said}"
    );
    Ok(())
}

/// Whether every step of `plan` from `first` on -- the first the cache does
/// not hold, and every one after it, which run anew -- does without the
/// sandbox, which cannot be made here (`refusal`).
///
/// # Errors
///
/// [`Error::Sandbox`] for the first of them that installs packages.
fn uncached_installer(
    plan: &plan::Plan,
    first: usize,
    refusal: atomos_modulekit::sandbox::Refusal,
) -> Result<(), Error> {
    let Some((at, planned)) = plan
        .steps
        .iter()
        .enumerate()
        .skip(first)
        .find(|(_, planned)| planned.installs)
    else {
        return Ok(());
    };
    Err(Error::Sandbox {
        position: at + 1,
        total: plan.len(),
        module: planned.module,
        refusal,
    })
}

/// Ask for every package the steps of `plan` that will run install, ahead
/// of the first of them ([`crate::supply::ahead`]), into the pool the
/// sandbox keeps -- none for a sandbox that keeps no pool, or a plan whose
/// every step is kept: fetched at once while the steps before them run.
///
/// # Errors
///
/// [`Error::Unread`], as [`crate::supply::ahead`].
fn ahead(
    (plan, sandbox): (&plan::Plan, &dyn Sandbox),
    supplies: &run::Supplies<'_>,
    first: usize,
) -> Result<(), Error> {
    let Some(pool) = sandbox.kept_packages() else {
        return Ok(());
    };
    let wanted = crate::supply::ahead(
        plan,
        (supplies.catalogue, supplies.universe),
        first,
        supplies.admitted,
    )?;
    let directory = pool.join(crate::pool::DIRECTORY);
    let wanted: Vec<atomos_oci::fetch::Wanted> = wanted
        .into_iter()
        .flat_map(|(package, need)| crate::pool::wanted(&[package], &directory, need))
        .collect();
    event!(
        Debug,
        fields = &[
            (PACKAGES, wanted.len().to_string().as_str()),
            (POSITION, (first + 1).to_string().as_str()),
        ],
        PACKAGES_ASKED_AHEAD
    );
    supplies.fetch.ahead(wanted);
    Ok(())
}

/// `plan` with the files its steps download pinned, before a step is keyed
/// -- in the stage `at` gives it, and as it is where it wants none -- and
/// the pins, taken as `locking` says and fetched by `fetching`.
fn pinned(
    (asked, registry): (&plan::Answers, &Registry),
    (plan, aux): (plan::Plan, plan::Auxiliary),
    (locking, fetching): (
        Option<&crate::lock::Locking>,
        &crate::download::Fetching<'_>,
    ),
    at: &At,
    progress: &dyn Progress,
) -> Result<(plan::Plan, BTreeMap<String, Pin>), Error> {
    let Some(stage) = at.downloads else {
        return Ok((plan, BTreeMap::new()));
    };
    progress::stage(progress, stage, || {
        let now = std::time::SystemTime::now();
        let pinned =
            crate::download::pinned((asked, registry), (&plan, aux), locking, fetching, now);
        // Derived again, as many steps as it was given: a build of the
        // recipes alone runs the first few ([`recipes`]).
        pinned.map(|(mut pinned, pins)| {
            pinned.steps.truncate(plan.len());
            (pinned, pins)
        })
    })
}

/// Say how the steps went, by [`steps_said`]'s line.
fn said_of_the_steps(report: &crate::run::Report, took: std::time::Duration) {
    atomos_journal::event!(
        Info,
        &atomos_journal::message::build::STEPS_DONE,
        "{}",
        steps_said(report, took)
    );
}

/// How many steps ran and how many came from the cache, and how long they
/// took: the line the log says of them.
fn steps_said(report: &crate::run::Report, took: std::time::Duration) -> String {
    format!(
        "the steps: {} ran, {} from the cache, in {took:.1?}",
        report.ran.len(),
        report.reused.len(),
    )
}

#[cfg(test)]
mod tests;
