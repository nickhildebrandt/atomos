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

pub mod consent;
pub(crate) mod laid;
pub mod udisks;

mod reach;

use std::collections::{BTreeMap, BTreeSet};

use atomos_config::expectations;
use atomos_config::schema::{Config, Target};
use atomos_config::warnings::{self, Said, Warning};
use atomos_image::squashfs::{self, Zstd};
use atomos_modulekit::download::Pin;
use atomos_modulekit::module::ModuleId;
use atomos_modulekit::registry::Registry;
use atomos_modulekit::rootfs::{self, Rootfs};
use atomos_modulekit::sandbox::Sandbox;
use atomos_modulekit::sources::Sources;

use crate::manifest::{self, Manifest};
use crate::material::{self, Material};
use crate::progress::{self, At, Progress, Shifted, Stages};
use crate::store::Cache;
use crate::upstream::Asked;
use crate::{audit, bootstrap, deliver, plan, run, tooling};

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
    pub catalogue: crate::index::Catalogue,
    /// What a person has to be told about how this build came about (§6a).
    pub warnings: Vec<Warning>,
    /// What the steps were, for the record (§13).
    pub plan: plan::Plan,
    /// The project's lock list as this build leaves it, for a build that
    /// keeps it: with what the image installs ([`crate::lock::held`]).
    pub lock: Option<crate::lock::Lock>,
    /// The system itself.
    pub rootfs: Rootfs,
    /// The cryptographic material this build produced, which the caller has to
    /// hand to the operator: the image is only half of what a build delivers
    /// (§13).
    pub material: Material,
    /// What this build fetched, for its summary.
    pub fetched: atomos_oci::fetch::Totals,
    /// Where it reached Debian's archives, and how that was chosen, for its
    /// summary: none where it asked nothing of them.
    pub mirror: Option<String>,
    /// Every recipe a step that ran asked for, in order
    /// ([`crate::facility::Recipes::asked`]).
    pub recipes: Vec<crate::facility::Asked>,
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
    pub system: System,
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

    /// A step failed.
    #[error(transparent)]
    Run(#[from] Box<run::Error>),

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

    /// The archive's indexes could not be read, and a step installs
    /// packages, which come only from what a verified index names.
    #[error(
        "the archive's package indexes could not be read ({0}), and a step installs packages: \
         the programs reach no network, and are given only what an index this build verified \
         names (§15.5). Build again once the archive can be reached"
    )]
    IndexesUnread(String),

    /// The tree could not be packed.
    #[error("packing the image")]
    Pack(#[from] squashfs::Error),

    /// The packed tree could not be made bootable.
    #[error("making it bootable")]
    Deliver(#[from] deliver::Error),

    /// The networks file a test of the image reads is no table of its
    /// form: a field of a network is empty.
    #[error("writing the networks a test of the image reads")]
    Networks(#[source] atomos_tsv::Unwritable),

    /// The packed tree could not be held by a hash tree.
    #[error("holding the system image to a hash tree")]
    Verity(#[from] atomos_image::verity::Error),

    /// The system image does not fit its slot (decision 0061).
    #[error("placing the system image in its slot")]
    Slot(#[source] atomos_image::disk::Error),

    /// The cryptographic material could not be produced.
    #[error(transparent)]
    Material(#[from] material::Error),

    /// The image could not be signed for Secure Boot.
    #[error("signing it for Secure Boot")]
    Signing(#[from] crate::secure_boot::Error),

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

    /// The image is to hold packages only the project's consent for
    /// everything proprietary takes, and its project takes nothing
    /// proprietary (Q-521).
    #[error(transparent)]
    Proprietary(#[from] consent::Refusal),

    /// The image is to hold udisks, which its configuration does not
    /// install (decision 0203).
    #[error(transparent)]
    Udisks(#[from] udisks::Refusal),

    /// The package tooling could not be taken out (Q-402).
    #[error(transparent)]
    Tooling(#[from] tooling::Refusal),

    /// The image's caches could not be made over the finished tree
    /// (CONTRIBUTING §15.18, roadmap M15.102).
    #[error(transparent)]
    Caches(#[from] crate::image_caches::Error),

    /// The UKI could not be written.
    #[error(transparent)]
    Output(#[from] crate::outputs::Error),

    /// The vault could not be put into the image.
    #[error("putting the vault into the image: {0}")]
    Vault(Box<rootfs::Error>),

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

    /// No version for the image: none was asked for, and nothing the build
    /// takes in has a moment -- no archive was asked -- so the image would
    /// say no version, which no machine takes (decision 0078).
    #[error(
        "the image has no version: none was asked for, and nothing this build takes in has a \
         moment of its own -- no archive's release file was read -- to be the version"
    )]
    Unversioned,

    /// The image's `os-release` could not be stated in.
    #[error("stating the version in the image's os-release")]
    Stated(#[source] Box<rootfs::Error>),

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
    /// The version asked for, written as one is, `20261209T0130Z`
    /// ([`crate::moment::of_version`]): the moment of the build's inputs
    /// where none is (Q-325, amended 2026-12-23) -- two builds of one input
    /// would be one version, which a test of an update cannot have.
    pub version: Option<&'a str>,
    /// Whoever is watching the build happen ([`crate::progress`]).
    pub progress: &'a dyn Progress,
    /// The Secure Boot db key the UKI, its boot loader and every kernel
    /// module the build makes are signed with (Q-137): every project has its
    /// keys, and nothing is built unsigned (Q-405).
    pub signer: &'a crate::secure_boot::Signer,
    /// The machine's PCR policy key, which the UKI's signed policy is signed
    /// with (decision 0065): what the machine seals its secrets to.
    pub policy: &'a crate::pcr_policy::PolicyKey,
    /// What ends the build when its own process is stuck past a stage's limit
    /// (decision 0051): the command line says why and exits. None leaves it
    /// to run on, said in the log.
    pub ends: Option<&'a crate::watchdog::Ends<'a>>,
    /// What measures each step's cost for the record
    /// ([`crate::accounting`]): the one the sandbox moves each step's
    /// programs into its group by.
    pub accounting: &'a crate::accounting::Accounting,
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
            .field("builder", &self.builder)
            .field("signer", self.signer)
            .field("policy", self.policy)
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
    pub(crate) plan: plan::Plan,
    /// What the plan was derived from besides the configuration: the plan is
    /// derived again from it once the downloads are pinned
    /// ([`crate::download::pinned`]).
    pub(crate) aux: plan::Auxiliary,
    /// The record whose inputs a build from one takes (Q-328).
    pub(crate) recorded: Option<crate::recorded::Recorded>,
    /// The project's lock list, and how the build takes it.
    pub(crate) locking: Option<crate::lock::Locking>,
    /// The build's own fetcher of the invocation's fetch scheduler, which
    /// its builds share: one of a scheduler of the build's own where none is
    /// given.
    pub(crate) fetcher: Option<atomos_oci::fetch::Fetcher>,
    /// What the build machine says of where it reaches Debian's archives
    /// (decision 0357): none, for a build that races nothing and takes them
    /// from Debian's network -- a test's.
    pub(crate) reaching: Option<crate::mirror::race::Setting>,
    /// The programs of atomos's own the configuration's modules run
    /// ([`Registry::runs`]), by name: what the stage that lays them names.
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

    /// The same build, fetching by `fetcher`: its own, of the one fetch
    /// scheduler of the invocation, which every build of it shares, so that
    /// a file two of them want is fetched once and a host's connections are
    /// counted once ([`atomos_oci::fetch`]). What it asked for ahead and
    /// still wants when it ends is let go then.
    #[must_use]
    pub fn fetching(self, fetcher: atomos_oci::fetch::Fetcher) -> Self {
        Self {
            fetcher: Some(fetcher),
            ..self
        }
    }

    /// Every stage a build of this goes through, in order: what [`build`]
    /// says to its [`Progress`] as it goes.
    #[must_use]
    pub fn stages(&self, config: &Config) -> Stages {
        Stages::of(
            &self.plan,
            (&self.programs, config.vault_opened_at_boot().is_some()),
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
/// should not cost a pull.
///
/// # Errors
///
/// [`Error`]: the plan could not be derived.
pub fn prepare(
    config: &Config,
    registry: &Registry,
    sources: &Sources,
    material: Material,
) -> Result<Prepared, Error> {
    let started = std::time::Instant::now();
    let generated = material.generated();
    // What the steps read is gathered before the plan, because a plan cannot
    // be keyed without knowing what went into it.
    let aux = plan::gather(config, registry, sources, &generated)?;
    let plan = plan::derive(config, registry, &aux)?;
    tracing::debug!("the plan worked out in {:.0?}", started.elapsed());
    Ok(Prepared {
        material,
        plan,
        aux,
        recorded: None,
        locking: None,
        fetcher: None,
        reaching: None,
        programs: registry
            .runs(config)
            .iter()
            .map(|run| run.program.name)
            .collect(),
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
    (config, registry, sources): (&Config, &Registry, &Sources),
    sandbox: &dyn Sandbox,
    cache: &Cache,
    prepared: Prepared,
    delivery: Delivery<'_>,
    outputs: &mut dyn crate::outputs::Outputs,
) -> Result<Built, Error> {
    let stages = prepared.stages(config);
    let (built, overran) = crate::watchdog::within(
        stages.bounds(),
        (delivery.progress, sandbox),
        delivery.ends,
        |watching| {
            let delivery = Delivery {
                progress: watching,
                ..delivery
            };
            held(
                (config, registry, sources),
                (sandbox, cache),
                (prepared, stages.at()),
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
/// [`Error::Unversioned`] where neither is there.
fn versioned(asked: Option<&str>, upstream: &Asked) -> Result<String, Error> {
    if let Some(version) = asked {
        return Ok(version.to_owned());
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

/// The version -- the moment of the build's inputs `upstream`, or the one
/// `asked` -- and the digest of what the image declares of whom its machine
/// trusts and how it brakes, stated in the root's `os-release`, and so in
/// its UKI's signed `.osrel`, before anything reads it (Q-325 and decision
/// 0078, amended 2026-12-23).
///
/// # Errors
///
/// [`Error::Unversioned`], or what the root refused.
fn stamped(
    config: &Config,
    (asked, upstream): (Option<&str>, &Asked),
    rootfs: &mut Rootfs,
) -> Result<String, Error> {
    let version = versioned(asked, upstream)?;
    let declaration = config
        .published
        .as_ref()
        .map(|published| published.declaration().release_line());
    deliver::stated(rootfs, &version, declaration.as_deref())
        .map_err(|error| Error::Stated(Box::new(error)))?;
    Ok(version)
}

/// The build's moment, for its record, and with the `version` the boot
/// loader that starts the system from its slot, signed as the UKI is
/// (decision 0061).
fn booting(
    delivery: &Delivery<'_>,
    ingredients: &deliver::Ingredients,
    version: String,
) -> Result<(std::time::SystemTime, (String, Vec<u8>)), Error> {
    let moment = std::time::SystemTime::now();
    let loader = signed(delivery, ingredients.loader().to_vec())?;
    Ok((moment, (version, loader)))
}

/// `bytes` signed with the build's db key (Q-137).
fn signed(delivery: &Delivery<'_>, bytes: Vec<u8>) -> Result<Vec<u8>, Error> {
    // The signing's phase on a command's timeline (roadmap M15.49).
    let _signing = tracing::info_span!("sign").entered();
    delivery.signer.sign(bytes).map_err(Error::from)
}

fn held(
    (config, registry, sources): (&Config, &Registry, &Sources),
    (sandbox, cache): (&dyn Sandbox, &Cache),
    (prepared, at): (Prepared, &At),
    delivery: &Delivery<'_>,
    outputs: &mut dyn crate::outputs::Outputs,
) -> Result<Built, Error> {
    let watching = delivery.progress;
    let mut assembled = assembled(
        (config, registry, sources),
        (sandbox, delivery.signer),
        (cache, delivery.accounting),
        prepared,
        at,
        watching,
    )?;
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
    let packing = std::time::Instant::now();
    let (ingredients, release, packages, laid) = progress::stage(watching, at.inventory, || {
        inventory(config, &assembled, &kernel, delivery)
    })?;
    let tooling = made_to_ship(sandbox, &mut assembled, &packages, (watching, at))?;
    // Whether the indexes were read, not whether the archive answered: an
    // archive that answered and indexes that could not be fetched are already
    // a warning of their own, and every package would otherwise be said to
    // be missing from indexes nobody has.
    let told = about_the_tree(&packages, seconds_now(), !assembled.catalogue.is_empty());
    let moved = about_the_accounts(config, &assembled.rootfs);
    assembled.warnings.extend(told.into_iter().chain(moved));
    // Every finding is raised by now: each answered with the
    // configuration's acknowledgement, and each acknowledgement nothing
    // answered said -- and the build stops, before anything is packed or
    // written, at a held one nobody acknowledged or a refused one (decision
    // 0154): what only the tree shows, an account's id the image held, or
    // an acknowledgement that answers nothing.
    let said = atomos_config::warnings::said(
        config,
        std::mem::take(&mut assembled.warnings),
        Some(atomos_catalogue::Known::Tree),
    );
    atomos_config::warnings::held(delivery.file, config, &said)
        .map_err(|error| Error::Held(Box::new(error)))?;
    let entries = assembled.rootfs.len();
    // What the workload's units declare of tasks, read before the tree is
    // packed: held to the workload's bound once the image, whose size the
    // least memory counts, is made.
    let tasking = crate::units::workload_tasking(&assembled.rootfs);
    // A unit whose own ceiling of tasks is below what its start holds fails
    // at every start, whatever the memory: refused before the tree is packed.
    starts_within_their_tasks(config, delivery.file, &assembled.rootfs)?;

    let (moment, booting) = booting(delivery, &ingredients, version)?;
    let (root, system) = progress::stage(watching, at.pack, || {
        packed(config, &mut assembled, cache, booting)
    })?;
    let bootable = progress::stage(watching, at.boot, || {
        let bootable = bootable(config, (ingredients, &kernel), delivery, &system)?;
        // Signed last, whole: the signature covers every byte the firmware
        // loads -- the command line with the system's root hash on it
        // (Q-137, decision 0061).
        signed(delivery, bootable)
    })?;
    tracing::info!(
        "packed: {entries} paths into a root filesystem of {} bytes and an image of {} bytes, in \
         {:.1?}",
        root,
        bootable.len(),
        packing.elapsed()
    );
    within_the_workload_s_tasks(config, delivery.file, &tasking, &bootable)?;

    // The UKI, of every target: a virtual machine's disk is the
    // installer's (decision 0141).
    let written = std::time::Instant::now();
    let mut files = vec![crate::outputs::write(
        &bootable,
        outputs,
        &Shifted {
            first: at.outputs,
            to: watching,
        },
    )?];
    tracing::info!(
        "wrote {} in {:.1?}",
        what_was_written(&files),
        written.elapsed()
    );
    // The system for a slot is recorded beside them; the caller writes it.
    files.extend(system.recorded());

    let manifest = the_record(
        (config, moment, &system.version),
        &assembled,
        &said,
        delivery,
        (&bootable, &system.verity.verity),
        files.clone(),
        &release,
        (packages, tooling, laid),
    );

    Ok(Built {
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

/// The files a build wrote, for the log: each format and its size.
fn what_was_written(files: &[manifest::Output]) -> String {
    files
        .iter()
        .map(|file| format!("{} of {} bytes", file.format, file.bytes))
        .collect::<Vec<_>>()
        .join(", ")
}

/// The system a build made, for its slot (decision 0061): the packed root
/// filesystem, padded to whole verity blocks, its verity partition, the
/// version it is, and the boot loader that starts it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct System {
    /// The system image.
    pub image: Vec<u8>,
    /// Its verity partition, and what it holds the image to.
    pub verity: atomos_image::verity::Written,
    /// The version: the moment of the build's inputs, to the minute
    /// (Q-325, amended 2026-12-23), as its `os-release` and its UKI's
    /// `.osrel` say it.
    pub version: String,
    /// systemd-boot, signed where the UKI is.
    pub loader: Vec<u8>,
}

impl System {
    /// The system image, its verity partition and its boot loader as the
    /// record names them, files the caller writes beside the image (decision
    /// 0061): the first two by their partition's type.
    fn recorded(&self) -> [manifest::Output; 3] {
        [
            ("root", self.image.as_slice()),
            ("root-verity", self.verity.partition.as_slice()),
            ("loader", self.loader.as_slice()),
        ]
        .map(|(format, bytes)| manifest::Output {
            format,
            bytes: bytes.len() as u64,
            sha256: manifest::digest(bytes),
        })
    }

    /// The system as a disk's slot A carries it.
    #[must_use]
    pub fn in_its_slot(&self) -> atomos_image::disk::System<'_> {
        atomos_image::disk::System {
            image: &self.image,
            verity: &self.verity.partition,
            held: self.verity.verity,
            version: &self.version,
            loader: &self.loader,
        }
    }
}

/// The root filesystem packed into the system image and held to its verity
/// partition, refused if it is larger than its slot (decision 0061); with
/// the size of the packed root.
///
/// The tree is let go once it is packed: the root filesystem, uncompressed,
/// is in the packed image by then, and held until the build returns it would
/// sit beside the image for no reason.
fn packed(
    config: &Config,
    assembled: &mut Assembled,
    cache: &Cache,
    booting: (String, Vec<u8>),
) -> Result<(u64, System), Error> {
    // Dated as the build stamped every program it ran (Q-277).
    let dated = atomos_config::debian::image_date(assembled.upstream.epoch());
    let tree = bootstrap::tree(&assembled.rootfs, dated)?;
    // Every block found in the cache rather than compressed again when the
    // tree is the one packed last time — most of a warm build (Q-028).
    let zstd = Zstd::default();
    let compressor = cache.remembering(&zstd, zstd.to_string());
    let mut packing = std::io::Cursor::new(Vec::new());
    squashfs::write(&tree, &mut packing, &compressor)?;
    let image = packing.into_inner();
    let root = image.len() as u64;
    if let Err(error) = compressor.finish() {
        assembled.report.unstored.push(crate::store::Unstored {
            summary: "the packed image".to_owned(),
            why: error.to_string(),
        });
    }
    drop(tree);
    drop(std::mem::take(&mut assembled.rootfs));
    Ok((root, slotted(config, image, booting)?))
}

/// The file a machine starts from, unsigned: its kernel, its initramfs and
/// its command line, naming the system in its slot (decision 0061).
fn bootable(
    config: &Config,
    (ingredients, kernel): (deliver::Ingredients, &deliver::Kernel),
    delivery: &Delivery<'_>,
    system: &System,
) -> Result<Vec<u8>, Error> {
    let derived = expectations::derive(config);
    let claims = expectations::wire::write(&derived);
    let breakers = expectations::wire::breakers(&derived);
    let networks = expectations::wire::networks(config).map_err(Error::Networks)?;
    let world = expectations::wire::world(config);
    let named = system.verity.verity.cmdline();
    deliver::bootable(
        ingredients,
        kernel,
        delivery.init,
        deliver::Booted {
            virtual_machine: config.target.value == Target::Vm,
            screen: config.desktop.is_some(),
            cluster: config.cluster.is_some(),
            verity: &named,
        },
        deliver::Testable {
            claims: &claims,
            networks: &networks,
            world: &world,
            breakers: &breakers,
        },
        delivery.policy,
    )
    .map_err(Error::from)
}

/// The packed `image` padded to whole verity blocks, held to its verity
/// partition, and held to its slot: one larger than a slot is refused here,
/// before the UKI is made, naming both sizes. The salt is the configuration's,
/// derived, never drawn, and the superblock's UUID the root hash's
/// ([`atomos_image::verity::write`]): the same build is the same partition
/// (§13), and atomos Setup makes it again byte for byte.
fn slotted(
    config: &Config,
    mut image: Vec<u8>,
    (version, loader): (String, Vec<u8>),
) -> Result<System, Error> {
    use atomos_image::verity;
    image.resize(image.len().next_multiple_of(verity::BLOCK), 0);
    let salt =
        atomos_installer::layout::Named(vec![config.name.value.to_string()]).digest("verity salt");
    let verity = verity::write(&image, salt)?;
    atomos_image::disk::holds(image.len() as u64, verity.partition.len() as u64)
        .map_err(Error::Slot)?;
    Ok(System {
        image,
        verity,
        version,
        loader,
    })
}

/// The record of a build (§13): what it was built from, every step and whether
/// it ran, every package, and the image it wrote -- begun as every record is
/// ([`Manifest::of`]), its UKI `uki` holding its system to `verity`.
#[expect(
    clippy::too_many_arguments,
    reason = "every part of the record, and what it was made from"
)]
fn the_record(
    (config, moment, version): (&Config, std::time::SystemTime, &str),
    assembled: &Assembled,
    said: &[Said],
    delivery: &Delivery<'_>,
    uki: (&[u8], &atomos_image::verity::Verity),
    outputs: Vec<manifest::Output>,
    release: &str,
    (packages, tooling, laid): (
        Vec<manifest::Package>,
        manifest::Tooling,
        Vec<manifest::Laid>,
    ),
) -> Manifest {
    Manifest {
        commit: delivery.builder.commit.clone(),
        toolchain: delivery.builder.toolchain.clone(),
        release: release.to_owned(),
        archive: manifest::Archive::of(&assembled.upstream),
        variables: delivery.variables.to_vec(),
        steps: assembled
            .plan
            .steps
            .iter()
            .zip(
                assembled
                    .report
                    .outcomes
                    .iter()
                    .zip(&assembled.report.costs),
            )
            .map(|(planned, (outcome, cost))| manifest::Step {
                module: planned.module.word(),
                summary: planned.step.summary.clone(),
                key: planned.key.to_string(),
                outcome: outcome.clone(),
                cost: *cost,
            })
            .collect(),
        packages,
        tooling,
        laid,
        warnings: recorded_warnings(said),
        ..Manifest::of(config, (moment, version), uki, outputs)
    }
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
        .map(|said| manifest::Warning {
            id: said.warning.id(),
            text: said.warning.text.clone(),
            subject: said.warning.subject.clone(),
            acknowledged: said.because.clone(),
        })
        .collect()
}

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
                "{} installed package(s) are not in the archive's current indexes and are \
                 recorded without a checksum: {}",
                unnamed.len(),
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

/// What else is needed of the tree before it is packed: what the UKI is
/// made of -- the early microcode where the machine takes it -- the Debian
/// release, every package installed, held to the project's consent, and
/// what atomos laid itself ([`laid`]).
fn inventory(
    config: &Config,
    assembled: &Assembled,
    kernel: &deliver::Kernel,
    delivery: &Delivery<'_>,
) -> Result<Inventory, Error> {
    let ingredients = deliver::ingredients(
        &assembled.rootfs,
        kernel,
        delivery.init,
        atomos_config::proprietary::parts(config).microcode_and_firmware,
    )?;
    let (rootfs, catalogue) = (&assembled.rootfs, &assembled.catalogue);
    let release = debian(rootfs)?;
    let packages = manifest::installed(rootfs, catalogue, &assembled.report.built)?;
    consent::held(config, catalogue, &packages)?;
    udisks::held(config, catalogue, &packages)?;
    let laid = laid::laid(
        rootfs,
        delivery.init,
        (delivery.desktop, delivery.manual),
        delivery.crates,
    );
    Ok((ingredients, release, packages, laid))
}

/// What [`inventory`] finds: the UKI's ingredients, the Debian release,
/// every package installed and what atomos laid itself.
type Inventory = (
    deliver::Ingredients,
    String,
    Vec<manifest::Package>,
    Vec<manifest::Laid>,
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
    tracing::info!(
        "took the package tooling out: {} paths of {} package(s) -- {}",
        taken.paths,
        taken.packages.len(),
        taken.packages.join(", ")
    );
    Ok(manifest::Tooling {
        removed: taken.packages,
        kept: taken.kept,
    })
}

/// The tree made ready to ship, once the inventory has read it: the
/// package tooling taken out ([`without_tooling`]) and the caches the
/// image's programs read made from what is left ([`caches_built`]).
fn made_to_ship(
    sandbox: &dyn Sandbox,
    assembled: &mut Assembled,
    packages: &[manifest::Package],
    (watching, at): (&dyn Progress, &progress::At),
) -> Result<manifest::Tooling, Error> {
    // The inventory was the last reader of dpkg's database: the package
    // tooling goes, and the list of what the image carries is written in its
    // place (Q-402).
    let tooling = without_tooling(assembled, packages, watching, at)?;
    // Every file is in, and the tooling out: the caches the image's
    // programs read are made from what is left.
    let epoch = assembled.upstream.epoch();
    caches_built(sandbox, (&mut assembled.rootfs, epoch), at.caches, watching)?;
    Ok(tooling)
}

/// The image's caches made over the finished tree, once the package
/// tooling is out ([`crate::image_caches`]): the image's own cache builders
/// in `sandbox`, the journal's catalogue, the stamps. The record does not
/// name them among what atomos laid: they are made from the image's own
/// packages, so two images of one project hold two of each, where that list
/// holds one build of every thing (decision 0318). A plan that installs
/// nothing has no package's cache, and no unit the stamps would stop: no
/// phase.
fn caches_built(
    sandbox: &dyn Sandbox,
    (rootfs, epoch): (&mut Rootfs, Option<u64>),
    stage: Option<usize>,
    watching: &dyn Progress,
) -> Result<(), Error> {
    let Some(stage) = stage else {
        return Ok(());
    };
    let made = progress::stage(watching, stage, || {
        crate::image_caches::built(rootfs, sandbox, epoch).map_err(Error::from)
    })?;
    let ran: Vec<&str> = made.ran.iter().map(|cache| cache.program()).collect();
    tracing::info!(
        "built the image's caches: ran {} of the image's cache builders{}{}; wrote {}",
        ran.len(),
        if ran.is_empty() { "" } else { ": " },
        ran.join(", "),
        made.written.join(", ")
    );
    Ok(())
}

/// The declared accounts that do not have the id their names and the others'
/// lead to, because an account the image already had -- the root's, or one a
/// package made -- held it (Q-125), on a machine whose pool keeps files that
/// outlive the image (decision 0154): one for each account, at its line
/// where it is declared. Said from the finished tree, so that it is said by
/// every build and not only by the one whose step ran.
fn about_the_accounts(config: &Config, rootfs: &Rootfs) -> Vec<Warning> {
    if config.pools.is_empty() {
        return Vec::new();
    }
    let passwd = rootfs
        .read("/etc/passwd")
        .map_or_default(String::from_utf8_lossy);
    let ids: Vec<(&str, u32)> = atomos_accounts::passwd::entries(&passwd)
        .map(|entry| (entry.name, entry.uid))
        .collect();
    let planned = atomos_config::accounts::planned(&config.users);
    let mut told = Vec::new();
    for user in &config.users {
        let name = &user.name.value;
        // What its name leads to among the declared, and what the tree gave
        // it: nothing to say of an account the tree has not made yet.
        let Some((wanted, has)) = planned.get(name).zip(
            ids.iter()
                .find(|(account, _)| account == name)
                .map(|(_, id)| *id),
        ) else {
            continue;
        };
        if has == *wanted {
            continue;
        }
        let holder = ids
            .iter()
            .find(|(account, id)| *id == *wanted && account != name)
            .map_or("another account", |(account, _)| account);
        let warning = Warning::held(
            &warnings::ACCOUNT_ID_HELD_BY_THE_IMAGE,
            format!("id: {has}; its own: {wanted}; held by: {holder}"),
            format!(
                "the account {name:?} has id {has} rather than {wanted}, the one its name leads \
                 to: {holder:?}, which the image already had, holds {wanted}. It keeps {has} \
                 only while that is so -- files it owns on a pool would belong to another number \
                 if it changes"
            ),
        )
        .of(name.clone())
        .at("users.name", atomos_config::schema::at(&user.name));
        told.push(warning);
    }
    told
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
    let Some(finding) = atomos_config::requirements::tasks_beyond_the_bound(tasking, least, kept)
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
/// the programs of atomos's own its modules run ([`programs_laid`]), the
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
    crate::desktop::consoles_written(config, rootfs, delivery.init)?;
    match (delivery.vault, at.vault) {
        (Some(vaulted), Some(stage)) => progress::stage(delivery.progress, stage, || {
            fit_the_vault(config, rootfs, vaulted)
        }),
        (None, None) => Ok(()),
        (_, stage) => Err(Error::Vaulting(stage.is_some())),
    }
}

/// Every program of atomos's own the configuration's modules run
/// ([`Registry::runs`]) written where the table of programs places it, with
/// the mode its module gives it, and linked against the image's own
/// libraries (decision 0039) -- or the build stops here rather than the
/// machine at its first start. A program a module runs and the build was
/// not handed, or one handed that no module runs, is the caller's mistake,
/// said.
fn programs_laid(
    config: &Config,
    registry: &Registry,
    rootfs: &mut Rootfs,
    handed: &deliver::Programs,
) -> Result<(), Error> {
    let runs = registry.runs(config);
    if let Some(name) = handed
        .keys()
        .find(|name| !runs.iter().any(|run| run.program.name == name.as_str()))
    {
        return Err(Error::Program(name.clone(), false));
    }
    for run in runs {
        let name = run.program.name;
        let program = handed
            .get(name)
            .ok_or_else(|| Error::Program(name.to_owned(), true))?;
        deliver::loadable(rootfs, run.program.path, program, name)?;
        rootfs
            .write(run.program.path, program, run.mode)
            .map_err(|error| Error::ProgramLaid(name, Box::new(error)))?;
    }
    Ok(())
}

/// The tree that will ship audited (`audit::fit_to_ship`); what it holds
/// held to what its composition derives: its accounts and groups, by the
/// modules that ran (roadmap M15.108); and the journal's rule held beside
/// it: what it says of a service of a package the person alone added,
/// which it tells rather than refuses (CONTRIBUTING section 12d).
fn audited(config: &Config, assembled: &Assembled) -> Result<Vec<Warning>, Error> {
    audit::fit_to_ship(&assembled.rootfs)?;
    let modules: BTreeSet<&str> = assembled
        .plan
        .steps
        .iter()
        .map(|step| step.module.word())
        .collect();
    crate::derived::accounts(config, &modules, &assembled.rootfs)?;
    let asked = audit::Asked::of(config, &assembled.plan);
    audit::every_service_logs_to_the_journal(&assembled.rootfs, &asked).map_err(Error::from)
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
/// signing with `signer`, the db key.
///
/// Everything [`build`] does except making something of the result.
///
/// # Errors
///
/// [`Error`], naming which piece failed and what it said.
pub fn assemble(
    (config, registry, sources): (&Config, &Registry, &Sources),
    (sandbox, signer): (&dyn Sandbox, &crate::secure_boot::Signer),
    cache: &Cache,
    given: &material::Given,
    progress: &dyn Progress,
) -> Result<Assembled, Error> {
    let material = Material::produced(&Material::wanted(config), given)?;
    let prepared = prepare(config, registry, sources, material)?;
    let stages = prepared.stages(config);
    let accounting = crate::accounting::Accounting::of_the_clock_alone(UNRECORDED);
    let (assembled, overran) =
        crate::watchdog::within(stages.bounds(), (progress, sandbox), None, |watching| {
            assembled(
                (config, registry, sources),
                (sandbox, signer),
                (cache, &accounting),
                prepared,
                stages.at(),
                watching,
            )
        });
    overran.map_or(assembled, |overran| Err(Error::Overran(Box::new(overran))))
}

/// Why [`assemble`] and [`recipes`] measure nothing of their steps but
/// their time on the clock: they write no record to keep it in.
const UNRECORDED: &str = "the steps were run for no record of a build";

/// Run the steps of `prepared`'s plan the first through the last that builds
/// from source in the facility (decision 0056), and say what each recipe
/// they asked for was: in the cache, or built and kept there -- so that a
/// build machine's cache holds them before the builds that need them start.
/// Nothing is made of the result: no image, no record. A plan with no such
/// step runs nothing.
///
/// # Errors
///
/// [`Error`], naming which piece failed and what it said.
pub fn recipes(
    (config, registry, sources): (&Config, &Registry, &Sources),
    (sandbox, signer): (&dyn Sandbox, &crate::secure_boot::Signer),
    cache: &Cache,
    mut prepared: Prepared,
    progress: &dyn Progress,
) -> Result<Prebuilt, Error> {
    let from_source = |planned: &plan::Planned| {
        registry
            .get(planned.module)
            .is_some_and(atomos_modulekit::module::Module::builds_from_source)
    };
    let Some(last) = prepared.plan.steps.iter().rposition(from_source) else {
        return Ok(Prebuilt::default());
    };
    prepared.plan.steps.truncate(last + 1);
    let stages = prepared.stages(config);
    let accounting = crate::accounting::Accounting::of_the_clock_alone(UNRECORDED);
    let (assembled, overran) =
        crate::watchdog::within(stages.bounds(), (progress, sandbox), None, |watching| {
            assembled(
                (config, registry, sources),
                (sandbox, signer),
                (cache, &accounting),
                prepared,
                stages.at(),
                watching,
            )
        });
    let assembled = overran.map_or(assembled, |overran| Err(Error::Overran(Box::new(overran))))?;
    let kept = (assembled.plan.steps.iter())
        .zip(&assembled.report.outcomes)
        .filter(|(planned, outcome)| outcome.from_the_cache() && from_source(planned))
        .map(|(planned, _)| (planned.module, planned.step.summary.clone()))
        .collect();
    Ok(Prebuilt {
        steps: last + 1,
        asked: assembled.recipes,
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
fn allowed(
    plan: &plan::Plan,
    (catalogue, root): (&crate::index::Catalogue, &[String]),
    progress: &dyn Progress,
    first: usize,
) -> Vec<crate::index::Weight> {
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
        let weight = catalogue.weight(installs, crate::resolve::ARCHITECTURE, &mut counted);
        if weight.packages > 0 {
            let more = crate::watchdog::allowance(weight);
            tracing::debug!(
                "step {}: {} package(s), {} bytes fetched and {} KiB unpacked at most, may take \
                 {more:.0?} besides its {}",
                index + 1,
                weight.packages,
                weight.fetched,
                weight.installed,
                planned.step.limit
            );
            progress.allows(first + index, more);
        }
        weights.push(weight);
    }
    weights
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

/// Whether a step of the plan builds from source in the facility: one that
/// signs a kernel module it built (decision 0054), or compiles a program of
/// atomos's own (decision 0086).
fn builds_from_source(plan: &plan::Plan, registry: &Registry) -> bool {
    plan.steps.iter().any(|planned| {
        registry
            .get(planned.module)
            .is_some_and(atomos_modulekit::module::Module::builds_from_source)
    })
}

/// The packages every image's root is laid from ([`Variant::Required`]), by
/// name, as `universe` resolves them: none where it does not resolve them.
///
/// [`Variant::Required`]: atomos_modulekit::packages::Variant::Required
fn root_names(universe: &crate::resolve::Universe<'_>) -> Vec<String> {
    crate::resolve::root(universe, atomos_modulekit::packages::Variant::Required).map_or_else(
        |_| Vec::new(),
        |root| root.all().map(|chosen| chosen.name.clone()).collect(),
    )
}

/// What the steps of `plan` would install, as the resolver chooses it --
/// asked once, step after step -- held before the first of them runs: to
/// the project's consent for everything proprietary, and udisks to its
/// declaration (decision 0203).
///
/// # Errors
///
/// [`Error::Proprietary`] and [`Error::Udisks`], as each refuses.
fn held_ahead(
    config: &Config,
    plan: &plan::Plan,
    (catalogue, universe): (&crate::index::Catalogue, &crate::resolve::Universe<'_>),
) -> Result<(), Error> {
    let planned = crate::supply::planned(plan, (catalogue, universe));
    consent::ahead(config, plan, (catalogue, &planned))?;
    udisks::ahead(config, plan, (catalogue, &planned))?;
    Ok(())
}

/// Every warning a build says, in the order its summary shows them: the
/// configuration's; the archive's answer, the places passed over for it and
/// a named mirror behind; the lock list behind the archive and the indexes
/// unread; the record's; the steps kept under an unchecked state; what the
/// packages' scripts enabled; each process a program left running in the
/// sandbox (`left`); and each directory laying the packages made below a
/// link that names nothing.
fn warned(
    (config, registry): (&Config, &Registry),
    (supply, reach): (&crate::supply::Supply, &reach::Reach),
    (behind, unread, left): (Option<Warning>, Option<Warning>, Vec<Warning>),
    recorded: Option<&crate::recorded::Recorded>,
    (plan, report, rootfs): (&plan::Plan, &run::Report, &Rootfs),
) -> Result<Vec<Warning>, Error> {
    Ok(atomos_config::warnings::of_the_configuration(config)
        .into_iter()
        .chain(supply.upstream.warning())
        .chain(crate::mirror::passed_over_warning(&supply.passed_over))
        .chain(reach.behind(&supply.upstream))
        .chain(behind)
        .chain(unread)
        .chain(crate::recorded::warning(recorded))
        .chain(unchecked(plan, report, &supply.upstream))
        .chain(crate::disabled::notices(config, plan, registry, rootfs)?)
        .chain(left)
        .chain(crate::bootstrap::implied(&report.implied))
        .collect())
}

/// [`assemble`], with the plan already derived and every stage's place known.
fn assembled(
    (config, registry, sources): (&Config, &Registry, &Sources),
    (sandbox, signer): (&dyn Sandbox, &crate::secure_boot::Signer),
    (cache, accounting): (&Cache, &crate::accounting::Accounting),
    mut prepared: Prepared,
    at: &At,
    progress: &dyn Progress,
) -> Result<Assembled, Error> {
    let (recorded, locking) = (prepared.recorded.take(), prepared.locking.take());
    let fetcher = prepared.fetcher.take().unwrap_or_default();
    let reaching = prepared.reaching.take();
    let (material, plan, aux) = (prepared.material, prepared.plan, prepared.aux);
    let from_source = builds_from_source(&plan, registry);

    // Every root is laid from nothing (Q-375): what the steps make is all
    // there is, and from the first step that installs packages on, it is
    // kept under the state of the archive too -- asked only when some step
    // does install (Q-079).
    let mut rootfs = Rootfs::new();
    let files = crate::supply::files_from(&fetcher);
    // Where the build machine reaches Debian's archives: raced, where it
    // names no mirror of the release's, among the candidates of its own
    // place (decision 0357). Nothing is raced by a build that installs
    // nothing, nor by one from a record, which takes snapshot.debian.org's.
    let setting = reaching.filter(|_| recorded.is_none());
    let reach = reach::Reach::of(setting, (registry, cache), &fetcher, plan.installs());
    let taken = (recorded.as_ref(), locking.as_ref());
    let mut supply = reach.supplied(taken, (registry, cache), &plan, &files, (progress, at))?;
    // A record whose packages the recorded state's indexes do not name so
    // was changed after it was written: refused before any step runs.
    crate::recorded::indexed(recorded.as_ref(), &supply.catalogue)?;
    // What the resolver reads of the indexes: each package's one candidate.
    let universe = crate::resolve::Universe::of(&supply.catalogue);
    let root = root_names(&universe);
    let weights = allowed(&plan, (&supply.catalogue, &root), progress, at.steps);
    // What the steps would install, held before the first of them runs --
    // what they did install is held again once they have.
    held_ahead(config, &plan, (&supply.catalogue, &universe))?;
    let unkeyed = cache;
    let cache = supply.upstream.keying(cache);
    let downloaded = crate::supply::downloads_from(&fetcher);
    let fetching = crate::download::Fetching::new(&cache, (&downloaded, &fetcher));
    let taken = (locking.as_ref(), &fetching);
    let (mut plan, pins) = pinned((config, registry), (plan, aux), taken, at, progress)?;
    grown(&mut plan, &weights);
    let admitted = crate::lock::admitted(locking.as_ref());
    // What a step that builds from source is given besides (decision 0056):
    // the store, the db key, and its sources fetched over HTTPS as the
    // packages are. Its environment is laid as every root is.
    let recipes = crate::facility::Recipes::new(&cache, signer, (&downloaded, &fetcher));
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
    held_before_the_steps(&plan, first, (sandbox, at.sandbox, progress))?;
    // What the sandbox left beside it that it could not take away, said
    // with the build's warnings (decision 0042; roadmap M24.6: a leftover
    // never refuses a build, and never goes unsaid).
    let left = sandbox.left_behind();
    ahead((&plan, sandbox), &supplies, first);
    let started = std::time::Instant::now();
    let mut report = run::watched(
        &plan,
        registry,
        &mut rootfs,
        sources,
        (sandbox, Some(&supplies)),
        (&cache, accounting),
        &Shifted {
            first: at.steps,
            to: progress,
        },
    )
    .map_err(Box::new)?;
    // A package a mirror tampered with or lost, taken from the next place:
    // that mirror said and raced again, as one whose release file was.
    supply
        .passed_over
        .extend(reach.mirrors_among(fetcher.passed_over()));
    let mirror = reach.said(unkeyed, plan.installs(), &supply.passed_over);
    // What the resolver read of the indexes is done with: the indexes go on.
    drop(universe);
    let tree = (&rootfs, report.built.as_slice());
    crate::recorded::held(recorded.as_ref(), tree, &supply.catalogue)?;
    let lock = crate::lock::held(
        locking.as_ref(),
        tree,
        &supply.catalogue,
        (&supply.upstream, &pins),
    )?;
    tracing::info!("{}", steps_said(&report, started.elapsed()));
    // What this build could not keep before its steps ran goes with what its
    // steps could not keep: one list, said in one place.
    let unkept = std::mem::take(&mut supply.unkept);
    report.unstored.splice(0..0, unkept);

    let said = (supply.behind.take(), supply.unread.take(), left);
    let built = (&plan, &report, &rootfs);
    let reached = (&supply, &reach);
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
        material,
        fetched: fetcher.totals(),
        mirror,
        recipes: recipes.asked(),
    })
}

/// What is held before the steps from `first` on run: their largest room
/// against this machine ([`held_by`]), and, where the plan has the stage
/// `asked`, that the `sandbox` can be made ([`sandbox_asked`]).
///
/// # Errors
///
/// [`Error::Sandbox`] where either is refused.
fn held_before_the_steps(
    plan: &plan::Plan,
    first: usize,
    (sandbox, asked, progress): (&dyn Sandbox, Option<usize>, &dyn Progress),
) -> Result<(), Error> {
    held_by(crate::sandbox::room::Machine::this(), plan, first)?;
    if let Some(stage) = asked {
        progress::stage(progress, stage, || sandbox_asked(plan, first, sandbox))?;
    }
    Ok(())
}

/// Whether `sandbox` can be made here, asked once the archive and the pins
/// say which steps of `plan` the cache holds -- all before `first` -- and
/// before a package is fetched: a machine where it cannot builds what the
/// cache holds all the same (decision 0055), and is refused at the first
/// step it does not hold that installs packages.
///
/// # Errors
///
/// [`Error::Sandbox`] for that step.
fn sandbox_asked(plan: &plan::Plan, first: usize, sandbox: &dyn Sandbox) -> Result<(), Error> {
    let Err(refusal) = sandbox.ready() else {
        return Ok(());
    };
    let said = atomos_error::said(&refusal);
    uncached_installer(plan, first, refusal)?;
    tracing::info!(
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
fn ahead((plan, sandbox): (&plan::Plan, &dyn Sandbox), supplies: &run::Supplies<'_>, first: usize) {
    let Some(pool) = sandbox.kept_packages() else {
        return;
    };
    let wanted = crate::supply::ahead(
        plan,
        (supplies.catalogue, supplies.universe),
        first,
        supplies.admitted,
    );
    let directory = pool.join(crate::pool::DIRECTORY);
    let wanted: Vec<atomos_oci::fetch::Wanted> = wanted
        .into_iter()
        .flat_map(|(package, need)| crate::pool::wanted(&[package], &directory, need))
        .collect();
    tracing::debug!(
        "{} package(s) asked for ahead of the steps, from step {} on",
        wanted.len(),
        first + 1
    );
    supplies.fetch.ahead(wanted);
}

/// `plan` with the files its steps download pinned, before a step is keyed
/// -- in the stage `at` gives it, and as it is where it wants none -- and
/// the pins, taken as `locking` says and fetched by `fetching`.
fn pinned(
    (config, registry): (&Config, &Registry),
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
            crate::download::pinned((config, registry), (&plan, aux), locking, fetching, now);
        // Derived again, as many steps as it was given: a build of the
        // recipes alone runs the first few ([`recipes`]).
        pinned.map(|(mut pinned, pins)| {
            pinned.steps.truncate(plan.len());
            (pinned, pins)
        })
    })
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
mod tests {
    /// Verifies: REQ-BUILD-711. Technique: partition, a plan that installs
    /// or not. Oracle: specification (the stage is one of a plan that
    /// installs).
    #[test]
    fn the_image_s_caches_are_built_only_in_their_stage() {
        use atomos_modulekit::rootfs::Rootfs;
        use atomos_modulekit::sandbox::Refusing;

        // A plan that installs nothing has no stage: nothing is laid.
        let mut none = Rootfs::new();
        super::caches_built(&Refusing, (&mut none, None), None, &crate::progress::Silent)
            .expect("no stage");
        assert!(none.is_empty());
        // In its stage, over a tree that holds none of the seven builders,
        // the stamps are laid and no sandbox is asked.
        let mut tree = Rootfs::new();
        super::caches_built(
            &Refusing,
            (&mut tree, None),
            Some(0),
            &crate::progress::Silent,
        )
        .expect("built");
        assert!(tree.exists("/etc/.updated") && tree.exists("/var/.updated"));
    }

    #[test]
    fn the_verity_partition_is_made_again_byte_for_byte_from_the_system_and_its_line() {
        // Requirement: one rule for slot A's verity partition (setupinstall
        // review, finding 5) -- atomos Setup makes it again from the system
        // the kernel verified and the salt the UKI's line names, and writes
        // what the build wrote. Technique: example, two machines' names, as
        // the salt is the configuration's. Oracle: the writer over the image
        // and the salt `rooted` reads back from the line, as Setup calls it.
        for name in ["gw", "desk"] {
            let config =
                atomos_config::recommended::alone(&format!("{name}.atomos.yaml"), name, "")
                    .expect("it reads");
            let system = super::slotted(
                &config,
                vec![3; 5 * atomos_image::verity::BLOCK],
                ("20261223T0900Z".to_owned(), b"MZ".to_vec()),
            )
            .expect("slotted");
            let (root, salt) = atomos_image::verity::rooted(&system.verity.verity.cmdline())
                .expect("the line names the root and the salt");
            assert_eq!(root, system.verity.verity.root);
            let again = atomos_image::verity::write(&system.image, salt).expect("whole blocks");
            assert!(
                again.partition == system.verity.partition,
                "{name}: Setup's partition is not the build's"
            );
        }
    }

    /// Verifies: REQ-BOOT-212. Technique: boundary. Oracle: specification.
    #[test]
    fn a_workload_whose_units_declare_more_tasks_than_its_bound_is_refused() {
        // A machine of the recommended configuration, its image's least
        // memory what an empty boot image needs: its workload's own units
        // within the bound that machine's `MemTotal` gets build, one task
        // past it is refused, naming the unit and the finding -- as is the
        // higher bound of the installed memory, which the machine never
        // gets; a unit with no ceiling is never counted.
        use atomos_config::requirements::Tasking;
        let config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
        let least = crate::manifest::needed(&config, b"").minimum.memory;
        let kept = atomos_config::memory::Shares::of(&config).kept();
        let bound = atomos_config::layers::workload_tasks(
            atomos_config::requirements::mem_total(least),
            kept,
        );
        let installed = atomos_config::layers::workload_tasks(least, kept);
        assert!(installed > bound, "{installed} against {bound}");
        let units = |most: u64| {
            [
                Tasking {
                    unit: "a.service".to_owned(),
                    most: Some(most),
                },
                Tasking {
                    unit: "web.service".to_owned(),
                    most: None,
                },
            ]
        };
        super::within_the_workload_s_tasks(&config, "gw.atomos.yaml", &units(bound), b"")
            .expect("within its bound");
        super::within_the_workload_s_tasks(&config, "gw.atomos.yaml", &units(installed), b"")
            .expect_err("beyond the bound the machine gets");
        let refused =
            super::within_the_workload_s_tasks(&config, "gw.atomos.yaml", &units(bound + 1), b"")
                .expect_err("beyond its bound");
        let said = atomos_error::said(&refused);
        assert!(
            said.contains("The workload's units declare more tasks than its bound holds")
                && said.contains("a.service"),
            "{said}"
        );
    }

    /// Verifies: REQ-BOOT-215. Technique: partition. Oracle: specification.
    #[test]
    fn a_unit_whose_ceiling_is_below_its_start_is_refused() {
        // A machine of the recommended configuration: a tree whose unit's
        // start fits builds; at a ceiling of one, the start that also holds
        // the helper for its state directory is refused, naming the unit
        // and the finding.
        let config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
        let tree = |ceiling: u32| {
            let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
            rootfs
                .put(
                    "/usr/lib/systemd/system/bluetooth.service",
                    atomos_modulekit::rootfs::Entry::file(
                        format!("[Service]\nStateDirectory=bluetooth\nTasksMax={ceiling}\n"),
                        0o644,
                    ),
                )
                .expect("a unit's path");
            rootfs
        };
        super::starts_within_their_tasks(&config, "gw.atomos.yaml", &tree(2))
            .expect("its start fits");
        let refused = super::starts_within_their_tasks(&config, "gw.atomos.yaml", &tree(1))
            .expect_err("below its start");
        let said = atomos_error::said(&refused);
        assert!(
            said.contains("A unit's task ceiling is below what its start holds")
                && said.contains("bluetooth.service holds 1 at most and its start 2"),
            "{said}"
        );
    }

    /// What the build's refusals of packages are tested on, one shape for
    /// every such test: an index's rows, installed packages, a plan of one
    /// step and what the resolver chooses for it.
    pub(in crate::build) mod fixtures {
        use atomos_modulekit::packages::Chosen;
        use atomos_modulekit::step::Step;

        use crate::index::Catalogue;
        use crate::keys::Key;
        use crate::manifest::Package;
        use crate::plan::{Plan, Planned};
        use crate::resolve::Universe;

        /// A row of an index's table: the package at version 1, its source and
        /// what it depends on.
        pub(in crate::build) fn row(name: &str, source: &str, depends: &str) -> String {
            format!(
                "{name}\t1\tamd64\t{:064x}\tpool/x/{name}_1_amd64.deb\t10\t10\t\t{depends}\t\tno\t\
                 optional\t{source}\t\t\n",
                name.len()
            )
        }

        /// The package `name` as the finished tree's inventory has it, at the
        /// version [`row`] writes.
        pub(in crate::build) fn package(name: &str) -> Package {
            Package {
                name: name.to_owned(),
                version: "1".to_owned(),
                architecture: "amd64".to_owned(),
                sha256: None,
                path: None,
                built_from: None,
                source: None,
                built_using: Vec::new(),
                static_built_using: Vec::new(),
            }
        }

        /// A plan of one step, `module`'s, that installs `names`.
        pub(in crate::build) fn plan(module: &'static str, names: &[&str]) -> Plan {
            let module = atomos_modulekit::module::ModuleId::new(module);
            let mut step = Step::new(module, "a step", atomos_modulekit::limit::Limit::minutes(1));
            step.installs = names.iter().map(|name| (*name).to_owned()).collect();
            Plan {
                steps: vec![Planned {
                    step,
                    module,
                    key: Key::root(),
                    installs: true,
                }],
            }
        }

        /// What the steps of `plan` would install from `catalogue`, as the build
        /// asks the resolver once for every refusal.
        pub(in crate::build) fn planned(
            plan: &Plan,
            catalogue: &Catalogue,
        ) -> Vec<(Chosen, usize)> {
            crate::supply::planned(plan, (catalogue, &Universe::of(catalogue)))
        }
    }

    // Requirement Q-635 Q2: a raced mirror is timed by the release file it
    // was raced on, the same each build; the race's verified answer is
    // taken, not asked again; a package it tampered with or lost names it;
    // a build that passed it over says so and races again at the next.
    // Technique: state transitions of one build's reach (chosen, timed,
    // passed over, said); oracle: decision 0357 section 3.
    #[test]
    fn a_raced_mirror_is_timed_by_its_race_s_file_and_said_raced_again_where_passed_over() {
        use crate::mirror::race::{Chosen, How};
        let raced = "http://ftp.fr.debian.org/debian";
        let reach = super::reach::Reach::chosen(Some(Chosen {
            mirrors: crate::mirror::Mirrors::network().raced("debian", raced),
            how: How::Raced {
                candidates: 2,
                took: std::time::Duration::ZERO,
                compared: true,
            },
            on: Some("dists/trixie-updates/InRelease".to_owned()),
            answer: Some(b"verified by the race".to_vec()),
        }));
        let release = format!("{raced}/dists/trixie-updates/InRelease");
        assert_eq!(reach.release.as_deref(), Some(release.as_str()));
        let files = |_: &str| -> Result<Vec<u8>, crate::upstream::Unfetched> { Ok(Vec::new()) };
        let timed = reach.timed(&files);
        assert_eq!(
            timed(&release).expect("taken"),
            b"verified by the race",
            "the race's answer, not asked again"
        );
        assert!(
            reach.took.lock().expect("its time").is_none(),
            "nothing fetched"
        );
        assert!(timed(&format!("{raced}/dists/trixie/InRelease")).is_ok());
        assert!(
            reach.took.lock().expect("its time").is_none(),
            "another file: untimed"
        );
        assert_eq!(timed(&release).expect("fetched"), b"", "asked once taken");
        assert!(
            reach.took.lock().expect("its time").is_some(),
            "its race's file: timed"
        );
        let passed = reach.mirrors_among(vec![
            atomos_oci::fetch::PassedOver {
                place: format!("{raced}/pool/main/b/busybox/busybox_1_amd64.deb"),
                why: "its SHA-256 is 00, not 11".to_owned(),
            },
            atomos_oci::fetch::PassedOver {
                place: "https://downloads.example/tool.tar.gz".to_owned(),
                why: "answered 404".to_owned(),
            },
        ]);
        assert_eq!(passed.len(), 1, "the mirror's place alone: {passed:?}");
        let cache = crate::store::Cache::none();
        assert_eq!(
            reach.said(&cache, true, &passed),
            Some(format!(
                "{raced}, the first of 2 candidates whose answer held, in 0.00 s; {raced} gave \
                 this build no answer it took: the next build races again"
            ))
        );
        assert_eq!(
            reach.said(&cache, false, &passed),
            None,
            "nothing installed"
        );
        assert_eq!(
            reach.behind(&crate::upstream::Asked::Nothing),
            None,
            "a raced mirror is held to Debian's network"
        );
    }

    /// A release file at `path`, signed at `date` seconds since the epoch.
    fn release(path: &str, date: u64) -> crate::upstream::ReleaseFile {
        crate::upstream::ReleaseFile {
            path: path.to_owned(),
            date,
            indexes: Vec::new(),
            snapshot: None,
        }
    }

    /// Verifies: REQ-PERM-192. Technique: partition -- a sandbox whose
    /// programs left nothing, and one whose left two. Oracle: the
    /// catalogue's `command-left-a-process`, one finding for each process,
    /// saying what the sandbox said.
    #[test]
    fn each_process_a_program_left_running_is_one_finding() {
        use atomos_modulekit::rootfs::Rootfs;
        use atomos_modulekit::sandbox::{Grant, Refusal, Sandbox};

        struct Leaving(Vec<String>);
        impl Sandbox for Leaving {
            fn run(&self, _: &mut Rootfs, _: &Grant) -> Result<(), Refusal> {
                Ok(())
            }
            fn left_running(&self) -> Vec<String> {
                self.0.clone()
            }
        }

        assert_eq!(super::left_running(&Leaving(Vec::new())).len(), 0);
        let said = [
            "/usr/bin/dpkg left gpg-agent --daemon running, which ended with it",
            "/usr/bin/dpkg left [kworker] running, which ended with it",
        ];
        let raised = super::left_running(&Leaving(said.map(str::to_owned).to_vec()));
        assert_eq!(
            raised
                .iter()
                .map(|warning| (warning.entry.id, warning.text.as_str()))
                .collect::<Vec<_>>(),
            said.map(|text| ("command-left-a-process", text))
        );
        // A sandbox that runs nothing leaves nothing.
        assert_eq!(
            super::left_running(&atomos_modulekit::sandbox::Refusing).len(),
            0
        );
    }

    /// Verifies: REQ-PERM-192. Technique: partition -- a build that said
    /// another finding and processes its programs left, as
    /// many as one run and another may see. Oracle: the record keeps the
    /// first alone, so two builds of one configuration that saw a different
    /// number of ending processes record alike.
    #[test]
    fn what_programs_left_running_is_said_and_never_recorded() {
        use atomos_config::warnings::{self, Said, Warning};
        let said = |warning| Said {
            warning,
            because: None,
            lapsed: None,
        };
        let configured = Warning::new(&warnings::WRITE_FINISHED, "a write finished");
        let left = |seen: usize| {
            (0..seen)
                .map(|at| {
                    said(Warning::new(
                        &warnings::COMMAND_LEFT_A_PROCESS,
                        format!("/usr/bin/dpkg left cat {at} running, which ended with it"),
                    ))
                })
                .collect::<Vec<_>>()
        };
        let one: Vec<Said> = std::iter::once(said(configured.clone()))
            .chain(left(2))
            .collect();
        let other: Vec<Said> = std::iter::once(said(configured)).chain(left(1)).collect();
        let recorded = super::recorded_warnings(&one);
        assert_eq!(
            recorded
                .iter()
                .map(|warning| warning.id)
                .collect::<Vec<_>>(),
            ["write-finished"]
        );
        assert_eq!(recorded, super::recorded_warnings(&other));
    }

    #[test]
    fn the_version_is_the_newest_moment_of_the_inputs_the_lock_holds() {
        // Q-325, amended 2026-12-23: the newest date among the release
        // files of the archive's state -- the security suite's here, signed
        // after the release's own -- to the minute; the same for every build
        // of that state, whenever it runs.
        let releases = vec![
            release("debian/dists/trixie/InRelease", 1_796_000_000),
            release(
                "debian-security/dists/trixie-security/InRelease",
                1_796_774_459,
            ),
        ];
        for upstream in [
            super::Asked::Answered {
                source: "the archive".to_owned(),
                state: [1; 32],
                releases: releases.clone(),
            },
            super::Asked::Recorded {
                source: "the record".to_owned(),
                state: [1; 32],
                releases: releases.clone(),
            },
            super::Asked::Remembered {
                source: "the archive".to_owned(),
                state: [1; 32],
                releases: releases.clone(),
                since: std::time::UNIX_EPOCH,
                why: "offline".to_owned(),
            },
        ] {
            // 1_796_774_459 s is 2026-12-09 00:00:59 UTC: its minute.
            assert_eq!(
                super::versioned(None, &upstream).expect("a version"),
                "20261209T0000Z"
            );
            // A version asked for is the version, whatever the inputs.
            assert_eq!(
                super::versioned(Some("20261214T0517Z"), &upstream).expect("asked"),
                "20261214T0517Z"
            );
        }
    }

    #[test]
    fn an_image_whose_inputs_have_no_moment_and_no_version_asked_is_refused() {
        for upstream in [
            super::Asked::Nothing,
            super::Asked::Unknown {
                source: "the archive".to_owned(),
                why: "offline".to_owned(),
            },
        ] {
            let refused = super::versioned(None, &upstream).expect_err("no version");
            assert!(
                matches!(refused, super::Error::Unversioned),
                "{}",
                atomos_error::said(&refused)
            );
            assert_eq!(
                super::versioned(Some("20261214T0517Z"), &upstream).expect("asked"),
                "20261214T0517Z"
            );
        }
    }

    #[test]
    fn a_root_is_stamped_with_its_version_and_what_it_declares_or_said_refused() {
        let mut config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("a configuration");
        config.published = Some(atomos_config::schema::update::Published {
            project: "office".to_owned(),
            at: atomos_config::error::Location { line: 1, column: 1 },
            administrators: Vec::new(),
            recovery: None,
            brake: atomos_brake::limits::Limits::default(),
            entries: atomos_brake::kept::Kept::default(),
        });
        let declared = config
            .published
            .as_ref()
            .expect("published")
            .declaration()
            .release_line();
        let mut rootfs = atomos_modulekit::rootfs::Rootfs::new();
        rootfs
            .write("/usr/lib/os-release", b"ID=debian\n", 0o644)
            .expect("written");
        let stamped = super::stamped(
            &config,
            (Some("20261214T0517Z"), &super::Asked::Nothing),
            &mut rootfs,
        )
        .expect("stamped");
        assert_eq!(stamped, "20261214T0517Z");
        assert_eq!(
            String::from_utf8_lossy(rootfs.read("/usr/lib/os-release").expect("there")),
            format!("ID=debian\nIMAGE_VERSION=20261214T0517Z\n{declared}\n")
        );
        // No moment and none asked: refused before the root is touched.
        let refused = super::stamped(&config, (None, &super::Asked::Nothing), &mut rootfs)
            .expect_err("no version");
        assert!(
            matches!(refused, super::Error::Unversioned),
            "{}",
            atomos_error::said(&refused)
        );
        // A root that cannot take the file: said, the build stopped.
        let mut blocked = atomos_modulekit::rootfs::Rootfs::new();
        blocked
            .write("/usr/lib", b"a file", 0o644)
            .expect("written");
        let refused = super::stamped(
            &config,
            (Some("20261214T0517Z"), &super::Asked::Nothing),
            &mut blocked,
        )
        .expect_err("refused");
        assert!(
            matches!(refused, super::Error::Stated(_)),
            "{}",
            atomos_error::said(&refused)
        );
    }

    #[test]
    fn a_system_is_carried_in_a_disk_s_slot_as_it_was_built() {
        let image = vec![7; 3 * atomos_image::verity::BLOCK];
        let verity = atomos_image::verity::write(&image, [1; 32]).expect("held");
        let system = super::System {
            image: image.clone(),
            verity: verity.clone(),
            version: "20261214T0517Z".to_owned(),
            loader: b"MZ, systemd-boot".to_vec(),
        };
        let slot = system.in_its_slot();
        assert_eq!(slot.image, image.as_slice());
        assert_eq!(slot.verity, verity.partition.as_slice());
        assert_eq!(slot.held, verity.verity);
        assert_eq!(slot.version, "20261214T0517Z");
        assert_eq!(slot.loader, b"MZ, systemd-boot");
    }

    #[test]
    fn the_log_says_how_many_steps_ran_how_many_came_from_the_cache_and_how_long() {
        use std::time::Duration;

        let report = crate::run::Report {
            ran: vec!["one".to_owned(), "two".to_owned()],
            reused: vec!["three".to_owned()],
            ..crate::run::Report::default()
        };
        assert_eq!(
            super::steps_said(&report, Duration::from_millis(1500)),
            "the steps: 2 ran, 1 from the cache, in 1.5s"
        );
    }

    mod allowances {
        //! What each step that installs may take besides its limit, the
        //! root's packages counted on the first (Q-375).

        use std::sync::Mutex;
        use std::time::Duration;

        use atomos_modulekit::limit::Limit;
        use atomos_modulekit::module::ModuleId;
        use atomos_modulekit::step::Step;

        use crate::index::Catalogue;
        use crate::keys::Key;
        use crate::plan::{Plan, Planned};
        use crate::progress::Progress;

        /// Whoever watches, keeping what each stage was allowed.
        #[derive(Default)]
        struct Allowing(Mutex<Vec<(usize, Duration)>>);

        impl Progress for Allowing {
            fn allows(&self, stage: usize, more: Duration) {
                self.0
                    .lock()
                    .expect("held by nobody else")
                    .push((stage, more));
            }
        }

        /// A step of `module`, which installs `names`, and whose module can.
        fn planned(module: &'static str, installs: bool, names: &[&str]) -> Planned {
            let id = ModuleId::new(module);
            Planned {
                step: Step::new(id, module, Limit::minutes(2)).installs(names.to_vec()),
                module: id,
                key: Key::root(),
                installs,
            }
        }

        #[test]
        fn the_root_s_packages_are_allowed_on_the_first_step_that_installs() {
            // The root's zlib1g and base-files, and vim: 3 MiB, 2 MiB and 1
            // MiB to fetch.
            let catalogue = Catalogue::of(
                "zlib1g\t1:1.3-2\tamd64\taa\tpool/z.deb\t3145728\t0\t\t\t\tno\t\t\t\t\n\
                 base-files\t13.8\tamd64\tbb\tpool/b.deb\t2097152\t0\t\t\t\tno\t\t\t\t\n\
                 vim\t2:9.1\tamd64\tcc\tpool/v.deb\t1048576\t0\t\t\t\tno\t\t\t\t\n",
                "http://archive/debian",
                Some(crate::index::Component::Main),
            )
            .expect("a kept table");
            let root = ["zlib1g".to_owned(), "base-files".to_owned()];

            let plan = Plan {
                steps: vec![
                    planned("hostname", false, &[]),
                    planned("apt", true, &[]),
                    planned("packages", true, &["vim"]),
                ],
            };
            let progress = Allowing::default();
            super::super::allowed(&plan, (&catalogue, &root), &progress, 10);
            let fetching = |bytes| {
                crate::watchdog::allowance(crate::index::Weight {
                    packages: 1,
                    fetched: bytes,
                    installed: 0,
                })
            };
            assert_eq!(
                progress.0.into_inner().expect("held by nobody else"),
                [(11, fetching(5 << 20)), (12, fetching(1 << 20))],
                "the root what it fetches, and the install its own; nothing for a step that \
                 installs nothing"
            );
        }

        /// Verifies: Q-308. Technique: boundary (the machine, a byte each side), partition (installs, not; the root's, a step's own). Oracle: specification (dpkg-gencontrol(1)'s Installed-Size, the sum of memory and swap).
        /// A room per step, worked out as the timeouts are, the memory and
        /// swap it needs checked: a step's room grows by a page and a file
        /// for each kibibyte its packages unpack to, the root's on the first
        /// that installs; a step without one stays without; and the largest
        /// room of the steps that run is held to the machine.
        #[test]
        fn a_step_s_room_grows_by_what_it_installs_and_the_largest_that_runs_fits_the_machine() {
            use atomos_modulekit::room::Room;

            use crate::sandbox::room::Machine;

            // The root's zlib1g and base-files unpack to 100 KiB and 50, vim
            // to 1,000.
            let catalogue = Catalogue::of(
                "zlib1g\t1:1.3-2\tamd64\taa\tpool/z.deb\t1\t100\t\t\t\tno\t\t\t\t\n\
                 base-files\t13.8\tamd64\tbb\tpool/b.deb\t1\t50\t\t\t\tno\t\t\t\t\n\
                 vim\t2:9.1\tamd64\tcc\tpool/v.deb\t1\t1000\t\t\t\tno\t\t\t\t\n",
                "http://archive/debian",
                Some(crate::index::Component::Main),
            )
            .expect("a kept table");
            let laying = ["zlib1g".to_owned(), "base-files".to_owned()];
            let room = Room::mebibytes(8, 16);
            let roomed = |module, names: &[&str]| {
                let mut planned = planned(module, true, names);
                planned.step = planned.step.bounded(room);
                planned
            };
            let mut plan = Plan {
                steps: vec![
                    planned("hostname", false, &[]),
                    roomed("apt", &[]),
                    roomed("packages", &["vim"]),
                ],
            };
            let weights =
                super::super::allowed(&plan, (&catalogue, &laying), &crate::progress::Silent, 0);
            super::super::grown(&mut plan, &weights);
            let page = u64::try_from(atomos_syscall::system::page_size().expect("a page size"))
                .expect("a page size");
            let rooms: Vec<Option<Room>> =
                plan.steps.iter().map(|planned| planned.step.room).collect();
            let (laid, vim) = (room.and((150 * page, 150)), room.and((1000 * page, 1000)));
            assert_eq!(rooms, [None, Some(laid), Some(vim)]);

            let machine = |bytes| Machine {
                memory: bytes / 2,
                swap: bytes - bytes / 2,
            };
            assert_eq!(
                super::super::held_by(machine(vim.bytes()), &plan, 0).ok(),
                Some(())
            );
            let short = super::super::held_by(machine(vim.bytes() - 1), &plan, 0)
                .expect_err("a byte short");
            assert!(
                atomos_error::said(&short).contains("which this machine cannot hold"),
                "{}",
                atomos_error::said(&short)
            );
            assert_eq!(
                super::super::held_by(machine(laid.bytes()), &plan, 2)
                    .err()
                    .map(|error| atomos_error::said(&error).contains(&vim.to_string())),
                Some(true),
                "the step that runs, and is the largest, is named"
            );
            assert_eq!(
                super::super::held_by(machine(0), &plan, 3).ok(),
                Some(()),
                "a plan whose every step is kept runs nothing, and needs no room"
            );
        }
    }

    mod programs {
        //! The programs of atomos's own the configuration's modules run, each
        //! laid where the table of programs places it, with its module's
        //! mode -- and the build handed one when, and only when, a module
        //! runs it.

        use atomos_config::schema::Config;
        use atomos_modulekit::module::{Module, Runs};
        use atomos_modulekit::registry::Registry;
        use atomos_modulekit::rootfs::Rootfs;
        use atomos_programs::POOLS;

        use crate::build::{Error, deliver, programs_laid};

        const POOLED: &str = "pools:\n  - name: data\n    disks: 1\n    \
                              mirrored: false\n    datasets:\n      - name: srv\n        \
                              path: /srv\n";

        /// A module that runs `atomos-pools` for a machine with a pool, root's
        /// alone, as the storage module does, and does nothing else.
        struct Pooling;

        impl Module for Pooling {
            fn id(&self) -> atomos_modulekit::module::ModuleId {
                atomos_modulekit::module::ModuleId::new("pooling")
            }

            fn programs(&self) -> &'static [Runs] {
                &[Runs {
                    program: &POOLS,
                    mode: 0o700,
                }]
            }

            fn runs(&self, config: &Config, _: &atomos_programs::Program) -> bool {
                config.is_persistent()
            }
        }

        /// A program that needs nothing to start, as far as anything asks: a
        /// program for x86-64 linked statically, as the one writer of a
        /// test's ELF files makes one.
        fn program() -> Vec<u8> {
            atomos_testkit::elf::Builder::new()
                .statically_linked()
                .bytes()
        }

        /// The machine `gw` of `source`, with the programs `handed` laid into
        /// `rootfs`.
        fn laid(
            source: &str,
            handed: &[(&str, &[u8])],
            mut rootfs: Rootfs,
        ) -> Result<Rootfs, Error> {
            let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", source)
                .expect("it reads");
            let registry = Registry::new(vec![Box::new(Pooling)], |_| {
                atomos_modulekit::registry::Derived::new(1, false)
            })
            .expect("one module");
            let handed: deliver::Programs = handed
                .iter()
                .map(|(name, bytes)| ((*name).to_owned(), bytes.to_vec()))
                .collect();
            programs_laid(&config, &registry, &mut rootfs, &handed).map(|()| rootfs)
        }

        #[test]
        fn a_program_a_module_runs_is_laid_where_the_table_places_it_with_its_mode() {
            // Requirement: every program a module runs is in the image at
            // its role's path, with its module's mode. Technique: a module
            // that runs atomos-pools for a machine with a pool. Oracle: the
            // table's path and the module's mode.
            let program = program();
            let rootfs = laid(POOLED, &[(POOLS.name, &program)], Rootfs::new()).expect("laid");
            assert_eq!(rootfs.read(POOLS.path), Some(&program[..]));
            assert_eq!(
                rootfs
                    .entries()
                    .get(&POOLS.path[1..])
                    .map(|entry| entry.mode),
                Some(0o700)
            );
            // A machine without a pool, handed nothing: nothing to lay.
            assert_eq!(
                laid("", &[], Rootfs::new()).expect("laid").entries().len(),
                0
            );
        }

        #[test]
        fn a_build_handed_the_wrong_programs_is_refused_naming_the_program() {
            // Requirement: the build is handed exactly the programs the
            // modules run. Technique: equivalence classes -- one missing,
            // one more. Oracle: the error and what it says.
            let missing = laid(POOLED, &[], Rootfs::new()).expect_err("none handed");
            assert!(
                matches!(&missing, Error::Program(name, true) if name == POOLS.name),
                "{missing:?}"
            );
            assert_eq!(
                missing.to_string(),
                "the configuration runs atomos-pools, and the build was handed none"
            );
            let more = laid("", &[(POOLS.name, &program())], Rootfs::new()).expect_err("one more");
            assert!(
                matches!(&more, Error::Program(name, false) if name == POOLS.name),
                "{more:?}"
            );
            assert_eq!(
                more.to_string(),
                "the configuration runs no atomos-pools, and the build was handed one"
            );
        }

        #[test]
        fn a_program_the_image_cannot_take_is_refused_before_the_machine_starts() {
            // Requirement: a program the image cannot run, or cannot hold
            // where it goes, stops the build. Technique: bytes that are no
            // program; a directory in the program's place. Oracle: the error.
            assert!(matches!(
                laid(POOLED, &[(POOLS.name, b"no program")], Rootfs::new()),
                Err(Error::Deliver(_))
            ));
            let mut occupied = Rootfs::new();
            occupied
                .directory(POOLS.path, 0o755, atomos_modulekit::rootfs::Owner::ROOT)
                .expect("a directory");
            let refused =
                laid(POOLED, &[(POOLS.name, &program())], occupied).expect_err("occupied");
            assert!(matches!(refused, Error::ProgramLaid(_, _)), "{refused:?}");
            assert!(
                refused
                    .to_string()
                    .starts_with("putting atomos-pools into the image: "),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    mod vault {
        //! The vault, put into an image whose vault opens at boot, root's
        //! alone.

        use atomos_modulekit::rootfs::Rootfs;

        use crate::build::{Error, VAULT, fit_the_vault};

        #[test]
        fn the_vault_is_root_s_alone_and_refused_for_a_machine_without_one() {
            // A vault that opens for a PPPoE password.
            let config = atomos_config::recommended::on(
                "networks:\n  - name: wan\n    internet: exposed\n",
                "target: vm\nnetworks:\n  - network: wan\n    pppoe:\n      username: u\n      \
                 password: vault:isp\nvault:\n  unlock: passphrase\n",
            )
            .expect("the machine assembles");
            let mut rootfs = Rootfs::new();
            fit_the_vault(&config, &mut rootfs, "the vault").expect("fitted");
            assert_eq!(rootfs.read(VAULT), Some(&b"the vault"[..]));
            assert_eq!(
                rootfs.entries().get(&VAULT[1..]).map(|entry| entry.mode),
                Some(0o600)
            );
            let bare =
                atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
            assert!(matches!(
                fit_the_vault(&bare, &mut Rootfs::new(), "the vault"),
                Err(Error::Vaulting(false))
            ));
            let mut occupied = Rootfs::new();
            occupied
                .directory(VAULT, 0o700, atomos_modulekit::rootfs::Owner::ROOT)
                .expect("a directory");
            assert!(matches!(
                fit_the_vault(&config, &mut occupied, "the vault"),
                Err(Error::Vault(_))
            ));
        }
    }

    mod unchecked {
        //! What a build says when a package step came from the cache unchecked.

        use atomos_modulekit::module::ModuleId;
        use atomos_modulekit::step::Step;

        use crate::build::unchecked;
        use crate::keys::Key;
        use crate::miss::{Miss, Outcome};
        use crate::plan::{Plan, Planned};
        use crate::run::Report;
        use crate::upstream::Asked;

        fn plan(installs: &[bool]) -> Plan {
            Plan {
                steps: installs
                    .iter()
                    .map(|installs| Planned {
                        step: Step::new(
                            ModuleId::new("m"),
                            "a step",
                            atomos_modulekit::limit::Limit::minutes(1),
                        ),
                        module: ModuleId::new("m"),
                        key: Key::root(),
                        installs: *installs,
                    })
                    .collect(),
            }
        }

        fn report(from_cache: &[bool]) -> Report {
            Report {
                outcomes: from_cache
                    .iter()
                    .map(|&cached| {
                        if cached {
                            Outcome::FromTheCache
                        } else {
                            Outcome::Ran(Miss::Absent)
                        }
                    })
                    .collect(),
                costs: vec![crate::accounting::Cost::default(); from_cache.len()],
                ..Report::default()
            }
        }

        #[test]
        fn a_package_step_from_the_cache_that_nothing_checked_is_said() {
            let said = unchecked(
                &plan(&[false, true]),
                &report(&[true, true]),
                &Asked::Nothing,
            )
            .expect("said");
            assert_eq!(said.id(), "packages-not-checked");
            let said = said.text;
            assert!(said.contains("not checked"), "{said}");
            assert!(said.contains("--fresh"), "what to do about it: {said}");
        }

        #[test]
        fn nothing_is_said_when_nothing_was_served_unchecked() {
            // The package step ran: apt asked the archive itself.
            assert_eq!(
                unchecked(
                    &plan(&[false, true]),
                    &report(&[true, false]),
                    &Asked::Nothing
                ),
                None
            );
            // Nothing installs.
            assert_eq!(
                unchecked(&plan(&[false]), &report(&[true]), &Asked::Nothing),
                None
            );
            // The archive was asked, and its answer is what the step was kept under.
            let answered = Asked::Answered {
                source: "the archive".to_owned(),
                state: [1; 32],
                releases: Vec::new(),
            };
            assert_eq!(unchecked(&plan(&[true]), &report(&[true]), &answered), None);
        }
    }

    mod told {
        //! What a build says about the finished tree.

        use crate::build::about_the_tree;
        use crate::manifest::Package;

        fn package(name: &str, sha256: Option<&str>) -> Package {
            Package {
                name: name.to_owned(),
                version: "1".to_owned(),
                architecture: "amd64".to_owned(),
                sha256: sha256.map(str::to_owned),
                path: None,
                built_from: None,
                source: None,
                built_using: Vec::new(),
                static_built_using: Vec::new(),
            }
        }

        #[test]
        fn a_package_without_its_checksum_is_said_when_the_indexes_were_read() {
            let packages = [package("vim", Some("ab")), package("superseded", None)];
            let told = about_the_tree(&packages, TODAY, true);
            assert_eq!(told.len(), 1, "{told:?}");
            assert_eq!(told[0].id(), "packages-without-checksum");
            assert!(
                told[0].text.contains("1 installed package(s)"),
                "{}",
                told[0].text
            );
            assert!(told[0].text.ends_with(": superseded"), "{}", told[0].text);
            assert_eq!(about_the_tree(&packages, TODAY, false), Vec::new());
        }

        /// A day this atomos's Debian has years of support left on.
        const TODAY: i64 = 1_793_577_600;

        /// Requirement: the exposure of a systemd before 263 -- a unit
        /// under `ProtectSystem=strict` can write `/run` -- is said once
        /// for the image, for the one cause (the coordinator's ruling of
        /// 2026-12-25 on systemdrecipe's review, decision 1). Technique:
        /// boundary values of the version -- Debian's 257, 262, 263, a
        /// later one, an epoch-less word that is no number, no systemd.
        /// Oracle: v263's release notes.
        #[test]
        fn a_systemd_before_263_is_said_once_as_the_walls_it_leaves_open() {
            let with = |version: &str| {
                let mut systemd = package("systemd", Some("ab"));
                systemd.version = version.to_owned();
                about_the_tree(&[systemd, package("vim", Some("cd"))], TODAY, true)
            };
            for version in ["257.13-1~deb13u1", "262"] {
                let told = with(version);
                assert_eq!(told.len(), 1, "{told:?}");
                assert_eq!(told[0].id(), "systemd-walls-open");
                assert!(
                    told[0]
                        .text
                        .starts_with(&format!("the image's systemd is {version}: before 263")),
                    "{}",
                    told[0].text
                );
            }
            for version in ["263", "264.1-1", "unknown"] {
                assert_eq!(with(version), Vec::new(), "{version}");
            }
            assert_eq!(
                about_the_tree(&[package("vim", Some("cd"))], TODAY, true),
                Vec::new()
            );
        }

        #[test]
        fn the_end_of_the_debian_s_support_is_said_from_half_a_year_before() {
            assert_eq!(about_the_tree(&[], TODAY, true), Vec::new());
            let told = about_the_tree(
                &[],
                atomos_config::debian::ENDS.at - 10 * 24 * 60 * 60,
                true,
            );
            assert_eq!(told.len(), 1, "{told:?}");
            assert_eq!(told[0].id(), "debian-support-ending");
            assert!(told[0].text.contains("in 10 days"), "{}", told[0].text);
        }

        #[test]
        fn an_image_of_another_debian_is_refused_naming_both() {
            let refused = crate::build::Error::Debian("14.1".to_owned()).to_string();
            assert!(
                refused.contains("Debian 14.1") && refused.contains("Debian 13 (trixie)"),
                "{refused}"
            );
            let none = crate::build::Error::Debian(String::new()).to_string();
            assert!(
                none.contains("no Debian release /etc/debian_version names"),
                "{none}"
            );
        }

        /// Requirement: decision 0044 (one Debian), read where base-files
        /// says it, since the system's own os-release names atomos (M24.56).
        /// Technique: equivalence classes of the file -- this release, a
        /// point release, another release, testing's codename, none. Oracle:
        /// Debian's `debian_version` form.
        #[test]
        fn the_debian_an_image_is_is_what_base_files_says_and_not_its_os_release() {
            use atomos_modulekit::rootfs::Rootfs;
            let image = |said: Option<&str>| {
                let mut rootfs = Rootfs::new();
                // What the system says it is, which is not what the
                // packages are.
                rootfs
                    .write(
                        "/usr/lib/os-release",
                        b"NAME=\"atomos\"\nID=atomos\n",
                        0o644,
                    )
                    .expect("written");
                if let Some(said) = said {
                    rootfs
                        .write("/etc/debian_version", said.as_bytes(), 0o644)
                        .expect("written");
                }
                rootfs
            };
            for this in ["13.8\n", "13.0\n", "13\n"] {
                assert_eq!(
                    crate::build::debian(&image(Some(this))).expect("this atomos's"),
                    "trixie",
                    "{this:?}"
                );
            }
            for (another, named) in [("14.1\n", "14.1"), ("forky/sid\n", "forky/sid")] {
                assert!(
                    matches!(crate::build::debian(&image(Some(another))), Err(crate::build::Error::Debian(release)) if release == named),
                    "{another:?}"
                );
            }
            assert!(
                matches!(crate::build::debian(&image(None)), Err(crate::build::Error::Debian(release)) if release.is_empty())
            );
        }

        #[test]
        fn an_account_moved_by_one_the_image_had_is_said_and_one_in_place_is_not() {
            use atomos_modulekit::rootfs::{Entry, Rootfs};
            let accounts =
                "users:\n  - name: ada\n    service: false\n  - name: grace\n    service: false\n";
            let config = atomos_config::recommended::alone(
                "gw.atomos.yaml",
                "gw",
                &format!(
                    "{accounts}pools:\n  - name: data\n    disks: 2\n    datasets:\n      - \
                     name: srv\n        path: /srv\n"
                ),
            )
            .expect("it reads");
            // ada's name leads to 36398, which a package's account holds here;
            // grace has her own.
            let passwd = "root:x:0:0::/root:/bin/bash\nholder:x:36398:36398::/:/bin/sh\n\
                      ada:x:36399:36399::/home/ada:/bin/bash\n\
                      grace:x:47091:47091::/home/grace:/bin/bash\n";
            let rootfs =
                Rootfs::seeded([("etc/passwd".to_owned(), Entry::file(passwd, 0o644))].into())
                    .expect("a tree");
            let told = crate::build::about_the_accounts(&config, &rootfs);
            assert_eq!(told.len(), 1, "{told:?}");
            assert_eq!(told[0].id(), "account-id-held-by-the-image");
            // Known by the tree alone: `validate` leaves an acknowledgement
            // of it to the build.
            assert_eq!(told[0].entry.known, atomos_catalogue::Known::Tree);
            assert!(
                told[0]
                    .text
                    .starts_with("the account \"ada\" has id 36399 rather than 36398"),
                "{}",
                told[0].text
            );
            assert!(told[0].text.contains("\"holder\""), "{}", told[0].text);
            // One for each account, at its line (decision 0154).
            assert_eq!(told[0].subject.as_deref(), Some("ada"));
            assert_eq!(
                told[0]
                    .at
                    .as_ref()
                    .map(|(field, location)| (field.as_str(), location.line)),
                Some(("users.name", 2))
            );
            // No pool: nothing the account owns outlives the image.
            let unpooled =
                atomos_config::recommended::alone("gw.atomos.yaml", "gw", accounts).expect("reads");
            assert_eq!(
                crate::build::about_the_accounts(&unpooled, &rootfs),
                Vec::new()
            );
            // Nothing declared, or nothing made yet: nothing to say.
            let none =
                atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
            assert_eq!(crate::build::about_the_accounts(&none, &rootfs), Vec::new());
            assert_eq!(
                crate::build::about_the_accounts(&config, &Rootfs::default()),
                Vec::new()
            );
        }
    }
}
