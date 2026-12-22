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
//! ([decision 0010](../../../docs/decisions/0010-the-tree-is-data.md)): modules
//! write into it, not onto a disk. Two things put it on a disk, both on
//! purpose — the sandbox, for the programs that need a filesystem (§15.5), and
//! the cache, which keeps what the steps did. The caller hands in something to
//! write the image to, and that is the only output.

pub mod consent;
mod updater_units;

use std::collections::BTreeMap;

use atomos_config::expectations;
use atomos_config::schema::{Config, Target};
use atomos_config::warnings::{self, Said, Warning};
use atomos_image::squashfs::{self, Zstd};
use atomos_modulekit::download::Pin;
use atomos_modulekit::registry::Registry;
use atomos_modulekit::rootfs::{self, Rootfs};
use atomos_modulekit::sandbox::Sandbox;
use atomos_modulekit::sources::Sources;

use crate::manifest::{self, Manifest};
use crate::material::{self, Material};
use crate::progress::{self, At, Progress, Shifted, Stages};
use crate::store::Cache;
use crate::upstream::{self, Asked};
use crate::{audit, bootstrap, deliver, plan, run, tooling};

pub use updater_units::UPDATE_CONFINED;
pub(crate) use updater_units::{ON_TRIAL, check_falls_back, rescued_on_trial, updater_units};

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
    /// The rescue shell the initramfs carries, when one could be had (Q-094).
    pub rescue: Option<crate::rescue::Shell>,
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
    /// The Debian release the image says it is: the one this atomos builds
    /// on, [`atomos_config::debian::RELEASE`], as a build of any other is
    /// refused (round 15's 3.5, decision 0044).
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

    /// The image is another Debian than the one this atomos builds on, or
    /// says none (round 15's 3.5, decision 0044).
    #[error(
        "the image is {}, and this atomos builds on Debian {} alone (decision 0044): a new Debian \
         is a port, and the atomos that builds on it the one to build with",
        if .0.is_empty() { "no Debian release its os-release names".to_owned() } else { format!("Debian {}", .0) },
        atomos_config::debian::RELEASE
    )]
    Debian(String),

    /// A stage went past its limit (decision 0051).
    #[error("{0}")]
    Overran(Box<crate::watchdog::Overran>),

    /// A step installs packages and the sandbox it needs cannot be made.
    #[error("the build sandbox, which a step that installs packages needs")]
    Sandbox(#[source] atomos_modulekit::sandbox::Refusal),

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

    /// The image is to hold packages only the project's consent for
    /// everything proprietary takes, and its project takes nothing
    /// proprietary (Q-521).
    #[error(transparent)]
    Proprietary(#[from] consent::Refusal),

    /// The package tooling could not be taken out (Q-402).
    #[error(transparent)]
    Tooling(#[from] tooling::Refusal),

    /// The UKI could not be written.
    #[error(transparent)]
    Output(#[from] crate::outputs::Error),

    /// The vault and the keyring could not be put into the image.
    #[error("putting the vault and the keyring into the image: {0}")]
    Vault(Box<rootfs::Error>),
    /// `atomos-pools` could not be put where the unit that creates a pool
    /// runs it (Q-370).
    #[error("putting atomos-pools into the image, which creates its pools: {0}")]
    Checker(Box<rootfs::Error>),

    /// The configuration has a pool and the build was handed no
    /// `atomos-pools` to create it with, or the build was handed one for a
    /// configuration that has none.
    #[error(
        "the configuration {}, and the build was handed {}",
        if *.0 { "has a pool" } else { "has no pool" },
        if *.0 { "no atomos-pools for it" } else { "an atomos-pools for it" }
    )]
    Pools(bool),

    /// `atomos-update` could not be put where the units that update the
    /// machine run it (decision 0067).
    #[error("putting atomos-update into the image, which writes its updates: {0}")]
    Updater(Box<rootfs::Error>),

    /// The project admits an administrator, who signs and pushes the
    /// machine's versions (decision 0098), and the build was handed no
    /// `atomos-update` to take them with, or the build was handed one for a
    /// machine that takes none.
    #[error(
        "the configuration {}, and the build was handed {}",
        if *.0 { "takes the versions an administrator pushes" } else { "takes no updates" },
        if *.0 { "no atomos-update for it" } else { "an atomos-update for it" }
    )]
    Update(bool),

    /// `atomos-feeds` could not be put where the unit that fetches the
    /// DNS threat feeds runs it (decision 0089).
    #[error("putting atomos-feeds into the image, which fetches its DNS threat feeds: {0}")]
    Fetcher(Box<rootfs::Error>),

    /// The configuration fetches feeds and the build was handed no
    /// `atomos-feeds` to fetch them with, or the build was handed one for a
    /// configuration that fetches none.
    #[error(
        "the configuration {}, and the build was handed {}",
        if *.0 { "fetches feeds" } else { "fetches no feeds" },
        if *.0 { "no atomos-feeds for it" } else { "an atomos-feeds for it" }
    )]
    Threats(bool),

    /// The project admits an administrator, who signs and pushes the
    /// machine's versions, and the build was handed nothing to sign the
    /// manifest of its version with, or the build was handed one for a
    /// machine that takes none (decision 0078).
    #[error(
        "the configuration {}, and the build was handed {}",
        if *.0 { "takes the versions an administrator pushes" } else { "takes no updates" },
        if *.0 {
            "no administrator's key to sign the manifest that proves its version with"
        } else {
            "a key to sign a manifest for it"
        }
    )]
    Proving(bool),

    /// The manifest that proves the version could not be signed (decision
    /// 0078).
    #[error("signing the manifest that proves the version")]
    Proof(#[source] crate::proof::Error),

    /// `atomos-ingress` could not be put where the unit that loads the XDP
    /// program runs it (decision 0086).
    #[error("putting atomos-ingress into the image, which loads its XDP program: {0}")]
    IngressLaid(Box<rootfs::Error>),

    /// The configuration has an interface to attach the XDP program to and
    /// the build was handed no `atomos-ingress` to load it with, or the build
    /// was handed one for a configuration that has none.
    #[error(
        "the configuration {}, and the build was handed {}",
        if *.0 { "attaches the XDP program to its interfaces" } else { "attaches no XDP program" },
        if *.0 { "no atomos-ingress for it" } else { "an atomos-ingress for it" }
    )]
    Ingress(bool),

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

    /// The configuration has a desktop session and the build was handed no
    /// atomos Desktop for it, or the build was handed one for a
    /// configuration that has none (Q-465).
    #[error(
        "the configuration {}, and the build was handed {}",
        if *.0 { "has a desktop session" } else { "has no desktop session" },
        if *.0 { "no atomos Desktop for it" } else { "the atomos Desktop for it" }
    )]
    Desktop(bool),

    /// The configuration keeps its domain by `DynDNS` and the build was handed
    /// no `atomos-dyndns` to keep it with, or the build was handed one for a
    /// configuration that does not.
    #[error(
        "the configuration {}, and the build was handed {}",
        if *.0 { "keeps its domain by DynDNS" } else { "has no dyndns block" },
        if *.0 { "no atomos-dyndns for it" } else { "an atomos-dyndns for it" }
    )]
    Dyndns(bool),

    /// The configuration ships its journal to the project's telemetry
    /// receiver and the build was handed no `atomos-node` to ship it with,
    /// or the build was handed one for a configuration that does not.
    #[error(
        "the configuration {}, and the build was handed {}",
        if *.0 { "ships its journal" } else { "ships no journal" },
        if *.0 { "no atomos-node for it" } else { "an atomos-node for it" }
    )]
    Node(bool),

    /// The configuration's vault opens at boot and the build was handed no
    /// vault to carry, or the build was handed one for a configuration whose
    /// vault does not.
    #[error(
        "the configuration's vault {}, and the build was handed {}",
        if *.0 { "opens at boot" } else { "is not opened at boot" },
        if *.0 { "no vault or keyring for it" } else { "a vault and a keyring for it" }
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
    /// `atomos-pools`, which creates the pools, for a configuration that has
    /// one (Q-370).
    pub pools: Option<&'a [u8]>,
    /// `atomos-update`, which writes a newer version into the free slot, for
    /// a machine of a project that admits an administrator, who signs and
    /// pushes its versions (decisions 0067 and 0098).
    pub update: Option<&'a [u8]>,
    /// `atomos-feeds`, which fetches the DNS threat feeds, for a machine
    /// whose resolver asks upstream (decision 0089).
    pub threats: Option<&'a [u8]>,
    /// What signs the manifest that proves the version, for a machine that
    /// takes updates: no UKI is laid without it (decision 0078).
    pub prover: Option<&'a dyn crate::proof::Prover>,
    /// `atomos-ingress`, which loads, pins and attaches the XDP ingress
    /// program, for a machine with an interface to attach it to (decision
    /// 0086).
    pub ingress: Option<&'a [u8]>,
    /// The atomos Manual's HTML, for a machine with a desktop session, where
    /// every app's Help opens its page (M12.16, Q-465).
    pub manual: Option<&'a crate::manual::Manual>,
    /// The atomos Desktop's programs and data, for a machine with a desktop
    /// session (M12.1, Q-465).
    pub desktop: Option<&'a crate::desktop::Desktop>,
    /// The vault and the keyring, for a configuration whose vault opens at boot
    /// (Q-115).
    pub vault: Option<deliver::Vaulted<'a>>,
    /// The variables the configuration was rendered with, for the record.
    pub variables: &'a [crate::variables::Filled],
    /// The machine's file, as its reader names it: where a finding that
    /// holds the build is said to be (decision 0154).
    pub file: &'a str,
    /// The commit the atomos that builds was built from, as it says it to
    /// `--version` -- `-dirty` after it where its tree could not be shown to
    /// be that commit -- for the record: none where it does not know it
    /// (decision 0068).
    pub commit: Option<&'a str>,
    /// The version asked for, written as one is, `20261209T0130Z`
    /// ([`crate::moment::of_version`]): the build's moment, to the minute,
    /// where none is (Q-325) -- two builds of one minute would be one
    /// version, which a test of an update cannot have.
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
}

impl std::fmt::Debug for Delivery<'_> {
    /// The init by its size, which is what a person reading it wants.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Delivery")
            .field("init", &format_args!("{} bytes", self.init.len()))
            .field(
                "pools",
                &format_args!("{} bytes", self.pools.map_or(0, <[u8]>::len)),
            )
            .field(
                "update",
                &format_args!("{} bytes", self.update.map_or(0, <[u8]>::len)),
            )
            .field(
                "threats",
                &format_args!("{} bytes", self.threats.map_or(0, <[u8]>::len)),
            )
            .field(
                "ingress",
                &format_args!("{} bytes", self.ingress.map_or(0, <[u8]>::len)),
            )
            .field("manual", &self.manual)
            .field("desktop", &self.desktop)
            .field("vault", &self.vault)
            .field("prover", &self.prover.is_some())
            .field("variables", &self.variables)
            .field("commit", &self.commit)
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
            (
                config
                    .vault
                    .as_ref()
                    .is_some_and(|vault| vault.value.unlock.value.opens_at_boot()),
                config.dyndns.is_some(),
                config.ships_its_journal(),
            ),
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
/// The build's moment, which is its version (Q-325) where no other is
/// asked for ([`Delivery::version`]), and with the version the boot loader
/// that starts the system from its slot, signed as the UKI is (decision
/// 0061).
fn booting(
    delivery: &Delivery<'_>,
    ingredients: &deliver::Ingredients,
) -> Result<(std::time::SystemTime, (String, Vec<u8>)), Error> {
    let moment = std::time::SystemTime::now();
    let loader = signed(delivery, ingredients.loader().to_vec())?;
    let version = delivery
        .version
        .map_or_else(|| crate::moment::versioned(moment), str::to_owned);
    Ok((moment, (version, loader)))
}

/// `bytes` signed with the build's db key (Q-137).
fn signed(delivery: &Delivery<'_>, bytes: Vec<u8>) -> Result<Vec<u8>, Error> {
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
        cache,
        prepared,
        at,
        watching,
    )?;
    // Before anything is packed: the kernel travels in the UKI's own section,
    // and a second copy inside the root filesystem is twelve megabytes of RAM
    // for the life of the machine.
    let kernel = progress::stage(watching, at.kernel, || {
        deliver::take_the_kernel(&mut assembled.rootfs).map_err(Error::from)
    })?;

    fit_out(config, &mut assembled.rootfs, delivery, at)?;

    // The last moment at which "this is what will ship" is a true statement:
    // every step has run, the vault is in, and nothing has been packed yet.
    progress::stage(watching, at.audit, || {
        audit::fit_to_ship(&assembled.rootfs).map_err(Error::from)
    })?;

    // What else is needed of the tree, taken before it is packed and let go.
    let packing = std::time::Instant::now();
    let (ingredients, release, packages) = progress::stage(watching, at.inventory, || {
        inventory(config, &assembled, &kernel, delivery.init)
    })?;
    // The inventory was the last reader of dpkg's database: the package
    // tooling goes, and the list of what the image carries is written in its
    // place (Q-402).
    let tooling = without_tooling(&mut assembled, &packages, watching, at)?;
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
        Some(atomos_config::warnings::Known::Tree),
    );
    atomos_config::warnings::held(delivery.file, config, &said)
        .map_err(|error| Error::Held(Box::new(error)))?;
    let entries = assembled.rootfs.len();

    let (moment, booting) = booting(delivery, &ingredients)?;
    let (root, mut system) = progress::stage(watching, at.pack, || {
        packed(config, &mut assembled, cache, booting)
    })?;
    let bootable = progress::stage(watching, at.boot, || {
        let bootable = bootable(
            config,
            &assembled,
            (ingredients, &kernel),
            delivery,
            &system,
        )?;
        // Signed last, whole: the signature covers every byte the firmware
        // loads -- the command line with the system's root hash on it
        // (Q-137, decision 0061).
        signed(delivery, bootable)
    })?;
    // What it needs of a machine's hardware: recorded, and signed with it.
    let requirements = manifest::needed(config, &bootable);
    // And its version proven, for a machine that takes updates, before any
    // disk lays the UKI (decision 0078).
    system.proof = proven(config, delivery.prover, &system, (&bootable, &requirements))?;
    tracing::info!(
        "packed: {entries} paths into a root filesystem of {} bytes and an image of {} bytes, in \
         {:.1?}",
        root,
        bootable.len(),
        packing.elapsed()
    );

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
        (packages, tooling),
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
    })
}

/// The manifest that proves `system`'s version, its UKI `uki`, signed by
/// `prover` -- for a machine that takes updates, and for no other.
///
/// # Errors
///
/// [`Error::Proving`] where the prover handed and the machine do not agree,
/// and [`Error::Proof`] where it could not sign.
fn proven(
    config: &Config,
    prover: Option<&dyn crate::proof::Prover>,
    system: &System,
    (uki, requirements): (&[u8], &atomos_hardware::requirements::Requirements),
) -> Result<Option<String>, Error> {
    let prover = match (config.published.is_some(), prover) {
        (true, Some(prover)) => prover,
        (false, None) => return Ok(None),
        (takes, _) => return Err(Error::Proving(takes)),
    };
    prover
        .proof(&crate::proof::Built {
            version: &system.version,
            root_hash: system.verity.verity.root,
            system: &system.image,
            verity: &system.verity.partition,
            uki,
            requirements,
        })
        .map(Some)
        .map_err(Error::Proof)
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
    /// The version: the build's moment, to the minute (Q-325).
    pub version: String,
    /// systemd-boot, signed where the UKI is.
    pub loader: Vec<u8>,
    /// The manifest an administrator signed for the version, for a machine
    /// that takes updates (decision 0078): written beside the images, and
    /// laid beside the UKI on every disk the installer writes from them.
    pub proof: Option<String>,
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
            proof: self.proof.as_deref().map(str::as_bytes),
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
    let tree = bootstrap::tree(&assembled.rootfs)?;
    // Every block found in the cache rather than compressed again when the
    // tree is the one packed last time — most of a warm build (Q-028).
    let zstd = Zstd::default();
    let compressor = cache.remembering(&zstd, zstd.to_string());
    let mut image = Vec::new();
    let root = squashfs::append(&tree, &mut image, &compressor)?;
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
    assembled: &Assembled,
    (ingredients, kernel): (deliver::Ingredients, &deliver::Kernel),
    delivery: &Delivery<'_>,
    system: &System,
) -> Result<Vec<u8>, Error> {
    let derived = expectations::derive(config);
    let claims = expectations::wire::write(&derived);
    let breakers = expectations::wire::breakers(&derived);
    let networks = expectations::wire::networks(config);
    let world = expectations::wire::world(config);
    let named = system.verity.verity.cmdline();
    deliver::bootable(
        ingredients,
        kernel,
        delivery.init,
        assembled
            .rescue
            .as_ref()
            .map(|shell| shell.program.as_slice()),
        deliver::Booted {
            virtual_machine: config.target.value == Target::Vm,
            screen: config.desktop.is_some(),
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
/// before the UKI is made, naming both sizes. The salt and the superblock's
/// UUID are the configuration's, derived, never drawn: the same build is the
/// same partition (§13).
fn slotted(
    config: &Config,
    mut image: Vec<u8>,
    (version, loader): (String, Vec<u8>),
) -> Result<System, Error> {
    use atomos_image::verity;
    image.resize(image.len().next_multiple_of(verity::BLOCK), 0);
    let derived =
        |role: &str| crate::keys::digest(format!("atomos:{}:{role}", config.name.value).as_bytes());
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(&derived("verity uuid")[..16]);
    let verity = verity::write(&image, derived("verity salt"), uuid)?;
    atomos_image::disk::holds(image.len() as u64, verity.partition.len() as u64)
        .map_err(Error::Slot)?;
    Ok(System {
        image,
        verity,
        version,
        loader,
        proof: None,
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
    (packages, tooling): (Vec<manifest::Package>, manifest::Tooling),
) -> Manifest {
    Manifest {
        commit: delivery.commit.map(str::to_owned),
        release: release.to_owned(),
        archive: manifest::Archive::of(&assembled.upstream),
        variables: delivery
            .variables
            .iter()
            .map(|filled| manifest::Variable {
                name: filled.name.clone(),
                from: filled.from.clone(),
                value: filled.value.clone(),
            })
            .collect(),
        steps: assembled
            .plan
            .steps
            .iter()
            .zip(&assembled.report.from_cache)
            .map(|(planned, from_cache)| manifest::Step {
                module: planned.module,
                summary: planned.step.summary.clone(),
                key: planned.key.to_string(),
                from_cache: *from_cache,
            })
            .collect(),
        packages,
        tooling,
        initramfs: assembled
            .rescue
            .iter()
            .map(|shell| shell.package.clone())
            .collect(),
        warnings: said
            .iter()
            .map(|said| manifest::Warning {
                id: said.warning.id(),
                text: said.warning.text.clone(),
                subject: said.warning.subject.clone(),
                acknowledged: said.because.clone(),
            })
            .collect(),
        ..Manifest::of(config, (moment, version), uki, outputs)
    }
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
    told
}

/// What else is needed of the tree before it is packed: what the UKI is
/// made of -- the early microcode where the machine takes it -- the Debian
/// release, and every package installed, held to the project's consent.
fn inventory(
    config: &Config,
    assembled: &Assembled,
    kernel: &deliver::Kernel,
    init: &[u8],
) -> Result<(deliver::Ingredients, String, Vec<manifest::Package>), Error> {
    let ingredients = deliver::ingredients(
        &assembled.rootfs,
        kernel,
        init,
        atomos_config::proprietary::parts(config).microcode_and_firmware,
    )?;
    let release = debian(&assembled.rootfs)?;
    let packages = manifest::installed(
        &assembled.rootfs,
        &assembled.catalogue,
        &assembled.report.built,
    );
    consent::held(config, &assembled.catalogue, &packages)?;
    Ok((ingredients, release, packages))
}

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
    let ids: Vec<(&str, u32)> = passwd
        .lines()
        .filter_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?;
            Some((name, fields.nth(1)?.parse().ok()?))
        })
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
        let warning = Warning::new(
            &warnings::ACCOUNT_ID_HELD_BY_THE_IMAGE,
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

/// The Debian the image is, out of its own `os-release`: the one this
/// atomos builds on, or refused (round 15's 3.5, decision 0044).
fn debian(rootfs: &Rootfs) -> Result<String, Error> {
    let release = codename(rootfs);
    if release == atomos_config::debian::RELEASE {
        Ok(release)
    } else {
        Err(Error::Debian(release))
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

/// The codename the image says it is, out of its own `os-release`.
fn codename(rootfs: &Rootfs) -> String {
    rootfs
        .read("/usr/lib/os-release")
        .map(String::from_utf8_lossy)
        .and_then(|text| {
            text.lines()
                .find_map(|line| line.strip_prefix("VERSION_CODENAME="))
                .map(|codename| codename.trim().trim_matches('"').to_owned())
        })
        .unwrap_or_default()
}

/// What goes into the image once its steps have run and its kernel is out:
/// `atomos-pools`, for a machine with a pool, `atomos-update`, for one an
/// administrator pushes versions to, `atomos-feeds`, for one that fetches
/// feeds, `atomos-ingress`, for one with an interface to attach the XDP program
/// to, the atomos Manual and the atomos Desktop -- the Clocks' alarms among
/// its programs -- for one with a desktop session, and the vault and the
/// keyring, for a vault that opens at boot.
fn fit_out(
    config: &Config,
    rootfs: &mut Rootfs,
    delivery: &Delivery<'_>,
    at: &progress::At,
) -> Result<(), Error> {
    checker_written(config, rootfs, delivery.pools)?;
    crate::updater::written(config, rootfs, delivery.update)?;
    crate::fetcher::written(config, rootfs, delivery.threats)?;
    crate::ingress::written(config, rootfs, delivery.ingress)?;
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

/// `atomos-pools` written where the unit that creates a pool asks it
/// whether every member is there and empty (Q-370), for a machine with a
/// pool: as root's alone to run, and linked against the image's own
/// libraries (decision 0039), or the build stops here rather than the
/// machine at its first start. Nothing for a machine without one; a program
/// handed for the one and missing for the other is the caller's mistake,
/// said.
fn checker_written(
    config: &Config,
    rootfs: &mut Rootfs,
    pools: Option<&[u8]>,
) -> Result<(), Error> {
    let program = match (config.is_persistent(), pools) {
        (true, Some(program)) => program,
        (false, None) => return Ok(()),
        (has, _) => return Err(Error::Pools(has)),
    };
    deliver::loadable(rootfs, program, "atomos-pools")?;
    rootfs
        .write(atomos_config::schema::storage::CHECKER, program, 0o700)
        .map_err(|error| Error::Checker(Box::new(error)))
}

/// Where the image carries the units atomos writes.
pub(crate) const UNITS: &str = "/etc/systemd/system";

/// Puts the vault into the image, with the keyring that opens it at boot and
/// the unit that runs it (Q-115).
///
/// The unit is written here rather than through the unit module: the keyring
/// runs as root -- it holds the vault's keys, and answers NetworkManager,
/// which is root (Q-120) -- and the unit module offers no root service, on
/// purpose (§12). It is confined by what it is written with instead: no
/// capability, no network but a Unix socket, the file system read-only but
/// for the one directory a question for the passphrase goes in, and no core
/// dump, which would be the keys on a disk.
fn fit_the_vault(
    config: &Config,
    rootfs: &mut Rootfs,
    vaulted: deliver::Vaulted<'_>,
) -> Result<(), Error> {
    let tree = |error: rootfs::Error| Error::Vault(Box::new(error));
    let Some(way) = config.vault.as_ref().map(|vault| vault.value.unlock.value) else {
        return Err(Error::Vaulting(false));
    };
    // Linked against the image's own libraries (decision 0039): the image has
    // them, or the build stops here rather than the machine at boot.
    deliver::loadable(rootfs, vaulted.keyring, "atomos-keyring")?;
    rootfs
        .write(KEYRING, vaulted.keyring, 0o755)
        .map_err(tree)?;
    // The program that keeps the domain, whose secret the keyring gives it.
    match (vaulted.dyndns, config.dyndns.is_some()) {
        (Some(program), true) => {
            deliver::loadable(rootfs, program, "atomos-dyndns")?;
            rootfs
                .write(atomos_config::schema::dyndns::PROGRAM, program, 0o755)
                .map_err(tree)?;
        }
        (None, false) => {}
        (_, keeps) => return Err(Error::Dyndns(keeps)),
    }
    // The program that ships the journal, whose certificate the keyring
    // gives it.
    match (vaulted.node, config.ships_its_journal()) {
        (Some(program), true) => {
            deliver::loadable(rootfs, program, "atomos-node")?;
            rootfs
                .write(atomos_config::schema::telemetry::PROGRAM, program, 0o755)
                .map_err(tree)?;
        }
        (None, false) => {}
        (_, ships) => return Err(Error::Node(ships)),
    }
    // Root's alone: the entries are sealed, and the names are nobody else's
    // business either.
    rootfs
        .write(VAULT, vaulted.vault.as_bytes(), 0o600)
        .map_err(tree)?;
    let runtime = config.runtime_vault_pool();
    if let Some(pool) = runtime {
        keep_on(rootfs, &pool.name.value, config.early_key_pool().is_some()).map_err(tree)?;
    }
    early_written(config, way, rootfs).map_err(tree)?;
    rootfs
        .write(
            KEYRING_UNIT,
            keyring_unit(way, runtime.is_some()).as_bytes(),
            0o644,
        )
        .map_err(tree)?;
    rootfs
        .link(
            "/etc/systemd/system/multi-user.target.wants/atomos-keyring.service",
            KEYRING_UNIT,
        )
        .map_err(tree)?;
    if way == atomos_config::schema::vault::Unlock::Passphrase {
        rootfs
            .write(SERIAL_ASKING, SERIAL_ASKING_UNIT.as_bytes(), 0o644)
            .map_err(tree)?;
        rootfs
            .link(
                "/etc/systemd/system/atomos-keyring.service.wants/atomos-ask-password-serial.service",
                SERIAL_ASKING,
            )
            .map_err(tree)?;
    }
    Ok(())
}

/// The runtime vault's place (Q-128): a directory root's alone, and in it
/// the mount of its dataset of the pool `pool`, at boot, once the pool is
/// imported -- by its unit, which has a time limit of its own (decision
/// 0054) -- and, where the pool is `encrypted`, once its early key is loaded
/// (Q-399): never a key the vault derives, which the keyring the mount is
/// for gives.
fn keep_on(rootfs: &mut Rootfs, pool: &str, encrypted: bool) -> Result<(), rootfs::Error> {
    use atomos_config::schema::mounts::escaped_path;
    use atomos_config::schema::storage::{EARLY_KEY_UNIT, dataset, import_unit};
    use atomos_config::schema::vault::{RUNTIME_DATASET, RUNTIME_DIRECTORY, RUNTIME_MOUNT};
    rootfs.directory(RUNTIME_DIRECTORY, 0o700, rootfs::Owner::ROOT)?;
    rootfs.directory(RUNTIME_MOUNT, 0o700, rootfs::Owner::ROOT)?;
    let mount = format!("{}.mount", escaped_path(RUNTIME_MOUNT));
    let imported = if encrypted {
        format!("{} {EARLY_KEY_UNIT}", import_unit(pool))
    } else {
        import_unit(pool)
    };
    rootfs.write(
        &format!("/etc/systemd/system/{mount}"),
        format!(
            "[Unit]\n\
             Description=This machine's runtime vault, on its first pool (Q-128)\n\
             Requires={imported}\n\
             After={imported}\n\
             \n\
             [Mount]\n\
             What={}\n\
             Where={RUNTIME_MOUNT}\n\
             Type=zfs\n\
             Options=nodev,nosuid,noexec\n\
             TimeoutSec=10s\n\
             \n\
             [Install]\n\
             WantedBy=local-fs.target\n",
            dataset(pool, RUNTIME_DATASET)
        )
        .as_bytes(),
        0o644,
    )?;
    rootfs.link(
        &format!("/etc/systemd/system/local-fs.target.wants/{mount}"),
        &format!("../{mount}"),
    )
}

/// The early unit, where the first pool is encrypted (Q-399): the early key
/// opened `way`, the way the vault is, before the local filesystems are
/// mounted. Nothing where it is plain.
fn early_written(
    config: &Config,
    way: atomos_config::schema::vault::Unlock,
    rootfs: &mut Rootfs,
) -> Result<(), rootfs::Error> {
    match config.early_key_pool() {
        Some(pool) => rootfs.write(
            EARLY_UNIT_FILE,
            early_unit(way, &pool.name.value).as_bytes(),
            0o644,
        ),
        None => Ok(()),
    }
}

/// The early unit (Q-399): `atomos-keyring early`, opening the early key
/// the pool `pool` keeps sealed the way the vault opens -- `way` -- before
/// the local filesystems are mounted, and giving it to the unit that loads
/// it, and the passphrase a person typed to the keyring.
///
/// Written here, as the keyring's is, for the same reason: it runs as root,
/// holding a key, which the unit module offers no service to do (§12). It is
/// confined as the keyring is, with what it needs beside: the one device
/// `zfs get` reads the sealed key through, before the program starts, into
/// a runtime directory of its own. Ready once the key is open; a key that
/// does not open stops the machine, the reason on its console, as a vault
/// that does not open does (decision 0031): no other way, and no retry.
fn early_unit(way: atomos_config::schema::vault::Unlock, pool: &str) -> String {
    use atomos_config::accounts::MACHINE_PIDS;
    use atomos_config::schema::storage::{EARLY_KEY_PROPERTY, EARLY_KEY_UNIT, import_unit};
    use atomos_config::schema::vault::{EARLY_SEALED, Unlock};
    let (credential, questions, patience) = match way {
        // The passphrase the hypervisor passed: no person, so a time limit
        // of its own -- the derivation, with room.
        Unlock::Hypervisor => ("ImportCredential=atomos.vault\n", "", "1min"),
        // A person at the console may be a while, as for the vault.
        _ => ("", "ReadWritePaths=/run/systemd/ask-password\n", "infinity"),
    };
    let imported = import_unit(pool);
    format!(
        "[Unit]\n\
         Description=Open this machine's early key, which its vault needs first (Q-399)\n\
         DefaultDependencies=no\n\
         Requires={imported}\n\
         After={imported}\n\
         Before={EARLY_KEY_UNIT}\n\
         # A key that does not open is never worked around: the machine stops,\n\
         # with the reason on its console.\n\
         FailureAction=halt\n\
         \n\
         [Service]\n\
         Type=notify\n\
         NotifyAccess=main\n\
         # The early key as the pool keeps it, sealed: never the key itself.\n\
         ExecStartPre=/bin/sh -c '/usr/sbin/zfs get -H -o value {EARLY_KEY_PROPERTY} {pool} > \
         {EARLY_SEALED}'\n\
         ExecStart={KEYRING} early {way} {EARLY_SEALED}\n\
         {credential}\
         TimeoutStartSec={patience}\n\
         StandardError=journal+console\n\
         RuntimeDirectory=atomos-early\n\
         RuntimeDirectoryMode=0700\n\
         UMask=0077\n\
         LimitCORE=0\n\
         {MACHINE_PIDS}=it reads which unit asks it for the early key from /proc/<pid>, by the \
         number the kernel gives the process that asks\n\
         ProtectSystem=strict\n\
         {questions}\
         ProtectHome=yes\n\
         # /dev/zfs alone of the devices, which zfs get reads the pool through.\n\
         DevicePolicy=closed\n\
         DeviceAllow=/dev/zfs rw\n\
         PrivateNetwork=yes\n\
         IPAddressDeny=any\n\
         ProcSubset=pid\n\
         ProtectKernelTunables=yes\n\
         ProtectKernelModules=yes\n\
         ProtectKernelLogs=yes\n\
         ProtectControlGroups=yes\n\
         ProtectClock=yes\n\
         ProtectHostname=yes\n\
         RestrictAddressFamilies=AF_UNIX\n\
         RestrictNamespaces=yes\n\
         RestrictRealtime=yes\n\
         RestrictSUIDSGID=yes\n\
         LockPersonality=yes\n\
         MemoryDenyWriteExecute=yes\n\
         NoNewPrivileges=yes\n\
         CapabilityBoundingSet=\n\
         SystemCallArchitectures=native\n\
         SystemCallFilter=@system-service\n\
         SystemCallFilter=~@privileged @resources\n",
        way = way.word(),
    )
}

/// The keyring's unit, opening the vault `way` -- and the runtime vault where
/// the machine keeps one.
fn keyring_unit(way: atomos_config::schema::vault::Unlock, runtime: bool) -> String {
    use atomos_config::accounts::MACHINE_PIDS;
    use atomos_config::schema::mounts::escaped_path;
    use atomos_config::schema::vault::{RUNTIME_MOUNT, Unlock};
    let (credential, questions) = match way {
        // The passphrase the hypervisor passed, which systemd imports from
        // it at boot (SMBIOS type 11) and hands the keyring alone.
        Unlock::Hypervisor => ("ImportCredential=atomos.vault\n", ""),
        // A question for the password agents, in the one directory the keyring
        // may write to.
        _ => ("", "ReadWritePaths=/run/systemd/ask-password\n"),
    };
    // The runtime vault's mount, waited for and wanted -- not required: a
    // pool that is not there leaves the keyring its directory, which it reads
    // as no pool and says so, rather than a machine that stops.
    let (after, kept, writes) = if runtime {
        let mount = escaped_path(RUNTIME_MOUNT);
        (
            format!("After={mount}.mount\nWants={mount}.mount\n"),
            format!(" {RUNTIME_MOUNT}"),
            format!("ReadWritePaths=-{RUNTIME_MOUNT}\n"),
        )
    } else {
        (String::new(), String::new(), String::new())
    };
    format!(
        "[Unit]\n\
         Description=Open this machine's vault and hold it\n\
         # Before anything that needs a secret: NetworkManager asks it for two.\n\
         Before=NetworkManager.service network-pre.target\n\
         {after}\
         \n\
         [Service]\n\
         Type=notify\n\
         NotifyAccess=main\n\
         ExecStart={KEYRING} {way}{kept}\n\
         {credential}\
         # A person at the console may be a while.\n\
         TimeoutStartSec=infinity\n\
         # A vault that does not open is never worked around: the machine stops,\n\
         # with the reason on its console.\n\
         FailureAction=halt\n\
         StandardError=journal+console\n\
         RuntimeDirectory=atomos-keyring\n\
         RuntimeDirectoryMode=0700\n\
         {MACHINE_PIDS}=it reads which unit asks it from /proc/<pid>, by the number the kernel \
         gives the process that asks\n\
         UMask=0077\n\
         LimitCORE=0\n\
         ProtectSystem=strict\n\
         {questions}\
         {writes}\
         ProtectHome=yes\n\
         PrivateTmp=yes\n\
         PrivateDevices=yes\n\
         PrivateNetwork=yes\n\
         # And no address at all, said where systemd scores it.\n\
         IPAddressDeny=any\n\
         # Of /proc, the processes alone: it reads a caller's cgroup there to\n\
         # know which unit asks. Not ProtectProc=, which leaves root unaffected\n\
         # (systemd.exec(5)) and would buy a score and no protection; nor\n\
         # PrivateUsers=, under which every caller but root reads as nobody.\n\
         ProcSubset=pid\n\
         ProtectKernelTunables=yes\n\
         ProtectKernelModules=yes\n\
         ProtectKernelLogs=yes\n\
         ProtectControlGroups=yes\n\
         ProtectClock=yes\n\
         ProtectHostname=yes\n\
         RestrictAddressFamilies=AF_UNIX\n\
         RestrictNamespaces=yes\n\
         RestrictRealtime=yes\n\
         RestrictSUIDSGID=yes\n\
         LockPersonality=yes\n\
         MemoryDenyWriteExecute=yes\n\
         NoNewPrivileges=yes\n\
         CapabilityBoundingSet=\n\
         SystemCallArchitectures=native\n\
         SystemCallFilter=@system-service\n\
         SystemCallFilter=~@privileged @resources\n\
         \n\
         [Install]\n\
         WantedBy=multi-user.target\n",
        way = way.word(),
    )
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
        .zip(&report.from_cache)
        .any(|(planned, from_cache)| planned.installs && *from_cache);
    (served && *upstream == Asked::Nothing).then(|| {
        Warning::new(
            &warnings::PACKAGES_NOT_CHECKED,
            "a step that installs packages was taken from the cache, and no module said what it \
             installs from, so whether the archive has changed since was not checked. The \
             packages are as of the build that kept the step; `--fresh` installs today's",
        )
    })
}

/// The unit that puts every console back on the screen: once, as root --
/// the framebuffer's device is root's and the video group's -- and nothing
/// else a root process could do, for the call asks no capability. Without
/// the default dependencies, so that emergency mode, which runs where the
/// boot's own units failed, starts it all the same.
pub(crate) fn consoles_unit() -> String {
    use atomos_config::schema::desktop::{CONSOLES_PROGRAM, CONSOLES_WORD};
    format!(
        "[Unit]\n\
         Description=Put every console back on the screen\n\
         # Started by a failure of a machine whose kernel line keeps the consoles\n\
         # off the screen (decision 0269): emergency and rescue mode, and the\n\
         # desktop's session once it failed for good.\n\
         DefaultDependencies=no\n\
         \n\
         [Service]\n\
         Type=oneshot\n\
         ExecStart={CONSOLES_PROGRAM} {CONSOLES_WORD}\n\
         StandardError=journal+console\n\
         UMask=0077\n\
         LimitCORE=0\n\
         DevicePolicy=closed\n\
         DeviceAllow=/dev/fb0 w\n\
         ProtectSystem=strict\n\
         ProtectHome=yes\n\
         PrivateTmp=yes\n\
         PrivateNetwork=yes\n\
         IPAddressDeny=any\n\
         # The first process of a PID namespace of its own, and of /proc the\n\
         # processes alone: it reads nothing of another's (section 12b).\n\
         PrivatePIDs=yes\n\
         ProcSubset=pid\n\
         ProtectKernelTunables=yes\n\
         ProtectKernelModules=yes\n\
         ProtectKernelLogs=yes\n\
         ProtectControlGroups=yes\n\
         ProtectClock=yes\n\
         ProtectHostname=yes\n\
         RestrictAddressFamilies=AF_UNIX\n\
         RestrictNamespaces=yes\n\
         RestrictRealtime=yes\n\
         RestrictSUIDSGID=yes\n\
         LockPersonality=yes\n\
         MemoryDenyWriteExecute=yes\n\
         NoNewPrivileges=yes\n\
         CapabilityBoundingSet=\n\
         SystemCallArchitectures=native\n\
         SystemCallFilter=@system-service\n\
         SystemCallFilter=~@privileged @resources\n"
    )
}

/// What is laid over emergency and rescue mode's units
/// (`crate::desktop::consoles_written`): the consoles' unit,
/// `atomos-consoles.service`, started before the shell.
pub(crate) fn consoles_drop_in() -> String {
    use atomos_config::schema::desktop::CONSOLES_UNIT;
    format!(
        "[Unit]\n\
         # The consoles on the screen first (decision 0269): the shell's prompt,\n\
         # and every word before it, are read there.\n\
         Wants={CONSOLES_UNIT}\n\
         After={CONSOLES_UNIT}\n"
    )
}

/// Where the image carries the keyring that opens the vault and holds it.
const KEYRING: &str = atomos_config::schema::vault::PROGRAM;

/// And the vault, as it was written.
const VAULT: &str = atomos_config::schema::vault::CARRIED;

/// The keyring's unit.
const KEYRING_UNIT: &str = "/etc/systemd/system/atomos-keyring.service";

/// The early unit's (Q-399): [`atomos_config::schema::vault::EARLY_UNIT`].
const EARLY_UNIT_FILE: &str = "/etc/systemd/system/atomos-early-unlock.service";

/// Where the unit goes that asks for the passphrase on the serial line too.
const SERIAL_ASKING: &str = "/etc/systemd/system/atomos-ask-password-serial.service";

/// The serial line's password agent, systemd's own, beside the console's
/// (Q-115). Where the kernel's console is the serial line -- a virtual
/// machine's, a test's -- the console's agent already asks there, and two on
/// one line would ask twice.
const SERIAL_ASKING_UNIT: &str = "[Unit]\n\
     Description=Ask for passwords on the serial line as well as the console\n\
     ConditionKernelCommandLine=!console=ttyS0\n\
     ConditionPathExists=/dev/ttyS0\n\
     \n\
     [Service]\n\
     ExecStart=/usr/bin/systemd-tty-ask-password-agent --watch --console=/dev/ttyS0\n\
     X-AtomosMachinePIDs=it asks whether the process behind a question is still there, by \
     the number the question gives\n";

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
    let (assembled, overran) =
        crate::watchdog::within(stages.bounds(), (progress, sandbox), None, |watching| {
            assembled(
                (config, registry, sources),
                (sandbox, signer),
                cache,
                prepared,
                stages.at(),
                watching,
            )
        });
    overran.map_or(assembled, |overran| Err(Error::Overran(Box::new(overran))))
}

/// Say to whoever watches what each step that installs packages may take
/// besides its own limit: what they weigh, what an earlier step installs
/// counted there (decision 0051). `first` is the first step's stage.
///
/// The first step that installs is allowed besides every package of the
/// root: it is laid before anything else is installed (Q-375), by whichever
/// step that is -- the apt module's own, in every image this project builds.
fn allowed(
    plan: &plan::Plan,
    (catalogue, root): (&crate::index::Catalogue, &[String]),
    progress: &dyn Progress,
    first: usize,
) {
    let mut counted = std::collections::BTreeSet::new();
    let mut laid = Some(root);
    for (index, planned) in plan.steps.iter().enumerate() {
        let root = planned
            .installs
            .then(|| laid.take())
            .flatten()
            .unwrap_or_default();
        let installs = planned.step.installs.iter().chain(root).map(String::as_str);
        let weight = catalogue.weight(installs, crate::rescue::ARCHITECTURE, &mut counted);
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
    }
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

/// The packages every root is laid from, by name, as `universe` resolves
/// them: none where it does not resolve them.
fn root_names(universe: &crate::resolve::Universe<'_>) -> Vec<String> {
    crate::resolve::root(universe).map_or_else(
        |_| Vec::new(),
        |root| root.all().map(|chosen| chosen.name.clone()).collect(),
    )
}

/// [`assemble`], with the plan already derived and every stage's place known.
fn assembled(
    (config, registry, sources): (&Config, &Registry, &Sources),
    (sandbox, signer): (&dyn Sandbox, &crate::secure_boot::Signer),
    cache: &Cache,
    mut prepared: Prepared,
    at: &At,
    progress: &dyn Progress,
) -> Result<Assembled, Error> {
    let (recorded, locking) = (prepared.recorded.take(), prepared.locking.take());
    let fetcher = prepared.fetcher.take().unwrap_or_default();
    let Prepared {
        material,
        plan,
        aux,
        ..
    } = prepared;
    let from_source = builds_from_source(&plan, registry);
    // Before the archive is asked: a build whose first package step cannot
    // run should say so before anything is downloaded (§13: both paths).
    if let Some(stage) = at.sandbox {
        progress::stage(progress, stage, || sandbox.ready().map_err(Error::Sandbox))?;
    }

    // Every root is laid from nothing (Q-375): what the steps make is all
    // there is, and from the first step that installs packages on, it is
    // kept under the state of the archive too -- asked only when some step
    // does install (Q-079).
    let mut rootfs = Rootfs::new();
    let fetch = crate::supply::files_from(&fetcher);
    let mut supply = crate::supply::supplied(
        (recorded.as_ref(), locking.as_ref()),
        (registry, cache),
        &plan,
        &fetch,
        (
            progress,
            crate::supply::Stages {
                release: at.release,
                indexes: at.indexes,
            },
        ),
    )?;
    // From where this build takes what it installs: the archive, or the
    // imports of snapshot.debian.org a record's state is in.
    let fetch = |url: &str| supply.origin.fetch(url, &fetch);
    // What the resolver reads of the indexes: each package's one candidate.
    let universe = crate::resolve::Universe::of(&supply.catalogue);
    let root = root_names(&universe);
    allowed(&plan, (&supply.catalogue, &root), progress, at.steps);
    // What the steps would install, held to the project's consent before
    // the first of them runs -- what they did install is held again once
    // they have.
    consent::ahead(config, &plan, (&supply.catalogue, &universe))?;
    let (rescue, no_rescue, rescue_unkept) = progress::stage(progress, at.rescue, || {
        Ok::<_, Error>(rescue_shell(&supply.catalogue, cache, &fetch))
    })?;
    supply.unkept.extend(rescue_unkept);
    let cache = match supply.upstream {
        Asked::Nothing => cache.clone(),
        _ => cache.beyond(supply.upstream.state()),
    };
    let downloaded = crate::supply::downloads_from(&fetcher);
    let fetching = crate::download::Fetching::new(&cache, (&downloaded, &fetcher));
    let taken = (locking.as_ref(), &fetching);
    let (plan, pins) = pinned((config, registry), (plan, aux), taken, at, progress)?;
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
    ahead((&plan, registry), (&cache, sandbox), &supplies);
    let started = std::time::Instant::now();
    let mut report = run::watched(
        &plan,
        registry,
        &mut rootfs,
        sources,
        (sandbox, Some(&supplies)),
        &cache,
        &Shifted {
            first: at.steps,
            to: progress,
        },
    )
    .map_err(Box::new)?;
    // What the resolver read of the indexes is done with: the indexes go on.
    drop(universe);
    let tree = (&rootfs, report.built.as_slice());
    crate::recorded::held(recorded.as_ref(), tree, &supply.catalogue, rescue.as_ref())?;
    let shipped = (&supply.catalogue, rescue.as_ref());
    let lock = crate::lock::held(locking.as_ref(), tree, shipped, (&supply.upstream, &pins))?;
    tracing::info!("{}", steps_said(&report, started.elapsed()));
    // What this build could not keep before its steps ran goes with what its
    // steps could not keep: one list, said in one place.
    report.unstored.splice(0..0, supply.unkept);

    let warnings = atomos_config::warnings::of_the_configuration(config)
        .into_iter()
        .chain(supply.upstream.warning())
        .chain(supply.behind)
        .chain(supply.unread)
        .chain(no_rescue)
        .chain(crate::recorded::warning(recorded.as_ref()))
        .chain(unchecked(&plan, &report, &supply.upstream))
        .chain(crate::disabled::notices(config, &plan, registry, &rootfs))
        .collect();

    Ok(Assembled {
        report,
        upstream: supply.upstream,
        rescue,
        catalogue: supply.catalogue,
        warnings,
        plan,
        lock,
        rootfs,
        material,
        fetched: fetcher.totals(),
    })
}

/// Ask for every package the steps of `plan` that will run install, ahead
/// of the first of them ([`crate::supply::ahead`]), into the pool the
/// sandbox keeps -- none for a sandbox that keeps no pool, or a plan whose
/// every step is kept: fetched at once while the steps before them run.
fn ahead(
    (plan, registry): (&plan::Plan, &Registry),
    (cache, sandbox): (&Cache, &dyn Sandbox),
    supplies: &run::Supplies<'_>,
) {
    let Some(pool) = sandbox.kept_packages() else {
        return;
    };
    let first = run::first_to_run(plan, registry, cache, Some(supplies));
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
        crate::download::pinned((config, registry), (&plan, aux), locking, fetching, now)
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

/// The rescue shell the initramfs carries, or why it carries none.
fn rescue_shell(
    catalogue: &crate::index::Catalogue,
    cache: &Cache,
    fetch: upstream::Fetch<'_>,
) -> (
    Option<crate::rescue::Shell>,
    Option<Warning>,
    Option<crate::store::Unstored>,
) {
    match crate::rescue::shell(catalogue, cache, fetch) {
        Ok((shell, unkept)) => (Some(shell), None, unkept),
        Err(error) => (
            None,
            Some(Warning::new(
                &warnings::NO_RESCUE_SHELL,
                format!(
                    "the initramfs carries no rescue shell ({}): `atomos.rescue` on this \
                     image's command line would find nothing to start",
                    atomos_error::said(&error)
                ),
            )),
            None,
        ),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_machine_that_takes_updates_has_its_version_proven_and_no_other() {
        // Decision 0078: signed once the UKI is, over the UKI's bytes, the
        // version, the root hash and the parts; laid with the system; and a
        // build handed no prover for a machine that takes updates, or one
        // for a machine that takes none, refused.
        use crate::proof::{Built, Error as Unsigned, Prover};

        struct Proving;
        impl Prover for Proving {
            fn proof(&self, built: &Built<'_>) -> Result<String, Unsigned> {
                Ok(format!(
                    "{} {} {} {} {} {}",
                    built.version,
                    hex::encode(built.root_hash),
                    built.system.len(),
                    built.verity.len(),
                    String::from_utf8_lossy(built.uki),
                    built.requirements.minimum.cores
                ))
            }
        }
        struct Refusing;
        impl Prover for Refusing {
            fn proof(&self, _: &Built<'_>) -> Result<String, Unsigned> {
                Err("the key expired".into())
            }
        }

        let mut config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
        let system = super::slotted(
            &config,
            vec![1; atomos_image::verity::BLOCK],
            ("20261214T0517Z".to_owned(), b"MZ".to_vec()),
        )
        .expect("slotted");
        assert_eq!(system.proof, None);
        // What the version needs of a machine's hardware is signed with it.
        let requirements = atomos_hardware::requirements::Requirements::new(
            &atomos_hardware::requirements::Level {
                cores: 3,
                ..atomos_hardware::requirements::Level::default()
            },
            &atomos_hardware::requirements::Level::default(),
        );
        let proven = |config: &atomos_config::schema::Config, prover: Option<&dyn Prover>| {
            super::proven(config, prover, &system, (b"MZ, the UKI", &requirements))
        };
        assert_eq!(proven(&config, None).expect("none asked"), None);
        let refused = proven(&config, Some(&Proving)).expect_err("takes none");
        assert!(
            matches!(refused, super::Error::Proving(false)),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(
            refused.to_string(),
            "the configuration takes no updates, and the build was handed a key to sign a \
             manifest for it"
        );

        config.published = Some(atomos_config::schema::update::Published {
            project: "office".to_owned(),
            at: atomos_config::error::Location { line: 1, column: 1 },
            administrators: Vec::new(),
            recovery: None,
            brake: atomos_brake::limits::Limits::default(),
        });
        let proof = proven(&config, Some(&Proving))
            .expect("proven")
            .expect("a manifest");
        assert_eq!(
            proof,
            format!(
                "20261214T0517Z {} {} {} MZ, the UKI 3",
                system.verity.verity.root_hash(),
                system.image.len(),
                system.verity.partition.len()
            )
        );
        let laid = super::System {
            proof: Some(proof.clone()),
            ..system.clone()
        };
        assert_eq!(laid.in_its_slot().proof, Some(proof.as_bytes()));
        let refused = proven(&config, None).expect_err("no key");
        assert!(
            matches!(refused, super::Error::Proving(true)),
            "{}",
            atomos_error::said(&refused)
        );
        assert_eq!(
            refused.to_string(),
            "the configuration takes the versions an administrator pushes, and the build was \
             handed no administrator's key to sign the manifest that proves its version with"
        );
        let refused = proven(&config, Some(&Refusing)).expect_err("unsigned");
        assert_eq!(
            atomos_error::said(&refused),
            "signing the manifest that proves the version: the key expired"
        );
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
            Planned {
                step: Step::new(module, module, Limit::minutes(2)).installs(names.to_vec()),
                module,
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
    }

    mod vault {
        //! The unit that opens the vault, as each way writes it.

        use atomos_config::schema::vault::Unlock;

        use crate::build::{EARLY_UNIT_FILE, early_unit, early_written, keyring_unit};

        #[test]
        fn the_keyring_opens_the_vault_the_one_way_its_unit_names() {
            for way in [Unlock::Hypervisor, Unlock::Passphrase] {
                let unit = keyring_unit(way, false);
                let line = |line: &str| unit.lines().any(|written| written == line);
                assert!(
                    line(&format!(
                        "ExecStart=/usr/lib/atomos/atomos-keyring {}",
                        way.word()
                    )),
                    "{unit}"
                );
                // Ready when the vault is open, and a vault that does not open
                // stops the machine: no fallback, no retry by another way.
                assert!(line("Type=notify") && line("FailureAction=halt"), "{unit}");
                assert!(
                    line("Before=NetworkManager.service network-pre.target"),
                    "{unit}"
                );
                // Root, and nothing a root process could otherwise do.
                assert!(
                    line("CapabilityBoundingSet=") && line("NoNewPrivileges=yes"),
                    "{unit}"
                );
                assert!(
                    line("RestrictAddressFamilies=AF_UNIX") && line("LimitCORE=0"),
                    "{unit}"
                );
                assert!(line("ProtectSystem=strict"), "{unit}");
                assert!(
                    line("IPAddressDeny=any") && line("ProcSubset=pid"),
                    "{unit}"
                );
                // The hypervisor's credential for the one way, the password
                // agents' directory for the other, and neither for both.
                assert_eq!(
                    line("ImportCredential=atomos.vault"),
                    way == Unlock::Hypervisor,
                    "{unit}"
                );
                assert_eq!(
                    line("ReadWritePaths=/run/systemd/ask-password"),
                    way == Unlock::Passphrase,
                    "{unit}"
                );
                assert!(!unit.contains("atomos\\x2dkeyring"), "{unit}");
            }
        }

        #[test]
        fn the_early_key_opens_the_way_the_vault_does_before_the_local_filesystems() {
            assert!(EARLY_UNIT_FILE.ends_with(atomos_config::schema::vault::EARLY_UNIT));
            for way in [Unlock::Hypervisor, Unlock::Passphrase] {
                let unit = early_unit(way, "data");
                let line = |line: &str| unit.lines().any(|written| written == line);
                // Before the local filesystems, once the pool is imported, and
                // before the unit that loads the key it gives.
                for wanted in [
                    "DefaultDependencies=no",
                    "Requires=atomos-pool-import-data.service",
                    "After=atomos-pool-import-data.service",
                    "Before=atomos-early-key.service",
                    // Ready once the key is open, and a key that does not
                    // open stops the machine, the reason on its console.
                    "Type=notify",
                    "FailureAction=halt",
                    "StandardError=journal+console",
                    "RuntimeDirectory=atomos-early",
                    "RuntimeDirectoryMode=0700",
                    // The sealed key read from the pool, and opened.
                    "ExecStartPre=/bin/sh -c '/usr/sbin/zfs get -H -o value atomos:early-key \
                     data > /run/atomos-early/sealed'",
                    &format!(
                        "ExecStart=/usr/lib/atomos/atomos-keyring early {} \
                         /run/atomos-early/sealed",
                        way.word()
                    ),
                    // Root, and nothing a root process could otherwise do but
                    // reach the one device the pool is read through.
                    "CapabilityBoundingSet=",
                    "NoNewPrivileges=yes",
                    "ProtectSystem=strict",
                    "DevicePolicy=closed",
                    "DeviceAllow=/dev/zfs rw",
                    "RestrictAddressFamilies=AF_UNIX",
                    "LimitCORE=0",
                ] {
                    assert!(line(wanted), "{wanted:?} in:\n{unit}");
                }
                // The hypervisor's credential for the one way, with a time
                // limit; a person, who may be a while, for the other.
                assert_eq!(
                    line("ImportCredential=atomos.vault"),
                    way == Unlock::Hypervisor,
                    "{unit}"
                );
                assert_eq!(
                    line("ReadWritePaths=/run/systemd/ask-password"),
                    way == Unlock::Passphrase,
                    "{unit}"
                );
                assert_eq!(
                    line("TimeoutStartSec=1min"),
                    way == Unlock::Hypervisor,
                    "{unit}"
                );
                // Pulled in by what needs it, never started for nothing.
                assert!(!unit.contains("[Install]"), "{unit}");
            }
        }

        /// Every unit the build writes the keyring's program into, as each
        /// way of opening writes it: the keyring's and the early unit's
        /// (Q-399), each held to the keyring's ceiling.
        fn confined_units() -> Vec<(String, String)> {
            let mut out: Vec<(String, String)> = [
                (Unlock::Hypervisor, false),
                (Unlock::Passphrase, false),
                (Unlock::Hypervisor, true),
            ]
            .into_iter()
            .map(|(way, runtime)| {
                (
                    format!("the keyring, {} {runtime}", way.word()),
                    keyring_unit(way, runtime),
                )
            })
            .collect();
            for way in [Unlock::Hypervisor, Unlock::Passphrase] {
                out.push((
                    format!("the early unit, {}", way.word()),
                    early_unit(way, "data"),
                ));
            }
            out
        }

        #[test]
        fn the_early_unit_is_written_where_the_first_pool_is_encrypted_alone() {
            use atomos_modulekit::rootfs::Rootfs;
            let written = |encrypted: bool| {
                let config = atomos_config::recommended::alone(
                    "gw.atomos.yaml",
                    "gw",
                    &format!(
                        "{vault}pools:\n  \
                         - name: data\n    disks: 1\n    mirrored: false\n    \
                         encrypted: {encrypted}\n    datasets:\n      - name: srv\n        \
                         path: /srv\n",
                        // A vault nothing reads is refused.
                        vault = if encrypted {
                            "vault:\n  unlock: passphrase\n"
                        } else {
                            ""
                        },
                    ),
                )
                .expect("it reads");
                let mut rootfs = Rootfs::new();
                early_written(&config, Unlock::Passphrase, &mut rootfs).expect("written");
                rootfs
                    .read(EARLY_UNIT_FILE)
                    .map(|unit| String::from_utf8_lossy(unit).into_owned())
            };
            let unit = written(true).expect("the early unit");
            assert_eq!(unit, early_unit(Unlock::Passphrase, "data"));
            assert!(written(false).is_none());
            // And every unit the oracle scores is one of the ways written.
            let units = confined_units();
            assert_eq!(units.len(), 5);
            assert!(units.iter().any(|(_, written)| *written == unit));
        }

        /// The unit as `systemd-analyze security` scores it offline, in tenths.
        fn scored(unit: &str) -> u32 {
            let temporary = tempfile::Builder::new()
                .prefix("atomos-keyring-unit-")
                .tempdir()
                .expect("a directory of the test's own");
            let root = temporary.path();
            let units = root.join("etc/systemd/system");
            std::fs::create_dir_all(&units).expect("a tree");
            std::fs::write(units.join("atomos-keyring.service"), unit).expect("the unit");
            let program = root.join("usr/lib/atomos/atomos-keyring");
            std::fs::create_dir_all(program.parent().expect("a directory")).expect("a tree");
            std::fs::write(&program, b"").expect("the program");
            let out = std::process::Command::new("systemd-analyze")
                .args(["security", "--offline=true"])
                .arg(format!("--root={}", root.display()))
                .arg("atomos-keyring.service")
                .env("LANG", "C")
                .output()
                .expect("systemd-analyze is installed; the mechanism stage checks for it");
            let said = String::from_utf8_lossy(&out.stdout);
            let level = said
                .lines()
                .find_map(|line| line.split("atomos-keyring.service: ").nth(1))
                .and_then(|rest| rest.split_whitespace().next())
                .unwrap_or_else(|| panic!("no overall level in:\n{said}"));
            let (whole, tenth) = level.split_once('.').expect("one decimal");
            whole.parse::<u32>().expect("a number") * 10 + tenth.parse::<u32>().expect("a number")
        }

        #[test]
        #[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
        fn systemd_analyze_scores_the_keyring_under_its_ceiling() {
            // The same ceiling the booted machine is held to
            // (`hardening:confined/atomos-keyring.service`), asked of every way
            // the unit is written.
            use atomos_config::expectations::KEYRING_EXPOSURE;
            for (what, unit) in confined_units() {
                let score = scored(&unit);
                assert!(
                    score <= KEYRING_EXPOSURE,
                    "{what}: {score} over {KEYRING_EXPOSURE}"
                );
            }
        }

        #[test]
        fn where_the_machine_keeps_a_runtime_vault_the_keyring_is_told_where_and_waits_for_it() {
            let unit = keyring_unit(Unlock::Hypervisor, true);
            let line = |line: &str| unit.lines().any(|written| written == line);
            assert!(
                line(
                    "ExecStart=/usr/lib/atomos/atomos-keyring hypervisor /var/lib/atomos-keyring/vault"
                ),
                "{unit}"
            );
            // Wanted and waited for, never required: a pool that is not there
            // is said by the keyring, not a machine that stops.
            assert!(
                line("After=var-lib-atomos\\x2dkeyring-vault.mount"),
                "{unit}"
            );
            assert!(
                line("Wants=var-lib-atomos\\x2dkeyring-vault.mount"),
                "{unit}"
            );
            assert!(!unit.contains("Requires="), "{unit}");
            // The one place it writes, beside its own directory.
            assert!(
                line("ReadWritePaths=-/var/lib/atomos-keyring/vault"),
                "{unit}"
            );
            assert!(line("ProtectSystem=strict"), "{unit}");
        }

        #[test]
        fn the_runtime_vault_is_mounted_from_its_dataset_once_the_pool_is_imported() {
            use atomos_modulekit::rootfs::{Content, Rootfs};
            let mut rootfs = Rootfs::new();
            crate::build::keep_on(&mut rootfs, "data", false).expect("written");
            let mount = String::from_utf8(
                rootfs
                    .read("/etc/systemd/system/var-lib-atomos\\x2dkeyring-vault.mount")
                    .expect("the mount")
                    .to_vec(),
            )
            .expect("text");
            for line in [
                "Requires=atomos-pool-import-data.service",
                "After=atomos-pool-import-data.service",
                "What=data/atomos-keyring",
                "Where=/var/lib/atomos-keyring/vault",
                "Type=zfs",
                "Options=nodev,nosuid,noexec",
                "TimeoutSec=10s",
                "WantedBy=local-fs.target",
            ] {
                assert!(
                    mount.lines().any(|written| written == line),
                    "{line} in:\n{mount}"
                );
            }
            // Never waiting for a key the vault derives: the keyring it is
            // for gives those -- and on a plain pool, for none.
            assert!(!mount.contains("pool-key"), "{mount}");
            assert!(!mount.contains("early"), "{mount}");
            // On an encrypted pool, for the early key (Q-399).
            let mut encrypted = Rootfs::new();
            crate::build::keep_on(&mut encrypted, "data", true).expect("written");
            let mount = String::from_utf8(
                encrypted
                    .read("/etc/systemd/system/var-lib-atomos\\x2dkeyring-vault.mount")
                    .expect("the mount")
                    .to_vec(),
            )
            .expect("text");
            for line in [
                "Requires=atomos-pool-import-data.service atomos-early-key.service",
                "After=atomos-pool-import-data.service atomos-early-key.service",
            ] {
                assert!(
                    mount.lines().any(|written| written == line),
                    "{line} in:\n{mount}"
                );
            }
            assert!(matches!(
                rootfs
                    .entry(
                        "/etc/systemd/system/local-fs.target.wants/\
                         var-lib-atomos\\x2dkeyring-vault.mount"
                    )
                    .map(|entry| &entry.content),
                Some(Content::Symlink(_))
            ));
            assert_eq!(
                rootfs
                    .entry("/var/lib/atomos-keyring")
                    .map(|entry| entry.mode & 0o777),
                Some(0o700)
            );
        }
    }

    mod dyndns {
        //! `atomos-dyndns`, put into the image with the vault whose keyring gives
        //! it its secret -- and the build handed one when, and only when, the
        //! configuration keeps its domain.

        use atomos_config::schema::dyndns::PROGRAM;
        use atomos_modulekit::rootfs::Rootfs;

        use crate::build::{Error, deliver, fit_the_vault};

        /// The project of a machine that keeps its domain: the domain, and
        /// the uplink the record points at.
        const KEPT: &str = "domain: office.example.com\nnetworks:\n  - name: wan\n    \
         internet: exposed\n";

        const KEEPING: &str = "networks:\n  - network: wan\nvault:\n  unlock: passphrase\n\
         dyndns:\n  rfc2136: ns1.example.net\n  \
         key_name: office-update.example.net\n  key: vault:tsig\n";

        /// The machine `gw` whose file is `source`, in the project whose
        /// blocks are `blocks`.
        fn on(blocks: &str, source: &str) -> atomos_config::schema::Config {
            atomos_config::recommended::on(blocks, source).expect("the machine assembles")
        }

        /// A program that needs nothing to start, as far as anything asks: a
        /// 64-bit ELF for x86-64 with no program headers.
        pub(super) fn program() -> Vec<u8> {
            let mut out = vec![0u8; 0x40];
            out[..4].copy_from_slice(b"\x7fELF");
            out[4] = 2;
            out[5] = 1;
            out[0x10..0x12].copy_from_slice(&3u16.to_le_bytes());
            out[0x12..0x14].copy_from_slice(&62u16.to_le_bytes());
            out[0x20..0x28].copy_from_slice(&0x40u64.to_le_bytes());
            out[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
            out
        }

        fn fitted(source: &str, dyndns: Option<&[u8]>) -> Result<Rootfs, Error> {
            fitted_with(KEPT, source, (dyndns, None))
        }

        /// The vault of the machine `source` of the project `blocks` fitted,
        /// with `atomos-dyndns` and `atomos-node` where they are handed.
        pub(super) fn fitted_with(
            blocks: &str,
            source: &str,
            (dyndns, node): (Option<&[u8]>, Option<&[u8]>),
        ) -> Result<Rootfs, Error> {
            let config = on(blocks, source);
            let mut rootfs = Rootfs::new();
            fit_the_vault(
                &config,
                &mut rootfs,
                deliver::Vaulted {
                    keyring: &program(),
                    dyndns,
                    node,
                    vault: "the vault",
                },
            )
            .map(|()| rootfs)
        }

        #[test]
        fn the_program_is_where_its_unit_runs_it_and_runs() {
            let rootfs = fitted(KEEPING, Some(&program())).expect("fitted");
            assert_eq!(rootfs.read(PROGRAM), Some(&program()[..]));
            assert_eq!(
                rootfs.entries().get(&PROGRAM[1..]).map(|entry| entry.mode),
                Some(0o755)
            );
        }

        #[test]
        fn a_build_handed_the_wrong_programs_is_refused() {
            assert!(matches!(fitted(KEEPING, None), Err(Error::Dyndns(true))));
            // A vault that opens for a PPPoE password, and no domain kept.
            let keeping_nothing = "networks:\n  - network: wan\n    pppoe:\n      \
             username: atomos\n      password: vault:isp\nvault:\n  unlock: passphrase\n";
            assert!(matches!(
                fitted(keeping_nothing, Some(&program())),
                Err(Error::Dyndns(false))
            ));
            assert!(fitted(keeping_nothing, None).is_ok());
        }
    }

    mod node {
        //! `atomos-node`, put into the image with the vault whose keyring
        //! gives it the machine's certificate -- and the build handed one
        //! when, and only when, the machine ships its journal.

        use atomos_config::schema::telemetry::PROGRAM;

        use super::dyndns::{fitted_with, program};
        use crate::build::Error;

        /// A project that names a receiver.
        const RECEIVED: &str = "domain: office.example.com\ntelemetry:\n  to: \
                                https://telemetry.office.example.com:4318\nnetworks:\n  - \
                                name: wan\n    internet: outbound\n";

        /// Its machine, whose vault opens at boot.
        const SHIPPING: &str = "networks:\n  - network: wan\nvault:\n  unlock: passphrase\n";

        #[test]
        fn the_program_is_where_its_unit_runs_it_and_runs() {
            let rootfs = fitted_with(RECEIVED, SHIPPING, (None, Some(&program()))).expect("fitted");
            assert_eq!(rootfs.read(PROGRAM), Some(&program()[..]));
            assert_eq!(
                rootfs.entries().get(&PROGRAM[1..]).map(|entry| entry.mode),
                Some(0o755)
            );
        }

        #[test]
        fn a_build_handed_the_wrong_node_program_is_refused() {
            let missing = fitted_with(RECEIVED, SHIPPING, (None, None)).expect_err("none");
            assert!(matches!(missing, Error::Node(true)), "{missing:?}");
            assert_eq!(
                missing.to_string(),
                "the configuration ships its journal, and the build was handed no atomos-node \
                 for it"
            );
            // A vault that opens for a PPPoE password, and no receiver named.
            let shipping_nothing = "networks:\n  - network: wan\n    pppoe:\n      \
             username: atomos\n      password: vault:isp\nvault:\n  unlock: passphrase\n";
            let blocks = "domain: office.example.com\nnetworks:\n  - name: wan\n    internet: \
                          outbound\n";
            let handed = fitted_with(blocks, shipping_nothing, (None, Some(&program())))
                .expect_err("not shipping");
            assert!(matches!(handed, Error::Node(false)), "{handed:?}");
            assert_eq!(
                handed.to_string(),
                "the configuration ships no journal, and the build was handed an atomos-node \
                 for it"
            );
            assert!(fitted_with(blocks, shipping_nothing, (None, None)).is_ok());
            // One the image cannot run is refused before the machine starts.
            assert!(matches!(
                fitted_with(RECEIVED, SHIPPING, (None, Some(b"no program"))),
                Err(Error::Deliver(_))
            ));
        }
    }

    mod checker {
        //! `atomos-pools`, put into an image with a pool, where the unit that
        //! creates the pool runs it (Q-370).

        use atomos_config::schema::storage::CHECKER;
        use atomos_modulekit::rootfs::Rootfs;

        use crate::build::{Error, checker_written};

        const POOLED: &str = "pools:\n  - name: data\n    disks: 1\n    \
                              mirrored: false\n    datasets:\n      - name: srv\n        \
                              path: /srv\n";

        fn written(source: &str, pools: Option<&[u8]>) -> Result<Rootfs, Error> {
            let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", source)
                .expect("it reads");
            let mut rootfs = Rootfs::new();
            checker_written(&config, &mut rootfs, pools).map(|()| rootfs)
        }

        #[test]
        fn a_machine_with_a_pool_carries_atomos_pools_for_root_alone() {
            let program = super::dyndns::program();
            let rootfs = written(POOLED, Some(&program)).expect("written");
            assert_eq!(rootfs.read(CHECKER), Some(&program[..]));
            assert_eq!(
                rootfs.entries().get(&CHECKER[1..]).map(|entry| entry.mode),
                Some(0o700)
            );
            // A machine without one carries nothing of it.
            let rootfs = written("", None).expect("written");
            assert_eq!(rootfs.read(CHECKER), None);
            // One handed for the other, or none for a pool: said.
            assert!(matches!(
                written("", Some(&program)),
                Err(Error::Pools(false))
            ));
            let missing = written(POOLED, None).expect_err("none handed");
            assert!(matches!(missing, Error::Pools(true)), "{missing:?}");
            assert_eq!(
                missing.to_string(),
                "the configuration has a pool, and the build was handed no atomos-pools for it"
            );
        }

        #[test]
        fn a_program_the_image_cannot_run_is_refused_before_the_machine_starts() {
            assert!(matches!(
                written(POOLED, Some(b"no program")),
                Err(Error::Deliver(_))
            ));
            // A directory where it goes is said.
            let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", POOLED)
                .expect("it reads");
            let mut rootfs = Rootfs::new();
            rootfs
                .directory(CHECKER, 0o755, atomos_modulekit::rootfs::Owner::ROOT)
                .expect("a directory");
            let refused = checker_written(&config, &mut rootfs, Some(&super::dyndns::program()))
                .expect_err("occupied");
            assert!(matches!(refused, Error::Checker(_)), "{refused:?}");
            assert!(
                refused.to_string().contains("creates its pools"),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    mod unchecked {
        //! What a build says when a package step came from the cache unchecked.

        use atomos_modulekit::step::Step;

        use crate::build::unchecked;
        use crate::keys::Key;
        use crate::plan::{Plan, Planned};
        use crate::run::Report;
        use crate::upstream::Asked;

        fn plan(installs: &[bool]) -> Plan {
            Plan {
                steps: installs
                    .iter()
                    .map(|installs| Planned {
                        step: Step::new("m", "a step", atomos_modulekit::limit::Limit::minutes(1)),
                        module: "m",
                        key: Key::root(),
                        installs: *installs,
                    })
                    .collect(),
            }
        }

        fn report(from_cache: &[bool]) -> Report {
            Report {
                from_cache: from_cache.to_vec(),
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
                url: None,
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
            let refused = crate::build::Error::Debian("forky".to_owned()).to_string();
            assert!(
                refused.contains("Debian forky") && refused.contains("Debian trixie"),
                "{refused}"
            );
            let none = crate::build::Error::Debian(String::new()).to_string();
            assert!(none.contains("no Debian release"), "{none}");
        }

        #[test]
        fn the_debian_an_image_is_is_read_from_its_own_os_release() {
            use atomos_modulekit::rootfs::Rootfs;
            let image = |text: Option<&str>| {
                let mut rootfs = Rootfs::new();
                if let Some(text) = text {
                    rootfs
                        .write("/usr/lib/os-release", text.as_bytes(), 0o644)
                        .expect("written");
                }
                rootfs
            };
            let trixie = image(Some(
                "PRETTY_NAME=\"Debian GNU/Linux 13\"\nVERSION_CODENAME=trixie\n",
            ));
            assert_eq!(
                crate::build::debian(&trixie).expect("this atomos's"),
                "trixie"
            );
            let forky = image(Some("VERSION_CODENAME=\"forky\"\n"));
            assert!(
                matches!(crate::build::debian(&forky), Err(crate::build::Error::Debian(release)) if release == "forky")
            );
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
            assert_eq!(told[0].entry.known, atomos_config::warnings::Known::Tree);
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
