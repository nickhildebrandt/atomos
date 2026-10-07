// SPDX-License-Identifier: Apache-2.0

//! One configuration, one image.
//!
//! The five pieces in order, and nothing else: the base image is fetched and
//! folded into a tree, the plan is derived, the steps run, the tree is packed,
//! and the packed tree becomes something a machine can be started from. Each
//! of those is somewhere else and testable on its own; what lives here is only
//! the order they go in.
//!
//! **The tree is data** from the registry to the image
//! ([decision 0010](../../../docs/decisions/0010-the-tree-is-data.md)): modules
//! write into it, not onto a disk. Two things put it on a disk, both on
//! purpose — the sandbox, for the programs that need a filesystem (§15.5), and
//! the cache, which keeps what the steps did. The caller hands in something to
//! write the image to, and that is the only output.

use std::io::Write;

use atomos_config::Config;
use atomos_config::expectations;
use atomos_config::schema::Target;
use atomos_image::disk;
use atomos_image::squashfs::{self, Zstd};
use atomos_modulekit::rootfs;
use atomos_modulekit::{Registry, Rootfs, Sandbox, Sources};

use crate::manifest::{self, Manifest};
use crate::material::{self, Material};
use crate::progress::{Phase, Progress};
use crate::store::Cache;
use crate::upstream::{self, Asked};
use crate::{audit, bootstrap, deliver, plan, run};

/// What the steps produced, before anything is made of it.
///
/// The tree, and what a person is told about how it came about. It is a
/// separate answer from [`Built`] because it is a separate question: whether
/// the steps produced the system the configuration describes is one thing, and
/// whether that system can be started is another — and something has to be
/// able to ask the first without the second (§7).
#[derive(Debug)]
pub struct Assembled {
    /// The digest the base image's manifest was served under.
    pub base: String,
    /// What the base image brought, before any step ran.
    pub from_base: usize,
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
    pub warnings: Vec<String>,
    /// What the steps were, for the record (§13).
    pub plan: plan::Plan,
    /// The system itself.
    pub rootfs: Rootfs,
    /// The cryptographic material this build produced, which the caller has to
    /// hand to the operator: the image is only half of what a build delivers
    /// (§13).
    pub material: Material,
}

/// What a build did.
///
/// Counts rather than contents — it is what a person is told and what a
/// manifest records, and neither wants the image in it — with the one
/// exception a build cannot report as a number: the material the operator has
/// to keep.
#[derive(Debug)]
pub struct Built {
    /// The digest the base image's manifest was served under — what the
    /// build's record names, because a tag can be moved under a build and a
    /// digest cannot (§13).
    pub base: String,
    /// What the base image brought, before any step ran.
    pub from_base: usize,
    /// What the build did and did not have to do.
    pub report: run::Report,
    /// What the build found out about the archive it installs from (Q-082).
    pub upstream: Asked,
    /// What a person has to be told about how this build came about — said
    /// last, and written into the record (§6a).
    pub warnings: Vec<String>,
    /// Which Debian release `stable` meant for this build, as the image says.
    ///
    /// A derived decision like the ones the configuration implies (§6a): the
    /// base image is always `debian:stable-slim`, and the day Debian releases a
    /// new stable the same build is a different release. Empty when the image
    /// does not say, which a build that installed packages cannot reach —
    /// the package module refuses an image without a codename.
    pub release: String,
    /// How many paths the finished root filesystem holds.
    pub entries: usize,
    /// How large the packed root filesystem is.
    pub root: u64,
    /// How large the file a machine boots is.
    pub bytes: u64,
    /// The cryptographic material the operator has to keep, which the caller
    /// writes beside the image (§13). Empty for a configuration that asks for
    /// none, which is most of them.
    pub material: Material,
    /// The record of this build, which the caller writes beside the image
    /// (§13).
    pub manifest: Manifest,
}

/// What can go wrong building.
///
/// One variant per piece, so that a failure says which piece it was
/// before it says anything else (§6).
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The base image could not be had.
    #[error(transparent)]
    Base(#[from] bootstrap::Error),

    /// The configuration could not be turned into a plan.
    #[error(transparent)]
    Plan(#[from] plan::Error),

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

    /// A step installs packages and the sandbox it needs cannot be made.
    #[error("the build sandbox, which a step that installs packages needs")]
    Sandbox(#[source] atomos_modulekit::sandbox::Refusal),

    /// The tree could not be packed.
    #[error("packing the image")]
    Pack(#[from] squashfs::Error),

    /// The packed tree could not be made bootable.
    #[error("making it bootable")]
    Deliver(#[from] deliver::Error),

    /// The cryptographic material could not be produced.
    #[error(transparent)]
    Material(#[from] material::Error),

    /// The image carries something no image may.
    #[error(transparent)]
    Carries(#[from] audit::Carries),

    /// A virtual machine's disk could not be written.
    #[error("the virtual machine's disk")]
    Disk(#[from] disk::Error),

    /// A test image could not be fitted out.
    #[error("fitting the image out for a test: {0}")]
    Fitting(Box<rootfs::PathError>),

    /// The finished image could not be written where it goes.
    #[error("writing the image out")]
    Writing(#[source] std::io::Error),
}

/// What a build needs that no configuration can say.
///
/// Three things, and they are together because they are the same kind of thing:
/// what goes *around* the system the configuration describes. None of them can
/// be a field — one is a program this project ships, one is a property of the
/// run rather than of the system, and one is on the operator's disk.
#[derive(Clone, Copy)]
pub struct Delivery<'a> {
    /// The program that becomes PID 1 inside the image.
    pub init: &'a [u8],
    /// Which of the two images this run produces (Q-021).
    pub fitting: deliver::Fitting<'a>,
    /// The private halves the operator already has, from an earlier build of
    /// this same machine. Used again rather than replaced, so that an update
    /// does not rotate the identity every client trusts (§13). Empty for a
    /// first build.
    pub given: &'a material::Given,
    /// The variables the configuration was rendered with, for the record.
    pub variables: &'a [crate::variables::Filled],
    /// Whoever is watching the build happen ([`crate::progress`]).
    pub progress: &'a dyn Progress,
}

impl std::fmt::Debug for Delivery<'_> {
    /// The keys by name and not by contents: a `dbg!` of what a build was
    /// handed would otherwise print the operator's private halves, which the
    /// zeroizing wrapper around each one prints as it is. And the init by its
    /// size, which is what a person reading it wants.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Delivery")
            .field("init", &format_args!("{} bytes", self.init.len()))
            .field(
                "fitting",
                &match self.fitting {
                    deliver::Fitting::Shipped => "shipped",
                    deliver::Fitting::Test { .. } => "test",
                },
            )
            .field("given", &self.given.keys().collect::<Vec<_>>())
            .field("variables", &self.variables)
            .finish_non_exhaustive()
    }
}

/// Build an image from a configuration, and write it out.
///
/// # Errors
///
/// [`Error`], naming which piece failed and what it said.
pub fn build<W: Write>(
    config: &Config,
    registry: &Registry,
    sources: &Sources,
    sandbox: &dyn Sandbox,
    cache: &Cache,
    delivery: Delivery<'_>,
    out: &mut W,
) -> Result<Built, Error> {
    let assembled = assemble(
        config,
        registry,
        sources,
        sandbox,
        cache,
        delivery.given,
        delivery.progress,
    )?;
    // What the image's digest is, without reading it back: the record names the
    // file it is about.
    let mut out = manifest::Hashing::new(out);

    let mut assembled = assembled;
    // Before anything is packed: the kernel travels in the UKI's own section,
    // and a second copy inside the root filesystem is twelve megabytes of RAM
    // for the life of the machine.
    let kernel = deliver::take_the_kernel(&mut assembled.rootfs)?;

    if let deliver::Fitting::Test { testd } = delivery.fitting {
        fit_for_a_test(config, &mut assembled.rootfs, testd)?;
    }

    // The last moment at which "this is what will ship" is a true statement:
    // every step has run, the fitting is on, and nothing has been packed yet.
    audit::fit_to_ship(&assembled.rootfs)?;

    // What else is needed of the tree, taken before it is packed and let go.
    delivery.progress.phase(Phase::Packing);
    let packing = std::time::Instant::now();
    let ingredients = deliver::ingredients(&assembled.rootfs, &kernel)?;
    let release = codename(&assembled.rootfs);
    let packages = manifest::installed(&assembled.rootfs, &assembled.catalogue);
    let told = about_the_tree(&packages, &release, assembled.upstream.state().is_some());
    assembled.warnings.extend(told);
    let entries = assembled.rootfs.len();

    // Everything but the root filesystem, which is then packed where it stays:
    // inside the initramfs, inside the UKI, in memory — the packed image is
    // not the output, it is what goes inside the output.
    let virtual_machine = config.target_or_default() == Target::Vm;
    let mut unfinished = deliver::start(
        ingredients,
        &kernel,
        delivery.init,
        assembled
            .rescue
            .as_ref()
            .map(|shell| shell.program.as_slice()),
        delivery.fitting,
        virtual_machine,
    )?;
    let tree = bootstrap::tree(&assembled.rootfs)?;
    // Every block found in the cache rather than compressed again when the
    // tree is the one packed last time — most of a warm build (Q-028).
    let zstd = Zstd::default();
    let compressor = cache.remembering(&zstd, zstd.described());
    let root = squashfs::append(&tree, unfinished.root(), &compressor)?;
    if let Err(why) = compressor.finish() {
        assembled.report.unstored.push(crate::store::Unstored {
            summary: "the packed image".to_owned(),
            why,
        });
    }
    // The root filesystem, uncompressed, is in the packed image now; held
    // until this returns, it would sit beside the image for no reason.
    drop(tree);
    drop(std::mem::take(&mut assembled.rootfs));
    let bootable = unfinished.finish()?;
    tracing::info!(
        "packed: {entries} paths into a root filesystem of {} bytes and an image of {} bytes, in \
         {:.1?}",
        root,
        bootable.len(),
        packing.elapsed()
    );

    // A virtual machine is built as its disk: the UKI on an ESP, a partition
    // per pool, one qcow2 file (Q-070). Everything else ships the UKI itself.
    let bytes = if virtual_machine {
        disk::write(&vm_disk(config, &bootable), &mut out)?.bytes
    } else {
        out.write_all(&bootable).map_err(Error::Writing)?;
        bootable.len() as u64
    };

    let manifest = the_record(
        config,
        &assembled,
        &delivery,
        manifest::Image {
            bytes,
            sha256: out.sha256(),
        },
        &release,
        packages,
    );

    delivery.progress.finished();
    Ok(Built {
        base: assembled.base,
        from_base: assembled.from_base,
        report: assembled.report,
        upstream: assembled.upstream,
        warnings: assembled.warnings,
        release,
        entries,
        root,
        bytes,
        material: assembled.material,
        manifest,
    })
}

/// The record of a build (§13): what it was built from, every step and whether
/// it ran, every package, and the image it wrote.
fn the_record(
    config: &Config,
    assembled: &Assembled,
    delivery: &Delivery<'_>,
    image: manifest::Image,
    release: &str,
    packages: Vec<manifest::Package>,
) -> Manifest {
    Manifest {
        manifest: manifest::VERSION,
        atomos: env!("CARGO_PKG_VERSION"),
        configuration: config.name.value.clone(),
        built: manifest::now(),
        image,
        base: manifest::Base {
            reference: bootstrap::BASE_IMAGE,
            digest: assembled.base.clone(),
            release: release.to_owned(),
        },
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
        initramfs: assembled
            .rescue
            .iter()
            .map(|shell| shell.package.clone())
            .collect(),
        warnings: assembled.warnings.clone(),
    }
}

/// How a virtual machine's disk is laid out: the UKI, and a partition per pool
/// in the order the configuration declares them, each the size `vm.pools`
/// gives it — which the check step has already made sure exists.
///
/// The identifiers are **derived from the configuration**, never random: a
/// fresh GUID per build would make two builds of one machine two different
/// disks (§13). The name of the build and what the identifier is for go into a
/// digest, and a partition keeps its identifier for as long as its pool keeps
/// its name.
fn vm_disk<'a>(config: &Config, uki: &'a [u8]) -> disk::Layout<'a> {
    let guid = |role: &str| {
        let digest = crate::keys::digest(format!("atomos:{}:{role}", config.name.value).as_bytes());
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&digest[..16]);
        atomos_image::gpt::Guid::from_bytes(bytes)
    };
    let sizes = config.vm.as_ref().map(|vm| &vm.value.pools);
    let data = config
        .storage
        .iter()
        .flat_map(|storage| &storage.pools)
        .map(|pool| disk::Data {
            name: pool.name.value.clone(),
            bytes: sizes
                .and_then(|sizes| sizes.get(&pool.name.value))
                .and_then(|size| atomos_config::schema::vm::size_of(&size.value))
                .unwrap_or(atomos_config::schema::vm::MINIMUM_POOL),
            guid: guid(&format!("pool:{}", pool.name.value)),
        })
        .collect();
    disk::Layout {
        guid: guid("disk"),
        esp: guid("esp"),
        uki,
        data,
    }
}

/// What a person has to be told about the finished tree (§6a): packages the
/// record names without a checksum, when the archive's indexes were read, and
/// an image of another release than the accounts the check step knew.
fn about_the_tree(packages: &[manifest::Package], release: &str, asked: bool) -> Vec<String> {
    let mut told = Vec::new();
    // A package the indexes do not name -- a base image's, superseded since
    // -- is recorded without a checksum.
    let unnamed: Vec<&str> = packages
        .iter()
        .filter(|package| package.sha256.is_none())
        .map(|package| package.name.as_str())
        .collect();
    if !unnamed.is_empty() && asked {
        told.push(format!(
            "{} installed package(s) are not in the archive's current indexes and are recorded \
             without a checksum: {}",
            unnamed.len(),
            unnamed
                .iter()
                .take(10)
                .copied()
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    // The check step knew which accounts Debian makes from lists of one
    // release; an image of another may make others (Q-090).
    if !release.is_empty() && release != atomos_config::accounts::release() {
        told.push(format!(
            "this image is Debian {release}, and the accounts the check step knows Debian makes \
             are {}'s: an account a package of {release} creates may have been refused, and one \
             it no longer creates let through to the build",
            atomos_config::accounts::release()
        ));
    }
    told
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

/// Put the assertion daemon and the claims it answers into a test image.
///
/// Not a module, and deliberately: this is not part of the system the
/// configuration describes. §5 says a shipped image contains neither this
/// binary nor anything that talks to it, so it belongs to the fitting rather
/// than to the build — and it goes in before the tree is packed, because a
/// running machine can only read what the image it booted carries.
///
/// The unit is written here rather than through the unit module for the same
/// reason, and because the hardening baseline is the wrong thing for it: a
/// checker confined to what the hardening lets it see would be answering a
/// different question from the one it was asked.
fn fit_for_a_test(config: &Config, rootfs: &mut Rootfs, testd: &[u8]) -> Result<(), Error> {
    let tree = |error: rootfs::PathError| Error::Fitting(Box::new(error));

    rootfs.write(DAEMON, testd, 0o755).map_err(tree)?;
    rootfs
        .write(
            CLAIMS,
            expectations::wire::write(&expectations::derive(config)).as_bytes(),
            0o644,
        )
        .map_err(tree)?;

    rootfs
        .write(
            "/etc/systemd/system/atomos-testd.service",
            format!(
                "[Unit]\n\
                 Description=Answer the claims this image was built from\n\
                 Documentation=file:///usr/share/doc/atomos/testd.md\n\
                 After=multi-user.target\n\
                 \n\
                 [Service]\n\
                 Type=oneshot\n\
                 RemainAfterExit=yes\n\
                 # On the console as well as in the journal: the harness reads a\n\
                 # serial line and cannot log in to ask.\n\
                 StandardOutput=journal+console\n\
                 StandardError=journal+console\n\
                 ExecStart={DAEMON} {CLAIMS}\n\
                 \n\
                 [Install]\n\
                 WantedBy=multi-user.target\n"
            )
            .as_bytes(),
            0o644,
        )
        .map_err(tree)?;
    rootfs
        .link(
            "/etc/systemd/system/multi-user.target.wants/atomos-testd.service",
            "/etc/systemd/system/atomos-testd.service",
        )
        .map_err(tree)?;
    Ok(())
}

/// What has to be said when a step that installs packages came from the cache
/// and nothing checked whether the archive has moved since.
///
/// The state of the archive is asked of the module that installs from it; a
/// module that installs packages and says nothing about where from leaves a
/// package step served from the cache as old as the build that kept it, and
/// that is not something to do quietly (§6a, §13).
fn unchecked(plan: &plan::Plan, report: &run::Report, upstream: &Asked) -> Option<String> {
    let served = plan
        .steps
        .iter()
        .zip(&report.from_cache)
        .any(|(planned, from_cache)| planned.installs && *from_cache);
    (served && *upstream == Asked::Nothing).then(|| {
        "a step that installs packages was taken from the cache, and no module said what it \
         installs from, so whether the archive has changed since was not checked. The packages \
         are as of the build that kept the step; `--fresh` installs today's"
            .to_owned()
    })
}

/// The most a file fetched from the archive may be: the main suite's package
/// index is ten megabytes compressed.
const FETCHED_AT_MOST: u64 = 64 << 20;

/// Where the assertion daemon goes in a test image.
const DAEMON: &str = "/usr/lib/atomos/atomos-testd";

/// And the claims it answers.
const CLAIMS: &str = "/usr/lib/atomos/expectations";

/// Fetch the base image, derive the plan, and run the steps.
///
/// Everything [`build`] does except making something of the result.
///
/// # Errors
///
/// [`Error`], naming which piece failed and what it said.
pub fn assemble(
    config: &Config,
    registry: &Registry,
    sources: &Sources,
    sandbox: &dyn Sandbox,
    cache: &Cache,
    given: &material::Given,
    progress: &dyn Progress,
) -> Result<Assembled, Error> {
    progress.phase(Phase::Planning);
    let started = std::time::Instant::now();
    // The material before the plan, because a module that puts a generated
    // public key into a step is a module whose step cannot be keyed until the
    // key exists.
    let material = Material::produced(&Material::wanted(config), given)?;
    let generated = material.generated();

    // The plan next, because it needs nothing from the network and a
    // configuration no plan can be derived from should not cost a pull. What
    // the steps read is gathered before it, because a plan cannot be keyed
    // without knowing what went into it.
    let aux = plan::gather(config, registry, sources, &generated)?;
    let plan = plan::derive(config, registry, &aux)?;
    tracing::debug!("the plan worked out in {:.0?}", started.elapsed());
    progress.planned(
        &plan
            .steps
            .iter()
            .map(|planned| planned.step.summary.as_str())
            .collect::<Vec<_>>(),
    );

    // Before the base image is fetched: a build whose first package step cannot
    // run should say so before anything is downloaded (§13: both paths).
    if plan.installs() {
        sandbox.ready().map_err(Error::Sandbox)?;
    }

    progress.phase(Phase::Fetching);
    let base = bootstrap::fetch(bootstrap::BASE_IMAGE, cache)?;
    let digest = base.digest.clone();
    let mut unkept = base.unkept;
    let mut rootfs = base.rootfs;
    let from_base = rootfs.len();

    // Every step's result is kept and found on the base it was built on, and
    // from the first step that installs packages on, on the state of the archive
    // too — asked only when some step does install (Q-079).
    let cache = cache.on(&digest);
    if plan.installs() {
        progress.phase(Phase::Asking);
    }
    // Generous: what is fetched is held to its exact size afterwards -- a
    // release file to what one is, an index to what its release file says.
    let archive = atomos_oci::archive::Archive::default();
    let fetch = |url: &str| {
        archive
            .fetch(url, FETCHED_AT_MOST)
            .map_err(|error| error.to_string())
    };
    let heard = upstream::ask(
        registry,
        &rootfs,
        &cache,
        plan.installs(),
        &fetch,
        std::time::SystemTime::now(),
    );
    let upstream = heard.asked;
    unkept.extend(heard.unkept);
    let (catalogue, unread) = catalogue(&heard.indexes, &cache, &fetch, &plan)?;
    let (rescue, no_rescue) = match crate::rescue::shell(&catalogue, &cache, &fetch) {
        Ok(shell) => (Some(shell), None),
        Err(why) => (
            None,
            Some(format!(
                "the initramfs carries no rescue shell ({why}): `atomos.rescue` on this \
                 image's command line would find nothing to start"
            )),
        ),
    };
    let cache = match upstream {
        Asked::Nothing => cache,
        _ => cache.beyond(upstream.state()),
    };
    progress.phase(Phase::Running);
    let started = std::time::Instant::now();
    let mut report = run::watched(
        &plan,
        registry,
        &mut rootfs,
        sources,
        sandbox,
        &cache,
        progress,
    )
    .map_err(Box::new)?;
    tracing::info!(
        "the steps: {} ran, {} from the cache, in {:.1?}",
        report.ran.len(),
        report.reused.len(),
        started.elapsed()
    );
    // What this build could not keep before its steps ran goes with what its
    // steps could not keep: one list, said in one place.
    report.unstored.splice(0..0, unkept);

    // What the configuration says and nothing builds yet: a machine that
    // lacks what its file says it has is a decision made silently unless it is
    // said (§6a), and the manifest keeps what was said.
    let unbuilt = atomos_config::unbuilt::derive(config)
        .into_iter()
        .map(|part| format!("{} is not built yet: {}", part.about, part.instead));
    let warnings = unbuilt
        .chain(upstream.warning())
        .chain(unread)
        .chain(no_rescue)
        .chain(unchecked(&plan, &report, &upstream))
        .collect();

    Ok(Assembled {
        base: digest,
        from_base,
        report,
        upstream,
        catalogue,
        rescue,
        warnings,
        plan,
        rootfs,
        material,
    })
}

/// What the verified indexes say of each package, fetched only when one of
/// them is new: a package's checksum for the record (Q-084) -- or why there is
/// none, to be said.
///
/// And every name every step installs, looked up before any of them runs: a
/// typo is refused together with every other one, before half a system is
/// installed (Q-090). Only against indexes that were read -- without them a
/// name is apt's to refuse, as it always was.
fn catalogue(
    indexes: &[crate::index::Index],
    cache: &Cache,
    fetch: upstream::Fetch<'_>,
    plan: &plan::Plan,
) -> Result<(crate::index::Catalogue, Option<String>), Error> {
    let catalogue = match crate::index::read(indexes, cache, fetch) {
        Ok(catalogue) => catalogue,
        Err(why) => {
            return Ok((
                crate::index::Catalogue::default(),
                Some(format!(
                    "the archive's package indexes could not be read ({why}): the record names \
                     no package's checksum"
                )),
            ));
        }
    };
    if catalogue.is_empty() {
        return Ok((catalogue, None));
    }
    let unknown = catalogue.unknown(plan.steps.iter().map(|planned| &planned.step));
    if unknown.is_empty() {
        Ok((catalogue, None))
    } else {
        Err(Error::Unknown(unknown))
    }
}

#[cfg(test)]
mod unchecked {
    //! What a build says when a package step came from the cache unchecked.

    use atomos_modulekit::Step;

    use super::unchecked;
    use crate::keys::Key;
    use crate::plan::{Plan, Planned};
    use crate::run::Report;
    use crate::upstream::Asked;

    fn plan(installs: &[bool]) -> Plan {
        Plan {
            steps: installs
                .iter()
                .map(|installs| Planned {
                    step: Step::new("m", "a step"),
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
        };
        assert_eq!(unchecked(&plan(&[true]), &report(&[true]), &answered), None);
    }
}

#[cfg(test)]
mod tests {
    //! How a virtual machine's disk is laid out: private, and the one part of a
    //! build whose determinism is not already proved by the bytes of an image.

    use super::vm_disk;

    fn config(source: &str) -> atomos_config::Config {
        atomos_config::parse("vm.yaml", source).expect("the fixture parses")
    }

    const TWO_POOLS: &str = "\
schema: 2
name: runner
target: vm
storage:
  pools:
    - name: data
      disks: 1
      enforce_integrity: false
      subvolumes: [{ name: work, mount: /srv/work }]
    - name: cache
      disks: 1
      enforce_integrity: false
      subvolumes: [{ name: cache, mount: /var/cache/runner }]
vm:
  pools:
    cache: 1GiB
    data: 8GiB
";

    #[test]
    fn the_partitions_follow_the_pools_in_the_order_they_are_declared() {
        let layout = vm_disk(&config(TWO_POOLS), b"a uki");
        let names: Vec<&str> = layout.data.iter().map(|d| d.name.as_str()).collect();
        assert_eq!(
            names,
            ["data", "cache"],
            "declaration order, not name order"
        );
        assert_eq!(layout.data[0].bytes, 8 << 30);
        assert_eq!(layout.data[1].bytes, 1 << 30);
    }

    #[test]
    fn the_identifiers_are_the_configurations_and_not_the_moments() {
        // §13: two builds of one machine are one disk, so no GUID is random --
        // and two machines are two disks, so the name is in every one of them.
        let once = vm_disk(&config(TWO_POOLS), b"a uki");
        let again = vm_disk(&config(TWO_POOLS), b"a uki");
        assert_eq!(once.guid, again.guid);
        assert_eq!(once.esp, again.esp);
        assert_eq!(once.data[0].guid, again.data[0].guid);

        let other = vm_disk(
            &config(&TWO_POOLS.replace("name: runner", "name: other")),
            b"a uki",
        );
        assert_ne!(once.guid, other.guid);
        assert_ne!(once.data[0].guid, other.data[0].guid);
        assert_ne!(
            once.data[0].guid, once.data[1].guid,
            "and each partition has its own"
        );
    }

    #[test]
    fn a_stateless_virtual_machine_is_a_disk_with_only_its_esp() {
        let layout = vm_disk(&config("schema: 2\nname: runner\ntarget: vm\n"), b"a uki");
        assert!(layout.data.is_empty());
    }
}

#[cfg(test)]
mod told {
    //! What a build says about the finished tree.

    use super::about_the_tree;
    use crate::manifest::Package;

    fn package(name: &str, sha256: Option<&str>) -> Package {
        Package {
            name: name.to_owned(),
            version: "1".to_owned(),
            architecture: "amd64".to_owned(),
            sha256: sha256.map(str::to_owned),
            url: None,
        }
    }

    #[test]
    fn a_package_without_its_checksum_is_said_when_the_indexes_were_read() {
        let packages = [package("vim", Some("ab")), package("superseded", None)];
        let told = about_the_tree(&packages, "trixie", true);
        assert_eq!(told.len(), 1, "{told:?}");
        assert!(told[0].contains("1 installed package(s)"), "{}", told[0]);
        assert!(told[0].ends_with(": superseded"), "{}", told[0]);
        assert_eq!(
            about_the_tree(&packages, "trixie", false),
            Vec::<String>::new()
        );
    }

    #[test]
    fn an_image_of_another_release_than_the_accounts_is_said() {
        let told = about_the_tree(&[], "forky", true);
        assert_eq!(told.len(), 1, "{told:?}");
        assert!(told[0].contains("Debian forky"), "{}", told[0]);
        assert!(told[0].contains("trixie's"), "{}", told[0]);
        assert_eq!(about_the_tree(&[], "", true), Vec::<String>::new());
    }
}
