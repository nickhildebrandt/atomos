// SPDX-License-Identifier: Apache-2.0

//! `atomos build`: one configuration, one image, and what the operator keeps.
//!
//! The route is worked out before anything is fetched: the reading, the plan
//! and every stage the engine will go through, then keeping the material and
//! putting the files in place. What the reader sees is that route walked, step
//! by step, and a summary of what came of it.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use anyhow::{Context as _, Error};
use atomos_cache::usage::Reference;
use atomos_config::warnings::{self, Said, Warning};
use atomos_engine::progress::{Ended, Progress};
use atomos_engine::upstream::Asked;
use atomos_output::timeline::Timed;
use atomos_output::{Output, Route, Summary, size};

use crate::cache::Caching;
use crate::program::{Inputs, Wanted, Where};
use crate::reading::{self, Place, Read, Reading};
use crate::{material, peers, placing};

/// The programs of atomos's own the configuration's modules run
/// ([`atomos_modulekit::registry::Registry::runs`]), each read where `asked`
/// names it or beside this program: nothing for a module that runs none.
fn shipped_programs(
    config: &atomos_config::schema::Config,
    registry: &atomos_modulekit::registry::Registry,
    asked: &Where<'_>,
) -> Result<atomos_engine::deliver::Programs, Error> {
    registry
        .runs(config)
        .into_iter()
        .map(|run| {
            let name = run.program.name;
            crate::program::shipped_program(asked.program(name), name)
                .map(|bytes| (name.to_owned(), bytes))
        })
        .collect()
}

/// The atomos Manual's HTML, for a machine with a desktop session, where
/// every app's Help opens its page (M12.16): nothing for one without.
fn manual_tree(
    config: &atomos_config::schema::Config,
    named: Option<&PathBuf>,
) -> Result<Option<atomos_engine::manual::Manual>, Error> {
    config
        .desktop
        .is_some()
        .then(|| crate::program::shipped_manual(named))
        .transpose()
}

/// The atomos Desktop, for a machine whose screen shows it -- a desktop
/// session (M12.1), or a kiosk in its compositor: nothing for one without.
fn desktop_tree(
    config: &atomos_config::schema::Config,
    named: Option<&PathBuf>,
) -> Result<Option<atomos_engine::desktop::Desktop>, Error> {
    atomos_config::schema::desktop::carried(config)
        .is_some()
        .then(|| crate::program::shipped_desktop(named))
        .transpose()
}

/// What each program handed for the image is built from, by its name: the
/// list beside each, where the release that built it wrote one
/// ([`atomos_engine::sbom::crates`]). Of the init, of the `programs` the
/// configuration's modules run, each where `asked` names it or beside this
/// program, and of the atomos Desktop's in `booted`.
fn built_from(
    asked: &Where<'_>,
    (booted, programs): (&Booted, &atomos_engine::deliver::Programs),
) -> Result<atomos_engine::sbom::crates::Lists, Error> {
    let init = atomos_programs::INIT.name;
    let mut lists = atomos_engine::sbom::crates::Lists::new();
    for (program, named) in std::iter::once((init, asked.program(init))).chain(
        programs
            .keys()
            .map(|name| (name.as_str(), asked.program(name))),
    ) {
        if let Some(list) = crate::program::shipped_crates(named, program)? {
            lists.insert(program.to_owned(), list);
        }
    }
    let desktop = booted
        .desktop
        .iter()
        .flat_map(atomos_engine::desktop::Desktop::programs);
    lists.extend(crate::program::desktop_crates(asked.desktop, desktop)?);
    Ok(lists)
}

/// Everything a build has before its route is known: the configuration read,
/// the programs and paths checked, the cache open, the material loaded and the
/// plan derived -- each a step the reader sees, before the count of them all.
struct Ready {
    display: String,
    read: Read,
    /// What it claims, and its protection matrix, as bound.
    claimed: reading::Claimed,
    /// The init, and the atomos Manual and Desktop for a machine with a
    /// desktop session.
    booted: Booted,
    /// The programs of atomos's own the configuration's modules run.
    programs: atomos_engine::deliver::Programs,
    /// The vault, for a vault that opens at boot.
    vaulted: Option<Carried>,
    /// What each of the programs handed is built from, by the list the
    /// release wrote beside it.
    crates: atomos_engine::sbom::crates::Lists,
    /// What the project derives that this build made, the vault lacking it.
    derived: Vec<crate::derived::Made>,
    /// The anchors this build made for the organisation's authorities.
    held: Vec<PathBuf>,
    named: placing::Named,
    registry: atomos_modulekit::registry::Registry,
    /// The cache the build keeps its results in, where it is, how much it
    /// may keep, and what was collected of it as the build began, where a
    /// cap had it collected then.
    cache: Caching,
    sandbox: atomos_engine::sandbox::Sandbox,
    kept_in: PathBuf,
    /// What the build signs with.
    keys: Signing,
    wants: Vec<atomos_engine::material::Want>,
    /// The devices whose pair the build made, and the public half of each
    /// one's server, for the files they are handed.
    handed: Vec<peers::Handed>,
    servers: std::collections::BTreeMap<String, String>,
    sources: atomos_modulekit::sources::Sources,
    prepared: atomos_engine::build::Prepared,
    /// The project's lock list, as this build takes it.
    taking: Option<crate::lock::Taking>,
}

/// The two keys a build signs with.
struct Signing {
    /// The Secure Boot db key the UKI, its boot loader and its kernel
    /// modules are signed with (Q-137, Q-405).
    db: atomos_engine::secure_boot::Signer,
    /// The machine's own key the UKI's PCR policy is signed with (decision
    /// 0065).
    policy: atomos_engine::pcr_policy::PolicyKey,
}

/// What a build puts into the image beside the system and the programs its
/// modules run: the init that becomes PID 1, and the atomos Manual and
/// Desktop.
struct Booted {
    init: Vec<u8>,
    /// The atomos Manual, for a machine with a desktop session (M12.16).
    manual: Option<atomos_engine::manual::Manual>,
    /// The atomos Desktop, for a machine with a desktop session (M12.1).
    desktop: Option<atomos_engine::desktop::Desktop>,
}

/// The vault an image carries, which the keyring opens at boot (Q-115).
struct Carried {
    vault: String,
    /// A machine of a project's own vault, which the image carries.
    own: Option<crate::vault::MachineVault>,
}

impl Carried {
    /// What an image whose vault opens at boot by `way` carries: the
    /// machine's own vault, for a machine of a project, or the one beside
    /// the configuration.
    fn of(
        way: atomos_config::schema::vault::Unlock,
        own: Option<crate::vault::MachineVault>,
        place: &Place,
    ) -> Result<Self, Error> {
        Ok(Self {
            vault: match &own {
                Some(own) => own.written.clone(),
                None => crate::vault::carried(place.home(), way.word())?,
            },
            own,
        })
    }
}

/// [`crate::machine::bound`], as a step of `route`, where the build was handed a settings
/// file or the configuration has a network to bind: nothing otherwise.
pub(crate) fn bound_where_asked(
    route: &Route,
    display: &str,
    read: &mut Read,
    settings: Option<&PathBuf>,
) -> Result<(), Error> {
    if settings.is_none() && read.config.networks.is_empty() {
        return Ok(());
    }
    let step = match settings {
        Some(settings) => format!("Bind machine settings from {}", settings.display()),
        None => "Bind networks to their sockets".to_owned(),
    };
    route.step(step, || {
        crate::machine::bound(display, &mut read.config, settings)
    })
}

/// What a build holds of the machine's vault before it writes anything: no
/// vault of the machine's left in `kept_in`, the keys directory it reads
/// ([`material::no_machine_vault`]); and, for a machine of a project with a
/// vault, its compartment of the project's vault there wherever a build
/// here kept it, keeping the vault a build here kept
/// ([`crate::vault::witnessed_as_kept`], which asks for the administrator's
/// key by `asking` only where a build here kept one). A project without its
/// vault is [`own_vault`]'s to say.
fn machine_vault_held(
    place: &Place,
    config: &atomos_config::schema::Config,
    kept_in: &Path,
    asking: &crate::vault::Asking,
) -> Result<(), Error> {
    material::no_machine_vault(kept_in)?;
    let (Place::Machine { name, .. }, Some(_)) = (place, &config.vault) else {
        return Ok(());
    };
    if !crate::vault::beside(place.home()).is_file() {
        return Ok(());
    }
    crate::vault::witnessed_as_kept(place.home(), name, asking)
}

/// How the machine's vault opens, where it opens at boot -- and, for a
/// machine of a project, the vault of its own it carries, made from the
/// project's, whose passphrase is asked before anything takes minutes.
fn own_vault(
    place: &Place,
    config: &atomos_config::schema::Config,
    (route, asking): (&Route, &crate::vault::Asking),
) -> Result<
    (
        Option<atomos_config::schema::vault::Unlock>,
        Option<crate::vault::MachineVault>,
    ),
    Error,
> {
    let opens = config.vault.as_ref().map(|vault| vault.value.unlock.value);
    let (Place::Machine { name, .. }, Some(way)) = (place, opens) else {
        return Ok((opens, None));
    };
    // Said before anybody is asked for a passphrase of a vault that is not
    // there.
    let theirs = crate::vault::beside(place.home());
    anyhow::ensure!(
        theirs.is_file(),
        "the machine's vault opens by its {} at boot, so the image carries a vault of its own, \
         made from the project's -- and there is no vault to make it from at {}: `atomos vault \
         init {}` makes one, and `atomos vault set` puts the entries in",
        way.word(),
        theirs.display(),
        place.home().display()
    );
    crate::vault::asked_for_opening(place.home(), asking)?;
    let own = route.step(
        format!("Bring the machine's vault in compartment machines/{name} up to date"),
        || {
            let mut wanted: std::collections::BTreeMap<String, Vec<crate::vault::Reason>> =
                std::collections::BTreeMap::new();
            for reference in config.references() {
                // A line of the project file's, where the field is one the
                // machine takes from the project.
                let file = config
                    .from_the_project
                    .iter()
                    .any(|owned| {
                        owned.at == reference.at && reference.field.starts_with(owned.field)
                    })
                    .then_some(atomos_config::project::FILE);
                wanted
                    .entry(reference.entry.to_string())
                    .or_default()
                    .push(crate::vault::Reason {
                        place: match file {
                            Some(file) => {
                                format!("{file}: {}, line {}", reference.field, reference.at.line)
                            }
                            None => format!("{}, line {}", reference.field, reference.at.line),
                        },
                        floor: reference.floor(),
                    });
            }
            crate::vault::of_the_machine(place.home(), asking, name, &wanted)
        },
    )?;
    Ok((opens, Some(own)))
}

/// What a build for a test needs, here rather than after minutes of
/// building: the daemon the test lays over the image, which it reads again
/// then. The db key every build needs, and reads before it builds.
fn testable(wanted: Wanted<'_>) -> Result<(), Error> {
    if let Wanted::ATest(named) = wanted {
        crate::program::shipped_program(named, atomos_programs::TESTD.name)?;
    }
    Ok(())
}

/// The two keys a build signs with, from `kept_in`: the db key -- every
/// build signs with it, and none is built without it (Q-405, decision 0063)
/// -- and the machine's own PCR policy key (decision 0065), which `atomos
/// key create pcr-policy` makes where there is none.
fn signing(kept_in: &Path, display: &str) -> Result<Signing, Error> {
    let (key, certificate) = material::secure_boot(kept_in).with_context(|| display.to_owned())?;
    let db = atomos_engine::secure_boot::Signer::new(key.expose_secret(), &certificate)
        .with_context(|| format!("the Secure Boot db key in {}", kept_in.display()))?;
    let policy = material::pcr_policy_key(kept_in).with_context(|| display.to_owned())?;
    Ok(Signing { db, policy })
}

/// The key material the configuration wants, loaded from where the build
/// keeps it and generated where it lacks, and the peers handed a pair of it.
fn key_material(
    route: &Route,
    kept_in: &Path,
    wants: &[atomos_engine::material::Want],
    config: &mut atomos_config::schema::Config,
) -> Result<(atomos_engine::material::Material, Vec<peers::Handed>), Error> {
    if wants.is_empty() {
        return Ok((atomos_engine::material::Material::default(), Vec::new()));
    }
    let given = route.step(
        format!("Load key material from {}", kept_in.display()),
        || {
            let given = material::given(kept_in, wants)
                .with_context(|| format!("reading the material in {}", kept_in.display()))?;
            material::ready(kept_in, wants)
                .with_context(|| format!("keeping the material in {}", kept_in.display()))?;
            Ok::<_, anyhow::Error>(given)
        },
    )?;
    let made = route.step("Generate key material", || {
        atomos_engine::material::Material::produced(wants, &given)
            .context("generating the key material")
    })?;
    let handed = peers::handed(config, &made);
    Ok((made, handed))
}

/// The steps before the route is known.
fn ready(
    place: &Place,
    (asked, command): (&Where<'_>, &crate::cache::Commanding),
    inputs: Inputs<'_>,
    wanted: Wanted<'_>,
    (route, output, asking): (&Route, &Output, &crate::vault::Asking),
) -> Result<Ready, Error> {
    let Inputs {
        fresh,
        record,
        lock,
    } = inputs;
    // A record is read before the project is ([`recorded_from`]), and every
    // file of it is resolved as the record names its variables
    // ([`reading::located_from`]); its lock list is not taken.
    let taking = crate::lock::taken(place, lock, record.is_some())?;
    let reading = Reading::on(route);
    let (display, mut read) = reading::checked(place, route, &reading)?;
    // What the project's machines need of each other (Q-464), before
    // anything is built: a need no machine meets is never built past.
    crate::module::needs_met_in(read.resolution.as_deref())??;
    let registry = atomos_modules::registry().context("building the module registry")?;
    // The programs of atomos's own the configuration's modules run, read
    // before anybody is asked for a passphrase: one that is not there is
    // said first, asking nothing.
    let programs = shipped_programs(&read.config, &registry, asked)?;
    // Where the build keeps what is the machine's own.
    let kept_in = asked.keys.cloned().unwrap_or_else(|| place.keys());
    // The machine's vault held before anything is written: a compartment
    // lost where a build here kept it, or keeping another vault than it
    // kept, stops the build here, as does a vault left beside the machine's
    // keys.
    machine_vault_held(place, &read.config, &kept_in, asking)?;
    // What the project derives and its vault lacks, made before anything of
    // it is read from beside the project: the root the machine trusts, the
    // key the other end of a link is configured with (M3.5).
    let derived = crate::derived::by_the_build(place, &read.config, (route, asking))?;
    if let reading::Secrets::Held { unmade, .. } = &mut read.secrets {
        unmade.clear();
    }
    // The instance's root, from where the build keeps the rest of the keys
    // when it is told, or else beside the project.
    let shared = place.shared_keys();
    let given: Vec<&Path> = asked
        .keys
        .map(PathBuf::as_path)
        .into_iter()
        .chain([shared.as_path()])
        .collect();
    // Said as it is found: a root that ends soon, which only an
    // administrator makes anew (Q-485).
    for warning in reading::trusting(&mut read.config, &given)? {
        reading::warn(output, &warning);
    }
    // The anchors that hold the organisation's authorities to the
    // project's domain, made by the first build that needs them and kept
    // beside the project (D-20261224-1413-11).
    let held = crate::authorities::kept(&mut read.config, &shared)?;
    reading::linking(&display, &mut read.config, &given, reading::Absent::Refused)?;
    reading::backing_up(&display, &mut read.config, &given, reading::Absent::Refused)?;
    // What the operator already has, before anything is built: a second image
    // of one machine is an update, and an update that rotates the identity
    // every client trusts is an update that breaks them all (§13). Made
    // before the configuration is bound, as a generated peer's public half
    // is in the profiles that binding writes (Q-158).
    // The project's SSH host authority's public half, and the machine's
    // certificate of it -- issued where none that holds is kept (decision
    // 0268).
    // What is said of it -- a certificate that ends soon, shipped by a build
    // no owner's key opens the vault for -- said as it is found, before
    // anything that can still stop the build.
    crate::ssh_hosts::bound(&mut read.config, &given, &kept_in)?;
    for warning in crate::ssh_hosts::issued(place, &mut read.config, &kept_in, (route, asking))? {
        reading::warn(output, &warning);
    }
    // The restore orders `atomos restore` wrote beside the machine's keys,
    // which the image carries (Q-300).
    reading::restoring(&display, &mut read.config, &kept_in)?;
    let wants = atomos_engine::material::Material::wanted(&read.config);
    let (made, handed) = key_material(route, &kept_in, &wants, &mut read.config)?;
    bound_where_asked(route, &display, &mut read, asked.settings)?;
    // What the image claims, and the build report's matrix, derived once,
    // of the configuration as bound: a host certificate, a VLAN its socket
    // carries untagged, change both.
    let claimed = reading::derived(&display, &read.config)?;
    let config = &read.config;
    let (opens, own) = own_vault(place, config, (route, asking))?;
    let (booted, vaulted, crates, named, servers) =
        route.step("Check output paths and boot programs", || {
            let booted = Booted {
                init: crate::program::init_binary(asked.program(atomos_programs::INIT.name))?,
                manual: manual_tree(config, asked.manual)?,
                desktop: desktop_tree(config, asked.desktop)?,
            };
            testable(wanted)?;
            let vaulted = opens.map(|way| Carried::of(way, own, place)).transpose()?;
            let crates = built_from(asked, (&booted, &programs))?;
            let named = placing::Named::new(asked.output.map(PathBuf::as_path), config);
            named.can_go(config)?;
            // The server's public half each generated peer's file names, from
            // the keys or from beside the configuration, before minutes of
            // building (Q-158).
            let servers = material::servers_of_peers(&kept_in, place.home(), &handed)?;
            Ok::<_, anyhow::Error>((booted, vaulted, crates, named, servers))
        })?;

    // A build that is told to be fresh runs every step again and nothing
    // more (Q-307): it still keeps what it produces, and takes its
    // downloads from the cache, held to their signed checksums.
    let root = command.root();
    let opening = format!("Open build cache in {}", root.display());
    let (cache, sandbox) = route.step_timed(opening, Timed::phase("cache"), || {
        let cache = Caching::opened(command, fresh, &named.record())?;
        Ok::<_, anyhow::Error>((cache, sandbox_for(root)?))
    })?;
    started(&atomos_engine::host::at_the_build_start(root), output)?;

    let keys = signing(&kept_in, &display)?;
    let sources = crate::program::sources_beside(place.file());
    let prepared = route.step_timed("Derive build plan", Timed::phase("plan"), || {
        atomos_engine::build::prepare(config, &registry, &sources, made)
            .with_context(|| format!("{display}: working out what to build"))
    })?;
    // The invocation's one fetch scheduler, which every build of it shares.
    let prepared = as_recorded(prepared, record, (&display, &read), route)?
        .fetching(crate::fetching::shared()?);
    Ok(Ready {
        display,
        read,
        claimed,
        booted,
        programs,
        vaulted,
        crates,
        derived,
        held,
        named,
        registry,
        cache,
        sandbox,
        kept_in,
        keys,
        wants,
        handed,
        servers,
        sources,
        prepared,
        taking,
    })
}

/// What a build says once its route is walked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Afterwards {
    /// The summary, the material kept, and every warning: a build somebody
    /// asked for.
    Told,
    /// Nothing: a build another command needs done on the way to what it was
    /// asked -- the prober `atomos test` builds -- whose route is enough.
    Untold,
}

/// The build, held to the record of an earlier build for a build from one
/// (Q-328): the same configuration, variables and plan, before anything is
/// fetched.
fn as_recorded(
    prepared: atomos_engine::build::Prepared,
    recorded: Option<crate::program::Record<'_>>,
    (display, read): (&str, &Read),
    route: &Route,
) -> Result<atomos_engine::build::Prepared, Error> {
    let Some(crate::program::Record { path, recorded }) = recorded else {
        return Ok(prepared);
    };
    route.step(
        format!("Hold the plan to the record {}", path.display()),
        || {
            prepared
                .from_record(
                    recorded.clone(),
                    &read.config.name.value.to_string(),
                    &read.recorded,
                )
                .with_context(|| format!("{display}: building from {}", path.display()))
        },
    )
}

/// The record of an earlier build, read, for a build that takes its inputs
/// (Q-328): before anything else is, so that a record that is none, or
/// another atomos's, is said before the configuration is even read.
pub(crate) fn recorded_from(path: &Path) -> Result<atomos_engine::recorded::Recorded, Error> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading the record {}", path.display()))?;
    atomos_engine::recorded::Recorded::read(&text, &BUILDER)
        .with_context(|| format!("building from the record {}", path.display()))
}

/// This atomos, as it says itself: what the record of every build it makes
/// names it by, and what a build from a record holds it to -- its commit
/// (decision 0068) and its compiler, each as its tooling stated it (Q-328).
static BUILDER: std::sync::LazyLock<atomos_engine::manifest::Builder> =
    std::sync::LazyLock::new(|| atomos_engine::manifest::Builder {
        commit: atomos_version::COMMIT.map(str::to_owned),
        toolchain: atomos_version::TOOLCHAIN.map(toolchain),
    });

/// A compiler as `atomos-version` states it, as a record names it.
fn toolchain(stated: atomos_version::Toolchain) -> atomos_engine::manifest::Toolchain {
    atomos_engine::manifest::Toolchain {
        release: stated.release.to_owned(),
        commit: stated.commit.to_owned(),
    }
}

/// What a build placed, for what comes after it.
pub(crate) struct Made {
    /// The UKI it placed: what a test starts, and what the installer lays
    /// onto a disk (decision 0141).
    pub(crate) uki: PathBuf,
    /// Every warning the build raised, for the command to say at the end of
    /// what it says -- after a test, where one follows.
    pub(crate) warnings: Vec<Said>,
    /// The machine's own vault the image carries, for a machine of a project
    /// whose vault opens at boot: as the image carries it, and its
    /// passphrase, which a test opens a copy of it by rather than asking
    /// again.
    pub(crate) vault: Option<(String, atomos_secret::SecretBox<str>)>,
    /// For a class's image, the class's name: each device it boots is named
    /// of it at boot (Q-273), and a test boots two.
    pub(crate) class: Option<String>,
    /// The project's lock list as the build left it, for a build that keeps
    /// it: what `atomos lock update` builds the next machine on.
    pub(crate) lock: Option<atomos_engine::lock::Lock>,
    /// The record the build wrote beside its image: what its root in the
    /// cache is anchored at.
    pub(crate) record: PathBuf,
    /// Every entry of the cache the build used, in any of its places.
    pub(crate) cached: BTreeSet<Reference>,
    /// Where each of its tests' files is read from (roadmap M3.151), as the
    /// configuration the build read names it: what a test of it lays in the
    /// test's layer, and which the image never holds (Q-146).
    pub(crate) sources: Vec<atomos_config::inputs::TestSource>,
    /// What a coverage run of it measures (decision 0277 §9): its own
    /// services, and where each file it copies from the project lies on
    /// it, as the configuration the build read says.
    pub(crate) measured: crate::testing::measuring::Measured,
}

/// Keep a build's key material in `kept_in`: the machine's own, then the
/// files each peer it was handed a settings file for is given.
fn keep_material(
    kept_in: &Path,
    (config, material): (
        &atomos_config::schema::Config,
        &atomos_engine::material::Material,
    ),
    handed: &[peers::Handed],
    servers: &std::collections::BTreeMap<String, String>,
) -> Result<Vec<PathBuf>, Error> {
    material::keep(kept_in, material)
        .and_then(|mut written| {
            written.extend(peers::write(kept_in, (config, material), handed, servers)?);
            Ok(written)
        })
        .with_context(|| format!("keeping the material in {}", kept_in.display()))
}

/// The variable a build's version is asked for by, where not the moment of
/// its locked inputs: for two builds of the same inputs that must be two
/// versions -- an update and the version it updates, in a test of the
/// update.
const VERSION_ASKED: &str = "ATOMOS_BUILD_VERSION";

/// The version `variable` asks a build for, as [`VERSION_ASKED`] holds it:
/// a moment to the minute, written as a version is, `20261214T0517Z`; none
/// where it is not set.
///
/// # Errors
///
/// Where it is set to anything else, which no build is made with.
fn version_asked(variable: Option<std::ffi::OsString>) -> Result<Option<String>, Error> {
    let Some(variable) = variable else {
        return Ok(None);
    };
    let text = variable.to_string_lossy();
    anyhow::ensure!(
        atomos_engine::moment::of_version(&text).is_some(),
        "{VERSION_ASKED}={text}: a version is a moment to the minute, written as \
         20261214T0517Z"
    );
    Ok(Some(text.into_owned()))
}

/// The steps of a build's route, planned before any runs: its stages', then
/// what the build does with what they made, in that order.
struct Steps<'a> {
    /// The first of the stages'.
    first: usize,
    /// Storing the key material, for a build that wants any.
    keeping: Option<usize>,
    /// Writing the lock list, for a build that keeps one.
    locking: Option<(&'a crate::lock::Taking, &'a Path, usize)>,
    /// Writing the build record and the SBOM.
    recording: usize,
    /// Moving the outputs into place.
    placing: usize,
}

impl<'a> Steps<'a> {
    /// Every step on `route`, the stages' first, and the route's plan said.
    fn planned(
        route: &Route,
        stages: &atomos_engine::progress::Stages,
        (wants, kept_in): (&[atomos_engine::material::Want], &Path),
        taking: Option<&'a crate::lock::Taking>,
    ) -> Self {
        let first = staged(route, stages);
        let storing = format!("Store key material in {}", kept_in.display());
        let keeping = (!wants.is_empty()).then(|| route.add_timed(storing, Timed::phase("keys")));
        let steps = Self {
            first,
            keeping,
            locking: crate::lock::planned(route, taking),
            recording: route.add_timed("Write build record and SBOM", Timed::phase("record")),
            placing: route.add_timed("Move outputs into place", Timed::phase("output")),
        };
        route.plan();
        steps
    }
}

/// What the engine is handed to build the image of `read`, said as
/// `display`: the programs and the vault the image carries, the keys it is
/// signed with and the version asked, and the leg that watches its stages,
/// with what `ends` a stage stuck past its limit.
fn delivery<'a>(
    (read, display): (&'a Read, &'a str),
    (booted, programs, vaulted, crates): (
        &'a Booted,
        &'a atomos_engine::deliver::Programs,
        Option<&'a Carried>,
        &'a atomos_engine::sbom::crates::Lists,
    ),
    (keys, version): (&'a Signing, Option<&'a str>),
    (leg, ends): (&'a Leg<'_>, &'a atomos_engine::watchdog::Ends<'a>),
) -> atomos_engine::build::Delivery<'a> {
    atomos_engine::build::Delivery {
        init: &booted.init,
        programs,
        manual: booted.manual.as_ref(),
        desktop: booted.desktop.as_ref(),
        crates,
        vault: vaulted.map(|carried| carried.vault.as_str()),
        variables: &read.recorded,
        file: display,
        builder: &BUILDER,
        version,
        progress: leg,
        signer: &keys.db,
        policy: &keys.policy,
        ends: Some(ends),
    }
}

/// Build the image a configuration describes, in the cache `command` holds
/// -- which the command collects once it ends ([`crate::cache::Commanding`]).
pub(crate) fn build(
    place: &Place,
    (asked, command): (&Where<'_>, &crate::cache::Commanding),
    inputs: Inputs<'_>,
    wanted: Wanted<'_>,
    (output, asking): (&Output, &crate::vault::Asking),
    afterwards: Afterwards,
) -> Result<Made, Error> {
    // A version asked of the build is the person's to have written right:
    // refused before anything is read, fetched or made.
    let version = version_asked(std::env::var_os(VERSION_ASKED))?;
    let route = output.route(format!("Build {}", place.file().display()));
    let Ready {
        display,
        read,
        claimed,
        booted,
        programs,
        vaulted,
        crates,
        derived,
        held,
        named,
        registry,
        cache,
        sandbox,
        kept_in,
        keys,
        wants,
        handed,
        servers,
        sources,
        prepared,
        taking,
    } = ready(
        place,
        (asked, command),
        inputs,
        wanted,
        (&route, output, asking),
    )?;
    let config = &read.config;

    let steps = Steps::planned(
        &route,
        &prepared.stages(config),
        (&wants, &kept_in),
        taking.as_ref(),
    );

    let leg = Leg::from(&route, steps.first);
    let ends = leg.ending(output, &display);
    let mut placing = placing::Placing::default();
    let mut built = atomos_engine::build::build(
        (config, &registry, &sources),
        &sandbox,
        cache.store(),
        prepared.locked(crate::lock::locking(
            taking.as_ref(),
            &config.name.value.to_string(),
        )),
        delivery(
            (&read, &display),
            (&booted, &programs, vaulted.as_ref(), &crates),
            (&keys, version.as_deref()),
            (&leg, &ends),
        ),
        &mut placing::Opening {
            named: &named,
            placing: &mut placing,
        },
    )
    // The file, so that where a step says it was declared -- a line and a
    // column -- is somewhere a person can go (§6).
    .with_context(|| format!("{display}: building the image"))
    .inspect_err(|_| leg.failed())?;

    // The material is kept before the image takes the place of the last one:
    // an image that trusts a key whose private half was never written is a
    // machine nobody can reach, and whatever is said or written about the
    // build afterwards -- a report into a closed pipe, a full disk for the
    // manifest -- must not be able to come between the two (§13).
    let written = match steps.keeping {
        Some(keeping) => route.run(keeping, || {
            keep_material(&kept_in, (&read.config, &built.material), &handed, &servers)
        })?,
        None => Vec::new(),
    };
    let lock = crate::lock::updated(&route, steps.locking, built.lock.as_ref())?;
    let earlier = placed_with_record(
        &route,
        (steps.recording, steps.placing),
        (placing, &cache),
        (&named, &mut built.manifest, &built.system),
    )?;
    let cached = cache.used();
    if afterwards == Afterwards::Told {
        let done = finished(
            (place.home(), &display, &named),
            ((&read, &claimed), &built),
            (&kept_in, &derived, &held, &written),
            (earlier.as_ref(), lock),
        );
        told(output, &done, &route);
    }
    Ok(Made::of((config, place), &named, (built, cached)).carrying(vaulted, output))
}

impl Made {
    /// With the machine's own vault the image carries, where it carries one
    /// -- said, after the summary.
    fn carrying(mut self, vaulted: Option<Carried>, output: &Output) -> Self {
        if let Some(own) = vaulted.and_then(|carried| carried.own) {
            output.note(&own.said());
            self.vault = Some((own.written, own.passphrase));
        }
        self
    }

    /// What a build placed, named as `named` names the files of `config` --
    /// the machine `place` describes -- and what it used of its cache.
    fn of(
        (config, place): (&atomos_config::schema::Config, &Place),
        named: &placing::Named,
        (built, cached): (atomos_engine::build::Built, BTreeSet<Reference>),
    ) -> Self {
        // Not a failure -- the image is there -- but not silence either: a
        // build that caches nothing looks exactly like one that is slow for a
        // reason nobody can see. And an image whose packages are older than
        // the archive is an image somebody has to know about (Q-082).
        let warnings = built
            .report
            .unstored
            .iter()
            .map(|unstored| Said {
                warning: Warning::new(
                    &warnings::NOT_KEPT,
                    format!(
                        "{:?} was built but not kept: {}",
                        unstored.summary, unstored.why
                    ),
                ),
                because: None,
                lapsed: None,
            })
            .chain(built.warnings)
            .collect();
        Self {
            uki: named.uki(),
            warnings,
            vault: None,
            class: config.device_of().map(str::to_owned),
            lock: built.lock,
            record: named.record(),
            cached,
            sources: atomos_config::inputs::test_sources(config, place.file(), place.project()),
            measured: crate::testing::measuring::Measured::of(
                config,
                (place.file(), place.project()),
            ),
        }
    }
}

/// What a build made, for what it says about it.
struct Done<'a> {
    path: &'a Path,
    display: &'a str,
    named: &'a placing::Named,
    /// What it read, and what that claims with its protection matrix, as
    /// bound: the two the summary says together.
    read: (&'a Read, &'a reading::Claimed),
    built: &'a atomos_engine::build::Built,
    kept_in: &'a Path,
    /// What the project derives that the build made.
    derived: &'a [crate::derived::Made],
    /// The anchors the build made for the organisation's authorities.
    held: &'a [PathBuf],
    written: &'a [PathBuf],
    /// Why the steps that ran did, when any did.
    why: Option<Summary>,
    /// What the build changed in the project's lock list, when it did.
    lock: Option<Summary>,
}

/// What a finished build says, made from what it holds: where it was asked
/// and what it read, what it built and where it keeps its key material,
/// what it made for the project, and why its steps ran, as the record of
/// the build before explains it ([`told`] says it).
fn finished<'a>(
    (path, display, named): (&'a Path, &'a str, &'a placing::Named),
    (read, built): (
        (&'a Read, &'a reading::Claimed),
        &'a atomos_engine::build::Built,
    ),
    (kept_in, derived, held, written): (
        &'a Path,
        &'a [crate::derived::Made],
        &'a [PathBuf],
        &'a [PathBuf],
    ),
    (earlier, lock): (Option<&atomos_engine::recorded::Recorded>, Option<Summary>),
) -> Done<'a> {
    Done {
        path,
        display,
        named,
        read,
        built,
        kept_in,
        derived,
        held,
        written,
        why: ran_because(earlier, built),
        lock,
    }
}

/// The files [`beside_the_images`] names, written whole before the images
/// take their places and put in place with them, so that nothing said
/// afterwards -- into a closed pipe, onto a full disk -- can leave a new image
/// beside the last one's record (§13, Q-084). Answers the record it
/// replaces, read before it is: the build before, which says why a step ran
/// (Q-312). What the build used of `cache` is its root, registered by the
/// record's bytes before the record is put in place: a build killed between
/// the two leaves the record before it, and its root, as they were. The
/// record is laid with the [`durations`] of every step `route` ended before
/// it.
fn placed_with_record(
    route: &Route,
    (recording, placing_step): (usize, usize),
    (mut placing, cache): (placing::Placing, &Caching),
    (named, manifest, system): (
        &placing::Named,
        &mut atomos_engine::manifest::Manifest,
        &atomos_engine::build::System,
    ),
) -> Result<Option<atomos_engine::recorded::Recorded>, Error> {
    manifest.durations = durations(route);
    let earlier = std::fs::read_to_string(named.record())
        .ok()
        .and_then(|text| atomos_engine::recorded::Recorded::earlier(&text));
    let beside = beside_the_images(named, manifest, system);
    route.run(recording, || {
        cache.registered(&named.record(), manifest.json().as_bytes())?;
        beside
            .iter()
            .try_for_each(|(path, bytes)| placing.write(path, bytes))
    })?;
    route.run(placing_step, || placing.place())?;
    Ok(earlier)
}

/// How long each step of `route` that ended took, as the record keeps it
/// (docs/build/manifest.md): the times the steps' lines said, measured once,
/// in the route's order.
fn durations(route: &Route) -> Vec<atomos_engine::manifest::Timing> {
    route
        .timings()
        .into_iter()
        .map(|timing| atomos_engine::manifest::Timing {
            outcome: timing.outcome(),
            phase: timing.timed.phase,
            module: timing.timed.module,
            // A step of more than half a million years is no step.
            microseconds: u64::try_from(timing.took.as_micros()).unwrap_or(u64::MAX),
            step: timing.name,
        })
        .collect()
}

/// What a build writes beside its images, each by its name: the system image
/// and its verity partition, the files an update and an installer write into
/// a slot, and the boot loader that starts it (decision 0061); the record;
/// and the bill of materials made from it.
fn beside_the_images<'a>(
    named: &placing::Named,
    manifest: &atomos_engine::manifest::Manifest,
    system: &'a atomos_engine::build::System,
) -> Vec<(PathBuf, std::borrow::Cow<'a, [u8]>)> {
    use std::borrow::Cow;
    vec![
        (named.system(), Cow::Borrowed(system.image.as_slice())),
        (
            named.verity(),
            Cow::Borrowed(system.verity.partition.as_slice()),
        ),
        (named.loader(), Cow::Borrowed(system.loader.as_slice())),
        (named.record(), Cow::Owned(manifest.json().into_bytes())),
        (
            named.sbom(),
            Cow::Owned(atomos_engine::sbom::cyclonedx(manifest).into_bytes()),
        ),
    ]
}

/// The engine's stages, each a step on the route, timed as what it is
/// (roadmap M15.49); the first of them.
pub(crate) fn staged(route: &Route, stages: &atomos_engine::progress::Stages) -> usize {
    let placed: Vec<usize> = stages
        .names()
        .iter()
        .zip(stages.kinds())
        .map(|(name, kind)| {
            route.add_timed(
                name.as_str(),
                Timed {
                    phase: kind.phase(),
                    module: kind.module().map(atomos_modulekit::module::ModuleId::word),
                },
            )
        })
        .collect();
    placed.first().copied().unwrap_or_default()
}

/// Say what a build made: its [`tables`], and after them its notes. Its
/// warnings are the command's to say, at the end of everything.
fn told(output: &Output, done: &Done<'_>, route: &Route) {
    for said in tables(done, route) {
        output.summary(&said);
    }
    let (read, _) = done.read;
    read.noted(done.path, output);
}

/// The tables a build ends with, in the order they are said: what it stood
/// on, did, made and decided; why its steps ran and what it changed in the
/// lock list, where it did; the key material it kept, where it made any;
/// and last what the image needs of a machine's hardware (STD-DOC-17).
fn tables(done: &Done<'_>, route: &Route) -> Vec<Summary> {
    let Done {
        display,
        named,
        read,
        built,
        kept_in,
        derived,
        held,
        written,
        why,
        lock,
        ..
    } = done;
    let mut said = summary(display, named, *read, built, kept_in, route);
    crate::derived::told(derived, &mut said);
    crate::authorities::told(held, !derived.is_empty(), &mut said);
    let mut tables = vec![said];
    tables.extend([why, lock].into_iter().flatten().cloned());
    if !built.material.is_empty() {
        tables.push(kept(kept_in, &built.material, written));
    }
    tables.push(needs(&built.manifest.requirements));
    tables
}

/// What the image needs of a machine's hardware, at its minimum and where
/// it recommends more: the profile its record carries and its manifest
/// signs (Q-289, Q-318), each row as `atomos-hardware` says it, the one
/// source the installer, every update and `atomos doctor` hold a machine
/// to.
fn needs(requirements: &atomos_hardware::requirements::Requirements) -> Summary {
    let mut summary = Summary::new(NEEDS);
    for row in requirements.rows() {
        summary.row(row);
    }
    summary
}

/// The title of the table of what the image needs of a machine: the
/// build's last, and `atomos doctor`'s beside what the machine has.
pub(crate) const NEEDS: &str = "What the image needs";

/// How a stage that ended is shown on the route: done where it ran, cached
/// where the cache served it.
fn shown(how: Ended) -> atomos_output::Ended {
    match how {
        Ended::Ran => atomos_output::Ended::Done,
        Ended::FromTheCache => atomos_output::Ended::Cached,
    }
}

/// The engine's stages, as steps on the route from `first` on.
pub(crate) struct Leg<'a> {
    route: &'a Route,
    first: usize,
    /// Stages that began and have not ended: the one a build fails in is one
    /// of them.
    running: Mutex<Vec<usize>>,
}

impl<'a> Leg<'a> {
    /// The stages on `route`, the first of them its step `first`: none
    /// running yet.
    pub(crate) fn from(route: &'a Route, first: usize) -> Self {
        Self {
            route,
            first,
            running: Mutex::new(Vec::new()),
        }
    }

    /// What ends the build when a stage is stuck in this process past its
    /// limit, which cannot be interrupted: said as a build that failed says
    /// it, and the command exits (decision 0051).
    fn ending<'b>(
        &'b self,
        output: &'b Output,
        display: &'b str,
    ) -> impl Fn(&atomos_engine::watchdog::Overran) + Sync + 'b {
        move |overran| {
            self.failed();
            output.error(&format!("{display}: building the image: {overran}"));
            std::process::exit(1);
        }
    }

    fn running(&self) -> std::sync::MutexGuard<'_, Vec<usize>> {
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The build failed: in every stage still running.
    pub(crate) fn failed(&self) {
        for stage in std::mem::take(&mut *self.running()) {
            self.route.fail(self.first + stage);
        }
    }
}

impl Progress for Leg<'_> {
    fn began(&self, stage: usize) {
        self.running().push(stage);
        self.route.begin(self.first + stage);
    }

    fn ended(&self, stage: usize, how: Ended) {
        self.running().retain(|running| *running != stage);
        self.route.end(self.first + stage, shown(how));
    }
}

/// A sandbox of its own per build, in a directory beside the cache that every
/// build's sandbox shares (Q-077): what it materialises is a whole root
/// filesystem, and that belongs where the operating system may clear it rather
/// than in whatever directory somebody ran the build from.
///
/// With Debian's packages kept between builds and shared by all of them (§13),
/// a fresh build's too: each is held to the SHA-256 its signed index names
/// whenever it is handed over, and fetched again where it does not hold
/// (Q-307).
pub(crate) fn sandbox_for(root: &Path) -> Result<atomos_engine::sandbox::Sandbox, Error> {
    atomos_engine::sandbox::Sandbox::new(root.join("sandbox"), root.join("packages"))
        .context("preparing the build sandbox")
}

/// Why the steps of `built` that ran did, as the record of the build before,
/// `earlier`, explains it (Q-312); none where every step came from the cache.
fn ran_because(
    earlier: Option<&atomos_engine::recorded::Recorded>,
    built: &atomos_engine::build::Built,
) -> Option<Summary> {
    let archive = built.manifest.archive.as_ref();
    why_ran(&atomos_engine::miss::explained(
        &built.manifest.steps,
        archive.and_then(|archive| archive.state.as_deref()),
        earlier,
    ))
}

/// The steps that ran and why, each run of steps with one reason a row:
/// the first of them, how many more, and the reason.
fn why_ran(missed: &[(String, atomos_engine::miss::Miss)]) -> Option<Summary> {
    let first = missed.first()?;
    let mut summary = Summary::new("Why steps ran");
    let mut run = (first, 0_usize);
    for one in &missed[1..] {
        if one.1 == run.0.1 {
            run.1 += 1;
        } else {
            summary.row(said_run(run));
            run = (one, 0);
        }
    }
    summary.row(said_run(run));
    Some(summary)
}

/// One run of steps with one reason, as a row.
fn said_run(((step, why), more): (&(String, atomos_engine::miss::Miss), usize)) -> [String; 2] {
    let steps = match more {
        0 => step.clone(),
        more => format!("{step}, and {more} more"),
    };
    [steps, why.to_string()]
}

/// A size as a person reads it, and as a script compares it.
fn sized(bytes: u64) -> String {
    format!("{} ({bytes} bytes)", size(bytes))
}

/// What a build says when it is done: what it stood on, what it did, what it
/// made, and the record of it beside the image.
fn summary(
    display: &str,
    named: &placing::Named,
    (read, claimed): (&Read, &reading::Claimed),
    built: &atomos_engine::build::Built,
    kept_in: &Path,
    route: &Route,
) -> Summary {
    let mut summary = Summary::new("Build complete");
    summary.row(["Configuration", display]);
    if !built.release.is_empty() {
        summary.row([
            "Debian",
            &format!("{}, the one this atomos builds on", built.release),
        ]);
    }
    if let Some(archive) = archive_said(&built.upstream) {
        summary.row(["Archive", &archive]);
    }
    summary.row([
        "Steps",
        &format!(
            "{} run, {} from the cache",
            built.report.ran.len(),
            built.report.reused.len()
        ),
    ]);
    summary.row(["Packages", &packages_said(built)]);
    summary.row(["Fetched", &crate::fetching::summary(built.fetched)]);
    summary.row([
        "Root filesystem",
        &format!("{} paths, {}", built.entries, sized(built.root)),
    ]);
    summary.row(["Boot image", &sized(built.bytes)]);
    summary.row([
        "Secure Boot",
        &format!("signed with the db key in {}", kept_in.display()),
    ]);
    summary.row(["Took", &atomos_output::duration(route.elapsed())]);
    read.told(claimed, &mut summary);

    // Each file the build wrote.
    summary.section("Files");
    for row in files_said(named, built) {
        summary.row(row);
    }
    summary
}

/// The summary's rows of files: the UKI, by its size and its name; the
/// system for a slot and its verity partition, and the boot loader; the
/// record and the bill of materials.
fn files_said(named: &placing::Named, built: &atomos_engine::build::Built) -> Vec<[String; 3]> {
    let mut rows = vec![[
        "uki".to_owned(),
        sized(built.bytes),
        named.uki().display().to_string(),
    ]];
    rows.extend([
        [
            "system".to_owned(),
            sized(built.system.image.len() as u64),
            named.system().display().to_string(),
        ],
        [
            "verity".to_owned(),
            sized(built.system.verity.partition.len() as u64),
            named.verity().display().to_string(),
        ],
        [
            "loader".to_owned(),
            sized(built.system.loader.len() as u64),
            named.loader().display().to_string(),
        ],
    ]);
    rows.extend([
        [
            "record".to_owned(),
            String::new(),
            named.record().display().to_string(),
        ],
        [
            "sbom".to_owned(),
            String::new(),
            named.sbom().display().to_string(),
        ],
    ]);
    rows
}

/// What the summary says of the packages: how many dpkg installed, the
/// root's among them (Q-375) -- the record names each.
fn packages_said(built: &atomos_engine::build::Built) -> String {
    format!(
        "{} installed by dpkg, the root's among them; each in the record by version and SHA-256",
        built.manifest.packages.len()
    )
}

/// What the summary says of the archive a build installed from: none for a
/// build that installed nothing.
fn archive_said(upstream: &Asked) -> Option<String> {
    match upstream {
        Asked::Nothing => None,
        Asked::Answered { source, .. } => Some(format!("{source}, asked now")),
        Asked::Recorded { source, .. } => {
            Some(format!("{source}, as recorded, from snapshot.debian.org"))
        }
        Asked::Remembered { source, .. } | Asked::Unknown { source, .. } => {
            Some(format!("{source}, NOT ANSWERED -- see the warning below"))
        }
    }
}

/// The second half of what a build delivers, said on its own and plainly:
/// this is the only moment the private half exists anywhere the operator can
/// reach, and a build that wrote it silently is a build after which somebody
/// deletes a directory they needed (§6a, §13).
fn kept(
    directory: &Path,
    material: &atomos_engine::material::Material,
    written: &[PathBuf],
) -> Summary {
    let mut summary = Summary::new(format!("Key material in {}", directory.display()));
    for (name, _) in material.pairs() {
        let how = if material.fresh().iter().any(|made| made == name) {
            "made now -- this is the only copy of the private half"
        } else {
            "kept from an earlier build"
        };
        summary.row([name, how]);
    }
    if !written.is_empty() {
        summary.section("Written");
        for path in written {
            summary.row([path.display().to_string()]);
        }
    }
    summary
}

/// What this machine needs of every build, judged before anything is
/// fetched (M15.54, the one requirements table) by what it was `found` to
/// be: refused where it falls short of a row that refuses, every other
/// shortfall said as the catalogue's `build-machine-short`.
///
/// # Errors
///
/// The first row that refuses, said with its id.
fn started(found: &atomos_engine::host::Found, output: &Output) -> Result<(), anyhow::Error> {
    for short in atomos_engine::host::build_start(found)? {
        output.finding(&atomos_config::warnings::BUILD_MACHINE_SHORT, &short);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;

    use atomos_engine::build::Built;
    use atomos_engine::manifest;
    use atomos_engine::material::Material;
    use atomos_engine::miss::{Miss, Outcome};
    use atomos_engine::recorded::Recorded;
    use atomos_engine::run::Report;
    use atomos_engine::store::Unstored;
    use atomos_engine::upstream::Asked;
    use atomos_output::Summary;

    use super::{
        Made, archive_said, beside_the_images, files_said, kept, packages_said, placing,
        ran_because, shown, sized, testable, toolchain, version_asked, why_ran,
    };

    /// Verifies: REQ-BUILD-707. Technique: equivalence partitioning over a
    /// compiler stated. Oracle: Q-328 -- a record names the compiler
    /// `atomos-version` states, its release as its release and its commit
    /// as its commit.
    #[test]
    fn a_stated_compiler_is_named_whole_in_a_record() {
        assert_eq!(
            toolchain(atomos_version::Toolchain {
                release: "1.101.0",
                commit: "fedcba9876543210fedcba9876543210fedcba98",
            }),
            manifest::Toolchain {
                release: "1.101.0".to_owned(),
                commit: "fedcba9876543210fedcba9876543210fedcba98".to_owned(),
            }
        );
    }

    /// Requirement: a build starts only on a machine with the room a
    /// package step takes, and says each other shortfall of the table's
    /// rows by its id (M15.54 B3). Technique: boundary at the least room,
    /// on a machine found tight in memory. Oracle: the requirements table
    /// (`build.space` refuses below 2 GiB, `build.memory` warns).
    #[test]
    fn a_build_is_refused_short_of_room_by_the_row_s_id_and_warned_of_the_rest() {
        let output = atomos_output::Output::new(false);
        let found = |free: u64| atomos_engine::host::Found {
            space: Some(("/cache".to_owned(), free)),
            memory: Some(1),
            clock: Some(true),
            ..atomos_engine::host::Found::default()
        };
        let refused = super::started(&found(atomos_engine::host::LEAST_SPACE - 1), &output)
            .expect_err("refused");
        let refused = atomos_error::said(refused.as_ref());
        assert!(
            refused.starts_with("build.space: the cache at /cache has "),
            "{refused}"
        );
        super::started(&found(atomos_engine::host::LEAST_SPACE), &output).expect("warned only");
    }

    /// Requirement: the engine's stages are steps of the build's route,
    /// from its step `first` on -- each begun and ended, one from the cache
    /// as cached -- and a build that fails fails those still running
    /// (decision 0023). Technique: state transition through began, ended
    /// and failed. Oracle: the stages the leg holds running.
    #[test]
    fn the_engine_s_stages_are_steps_of_the_route_from_its_first_on() {
        use atomos_engine::progress::{Ended, Progress as _};

        let route = atomos_output::Output::new(false).route("Build gw");
        let first = route.add("Derive build plan") + 1;
        for stage in ["Verify", "Read package indexes", "Check build sandbox"] {
            route.add(stage);
        }
        route.plan();
        let leg = super::Leg::from(&route, first);
        leg.began(0);
        leg.ended(0, Ended::Ran);
        leg.began(1);
        leg.began(2);
        leg.ended(1, Ended::FromTheCache);
        assert_eq!(*leg.running(), [2]);
        leg.failed();
        assert!(leg.running().is_empty());
        // Failed once: a second failure finds nothing running.
        leg.failed();
        assert!(leg.running().is_empty());
    }

    /// The rows of the table titled `title` in a transcript of the page
    /// `text`, the first after the line `after` -- each its label and its
    /// text, a row's text written over several lines joined -- and the
    /// table's lines' width.
    fn table(text: &str, after: &str, title: &str) -> (Vec<[String; 2]>, usize) {
        let opening = format!("\u{250c}\u{2500} {title} ");
        let mut lines = text
            .lines()
            .skip_while(|line| !line.contains(after))
            .skip_while(|line| !line.starts_with(&opening));
        let width = lines.next().map_or(0, |line| line.chars().count());
        let mut rows: Vec<[String; 2]> = Vec::new();
        for line in lines.take_while(|line| line.starts_with('\u{2502}')) {
            let inner = line
                .trim_start_matches('\u{2502}')
                .trim_end_matches('\u{2502}')
                .trim_end();
            let inner = inner.strip_prefix(' ').unwrap_or(inner);
            match inner.split_once("  ") {
                Some((label, said)) if !label.trim().is_empty() => {
                    rows.push([label.to_owned(), said.trim().to_owned()]);
                }
                _ => {
                    if let Some(last) = rows.last_mut() {
                        last[1] = format!("{} {}", last[1], inner.trim());
                    }
                }
            }
        }
        (rows, width)
    }

    /// The build of the office's gateway docs/cli.md shows ends with what
    /// its image needs of a machine, as the configuration derives it for
    /// the boot image that transcript shows (C-DOCS-4): the page held to the
    /// one source, never to a copy of its numbers.
    ///
    /// Verifies: STD-DOC-17, STD-UNI-05.
    #[test]
    fn the_page_s_build_ends_with_the_requirements_its_configuration_derives() {
        let page = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/cli.md"),
        )
        .expect("docs/cli.md");
        let gateway = "examples/office/gw01.atomos.yaml";
        let (built, _) = table(&page, gateway, "Build complete");
        let uki: u64 = built
            .iter()
            .find(|[label, _]| label == "Boot image")
            .and_then(|[_, said]| {
                said.split_once('(')?
                    .1
                    .strip_suffix(" bytes)")?
                    .parse()
                    .ok()
            })
            .expect("the transcript's boot image, to the byte");
        let (shown, width) = table(&page, gateway, super::NEEDS);
        let project = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples/office/atomos.project.yaml");
        let (config, _) = crate::reading::assembled(&project, "gw01").expect("assembled");
        let requirements = atomos_config::requirements::derived(
            &config,
            &atomos_config::requirements::Image {
                uki,
                fixed: atomos_image::disk::BOOT_DISK,
            },
        );
        assert_eq!(shown, requirements.rows());
        assert_eq!(width, 100, "the width every table of the page is shown at");
        assert!(
            built.iter().all(|[label, _]| label != "Memory"),
            "said once, in its own table"
        );
    }

    /// A machine bound on the sockets it names is claimed, and its
    /// protection matrix read, as it is bound: a VLAN its socket carries
    /// untagged is judged by no tag, a tagged one still is (Q-052, Q-494).
    #[test]
    fn a_machine_bound_on_its_sockets_is_claimed_and_its_matrix_read_as_bound() {
        // Technique: state transition, read then bound. Oracle: the
        // gateway fixture's file, which carries `dmz` untagged and `voice`
        // tagged; the ingress program judges a frame by its tag alone
        // (`ingress:judged`). Its `updates` line is left out: the project
        // admits no administrator here, which a push needs.
        let directory = tempfile::Builder::new()
            .prefix("atomos-bound-")
            .tempdir()
            .expect("a directory of the test's own");
        let fixture =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("data/machines/gateway");
        atomos_testkit::mode::copied(
            fixture.join("atomos.project.yaml"),
            directory.path().join("atomos.project.yaml"),
        )
        .expect("the project");
        // The `updates` block is left out whole: its key's line and the lines
        // indented under it, as the canonical form writes a block.
        let mut within_updates = false;
        let machine: String = std::fs::read_to_string(fixture.join("gateway.atomos.yaml"))
            .expect("the machine")
            .lines()
            .filter(|line| {
                within_updates =
                    line.starts_with("updates:") || (within_updates && line.starts_with(' '));
                !within_updates
            })
            .flat_map(|line| [line, "\n"])
            .collect();
        std::fs::write(directory.path().join("gateway.atomos.yaml"), machine)
            .expect("the machine written");
        let located = crate::reading::located(Some(directory.path())).expect("the project");
        let places =
            crate::reading::chosen(located.places, &["gateway".to_owned()]).expect("its machine");
        let route = atomos_output::Output::new(false).route("Build gateway");
        let reading = crate::reading::Reading::on(&route);
        let (display, mut read) =
            crate::reading::checked(&places[0], &route, &reading).expect("it reads");
        let judged = |read: &crate::reading::Read, network: &str| {
            let id = format!("ingress:judged/{network}");
            let claimed = crate::reading::derived(&display, &read.config).expect("it claims");
            (
                claimed.claims.iter().any(|claim| claim.id == id),
                claimed.protection.said().contains(&format!("`{id}`")),
            )
        };
        // Unbound, every VLAN is a tag on its socket.
        assert_eq!(judged(&read, "dmz"), (true, true));
        super::bound_where_asked(&route, &display, &mut read, None).expect("it binds");
        assert_eq!(judged(&read, "dmz"), (false, false));
        assert_eq!(judged(&read, "voice"), (true, true));
    }

    /// A build's tables end with the hardware its image needs, as the
    /// record's requirements say it, and say it nowhere else (C-DOCS-4;
    /// state: a build with key material made and one without).
    ///
    /// Verifies: STD-DOC-17.
    #[test]
    fn a_build_ends_with_the_hardware_its_image_needs() {
        let directory = tempfile::Builder::new()
            .prefix("atomos-needs-")
            .tempdir()
            .expect("a directory of the test's own");
        let file = directory.path().join("gw.atomos.yaml");
        std::fs::write(&file, "target: vm\n").expect("a configuration");
        atomos_config::recommended::write(&file).expect("its choices written");
        let route = atomos_output::Output::new(false).route("Build gw");
        let reading = crate::reading::Reading::on(&route);
        let (display, read) =
            crate::reading::checked(&crate::reading::Place::File(file.clone()), &route, &reading)
                .expect("it reads");
        let claimed = crate::reading::derived(&display, &read.config).expect("it claims");
        let named = placing::Named::new(Some(std::path::Path::new("out/gw.efi")), &read.config);
        let mut built = built();
        let mut expected = Summary::new(super::NEEDS);
        for row in built.manifest.requirements.rows() {
            expected.row(row);
        }
        for material in [false, true] {
            if material {
                built.material = Material::produced(
                    &[atomos_engine::material::Want {
                        name: "ssh-gw".to_owned(),
                        comment: "gw".to_owned(),
                        kind: atomos_cryptography::policy::keys::KeyKind::AccountSsh,
                    }],
                    &atomos_engine::material::Given::new(),
                )
                .expect("a key");
            }
            // An anchor held where the build made key material, none where
            // it made none.
            let held = if material {
                vec![std::path::PathBuf::from("authorities/example.pem")]
            } else {
                Vec::new()
            };
            let done = super::finished(
                (&file, &display, &named),
                ((&read, &claimed), &built),
                (std::path::Path::new("keys"), &[], &held, &[]),
                (None, None),
            );
            let tables = super::tables(&done, &route);
            // The summary, why its step ran -- no build before it -- the key
            // material where it was made, and what a machine needs last.
            assert_eq!(tables.len(), 3 + usize::from(material));
            assert!(format!("{:?}", tables[1]).contains("\"Why steps ran\""));
            assert_eq!(tables.last(), Some(&expected));
            let summary = format!("{:?}", tables[0]);
            assert!(!summary.contains("\"Processors\""));
            assert_eq!(
                summary.contains(
                    "an anchor holding an organisation's authority to the project's domain and \
                     its cross-certificate, made now and kept in authorities/example.pem"
                ),
                material,
                "{summary}"
            );
        }
    }

    #[test]
    fn a_version_asked_for_is_a_minute_written_as_one_or_refused() {
        assert_eq!(version_asked(None).expect("none asked"), None);
        assert_eq!(
            version_asked(Some("20261214T0517Z".into())).expect("asked"),
            Some("20261214T0517Z".to_owned())
        );
        for wrong in [
            "20261214T0517",
            "2026-12-14",
            "20261214T2517Z",
            "00000101T0000Z",
            "",
        ] {
            let refused = format!(
                "{:#}",
                version_asked(Some(wrong.into())).expect_err("refused")
            );
            assert!(
                refused.contains(&format!("ATOMOS_BUILD_VERSION={wrong}: a version is")),
                "{refused}"
            );
        }
    }

    /// A build loads the key material it wants from where it
    /// keeps it, and makes that directory ready for what it makes, before
    /// anything is built -- or stops, naming the directory (§13, `given` and
    /// `ready`). Technique: partition of the directory -- under a file, so
    /// that nothing in it can be read; one that cannot be made; one that can.
    /// Oracle: the refusal says which of the two failed and where; where it
    /// can, the pair wanted is made now.
    #[test]
    fn a_build_s_material_is_loaded_and_made_ready_or_refused_naming_where() {
        use atomos_cryptography::policy::keys::KeyKind;
        use atomos_engine::material::Want;
        let directory = tempfile::Builder::new()
            .prefix("atomos-key-material-")
            .tempdir()
            .expect("a directory of the test's own");
        let mut config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "target: vm\n")
            .expect("parses");
        let wants = [Want {
            name: "ssh-nick".to_owned(),
            comment: "nick@gw".to_owned(),
            kind: KeyKind::AccountSsh,
        }];
        let route = atomos_output::Output::new(false).route("Build gw");
        let file = directory.path().join("a-file");
        std::fs::write(&file, "").expect("written");
        let under = file.join("keys");
        let Err(unread) = super::key_material(&route, &under, &wants, &mut config) else {
            panic!("nothing under a file can be read");
        };
        let said = atomos_error::said(unread.as_ref());
        assert!(
            said.starts_with(&format!("reading the material in {}: ", under.display())),
            "{said}"
        );
        let (made, handed) =
            super::key_material(&route, &directory.path().join("keys"), &wants, &mut config)
                .expect("made");
        assert_eq!(made.fresh(), ["ssh-nick"]);
        assert!(handed.is_empty(), "no peer of the build's");

        // Root may write anywhere, its permissions or not: what follows only
        // where this is not root.
        if atomos_syscall::process::geteuid().is_root() {
            return;
        }
        let closed = directory.path().join("closed");
        std::fs::create_dir(&closed).expect("made");
        atomos_testkit::mode::set(&closed, 0o500).expect("closed");
        let unmade = closed.join("keys");
        let refused = super::key_material(&route, &unmade, &wants, &mut config).map(|_| ());
        atomos_testkit::mode::set(&closed, 0o700).expect("open again");
        let unkept = refused.expect_err("its directory cannot be made");
        let said = atomos_error::said(unkept.as_ref());
        assert!(
            said.starts_with(&format!("keeping the material in {}: ", unmade.display())),
            "{said}"
        );
    }

    #[test]
    fn a_build_s_material_is_kept_with_its_peers_files_or_said_where_it_could_not_be() {
        use atomos_engine::material::{Given, Material, Want};
        let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "target: vm\n")
            .expect("parses");
        let material = Material::produced(
            &[Want {
                name: "ssh-nick".to_owned(),
                comment: "nick@gw".to_owned(),
                kind: atomos_cryptography::policy::keys::KeyKind::AccountSsh,
            }],
            &Given::new(),
        )
        .expect("a key");
        let directory = tempfile::tempdir().expect("a directory");
        let kept_in = directory.path().join("keys");
        // The machine's own pair, private then public; no peer was handed
        // a file, so nothing more.
        let written = super::keep_material(
            &kept_in,
            (&config, &material),
            &[],
            &std::collections::BTreeMap::new(),
        )
        .expect("kept");
        assert_eq!(
            written,
            [kept_in.join("ssh-nick"), kept_in.join("ssh-nick.pub")]
        );
        // Somewhere no directory can be made: said, naming where.
        let blocked = directory.path().join("a-file");
        std::fs::write(&blocked, "").expect("written");
        let said = format!(
            "{:#}",
            super::keep_material(
                &blocked,
                (&config, &material),
                &[],
                &std::collections::BTreeMap::new()
            )
            .expect_err("refused")
        );
        assert!(
            said.starts_with(&format!("keeping the material in {}", blocked.display())),
            "{said}"
        );
    }

    #[test]
    fn a_build_for_a_test_needs_its_daemon_before_it_builds() {
        use crate::program::Wanted;
        let directory = tempfile::Builder::new()
            .prefix("atomos-testable-")
            .tempdir()
            .expect("a directory of the test's own");
        // What ships needs none.
        assert!(testable(Wanted::WhatShips).is_ok());
        // A test's build, its daemon not there.
        let missing = directory.path().join("atomos-testd");
        let said = format!(
            "{:#}",
            testable(Wanted::ATest(Some(&missing))).expect_err("no daemon")
        );
        assert!(said.starts_with("cannot read atomos-testd at "), "{said}");
        // Its daemon there -- any ELF program stands for it here.
        let daemon = std::env::current_exe().expect("this test's own program");
        assert!(testable(Wanted::ATest(Some(&daemon))).is_ok());
    }

    /// The programs [`super::shipped_programs`] reads for `config`, each
    /// handed as `/bin/true` by `--program`: by name, with the place and
    /// the mode its module lays it with -- beside the time service and the
    /// USB admission service, which every machine runs, and atomos Setup's
    /// install program, which every image carries: those are asserted
    /// there.
    fn shipped(config: &atomos_config::schema::Config) -> Vec<(String, String, u32)> {
        let program = std::path::PathBuf::from("/bin/true");
        let every = crate::program::every_program_at(&program);
        let asked = crate::program::Where {
            programs: crate::program::Given(&every),
            ..crate::program::Where::default()
        };
        let registry = atomos_modules::registry().expect("the modules");
        let mut read = super::shipped_programs(config, &registry, &asked).expect("read");
        let bytes = std::fs::read(&program).expect("a program");
        assert!(
            read.values().all(|read| *read == bytes),
            "{:?}",
            read.keys()
        );
        // The time service and the USB admission service, which every
        // machine's modules run (decisions 0207 and 0310), read for each;
        // said apart from those a condition brings.
        for every in [&atomos_programs::TIME, &atomos_programs::HOTPLUG] {
            assert!(read.remove(every.name).is_some(), "{:?}", read.keys());
        }
        // atomos Setup's install program, which every image carries
        // (roadmap M8.29): read for each machine as well.
        assert!(
            read.remove(atomos_programs::SETUP.name).is_some(),
            "{:?}",
            read.keys()
        );
        let runs = registry.runs(config);
        read.into_keys()
            .map(|name| {
                let run = runs
                    .iter()
                    .find(|run| run.program.name == name)
                    .expect("a module runs it");
                (name, run.program.path.to_owned(), run.mode)
            })
            .collect()
    }

    /// A service of atomos's own, where every one lives, and its mode.
    fn service(program: &atomos_programs::Program, mode: u32) -> (String, String, u32) {
        (
            program.name.to_owned(),
            format!("/usr/lib/atomos/{}", program.name),
            mode,
        )
    }

    #[test]
    fn a_machine_is_built_with_the_programs_its_modules_run_and_no_other() {
        // Requirement: the build reads the programs of atomos's own the
        // configuration's modules run, each once, where its option names
        // it (roadmap M15.101). Technique: one machine for each module's
        // condition, and one with none. Oracle: the module's condition as
        // its units are written on it.
        let pooled = atomos_config::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            "pools:\n  - name: data\n    disks: 1\n    \
             mirrored: false\n    datasets:\n      - name: srv\n        path: /srv\n",
        )
        .expect("parses");
        assert_eq!(shipped(&pooled), [service(&atomos_programs::POOLS, 0o700)]);
        let bare = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("parses");
        assert_eq!(shipped(&bare), []);
        let mut published =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("parses");
        published.published = Some(atomos_config::schema::update::Published {
            project: "office".to_owned(),
            at: atomos_config::error::Location { line: 1, column: 1 },
            administrators: Vec::new(),
            recovery: None,
            brake: atomos_brake::limits::Limits::default(),
            entries: atomos_brake::kept::Kept::default(),
        });
        // And lays a version on trial's drop-ins by its generator.
        assert_eq!(
            shipped(&published),
            [
                service(&atomos_programs::TRIAL_GENERATOR, 0o755),
                service(&atomos_programs::UPDATE, 0o755)
            ]
        );
        // A machine that asks upstream fetches the feeds, and attaches the
        // XDP program to the network it is on.
        let asking = atomos_config::recommended::machine(
            "name: desk\nnetworks:\n  - name: home\n    range: 192.168.1.0/24\n    internet: \
             outbound\nmachines:\n  - name: desk\n    instances: one\n",
            "desk",
            "networks:\n  - network: home\n    address: 192.168.1.20\n    gateway: \
             192.168.1.1\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
        )
        .expect("the machine assembles");
        assert_eq!(
            shipped(&asking),
            [
                service(&atomos_programs::FEEDS, 0o755),
                service(&atomos_programs::INGRESS, 0o755)
            ]
        );
        // A gateway whose project takes no feed of names still fetches
        // what its firewall drops by (decision 0092); its vault opens at
        // boot, so the keyring comes too; and it serves its network, so it
        // sizes its connection table by its memory (measurement 0097).
        let forwarding = atomos_config::recommended::assembled(
            atomos_config::project::FILE,
            "name: club\ndomain: club.example.org\nthreats:\n  - feed: drop\nnetworks:\n  - \
             name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n  - name: wan\n    internet: \
             exposed\nmachines:\n  - name: gw\n    instances: one\n",
            &[(
                "gw",
                "gw.atomos.yaml",
                "networks:\n  - network: lan\n    role: provider\n  - network: wan\n    role: \
                 consumer\n    address: dhcp\nvault:\n  unlock: passphrase\ndns:\n  upstream: \
                 [9.9.9.9, 149.112.112.112]\nfirewall:\n  routes:\n    - from: lan\n      to: \
                 wan\n",
            )],
        )
        .expect("the machine assembles")
        .remove(0);
        assert_eq!(
            atomos_config::threats::of(&forwarding)
                .expect("it asks upstream")
                .feeds,
            []
        );
        assert_eq!(
            shipped(&forwarding),
            [
                service(&atomos_programs::CONNECTION_TABLE, 0o700),
                service(&atomos_programs::FEEDS, 0o755),
                service(&atomos_programs::INGRESS, 0o755),
                service(&atomos_programs::KEYRING, 0o755)
            ]
        );
        // A machine of a project that names a receiver, whose vault opens
        // at boot, ships its journal.
        let shipping = atomos_config::recommended::on(
            "domain: office.example.com\ntelemetry:\n  to: \
             https://telemetry.office.example.com:4318\n",
            "target: vm\nvault:\n  unlock: passphrase\n",
        )
        .expect("it reads");
        assert_eq!(
            shipped(&shipping),
            [
                service(&atomos_programs::KEYRING, 0o755),
                service(&atomos_programs::NODE, 0o755)
            ]
        );
        // One that keeps its domain by DynDNS, over its uplink.
        let keeping = atomos_config::recommended::on(
            "domain: office.example.com\nnetworks:\n  - name: wan\n    internet: exposed\n",
            "networks:\n  - network: wan\nvault:\n  unlock: passphrase\ndyndns:\n  rfc2136: \
             ns1.example.net\n  key_name: office-update.example.net\n  key: vault:tsig\n",
        )
        .expect("it reads");
        assert_eq!(
            shipped(&keeping),
            [
                service(&atomos_programs::DYNDNS, 0o755),
                service(&atomos_programs::INGRESS, 0o755),
                service(&atomos_programs::KEYRING, 0o755)
            ]
        );
    }

    #[test]
    fn a_router_that_reflects_is_built_with_atomos_reflect_and_one_that_reflects_nothing_is_not() {
        // Requirement: the reflect module runs atomos-reflect where the
        // machine reflects anything (roadmap M5.68). Technique: equivalence
        // partitioning on whether the configuration reflects. Oracle: the
        // reflection's rule (R1) -- a route between two provided, wired,
        // internet-less networks is a pair; without the route the same
        // router reflects nothing. With the route it forwards, and fetches
        // what its firewall drops by (decision 0092). Either way it serves
        // its networks, and so sizes the connection table it carries their
        // connections in by its memory (measurement 0097).
        let blocks = "name: home\ndomain: home.arpa\nnetworks:\n  - name: lan\n    range: \
                      192.168.10.0/24\n    vlan: 10\n  - name: printers\n    range: \
                      192.168.20.0/24\n    vlan: 20\nmachines:\n  - name: gw\n    instances: one\n";
        let router = |routes: &str| {
            atomos_config::recommended::machine(
                blocks,
                "gw",
                &format!(
                    "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: \
                     provider\n  - network: printers\n    role: provider\n{routes}"
                ),
            )
            .expect("the machine assembles")
        };
        let reflecting = router("firewall:\n  routes:\n    - from: lan\n      to: printers\n");
        assert_eq!(
            shipped(&reflecting),
            [
                service(&atomos_programs::CONNECTION_TABLE, 0o700),
                service(&atomos_programs::FEEDS, 0o755),
                service(&atomos_programs::INGRESS, 0o755),
                service(&atomos_programs::KEYRING, 0o755),
                service(&atomos_programs::REFLECT, 0o755)
            ]
        );
        assert_eq!(
            shipped(&router("")),
            [
                service(&atomos_programs::CONNECTION_TABLE, 0o700),
                service(&atomos_programs::INGRESS, 0o755),
                service(&atomos_programs::KEYRING, 0o755)
            ]
        );
    }

    #[test]
    fn a_program_a_module_runs_that_is_not_there_is_said_naming_it() {
        let pooled = atomos_config::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            "pools:\n  - name: data\n    disks: 1\n    \
             mirrored: false\n    datasets:\n      - name: srv\n        path: /srv\n",
        )
        .expect("parses");
        // Every image's admission service and time service found, the
        // pools' program not.
        let missing = [
            crate::command_line::arguments::ProgramAt {
                program: &atomos_programs::HOTPLUG,
                path: std::path::PathBuf::from("/bin/true"),
            },
            crate::command_line::arguments::ProgramAt {
                program: &atomos_programs::POOLS,
                path: std::path::PathBuf::from("/nonexistent/atomos-pools"),
            },
            crate::command_line::arguments::ProgramAt {
                program: &atomos_programs::TIME,
                path: std::path::PathBuf::from("/bin/true"),
            },
            crate::command_line::arguments::ProgramAt {
                program: &atomos_programs::SETUP,
                path: std::path::PathBuf::from("/bin/true"),
            },
        ];
        let asked = crate::program::Where {
            programs: crate::program::Given(&missing),
            ..crate::program::Where::default()
        };
        let registry = atomos_modules::registry().expect("the modules");
        let error = super::shipped_programs(&pooled, &registry, &asked).expect_err("missing");
        assert!(
            atomos_error::said(error.as_ref()).contains("/nonexistent/atomos-pools"),
            "{}",
            atomos_error::said(error.as_ref())
        );
    }

    #[test]
    fn a_program_not_found_names_the_option_that_says_where_it_is() {
        // Requirement: a program of atomos's own that is not beside this
        // program is refused naming it and the one option that says where
        // it is. Technique: every program a release puts beside atomos,
        // looked for beside the test binary, where no release is. Oracle:
        // the refusal's words.
        for program in atomos_programs::beside() {
            let error =
                crate::program::shipped_program(None, program.name).expect_err("not beside a test");
            let said = atomos_error::said(error.as_ref());
            assert!(
                said.contains(&format!("cannot read {} at ", program.name))
                    && said.contains(&format!(
                        "--program {}=<path> says where it is",
                        program.name
                    )),
                "{said}"
            );
        }
    }

    #[test]
    fn a_desktop_session_is_built_with_the_manual_and_a_machine_without_one_is_not() {
        let bare = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
        let desktop = atomos_config::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
             users: [ada]\n",
        )
        .expect("it reads");
        let directory = tempfile::tempdir().expect("a directory");
        for page in atomos_config::schema::desktop::pages() {
            let file = directory.path().join(&page);
            std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
            std::fs::write(file, "<p>a page</p>").expect("written");
        }
        let laid = directory.path().to_path_buf();
        assert!(
            super::manual_tree(&desktop, Some(&laid))
                .expect("read")
                .is_some()
        );
        // Not there: said, naming where it was looked for and how to make it.
        let missing = std::path::PathBuf::from("/nonexistent/manual");
        let said = super::manual_tree(&desktop, Some(&missing)).expect_err("missing");
        let said = atomos_error::said(said.as_ref());
        assert!(
            said.contains("cannot read the atomos Manual at /nonexistent/manual")
                && said.contains("--manual says where it is"),
            "{said}"
        );
        // Beside this program, the test binary, where no release is.
        let said = crate::program::shipped_manual(None).expect_err("not beside a test");
        assert!(
            atomos_error::said(said.as_ref()).contains("cannot read the atomos Manual at "),
            "{}",
            atomos_error::said(said.as_ref())
        );
        // A machine without a desktop session reads nothing.
        assert!(
            super::manual_tree(&bare, Some(&missing))
                .expect("none")
                .is_none()
        );
    }

    #[test]
    fn a_desktop_session_is_built_with_the_atomos_desktop_and_a_machine_without_one_is_not() {
        use atomos_config::schema::desktop::SCHEMAS;

        let bare = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
        let desktop = atomos_config::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
             users: [ada]\n",
        )
        .expect("it reads");
        let directory = tempfile::tempdir().expect("a directory");
        let put = |file: &str| {
            let path = directory.path().join(file.trim_start_matches('/'));
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            std::fs::write(path, "a file").expect("written");
        };
        put(&format!("{SCHEMAS}/gschemas.compiled"));
        for program in atomos_programs::desktop() {
            put(program.path);
            for place in [
                program.entry(),
                program.activation(),
                program.schema().map(|schema| format!("{SCHEMAS}/{schema}")),
            ]
            .into_iter()
            .flatten()
            {
                put(&place);
            }
        }
        let laid = directory.path().to_path_buf();
        assert!(
            super::desktop_tree(&desktop, Some(&laid))
                .expect("read")
                .is_some()
        );
        // Not there: said, naming where it was looked for and how to make it.
        let missing = std::path::PathBuf::from("/nonexistent/desktop");
        let said = super::desktop_tree(&desktop, Some(&missing)).expect_err("missing");
        let said = atomos_error::said(said.as_ref());
        assert!(
            said.contains("cannot read the atomos Desktop at /nonexistent/desktop")
                && said.contains("--desktop says where it is"),
            "{said}"
        );
        // Beside this program, the test binary, where no release is.
        let said = crate::program::shipped_desktop(None).expect_err("not beside a test");
        assert!(
            atomos_error::said(said.as_ref()).contains("cannot read the atomos Desktop at "),
            "{}",
            atomos_error::said(said.as_ref())
        );
        // A machine without a desktop session reads nothing.
        assert!(
            super::desktop_tree(&bare, Some(&missing))
                .expect("none")
                .is_none()
        );
    }

    #[test]
    fn the_pool_units_and_the_machine_agree_on_where_the_program_and_its_record_are() {
        // The units the build writes run the program where `atomos-init`
        // looks for it, and may write where it keeps the GUIDs (Q-370).
        use atomos_config::schema::storage::{CHECKER, RECORD};
        assert_eq!(CHECKER, format!("/{}", atomos_pools::PROGRAM));
        assert_eq!(atomos_pools::record::FILE, RECORD);
    }

    #[test]
    fn the_steps_that_ran_are_said_with_why_each_run_of_one_reason_a_row() {
        let missed = |summary: &str, why: Miss| (summary.to_owned(), why);
        assert_eq!(why_ran(&[]), None, "every step from the cache");
        let changed = || Miss::BuiltOnChanged {
            step: "Configure networks".to_owned(),
        };
        let mut expected = Summary::new("Why steps ran");
        expected
            .row(["Configure networks", "the step changed"])
            .row([
                "Write files, and 2 more",
                "built on \"Configure networks\", which changed",
            ])
            .row(["Install packages", "the archive moved"])
            .row([
                "Seal, and 1 more",
                "the same step, its result let go from the cache",
            ]);
        assert_eq!(
            why_ran(&[
                missed("Configure networks", Miss::StepChanged),
                missed("Write files", changed()),
                missed("Add users", changed()),
                missed("Start units", changed()),
                missed("Install packages", Miss::ArchiveMoved),
                missed("Seal", Miss::LetGo),
                missed("Sign", Miss::LetGo),
            ]),
            Some(expected)
        );
    }

    /// A build of `gw` with two steps, the first from the cache and the
    /// second run, whose result could not be kept.
    fn built() -> Built {
        let step = |summary: &str, key: &str, outcome: Outcome| manifest::Step {
            module: "files",
            summary: summary.to_owned(),
            key: key.to_owned(),
            outcome,
        };
        let outcomes = [Outcome::FromTheCache, Outcome::Ran(Miss::Absent)];
        Built {
            report: Report {
                ran: vec!["Write files".to_owned()],
                reused: vec!["Add users".to_owned()],
                outcomes: outcomes.to_vec(),
                unstored: vec![Unstored {
                    summary: "Write files".to_owned(),
                    why: "the disk is full".to_owned(),
                }],
                ..Report::default()
            },
            upstream: Asked::Nothing,
            warnings: Vec::new(),
            release: "trixie".to_owned(),
            entries: 2,
            root: 2,
            system: atomos_engine::build::System {
                image: vec![0; atomos_image::verity::BLOCK],
                verity: atomos_image::verity::write(&[0; atomos_image::verity::BLOCK], [0; 32])
                    .expect("one block"),
                version: "20261211T1200Z".to_owned(),
                loader: b"MZ".to_vec(),
            },
            bytes: 1,
            material: Material::default(),
            fetched: atomos_oci::fetch::Totals::default(),
            manifest: manifest::Manifest {
                steps: vec![
                    step("Add users", "1", outcomes[0].clone()),
                    step("Write files", "2", outcomes[1].clone()),
                ],
                ..crate::slot::tests::a_record_of("gw")
            },
            outputs: Vec::new(),
            lock: None,
        }
    }

    #[test]
    fn a_build_says_why_its_steps_ran_from_the_build_before() {
        let first = ran_because(None, &built()).expect("a step ran");
        let mut expected = Summary::new("Why steps ran");
        expected.row(["Write files", "no build here before"]);
        assert_eq!(first, expected);

        let earlier = Recorded::earlier(
            &manifest::Manifest {
                steps: ["Add users", "Write files"]
                    .into_iter()
                    .zip(["1", "9"])
                    .map(|(summary, key)| manifest::Step {
                        module: "files",
                        summary: summary.to_owned(),
                        key: key.to_owned(),
                        outcome: Outcome::Ran(Miss::Absent),
                    })
                    .collect(),
                ..crate::slot::tests::a_record_of("gw")
            }
            .json(),
        )
        .expect("a record");
        let mut expected = Summary::new("Why steps ran");
        expected.row(["Write files", "the step changed"]);
        assert_eq!(ran_because(Some(&earlier), &built()), Some(expected));
    }

    #[test]
    fn a_build_s_summary_says_what_it_stood_on_did_and_wrote() {
        let directory = tempfile::Builder::new()
            .prefix("atomos-summary-")
            .tempdir()
            .expect("a directory of the test's own");
        let file = directory.path().join("gw.atomos.yaml");
        std::fs::write(&file, "target: vm\n").expect("a configuration");
        atomos_config::recommended::write(&file).expect("its choices written");
        let route = atomos_output::Output::new(false).route("Build gw");
        let reading = crate::reading::Reading::on(&route);
        let (display, read) =
            crate::reading::checked(&crate::reading::Place::File(file), &route, &reading)
                .expect("it reads");
        let claimed = crate::reading::derived(&display, &read.config).expect("it claims");
        let named = placing::Named::new(Some(std::path::Path::new("out/gw.efi")), &read.config);
        let said = format!(
            "{:?}",
            super::summary(
                &display,
                &named,
                (&read, &claimed),
                &built(),
                std::path::Path::new("keys"),
                &route,
            )
        );
        for row in [
            "Build complete",
            "trixie, the one this atomos builds on",
            "1 run, 1 from the cache",
            "signed with the db key in keys",
            "Files",
        ] {
            assert!(said.contains(row), "{row:?} in {said}");
        }
        // Where the packages came from, where the build asked: its row --
        // right after the configuration's where no Debian release is known.
        let mut answered = built();
        answered.release = String::new();
        answered.upstream = Asked::Answered {
            source: "deb.debian.org trixie".to_owned(),
            state: [0; 32],
            releases: Vec::new(),
        };
        let said = format!(
            "{:?}",
            super::summary(
                &display,
                &named,
                (&read, &claimed),
                &answered,
                std::path::Path::new("keys"),
                &route,
            )
        );
        assert!(
            said.contains(&format!(
                "[\"Configuration\", {display:?}], [\"Archive\", \"deb.debian.org trixie, \
                 asked now\"]"
            )),
            "{said}"
        );
    }

    /// Each stage of a build is shown as it ended -- done, or
    /// served from the cache (decision 0022's cache, the route's two
    /// endings). Technique: partition of the engine's two endings. Oracle:
    /// the route's ending of the same name.
    #[test]
    fn a_stage_is_shown_as_it_ended() {
        use atomos_engine::progress::Ended;
        assert_eq!(shown(Ended::Ran), atomos_output::Ended::Done);
        assert_eq!(shown(Ended::FromTheCache), atomos_output::Ended::Cached);
    }

    /// The key material is said plainly after a build -- what
    /// was made now, the only copy of its private half, and what was kept
    /// from an earlier build -- and every file written (`kept`, §6a, §13).
    /// Technique: partition of a pair's origin, made or kept, and of the
    /// files, some or none. Oracle: the table's words, its rows in the
    /// order the material names its pairs.
    #[test]
    fn the_key_material_is_said_made_now_or_kept_and_each_file_written() {
        use atomos_cryptography::policy::keys::KeyKind;
        use atomos_engine::material::{Given, Want};
        let want = |name: &str| Want {
            name: name.to_owned(),
            comment: format!("{name}@gw"),
            kind: KeyKind::AccountSsh,
        };
        let earlier =
            Material::produced(&[want("ssh-anna")], &Given::new()).expect("an earlier key");
        let mut given = Given::new();
        for (name, pair) in earlier.pairs() {
            given.insert(
                name.to_owned(),
                atomos_secret::SecretString::from(pair.private()),
            );
        }
        let material = Material::produced(&[want("ssh-anna"), want("ssh-nick")], &given)
            .expect("one kept, one made");
        let written = [
            std::path::PathBuf::from("keys/ssh-nick"),
            std::path::PathBuf::from("keys/ssh-nick.pub"),
        ];
        let mut expected = Summary::new("Key material in keys");
        expected.row(["ssh-anna", "kept from an earlier build"]);
        expected.row([
            "ssh-nick",
            "made now -- this is the only copy of the private half",
        ]);
        expected.section("Written");
        expected.row(["keys/ssh-nick"]);
        expected.row(["keys/ssh-nick.pub"]);
        assert_eq!(
            kept(std::path::Path::new("keys"), &material, &written),
            expected
        );
        // Nothing written: no section for it.
        let mut unwritten = Summary::new("Key material in keys");
        unwritten.row(["ssh-anna", "kept from an earlier build"]);
        unwritten.row([
            "ssh-nick",
            "made now -- this is the only copy of the private half",
        ]);
        assert_eq!(
            kept(std::path::Path::new("keys"), &material, &[]),
            unwritten
        );
    }

    /// An image whose vault opens at boot carries the
    /// machine's own vault where it has one, and otherwise the vault beside
    /// its configuration (Q-115, round 15). Technique: partition -- the
    /// machine's own vault; none of its own and none beside. Oracle:
    /// `Carried::of`'s documentation; `vault::carried`'s refusal of a vault
    /// that is not there.
    #[test]
    fn an_image_whose_vault_opens_at_boot_carries_the_machine_s_own_or_the_one_beside() {
        use atomos_config::schema::vault::Unlock;
        let directory = tempfile::Builder::new()
            .prefix("atomos-carried-")
            .tempdir()
            .expect("a directory of the test's own");
        let place = crate::reading::Place::File(directory.path().join("gw.atomos.yaml"));
        let own = crate::vault::MachineVault {
            compartment: atomos_vault::compartment::Compartment::machine("gw").expect("a name"),
            written: "the machine's own vault".to_owned(),
            passphrase: atomos_secret::SecretBox::new(Box::from("passphrase")),
            holds: Vec::new(),
            kept: crate::vault::Kept::Unchanged,
        };
        let carried = super::Carried::of(Unlock::Passphrase, Some(own), &place).expect("its own");
        assert_eq!(carried.vault, "the machine's own vault");
        assert!(carried.own.is_some(), "the machine's own, kept with it");
        let Err(none) = super::Carried::of(Unlock::Tpm, None, &place) else {
            panic!("no vault beside the configuration to carry");
        };
        let said = atomos_error::said(none.as_ref());
        assert!(
            said.starts_with(
                "the configuration's vault opens by its tpm at boot, so the image carries it, \
                 and there is no vault to carry at "
            ),
            "{said}"
        );
    }

    #[test]
    fn what_a_build_made_names_its_files_and_what_it_could_not_keep() {
        let config = atomos_config::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            "target: vm\ntests:\n  - name: imported\n    command: [/bin/true]\n    files:\n      \
             - from: readings.csv\n        to: /srv/import/readings.csv\n",
        )
        .expect("a configuration");
        let named = placing::Named::new(Some(std::path::Path::new("out/gw.efi")), &config);
        let place = crate::reading::Place::Machine {
            project: std::path::PathBuf::from("office/atomos.project.yaml"),
            name: "gw".to_owned(),
            file: std::path::PathBuf::from("office/machines/gw.atomos.yaml"),
        };
        let made = Made::of(
            (&config, &place),
            &named,
            (built(), std::collections::BTreeSet::new()),
        );
        assert_eq!(made.uki, std::path::Path::new("out/gw.efi"));
        // Its tests' files' sources, as the configuration it read names them
        // (roadmap M3.151): beside the machine's own file.
        assert_eq!(
            made.sources,
            [atomos_config::inputs::TestSource {
                claim: "tests:imported".to_owned(),
                to: "/srv/import/readings.csv".to_owned(),
                directory: std::path::PathBuf::from("office/machines"),
                from: "readings.csv".to_owned(),
            }]
        );
        assert_eq!(made.class, None);
        assert!(made.vault.is_none());
        let said: Vec<String> = made
            .warnings
            .iter()
            .map(|said| format!("{}: {}", said.warning.entry.id, said.warning.text))
            .collect();
        assert_eq!(
            said,
            ["not-kept: \"Write files\" was built but not kept: the disk is full"]
        );
    }

    #[test]
    fn the_summary_says_how_many_packages_dpkg_installed() {
        let built = built();
        assert_eq!(
            packages_said(&built),
            format!(
                "{} installed by dpkg, the root's among them; each in the record by version and \
                 SHA-256",
                built.manifest.packages.len()
            )
        );
    }

    #[test]
    fn the_summary_names_every_file_a_build_wrote_by_what_it_is_and_its_size() {
        // The UKI and its system, a virtual machine's too: no disk, which
        // the installer writes (decision 0141).
        let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "target: vm\n")
            .expect("a configuration");
        let named = placing::Named::new(Some(std::path::Path::new("out/gw.efi")), &config);
        let built = built();
        let what = |rows: &[[String; 3]]| -> Vec<(String, String)> {
            rows.iter()
                .map(|[what, _, file]| (what.clone(), file.clone()))
                .collect()
        };
        let rows = files_said(&named, &built);
        let every = [
            ("uki", "out/gw.efi"),
            ("system", "out/gw.root.raw"),
            ("verity", "out/gw.root-verity.raw"),
            ("loader", "out/gw.loader.efi"),
            ("record", "out/gw.manifest.json"),
            ("sbom", "out/gw.cdx.json"),
        ]
        .map(|(what, file)| (what.to_owned(), file.to_owned()));
        assert_eq!(what(&rows), every);
        assert_eq!(rows[0][1], sized(built.bytes));
        assert_eq!(rows[1][1], sized(atomos_image::verity::BLOCK as u64));
    }

    #[test]
    fn a_record_is_placed_with_its_root_registered_by_its_bytes_before_it() {
        let directory = tempfile::Builder::new()
            .prefix("atomos-placed-")
            .tempdir()
            .expect("a directory of the test's own");
        let config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("a configuration");
        let output = directory.path().join("out/gw.efi");
        std::fs::create_dir_all(directory.path().join("out")).expect("made");
        let named = placing::Named::new(Some(&output), &config);
        let cache = directory.path().join("cache");
        let command = crate::cache::Commanding::taken(Some(&cache), crate::cache::Caps::default())
            .expect("taken");
        let caching =
            crate::cache::Caching::opened(&command, false, &named.record()).expect("opened");
        let route = atomos_output::Output::new(false).route("Build gw");
        let steps = (
            route.add("Write build record and SBOM"),
            route.add("Move outputs into place"),
        );
        let mut built = built();
        let earlier = super::placed_with_record(
            &route,
            steps,
            (placing::Placing::default(), &caching),
            (&named, &mut built.manifest, &built.system),
        )
        .expect("placed");
        assert!(earlier.is_none(), "no record before it");
        assert_eq!(
            std::fs::read(named.record()).expect("placed"),
            built.manifest.json().as_bytes()
        );
        let roots = atomos_cache::roots::Roots::of(&cache).all();
        assert_eq!(roots.len(), 1, "{roots:?}");
        let root = roots[0].root.as_ref().expect("reads");
        assert_eq!(
            root.anchor,
            atomos_cache::roots::Anchor::File(named.record())
        );
        assert!(root.live(), "its record's bytes, in place");
    }

    #[test]
    fn the_record_keeps_each_step_that_ended_with_the_time_its_line_said() {
        use atomos_output::Ended;
        use atomos_output::timeline::Timed;
        let route = atomos_output::Output::new(false).route("Build gw");
        let read = route.add_timed("Read configuration", Timed::phase("check"));
        let step = Timed {
            phase: "step",
            module: Some("packages"),
        };
        let installed = route.add_timed("Install packages: vim", step);
        let recording = route.add_timed("Write build record and SBOM", Timed::phase("record"));
        route.plan();
        route.begin(read);
        route.end(read, Ended::Done);
        route.begin(installed);
        route.end(installed, Ended::Cached);
        route.begin(recording);

        let durations = super::durations(&route);
        let said = route.timings();
        assert_eq!(
            durations
                .iter()
                .map(|timing| (
                    timing.step.as_str(),
                    timing.phase,
                    timing.module,
                    timing.outcome
                ))
                .collect::<Vec<_>>(),
            [
                ("Read configuration", "check", None, "ran"),
                ("Install packages: vim", "step", Some("packages"), "cached"),
            ],
            "the record's own step, still running, is not among them"
        );
        for (timing, line) in durations.iter().zip(&said) {
            assert_eq!(
                u128::from(timing.microseconds),
                line.took.as_micros(),
                "{}",
                timing.step
            );
        }
    }

    #[test]
    fn a_build_places_its_files_and_reads_the_record_of_the_build_before() {
        let directory = tempfile::Builder::new()
            .prefix("atomos-placed-")
            .tempdir()
            .expect("a directory of the test's own");
        let config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("a configuration");
        let output = directory.path().join("gw.efi");
        let named = placing::Named::new(Some(&output), &config);
        let command = crate::cache::Commanding::taken(
            Some(&directory.path().join("cache")),
            crate::cache::Caps::default(),
        )
        .expect("taken");
        let caching =
            crate::cache::Caching::opened(&command, false, &named.record()).expect("opened");
        let mut built = built();
        let placed = |built: &mut Built| {
            let route = atomos_output::Output::new(false).route("Build gw");
            let read = route.add("Read configuration and resolve variables");
            let steps = (
                route.add("Write build record and SBOM"),
                route.add("Move outputs into place"),
            );
            route.begin(read);
            route.end(read, atomos_output::Ended::Done);
            super::placed_with_record(
                &route,
                steps,
                (placing::Placing::default(), &caching),
                (&named, &mut built.manifest, &built.system),
            )
            .expect("placed")
        };
        // The first build: no build before it, and its files in place.
        assert!(placed(&mut built).is_none());
        for (path, _) in super::beside_the_images(&named, &built.manifest, &built.system) {
            assert!(path.is_file(), "{}", path.display());
        }
        // Its record placed with the steps that ended before it, and not
        // its own.
        let record: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(named.record()).expect("its record"))
                .expect("JSON");
        assert_eq!(
            record["durations"]
                .as_array()
                .expect("a list")
                .iter()
                .map(|timing| timing["step"].as_str())
                .collect::<Vec<_>>(),
            [Some("Read configuration and resolve variables")]
        );
        // The next: the record it replaces read first, the build before.
        assert!(placed(&mut built).is_some());
    }

    #[test]
    fn beside_the_images_go_the_system_for_a_slot_and_the_record() {
        let config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("a configuration");
        let named = placing::Named::new(Some(std::path::Path::new("out/gw.efi")), &config);
        let built = built();
        let beside = beside_the_images(&named, &built.manifest, &built.system);
        assert_eq!(beside[0].0, named.system());
        assert_eq!(&*beside[0].1, built.system.image.as_slice());
        assert_eq!(beside[1].0, named.verity());
        assert_eq!(&*beside[1].1, built.system.verity.partition.as_slice());
        assert_eq!(beside[2].0, named.loader());
        assert_eq!(&*beside[2].1, built.system.loader.as_slice());
        assert_eq!(beside[3].0, named.record());
        assert_eq!(&*beside[3].1, built.manifest.json().as_bytes());
        assert_eq!(beside[4].0, named.sbom());
        assert_eq!(beside.len(), 5);
    }

    #[test]
    fn a_size_is_said_for_a_person_and_in_bytes_for_a_script() {
        assert_eq!(sized(286_882_304), "273.6 MiB (286882304 bytes)");
        assert_eq!(sized(0), "0 B (0 bytes)");
    }

    #[test]
    fn the_summary_says_where_the_packages_came_from_and_when_not_now() {
        let source = || "Debian's archive".to_owned();
        assert_eq!(archive_said(&Asked::Nothing), None);
        assert_eq!(
            archive_said(&Asked::Answered {
                source: source(),
                state: [1; 32],
                releases: Vec::new(),
            })
            .as_deref(),
            Some("Debian's archive, asked now")
        );
        assert_eq!(
            archive_said(&Asked::Recorded {
                source: source(),
                state: [1; 32],
                releases: Vec::new(),
            })
            .as_deref(),
            Some("Debian's archive, as recorded, from snapshot.debian.org")
        );
        for unanswered in [
            Asked::Remembered {
                source: source(),
                state: [1; 32],
                releases: Vec::new(),
                since: UNIX_EPOCH,
                why: "offline".to_owned(),
            },
            Asked::Unknown {
                source: source(),
                why: "offline".to_owned(),
            },
        ] {
            assert_eq!(
                archive_said(&unanswered).as_deref(),
                Some("Debian's archive, NOT ANSWERED -- see the warning below")
            );
        }
    }

    /// A list of one crate, `name`, as a release writes it.
    fn list_of(name: &str) -> String {
        format!(
            "# The crates a program is built from\n{name} 1.0.0 {} required\n",
            "ab".repeat(32)
        )
    }

    /// `files` written into `at`, each with its contents.
    fn put(at: &std::path::Path, files: &[(&str, &str)]) {
        for (file, contents) in files {
            let path = at.join(file);
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            std::fs::write(path, contents).expect("written");
        }
    }

    /// Each program of `lists` with each crate of its list, in order.
    fn names(lists: &atomos_engine::sbom::crates::Lists) -> Vec<(String, String)> {
        lists
            .iter()
            .flat_map(|(program, list)| {
                list.iter()
                    .map(move |linked| (program.clone(), linked.name.clone()))
            })
            .collect()
    }

    #[test]
    fn each_program_taken_is_built_from_the_list_beside_it_and_one_without_from_none() {
        // The bill names, beneath each program the image
        // holds, the crates of the list the release wrote beside it -- a
        // program handed in place of the release's with its own -- and
        // makes up none where no list is (roadmap M4.102). Technique: one
        // of each way a program is handed -- named with a list, named under
        // another file name with its list, named without one, not taken,
        // beside this program. Oracle: the lists written here.
        let at = tempfile::tempdir().expect("a directory");
        put(
            at.path(),
            &[
                ("crates/atomos-init", &list_of("thiserror")),
                ("crates/atomos-time", &list_of("serde")),
                ("crates/my-pools", &list_of("libc")),
                ("crates/atomos-node", &list_of("prost")),
                ("crates/atomos-compositor", &list_of("smallvec")),
                ("crates/atomos-reflect", &list_of("hex")),
            ],
        );
        let desktop = at.path().join("desktop");
        let given: Vec<crate::command_line::arguments::ProgramAt> = [
            (&atomos_programs::INIT, "atomos-init"),
            (&atomos_programs::TIME, "atomos-time"),
            (&atomos_programs::POOLS, "my-pools"),
            (&atomos_programs::KEYRING, "atomos-keyring"),
            (&atomos_programs::NODE, "atomos-node"),
            (&atomos_programs::REFLECT, "atomos-reflect"),
        ]
        .map(
            |(program, file)| crate::command_line::arguments::ProgramAt {
                program,
                path: at.path().join(file),
            },
        )
        .into();
        let asked = crate::program::Where {
            programs: crate::program::Given(&given),
            desktop: Some(&desktop),
            ..crate::program::Where::default()
        };
        // The updater, the feeds' fetcher and the loader taken, and looked
        // for beside the test, where no release wrote a list.
        let booted = super::Booted {
            init: Vec::new(),
            manual: None,
            desktop: None,
        };
        // Each with the time service, which every machine's modules run.
        let taken = |names: &[&str]| -> atomos_engine::deliver::Programs {
            names
                .iter()
                .chain([&atomos_programs::TIME.name])
                .map(|name| ((*name).to_owned(), Vec::new()))
                .collect()
        };
        let beside = [
            atomos_programs::UPDATE.name,
            atomos_programs::FEEDS.name,
            atomos_programs::INGRESS.name,
            atomos_programs::KEYRING.name,
            atomos_programs::DYNDNS.name,
        ];
        let programs = taken(&[&beside[..], &[atomos_programs::POOLS.name]].concat());
        let lists = super::built_from(&asked, (&booted, &programs)).expect("read");
        assert_eq!(
            names(&lists),
            [
                ("atomos-init".to_owned(), "thiserror".to_owned()),
                ("atomos-pools".to_owned(), "libc".to_owned()),
                ("atomos-time".to_owned(), "serde".to_owned())
            ]
        );
        // Taken, its list is read; the pools not taken, theirs is not.
        let programs = taken(&[&beside[..], &[atomos_programs::NODE.name]].concat());
        let lists = super::built_from(&asked, (&booted, &programs)).expect("read");
        assert_eq!(
            lists.keys().map(String::as_str).collect::<Vec<_>>(),
            ["atomos-init", "atomos-node", "atomos-time"]
        );
        // Only the time service taken, which every machine's modules run:
        // its list and the init's.
        let lists = super::built_from(&asked, (&booted, &taken(&[]))).expect("read");
        assert_eq!(
            lists.keys().map(String::as_str).collect::<Vec<_>>(),
            ["atomos-init", "atomos-time"]
        );
        // The desktop's programs, by the lists beside its directory.
        let lists = crate::program::desktop_crates(
            Some(&desktop),
            ["atomos-compositor", "atomos-calculator"].into_iter(),
        )
        .expect("read");
        assert_eq!(
            names(&lists),
            [("atomos-compositor".to_owned(), "smallvec".to_owned())]
        );
        // The reflector taken, its list is read as every other program's:
        // the record names it with its crates (line K's first run on real
        // machines named it without, 2026-12-23).
        let programs = taken(&[atomos_programs::REFLECT.name]);
        let lists = super::built_from(&asked, (&booted, &programs)).expect("read");
        assert_eq!(
            names(&lists),
            [
                ("atomos-init".to_owned(), "thiserror".to_owned()),
                ("atomos-reflect".to_owned(), "hex".to_owned()),
                ("atomos-time".to_owned(), "serde".to_owned())
            ]
        );
    }

    /// The programs the Debian package lays beside `atomos` for images, by
    /// its assets (the one list of them, decision 0069): each file of
    /// `target/release` it puts into `/usr/lib/atomos/` as data, mode 0644.
    fn released_for_images() -> Vec<String> {
        include_str!("../Cargo.toml")
            .lines()
            .filter_map(|line| {
                line.trim()
                    .strip_prefix("[\"target/release/")?
                    .strip_suffix("\", \"usr/lib/atomos/\", \"644\"],")
                    .map(str::to_owned)
            })
            .collect()
    }

    #[test]
    fn every_program_an_image_takes_is_recorded_with_the_list_beside_it() {
        // The record names each program of atomos's an image
        // takes with the crates its release listed beside it (roadmap
        // M4.102) -- atomos-reflect once taken and not read (line K's first
        // run on real machines, 2026-12-23). Technique: exhaustive over the
        // package's programs for images, every one taken. Oracle: the
        // package's assets, an independent list -- but the test daemon,
        // which a test's own layer lays, never a build, and the device
        // signer, in no image until a module asks it (docs/releases.md).
        let at = tempfile::tempdir().expect("a directory");
        let programs = released_for_images();
        assert!(programs.len() >= 9, "{programs:?}");
        for program in &programs {
            put(
                at.path(),
                &[(&format!("crates/{program}"), &list_of("libc"))],
            );
        }
        let given: Vec<crate::command_line::arguments::ProgramAt> = programs
            .iter()
            .map(|name| crate::command_line::arguments::ProgramAt {
                program: atomos_programs::program(name).expect("a program of the table"),
                path: at.path().join(name),
            })
            .collect();
        let asked = crate::program::Where {
            programs: crate::program::Given(&given),
            ..crate::program::Where::default()
        };
        let booted = super::Booted {
            init: Vec::new(),
            manual: None,
            desktop: None,
        };
        // Every one taken that a build takes: the init always, the test
        // daemon never.
        let taken: atomos_engine::deliver::Programs = programs
            .iter()
            .filter(|program| {
                *program != atomos_programs::INIT.name && *program != atomos_programs::TESTD.name
            })
            .map(|program| (program.clone(), Vec::new()))
            .collect();
        let lists = super::built_from(&asked, (&booted, &taken)).expect("read");
        let expected: Vec<&str> = programs
            .iter()
            .map(String::as_str)
            .filter(|program| *program != atomos_programs::TESTD.name)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        assert_eq!(
            lists.keys().map(String::as_str).collect::<Vec<_>>(),
            expected
        );
    }

    #[test]
    fn a_list_beside_a_program_that_is_no_list_is_refused_naming_it() {
        // A list the release did not write is said, never
        // read in part or passed over (roadmap M4.102). Technique: one
        // breaker of each kind -- no list's lines, no file to read, no
        // file named. Oracle: the refusal's words.
        let at = tempfile::tempdir().expect("a directory");
        put(at.path(), &[("crates/atomos-init", "anyhow 1.0.0\n")]);
        std::fs::create_dir_all(at.path().join("crates/atomos-pools/inside")).expect("made");
        let init = at.path().join("atomos-init");
        let said = atomos_error::said(
            crate::program::shipped_crates(Some(&init), atomos_programs::INIT.name)
                .expect_err("refused")
                .as_ref(),
        );
        assert!(
            said.contains(&format!(
                "{}/crates/atomos-init is no list",
                at.path().display()
            )) && said.contains("release_crates")
                && said.contains("line 1 is no crate"),
            "{said}"
        );
        let pools = at.path().join("atomos-pools");
        let said = atomos_error::said(
            crate::program::shipped_crates(Some(&pools), atomos_programs::POOLS.name)
                .expect_err("a directory")
                .as_ref(),
        );
        assert!(said.starts_with("cannot read "), "{said}");
        let root = std::path::PathBuf::from("/");
        let said = atomos_error::said(
            crate::program::shipped_crates(Some(&root), atomos_programs::POOLS.name)
                .expect_err("no file")
                .as_ref(),
        );
        assert_eq!(said, "/ names no file");
    }
}
