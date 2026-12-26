// SPDX-License-Identifier: Apache-2.0

//! `atomos build`: one configuration, one image, and what the operator keeps.
//!
//! The route is worked out before anything is fetched: the reading, the plan
//! and every stage the engine will go through, then keeping the material and
//! putting the files in place. What the reader sees is that route walked, step
//! by step, and a summary of what came of it.

use std::collections::{BTreeMap, BTreeSet};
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
use crate::shipped::Directory;
use crate::{material, peers, placing};

/// The programs of atomos's own the configuration's modules run
/// ([`atomos_modulekit::registry::Registry::runs`]), each read from where
/// atomos's programs are: nothing for a module that runs none.
fn shipped_programs(
    config: &atomos_config::schema::Config,
    registry: &atomos_modulekit::registry::Registry,
    asked: &Where<'_>,
) -> Result<atomos_engine::deliver::Programs, Error> {
    registry
        .runs(config)
        .into_iter()
        .map(|run| {
            asked
                .programs
                .program(run.program)
                .map(|bytes| (run.program.name.to_owned(), bytes))
        })
        .collect()
}

/// The atomos Manual's HTML, for a machine with a desktop session, where
/// every app's Help opens its page (M12.16): nothing for one without.
fn manual_tree(
    config: &atomos_config::schema::Config,
    programs: Directory<'_>,
) -> Result<Option<atomos_engine::manual::Manual>, Error> {
    config
        .desktop
        .is_some()
        .then(|| programs.manual())
        .transpose()
}

/// The atomos Desktop, for a machine whose screen shows it -- a desktop
/// session (M12.1), or a kiosk in its compositor: nothing for one without.
fn desktop_tree(
    config: &atomos_config::schema::Config,
    programs: Directory<'_>,
) -> Result<Option<atomos_engine::desktop::Desktop>, Error> {
    atomos_config::schema::desktop::carried(config)
        .is_some()
        .then(|| programs.desktop())
        .transpose()
}

/// What each program handed for the image is built from, by its name: the
/// list beside each, where the release that built it wrote one
/// ([`atomos_engine::sbom::crates`]). Of the init, of the `programs` the
/// configuration's modules run and of the atomos Desktop's in `booted`, each
/// from where atomos's programs are.
fn built_from(
    asked: &Where<'_>,
    (booted, programs): (&Booted, &atomos_engine::deliver::Programs),
) -> Result<atomos_engine::sbom::crates::Lists, Error> {
    let mut names: Vec<&str> = programs.keys().map(String::as_str).collect();
    names.push(atomos_programs::INIT.name);
    if let Some(desktop) = &booted.desktop {
        for program in desktop.programs() {
            names.push(program);
        }
    }
    asked.programs.crates(names)
}

/// Everything a build has before its route is known: the configuration read,
/// the programs and paths checked, the cache open, the material loaded and the
/// plan derived -- each a step the reader sees, before the count of them all.
struct Ready {
    display: String,
    read: Read,
    /// What it claims, and its protection matrix, as bound.
    claimed: crate::claiming::Claimed,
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
    /// What measures each step's cost, which the sandbox moves each step's
    /// programs into its group by ([`atomos_engine::accounting`]).
    accounting: std::sync::Arc<atomos_engine::accounting::Accounting>,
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

/// The machine's vault in `kept_in` and its passphrase in its project's
/// vault one pair ([`crate::vault::paired_as_kept`]), for a machine of a
/// project, where its own vault opens at boot
/// ([`atomos_config::schema::Config::vault_opened_at_boot`]), held before
/// the build writes anything. A project without its vault is
/// [`own_vault`]'s to say.
fn whole_pair(
    place: &Place,
    config: &atomos_config::schema::Config,
    kept_in: &Path,
) -> Result<(), Error> {
    let (Place::Machine { name, .. }, Some(_)) = (place, config.vault_opened_at_boot()) else {
        return Ok(());
    };
    if !crate::vault::beside(place.home()).is_file() {
        return Ok(());
    }
    crate::vault::paired_as_kept(place.home(), name, kept_in)
}

/// How the machine's vault opens, where it opens at boot -- and, for a
/// machine of a project, the vault of its own it carries, made from the
/// project's, whose passphrase is asked before anything takes minutes.
fn own_vault(
    place: &Place,
    config: &atomos_config::schema::Config,
    kept_in: &Path,
    (route, asking): (&Route, &crate::vault::Asking),
) -> Result<
    (
        Option<atomos_config::schema::vault::Unlock>,
        Option<crate::vault::MachineVault>,
    ),
    Error,
> {
    let opens = config
        .vault_opened_at_boot()
        .map(|vault| vault.value.unlock.value);
    let (Place::Machine { name, .. }, Some(way)) = (place, opens) else {
        return Ok((opens, None));
    };
    // Said before anybody is asked for a passphrase of a vault that is not
    // there, with the step that makes it.
    let theirs = crate::vault::beside(place.home());
    if !theirs.is_file() {
        let makes = crate::vault::made_by(place)?;
        anyhow::bail!(
            "the machine's vault opens by its {} at boot, so the image carries a vault of its \
             own, made from the project's -- and there is no vault to make it from at {}: \
             {makes}, and `atomos vault set` puts the entries in",
            way.word(),
            theirs.display()
        );
    }
    crate::vault::asked_for_opening(place.home(), asking)?;
    let own = route.step(
        format!(
            "Bring the machine's vault in {} up to date",
            kept_in.display()
        ),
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
            crate::vault::of_the_machine(place.home(), asking, name, &wanted, kept_in)
        },
    )?;
    Ok((opens, Some(own)))
}

/// What a build for a test needs, here rather than after minutes of
/// building: the daemon the test lays over the image, which it reads again
/// then. The db key every build needs, and reads before it builds.
fn testable(wanted: Wanted, programs: Directory<'_>) -> Result<(), Error> {
    if let Wanted::ATest = wanted {
        programs.program(&atomos_programs::TESTD)?;
    }
    Ok(())
}

/// The two keys a build of `place` signs with, from `kept_in`: the db key --
/// every build signs with it, and none is built without it (Q-405, decision
/// 0063), the command that makes it said where there is none -- and the
/// machine's own PCR policy key (decision 0065), which `atomos key create
/// pcr-policy` makes where there is none.
fn signing(place: &Place, kept_in: &Path, display: &str) -> Result<Signing, Error> {
    let (key, certificate) = material::secure_boot(kept_in, || {
        crate::key::secure_boot_db_made_by(place, kept_in)
    })
    .with_context(|| display.to_owned())?;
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

/// What the machine is bound with: the instance's public halves -- its
/// root, its SSH host authority, a link's other end, the backup's -- from
/// where the build keeps the rest of the keys when it is told, then beside
/// the project; the machine's own where the build keeps them, `kept_in`;
/// and its settings file.
fn binding_of<'a>(
    place: &Place,
    asked: &Where<'a>,
    kept_in: &Path,
) -> crate::claiming::Binding<'a> {
    crate::claiming::Binding {
        keys: asked
            .keys
            .cloned()
            .into_iter()
            .chain([place.shared_keys()])
            .collect(),
        machine_keys: kept_in.to_path_buf(),
        settings: asked.settings,
    }
}

/// The project's CA root the binding found where it ends soon, of what
/// it found lagging, said as it is found: only an administrator makes it
/// anew (Q-485).
fn ending_root_said(output: &Output, lagging: &[Warning]) {
    for warning in lagging
        .iter()
        .filter(|warning| warning.entry.id == warnings::CA_ROOT_ENDING.id)
    {
        reading::warn(output, warning);
    }
}

/// The steps before the route is known.
fn ready(
    place: &Place,
    (asked, command): (&Where<'_>, &crate::cache::Commanding),
    inputs: Inputs<'_>,
    wanted: Wanted,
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
    // The machine's vault and its passphrase one pair before anything is
    // written: a build on another computer, without the vault, stops here.
    whole_pair(place, &read.config, &kept_in)?;
    // What the project derives and its vault lacks, made before anything of
    // it is read from beside the project: the root the machine trusts, the
    // key the other end of a link is configured with (M3.5).
    let derived = crate::derived::by_the_build(place, &read.config, (route, asking))?;
    if let reading::Secrets::Held { unmade, .. } = &mut read.secrets {
        unmade.clear();
    }
    let binding = binding_of(place, asked, &kept_in);
    let given: Vec<&Path> = binding.keys.iter().map(PathBuf::as_path).collect();
    reading::linking(&display, &mut read.config, &given, reading::Absent::Refused)?;
    reading::backing_up(&display, &mut read.config, &given, reading::Absent::Refused)?;
    // Bound as `validate` and `protection show` bind it, by the one
    // function, so that what the image claims, and the build report's
    // matrix, are what they say of the same files. Between the SSH host
    // authority's binding and the sockets', what the build makes of its own.
    let (claimed, (wants, made, handed, held)) =
        crate::claiming::bound(&display, &mut read, &binding, |read| {
            ending_root_said(output, &read.lagging);
            // The anchors that hold the organisation's authorities to the
            // project's domain where none is kept yet, made by the first
            // build that needs them and kept beside the project
            // (D-20261224-1413-11); those kept the binding bound.
            let held = crate::authorities::made(&mut read.config, &place.shared_keys())?;
            // The machine's certificate of the authority just bound, issued
            // where none that holds is kept (decision 0268). What is said of
            // it -- a certificate that ends soon, shipped by a build no
            // owner's key opens the vault for -- said as it is found, before
            // anything that can still stop the build: of the certificate the
            // image ships, where the binding's `read.lagging`, which
            // `validate` says, is of the one kept before.
            for warning in
                crate::ssh_hosts::issued(place, &mut read.config, &kept_in, (route, asking))?
            {
                reading::warn(output, &warning);
            }
            // The restore orders `atomos restore` wrote beside the machine's
            // keys, which the image carries (Q-300).
            reading::restoring(&display, &mut read.config, &kept_in)?;
            // What the operator already has, before anything is built: a
            // second image of one machine is an update, and an update that
            // rotates the identity every client trusts is an update that
            // breaks them all (§13). Made before the sockets are bound, as a
            // generated peer's public half is in the profiles that binding
            // writes (Q-158).
            let wants = atomos_engine::material::Material::wanted(&read.config);
            let (made, handed) = key_material(route, &kept_in, &wants, &mut read.config)?;
            Ok((wants, made, handed, held))
        })?;
    let config = &read.config;
    let (opens, own) = own_vault(place, config, &kept_in, (route, asking))?;
    if let Some(made) = own.as_ref().and_then(|own| own.pair_made(place.home())) {
        output.note(&made);
    }
    let (booted, vaulted, crates, named, servers) =
        route.step("Check output paths and boot programs", || {
            let booted = Booted {
                init: asked.programs.program(&atomos_programs::INIT)?,
                manual: manual_tree(config, asked.programs)?,
                desktop: desktop_tree(config, asked.programs)?,
            };
            testable(wanted, asked.programs)?;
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
    let (cache, (sandbox, accounting)) =
        route.step_timed(opening, Timed::phase("cache"), || {
            let cache = Caching::opened(command, fresh, &named.record())?;
            Ok::<_, anyhow::Error>((cache, sandbox_for(root)?.measured()))
        })?;
    started(&atomos_engine::host::at_the_build_start(root), output)?;

    let keys = signing(place, &kept_in, &display)?;
    let sources = crate::program::sources_beside(place.file());
    let prepared = route.step_timed("Derive build plan", Timed::phase("plan"), || {
        atomos_engine::build::prepare(config, &registry, &sources, made)
            .with_context(|| format!("{display}: working out what to build"))
    })?;
    // The invocation's one fetch scheduler, which every build of it shares.
    let prepared = as_recorded(prepared, record, (&display, &read), route)?
        .fetching(crate::fetching::shared()?)
        .reaching(crate::fetching::reaching()?);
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
        accounting,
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
    /// whose vault opens at boot: where it is kept, and its passphrase, which
    /// a test opens a copy of it by rather than asking again.
    pub(crate) vault: Option<(PathBuf, atomos_secret::SecretBox<str>)>,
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
/// a moment to the minute, written as a version is, `20261214t0517z`; none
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
         20261214t0517z"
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
    (leg, ends, accounting): (
        &'a Leg<'_>,
        &'a atomos_engine::watchdog::Ends<'a>,
        &'a atomos_engine::accounting::Accounting,
    ),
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
        accounting,
    }
}

/// Build the image a configuration describes, in the cache `command` holds
/// -- which the command collects once it ends ([`crate::cache::Commanding`]).
pub(crate) fn build(
    place: &Place,
    (asked, command): (&Where<'_>, &crate::cache::Commanding),
    inputs: Inputs<'_>,
    wanted: Wanted,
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
        accounting,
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
            (&leg, &ends, &accounting),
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
        (&route, &leg.keys()),
        (steps.recording, steps.placing),
        (placing, &cache),
        (&named, &mut built.manifest, &built.system),
    )?;
    let cached = cache.used();
    if afterwards == Afterwards::Told {
        let done = finished(
            (&display, &named),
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
            self.vault = Some((own.path, own.passphrase));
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
    display: &'a str,
    named: &'a placing::Named,
    /// What it read, and what that claims with its protection matrix, as
    /// bound: the two the summary says together.
    read: (&'a Read, &'a crate::claiming::Claimed),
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
    (display, named): (&'a str, &'a placing::Named),
    (read, built): (
        (&'a Read, &'a crate::claiming::Claimed),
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
/// it, each step of the plan's under its key in `keys`.
fn placed_with_record(
    (route, keys): (&Route, &BTreeMap<usize, String>),
    (recording, placing_step): (usize, usize),
    (mut placing, cache): (placing::Placing, &Caching),
    (named, manifest, system): (
        &placing::Named,
        &mut atomos_engine::manifest::Manifest,
        &atomos_engine::build::System,
    ),
) -> Result<Option<atomos_engine::recorded::Recorded>, Error> {
    manifest.durations = durations(route, keys);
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
/// in the route's order, each step of the plan's under the key `keys` hold
/// for its place -- the one clock of a build (REQ-BUILD-17).
fn durations(
    route: &Route,
    keys: &BTreeMap<usize, String>,
) -> Vec<atomos_engine::manifest::Timing> {
    route
        .timings()
        .into_iter()
        .map(|timing| atomos_engine::manifest::Timing {
            key: keys.get(&timing.at).cloned(),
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
fn staged(route: &Route, stages: &atomos_engine::progress::Stages) -> usize {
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
    read.noted(output);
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

/// The engine's stages, as steps on the route from `first` on.
struct Leg<'a> {
    route: &'a Route,
    first: usize,
    /// Stages that began and have not ended: the one a build fails in is one
    /// of them.
    running: Mutex<Vec<usize>>,
    /// The key of each step of the plan that ended, by its place on the
    /// route: what its time in the record is joined with its row by
    /// (REQ-BUILD-17).
    keys: Mutex<BTreeMap<usize, String>>,
}

impl<'a> Leg<'a> {
    /// The stages on `route`, the first of them its step `first`: none
    /// running yet.
    fn from(route: &'a Route, first: usize) -> Self {
        Self {
            route,
            first,
            running: Mutex::new(Vec::new()),
            keys: Mutex::new(BTreeMap::new()),
        }
    }

    /// The key of each step of the plan that ended, by its place on the
    /// route.
    fn keys(&self) -> BTreeMap<usize, String> {
        self.keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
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
    fn failed(&self) {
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
        let (how, key) = match how {
            Ended::Done => (atomos_output::Ended::Done, None),
            Ended::Ran { key } => (atomos_output::Ended::Done, Some(key)),
            Ended::FromTheCache { key } => (atomos_output::Ended::Cached, Some(key)),
        };
        if let Some(key) = key {
            self.keys
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(self.first + stage, key);
        }
        self.route.end(self.first + stage, how);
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
    (read, claimed): (&Read, &crate::claiming::Claimed),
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
    if let Some(mirror) = &built.mirror {
        summary.row(["Mirror", mirror]);
    }
    summary.row([
        "Steps",
        &format!(
            "{} run, {} from the cache",
            built.report.ran.len(),
            built.report.reused.len()
        ),
    ]);
    let processors = std::thread::available_parallelism().unwrap_or(std::num::NonZeroUsize::MIN);
    summary.row([
        "Bound",
        &bound_said(
            (&built.manifest.steps, &built.manifest.durations),
            (built.report.unmeasured.as_ref(), processors),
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

/// The least time the steps could take, as the summary says it, with its
/// basis ([`atomos_engine::accounting::Bound`]): the critical path, summed
/// from the times the record's `durations` keep under each step's key,
/// what the programs of the steps that ran spent of the processor spread
/// over the machine's `processors`, and the most memory a step's programs
/// held -- or why what was not measured was not.
fn bound_said(
    (steps, durations): (
        &[atomos_engine::manifest::Step],
        &[atomos_engine::manifest::Timing],
    ),
    (unmeasured, processors): (
        Option<&atomos_engine::accounting::Unmeasured>,
        std::num::NonZeroUsize,
    ),
) -> String {
    let took = |key: &str| {
        durations
            .iter()
            .find(|timing| timing.key.as_deref() == Some(key))
            .map_or(std::time::Duration::ZERO, |timing| {
                std::time::Duration::from_micros(timing.microseconds)
            })
    };
    let measured: Vec<_> = steps
        .iter()
        .map(|step| (took(&step.key), step.cost))
        .collect();
    let bound = atomos_engine::accounting::Bound::of(&measured, processors);
    let took = format!(
        "at least {}: the steps one after another took {}",
        atomos_output::duration(bound.least()),
        atomos_output::duration(bound.critical_path)
    );
    if steps.iter().all(|step| step.outcome.from_the_cache()) {
        return format!("{took}, every one from the cache");
    }
    let why = |which: Option<&String>| {
        which
            .map_or("a step that ran was not measured", String::as_str)
            .to_owned()
    };
    let processor = match (bound.processor, bound.spread()) {
        (Some(processor), Some(spread)) => format!(
            ", their programs {} of the processor, {} on {processors} processors",
            atomos_output::duration(processor),
            atomos_output::duration(spread)
        ),
        _ => format!(
            "; their programs' processor time is not known: {}",
            why(unmeasured.and_then(|unmeasured| unmeasured.processor.as_ref()))
        ),
    };
    let memory = match bound.memory_peak {
        Some(peak) => format!(
            "; a step's programs held {} at most",
            atomos_output::size(peak)
        ),
        None => format!(
            "; their memory is not known: {}",
            why(unmeasured.and_then(|unmeasured| unmeasured.memory.as_ref()))
        ),
    };
    format!("{took}{processor}{memory}")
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
    use std::collections::BTreeMap;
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
        Directory, Made, archive_said, beside_the_images, files_said, packages_said, placing,
        ran_because, sized, testable, toolchain, version_asked, why_ran,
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
        leg.ended(
            0,
            Ended::Ran {
                key: "a step".to_owned(),
            },
        );
        leg.began(1);
        leg.began(2);
        leg.ended(
            1,
            Ended::FromTheCache {
                key: "a step".to_owned(),
            },
        );
        assert_eq!(*leg.running(), [2]);
        leg.failed();
        assert!(leg.running().is_empty());
        // Failed once: a second failure finds nothing running.
        leg.failed();
        assert!(leg.running().is_empty());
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
        let place = crate::reading::Place::File(file);
        let (display, mut read) =
            crate::reading::checked(&place, &route, &reading).expect("it reads");
        let (claimed, ()) = crate::claiming::bound(
            &display,
            &mut read,
            &crate::claiming::Binding::beside(&place, None),
            |_| Ok(()),
        )
        .expect("it claims");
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
                (&display, &named),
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
            version_asked(Some("20261214t0517z".into())).expect("asked"),
            Some("20261214t0517z".to_owned())
        );
        for wrong in [
            "20261214t0517",
            "2026-12-14",
            "20261214t2517z",
            "00000101t0000z",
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
        let nowhere = Directory::named(std::path::Path::new(NOWHERE));
        // What ships needs none.
        assert!(testable(Wanted::WhatShips, nowhere).is_ok());
        // A test's build, its daemon not there.
        let said = format!(
            "{:#}",
            testable(Wanted::ATest, nowhere).expect_err("no daemon")
        );
        assert!(
            said.starts_with("atomos-testd is not in /nonexistent, "),
            "{said}"
        );
        // Its daemon there -- any ELF program stands for it here.
        let every = every_program_in(directory.path());
        assert!(testable(Wanted::ATest, Directory::named(&every)).is_ok());
    }

    /// A directory nothing is in.
    const NOWHERE: &str = "/nonexistent";

    /// A directory in `at` holding every program a release puts beside
    /// `atomos`, each a link to `/bin/true`, which stands for each.
    fn every_program_in(at: &std::path::Path) -> std::path::PathBuf {
        atomos_testkit::programs::laid(
            &at.join("programs"),
            atomos_programs::beside()
                .into_iter()
                .map(|program| (program.name, std::path::Path::new("/bin/true"))),
        )
    }

    /// The programs [`super::shipped_programs`] reads for `config`, each
    /// handed as `/bin/true` in the directory `--programs` names: by name,
    /// with the place and the mode its module lays it with.
    fn shipped(config: &atomos_config::schema::Config) -> Vec<(String, String, u32)> {
        let program = std::path::PathBuf::from("/bin/true");
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let every = every_program_in(at.path());
        let asked = crate::program::Where {
            programs: Directory::named(&every),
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
        // The time service, atomos Setup's install program, the power service
        // and the health watch, which every machine's modules run (decision
        // 0207, roadmap M8.29, roadmap M12.104, roadmap M7.16) -- what every
        // image carries but the init, which the engine lays -- read for each;
        // said apart from those a condition brings.
        for every in atomos_programs::every_image() {
            if every != &atomos_programs::INIT {
                assert!(read.remove(every.name).is_some(), "{:?}", read.keys());
            }
        }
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
             datasets:\n      - name: srv\n        path: /srv\n",
        )
        .expect("parses");
        assert_eq!(shipped(&pooled), [service(&atomos_programs::POOLS, 0o755)]);
        let bare = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("parses");
        assert_eq!(shipped(&bare), []);
        let mut published =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("parses");
        published.published = Some(atomos_config::schema::update::Published {
            project: "office".to_owned(),
            at: atomos_config::error::Location { line: 1, column: 1 },
            administrators: Vec::new(),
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
             datasets:\n      - name: srv\n        path: /srv\n",
        )
        .expect("parses");
        // The time service's, Setup's and the power service's programs
        // there, the pools' not.
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let missing = atomos_testkit::programs::laid(
            &at.path().join("programs"),
            [
                (
                    atomos_programs::TIME.name,
                    std::path::Path::new("/bin/true"),
                ),
                (
                    atomos_programs::SETUP.name,
                    std::path::Path::new("/bin/true"),
                ),
                (
                    atomos_programs::POWER.name,
                    std::path::Path::new("/bin/true"),
                ),
                (
                    atomos_programs::NODE_HEALTH.name,
                    std::path::Path::new("/bin/true"),
                ),
            ],
        );
        let asked = crate::program::Where {
            programs: Directory::named(&missing),
            ..crate::program::Where::default()
        };
        let registry = atomos_modules::registry().expect("the modules");
        let error = super::shipped_programs(&pooled, &registry, &asked).expect_err("missing");
        let said = atomos_error::said(error.as_ref());
        assert!(
            said.starts_with(&format!("atomos-pools is not in {}, ", missing.display())),
            "{said}"
        );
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
            let file = directory.path().join("manual").join(&page);
            std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
            std::fs::write(file, "<p>a page</p>").expect("written");
        }
        assert!(
            super::manual_tree(&desktop, Directory::named(directory.path()))
                .expect("read")
                .is_some()
        );
        // Not there: said, naming where it was looked for and how to make it.
        let missing = Directory::named(std::path::Path::new(NOWHERE));
        let said = super::manual_tree(&desktop, missing).expect_err("missing");
        assert_eq!(
            said.to_string(),
            "cannot read the atomos Manual at /nonexistent/manual, where this atomos takes its \
             programs from (--programs, or beside it): a working copy lays it into its \
             target/release with `cargo xtask release programs` and `. \
             ci/release-flags.sh; release_lay \"$PWD\" target`, and target/release/manual \
             belongs into /nonexistent"
        );
        // Beside this program, the test binary, where no release is.
        let said = Directory::default()
            .manual()
            .expect_err("not beside a test");
        assert!(
            atomos_error::said(said.as_ref()).contains("cannot read the atomos Manual at "),
            "{}",
            atomos_error::said(said.as_ref())
        );
        // A machine without a desktop session reads nothing.
        assert!(super::manual_tree(&bare, missing).expect("none").is_none());
    }

    /// The atomos Desktop laid in `at` as a release lays it, `desktop`:
    /// every program the Desktop root takes, with its desktop entry, its
    /// activation file and its settings schema, and the schemas compiled --
    /// each a file standing for it.
    fn desktop_laid_in(at: &std::path::Path) {
        use atomos_config::schema::desktop::SCHEMAS;

        let put = |file: &str| {
            let path = at.join("desktop").join(file.trim_start_matches('/'));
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
    }

    #[test]
    fn a_desktop_session_is_built_with_the_atomos_desktop_and_a_machine_without_one_is_not() {
        let bare = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
        let desktop = atomos_config::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
             users: [ada]\n",
        )
        .expect("it reads");
        let directory = tempfile::tempdir().expect("a directory");
        desktop_laid_in(directory.path());
        assert!(
            super::desktop_tree(&desktop, Directory::named(directory.path()))
                .expect("read")
                .is_some()
        );
        // Not there: said, naming where it was looked for and how to make it.
        let missing = Directory::named(std::path::Path::new(NOWHERE));
        let said = super::desktop_tree(&desktop, missing).expect_err("missing");
        assert_eq!(
            said.to_string(),
            "cannot read the atomos Desktop at /nonexistent/desktop, where this atomos takes its \
             programs from (--programs, or beside it): a working copy builds it with `cargo \
             xtask release programs`, and target/release/desktop belongs into /nonexistent"
        );
        // Beside this program, the test binary, where no release is.
        let said = Directory::default()
            .desktop()
            .expect_err("not beside a test");
        assert!(
            atomos_error::said(said.as_ref()).contains("cannot read the atomos Desktop at "),
            "{}",
            atomos_error::said(said.as_ref())
        );
        // A machine without a desktop session reads nothing.
        assert!(super::desktop_tree(&bare, missing).expect("none").is_none());
    }

    #[test]
    fn the_pool_units_and_the_machine_agree_on_where_the_program_and_its_record_are() {
        // The units the build writes run the program where `atomos-init`
        // looks for it, and may write where it keeps the GUIDs (Q-370).
        use atomos_config::schema::storage::{CHECKER, RECORD};
        assert_eq!(CHECKER, format!("/{}", atomos_pools_model::PROGRAM));
        assert_eq!(atomos_pools_model::record::FILE, RECORD);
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
            cost: (!outcome.from_the_cache()).then(atomos_engine::accounting::Cost::default),
            outcome,
        };
        let outcomes = [Outcome::FromTheCache, Outcome::Ran(Miss::Absent)];
        Built {
            report: Report {
                ran: vec!["Write files".to_owned()],
                reused: vec!["Add users".to_owned()],
                outcomes: outcomes.to_vec(),
                costs: vec![None, Some(atomos_engine::accounting::Cost::default())],
                unstored: vec![Unstored {
                    summary: "Write files".to_owned(),
                    why: "the disk is full".to_owned(),
                }],
                unmeasured: Some(atomos_engine::accounting::Unmeasured {
                    processor: Some("a test of the summary".to_owned()),
                    memory: None,
                }),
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
                version: "20261211t1200z".to_owned(),
                loader: b"MZ".to_vec(),
            },
            bytes: 1,
            material: Material::default(),
            fetched: atomos_oci::fetch::Totals::default(),
            mirror: Some(
                "http://ftp.de.debian.org/debian, the first of 2 candidates whose answer held, \
                 in 0.20 s"
                    .to_owned(),
            ),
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
                        cost: Some(atomos_engine::accounting::Cost::default()),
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

    /// Verifies: REQ-BUILD-19. Technique: partition. Oracle: specification
    /// (the bound with its basis, and why what was not measured was not).
    #[test]
    fn the_summary_says_the_steps_bound_with_its_basis_or_why_not() {
        use atomos_engine::accounting::{Cost, Unmeasured};
        use atomos_engine::miss::{Miss, Outcome};

        // Each step by its key, its time the one its line said, kept in
        // the record's `durations` under that key; a step from the cache
        // has no cost.
        let step = |key: &str, cost: Option<Cost>| manifest::Step {
            module: "files",
            summary: "Write files".to_owned(),
            key: key.to_owned(),
            outcome: if cost.is_none() {
                Outcome::FromTheCache
            } else {
                Outcome::Ran(Miss::Absent)
            },
            cost,
        };
        let took = |key: &str, microseconds: u64| manifest::Timing {
            step: "Write files".to_owned(),
            key: Some(key.to_owned()),
            phase: "step",
            module: Some("files"),
            outcome: "ran",
            microseconds,
        };
        let measured = [
            step("a", None),
            step(
                "b",
                Some(Cost {
                    processor_microseconds: Some(12_000_000),
                    memory_peak_bytes: Some(3 << 30),
                }),
            ),
        ];
        // The other way round in `durations`, and a line of the command's
        // own besides: joined by the key, never by place or name.
        let durations = [
            took("b", 2_000_000),
            manifest::Timing {
                key: None,
                phase: "check",
                module: None,
                ..took("", 7_000_000)
            },
            took("a", 500_000),
        ];
        let four = std::num::NonZeroUsize::new(4).expect("four");
        let not_known = "the build's control group is not known".to_owned();
        let unmeasured = Unmeasured {
            processor: Some(not_known.clone()),
            memory: Some(not_known),
        };
        assert_eq!(
            super::bound_said((&measured[..1], &durations), (Some(&unmeasured), four)),
            "at least 0.5 s: the steps one after another took 0.5 s, every one from the cache"
        );
        assert_eq!(
            super::bound_said((&measured, &durations), (Some(&unmeasured), four)),
            "at least 3.0 s: the steps one after another took 2.5 s, their programs 12.0 s of \
             the processor, 3.0 s on 4 processors; a step's programs held 3.0 GiB at most"
        );
        let only_the_clock = [step("c", Some(Cost::default()))];
        let durations = [took("c", 1_000_000)];
        assert_eq!(
            super::bound_said((&only_the_clock, &durations), (Some(&unmeasured), four)),
            "at least 1.0 s: the steps one after another took 1.0 s; their programs' processor \
             time is not known: the build's control group is not known; their memory is not \
             known: the build's control group is not known"
        );
        // A build that may measure, in a group not delegated to it: a step
        // that ran unmeasured is said so, and the memory with its reason.
        let memory_alone = Unmeasured {
            processor: None,
            memory: Some("the build's control group /own is not delegated to it".to_owned()),
        };
        assert_eq!(
            super::bound_said((&only_the_clock, &durations), (Some(&memory_alone), four)),
            "at least 1.0 s: the steps one after another took 1.0 s; their programs' processor \
             time is not known: a step that ran was not measured; their memory is not known: \
             the build's control group /own is not delegated to it"
        );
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
        let place = crate::reading::Place::File(file);
        let (display, mut read) =
            crate::reading::checked(&place, &route, &reading).expect("it reads");
        let (claimed, ()) = crate::claiming::bound(
            &display,
            &mut read,
            &crate::claiming::Binding::beside(&place, None),
            |_| Ok(()),
        )
        .expect("it claims");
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
            "at least 0.0 s: the steps one after another took 0.0 s; their programs' processor \
             time is not known: a test of the summary",
            "signed with the db key in keys",
            "http://ftp.de.debian.org/debian, the first of 2 candidates whose answer held",
            "Files",
        ] {
            assert!(said.contains(row), "{row:?} in {said}");
        }
        // A build that installed nothing reached no mirror, and says none.
        let unreached = format!(
            "{:?}",
            super::summary(
                &display,
                &named,
                (&read, &claimed),
                &Built {
                    mirror: None,
                    ..built()
                },
                std::path::Path::new("keys"),
                &route,
            )
        );
        assert!(!unreached.contains("Mirror"), "{unreached}");
        assert!(unreached.contains("Build complete"), "{unreached}");
    }

    #[test]
    fn a_build_counts_a_settings_file_s_bond_card_by_card_where_the_ingress_program_judges() {
        // Requirement: a bond only the settings file declares, which
        // validating the configuration cannot see, is counted by its cards
        // once the build binds it, and the build refused where the XDP
        // ingress program's table of interfaces has no room (decision 0086;
        // archreview-r39 R39-10). Technique: boundary (128 and 129 networks
        // tagged on a bond of two cards: 256 and 258 places); oracle:
        // specification -- the table's 256 entries.
        use std::fmt::Write as _;

        let bound = |count: u16| {
            let directory = tempfile::Builder::new()
                .prefix("atomos-room-")
                .tempdir()
                .expect("a directory of the test's own");
            let (mut declared, mut joined) = (String::new(), String::new());
            let mut wired = String::from(
                "hostname: gw\nbonds:\n  - name: trunk\n    sockets: [52:54:00:12:34:56, \
                 52:54:00:12:34:57]\nnetworks:\n",
            );
            for number in 1..=count {
                writeln!(
                    declared,
                    "  - name: n{number}\n    vlan: {number}\n    internet: none"
                )
                .expect("a string takes what is written");
                writeln!(joined, "  - network: n{number}").expect("a string takes what is written");
                writeln!(
                    wired,
                    "  - network: n{number}\n    socket: trunk\n    tagged: {}",
                    number > 1
                )
                .expect("a string takes what is written");
            }
            let project = directory.path().join("atomos.project.yaml");
            let file = directory.path().join("gw.atomos.yaml");
            let settings = directory.path().join("gw.settings.yaml");
            std::fs::write(
                &project,
                atomos_config::recommended::project_of(&format!("networks:\n{declared}")),
            )
            .expect("the project");
            std::fs::write(&file, format!("target: vm\nnetworks:\n{joined}")).expect("the machine");
            std::fs::write(&settings, wired).expect("the settings");
            atomos_config::recommended::write(directory.path()).expect("its choices written");
            let route = atomos_output::Output::new(false).route("Build gw");
            let reading = crate::reading::Reading::on(&route);
            let place = crate::reading::Place::Machine {
                project,
                name: "gw".to_owned(),
                file,
            };
            let (display, mut read) =
                crate::reading::checked(&place, &route, &reading).expect("it reads");
            crate::machine::bound(&display, &mut read.config, Some(&settings))
                .map_err(|error| atomos_error::said(error.as_ref()))
        };
        if let Err(why) = bound(128) {
            panic!("256 places fit:\n{why}");
        }
        let why = bound(129).expect_err("258 places");
        assert!(why.contains(" at 258 places "), "{why}");
        assert!(
            why.contains("\"n129\": its places run past the 256 the table holds"),
            "{why}"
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
            (&route, &BTreeMap::new()),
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
        // The plan's step, ended by the engine with its key, as the build's
        // leg hears it.
        let leg = super::Leg::from(&route, installed);
        atomos_engine::progress::Progress::began(&leg, 0);
        atomos_engine::progress::Progress::ended(
            &leg,
            0,
            atomos_engine::progress::Ended::FromTheCache {
                key: "5f1d".to_owned(),
            },
        );
        route.begin(recording);

        let durations = super::durations(&route, &leg.keys());
        let said = route.timings();
        assert_eq!(
            durations
                .iter()
                .map(|timing| (
                    timing.step.as_str(),
                    timing.key.as_deref(),
                    timing.phase,
                    timing.module,
                    timing.outcome
                ))
                .collect::<Vec<_>>(),
            [
                ("Read configuration", None, "check", None, "ran"),
                (
                    "Install packages: vim",
                    Some("5f1d"),
                    "step",
                    Some("packages"),
                    "cached"
                ),
            ],
            "the record's own step, still running, is not among them; the plan's under its key"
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
                (&route, &BTreeMap::new()),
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
        let record: atomos_json::Value =
            atomos_json::from_str(&std::fs::read_to_string(named.record()).expect("its record"))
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

    /// The programs `names` taken, each with what every machine's modules
    /// run: every image's programs but the init, which the boot carries --
    /// the time service, atomos Setup's install program and the power
    /// service.
    fn taken(names: &[&str]) -> atomos_engine::deliver::Programs {
        names
            .iter()
            .copied()
            .chain(
                atomos_programs::every_image()
                    .into_iter()
                    .filter(|program| **program != atomos_programs::INIT)
                    .map(|program| program.name),
            )
            .map(|name| (name.to_owned(), Vec::new()))
            .collect()
    }

    #[test]
    fn each_program_taken_is_built_from_the_list_beside_it_and_one_without_from_none() {
        // Requirement: the bill names, beneath each program the image
        // holds -- the init, those its modules run and the atomos Desktop's
        // -- the crates of the list the release wrote beside it, and makes
        // up none where no list is (roadmap M4.102). Technique: one of each
        // way a program is in the directory `--programs` names -- taken with
        // a list, taken without one, not taken, laid with the desktop.
        // Oracle: the lists written here.
        let at = tempfile::tempdir().expect("a directory");
        put(
            at.path(),
            &[
                ("crates/atomos-init", &list_of("thiserror")),
                ("crates/atomos-time", &list_of("serde")),
                ("crates/atomos-power", &list_of("rustix")),
                ("crates/atomos-pools", &list_of("libc")),
                ("crates/atomos-node", &list_of("prost")),
                ("crates/atomos-compositor", &list_of("smallvec")),
                ("crates/atomos-reflect", &list_of("hex")),
            ],
        );
        let asked = crate::program::Where {
            programs: Directory::named(at.path()),
            ..crate::program::Where::default()
        };
        // The updater, the feeds' fetcher, the loader, the keyring and the
        // dynamic DNS client taken, with no list written for them.
        let booted = super::Booted {
            init: Vec::new(),
            manual: None,
            desktop: None,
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
                ("atomos-power".to_owned(), "rustix".to_owned()),
                ("atomos-time".to_owned(), "serde".to_owned())
            ]
        );
        // Taken, its list is read; the pools not taken, theirs is not.
        let programs = taken(&[&beside[..], &[atomos_programs::NODE.name]].concat());
        let lists = super::built_from(&asked, (&booted, &programs)).expect("read");
        assert_eq!(
            lists.keys().map(String::as_str).collect::<Vec<_>>(),
            ["atomos-init", "atomos-node", "atomos-power", "atomos-time"]
        );
        // Only what every machine's modules run taken, the time service and
        // the power service: their lists and the init's.
        let lists = super::built_from(&asked, (&booted, &taken(&[]))).expect("read");
        assert_eq!(
            lists.keys().map(String::as_str).collect::<Vec<_>>(),
            ["atomos-init", "atomos-power", "atomos-time"]
        );
        // The desktop's programs, by the lists in the same directory: the
        // compositor's read, the other programs' -- with none written --
        // none.
        desktop_laid_in(at.path());
        let with_its_desktop = super::Booted {
            init: Vec::new(),
            manual: None,
            desktop: Some(asked.programs.desktop().expect("the desktop laid")),
        };
        let lists = super::built_from(&asked, (&with_its_desktop, &taken(&[]))).expect("read");
        assert_eq!(
            names(&lists),
            [
                ("atomos-compositor".to_owned(), "smallvec".to_owned()),
                ("atomos-init".to_owned(), "thiserror".to_owned()),
                ("atomos-power".to_owned(), "rustix".to_owned()),
                ("atomos-time".to_owned(), "serde".to_owned())
            ]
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
                ("atomos-power".to_owned(), "rustix".to_owned()),
                ("atomos-reflect".to_owned(), "hex".to_owned()),
                ("atomos-time".to_owned(), "serde".to_owned())
            ]
        );
    }

    #[test]
    fn every_program_an_image_takes_is_recorded_with_the_list_beside_it() {
        // Requirement: the record names each program of atomos's an image
        // takes with the crates its release listed beside it (roadmap
        // M4.102) -- atomos-reflect once taken and not read (line K's first
        // run on real machines, 2026-12-23). Technique: exhaustive over the
        // package's programs for images, every one taken. Oracle: the
        // package's assets, an independent list -- but the test daemon,
        // which a test's own layer lays, never a build, and the device
        // signer, in no image until a module asks it (docs/releases.md).
        let at = tempfile::tempdir().expect("a directory");
        let programs = crate::shipped::released_for_images();
        assert!(programs.len() >= 9, "{programs:?}");
        for program in &programs {
            put(
                at.path(),
                &[(&format!("crates/{program}"), &list_of("libc"))],
            );
        }
        let asked = crate::program::Where {
            programs: Directory::named(at.path()),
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
        // Requirement: a list the release did not write is said, never
        // read in part or passed over (roadmap M4.102). Technique: one
        // breaker of each kind -- no list's lines, no file to read. Oracle:
        // the refusal's words.
        let at = tempfile::tempdir().expect("a directory");
        put(at.path(), &[("crates/atomos-init", "anyhow 1.0.0\n")]);
        std::fs::create_dir_all(at.path().join("crates/atomos-pools/inside")).expect("made");
        let programs = Directory::named(at.path());
        let said = atomos_error::said(
            programs
                .crates([atomos_programs::INIT.name])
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
        let said = atomos_error::said(
            programs
                .crates([atomos_programs::POOLS.name])
                .expect_err("a directory")
                .as_ref(),
        );
        assert!(
            said.starts_with(&format!(
                "cannot read {}/crates/atomos-pools: ",
                at.path().display()
            )),
            "{said}"
        );
    }
}
