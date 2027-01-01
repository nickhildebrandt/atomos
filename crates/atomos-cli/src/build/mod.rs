// SPDX-License-Identifier: Apache-2.0

//! `atomos build`: one configuration, one image, and what the operator keeps.
//!
//! The route is worked out before anything is fetched: the reading, the plan
//! and every stage the engine will go through, then keeping the material and
//! putting the files in place. What the reader sees is that route walked, step
//! by step, and a summary of what came of it.
//!
//! Whoever builds an image runs the commands its variables name, and nobody
//! else (R139-7): the right to is [`granted`] here alone, to the commands
//! that build -- [`Building`] -- before they read the project, and a build
//! is made of values, never of a stand-in for one ([`ready`]).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use anyhow::{Context as _, Error};
use atomos_cache::usage::Reference;
use atomos_config::warnings::{self, Said, Warning};
use atomos_engine::actions::Seat;
use atomos_engine::build::prepare;
use atomos_engine::progress::{Ended, Progress};
use atomos_engine::upstream::Asked;
use atomos_modulekit::module::Asking;
use atomos_modulekit::proofs::Kept;
use atomos_output::timeline::Timed;
use atomos_output::{Output, Route, Summary};
use atomos_quantity_notation::{Memory, Notation, Stored};

use crate::assignment::Assigned;
use crate::cache::Caching;
use crate::program::{Inputs, Wanted, Where};
use crate::reading::{self, Place, Read, Reading};
use crate::shipped::Directory;
use crate::{material, peers, placing};

/// The commands that build an image, and so run what a variable's command
/// names (R139-7; the coordinator's rule of 2026-12-30): each is given the
/// build's grant at its own entry, before it reads the project
/// ([`granted`]). A verb not here runs none -- `validate`, `diff`, `doc`,
/// every verb that reads a project to show or change it, and `atomos lock
/// update`, which runs none but a command whose value it fetches with, and
/// fetches with none a configuration gives: it takes each command's value
/// from a record of the project's builds (D-20261230-0800). The table is a
/// golden of its own (`tests/golden/building/granted.txt`), written from
/// [`Building::EVERY`]; [`Building::said`] and [`granted`] match every
/// variant, so that a verb added is an arm of each, and the golden and the
/// owners row of [`granted`] say it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Building {
    /// `atomos build`.
    Build,
    /// `atomos test`, which builds each machine it boots.
    Test,
    /// `atomos install`, which builds the image it lays onto a disk.
    Install,
    /// `atomos publish`, which builds as `atomos install` does.
    Publish,
}

impl Building {
    /// Every one, in the order of the declaration: the golden's lines.
    #[cfg(test)]
    pub(crate) const EVERY: &'static [Self] =
        &[Self::Build, Self::Test, Self::Install, Self::Publish];

    /// The command, as a person types it.
    #[cfg(test)]
    pub(crate) const fn said(self) -> &'static str {
        match self {
            Self::Build => "atomos build",
            Self::Test => "atomos test",
            Self::Install => "atomos install",
            Self::Publish => "atomos publish",
        }
    }
}

/// What a reading by `verb`, a command that builds an image, does with a
/// variable's command: runs it, with the build's grant -- the one place
/// the grant is made (`ci/owners.tsv`; R139-7).
#[expect(
    clippy::disallowed_methods,
    reason = "the build's grant to run a variable's command, made here alone for the commands that build an image (R139-7)"
)]
pub(crate) const fn granted(verb: Building) -> atomos_engine::variables::Commands {
    match verb {
        Building::Build | Building::Test | Building::Install | Building::Publish => {
            atomos_engine::variables::Commands::Run(
                atomos_engine::variables::Granted::to_the_build(),
            )
        }
    }
}

/// The programs of atomos's own the configuration's modules run
/// ([`atomos_modulekit::registry::Registry::runs`]) or pack into a
/// container image ([`atomos_modulekit::registry::Registry::images`]), and
/// the commands its apps bring with the helpers they start
/// ([`atomos_config::commands::laid`]), each read from where atomos's
/// programs are: nothing for a machine that runs, packs and carries none. A
/// command whose service the image does not run is refused first, at the
/// line of the file `display` that brought it
/// ([`atomos_config::commands::held`]).
fn shipped_programs(
    (config, display): (&atomos_config::schema::Config, &str),
    registry: &atomos_modulekit::registry::Registry,
    asked: &Where<'_>,
) -> Result<atomos_engine::deliver::Programs, Error> {
    let runs: Vec<&'static atomos_programs::Program> = registry
        .runs(config)
        .into_iter()
        .map(|run| run.program)
        .collect();
    atomos_config::commands::held(config, display, &runs)?;
    let packs = registry.images(config);
    runs.into_iter()
        .chain(packs.iter().map(|image| image.program))
        .chain(atomos_config::commands::laid(config))
        .map(|program| {
            asked
                .programs
                .program(program)
                .map(|bytes| (program.name.to_owned(), bytes))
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
/// configuration's modules run and the commands its apps bring with the
/// helpers they start ([`shipped_programs`]), and of the atomos Desktop's
/// in `booted`, each from where atomos's programs are.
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

/// What a build made for the project, beside the image: what the project
/// derives, the vault lacking it, and what it made and rotated for the
/// project's workloads (roadmap M5.37).
struct ForTheProject {
    derived: Vec<crate::derived::Made>,
    /// The anchors this build made for the organisation's authorities.
    held: Vec<PathBuf>,
    generated: Vec<(String, crate::generations::Step)>,
}

/// Everything a build has before its route is known: the configuration read,
/// the programs and paths checked, the cache open, the material loaded and the
/// plan derived -- each a step the reader sees, before the count of them all.
struct Ready {
    display: String,
    read: Read,
    /// Its protection matrix, read off its claims as bound.
    protection: atomos_config::protection::matrix::Matrix,
    /// The init, and the atomos Manual and Desktop for a machine with a
    /// desktop session.
    booted: Booted,
    /// The programs of atomos's own the configuration's modules run, and
    /// the commands its apps bring with the helpers they start
    /// ([`shipped_programs`]).
    programs: atomos_engine::deliver::Programs,
    /// The vault, for a vault that opens at boot.
    vaulted: Option<Carried>,
    /// What each of the programs handed is built from, by the list the
    /// release wrote beside it.
    crates: atomos_engine::sbom::crates::Lists,
    /// What this build made for the project.
    for_the_project: ForTheProject,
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
    /// The build's way to the signer beside it, which holds the keys the
    /// build signs with and never holds (roadmap M15.155).
    keys: atomos_engine::signing::Signing,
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

/// What a build puts into the image beside the system and the programs its
/// modules run: the init that becomes PID 1, and the atomos Manual and
/// Desktop.
struct Booted {
    init: Vec<u8>,
    /// The atomos Manual, for a machine with a desktop session (M12.16).
    manual: Option<atomos_engine::manual::Manual>,
    /// The atomos Desktop, for a machine with a desktop session (M12.1).
    desktop: Option<atomos_engine::desktop::Desktop>,
    /// The base line, whose recipes' outputs the steps' needs resolve to
    /// (roadmap M24.21): the line atomos carries, with no build of it
    /// handed until the command that runs the line hands one.
    line: atomos_engine::taken::Line,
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

/// What a build holds of the machine's vault before it writes anything: no
/// vault of the machine's left in `kept_in`, the keys directory it reads
/// ([`material::no_machine_vault`]); for a machine of a project, the
/// project's vault in step with the last one this computer wrote
/// ([`crate::vault::written::held_to_written`]); and, where its own vault
/// opens at boot ([`atomos_config::schema::Config::vault_opened_at_boot`]),
/// its compartment of the project's vault there wherever a build here kept
/// it, keeping the vault a build here kept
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
    let Place::Machine { project, name, .. } = place else {
        return Ok(());
    };
    crate::vault::written::held_to_written(project.file())
        .context("the build stops before it writes anything")?;
    if config.vault_opened_at_boot().is_none() || !crate::vault::beside(place.home()).is_file() {
        return Ok(());
    }
    crate::vault::witnessed_as_kept(project, name, asking)
}

/// The table of standing of the machine's project in `read`, read again
/// from the project's vault opened with the administrator's key, asked for
/// by `asking`, its seal checked, where the names the vault keeps in the
/// clear cannot tell whether the register was begun
/// ([`crate::register::untold`]): reading the configuration took none
/// there, and an image is never built without the table of a register the
/// vault proves begun, nor beside a vault whose seal does not hold
/// (simpler-r82-1), where the administrator's key is here to open it. A
/// build without it -- an automatic update -- says what cannot be told and
/// carries no table, as it carries no SSH host certificate. Said on
/// `output` as reading says it.
///
/// # Errors
///
/// A key that is not there or does not open the vault, a vault whose seal
/// does not hold, and as [`crate::register::standing`]: [`crate::register::Lost`]
/// among them.
fn standing_told(
    place: &Place,
    read: &mut Read,
    (output, asking): (&Output, &crate::vault::Asking),
) -> Result<(), Error> {
    let Place::Machine { project, .. } = place else {
        return Ok(());
    };
    let Some(published) = read.config.published.as_mut() else {
        return Ok(());
    };
    if !crate::register::untold(project.file())? {
        return Ok(());
    }
    // A build with no administrator's key here -- an automatic update --
    // opens no vault, as it certifies no SSH host key: what the names cannot
    // tell is said, and the image carries no table, the machine keeping the
    // one it has.
    if !crate::vault::key_file()?.is_file() {
        output.note(&crate::register::unasked(project.file()));
        return Ok(());
    }
    let key = crate::vault::administrator_key(asking)?;
    let opened = crate::vault::begun::opened(project.file(), &key)?;
    published.standing = crate::register::standing(
        project.file(),
        crate::vault::begun::Sight::of(opened.as_ref()),
        output,
    )?;
    Ok(())
}

/// Before the first step that writes: for a machine of a project whose
/// vault opens at boot -- which carries a vault of its own, made from the
/// project's, opened with the administrator's key -- the project's vault
/// there to make it from; and whether the passphrase can be had wherever
/// the build opens the key, given the keys directory `keys` -- that vault,
/// a key the project's vault lacks, or the machine's SSH host certificate
/// ([`crate::derived::opening`], CLI-026, REQ-VAULT-241). Said after the
/// programs and the vault's pair are found, which ask nothing.
///
/// # Errors
///
/// No vault beside the project, said with the step that makes it before
/// anybody is asked for a passphrase of a vault that is not there; a
/// passphrase that cannot be had.
fn to_make_it_from(
    place: &Place,
    config: &atomos_config::schema::Config,
    (keys, asking): (Option<&Path>, &crate::vault::Asking),
) -> Result<(), Error> {
    let opens = config
        .vault_opened_at_boot()
        .map(|vault| vault.value.unlock.value);
    if let (Place::Machine { project, .. }, Some(way)) = (place, opens) {
        let theirs = crate::vault::beside(place.home());
        if !theirs.is_file() {
            let makes = crate::vault::made_by(place.home(), Some(project.project()));
            anyhow::bail!(
                "the machine's vault opens by its {} at boot, so the image carries a vault of \
                 its own, made from the project's -- and there is no vault to make it from at \
                 {}: {makes}, and `atomos vault set` puts the entries in",
                way.word(),
                theirs.display()
            );
        }
    }
    asking.before_opening(&crate::derived::opening(std::slice::from_ref(place), keys)?)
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
    let opens = config
        .vault_opened_at_boot()
        .map(|vault| vault.value.unlock.value);
    let (Place::Machine { project, name, .. }, Some(_)) = (place, opens) else {
        return Ok((opens, None));
    };
    crate::vault::asked_for_opening(asking)?;
    let own = route.step(
        format!("Bring the machine's vault in compartment machines/{name} up to date"),
        || {
            let mut wanted: std::collections::BTreeMap<String, Vec<crate::vault::Reason>> =
                std::collections::BTreeMap::new();
            for reference in config.references() {
                // The project file's place, where the field is one the
                // machine takes from the project.
                wanted
                    .entry(reference.entry.to_string())
                    .or_default()
                    .push(crate::vault::Reason {
                        place: config.place_of(reference.field, reference.at),
                        floor: reference.floor(),
                    });
            }
            crate::vault::of_the_machine(project, asking, name, &wanted)
        },
    )?;
    Ok((opens, Some(own)))
}

/// What a build for a test needs, here rather than after minutes of
/// building: the daemon the test lays over the image, which it reads again
/// then. The db key every build needs, and reads before it builds.
fn testable(wanted: Wanted, programs: Directory<'_>) -> Result<(), Error> {
    if let Wanted::ATest(_) = wanted {
        programs.program(&atomos_programs::TESTD)?;
    }
    Ok(())
}

/// The key material the configuration wants, loaded from where the build
/// keeps it and generated where it lacks -- an account's SSH pair by
/// `keys`, the signer beside the build, which keeps it in `kept_in` -- and
/// the peers handed a pair of it.
fn key_material(
    (route, keys): (&Route, &atomos_engine::signing::Signing),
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
    // A pair the signer made is on disk from its answer on, whatever stops
    // the build after -- a later request of this step among it: said as it
    // is answered, not with the summary of a build that may never finish
    // (§6a).
    let said = |name: &str| {
        route
            .output()
            .note(&material::made_by_the_signer(kept_in, name));
    };
    let made = route.step("Generate key material", || {
        atomos_engine::material::Material::produced_saying(wants, &given, keys, said)
            .context("generating the key material")
    })?;
    let handed = peers::handed(config, &made);
    Ok((made, handed))
}

/// What the machine is bound with: the instance's public halves -- its
/// root, its SSH host authority, a link's other end, the backup's -- from
/// where the build keeps the rest of the keys when it is told, then beside
/// the project; the machine's own where the build keeps them, `kept_in`;
/// and the settings file given for it, `settings`.
fn binding_of<'a>(
    place: &Place,
    asked: &Where<'a>,
    kept_in: &Path,
    settings: Option<&'a Path>,
) -> crate::claiming::Binding<'a> {
    crate::claiming::Binding {
        keys: asked
            .keys
            .cloned()
            .into_iter()
            .chain([place.shared_keys()])
            .collect(),
        machine_keys: kept_in.to_path_buf(),
        settings,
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

/// What the build binds beside the project before it binds the rest: the
/// anchors that hold the organisation's authorities to the project's
/// domain, made by the first build that needs them and kept beside the
/// project (D-20261224-1413-11) -- the files it said, held with what the
/// build `derived` and `generated` for the project -- then the links and
/// the backups by the keys `binding` gives.
fn held_and_linked(
    place: &Place,
    display: &str,
    read: &mut Read,
    binding: &crate::claiming::Binding<'_>,
    (derived, generated): (
        Vec<crate::derived::Made>,
        Vec<(String, crate::generations::Step)>,
    ),
) -> Result<ForTheProject, Error> {
    let config = &mut read.config;
    let held = crate::authorities::kept(config, &place.shared_keys())?;
    let given: Vec<&Path> = binding.keys.iter().map(PathBuf::as_path).collect();
    reading::linking(display, config, &given, reading::Absent::Refused)?;
    reading::backing_up(display, config, &given, reading::Absent::Refused)?;
    Ok(ForTheProject {
        derived,
        held,
        generated,
    })
}

/// The steps before the route is known.
fn ready(
    machine: Assigned<'_>,
    (asked, command): (&Where<'_>, &crate::cache::Commanding),
    inputs: Inputs<'_>,
    wanted: Wanted,
    (route, output, asking, proofs): (&Route, &Output, &crate::vault::Asking, &Kept),
) -> Result<Ready, Error> {
    let place = machine.place();
    // A record is read before the project is ([`recorded_from`]), and every
    // file of it is resolved as the record names its variables
    // ([`reading::located_from`]); its lock list is not taken.
    let taking = crate::lock::taken(place, inputs.lock, inputs.record.is_some())?;
    let (display, mut read) =
        reading::checked_with(place, route, &Reading::on(route), inputs.commands)?;
    reading::valued(read.variables.iter().map(|filled| (&*display, filled)))?;
    // What the project's machines need of each other (Q-464), before
    // anything is built: a need no machine meets is never built past.
    crate::module::needs_met(std::slice::from_ref(place), proofs)??;
    // What owns the links as asked (decision 0338), before anything reads it.
    read.config.subsystem = wanted.subsystem();
    let registry = atomos_modules::registry().context("building the module registry")?;
    // The programs of atomos's own the configuration's modules run, read
    // before anybody is asked for a passphrase: one that is not there is
    // said first, asking nothing.
    let programs = shipped_programs((&read.config, display.as_str()), &registry, asked)?;
    // Where the build keeps what is the machine's own.
    let kept_in = asked.keys.cloned().unwrap_or_else(|| place.keys());
    // The vault there to make the machine's from, every passphrase the
    // build opens to be had; then the machine's vault held before anything
    // is written: a compartment lost where a build here kept it, or keeping
    // another, stops the build, as does a vault beside the machine's keys.
    let told_keys = asked.keys.map(PathBuf::as_path);
    to_make_it_from(place, &read.config, (told_keys, asking))?;
    machine_vault_held(place, &read.config, &kept_in, asking)?;
    // The table of standing read again from the opened vault where the
    // names it keeps in the clear could not tell whether the register was
    // begun.
    standing_told(place, &mut read, (output, asking))?;
    // What the project derives and its vault lacks, made before anything of
    // it is read from beside the project: the root the machine trusts, the
    // key the other end of a link is configured with (M3.5).
    let derived = crate::derived::by_the_build(place, &read.config, (route, asking))?;
    // What the build makes for the project's workloads, and the phase each
    // one's rotation takes (roadmap M5.37): before the machine's vault is
    // made from the project's, and before the workloads' objects are
    // derived again with the generations it leaves.
    let generated = crate::generations::by_the_build(place, (route, asking))?;
    crate::generations::rederived(place, &mut read.config)?;
    if let reading::Secrets::Held { unmade, .. } = &mut read.secrets {
        unmade.clear();
    }
    // The signer beside the build, which holds the two keys a build of
    // `place` signs with and opens them: the project's db key, from its
    // keys directory alone -- every build signs with it, and none is built
    // without it (Q-405, decision 0063), the command that makes it said
    // where there is none -- and the machine's own two PCR policy keys
    // (decision 0065), from `kept_in`, which `atomos key create pcr-policy`
    // makes where they are not. Started before the key material, whose
    // accounts' SSH pairs it makes and keeps in `kept_in`; asked for both
    // keys where the build read them before, below.
    let keys = crate::signer::beside_a_build(place, &kept_in)?;
    let binding = binding_of(place, asked, &kept_in, machine.settings());
    let for_the_project =
        held_and_linked(place, &display, &mut read, &binding, (derived, generated))?;
    // Bound as `validate` and `protection show` bind it, by the one
    // function, so that what the image claims, and the build report's
    // matrix, are what they say of the same files. Between the SSH host
    // authority's binding and the sockets', what the build makes of its own.
    let (protection, (wants, made, handed)) =
        crate::claiming::bound(&display, &mut read, &binding, |read| {
            ending_root_said(output, &read.lagging);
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
            let (made, handed) = key_material((route, &keys), &kept_in, &wants, &mut read.config)?;
            Ok((wants, made, handed))
        })?;
    let config = &read.config;
    unbound_refused(wanted, (&display, config))?;
    let (opens, own) = own_vault(place, config, (route, asking))?;
    let (booted, vaulted, crates, named, servers) =
        route.step("Check output paths and boot programs", || {
            let booted = Booted {
                init: asked.programs.program(&atomos_programs::INIT)?,
                manual: manual_tree(config, asked.programs)?,
                desktop: desktop_tree(config, asked.programs)?,
                line: atomos_engine::taken::Line::carried()?,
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
            let cache = Caching::opened(command, inputs.fresh, &named.record())?;
            Ok::<_, anyhow::Error>((cache, sandbox_for(root)?.measured()))
        })?;
    started(&atomos_engine::host::at_the_build_start(root), output)?;

    // The `ready` phase's policy signed after `atomos-pools` where the
    // machine's barrier measures it -- where it keeps its device vault on a
    // pool (roadmap M4.60).
    let keys = keys.measuring_the_pools(config.device_vault_pool().is_some());
    crate::signer::holding_its_keys(&keys, &display)?;
    let sources = crate::program::sources_beside(place.file());
    // The lock list's pins and identities are facts a module declares from
    // (roadmap M3.137), so the plan is derived with them.
    let locking = crate::lock::locking(taking.as_ref(), &config.name.value.to_string());
    // The invocation's one fetch scheduler, which every build of it shares.
    let (plan, fetcher) = (Asking::new(config, proofs), crate::fetching::shared()?);
    let prepared = route.step_timed("Derive build plan", Timed::phase("plan"), || {
        prepare(&plan, &registry, &sources, made, locking.as_ref(), fetcher)
            .with_context(|| format!("{display}: working out what to build"))
    })?;
    let prepared = as_recorded(prepared, inputs.record, (&display, &read), route)?
        .reaching(crate::fetching::reaching()?);
    Ok(Ready {
        display,
        read,
        protection,
        booted,
        programs,
        vaulted,
        crates,
        for_the_project,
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

/// A build for a test, as `wanted` asks, of a machine a network of which
/// is bound to no socket, refused before anything is built: its test would
/// not boot it ([`crate::machine::unbound_for_a_test`]). A build of what
/// ships goes on, its networks left to its installer.
fn unbound_refused(
    wanted: Wanted,
    (display, config): (&str, &atomos_config::schema::Config),
) -> Result<(), Error> {
    match wanted {
        Wanted::ATest(_) => crate::machine::unbound_for_a_test(display, config),
        Wanted::WhatShips => Ok(()),
    }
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
    /// The files its findings are raised in: what a report of them names.
    pub(crate) files: crate::sarif::Files,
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
/// with what `ends` a stage stuck past its limit -- and, for one machine of
/// several built at once, its `seat` in their run and what its steps are
/// `expected` to cost.
fn delivery<'a>(
    (read, display): (&'a Read, &'a str),
    (booted, programs, vaulted, crates): (
        &'a Booted,
        &'a atomos_engine::deliver::Programs,
        Option<&'a Carried>,
        &'a atomos_engine::sbom::crates::Lists,
    ),
    (keys, version): (&'a atomos_engine::signing::Signing, Option<&'a str>),
    (leg, ends, accounting, (seat, expected)): (
        &'a Leg<'_>,
        &'a atomos_engine::watchdog::Ends<'a>,
        &'a atomos_engine::accounting::Accounting,
        (
            Option<&'a Seat<'a>>,
            &'a atomos_engine::actions::Expectations,
        ),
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
        signing: keys,
        ends: Some(ends),
        accounting,
        beside: seat.map(|seat| atomos_engine::run::Beside { seat, expected }),
        // The release's base layer is servicebase's (roadmap M15.132): no
        // build makes it yet.
        service_base: None,
        line: &booted.line,
    }
}

/// What is proprietary in an image, said once by `atomos build` before it
/// reads its first machine, however many it builds -- not by the builds
/// other commands make on their way, a test's prober among them -- with the
/// page that names it part by part: building
/// an image agrees to their terms (the owner, 2026-12-29,
/// D-20261229-1147-10). `atomos validate` says what each machine carries.
pub(crate) fn proprietary_said(output: &Output) {
    output.note(&format!(
        "{}: {}",
        atomos_config::proprietary::SAID,
        atomos_config::proprietary::PAGE
    ));
}

/// Build the image a configuration describes -- `machine`, bound by the
/// settings file the command gave it ([`crate::assignment`]) -- in the cache
/// `command` holds, which the command collects once it ends
/// ([`crate::cache::Commanding`]); its firewall's proof the one `proofs`,
/// the command's, kept of the same ruleset and all it is proved with,
/// where it kept one (D-20261230-0330).
pub(crate) fn build(
    machine: Assigned<'_>,
    (asked, command): (&Where<'_>, &crate::cache::Commanding),
    inputs: Inputs<'_>,
    wanted: Wanted,
    (output, asking, proofs): (&Output, &crate::vault::Asking, &Kept),
    (afterwards, seat): (Afterwards, Option<&Seat<'_>>),
) -> Result<Made, Error> {
    // A version asked of the build is the person's to have written right:
    // refused before anything is read, fetched or made.
    let version = version_asked(std::env::var_os(VERSION_ASKED))?;
    // A host that cannot build is said so before the build's first step,
    // with what to change: its kernel's floor, and the secret memory every
    // secret of the build is kept in.
    atomos_engine::host::checked()?;
    let place = machine.place();
    let route = output.route(format!("Build {}", place.file().display()));
    let Ready {
        display,
        read,
        protection,
        booted,
        programs,
        vaulted,
        crates,
        for_the_project,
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
        machine,
        (asked, command),
        inputs,
        wanted,
        (&route, output, asking, proofs),
    )?;
    let config = &read.config;
    // The image, by its machine's name: what the lock list pins for it.
    let image = config.name.value.to_string();

    let steps = Steps::planned(
        &route,
        &prepared.stages(config),
        (&wants, &kept_in),
        taking.as_ref(),
    );

    let leg = Leg::from(&route, steps.first);
    let ends = leg.ending(output, &display);
    let expected = crate::together::expected_of(&named);
    let mut placing = placing::Placing::default();
    let mut built = atomos_engine::build::build(
        (config, &registry, &sources),
        &sandbox,
        cache.store(),
        prepared.locked(crate::lock::locking(taking.as_ref(), &image)),
        delivery(
            (&read, &display),
            (&booted, &programs, vaulted.as_ref(), &crates),
            (&keys, version.as_deref()),
            (&leg, &ends, &accounting, (seat, &expected)),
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
    let lock = crate::lock::updated(&route, steps.locking, (&image, built.lock.as_ref()))?;
    let settings = (config.derived_settings.as_ref(), machine.settings());
    placed_with_record(
        (&route, &leg.keys(), &leg.spending()),
        (steps.recording, steps.placing),
        (placing, &cache, settings),
        (&named, &mut built),
    )?;
    let cached = cache.used();
    if afterwards == Afterwards::Told {
        told(
            output,
            &Done {
                display: &display,
                named: &named,
                read: (&read, &protection),
                built: &built,
                kept_in: &kept_in,
                signed_in: &place.shared_keys(),
                for_the_project: &for_the_project,
                written: &written,
                why: ran_because(&built),
                lock,
            },
            &route,
        );
    }
    let made = Made::of((config, place), &named, (built, cached)).carrying(vaulted, output);
    crate::sarif::said((asked.findings, &made.files), &made.warnings);
    crate::sarif::judged(asked.findings);
    Ok(made)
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
            files: crate::sarif::Files::of(place, config),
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
    /// What it read, with its claims, and its protection matrix read off
    /// them, as bound: the two the summary says together.
    read: (&'a Read, &'a atomos_config::protection::matrix::Matrix),
    built: &'a atomos_engine::build::Built,
    kept_in: &'a Path,
    /// The project's keys directory, which holds the db key the image is
    /// signed with (D-20261213-0062).
    signed_in: &'a Path,
    /// What the build made for the project.
    for_the_project: &'a ForTheProject,
    written: &'a [PathBuf],
    /// Why the steps that ran did, when any did.
    why: Option<Summary>,
    /// What the build changed in the project's lock list, when it did.
    lock: Option<Summary>,
}

/// The files [`beside_the_images`] names, written whole before the images
/// take their places and put in place with them, so that nothing said
/// afterwards -- into a closed pipe, onto a full disk -- can leave a new image
/// beside the last one's record (§13, Q-084). The record it replaces, read
/// before it is -- the build before -- explains why each step ran (Q-312),
/// in `manifest` before it is written: what the build says when it ends is
/// what its record keeps ([`ran_because`]). What the build used of `cache`
/// is its root, registered by the record's bytes before the record is put
/// in place: a build killed between the two leaves the record before it,
/// and its root, as they were. The
/// record is laid with the [`durations`] of every step `route` ended before
/// it, each step of the plan's under its key in `keys`, and what each of
/// the engine's stages among them `spent`. Beside them the settings
/// `derived` of a single virtual machine, or, where it derived none, those
/// an earlier build derived taken away -- but the file `given` as its
/// settings ([`stale_settings`]).
fn placed_with_record(
    (route, keys, spent): (&Route, &BTreeMap<usize, String>, &Spending),
    (recording, placing_step): (usize, usize),
    (mut placing, cache, (derived, given)): (
        placing::Placing,
        &Caching,
        (Option<&atomos_settings::Settings>, Option<&Path>),
    ),
    (named, built): (&placing::Named, &mut atomos_engine::build::Built),
) -> Result<(), Error> {
    built.manifest.durations = durations(route, keys, spent);
    if let Some(stale) = stale_settings(named, derived.is_some(), given) {
        placing.take_away(&stale);
    }
    let earlier = std::fs::read_to_string(named.record())
        .ok()
        .and_then(|text| atomos_engine::recorded::Recorded::earlier(&text));
    built.manifest.explained_by(earlier.as_ref());
    let manifest = &built.manifest;
    // The record serialised once: the bytes its root is registered by are
    // the bytes laid beside the images.
    let record = manifest.json().into_bytes();
    // The system and the container images' layout, beside the record.
    let made = (&built.system, built.containers.as_ref());
    let beside = beside_the_images(named, (manifest, &record), made, derived);
    route.run(recording, || {
        cache.registered(&named.record(), &record)?;
        beside
            .iter()
            .try_for_each(|(path, bytes)| placing.write(path, bytes))
    })?;
    route.run(placing_step, || placing.place())?;
    Ok(())
}

/// The settings an earlier build of a single virtual machine derived beside
/// its image, which this build takes away with its own files in place where
/// it `derived` none (roadmap M11.8) -- but the file `given` as its settings,
/// which it reads.
fn stale_settings(named: &placing::Named, derived: bool, given: Option<&Path>) -> Option<PathBuf> {
    let there = named.settings();
    let read = |given: &Path| {
        matches!(
            (std::fs::canonicalize(given), std::fs::canonicalize(&there)),
            (Ok(given), Ok(there)) if given == there
        )
    };
    (!derived && !given.is_some_and(read)).then_some(there)
}

/// How long each step of `route` that ended took, as the record keeps it
/// (docs/build/manifest.md): the times the steps' lines said, measured once,
/// in the route's order, each step of the plan's under the key `keys` hold
/// for its place -- the one clock of a build (REQ-BUILD-17) -- and for a
/// stage of the engine's what it `spent`.
fn durations(
    route: &Route,
    keys: &BTreeMap<usize, String>,
    spent: &Spending,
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
            spent: spent.get(&timing.at).copied(),
            step: timing.name,
        })
        .collect()
}

/// What a build writes beside its images, each by its name: the system image
/// and its verity partition, the files an update and an installer write into
/// a slot, and the boot loader that starts it (decision 0061); the record,
/// its bytes `record` as `manifest` was serialised once; the bill of
/// materials made from it; the layout of the container images the build
/// `packed`, where it packed any, and each image's bill (roadmap M15.27);
/// and the settings `derived` of a single virtual machine, which bound it,
/// where they did (roadmap M11.8): the one record of the hardware the
/// hypervisor is to give it.
fn beside_the_images<'a>(
    named: &placing::Named,
    (manifest, record): (&atomos_engine::manifest::Manifest, &'a [u8]),
    (system, packed): (
        &'a atomos_image::disk::OwnedSystem,
        Option<&'a atomos_engine::containers::Packed>,
    ),
    derived: Option<&atomos_settings::Settings>,
) -> Vec<(PathBuf, std::borrow::Cow<'a, [u8]>)> {
    use std::borrow::Cow;
    let mut beside = vec![
        (named.system(), Cow::Borrowed(system.image.as_slice())),
        (
            named.verity(),
            Cow::Borrowed(system.verity.partition.as_slice()),
        ),
        (named.loader(), Cow::Borrowed(system.loader.as_slice())),
        (named.record(), Cow::Borrowed(record)),
        (
            named.sbom(),
            Cow::Owned(atomos_engine::sbom::cyclonedx(manifest).into_bytes()),
        ),
    ];
    beside.extend(packed.map(|packed| {
        (
            named.containers(),
            Cow::Borrowed(packed.archive.bytes.as_slice()),
        )
    }));
    let images = (manifest.containers.iter()).flat_map(|containers| &containers.images);
    beside.extend(images.map(|image| {
        let bill = atomos_engine::sbom::container(manifest, image);
        (
            named.container_bill(&image.name),
            Cow::Owned(bill.into_bytes()),
        )
    }));
    beside.extend(derived.map(|settings| {
        (
            named.settings(),
            Cow::Owned(settings.written().into_bytes()),
        )
    }));
    beside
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
        signed_in,
        for_the_project,
        written,
        why,
        lock,
        ..
    } = done;
    let mut said = summary(display, named, *read, built, signed_in, route);
    crate::derived::told(&for_the_project.derived, &mut said);
    crate::authorities::told(
        &for_the_project.held,
        !for_the_project.derived.is_empty(),
        &mut said,
    );
    crate::generations::told(&for_the_project.generated, &mut said);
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
pub(crate) struct Leg<'a> {
    route: &'a Route,
    first: usize,
    /// Stages that began and have not ended: the one a build fails in is one
    /// of them.
    running: Mutex<Vec<usize>>,
    /// The key of each step of the plan that ended, by its place on the
    /// route: what its time in the record is joined with its row by
    /// (REQ-BUILD-17).
    keys: Mutex<BTreeMap<usize, String>>,
    /// What each stage that ended spent, by its place on the route: what
    /// the record keeps of it.
    spent: Mutex<Spending>,
}

/// What each of the engine's stages spent, by its place on the route.
type Spending = BTreeMap<usize, atomos_engine::manifest::Spent>;

impl<'a> Leg<'a> {
    /// The stages on `route`, the first of them its step `first`: none
    /// running yet.
    pub(crate) fn from(route: &'a Route, first: usize) -> Self {
        Self {
            route,
            first,
            running: Mutex::new(Vec::new()),
            keys: Mutex::new(BTreeMap::new()),
            spent: Mutex::new(Spending::new()),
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

    /// What each stage that ended spent, by its place on the route.
    fn spending(&self) -> Spending {
        self.spent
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

    fn spent(&self, stage: usize, spent: &atomos_engine::spent::Spent) {
        self.spent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(self.first + stage, spent.into());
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

/// Why the steps of `built` that ran did, as its record says it, explained
/// by the record of the build before ([`placed_with_record`], Q-312); none
/// where every step came from the cache.
fn ran_because(built: &atomos_engine::build::Built) -> Option<Summary> {
    why_ran(&atomos_engine::miss::said(&built.manifest.steps))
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

/// What a build says when it is done: what it stood on, what it did, what it
/// made, and the record of it beside the image.
fn summary(
    display: &str,
    named: &placing::Named,
    (read, protection): (&Read, &atomos_config::protection::matrix::Matrix),
    built: &atomos_engine::build::Built,
    signed_in: &Path,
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
        &format!(
            "{} paths, {}",
            built.entries,
            Stored(built.root).exactly(&Notation::ENGLISH)
        ),
    ]);
    summary.row([
        "Boot image",
        &Stored(built.bytes).exactly(&Notation::ENGLISH),
    ]);
    summary.row([
        "Secure Boot",
        &format!("signed with the db key in {}", signed_in.display()),
    ]);
    summary.row(["Took", &atomos_output::duration(route.elapsed())]);
    read.told(protection, &mut summary);

    let hardware = hardware_said(&read.config);
    if !hardware.is_empty() {
        summary.section("Hardware");
        for row in hardware {
            summary.row(row);
        }
    }

    // Each file the build wrote.
    summary.section("Files");
    let mut table = summary.table(["File", "Size", "Path"]);
    for row in files_said(named, built, read.config.derived_settings.is_some()) {
        table.row(row);
    }
    summary
}

/// The cards a virtual machine is to be given, as it is bound (roadmap
/// M11.8): each by its address, the networks that arrive on it, and whether
/// the build derived it or settings named it -- what its hypervisor is told,
/// every card, for a network whose card is missing is a network down. None
/// for any other machine, or one bound by no address.
fn hardware_said(config: &atomos_config::schema::Config) -> Vec<[String; 2]> {
    let Some(machine) = config
        .machine
        .as_ref()
        .filter(|_| config.target.value == atomos_config::schema::Target::Vm)
    else {
        return Vec::new();
    };
    let derived = |address: &str| {
        config.derived_settings.as_ref().is_some_and(|settings| {
            settings
                .networks
                .iter()
                .any(|wiring| wiring.socket == address)
        })
    };
    machine
        .cards()
        .into_iter()
        .map(|(address, networks)| {
            let how = if derived(address) {
                "derived"
            } else {
                "as its settings name it"
            };
            [
                address.to_owned(),
                format!("a card for {}, {how}", networks.join(" and ")),
            ]
        })
        .collect()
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
            Memory(peak).written(&Notation::ENGLISH)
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
/// record and the bill of materials; and the settings, where the build
/// `derived` them.
fn files_said(
    named: &placing::Named,
    built: &atomos_engine::build::Built,
    derived: bool,
) -> Vec<[String; 3]> {
    let mut rows = vec![[
        "uki".to_owned(),
        Stored(built.bytes).exactly(&Notation::ENGLISH),
        named.uki().display().to_string(),
    ]];
    rows.extend([
        [
            "system".to_owned(),
            Stored(built.system.image.len() as u64).exactly(&Notation::ENGLISH),
            named.system().display().to_string(),
        ],
        [
            "verity".to_owned(),
            Stored(built.system.verity.partition.len() as u64).exactly(&Notation::ENGLISH),
            named.verity().display().to_string(),
        ],
        [
            "loader".to_owned(),
            Stored(built.system.loader.len() as u64).exactly(&Notation::ENGLISH),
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
    if derived {
        rows.push([
            "settings".to_owned(),
            String::new(),
            named.settings().display().to_string(),
        ]);
    }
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
            summary.line(path.display().to_string());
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
mod tests;
