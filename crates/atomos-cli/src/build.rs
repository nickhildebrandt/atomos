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

use anyhow::{Context as _, Result};
use atomos_cache::collection::Collected;
use atomos_cache::usage::Reference;
use atomos_config::schema::Artefact;
use atomos_config::warnings::{self, Said, Warning};
use atomos_engine::progress::{Ended, Progress};
use atomos_engine::upstream::Asked;
use atomos_output::{Output, Route, Summary, size};

use crate::cache::Caching;
use crate::reading::{self, Place, Read, Reading};
use crate::{Inputs, Wanted, Where, material, peers, placing};

/// `atomos-pools`, for a machine with a pool, which it creates at its first
/// start with the program that looks at its disks (Q-370): nothing for one
/// without.
fn pools_program(
    config: &atomos_config::schema::Config,
    named: Option<&PathBuf>,
) -> Result<Option<Vec<u8>>> {
    config
        .is_persistent()
        .then(|| crate::shipped_program(named, crate::POOLS))
        .transpose()
}

/// `atomos-update`, for a machine of a project that admits an administrator,
/// who signs and pushes its versions (decisions 0067 and 0098): nothing for
/// one that takes none.
fn update_program(
    config: &atomos_config::schema::Config,
    named: Option<&PathBuf>,
) -> Result<Option<Vec<u8>>> {
    config
        .published
        .is_some()
        .then(|| crate::shipped_program(named, crate::UPDATE))
        .transpose()
}

/// `atomos-feeds`, for a machine that fetches feeds: the DNS threat feeds
/// its resolver refuses names by (decision 0089), or the lists its firewall
/// drops and narrows by (decision 0092). Nothing for one that fetches none.
fn threats_program(
    config: &atomos_config::schema::Config,
    named: Option<&PathBuf>,
) -> Result<Option<Vec<u8>>> {
    atomos_config::threats::fetched(config)
        .is_some()
        .then(|| crate::shipped_program(named, crate::THREATS))
        .transpose()
}

/// `atomos-ingress`, for a machine with an interface to attach the XDP program
/// to, which loads, pins and attaches it (decision 0086): nothing for one
/// on no network.
fn ingress_program(
    config: &atomos_config::schema::Config,
    named: Option<&PathBuf>,
) -> Result<Option<Vec<u8>>> {
    (!atomos_config::ingress::attachments(config).is_empty())
        .then(|| crate::shipped_program(named, crate::INGRESS))
        .transpose()
}

/// The Clocks' alarms -- `atomos-wake` and `atomos-clocks-alarms` -- for a
/// machine with a desktop session (decision 0138): nothing for one without.
fn alarms_programs(
    config: &atomos_config::schema::Config,
    (wake, alarms): (Option<&PathBuf>, Option<&PathBuf>),
) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
    config
        .desktop
        .is_some()
        .then(|| {
            Ok((
                crate::shipped_program(wake, crate::WAKE)?,
                crate::shipped_program(alarms, crate::ALARMS)?,
            ))
        })
        .transpose()
}

/// The atomos Manual's HTML, for a machine with a desktop session, where
/// every app's Help opens its page (M12.16): nothing for one without.
fn manual_tree(
    config: &atomos_config::schema::Config,
    named: Option<&PathBuf>,
) -> Result<Option<atomos_engine::manual::Manual>> {
    config
        .desktop
        .is_some()
        .then(|| crate::shipped_manual(named))
        .transpose()
}

/// Everything a build has before its route is known: the configuration read,
/// the programs and paths checked, the cache open, the material loaded and the
/// plan derived -- each a step the reader sees, before the count of them all.
struct Ready {
    display: String,
    read: Read,
    /// The init, `atomos-update` where the machine takes updates,
    /// `atomos-feeds` where it fetches feeds, and `atomos-ingress`
    /// where it attaches the XDP program.
    booted: Booted,
    /// What the machine's pools take (Q-370).
    pools: Pooled,
    /// The keyring and the vault it opens, for a vault that opens at boot.
    vaulted: Option<Carried>,
    /// What the project derives that this build made, the vault lacking it.
    derived: Vec<crate::derived::Made>,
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
    /// What signs the manifest that proves its version, for a machine that
    /// takes updates (decision 0078).
    proving: Option<crate::proof::Proving>,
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

/// The programs a build puts into the image beside the system: the init
/// that becomes PID 1, `atomos-update`, for a machine that takes the
/// versions its administrators push (decision 0098), `atomos-feeds`, for one
/// that fetches feeds (decisions 0089 and 0092), and `atomos-ingress`, for one
/// with an interface to attach the XDP program to (decision 0086).
struct Booted {
    init: Vec<u8>,
    update: Option<Vec<u8>>,
    threats: Option<Vec<u8>>,
    ingress: Option<Vec<u8>>,
    /// The atomos Manual, for a machine with a desktop session (M12.16).
    manual: Option<atomos_engine::manual::Manual>,
    /// `atomos-wake` and `atomos-clocks-alarms`, for a machine with a
    /// desktop session (decision 0138).
    alarms: Option<(Vec<u8>, Vec<u8>)>,
}

impl Booted {
    /// The alarms' two programs, as the build is handed them.
    fn alarms(&self) -> Option<atomos_engine::alarms::Alarms<'_>> {
        self.alarms
            .as_ref()
            .map(|(wake, service)| atomos_engine::alarms::Alarms { wake, service })
    }
}

/// What a machine's pools take (Q-370): `atomos-pools`, which creates them,
/// for a machine with a pool; and the key a virtual machine's disk derives
/// the GUIDs of their members with, for a disk that marks any.
struct Pooled {
    program: Option<Vec<u8>>,
    members: Option<atomos_engine::outputs::MembersKey>,
}

/// The vault an image carries, and the programs that come with it: the
/// keyring that opens it at boot (Q-115), and those the keyring gives a
/// secret ([`Programs`]).
struct Carried {
    programs: Programs,
    vault: String,
    /// A machine of a project's own vault, which the image carries.
    own: Option<crate::vault::MachineVault>,
}

/// The programs an image whose vault opens at boot carries: the keyring;
/// `atomos-dyndns`, whose secret the keyring gives it, where the
/// configuration keeps its domain (Q-135); and `atomos-node`, whose
/// certificate the keyring gives it, where the machine ships its journal
/// (roadmap M7.5).
struct Programs {
    keyring: Vec<u8>,
    dyndns: Option<Vec<u8>>,
    node: Option<Vec<u8>>,
}

impl Carried {
    /// What an image whose vault opens at boot by `way` carries: the
    /// machine's own vault, for a machine of a project, or the one beside
    /// the configuration.
    fn of(
        way: atomos_config::schema::vault::Unlock,
        own: Option<crate::vault::MachineVault>,
        place: &Place,
        programs: Programs,
    ) -> Result<Self> {
        Ok(Self {
            programs,
            vault: match &own {
                Some(own) => own.written.clone(),
                None => crate::vault::carried(place.home(), way.word())?,
            },
            own,
        })
    }

    /// The programs an image whose vault opens at boot carries -- the
    /// keyring, the program that keeps the domain pointing at the machine
    /// where it has one, and the one that ships its journal where it ships
    /// it -- read before anybody is asked for a passphrase: one that is not
    /// there is said first, asking nothing.
    fn programs(
        config: &atomos_config::schema::Config,
        asked: &Where<'_>,
    ) -> Result<Option<Programs>> {
        if !config
            .vault
            .as_ref()
            .is_some_and(|vault| vault.value.unlock.value.opens_at_boot())
        {
            return Ok(None);
        }
        Ok(Some(Programs {
            keyring: crate::shipped_program(asked.keyring, crate::KEYRING)?,
            dyndns: config
                .dyndns
                .as_ref()
                .map(|_| crate::shipped_program(asked.dyndns, crate::DYNDNS))
                .transpose()?,
            node: config
                .ships_its_journal()
                .then(|| crate::shipped_program(asked.node, crate::NODE))
                .transpose()?,
        }))
    }

    /// As the engine takes it.
    fn delivered(&self) -> atomos_engine::deliver::Vaulted<'_> {
        atomos_engine::deliver::Vaulted {
            keyring: &self.programs.keyring,
            dyndns: self.programs.dyndns.as_deref(),
            node: self.programs.node.as_deref(),
            vault: &self.vault,
        }
    }
}

/// [`bound`], as a step of `route`, where the build was handed a settings
/// file or the configuration has a network to bind: nothing otherwise.
fn bound_where_asked(
    route: &Route,
    display: &str,
    read: &mut Read,
    settings: Option<&PathBuf>,
) -> Result<()> {
    if settings.is_none() && read.config.networks.is_empty() {
        return Ok(());
    }
    let step = match settings {
        Some(settings) => format!("Bind machine settings from {}", settings.display()),
        None => "Bind networks to their sockets".to_owned(),
    };
    route.step(step, || bound(display, read, settings))
}

/// The configuration bound to the machine it is built for (Q-052, Q-119):
/// by the sockets it names itself, by a settings file, or both -- and, for a
/// stateless image, every network or none of the build.
fn bound(display: &str, read: &mut Read, file: Option<&PathBuf>) -> Result<()> {
    let naming = Some(crate::machine::naming(&read.config));
    let file = file
        .map(|path| reading::settings_read(path, naming).map(|settings| (path, settings)))
        .transpose()?;
    if let Some((path, settings)) = &file {
        crate::machine::file_fits(path, &read.config, settings)?;
    }
    let settings = crate::machine::settings_for(
        display,
        &read.config,
        file.as_ref().map(|(_, settings)| settings),
    )
    .map_err(|error| read.lines.of(error))?;
    crate::machine::every_network_is_bound(display, &read.config, settings.as_ref())
        .map_err(|error| read.lines.of(error))?;
    let Some(settings) = settings else {
        return Ok(());
    };
    // With a file, or on a machine nothing installs, every network is bound
    // now; otherwise those the configuration leaves are the installer's.
    let every = file.is_some() || !read.config.is_persistent();
    crate::machine::bind(&mut read.config, &settings, every).with_context(|| match &file {
        Some((path, _)) => format!("{display} for the machine in {}", path.display()),
        None => format!("{display} on the sockets it names"),
    })
}

/// How the machine's vault opens, where it opens at boot -- and, for a
/// machine of a project, the vault of its own it carries, made from the
/// project's, whose passphrase is asked before anything takes minutes.
fn own_vault(
    place: &Place,
    config: &atomos_config::schema::Config,
    kept_in: &Path,
    (route, asking): (&Route, &crate::vault::Asking),
) -> Result<(
    Option<atomos_config::schema::vault::Unlock>,
    Option<crate::vault::MachineVault>,
)> {
    let opens = config
        .vault
        .as_ref()
        .map(|vault| vault.value.unlock.value)
        .filter(|way| way.opens_at_boot());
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

/// The key a virtual machine's disk derives the GUIDs of its pools' members
/// with (Q-370), for a disk that marks any: the machine's own vault's, where
/// the build holds it open -- a machine of a project's whose vault opens at
/// boot -- or else the one kept in the machine's directory of its project's
/// keys, `atomos.project.keys/<machine>/`, made the first time: never beside
/// a configuration, in a working tree one `git add` from a commit, and never
/// where `--keys` points, which may be anywhere. A file of its own, which is
/// no project's machine, has no such directory and is refused.
fn members_key(
    config: &atomos_config::schema::Config,
    own: Option<&crate::vault::MachineVault>,
    place: &Place,
    route: &Route,
) -> Result<Option<atomos_engine::outputs::MembersKey>> {
    use secrecy::ExposeSecret as _;
    // A virtual machine is built as its disk, always.
    let marks =
        config.target.value == atomos_config::schema::Target::Vm && !config.pools.is_empty();
    if !marks {
        return Ok(None);
    }
    if let Some(own) = own {
        return Ok(Some(atomos_engine::outputs::MembersKey::new(
            zeroize::Zeroizing::new(*own.members.expose_secret()),
        )));
    }
    let Place::Machine { .. } = place else {
        anyhow::bail!(
            "{} marks the members of its pools on its disk, whose GUIDs are derived from a key \
             kept in its project's keys, and it is no project's machine",
            place.file().display()
        );
    };
    let kept_in = place.keys();
    let key = route.step(
        format!(
            "Load the key of the pools' members from {}",
            kept_in.display()
        ),
        || {
            material::members_key(&kept_in)
                .with_context(|| format!("keeping the material in {}", kept_in.display()))
        },
    )?;
    Ok(Some(atomos_engine::outputs::MembersKey::new(key)))
}

/// What a build for a test needs, here rather than after minutes of
/// building: the daemon the test lays over the image, which it reads again
/// then. The db key every build needs, and reads before it builds.
fn testable(wanted: Wanted<'_>) -> Result<()> {
    if let Wanted::ATest(named) = wanted {
        crate::shipped_program(named, crate::TESTD)?;
    }
    Ok(())
}

/// The two keys a build signs with, from `kept_in`: the db key -- every
/// build signs with it, and none is built without it (Q-405, decision 0063)
/// -- and the machine's own PCR policy key (decision 0065), made only where
/// `new` asks and there is none.
fn signing(kept_in: &Path, display: &str, new: bool, route: &Route) -> Result<Signing> {
    let (key, certificate) = material::secure_boot(kept_in).with_context(|| display.to_owned())?;
    let db = atomos_engine::secure_boot::Signer::new(&key, &certificate)
        .with_context(|| format!("the Secure Boot db key in {}", kept_in.display()))?;
    if new {
        route.step(
            format!("Make a PCR policy key in {}", kept_in.display()),
            || material::new_pcr_policy_key(kept_in),
        )?;
    }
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
) -> Result<(atomos_engine::material::Material, Vec<peers::Handed>)> {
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
    asked: &Where<'_>,
    inputs: Inputs<'_>,
    wanted: Wanted<'_>,
    (route, asking): (&Route, &crate::vault::Asking),
) -> Result<Ready> {
    let Inputs { fresh, record, .. } = inputs;
    let (recorded, taking) = taken_before(place, inputs)?;
    let reading = Reading::on(route);
    let (display, mut read) = reading::checked(place, route, &reading)?;
    // The programs an image whose vault opens at boot carries, read before
    // anybody is asked for a passphrase.
    let programs = Carried::programs(&read.config, asked)?;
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
    reading::trusting(&mut read.config, &given)?;
    reading::linking(&display, &mut read.config, &given)?;
    reading::backing_up(&display, &mut read.config, &given)?;
    // What the operator already has, before anything is built: a second image
    // of one machine is an update, and an update that rotates the identity
    // every client trusts is an update that breaks them all (§13). Made
    // before the configuration is bound, as a generated peer's public half
    // is in the profiles that binding writes (Q-158).
    let kept_in = asked.keys.cloned().unwrap_or_else(|| place.keys());
    // The restore orders `atomos restore` wrote beside the machine's keys,
    // which the image carries (Q-300).
    reading::restoring(&display, &mut read.config, &kept_in)?;
    let wants = atomos_engine::material::Material::wanted(&read.config);
    let (made, handed) = key_material(route, &kept_in, &wants, &mut read.config)?;
    bound_where_asked(route, &display, &mut read, asked.settings)?;
    let config = &read.config;
    let (opens, own) = own_vault(place, config, &kept_in, (route, asking))?;
    // The administrator's key a machine that takes updates has its version
    // proven with, opened before anything takes minutes (decision 0078).
    let today = atomos_vault::administrator::Day::of(std::time::SystemTime::now());
    let proving = crate::proof::of(config, (place.home(), asking), today)?;
    let members = members_key(config, own.as_ref(), place, route)?;
    let (booted, pools, vaulted, named, servers) =
        route.step("Check output paths and boot programs", || {
            let booted = Booted {
                init: crate::init_binary(asked.init)?,
                update: update_program(config, asked.update)?,
                threats: threats_program(config, asked.threats)?,
                ingress: ingress_program(config, asked.ingress)?,
                manual: manual_tree(config, asked.manual)?,
                alarms: alarms_programs(config, (asked.wake, asked.alarms))?,
            };
            let pools = pools_program(config, asked.pools)?;
            testable(wanted)?;
            let vaulted = opens
                .zip(programs)
                .map(|(way, programs)| Carried::of(way, own, place, programs))
                .transpose()?;
            let named = placing::Named::new(asked.output.map(PathBuf::as_path), config);
            named.can_go(config)?;
            // The server's public half each generated peer's file names, from
            // the keys or from beside the configuration, before minutes of
            // building (Q-158).
            let servers = material::servers_of_peers(&kept_in, place.home(), &handed)?;
            Ok::<_, anyhow::Error>((booted, pools, vaulted, named, servers))
        })?;
    let registry = atomos_modules::registry().context("building the module registry")?;

    // A build that is told to be fresh still keeps what it produces: the point
    // of it is to distrust what is stored, not to stop storing.
    let root = crate::cache_root(asked.cache)?;
    let caps = crate::cache::Caps {
        machine: crate::cache::operator_cap(asked.cache_size)?,
        project: reading::project_of(place),
        project_size: reading::cache_size(place)?,
    };
    let (cache, sandbox) = route.step(format!("Open build cache in {}", root.display()), || {
        let cache = Caching::opened(&root, fresh, &named.record(), caps)?;
        Ok::<_, anyhow::Error>((cache, sandbox_for(&root, fresh)?))
    })?;

    let keys = signing(&kept_in, &display, asked.new_policy_key, route)?;
    let sources = crate::sources_beside(place.file());
    let prepared = route.step("Derive build plan", || {
        atomos_engine::build::prepare(config, &registry, &sources, made)
            .with_context(|| format!("{display}: working out what to build"))
            .map_err(|error| read.lines.of(error))
    })?;
    // The invocation's one fetch scheduler, which every build of it shares.
    let prepared = as_recorded(prepared, recorded.zip(record), (&display, &read), route)?
        .fetching(crate::fetching::shared()?);
    Ok(Ready {
        display,
        read,
        booted,
        pools: Pooled {
            program: pools,
            members,
        },
        vaulted,
        derived,
        named,
        registry,
        cache,
        sandbox,
        kept_in,
        keys,
        proving,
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
    recorded: Option<(atomos_engine::recorded::Recorded, &PathBuf)>,
    (display, read): (&str, &Read),
    route: &Route,
) -> Result<atomos_engine::build::Prepared> {
    let Some((recorded, path)) = recorded else {
        return Ok(prepared);
    };
    route.step(
        format!("Hold the plan to the record {}", path.display()),
        || {
            prepared
                .from_record(recorded, &read.config.name.value, &read.variables.how)
                .with_context(|| format!("{display}: building from {}", path.display()))
        },
    )
}

/// What a build takes besides its configuration, read before anything else
/// is: a record that is none, or another atomos's, and the project's lock
/// list that does not read -- or none, for a build held to one -- are said
/// before the configuration is even read.
fn taken_before(
    place: &Place,
    Inputs { record, lock, .. }: Inputs<'_>,
) -> Result<(
    Option<atomos_engine::recorded::Recorded>,
    Option<crate::lock::Taking>,
)> {
    let recorded = record.map(|path| recorded_from(path)).transpose()?;
    Ok((recorded, crate::lock::taken(place, lock, record.is_some())?))
}

/// The record of an earlier build, read, for a build that takes its inputs
/// (Q-328).
fn recorded_from(path: &Path) -> Result<atomos_engine::recorded::Recorded> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading the record {}", path.display()))?;
    atomos_engine::recorded::Recorded::read(&text, atomos_version::COMMIT)
        .with_context(|| format!("building from the record {}", path.display()))
}

/// What a build placed, for what comes after it.
pub(crate) struct Made {
    /// The file of the first format the configuration names that a build
    /// writes: what a test starts.
    pub(crate) first: Option<PathBuf>,
    /// The formats it placed a file of, as a configuration names them.
    pub(crate) written: Vec<&'static str>,
    /// Every warning the build raised, for the command to say at the end of
    /// what it says -- after a test, where one follows.
    pub(crate) warnings: Vec<Said>,
    /// The machine's own vault the image carries, for a machine of a project
    /// whose vault opens at boot: where it is kept, and its passphrase, which
    /// a test opens a copy of it by rather than asking again.
    pub(crate) vault: Option<(PathBuf, secrecy::SecretBox<str>)>,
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
) -> Result<Vec<PathBuf>> {
    material::keep(kept_in, material)
        .and_then(|mut written| {
            written.extend(peers::write(kept_in, (config, material), handed, servers)?);
            Ok(written)
        })
        .with_context(|| format!("keeping the material in {}", kept_in.display()))
}

/// The variable a build's version is asked for by, where not its minute:
/// for two builds that must be two versions however fast they are -- an
/// update and the version it updates, in a test of the update.
const VERSION_ASKED: &str = "ATOMOS_BUILD_VERSION";

/// The version `variable` asks a build for, as [`VERSION_ASKED`] holds it:
/// a moment to the minute, written as a version is, `20261214T0517Z`; none
/// where it is not set.
///
/// # Errors
///
/// Where it is set to anything else, which no build is made with.
fn version_asked(variable: Option<std::ffi::OsString>) -> Result<Option<String>> {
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
    /// Collecting the cache.
    collecting: usize,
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
        let keeping = (!wants.is_empty())
            .then(|| route.add(format!("Store key material in {}", kept_in.display())));
        let steps = Self {
            first,
            keeping,
            locking: crate::lock::planned(route, taking),
            recording: route.add("Write build record and SBOM"),
            placing: route.add("Move outputs into place"),
            collecting: route.add("Collect the cache"),
        };
        route.plan();
        steps
    }
}

/// Build the image a configuration describes.
pub(crate) fn build(
    place: &Place,
    asked: &Where<'_>,
    inputs: Inputs<'_>,
    wanted: Wanted<'_>,
    (output, asking): (&Output, &crate::vault::Asking),
    afterwards: Afterwards,
) -> Result<Made> {
    let route = output.route(format!("Build {}", place.file().display()));
    let Ready {
        display,
        read,
        booted,
        pools,
        vaulted,
        derived,
        named,
        registry,
        cache,
        sandbox,
        kept_in,
        keys,
        proving,
        wants,
        handed,
        servers,
        sources,
        prepared,
        taking,
    } = ready(place, asked, inputs, wanted, (&route, asking))?;
    let config = &read.config;

    let steps = Steps::planned(
        &route,
        &prepared.stages(config),
        (&wants, &kept_in),
        taking.as_ref(),
    );

    let version = version_asked(std::env::var_os(VERSION_ASKED))?;
    let leg = Leg::from(&route, steps.first);
    let mut placing = placing::Placing::default();
    let built = atomos_engine::build::build(
        (config, &registry, &sources),
        &sandbox,
        cache.store(),
        prepared.locked(crate::lock::locking(taking.as_ref(), &config.name.value)),
        atomos_engine::build::Delivery {
            init: &booted.init,
            pools: pools.program.as_deref(),
            update: booted.update.as_deref(),
            threats: booted.threats.as_deref(),
            prover: crate::proof::handed(proving.as_ref()),
            ingress: booted.ingress.as_deref(),
            manual: booted.manual.as_ref(),
            alarms: booted.alarms(),
            vault: vaulted.as_ref().map(Carried::delivered),
            members: pools.members.as_ref(),
            variables: &read.variables.how,
            commit: atomos_version::COMMIT,
            version: version.as_deref(),
            progress: &leg,
            signer: &keys.db,
            policy: &keys.policy,
            ends: Some(&leg.ending(output, &display)),
        },
        &mut placing::Opening {
            named: &named,
            placing: &mut placing,
        },
    )
    // The file, so that where a step says it was declared -- a line and a
    // column -- is somewhere a person can go (§6).
    .with_context(|| format!("{display}: building the image"))
    .map_err(|error| {
        leg.failed();
        read.lines.of(error)
    })?;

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
        (&named, &built.manifest, &built.system),
    )?;
    let (collected, cached) = route.run(steps.collecting, || anyhow::Ok(cache.collected()))?;
    if afterwards == Afterwards::Told {
        told(
            output,
            &Done {
                path: place.home(),
                display: &display,
                named: &named,
                read: &read,
                built: &built,
                kept_in: &kept_in,
                derived: &derived,
                written: &written,
                why: ran_because(earlier.as_ref(), &built),
                lock,
                collected: collected.as_ref(),
            },
            &route,
        );
    }
    Ok(Made::of(config, &named, (built, cached)).carrying(vaulted, output))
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

    /// What a build placed, named as `named` names the files of `config`,
    /// and what it used of its cache.
    fn of(
        config: &atomos_config::schema::Config,
        named: &placing::Named,
        (built, cached): (atomos_engine::build::Built, BTreeSet<Reference>),
    ) -> Self {
        let written: Vec<Artefact> = config.artefacts();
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
            })
            .chain(built.warnings)
            .collect();
        Self {
            first: written.first().map(|artefact| named.file(*artefact)),
            written: written.iter().map(|artefact| artefact.word()).collect(),
            warnings,
            vault: None,
            class: config.device_of().map(str::to_owned),
            lock: built.lock,
            record: named.record(),
            cached,
        }
    }
}

/// What a build made, for what it says about it.
struct Done<'a> {
    path: &'a Path,
    display: &'a str,
    named: &'a placing::Named,
    read: &'a Read,
    built: &'a atomos_engine::build::Built,
    kept_in: &'a Path,
    /// What the project derives that the build made.
    derived: &'a [crate::derived::Made],
    written: &'a [PathBuf],
    /// Why the steps that ran did, when any did.
    why: Option<Summary>,
    /// What the build changed in the project's lock list, when it did.
    lock: Option<Summary>,
    /// What collecting the cache took, where it was collected.
    collected: Option<&'a Collected>,
}

/// The files [`beside_the_images`] names, written whole before the images
/// take their places and put in place with them, so that nothing said
/// afterwards -- into a closed pipe, onto a full disk -- can leave a new image
/// beside the last one's record (§13, Q-084). Answers the record it
/// replaces, read before it is: the build before, which says why a step ran
/// (Q-312). What the build used of `cache` is its root, registered by the
/// record's bytes before the record is put in place: a build killed between
/// the two leaves the record before it, and its root, as they were.
fn placed_with_record(
    route: &Route,
    (recording, placing_step): (usize, usize),
    (mut placing, cache): (placing::Placing, &Caching),
    (named, manifest, system): (
        &placing::Named,
        &atomos_engine::manifest::Manifest,
        &atomos_engine::build::System,
    ),
) -> Result<Option<atomos_engine::recorded::Recorded>> {
    let earlier = std::fs::read_to_string(named.record())
        .ok()
        .and_then(|text| atomos_engine::recorded::Recorded::earlier(&text));
    let beside = beside_the_images(named, manifest, system);
    // No manifest of an earlier build's left beside a UKI no manifest
    // proves: an installation, or a test's disk, would lay it beside the
    // version it does not prove.
    if system.proof.is_none() {
        placing.absent(named.proof());
    }
    route.run(recording, || {
        cache.registered(&named.record(), manifest.json().as_bytes())?;
        beside
            .iter()
            .try_for_each(|(path, bytes)| placing.write(path, bytes))
    })?;
    route.run(placing_step, || placing.place())?;
    Ok(earlier)
}

/// What a build writes beside its images, each by its name: the system image
/// and its verity partition, the files an update and an installer write into
/// a slot, and the boot loader that starts it (decision 0061); for a machine
/// that takes updates, the manifest that proves its version, which an
/// installation and a test's disk lay beside the UKI (decision 0078) -- and
/// for one that takes none, no manifest at all, an earlier build's taken
/// away; the record; and the bill of materials made from it.
fn beside_the_images<'a>(
    named: &placing::Named,
    manifest: &atomos_engine::manifest::Manifest,
    system: &'a atomos_engine::build::System,
) -> Vec<(PathBuf, std::borrow::Cow<'a, [u8]>)> {
    use std::borrow::Cow;
    let mut beside = vec![
        (named.system(), Cow::Borrowed(system.image.as_slice())),
        (
            named.verity(),
            Cow::Borrowed(system.verity.partition.as_slice()),
        ),
        (named.loader(), Cow::Borrowed(system.loader.as_slice())),
    ];
    beside.extend(
        system
            .proof
            .as_deref()
            .map(|proof| (named.proof(), Cow::Borrowed(proof.as_bytes()))),
    );
    beside.extend([
        (named.record(), Cow::Owned(manifest.json().into_bytes())),
        (
            named.sbom(),
            Cow::Owned(atomos_engine::sbom::cyclonedx(manifest).into_bytes()),
        ),
    ]);
    beside
}

/// The engine's stages, each a step on the route; the first of them.
fn staged(route: &Route, stages: &atomos_engine::progress::Stages) -> usize {
    let placed: Vec<usize> = stages
        .names()
        .iter()
        .map(|name| route.add(name.as_str()))
        .collect();
    placed.first().copied().unwrap_or_default()
}

/// Say what a build made: the summary, why its steps ran and the material it
/// kept. Its warnings are the command's to say, at the end of everything.
fn told(output: &Output, done: &Done<'_>, route: &Route) {
    let Done {
        path,
        display,
        named,
        read,
        built,
        kept_in,
        derived,
        written,
        why,
        lock,
        collected,
    } = done;
    let mut said = summary(display, named, read, (built, *collected), kept_in, route);
    crate::derived::told(derived, &mut said);
    output.summary(&said);
    // Why its steps ran, and what it changed in the lock list.
    for further in [why, lock].into_iter().flatten() {
        output.summary(further);
    }
    if !built.material.is_empty() {
        output.summary(&kept(kept_in, &built.material, written));
    }
    read.noted(path, output);
}

/// The engine's stages, as steps on the route from `first` on.
struct Leg<'a> {
    route: &'a Route,
    first: usize,
    /// Stages that began and have not ended: the one a build fails in is one
    /// of them.
    running: Mutex<Vec<usize>>,
}

impl<'a> Leg<'a> {
    /// The stages on `route`, the first of them its step `first`: none
    /// running yet.
    fn from(route: &'a Route, first: usize) -> Self {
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
        self.route.end(
            self.first + stage,
            match how {
                Ended::Ran => atomos_output::Ended::Done,
                Ended::FromTheCache => atomos_output::Ended::Cached,
            },
        );
    }
}

/// A sandbox of its own per build, in a directory beside the cache that every
/// build's sandbox shares (Q-077): what it materialises is a whole root
/// filesystem, and that belongs where the operating system may clear it rather
/// than in whatever directory somebody ran the build from.
///
/// With Debian's packages kept between builds and shared by all of them (§13) —
/// but not for a build told to be fresh: that is a build that distrusts what is
/// stored, and it fetches every package again too.
fn sandbox_for(root: &Path, fresh: bool) -> Result<atomos_engine::sandbox::Sandbox> {
    let sandbox = atomos_engine::sandbox::Sandbox::new(root.join("sandbox"))
        .context("preparing the build sandbox")?;
    Ok(if fresh {
        sandbox
    } else {
        sandbox.with_packages(root.join("packages"))
    })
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
        &built.report.missed,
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
    read: &Read,
    (built, collected): (&atomos_engine::build::Built, Option<&Collected>),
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
    summary.row(["Cache", &crate::cache::said(collected)]);
    summary.row(["Packages", &packages_said(built)]);
    summary.row(["Fetched", &crate::fetching::summary(built.fetched)]);
    summary.row([
        "Root filesystem",
        &format!("{} paths, {}", built.entries, sized(built.root)),
    ]);
    summary.row(["Boot image", &sized(built.bytes)]);
    // What the image needs of a machine's hardware, at its minimum and where
    // it recommends more: the profile the record carries and the manifest
    // signs (Q-289, Q-318).
    for row in built.manifest.requirements.rows() {
        summary.row(row);
    }
    summary.row([
        "Secure Boot",
        &format!("signed with the db key in {}", kept_in.display()),
    ]);
    summary.row(["Took", &atomos_output::duration(route.elapsed())]);
    read.told(&mut summary);

    // Each file the build wrote, and what a raw disk of a machine that is not
    // virtual is, where nobody can miss it (Q-085).
    summary.section("Files");
    for row in files_said(&read.config, named, built) {
        summary.row(row);
    }
    summary
}

/// The summary's rows of files: each the build wrote, by its format, its
/// size and its name; the system for a slot and its verity partition; the
/// record and the bill of materials.
fn files_said(
    config: &atomos_config::schema::Config,
    named: &placing::Named,
    built: &atomos_engine::build::Built,
) -> Vec<[String; 3]> {
    let mut rows = Vec::new();
    for artefact in config.artefacts() {
        let Some(written) = built
            .outputs
            .iter()
            .find(|output| output.format == artefact.word())
        else {
            continue;
        };
        rows.push([
            artefact.word().to_owned(),
            sized(written.bytes),
            named.file(artefact).display().to_string(),
        ]);
    }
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

#[cfg(test)]
mod tests {
    use std::time::UNIX_EPOCH;

    use atomos_engine::build::Built;
    use atomos_engine::manifest;
    use atomos_engine::material::Material;
    use atomos_engine::miss::Miss;
    use atomos_engine::recorded::Recorded;
    use atomos_engine::run::Report;
    use atomos_engine::store::Unstored;
    use atomos_engine::upstream::Asked;
    use atomos_output::Summary;

    use super::{
        Made, archive_said, beside_the_images, files_said, packages_said, placing, ran_because,
        sized, testable, version_asked, why_ran,
    };

    /// The office's gateway's requirements as its build's summary shows
    /// them in docs/cli.md, of the boot image that transcript shows: held
    /// here, so that the page moves with the derivation.
    #[test]
    fn the_office_gateway_needs_what_its_summary_shows() {
        let project = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples/office/atomos.project.yaml");
        let (config, _) = crate::reading::assembled(&project, "gw01").expect("assembled");
        let requirements = atomos_config::requirements::derived(
            &config,
            &atomos_config::requirements::Image {
                uki: 48_822_936,
                fixed: atomos_image::disk::BOOT_DISK,
            },
        );
        let rows: Vec<String> = requirements
            .rows()
            .iter()
            .map(|[name, said]| format!("{name}: {said}"))
            .collect();
        assert_eq!(
            rows,
            [
                "Memory: 1280 MiB to boot and run, 140 MiB of it the boot's at its peak",
                "Processors: 1",
                "Capabilities: x86-64-v3, AES-NI, TPM 2.0, UEFI and Secure Boot",
                "Disks: 2 of at least 20.0 GB each",
                "Network ports: 1",
            ]
        );
    }

    #[test]
    fn a_version_asked_for_is_a_minute_written_as_one_or_refused() {
        assert_eq!(version_asked(None).expect("none asked"), None);
        assert_eq!(
            version_asked(Some("20261214T0517Z".into())).expect("asked"),
            Some("20261214T0517Z".to_owned())
        );
        for wrong in ["20261214T0517", "2026-12-14", "20261214T2517Z", ""] {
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

    #[test]
    fn a_build_s_material_is_kept_with_its_peers_files_or_said_where_it_could_not_be() {
        use atomos_engine::material::{Given, Kind, Material, Want};
        let config = atomos_config::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            "target: vm\noutputs: [qcow2]\n",
        )
        .expect("parses");
        let material = Material::produced(
            &[Want {
                name: "ssh-nick".to_owned(),
                comment: "nick@gw".to_owned(),
                kind: Kind::Ssh,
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
        use crate::Wanted;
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

    #[test]
    fn a_virtual_machine_s_members_are_derived_from_its_vault_or_else_its_material() {
        // Q-370: the key the members' GUIDs are derived with -- the machine
        // vault's, where the build holds it open; else the one kept in the
        // project's keys, made once; and none for a disk that marks no
        // member.
        use secrecy::SecretBox;
        let vm = atomos_config::recommended::alone(
            "runner.atomos.yaml",
            "runner",
            "target: vm\noutputs: [qcow2]\npools:\n  - name: data\n    disks: 1\n    \
             mirrored: false\n    capacity: 1GiB\n    datasets: [{ name: work, path: /srv/work }]\n",
        )
        .expect("parses");
        let directory = tempfile::tempdir().expect("a directory");
        let machine = |project: &std::path::Path| crate::reading::Place::Machine {
            project: project.join("atomos.project.yaml"),
            name: "runner".to_owned(),
            file: project.join("runner.atomos.yaml"),
        };
        let place = machine(directory.path());
        let output = atomos_output::Output::new(false);
        let route = output.route("Build runner");
        let guid = |key: Option<atomos_engine::outputs::MembersKey>| {
            key.expect("a key")
                .guid("runner", "data", 1)
                .expect("derived")
        };
        // Without a vault the build opens: made once in the machine's
        // directory of the project's keys, the builder's alone, and the same
        // GUIDs at the next build.
        let kept = guid(super::members_key(&vm, None, &place, &route).expect("made"));
        let file = directory
            .path()
            .join("atomos.project.keys/runner")
            .join(crate::material::MEMBERS_KEY);
        let mode = |path: &std::path::Path| {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::metadata(path).expect("there").permissions().mode() & 0o777
        };
        assert_eq!(mode(&file), 0o600);
        assert_eq!(mode(file.parent().expect("a directory")), 0o700);
        assert_eq!(
            guid(super::members_key(&vm, None, &place, &route).expect("read")),
            kept
        );
        // Nowhere to keep one: said, naming where; and a file that is no
        // project's machine has nowhere at all.
        let blocked = directory.path().join("a-file");
        std::fs::write(&blocked, b"").expect("written");
        let refused =
            super::members_key(&vm, None, &machine(&blocked), &route).expect_err("no directory");
        assert!(
            refused.to_string().starts_with("keeping the material in "),
            "{}",
            atomos_journal::said(refused.as_ref())
        );
        let alone = crate::reading::Place::File(directory.path().join("runner.atomos.yaml"));
        let refused = super::members_key(&vm, None, &alone, &route).expect_err("no project");
        assert!(
            refused
                .to_string()
                .ends_with("and it is no project's machine"),
            "{}",
            atomos_journal::said(refused.as_ref())
        );
        let own = crate::vault::MachineVault {
            path: directory.path().join("vault"),
            written: String::new(),
            passphrase: SecretBox::new(Box::from("a passphrase")),
            holds: Vec::new(),
            made: false,
            members: SecretBox::new(Box::new([9; 32])),
        };
        let vaulted = guid(super::members_key(&vm, Some(&own), &alone, &route).expect("given"));
        assert_ne!(vaulted, kept);
        assert_eq!(
            Some(vaulted),
            atomos_engine::outputs::MembersKey::new(zeroize::Zeroizing::new([9; 32]))
                .guid("runner", "data", 1)
                .ok()
        );
        for none in [
            "target: vm\noutputs: [qcow2]\n",
            "target: installation\npools:\n  - name: data\n    \
             disks: 1\n    mirrored: false\n    datasets: [{ name: work, path: /srv/work }]\n",
        ] {
            let config = atomos_config::recommended::alone("runner.atomos.yaml", "runner", none)
                .expect("parses");
            assert!(
                super::members_key(&config, None, &place, &route)
                    .expect("none")
                    .is_none(),
                "{none}"
            );
        }
    }

    #[test]
    fn a_machine_with_a_pool_is_built_with_atomos_pools_and_one_without_is_not() {
        let pooled = atomos_config::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            "pools:\n  - name: data\n    disks: 1\n    \
             mirrored: false\n    datasets:\n      - name: srv\n        path: /srv\n",
        )
        .expect("parses");
        let program = std::path::PathBuf::from("/bin/true");
        assert_eq!(
            super::pools_program(&pooled, Some(&program)).expect("read"),
            Some(std::fs::read(&program).expect("a program"))
        );
        // Not there: said, naming it.
        let missing = std::path::PathBuf::from("/nonexistent/atomos-pools");
        let error = super::pools_program(&pooled, Some(&missing)).expect_err("missing");
        assert!(
            atomos_journal::said(error.as_ref()).contains("/nonexistent/atomos-pools"),
            "{}",
            atomos_journal::said(error.as_ref())
        );
        let bare = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("parses");
        assert_eq!(
            super::pools_program(&bare, Some(&missing)).expect("none"),
            None
        );
    }

    #[test]
    fn a_program_not_found_names_the_option_that_says_where_it_is() {
        // Beside this program, the test binary, where no release is.
        for (program, option) in [
            (crate::POOLS, "--pools"),
            (crate::THREATS, "--threats"),
            (crate::INGRESS, "--ingress"),
            (crate::NODE, "--node"),
            (crate::WAKE, "--wake"),
            (crate::ALARMS, "--alarms"),
        ] {
            let error = crate::shipped_program(None, program).expect_err("not beside a test");
            let said = atomos_journal::said(error.as_ref());
            assert!(
                said.contains(&format!("cannot read {program} at "))
                    && said.contains(&format!("or {option} says where it is")),
                "{said}"
            );
        }
        // A program no command takes an option for: no option named.
        let error =
            crate::shipped_program(None, "atomos-elsewhere").expect_err("not beside a test");
        let said = atomos_journal::said(error.as_ref());
        assert!(
            said.contains("--release`") && !said.contains("says where it is"),
            "{said}"
        );
    }

    #[test]
    fn a_machine_that_takes_updates_is_built_with_atomos_update_and_one_without_is_not() {
        let bare = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("parses");
        let mut published =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("parses");
        published.published = Some(atomos_config::schema::update::Published {
            project: "office".to_owned(),
            at: atomos_config::error::Location { line: 1, column: 1 },
            administrators: Vec::new(),
            recovery: None,
            brake: atomos_brake::limits::Limits::default(),
        });
        let program = std::path::PathBuf::from("/bin/true");
        assert_eq!(
            super::update_program(&published, Some(&program)).expect("read"),
            Some(std::fs::read(&program).expect("a program"))
        );
        // Not there: said, naming it.
        let missing = std::path::PathBuf::from("/nonexistent/atomos-update");
        let said = super::update_program(&published, Some(&missing)).expect_err("missing");
        assert!(
            atomos_journal::said(said.as_ref()).contains("/nonexistent/atomos-update"),
            "{}",
            atomos_journal::said(said.as_ref())
        );
        assert_eq!(
            super::update_program(&bare, Some(&missing)).expect("none"),
            None
        );
    }

    #[test]
    fn a_machine_that_fetches_feeds_is_built_with_atomos_feeds_and_one_that_fetches_none_is_not() {
        let bare = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
        let asking = atomos_config::recommended::machine(
            "name: desk\nnetworks:\n  - name: home\n    range: 192.168.1.0/24\n    internet: \
             outbound\nmachines:\n  - name: desk\n    instances: one\n",
            "desk",
            "networks:\n  - network: home\n    address: 192.168.1.20\n    gateway: \
             192.168.1.1\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n",
        )
        .expect("the machine assembles");
        let program = std::path::PathBuf::from("/bin/true");
        assert_eq!(
            super::threats_program(&asking, Some(&program)).expect("read"),
            Some(std::fs::read(&program).expect("a program"))
        );
        // Not there: said, naming it.
        let missing = std::path::PathBuf::from("/nonexistent/atomos-feeds");
        let said = super::threats_program(&asking, Some(&missing)).expect_err("missing");
        assert!(
            atomos_journal::said(said.as_ref()).contains("/nonexistent/atomos-feeds"),
            "{}",
            atomos_journal::said(said.as_ref())
        );
        assert_eq!(
            super::threats_program(&bare, Some(&missing)).expect("none"),
            None
        );
        // A gateway whose project takes no feed of names still fetches
        // what its firewall drops by (decision 0092), and so is built with
        // it.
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
            super::threats_program(&forwarding, Some(&program)).expect("read"),
            Some(std::fs::read(&program).expect("a program"))
        );
    }

    #[test]
    fn a_machine_on_a_network_is_built_with_atomos_ingress_and_one_on_none_is_not() {
        let bare = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
        let attaching = atomos_config::recommended::machine(
            "name: desk\nnetworks:\n  - name: uplink\n    internet: exposed\nmachines:\n  \
             - name: desk\n    instances: one\n",
            "desk",
            "networks:\n  - network: uplink\n",
        )
        .expect("the machine assembles");
        let program = std::path::PathBuf::from("/bin/true");
        assert_eq!(
            super::ingress_program(&attaching, Some(&program)).expect("read"),
            Some(std::fs::read(&program).expect("a program"))
        );
        // Not there: said, naming it.
        let missing = std::path::PathBuf::from("/nonexistent/atomos-ingress");
        let said = super::ingress_program(&attaching, Some(&missing)).expect_err("missing");
        assert!(
            atomos_journal::said(said.as_ref()).contains("/nonexistent/atomos-ingress"),
            "{}",
            atomos_journal::said(said.as_ref())
        );
        assert_eq!(
            super::ingress_program(&bare, Some(&missing)).expect("none"),
            None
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
        let said = atomos_journal::said(said.as_ref());
        assert!(
            said.contains("cannot read the atomos Manual at /nonexistent/manual")
                && said.contains("--manual says where it is"),
            "{said}"
        );
        // Beside this program, the test binary, where no release is.
        let said = crate::shipped_manual(None).expect_err("not beside a test");
        assert!(
            atomos_journal::said(said.as_ref()).contains("cannot read the atomos Manual at "),
            "{}",
            atomos_journal::said(said.as_ref())
        );
        // A machine without a desktop session reads nothing.
        assert!(
            super::manual_tree(&bare, Some(&missing))
                .expect("none")
                .is_none()
        );
    }

    #[test]
    fn a_machine_that_ships_its_journal_carries_atomos_node_with_its_vault_and_one_that_does_not_carries_none()
     {
        let program = std::path::PathBuf::from("/bin/true");
        let asked = crate::Where {
            keyring: Some(&program),
            node: Some(&program),
            ..crate::Where::default()
        };
        let received = "domain: office.example.com\ntelemetry:\n  to: \
                        https://telemetry.office.example.com:4318\n";
        let vaulted = "target: vm\noutputs: [qcow2]\nvault:\n  unlock: passphrase\n";
        let shipping = atomos_config::recommended::on(received, vaulted).expect("it reads");
        let carried = super::Carried::programs(&shipping, &asked)
            .expect("read")
            .expect("a vault opened at boot");
        let read = std::fs::read(&program).expect("a program");
        assert_eq!(carried.node.as_ref(), Some(&read));
        assert_eq!(carried.dyndns, None);
        // Not there: said, naming it.
        let missing = std::path::PathBuf::from("/nonexistent/atomos-node");
        let lacking = crate::Where {
            node: Some(&missing),
            ..asked
        };
        let Err(said) = super::Carried::programs(&shipping, &lacking) else {
            panic!("a program that is not there was read");
        };
        assert!(
            atomos_journal::said(said.as_ref()).contains("/nonexistent/atomos-node"),
            "{}",
            atomos_journal::said(said.as_ref())
        );
        // A machine of a project that names no receiver, whose vault opens
        // for its PPPoE password, ships nothing, and carries nothing of it.
        let unreceived = atomos_config::recommended::on(
            "domain: office.example.com\nnetworks:\n  - name: wan\n    internet: exposed\n",
            "networks:\n  - network: wan\n    pppoe:\n      username: atomos\n      password: \
             vault:isp\nvault:\n  unlock: passphrase\n",
        )
        .expect("it reads");
        let carried = super::Carried::programs(&unreceived, &lacking)
            .expect("nothing of it read")
            .expect("a vault opened at boot");
        assert_eq!(carried.node, None);
    }

    #[test]
    fn a_desktop_session_is_built_with_the_wake_broker_and_the_alarms_and_one_without_is_not() {
        let bare = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
        let desktop = atomos_config::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            "users:\n  - name: ada\n    service: false\n    shell: /bin/bash\ndesktop:\n  \
             users: [ada]\n",
        )
        .expect("it reads");
        let wake = std::path::PathBuf::from("/bin/true");
        let alarms = std::path::PathBuf::from("/bin/false");
        let read = super::alarms_programs(&desktop, (Some(&wake), Some(&alarms)))
            .expect("read")
            .expect("a desktop session's");
        assert_eq!(
            read,
            (
                std::fs::read(&wake).expect("a program"),
                std::fs::read(&alarms).expect("a program")
            )
        );
        // Handed to the build each as itself, the broker apart from the
        // service.
        let booted = super::Booted {
            init: Vec::new(),
            update: None,
            threats: None,
            ingress: None,
            manual: None,
            alarms: Some(read),
        };
        let handed = booted.alarms().expect("the alarms");
        assert_eq!(
            (handed.wake, handed.service),
            (
                std::fs::read(&wake).expect("a program").as_slice(),
                std::fs::read(&alarms).expect("a program").as_slice()
            )
        );
        // Either not there: said, naming it.
        let missing = std::path::PathBuf::from("/nonexistent/atomos-wake");
        let said = super::alarms_programs(&desktop, (Some(&missing), Some(&alarms)))
            .expect_err("the broker missing");
        assert!(
            atomos_journal::said(said.as_ref()).contains("/nonexistent/atomos-wake"),
            "{}",
            atomos_journal::said(said.as_ref())
        );
        let gone = std::path::PathBuf::from("/nonexistent/atomos-clocks-alarms");
        let said = super::alarms_programs(&desktop, (Some(&wake), Some(&gone)))
            .expect_err("the service missing");
        assert!(
            atomos_journal::said(said.as_ref()).contains("/nonexistent/atomos-clocks-alarms"),
            "{}",
            atomos_journal::said(said.as_ref())
        );
        // A machine without a desktop session reads neither.
        assert_eq!(
            super::alarms_programs(&bare, (Some(&missing), Some(&gone))).expect("none"),
            None
        );
        assert!(
            super::Booted {
                alarms: None,
                ..booted
            }
            .alarms()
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
        let step = |summary: &str, key: &str, from_cache: bool| manifest::Step {
            module: "files",
            summary: summary.to_owned(),
            key: key.to_owned(),
            from_cache,
        };
        Built {
            report: Report {
                ran: vec!["Write files".to_owned()],
                reused: vec!["Add users".to_owned()],
                from_cache: vec![true, false],
                unstored: vec![Unstored {
                    summary: "Write files".to_owned(),
                    why: "the disk is full".to_owned(),
                }],
                missed: vec![Miss::Absent],
                ..Report::default()
            },
            upstream: Asked::Nothing,
            warnings: Vec::new(),
            release: "trixie".to_owned(),
            entries: 2,
            root: 2,
            system: atomos_engine::build::System {
                image: vec![0; atomos_image::verity::BLOCK],
                verity: atomos_image::verity::write(
                    &[0; atomos_image::verity::BLOCK],
                    [0; 32],
                    [0; 16],
                )
                .expect("one block"),
                version: "20261211T1200Z".to_owned(),
                loader: b"MZ".to_vec(),
                proof: None,
            },
            bytes: 1,
            material: Material::default(),
            fetched: atomos_oci::fetch::Totals::default(),
            manifest: manifest::Manifest {
                steps: vec![
                    step("Add users", "1", true),
                    step("Write files", "2", false),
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
                        from_cache: false,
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
    fn a_build_s_summary_says_what_it_stood_on_did_collected_and_wrote() {
        let directory = tempfile::Builder::new()
            .prefix("atomos-summary-")
            .tempdir()
            .expect("a directory of the test's own");
        let file = directory.path().join("gw.atomos.yaml");
        std::fs::write(&file, "target: vm\noutputs: [qcow2]\n").expect("a configuration");
        atomos_config::recommended::write(&file).expect("its choices written");
        let route = atomos_output::Output::new(false).route("Build gw");
        let reading = crate::reading::Reading::on(&route);
        let (display, read) =
            crate::reading::checked(&crate::reading::Place::File(file), &route, &reading)
                .expect("it reads");
        let named = placing::Named::new(Some(std::path::Path::new("out/gw.efi")), &read.config);
        let collected = atomos_cache::collection::Collected {
            unreached: atomos_cache::collection::Amount {
                entries: 3,
                bytes: 3 << 20,
            },
            ..atomos_cache::collection::Collected::default()
        };
        let said = format!(
            "{:?}",
            super::summary(
                &display,
                &named,
                &read,
                (&built(), Some(&collected)),
                std::path::Path::new("keys"),
                &route,
            )
        );
        for row in [
            "Build complete",
            "trixie, the one this atomos builds on",
            "1 run, 1 from the cache",
            "3.0 MiB freed: 3 entries nothing uses; 0 B kept",
            "signed with the db key in keys",
            "Files",
        ] {
            assert!(said.contains(row), "{row:?} in {said}");
        }
    }

    #[test]
    fn what_a_build_made_names_its_files_and_what_it_could_not_keep() {
        let config = atomos_config::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            "target: vm\noutputs: [uki, raw]\n",
        )
        .expect("a configuration");
        let named = placing::Named::new(Some(std::path::Path::new("out/gw.efi")), &config);
        let made = Made::of(
            &config,
            &named,
            (built(), std::collections::BTreeSet::new()),
        );
        assert_eq!(
            made.first.as_deref(),
            Some(std::path::Path::new("out/gw.efi"))
        );
        assert_eq!(made.written, ["uki", "raw"]);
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
    fn the_summary_names_every_file_a_build_wrote_by_its_format_and_its_size() {
        let config = atomos_config::recommended::alone(
            "gw.atomos.yaml",
            "gw",
            "target: vm\noutputs: [qcow2, raw]\n",
        )
        .expect("a configuration");
        let named = placing::Named::new(Some(std::path::Path::new("out/gw.qcow2")), &config);
        let mut built = built();
        built.outputs = ["qcow2", "raw"]
            .map(|format| manifest::Output {
                format,
                bytes: 4096,
                sha256: String::new(),
            })
            .to_vec();
        let rows = files_said(&config, &named, &built);
        let said: Vec<(&str, &str)> = rows
            .iter()
            .map(|[what, _, file]| (what.as_str(), file.as_str()))
            .collect();
        assert_eq!(
            said,
            [
                ("qcow2", "out/gw.qcow2"),
                ("raw", "out/gw.img"),
                ("system", "out/gw.root.raw"),
                ("verity", "out/gw.root-verity.raw"),
                ("loader", "out/gw.loader.efi"),
                ("record", "out/gw.manifest.json"),
                ("sbom", "out/gw.cdx.json"),
            ]
        );
        assert_eq!(
            rows[1][1],
            sized(4096),
            "a raw disk is a disk, no more said"
        );
        assert_eq!(rows[2][1], sized(atomos_image::verity::BLOCK as u64));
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
        let caching = crate::cache::Caching::opened(
            &cache,
            false,
            &named.record(),
            crate::cache::Caps::default(),
        )
        .expect("opened");
        let route = atomos_output::Output::new(false).route("Build gw");
        let steps = (
            route.add("Write build record and SBOM"),
            route.add("Move outputs into place"),
        );
        let built = built();
        let earlier = super::placed_with_record(
            &route,
            steps,
            (placing::Placing::default(), &caching),
            (&named, &built.manifest, &built.system),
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
    fn a_manifest_is_placed_where_the_version_is_proven_and_an_earlier_one_taken_away_where_not() {
        let directory = tempfile::Builder::new()
            .prefix("atomos-proven-")
            .tempdir()
            .expect("a directory of the test's own");
        let config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("a configuration");
        let output = directory.path().join("gw.efi");
        let named = placing::Named::new(Some(&output), &config);
        let caching = crate::cache::Caching::opened(
            &directory.path().join("cache"),
            false,
            &named.record(),
            crate::cache::Caps::default(),
        )
        .expect("opened");
        let built = built();
        let placed = |system: &atomos_engine::build::System| {
            let route = atomos_output::Output::new(false).route("Build gw");
            let steps = (
                route.add("Write build record and SBOM"),
                route.add("Move outputs into place"),
            );
            super::placed_with_record(
                &route,
                steps,
                (placing::Placing::default(), &caching),
                (&named, &built.manifest, system),
            )
            .expect("placed");
        };
        // A version a manifest proves: the manifest beside its UKI.
        let mut proven = built.system.clone();
        proven.proof = Some("atomos-update 1\n".to_owned());
        placed(&proven);
        assert_eq!(
            std::fs::read(named.proof()).expect("placed"),
            b"atomos-update 1\n"
        );
        // Built again taking no updates: that manifest taken away, as it
        // proves a version this build is not.
        placed(&built.system);
        assert!(!named.proof().exists());
        assert!(named.record().exists());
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
        assert_eq!(&*beside[3].1, built.manifest.json().as_bytes());
        assert_eq!(beside[4].0, named.sbom());
        assert_eq!(
            beside.len(),
            5,
            "no manifest for a machine that takes no updates"
        );
        // A machine that takes updates: the manifest that proves its
        // version beside the loader, as an installation reads it.
        let mut proven = built.system.clone();
        proven.proof = Some("atomos-update 1\n".to_owned());
        let beside = beside_the_images(&named, &built.manifest, &proven);
        assert_eq!(beside[3].0, std::path::Path::new("out/gw.update-manifest"));
        assert_eq!(&*beside[3].1, b"atomos-update 1\n");
        assert_eq!(beside[4].0, named.record());
        assert_eq!(beside.len(), 6);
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
}
