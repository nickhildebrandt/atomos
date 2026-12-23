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
use atomos_output::{Output, Route, Summary, Timed, size};

use crate::cache::Caching;
use crate::program::{Inputs, Wanted, Where};
use crate::reading::{self, Place, Read, Reading};
use crate::{material, peers, placing};

/// `atomos-pools`, for a machine with a pool, which it creates at its first
/// start with the program that looks at its disks (Q-370): nothing for one
/// without.
fn pools_program(
    config: &atomos_config::schema::Config,
    named: Option<&PathBuf>,
) -> Result<Option<Vec<u8>>, Error> {
    config
        .is_persistent()
        .then(|| crate::program::shipped_program(named, crate::program::POOLS))
        .transpose()
}

/// `atomos-update`, for a machine of a project that admits an administrator,
/// who signs and pushes its versions (decisions 0067 and 0098): nothing for
/// one that takes none.
fn update_program(
    config: &atomos_config::schema::Config,
    named: Option<&PathBuf>,
) -> Result<Option<Vec<u8>>, Error> {
    config
        .published
        .is_some()
        .then(|| crate::program::shipped_program(named, crate::program::UPDATE))
        .transpose()
}

/// `atomos-feeds`, for a machine that fetches feeds: the DNS threat feeds
/// its resolver refuses names by (decision 0089), or the lists its firewall
/// drops and narrows by (decision 0092). Nothing for one that fetches none.
fn threats_program(
    config: &atomos_config::schema::Config,
    named: Option<&PathBuf>,
) -> Result<Option<Vec<u8>>, Error> {
    atomos_config::threats::fetched(config)
        .is_some()
        .then(|| crate::program::shipped_program(named, crate::program::THREATS))
        .transpose()
}

/// `atomos-ingress`, for a machine with an interface to attach the XDP program
/// to, which loads, pins and attaches it (decision 0086): nothing for one
/// on no network.
fn ingress_program(
    config: &atomos_config::schema::Config,
    named: Option<&PathBuf>,
) -> Result<Option<Vec<u8>>, Error> {
    (!atomos_config::ingress::attachments(config).is_empty())
        .then(|| crate::program::shipped_program(named, crate::program::INGRESS))
        .transpose()
}

/// `atomos-reflect`, for a machine that reflects multicast DNS and SSDP
/// between the networks it provides, one way along its routes (roadmap
/// M5.68): nothing for one that reflects nothing.
fn reflect_program(
    config: &atomos_config::schema::Config,
    named: Option<&PathBuf>,
) -> Result<Option<Vec<u8>>, Error> {
    (!atomos_config::reflection::pairs(config).is_empty())
        .then(|| crate::program::shipped_program(named, crate::program::REFLECT))
        .transpose()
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
/// ([`atomos_engine::sbom::crates`]). Of the programs `booted`, `pools`
/// and `vaulted` say the image takes, each where `asked` names it or
/// beside this program, and of the atomos Desktop's.
fn built_from(
    asked: &Where<'_>,
    (booted, pools, vaulted): (&Booted, bool, Option<&Carried>),
) -> Result<atomos_engine::sbom::crates::Lists, Error> {
    let carried =
        |program: fn(&Programs) -> bool| vaulted.is_some_and(|vaulted| program(&vaulted.programs));
    let taken = [
        (crate::program::INIT, asked.init, true),
        (crate::program::TIME, asked.time, true),
        (crate::program::POOLS, asked.pools, pools),
        (
            crate::program::UPDATE,
            asked.update,
            booted.update.is_some(),
        ),
        (
            crate::program::THREATS,
            asked.threats,
            booted.threats.is_some(),
        ),
        (
            crate::program::INGRESS,
            asked.ingress,
            booted.ingress.is_some(),
        ),
        (
            crate::program::REFLECT,
            asked.reflect,
            booted.reflect.is_some(),
        ),
        (crate::program::KEYRING, asked.keyring, vaulted.is_some()),
        (
            crate::program::DYNDNS,
            asked.dyndns,
            carried(|programs| programs.dyndns.is_some()),
        ),
        (
            crate::program::NODE,
            asked.node,
            carried(|programs| programs.node.is_some()),
        ),
    ];
    let mut lists = atomos_engine::sbom::crates::Lists::new();
    for (program, named, _) in taken.into_iter().filter(|(_, _, taken)| *taken) {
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
    /// The init and the time service, `atomos-update` where the machine
    /// takes updates, `atomos-feeds` where it fetches feeds,
    /// `atomos-ingress` where it attaches the XDP program, and
    /// `atomos-reflect` where it reflects mDNS and SSDP.
    booted: Booted,
    /// `atomos-pools`, which creates the machine's pools at its first
    /// start, for a machine with a pool (Q-370).
    pools: Option<Vec<u8>>,
    /// The keyring and the vault it opens, for a vault that opens at boot.
    vaulted: Option<Carried>,
    /// What each of the programs handed is built from, by the list the
    /// release wrote beside it.
    crates: atomos_engine::sbom::crates::Lists,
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
/// that becomes PID 1, `atomos-time`, the time service every image carries
/// (decision 0207), `atomos-update`, for a machine that takes the
/// versions its administrators push (decision 0098), `atomos-feeds`, for one
/// that fetches feeds (decisions 0089 and 0092), `atomos-ingress`, for one
/// with an interface to attach the XDP program to (decision 0086), and
/// `atomos-reflect`, for one that reflects mDNS and SSDP between the
/// networks it provides (roadmap M5.68).
struct Booted {
    init: Vec<u8>,
    /// `atomos-time`, read for every machine as the init is: no
    /// configuration goes without it.
    time: Vec<u8>,
    update: Option<Vec<u8>>,
    threats: Option<Vec<u8>>,
    ingress: Option<Vec<u8>>,
    reflect: Option<Vec<u8>>,
    /// The atomos Manual, for a machine with a desktop session (M12.16).
    manual: Option<atomos_engine::manual::Manual>,
    /// The atomos Desktop, for a machine with a desktop session (M12.1).
    desktop: Option<atomos_engine::desktop::Desktop>,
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
    ) -> Result<Self, Error> {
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
    ) -> Result<Option<Programs>, Error> {
        if config.vault.is_none() {
            return Ok(None);
        }
        Ok(Some(Programs {
            keyring: crate::program::shipped_program(asked.keyring, crate::program::KEYRING)?,
            dyndns: config
                .dyndns
                .as_ref()
                .map(|_| crate::program::shipped_program(asked.dyndns, crate::program::DYNDNS))
                .transpose()?,
            node: config
                .runs_node()
                .then(|| crate::program::shipped_program(asked.node, crate::program::NODE))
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
) -> Result<(), Error> {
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
fn bound(display: &str, read: &mut Read, file: Option<&PathBuf>) -> Result<(), Error> {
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
    )?;
    crate::machine::every_network_is_bound(display, &read.config, settings.as_ref())?;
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

/// The machine's vault in `kept_in` and its passphrase in its project's
/// vault one pair ([`crate::vault::paired_as_kept`]), for a machine of a
/// project with a vault, held before the build writes anything. A project
/// without its vault is [`own_vault`]'s to say.
fn whole_pair(
    place: &Place,
    config: &atomos_config::schema::Config,
    kept_in: &Path,
) -> Result<(), Error> {
    let (Place::Machine { name, .. }, Some(_)) = (place, &config.vault) else {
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
fn testable(wanted: Wanted<'_>) -> Result<(), Error> {
    if let Wanted::ATest(named) = wanted {
        crate::program::shipped_program(named, crate::program::TESTD)?;
    }
    Ok(())
}

/// The two keys a build signs with, from `kept_in`: the db key -- every
/// build signs with it, and none is built without it (Q-405, decision 0063)
/// -- and the machine's own PCR policy key (decision 0065), made only where
/// `new` asks and there is none.
fn signing(kept_in: &Path, display: &str, new: bool, route: &Route) -> Result<Signing, Error> {
    let (key, certificate) = material::secure_boot(kept_in).with_context(|| display.to_owned())?;
    let db = atomos_engine::secure_boot::Signer::new(key.expose_secret(), &certificate)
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
    let Inputs { fresh, record, .. } = inputs;
    let (recorded, taking) = taken_before(place, inputs)?;
    let reading = Reading::on(route);
    let (display, mut read) = reading::checked(place, route, &reading)?;
    // The programs an image whose vault opens at boot carries, read before
    // anybody is asked for a passphrase.
    let programs = Carried::programs(&read.config, asked)?;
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
    let config = &read.config;
    let (opens, own) = own_vault(place, config, &kept_in, (route, asking))?;
    if let Some(made) = own.as_ref().and_then(|own| own.pair_made(place.home())) {
        output.note(&made);
    }
    // The administrator's key a machine that takes updates has its version
    // proven with, opened before anything takes minutes (decision 0078).
    let today = atomos_vault::administrator::Day::of(std::time::SystemTime::now());
    let proving = crate::proof::of(config, (place.home(), asking), today)?;
    let (booted, pools, vaulted, crates, named, servers) =
        route.step("Check output paths and boot programs", || {
            let booted = Booted {
                init: crate::program::init_binary(asked.init)?,
                time: crate::program::shipped_program(asked.time, crate::program::TIME)?,
                update: update_program(config, asked.update)?,
                threats: threats_program(config, asked.threats)?,
                ingress: ingress_program(config, asked.ingress)?,
                reflect: reflect_program(config, asked.reflect)?,
                manual: manual_tree(config, asked.manual)?,
                desktop: desktop_tree(config, asked.desktop)?,
            };
            let pools = pools_program(config, asked.pools)?;
            testable(wanted)?;
            let vaulted = opens
                .zip(programs)
                .map(|(way, programs)| Carried::of(way, own, place, programs))
                .transpose()?;
            let crates = built_from(asked, (&booted, pools.is_some(), vaulted.as_ref()))?;
            let named = placing::Named::new(asked.output.map(PathBuf::as_path), config);
            named.can_go(config)?;
            // The server's public half each generated peer's file names, from
            // the keys or from beside the configuration, before minutes of
            // building (Q-158).
            let servers = material::servers_of_peers(&kept_in, place.home(), &handed)?;
            Ok::<_, anyhow::Error>((booted, pools, vaulted, crates, named, servers))
        })?;
    let registry = atomos_modules::registry().context("building the module registry")?;

    // A build that is told to be fresh still keeps what it produces: the point
    // of it is to distrust what is stored, not to stop storing.
    let root = command.root();
    let opening = format!("Open build cache in {}", root.display());
    let (cache, sandbox) = route.step_timed(opening, Timed::phase("cache"), || {
        let cache = Caching::opened(command, fresh, &named.record())?;
        Ok::<_, anyhow::Error>((cache, sandbox_for(root, fresh)?))
    })?;

    let keys = signing(&kept_in, &display, asked.new_policy_key, route)?;
    let sources = crate::program::sources_beside(place.file());
    let prepared = route.step_timed("Derive build plan", Timed::phase("plan"), || {
        atomos_engine::build::prepare(config, &registry, &sources, made)
            .with_context(|| format!("{display}: working out what to build"))
    })?;
    // The invocation's one fetch scheduler, which every build of it shares.
    let prepared = as_recorded(prepared, recorded.zip(record), (&display, &read), route)?
        .fetching(crate::fetching::shared()?);
    Ok(Ready {
        display,
        read,
        booted,
        pools,
        vaulted,
        crates,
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
) -> Result<atomos_engine::build::Prepared, Error> {
    let Some((recorded, path)) = recorded else {
        return Ok(prepared);
    };
    route.step(
        format!("Hold the plan to the record {}", path.display()),
        || {
            prepared
                .from_record(recorded, &read.config.name.value, &read.variables)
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
) -> Result<
    (
        Option<atomos_engine::recorded::Recorded>,
        Option<crate::lock::Taking>,
    ),
    Error,
> {
    let recorded = record.map(|path| recorded_from(path)).transpose()?;
    Ok((recorded, crate::lock::taken(place, lock, record.is_some())?))
}

/// The record of an earlier build, read, for a build that takes its inputs
/// (Q-328).
fn recorded_from(path: &Path) -> Result<atomos_engine::recorded::Recorded, Error> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading the record {}", path.display()))?;
    atomos_engine::recorded::Recorded::read(&text, atomos_version::COMMIT)
        .with_context(|| format!("building from the record {}", path.display()))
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
    (booted, pools, vaulted, crates): (
        &'a Booted,
        Option<&'a [u8]>,
        Option<&'a Carried>,
        &'a atomos_engine::sbom::crates::Lists,
    ),
    (proving, keys, version): (
        Option<&'a crate::proof::Proving>,
        &'a Signing,
        Option<&'a str>,
    ),
    (leg, ends): (&'a Leg<'_>, &'a atomos_engine::watchdog::Ends<'a>),
) -> atomos_engine::build::Delivery<'a> {
    atomos_engine::build::Delivery {
        init: &booted.init,
        time: &booted.time,
        pools,
        update: booted.update.as_deref(),
        threats: booted.threats.as_deref(),
        prover: crate::proof::handed(proving),
        ingress: booted.ingress.as_deref(),
        reflect: booted.reflect.as_deref(),
        manual: booted.manual.as_ref(),
        desktop: booted.desktop.as_ref(),
        crates,
        vault: vaulted.map(Carried::delivered),
        variables: &read.variables,
        file: display,
        commit: atomos_version::COMMIT,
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
    let route = output.route(format!("Build {}", place.file().display()));
    let Ready {
        display,
        read,
        booted,
        pools,
        vaulted,
        crates,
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

    let version = version_asked(std::env::var_os(VERSION_ASKED))?;
    let leg = Leg::from(&route, steps.first);
    let ends = leg.ending(output, &display);
    let mut placing = placing::Placing::default();
    let built = atomos_engine::build::build(
        (config, &registry, &sources),
        &sandbox,
        cache.store(),
        prepared.locked(crate::lock::locking(taking.as_ref(), &config.name.value)),
        delivery(
            (&read, &display),
            (&booted, pools.as_deref(), vaulted.as_ref(), &crates),
            (proving.as_ref(), &keys, version.as_deref()),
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
        (&named, &built.manifest, &built.system),
    )?;
    let cached = cache.used();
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
            },
            &route,
        );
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
) -> Result<Option<atomos_engine::recorded::Recorded>, Error> {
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
                    module: kind.module(),
                },
            )
        })
        .collect();
    placed.first().copied().unwrap_or_default()
}

/// Say what a build made: its [`tables`], and after them its notes. Its
/// warnings are the command's to say, at the end of everything.
fn told(output: &Output, done: &Done<'_>, route: &Route) {
    let Done { path, read, .. } = done;
    for said in tables(done, route) {
        output.summary(&said);
    }
    read.noted(path, output);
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
        written,
        why,
        lock,
        ..
    } = done;
    let mut said = summary(display, named, read, built, kept_in, route);
    crate::derived::told(derived, &mut said);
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
pub(crate) fn sandbox_for(
    root: &Path,
    fresh: bool,
) -> Result<atomos_engine::sandbox::Sandbox, Error> {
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
    summary.row(["Makeshifts", &makeshifts_said(&built.makeshifts)]);
    summary.row([
        "Secure Boot",
        &format!("signed with the db key in {}", kept_in.display()),
    ]);
    summary.row(["Took", &atomos_output::duration(route.elapsed())]);
    read.told(&mut summary);

    // Each file the build wrote.
    summary.section("Files");
    for row in files_said(named, built) {
        summary.row(row);
    }
    summary
}

/// The members of the closed list of makeshifts an image still holds, as
/// the summary says them: how many are left, and which (the owner's hard
/// rule, 2026-12-23).
fn makeshifts_said(left: &[atomos_config::makeshift::Makeshift]) -> String {
    if left.is_empty() {
        return "none".to_owned();
    }
    let named: Vec<String> = left.iter().map(|member| format!("{member:?}")).collect();
    format!(
        "{} left on the closed list, each with the lane that removes it: {}",
        left.len(),
        named.join(", ")
    )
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
                        kind: atomos_engine::material::Kind::Ssh,
                    }],
                    &atomos_engine::material::Given::new(),
                )
                .expect("a key");
            }
            let done = super::Done {
                path: &file,
                display: &display,
                named: &named,
                read: &read,
                built: &built,
                kept_in: std::path::Path::new("keys"),
                derived: &[],
                written: &[],
                why: None,
                lock: None,
            };
            let tables = super::tables(&done, &route);
            // The summary, the key material where it was made, and what a
            // machine needs last.
            assert_eq!(tables.len(), 2 + usize::from(material));
            assert_eq!(tables.last(), Some(&expected));
            assert!(!format!("{:?}", tables[0]).contains("\"Processors\""));
        }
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
        let config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "target: vm\n")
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
            atomos_error::said(error.as_ref()).contains("/nonexistent/atomos-pools"),
            "{}",
            atomos_error::said(error.as_ref())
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
            (crate::program::TIME, "--time"),
            (crate::program::POOLS, "--pools"),
            (crate::program::THREATS, "--threats"),
            (crate::program::INGRESS, "--ingress"),
            (crate::program::REFLECT, "--reflect"),
            (crate::program::NODE, "--node"),
        ] {
            let error =
                crate::program::shipped_program(None, program).expect_err("not beside a test");
            let said = atomos_error::said(error.as_ref());
            assert!(
                said.contains(&format!("cannot read {program} at "))
                    && said.contains(&format!("or {option} says where it is")),
                "{said}"
            );
        }
        // A program no command takes an option for: no option named.
        let error = crate::program::shipped_program(None, "atomos-elsewhere")
            .expect_err("not beside a test");
        let said = atomos_error::said(error.as_ref());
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
            atomos_error::said(said.as_ref()).contains("/nonexistent/atomos-update"),
            "{}",
            atomos_error::said(said.as_ref())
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
            atomos_error::said(said.as_ref()).contains("/nonexistent/atomos-feeds"),
            "{}",
            atomos_error::said(said.as_ref())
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
            atomos_error::said(said.as_ref()).contains("/nonexistent/atomos-ingress"),
            "{}",
            atomos_error::said(said.as_ref())
        );
        assert_eq!(
            super::ingress_program(&bare, Some(&missing)).expect("none"),
            None
        );
    }

    #[test]
    fn a_router_that_reflects_is_built_with_atomos_reflect_and_one_that_reflects_nothing_is_not() {
        // Technique: equivalence partitioning on whether the configuration
        // reflects. Oracle: the reflection's rule (R1) -- a route between
        // two provided, wired, internet-less networks is a pair -- and the
        // build's: the program is read where a pair exists, and nothing is
        // asked of the command line where none does.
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
        let unrouted = router("");
        let paired = |config: &atomos_config::schema::Config| {
            atomos_config::reflection::pairs(config)
                .into_iter()
                .map(|pair| (pair.announcer, pair.listener))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            paired(&reflecting),
            [("printers".to_owned(), "lan".to_owned())]
        );
        assert_eq!(paired(&unrouted), []);
        let program = std::path::PathBuf::from("/bin/true");
        assert_eq!(
            super::reflect_program(&reflecting, Some(&program)).expect("read"),
            Some(std::fs::read(&program).expect("a program"))
        );
        // Not there: said, naming it.
        let missing = std::path::PathBuf::from("/nonexistent/atomos-reflect");
        let said = super::reflect_program(&reflecting, Some(&missing)).expect_err("missing");
        assert!(
            atomos_error::said(said.as_ref()).contains("/nonexistent/atomos-reflect"),
            "{}",
            atomos_error::said(said.as_ref())
        );
        assert_eq!(
            super::reflect_program(&unrouted, Some(&missing)).expect("none"),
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
        use atomos_config::schema::desktop::{APPS, INTERNAL_PROGRAMS, SCHEMAS};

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
        for program in INTERNAL_PROGRAMS {
            put(program);
        }
        put(&format!("{SCHEMAS}/gschemas.compiled"));
        for app in APPS {
            put(&format!("/usr/bin/{}", app.program));
            put(&format!(
                "/usr/share/applications/{}.desktop",
                app.identifier
            ));
            put(&format!("{SCHEMAS}/{}.gschema.xml", app.identifier));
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
    fn a_machine_that_ships_its_journal_or_runs_k3s_carries_atomos_node_with_its_vault_and_one_that_does_not_carries_none()
     {
        let program = std::path::PathBuf::from("/bin/true");
        let asked = crate::program::Where {
            keyring: Some(&program),
            node: Some(&program),
            ..crate::program::Where::default()
        };
        let received = "domain: office.example.com\ntelemetry:\n  to: \
                        https://telemetry.office.example.com:4318\n";
        let vaulted = "target: vm\nvault:\n  unlock: passphrase\n";
        let shipping = atomos_config::recommended::on(received, vaulted).expect("it reads");
        let carried = super::Carried::programs(&shipping, &asked)
            .expect("read")
            .expect("a vault opened at boot");
        let read = std::fs::read(&program).expect("a program");
        assert_eq!(carried.node.as_ref(), Some(&read));
        assert_eq!(carried.dyndns, None);
        // Not there: said, naming it.
        let missing = std::path::PathBuf::from("/nonexistent/atomos-node");
        let lacking = crate::program::Where {
            node: Some(&missing),
            ..asked
        };
        let Err(said) = super::Carried::programs(&shipping, &lacking) else {
            panic!("a program that is not there was read");
        };
        assert!(
            atomos_error::said(said.as_ref()).contains("/nonexistent/atomos-node"),
            "{}",
            atomos_error::said(said.as_ref())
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
        // A member of a site's cluster carries it, shipping nothing: it
        // lays the cluster's authorities down (decision 0148).
        let mut members = atomos_config::recommended::by_name(
            "name: lab\nsites:\n  - name: lab\n    timezone: UTC\n    cluster:\n      \
             machines: [node1]\nnetworks:\n  - name: lab\n    range: 10.9.1.0/24\n    \
             internet: none\nmachines:\n  - name: node1\n    instances: one\n",
            &[(
                "node1",
                "target: vm\nnetworks:\n  - network: lab\n    address: \
                 10.9.1.11\npools:\n  - name: data\n    capacity: 8GiB\n    disks: 1\n    \
                 mirrored: false\n    encrypted: true\nvault:\n  unlock: hypervisor\n",
            )],
        )
        .expect("it reads");
        let member = members.remove(0);
        assert!(!member.ships_its_journal() && member.runs_node());
        let carried = super::Carried::programs(&member, &asked)
            .expect("read")
            .expect("a vault opened at boot");
        assert_eq!(carried.node.as_ref(), Some(&read));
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
            makeshifts: Vec::new(),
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
        let named = placing::Named::new(Some(std::path::Path::new("out/gw.efi")), &read.config);
        let said = format!(
            "{:?}",
            super::summary(
                &display,
                &named,
                &read,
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
    fn the_summary_says_how_many_makeshifts_are_left_and_which() {
        use atomos_config::makeshift::Makeshift;
        // Partition: none left, and some.
        assert_eq!(crate::build::makeshifts_said(&[]), "none");
        assert_eq!(
            crate::build::makeshifts_said(&[Makeshift::Sensors, Makeshift::Pools]),
            "2 left on the closed list, each with the lane that removes it: Sensors, Pools"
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
        let command = crate::cache::Commanding::taken(
            Some(&directory.path().join("cache")),
            crate::cache::Caps::default(),
        )
        .expect("taken");
        let caching =
            crate::cache::Caching::opened(&command, false, &named.record()).expect("opened");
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
        // Requirement: the bill names, beneath each program the image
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
        let path = |name: &str| at.path().join(name);
        let (init, time, pools, keyring, node, reflect, desktop) = (
            path("atomos-init"),
            path("atomos-time"),
            path("my-pools"),
            path("atomos-keyring"),
            path("atomos-node"),
            path("atomos-reflect"),
            path("desktop"),
        );
        let asked = crate::program::Where {
            init: Some(&init),
            time: Some(&time),
            pools: Some(&pools),
            keyring: Some(&keyring),
            node: Some(&node),
            reflect: Some(&reflect),
            desktop: Some(&desktop),
            ..crate::program::Where::default()
        };
        // The updater, the feeds' fetcher and the loader taken, and looked
        // for beside the test, where no release wrote a list.
        let booted = super::Booted {
            init: Vec::new(),
            time: Vec::new(),
            update: Some(Vec::new()),
            threats: Some(Vec::new()),
            ingress: Some(Vec::new()),
            reflect: None,
            manual: None,
            desktop: None,
        };
        let mut vaulted = super::Carried {
            programs: super::Programs {
                keyring: Vec::new(),
                dyndns: Some(Vec::new()),
                node: None,
            },
            vault: String::new(),
            own: None,
        };
        let lists = super::built_from(&asked, (&booted, true, Some(&vaulted))).expect("read");
        assert_eq!(
            names(&lists),
            [
                ("atomos-init".to_owned(), "thiserror".to_owned()),
                ("atomos-pools".to_owned(), "libc".to_owned()),
                ("atomos-time".to_owned(), "serde".to_owned())
            ]
        );
        // Taken, its list is read; the pools not taken, theirs is not.
        vaulted.programs.node = Some(Vec::new());
        let lists = super::built_from(&asked, (&booted, false, Some(&vaulted))).expect("read");
        assert_eq!(
            lists.keys().map(String::as_str).collect::<Vec<_>>(),
            ["atomos-init", "atomos-node", "atomos-time"]
        );
        // Without a vault, none of what comes with it; the init and the
        // time service, in every image, always.
        let lists = super::built_from(&asked, (&booted, false, None)).expect("read");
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
        let reflecting = super::Booted {
            reflect: Some(Vec::new()),
            ..booted
        };
        let lists = super::built_from(&asked, (&reflecting, false, None)).expect("read");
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
        // Requirement: the record names each program of atomos's an image
        // takes with the crates its release listed beside it (roadmap
        // M4.102) -- atomos-reflect once taken and not read (line K's first
        // run on real machines, 2026-12-23). Technique: exhaustive over the
        // package's programs for images, every one taken. Oracle: the
        // package's assets, an independent list -- but the test daemon,
        // which a test's own layer lays, never a build.
        let at = tempfile::tempdir().expect("a directory");
        let programs = released_for_images();
        assert!(programs.len() >= 9, "{programs:?}");
        for program in &programs {
            put(
                at.path(),
                &[(&format!("crates/{program}"), &list_of("libc"))],
            );
        }
        let path = |name: &str| at.path().join(name);
        let named: Vec<std::path::PathBuf> = [
            crate::program::INIT,
            crate::program::POOLS,
            crate::program::UPDATE,
            crate::program::THREATS,
            crate::program::INGRESS,
            crate::program::REFLECT,
            crate::program::KEYRING,
            crate::program::DYNDNS,
            crate::program::NODE,
            crate::program::TIME,
        ]
        .map(path)
        .into();
        let asked = crate::program::Where {
            init: Some(&named[0]),
            time: Some(&named[9]),
            pools: Some(&named[1]),
            update: Some(&named[2]),
            threats: Some(&named[3]),
            ingress: Some(&named[4]),
            reflect: Some(&named[5]),
            keyring: Some(&named[6]),
            dyndns: Some(&named[7]),
            node: Some(&named[8]),
            ..crate::program::Where::default()
        };
        let booted = super::Booted {
            init: Vec::new(),
            time: Vec::new(),
            update: Some(Vec::new()),
            threats: Some(Vec::new()),
            ingress: Some(Vec::new()),
            reflect: Some(Vec::new()),
            manual: None,
            desktop: None,
        };
        let vaulted = super::Carried {
            programs: super::Programs {
                keyring: Vec::new(),
                dyndns: Some(Vec::new()),
                node: Some(Vec::new()),
            },
            vault: String::new(),
            own: None,
        };
        let lists = super::built_from(&asked, (&booted, true, Some(&vaulted))).expect("read");
        let expected: Vec<&str> = programs
            .iter()
            .map(String::as_str)
            .filter(|program| *program != crate::program::TESTD)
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
        // breaker of each kind -- no list's lines, no file to read, no
        // file named. Oracle: the refusal's words.
        let at = tempfile::tempdir().expect("a directory");
        put(at.path(), &[("crates/atomos-init", "anyhow 1.0.0\n")]);
        std::fs::create_dir_all(at.path().join("crates/atomos-pools/inside")).expect("made");
        let init = at.path().join("atomos-init");
        let said = atomos_error::said(
            crate::program::shipped_crates(Some(&init), crate::program::INIT)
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
            crate::program::shipped_crates(Some(&pools), crate::program::POOLS)
                .expect_err("a directory")
                .as_ref(),
        );
        assert!(said.starts_with("cannot read "), "{said}");
        let root = std::path::PathBuf::from("/");
        let said = atomos_error::said(
            crate::program::shipped_crates(Some(&root), crate::program::POOLS)
                .expect_err("no file")
                .as_ref(),
        );
        assert_eq!(said, "/ names no file");
    }
}
