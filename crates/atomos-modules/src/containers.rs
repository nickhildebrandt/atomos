// SPDX-License-Identifier: Apache-2.0

//! `containers` — images from a registry, run by root's Podman (Q-142,
//! Q-175, master prompt §16): each container alone on a container network,
//! or several in a pod, as the configuration declares them.
//!
//! Three steps. **Podman**, from Debian. **The store**: each image the
//! containers run, fetched by the build and baked into the machine's image
//! ([below](#the-store)). **The units**: Podman's configuration -- the baked
//! store named beside the one it writes containers into, which is in memory,
//! and no firewall of its own, the rules being atomos's (Q-176) -- and a
//! Quadlet file for each container network, pod and container, from which
//! Podman's generator makes the units at boot (§16): each container from its
//! image by name and never pulled, at its address, in a user namespace of its
//! own whose ids are its range (Q-259).
//!
//! ## The store
//!
//! Where a container's image is: Podman's image store, written by the build
//! (Q-177, Q-259) -- in the machine's image, as files Podman reads as a store
//! of its own: read-only, named in `storage.conf` under
//! `additionalimagestores`, beside the store Podman writes its containers
//! into. Laid out as Podman's overlay driver lays out a store it pulls into,
//! measured against Podman 5.4
//! ([the plan](../../../docs/planning/containers.md)):
//!
//! - `overlay/<layer>/diff/`: the image's files; `overlay/<layer>/link`, a
//!   short name, and `overlay/l/<short name>`, a link to the `diff` -- what
//!   an overlay mount's options name, which have a length limit.
//! - `overlay-layers/layers.json`: one record per layer.
//! - `overlay-images/images.json`: one record per image, and beside it a
//!   directory per image holding its configuration and its manifests --
//!   Podman's "big data", each a file named for its key.
//! - `layers.lock` and `images.lock`, empty: Podman opens them to read the
//!   store, and could not make them where it may not write.
//!
//! **One layer per image** (Q-177). The image's layers are folded into one
//! tree by the build, as the base image's are, so no layer takes away what
//! another put there: there is no whiteout in the store, which the image's
//! squashfs could not carry as overlayfs marks one, a device. Podman reads
//! the list of the layers the image was made of from its configuration and
//! does not hold the store to it.
//!
//! **One copy of it per range of ids** (Q-259). Each container runs in a user
//! namespace of its own, its ids a fixed range of the machine's; the image's
//! files are written into the store already in that range, and the layer is
//! recorded as mapped so. Podman starts a container whose map is the layer's
//! from the layer as it is -- nothing copied, and no id-mapped mount, which
//! the overlay the machine's root is cannot take. An image two containers
//! run from is in the store twice, the second copy what Podman lists as the
//! image's mapped layer.
//!
//! **A layer is named after what it was folded from.** Podman names a layer
//! it pulls after the digest of its tar; a folded layer has no tar. It is
//! named after the image's configuration instead, which names each layer by
//! the digest of what it holds -- so one name is one tree -- with the last
//! eight digits the first id of its range; and the digest Podman records for
//! it is that name: Podman takes a layer's size only from a record that has
//! a digest, and checks neither.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use atomos_config::Config;
pub use atomos_config::schema::containers::STORE;
use atomos_config::schema::containers::{self, IDS, Placed};
use atomos_config::schema::networks::{parse_cidr, subnet};
use atomos_config::schema::postgres::{self, SOCKET};
use atomos_config::schema::{Network, Runs, at};
use atomos_modulekit::images::Pulled;
use atomos_modulekit::rootfs::{Content, Entry, Owner, PathError};
use atomos_modulekit::{Build, Error, Generated, Module, Place, Rootfs, Step};

use crate::account::{self, Account};
use crate::apt::{self, Request};
use crate::systemd::{self, Capability, Quadlet};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "containers";

/// What Podman is, from Debian; what runs a pod's infra container, which
/// Podman builds from it where the pod first starts; and two of Podman's
/// dependencies by name, so that apt takes what Podman runs (measurement
/// 0056). `netavark` provides `container-network-stack` as the CNI plugins
/// do: Podman 5 runs only the first, and apt, left to choose, took the
/// plugins as well, with the `iptables` they need. `gpg` satisfies gpgme's
/// `gnupg | gpg` with the program alone, where `gnupg` brings its agent,
/// `dirmngr`, `gpgsm` and its translations -- for checking the signature of
/// a pull no machine makes.
const PACKAGES: [&str; 4] = ["podman", "catatonit", "netavark", "gpg"];

/// Netavark's DHCP proxy, which Debian enables at boot and on a socket: it
/// gives addresses on a macvlan network that takes them by DHCP, and a
/// network atomos makes is a bridge whose addresses are written. Left on, it
/// started as root at every boot, held 4.8 MB for its thirty idle seconds,
/// and left its socket to start it again (measurement 0056).
const NOT_ON_THIS_MACHINE: [(&str, &str); 2] = [
    ("netavark-dhcp-proxy.service", "default.target"),
    ("netavark-dhcp-proxy.socket", "sockets.target"),
];

/// Where Podman reads which stores it has: the administrator's file, beside
/// the package's under `/usr/share/containers`, which stays as it is.
const STORAGE: &str = "/etc/containers/storage.conf";

/// Where Podman reads what atomos says of its engine: a drop-in of the
/// administrator's, over the package's own file.
const ENGINE: &str = "/etc/containers/containers.conf.d/50-atomos.conf";

/// Where Podman's generator reads the Quadlet files from.
const QUADLET: &str = "/etc/containers/systemd";

/// Where Podman keeps the containers it runs: their own layers and what they
/// write, in memory, as the rest of what a machine writes is.
const GRAPHROOT: &str = "/var/lib/containers/storage";

/// How much of the machine's memory that may take.
const GRAPHROOT_SHARE: u8 = 50;

/// Where systemd is told which kernel modules to load at boot.
const MODULES: &str = "/etc/modules-load.d/atomos-containers.conf";

/// The modules a container network is made of -- its bridge and each
/// container's link -- loaded at boot, so that no container's unit loads one:
/// each keeps `ProtectKernelModules`.
const MODULES_CONF: &str = "# A container network's bridge, and each container's link to it (Q-219).\n\
bridge\n\
veth\n";

/// Where systemd is told what to make in `/run` at every boot.
const TMPFILES: &str = "/etc/tmpfiles.d/atomos-containers.conf";

/// What Podman's storage records in its run directory of whether the kernel
/// id-maps an overlay's lower layer, said before it asks (Q-259). The baked
/// store is read through the machine's root, an overlay, which no id-mapped
/// mount takes; asked, Podman would find that a tmpfs takes one, id-map the
/// store's layer for each container, and fail to mount it. Told no, it runs
/// each container from the copy already in the container's range. A file of
/// Podman's own, which a test per Podman version holds it to (Q-177).
const TMPFILES_CONF: &str = "# Podman's storage records here whether the kernel id-maps an overlay's\n\
# lower layer. The baked store is read through the root, an overlay, which no\n\
# id-mapped mount takes (Q-259): said before Podman asks, so that it runs each\n\
# container from the copy already in the container's range.\n\
d /run/containers 0700 root root -\n\
d /run/containers/storage 0700 root root -\n\
d /run/containers/storage/overlay 0700 root root -\n\
f /run/containers/storage/overlay/idmapped-lower-dir-false 0600 root root -\n\
# Where Podman and its runtime write at run time, there before a container's\n\
# unit names it writable.\n\
d /run/libpod 0700 root root -\n\
d /run/netns 0755 root root -\n\
d /run/crun 0700 root root -\n";

/// Which of the module's steps a step is.
const PART: &str = "part";

/// The module.
#[derive(Debug)]
pub struct Containers;

impl Module for Containers {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        &[systemd::ID]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let Some(first) = config.containers.first() else {
            return Ok(Vec::new());
        };
        let declared = at(&first.name);
        let podman = apt::installing(
            Step::new(ID, "Install Podman", crate::limits::INSTALLS),
            PACKAGES,
        )
        .declared("containers", declared)
        .with(PART, "podman");
        let mut steps = vec![
            podman,
            store(config).declared("containers", declared),
            units(config)?.declared("containers", declared),
        ];
        steps.extend(accounts(config).map(|step| step.declared("containers", declared)));
        Ok(steps)
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        match step.inputs.get(PART).map(String::as_str) {
            Some("podman") => installed(build),
            Some("store") => baked(step, build),
            Some("units") => configured(step, build.image),
            Some("accounts") => accounted(step, build),
            _ => Err(Error::Unsupported {
                module: ID,
                problem: "a step that is none of the module's, which the planner does not \
                          produce"
                    .to_owned(),
            }),
        }
    }
}

/// Podman, and none of what Debian enables of it that no machine of
/// atomos's runs.
fn installed(build: &mut Build<'_>) -> Result<(), Error> {
    apt::install(
        build,
        &Request {
            packages: PACKAGES.iter().map(|name| (*name).to_owned()).collect(),
        },
    )?;
    for (unit, target) in NOT_ON_THIS_MACHINE {
        systemd::disable(build.image, unit, target)?;
    }
    Ok(())
}

/// The step that bakes the images: each by its reference, with the ranges of
/// ids its containers run in.
fn store(config: &Config) -> Step {
    let mut ranges: BTreeMap<&str, BTreeSet<u32>> = BTreeMap::new();
    for container in &config.containers {
        ranges
            .entry(container.image.value.as_str())
            .or_default()
            .insert(config.first_id_of(container));
    }
    let references: Vec<&str> = ranges.keys().copied().collect();
    let mut step = Step::new(
        ID,
        format!("Bake the container images: {}", references.join(", ")),
        crate::limits::BAKES,
    )
    .reads_nothing()
    .writes(Place::under(STORE))
    .with(PART, "store");
    for (reference, firsts) in ranges {
        let firsts: Vec<String> = firsts.iter().map(ToString::to_string).collect();
        step = step
            .with(format!("image {reference}"), firsts.join(" "))
            .pulling(reference);
    }
    step
}

/// Bake each image into the store, once per range of ids.
fn baked(step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
    let mut store = Store::new();
    for reference in &step.pulls {
        let firsts = step
            .inputs
            .get(&format!("image {reference}"))
            .map_or_default(|firsts| {
                firsts
                    .split(' ')
                    .filter_map(|first| first.parse::<u32>().ok())
                    .collect::<Vec<_>>()
            });
        let ranges: Vec<Range> = firsts
            .into_iter()
            .map(|first| Range { first, size: IDS })
            .collect();
        let pulled = build
            .images
            .pulled(reference)
            .map_err(|problem| Error::Unsupported {
                module: ID,
                problem,
            })?;
        store.add(build.image, pulled, &ranges)?;
    }
    store.finish(build.image)
}

/// The step that gives each container that uses a database the account
/// PostgreSQL knows it by (Q-262): its image fetched for the id it runs as,
/// which only the image's configuration says. None where no container uses
/// one.
fn accounts(config: &Config) -> Option<Step> {
    let using: Vec<&containers::Container> = config
        .containers
        .iter()
        .filter(|container| !container.databases.is_empty())
        .collect();
    if using.is_empty() {
        return None;
    }
    let names: Vec<&str> = using
        .iter()
        .map(|container| container.name.value.as_str())
        .collect();
    let step = Step::new(
        ID,
        format!(
            "Give the containers that use a database their accounts: {}",
            names.join(", ")
        ),
        crate::limits::WRITES,
    )
    .with(PART, "accounts");
    let step = account::DATABASES.iter().fold(step, |step, file| {
        step.reads(Place::path(file)).writes(Place::path(file))
    });
    let mut pulled = BTreeSet::new();
    Some(using.into_iter().fold(step, |step, container| {
        let reference = &container.image.value;
        let step = step.with(
            format!("account {}", container.name.value),
            format!("{reference}\t{}", config.first_id_of(container)),
        );
        if pulled.insert(reference) {
            step.pulling(reference.clone())
        } else {
            step
        }
    }))
}

/// Make each container's account: the first id of its range, and the one
/// its image runs as within it. Two containers of one pod that run as one
/// id would be one account, which PostgreSQL could not tell apart.
fn accounted(step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
    let mut given: BTreeMap<u32, &str> = BTreeMap::new();
    for (key, value) in &step.inputs {
        let Some(name) = key.strip_prefix("account ") else {
            continue;
        };
        let (reference, first) = value
            .split_once('\t')
            .and_then(|(reference, first)| Some((reference, first.parse::<u32>().ok()?)))
            .ok_or_else(|| unchecked(&format!("the account of {name:?}")))?;
        let pulled = build
            .images
            .pulled(reference)
            .map_err(|problem| Error::Unsupported {
                module: ID,
                problem,
            })?;
        let within = runs_as(&pulled).map_err(|problem| Error::Unsupported {
            module: ID,
            problem: format!("the container {name:?}, from {reference}: {problem}"),
        })?;
        let id = first + within;
        if let Some(other) = given.insert(id, name) {
            return Err(Error::Unsupported {
                module: ID,
                problem: format!(
                    "the containers {other:?} and {name:?} run as one id, {id}, in their pod's \
                     range: PostgreSQL would take them for one. Use the database from one of \
                     them"
                ),
            });
        }
        account::install(build.image, &Account::of_a_container(name, id))?;
    }
    Ok(())
}

/// The id an image runs as within its container (Q-262): its
/// configuration's `User` -- a number, or a name the image's own
/// `/etc/passwd` gives one -- and root where it says none. Its group is not
/// asked: `peer` names a client by its user.
fn runs_as(pulled: &Pulled) -> Result<u32, String> {
    let user = pulled.user.split(':').next().unwrap_or_default();
    let id = if user.is_empty() {
        0
    } else if let Ok(id) = user.parse::<u32>() {
        id
    } else {
        let passwd = pulled
            .files
            .iter()
            .find(|(path, _)| path == "etc/passwd")
            .and_then(|(_, entry)| match &entry.content {
                Content::File(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
                _ => None,
            })
            .ok_or_else(|| {
                format!("it runs as {user:?}, and the image has no /etc/passwd to say whose")
            })?;
        passwd
            .lines()
            .find_map(|line| {
                let mut fields = line.split(':');
                (fields.next() == Some(user))
                    .then(|| fields.nth(1)?.parse::<u32>().ok())
                    .flatten()
            })
            .ok_or_else(|| format!("it runs as {user:?}, whom its /etc/passwd does not name"))?
    };
    if id >= IDS {
        return Err(format!(
            "it runs as the id {id}, past the {IDS} ids a container's range holds"
        ));
    }
    Ok(id)
}

/// The step that writes Podman's configuration and every Quadlet file: each
/// file's path and contents an input, so that the key is what is written.
fn units(config: &Config) -> Result<Step, Error> {
    let mut step = Step::new(
        ID,
        format!(
            "Run the containers: {}",
            config
                .containers
                .iter()
                .map(|container| container.name.value.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ),
        crate::limits::WRITES,
    )
    .reads_nothing()
    .writes(Place::path(STORAGE))
    .writes(Place::path(ENGINE))
    .writes(Place::path(TMPFILES))
    .writes(Place::path(MODULES))
    .writes(Place::under(QUADLET))
    .writes(Place::path(format!(
        "{}/{}",
        systemd::DIRECTORY,
        graphroot_unit()
    )))
    .writes(Place::path(format!(
        "{}/local-fs.target.wants/{}",
        systemd::DIRECTORY,
        graphroot_unit()
    )))
    .with(PART, "units")
    .with("units", hardened_units(config).join(" "));
    for unit in hardened_units(config) {
        step = step.writes(Place::path(format!(
            "{}/{unit}.d/90-atomos-hardening.conf",
            systemd::DIRECTORY
        )));
    }
    for (path, contents) in files(config)? {
        step = step.with(format!("file {path}"), contents);
    }
    Ok(step)
}

/// The mount unit of Podman's own store, as systemd names it.
fn graphroot_unit() -> String {
    format!("{}.mount", systemd::escaped_path(GRAPHROOT))
}

/// Every file the units step writes, by path.
fn files(config: &Config) -> Result<Vec<(String, String)>, Error> {
    let mut out = vec![
        (STORAGE.to_owned(), STORAGE_CONF.to_owned()),
        (ENGINE.to_owned(), ENGINE_CONF.to_owned()),
        (TMPFILES.to_owned(), TMPFILES_CONF.to_owned()),
        (MODULES.to_owned(), MODULES_CONF.to_owned()),
    ];
    for name in config.container_networks() {
        let network = config
            .networks
            .iter()
            .find(|network| network.name.value == name)
            .ok_or_else(|| unchecked(&format!("the network {name:?}")))?;
        out.push((format!("{QUADLET}/{name}.network"), network_file(network)?));
    }
    let placed = config.placed();
    // Every pod has its place, in the order the configuration names them.
    for place in placed
        .iter()
        .filter(|placed| placed.served.runs == Runs::Pod)
    {
        out.push((
            format!("{QUADLET}/{}.pod", place.served.name.value),
            pod_file(config, place)?,
        ));
    }
    for container in &config.containers {
        let place = placed
            .iter()
            .find(|placed| placed.served.name.value == container.name.value);
        out.push((
            format!("{QUADLET}/{}.container", container.name.value),
            container_file(config, container, place)?,
        ));
    }
    Ok(out)
}

/// A failure the check makes impossible, said as one.
fn unchecked(what: &str) -> Error {
    Error::Unsupported {
        module: ID,
        problem: format!("{what} is not as the check holds it to be"),
    }
}

/// Podman's stores: the one it writes the containers it runs into, in
/// memory, and the one the build baked the images into, read-only.
const STORAGE_CONF: &str = "[storage]\n\
driver = \"overlay\"\n\
graphroot = \"/var/lib/containers/storage\"\n\
runroot = \"/run/containers/storage\"\n\
\n\
[storage.options]\n\
# The images the build baked in (Q-142), read-only.\n\
additionalimagestores = [\"/usr/lib/containers/storage\"]\n";

/// What atomos says of Podman's engine: no firewall of its own -- every rule
/// is in atomos's one ruleset (Q-176) -- Podman's own default network, which
/// nothing joins, out of the way of the networks the configuration declares,
/// and what every container says and every event in the journal (§12d).
const ENGINE_CONF: &str = "[containers]\n\
# What a container says goes to the journal, as everything on an atomos\n\
# machine does (§12d): Podman's own default is the journal only where it\n\
# finds systemd, and a file in its store otherwise.\n\
log_driver = \"journald\"\n\
\n\
[network]\n\
# Every rule is in atomos's one ruleset (Q-176): Podman makes the bridge,\n\
# the links and the addresses, and no rule.\n\
firewall_driver = \"none\"\n\
# Podman's default network, which no container joins: every one joins a\n\
# network the configuration declares (Q-219). Podman holds a network to be\n\
# taken that overlaps it, so it is where no network of a machine's is.\n\
default_subnet = \"192.0.2.0/24\"\n\
\n\
[engine]\n\
events_logger = \"journald\"\n";

/// A container network, as Podman's generator makes it: a bridge of the
/// network's name, the machine's address on it the gateway, and no resolver
/// of Podman's -- each container is told the machine's.
fn network_file(network: &Network) -> Result<String, Error> {
    let name = &network.name.value;
    let unparsed = || unchecked(&format!("the address of {name:?}"));
    let subnet = subnet(&network.address.value).ok_or_else(unparsed)?;
    let (gateway, _) = network.address.value.split_once('/').ok_or_else(unparsed)?;
    Ok(systemd::quadlet(
        Quadlet::Network,
        &format!("The container network {name} (atomos containers)"),
        &[],
        &format!(
            "NetworkName={name}\n\
             Driver=bridge\n\
             Subnet={subnet}\n\
             Gateway={gateway}\n\
             DisableDNS=true\n\
             PodmanArgs=--interface-name={name}\n"
        ),
    ))
}

/// Where a pod or a container in no pod is -- its address, and the hardware
/// address that address gives it, so that the machine reaches it again at
/// once when it starts again -- which resolver it asks -- the machine's, at
/// its address on the network, as a host on any network the machine runs
/// does -- and in which ids, as its Quadlet file says it.
fn placement(config: &Config, place: &Placed<'_>) -> Result<String, Error> {
    let name = &place.served.name.value;
    let address = place
        .address_text()
        .ok_or_else(|| unchecked(&format!("the address of {name:?}")))?;
    let machine = config
        .networks
        .iter()
        .find(|network| network.name.value == place.network.value)
        .and_then(|network| parse_cidr(&network.address.value))
        .map(|([a, b, c, d], _)| format!("{a}.{b}.{c}.{d}"))
        .ok_or_else(|| unchecked(&format!("the network of {name:?}")))?;
    let hardware = place
        .hardware_text()
        .ok_or_else(|| unchecked(&format!("the address of {name:?}")))?;
    let first = place.first_id;
    Ok(format!(
        "Network={}.network:ip={address},mac={hardware}\n\
         DNS={machine}\n\
         UIDMap=0:{first}:{IDS}\n\
         GIDMap=0:{first}:{IDS}\n",
        place.network.value
    ))
}

/// A pod: kept running when one of its containers stops -- systemd starts
/// each again, and a pod that stopped with it would take the others down
/// and be in the way of the one starting again.
fn pod_file(config: &Config, place: &Placed<'_>) -> Result<String, Error> {
    let name = &place.served.name.value;
    Ok(systemd::quadlet(
        Quadlet::Pod,
        &format!("The pod {name} (atomos containers)"),
        &[],
        &format!(
            "PodName={name}\n\
             {}\
             PodmanArgs=--exit-policy=continue\n",
            placement(config, place)?
        ),
    ))
}

/// A container: from its image by name, never pulled -- the image is baked
/// in, and a name Podman did not find is a store that is wrong, not one to
/// mend from a registry -- alone at its place, or in its pod.
fn container_file(
    config: &Config,
    container: &containers::Container,
    place: Option<&Placed<'_>>,
) -> Result<String, Error> {
    let name = &container.name.value;
    let image = containers::podman_name(&container.image.value);
    let mut keys = format!(
        "ContainerName={name}\n\
         Image={image}\n\
         Pull=never\n\
         NoNewPrivileges=true\n"
    );
    // Its root read-only (Q-261), unless it says it writes there: Podman
    // then gives it memory of its own at /tmp, /run and /var/tmp, as its
    // `--read-only-tmpfs` does where nothing says otherwise.
    if !container.writes_its_root() {
        keys.push_str("ReadOnly=true\n");
    }
    match (&container.pod, place) {
        (Some(pod), _) => {
            let _ = writeln!(keys, "Pod={}.pod", pod.value);
        }
        (None, Some(place)) => keys.push_str(&placement(config, place)?),
        (None, None) => return Err(unchecked(&format!("the place of {name:?}"))),
    }
    // Its databases (Q-262): the server's socket, read-only -- connecting
    // writes nothing to it -- what it is told of them, as an app is, and
    // the roles declared before it starts.
    let databases: Vec<&str> = container
        .databases
        .iter()
        .map(|used| used.name.value.as_str())
        .collect();
    let mut needs = Vec::new();
    if !databases.is_empty() {
        let _ = writeln!(keys, "Volume={SOCKET}:{SOCKET}:ro");
        for (variable, value) in postgres::told(name, &databases) {
            let _ = writeln!(keys, "Environment={variable}={value}");
        }
        needs.push(format!("{}.service", postgres::DECLARING));
    }
    Ok(systemd::quadlet(
        Quadlet::Container,
        &format!("The container {name}, from {image} (atomos containers)"),
        &needs,
        &keys,
    ))
}

/// Write every file of the units step, and the mount of Podman's own store.
fn configured(step: &Step, image: &mut Rootfs) -> Result<(), Error> {
    for (key, contents) in &step.inputs {
        let Some(path) = key.strip_prefix("file ") else {
            continue;
        };
        systemfile::install(
            image,
            &SystemFile {
                path: path.to_owned(),
                contents: contents.clone(),
                because: "the machine's containers (containers, Q-142)".to_owned(),
            },
        )?;
    }
    systemd::in_memory(
        image,
        GRAPHROOT,
        GRAPHROOT_SHARE,
        "Podman's store of the containers it runs, in memory (atomos containers)",
    )?;
    for unit in step.inputs.get("units").map_or_default(|units| {
        units
            .split(' ')
            .filter(|unit| !unit.is_empty())
            .collect::<Vec<_>>()
    }) {
        systemd::harden(image, &hardened(unit))?;
    }
    Ok(())
}

/// The units Podman's generator makes that run something: one per
/// container, and one per pod, which runs the pod's own container.
fn hardened_units(config: &Config) -> Vec<String> {
    config
        .containers
        .iter()
        .map(|container| format!("{}.service", container.name.value))
        .chain(
            config
                .pods
                .iter()
                .map(|pod| format!("{}-pod.service", pod.name.value)),
        )
        .collect()
}

/// The baseline every unit of atomos's carries, over the unit Podman's
/// generator makes of a container (Q-218), and what Podman needs beyond it:
/// each grant and each lift named with its reason.
fn hardened(unit: &str) -> systemd::Daemon<'_> {
    systemd::Daemon {
        unit,
        because: &[
            "A container, run by root's Podman from the unit its generator makes of the \
             Quadlet file atomos writes (containers, Q-218).",
        ],
        // Podman's own sockets, the network's netlink, and both families a
        // program in an image may listen on.
        families: &["AF_UNIX", "AF_INET", "AF_INET6", "AF_NETLINK"],
        // What Podman, its runtime and the network's helper were measured to
        // need -- each taken away in turn stopped the container -- and the
        // set Podman gives every container, which a program in an image may
        // need in its own user namespace: to give a file away, to drop to
        // another user, to listen below 1024. Measured, a container needed
        // neither CAP_MKNOD nor CAP_NET_RAW nor CAP_AUDIT_WRITE.
        capabilities: &[
            Capability::Administer,
            Capability::ChangeOwner,
            Capability::SwitchUser,
            Capability::OverridePermissions,
            Capability::ManageNetwork,
            Capability::TraceProcesses,
            Capability::ChangeRoot,
            Capability::NarrowCapabilities,
            Capability::FileCapabilities,
            Capability::ActAsOwner,
            Capability::KeepSetId,
            Capability::SignalOthers,
            Capability::BindPrivilegedPort,
        ],
        writes: &["/var/lib/containers", "/run", "/var/tmp"],
        runtime: None,
        state: None,
        devices: &[],
        // Mounting a container's file systems, and setting its hostname:
        // each measured.
        system_calls: &["@mount", "@privileged"],
        lifted: &[
            (
                "RestrictNamespaces",
                "a container is the namespaces Podman makes for it",
            ),
            (
                "ProtectControlGroups",
                "Podman makes each container a control group of its own, below the unit's",
            ),
            (
                "ProtectKernelTunables",
                "the runtime sets the container's own sysctls, ping_group_range among them",
            ),
            (
                "ProcSubset",
                "the runtime reads /proc/sys/kernel/cap_last_cap, which a /proc of processes \
                 alone does not have",
            ),
            (
                "ProtectKernelLogs",
                "a container's /proc is mounted anew, which the kernel refuses in a user \
                 namespace where anything of /proc is hidden, as /proc/kmsg is",
            ),
            (
                "ProtectHostname",
                "the runtime gives the container its own hostname",
            ),
            (
                "TemporaryFileSystem",
                "Podman's locks are in /dev/shm, shared by every Podman on the machine: one \
                 of the unit's own would have two Podmans hold one lock each",
            ),
            (
                "MemoryDenyWriteExecute",
                "it would bind every program in every image, which is somebody else's \
                 software, a runtime that compiles while it runs among them",
            ),
        ],
    }
}

/// How long Podman's short names for a layer are.
const SHORT: usize = 26;

/// A range of the machine's ids a container's own are: its first, and how
/// many. A container's id `n` is the machine's `first + n`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Range {
    /// The machine's id a container's root is.
    pub first: u32,
    /// How many ids it has.
    pub size: u32,
}

/// The store, as its images are added to it.
#[derive(Debug, Default)]
pub struct Store {
    /// Each layer's record, by its name.
    layers: BTreeMap<String, Layer>,
    /// Each image's record, by its id.
    images: BTreeMap<String, Image>,
}

/// What `layers.json` says of a layer.
#[derive(Debug, Clone)]
struct Layer {
    /// When its image was made, as the image says.
    created: Option<String>,
    /// What its files hold, in bytes: what Podman shows as the image's size.
    size: u64,
    /// The users that own something in it, as the image names them.
    uids: BTreeSet<u32>,
    /// And the groups.
    gids: BTreeSet<u32>,
    /// The range its files are in; none for the image's own ids.
    range: Option<Range>,
}

/// What `images.json` says of an image, and its big data.
#[derive(Debug)]
struct Image {
    /// What the first reference that named it resolved to.
    digest: String,
    /// Every reference that names it, made whole.
    names: Vec<String>,
    /// Its layers: the first is the image's top layer, the others the copies
    /// Podman lists as mapped.
    layers: Vec<String>,
    /// When it was made.
    created: Option<String>,
    /// Its configuration, by digest.
    config: (String, Vec<u8>),
    /// Each document served for it, by digest.
    documents: Vec<(String, Vec<u8>)>,
    /// The image's own manifest's digest.
    manifest: String,
}

impl Store {
    /// A store with no image in it.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Put an image's files into the store, once for each range of ids a
    /// container runs it in -- once as the image has them, for none -- and
    /// remember what to say of it.
    ///
    /// An image a reference already named -- two tags of one image -- gets
    /// the name, and only a range not yet written is.
    ///
    /// # Errors
    ///
    /// [`Error`]: a path the image cannot hold, or a file owned by an id past
    /// a range.
    pub fn add(
        &mut self,
        image: &mut Rootfs,
        pulled: Pulled,
        ranges: &[Range],
    ) -> Result<(), Error> {
        // Whom it runs as is the accounts step's, not the store's: Podman
        // reads it out of the configuration, which goes in as it is.
        let Pulled {
            name,
            documents,
            config,
            created,
            folded,
            files,
            user: _,
        } = pulled;
        let id = hex_of(&config.0).to_owned();
        let wanted: Vec<Option<Range>> = if ranges.is_empty() {
            vec![None]
        } else {
            ranges.iter().copied().map(Some).collect()
        };
        let mut layers = Vec::with_capacity(wanted.len());
        for range in wanted {
            let layer = layer_id(&folded, range);
            if !self.layers.contains_key(&layer) {
                let mut record = written(image, (&name, &layer), &files, range)?;
                record.created.clone_from(&created);
                self.layers.insert(layer.clone(), record);
            }
            layers.push(layer);
        }
        let known = self.images.entry(id).or_insert_with(|| Image {
            digest: documents
                .first()
                .map_or_default(|(digest, _)| digest.clone()),
            names: Vec::new(),
            layers: Vec::new(),
            created,
            config,
            documents: Vec::new(),
            manifest: documents
                .last()
                .map_or_default(|(digest, _)| digest.clone()),
        });
        if !known.names.contains(&name) {
            known.names.push(name);
        }
        for layer in layers {
            if !known.layers.contains(&layer) {
                known.layers.push(layer);
            }
        }
        for document in documents {
            if !known
                .documents
                .iter()
                .any(|(digest, _)| *digest == document.0)
            {
                known.documents.push(document);
            }
        }
        Ok(())
    }

    /// Write what Podman reads of the store: the records of its layers and
    /// images, each image's big data, and the locks.
    ///
    /// # Errors
    ///
    /// [`Error::Tree`] for a path the image cannot hold.
    pub fn finish(self, image: &mut Rootfs) -> Result<(), Error> {
        self.records(image)
            .map_err(|error| Error::tree(ID, "writing the store's records", error))
    }

    /// [`Store::finish`], with the tree's own error.
    fn records(self, image: &mut Rootfs) -> Result<(), PathError> {
        for directory in ["", "/overlay", "/overlay-layers", "/overlay-images"] {
            image.directory(&format!("{STORE}{directory}"), 0o700, Owner::ROOT)?;
        }
        image.directory(&format!("{STORE}/overlay/l"), 0o755, Owner::ROOT)?;
        image.put(
            &format!("{STORE}/overlay-layers/layers.json"),
            Entry::file(self.layers_json(), 0o600),
        )?;
        image.put(
            &format!("{STORE}/overlay-images/images.json"),
            Entry::file(self.images_json(), 0o600),
        )?;
        for lock in ["overlay-layers/layers.lock", "overlay-images/images.lock"] {
            image.put(&format!("{STORE}/{lock}"), Entry::file(Vec::new(), 0o644))?;
        }
        for (id, record) in self.images {
            let directory = format!("{STORE}/overlay-images/{id}");
            image.directory(&directory, 0o700, Owner::ROOT)?;
            for (key, bytes) in record.big_data() {
                image.put(
                    &format!("{directory}/{}", big_data_file(&key)),
                    Entry::file(bytes.to_vec(), 0o600),
                )?;
            }
        }
        Ok(())
    }

    /// `layers.json`.
    fn layers_json(&self) -> Vec<u8> {
        let records: Vec<String> = self
            .layers
            .iter()
            .map(|(id, layer)| {
                let mut out = format!("{{\"id\":{}", quoted(id));
                if let Some(created) = &layer.created {
                    let _ = write!(out, ",\"created\":{}", quoted(created));
                }
                let _ = write!(
                    out,
                    ",\"diff-digest\":{},\"diff-size\":{},\"uidset\":{},\"gidset\":{}",
                    quoted(&format!("sha256:{id}")),
                    layer.size,
                    numbers(&layer.uids),
                    numbers(&layer.gids)
                );
                if let Some(range) = layer.range {
                    let map = format!(
                        "[{{\"container_id\":0,\"host_id\":{},\"size\":{}}}]",
                        range.first, range.size
                    );
                    let _ = write!(out, ",\"uidmap\":{map},\"gidmap\":{map}");
                }
                out.push('}');
                out
            })
            .collect();
        format!("[{}]\n", records.join(",")).into_bytes()
    }

    /// `images.json`.
    fn images_json(&self) -> Vec<u8> {
        let records: Vec<String> = self
            .images
            .iter()
            .map(|(id, image)| {
                let big = image.big_data();
                let listed = |each: &dyn Fn(&str, &[u8]) -> String| -> String {
                    big.iter()
                        .map(|(key, bytes)| each(key, bytes))
                        .collect::<Vec<String>>()
                        .join(",")
                };
                let names: Vec<String> = image.names.iter().map(|name| quoted(name)).collect();
                let (top, mapped) = image.layers.split_first().map_or(("", &[][..]), |(top, rest)| (top.as_str(), rest));
                let mut out = format!(
                    "{{\"id\":{},\"digest\":{},\"names\":[{}],\"layer\":{}",
                    quoted(id),
                    quoted(&image.digest),
                    names.join(","),
                    quoted(top)
                );
                if !mapped.is_empty() {
                    let mapped: Vec<String> = mapped.iter().map(|layer| quoted(layer)).collect();
                    let _ = write!(out, ",\"mapped-layers\":[{}]", mapped.join(","));
                }
                let _ = write!(
                    out,
                    ",\"big-data-names\":[{}],\"big-data-sizes\":{{{}}},\"big-data-digests\":{{{}}}",
                    listed(&|key, _| quoted(key)),
                    listed(&|key, bytes| format!("{}:{}", quoted(key), bytes.len())),
                    listed(&|key, _| format!("{}:{}", quoted(key), quoted(&image.digest_of(key))))
                );
                if let Some(created) = &image.created {
                    let _ = write!(out, ",\"created\":{}", quoted(created));
                }
                out.push('}');
                out
            })
            .collect();
        format!("[{}]\n", records.join(",")).into_bytes()
    }
}

impl Image {
    /// Its big data, by key, in the order Podman lists it: the configuration,
    /// each document served for the image, and the image's own manifest under
    /// the name Podman reads it by.
    fn big_data(&self) -> Vec<(String, &[u8])> {
        let mut out = vec![(self.config.0.clone(), self.config.1.as_slice())];
        for (digest, bytes) in &self.documents {
            out.push((format!("manifest-{digest}"), bytes.as_slice()));
        }
        if let Some((_, bytes)) = self
            .documents
            .iter()
            .find(|(digest, _)| *digest == self.manifest)
        {
            out.push(("manifest".to_owned(), bytes.as_slice()));
        }
        out
    }

    /// The digest of what a big data key holds.
    fn digest_of(&self, key: &str) -> String {
        if key == "manifest" {
            return self.manifest.clone();
        }
        key.strip_prefix("manifest-").unwrap_or(key).to_owned()
    }
}

/// A layer's name: the folded tree's, its last eight digits the first id of
/// the range its files are in.
fn layer_id(folded: &str, range: Option<Range>) -> String {
    match range {
        None => folded.to_owned(),
        Some(range) => format!("{}{:08x}", folded.get(..56).unwrap_or(folded), range.first),
    }
}

/// One copy of the image's files, below a layer's `diff`, in a range of ids,
/// with its short name: what its record says of it but when it was made.
fn written(
    image: &mut Rootfs,
    (name, id): (&str, &str),
    files: &[(String, Entry)],
    range: Option<Range>,
) -> Result<Layer, Error> {
    let layer = format!("{STORE}/overlay/{id}");
    let diff = format!("{layer}/diff");
    // A hard link names its file as the image keys it, with no slash first.
    let linked = diff.trim_start_matches('/');
    let mut record = Layer {
        created: None,
        size: 0,
        uids: BTreeSet::new(),
        gids: BTreeSet::new(),
        range,
    };
    // Where the range puts an id of the image's, or why it cannot.
    let shifted = |path: &str, id: u32| -> Result<u32, Error> {
        let Some(range) = range else {
            return Ok(id);
        };
        if id >= range.size {
            return Err(Error::Unsupported {
                module: ID,
                problem: format!(
                    "the image {name} gives /{path} to the id {id}, past the {} ids a container \
                     is given: an image whose ids are that large cannot run in a user namespace \
                     of its own",
                    range.size
                ),
            });
        }
        Ok(range.first + id)
    };
    let tree = |error| Error::tree(ID, format!("writing the image {name}"), error);
    image.directory(&layer, 0o700, Owner::ROOT).map_err(tree)?;
    // The image's own top directory, where its layers say what it is; a
    // directory root owns, readable by all, where they do not.
    let root = files
        .iter()
        .find(|(path, _)| path.is_empty())
        .map_or_else(|| Entry::directory(0o755), |(_, entry)| entry.clone());
    // Every other name of a file after the file: a hard link names what is
    // already there, and its name may sort before its file's.
    let named = |(path, entry): &&(String, Entry)| {
        !path.is_empty() && !matches!(entry.content, Content::HardLink(_))
    };
    let linking = |(_, entry): &&(String, Entry)| matches!(entry.content, Content::HardLink(_));
    let ordered = files
        .iter()
        .filter(named)
        .chain(files.iter().filter(linking))
        .map(|(path, entry)| (path.clone(), entry.clone()));
    // A directory a layer did not write out is still the image's, its
    // root's: made here, in the range, rather than by the tree, which would
    // give it to the machine's root -- whom a container in a range of its own
    // sees as nobody.
    let listed: BTreeSet<&str> = files.iter().map(|(path, _)| path.as_str()).collect();
    let mut made: BTreeSet<String> = BTreeSet::new();
    for (path, entry) in std::iter::once((String::new(), root)).chain(ordered) {
        for (at, _) in path.match_indices('/') {
            let above = &path[..at];
            if !listed.contains(above) && made.insert(above.to_owned()) {
                let owner = shifted(above, 0)?;
                image
                    .put(
                        &format!("{diff}/{above}"),
                        Entry::directory(0o755).owned_by(Owner::user(owner, owner)),
                    )
                    .map_err(tree)?;
            }
        }
        let mut entry = entry;
        record.uids.insert(entry.owner.uid);
        record.gids.insert(entry.owner.gid);
        entry.owner = Owner::user(
            shifted(&path, entry.owner.uid)?,
            shifted(&path, entry.owner.gid)?,
        );
        match &mut entry.content {
            Content::File(bytes) => record.size += bytes.len() as u64,
            Content::HardLink(target) => *target = format!("{linked}/{target}"),
            Content::Directory | Content::Symlink(_) => {}
        }
        let at = if path.is_empty() {
            diff.clone()
        } else {
            format!("{diff}/{path}")
        };
        image.put(&at, entry).map_err(tree)?;
    }
    let short = short_name(id);
    image
        .put(&format!("{layer}/link"), Entry::file(short.clone(), 0o644))
        .map_err(tree)?;
    image
        .link(
            &format!("{STORE}/overlay/l/{short}"),
            &format!("../{id}/diff"),
        )
        .map_err(tree)?;
    Ok(record)
}

/// The short name of a layer: as Podman makes one, 26 characters of base 32
/// -- of the layer's name rather than of chance, so that two builds write
/// the same store. Of the name's last sixteen bytes, which hold the range:
/// two copies of one image differ there and nowhere else.
fn short_name(id: &str) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let bytes: Vec<u8> = (0..id.len() / 2)
        .filter_map(|at| u8::from_str_radix(id.get(at * 2..at * 2 + 2)?, 16).ok())
        .collect();
    let mut out = String::with_capacity(SHORT);
    let (mut buffer, mut bits) = (0u32, 0u32);
    for byte in &bytes[bytes.len().saturating_sub(16)..] {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
        }
    }
    // The last three bits, as base 32 ends: in a character of their own.
    if bits > 0 {
        out.push(char::from(ALPHABET[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

/// The file a big data key is kept in: the key itself where it is made of
/// lower-case letters, digits and dots, and otherwise `=` and the key in
/// base 64 -- as Podman names them.
fn big_data_file(key: &str) -> String {
    let plain = !key.is_empty()
        && key
            .bytes()
            .all(|byte| byte == b'.' || byte.is_ascii_digit() || byte.is_ascii_lowercase());
    if plain {
        return key.to_owned();
    }
    format!("={}", base64(key.as_bytes()))
}

/// Standard base 64, padded.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let joined = chunk.iter().enumerate().fold(0u32, |all, (at, byte)| {
            all | (u32::from(*byte) << (16 - 8 * at))
        });
        for at in 0..4 {
            if at <= chunk.len() {
                out.push(char::from(
                    ALPHABET[((joined >> (18 - 6 * at)) & 63) as usize],
                ));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// A digest's hexadecimal part.
fn hex_of(digest: &str) -> &str {
    digest.split_once(':').map_or(digest, |(_, hex)| hex)
}

/// A JSON string.
fn quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for character in text.chars() {
        match character {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            control if u32::from(control) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(control));
            }
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

/// A JSON list of numbers.
fn numbers(set: &BTreeSet<u32>) -> String {
    let all: Vec<String> = set.iter().map(ToString::to_string).collect();
    format!("[{}]", all.join(","))
}

#[cfg(test)]
mod tests {
    //! The store as Podman reads it: what each file says, and where. That
    //! Podman reads it is the oracle's (`tests/containers.rs`).

    use std::collections::BTreeMap;

    use atomos_modulekit::Rootfs;
    use atomos_modulekit::images::Pulled;
    use atomos_modulekit::rootfs::{Content, Entry, Owner};

    use super::{Range, STORE, Store, base64, big_data_file, files, quoted, runs_as, short_name};

    /// What an image's configuration folds to, its last eight digits other
    /// than a range's.
    const FOLDED: &str = "1dd0767852b92a5883db7566a4aafc7b1570241693d18d414db52f0a5e5e5e5e";

    /// A small image: a program with another name, sorting before it, and a
    /// file another account's group owns.
    fn pulled(name: &str) -> Pulled {
        let linked = Entry {
            content: Content::HardLink("bin/sh".to_owned()),
            mode: 0o755,
            owner: Owner::ROOT,
            xattrs: BTreeMap::new(),
        };
        Pulled {
            name: name.to_owned(),
            documents: vec![
                ("sha256:aa".to_owned(), b"an index".to_vec()),
                ("sha256:bb".to_owned(), b"a manifest".to_vec()),
            ],
            config: ("sha256:cc".to_owned(), b"{}".to_vec()),
            created: Some("2026-10-21T00:00:00Z".to_owned()),
            user: String::new(),
            folded: FOLDED.to_owned(),
            files: vec![
                ("bin".to_owned(), Entry::directory(0o755)),
                ("bin/also".to_owned(), linked),
                ("bin/sh".to_owned(), Entry::file(b"#!".to_vec(), 0o755)),
                ("etc".to_owned(), Entry::directory(0o755)),
                (
                    "etc/shadow".to_owned(),
                    Entry::file(b"root:*:".to_vec(), 0o640).owned_by(Owner::user(0, 42)),
                ),
            ],
        }
    }

    /// A store of the image, in the ranges given, with each reference.
    fn stored(names: &[(&str, &[Range])]) -> Rootfs {
        let mut image = Rootfs::new();
        let mut store = Store::new();
        for (name, ranges) in names {
            store.add(&mut image, pulled(name), ranges).expect("added");
        }
        store.finish(&mut image).expect("finished");
        image
    }

    fn text(image: &Rootfs, path: &str) -> String {
        String::from_utf8(image.read(path).expect("written").to_vec()).expect("text")
    }

    const RANGE: Range = Range {
        first: 0x0010_0000,
        size: 65_536,
    };

    #[test]
    fn the_layer_is_recorded_with_its_size_its_ids_and_its_range() {
        let image = stored(&[("docker.io/library/a:1", &[RANGE])]);
        let layer = "1dd0767852b92a5883db7566a4aafc7b1570241693d18d414db52f0a00100000";
        assert_eq!(
            text(&image, &format!("{STORE}/overlay-layers/layers.json")),
            format!(
                "[{{\"id\":\"{layer}\",\"created\":\"2026-10-21T00:00:00Z\",\
                 \"diff-digest\":\"sha256:{layer}\",\"diff-size\":9,\"uidset\":[0],\
                 \"gidset\":[0,42],\"uidmap\":[{{\"container_id\":0,\"host_id\":1048576,\
                 \"size\":65536}}],\"gidmap\":[{{\"container_id\":0,\"host_id\":1048576,\
                 \"size\":65536}}]}}]\n"
            )
        );
    }

    #[test]
    fn the_image_is_recorded_with_its_big_data_and_every_name() {
        // Two references to one image: one record, two names.
        let image = stored(&[
            ("docker.io/library/a:1", &[RANGE]),
            ("docker.io/library/a:one", &[RANGE]),
        ]);
        let layer = "1dd0767852b92a5883db7566a4aafc7b1570241693d18d414db52f0a00100000";
        assert_eq!(
            text(&image, &format!("{STORE}/overlay-images/images.json")),
            format!(
                "[{{\"id\":\"cc\",\"digest\":\"sha256:aa\",\
                 \"names\":[\"docker.io/library/a:1\",\"docker.io/library/a:one\"],\
                 \"layer\":\"{layer}\",\"big-data-names\":[\"sha256:cc\",\
                 \"manifest-sha256:aa\",\"manifest-sha256:bb\",\"manifest\"],\
                 \"big-data-sizes\":{{\"sha256:cc\":2,\"manifest-sha256:aa\":8,\
                 \"manifest-sha256:bb\":10,\"manifest\":10}},\"big-data-digests\":{{\
                 \"sha256:cc\":\"sha256:cc\",\"manifest-sha256:aa\":\"sha256:aa\",\
                 \"manifest-sha256:bb\":\"sha256:bb\",\"manifest\":\"sha256:bb\"}},\
                 \"created\":\"2026-10-21T00:00:00Z\"}}]\n"
            )
        );
        // Each piece of big data, in the file Podman looks for it in.
        for (file, contents) in [
            ("manifest", "a manifest"),
            (&format!("={}", base64(b"sha256:cc"))[..], "{}"),
            (
                &format!("={}", base64(b"manifest-sha256:aa"))[..],
                "an index",
            ),
        ] {
            assert_eq!(
                text(&image, &format!("{STORE}/overlay-images/cc/{file}")),
                contents
            );
        }
    }

    #[test]
    fn the_files_are_in_the_range_and_a_link_names_its_own_copy() {
        let other = Range {
            first: 0x0011_0000,
            size: 65_536,
        };
        let image = stored(&[("docker.io/library/a:1", &[RANGE, other])]);
        let images = text(&image, &format!("{STORE}/overlay-images/images.json"));
        let second = "1dd0767852b92a5883db7566a4aafc7b1570241693d18d414db52f0a00110000";
        assert!(
            images.contains(&format!("\"mapped-layers\":[\"{second}\"]")),
            "{images}"
        );
        let diff = format!("{STORE}/overlay/{second}/diff");
        let shadow = image.entry(&format!("{diff}/etc/shadow")).expect("there");
        assert_eq!(shadow.owner, Owner::user(0x0011_0000, 0x0011_0000 + 42));
        // A hard link names its file as the tree keys it, with no slash first.
        assert_eq!(
            image
                .entry(&format!("{diff}/bin/also"))
                .map(|entry| &entry.content),
            Some(&Content::HardLink(format!(
                "{}/bin/sh",
                diff.trim_start_matches('/')
            )))
        );
        let root = image.entry(&diff).expect("the image's top");
        assert_eq!(root.owner, Owner::user(0x0011_0000, 0x0011_0000));
    }

    #[test]
    fn each_copy_has_a_short_name_of_its_own() {
        // The two names differ in their last eight digits alone, and the
        // short name is what an overlay mount is given: one name for two
        // copies ran the second container from the first's files.
        let image = stored(&[(
            "docker.io/library/a:1",
            &[
                RANGE,
                Range {
                    first: RANGE.first + 0x1_0000,
                    size: 65_536,
                },
            ],
        )]);
        let mut shorts = Vec::new();
        for range in ["00100000", "00110000"] {
            let layer = format!("{}{range}", &FOLDED[..56]);
            let short = text(&image, &format!("{STORE}/overlay/{layer}/link"));
            assert_eq!(short.len(), 26);
            assert!(
                short
                    .bytes()
                    .all(|byte| byte.is_ascii_uppercase() || (b'2'..=b'7').contains(&byte))
            );
            assert_eq!(
                image
                    .entry(&format!("{STORE}/overlay/l/{short}"))
                    .map(|entry| &entry.content),
                Some(&Content::Symlink(format!("../{layer}/diff")))
            );
            shorts.push(short);
        }
        assert_ne!(shorts[0], shorts[1]);
        assert_eq!(short_name(&format!("{}00100000", &FOLDED[..56])), shorts[0]);
    }

    #[test]
    fn a_directory_no_layer_wrote_out_is_the_ranges_root_s() {
        // A layer may name a file and not the directory it is in; the tree
        // would make that directory the machine's root's.
        let mut pulled = pulled("docker.io/library/a:1");
        pulled.files.push((
            "opt/tool/run".to_owned(),
            Entry::file(b"#!".to_vec(), 0o755),
        ));
        let mut image = Rootfs::new();
        let mut store = Store::new();
        store.add(&mut image, pulled, &[RANGE]).expect("added");
        let diff = format!("{STORE}/overlay/{}{:08x}/diff", &FOLDED[..56], RANGE.first);
        for directory in ["opt", "opt/tool"] {
            let made = image.entry(&format!("{diff}/{directory}")).expect("made");
            assert_eq!(made.content, Content::Directory, "{directory}");
            assert_eq!(
                made.owner,
                Owner::user(RANGE.first, RANGE.first),
                "{directory}"
            );
        }
    }

    #[test]
    fn an_id_past_the_range_is_refused_with_its_path() {
        let mut image = Rootfs::new();
        let mut pulled = pulled("docker.io/library/a:1");
        pulled.files.push((
            "etc/far".to_owned(),
            Entry::file(Vec::new(), 0o644).owned_by(Owner::user(70_000, 0)),
        ));
        let Err(error) = Store::new().add(&mut image, pulled, &[RANGE]) else {
            panic!("an id past the range was taken");
        };
        let said = error.to_string();
        assert!(
            said.contains("/etc/far") && said.contains("70000"),
            "{said}"
        );
    }

    #[test]
    fn without_a_range_the_files_are_as_the_image_owns_them() {
        let image = stored(&[("docker.io/library/a:1", &[])]);
        let diff = format!("{STORE}/overlay/{FOLDED}/diff");
        let shadow = image.entry(&format!("{diff}/etc/shadow")).expect("there");
        assert_eq!(shadow.owner, Owner::user(0, 42));
        let layers = text(&image, &format!("{STORE}/overlay-layers/layers.json"));
        assert!(!layers.contains("uidmap"), "{layers}");
    }

    #[test]
    fn a_key_of_plain_characters_is_its_own_file_name_and_any_other_is_encoded() {
        assert_eq!(big_data_file("manifest"), "manifest");
        assert_eq!(big_data_file("v1.2"), "v1.2");
        assert_eq!(
            big_data_file("sha256:ab"),
            format!("={}", base64(b"sha256:ab"))
        );
        assert_eq!(
            big_data_file("Manifest"),
            format!("={}", base64(b"Manifest"))
        );
    }

    #[test]
    fn base_64_is_rfc_4648_s() {
        // RFC 4648's own test vectors.
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(plain.as_bytes()), encoded, "{plain:?}");
        }
    }

    #[test]
    fn an_image_runs_as_root_where_it_says_no_one_and_as_whom_it_names() {
        // Root where the configuration says no one; a number as it is; a
        // name as the image's own /etc/passwd numbers it -- a group after a
        // colon is not asked.
        let mut pulled = pulled("docker.io/library/a:1");
        pulled.files.push((
            "etc/passwd".to_owned(),
            Entry::file(
                b"root:x:0:0::/root:/bin/sh\nnginx:x:101:101::/nonexistent:/bin/false\n".to_vec(),
                0o644,
            ),
        ));
        for (user, id) in [
            ("", 0),
            ("0", 0),
            ("1000", 1000),
            ("1000:1000", 1000),
            ("nginx", 101),
            ("nginx:nginx", 101),
        ] {
            pulled.user = user.to_owned();
            assert_eq!(runs_as(&pulled), Ok(id), "{user:?}");
        }
    }

    #[test]
    fn an_image_that_runs_as_someone_it_cannot_number_is_refused_saying_whom() {
        let mut pulled = pulled("docker.io/library/a:1");
        pulled.user = "app".to_owned();
        let said = runs_as(&pulled).expect_err("no /etc/passwd");
        assert!(
            said.contains("\"app\"") && said.contains("/etc/passwd"),
            "{said}"
        );
        pulled.files.push((
            "etc/passwd".to_owned(),
            Entry::file(b"root:x:0:0::/root:/bin/sh\n".to_vec(), 0o644),
        ));
        let said = runs_as(&pulled).expect_err("not in it");
        assert!(said.contains("does not name"), "{said}");
        pulled.user = "70000".to_owned();
        let said = runs_as(&pulled).expect_err("past the range");
        assert!(said.contains("70000") && said.contains("65536"), "{said}");
    }

    /// A configuration as the schema reads it, which nothing has checked.
    fn unchecked(yaml: &str) -> atomos_config::Config {
        serde_saphyr::from_str(&format!("name: gw\n{yaml}")).expect("a configuration")
    }

    #[test]
    fn a_configuration_the_check_refuses_is_refused_and_not_written() {
        for (yaml, what) in [
            // A container on a network the configuration does not have.
            (
                "containers:\n  - name: whoami\n    image: docker.io/traefik/whoami:v1.10\n    \
                 network: pods\n",
                "the network \"pods\"",
            ),
            // A container network whose address is none.
            (
                "networks:\n  - name: pods\n    role: provider\n    address: nowhere\ncontainers:\n  - name: \
                 whoami\n    image: docker.io/traefik/whoami:v1.10\n    network: pods\n",
                "the address of \"pods\"",
            ),
            // A container in no pod and on no network.
            (
                "containers:\n  - name: whoami\n    image: docker.io/traefik/whoami:v1.10\n",
                "the place of \"whoami\"",
            ),
        ] {
            let refused = files(&unchecked(yaml)).expect_err(what);
            assert!(
                refused
                    .to_string()
                    .contains(&format!("{what} is not as the check holds it to be")),
                "{what}: {refused}"
            );
        }
    }

    #[test]
    fn a_string_is_written_as_json_reads_it_back() {
        // serde_json, which writes none of the store, is the reader.
        for text in [
            "",
            "docker.io/library/redis:7",
            "a \"quoted\" name",
            "back\\slash",
            "line\nbreak\tand\u{1}control\u{1f}",
            "\u{7f} and \u{e9} pass as they are",
        ] {
            let written = quoted(text);
            assert_eq!(
                serde_json::from_str::<String>(&written).expect("JSON"),
                text,
                "{written}"
            );
            assert!(written.bytes().all(|byte| byte >= 0x20), "{written:?}");
        }
    }
}
