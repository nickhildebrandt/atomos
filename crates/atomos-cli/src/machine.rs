// SPDX-License-Identifier: Apache-2.0

//! A configuration bound to the machine it runs on (Q-052, Q-119).
//!
//! Here because this is the one crate that reads both files: the configuration
//! says what each network is, the settings which socket it is on, and
//! [`atomos_settings::profiles`] -- the function the installer will call on the
//! machine -- makes the files that bind them.
//!
//! A configuration may say the socket itself, as `socket:` on a network and
//! `bonds:` beside them, when every machine it builds has the same ones
//! (Q-119). Those bindings are settings like a file's: they are put together
//! with the file's, when there is one, and held to the settings' one set of
//! rules -- the socket rule, a socket in one bond -- rather than to a second copy
//! of it. A network is bound in one place: the configuration or the file.

use atomos_config::error::{Anchor, Contradiction, Error, Location};
use atomos_config::machine::{Bonded, Machine, Profile, Subsystem};
use atomos_config::schema::networks::{Addressing, Carried, Role};
use atomos_config::schema::{Config, at};
use atomos_error::Context as _;
use atomos_gettext::Message;
use atomos_settings::{Address, Bond, Declared, Mode, Peer, Settings, Tunnel, Wiring, Wlan};

/// A count of a pool's disks.
const DISKS: Message = Message::counted("%s disk", "%s disks");

/// The settings an image is built with: what the configuration binds itself,
/// what the settings file binds, or both -- or nothing, when neither binds
/// anything.
///
/// Without a file, what the configuration binds makes settings of their own:
/// the machine's name from the configuration, and its wiring.
///
/// # Errors
///
/// A [`Error`] at the line of the configuration the binding is wrong
/// at: a network bound in both places, a bond declared in both, or a binding
/// the settings' rules refuse.
pub(crate) fn settings_for(
    path: &str,
    config: &Config,
    file: Option<&Settings>,
) -> Result<Option<Settings>, Error> {
    let (bonds, networks) = own(config);
    let from_a_file = file.is_some();
    let Some(mut settings) = file.cloned().or_else(|| {
        (!networks.is_empty() || !bonds.is_empty()).then(|| Settings {
            hostname: Some(config.host_name().to_owned()),
            bonds: Vec::new(),
            networks: Vec::new(),
            pools: Vec::new(),
            layout: None,
        })
    }) else {
        return Ok(None);
    };
    for wiring in &networks {
        if settings
            .networks
            .iter()
            .any(|bound| bound.network == wiring.network)
        {
            return Err(refused(
                path,
                config,
                &format!(
                    "the network {:?} is bound here and in the settings",
                    wiring.network
                ),
                Some(&wiring.network),
                "one place per network (Q-119): leave its `socket:` out of this file, or its \
                 entry out of the settings' `networks`",
            ));
        }
    }
    for bond in &bonds {
        if settings.bond(&bond.name).is_some() {
            return Err(refused(
                path,
                config,
                &format!(
                    "the bond {:?} is declared here and in the settings",
                    bond.name
                ),
                Some(&bond.name),
                "one place per bond: declare it in one of the two",
            ));
        }
    }
    settings.bonds.extend(bonds);
    settings.networks.extend(networks);
    // With the image's declarations: a socket with no network untagged is one
    // only PPPoE sessions use, which only the image says (Q-121). And the name
    // only where it is the file's: one the configuration gave is held to the
    // configuration's rules, which it has passed.
    let declared = declared(config);
    let checked = if from_a_file {
        settings.check_with(&declared)
    } else {
        settings.check_bindings_with(&declared)
    };
    checked.map_err(|error| {
        refused(
            path,
            config,
            &atomos_error::said(&error),
            named(&error),
            "the sockets a configuration names are held to the same rules as a settings file's",
        )
    })?;
    Ok(Some(settings))
}

/// What the configuration binds itself: its bonds, and its networks that
/// have a `socket`.
fn own(config: &Config) -> (Vec<Bond>, Vec<Wiring>) {
    let bonds = config
        .bonds
        .iter()
        .map(|bond| Bond {
            name: bond.name.value.clone(),
            mode: mode(bond.mode.value),
            sockets: bond
                .sockets
                .iter()
                .map(|socket| socket.value.clone())
                .collect(),
        })
        .collect();
    let networks = config
        .networks
        .iter()
        .filter_map(|network| {
            let socket = network.socket.as_ref()?;
            Some(Wiring {
                network: network.name.value.clone(),
                socket: socket.value.clone(),
                tagged: network.tagged.as_ref().is_some_and(|tagged| tagged.value),
            })
        })
        .collect();
    (bonds, networks)
}

/// The settings' mode for a configuration's: the same modes, each by its
/// own name, which `the_modes_a_configuration_writes_are_the_settings_modes`
/// holds to the same words.
fn mode(written: atomos_config::schema::bonds::Mode) -> Mode {
    use atomos_config::schema::bonds::Mode as Written;
    match written {
        Written::Lacp => Mode::Lacp,
        Written::ActiveBackup => Mode::ActiveBackup,
        Written::BalanceRr => Mode::BalanceRr,
        Written::BalanceXor => Mode::BalanceXor,
        Written::BalanceTlb => Mode::BalanceTlb,
        Written::BalanceAlb => Mode::BalanceAlb,
    }
}

/// The network, bond or socket a refusal is about, by the name it gives.
fn named(error: &atomos_settings::Error) -> Option<&str> {
    use atomos_settings::Error;
    match error {
        Error::Unusable { value, .. } => Some(value),
        Error::Twice { name, .. } | Error::BondLikeANetwork { name } => Some(name),
        Error::TooFewSockets { bond, .. } | Error::IdleBond { bond } => Some(bond),
        Error::SocketTwice { socket, .. } | Error::NoNativeNetwork { socket, .. } => Some(socket),
        Error::TwoNativeNetworks { second, .. } => Some(second),
        _ => None,
    }
}

/// A binding refused at the line of the configuration that says it: the
/// network, bond or socket by that name, or the first binding there is.
fn refused(path: &str, config: &Config, problem: &str, name: Option<&str>, remedy: &str) -> Error {
    let said: Option<(Location, &str)> = name
        .and_then(|name| {
            config
                .networks
                .iter()
                .find(|network| network.name.value == name)
                .and_then(|network| network.socket.as_ref())
                .map(|port| (at(port), "networks.socket"))
                .or_else(|| {
                    config
                        .bonds
                        .iter()
                        .find(|bond| bond.name.value == name)
                        .map(|bond| (at(&bond.name), "bonds.name"))
                })
                .or_else(|| {
                    config
                        .networks
                        .iter()
                        .filter_map(|network| network.socket.as_ref())
                        .chain(config.bonds.iter().flat_map(|bond| &bond.sockets))
                        .find(|port| port.value == name)
                        .map(|port| (at(port), "networks.socket"))
                })
        })
        .or_else(|| {
            config
                .networks
                .iter()
                .find_map(|network| network.socket.as_ref())
                .map(|port| (at(port), "networks.socket"))
        });
    let (location, field) = said.unwrap_or((at(&config.name), "name"));
    Contradiction {
        path: path.to_owned(),
        problem: problem.to_owned(),
        primary: Anchor {
            file: None,
            location,
            field: field.to_owned(),
            note: "bound here".to_owned(),
        },
        related: Vec::new(),
        remedy: remedy.to_owned(),
    }
    .at()
}

/// The networks nobody binds, on a machine nothing will install: a stateless
/// image comes up with every network it declares or is not built (Q-119).
///
/// # Errors
///
/// A [`Error`] at the first network nothing binds, naming them all.
pub(crate) fn every_network_is_bound(
    path: &str,
    config: &Config,
    settings: Option<&Settings>,
) -> Result<(), Error> {
    if config.is_persistent() {
        return Ok(());
    }
    // A WireGuard network of its own is on no socket by what it is.
    let unbound: Vec<&atomos_config::schema::networks::Network> = config
        .networks
        .iter()
        .filter(|network| !config.is_tunnel(network))
        .filter(|network| {
            !settings.is_some_and(|settings| {
                settings
                    .networks
                    .iter()
                    .any(|wiring| wiring.network == network.name.value)
            })
        })
        .collect();
    let Some(first) = unbound.first() else {
        return Ok(());
    };
    let names: Vec<&str> = unbound
        .iter()
        .map(|network| network.name.value.as_str())
        .collect();
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "{} bound to no socket, and this image is stateless",
            if names.len() == 1 {
                format!("the network {} is", names[0])
            } else {
                format!("the networks {} are", names.join(", "))
            }
        ),
        primary: Anchor {
            file: None,
            location: at(&first.name),
            field: "networks.name".to_owned(),
            note: "declared, and nowhere bound".to_owned(),
        },
        related: Vec::new(),
        remedy: format!(
            "nothing installs a stateless image, so nothing would bind it later: give each a \
             `socket:` here -- the PCI slot its card is in, as udev names it \
             (`pci-0000:00:10.0`), which every machine of a class has alike, or for a single \
             machine its card's hardware address -- or build and validate with `--settings` \
             naming {}, whose `networks` bind each to its socket",
            settings_file(config)
        ),
    }
    .at())
}

/// The settings file `--settings` would bind the machine `config` describes
/// by, as a remedy names it: the one whose `hostname` is its name, or -- for
/// a class's device, whose settings name none -- the one without a
/// `hostname`, given where the class alone is built ([`crate::assignment`]).
fn settings_file(config: &Config) -> String {
    match config.device_of() {
        Some(_) => "its settings file, which has no `hostname` as a class's device's has none, \
                    with the class alone"
            .to_owned(),
        None => format!(
            "the settings file whose `hostname` is {}",
            config.host_name()
        ),
    }
}

/// The refusal of a build for a test of the machine `config` describes,
/// called `display`, as [`bound`] bound it, where a network of it is bound
/// to no socket -- an installed machine's that neither its file nor a
/// settings file binds, which its installer binds on the machine (Q-052,
/// Q-119). A test boots a machine only with each network on the card or
/// radio that carries it, and refuses one it does not know the card of
/// (`testing::plan::wires`): refused here, before the build, with
/// which file and which field would bind it. The networks are read as the
/// test reads them, from the networks file the image carries
/// ([`atomos_config::expectations::wire::networks`]).
///
/// # Errors
///
/// The refusal, where a network is bound to no socket; a networks file
/// that cannot be written or read back.
pub(crate) fn unbound_for_a_test(
    display: &str,
    config: &Config,
) -> Result<(), atomos_error::Error> {
    use atomos_config::expectations::wire;
    let written = wire::networks(config).context("writing the networks file")?;
    let bindings = wire::bindings(&written).context("reading the networks file back")?;
    let unbound: Vec<&str> = bindings
        .iter()
        .filter(|binding| binding.socket.is_none())
        .map(|binding| binding.network.as_str())
        .collect();
    let Some((first, more)) = unbound.split_first() else {
        return Ok(());
    };
    let (them, it) = if more.is_empty() {
        (format!("the network {first} is"), "it")
    } else {
        (format!("the networks {} are", unbound.join(", ")), "them")
    };
    Err(atomos_error::Error::message(format!(
        "{display}: {them} bound to no socket -- on the machine its installer binds {it} -- and a \
         test boots a machine only with each network on the card or radio that carries it, so \
         it would not boot this one: give `--settings` {}, whose `networks` bind each to its \
         socket, or each a `socket:` at its entry in {display}",
        settings_file(config)
    )))
}

/// The refusal of the settings file given for the machine `display`
/// describes, where it leaves a network the machine declares unbound -- said
/// of the file by the context around it -- with which of the file's fields
/// binds it, or the configuration's own. Any other refusal as it is; and
/// without a file (`from_a_file` false) there is none of this kind, as only a
/// file's bindings have to bind every network.
fn unbound_in(error: atomos_error::Error, display: &str, from_a_file: bool) -> atomos_error::Error {
    match (
        error.downcast_ref::<atomos_settings::Unbound>(),
        from_a_file,
    ) {
        (Some(atomos_settings::Unbound::NotBound(network)), true) => {
            atomos_error::Error::message(format!(
                "the network {network} is declared, and the settings do not say which socket it is \
             on: every network is bound, or the machine comes up without it -- bind it in their \
             `networks` (`- network: {network}` with the `socket:` it is on), or by a `socket:` \
             at its entry in {display}"
            ))
        }
        _ => error,
    }
}

/// The configuration `config` bound to the machine it is built for
/// (Q-052, Q-119): by the sockets it names itself, by the settings file at
/// `file` -- or, where none is given, by the settings derived of a single
/// virtual machine ([`Config::derived_settings`], roadmap M11.8) -- or both;
/// and, for a stateless image, every network or none; for the atomos
/// Network Manager's preview (decision 0338), whose plan is written whole at
/// the build, every network. The last part of the one binding every command
/// that derives claims makes ([`crate::claiming::bound`]), so that what a
/// build of the files would refuse, validating them refuses too.
///
/// A file given binds in place of the settings derived, which the
/// configuration then no longer carries: what the build writes beside the
/// image is what bound it.
///
/// # Errors
///
/// A settings file that does not read or fit the configuration, a network
/// bound twice, a stateless image's network bound nowhere
/// ([`every_network_is_bound`]), or bindings the settings' rules refuse --
/// each at its line; bound, more places than the XDP ingress program's
/// table holds ([`atomos_config::ingress::room`]); and, for the preview, a
/// machine with no network to plan, one bound by nothing, or one with what
/// the preview does not hold yet ([`held_by_the_preview`]).
pub(crate) fn bound(
    display: &str,
    config: &mut Config,
    file: Option<&std::path::Path>,
) -> Result<(), atomos_error::Error> {
    let previewed = Subsystem::of(config) == Subsystem::AtomosNetworkManager;
    if previewed && file.is_none() && config.networks.is_empty() {
        return Err(atomos_error::Error::message(format!(
            "{display}: --network-manager-preview has the atomos Network Manager own the \
             machine's networks by its plan, and it declares none"
        )));
    }
    let named = Some(naming(config));
    let file = file
        .map(|path| crate::reading::settings_read(path, named).map(|settings| (path, settings)))
        .transpose()?;
    if let Some((path, settings)) = &file {
        file_fits(path, config, settings)?;
        config.derived_settings = None;
    }
    let derived = config.derived_settings.clone();
    let given = file
        .as_ref()
        .map(|(_, settings)| settings)
        .or(derived.as_ref());
    let settings = settings_for(display, config, given)?;
    every_network_is_bound(display, config, settings.as_ref())?;
    let Some(settings) = settings else {
        if previewed {
            return Err(atomos_error::Error::message(format!(
                "{display}: --network-manager-preview writes the network plan at the build, \
                 every network bound, and the configuration names no socket and was handed no \
                 settings: name each network's socket, or give --settings"
            )));
        }
        return Ok(());
    };
    // With a file or settings derived, or on a machine nothing installs,
    // every network is bound now; otherwise those the configuration leaves
    // are the installer's -- but the preview's, whose plan no installer
    // writes.
    let every = given.is_some() || !config.is_persistent() || previewed;
    // Said of the file where one binds, of the cards derived where they do,
    // else of the configuration's own sockets -- whose bindings its schema
    // has held to the profiles' rules already.
    let whose = match (&file, &derived) {
        (Some((path, _)), _) => format!("{display} for the machine in {}", path.display()),
        (None, Some(_)) => format!("{display} on the cards derived for it"),
        (None, None) => format!("{display} on the sockets it names"),
    };
    bind(config, &settings, every)
        .map_err(|error| unbound_in(error, display, file.is_some()))
        .context(whose)?;
    // Bound, the cards of the machine's bonds are known: each is a place the
    // ingress program judges a network at.
    atomos_config::ingress::room(display, config)?;
    if previewed {
        held_by_the_preview(display, config)?;
    }
    Ok(())
}

/// A machine bound for the atomos Network Manager's preview (decision
/// 0338), refused where it has what the preview neither builds nor claims
/// yet, each named with the row that builds it in the atomos Network
/// Manager: an address taken by a lease and a machine that asks whoever
/// answers -- both learnt by the engines' leases (roadmap M21.6) -- and a
/// VLAN arriving tagged, a bond, a PPPoE session, a wireless network, a
/// `WireGuard` access, a link between sites (Q-274) or a dynamic name
/// (M21.10 on). A test of one before
/// would ask what the image has not: NetworkManager, or a lease nothing
/// takes.
///
/// # Errors
///
/// The first of them the machine has, named with its row.
fn held_by_the_preview(display: &str, config: &Config) -> Result<(), atomos_error::Error> {
    use atomos_config::schema::dns::Resolution;
    use atomos_config::schema::networks::Network;

    let machine = config.machine.as_ref();
    let leases = "roadmap M21.6";
    let later = "roadmap M21.10 on";
    let not_yet = [
        (
            config
                .networks
                .iter()
                .any(|network| matches!(network.address.value, Addressing::Dhcp)),
            "an address taken by a lease",
            leases,
        ),
        (
            matches!(
                config.resolution(),
                Resolution::Assigned | Resolution::Absent
            ),
            "a machine that asks whoever answers on its networks",
            leases,
        ),
        (
            machine.is_some_and(|machine| !machine.tagged.is_empty()),
            "a network arriving tagged",
            later,
        ),
        (
            machine.is_some_and(|machine| !machine.bonds.is_empty()),
            "a bond of sockets",
            later,
        ),
        (
            config.networks.iter().any(Network::dials),
            "a PPPoE session",
            later,
        ),
        (
            config.networks.iter().any(|network| network.wifi.is_some()),
            "a wireless network",
            later,
        ),
        (!config.wireguard.is_empty(), "a WireGuard access", later),
        (!config.links.is_empty(), "a link between sites", later),
        (config.dyndns.is_some(), "a dynamic name", later),
    ];
    match not_yet.iter().find(|(has, ..)| *has) {
        Some((_, what, row)) => Err(atomos_error::Error::message(format!(
            "{display}: --network-manager-preview cannot hold {what} yet: the atomos Network \
             Manager builds it with a later row ({row}), and NetworkManager, which would, is not \
             in the image"
        ))),
        None => Ok(()),
    }
}

/// Bind the configuration to the machine these settings describe.
///
/// With a settings file every network is bound, or the machine comes up
/// without one; without a file the configuration binds what it can name, and
/// the networks it leaves are the installer's.
pub(crate) fn bind(
    config: &mut Config,
    settings: &Settings,
    every: bool,
) -> Result<(), atomos_error::Error> {
    // A WireGuard network of its own is on no socket, so it is bound
    // whichever networks the settings put where (Q-132).
    let declared: Vec<Declared> = declared(config)
        .into_iter()
        .filter(|network| {
            every
                || matches!(network.address, Address::Tunnel(_))
                || settings
                    .networks
                    .iter()
                    .any(|wiring| wiring.network == network.name)
        })
        .collect();
    // The settings' name, or -- for a class's device, whose settings name
    // none -- the class's as the image writes it, `kiosk-????????`, which
    // `atomos-init` fills from the machine ID at boot (Q-273).
    let hostname = settings
        .hostname
        .clone()
        .unwrap_or_else(|| config.host_name().to_owned());
    let named = Settings {
        hostname: Some(hostname.clone()),
        ..settings.clone()
    };
    // The files of the subsystem that owns the machine's links, and of it
    // alone (decision 0338): NetworkManager's keyfiles, or the network plan.
    let profiles = match Subsystem::of(config) {
        Subsystem::NetworkManager => atomos_settings::profiles(&declared, &named)?,
        Subsystem::AtomosNetworkManager => {
            let country =
                atomos_network_plan::Country::of_domain(&atomos_config::country::of(config).code)?;
            atomos_settings::plan_files(&declared, &config.vetoes(), &named, country)?
        }
    };
    let bound = declared
        .iter()
        .map(|network| network.name.clone())
        .collect();
    config
        .bind(Machine {
            hostname,
            profiles: profiles
                .into_iter()
                .map(|file| Profile {
                    path: file.path,
                    mode: file.mode,
                    contents: file.contents,
                })
                .collect(),
            bound,
            tagged: settings
                .networks
                .iter()
                .filter(|wiring| wiring.tagged)
                .map(|wiring| wiring.network.clone())
                .collect(),
            bonds: settings
                .networks
                .iter()
                .filter(|wiring| !wiring.tagged)
                .filter_map(|wiring| {
                    settings.bond(&wiring.socket).map(|bond| Bonded {
                        network: wiring.network.clone(),
                        mode: bond.mode.kernel().to_owned(),
                        sockets: bond.sockets.clone(),
                    })
                })
                .collect(),
            sockets: settings
                .networks
                .iter()
                .map(|wiring| (wiring.network.clone(), wiring.socket.clone()))
                .collect(),
        })
        .context("the machine")
}

/// The settings at `path` of a machine of the project installed, and what
/// the installation calls it: their name, or -- for a device of the class
/// `entry`, whose image names it at boot from the machine ID the
/// installation makes -- the class's. Held to who names it by the build.
///
/// # Errors
///
/// A settings file that cannot be read, or that contradicts itself.
pub(crate) fn installed(
    path: &std::path::Path,
    entry: &str,
) -> Result<(Settings, String), atomos_error::Error> {
    let settings = crate::reading::settings_read(path, None)?;
    let called = settings
        .hostname
        .clone()
        .unwrap_or_else(|| entry.to_owned());
    Ok((settings, called))
}

/// Who names the machine `config` describes (round 15, a single machine or a
/// class, rule 4): a single machine its settings, and a class's device its
/// image, at boot -- so that a class's settings, which carry the device's
/// wiring and disks, carry no name that would be one device's in the image
/// every device boots.
pub(crate) fn naming(config: &Config) -> atomos_settings::Naming {
    if config.device_of().is_some() {
        return atomos_settings::Naming::ByItsImage;
    }
    atomos_settings::Naming::Itself
}

/// A settings file held to the one rule that needs the image, before what the
/// configuration binds is put beside it: what is wrong with the file alone is
/// said of the file, at its own name, rather than of a line of the
/// configuration.
///
/// # Errors
///
/// What the file's bindings do not satisfy, naming the file.
pub(crate) fn file_fits(
    path: &std::path::Path,
    config: &Config,
    file: &Settings,
) -> Result<(), atomos_error::Error> {
    file.check_with(&declared(config))
        .with_context(|| format!("{}, for this configuration", path.display()))
}

/// Every network the configuration declares, as the profiles need it: what it
/// is, without where.
fn declared(config: &Config) -> Vec<Declared> {
    let carried = config.carried();
    config
        .networks
        .iter()
        .map(|network| Declared {
            name: network.name.value.clone(),
            address: match (tunnel_of(config, &carried, network), network.address.value) {
                (Some(tunnel), _) => Address::Tunnel(tunnel),
                (None, Addressing::Dhcp) => Address::Dhcp,
                (None, Addressing::Pppoe) => Address::Pppoe {
                    username: network
                        .pppoe
                        .as_ref()
                        .map_or_default(|pppoe| pppoe.username.value.clone()),
                    authentication: network
                        .pppoe
                        .as_ref()
                        .map_or_default(atomos_config::schema::networks::Pppoe::methods),
                    entry: network
                        .pppoe
                        .as_ref()
                        .map_or_default(|pppoe| pppoe.password.value.entry().to_owned()),
                    renewal: network
                        .pppoe
                        .as_ref()
                        .map_or_default(atomos_config::schema::networks::Pppoe::renewal),
                },
                (None, Addressing::Fixed(address)) => Address::Manual(address.to_string()),
            },
            vlan: network.vlan.as_ref().map(|vlan| vlan.value),
            // A network this machine runs is never its way out.
            way_out: network.role.value == Role::Consumer && network.reaches_internet().is_some(),
            // Its place among several ways out (Q-272).
            place: place(network),
            gateway: network
                .gateway
                .as_ref()
                .map(|gateway| gateway.value.clone()),
            resolvers: config
                .profile_resolver(network)
                .map(str::to_owned)
                .into_iter()
                .collect(),
            wlan: network.wifi.as_ref().map(|wifi| Wlan {
                ssid: wifi.ssid.value.clone(),
                entry: wifi.passphrase.value.entry().to_owned(),
            }),
            joined: beside(config, &carried, network),
        })
        .chain(config.links.iter().map(|link| linked(&carried, link)))
        .collect()
}

/// The place of `network` among several ways out (Q-272): the metric its
/// `priority` derives, its routing table, and its rules' priorities -- none
/// for a machine's one way out.
fn place(network: &atomos_config::schema::networks::Network) -> Option<atomos_settings::Place> {
    use atomos_config::schema::networks::{RULE_IN_ITS_PLACE, RULE_MARKED, RULE_NEIGHBOURS};
    let (metric, table) = (network.route_metric()?, network.route_table()?);
    let priority = u32::from(network.priority.as_ref()?.value);
    Some(atomos_settings::Place {
        metric,
        table,
        neighbours: RULE_NEIGHBOURS + priority,
        marked: RULE_MARKED + priority,
        in_its_place: RULE_IN_ITS_PLACE + priority,
    })
}

/// A link between sites, as the profiles need it (Q-274): a tunnel of its
/// own, named by the link, whose one peer is the other end -- by the public
/// half the build read of it, the networks it provides, and where it is
/// reached where this end dials it.
fn linked(carried: &[Carried], link: &atomos_config::project::LinkEnd) -> Declared {
    Declared {
        name: link.name.clone(),
        address: Address::Tunnel(Tunnel {
            interface: link.name.clone(),
            address: link.address.clone(),
            port: link.port,
            entry: link.entry.clone(),
            peers: vec![Peer {
                public: link.peer.key.clone().unwrap_or_default(),
                allowed: link.peer.carries.clone(),
                endpoint: link.peer.endpoint.clone(),
                keepalive: link.keepalive,
            }],
            to: Some(link.peer.name.clone()),
            carries: Carried::of(carried, &link.name),
        }),
        vlan: None,
        way_out: false,
        place: None,
        gateway: None,
        resolvers: Vec::new(),
        wlan: None,
        joined: None,
    }
}

/// A `WireGuard` network of its own, as the profiles need it: the access that
/// makes it one, with its key the vault's `wireguard_<network>` (Q-132).
/// None for any other network.
fn tunnel_of(
    config: &Config,
    carried: &[Carried],
    network: &atomos_config::schema::networks::Network,
) -> Option<Tunnel> {
    if !config.is_tunnel(network) {
        return None;
    }
    // A network of the VPN's own is one this machine runs, at the address
    // its configuration fixes.
    access(
        config,
        carried,
        network,
        network.name.value.clone(),
        network.address.value.fixed()?,
    )
}

/// The tunnel beside a network with a wire that an access joins: an
/// interface of its own, with the machine's address on the network and no
/// more -- the network's prefix is the wire's. None for any other network.
fn beside(
    config: &Config,
    carried: &[Carried],
    network: &atomos_config::schema::networks::Network,
) -> Option<Tunnel> {
    let interface = config.beside(network)?;
    access(
        config,
        carried,
        network,
        interface,
        network.address.value.fixed()?.alone(),
    )
}

/// The access to `network`, as the profiles need it, on `interface`.
fn access(
    config: &Config,
    carried: &[Carried],
    network: &atomos_config::schema::networks::Network,
    interface: String,
    address: atomos_config::schema::networks::Fixed,
) -> Option<Tunnel> {
    let access = config
        .wireguard
        .iter()
        .find(|access| access.network.value == network.name.value)?;
    Some(Tunnel {
        // The settings file holds it as text.
        address: address.to_string(),
        port: access.port_or_default(),
        entry: format!("wireguard_{}", network.name.value),
        peers: access
            .peers
            .value
            .iter()
            .map(|peer| Peer::device(peer.public_key(), &peer.address.value))
            .collect(),
        to: None,
        carries: Carried::of(carried, &interface),
        interface,
    })
}

/// What [`check`] says it checked: the file, and no configuration.
pub(crate) const ALONE: &str = "the settings file alone; name a configuration to check it against";

/// `atomos validate --settings <file>` with no configuration named, in a
/// project's directory too: read a settings file and say what it binds --
/// and that it was checked alone ([`ALONE`]). A configuration named with
/// it is bound by it as the build binds it ([`bound`]), which `validate`
/// does instead.
///
/// What it says is the shape of the machine rather than the file's own text:
/// somebody checking a file they wrote by hand wants to know what it *means*,
/// and the file is right there to read.
///
/// # Errors
///
/// `--expectations` or `--plan` asked (`shown`), which a file alone has
/// neither of; a file that does not read or contradicts itself.
pub(crate) fn check(
    path: &std::path::Path,
    (expectations, plan): (bool, bool),
    output: &atomos_output::Output,
) -> Result<(), atomos_error::Error> {
    if !(!expectations && !plan) {
        return Err(atomos_error::Error::message(format!(
            "--{} lists what a build of a configuration expects and does, and {} is a settings \
         file alone: name the configuration it is for",
            if expectations { "expectations" } else { "plan" },
            path.display()
        )));
    }
    let route = output.route(format!("Check {}", path.display()));
    let reading = route.add("Read settings and check them for contradictions");
    route.plan();
    let settings = route.run(reading, || crate::reading::settings_read(path, None))?;
    output.summary(&summarised(path, &settings));
    Ok(())
}

/// [`check`] of each settings file of `paths`, each by itself, as
/// `atomos validate --settings <file>...` checks them with no configuration
/// named: every file checked, whatever became of the one before, and each
/// refusal said -- the last returned, the others said before it.
///
/// # Errors
///
/// The last file's refusal, where any file is refused.
pub(crate) fn checked_each(
    paths: &[std::path::PathBuf],
    shown: (bool, bool),
    output: &atomos_output::Output,
) -> Result<(), atomos_error::Error> {
    let mut refused: Vec<atomos_error::Error> = paths
        .iter()
        .filter_map(|path| check(path, shown, output).err())
        .collect();
    let last = refused.pop();
    for error in &refused {
        crate::reading::failed(output, error);
    }
    last.map_or(Ok(()), Err)
}

/// What the settings `settings`, read from `path`, bind: the shape of the
/// machine, as [`check`] says it.
fn summarised(path: &std::path::Path, settings: &Settings) -> atomos_output::Summary {
    let mut summary = atomos_output::Summary::new("Settings usable");
    summary.row(["File", &path.display().to_string()]);
    summary.row(["Checked", ALONE]);
    summary.row([
        "Hostname",
        settings
            .hostname
            .as_deref()
            .unwrap_or("none: a device of a class, named by its image at boot"),
    ]);
    match &settings.layout {
        Some(layout) => summary.row(["Layout", layout.as_str()]),
        None => summary.row([
            "Layout",
            "none recorded, so no storage was installed against it",
        ]),
    };

    if !settings.bonds.is_empty() {
        summary.section("Bonds");
        let mut table = summary.table(["Bond", "Mode", "Sockets"]);
        for bond in &settings.bonds {
            table.row([
                bond.name.clone(),
                format!("{} ({})", bond.mode.word(), bond.mode.kernel()),
                bond.sockets.join(", "),
            ]);
        }
    }

    summary.section("Networks");
    if settings.networks.is_empty() {
        summary.line("none bound yet");
    }
    let mut table = summary.table(["Network", "Socket", "How"]);
    for wiring in &settings.networks {
        // The socket's own name as well, because that is what a VLAN sits on
        // and the thing somebody is usually checking.
        // A socket that carries a tagged network is named as its untagged
        // network's port, and that network is a link of its own above it
        // (`Settings::carries_vlans`) -- or a PPPoE session dialled over it,
        // which the image decides, so the row says only the name.
        let how = if wiring.tagged {
            match settings.socket_is_called(&wiring.socket) {
                Some(native) => format!(
                    "tagged, on top of {}",
                    atomos_network_plan::pppoe_port(native)
                ),
                // The socket rule's one exception, which the image decides.
                None => "tagged, on a socket with no network of its own: only PPPoE sessions \
                         may be (Q-121), which the image says"
                    .to_owned(),
            }
        } else if settings.carries_vlans(&wiring.socket) {
            format!(
                "untagged beside VLANs, on the {} named {}",
                if settings.bond(&wiring.socket).is_some() {
                    "bond"
                } else {
                    "socket"
                },
                atomos_network_plan::pppoe_port(&wiring.network)
            )
        } else if settings.bond(&wiring.socket).is_some() {
            "untagged, and the bond's device has this name".to_owned()
        } else {
            "untagged, and the socket answers to this name".to_owned()
        };
        table.row([wiring.network.clone(), wiring.socket.clone(), how]);
    }

    summary.section("Pools");
    if settings.pools.is_empty() {
        summary.line("no pool bound yet");
    }
    let mut table = summary.table(["Pool", "How", "Disks"]);
    for pool in &settings.pools {
        let how = if pool.adopt {
            "adopted, not created"
        } else {
            "created here"
        };
        table.row([
            pool.pool.clone(),
            format!("{}, {how}", DISKS.english_counted(pool.disks.len() as u64)),
            pool.disks.join(", "),
        ]);
    }
    summary
}

#[cfg(test)]
mod tests {
    use atomos_config::machine::Subsystem;
    use atomos_settings::{Address, Mode, Peer, Settings, Tunnel, Wlan};

    use super::{bind, declared, every_network_is_bound, settings_for};

    /// The machine `name`, its file `source`, of a project whose file is
    /// `blocks` and then its name and the one entry `name`: a line of
    /// `blocks` is the project file's line.
    fn on(
        blocks: &str,
        name: &str,
        source: &str,
    ) -> Result<atomos_config::schema::Config, atomos_config::error::Error> {
        atomos_config::recommended::machine(
            &format!("{blocks}name: {name}\nmachines:\n  - name: {name}\n    instances: one\n"),
            name,
            source,
        )
    }

    /// A network this machine joins, which the internet is not behind: what
    /// `declared` says of the network, and the lines `bound` of the machine's
    /// on it.
    fn joining(declared: &str, bound: &str) -> atomos_config::schema::Config {
        on(
            &format!("networks:\n  - name: lan\n    internet: none\n{declared}"),
            "gw",
            &format!("networks:\n  - network: lan\n{bound}"),
        )
        .expect("it assembles")
    }

    #[test]
    fn a_link_is_a_tunnel_to_its_other_end_and_no_way_out() {
        let at = atomos_config::error::Location { line: 3, column: 5 };
        let link = atomos_config::project::LinkEnd {
            name: "ber-ham".to_owned(),
            entered: at,
            entry: "wireguard_ber-ham_gw-berlin".to_owned(),
            address: "192.168.38.1/32".to_owned(),
            port: 51820,
            port_at: None,
            sends: vec!["lan-ber".to_owned()],
            keepalive: true,
            peer: atomos_config::project::LinkPeer {
                name: "gw-hamburg".to_owned(),
                named: at,
                address: "192.168.39.1".to_owned(),
                endpoint: Some("198.51.100.30:51820".to_owned()),
                carries: vec!["192.168.39.0/24".to_owned()],
                key: None,
            },
        };
        let carried = [atomos_config::schema::networks::Carried {
            interface: "ber-ham".to_owned(),
            prefixes: vec!["192.168.39.0/24".parse().expect("a prefix")],
            beside: Vec::new(),
        }];
        let declared = super::linked(&carried, &link);
        // Its traffic leaves by the machine's ways out, and is none of them.
        assert!(!declared.way_out && declared.place.is_none());
        let Address::Tunnel(tunnel) = declared.address else {
            panic!("a tunnel: {:?}", declared.address);
        };
        assert_eq!(
            (tunnel.interface.as_str(), tunnel.to.as_deref()),
            ("ber-ham", Some("gw-hamburg"))
        );
        assert_eq!(
            tunnel.peers,
            [Peer {
                public: String::new(),
                allowed: vec!["192.168.39.0/24".to_owned()],
                endpoint: Some("198.51.100.30:51820".to_owned()),
                keepalive: true,
            }]
        );
        // What it routes is what the configuration lists it carries.
        assert_eq!(tunnel.carries, carried[0].prefixes);
    }

    #[test]
    fn the_modes_a_configuration_writes_are_the_settings_modes() {
        for mode in Mode::ALL {
            let config = atomos_config::recommended::alone(
                "gw.atomos.yaml",
                "gw",
                &format!(
                    "bonds:\n  - name: trunk\n    mode: {}\n    sockets: \
                     [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:02]\n",
                    mode.word()
                ),
            )
            .unwrap_or_else(|error| panic!("{}: {}", mode.word(), atomos_error::said(&error)));
            assert_eq!(super::mode(config.bonds[0].mode.value), mode);
        }
    }

    /// A gateway whose uplink is tagged with VLAN 7 on the modem's socket,
    /// bound here: a PPPoE session where `session` says so, with what `rest`
    /// adds to it, and an address by DHCP where not.
    fn dialling(session: bool, rest: &str) -> atomos_config::schema::Config {
        let pppoe = if session {
            "    pppoe:\n      username: isp\n      password: vault:isp\n"
        } else {
            ""
        };
        on(
            "networks:\n  - name: external\n    internet: exposed\n    vlan: 7\n",
            "gw",
            &format!(
                "networks:\n  - network: external\n{pppoe}{rest}    socket: a4:bb:6d:00:1f:09\n    \
                 tagged: true\n{}",
                if session {
                    "vault:\n  unlock: passphrase\n"
                } else {
                    ""
                }
            ),
        )
        .expect("it assembles")
    }

    #[test]
    fn what_is_wrong_with_a_settings_file_is_said_of_the_file() {
        // A socket that carries only a tagged network that is no PPPoE session:
        // the file's mistake, which the image shows, said at the file's name.
        let config = joining("    vlan: 30\n", "");
        let file = Settings::read(
            "hostname: gw01\nnetworks:\n  - network: lan\n    socket: a4:bb:6d:00:1f:01\n    \
             tagged: true\n",
        )
        .expect("what the file alone cannot tell");
        let said = format!(
            "{:#}",
            super::file_fits(std::path::Path::new("gw01.settings"), &config, &file)
                .expect_err("the port rule")
        );
        assert!(
            said.starts_with("gw01.settings, for this configuration"),
            "{said}"
        );
        assert!(said.contains("none untagged"), "{said}");
    }

    /// REQ: A-7, Q-547's answer -- the methods a configuration admits are
    /// the ones its session's profile is written with. Technique: partition
    /// (the field left out, `pap`). Oracle: the decision's two sets.
    #[test]
    fn the_methods_a_configuration_admits_are_the_settings_methods() {
        use atomos_network_plan::Authentication;
        for (written, methods) in [
            ("", Authentication::Chap),
            ("      authentication: pap\n", Authentication::ChapAndPap),
        ] {
            let config = dialling(true, written);
            assert_eq!(
                declared(&config)[0].address,
                Address::Pppoe {
                    username: "isp".to_owned(),
                    authentication: methods,
                    entry: "isp".to_owned(),
                    renewal: atomos_network_plan::Renewal::Learnt,
                },
                "{written}"
            );
        }
    }

    /// REQ: M21.33, Q-588's Q2 -- when a session is renewed is what its
    /// configuration writes, and the standard where it writes nothing; the
    /// plan the declarations are written into carries it, and the
    /// configuration's vetoes. Technique: partition (the field left out,
    /// `never`, a span, a span across midnight). Oracle: the decision's
    /// three renewals, each a span's minutes counted by hand.
    #[test]
    fn the_renewal_a_configuration_writes_is_its_session_s_in_the_plan() {
        use atomos_network_plan::{Renewal, Span};
        for (written, renewal) in [
            ("", Renewal::Learnt),
            ("      renewal: never\n", Renewal::Never),
            (
                "      renewal: 03:00-05:00\n",
                Renewal::Within(Span::new(180, 300).expect("a span")),
            ),
            (
                "      renewal: 23:30-00:30\n",
                Renewal::Within(Span::new(1410, 30).expect("a span")),
            ),
        ] {
            let config = dialling(true, written);
            let declared = declared(&config);
            let Address::Pppoe { renewal: read, .. } = &declared[0].address else {
                panic!("a session: {:?}", declared[0].address);
            };
            assert_eq!(*read, renewal, "{written}");
            let settings = super::settings_for("gw.atomos.yaml", &config, None)
                .unwrap_or_else(|error| panic!("{written}: {}", atomos_error::said(&error)))
                .expect("bound here");
            let plan = atomos_settings::plan(&declared, &config.vetoes(), &settings, None)
                .unwrap_or_else(|error| panic!("{written}: {}", atomos_error::said(&error)));
            assert_eq!(
                plan.sessions
                    .iter()
                    .map(|session| session.renewal)
                    .collect::<Vec<_>>(),
                [renewal],
                "{written}"
            );
            assert_eq!(plan.vetoes, config.vetoes(), "{written}");
        }
    }

    /// The digest of the facts of `pppoe-password-in-the-clear` of each
    /// network the property dials: the framed digest (domain "atomos finding
    /// facts") of the identifier, the network and
    /// "networks.pppoe.authentication: pap", by an independent
    /// implementation (Python's hashlib over the length-prefixed fields).
    const PAP_DIGESTS: [(&str, &str); 3] = [
        (
            "wan",
            "4a79911c3d00f4064eeda14f50877a2718851d3fe8a1c10126e7ec2a95fdb044",
        ),
        (
            "dsl",
            "dae102af4f5d575ac15ed1f7e2b6bdb788950bb7779d41213f024f64e4edaf81",
        ),
        (
            "fibre",
            "1064f2d310109cb70d50fd4d5c1e729bbe59464b56b2eca61a27a45b5b59a049",
        ),
    ];

    /// The keyfile of each session of `networks` the machine's file
    /// `source` dials, of a project whose networks block is `project`, as a
    /// build writes them -- or why no build writes them: the configuration
    /// refused, or held for a finding it does not acknowledge.
    fn keyfiles_built(
        project: &str,
        networks: &[&str],
        source: &str,
    ) -> Result<Vec<String>, String> {
        let mut config = on(project, "gw", source).map_err(|error| atomos_error::said(&error))?;
        atomos_config::warnings::acknowledged(
            "gw.yaml",
            &atomos_config::expectations::Claimed::new(config.clone()),
        )
        .map_err(|error| atomos_error::said(&error))?;
        let settings = settings_for("gw.yaml", &config, None)
            .map_err(|error| atomos_error::said(&error))?
            .ok_or("no settings of its own")?;
        bind(&mut config, &settings, true).map_err(|error| atomos_error::said(error.as_ref()))?;
        let profiles = &config.machine.as_ref().ok_or("no machine")?.profiles;
        networks
            .iter()
            .map(|network| {
                let path = format!("etc/NetworkManager/system-connections/{network}.nmconnection");
                profiles
                    .iter()
                    .find(|profile| profile.path == path)
                    .map(|profile| profile.contents.clone())
                    .ok_or_else(|| format!("no profile {path}"))
            })
            .collect()
    }

    /// The keyfile of the one session `network` the machine's file `source`
    /// dials, tagged with VLAN 7 -- or None where no build writes one.
    fn keyfile_built(network: &str, source: &str) -> Option<String> {
        keyfiles_built(
            &format!("networks:\n  - name: {network}\n    internet: exposed\n    vlan: 7\n"),
            &[network],
            source,
        )
        .ok()?
        .pop()
    }

    /// REQ: A-7, M4.29, Q-547's answer -- no configuration whose
    /// acknowledgements lack `pppoe-password-in-the-clear` for its network
    /// yields a keyfile that admits PAP, and none yields one that admits
    /// MS-CHAPv2. Technique: combinatorial, every combination of the
    /// network, every word the field may be written as or left out, and an
    /// acknowledgement absent, for another network, with another digest or
    /// for this one. Oracle: the decisions and the acknowledgement as
    /// written (its digest by an independent implementation), never the
    /// writer's output.
    #[test]
    fn no_configuration_admits_pap_unacknowledged_or_ms_chap_v2_ever() {
        let methods = [
            "",
            "pap",
            "chap",
            "ms_chap_v2",
            "ms_chap",
            "ms_chap_v1",
            "eap",
            "eap_md5",
        ];
        let acknowledgements = ["none", "this network", "another network", "another digest"];
        for dialled in [0_usize, 1] {
            for method in methods {
                for acknowledgement in acknowledgements {
                    a_line_admits_what_its_acknowledgements_say(dialled, method, acknowledgement);
                }
            }
        }
    }

    /// The property of
    /// [`no_configuration_admits_pap_unacknowledged_or_ms_chap_v2_ever`] for
    /// one combination: the network [`PAP_DIGESTS`]`[dialled]`, its session's
    /// `method` written (or left out, empty) and its `acknowledgement`.
    fn a_line_admits_what_its_acknowledgements_say(
        dialled: usize,
        method: &str,
        acknowledgement: &str,
    ) {
        let (network, digest) = PAP_DIGESTS[dialled];
        let (other, other_digest) = PAP_DIGESTS[1 - dialled];
        let written = if method.is_empty() {
            String::new()
        } else {
            format!("      authentication: {method}\n")
        };
        let acknowledge = |subject: &str, digest: &str| {
            format!(
                "acknowledge:\n  - warning: pppoe-password-in-the-clear\n    subject: \
                 {subject}\n    digest: {digest}\n    because: the provider takes PAP alone\n"
            )
        };
        let acknowledged = match acknowledgement {
            "this network" => acknowledge(network, digest),
            "another network" => acknowledge(other, other_digest),
            "another digest" => acknowledge(network, other_digest),
            _ => String::new(),
        };
        let source = format!(
            "networks:\n  - network: {network}\n    pppoe:\n      username: isp\n      \
             password: vault:isp\n{written}    socket: a4:bb:6d:00:1f:09\n    tagged: \
             true\nvault:\n  unlock: passphrase\n{acknowledged}"
        );
        let word_acknowledged = acknowledgement == "this network";
        // What builds: CHAP alone, and PAP acknowledged for the network;
        // anything else is refused or held, and writes no keyfile.
        let builds = (method.is_empty() && acknowledgement == "none")
            || (method == "pap" && word_acknowledged);
        let Some(keyfile) = keyfile_built(network, &source) else {
            assert!(!builds, "no keyfile:\n{source}");
            return;
        };
        assert!(builds, "a keyfile:\n{source}");
        // MS-CHAPv2 never, nor MS-CHAPv1 or EAP; CHAP always.
        for refused in [
            "refuse-eap=true\n",
            "refuse-mschap=true\n",
            "refuse-mschapv2=true\n",
        ] {
            assert!(keyfile.contains(refused), "{refused}: {keyfile}");
        }
        assert!(!keyfile.contains("refuse-chap"), "{keyfile}");
        // PAP only with the word acknowledged for this network.
        assert_eq!(
            !keyfile.contains("refuse-pap=true\n"),
            word_acknowledged,
            "{source}\n{keyfile}"
        );
    }

    /// How a generated session reaches its socket: untagged or tagged on a
    /// socket of its own, tagged on a bond of its own, or tagged on the one
    /// bond every such session shares.
    #[derive(Debug, Clone, Copy)]
    enum Binding {
        Untagged,
        Tagged,
        Bonded,
        Shared,
    }

    /// What a generated session's network is acknowledged with: nothing,
    /// `pppoe-password-in-the-clear` for its own facts, or for another
    /// network's facts.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Acknowledged {
        No,
        ForIt,
        WithAnotherDigest,
    }

    /// A generated session: the network [`PAP_DIGESTS`]`[network]`, whether
    /// it writes `pap`, its acknowledgement and its binding.
    #[derive(Debug, Clone, Copy)]
    struct Session {
        network: usize,
        pap: bool,
        acknowledged: Acknowledged,
        binding: Binding,
    }

    /// One to three sessions of distinct networks. Mostly each is
    /// acknowledged as it writes, so that machines of several sessions
    /// build; else by each way of getting it wrong.
    fn sessions() -> impl proptest::strategy::Strategy<Value = Vec<Session>> {
        use proptest::prelude::{Strategy as _, any};
        proptest::sample::subsequence(vec![0_usize, 1, 2], 1..=3).prop_flat_map(|networks| {
            networks
                .into_iter()
                .map(|network| {
                    (any::<bool>(), 0_usize..9, 0_usize..4).prop_map(
                        move |(pap, acknowledged, binding)| Session {
                            network,
                            pap,
                            acknowledged: match acknowledged {
                                0 => Acknowledged::No,
                                1 => Acknowledged::ForIt,
                                2 => Acknowledged::WithAnotherDigest,
                                _ if pap => Acknowledged::ForIt,
                                _ => Acknowledged::No,
                            },
                            binding: [
                                Binding::Untagged,
                                Binding::Tagged,
                                Binding::Bonded,
                                Binding::Shared,
                            ][binding],
                        },
                    )
                })
                .collect::<Vec<_>>()
        })
    }

    /// The project's networks block and the machine's file of `sessions`:
    /// each network a way out in a VLAN of its own, of a place of its own
    /// where there are several, every session's binding as generated, and
    /// the acknowledgements as generated.
    fn machine_of(sessions: &[Session]) -> (String, String) {
        use std::fmt::Write as _;
        let mut project = String::from("networks:\n");
        let mut source = String::from("networks:\n");
        let mut bonds = String::new();
        let mut acknowledge = String::new();
        let mut shared = false;
        for (place, session) in sessions.iter().enumerate() {
            let index = session.network;
            let (network, digest) = PAP_DIGESTS[index];
            let _ = write!(
                project,
                "  - name: {network}\n    internet: exposed\n    vlan: {}\n",
                7 + index
            );
            // Several ways out each take a place (Q-272); one takes none.
            let priority = if sessions.len() > 1 {
                format!("    priority: {}\n", place + 1)
            } else {
                String::new()
            };
            let written = if session.pap {
                "      authentication: pap\n"
            } else {
                ""
            };
            let (socket, tagged) = match session.binding {
                Binding::Untagged => (format!("a4:bb:6d:00:1f:1{index}"), false),
                Binding::Tagged => (format!("a4:bb:6d:00:1f:2{index}"), true),
                Binding::Bonded => {
                    let _ = write!(
                        bonds,
                        "  - name: uplink{index}\n    mode: lacp\n    sockets: \
                         [a4:bb:6d:00:2{index}:01, a4:bb:6d:00:2{index}:02]\n"
                    );
                    (format!("uplink{index}"), true)
                }
                Binding::Shared => {
                    shared = true;
                    ("trunk".to_owned(), true)
                }
            };
            let _ = write!(
                source,
                "  - network: {network}\n    pppoe:\n      username: isp\n      password: \
                 vault:isp\n{written}    socket: {socket}\n    tagged: {tagged}\n{priority}"
            );
            let digest = match session.acknowledged {
                Acknowledged::No => continue,
                Acknowledged::ForIt => digest,
                Acknowledged::WithAnotherDigest => PAP_DIGESTS[(index + 1) % 3].1,
            };
            let _ = write!(
                acknowledge,
                "  - warning: pppoe-password-in-the-clear\n    subject: {network}\n    digest: \
                 {digest}\n    because: the provider takes PAP alone\n"
            );
        }
        source.push_str("vault:\n  unlock: passphrase\n");
        if shared {
            bonds.push_str(
                "  - name: trunk\n    mode: lacp\n    sockets: [a4:bb:6d:00:3f:01, \
                 a4:bb:6d:00:3f:02]\n",
            );
        }
        if !bonds.is_empty() {
            let _ = write!(source, "bonds:\n{bonds}");
        }
        if !acknowledge.is_empty() {
            let _ = write!(source, "acknowledge:\n{acknowledge}");
        }
        (project, source)
    }

    proptest::proptest! {
        // Each case assembles, checks and binds a whole machine of up to
        // three sessions; 64 of them reach every binding and every
        // acknowledgement of each network within a test's time.
        #![proptest_config(atomos_testkit::properties::with_cases(64))]

        /// REQ: A-7, M4.29, Q-547's answer -- on a machine of one to three
        /// PPPoE sessions, each bound untagged, tagged, on a bond of its own
        /// or on one bond they share, every session's keyfile admits PAP
        /// exactly where its own network writes `pap` with
        /// `pppoe-password-in-the-clear` acknowledged for its own facts, and
        /// none admits EAP, MS-CHAPv1 or MS-CHAPv2. Technique: property test
        /// over generated machines. Oracle: the decisions and the
        /// acknowledgements as generated (their digests by an independent
        /// implementation), per network, never the writer's output.
        #[test]
        fn every_session_of_a_machine_admits_pap_only_where_its_own_network_acknowledges_it(
            sessions in sessions()
        ) {
            let (project, source) = machine_of(&sessions);
            let networks: Vec<&str> = sessions
                .iter()
                .map(|session| PAP_DIGESTS[session.network].0)
                .collect();
            // What builds: every session acknowledged as it writes; a word
            // unacknowledged, or an acknowledgement of nothing, holds it.
            let builds = sessions.iter().all(|session| {
                session.acknowledged
                    == if session.pap {
                        Acknowledged::ForIt
                    } else {
                        Acknowledged::No
                    }
            });
            match keyfiles_built(&project, &networks, &source) {
                Err(why) => proptest::prop_assert!(!builds, "{why}\n{project}{source}"),
                Ok(keyfiles) => {
                    proptest::prop_assert!(builds, "a keyfile:\n{project}{source}");
                    for (session, keyfile) in sessions.iter().zip(&keyfiles) {
                        for refused in [
                            "refuse-eap=true\n",
                            "refuse-mschap=true\n",
                            "refuse-mschapv2=true\n",
                        ] {
                            proptest::prop_assert!(keyfile.contains(refused), "{refused}: {keyfile}");
                        }
                        proptest::prop_assert!(!keyfile.contains("refuse-chap"), "{keyfile}");
                        proptest::prop_assert_eq!(
                            !keyfile.contains("refuse-pap=true\n"),
                            session.pap,
                            "{}\n{}{}\n{}",
                            PAP_DIGESTS[session.network].0,
                            project,
                            source,
                            keyfile
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_socket_only_a_session_uses_is_bound_and_any_other_network_alone_tagged_is_not() {
        // Q-121, held where the configuration binds it as well as in a file.
        let settings = settings_for("gw.yaml", &dialling(true, ""), None)
            .expect("a socket only PPPoE uses")
            .expect("settings of its own");
        assert_eq!(settings.socket_is_called("a4:bb:6d:00:1f:09"), None);
        let refused =
            settings_for("gw.yaml", &dialling(false, ""), None).expect_err("the port rule");
        let said = refused.to_string();
        assert!(said.contains("none untagged"), "{said}");
        assert!(
            said.contains("networks.socket"),
            "at the line that says it: {said}"
        );
    }

    #[test]
    fn what_the_configuration_binds_is_settings_of_its_own() {
        let config = joining("", "    socket: pci-0000:03:00.0\n    tagged: false\n");
        let settings = settings_for("gw.yaml", &config, None)
            .expect("checked")
            .expect("something is bound");
        assert_eq!(settings.hostname.as_deref(), Some("gw"));
        assert_eq!(settings.networks[0].socket, "pci-0000:03:00.0");
        assert!(
            settings_for("gw.yaml", &joining("", ""), None)
                .expect("checked")
                .is_none(),
            "nothing bound, no settings"
        );
    }

    #[test]
    fn a_binding_the_settings_rules_refuse_is_refused_at_its_line() {
        // Two networks untagged on one socket: the port rule, at the second.
        let config = on(
            "networks:\n  - name: lan\n    internet: none\n  - name: wan\n    internet: none\n",
            "gw",
            "networks:\n  - network: lan\n    socket: a4:bb:6d:00:1f:01\n    tagged: false\n  - \
             network: wan\n    socket: a4:bb:6d:00:1f:01\n    tagged: false\n",
        )
        .expect("it assembles");
        let said = settings_for("gw.yaml", &config, None)
            .expect_err("refused")
            .to_string();
        assert!(said.starts_with("gw.yaml:6:13: "), "{said}");
        assert!(said.contains("both untagged"), "{said}");
    }

    #[test]
    fn a_network_is_bound_in_the_configuration_or_in_the_settings() {
        let config = joining("", "    socket: a4:bb:6d:00:1f:01\n    tagged: false\n");
        let said = settings_for("gw.yaml", &config, Some(&settings("gw", "lan")))
            .expect_err("bound twice")
            .to_string();
        assert!(said.starts_with("gw.yaml:3:13: "), "{said}");
        assert!(said.contains("here and in the settings"), "{said}");

        // Across the two, the port rule is one rule: lan untagged on the
        // socket the settings put another network on untagged.
        let mut file = settings("gw", "wan");
        file.networks[0].socket = "a4:bb:6d:00:1f:01".to_owned();
        let config = on(
            "networks:\n  - name: lan\n    internet: none\n  - name: wan\n    internet: none\n",
            "gw",
            "networks:\n  - network: lan\n    socket: a4:bb:6d:00:1f:01\n    tagged: false\n  - \
             network: wan\n",
        )
        .expect("it assembles");
        let said = settings_for("gw.yaml", &config, Some(&file))
            .expect_err("two untagged on one socket")
            .to_string();
        assert!(said.contains("both untagged"), "{said}");
    }

    #[test]
    fn a_bond_is_declared_in_the_configuration_or_in_the_settings() {
        let config = joining(
            "",
            "    socket: uplink\n    tagged: false\nbonds:\n  - name: uplink\n    mode: lacp\n    sockets: \
             [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:02]\n",
        );
        // Alone, the configuration's bond is the settings', as it says it.
        let own = settings_for("gw.yaml", &config, None)
            .expect("bound by the configuration")
            .expect("settings");
        assert_eq!(own.bonds.len(), 1, "{own:?}");
        assert_eq!(
            (own.bonds[0].name.as_str(), own.bonds[0].sockets.len()),
            ("uplink", 2)
        );
        // Declared in both, it is refused at the configuration's -- the
        // settings binding the network to it.
        let config = joining(
            "",
            "bonds:\n  - name: uplink\n    mode: lacp\n    sockets: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:02]\n",
        );
        let file = Settings::read(
            "hostname: gw\nbonds:\n  - name: uplink\n    sockets: [52:54:00:12:34:56, \
             52:54:00:12:34:57]\nnetworks:\n  - network: lan\n    socket: uplink\n    \
             tagged: false\n",
        )
        .expect("settings");
        let said = settings_for("gw.yaml", &config, Some(&file))
            .expect_err("declared twice")
            .to_string();
        assert!(
            said.contains("the bond \"uplink\" is declared here and in the settings"),
            "{said}"
        );
    }

    #[test]
    fn a_stateless_image_binds_every_network_or_is_not_built() {
        let config = joining("", "");
        let said = every_network_is_bound("gw.yaml", &config, None)
            .expect_err("unbound")
            .to_string();
        assert!(
            said.starts_with("gw.yaml:2:14: the network lan is bound to no socket"),
            "{said}"
        );
        assert!(said.contains("--settings"), "{said}");
        // The socket a class takes is named first in the remedy: its slot,
        // which every device of the class has alike (benchgate, 2026-12-22;
        // a class refuses a card's hardware address).
        let slot = said
            .find("the PCI slot its card is in")
            .unwrap_or(usize::MAX);
        assert!(
            slot < said.find("hardware address").unwrap_or(0)
                && said.contains("`pci-0000:00:10.0`"),
            "{said}"
        );
        every_network_is_bound("gw.yaml", &config, Some(&settings("gw", "lan")))
            .expect("bound by the settings");
        // With a pool, the installer binds what the configuration leaves.
        let persistent = joining(
            "",
            "pools:\n  - name: data\n    disks: 1\n    datasets:\n      - \
             name: srv\n        path: /srv\n",
        );
        every_network_is_bound("gw.yaml", &persistent, None).expect("the installer's");
    }

    #[test]
    fn a_wireguard_network_of_its_own_is_on_no_socket_and_is_declared_a_tunnel() {
        let config = on(
            "domain: home.arpa\nnetworks:\n  - name: lan\n    internet: exposed\n  - name: vpn\n    \
             range: 10.99.0.0/24\n    wireguard:\n      port: 51821\n      peers:\n        - name: \
             sensor-hall\n          address: 10.99.0.2\n          key: \
             AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
            "gw",
            "networks:\n  - network: lan\n  - network: vpn\n    role: provider\ndns:\n  upstream: \
             [9.9.9.9, 149.112.112.112]\nusers:\n  - name: nick\n    service: false\nvault:\n  unlock: passphrase\n",
        )
        .expect("it assembles");
        every_network_is_bound("gw.yaml", &config, Some(&settings("gw", "lan")))
            .expect("the tunnel needs no socket");
        assert_eq!(
            declared(&config)[1].address,
            Address::Tunnel(Tunnel {
                interface: "vpn".to_owned(),
                address: "10.99.0.1/24".to_owned(),
                port: 51_821,
                entry: "wireguard_vpn".to_owned(),
                peers: vec![Peer::device(
                    "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
                    "10.99.0.2",
                )],
                to: None,
                carries: vec!["10.99.0.0/24".parse().expect("a prefix")],
            })
        );
        // Bound with only the uplink in the settings, the tunnel's profile is
        // made beside it.
        let mut config = config;
        bind(&mut config, &settings("gw", "lan"), false).expect("bound");
        let machine = config.machine.as_ref().expect("a machine");
        assert!(
            machine
                .profiles
                .iter()
                .any(|profile| profile.path
                    == "etc/NetworkManager/system-connections/vpn.nmconnection"),
            "{:?}",
            machine
                .profiles
                .iter()
                .map(|profile| &profile.path)
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_network_with_a_wire_an_access_joins_has_its_tunnel_beside_it() {
        let config = on(
            "domain: home.arpa\nnetworks:\n  - name: wan\n    internet: exposed\n  - name: lan\n    \
             vlan: 10\n    range: 192.168.10.0/24\n    wireguard:\n      peers:\n        - name: \
             branch-office\n          address: 192.168.10.201\n          key: \
             AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
            "gw",
            "networks:\n  - network: wan\n  - network: lan\n    role: provider\ndns:\n  upstream: \
             [9.9.9.9, 149.112.112.112]\nusers:\n  - name: nick\n    service: false\nvault:\n  unlock: passphrase\n",
        )
        .expect("it assembles");
        let declared = declared(&config);
        assert_eq!(declared[0].joined, None, "nothing joins the way out");
        assert_eq!(
            declared[1].address,
            Address::Manual("192.168.10.1/24".to_owned()),
            "the wire is as it was"
        );
        assert_eq!(
            declared[1].joined,
            Some(Tunnel {
                interface: "lan-wg".to_owned(),
                address: "192.168.10.1/32".to_owned(),
                port: 51_820,
                entry: "wireguard_lan".to_owned(),
                peers: vec![Peer::device(
                    "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
                    "192.168.10.201",
                )],
                to: None,
                carries: vec!["192.168.10.201/32".parse().expect("a prefix")],
            })
        );
    }

    /// Verifies: REQ-NET-845 -- the claims' table of each tunnel is the one
    /// the profiles write: the configuration's tunnels are the profiles'
    /// tunnels, and the plan's one function places each by its name.
    /// Technique: differential (`Config::tunnel_routing` against the
    /// tunnels `declared` hands the profiles, placed by
    /// `atomos_network_plan::tunnel_place`). Oracle: the two writers.
    #[test]
    fn each_tunnel_s_table_is_the_same_to_the_claims_and_to_the_profiles() {
        let config = on(
            "domain: home.arpa\nnetworks:\n  - name: wan\n    internet: exposed\n  - name: lan\n    \
             vlan: 10\n    range: 192.168.10.0/24\n    wireguard:\n      peers:\n        - name: \
             branch-office\n          address: 192.168.10.201\n          key: \
             AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n  - name: vpn\n    range: \
             10.99.0.0/24\n    wireguard:\n      port: 51821\n      peers:\n        - name: \
             sensor-hall\n          address: 10.99.0.2\n          key: \
             AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n",
            "gw",
            "networks:\n  - network: wan\n  - network: lan\n    role: provider\n  - network: vpn\n    \
             role: provider\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nusers:\n  - name: \
             nick\n    service: false\nvault:\n  unlock: passphrase\n",
        )
        .expect("it assembles");
        let declared = declared(&config);
        let mut profiled: Vec<&str> = declared
            .iter()
            .flat_map(|network| {
                let own = match &network.address {
                    Address::Tunnel(tunnel) => Some(tunnel),
                    _ => None,
                };
                own.into_iter().chain(network.joined.as_ref())
            })
            .map(|tunnel| tunnel.interface.as_str())
            .collect();
        let tunnelled = config.tunnelled();
        let mut claimed: Vec<&str> = tunnelled
            .iter()
            .map(|tunnel| tunnel.interface.as_str())
            .collect();
        profiled.sort_unstable();
        claimed.sort_unstable();
        assert_eq!(profiled, ["lan-wg", "vpn"]);
        assert_eq!(claimed, profiled);
        for interface in profiled.iter().copied() {
            let place = atomos_network_plan::tunnel_place(profiled.iter().copied(), interface)
                .expect("among them");
            assert_eq!(
                config.tunnel_routing(interface),
                atomos_network_plan::tunnel_routing(place),
                "{interface}"
            );
        }
        assert_eq!(config.tunnel_routing("vpn"), Some((3001, 31_001)));
    }

    fn settings(hostname: &str, network: &str) -> Settings {
        Settings::read(&format!(
            "hostname: {hostname}\nnetworks:\n  - network: {network}\n    socket: \
             52:54:00:12:34:56\n    tagged: false\n"
        ))
        .expect("settings")
    }

    /// The machine `desk` of a project, one or `instances` of it, on a network
    /// it consumes.
    fn desk(instances: &str) -> atomos_config::schema::Config {
        let source = format!(
            "name: office\nsites:\n  - name: here\n    timezone: UTC\nnetworks:\n  - name: \
             lan\n    internet: none\nmachines:\n  - name: desk\n    instances: {instances}\n"
        );
        atomos_config::recommended::machine(&source, "desk", "networks:\n  - network: lan\n")
            .expect("it assembles")
    }

    /// A settings file of `text`, in a directory of the test's own, read as
    /// the build reads it for `config`.
    fn read_for(
        text: &str,
        config: &atomos_config::schema::Config,
    ) -> Result<Settings, atomos_error::Error> {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-settings-")
            .tempdir()
            .expect("a directory of the test's own");
        let path = temporary.path().join("desk.settings.yaml");
        std::fs::write(&path, text).expect("written");
        crate::reading::settings_read(&path, Some(super::naming(config)))
    }

    /// A desk's wiring and its disk, named `hostname` where it is some.
    fn wired(hostname: Option<&str>) -> String {
        format!(
            "{}networks:\n  - network: lan\n    socket: pci-0000:00:10.0\n    tagged: \
             false\npools:\n  - pool: data\n    disks: [S3Z8NB0KA12345]\n    adopt: false\n",
            hostname.map_or_else(String::new, |name| format!("hostname: {name}\n"))
        )
    }

    #[test]
    fn a_class_s_settings_bind_its_wiring_and_name_no_device() {
        // Rule 4: a class's device is named by its image at boot (Q-273), and
        // its settings carry its wiring and disks alone.
        let mut class = desk("many");
        let settings = read_for(&wired(None), &class).expect("a class's wiring and disks");
        assert_eq!(settings.hostname, None);
        assert_eq!(settings.pools[0].disks, ["S3Z8NB0KA12345"]);
        bind(&mut class, &settings, true).expect("bound");
        // Still the class's name, as the image writes it, which the device
        // fills from its machine ID at boot.
        assert_eq!(class.host_name(), "desk-????????");
        assert_eq!(class.device_of(), Some("desk"));
        let machine = class.machine.as_ref().expect("bound to a machine");
        assert!(
            machine
                .profiles
                .iter()
                .any(|profile| profile.contents.contains("desk-????????")),
            "{:?}",
            machine.profiles
        );
    }

    #[test]
    fn an_installation_calls_a_class_s_device_by_its_class_until_it_names_itself() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-installed-")
            .tempdir()
            .expect("a directory of the test's own");
        let path = temporary.path().join("settings.yaml");
        for (hostname, called) in [(None, "desk"), (Some("box"), "box")] {
            std::fs::write(&path, wired(hostname)).expect("written");
            let (settings, said) = super::installed(&path, "desk").expect("read");
            assert_eq!(
                (settings.hostname.as_deref(), said.as_str()),
                (hostname, called)
            );
        }
    }

    #[test]
    fn a_class_s_settings_that_name_a_device_are_refused_at_the_name_s_line() {
        let refused = read_for(
            &format!("# a desk\n{}", wired(Some("desk01"))),
            &desk("many"),
        )
        .expect_err("one device's name in the image every device boots");
        let said = refused.to_string();
        assert!(
            said.contains("desk.settings.yaml:2:11: hostname is \"desk01\""),
            "{said}"
        );
        assert!(said.contains("Leave `hostname` out"), "{said}");
        // A single machine's settings name it, and have to.
        let single = read_for(&wired(Some("desk01")), &desk("one")).expect("its own name");
        assert_eq!(single.hostname.as_deref(), Some("desk01"));
        let unnamed = read_for(&wired(None), &desk("one")).expect_err("a single machine unnamed");
        assert!(
            unnamed.to_string().contains("hostname is not written"),
            "{}",
            atomos_error::said(unnamed.as_ref())
        );
    }

    /// The kiosk `kiosk01`, on an office network the internet reaches.
    fn kiosk() -> atomos_config::schema::Config {
        on(
            "networks:\n  - name: office\n    internet: exposed\n",
            "kiosk01",
            "networks:\n  - network: office\n",
        )
        .expect("it assembles")
    }

    #[test]
    fn a_configuration_is_bound_with_the_profiles_its_networks_become() {
        let mut config = kiosk();
        bind(&mut config, &settings("kiosk01", "office"), true).expect("bound");
        let machine = config.machine.as_ref().expect("a machine");
        let paths: Vec<&str> = machine
            .profiles
            .iter()
            .map(|profile| profile.path.as_str())
            .collect();
        assert_eq!(
            paths,
            [
                "etc/NetworkManager/system-connections/office.nmconnection",
                "etc/systemd/network/10-atomos-office.link",
            ]
        );
    }

    #[test]
    fn a_configuration_bound_for_the_atomos_network_manager_is_bound_with_its_plan_instead() {
        // Requirement: decision 0338 item 2 -- the binding writes the files
        // of the subsystem the configuration is built for: the network plan
        // and the cards' `.link` files in place of NetworkManager's keyfiles.
        // Technique: the same machine, both subsystems. Oracle: the
        // decision's list of files.
        for (subsystem, expected) in [
            (
                Subsystem::NetworkManager,
                [
                    "etc/NetworkManager/system-connections/office.nmconnection",
                    "etc/systemd/network/10-atomos-office.link",
                ],
            ),
            (
                Subsystem::AtomosNetworkManager,
                [
                    "etc/atomos/network-plan.json",
                    "etc/systemd/network/10-atomos-office.link",
                ],
            ),
        ] {
            let mut config = kiosk();
            config.subsystem = subsystem;
            bind(&mut config, &settings("kiosk01", "office"), true).expect("bound");
            let machine = config.machine.as_ref().expect("a machine");
            let paths: Vec<&str> = machine
                .profiles
                .iter()
                .map(|profile| profile.path.as_str())
                .collect();
            assert_eq!(paths, expected, "{subsystem:?}");
        }
    }

    #[test]
    fn a_binding_that_does_not_fit_is_refused_naming_why() {
        let mut config = kiosk();
        let said = format!(
            "{:#}",
            bind(&mut config, &settings("kiosk01", "lab"), true).expect_err("not declared")
        );
        assert!(said.contains("lab"), "{said}");
        assert!(config.machine.is_none());
        // A class's device is named by its image (Q-273): settings that name
        // it otherwise give it two names.
        let mut class = desk("many");
        let said = format!(
            "{:#}",
            bind(&mut class, &settings("desk02", "lan"), true).expect_err("two names")
        );
        assert!(said.contains("desk02"), "{said}");
        assert!(class.machine.is_none());
    }

    #[test]
    fn every_network_is_declared_as_what_it_is() {
        let config = on(
            "domain: home.arpa\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\n    \
             country: DE\nnetworks:\n  - name: private\n    vlan: 10\n    range: 192.168.10.0/24\n  - name: \
             external\n    internet: exposed\n  - name: office\n    internet: none\n    wifi:\n      \
             ssid: Office\n      passphrase: vault:wifi\n",
            "gw",
            "networks:\n  - network: private\n    role: provider\n  - network: external\n    \
             pppoe:\n      username: isp\n      password: vault:isp\n  - network: office\n\
             hardware: [wifi]\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: \
             passphrase\n",
        )
        .expect("it assembles");
        let declared = declared(&config);
        assert_eq!(
            declared[0].address,
            Address::Manual("192.168.10.1/24".to_owned())
        );
        assert_eq!((declared[0].vlan, declared[0].way_out), (Some(10), false));
        assert_eq!(
            declared[1].address,
            Address::Pppoe {
                username: "isp".to_owned(),
                authentication: atomos_network_plan::Authentication::Chap,
                entry: "isp".to_owned(),
                renewal: atomos_network_plan::Renewal::Learnt,
            }
        );
        assert!(declared[1].way_out, "the way out");
        assert_eq!(declared[2].address, Address::Dhcp);
        assert_eq!(
            declared[2].wlan,
            Some(Wlan {
                ssid: "Office".to_owned(),
                entry: "wifi".to_owned(),
            })
        );
        assert!(!declared[2].way_out);
        // Behind somebody else's router, the internet is a way out as well
        // (Q-330): the default route leaves there.
        let behind = on(
            "networks:\n  - name: home\n    internet: outbound\n",
            "desk",
            "networks:\n  - network: home\n",
        )
        .expect("it assembles");
        assert!(super::declared(&behind)[0].way_out, "a way out");
        assert_eq!(super::declared(&behind)[0].resolvers, Vec::<String>::new());
        assert_eq!(super::declared(&behind)[0].place, None, "its only one");
        // Of several, each at the metric, in the table and under the rules
        // its place derives (Q-272).
        let several = on(
            "networks:\n  - name: home\n    internet: outbound\n  - name: lte\n    internet: \
             outbound\n",
            "desk",
            "networks:\n  - network: home\n    priority: 2\n  - network: lte\n    priority: 1\n",
        )
        .expect("it assembles");
        assert_eq!(
            super::declared(&several)
                .iter()
                .map(|network| network.place.as_ref().map(|place| (
                    place.metric,
                    place.table,
                    place.neighbours,
                    place.marked,
                    place.in_its_place
                )))
                .collect::<Vec<_>>(),
            [
                Some((200, 1_002, 33_002, 34_002, 35_002)),
                Some((100, 1_001, 33_001, 34_001, 35_001))
            ]
        );
        // A fixed address there is told no resolver: its `dns` block names
        // the resolvers its own resolver asks, and its profile names none --
        // the machine asks itself.
        let fixed = on(
            "networks:\n  - name: home\n    internet: outbound\n",
            "desk",
            "networks:\n  - network: home\n    address: 192.168.1.20/24\n    gateway: \
             192.168.1.1\ndns:\n  upstream: [192.168.1.1, 9.9.9.9]\n  tls_name: none\n",
        )
        .expect("it assembles");
        assert_eq!(super::declared(&fixed)[0].resolvers, Vec::<String>::new());
        // Where the project runs the network, and the machine has no
        // resolver of its own, its provider's address is the resolver its
        // profile names, which knows the project's names.
        let mut provided = fixed;
        provided.dns = None;
        provided.networks[0].named_by = Some(atomos_config::project::NamedBy {
            address: "192.168.1.1".to_owned(),
            resolver: Some("192.168.1.1".to_owned()),
            entered: atomos_config::error::Location { line: 1, column: 1 },
            also: Vec::new(),

            hardware: None,
            domain: None,
            clock: None,
        });
        assert_eq!(super::declared(&provided)[0].resolvers, ["192.168.1.1"]);
        // A fixed address with no way out and none written is told none.
        let storage = on(
            "networks:\n  - name: storage\n    internet: none\n",
            "files",
            "networks:\n  - network: storage\n    address: 10.0.0.2/24\n",
        )
        .expect("it assembles");
        assert_eq!(super::declared(&storage)[0].resolvers, Vec::<String>::new());
    }

    /// `text` written as the settings file `name` in `directory`: its path.
    fn written(directory: &std::path::Path, name: &str, text: &str) -> std::path::PathBuf {
        let path = directory.join(name);
        std::fs::write(&path, text).expect("written");
        path
    }

    #[test]
    fn a_configuration_is_bound_by_its_own_sockets_or_a_file_as_build_and_validate_bind_it() {
        // Requirement: `atomos build` and `atomos validate` bind by one
        // function (benchgate item 2), each refusal at the file or the line
        // it is about (Q-119). Technique: partition -- nothing to bind, a
        // file that binds, a file the socket rule refuses, a file binding a
        // network the image does not declare, the configuration's own
        // sockets the rule refuses, a stateless image bound nowhere, the
        // configuration's own binding, a single virtual machine bound on the
        // cards derived for it, and a file given in their place
        // (REQ-CONFIG-504). Oracle: the configuration bound or not, by what,
        // and what is said.
        let directory = tempfile::tempdir().expect("a directory");
        let said = |config: &mut atomos_config::schema::Config,
                    file: Option<&std::path::PathBuf>| {
            super::bound("gw.yaml", config, file.map(std::path::PathBuf::as_path)).map_or_else(
                |error| atomos_error::said(error.as_ref()),
                |()| String::new(),
            )
        };
        // Nothing to bind: no network, no file.
        let mut alone = on("", "gw", "").expect("it assembles");
        assert_eq!(said(&mut alone, None), "");
        assert!(alone.machine.is_none());
        // A file that binds the one network.
        let fits = written(
            directory.path(),
            "fits.yaml",
            "hostname: kiosk01\nnetworks:\n  - network: office\n    socket: \
             52:54:00:12:34:56\n    tagged: false\n",
        );
        let mut config = kiosk();
        assert_eq!(said(&mut config, Some(&fits)), "");
        assert!(config.machine.is_some());
        // A file whose tagged network has no socket of its own to sit on.
        let tagged = written(
            directory.path(),
            "tagged.yaml",
            "hostname: kiosk01\nnetworks:\n  - network: office\n    socket: \
             52:54:00:12:34:56\n    tagged: false\n  - network: lab\n    socket: \
             52:54:00:12:34:57\n    tagged: true\n",
        );
        let refused = said(&mut kiosk(), Some(&tagged));
        assert!(
            refused.starts_with(&format!("{}, for this configuration: ", tagged.display()))
                && refused.contains("carries 1 tagged network(s) and none untagged"),
            "{refused}"
        );
        // A file that binds a network the image does not declare.
        let stranger = written(
            directory.path(),
            "stranger.yaml",
            "hostname: kiosk01\nnetworks:\n  - network: office\n    socket: \
             52:54:00:12:34:56\n    tagged: false\n  - network: lab\n    socket: \
             52:54:00:12:34:57\n    tagged: false\n",
        );
        let mut config = kiosk();
        let refused = said(&mut config, Some(&stranger));
        assert!(
            refused.starts_with(&format!(
                "gw.yaml for the machine in {}: ",
                stranger.display()
            )) && refused.contains("lab"),
            "{refused}"
        );
        assert!(config.machine.is_none());
        // The configuration's own sockets, which the socket rule refuses at
        // the second's line: two networks untagged on one.
        let mut config = on(
            "networks:\n  - name: lan\n    internet: none\n  - name: wan\n    internet: none\n",
            "gw",
            "networks:\n  - network: lan\n    socket: a4:bb:6d:00:1f:01\n    tagged: false\n  - \
             network: wan\n    socket: a4:bb:6d:00:1f:01\n    tagged: false\n",
        )
        .expect("it assembles");
        let refused = said(&mut config, None);
        assert!(refused.starts_with("gw.yaml:6:13: "), "{refused}");
        // A stateless image whose network nothing binds.
        let refused = said(&mut kiosk(), None);
        assert!(
            refused.contains("bound to no socket, and this image is stateless"),
            "{refused}"
        );
        // The configuration's own binding, bound.
        let mut config = joining("", "    socket: a4:bb:6d:00:1f:01\n    tagged: false\n");
        assert_eq!(said(&mut config, None), "");
        assert!(config.machine.is_some());
        // A single virtual machine, stateless, given no file: bound on the
        // cards derived for it (roadmap M11.8), every network, and carrying
        // them for the build to write beside its image.
        let runner = || {
            on(
                "networks:\n  - name: office\n    internet: exposed\n",
                "runner",
                "target: vm\nnetworks:\n  - network: office\n",
            )
            .expect("it assembles")
        };
        let mut config = runner();
        let derived = config.derived_settings.clone().expect("derived");
        assert_eq!(said(&mut config, None), "");
        let card = atomos_settings::hardware_address("runner", "runner", "office");
        assert_eq!(
            config.machine.as_ref().expect("bound").sockets,
            [("office".to_owned(), card.clone())]
        );
        assert_eq!(config.derived_settings, Some(derived));
        // Given a file, the file binds in its place, and the settings derived
        // are no longer the machine's: what the build writes is what bound.
        let given = written(
            directory.path(),
            "runner.yaml",
            "hostname: runner\nnetworks:\n  - network: office\n    socket: \
             52:54:00:12:34:56\n    tagged: false\n",
        );
        let mut config = runner();
        assert_eq!(said(&mut config, Some(&given)), "");
        assert_eq!(
            config.machine.as_ref().expect("bound").sockets,
            [("office".to_owned(), "52:54:00:12:34:56".to_owned())]
        );
        assert_eq!(config.derived_settings, None);
    }

    #[test]
    fn a_refusal_of_the_settings_rules_names_the_network_bond_or_socket_it_is_about() {
        // Requirement: a binding the settings' rules refuse is said at the
        // line of what the refusal is about. Technique: one example of each
        // refusal. Oracle: the refusal's own fields.
        use atomos_settings::{Error, Named};
        let cases = [
            (
                Error::Unusable {
                    field: "networks.socket",
                    value: "eth0".to_owned(),
                    expected: "a socket",
                },
                Some("eth0"),
            ),
            (
                Error::Twice {
                    what: Named::Network,
                    name: "lan".to_owned(),
                },
                Some("lan"),
            ),
            (
                Error::BondLikeANetwork {
                    name: "lan".to_owned(),
                },
                Some("lan"),
            ),
            (
                Error::TooFewSockets {
                    bond: "uplink".to_owned(),
                    sockets: 1,
                },
                Some("uplink"),
            ),
            (
                Error::IdleBond {
                    bond: "uplink".to_owned(),
                },
                Some("uplink"),
            ),
            (
                Error::SocketTwice {
                    socket: "a4:bb:6d:00:1f:01".to_owned(),
                    first: "uplink".to_owned(),
                    second: "downlink".to_owned(),
                },
                Some("a4:bb:6d:00:1f:01"),
            ),
            (
                Error::NoNativeNetwork {
                    socket: "a4:bb:6d:00:1f:01".to_owned(),
                    tagged: 1,
                },
                Some("a4:bb:6d:00:1f:01"),
            ),
            (
                Error::TwoNativeNetworks {
                    socket: "a4:bb:6d:00:1f:01".to_owned(),
                    first: "lan".to_owned(),
                    second: "wan".to_owned(),
                },
                Some("wan"),
            ),
            (
                Error::NoDisks {
                    pool: "data".to_owned(),
                },
                None,
            ),
        ];
        for (error, name) in &cases {
            assert_eq!(super::named(error), *name, "{}", atomos_error::said(error));
        }
    }

    #[test]
    fn a_refusal_is_said_at_what_it_names_else_at_the_first_binding_else_at_the_name() {
        // Requirement: a refusal points at a line of the configuration.
        // Technique: partition of what the name is -- a network, a bond, a
        // socket in a bond, nothing the configuration has, none -- and a
        // configuration that binds nothing. Oracle: the location the
        // parser recorded of each, `at`.
        let config = joining(
            "",
            "    socket: uplink\n    tagged: false\nbonds:\n  - name: uplink\n    mode: lacp\n    \
             sockets: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:02]\n",
        );
        let place = |location: atomos_config::error::Location| {
            format!("gw.yaml:{}:{}: ", location.line, location.column)
        };
        let socket = config.networks[0].socket.as_ref().expect("a socket");
        let first = place(super::at(socket));
        for (name, expected) in [
            (Some("lan"), first.clone()),
            (Some("uplink"), place(super::at(&config.bonds[0].name))),
            (
                Some("a4:bb:6d:00:1f:02"),
                place(super::at(&config.bonds[0].sockets[1])),
            ),
            (Some("nothing"), first.clone()),
            (None, first),
        ] {
            let said =
                super::refused("gw.yaml", &config, "a problem", name, "a remedy").to_string();
            assert!(said.starts_with(&expected), "{name:?}: {said}");
        }
        let unbound = joining("", "");
        let said = super::refused("gw.yaml", &unbound, "a problem", None, "a remedy").to_string();
        assert!(said.starts_with(&place(super::at(&unbound.name))), "{said}");
    }

    #[test]
    fn a_settings_file_is_told_as_the_shape_of_the_machine_it_binds() {
        // Requirement: `atomos machine check` says what a file means.
        // Technique: one file with each kind of binding -- a bond with a
        // network untagged beside one tagged, a bond of one network, a
        // socket with a network untagged beside one tagged, one tagged on a
        // socket only sessions use, one untagged on a socket alone -- and of
        // pool, adopted and created; and an empty file. Oracle: the rows
        // said.
        let full = Settings::read(
            "hostname: gw\nlayout: two-disks\nbonds:\n  - name: uplink\n    sockets: \
             [52:54:00:12:34:56, 52:54:00:12:34:57]\n  - name: backup\n    sockets: \
             [52:54:00:12:34:5a, 52:54:00:12:34:5b]\nnetworks:\n  - network: lan\n    socket: \
             uplink\n    tagged: false\n  - network: guest\n    socket: uplink\n    tagged: \
             true\n  - network: stored\n    socket: backup\n    tagged: false\n  - network: \
             external\n    socket: 52:54:00:12:34:58\n    tagged: true\n  - network: dmz\n    \
             socket: 52:54:00:12:34:59\n    tagged: false\n  - network: office\n    socket: \
             52:54:00:12:34:5c\n    tagged: false\n  - network: phones\n    socket: \
             52:54:00:12:34:5c\n    tagged: true\npools:\n  - pool: data\n    disks: [S1]\n    \
             adopt: true\n  - pool: cache\n    disks: [S2, S3]\n    adopt: false\n",
        )
        .expect("settings");
        let said = format!(
            "{:?}",
            super::summarised(std::path::Path::new("gw.settings.yaml"), &full)
        );
        for row in [
            "gw.settings.yaml",
            "two-disks",
            "lacp",
            "untagged beside VLANs, on the bond named lan_port",
            "tagged, on top of lan_port",
            "untagged, and the bond's device has this name",
            "untagged beside VLANs, on the socket named office_port",
            "tagged, on top of office_port",
            "tagged, on a socket with no network of its own: only PPPoE sessions may be",
            "untagged, and the socket answers to this name",
            "adopted, not created",
            "2 disks, created here",
        ] {
            assert!(said.contains(row), "{row:?} not told: {said}");
        }
        let empty = Settings::read("hostname: gw\n").expect("settings");
        let said = format!(
            "{:?}",
            super::summarised(std::path::Path::new("gw.settings.yaml"), &empty)
        );
        for row in [
            "none recorded, so no storage was installed against it",
            "none bound yet",
            "no pool bound yet",
        ] {
            assert!(said.contains(row), "{row:?} not told: {said}");
        }
        let class = Settings::read("networks: []\n").expect("settings");
        let said = format!(
            "{:?}",
            super::summarised(std::path::Path::new("desk.settings.yaml"), &class)
        );
        assert!(
            said.contains("none: a device of a class, named by its image at boot"),
            "{said}"
        );
    }

    /// Verifies: REQ-CONFIG-716. Technique: partition. Oracle: specification.
    #[test]
    fn a_network_left_unbound_is_said_with_the_file_and_the_field_that_would_bind_it() {
        // Partition over who leaves a network unbound: a stateless single
        // machine and a stateless class given no file, refused; an installed
        // machine given a file that binds nothing, refused; and an installed
        // machine given none, built for what ships but refused for a test,
        // which would not boot it -- each naming the settings file (by its
        // `hostname`, or the class's without one) and the field that would
        // bind it, or nothing where the configuration binds it itself
        // (roadmap M3.198 item 3).
        let directory = tempfile::tempdir().expect("a directory");
        let refused = |config: &mut atomos_config::schema::Config,
                       file: Option<&std::path::Path>| {
            super::bound("gw.yaml", config, file).map_or_else(
                |error| atomos_error::said(error.as_ref()),
                |()| String::new(),
            )
        };
        let for_a_test = |config: &atomos_config::schema::Config| {
            super::unbound_for_a_test("gw.yaml", config).map_or_else(
                |error| atomos_error::said(error.as_ref()),
                |()| String::new(),
            )
        };
        let stateless = refused(&mut kiosk(), None);
        assert!(
            stateless.contains(
                "or build and validate with `--settings` naming the settings file whose \
                 `hostname` is kiosk01, whose `networks` bind each to its socket"
            ),
            "{stateless}"
        );
        let class = refused(&mut desk("many"), None);
        assert!(
            class.contains(
                "naming its settings file, which has no `hostname` as a class's device's has \
                 none, with the class alone, whose `networks` bind each to its socket"
            ),
            "{class}"
        );
        let installed = || {
            on(
                "networks:\n  - name: lan\n    internet: none\n",
                "gw",
                "networks:\n  - network: lan\npools:\n  - name: data\n    disks: 1\n    \
                 datasets:\n      - name: srv\n        path: /srv\n",
            )
            .expect("it assembles")
        };
        let nothing = written(directory.path(), "gw.settings.yaml", "hostname: gw\n");
        let mut config = installed();
        assert_eq!(
            refused(&mut config, Some(&nothing)),
            format!(
                "gw.yaml for the machine in {}: the network lan is declared, and the settings do \
                 not say which socket it is on: every network is bound, or the machine comes up \
                 without it -- bind it in their `networks` (`- network: lan` with the `socket:` \
                 it is on), or by a `socket:` at its entry in gw.yaml",
                nothing.display()
            )
        );
        assert!(config.machine.is_none());
        // Given none, an installed machine is built with the network left to
        // its installer -- and a build for a test is refused, as its test
        // would refuse to boot it.
        let mut config = installed();
        assert_eq!(refused(&mut config, None), "");
        assert_eq!(
            for_a_test(&config),
            "gw.yaml: the network lan is bound to no socket -- on the machine its installer \
             binds it -- and a test boots a machine only with each network on the card or radio \
             that carries it, so it would not boot this one: give `--settings` the settings file \
             whose `hostname` is gw, whose `networks` bind each to its socket, or each a \
             `socket:` at its entry in gw.yaml"
        );
        // Two left so, named together.
        let mut two = on(
            "networks:\n  - name: lan\n    internet: none\n  - name: dmz\n    internet: none\n",
            "gw",
            "networks:\n  - network: lan\n  - network: dmz\npools:\n  - name: data\n    disks: \
             1\n    datasets:\n      - name: srv\n        path: /srv\n",
        )
        .expect("it assembles");
        assert_eq!(refused(&mut two, None), "");
        assert_eq!(
            for_a_test(&two),
            "gw.yaml: the networks lan, dmz are bound to no socket -- on the machine its \
             installer binds them -- and a test boots a machine only with each network on the \
             card or radio that carries it, so it would not boot this one: give `--settings` \
             the settings file whose `hostname` is gw, whose `networks` bind each to its socket, \
             or each a `socket:` at its entry in gw.yaml"
        );
        // Bound by a file that names its socket, or by its own `socket:`,
        // a build for a test goes on.
        let bound = written(
            directory.path(),
            "bound.yaml",
            "hostname: gw\nnetworks:\n  - network: lan\n    socket: pci-0000:00:10.0\n    \
             tagged: false\n",
        );
        let mut config = installed();
        assert_eq!(refused(&mut config, Some(&bound)), "");
        assert_eq!(for_a_test(&config), "");
        let mut own = joining("", "    socket: a4:bb:6d:00:1f:01\n    tagged: false\n");
        assert_eq!(refused(&mut own, None), "");
        assert_eq!(for_a_test(&own), "");
    }

    #[test]
    fn the_network_manager_s_preview_refuses_what_it_does_not_hold_yet_and_holds_the_rest() {
        // Requirement: decision 0338 item 2 -- a preview machine with what
        // the atomos Network Manager neither builds nor claims yet is
        // refused at its binding, naming it and the row that builds it,
        // rather than tested by NetworkManager's breakers or by a lease
        // nothing takes in an image without them. Technique: partition --
        // a router with none of them (fixed addresses, a resolver of its
        // own), then one with each kind of row: an address by a lease, a
        // machine asking whoever answers (M21.6), a tagged network (M21.10
        // on; every later kind is one row of the same table), and a link
        // between sites, which the plan would take for a tunnel. Oracle: the
        // decision's words.
        use atomos_config::schema::networks::Addressing;

        let router = previewed_router;
        super::held_by_the_preview("gw.atomos.yaml", &router()).expect("nothing it lacks");
        let refused = |config: &atomos_config::schema::Config| {
            atomos_error::said(
                super::held_by_the_preview("gw.atomos.yaml", config)
                    .expect_err("refused")
                    .as_ref(),
            )
        };
        let said = |what: &str, row: &str| {
            format!(
                "gw.atomos.yaml: --network-manager-preview cannot hold {what} yet: the atomos \
                 Network Manager builds it with a later row (roadmap {row}), and NetworkManager, \
                 which would, is not in the image"
            )
        };
        let mut leased = router();
        leased.networks[0].address.value = Addressing::Dhcp;
        assert_eq!(
            refused(&leased),
            said("an address taken by a lease", "M21.6")
        );
        let mut asking = router();
        asking.dns = None;
        asking.networks.truncate(1);
        assert_eq!(
            refused(&asking),
            said(
                "a machine that asks whoever answers on its networks",
                "M21.6"
            )
        );
        let mut tagged = router();
        if let Some(machine) = tagged.machine.as_mut() {
            machine.tagged.push("lan".to_owned());
        }
        assert_eq!(
            refused(&tagged),
            said("a network arriving tagged", "M21.10 on")
        );
        // A link between sites (Q-274): a WireGuard tunnel the plan would
        // make with no key and no peer, as the settings' plan takes each
        // link for a tunnel.
        let at = atomos_config::error::Location { line: 3, column: 5 };
        let mut linked = router();
        linked.links.push(atomos_config::project::LinkEnd {
            name: "ber-ham".to_owned(),
            entered: at,
            entry: "wireguard_ber-ham_router".to_owned(),
            address: "192.168.38.1/32".to_owned(),
            port: 51820,
            port_at: None,
            sends: vec!["lan".to_owned()],
            keepalive: true,
            peer: atomos_config::project::LinkPeer {
                name: "gw-hamburg".to_owned(),
                named: at,
                address: "192.168.39.1".to_owned(),
                endpoint: Some("198.51.100.30:51820".to_owned()),
                carries: vec!["192.168.39.0/24".to_owned()],
                key: None,
            },
        });
        assert_eq!(refused(&linked), said("a link between sites", "M21.10 on"));
    }

    /// The preview router of the QEMU claim (data/machines/previewed), bound:
    /// its uplink's card known by its slot, its LAN's by its address -- but
    /// for how versions reach it, which needs the administrator the QEMU
    /// claim's vault admits and is nothing the preview reads.
    fn previewed_router() -> atomos_config::schema::Config {
        let machine = include_str!("../data/machines/previewed/router.atomos.yaml")
            .lines()
            .filter(|line| !line.starts_with("updates:"))
            .collect::<Vec<_>>()
            .join("\n");
        let mut config = atomos_config::recommended::assembled(
            atomos_config::project::FILE,
            include_str!("../data/machines/previewed/atomos.project.yaml"),
            &[("router", "router.atomos.yaml", &machine)],
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .remove(0);
        config.machine = Some(atomos_config::machine::Machine {
            hostname: "router".to_owned(),
            profiles: Vec::new(),
            bound: vec!["fibre".to_owned(), "lan".to_owned()],
            tagged: Vec::new(),
            bonds: Vec::new(),
            sockets: Vec::new(),
        });
        config
    }

    /// A source of a way the preview's enforced profile was not traced on:
    /// what the refusal names, its row, and the change to the router that
    /// gives it the way.
    type Way = (
        &'static str,
        &'static str,
        fn(&mut atomos_config::schema::Config),
    );

    /// The six ways the network manager's enforced profile was not traced
    /// on, each with its sources ([`Way`]).
    fn untraced_ways() -> [(&'static str, Vec<Way>); 6] {
        use atomos_config::schema::networks::Addressing;
        use atomos_text_location::Location;
        use atomos_yaml::Spanned;

        // Each source of a way: what the refusal names, its row, and the
        // change to the router that gives it the way.
        let way = |what: &'static str,
                   row: &'static str,
                   made: fn(&mut atomos_config::schema::Config)|
         -> Way { (what, row, made) };
        [
            (
                "a lease",
                vec![way("an address taken by a lease", "M21.6", |config| {
                    config.networks[0].address.value = Addressing::Dhcp;
                })],
            ),
            (
                "Wi-Fi",
                vec![way("a wireless network", "M21.10 on", |config| {
                    config.networks[0].wifi = Some(
                        atomos_yaml::read("ssid: lab\npassphrase: vault:lab-wifi\n")
                            .expect("a wireless network"),
                    );
                })],
            ),
            (
                "PPPoE",
                vec![way("a PPPoE session", "M21.10 on", |config| {
                    config.networks[0].address.value = Addressing::Pppoe;
                })],
            ),
            (
                "WireGuard",
                vec![
                    way("a WireGuard access", "M21.10 on", |config| {
                        config
                            .wireguard
                            .push(atomos_config::schema::wireguard::WireGuard {
                                network: Spanned::new("lan".to_owned(), Location::UNKNOWN),
                                port: None,
                                peers: Spanned::new(Vec::new(), Location::UNKNOWN),
                            });
                    }),
                    way("a link between sites", "M21.10 on", |config| {
                        config.links.push(atomos_config::project::LinkEnd {
                            name: "sites".to_owned(),
                            entered: atomos_config::error::Location { line: 1, column: 1 },
                            entry: "wireguard_sites_router".to_owned(),
                            address: "10.99.0.1/30".to_owned(),
                            port: 51820,
                            port_at: None,
                            sends: Vec::new(),
                            keepalive: false,
                            peer: atomos_config::project::LinkPeer {
                                name: "branch".to_owned(),
                                named: atomos_config::error::Location { line: 1, column: 1 },
                                address: "10.99.0.2".to_owned(),
                                endpoint: None,
                                carries: Vec::new(),
                                key: None,
                            },
                        });
                    }),
                ],
            ),
            (
                "a VLAN",
                vec![way("a network arriving tagged", "M21.10 on", |config| {
                    if let Some(machine) = config.machine.as_mut() {
                        machine.tagged.push("lan".to_owned());
                    }
                })],
            ),
            (
                "a bond",
                vec![way("a bond of sockets", "M21.10 on", |config| {
                    if let Some(machine) = config.machine.as_mut() {
                        machine.bonds.push(atomos_config::machine::Bonded {
                            network: "lan".to_owned(),
                            mode: "802.3ad".to_owned(),
                            sockets: vec![
                                "52:54:00:00:43:02".to_owned(),
                                "52:54:00:00:43:03".to_owned(),
                            ],
                        });
                    }
                })],
            ),
        ]
    }

    #[test]
    fn the_network_manager_s_preview_refuses_the_six_ways_its_enforced_profile_was_not_traced_on() {
        // Requirement: roadmap M4.9 as amended 2026-12-30 (the coordinator's
        // ruling on the atomos Network Manager's enforced profile, condition
        // 1) -- the profile is traced on what the preview holds alone, so
        // each of the six ways it was not traced on -- a lease, Wi-Fi,
        // PPPoE, WireGuard, a VLAN, a bond -- is refused on every image
        // that installs the service, each named with the row that lifts it;
        // that row traces and plays the way under the enforced profile in
        // the same commit (M21.6, M21.10), and changes this list. The
        // preview is the one build that installs the service
        // (`Wanted::subsystem`), and every one of its builds is bound here.
        // Technique: partition -- one machine per way and per source of it
        // (WireGuard: an access and a link between sites). Oracle: the
        // refusal's words, by the rows of the roadmap.
        let ways = untraced_ways();
        super::held_by_the_preview("gw.atomos.yaml", &previewed_router())
            .expect("the router holds none of them");
        for (way, sources) in ways {
            for (what, row, made) in sources {
                let mut config = previewed_router();
                made(&mut config);
                let refused = super::held_by_the_preview("gw.atomos.yaml", &config)
                    .map_err(|error| atomos_error::said(error.as_ref()));
                assert_eq!(
                    refused,
                    Err(format!(
                        "gw.atomos.yaml: --network-manager-preview cannot hold {what} yet: the \
                         atomos Network Manager builds it with a later row (roadmap {row}), and \
                         NetworkManager, which would, is not in the image"
                    )),
                    "{way}: {what}"
                );
            }
        }
    }

    #[test]
    fn the_network_manager_s_preview_of_a_machine_with_no_network_is_refused_where_nothing_binds() {
        // Requirement: decision 0338 item 2 -- the preview has the atomos
        // Network Manager own a machine's networks by its plan; a machine
        // that declares none has nothing to plan and is refused rather than
        // built without it, and NetworkManager's build binds nothing there,
        // as ever. Technique: partition by the subsystem asked. Oracle: the
        // refusal's words.
        let directory = tempfile::Builder::new()
            .prefix("atomos-preview-")
            .tempdir()
            .expect("a directory of the test's own");
        let file = directory.path().join("gw.atomos.yaml");
        std::fs::write(&file, "target: vm\n").expect("a configuration");
        atomos_config::recommended::write(&file).expect("its choices written");
        let route = atomos_output::Output::new(false).route("Build gw");
        let reading = crate::reading::Reading::on(&route);
        let (display, mut read) =
            crate::reading::checked(&crate::reading::Place::File(file), &route, &reading)
                .expect("it reads");
        super::bound(&display, &mut read.config, None).expect("nothing to bind");
        assert!(read.config.machine.is_none());
        read.config.subsystem = Subsystem::AtomosNetworkManager;
        let refused = super::bound(&display, &mut read.config, None).expect_err("nothing to plan");
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            format!(
                "{display}: --network-manager-preview has the atomos Network Manager own the \
                 machine's networks by its plan, and it declares none"
            )
        );
        // A network of a machine that keeps its state, and nothing that
        // binds it: no socket of its own, no settings handed, none derived
        // -- the plan has no card to write.
        let mut unbound = on(
            "networks:\n  - name: lan\n    internet: none\n",
            "gw",
            "networks:\n  - network: lan\npools:\n  - name: data\n    disks: 1\n    \
             datasets:\n      - name: srv\n        path: /srv\n",
        )
        .expect("it assembles");
        unbound.subsystem = Subsystem::AtomosNetworkManager;
        let refused = super::bound("gw.yaml", &mut unbound, None).expect_err("nothing binds");
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            "gw.yaml: --network-manager-preview writes the network plan at the build, every \
             network bound, and the configuration names no socket and was handed no settings: \
             name each network's socket, or give --settings"
        );
    }
}
