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

use anyhow::{Context as _, Result};
use atomos_config::error::{Anchor, Contradiction, Error, Location};
use atomos_config::machine::{Bonded, Machine, Profile};
use atomos_config::schema::networks::Role;
use atomos_config::schema::{Config, at};
use atomos_settings::{Address, Bond, Declared, Mode, Peer, Settings, Tunnel, Wiring, Wlan};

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
            hostname: Some(config.hostname_or_default().to_owned()),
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
            &atomos_journal::said(&error),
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
            mode: mode(bond.mode_or_default()),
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

/// The settings' word for a configuration's mode: the same words, which
/// `the_modes_a_configuration_writes_are_the_settings_modes` keeps one list.
fn mode(written: atomos_config::schema::bonds::Mode) -> Mode {
    Mode::ALL
        .into_iter()
        .find(|mode| mode.word() == written.word())
        .unwrap_or(Mode::Lacp)
}

/// The settings' word for a configuration's way of proving who a PPPoE
/// session is: the same words, which
/// `the_ways_a_configuration_proves_a_session_are_the_settings_ways` keeps one
/// list.
fn authentication(
    written: atomos_config::schema::networks::Authentication,
) -> atomos_settings::Authentication {
    use atomos_config::schema::networks::Authentication as Written;
    use atomos_settings::Authentication;
    match written {
        Written::Pap => Authentication::Pap,
        Written::Chap => Authentication::Chap,
        Written::MsChapV2 => Authentication::MsChapV2,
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
            location: at(&first.name),
            field: "networks.name".to_owned(),
            note: "declared, and nowhere bound".to_owned(),
        },
        related: Vec::new(),
        remedy: "nothing installs a stateless image, so nothing would bind it later: give each \
                 a `socket:` here, or build with `--settings` naming its socket"
            .to_owned(),
    }
    .at())
}

/// Bind the configuration to the machine these settings describe.
///
/// With a settings file every network is bound, or the machine comes up
/// without one; without a file the configuration binds what it can name, and
/// the networks it leaves are the installer's.
pub(crate) fn bind(config: &mut Config, settings: &Settings, every: bool) -> Result<()> {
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
        .unwrap_or_else(|| config.hostname_or_default().to_owned());
    let named = Settings {
        hostname: Some(hostname.clone()),
        ..settings.clone()
    };
    let profiles = atomos_settings::profiles(&declared, &named)?;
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
pub(crate) fn installed(path: &std::path::Path, entry: &str) -> Result<(Settings, String)> {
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
pub(crate) fn file_fits(path: &std::path::Path, config: &Config, file: &Settings) -> Result<()> {
    file.check_with(&declared(config))
        .with_context(|| format!("{}, for this configuration", path.display()))
}

/// Every network the configuration declares, as the profiles need it: what it
/// is, without where.
fn declared(config: &Config) -> Vec<Declared> {
    config
        .networks
        .iter()
        .map(|network| Declared {
            name: network.name.value.clone(),
            address: match (tunnel_of(config, network), network.address.value.as_str()) {
                (Some(tunnel), _) => Address::Tunnel(tunnel),
                (None, "dhcp") => Address::Dhcp,
                (None, "pppoe") => Address::Pppoe {
                    username: network
                        .pppoe
                        .as_ref()
                        .map_or_default(|pppoe| pppoe.username.value.clone()),
                    authentication: network
                        .pppoe
                        .as_ref()
                        .and_then(|pppoe| pppoe.authentication.as_ref())
                        .map(|method| authentication(method.value)),
                    entry: network
                        .pppoe
                        .as_ref()
                        .map_or_default(|pppoe| pppoe.password.value.entry().to_owned()),
                },
                (None, address) => Address::Manual(address.to_owned()),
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
            resolvers: told(config, network),
            wlan: network.wifi.as_ref().map(|wifi| Wlan {
                ssid: wifi.ssid.value.clone(),
                entry: wifi.passphrase.value.entry().to_owned(),
            }),
            joined: beside(config, network),
        })
        .chain(config.links.iter().map(linked))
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

/// The resolvers a network tells this machine to ask beside a fixed address,
/// which no DHCP server tells it: its provider's, where the project runs the
/// network (the address its clients ask), or `dns.upstream` where nobody
/// does -- a server behind somebody else's router. None on a network the
/// machine runs, which asks its own resolver, nor where it is handed an
/// address, which says them.
fn told(config: &Config, network: &atomos_config::schema::networks::Network) -> Vec<String> {
    if network.role.value == Role::Provider
        || matches!(network.address.value.as_str(), "dhcp" | "pppoe")
        || tunnel_of(config, network).is_some()
    {
        return Vec::new();
    }
    match (&network.named_by, &config.dns) {
        (Some(runs), _) => vec![runs.resolver.clone()],
        (None, Some(dns)) => dns
            .value
            .upstream
            .iter()
            .map(|resolver| resolver.value.clone())
            .collect(),
        (None, None) => Vec::new(),
    }
}

/// A link between sites, as the profiles need it (Q-274): a tunnel of its
/// own, named by the link, whose one peer is the other end -- by the public
/// half the build read of it, the networks it provides, and where it is
/// reached where this end dials it.
fn linked(link: &atomos_config::project::LinkEnd) -> Declared {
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
    network: &atomos_config::schema::networks::Network,
) -> Option<Tunnel> {
    if !config.is_tunnel(network) {
        return None;
    }
    access(
        config,
        network,
        network.name.value.clone(),
        &network.address.value,
    )
}

/// The tunnel beside a network with a wire that an access joins: an
/// interface of its own, with the machine's address on the network and no
/// more -- the network's prefix is the wire's. None for any other network.
fn beside(config: &Config, network: &atomos_config::schema::networks::Network) -> Option<Tunnel> {
    let interface = config.beside(network)?;
    let address = network.address.value.split('/').next()?;
    access(config, network, interface, &format!("{address}/32"))
}

/// The access to `network`, as the profiles need it, on `interface`.
fn access(
    config: &Config,
    network: &atomos_config::schema::networks::Network,
    interface: String,
    address: &str,
) -> Option<Tunnel> {
    let access = config
        .wireguard
        .iter()
        .find(|access| access.network.value == network.name.value)?;
    Some(Tunnel {
        interface,
        address: address.to_owned(),
        port: access.port_or_default(),
        entry: format!("wireguard_{}", network.name.value),
        peers: access
            .peers
            .value
            .iter()
            .map(|peer| Peer::device(peer.public_key(), &peer.address.value))
            .collect(),
        to: None,
    })
}

/// Read a settings file and say what it binds.
///
/// What it says is the shape of the machine rather than the file's own text:
/// somebody checking a file they wrote by hand wants to know what it *means*,
/// and the file is right there to read.
pub(crate) fn check(path: &std::path::Path, output: &atomos_output::Output) -> Result<()> {
    let route = output.route(format!("Check {}", path.display()));
    let reading = route.add("Read settings and check them for contradictions");
    route.plan();
    let settings = route.run(reading, || crate::reading::settings_read(path, None))?;

    let mut summary = atomos_output::Summary::new("Settings usable");
    summary.row(["File", &path.display().to_string()]);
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
        for bond in &settings.bonds {
            summary.row([
                bond.name.clone(),
                format!("{} ({})", bond.mode.word(), bond.mode.kernel()),
                bond.sockets.join(", "),
            ]);
        }
    }

    summary.section("Networks");
    if settings.networks.is_empty() {
        summary.row(["none bound yet"]);
    }
    for wiring in &settings.networks {
        // The socket's own name as well, because that is what a VLAN sits on
        // and the thing somebody is usually checking.
        let how = if wiring.tagged {
            match settings.socket_is_called(&wiring.socket) {
                Some(native) => format!("tagged, on top of {native}"),
                // The socket rule's one exception, which the image decides.
                None => "tagged, on a socket with no network of its own: only PPPoE sessions \
                         may be (Q-121), which the image says"
                    .to_owned(),
            }
        } else if settings.bond(&wiring.socket).is_some() {
            "untagged, and the bond's device has this name".to_owned()
        } else {
            "untagged, and the socket answers to this name".to_owned()
        };
        summary.row([wiring.network.clone(), wiring.socket.clone(), how]);
    }

    summary.section("Pools");
    if settings.pools.is_empty() {
        summary.row(["no pool bound yet"]);
    }
    for pool in &settings.pools {
        let how = if pool.adopt {
            "adopted, not created"
        } else {
            "created here"
        };
        summary.row([
            pool.pool.clone(),
            format!("{} disk(s), {how}", pool.disks.len()),
            pool.disks.join(", "),
        ]);
    }
    output.summary(&summary);
    Ok(())
}

#[cfg(test)]
mod tests {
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
        use atomos_config::project;
        let read = project::read(
            project::FILE,
            &format!("{blocks}name: {name}\nmachines:\n  - name: {name}\n    instances: one\n"),
        )?;
        let file = format!("{name}.atomos.yaml");
        let machine = project::machine(&file, source)?;
        let (_, _, config) = project::assemble_every(
            &read,
            project::FILE,
            vec![(&read.machines[0], file, machine)],
        )?
        .remove(0);
        Ok(config)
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
        let declared = super::linked(&link);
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
    }

    #[test]
    fn the_modes_a_configuration_writes_are_the_settings_modes() {
        for mode in Mode::ALL {
            let config = atomos_config::project::alone(
                "gw.atomos.yaml",
                "gw",
                &format!(
                    "bonds:\n  - name: trunk\n    mode: {}\n    sockets: \
                     [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:02]\n",
                    mode.word()
                ),
            )
            .unwrap_or_else(|error| panic!("{}: {}", mode.word(), atomos_journal::said(&error)));
            assert_eq!(super::mode(config.bonds[0].mode_or_default()), mode);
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

    #[test]
    fn the_ways_a_configuration_proves_a_session_are_the_settings_ways() {
        for way in atomos_settings::Authentication::ALL {
            let config = dialling(true, &format!("      authentication: {}\n", way.word()));
            assert_eq!(
                declared(&config)[0].address,
                Address::Pppoe {
                    username: "isp".to_owned(),
                    authentication: Some(way),
                    entry: "isp".to_owned(),
                },
                "{}",
                way.word()
            );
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
    fn a_session_s_devices_are_named_by_one_rule() {
        // Written twice, because the settings crate depends on nothing (§5):
        // the profiles name the devices, and the claims ask for them.
        use atomos_config::schema::networks::{pppoe_port, pppoe_vlan};
        for name in ["external", "x", "a_very_long_net", "exactly_ten"] {
            assert_eq!(pppoe_port(name), atomos_settings::port_of(name), "{name}");
            assert_eq!(pppoe_vlan(name), atomos_settings::vlan_of(name), "{name}");
        }
    }

    #[test]
    fn the_sockets_a_configuration_takes_are_the_settings_sockets() {
        // Written twice, because the settings crate depends on nothing (§5):
        // held to one rule here, where both are read.
        for port in [
            "a4:bb:6d:00:1f:01",
            "A4:BB:6D:00:1F:01",
            "a4:bb:6d:00:1f",
            "pci-0000:03:00.0",
            "pci-0000:03:1f.7",
            "pci-0000:03:20.0",
            "pci-0000:03:00.8",
            "pci-03:00.0",
            "0000:03:00.0",
            "enp3s0",
        ] {
            let configured = atomos_config::schema::bonds::is_hardware_address(port)
                || atomos_config::schema::bonds::is_pci_path(port);
            assert_eq!(configured, Settings::is_a_socket(port), "{port}");
        }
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
            "    socket: uplink\n    tagged: false\nbonds:\n  - name: uplink\n    sockets: \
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
            "bonds:\n  - name: uplink\n    sockets: [a4:bb:6d:00:1f:01, a4:bb:6d:00:1f:02]\n",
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
        every_network_is_bound("gw.yaml", &config, Some(&settings("gw", "lan")))
            .expect("bound by the settings");
        // With a pool, the installer binds what the configuration leaves.
        let persistent = joining(
            "",
            "pools:\n  - name: data\n    disks: 1\n    mirrored: false\n    datasets:\n      - \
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
             [9.9.9.9, 149.112.112.112]\nusers:\n  - name: nick\nvault:\n  unlock: passphrase\n",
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
             [9.9.9.9, 149.112.112.112]\nusers:\n  - name: nick\nvault:\n  unlock: passphrase\n",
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
            })
        );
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
        use atomos_config::project;
        let source = format!(
            "name: office\nsites:\n  - name: here\n    timezone: UTC\nnetworks:\n  - name: \
             lan\n    internet: none\nmachines:\n  - name: desk\n    instances: {instances}\n"
        );
        let read = project::read(project::FILE, &source).expect("the project reads");
        let entry = &read.machines[0];
        let file = entry.file();
        let machine =
            project::machine(&file, "networks:\n  - network: lan\n").expect("the machine reads");
        let (_, _, config) =
            project::assemble_every(&read, project::FILE, vec![(entry, file, machine)])
                .expect("it assembles")
                .remove(0);
        config
    }

    /// A settings file of `text`, in a directory of the test's own, read as
    /// the build reads it for `config`.
    fn read_for(text: &str, config: &atomos_config::schema::Config) -> anyhow::Result<Settings> {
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
        assert_eq!(class.hostname_or_default(), "desk-????????");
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
            atomos_journal::said(unnamed.as_ref())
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
            "domain: home.arpa\nnetworks:\n  - name: private\n    vlan: 10\n    range: \
             192.168.10.0/24\n  - name: external\n    internet: exposed\n  - name: office\n    \
             internet: none\n    wifi:\n      ssid: Office\n      passphrase: vault:wifi\n",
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
                authentication: None,
                entry: "isp".to_owned(),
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
        // A fixed address there is told no resolver: it asks its own.
        let fixed = on(
            "networks:\n  - name: home\n    internet: outbound\n",
            "desk",
            "networks:\n  - network: home\n    address: 192.168.1.20/24\n    gateway: \
             192.168.1.1\ndns:\n  upstream: [192.168.1.1, 9.9.9.9]\n",
        )
        .expect("it assembles");
        assert_eq!(
            super::declared(&fixed)[0].resolvers,
            ["192.168.1.1", "9.9.9.9"]
        );
        // Where the project runs the network, its provider's address is the
        // resolver, which knows the project's names, before its own.
        let mut provided = fixed;
        provided.networks[0].named_by = Some(atomos_config::project::NamedBy {
            resolver: "192.168.1.1".to_owned(),
            entered: atomos_config::error::Location { line: 1, column: 1 },
            also: Vec::new(),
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
}
