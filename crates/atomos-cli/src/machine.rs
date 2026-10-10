// SPDX-License-Identifier: Apache-2.0

//! A configuration bound to the machine a settings file describes (Q-052).
//!
//! Here because this is the one crate that reads both files: the configuration
//! says what each network is, the settings which socket it is on, and
//! [`atomos_settings::profiles`] -- the function the installer will call on the
//! machine -- makes the files that bind them.

use anyhow::{Context as _, Result};
use atomos_config::Config;
use atomos_config::machine::{Bonded, Machine, Profile};
use atomos_config::schema::Role;
use atomos_settings::{Address, Declared, Settings};

/// Bind the configuration to the machine these settings describe.
pub(crate) fn bind(config: &mut Config, settings: &Settings) -> Result<()> {
    let profiles = atomos_settings::profiles(&declared(config), settings)?;
    config
        .bind(Machine {
            hostname: settings.hostname.clone(),
            profiles: profiles
                .into_iter()
                .map(|file| Profile {
                    path: file.path,
                    mode: file.mode,
                    contents: file.contents,
                })
                .collect(),
            tagged: settings
                .networks
                .iter()
                .filter(|wiring| wiring.tagged)
                .map(|wiring| wiring.name.clone())
                .collect(),
            bonds: settings
                .networks
                .iter()
                .filter(|wiring| !wiring.tagged)
                .filter_map(|wiring| {
                    settings.bond(&wiring.port).map(|bond| Bonded {
                        network: wiring.name.clone(),
                        mode: bond.mode.kernel().to_owned(),
                        ports: bond.ports.len(),
                    })
                })
                .collect(),
        })
        .context("the machine")
}

/// Every network the configuration declares, as the profiles need it: what it
/// is, without where.
fn declared(config: &Config) -> Vec<Declared> {
    config
        .networks
        .iter()
        .map(|network| Declared {
            name: network.name.value.clone(),
            address: match network.address.value.as_str() {
                "dhcp" => Address::Dhcp,
                "pppoe" => Address::Pppoe {
                    username: network
                        .pppoe
                        .as_ref()
                        .map(|pppoe| pppoe.username.value.clone())
                        .unwrap_or_default(),
                },
                address => Address::Manual(address.to_owned()),
            },
            vlan: network.vlan.as_ref().map(|vlan| vlan.value),
            // A network this machine runs is never its way out.
            public: network.role.value == Role::Consumer && network.marked_public().is_some(),
            wlan: network.wlan.as_ref().map(|wlan| wlan.ssid.value.clone()),
        })
        .collect()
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
    let settings = route.run(reading, || crate::reading::settings_read(path))?;
    route.finish();

    let mut summary = atomos_output::Summary::new("Settings usable");
    summary.row(["File", &path.display().to_string()]);
    summary.row(["Hostname", settings.hostname.as_str()]);
    summary.row([
        "Vault",
        match settings.vault.by {
            atomos_settings::Key::Passphrase => "opened by a passphrase on the console",
            atomos_settings::Key::Tpm => "opened by the TPM, sealed to the boot measurements",
        },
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
                bond.ports.join(", "),
            ]);
        }
    }

    summary.section("Networks");
    if settings.networks.is_empty() {
        summary.row(["none bound yet"]);
    }
    for wiring in &settings.networks {
        // The port's own name as well, because that is what a VLAN sits on
        // and the thing somebody is usually checking.
        let how = if wiring.tagged {
            match settings.port_is_called(&wiring.port) {
                Some(native) => format!("tagged, on top of {native}"),
                None => "tagged".to_owned(),
            }
        } else if settings.bond(&wiring.port).is_some() {
            "untagged, and the bond's device has this name".to_owned()
        } else {
            "untagged, and the socket answers to this name".to_owned()
        };
        summary.row([wiring.name.clone(), wiring.port.clone(), how]);
    }

    summary.section("Storage");
    if settings.storage.is_empty() {
        summary.row(["no pool bound yet"]);
    }
    for pool in &settings.storage {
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
    use atomos_settings::{Address, Settings};

    use super::{bind, declared};

    fn settings(hostname: &str, network: &str) -> Settings {
        Settings::read(&format!(
            "settings: 1\nhostname: {hostname}\nnetworks:\n  - name: {network}\n    port: \
             52:54:00:12:34:56\n    tagged: false\nvault:\n  unlock: tpm\n"
        ))
        .expect("settings")
    }

    const KIOSK: &str = "schema: 2\nname: lobby\nsystem:\n  hostname: kiosk01\nnetworks:\n  - \
                         name: office\n    role: consumer\n    address: dhcp\n    public: true\n";

    #[test]
    fn a_configuration_is_bound_with_the_profiles_its_networks_become() {
        let mut config = atomos_config::parse("kiosk.yaml", KIOSK).expect("parses");
        bind(&mut config, &settings("kiosk01", "office")).expect("bound");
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
        let mut config = atomos_config::parse("kiosk.yaml", KIOSK).expect("parses");
        let said = format!(
            "{:#}",
            bind(&mut config, &settings("kiosk01", "lab")).expect_err("not declared")
        );
        assert!(said.contains("lab"), "{said}");
        let said = format!(
            "{:#}",
            bind(&mut config, &settings("kiosk02", "office")).expect_err("two names")
        );
        assert!(said.contains("kiosk02"), "{said}");
        assert!(config.machine.is_none());
    }

    #[test]
    fn every_network_is_declared_as_what_it_is() {
        let config = atomos_config::parse(
            "gw.yaml",
            "schema: 2\nname: gw\nnetworks:\n  - name: private\n    role: provider\n    vlan: \
             10\n    address: 192.168.10.1/24\n  - name: external\n    role: consumer\n    \
             address: pppoe\n    pppoe:\n      username: isp\n      password: vault:isp\n    \
             public: true\n  - name: office\n    role: consumer\n    address: dhcp\n    wlan:\n      \
             ssid: Office\n      passphrase: vault:wifi\ndrivers: [wifi]\ndns:\n  upstream: \
             [9.9.9.9, 149.112.112.112]\n",
        )
        .expect("parses");
        let declared = declared(&config);
        assert_eq!(
            declared[0].address,
            Address::Manual("192.168.10.1/24".to_owned())
        );
        assert_eq!((declared[0].vlan, declared[0].public), (Some(10), false));
        assert_eq!(
            declared[1].address,
            Address::Pppoe {
                username: "isp".to_owned()
            }
        );
        assert!(declared[1].public, "the way out");
        assert_eq!(declared[2].address, Address::Dhcp);
        assert_eq!(declared[2].wlan.as_deref(), Some("Office"));
        assert!(!declared[2].public);
    }
}
