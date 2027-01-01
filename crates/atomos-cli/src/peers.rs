// SPDX-License-Identifier: Apache-2.0

//! The `WireGuard` peers whose key is `generate` (Q-158): their public halves
//! put beside the `generate` the configuration says, before it is bound --
//! the profiles and the claims name a peer by its key -- and the file each device
//! is handed, kept in the keys directory as `wireguard/<peer>/<network>.conf`:
//! `wg-quick` names the tunnel after the file, fifteen characters at most,
//! which a network's name always is and a peer's beside it need not be.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error, anyhow};
use atomos_config::schema::Config;
use atomos_engine::material::{Material, named_for_a_peer};

/// A device the build made a pair for: its network and its name.
pub(crate) struct Handed {
    /// The network it joins.
    pub(crate) network: String,
    peer: String,
}

/// Every generated peer of `config`, the public half `made` holds for it now
/// its own.
pub(crate) fn handed(config: &mut Config, made: &Material) -> Vec<Handed> {
    let publics: BTreeMap<&str, &str> = made
        .pairs()
        .map(|(name, pair)| (name, pair.public()))
        .collect();
    let mut out = Vec::new();
    for access in &mut config.wireguard {
        let network = access.network.value.clone();
        for peer in access
            .peers
            .value
            .iter_mut()
            .filter(|peer| peer.generated())
        {
            let name = named_for_a_peer(&network, &peer.name.value);
            let Some(public) = publics.get(name.as_str()) else {
                continue;
            };
            peer.made = Some((*public).to_owned());
            out.push(Handed {
                network: network.clone(),
                peer: peer.name.value.clone(),
            });
        }
    }
    out
}

/// The file each of `handed` is given, from `config` and the `material` made
/// for it, naming its network's server by its public half in `servers`:
/// written into `directory` under `wireguard/<peer>/`, readable by the
/// operator alone, as it holds the device's private half. The paths written.
///
/// # Errors
///
/// A file that cannot be written, or a device the build cannot hand its
/// file -- each cause its own: no `WireGuard` block for its network, no
/// peer of its name there, no key made for it, no server key for its
/// network, or what the configuration does not say of where the machine is
/// reached ([`atomos_engine::peers::Unhanded`]) -- which the build made or
/// checked itself, so a defect rather than a mistake.
pub(crate) fn write(
    directory: &Path,
    (config, material): (&Config, &Material),
    handed: &[Handed],
    servers: &BTreeMap<String, String>,
) -> Result<Vec<PathBuf>, Error> {
    let mut written = Vec::new();
    for device in handed {
        let (network, peer_name) = (&device.network, &device.peer);
        let name = named_for_a_peer(network, peer_name);
        let access = config
            .wireguard
            .iter()
            .find(|access| access.network.value == *network)
            .ok_or_else(|| {
                anyhow!(
                    "the build handed {peer_name} a key on the network {network}, which has no \
                     WireGuard block in the configuration"
                )
            })?;
        let peer = access
            .peers
            .value
            .iter()
            .find(|peer| peer.name.value == *peer_name)
            .ok_or_else(|| {
                anyhow!("the network {network}'s WireGuard block lists no peer {peer_name}")
            })?;
        let private = material
            .pairs()
            .find_map(|(made, pair)| (made == name).then(|| pair.private()).flatten())
            .ok_or_else(|| anyhow!("the build made no key for {name}"))?;
        let server = servers
            .get(network)
            .ok_or_else(|| anyhow!("the build made no server key for the network {network}"))?;
        let contents = atomos_engine::peers::file(config, access, peer, private, server)
            .with_context(|| format!("writing the file {peer_name} is handed"))?;
        let within = directory.join("wireguard").join(peer_name);
        let file = format!("{network}.conf");
        crate::material::replace_secret_file(&within, &file, contents.exposed(), 0o600)
            .with_context(|| format!("writing the file {peer_name} is handed"))?;
        written.push(within.join(file));
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt as _;

    use atomos_engine::material::{Given, Material, named_for_a_peer};

    use super::{handed, write};

    /// A gateway reached at its domain, an office network a laptop joins with
    /// a key the build makes, and a VPN whose phone brings its own: the
    /// project's networks.
    const PROJECT: &str = "name: gw\ndomain: office.example.com\nnetworks:\n  - name: uplink\n    \
        internet: exposed\n  - name: office\n    vlan: 10\n    range: 192.168.10.0/24\n    dhcp: \
        192.168.10.100-192.168.10.200\n    wireguard:\n      peers:\n        - name: branch-office\n          \
        address: 192.168.10.201\n          key: generate\n  - name: vpn\n    range: 10.99.0.0/24\n    \
        wireguard:\n      port: 51821\n      peers:\n        - name: sensor-hall\n          address: \
        10.99.0.2\n          key: AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\nmachines:\n  - name: gw\n    \
        instances: one\n";

    /// The gateway's own file: on the uplink, and providing the other two.
    const GATEWAY: &str = "networks:\n  - network: uplink\n  - network: office\n    role: provider\n  \
        - network: vpn\n    role: provider\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nusers:\n  \
        - name: nick\n    service: false\nvault:\n  unlock: passphrase\n";

    /// The gateway, assembled with its project.
    fn gateway() -> atomos_config::schema::Config {
        atomos_config::recommended::machine(PROJECT, "gw", GATEWAY).expect("it assembles")
    }

    #[test]
    fn a_device_the_build_made_a_key_for_is_given_its_file_and_its_operator_alone() {
        let mut config = gateway();
        let signing = crate::signer::of_a_run().expect("the run's signer");
        let made =
            Material::produced(&Material::wanted(&config), &Given::new(), &signing).expect("made");
        let name = named_for_a_peer("office", "branch-office");
        let (_, pair) = made
            .pairs()
            .find(|(made, _)| *made == name)
            .expect("a pair");
        // Nothing to hand where the build made nothing.
        let mut unmade = gateway();
        assert!(handed(&mut unmade, &Material::default()).is_empty());
        let devices = handed(&mut config, &made);
        assert_eq!(
            devices
                .iter()
                .map(|device| (device.network.as_str(), device.peer.as_str()))
                .collect::<Vec<_>>(),
            [("office", "branch-office")]
        );
        let peer = &config.wireguard[0].peers.value[0];
        assert_eq!(peer.made.as_deref(), Some(pair.public()));

        let temporary = tempfile::Builder::new()
            .prefix("atomos-cli-peers-")
            .tempdir()
            .expect("a directory of the test's own");
        let directory = temporary.path();
        let server = "BgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCU=";
        let servers = BTreeMap::from([("office".to_owned(), server.to_owned())]);
        let written = write(directory, (&config, &made), &devices, &servers).expect("written");
        let file = directory.join("wireguard/branch-office/office.conf");
        assert_eq!(written, std::slice::from_ref(&file));
        let contents = std::fs::read_to_string(&file).expect("the file");
        assert!(
            contents.contains(pair.private().expect("a peer's, the build's")),
            "{contents}"
        );
        assert!(contents.contains(server), "{contents}");
        assert_eq!(
            std::fs::metadata(&file)
                .expect("there")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        // Written again over the file that is there, as every build does.
        write(directory, (&config, &made), &devices, &servers).expect("written again");
        assert_eq!(std::fs::read_to_string(&file).expect("the file"), contents);
        each_cause_of_a_file_not_handed_is_its_own((&config, &made), &devices, &servers);
        // A directory under a file, where no file can be written: said,
        // naming the device whose file it is.
        let blocked = directory.join("a-file");
        std::fs::write(&blocked, "").expect("written");
        let said = write(&blocked, (&config, &made), &devices, &servers).expect_err("under a file");
        assert_eq!(said.to_string(), "writing the file branch-office is handed");
        servers_read_from_the_keys_or_beside_the_configuration(directory, &devices, server);
    }

    /// Verifies: REQ-VAULT-369. Technique: fault-injection. Oracle: specification.
    /// Each of the five causes a device's file cannot be written for is its own
    /// error, naming what is missing (addendum r40): one breaker per cause; the
    /// error said, and no file written.
    fn each_cause_of_a_file_not_handed_is_its_own(
        (config, made): (&atomos_config::schema::Config, &Material),
        devices: &[super::Handed],
        servers: &BTreeMap<String, String>,
    ) {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-cli-peers-unhanded-")
            .tempdir()
            .expect("a directory of the test's own");
        let directory = temporary.path();
        let device = |network: &str, peer: &str| super::Handed {
            network: network.to_owned(),
            peer: peer.to_owned(),
        };
        // The gateway with no network: none the device's network has a fixed
        // address on.
        let mut unreachable = gateway();
        unreachable.networks.clear();
        let said = |config, made, devices: &[super::Handed], servers| {
            write(directory, (config, made), devices, servers).map_or_else(
                |error| atomos_error::said(error.as_ref()),
                |_| "written".to_owned(),
            )
        };
        for (cause, error) in [
            (
                said(config, made, &[device("nowhere", "branch-office")], servers),
                "the build handed branch-office a key on the network nowhere, which has no \
                 WireGuard block in the configuration",
            ),
            (
                said(config, made, &[device("office", "nobody")], servers),
                "the network office's WireGuard block lists no peer nobody",
            ),
            (
                said(config, &Material::default(), devices, servers),
                "the build made no key for wireguard-office-branch-office",
            ),
            (
                said(config, made, devices, &BTreeMap::new()),
                "the build made no server key for the network office",
            ),
            (
                said(&unreachable, made, devices, servers),
                "writing the file branch-office is handed: the machine is on no network office",
            ),
        ] {
            assert_eq!(cause, error);
        }
        assert!(!directory.join("wireguard").exists(), "nothing written");
    }

    /// The server's public half, as the build that makes the key writes it:
    /// in the keys directory, or beside the configuration -- and where it is
    /// in neither, the command that makes it anew.
    fn servers_read_from_the_keys_or_beside_the_configuration(
        directory: &std::path::Path,
        devices: &[super::Handed],
        server: &str,
    ) {
        use crate::material::servers_of_peers;

        let keys = directory.join("keys");
        let configuration = directory.join("gw.atomos.yaml");
        std::fs::create_dir_all(&keys).expect("a keys directory");
        let said = format!(
            "{:#}",
            servers_of_peers(&keys, &configuration, devices).expect_err("in neither")
        );
        assert!(
            said.contains("wireguard-office.pub")
                && said.contains("`atomos key rotate wireguard --of office` makes it anew"),
            "{said}"
        );
        let beside = crate::material::beside(&configuration);
        std::fs::create_dir_all(&beside).expect("beside");
        std::fs::write(beside.join("wireguard-office.pub"), format!("{server}\n"))
            .expect("written");
        assert_eq!(
            servers_of_peers(&keys, &configuration, devices).expect("beside"),
            BTreeMap::from([("office".to_owned(), server.to_owned())])
        );
        // The keys directory first.
        std::fs::write(keys.join("wireguard-office.pub"), "another\n").expect("written");
        assert_eq!(
            servers_of_peers(&keys, &configuration, devices).expect("in the keys"),
            BTreeMap::from([("office".to_owned(), "another".to_owned())])
        );
    }
}
