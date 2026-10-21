// SPDX-License-Identifier: Apache-2.0

//! The `WireGuard` peers whose key is `generate` (Q-158): their public halves
//! put beside the `generate` the configuration says, before it is bound --
//! the profiles and the claims name a peer by its key -- and the file each device
//! is handed, kept in the keys directory as `wireguard/<peer>/<network>.conf`:
//! `wg-quick` names the tunnel after the file, fifteen characters at most,
//! which a network's name always is and a peer's beside it need not be.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, anyhow};
use atomos_config::Config;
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
/// A file that cannot be written, or a device the build has no key or file
/// for -- which the build made itself, so a defect rather than a mistake.
pub(crate) fn write(
    directory: &Path,
    (config, material): (&Config, &Material),
    handed: &[Handed],
    servers: &BTreeMap<String, String>,
) -> Result<Vec<PathBuf>> {
    let mut written = Vec::new();
    for device in handed {
        let name = named_for_a_peer(&device.network, &device.peer);
        let missing = || anyhow!("the build made no file for {name}");
        let access = config
            .wireguard
            .iter()
            .find(|access| access.network.value == device.network)
            .ok_or_else(missing)?;
        let peer = access
            .peers
            .value
            .iter()
            .find(|peer| peer.name.value == device.peer)
            .ok_or_else(missing)?;
        let private = material
            .pairs()
            .find_map(|(made, pair)| (made == name).then(|| pair.private()))
            .ok_or_else(missing)?;
        let server = servers.get(&device.network).ok_or_else(missing)?;
        let contents = atomos_engine::peers::file(config, access, peer, private, server)
            .ok_or_else(missing)?;
        let within = directory.join("wireguard").join(&device.peer);
        let file = format!("{}.conf", device.network);
        crate::material::replace_file(&within, &file, &contents, 0o600)
            .with_context(|| format!("writing the file {} is handed", device.peer))?;
        written.push(within.join(file));
    }
    Ok(written)
}
