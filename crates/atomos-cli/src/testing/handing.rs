// SPDX-License-Identifier: Apache-2.0

//! What the prober is handed beside what the image carries: the keys and
//! certificates the build made, the providers it stands for, the devices it
//! joins as, and the copy of the image's vault the test
//! opens (Q-170).

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error, anyhow, bail};
use atomos_cli::arguments::Borrowed;
use atomos_config::schema::secret_floor::SAE_PASSPHRASE;
use atomos_config::schema::vault::Unlock;
use atomos_secret::SecretBox;

use super::{Asked, Beside, Besides, Carried, Shadow, plan, qemu};

/// The keys the build made the accounts it lets in over SSH, from the keys
/// directory `keys` (Q-159): an account and its private half a line, the key
/// escaped as a claim's field is. None where it holds none.
pub(super) fn logins(keys: Option<&PathBuf>) -> Result<Option<String>, Error> {
    let Some(entries) = keys.and_then(|keys| std::fs::read_dir(keys).ok()) else {
        return Ok(None);
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.context("reading the keys directory")?;
        let name = entry.file_name().to_string_lossy().into_owned();
        // The private half: the public one beside it is `.pub`.
        let public = entry
            .path()
            .extension()
            .is_some_and(|ending| ending == "pub");
        if let Some(account) = name
            .strip_prefix("ssh-")
            .filter(|account| !account.is_empty() && !public)
        {
            let key = std::fs::read_to_string(entry.path())
                .with_context(|| format!("reading {}", entry.path().display()))?;
            found.push(format!("{account}\t{}\n", atomos_test_world::escape(&key)));
        }
    }
    found.sort();
    Ok((!found.is_empty()).then(|| found.concat()))
}

/// The provider `keeper` names, as the prober stands for it, with the
/// secret the test's copy of the image's vault holds for the machine.
fn provided(
    keeper: &atomos_config::expectations::wire::Keeper,
    shadow: Option<&Shadow>,
    display: &str,
) -> Result<atomos_engine::world::Provided, Error> {
    let Some(shadow) = shadow else {
        bail!(
            "{display} keeps {} with a provider whose secret is in a vault the test does not \
             open: one a TPM opens, or an image fitted for a test already",
            keeper.domain
        );
    };
    let secret = shadow.vault.get(&keeper.entry).with_context(|| {
        format!(
            "the secret {} is kept with, {:?} in the vault",
            keeper.domain, keeper.entry
        )
    })?;
    Ok(atomos_engine::world::provided(
        keeper,
        secret.expose_secret(),
    )?)
}

/// The DNS threat feeds `carried` fetches, as the world serves them
/// (decision 0089): a `page` line each, at the feed's host and path -- with
/// abuse.ch's key in it where the feed needs one, as the test's copy of the
/// vault holds it -- answering the world's list in the feed's format. None
/// where it fetches none.
fn fed(carried: &Carried, shadow: Option<&Shadow>, display: &str) -> Result<Option<String>, Error> {
    if carried.feeds.is_empty() {
        return Ok(None);
    }
    let mut lines = String::new();
    for fed in &carried.feeds {
        let Some(entry) = &fed.entry else {
            lines.push_str(&fed.page(""));
            continue;
        };
        let Some(shadow) = shadow else {
            bail!(
                "{display} fetches {} with abuse.ch's key from a vault the test does not open: \
                 one a TPM opens, or an image fitted for a test already",
                fed.feed.word()
            );
        };
        let key = shadow.vault.get(entry).with_context(|| {
            format!(
                "abuse.ch's key {display} fetches {} with, {entry:?} in the vault",
                fed.feed.word()
            )
        })?;
        let key = std::str::from_utf8(key.expose_secret())
            .map_err(|_| anyhow!("abuse.ch's key, {entry:?} in the vault, is not text"))?;
        lines.push_str(&fed.page(key.trim()));
    }
    Ok(Some(lines))
}

/// The backup hub that pulls the machine, as the prober stands for it
/// (Q-454): a `hub` line -- the network, the hub's address, the machine's
/// address there and its name -- then the hub's private keys, `pull`, which
/// it pulls with, and `host`, which its endpoint answers with, from `hub`,
/// the hub's own vault; and the public halves it is configured with,
/// `admit`, the key the machine fetches its backups back with, and `known`,
/// the host key the machine's endpoint answers with, from the test's copy of
/// the machine's: each escaped as a claim's field is. None where nothing
/// pulls the machine, or where the prober does not stand for its hub -- one
/// booted beside it, whose vault the run does not open.
fn pulled_by(
    carried: &Carried,
    shadow: Option<&Shadow>,
    (display, hub_vault): (&str, Option<&atomos_vault::Vault>),
) -> Result<Option<String>, Error> {
    use atomos_config::schema::backup::{host_entry, pull_entry, restore_entry};
    use atomos_test_world::escape;

    let (Some(hub), Some(hub_vault)) = (carried.hub.as_ref(), hub_vault) else {
        return Ok(None);
    };
    let Some(shadow) = shadow else {
        bail!(
            "{display} is pulled by {}, which the prober stands for with keys from a vault the \
             test does not open: one a TPM opens, or an image fitted for a test already",
            hub.name
        );
    };
    let key = |vault: &atomos_vault::Vault, entry: String| -> Result<String, Error> {
        let held = vault
            .get(&entry)
            .with_context(|| format!("the backup's key {entry:?}, in the vault"))?;
        String::from_utf8(held.expose_secret().clone())
            .map_err(|_| anyhow!("the backup's key {entry:?} in the vault is not text"))
    };
    let public = |entry: String| -> Result<String, Error> {
        let private = key(&shadow.vault, entry.clone())?;
        atomos_engine::material::public_half(&entry, &private)
            .with_context(|| format!("the public half of the backup's key {entry:?}"))
    };
    Ok(Some(format!(
        "hub\t{}\t{}\t{}\t{}\npull\t{}\nhost\t{}\nadmit\t{}\nknown\t{}\n",
        hub.network,
        hub.address,
        hub.machine,
        hub.pulled,
        escape(&key(hub_vault, pull_entry(&hub.name))?),
        escape(&key(hub_vault, host_entry(&hub.name))?),
        public(restore_entry(&hub.pulled))?,
        public(host_entry(&hub.pulled))?,
    )))
}

/// What of the world the prober stands for with a secret of the test's copy
/// of the vault's.
#[derive(Debug)]
pub(super) struct Stood {
    /// The provider the domain is kept with.
    pub(super) provided: Option<atomos_engine::world::Provided>,
    /// The DNS threat feeds it fetches, a `page` line each ([`fed`]).
    pub(super) fed: Option<String>,
    /// The backup hub that pulls the machine ([`pulled_by`]).
    pub(super) hub: Option<String>,
}

/// What the prober stands for of `carried`'s world ([`Stood`]): with the
/// vault of the backup hub it stands for, `hub`, where it stands for one.
pub(super) fn stood_for(
    carried: &Carried,
    shadow: Option<&Shadow>,
    (display, hub): (&str, Option<&atomos_vault::Vault>),
) -> Result<Stood, Error> {
    Ok(Stood {
        provided: carried
            .keeper
            .as_ref()
            .map(|keeper| provided(keeper, shadow, display))
            .transpose()?,
        fed: fed(carried, shadow, display)?,
        hub: pulled_by(carried, shadow, (display, hub))?,
    })
}

/// The passphrase of each WLAN the image joins, as the test's copy of its
/// vault holds it: what the access point the test stands for lets in with,
/// held to SAE's floor ([`SAE_PASSPHRASE`]).
pub(super) fn aired(
    carried: &Carried,
    shadow: Option<&Shadow>,
) -> Result<Vec<SecretBox<str>>, Error> {
    carried
        .radios
        .iter()
        .map(|aerial| {
            let radio = &aerial.radio;
            let shadow = shadow.ok_or_else(|| {
                anyhow!(
                    "the WLAN {} is joined with a passphrase from a vault the test does not \
                     open",
                    radio.network
                )
            })?;
            let secret = shadow.vault.get(&radio.entry).with_context(|| {
                format!(
                    "the passphrase of the WLAN {}, {:?} in the vault",
                    radio.network, radio.entry
                )
            })?;
            // Held to its floor as the build holds it.
            let place = format!("the WLAN {}'s passphrase", radio.network);
            let text = SAE_PASSPHRASE.text(&radio.entry, &place, secret.expose_secret())?;
            Ok(SecretBox::new(Box::from(text)))
        })
        .collect()
}

/// The instance's root, as the build that makes it keeps it in the keys directory
/// `keys` -- what the operator gives the devices, and what the prober asks a
/// site of the internal CA's by (Q-198). None where there is no directory
/// or no root in it: what is asked by it is then not asked, and said so.
pub(super) fn instance_root(keys: Option<&Path>) -> Result<Option<String>, Error> {
    let Some(file) = keys.map(|keys| keys.join(crate::derived::CA_ROOT_FILE)) else {
        return Ok(None);
    };
    match std::fs::read_to_string(&file) {
        Ok(root) => Ok(Some(root)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error).with_context(|| format!("reading {}", file.display())),
    }
}

/// What the test's own device is called, on a network it stands on as one
/// (Q-251).
const THE_TESTS: &str = "atomos-test";

/// The devices the prober joins as (Q-159), a line for each: its network,
/// its name, its address, its private half, the machine's public half, the
/// port and what goes through the tunnel. Those `borrowed` first, each a
/// device of a network of `tunnels` whose key is the one the image's
/// `claims` say it lets in (Q-251); then those whose files the build wrote
/// into the keys directory `keys` (Q-158); and, on each network of `tunnels`
/// none of them is on, the test's own device (Q-251), where the directory
/// -- or, for a machine of a project, the project's keys beside it, `shared`
/// -- holds the machine's public half for it and the build set an address
/// aside. None where there are none: what only a device asks is then not
/// asked, and said so.
///
/// # Errors
///
/// A borrowed file that cannot be read or is none, of a device the image does
/// not let in by that key -- which it would then not get in with -- or a file
/// in the directory the build would not have written.
pub(super) fn devices(
    (keys, shared): (Option<&PathBuf>, Option<&Path>),
    (tunnels, claims): (&[atomos_config::expectations::wire::Tunnel], &str),
    borrowed: &[Borrowed],
) -> Result<Option<String>, Error> {
    use std::fmt::Write as _;

    let mut lines = String::new();
    let mut joined = std::collections::BTreeSet::new();
    for device in borrowed {
        let (line, network) = lent(device, tunnels, claims)?;
        lines.push_str(&line);
        joined.insert(network);
    }

    let mut files = Vec::new();
    if let Some(within) = keys.map(|keys| keys.join("wireguard"))
        && let Ok(peers) = std::fs::read_dir(&within)
    {
        for peer in peers {
            let peer = peer.with_context(|| format!("reading {}", within.display()))?;
            for file in std::fs::read_dir(peer.path())
                .with_context(|| format!("reading {}", peer.path().display()))?
            {
                let file = file.with_context(|| format!("reading {}", peer.path().display()))?;
                files.push((peer.file_name(), file.path()));
            }
        }
    }
    files.sort();
    for (peer, file) in files {
        let (Some(network), Some(peer)) = (
            file.file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| name.strip_suffix(".conf")),
            peer.to_str(),
        ) else {
            continue;
        };
        let text = std::fs::read_to_string(&file)
            .with_context(|| format!("reading {}", file.display()))?;
        let joining = atomos_engine::peers::read(&text).map_err(|_| {
            anyhow!(
                "{} is no file a device joins with, as the build writes one",
                file.display()
            )
        })?;
        let _ = writeln!(
            lines,
            "{network}\t{peer}\t{}",
            joining.handed().expose_secret()
        );
        joined.insert(network.to_owned());
    }
    for tunnel in tunnels
        .iter()
        .filter(|tunnel| !joined.contains(&tunnel.network))
    {
        let server = [keys.map(PathBuf::as_path), shared]
            .into_iter()
            .flatten()
            .find_map(|keys| {
                std::fs::read_to_string(keys.join(format!("wireguard-{}.pub", tunnel.network))).ok()
            });
        let (Some(aside), Some(server)) = (&tunnel.aside, server) else {
            continue;
        };
        let pair = atomos_engine::material::WireGuardPair::the_tests(&tunnel.network)?;
        // Everything through its tunnel: what reaches the machine is the
        // machine's to let through, as for every device the prober is.
        let _ = writeln!(
            lines,
            "{}\t{THE_TESTS}\t{aside}\t{}\t{}\t{}\t0.0.0.0/0",
            tunnel.network,
            pair.private(),
            server.trim(),
            tunnel.port
        );
    }
    Ok((!lines.is_empty()).then_some(lines))
}

/// The line of the device `borrowed` names, and its network: its file read
/// as the build reads a device's file, its network one of the image's own
/// `tunnels`, and its key the one the image's `claims` say its tunnel lets
/// in for it, at the address its file says.
///
/// # Errors
///
/// The file unread or no device's file, or a device the image does not let
/// in with it.
fn lent(
    borrowed: &Borrowed,
    tunnels: &[atomos_config::expectations::wire::Tunnel],
    claims: &str,
) -> Result<(String, String), Error> {
    let Borrowed {
        network,
        name,
        file,
    } = borrowed;
    let said = || format!("--peer {network}/{name}={}", file.display());
    if !tunnels.iter().any(|tunnel| &tunnel.network == network) {
        bail!(
            "{}: the image has no network {network:?} of its own that WireGuard makes, which a \
             device's file stands on",
            said()
        );
    }
    let text = std::fs::read_to_string(file).with_context(|| format!("{}: reading it", said()))?;
    let joining = atomos_engine::peers::read(&text).map_err(|_| {
        anyhow!(
            "{}: no file a device joins with -- wg-quick's, with its [Interface]'s key and \
             address and its [Peer]'s key, endpoint and what goes through",
            said()
        )
    })?;
    // What the machine's tunnel holds for the device, as its claim asks
    // `wg show <tunnel> allowed-ips`: the device's key, a tab, its address.
    let claimed = format!("wireguard:peer/{network}/{name}\t");
    let declared = claims
        .lines()
        .find_map(|line| line.strip_prefix(&claimed))
        .and_then(|rest| rest.split('\t').nth(3))
        .and_then(|needle| needle.split_once("\\t"))
        .ok_or_else(|| {
            anyhow!(
                "{}: the image lets in no device {name:?} on {network:?}",
                said()
            )
        })?;
    let made = atomos_engine::material::WireGuardPair::kept(name, joining.private.expose_secret())
        .with_context(|| format!("{}: its private key", said()))?;
    if made.public() != declared.0 {
        bail!(
            "{}: its key is not the one the image lets in for {name}, whose public half is {}",
            said(),
            declared.0
        );
    }
    if !declared.1.starts_with(&format!("{}/32", joining.address)) {
        bail!(
            "{}: its address is {}, and the image lets {name} in at {}",
            said(),
            joining.address,
            declared.1.split("\\n").next().unwrap_or_default()
        );
    }
    Ok((
        format!("{network}\t{name}\t{}\n", joining.handed().expose_secret()),
        network.clone(),
    ))
}

/// The copy of the image's vault the test opens (Q-170): from the vault
/// named for it, opened with its passphrase and sealed under one of the run's
/// own.
/// The copy of the image's vault the test opens, where it opens one at
/// boot and is not fitted for a test already -- which a WLAN it joins needs:
/// the access point the test stands for lets in with the passphrase the
/// machine is given, which only that copy holds.
pub(super) fn copied(
    asked: &Asked<'_>,
    carried: &Carried,
    display: &str,
) -> Result<Option<Shadow>, Error> {
    let shadow = match carried.vault {
        Some(way) if !carried.fitted => Some(shadow(asked, way, display)?),
        _ => None,
    };
    if let (Some(aerial), None) = (carried.radios.first(), &shadow) {
        bail!(
            "{display} joins the WLAN {}, whose passphrase is in a vault the test does not open: \
             one a TPM opens, or an image fitted for a test already",
            aerial.radio.network
        );
    }
    Ok(shadow)
}

fn shadow(asked: &Asked<'_>, way: Unlock, display: &str) -> Result<Shadow, Error> {
    let Some(path) = asked.vault else {
        bail!(
            "{display} opens its vault at boot by its {}, and a test opens a copy of it under a \
             passphrase of its own: name the vault it was built with, --vault <file>, or test \
             the configuration it is beside",
            way.word()
        );
    };
    let (written, passphrase, vault) = crate::vault::shadow(path, asked.opened, asked.asking)
        .with_context(|| format!("{display}: the test's copy of its vault"))?;
    Ok(Shadow {
        written,
        passphrase,
        way,
        vault,
    })
}

/// How the machine is handed the copy's passphrase ([`vault_handed`]).
pub(super) fn opened<'a>(
    shadow: &'a Shadow,
    credential: &'a Path,
) -> Result<qemu::Opened<'a>, Error> {
    vault_handed(shadow.way, &shadow.passphrase, credential)
}

/// How a machine whose vault opens `way` is handed `passphrase`: as its
/// hypervisor hands the credential, or -- where its TPM opens the vault --
/// as the test hands what it stands in for atomos Setup with
/// (`atomos_engine::deliver::SETUP_CREDENTIAL`, decision 0258), each from
/// `credential`, a file only this user reads; or typed at its console.
///
/// # Errors
///
/// The file cannot be made or written.
pub(super) fn vault_handed<'a>(
    way: Unlock,
    passphrase: &'a SecretBox<str>,
    credential: &'a Path,
) -> Result<qemu::Opened<'a>, Error> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let (name, staged) = match way {
        Unlock::Hypervisor => ("atomos.vault", false),
        Unlock::Tpm => (atomos_engine::deliver::SETUP_CREDENTIAL, true),
        Unlock::Passphrase => return Ok(qemu::Opened::Typed(passphrase)),
    };
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(credential)
        .with_context(|| format!("creating {}", credential.display()))?;
    std::io::Write::write_all(
        &mut file,
        format!(
            "io.systemd.credential:{name}={}",
            passphrase.expose_secret()
        )
        .as_bytes(),
    )
    .with_context(|| format!("writing {}", credential.display()))?;
    // The test's stand-in for atomos Setup seals it at the first start, and
    // starts the machine again (decision 0258).
    Ok(if staged {
        qemu::Opened::Staged(credential)
    } else {
        qemu::Opened::Credential(credential)
    })
}

/// The files the prober is handed: the claims it asks -- the image's, or
/// none -- the image's networks and world, which of its cards is on which
/// wire, and the world's names, signed for the run with a key of its own
/// (Q-151), and its clock, certified for the run for every time server the
/// image keeps time from (Q-150), the provider of its domain (Q-135) and
/// the pages its project's tests ask it for (M1.7): the prober serves them
/// and holds no key but the clock's -- and, standing
/// for that provider, the secret the machine keeps its domain with, in the
/// run's directory, which only this user reads.
pub(super) fn handed(
    run: &Path,
    carried: &Carried,
    asking: &str,
    keys: Beside<'_>,
) -> Result<Vec<(&'static str, PathBuf)>, Error> {
    let (provider, fed, hub) = keys.stood.map_or((None, None, None), |stood| {
        (
            stood.provided.as_ref(),
            stood.fed.as_deref(),
            stood.hub.as_deref(),
        )
    });
    // The provider's hosts and the pages' named and certified as the time
    // servers are.
    let served: Vec<String> = carried
        .clocks
        .iter()
        .chain(provider.iter().flat_map(|provided| &provided.hosts))
        .chain(&carried.pages)
        .chain(keys.besides.iter().flat_map(|besides| &besides.certified))
        .cloned()
        .chain(carried.feeds.iter().map(|fed| fed.feed.host().to_owned()))
        .collect();
    let beside = |own: &str, theirs: fn(&Besides) -> &str| {
        format!("{own}{}", keys.besides.map_or_default(theirs))
    };
    let beyond = beside(&carried.world, |besides| &besides.world) + fed.unwrap_or_default();
    let world = atomos_engine::world::signed_naming(
        std::time::SystemTime::now(),
        &served,
        &carried.names,
        &proven(&beyond)?,
    )
    .context("signing the world the prober serves")?;
    [
        ("claims", asking.to_owned()),
        (
            "networks",
            beside(&carried.networks, |besides| &besides.world_networks),
        ),
        ("world", beyond),
        (
            "wires",
            beside(&plan::for_the_prober(&carried.wires), |besides| {
                &besides.world_wires
            }),
        ),
        ("zone", world.zone),
        ("clock", world.clock),
    ]
    .into_iter()
    .chain(keys.authority.map(|root| ("authority", root.to_owned())))
    .chain(keys.devices.map(|devices| ("devices", devices.to_owned())))
    .chain(keys.logins.map(|logins| ("logins", logins.to_owned())))
    .chain(provider.map(|provided| ("provider", provided.terms.clone())))
    .chain(hub.map(|hub| ("hub", hub.to_owned())))
    .chain(keys.left_out.map(|left| ("left-out", left.to_owned())))
    .chain(keys.unbroken.map(|ids| ("unbroken", ids.to_owned())))
    .chain(keys.unasked.then(|| {
        (
            "unasked",
            "asked a claim at a time, as the breaking run asks it\n".to_owned(),
        )
    }))
    .chain(
        keys.provided
            .map(|provided| ("provided", provided.to_owned())),
    )
    .map(|(name, text)| Ok((name, hand(run, name, &text)?)))
    .collect()
}

/// The names the resolvers of `world` -- the world the prober is handed,
/// its neighbours' among it -- prove over TLS (RFC 7858), each once: what
/// the world's certificate is for besides the servers it places, so that
/// the prober answers on port 853 as the resolver the machine asks.
fn proven(world: &str) -> Result<Vec<String>, Error> {
    let read = atomos_config::expectations::wire::world_read(world)
        .context("reading the world the prober is handed")?;
    let mut out: Vec<String> = Vec::new();
    for name in read
        .resolvers
        .into_iter()
        .filter_map(|resolver| resolver.proven)
    {
        if !out.contains(&name) {
            out.push(name);
        }
    }
    Ok(out)
}

/// `text` written as `name` in `run`, readable by this user alone: what is
/// handed to the prober holds its logins. The run's directory is this user's alone already (`workspace`),
/// and a file of its own mode holds where a directory is copied or kept
/// elsewhere. One handed before under the name is replaced, not reopened,
/// so that it cannot keep a wider mode it was made with.
fn hand(run: &Path, name: &str, text: &str) -> Result<PathBuf, Error> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = run.join(name);
    match std::fs::remove_file(&file) {
        Err(error) if error.kind() != std::io::ErrorKind::NotFound => {
            return Err(error).with_context(|| format!("replacing {}", file.display()));
        }
        _ => {}
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&file)
        .and_then(|mut opened| opened.write_all(text.as_bytes()))
        .with_context(|| format!("writing {}", file.display()))?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_cli::arguments::Borrowed;

    use super::{devices, fed, hand, instance_root, logins, proven, vault_handed};

    #[test]
    fn the_names_the_world_s_resolvers_prove_are_certified_each_once() {
        // The machine's own resolvers and a neighbour's, one of them asked
        // in the clear: each name once, in the order the world has them.
        let world = "resolver\t9.9.9.9\tdns.quad9.net\nresolver\t149.112.112.112\t\
                     dns.quad9.net\nclock\tptbtime1.ptb.de\nresolver\t1.1.1.1\t\
                     cloudflare-dns.com\nresolver\t192.0.2.53\t-\n";
        assert_eq!(
            proven(world).expect("read"),
            ["dns.quad9.net", "cloudflare-dns.com"]
        );
        assert_eq!(proven("").expect("read"), Vec::<String>::new());
        let refused = proven("resolver\t9.9.9.9\n").expect_err("a line short");
        assert_eq!(
            atomos_error::said(refused.as_ref()),
            "reading the world the prober is handed: world, line 1: a `resolver` line has 2 \
             field(s) after its word, not 1"
        );
    }

    #[test]
    fn the_threat_feeds_are_handed_as_pages_with_the_key_the_test_s_vault_holds() {
        // Decision 0089: a feed without a key at its address; URLhaus at the
        // path its key is in, as the test's copy of the vault holds it; and
        // a keyed feed with no copy of the vault to read it from refused.
        use atomos_config::expectations::wire::Fed;
        use atomos_feeds::feed::Feed;
        use atomos_secret::SecretBox;
        let mut carried = super::super::tests::wired("", "", Vec::new());
        assert_eq!(fed(&carried, None, "gw").expect("none"), None);
        carried.feeds = vec![
            Fed {
                feed: Feed::Feodo,
                entry: None,
            },
            Fed {
                feed: Feed::Urlhaus,
                entry: Some("abuse-ch".to_owned()),
            },
        ];
        let refused = fed(&carried, None, "gw").expect_err("no vault");
        assert!(
            atomos_error::said(refused.as_ref()).contains("a vault the test does not open"),
            "{}",
            atomos_error::said(refused.as_ref())
        );
        let passphrase: SecretBox<str> = SecretBox::from(String::from("a test's own"));
        let mut vault =
            atomos_vault::Vault::create(&passphrase, atomos_cryptography::password::Cost::FLOOR)
                .expect("a vault");
        let shadow = super::Shadow {
            written: String::new(),
            passphrase,
            way: atomos_config::schema::vault::Unlock::Hypervisor,
            vault: atomos_vault::Vault::create(
                &SecretBox::from(String::from("another")),
                atomos_cryptography::password::Cost::FLOOR,
            )
            .expect("a vault"),
        };
        let missing = fed(&carried, Some(&shadow), "gw").expect_err("no key in it");
        assert!(
            atomos_error::said(missing.as_ref()).contains("\"abuse-ch\" in the vault"),
            "{}",
            atomos_error::said(missing.as_ref())
        );
        vault
            .put("abuse-ch", &SecretBox::new(Box::new(b"sesame\n".to_vec())))
            .expect("kept");
        let shadow = super::Shadow { vault, ..shadow };
        let pages = fed(&carried, Some(&shadow), "gw")
            .expect("handed")
            .expect("pages");
        assert!(
            pages.starts_with(
                "page\tfeodotracker.abuse.ch\t443\t/downloads/ipblocklist_recommended.txt\t200\t"
            ),
            "{pages}"
        );
        assert!(
            pages.contains(
                "\npage\turlhaus-api.abuse.ch\t443\t/v2/files/exports/sesame/rpz.txt\t200\t"
            ),
            "{pages}"
        );
        // And as the run is handed them: beside no keeper.
        let stood = super::stood_for(&carried, Some(&shadow), ("gw", None)).expect("stood for");
        assert!(stood.provided.is_none(), "no keeper");
        assert_eq!(stood.fed, Some(pages));
        vault_with_bytes(&carried, shadow);
    }

    /// A key that is not text is said as such.
    fn vault_with_bytes(carried: &super::Carried, mut shadow: super::Shadow) {
        use atomos_secret::SecretBox;
        shadow
            .vault
            .put("abuse-ch", &SecretBox::new(Box::new(vec![0xff, 0xfe])))
            .expect("kept");
        let said = fed(carried, Some(&shadow), "gw").expect_err("bytes");
        assert!(
            atomos_error::said(said.as_ref()).contains("is not text"),
            "{}",
            atomos_error::said(said.as_ref())
        );
    }

    #[test]
    fn the_hub_is_stood_for_with_its_own_keys_and_the_machine_s_public_halves() {
        // Q-454: the hub's private keys from the hub's own vault, and the
        // machine's public halves its endpoint and its fetch are known by
        // from the test's copy of the machine's; nothing where nothing pulls
        // the machine, or where the prober does not stand for its hub.
        use atomos_config::expectations::wire::Pulling;
        use atomos_secret::SecretBox;
        let vault_of = |entries: &[&str]| {
            let mut vault = atomos_vault::Vault::create(
                &SecretBox::from(String::from("a test's own")),
                atomos_cryptography::password::Cost::FLOOR,
            )
            .expect("a vault");
            let mut kept = Vec::new();
            for entry in entries {
                let pair = atomos_engine::material::made(entry).expect("a pair");
                vault
                    .put(
                        entry,
                        &SecretBox::new(Box::new(pair.private().as_bytes().to_vec())),
                    )
                    .expect("kept");
                kept.push((pair.public().to_owned(), pair.private().to_owned()));
            }
            (vault, kept)
        };
        let (hub_vault, hubs) = vault_of(&["backup_pull_keeper", "backup_host_keeper"]);
        let (machine_vault, machines) = vault_of(&["backup_restore_files", "backup_host_files"]);
        let mut carried = super::super::tests::wired("", "", Vec::new());
        assert_eq!(
            super::pulled_by(&carried, None, ("files", Some(&hub_vault))).expect("none"),
            None
        );
        carried.hub = Some(Pulling {
            network: "lab".to_owned(),
            name: "keeper".to_owned(),
            address: "10.9.0.2".to_owned(),
            machine: "10.9.0.20".to_owned(),
            pulled: "files".to_owned(),
        });
        assert_eq!(
            super::pulled_by(&carried, None, ("files", None)).expect("beside"),
            None
        );
        let refused =
            super::pulled_by(&carried, None, ("files", Some(&hub_vault))).expect_err("no vault");
        assert!(
            atomos_error::said(refused.as_ref()).contains("a vault the test does not open"),
            "{}",
            atomos_error::said(refused.as_ref())
        );
        let mut shadow = super::Shadow {
            written: String::new(),
            passphrase: SecretBox::from(String::from("another")),
            way: atomos_config::schema::vault::Unlock::Hypervisor,
            vault: machine_vault,
        };
        let handed = super::pulled_by(&carried, Some(&shadow), ("files", Some(&hub_vault)))
            .expect("handed")
            .expect("a hub");
        let lines: Vec<&str> = handed.lines().collect();
        let escaped = atomos_test_world::escape;
        assert_eq!(lines[0], "hub\tlab\t10.9.0.2\t10.9.0.20\tfiles");
        assert_eq!(lines[1], format!("pull\t{}", escaped(&hubs[0].1)));
        assert_eq!(lines[2], format!("host\t{}", escaped(&hubs[1].1)));
        assert_eq!(lines[3], format!("admit\t{}", machines[0].0));
        assert_eq!(lines[4], format!("known\t{}", machines[1].0));
        // A key missing from a vault, one that is not text, and one that is
        // no key.
        let missing = super::pulled_by(&carried, Some(&shadow), ("files", Some(&shadow.vault)))
            .expect_err("the machine's vault holds no hub's key");
        assert!(
            atomos_error::said(missing.as_ref()).contains("\"backup_pull_keeper\""),
            "{}",
            atomos_error::said(missing.as_ref())
        );
        shadow
            .vault
            .put("backup_host_files", &SecretBox::new(Box::new(vec![0xff])))
            .expect("kept");
        let bytes = super::pulled_by(&carried, Some(&shadow), ("files", Some(&hub_vault)))
            .expect_err("bytes");
        assert!(atomos_error::said(bytes.as_ref()).contains("is not text"));
        shadow
            .vault
            .put(
                "backup_host_files",
                &SecretBox::new(Box::new(b"no key".to_vec())),
            )
            .expect("kept");
        let unread = super::pulled_by(&carried, Some(&shadow), ("files", Some(&hub_vault)))
            .expect_err("no key");
        assert!(
            atomos_error::said(unread.as_ref()).contains("the public half"),
            "{}",
            atomos_error::said(unread.as_ref())
        );
    }

    #[test]
    fn what_is_handed_to_the_prober_is_readable_by_this_user_alone() {
        use std::os::unix::fs::PermissionsExt as _;
        let temporary = tempfile::Builder::new()
            .prefix("atomos-cli-handed-")
            .tempdir()
            .expect("a directory of the test's own");
        let run = temporary.path();
        let mode =
            |file: &Path| std::fs::metadata(file).expect("there").permissions().mode() & 0o777;
        let file = hand(run, "logins", "operator secret\n").expect("handed");
        assert_eq!(mode(&file), 0o600);
        assert_eq!(
            std::fs::read_to_string(&file).expect("read"),
            "operator secret\n"
        );
        // One left with a wider mode is replaced, not reopened with it.
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).expect("widened");
        let again = hand(run, "logins", "another\n").expect("handed again");
        assert_eq!(mode(&again), 0o600);
        assert_eq!(std::fs::read_to_string(&again).expect("read"), "another\n");
        let unwritable = hand(&run.join("absent"), "logins", "x").expect_err("no directory");
        assert!(
            atomos_error::said(unwritable.as_ref()).contains("writing"),
            "{}",
            atomos_error::said(unwritable.as_ref())
        );
    }

    #[test]
    fn the_instance_s_root_is_read_from_the_keys_directory_where_it_is() {
        // Q-198: none where there is no directory or no root in it; a root
        // that cannot be read is said, not taken for none.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-cli-root-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        assert_eq!(instance_root(None).expect("nothing to read"), None);
        assert_eq!(instance_root(Some(at)).expect("nothing there"), None);
        let root = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
        std::fs::write(at.join("ca-root.crt"), root).expect("written");
        assert_eq!(
            instance_root(Some(at)).expect("read").as_deref(),
            Some(root)
        );
        let elsewhere = at.join("elsewhere");
        std::fs::create_dir_all(elsewhere.join("ca-root.crt")).expect("a directory");
        let error = instance_root(Some(&elsewhere)).expect_err("not a file");
        assert!(
            atomos_error::said(error.as_ref()).contains("ca-root.crt"),
            "{}",
            atomos_error::said(error.as_ref())
        );
    }

    /// A gateway whose lab is a network of its own, with a camera whose key
    /// is `camera`'s public half -- and the claims its image carries.
    fn a_lab(camera: &str) -> (atomos_config::schema::Config, String) {
        let config = atomos_config::recommended::machine(
            &format!(
                "name: gw\ndomain: office.example.com\nnetworks:\n  - name: uplink\n    internet: \
                 exposed\n  - name: lab\n    range: 10.98.0.0/24\n    wireguard:\n      port: \
                 51822\n      peers:\n        - name: camera\n          address: 10.98.0.2\n          \
                 key: {camera}\nmachines:\n  - name: gw\n    instances: one\n"
            ),
            "gw",
            "networks:\n  - network: uplink\n  - network: lab\n    role: provider\ndns:\n  \
             upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n",
        )
        .expect("it assembles");
        let claims =
            atomos_config::expectations::wire::write(&atomos_config::expectations::derive(&config));
        (config, claims)
    }

    #[test]
    fn a_borrowed_device_is_stood_as_where_the_image_lets_its_key_in() {
        // Q-251: the camera's own file, its key the one the lab lets in. The
        // prober then joins as it as it joins as a device whose pair the build
        // made -- the same line -- and the test's own device is not needed.
        let camera = atomos_engine::material::WireGuardPair::made().expect("a pair");
        let (config, claims) = a_lab(camera.public());
        let world = atomos_config::expectations::wire::world_read(
            &atomos_config::expectations::wire::world(&config),
        )
        .expect("the world");
        let access = &config.wireguard[0];
        let temporary = tempfile::Builder::new()
            .prefix("atomos-borrowed-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = temporary.path();
        let written = |name: &str, private: &str, peer: usize| {
            let file = at.join(name);
            let text = atomos_engine::peers::file(
                &config,
                access,
                &access.peers.value[peer],
                private,
                "c2VydmVyJ3MgcHVibGljIGhhbGYsIDMyIGJ5dGVzISE=",
            )
            .expect("a file");
            std::fs::write(&file, text).expect("written");
            file
        };
        let own = written("camera.conf", camera.private(), 0);
        let lent = |file: &Path| -> Result<Option<String>, anyhow::Error> {
            devices(
                (None, None),
                (&world.tunnels, &claims),
                &[format!("lab/camera={}", file.display())
                    .parse::<Borrowed>()
                    .expect("a device's file")],
            )
        };
        let line = lent(&own).expect("lent").expect("a line");
        assert_eq!(
            line,
            format!(
                "lab\tcamera\t10.98.0.2\t{}\tc2VydmVyJ3MgcHVibGljIGhhbGYsIDMyIGJ5dGVzISE=\t\
                 51822\t10.98.0.0/24\n",
                camera.private()
            )
        );
        // Another key the lab does not let in, said before anything boots.
        let other = atomos_engine::material::WireGuardPair::made().expect("a pair");
        let stranger = written("stranger.conf", other.private(), 0);
        let refused = format!("{:#}", lent(&stranger).expect_err("refused"));
        assert!(
            refused.contains("not the one the image lets in"),
            "{refused}"
        );
        // The camera's key at another address, which the lab routes to
        // nobody.
        let moved = at.join("moved.conf");
        std::fs::write(
            &moved,
            std::fs::read_to_string(&own)
                .expect("the file")
                .replace("Address = 10.98.0.2/32", "Address = 10.98.0.9/32"),
        )
        .expect("written");
        let refused = format!("{:#}", lent(&moved).expect_err("refused"));
        assert!(refused.contains("its address is 10.98.0.9"), "{refused}");
        // A device the image does not know, a network that is no tunnel, a
        // file that is none.
        for (borrowed, said) in [
            (
                format!("lab/printer={}", own.display()),
                "lets in no device",
            ),
            (format!("uplink/camera={}", own.display()), "no network"),
            ("lab/camera=/nowhere/camera.conf".to_owned(), "reading it"),
        ] {
            let refused = devices(
                (None, None),
                (&world.tunnels, &claims),
                &[borrowed.parse::<Borrowed>().expect("a device's file")],
            )
            .expect_err("refused");
            assert!(
                atomos_error::said(refused.as_ref()).contains(said),
                "{borrowed}: {}",
                atomos_error::said(refused.as_ref())
            );
        }
        for written in [
            "lab=camera.conf",
            "/camera=camera.conf",
            "lab/camera=",
            "camera",
        ] {
            assert!(written.parse::<Borrowed>().is_err(), "{written}");
        }
    }

    #[test]
    fn the_keys_the_build_made_the_accounts_are_handed_and_nothing_else() {
        // Q-159: each account's private half, which the prober logs in with,
        // escaped as a claim's field; not its public half, and nothing else
        // the directory holds.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-logins-")
            .tempdir()
            .expect("a directory of the test's own");
        let keys = temporary.path().to_path_buf();
        for (name, text) in [
            (
                "ssh-root",
                "-----BEGIN OPENSSH PRIVATE KEY-----\nb3Bl\n-----END OPENSSH PRIVATE KEY-----\n",
            ),
            ("ssh-root.pub", "ssh-ed25519 AAAA root@kept\n"),
            ("wireguard-vpn.pub", "c2VydmVy\n"),
            ("ca-root.crt", "-----BEGIN CERTIFICATE-----\n"),
        ] {
            std::fs::write(keys.join(name), text).expect("written");
        }
        assert_eq!(
            logins(Some(&keys)).expect("read"),
            Some(
                "root\t-----BEGIN OPENSSH PRIVATE KEY-----\\nb3Bl\\n-----END OPENSSH PRIVATE \
                 KEY-----\\n\n"
                    .to_owned()
            )
        );
        assert_eq!(logins(None).expect("nothing to read"), None);
    }

    #[test]
    fn the_copy_s_passphrase_is_handed_as_the_way_the_vault_opens_asks() {
        // Q-170: the hypervisor's credential, and decision 0258's stand-in
        // for atomos Setup, each from a file only this user reads; typed at
        // the console where the vault is asked for there.
        use std::os::unix::fs::PermissionsExt as _;

        use atomos_config::schema::vault::Unlock;
        use atomos_secret::SecretString;

        use crate::testing::qemu::Opened;

        let temporary = tempfile::Builder::new()
            .prefix("atomos-handed-")
            .tempdir()
            .expect("a directory of the test's own");
        let passphrase = SecretString::from("the copy's");
        for (way, name) in [
            (Unlock::Hypervisor, "atomos.vault"),
            (Unlock::Tpm, atomos_engine::deliver::SETUP_CREDENTIAL),
        ] {
            let credential = temporary.path().join(name);
            let handed = vault_handed(way, &passphrase, &credential).expect("handed");
            // The TPM's: sealed by the stand-in for atomos Setup, which
            // starts the machine again.
            assert!(
                match (way, handed) {
                    (Unlock::Tpm, Opened::Staged(path))
                    | (Unlock::Hypervisor, Opened::Credential(path)) => path == credential,
                    _ => false,
                },
                "{handed:?}"
            );
            assert_eq!(
                std::fs::read_to_string(&credential).expect("written"),
                format!("io.systemd.credential:{name}=the copy's")
            );
            let mode = std::fs::metadata(&credential)
                .expect("there")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
            // Never through a file that is there already.
            let refused = vault_handed(way, &passphrase, &credential).expect_err("there");
            assert!(
                atomos_error::said(refused.as_ref())
                    .starts_with(&format!("creating {}", credential.display())),
                "{refused:?}"
            );
        }
        let typed = temporary.path().join("typed");
        let handed = vault_handed(Unlock::Passphrase, &passphrase, &typed).expect("typed");
        assert!(
            matches!(handed, Opened::Typed(given) if given.expose_secret() == "the copy's"),
            "{handed:?}"
        );
        assert!(!typed.exists());
    }

    /// A copy of a vault for a test, holding `entries`.
    fn shadow_holding(entries: &[(&str, &[u8])]) -> super::Shadow {
        use atomos_secret::SecretBox;
        let passphrase: SecretBox<str> = SecretBox::from(String::from("a test's own"));
        let mut vault =
            atomos_vault::Vault::create(&passphrase, atomos_cryptography::password::Cost::FLOOR)
                .expect("a vault");
        for (entry, secret) in entries {
            vault
                .put(entry, &SecretBox::new(Box::new(secret.to_vec())))
                .expect("kept");
        }
        super::Shadow {
            written: String::new(),
            passphrase,
            way: atomos_config::schema::vault::Unlock::Hypervisor,
            vault,
        }
    }

    #[test]
    fn the_provider_is_stood_for_with_the_secret_the_test_s_vault_holds() {
        // Q-157: the provider a machine keeps its name with is stood for
        // with the key its vault holds; without a copy of the vault the test
        // opens, or without the key in it, refused, naming what is missing.
        use atomos_config::expectations::wire::Keeper;
        use atomos_config::schema::dyndns::Protocol;
        let mut carried = super::super::tests::wired("", "", Vec::new());
        carried.keeper = Some(Keeper {
            protocol: Protocol::Rfc2136,
            server: "ns1.example.org".to_owned(),
            domain: "gw.example.org".to_owned(),
            account: "gw-key.".to_owned(),
            entry: "dyndns-key".to_owned(),
            address_from: None,
        });
        let unopened =
            super::stood_for(&carried, None, ("gw.atomos.yaml", None)).expect_err("no vault");
        assert_eq!(
            atomos_error::said(unopened.as_ref()),
            "gw.atomos.yaml keeps gw.example.org with a provider whose secret is in a vault the \
             test does not open: one a TPM opens, or an image fitted for a test already"
        );
        let empty = shadow_holding(&[]);
        let missing = super::stood_for(&carried, Some(&empty), ("gw.atomos.yaml", None))
            .expect_err("no key in it");
        let missing = atomos_error::said(missing.as_ref());
        assert!(
            missing
                .starts_with("the secret gw.example.org is kept with, \"dyndns-key\" in the vault"),
            "{missing}"
        );
        let holding = shadow_holding(&[("dyndns-key", b"c2VzYW1l\n")]);
        let stood = super::stood_for(&carried, Some(&holding), ("gw.atomos.yaml", None))
            .expect("stood for");
        let provided = stood.provided.expect("a provider");
        assert_eq!(
            provided.terms,
            "domain\tgw.example.org\nserve\tupdate\tns1.example.org\t53\nrfc2136\t\
             example.org\tgw-key\t736573616d65\tns1.example.org\n"
        );
        assert_eq!(provided.hosts, ["ns1.example.org"]);
        assert!(stood.fed.is_none() && stood.hub.is_none());
    }

    #[test]
    fn a_wlan_s_passphrase_is_read_from_the_test_s_vault_and_held_to_sae_s_floor() {
        // The access point the test stands for lets the machine in with the
        // passphrase its vault holds -- held to SAE's floor as the build
        // holds it; with no copy of the vault, refused naming the network.
        use atomos_config::expectations::wire::Radio;
        let mut carried = super::super::tests::wired("", "", Vec::new());
        assert!(super::aired(&carried, None).expect("no radio").is_empty());
        carried.radios = vec![super::plan::Aerial {
            radio: Radio {
                network: "wlan".to_owned(),
                ssid: "atomos".to_owned(),
                entry: "wlan-passphrase".to_owned(),
            },
            port: "52:54:00:00:00:03".to_owned(),
            wire: "52:54:00:00:00:04".to_owned(),
        }];
        let unopened = super::aired(&carried, None).expect_err("no vault");
        assert_eq!(
            atomos_error::said(unopened.as_ref()),
            "the WLAN wlan is joined with a passphrase from a vault the test does not open"
        );
        let missing = super::aired(&carried, Some(&shadow_holding(&[]))).expect_err("not in it");
        let missing = atomos_error::said(missing.as_ref());
        assert!(
            missing
                .starts_with("the passphrase of the WLAN wlan, \"wlan-passphrase\" in the vault"),
            "{missing}"
        );
        let short = shadow_holding(&[("wlan-passphrase", b"too short")]);
        let below = super::aired(&carried, Some(&short)).expect_err("below the floor");
        let below = atomos_error::said(below.as_ref());
        assert!(
            below.starts_with(
                "the vault's entry \"wlan-passphrase\", which the WLAN wlan's passphrase refers \
                 to, is shorter than"
            ),
            "{below}"
        );
        let held = shadow_holding(&[("wlan-passphrase", b"a passphrase long enough")]);
        let aired = super::aired(&carried, Some(&held)).expect("held");
        assert_eq!(
            aired
                .iter()
                .map(atomos_secret::SecretBox::expose_secret)
                .collect::<Vec<_>>(),
            ["a passphrase long enough"]
        );
    }
}
