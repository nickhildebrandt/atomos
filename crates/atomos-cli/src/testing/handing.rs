// SPDX-License-Identifier: Apache-2.0

//! What the prober is handed beside what the image carries: the keys and
//! certificates the build made, the providers it stands for, the devices it
//! joins as, and the copy of the image's vault the test
//! opens (Q-170).

use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error, anyhow, bail};
use atomos_config::schema::secret_floor::{SAE_PASSPHRASE, SecretField, TSIG_SECRET};
use atomos_config::schema::vault::Unlock;
use atomos_output::Output;
use atomos_secret::SecretBox;
use atomos_test_world::claim::{Check, Claim};

use super::{Asked, Beside, Besides, Carried, Shadow, VaultCopy, plan, qemu};
use crate::command_line::arguments::Borrowed;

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
            found.push(format!("{account}\t{}\n", atomos_test_answer::escape(&key)));
        }
    }
    found.sort();
    Ok((!found.is_empty()).then(|| found.concat()))
}

/// The provider `keeper` names, as the prober stands for it, with the
/// secret the test's copy of the image's vault holds for the machine: a
/// TSIG secret held to its floor ([`TSIG_SECRET`]) as it is read, as the
/// build holds it, before the provider is stood for with it.
fn provided(
    keeper: &atomos_config::expectations::wire::Keeper,
    shadow: Option<&Shadow>,
    display: &str,
) -> Result<atomos_engine::world::Provided, Error> {
    let Some(shadow) = shadow else {
        bail!(
            "{display} keeps {} with a provider whose secret is in a vault the test does not \
             open: the image opens none at boot",
            keeper.domain
        );
    };
    let secret = shadow.vault.get(&keeper.entry).with_context(|| {
        format!(
            "the secret {} is kept with, {:?} in the vault",
            keeper.domain, keeper.entry
        )
    })?;
    if keeper.protocol == atomos_config::schema::dyndns::Protocol::Rfc2136 {
        let place = format!("{} of {display}", SecretField::DyndnsKey);
        if let Some(why) = TSIG_SECRET.refused(&keeper.entry, &place, secret.expose_secret()) {
            return Err(why.into());
        }
    }
    Ok(atomos_engine::world::provided(
        keeper,
        secret.expose_secret(),
    )?)
}

/// The DNS threat feeds `carried` fetches, as the world serves them
/// (decision 0089): a `page` line each, at the feed's host and path -- with
/// abuse.ch's key in it where the feed needs one, as the test's copy of the
/// vault holds it -- answering the world's list in the feed's format; the
/// project's collection at its URL, which the world asks no credentials
/// of. None where it fetches none.
fn fed(carried: &Carried, shadow: Option<&Shadow>, display: &str) -> Result<Option<String>, Error> {
    if carried.feeds.is_empty() {
        return Ok(None);
    }
    let mut lines = String::new();
    for fed in &carried.feeds {
        let Some(entry) = fed.entry.as_ref().filter(|_| fed.feed.keyed()) else {
            lines.push_str(&fed.page(""));
            continue;
        };
        let Some(shadow) = shadow else {
            bail!(
                "{display} fetches {} with abuse.ch's key from a vault the test does not open: \
                 the image opens none at boot",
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

/// What of the world the prober stands for with a secret of the test's copy
/// of the vault's.
#[derive(Debug)]
pub(super) struct Stood {
    /// The provider the domain is kept with.
    pub(super) provided: Option<atomos_engine::world::Provided>,
    /// The DNS threat feeds it fetches, a `page` line each ([`fed`]).
    pub(super) fed: Option<String>,
}

/// What the prober stands for of `carried`'s world ([`Stood`]).
pub(super) fn stood_for(
    carried: &Carried,
    shadow: Option<&Shadow>,
    display: &str,
) -> Result<Stood, Error> {
    Ok(Stood {
        provided: carried
            .keeper
            .as_ref()
            .map(|keeper| provided(keeper, shadow, display))
            .transpose()?,
        fed: fed(carried, shadow, display)?,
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
            // Held to its floor as the build holds it, and said of the place
            // the configuration refers to it at.
            let place = radio.place.to_string();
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
/// `claims` say it lets in (Q-251); then each device the image lets in on a
/// network of `tunnels` by the test world's own pair for it, which the test
/// world alone makes (Q-251; a fixture names its public half); and, on each
/// network of `tunnels` none of them is on, the test's own device, where the
/// build set an address aside. A device of the test world's is joined as
/// where the keys directory `keys` -- or, for a machine of a project, the
/// project's keys beside it, `shared` -- holds the machine's public half for
/// its network. None where there are none: what only a device asks is then
/// not asked, and said so.
///
/// # Errors
///
/// A borrowed file that cannot be read or is none, of a device the image does
/// not let in by that key -- which it would then not get in with --, a
/// test world's pair OpenSSL could not make, or a preshared key in the
/// test's copy of the vault that is none.
pub(super) fn devices(
    (keys, shared): (Option<&PathBuf>, Option<&Path>),
    (tunnels, claims): (&[atomos_config::expectations::wire::Tunnel], &[Claim]),
    borrowed: &[Borrowed],
    shadow: Option<&Shadow>,
) -> Result<Option<String>, Error> {
    use std::fmt::Write as _;

    let mut lines = String::new();
    let mut joined = std::collections::BTreeSet::new();
    for device in borrowed {
        let (line, network) = lent(device, tunnels, claims)?;
        lines.push_str(&line);
        joined.insert(network);
    }
    let server = |tunnel: &atomos_config::expectations::wire::Tunnel| {
        [keys.map(PathBuf::as_path), shared]
            .into_iter()
            .flatten()
            .find_map(|keys| {
                std::fs::read_to_string(keys.join(format!("wireguard-{}.pub", tunnel.network))).ok()
            })
    };
    for (tunnel, name, (key, address)) in let_in(tunnels, claims) {
        let pair = atomos_cryptography::wireguard::Pair::the_test_world_s(&tunnel.network, name)?;
        let Some(server) = server(tunnel).filter(|_| key == pair.public()) else {
            continue;
        };
        let preshared = preshared_of(shadow, &tunnel.network, name)?;
        // Everything through its tunnel, as for the test's own device below:
        // what reaches the machine is the machine's to let through.
        let _ = writeln!(
            lines,
            "{}\t{name}\t{address}\t{}\t{}\t{}\t0.0.0.0/0\t{}",
            tunnel.network,
            pair.private().expose_secret(),
            server.trim(),
            tunnel.port,
            preshared
                .as_ref()
                .map_or(atomos_engine::peers::NO_PRESHARED_KEY, |key| {
                    key.text().expose_secret()
                })
        );
        joined.insert(tunnel.network.clone());
    }
    for tunnel in tunnels
        .iter()
        .filter(|tunnel| !joined.contains(&tunnel.network))
    {
        let (Some(aside), Some(server)) = (&tunnel.aside, server(tunnel)) else {
            continue;
        };
        let pair = atomos_cryptography::wireguard::Pair::the_tests(&tunnel.network)?;
        // Everything through its tunnel: what reaches the machine is the
        // machine's to let through, as for every device the prober is.
        let _ = writeln!(
            lines,
            "{}\t{THE_TESTS}\t{aside}\t{}\t{}\t{}\t0.0.0.0/0\t-",
            tunnel.network,
            pair.private().expose_secret(),
            server.trim(),
            tunnel.port
        );
    }
    Ok((!lines.is_empty()).then_some(lines))
}

/// The preshared key the machine mixes into the handshakes of the device
/// `name` of `network`, as the test's copy of its vault holds it under the
/// device's entry (decision 0066): None where the test opens no vault, or
/// it holds none -- the build then refused the project already.
fn preshared_of(
    shadow: Option<&Shadow>,
    network: &str,
    name: &str,
) -> Result<Option<atomos_cryptography::wireguard::PresharedKey>, Error> {
    let entry = atomos_config::schema::wireguard::preshared_entry(network, name);
    let Some(held) = shadow.and_then(|shadow| shadow.vault.get(&entry).ok()) else {
        return Ok(None);
    };
    std::str::from_utf8(held.expose_secret())
        .ok()
        .and_then(|text| atomos_cryptography::wireguard::PresharedKey::read(text).ok())
        .map(Some)
        .with_context(|| {
            format!(
                "the preshared key {entry:?} in the vault is none: 32 bytes in base64, as `wg \
                 genpsk` prints them"
            )
        })
}

/// A tunnel, a device it lets in, and that device's key and address.
type LetIn<'a> = (
    &'a atomos_config::expectations::wire::Tunnel,
    &'a str,
    (&'a str, &'a str),
);

/// Every device the image's `claims` say a network of `tunnels` lets in:
/// each `wireguard:peer` claim's tunnel, device, key and the one address it
/// is let in from, in the claims' order.
fn let_in<'a>(
    tunnels: &'a [atomos_config::expectations::wire::Tunnel],
    claims: &'a [Claim],
) -> impl Iterator<Item = LetIn<'a>> {
    claims.iter().filter_map(move |claim| {
        let (network, name) = claim.id.strip_prefix("wireguard:peer/")?.split_once('/')?;
        let tunnel = tunnels.iter().find(|tunnel| tunnel.network == network)?;
        let (key, address) = declared(claims, network, name)?;
        Some((tunnel, name, (key, address.strip_suffix("/32")?)))
    })
}

/// What the machine's tunnel holds for the device `name` of `network`, as
/// its claim in `claims` asks it of the kernel -- its level, its origin, the
/// kind `wireguard-peer`, the tunnel, the device's key, `exactly` and its
/// address --: the key and the address. None where the image lets no such
/// device in.
fn declared<'a>(claims: &'a [Claim], network: &str, name: &str) -> Option<(&'a str, &'a str)> {
    let claimed = format!("wireguard:peer/{network}/{name}");
    atomos_test_world::claim::by_id(claims, &claimed).and_then(|claim| match &claim.check {
        Check::WireguardPeer {
            key: Some(key),
            exactly: true,
            allowed,
            ..
        } => match allowed.as_slice() {
            [address] => Some((key.as_str(), address.as_str())),
            _ => None,
        },
        _ => None,
    })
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
    claims: &[Claim],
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
    let declared = declared(claims, network, name).ok_or_else(|| {
        anyhow!(
            "{}: the image lets in no device {name:?} on {network:?}",
            said()
        )
    })?;
    let made = atomos_cryptography::wireguard::Pair::kept(joining.private.expose_secret())
        .with_context(|| format!("{}: its private key", said()))?;
    if made.public() != declared.0 {
        bail!(
            "{}: its key is not the one the image lets in for {name}, whose public half is {}",
            said(),
            declared.0
        );
    }
    if declared.1 != format!("{}/32", joining.address) {
        bail!(
            "{}: its address is {}, and the image lets {name} in at {}",
            said(),
            joining.address,
            declared.1
        );
    }
    Ok((
        format!("{network}\t{name}\t{}\n", joining.handed().expose_secret()),
        network.clone(),
    ))
}

/// The vault the test opens for the image (Q-170), where the image opens one
/// at boot, from the vault named for it, opened as [`crate::vault::as_written`]
/// opens it -- the project's by the administrator's key, a machine's own
/// by its passphrase -- and what opening it says, said on `output`: a copy
/// sealed under one of the run's own, which the image made for the test
/// carries; or, for an image fitted for a test already, which carries the
/// vault it was built with itself, that vault as it is written and its own
/// passphrase. Either way the machine is handed what opens what it carries
/// ([`opened`]) -- the unlock key the stand-in for atomos Setup installs it
/// with, and the passphrase its way asks for -- as a machine tested from its
/// configuration is. A WLAN it joins needs the copy: the access point the
/// test lays into the image it makes lets in with the passphrase the
/// machine is given, which only that copy holds.
pub(super) fn copied(
    asked: &Asked<'_>,
    carried: &Carried,
    (display, output): (&str, &Output),
) -> Result<Option<Shadow>, Error> {
    let image = said_to_be(&carried.image.uki);
    let shadow = carried
        .vault
        .map(|way| {
            let image = (way, carried.fitted, image.as_deref());
            shadow(asked, image, (display, output))
        })
        .transpose()?;
    if let Some(aerial) = carried.radios.first() {
        if shadow.is_none() {
            bail!(
                "{display} joins the WLAN {}, whose passphrase is in a vault the test does not \
                 open: the image opens none at boot",
                aerial.radio.network
            );
        }
        if carried.fitted {
            bail!(
                "{display} joins the WLAN {}, whose access point the test lays only into an \
                 image it makes for a test, and this one is fitted for a test already: test the \
                 image as it ships, or its configuration",
                aerial.radio.network
            );
        }
    }
    Ok(shadow)
}

/// The machine the image whose UKI is `uki` says it is: the `IMAGE_ID` of
/// its signed `.osrel`, as the build wrote it, read by the one reader of an
/// `os-release` ([`atomos_init::slot::field`]). None where it says none.
fn said_to_be(uki: &[u8]) -> Option<String> {
    let release = atomos_image::uki::carried(uki, atomos_image::uki::Section::OsRelease).ok()?;
    atomos_init::slot::field(std::str::from_utf8(release).ok()?, "IMAGE_ID").map(str::to_owned)
}

/// [`copied`]'s vault, of an image whose vault opens `way`, which is
/// `fitted` for a test already or not and says it is the machine `image`
/// ([`said_to_be`]): of the vault it was built with, named -- the
/// project's, of which the machine's keys directory says whose vault it
/// keeps the image's, held to the machine the image says it is
/// ([`crate::vault::as_written`]) -- and refused where none is, naming the
/// project's vault beside the project's keys directory the image's lies in.
fn shadow(
    asked: &Asked<'_>,
    (way, fitted, image): (Unlock, bool, Option<&str>),
    (display, output): (&str, &Output),
) -> Result<Shadow, Error> {
    let Some(built_with) = asked.vault else {
        let how = if fitted {
            "a test hands it what opens the vault it was built with, which it carries"
        } else {
            "a test opens a copy of it under a passphrase of its own"
        };
        let vault = asked
            .project_keys
            .and_then(crate::vault::of_the_project_keys)
            .map_or_else(|| "<file>".to_owned(), |vault| vault.display().to_string());
        bail!(
            "{display} opens its vault at boot by its {}, and {how}: name the vault it was built \
             with -- the project's, --vault {vault}, from which your administrator key opens the \
             machine's, or the machine's own in a file of its own -- or test the configuration \
             it is beside",
            way.word()
        );
    };
    let of = (
        built_with,
        asked.opened,
        asked.building.keys.map(PathBuf::as_path),
        image,
    );
    let (written, passphrase, vault) = if fitted {
        crate::vault::as_written(of, asked.asking, output)
            .with_context(|| format!("{display}: the vault it carries"))?
    } else {
        crate::vault::shadow(of, asked.asking, output)
            .with_context(|| format!("{display}: the test's copy of its vault"))?
    };
    Ok(Shadow {
        copy: VaultCopy::new(written, passphrase),
        way,
        vault,
    })
}

/// The copy of the vault a machine's build wrote, as the image carries it,
/// with the passphrase it opens with -- none where the build wrote none.
pub(super) fn copy_of(vault: Option<&(String, SecretBox<str>)>) -> Option<VaultCopy> {
    vault.map(|(written, passphrase)| {
        let passphrase = SecretBox::new(Box::from(passphrase.expose_secret()));
        VaultCopy::new(written.clone(), passphrase)
    })
}

/// How the machine is handed what opens the copy ([`vault_handed`]), each
/// through the files `at` names.
pub(super) fn opened<'a>(
    shadow: &'a Shadow,
    at: (&'a Path, &'a Path),
) -> Result<qemu::Opened<'a>, Error> {
    vault_handed(shadow.way, &shadow.copy, at)
}

/// How a machine whose vault, as its `copy` has it, opens `way` is handed
/// what opens it: on every way, the unlock key the copy's passphrase gives,
/// derived here once, as the test hands what it stands in for atomos Setup
/// with (`atomos_test_image::fitting::SETUP_CREDENTIAL`, decision 0258 as
/// amended 2026-12-23, D-20261224-0120), so that the installation derives
/// nothing from a passphrase: a binary credential, its bytes in base64 as
/// systemd reads them, from `installed`; and at every start after -- the
/// device's key sealed to the TPM, or wrapped under that key -- nothing more
/// where its TPM opens it, the passphrase as its hypervisor hands the
/// credential, from `credential`, or the passphrase typed at its console.
/// Each file one only this user reads.
///
/// # Errors
///
/// The unlock key cannot be derived, or a file cannot be made or written.
pub(super) fn vault_handed<'a>(
    way: Unlock,
    copy: &'a VaultCopy,
    (installed, credential): (&'a Path, &'a Path),
) -> Result<qemu::Opened<'a>, Error> {
    use atomos_qemu::machine::Credential;
    let unlock = atomos_vault::UnlockKey::derived(&copy.written, &copy.passphrase)
        .context("the unlock key of the vault the machine carries")?;
    let encoded: SecretBox<str> =
        SecretBox::from(atomos_cryptography::base64::encode(unlock.expose_secret()));
    Credential::kept_binary(
        installed,
        atomos_test_image::fitting::SETUP_CREDENTIAL,
        encoded.expose_secret(),
    )
    .with_context(|| format!("keeping the unlock key in {}", installed.display()))?;
    let by = match way {
        Unlock::Hypervisor => {
            Credential::kept(credential, "atomos.vault", copy.passphrase.expose_secret())
                .with_context(|| format!("keeping the passphrase in {}", credential.display()))?;
            qemu::By::Credential(credential)
        }
        Unlock::Tpm => qemu::By::Tpm,
        Unlock::Passphrase => qemu::By::Typed(&copy.passphrase),
    };
    // The test's stand-in for atomos Setup installs it at the first start,
    // and starts the machine again (decision 0258).
    Ok(qemu::Opened { installed, by })
}

/// The files the prober is handed: the claims it asks -- the image's, or
/// none -- the image's networks and world, which of its cards is on which
/// wire, and the world's names, signed for the run with a key of its own
/// (Q-151), and its clock, certified for the run for every time server the
/// image keeps time from (Q-150), the provider of its domain (Q-135) and
/// the pages its project's tests ask it for (M1.7): the prober serves them
/// and holds no key but the clock's -- and, standing
/// for that provider, the secret the machine keeps its domain with, in the
/// run's directory, which only this user reads -- each packed, as the
/// prober reads what it is handed (`atomos-test-handed`).
pub(super) fn handed(
    run: &Path,
    carried: &Carried,
    asking: &[Claim],
    keys: Beside<'_>,
) -> Result<Vec<(&'static str, PathBuf)>, Error> {
    let (provider, fed) = keys.stood.map_or((None, None), |stood| {
        (stood.provided.as_ref(), stood.fed.as_deref())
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
        .chain(
            carried
                .feeds
                .iter()
                .map(atomos_config::expectations::wire::Fed::host),
        )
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
        ("claims", claims_file(asking)),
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
    .chain(keys.left_out.map(|left| ("left-out", left.to_owned())))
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
    .map(|(name, text)| Ok((name, atomos_test_image::handed::written(run, name, &text)?)))
    .collect()
}

/// `claims` as the claims file holds them, a line each: what the prober
/// asks. Written again by the one writer from the claims read once from the
/// image ([`super::carried`]), so that the prober is handed what this run
/// read -- every line of it a claim -- and nothing else.
fn claims_file(claims: &[Claim]) -> String {
    claims
        .iter()
        .map(|claim| {
            atomos_test_world::claim::written(&claim.id, claim.level, &claim.origin, &claim.check)
        })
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

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_config::expectations::wire;
    use atomos_cryptography::policy::keys::KeyKind;
    use atomos_cryptography::wireguard::Pair;
    use atomos_port::Port;
    use atomos_test_world::claim::{Argv, Check, Claim, Level, WindowScale};

    use super::{claims_file, devices, fed, instance_root, logins, proven, vault_handed};
    use crate::command_line::arguments::Borrowed;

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
    fn the_prober_is_handed_the_claims_the_run_read_as_the_build_writes_them() {
        // Technique: round trip through the one writer and the one reader,
        // with a field the line escapes and a kind whose last field is left
        // out. Oracle: the build's own writer, line for line, and the
        // reader giving back each claim it was handed.
        let claims = vec![
            Claim {
                id: "wireguard:peer/lab/camera".to_owned(),
                level: Level::Two,
                origin: "networks.wireguard.peers.key:12".to_owned(),
                check: Check::CommandOutputContains {
                    argv: Argv::new(vec!["wg".to_owned(), "show".to_owned(), "lab".to_owned()]),
                    needle: "a2V5\t10.98.0.2/32\n".to_owned(),
                },
            },
            Claim {
                id: "firewall:synproxy/uplink/22".to_owned(),
                level: Level::Four,
                origin: "networks.internet:3".to_owned(),
                check: Check::Synproxied {
                    network: "uplink".to_owned(),
                    port: Port::tcp(22),
                    scale: WindowScale::of(7),
                    crowd: 20,
                },
            },
        ];
        let file = claims_file(&claims);
        assert_eq!(
            file,
            "wireguard:peer/lab/camera\t2\tnetworks.wireguard.peers.key:12\tcommand-contains\t\
             a2V5\\t10.98.0.2/32\\n\twg\tshow\tlab\n\
             firewall:synproxy/uplink/22\t4\tnetworks.internet:3\tsynproxied\tuplink\ttcp/22\t7\t20\n"
        );
        assert_eq!(atomos_test_world::claim::read(&file), (claims, Vec::new()));
        assert_eq!(claims_file(&[]), "");
    }

    #[test]
    fn the_threat_feeds_are_handed_as_pages_with_the_key_the_test_s_vault_holds() {
        // Decision 0089: a feed without a key at its address; URLhaus at the
        // path its key is in, as the test's copy of the vault holds it; and
        // a keyed feed with no copy of the vault to read it from refused.
        use atomos_config::expectations::wire::Fed;
        use atomos_feeds::feed::Feed;
        use atomos_secret::{Buffer, SecretBox};
        let mut carried = super::super::tests::wired("", "", Vec::new());
        assert_eq!(fed(&carried, None, "gw").expect("none"), None);
        carried.feeds = vec![
            Fed {
                feed: Feed::Feodo,
                entry: None,
                collection: None,
            },
            Fed {
                feed: Feed::Urlhaus,
                entry: Some("abuse-ch".to_owned()),
                collection: None,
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
            copy: super::VaultCopy::new(String::new(), passphrase),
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
            .put("abuse-ch", &Buffer::from(&b"sesame\n"[..]))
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
        let stood = super::stood_for(&carried, Some(&shadow), "gw").expect("stood for");
        assert!(stood.provided.is_none(), "no keeper");
        assert_eq!(stood.fed, Some(pages));
        vault_with_bytes(&carried, shadow);
    }

    /// A key that is not text is said as such.
    fn vault_with_bytes(carried: &super::Carried, mut shadow: super::Shadow) {
        use atomos_secret::Buffer;
        shadow
            .vault
            .put("abuse-ch", &Buffer::from(&[0xff_u8, 0xfe][..]))
            .expect("kept");
        let said = fed(carried, Some(&shadow), "gw").expect_err("bytes");
        assert!(
            atomos_error::said(said.as_ref()).contains("is not text"),
            "{}",
            atomos_error::said(said.as_ref())
        );
    }

    #[test]
    fn everything_the_prober_is_handed_is_a_file_of_the_run_s_named_as_it_reads_it() {
        // Technique: scenario over `handed`; oracle: the names the prober
        // reads (testd's prober reads each by its name) and what each holds
        // -- the provider's terms, the feeds' pages after the world, the
        // neighbours' networks and wires after the image's own, the breaking
        // boot's `unasked` and the networks a neighbour provides.
        use atomos_config::expectations::wire::{Fed, Keeper};
        use atomos_config::schema::dyndns::Protocol;
        let temporary = tempfile::Builder::new()
            .prefix("atomos-cli-handed-")
            .tempdir()
            .expect("a directory of the test's own");
        let run = temporary.path();
        let mut carried = super::super::tests::wired("lan\tprovider\n", "", Vec::new());
        carried.keeper = Some(Keeper {
            protocol: Protocol::Rfc2136,
            server: "ns1.example.org".to_owned(),
            domain: "gw.example.org".to_owned(),
            account: "gw-key.".to_owned(),
            entry: "dyndns-key".to_owned(),
            address_from: None,
        });
        carried.feeds = vec![Fed {
            feed: atomos_feeds::feed::Feed::Feodo,
            entry: None,
            collection: None,
        }];
        let holding = shadow_holding(&[("dyndns-key", THIRTY_TWO_BYTES)]);
        let stood = super::stood_for(&carried, Some(&holding), "gw").expect("stood for");
        let pages = stood.fed.clone().expect("the feed's page");
        let terms = stood.provided.as_ref().expect("a provider").terms.clone();
        let besides = super::Besides {
            world_networks: "fibre\tconsumer\n".to_owned(),
            world_wires: "52:54:00:00:41:01\tfibre\n".to_owned(),
            certified: vec!["files.example.org".to_owned()],
            ..super::Besides::default()
        };
        let keys = super::Beside {
            authority: Some("the root\n"),
            devices: Some("lab\tcamera\n"),
            logins: Some("root\tkey\n"),
            stood: Some(&stood),
            left_out: Some("disturbing:x\n"),
            warn: None,
            provided: Some("lan\tgw\t-\t192.168.10.1/24\t-\t-\n"),
            besides: Some(&besides),
            unasked: true,
        };
        let claim = "a\t2\tf:-\tcommand-succeeds\ttrue\n";
        let (asking, unreadable) = atomos_test_world::claim::read(claim);
        assert_eq!(unreadable, Vec::new(), "the claim read");
        let handed = super::handed(run, &carried, &asking, keys).expect("handed");
        let names: Vec<&str> = handed.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            names,
            [
                "claims",
                "networks",
                "world",
                "wires",
                "zone",
                "clock",
                "authority",
                "devices",
                "logins",
                "provider",
                "left-out",
                "unasked",
                "provided"
            ]
        );
        // Each packed as QEMU hands it, and kept whole beside it for
        // whoever reads the run.
        let holds = |name: &str| {
            let (_, file) = handed
                .iter()
                .find(|(handed, _)| *handed == name)
                .expect("handed");
            assert_eq!(file, &run.join(atomos_test_handed::packed_name(name)));
            std::fs::read_to_string(run.join(name)).expect("read")
        };
        assert_eq!(holds("claims"), claim);
        assert_eq!(holds("networks"), "lan\tprovider\nfibre\tconsumer\n");
        assert_eq!(holds("world"), pages);
        assert_eq!(holds("wires"), "52:54:00:00:41:01\tfibre\n");
        assert_eq!(holds("provider"), terms);
        assert_eq!(
            holds("unasked"),
            "asked a claim at a time, as the breaking run asks it\n"
        );
        assert_eq!(holds("provided"), "lan\tgw\t-\t192.168.10.1/24\t-\t-\n");
        // The world's certificate is for the provider's host, the
        // neighbours' and the feed's: each a name the zone signs.
        let zone = holds("zone");
        for host in [
            "ns1.example.org",
            "files.example.org",
            "feodotracker.abuse.ch",
        ] {
            assert!(zone.contains(host), "{host}: {zone}");
        }
    }

    /// `copied` of the image `carried`, called gw, what its opening says
    /// said where no test reads it.
    fn copied_gw(
        asked: &super::Asked<'_>,
        carried: &super::Carried,
    ) -> Result<Option<super::Shadow>, anyhow::Error> {
        super::copied(asked, carried, ("gw", &atomos_output::Output::new(false)))
    }

    /// What `copied` refused with, said; a copy where it was to refuse is
    /// the test's failure.
    fn refused(copied: Result<Option<super::Shadow>, anyhow::Error>) -> String {
        match copied {
            Err(error) => atomos_error::said(error.as_ref()),
            Ok(copy) => panic!("copied, not refused: a copy {}", copy.is_some()),
        }
    }

    #[test]
    fn the_copy_of_the_vault_is_opened_where_the_image_opens_one_at_boot_unfitted() {
        // Technique: decision table over `copied` (vault way x fitted x
        // built-with x WLAN); oracle: Q-170 -- a copy only where the image
        // opens its vault at boot and is not fitted for a test, opened with
        // the build's passphrase, refused naming what is missing otherwise.
        use atomos_config::schema::vault::Unlock;
        use atomos_secret::{Buffer, SecretBox};

        use crate::testing::qemu::{By, Opened};
        use crate::vault::Asking;
        let (asking, proofs) = (Asking::new(true), atomos_modulekit::proofs::Kept::new());
        let passphrase: SecretBox<str> = SecretBox::from(String::from("the build's"));
        let mut built =
            atomos_vault::Vault::create(&passphrase, atomos_cryptography::password::Cost::FLOOR)
                .expect("a vault");
        built
            .put("dyndns-key", &Buffer::from(&b"sesame"[..]))
            .expect("kept");
        let directory = tempfile::Builder::new()
            .prefix("atomos-cli-copied-")
            .tempdir()
            .expect("a directory of the test's own");
        let built_with = directory.path().join("built.vault");
        std::fs::write(&built_with, built.written().expect("written")).expect("kept");
        let wrong: SecretBox<str> = SecretBox::from(String::from("another"));
        let mut carried = super::super::tests::wired("", "", Vec::new());
        let plainly = crate::testing::tests::asked_plainly(&asking, &proofs);
        // No vault opened at boot: no copy.
        assert!(copied_gw(&plainly, &carried).expect("none").is_none());
        carried.vault = Some(Unlock::Hypervisor);
        assert_eq!(
            refused(copied_gw(&plainly, &carried)),
            "gw opens its vault at boot by its hypervisor, and a test opens a copy of it under a \
             passphrase of its own: name the vault it was built with -- the project's, --vault \
             <file>, from which your administrator key opens the machine's, or the machine's own \
             in a file of its own -- or test the configuration it is beside"
        );
        let mut asked = plainly;
        asked.vault = Some(crate::vault::BuiltWith::File(&built_with));
        asked.opened = Some(&wrong);
        let unopened = refused(copied_gw(&asked, &carried));
        assert!(
            unopened.starts_with(&format!(
                "gw: the test's copy of its vault: opening the vault at {}",
                built_with.display()
            )),
            "{unopened}"
        );
        asked.opened = Some(&passphrase);
        let shadow = copied_gw(&asked, &carried)
            .expect("copied")
            .expect("a copy");
        assert_eq!(shadow.way, Unlock::Hypervisor);
        assert_eq!(
            shadow
                .vault
                .get("dyndns-key")
                .expect("held")
                .expose_secret(),
            b"sesame"
        );
        // The copy is sealed under the run's own passphrase, not the build's.
        assert!(atomos_vault::Vault::open(&shadow.copy.written, &shadow.copy.passphrase).is_ok());
        assert!(atomos_vault::Vault::open(&shadow.copy.written, &passphrase).is_err());
        let credential = directory.path().join("atomos.vault");
        let installed = directory.path().join("atomos.test.setup");
        let opened = super::opened(&shadow, (&installed, &credential)).expect("handed");
        assert!(
            matches!(
                opened,
                Opened { installed: at, by: By::Credential(path) }
                    if path == credential && at == installed
            ),
            "{opened:?}"
        );
        // Fitted for a test already: the vault it carries is named or the
        // test is refused (what it is handed is
        // `a_machine_fitted_for_a_test_already_is_handed_both_credentials`'s);
        // and a WLAN it joins is refused, its access point laid only into an
        // image the test makes.
        carried.fitted = true;
        let unnamed = crate::testing::tests::asked_plainly(&asking, &proofs);
        assert_eq!(
            refused(copied_gw(&unnamed, &carried)),
            "gw opens its vault at boot by its hypervisor, and a test hands it what opens the \
             vault it was built with, which it carries: name the vault it was built with -- the \
             project's, --vault <file>, from which your administrator key opens the machine's, or \
             the machine's own in a file of its own -- or test the configuration it is beside"
        );
        carried.radios = vec![super::plan::Aerial {
            radio: atomos_config::expectations::wire::Radio {
                network: "wlan".to_owned(),
                ssid: "atomos".to_owned(),
                entry: "wlan-passphrase".to_owned(),
                place: "networks.wifi.passphrase:6:19".parse().expect("an origin"),
            },
            port: "52:54:00:00:00:03".to_owned(),
            wire: "52:54:00:00:00:04".to_owned(),
        }];
        assert_eq!(
            refused(copied_gw(&asked, &carried)),
            "gw joins the WLAN wlan, whose access point the test lays only into an image it \
             makes for a test, and this one is fitted for a test already: test the image as it \
             ships, or its configuration"
        );
        // Opening no vault at boot, a WLAN it joins is refused: no vault the
        // test opens holds its passphrase.
        carried.vault = None;
        assert_eq!(
            refused(copied_gw(&asked, &carried)),
            "gw joins the WLAN wlan, whose passphrase is in a vault the test does not open: the \
             image opens none at boot"
        );
    }

    /// Verifies: REQ-VAULT-361. Technique: partition. Oracle: specification.
    ///
    /// An image of a project's machine, whatever way its vault opens at
    /// boot (a TPM's too), is tested with the vault the project's vault
    /// keeps for it, opened with the administrator's key, its passphrase
    /// never asked; unnamed, the refusal names the project's vault beside
    /// the project's keys directory (realuse-r17-4). The partitions: each
    /// way a vault opens at boot, fitted for a test already or not. The
    /// expected vault and passphrase are those the build's own
    /// `of_the_machine` kept: the copy opens by the run's passphrase alone,
    /// and an image fitted already is handed the build's.
    #[test]
    fn an_image_of_a_project_s_machine_is_tested_with_its_vault_from_the_project_s() {
        use atomos_config::schema::vault::Unlock;

        let (at, project, asking, _) = crate::vault::tests::a_project_s_vault();
        let built = crate::vault::of_the_machine(
            &crate::vault::tests::as_read(&project),
            &asking,
            "gw",
            &crate::vault::tests::wanted(&["pppoe-isp"]),
        )
        .expect("built");
        let vault = crate::vault::beside(&project);
        let project_keys = at.path().join("atomos.project.keys");
        let keys = project_keys.join("gw");
        let mut carried = super::super::tests::wired("", "", Vec::new());
        carried.vault = Some(Unlock::Tpm);
        let proofs = atomos_modulekit::proofs::Kept::new();
        let mut asked = crate::testing::tests::asked_plainly(&asking, &proofs);
        asked.project_keys = Some(project_keys.as_path());
        assert_eq!(
            refused(copied_gw(&asked, &carried)),
            format!(
                "gw opens its vault at boot by its tpm, and a test opens a copy of it under a \
                 passphrase of its own: name the vault it was built with -- the project's, \
                 --vault {}, from which your administrator key opens the machine's, or the \
                 machine's own in a file of its own -- or test the configuration it is beside",
                std::fs::canonicalize(&project_keys)
                    .expect("the project's keys")
                    .with_file_name("atomos.project.vault")
                    .display()
            )
        );
        asked.vault = Some(crate::vault::BuiltWith::File(&vault));
        asked.building.keys = Some(&keys);
        for way in [Unlock::Hypervisor, Unlock::Passphrase, Unlock::Tpm] {
            carried.vault = Some(way);
            carried.fitted = false;
            let shadow = copied_gw(&asked, &carried)
                .expect("copied")
                .expect("a copy");
            assert_eq!(shadow.way, way);
            assert_eq!(
                shadow.vault.get("pppoe-isp").expect("held").expose_secret(),
                b"line"
            );
            assert!(
                atomos_vault::Vault::open(&shadow.copy.written, &shadow.copy.passphrase).is_ok()
            );
            assert!(atomos_vault::Vault::open(&shadow.copy.written, &built.passphrase).is_err());
            carried.fitted = true;
            let fitted = copied_gw(&asked, &carried)
                .expect("opened")
                .expect("what it carries");
            assert_eq!(fitted.copy.written, built.written);
            assert_eq!(
                fitted.copy.passphrase.expose_secret(),
                built.passphrase.expose_secret()
            );
        }
    }

    /// Verifies: REQ-VAULT-361. Technique: partition. Oracle: the review's
    /// scenario (testbuiltimage review 2, finding 2).
    ///
    /// An image of one machine of a project, tested with the keys directory
    /// of another -- the project's db certificate above both boots it --
    /// is refused before its vault is opened, by the machine its own signed
    /// `os-release` says it is (`IMAGE_ID`); the image of the machine whose
    /// keys are named is handed that machine's vault.
    #[test]
    fn an_image_is_handed_only_the_vault_of_the_machine_it_says_it_is() {
        use atomos_config::schema::vault::Unlock;

        use crate::testing::enrolling::tests::an_image_released;
        let (at, project, asking, _) = crate::vault::tests::a_project_s_vault();
        crate::vault::of_the_machine(
            &crate::vault::tests::as_read(&project),
            &asking,
            "gw",
            &crate::vault::tests::wanted(&["pppoe-isp"]),
        )
        .expect("built");
        let vault = crate::vault::beside(&project);
        let project_keys = at.path().join("atomos.project.keys");
        let keys = project_keys.join("gw");
        let proofs = atomos_modulekit::proofs::Kept::new();
        let mut asked = crate::testing::tests::asked_plainly(&asking, &proofs);
        asked.vault = Some(crate::vault::BuiltWith::File(&vault));
        asked.building.keys = Some(&keys);
        let mut carried = super::super::tests::wired("", "", Vec::new());
        carried.vault = Some(Unlock::Hypervisor);
        carried.image.uki = an_image_released("ID=atomos\nIMAGE_ID=laptop\n", "");
        assert_eq!(
            refused(copied_gw(&asked, &carried)),
            format!(
                "gw: the test's copy of its vault: --keys names {}, the keys directory of gw, and \
                 the image is laptop, as it says itself (its IMAGE_ID): laptop's vault is not \
                 gw's. Name its own keys directory, {}",
                keys.display(),
                project_keys.join("laptop").display()
            )
        );
        carried.image.uki = an_image_released("ID=atomos\nIMAGE_ID=gw\n", "");
        let shadow = copied_gw(&asked, &carried)
            .expect("copied")
            .expect("a copy");
        assert_eq!(
            shadow.vault.get("pppoe-isp").expect("held").expose_secret(),
            b"line"
        );
    }

    #[test]
    fn a_machine_fitted_for_a_test_already_is_handed_both_credentials() {
        // Technique: partition over the ways a vault opens at boot, of an
        // image fitted for a test already -- one `atomos test <image.img>`
        // boots as it is, which carries the vault it was built with (the
        // look of 2026-12-29: such a machine was handed neither credential,
        // and its stand-in for atomos Setup and its keyring failed). Oracle:
        // decision 0258 as amended 2026-12-23, D-20261224-0120 -- the
        // stand-in's credential `atomos.test.setup` is the unlock key that
        // vault gives under its own passphrase, and the hypervisor's way
        // hands that passphrase as `atomos.vault`: each file exactly as a
        // machine of the project's own, built from its configuration, is
        // handed it ([`super::copy_of`], [`super::vault_handed`]).
        use atomos_config::schema::vault::Unlock;
        use atomos_secret::{Buffer, SecretBox};

        use crate::testing::qemu::By;
        let passphrase: SecretBox<str> = SecretBox::from(String::from("the machine's own"));
        let mut built =
            atomos_vault::Vault::create(&passphrase, atomos_cryptography::password::Cost::FLOOR)
                .expect("a vault");
        built
            .put("abuse-ch", &Buffer::from(&b"sesame"[..]))
            .expect("kept");
        let directory = tempfile::Builder::new()
            .prefix("atomos-cli-fitted-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = directory.path();
        let built_with = at.join("vault");
        let written = built.written().expect("written");
        std::fs::write(&built_with, &written).expect("kept");
        let asking = crate::vault::Asking::new(true);
        let proofs = atomos_modulekit::proofs::Kept::new();
        let mut asked = crate::testing::tests::asked_plainly(&asking, &proofs);
        asked.vault = Some(crate::vault::BuiltWith::File(&built_with));
        asked.opened = Some(&passphrase);
        let mut carried = super::super::tests::wired("", "", Vec::new());
        carried.fitted = true;
        let unlock = atomos_vault::UnlockKey::derived(&written, &passphrase).expect("derived");
        let setup = format!(
            "io.systemd.credential.binary:{}={}",
            atomos_test_image::fitting::SETUP_CREDENTIAL,
            atomos_cryptography::base64::encode(unlock.expose_secret())
        );
        let read = |file: &Path| std::fs::read_to_string(file).expect("handed");
        for way in [Unlock::Hypervisor, Unlock::Passphrase, Unlock::Tpm] {
            carried.vault = Some(way);
            let shadow = copied_gw(&asked, &carried)
                .expect("opened")
                .expect("what it carries");
            // The vault it carries as it is written, never a copy sealed
            // under a passphrase of the run's, and open for what the world
            // stands for: abuse.ch's key.
            assert_eq!(shadow.way, way);
            assert_eq!(shadow.copy.written, written);
            assert_eq!(
                shadow.copy.passphrase.expose_secret(),
                passphrase.expose_secret()
            );
            assert_eq!(
                shadow.vault.get("abuse-ch").expect("held").expose_secret(),
                b"sesame"
            );
            let files = |whose: &str| {
                let file = |kind: &str| at.join(format!("{way:?}.{whose}.{kind}.credential"));
                (file("setup"), file("vault"))
            };
            let (installed, credential) = files("fitted");
            let opened = super::opened(&shadow, (&installed, &credential)).expect("handed");
            assert_eq!(opened.installed, installed.as_path());
            assert_eq!(read(&installed), setup, "{way:?}");
            // As a machine built from its configuration is handed it.
            let kept = (
                written.clone(),
                SecretBox::from(String::from("the machine's own")),
            );
            let own = super::copy_of(Some(&kept)).expect("a copy");
            let (setup_file, vault_file) = files("built");
            let theirs = vault_handed(way, &own, (&setup_file, &vault_file)).expect("handed");
            assert_eq!(read(&installed), read(&setup_file), "{way:?}");
            match (opened.by, theirs.by) {
                (By::Credential(file), By::Credential(built_file)) => {
                    assert_eq!(way, Unlock::Hypervisor);
                    assert_eq!(file, credential.as_path());
                    assert_eq!(
                        read(file),
                        "io.systemd.credential:atomos.vault=the machine's own"
                    );
                    assert_eq!(read(file), read(built_file));
                }
                (By::Typed(typed), By::Typed(_)) => {
                    assert_eq!(way, Unlock::Passphrase);
                    assert_eq!(typed.expose_secret(), "the machine's own");
                }
                (By::Tpm, By::Tpm) => assert_eq!(way, Unlock::Tpm),
                (ours, other) => panic!("{way:?}: {ours:?} handed, and {other:?} when built"),
            }
        }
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

    /// The preshared key a device's file holds in these tests.
    const PRESHARED: &str = "cHJlc2hhcmVkLCAzMiBieXRlcywgdGhlIHBhaXIncyE=";

    /// A gateway whose lab is a network of its own, with a camera whose key
    /// is `camera`'s public half -- and the claims its image carries.
    fn a_lab(camera: &str) -> (atomos_config::schema::Config, Vec<Claim>) {
        let config = atomos_config::recommended::machine(
            &format!(
                "name: gw\ndomain: office.example.com\nnetworks:\n  - name: uplink\n    internet: \
                 exposed\n  - name: lab\n    range: 10.98.0.0/24\n    vpn:\n      port: \
                 51822\n      peers:\n        - name: camera\n          address: 10.98.0.2\n          \
                 key: {camera}\nmachines:\n  - name: gw\n    instances: one\n"
            ),
            "gw",
            "networks:\n  - network: uplink\n  - network: lab\n    role: provider\ndns:\n  \
             upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n",
        )
        .expect("it assembles");
        let text =
            atomos_config::expectations::wire::write(&atomos_config::expectations::derive(&config));
        let (claims, unreadable) = atomos_test_world::claim::read(&text);
        assert_eq!(unreadable, [], "every line the build writes is a claim");
        (config, claims)
    }

    #[test]
    fn a_borrowed_device_is_stood_as_where_the_image_lets_its_key_in() {
        // Q-251: the camera's own file, its key the one the lab lets in. The
        // prober then joins as it as it joins as a device whose pair the build
        // made -- the same line -- and the test's own device is not needed.
        let camera = Pair::made(KeyKind::WireGuardPeer).expect("a pair");
        let (config, claims) = a_lab(camera.public());
        let world = wire::world_read(&wire::world(&config)).expect("the world");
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
                (private, PRESHARED),
                "c2VydmVyJ3MgcHVibGljIGhhbGYsIDMyIGJ5dGVzISE=",
            )
            .expect("a file");
            std::fs::write(&file, text.expose_secret()).expect("written");
            file
        };
        let own = written("camera.conf", camera.private().expose_secret(), 0);
        let lent = |file: &Path| -> Result<Option<String>, anyhow::Error> {
            devices(
                (None, None),
                (&world.tunnels, &claims),
                &[format!("lab/camera={}", file.display())
                    .parse::<Borrowed>()
                    .expect("a device's file")],
                None,
            )
        };
        let line = lent(&own).expect("lent").expect("a line");
        assert_eq!(
            line,
            format!(
                "lab\tcamera\t10.98.0.2\t{}\tc2VydmVyJ3MgcHVibGljIGhhbGYsIDMyIGJ5dGVzISE=\t\
                 51822\t10.98.0.0/24\t{PRESHARED}\n",
                camera.private().expose_secret()
            )
        );
        // Another key the lab does not let in, said before anything boots.
        let other = Pair::made(KeyKind::WireGuardPeer).expect("a pair");
        let stranger = written("stranger.conf", other.private().expose_secret(), 0);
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
                None,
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
    fn a_device_whose_claim_has_another_shape_is_let_in_by_none() {
        // The camera's claim in another shape than the build writes -- its
        // address among the peer's rather than exactly -- lets it in no more
        // than no claim does; the claims the build writes let it in.
        let camera = Pair::made(KeyKind::WireGuardPeer).expect("a pair");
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
        let file = temporary.path().join("camera.conf");
        let text = atomos_engine::peers::file(
            &config,
            access,
            &access.peers.value[0],
            (camera.private().expose_secret(), PRESHARED),
            "c2VydmVyJ3MgcHVibGljIGhhbGYsIDMyIGJ5dGVzISE=",
        )
        .expect("a file");
        std::fs::write(&file, text.expose_secret()).expect("written");
        let lent = |claims: &[Claim]| {
            devices(
                (None, None),
                (&world.tunnels, claims),
                &[format!("lab/camera={}", file.display())
                    .parse::<Borrowed>()
                    .expect("a device's file")],
                None,
            )
        };
        let mut among = claims.clone();
        for claim in &mut among {
            if let Check::WireguardPeer { exactly, .. } = &mut claim.check {
                *exactly = false;
            }
        }
        assert_ne!(among, claims);
        let refused = lent(&among).expect_err("refused");
        assert!(
            atomos_error::said(refused.as_ref()).contains("lets in no device"),
            "{}",
            atomos_error::said(refused.as_ref())
        );
        assert!(lent(&claims).expect("lent").is_some());
    }

    #[test]
    fn a_claim_of_the_device_s_id_that_asks_the_tunnel_nothing_lets_nobody_in() {
        // Error guessing; oracle: a claim of the device's id that asks no
        // command of the tunnel names no key, and the device is refused as
        // one the image does not let in.
        let camera = Pair::made(KeyKind::WireGuardPeer).expect("a pair");
        let (config, mut claims) = a_lab(camera.public());
        let world = atomos_config::expectations::wire::world_read(
            &atomos_config::expectations::wire::world(&config),
        )
        .expect("the world");
        let access = &config.wireguard[0];
        let temporary = tempfile::Builder::new()
            .prefix("atomos-borrowed-")
            .tempdir()
            .expect("a directory of the test's own");
        let own = temporary.path().join("camera.conf");
        let text = atomos_engine::peers::file(
            &config,
            access,
            &access.peers.value[0],
            (camera.private().expose_secret(), PRESHARED),
            "c2VydmVyJ3MgcHVibGljIGhhbGYsIDMyIGJ5dGVzISE=",
        )
        .expect("a file");
        std::fs::write(&own, text.expose_secret()).expect("written");
        let device = claims
            .iter_mut()
            .find(|claim| claim.id == "wireguard:peer/lab/camera")
            .expect("the device's claim");
        device.check = atomos_test_world::claim::Check::MachineIdKept;
        let refused = devices(
            (None, None),
            (&world.tunnels, &claims),
            &[format!("lab/camera={}", own.display())
                .parse::<Borrowed>()
                .expect("a device's file")],
            None,
        )
        .expect_err("refused");
        assert!(
            atomos_error::said(refused.as_ref()).contains("lets in no device"),
            "{}",
            atomos_error::said(refused.as_ref())
        );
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
        // A key that cannot be read is said, naming it, not left out.
        std::fs::create_dir(keys.join("ssh-admin")).expect("a directory");
        let unread = logins(Some(&keys)).expect_err("a directory under a key's name");
        assert!(
            atomos_error::said(unread.as_ref())
                .starts_with(&format!("reading {}", keys.join("ssh-admin").display())),
            "{}",
            atomos_error::said(unread.as_ref())
        );
    }

    #[test]
    fn the_test_world_s_devices_are_joined_as_and_the_test_s_own_where_none_is() {
        // Technique: scenario over `devices` from the image's claims; oracle:
        // Q-251 -- a line for each device the image lets in by the test
        // world's own pair for it, as a borrowed device's line is, and none
        // for a device whose key is another's; the test's own device on a
        // network none of them is on, where the machine's public half is
        // beside the keys or the project's and the build set an address
        // aside. D-20261229-2152-19: nothing is read of a device's file in
        // the keys directory, where no build writes one.
        let world_s = Pair::the_test_world_s("lab", "camera").expect("a pair");
        let (config, claims) = a_lab(world_s.public());
        let world = atomos_config::expectations::wire::world_read(
            &atomos_config::expectations::wire::world(&config),
        )
        .expect("the world");
        let server = "c2VydmVyJ3MgcHVibGljIGhhbGYsIDMyIGJ5dGVzISE=";
        let temporary = tempfile::Builder::new()
            .prefix("atomos-devices-")
            .tempdir()
            .expect("a directory of the test's own");
        let keys = temporary.path().join("keys");
        std::fs::create_dir_all(keys.join("wireguard").join("camera")).expect("made");
        std::fs::write(
            keys.join("wireguard").join("camera").join("lab.conf"),
            "[Interface]\n",
        )
        .expect("written");
        let tunnels = (&world.tunnels[..], &claims[..]);
        // The machine's public half nowhere: no device to join as.
        assert_eq!(
            devices((Some(&keys), None), tunnels, &[], None).expect("read"),
            None
        );
        std::fs::write(keys.join("wireguard-lab.pub"), format!("{server}\n")).expect("written");
        assert_eq!(
            devices((Some(&keys), None), tunnels, &[], None).expect("read"),
            Some(format!(
                "lab\tcamera\t10.98.0.2\t{}\t{server}\t51822\t0.0.0.0/0\t-\n",
                world_s.private().expose_secret()
            ))
        );
        // A camera whose key is its own: the test's own device, the
        // machine's public half beside the keys or, for a project's
        // machine, the project's.
        let camera = Pair::made(KeyKind::WireGuardPeer).expect("a pair");
        let (_, claims) = a_lab(camera.public());
        let tunnels = (&world.tunnels[..], &claims[..]);
        let aside = world.tunnels[0]
            .aside
            .clone()
            .expect("the lab has room for the test's own");
        let own = Pair::the_tests("lab").expect("a pair");
        let line = format!(
            "lab\tatomos-test\t{aside}\t{}\t{server}\t51822\t0.0.0.0/0\t-\n",
            own.private().expose_secret()
        );
        let bare = temporary.path().join("bare");
        let shared = temporary.path().join("shared");
        for directory in [&bare, &shared] {
            std::fs::create_dir(directory).expect("made");
        }
        assert_eq!(
            devices((Some(&bare), Some(&shared)), tunnels, &[], None).expect("read"),
            None
        );
        std::fs::write(shared.join("wireguard-lab.pub"), format!("{server}\n")).expect("written");
        assert_eq!(
            devices((Some(&bare), Some(&shared)), tunnels, &[], None).expect("read"),
            Some(line.clone())
        );
        std::fs::write(bare.join("wireguard-lab.pub"), format!("{server}\n")).expect("written");
        assert_eq!(
            devices((Some(&bare), None), tunnels, &[], None).expect("read"),
            Some(line)
        );
        // Where the build set no address aside, no device of the test's own.
        let mut crowded = world.tunnels.clone();
        crowded[0].aside = None;
        assert_eq!(
            devices((Some(&bare), None), (&crowded, &claims), &[], None).expect("read"),
            None
        );
    }

    /// Verifies: decision 0066. Technique: partition of the test's copy of
    /// the vault -- holding no preshared key for the device, one that is no
    /// key, and its key. Oracle: the prober's line of the device, its last
    /// field the key the machine mixes in, or `-`.
    #[test]
    fn a_test_world_s_device_is_handed_the_preshared_key_the_vault_copy_keeps() {
        let world_s = Pair::the_test_world_s("lab", "camera").expect("a pair");
        let (config, claims) = a_lab(world_s.public());
        let world = atomos_config::expectations::wire::world_read(
            &atomos_config::expectations::wire::world(&config),
        )
        .expect("the world");
        let server = "c2VydmVyJ3MgcHVibGljIGhhbGYsIDMyIGJ5dGVzISE=";
        let temporary = tempfile::Builder::new()
            .prefix("atomos-devices-")
            .tempdir()
            .expect("a directory of the test's own");
        let keys = temporary.path().join("keys");
        std::fs::create_dir_all(&keys).expect("made");
        std::fs::write(keys.join("wireguard-lab.pub"), format!("{server}\n")).expect("written");
        let tunnels = (&world.tunnels[..], &claims[..]);
        // The test's copy of the vault holding the camera's preshared key
        // (decision 0066): handed with it, as the machine mixes it in; one
        // that is no key refused, naming its entry.
        let passphrase = || atomos_secret::SecretBox::<str>::from(String::from("a test's own"));
        let mut shadow = super::Shadow {
            copy: super::VaultCopy::new(String::new(), passphrase()),
            way: atomos_config::schema::vault::Unlock::Hypervisor,
            vault: atomos_vault::Vault::create(
                &passphrase(),
                atomos_cryptography::password::Cost::FLOOR,
            )
            .expect("a vault"),
        };
        assert_eq!(
            devices((Some(&keys), None), tunnels, &[], Some(&shadow)).expect("read"),
            Some(format!(
                "lab\tcamera\t10.98.0.2\t{}\t{server}\t51822\t0.0.0.0/0\t-\n",
                world_s.private().expose_secret()
            )),
            "none held: none handed"
        );
        let entry = atomos_config::schema::wireguard::preshared_entry("lab", "camera");
        shadow
            .vault
            .put(&entry, &atomos_secret::Buffer::from(&b"not a key"[..]))
            .expect("kept");
        let refused =
            devices((Some(&keys), None), tunnels, &[], Some(&shadow)).expect_err("no key");
        assert!(
            atomos_error::said(refused.as_ref()).contains(&format!("{entry:?} in the vault")),
            "{}",
            atomos_error::said(refused.as_ref())
        );
        let preshared = atomos_cryptography::wireguard::PresharedKey::made().expect("a key");
        shadow
            .vault
            .put(
                &entry,
                &atomos_secret::Buffer::from(preshared.text().expose_secret().as_bytes()),
            )
            .expect("kept");
        assert_eq!(
            devices((Some(&keys), None), tunnels, &[], Some(&shadow)).expect("read"),
            Some(format!(
                "lab\tcamera\t10.98.0.2\t{}\t{server}\t51822\t0.0.0.0/0\t{}\n",
                world_s.private().expose_secret(),
                preshared.text().expose_secret()
            ))
        );
    }

    #[test]
    fn a_borrowed_file_that_is_no_device_s_or_holds_no_key_is_refused_naming_it() {
        // Technique: negative cases over `lent`; oracle: Q-251 -- what the
        // device's file must hold to be joined as, each named in the error.
        let camera = Pair::made(KeyKind::WireGuardPeer).expect("a pair");
        let (config, claims) = a_lab(camera.public());
        let world = wire::world_read(&wire::world(&config)).expect("the world");
        let access = &config.wireguard[0];
        let temporary = tempfile::Builder::new()
            .prefix("atomos-borrowed-")
            .tempdir()
            .expect("a directory of the test's own");
        let file = temporary.path().join("camera.conf");
        let lent = |text: &str| {
            std::fs::write(&file, text).expect("written");
            let refused = devices(
                (None, None),
                (&world.tunnels, &claims),
                &[format!("lab/camera={}", file.display())
                    .parse::<Borrowed>()
                    .expect("a device's file")],
                None,
            )
            .expect_err("refused");
            atomos_error::said(refused.as_ref())
        };
        let said = format!("--peer lab/camera={}", file.display());
        assert_eq!(
            lent("[Interface]\nAddress = 10.98.0.2/32\n"),
            format!(
                "{said}: no file a device joins with -- wg-quick's, with its [Interface]'s key \
                 and address and its [Peer]'s key, endpoint and what goes through"
            )
        );
        let made = atomos_engine::peers::file(
            &config,
            access,
            &access.peers.value[0],
            (camera.private().expose_secret(), PRESHARED),
            "c2VydmVyJ3MgcHVibGljIGhhbGYsIDMyIGJ5dGVzISE=",
        )
        .expect("a file");
        let keyless = made
            .expose_secret()
            .replace(camera.private().expose_secret(), "not a key");
        assert!(
            lent(&keyless).starts_with(&format!("{said}: its private key")),
            "{}",
            lent(&keyless)
        );
    }

    #[test]
    fn the_copy_is_handed_what_opens_it_as_the_way_the_vault_opens_asks() {
        // Q-170 and D-20261224-0120: on every way, the unlock key the
        // passphrase gives -- as the administrators hand Setup the image's
        // key -- for the stand-in for atomos Setup to install the device's
        // vault with; then the hypervisor's credential, the passphrase;
        // nothing more where the TPM opens it; typed at the console where
        // the vault is asked for there. Each from a file only this user
        // reads.
        use std::os::unix::fs::PermissionsExt as _;

        use atomos_config::schema::vault::Unlock;
        use atomos_secret::SecretString;

        use crate::testing::qemu::By;

        let temporary = tempfile::Builder::new()
            .prefix("atomos-handed-")
            .tempdir()
            .expect("a directory of the test's own");
        let passphrase = SecretString::from("the copy's");
        let vault =
            atomos_vault::Vault::create(&passphrase, atomos_cryptography::password::Cost::FLOOR)
                .expect("a vault");
        let written = vault.written().expect("written");
        let unlock = atomos_cryptography::base64::encode(vault.unlock_key().expose_secret());
        let copy = super::VaultCopy::new(written.clone(), passphrase);
        let setup_line = format!(
            "io.systemd.credential.binary:{}={unlock}",
            atomos_test_image::fitting::SETUP_CREDENTIAL
        );
        let only_this_user = |file: &Path| {
            let mode = std::fs::metadata(file).expect("there").permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{}", file.display());
        };
        for way in [Unlock::Hypervisor, Unlock::Tpm, Unlock::Passphrase] {
            let at = temporary.path().join(format!("{way:?}"));
            std::fs::create_dir(&at).expect("made");
            let (installed, credential) = (at.join("setup"), at.join("atomos.vault"));
            let handed = vault_handed(way, &copy, (&installed, &credential)).expect("handed");
            assert_eq!(handed.installed, installed);
            assert_eq!(
                std::fs::read_to_string(&installed).expect("written"),
                setup_line
            );
            only_this_user(&installed);
            match (way, handed.by) {
                (Unlock::Hypervisor, By::Credential(path)) => {
                    assert_eq!(path, credential);
                    assert_eq!(
                        std::fs::read_to_string(&credential).expect("written"),
                        "io.systemd.credential:atomos.vault=the copy's"
                    );
                    only_this_user(&credential);
                }
                (Unlock::Tpm, By::Tpm) => assert!(!credential.exists()),
                (Unlock::Passphrase, By::Typed(given)) => {
                    assert_eq!(given.expose_secret(), "the copy's");
                    assert!(!credential.exists());
                }
                other => panic!("{other:?}"),
            }
            // Never through a file that is there already.
            let refused = vault_handed(way, &copy, (&installed, &credential)).expect_err("there");
            assert!(
                atomos_error::said(refused.as_ref()).starts_with(&format!(
                    "keeping the unlock key in {}",
                    installed.display()
                )),
                "{refused:?}"
            );
        }
        let at = temporary.path().join("passphrase there");
        std::fs::create_dir(&at).expect("made");
        let credential = at.join("atomos.vault");
        std::fs::write(&credential, "there").expect("written");
        let refused = vault_handed(Unlock::Hypervisor, &copy, (&at.join("setup"), &credential))
            .expect_err("there");
        assert!(
            atomos_error::said(refused.as_ref()).starts_with(&format!(
                "keeping the passphrase in {}",
                credential.display()
            )),
            "{refused:?}"
        );
        // The unlock key decodes to the 32 bytes that open the copy.
        let decoded = atomos_cryptography::base64::decode(&unlock).expect("base64");
        let key = atomos_vault::UnlockKey::unsealed(&decoded).expect("32 bytes");
        assert!(atomos_vault::Vault::open_with(&written, key).is_ok());
        // A vault that is none derives no unlock key, and nothing is kept.
        let nothing = temporary.path().join("nothing");
        let none =
            super::VaultCopy::new("not a vault".to_owned(), SecretString::from("the copy's"));
        for way in [Unlock::Tpm, Unlock::Passphrase, Unlock::Hypervisor] {
            let refused = vault_handed(way, &none, (&nothing, &nothing)).expect_err("no vault");
            assert!(
                atomos_error::said(refused.as_ref()).starts_with("the unlock key of the vault"),
                "{refused:?}"
            );
        }
        assert!(!nothing.exists());
    }

    /// A TSIG secret of 32 bytes, 0 to 31, as `tsig-keygen` prints one and
    /// the vault holds it typed: the MAC's floor, which the build and the
    /// test hold it to (REQ-CRYPTO-166).
    const THIRTY_TWO_BYTES: &[u8] = b"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n";

    /// A copy of a vault for a test, holding `entries`.
    fn shadow_holding(entries: &[(&str, &[u8])]) -> super::Shadow {
        use atomos_secret::{Buffer, SecretBox};
        let passphrase: SecretBox<str> = SecretBox::from(String::from("a test's own"));
        let mut vault =
            atomos_vault::Vault::create(&passphrase, atomos_cryptography::password::Cost::FLOOR)
                .expect("a vault");
        for (entry, secret) in entries {
            vault.put(entry, &Buffer::from(&secret[..])).expect("kept");
        }
        super::Shadow {
            copy: super::super::VaultCopy::new(String::new(), passphrase),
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
        let unopened = super::stood_for(&carried, None, "gw.atomos.yaml").expect_err("no vault");
        assert_eq!(
            atomos_error::said(unopened.as_ref()),
            "gw.atomos.yaml keeps gw.example.org with a provider whose secret is in a vault the \
             test does not open: the image opens none at boot"
        );
        let empty = shadow_holding(&[]);
        let missing =
            super::stood_for(&carried, Some(&empty), "gw.atomos.yaml").expect_err("no key in it");
        let missing = atomos_error::said(missing.as_ref());
        assert!(
            missing
                .starts_with("the secret gw.example.org is kept with, \"dyndns-key\" in the vault"),
            "{missing}"
        );
        let holding = shadow_holding(&[("dyndns-key", THIRTY_TWO_BYTES)]);
        let stood =
            super::stood_for(&carried, Some(&holding), "gw.atomos.yaml").expect("stood for");
        let provided = stood.provided.expect("a provider");
        assert_eq!(
            provided.terms,
            "domain\tgw.example.org\nserve\tupdate\tns1.example.org\t853\nrfc2136\t\
             example.org\tgw-key\t000102030405060708090a0b0c0d0e0f\
             101112131415161718191a1b1c1d1e1f\tns1.example.org\n"
        );
        assert_eq!(provided.hosts, ["ns1.example.org"]);
        assert!(stood.fed.is_none());
    }

    /// Verifies: REQ-CRYPTO-166. Technique: boundary. Oracle: specification.
    ///
    /// `atomos test` holds the TSIG secret it reads from the test's copy of
    /// the vault to the MAC's floor, as the build does, before the
    /// provider is stood for with it: by the bytes its base64 decodes to,
    /// 32 taken, 31 refused, and 24 -- 32 characters of base64 -- refused,
    /// each refusal saying the length, the entry and the act, never the
    /// secret. A dyndns2 password is no key, and has no such floor.
    #[test]
    fn a_tsig_secret_under_the_mac_s_floor_is_refused_before_the_provider_is_stood_for() {
        use atomos_config::expectations::wire::Keeper;
        use atomos_config::schema::dyndns::Protocol;
        let mut carried = super::super::tests::wired("", "", Vec::new());
        let keeper = |protocol| Keeper {
            protocol,
            server: "ns1.example.org".to_owned(),
            domain: "gw.example.org".to_owned(),
            account: "gw-key.".to_owned(),
            entry: "dyndns-key".to_owned(),
            address_from: None,
        };
        carried.keeper = Some(keeper(Protocol::Rfc2136));
        let holding = shadow_holding(&[("dyndns-key", THIRTY_TWO_BYTES)]);
        assert!(super::stood_for(&carried, Some(&holding), "gw.atomos.yaml").is_ok());
        let text = |length: u8| {
            format!(
                "{}\n",
                atomos_cryptography::base64::encode(&(0..length).collect::<Vec<u8>>())
            )
        };
        assert_eq!(text(24).trim().len(), 32);
        for length in [31, 24] {
            let short = text(length);
            let holding = shadow_holding(&[("dyndns-key", short.as_bytes())]);
            let refused = super::stood_for(&carried, Some(&holding), "gw.atomos.yaml")
                .expect_err("under the floor");
            let said = atomos_error::said(refused.as_ref());
            for part in [
                format!(
                    "\"dyndns-key\", which dyndns.key of gw.atomos.yaml refers to, is a key of \
                     {length} bytes"
                ),
                "needs at least 32".to_owned(),
                "`atomos vault set dyndns-key`".to_owned(),
            ] {
                assert!(said.contains(&part), "{part:?} in {said}");
            }
            assert!(!said.contains(short.trim()), "{said}");
        }
        // A dyndns2 password of a few characters is the provider's account,
        // no key.
        carried.keeper = Some(Keeper {
            server: "https://dyndns.example.org/nic/update".to_owned(),
            ..keeper(Protocol::Dyndns2)
        });
        let holding = shadow_holding(&[("dyndns-key", b"sesame\n")]);
        assert!(super::stood_for(&carried, Some(&holding), "gw.atomos.yaml").is_ok());
    }

    #[test]
    fn a_wlan_s_passphrase_is_read_from_the_test_s_vault_and_held_to_sae_s_floor() {
        // The access point the test stands for lets the machine in with the
        // passphrase its vault holds -- held to SAE's floor as the build
        // holds it, partitioned at the floor: eleven characters refused at
        // the place the world's `radio` line carries -- the project's file,
        // field, line and column -- and never with the passphrase; twelve
        // handed. With no copy of the vault, refused naming the network.
        use atomos_config::expectations::wire::Radio;
        let place = "atomos.project.yaml: networks.wifi.passphrase:10:19";
        let mut carried = super::super::tests::wired("", "", Vec::new());
        assert!(super::aired(&carried, None).expect("no radio").is_empty());
        carried.radios = vec![super::plan::Aerial {
            radio: Radio {
                network: "wlan".to_owned(),
                ssid: "atomos".to_owned(),
                entry: "wlan-passphrase".to_owned(),
                place: place.parse().expect("an origin"),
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
        let short = shadow_holding(&[("wlan-passphrase", b"elevenchars")]);
        let below = super::aired(&carried, Some(&short)).expect_err("below the floor");
        let below = atomos_error::said(below.as_ref());
        assert!(
            below.starts_with(&format!(
                "the vault's entry \"wlan-passphrase\", which {place} refers to, is shorter than"
            )),
            "{below}"
        );
        // Neither the secret nor its length, which narrows a guess.
        assert!(
            !below.contains("elevenchars") && !below.contains("11"),
            "{below}"
        );
        let held = shadow_holding(&[("wlan-passphrase", b"twelve chars")]);
        let aired = super::aired(&carried, Some(&held)).expect("held");
        assert_eq!(
            aired
                .iter()
                .map(atomos_secret::SecretBox::expose_secret)
                .collect::<Vec<_>>(),
            ["twelve chars"]
        );
    }

    #[test]
    fn a_neighbour_s_vault_is_copied_as_its_build_wrote_it_or_not_at_all() {
        // Partition of what a neighbour's build left: no vault, a vault
        // written. The oracle: the vault's own bytes as the build wrote
        // them, and the passphrase handed on unchanged.
        assert!(super::copy_of(None).is_none());
        let built = (
            "the vault as written".to_owned(),
            atomos_secret::SecretBox::from(String::from("its own")),
        );
        let copy = super::copy_of(Some(&built)).expect("a copy");
        assert_eq!(copy.written, "the vault as written");
        assert_eq!(copy.passphrase.expose_secret(), "its own");
    }
}
