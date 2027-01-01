// SPDX-License-Identifier: Apache-2.0

//! `atomos vpn add`: a device atomos does not build let into a network of
//! the project over `WireGuard` (D-20261229-2152-19, the coordinator's
//! ruling of 2026-12-31 06:45). The device's public half is written into
//! the project's file, its preshared key kept in the project's vault under
//! the device's name (decision 0066), and the configuration the device
//! joins with shown once -- as a QR code and as text -- and written nowhere.
//! `atomos vpn remove` takes a device out again: its entry out of the
//! project's file and its preshared key out of the vault, in one act, the
//! routers refusing it from the project's next version on (the
//! coordinator's ruling of 2026-12-31 08:07).
//!
//! Two ways, the first preferred: **(a)** the device makes its own pair and
//! is named by its public half, `--key`, its private half never leaving it;
//! **(b)** the command makes the pair in memory, and the configuration it
//! shows holds the private half, which no file of atomos's keeps (Q-487,
//! Q-489). Either way the preshared key is made with the configuration, or
//! read from `--preshared-key` where the device's side made it: from a file
//! or standard input, never an argument and never echoed.
//!
//! A device the project lets in already, named by its own key again, keeps
//! a preshared key anew and nothing else: the way to give a device the
//! preshared key a project written before this command lacked -- its
//! configuration shown where the key is made here, and nothing shown where
//! the device's side made it and holds its configuration already.

use std::io::IsTerminal as _;
use std::path::Path;

use anyhow::{Context as _, Error};
use atomos_config::schema::wireguard::{Tunnel, preshared_entry};
use atomos_cryptography::policy::keys::KeyKind;
use atomos_cryptography::wireguard::{Pair, PresharedKey};
use atomos_output::{Output, Summary};
use atomos_secret::Buffer;
use atomos_yaml_edit::{Path as At, Placement, Value};

/// What `atomos vpn add` is asked: the device, the network it joins, and
/// how.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Adding<'a> {
    /// The device's name.
    pub(crate) name: &'a str,
    /// The network it joins, by its name in the project.
    pub(crate) network: &'a str,
    /// Its one address on the network: for a device not let in yet.
    pub(crate) address: Option<&'a str>,
    /// What it sends through the tunnel; where not told, what atomos
    /// recommends ([`atomos_config::choices::TUNNEL`]) is written.
    pub(crate) tunnel: Option<Tunnel>,
    /// Its public half, where it made its own pair: way (a).
    pub(crate) key: Option<&'a str>,
    /// Where its preshared key is read from, where its side made one: a
    /// file, or `-` for standard input.
    pub(crate) preshared: Option<&'a Path>,
}

/// What the project holds of the device already: nothing, or its written
/// public half.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Written {
    /// It is not let in yet.
    New,
    /// It is, by this key.
    By(String),
}

/// The device's pair, as the command has it: its public half alone, the
/// device holding its private half (way (a)), or made here (way (b)).
enum Device {
    /// The device made its own pair.
    Own(String),
    /// The command made it, in memory.
    Made(Pair),
}

impl Device {
    /// Its public half.
    fn public(&self) -> &str {
        match self {
            Self::Own(public) => public,
            Self::Made(pair) => pair.public(),
        }
    }
}

/// What a device's configuration shows where its private half is the
/// device's own: the line `PrivateKey` stands on, said rather than given.
const OWN_PRIVATE: &str = "# PrivateKey: the one this device made, which never leaves it.";

/// The line limit (Q-570), said before any configuration is shown: atomos
/// is reached over IPv4 alone, so a router with no public IPv4 address of
/// its own -- behind DS-Lite or a carrier's NAT -- is reached by no device
/// from outside.
fn line_limit(endpoint: &str) -> String {
    format!(
        "The device reaches {endpoint} over IPv4 alone (Q-570): only where the router has a \
         public IPv4 address of its own. Behind DS-Lite or a provider's shared address \
         (carrier-grade NAT) nothing from outside reaches it, and the device cannot join: \
         ask the line's provider which the router has"
    )
}

/// Where `atomos vpn add` takes the device's preshared key from once the
/// passphrase is asked, where not from a file read before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Later {
    /// From no later source: made here, or read from a file before.
    Nothing,
    /// From standard input, to its end: `--preshared-key -`, piped in.
    Input,
    /// Typed at the terminal with the echo off, as the passphrase is:
    /// `--preshared-key -` where standard input is a terminal -- never
    /// shown, and never left in a file (decision 0066: never echoed).
    Typed,
}

/// What a person is asked for where the preshared key is typed.
const TYPED: &str = "the preshared key the device's side made";

/// The preshared key the device's side made, where `later` says it comes
/// after the passphrase: typed by the person, as `typed` asks for it, or
/// read from standard input, as `piped` reads it; none where it does not.
///
/// # Errors
///
/// Nothing typed or piped in, or what was is no preshared key.
fn given_later(
    later: Later,
    typed: fn(&str) -> Result<atomos_secret::SecretBox<str>, Error>,
    piped: fn() -> Result<Buffer, Error>,
) -> Result<Option<PresharedKey>, Error> {
    match later {
        Later::Nothing => Ok(None),
        Later::Input => preshared_of(&piped()?).map(Some),
        Later::Typed => {
            let typed = typed(TYPED)?;
            preshared_of(&Buffer::from(typed.expose_secret().as_bytes())).map(Some)
        }
    }
}

/// The preshared key piped in on standard input, to its end.
///
/// # Errors
///
/// Standard input that cannot be read.
fn piped() -> Result<Buffer, Error> {
    atomos_secret::standard_input()
        .and_then(|mut input| crate::vault::read_secret(&mut input))
        .context("reading the preshared key from standard input")
}

/// Where the preshared key `--preshared-key`'s value `given` names comes
/// from after the passphrase, standard input being a `terminal` or not.
fn later(given: Option<&Path>, terminal: bool) -> Later {
    match given {
        Some(given) if given == Path::new("-") && terminal => Later::Typed,
        Some(given) if given == Path::new("-") => Later::Input,
        _ => Later::Nothing,
    }
}

/// What `atomos vpn add` found it is to do, before anything is asked.
struct Planned {
    /// The vault entry the device's preshared key is kept as.
    entry: String,
    /// The project's vault.
    vault: std::path::PathBuf,
    /// The project's file, as the command names it.
    display: String,
    /// The project's file, as read.
    source: String,
    /// The device's pair, as the command has it.
    device: Device,
    /// The project's file with the device written in, where it is new.
    changed: Option<String>,
    /// The preshared key its file holds, where one was named.
    given: Option<PresharedKey>,
    /// Where the preshared key comes from after the passphrase, where it
    /// is not read from a file before anything is asked.
    later: Later,
    /// Whether the device's configuration is shown: not for a device let in
    /// already whose side made its preshared key, and holds its
    /// configuration already.
    configured_here: bool,
}

/// `atomos vpn add`: as [`Adding`] says, in the project whose file is
/// `project` -- under `dry_run`, what would be done said and nothing asked,
/// kept or written.
///
/// # Errors
///
/// A name the vault cannot hold an entry by, a network the project lacks,
/// a device written under another key, a new device without an address,
/// a preshared key that cannot be read or is none, a project that does
/// not read as changed, a vault that does not open, or a file that cannot
/// be written.
pub(crate) fn add(
    project: &Path,
    adding: &Adding<'_>,
    dry_run: bool,
    asking: &crate::vault::Asking,
    output: &Output,
) -> Result<(), Error> {
    let mut planned = planned(project, adding)?;
    if dry_run {
        // Refused where the run would be: the run asks for the passphrase
        // of the administrator's key (CLI-055); the rehearsal asks nothing.
        asking.ready(&crate::vault::opening_asks(project))?;
        rehearsed(adding, &planned, output);
        return Ok(());
    }
    crate::vault::asked_for_opening(project, asking)?;
    if let Some(given) = given_later(planned.later, crate::vault::Asking::secret, piped)? {
        planned.given = Some(given);
    }
    let preshared = match planned.given.take() {
        Some(given) => given,
        None => PresharedKey::made().context("making the preshared key")?,
    };
    let made = kept(project, adding, (&planned, &preshared), (asking, output))?;
    // A device the project lets in already keeps its entry: only its
    // preshared key is kept anew.
    let mut summary = Summary::new(if planned.changed.is_some() {
        "Device written into the project"
    } else {
        "Device's preshared key kept: the project's file unchanged"
    });
    summary.row(["Device", adding.name]);
    summary.row(["Network", adding.network]);
    summary.row(["Key", planned.device.public()]);
    summary.row([
        "Preshared key",
        &format!(
            "{} in {}: the router's alone, and the device's",
            planned.entry,
            planned.vault.display()
        ),
    ]);
    let Some((made, server_file)) = made else {
        summary.row([
            "Configuration",
            "the device's own, with the preshared key its side made: nothing shown",
        ]);
        summary.line(from_published(adding.name));
        output.summary(&summary);
        return Ok(());
    };
    crate::derived::told(&made, &mut summary);
    shown_once(
        project,
        adding,
        (&planned.device, &preshared, &server_file),
        summary,
        output,
    )
}

/// What `adding` asks of the project whose file is `project`, found and
/// checked before anything is asked: the device's pair made where the
/// command makes it, and the project's file as it is to be.
///
/// # Errors
///
/// As [`add`], before anything is asked.
fn planned(project: &Path, adding: &Adding<'_>) -> Result<Planned, Error> {
    let entry = preshared_entry(adding.network, adding.name);
    atomos_vault::usable_name(&entry).with_context(|| {
        format!(
            "the device's preshared key is kept as {entry:?}, which is no name the vault holds: \
             a shorter name for the device or the network"
        )
    })?;
    let vault = crate::vault::existing(project)?;
    let display = project.display().to_string();
    let source = crate::reading::hand_written(project)?;
    let (read, _) = crate::reading::project_read(project, &display, &source)?;
    let written = written_of(&read, adding, &display)?;
    // A preshared key's file read before anything is asked, so that a file
    // that is not there costs nobody a passphrase; standard input after the
    // passphrase asked on it -- typed unseen where it is a terminal, read to
    // its end where it is not.
    let later = later(adding.preshared, std::io::stdin().is_terminal());
    let given = adding
        .preshared
        .filter(|_| later == Later::Nothing)
        .map(|file| {
            std::fs::File::open(file)
                .and_then(|mut opened| crate::vault::read_secret(&mut opened))
                .with_context(|| format!("reading the preshared key from {}", file.display()))
                .and_then(|read| preshared_of(&read))
        })
        .transpose()?;
    let device = match (adding.key, &written) {
        (Some(key), _) => Device::Own(key.trim().to_owned()),
        (None, Written::New) => {
            Device::Made(Pair::made(KeyKind::WireGuardPeer).context("making the device's pair")?)
        }
        (None, Written::By(_)) => anyhow::bail!(
            "{} is let into {} already: give its key with --key to keep a preshared key anew \
             for it; a new pair for it is a device removed and added again",
            adding.name,
            adding.network
        ),
    };
    let changed = match &written {
        // Read, with the machines, by `writable` below.
        Written::New => Some(with_device(&source, adding, device.public())?),
        Written::By(key) => {
            anyhow::ensure!(
                key == device.public(),
                "{} is let into {} by another key, {key}: a device's key is changed by removing \
                 it and adding it again, never written over",
                adding.name,
                adding.network
            );
            None
        }
    };
    // A device let in already whose side made its preshared key holds
    // its configuration already: nothing is shown, and nothing is made for
    // showing it. Every other is shown its configuration, which is known to
    // be writable before anything is kept: a pair made here and not shown
    // would be a key nobody holds, let in.
    let configured_here = changed.is_some() || adding.preshared.is_none();
    if configured_here {
        writable(project, adding, changed.as_deref())?;
    }
    Ok(Planned {
        entry,
        vault,
        display,
        source,
        device,
        changed,
        given,
        later,
        configured_here,
    })
}

/// Whether the configuration of a device of `adding`'s network can be
/// written, as the project whose file is `project` reads -- as `changed`
/// where the command is to write that, else as it is now: its machines
/// read with it, a machine of it provides the network, says where the
/// internet reaches it, and gives the network its fixed address. A device
/// the file is to let in read with the machines before anything is kept:
/// one they refuse -- sending everything through a tunnel nothing routes
/// out -- would otherwise be written and kept with its configuration never
/// shown (found by the coverage of fix round 2 of 01-wireguardpeers).
///
/// # Errors
///
/// A machine that does not read, or any of the three not there, naming
/// what to write.
fn writable(project: &Path, adding: &Adding<'_>, changed: Option<&str>) -> Result<(), Error> {
    let resolution = match changed {
        Some(changed) => crate::reading::resolution_of(project, changed.to_owned())?,
        None => crate::reading::resolution(project)?,
    };
    let (machine, network) = resolution
        .machines()?
        .iter()
        .find_map(|machine| {
            machine
                .config
                .networks
                .iter()
                .find(|network| {
                    network.name.value == adding.network
                        && network.role.value == atomos_config::schema::networks::Role::Provider
                })
                .map(|network| (machine, network))
        })
        // The project reads a tunnel no machine ends as wrong already
        // (`tunnels_ended`), and the file read here lets the device in.
        .context(format!(
            "no machine of {} provides {}, so no device reaches it: give the network its \
             provider (`role: provider` on a machine's network) before a device is let in",
            resolution.display(),
            adding.network
        ))?;
    // Where the internet reaches it: the instance's domain, unless it is a
    // name set aside for inside (`home.arpa`, ...), else the exposed
    // network's fixed address -- a provider's domain alone says neither.
    let unreached = format!(
        "{} says neither a domain the internet resolves nor a fixed address where the internet \
         reaches it, so no device knows where to join: write the instance's public `domain`, or \
         the exposed network's address, before a device is let in",
        machine.name
    );
    machine.config.reached_at().context(unreached)?;
    network.address.value.fixed().map(drop).context(format!(
        "{} has no fixed address of {}'s, which a device's configuration names: give the \
         network its `range` before a device is let in",
        adding.network, machine.name
    ))
}

/// The steps of `atomos vpn add` that change anything, as `planned` says:
/// the access's server key made where the vault lacks it and the device's
/// configuration is to be shown, `preshared` kept, and
/// the project's file written. What was made, and where the access's public
/// half is, where the configuration is to be shown.
///
/// # Errors
///
/// A key that cannot be made, a vault that does not open or cannot be
/// written, a project's file that cannot be.
fn kept(
    project: &Path,
    adding: &Adding<'_>,
    (planned, preshared): (&Planned, &PresharedKey),
    (asking, output): (&crate::vault::Asking, &Output),
) -> Result<Option<(Vec<crate::derived::Made>, std::path::PathBuf)>, Error> {
    let display = &planned.display;
    let route = output.route(format!(
        "Let {} into {} of {display}",
        adding.name, adding.network
    ));
    let made = if planned.configured_here {
        let resolution = crate::reading::resolution(project)?;
        Some(crate::derived::of_an_access(
            &resolution,
            adding.network,
            (&route, asking),
        )?)
    } else {
        None
    };
    let keeping = route.add(format!(
        "Keep {} in {}",
        planned.entry,
        planned.vault.display()
    ));
    let writing = route.add(match planned.changed {
        Some(_) => format!("Write {}'s key into {display}", adding.name),
        None => format!(
            "Leave {display} as it is: it lets {} in by this key",
            adding.name
        ),
    });
    route.plan();
    route.run(keeping, || {
        let (mut guard, mut opened) = crate::vault::guarded(project, asking)?;
        opened
            .put(
                &planned.entry,
                &Buffer::from(preshared.text().expose_secret().as_bytes()),
            )
            .context("putting it in")?;
        guard.write(&opened)
    })?;
    route.run(writing, || match &planned.changed {
        Some(changed) => atomos_yaml_edit::replaced(&[atomos_yaml_edit::Replacement {
            path: project.to_owned(),
            before: Some(planned.source.clone()),
            after: Some(changed.clone()),
            mode: 0o644,
        }])
        .context(format!("writing {display}")),
        None => Ok(()),
    })?;
    Ok(made)
}

/// The device's configuration, as the project whose file is `project` now
/// lets it in with `device`'s pair and `preshared`, for the access whose
/// public half `server_file` holds: said after `summary`, once -- the line
/// limit before it (Q-570), and a QR code beside the text where the command
/// made the pair.
///
/// # Errors
///
/// A public half that cannot be read, or a configuration that cannot be
/// written or drawn.
fn shown_once(
    project: &Path,
    adding: &Adding<'_>,
    (device, preshared, server_file): (&Device, &PresharedKey, &Path),
    mut summary: Summary,
    output: &Output,
) -> Result<(), Error> {
    let server = std::fs::read_to_string(server_file).context(format!(
        "reading the network's public key, {}",
        server_file.display()
    ))?;
    let resolution = crate::reading::resolution(project)?;
    let shown = configuration(&resolution, adding, (device, preshared), server.trim())?;
    summary.section("Before the device joins");
    summary.line(from_published(adding.name));
    summary.line(line_limit(&shown.endpoint));
    summary.section("The device's configuration");
    summary.line(match device {
        Device::Made(_) => {
            "Shown this once, below, as a QR code and as text: it holds the device's private \
             key and its preshared key, and atomos keeps it nowhere. Scan it with the device's \
             WireGuard app, or give it the text, and keep neither anywhere else."
        }
        Device::Own(_) => {
            "Shown this once, below, as text: it holds the device's preshared key, and atomos \
             keeps it nowhere. Put it on the device beside the private key the device made, \
             and keep it nowhere else."
        }
    });
    output.summary(&summary);
    if matches!(device, Device::Made(_)) {
        output.answer(&quick_response(shown.text.expose_secret())?);
    }
    output.answer(shown.text.expose_secret());
    Ok(())
}

/// What the project holds of the device `adding` names, read as `read`:
/// whether the network is there and lets it in already, and by which key.
fn written_of(
    read: &atomos_config::project::Project,
    adding: &Adding<'_>,
    display: &str,
) -> Result<Written, Error> {
    let network = read
        .networks
        .iter()
        .find(|network| network.name.value == adding.network)
        .with_context(|| {
            format!(
                "{display} has no network {:?}: a device joins a network of the project's",
                adding.network
            )
        })?;
    let written = network
        .wireguard
        .as_ref()
        .and_then(|tunnelled| {
            tunnelled
                .value
                .peers
                .value
                .iter()
                .find(|peer| peer.name.value == adding.name)
        })
        .map_or(Written::New, |peer| Written::By(peer.key.value.clone()));
    anyhow::ensure!(
        written == Written::New || (adding.address.is_none() && adding.tunnel.is_none()),
        "{} is let into {} already, its address and its tunnel as the project's file writes \
         them: leave out --address and --tunnel, or change them in the file",
        adding.name,
        adding.network
    );
    if written == Written::New {
        anyhow::ensure!(
            adding.address.is_some(),
            "{} is not let into {} yet: give the one address it sends from on the network with \
             --address",
            adding.name,
            adding.network
        );
    }
    Ok(written)
}

/// `source`, the project's file, with the device `adding` names let in by
/// `public`: an entry at the end of its network's `vpn.peers`, the
/// `vpn` block begun where the network has none.
///
/// # Errors
///
/// A file the editor cannot change as asked.
fn with_device(source: &str, adding: &Adding<'_>, public: &str) -> Result<String, Error> {
    let mut document =
        atomos_yaml_edit::read(source).context("reading the project's file to change it")?;
    let mut entry = vec![("name", Value::text(adding.name))];
    // Every choice is written where it applies (rules.md, D7).
    let tunnel = adding.tunnel.unwrap_or(atomos_config::choices::TUNNEL);
    entry.push(("tunnel", Value::plain(tunnel.word())));
    entry.push(("address", Value::text(adding.address.unwrap_or_default())));
    entry.push(("key", Value::text(public)));
    let network = At::root().key("networks").item("name", adding.network);
    let tunnelled = network.clone().key("vpn");
    if document.contains(&tunnelled) {
        document.appended(
            &tunnelled,
            ("peers", Value::mapping(entry)),
            Placement::Last,
        )?;
    } else {
        document.put(
            &network,
            (
                "vpn",
                Value::mapping(vec![(
                    "peers",
                    Value::Sequence(vec![Value::mapping(entry)]),
                )]),
            ),
            Placement::Last,
        )?;
    }
    Ok(document.into_text())
}

/// What `atomos vpn remove` is asked: the device, and the network it is
/// taken out of.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Removing<'a> {
    /// The device's name.
    pub(crate) name: &'a str,
    /// The network it is let into, by its name in the project.
    pub(crate) network: &'a str,
}

/// What `atomos vpn add` says of when what it wrote takes effect: the
/// routers take a device's key and preshared key from the project's next
/// version, as `remove`'s removal (the review of 01-wireguardpeers, finding 10).
fn from_published(name: &str) -> String {
    format!(
        "The routers take {name}'s key and preshared key from the project's next version on, \
         the one the next `atomos publish` hands out: until a router runs it, the device does \
         not join through it"
    )
}

/// The last line of `atomos vpn remove`: when the removal takes effect,
/// and what refuses the device before then (D-20261229-2152-4; the
/// coordinator's ruling of 2026-12-31 08:07 on finding archreview-r160-7).
fn until_published(name: &str) -> String {
    format!(
        "The routers refuse {name} once they run the project's next version, the one the next \
         `atomos publish` hands out; until then they let it in. The register's revoke, which \
         refuses a lost or stolen device at once on every router, is not built yet"
    )
}

/// `atomos vpn remove`: the device `removing` names taken out of the
/// project whose file is `project` -- its entry out of the file, and its
/// preshared key out of the vault, in one act. Under `dry_run`, what would
/// be taken out said, and nothing asked or changed.
///
/// # Errors
///
/// A device the network does not let in (the ones the project lets in
/// named), no vault, a project that does not read without it, a vault that does not open or cannot be
/// written, a file that cannot be.
pub(crate) fn remove(
    project: &Path,
    removing: &Removing<'_>,
    dry_run: bool,
    asking: &crate::vault::Asking,
    output: &Output,
) -> Result<(), Error> {
    let vault = crate::vault::existing(project)?;
    let display = project.display().to_string();
    let source = crate::reading::hand_written(project)?;
    let (read, _) = crate::reading::project_read(project, &display, &source)?;
    let (key, last) = let_in_as(&read, removing, &display)?;
    let network = removing.network;
    let entry = preshared_entry(network, removing.name);
    let changed = without_device(&source, network, removing.name, last)?;
    crate::reading::project_read(project, &display, &changed)?;
    let taken_out = if last {
        format!("its entry, and with it {network}'s `vpn` block, which lets no other device in")
    } else {
        "its entry".to_owned()
    };
    if dry_run {
        // Refused where the run would be, as `add`'s rehearsal is (CLI-055).
        asking.ready(&crate::vault::opening_asks(project))?;
        let mut summary = Summary::new("Device not removed: a dry run");
        summary.row(["Device", removing.name]);
        summary.row(["Network", network]);
        summary.row(["Key", &key]);
        summary.row(["Would take out of the file", &taken_out]);
        summary.row([
            "Would take out of the vault",
            &format!("{entry}, in {}", vault.display()),
        ]);
        output.summary(&summary);
        return Ok(());
    }
    crate::vault::asked_for_opening(project, asking)?;
    let route = output.route(format!(
        "Remove {} from {network} of {display}",
        removing.name
    ));
    let forgetting = route.add(format!("Take {entry} out of {}", vault.display()));
    let writing = route.add(format!("Take {}'s key out of {display}", removing.name));
    route.plan();
    // The vault first: a file written without the device after a vault that
    // could not be would leave a preshared key nobody uses, and the command
    // run again would find no device to take it out for; a vault written
    // first leaves a device the project names without its preshared key,
    // which no build makes, and the command run again finishes it.
    let held = route.run(forgetting, || -> Result<bool, Error> {
        let (mut guard, mut opened) = crate::vault::guarded(project, asking)?;
        if !opened.remove(&entry) {
            return Ok(false);
        }
        guard.write(&opened)?;
        Ok(true)
    })?;
    route.run(writing, || {
        atomos_yaml_edit::replaced(&[atomos_yaml_edit::Replacement {
            path: project.to_owned(),
            before: Some(source.clone()),
            after: Some(changed.clone()),
            mode: 0o644,
        }])
        .context(format!("writing {display}"))
    })?;
    let mut summary = Summary::new("Device removed");
    summary.row(["Device", removing.name]);
    summary.row(["Network", network]);
    summary.row(["Key", &key]);
    summary.row(["Taken out of the file", &taken_out]);
    summary.row([
        "Taken out of the vault",
        &if held {
            entry
        } else {
            format!("nothing: it held no {entry}")
        },
    ]);
    summary.line(until_published(removing.name));
    output.summary(&summary);
    Ok(())
}

/// How the project, read as `read`, lets in the device `removing` names:
/// its key, and whether it is its network's last device.
///
/// # Errors
///
/// No such device on that network, naming the devices there are.
fn let_in_as(
    read: &atomos_config::project::Project,
    removing: &Removing<'_>,
    display: &str,
) -> Result<(String, bool), Error> {
    let mut there = Vec::new();
    for network in &read.networks {
        let Some(tunnelled) = &network.wireguard else {
            continue;
        };
        let peers = &tunnelled.value.peers.value;
        for peer in peers {
            if peer.name.value == removing.name && network.name.value == removing.network {
                return Ok((peer.key.value.clone(), peers.len() == 1));
            }
            there.push(format!("{} (on {})", peer.name.value, network.name.value));
        }
    }
    anyhow::bail!(
        "{display} lets no device {:?} into {}: {}",
        removing.name,
        removing.network,
        if there.is_empty() {
            "it lets no device in over WireGuard".to_owned()
        } else {
            format!("the devices it lets in are {}", there.join(", "))
        }
    )
}

/// `source`, the project's file, without the device `name` of `network`:
/// its entry taken out of the network's `vpn.peers` -- the network's
/// `vpn` block with it, where it is the `last` device, as the schema
/// refuses an access nobody may use.
///
/// # Errors
///
/// A file the editor cannot change as asked.
fn without_device(source: &str, network: &str, name: &str, last: bool) -> Result<String, Error> {
    let mut document =
        atomos_yaml_edit::read(source).context("reading the project's file to change it")?;
    let tunnelled = At::root().key("networks").item("name", network).key("vpn");
    let path = if last {
        tunnelled
    } else {
        tunnelled.key("peers").item("name", name)
    };
    document
        .apply(&atomos_yaml_edit::Operation::Remove { path })
        .context("taking the device out of the project's file")?;
    Ok(document.into_text())
}

/// The preshared key `read` holds, as `wg genpsk` prints one.
///
/// # Errors
///
/// Text that is no preshared key.
fn preshared_of(read: &Buffer) -> Result<PresharedKey, Error> {
    let text = std::str::from_utf8(read.expose_secret())
        .map_err(|_| anyhow::anyhow!("the preshared key given is not text"))?;
    PresharedKey::read(text).context(
        "the preshared key given is none -- 32 bytes in base64, as `wg genpsk` prints them",
    )
}

/// What `atomos vpn add --dry-run` says: what it would keep, write and
/// show, as `planned` found it.
fn rehearsed(adding: &Adding<'_>, planned: &Planned, output: &Output) {
    let mut summary = Summary::new("Device not let in: a dry run");
    summary.row(["Device", adding.name]);
    summary.row(["Network", adding.network]);
    summary.row([
        "Would keep",
        &format!(
            "a preshared key, {} in {}",
            planned.entry,
            planned.vault.display()
        ),
    ]);
    summary.row([
        "Would write",
        if planned.changed.is_some() {
            "the device's key into the project's file"
        } else {
            "nothing into the project's file: it lets the device in by this key"
        },
    ]);
    summary.row([
        "Would show",
        if planned.configured_here {
            "the device's configuration, once"
        } else {
            "nothing: the device's side made its preshared key, and holds its configuration"
        },
    ]);
    output.summary(&summary);
}

/// The configuration shown, and where it says the device reaches the
/// router.
struct Shown {
    /// `wg-quick`'s text.
    text: atomos_secret::SecretString,
    /// The router's address or name.
    endpoint: String,
}

/// The configuration of the device `adding` names, as the project
/// `resolution` lets it in -- by the machine that provides its network --,
/// with its pair `device` and `preshared`, for the server whose public half
/// is `server`.
///
/// # Errors
///
/// No machine of the project provides the network, or the one that does
/// says neither where it is reached nor the network.
fn configuration(
    resolution: &crate::reading::Resolution,
    adding: &Adding<'_>,
    (device, preshared): (&Device, &PresharedKey),
    server: &str,
) -> Result<Shown, Error> {
    let machines = resolution.machines()?;
    let no_provider = format!(
        "no machine of {} provides {}, so no device reaches it yet: the device is let in and its \
         preshared key kept, and `atomos vpn add {} --network {} --key <its key>` shows its \
         configuration once a machine does",
        resolution.display(),
        adding.network,
        adding.name,
        adding.network
    );
    let (config, access) = machines
        .iter()
        .find_map(|machine| {
            machine
                .config
                .wireguard
                .iter()
                .find(|access| access.network.value == adding.network)
                .map(|access| (&machine.config, access))
        })
        .context(no_provider)?;
    let peer = access
        .peers
        .value
        .iter()
        .find(|peer| peer.name.value == adding.name)
        .context("the device as the project lets it in")?;
    let unreached = format!(
        "{} says neither its domain nor a fixed address where the internet reaches it, so no \
         device knows where to join",
        config.name.value
    );
    let endpoint = config.reached_at().context(unreached)?;
    let private = match device {
        Device::Made(pair) => pair.private().expose_secret(),
        Device::Own(_) => OWN_PRIVATE,
    };
    let text = atomos_engine::peers::file(
        config,
        access,
        peer,
        (private, preshared.text().expose_secret()),
        server,
    )
    .context("the network's address, which the device's configuration needs")?;
    let text = match device {
        Device::Made(_) => text,
        Device::Own(_) => atomos_secret::SecretString::from(
            text.expose_secret()
                .replace(&format!("PrivateKey = {OWN_PRIVATE}"), OWN_PRIVATE),
        ),
    };
    Ok(Shown { text, endpoint })
}

/// How many light modules surround a QR code: the standard's quiet zone
/// (ISO/IEC 18004:2015 section 6.3.8).
const QUIET_ZONE: usize = 4;

/// `text` as a QR code drawn in a terminal (decision 0333): two rows of
/// modules a line, by the upper and lower half blocks, dark modules drawn
/// as the terminal's background, around the light quiet zone -- so that
/// a phone reads it on a dark terminal as on a light one, as `qrencode -t
/// UTF8` draws it.
///
/// # Errors
///
/// A text no QR code holds.
fn quick_response(text: &str) -> Result<String, Error> {
    let symbol = atomos_qr::encode(
        &[atomos_qr::Segment::fitting(text.as_bytes())],
        atomos_qr::ErrorCorrectionLevel::Low,
        None,
    )
    .context("drawing the configuration as a QR code")?;
    Ok(drawn(&symbol))
}

/// `symbol` drawn as [`quick_response`] says.
fn drawn(symbol: &atomos_qr::Symbol) -> String {
    let side = symbol.side() + 2 * QUIET_ZONE;
    let light = |row: usize, column: usize| {
        row < QUIET_ZONE
            || column < QUIET_ZONE
            || row >= symbol.side() + QUIET_ZONE
            || column >= symbol.side() + QUIET_ZONE
            || !symbol.is_dark(row - QUIET_ZONE, column - QUIET_ZONE)
    };
    let mut out = String::new();
    for row in (0..side).step_by(2) {
        for column in 0..side {
            let lower = row + 1 < side && light(row + 1, column);
            out.push(match (light(row, column), lower) {
                (true, true) => '\u{2588}',
                (true, false) => '\u{2580}',
                (false, true) => '\u{2584}',
                (false, false) => ' ',
            });
        }
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_cryptography::policy::keys::KeyKind;
    use atomos_cryptography::wireguard::{Pair, PresharedKey};
    use proptest::prelude::*;

    use super::{
        Adding, Later, OWN_PRIVATE, Removing, TYPED, add, drawn, given_later, later, line_limit,
        remove, with_device,
    };

    /// The project's blocks: a domain the internet reaches the machine
    /// by, its exposed network, and the network devices join -- with
    /// `peers` let in already where there are any.
    fn blocks(peers: usize) -> String {
        use std::fmt::Write as _;

        let mut blocks = "domain: office.example.com\nnetworks:\n  - name: external\n    \
                          internet: exposed\n  - name: vpn\n    range: 10.99.0.0/24\n    \
                          vlan: 99\n"
            .to_owned();
        if peers > 0 {
            blocks.push_str("    vpn:\n      peers:\n");
            for index in 0..peers {
                let pair = Pair::made(KeyKind::WireGuardPeer).expect("a pair");
                let _ = write!(
                    blocks,
                    "        - name: written-{index}\n          address: 10.99.0.{}\n          \
                     key: {}\n",
                    index + 2,
                    pair.public()
                );
            }
        }
        blocks
    }

    /// A project of one machine, `gw`, which provides the network `vpn`,
    /// in a directory of its own, with a vault an administrator's key
    /// opens: the directory, the project's file and the asker holding the
    /// key open.
    fn a_project(
        peers: usize,
    ) -> (
        tempfile::TempDir,
        PathBuf,
        crate::vault::Asking,
        atomos_vault::administrator::PrivateKey,
    ) {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-vpn-")
            .tempdir()
            .expect("a directory of the test's own");
        let project = temporary.path().join(atomos_config::project::FILE);
        std::fs::write(
            &project,
            atomos_config::recommended::project_of(&blocks(peers)),
        )
        .expect("the project");
        std::fs::write(
            temporary.path().join("gw.atomos.yaml"),
            "networks:\n  - network: external\n  - network: vpn\n    role: provider\ndns:\n  \
             upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\nfirewall:\n  \
             routes:\n    - from: vpn\n      to: external\n",
        )
        .expect("the machine");
        atomos_config::recommended::write(temporary.path()).expect("its choices written");
        let key = atomos_vault::administrator::PrivateKey::generate().expect("a key");
        let mut made = atomos_vault::project::Vault::create(&[key.public().expect("public")])
            .expect("a vault");
        made.anchored(&crate::vault::anchor_now(&project).expect("an anchor"))
            .expect("anchored");
        crate::vault::Guard::taken(&project)
            .expect("taken")
            .write(&made)
            .expect("written");
        let asking = crate::vault::Asking::holding(key.clone());
        (temporary, project, asking, key)
    }

    /// Every file below `directory` that holds `text`.
    fn holding(directory: &Path, text: &str) -> Vec<PathBuf> {
        let mut found = Vec::new();
        let mut directories = vec![directory.to_owned()];
        while let Some(directory) = directories.pop() {
            for entry in std::fs::read_dir(&directory).expect("readable") {
                let path = entry.expect("an entry").path();
                if path.is_dir() {
                    directories.push(path);
                } else if std::fs::read(&path)
                    .expect("readable")
                    .windows(text.len())
                    .any(|window| window == text.as_bytes())
                {
                    found.push(path);
                }
            }
        }
        found
    }

    /// The peers the project at `project` lets into `vpn`: each name and
    /// key, as it reads now.
    fn let_in(project: &Path) -> Vec<(String, String)> {
        let display = project.display().to_string();
        let source = std::fs::read_to_string(project).expect("the project");
        let (read, _) = crate::reading::project_read(project, &display, &source)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
        read.networks
            .iter()
            .find(|network| network.name.value == "vpn")
            .and_then(|network| network.wireguard.as_ref())
            .map_or_else(Vec::new, |tunnelled| {
                tunnelled
                    .value
                    .peers
                    .value
                    .iter()
                    .map(|peer| (peer.name.value.clone(), peer.key.value.clone()))
                    .collect()
            })
    }

    /// The preshared key the project's vault keeps for `name`.
    fn kept(project: &Path, key: &atomos_vault::administrator::PrivateKey, name: &str) -> String {
        let written = std::fs::read_to_string(crate::vault::beside(project)).expect("the vault");
        let vault = atomos_vault::project::Vault::open(&written, key).expect("it opens");
        let entry = atomos_config::schema::wireguard::preshared_entry("vpn", name);
        let held = vault.get(&entry).expect("kept");
        String::from_utf8(held.expose_secret().to_vec()).expect("text")
    }

    /// Verifies: CLI-060. Technique: example of a dry run. Oracle: the
    /// rehearsal's rule -- what would be done said, nothing asked, made,
    /// kept or written.
    #[test]
    fn a_dry_run_says_what_it_would_do_and_changes_nothing() {
        let (temporary, project, asking, _) = a_project(1);
        let before = std::fs::read_to_string(&project).expect("the project");
        let vault = std::fs::read_to_string(crate::vault::beside(&project)).expect("the vault");
        let (output, said) = atomos_output::Output::kept(false);
        add(
            &project,
            &Adding {
                name: "phone",
                network: "vpn",
                address: Some("10.99.0.40"),
                tunnel: None,
                key: None,
                preshared: None,
            },
            true,
            &asking,
            &output,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
        assert!(said.answered().contains("a dry run"), "{}", said.answered());
        assert_eq!(std::fs::read_to_string(&project).expect("read"), before);
        assert_eq!(
            std::fs::read_to_string(crate::vault::beside(&project)).expect("read"),
            vault
        );
        assert!(
            !crate::material::beside(&project)
                .join("wireguard-vpn.pub")
                .exists(),
            "no key made"
        );
        // A device let in already, its side's preshared key given: nothing
        // would be written or shown.
        let written = let_in(&project)[0].1.clone();
        let file = temporary.path().join("preshared");
        std::fs::write(
            &file,
            PresharedKey::made().expect("a key").text().expose_secret(),
        )
        .expect("written");
        let (output, said) = atomos_output::Output::kept(false);
        add(
            &project,
            &Adding {
                name: "written-0",
                network: "vpn",
                address: None,
                tunnel: None,
                key: Some(&written),
                preshared: Some(&file),
            },
            true,
            &asking,
            &output,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
        for what in [
            "nothing into the project's file",
            "nothing: the device's side made its preshared key",
        ] {
            assert!(said.answered().contains(what), "{}", said.answered());
        }
        assert_eq!(std::fs::read_to_string(&project).expect("read"), before);
    }

    /// Verifies: D-20261229-2152-19. Technique: partition of what `vpn
    /// add` is refused for -- a network the project lacks, a new device
    /// without an address, a written device named without its key or by
    /// another, a name the vault cannot keep a preshared key by. Oracle:
    /// the command's contract; nothing is written by a refusal.
    #[test]
    fn what_cannot_be_let_in_is_refused_and_nothing_is_written() {
        let (_temporary, project, asking, _) = a_project(1);
        let before = std::fs::read_to_string(&project).expect("the project");
        let vault = std::fs::read_to_string(crate::vault::beside(&project)).expect("the vault");
        let written = let_in(&project)[0].1.clone();
        let other = Pair::made(KeyKind::WireGuardPeer).expect("a pair");
        let long = "a".repeat(60);
        let base = Adding {
            name: "phone",
            network: "vpn",
            address: Some("10.99.0.40"),
            tunnel: None,
            key: None,
            preshared: None,
        };
        for (adding, why) in [
            (
                Adding {
                    network: "lab",
                    ..base
                },
                "no network \"lab\"",
            ),
            (
                Adding {
                    address: None,
                    ..base
                },
                "--address",
            ),
            (
                Adding {
                    name: "written-0",
                    address: None,
                    ..base
                },
                "--key",
            ),
            (
                Adding {
                    name: "written-0",
                    address: None,
                    key: Some(other.public()),
                    ..base
                },
                "by another key",
            ),
            (
                Adding {
                    name: &long,
                    ..base
                },
                "a shorter name",
            ),
            (
                Adding {
                    name: "written-0",
                    key: Some(&written),
                    ..base
                },
                "leave out --address",
            ),
        ] {
            let (output, _) = atomos_output::Output::kept(false);
            let refused = add(&project, &adding, false, &asking, &output).expect_err(why);
            assert!(
                atomos_error::said(refused.as_ref()).contains(why),
                "{why}: {}",
                atomos_error::said(refused.as_ref())
            );
        }
        assert_eq!(std::fs::read_to_string(&project).expect("read"), before);
        assert_eq!(let_in(&project)[0].1, written);
        assert_eq!(
            std::fs::read_to_string(crate::vault::beside(&project)).expect("read"),
            vault,
            "nothing kept"
        );
    }

    /// Verifies: D-20261229-2152-19, Q-197. Technique: error guessing -- a
    /// device let in to send everything through the tunnel, where its
    /// machine routes the network nowhere. Oracle: the machine's own
    /// refusal, said before anything is kept: the project's file and its
    /// vault as they were (fix round 2 of 01-wireguardpeers).
    #[test]
    fn a_device_its_machine_refuses_is_refused_before_anything_is_kept() {
        let (temporary, project, asking, _) = a_project(1);
        std::fs::write(
            temporary.path().join("gw.atomos.yaml"),
            "networks:\n  - network: external\n  - network: vpn\n    role: provider\ndns:\n  \
             upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n",
        )
        .expect("the machine, routing the network nowhere");
        atomos_config::recommended::write(temporary.path()).expect("its choices written");
        let before = std::fs::read_to_string(&project).expect("the project");
        let vault = std::fs::read_to_string(crate::vault::beside(&project)).expect("the vault");
        let (output, _) = atomos_output::Output::kept(false);
        let refused = add(
            &project,
            &Adding {
                name: "phone",
                network: "vpn",
                address: Some("10.99.0.40"),
                tunnel: Some(atomos_config::schema::wireguard::Tunnel::Full),
                key: None,
                preshared: None,
            },
            false,
            &asking,
            &output,
        )
        .expect_err("a whole tunnel with no way out");
        let said = atomos_error::said(refused.as_ref());
        assert!(said.contains("nothing routes it from \"vpn\""), "{said}");
        assert_eq!(std::fs::read_to_string(&project).expect("read"), before);
        assert_eq!(
            std::fs::read_to_string(crate::vault::beside(&project)).expect("read"),
            vault
        );
    }

    /// Verifies: decision 0066 (a device's preshared key from a file, as
    /// `wg genpsk` prints it). Technique: partition of the file
    /// `--preshared-key` names -- none there, no text, text that is no key.
    /// Oracle: the command's contract -- each refused before anything is
    /// asked, naming what to give, and nothing written or kept.
    #[test]
    fn a_preshared_key_file_that_holds_no_key_is_refused_before_anything_is_asked() {
        let (temporary, project, asking, _) = a_project(0);
        let before = std::fs::read_to_string(&project).expect("the project");
        let vault = std::fs::read_to_string(crate::vault::beside(&project)).expect("the vault");
        let not_a_key = temporary.path().join("not-a-key");
        std::fs::write(&not_a_key, "a preshared key\n").expect("written");
        let not_text = temporary.path().join("not-text");
        std::fs::write(&not_text, [0xff, 0xfe]).expect("written");
        let not_there = temporary.path().join("not-there");
        for (file, why) in [
            (&not_a_key, "wg genpsk"),
            (&not_text, "is not text"),
            (&not_there, "reading the preshared key from"),
        ] {
            let adding = Adding {
                name: "phone",
                network: "vpn",
                address: Some("10.99.0.40"),
                tunnel: None,
                key: None,
                preshared: Some(file),
            };
            let (output, _) = atomos_output::Output::kept(false);
            let refused = add(&project, &adding, false, &asking, &output).expect_err(why);
            assert!(
                atomos_error::said(refused.as_ref()).contains(why),
                "{why}: {}",
                atomos_error::said(refused.as_ref())
            );
        }
        assert_eq!(std::fs::read_to_string(&project).expect("read"), before);
        assert_eq!(
            std::fs::read_to_string(crate::vault::beside(&project)).expect("read"),
            vault
        );
    }

    /// Verifies: D-20261229-2152-19, Q-487 (a pair made here is shown once
    /// or never made). Technique: partition of what a device's
    /// configuration needs of the project -- a machine providing the
    /// network (`lab`, which the project runs and no machine provides: the
    /// project's own refusal, read with the device in), a domain at all,
    /// and a domain or address the internet reaches it by. Oracle: the configuration's
    /// own needs (atomos-engine's `peers`); a refusal before anything is
    /// kept or written, so that no key nobody holds is let in.
    #[test]
    fn a_device_no_configuration_could_be_shown_for_is_refused_before_anything_is_kept() {
        for (from, to, network, why) in [
            (
                "domain: office.example.com\n",
                "",
                "vpn",
                "the instance has no domain",
            ),
            // A domain for inside alone, which nothing on the internet
            // answers, and the exposed network's address not fixed: the
            // finding of the review of 01-wireguardpeers (its 2).
            (
                "domain: office.example.com\n",
                "domain: office.home.arpa\n",
                "vpn",
                "says neither a domain the internet resolves nor a fixed address",
            ),
            // The project's own refusal of a tunnel no machine ends, read
            // with the device in, before anything is kept.
            (
                "  - name: vpn\n",
                "  - name: lab\n    range: 10.98.0.0/24\n    internet: none\n  - name: vpn\n",
                "lab",
                "has a tunnel that no machine ends",
            ),
        ] {
            let (_temporary, project, asking, _) = a_project(0);
            let text = std::fs::read_to_string(&project).expect("the project");
            assert!(text.contains(from), "{text}");
            std::fs::write(&project, text.replacen(from, to, 1)).expect("written");
            let before = std::fs::read_to_string(&project).expect("the project");
            let vault = std::fs::read_to_string(crate::vault::beside(&project)).expect("the vault");
            let (output, _) = atomos_output::Output::kept(false);
            let refused = add(
                &project,
                &Adding {
                    name: "phone",
                    network,
                    address: Some(if network == "lab" {
                        "10.98.0.40"
                    } else {
                        "10.99.0.40"
                    }),
                    tunnel: None,
                    key: None,
                    preshared: None,
                },
                false,
                &asking,
                &output,
            )
            .expect_err(why);
            assert!(
                atomos_error::said(refused.as_ref()).contains(why),
                "{why}: {}",
                atomos_error::said(refused.as_ref())
            );
            assert_eq!(std::fs::read_to_string(&project).expect("read"), before);
            assert_eq!(
                std::fs::read_to_string(crate::vault::beside(&project)).expect("read"),
                vault
            );
            assert!(
                !crate::material::beside(&project)
                    .join("wireguard-vpn.pub")
                    .exists(),
                "no key made"
            );
        }
    }

    /// Verifies: decision 0066. Technique: example of a device let in
    /// already, named by its key again with the preshared key its side
    /// made. Oracle: the command's contract -- the key kept, the project's
    /// file as it was, nothing shown and nothing made for showing it.
    #[test]
    fn a_written_device_given_its_side_s_preshared_key_keeps_it_alone() {
        let (temporary, project, asking, key) = a_project(1);
        let before = std::fs::read_to_string(&project).expect("the project");
        let written = let_in(&project)[0].1.clone();
        let preshared = PresharedKey::made().expect("a key");
        let file = temporary.path().join("preshared");
        std::fs::write(&file, preshared.text().expose_secret()).expect("written");
        let (output, said) = atomos_output::Output::kept(false);
        add(
            &project,
            &Adding {
                name: "written-0",
                network: "vpn",
                address: None,
                tunnel: None,
                key: Some(&written),
                preshared: Some(&file),
            },
            false,
            &asking,
            &output,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
        assert_eq!(
            kept(&project, &key, "written-0"),
            preshared.text().expose_secret()
        );
        assert_eq!(std::fs::read_to_string(&project).expect("read"), before);
        assert!(
            !said.answered().contains(preshared.text().expose_secret()),
            "{}",
            said.answered()
        );
        // The key taken from the next version on, and never said let in
        // before it; the file said unchanged, as it is.
        assert!(
            names_the_next_version(&said.answered()),
            "{}",
            said.answered()
        );
        assert!(
            said.answered()
                .contains("Device's preshared key kept: the project's file unchanged"),
            "{}",
            said.answered()
        );
        assert!(
            !crate::material::beside(&project)
                .join("wireguard-vpn.pub")
                .exists(),
            "no key made"
        );
    }

    /// Whether `answered` names the version that takes what the command
    /// wrote -- the one `atomos publish` hands out --, however the
    /// summary's box wraps its line.
    fn names_the_next_version(answered: &str) -> bool {
        let words: Vec<&str> = answered
            .split_whitespace()
            .filter(|word| *word != "\u{2502}")
            .collect();
        let next = words
            .windows(2)
            .any(|pair| pair[0] == "next" && pair[1].starts_with("version"));
        let publish = words
            .windows(2)
            .any(|pair| pair[0] == "`atomos" && pair[1] == "publish`");
        next && publish
    }

    /// The configuration a run of `vpn add` showed, from what it answered:
    /// its text, from the line it begins with to the end.
    fn configuration_in(answered: &str) -> &str {
        let at = answered
            .find("# Written by atomos for the device")
            .unwrap_or_else(|| panic!("no configuration in:\n{answered}"));
        &answered[at..]
    }

    proptest! {
        // Each case makes a project, a vault and a key or two -- a key
        // pair of the administrator's whose derivation costs; 16 reach
        // every way, tunnel and count of devices written before.
        #![proptest_config(atomos_testkit::properties::with_cases(16))]

        /// Verifies: D-20261229-2152-19, decision 0066, Q-487, Q-489.
        /// Technique: property over `vpn add` -- zero to two devices
        /// written before, the device's pair its own (way (a)) or made
        /// here (way (b)), the tunnel split, full or left out, the
        /// preshared key made here or given in a file. Oracle: the
        /// decisions -- exactly one entry more in the project's file, by
        /// the device's public key; the preshared key kept in the vault
        /// under the device's name and nowhere else on disk; the
        /// configuration shown parses as `wg-quick`'s, its private key
        /// deriving the key written (way (b)), or names none (way (a)),
        /// and its preshared key the one kept; no file holds the private
        /// key.
        #[test]
        fn a_device_let_in_is_one_entry_its_preshared_key_kept_and_its_configuration_shown(
            before in 0_usize..=2,
            own in proptest::bool::ANY,
            tunnel in proptest::option::of(proptest::bool::ANY),
            given in proptest::bool::ANY,
        ) {
            let (temporary, project, asking, key) = a_project(before);
            let pair = Pair::made(KeyKind::WireGuardPeer).expect("a pair");
            let preshared = PresharedKey::made().expect("a key");
            let file = temporary.path().join("preshared");
            std::fs::write(&file, preshared.text().expose_secret()).expect("written");
            let adding = Adding {
                name: "phone",
                network: "vpn",
                address: Some("10.99.0.40"),
                tunnel: tunnel.map(|full| if full {
                    atomos_config::schema::wireguard::Tunnel::Full
                } else {
                    atomos_config::schema::wireguard::Tunnel::Split
                }),
                key: own.then(|| pair.public()),
                preshared: given.then_some(file.as_path()),
            };
            let earlier = let_in(&project);
            let (output, said) = atomos_output::Output::kept(false);
            add(&project, &adding, false, &asking, &output)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
            std::fs::remove_file(&file).expect("the given key taken away");

            let now = let_in(&project);
            prop_assert_eq!(now.len(), earlier.len() + 1);
            prop_assert_eq!(&now[..earlier.len()], &earlier[..]);
            let (name, written) = now.last().expect("the device").clone();
            prop_assert_eq!(name.as_str(), "phone");
            let answered = said.answered();
            let text = configuration_in(&answered);
            let kept = kept(&project, &key, "phone");
            if given {
                prop_assert_eq!(kept.as_str(), preshared.text().expose_secret());
            }
            prop_assert!(
                text.contains(&format!("PresharedKey = {kept}\n")),
                "{}", text
            );
            prop_assert!(holding(temporary.path(), &kept).is_empty(), "the preshared key in a file");
            // The line limit said before the configuration (Q-570).
            let limit = answered.find("IPv4 alone").expect("the line limit");
            prop_assert!(limit < answered.find(text).expect("shown"));
            // And the version that lets it in named (the review of 01-wireguardpeers, finding 10).
            prop_assert!(names_the_next_version(&answered), "{}", answered);
            if own {
                prop_assert_eq!(written.as_str(), pair.public());
                prop_assert!(text.contains(OWN_PRIVATE), "{}", text);
                prop_assert!(!text.contains("PrivateKey ="), "{}", text);
            } else {
                let joining = atomos_engine::peers::read(text)
                    .unwrap_or_else(|error| panic!("{}: {text}", atomos_error::said(&error)));
                let derived = Pair::kept(joining.private.expose_secret()).expect("a key");
                prop_assert_eq!(derived.public(), written.as_str());
                prop_assert_eq!(joining.address.as_str(), "10.99.0.40");
                prop_assert!(
                    holding(temporary.path(), joining.private.expose_secret()).is_empty(),
                    "the private key in a file"
                );
                prop_assert!(answered.contains('\u{2580}'), "a QR code: {}", answered);
            }
        }
    }

    /// Verifies: decision 0066 and the brief's item 3 (a preshared key from
    /// standard input, never echoed); the review of 01-wireguardpeers, finding 3. Technique:
    /// partition of `--preshared-key` -- none, a file, `-` piped in, `-` at
    /// a terminal. Oracle: the brief -- at a terminal the key is typed with
    /// the echo off, as the passphrase is, never refused into a file.
    #[test]
    fn a_preshared_key_from_standard_input_is_typed_unseen_at_a_terminal() {
        let file = std::path::Path::new("psk");
        let input = std::path::Path::new("-");
        for (given, terminal, from) in [
            (None, false, Later::Nothing),
            (None, true, Later::Nothing),
            (Some(file), true, Later::Nothing),
            (Some(input), false, Later::Input),
            (Some(input), true, Later::Typed),
        ] {
            assert_eq!(later(given, terminal), from, "{given:?} {terminal}");
        }
    }

    /// The person's typing, as a stand-in: the key, asked as [`TYPED`].
    fn typed(what: &str) -> Result<atomos_secret::SecretBox<str>, anyhow::Error> {
        anyhow::ensure!(what == TYPED, "asked for {what}");
        Ok(atomos_secret::SecretBox::new(Box::from(
            "cHJlc2hhcmVkIGtleSBvZiB0aGUgdmF1bHRlZCBsYWI=\n",
        )))
    }

    /// Standard input, as a stand-in: what is no key, read as text.
    fn piped() -> Result<atomos_secret::Buffer, anyhow::Error> {
        let text = std::str::from_utf8(b"not a key\n")?;
        Ok(atomos_secret::Buffer::from(text.as_bytes()))
    }

    /// Verifies: decision 0066 (a device's preshared key typed unseen or
    /// piped in, never an argument). Technique: equivalence partitions of
    /// where it comes from after the passphrase -- typed, piped, neither --
    /// against stand-ins of the person and of standard input. Oracle: wg(8)
    /// (`genpsk`: 32 bytes in base64, a line's end no part of it); what is
    /// no key is refused, and where neither, nothing is read.
    #[test]
    fn a_preshared_key_typed_or_piped_after_the_passphrase_is_read_as_wg_prints_one() {
        let read = given_later(Later::Typed, typed, piped)
            .expect("typed")
            .expect("a key");
        assert_eq!(
            read.text().expose_secret(),
            "cHJlc2hhcmVkIGtleSBvZiB0aGUgdmF1bHRlZCBsYWI="
        );
        let refused = given_later(Later::Input, typed, piped).expect_err("no key");
        let why = atomos_error::said(refused.as_ref());
        assert!(why.starts_with("the preshared key given is none"), "{why}");
        assert!(
            given_later(Later::Nothing, typed, piped)
                .expect("nothing")
                .is_none()
        );
    }

    /// Verifies: Q-570. Technique: example -- every command the
    /// line limit tells a person to run, found in the command line's tree.
    /// Oracle: [`crate::command_line::command`], the tree `--help` shows.
    #[test]
    fn every_command_the_line_limit_names_is_one_atomos_has() {
        let said = line_limit("office.example.com:51820");
        let tree = crate::command_line::command();
        for named in said.split('`').skip(1).step_by(2) {
            let mut words = named.split_whitespace();
            assert_eq!(words.next(), Some("atomos"), "{named} in {said}");
            let found = words.try_fold(&tree, |command, word| command.find_subcommand(word));
            assert!(found.is_some(), "`{named}` is no command of atomos: {said}");
        }
        assert!(said.contains("IPv4 alone (Q-570)"), "{said}");
    }

    /// Verifies: decision 0333. Technique: example -- a configuration
    /// drawn as [`drawn`] draws it, read back by atomos-qr's reader from
    /// the picture its characters are. Oracle: the configuration's bytes.
    #[test]
    fn the_qr_code_drawn_reads_back_as_the_configuration() {
        let text = "[Interface]\nPrivateKey = 0123456789abcdef0123456789abcdef0123456789a=\n\
                    Address = 10.99.0.40/32\n";
        let symbol = atomos_qr::encode(
            &[atomos_qr::Segment::fitting(text.as_bytes())],
            atomos_qr::ErrorCorrectionLevel::Low,
            None,
        )
        .expect("a symbol");
        let drawing = drawn(&symbol);
        // Each character two modules high, four pixels a module; a full
        // block, the terminal's foreground, light -- as on a dark terminal.
        let scale = 4;
        let lines: Vec<Vec<char>> = drawing.lines().map(|line| line.chars().collect()).collect();
        let width = lines[0].len() * scale;
        let height = lines.len() * 2 * scale;
        let mut pixels = vec![0_u8; width * height];
        for (line, characters) in lines.iter().enumerate() {
            for (column, character) in characters.iter().enumerate() {
                let (upper, lower) = match character {
                    '\u{2588}' => (true, true),
                    '\u{2580}' => (true, false),
                    '\u{2584}' => (false, true),
                    _ => (false, false),
                };
                for (half, light) in [(0, upper), (1, lower)] {
                    for row in 0..scale {
                        for x in 0..scale {
                            let y = (line * 2 + half) * scale + row;
                            pixels[y * width + column * scale + x] = if light { 255 } else { 0 };
                        }
                    }
                }
            }
        }
        let frame = atomos_qr::Grey::new(width, height, width, &pixels).expect("a frame");
        let read = atomos_qr::read(&frame);
        assert_eq!(read.len(), 1, "{read:?}");
        let code = read[0].as_ref().expect("read");
        assert_eq!(code.payload.bytes(), text.as_bytes());
    }

    /// Verifies: D-20261229-2152-19. Technique: example of each place a
    /// device is written -- a network with peers, and one without its
    /// `vpn` block, which is begun. Oracle: the schema's shape of a
    /// peer, read back by the project's reader.
    #[test]
    fn a_device_is_written_at_the_end_of_its_network_s_peers_or_begins_them() {
        let adding = Adding {
            name: "phone",
            network: "vpn",
            address: Some("10.99.0.40"),
            tunnel: Some(atomos_config::schema::wireguard::Tunnel::Full),
            key: None,
            preshared: None,
        };
        let key = "A/XkExx6MBEb8xo1qz06XPX6fpOQPIY9wPIPjPEHXwM=";
        for peers in [0, 1] {
            let source = atomos_config::recommended::project_of(&blocks(peers));
            let changed = with_device(&source, &adding, key).expect("written");
            let read = atomos_config::project::read("atomos.project.yaml", &changed)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let network = read
                .networks
                .iter()
                .find(|network| network.name.value == "vpn")
                .expect("vpn");
            let peers_now = &network.wireguard.as_ref().expect("begun").value.peers.value;
            assert_eq!(peers_now.len(), peers + 1);
            let last = peers_now.last().expect("the device");
            assert_eq!(
                (
                    last.name.value.as_str(),
                    last.address.value.as_str(),
                    last.key.value.as_str()
                ),
                ("phone", "10.99.0.40", key)
            );
            assert!(last.whole_tunnel());
        }
    }

    /// The vault of the project at `project` with a preshared key kept for
    /// each of `names` on `vpn`, and one entry no device's: what it holds.
    fn with_preshared_keys(
        project: &Path,
        key: &atomos_vault::administrator::PrivateKey,
        names: &[String],
    ) -> Vec<String> {
        let mut guard = crate::vault::Guard::taken(project).expect("taken");
        let mut opened = guard.opened_with(key).expect("it opens");
        for name in names {
            let preshared = PresharedKey::made().expect("a key");
            opened
                .put(
                    &atomos_config::schema::wireguard::preshared_entry("vpn", name),
                    &atomos_secret::Buffer::from(preshared.text().expose_secret().as_bytes()),
                )
                .expect("kept");
        }
        opened
            .put("no_device_s", &atomos_secret::Buffer::from(&b"kept"[..]))
            .expect("kept");
        guard.write(&opened).expect("written");
        let mut names: Vec<String> = opened.names().map(str::to_owned).collect();
        names.sort();
        names
    }

    /// What the vault of the project at `project` holds, by name.
    fn held(project: &Path, key: &atomos_vault::administrator::PrivateKey) -> Vec<String> {
        let written = std::fs::read_to_string(crate::vault::beside(project)).expect("the vault");
        let mut names: Vec<String> = atomos_vault::project::Vault::open(&written, key)
            .expect("it opens")
            .names()
            .map(str::to_owned)
            .collect();
        names.sort();
        names
    }

    /// `text` without the block that begins at its line `first`: that line
    /// and every one after it indented deeper -- how YAML's block layout
    /// nests a list item or an entry, read by lines alone.
    fn without_block(text: &str, first: &str) -> String {
        let depth = first.len() - first.trim_start().len();
        let mut kept = String::new();
        let mut inside = false;
        for line in text.split_inclusive('\n') {
            if line.trim_end_matches('\n') == first {
                inside = true;
                continue;
            }
            if inside {
                let indented = line.len() - line.trim_start().len();
                if indented > depth {
                    continue;
                }
                inside = false;
            }
            kept.push_str(line);
        }
        kept
    }

    /// Verifies: the coordinator's ruling of 2026-12-31 08:07 (finding
    /// archreview-r160-7), CLI-060. Technique: partition of what `vpn
    /// remove` is asked -- a device no network lets in, one named on a
    /// network that does not let it in, a dry run of one that is let in,
    /// one whose preshared key the vault does not keep, and a project that
    /// lets no device in. Oracle: the command's contract -- a refusal
    /// naming the devices there are, a rehearsal naming the entry and the
    /// vault's key it would take out, nothing changed by either; a device
    /// without a kept key taken out all the same, and said.
    #[test]
    fn a_device_that_is_not_let_in_is_refused_and_a_dry_run_takes_nothing_out() {
        let (_temporary, project, asking, key) = a_project(2);
        with_preshared_keys(&project, &key, &["written-0".to_owned()]);
        let before = std::fs::read_to_string(&project).expect("the project");
        let vault = std::fs::read_to_string(crate::vault::beside(&project)).expect("the vault");
        for (removing, why) in [
            (
                Removing {
                    name: "phone",
                    network: "vpn",
                },
                "the devices it lets in are written-0 (on vpn), written-1 (on vpn)",
            ),
            (
                Removing {
                    name: "written-0",
                    network: "external",
                },
                "lets no device \"written-0\" into external",
            ),
        ] {
            let (output, _) = atomos_output::Output::kept(false);
            let refused = remove(&project, &removing, false, &asking, &output).expect_err(why);
            assert!(
                atomos_error::said(refused.as_ref()).contains(why),
                "{why}: {}",
                atomos_error::said(refused.as_ref())
            );
        }
        let (output, said) = atomos_output::Output::kept(false);
        remove(
            &project,
            &Removing {
                name: "written-0",
                network: "vpn",
            },
            true,
            &asking,
            &output,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
        let answered = said.answered();
        assert!(answered.contains("a dry run"), "{answered}");
        assert!(
            answered.contains("wireguard_preshared_vpn_written-0"),
            "{answered}"
        );
        assert!(answered.contains(&let_in(&project)[0].1), "{answered}");
        assert_eq!(std::fs::read_to_string(&project).expect("read"), before);
        assert_eq!(
            std::fs::read_to_string(crate::vault::beside(&project)).expect("read"),
            vault
        );
        // A device whose preshared key the vault does not keep -- one let in
        // before `vpn add` kept them -- is taken out all the same, and said.
        let (output, said) = atomos_output::Output::kept(false);
        remove(
            &project,
            &Removing {
                name: "written-1",
                network: "vpn",
            },
            false,
            &asking,
            &output,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));
        assert!(
            said.answered().contains("nothing: it held no"),
            "{}",
            said.answered()
        );
        assert_eq!(let_in(&project).len(), 1);
        // A project that lets no device in says so.
        let (_empty, project, asking, _) = a_project(0);
        let (output, _) = atomos_output::Output::kept(false);
        let refused = remove(
            &project,
            &Removing {
                name: "phone",
                network: "vpn",
            },
            false,
            &asking,
            &output,
        )
        .expect_err("no device");
        assert!(
            atomos_error::said(refused.as_ref()).contains("it lets no device in over WireGuard"),
            "{}",
            atomos_error::said(refused.as_ref())
        );
    }

    proptest! {
        // Each case makes a project, a vault and an administrator's key,
        // whose derivation costs; 12 reach every count and place.
        #![proptest_config(atomos_testkit::properties::with_cases(12))]

        /// Verifies: the coordinator's ruling of 2026-12-31 08:07 (finding
        /// archreview-r160-7), D-20261231-0645, D-20261229-2152-20.
        /// Technique: property over `vpn remove` -- one to three devices
        /// let in, the one taken out at any place among them, the last
        /// one too. Oracle: the decisions, by lines -- the project's file
        /// equal to the one without that device's entry (without the
        /// network's `vpn` block, where it was the last) and
        /// nothing else changed; the vault without that device's
        /// preshared key alone; the command's last line naming the
        /// version that takes it out.
        #[test]
        fn a_device_removed_leaves_the_file_without_its_entry_and_the_vault_without_its_key(
            count in 1_usize..=3,
            place in any::<proptest::sample::Index>(),
        ) {
            let (_temporary, project, asking, key) = a_project(count);
            let names: Vec<String> = (0..count).map(|index| format!("written-{index}")).collect();
            let holding = with_preshared_keys(&project, &key, &names);
            let gone = &names[place.index(count)];
            let before = std::fs::read_to_string(&project).expect("the project");
            let (output, said) = atomos_output::Output::kept(false);
            remove(
                &project,
                &Removing { name: gone, network: "vpn" },
                false,
                &asking,
                &output,
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(error.as_ref())));

            let expected = if count == 1 {
                without_block(&before, "    vpn:")
            } else {
                without_block(&before, &format!("        - name: {gone}"))
            };
            prop_assert_eq!(std::fs::read_to_string(&project).expect("read"), expected);
            let entry = atomos_config::schema::wireguard::preshared_entry("vpn", gone);
            let mut left = holding.clone();
            left.retain(|name| *name != entry);
            prop_assert_eq!(left.len() + 1, holding.len());
            prop_assert_eq!(held(&project, &key), left);
            // The last line names the version that takes the device out,
            // however the summary's box wraps it.
            let words: Vec<String> = said
                .answered()
                .split_whitespace()
                .filter(|word| *word != "\u{2502}")
                .map(str::to_owned)
                .collect();
            prop_assert!(
                words.windows(2).any(|pair| pair[0] == "`atomos" && pair[1] == "publish`"),
                "{}", said.answered()
            );
        }
    }
}
