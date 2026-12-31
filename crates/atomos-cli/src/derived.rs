// SPDX-License-Identifier: Apache-2.0

//! What a project derives rather than a person types (round 16, M3.5): the
//! internal CA's root (Q-134, as Q-201 changed it), the `WireGuard` keys --
//! each access's server key (Q-132 3a) and each end's of a link (Q-274) --
//! the key each machine's receiver of pushed versions answers with
//! (decision 0098), the certificate each machine proves who it is with to
//! the project's telemetry receiver (roadmap M7.5) -- issued by the root,
//! and issued again in its last [`RENEWED_WITHIN`] days --
//! the backup's SSH keys (Q-454): each backup endpoint's host key, the
//! key a hub pulls with, and the key a machine fetches its backups back
//! with -- the project's backup key pair, which a machine a hub backs up
//! deposits its pools' keys to (Q-397, roadmap M10.16) -- and the project's
//! SSH host authority (decision 0268), which certifies each machine's own
//! host key.
//!
//! Each is an entry of the project's vault and a public file beside the
//! project's keys: the root's certificate, which a device is given to
//! trust, or a key's public half, which its peers -- or the other end of a
//! backup -- are configured with. A build makes
//! what the machine it builds needs and the vault lacks, once, and says so in
//! its summary; `atomos key rotate` makes one anew in place of the one the
//! vault holds. Nobody puts one in by hand -- `vault set` refuses their names
//! -- since a root or a key typed in is one nothing checked.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_config::project::LinkEnd;
use atomos_config::schema::Config;
use atomos_config::schema::backup;
use atomos_config::schema::telemetry;
use atomos_config::schema::vault::{self, CA_ROOT};
use atomos_cryptography::policy::keys::KeyKind;
use atomos_node::settings::RENEWED_WITHIN;
use atomos_output::{Route, Summary};
use atomos_secret::Buffer;

use crate::command_line::arguments::Rotated;
use crate::reading::Place;

/// Where the root's certificate goes beside the project's other keys: what a
/// device is given to trust.
pub(crate) const CA_ROOT_FILE: &str = "ca-root.crt";

/// Where the SSH host authority's public half goes beside the project's
/// other keys: what every machine and every administrator's client trusts
/// with `@cert-authority` (decision 0268).
pub(crate) const SSH_HOST_AUTHORITY_FILE: &str = "ssh-host-authority.pub";

/// Where the public half of the SSH host authority a rotation replaced is
/// kept beside the project's keys while the rotation's transition lasts:
/// trusted beside the authority, by every machine built and every client
/// `atomos ssh trust` writes for, until `atomos key retire ssh-host-authority` ends it
/// (decision 0268).
pub(crate) const SSH_HOST_AUTHORITY_PREVIOUS_FILE: &str = "ssh-host-authority.previous.pub";

/// How a key the project derives is made anew.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Rotation {
    /// By the command `atomos key rotate` of its kind.
    By(String),
    /// Never: a cluster's authorities, rotated by a procedure of their own
    /// (roadmap M18.13).
    Cluster,
    /// By the act that removes a holder of `full` or replaces the recovery
    /// key, keeping the old pair to open what was deposited to it
    /// ([`atomos_vault::deposit::BackupKeys::rotated`]), once roadmap M18.23
    /// wires the call -- neither act makes it anew yet: the project's backup
    /// key pair, which no command makes anew in its place.
    Leaving,
}

/// How each key a project derives is made anew -- or, where its machines,
/// which say what it derives, do not read, why it cannot be said.
#[derive(Debug)]
pub(crate) enum Rotations {
    /// By each key's vault entry: what it is, and how it is made anew.
    Read(BTreeMap<String, (String, Rotation)>),
    /// Why the project's machines do not read.
    Unread(String),
}

/// The [`Rotations`] of the project whose file is `project`: found among the
/// keys its machines derive, as `atomos key rotate` finds them -- never told
/// from an entry's name.
pub(crate) fn rotations(project: &Path) -> Rotations {
    let read = crate::reading::resolution(project).and_then(|read| {
        Ok(read
            .machines()?
            .iter()
            .flat_map(|machine| needed(&machine.config))
            .map(|key| {
                let rotation = key.rotation();
                (key.entry, (key.what, rotation))
            })
            .collect())
    });
    match read {
        Ok(read) => Rotations::Read(read),
        Err(error) => Rotations::Unread(atomos_error::said(error.as_ref())),
    }
}

/// One key the project derives: its entry in the vault, the file its public
/// part is kept in, and the name a person rotates it by.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Key {
    /// Its entry in the project's vault.
    pub(crate) entry: String,
    /// The file its public part is kept in, beside the project's keys.
    pub(crate) file: String,
    /// The name it is rotated by besides its entry's: the network an access
    /// is to, the link an end is of, the pair an authority is of, the root
    /// for a certificate it issues, or the entry itself for the root.
    pub(crate) by: String,
    /// What it is, as a person reads it.
    pub(crate) what: String,
    /// Its kind in the register of keys, and so how it is made.
    kind: KeyKind,
}

impl Key {
    /// The internal CA's root.
    fn root() -> Self {
        Self {
            entry: CA_ROOT.to_owned(),
            file: CA_ROOT_FILE.to_owned(),
            by: CA_ROOT.to_owned(),
            what: "the internal CA's root".to_owned(),
            kind: KeyKind::InternalRoot,
        }
    }

    /// The server key of the `WireGuard` access to `network`.
    fn access(network: &str) -> Self {
        Self {
            entry: format!("wireguard_{network}"),
            file: format!("wireguard-{network}.pub"),
            by: network.to_owned(),
            what: format!("the server key of the access to {network}"),
            kind: KeyKind::WireGuardAccess,
        }
    }

    /// The key of `end`'s end of the link `link`.
    fn end(link: &str, end: &str) -> Self {
        Self {
            entry: LinkEnd::entry_of(link, end),
            file: LinkEnd::public_file(link, end),
            by: link.to_owned(),
            what: format!("{end}'s key of the link {link}"),
            kind: KeyKind::WireGuardLink,
        }
    }

    /// An SSH key of the backup's of `kind`, kept under `entry`: an
    /// endpoint's host key, a key that logs in at one, or one that signs
    /// snapshots, as `what` says.
    fn backup(kind: KeyKind, entry: String, what: String) -> Self {
        Self {
            file: backup::public_file(&entry),
            by: entry.clone(),
            entry,
            what,
            kind,
        }
    }

    /// The key `machine`'s receiver answers with (decision 0098): the one
    /// key `atomos publish` takes the machine by.
    fn receiver(machine: &str) -> Self {
        Self {
            entry: vault::receiver_entry(machine),
            file: vault::receiver_public_file(machine),
            by: machine.to_owned(),
            what: format!("the key {machine}'s receiver of pushed versions answers with"),
            kind: KeyKind::Receiver,
        }
    }

    /// The authority of the router pair `pair` (decision 0128).
    fn pair_authority(pair: &str) -> Self {
        Self {
            entry: vault::pair_authority_entry(pair),
            file: vault::pair_authority_file(pair),
            by: pair.to_owned(),
            what: format!("the authority of the router pair {pair}'s DHCP failover"),
            kind: KeyKind::PairAuthority,
        }
    }

    /// The token and authorities of the cluster of the site `site`
    /// (decision 0148).
    fn cluster(site: &str) -> Self {
        Self {
            entry: vault::cluster_entry(site),
            file: vault::cluster_file(site),
            by: vault::cluster_entry(site),
            what: format!(
                "the authorities of {site}'s cluster and the token its members join with"
            ),
            kind: KeyKind::ClusterAuthority,
        }
    }

    /// The certificate `machine` proves who it is with to the project's
    /// telemetry receiver (roadmap M7.5).
    fn telemetry(machine: &str) -> Self {
        Self {
            entry: telemetry::entry(machine),
            file: telemetry::public_file(machine),
            // Issued under the root: the root made anew makes it anew in
            // the same run, after the root, so that no machine keeps a
            // certificate a receiver trusting the new root refuses.
            by: CA_ROOT.to_owned(),
            what: format!("the certificate {machine} ships its journal with"),
            kind: KeyKind::TelemetryClient,
        }
    }

    /// The project's backup key pair (Q-397).
    fn backup_key() -> Self {
        Self {
            entry: atomos_vault::deposit::ENTRY.to_owned(),
            file: backup::public_file(atomos_vault::deposit::ENTRY),
            by: atomos_vault::deposit::ENTRY.to_owned(),
            what: "the project's backup key, which its machines deposit their pools' keys to"
                .to_owned(),
            kind: KeyKind::BackupKey,
        }
    }

    /// The project's SSH host authority (decision 0268).
    fn ssh_host_authority() -> Self {
        Self {
            entry: atomos_vault::ssh::ENTRY.to_owned(),
            file: SSH_HOST_AUTHORITY_FILE.to_owned(),
            by: atomos_vault::ssh::ENTRY.to_owned(),
            what: "the project's SSH host authority, which certifies its machines' host keys"
                .to_owned(),
            kind: KeyKind::SshHostAuthority,
        }
    }

    /// The kind `atomos key rotate` names it by, where a rotation makes it
    /// anew: the certificates issued under the root are of the root's, made
    /// anew with it. A cluster's authorities are of none: its members' etcd
    /// holds its data encrypted under the token, every certificate k3s
    /// issued is signed by them, and a member that finds another authority
    /// than its own refuses to start -- the whole cluster would stop.
    /// Rotating them is a procedure of its own, of roadmap M18.13. Nor is
    /// the backup key pair: one made anew in its place would open nothing
    /// deposited before, so its rotation keeps every pair it had, in the act
    /// that a holder of `full` leaving makes (decision 0057) -- once roadmap
    /// M18.23 wires it into that act, which makes no new pair yet.
    pub(crate) const fn rotated(&self) -> Option<Rotated> {
        match self.kind {
            KeyKind::InternalRoot | KeyKind::TelemetryClient => Some(Rotated::CaRoot),
            KeyKind::WireGuardAccess | KeyKind::WireGuardLink => Some(Rotated::Wireguard),
            KeyKind::BackupHost
            | KeyKind::BackupPull
            | KeyKind::BackupRestore
            | KeyKind::BackupSigner => Some(Rotated::Backup),
            KeyKind::Receiver => Some(Rotated::Receiver),
            KeyKind::PairAuthority => Some(Rotated::PairAuthority),
            KeyKind::SshHostAuthority => Some(Rotated::SshHostAuthority),
            // A cluster's authorities, and what no project derives.
            _ => None,
        }
    }

    /// How it is made anew: `atomos key rotate` of its kind, and what it is
    /// of where its kind has several -- or, of no kind, by what.
    fn rotation(&self) -> Rotation {
        match self.rotated() {
            Some(kind @ (Rotated::CaRoot | Rotated::SshHostAuthority)) => {
                Rotation::By(format!("atomos key rotate {}", crate::key::word(kind)))
            }
            Some(kind) => Rotation::By(format!(
                "atomos key rotate {} --of {}",
                crate::key::word(kind),
                self.by
            )),
            None if self.kind == KeyKind::BackupKey => Rotation::Leaving,
            None => Rotation::Cluster,
        }
    }

    /// Whether it is the internal CA's root.
    fn is_root(&self) -> bool {
        self.kind == KeyKind::InternalRoot
    }

    /// A new one for `project`, whose vault -- open -- holds what it is
    /// issued from: what goes into the vault, and what goes into its public
    /// file.
    fn made(
        &self,
        project: &crate::reading::Resolution,
        vault: &atomos_vault::project::Vault,
    ) -> Result<(Buffer, String), Error> {
        match self.kind {
            KeyKind::InternalRoot => {
                let (instance, domain) = instance(project)?;
                let root = atomos_vault::authority::Root::made(
                    &instance,
                    &domain,
                    std::time::SystemTime::now(),
                )?;
                Ok((root.entry()?, root.certificate()?))
            }
            KeyKind::PairAuthority => {
                let (instance, domain) = instance(project)?;
                let authority = atomos_vault::authority::Root::made_for_a_pair(
                    &format!("{instance} pair {}", self.by),
                    &domain,
                    std::time::SystemTime::now(),
                )?;
                Ok((authority.entry()?, authority.certificate()?))
            }
            KeyKind::ClusterAuthority => {
                let site = self
                    .entry
                    .strip_prefix(atomos_vault::authority::CLUSTER_ENTRY)
                    .context("a cluster's entry names its site")?;
                let cluster =
                    atomos_vault::authority::Cluster::made(site, std::time::SystemTime::now())?;
                Ok((cluster.entry(), cluster.servers().to_owned()))
            }
            KeyKind::WireGuardAccess | KeyKind::WireGuardLink => {
                let pair = atomos_engine::material::WireGuardPair::made(self.kind)
                    .context("making the key")?;
                Ok((
                    Buffer::from(pair.private().as_bytes()),
                    format!("{}\n", pair.public()),
                ))
            }
            KeyKind::BackupHost
            | KeyKind::BackupPull
            | KeyKind::BackupRestore
            | KeyKind::BackupSigner => {
                let pair = atomos_engine::material::made(self.kind, &self.entry)
                    .context("making the key")?;
                Ok((
                    Buffer::from(pair.private().as_bytes()),
                    format!("{}\n", pair.public()),
                ))
            }
            KeyKind::Receiver => {
                let (private, public) =
                    atomos_cryptography::tls::Identity::generated().context("making the key")?;
                Ok((Buffer::from(private.expose_secret().as_bytes()), public))
            }
            KeyKind::SshHostAuthority => {
                let authority = atomos_vault::ssh::HostAuthority::made()?;
                Ok((authority.entry()?, format!("{}\n", authority.public()?)))
            }
            KeyKind::BackupKey => {
                let pair = atomos_vault::deposit::BackupKeys::made()?;
                Ok((pair.entry()?, format!("{}\n", pair.public()?)))
            }
            KeyKind::TelemetryClient => {
                let root = vault
                    .get(CA_ROOT)
                    .context("the internal CA's root, which issues it, is not in the vault")?;
                let root = atomos_vault::authority::Root::read(root.expose_secret())?;
                let machine = self
                    .entry
                    .strip_prefix("telemetry_")
                    .context("a telemetry entry names its machine")?;
                let now = std::time::SystemTime::now();
                let clients = root.clients(now)?;
                let client = clients.client(&format!("{machine}.{}", root.domain()), now)?;
                let mut secret = Buffer::from(client.certificate().as_bytes());
                secret.extend_from_slice(client.key().expose_secret().as_bytes());
                Ok((secret, client.certificate().to_owned()))
            }
            other => anyhow::bail!(
                "{} is {}, which the project does not derive: no build makes it into the vault",
                self.entry,
                other
            ),
        }
    }
}

/// Every key the machine `config` describes needs: the root where its clock
/// or its database is certified by the internal CA, or where it trusts the
/// instance's root (Q-263, Q-264); the server key of each access it serves;
/// and both ends' keys of each link it is an end of, the other end's public
/// half being what its own tunnel is configured with.
pub(crate) fn needed(config: &Config) -> Vec<Key> {
    let mut out = Vec::new();
    let ships = config
        .references()
        .iter()
        .any(|reference| reference.entry == telemetry::entry(&config.name.value));
    if config.trust.is_some()
        || ships
        || config
            .references()
            .iter()
            .any(|reference| reference.entry == CA_ROOT)
    {
        out.push(Key::root());
    }
    // The certificate it ships its journal with, issued by the root above
    // (roadmap M7.5): where its vault carries it.
    if ships {
        out.push(Key::telemetry(&config.name.value.to_string()));
    }
    out.extend(
        config
            .wireguard
            .iter()
            .map(|access| Key::access(&access.network.value)),
    );
    for link in &config.links {
        out.push(Key::end(&link.name, &config.name.value.to_string()));
        out.push(Key::end(&link.name, &link.peer.name));
    }
    // Its pair's authority, which both members' vaults carry (decision
    // 0128).
    if let Some(pair) = &config.pair {
        out.push(Key::pair_authority(&pair.name));
    }
    // The project's SSH host authority, which certifies the host key of a
    // machine SSH answers on (decision 0268) -- where the project names one
    // a certificate is for: a project of classes alone and no domain trusts
    // no authority, and so needs none.
    if config.ssh.is_some() && !config.ssh_hosts.patterns.is_empty() {
        out.push(Key::ssh_host_authority());
    }
    // Its cluster's token and authorities, which every member's vault
    // carries (decision 0148).
    if let Some(cluster) = &config.cluster {
        out.push(Key::cluster(&cluster.name));
    }
    // The key its receiver answers with, where versions are pushed to it
    // and its vault carries it (decision 0098).
    if config.pushed().is_some() && config.vault.is_some() {
        out.push(Key::receiver(&config.name.value.to_string()));
    }
    // The backup's keys (Q-454): of both ends of each pull, as of both ends
    // of a link, the other end's public half being what this end is
    // configured with.
    if let Some(backup) = &config.backup {
        let machine = config.name.value.to_string();
        let machine = machine.as_str();
        let host = |name: &str| {
            Key::backup(
                KeyKind::BackupHost,
                backup::host_entry(name),
                format!("the host key {name}'s backup endpoint answers with"),
            )
        };
        let pull = |hub: &str| {
            Key::backup(
                KeyKind::BackupPull,
                backup::pull_entry(hub),
                format!("the key {hub} pulls its site's backups with"),
            )
        };
        let restore = |name: &str| {
            Key::backup(
                KeyKind::BackupRestore,
                backup::restore_entry(name),
                format!("the key {name} fetches its backups back with"),
            )
        };
        out.push(host(machine));
        if let Some(hub) = &backup.to {
            out.extend([
                // The project's backup key, which the machine deposits its
                // pools' keys to (Q-397).
                Key::backup_key(),
                restore(machine),
                Key::backup(
                    KeyKind::BackupSigner,
                    backup::signer_entry(machine),
                    format!("the key {machine} signs its snapshots with"),
                ),
                host(&hub.name),
                pull(&hub.name),
            ]);
        }
        if let Some(holding) = &backup.holding {
            out.push(pull(machine));
            for source in &holding.sources {
                out.extend([host(&source.name), restore(&source.name)]);
            }
        }
    }
    out
}

/// Of what [`needed`] says, what the build of `config` makes where the vault
/// lacks it: all of it but the root of a machine that only trusts it and
/// whose build does not open the project's vault otherwise -- a machine with
/// no secret of its own is not asked for a passphrase to make what another
/// machine's build makes, and its image trusts the root once it is built
/// after that one (`instance-root-not-made` says so until then). A machine
/// whose vault carries its telemetry certificate needs the root that
/// issues it, however its vault opens.
fn for_the_build(config: &Config) -> Vec<Key> {
    let opens = config.vault_opened_at_boot().is_some();
    let telemetry = telemetry::entry(&config.name.value);
    let refers = config
        .references()
        .iter()
        .any(|reference| reference.entry == CA_ROOT || reference.entry == telemetry);
    needed(config)
        .into_iter()
        .filter(|key| !key.is_root() || refers || opens)
        .collect()
}

/// Of `needed`, what the vault at `vault` lacks -- nothing where there is no
/// vault, which is said where the machine needs one -- with the public parts
/// kept in `keys`.
///
/// # Errors
///
/// A vault that cannot be read, or a public file there for an entry the vault
/// does not hold: the public half of a key nothing holds any more, which a
/// new one would silently take the place of.
fn missing(vault: &Path, keys: &Path, needed: Vec<Key>) -> Result<Vec<Key>, Error> {
    if !vault.exists() {
        return Ok(Vec::new());
    }
    let held = crate::vault::names(vault)?;
    let mut out: Vec<Key> = Vec::new();
    for key in needed {
        let file = keys.join(&key.file);
        if out.contains(&key) {
            continue;
        }
        if held.contains(&key.entry) {
            // A certificate in its last days is issued again (M7.5).
            if key.kind == KeyKind::TelemetryClient && lapsing(&file)? {
                out.push(key);
            }
            continue;
        }
        anyhow::ensure!(
            !file.exists(),
            "{} is there, and {} holds no {}: it is the public part of {} the vault no longer \
             holds, which whatever trusts it trusts still. {}",
            file.display(),
            vault.display(),
            key.entry,
            key.what,
            match key.rotation() {
                Rotation::By(rotation) =>
                    format!("`{rotation}` makes both anew, and says what is to be built again"),
                Rotation::Cluster => "A cluster's authorities are never made anew in its place: \
                                      every member of the cluster refuses another (roadmap M18.13)"
                    .to_owned(),
                Rotation::Leaving => format!(
                    "Every key a machine deposited to it opens no more, so the backups of a \
                     machine that is lost or installed anew open nowhere (Q-397; record 0096: \
                     the vault's recipients are the only way to the pair's private half): take \
                     {} away, and the next build makes a new pair, which every machine built \
                     again deposits its keys to",
                    file.display()
                ),
            }
        );
        out.push(key);
    }
    Ok(out)
}

/// Whether the certificate in `file` ends within [`RENEWED_WITHIN`] days,
/// or is not there to say when it ends.
fn lapsing(file: &Path) -> Result<bool, Error> {
    let Ok(pem) = std::fs::read(file) else {
        return Ok(true);
    };
    let ends = atomos_vault::authority::ends_of(&pem)
        .with_context(|| format!("reading when {} ends", file.display()))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        });
    Ok(ends - now < RENEWED_WITHIN * 24 * 60 * 60)
}

/// The instance's name and domain, as `project` says them: what the
/// internal CA's root is made for.
fn instance(project: &crate::reading::Resolution) -> Result<(String, String), Error> {
    let read = project.project();
    let domain = read
        .domain
        .as_ref()
        .map(|domain| domain.value.clone())
        .context(
            "the internal CA vouches for names under the instance's domain and no others, and the \
         project has none: write `domain:` first",
        )?;
    Ok((read.name.value.clone(), domain))
}

/// Each of `keys` made anew for `project`, whose vault `guard` holds: into
/// the vault, opened through the guard with the administrator's key
/// `administrator` and held to the project as the command read it
/// ([`crate::vault::Guard::opened_as_read`]), and written once, and its
/// public part into the project's keys, in place of whatever is there.
/// Answers each public file, in the order of `keys` -- none for a key that
/// has no public part.
///
/// # Errors
///
/// A vault that does not open or cannot be written -- said with the entries
/// it was to keep -- randomness the machine cannot produce, or a public file
/// that cannot be written.
pub(crate) fn renewed(
    project: &crate::reading::Resolution,
    guard: &mut crate::vault::Guard,
    keys: &[Key],
    administrator: &atomos_vault::administrator::PrivateKey,
) -> Result<Vec<PathBuf>, Error> {
    let directory = crate::material::beside(project.file());
    let entries = keys
        .iter()
        .map(|key| key.entry.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let mut vault = guard.opened_as_read(project, administrator)?;
    let mut public = Vec::with_capacity(keys.len());
    for key in keys {
        let (secret, shown) = key.made(project, &vault)?;
        vault
            .put_generated(&key.entry, &secret)
            .context("putting it in")?;
        public.push(shown);
    }
    guard
        .write(&vault)
        .with_context(|| format!("keeping {entries} in {}", guard.path().display()))?;
    keys.iter()
        .zip(public)
        .map(|(key, shown)| {
            crate::material::replace_file(&directory, &key.file, &shown, 0o644)?;
            Ok(directory.join(&key.file))
        })
        .collect()
}

/// One key a build made: what it is, and where its two parts are.
pub(crate) struct Made {
    /// The key.
    key: Key,
    /// The vault its entry is in.
    vault: PathBuf,
    /// Its public file.
    file: PathBuf,
}

/// Of `wanted`, what the vault of `project` still lacks, made under the
/// vault's guard ([`crate::vault::Guard`]): read again
/// once the lock is held, so that what another build made meanwhile is found
/// rather than made a second time -- two roots would be one machine serving
/// under the one and another trusting the other. Each key made, with its
/// public file; none where nothing is missing any more, the vault untouched.
///
/// # Errors
///
/// What [`missing`] and [`renewed`] refuse, the administrator's key not
/// opened, and a lock another holds past its wait.
fn made_under_lock(
    project: &crate::reading::Resolution,
    keys: &Path,
    wanted: Vec<Key>,
    asking: &crate::vault::Asking,
) -> Result<Vec<(Key, PathBuf)>, Error> {
    let administrator = crate::vault::administrator_key(asking)?;
    let mut guard = crate::vault::Guard::taken(project.file())?;
    let still = missing(guard.path(), keys, wanted)?;
    if still.is_empty() {
        return Ok(Vec::new());
    }
    let files = renewed(project, &mut guard, &still, &administrator)?;
    Ok(still.into_iter().zip(files).collect())
}

/// Of `wanted`, what the vault of `project` lacks, made: nothing asked where
/// nothing is missing, and otherwise the vault's passphrase, once for the
/// command, and a step of `route`.
///
/// # Errors
///
/// What [`missing`] and [`made_under_lock`] refuse, and a passphrase nobody
/// gives.
fn made(
    project: &crate::reading::Resolution,
    keys: &Path,
    wanted: Vec<Key>,
    (route, asking): (&Route, &crate::vault::Asking),
) -> Result<Vec<Made>, Error> {
    let vault = crate::vault::beside(project.file());
    let lacking = missing(&vault, keys, wanted)?;
    if lacking.is_empty() {
        return Ok(Vec::new());
    }
    crate::vault::asked_for_opening(project.file(), asking)?;
    let entries = lacking
        .iter()
        .map(|key| key.entry.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    let made = route.step(format!("Make {entries} in {}", vault.display()), || {
        made_under_lock(project, keys, lacking, asking)
            .with_context(|| format!("making {entries} in {}", vault.display()))
    })?;
    Ok(made
        .into_iter()
        .map(|(key, file)| Made {
            key,
            vault: vault.clone(),
            file,
        })
        .collect())
}

/// What the build of `place`, whose machine `config` describes, makes before
/// anything of it is read from the project's keys: each key the machine needs
/// and the project's vault lacks, the vault's passphrase asked once for the
/// command. A step of `route` where there is anything to make, and nothing
/// where there is not. An image is no machine of a project, and derives
/// nothing.
///
/// # Errors
///
/// As [`made`].
pub(crate) fn by_the_build(
    place: &Place,
    config: &Config,
    (route, asking): (&Route, &crate::vault::Asking),
) -> Result<Vec<Made>, Error> {
    let Place::Machine { project, .. } = place else {
        return Ok(Vec::new());
    };
    made(
        project,
        &place.shared_keys(),
        for_the_build(config),
        (route, asking),
    )
}

/// What a command that builds several machines of one project makes before
/// it builds the first of them: every key any of `places` makes where the
/// project's vault lacks it, once -- so that no machine is built before the
/// root it trusts is there, a machine with no vault of its own among them.
/// Said as a route of its own and a summary, where anything is made; each
/// machine's build then finds it. For a pair or the machines a command
/// names, each refusal of another machine's file that tells them nothing
/// is said as a warning, as their reading says it.
///
/// # Errors
///
/// A machine of the project that does not read -- for a pair or machines
/// named, one of them, or one whose file says a fact they are told -- and
/// as [`made`].
pub(crate) fn for_the_project(
    places: &[Place],
    asking: &crate::vault::Asking,
    output: &atomos_output::Output,
) -> Result<(), Error> {
    let names: Vec<&str> = places
        .iter()
        .filter_map(|place| match place {
            Place::Machine { name, .. } => Some(name.as_str()),
            Place::File(_) => None,
        })
        .collect();
    // An image is no machine of a project, and derives nothing.
    let Some(Place::Machine { project, .. }) = places.first() else {
        return Ok(());
    };
    // A command about every machine reads them all, each its own to refuse;
    // one about a pair or the machines it names reads each as a command
    // about it alone does ([`crate::reading::Resolution::machine`]).
    let whole = places
        .iter()
        .any(|place| matches!(place, Place::Machine { whole: true, .. }));
    let chosen: Vec<std::borrow::Cow<'_, Config>> = if whole {
        project
            .machines()?
            .iter()
            .filter(|machine| names.contains(&machine.name.as_str()))
            .map(|machine| std::borrow::Cow::Borrowed(&machine.config))
            .collect()
    } else {
        names
            .iter()
            .map(|name| {
                let asked = project.alone(name, output)?;
                Ok::<_, Error>(std::borrow::Cow::Owned(asked.machine.config))
            })
            .collect::<Result<_, _>>()?
    };
    // A member of a router pair waits for what holds the pair's addresses,
    // before anything is made for it.
    for config in &chosen {
        atomos_config::project::awaiting_vrrp(project.display(), config)?;
    }
    let wanted: Vec<Key> = chosen
        .iter()
        .flat_map(|config| for_the_build(config))
        .collect();
    let route = output.route(format!(
        "Make what the machines of {} need",
        project.display()
    ));
    let made = made(
        project,
        &crate::material::beside(project.file()),
        wanted,
        (&route, asking),
    )?;
    if !made.is_empty() {
        let mut summary = Summary::new("Derived for the project");
        told(&made, &mut summary);
        output.summary(&summary);
    }
    Ok(())
}

/// What a build's summary says of the keys it made: a row each, naming the
/// entry, what it is, and where its two parts are -- nothing appears
/// unsaid.
pub(crate) fn told(made: &[Made], summary: &mut Summary) {
    if made.is_empty() {
        return;
    }
    summary.section("Made by this build");
    for Made { key, vault, file } in made {
        summary.row([
            key.entry.clone(),
            format!(
                "{}, made now: in {}, its public part in {}",
                key.what,
                vault.display(),
                file.display()
            ),
        ]);
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_cryptography::policy::keys::KeyKind;
    use atomos_output::Summary;
    use atomos_vault::administrator::PrivateKey;
    use atomos_vault::project;

    use super::{
        CA_ROOT, CA_ROOT_FILE, Key, Made, Rotation, for_the_build, made_under_lock, missing,
        needed, renewed, rotations, told,
    };
    use crate::command_line::arguments::Rotated;
    use crate::vault::{Asking, Guard};

    /// A project of one router with a domain, in a directory of its own, and
    /// its vault, empty, with an asker holding the key it is encrypted to.
    fn a_project() -> (tempfile::TempDir, std::path::PathBuf, Asking, PrivateKey) {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-derived-")
            .tempdir()
            .expect("a directory of the test's own");
        let project = temporary.path().join("atomos.project.yaml");
        std::fs::write(
            &project,
            "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
             Europe/Berlin\nmachines:\n  - name: gw\n    instances: one\n",
        )
        .expect("a project");
        let key = PrivateKey::generate().expect("a key");
        let mut vault = project::Vault::create(&[key.public().expect("public")]).expect("a vault");
        vault
            .anchored(&crate::vault::anchor_now(&project).expect("an anchor"))
            .expect("anchored");
        Guard::taken(&project)
            .expect("taken")
            .write(&vault)
            .expect("written");
        (temporary, project, Asking::holding(key.clone()), key)
    }

    /// The project whose file is `file`, as a command reads it.
    fn as_read(file: &Path) -> std::sync::Arc<crate::reading::Resolution> {
        crate::reading::resolution(file).expect("the project")
    }

    /// The vault at `path`, opened with `key`.
    fn opened(path: &Path, key: &PrivateKey) -> project::Vault {
        let written = std::fs::read_to_string(path).expect("the vault");
        project::Vault::open(&written, key).expect("opens")
    }

    #[test]
    fn every_key_the_project_derives_is_of_a_kind_its_vault_keeps() {
        // Verifies: Q-489 and M4.62: what a build derives into the
        // project's vault is of a kind the register keeps there, and its
        // vault is where the register says the kind is today.
        // Class: C.
        // Technique: property over every constructor of a derived key
        // (oracle: the register's places of each kind).
        for key in [
            Key::root(),
            Key::access("vpn"),
            Key::end("tunnel", "gw"),
            Key::receiver("gw"),
            Key::pair_authority("edge"),
            Key::cluster("berlin"),
            Key::telemetry("gw"),
            Key::ssh_host_authority(),
            Key::backup(KeyKind::BackupHost, "e".to_owned(), "w".to_owned()),
            Key::backup(KeyKind::BackupPull, "e".to_owned(), "w".to_owned()),
            Key::backup(KeyKind::BackupRestore, "e".to_owned(), "w".to_owned()),
            Key::backup(KeyKind::BackupSigner, "e".to_owned(), "w".to_owned()),
        ] {
            assert!(
                key.kind
                    .row()
                    .kept
                    .contains(&atomos_cryptography::policy::keys::Place::ProjectVault),
                "{key:?}"
            );
        }
    }

    #[test]
    fn a_kind_the_project_does_not_derive_is_refused_by_name() {
        // Verifies: a build derives only the kinds whose keys its vault
        // keeps (M4.62).
        // Technique: partition of the kinds (oracle: the register's words
        // of the kind).
        let (_at, project, _, key) = a_project();
        let vault = opened(&crate::vault::beside(&project), &key);
        let administrator = Key {
            entry: "someone".to_owned(),
            file: "someone.pub".to_owned(),
            by: "someone".to_owned(),
            what: "an administrator's key".to_owned(),
            kind: KeyKind::Administrator,
        };
        let refused = administrator.made(&as_read(&project), &vault).map(|_| ());
        assert_eq!(
            format!("{:#}", refused.expect_err("refused")),
            "someone is an administrator's own key, which the project does not derive: no build \
             makes it into the vault"
        );
    }

    #[test]
    fn what_the_vault_lacks_is_made_into_it_and_beside_the_keys_once() {
        let (_at, project, _, key) = a_project();
        let vault = crate::vault::beside(&project);
        let keys = crate::material::beside(&project);
        let wanted = vec![Key::root(), Key::access("vpn"), Key::root()];

        // Each once, though asked twice.
        let lacking = missing(&vault, &keys, wanted.clone()).expect("read");
        assert_eq!(lacking, [Key::root(), Key::access("vpn")]);
        let files = renewed(
            &as_read(&project),
            &mut Guard::taken(&project).expect("taken"),
            &lacking,
            &key,
        )
        .expect("made");
        assert_eq!(
            files,
            [keys.join(CA_ROOT_FILE), keys.join("wireguard-vpn.pub")]
        );
        let root = std::fs::read_to_string(keys.join(CA_ROOT_FILE)).expect("the certificate");
        assert!(root.starts_with("-----BEGIN CERTIFICATE-----\n"), "{root}");
        let public = std::fs::read_to_string(keys.join("wireguard-vpn.pub")).expect("the half");
        assert_eq!(public.trim_end().len(), 44, "{public}");
        let opened = opened(&vault, &key);
        assert!(opened.holds("ca_root") && opened.holds("wireguard_vpn"));
        let private = opened.get("wireguard_vpn").expect("held");
        assert_eq!(private.expose_secret().len(), 44, "a key as wg writes one");

        // Found the second time: nothing more to make.
        assert_eq!(missing(&vault, &keys, wanted).expect("read"), []);
    }

    #[test]
    fn a_backup_s_keys_are_ssh_pairs_with_their_public_halves_beside() {
        let (_at, project, _, key) = a_project();
        let keys = crate::material::beside(&project);
        let wanted = vec![
            Key::backup(
                KeyKind::BackupHost,
                "backup_host_files".to_owned(),
                "a host key".to_owned(),
            ),
            Key::backup(
                KeyKind::BackupPull,
                "backup_pull_keeper".to_owned(),
                "a pulling key".to_owned(),
            ),
        ];
        assert_eq!(
            missing(&crate::vault::beside(&project), &keys, wanted.clone()).expect("read"),
            wanted
        );
        let files = renewed(
            &as_read(&project),
            &mut Guard::taken(&project).expect("taken"),
            &wanted,
            &key,
        )
        .expect("made");
        assert_eq!(
            files,
            [
                keys.join("backup-host-files.pub"),
                keys.join("backup-pull-keeper.pub")
            ]
        );
        let public = std::fs::read_to_string(keys.join("backup-pull-keeper.pub")).expect("half");
        assert!(
            public.starts_with("ssh-ed25519 ") && public.ends_with(" backup_pull_keeper\n"),
            "the line an endpoint admits: {public}"
        );
        let opened = opened(&crate::vault::beside(&project), &key);
        let pulling = opened.get("backup_pull_keeper").expect("held");
        assert!(
            std::str::from_utf8(pulling.expose_secret())
                .expect("text")
                .starts_with("-----BEGIN OPENSSH PRIVATE KEY-----\n"),
            "OpenSSH's private key file, which the SSH client reads"
        );
        // Nothing lacking a second time.
        assert_eq!(
            missing(&crate::vault::beside(&project), &keys, wanted).expect("read"),
            []
        );
    }

    /// Verifies: REQ-BACKUP-19. Technique: state transition -- lacking,
    /// made, found. Oracle: Q-397 (one pair for the project, its private
    /// half in the vault, its public half beside the keys for the images)
    /// -- the backup key pair is made once into the vault, its public half
    /// beside the keys the very key its entry holds; and a public half whose
    /// pair the vault lost is refused, with what that costs and the way on.
    #[test]
    fn the_backup_key_pair_is_made_once_its_public_half_beside_and_a_lost_one_said() {
        let (_at, project, _, key) = a_project();
        let vault = crate::vault::beside(&project);
        let keys = crate::material::beside(&project);
        let wanted = vec![Key::backup_key()];
        assert_eq!(
            missing(&vault, &keys, wanted.clone()).expect("read"),
            wanted
        );
        let files = renewed(
            &as_read(&project),
            &mut Guard::taken(&project).expect("taken"),
            &wanted,
            &key,
        )
        .expect("made");
        assert_eq!(files, [keys.join("backup-key.pub")]);
        let public = std::fs::read_to_string(keys.join("backup-key.pub")).expect("half");
        let pair = atomos_vault::deposit::BackupKeys::read(
            opened(&vault, &key)
                .get(atomos_vault::deposit::ENTRY)
                .expect("held")
                .expose_secret(),
        )
        .expect("a pair");
        assert_eq!(public, format!("{}\n", pair.public().expect("public")));
        assert_eq!(missing(&vault, &keys, wanted.clone()).expect("read"), []);
        // The vault without it, its public half still beside: refused.
        let mut lost = opened(&vault, &key);
        assert!(lost.remove(atomos_vault::deposit::ENTRY));
        Guard::taken(&project)
            .expect("taken")
            .write(&lost)
            .expect("written");
        let said = format!("{:#}", missing(&vault, &keys, wanted).expect_err("refused"));
        assert!(
            said.contains("holds no backup_key")
                && said.contains("Every key a machine deposited to it opens no more")
                && said.contains("(Q-397; record 0096")
                && !said.contains("atomos key rotate"),
            "{said}"
        );
    }

    #[test]
    fn every_key_but_a_cluster_s_authorities_and_the_backup_key_is_of_a_rotation_s_kind() {
        // Technique: partition over the forms a project derives. Oracle:
        // roadmap M3.43 (one `key` noun, each key by its kind), M18.13 (a
        // cluster's authorities are rotated by a procedure of their own) and
        // M10.16 (the backup key pair rotated by a holder of `full` leaving).
        let kinds = [
            (Key::root(), Some(Rotated::CaRoot)),
            (Key::telemetry("gw"), Some(Rotated::CaRoot)),
            (Key::access("office"), Some(Rotated::Wireguard)),
            (Key::end("ber-ham", "gw"), Some(Rotated::Wireguard)),
            (
                Key::backup(
                    KeyKind::BackupPull,
                    "backup_pull_keeper".to_owned(),
                    "a key".to_owned(),
                ),
                Some(Rotated::Backup),
            ),
            (Key::receiver("gw"), Some(Rotated::Receiver)),
            (Key::pair_authority("edge"), Some(Rotated::PairAuthority)),
            (Key::ssh_host_authority(), Some(Rotated::SshHostAuthority)),
            (Key::cluster("berlin"), None),
            (Key::backup_key(), None),
        ];
        for (key, kind) in &kinds {
            assert_eq!(key.rotated(), *kind, "{}", key.entry);
        }
        let by = |command: &str| Rotation::By(command.to_owned());
        assert_eq!(Key::root().rotation(), by("atomos key rotate ca-root"));
        assert_eq!(
            Key::ssh_host_authority().rotation(),
            by("atomos key rotate ssh-host-authority")
        );
        assert_eq!(
            Key::receiver("gw").rotation(),
            by("atomos key rotate receiver --of gw")
        );
        assert_eq!(Key::cluster("berlin").rotation(), Rotation::Cluster);
        // The backup key pair: by the act a holder of `full` leaving makes,
        // which keeps every pair it had (decision 0057, Q-397).
        assert_eq!(Key::backup_key().rotation(), Rotation::Leaving);
    }

    #[test]
    fn a_projects_rotations_are_those_of_the_keys_its_machines_derive() {
        let (_at, project, _, _) = a_project();
        let at = project.parent().expect("its directory");
        std::fs::write(
            &project,
            "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
             Europe/Berlin\nnetworks:\n  - name: wan\n    internet: exposed\n  - name: lan\n    \
             range: 192.168.10.0/24\n    vlan: 10\nmachines:\n  - name: gw\n    instances: one\n",
        )
        .expect("a project");
        std::fs::write(
            at.join("gw.atomos.yaml"),
            "networks:\n  - network: wan\n  - network: lan\n    role: provider\ndns:\n  \
             upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n",
        )
        .expect("a router");
        // Its choices not written yet, its machines do not read: why is said.
        let super::Rotations::Unread(why) = rotations(&project) else {
            panic!("machines that do not read");
        };
        assert!(why.contains("is not written"), "{why}");
        atomos_config::recommended::write(at).expect("its choices written");
        let super::Rotations::Read(read) = rotations(&project) else {
            panic!("its machines read");
        };
        let told: Vec<(&str, &super::Rotation)> = read
            .iter()
            .map(|(entry, (_, rotation))| (entry.as_str(), rotation))
            .collect();
        assert_eq!(
            told,
            // The router's root, and no receiver's key: nobody administers
            // the project to push it a version.
            [(
                CA_ROOT,
                &super::Rotation::By("atomos key rotate ca-root".to_owned())
            )]
        );
    }

    #[test]
    fn an_image_tested_alone_derives_nothing() {
        let image = crate::reading::Place::File("gw.img".into());
        super::for_the_project(
            &[image],
            &crate::vault::Asking::new(true),
            &atomos_output::Output::new(false),
        )
        .expect("nothing to make");
    }

    /// Verifies: REQ-CONFIG-712, REQ-CONFIG-714. Technique: partition. Oracle: specification.
    ///
    /// Two machines a command names, beside a third whose file is refused
    /// and tells them nothing: what the project derives for them is read of
    /// each alone, and goes on; for every machine of the project, it is
    /// refused for the third's file.
    #[test]
    fn the_machines_named_beside_a_refused_file_are_read_each_alone() {
        let at = tempfile::Builder::new()
            .prefix("atomos-cli-derived-")
            .tempdir()
            .expect("a directory of the test's own");
        let project = at.path().join("atomos.project.yaml");
        std::fs::write(
            &project,
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\n    people: 4\n\
             networks:\n  - name: lab\n    range: 10.9.0.0/24\n    internet: none\nmachines:\n  \
             - name: a\n    instances: one\n  - name: b\n    instances: one\n  - name: c\n    \
             instances: one\n",
        )
        .expect("a project");
        for (machine, host) in [("a", 2), ("b", 3), ("c", 4)] {
            std::fs::write(
                at.path().join(format!("{machine}.atomos.yaml")),
                format!("networks:\n  - network: lab\n    address: 10.9.0.{host}\n"),
            )
            .expect("a machine");
        }
        atomos_config::recommended::write(at.path()).expect("its choices written");
        let c = at.path().join("c.atomos.yaml");
        let text = std::fs::read_to_string(&c).expect("c");
        std::fs::write(&c, format!("{text}colour: blue\n")).expect("refused");
        let named = ["a".to_owned(), "b".to_owned()];
        let every = || {
            crate::reading::resolution(&project)
                .expect("the project reads")
                .places()
        };
        let asking = crate::vault::Asking::new(true);
        let output = atomos_output::Output::new(false);
        let alone = crate::reading::chosen(every(), &named).expect("a and b");
        super::for_the_project(&alone, &asking, &output).expect("a and b, told nothing of c");
        let of_every: Vec<crate::reading::Place> = every()
            .into_iter()
            .filter(|place| place.name().is_some_and(|name| name != "c"))
            .collect();
        let refused =
            super::for_the_project(&of_every, &asking, &output).expect_err("c's file refused");
        let said = atomos_error::said(refused.as_ref());
        assert!(said.contains("colour"), "{said}");
    }

    /// Verifies: REQ-BUILD-696. Technique: partition -- the image, beside a
    /// file that is no project's vault. Oracle: what its machine needs is
    /// not nothing, and nothing is made or read for it: the file beside it
    /// is not read as a project's vault.
    #[test]
    fn an_image_built_alone_derives_nothing() {
        let at = tempfile::Builder::new()
            .prefix("atomos-derived-")
            .tempdir()
            .expect("a directory of the test's own");
        let image = at.path().join("files.atomos.yaml");
        std::fs::write(crate::vault::beside(&image), "no project's vault\n").expect("written");
        let config = of_a_site("files");
        assert!(!for_the_build(&config).is_empty(), "it needs keys");
        let output = atomos_output::Output::new(false);
        let route = output.route("Build files");
        let made = super::by_the_build(
            &crate::reading::Place::File(image),
            &config,
            (&route, &Asking::new(true)),
        )
        .expect("nothing to make");
        assert!(made.is_empty());
    }

    #[test]
    fn two_derivations_at_once_make_one_root_that_both_find() {
        let (_at, project, passphrase, key) = a_project();
        let keys = crate::material::beside(&project);
        let made: Vec<Vec<(Key, std::path::PathBuf)>> = std::thread::scope(|both| {
            let racing: Vec<_> = (0..2)
                .map(|_| {
                    both.spawn(|| {
                        made_under_lock(&as_read(&project), &keys, vec![Key::root()], &passphrase)
                            .expect("made, or found made")
                    })
                })
                .collect();
            racing
                .into_iter()
                .map(|one| one.join().expect("it ran"))
                .collect()
        });
        // One of the two made it; the other, waiting on the lock, found it.
        assert_eq!(made.iter().map(Vec::len).sum::<usize>(), 1, "{made:?}");
        // The certificate beside the keys is the root's the vault holds.
        let opened = opened(&crate::vault::beside(&project), &key);
        let root = atomos_vault::authority::Root::read(
            opened.get("ca_root").expect("held").expose_secret(),
        )
        .expect("a root");
        assert_eq!(
            std::fs::read_to_string(keys.join(CA_ROOT_FILE)).expect("its certificate"),
            root.certificate().expect("its certificate")
        );
    }

    #[test]
    fn a_public_file_whose_entry_is_gone_is_said_rather_than_made_over() {
        let (_at, project, ..) = a_project();
        let keys = crate::material::beside(&project);
        std::fs::create_dir_all(&keys).expect("the keys");
        std::fs::write(keys.join("wireguard-ber-ham-gw.pub"), "an old key\n").expect("written");
        let said = missing(
            &crate::vault::beside(&project),
            &keys,
            vec![Key::end("ber-ham", "gw")],
        )
        .expect_err("refused");
        let said = format!("{said:#}");
        assert!(
            said.contains("holds no wireguard_ber-ham_gw")
                && said.contains("`atomos key rotate wireguard --of ber-ham`")
                && said.contains("gw's key of the link ber-ham"),
            "{said}"
        );
        // A cluster's: no rotation makes it anew, and none is offered.
        let cluster = Key::cluster("berlin");
        std::fs::write(keys.join(&cluster.file), "an old authority\n").expect("written");
        let said =
            missing(&crate::vault::beside(&project), &keys, vec![cluster]).expect_err("refused");
        let said = format!("{said:#}");
        assert!(
            said.contains("A cluster's authorities are never made anew in its place")
                && !said.contains("atomos key rotate"),
            "{said}"
        );
    }

    #[test]
    fn nothing_is_made_where_there_is_no_vault_to_keep_it_in() {
        let at = Path::new("/nonexistent/atomos.project.vault");
        assert_eq!(
            missing(at, Path::new("/nonexistent"), vec![Key::root()]).expect("nothing to read"),
            []
        );
    }

    #[test]
    fn a_vault_that_cannot_be_written_is_said_with_the_entries_it_was_to_keep() {
        use std::os::unix::fs::PermissionsExt as _;

        let (at, project, _, key) = a_project();
        let mut guard = Guard::taken(&project).expect("taken");
        std::fs::set_permissions(at.path(), std::fs::Permissions::from_mode(0o500))
            .expect("read-only");
        let refused = renewed(&as_read(&project), &mut guard, &[Key::root()], &key);
        std::fs::set_permissions(at.path(), std::fs::Permissions::from_mode(0o700))
            .expect("writable again");
        let said = format!("{:#}", refused.expect_err("refused"));
        assert!(said.contains("keeping ca_root in"), "{said}");
    }

    #[test]
    fn a_root_needs_the_domain_it_vouches_for() {
        let (_at, project, _, key) = a_project();
        std::fs::write(
            &project,
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\nmachines:\n  \
             - name: gw\n    instances: one\n",
        )
        .expect("a project without a domain");
        let said = format!(
            "{:#}",
            renewed(
                &as_read(&project),
                &mut Guard::taken(&project).expect("taken"),
                &[Key::root()],
                &key
            )
            .expect_err("refused")
        );
        assert!(said.contains("write `domain:` first"), "{said}");
    }

    #[test]
    fn each_key_a_build_made_is_a_row_of_its_summary_and_none_is_nothing() {
        let mut summary = Summary::new("Build complete");
        told(&[], &mut summary);
        assert!(!format!("{summary:?}").contains("Made by this build"));
        told(
            &[Made {
                key: Key::access("vpn"),
                vault: "atomos.project.vault".into(),
                file: "atomos.project.keys/wireguard-vpn.pub".into(),
            }],
            &mut summary,
        );
        let said = format!("{summary:?}");
        assert!(
            said.contains("Made by this build")
                && said.contains("wireguard_vpn")
                && said.contains(
                    "the server key of the access to vpn, made now: in atomos.project.vault, its \
                     public part in atomos.project.keys/wireguard-vpn.pub"
                ),
            "{said}"
        );
    }

    /// A site of two machines, `keeper` holding the backups and `files`
    /// pulled by it: the one called `name`, assembled.
    fn of_a_site(name: &str) -> atomos_config::schema::Config {
        let source = "name: office\nnetworks:\n  - name: lan\n    range: 10.9.0.0/24\n    \
                      internet: none\nmachines:\n  - name: keeper\n    instances: one\n  - \
                      name: files\n    instances: one\n";
        let mut project =
            atomos_config::project::read("atomos.project.yaml", source).expect("reads");
        let mut files = Vec::new();
        for (index, entry) in project.machines.iter().enumerate() {
            let (address, holds) = if entry.name.value == "keeper" {
                ("10.9.0.2", "    holds: [backups]\n")
            } else {
                ("10.9.0.20", "")
            };
            let text = format!(
                "networks:\n  - network: lan\n    address: {address}\nvault:\n  unlock: \
                 passphrase\npools:\n  - name: data\n    disks: 1\n    \
                 encrypted: true\n    datasets:\n      - name: srv\n        path: /srv\n{holds}"
            );
            let file = entry.file();
            let machine = atomos_config::project::image(&file, &text).expect("the machine");
            files.push((index, file, machine));
        }
        atomos_config::recommended::fill(&mut project, "atomos.project.yaml", &mut files)
            .expect("filled");
        let read = files
            .into_iter()
            .map(|(index, path, file)| (&project.machines[index], path, file))
            .collect();
        atomos_config::project::assemble_every(&project, "atomos.project.yaml", read)
            .expect("assembles")
            .into_iter()
            .find_map(|(entry, _, config)| (entry.name.value == name).then_some(config))
            .expect("there")
    }

    /// The machine `gw` whose file is `source`, of a project under
    /// `office.example.com` that names a telemetry receiver where
    /// `receiver` (decision 0122).
    fn telemetry_of(receiver: bool, source: &str) -> atomos_config::schema::Config {
        let blocks = if receiver {
            "domain: office.example.com\ntelemetry:\n  to: \
             https://telemetry.office.example.com:4318\n"
        } else {
            "domain: office.example.com\n"
        };
        atomos_config::recommended::on(blocks, source)
            .unwrap_or_else(|error| panic!("it assembles:\n{}", atomos_error::said(&error)))
    }

    /// The entries of `keys`, in their order.
    fn entries(keys: Vec<Key>) -> Vec<String> {
        keys.into_iter().map(|key| key.entry).collect()
    }

    /// Seconds since 1970, now.
    fn now() -> i64 {
        let since = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970");
        i64::try_from(since.as_secs()).expect("in range")
    }

    #[test]
    fn a_telemetry_certificate_and_the_root_it_is_issued_by_are_needed_where_a_vault_carries_it() {
        // Opened at boot by its passphrase: the shipper is given it.
        let shipping = telemetry_of(true, "vault:\n  unlock: passphrase\n");
        assert_eq!(entries(needed(&shipping)), ["ca_root", "telemetry_gw"]);
        assert_eq!(
            entries(for_the_build(&shipping)),
            ["ca_root", "telemetry_gw"]
        );
        // Opened by a TPM (decision 0258): carried and given alike.
        let sealed = telemetry_of(true, "target: installation\nvault:\n  unlock: tpm\n");
        assert_eq!(entries(needed(&sealed)), ["ca_root", "telemetry_gw"]);
        assert_eq!(entries(for_the_build(&sealed)), ["ca_root", "telemetry_gw"]);
        // No vault to keep it in: no certificate, and the root alone, which
        // the machine trusts the receiver by.
        assert_eq!(entries(needed(&telemetry_of(true, ""))), ["ca_root"]);
        // No receiver to show it: none.
        assert_eq!(
            entries(needed(&telemetry_of(false, ""))),
            Vec::<String>::new()
        );
    }

    /// The member `name` of the cluster of three servers `atomos test`'s
    /// acceptance boots (decision 0148), assembled from its files.
    fn a_member(name: &str) -> atomos_config::schema::Config {
        let at = Path::new(env!("CARGO_MANIFEST_DIR")).join("data/machines/cluster");
        // The fixture's machines name where pushed versions reach them from;
        // this project admits no administrator who pushes, so that is left
        // out here.
        let text = |file: &str| {
            std::fs::read_to_string(at.join(file))
                .expect("the fixture")
                .replace("updates:\n  reachable_from: [lab]\n", "")
        };
        let mut project =
            atomos_config::project::read("atomos.project.yaml", &text("atomos.project.yaml"))
                .expect("reads");
        let mut files = Vec::new();
        for (index, entry) in project.machines.iter().enumerate() {
            let file = entry.file();
            let machine = atomos_config::project::image(&file, &text(&file)).expect("the machine");
            files.push((index, file, machine));
        }
        atomos_config::recommended::fill(&mut project, "atomos.project.yaml", &mut files)
            .expect("filled");
        let read = files
            .into_iter()
            .map(|(index, path, file)| (&project.machines[index], path, file))
            .collect();
        atomos_config::project::assemble_every(&project, "atomos.project.yaml", read)
            .expect("assembles")
            .into_iter()
            .find_map(|(entry, _, config)| (entry.name.value == name).then_some(config))
            .expect("there")
    }

    #[test]
    fn a_member_of_a_cluster_needs_its_cluster_s_authorities_made_once_for_every_member() {
        // Every member carries the one entry of its site's cluster.
        for member in ["node1", "node3"] {
            assert!(
                entries(needed(&a_member(member))).contains(&"k3s_lab".to_owned()),
                "{member}"
            );
        }
        // Made into the vault, its servers' authority beside the keys, and
        // read back as the authorities it is.
        let (_at, project, _, key) = a_project();
        let keys = crate::material::beside(&project);
        let files = renewed(
            &as_read(&project),
            &mut Guard::taken(&project).expect("taken"),
            &[Key::cluster("berlin")],
            &key,
        )
        .expect("made");
        assert_eq!(files, [keys.join("k3s-berlin-ca.crt")]);
        let servers = std::fs::read_to_string(&files[0]).expect("the authority");
        let opened = opened(&crate::vault::beside(&project), &key);
        let entry = opened.get("k3s_berlin").expect("held");
        let cluster =
            atomos_vault::authority::Cluster::read(entry.expose_secret()).expect("the authorities");
        assert_eq!(cluster.servers(), servers);
        // An entry that names no site is no cluster's.
        let nameless = Key {
            entry: "nothing".to_owned(),
            ..Key::cluster("berlin")
        };
        let refused = renewed(
            &as_read(&project),
            &mut Guard::taken(&project).expect("taken"),
            &[nameless],
            &key,
        )
        .expect_err("no site");
        assert!(
            atomos_error::said(refused.as_ref()).contains("a cluster's entry names its site"),
            "{}",
            atomos_error::said(refused.as_ref())
        );
    }

    #[test]
    fn a_class_s_device_needs_no_telemetry_certificate() {
        // Its devices would share one between them (M18.10).
        let project = "domain: office.example.com\ntelemetry:\n  to: \
                       https://telemetry.office.example.com:4318\nname: office\nmachines:\n  - \
                       name: gw\n    instances: one\n  - name: desk\n    instances: many\n";
        let every = atomos_config::recommended::every(project, &["", ""])
            .unwrap_or_else(|error| panic!("it assembles:\n{}", atomos_error::said(&error)));
        let desk = every
            .iter()
            .find(|config| config.name.value == "desk")
            .expect("the desk");
        // The root alone, which it trusts the receiver by.
        assert_eq!(entries(needed(desk)), ["ca_root"]);
    }

    #[test]
    fn the_ssh_host_authority_is_needed_only_where_the_project_names_a_machine_it_certifies() {
        let lan = "networks:\n  - name: lan\n    internet: none\n";
        let ssh = "networks:\n  - network: lan\nusers:\n  - name: ada\n    service: false\nssh:\n  \
                   reachable_from: [lan]\n  users:\n    - user: ada\n      keys:\n        - \
                   ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ada@laptop\n";
        // A single machine of a project without a domain: named itself.
        let one = atomos_config::recommended::on(lan, ssh)
            .unwrap_or_else(|error| panic!("it assembles:\n{}", atomos_error::said(&error)));
        assert_eq!(entries(needed(&one)), ["ssh_host_authority"]);
        // A class of a project without a domain: no name to trust an
        // authority for, and so no authority.
        let every = atomos_config::recommended::every(
            &format!("{lan}name: office\nmachines:\n  - name: desk\n    instances: many\n"),
            &[ssh],
        )
        .unwrap_or_else(|error| panic!("it assembles:\n{}", atomos_error::said(&error)));
        assert!(every[0].ssh.is_some() && every[0].ssh_hosts.patterns.is_empty());
        assert_eq!(entries(needed(&every[0])), Vec::<String>::new());
    }

    #[test]
    fn a_machine_s_telemetry_certificate_is_its_chain_and_the_key_it_certifies() {
        let (_at, project, _, key) = a_project();
        let keys = crate::material::beside(&project);
        let files = renewed(
            &as_read(&project),
            &mut Guard::taken(&project).expect("taken"),
            &[Key::root(), Key::telemetry("gw")],
            &key,
        )
        .expect("made");
        assert_eq!(
            files,
            [keys.join(CA_ROOT_FILE), keys.join("telemetry-gw.crt")]
        );
        // The public file is the chain: the leaf, and the clients'
        // intermediate after it.
        let chain = std::fs::read_to_string(keys.join("telemetry-gw.crt")).expect("the chain");
        assert_eq!(chain.matches("-----BEGIN CERTIFICATE-----\n").count(), 2);
        assert!(!chain.contains("PRIVATE KEY"), "{chain}");
        // The vault's entry is the chain, then the leaf's key.
        let opened = opened(&crate::vault::beside(&project), &key);
        let held = String::from_utf8(
            opened
                .get("telemetry_gw")
                .expect("held")
                .expose_secret()
                .to_vec(),
        )
        .expect("text");
        let private = held.strip_prefix(&chain).expect("the chain first");
        assert!(
            private.starts_with("-----BEGIN PRIVATE KEY-----\n")
                && private.ends_with("-----END PRIVATE KEY-----\n"),
            "the key in PEM after the chain"
        );
        // The key the leaf certifies, as the shipper reads the two: the
        // chain's issuer and names are the authority's tests' to hold.
        let pem = atomos_secret::bytes(held.as_bytes());
        atomos_cryptography::tls::Certified::read(chain.as_bytes(), &pem)
            .expect("the key its certificate certifies");
        // For a year: what the build reads of it before issuing it again.
        let left = atomos_vault::authority::ends_of(chain.as_bytes()).expect("its end") - now();
        assert!(
            (364 * 24 * 60 * 60..=365 * 24 * 60 * 60).contains(&left),
            "{left} seconds left"
        );
    }

    #[test]
    fn a_telemetry_certificate_is_not_issued_without_the_root_in_the_vault() {
        let (_at, project, _, key) = a_project();
        let refused = renewed(
            &as_read(&project),
            &mut Guard::taken(&project).expect("taken"),
            &[Key::telemetry("gw")],
            &key,
        )
        .expect_err("refused");
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.contains("the internal CA's root, which issues it, is not in the vault"),
            "{said}"
        );
    }

    #[test]
    fn a_held_telemetry_certificate_is_issued_again_within_thirty_days_of_its_end() {
        let (_at, project, _, key) = a_project();
        let vault = crate::vault::beside(&project);
        let keys = crate::material::beside(&project);
        let file = keys.join("telemetry-gw.crt");
        let wanted = vec![Key::root(), Key::telemetry("gw")];
        renewed(
            &as_read(&project),
            &mut Guard::taken(&project).expect("taken"),
            &wanted,
            &key,
        )
        .expect("made");
        // A year ahead, it is kept, and so is the root.
        assert_eq!(missing(&vault, &keys, wanted.clone()).expect("read"), []);
        // A certificate in the file that ends in `days`, from an hour ago.
        let root = atomos_vault::authority::Root::made(
            "office",
            "office.example.com",
            std::time::SystemTime::now(),
        )
        .expect("a root");
        let ending = |days: i64| {
            let issued = root
                .servers_lasting(std::time::SystemTime::now(), days * 24 * 60 * 60)
                .expect("issued");
            std::fs::write(&file, issued.certificate()).expect("written");
            entries(missing(&vault, &keys, wanted.clone()).expect("read"))
        };
        assert_eq!(
            ending(31),
            Vec::<String>::new(),
            "more than thirty days left"
        );
        assert_eq!(
            ending(30),
            ["telemetry_gw"],
            "thirty days less an hour left"
        );
        assert_eq!(ending(1), ["telemetry_gw"]);
        // A file that is not there says no end: issued again.
        std::fs::remove_file(&file).expect("removed");
        assert_eq!(
            entries(missing(&vault, &keys, wanted.clone()).expect("read")),
            ["telemetry_gw"]
        );
        // Issued again, from the root the vault holds, it is kept.
        renewed(
            &as_read(&project),
            &mut Guard::taken(&project).expect("taken"),
            &[Key::telemetry("gw")],
            &key,
        )
        .expect("issued again");
        assert_eq!(missing(&vault, &keys, wanted).expect("read"), []);
    }

    #[test]
    fn a_telemetry_certificate_s_file_that_holds_none_is_said_with_its_path() {
        let (_at, project, _, key) = a_project();
        let vault = crate::vault::beside(&project);
        let keys = crate::material::beside(&project);
        let wanted = vec![Key::root(), Key::telemetry("gw")];
        renewed(
            &as_read(&project),
            &mut Guard::taken(&project).expect("taken"),
            &wanted,
            &key,
        )
        .expect("made");
        let file = keys.join("telemetry-gw.crt");
        std::fs::write(&file, "not a certificate\n").expect("written");
        let refused = missing(&vault, &keys, wanted).expect_err("refused");
        let said = atomos_error::said(refused.as_ref());
        assert!(
            said.contains(&format!("reading when {} ends", file.display()))
                && said.contains("reading a certificate"),
            "{said}"
        );
    }

    #[test]
    fn each_end_of_a_pull_needs_both_ends_keys() {
        let entries = |name: &str| -> Vec<String> {
            super::needed(&of_a_site(name))
                .into_iter()
                .map(|key| key.entry)
                .collect()
        };
        assert_eq!(
            entries("files"),
            [
                "backup_host_files",
                "backup_key",
                "backup_restore_files",
                "backup_signer_files",
                "backup_host_keeper",
                "backup_pull_keeper"
            ]
        );
        assert_eq!(
            entries("keeper"),
            [
                "backup_host_keeper",
                "backup_pull_keeper",
                "backup_host_files",
                "backup_restore_files"
            ]
        );
    }

    #[test]
    fn nothing_is_made_for_a_pair_that_cannot_be_built_yet() {
        // Decision 0128: refused before the vault is asked for anything.
        let temporary = tempfile::Builder::new()
            .prefix("atomos-derived-pair-")
            .tempdir()
            .expect("a directory of the test's own");
        let project = temporary.path().join("atomos.project.yaml");
        std::fs::write(
            &project,
            "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
             Europe/Berlin\nnetworks:\n  - name: uplink\n    internet: exposed\n  - name: lan\n    \
             range: 192.168.10.0/24\n    vlan: 10\n    subdomain: lan\n    dhcp: \
             192.168.10.100-192.168.10.200\nmachines:\n  - name: gw\n    instances: pair\n  - \
             name: files\n    instances: one\nplane: files\n",
        )
        .expect("a project");
        // The plane on a single machine of its own: a pair runs none
        // (Q-511).
        std::fs::write(
            temporary.path().join("files.atomos.yaml"),
            "networks:\n  - network: lan\n",
        )
        .expect("a machine");
        let file = temporary.path().join("gw.atomos.yaml");
        std::fs::write(
            &file,
            "networks:\n  - network: lan\n    role: provider\n  - network: uplink\n    role: \
             consumer\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: \
             passphrase\n",
        )
        .expect("a machine");
        atomos_config::recommended::write(&file).expect("its choices written");
        let refused = super::for_the_project(
            &[crate::reading::machine_of(&project, "gw-a")],
            &crate::vault::Asking::new(true),
            &atomos_output::Output::new(false),
        )
        .expect_err("refused");
        let said = atomos_error::said(refused.as_ref());
        assert!(said.contains("roadmap M21.11"), "{said}");
        assert!(!crate::vault::beside(&project).exists());
    }

    #[test]
    fn a_pair_s_members_need_its_authority_made_once_beside_the_keys() {
        // Decision 0128: both members' vaults carry one authority of the
        // pair's own, which their failover certificates are issued from.
        let source = "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    \
                      timezone: Europe/Berlin\nnetworks:\n  - name: uplink\n    internet: \
                      exposed\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n    \
                      subdomain: lan\n    dhcp: 192.168.10.100-192.168.10.200\nmachines:\n  - \
                      name: gw\n    instances: pair\n  - name: files\n    instances: one\nplane: files\n";
        let pair = "networks:\n  - network: lan\n    role: provider\n  - network: uplink\n    \
                    role: consumer\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  \
                    unlock: passphrase\n";
        let members = atomos_config::recommended::every(
            source,
            &[pair, pair, "networks:\n  - network: lan\n"],
        )
        .expect("assembled");
        for member in &members[..2] {
            let keys = super::needed(member);
            assert!(keys.contains(&Key::pair_authority("gw")), "{keys:?}");
        }
        let (_at, project, _, key) = a_project();
        let keys = crate::material::beside(&project);
        let wanted = vec![Key::pair_authority("gw"), Key::pair_authority("gw")];
        let lacking = missing(&crate::vault::beside(&project), &keys, wanted).expect("read");
        assert_eq!(lacking, [Key::pair_authority("gw")]);
        let files = renewed(
            &as_read(&project),
            &mut Guard::taken(&project).expect("taken"),
            &lacking,
            &key,
        )
        .expect("made");
        assert_eq!(files, [keys.join("pair-gw.crt")]);
        let opened = opened(&crate::vault::beside(&project), &key);
        let authority = atomos_vault::authority::Root::read(
            opened.get("pair_gw").expect("held").expose_secret(),
        )
        .expect("a root");
        let certificate = std::fs::read_to_string(&files[0]).expect("its certificate");
        assert_eq!(
            certificate,
            authority.certificate().expect("its certificate")
        );
    }
}
