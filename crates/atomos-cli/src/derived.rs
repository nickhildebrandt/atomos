// SPDX-License-Identifier: Apache-2.0

//! What a project derives rather than a person types (round 16, M3.5): the
//! project's CA root (Q-485), kept in the vault's compartment
//! `signing/ca_root` and never in a machine's vault, and the issuing
//! intermediate it issues each machine that serves TLS (roadmap M4.59) --
//! issued again in its last [`ISSUED_AGAIN_WITHIN`] days -- the `WireGuard` keys --
//! each access's server key (Q-132 3a) and each end's of a link (Q-274) --
//! the key each machine's receiver of pushed versions answers with
//! (decision 0098), the certificate each machine proves who it is with to
//! the project's telemetry receiver (roadmap M7.5) -- issued by the root,
//! and issued again in its last [`RENEWED_WITHIN`] days --
//! the backup's SSH keys (Q-454): each backup endpoint's host key, the
//! key a hub pulls with, and the key a machine fetches its backups back
//! with -- the project's backup key pair, which a machine a hub backs up
//! deposits its pools' keys to (Q-397, roadmap M10.16) -- the project's
//! SSH host authority (decision 0268), which certifies each machine's own
//! host key -- and each cable's MACsec key (roadmap M5.123, Q-560), its CAK
//! and its CKN.
//!
//! Each is an entry of the project's vault -- the root a compartment of it
//! -- and a public file beside the project's keys: a certificate, which a
//! device is given to trust, or a key's public half, which its peers -- or
//! the other end of a backup -- are configured with; for a cable's key,
//! which both ends hold alike, its name, the CKN, which MKA sends in the
//! clear. A build makes
//! what the machine it builds needs and the vault lacks, once, and says so in
//! its summary; `atomos key rotate` makes one anew in place of the one the
//! vault holds. Nobody puts one in by hand -- `vault set` refuses their names
//! -- since a root or a key typed in is one nothing checked.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Error};
use atomos_config::project::{CAK_OCTETS, CKN_OCTETS, CableEnd, LinkEnd};
use atomos_config::schema::Config;
use atomos_config::schema::backup;
use atomos_config::schema::telemetry;
use atomos_config::schema::vault::{self, CA_ROOT};
use atomos_cryptography::policy::keys::KeyKind;
use atomos_node::settings::RENEWED_WITHIN;
use atomos_output::{Route, Summary};
use atomos_pki::authority::{ISSUED_AGAIN_WITHIN, Root};
use atomos_secret::Buffer;
use atomos_vault::compartment::{Body, Compartment, Signing};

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
    found(project, None)
}

/// The [`Rotations`] of a project whose machines read as `machines`: what
/// [`rotations`] finds, for a command that reads them once for more than
/// this.
pub(crate) fn rotations_of(machines: &[crate::reading::Machine]) -> Rotations {
    Rotations::Read(keys_of(machines, None))
}

/// The keys the project whose file is `project` derives that its machine
/// `machine` carries in its own vault -- each by its entry, with what it is
/// and the command that makes it anew, none for a cluster's authorities:
/// what the machine's revocation (decision 0379) says is to be made anew,
/// as whoever holds the machine holds them. The keys of a link's other end
/// and every key the machine is given only the public part of are not
/// among them. Found as [`rotations`] finds the project's keys: where its
/// machines do not read, why.
pub(crate) fn carried_by(project: &Path, machine: &str) -> Rotations {
    found(project, Some(machine))
}

/// The [`Rotations`] of the keys the machines of the project whose file is
/// `project` derive: every machine's, or `machine`'s alone and of those
/// what its own vault carries.
fn found(project: &Path, machine: Option<&str>) -> Rotations {
    let read =
        crate::reading::resolution(project).and_then(|read| Ok(keys_of(read.machines()?, machine)));
    match read {
        Ok(read) => Rotations::Read(read),
        Err(error) => Rotations::Unread(atomos_error::said(error.as_ref())),
    }
}

/// The keys `machines` derive, by entry, with what each is and how it is
/// made anew: every machine's, or `machine`'s alone and of those what its
/// own vault carries.
fn keys_of(
    machines: &[crate::reading::Machine],
    machine: Option<&str>,
) -> BTreeMap<String, (String, Rotation)> {
    machines
        .iter()
        .filter(|each| machine.is_none_or(|name| each.name == name))
        .flat_map(|each| {
            let carried: std::collections::BTreeSet<String> = each
                .config
                .references()
                .iter()
                .map(|reference| reference.entry.to_string())
                .collect();
            needed(&each.config)
                .into_iter()
                .filter(move |key| machine.is_none() || carried.contains(&key.entry))
        })
        .map(|key| {
            let rotation = key.rotation();
            (key.entry, (key.what, rotation))
        })
        .collect()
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
    /// is to, the link an end is of, the cable a key is of, the pair an
    /// authority is of, the root for a certificate it issues, or the entry
    /// itself for the root.
    pub(crate) by: String,
    /// What it is, as a person reads it.
    pub(crate) what: String,
    /// Its kind in the register of keys, and so how it is made.
    kind: KeyKind,
}

impl Key {
    /// The project's CA root, by the name it is rotated by: kept as the
    /// compartment `signing/ca_root`, never as an entry.
    fn root() -> Self {
        Self {
            entry: CA_ROOT.to_owned(),
            file: CA_ROOT_FILE.to_owned(),
            by: CA_ROOT.to_owned(),
            what: "the project's CA root".to_owned(),
            kind: KeyKind::InternalRoot,
        }
    }

    /// The issuing intermediate of `machine` (Q-485, roadmap M4.59).
    fn issuing(machine: impl std::fmt::Display) -> Self {
        Self {
            entry: vault::issuing_entry(&machine),
            file: vault::issuing_file(&machine),
            // Issued by the root: the root made anew makes it anew in the
            // same run, after the root, so that no machine serves under an
            // intermediate a device trusting the new root refuses.
            by: CA_ROOT.to_owned(),
            what: format!("the intermediate {machine} issues its servers' certificates from"),
            kind: KeyKind::IssuingIntermediate,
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

    /// The MACsec key of the cable `cable`, which both of its ends hold.
    fn cable(cable: &str) -> Self {
        Self {
            entry: CableEnd::entry_of(cable),
            file: CableEnd::public_file(cable),
            by: cable.to_owned(),
            what: format!("the MACsec key of the cable {cable}"),
            kind: KeyKind::Macsec,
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
            KeyKind::InternalRoot | KeyKind::IssuingIntermediate | KeyKind::TelemetryClient => {
                Some(Rotated::CaRoot)
            }
            KeyKind::WireGuardAccess | KeyKind::WireGuardLink => Some(Rotated::Wireguard),
            KeyKind::BackupHost
            | KeyKind::BackupPull
            | KeyKind::BackupRestore
            | KeyKind::BackupSigner => Some(Rotated::Backup),
            KeyKind::Receiver => Some(Rotated::Receiver),
            KeyKind::PairAuthority => Some(Rotated::PairAuthority),
            KeyKind::SshHostAuthority => Some(Rotated::SshHostAuthority),
            KeyKind::Macsec => Some(Rotated::Macsec),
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

    /// Whether it is the project's CA root.
    fn is_root(&self) -> bool {
        self.kind == KeyKind::InternalRoot
    }

    /// Whether it is issued by the root and issued again in its last days:
    /// read for when it ends.
    fn lapses(&self) -> Option<i64> {
        match self.kind {
            KeyKind::TelemetryClient => Some(RENEWED_WITHIN),
            KeyKind::IssuingIntermediate => Some(ISSUED_AGAIN_WITHIN),
            _ => None,
        }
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
                let root = Root::made(&instance, &domain, std::time::SystemTime::now())?;
                Ok((root.entry()?, root.certificate()?))
            }
            KeyKind::IssuingIntermediate => {
                let issuing = root_of(vault)?.issuing(std::time::SystemTime::now())?;
                Ok((issuing.entry(), issuing.certificate().to_owned()))
            }
            KeyKind::PairAuthority => {
                let (instance, domain) = instance(project)?;
                let authority = atomos_pki::authority::PairAuthority::made(
                    &instance,
                    &self.by,
                    &domain,
                    std::time::SystemTime::now(),
                )?;
                Ok((authority.entry()?, authority.certificate()?))
            }
            KeyKind::ClusterAuthority => {
                let site = self
                    .entry
                    .strip_prefix(atomos_pki::authority::CLUSTER_ENTRY)
                    .context("a cluster's entry names its site")?;
                let cluster =
                    atomos_pki::authority::Cluster::made(site, std::time::SystemTime::now())?;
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
                let pair = atomos_build_signer::ssh::made(self.kind, &self.entry)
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
            KeyKind::Macsec => cable_key(),
            KeyKind::TelemetryClient => {
                let root = root_of(vault)?;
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

/// A cable's MACsec key, new: its name (the CKN), [`CKN_OCTETS`] of the
/// randomness for what is seen, and the key (the CAK), [`CAK_OCTETS`] made
/// as the register's [`KeyKind::Macsec`] is, one after the other in the
/// entry, as [`CableEnd::entry`] says -- and the name in hexadecimal, its
/// public file's line. Neither is derived from a secret another cable's key
/// or another machine shares: a machine taken away knows the keys of its
/// own cables alone.
fn cable_key() -> Result<(Buffer, String), Error> {
    const _: () = assert!(CAK_OCTETS == atomos_secret::KEY);
    let key = atomos_cryptography::random::key(KeyKind::Macsec).context("making the key")?;
    let mut entry = Buffer::with_capacity(CKN_OCTETS + CAK_OCTETS);
    entry.resize(CKN_OCTETS);
    atomos_cryptography::random::public(entry.expose_secret_mut())
        .context("making the key's name")?;
    let shown = atomos_hexadecimal::encode(entry.expose_secret());
    entry.extend_from_slice(key.expose_secret());
    Ok((entry, format!("{shown}\n")))
}

/// Every key the machine `config` describes needs: its issuing intermediate
/// where its clock is certified by the project's CA (Q-263), and the root
/// where it is issued one, ships its journal under a certificate the root
/// issues, or trusts the root (Q-264); the server key of each access it
/// serves;
/// both ends' keys of each link it is an end of, the other end's public
/// half being what its own tunnel is configured with; and the key of each
/// cable it is an end of.
pub(crate) fn needed(config: &Config) -> Vec<Key> {
    let mut out = Vec::new();
    let references = config.references();
    let ships = references
        .iter()
        .any(|reference| reference.entry == telemetry::entry(&config.name.value));
    let issuing = vault::issuing_entry(&config.name.value);
    let issues = references
        .iter()
        .any(|reference| reference.entry == issuing);
    if config.trust.is_some() || ships || issues {
        out.push(Key::root());
    }
    // The intermediate it issues its servers' certificates from, issued by
    // the root above (roadmap M4.59): where its vault carries it.
    if issues {
        out.push(Key::issuing(&config.name.value));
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
    out.extend(config.cables.iter().map(|cable| Key::cable(&cable.name)));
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
/// whose vault carries its telemetry certificate or its issuing
/// intermediate needs the root that issues them, however its vault opens.
fn for_the_build(config: &Config) -> Vec<Key> {
    let opens = config.vault_opened_at_boot().is_some();
    let telemetry = telemetry::entry(&config.name.value);
    let issuing = vault::issuing_entry(&config.name.value);
    let refers = config
        .references()
        .iter()
        .any(|reference| reference.entry == telemetry || reference.entry == issuing);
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
    let (held, compartments) = crate::vault::names_and_compartments(vault)?;
    let root = Compartment::signing(Signing::CaRoot);
    let mut out: Vec<Key> = Vec::new();
    for key in needed {
        let file = keys.join(&key.file);
        if out.contains(&key) {
            continue;
        }
        let kept = if key.is_root() {
            compartments.contains(&root)
        } else {
            held.contains(&key.entry)
        };
        if kept {
            let root = keys.join(CA_ROOT_FILE);
            // A certificate in its last days is issued again (M7.5, M4.59)
            // -- where the root outlives it: one the root's end cuts short
            // would be cut short again, and the root's own end is the
            // remedy (`atomos key rotate ca-root`). And an intermediate
            // another root issued -- kept while its machine served nothing
            // as `atomos key rotate ca-root` made the root anew -- which
            // no device that trusts this root takes.
            let lapsing = match key.lapses() {
                Some(days) => lapsing(&file, days)? && !ends_with_the_root(&file, &root)?,
                None => false,
            };
            if lapsing
                || (key.kind == KeyKind::IssuingIntermediate && !issued_by_the_root(&file, &root)?)
            {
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

/// Whether the certificate in `file` ends within `days` days, or is not
/// there to say when it ends.
fn lapsing(file: &Path, days: i64) -> Result<bool, Error> {
    let Ok(pem) = std::fs::read(file) else {
        return Ok(true);
    };
    let ends = atomos_pki::authority::ends_of(&pem)
        .with_context(|| format!("reading when {} ends", file.display()))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        });
    Ok(ends - now < days * 24 * 60 * 60)
}

/// Whether the certificate in `file` ends when the root whose certificate
/// is `root` does, or after: issued by it again, it would end no later.
/// Not where either is not there to say.
fn ends_with_the_root(file: &Path, root: &Path) -> Result<bool, Error> {
    let (Ok(issued), Ok(rooted)) = (std::fs::read(file), std::fs::read(root)) else {
        return Ok(false);
    };
    let ends = |pem: &[u8], path: &Path| {
        atomos_pki::authority::ends_of(pem)
            .with_context(|| format!("reading when {} ends", path.display()))
    };
    Ok(ends(&issued, file)? >= ends(&rooted, root)?)
}

/// Whether the certificate in `file` was issued by the root whose
/// certificate is `root`. Not where the certificate is not there -- which
/// [`lapsing`] issues again -- and so where the root is not there to say.
fn issued_by_the_root(file: &Path, root: &Path) -> Result<bool, Error> {
    let Ok(issued) = std::fs::read(file) else {
        return Ok(true);
    };
    let Ok(rooted) = std::fs::read(root) else {
        return Ok(true);
    };
    atomos_pki::authority::issued_by(&issued, &rooted).with_context(|| {
        format!(
            "reading whether {} issued {}",
            root.display(),
            file.display()
        )
    })
}

/// The project's CA root, from the compartment `signing/ca_root` of the
/// open project's `vault`: what issues each machine's intermediate and the
/// certificates machines ship their journals with.
///
/// # Errors
///
/// A vault that keeps no root, or one that does not read.
pub(crate) fn root_of(vault: &atomos_vault::project::Vault) -> Result<Root, Error> {
    let compartment = Compartment::signing(Signing::CaRoot);
    let body = vault.compartment(&compartment)?;
    anyhow::ensure!(
        !body.is_empty(),
        "the project's vault keeps no {compartment}, the CA root that issues it: a build of a \
         machine that needs it makes it"
    );
    Ok(Root::read(body.get(Signing::ENTRY)?.expose_secret())?)
}

/// The instance's name and domain, as `project` says them: what the
/// project's CA root is made for.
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
    renewed_with(project, guard, (keys, Vec::new()), administrator)
}

/// [`renewed`], with `beside` -- what the change of the keys changes beside
/// them, the public half a rotation of the SSH host authority keeps of the
/// one it replaces -- put in place in the same write as the vault and the
/// public halves: all of them, or none, and none before the vault is held
/// to the project as the command read it.
///
/// # Errors
///
/// As [`renewed`].
pub(crate) fn renewed_with(
    project: &crate::reading::Resolution,
    guard: &mut crate::vault::Guard,
    (keys, beside): (&[Key], Vec<atomos_yaml_edit::Replacement>),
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
        if key.is_root() {
            // A compartment of its own, which no machine's vault is made
            // of (Q-485).
            let mut body = Body::default();
            body.put(Signing::ENTRY, secret.expose_secret())?;
            vault
                .keep(&Compartment::signing(Signing::CaRoot), &body)
                .context("keeping it")?;
        } else {
            vault
                .put_generated(&key.entry, &secret)
                .context("putting it in")?;
        }
        let file = directory.join(&key.file);
        public.push(atomos_yaml_edit::Replacement::of(
            &file,
            Some(shown),
            0o644,
        )?);
    }
    let mut files = guard.prepared(&vault)?.replacements();
    files.extend(public);
    files.extend(beside);
    crate::material::make(&directory)?;
    let keeping = format!("keeping {entries} in {}", guard.path().display());
    crate::writing::replaced(&files).context(keeping)?;
    guard.wrote(&files);
    Ok(keys.iter().map(|key| directory.join(&key.file)).collect())
}

/// `keys` in the order they are made: each root before what it issues,
/// which a root made anew in the same run issues anew under itself.
pub(crate) fn in_issuing_order(keys: &mut [Key]) {
    keys.sort_by_key(|key| !key.is_root());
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
    // Nothing made into a vault older than the last one written here.
    crate::vault::written::held_to_written(project.file())
        .context("nothing is made for the project's machines")?;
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
            .map(|machine| std::borrow::Cow::Borrowed(&*machine.config))
            .collect()
    } else {
        names
            .iter()
            .map(|name| {
                let asked = project.alone(name, output)?;
                Ok::<_, Error>(std::borrow::Cow::Owned(asked.machine.config.into_config()))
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
    use std::collections::BTreeSet;
    use std::path::Path;

    use atomos_cryptography::policy::INTERNAL_CERTIFICATES;
    use atomos_cryptography::policy::keys::{Home, KeyKind};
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
        // project's vault is of a kind the register keeps there -- an entry
        // of it, or a compartment -- and its vault is where the register
        // says the kind is today.
        // Class: C.
        // Technique: property over every constructor of a derived key
        // (oracle: the register's places of each kind).
        for key in [
            Key::root(),
            Key::issuing("gw"),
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
                    .iter()
                    .any(|place| Home::Vault.holds(*place)),
                "{key:?}"
            );
        }
    }

    #[test]
    fn a_kept_certificate_or_root_not_there_is_taken_as_the_root_s_and_a_damaged_one_refused() {
        // Verifies: Q-485 and roadmap M4.59 -- what a build reads of a
        // machine's issuing intermediate kept beside the project's keys.
        // Technique: error guessing -- the certificate missing, the root
        // missing, and a file that holds no certificate (oracle: a missing
        // certificate is issued again as missing, so nothing is said of
        // its root; a damaged one is refused, naming the file and what was
        // read).
        let at = tempfile::tempdir().expect("a directory of the test's own");
        let now = std::time::SystemTime::now();
        let root =
            atomos_pki::authority::Root::made("office", "office.example.com", now).expect("a root");
        let rooted = at.path().join(CA_ROOT_FILE);
        std::fs::write(&rooted, root.certificate().expect("its certificate")).expect("written");
        let issued = at.path().join("ca-issuing-gw.crt");
        std::fs::write(&issued, root.issuing(now).expect("issued").certificate()).expect("written");
        let missing = at.path().join("ca-issuing-none.crt");
        // Its own root's, ending before it; not there, nothing to say.
        assert!(super::issued_by_the_root(&issued, &rooted).expect("read"));
        assert!(!super::ends_with_the_root(&issued, &rooted).expect("read"));
        assert!(super::issued_by_the_root(&missing, &rooted).expect("read"));
        assert!(super::issued_by_the_root(&issued, &missing).expect("read"));
        assert!(!super::ends_with_the_root(&missing, &rooted).expect("read"));
        // A file that holds no certificate.
        let damaged = at.path().join("ca-issuing-damaged.crt");
        std::fs::write(&damaged, "no certificate\n").expect("written");
        let said =
            |refused: Result<bool, super::Error>| format!("{:#}", refused.expect_err("refused"));
        assert!(
            said(super::issued_by_the_root(&damaged, &rooted)).starts_with(&format!(
                "reading whether {} issued {}: ",
                rooted.display(),
                damaged.display()
            ))
        );
        assert!(
            said(super::ends_with_the_root(&damaged, &rooted))
                .starts_with(&format!("reading when {} ends: ", damaged.display()))
        );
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
        // The root in its compartment of its own, and the key an entry: no
        // entry is the root, so no machine's vault, which is made of entries
        // alone, can carry it (Q-485).
        assert_eq!(opened.names().collect::<Vec<_>>(), ["wireguard_vpn"]);
        assert_eq!(
            opened
                .compartments()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["signing/ca_root"]
        );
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
            (Key::issuing("gw"), Some(Rotated::CaRoot)),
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
            (Key::cable("gw-files"), Some(Rotated::Macsec)),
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
        assert_eq!(
            Key::cable("gw-files").rotation(),
            by("atomos key rotate macsec --of gw-files")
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
            // The router's issuing intermediate -- it serves time (decision
            // 0392) -- rotated with the root it is issued under, and the
            // root; no receiver's key: nobody administers the project to
            // push it a version.
            [
                (
                    "ca_issuing_gw",
                    &super::Rotation::By("atomos key rotate ca-root".to_owned())
                ),
                (
                    CA_ROOT,
                    &super::Rotation::By("atomos key rotate ca-root".to_owned())
                )
            ]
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
        let root = super::root_of(&opened).expect("a root");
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
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test closes its own project directory to provoke a refusal"
        )]
        std::fs::set_permissions(at.path(), std::fs::Permissions::from_mode(0o500))
            .expect("read-only");
        let refused = renewed(&as_read(&project), &mut guard, &[Key::root()], &key);
        #[expect(
            clippy::disallowed_methods,
            reason = "made here: the test opens its own project directory again for cleanup"
        )]
        std::fs::set_permissions(at.path(), std::fs::Permissions::from_mode(0o700))
            .expect("writable again");
        let said = format!("{:#}", refused.expect_err("refused"));
        assert!(said.contains("keeping ca_root in"), "{said}");
    }

    #[test]
    fn a_machine_s_issuing_intermediate_is_issued_by_the_root_and_its_chain_verifies_to_it() {
        // Q-485, roadmap M4.59: the root signs each machine's intermediate
        // at a build, and stays in its compartment; the intermediate is an
        // entry the machine's vault carries, and its certificate is a file
        // beside the project's keys.
        let (_at, project, _, key) = a_project();
        let keys = crate::material::beside(&project);
        let files = renewed(
            &as_read(&project),
            &mut Guard::taken(&project).expect("taken"),
            &[Key::root(), Key::issuing("gw")],
            &key,
        )
        .expect("made");
        assert_eq!(
            files,
            [keys.join(CA_ROOT_FILE), keys.join("ca-issuing-gw.crt")]
        );
        let opened = opened(&crate::vault::beside(&project), &key);
        assert_eq!(opened.names().collect::<Vec<_>>(), ["ca_issuing_gw"]);
        let issuing = atomos_pki::authority::Issued::read(
            opened.get("ca_issuing_gw").expect("held").expose_secret(),
        )
        .expect("an issuing intermediate");
        assert_eq!(
            std::fs::read_to_string(keys.join("ca-issuing-gw.crt")).expect("its certificate"),
            issuing.certificate()
        );
        // Its certificate is the machine's own, and the root's the anchor
        // it chains to; a server's certificate it issues chains to it too.
        let root = super::root_of(&opened).expect("the root");
        let anchor = atomos_cryptography::certificate::Certificate::read_pem(
            root.certificate().expect("pem").as_bytes(),
        )
        .expect("the root");
        let intermediate = atomos_cryptography::certificate::Certificate::read_pem(
            issuing.certificate().as_bytes(),
        )
        .expect("the intermediate");
        assert_eq!(
            intermediate.subject_common_name().as_deref(),
            Some("atomos office servers")
        );
        let now = std::time::SystemTime::now();
        let server = issuing
            .server(&["gw.office.example.com"], now, 86_400)
            .expect("issued");
        let chain = atomos_cryptography::certificate::Certificate::read_pem_chain(
            server.certificate().as_bytes(),
        )
        .expect("a chain");
        atomos_cryptography::certificate::verify(
            &chain[0],
            &chain[1..],
            &[anchor],
            &atomos_cryptography::certificate::Verification::default(),
        )
        .expect("the server's chain verifies to the root");
        // The policy's ninety days, sized to the monthly updates (Q-485),
        // never shorter than a device's certificate of 30 days
        // (D-20261225-1325).
        let lasts = issuing.ends() - issuing.begins();
        assert_eq!(lasts, INTERNAL_CERTIFICATES.issuing_days * 24 * 60 * 60);
        assert!(lasts >= 30 * 24 * 60 * 60);
    }

    #[test]
    fn an_issuing_intermediate_is_issued_again_in_its_last_two_months_unless_the_root_ends_with_it()
    {
        let (_at, project, _, key) = a_project();
        let vault = crate::vault::beside(&project);
        let keys = crate::material::beside(&project);
        let wanted = vec![Key::root(), Key::issuing("gw")];
        renewed(
            &as_read(&project),
            &mut Guard::taken(&project).expect("taken"),
            &wanted,
            &key,
        )
        .expect("made");
        // Ninety days ahead: kept, and so is the root.
        assert_eq!(missing(&vault, &keys, wanted.clone()).expect("read"), []);
        let file = keys.join("ca-issuing-gw.crt");
        let now = std::time::SystemTime::now();
        let days_ago = |days: i64| {
            now - std::time::Duration::from_secs(
                u64::try_from(days * 24 * 60 * 60).expect("positive"),
            )
        };
        let made = |root_days: i64| {
            atomos_pki::authority::Root::made(
                "office",
                "office.example.com",
                days_ago(INTERNAL_CERTIFICATES.root_days - root_days),
            )
            .expect("a root")
        };
        // An intermediate in the file, issued so that it ends in about
        // `days` -- an hour less -- by a root that ends in `root_days`,
        // whose certificate is beside it, or by another root.
        let ending = |days: i64, root_days: i64, by_another: bool| {
            let root = made(root_days);
            std::fs::write(
                keys.join(CA_ROOT_FILE),
                root.certificate().expect("its certificate"),
            )
            .expect("written");
            let signer = if by_another { made(root_days) } else { root };
            let issued = signer
                .issuing(days_ago(INTERNAL_CERTIFICATES.issuing_days - days))
                .expect("issued");
            std::fs::write(&file, issued.certificate()).expect("written");
            entries(missing(&vault, &keys, wanted.clone()).expect("read"))
        };
        assert_eq!(
            ending(61, 3000, false),
            Vec::<String>::new(),
            "two months left"
        );
        assert_eq!(
            ending(60, 3000, false),
            ["ca_issuing_gw"],
            "less than two months"
        );
        assert_eq!(ending(1, 3000, false), ["ca_issuing_gw"]);
        // Cut short by the root's end: issued again it would end no later --
        // the root's rotation is the remedy, said by `ca-root-ending`.
        assert_eq!(
            ending(60, 30, false),
            Vec::<String>::new(),
            "ends with the root"
        );
        // Issued by a root made anew since, however long it lasts: no device
        // that trusts this root takes it.
        assert_eq!(ending(80, 3000, true), ["ca_issuing_gw"], "another root's");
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
    fn a_clock_served_over_nts_needs_its_issuing_intermediate_and_the_root_that_issues_it() {
        // Q-263, Q-485: the clock's NTS keys are issued from the machine's
        // own intermediate, which the root issues at the build.
        let serving = atomos_config::recommended::on(
            "domain: office.example.com\nnetworks:\n  - name: office\n    range: \
             192.168.10.0/24\n    vlan: 10\n  - name: wan\n    internet: exposed\n",
            "vault:\n  unlock: passphrase\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
             networks:\n  - network: office\n    role: provider\n  - network: wan\n",
        )
        .unwrap_or_else(|error| panic!("it assembles:\n{}", atomos_error::said(&error)));
        assert_eq!(entries(needed(&serving)), ["ca_root", "ca_issuing_gw"]);
        assert_eq!(
            entries(for_the_build(&serving)),
            ["ca_root", "ca_issuing_gw"]
        );
    }

    /// The users a vault-held issuing intermediate may have (decision 0392
    /// point 2, as amended 2027-01-01; a debt against Q-343 and Q-489 until
    /// the intermediate is born in the machine's TPM, M4.207), each as the
    /// module whose step names it and that step's input: the time server's
    /// NTS key exchange, and the resolver's front over TLS.
    const INTERMEDIATE_USERS: [(&str, &str); 2] =
        [("time", "issuing"), ("networks", "served_issuing")];

    /// The users of `config`'s vault-held issuing intermediate, read from
    /// what the build plans of it: every step of every module whose input
    /// names an issuing intermediate's entry, as its module and that input.
    /// A module's run is given its step's inputs alone, so a module that
    /// issues from the intermediate names it there, and the keyring's
    /// `issue` line it writes is written of that input. The time service's
    /// step names it wherever the machine serves time, and writes its line
    /// only where it serves NTS under certified names (its input `nts` not
    /// empty): a user there alone. Each named is the machine's own, and its
    /// configuration names the entry from its providing network alone.
    fn intermediate_users(
        registry: &atomos_modulekit::registry::Registry,
        example: &Path,
        name: &str,
        config: &atomos_config::schema::Config,
    ) -> BTreeSet<(String, String)> {
        let own = atomos_config::schema::vault::issuing_entry(&config.name.value);
        for reference in config.references() {
            if reference
                .entry
                .starts_with(atomos_pki::authority::ISSUING_ENTRY)
            {
                assert_eq!(
                    (reference.field, &*reference.entry),
                    (
                        atomos_config::schema::secret_floor::SecretField::NetworksRole,
                        own.as_str()
                    ),
                    "{}: {name}",
                    example.display()
                );
            }
        }
        let generated = atomos_modulekit::material::Generated::unknown();
        let mut users = BTreeSet::new();
        for module in registry.ordered() {
            let Some(legacy) = module.legacy() else {
                continue;
            };
            let planned = legacy.steps(config, &generated);
            let steps = planned.unwrap_or_else(|error| {
                panic!(
                    "{}: {name}: {}: {}",
                    example.display(),
                    module.id(),
                    atomos_error::said(&error)
                )
            });
            for step in steps {
                if step.module == atomos_modules::time::ID
                    && step.inputs.get("nts").is_none_or(String::is_empty)
                {
                    continue;
                }
                for (input, said) in &step.inputs {
                    let named: Vec<&str> = said
                        .split([' ', ',', '\t', '\n'])
                        .filter(|word| word.starts_with(atomos_pki::authority::ISSUING_ENTRY))
                        .collect();
                    if named.is_empty() {
                        continue;
                    }
                    assert_eq!(
                        named,
                        [own.as_str()],
                        "{}: {name}: {}'s {input}",
                        example.display(),
                        step.module
                    );
                    users.insert((step.module.to_string(), input.clone()));
                }
            }
        }
        users
    }

    /// The entries of the CA (`ca_`) the vault of the machine `name` holds,
    /// brought up to date from the project's vault `theirs` as a build
    /// brings it: what the build derives, alone -- the entries a person sets
    /// are no part of the CA. Each read as a certificate issued, and none
    /// `the_root`. None where the machine has no vault.
    fn held_of_the_ca(
        read: &crate::reading::Resolution,
        asking: &Asking,
        theirs: &project::Vault,
        (name, config): (&str, &atomos_config::schema::Config),
        the_root: &dyn Fn(&[u8]) -> bool,
    ) -> Vec<String> {
        if config.vault.is_none() {
            return Vec::new();
        }
        let wanted = config
            .references()
            .into_iter()
            .filter(|reference| theirs.holds(&reference.entry))
            .map(|reference| {
                let reason = crate::vault::Reason {
                    place: config.place_of(reference.field, reference.at),
                    floor: None,
                };
                (reference.entry.to_string(), vec![reason])
            })
            .collect();
        let own = crate::vault::of_the_machine(read, asking, name, &wanted).expect("its vault");
        let opened = atomos_vault::Vault::open(&own.written, &own.passphrase).expect("opens");
        let mut of_the_ca = Vec::new();
        for held in atomos_vault::Vault::names(&own.written).expect("names") {
            let entry = opened.get(&held).expect("held");
            assert!(
                !the_root(entry.expose_secret()),
                "{name}'s {held} is the root"
            );
            if held.starts_with("ca_") {
                if let Err(error) = atomos_pki::authority::Issued::read(entry.expose_secret()) {
                    panic!("{name}'s {held}: {}", atomos_error::said(&error));
                }
                of_the_ca.push(held);
            }
        }
        of_the_ca
    }

    /// The example project `example` copied into a directory of the
    /// test's own, with a vault of its own that the key answered opens.
    fn example_with_a_vault(example: &Path) -> (tempfile::TempDir, std::path::PathBuf, PrivateKey) {
        let at = tempfile::Builder::new()
            .prefix("atomos-derived-example-")
            .tempdir()
            .expect("a directory of the test's own");
        atomos_testkit::tree::copied(example, at.path());
        let project = at.path().join(atomos_config::project::FILE);
        let key = PrivateKey::generate().expect("a key");
        let mut vault = project::Vault::create(&[key.public().expect("public")]).expect("a vault");
        vault
            .anchored(&crate::vault::anchor_now(&project).expect("an anchor"))
            .expect("anchored");
        crate::vault::Guard::taken(&project)
            .expect("taken")
            .write(&vault)
            .expect("written");
        (at, project, key)
    }

    /// Verifies: REQ-VAULT-364. Technique: exhaustive over the example
    /// projects (C-DOCS-2's examples, every machine of each), through what a
    /// build does -- the keys derived into the project's vault, then the
    /// machine's own vault brought up to date from it, and the steps the
    /// modules plan of the machine. Oracle: Q-485 -- the root's key is in
    /// the administrators' vault alone; what a machine's vault holds of the
    /// CA reads as an intermediate and never as a root (a certificate its
    /// own key signed, RFC 5280 section 6.1) -- and decision 0392 point 2,
    /// as amended 2027-01-01: the intermediate's users are the time
    /// server's NTS key exchange and the resolver's front over TLS, and no
    /// third; a machine carries it exactly where it has a user, and every
    /// machine that serves DNS over TLS carries it.
    #[test]
    fn every_example_machine_s_vault_holds_intermediates_for_nts_and_dns_over_tls_alone_and_never_the_root()
     {
        let examples = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples");
        let registry = atomos_modules::registry().expect("the modules");
        let allowed: BTreeSet<(String, String)> = INTERMEDIATE_USERS
            .iter()
            .map(|(module, input)| ((*module).to_owned(), (*input).to_owned()))
            .collect();
        let mut issuing = Vec::new();
        let mut users = Vec::new();
        let mut names = std::fs::read_dir(&examples)
            .expect("the examples")
            .map(|entry| entry.expect("an entry").path())
            .collect::<Vec<_>>();
        names.sort();
        for example in names {
            let (_at, project, key) = example_with_a_vault(&example);
            let asking = Asking::holding(key.clone());
            let read = crate::reading::resolution(&project).unwrap_or_else(|error| {
                panic!(
                    "{}: {}",
                    example.display(),
                    atomos_error::said(error.as_ref())
                )
            });
            let machines: Vec<(String, atomos_config::expectations::Claimed)> = read
                .machines()
                .unwrap_or_else(|error| {
                    panic!(
                        "{}: {}",
                        example.display(),
                        atomos_error::said(error.as_ref())
                    )
                })
                .iter()
                .map(|machine| (machine.name.clone(), machine.config.clone()))
                .collect();
            let keys = crate::material::beside(&project);
            for (_, config) in &machines {
                made_under_lock(&read, &keys, for_the_build(config), &asking).expect("derived");
            }
            let theirs = opened(&crate::vault::beside(&project), &key);
            // The project's root, where one is made: none of what an entry
            // keeps -- a router pair's authority, a root of its own, may be.
            let root = std::fs::read_to_string(keys.join(CA_ROOT_FILE)).ok();
            let the_root = |entry: &[u8]| {
                atomos_pki::authority::Root::read(entry)
                    .ok()
                    .and_then(|read| read.certificate().ok())
                    .is_some_and(|certificate| Some(certificate) == root)
            };
            for name in theirs.names() {
                let entry = theirs.get(name).expect("held");
                assert!(
                    !the_root(entry.expose_secret()),
                    "{}: {name} is the root",
                    example.display()
                );
            }
            for (name, config) in &machines {
                let at = format!("{}: {name}", example.display());
                let used = intermediate_users(&registry, &example, name, config);
                assert!(used.is_subset(&allowed), "{at}: a third user: {used:?}");
                let held = held_of_the_ca(&read, &asking, &theirs, (name, config), &the_root);
                let own = atomos_config::schema::vault::issuing_entry(&config.name.value);
                let carried = held.contains(&own);
                // The border: no machine carries one for nothing, or for
                // DNS over TLS alone.
                assert_eq!(carried, !used.is_empty(), "{at}: {held:?}, {used:?}");
                assert!(
                    carried || atomos_config::schema::dns::served_names(config).is_none(),
                    "{at} serves DNS over TLS and carries no intermediate"
                );
                issuing.extend(held.into_iter().map(|held| format!("{name}:{held}")));
                users.push(used);
            }
        }
        // Not vacuous: the examples' routers serve the time over NTS, and
        // one of them names over TLS from the same intermediate.
        assert!(!issuing.is_empty(), "no example machine issues");
        assert!(
            users.contains(&allowed),
            "no example machine has both users: {users:?}"
        );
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
            atomos_pki::authority::Cluster::read(entry.expose_secret()).expect("the authorities");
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
        let left = atomos_pki::authority::ends_of(chain.as_bytes()).expect("its end") - now();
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
            said.contains(
                "the project's vault keeps no signing/ca_root, the CA root that issues it"
            ),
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
        let root = atomos_pki::authority::Root::made(
            "office",
            "office.example.com",
            std::time::SystemTime::now(),
        )
        .expect("a root");
        let ending = |days: i64| {
            let now = std::time::SystemTime::now();
            let issued = root
                .issuing(now)
                .and_then(|issuing| {
                    issuing.server(&["gw.office.example.com"], now, days * 24 * 60 * 60)
                })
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
        let authority =
            atomos_pki::authority::Root::read(opened.get("pair_gw").expect("held").expose_secret())
                .expect("a root");
        let certificate = std::fs::read_to_string(&files[0]).expect("its certificate");
        assert_eq!(
            certificate,
            authority.certificate().expect("its certificate")
        );
    }

    /// Verifies: REQ-CRYPTO-137. Technique: partition (made, made anew).
    /// Oracle: specification (IEEE 802.1X-2020 9.3.1: a CAK of 256 bits
    /// and a CKN of 1 to 32 octets; the CKN sent in the clear is the
    /// public part) and invariant (one entry holds both, its name beside).
    #[test]
    fn a_cable_s_key_is_its_name_and_its_key_in_one_entry_with_its_name_beside() {
        use atomos_config::project::{CAK_OCTETS, CKN_OCTETS};

        let (_at, project, _, key) = a_project();
        let keys = crate::material::beside(&project);
        let vault = crate::vault::beside(&project);
        let wanted = vec![Key::cable("gw-files")];
        let made = |guard: &mut Guard| {
            let files = renewed(&as_read(&project), guard, &wanted, &key).expect("made");
            assert_eq!(files, [keys.join("macsec-gw-files.ckn")]);
            let shown = std::fs::read_to_string(&files[0]).expect("its name");
            let entry = opened(&vault, &key)
                .get("macsec_gw-files")
                .expect("held")
                .expose_secret()
                .to_vec();
            (shown, entry)
        };
        assert_eq!(
            missing(&vault, &keys, wanted.clone()).expect("read"),
            wanted
        );
        let (shown, entry) = made(&mut Guard::taken(&project).expect("taken"));
        assert_eq!(entry.len(), CKN_OCTETS + CAK_OCTETS);
        // The file says the entry's name, in hexadecimal, and nothing of
        // its key.
        assert_eq!(
            shown,
            format!("{}\n", atomos_hexadecimal::encode(&entry[..CKN_OCTETS]))
        );
        assert!(entry[CKN_OCTETS..].iter().any(|byte| *byte != 0));
        assert_eq!(missing(&vault, &keys, wanted.clone()).expect("read"), []);
        // Made anew: a name and a key of their own, the name's file with
        // them.
        let (again, anew) = made(&mut Guard::taken(&project).expect("taken"));
        assert_ne!(again, shown);
        assert_ne!(anew[..CKN_OCTETS], entry[..CKN_OCTETS]);
        assert_ne!(anew[CKN_OCTETS..], entry[CKN_OCTETS..]);
        // What the build made is said in its summary, by its entry and
        // where its name is.
        let mut summary = Summary::new("Build complete");
        told(
            &[Made {
                key: Key::cable("gw-files"),
                vault: vault.clone(),
                file: keys.join("macsec-gw-files.ckn"),
            }],
            &mut summary,
        );
        let said = format!("{summary:?}");
        assert!(
            said.contains("macsec_gw-files")
                && said.contains("the MACsec key of the cable gw-files, made now")
                && said.contains("macsec-gw-files.ckn"),
            "{said}"
        );
    }

    /// Verifies: REQ-CRYPTO-137. Technique: partition over a cable's two
    /// ends and a third machine; the project's machines unread. Oracle:
    /// specification (decision 0379: a revoked machine's keys are its
    /// vault's; the brief's item 4: the cables' keys among them).
    #[test]
    fn a_machine_s_carried_keys_are_its_cables_and_never_a_third_machine_s() {
        let (_at, project, _, _) = a_project();
        let at = project.parent().expect("its directory");
        std::fs::write(
            &project,
            "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
             Europe/Berlin\nnetworks:\n  - name: wan\n    internet: exposed\n  - name: lan\n    \
             range: 192.168.10.0/24\n    vlan: 10\nmachines:\n  - name: gw\n    instances: one\n  \
             - name: files\n    instances: one\n  - name: print\n    instances: one\ncables:\n  - \
             name: gw-files\n    between: [gw, files]\n    networks: [lan]\n",
        )
        .expect("a project");
        std::fs::write(
            at.join("gw.atomos.yaml"),
            "networks:\n  - network: wan\n  - network: lan\n    role: provider\ndns:\n  \
             upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n",
        )
        .expect("a router");
        // The file server carries the cable's key in its vault; the print
        // server, at no cable's end, holds no secret and has no vault.
        for (server, vault) in [("files", "vault:\n  unlock: passphrase\n"), ("print", "")] {
            std::fs::write(
                at.join(format!("{server}.atomos.yaml")),
                format!("networks:\n  - network: lan\n{vault}"),
            )
            .expect("a server");
        }
        let super::Rotations::Unread(why) = super::carried_by(&project, "files") else {
            panic!("machines that do not read");
        };
        assert!(why.contains("is not written"), "{why}");
        atomos_config::recommended::write(at).expect("its choices written");
        let carried = |machine: &str| match super::carried_by(&project, machine) {
            super::Rotations::Read(read) => read
                .into_iter()
                .map(|(entry, (_, rotation))| (entry, rotation))
                .collect::<Vec<_>>(),
            super::Rotations::Unread(why) => panic!("{why}"),
        };
        let cable = (
            "macsec_gw-files".to_owned(),
            super::Rotation::By("atomos key rotate macsec --of gw-files".to_owned()),
        );
        assert!(carried("gw").contains(&cable), "{:?}", carried("gw"));
        assert_eq!(carried("files"), std::slice::from_ref(&cable));
        assert_eq!(carried("print"), []);
        assert_eq!(carried("scanner"), []);
        // And the build of either end makes it where the vault lacks it;
        // the third machine's makes nothing of it.
        let read = crate::reading::resolution(&project).expect("the project reads");
        for machine in read.machines().expect("its machines read") {
            let made = for_the_build(&machine.config).contains(&Key::cable("gw-files"));
            assert_eq!(made, machine.name != "print", "{}", machine.name);
        }
    }
}
