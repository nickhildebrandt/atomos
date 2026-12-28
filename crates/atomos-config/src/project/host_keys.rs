// SPDX-License-Identifier: Apache-2.0

//! The SSH host keys the project's authority certifies, and those it revoked
//! ([decision 0268](../../../../docs/decisions/0268-ssh-host-certificates-from-the-project-s-vault.md)).
//!
//! A machine makes its own host key at its first boot and keeps it (Q-128);
//! the project records its public half once an administrator vouched for it
//! (`atomos ssh admit`), and every build of the machine has the project's
//! authority -- a key in the vault, never on a machine -- certify that key
//! for the machine's names. What the project revoked, every machine and
//! every administrator's client refuses, certificate or not.
//!
//! What the project file says is two lists:
//!
//! ```yaml
//! host_keys:
//!   - machine: gw01
//!     key: ssh-ed25519 AAAA...
//! revoked_host_keys:
//!   - ssh-ed25519 AAAA...
//! ```
//!
//! and what a machine is told of them, as it is assembled, is
//! [`SshHosts`]: its names, its recorded key, the keys revoked -- and,
//! bound by the build from beside the project, the authority's public half
//! and the machine's certificate.

use atomos_vault::administrator::PublicKey;
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::{Entry, Instances, Project, refused};
use crate::error::Error;
use crate::schema::at;
use crate::schema::registry::{Absence, Block, Described, Field, Kind};

/// A single machine's SSH host key, as the project records it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostKey {
    /// The machine whose key it is: a single machine of the project, or a
    /// member of a router pair by its own name.
    pub machine: Spanned<String>,
    /// Its public half, as OpenSSH writes it: `ssh-ed25519 <base64>`.
    pub key: Spanned<String>,
}

impl Described for HostKey {
    const BLOCK: &'static Block = {
        let (machine, key) = match None::<&Self> {
            Some(Self { machine, key }) => (Some(machine), Some(key)),
            None => (None, None),
        };
        &Block {
            name: "HostKey",
            help: "A single machine's SSH host key, as the project records it.",
            closed: true,
            fields: &[
                Field::of(
                    machine,
                    "machine",
                    Kind::Fact,
                    Absence::Refused("the single machine, or the pair's member, whose key it is"),
                    "The machine whose key it is: a single machine of the project, or a member of \
                        a router pair by its own name.",
                ),
                Field::of(
                    key,
                    "key",
                    Kind::Fact,
                    Absence::Refused(
                        "the machine's Ed25519 host key, as the machine made it; `atomos ssh \
                            admit` writes it, vouched for by its fingerprint on the machine's \
                            console (decision 0268)",
                    ),
                    "Its public half, as OpenSSH writes it: `ssh-ed25519 <base64>`.",
                ),
            ],
        }
    };
}

/// What a machine of the project is told of the project's SSH host
/// authority: never in a file, made as it is assembled, and its
/// authorities and certificate bound by the build from the project's keys.
/// Its canonical form ([`crate::schema::Config::canonical_form`]) holds
/// neither the lines the project writes a key at nor what the build binds,
/// which the lock list holds as the image's keys.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct SshHosts {
    /// The host patterns the authority is trusted for, `known_hosts`' first
    /// field: every name below the project's domain where it has one, and
    /// every single machine's name where it has none
    /// ([`Project::ssh_host_patterns`]).
    pub patterns: Vec<String>,
    /// The project's machines a host key may be recorded for -- its single
    /// machines and pair members -- whose certificates the build holds to
    /// their days ([`Project::ssh_host_machines`]).
    pub machines: Vec<String>,
    /// The names this machine is reached by, which its certificate is valid
    /// for: its own, and where the project has a domain its name below it
    /// and below each network's subdomain it is on. None for a class, whose
    /// devices share an image a certificate of one would be in.
    pub principals: Vec<String>,
    /// The host key the project recorded for this machine.
    #[serde(serialize_with = "crate::assembled_form::said_if")]
    pub recorded: Option<PublicKey>,
    /// The place in the project file `host_keys` names this machine at,
    /// where it does: what a claim of its certificate points at.
    #[serde(skip)]
    pub recorded_at: Option<crate::error::Location>,
    /// Every key the project revoked.
    #[serde(serialize_with = "crate::assembled_form::each_said")]
    pub revoked: Vec<PublicKey>,
    /// The place in the project file `revoked_host_keys` starts at, where
    /// it revokes any.
    #[serde(skip)]
    pub revoked_at: Option<crate::error::Location>,
    /// The authority's public half, bound by the build where the project's
    /// vault holds an authority.
    #[serde(skip)]
    pub authority: Option<PublicKey>,
    /// The public half of the authority the last rotation replaced, bound
    /// while the rotation's transition lasts: trusted beside the authority,
    /// so that a machine not built again since still shows a certificate
    /// its peers take.
    #[serde(skip)]
    pub previous_authority: Option<PublicKey>,
    /// This machine's certificate, `ssh-ed25519-cert-v01@openssh.com
    /// <base64>`, bound by the build where it issued one for the recorded
    /// key.
    #[serde(skip)]
    pub certificate: Option<String>,
}

/// The names `entry`'s machines are, each with whether a key may be
/// recorded for it: a single machine's, a pair's two members' -- or a
/// member's own, once the pair is expanded -- and a class's, which may not.
fn machines_of(entry: &Entry) -> Vec<(String, bool)> {
    match entry.instances.value {
        Instances::One => vec![(entry.name.value.to_string(), true)],
        Instances::Many => vec![(entry.name.value.to_string(), false)],
        // A member, once the project's pairs are expanded into theirs.
        Instances::Pair if entry.pair.is_some() => vec![(entry.name.value.to_string(), true)],
        Instances::Pair => ["a", "b"]
            .iter()
            .map(|member| (format!("{}-{member}", entry.name.value), true))
            .collect(),
    }
}

/// A key the project file writes, read; refused at its line, as `field`.
fn read_key(path: &str, field: &str, key: &Spanned<String>) -> Result<PublicKey, Error> {
    atomos_vault::ssh::host_key(&key.value).map_err(|error| {
        refused(
            path,
            at(key),
            field,
            ("not an SSH host key", "`ssh-ed25519 <base64>`, one line"),
            format!("{:?}", key.value),
            &format!(
                "{}. Record a machine's key with `atomos ssh admit`, which reads it as the \
                 machine wrote it",
                atomos_error::said(&error)
            ),
        )
    })
}

/// The subdomains of `networks` a machine is named under.
pub(super) fn subdomains(networks: &[crate::schema::networks::Network]) -> Vec<&str> {
    networks
        .iter()
        .filter_map(crate::schema::networks::Network::own_subdomain)
        .map(|subdomain| subdomain.value.as_str())
        .collect()
}

impl Project {
    /// `host_keys` and `revoked_host_keys` on their own terms: each key an
    /// Ed25519 host key, each recorded for a single machine of the project
    /// -- never a class -- each machine and each key once, and no key both
    /// recorded and revoked.
    pub(super) fn check_host_keys(&self, path: &str) -> Result<(), Error> {
        let recorded = self.recorded_host_keys(path)?;
        self.check_revoked_host_keys(path, &recorded)
    }

    /// Each of `host_keys`, held to its machine and to the others: the keys
    /// read, each with the line it is written at.
    fn recorded_host_keys(&self, path: &str) -> Result<Vec<(PublicKey, &Spanned<String>)>, Error> {
        let machines: Vec<(String, bool)> = self.machines.iter().flat_map(machines_of).collect();
        let mut recorded: Vec<(PublicKey, &Spanned<String>)> = Vec::new();
        for (index, host) in self.host_keys.iter().enumerate() {
            match machines
                .iter()
                .find(|(name, _)| *name == host.machine.value)
            {
                None => {
                    return Err(refused(
                        path,
                        at(&host.machine),
                        "host_keys.machine",
                        ("no machine of the project", "a single machine's name"),
                        format!("{:?}", host.machine.value),
                        &format!(
                            "the project's machines are {}",
                            machines
                                .iter()
                                .map(|(name, _)| name.as_str())
                                .collect::<Vec<_>>()
                                .join(", ")
                        ),
                    ));
                }
                Some((_, false)) => {
                    return Err(refused(
                        path,
                        at(&host.machine),
                        "host_keys.machine",
                        ("a class", "a single machine, or a member of a router pair"),
                        format!("{:?}", host.machine.value),
                        "a class's devices each make their own key at their first boot and \
                         share one image, which a certificate of one device's key would be in \
                         (Q-485): take the entry out",
                    ));
                }
                Some((_, true)) => {}
            }
            if self.host_keys[..index]
                .iter()
                .any(|earlier| earlier.machine.value == host.machine.value)
            {
                return Err(refused(
                    path,
                    at(&host.machine),
                    "host_keys.machine",
                    ("a machine with two host keys", "each machine once"),
                    format!("{:?}", host.machine.value),
                    "a machine answers with one host key, Ed25519 (Q-128): keep the one it \
                     answers with now, which `atomos ssh admit` writes in place of the other",
                ));
            }
            let key = read_key(path, "host_keys.key", &host.key)?;
            if let Some((_, first)) = recorded.iter().find(|(seen, _)| *seen == key) {
                return Err(refused(
                    path,
                    at(&host.key),
                    "host_keys.key",
                    ("a key recorded for two machines", "each machine's own key"),
                    key.fingerprint(),
                    &format!(
                        "it is recorded at line {} already: no two machines share a host key, \
                         and one that seems to was copied -- ask the machine for its own",
                        first.defined.line()
                    ),
                ));
            }
            recorded.push((key, &host.key));
        }
        Ok(recorded)
    }

    /// Each of `revoked_host_keys`, held to the others and to `recorded`.
    fn check_revoked_host_keys(
        &self,
        path: &str,
        recorded: &[(PublicKey, &Spanned<String>)],
    ) -> Result<(), Error> {
        let mut revoked: Vec<PublicKey> = Vec::new();
        for key in &self.revoked_host_keys {
            let read = read_key(path, "revoked_host_keys", key)?;
            if revoked.contains(&read) {
                return Err(refused(
                    path,
                    at(key),
                    "revoked_host_keys",
                    ("the same key twice", "each key once"),
                    read.fingerprint(),
                    "delete one of them: revoking it twice adds nothing",
                ));
            }
            if let Some((_, line)) = recorded.iter().find(|(seen, _)| *seen == read) {
                return Err(refused(
                    path,
                    at(key),
                    "revoked_host_keys",
                    (
                        "a key both recorded and revoked",
                        "a key revoked, and recorded for no machine",
                    ),
                    read.fingerprint(),
                    &format!(
                        "it is a machine's host key at line {}: `atomos ssh revoke` takes it \
                         from there as it revokes it",
                        line.defined.line()
                    ),
                ));
            }
            revoked.push(read);
        }
        Ok(())
    }

    /// The host patterns the project's SSH host authority is trusted for,
    /// `known_hosts`' first field: where the project has a domain, every
    /// name below it and nothing else -- a bare `gw` is any project's, and
    /// one administrator trusting two projects with a `gw` each would take
    /// either's for the other's; without a domain, every name a key may be
    /// recorded for ([`Project::ssh_host_machines`]).
    #[must_use]
    pub fn ssh_host_patterns(&self) -> Vec<String> {
        match &self.domain {
            Some(domain) => vec![format!("*.{}", domain.value)],
            None => self.ssh_host_machines(),
        }
    }

    /// The machines a host key may be recorded for: every single machine and
    /// every pair member -- a class's devices share one image, which no
    /// certificate of one device's key belongs in (Q-485).
    #[must_use]
    pub fn ssh_host_machines(&self) -> Vec<String> {
        self.machines
            .iter()
            .flat_map(|entry| {
                machines_of(entry)
                    .into_iter()
                    .filter_map(|(name, recorded)| recorded.then_some(name))
            })
            .collect()
    }

    /// Every SSH host key the project revoked.
    #[must_use]
    pub fn revoked_ssh_host_keys(&self) -> Vec<PublicKey> {
        self.revoked_host_keys
            .iter()
            .filter_map(|key| atomos_vault::ssh::host_key(&key.value).ok())
            .collect()
    }

    /// The host key the project recorded for the machine `name`, where it
    /// recorded one.
    #[must_use]
    pub fn recorded_ssh_host_key(&self, name: &str) -> Option<PublicKey> {
        self.host_keys
            .iter()
            .find(|host| host.machine.value == name)
            .and_then(|host| atomos_vault::ssh::host_key(&host.key.value).ok())
    }

    /// What the machine of `entry`, on the networks whose own subdomains are
    /// `subdomains`, is told of the project's SSH host authority -- the
    /// patterns, its principals, its recorded key and the keys revoked --
    /// read from what [`Project::check_host_keys`] held already.
    pub(super) fn ssh_hosts(&self, entry: &Entry, subdomains: &[&str]) -> SshHosts {
        let name = entry.name.value.host_name();
        let principals = if entry.instances.value == Instances::Many {
            Vec::new()
        } else {
            // Below the domain where there is one, as the trust is
            // (`ssh_host_patterns`); the bare name where there is none.
            match &self.domain {
                Some(domain) => {
                    let domain = &domain.value;
                    let mut principals = vec![format!("{name}.{domain}")];
                    for subdomain in subdomains {
                        let below = format!("{name}.{subdomain}.{domain}");
                        if !principals.contains(&below) {
                            principals.push(below);
                        }
                    }
                    principals
                }
                None => vec![name.to_owned()],
            }
        };
        SshHosts {
            patterns: self.ssh_host_patterns(),
            machines: self.ssh_host_machines(),
            principals,
            recorded: self.recorded_ssh_host_key(name),
            recorded_at: self
                .host_keys
                .iter()
                .find(|host| host.machine.value == name)
                .map(|host| crate::schema::at(&host.machine)),
            revoked: self.revoked_ssh_host_keys(),
            revoked_at: self.revoked_host_keys.first().map(crate::schema::at),
            authority: None,
            previous_authority: None,
            certificate: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::error::Error;

    /// Two keys, each a real Ed25519 public key.
    const GW: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIF2UfL2IffZcbVWK7xZA38MLGBPs+MlG9L7kB8Hsu/So";
    const FILES: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOdiMRjTDPBWOZAP+b8PFBlwCcI94ghGc7M9oiBsTLKp";

    fn project(tail: &str) -> String {
        format!(
            "name: office\ndomain: office.example.com\nsites:\n  - name: berlin\n    timezone: \
             Europe/Berlin\nnetworks:\n  - name: private\n    range: 192.168.10.0/24\n    \
             subdomain: lan\nmachines:\n  - name: gw01\n    instances: one\n  - name: files\n    \
             instances: one\n  - name: desk\n    instances: many\n  - name: edge\n    instances: \
             pair\n{tail}"
        )
    }

    fn refused(tail: &str) -> (String, String) {
        match super::super::read("atomos.project.yaml", &project(tail)) {
            Err(Error::Invalid(invalid)) => (invalid.field.clone(), invalid.remedy.clone()),
            other => panic!("{tail} read as {other:?}"),
        }
    }

    #[test]
    fn a_key_for_each_single_machine_and_a_pair_s_member_and_one_revoked_are_read() {
        let read = super::super::read(
            "atomos.project.yaml",
            &project(&format!(
                "host_keys:\n  - machine: gw01\n    key: {GW} root@gw01\n  - machine: edge-a\n    \
                 key: {FILES}\nrevoked_host_keys:\n  - ssh-ed25519 \
                 AAAAC3NzaC1lZDI1NTE5AAAAILE4dtw96ltaO7nn+jhuuqRrzOYjYN6Ubyt7acsDA+l0\n"
            )),
        )
        .expect("read");
        assert_eq!(read.host_keys.len(), 2);
        assert_eq!(read.revoked_host_keys.len(), 1);
    }

    #[test]
    fn each_wrong_record_is_refused_at_its_field_saying_why() {
        let cases = [
            (
                format!("host_keys:\n  - machine: nas\n    key: {GW}\n"),
                "host_keys.machine",
                "the project's machines are gw01, files, desk, edge-a, edge-b",
            ),
            (
                format!("host_keys:\n  - machine: desk\n    key: {GW}\n"),
                "host_keys.machine",
                "Q-485",
            ),
            (
                format!(
                    "host_keys:\n  - machine: gw01\n    key: {GW}\n  - machine: gw01\n    key: \
                     {FILES}\n"
                ),
                "host_keys.machine",
                "Q-128",
            ),
            (
                format!(
                    "host_keys:\n  - machine: gw01\n    key: {GW}\n  - machine: files\n    key: \
                     {GW}\n"
                ),
                "host_keys.key",
                "line 21 already",
            ),
            (
                "host_keys:\n  - machine: gw01\n    key: ssh-rsa AAAAB3NzaC1yc2E=\n".to_owned(),
                "host_keys.key",
                "Q-128",
            ),
            (
                format!("revoked_host_keys:\n  - {GW}\n  - {GW}\n"),
                "revoked_host_keys",
                "revoking it twice",
            ),
            (
                format!(
                    "host_keys:\n  - machine: gw01\n    key: {GW}\nrevoked_host_keys:\n  - {GW}\n"
                ),
                "revoked_host_keys",
                "`atomos ssh revoke`",
            ),
            (
                "revoked_host_keys:\n  - ssh-ed25519\n".to_owned(),
                "revoked_host_keys",
                "not two words",
            ),
        ];
        for (tail, field, said) in cases {
            let (refused_field, remedy) = refused(&tail);
            assert_eq!(refused_field, field, "{tail}");
            assert!(remedy.contains(said), "{tail}: {remedy}");
        }
    }

    #[test]
    fn a_machine_is_told_its_names_its_key_and_the_keys_revoked() {
        let read = super::super::read(
            "atomos.project.yaml",
            &project(&format!(
                "host_keys:\n  - machine: gw01\n    key: {GW}\nrevoked_host_keys:\n  - {FILES}\n"
            )),
        )
        .expect("read");
        let entry = |name: &str| {
            read.machines
                .iter()
                .find(|entry| entry.name.value == name)
                .expect("an entry")
        };
        let told = read.ssh_hosts(entry("gw01"), &["lan", "lan"]);
        assert_eq!(
            told.patterns,
            ["*.office.example.com"],
            "the names below the domain, and no bare name another project may have"
        );
        assert_eq!(
            told.machines,
            ["gw01", "files", "edge-a", "edge-b"],
            "every single machine and pair member; no class"
        );
        assert_eq!(
            told.principals,
            ["gw01.office.example.com", "gw01.lan.office.example.com"]
        );
        assert_eq!(
            told.recorded,
            Some(atomos_vault::ssh::host_key(GW).expect("a key"))
        );
        assert_eq!(
            told.revoked,
            [atomos_vault::ssh::host_key(FILES).expect("a key")]
        );
        assert_eq!(
            (told.authority, told.previous_authority, told.certificate),
            (None, None, None)
        );
        let files = read.ssh_hosts(entry("files"), &[]);
        assert_eq!(files.recorded, None, "nothing recorded");
        assert!(
            read.ssh_hosts(entry("desk"), &[]).principals.is_empty(),
            "a class is certified as nobody"
        );
    }

    #[test]
    fn without_a_domain_a_machine_is_its_name_alone() {
        let source = project("")
            .replace("domain: office.example.com\n", "")
            .replace("    subdomain: lan\n", "");
        let read = super::super::read("atomos.project.yaml", &source).expect("read");
        let told = read.ssh_hosts(&read.machines[0], &["lan"]);
        assert_eq!(told.principals, ["gw01"]);
        assert_eq!(told.patterns, ["gw01", "files", "edge-a", "edge-b"]);
    }
}
