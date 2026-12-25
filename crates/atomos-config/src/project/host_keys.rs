// SPDX-License-Identifier: Apache-2.0

//! The SSH host keys the project revoked, and what a machine is told of the
//! project's SSH host authority
//! ([decision 0268](../../../../docs/decisions/0268-ssh-host-certificates-from-the-project-s-vault.md)).
//!
//! A machine makes its own host key at its first boot and keeps it (Q-128).
//! The project records no machine's key: the admission by a fingerprint an
//! administrator read on the machine's console is removed (the owner's
//! decision of 2026-12-22 20:38, D-20261222-2038: no interim, no person
//! comparing numbers), and `host_keys` with it, refused where a file writes
//! it ([`crate::schema::removed::HostKeys`]). What the project revoked,
//! every machine and every administrator's client refuses, certificate or
//! not. What the project file says is one list:
//!
//! ```yaml
//! revoked_host_keys:
//!   - ssh-ed25519 AAAA...
//! ```
//!
//! and what a machine is told, as it is assembled, is [`SshHosts`]: its
//! names, the keys revoked -- and, bound by the build from beside the
//! project, the authority's public half. No machine is certified until the
//! device admission certifies the key it proves.

use atomos_vault::administrator::PublicKey;
use atomos_yaml::Spanned;

use super::{Entry, Instances, Project, refused};
use crate::error::Error;
use crate::schema::at;

/// What a machine of the project is told of the project's SSH host
/// authority: never in a file, made as it is assembled, and its
/// authorities bound by the build from the project's keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshHosts {
    /// The host patterns the authority is trusted for, `known_hosts`' first
    /// field: every name below the project's domain where it has one, and
    /// every single machine's name where it has none
    /// ([`Project::ssh_host_patterns`]).
    pub patterns: Vec<String>,
    /// The names this machine is reached by, which its certificate is valid
    /// for: its own, and where the project has a domain its name below it
    /// and below each network's subdomain it is on. None for a class, whose
    /// devices share an image a certificate of one would be in.
    pub principals: Vec<String>,
    /// Every key the project revoked.
    pub revoked: Vec<PublicKey>,
    /// The line of the project file `revoked_host_keys` starts at, where
    /// it revokes any.
    pub revoked_at: Option<u64>,
    /// The authority's public half, bound by the build where the project's
    /// vault holds an authority.
    pub authority: Option<PublicKey>,
    /// The public half of the authority the last rotation replaced, bound
    /// while the rotation's transition lasts: trusted beside the authority,
    /// so that a certificate of the one replaced is still taken -- once the
    /// device admission issues certificates (decision 0268's amendment of
    /// 2026-12-25).
    pub previous_authority: Option<PublicKey>,
}

/// A key `revoked_host_keys` writes, read; refused at its line.
fn read_key(path: &str, key: &Spanned<String>) -> Result<PublicKey, Error> {
    atomos_vault::ssh::host_key(&key.value).map_err(|error| {
        refused(
            path,
            at(key),
            "revoked_host_keys",
            ("not an SSH host key", "`ssh-ed25519 <base64>`, one line"),
            format!("{:?}", key.value),
            &format!(
                "{}. `atomos ssh revoke` reads a key as the machine wrote it",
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
    /// `revoked_host_keys` on its own terms: each key an Ed25519 host key,
    /// and each once.
    pub(super) fn check_revoked_host_keys(&self, path: &str) -> Result<(), Error> {
        let mut revoked: Vec<PublicKey> = Vec::new();
        for key in &self.revoked_host_keys {
            let read = read_key(path, key)?;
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
            revoked.push(read);
        }
        Ok(())
    }

    /// The host patterns the project's SSH host authority is trusted for,
    /// `known_hosts`' first field: where the project has a domain, every
    /// name below it and nothing else -- a bare `gw` is any project's, and
    /// one administrator trusting two projects with a `gw` each would take
    /// either's for the other's; without a domain, every name a key may be
    /// for ([`Project::ssh_host_machines`]).
    #[must_use]
    pub fn ssh_host_patterns(&self) -> Vec<String> {
        match &self.domain {
            Some(domain) => vec![format!("*.{}", domain.value)],
            None => self.ssh_host_machines(),
        }
    }

    /// The machines a certificate may be for: every single machine and
    /// every pair member -- the project read has its pairs as their two
    /// members -- and no class, whose devices share one image, which no
    /// certificate of one device's key belongs in (Q-485).
    #[must_use]
    pub fn ssh_host_machines(&self) -> Vec<String> {
        self.machines
            .iter()
            .filter(|entry| entry.instances.value != Instances::Many)
            .map(|entry| entry.name.value.clone())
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

    /// What the machine of `entry`, on the networks whose own subdomains are
    /// `subdomains`, is told of the project's SSH host authority -- the
    /// patterns, its principals and the keys revoked -- read from what
    /// [`Project::check_revoked_host_keys`] held already.
    pub(super) fn ssh_hosts(&self, entry: &Entry, subdomains: &[&str]) -> SshHosts {
        let name = entry.name.value.as_str();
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
            principals,
            revoked: self.revoked_ssh_host_keys(),
            revoked_at: self.revoked_host_keys.first().map(|key| key.defined.line()),
            authority: None,
            previous_authority: None,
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
             pair\nproprietary: true\n{tail}"
        )
    }

    fn refused(tail: &str) -> (String, String) {
        match super::super::read("atomos.project.yaml", &project(tail)) {
            Err(Error::Invalid(invalid)) => (invalid.field.clone(), invalid.remedy.clone()),
            other => panic!("{tail} read as {other:?}"),
        }
    }

    /// Verifies: REQ-LOGIN-168. Technique: partition. Oracle: specification.
    #[test]
    fn the_keys_revoked_are_read_and_each_wrong_one_refused_at_its_field_saying_why() {
        // Partition of `revoked_host_keys`: well formed, once each, read;
        // the same key twice, a key of another kind, and no key at all,
        // each refused at the list, saying why (oracle: decision 0268,
        // "Revocation is a key revocation list"; Q-128, Ed25519 alone).
        let read = super::super::read(
            "atomos.project.yaml",
            &project(&format!(
                "revoked_host_keys:\n  - {GW} root@gw01\n  - {FILES}\n"
            )),
        )
        .expect("read");
        assert_eq!(
            read.revoked_ssh_host_keys(),
            [
                atomos_vault::ssh::host_key(GW).expect("a key"),
                atomos_vault::ssh::host_key(FILES).expect("a key")
            ]
        );
        let cases = [
            (
                format!("revoked_host_keys:\n  - {GW}\n  - {GW}\n"),
                "revoking it twice",
            ),
            (
                "revoked_host_keys:\n  - ssh-rsa AAAAB3NzaC1yc2E=\n".to_owned(),
                "Q-128",
            ),
            (
                "revoked_host_keys:\n  - ssh-ed25519\n".to_owned(),
                "not two words",
            ),
        ];
        for (tail, said) in cases {
            let (refused_field, remedy) = refused(&tail);
            assert_eq!(refused_field, "revoked_host_keys", "{tail}");
            assert!(remedy.contains(said), "{tail}: {remedy}");
        }
    }

    /// Verifies: REQ-VAULT-226, REQ-LOGIN-168. Technique: partition -- a
    /// single machine, a class. Oracle: specification -- decision 0268.
    #[test]
    fn a_machine_is_told_its_names_and_the_keys_revoked() {
        let read = super::super::read(
            "atomos.project.yaml",
            &project(&format!("revoked_host_keys:\n  - {FILES}\n")),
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
            told.principals,
            ["gw01.office.example.com", "gw01.lan.office.example.com"]
        );
        assert_eq!(
            told.revoked,
            [atomos_vault::ssh::host_key(FILES).expect("a key")]
        );
        assert_eq!((told.authority, told.previous_authority), (None, None));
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
