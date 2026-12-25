// SPDX-License-Identifier: Apache-2.0

//! The project's SSH host authority ([decision 0268](../../../../docs/decisions/0268-ssh-host-certificates-from-the-project-s-vault.md)):
//! an Ed25519 key kept in the project's vault and nowhere else, which signs
//! each machine's host key into an OpenSSH host certificate, so that a client
//! trusts every machine of the project by one line -- `@cert-authority` in
//! `known_hosts` -- in place of a fingerprint it is asked to accept.
//!
//! What is here, and what is decided:
//!
//! - **The authority's key** ([`HostAuthority`]): Ed25519, as every key of
//!   OpenSSH's atomos uses (Q-128), an
//!   [`atomos_cryptography::ssh::SigningKey`] (decision 0074), kept as
//!   an entry of the project's vault, [`ENTRY`], encrypted to every
//!   administrator's key (decision 0057). It is opened where an
//!   administrator's key opens the vault -- the build on their computer --
//!   and never goes onto a machine: the image carries the certificate it
//!   signed, and its public half.
//! - **A host certificate** ([`HostCertificate`]), in the form OpenSSH's
//!   `PROTOCOL.certkeys` writes down: `ssh-ed25519-cert-v01@openssh.com`, of
//!   the type host, for one machine's host key, its principals the names
//!   the machine is reached by, valid from an hour before it is issued for
//!   [`CERTIFICATE_DAYS`].
//! - **A key revocation list** ([`revocation_list`]), in the form of
//!   OpenSSH's `PROTOCOL.krl`: every host key the project revoked, by the
//!   key itself, which revokes every certificate of that key as well -- what
//!   `RevokedHostKeys` reads on every machine.
//! - **Whether two host pattern lists overlap** ([`pattern::overlap`]), by
//!   OpenSSH's own rules: what keeps two projects' authorities from being
//!   trusted for one host.
//!
//! The machine's key is the machine's: made on it at its first boot and
//! never anywhere else (Q-128). The authority signs its public half, which
//! the project records once an administrator vouched for it; a key it did
//! not sign has no certificate, and a client that trusts the authority alone
//! refuses it.

mod certificate;
pub mod pattern;
mod revocation;

use atomos_cryptography::Refused;
use atomos_cryptography::policy::keys::KeyKind;
use atomos_cryptography::ssh::SigningKey;
use atomos_cryptography::ssh::wire::{self, ED25519_TEXT, TooLong};
use atomos_secret::Buffer;

use crate::administrator::PublicKey;

pub use certificate::{CERTIFICATE_DAYS, HostCertificate, Issuing, RENEWED_DAYS};
pub use revocation::revocation_list;

/// The vault entry the authority's key is: its private half, as PKCS#8.
pub const ENTRY: &str = "ssh_host_authority";

/// What an SSH host key, certificate or revocation list is refused for.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Not a host key atomos takes.
    #[error("this is not an SSH host key atomos takes: {why}")]
    Key {
        /// What about it.
        why: String,
    },

    /// Not a host certificate, or not one its authority signed.
    #[error("this is not a host certificate of the project's authority: {why}")]
    Certificate {
        /// What about it.
        why: String,
    },

    /// Not the authority's key.
    #[error("the vault's {ENTRY} is not the SSH host authority's key: {why}")]
    Authority {
        /// What about it.
        why: String,
    },

    /// Something the cryptography or the machine could not do.
    #[error("{what}: {why}")]
    Unusable {
        /// What could not be done.
        what: &'static str,
        /// What OpenSSL said.
        why: Refused,
    },

    /// A field longer than SSH's wire encoding holds.
    #[error(transparent)]
    TooLong(#[from] TooLong),
}

/// What OpenSSL could not do, as an [`Error::Unusable`] saying `what`.
fn unusable(what: &'static str) -> impl FnOnce(Refused) -> Error {
    move |why| Error::Unusable { what, why }
}

/// A host's public key as OpenSSH writes it on a line --
/// `ssh-ed25519 <base64>`, a comment after it dropped -- which is what a
/// machine's `ssh_host_ed25519_key.pub`, `ssh-keyscan` and the project's
/// record of it say.
///
/// # Errors
///
/// [`Error::Key`], saying what about the line is not an Ed25519 host key:
/// another kind -- a machine of atomos has one host key, Ed25519 (Q-128) --
/// base64 that is not, or a blob of another shape.
pub fn host_key(line: &str) -> Result<PublicKey, Error> {
    let mut words = line.split_ascii_whitespace();
    let (Some(kind), Some(encoded)) = (words.next(), words.next()) else {
        return Err(Error::Key {
            why: format!(
                "a host key is written `{ED25519_TEXT} <base64>`, and this is not two words"
            ),
        });
    };
    if kind != ED25519_TEXT {
        return Err(Error::Key {
            why: format!(
                "it is {kind:?}, and a machine of atomos has one host key, Ed25519, \
                 `{ED25519_TEXT}` (Q-128)"
            ),
        });
    }
    let blob = atomos_cryptography::base64::decode(encoded).map_err(|_| Error::Key {
        why: format!("what follows `{ED25519_TEXT}` is not base64"),
    })?;
    PublicKey::from_blob(&blob).map_err(|_| misshapen())
}

/// A blob refused for being no Ed25519 key's.
fn misshapen() -> Error {
    Error::Key {
        why: "the key's bytes are not an Ed25519 key's, `ssh-ed25519` and 32 bytes".to_owned(),
    }
}

/// The project's SSH host authority, open: what signs host certificates.
pub struct HostAuthority {
    /// The cryptography's, which says nothing of it.
    key: SigningKey,
}

impl std::fmt::Debug for HostAuthority {
    /// Its public half's fingerprint, and nothing of the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HostAuthority")
            .field(
                "public",
                &self.public().map_or(String::new(), |key| key.fingerprint()),
            )
            .finish()
    }
}

impl HostAuthority {
    /// A new authority, from the machine's randomness.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where no key can be made.
    pub fn made() -> Result<Self, Error> {
        let key = SigningKey::made(KeyKind::SshHostAuthority)
            .map_err(unusable("no Ed25519 key could be made"))?;
        Ok(Self { key })
    }

    /// The authority the vault's [`ENTRY`] holds.
    ///
    /// # Errors
    ///
    /// [`Error::Authority`] where the entry is not an Ed25519 private key in
    /// PKCS#8, as [`HostAuthority::entry`] writes it.
    pub fn read(entry: &[u8]) -> Result<Self, Error> {
        let key = SigningKey::read(entry).map_err(|unread| Error::Authority {
            why: atomos_error::said(&unread),
        })?;
        Ok(Self { key })
    }

    /// What the vault keeps of it: its private half, as PKCS#8 in PEM.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where it cannot be written.
    pub fn entry(&self) -> Result<Buffer, Error> {
        self.key
            .kept()
            .map_err(unusable("the authority's key could not be written"))
    }

    /// Its public half: what a client trusts with `@cert-authority`.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where it cannot be said.
    pub fn public(&self) -> Result<PublicKey, Error> {
        let raw = self
            .key
            .public()
            .map_err(unusable("the authority's public half could not be read"))?;
        // OpenSSL's Ed25519 public half is always 32 bytes; one of another
        // length is refused here as any other key's is.
        let point: [u8; wire::POINT] = raw.try_into().map_err(|_| misshapen())?;
        Ok(PublicKey::from_point(point))
    }

    /// Its Ed25519 signature over `message`.
    fn signed(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        self.key
            .signed(message)
            .map_err(unusable("the authority could not sign"))
    }
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::ssh::{SigningKey, Unread};

    use super::{Error, HostAuthority, host_key, unusable};

    /// Verifies: REQ-LOGIN-101. Technique: partition. Oracle: relation.
    #[test]
    fn a_host_key_is_read_from_its_line_and_a_comment_is_dropped() {
        let authority = HostAuthority::made().expect("an authority");
        let public = authority.public().expect("its public half");
        let line = format!("{public} root@gw01");
        assert_eq!(host_key(&line).expect("a key"), public);
        assert_eq!(host_key(&public.to_string()).expect("a key"), public);
    }

    /// Verifies: REQ-LOGIN-101. Technique: syntax. Oracle: specification.
    #[test]
    fn a_line_that_is_no_ed25519_host_key_is_refused_saying_why() {
        let said = |line: &str| match host_key(line) {
            Err(Error::Key { why }) => why,
            other => panic!("{line:?} read as {other:?}"),
        };
        assert!(said("ssh-ed25519").contains("not two words"));
        assert!(said("ssh-rsa AAAAB3NzaC1yc2E=").contains("Q-128"));
        assert!(said("ssh-ed25519 not*base64").contains("not base64"));
        // Base64 of something else: `ssh-rsa` and no key.
        assert!(said("ssh-ed25519 AAAAB3NzaC1yc2E=").contains("32 bytes"));
    }

    /// Verifies: REQ-VAULT-218. Technique: partition. Oracle: relation.
    #[test]
    fn the_authority_is_kept_as_pkcs8_and_read_back_as_itself() {
        let authority = HostAuthority::made().expect("an authority");
        let entry = authority.entry().expect("its entry");
        assert!(
            entry
                .expose_secret()
                .starts_with(b"-----BEGIN PRIVATE KEY-----"),
            "PKCS#8 in PEM"
        );
        let read = HostAuthority::read(entry.expose_secret()).expect("read back");
        assert_eq!(read.public().ok(), authority.public().ok());
        assert!(
            format!("{read:?}").contains("SHA256:"),
            "its fingerprint, and nothing of the key"
        );
    }

    /// Verifies: REQ-VAULT-218, REQ-VAULT-249. Technique: partition. Oracle: specification.
    #[test]
    fn an_entry_that_is_no_private_key_is_refused_saying_what_openssl_said() {
        let Err(Error::Authority { why }) = HostAuthority::read(b"not a key") else {
            panic!("read");
        };
        assert!(
            why.starts_with("it is no private key OpenSSL reads: "),
            "{why}"
        );
        // What OpenSSL refuses to do is said with what was being done.
        let Err(Unread::Unreadable { why: refused }) = SigningKey::read(b"not a key") else {
            panic!("read");
        };
        let said = refused.to_string();
        let error = unusable("the authority could not sign")(refused);
        assert_eq!(
            error.to_string(),
            format!("the authority could not sign: {said}")
        );
    }
}
