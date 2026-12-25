// SPDX-License-Identifier: Apache-2.0

//! An OpenSSH host certificate, as OpenSSH's `PROTOCOL.certkeys` writes it
//! down, for an Ed25519 host key signed by an Ed25519 authority:
//!
//! ```text
//! string  "ssh-ed25519-cert-v01@openssh.com"
//! string  nonce                 32 random bytes
//! string  pk                    the host key's 32 bytes
//! uint64  serial
//! uint32  type                  2, a host's
//! string  key id
//! string  valid principals      a string for each name
//! uint64  valid after           seconds since 1970, UTC
//! uint64  valid before
//! string  critical options      none: none is defined for a host
//! string  extensions            none: none is defined for a host
//! string  reserved              empty
//! string  signature key         the authority's key, `ssh-ed25519` and 32 bytes
//! string  signature             `ssh-ed25519` and 64 bytes, over all of the above
//! ```
//!
//! A client trusts it where a `@cert-authority` line in its `known_hosts`
//! names the signature key for the name it connected to, the name is one of
//! the principals, and the moment is within its validity
//! (`sshconnect.c`, `check_host_cert`).

use atomos_cryptography::ssh::wire::{self, Bounded, Reader, Writer};

use super::{Error, HostAuthority, unusable};
use crate::administrator::PublicKey;
use crate::administrator::key::ED25519_SIGNATURE;

/// The certificate's kind, its first field and the first word of its line.
const KIND: &str = "ssh-ed25519-cert-v01@openssh.com";

/// The type `PROTOCOL.certkeys` gives a host's certificate, as against a
/// user's (1).
const HOST: u32 = 2;

/// How long the nonce is: what makes two certificates of one key and one
/// moment two signatures over different bytes.
const NONCE: usize = 32;

/// How long a certificate is valid for, in days: a year, as a machine's
/// certificate of the internal CA is (roadmap M7.5) -- the signer is opened
/// only where an owner's key opens the vault, never on a machine, so the
/// certificate outlasts the updates no owner builds, and is issued again
/// within [`RENEWED_DAYS`] of its end.
pub const CERTIFICATE_DAYS: u64 = 365;

/// How many days before its end a certificate is issued again by a build an
/// owner's key opens the vault for -- and, where none does, said by every
/// `validate` and `build` as ending (Q-485: "the CLI warns well before
/// expiry"): two months, so that a machine built only by updates that
/// cannot open the vault is said to lag for weeks before its peers refuse
/// it.
pub const RENEWED_DAYS: u64 = 60;

/// How long before it is issued a certificate is valid from: an hour, so
/// that a client whose clock is behind the build's still takes it.
const BACKDATED: u64 = 60 * 60;

/// The longest a certificate's line is read at, its comment included: 64
/// KiB, far above what a machine's names make of one, so that nothing is
/// read without bound.
const LONGEST: usize = 64 * 1024;

/// What a certificate is issued for: the host key, the names, its serial
/// and its id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Issuing {
    /// The host's key.
    pub key: PublicKey,
    /// The names the host is reached by: its principals.
    pub names: Vec<String>,
    /// The certificate's serial, which a revocation list may name.
    pub serial: u64,
    /// Its id: what `sshd` and `ssh` log of it.
    pub id: String,
    /// When it is issued, in seconds since 1970.
    pub at: u64,
}

/// A host certificate, as it was read or issued.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCertificate {
    /// The host's key it certifies.
    key: PublicKey,
    /// Its serial.
    serial: u64,
    /// Its id.
    id: String,
    /// The names it is valid for.
    principals: Vec<String>,
    /// The first second it is valid at.
    valid_after: u64,
    /// The first second it is no longer valid at.
    valid_before: u64,
    /// The authority that signed it.
    authority: PublicKey,
    /// Its bytes, as its line carries them in base64.
    encoded: Vec<u8>,
}

impl HostCertificate {
    /// The certificate `authority` issues for `issuing`: valid from an hour
    /// before `issuing.at` for [`CERTIFICATE_DAYS`].
    ///
    /// # Errors
    ///
    /// [`Error::Certificate`] for no name, a name that is empty or has a
    /// character a principal may not -- a comma, which `sshd_config` lists
    /// principals with, or whitespace -- [`Error::TooLong`] for a name, an
    /// id or names together longer than SSH's wire encoding holds, and
    /// [`Error::Unusable`] where the machine has no randomness or the
    /// authority cannot sign.
    pub fn issued(authority: &HostAuthority, issuing: &Issuing) -> Result<Self, Error> {
        if issuing.names.is_empty() {
            return Err(Error::Certificate {
                why: "it names no principal, and a host certificate without one is valid for \
                      every name"
                    .to_owned(),
            });
        }
        if let Some(name) = issuing.names.iter().find(|name| !principal(name)) {
            return Err(Error::Certificate {
                why: format!(
                    "{name:?} is no principal: a name of visible characters, with no comma"
                ),
            });
        }
        let nonce: [u8; NONCE] = atomos_cryptography::random::public_array().map_err(undrawn)?;
        let signer = authority.public()?;
        let valid_after = issuing.at.saturating_sub(BACKDATED);
        let valid_before = issuing.at.saturating_add(CERTIFICATE_DAYS * 24 * 60 * 60);
        let mut principals = Vec::new();
        for name in &issuing.names {
            Writer::new(&mut principals).string(Bounded::new("principal", name.as_bytes())?);
        }
        let mut encoded = Vec::with_capacity(512);
        Writer::new(&mut encoded)
            .string(Bounded::new("kind", KIND.as_bytes())?)
            .string(&nonce)
            .string(issuing.key.raw())
            .uint64(issuing.serial)
            .uint32(HOST)
            .string(Bounded::new("key id", issuing.id.as_bytes())?)
            .string(Bounded::new("principals", &principals)?)
            .uint64(valid_after)
            .uint64(valid_before)
            .string(b"")
            .string(b"")
            .string(b"")
            .string(Bounded::new("signature key", &signer.blob())?);
        let raw = authority.signed(&encoded)?;
        let mut signature = Vec::with_capacity(83);
        Writer::new(&mut signature)
            .string(wire::ED25519)
            .string(Bounded::new("signature", &raw)?);
        Writer::new(&mut encoded).string(Bounded::new("signature", &signature)?);
        Ok(Self {
            key: issuing.key.clone(),
            serial: issuing.serial,
            id: issuing.id.clone(),
            principals: issuing.names.clone(),
            valid_after,
            valid_before,
            authority: signer,
            encoded,
        })
    }

    /// A certificate as its line says it --
    /// `ssh-ed25519-cert-v01@openssh.com <base64>`, a comment after it
    /// dropped -- held to its own authority's signature.
    ///
    /// # Errors
    ///
    /// [`Error::Certificate`], saying what about the line is not a host
    /// certificate atomos issues: another kind, base64 that is not, a field
    /// cut short or bytes after the last, a user's certificate, a key or a
    /// signature that is not Ed25519, a critical option or an extension --
    /// none is defined for a host -- or a signature its authority did not
    /// make.
    pub fn read(line: &str) -> Result<Self, Error> {
        let refused = |why: &str| Error::Certificate {
            why: why.to_owned(),
        };
        if line.len() > LONGEST {
            return Err(refused(
                "its line is longer than any certificate atomos issues",
            ));
        }
        let mut words = line.split_ascii_whitespace();
        let (Some(kind), Some(text)) = (words.next(), words.next()) else {
            return Err(refused(
                "a certificate is written `ssh-ed25519-cert-v01@openssh.com <base64>`, and \
                 this is not two words",
            ));
        };
        if kind != KIND {
            return Err(Error::Certificate {
                why: format!("it is {kind:?}, and a host certificate of atomos is `{KIND}`"),
            });
        }
        let encoded = atomos_cryptography::base64::decode(text)
            .map_err(|_| refused("what follows its kind is not base64"))?;
        Self::decoded(encoded)
    }

    /// A certificate from its bytes, held to its authority's signature.
    fn decoded(encoded: Vec<u8>) -> Result<Self, Error> {
        let refused = |why: &str| Error::Certificate {
            why: why.to_owned(),
        };
        let cut = |_: wire::Error| refused("a field is cut short");
        let mut reader = Reader::new(&encoded);
        if reader.string().map_err(cut)? != KIND.as_bytes() {
            return Err(refused("its bytes say another kind than its line does"));
        }
        if reader.string().map_err(cut)?.len() != NONCE {
            return Err(refused("its nonce is not 32 bytes, as atomos draws it"));
        }
        let raw = reader.string().map_err(cut)?;
        let key = ed25519(raw).ok_or_else(|| refused("the key it certifies is not Ed25519"))?;
        let serial = reader.uint64().map_err(cut)?;
        if reader.uint32().map_err(cut)? != HOST {
            return Err(refused("it is no host's certificate"));
        }
        let id = String::from_utf8(reader.string().map_err(cut)?.to_vec())
            .map_err(|_| refused("its id is not UTF-8"))?;
        let principals = names(reader.string().map_err(cut)?)
            .ok_or_else(|| refused("its principals are not a list of names"))?;
        let valid_after = reader.uint64().map_err(cut)?;
        let valid_before = reader.uint64().map_err(cut)?;
        if !reader.string().map_err(cut)?.is_empty() {
            return Err(refused(
                "it has a critical option, and none is defined for a host",
            ));
        }
        if !reader.string().map_err(cut)?.is_empty() {
            return Err(refused(
                "it has an extension, and none is defined for a host",
            ));
        }
        // Reserved: whatever it holds, OpenSSH ignores it.
        reader.string().map_err(cut)?;
        let authority = PublicKey::from_blob(reader.string().map_err(cut)?)
            .map_err(|_| refused("its authority's key is not Ed25519"))?;
        let signed = encoded.len() - reader.remaining();
        let mut signature = Reader::new(reader.string().map_err(cut)?);
        if !reader.is_done() {
            return Err(refused("bytes follow its signature"));
        }
        let (Ok(algorithm), Ok(raw), true) =
            (signature.string(), signature.string(), signature.is_done())
        else {
            return Err(refused("its signature is not `ssh-ed25519` and its bytes"));
        };
        if algorithm != wire::ED25519 || raw.len() != ED25519_SIGNATURE {
            return Err(refused("its signature is not Ed25519's"));
        }
        if !authority.verifies(raw, &encoded[..signed]) {
            return Err(refused("its authority's signature does not hold"));
        }
        Ok(Self {
            key,
            serial,
            id,
            principals,
            valid_after,
            valid_before,
            authority,
            encoded,
        })
    }

    /// The host key it certifies.
    #[must_use]
    pub fn key(&self) -> &PublicKey {
        &self.key
    }

    /// Its serial.
    #[must_use]
    pub fn serial(&self) -> u64 {
        self.serial
    }

    /// Its id.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The names it is valid for.
    #[must_use]
    pub fn principals(&self) -> &[String] {
        &self.principals
    }

    /// The first second it is valid at, and the first it no longer is, in
    /// seconds since 1970.
    #[must_use]
    pub fn validity(&self) -> (u64, u64) {
        (self.valid_after, self.valid_before)
    }

    /// The authority that signed it.
    #[must_use]
    pub fn authority(&self) -> &PublicKey {
        &self.authority
    }
}

impl std::fmt::Display for HostCertificate {
    /// `ssh-ed25519-cert-v01@openssh.com <base64>`, as a `-cert.pub` file
    /// has it, and `HostCertificate` reads it.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{KIND} {}",
            atomos_cryptography::base64::encode(&self.encoded)
        )
    }
}

/// Whether `name` is one a certificate may name: not empty, of visible
/// characters, with no comma, which `sshd_config`'s principals are listed
/// with.
fn principal(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b',')
}

/// An Ed25519 key's 32 bytes, as a certificate carries them.
fn ed25519(raw: &[u8]) -> Option<PublicKey> {
    let raw: [u8; wire::POINT] = raw.try_into().ok()?;
    Some(PublicKey::from_point(raw))
}

/// No randomness for a certificate's nonce, said as the authority's other
/// failures are.
fn undrawn(unavailable: atomos_cryptography::random::Unavailable) -> Error {
    unusable("no nonce could be drawn")(unavailable.why)
}

/// The names a list of principals holds, each a string; none where one is
/// cut short or is no principal.
fn names(list: &[u8]) -> Option<Vec<String>> {
    let mut reader = Reader::new(list);
    let mut out = Vec::new();
    while !reader.is_done() {
        let name = std::str::from_utf8(reader.string().ok()?).ok()?;
        if !principal(name) {
            return None;
        }
        out.push(name.to_owned());
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::ssh::wire::{Bounded, Writer};
    use proptest::prelude::*;

    use super::{HOST, HostCertificate, Issuing, KIND, LONGEST, NONCE, undrawn};
    use crate::administrator::PublicKey;
    use crate::ssh::{Error, HostAuthority};

    /// A host key: an authority's public half serves, as both are Ed25519
    /// keys.
    fn a_host_key() -> PublicKey {
        HostAuthority::made()
            .and_then(|key| key.public())
            .expect("a key")
    }

    fn issuing(key: PublicKey) -> Issuing {
        Issuing {
            key,
            names: vec!["gw01".to_owned(), "gw01.office.example.com".to_owned()],
            serial: 1_766_400_000,
            id: "office/gw01".to_owned(),
            at: 1_766_400_000,
        }
    }

    fn refused(line: &str) -> String {
        match HostCertificate::read(line) {
            Err(Error::Certificate { why }) => why,
            other => panic!("read as {other:?}"),
        }
    }

    /// Verifies: REQ-VAULT-220, REQ-VAULT-229. Technique: partition. Oracle: relation.
    #[test]
    fn an_issued_certificate_reads_back_as_issued_and_names_its_authority() {
        let authority = HostAuthority::made().expect("an authority");
        let host = a_host_key();
        let issued = HostCertificate::issued(&authority, &issuing(host.clone())).expect("issued");
        let line = format!("{issued} gw01");
        let read = HostCertificate::read(&line).expect("read");
        assert_eq!(read, issued);
        assert_eq!(read.key(), &host);
        assert_eq!(read.serial(), 1_766_400_000);
        assert_eq!(read.id(), "office/gw01");
        assert_eq!(read.principals(), ["gw01", "gw01.office.example.com"]);
        assert_eq!(read.authority(), &authority.public().expect("public"));
        assert!(line.starts_with(KIND));
    }

    /// Verifies: REQ-VAULT-13. Technique: boundary. Oracle: specification.
    /// The issue time at, just below and just above the hour it is backdated
    /// by, and a time of today. Decision 0268, "valid from an hour before it
    /// is issued, for 365 days", its numbers written here as the decision
    /// gives them, never the constants the code computes with; seconds since
    /// 1970 hold no time before it.
    #[test]
    fn a_certificate_is_valid_from_an_hour_before_its_issue_for_365_days() {
        const HOUR: u64 = 3_600;
        const YEAR: u64 = 365 * 24 * 3_600;
        let authority = HostAuthority::made().expect("an authority");
        for (at, after) in [
            (1_766_400_000, 1_766_400_000 - HOUR),
            (HOUR + 1, 1),
            (HOUR, 0),
            (HOUR - 1, 0),
        ] {
            let issued = HostCertificate::issued(
                &authority,
                &Issuing {
                    at,
                    ..issuing(a_host_key())
                },
            )
            .expect("issued");
            assert_eq!(issued.validity(), (after, at + YEAR), "issued at {at}");
            // What its line carries, as a client reads it.
            let read = HostCertificate::read(&issued.to_string()).expect("read");
            assert_eq!(read.validity(), (after, at + YEAR), "issued at {at}");
        }
    }

    /// Verifies: REQ-VAULT-14. Technique: boundary. Oracle: specification.
    /// A line one byte below, at and one above the bound: the three values
    /// critical code takes (the test strategy's rule 11). The bound, 64 KiB, is written here
    /// as a number of its own; a line within it reads as the certificate it
    /// carries, whatever its comment.
    #[test]
    fn a_certificate_s_line_is_read_up_to_64_kib_and_refused_beyond() {
        const BOUND: usize = 64 * 1_024;
        let authority = HostAuthority::made().expect("an authority");
        let issued = HostCertificate::issued(&authority, &issuing(a_host_key())).expect("issued");
        // The certificate, then a comment that fills the line to `length`.
        let line = |length: usize| {
            let mut line = format!("{issued} ");
            line.push_str(&"c".repeat(length - line.len()));
            assert_eq!(line.len(), length);
            line
        };
        for length in [BOUND - 1, BOUND] {
            assert_eq!(
                HostCertificate::read(&line(length)).expect("read"),
                issued,
                "{length} bytes"
            );
        }
        assert_eq!(
            refused(&line(BOUND + 1)),
            "its line is longer than any certificate atomos issues"
        );
    }

    /// Verifies: REQ-VAULT-229. Technique: syntax. Oracle: specification.
    #[test]
    fn a_certificate_cut_short_at_any_field_is_refused_saying_so() {
        let authority = HostAuthority::made().expect("an authority");
        let issued = HostCertificate::issued(&authority, &issuing(a_host_key())).expect("issued");
        let whole = issued.to_string();
        let encoded = whole.split_ascii_whitespace().nth(1).expect("its base64");
        let blob = atomos_cryptography::base64::decode(encoded).expect("base64");
        // Cut within its kind, its nonce, its key and its signature.
        for at in [4, 20, 60, 90, blob.len() - 1] {
            let line = format!(
                "{KIND} {}",
                atomos_cryptography::base64::encode(&blob[..at])
            );
            assert_eq!(refused(&line), "a field is cut short", "cut at {at}");
        }
    }

    /// Verifies: REQ-VAULT-249. Technique: partition. Oracle: specification.
    #[test]
    fn a_machine_without_randomness_issues_nothing_and_says_why() {
        // What OpenSSL says, as the cryptography passes it on.
        let Err(atomos_cryptography::ssh::Unread::Unreadable { why }) =
            atomos_cryptography::ssh::SigningKey::read(b"not a key")
        else {
            panic!("read");
        };
        let said = why.to_string();
        let error = undrawn(atomos_cryptography::random::Unavailable { why });
        assert_eq!(
            error.to_string(),
            format!("no nonce could be drawn: {said}")
        );
    }

    #[test]
    fn two_certificates_of_one_key_and_moment_differ_by_their_nonce() {
        let authority = HostAuthority::made().expect("an authority");
        let issuing = issuing(a_host_key());
        let first = HostCertificate::issued(&authority, &issuing).expect("issued");
        let second = HostCertificate::issued(&authority, &issuing).expect("issued");
        assert_ne!(first.to_string(), second.to_string());
    }

    /// Verifies: REQ-VAULT-220. Technique: partition. Oracle: specification.
    #[test]
    fn a_certificate_for_no_name_or_a_name_that_is_no_principal_is_not_issued() {
        let authority = HostAuthority::made().expect("an authority");
        let mut nameless = issuing(a_host_key());
        nameless.names.clear();
        let why = |issuing: &Issuing| match HostCertificate::issued(&authority, issuing) {
            Err(Error::Certificate { why }) => why,
            other => panic!("issued as {other:?}"),
        };
        assert!(why(&nameless).contains("valid for every name"));
        for bad in ["", "gw01,files", "gw 01", "gw\u{e4}"] {
            let mut named = issuing(a_host_key());
            named.names = vec![bad.to_owned()];
            assert!(why(&named).contains("no principal"), "{bad:?}");
        }
    }

    /// Verifies: REQ-VAULT-229, REQ-VAULT-14. Technique: syntax. Oracle: specification.
    #[test]
    fn a_line_that_is_no_certificate_is_refused_saying_why() {
        assert!(refused("ssh-ed25519-cert-v01@openssh.com").contains("not two words"));
        assert!(refused("ssh-ed25519 AAAA").contains("is \"ssh-ed25519\""));
        assert!(refused(&format!("{KIND} not*base64")).contains("not base64"));
        assert!(refused(&format!("{KIND} {}", "A".repeat(LONGEST))).contains("longer"));
    }

    /// `bytes` as a field of a test's certificate.
    fn field(bytes: &[u8]) -> Bounded<'_> {
        Bounded::new("field", bytes).expect("short")
    }

    /// The fields of a certificate, each as a test may change it, written
    /// and signed by `authority` as [`HostCertificate::issued`] does.
    struct Fields {
        kind: Vec<u8>,
        nonce: Vec<u8>,
        key: Vec<u8>,
        kind_of_certificate: u32,
        id: Vec<u8>,
        principals: Vec<u8>,
        critical: Vec<u8>,
        extensions: Vec<u8>,
        signer: Vec<u8>,
        algorithm: Vec<u8>,
        signature: Option<Vec<u8>>,
        trailing: Vec<u8>,
    }

    impl Fields {
        fn good(authority: &HostAuthority) -> Self {
            let mut principals = Vec::new();
            Writer::new(&mut principals).string(b"gw01");
            Self {
                kind: KIND.as_bytes().to_vec(),
                nonce: vec![7; NONCE],
                key: a_host_key().raw().to_vec(),
                kind_of_certificate: HOST,
                id: b"office/gw01".to_vec(),
                principals,
                critical: Vec::new(),
                extensions: Vec::new(),
                signer: authority.public().expect("public").blob(),
                algorithm: b"ssh-ed25519".to_vec(),
                signature: None,
                trailing: Vec::new(),
            }
        }

        fn line(&self, authority: &HostAuthority) -> String {
            let mut out = Vec::new();
            Writer::new(&mut out)
                .string(field(&self.kind))
                .string(field(&self.nonce))
                .string(field(&self.key))
                .uint64(1)
                .uint32(self.kind_of_certificate)
                .string(field(&self.id))
                .string(field(&self.principals))
                .uint64(0)
                .uint64(u64::MAX)
                .string(field(&self.critical))
                .string(field(&self.extensions))
                .string(b"")
                .string(field(&self.signer));
            let raw = authority.signed(&out).expect("signed");
            let mut signature = Vec::new();
            Writer::new(&mut signature)
                .string(field(&self.algorithm))
                .string(field(&raw));
            Writer::new(&mut out)
                .string(field(self.signature.as_ref().unwrap_or(&signature)))
                .bytes(&self.trailing);
            format!("{KIND} {}", atomos_cryptography::base64::encode(&out))
        }
    }

    /// Verifies: REQ-VAULT-229. Technique: fault-injection -- a host
    /// certificate's bytes changed field by field: its kind, nonce, key,
    /// certificate type, id, principals, critical options, extensions,
    /// signer, signature algorithm, and bytes after its end. Oracle:
    /// specification (PROTOCOL.certkeys): each is refused, naming the
    /// field.
    #[test]
    fn each_field_that_is_not_a_host_certificate_s_is_refused_by_its_name() {
        let authority = HostAuthority::made().expect("an authority");
        let read = |change: &dyn Fn(&mut Fields)| {
            let mut fields = Fields::good(&authority);
            change(&mut fields);
            HostCertificate::read(&fields.line(&authority))
        };
        let why = |change: &dyn Fn(&mut Fields)| match read(change) {
            Err(Error::Certificate { why }) => why,
            other => panic!("read as {other:?}"),
        };
        assert!(read(&|_| {}).is_ok(), "the good one reads");
        assert!(why(&|f| f.kind = b"ssh-ed25519".to_vec()).contains("another kind"));
        assert!(why(&|f| f.nonce = vec![1; 8]).contains("nonce"));
        assert!(why(&|f| f.key = vec![1; 31]).contains("not Ed25519"));
        assert!(why(&|f| f.kind_of_certificate = 1).contains("no host's"));
        assert!(why(&|f| f.id = vec![0xff]).contains("UTF-8"));
        assert!(why(&|f| f.principals = vec![0, 0, 0, 9]).contains("principals"));
        assert!(
            why(&|f| {
                f.principals.clear();
                Writer::new(&mut f.principals).string(b"a,b");
            })
            .contains("principals")
        );
        assert!(why(&|f| f.critical = b"x".to_vec()).contains("critical option"));
        assert!(why(&|f| f.extensions = b"x".to_vec()).contains("extension"));
        assert!(why(&|f| f.signer = vec![0, 0, 0, 1, 7]).contains("authority's key"));
        assert!(why(&|f| f.algorithm = b"rsa-sha2-512".to_vec()).contains("not Ed25519's"));
        assert!(why(&|f| f.trailing = vec![0]).contains("bytes follow"));
    }

    /// Verifies: REQ-VAULT-229. Technique: partition. Oracle: specification.
    #[test]
    fn a_signature_made_by_another_key_than_the_one_named_is_refused() {
        let authority = HostAuthority::made().expect("an authority");
        let impostor = HostAuthority::made().expect("another");
        let mut fields = Fields::good(&authority);
        // Names the authority, signed by the impostor.
        fields.signer = authority.public().expect("public").blob();
        assert!(
            refused(&fields.line(&impostor)).contains("does not hold"),
            "a certificate names its signer; it is held to it"
        );
    }

    /// Verifies: REQ-VAULT-229. Technique: syntax. Oracle: specification.
    #[test]
    fn a_signature_that_is_not_ed25519_s_two_strings_is_refused() {
        let authority = HostAuthority::made().expect("an authority");
        let with = |signature: Vec<u8>| {
            let mut fields = Fields::good(&authority);
            fields.signature = Some(signature);
            refused(&fields.line(&authority))
        };
        let mut alone = Vec::new();
        Writer::new(&mut alone).string(b"ssh-ed25519");
        assert!(with(alone.clone()).contains("`ssh-ed25519` and its bytes"));
        let mut short = alone;
        Writer::new(&mut short).string(&[0; 63]);
        assert!(with(short).contains("not Ed25519's"));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-VAULT-229. Technique: property. Oracle: invariant.
        ///
        /// A byte changed anywhere in an issued certificate is refused:
        /// every byte before the signature is signed, and the signature's
        /// own are Ed25519's, which no changed byte keeps valid.
        #[test]
        fn a_changed_byte_is_never_read_as_a_valid_other_certificate(
            index in any::<prop::sample::Index>(),
            xor in 1u8..=255,
        ) {
            let authority = HostAuthority::made().expect("an authority");
            let issued =
                HostCertificate::issued(&authority, &issuing(a_host_key())).expect("issued");
            let mut bytes = issued.encoded.clone();
            let at = index.index(bytes.len());
            bytes[at] ^= xor;
            let line = format!("{KIND} {}", atomos_cryptography::base64::encode(&bytes));
            prop_assert!(HostCertificate::read(&line).is_err(), "byte {} changed", at);
        }

        /// Verifies: REQ-VAULT-229. Technique: property. Oracle: invariant (no panic).
        ///
        /// Any line at all is answered, never a panic.
        #[test]
        fn any_line_is_answered(line in ".{0,300}") {
            let _ = HostCertificate::read(&line);
        }
    }
}
