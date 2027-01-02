// SPDX-License-Identifier: Apache-2.0

//! Secure Boot db keys a test signs UKIs with (roadmap M8.51): a project's,
//! and another project's, each an RSA-2048 key -- as a project's db key is
//! (`atomos_build_signer::secure_boot::made_for_a_project`) -- with its
//! certificate signed by itself, made once in a test program and held in
//! its memory alone. A test signs a UKI with one
//! (`atomos_image::signed_data::Signatory::signed`) and names the other's
//! certificate where a machine believes its project's, as an image signed
//! by another project's key is refused.

#![expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]

use std::sync::LazyLock;

use atomos_cryptography::certificate::{Certificate, Issuer};
use atomos_cryptography::key::PrivateKey;
use atomos_cryptography::policy::keys::KeyKind;

/// A db key and its certificate.
#[derive(Debug)]
pub struct DbKey {
    /// The key.
    pub key: PrivateKey,
    /// Its certificate, signed by itself.
    pub certificate: Certificate,
}

impl DbKey {
    /// A key of its own, its certificate's subject `name`.
    fn made(name: &str) -> Self {
        let key = PrivateKey::made(KeyKind::SecureBootDb)
            .unwrap_or_else(|error| panic!("a db key: {}", atomos_error::said(&error)));
        // From 2026-01-01.
        let certificate = certified(&key, name, 1_767_225_600);
        Self { key, certificate }
    }

    /// Its certificate made anew from `from` under the same subject and
    /// key, as a certificate is renewed under its key: one that issued the
    /// first as much as the first issued itself, which a firmware's chain
    /// may end at.
    ///
    /// # Panics
    ///
    /// Where its certificate names no subject, or OpenSSL would not make
    /// the new one.
    #[must_use]
    pub fn renewed(&self, from: i64) -> Certificate {
        let name = self
            .certificate
            .subject_common_name()
            .expect("a db key's certificate names its subject");
        certified(&self.key, &name, from)
    }

    /// Its certificate, in PEM: as an image names its project's
    /// (`atomos_image::admission::SIGNERS`).
    ///
    /// # Panics
    ///
    /// Where OpenSSL would not write it.
    #[must_use]
    pub fn pem(&self) -> String {
        self.certificate
            .pem()
            .unwrap_or_else(|error| panic!("PEM: {}", atomos_error::said(&error)))
    }
}

/// `key`'s certificate, signed by itself, its subject `name`: by a Secure
/// Boot signer's profile (decision 0346), from `from` for no end, as a
/// project's, whose certificate never expires (RFC 5280's latest time).
fn certified(key: &PrivateKey, name: &str, from: i64) -> Certificate {
    let public = key.public().expect("its public half");
    atomos_pki::profile::issue(
        &atomos_pki::profile::Profile::SecureBootSigner { name },
        &public,
        Issuer::Itself(key),
        from,
        253_402_300_799,
    )
    .expect("its certificate")
}

/// The project's db key, the same for every test of a program.
pub static PROJECT: LazyLock<DbKey> = LazyLock::new(|| DbKey::made("atomos test project db"));

/// Another project's db key.
pub static ANOTHER: LazyLock<DbKey> = LazyLock::new(|| DbKey::made("atomos another project db"));

/// The project's next db key, which a running image may name beside
/// [`PROJECT`]'s (roadmap M8.51, item 5).
pub static NEXT: LazyLock<DbKey> = LazyLock::new(|| DbKey::made("atomos test project db next"));

#[cfg(test)]
mod tests {
    use super::{ANOTHER, NEXT, PROJECT};

    #[test]
    fn each_key_is_its_certificate_s_and_no_other_s() {
        // Oracle: OpenSSL's own comparison of a public half with a key.
        for (key, others) in [
            (&*PROJECT, [&*ANOTHER, &*NEXT]),
            (&*ANOTHER, [&*PROJECT, &*NEXT]),
            (&*NEXT, [&*PROJECT, &*ANOTHER]),
        ] {
            assert!(key.certificate.certifies(&key.key));
            for other in others {
                assert!(!other.certificate.certifies(&key.key));
            }
            assert!(key.pem().starts_with("-----BEGIN CERTIFICATE-----\n"));
        }
    }

    #[test]
    fn a_renewed_certificate_is_another_of_the_same_key_and_name_and_issued_the_first() {
        // Oracle: OpenSSL's check of an issuer's name and signature.
        let renewed = PROJECT.renewed(1_798_761_600);
        assert!(renewed.certifies(&PROJECT.key));
        assert_eq!(
            renewed.subject_common_name(),
            PROJECT.certificate.subject_common_name()
        );
        assert_ne!(renewed.der().ok(), PROJECT.certificate.der().ok());
        assert_eq!(PROJECT.certificate.signed_by(&renewed).ok(), Some(true));
        assert_eq!(ANOTHER.certificate.signed_by(&renewed).ok(), Some(false));
    }
}
