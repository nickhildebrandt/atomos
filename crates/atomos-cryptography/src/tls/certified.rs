// SPDX-License-Identifier: Apache-2.0

//! The certificate a client presents in mutual TLS, and its key: a chain
//! an authority issued -- the client's own certificate first, then each
//! intermediate above it -- and the private key the first certifies, read
//! from PEM. A [`super::Client`] made with one
//! ([`super::Client::trusting_only_presenting`]) shows it to every server that
//! asks for a certificate (RFC 9846 section 4.5.1), and a server that asks
//! for one -- a [`super::Server`] a test stands up with
//! [`super::Server::presenting_and_asking`] -- admits the client by it.
//!
//! The key is OpenSSL's from the moment it is read, never copied out and
//! never printed: OpenSSL wipes it when it goes.

use std::fmt;

use atomos_openssl::asn1::Asn1Time;
use atomos_openssl::error::ErrorStack;
use atomos_openssl::pkey::{PKey, Private};
use atomos_openssl::ssl::SslContextBuilder;
use atomos_openssl::x509::X509;

use super::{Error, unmade};

/// A client's certificate chain and the private key its first certificate
/// certifies: what a client presents where a server asks it for a
/// certificate. It says nothing of itself when it is printed.
pub struct Certified {
    certificate: X509,
    chain: Vec<X509>,
    key: Key,
    ends: i64,
}

/// The key a client's certificate certifies: read into OpenSSL, or held
/// elsewhere and signing through its holder.
enum Key {
    /// Read from PEM, OpenSSL's.
    Held(PKey<Private>),
    /// A forwarding key, of a TLS client's use.
    Forwarded(super::forwarding::ForwardingKey),
}

impl fmt::Debug for Certified {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_struct("Certified").finish_non_exhaustive()
    }
}

impl Certified {
    /// The chain `certificates` holds -- PEM, the client's own certificate
    /// first, then each intermediate above it, as an authority hands them
    /// out -- and the private key `key` holds, PEM, unencrypted: a key
    /// under a passphrase is refused rather than asked for one on a
    /// terminal nobody watches.
    ///
    /// # Errors
    ///
    /// [`Error::Uncertified`] where `certificates` holds no certificate,
    /// [`Error::Unmade`] where OpenSSL cannot read one it holds,
    /// [`Error::Unread`] where `key` holds no private key OpenSSL reads,
    /// [`Error::Mismatched`] where the key is not the one the first
    /// certificate certifies, and [`Error::Unmade`] where OpenSSL cannot
    /// tell when the first ends.
    pub fn read(certificates: &[u8], key: &atomos_secret::Bytes) -> Result<Self, Error> {
        let mut chain = X509::stack_from_pem(certificates)
            .map_err(unmade)?
            .into_iter();
        let certificate = chain.next().ok_or(Error::Uncertified)?;
        // An encrypted key is refused, never asked a passphrase for.
        let key = PKey::private_key_from_pem(key.expose_secret())
            .map_err(|error| Error::Unread { why: error.into() })?;
        let certified = certificate
            .public_key()
            .is_ok_and(|public| public.public_eq(&key));
        if !certified {
            return Err(Error::Mismatched);
        }
        Self::of(certificate, chain.collect(), Key::Held(key))
    }

    /// The chain `certificates` holds -- PEM, as [`Certified::read`] reads
    /// it -- and `key`, a forwarding key of a TLS client's use, which signs
    /// through its holder: what a client shows whose key is never in its
    /// process.
    ///
    /// # Errors
    ///
    /// [`Error::Uncertified`] where `certificates` holds no certificate,
    /// [`Error::Unmade`] where OpenSSL cannot read one it holds, and
    /// [`Error::Mismatched`] where `key` is not the one the first
    /// certificate certifies, or is no TLS 1.3 client's.
    pub fn forwarding(
        certificates: &[u8],
        key: super::forwarding::ForwardingKey,
    ) -> Result<Self, Error> {
        use super::forwarding::{Role, Usage};
        let mut chain = X509::stack_from_pem(certificates)
            .map_err(unmade)?
            .into_iter();
        let certificate = chain.next().ok_or(Error::Uncertified)?;
        let certified = *key.usage() == Usage::Tls13(Role::Client)
            && certificate
                .public_key()
                .is_ok_and(|public| key.forwarded().public_eq(&public));
        if !certified {
            return Err(Error::Mismatched);
        }
        Self::of(certificate, chain.collect(), Key::Forwarded(key))
    }

    /// `certificate`, `chain` above it, and its `key`.
    fn of(certificate: X509, chain: Vec<X509>, key: Key) -> Result<Self, Error> {
        let difference = Asn1Time::from_unix(0)
            .and_then(|epoch| epoch.diff(certificate.not_after()))
            .map_err(unmade)?;
        Ok(Self {
            certificate,
            chain,
            key,
            ends: i64::from(difference.days) * 24 * 60 * 60 + i64::from(difference.secs),
        })
    }

    /// When the client's own certificate ends (`notAfter`), in seconds
    /// since 1970, as it was read: what a client says of the certificate
    /// it shows, so that one near its end is noticed before a server
    /// refuses it.
    #[must_use]
    pub fn ends(&self) -> i64 {
        self.ends
    }

    /// `builder` presenting it: the client's certificate, each certificate
    /// above it in the chain, and its key.
    pub(super) fn presented(&self, builder: &mut SslContextBuilder) -> Result<(), ErrorStack> {
        builder.set_certificate(&self.certificate)?;
        for above in &self.chain {
            builder.add_extra_chain_cert(above.clone())?;
        }
        match &self.key {
            Key::Held(key) => builder.set_private_key(key),
            Key::Forwarded(key) => builder.set_forwarded_key(key.forwarded()),
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_openssl::pkey::PKey;
    use atomos_openssl::symm::Cipher;

    use super::super::Error;
    use super::super::tests::{certificates, directory};
    use super::Certified;

    /// The files `certificate` and `key` that [`certificates`] made in
    /// `at`, read as a client reads them.
    fn read(at: &std::path::Path, certificate: &str, key: &str) -> Result<Certified, Error> {
        Certified::read(
            &std::fs::read(at.join(certificate)).expect("the certificate"),
            &atomos_secret::bytes(&std::fs::read(at.join(key)).expect("the key")),
        )
    }

    #[test]
    fn a_certificate_and_its_own_key_are_read_and_say_nothing_of_themselves() {
        let temporary = directory("certified");
        let at = temporary.path();
        certificates(at, "shipper.test");
        let certified = read(at, "server.crt", "server.key").expect("read");
        assert_eq!(format!("{certified:?}"), "Certified { .. }");
        // Issued for the two days the test's authority issues for, from
        // when it was made: it ends two days on, less the time since.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs();
        let lifetime = certified.ends() - i64::try_from(now).expect("seconds");
        let days = 2 * 24 * 60 * 60;
        assert!((days - 120..=days).contains(&lifetime), "{lifetime}");
        assert_eq!(certified.chain.len(), 0);
        // The root after it: the chain above the client's own certificate.
        let chain = [
            std::fs::read(at.join("server.crt")).expect("the certificate"),
            std::fs::read(at.join("root.crt")).expect("the root"),
        ]
        .concat();
        let key = atomos_secret::bytes(&std::fs::read(at.join("server.key")).expect("the key"));
        let certified = Certified::read(&chain, &key).expect("read");
        assert_eq!(certified.chain.len(), 1);
        assert_eq!(
            certified.chain[0].to_pem().expect("PEM"),
            std::fs::read(at.join("root.crt")).expect("the root")
        );
    }

    #[test]
    fn pem_without_a_certificate_or_with_an_unreadable_one_is_refused() {
        let temporary = directory("uncertified");
        let at = temporary.path();
        certificates(at, "shipper.test");
        let key = atomos_secret::bytes(&std::fs::read(at.join("server.key")).expect("the key"));
        let refused = Certified::read(b"", &key).map(|_| ()).expect_err("refused");
        assert!(matches!(refused, Error::Uncertified), "{refused:?}");
        assert_eq!(
            refused.to_string(),
            "the PEM given for a client's certificate holds none"
        );
        let refused = Certified::read(b"-----BEGIN CERTIFICATE-----\nAAAA\n", &key)
            .map(|_| ())
            .expect_err("refused");
        assert!(matches!(refused, Error::Unmade { .. }), "{refused:?}");
    }

    #[test]
    fn a_key_openssl_cannot_read_or_one_under_a_passphrase_is_refused_unprinted() {
        let temporary = directory("unread");
        let at = temporary.path();
        certificates(at, "shipper.test");
        let certificate = std::fs::read(at.join("server.crt")).expect("the certificate");
        let refused = Certified::read(&certificate, &atomos_secret::bytes(b"no key at all"))
            .map(|_| ())
            .expect_err("refused");
        assert!(matches!(refused, Error::Unread { .. }), "{refused:?}");
        let said = refused.to_string();
        assert!(
            said.starts_with("the client's key is none OpenSSL reads: "),
            "{said}"
        );
        assert!(!said.contains("no key at all"), "{said}");
        // Under a passphrase: refused, and nobody asked for it.
        let key = PKey::private_key_from_pem(&std::fs::read(at.join("server.key")).expect("key"))
            .expect("the key");
        let locked = key
            .private_key_to_pem_pkcs8_passphrase(
                Cipher::aes_256_cbc().expect("AES-256-CBC"),
                b"a passphrase",
            )
            .expect("encrypted");
        let refused = Certified::read(&certificate, &atomos_secret::bytes(&locked))
            .map(|_| ())
            .expect_err("refused");
        assert!(matches!(refused, Error::Unread { .. }), "{refused:?}");
    }

    #[test]
    fn a_key_that_is_not_the_certificate_s_is_refused() {
        let temporary = directory("mismatched");
        let at = temporary.path();
        certificates(at, "shipper.test");
        // The root's key, beside the client's certificate.
        let refused = read(at, "server.crt", "root.key")
            .map(|_| ())
            .expect_err("refused");
        assert!(matches!(refused, Error::Mismatched), "{refused:?}");
        assert_eq!(
            refused.to_string(),
            "the client's key is not the one its certificate certifies"
        );
    }
}
