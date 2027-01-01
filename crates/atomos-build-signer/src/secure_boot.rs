// SPDX-License-Identifier: Apache-2.0

//! The Secure Boot db key (Q-137, Q-405, decision 0037): read, or made for a
//! project or a test run, checked against its certificate, and signing what
//! a build asks of it -- a UKI's Authenticode, over the signed attributes
//! built here from the image's digest worked out here, and a kernel module,
//! hashed here.
//!
//! What is decided here:
//!
//! - **RSA with SHA-256, PKCS #1 v1.5**, which every firmware verifies; the
//!   key is the operator's, handed in as PKCS #8.
//! - **The certificate checked against the key** before anything is signed:
//!   a key and a certificate that are not each other's make a signature no
//!   firmware believes, discovered only at a boot that does not happen.
//! - **Nothing signed that was not hashed here** (the coordinator's ruling
//!   1 on the enginesigning review): the signer is handed the UKI or the
//!   module itself, whole. Of a UKI -- a PE image carrying no signature yet
//!   -- it works out the Authenticode digest
//!   ([`atomos_image::signed_data::authenticode_hash`]) and builds the
//!   signed attributes that name it
//!   ([`atomos_image::signed_data::Signatory::authenticode_message`]): the
//!   key signs the SHA-256 of a structure it built itself, of an image it
//!   read itself. A kernel module's signature carries no signed attributes
//!   -- the kernel refuses one that does -- so the signer holds the module
//!   to an unsigned ELF relocatable object of x86-64 and hashes it itself:
//!   what begins as an image's signed attributes do (DER) is no module.

#![expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]

use atomos_cryptography::Refused;
use atomos_cryptography::certificate::{Certificate, Issuer};
use atomos_cryptography::key::{Kind, PrivateKey};
use atomos_cryptography::policy::keys::KeyKind;
use atomos_error::said;
use atomos_image::signed_data::{self, Signatory};

atomos_error::error! {
    /// What could not be signed, or signed with.
    #[derive(Debug)]
    pub enum Error {
        /// The key or the certificate is not one.
        #[error("secure boot: {what}: {why}")]
        Unusable {
            /// Which of the two, and what of it.
            what: &'static str,
            /// What the reader said.
            why: String,
        },

        /// The key is not the certificate's.
        #[error(
            "secure boot: the db key is not the key of the db certificate beside it; a signature \
             made with it is one no firmware that trusts the certificate believes"
        )]
        Mismatched,

        /// The image could not be signed, or the certificate is not one a
        /// signature names.
        #[error(transparent)]
        Signature(#[from] signed_data::Error),

        /// A key -- a project's, or a test run's -- could not be made, or could
        /// not sign: what OpenSSL said, as words (decision 0074).
        #[error("secure boot: a key could not be made or used")]
        Unmade(#[from] Refused),

        /// The signer's certificate could not be made by its profile (decision
        /// 0346).
        #[error("secure boot: the signer's certificate could not be made")]
        Uncertified(#[from] atomos_pki::profile::Unissued),

        /// What is to be signed as a kernel module is no relocatable object of
        /// x86-64.
        #[error(
            "secure boot: what is to be signed as a kernel module is no ELF relocatable object of x86-64"
        )]
        NotAModule(#[source] atomos_elf::Error),

        /// The module carries a signature already.
        #[error("secure boot: the module carries a signature already")]
        SignedAlready,
    }
}

/// `e_machine` of x86-64 (`EM_X86_64`), the machine every module atomos
/// builds is for.
const EM_X86_64: u16 = 62;

/// What a signed module ends with (the kernel's `MODULE_SIG_STRING`).
const SIGNED: &[u8] = b"~Module signature appended~\n";

/// A day, in seconds.
const DAY: i64 = 86_400;

/// The latest time a certificate can name: RFC 5280's (4.1.2.5) for one with
/// no expiry of its own. Firmware compares no time with a db certificate --
/// it has no clock it trusts -- so a db certificate that expired would only
/// mislead whoever reads it. `99991231235959Z`, in seconds since 1970.
const NEVER: i64 = 253_402_300_799;

/// A project's db key and its certificate (Q-405): RSA-2048 (Q-202),
/// self-signed and named after `project`, its serial drawn at random, valid
/// from now on with no expiry (RFC 5280's latest time). The key as PKCS #8,
/// both in PEM: what [`DbKey::new`] reads.
///
/// # Errors
///
/// [`Error::Unmade`] where OpenSSL could not make it.
pub fn made_for_a_project(project: &str) -> Result<(atomos_secret::SecretString, String), Error> {
    let (key, certificate) = made(&format!("atomos {project} db"), |_| NEVER)?;
    Ok((key.pem()?, certificate.pem()?))
}

/// An RSA-2048 key of the register's db kind and its self-signed
/// certificate, `common_name` its subject and issuer, valid from now until
/// what `until` makes of now, its serial drawn at random: a Secure Boot
/// signer's profile (decision 0346), a leaf, its key's use a digital
/// signature.
fn made(
    common_name: &str,
    until: impl FnOnce(i64) -> i64,
) -> Result<(PrivateKey, Certificate), Error> {
    let key = PrivateKey::made(KeyKind::SecureBootDb)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        });
    let certificate = atomos_pki::profile::issue(
        &atomos_pki::profile::Profile::SecureBootSigner { name: common_name },
        &key.public()?,
        Issuer::Itself(&key),
        now,
        until(now),
    )?;
    Ok((key, certificate))
}

/// The db key and its certificate, ready to sign with.
pub struct DbKey {
    key: PrivateKey,
    signatory: Signatory,
}

impl std::fmt::Debug for DbKey {
    /// Without the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DbKey")
            .field(
                "certificate",
                &format_args!("{} bytes", self.signatory.certificate().len()),
            )
            .finish_non_exhaustive()
    }
}

impl DbKey {
    /// The db key, as PKCS #8 in PEM, and its certificate, in PEM.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] for a key or certificate that is not one, and
    /// [`Error::Mismatched`] for a key that is not the certificate's.
    pub fn new(key: &str, certificate: &str) -> Result<Self, Error> {
        let unusable = |what: &'static str, why: String| Error::Unusable { what, why };
        match label(key) {
            Some("PRIVATE KEY") => {}
            Some(other) => {
                return Err(unusable(
                    "the db key",
                    format!("a {other} block where a PRIVATE KEY block belongs"),
                ));
            }
            None => return Err(unusable("the db key", "not PEM".to_owned())),
        }
        let key = PrivateKey::read_pem(key.as_bytes()).map_err(|error| {
            unusable("the db key", format!("not a key in PEM: {}", said(&error)))
        })?;
        if !matches!(key.kind(), Some(Kind::Rsa(_))) {
            return Err(unusable(
                "the db key",
                "not an RSA key of 2048, 3072 or 4096 bits and the exponent 65537, which is \
                 what firmware verifies"
                    .to_owned(),
            ));
        }
        let certificate = Certificate::read_pem(certificate.as_bytes()).map_err(|error| {
            unusable(
                "the db certificate",
                format!("not X.509 in PEM: {}", said(&error)),
            )
        })?;
        Self::of(key, &certificate)
    }

    /// A key of a test run's own, which nothing but the firmware of that
    /// run trusts (roadmap M0.47): RSA-2048, as every Secure Boot key here
    /// is (Q-202), its certificate self-signed for a day, its serial drawn
    /// at random, both held in memory alone and gone with the run. What a
    /// test makes of an image is signed with it and never with the db key:
    /// a test image carries a daemon that runs what it is asked, and every
    /// machine that trusts the db key would start one signed with it.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL could not make it.
    pub fn of_a_test_run() -> Result<Self, Error> {
        let (key, certificate) = made("atomos test run", |now| now + DAY)?;
        Self::of(key, &certificate)
    }

    /// The db key and its certificate, checked against each other.
    fn of(key: PrivateKey, certificate: &Certificate) -> Result<Self, Error> {
        let signatory = Signatory::of(certificate)?;
        if !signatory.signs_with(&key) {
            return Err(Error::Mismatched);
        }
        Ok(Self { key, signatory })
    }

    /// Its certificate, in DER: what a firmware's db enrols to believe what
    /// this signs (roadmap M0.47), and what a build is answered.
    #[must_use]
    pub fn certificate(&self) -> &[u8] {
        self.signatory.certificate()
    }

    /// Its certificate, in PEM.
    #[must_use]
    pub fn certificate_pem(&self) -> &str {
        self.signatory.pem()
    }

    /// `image`, signed whole: for a holder of the key, as a test that lays
    /// a signed image of its own is -- a build asks its signer for
    /// [`Self::sign_authenticode`] and lays the signature itself.
    ///
    /// # Errors
    ///
    /// [`Error::Signature`] for an image the signature cannot be put in, or
    /// a key that cannot sign.
    pub fn sign(&self, image: Vec<u8>) -> Result<Vec<u8>, Error> {
        Ok(self.signatory.signed(image, &self.key)?)
    }

    /// The signature of `image`, a whole UKI carrying no signature yet, as
    /// Authenticode has it: the image's digest worked out here, over the
    /// ranges [`atomos_image::authenticode`] names, and the SHA-256 of the
    /// signed attributes built here, which name that digest as
    /// Authenticode's `SpcIndirectDataContent`, signed. No digest a caller
    /// made is signed (the coordinator's ruling 1 on the enginesigning
    /// review).
    ///
    /// # Errors
    ///
    /// [`Error::Signature`] for what is no PE image a signature can cover,
    /// one signed already, or a certificate the policy writes no such
    /// `SignedData` of; [`Error::Unmade`] where the key cannot sign.
    pub fn sign_authenticode(&self, image: Vec<u8>) -> Result<Vec<u8>, Error> {
        let (_, digest) = signed_data::authenticode_hash(image)?;
        let message = self.signatory.authenticode_message(&digest)?;
        Ok(self.key.sign(&message)?)
    }

    /// The signature of `module`, a kernel module as the build made it, as
    /// the kernel's `struct module_signature` carries it after the module
    /// ([decision 0054]): RSA PKCS #1 v1.5 over its SHA-256, which the
    /// signer works out itself -- once the module is shown to be one: an
    /// ELF relocatable object of x86-64, carrying no signature yet. What
    /// else the db key signed this way would be a signature of an image's
    /// signed attributes as much as of a module (the enginesigning review's
    /// finding 1).
    ///
    /// [decision 0054]: ../../../docs/decisions/0054-zfs-the-one-filesystem.md
    ///
    /// # Errors
    ///
    /// [`Error::NotAModule`] for what is no relocatable object of x86-64,
    /// [`Error::SignedAlready`] for a module that carries a signature, and
    /// [`Error::Unmade`] where the key cannot sign.
    pub fn sign_module(&self, module: &[u8]) -> Result<Vec<u8>, Error> {
        atomos_elf::relocatable(module, EM_X86_64).map_err(Error::NotAModule)?;
        if module.ends_with(SIGNED) {
            return Err(Error::SignedAlready);
        }
        Ok(self.key.sign(module)?)
    }
}

/// What a PEM block says it is: the label of its first `BEGIN` line.
fn label(text: &str) -> Option<&str> {
    text.trim_start()
        .strip_prefix("-----BEGIN ")?
        .split_once("-----")
        .map(|(label, _)| label)
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::key::{Kind, PrivateKey};
    use atomos_cryptography::policy::keys::KeyKind;
    use atomos_image::signed_data;

    use super::{DbKey, Error, made, made_for_a_project};

    /// Whether `refused` is [`Error::Unusable`] for `what`, its reason
    /// beginning with `begins` and saying more after it.
    fn unusable(refused: &Error, what: &str, begins: &str) -> bool {
        matches!(
            refused,
            Error::Unusable { what: named, why }
                if *named == what && why.starts_with(begins) && why.len() > begins.len()
        )
    }

    /// A key of a test run's own and its certificate in PEM.
    fn a_test_run_s() -> (PrivateKey, String) {
        let (key, certificate) = made("atomos test run", |now| now + super::DAY).expect("made");
        (key, certificate.pem().expect("PEM"))
    }

    #[test]
    fn a_signer_that_would_end_before_it_begins_is_refused_by_its_profile() {
        // Boundary of a certificate's lifetime (decision 0346): its end a
        // second before its start.
        let refused = made("db", |now| now - 1).map(|_| ()).expect_err("refused");
        assert!(
            matches!(refused, Error::Uncertified(_)),
            "{}",
            atomos_error::said(&refused)
        );
        assert!(
            atomos_error::said(&refused).ends_with("it would end before it begins"),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Verifies: REQ-SIGN-51. Technique: partition. Oracle: specification.
    #[test]
    fn a_key_of_another_kind_or_another_certificate_s_is_refused_before_anything_is_signed() {
        let (key, certificate) = a_test_run_s();
        // An Ed25519 key, which no firmware verifies.
        let ed25519 = PrivateKey::made(KeyKind::probe(Kind::Ed25519)).expect("a key");
        let refused = DbKey::new(ed25519.pem().expect("PEM").expose_secret(), &certificate)
            .map(|_| ())
            .expect_err("refused");
        assert!(
            unusable(&refused, "the db key", "not an RSA key"),
            "{}",
            atomos_error::said(&refused)
        );
        // The key of another run's certificate.
        let (_, other) = a_test_run_s();
        let refused = DbKey::new(key.pem().expect("PEM").expose_secret(), &other)
            .map(|_| ())
            .expect_err("refused");
        assert!(matches!(refused, Error::Mismatched), "{refused:?}");
    }

    /// Verifies: REQ-SIGN-51. Technique: partition. Oracle: specification
    /// (decision 0074: an OpenSSL refusal is said as OpenSSL's words,
    /// beneath what failed).
    #[test]
    fn an_openssl_refusal_is_said_as_its_words_beneath_the_failure() {
        let refused = PrivateKey::read_pem(b"not a key").expect_err("refused");
        let words = atomos_error::said(&refused);
        let error = Error::from(refused);
        assert!(matches!(error, Error::Unmade(_)));
        assert_eq!(
            atomos_error::said(&error),
            format!("secure boot: a key could not be made or used: {words}")
        );
    }

    /// Verifies: REQ-SIGN-51. Technique: syntax. Oracle: specification.
    #[test]
    fn a_key_or_a_certificate_pem_holds_nothing_of_is_refused_saying_what_openssl_said() {
        let (key, certificate) = a_test_run_s();
        let key = key.pem().expect("PEM").expose_secret().to_owned();
        let empty = |label: &str| format!("-----BEGIN {label}-----\nAAAA\n-----END {label}-----\n");
        for (key, certificate, what, says) in [
            (
                empty("PRIVATE KEY"),
                certificate.clone(),
                "the db key",
                "not a key in PEM: ",
            ),
            (
                key,
                empty("CERTIFICATE"),
                "the db certificate",
                "not X.509 in PEM: ",
            ),
        ] {
            let refused = DbKey::new(&key, &certificate)
                .map(|_| ())
                .expect_err("refused");
            // OpenSSL's own words follow: the reason it gave, never empty.
            assert!(
                unusable(&refused, what, says),
                "{}",
                atomos_error::said(&refused)
            );
        }
        let refused = DbKey::new("not pem", &certificate)
            .map(|_| ())
            .expect_err("refused");
        assert!(matches!(
            &refused,
            Error::Unusable { what: "the db key", why } if why == "not PEM"
        ));
        let refused = DbKey::new(&certificate, &certificate)
            .map(|_| ())
            .expect_err("refused");
        assert!(matches!(
            &refused,
            Error::Unusable { what: "the db key", why }
                if why == "a CERTIFICATE block where a PRIVATE KEY block belongs"
        ));
    }

    /// Verifies: REQ-BUILD-785. Technique: metamorphic. Oracle: relation
    /// (RSA PKCS #1 v1.5 is deterministic; `sbverify` holds the image the
    /// signature is laid in, in atomos-engine's tests). A module's
    /// signature is the one the key makes of the module's bytes, and an
    /// image's the one its whole signing lays: of the digest worked out
    /// here of the image handed.
    #[test]
    fn a_signature_is_of_what_was_handed_hashed_here() {
        let key = DbKey::of_a_test_run().expect("a key of the run's own");
        let module = atomos_testkit::machine_code::object_of_64_bits(b"a module");
        assert_eq!(
            key.sign_module(&module).expect("signed"),
            key.key.sign(&module).expect("signed whole")
        );
        // The image's signature over the attributes its digest is named
        // in: the one the image's whole signing lays.
        let image = atomos_testkit::uki::on_systemd_stub("1", b"a key", "an image");
        let (_, digest) = signed_data::authenticode_hash(image.clone()).expect("an image to sign");
        let message = key
            .signatory
            .authenticode_message(&digest)
            .expect("the attributes");
        let signature = key.sign_authenticode(image.clone()).expect("signed");
        assert_eq!(signature, key.key.sign(&message).expect("signed whole"));
        let whole = key.sign(image.clone()).expect("signed whole");
        let (unsigned, _) = signed_data::authenticode_hash(image).expect("an image to sign");
        assert_eq!(
            key.signatory
                .signed_by(unsigned, &digest, &signature)
                .expect("laid"),
            whole
        );
        // Printed, nothing of the key.
        assert!(format!("{key:?}").starts_with("DbKey { certificate: "));
        assert!(
            key.certificate_pem()
                .starts_with("-----BEGIN CERTIFICATE-----")
        );
    }

    /// Verifies: REQ-SIGN-51. Technique: example. Oracle: specification
    /// (the one key maker of a project's db key, bootkeysets1). The key and
    /// certificate a project's own are made for are a db key's, its
    /// certificate naming the project.
    #[test]
    fn a_project_s_db_key_is_made_as_a_db_key_reads_it() {
        let (key, certificate) = made_for_a_project("test").expect("made");
        let db = DbKey::new(key.expose_secret(), &certificate).expect("a db key");
        assert_eq!(db.certificate_pem(), certificate);
        let read =
            atomos_cryptography::certificate::Certificate::read_der(db.certificate()).expect("DER");
        assert_eq!(
            read.subject_common_name().as_deref(),
            Some("atomos test db")
        );
    }

    /// Verifies: REQ-BUILD-785. Technique: partition, fault-injection.
    /// Oracle: specification (the coordinator's ruling 1 on the
    /// enginesigning review). The db key signs as a module only an unsigned
    /// relocatable object of x86-64: an image's signed attributes, what a
    /// process that can ask the signer would have it sign to make an image
    /// firmware believes, are no module; nor is a program, an object of
    /// another machine, or a module signed already.
    #[test]
    fn only_an_unsigned_relocatable_object_is_signed_as_a_module() {
        let key = DbKey::of_a_test_run().expect("a key of the run's own");
        let attributes = key
            .signatory
            .authenticode_message(&[3; 32])
            .expect("an image's signed attributes");
        let program = atomos_testkit::machine_code::program_of_64_bits(&[0xc3]);
        let mut arm = atomos_testkit::machine_code::object_of_64_bits(b"a module");
        // `e_machine`: EM_AARCH64.
        *arm.get_mut(0x12).expect("an ELF header") = 0xb7;
        for refused in [attributes, program, arm, b"\x7fELF a module".to_vec()] {
            let refused = key.sign_module(&refused).map(|_| ()).expect_err("refused");
            assert!(matches!(refused, Error::NotAModule(_)), "{refused:?}");
        }
        let mut signed = atomos_testkit::machine_code::object_of_64_bits(b"a module");
        signed.extend_from_slice(super::SIGNED);
        assert!(matches!(
            key.sign_module(&signed),
            Err(Error::SignedAlready)
        ));
    }

    /// Verifies: REQ-SIGN-51, REQ-BUILD-785. Technique: partition. Oracle:
    /// specification (the coordinator's ruling 1 on the enginesigning
    /// review). What is no PE image is signed by no db key, whole or asked
    /// by a build: refused as a signature that cannot be put in it -- what
    /// was a digest of 32 bytes among it -- and so is an image signed
    /// already, which a UKI is made unsigned to be signed once.
    #[test]
    fn what_is_no_image_is_refused_a_signature() {
        let key = DbKey::of_a_test_run().expect("a key of the run's own");
        let refused = key.sign(b"MZ, but no PE".to_vec()).expect_err("refused");
        assert!(matches!(refused, Error::Signature(_)), "{refused:?}");
        for handed in [b"MZ, but no PE".to_vec(), vec![3; 32]] {
            let refused = key.sign_authenticode(handed).expect_err("refused");
            assert!(
                matches!(
                    refused,
                    Error::Signature(signed_data::Error::Image(
                        atomos_image::authenticode::Error::NotAnImage(_)
                    ))
                ),
                "{refused:?}"
            );
        }
        let image = atomos_testkit::uki::on_systemd_stub("1", b"a key", "an image");
        let signed = key.sign(image).expect("signed whole");
        let refused = key.sign_authenticode(signed).expect_err("refused");
        assert!(
            matches!(
                refused,
                Error::Signature(signed_data::Error::Image(
                    atomos_image::authenticode::Error::Signed
                ))
            ),
            "{refused:?}"
        );
    }
}
