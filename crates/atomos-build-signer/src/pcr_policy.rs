// SPDX-License-Identifier: Apache-2.0

//! A machine's two PCR policy keys (roadmap M8.13, [decision 0065] as
//! amended): read, or made for a machine or a test run, held to what every
//! TPM loads, and each signing the policy of what PCR 11 will hold in its
//! own phase of an image a build hands over whole: what the stub will
//! measure worked out here ([`atomos_image::pcr::measured`]), the phase's
//! words measured after it ([`atomos_image::pcr::after`]), and its policy
//! too ([`atomos_image::pcr::policy`]) -- no value a caller made is signed
//! (the coordinator's ruling 1 on the enginesigning review).
//!
//! What is decided here:
//!
//! - **Two keys, one phase each**: the first signs PCR 11 as the stub
//!   leaves it, where the vault's seal opens; the second signs it in the
//!   `ready` phase alone ([`Phase`]), where a person's wraps open. Neither
//!   key's policy holds in the other's phase, and one key is never both
//!   ([`Error::Shared`]).
//! - **The image names the keys it is signed with**: the first in
//!   `.pcrpkey`, the `ready` phase's in an archive of its own at the end of
//!   its initramfs ([`atomos_image::pcr::laid`]); each key signs only an
//!   image that names it.
//!
//! - **A machine's own key**, never the db key, which every machine of a
//!   project shares: an image another machine of the project signed would
//!   open what this one sealed.
//! - **RSA-2048 with the exponent 65537, PKCS #1 v1.5 over SHA-256** of the
//!   policy: systemd 257 hands the TPM an RSASSA signature over SHA-256 and
//!   no other kind (`tpm2_policy_authorize`), so no elliptic curve; and
//!   RSA-2048 with that exponent is the one RSA key the PC Client TPM profile
//!   has every TPM load -- 3072 bits is optional there, and a machine whose
//!   TPM does not load the key opens nothing. Q-202's exception, with this
//!   reason. The scheme is deterministic too, so the same image is signed
//!   into the same bytes (§13).
//!
//! [decision 0065]: ../../../docs/decisions/0065-the-signed-pcr-policy.md

#![expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]

use atomos_cryptography::Refused;
use atomos_cryptography::key::PrivateKey;
use atomos_cryptography::policy::keys::KeyKind;
use atomos_image::pcr::{self, Phase};
use atomos_image::uki::{self, Section};

atomos_error::error! {
    /// What could not be signed, or signed with.
    #[derive(Debug)]
    pub enum Error {
        /// The key is not one a TPM loads.
        #[error("the PCR policy key is not usable: {why}")]
        Unusable {
            /// What is wrong with it.
            why: String,
        },

        /// OpenSSL could not make, write or use the key: what it said, as
        /// words (decision 0074), never an object of its own that could say
        /// more.
        #[error("the PCR policy key could not be made, written or used")]
        Unmade(#[from] Refused),

        /// The image names another key in its `.pcrpkey`, or none.
        #[error(
            "the image names another PCR policy key in its .pcrpkey, or none: a policy signed with \
             this one for it is one no machine checks"
        )]
        Unnamed,

        /// The image's initramfs does not end with the archive that carries
        /// the `ready` phase's key ([`atomos_image::pcr::laid`]).
        #[error(
            "the image's initramfs does not end with the public half of the `ready` phase's PCR \
             policy key it is signed with: a policy nothing on the machine would be sealed to"
        )]
        Unlaid,

        /// One key given as both: its policy would hold in either phase.
        #[error(
            "the `ready` phase's PCR policy key is the first PCR policy key: a key of its own signs \
             the `ready` phase, or what is sealed to the one phase opens in the other"
        )]
        Shared,

        /// The archive that carries the `ready` phase's key could not be
        /// written.
        #[error("the archive of the `ready` phase's PCR policy key")]
        Laid(#[from] atomos_image::initramfs::Error),

        /// What PCR 11 will hold of the image could not be worked out.
        #[error(transparent)]
        Measured(#[from] pcr::Error),
    }
}

/// The key a machine's images sign their PCR policy with: RSA-2048, its
/// exponent 65537.
pub struct PolicyKey {
    key: PrivateKey,
    /// Its public half as `.pcrpkey` carries it: [`PolicyKey::public_pem`].
    public: Vec<u8>,
    /// What systemd names it by: [`PolicyKey::fingerprint`].
    fingerprint: [u8; 32],
}

impl std::fmt::Debug for PolicyKey {
    /// Without the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("PolicyKey").finish_non_exhaustive()
    }
}

impl PolicyKey {
    /// The key, as PKCS #8 in PEM.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] for what is no private key, a key of another
    /// kind, or an RSA key of another size or exponent: every TPM loads
    /// RSA-2048 with the exponent 65537.
    pub fn new(pem: &str) -> Result<Self, Error> {
        let key = PrivateKey::read_pem(pem.as_bytes()).map_err(|error| Error::Unusable {
            why: format!(
                "it is not a private key in PEM: {}",
                atomos_error::said(&error)
            ),
        })?;
        Self::checked(key)
    }

    /// `key`, where it is RSA-2048 with the exponent 65537, with what
    /// systemd names it by.
    fn checked(key: PrivateKey) -> Result<Self, Error> {
        let public = key.public()?;
        let (modulus, exponent) =
            atomos_signer::protocol::loadable_by_every_tpm(&public).map_err(|unloadable| {
                Error::Unusable {
                    why: atomos_error::said(&unloadable),
                }
            })?;
        Ok(Self {
            public: public.pem()?.into_bytes(),
            key,
            fingerprint: atomos_cryptography::public_key::rsa_fingerprint(&modulus, &exponent),
        })
    }

    /// A key nobody has seen: what a machine's first build makes.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL cannot make one.
    pub fn generate() -> Result<Self, Error> {
        Self::checked(PrivateKey::made(KeyKind::PcrPolicy)?)
    }

    /// The key as PKCS #8 in PEM: what is kept, and [`Self::new`] reads.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL cannot write it.
    pub fn private_pem(&self) -> Result<atomos_secret::SecretString, Error> {
        Ok(self.key.pem()?)
    }

    /// The public half, as `SubjectPublicKeyInfo` in PEM: what `.pcrpkey`
    /// carries, and a machine seals its secrets to.
    ///
    /// # Errors
    ///
    /// None: it is written when the key is read or made.
    pub fn public_pem(&self) -> Result<Vec<u8>, Error> {
        Ok(self.public.clone())
    }

    /// What systemd names the key by: SHA-256 of its public half as PKCS #1
    /// writes it.
    ///
    /// # Errors
    ///
    /// None: the digest is taken when the key is read or made.
    pub fn fingerprint(&self) -> Result<[u8; 32], Error> {
        Ok(self.fingerprint)
    }

    /// The signature of the policy under which PCR 11 holds, in the
    /// SHA-256 bank, what `image` -- a whole UKI that names this key in its
    /// `.pcrpkey` -- will have it hold: measured here as systemd 257's stub
    /// measures it ([`atomos_image::pcr::measured`]), TPM2's `PolicyPCR`
    /// digest of that worked out here ([`atomos_image::pcr::policy`]), and
    /// signed: what `.pcrsig` carries for the image.
    ///
    /// # Errors
    ///
    /// [`Error::Unnamed`] for an image that names another key or none,
    /// [`Error::Measured`] for one whose PCR 11 cannot be worked out, and
    /// [`Error::Unmade`] where OpenSSL cannot sign.
    pub fn sign_policy(&self, image: &[u8]) -> Result<Vec<u8>, Error> {
        match uki::carried(image, Section::PcrPublicKey) {
            Ok(named) if named == self.public.as_slice() => {}
            Ok(_) | Err(uki::Error::Missing(_)) => return Err(Error::Unnamed),
            Err(unread) => return Err(pcr::Error::Uki(unread).into()),
        }
        let value = pcr::measured(image, pcr::SYSTEM_PROFILE)?;
        self.approved(&value, Phase::Moment.path())
    }

    /// The signature of the policy under which PCR 11 holds, in the
    /// SHA-256 bank, what `image` -- a whole UKI whose initramfs ends with
    /// the archive of this key, the `ready` phase's ([`atomos_image::pcr::laid`])
    /// -- will have it hold once the phase's words are measured after the
    /// stub: `sysinit` and `ready`, headed by `atomos-pools` where `pools`
    /// says the machine's barrier measures it ([`pcr::POOLS_READY_PATH`]).
    /// Measured and worked out here, as [`Self::sign_policy`] is.
    ///
    /// # Errors
    ///
    /// [`Error::Unlaid`] for an image whose initramfs does not end with this
    /// key's archive, [`Error::Measured`] for one whose PCR 11 cannot be
    /// worked out, [`Error::Laid`] where the archive cannot be written, and
    /// [`Error::Unmade`] where OpenSSL cannot sign.
    pub fn sign_ready_policy(&self, image: &[u8], pools: bool) -> Result<Vec<u8>, Error> {
        let initrd = uki::carried(image, Section::Initrd).map_err(pcr::Error::Uki)?;
        if !initrd.ends_with(&pcr::laid(self.public.clone())?) {
            return Err(Error::Unlaid);
        }
        let value = pcr::measured(image, pcr::SYSTEM_PROFILE)?;
        self.approved(&value, pcr::ready_path(pools))
    }

    /// The policy of PCR 11 once the words of `path` are measured into it,
    /// `measured` being its value as the stub leaves it, signed with this
    /// key: RSA PKCS #1 v1.5 over SHA-256, the scheme of the key's kind.
    fn approved(&self, measured: &[u8; 32], path: &[&str]) -> Result<Vec<u8>, Error> {
        Ok(self.key.sign(&pcr::policy(&pcr::after(measured, path)))?)
    }
}

/// The two keys a machine's images sign their PCR policy with, one for each
/// [`Phase`]: the first, whose public half `.pcrpkey` carries and the
/// vault's seal is sealed to, for PCR 11 as the stub leaves it; and the
/// `ready` phase's, which a person's wraps are sealed to. Two keys, never
/// one twice.
#[derive(Debug)]
pub struct PolicyKeys {
    /// The first key: [`Phase::Moment`]'s.
    moment: PolicyKey,
    /// The `ready` phase's key: [`Phase::Ready`]'s.
    ready: PolicyKey,
}

impl PolicyKeys {
    /// `moment`, the first key, and `ready`, the `ready` phase's.
    ///
    /// # Errors
    ///
    /// [`Error::Shared`] where they are one key: its policy would hold in
    /// both phases.
    pub fn new(moment: PolicyKey, ready: PolicyKey) -> Result<Self, Error> {
        if moment.fingerprint == ready.fingerprint {
            return Err(Error::Shared);
        }
        Ok(Self { moment, ready })
    }

    /// Two keys nobody has seen: what a test signs with, a run's own.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL cannot make one.
    pub fn generate() -> Result<Self, Error> {
        Self::new(PolicyKey::generate()?, PolicyKey::generate()?)
    }

    /// The key that signs `phase`.
    #[must_use]
    pub fn key(&self, phase: Phase) -> &PolicyKey {
        match phase {
            Phase::Moment => &self.moment,
            Phase::Ready => &self.ready,
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::key::{Kind, PrivateKey, PublicKey, RsaBits};
    use atomos_cryptography::policy::keys::KeyKind;
    use atomos_image::pcr::{self, Phase};
    use atomos_signer::protocol::{EXPONENT, KEY_BITS};
    use proptest::prelude::*;

    use super::{Error, PolicyKey, PolicyKeys};

    /// One pair of keys for the module's tests: RSA keys are slow to make.
    fn keys() -> &'static PolicyKeys {
        static KEYS: std::sync::OnceLock<PolicyKeys> = std::sync::OnceLock::new();
        KEYS.get_or_init(|| PolicyKeys::generate().expect("two keys"))
    }

    /// The public half of `phase`'s key, as OpenSSL reads it.
    fn public(phase: Phase) -> PublicKey {
        PublicKey::read_pem(&keys().key(phase).public_pem().expect("public")).expect("SPKI")
    }

    /// Verifies: REQ-BOOT-262. Technique: partition. Oracle: specification.
    #[test]
    fn one_key_is_never_both_phases_keys() {
        // Breaker of the property below: one key given for both phases
        // would sign a policy each phase's PolicyAuthorize takes. Refused
        // where the pair is made, by its fingerprint, whatever else differs.
        let key = PolicyKey::generate().expect("a key");
        let again = PolicyKey::new(key.private_pem().expect("kept").expose_secret()).expect("read");
        let error = PolicyKeys::new(key, again).expect_err("one key twice");
        assert!(matches!(error, Error::Shared));
        assert_eq!(
            atomos_error::said(&error),
            "the `ready` phase's PCR policy key is the first PCR policy key: a key of its own signs \
             the `ready` phase, or what is sealed to the one phase opens in the other"
        );
        // Two keys made are a pair, each phase its own.
        let pair = PolicyKeys::generate().expect("two keys");
        assert_ne!(
            pair.key(Phase::Moment).fingerprint().expect("a print"),
            pair.key(Phase::Ready).fingerprint().expect("a print")
        );
        // Printed, nothing of either key.
        assert_eq!(
            format!("{pair:?}"),
            "PolicyKeys { moment: PolicyKey { .. }, ready: PolicyKey { .. } }"
        );
    }

    /// Verifies: REQ-BOOT-262, REQ-BOOT-124. Technique: partition -- a
    /// machine whose barrier measures `atomos-pools` before any pool is
    /// read, and one without. Oracle: specification (decision 0065 as
    /// amended 2026-12-29 and 2026-12-30: that word heads the path the
    /// `ready` phase's key signs, and the first key's moment ends before
    /// any word either way).
    #[test]
    fn the_ready_key_signs_after_the_pools_word_where_the_barrier_measures_it() {
        assert_eq!(pcr::POOLS_READY_PATH[1..], pcr::READY_PATH);
        assert_eq!(pcr::ready_path(true), pcr::POOLS_READY_PATH);
        assert_eq!(pcr::ready_path(false), pcr::READY_PATH);
        let measured = [7u8; 32];
        let ready = keys().key(Phase::Ready);
        let pooled = ready
            .approved(&measured, pcr::ready_path(true))
            .expect("signed");
        let policy = |path: &[&str]| pcr::policy(&pcr::after(&measured, path));
        assert!(public(Phase::Ready).verify(&policy(&pcr::POOLS_READY_PATH), &pooled));
        // Signed without the word, the policy would be one PCR 11 never
        // holds on that machine.
        assert!(!public(Phase::Ready).verify(&policy(&pcr::READY_PATH), &pooled));
        let unpooled = ready
            .approved(&measured, pcr::ready_path(false))
            .expect("signed");
        assert!(public(Phase::Ready).verify(&policy(&pcr::READY_PATH), &unpooled));
    }

    proptest! {
        // Fewer than the tier's count: each case signs twice and verifies
        // four times with RSA-2048 keys, and a value of PCR 11 differs from
        // another in nothing the signing reads but its bytes.
        #![proptest_config(atomos_testkit::properties::with_cases(64))]

        /// Verifies: REQ-BOOT-262. Technique: property. Oracle: reference.
        ///
        /// Decision 0065: whatever PCR 11 the stub leaves, the two
        /// approvals are each its own phase's policy, by its own key -- the
        /// first for the value itself, the `ready` phase's for it with
        /// `sysinit` and `ready` measured -- two policies, and neither
        /// key's signature satisfies a `PolicyAuthorize` naming the other:
        /// the TPM takes an approval only by `VerifySignature` under the key
        /// the policy names (TPM 2.0 Part 3, 23.16; oracle: OpenSSL's
        /// verification of RSASSA PKCS #1 v1.5 over SHA-256, the TPM's scheme
        /// for it). Breaker: one key for both phases, which
        /// [`one_key_is_never_both_phases_keys`] holds unmakeable.
        #[test]
        fn each_approval_is_its_phase_s_by_its_key_alone(measured in any::<[u8; 32]>()) {
            let policy = |phase: Phase| pcr::policy(&pcr::after(&measured, phase.path()));
            prop_assert_ne!(policy(Phase::Moment), policy(Phase::Ready));
            for (phase, other) in [(Phase::Moment, Phase::Ready), (Phase::Ready, Phase::Moment)] {
                let signature = keys()
                    .key(phase)
                    .approved(&measured, phase.path())
                    .expect("signed");
                prop_assert!(public(phase).verify(&policy(phase), &signature));
                prop_assert!(!public(other).verify(&policy(phase), &signature));
            }
        }
    }

    /// Verifies: REQ-BUILD-785, REQ-BOOT-265. Technique: partition. Oracle:
    /// specification (decision 0065 as amended; the coordinator's ruling 1
    /// on the enginesigning review). The `ready` phase's key signs only an
    /// image whose initramfs ends with the archive of its own public half,
    /// and what it signs is the policy of PCR 11 the signer measured itself,
    /// the phase's words after it: an image that ends with no archive, or
    /// with the first key's, is refused, and the signature is no policy of
    /// another phase's or another image's.
    #[test]
    fn the_ready_key_signs_an_image_that_carries_it_for_its_phase_alone() {
        let ready = keys().key(Phase::Ready);
        let first = keys().key(Phase::Moment).public_pem().expect("public");
        let laid = |key: &PolicyKey| pcr::laid(key.public_pem().expect("public")).expect("laid");
        let initrd = [b"the init".to_vec(), laid(ready)].concat();
        let image = atomos_testkit::uki::with_initrd_on_systemd_stub("1", &first, &initrd);
        let measured = pcr::measured(&image, pcr::SYSTEM_PROFILE).expect("measured");
        for pools in [false, true] {
            let signature = ready.sign_ready_policy(&image, pools).expect("signed");
            let held = pcr::policy(&pcr::after(&measured, pcr::ready_path(pools)));
            assert!(public(Phase::Ready).verify(&held, &signature));
            assert!(!public(Phase::Ready).verify(&pcr::policy(&measured), &signature));
        }
        let other = atomos_testkit::uki::with_initrd_on_systemd_stub(
            "1",
            &first,
            &[b"another init".to_vec(), laid(ready)].concat(),
        );
        let theirs = ready.sign_ready_policy(&other, false).expect("signed");
        assert!(!public(Phase::Ready).verify(
            &pcr::policy(&pcr::after(&measured, &pcr::READY_PATH)),
            &theirs
        ));
        for initrd in [
            b"the init".to_vec(),
            [b"the init".to_vec(), laid(keys().key(Phase::Moment))].concat(),
            [laid(ready), b"after it".to_vec()].concat(),
        ] {
            let image = atomos_testkit::uki::with_initrd_on_systemd_stub("1", &first, &initrd);
            assert!(
                matches!(ready.sign_ready_policy(&image, false), Err(Error::Unlaid)),
                "{initrd:?}"
            );
        }
        let unread = ready
            .sign_ready_policy(b"no image", false)
            .expect_err("refused");
        assert!(
            matches!(unread, Error::Measured(pcr::Error::Uki(_))),
            "{unread:?}"
        );
    }

    /// Verifies: REQ-BOOT-265. Technique: fault-injection. Oracle: specification.
    #[test]
    fn an_archive_that_cannot_be_written_is_said_as_the_archive_s() {
        let refused = atomos_image::initramfs::Initramfs::new()
            .add("", 0o444, atomos_image::initramfs::Content::Directory)
            .expect_err("no path");
        let words = atomos_error::said(&refused);
        assert_eq!(
            atomos_error::said(&Error::from(refused)),
            format!("the archive of the `ready` phase's PCR policy key: {words}")
        );
        assert_eq!(
            Error::Unlaid.to_string(),
            "the image's initramfs does not end with the public half of the `ready` phase's PCR \
             policy key it is signed with: a policy nothing on the machine would be sealed to"
        );
    }

    /// Decision 0074: an OpenSSL refusal leaves the error as OpenSSL's
    /// words, held as `atomos_cryptography::Refused`, beneath what failed
    /// (the oracle is OpenSSL's own words for the refusal).
    #[test]
    fn an_openssl_refusal_is_said_as_its_words_beneath_the_failure() {
        let refused = PrivateKey::read_pem(b"not a key").expect_err("refused");
        let words = atomos_error::said(&refused);
        let error = Error::from(refused);
        assert!(matches!(error, Error::Unmade(_)));
        assert_eq!(
            atomos_error::said(&error),
            format!("the PCR policy key could not be made, written or used: {words}")
        );
    }

    #[test]
    fn a_key_is_rsa_2048_kept_as_pkcs_8_and_read_back_the_same() {
        let key = PolicyKey::generate().expect("a key");
        let kept = key.private_pem().expect("written");
        let kept = kept.expose_secret();
        assert!(kept.starts_with("-----BEGIN PRIVATE KEY-----"), "PKCS #8");
        let read = PolicyKey::new(kept).expect("read back");
        assert_eq!(
            read.fingerprint().expect("a print"),
            key.fingerprint().expect("a print")
        );
        let public = key.public_pem().expect("public");
        assert_eq!(read.public_pem().expect("public"), public);
        assert!(public.starts_with(b"-----BEGIN PUBLIC KEY-----"));
        let public = PublicKey::read_pem(&public).expect("SPKI");
        assert_eq!(public.bits(), KEY_BITS);
        assert_eq!(public.kind(), Some(Kind::Rsa(RsaBits::B2048)));
        let (_, exponent) = public.rsa_components().expect("RSA");
        assert_eq!(exponent, EXPONENT.to_be_bytes()[1..]);
        // Printed, nothing of the key.
        assert_eq!(format!("{key:?}"), "PolicyKey { .. }");
        // Two keys made are two.
        assert_ne!(
            PolicyKey::generate()
                .expect("a key")
                .fingerprint()
                .expect("a print"),
            key.fingerprint().expect("a print")
        );
    }

    /// Verifies: REQ-BUILD-785, REQ-SIGN-80. Technique: scenario. Oracle:
    /// specification (TPM 2.0 Part 3, 23.7's `PolicyPCR`, as
    /// `atomos_image::pcr::policy` works it out; what systemd 257's stub
    /// measures, as `atomos_image::pcr::measured` works it out; the
    /// coordinator's ruling 1 on the enginesigning review). What is signed
    /// for an image is the policy of PCR 11 holding what the stub will
    /// measure of it, worked out here, by this key: the signature verifies
    /// over that policy and over no other image's.
    #[test]
    fn an_image_s_policy_is_measured_here_and_signed_by_the_key() {
        let key = PolicyKey::generate().expect("a key");
        let public = key.public_pem().expect("public");
        let image = atomos_testkit::uki::on_systemd_stub("1", &public, "an image");
        let other = atomos_testkit::uki::on_systemd_stub("1", &public, "another");
        let signature = key.sign_policy(&image).expect("signed");
        let measured = |image: &[u8]| {
            let value = atomos_image::pcr::measured(image, atomos_image::pcr::SYSTEM_PROFILE)
                .expect("measured");
            atomos_image::pcr::policy(&value)
        };
        let public = PublicKey::read_pem(&public).expect("SPKI");
        assert!(public.verify(&measured(&image), &signature));
        assert!(!public.verify(&measured(&other), &signature));
        assert_eq!(key.sign_policy(&image).expect("again"), signature);
    }

    /// Verifies: REQ-BUILD-785. Technique: partition. Oracle: specification
    /// (decision 0065; the coordinator's ruling 1 on the enginesigning
    /// review). A policy is signed only for an image the signer measured
    /// itself that names its key: an image naming another key or none, one
    /// whose stub is not systemd 257's, and what is no image -- a value of
    /// 32 bytes among it -- are refused, saying which.
    #[test]
    fn only_an_image_that_names_the_key_and_is_measured_here_is_signed_for() {
        let key = PolicyKey::generate().expect("a key");
        let another = PolicyKey::generate()
            .expect("a key")
            .public_pem()
            .expect("public");
        let named = atomos_testkit::uki::on_systemd_stub("1", &another, "an image");
        assert!(matches!(key.sign_policy(&named), Err(Error::Unnamed)));
        let unnamed = atomos_testkit::uki::of_version("1", "an image");
        assert!(matches!(key.sign_policy(&unnamed), Err(Error::Unnamed)));
        let public = key.public_pem().expect("public");
        let elsewhere = atomos_testkit::uki::sectioned(
            &atomos_testkit::uki::release_of("1"),
            &[atomos_image::uki::Payload {
                section: atomos_image::uki::Section::PcrPublicKey,
                data: &public,
            }],
            (atomos_image::uki::Section::Cmdline, b"an image"),
        );
        let refused = key.sign_policy(&elsewhere).expect_err("refused");
        assert!(
            matches!(
                refused,
                Error::Measured(atomos_image::pcr::Error::Stub { .. })
            ),
            "{refused:?}"
        );
        for handed in [&[7u8; 32][..], &b"#!/bin/sh"[..]] {
            let refused = key.sign_policy(handed).expect_err("refused");
            assert!(
                matches!(refused, Error::Measured(atomos_image::pcr::Error::Uki(_))),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn the_fingerprint_is_the_sha_256_of_the_public_half_as_pkcs_1_writes_it() {
        // systemd's `pkfp`, which names the key a signature is by: held to
        // the `openssl` command's PKCS #1 of the same key.
        let key = PolicyKey::generate().expect("a key");
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("public.pem");
        std::fs::write(&path, key.public_pem().expect("public")).expect("written");
        let written = atomos_testkit::run::command("openssl")
            .args([
                "rsa",
                "-pubin",
                "-RSAPublicKey_out",
                "-outform",
                "DER",
                "-in",
            ])
            .arg(&path)
            .output()
            .expect("openssl runs");
        assert!(written.status.success());
        assert_eq!(
            key.fingerprint().expect("a print"),
            atomos_cryptography::digest::shared(
                atomos_cryptography::digest::Shared::SystemdKeyFingerprint,
                &written.stdout,
            )
        );
    }

    /// A key the `openssl` command makes with `options` to `genpkey`, as
    /// PKCS #8 in PEM: a key atomos-cryptography makes none of.
    fn made_by_openssl(options: &[&str]) -> Vec<u8> {
        let made = atomos_testkit::run::command("openssl")
            .arg("genpkey")
            .args(options)
            .output()
            .expect("openssl runs");
        assert!(made.status.success());
        made.stdout
    }

    #[test]
    fn what_is_no_rsa_2048_key_of_the_exponent_65537_is_refused_naming_why() {
        let refused = |pem: &[u8]| {
            let refused = PolicyKey::new(std::str::from_utf8(pem).expect("text"))
                .map(|_| ())
                .expect_err("refused");
            assert!(matches!(refused, Error::Unusable { .. }), "{refused:?}");
            refused.to_string()
        };
        assert!(refused(b"not a key").contains("not a private key"));
        let pem = PrivateKey::made(KeyKind::probe(Kind::Rsa(RsaBits::B3072)))
            .expect("a key")
            .pem()
            .expect("written");
        assert!(refused(pem.expose_secret().as_bytes()).contains("RSA-3072"));
        let pem = made_by_openssl(&["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"]);
        assert!(refused(&pem).contains("not an RSA key"));
        // RSA-2048 with the exponent 3, which a TPM may refuse to load.
        let pem = made_by_openssl(&[
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-pkeyopt",
            "rsa_keygen_pubexp:3",
        ]);
        let why = refused(&pem);
        assert!(
            why.contains("its exponent is 3;") && why.contains("65537"),
            "{why}"
        );
    }
}
