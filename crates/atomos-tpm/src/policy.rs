// SPDX-License-Identifier: Apache-2.0

//! The moment of decision 0065 as a TPM policy: what the vault's seals are
//! bound to, and what atomos's own TPM objects are bound to with them.
//!
//! An object bound to the moment opens, or signs, where three things hold:
//!
//! 1. PCR 11 holds a value the image's PCR-policy key signed
//!    (`PolicyPCR` over PCR 11 as it is, then `PolicyAuthorize` by the key
//!    whose public half the image carries in `.pcrpkey`, the `policyRef`
//!    empty) -- the UKI as the stub measured it, and nothing after: once
//!    systemd measures `sysinit`, no signed value holds;
//! 2. PCR 7 holds the value it held when the object was bound: the same
//!    Secure Boot state and db;
//! 3. PCR 12 holds noughts: nothing configured the kernel from outside the
//!    image.
//!
//! This is the policy `systemd-creds encrypt --with-key=tpm2-with-public-key
//! --tpm2-public-key-pcrs=11 --tpm2-pcrs=7+12` seals to, digest for digest
//! -- held to systemd 257's own by a differential test against the header
//! of a credential it sealed. Its digest ([`Moment::digest`]) is worked out
//! here without a TPM, from the key's public half and the two values:
//! `PolicyAuthorize` resets the digest to the key's name, so PCR 11 is not
//! in it, and what follows binds PCR 7 and 12 by value. PCR 7's value is a
//! parameter, so that a prediction of the next Secure Boot state takes the
//! same function (roadmap M8.20). The PCRs are those of
//! `atomos_init_interface::sealed_key`: [`BOUND`] by value, [`POLICED`] by the signed
//! policy.
//!
//! The session that satisfies it is walked from what the image carries
//! (`/run/systemd/tpm2-pcr-signature.json`, which `atomos-init` puts there):
//! [`Moment::steps`].

use atomos_cryptography::digest::{Hashing, Standard};
use atomos_cryptography::tpm::{Authorization, SHA256_BANK, Step, Tpm, Trial, attribute};
use atomos_init_interface::sealed_key::{BOUND, POLICED};

use crate::Error;

/// `TPM_CC_PolicyPCR` (TPM 2.0 Part 2, §6.5.2).
const POLICY_PCR: u32 = 0x0000_017f;

/// `TPM_CC_PolicyAuthorize`.
const POLICY_AUTHORISE: u32 = 0x0000_016a;

/// `TPM_CC_PolicyOR`.
const POLICY_OR: u32 = 0x0000_0171;

/// `TPM_ALG_SHA256`, the name algorithm.
const SHA256_ALGORITHM: u16 = 0x000b;

/// The one exponent a PCR-policy key has (decision 0065).
const EXPONENT: [u8; 3] = [1, 0, 1];

/// The size of a PCR-policy key's modulus, in bytes (RSA-2048).
const MODULUS: usize = 256;

/// The largest `.pcrsig` read: a signature of 256 bytes and the JSON
/// around it, for every phase a systemd-measure could sign, are a few
/// kibibytes.
pub const LARGEST_SIGNATURE: usize = 64 << 10;

/// The PCRs `mask` selects, lowest first.
#[must_use]
pub fn pcrs(mask: u64) -> Vec<u8> {
    (0u8..64).filter(|pcr| (mask >> pcr) & 1 == 1).collect()
}

/// TPM2's `PolicyPCR` digest of `pcrs` holding `values`, in the SHA-256
/// bank, after `before` (TPM 2.0 Part 3, §23.7): SHA-256 of the digest
/// before, the command, the selection and the SHA-256 of the values in the
/// order of the selection.
#[must_use]
pub fn policy_pcr(before: &[u8; 32], pcrs: &[u8], values: &[[u8; 32]]) -> [u8; 32] {
    // A PCR past the 24 of a PC Client TPM selects nothing.
    let mut bitmap = [0u8; 3];
    for (index, byte) in bitmap.iter_mut().enumerate() {
        *byte = pcrs
            .iter()
            .filter(|&&pcr| usize::from(pcr / 8) == index)
            .fold(0, |byte, pcr| byte | 1 << (pcr % 8));
    }
    let mut concatenated = Hashing::standard(Standard::TpmPolicy);
    for value in values {
        concatenated.update(value);
    }
    let mut digest = Hashing::standard(Standard::TpmPolicy);
    digest.update(before);
    digest.update(&POLICY_PCR.to_be_bytes());
    // TPML_PCR_SELECTION: one selection, the bank, three bytes of bitmap.
    digest.update(&1u32.to_be_bytes());
    digest.update(&SHA256_BANK.to_be_bytes());
    digest.update(&[3]);
    digest.update(&bitmap);
    digest.update(&concatenated.finish());
    digest.finish()
}

/// TPM2's `PolicyAuthorize` digest by `key` under `reference` (TPM 2.0
/// Part 3, §23.16): `PolicyUpdate(TPM_CC_PolicyAuthorize, keyName,
/// policyRef)` from a digest reset to noughts -- whatever came before it,
/// which is why an approved policy can hold any steps.
#[must_use]
pub fn policy_authorise(key: &PolicyKey, reference: &[u8]) -> [u8; 32] {
    let mut authorised = Hashing::standard(Standard::TpmPolicy);
    authorised.update(&[0u8; 32]);
    authorised.update(&POLICY_AUTHORISE.to_be_bytes());
    authorised.update(&key.name());
    let mut referenced = Hashing::standard(Standard::TpmPolicy);
    referenced.update(&authorised.finish());
    referenced.update(reference);
    referenced.finish()
}

/// TPM2's `PolicyOR` digest of `branches` (TPM 2.0 Part 3, §23.6): SHA-256
/// of noughts, the command and every branch's digest in order -- whatever
/// came before it, which had to be one of them.
#[must_use]
pub fn policy_or(branches: &[[u8; 32]]) -> [u8; 32] {
    let mut digest = Hashing::standard(Standard::TpmPolicy);
    digest.update(&[0u8; 32]);
    digest.update(&POLICY_OR.to_be_bytes());
    for branch in branches {
        digest.update(branch);
    }
    digest.finish()
}

/// The image's PCR-policy key: RSA-2048 with the exponent 65537, as
/// `.pcrpkey` carries it and `/run/systemd/tpm2-pcr-public-key.pem` holds
/// it on the machine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyKey {
    /// Its modulus, big-endian.
    modulus: Vec<u8>,
    /// SHA-256 of its public half as PKCS #1 writes it.
    fingerprint: [u8; 32],
}

impl PolicyKey {
    /// The key in `pem`.
    ///
    /// # Errors
    ///
    /// [`Error::PolicyKey`] where it holds no RSA key, or one of another
    /// size or exponent (decision 0065 refuses both).
    pub fn read(pem: &[u8]) -> Result<Self, Error> {
        let public = atomos_cryptography::public_key::rsa_public(pem)
            .map_err(|why| Error::PolicyKey(why.to_string()))?;
        if public.exponent != EXPONENT || public.modulus.len() != MODULUS {
            return Err(Error::PolicyKey(format!(
                "an RSA key of {} bits and the exponent {}, not RSA-2048 with 65537",
                public.modulus.len() * 8,
                atomos_hexadecimal::encode(&public.exponent)
            )));
        }
        Ok(Self {
            modulus: public.modulus,
            fingerprint: public.fingerprint,
        })
    }

    /// Its modulus, big-endian.
    #[must_use]
    pub fn modulus(&self) -> &[u8] {
        &self.modulus
    }

    /// Its fingerprint, as `.pcrsig` names it.
    #[must_use]
    pub fn fingerprint(&self) -> [u8; 32] {
        self.fingerprint
    }

    /// The name the TPM knows it by, loaded as systemd 257 loads it to check
    /// a signed policy: the SHA-256 algorithm, then the SHA-256 of its
    /// `TPMT_PUBLIC` -- RSA, named in SHA-256, `decrypt`, `sign` and
    /// `userWithAuth`, no policy, no symmetric algorithm or scheme, 2048
    /// bits, the exponent written as 65537 (not the specification's nought
    /// for the default: measured against `systemd-creds` 257's header, whose
    /// policy matches only so), and the modulus.
    #[must_use]
    pub fn name(&self) -> Vec<u8> {
        let mut public = Vec::with_capacity(22 + self.modulus.len());
        // type, nameAlg, objectAttributes, authPolicy (empty)
        public.extend_from_slice(&0x0001u16.to_be_bytes());
        public.extend_from_slice(&SHA256_ALGORITHM.to_be_bytes());
        public.extend_from_slice(
            &(attribute::DECRYPT | attribute::SIGN | attribute::USER_WITH_AUTH).to_be_bytes(),
        );
        public.extend_from_slice(&0u16.to_be_bytes());
        // TPMS_RSA_PARMS: symmetric TPM_ALG_NULL, scheme TPM_ALG_NULL,
        // keyBits, exponent
        public.extend_from_slice(&0x0010u16.to_be_bytes());
        public.extend_from_slice(&0x0010u16.to_be_bytes());
        public.extend_from_slice(&2048u16.to_be_bytes());
        public.extend_from_slice(&65537u32.to_be_bytes());
        // unique: the modulus, as a TPM2B
        let length = u16::try_from(self.modulus.len()).unwrap_or(u16::MAX);
        public.extend_from_slice(&length.to_be_bytes());
        public.extend_from_slice(&self.modulus);
        let mut name = SHA256_ALGORITHM.to_be_bytes().to_vec();
        name.extend_from_slice(&atomos_cryptography::digest::standard(
            Standard::TpmName,
            &public,
        ));
        name
    }
}

/// The moment of decision 0065, for one machine: the image's PCR-policy
/// key, the reference its approvals are made under, and the values PCR 7
/// and PCR 12 are bound to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Moment {
    /// The image's PCR-policy key.
    key: PolicyKey,
    /// PCR 7's value: the Secure Boot state and db the object is bound to.
    secure_boot: [u8; 32],
    /// The `policyRef` the key's approvals of PCR 11 are taken under: empty,
    /// as systemd-measure signs them (`.pcrsig`), unless
    /// [`Moment::referenced`] names another.
    reference: Vec<u8>,
}

impl Moment {
    /// The moment `key` signs PCR 11 for, under PCR 7 at `secure_boot` and
    /// PCR 12 at noughts, its approvals taken under the empty reference.
    #[must_use]
    pub fn new(key: PolicyKey, secure_boot: [u8; 32]) -> Self {
        Self {
            key,
            secure_boot,
            reference: Vec::new(),
        }
    }

    /// The same moment, the key's approvals taken under `reference` alone:
    /// an approval made under another reference -- the empty one of a
    /// `.pcrsig` among them -- satisfies none of it (TPM 2.0 Part 3,
    /// §23.16).
    #[must_use]
    pub fn referenced(self, reference: &[u8]) -> Self {
        Self {
            reference: reference.to_vec(),
            ..self
        }
    }

    /// The reference its approvals are taken under.
    #[must_use]
    pub fn reference(&self) -> &[u8] {
        &self.reference
    }

    /// The moment as this machine's TPM is in it: PCR 7 as it is now, PCR 12
    /// read first.
    ///
    /// # Errors
    ///
    /// [`Error::Configured`] where PCR 12 holds anything but noughts --
    /// nothing is bound to a boot that configured its kernel from outside
    /// the image; [`Error::Tpm`] where the PCRs cannot be read.
    pub fn of(tpm: &mut Tpm, key: PolicyKey) -> Result<Self, Error> {
        let bound = pcrs(BOUND);
        let values = tpm.pcrs(&bound)?;
        let mut secure_boot = [0u8; 32];
        for (pcr, value) in bound.iter().zip(values) {
            match pcr {
                7 => secure_boot = value,
                _ if value != [0u8; 32] => {
                    return Err(Error::Configured(atomos_hexadecimal::encode(value)));
                }
                _ => {}
            }
        }
        Ok(Self::new(key, secure_boot))
    }

    /// The PCR-policy key.
    #[must_use]
    pub fn key(&self) -> &PolicyKey {
        &self.key
    }

    /// PCR 7's value it is bound to: the Secure Boot state.
    #[must_use]
    pub fn secure_boot(&self) -> [u8; 32] {
        self.secure_boot
    }

    /// The same moment under PCR 7 at `secure_boot`.
    #[must_use]
    pub fn in_secure_boot_state(self, secure_boot: [u8; 32]) -> Self {
        Self {
            secure_boot,
            ..self
        }
    }

    /// The values the PCRs of [`BOUND`] are bound to, in their order: PCR
    /// 7's, and noughts for PCR 12.
    fn bound(&self) -> Vec<[u8; 32]> {
        pcrs(BOUND)
            .iter()
            .map(|&pcr| {
                if pcr == 7 {
                    self.secure_boot
                } else {
                    [0u8; 32]
                }
            })
            .collect()
    }

    /// The policy's digest: `PolicyAuthorize` by the key's name under the
    /// moment's reference, then `PolicyPCR` over [`BOUND`] at their values.
    #[must_use]
    pub fn digest(&self) -> [u8; 32] {
        policy_pcr(
            &policy_authorise(&self.key, &self.reference),
            &pcrs(BOUND),
            &self.bound(),
        )
    }

    /// The same policy as a trial session takes it, every value given: what
    /// the TPM works [`Moment::digest`] out from by itself
    /// (`atomos_cryptography::tpm::Tpm::trial`).
    #[must_use]
    pub fn trial(&self) -> Vec<Trial> {
        vec![
            Trial::Authorise {
                modulus: self.key.modulus.clone(),
                reference: self.reference.clone(),
            },
            Trial::Pcrs {
                pcrs: pcrs(BOUND),
                values: self.bound(),
            },
        ]
    }

    /// The steps a session is walked through to satisfy it, with `signed`,
    /// the image's signature of PCR 11: `PolicyPCR` over [`POLICED`],
    /// `PolicyAuthorize` by the signature under the moment's reference,
    /// `PolicyPCR` over [`BOUND`]. The TPM decides whether they hold.
    #[must_use]
    pub fn steps(&self, signed: &SignedPolicy) -> Vec<Step> {
        vec![
            Step::Pcrs(pcrs(POLICED)),
            Step::Authorise(Authorization {
                approved: signed.approved,
                reference: self.reference.clone(),
                modulus: self.key.modulus.clone(),
                signature: signed.signature.clone(),
            }),
            Step::Pcrs(pcrs(BOUND)),
        ]
    }
}

/// A policy for PCR 11 the image's key signed, as `.pcrsig` carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedPolicy {
    /// The approved policy: `PolicyPCR` over PCR 11 at the value signed.
    pub approved: [u8; 32],
    /// RSASSA-PKCS1-v1_5 over SHA-256 of it.
    pub signature: Vec<u8>,
}

/// systemd-measure's short JSON of the SHA-256 bank, as the build writes
/// it (`atomos_image::pcr::written`; REQ-TPM-3, decision 0065): the bank's
/// signed policies, and no other member.
///
/// No member is passed over unread: `atomos-json` passes over the value of a
/// member it is not asked for without holding it to what it holds a value
/// it reads to -- a string UTF-8 (RFC 8259 §8.1), a `\u` escape a Unicode
/// scalar value, alone or as a surrogate pair (§8.2), a number within its
/// type --, and would read a file its own `Value` refuses.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Measured {
    /// The SHA-256 bank's.
    sha256: Vec<Signed>,
}

/// One signed policy of the bank: its four members, and no other
/// ([`Measured`] says why).
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    /// The PCRs it is for.
    pcrs: Vec<u8>,
    /// The key's fingerprint, hexadecimal.
    pkfp: String,
    /// The approved policy, hexadecimal.
    pol: String,
    /// The signature, base64.
    sig: String,
}

impl SignedPolicy {
    /// The policy for [`POLICED`] that `key` signed, in `json` --
    /// systemd-measure's, as `.pcrsig` carries it. Where several are --
    /// systemd-measure signs one per phase it is told of --, the one for
    /// PCR 11's value `now`, if any, else the first: the TPM decides.
    ///
    /// # Errors
    ///
    /// [`Error::PolicySignature`] where `json` is larger than
    /// [`LARGEST_SIGNATURE`], is not systemd-measure's short JSON of the
    /// SHA-256 bank -- that bank alone, each policy with its four members and
    /// no other, every string UTF-8 and every escape a Unicode scalar value
    /// --, or holds no policy for PCR 11 by `key`.
    pub fn read(json: &[u8], key: &PolicyKey, now: Option<&[u8; 32]>) -> Result<Self, Error> {
        if json.len() > LARGEST_SIGNATURE {
            return Err(Error::PolicySignature(format!(
                "{} bytes, more than the {LARGEST_SIGNATURE} any is",
                json.len()
            )));
        }
        let measured: Measured = atomos_json::from_slice(json).map_err(|why| {
            Error::PolicySignature(format!(
                "not systemd-measure's short JSON of the SHA-256 bank ({why})"
            ))
        })?;
        let fingerprint = atomos_hexadecimal::encode(key.fingerprint);
        let policed = pcrs(POLICED);
        let mut candidates = Vec::new();
        for signed in measured.sha256 {
            if signed.pcrs != policed || !signed.pkfp.eq_ignore_ascii_case(&fingerprint) {
                continue;
            }
            let approved = atomos_hexadecimal::decode_either_case::<[u8; 32]>(&signed.pol)
                .ok()
                .ok_or_else(|| {
                    Error::PolicySignature(format!(
                        "its policy {:?} is no SHA-256 digest",
                        signed.pol
                    ))
                })?;
            let signature = atomos_cryptography::base64::decode(&signed.sig)
                .map_err(|_| Error::PolicySignature("its signature is not base64".to_owned()))?;
            candidates.push(Self {
                approved,
                signature,
            });
        }
        let wanted = now.map(|value| policy_pcr(&[0u8; 32], &policed, &[*value]));
        let chosen = candidates
            .iter()
            .position(|candidate| Some(candidate.approved) == wanted)
            .unwrap_or(0);
        if candidates.is_empty() {
            return Err(Error::PolicySignature(format!(
                "no policy for PCR 11 signed by the key {fingerprint}"
            )));
        }
        Ok(candidates.swap_remove(chosen))
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{BOUND, Moment, POLICED, PolicyKey, SignedPolicy, pcrs, policy_pcr};

    /// A PCR-policy key's public half, made once by `openssl genrsa 2048`.
    fn key() -> PolicyKey {
        PolicyKey::read(include_bytes!(
            "../tests/fixtures/policy-key/policy-key-one.pem"
        ))
        .expect("a key")
    }

    /// Another.
    fn another() -> PolicyKey {
        PolicyKey::read(include_bytes!(
            "../tests/fixtures/policy-key/policy-key-other.pem"
        ))
        .expect("a key")
    }

    /// Verifies: REQ-TPM-2. Technique: partition. Oracle: specification.
    #[test]
    fn the_moment_binds_pcr_7_and_12_by_value_and_11_by_the_signed_policy() {
        assert_eq!(pcrs(BOUND), vec![7, 12]);
        assert_eq!(pcrs(POLICED), vec![11]);
    }

    /// Verifies: REQ-TPM-2. Technique: differential. Oracle: reference.
    #[test]
    fn policy_pcr_over_11_is_the_image_s_policy_as_the_build_signs_it() {
        // The digest atomos_image::pcr signs, for the same value.
        let value = [0x5a; 32];
        assert_eq!(
            policy_pcr(&[0u8; 32], &[11], &[value]),
            atomos_image::pcr::policy(&value)
        );
    }

    /// Verifies: REQ-TPM-2. Technique: partition. Oracle: specification.
    #[test]
    fn the_moment_s_digest_is_the_known_answer_worked_out_apart() {
        // Worked out by a script of its own from TPM 2.0 Part 3 §23.7 and
        // §23.16, not from this code: the checking key's Name (TPMT_PUBLIC
        // of RSA-2048, sha256, decrypt|sign|userWithAuth, no policy, NULL
        // symmetric and scheme, the exponent 65537 written out, the
        // fixture's modulus), PolicyAuthorize by it with an empty
        // reference, then PolicyPCR over PCR 7 (bytes of 7) and PCR 12
        // (noughts).
        assert_eq!(
            atomos_hexadecimal::encode(Moment::new(key(), [7; 32]).digest()),
            "01db6a7ae76e9721b087b67679e4da6dac8d1b0bc2151dc805be9ce56ed61201"
        );
    }

    /// Verifies: REQ-TPM-2. Technique: partition. Oracle: specification.
    #[test]
    fn a_key_of_another_size_or_exponent_is_refused() {
        let refused = |pem: &[u8]| PolicyKey::read(pem).expect_err("refused").to_string();
        assert!(
            refused(include_bytes!("../tests/fixtures/policy-key/rsa-3072.pem"))
                .contains("3072 bits")
        );
        assert!(
            refused(include_bytes!(
                "../tests/fixtures/policy-key/rsa-2048-exponent-3.pem"
            ))
            .contains("the exponent 03")
        );
        assert!(refused(b"none").starts_with("the image's PCR public key is unfit"));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TPM-2. Technique: metamorphic. Oracle: relation.
        /// The digest changes with PCR 7's value, and with the key -- a
        /// moment of another Secure Boot state, or another image's key, is
        /// another policy.
        #[test]
        fn another_pcr_7_or_another_key_is_another_policy(
            one in proptest::array::uniform32(any::<u8>()),
            other in proptest::array::uniform32(any::<u8>()),
        ) {
            let key = key();
            let digest = Moment::new(key.clone(), one).digest();
            prop_assert_eq!(digest, Moment::new(key.clone(), one).digest());
            prop_assert_eq!(digest == Moment::new(key.clone(), other).digest(), one == other);
            prop_assert_ne!(digest, Moment::new(another(), one).digest());
        }
    }

    /// Verifies: REQ-TPM-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_signature_file_is_read_for_pcr_11_by_the_key_it_names() {
        let key = key();
        let value = [3u8; 32];
        let approved = policy_pcr(&[0u8; 32], &[11], &[value]);
        let json = format!(
            "{{\"sha256\":[{{\"pcrs\":[11],\"pkfp\":\"{}\",\"pol\":\"{}\",\"sig\":\"AAEC\"}}]}}",
            atomos_hexadecimal::encode(key.fingerprint()),
            atomos_hexadecimal::encode(approved)
        );
        let signed = SignedPolicy::read(json.as_bytes(), &key, Some(&value)).expect("read");
        assert_eq!(signed.approved, approved);
        assert_eq!(signed.signature, vec![0, 1, 2]);
        // The one for the value now, among several.
        let other = policy_pcr(&[0u8; 32], &[11], &[[4u8; 32]]);
        let json = format!(
            "{{\"sha256\":[{{\"pcrs\":[11],\"pkfp\":\"{fp}\",\"pol\":\"{}\",\"sig\":\"AAEC\"}},{{\"pcrs\":[11],\"pkfp\":\"{fp}\",\"pol\":\"{}\",\"sig\":\"AAED\"}}]}}",
            atomos_hexadecimal::encode(other),
            atomos_hexadecimal::encode(approved),
            fp = atomos_hexadecimal::encode(key.fingerprint())
        );
        let signed = SignedPolicy::read(json.as_bytes(), &key, Some(&value)).expect("read");
        assert_eq!(signed.signature, vec![0, 1, 3]);
        let first = SignedPolicy::read(json.as_bytes(), &key, None).expect("read");
        assert_eq!(first.signature, vec![0, 1, 2]);
    }

    /// Verifies: REQ-TPM-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_signature_file_without_the_key_s_policy_for_pcr_11_is_refused_naming_why() {
        let key = key();
        assert!(
            refused(b"not JSON", &key)
                .contains("not systemd-measure's short JSON of the SHA-256 bank")
        );
        assert!(refused(b"{\"sha256\":[]}", &key).contains("no policy for PCR 11"));
        let other_key =
            "{\"sha256\":[{\"pcrs\":[11],\"pkfp\":\"00\",\"pol\":\"00\",\"sig\":\"\"}]}";
        assert!(refused(other_key.as_bytes(), &key).contains("no policy for PCR 11"));
        let fp = atomos_hexadecimal::encode(key.fingerprint());
        let other_pcr = format!(
            "{{\"sha256\":[{{\"pcrs\":[7],\"pkfp\":\"{fp}\",\"pol\":\"00\",\"sig\":\"\"}}]}}"
        );
        assert!(refused(other_pcr.as_bytes(), &key).contains("no policy for PCR 11"));
        let short = format!(
            "{{\"sha256\":[{{\"pcrs\":[11],\"pkfp\":\"{fp}\",\"pol\":\"00\",\"sig\":\"\"}}]}}"
        );
        assert!(refused(short.as_bytes(), &key).contains("is no SHA-256 digest"));
        let unencoded = format!(
            "{{\"sha256\":[{{\"pcrs\":[11],\"pkfp\":\"{fp}\",\"pol\":\"{}\",\"sig\":\"*\"}}]}}",
            "00".repeat(32)
        );
        assert!(refused(unencoded.as_bytes(), &key).contains("not base64"));
        let large = " ".repeat(super::LARGEST_SIGNATURE + 1);
        assert!(refused(large.as_bytes(), &key).contains("more than"));
    }

    /// The image's signature of PCR 11 as the build writes it
    /// (`atomos_image::pcr::written`, the build's writer of `.pcrsig`): `key`'s
    /// approval of the policy of bytes 0xab, its signature the bytes 0, 1, 2.
    fn written(key: &PolicyKey) -> Vec<u8> {
        atomos_image::pcr::written(&[atomos_image::pcr::Signed {
            fingerprint: key.fingerprint(),
            policy: [0xab; 32],
            signature: vec![0, 1, 2],
        }])
    }

    /// Verifies: REQ-TPM-3, REQ-BOOT-262. Technique: partition. Oracle: relation.
    /// The build's file of two keys (decision 0065 as amended 2026-12-30):
    /// whichever key's entry comes first, each key reads its own -- by its
    /// fingerprint, the same policy signed by the other key passed over.
    #[test]
    fn of_the_two_keys_build_writes_each_reads_its_own_entry() {
        let (key, other) = (key(), another());
        let entry = |key: &PolicyKey, signature: Vec<u8>| atomos_image::pcr::Signed {
            fingerprint: key.fingerprint(),
            policy: [0xab; 32],
            signature,
        };
        for file in [
            atomos_image::pcr::written(&[entry(&key, vec![1]), entry(&other, vec![2])]),
            atomos_image::pcr::written(&[entry(&other, vec![2]), entry(&key, vec![1])]),
        ] {
            for (reader, signature) in [(&key, vec![1]), (&other, vec![2])] {
                assert_eq!(
                    SignedPolicy::read(&file, reader, None).expect("read"),
                    SignedPolicy {
                        approved: [0xab; 32],
                        signature,
                    }
                );
            }
        }
    }

    /// Verifies: REQ-TPM-3. Technique: partition. Oracle: relation.
    /// The file the build writes is read as the policy and the signature it
    /// was written with.
    #[test]
    fn the_file_the_build_writes_is_read_as_the_policy_and_signature_it_holds() {
        let key = key();
        assert_eq!(
            SignedPolicy::read(&written(&key), &key, None).expect("read"),
            SignedPolicy {
                approved: [0xab; 32],
                signature: vec![0, 1, 2],
            }
        );
    }

    /// The build's file for `key` ([`written`]) changed: a second entry
    /// after its own, for another key, whose signature is `signature` and
    /// after whose four members `beside` stands; after the bank, `after`.
    fn two_entries(key: &PolicyKey, signature: &[u8], beside: &[u8], after: &[u8]) -> Vec<u8> {
        let written = written(key);
        let open = written
            .strip_suffix(b"]}")
            .expect("the build's file ends its bank and itself");
        [
            open,
            b",{\"pcrs\":[11],\"pkfp\":\"00\",\"pol\":\"ab\",\"sig\":\"",
            signature,
            b"\"",
            beside,
            b"}]",
            after,
            b"}",
        ]
        .concat()
    }

    /// What `file` is refused as, read for `key`.
    fn refused(file: &[u8], key: &PolicyKey) -> String {
        SignedPolicy::read(file, key, None)
            .expect_err("refused")
            .to_string()
    }

    /// Verifies: REQ-TPM-3. Technique: partition. Oracle: specification.
    /// A member the form does not have -- in an entry, or beside the bank --
    /// is refused as an unknown field, whatever its value: no UTF-8, a
    /// number past any type's range, a string the form's own members would
    /// hold; its name is not said back (C-SECRET-1).
    #[test]
    fn a_member_beyond_the_form_s_is_refused_as_unknown_whatever_its_value() {
        let key = key();
        // The second entry, for another key, as the form has it: passed over.
        let read = SignedPolicy::read(&two_entries(&key, b"AAEC", b"", b""), &key, None);
        assert_eq!(read.expect("read").approved, [0xab; 32]);
        for (beside, after, named) in [
            (b",\"sij\":\"\x83\"".as_slice(), b"".as_slice(), "sij"),
            (b",\"sij\":\"AAEC\"", b"", "sij"),
            (b",\"sij\":1e400", b"", "sij"),
            (b"", b",\"sha384\":[]", "sha384"),
        ] {
            let said = refused(&two_entries(&key, b"AAEC", beside, after), &key);
            assert!(
                said.starts_with(
                    "the image's PCR signature is unfit: not systemd-measure's short JSON of the \
                     SHA-256 bank ("
                ),
                "{said}"
            );
            assert!(said.contains("unknown field, expected"), "{said}");
            assert!(!said.contains(named), "{said}");
        }
    }

    /// Verifies: REQ-TPM-3. Technique: partition. Oracle: specification.
    /// A string of the form's own members that is no UTF-8, or whose escape
    /// is no Unicode scalar value, is refused, in an entry for another key
    /// too, whose signature is never decoded.
    #[test]
    fn a_string_that_is_no_unicode_is_refused_in_an_entry_for_another_key_too() {
        let key = key();
        for (signature, named) in [
            (b"\x83".as_slice(), "invalid unicode code point"),
            // A high surrogate with no low one after it, and a low one alone.
            (b"\\ud800", "unexpected end of hex escape"),
            (b"\\udc00", "lone leading surrogate in hex escape"),
        ] {
            let said = refused(&two_entries(&key, signature, b"", b""), &key);
            assert!(
                said.contains("not systemd-measure's short JSON of the SHA-256 bank ("),
                "{said}"
            );
            assert!(said.contains(named), "{said}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TPM-3. Technique: property. Oracle: reference.
        /// Whatever bytes stand as a signature, or as the name and the value
        /// -- quoted, or bare as a number's characters or any bytes -- of a
        /// member beside an entry's or the bank's: a file read is one
        /// `atomos-json`'s `Value`, which reads every value, reads too.
        #[test]
        fn a_file_read_is_one_a_reader_of_every_value_reads_whatever_bytes_stand_in_it(
            name in proptest::collection::vec(any::<u8>(), 0..6),
            value in prop_oneof![
                proptest::collection::vec(any::<u8>(), 0..6),
                proptest::collection::vec(
                    proptest::sample::select(b"-+.eE0123456789".to_vec()),
                    1..8,
                ),
            ],
        ) {
            let key = key();
            let quoted = [b",\"".as_slice(), &name, b"\":\"", &value, b"\""].concat();
            let bare = [b",\"".as_slice(), &name, b"\":", &value].concat();
            for file in [
                two_entries(&key, &value, b"", b""),
                two_entries(&key, b"AAEC", &quoted, b""),
                two_entries(&key, b"AAEC", b"", &quoted),
                two_entries(&key, b"AAEC", &bare, b""),
                two_entries(&key, b"AAEC", b"", &bare),
            ] {
                if SignedPolicy::read(&file, &key, None).is_ok() {
                    prop_assert!(atomos_json::from_slice::<atomos_json::Value>(&file).is_ok());
                }
            }
        }
    }
}
