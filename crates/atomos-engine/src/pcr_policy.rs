// SPDX-License-Identifier: Apache-2.0

//! The PCR policy key, and the signed policy every image carries (roadmap
//! M8.13, [decision 0065](../../../docs/decisions/0065-the-signed-pcr-policy.md)).
//!
//! What systemd's stub will measure of an image, and the policy it is signed
//! for, are the image format's
//! ([`atomos_image::pcr`]); this is the key and the signature, as
//! [`crate::secure_boot`] is for Authenticode.
//!
//! What is decided here:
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
//! - **The image names the keys it was signed with**: the first in
//!   `.pcrpkey`, the `ready` phase's in an archive of its own at the end of
//!   its initramfs ([`PolicyKeys::laid`]); a signature is made only over an
//!   image that names both.
//! - **Two keys, one phase each**: the first signs PCR 11 as the stub leaves
//!   it, where the vault's seal opens; the second signs it in the `ready`
//!   phase alone ([`pcr::Phase`]), where a person's wraps open. Neither
//!   key's policy holds in the other's phase, and one key is never both
//!   ([`Error::Shared`]).

use atomos_cryptography::Refused;
use atomos_cryptography::key::PrivateKey;
use atomos_cryptography::policy::keys::KeyKind;
use atomos_image::initramfs::{self, Content, Initramfs};
use atomos_image::pcr::{self, Phase};
use atomos_image::uki::{self, Section};

/// How large the key is, in bits.
pub const KEY_BITS: u32 = 2048;

/// The key's public exponent, `2^16 + 1`: the one every TPM loads, which
/// TPM2 also writes as nought.
pub const EXPONENT: u32 = 65_537;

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

        /// The image names another key, or none.
        #[error(
            "the image's .pcrpkey is not the public half of the PCR policy key it is signed with: a \
             policy no machine would check"
        )]
        Mismatched,

        /// The image's initramfs does not end with the archive that carries the
        /// `ready` phase's key ([`PolicyKeys::laid`]).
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
        Laid(#[from] initramfs::Error),

        /// The image could not be read, or measured.
        #[error(transparent)]
        Measured(#[from] pcr::Error),

        /// OpenSSL could not make, write or use the key: what it said, as
        /// words (decision 0074), never an object of its own that could say
        /// more.
        #[error("the PCR policy key could not be made, written or used")]
        Unmade(#[from] Refused),
    }
}

impl From<uki::Error> for Error {
    fn from(error: uki::Error) -> Self {
        Self::Measured(pcr::Error::Uki(error))
    }
}

/// The key a machine's images sign their PCR policy with: RSA-2048, its
/// exponent 65537.
pub struct PolicyKey {
    key: PrivateKey,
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
        let Some((modulus, exponent)) = public.rsa_components() else {
            return Err(Error::Unusable {
                why: format!("it is not an RSA key; a TPM loads RSA-{KEY_BITS}"),
            });
        };
        let bits = public.bits();
        if bits != KEY_BITS {
            return Err(Error::Unusable {
                why: format!("it is RSA-{bits}; a TPM loads RSA-{KEY_BITS}"),
            });
        }
        if exponent != EXPONENT.to_be_bytes()[1..] {
            return Err(Error::Unusable {
                why: format!(
                    "its exponent is 0x{}; every TPM loads the exponent {EXPONENT}, and not \
                     every TPM another",
                    atomos_hexadecimal::encode(&exponent)
                ),
            });
        }
        Ok(Self {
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
    /// [`Error::Unmade`] where OpenSSL cannot write it.
    pub fn public_pem(&self) -> Result<Vec<u8>, Error> {
        Ok(self.key.public()?.pem()?.into_bytes())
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

    /// The policy of PCR 11 once the words of `path` are measured into it,
    /// `measured` being its value as the stub leaves it, signed with this
    /// key.
    fn approved(&self, measured: &[u8; 32], path: &[&str]) -> Result<pcr::Signed, Error> {
        let policy = pcr::policy(&pcr::after(measured, path));
        // RSA PKCS #1 v1.5 over SHA-256, the scheme of the key's kind.
        let signature = self.key.sign(&policy)?;
        Ok(pcr::Signed {
            fingerprint: self.fingerprint()?,
            policy,
            signature,
        })
    }
}

/// The two keys a machine's images sign their PCR policy with, one for each
/// [`Phase`]: the first, whose public half `.pcrpkey` carries and the
/// vault's seal is sealed to, for PCR 11 as the stub leaves it; and the
/// `ready` phase's, which a person's wraps are sealed to, for PCR 11 once
/// `sysinit` and `ready` are measured -- after `atomos-pools` where the
/// machine's barrier measures it ([`Self::measuring_the_pools`]). Two keys,
/// never one twice.
#[derive(Debug)]
pub struct PolicyKeys {
    /// The first key: [`Phase::Moment`]'s.
    moment: PolicyKey,
    /// The `ready` phase's key: [`Phase::Ready`]'s.
    ready: PolicyKey,
    /// Whether the machine's barrier measures `atomos-pools` before
    /// `sysinit`, so that the `ready` phase's path starts with it.
    pools: bool,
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
        Ok(Self {
            moment,
            ready,
            pools: false,
        })
    }

    /// These keys for a machine whose barrier measures the phase word
    /// `atomos-pools` into PCR 11 before any pool is read where `pools` --
    /// one that keeps its device vault on a pool (decision 0065 as amended
    /// 2026-12-29, roadmap M4.60): the `ready` phase's key then signs PCR
    /// 11 with that word heading its path ([`pcr::POOLS_READY_PATH`]), as
    /// the machine measures it. The first key's moment ends before any word
    /// either way.
    #[must_use]
    pub fn measuring_the_pools(self, pools: bool) -> Self {
        Self { pools, ..self }
    }

    /// The phase words measured into PCR 11 after the stub on this
    /// machine's way to `phase`, in their order: [`Phase::path`], with
    /// `atomos-pools` heading the `ready` phase's where the machine's
    /// barrier measures it ([`Self::measuring_the_pools`]).
    #[must_use]
    pub fn path(&self, phase: Phase) -> &'static [&'static str] {
        match phase {
            Phase::Ready if self.pools => &pcr::POOLS_READY_PATH,
            Phase::Moment | Phase::Ready => phase.path(),
        }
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

    /// The archive that carries the `ready` phase's public half into the
    /// initramfs, at [`atomos_image_names::READY_POLICY_KEY`], read-only:
    /// what an image signed with these keys ends its `.initrd` with, as
    /// systemd's stub appends the archive of `.pcrpkey`'s key to the
    /// initramfs it hands the kernel.
    ///
    /// # Errors
    ///
    /// [`Error::Unmade`] where OpenSSL cannot write the public half.
    pub fn laid(&self) -> Result<Vec<u8>, Error> {
        Ok(laid_for(self.ready.public_pem()?)?)
    }

    /// What `.pcrsig` carries for `image`, a whole UKI that names both keys
    /// -- the first in `.pcrpkey`, the `ready` phase's at the end of its
    /// initramfs ([`Self::laid`]): each key's policy for its own phase alone,
    /// the first key's first.
    ///
    /// # Errors
    ///
    /// [`Error::Mismatched`] for an image whose `.pcrpkey` names another key,
    /// or none; [`Error::Unlaid`] for one whose initramfs does not end with
    /// the `ready` phase's key; [`Error::Measured`] for one that cannot be
    /// measured, or a `.pcrsig` the JSON writer refuses.
    pub fn signed(&self, image: &[u8]) -> Result<Vec<u8>, Error> {
        let named = match uki::carried(image, Section::PcrPublicKey) {
            Ok(named) => named,
            Err(uki::Error::Missing(_)) => return Err(Error::Mismatched),
            Err(error) => return Err(error.into()),
        };
        if named != self.moment.public_pem()?.as_slice() {
            return Err(Error::Mismatched);
        }
        if !uki::carried(image, Section::Initrd)?.ends_with(&self.laid()?) {
            return Err(Error::Unlaid);
        }
        let measured = pcr::measured(image, pcr::SYSTEM_PROFILE)?;
        Ok(pcr::written(&self.approvals(&measured)?)?)
    }

    /// Each key's approval of PCR 11 in its own phase -- the first key's,
    /// then the `ready` phase's -- `measured` being PCR 11 as the stub
    /// leaves it: what [`Self::signed`] writes.
    fn approvals(&self, measured: &[u8; 32]) -> Result<Vec<pcr::Signed>, Error> {
        [Phase::Moment, Phase::Ready]
            .into_iter()
            .map(|phase| self.key(phase).approved(measured, self.path(phase)))
            .collect()
    }
}

/// The archive that carries `public`, a `ready` phase's public half, at
/// [`atomos_image_names::READY_POLICY_KEY`], read-only: the directory
/// above it, the file, the trailer.
fn laid_for(public: Vec<u8>) -> Result<Vec<u8>, initramfs::Error> {
    let mut archive = Initramfs::new();
    archive.add(
        atomos_image_names::READY_POLICY_KEY,
        0o444,
        Content::File(public),
    )?;
    let mut laid = Vec::new();
    archive.write(&mut laid)?;
    Ok(laid)
}

/// Where [`laid_for`]'s archive holds the file's header: after the
/// directory `atomos`, a header of 110 bytes and the name with its nought,
/// padded to a boundary of four.
const LAID_FILE: usize = 120;

/// Where the file's header holds its size: its seventh field, after the
/// six bytes of `070701` and six fields of eight hexadecimal digits.
const LAID_SIZE: usize = LAID_FILE + 6 + 6 * 8;

/// `initrd`, an image's initramfs, without the archive of a `ready` phase's
/// key that ends it -- whichever pair's, as [`PolicyKeys::laid`] wrote it:
/// what the image was laid out with before it was given a policy. Where it
/// ends with no such archive, `initrd` whole. Taken away only where the
/// archive found is byte for byte the one its key's public half is laid
/// in, so nothing else of an initramfs ever is.
#[must_use]
pub fn unlaid(initrd: &[u8]) -> &[u8] {
    let opening = laid_for(Vec::new())
        .ok()
        .and_then(|empty| empty.get(..LAID_FILE).map(<[u8]>::to_vec))
        .unwrap_or_default();
    // The file's name with its nought, as the archive names it.
    let named = atomos_image_names::READY_POLICY_KEY
        .trim_start_matches('/')
        .len()
        + 1;
    initrd
        .windows(LAID_FILE)
        .rposition(|window| window == opening)
        .and_then(|start| {
            let (kept, laid) = initrd.split_at_checked(start)?;
            let size = std::str::from_utf8(laid.get(LAID_SIZE..LAID_SIZE + 8)?).ok()?;
            let size = usize::from_str_radix(size, 16).ok()?;
            let from = (LAID_FILE + 110 + named).next_multiple_of(4);
            let public = laid.get(from..from.checked_add(size)?)?.to_vec();
            (laid_for(public).ok()? == laid).then_some(kept)
        })
        .unwrap_or(initrd)
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::key::{Kind, PrivateKey, PublicKey, RsaBits};
    use atomos_cryptography::policy::keys::KeyKind;
    use atomos_image::pcr::{self, Phase};
    use proptest::prelude::*;

    use super::{EXPONENT, Error, KEY_BITS, PolicyKey, PolicyKeys};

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
            "PolicyKeys { moment: PolicyKey { .. }, ready: PolicyKey { .. }, pools: false }"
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
        assert_eq!(
            pcr::POOLS_READY_PATH[0],
            atomos_config::schema::vault::POOLS_PHASE
        );
        assert_eq!(pcr::POOLS_READY_PATH[1..], pcr::READY_PATH);
        let measured = [7u8; 32];
        let pooled = PolicyKeys::generate()
            .expect("two keys")
            .measuring_the_pools(true);
        assert_eq!(pooled.path(Phase::Ready), pcr::POOLS_READY_PATH);
        assert_eq!(pooled.path(Phase::Moment), Phase::Moment.path());
        let approvals = pooled.approvals(&measured).expect("signed");
        assert_eq!(approvals[0].policy, pcr::policy(&measured));
        assert_eq!(
            approvals[1].policy,
            pcr::policy(&pcr::after(&measured, &pcr::POOLS_READY_PATH))
        );
        // Signed without the word, the policy would be one PCR 11 never
        // holds on that machine.
        assert_ne!(
            approvals[1].policy,
            pcr::policy(&pcr::after(&measured, &pcr::READY_PATH))
        );
        let unpooled = pooled.measuring_the_pools(false);
        assert_eq!(unpooled.path(Phase::Ready), pcr::READY_PATH);
        assert_eq!(
            unpooled.approvals(&measured).expect("signed")[1].policy,
            pcr::policy(&pcr::after(&measured, &pcr::READY_PATH))
        );
    }

    proptest! {
        // Fewer than the tier's count: each case signs twice and verifies
        // four times with RSA-2048 keys, and a value of PCR 11 differs from
        // another in nothing the signing reads but its bytes.
        #![proptest_config(atomos_testkit::properties::with_cases(64))]

        /// Verifies: REQ-BOOT-262. Technique: property. Oracle: reference.
        ///
        /// Decision 0065: whatever PCR 11 the stub leaves, the build's two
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
            let approvals = keys().approvals(&measured).expect("signed");
            prop_assert_eq!(approvals.len(), 2);
            prop_assert_ne!(approvals[0].policy, approvals[1].policy);
            for (approval, (phase, other)) in approvals
                .iter()
                .zip([(Phase::Moment, Phase::Ready), (Phase::Ready, Phase::Moment)])
            {
                prop_assert_eq!(
                    approval.fingerprint,
                    keys().key(phase).fingerprint().expect("a print")
                );
                prop_assert_eq!(
                    approval.policy,
                    pcr::policy(&pcr::after(&measured, phase.path()))
                );
                prop_assert!(public(phase).verify(&approval.policy, &approval.signature));
                prop_assert!(!public(other).verify(&approval.policy, &approval.signature));
            }
        }
    }

    /// Verifies: REQ-BOOT-265. Technique: partition. Oracle: specification.
    #[test]
    fn the_ready_key_s_archive_carries_its_public_half_read_only_and_the_same_every_time() {
        // Oracle: the newc format the kernel unpacks (its
        // `Documentation/driver-api/early-userspace/buffer-format.rst`):
        // `070701`, the mode in the header's second field, the name, and the
        // file, then the trailer -- the directory above it, the file, and
        // nothing else.
        let laid = keys().laid().expect("laid");
        assert_eq!(laid, keys().laid().expect("laid again"));
        let mode = |header: &[u8]| {
            assert!(header.starts_with(b"070701"));
            std::str::from_utf8(&header[14..22])
                .expect("ASCII")
                .to_owned()
        };
        assert_eq!(&laid[110..117], b"atomos\0");
        assert_eq!(mode(&laid[..110]), "000041ED", "the directory, 0755");
        let name = b"atomos/tpm2-pcr-ready-public-key.pem\0";
        let at = laid
            .windows(name.len())
            .position(|window| window == name)
            .expect("the file");
        assert_eq!(
            mode(&laid[at - 110..at]),
            "00008124",
            "a regular file, 0444"
        );
        let public = keys().key(Phase::Ready).public_pem().expect("public");
        let at = (at + name.len()).next_multiple_of(4);
        assert_eq!(&laid[at..at + public.len()], public.as_slice());
        assert!(
            laid.windows(10).any(|window| window == b"TRAILER!!!"),
            "the trailer"
        );
        // The other key is not in it.
        let first = keys().key(Phase::Moment).public_pem().expect("public");
        assert!(!laid.windows(first.len()).any(|window| window == first));
    }

    /// Verifies: REQ-BOOT-123, REQ-BOOT-265. Technique: partition. Oracle: specification.
    #[test]
    fn an_initramfs_loses_a_ready_key_s_archive_at_its_end_and_nothing_else() {
        // What a test image is made of, and what a policy is given over:
        // the archive of any pair's `ready` key taken from the end, byte for
        // byte as it was laid; an initramfs that does not end with one --
        // none, one followed by more, one changed -- whole.
        use atomos_image::initramfs::{Content, Initramfs};
        let mut archive = Initramfs::new();
        archive
            .add("init", 0o755, Content::File(b"the init".to_vec()))
            .expect("added");
        let mut base = Vec::new();
        archive.write(&mut base).expect("written");
        assert_eq!(super::unlaid(&base), base.as_slice());
        assert_eq!(super::unlaid(b""), b"");
        let another = PolicyKeys::generate().expect("two keys");
        for keys in [keys(), &another] {
            let laid = [base.clone(), keys.laid().expect("laid")].concat();
            assert_eq!(super::unlaid(&laid), base.as_slice());
            // Laid again by other keys: the last archive alone.
            let again = [laid.clone(), another.laid().expect("laid")].concat();
            assert_eq!(super::unlaid(&again), laid.as_slice());
        }
        let laid = [base.clone(), keys().laid().expect("laid")].concat();
        let after = [laid.clone(), base.clone()].concat();
        assert_eq!(super::unlaid(&after), after.as_slice());
        // Its size no hexadecimal, or past the end; its trailer's padding
        // changed: no archive the key is laid in.
        let at = base.len() + super::LAID_SIZE;
        for (place, bytes) in [
            (at, b"Z".as_slice()),
            (at, b"FFFFFFFF"),
            (laid.len() - 1, &[1]),
        ] {
            let mut changed = laid.clone();
            changed[place..place + bytes.len()].copy_from_slice(bytes);
            assert_eq!(super::unlaid(&changed), changed.as_slice(), "{place}");
        }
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
        let refused = |pem: &[u8]| match PolicyKey::new(std::str::from_utf8(pem).expect("text")) {
            Err(Error::Unusable { why }) => why,
            other => panic!("taken: {other:?}"),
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
            why.contains("its exponent is 0x03") && why.contains("65537"),
            "{why}"
        );
    }
}
