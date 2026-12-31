// SPDX-License-Identifier: Apache-2.0

//! The signed policy every image carries (roadmap M8.13,
//! [decision 0065](../../../docs/decisions/0065-the-signed-pcr-policy.md)),
//! as a build asks for it: through its signer ([`crate::signing`]), which
//! holds the machine's two PCR policy keys the build never holds (roadmap
//! M15.155).
//!
//! What systemd's stub will measure of an image, and the policy it is signed
//! for, are the image format's ([`atomos_image::pcr`]); this is the keys'
//! public halves as the image names them, and the signatures as `.pcrsig`
//! carries them.
//!
//! What is decided here:
//!
//! - **A machine's own keys**, never the db key, which every machine of a
//!   project shares: an image another machine of the project signed would
//!   open what this one sealed.
//! - **RSA-2048 with the exponent 65537**, which every TPM loads: a public
//!   half of another kind or size that a signer answers is refused before
//!   an image names it (Q-202's exception, with decision 0065's reason).
//! - **Two keys, one phase each**: the first signs PCR 11 as the stub leaves
//!   it, where the vault's seal opens; the second signs it in the `ready`
//!   phase alone ([`pcr::Phase`]), where a person's wraps open. Neither
//!   key's policy holds in the other's phase, and a signer that answers one
//!   key for both is refused ([`Error::Shared`]).
//! - **The image names the keys it was signed with**: the first in
//!   `.pcrpkey`, the `ready` phase's in an archive of its own at the end of
//!   its initramfs ([`Signing::laid`]); a signature is asked only for an
//!   image that names both of the signer's keys.
//! - **The build hands over the image**, whole, in a file in memory sealed
//!   against every change, and names the bank, SHA-256 -- and, for the
//!   `ready` phase, whether the machine's barrier measures `atomos-pools`;
//!   the signer measures what PCR 11 will hold of it, works out each
//!   phase's policy and signs it -- no value of the build's is signed (the
//!   coordinator's ruling 1 on the enginesigning review). The build
//!   measures the image too, and holds each signature to its key's public
//!   half over the policy it works out itself before `.pcrsig` carries it.

use atomos_boot_disk::uki::{self, Section};
use atomos_cryptography::key::PublicKey;
use atomos_image::pcr::{self, Phase};
use atomos_signer::protocol::{Answer, Banks, Request};

use crate::signing::{Error, PolicyPublic, Signing};

/// `pem`, a PCR policy key's public half as a signer answered it, where it
/// is one every TPM loads: RSA-2048 with the exponent 65537 -- with what
/// systemd names it by.
///
/// # Errors
///
/// [`Error::Unusable`] for what is no public key in PEM, or one of another
/// kind, size or exponent.
pub(crate) fn loadable(pem: Vec<u8>) -> Result<PolicyPublic, Error> {
    let unusable = |why: String| Error::Unusable {
        what: "PCR policy key",
        why,
    };
    let key = PublicKey::read_pem(&pem).map_err(|error| {
        unusable(format!(
            "it is not a public key in PEM: {}",
            atomos_error::said(&error)
        ))
    })?;
    let (modulus, exponent) = atomos_signer::protocol::loadable_by_every_tpm(&key)
        .map_err(|unloadable| unusable(atomos_error::said(&unloadable)))?;
    Ok(PolicyPublic {
        pem,
        fingerprint: atomos_cryptography::public_key::rsa_fingerprint(&modulus, &exponent),
        key,
    })
}

impl Signing {
    /// The archive that carries the `ready` phase's public half, as the
    /// signer answers it, into the initramfs, at
    /// [`atomos_image_names::READY_POLICY_KEY`], read-only: what an image
    /// signed by this signer ends its `.initrd` with, as systemd's stub
    /// appends the archive of `.pcrpkey`'s key to the initramfs it hands the
    /// kernel ([`atomos_image::pcr::laid`]).
    ///
    /// # Errors
    ///
    /// What asking the signer said, [`Error::Unusable`] or [`Error::Shared`]
    /// for a key it answered, and [`Error::Laid`] where the archive cannot
    /// be written.
    pub fn laid(&self) -> Result<Vec<u8>, Error> {
        Ok(pcr::laid(self.ready_policy()?.pem.clone())?)
    }

    /// What `.pcrsig` carries for `image`, a whole UKI that names both of
    /// the signer's keys -- the first in `.pcrpkey`, the `ready` phase's at
    /// the end of its initramfs ([`Self::laid`]): each key's policy for its
    /// own phase alone, the first key's first, each signed by the signer and
    /// held here to its key's public half.
    ///
    /// # Errors
    ///
    /// [`Error::Mismatched`] for an image whose `.pcrpkey` names another key,
    /// or none; [`Error::Unlaid`] for one whose initramfs does not end with
    /// the `ready` phase's key; [`Error::Measured`] for one that cannot be
    /// measured, or a `.pcrsig` the JSON writer refuses; what asking the
    /// signer said; [`Error::Unbelieved`] for a signature the phase's key did
    /// not make over its policy.
    pub fn pcr_signature(&self, image: &[u8]) -> Result<Vec<u8>, Error> {
        let moment = self.policy()?;
        let ready = self.ready_policy()?;
        let named = match uki::carried(image, Section::PcrPublicKey) {
            Ok(named) => named,
            Err(uki::Error::Missing(_)) => return Err(Error::Mismatched),
            Err(error) => return Err(pcr::Error::Uki(error).into()),
        };
        if named != moment.pem.as_slice() {
            return Err(Error::Mismatched);
        }
        let initrd = uki::carried(image, Section::Initrd).map_err(pcr::Error::Uki)?;
        if !initrd.ends_with(&self.laid()?) {
            return Err(Error::Unlaid);
        }
        let measured = pcr::measured(image, pcr::SYSTEM_PROFILE)?;
        let length = u64::try_from(image.len()).unwrap_or(u64::MAX);
        let pools = self.measuring_pools();
        let first = Request::SignPolicy {
            length,
            banks: Banks::sha256(),
        };
        let second = Request::SignReadyPolicy {
            length,
            banks: Banks::sha256(),
            pools,
        };
        let approvals = [
            self.approval(
                moment,
                &first,
                image,
                &pcr::after(&measured, Phase::Moment.path()),
            )?,
            self.approval(
                ready,
                &second,
                image,
                &pcr::after(&measured, pcr::ready_path(pools)),
            )?,
        ];
        Ok(pcr::written(&approvals)?)
    }

    /// The signer's answer to `asked` for `image`, held to `public` over the
    /// policy of `value`, PCR 11 as its phase will have it: one signature,
    /// the key's over that policy.
    fn approval(
        &self,
        public: &PolicyPublic,
        asked: &Request,
        image: &[u8],
        value: &[u8; 32],
    ) -> Result<pcr::Signed, Error> {
        let signatures = self.answered_handing(asked, image, Answer::signatures)?;
        let policy = pcr::policy(value);
        let [signature] = signatures.as_slice() else {
            return Err(Error::Unanswered {
                asked: asked.operation(),
            });
        };
        if !public.key.verify(&policy, signature) {
            return Err(Error::Unbelieved);
        }
        Ok(pcr::Signed {
            fingerprint: public.fingerprint,
            policy,
            signature: signature.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;

    use atomos_cryptography::key::PublicKey;
    use atomos_image::pcr::{self, Phase};
    use atomos_signer::protocol::{Answer, EXPONENT};

    use super::loadable;
    use crate::signing::{Error, Signing};

    /// Verifies: REQ-SIGN-80. Technique: partition. Oracle: specification
    /// (decision 0065: RSA-2048, the exponent 65537).
    /// A public half the signer answers is taken only where every TPM loads
    /// it: what is no key in PEM, a key of another kind, of another size or
    /// of another exponent is refused saying which, before an image names
    /// it. Each a public half alone, made of its parts: no private key is
    /// named in the engine's signing (ci/owners.tsv).
    #[test]
    fn a_policy_key_s_public_half_is_taken_only_as_every_tpm_loads_it() {
        let refused = |pem: Vec<u8>| {
            let error = loadable(pem).map(drop).expect_err("refused");
            let said = atomos_error::said(&error);
            assert!(
                matches!(
                    &error,
                    Error::Unusable {
                        what: "PCR policy key",
                        ..
                    }
                ),
                "{said}"
            );
            said
        };
        // An odd modulus of `bytes` bytes whose top bit is set: a key of
        // `bytes * 8` bits.
        let rsa = |bytes: usize, exponent: &[u8]| {
            PublicKey::rsa(&vec![0xc3; bytes], exponent).expect("an RSA public half")
        };
        let pem = |key: &PublicKey| key.pem().expect("PEM").into_bytes();
        assert!(refused(b"no key".to_vec()).contains("not a public key in PEM"));
        let ed25519 = PublicKey::ed25519(&[1; 32]).expect("an Ed25519 public half");
        assert!(refused(pem(&ed25519)).contains("not an RSA key"));
        let every = &EXPONENT.to_be_bytes()[1..];
        assert!(refused(pem(&rsa(384, every))).contains("RSA-3072"));
        let taken = rsa(256, every);
        let (modulus, exponent) = taken.rsa_components().expect("RSA");
        assert_eq!(exponent, every);
        // The same modulus with the exponent 3, which a TPM may refuse.
        let three = PublicKey::rsa(&modulus, &[3]).expect("a key");
        let why = refused(pem(&three));
        assert!(why.contains("its exponent is 3;"), "{why}");
        let loaded = loadable(pem(&taken)).expect("taken");
        assert_eq!(loaded.pem(), pem(&taken).as_slice());
    }

    /// A build's way to a signer of a test run's own keys, on a thread.
    fn signing() -> Signing {
        let keys = atomos_build_signer::Keys::of_a_test_run().expect("a test run's keys");
        Signing::new(keys.on_a_thread().expect("a signer"))
    }

    /// The approvals `.pcrsig` carries, as `(fingerprint, policy,
    /// signature)` read back from what [`pcr::written`] wrote.
    fn approvals(written: &[u8]) -> Vec<(String, String, Vec<u8>)> {
        let text = std::str::from_utf8(written).expect("text");
        text.split("{\"pcrs\":[11],")
            .skip(1)
            .map(|entry| {
                let field = |name: &str| {
                    let from =
                        entry.find(&format!("\"{name}\":\"")).expect("the field") + name.len() + 4;
                    let rest = &entry[from..];
                    rest[..rest.find('"').expect("its end")].to_owned()
                };
                let signature =
                    atomos_cryptography::base64::decode(&field("sig")).expect("base 64");
                (field("pkfp"), field("pol"), signature)
            })
            .collect()
    }

    /// Verifies: REQ-BOOT-262, REQ-BOOT-124. Technique: partition -- a
    /// machine whose barrier measures `atomos-pools` before any pool is
    /// read, and one without. Oracle: specification (decision 0065 as
    /// amended 2026-12-29 and 2026-12-30: that word heads the path the
    /// `ready` phase's key signs, and the first key's moment ends before
    /// any word either way). The signer's two approvals of an image that
    /// names both keys are each its own phase's policy, by its own key
    /// alone, the first key's first.
    #[test]
    fn each_approval_is_its_phase_s_by_its_key_where_the_barrier_measures_the_pools_or_not() {
        assert_eq!(
            pcr::POOLS_READY_PATH[0],
            atomos_config::schema::vault::POOLS_PHASE
        );
        assert_eq!(pcr::POOLS_READY_PATH[1..], pcr::READY_PATH);
        for pools in [false, true] {
            let signing = signing().measuring_the_pools(pools);
            let moment = signing.policy().expect("the first key").pem().to_vec();
            let ready = signing
                .ready_policy()
                .expect("the ready key")
                .pem()
                .to_vec();
            assert_ne!(moment, ready);
            let laid = signing.laid().expect("laid");
            assert_eq!(laid, pcr::laid(ready.clone()).expect("laid"));
            let image = atomos_testkit::uki::with_initrd_on_systemd_stub("1", &moment, &laid);
            let written = signing.pcr_signature(&image).expect("signed");
            let measured = pcr::measured(&image, pcr::SYSTEM_PROFILE).expect("measured");
            let read = approvals(&written);
            assert_eq!(read.len(), 2, "{written:?}");
            let paths = [Phase::Moment.path(), pcr::ready_path(pools)];
            let keys = [&moment, &ready].map(|pem| PublicKey::read_pem(pem).expect("SPKI"));
            for (at, (fingerprint, policy, signature)) in read.iter().enumerate() {
                let phase = [Phase::Moment, Phase::Ready][at];
                let public = match phase {
                    Phase::Moment => signing.policy(),
                    Phase::Ready => signing.ready_policy(),
                }
                .expect("held");
                let approved = pcr::policy(&pcr::after(&measured, paths[at]));
                assert_eq!(*fingerprint, atomos_hexadecimal::encode(public.fingerprint));
                assert_eq!(*policy, atomos_hexadecimal::encode(approved));
                assert!(keys[at].verify(&approved, signature), "{phase:?}");
                assert!(!keys[1 - at].verify(&approved, signature), "{phase:?}");
            }
            // Signed without the pools' word, or with it where the barrier
            // measures none: a policy PCR 11 never holds on that machine.
            let other = pcr::policy(&pcr::after(&measured, pcr::ready_path(!pools)));
            assert_ne!(read[1].1, atomos_hexadecimal::encode(other));
        }
    }

    /// Verifies: REQ-BOOT-262, REQ-BOOT-265. Technique: fault-injection.
    /// Oracle: specification. An image that does not name both of the
    /// signer's keys is refused before the signer is asked to sign: one
    /// whose `.pcrpkey` is another key's, and one whose initramfs does not
    /// end with the `ready` key's archive.
    #[test]
    fn an_image_that_does_not_name_both_keys_is_refused_before_anything_is_signed() {
        let signing = signing();
        let moment = signing.policy().expect("the first key").pem().to_vec();
        let laid = signing.laid().expect("laid");
        let ready = signing
            .ready_policy()
            .expect("the ready key")
            .pem()
            .to_vec();
        let named_ready = atomos_testkit::uki::with_initrd_on_systemd_stub("1", &ready, &laid);
        assert!(matches!(
            signing.pcr_signature(&named_ready),
            Err(Error::Mismatched)
        ));
        let unlaid = atomos_testkit::uki::with_initrd_on_systemd_stub("1", &moment, b"initrd");
        let refused = signing.pcr_signature(&unlaid).map(|_| ());
        assert!(matches!(refused, Err(Error::Unlaid)), "{refused:?}");
        assert_eq!(
            Error::Unlaid.to_string(),
            "the image's initramfs does not end with the public half of the `ready` phase's PCR \
             policy key it is signed with: a policy nothing on the machine would be sealed to"
        );
    }

    /// Verifies: REQ-BOOT-262. Technique: fault-injection. Oracle:
    /// specification (decision 0065: two keys, one phase each). A signer
    /// that answers one public half for both phases is refused: what is
    /// sealed to the one phase would open in the other.
    #[test]
    fn a_signer_that_answers_one_key_for_both_phases_is_refused() {
        use atomos_syscall::net::{AddressFamily, SocketType};
        let every = &EXPONENT.to_be_bytes()[1..];
        let pem = PublicKey::rsa(&vec![0xc3; 256], every)
            .expect("an RSA public half")
            .pem()
            .expect("PEM")
            .into_bytes();
        let (build, signer) =
            atomos_syscall::net::socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None)
                .expect("a pair");
        let answering = pem.clone();
        std::thread::spawn(move || {
            // One public half, whatever is asked: the build asks the two
            // phases' keys alone.
            let _served = atomos_signer::session::serve(signer, |_, _: Option<OwnedFd>| {
                Answer::Public(answering.clone())
            });
        });
        let signing = Signing::new(atomos_signer::session::Session::new(build));
        assert_eq!(
            signing.policy().expect("the first key").pem(),
            pem.as_slice()
        );
        let error = signing
            .ready_policy()
            .map(|_| ())
            .expect_err("one key twice");
        assert!(
            matches!(error, Error::Shared),
            "{}",
            atomos_error::said(&error)
        );
        assert_eq!(
            atomos_error::said(&error),
            "the `ready` phase's PCR policy key is the first PCR policy key: a key of its own signs \
             the `ready` phase, or what is sealed to the one phase opens in the other"
        );
    }
}
