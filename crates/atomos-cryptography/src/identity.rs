// SPDX-License-Identifier: Apache-2.0

//! One seed, every key of an identity (roadmap M4.19; the standard's
//! section 3.3): a person's or a project's 32-byte seed makes the
//! composite signing key, the HPKE recipient key and the SSH login key,
//! each by its own label, so that no two of them share a byte of
//! derivation and the seed is the one secret kept.
//!
//! ```text
//! seed --signature::SigningKey::from_seed-----------------> composite signing key
//!         (ML-DSA-87's xi under "atomos composite ml-dsa-87 v1",
//!          the P-384 scalar under "atomos composite ecdsa-p384 v1")
//! seed --HKDF-SHA-256 "atomos hpke mlkem1024-p384 v1"--> ikm
//!         --HPKE DeriveKeyPair(ikm)----------------------> HPKE recipient key
//! seed --HKDF-SHA-256 "atomos ssh ed25519 v1"----------> Ed25519 seed
//!         --RFC 8032 5.1.5-------------------------------> SSH login key
//! ```
//!
//! The labels name the key, never the role: an administrator's seed file
//! and the project's recovery key -- whose seed `atomos-recovery` derives
//! under its kind and scope first -- make their keys by this one
//! construction, and every seed-held identity after them will. The HPKE
//! pair is HPKE's own `DeriveKeyPair` ([`crate::hpke`]), the KEM's
//! specification's derivation byte for byte, handed 32 bytes of the
//! seed's own; the composite's halves are [`crate::signature`]'s, made
//! from the seed as it is; the SSH key is Ed25519, the one kind OpenSSH's
//! agents and servers take for a person's login today, kept apart from
//! the composite as RFC 10073 section 9.3 asks of a component key.
//!
//! Nothing of a private key is printed, and every intermediate secret
//! lives in `atomos_secret`'s boxes, wiped when it goes.

#![expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]

use atomos_secret::{Key, SecretBox};

use crate::{derive, hpke, key, signature};

/// The label the HPKE recipient key's input keying material is derived
/// from a seed under.
const RECIPIENT: &[u8] = b"atomos hpke mlkem1024-p384 v1";

/// The label the SSH login key's Ed25519 seed is derived from a seed under.
const LOGIN: &[u8] = b"atomos ssh ed25519 v1";

/// Which key of an identity could not be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Component {
    /// The composite signing key.
    Signing,
    /// The HPKE recipient key.
    Recipient,
    /// The SSH login key.
    Login,
}

impl std::fmt::Display for Component {
    /// What the key is, as a sentence names it.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Signing => "composite signing key",
            Self::Recipient => "HPKE recipient key",
            Self::Login => "SSH login key",
        })
    }
}

atomos_error::error! {
    /// A key of an identity that OpenSSL would not make of its seed.
    #[error("the {component} could not be made from the seed: {why}")]
    #[derive(Debug)]
    pub struct Unmade {
        /// Which key.
        pub component: Component,
        /// What OpenSSL said.
        pub why: crate::Refused,
    }
}

/// Every private key one seed makes. Printed as its name alone.
pub struct Identity {
    signing: signature::SigningKey,
    recipient: hpke::PrivateKey,
    login: key::PrivateKey,
}

impl std::fmt::Debug for Identity {
    /// By its name alone: nothing of a key is printed.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Identity")
    }
}

impl Identity {
    /// The keys `seed` makes: the same keys for the same seed, every time,
    /// and keys nobody without it can foresee for any other.
    ///
    /// # Errors
    ///
    /// [`Unmade`], naming the key OpenSSL refused to derive or make.
    pub fn from_seed(seed: &Key) -> Result<Self, Unmade> {
        let signing = signature::SigningKey::from_seed(seed).map_err(|unmade| Unmade {
            component: Component::Signing,
            why: unmade.why,
        })?;
        let recipient = hpke::PrivateKey::derive(&material(seed, RECIPIENT, Component::Recipient)?)
            .map_err(|why| Unmade {
                component: Component::Recipient,
                why,
            })?;
        let mut login_seed = SecretBox::new(Box::new([0u8; key::SEED]));
        subkey(
            seed,
            LOGIN,
            login_seed.expose_secret_mut(),
            Component::Login,
        )?;
        let login =
            key::PrivateKey::ed25519_from_seed(login_seed.expose_secret()).map_err(|why| {
                Unmade {
                    component: Component::Login,
                    why,
                }
            })?;
        Ok(Self {
            signing,
            recipient,
            login,
        })
    }

    /// The composite signing key: what signs for the identity.
    #[must_use]
    pub fn signing(&self) -> &signature::SigningKey {
        &self.signing
    }

    /// The HPKE recipient key: what opens what is encrypted to the identity.
    #[must_use]
    pub fn recipient(&self) -> &hpke::PrivateKey {
        &self.recipient
    }

    /// The SSH login key, Ed25519: what an SSH agent holds for the identity.
    #[must_use]
    pub fn login(&self) -> &key::PrivateKey {
        &self.login
    }

    /// The public halves of every key.
    ///
    /// # Errors
    ///
    /// [`Unmade`] where OpenSSL would not say the login key's public half.
    pub fn public(&self) -> Result<Public, Unmade> {
        let refused = |why| Unmade {
            component: Component::Login,
            why,
        };
        let raw = self
            .login
            .public()
            .and_then(|public| public.raw())
            .map_err(refused)?;
        let login = <[u8; key::SEED]>::try_from(raw.as_slice())
            .map_err(|_| refused(crate::Refused::policy("an Ed25519 point is 32 bytes")))?;
        Ok(Public {
            signing: self.signing.public(),
            recipient: self.recipient.public_key().clone(),
            login,
        })
    }
}

/// The public halves of an identity's keys: what a record of the identity
/// holds, and what a seed is verified against.
#[derive(Debug, Clone)]
pub struct Public {
    /// The composite signing key's.
    pub signing: signature::PublicKey,
    /// The HPKE recipient key's.
    pub recipient: hpke::PublicKey,
    /// The SSH login key's Ed25519 point (RFC 8032), 32 bytes.
    pub login: [u8; key::SEED],
}

impl PartialEq for Public {
    /// The same keys: each half's encoding the same.
    fn eq(&self, other: &Self) -> bool {
        self.signing == other.signing
            && self.recipient.bytes() == other.recipient.bytes()
            && self.login == other.login
    }
}

impl Eq for Public {}

impl Public {
    /// The halves as a record writes them, each in its one writing: the
    /// composite key's `SubjectPublicKeyInfo` in base64, the HPKE key's
    /// encoding in base64, and the SSH key as OpenSSH writes it,
    /// `ssh-ed25519 <base64>` -- in [`Component`]'s order.
    #[must_use]
    pub fn written(&self) -> [String; 3] {
        let login = crate::ssh::wire::ed25519_blob(&self.login);
        [
            self.signing.to_text(),
            crate::base64::encode(self.recipient.bytes()),
            format!(
                "{} {}",
                crate::ssh::wire::ED25519_TEXT,
                crate::base64::encode(&login)
            ),
        ]
    }

    /// Each half's fingerprint, in [`Component`]'s order: what two people
    /// compare by voice -- `SHA256:` and a SHA-256 in unpadded base64, of
    /// the login key's blob as `ssh-keygen -l` takes it, and of the
    /// signing key's `SubjectPublicKeyInfo` and the recipient key's
    /// encoding, the bytes each is written as.
    #[must_use]
    pub fn fingerprints(&self) -> [String; 3] {
        let said = |digest: [u8; crate::digest::SHA256]| {
            format!(
                "SHA256:{}",
                crate::base64::encode(&digest).trim_end_matches('=')
            )
        };
        [
            said(crate::digest::content(&self.signing.to_der())),
            said(crate::digest::content(self.recipient.bytes())),
            said(crate::digest::standard(
                crate::digest::Standard::OpenSshFingerprint,
                &crate::ssh::wire::ed25519_blob(&self.login),
            )),
        ]
    }

    /// The halves `written` says, in [`Component`]'s order, as
    /// [`Self::written`] writes them and in no other way.
    ///
    /// # Errors
    ///
    /// The component whose writing is no key of its kind, or not its one
    /// writing.
    pub fn read([signing, recipient, login]: [&str; 3]) -> Result<Self, Component> {
        /// The bytes `text` says in base64, where it is their one writing.
        fn decoded(text: &str) -> Option<Vec<u8>> {
            crate::base64::decode(text)
                .ok()
                .filter(|bytes| crate::base64::encode(bytes) == text)
        }
        let signing = signature::PublicKey::read_text(signing).map_err(|_| Component::Signing)?;
        let recipient = decoded(recipient)
            .filter(|bytes| bytes.len() == hpke::PUBLIC_KEY)
            .and_then(|bytes| hpke::PublicKey::read(&bytes).ok())
            .ok_or(Component::Recipient)?;
        let login = login
            .strip_prefix(crate::ssh::wire::ED25519_TEXT)
            .and_then(|rest| rest.strip_prefix(' '))
            .and_then(decoded)
            .and_then(|blob| match crate::ssh::wire::KeyBlob::read(&blob) {
                Ok(crate::ssh::wire::KeyBlob::Ed25519(point)) => Some(point),
                _ => None,
            })
            .ok_or(Component::Login)?;
        Ok(Self {
            signing,
            recipient,
            login,
        })
    }
}

/// `into` filled with what `seed` gives under `label`, refused as
/// `component`'s.
fn subkey(seed: &Key, label: &[u8], into: &mut [u8], component: Component) -> Result<(), Unmade> {
    derive::subkey(seed.expose_secret(), label, into).map_err(|underived| Unmade {
        component,
        why: underived.why,
    })
}

/// [`hpke::KEY_MATERIAL`] bytes of input keying material `seed` gives
/// under `label`.
fn material(seed: &Key, label: &[u8], component: Component) -> Result<SecretBox<[u8]>, Unmade> {
    let mut material: SecretBox<[u8]> =
        SecretBox::new(vec![0u8; hpke::KEY_MATERIAL].into_boxed_slice());
    subkey(seed, label, material.expose_secret_mut(), component)?;
    Ok(material)
}

#[cfg(test)]
mod tests {
    use atomos_secret::{Key, SecretBox};
    use proptest::prelude::*;

    use super::{Component, Identity, LOGIN, Public, RECIPIENT, Unmade};
    use crate::{hpke, key, signature};

    fn seed(bytes: [u8; 32]) -> Key {
        SecretBox::new(Box::new(bytes))
    }

    fn hex32(text: &str) -> [u8; 32] {
        atomos_hexadecimal::decode(text).expect("32 bytes as hexadecimal")
    }

    /// Verifies: REQ-VAULT-207. Technique:
    /// known answer. Oracle: RFC 5869 (HKDF-SHA-256, no salt) and RFC 8032
    /// section 5.1.5, both computed by an implementation written apart from
    /// this crate's (Python's `hmac` and a reference Ed25519 of the RFC's
    /// formulas, which reproduce RFC 5869's case 3 and RFC 8032's test 1);
    /// the composite's key of the seed of twos is the one
    /// `signature`'s own vectors bless and OpenSSL's commands derive.
    #[test]
    fn each_key_of_a_seed_is_the_one_its_label_and_its_specification_make() {
        for (bytes, ikm, login_seed, login) in [
            (
                [2u8; 32],
                "6696448d566bd1d6e38b1662d871806ba93b88e5d67b6fc4f461949b1ca2c8c0",
                "d5197452b4a87de401805fcc3182f0060aebfd5f86df877d9587e37d55c22237",
                "628f3fe1cb111d885f3858499dd1a04fd4425250682a357b7e4fd84bec5d90fc",
            ),
            (
                std::array::from_fn(|at| u8::try_from(at).expect("below 32")),
                "9862bf889965423090aa74ccdf2221726a1083eea195d9dc1c9021e4f25d35ea",
                "3f2b91c84fa87769e6ef1a472db87f03bfd5e6b6fb45765266aab9f2bd8aa490",
                "8f0398b041efac9db60e90c667858c118e7a1894ce48ed38d5c8d956cd2b675e",
            ),
        ] {
            let identity = Identity::from_seed(&seed(bytes)).expect("an identity");
            let public = identity.public().expect("its public halves");
            // HKDF of the seed under each label, as RFC 5869 computes it.
            let mut derived = [0u8; 32];
            crate::derive::subkey(&bytes, RECIPIENT, &mut derived).expect("derived");
            assert_eq!(atomos_hexadecimal::encode(derived), ikm);
            crate::derive::subkey(&bytes, LOGIN, &mut derived).expect("derived");
            assert_eq!(atomos_hexadecimal::encode(derived), login_seed);
            // The login key is the Ed25519 key of that seed.
            assert_eq!(atomos_hexadecimal::encode(public.login), login);
            let seed_of_login = identity.login().ed25519_seed().expect("a seed");
            assert_eq!(seed_of_login.expose_secret(), &hex32(login_seed));
            // The recipient key is HPKE's DeriveKeyPair of that material.
            let material: SecretBox<[u8]> = SecretBox::new(Box::from(hex32(ikm).as_slice()));
            let derived_pair = hpke::PrivateKey::derive(&material).expect("a pair");
            assert_eq!(public.recipient.bytes(), derived_pair.public_key().bytes());
            // The signing key is the composite's of the seed as it is.
            let composite = signature::SigningKey::from_seed(&seed(bytes)).expect("a key");
            assert_eq!(public.signing, composite.public());
        }
        // The seed of twos' composite key: `signature`'s blessed digest.
        let twos = Identity::from_seed(&seed([2; 32])).expect("an identity");
        assert_eq!(
            atomos_hexadecimal::encode(atomos_openssl::sha::sha512(
                &twos.signing().public().to_bytes()
            )),
            "09575eb065abdeb170051ae5e96524ec4cd9d670ae88a4914f1b58f051e6b3db\
             88db984147a075da57c1b0b17df8ec5b8f16157421460f15e390366cee1740e8"
        );
    }

    /// Verifies: REQ-VAULT-207. Technique: state (round trip). Oracle:
    /// invariant -- what one key of an identity makes, the identity's own
    /// public half of it takes: a signature verifies under its namespace, a
    /// message sealed to the recipient key opens with it.
    #[test]
    fn every_key_of_an_identity_works_with_its_own_public_half() {
        let identity = Identity::from_seed(&seed([7; 32])).expect("an identity");
        let public = identity.public().expect("public");
        let signed = identity
            .signing()
            .sign(signature::Namespace::Ledger, b"statement")
            .expect("signed");
        assert!(public.signing.verify(
            signature::Namespace::Ledger,
            b"statement",
            signed.as_bytes()
        ));
        let (encapsulated, mut sender) =
            hpke::SenderContext::new(&public.recipient, b"info").expect("a context");
        let sealed = sender.seal(b"", b"a secret").expect("sealed");
        let mut recipient =
            hpke::RecipientContext::new(identity.recipient(), &encapsulated, b"info")
                .expect("its context");
        let opened = recipient.open(b"", &sealed).expect("opened");
        assert_eq!(opened.expose_secret(), b"a secret");
        let login_signature = identity.login().sign(b"login").expect("signed");
        let login_key = key::PublicKey::ed25519(&public.login).expect("a key");
        assert!(login_key.verify(b"login", &login_signature));
    }

    /// Verifies: REQ-VAULT-207. Technique: round trip and boundary. Oracle:
    /// invariant -- the halves as a record writes them read back as the
    /// same keys, the login key as OpenSSH writes it; a writing changed in
    /// one half, or the halves swapped, is refused as that half's.
    #[test]
    fn the_public_halves_read_back_as_written_and_a_wrong_half_is_named() {
        let public = Identity::from_seed(&seed([7; 32]))
            .and_then(|identity| identity.public())
            .expect("public");
        let written = public.written();
        assert!(written[2].starts_with("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI"));
        let [signing, recipient, login] = written.each_ref().map(String::as_str);
        assert_eq!(Public::read([signing, recipient, login]), Ok(public));
        let spaced = format!("{recipient} ");
        let rsa = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDb";
        for (halves, component) in [
            ([recipient, recipient, login], Component::Signing),
            ([signing, signing, login], Component::Recipient),
            ([signing, spaced.as_str(), login], Component::Recipient),
            ([signing, recipient, &login[1..]], Component::Login),
            ([signing, recipient, rsa], Component::Login),
            (
                [signing, recipient, &login[..login.len() - 1]],
                Component::Login,
            ),
        ] {
            assert_eq!(Public::read(halves), Err(component), "{component}");
        }
    }

    /// Verifies: decision 0452. Technique: known answer. Oracle: OpenSSH's
    /// fingerprint of the login keys of the known answers above, computed
    /// apart from this crate (Python's `hashlib` over the key's blob, RFC
    /// 4253 section 6.6), and the invariant that each other fingerprint is
    /// of the bytes its half is written as -- three apart, another seed's
    /// others.
    #[test]
    fn a_seed_s_keys_are_fingerprinted_each_as_its_writing_and_the_login_as_openssh_does() {
        for (bytes, login) in [
            (
                [2u8; 32],
                "SHA256:Twd+DNK/MUhgXnCn/0nXI1iPyh+TJ1g5cvTQHNi43pY",
            ),
            (
                std::array::from_fn(|at| u8::try_from(at).expect("below 32")),
                "SHA256:we+56EoZF6BUaISMKiSASsmXApBtnF1htgrICwzNwgY",
            ),
        ] {
            let public = Identity::from_seed(&seed(bytes))
                .and_then(|identity| identity.public())
                .expect("public");
            let [signing, recipient, said_login] = public.fingerprints();
            assert_eq!(said_login, login);
            let [written_signing, written_recipient, _] = public.written();
            for (fingerprint, written) in [
                (&signing, &written_signing),
                (&recipient, &written_recipient),
            ] {
                let digest =
                    crate::digest::content(&crate::base64::decode(written).expect("base64"));
                let expected = crate::base64::encode(&digest);
                assert_eq!(
                    fingerprint.strip_prefix("SHA256:"),
                    Some(expected.trim_end_matches('='))
                );
            }
            assert!(signing != recipient && recipient != said_login);
        }
        let one = Identity::from_seed(&seed([2; 32]))
            .and_then(|identity| identity.public())
            .expect("public")
            .fingerprints();
        let other = Identity::from_seed(&seed([3; 32]))
            .and_then(|identity| identity.public())
            .expect("public")
            .fingerprints();
        assert!(one.iter().zip(&other).all(|(one, other)| one != other));
    }

    /// Verifies: REQ-VAULT-207. Technique: known answer. Oracle: invariant
    /// -- a printed identity, its error, or a component says nothing of a key.
    #[test]
    fn an_identity_says_nothing_of_its_keys_and_a_refusal_names_the_key() {
        let identity = Identity::from_seed(&seed([9; 32])).expect("an identity");
        assert_eq!(format!("{identity:?}"), "Identity");
        let refused = Unmade {
            component: Component::Recipient,
            why: crate::Refused::policy("a reason"),
        };
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with("the HPKE recipient key could not be made"),
            "{said}"
        );
        for (component, word) in [
            (Component::Signing, "composite signing key"),
            (Component::Recipient, "HPKE recipient key"),
            (Component::Login, "SSH login key"),
        ] {
            assert_eq!(component.to_string(), word);
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-VAULT-207. Technique: property. Oracle: invariant
        /// -- one seed makes the same keys every time, its four keys are
        /// four (no two public halves alike, the composite's two halves
        /// included), and another seed makes other keys.
        #[test]
        fn a_seed_makes_its_keys_every_time_four_apart_and_another_seed_others(
            one in any::<[u8; 32]>(),
            other in any::<[u8; 32]>(),
        ) {
            let first = Identity::from_seed(&seed(one)).expect("an identity");
            let public = first.public().expect("public");
            let again = Identity::from_seed(&seed(one)).expect("an identity");
            prop_assert_eq!(&public, &again.public().expect("public"));
            let signing = public.signing.to_bytes();
            let (ml_dsa, p384) = signing.split_at(2592);
            let recipient = public.recipient.bytes();
            let (ml_kem, point) = recipient.split_at(1568);
            // Each half's first 32 bytes after a point's form byte: five
            // keys of 2^256 each, so a coincidence is no chance at all.
            let halves: [&[u8]; 5] = [ml_dsa, &p384[1..], ml_kem, &point[1..], &public.login];
            for (at, half) in halves.iter().enumerate() {
                for later in &halves[at + 1..] {
                    prop_assert_ne!(&half[..32], &later[..32]);
                }
            }
            if one != other {
                let others = Identity::from_seed(&seed(other)).expect("an identity");
                let others = others.public().expect("public");
                prop_assert_ne!(&public.signing, &others.signing);
                prop_assert_ne!(public.recipient.bytes(), others.recipient.bytes());
                prop_assert_ne!(public.login, others.login);
            }
        }
    }
}
