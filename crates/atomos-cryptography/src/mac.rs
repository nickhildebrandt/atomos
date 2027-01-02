// SPDX-License-Identifier: Apache-2.0

//! A MAC: HMAC (RFC 2104) over the digest the policy names, [`policy::MAC`]
//! -- HMAC-SHA-256, which TSIG (RFC 8945 section 6) requires every
//! implementation to have -- or, where a protocol fixes the digest, its row
//! of the policy ([`Key::over`]: TPM 2.0's `KDFa` and a credential's
//! integrity under the name algorithm's digest, TLS 1.3's PSK binder under
//! its suite's).
//!
//! **atomos's own keyed integrity is this MAC, in one construction**
//! (D-20270101-1108-6): where atomos proves to itself alone that data it
//! wrote is its own -- a vault's last line, the configuration editor's
//! names and journals, the machine record's copies -- the data carries a
//! tag, HMAC-SHA-256 under a key HKDF-SHA-256 derives for that use alone
//! from the key the data belongs to, under a label of its own
//! ([`Key::derived`]): never an AEAD over an empty text, and never the key
//! that encrypts the data. A signature stays for what others verify.
//!
//! A key is at least 256 bits, as the policy's row says: one of atomos's
//! own -- drawn, or written into a vault by atomos -- is
//! [`atomos_secret::KEY`] bytes by its type ([`Key::new`]), so that no
//! shorter one can be handed over. A key whose length a protocol fixes is
//! taken at that length by [`Key::over`] (EX-5), and each such protocol is
//! named in the policy's row ([`policy::Purpose::Mac`]): DNS's TSIG secret
//! a provider gives, `SigV4`'s chain from a secret access key, TLS 1.3's
//! finished key for a PSK binder, and TPM 2.0's credential keys. A foreign
//! length is not any length: a TSIG secret is held to [`FLOOR`] where it
//! is read (REQ-CRYPTO-166).
//!
//! The one route of every HMAC in atomos, a protocol's or its own (the HMAC
//! inside a key derivation function OpenSSL computes whole, such as HKDF,
//! is that function's): a key is made once, as an OpenSSL MAC context keyed
//! under its digest, and each message's MAC is made on a duplicate of that
//! context. What a message costs is OpenSSL's copy of the keyed context,
//! with that copy's own allocations; no key object, signer or fetch is made
//! for it. A tag is written into an array of the length the caller fixes:
//! the MAC whole, or its first bytes where a protocol truncates it or
//! atomos's own use keeps fewer (RFC 2104 section 5; the configuration
//! editor's write names keep 128 bits), and it is compared in constant
//! time.

use atomos_openssl::mac::MacCtx;
use atomos_openssl::md::MAX_LENGTH;
use atomos_secret::{SecretBox, Zeroize};

use crate::derive;
use crate::digest::Sha2;
use crate::policy::keys::{KeyKind, Origin};
use crate::policy::{self, Digest, MacProfile};
use crate::secret;

/// How long a MAC of the policy's profile is, in bytes ([`policy::MAC`]).
pub const LENGTH: usize = policy::MAC.digest.length();

/// The fewest bytes of an HMAC key, the policy's floor of 256 bits
/// ([`policy::MAC`]): what a key of atomos's own is by its type
/// ([`Key::new`]), and what a key whose length a provider chose -- a TSIG
/// secret -- is held to where it is read, before it is keyed
/// (REQ-CRYPTO-166).
pub const FLOOR: usize = policy::MAC.floor / 8;

/// A key of atomos's own is a secret of [`atomos_secret::KEY`] bytes by
/// its type ([`Key::new`]): no fewer than the policy's floor, held here at
/// build time.
const _: () = assert!(
    atomos_secret::KEY >= FLOOR,
    "a key of atomos's own reaches the policy's floor"
);

/// OpenSSL would not hold the secret as a key or would not MAC with it, or
/// a tag was asked longer than the key's MAC.
#[derive(Debug, thiserror::Error)]
#[error("{why}")]
pub struct Refused {
    /// What OpenSSL said, or what this module refused before asking it.
    pub why: crate::Refused,
}

impl From<atomos_openssl::error::ErrorStack> for Refused {
    fn from(stack: atomos_openssl::error::ErrorStack) -> Self {
        Self { why: stack.into() }
    }
}

impl From<Refused> for crate::Refused {
    /// The crate's refusal it carries, for a caller inside the crate whose
    /// refusals are the crate's.
    fn from(refused: Refused) -> Self {
        refused.why
    }
}

/// A key a peer shares, or one atomos derives for its own keyed integrity,
/// over its digest: a MAC context keyed once.
pub struct Key {
    /// The digest HMAC runs over.
    digest: Digest,
    /// The context, keyed, which no message is fed to: each message's MAC
    /// is made on a duplicate.
    keyed: MacCtx,
    /// How many bytes its secret is.
    secret_length: usize,
}

impl std::fmt::Debug for Key {
    /// Its digest, and nothing of the secret.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Key")
            .field("digest", &self.digest)
            .finish_non_exhaustive()
    }
}

impl Key {
    /// A key of atomos's own whose secret is `secret`, of the policy's
    /// profile ([`policy::MAC`]): HMAC-SHA-256 under [`atomos_secret::KEY`]
    /// bytes, 256 bits, by the secret's type -- the policy's floor, which
    /// no shorter secret reaches, and no shorter one builds. For a key
    /// atomos makes: drawn from the private generator, or written into a
    /// vault by atomos.
    ///
    /// ```
    /// use atomos_cryptography::mac::Key;
    ///
    /// let own = atomos_secret::SecretBox::new(Box::new([7_u8; 32]));
    /// assert!(Key::new(&own).is_ok());
    /// ```
    ///
    /// A secret of 128 bits is none of atomos's own:
    ///
    /// ```compile_fail
    /// use atomos_cryptography::mac::Key;
    ///
    /// let short = atomos_secret::SecretBox::new(Box::new([7_u8; 16]));
    /// assert!(Key::new(&short).is_ok());
    /// ```
    ///
    /// # Errors
    ///
    /// [`Refused`], where OpenSSL would not hold it.
    pub fn new(secret: &atomos_secret::Key) -> Result<Self, Refused> {
        Self::of(secret.expose_secret(), policy::MAC)
    }

    /// The key of atomos's own keyed integrity for one use, of `kind`: the
    /// policy's HMAC-SHA-256 ([`Key::new`]) under the [`atomos_secret::KEY`]
    /// bytes HKDF-SHA-256 derives from `from` under `label`
    /// ([`derive::subkey`]), wiped once the context is keyed -- never
    /// `from` itself, which encrypts or derives what else it is for. `kind`
    /// is the register's row of the key: one derived from another for a MAC
    /// ([`Origin::Derived`], [`policy::Purpose::Mac`]), so that no such key
    /// is made that the register does not hold.
    ///
    /// # Errors
    ///
    /// [`Refused`], where `kind` is no MAC key derived from another, or the
    /// derivation or OpenSSL refused.
    pub fn derived(
        kind: KeyKind,
        from: &atomos_secret::Key,
        label: &[u8],
    ) -> Result<Self, Refused> {
        let row = kind.row();
        if row.purpose != policy::Purpose::Mac || !matches!(row.origin, Origin::Derived(_)) {
            return Err(Refused {
                why: crate::Refused::policy(
                    "a key derived for a MAC of a kind the register neither derives from another \
                     key nor has MAC",
                ),
            });
        }
        let mut derivation = Ok(());
        let subkey = SecretBox::init_with_mut(|subkey: &mut [u8; atomos_secret::KEY]| {
            derivation = derive::subkey(from.expose_secret(), label, subkey);
        });
        derivation.map_err(|underived| Refused { why: underived.why })?;
        Self::new(&subkey)
    }

    /// The key whose secret is `secret`, of the length a protocol fixes,
    /// its MACs over `digest`, where a protocol fixes the digest: the
    /// policy's row of that digest ([`policy::MAC`], [`policy::MAC_SHA384`],
    /// [`policy::MAC_SHA512`]). For a key whose length is the protocol's
    /// or its peer's, never atomos's (EX-5), each such protocol named in
    /// the policy's row ([`policy::Purpose::Mac`]); a key atomos makes is
    /// [`Key::new`]'s. That the length is foreign says nothing of whether
    /// it is enough: where a person chooses whom to take a key from -- a
    /// TSIG secret -- it is held to [`FLOOR`] where it is read, before it
    /// reaches here (REQ-CRYPTO-166).
    ///
    /// # Errors
    ///
    /// [`Refused`], where `secret` is empty or OpenSSL would not hold it.
    pub fn over(digest: Sha2, secret: &[u8]) -> Result<Self, Refused> {
        let profile = match digest {
            Sha2::Sha256 => policy::MAC,
            Sha2::Sha384 => policy::MAC_SHA384,
            Sha2::Sha512 => policy::MAC_SHA512,
        };
        Self::of(secret, profile)
    }

    /// The key of `secret` under `profile`, its context keyed once.
    fn of(secret: &[u8], profile: MacProfile) -> Result<Self, Refused> {
        if secret.is_empty() {
            return Err(Refused {
                why: crate::Refused::policy("an HMAC key of no bytes, which authenticates nothing"),
            });
        }
        let digest = profile.digest;
        let keyed = MacCtx::hmac(digest.md(), secret)?;
        Ok(Self {
            digest,
            keyed,
            secret_length: secret.len(),
        })
    }

    /// The digest this key's HMAC runs over.
    #[must_use]
    pub const fn digest(&self) -> Digest {
        self.digest
    }

    /// How long its MACs are, in bytes: its digest's length.
    #[must_use]
    pub const fn length(&self) -> usize {
        self.digest.length()
    }

    /// How many bytes its secret is: what a use that asks for a key as long
    /// as the digest's output (RFC 7518 section 3.2) holds it to.
    #[must_use]
    pub const fn secret_length(&self) -> usize {
        self.secret_length
    }

    /// A message to be fed in pieces ([`Message::update`]), its MAC made
    /// under this key.
    ///
    /// # Errors
    ///
    /// [`Refused`], where OpenSSL would not copy the key's context.
    pub fn message(&self) -> Result<Message, Refused> {
        Ok(Message {
            digest: self.digest,
            context: self.keyed.duplicate()?,
        })
    }

    /// The MAC of `message` under this key, whole: `N` is the digest's
    /// length.
    ///
    /// # Errors
    ///
    /// [`Refused`], where `N` is not the digest's length, or OpenSSL would
    /// not MAC.
    pub fn sign<const N: usize>(&self, message: &[u8]) -> Result<[u8; N], Refused> {
        let mut fed = self.message()?;
        fed.update(message)?;
        fed.tag(Cut::Whole)
    }

    /// The first `N` bytes of the MAC of `message` under this key: the MAC
    /// truncated as the caller's protocol truncates it (RFC 2104 section
    /// 5), or whole where `N` is the digest's length.
    ///
    /// # Errors
    ///
    /// [`Refused`], where `N` is longer than the digest's length, or
    /// OpenSSL would not MAC.
    pub fn sign_truncated<const N: usize>(&self, message: &[u8]) -> Result<[u8; N], Refused> {
        let mut fed = self.message()?;
        fed.update(message)?;
        fed.tag(Cut::Truncated)
    }

    /// Whether `tag` is the whole MAC of `message` under this key, compared
    /// in constant time: `N` is the digest's length, and a tag of any other
    /// length is not.
    ///
    /// # Errors
    ///
    /// [`Refused`], where `N` is not the digest's length, or OpenSSL would
    /// not MAC.
    pub fn verify<const N: usize>(&self, message: &[u8], tag: &[u8]) -> Result<bool, Refused> {
        let mut fed = self.message()?;
        fed.update(message)?;
        fed.verify::<N>(tag)
    }

    /// Whether `tag` is the MAC of `message` under this key truncated to
    /// the `N` bytes the caller's protocol fixes, compared in constant
    /// time: a tag of any other length is not.
    ///
    /// # Errors
    ///
    /// [`Refused`], where `N` is longer than the digest's length, or
    /// OpenSSL would not MAC.
    pub fn verify_truncated<const N: usize>(
        &self,
        message: &[u8],
        tag: &[u8],
    ) -> Result<bool, Refused> {
        let mut fed = self.message()?;
        fed.update(message)?;
        let made: [u8; N] = fed.tag(Cut::Truncated)?;
        Ok(secret::equal(&made, tag))
    }

    /// The key, over the same digest, whose secret is this key's MAC of
    /// `message`: the step of a key derived as a chain of MACs, as `SigV4`
    /// derives its signing key -- `HMAC(HMAC(HMAC(HMAC("AWS4" + secret,
    /// date), region), service), "aws4_request")`. The MAC is written into
    /// a wiped box and keys the context that made it from there: no step
    /// of the chain is held anywhere else.
    ///
    /// # Errors
    ///
    /// [`Refused`], where OpenSSL would not MAC, or would not key a context
    /// with the MAC.
    pub fn chained(&self, message: &[u8]) -> Result<Self, Refused> {
        let mut context = self.keyed.duplicate()?;
        context.update(message)?;
        let mut step = atomos_secret::bytes(&[0; MAX_LENGTH]);
        let written = context.finish(step.expose_secret_mut())?;
        context.rekey(&step.expose_secret()[..written])?;
        Ok(Self {
            digest: self.digest,
            keyed: context,
            secret_length: written,
        })
    }
}

/// A message whose MAC is being made under a key, fed in pieces: the
/// key's context duplicated, which the key is left as it was by.
pub struct Message {
    /// The digest HMAC runs over.
    digest: Digest,
    /// The duplicate, fed.
    context: MacCtx,
}

impl std::fmt::Debug for Message {
    /// Its digest, and nothing of the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Message")
            .field("digest", &self.digest)
            .finish_non_exhaustive()
    }
}

impl Message {
    /// Feeds the next piece of the message: the pieces in turn have the
    /// MAC of the message they make together.
    ///
    /// # Errors
    ///
    /// [`Refused`], where OpenSSL would not feed the MAC.
    pub fn update(&mut self, piece: &[u8]) -> Result<(), Refused> {
        Ok(self.context.update(piece)?)
    }

    /// The MAC of what was fed, whole: `N` is the digest's length.
    ///
    /// # Errors
    ///
    /// [`Refused`], where `N` is not the digest's length, or OpenSSL would
    /// not finish the MAC.
    pub fn finish<const N: usize>(self) -> Result<[u8; N], Refused> {
        self.tag(Cut::Whole)
    }

    /// Whether `tag` is the whole MAC of what was fed, compared in constant
    /// time: `N` is the digest's length, and a tag of any other length is
    /// not.
    ///
    /// # Errors
    ///
    /// [`Refused`], where `N` is not the digest's length, or OpenSSL would
    /// not finish the MAC.
    pub fn verify<const N: usize>(self, tag: &[u8]) -> Result<bool, Refused> {
        let made: [u8; N] = self.tag(Cut::Whole)?;
        Ok(secret::equal(&made, tag))
    }

    /// Writes the MAC of what was fed, whole, into `out`, which is as long
    /// as the key's MAC ([`Key::length`]): for a caller whose protocol
    /// names the digest at run time, the MAC kept where it chooses -- a
    /// wiped box, where it is key material.
    ///
    /// # Errors
    ///
    /// [`Refused`], where `out` is not the digest's length, or OpenSSL would
    /// not finish the MAC.
    pub fn finish_into(mut self, out: &mut [u8]) -> Result<(), Refused> {
        if out.len() != self.digest.length() {
            return Err(Refused {
                why: crate::Refused::policy("a whole tag of another length than its key's MAC"),
            });
        }
        let mut whole = [0; MAX_LENGTH];
        self.context.finish(&mut whole)?;
        out.copy_from_slice(&whole[..out.len()]);
        whole.zeroize();
        Ok(())
    }

    /// The first `N` bytes of the MAC of what was fed, as `cut` asks: the
    /// MAC whole, or truncated. `N` of no bytes, or more than any digest
    /// has, does not build.
    fn tag<const N: usize>(mut self, cut: Cut) -> Result<[u8; N], Refused> {
        const {
            assert!(
                N > 0 && N <= MAX_LENGTH,
                "a tag of one byte to a digest's length"
            );
        }
        let length = self.digest.length();
        let refusal = match cut {
            Cut::Whole if N != length => Some("a whole tag of another length than its key's MAC"),
            Cut::Truncated if N > length => Some("a truncated tag longer than its key's MAC"),
            Cut::Whole | Cut::Truncated => None,
        };
        if let Some(words) = refusal {
            return Err(Refused {
                why: crate::Refused::policy(words),
            });
        }
        let mut whole = [0; MAX_LENGTH];
        self.context.finish(&mut whole)?;
        let mut tag = [0; N];
        tag.copy_from_slice(&whole[..N]);
        whole.zeroize();
        Ok(tag)
    }
}

/// How much of a MAC a tag is.
#[derive(Debug, Clone, Copy)]
enum Cut {
    /// The MAC whole, as long as its digest.
    Whole,
    /// The MAC's first bytes, as many as the caller's protocol keeps.
    Truncated,
}

/// The HMAC of `message` under `secret` over `digest`, where a construction
/// of the policy's fixes another digest than [`policy::MAC`]'s: a
/// one-time password's (RFC 6238 section 1.2, [`policy::ONE_TIME`]). Made
/// on the one route of every HMAC: a context keyed under the digest, its
/// MAC written whole.
///
/// # Errors
///
/// [`Refused`], where `secret` is empty, or OpenSSL would not key a
/// context with it or would not MAC.
pub(crate) fn hmac(digest: Digest, secret: &[u8], message: &[u8]) -> Result<Vec<u8>, Refused> {
    let key = Key::of(
        secret,
        MacProfile {
            digest,
            ..policy::MAC
        },
    )?;
    let mut fed = key.message()?;
    fed.update(message)?;
    let mut tag = vec![0; digest.length()];
    fed.finish_into(&mut tag)?;
    Ok(tag)
}

#[cfg(test)]
mod tests {
    use atomos_secret::bytes;
    use proptest::prelude::*;

    use super::{Key, LENGTH, Refused};
    use crate::digest::Sha2;
    use crate::policy::keys::KeyKind;
    use crate::policy::{self, Digest};

    /// The route every MAC of atomos took before this module keyed a
    /// context once (develop f5500f95ea8's `mac.rs`): an HMAC key made of
    /// the secret, and a signer made of it for each message, the MAC
    /// returned in a vector; a chain's step a new HMAC key of the MAC. The
    /// tests' oracle, and the measurement's baseline.
    mod pin {
        use atomos_openssl::pkey::{PKey, Private};
        use atomos_openssl::sign::Signer;

        use crate::policy::Digest;

        /// A key as the route before held it.
        pub(super) struct Key {
            /// Its digest.
            digest: Digest,
            /// The key, as OpenSSL holds it.
            key: PKey<Private>,
        }

        impl Key {
            /// The key of `secret` over `digest`.
            pub(super) fn new(digest: Digest, secret: &[u8]) -> Self {
                Self {
                    digest,
                    key: PKey::hmac(secret).expect("an HMAC key"),
                }
            }

            /// The MAC of `message`, by a signer of its own.
            pub(super) fn sign(&self, message: &[u8]) -> Vec<u8> {
                let mut signer =
                    Signer::new(self.digest.message_digest(), &self.key).expect("a signer");
                signer.update(message).expect("fed");
                signer.sign_to_vec().expect("signed")
            }

            /// The key whose secret is the MAC of `message`.
            pub(super) fn chained(&self, message: &[u8]) -> Self {
                Self::new(self.digest, &self.sign(message))
            }
        }
    }

    /// The three digests a key is made over.
    const DIGESTS: [Digest; 3] = [Digest::Sha256, Digest::Sha384, Digest::Sha512];

    /// The key of `secret` over `digest`.
    fn key(digest: Digest, secret: &[u8]) -> Key {
        Key::over(digest.sha2(), secret).expect("a key")
    }

    /// The whole MAC of `message` under `key`, as long as its digest.
    fn whole(key: &Key, message: &[u8]) -> Vec<u8> {
        match key.digest() {
            Digest::Sha256 => key.sign::<32>(message).map(|tag| tag.to_vec()),
            Digest::Sha384 => key.sign::<48>(message).map(|tag| tag.to_vec()),
            Digest::Sha512 => key.sign::<64>(message).map(|tag| tag.to_vec()),
        }
        .expect("signed")
    }

    /// An RFC 4231 case: the key, the data, and the HMAC-SHA-256, -384
    /// and -512 in hexadecimal.
    type Case = (&'static [u8], &'static [u8], [&'static str; 3]);

    /// RFC 4231 section 4's test cases 1 to 4, 6 and 7 (case 5 is a
    /// truncation's, apart): cases 6 and 7 a key longer than the digest's
    /// block, hashed first (RFC 2104 section 2).
    const RFC_4231: [Case; 6] = [
        (
            &[0x0b; 20],
            b"Hi There",
            [
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
                "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59c\
                 faea9ea9076ede7f4af152e8b2fa9cb6",
                "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde\
                 daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
            ],
        ),
        (
            b"Jefe",
            b"what do ya want for nothing?",
            [
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
                "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e\
                 8e2240ca5e69e2c78b3239ecfab21649",
                "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea250554\
                 9758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
            ],
        ),
        (
            &[0xaa; 20],
            &[0xdd; 50],
            [
                "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
                "88062608d3e6ad8a0aa2ace014c8a86f0aa635d947ac9febe83ef4e55966144b\
                 2a5ab39dc13814b94e3ab6e101a34f27",
                "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39\
                 bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb",
            ],
        ),
        (
            &[
                1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
                24, 25,
            ],
            &[0xcd; 50],
            [
                "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
                "3e8a69b7783c25851933ab6290af6ca77a9981480850009cc5577c6e1f573b4e\
                 6801dd23c4a7d679ccf8a386c674cffb",
                "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3db\
                 a91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd",
            ],
        ),
        (
            &[0xaa; 131],
            b"Test Using Larger Than Block-Size Key - Hash Key First",
            [
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
                "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c6\
                 0c2ef6ab4030fe8296248df163f44952",
                "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f352\
                 6b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
            ],
        ),
        (
            &[0xaa; 131],
            b"This is a test using a larger than block-size key and a larger than \
              block-size data. The key needs to be hashed before being used by the \
              HMAC algorithm.",
            [
                "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
                "6617178e941f020d351e2f254e8fd32c602420feb0b8fb9adccebb82461e99c5\
                 a678cc31e799176d3860e6110c46523e",
                "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944\
                 b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58",
            ],
        ),
    ];

    /// Verifies: REQ-CRYPTO-281, REQ-CRYPTO-42. Technique: partition. Oracle: specification.
    ///
    /// HMAC-SHA-256, -384 and -512, whole and truncated: RFC 4231 section
    /// 4's test cases 1 to 7, case 5 truncated to 128 bits.
    #[test]
    fn rfc_4231_s_seven_cases_come_out_under_each_digest() {
        for (secret, message, expected) in RFC_4231 {
            for (digest, expected) in DIGESTS.into_iter().zip(expected) {
                let key = key(digest, secret);
                let made = whole(&key, message);
                assert_eq!(atomos_hexadecimal::encode(&made), expected, "{digest:?}");
            }
        }
        // Case 5: the MAC truncated to its first 128 bits.
        for (digest, expected) in DIGESTS.into_iter().zip([
            "a3b6167473100ee06e0c796c2955552b",
            "3abf34c3503b2a23a46efc619baef897",
            "415fad6271580a531d4179bc891d87a6",
        ]) {
            let key = key(digest, &[0x0c; 20]);
            let tag: [u8; 16] = key.sign_truncated(b"Test With Truncation").expect("signed");
            assert_eq!(atomos_hexadecimal::encode(tag), expected, "{digest:?}");
            assert_eq!(
                key.verify_truncated::<16>(b"Test With Truncation", &tag)
                    .ok(),
                Some(true)
            );
        }
    }

    /// Verifies: REQ-CRYPTO-281, REQ-CRYPTO-41. Technique: boundary, partition. Oracle: specification.
    ///
    /// A tag verifies as its length and its every byte say (RFC 2104
    /// section 5's truncation keeps the leftmost bytes): one of one byte,
    /// of a connection ID's eight and of the digest's length; a byte
    /// changed at either end; a tag one byte short or long; a message of
    /// no bytes. The tag changed in its last byte alone is the breaker of
    /// a comparison of its first byte alone.
    #[test]
    fn a_tag_verifies_whole_and_truncated_and_a_byte_off_or_a_length_off_does_not() {
        let key = key(Digest::Sha256, b"a shared secret");
        for message in [&b""[..], b"a message"] {
            let full: [u8; LENGTH] = key.sign(message).expect("signed");
            let eight: [u8; 8] = key.sign_truncated(message).expect("signed");
            let one: [u8; 1] = key.sign_truncated(message).expect("signed");
            let all: [u8; LENGTH] = key.sign_truncated(message).expect("signed");
            assert_eq!(eight[..], full[..8]);
            assert_eq!(one[..], full[..1]);
            assert_eq!(all, full);
            assert_eq!(key.verify::<LENGTH>(message, &full).ok(), Some(true));
            assert_eq!(key.verify_truncated::<8>(message, &eight).ok(), Some(true));
            assert_eq!(key.verify_truncated::<1>(message, &one).ok(), Some(true));
            for at in [0, LENGTH - 1] {
                let mut forged = full;
                forged[at] ^= 1;
                assert_eq!(key.verify::<LENGTH>(message, &forged).ok(), Some(false));
            }
            let mut forged = eight;
            forged[7] ^= 0x80;
            assert_eq!(
                key.verify_truncated::<8>(message, &forged).ok(),
                Some(false)
            );
            // The length is the caller's: a tag of another is no tag.
            assert_eq!(
                key.verify::<LENGTH>(message, &full[..LENGTH - 1]).ok(),
                Some(false)
            );
            assert_eq!(key.verify_truncated::<8>(message, &full).ok(), Some(false));
            assert_eq!(
                key.verify::<LENGTH>(message, &[full, full].concat()).ok(),
                Some(false)
            );
            assert_eq!(
                key.verify::<LENGTH>(b"another message", &full).ok(),
                Some(false)
            );
        }
    }

    /// Verifies: REQ-CRYPTO-281. Technique: boundary. Oracle: specification.
    ///
    /// A key of no bytes authenticates nothing and is refused, and one of
    /// a byte, as a protocol may give it, is taken; a whole tag is the
    /// digest's length, shorter or longer refused by name, and a truncated
    /// one no longer than it.
    #[test]
    fn a_secret_of_no_bytes_and_a_tag_not_the_mac_s_length_are_refused() {
        for digest in DIGESTS {
            let refused = Key::over(digest.sha2(), &[]).expect_err("no key");
            assert_eq!(
                crate::Refused::from(refused).to_string(),
                "an HMAC key of no bytes, which authenticates nothing"
            );
            assert!(Key::over(digest.sha2(), &[1]).is_ok(), "{digest:?}");
        }
        let key = key(Digest::Sha256, b"k");
        for refused in [
            key.sign::<48>(b"m").expect_err("longer than the MAC"),
            key.sign::<16>(b"m").expect_err("shorter than the MAC"),
            key.verify::<16>(b"m", &[0; 16])
                .expect_err("shorter than the MAC"),
        ] {
            assert_eq!(
                refused.why.to_string(),
                "a whole tag of another length than its key's MAC"
            );
        }
        for refused in [
            key.sign_truncated::<{ LENGTH + 1 }>(b"m")
                .expect_err("longer than the MAC"),
            key.verify_truncated::<{ LENGTH + 1 }>(b"m", &[0; LENGTH + 1])
                .expect_err("longer than the MAC"),
        ] {
            assert_eq!(
                refused.why.to_string(),
                "a truncated tag longer than its key's MAC"
            );
        }
        let longest = self::key(Digest::Sha512, b"k");
        assert!(longest.sign::<64>(b"m").is_ok());
        assert!(longest.sign_truncated::<LENGTH>(b"m").is_ok());
        // A MAC whose length is known at run time alone, written whole into
        // a buffer of the key's length, and refused into any other.
        for digest in DIGESTS {
            let key = self::key(digest, b"k");
            assert_eq!(key.length(), digest.length());
            let mut made = vec![0; key.length()];
            let mut fed = key.message().expect("a message");
            fed.update(b"m").expect("fed");
            fed.finish_into(&mut made).expect("finished");
            assert_eq!(made, whole(&key, b"m"));
            let mut short = vec![0; key.length() - 1];
            let refused = key
                .message()
                .and_then(|fed| fed.finish_into(&mut short))
                .expect_err("shorter than the MAC");
            assert_eq!(
                refused.why.to_string(),
                "a whole tag of another length than its key's MAC"
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CRYPTO-281. Technique: property, differential. Oracle: reference.
        ///
        /// The route makes the MACs the route before made, an HMAC key and
        /// a signer for each message ([`pin`]), for keys of 1 to 200 bytes
        /// -- shorter than a block and longer, hashed first -- and messages
        /// of up to 300.
        #[test]
        fn a_mac_is_the_one_the_route_before_made(
            secret in proptest::collection::vec(any::<u8>(), 1..=200),
            message in proptest::collection::vec(any::<u8>(), 0..=300),
            which in 0..3_usize,
        ) {
            let digest = DIGESTS[which];
            let made = whole(&key(digest, &secret), &message);
            prop_assert_eq!(made, pin::Key::new(digest, &secret).sign(&message));
        }

        /// Verifies: REQ-CRYPTO-281. Technique: property, metamorphic. Oracle: relation.
        ///
        /// A message fed in pieces has the MAC of the message whole: where
        /// the message is cut does not change its MAC.
        #[test]
        fn a_message_fed_in_pieces_is_macd_as_the_message_whole(
            secret in proptest::collection::vec(any::<u8>(), 1..=64),
            message in proptest::collection::vec(any::<u8>(), 0..=300),
            mut cuts in proptest::collection::vec(any::<prop::sample::Index>(), 0..=6),
        ) {
            let key = key(Digest::Sha256, &secret);
            let mut at: Vec<usize> = cuts.iter_mut().map(|cut| cut.index(message.len() + 1)).collect();
            at.sort_unstable();
            let mut fed = key.message().expect("a message");
            let mut from = 0;
            for to in at.into_iter().chain([message.len()]) {
                fed.update(&message[from..to]).expect("fed");
                from = to;
            }
            let pieces: [u8; LENGTH] = fed.finish().expect("finished");
            let once: [u8; LENGTH] = key.sign(&message).expect("signed");
            prop_assert_eq!(pieces, once);
        }

        /// Verifies: REQ-CRYPTO-281. Technique: property, state-transition. Oracle: relation.
        ///
        /// A key is left as it was by every message whose MAC is made
        /// under it: the n-th message's tag is its tag under a key made
        /// for it alone, whatever came before it, a message left
        /// unfinished among them.
        #[test]
        fn a_message_s_tag_does_not_depend_on_the_messages_before(
            secret in proptest::collection::vec(any::<u8>(), 1..=64),
            messages in proptest::collection::vec(
                proptest::collection::vec(any::<u8>(), 0..=100), 1..=6),
        ) {
            let shared = key(Digest::Sha256, &secret);
            for message in &messages {
                let mut unfinished = shared.message().expect("a message");
                unfinished.update(b"left unfinished").expect("fed");
                let tag: [u8; LENGTH] = shared.sign(message).expect("signed");
                let alone: [u8; LENGTH] = key(Digest::Sha256, &secret).sign(message).expect("signed");
                prop_assert_eq!(tag, alone);
            }
        }
    }

    /// Verifies: REQ-CRYPTO-281. Technique: partition, differential. Oracle: reference.
    ///
    /// `SigV4`'s chain of MACs derives the signing key AWS documents
    /// ("Examples of how to derive a signing key": the secret below,
    /// 20120215, us-east-1, iam), and a chain over SHA-512 keeps its
    /// digest and derives what the route before derives. The chain's
    /// first key is `AWS4` and the secret access key, 44 bytes here: a
    /// length the protocol fixes, taken by [`Key::over`].
    #[test]
    fn a_chain_of_macs_derives_aws_s_documented_sigv4_signing_key() {
        let secret = b"AWS4wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";
        let signing = Key::over(Sha2::Sha256, secret)
            .and_then(|key| key.chained(b"20120215"))
            .and_then(|key| key.chained(b"us-east-1"))
            .and_then(|key| key.chained(b"iam"))
            .and_then(|key| key.chained(b"aws4_request"))
            .expect("derived");
        // The derived key's secret is the chain's last MAC: a MAC made under
        // it is the MAC under a key of those bytes.
        let expected = atomos_hexadecimal::decode::<Vec<u8>>(
            "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d",
        )
        .expect("hex");
        assert_eq!(
            whole(&signing, b"a message"),
            whole(&key(Digest::Sha256, &expected), b"a message")
        );
        let chained = key(Digest::Sha512, secret)
            .chained(b"a step")
            .expect("chained");
        assert_eq!(chained.digest(), Digest::Sha512);
        assert_eq!(
            whole(&chained, b"m"),
            pin::Key::new(Digest::Sha512, secret)
                .chained(b"a step")
                .sign(b"m")
        );
    }

    /// Verifies: REQ-CRYPTO-281. Technique: boundary, differential. Oracle: specification.
    ///
    /// A key of atomos's own is [`atomos_secret::KEY`] bytes by its type,
    /// the policy's floor of 256 bits (roadmap M4.39), and is the policy's
    /// HMAC-SHA-256: its MACs are those of a key of the same bytes taken at
    /// a protocol's length ([`Key::over`]), and every byte of it counts --
    /// a key of the same bytes but its last MACs otherwise. A shorter
    /// secret does not build ([`Key::new`]'s `compile_fail` example, its
    /// twin of 32 bytes beside it).
    #[test]
    fn a_key_of_our_own_is_256_bits_by_its_type_and_macs_as_its_bytes_do() {
        assert_eq!(policy::MAC.floor, 256);
        assert_eq!(atomos_secret::KEY * 8, policy::MAC.floor);
        assert_eq!(super::FLOOR, atomos_secret::KEY);
        let secret: [u8; atomos_secret::KEY] =
            std::array::from_fn(|index| u8::try_from(index).expect("small"));
        let own = Key::new(&atomos_secret::SecretBox::new(Box::new(secret))).expect("a key");
        assert_eq!(own.digest(), policy::MAC.digest);
        assert_eq!(
            whole(&own, b"m"),
            whole(&key(Digest::Sha256, &secret), b"m")
        );
        let mut last = secret;
        last[atomos_secret::KEY - 1] ^= 1;
        let other = Key::new(&atomos_secret::SecretBox::new(Box::new(last))).expect("a key");
        assert_ne!(whole(&own, b"m"), whole(&other, b"m"));
    }

    /// Verifies: D-20270101-1108-6 (atomos's own keyed integrity).
    /// Technique: partition. Oracle: an independent implementation of RFC
    /// 5869 and RFC 2104 -- Python's `hmac` and `hashlib`, the machine
    /// record's known answer (`atomos-vault`'s `record.rs`):
    /// `hmac.new(hkdf(bytes([7]*32), b"atomos machine record"), message,
    /// sha256)`.
    ///
    /// A key derived for one use MACs under HKDF-SHA-256 of the key it is
    /// derived from and its label, and never as that key itself: the key
    /// of the same 32 bytes, and the same key under another label, make
    /// other MACs.
    #[test]
    fn a_derived_key_macs_under_hkdf_of_its_key_and_label_and_never_as_that_key() {
        let from = atomos_secret::SecretBox::new(Box::new([7; atomos_secret::KEY]));
        let message = b"atomos record\n\0\0";
        let derived =
            Key::derived(KeyKind::MachineRecord, &from, b"atomos machine record").expect("derived");
        let tag: [u8; LENGTH] = derived.sign(message).expect("signed");
        assert_eq!(
            atomos_hexadecimal::encode(tag),
            "5e02b51ba3d88334d43c8210e71d2bd8c9683ca10c0ceb205f917cedd76b931b"
        );
        assert_eq!(derived.digest(), policy::MAC.digest);
        let itself: [u8; LENGTH] = Key::new(&from)
            .and_then(|key| key.sign(message))
            .expect("signed");
        assert_ne!(tag, itself);
        let relabelled: [u8; LENGTH] =
            Key::derived(KeyKind::MachineRecord, &from, b"atomos machine recore")
                .and_then(|key| key.sign(message))
                .expect("signed");
        assert_ne!(tag, relabelled);
    }

    /// Verifies: D-20270101-1108-6, roadmap M4.62 (a key is made by its
    /// kind). Technique: property over every kind of the register.
    /// Oracle: the register's rows.
    ///
    /// A key is derived for a MAC exactly where its kind is one the
    /// register derives from another key and has MAC; every other kind --
    /// a MAC's key drawn, a key derived for a disk -- is refused by name.
    #[test]
    fn a_key_is_derived_for_a_mac_only_of_a_kind_the_register_derives_for_one() {
        let from = atomos_secret::SecretBox::new(Box::new([7; atomos_secret::KEY]));
        let mut derived = Vec::new();
        for kind in KeyKind::ALL {
            let row = kind.row();
            let its = row.purpose == policy::Purpose::Mac
                && matches!(row.origin, super::Origin::Derived(_));
            match Key::derived(kind, &from, b"a label") {
                Ok(_) => {
                    assert!(its, "{kind:?}");
                    derived.push(kind);
                }
                Err(refused) => {
                    assert!(!its, "{kind:?}");
                    assert_eq!(
                        refused.why.to_string(),
                        "a key derived for a MAC of a kind the register neither derives from \
                         another key nor has MAC"
                    );
                }
            }
        }
        assert_eq!(
            derived,
            [
                KeyKind::ProjectVaultTag,
                KeyKind::MachineVaultTag,
                KeyKind::RuntimeVaultTag,
                KeyKind::MachineRecord,
                KeyKind::EditorJournalTag,
            ]
        );
    }

    /// Verifies: REQ-CRYPTO-281. Technique: partition. Oracle: specification.
    ///
    /// Nothing of a secret is said: a key and a message say their digest
    /// alone, a refusal OpenSSL's words alone.
    #[test]
    fn a_key_and_a_message_say_nothing_of_the_secret() {
        let key = key(Digest::Sha384, b"a shared secret");
        assert_eq!(format!("{key:?}"), "Key { digest: Sha384, .. }");
        let message = key.message().expect("a message");
        assert_eq!(format!("{message:?}"), "Message { digest: Sha384, .. }");
        let said = Refused::from(atomos_openssl::error::ErrorStack::get()).to_string();
        assert_eq!(said, atomos_openssl::error::ErrorStack::get().to_string());
    }

    /// What one way of making a MAC costs, in operations a second: the
    /// median of `runs` and its least and most.
    fn rates(runs: &[f64]) -> (f64, f64, f64) {
        let sample = atomos_statistics::Sample::new(runs).expect("runs were timed");
        (sample.median(), sample.least(), sample.most())
    }

    /// Verifies: REQ-CRYPTO-281. Technique: scenario. Oracle: observation.
    ///
    /// What a MAC costs by this route and by the route before ([`pin`]),
    /// for the MACs atomos makes most: one of 64 bytes and one of 4 KiB
    /// under a key made once, `SigV4`'s key derived and a string signed,
    /// and a QUIC connection ID's eight-byte tag verified. Eleven runs,
    /// the two routes in turn, the one first changing every run.
    #[test]
    #[ignore = "a measurement: run it with --ignored when what a MAC costs is in question, alone, in a release build (archreview-r71 R71-12, roadmap M4.293)"]
    fn a_mac_by_a_keyed_context_against_one_by_a_signer_for_each_message() {
        use std::hint::black_box;
        use std::time::Instant;

        const RUNS: usize = 11;
        type Scenario<'a> = (&'a str, usize, Box<dyn Fn() + 'a>, Box<dyn Fn() + 'a>);
        let secret = [7; 32];
        let short = [1; 64];
        let long = [2; 4096];
        let string_to_sign = [b'a'; 160];
        let nonce = [3; 8];
        let new = key(Digest::Sha256, &secret);
        let old = pin::Key::new(Digest::Sha256, &secret);
        let tag: [u8; 8] = new.sign_truncated(&nonce).expect("signed");
        let prefixed = bytes(b"AWS4wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY");
        let scenarios: [Scenario<'_>; 4] = [
            (
                "one MAC of 64 bytes",
                50_000,
                Box::new(|| {
                    black_box(new.sign::<LENGTH>(black_box(&short)).expect("signed"));
                }),
                Box::new(|| {
                    black_box(old.sign(black_box(&short)));
                }),
            ),
            (
                "one MAC of 4 KiB",
                20_000,
                Box::new(|| {
                    black_box(new.sign::<LENGTH>(black_box(&long)).expect("signed"));
                }),
                Box::new(|| {
                    black_box(old.sign(black_box(&long)));
                }),
            ),
            (
                "SigV4's key derived and a string signed",
                10_000,
                Box::new(|| {
                    let signing = Key::over(Sha2::Sha256, prefixed.expose_secret())
                        .and_then(|key| key.chained(b"20120215"))
                        .and_then(|key| key.chained(b"us-east-1"))
                        .and_then(|key| key.chained(b"s3"))
                        .and_then(|key| key.chained(b"aws4_request"))
                        .expect("derived");
                    black_box(
                        signing
                            .sign::<LENGTH>(black_box(&string_to_sign))
                            .expect("signed"),
                    );
                }),
                Box::new(|| {
                    let signing = pin::Key::new(Digest::Sha256, prefixed.expose_secret())
                        .chained(b"20120215")
                        .chained(b"us-east-1")
                        .chained(b"s3")
                        .chained(b"aws4_request");
                    black_box(signing.sign(black_box(&string_to_sign)));
                }),
            ),
            (
                "a connection ID's tag verified",
                50_000,
                Box::new(|| {
                    assert_eq!(
                        new.verify_truncated::<8>(black_box(&nonce), &tag).ok(),
                        Some(true)
                    );
                }),
                Box::new(|| {
                    let made = old.sign(black_box(&nonce));
                    assert!(crate::secret::equal(&made[..8], &tag));
                }),
            ),
        ];
        println!("what\troute\tmedian per second\tleast\tmost\tratio of medians");
        for (what, count, keyed, signer) in &scenarios {
            let mut rounds = [Vec::new(), Vec::new()];
            for run in 0..RUNS {
                for turn in 0..2 {
                    let which = (turn + run) % 2;
                    let way = if which == 0 { keyed } else { signer };
                    let started = Instant::now();
                    for _ in 0..*count {
                        way();
                    }
                    let seconds = started.elapsed().as_secs_f64();
                    rounds[which]
                        .push(f64::from(u32::try_from(*count).expect("counted")) / seconds);
                }
            }
            let (keyed, signer) = (rates(&rounds[0]), rates(&rounds[1]));
            for (route, (median, least, most)) in [("keyed context", keyed), ("signer", signer)] {
                println!("{what}\t{route}\t{median:.0}\t{least:.0}\t{most:.0}\t");
            }
            println!("{what}\tratio\t\t\t\t{:.2}", keyed.0 / signer.0);
        }
    }
}
