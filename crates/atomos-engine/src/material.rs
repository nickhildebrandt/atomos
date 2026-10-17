// SPDX-License-Identifier: Apache-2.0

//! The other thing a build hands over: the cryptographic material.
//!
//! A build produces an image **and** the material its operator has to keep —
//! the private half of a `keys: generate` pair today, a CA certificate and a
//! `WireGuard` server key on the same route later
//! ([§13](../../../CONTRIBUTING.md)). The public halves go into the image; the
//! private halves go to the operator and nowhere else: not into the image, not
//! into the vault, not into a log.
//!
//! Three rules decide everything here.
//!
//! **Fresh randomness, every time.** A key two builds agree on was derived
//! from something both builds had, and anything both builds had is in the
//! repository or the YAML — which makes it not a secret. So this is the second
//! named exception to §13's byte identity.
//!
//! **Unless the operator already has it.** A second image of a machine is an
//! *update*, and an update that rotates the machine's identity is an update
//! that breaks every client that trusted it. So material handed in is used
//! again, unchanged, and only what is missing is made. Which means the two
//! rules do not fight: fresh is for material that is not there.
//!
//! **The disk is somebody else's business.** Nothing here reads or writes a
//! file ([decision 0010](../../../docs/decisions/0010-the-tree-is-data.md)).
//! The caller hands in what it found and writes out what came back, which is
//! also what keeps the private half out of everything in between.

use std::collections::BTreeMap;

use atomos_config::Config;
use atomos_config::schema::KeySource;
use atomos_modulekit::Generated;
use zeroize::Zeroizing;

/// What the material of one thing is called.
///
/// Also its file name in the operator's directory, so that what a module asks
/// for and what the operator sees on disk are one word.
#[must_use]
fn named_for_an_account(account: &str) -> String {
    format!("ssh-{account}")
}

/// Something the configuration asks a build to produce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Want {
    /// What it is called, on disk and in a step.
    pub name: String,
    /// What the public half says about who it belongs to. An OpenSSH public
    /// key carries a comment, and a directory of keys with no comments is a
    /// directory nobody can sort out a year later.
    pub comment: String,
}

/// A key pair: the half that goes into the image, and the half that does not.
pub struct Pair {
    /// The `authorized_keys` line, without a newline.
    public: String,
    /// The OpenSSH private key file, exactly as it will be written.
    private: Zeroizing<String>,
}

impl std::fmt::Debug for Pair {
    /// Without the private half.
    ///
    /// Not politeness: a `Debug` that printed it would put a private key in a
    /// log the first time somebody added a `dbg!` to a build.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Pair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl Pair {
    /// The `authorized_keys` line.
    #[must_use]
    pub fn public(&self) -> &str {
        &self.public
    }

    /// The private key file's contents.
    ///
    /// The one caller is whatever writes it to the operator's directory. There
    /// is no second use for this, and if one appears it is a design question
    /// rather than an ordinary call.
    #[must_use]
    pub fn private(&self) -> &str {
        &self.private
    }
}

/// What a build produced, both halves, by name.
#[derive(Debug, Default)]
pub struct Material {
    pairs: BTreeMap<String, Pair>,
    fresh: Vec<String>,
}

/// Private halves the operator already has, by name.
///
/// Only the private half, because the public one is derivable from it: two
/// files that could disagree are two files that eventually do.
pub type Given = BTreeMap<String, Zeroizing<String>>;

impl Material {
    /// Everything this configuration asks a build to produce.
    ///
    /// Pure, and separate from producing it, because the caller has to know
    /// what to look for on disk before anything is made.
    #[must_use]
    pub fn wanted(config: &Config) -> Vec<Want> {
        let Some(ssh) = &config.ssh else {
            return Vec::new();
        };
        ssh.users
            .value
            .iter()
            .filter(|granted| granted.keys.value == KeySource::Generate)
            .map(|granted| Want {
                name: named_for_an_account(&granted.name.value),
                comment: format!("{}@{}", granted.name.value, config.name.value),
            })
            .collect()
    }

    /// Reuse what was handed in, make what was not.
    ///
    /// # Errors
    ///
    /// [`Error::NotAKey`] for material that was handed in and is not a private
    /// key — which is the operator's file and therefore a thing to say clearly
    /// rather than to replace — and [`Error::Unusable`] if the machine cannot
    /// produce randomness.
    pub fn produced(wanted: &[Want], given: &Given) -> Result<Self, Error> {
        let mut pairs = BTreeMap::new();
        let mut fresh = Vec::new();
        for want in wanted {
            let pair = if let Some(private) = given.get(&want.name) {
                kept(&want.name, private)?
            } else {
                fresh.push(want.name.clone());
                made(&want.comment)?
            };
            pairs.insert(want.name.clone(), pair);
        }
        Ok(Self { pairs, fresh })
    }

    /// The halves a module may see.
    #[must_use]
    pub fn generated(&self) -> Generated {
        Generated::of(
            self.pairs
                .iter()
                .map(|(name, pair)| (name.clone(), pair.public.clone())),
        )
    }

    /// Everything there is, by name.
    pub fn pairs(&self) -> impl Iterator<Item = (&str, &Pair)> {
        self.pairs.iter().map(|(name, pair)| (name.as_str(), pair))
    }

    /// What was made in this build rather than handed in.
    ///
    /// What a person is told: the one moment a private key is in the operator's
    /// hands is the build that made it, and a build that does not say so is a
    /// build after which somebody deletes a file they needed (§6a).
    #[must_use]
    pub fn fresh(&self) -> &[String] {
        &self.fresh
    }

    /// Whether anything was produced at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pairs.is_empty()
    }
}

/// A pair from a private key the operator already had.
fn kept(name: &str, private: &Zeroizing<String>) -> Result<Pair, Error> {
    let key =
        ssh_key::PrivateKey::from_openssh(private.as_str()).map_err(|error| Error::NotAKey {
            name: name.to_owned(),
            why: error.to_string(),
        })?;
    let public = key
        .public_key()
        .to_openssh()
        .map_err(|error| Error::NotAKey {
            name: name.to_owned(),
            why: error.to_string(),
        })?;
    Ok(Pair {
        public,
        // Written back exactly as it was read. Re-encoding a file the operator
        // holds is a way to change it, and there is nothing to gain by it.
        private: private.clone(),
    })
}

/// A pair nobody has seen before.
///
/// ed25519, and no choice of algorithm: it is what OpenSSH recommends, what
/// the `ssh` module accepts, and one key type is one thing that can be wrong.
fn made(comment: &str) -> Result<Pair, Error> {
    let mut seed = Zeroizing::new([0u8; 32]);
    rustix::rand::getrandom(seed.as_mut_slice(), rustix::rand::GetRandomFlags::empty()).map_err(
        |error| Error::Unusable {
            what: "getrandom(2) for a key seed",
            errno: error.to_string(),
        },
    )?;

    // The public half is derived rather than stored: `ring` does the scalar
    // multiplication, `ssh-key` does the encoding, and neither is asked to do
    // the other's job.
    let derived =
        ring::signature::Ed25519KeyPair::from_seed_unchecked(seed.as_slice()).map_err(|error| {
            Error::Unusable {
                what: "deriving a public key from a seed",
                errno: error.to_string(),
            }
        })?;
    let public: [u8; 32] = ring::signature::KeyPair::public_key(&derived)
        .as_ref()
        .try_into()
        .map_err(|_| Error::Unusable {
            what: "an ed25519 public key that is not 32 bytes",
            errno: String::new(),
        })?;

    let keypair = ssh_key::private::Ed25519Keypair {
        public: ssh_key::public::Ed25519PublicKey(public),
        private: ssh_key::private::Ed25519PrivateKey::from_bytes(&seed),
    };
    let key = ssh_key::PrivateKey::new(ssh_key::private::KeypairData::Ed25519(keypair), comment)
        .map_err(|error| encoding(&error))?;

    Ok(Pair {
        public: key
            .public_key()
            .to_openssh()
            .map_err(|error| encoding(&error))?,
        private: Zeroizing::new(
            key.to_openssh(ssh_key::LineEnding::LF)
                .map_err(|error| encoding(&error))?
                .as_str()
                .to_owned(),
        ),
    })
}

/// An encoding failure from `ssh-key`, which is a defect rather than an input.
fn encoding(error: &ssh_key::Error) -> Error {
    Error::Unusable {
        what: "writing a key in OpenSSH's own format",
        errno: error.to_string(),
    }
}

/// What can go wrong producing material.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Something in the operator's directory is not a private key.
    ///
    /// Never replaced and never worked around: it is their file, it is where
    /// the key for this name would be, and a build that quietly made a second
    /// one would leave them with a machine their key does not open.
    #[error(
        "{name:?} is where this build would keep a key and is not one: {why}. \
         Move it aside and build again to have a new pair made, or put the right \
         key back -- nothing here will overwrite it"
    )]
    NotAKey {
        /// The name, which is also the file.
        name: String,
        /// What the parser said.
        why: String,
    },

    /// The machine could not do something a build cannot do without.
    #[error("{what} failed: {errno}")]
    Unusable {
        /// What was being done.
        what: &'static str,
        /// What the system or the library said.
        errno: String,
    },
}

/// A `WireGuard` key pair, each half as `wg` writes it: 32 bytes in standard
/// base64.
pub struct WireGuardPair {
    /// The private half, as `wg genkey` prints one.
    private: Zeroizing<String>,
    /// The public half, as `wg pubkey` prints one.
    public: String,
}

impl std::fmt::Debug for WireGuardPair {
    /// Without the private half, for the reason [`Pair`]'s has none.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WireGuardPair")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl WireGuardPair {
    /// A pair nobody has seen before ([decision 0035](../../../docs/decisions/0035-x25519-dalek.md)):
    /// 32 bytes from `getrandom(2)`, clamped as `wg genkey` clamps them
    /// (RFC 7748), and the curve's base point multiplied by them.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] if the machine cannot produce randomness.
    pub fn made() -> Result<Self, Error> {
        let mut secret = Zeroizing::new([0u8; 32]);
        rustix::rand::getrandom(secret.as_mut_slice(), rustix::rand::GetRandomFlags::empty())
            .map_err(|error| Error::Unusable {
                what: "getrandom(2) for a WireGuard key",
                errno: error.to_string(),
            })?;
        clamped(&mut secret);
        Ok(Self {
            public: base64(&public_of(&secret)),
            private: Zeroizing::new(base64(secret.as_slice())),
        })
    }

    /// The public half.
    #[must_use]
    pub fn public(&self) -> &str {
        &self.public
    }

    /// The private half, for the one place that keeps it: the vault, for a
    /// server's; the person, for a peer's.
    #[must_use]
    pub fn private(&self) -> &str {
        &self.private
    }
}

/// A private key as RFC 7748 decodes a scalar: the three low bits cleared,
/// the top bit cleared and the one below it set.
fn clamped(key: &mut [u8; 32]) {
    key[0] &= 0b1111_1000;
    key[31] &= 0b0111_1111;
    key[31] |= 0b0100_0000;
}

/// The public half of a private key: the base point multiplied by it.
fn public_of(private: &[u8; 32]) -> [u8; 32] {
    x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*private)).to_bytes()
}

/// Standard base64 with its padding (RFC 4648), as `wg` writes a key.
fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let value = chunk.iter().enumerate().fold(0u32, |value, (index, byte)| {
            value | u32::from(*byte) << (16 - 8 * index)
        });
        for index in 0..4 {
            if index <= chunk.len() {
                let digit = value >> (18 - 6 * index) & 0x3f;
                out.push(char::from(ALPHABET[digit as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{WireGuardPair, base64, clamped, public_of};

    fn bytes(hex: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (index, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).expect("hex");
        }
        out
    }

    #[test]
    fn a_public_half_is_the_one_rfc_7748_says() {
        // Section 6.1: Alice's and Bob's keys.
        for (private, public) in [
            (
                "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
                "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
            ),
            (
                "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
                "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
            ),
        ] {
            assert_eq!(public_of(&bytes(private)), bytes(public));
        }
    }

    #[test]
    fn base64_is_rfc_4648_s() {
        for (plain, encoded) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(plain.as_bytes()), encoded, "{plain:?}");
        }
        assert_eq!(base64(&[0xfb, 0xff]), "+/8=");
    }

    #[test]
    fn a_made_pair_is_clamped_and_its_halves_belong_together() {
        let pair = WireGuardPair::made().expect("randomness");
        assert_eq!(pair.private().len(), 44);
        assert_eq!(pair.public().len(), 44);
        let decoded = |text: &str| -> [u8; 32] {
            let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
            let mut bits: u64 = 0;
            let mut count = 0;
            let mut out = Vec::new();
            for byte in text.bytes().filter(|byte| *byte != b'=') {
                let digit = alphabet
                    .iter()
                    .position(|letter| *letter == byte)
                    .expect("base64");
                bits = bits << 6 | digit as u64;
                count += 6;
                if count >= 8 {
                    count -= 8;
                    out.push(u8::try_from(bits >> count & 0xff).expect("a byte"));
                }
            }
            out.try_into().expect("32 bytes")
        };
        let private = decoded(pair.private());
        let mut again = private;
        clamped(&mut again);
        assert_eq!(private, again, "clamped as wg genkey clamps");
        assert_eq!(base64(&public_of(&private)), pair.public());
        assert!(
            !format!("{pair:?}").contains(pair.private()),
            "and never shown"
        );
        assert_ne!(
            WireGuardPair::made().expect("randomness").private(),
            pair.private(),
            "fresh every time"
        );
    }
}
