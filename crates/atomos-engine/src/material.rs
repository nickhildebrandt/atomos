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
pub fn named_for_an_account(account: &str) -> String {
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
    /// Nothing.
    #[must_use]
    pub fn none() -> Self {
        Self::default()
    }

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
