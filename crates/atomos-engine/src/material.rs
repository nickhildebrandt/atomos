// SPDX-License-Identifier: Apache-2.0

//! The other thing a build hands over: the cryptographic material.
//!
//! A build produces an image **and** the material its operator has to keep —
//! the private half of a `keys: [generate]` pair for an account's SSH
//! ([§13](../../../CONTRIBUTING.md)). The public halves go into the image; the
//! private halves go to the operator and nowhere else: not into the image, not
//! into the vault, not into a log. A `WireGuard` device's pair is never the
//! build's: its key is written in the project as its public half, and a pair
//! made for it is made in memory by `atomos vpn add` and shown once
//! (D-20261229-2152-19, Q-487, Q-489).
//!
//! An account's SSH pair is made and kept by the signer beside the build,
//! which answers its public half alone ([`crate::signing::Signing::ssh_pair`],
//! roadmap M15.155): no private half of one enters the build's process, and
//! with a `WireGuard` device's pair never the build's, the build holds no
//! private half of the material at all.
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
//! also what keeps the private half out of everything in between; the
//! signer keeps an SSH pair's itself.

use std::collections::BTreeMap;

use atomos_config::schema::Config;
use atomos_cryptography::policy::keys::KeyKind;
use atomos_modulekit::material::Generated;
use atomos_secret::SecretString;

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
    /// What kind of key it is: the register's [`KeyKind::AccountSsh`], an
    /// account's SSH key, Ed25519 in OpenSSH's own files, which the signer
    /// makes and keeps.
    pub kind: KeyKind,
}

/// A key pair: the half that goes into the image, and the half that does not
/// -- where the build holds it, which it holds of no kind today: an account's
/// SSH pair's private half is the signer's, which keeps it, and a `WireGuard`
/// device's pair is never the build's (D-20261229-2152-19).
pub struct Pair {
    /// The `authorized_keys` line, without a newline.
    public: String,
    /// The private key file, exactly as it will be written, where the build
    /// holds it.
    private: Option<SecretString>,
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

    /// The private key file's contents, where the build holds them: never an
    /// SSH pair's, which its signer keeps, nor a `WireGuard` device's.
    ///
    /// The one caller is whatever writes it to the operator's directory. There
    /// is no second use for this, and if one appears it is a design question
    /// rather than an ordinary call.
    #[must_use]
    pub fn private(&self) -> Option<&str> {
        self.private.as_ref().map(SecretString::expose_secret)
    }
}

/// What a build produced, both halves, by name.
#[derive(Debug, Default)]
pub struct Material {
    pairs: BTreeMap<String, Pair>,
    fresh: Vec<String>,
}

/// Private halves the operator already has, by name. An SSH pair's the
/// signer reads where it keeps it, and none handed here is read; a `WireGuard`
/// device's the build never holds (D-20261229-2152-19).
///
/// Only the private half, because the public one is derivable from it: two
/// files that could disagree are two files that eventually do.
pub type Given = BTreeMap<String, SecretString>;

impl Material {
    /// Everything this configuration asks a build to produce.
    ///
    /// Pure, and separate from producing it, because the caller has to know
    /// what to look for on disk before anything is made.
    #[must_use]
    pub fn wanted(config: &Config) -> Vec<Want> {
        config
            .ssh
            .iter()
            .flat_map(|ssh| {
                ssh.users
                    .value
                    .iter()
                    .filter(|granted| granted.generates())
                    .map(|granted| Want {
                        name: named_for_an_account(&granted.user.value),
                        comment: format!("{}@{}", granted.user.value, config.name.value),
                        kind: KeyKind::AccountSsh,
                    })
            })
            .collect()
    }

    /// Reuse what was handed in, make what was not: an account's SSH pair
    /// asked of `signing`'s signer, which makes or reads it, keeps it and
    /// answers its public half alone. No other kind is made here: a
    /// `WireGuard` device's pair is never the build's.
    ///
    /// # Errors
    ///
    /// [`Error::NotAKey`] for material that was handed in and is not a private
    /// key — which is the operator's file and therefore a thing to say clearly
    /// rather than to replace — [`Error::Unpaired`] where the signer did not
    /// answer a pair, saying why, and [`Error::Unusable`] if the machine
    /// cannot produce randomness.
    pub fn produced(
        wanted: &[Want],
        given: &Given,
        signing: &crate::signing::Signing,
    ) -> Result<Self, Error> {
        Self::produced_saying(wanted, given, signing, |_| {})
    }

    /// [`Material::produced`], `made` told the name of each pair the signer
    /// made and wrote as its answer comes: before a later request can fail
    /// the rest, so that a pair on disk is said even where the material as a
    /// whole is not made (§6a).
    ///
    /// # Errors
    ///
    /// As [`Material::produced`]; `made` was told of every pair the signer
    /// made before the one that failed.
    pub fn produced_saying(
        wanted: &[Want],
        given: &Given,
        signing: &crate::signing::Signing,
        mut made: impl FnMut(&str),
    ) -> Result<Self, Error> {
        let mut pairs = BTreeMap::new();
        let mut fresh = Vec::new();
        for want in wanted {
            let pair = match (want.kind, given.get(&want.name)) {
                (KeyKind::AccountSsh, _) => {
                    let (public, made_now) =
                        signing
                            .ssh_pair(&want.name, &want.comment)
                            .map_err(|source| Error::Unpaired {
                                name: want.name.clone(),
                                source: Box::new(source),
                            })?;
                    if made_now {
                        made(&want.name);
                        fresh.push(want.name.clone());
                    }
                    Pair {
                        public,
                        private: None,
                    }
                }
                (kind, _) => {
                    return Err(Error::Unkinded {
                        kind,
                        asked: "an account's SSH key, which the signer makes",
                    });
                }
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

atomos_error::error! {
    /// What can go wrong producing material.
    #[derive(Debug)]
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

        /// A key of a kind the register makes of another algorithm than the
        /// one asked for.
        #[error("{kind} is not made as {asked}: the register makes its keys of another algorithm")]
        Unkinded {
            /// The kind.
            kind: KeyKind,
            /// What was asked for.
            asked: &'static str,
        },

        /// The signer did not answer the pair `name`, saying why.
        #[error("the signer beside the build did not answer the key pair {name}")]
        Unpaired {
            /// The pair's name.
            name: String,
            /// What asking said.
            #[source]
            source: Box<crate::signing::Error>,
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
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::policy::keys::KeyKind;

    #[test]
    fn a_want_of_neither_kind_is_refused_before_the_signer_is_asked() {
        // Verifies: the build's material is made by its register kinds
        // (M4.62): a want of a kind that is no account's SSH key -- a
        // WireGuard pair the build makes no more (D-20261229-2152-19) -- is
        // refused by its kind, and the signer is asked nothing -- its end of the connection answers nothing here.
        // Technique: partition of the kinds (oracle: the register's
        // algorithm of each).
        use atomos_syscall::net::{AddressFamily, SocketType};
        let (build, _signer) =
            atomos_syscall::net::socketpair(AddressFamily::UNIX, SocketType::SEQPACKET, None)
                .expect("a pair");
        let signing = crate::signing::Signing::new(atomos_signer::session::Session::new(build));
        let wanted = [super::Want {
            name: "world".to_owned(),
            comment: "the test world".to_owned(),
            kind: KeyKind::TestWorld,
        }];
        let error = super::Material::produced(&wanted, &super::Given::new(), &signing)
            .map(drop)
            .expect_err("neither kind");
        assert!(
            matches!(&error, super::Error::Unkinded { kind, asked }
            if (*kind, *asked) == (
                KeyKind::TestWorld,
                "an account's SSH key, which the signer makes",
            )),
            "{}",
            atomos_error::said(&error)
        );
    }
}
