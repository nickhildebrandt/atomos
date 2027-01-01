// SPDX-License-Identifier: Apache-2.0

//! The other thing a build hands over: the cryptographic material.
//!
//! A build produces an image **and** the material its operator has to keep —
//! the private half of a `keys: [generate]` pair for an account's SSH, and of a
//! `WireGuard` peer's whose key is `generate`
//! ([§13](../../../CONTRIBUTING.md)). The public halves go into the image; the
//! private halves go to the operator and nowhere else: not into the image, not
//! into the vault, not into a log.
//!
//! An account's SSH pair is made and kept by the signer beside the build,
//! which answers its public half alone ([`crate::signing::Signing::ssh_pair`],
//! roadmap M15.155): no private half of one enters the build's process. A
//! `WireGuard` peer's is made here still (01-wireguardpeers takes it out).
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
use atomos_cryptography::key::{x25519_clamped, x25519_made, x25519_public};
use atomos_cryptography::policy::keys::{Algorithm, KeyKind};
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

/// What a generated `WireGuard` peer's key is called: by its network and its
/// name, as the operator finds it beside the file the device is given.
#[must_use]
pub fn named_for_a_peer(network: &str, peer: &str) -> String {
    format!("wireguard-{network}-{peer}")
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
    /// makes and keeps, or its [`KeyKind::WireGuardPeer`], X25519, each half
    /// as `wg` writes it.
    pub kind: KeyKind,
}

/// A key pair: the half that goes into the image, and the half that does not
/// -- where the build holds it: a `WireGuard` peer's. An account's SSH pair's
/// private half is the signer's, which keeps it.
pub struct Pair {
    /// The `authorized_keys` line, or the `WireGuard` public key, without a
    /// newline.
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

    /// The private key file's contents, where the build holds them: a
    /// `WireGuard` peer's, never an SSH pair's, which its signer keeps.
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

/// Private halves the operator already has, by name: a `WireGuard` peer's.
/// An SSH pair's the signer reads where it keeps it, and none handed here is
/// read.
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
        let accounts = config.ssh.iter().flat_map(|ssh| {
            ssh.users
                .value
                .iter()
                .filter(|granted| granted.generates())
                .map(|granted| Want {
                    name: named_for_an_account(&granted.user.value),
                    comment: format!("{}@{}", granted.user.value, config.name.value),
                    kind: KeyKind::AccountSsh,
                })
        });
        let peers = config.wireguard.iter().flat_map(|access| {
            access
                .peers
                .value
                .iter()
                .filter(|peer| peer.generated())
                .map(|peer| Want {
                    name: named_for_a_peer(&access.network.value, &peer.name.value),
                    comment: format!(
                        "{} on {} of {}",
                        peer.name.value, access.network.value, config.name.value
                    ),
                    kind: KeyKind::WireGuardPeer,
                })
        });
        accounts.chain(peers).collect()
    }

    /// Reuse what was handed in, make what was not: an account's SSH pair
    /// asked of `signing`'s signer, which makes or reads it, keeps it and
    /// answers its public half alone; a `WireGuard` peer's from `given`, or
    /// made here.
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
            let agreeing = want.kind.algorithm() == Some(Algorithm::X25519);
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
                (_, Some(private)) if agreeing => {
                    WireGuardPair::kept(&want.name, private.expose_secret())?.into()
                }
                (kind, None) if agreeing => {
                    fresh.push(want.name.clone());
                    WireGuardPair::made(kind)?.into()
                }
                (kind, _) => {
                    return Err(Error::Unkinded {
                        kind,
                        asked: "an account's SSH key, which the signer makes, or a WireGuard key",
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

/// A `WireGuard` key pair, each half as `wg` writes it: 32 bytes in standard
/// base64.
pub struct WireGuardPair {
    /// The private half, as `wg genkey` prints one.
    private: SecretString,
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
    /// A pair nobody has seen before, of the register's `kind`: 32 bytes of
    /// OpenSSL's randomness, clamped as `wg genkey` clamps them (RFC 7748),
    /// and the curve's base point multiplied by them, by OpenSSL
    /// ([decision 0040](../../../docs/decisions/0040-openssl-everywhere.md)).
    ///
    /// # Errors
    ///
    /// [`Error::Unkinded`] where `kind`'s keys are no X25519 keys;
    /// [`Error::Unusable`] if the machine cannot produce randomness.
    pub fn made(kind: KeyKind) -> Result<Self, Error> {
        if kind.algorithm() != Some(Algorithm::X25519) {
            return Err(Error::Unkinded {
                kind,
                asked: "a WireGuard key",
            });
        }
        let secret = x25519_made(kind).map_err(|error| Error::Unusable {
            what: "randomness for a WireGuard key",
            errno: atomos_error::said(&error),
        })?;
        let public = x25519_public(secret.expose_secret()).map_err(|error| Error::Unusable {
            what: "the public half of a WireGuard key",
            errno: atomos_error::said(&error),
        })?;
        Ok(Self {
            public: atomos_cryptography::base64::encode(&public),
            private: SecretString::from(atomos_cryptography::base64::encode(
                secret.expose_secret(),
            )),
        })
    }

    /// The pair of the test's own device on the network `network` (Q-251):
    /// the SHA-256 of a phrase and the network's name, clamped -- the same at
    /// every run, as the test world's keys are, so that a test image is made
    /// once and kept, and a key everybody can make, as those are. Only a test
    /// image lets it in.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where OpenSSL could not multiply the base point.
    pub fn the_tests(network: &str) -> Result<Self, Error> {
        let mut secret = atomos_secret::Key::new(Box::new(atomos_cryptography::digest::framed(
            "atomos test device",
            &[network.as_bytes()],
        )));
        x25519_clamped(secret.expose_secret_mut());
        let public = x25519_public(secret.expose_secret()).map_err(|error| Error::Unusable {
            what: "the public half of the test's own WireGuard key",
            errno: atomos_error::said(&error),
        })?;
        Ok(Self {
            public: atomos_cryptography::base64::encode(&public),
            private: SecretString::from(atomos_cryptography::base64::encode(
                secret.expose_secret(),
            )),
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
        self.private.expose_secret()
    }

    /// A pair from a private half the operator already had, as `wg genkey`
    /// writes one -- its public half derived again, never trusted from a
    /// file beside it.
    ///
    /// # Errors
    ///
    /// [`Error::NotAKey`] for text that is not 32 bytes of base64.
    pub fn kept(name: &str, private: &str) -> Result<Self, Error> {
        let not_a_key = |why: &str| Error::NotAKey {
            name: name.to_owned(),
            why: why.to_owned(),
        };
        let decoded = atomos_cryptography::base64::decode_secret(private.trim())
            .map_err(|_| not_a_key("not base64, as `wg genkey` writes a key"))?;
        let secret = <&[u8; 32]>::try_from(decoded.expose_secret())
            .map_err(|_| not_a_key("not 32 bytes, as a WireGuard key is"))?;
        let public = x25519_public(secret).map_err(|error| Error::Unusable {
            what: "the public half of a WireGuard key",
            errno: atomos_error::said(&error),
        })?;
        Ok(Self {
            public: atomos_cryptography::base64::encode(&public),
            private: SecretString::from(private.trim()),
        })
    }
}

impl From<WireGuardPair> for Pair {
    /// Kept as `wg` keeps one: the private half on a line of its own.
    fn from(pair: WireGuardPair) -> Self {
        let private = pair.private.expose_secret();
        Self {
            public: pair.public,
            private: Some(SecretString::from([private, "\n"].concat())),
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::key::{x25519_clamped, x25519_public};
    use atomos_cryptography::policy::keys::KeyKind;

    use super::WireGuardPair;

    fn bytes(hex: &str) -> [u8; 32] {
        atomos_hexadecimal::decode(hex).expect("hex")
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
            assert_eq!(
                x25519_public(&bytes(private)).expect("derived"),
                bytes(public)
            );
        }
    }

    #[test]
    fn a_made_pair_is_clamped_and_its_halves_belong_together() {
        let pair = WireGuardPair::made(KeyKind::WireGuardPeer).expect("randomness");
        assert_eq!(pair.private().len(), 44);
        assert_eq!(pair.public().len(), 44);
        let decoded = |text: &str| -> [u8; 32] {
            atomos_cryptography::base64::decode(text)
                .expect("base64")
                .try_into()
                .expect("32 bytes")
        };
        let private = decoded(pair.private());
        let mut again = private;
        x25519_clamped(&mut again);
        assert_eq!(private, again, "clamped as wg genkey clamps");
        assert_eq!(
            atomos_cryptography::base64::encode(&x25519_public(&private).expect("derived")),
            pair.public()
        );
        assert!(
            !format!("{pair:?}").contains(pair.private()),
            "and never shown"
        );
        assert_ne!(
            WireGuardPair::made(KeyKind::WireGuardPeer)
                .expect("randomness")
                .private(),
            pair.private(),
            "fresh every time"
        );
    }

    #[test]
    fn the_test_s_own_device_has_the_same_pair_at_every_run_and_one_a_network() {
        // Q-251: a test image is made once and kept, so what it lets in is
        // the same every time -- and a key of its own on every network.
        let vpn = WireGuardPair::the_tests("vpn").expect("made");
        let again = WireGuardPair::the_tests("vpn").expect("made");
        assert_eq!(
            (vpn.private(), vpn.public()),
            (again.private(), again.public())
        );
        assert_ne!(
            vpn.public(),
            WireGuardPair::the_tests("lab").expect("made").public()
        );
        // Its secret is the framed digest of the network (§13), never a
        // digest of a sentence built around the name.
        let mut sentence = atomos_cryptography::digest::content(b"atomos test device: vpn");
        x25519_clamped(&mut sentence);
        assert_ne!(
            vpn.private(),
            atomos_cryptography::base64::encode(&sentence)
        );
        let kept = WireGuardPair::kept("the test's", vpn.private()).expect("a key");
        assert_eq!(kept.public(), vpn.public(), "its halves belong together");
        // And clamped, as wg genkey clamps: what the kernel would make of it
        // is what it is.
        let private: [u8; 32] = atomos_cryptography::base64::decode(vpn.private())
            .expect("base64")
            .try_into()
            .expect("32 bytes");
        let mut again = private;
        x25519_clamped(&mut again);
        assert_eq!(private, again);
    }

    #[test]
    fn a_wireguard_pair_is_made_of_an_x25519_kind_alone() {
        // Verifies: the build's material is made by its register kinds
        // (M4.62): a WireGuard pair of an X25519 kind, and none of another
        // -- an account's SSH pair is the signer's, which holds its own to
        // the register (`atomos_build_signer::ssh::made`).
        // Technique: partition of the kinds by algorithm (oracle: the
        // register's algorithm of each).
        assert!(WireGuardPair::made(KeyKind::WireGuardPeer).is_ok());
        let error = WireGuardPair::made(KeyKind::AccountSsh)
            .map(|_| ())
            .expect_err("a kind of another algorithm");
        assert!(
            matches!(&error, super::Error::Unkinded { kind, asked }
                if (*kind, *asked) == (KeyKind::AccountSsh, "a WireGuard key")),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn a_want_of_neither_kind_is_refused_before_the_signer_is_asked() {
        // Verifies: the build's material is made by its register kinds
        // (M4.62): a want of a kind that is neither an account's SSH key nor
        // an X25519 one is refused by its kind, and the signer is asked
        // nothing -- its end of the connection answers nothing here.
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
                "an account's SSH key, which the signer makes, or a WireGuard key",
            )),
            "{}",
            atomos_error::said(&error)
        );
    }
}
