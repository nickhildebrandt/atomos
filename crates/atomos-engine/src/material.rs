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

use atomos_config::schema::Config;
use atomos_cryptography::key::{self, PrivateKey, x25519_clamped, x25519_made, x25519_public};
use atomos_cryptography::policy::keys::{Algorithm, KeyKind};
use atomos_cryptography::random;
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
    /// account's SSH key, Ed25519 in OpenSSH's own files, or its
    /// [`KeyKind::WireGuardPeer`], X25519, each half as `wg` writes it.
    pub kind: KeyKind,
}

/// A key pair: the half that goes into the image, and the half that does not.
pub struct Pair {
    /// The `authorized_keys` line, without a newline.
    public: String,
    /// The OpenSSH private key file, exactly as it will be written.
    private: SecretString,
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
        self.private.expose_secret()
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
            let agreeing = want.kind.algorithm() == Some(Algorithm::X25519);
            let pair = match given.get(&want.name) {
                Some(private) if agreeing => {
                    WireGuardPair::kept(&want.name, private.expose_secret())?.into()
                }
                Some(private) => kept(&want.name, private)?,
                None => {
                    fresh.push(want.name.clone());
                    if agreeing {
                        WireGuardPair::made(want.kind)?.into()
                    } else {
                        made(want.kind, &want.comment)?
                    }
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

/// A pair from a private key the operator already had.
fn kept(name: &str, private: &SecretString) -> Result<Pair, Error> {
    let public = openssh::public_of(private.expose_secret()).map_err(|error| Error::NotAKey {
        name: name.to_owned(),
        why: atomos_error::said(&error),
    })?;
    Ok(Pair {
        public,
        // Written back exactly as it was read. Re-encoding a file the operator
        // holds is a way to change it, and there is nothing to gain by it.
        private: private.clone(),
    })
}

/// The public half of the OpenSSH private key file `private`, kept under
/// `name`, as `authorized_keys` and `known_hosts` take it: what a test hands
/// the prober of a key a vault holds whole.
///
/// # Errors
///
/// [`Error::NotAKey`] where `private` is no OpenSSH ed25519 key file.
pub fn public_half(name: &str, private: &str) -> Result<String, Error> {
    Ok(kept(name, &SecretString::from(private))?.public)
}

/// A pair nobody has seen before, of the register's `kind`: an account's
/// (Q-250), or a key of the backup's, where its file names none.
///
/// ed25519, and no choice of algorithm: it is what OpenSSH recommends, what
/// the `ssh` module accepts, and one key type is one thing that can be wrong.
/// OpenSSL makes the key (decision 0040); the file it is kept in is
/// OpenSSH's own, written here.
///
/// # Errors
///
/// [`Error::Unkinded`] where `kind`'s keys are not Ed25519;
/// [`Error::Unusable`] if the machine cannot produce the key or randomness.
pub fn made(kind: KeyKind, comment: &str) -> Result<Pair, Error> {
    fn unusable<E: std::fmt::Display>(what: &'static str) -> impl FnOnce(E) -> Error {
        move |error| Error::Unusable {
            what,
            errno: error.to_string(),
        }
    }
    if kind.algorithm() != Some(Algorithm::Key(key::Kind::Ed25519)) {
        return Err(Error::Unkinded {
            kind,
            asked: "an OpenSSH Ed25519 key",
        });
    }
    let key = PrivateKey::made(kind).map_err(unusable("making an ed25519 key"))?;
    let seed = key
        .ed25519_seed()
        .map_err(unusable("reading an ed25519 key's seed"))?;
    let public = key
        .public()
        .and_then(|public| public.raw())
        .map_err(unusable("reading an ed25519 key's public half"))?;
    let Ok(public) = <[u8; 32]>::try_from(public.as_slice()) else {
        return Err(Error::Unusable {
            what: "an ed25519 key that is not 32 bytes",
            errno: String::new(),
        });
    };
    let mut check = [0u8; 4];
    let filled = random::private(&mut check).map_err(|error| error.why);
    filled.map_err(unusable("randomness for a key file"))?;
    Ok(Pair {
        public: openssh::public(&public, comment),
        private: openssh::private(seed.expose_secret(), &public, comment, check),
    })
}

/// OpenSSH's own formats for an ed25519 key: the line `authorized_keys` takes,
/// and the private key file `ssh-keygen` writes, unencrypted
/// (`PROTOCOL.key` in OpenSSH's sources). Structure, not cryptography, held to
/// `ssh-keygen` in the tests.
mod openssh {
    use atomos_secret::{Buffer, SecretString};

    /// Why a private key file does not read.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
    pub(super) enum Error {
        /// It is not framed as OpenSSH frames a private key file.
        #[error("not an OpenSSH private key file")]
        NotAKeyFile,
        /// Its body does not decode.
        #[error("its body is not base64")]
        NotBase64,
        /// Its body does not start as OpenSSH's format does.
        #[error("not OpenSSH's key format")]
        NotOpenSsh,
        /// It ends before a field it announces.
        #[error("it stops short")]
        Short,
        /// It holds no key, or more than one.
        #[error("it holds other than one key")]
        NotOneKey,
        /// Its private section ends before its check numbers.
        #[error("its private section stops short")]
        SectionShort,
        /// A field's length does not fit this machine's addresses.
        #[error("a length past this machine's")]
        LengthTooLarge,
        /// A field's length runs past the end of the file.
        #[error("a field runs past its end")]
        PastItsEnd,
        /// It holds a key of another type than Ed25519, a security key's
        /// among them: a machine uses a kept key, and has no key to touch.
        #[error(
            "it holds no Ed25519 key of its own -- a key kept here is used by a machine, \
             with no security key to touch -- and a key signs in to a machine of atomos's \
             by Ed25519 alone (the owner's decision of 2026-12-24, D-20261224-0120-6)"
        )]
        NotEd25519,
    }

    const MAGIC: &[u8] = b"openssh-key-v1\0";
    const TYPE: &str = "ssh-ed25519";
    const BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
    const END: &str = "-----END OPENSSH PRIVATE KEY-----";

    /// The length SSH writes before a string: four bytes, big-endian.
    fn length(bytes: &[u8]) -> [u8; 4] {
        u32::try_from(bytes.len()).unwrap_or(0).to_be_bytes()
    }

    /// A string as SSH writes one: its length, then it.
    fn string(out: &mut Buffer, bytes: &[u8]) {
        out.extend_from_slice(&length(bytes));
        out.extend_from_slice(bytes);
    }

    /// The public key's blob: its type, then its point, each a string.
    fn blob(public: &[u8; 32]) -> Vec<u8> {
        [
            &length(TYPE.as_bytes())[..],
            TYPE.as_bytes(),
            &length(public)[..],
            public,
        ]
        .concat()
    }

    /// The line `authorized_keys` takes.
    pub(super) fn public(public: &[u8; 32], comment: &str) -> String {
        let encoded = atomos_cryptography::base64::encode(&blob(public));
        if comment.is_empty() {
            format!("{TYPE} {encoded}")
        } else {
            format!("{TYPE} {encoded} {comment}")
        }
    }

    /// The private key file, unencrypted: the public blob, then the private
    /// section -- two copies of one check number, the key, its comment, and
    /// padding to a block of eight. Every buffer that holds the key is
    /// secret memory, made as long as all it will hold, so that nothing is
    /// copied as it is written.
    pub(super) fn private(
        seed: &[u8; 32],
        public: &[u8; 32],
        comment: &str,
        check: [u8; 4],
    ) -> SecretString {
        // The check numbers, the type, the public point, the seed and the
        // point, the comment, each string after its length, and at most
        // seven bytes of padding.
        let section_length = 8 + (4 + TYPE.len()) + (4 + 32) + (4 + 64) + (4 + comment.len()) + 7;
        let mut section_kept = Buffer::with_capacity(section_length);
        let section = &mut section_kept;
        section.extend_from_slice(&check);
        section.extend_from_slice(&check);
        string(section, TYPE.as_bytes());
        string(section, public);
        let mut both = Buffer::with_capacity(64);
        both.extend_from_slice(seed);
        both.extend_from_slice(public);
        string(section, both.expose_secret());
        string(section, comment.as_bytes());
        let mut pad = 1u8;
        while section.len() % 8 != 0 {
            section.push(pad);
            pad += 1;
        }

        // The magic, the cipher, the derivation and its options, the count,
        // the public blob and the section, each string after its length.
        let blob_length = (4 + TYPE.len()) + (4 + 32);
        let file_length =
            MAGIC.len() + (4 + 4) * 2 + 4 + 4 + (4 + blob_length) + (4 + section_length);
        let mut file_kept = Buffer::with_capacity(file_length);
        let file = &mut file_kept;
        file.extend_from_slice(MAGIC);
        string(file, b"none");
        string(file, b"none");
        string(file, b"");
        file.extend_from_slice(&1u32.to_be_bytes());
        string(file, &blob(public));
        string(file, section.expose_secret());

        let encoded_kept =
            SecretString::from(atomos_cryptography::base64::encode(file.expose_secret()));
        let encoded = encoded_kept.expose_secret();
        // The armour's lines, and a line break after each of 70 characters.
        let out_length = BEGIN.len() + END.len() + 2 + encoded.len() + encoded.len().div_ceil(70);
        let mut out = Buffer::with_capacity(out_length);
        out.extend_from_slice(BEGIN.as_bytes());
        out.push(b'\n');
        for line in encoded.as_bytes().chunks(70) {
            out.extend_from_slice(line);
            out.push(b'\n');
        }
        out.extend_from_slice(END.as_bytes());
        out.push(b'\n');
        // ASCII throughout, so the text is borrowed from the buffer, never
        // copied out of secret memory but into the text's own.
        SecretString::from(String::from_utf8_lossy(out.expose_secret()).as_ref())
    }

    /// The `authorized_keys` line of the private key file `text`, an
    /// Ed25519 key's -- a key of any other type signs in nowhere atomos
    /// configures, and is refused: the public blob is in the file in the
    /// clear, the comment where the key is not encrypted.
    pub(super) fn public_of(text: &str) -> Result<String, Error> {
        let body = text
            .trim()
            .strip_prefix(BEGIN)
            .and_then(|rest| rest.strip_suffix(END))
            .ok_or(Error::NotAKeyFile)?;
        let joined: String = body.split_whitespace().collect();
        let file = Buffer::from(
            atomos_cryptography::base64::decode(&joined).map_err(|_| Error::NotBase64)?,
        );
        let mut at = file
            .expose_secret()
            .strip_prefix(MAGIC)
            .ok_or(Error::NotOpenSsh)?;
        let cipher = take(&mut at)?;
        take(&mut at)?;
        take(&mut at)?;
        let keys = at.get(..4).ok_or(Error::Short)?;
        if keys != 1u32.to_be_bytes() {
            return Err(Error::NotOneKey);
        }
        at = &at[4..];
        let blob = take(&mut at)?;
        if take(&mut &blob[..])? != TYPE.as_bytes() {
            return Err(Error::NotEd25519);
        }
        let encoded = atomos_cryptography::base64::encode(blob);
        // The comment is in the private section, which is readable only where
        // the key is not encrypted.
        let comment = if cipher == b"none" {
            let mut section = take(&mut at)?;
            section = section.get(8..).ok_or(Error::SectionShort)?;
            take(&mut section)?;
            // After the type, Ed25519's two fields -- the public point and
            // the private key -- then the comment.
            take(&mut section)?;
            take(&mut section)?;
            String::from_utf8_lossy(take(&mut section)?).into_owned()
        } else {
            String::new()
        };
        Ok(if comment.is_empty() {
            format!("{TYPE} {encoded}")
        } else {
            format!("{TYPE} {encoded} {comment}")
        })
    }

    /// The string at the front of `at`, and `at` moved past it.
    fn take<'a>(at: &mut &'a [u8]) -> Result<&'a [u8], Error> {
        let length = at
            .get(..4)
            .map(|bytes| u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
            .ok_or(Error::Short)?;
        let length = usize::try_from(length).map_err(|_| Error::LengthTooLarge)?;
        let value = at.get(4..4 + length).ok_or(Error::PastItsEnd)?;
        *at = &at[4 + length..];
        Ok(value)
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

    /// A key of a kind the register makes of another algorithm than the
    /// one asked for.
    #[error("{kind} is not made as {asked}: the register makes its keys of another algorithm")]
    Unkinded {
        /// The kind.
        kind: KeyKind,
        /// What was asked for.
        asked: &'static str,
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
        Self::of(
            secret.expose_secret(),
            SecretString::from(atomos_cryptography::base64::encode(secret.expose_secret())),
        )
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
        Self::of(
            secret.expose_secret(),
            SecretString::from(atomos_cryptography::base64::encode(secret.expose_secret())),
        )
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
        Self::of(secret, SecretString::from(private.trim()))
    }

    /// The pair whose private half is `secret`, kept as `private` says it:
    /// its public half derived by OpenSSL (decision 0040), the one way every
    /// pair here has its public half.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where OpenSSL could not multiply the base point.
    fn of(secret: &[u8; 32], private: SecretString) -> Result<Self, Error> {
        let public = x25519_public(secret).map_err(|error| Error::Unusable {
            what: "the public half of a WireGuard key",
            errno: atomos_error::said(&error),
        })?;
        Ok(Self {
            public: atomos_cryptography::base64::encode(&public),
            private,
        })
    }
}

impl From<WireGuardPair> for Pair {
    /// Kept as `wg` keeps one: the private half on a line of its own.
    fn from(pair: WireGuardPair) -> Self {
        let private = pair.private.expose_secret();
        Self {
            public: pair.public,
            private: SecretString::from([private, "\n"].concat()),
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::key::{x25519_clamped, x25519_public};
    use atomos_cryptography::policy::keys::KeyKind;

    use super::{WireGuardPair, openssh, public_half};

    #[test]
    fn the_public_half_of_a_key_file_is_the_one_made_with_it() {
        let pair = super::made(KeyKind::BackupPull, "backup_pull_keeper").expect("made");
        assert_eq!(
            public_half("backup_pull_keeper", pair.private()).expect("read"),
            pair.public()
        );
        assert!(public_half("backup_pull_keeper", "no key").is_err());
    }

    fn bytes(hex: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        hex::decode_to_slice(hex, &mut out).expect("hex");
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

    /// Verifies: REQ-VAULT-250. Technique: partition. Oracle: specification.
    #[test]
    fn a_pair_shown_for_debugging_shows_its_public_half_and_never_its_private_one() {
        let pair = super::made(KeyKind::AccountSsh, "nick@gw01").expect("a pair");
        let shown = format!("{pair:?}");
        assert_eq!(shown, format!("Pair {{ public: {:?}, .. }}", pair.public));
        assert!(!shown.contains("PRIVATE"), "{shown}");
    }

    #[test]
    fn a_public_line_carries_its_comment_only_where_there_is_one() {
        let encoded = "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(
            openssh::public(&[0; 32], ""),
            format!("ssh-ed25519 {encoded}")
        );
        assert_eq!(
            openssh::public(&[0; 32], "nick@gw01"),
            format!("ssh-ed25519 {encoded} nick@gw01")
        );
    }

    /// A string as SSH writes one: its length, four bytes, and it.
    fn string(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend(u32::try_from(bytes.len()).expect("short").to_be_bytes());
        out.extend_from_slice(bytes);
    }

    /// An OpenSSH private key file of `count` keys of `kind`, enciphered by
    /// `cipher`, whose private section holds `fields` fields and `comment`;
    /// and the public line it has.
    fn file(
        cipher: &str,
        count: u32,
        (kind, fields): (&str, usize),
        comment: &str,
    ) -> (String, String) {
        let mut blob = Vec::new();
        string(&mut blob, kind.as_bytes());
        string(&mut blob, b"the public material");
        let mut section = vec![7; 8];
        string(&mut section, kind.as_bytes());
        for _ in 0..fields {
            string(&mut section, b"a field");
        }
        string(&mut section, comment.as_bytes());
        let mut body = b"openssh-key-v1\0".to_vec();
        string(&mut body, cipher.as_bytes());
        string(
            &mut body,
            if cipher == "none" { b"none" } else { b"bcrypt" },
        );
        string(&mut body, b"");
        body.extend(count.to_be_bytes());
        string(&mut body, &blob);
        string(&mut body, &section);
        (
            format!(
                "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
                atomos_cryptography::base64::encode(&body)
            ),
            format!("{kind} {}", atomos_cryptography::base64::encode(&blob)),
        )
    }

    /// Verifies: REQ-SEC-15. Technique: partition. Oracle: specification.
    ///
    /// Over the key types OpenSSH writes a private key file of: Ed25519's
    /// public line read off it, its comment where it is not enciphered;
    /// every other type refused, whatever its file holds after it.
    #[test]
    fn a_kept_key_signs_in_only_where_it_is_ed25519() {
        let (text, line) = file("none", 1, ("ssh-ed25519", 2), "nick@gw01");
        assert_eq!(openssh::public_of(&text), Ok(format!("{line} nick@gw01")));
        // No comment where it has none, or where it is enciphered.
        for (cipher, comment) in [("none", ""), ("aes256-ctr", "nick@gw01")] {
            let (text, line) = file(cipher, 1, ("ssh-ed25519", 2), comment);
            assert_eq!(openssh::public_of(&text), Ok(line), "{cipher}");
        }
        for typed in [
            ("ssh-rsa", 6),
            ("ecdsa-sha2-nistp256", 3),
            ("ecdsa-sha2-nistp384", 3),
            ("ecdsa-sha2-nistp521", 3),
            ("sk-ecdsa-sha2-nistp256@openssh.com", 4),
            ("sk-ssh-ed25519@openssh.com", 4),
            ("ssh-dss", 4),
        ] {
            for cipher in ["none", "aes256-ctr"] {
                let (text, _) = file(cipher, 1, typed, "nick@gw01");
                assert_eq!(
                    openssh::public_of(&text),
                    Err(openssh::Error::NotEd25519),
                    "{cipher} {typed:?}"
                );
            }
        }
        let (rsa, _) = file("none", 1, ("ssh-rsa", 6), "nick@gw01");
        let refused = public_half("ssh-nick", &rsa)
            .map_or_else(|error| atomos_error::said(&error), |_| String::new());
        assert!(
            refused.starts_with(
                "\"ssh-nick\" is where this build would keep a key and is not \
                                 one: it holds no Ed25519 key"
            ) && refused.contains("D-20261224-0120-6")
                && refused.contains("Move it aside and build again to have a new pair made"),
            "{refused}"
        );
        let (two, _) = file("none", 2, ("ssh-ed25519", 2), "");
        assert_eq!(
            openssh::public_of(&two).map_err(|error| error.to_string()),
            Err("it holds other than one key".to_owned())
        );
    }

    #[test]
    fn a_pair_is_made_of_a_kind_of_its_own_algorithm_alone() {
        // Verifies: the build's material is made by its register kinds
        // (M4.62): an OpenSSH pair of an Ed25519 kind, a WireGuard pair of
        // an X25519 kind, and neither of another.
        // Technique: partition of the kinds by algorithm (oracle: the
        // register's algorithm of each).
        assert!(super::made(KeyKind::AccountSsh, "nick@gw01").is_ok());
        assert!(WireGuardPair::made(KeyKind::WireGuardPeer).is_ok());
        for (refused, asked) in [
            (
                super::made(KeyKind::Receiver, "receiver").map(|_| ()),
                (KeyKind::Receiver, "an OpenSSH Ed25519 key"),
            ),
            (
                super::made(KeyKind::WireGuardLink, "link").map(|_| ()),
                (KeyKind::WireGuardLink, "an OpenSSH Ed25519 key"),
            ),
            (
                WireGuardPair::made(KeyKind::AccountSsh).map(|_| ()),
                (KeyKind::AccountSsh, "a WireGuard key"),
            ),
        ] {
            let error = refused.expect_err("a kind of another algorithm");
            assert!(
                matches!(&error, super::Error::Unkinded { kind, asked: said }
                    if (*kind, *said) == asked),
                "{}",
                atomos_error::said(&error)
            );
        }
    }
}
