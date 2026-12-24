// SPDX-License-Identifier: Apache-2.0

//! The vault: where every secret this project handles lives.
//!
//! The YAML never holds a secret — it holds `vault:<entry>` — and this is what
//! makes that rule possible rather than an aspiration. One text file, two keys,
//! and the entry names readable without the passphrase so that `atomos
//! validate` can resolve a reference against a vault it cannot open.
//!
//! The format and the reasoning are
//! [decision 0012](../../../docs/decisions/0012-the-vault-format.md); the key
//! derivation is [decision 0001](../../../docs/decisions/0001-argon2-parameters.md).
//!
//! ```text
//! atomos vault
//! $argon2id$v=19$m=131072,t=3,p=4$c29tZSBzYWx0
//! IhVn…                       <- the master key, wrapped
//! wlan_office\t3sT…           <- one line per entry: name, tab, sealed value
//! sealed 8kQw…                <- every line above, sealed with the master key
//! ```
//!
//! The last line is [decision 0019](../../../docs/decisions/0019-the-vault-sealed-whole.md):
//! without it, an entry put back from an older version of the file opened as
//! well as it ever did.
//!
//! ## What this crate does not do
//!
//! It does not touch a disk, unlock anything with a TPM, or listen on a
//! socket. It turns a passphrase and some secrets into bytes, and bytes and a
//! passphrase back into secrets — which is the part every one of those needs
//! and none of them can be designed around.

#![forbid(unsafe_code)]

pub mod administrator;
pub mod authority;
pub mod compartment;
mod early;
mod format;
pub mod project;
pub mod ssh;

use std::collections::BTreeMap;

use atomos_cryptography::password::Cost;
use atomos_cryptography::{derive, random, seal};
use atomos_secret::{KEY, Key, SecretBox};

use format::Half;

pub use early::{EARLY_KEY, EarlyKey, SealedEarlyKey};
pub use format::Error;

/// Whether a name is one a vault can hold — asked before anything is typed,
/// so that a name that cannot be used is said before a passphrase and a
/// secret have been, and a key derived for nothing.
///
/// # Errors
///
/// [`Error::Name`], saying which rule it broke.
pub fn usable_name(name: &str) -> Result<(), Error> {
    format::usable_name(name)
}

/// A passphrase nobody chose and nobody types: 32 random bytes, as hex. What
/// a test's copy of a vault is sealed under ([`Vault::under`], Q-170), and
/// handed to the machine as its hypervisor or its console would hand the
/// operator's.
///
/// # Errors
///
/// [`Error::Unusable`] if the machine cannot produce randomness.
pub fn random_passphrase() -> Result<SecretBox<str>, Error> {
    let mut bytes = SecretBox::new(Box::new([0u8; 32]));
    random::private(bytes.expose_secret_mut())?;
    Ok(SecretBox::new(
        hex::encode(bytes.expose_secret()).into_boxed_str(),
    ))
}

/// The characters a generated secret is made of: letters and digits, which
/// every program a secret is handed to takes as they are, with no quoting.
const SECRET_CHARACTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// The fewest and the most characters a generated secret has: under 16 is
/// less than 95 bits, and over 4096 is no secret a program asks for.
pub const SECRET_LENGTHS: std::ops::RangeInclusive<usize> = 16..=4096;

/// A secret nobody chose (Q-224): `length` letters and digits, each drawn
/// from the machine's randomness -- a byte kept only below the largest
/// multiple of 62 it can hold, so that every character is as likely as
/// every other.
///
/// # Errors
///
/// [`Error::Unusable`] for a length outside [`SECRET_LENGTHS`], or a machine
/// that cannot produce randomness.
pub fn random_secret(length: usize) -> Result<SecretBox<str>, Error> {
    if !SECRET_LENGTHS.contains(&length) {
        return Err(Error::Unusable {
            what: format!(
                "a secret of {length} characters, where one is between {} and {} long",
                SECRET_LENGTHS.start(),
                SECRET_LENGTHS.end()
            ),
        });
    }
    let alphabet = SECRET_CHARACTERS.len();
    let kept = 256 - 256 % alphabet;
    let mut out = String::with_capacity(length);
    while out.len() < length {
        let mut drawn = SecretBox::new(Box::new([0u8; 64]));
        random::private(drawn.expose_secret_mut())?;
        for byte in drawn.expose_secret() {
            let byte = usize::from(*byte);
            if byte < kept && out.len() < length {
                out.push(char::from(SECRET_CHARACTERS[byte % alphabet]));
            }
        }
    }
    Ok(SecretBox::new(out.into_boxed_str()))
}

/// An open vault.
///
/// Holds the master key in memory for as long as it lives, and nothing else in
/// the clear: an entry is decrypted when it is asked for.
pub struct Vault {
    /// The header as it will be written, which is also what the master key was
    /// sealed against.
    header: String,
    /// The key derived from the passphrase under that header, which the
    /// master key is wrapped with. Kept from opening to writing: deriving it
    /// is the one expensive thing a vault does, on purpose, and once a command
    /// is enough.
    opener: Key,
    /// Its entries, and the key they are sealed with.
    keyed: Keyed,
}

impl std::fmt::Debug for Vault {
    /// Without the key, and without the ciphertexts.
    ///
    /// A `Debug` that printed either would put them in a log the first time
    /// somebody added a `dbg!` to something holding a vault.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Vault")
            .field("entries", &self.keyed.entries.len())
            .finish_non_exhaustive()
    }
}

impl Vault {
    /// A new vault, with a master key nobody has seen.
    ///
    /// # Errors
    ///
    /// [`Error::Weak`] if the cost is below the floor, or [`Error::Unusable`]
    /// if the machine cannot produce randomness or derive a key.
    pub fn create(passphrase: &SecretBox<str>, cost: Cost) -> Result<Self, Error> {
        if !cost.is_sound() {
            return Err(Error::Weak { asked: cost });
        }
        if !cost.is_bounded() {
            return Err(Error::Excessive { asked: cost });
        }
        let header = format::header(cost, &format::salt()?);
        // Derived here although nothing is written yet: a passphrase that
        // cannot derive a key is a vault that cannot be saved, and finding
        // that out after somebody has typed their secrets in would be finding
        // it out too late.
        let opener = format::derive(passphrase, &header)?;
        Ok(Self {
            header,
            opener,
            keyed: Keyed::new()?,
        })
    }

    /// Open a vault that was written before -- only if every line is the one
    /// its seal was made over.
    ///
    /// # Errors
    ///
    /// [`Error`], and the one a caller acts on differently is
    /// [`Error::Passphrase`]: everything else, [`Error::Unsealed`] included, is
    /// a file that is wrong rather than a person who typed the wrong thing.
    pub fn open(written: &str, passphrase: &SecretBox<str>) -> Result<Self, Error> {
        let file = format::read(written, Half::Build)?;
        let opener = format::derive(passphrase, &file.header)?;
        let header = file.header.clone();
        let keyed = Keyed::open(file, &opener, Error::Passphrase)?;
        Ok(Self {
            header,
            opener,
            keyed,
        })
    }

    /// The names in a vault, without opening it.
    ///
    /// What the check step uses: a `vault:` reference is resolved against a
    /// vault nobody has the passphrase for, which is the whole reason the names
    /// are in the clear.
    ///
    /// # Errors
    ///
    /// [`Error::Damaged`] if this is not a vault at all.
    pub fn names(written: &str) -> Result<Vec<String>, Error> {
        Ok(format::read(written, Half::Build)?
            .entries
            .into_keys()
            .collect())
    }

    /// Whether this vault holds an entry by that name.
    #[must_use]
    pub fn holds(&self, name: &str) -> bool {
        self.keyed.entries.contains_key(name)
    }

    /// Put a secret in, or replace the one that is there.
    ///
    /// # Errors
    ///
    /// [`Error::Name`] for a name a vault cannot hold, [`Error::Unusable`] if
    /// the machine cannot produce a nonce.
    pub fn put(&mut self, name: &str, secret: &SecretBox<Vec<u8>>) -> Result<(), Error> {
        self.keyed.put(name, secret)
    }

    /// One secret, by name.
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] when there is no such entry, [`Error::Damaged`] when
    /// there is one and it does not open — which means the file was edited,
    /// since the name it was sealed against is part of the seal.
    pub fn get(&self, name: &str) -> Result<SecretBox<Vec<u8>>, Error> {
        self.keyed.get(name)
    }

    /// Take an entry out. Answers whether there was one.
    pub fn remove(&mut self, name: &str) -> bool {
        self.keyed.entries.remove(name).is_some()
    }

    /// The same vault under another passphrase: its master key, and so its
    /// entries and the key its machine's device vaults are wrapped with, as
    /// they are -- wrapped by a key derived from `passphrase` under a salt of
    /// its own, at the cost this one was written with. What a test opens in
    /// place of the operator's vault (Q-170), whose passphrase never leaves
    /// the operator's machine.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] if the machine cannot produce randomness or derive
    /// a key.
    pub fn under(&self, passphrase: &SecretBox<str>) -> Result<Self, Error> {
        let (cost, _) = format::parameters(&self.header)?;
        let header = format::header(cost, &format::salt()?);
        let opener = format::derive(passphrase, &header)?;
        let master = SecretBox::init_with_mut(|key: &mut [u8; KEY]| {
            key.copy_from_slice(self.keyed.master.expose_secret());
        });
        Ok(Self {
            header,
            opener,
            keyed: Keyed {
                master,
                entries: self.keyed.entries.clone(),
            },
        })
    }

    /// The vault as it is written down.
    ///
    /// The entries in name order, whatever order they were put in, each as it
    /// was sealed. The master key's wrapping is sealed afresh on every write,
    /// with a nonce of its own, and so is the seal over the whole file, so two
    /// writes of the same content differ in those two lines and in no other.
    ///
    /// Sealed with the passphrase it was opened or made with, whose key was
    /// derived then.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] if the machine cannot produce a nonce for the master
    /// key's wrapping, which is rewritten on every write so that two files with
    /// the same content are not two files with the same wrapping.
    pub fn written(&self) -> Result<String, Error> {
        self.keyed.written(Half::Build, &self.header, &self.opener)
    }

    /// The key a device built with this vault wraps its device vault's
    /// master key with (Q-128): derived from this vault's master key with
    /// HKDF-SHA256, under a label of its own. A rebuild from the same vault
    /// file gives the same key, whatever its passphrase is now; another vault
    /// gives another.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] if the derivation refuses, which it does for no
    /// key of this length.
    pub fn device_vault_key(&self) -> Result<DeviceVaultKey, Error> {
        // RFC 5869's both steps, with no salt -- which is a hash's length of
        // zeros, as the key was derived from the first.
        self.derived(DEVICE_LABEL, "the device vault's key")
            .map(DeviceVaultKey)
    }

    /// The key the pool `pool` of a machine built with this vault is
    /// encrypted with (Q-131, Q-369): derived from this vault's master key
    /// with HKDF-SHA256, under the label `atomos pool <pool>`, and stored
    /// nowhere -- the keyring derives it again at every boot and gives it to
    /// the unit that loads it, as a credential, in memory. Thirty-two bytes,
    /// the raw key `aes-256-gcm` takes (`keyformat=raw`). A rebuild from the
    /// same vault file gives the same key, whatever its passphrase is now;
    /// another pool, the device vault, or another vault, another.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] if the derivation refuses, which it does for no
    /// key of this length.
    pub fn pool_key(&self, pool: &str) -> Result<SecretBox<[u8; POOL_KEY]>, Error> {
        let mut label = POOL_LABEL.to_vec();
        label.extend_from_slice(pool.as_bytes());
        self.derived(&label, &format!("the key of the pool {pool}"))
    }

    /// What this vault is, said without anything of its secret: the framed
    /// SHA-256 ([`atomos_cryptography::digest::framed`], domain
    /// `atomos vault identity`) of 32 bytes derived from its master key with
    /// HKDF-SHA256 under a label of its own. The same vault -- sealed again,
    /// or under another passphrase -- has the same identity; another vault,
    /// another. Its master key is 32 random bytes drawn when the vault was
    /// made, none of them from its passphrase, so the identity is no check
    /// of a guessed passphrase: a guess reaches the master key only through
    /// the vault's own wrapping of it, which whoever holds the vault can
    /// try guesses against already; and the digest of a derived key gives
    /// back neither that key, the master key, nor any other key the vault
    /// derives, each under a label of its own (Q-489; decision 0013,
    /// amended 2026-12-24).
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] if the derivation refuses, which it does for no
    /// key of this length.
    pub fn identity(&self) -> Result<Identity, Error> {
        let derived = self.derived(IDENTITY_LABEL, "the vault's identity")?;
        Ok(Identity(atomos_cryptography::digest::framed(
            IDENTITY_DOMAIN,
            &[derived.expose_secret()],
        )))
    }

    /// A key of 32 bytes derived from this vault's master key with
    /// HKDF-SHA256 under `label` -- the device vault's and each pool's are
    /// that long -- `what` it is for said where the derivation refuses.
    fn derived(&self, label: &[u8], what: &str) -> Result<SecretBox<[u8; POOL_KEY]>, Error> {
        const _: () = assert!(KEY == POOL_KEY, "one derivation for both keys");
        let mut derived = Ok(());
        let key = SecretBox::init_with_mut(|key: &mut [u8; POOL_KEY]| {
            derived = derive::subkey(self.keyed.master.expose_secret().as_slice(), label, key);
        });
        derived.map_err(|_| Error::Unusable {
            what: format!("{what} could not be derived"),
        })?;
        Ok(key)
    }
}

/// How long a pool's key is: what `aes-256-gcm` takes, as ZFS reads a raw
/// key.
pub const POOL_KEY: usize = 32;

/// What a pool's key is derived under, its name after it (Q-131), so that it
/// is no other key this vault's master key could give.
const POOL_LABEL: &[u8] = b"atomos pool ";

/// What the device vault's key is derived under, so that it is no other key
/// this vault's master key could give.
const DEVICE_LABEL: &[u8] = b"atomos device vault";

/// What the value a vault's identity is the digest of is derived under, so
/// that it is no key this vault's master key gives for a use.
const IDENTITY_LABEL: &[u8] = b"atomos vault identity";

/// The domain of the digest a vault's identity is.
const IDENTITY_DOMAIN: &str = "atomos vault identity";

/// What tells one vault from another, its secret aside ([`Vault::identity`]):
/// said as its digest in lowercase hexadecimal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity([u8; atomos_cryptography::digest::SHA256]);

impl std::fmt::Display for Identity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&hex::encode(self.0))
    }
}

/// The key a device vault is opened with, as
/// [`Vault::device_vault_key`] gives it: never printed, and wiped when it goes.
pub struct DeviceVaultKey(Key);

impl std::fmt::Debug for DeviceVaultKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("DeviceVaultKey")
    }
}

/// A device vault (Q-016, Q-128): what a device keeps itself --
/// its SSH host keys -- in a file of its own on its first pool, with a master
/// key of its own, wrapped by the [`DeviceVaultKey`] of the vault it was built
/// with. The same format as the vault's, its first line saying which half it
/// is, and sealed whole the same way.
pub struct DeviceVault {
    /// The key its master key is wrapped with.
    wrapping: DeviceVaultKey,
    /// Its entries, and the key they are sealed with.
    keyed: Keyed,
}

impl std::fmt::Debug for DeviceVault {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DeviceVault")
            .field("entries", &self.keyed.entries.len())
            .finish_non_exhaustive()
    }
}

impl DeviceVault {
    /// A new, empty device vault, with a master key nobody has seen: a
    /// machine's first boot.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] if the machine cannot produce randomness.
    pub fn create(key: DeviceVaultKey) -> Result<Self, Error> {
        Ok(Self {
            wrapping: key,
            keyed: Keyed::new()?,
        })
    }

    /// A device vault that was written before, opened with `key` -- only if
    /// every line is the one its seal was made over.
    ///
    /// # Errors
    ///
    /// [`Error::Foreign`] where `key` does not open it: another vault built
    /// the image that made it. [`Error::Unsealed`] and [`Error::Damaged`] for
    /// a file that is wrong.
    pub fn open(written: &str, key: DeviceVaultKey) -> Result<Self, Error> {
        let file = format::read(written, Half::Device)?;
        let keyed = Keyed::open(file, &key.0, Error::Foreign)?;
        Ok(Self {
            wrapping: key,
            keyed,
        })
    }

    /// The names it holds, in order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.keyed.entries.keys().map(String::as_str)
    }

    /// Whether it holds an entry by that name.
    #[must_use]
    pub fn holds(&self, name: &str) -> bool {
        self.keyed.entries.contains_key(name)
    }

    /// Put a secret in, or replace the one that is there.
    ///
    /// # Errors
    ///
    /// As [`Vault::put`].
    pub fn put(&mut self, name: &str, secret: &SecretBox<Vec<u8>>) -> Result<(), Error> {
        self.keyed.put(name, secret)
    }

    /// One secret, by name.
    ///
    /// # Errors
    ///
    /// As [`Vault::get`].
    pub fn get(&self, name: &str) -> Result<SecretBox<Vec<u8>>, Error> {
        self.keyed.get(name)
    }

    /// Take an entry out. Answers whether there was one.
    pub fn remove(&mut self, name: &str) -> bool {
        self.keyed.entries.remove(name).is_some()
    }

    /// The device vault as it is written down, as [`Vault::written`] is.
    ///
    /// # Errors
    ///
    /// As [`Vault::written`].
    pub fn written(&self) -> Result<String, Error> {
        self.keyed
            .written(Half::Device, format::DEVICE_MAGIC, &self.wrapping.0)
    }
}

/// Both halves' entries and the master key they are sealed with.
struct Keyed {
    /// The key the entries are sealed with.
    master: Key,
    /// The entries, sealed, by name.
    entries: BTreeMap<String, Vec<u8>>,
}

impl Keyed {
    /// No entries, and a master key nobody has seen.
    fn new() -> Result<Self, Error> {
        // Made in its box, as a derived key is.
        let mut made = Ok(());
        let master = SecretBox::init_with_mut(|key: &mut [u8; KEY]| {
            made = random::private(key);
        });
        made?;
        Ok(Self {
            master,
            entries: BTreeMap::new(),
        })
    }

    /// The entries of a file read -- its master key wrapped in the size
    /// [`format::read`] holds it to -- unwrapped with `wrapping`, `wrong`
    /// where that does not, and only if every line is the one its seal was
    /// made over.
    fn open(file: format::File, wrapping: &Key, wrong: Error) -> Result<Self, Error> {
        let master = seal::unseal(wrapping, &file.wrapped, file.header.as_bytes())
            .map_err(|seal::Shut| wrong)?;
        // The same care as in the derivation: copied straight into the box,
        // never through an array on the stack.
        let master = SecretBox::init_with_mut(|key: &mut [u8; KEY]| {
            key.copy_from_slice(master.expose_secret());
        });
        // The whole file, before any of it is trusted: an entry put back from
        // an older version of the vault opens with its name as well as it ever
        // did, and only a seal over every line says it is not this vault's
        // (Q-100).
        seal::unseal(&master, &file.seal.sealed, &file.seal.over)
            .map_err(|seal::Shut| Error::Unsealed)?;
        Ok(Self {
            master,
            entries: file.entries,
        })
    }

    fn put(&mut self, name: &str, secret: &SecretBox<Vec<u8>>) -> Result<(), Error> {
        format::usable_name(name)?;
        let sealed = seal::seal(&self.master, secret.expose_secret(), name.as_bytes())?;
        self.entries.insert(name.to_owned(), sealed);
        Ok(())
    }

    fn get(&self, name: &str) -> Result<SecretBox<Vec<u8>>, Error> {
        let sealed = self.entries.get(name).ok_or_else(|| Error::Missing {
            name: name.to_owned(),
        })?;
        seal::unseal(&self.master, sealed, name.as_bytes()).map_err(|seal::Shut| Error::Damaged {
            what: format!("the entry {name:?} does not open with this vault's key"),
        })
    }

    /// The file of `half`: its master key wrapped with `wrapping`, sealed
    /// against `header`, and every line sealed whole with the master key, so
    /// that nobody without the key can change, add, take away or put back a
    /// line (Q-100).
    fn written(&self, half: Half, header: &str, wrapping: &Key) -> Result<String, Error> {
        let wrapped = seal::seal(
            wrapping,
            self.master.expose_secret().as_slice(),
            header.as_bytes(),
        )?;
        let lines = format::write(half, header, &wrapped, &self.entries);
        let sealed = seal::seal(&self.master, &[], &format::covered(&lines))?;
        Ok(format::with_seal(lines, &sealed))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_cryptography::password::Cost;
    use atomos_cryptography::{random, seal};
    use atomos_secret::{KEY, Key, SecretBox};

    use crate::format::{self, Half};
    use crate::{Error, Vault};

    fn phrase(text: &str) -> SecretBox<str> {
        SecretBox::new(Box::from(text))
    }

    /// A vault file whose passphrase opens a master key of `master`'s
    /// bytes, its one entry `isp` sealed with `entry`'s key and the seal over
    /// every line with the master key.
    fn crafted(master: &[u8], entry: &Key) -> String {
        let sealed =
            |key: &Key, plain: &[u8], about: &[u8]| seal::seal(key, plain, about).expect("sealed");
        let header = format::header(Cost::FLOOR, &random::public_array::<16>().expect("a salt"));
        let opener = format::derive(&phrase("the passphrase"), &header).expect("a key");
        let wrapped = sealed(&opener, master, header.as_bytes());
        let mut entries = BTreeMap::new();
        entries.insert("isp".to_owned(), sealed(entry, b"hunter2", b"isp"));
        let lines = format::write(Half::Build, &header, &wrapped, &entries);
        let key = SecretBox::new(Box::new(<[u8; KEY]>::try_from(master).unwrap_or([0; KEY])));
        let over = sealed(&key, &[], &format::covered(&lines));
        format::with_seal(lines, &over)
    }

    /// Verifies: REQ-VAULT-36. Technique: partition. Oracle: specification.
    #[test]
    fn a_master_key_of_another_size_is_damage() {
        let another = SecretBox::new(Box::new([7; KEY]));
        let file = crafted(&[1; 16], &another);
        let opened = Vault::open(&file, &phrase("the passphrase"));
        assert!(
            matches!(&opened, Err(Error::Damaged { what })
                if what.contains("not the size a key is: it is wrapped in 44 bytes")),
            "{opened:?}"
        );
    }

    /// Verifies: REQ-VAULT-36. Technique: partition. Oracle: specification.
    #[test]
    fn a_key_wrapped_as_an_atomos_before_wrapped_one_is_refused_before_the_passphrase() {
        // XChaCha20-Poly1305's 24-byte nonce, the key and the tag: 72 bytes,
        // as every vault was sealed before Q-236. Said for what it is, under
        // any passphrase, never as a wrong one.
        let header = format::header(Cost::FLOOR, &random::public_array::<16>().expect("a salt"));
        let wrapped = random::public_array::<72>().expect("bytes");
        let lines = format::write(Half::Build, &header, &wrapped, &BTreeMap::new());
        let file = format::with_seal(lines, &[0; 28]);
        for passphrase in ["the passphrase", "another"] {
            let opened = Vault::open(&file, &phrase(passphrase));
            assert!(
                matches!(&opened, Err(Error::Damaged { what })
                    if what.contains("wrapped in 72 bytes, where this atomos wraps one in 60")
                        && what.contains("decision 0082")),
                "{opened:?}"
            );
        }
        // Told as the file is read, before any key is derived: its names,
        // which derive none, are refused alike.
        let named = Vault::names(&file);
        assert!(
            matches!(&named, Err(Error::Damaged { what })
                if what.contains("wrapped in 72 bytes")),
            "{named:?}"
        );
    }

    /// Technique: known answer, then state transition. Oracle: HKDF-SHA256
    /// (RFC 5869, no salt) under `atomos vault identity` and atomos's
    /// framing (eight bytes of length, least significant first, before
    /// each field, the domain first), computed by Python's `hmac` and
    /// `hashlib`, independently of this crate.
    #[test]
    fn a_vault_s_identity_is_its_master_key_s_and_no_passphrase_s() {
        let entry = SecretBox::new(Box::new([7; KEY]));
        let counting: Vec<u8> = (0..32).collect();
        let vault =
            Vault::open(&crafted(&counting, &entry), &phrase("the passphrase")).expect("it opens");
        let identity = vault.identity().expect("an identity");
        assert_eq!(
            identity.to_string(),
            "d75cdc301d7b4dc211be148729ccbc89be0ffa17300d8789f68b57cbab74738d"
        );
        let other = Vault::open(&crafted(&[0xff; KEY], &entry), &phrase("the passphrase"))
            .expect("it opens");
        assert_eq!(
            other.identity().expect("an identity").to_string(),
            "dd6d53eb18a563c004afdc5c18b85920a6b8b34d128478907829d1c20b88832a"
        );
        // Sealed again, and under another passphrase: the same vault.
        let again = Vault::open(
            &vault.written().expect("written"),
            &phrase("the passphrase"),
        )
        .expect("it opens");
        assert_eq!(again.identity().expect("an identity"), identity);
        let moved = vault
            .under(&phrase("another passphrase"))
            .expect("sealed under another");
        assert_eq!(moved.identity().expect("an identity"), identity);
    }

    /// Verifies: REQ-VAULT-18. Technique: partition. Oracle: specification.
    #[test]
    fn an_entry_sealed_with_another_key_is_damage_where_it_is_opened() {
        // The vault opens, and the entry is said damaged when asked.
        let another = SecretBox::new(Box::new([7; KEY]));
        let file = crafted(&[3; KEY], &another);
        let vault = Vault::open(&file, &phrase("the passphrase")).expect("it opens");
        assert!(matches!(vault.get("isp"), Err(Error::Damaged { .. })));
    }
}
