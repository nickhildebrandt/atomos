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
#![warn(missing_docs)]

pub mod administrator;
pub mod authority;
mod early;
mod format;
pub mod project;
mod seal;

use std::collections::BTreeMap;

use secrecy::{ExposeSecret as _, SecretBox};

use format::Half;

pub use early::{EARLY_KEY, EarlyKey};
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

/// What a key derivation costs, as the vault header records it.
///
/// Read from the file, never assumed: that is what lets the cost be raised
/// later without invalidating vaults written before the change
/// ([decision 0001](../../../docs/decisions/0001-argon2-parameters.md)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cost {
    /// Memory, in kibibytes.
    pub m_cost: u32,
    /// Passes.
    pub t_cost: u32,
    /// Lanes.
    pub p_cost: u32,
}

impl Cost {
    /// RFC 9106's second recommended option, and the floor this project
    /// refuses to go below — including for values read from a header, because
    /// a header is an input like any other and an attacker who can rewrite one
    /// could otherwise derive a key from nothing.
    pub const FLOOR: Self = Self {
        m_cost: 65_536,
        t_cost: 3,
        p_cost: 4,
    };

    /// What a vault made today is made with.
    ///
    /// 128 MiB (Q-245): the gibibyte decision 0001 started with left a
    /// machine of a gibibyte unable to open its own vault at boot -- the
    /// kernel killed the keyring -- and decision 0001 drops the memory to
    /// what the smallest machine can afford, above its floor. `t` left
    /// alone. A vault keeps the cost it was made with.
    pub const DEFAULT: Self = Self {
        m_cost: 131_072,
        t_cost: 3,
        p_cost: 4,
    };

    /// The most a derivation may ask for: four times the gibibyte vaults were
    /// made with until Q-245, ten times the default's passes, sixteen times
    /// its lanes. A header is read before anything it guards can be checked,
    /// and one asking for more than any vault this project wrote is damage,
    /// or somebody's attempt to hold the command for hours.
    pub const CEILING: Self = Self {
        m_cost: 4_194_304,
        t_cost: 30,
        p_cost: 64,
    };

    /// Whether this is at or above [`Self::FLOOR`] in every parameter.
    #[must_use]
    pub fn is_sound(self) -> bool {
        self.m_cost >= Self::FLOOR.m_cost
            && self.t_cost >= Self::FLOOR.t_cost
            && self.p_cost >= Self::FLOOR.p_cost
    }

    /// Whether this is at or below [`Self::CEILING`] in every parameter.
    #[must_use]
    pub fn is_bounded(self) -> bool {
        self.m_cost <= Self::CEILING.m_cost
            && self.t_cost <= Self::CEILING.t_cost
            && self.p_cost <= Self::CEILING.p_cost
    }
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
    let bytes = SecretBox::new(Box::new(seal::random::<32>()?));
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
        let drawn = SecretBox::new(Box::new(seal::random::<64>()?));
        for byte in drawn.expose_secret() {
            let byte = usize::from(*byte);
            if byte < kept && out.len() < length {
                out.push(char::from(SECRET_CHARACTERS[byte % alphabet]));
            }
        }
    }
    Ok(SecretBox::new(out.into_boxed_str()))
}

/// `bytes` in standard base64, padded, as `base64 -d` reads it back:
/// OpenSSL's, for a secret that is no text to be shown (Q-205, Q-224).
#[must_use]
pub fn base64(bytes: &[u8]) -> String {
    openssl::base64::encode_block(bytes)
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
    opener: SecretBox<[u8; seal::KEY]>,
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
        let header = format::header(cost, &seal::random::<16>()?);
        // Derived here although nothing is written yet: a passphrase that
        // cannot derive a key is a vault that cannot be saved, and finding
        // that out after somebody has typed their secrets in would be finding
        // it out too late.
        let opener = seal::derive(passphrase, &header)?;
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
        let opener = seal::derive(passphrase, &file.header)?;
        let header = file.header.clone();
        let keyed = Keyed::open(file, &opener, Error::Passphrase)?;
        Ok(Self {
            header,
            opener,
            keyed,
        })
    }

    /// A vault sealed with the cipher a vault had before Q-236, opened with
    /// it and sealed again with today's: its master key and every entry as
    /// they were, its header and so its passphrase and cost as they were.
    /// What `atomos vault check` writes back where [`Self::open`] said
    /// [`Error::Before`].
    ///
    /// # Errors
    ///
    /// As [`Self::open`]: [`Error::Passphrase`] where the passphrase opens it
    /// in neither form.
    pub fn converted(written: &str, passphrase: &SecretBox<str>) -> Result<Self, Error> {
        let file = format::read(written, Half::Build)?;
        let opener = seal::derive(passphrase, &file.header)?;
        let header = file.header.clone();
        let keyed = Keyed::converted(&file, &opener)?;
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
    /// entries and the key its machine's runtime vault is wrapped with, as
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
        let header = format::header(cost, &seal::random::<16>()?);
        let opener = seal::derive(passphrase, &header)?;
        let master = SecretBox::init_with_mut(|key: &mut [u8; seal::KEY]| {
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

    /// The key a machine built with this vault wraps its runtime vault's
    /// master key with (Q-128): derived from this vault's master key with
    /// HKDF-SHA256, under a label of its own. A rebuild from the same vault
    /// file gives the same key, whatever its passphrase is now; another vault
    /// gives another.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] if the derivation refuses, which it does for no
    /// key of this length.
    pub fn runtime_key(&self) -> Result<RuntimeKey, Error> {
        // RFC 5869's both steps, with no salt -- which is a hash's length of
        // zeros, as the key was derived from the first.
        self.derived(RUNTIME_LABEL, "the runtime vault's key")
            .map(RuntimeKey)
    }

    /// The key the pool `pool` of a machine built with this vault is
    /// encrypted with (Q-131, Q-369): derived from this vault's master key
    /// with HKDF-SHA256, under the label `atomos pool <pool>`, and stored
    /// nowhere -- the keyring derives it again at every boot and gives it to
    /// the unit that loads it, as a credential, in memory. Thirty-two bytes,
    /// the raw key `aes-256-gcm` takes (`keyformat=raw`). A rebuild from the
    /// same vault file gives the same key, whatever its passphrase is now;
    /// another pool, the runtime vault, or another vault, another.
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

    /// The key the GUIDs of the partitions a build marks as the members of
    /// a machine's pools are derived with (Q-370): from this vault's master
    /// key with HKDF-SHA256, under the label `atomos pool member guid v1` and a
    /// NUL. The machine
    /// takes a partition as a member only where the list on its ESP names
    /// its GUID, and a GUID anybody could work out from the pool's name is
    /// one anybody could put on a disk of their own: derived from the vault,
    /// a rebuild gives the same GUIDs to whoever holds it, and nobody else
    /// can foresee them.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] if the derivation refuses, which it does for no
    /// key of this length.
    pub fn members_key(&self) -> Result<SecretBox<[u8; POOL_KEY]>, Error> {
        self.derived(MEMBERS_LABEL, "the key of the pools' members")
    }

    /// A key of 32 bytes derived from this vault's master key with
    /// HKDF-SHA256 under `label` -- the runtime vault's and each pool's are
    /// that long -- `what` it is for said where the derivation refuses.
    fn derived(&self, label: &[u8], what: &str) -> Result<SecretBox<[u8; POOL_KEY]>, Error> {
        const _: () = assert!(seal::KEY == POOL_KEY, "one derivation for both keys");
        let mut derived = Ok(());
        let key = SecretBox::init_with_mut(|key: &mut [u8; POOL_KEY]| {
            derived = openssl::kdf::hkdf(
                openssl::md::Md::sha256(),
                self.keyed.master.expose_secret().as_slice(),
                None,
                Some(label),
                openssl::kdf::HkdfMode::ExtractAndExpand,
                None,
                key,
            );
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

/// What the key of the pools' members' GUIDs is derived under (Q-370), so
/// that it is no other key this vault's master key could give: ended by a
/// byte no pool's label holds, which is `atomos pool ` and a name.
const MEMBERS_LABEL: &[u8] = b"atomos pool member guid v1\0";

/// What the runtime vault's key is derived under, so that it is no other key
/// this vault's master key could give.
const RUNTIME_LABEL: &[u8] = b"atomos runtime vault";

/// The key a machine's runtime vault is opened with, as
/// [`Vault::runtime_key`] gives it: never printed, and wiped when it goes.
pub struct RuntimeKey(SecretBox<[u8; seal::KEY]>);

impl std::fmt::Debug for RuntimeKey {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RuntimeKey")
    }
}

/// A machine's runtime vault (Q-016, Q-128): what the machine keeps itself --
/// its SSH host keys -- in a file of its own on its first pool, with a master
/// key of its own, wrapped by the [`RuntimeKey`] of the vault it was built
/// with. The same format as the vault's, its first line saying which half it
/// is, and sealed whole the same way.
pub struct Runtime {
    /// The key its master key is wrapped with.
    wrapping: RuntimeKey,
    /// Its entries, and the key they are sealed with.
    keyed: Keyed,
}

impl std::fmt::Debug for Runtime {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Runtime")
            .field("entries", &self.keyed.entries.len())
            .finish_non_exhaustive()
    }
}

impl Runtime {
    /// A new, empty runtime vault, with a master key nobody has seen: a
    /// machine's first boot.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] if the machine cannot produce randomness.
    pub fn create(key: RuntimeKey) -> Result<Self, Error> {
        Ok(Self {
            wrapping: key,
            keyed: Keyed::new()?,
        })
    }

    /// A runtime vault that was written before, opened with `key` -- only if
    /// every line is the one its seal was made over.
    ///
    /// # Errors
    ///
    /// [`Error::Foreign`] where `key` does not open it: another vault built
    /// the image that made it. [`Error::Unsealed`] and [`Error::Damaged`] for
    /// a file that is wrong.
    pub fn open(written: &str, key: RuntimeKey) -> Result<Self, Error> {
        let file = format::read(written, Half::Runtime)?;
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

    /// The runtime vault as it is written down, as [`Vault::written`] is.
    ///
    /// # Errors
    ///
    /// As [`Vault::written`].
    pub fn written(&self) -> Result<String, Error> {
        self.keyed
            .written(Half::Runtime, format::RUNTIME_MAGIC, &self.wrapping.0)
    }
}

/// Both halves' entries and the master key they are sealed with.
struct Keyed {
    /// The key the entries are sealed with.
    master: SecretBox<[u8; seal::KEY]>,
    /// The entries, sealed, by name.
    entries: BTreeMap<String, Vec<u8>>,
}

impl Keyed {
    /// No entries, and a master key nobody has seen.
    fn new() -> Result<Self, Error> {
        // Made in its box, as a derived key is.
        let mut made = Ok(());
        let master = SecretBox::init_with_mut(|key: &mut [u8; seal::KEY]| {
            made = seal::fill(key);
        });
        made?;
        Ok(Self {
            master,
            entries: BTreeMap::new(),
        })
    }

    /// The entries of a file read, its master key unwrapped with `wrapping`
    /// -- `wrong` where that does not -- and only if every line is the one
    /// its seal was made over.
    fn open(
        file: format::File,
        wrapping: &SecretBox<[u8; seal::KEY]>,
        wrong: Error,
    ) -> Result<Self, Error> {
        // A key that opens the master key only as it was sealed before Q-236
        // is the right one, on a vault in the old form: said so, with what
        // converts it, rather than as a wrong passphrase.
        let master =
            seal::unseal(wrapping, &file.wrapped, file.header.as_bytes()).map_err(|()| {
                if seal::unseal_before_q236(wrapping, &file.wrapped, file.header.as_bytes()).is_ok()
                {
                    Error::Before
                } else {
                    wrong
                }
            })?;
        // The same care as in the derivation: copied straight into the box,
        // never through an array on the stack.
        if master.expose_secret().len() != seal::KEY {
            return Err(Error::Damaged {
                what: "the master key is not the size a key is".to_owned(),
            });
        }
        let master = SecretBox::init_with_mut(|key: &mut [u8; seal::KEY]| {
            key.copy_from_slice(master.expose_secret());
        });
        // The whole file, before any of it is trusted: an entry put back from
        // an older version of the vault opens with its name as well as it ever
        // did, and only a seal over every line says it is not this vault's
        // (Q-100).
        seal::unseal(&master, &file.seal.sealed, &file.seal.over).map_err(|()| Error::Unsealed)?;
        Ok(Self {
            master,
            entries: file.entries,
        })
    }

    /// The entries of a file sealed before Q-236, each opened with the cipher
    /// they were sealed with and sealed again with today's -- the seal over
    /// every line checked first, as [`Self::open`] checks it.
    fn converted(
        file: &format::File,
        wrapping: &SecretBox<[u8; seal::KEY]>,
    ) -> Result<Self, Error> {
        let master = seal::unseal_before_q236(wrapping, &file.wrapped, file.header.as_bytes())
            .map_err(|()| Error::Passphrase)?;
        if master.expose_secret().len() != seal::KEY {
            return Err(Error::Damaged {
                what: "the master key is not the size a key is".to_owned(),
            });
        }
        let master = SecretBox::init_with_mut(|key: &mut [u8; seal::KEY]| {
            key.copy_from_slice(master.expose_secret());
        });
        seal::unseal_before_q236(&master, &file.seal.sealed, &file.seal.over)
            .map_err(|()| Error::Unsealed)?;
        let mut keyed = Self {
            master,
            entries: BTreeMap::new(),
        };
        for (name, sealed) in &file.entries {
            let secret =
                seal::unseal_before_q236(&keyed.master, sealed, name.as_bytes()).map_err(|()| {
                    Error::Damaged {
                        what: format!("the entry {name:?} does not open with this vault's key"),
                    }
                })?;
            keyed.put(name, &secret)?;
        }
        Ok(keyed)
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
        seal::unseal(&self.master, sealed, name.as_bytes()).map_err(|()| Error::Damaged {
            what: format!("the entry {name:?} does not open with this vault's key"),
        })
    }

    /// The file of `half`: its master key wrapped with `wrapping`, sealed
    /// against `header`, and every line sealed whole with the master key, so
    /// that nobody without the key can change, add, take away or put back a
    /// line (Q-100).
    fn written(
        &self,
        half: Half,
        header: &str,
        wrapping: &SecretBox<[u8; seal::KEY]>,
    ) -> Result<String, Error> {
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

    use secrecy::{ExposeSecret as _, SecretBox};

    use crate::format::{self, Half};
    use crate::{Cost, Error, Vault, seal};

    fn phrase(text: &str) -> SecretBox<str> {
        SecretBox::new(Box::from(text))
    }

    /// Seal something as a vault was sealed before Q-236, XChaCha20-Poly1305
    /// with its 192-bit nonce in front: what an old vault is made with here,
    /// to show it converted.
    fn seal_before_q236(key: &SecretBox<[u8; seal::KEY]>, plain: &[u8], about: &[u8]) -> Vec<u8> {
        use chacha20poly1305::aead::{Aead, KeyInit, Payload};
        use chacha20poly1305::{XChaCha20Poly1305, XNonce};
        let nonce = seal::random::<{ seal::NONCE_BEFORE }>().expect("randomness");
        let mut sealed = XChaCha20Poly1305::new(key.expose_secret().into())
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plain,
                    aad: about,
                },
            )
            .expect("sealed");
        let mut out = nonce.to_vec();
        out.append(&mut sealed);
        out
    }

    /// A vault written as a vault was before Q-236: every sealing
    /// XChaCha20-Poly1305's, its two entries `isp` and `wifi`.
    fn before_q236(passphrase: &str) -> String {
        let header = format::header(Cost::FLOOR, &seal::random::<16>().expect("a salt"));
        let opener = seal::derive(&phrase(passphrase), &header).expect("a key");
        let master = SecretBox::new(Box::new(seal::random::<{ seal::KEY }>().expect("a key")));
        let wrapped = seal_before_q236(&opener, master.expose_secret(), header.as_bytes());
        let mut entries = BTreeMap::new();
        for (name, secret) in [("isp", "hunter2"), ("wifi", "a long phrase")] {
            entries.insert(
                name.to_owned(),
                seal_before_q236(&master, secret.as_bytes(), name.as_bytes()),
            );
        }
        let lines = format::write(Half::Build, &header, &wrapped, &entries);
        let sealed = seal_before_q236(&master, &[], &format::covered(&lines));
        format::with_seal(lines, &sealed)
    }

    #[test]
    fn a_vault_sealed_before_q236_is_said_to_be_and_converted_whole() {
        let old = before_q236("the passphrase");
        // Said to be in the old form, not that the passphrase is wrong; and
        // a wrong one is still a wrong one.
        assert!(matches!(
            Vault::open(&old, &phrase("the passphrase")),
            Err(Error::Before)
        ));
        assert!(matches!(
            Vault::open(&old, &phrase("another")),
            Err(Error::Passphrase)
        ));
        assert!(matches!(
            Vault::converted(&old, &phrase("another")),
            Err(Error::Passphrase)
        ));
        // Converted: every entry as it was, under the same header, and the
        // file it writes opens as a vault of today's.
        let converted = Vault::converted(&old, &phrase("the passphrase")).expect("converted");
        let written = converted.written().expect("written");
        assert_eq!(
            written.lines().nth(1),
            old.lines().nth(1),
            "the header, so the passphrase and the cost, as they were"
        );
        let opened = Vault::open(&written, &phrase("the passphrase")).expect("it opens");
        for (name, secret) in [("isp", "hunter2"), ("wifi", "a long phrase")] {
            assert_eq!(
                opened
                    .get(name)
                    .expect("the entry")
                    .expose_secret()
                    .as_slice(),
                secret.as_bytes()
            );
        }
    }

    #[test]
    fn a_vault_before_q236_with_a_line_changed_is_not_converted() {
        // The seal over every line is checked as it is on any open: an entry
        // taken out of an old vault is not carried into the new one.
        let old = before_q236("the passphrase");
        let mut changed = String::new();
        for line in old.lines().filter(|line| !line.starts_with("wifi\t")) {
            changed.push_str(line);
            changed.push('\n');
        }
        assert!(matches!(
            Vault::converted(&changed, &phrase("the passphrase")),
            Err(Error::Unsealed)
        ));
    }

    /// A vault file whose passphrase opens a master key of `master`'s
    /// bytes, its one entry `isp` sealed with `entry`'s key and the seal over
    /// every line with the master key: as today's sealing or, with
    /// `old`, as before Q-236.
    fn crafted(master: &[u8], entry: &SecretBox<[u8; seal::KEY]>, old: bool) -> String {
        let sealed = |key: &SecretBox<[u8; seal::KEY]>, plain: &[u8], about: &[u8]| {
            if old {
                seal_before_q236(key, plain, about)
            } else {
                seal::seal(key, plain, about).expect("sealed")
            }
        };
        let header = format::header(Cost::FLOOR, &seal::random::<16>().expect("a salt"));
        let opener = seal::derive(&phrase("the passphrase"), &header).expect("a key");
        let wrapped = sealed(&opener, master, header.as_bytes());
        let mut entries = BTreeMap::new();
        entries.insert("isp".to_owned(), sealed(entry, b"hunter2", b"isp"));
        let lines = format::write(Half::Build, &header, &wrapped, &entries);
        let key = SecretBox::new(Box::new(
            <[u8; seal::KEY]>::try_from(master).unwrap_or([0; seal::KEY]),
        ));
        let over = sealed(&key, &[], &format::covered(&lines));
        format::with_seal(lines, &over)
    }

    #[test]
    fn a_master_key_of_another_size_is_damage_in_either_form() {
        let another = SecretBox::new(Box::new([7; seal::KEY]));
        for old in [false, true] {
            let file = crafted(&[1; 16], &another, old);
            let opened = if old {
                Vault::converted(&file, &phrase("the passphrase"))
            } else {
                Vault::open(&file, &phrase("the passphrase"))
            };
            assert!(
                matches!(&opened, Err(Error::Damaged { what }) if what.contains("size")),
                "{opened:?}"
            );
        }
    }

    #[test]
    fn an_entry_sealed_with_another_key_is_damage_where_it_is_opened() {
        let another = SecretBox::new(Box::new([7; seal::KEY]));
        let master = [3; seal::KEY];
        // Today's: the vault opens, and the entry is said damaged when asked.
        let file = crafted(&master, &another, false);
        let vault = Vault::open(&file, &phrase("the passphrase")).expect("it opens");
        assert!(matches!(vault.get("isp"), Err(Error::Damaged { .. })));
        // Before Q-236: converting opens every entry, so it says so there.
        let file = crafted(&master, &another, true);
        assert!(matches!(
            Vault::converted(&file, &phrase("the passphrase")),
            Err(Error::Damaged { .. })
        ));
    }

    #[test]
    fn bytes_are_written_in_base64_as_base64_reads_them() {
        assert_eq!(crate::base64(b""), "");
        assert_eq!(crate::base64(b"hi"), "aGk=");
        assert_eq!(crate::base64(&[0xff, 0xfe, 0xfd]), "//79");
    }
}
