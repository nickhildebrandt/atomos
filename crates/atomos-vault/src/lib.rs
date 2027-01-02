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
//! The passphrase gives the vault's unlock key ([`UnlockKey`]), and the key
//! its master key is wrapped with is derived from that by HKDF. On an
//! installed device the unlock key is the device's own, made at its
//! installation, the vault's master key wrapped under it ([`MasterWrap`]),
//! and the machine's early key ([`EarlyKey`]), its device vault's key and
//! each of its pools' keys are derived from it: where the TPM opens the
//! vault the key is sealed by the TPM, and a start derives nothing from a
//! passphrase; where a passphrase opens it, the key is wrapped under the
//! image's unlock key the passphrase gives ([`KeyWrap`]) (decision 0258,
//! D-20261224-0120).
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
pub mod compartment;
pub mod deposit;
mod device;
mod early;
mod escrow;
mod format;
pub mod generation;
pub mod project;
mod record;
pub mod ssh;
mod unlock;

use std::collections::BTreeMap;

use atomos_cryptography::password::{Cost, Header, SealedKey};
use atomos_cryptography::policy::keys::KeyKind;
use atomos_cryptography::{derive, random, seal};
use atomos_secret::{Buffer, KEY, Key, SecretBox};

pub use device::{KeyWrap, MasterWrap};
pub use early::{EARLY_KEY, EarlyKey, SEAL_SHUT, WITHOUT_EARLY_KEY};
pub use escrow::Escrow;
pub use format::Error;
pub use record::{RECORD_TAG, RecordKey};
pub use unlock::{SOURCE, UNLOCK_KEY, UnlockKey, passphrase_question};

/// Where an image carries the tables of who is given and who keeps which of
/// the vault's entries, a file for each part of the image that asks
/// (decision 0033): the one name the build writes them under and the
/// keyring reads them from (decision 0367).
pub const CREDENTIAL_TABLES: &str = "/etc/atomos/credentials.d";

/// The entries of a project's vault that never go onto a machine, nor into
/// any image (a class S invariant): the project's backup key pair, whose
/// private half opens every key the machines deposited (Q-397), and the
/// SSH host authority, which certifies a host every machine and
/// administrator takes (decision 0268). A machine's own vault is made of
/// the entries its configuration refers to, and one of these is refused
/// there whatever refers to it.
pub const NEVER_ON_A_MACHINE: [&str; 2] = [deposit::ENTRY, ssh::ENTRY];

/// The longest name a credential is given under: a file's name in the
/// unit's credentials directory (`NAME_MAX`).
pub const LONGEST_CREDENTIAL_NAME: usize = 255;

/// Whether `name` is a credential's name, the one grammar of it: what the
/// build writes into a unit's `LoadCredential=` and the keyring's table
/// ([`CREDENTIAL_TABLES`]), and what the keyring reads back -- letters,
/// digits, `.`, `_` and `-`, not beginning with `.`, at most
/// [`LONGEST_CREDENTIAL_NAME`] bytes. Narrower than systemd's (any file
/// name), as each place it is said in reads more: a `/` is no file's name,
/// a `:` ends it in `LoadCredential=`, a `%` is a unit's specifier, and a
/// space or a tab ends a field of the table.
#[must_use]
pub fn usable_credential_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= LONGEST_CREDENTIAL_NAME
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
}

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
    let bytes = random::key(KeyKind::MachinePassphrase)?;
    Ok(SecretBox::new(
        atomos_hexadecimal::encode(bytes.expose_secret()).into_boxed_str(),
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
    /// The header as it will be written: what its passphrase is derived
    /// under, and what the master key is sealed after.
    header: Header,
    /// The unlock key it was opened or made with, which the key its master
    /// key is wrapped with is derived from. Kept from opening to writing:
    /// deriving it from a passphrase is the one expensive thing a vault
    /// does, on purpose, and once a command is enough.
    unlock: UnlockKey,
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
        let header = Header::fresh(cost)?;
        // Derived here although nothing is written yet: a passphrase that
        // cannot derive a key is a vault that cannot be saved, and finding
        // that out after somebody has typed their secrets in would be finding
        // it out too late.
        let unlock = UnlockKey::from_passphrase(passphrase, &header)?;
        Ok(Self {
            header,
            unlock,
            keyed: Keyed::new(KeyKind::MachineVault)?,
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
        let file = format::read(written)?;
        let unlock = UnlockKey::from_passphrase(passphrase, file.key.header())?;
        Self::opened(file, unlock, Error::Passphrase)
    }

    /// Open a vault that was written before with its unlock key -- the one
    /// the TPM unsealed, or the one a passphrase gave at this start already
    /// -- only if every line is the one its seal was made over. Nothing is
    /// derived from a passphrase and no cost its header asks for is read:
    /// opening costs the same, whatever the header says.
    ///
    /// # Errors
    ///
    /// [`Error::Unlock`] where `unlock` does not open it; everything else is
    /// a file that is wrong.
    pub fn open_with(written: &str, unlock: UnlockKey) -> Result<Self, Error> {
        Self::opened(format::read(written)?, unlock, Error::Unlock)
    }

    /// The vault `file` holds, opened with `unlock`, `wrong` where that does
    /// not open it.
    fn opened(
        file: format::File<SealedKey>,
        unlock: UnlockKey,
        wrong: Error,
    ) -> Result<Self, Error> {
        let header = file.key.header().clone();
        let keyed = Keyed::open(file, &unlock.wrapping()?, wrong)?;
        Ok(Self {
            header,
            unlock,
            keyed,
        })
    }

    /// Open the vault `written`, as an image carries it, on the device that
    /// keeps its master key wrapped under its own unlock key `device`
    /// (D-20261224-0120): the master key out of `master`, and the vault
    /// only if every line is the one its seal was made over with that
    /// master key. Nothing of the image's own wrapping is read: the vault
    /// opens with the device's key alone.
    ///
    /// # Errors
    ///
    /// [`Error::DeviceMaster`] where `device` does not open `master`;
    /// [`Error::AnotherMaster`] where the vault is not sealed under the
    /// master key it holds -- a vault made anew since the device was
    /// installed; everything else is a file that is wrong.
    pub fn open_on_device(
        written: &str,
        master: &MasterWrap,
        device: UnlockKey,
    ) -> Result<Self, Error> {
        let file = format::read(written)?;
        let key = master.opened(&device)?;
        Ok(Self {
            header: file.key.header().clone(),
            unlock: device,
            keyed: Keyed::sealed_whole(key, file, Error::AnotherMaster)?,
        })
    }

    /// Open the vault `written`, as an image carries it, on the device
    /// whose vault a passphrase opens (D-20261224-0120): the image's unlock
    /// key derived from `passphrase` -- the start's one derivation, at the
    /// cost and under the salt the vault's header carries -- opens the
    /// device's own key from the first of `kept`, each a key wrap and the
    /// master wrap beside it on one ESP of the boot set, whose key wrap
    /// opens to a key its master wrap opens with; the vault is opened on the
    /// device with that key ([`Vault::open_on_device`]). The image's key
    /// opens nothing else the start uses: the early key, the device vault's
    /// and each pool's are the device's key's. The vault, and which of
    /// `kept` opened it.
    ///
    /// # Errors
    ///
    /// [`Error::Passphrase`] where the passphrase is not the image's -- it
    /// opens neither a key wrap nor the vault the image carries;
    /// [`Error::KeyWrapsUnopened`] where it is, and none of the key wraps
    /// `kept` opens with the image's key -- a vault made anew since the
    /// device was installed, under another salt and so another image's key,
    /// which the version before opens, or key wraps that were changed, which
    /// look alike; [`Error::AnotherMaster`] where a key wrap and its master
    /// wrap open and the vault is not sealed under the master key the
    /// device keeps; [`Error::DeviceKey`] where `kept` is
    /// empty, or a key wrap opens and no master wrap beside it opens with
    /// the key -- an installation cut short, or files of another
    /// installation's; everything else is a file that is wrong, or a cost
    /// nobody should accept.
    pub fn open_on_device_by_passphrase(
        written: &str,
        passphrase: &SecretBox<str>,
        kept: &[(KeyWrap, MasterWrap)],
    ) -> Result<(Self, usize), Error> {
        let file = format::read(written)?;
        let image = UnlockKey::from_passphrase(passphrase, file.key.header())?;
        let mut unwrapped = false;
        for (index, (key, master)) in kept.iter().enumerate() {
            let Ok(device) = key.opened(&image) else {
                continue;
            };
            unwrapped = true;
            let Ok(opened) = master.opened(&device) else {
                continue;
            };
            let header = file.key.header().clone();
            return Ok((
                Self {
                    header,
                    unlock: device,
                    keyed: Keyed::sealed_whole(opened, file, Error::AnotherMaster)?,
                },
                index,
            ));
        }
        // No wrap opens: the passphrase is the image's where it opens the
        // vault the image carries -- what tells a person who typed another
        // from a device whose files are not whole, or whose key wraps open
        // with the image's key no more. Its master key is wiped at once;
        // nothing of it is used.
        Keyed::open(file, &image.wrapping()?, Error::Passphrase)?;
        Err(if kept.is_empty() || unwrapped {
            Error::DeviceKey
        } else {
            Error::KeyWrapsUnopened
        })
    }

    /// Its master key wrapped under `device`, a device's own unlock key
    /// (D-20261224-0120): what the device's installation writes beside the
    /// seal of that key, so that the device opens this vault -- and every
    /// version's vault sealed under the same master key -- with its own key
    /// alone.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] if the machine cannot produce a nonce or derive
    /// the wrapping key.
    pub fn wrapped_for(&self, device: &UnlockKey) -> Result<MasterWrap, Error> {
        MasterWrap::sealed(&self.keyed.master, device)
    }

    /// `device`, a device's own unlock key, wrapped under the unlock key
    /// this vault was opened with -- the image's, which a passphrase gives
    /// (D-20261224-0120): what the installation of a device whose vault a
    /// passphrase opens writes last, beside its master wrap and its escrow,
    /// so that the passphrase reaches the device's key at every start.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] if the machine cannot produce a nonce or derive
    /// the wrapping key.
    pub fn key_wrapped_for(&self, device: &UnlockKey) -> Result<KeyWrap, Error> {
        KeyWrap::sealed(device, &self.unlock)
    }

    /// The unlock key it was opened or made with: on a device, the device's
    /// own -- what the TPM seals, or a passphrase reaches in its key wrap
    /// (decision 0258 as amended).
    #[must_use]
    pub fn unlock_key(&self) -> &UnlockKey {
        &self.unlock
    }

    /// The unlock key it was opened or made with, the vault closed: the
    /// device's own key the early unit hands the keyring where a passphrase
    /// reached it, so that a start derives once.
    #[must_use]
    pub fn into_unlock_key(self) -> UnlockKey {
        self.unlock
    }

    /// The machine's early key (Q-399): derived from the unlock key that
    /// opened this vault, so that an early key is derived from no key the
    /// vault the image carries does not open.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] if the derivation refuses, which it does for no
    /// key of this length.
    pub fn early_key(&self) -> Result<EarlyKey, Error> {
        EarlyKey::of(&self.unlock)
    }

    /// The key the machine record's copies are tagged under (decision 0304
    /// §3, roadmap M7.33): derived from the unlock key that opened this
    /// vault by HKDF-SHA256 under the label `atomos machine record`, stored
    /// nowhere, so that only a start whose vault opened tags or verifies a
    /// copy, and two devices never share it (D-20261224-0120).
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] if the derivation refuses, which it does for no
    /// key of this length.
    pub fn machine_record_key(&self) -> Result<RecordKey, Error> {
        RecordKey::of(&self.unlock)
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
        Ok(format::read(written)?.entries.into_keys().collect())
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
    pub fn put(&mut self, name: &str, secret: &Buffer) -> Result<(), Error> {
        self.keyed.put(name, secret)
    }

    /// One secret, by name.
    ///
    /// # Errors
    ///
    /// [`Error::Missing`] when there is no such entry, [`Error::Damaged`] when
    /// there is one and it does not open — which means the file was edited,
    /// since the name it was sealed against is part of the seal.
    pub fn get(&self, name: &str) -> Result<Buffer, Error> {
        self.keyed.get(name)
    }

    /// Take an entry out. Answers whether there was one.
    pub fn remove(&mut self, name: &str) -> bool {
        self.keyed.entries.remove(name).is_some()
    }

    /// The same vault under another passphrase: its master key, and so its
    /// entries, as they are -- wrapped by a key derived from `passphrase`
    /// under a salt of its own, at the cost this one was written with. Its
    /// unlock key is another, and so are the keys derived from it -- the
    /// device vault's, each pool's and the early key (D-20261224-0120). What a test opens in
    /// place of the operator's vault (Q-170), whose passphrase never leaves
    /// the operator's machine.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] if the machine cannot produce randomness or derive
    /// a key.
    pub fn under(&self, passphrase: &SecretBox<str>) -> Result<Self, Error> {
        let header = Header::fresh(self.header.cost())?;
        let unlock = UnlockKey::from_passphrase(passphrase, &header)?;
        Ok(Self {
            header,
            unlock,
            keyed: self.keyed.copied(),
        })
    }

    /// The vault as it is written down.
    ///
    /// The entries in name order, whatever order they were put in, each as it
    /// was sealed. The master key's wrapping is sealed afresh on every write,
    /// with a nonce of its own, and so is the seal over the whole file, so two
    /// writes of the same content differ in those two lines and in no other.
    ///
    /// Sealed with the unlock key it was opened or made with.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] if the machine cannot produce a nonce for the master
    /// key's wrapping, which is rewritten on every write so that two files with
    /// the same content are not two files with the same wrapping.
    pub fn written(&self) -> Result<String, Error> {
        self.keyed.written(&self.header, &self.unlock.wrapping()?)
    }

    /// The key the machine that opened this vault wraps its device vault's
    /// master key with (Q-128): derived from the unlock key it was opened
    /// with by HKDF-SHA256, under a label of its own -- on a device the TPM
    /// opens, the device's own key, so that two devices of one image keep
    /// their device vaults under two keys (D-20261224-0120). A version that
    /// brings a vault changed under the same unlock key gives the same key.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] if the derivation refuses, which it does for no
    /// key of this length.
    pub fn device_vault_key(&self) -> Result<DeviceVaultKey, Error> {
        self.unlock
            .derived_under(DEVICE_LABEL, "the device vault's key")
            .map(DeviceVaultKey)
    }

    /// The persons' records' key of the machine that opened this vault
    /// (decision 0316 as amended 2026-12-31): derived from the unlock key it
    /// was opened with by HKDF-SHA256, under a label of its own, by the
    /// keyring, which opens the unlock key, and handed to the login daemon
    /// alone as a credential -- never the unlock key (the coordinator's
    /// answer to 03-ledgergeneration's question (b), 2026-12-30). It
    /// authenticates the manifest of every person's record on the machine
    /// (`atomos_tpm::person::Manifest`), and is the one key a record's own
    /// authentication takes later (39-personwraps). Stored nowhere.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] if the derivation refuses, which it does for no
    /// key of this length.
    pub fn persons_key(&self) -> Result<SecretBox<[u8; KEY]>, Error> {
        self.unlock
            .derived_under(PERSONS_LABEL, "the persons' records' key")
    }

    /// The key the pool `pool` of the machine that opened this vault is
    /// encrypted with (Q-131, Q-369): derived from the unlock key it was
    /// opened with by HKDF-SHA256, under the label `atomos pool <pool>`, and
    /// stored nowhere -- the keyring derives it again at every boot and
    /// gives it to the unit that loads it, as a credential, in memory. On a
    /// device the TPM opens, the unlock key is the device's own, so that two
    /// devices of one image never share a pool's key (D-20261224-0120).
    /// Thirty-two bytes, the raw key `aes-256-gcm` takes (`keyformat=raw`);
    /// another pool, the device vault, the early key or another unlock key,
    /// another.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] if the derivation refuses, which it does for no
    /// key of this length.
    pub fn pool_key(&self, pool: &str) -> Result<SecretBox<[u8; POOL_KEY]>, Error> {
        const _: () = assert!(KEY == POOL_KEY, "one derivation for every key");
        let mut label = POOL_LABEL.to_vec();
        label.extend_from_slice(pool.as_bytes());
        self.unlock
            .derived_under(&label, &format!("the key of the pool {pool}"))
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
        let derived = derived_under(
            self.keyed.master.expose_secret().as_slice(),
            IDENTITY_LABEL,
            "the vault's identity",
        )?;
        Ok(Identity(atomos_cryptography::digest::framed(
            IDENTITY_DOMAIN,
            &[derived.expose_secret()],
        )))
    }
}

/// The key of 32 bytes `from` gives under `label` by HKDF-SHA256 (RFC 5869,
/// [`derive::subkey`]) -- the one derivation of every key a vault derives
/// from an unlock key, and of its identity from its master key -- `what` it
/// is for said where the derivation refuses, which it does for no key of
/// this length.
pub(crate) fn derived_under(
    from: &[u8],
    label: &[u8],
    what: &str,
) -> Result<SecretBox<[u8; KEY]>, Error> {
    let mut derived = Ok(());
    let key = SecretBox::init_with_mut(|key: &mut [u8; KEY]| {
        derived = derive::subkey(from, label, key);
    });
    derived.map_err(|_| Error::Unusable {
        what: format!("{what} could not be derived"),
    })?;
    Ok(key)
}

/// How long a pool's key is: what `aes-256-gcm` takes, as ZFS reads a raw
/// key.
pub const POOL_KEY: usize = 32;

/// What a pool's key is derived under, its name after it (Q-131), so that it
/// is no other key the unlock key could give.
const POOL_LABEL: &[u8] = b"atomos pool ";

/// What the device vault's key is derived under, so that it is no other key
/// the unlock key could give.
const DEVICE_LABEL: &[u8] = b"atomos device vault";

/// What the persons' records' key is derived under, so that it is no other
/// key the unlock key could give.
const PERSONS_LABEL: &[u8] = b"atomos persons' records";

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
        formatter.write_str(&atomos_hexadecimal::encode(self.0))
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
/// key of its own, wrapped by the [`DeviceVaultKey`] its unlock key gives. The
/// same format as the vault's, its first line saying which half it
/// is, and sealed whole the same way -- the count its anchor in the TPM
/// is asked to reach under the seal with every other line, so that a whole
/// file put back is behind its anchor (decision 0019, amended 2026-12-31).
pub struct DeviceVault {
    /// The key its master key is wrapped with.
    wrapping: DeviceVaultKey,
    /// Its entries, and the key they are sealed with.
    keyed: Keyed,
    /// The count its anchor in the TPM is asked to reach as it is written
    /// (`atomos_tpm::anchor`): its writer's to choose ([`Self::anchored_at`]).
    anchored: u64,
}

impl std::fmt::Debug for DeviceVault {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("DeviceVault")
            .field("entries", &self.keyed.entries.len())
            .field("anchored", &self.anchored)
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
            keyed: Keyed::new(KeyKind::RuntimeVault)?,
            anchored: 0,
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
        let file = format::read_device(written)?;
        let anchored = file.key.anchored;
        let keyed = Keyed::open_device(file, &key.0, Error::Foreign)?;
        Ok(Self {
            wrapping: key,
            keyed,
            anchored,
        })
    }

    /// The count its anchor in the TPM was asked to reach as it was
    /// written -- nought where it was made and never written.
    #[must_use]
    pub fn anchored(&self) -> u64 {
        self.anchored
    }

    /// It, to be written with `count` as the count its anchor is asked to
    /// reach: what its writer records before the write
    /// (`atomos_tpm::anchor::next`).
    #[must_use]
    pub fn anchored_at(self, count: u64) -> Self {
        Self {
            anchored: count,
            ..self
        }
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

    /// Its next state: a copy of it with each of `entries`, a secret by its
    /// name, in place of the entry by that name where it holds one. It is a
    /// value, never changed in place, so that whoever holds it makes the
    /// next state theirs only once that is written down, and a write that
    /// fails leaves what they hold as it was. The copy's keys are in boxes
    /// of their own, wiped when it goes; its entries are sealed, as this
    /// one's are.
    ///
    /// # Errors
    ///
    /// As [`Vault::put`], for the first entry it refuses; this one is
    /// unchanged then, as always.
    pub fn with_entries<'a, N: AsRef<str>>(
        &self,
        entries: impl IntoIterator<Item = (N, &'a Buffer)>,
    ) -> Result<Self, Error> {
        let mut next = Self {
            wrapping: DeviceVaultKey(copied(&self.wrapping.0)),
            keyed: self.keyed.copied(),
            anchored: self.anchored,
        };
        for (name, secret) in entries {
            next.keyed.put(name.as_ref(), secret)?;
        }
        Ok(next)
    }

    /// One secret, by name.
    ///
    /// # Errors
    ///
    /// As [`Vault::get`].
    pub fn get(&self, name: &str) -> Result<Buffer, Error> {
        self.keyed.get(name)
    }

    /// The device vault as it is written down, as [`Vault::written`] is.
    ///
    /// # Errors
    ///
    /// As [`Vault::written`].
    pub fn written(&self) -> Result<String, Error> {
        self.keyed.written_device(&self.wrapping.0, self.anchored)
    }
}

/// `key`, copied straight into a box of its own -- never through an array on
/// the stack -- as a key unwrapped is.
fn copied(key: &Key) -> Key {
    SecretBox::init_with_mut(|copy: &mut [u8; KEY]| copy.copy_from_slice(key.expose_secret()))
}

/// Both halves' entries and the master key they are sealed with.
struct Keyed {
    /// The key the entries are sealed with.
    master: Key,
    /// The entries, sealed, by name.
    entries: BTreeMap<String, Vec<u8>>,
}

impl Keyed {
    /// No entries, and a master key nobody has seen, of `kind`: a machine
    /// vault's or a runtime vault's.
    fn new(kind: KeyKind) -> Result<Self, Error> {
        let master = random::key(kind)?;
        Ok(Self {
            master,
            entries: BTreeMap::new(),
        })
    }

    /// The entries of a build-time vault's file read -- its master key
    /// sealed after its header, the one passphrase-sealed key record --
    /// its master key opened with `wrapping`, `wrong` where that does not,
    /// and only if every line is the one its seal was made over.
    fn open(file: format::File<SealedKey>, wrapping: &Key, wrong: Error) -> Result<Self, Error> {
        let master = file.key.open(wrapping).map_err(|seal::Shut| wrong)?;
        Self::sealed_whole(master, file, Error::Unsealed)
    }

    /// The entries of a device vault's file read -- its master key sealed
    /// against its first line, in the size [`format::read_device`] holds it
    /// to -- unwrapped with `wrapping`, `wrong` where that does not, and
    /// only if every line is the one its seal was made over.
    fn open_device(
        file: format::File<format::DeviceKey>,
        wrapping: &Key,
        wrong: Error,
    ) -> Result<Self, Error> {
        let master = seal::unseal(wrapping, &file.key.wrapped, format::DEVICE_MAGIC.as_bytes())
            .map_err(|seal::Shut| wrong)?;
        // The same care as in the derivation: copied straight into the box,
        // never through an array on the stack.
        let master = SecretBox::init_with_mut(|key: &mut [u8; KEY]| {
            key.copy_from_slice(master.expose_secret());
        });
        Self::sealed_whole(master, file, Error::Unsealed)
    }

    /// The entries of `file` under `master`, only if every line is the one
    /// its seal was made over with it: `unsealed` where not.
    fn sealed_whole<K>(master: Key, file: format::File<K>, unsealed: Error) -> Result<Self, Error> {
        // The whole file, before any of it is trusted: an entry put back from
        // an older version of the vault opens with its name as well as it ever
        // did, and only a seal over every line says it is not this vault's
        // (Q-100).
        seal::unseal(&master, &file.seal.sealed, &file.seal.over).map_err(|seal::Shut| unsealed)?;
        Ok(Self {
            master,
            entries: file.entries,
        })
    }

    /// The same entries under the same master key, the key copied into a
    /// box of its own.
    fn copied(&self) -> Self {
        Self {
            master: copied(&self.master),
            entries: self.entries.clone(),
        }
    }

    fn put(&mut self, name: &str, secret: &Buffer) -> Result<(), Error> {
        format::usable_name(name)?;
        let sealed = seal::seal(&self.master, secret.expose_secret(), name.as_bytes())?;
        self.entries.insert(name.to_owned(), sealed);
        Ok(())
    }

    fn get(&self, name: &str) -> Result<Buffer, Error> {
        let sealed = self.entries.get(name).ok_or_else(|| Error::Missing {
            name: name.to_owned(),
        })?;
        seal::unseal(&self.master, sealed, name.as_bytes()).map_err(|seal::Shut| Error::Damaged {
            what: format!("the entry {name:?} does not open with this vault's key"),
        })
    }

    /// The build-time vault's file: its master key sealed under `wrapping`
    /// after `header`, and every line sealed whole ([`Keyed::sealed`]).
    fn written(&self, header: &Header, wrapping: &Key) -> Result<String, Error> {
        let key = SealedKey::seal(header.clone(), wrapping, &self.master)?;
        self.sealed(format::write(format::head(&key), &self.entries))
    }

    /// A device vault's file: its master key sealed under `wrapping`
    /// against its first line, the count its anchor is asked to reach,
    /// `anchored`, and every line sealed whole ([`Keyed::sealed`]).
    fn written_device(&self, wrapping: &Key, anchored: u64) -> Result<String, Error> {
        let wrapped = seal::seal(
            wrapping,
            self.master.expose_secret().as_slice(),
            format::DEVICE_MAGIC.as_bytes(),
        )?;
        self.sealed(format::write(
            format::device_head(&wrapped, anchored),
            &self.entries,
        ))
    }

    /// `lines` ended with a seal made over every one of them with the
    /// master key, so that nobody without the key can change, add, take
    /// away or put back a line (Q-100).
    fn sealed(&self, lines: String) -> Result<String, Error> {
        let sealed = seal::seal(&self.master, &[], &format::covered(&lines))?;
        Ok(format::with_seal(lines, &sealed))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_cryptography::base64::encode_unpadded;
    use atomos_cryptography::password::{Cost, Header};
    use atomos_cryptography::{derive, random, seal};
    use atomos_secret::{Buffer, KEY, Key, SecretBox};

    use crate::format;
    use crate::{Error, Vault};

    /// A build-time vault's lines above its entries, its master key sealed
    /// in `wrapped` after `header` -- written by hand, as no record holds a
    /// key sealed in another size.
    fn head(header: &Header, wrapped: &[u8]) -> String {
        format!(
            "{}\n{header}\n{}\n",
            format::MAGIC,
            encode_unpadded(wrapped)
        )
    }

    fn phrase(text: &str) -> SecretBox<str> {
        SecretBox::new(Box::from(text))
    }

    /// Requirement Q-128 (credentials given by name): one grammar of a
    /// credential's name, what each place it is said in reads. Technique:
    /// partition over the characters (letters, digits, `.`, `_`, `-`; a
    /// slash, a colon, a specifier, a space, a tab, a leading dot, nothing)
    /// and boundary on the length (255, 256); oracle: systemd.exec(5)
    /// (`LoadCredential=ID:PATH`, a file's name), systemd.unit(5)
    /// specifiers and the keyring's table's fields.
    #[test]
    fn a_credential_s_name_is_one_every_place_it_is_said_in_can_say() {
        use crate::{LONGEST_CREDENTIAL_NAME, usable_credential_name};
        for name in ["auth-key", "nts.pem", "receiver.key", "a_b", "K9"] {
            assert!(usable_credential_name(name), "{name}");
        }
        assert!(usable_credential_name(&"a".repeat(LONGEST_CREDENTIAL_NAME)));
        for name in [
            "",
            "a/b",
            "a:b",
            "%n",
            "a b",
            "a\tb",
            ".hidden",
            "..",
            "caf\u{e9}",
        ] {
            assert!(!usable_credential_name(name), "{name:?}");
        }
        assert!(!usable_credential_name(
            &"a".repeat(LONGEST_CREDENTIAL_NAME + 1)
        ));
    }

    /// A vault file whose passphrase opens a master key of `master`'s
    /// bytes, its one entry `isp` sealed with `entry`'s key and the seal over
    /// every line with the master key.
    fn crafted(master: &[u8], entry: &Key) -> String {
        let sealed =
            |key: &Key, plain: &[u8], about: &[u8]| seal::seal(key, plain, about).expect("sealed");
        let header = Header::fresh(Cost::FLOOR).expect("a salt");
        let unlock =
            crate::UnlockKey::from_passphrase(&phrase("the passphrase"), &header).expect("a key");
        let wrapped = sealed(
            &unlock.wrapping().expect("a key"),
            master,
            header.to_string().as_bytes(),
        );
        let mut entries = BTreeMap::new();
        entries.insert("isp".to_owned(), sealed(entry, b"hunter2", b"isp"));
        let lines = format::write(head(&header, &wrapped), &entries);
        let key = SecretBox::new(Box::new(<[u8; KEY]>::try_from(master).unwrap_or([0; KEY])));
        let over = sealed(&key, &[], &format::covered(&lines));
        format::with_seal(lines, &over)
    }

    #[test]
    fn a_master_key_of_another_size_is_damage() {
        let another = SecretBox::new(Box::new([7; KEY]));
        let file = crafted(&[1; 16], &another);
        let opened = Vault::open(&file, &phrase("the passphrase"));
        assert!(
            matches!(&opened, Err(Error::Damaged { what })
                if what.contains("sealed in 44 bytes, where one is sealed in 60")),
            "{opened:?}"
        );
    }

    #[test]
    fn a_key_wrapped_as_an_atomos_before_wrapped_one_is_refused_before_the_passphrase() {
        // XChaCha20-Poly1305's 24-byte nonce, the key and the tag: 72 bytes,
        // as every vault was sealed before Q-236. Said for what it is, under
        // any passphrase, never as a wrong one.
        let header = Header::fresh(Cost::FLOOR).expect("a salt");
        let wrapped = random::public_array::<72>().expect("bytes");
        let lines = format::write(head(&header, &wrapped), &BTreeMap::new());
        let file = format::with_seal(lines, &[0; 28]);
        for passphrase in ["the passphrase", "another"] {
            let opened = Vault::open(&file, &phrase(passphrase));
            assert!(
                matches!(&opened, Err(Error::Damaged { what })
                    if what.contains("sealed in 72 bytes, where one is sealed in 60")
                        && what.contains("decision 0082")),
                "{opened:?}"
            );
        }
        // Told as the file is read, before any key is derived: its names,
        // which derive none, are refused alike.
        let named = Vault::names(&file);
        assert!(
            matches!(&named, Err(Error::Damaged { what })
                if what.contains("sealed in 72 bytes")),
            "{named:?}"
        );
    }

    /// A vault whose header asks `cost`, its master key wrapped with the
    /// key the unlock key `unlock` gives: what no `Vault::create` writes
    /// past the ceiling, made by hand. The wrapping key is derived here,
    /// apart from the code under test -- HKDF-SHA256 of `unlock` under the
    /// label decision 0258 names, through `derive::subkey` alone -- so that
    /// a stretch put into the vault's own derivation opens none of these.
    fn wrapped_for(unlock: &[u8; KEY], cost: Cost) -> String {
        let header = Header::salted(cost, &[9; 16]).expect("a salt");
        let master = SecretBox::new(Box::new([5; KEY]));
        let keyed = super::Keyed {
            master,
            entries: BTreeMap::new(),
        };
        let wrapping: Key = SecretBox::init_with_mut(|key: &mut [u8; KEY]| {
            derive::subkey(unlock, b"atomos vault wrapping", key).expect("derived");
        });
        keyed.written(&header, &wrapping).expect("written")
    }

    /// The sealed path is HKDF alone (keys review 5.11, roadmap M8.39):
    /// boundary values of the header's cost -- the floor, the ceiling, and
    /// one pass past it, which Argon2id refuses -- each open with the unlock
    /// key the TPM unsealed, and give the same early key: nothing on that
    /// path derives from a passphrase or reads the cost, so a header cannot
    /// change a start's work. By construction first: the sealed path's
    /// functions take the written vault and the unlock key, or the bytes
    /// the TPM kept, and nothing a passphrase or a cost could come in by, so
    /// a build that gave them one does not compile here. And a build that
    /// stretched the unlock key inside them opens nothing, at the floor
    /// already: these vaults are wrapped under HKDF of the key alone, by a
    /// writer apart from the vault's own derivation ([`wrapped_for`]).
    #[test]
    fn a_vault_opened_with_its_unlock_key_reads_no_cost_from_its_header() {
        let _: fn(&str, crate::UnlockKey) -> Result<Vault, Error> = Vault::open_with;
        let _: fn(&[u8]) -> Result<crate::UnlockKey, Error> = crate::UnlockKey::unsealed;
        let unlock = || crate::UnlockKey::unsealed(&[3; KEY]).expect("32 bytes");
        let past = Cost::new(
            Cost::CEILING.memory(),
            Cost::CEILING.passes() + 1,
            Cost::CEILING.lanes(),
        );
        let mut early = Vec::new();
        for cost in [Cost::FLOOR, Cost::CEILING, past] {
            let written = wrapped_for(&[3; KEY], cost);
            let vault = Vault::open_with(&written, unlock()).expect("it opens");
            early.push(*vault.early_key().expect("derived").expose_secret());
            assert_eq!(vault.unlock_key().expose_secret(), &[3; KEY]);
            // Written again, it opens again with the same key.
            let again = vault.written().expect("written");
            assert!(Vault::open_with(&again, unlock()).is_ok());
        }
        assert!(early.windows(2).all(|pair| pair[0] == pair[1]));
        // The passphrase's way reads the same header, and refuses the cost
        // past the ceiling before it derives anything (decision 0001).
        assert!(matches!(
            Vault::open(&wrapped_for(&[3; KEY], past), &phrase("any")),
            Err(Error::Excessive { asked }) if asked == past
        ));
    }

    #[test]
    fn another_unlock_key_opens_nothing_and_is_said_as_no_passphrase() {
        let written = wrapped_for(&[3; KEY], Cost::FLOOR);
        let other = crate::UnlockKey::unsealed(&[4; KEY]).expect("32 bytes");
        let refused = Vault::open_with(&written, other).expect_err("another key");
        assert!(matches!(refused, Error::Unlock), "{refused:?}");
        assert!(
            refused
                .to_string()
                .contains("the unlock key does not open the vault")
        );
        // A file that is no vault is said as one, before any key is tried.
        assert!(matches!(
            Vault::open_with(
                "atomos vault\n",
                crate::UnlockKey::unsealed(&[3; KEY]).expect("32 bytes")
            ),
            Err(Error::Damaged { .. })
        ));
    }

    /// Verifies: REQ-BOOT-250. Technique: partition. Oracle: specification
    /// (the record's key is the one the opened vault's unlock key gives).
    #[test]
    fn an_opened_vault_gives_the_record_key_of_its_unlock_key() {
        let unlock = || crate::UnlockKey::unsealed(&[3; KEY]).expect("32 bytes");
        let vault =
            Vault::open_with(&wrapped_for(&[3; KEY], Cost::FLOOR), unlock()).expect("it opens");
        let of_the_key = crate::RecordKey::of(&unlock()).expect("derived");
        assert_eq!(
            vault
                .machine_record_key()
                .expect("derived")
                .tag(b"a copy")
                .expect("tagged"),
            of_the_key.tag(b"a copy").expect("tagged")
        );
    }

    /// Verifies: REQ-VAULT-15. Technique: equivalence partitioning over
    /// names, one put and one never put. Oracle: the requirement's entry
    /// names, readable without the passphrase -- each entry held under its
    /// name and none under another.
    #[test]
    fn a_vault_holds_the_entries_put_in_it_and_no_other() {
        let mut made = Vault::create(&phrase("the passphrase"), Cost::FLOOR).expect("made");
        assert!(!made.holds("isp"));
        made.put("isp", &Buffer::from(&b"hunter2"[..]))
            .expect("put");
        assert!(made.holds("isp"));
        assert!(!made.holds("tsig"));
    }

    #[test]
    fn a_passphrase_and_the_unlock_key_it_gives_open_one_vault_alike() {
        // Metamorphic: opening with the passphrase and opening with the
        // unlock key it derives give one vault -- its entries, its early key.
        let mut made = Vault::create(&phrase("the passphrase"), Cost::FLOOR).expect("made");
        made.put("isp", &Buffer::from(&b"hunter2"[..]))
            .expect("put");
        let written = made.written().expect("written");
        let derived =
            crate::UnlockKey::derived(&written, &phrase("the passphrase")).expect("derived");
        assert_eq!(derived.expose_secret(), made.unlock_key().expose_secret());
        let by_passphrase = Vault::open(&written, &phrase("the passphrase")).expect("opens");
        let by_key = Vault::open_with(&written, derived).expect("opens");
        assert_eq!(
            by_passphrase.get("isp").expect("held").expose_secret(),
            by_key.get("isp").expect("held").expose_secret()
        );
        assert_eq!(
            by_passphrase.early_key().expect("derived").expose_secret(),
            by_key.early_key().expect("derived").expose_secret()
        );
        // Another passphrase is the passphrase's refusal, as ever.
        assert!(matches!(
            Vault::open(&written, &phrase("another")),
            Err(Error::Passphrase)
        ));
        assert!(matches!(
            crate::UnlockKey::derived("not a vault", &phrase("the passphrase")),
            Err(Error::Damaged { .. })
        ));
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

    #[test]
    fn an_entry_sealed_with_another_key_is_damage_where_it_is_opened() {
        // The vault opens, and the entry is said damaged when asked.
        let another = SecretBox::new(Box::new([7; KEY]));
        let file = crafted(&[3; KEY], &another);
        let vault = Vault::open(&file, &phrase("the passphrase")).expect("it opens");
        assert!(matches!(vault.get("isp"), Err(Error::Damaged { .. })));
    }
}
