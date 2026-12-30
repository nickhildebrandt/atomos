// SPDX-License-Identifier: Apache-2.0

//! A person's store key S (decision 0316 point 4; roadmap M6.36): 32
//! random bytes per person and machine, the key of the person's store
//! (`atomos-credentials-store@<uid>`), kept by the login daemon in a file
//! of its own and opened at the person's login with their password and
//! this machine's TPM together -- never escrowed, never derived from the
//! person's key K, and so read by nobody without the password, an
//! administrator neither (C1, D-20261224-0120-4).
//!
//! ```text
//! password --Argon2id, the record's header---------------> P
//! P --HKDF "atomos store key authorisation"--------------> A, the TPM object's authorization value
//! TPM --TPM2_Unseal under PolicyAuthValue, proved with A--> T, 32 random bytes the TPM keeps
//! P || T --HKDF "atomos store key wrapping"--------------> W
//! W --opens the record after its header------------------> S
//! ```
//!
//! **Two halves, each needed.** The password's half is Argon2id at the
//! policy's cost, the one password derivation (decision 0001); the TPM's is
//! a sealed data object made through the one sealing function
//! (`atomos_cryptography::tpm::Tpm::seal`, sealonce) to a [`Sealing`] of its
//! own beside the vault's -- the same kind of object, differing by
//! substance alone (the coordinator, 2026-12-27): it is **not** `noDA`, and
//! its policy is `TPM2_PolicyAuthValue`, so that the TPM opens it only to a
//! session that proves the authorization value A, and counts every wrong
//! one against its dictionary-attack protection (M6.27: "TPM-bound under
//! dictionary-attack protection"). A disk taken away holds the record and
//! the TPM's object, and opens neither without this TPM; a guess at the
//! password on this machine costs a failure the TPM counts, and the TPM
//! locks out after its own number of them. The vault's object is `noDA`
//! (a power loss must never shut the vault, [`crate::vault`]); a person's
//! is the opposite on purpose.
//!
//! **Each for its purpose** ([`Purpose`]). The same two halves seal K,
//! the person's key (39-personkeys), which is escrowed and so readable by
//! the project's administrators -- where S never is. So that a file made
//! for one purpose never opens as the other's, each purpose has a first
//! line and both derivations' labels of its own: a K file put in the place
//! of an S file is refused as it is read, and, its first line rewritten,
//! derives another authorization value, which the TPM refuses and counts.
//!
//! **The file** ([`Kept`]), as the login daemon keeps it, one per person,
//! purpose and machine, in a directory of its own no person reads:
//!
//! ```text
//! atomos store key                                       <- its purpose's first line
//! <TPM2B_PUBLIC of T's object, base64 without padding>
//! <TPM2B_PRIVATE of T's object, base64 without padding>
//! $argon2id$v=19$m=131072,t=3,p=4$<salt>                  <- the record's header
//! <S sealed under W after the header>                     <- the one passphrase-sealed key record
//! ```
//!
//! What a disk's holder writes in its place opens nothing: the TPM's
//! object is held to this kind, these attributes and this policy before it
//! is asked ([`check`]), and the record is sealed under a key the TPM's
//! secret is part of.

use atomos_cryptography::base64::{decode_unpadded, encode_unpadded};
use atomos_cryptography::digest::{Hashing, Standard};
use atomos_cryptography::password::{Cost, Header, SealedKey};
use atomos_cryptography::tpm::{KeyPair, Kind, ObjectPublic, Sealing, Step, Tpm, Trial, attribute};
use atomos_cryptography::{derive, random};
use atomos_secret::{KEY, Key, SecretBox};

use crate::Error;
use crate::key::LARGEST_HALF;
use crate::parent::StorageParent;

/// A person's store key's object's `TPMA_OBJECT`: `fixedTPM`, `fixedParent`
/// -- it loads under this TPM's storage parent alone -- and
/// `adminWithPolicy`; not `noDA`, so that every wrong authorization value
/// counts against the TPM's dictionary-attack protection; `userWithAuth`
/// clear, so that its policy alone opens it, never its authorization value
/// presented as a password.
pub const ATTRIBUTES: u32 =
    attribute::FIXED_TPM | attribute::FIXED_PARENT | attribute::ADMIN_WITH_POLICY;

/// `TPM_CC_PolicyAuthValue` (TPM 2.0 Part 2, §6.5.2).
const POLICY_AUTH_VALUE: u32 = 0x0000_016b;

/// The TCG's identifier of a `keyedHash` object, a sealed data object's
/// type (TPM 2.0 Part 2, §6.3, `TPM_ALG_KEYEDHASH`).
const KEYED_HASH: u16 = 0x0008;

/// What a key sealed under a person's password and this TPM is for: its
/// file's first line, and the labels both its derivations are made under,
/// are the purpose's own, so that a file made for one never opens as
/// another's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// S, the key of the person's store (decision 0316 point 4): never
    /// escrowed.
    Store,
    /// K, the person's key (decision 0316; 39-personkeys): escrowed, and so
    /// readable by the project's administrators.
    Person,
}

impl Purpose {
    /// Every purpose.
    pub const ALL: [Self; 2] = [Self::Store, Self::Person];

    /// What its file's first line says.
    #[must_use]
    pub const fn magic(self) -> &'static str {
        match self {
            Self::Store => "atomos store key",
            Self::Person => "atomos person key",
        }
    }

    /// What the TPM object's authorization value is derived under, from
    /// the key the password gives.
    const fn authorisation_label(self) -> &'static [u8] {
        match self {
            Self::Store => b"atomos store key authorisation",
            Self::Person => b"atomos person key authorisation",
        }
    }

    /// What the key the person's key is sealed under is derived under, from
    /// the key the password gives and the TPM's secret.
    const fn wrapping_label(self) -> &'static [u8] {
        match self {
            Self::Store => b"atomos store key wrapping",
            Self::Person => b"atomos person key wrapping",
        }
    }
}

/// The longest first line of a purpose's.
const LONGEST_MAGIC: usize = {
    let (store, person) = (Purpose::Store.magic().len(), Purpose::Person.magic().len());
    if store > person { store } else { person }
};

/// The policy a person's store key's object is made to:
/// `TPM2_PolicyAuthValue` from a digest of noughts, as the TPM works it
/// out (TPM 2.0 Part 3, §23.18: `PolicyUpdate` with the command's code
/// alone).
#[must_use]
pub fn policy() -> [u8; 32] {
    let mut digest = Hashing::standard(Standard::TpmPolicy);
    digest.update(&[0u8; 32]);
    digest.update(&POLICY_AUTH_VALUE.to_be_bytes());
    digest.finish()
}

/// What a person's store key's object is made to.
#[must_use]
pub fn sealing() -> Sealing {
    Sealing {
        attributes: ATTRIBUTES,
        policy: policy(),
    }
}

/// A person's key as the login daemon keeps it, for its purpose: the TPM's
/// object and the record of the key sealed after its header. Nothing in it
/// is secret without the password and this TPM; its `Debug` says its
/// purpose and header alone.
#[derive(Clone, PartialEq, Eq)]
pub struct Kept {
    /// What it is for.
    purpose: Purpose,
    /// The TPM's object, which keeps T.
    pair: KeyPair,
    /// The key, sealed under W after its header.
    record: SealedKey,
}

impl std::fmt::Debug for Kept {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "Kept({:?}, {})",
            self.purpose,
            self.record.header()
        )
    }
}

impl Kept {
    /// The longest text read as a person's key: the longest first line,
    /// both halves of its object at their longest in base64, the record at
    /// its longest, and their line ends.
    pub const LARGEST: usize =
        LONGEST_MAGIC + 1 + 2 * ((LARGEST_HALF * 4).div_ceil(3) + 1) + SealedKey::LARGEST;

    /// What it is for.
    #[must_use]
    pub fn purpose(&self) -> Purpose {
        self.purpose
    }

    /// What its password is derived under: the cost and the salt.
    #[must_use]
    pub fn header(&self) -> &Header {
        self.record.header()
    }

    /// The key as it is written: its purpose's first line, its object's
    /// halves and the record, each line ended.
    #[must_use]
    pub fn written(&self) -> String {
        format!(
            "{}\n{}\n{}\n{}",
            self.purpose.magic(),
            encode_unpadded(&self.pair.public),
            encode_unpadded(&self.pair.wrapped),
            self.record.written()
        )
    }

    /// The person's key for `purpose` that `text` holds, read for its shape
    /// alone -- what opens it is the password's and the TPM's to say: the
    /// purpose's first line, two halves of a TPM object, each a two-byte
    /// length and as many bytes, and the record, at most [`Kept::LARGEST`]
    /// bytes. A disk's holder writes any bytes here.
    ///
    /// # Errors
    ///
    /// [`Error::NotAPersonsKey`], saying what is wrong with it: a file of
    /// another purpose's among it.
    pub fn read(text: &str, purpose: Purpose) -> Result<Self, Error> {
        let damaged = |what: &str| Error::NotAPersonsKey(what.to_owned());
        if text.len() > Self::LARGEST {
            return Err(damaged(&format!(
                "it is longer than {} bytes, which no person's key is",
                Self::LARGEST
            )));
        }
        let mut lines = text.splitn(4, '\n');
        let magic = purpose.magic();
        if lines.next() != Some(magic) {
            return Err(damaged(&format!("its first line is not {magic:?}")));
        }
        let mut half = |which: &str| {
            let bytes = lines
                .next()
                .and_then(|line| decode_unpadded(line).ok())
                .ok_or_else(|| damaged(&format!("its object's {which} is no base64 line")))?;
            crate::key::half(&bytes)
                .filter(|(_, rest)| rest.is_empty())
                .map(|_| bytes.clone())
                .ok_or_else(|| {
                    damaged(&format!(
                        "its object's {which} is no length of two bytes and as many bytes, of \
                         1 to {LARGEST_HALF}"
                    ))
                })
        };
        let public = half("public area")?;
        let wrapped = half("private part")?;
        let record = SealedKey::read(lines.next().unwrap_or_default())
            .map_err(|unread| damaged(&unread.what))?;
        Ok(Self {
            purpose,
            pair: KeyPair { public, wrapped },
            record,
        })
    }
}

/// A new store key: 32 bytes of the private generator, in secret memory --
/// what a person's first login makes.
///
/// # Errors
///
/// [`Error::Underived`] where the machine gives no randomness.
pub fn new_key() -> Result<Key, Error> {
    let mut made = Ok(());
    let key = SecretBox::init_with_mut(|key: &mut [u8; KEY]| {
        made = random::private(key);
    });
    made.map_err(|why| Error::Underived(why.to_string()))?;
    Ok(key)
}

/// `key`, a person's key for `purpose`, sealed under `password` and this
/// `tpm`: a fresh header at `cost`, fresh random bytes T sealed by the TPM
/// under `parent` to [`sealing`] with the authorization value the password
/// gives under the purpose's label, and the key sealed under the key the
/// password and T give under the purpose's other label. What a first login
/// makes and a change of password makes anew -- the same key, a new T, a
/// new salt.
///
/// # Errors
///
/// [`Error::Disagrees`] where the TPM's own reckoning of the policy is not
/// [`policy`]; [`Error::Tpm`] where the TPM does not seal;
/// [`Error::Underived`] where a key could not be derived or the machine
/// gives no randomness.
pub fn seal(
    tpm: &mut Tpm,
    parent: &StorageParent,
    purpose: Purpose,
    key: &Key,
    password: &SecretBox<str>,
    cost: Cost,
) -> Result<Kept, Error> {
    crate::vault::agreed(policy(), tpm.trial(parent.handle(), &[Trial::AuthValue])?)?;
    let header = Header::fresh(cost).map_err(|why| Error::Underived(why.to_string()))?;
    let derived = header
        .derive(password)
        .map_err(|why| Error::Underived(why.to_string()))?;
    let secret = new_key()?;
    let pair = tpm.seal(
        parent.handle(),
        &sealing(),
        secret.expose_secret(),
        Some(authorisation(&derived, purpose)?.expose_secret()),
    )?;
    let record = SealedKey::seal(
        header,
        &wrapping(&derived, secret.expose_secret(), purpose)?,
        key,
    )
    .map_err(|why| Error::Underived(why.to_string()))?;
    Ok(Kept {
        purpose,
        pair,
        record,
    })
}

/// The person's key `kept` holds, opened with `password` by `tpm` under
/// `parent` under its purpose's labels, once its object is held to a
/// person's key's ([`check`]).
///
/// # Errors
///
/// [`Error::Tpm`] with `atomos_cryptography::tpm::Error::Unauthorised`
/// where the password is not the one it was sealed under -- a failure the
/// TPM counted --, and with `LockedOut` where the TPM's dictionary-attack
/// protection refuses every try now, and with `Foreign` where the object is
/// not this TPM's -- made by another, or by this one before it was
/// cleared; [`Error::NotAPersonsKey`] for an
/// object atomos does not seal so, or a record that does not open with
/// what the TPM opened -- changed, or another's; [`Error::Underived`]
/// where a key could not be derived; [`Error::Tpm`] for any other refusal.
pub fn open(
    tpm: &mut Tpm,
    parent: &StorageParent,
    kept: &Kept,
    password: &SecretBox<str>,
) -> Result<Key, Error> {
    check(tpm, parent, kept)?;
    let derived = kept
        .header()
        .derive(password)
        .map_err(|why| Error::Underived(why.to_string()))?;
    let secret = tpm.unseal(
        parent.handle(),
        &kept.pair,
        &[Step::AuthValue],
        Some(authorisation(&derived, kept.purpose)?.expose_secret()),
    )?;
    kept.record
        .open(&wrapping(&derived, secret.expose_secret(), kept.purpose)?)
        .map_err(|_| {
            Error::NotAPersonsKey(
                "its record does not open with what the TPM opened: it was changed, or is \
                 another person's"
                    .to_owned(),
            )
        })
}

/// `kept`'s object held to a person's key's: loaded under `parent`
/// -- so made by this TPM under it --, a sealed data object, its attributes
/// exactly [`ATTRIBUTES`] and its policy [`policy`]. Asked before the TPM
/// is asked to open it, so that an object planted with `noDA` -- whose
/// failures the TPM would not count -- is never tried.
///
/// # Errors
///
/// [`Error::Tpm`] where it does not load -- with `Foreign` where it is not
/// this TPM's; [`Error::NotAPersonsKey`] naming what differs.
pub fn check(tpm: &mut Tpm, parent: &StorageParent, kept: &Kept) -> Result<(), Error> {
    held(&tpm.loaded(parent.handle(), &kept.pair)?)
}

/// `loaded`, the public area an object loaded with, held to a person's
/// key's.
fn held(loaded: &ObjectPublic) -> Result<(), Error> {
    if loaded.kind != Kind::Other(KEYED_HASH) {
        return Err(Error::NotAPersonsKey(format!(
            "its object is a {:?} object, not a sealed data object",
            loaded.kind
        )));
    }
    if loaded.attributes != ATTRIBUTES {
        return Err(Error::NotAPersonsKey(format!(
            "its object's attributes are {:#010x}, not {ATTRIBUTES:#010x}",
            loaded.attributes
        )));
    }
    if loaded.policy != policy() {
        return Err(Error::NotAPersonsKey(format!(
            "its object's policy is {}, not TPM2_PolicyAuthValue's {}",
            hex::encode(&loaded.policy),
            hex::encode(policy())
        )));
    }
    Ok(())
}

/// The TPM object's authorization value `derived`, the key the password
/// gives, gives for `purpose`.
fn authorisation(derived: &Key, purpose: Purpose) -> Result<Key, Error> {
    derived_under(derived.expose_secret(), purpose.authorisation_label())
}

/// The key a person's key for `purpose` is sealed under: `derived`, the key
/// the password gives, followed by `secret`, what the TPM keeps, under the
/// purpose's label.
fn wrapping(derived: &Key, secret: &[u8], purpose: Purpose) -> Result<Key, Error> {
    let secret = <&[u8; KEY]>::try_from(secret).map_err(|_| missized(secret.len()))?;
    // Side by side in secret memory of their own, never on the stack or in
    // ordinary memory.
    let both = SecretBox::init_with_mut(|both: &mut [u8; 2 * KEY]| {
        let (first, second) = both.split_at_mut(KEY);
        first.copy_from_slice(derived.expose_secret());
        second.copy_from_slice(secret);
    });
    derived_under(both.expose_secret(), purpose.wrapping_label())
}

/// That the TPM's secret is `length` bytes, where one this module seals is
/// a key's: an object made elsewhere.
fn missized(length: usize) -> Error {
    Error::NotAPersonsKey(format!(
        "the secret its object holds is {length} bytes, where a person's key's is {KEY}"
    ))
}

/// HKDF-SHA256 of `from` under `label`: 32 bytes, in a box.
fn derived_under(from: &[u8], label: &[u8]) -> Result<Key, Error> {
    let mut derived = Ok(());
    let key = SecretBox::init_with_mut(|key: &mut [u8; KEY]| {
        derived = derive::subkey(from, label, key);
    });
    derived.map_err(|why| Error::Underived(why.to_string()))?;
    Ok(key)
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::password::{Cost, Header, SALT, SealedKey};
    use atomos_cryptography::tpm::{KeyPair, Kind, ObjectPublic};
    use atomos_secret::{KEY, SecretBox};
    use proptest::prelude::*;

    use super::{
        ATTRIBUTES, Kept, Purpose, authorisation, held, new_key, policy, sealing, wrapping,
    };
    use crate::Error;

    /// Two halves framed as a TPM object keeps them: a length of two bytes,
    /// then the bytes.
    fn framed(bytes: &[u8]) -> Vec<u8> {
        [
            u16::try_from(bytes.len())
                .expect("short")
                .to_be_bytes()
                .as_slice(),
            bytes,
        ]
        .concat()
    }

    /// A store key of the halves `public` and `private`, its record sealed
    /// under sevens after a header at the floor.
    fn kept(public: &[u8], private: &[u8]) -> Kept {
        let header = Header::salted(Cost::FLOOR, &[7; SALT]).expect("a salt");
        let key = |byte: u8| SecretBox::new(Box::new([byte; KEY]));
        Kept {
            purpose: Purpose::Store,
            pair: KeyPair {
                public: framed(public),
                wrapped: framed(private),
            },
            record: SealedKey::seal(header, &key(7), &key(9)).expect("sealed"),
        }
    }

    /// Verifies: REQ-SECRETS-79. Technique: partition. Oracle: specification.
    ///
    /// The object's policy is `TPM2_PolicyAuthValue`'s from noughts:
    /// SHA-256 of 32 noughts and the command's code, `0x0000016b`, worked
    /// out by hand -- `printf '\0%.0s' {1..32}; printf '\x00\x00\x01\x6b'`
    /// through `sha256sum` --; and its attributes are fixedTPM, fixedParent
    /// and adminWithPolicy, without noDA.
    #[test]
    fn the_object_is_bound_to_its_authorization_value_under_dictionary_attack_protection() {
        assert_eq!(
            hex::encode(policy()),
            "8fcd2169ab92694e0c633f1ab772842b8241bbc20288981fc7ac1eddc1fddb0e"
        );
        assert_eq!(ATTRIBUTES, 0x0000_0092);
        assert_eq!(sealing().attributes, ATTRIBUTES);
        assert_eq!(sealing().policy, policy());
        // A new key is the generator's: 32 bytes, another each time.
        let (one, two) = (new_key().expect("a key"), new_key().expect("a key"));
        assert_ne!(one.expose_secret(), two.expose_secret());
        assert_eq!(ATTRIBUTES & atomos_cryptography::tpm::attribute::NO_DA, 0);
        assert_eq!(
            Purpose::Store.authorisation_label(),
            b"atomos store key authorisation"
        );
        assert_eq!(
            Purpose::Store.wrapping_label(),
            b"atomos store key wrapping"
        );
    }

    /// Verifies: REQ-SECRETS-79. Technique: partition. Oracle: specification.
    ///
    /// An object is a person's store key's only as a sealed data object of
    /// exactly its attributes and its policy: `noDA` added, another kind and
    /// another policy are each refused, naming what differs.
    #[test]
    fn an_object_of_another_kind_attributes_or_policy_is_no_store_key_s() {
        let object = |kind, attributes, policy| ObjectPublic {
            kind,
            attributes,
            policy: Vec::from(policy),
            name: vec![1; 34],
        };
        assert_eq!(held(&object(Kind::Other(8), ATTRIBUTES, policy())), Ok(()));
        let no_da = ATTRIBUTES | atomos_cryptography::tpm::attribute::NO_DA;
        for (planted, said) in [
            (
                object(Kind::Rsa, ATTRIBUTES, policy()),
                "not a sealed data object",
            ),
            (
                object(Kind::Other(8), no_da, policy()),
                "its object's attributes are 0x00000492",
            ),
            (
                object(Kind::Other(8), ATTRIBUTES, [0; 32]),
                "not TPM2_PolicyAuthValue's",
            ),
        ] {
            assert!(
                matches!(held(&planted), Err(Error::NotAPersonsKey(what)) if what.contains(said)),
                "{said}"
            );
        }
    }

    /// Verifies: REQ-SECRETS-79. Technique: partition, boundary. Oracle: specification.
    ///
    /// A store key reads back as it was written, and a text that is no
    /// store key is refused, saying what is wrong.
    #[test]
    fn a_store_key_reads_as_it_was_written_and_anything_else_is_refused() {
        let key = kept(b"public", b"private");
        let written = key.written();
        assert!(written.starts_with("atomos store key\nAAZwdWJsaWM\nAAdwcml2YXRl\n$argon2id$"));
        assert_eq!(Kept::read(&written, Purpose::Store), Ok(key.clone()));
        assert_eq!(key.purpose(), Purpose::Store);
        assert_eq!(format!("{key:?}"), format!("Kept(Store, {})", key.header()));
        let record = key.record.written();
        let magic = Purpose::Store.magic();
        for (text, said) in [
            ("atomos vault\n".to_owned(), "first line"),
            (
                format!("{magic}\nnot base64!\n"),
                "public area is no base64",
            ),
            (
                format!("{magic}\nAAZwdWJsaWM\nnot base64!\n"),
                "private part is no base64",
            ),
            (
                format!("{magic}\nAAZwdWJsaWM\n"),
                "private part is no length",
            ),
            (
                format!("{magic}\nAAdwdWJsaWM\nAAdwcml2YXRl\n{record}"),
                "public area is no length",
            ),
            (
                format!("{magic}\nAAZwdWJsaWM\nAAA\n{record}"),
                "private part is no length",
            ),
            (
                format!("{magic}\nAAZwdWJsaWM\nAAdwcml2YXRl\n"),
                "no line of a sealed key",
            ),
            ("A".repeat(Kept::LARGEST + 1), "longer than"),
        ] {
            assert!(
                matches!(Kept::read(&text, Purpose::Store), Err(Error::NotAPersonsKey(what)) if what.contains(said)),
                "{text:?}: {said}"
            );
        }
    }

    /// Verifies: REQ-SECRETS-79. Technique: partition. Oracle: reference.
    ///
    /// The key S is sealed under is HKDF-SHA256 of the password's key and
    /// the TPM's secret side by side, under its label: OpenSSL's own
    /// command line, independent of this code, `openssl kdf -keylen 32
    /// -kdfopt digest:SHA256 -kdfopt hexkey:<32 bytes of 0x07, then 32 of
    /// 0x09> -kdfopt info:'atomos store key wrapping' -kdfopt
    /// mode:EXTRACT_AND_EXPAND HKDF`.
    #[test]
    fn the_wrapping_key_is_hkdf_of_the_password_s_key_and_the_tpm_s_secret() {
        let derived = SecretBox::new(Box::new([7; KEY]));
        let key = wrapping(&derived, &[9; KEY], Purpose::Store).expect("derived");
        assert_eq!(
            hex::encode(key.expose_secret()),
            "851dd0e75f2156e7ff459439eb423074fe9d345e789d847a829a2f2aab4ce5ca"
        );
        // A secret of another length is no store key's, refused before
        // anything is derived.
        // The object's authorization value: the same derivation of the
        // password's key alone under its own label, `info:'atomos store key
        // authorisation'` and `hexkey:` the 32 bytes of 0x07.
        assert_eq!(
            hex::encode(
                authorisation(&derived, Purpose::Store)
                    .expect("derived")
                    .expose_secret()
            ),
            "6257b954588d539d962b8c61275592a3253aa47562b508fba65ea4d0412abba3"
        );
        assert!(matches!(
            wrapping(&derived, &[9; KEY - 1], Purpose::Store),
            Err(Error::NotAPersonsKey(what)) if what.contains("is 31 bytes, where a person's key's is 32")
        ));
    }

    /// Verifies: REQ-SECRETS-79. Technique: partition. Oracle: relation.
    ///
    /// A file made for one purpose never reads as another's -- a K file
    /// put in the place of an S file is refused, naming the first line --;
    /// and each purpose's first line and both derivations are its own, so
    /// that one with its first line rewritten derives another
    /// authorization value and another wrapping key.
    #[test]
    fn a_file_made_for_one_purpose_never_reads_or_opens_as_another_s() {
        let derived = SecretBox::new(Box::new([7; KEY]));
        let mut person = kept(b"public", b"private");
        person.purpose = Purpose::Person;
        let written = person.written();
        assert!(written.starts_with("atomos person key\n"));
        assert_eq!(Kept::read(&written, Purpose::Person), Ok(person.clone()));
        assert!(matches!(
            Kept::read(&written, Purpose::Store),
            Err(Error::NotAPersonsKey(what)) if what == "its first line is not \"atomos store key\""
        ));
        assert!(matches!(
            Kept::read(&kept(b"public", b"private").written(), Purpose::Person),
            Err(Error::NotAPersonsKey(what)) if what == "its first line is not \"atomos person key\""
        ));
        let [store, person] = Purpose::ALL;
        assert_ne!(store.magic(), person.magic());
        assert_ne!(
            authorisation(&derived, store)
                .expect("derived")
                .expose_secret(),
            authorisation(&derived, person)
                .expect("derived")
                .expose_secret()
        );
        assert_ne!(
            wrapping(&derived, &[9; KEY], store)
                .expect("derived")
                .expose_secret(),
            wrapping(&derived, &[9; KEY], person)
                .expect("derived")
                .expose_secret()
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-SECRETS-79. Technique: property. Oracle: relation.
        ///
        /// Any halves of a TPM object's length: the store key written reads
        /// back as itself.
        #[test]
        fn what_is_written_is_what_is_read(
            public in prop::collection::vec(any::<u8>(), 1..=crate::key::LARGEST_HALF),
            private in prop::collection::vec(any::<u8>(), 1..=256),
        ) {
            let key = kept(&public, &private);
            let written = key.written();
            prop_assert!(written.len() <= Kept::LARGEST);
            prop_assert_eq!(Kept::read(&written, Purpose::Store), Ok(key));
        }
    }
}
