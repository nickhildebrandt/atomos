// SPDX-License-Identifier: Apache-2.0

//! A person's one record on a machine (decision 0316 point 4 as amended by
//! D-20261230-0108-4; roadmap M6.36): one secret R, 32 random bytes made at
//! their first login, sealed under their password and this machine's TPM
//! together, from which both keys of theirs derive -- S, the key of their
//! store (`atomos-credentials-store@<uid>`), and K, the key of their files
//! (39-personkeys) -- and which nobody opens without the password, an
//! administrator neither (C1, D-20261224-0120-4). One record a person and
//! machine, never two: a key added later is derived from R under a label
//! of its own, never sealed beside it.
//!
//! ```text
//! password --Argon2id, the record's header-------------------> P
//! P --HKDF "atomos person record authorisation"-------------> A, the TPM object's authorization value
//! TPM --TPM2_Unseal under PolicyAuthValue, proved with A----> T, 32 random bytes the TPM keeps
//! P || T --HKDF "atomos person record wrapping"-------------> W
//! W --opens the record after its header---------------------> R
//! R --HKDF STORE_KEY "atomos person store key"--------------> S, to the person's store
//! R --HKDF HOME_KEY "atomos person home key"----------------> K, to the person's files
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
//! **Two keys of one secret** ([`keys`]). S and K are HKDF-SHA256
//! of R under labels of their own ([`STORE_KEY`], [`HOME_KEY`]), through
//! `atomos_cryptography::derive`: each is a pseudorandom function's answer
//! for its label, so that neither is computed from the other: S is not
//! derived from K, and whoever holds K opens nothing of the store. R is
//! held in secret memory, wiped as it is dropped: by the login
//! daemon once the keys are derived and, where the password changed, R
//! sealed anew.
//!
//! **The record** ([`Kept`]), as the login daemon keeps it, one per person
//! and machine, under a name that says nothing of whose it is
//! ([`record_name`]):
//!
//! ```text
//! atomos person record                                    <- its first line
//! wrap password                                           <- the wrap that follows: the password's
//! <TPM2B_PUBLIC of T's object, base64 without padding>
//! <TPM2B_PRIVATE of T's object, base64 without padding>
//! $argon2id$v=19$m=131072,t=3,p=4$<salt>                  <- the record's header
//! <R sealed under W after the header>                     <- the one passphrase-sealed key record
//! ```
//!
//! Each wrap is named by its line, so that a second wrap of R -- the
//! person's recovery code (D-20261230-0108-4) -- follows the first as
//! lines of its own, once it is built; this version reads the password's
//! alone, and refuses a record with anything after it.
//!
//! **The names** ([`Names`]). A record's file is named by HMAC-SHA-256 of
//! the person's user id under the machine's naming key -- 32 random bytes
//! made once, the first time a record is, and sealed by this TPM to a
//! [`Sealing`] of its own ([`naming_sealing`]) with an empty authorization
//! value --, so that a disk's holder learns from the names neither who has
//! a record nor whose a record is. Its object is `noDA` (attack-r46, item
//! 2): an empty authorization never fails, so the TPM's dictionary-attack
//! protection guards nothing there, and under it a TPM in lockout would
//! refuse the naming key, and with it every person's sign-in, for want of
//! a record's name.
//!
//! What a disk's holder writes in a record's place opens nothing: the TPM's
//! object is held to this kind, these attributes and this policy before it
//! is asked ([`check`]) -- a record's never `noDA`, so that no planted
//! object takes guesses the TPM does not count --, and the record is sealed
//! under a key the TPM's secret is part of.

use atomos_cryptography::base64::{decode_unpadded, encode_unpadded};
use atomos_cryptography::password::{Cost, Header, SealedKey};
use atomos_cryptography::tpm::{KeyPair, Kind, ObjectPublic, Sealing, Step, Tpm, Trial, attribute};
use atomos_cryptography::{derive, mac, random};
use atomos_secret::{KEY, Key, SecretBox};

use crate::Error;
use crate::key::LARGEST_HALF;
use crate::parent::StorageParent;

/// A person's record's object's `TPMA_OBJECT`: `fixedTPM`, `fixedParent`
/// -- it loads under this TPM's storage parent alone -- and
/// `adminWithPolicy`; not `noDA`, so that every wrong authorization value
/// counts against the TPM's dictionary-attack protection; `userWithAuth`
/// clear, so that its policy alone opens it, never its authorization value
/// presented as a password.
pub const ATTRIBUTES: u32 =
    attribute::FIXED_TPM | attribute::FIXED_PARENT | attribute::ADMIN_WITH_POLICY;

/// The machine's naming key's object's `TPMA_OBJECT`: a record's, and
/// `noDA`, as its empty authorization value never fails and so nothing is
/// counted against it, and a TPM in lockout still opens it.
pub const NAMES_ATTRIBUTES: u32 = ATTRIBUTES | attribute::NO_DA;

/// The TCG's identifier of a `keyedHash` object, a sealed data object's
/// type (TPM 2.0 Part 2, §6.3, `TPM_ALG_KEYEDHASH`).
const KEYED_HASH: u16 = 0x0008;

/// A person's record's first line.
pub const MAGIC: &str = "atomos person record";

/// The line that begins the password's wrap of R, the record's first.
pub const PASSWORD_WRAP: &str = "wrap password";

/// What the TPM object's authorization value is derived under, from the key
/// the password gives.
const AUTHORISATION: &[u8] = b"atomos person record authorisation";

/// What the key R is sealed under is derived under, from the key the
/// password gives and the TPM's secret.
const WRAPPING: &[u8] = b"atomos person record wrapping";

/// What S, the key of the person's store, is derived from R under
/// (D-20261230-0108-4).
pub const STORE_KEY: &[u8] = b"atomos person store key";

/// What K, the key of the person's files (39-personkeys), is derived from R
/// under (D-20261230-0108-4).
pub const HOME_KEY: &[u8] = b"atomos person home key";

/// The machine's naming key's file's first line.
pub const NAMES_MAGIC: &str = "atomos person names";

/// What a record's name is the MAC of, before the person's user id in
/// decimal.
const NAMED: &str = "atomos person record name ";

/// The policy a person's record's object is made to:
/// `TPM2_PolicyAuthValue` from a digest of noughts, as the TPM works it
/// out, by the one reckoner of policy digests
/// ([`atomos_cryptography::tpm_policy::auth_value`]).
#[must_use]
pub fn policy() -> [u8; 32] {
    atomos_cryptography::tpm_policy::auth_value(&[0u8; 32])
}

/// What a person's record's object is made to.
#[must_use]
pub fn sealing() -> Sealing {
    Sealing {
        attributes: ATTRIBUTES,
        policy: policy(),
    }
}

/// What the machine's naming key's object is made to: a record's policy,
/// and [`NAMES_ATTRIBUTES`].
#[must_use]
pub fn naming_sealing() -> Sealing {
    Sealing {
        attributes: NAMES_ATTRIBUTES,
        policy: policy(),
    }
}

/// A person's record as the login daemon keeps it: the TPM's object and
/// the record of R sealed after its header -- the password's wrap. Nothing
/// in it is secret without the password and this TPM; its `Debug` says its
/// header alone.
#[derive(Clone, PartialEq, Eq)]
pub struct Kept {
    /// The TPM's object, which keeps T.
    pair: KeyPair,
    /// R, sealed under W after its header.
    record: SealedKey,
}

impl std::fmt::Debug for Kept {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "Kept({})", self.record.header())
    }
}

/// The longest line of a TPM object's half in base64: its two bytes of
/// length and at most [`LARGEST_HALF`] bytes.
const LARGEST_HALF_LINE: usize = ((LARGEST_HALF + 2) * 4).div_ceil(3);

impl Kept {
    /// The longest text read as a person's record: its first line, the
    /// wrap's line, both halves of its object at their longest in base64,
    /// the record at its longest, and their line ends.
    pub const LARGEST: usize = MAGIC.len()
        + 1
        + PASSWORD_WRAP.len()
        + 1
        + 2 * (LARGEST_HALF_LINE + 1)
        + SealedKey::LARGEST;

    /// What its password is derived under: the cost and the salt.
    #[must_use]
    pub fn header(&self) -> &Header {
        self.record.header()
    }

    /// The record as it is written: its first line, the wrap's line, its
    /// object's halves and the sealed record, each line ended.
    #[must_use]
    pub fn written(&self) -> String {
        format!(
            "{MAGIC}\n{PASSWORD_WRAP}\n{}\n{}\n{}",
            encode_unpadded(&self.pair.public),
            encode_unpadded(&self.pair.wrapped),
            self.record.written()
        )
    }

    /// The person's record `text` holds, read for its shape alone -- what
    /// opens it is the password's and the TPM's to say: its first line, the
    /// password's wrap -- two halves of a TPM object, each a two-byte length
    /// and as many bytes, and the sealed record -- and nothing after it, at
    /// most [`Kept::LARGEST`] bytes. A disk's holder writes any bytes here.
    ///
    /// # Errors
    ///
    /// [`Error::NotAPersonsKey`], saying what is wrong with it: a wrap this
    /// version does not read among it.
    pub fn read(text: &str) -> Result<Self, Error> {
        let damaged = |what: &str| Error::NotAPersonsKey(what.to_owned());
        if text.len() > Self::LARGEST {
            return Err(damaged(&format!(
                "it is longer than {} bytes, which no person's record is",
                Self::LARGEST
            )));
        }
        let mut lines = text.splitn(5, '\n');
        if lines.next() != Some(MAGIC) {
            return Err(damaged(&format!("its first line is not {MAGIC:?}")));
        }
        if lines.next() != Some(PASSWORD_WRAP) {
            return Err(damaged(&format!(
                "its second line is not {PASSWORD_WRAP:?}, the password's wrap"
            )));
        }
        let pair = read_pair(&mut lines, &damaged)?;
        let rest = lines.next().unwrap_or_default();
        // The sealed record's two lines, and nothing after them: a further
        // wrap -- the recovery code's, once it is built -- is not read by
        // this version.
        if rest
            .splitn(3, '\n')
            .nth(2)
            .is_some_and(|after| !after.is_empty())
        {
            return Err(damaged(
                "it holds more after the password's wrap, which this version does not read",
            ));
        }
        let record = SealedKey::read(rest).map_err(|unread| damaged(&unread.what))?;
        Ok(Self { pair, record })
    }
}

/// The machine's naming key as the login daemon keeps it: the TPM's object
/// that holds it, sealed with an empty authorization value. Nothing in it
/// is secret without this TPM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Names {
    /// The TPM's object, which keeps the naming key.
    pair: KeyPair,
}

impl Names {
    /// The longest text read as the naming key's: its first line and both
    /// halves of its object at their longest in base64, each line ended.
    pub const LARGEST: usize = NAMES_MAGIC.len() + 1 + 2 * (LARGEST_HALF_LINE + 1);

    /// The naming key's file as it is written.
    #[must_use]
    pub fn written(&self) -> String {
        format!(
            "{NAMES_MAGIC}\n{}\n{}\n",
            encode_unpadded(&self.pair.public),
            encode_unpadded(&self.pair.wrapped),
        )
    }

    /// The naming key's object `text` holds, read for its shape alone: its
    /// first line and two halves of a TPM object, and nothing after them.
    ///
    /// # Errors
    ///
    /// [`Error::NotAPersonsKey`], saying what is wrong with it.
    pub fn read(text: &str) -> Result<Self, Error> {
        let damaged = |what: &str| Error::NotAPersonsKey(what.to_owned());
        if text.len() > Self::LARGEST {
            return Err(damaged(&format!(
                "the naming key's file is longer than {} bytes",
                Self::LARGEST
            )));
        }
        let mut lines = text.splitn(4, '\n');
        if lines.next() != Some(NAMES_MAGIC) {
            return Err(damaged(&format!(
                "the naming key's first line is not {NAMES_MAGIC:?}"
            )));
        }
        let pair = read_pair(&mut lines, &damaged)?;
        if lines.next() != Some("") {
            return Err(damaged(
                "the naming key's file does not end after its object",
            ));
        }
        Ok(Self { pair })
    }
}

/// The first line of the persons' records' manifest.
pub const MANIFEST_MAGIC: &str = "atomos person manifest";

/// What a record's file's digest is framed under.
const RECORD_DIGEST: &str = "atomos person record";

/// What the manifest's MAC is made over, before its lines.
const MANIFEST_MAC: &str = "atomos person manifest mac\n";

/// The most records a manifest lists: one a person, and far more persons
/// than a machine signs in.
pub const MOST_RECORDS: usize = 4096;

/// What a record's file may be, as a manifest says it: absent, or of the
/// digest given ([`record_digest`]).
pub type State = Option<[u8; 32]>;

/// The persons' records' manifest (decision 0316 as amended 2026-12-31;
/// attack-r21-3): the count its anchor in the TPM was asked to reach as it
/// was written (`atomos_tpm::anchor`, [`crate::anchor::Anchor::PERSONS`]),
/// and for each record the state its file may be in -- one, or two while a
/// change of it is under way, the one before and the one after, so that a
/// change cut off anywhere leaves a record the manifest takes -- all under
/// a MAC with the persons' records' key (`atomos_vault::Vault::persons_key`). A record whose
/// file is in no state its manifest lists -- one put back from before a
/// change of password, one moved under another person's name, one planted
/// -- is refused before its password is tried; a manifest put back is
/// behind its anchor.
///
/// ```text
/// atomos person manifest
/// anchored 1041
/// record <name> <digest of its file>
/// record <name> none <digest of its file>          <- a first record under way
/// mac <HMAC-SHA-256 of every line above under the records' key>
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Manifest {
    /// The count its anchor was asked to reach as it was written.
    pub anchored: Option<u64>,
    /// Each record's name, and the states its file may be in: one, or two
    /// while a change is under way.
    pub records: std::collections::BTreeMap<String, Vec<State>>,
}

impl Manifest {
    /// The longest text read as a manifest: its first and second lines,
    /// [`MOST_RECORDS`] records of two states each, and its MAC.
    pub const LARGEST: usize = MANIFEST_MAGIC.len()
        + 1
        + "anchored 18446744073709551615\n".len()
        + MOST_RECORDS * "record   \n".len()
        + MOST_RECORDS * 3 * 64
        + "mac \n".len()
        + 64;

    /// Whether the record `name`'s file, in `state`, is one this manifest
    /// takes: a state its entry lists, or absent where it lists none.
    #[must_use]
    pub fn takes(&self, name: &str, state: State) -> bool {
        self.records
            .get(name)
            .map_or(state.is_none(), |states| states.contains(&state))
    }

    /// The manifest as it is written, its MAC made under `key`.
    ///
    /// # Errors
    ///
    /// [`Error::Underived`] where the MAC could not be made.
    pub fn written(&self, key: &Key) -> Result<String, Error> {
        use std::fmt::Write as _;
        let mut lines = format!("{MANIFEST_MAGIC}\n");
        if let Some(anchored) = self.anchored {
            let _ = writeln!(lines, "anchored {anchored}");
        }
        for (name, states) in &self.records {
            lines.push_str("record ");
            lines.push_str(name);
            for state in states {
                lines.push(' ');
                lines
                    .push_str(&state.map_or_else(|| "none".to_owned(), atomos_hexadecimal::encode));
            }
            lines.push('\n');
        }
        let tag = manifest_mac(key, &lines)?;
        Ok(format!("{lines}mac {}\n", atomos_hexadecimal::encode(tag)))
    }

    /// The manifest `text` holds, its MAC checked under `key` before any
    /// line of it is believed: its first line, the count its anchor was
    /// asked to reach where there is one, a line for each record -- its
    /// name, the record's name the naming key gives, and one or two states,
    /// each a digest or `none` --, the MAC, and nothing after it; at most
    /// [`Manifest::LARGEST`] bytes. A disk's holder writes any bytes here.
    ///
    /// # Errors
    ///
    /// [`Error::NotAPersonsKey`], saying what is wrong with it: a MAC that
    /// is not the key's among it; [`Error::Underived`] where the MAC could
    /// not be checked.
    pub fn read(text: &str, key: &Key) -> Result<Self, Error> {
        let damaged = |what: &str| Error::NotAPersonsKey(format!("the persons' manifest {what}"));
        if text.len() > Self::LARGEST {
            return Err(damaged(&format!(
                "is longer than {} bytes, which no manifest is",
                Self::LARGEST
            )));
        }
        let body = text
            .strip_suffix('\n')
            .and_then(|text| {
                text.rfind('\n')
                    .map(|end| (&text[..=end], &text[end + 1..]))
            })
            .ok_or_else(|| damaged("does not end with its MAC's line"))?;
        let (lines, tag) = body;
        let tag = tag
            .strip_prefix("mac ")
            .and_then(|tag| atomos_hexadecimal::decode::<[u8; mac::LENGTH]>(tag).ok())
            .ok_or_else(|| damaged("does not end with its MAC's line"))?;
        let verified = mac::Key::new(key).and_then(|mac| {
            mac.verify::<{ mac::LENGTH }>(
                &[MANIFEST_MAC.as_bytes(), lines.as_bytes()].concat(),
                &tag,
            )
        });
        if !verified.map_err(|why| Error::Underived(why.to_string()))? {
            return Err(damaged(
                "does not carry the persons' records' key's MAC: it was changed, or another \
                 machine's",
            ));
        }
        let mut lines = lines.lines();
        if lines.next() != Some(MANIFEST_MAGIC) {
            return Err(damaged(&format!("does not begin with {MANIFEST_MAGIC:?}")));
        }
        let mut manifest = Self::default();
        let mut lines = lines.peekable();
        if let Some(count) = lines.peek().and_then(|line| line.strip_prefix("anchored ")) {
            manifest.anchored = Some(
                count
                    .bytes()
                    .all(|byte| byte.is_ascii_digit())
                    .then(|| count.parse().ok())
                    .flatten()
                    .ok_or_else(|| damaged("carries an anchor that is no count"))?,
            );
            lines.next();
        }
        for line in lines {
            let mut words = line.split(' ');
            let (Some("record"), Some(name)) = (words.next(), words.next()) else {
                return Err(damaged(&format!(
                    "holds a line that is no record's: {line:?}"
                )));
            };
            if atomos_hexadecimal::decode::<[u8; mac::LENGTH]>(name).is_err() {
                return Err(damaged(&format!(
                    "names a record {name:?}, which no naming key gives"
                )));
            }
            let states = words
                .map(|word| match word {
                    "none" => Ok(None),
                    digest => atomos_hexadecimal::decode::<[u8; 32]>(digest)
                        .ok()
                        .map(Some)
                        .ok_or_else(|| {
                            damaged(&format!("gives the record {name} a state {digest:?}"))
                        }),
                })
                .collect::<Result<Vec<State>, Error>>()?;
            if !(1..=2).contains(&states.len()) || states.first() == states.get(1) {
                return Err(damaged(&format!(
                    "gives the record {name} {} states, where it gives one, or two apart",
                    states.len()
                )));
            }
            if manifest.records.len() == MOST_RECORDS {
                return Err(damaged(&format!("lists more than {MOST_RECORDS} records")));
            }
            if manifest.records.insert(name.to_owned(), states).is_some() {
                return Err(damaged(&format!("lists the record {name} twice")));
            }
        }
        Ok(manifest)
    }
}

/// The digest of a record's file `text`, as a manifest lists it: the
/// framed SHA-256 under `atomos person record`.
#[must_use]
pub fn record_digest(text: &str) -> [u8; 32] {
    atomos_cryptography::digest::framed(RECORD_DIGEST, &[text.as_bytes()])
}

/// The MAC of a manifest's `lines` under `key`.
fn manifest_mac(key: &Key, lines: &str) -> Result<[u8; mac::LENGTH], Error> {
    let signed = mac::Key::new(key)
        .and_then(|mac| mac.sign(&[MANIFEST_MAC.as_bytes(), lines.as_bytes()].concat()));
    signed.map_err(|why| Error::Underived(why.to_string()))
}

/// The two halves of a TPM object, a base64 line each, of `lines`.
fn read_pair<'text>(
    lines: &mut impl Iterator<Item = &'text str>,
    damaged: &impl Fn(&str) -> Error,
) -> Result<KeyPair, Error> {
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
                    "its object's {which} is no length of two bytes and as many bytes, of 1 to \
                     {LARGEST_HALF}"
                ))
            })
    };
    let public = half("public area")?;
    let wrapped = half("private part")?;
    Ok(KeyPair { public, wrapped })
}

/// The keys derived from a person's R.
#[derive(Debug)]
pub struct Keys {
    /// S, the key of the person's store, under [`STORE_KEY`].
    pub store: Key,
    /// K, the key of the person's files, under [`HOME_KEY`].
    pub home: Key,
}

/// The keys derived from `secret`, a person's R: S under [`STORE_KEY`] and
/// K under [`HOME_KEY`], each HKDF-SHA256 of R under its label. Whoever
/// holds R drops it once they are derived -- it is wiped as it is.
///
/// # Errors
///
/// [`Error::Underived`] where a key could not be derived.
pub fn keys(secret: &Key) -> Result<Keys, Error> {
    Ok(Keys {
        store: derived_under(secret.expose_secret(), STORE_KEY)?,
        home: derived_under(secret.expose_secret(), HOME_KEY)?,
    })
}

/// A new key: 32 bytes of the private generator, in secret memory -- a
/// person's R, at their first login, or the machine's naming key.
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

/// `secret`, a person's R, sealed under `password` and this `tpm`: a fresh
/// header at `cost`, fresh random bytes T sealed by the TPM under `parent`
/// to [`sealing`] with the authorization value the password gives, and R
/// sealed under the key the password and T give. What a first login makes
/// and a change of password makes anew -- the same R, a new T, a new salt.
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
    secret: &Key,
    password: &SecretBox<str>,
    cost: Cost,
) -> Result<Kept, Error> {
    crate::vault::agreed(policy(), tpm.trial(parent.handle(), &[Trial::AuthValue])?)?;
    let header = Header::fresh(cost).map_err(|why| Error::Underived(why.to_string()))?;
    let derived = header
        .derive(password)
        .map_err(|why| Error::Underived(why.to_string()))?;
    let half = new_key()?;
    let pair = tpm.seal(
        parent.handle(),
        &sealing(),
        half.expose_secret(),
        Some(authorisation(&derived)?.expose_secret()),
    )?;
    let record = SealedKey::seal(header, &wrapping(&derived, half.expose_secret())?, secret)
        .map_err(|why| Error::Underived(why.to_string()))?;
    Ok(Kept { pair, record })
}

/// R, which `kept` holds, opened with `password` by `tpm` under `parent`,
/// once its object is held to a person's record's ([`check`]).
///
/// # Errors
///
/// [`Error::Tpm`] with `atomos_cryptography::tpm::Error::Unauthorised`
/// where the password is not the one it was sealed under -- a failure the
/// TPM counted --, and with `LockedOut` where the TPM's dictionary-attack
/// protection refuses every try now, and with `Foreign` where the object is
/// not this TPM's -- made by another, or by this one before it was
/// cleared; [`Error::NotAPersonsKey`] for an object atomos does not seal
/// so, or a record that does not open with what the TPM opened -- changed,
/// or another's; [`Error::Underived`] where a key could not be derived;
/// [`Error::Tpm`] for any other refusal.
pub fn open(
    tpm: &mut Tpm,
    parent: &StorageParent,
    kept: &Kept,
    password: &SecretBox<str>,
) -> Result<Key, Error> {
    check(tpm, parent, &kept.pair)?;
    let derived = kept
        .header()
        .derive(password)
        .map_err(|why| Error::Underived(why.to_string()))?;
    let half = tpm.unseal(
        parent.handle(),
        &kept.pair,
        &[Step::AuthValue],
        Some(authorisation(&derived)?.expose_secret()),
    )?;
    kept.record
        .open(&wrapping(&derived, half.expose_secret())?)
        .map_err(|_| {
            Error::NotAPersonsKey(
                "its record does not open with what the TPM opened: it was changed, or is \
                 another person's"
                    .to_owned(),
            )
        })
}

/// The name of the record of the person `uid` under `naming`, the
/// machine's naming key: HMAC-SHA-256 of `atomos person record name ` and the user id in
/// decimal, in lower-case hexadecimal -- the same for one person on one
/// machine, and telling nobody without this TPM whose it is.
///
/// # Errors
///
/// [`Error::Underived`] where the MAC could not be made.
pub fn record_name(naming: &Key, uid: u32) -> Result<String, Error> {
    let key = mac::Key::new(naming).map_err(|why| Error::Underived(why.to_string()))?;
    let named: [u8; mac::LENGTH] = key
        .sign(format!("{NAMED}{uid}").as_bytes())
        .map_err(|why| Error::Underived(why.to_string()))?;
    Ok(atomos_hexadecimal::encode(named))
}

/// `naming`, the machine's naming key -- made once, by [`new_key`] --,
/// sealed by `tpm` under `parent` to [`naming_sealing`] with an empty
/// authorization value: its object as it is kept.
///
/// # Errors
///
/// As [`seal`].
pub fn names(tpm: &mut Tpm, parent: &StorageParent, naming: &Key) -> Result<Names, Error> {
    crate::vault::agreed(policy(), tpm.trial(parent.handle(), &[Trial::AuthValue])?)?;
    let pair = tpm.seal(
        parent.handle(),
        &naming_sealing(),
        naming.expose_secret(),
        None,
    )?;
    Ok(Names { pair })
}

/// The naming key `names` holds, opened by `tpm` under `parent` with the
/// empty authorization value it was sealed with, once its object is held
/// to the naming key's ([`check_names`]): `noDA`, so that a TPM in lockout
/// opens it too.
///
/// # Errors
///
/// As [`open`]: `Foreign` where its object is not this TPM's;
/// [`Error::NotAPersonsKey`] for an object atomos does not seal so -- a
/// naming key sealed under the TPM's dictionary-attack protection among
/// them, which no version reads (no compatibility before 1.0) --, or a
/// secret of another length.
pub fn naming(tpm: &mut Tpm, parent: &StorageParent, names: &Names) -> Result<Key, Error> {
    check_names(tpm, parent, &names.pair)?;
    let opened = tpm.unseal(parent.handle(), &names.pair, &[Step::AuthValue], None)?;
    let opened = opened.expose_secret();
    let opened = <&[u8; KEY]>::try_from(opened).map_err(|_| missized(opened.len()))?;
    // Copied in secret memory, never on the stack or in ordinary memory.
    Ok(SecretBox::init_with_mut(|key: &mut [u8; KEY]| {
        key.copy_from_slice(opened);
    }))
}

/// `pair` held to a person's record's object: loaded under `parent` -- so
/// made by this TPM under it --, a sealed data object, its attributes
/// exactly [`ATTRIBUTES`] and its policy [`policy`]. Asked before the TPM
/// is asked to open it, so that an object planted with `noDA` -- whose
/// failures the TPM would not count -- is never tried.
///
/// # Errors
///
/// [`Error::Tpm`] where it does not load -- with `Foreign` where it is not
/// this TPM's; [`Error::NotAPersonsKey`] naming what differs.
pub fn check(tpm: &mut Tpm, parent: &StorageParent, pair: &KeyPair) -> Result<(), Error> {
    held(&tpm.loaded(parent.handle(), pair)?, ATTRIBUTES)
}

/// `pair` held to the machine's naming key's object, as [`check`] holds a
/// record's: its attributes exactly [`NAMES_ATTRIBUTES`].
///
/// # Errors
///
/// As [`check`].
pub fn check_names(tpm: &mut Tpm, parent: &StorageParent, pair: &KeyPair) -> Result<(), Error> {
    held(&tpm.loaded(parent.handle(), pair)?, NAMES_ATTRIBUTES)
}

/// `loaded`, the public area an object loaded with, held to a sealed data
/// object of `attributes` and the policy of [`policy`].
fn held(loaded: &ObjectPublic, attributes: u32) -> Result<(), Error> {
    if loaded.kind != Kind::Other(KEYED_HASH) {
        return Err(Error::NotAPersonsKey(format!(
            "its object is a {:?} object, not a sealed data object",
            loaded.kind
        )));
    }
    if loaded.attributes != attributes {
        return Err(Error::NotAPersonsKey(format!(
            "its object's attributes are {:#010x}, not {attributes:#010x}",
            loaded.attributes
        )));
    }
    if loaded.policy != policy() {
        return Err(Error::NotAPersonsKey(format!(
            "its object's policy is {}, not TPM2_PolicyAuthValue's {}",
            atomos_hexadecimal::encode(&loaded.policy),
            atomos_hexadecimal::encode(policy())
        )));
    }
    Ok(())
}

/// The TPM object's authorization value `derived`, the key the password
/// gives, gives.
fn authorisation(derived: &Key) -> Result<Key, Error> {
    derived_under(derived.expose_secret(), AUTHORISATION)
}

/// The key R is sealed under: `derived`, the key the password gives,
/// followed by `secret`, what the TPM keeps, under [`WRAPPING`].
fn wrapping(derived: &Key, secret: &[u8]) -> Result<Key, Error> {
    let secret = <&[u8; KEY]>::try_from(secret).map_err(|_| missized(secret.len()))?;
    // Side by side in secret memory of their own, never on the stack or in
    // ordinary memory.
    let both = SecretBox::init_with_mut(|both: &mut [u8; 2 * KEY]| {
        let (first, second) = both.split_at_mut(KEY);
        first.copy_from_slice(derived.expose_secret());
        second.copy_from_slice(secret);
    });
    derived_under(both.expose_secret(), WRAPPING)
}

/// That the TPM's secret is `length` bytes, where one this module seals is
/// a key's: an object made elsewhere.
fn missized(length: usize) -> Error {
    Error::NotAPersonsKey(format!(
        "the secret its object holds is {length} bytes, where a person's record's is {KEY}"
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
        ATTRIBUTES, HOME_KEY, Kept, MOST_RECORDS, Manifest, NAMES_ATTRIBUTES, Names, STORE_KEY,
        authorisation, derived_under, held, keys, naming_sealing, new_key, policy, record_digest,
        record_name, sealing, wrapping,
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

    /// A record of the halves `public` and `private`, R sealed under sevens
    /// after a header at the floor.
    fn kept(public: &[u8], private: &[u8]) -> Kept {
        let header = Header::salted(Cost::FLOOR, &[7; SALT]).expect("a salt");
        let key = |byte: u8| SecretBox::new(Box::new([byte; KEY]));
        Kept {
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
            atomos_hexadecimal::encode(policy()),
            "8fcd2169ab92694e0c633f1ab772842b8241bbc20288981fc7ac1eddc1fddb0e"
        );
        assert_eq!(ATTRIBUTES, 0x0000_0092);
        assert_eq!(sealing().attributes, ATTRIBUTES);
        assert_eq!(sealing().policy, policy());
        // A new key is the generator's: 32 bytes, another each time.
        let (one, two) = (new_key().expect("a key"), new_key().expect("a key"));
        assert_ne!(one.expose_secret(), two.expose_secret());
        assert_eq!(ATTRIBUTES & atomos_cryptography::tpm::attribute::NO_DA, 0);
        // The naming key's: the same policy, and noDA beside a record's.
        assert_eq!(NAMES_ATTRIBUTES, 0x0000_0492);
        assert_eq!(naming_sealing().attributes, NAMES_ATTRIBUTES);
        assert_eq!(naming_sealing().policy, policy());
    }

    /// Verifies: REQ-SECRETS-79. Technique: partition. Oracle: specification.
    ///
    /// An object is a person's record's only as a sealed data object of
    /// exactly its attributes and its policy: `noDA` added, another kind and
    /// another policy are each refused, naming what differs.
    #[test]
    fn an_object_of_another_kind_attributes_or_policy_is_no_record_s() {
        let object = |kind, attributes, policy| ObjectPublic {
            kind,
            attributes,
            policy: Vec::from(policy),
            name: vec![1; 34],
        };
        assert_eq!(
            held(&object(Kind::Other(8), ATTRIBUTES, policy()), ATTRIBUTES),
            Ok(())
        );
        let no_da = ATTRIBUTES | atomos_cryptography::tpm::attribute::NO_DA;
        // The naming key's object is noDA, and held to it alone: a naming
        // key under the protection is refused, a record's object as well.
        assert_eq!(
            held(&object(Kind::Other(8), no_da, policy()), NAMES_ATTRIBUTES),
            Ok(())
        );
        assert!(matches!(
            held(&object(Kind::Other(8), ATTRIBUTES, policy()), NAMES_ATTRIBUTES),
            Err(Error::NotAPersonsKey(what)) if what.contains("are 0x00000092, not 0x00000492")
        ));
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
                matches!(held(&planted, ATTRIBUTES), Err(Error::NotAPersonsKey(what)) if what.contains(said)),
                "{said}"
            );
        }
    }

    /// Verifies: REQ-SECRETS-79. Technique: partition, boundary. Oracle: specification.
    ///
    /// A record reads back as it was written -- its first line, the
    /// password's wrap named on the second --, and a text that is no
    /// record is refused, saying what is wrong: a further wrap after the
    /// password's among it, which this version does not read.
    #[test]
    fn a_record_reads_as_it_was_written_and_anything_else_is_refused() {
        let key = kept(b"public", b"private");
        let written = key.written();
        assert!(written.starts_with(
            "atomos person record\nwrap password\nAAZwdWJsaWM\nAAdwcml2YXRl\n$argon2id$"
        ));
        assert_eq!(Kept::read(&written), Ok(key.clone()));
        assert_eq!(format!("{key:?}"), format!("Kept({})", key.header()));
        let record = key.record.written();
        let head = "atomos person record\nwrap password";
        for (text, said) in [
            ("atomos vault\n".to_owned(), "first line"),
            (
                "atomos person record\nwrap recovery\n".to_owned(),
                "second line is not \"wrap password\"",
            ),
            (format!("{head}\nnot base64!\n"), "public area is no base64"),
            (
                format!("{head}\nAAZwdWJsaWM\nnot base64!\n"),
                "private part is no base64",
            ),
            (
                format!("{head}\nAAZwdWJsaWM\n"),
                "private part is no length",
            ),
            (
                format!("{head}\nAAdwdWJsaWM\nAAdwcml2YXRl\n{record}"),
                "public area is no length",
            ),
            (
                format!("{head}\nAAZwdWJsaWM\nAAA\n{record}"),
                "private part is no length",
            ),
            (
                format!("{head}\nAAZwdWJsaWM\nAAdwcml2YXRl\n"),
                "no line of a sealed key",
            ),
            (
                format!("{written}wrap recovery\n"),
                "more after the password's wrap",
            ),
            ("A".repeat(Kept::LARGEST + 1), "longer than"),
        ] {
            assert!(
                matches!(Kept::read(&text), Err(Error::NotAPersonsKey(what)) if what.contains(said)),
                "{text:?}: {said}"
            );
        }
    }

    /// Verifies: REQ-SECRETS-79. Technique: partition, boundary. Oracle: specification.
    ///
    /// The naming key's file reads back as it was written, and a text that
    /// is not one is refused, saying what is wrong.
    #[test]
    fn the_naming_key_s_file_reads_as_it_was_written_and_anything_else_is_refused() {
        let names = Names {
            pair: KeyPair {
                public: framed(b"public"),
                wrapped: framed(b"private"),
            },
        };
        let written = names.written();
        assert_eq!(written, "atomos person names\nAAZwdWJsaWM\nAAdwcml2YXRl\n");
        assert_eq!(Names::read(&written), Ok(names));
        for (text, said) in [
            ("atomos person record\n".to_owned(), "first line"),
            (
                "atomos person names\nAAZwdWJsaWM\n".to_owned(),
                "private part is no length",
            ),
            (format!("{written}more\n"), "does not end after its object"),
            ("A".repeat(Names::LARGEST + 1), "longer than"),
        ] {
            assert!(
                matches!(Names::read(&text), Err(Error::NotAPersonsKey(what)) if what.contains(said)),
                "{text:?}: {said}"
            );
        }
    }

    /// Verifies: REQ-SECRETS-79. Technique: partition. Oracle: reference.
    ///
    /// The key R is sealed under is HKDF-SHA256 of the password's key and
    /// the TPM's secret side by side, under its label: OpenSSL's own
    /// command line, independent of this code, `openssl kdf -keylen 32
    /// -kdfopt digest:SHA256 -kdfopt hexkey:<32 bytes of 0x07, then 32 of
    /// 0x09> -kdfopt info:'atomos person record wrapping' -kdfopt
    /// mode:EXTRACT_AND_EXPAND HKDF`.
    #[test]
    fn the_wrapping_key_is_hkdf_of_the_password_s_key_and_the_tpm_s_secret() {
        let derived = SecretBox::new(Box::new([7; KEY]));
        let key = wrapping(&derived, &[9; KEY]).expect("derived");
        assert_eq!(
            atomos_hexadecimal::encode(key.expose_secret()),
            "38510e022f3d29484f673c938c1cb0d870781537055e9a4d7885df079d054825"
        );
        // The object's authorization value: the same derivation of the
        // password's key alone under its own label, `info:'atomos person
        // record authorisation'` and `hexkey:` the 32 bytes of 0x07.
        assert_eq!(
            atomos_hexadecimal::encode(authorisation(&derived).expect("derived").expose_secret()),
            "706c96bd55a54173caa7ce0068c206a86750507b83a80813583b1d769552ade5"
        );
        // A secret of another length is no record's, refused before
        // anything is derived.
        assert!(matches!(
            wrapping(&derived, &[9; KEY - 1]),
            Err(Error::NotAPersonsKey(what)) if what.contains("is 31 bytes, where a person's record's is 32")
        ));
    }

    /// Verifies: REQ-SECRETS-79. Technique: partition. Oracle: reference.
    ///
    /// S and K are HKDF-SHA256 of R under their own labels -- OpenSSL's
    /// command line as above, `hexkey:` 32 bytes of 0x05, `info:'atomos
    /// person store key'` and `info:'atomos person home key'` --; they
    /// differ, and neither is the other's derivation under either label:
    /// a store key computed from K, as decision 0316 had it before
    /// D-20261230-0108-4 -- the breaker -- is red here.
    #[test]
    fn the_store_key_and_the_home_key_derive_from_r_and_neither_from_the_other() {
        let keys = keys(&SecretBox::new(Box::new([5; KEY]))).expect("derived");
        let (store, home) = (keys.store.expose_secret(), keys.home.expose_secret());
        assert_eq!(
            atomos_hexadecimal::encode(store),
            "dd71c2ab626e1045045bc13e0d52704eedd408c0d60bc9eff35753ffb8a4acba"
        );
        assert_eq!(
            atomos_hexadecimal::encode(home),
            "0abe1ddf9f2ec8225fb261d833bdcbbc6ac5f25d46911eec4e8c53be0fe189c6"
        );
        assert_ne!(store, home);
        for label in [STORE_KEY, HOME_KEY] {
            let of_home = derived_under(home, label).expect("derived");
            let of_store = derived_under(store, label).expect("derived");
            assert_ne!(of_home.expose_secret(), store, "{label:?}");
            assert_ne!(of_store.expose_secret(), home, "{label:?}");
        }
    }

    /// Verifies: REQ-SECRETS-79. Technique: partition. Oracle: reference.
    ///
    /// A record's name is HMAC-SHA-256 of "atomos person record name " and
    /// the user id under the naming key, in hexadecimal: OpenSSL's own
    /// `printf 'atomos person record name 1000' | openssl dgst -sha256 -mac
    /// HMAC -macopt hexkey:<32 bytes of 0x03>`; another person's is
    /// another, and neither holds their user id.
    #[test]
    fn a_record_s_name_is_the_mac_of_the_user_id_under_the_naming_key() {
        let naming = SecretBox::new(Box::new([3; KEY]));
        let named = record_name(&naming, 1000).expect("named");
        assert_eq!(
            named,
            "cf1b36fe43b5d42076aed5f7e3ddc6b3a3a8443c870969de6498c2ace93ece8e"
        );
        assert_eq!(
            record_name(&naming, 1001).expect("named"),
            "86560722568b9aa0e789f37449745b9ce983c57bfae148c85bfa786d910d5494"
        );
        assert!(!named.contains("1000"));
    }

    /// The records' key of these tests.
    fn records_key(byte: u8) -> atomos_secret::Key {
        SecretBox::new(Box::new([byte; KEY]))
    }

    /// A manifest anchored at 41 of two records: one kept, one whose first
    /// record is under way.
    fn two_records() -> Manifest {
        let name = |byte: u8| atomos_hexadecimal::encode([byte; 32]);
        Manifest {
            anchored: Some(41),
            records: [
                (name(1), vec![Some(record_digest("first\n"))]),
                (name(2), vec![None, Some(record_digest("second\n"))]),
            ]
            .into_iter()
            .collect(),
        }
    }

    /// Verifies: REQ-VAULT-363. Technique: partition -- a record's file
    /// against its entry: listed and of its digest, of the other state a
    /// change under way lists, of another digest (a copy put back, one
    /// moved under another's name), absent where none is listed, present
    /// where none is. Oracle: specification (decision 0316 as amended
    /// 2026-12-31).
    #[test]
    fn a_manifest_takes_a_record_only_in_a_state_it_lists() {
        let manifest = two_records();
        let (first, second, third) = (
            atomos_hexadecimal::encode([1; 32]),
            atomos_hexadecimal::encode([2; 32]),
            atomos_hexadecimal::encode([3; 32]),
        );
        assert!(manifest.takes(&first, Some(record_digest("first\n"))));
        assert!(!manifest.takes(&first, Some(record_digest("first, before\n"))));
        assert!(!manifest.takes(&first, None), "a listed record taken away");
        // A change under way: either side of it.
        assert!(manifest.takes(&second, None));
        assert!(manifest.takes(&second, Some(record_digest("second\n"))));
        // The first record under another's name.
        assert!(!manifest.takes(&second, Some(record_digest("first\n"))));
        // Not listed: taken only where there is none.
        assert!(manifest.takes(&third, None));
        assert!(!manifest.takes(&third, Some(record_digest("planted\n"))));
    }

    /// Verifies: REQ-VAULT-363. Technique: partition -- the manifest as
    /// written, and each of its lines changed in turn, the MAC under
    /// another key. Oracle: specification: nothing of a manifest is
    /// believed before its MAC under the records' key, and a line changed
    /// by hand is refused for it.
    #[test]
    fn a_manifest_reads_as_it_was_written_under_its_key_and_changed_it_is_refused() {
        let key = records_key(5);
        let manifest = two_records();
        let written = manifest.written(&key).expect("written");
        assert_eq!(Manifest::read(&written, &key), Ok(manifest));
        assert!(written.starts_with("atomos person manifest\nanchored 41\nrecord "));
        let refused = |result: Result<Manifest, Error>, word: &str| matches!(result, Err(Error::NotAPersonsKey(what)) if what.contains(word));
        assert!(refused(Manifest::read(&written, &records_key(6)), "MAC"));
        for (from, to) in [
            ("anchored 41", "anchored 42"),
            ("anchored 41\n", ""),
            ("record ", "recorded "),
            (" none ", " "),
        ] {
            let changed = written.replacen(from, to, 1);
            assert!(
                refused(Manifest::read(&changed, &key), "MAC"),
                "{from:?} changed to {to:?}"
            );
        }
        // Its last line no MAC's: refused before any MAC is made.
        let untagged = written.replacen("\nmac ", "\ntag ", 1);
        assert!(refused(
            Manifest::read(&untagged, &key),
            "does not end with its MAC's line"
        ));
        // Never anchored: no line of it.
        let unanchored = Manifest::default();
        let written = unanchored.written(&key).expect("written");
        assert_eq!(written.lines().count(), 2);
        assert_eq!(Manifest::read(&written, &key), Ok(unanchored));
    }

    /// Verifies: REQ-VAULT-363. Technique: partition and boundary -- each
    /// line's shape the MAC covers: no MAC, another first line, an anchor
    /// that is no count, a line no record's, a name no naming key gives, a
    /// state no digest, none or three states, two the same, a record twice,
    /// one record past the most. Oracle: specification: whatever the key
    /// signed, a reader takes only a manifest of its shape.
    #[test]
    fn a_manifest_of_another_shape_is_refused_whatever_its_mac() {
        use std::fmt::Write as _;
        let key = records_key(5);
        let signed = |lines: &str| {
            format!(
                "{lines}mac {}\n",
                atomos_hexadecimal::encode(super::manifest_mac(&key, lines).expect("a MAC"))
            )
        };
        // Letters among its digits, so that its upper case is another text.
        let name = atomos_hexadecimal::encode([0xab; 32]);
        let digest = atomos_hexadecimal::encode([9; 32]);
        for (lines, says) in [
            ("atomos person manifest\n".to_owned(), None),
            ("atomos person manifests\n".to_owned(), Some("begin")),
            (
                "atomos person manifest\nanchored -1\n".to_owned(),
                Some("no count"),
            ),
            (
                "atomos person manifest\nanchored 1 \n".to_owned(),
                Some("no count"),
            ),
            (
                "atomos person manifest\nanchored 18446744073709551616\n".to_owned(),
                Some("no count"),
            ),
            (
                "atomos person manifest\nrecords x\n".to_owned(),
                Some("no record's"),
            ),
            (
                format!("atomos person manifest\nrecord {}\n", &name[1..]),
                Some("no naming key"),
            ),
            (
                format!("atomos person manifest\nrecord {}\n", name.to_uppercase()),
                Some("no naming key"),
            ),
            (
                format!("atomos person manifest\nrecord {name} {}\n", &digest[1..]),
                Some("a state"),
            ),
            (
                format!("atomos person manifest\nrecord {name}\n"),
                Some("0 states"),
            ),
            (
                format!("atomos person manifest\nrecord {name} none none\n"),
                Some("2 states"),
            ),
            (
                format!("atomos person manifest\nrecord {name} none {digest} {digest}\n"),
                Some("3 states"),
            ),
            (
                format!("atomos person manifest\nrecord {name} {digest}\nrecord {name} none\n"),
                Some("twice"),
            ),
        ] {
            let read = Manifest::read(&signed(&lines), &key);
            match says {
                None => assert!(read.is_ok(), "{lines:?}: {read:?}"),
                Some(says) => assert!(
                    matches!(&read, Err(Error::NotAPersonsKey(what)) if what.contains(says)),
                    "{lines:?}: {read:?}"
                ),
            }
        }
        // No MAC's line at all, or not at the end.
        for text in [
            "atomos person manifest\n",
            "",
            "mac 00\n",
            "atomos person manifest",
        ] {
            assert!(Manifest::read(text, &key).is_err(), "{text:?}");
        }
        // The most records, and one more.
        let mut most = String::from("atomos person manifest\n");
        for index in 0..=MOST_RECORDS {
            let mut named = [0u8; 32];
            named[..8].copy_from_slice(&u64::try_from(index).expect("few").to_be_bytes());
            let _ = writeln!(most, "record {} none", atomos_hexadecimal::encode(named));
            if index + 1 == MOST_RECORDS {
                assert_eq!(
                    Manifest::read(&signed(&most), &key).map(|read| read.records.len()),
                    Ok(MOST_RECORDS)
                );
            }
        }
        assert!(matches!(
            Manifest::read(&signed(&most), &key),
            Err(Error::NotAPersonsKey(what)) if what.contains("more than")
        ));
        assert!(matches!(
            Manifest::read(&"x".repeat(Manifest::LARGEST + 1), &key),
            Err(Error::NotAPersonsKey(what)) if what.contains("longer")
        ));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-SECRETS-79. Technique: property. Oracle: relation.
        ///
        /// Any halves of a TPM object's length: the record written reads
        /// back as itself, as the naming key's file does.
        #[test]
        fn what_is_written_is_what_is_read(
            public in prop::collection::vec(any::<u8>(), 1..=crate::key::LARGEST_HALF),
            private in prop::collection::vec(any::<u8>(), 1..=crate::key::LARGEST_HALF),
        ) {
            let key = kept(&public, &private);
            let written = key.written();
            prop_assert!(written.len() <= Kept::LARGEST);
            prop_assert_eq!(Kept::read(&written), Ok(key));
            let names = Names { pair: KeyPair { public: framed(&public), wrapped: framed(&private) } };
            let written = names.written();
            prop_assert!(written.len() <= Names::LARGEST);
            prop_assert_eq!(Names::read(&written), Ok(names));
        }

        /// Verifies: REQ-VAULT-363. Technique: property. Oracle: relation.
        ///
        /// Any manifest of its shape -- an anchor or none, records of one
        /// or two states apart -- written under a key reads back as itself
        /// under that key, within its largest.
        #[test]
        fn a_manifest_written_is_the_manifest_read(
            anchored in proptest::option::of(any::<u64>()),
            records in prop::collection::btree_map(
                any::<[u8; 32]>().prop_map(atomos_hexadecimal::encode),
                prop_oneof![
                    proptest::option::of(any::<[u8; 32]>()).prop_map(|state| vec![state]),
                    (proptest::option::of(any::<[u8; 32]>()), any::<[u8; 32]>())
                        .prop_filter("two apart", |(before, after)| *before != Some(*after))
                        .prop_map(|(before, after)| vec![before, Some(after)]),
                ],
                0..8,
            ),
        ) {
            let manifest = Manifest { anchored, records };
            let key = records_key(3);
            let written = manifest.written(&key).expect("written");
            prop_assert!(written.len() <= Manifest::LARGEST);
            prop_assert_eq!(Manifest::read(&written, &key), Ok(manifest));
        }

        /// Verifies: REQ-VAULT-363. Technique: property (robustness).
        /// Oracle: crash freedom: any text is read or refused.
        #[test]
        fn any_text_is_read_as_a_manifest_or_refused(text in ".{0,400}") {
            let _: Result<Manifest, Error> = Manifest::read(&text, &records_key(3));
        }
    }
}
