// SPDX-License-Identifier: Apache-2.0

//! The project's one recovery key (Q-384): made by `atomos init`, written
//! down by a person to keep on paper, never split and never kept in the
//! vault -- yet a recipient of it, so that the vault still opens with every
//! administrator gone, and an admitter, so that a new administrator can be
//! admitted by it. Every admission it signs is recorded in the project's
//! file, signed by the key ([`RecoveryUse`]). A read with it is recorded
//! nowhere: the vault ([`crate::project::Vault::open`]) and a device's
//! escrowed key ([`crate::Escrow`]) open with it offline, reading no clock
//! and writing nothing, so that the paper's custody is the one wall.
//!
//! The key is an Ed25519 key like an administrator's, so that it signs as
//! one does -- OpenSSH's `SSHSIG` -- and the vault is encrypted to it as to
//! one ([`super::recipient`]). What is new is how its private half is kept:
//! not in a file under a passphrase but **on paper**, as the words of a
//! recovery code of `atomos-recovery`, the one engine of every recovery
//! code: 27 words of BIP-39's English list in nine rows of three, three of
//! them Reed-Solomon check words bound to the code's kind, which find any
//! three wrong words or correct one and name it. The key is the code's
//! Ed25519 seed for the project, derived by the engine under the label of
//! its kind and the scope the project's `recovery` block records -- the
//! project's name when the key was made, signed with it, so that a project
//! renamed later reads the same paper as the same key. The code is made,
//! shown and read by the engine alone, its key derived only once the words
//! were typed back from the paper ([`RecoveryKey::committed`]), and this
//! module turns its seed into the key.
//!
//! Why the key is written in words is argued in [decision
//! 0060](../../../../docs/decisions/0060-the-administrators-keys.md), as
//! amended on 2026-12-24.

// What a read with the paper reaches, and that nobody sees it, is said as
// the product does it today (attack-r61-1); where the answer to attack-r61
// D1 changes what the paper reaches, the block that builds it rewrites this.

use atomos_cryptography::identity::Identity;
use atomos_recovery::{
    Code, Committed, Construction, Correction, KeyName, ProjectRecoveryKey, Scope, read,
};
use atomos_secret::Key;

use super::{ADMISSION, Administrator, Appointment, Day, Error, PrivateKey, PublicKey, Signature};

/// The namespace an administrator's signature over a recovery key is made
/// for: the administrator who made it vouching for it, as the first
/// administrator does for the key at `atomos init`.
pub const RECOVERY_KEY: &str = "atomos-recovery-key";

/// The namespace the recovery key's own signature over a use of it is made
/// for: the record that it was used, which no admission, renewal or commit
/// is.
pub const RECOVERY_USE: &str = "atomos-recovery-use";

/// The namespace an administrator's signature over a replacement of the
/// recovery key is made for: the old key and the new, and the uses the old
/// one made, which nothing else it signs is taken for after.
pub const RECOVERY_ROTATION: &str = "atomos-recovery-rotation";

/// The namespace an administrator's signature confirming a use of the
/// recovery key is made for: their word that the use is known, and why it
/// is right.
pub const RECOVERY_CONFIRMATION: &str = "atomos-recovery-confirmation";

/// The namespace an administrator's signature over a print of the
/// emergency sheet is made for: the act of printing the paper the recovery
/// key's words are written on, and what the paper says of the project.
pub const RECOVERY_SHEET: &str = "atomos-recovery-sheet";

/// The project's recovery key as an image carries its public half
/// (`etc/atomos/recovery`): a line, the key as OpenSSH writes it, after
/// lines beginning with `#` -- lines separated by `\n` alone. The one
/// reader of that file: the updater's, and the installation's, which
/// escrows a device's key to it (D-20261224-0120).
#[must_use]
pub fn carried(text: &str) -> Option<PublicKey> {
    let mut keys = text
        .split('\n')
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let (Some(written), None) = (keys.next(), keys.next()) else {
        return None;
    };
    PublicKey::read(written)
        .ok()
        .filter(|key| key.to_string() == written)
}

/// The recovery key, open: what its words make, signs and opens the vault
/// -- and the identity its words make by the one construction of every
/// seed-held identity (roadmap M4.19): its composite signer and its HPKE
/// recipient, which the records take as their uses move to them (M4.18,
/// M4.20).
#[derive(Debug, Clone)]
pub struct RecoveryKey {
    /// The key, an administrator's kind.
    key: PrivateKey,
    /// Every key of its identity.
    identity: std::sync::Arc<Identity>,
}

/// The recovery key read from the words typed: the key, and what the
/// person is told of their paper -- the one word corrected, where one was.
#[derive(Debug)]
pub struct Typed {
    /// The key.
    pub key: RecoveryKey,
    /// The word the reader corrected, said as "word 14 is probably
    /// 'alarm'; correct your paper too" -- its `Debug` names the place
    /// alone.
    pub corrected: Option<Correction>,
}

impl RecoveryKey {
    /// The key the code `committed` makes for `scope` -- the scope its
    /// record is to say: a code typed back from its paper, and no other,
    /// makes a key the project's file and vault are given.
    ///
    /// # Errors
    ///
    /// [`Error::Words`] for a scope that is no name, [`Error::Underived`]
    /// where the seed cannot be derived, and [`Error::Unusable`] where it
    /// cannot be made a key.
    pub fn committed(
        committed: &Committed<ProjectRecoveryKey>,
        scope: &str,
    ) -> Result<Self, Error> {
        Self::of(committed.code(), &scope_of(scope)?)
    }

    /// The key `code` makes for the scope `scope`.
    fn of(code: &Code<ProjectRecoveryKey>, scope: &Scope) -> Result<Self, Error> {
        let seed = code.seed(scope, Self::KEY)?;
        let identity =
            Identity::from_seed(&code.seed(scope, KeyName::Identity)?).map_err(|unmade| {
                Error::Unusable {
                    what: atomos_error::said(&unmade),
                }
            })?;
        Ok(Self {
            key: PrivateKey::from_seed(seed.expose_secret())?,
            identity: std::sync::Arc::new(identity),
        })
    }

    /// The key whose words are `typed` -- as the paper shows them, in any
    /// case and spacing, with its numbers or without -- for `scope`, the
    /// scope the project's file records beside `listed`: read by the engine
    /// and verified against `listed`.
    ///
    /// # Errors
    ///
    /// [`Error::Words`], saying what about the words is not the project's
    /// recovery key: a word at its place, a check that does not hold, a
    /// code of another kind or of another project.
    pub fn read(typed: &str, scope: &str, listed: &PublicKey) -> Result<Typed, Error> {
        let words = |why: String| Error::Words { why };
        let reading =
            read::<ProjectRecoveryKey>(typed, None).map_err(|why| words(why.to_string()))?;
        let corrected = reading.corrected().cloned();
        let scope = scope_of(scope)?;
        let verified = reading
            .verified::<Self>(&scope, listed)
            .map_err(|why| words(atomos_error::said(&why)))?;
        Ok(Typed {
            key: Self::of(verified.code(), &scope)?,
            corrected,
        })
    }

    /// The key itself: what signs and opens the vault.
    #[must_use]
    pub fn key(&self) -> &PrivateKey {
        &self.key
    }

    /// Every key of its identity: its composite signer, its HPKE recipient
    /// and its SSH login key, made of its words under the project's scope.
    #[must_use]
    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// Its public half, as the project's file lists it.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where OpenSSL cannot say it.
    pub fn public(&self) -> Result<PublicKey, Error> {
        self.key.public()
    }
}

/// The key of a recovery code's seed: today's Ed25519 key (RFC 8032), its
/// seed the one the engine derives under [`KeyName::SshEd25519`].
impl Construction for RecoveryKey {
    const KEY: KeyName = KeyName::SshEd25519;
    type Public = PublicKey;
    type Error = Error;

    fn public(seed: &Key) -> Result<PublicKey, Error> {
        PrivateKey::from_seed(seed.expose_secret())?.public()
    }
}

/// `scope`, as a recovery code's scope.
fn scope_of(scope: &str) -> Result<Scope, Error> {
    Scope::named(scope).map_err(|why| Error::Words {
        why: why.to_string(),
    })
}

/// The recovery key, as the project's file lists it: a record of what the
/// file says, checked there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovery {
    /// Its public key.
    pub key: PublicKey,
    /// The day it was made: it admits and opens from then, and never
    /// expires -- a key kept in a safe is not one a person renews.
    pub created: Day,
    /// The scope its key is derived for: the project's name the day it was
    /// made, kept, so that renaming the project changes no key.
    pub scope: String,
}

impl Recovery {
    /// `scope`, held to what a recovery key is derived for: a name, on one
    /// line.
    ///
    /// # Errors
    ///
    /// [`Error::Words`] where it is empty or holds a control character.
    pub fn scoped(scope: &str) -> Result<&str, Error> {
        scope_of(scope).map(|_| scope)
    }

    /// What an administrator's signature vouching for the key is over: its
    /// key, its day and its scope, one a line.
    #[must_use]
    pub fn statement(&self) -> Vec<u8> {
        format!(
            "atomos recovery key\nkey: {}\ncreated: {}\nscope: {}\n",
            self.key, self.created, self.scope
        )
        .into_bytes()
    }

    /// This key vouched for by the holder of `key`, an administrator: their
    /// signature over [`Self::statement`], for [`RECOVERY_KEY`].
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where the key cannot sign.
    pub fn made_by(&self, key: &PrivateKey) -> Result<Signature, Error> {
        Signature::made(key, RECOVERY_KEY, &self.statement())
    }

    /// Whether `signature` vouches for this key, made by `administrator`:
    /// their key's, over this record, on a day their key signed on -- the
    /// day the recovery key was made or their key's first, whichever is
    /// later, as an admission is held.
    ///
    /// # Errors
    ///
    /// [`Error::Signer`] where another key made it, [`Error::Signature`]
    /// where it is over something else, [`Error::Expired`] where the
    /// administrator's key did not sign then.
    pub fn is_made(
        &self,
        signature: &Signature,
        administrator: &Administrator,
    ) -> Result<(), Error> {
        administrators(
            signature,
            administrator,
            (RECOVERY_KEY, &self.statement()),
            self.created,
        )
    }

    /// Whether `signature` admits `entry` to `appointment`, made by this
    /// key: over the entry and the appointment, for [`ADMISSION`], as an
    /// administrator's admission is -- the key good for a year at most, as
    /// every administrator's.
    ///
    /// # Errors
    ///
    /// [`Error::Unbounded`] for an entry good longer than a key is,
    /// [`Error::Signer`] where another key made it, [`Error::Signature`]
    /// where it is over something else.
    pub fn admits(
        &self,
        entry: &Administrator,
        appointment: &Appointment,
        signature: &Signature,
    ) -> Result<(), Error> {
        entry.bounded()?;
        if signature.signer() != &self.key {
            return Err(Error::Signer {
                fingerprint: signature.signer().fingerprint(),
            });
        }
        signature.verify(ADMISSION, &entry.admission(appointment))
    }
}

/// Whether `signature` is `administrator`'s, over `statement` for
/// `namespace`, made on a day their key signed on: `day` or their key's
/// first, whichever is later -- a key renewed signs again what it vouched
/// for, on its own first day.
fn administrators(
    signature: &Signature,
    administrator: &Administrator,
    (namespace, statement): (&str, &[u8]),
    day: Day,
) -> Result<(), Error> {
    if signature.signer() != &administrator.key {
        return Err(Error::Signer {
            fingerprint: signature.signer().fingerprint(),
        });
    }
    signature.verify(namespace, statement)?;
    administrator.signs_on(day.max(administrator.created))
}

/// One use of the recovery key, as the project's file records it: the day,
/// the administrator it admitted, their key's fingerprint, and the digest of
/// the admission it signed -- so that the record names that admission and
/// no other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryUse {
    /// The day it was used.
    pub on: Day,
    /// The administrator it admitted.
    pub admitted: String,
    /// Their key's fingerprint, `SHA256:…`.
    pub fingerprint: String,
    /// The admission's signature's [`Signature::digest`].
    pub admission: String,
}

impl RecoveryUse {
    /// What the recovery key's signature over the use is over: every field,
    /// one a line.
    #[must_use]
    pub fn statement(&self) -> Vec<u8> {
        format!(
            "atomos recovery use\n{}",
            String::from_utf8_lossy(&self.fields())
        )
        .into_bytes()
    }

    /// Its fields, one a line, as every statement about it says them.
    fn fields(&self) -> Vec<u8> {
        format!(
            "on: {}\nadmitted: {}\nfingerprint: {}\nadmission: {}\n",
            self.on, self.admitted, self.fingerprint, self.admission
        )
        .into_bytes()
    }

    /// The use, signed by the recovery key that was used, for
    /// [`RECOVERY_USE`].
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where the key cannot sign.
    pub fn signed_with(&self, key: &RecoveryKey) -> Result<Signature, Error> {
        Signature::made(key.key(), RECOVERY_USE, &self.statement())
    }

    /// Whether `signature` records this use, made by `recovery`: its key's,
    /// over this record, on a day it was there to be used on.
    ///
    /// # Errors
    ///
    /// [`Error::Signer`] where another key made it, [`Error::Signature`]
    /// where it is over something else or dated before the key was made.
    pub fn is_signed(&self, signature: &Signature, recovery: &Recovery) -> Result<(), Error> {
        if signature.signer() != &recovery.key {
            return Err(Error::Signer {
                fingerprint: signature.signer().fingerprint(),
            });
        }
        signature.verify(RECOVERY_USE, &self.statement())?;
        if self.on < recovery.created {
            return Err(Error::Signature {
                why: format!(
                    "it records a use on {}, before the recovery key was made, on {}",
                    self.on, recovery.created
                ),
            });
        }
        Ok(())
    }
}

/// The uses `uses` -- each record and the recovery key's signature over it,
/// oldest first -- as one digest, written as a fingerprint is: what a
/// replacement of the key covers, so that nothing the old key signs after
/// is taken for one of them.
#[must_use]
pub fn covered(uses: &[(RecoveryUse, Signature)]) -> String {
    let mut all = Vec::new();
    for (used, signature) in uses {
        all.extend(used.statement());
        all.extend(signature.to_string().into_bytes());
    }
    let digest = atomos_cryptography::digest::content(&all);
    format!(
        "SHA256:{}",
        atomos_cryptography::base64::encode_unpadded(&digest)
    )
}

/// A replacement of the recovery key, as an administrator signs it: the key
/// replaced and the key after, and the uses the replaced one made -- how
/// many of `recovery.used`, first to last, and their [`covered`] digest.
/// What the replaced key signs is taken only where it is one of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rotation {
    /// The key replaced.
    pub replaced: Recovery,
    /// The key after it, made the day the replaced one was replaced.
    pub by: Recovery,
    /// How many of the uses, from the first, stood when it was replaced.
    pub uses: usize,
    /// Their [`covered`] digest.
    pub covers: String,
}

impl Rotation {
    /// What the administrator's signature is over: every field, one a line
    /// -- the key replaced with the scope it was derived under, which the
    /// next key's own record does not say.
    #[must_use]
    pub fn statement(&self) -> Vec<u8> {
        format!(
            "atomos recovery rotation\nreplaced: {}\ncreated: {}\nscope: {}\nby: {}\non: {}\n\
             uses: {}\ncovers: {}\n",
            self.replaced.key,
            self.replaced.created,
            self.replaced.scope,
            self.by.key,
            self.by.created,
            self.uses,
            self.covers
        )
        .into_bytes()
    }

    /// This replacement signed by the holder of `key`, an administrator, for
    /// [`RECOVERY_ROTATION`].
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where the key cannot sign.
    pub fn signed_by(&self, key: &PrivateKey) -> Result<Signature, Error> {
        Signature::made(key, RECOVERY_ROTATION, &self.statement())
    }

    /// Whether `signature` is `administrator`'s over this replacement, made
    /// on a day their key signed on: the day of the key after, or their
    /// key's first.
    ///
    /// # Errors
    ///
    /// [`Error::Signer`] where another key made it, [`Error::Signature`]
    /// where it is over something else, [`Error::Expired`] where the
    /// administrator's key did not sign then.
    pub fn is_signed(
        &self,
        signature: &Signature,
        administrator: &Administrator,
    ) -> Result<(), Error> {
        administrators(
            signature,
            administrator,
            (RECOVERY_ROTATION, &self.statement()),
            self.by.created,
        )
    }
}

/// An administrator's confirmation of one use of the recovery key: the
/// use, and why it is right.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Confirmation {
    /// The use.
    pub used: RecoveryUse,
    /// Why it is right: one line.
    pub because: String,
}

impl Confirmation {
    /// What the administrator's signature is over: the use's fields, and the
    /// reason, one a line.
    #[must_use]
    pub fn statement(&self) -> Vec<u8> {
        format!(
            "atomos recovery confirmation\n{}because: {}\n",
            String::from_utf8_lossy(&self.used.fields()),
            self.because
        )
        .into_bytes()
    }

    /// This confirmation signed by the holder of `key`, an administrator,
    /// for [`RECOVERY_CONFIRMATION`].
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where the key cannot sign.
    pub fn signed_by(&self, key: &PrivateKey) -> Result<Signature, Error> {
        Signature::made(key, RECOVERY_CONFIRMATION, &self.statement())
    }

    /// Whether `signature` is `administrator`'s over this confirmation,
    /// made on a day their key signed on: the use's, or their key's first.
    ///
    /// # Errors
    ///
    /// [`Error::Signer`] where another key made it, [`Error::Signature`]
    /// where it is over something else, [`Error::Expired`] where the
    /// administrator's key did not sign then.
    pub fn is_signed(
        &self,
        signature: &Signature,
        administrator: &Administrator,
    ) -> Result<(), Error> {
        administrators(
            signature,
            administrator,
            (RECOVERY_CONFIRMATION, &self.statement()),
            self.used.on,
        )
    }
}

/// A print of the emergency sheet (roadmap M18.28): the paper of the
/// recovery key, its words written in by hand, and what it says of the
/// project that may change after -- the project's name and domain, and its
/// root's fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sheet {
    /// The recovery key's fingerprint, `SHA256:…`: the key it is the paper
    /// of.
    pub key: String,
    /// The day it was printed.
    pub on: Day,
    /// The project's name it says.
    pub name: String,
    /// The project's domain it says; none where the project named none.
    pub domain: Option<String>,
    /// The fingerprint of the project's root it says; none where the
    /// project had no root yet.
    pub root: Option<String>,
}

impl Sheet {
    /// What the administrator's signature is over: its fields, one a line,
    /// a field it lacks empty.
    #[must_use]
    pub fn statement(&self) -> Vec<u8> {
        format!(
            "atomos recovery sheet\nkey: {}\non: {}\nname: {}\ndomain: {}\nroot: {}\n",
            self.key,
            self.on,
            self.name,
            self.domain.as_deref().unwrap_or_default(),
            self.root.as_deref().unwrap_or_default()
        )
        .into_bytes()
    }

    /// This print signed by the holder of `key`, an administrator, for
    /// [`RECOVERY_SHEET`].
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where the key cannot sign.
    pub fn signed_by(&self, key: &PrivateKey) -> Result<Signature, Error> {
        Signature::made(key, RECOVERY_SHEET, &self.statement())
    }

    /// Whether `signature` is `administrator`'s over this print, made on a
    /// day their key signed on: the print's, or their key's first.
    ///
    /// # Errors
    ///
    /// [`Error::Signer`] where another key made it, [`Error::Signature`]
    /// where it is over something else, [`Error::Expired`] where the
    /// administrator's key did not sign then.
    pub fn is_signed(
        &self,
        signature: &Signature,
        administrator: &Administrator,
    ) -> Result<(), Error> {
        administrators(
            signature,
            administrator,
            (RECOVERY_SHEET, &self.statement()),
            self.on,
        )
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::Duration;

    use atomos_cryptography::identity::Identity;
    use atomos_recovery::{
        Ceremony, Committed, Event, KeyName, Language, Ledger, Outcome, ProjectRecoveryKey, Scope,
        Surface, Unrooted,
    };

    use super::{Confirmation, Recovery, RecoveryKey, RecoveryUse, Rotation, Sheet, covered};
    use crate::administrator::rights::Grants;
    use crate::administrator::{Administrator, Appointment, Error, PrivateKey, Signature};

    /// An owner's appointment.
    fn owner() -> Appointment {
        Appointment {
            mail: "bert@example.org".to_owned(),
            external: false,
            rights: Grants::full(),
        }
    }

    fn entry(name: &str, key: &PrivateKey, created: &str, expires: &str) -> Administrator {
        Administrator {
            name: name.to_owned(),
            key: key.public().expect("public"),
            created: created.parse().expect("a day"),
            expires: expires.parse().expect("a day"),
        }
    }

    /// A project's record that holds no recovery key yet.
    struct Unheld;

    impl Ledger<ProjectRecoveryKey> for Unheld {
        fn rooted(&self) -> bool {
            false
        }

        fn record(&mut self, _: Event<ProjectRecoveryKey>) {}
    }

    /// A new code for the project `office`, carried through its ceremony
    /// -- shown, written down, typed back -- and committed: the code, and
    /// its paper. The deposit's tests open the vault with it too.
    pub(crate) fn committed() -> (Committed<ProjectRecoveryKey>, String) {
        let first = Unrooted::of(&Unheld).expect("no key yet");
        let mut ceremony = Ceremony::begin(&first, Language::English).expect("randomness");
        ceremony.show(Duration::ZERO);
        let paper = ceremony
            .presentation(Surface::Terminal, "office")
            .expect("a terminal")
            .rows_text()
            .expose_secret()
            .to_owned();
        ceremony.written(Duration::from_secs(1)).expect("drawn");
        let Outcome::Confirmed(confirmed) = ceremony.confirm(&paper, Duration::from_secs(2)) else {
            panic!("typed back from the paper");
        };
        (confirmed.commit().0, paper)
    }

    /// A new key for the project `office`, and its paper.
    fn made() -> (RecoveryKey, String) {
        let (code, paper) = committed();
        (
            RecoveryKey::committed(&code, "office").expect("a key"),
            paper,
        )
    }

    /// That `typed`'s `Debug` text holds nothing of the code it was read
    /// from: its fingerprint, and no two neighbouring words of its paper --
    /// one word alone may stand in the text's own names, as `cover` and
    /// `very` in `RecoveryKey` -- and no part of its seed.
    fn says_nothing_of_the_code(
        typed: &super::Typed,
        words: &[&str],
        code: &atomos_recovery::Code<ProjectRecoveryKey>,
    ) {
        let text = format!("{typed:?}");
        assert!(text.contains("SHA256:"), "{text}");
        for pair in words.windows(2) {
            assert!(!text.contains(&pair.join(" ")), "{pair:?} in {text}");
        }
        let scope = super::scope_of("office").expect("a scope");
        let seed = code
            .seed(&scope, atomos_recovery::KeyName::SshEd25519)
            .expect("a seed");
        let hex = atomos_hexadecimal::encode(seed.expose_secret());
        for part in hex.as_bytes().chunks(8) {
            let part = std::str::from_utf8(part).expect("hexadecimal");
            assert!(!text.contains(part), "a part of the seed in {text}");
        }
    }

    /// Verifies: REQ-VAULT-207. Technique: state (round trip). Oracle:
    /// invariant -- the words of the recovery key make, read back, the
    /// identity the committed code made: its keys by the one construction
    /// of every seed-held identity, under the project's scope.
    #[test]
    fn the_words_of_a_new_key_make_the_same_identity_read_back() {
        let (code, written) = committed();
        let key = RecoveryKey::committed(&code, "office").expect("a key");
        let typed = RecoveryKey::read(&written, "office", &key.public().expect("public"))
            .expect("read back");
        let made = key.identity().public().expect("public");
        assert_eq!(typed.key.identity().public().expect("public"), made);
        let seed = code
            .code()
            .seed(&Scope::named("office").expect("a name"), KeyName::Identity)
            .expect("a seed");
        let direct = Identity::from_seed(&seed).expect("an identity");
        assert_eq!(direct.public().expect("public"), made);
    }

    #[test]
    fn the_words_of_a_new_key_read_back_as_the_same_key() {
        let (code, written) = committed();
        let key = RecoveryKey::committed(&code, "office").expect("a key");
        let listed = key.public().expect("public");
        assert_eq!(written.lines().count(), 9);
        let typed = RecoveryKey::read(&written, "office", &listed).expect("reads");
        assert_eq!(typed.key.public().expect("public"), listed);
        assert_eq!(typed.corrected, None);
        // Typed on one line, in capitals, without the numbers.
        let words: Vec<&str> = written
            .split_whitespace()
            .filter(|token| !token.bytes().all(|byte| byte.is_ascii_digit()))
            .collect();
        let again =
            RecoveryKey::read(&words.join(" ").to_uppercase(), "office", &listed).expect("reads");
        assert_eq!(again.key.public().expect("public"), listed);
        says_nothing_of_the_code(&again, &words, code.code());
        // The key is the code's seed for its scope: another scope makes
        // another key, and one that is no name none.
        let elsewhere = RecoveryKey::committed(&code, "home").expect("a key");
        assert_ne!(elsewhere.public().expect("public"), listed);
        assert!(matches!(
            RecoveryKey::committed(&code, ""),
            Err(Error::Words { .. })
        ));
    }

    #[test]
    fn a_word_miscopied_is_corrected_and_said_and_two_are_refused() {
        let (key, written) = made();
        let listed = key.public().expect("public");
        let mut words: Vec<&str> = written
            .split_whitespace()
            .filter(|token| !token.bytes().all(|byte| byte.is_ascii_digit()))
            .collect();
        words[13] = if words[13] == "zoo" { "zone" } else { "zoo" };
        let typed = RecoveryKey::read(&words.join(" "), "office", &listed).expect("corrected");
        assert_eq!(typed.key.public().expect("public"), listed);
        let said = typed.corrected.expect("one word").to_string();
        assert!(said.starts_with("word 14 is probably '"), "{said}");
        assert!(said.ends_with("'; correct your paper too"), "{said}");
        words[20] = if words[20] == "zoo" { "zone" } else { "zoo" };
        let refused = RecoveryKey::read(&words.join(" "), "office", &listed)
            .expect_err("two words")
            .to_string();
        assert!(
            refused.starts_with(
                "these words are not the project's recovery key: the words do not hold together"
            ),
            "{refused}"
        );
    }

    #[test]
    fn the_words_of_another_project_or_key_are_not_this_project_s() {
        let (key, written) = made();
        let listed = key.public().expect("public");
        // The same paper read for another project makes another key.
        let said = RecoveryKey::read(&written, "home", &listed)
            .expect_err("another project")
            .to_string();
        assert!(
            said.contains("not the one of \"home\": compare the paper's title"),
            "{said}"
        );
        // Another key's paper for this project.
        let (_, other) = made();
        assert!(matches!(
            RecoveryKey::read(&other, "office", &listed),
            Err(Error::Words { .. })
        ));
        // A scope that is no name.
        assert!(matches!(
            RecoveryKey::read(&written, "a\nb", &listed),
            Err(Error::Words { .. })
        ));
    }

    #[test]
    fn the_recovery_key_is_vouched_for_by_an_administrator_and_no_one_else() {
        let ada = PrivateKey::generate().expect("a key");
        let other = PrivateKey::generate().expect("a key");
        let admin = entry("ada", &ada, "2026-12-12", "2027-12-12");
        let key = made().0;
        let recovery = Recovery {
            key: key.public().expect("public"),
            created: "2026-12-12".parse().expect("a day"),
            scope: "office".to_owned(),
        };
        let said = String::from_utf8(recovery.statement()).expect("text");
        assert_eq!(
            said,
            format!(
                "atomos recovery key\nkey: {}\ncreated: 2026-12-12\nscope: office\n",
                recovery.key
            )
        );
        let made = recovery.made_by(&ada).expect("signed");
        recovery.is_made(&made, &admin).expect("vouched for");
        assert!(matches!(
            recovery.is_made(&recovery.made_by(&other).expect("signed"), &admin),
            Err(Error::Signer { .. })
        ));
        let mut later = recovery.clone();
        later.created = "2026-12-13".parse().expect("a day");
        assert!(matches!(
            later.is_made(&made, &admin),
            Err(Error::Signature { .. })
        ));
        // The scope is signed with it: a scope written in by hand is no
        // administrator's.
        let mut elsewhere = recovery.clone();
        elsewhere.scope = "home".to_owned();
        assert!(matches!(
            elsewhere.is_made(&made, &admin),
            Err(Error::Signature { .. })
        ));
        // Made after the administrator's key expired.
        let late = Recovery {
            created: "2028-01-01".parse().expect("a day"),
            ..recovery.clone()
        };
        assert!(matches!(
            late.is_made(&late.made_by(&ada).expect("signed"), &admin),
            Err(Error::Expired { .. })
        ));
        // An admission is no vouching for it, nor the other way.
        let admission = admin.admitted_by(&ada, &owner()).expect("signed");
        assert!(matches!(
            recovery.is_made(&admission, &admin),
            Err(Error::Signature { .. })
        ));
        assert_ne!(super::RECOVERY_KEY, super::RECOVERY_USE);
    }

    #[test]
    fn an_administrator_admitted_by_the_recovery_key_is_said_to_be_and_a_forgery_is_not() {
        let key = made().0;
        let recovery = Recovery {
            key: key.public().expect("public"),
            created: "2026-12-12".parse().expect("a day"),
            scope: "office".to_owned(),
        };
        let bert = PrivateKey::generate().expect("a key");
        let entry = entry("bert", &bert, "2027-03-01", "2028-03-01");
        let appointed = owner();
        let admission = entry.admitted_by(key.key(), &appointed).expect("signed");
        recovery
            .admits(&entry, &appointed, &admission)
            .expect("admitted");
        // Signed by bert himself, over another entry or appointment, for
        // another purpose, or for longer than a year.
        assert!(matches!(
            recovery.admits(
                &entry,
                &appointed,
                &entry.admitted_by(&bert, &appointed).expect("signed")
            ),
            Err(Error::Signer { .. })
        ));
        let mut changed = entry.clone();
        changed.name = "eve".to_owned();
        assert!(matches!(
            recovery.admits(&changed, &appointed, &admission),
            Err(Error::Signature { .. })
        ));
        let external = Appointment {
            external: true,
            ..appointed.clone()
        };
        assert!(matches!(
            recovery.admits(&entry, &external, &admission),
            Err(Error::Signature { .. })
        ));
        let renewal = entry.renewed_with(key.key()).expect("signed");
        assert!(matches!(
            recovery.admits(&entry, &appointed, &renewal),
            Err(Error::Signature { .. })
        ));
        let mut longer = entry.clone();
        longer.expires = "2030-01-01".parse().expect("a day");
        assert!(matches!(
            recovery.admits(
                &longer,
                &appointed,
                &longer.admitted_by(key.key(), &appointed).expect("signed")
            ),
            Err(Error::Unbounded { .. })
        ));
    }

    #[test]
    fn a_use_is_recorded_by_the_key_that_was_used_and_on_a_day_it_was_there() {
        let key = made().0;
        let recovery = Recovery {
            key: key.public().expect("public"),
            created: "2026-12-12".parse().expect("a day"),
            scope: "office".to_owned(),
        };
        let used = RecoveryUse {
            on: "2027-03-01".parse().expect("a day"),
            admitted: "bert".to_owned(),
            fingerprint: "SHA256:abc".to_owned(),
            admission: "SHA256:def".to_owned(),
        };
        assert_eq!(
            String::from_utf8(used.statement()).expect("text"),
            "atomos recovery use\non: 2027-03-01\nadmitted: bert\nfingerprint: SHA256:abc\n\
             admission: SHA256:def\n"
        );
        let signature = used.signed_with(&key).expect("signed");
        used.is_signed(&signature, &recovery).expect("recorded");
        let other = made().0;
        assert!(matches!(
            used.is_signed(&used.signed_with(&other).expect("signed"), &recovery),
            Err(Error::Signer { .. })
        ));
        let mut changed = used.clone();
        changed.fingerprint = "SHA256:abd".to_owned();
        assert!(matches!(
            changed.is_signed(&signature, &recovery),
            Err(Error::Signature { .. })
        ));
        // The day the key was made is a day it was there to be used on.
        let first = RecoveryUse {
            on: "2026-12-12".parse().expect("a day"),
            ..used.clone()
        };
        first
            .is_signed(&first.signed_with(&key).expect("signed"), &recovery)
            .expect("the day it was made");
        let early = RecoveryUse {
            on: "2026-12-11".parse().expect("a day"),
            ..used
        };
        let said = early
            .is_signed(&early.signed_with(&key).expect("signed"), &recovery)
            .expect_err("before it was made")
            .to_string();
        assert!(said.contains("before the recovery key was made"), "{said}");
    }

    /// Verifies: REQ-VAULT-341. Technique: equivalence partitioning over
    /// the file an image carries: the key alone after a comment, nothing, a
    /// comment alone, the key twice, the key written otherwise than OpenSSH
    /// writes it. Oracle: the file's form as `carried` documents it -- one
    /// line, the key as OpenSSH writes it, after lines beginning with `#`.
    #[test]
    fn an_image_carries_one_key_as_openssh_writes_it_and_nothing_else() {
        let public = made().0.public().expect("public");
        let written = public.to_string();
        assert_eq!(
            super::carried(&format!("# the project's recovery key\n{written}\n")),
            Some(public.clone())
        );
        assert_eq!(super::carried(&written), Some(public));
        for refused in [
            String::new(),
            "# a comment alone\n".to_owned(),
            format!("{written}\n{written}\n"),
            format!("{written}\r\n"),
            format!(" {written}\n"),
        ] {
            assert_eq!(super::carried(&refused), None, "{refused:?}");
        }
    }

    /// Verifies: REQ-VAULT-178. Technique: equivalence partitioning over
    /// scopes: a name, and one empty. Oracle: `Recovery::scoped`'s
    /// specification -- the scope itself, held to being a name on one line.
    #[test]
    fn a_scope_is_given_back_as_it_was_where_it_is_a_name() {
        assert_eq!(Recovery::scoped("office").ok(), Some("office"));
        assert!(Recovery::scoped("").is_err());
        assert!(Recovery::scoped("office\nhome").is_err());
    }

    /// A use of `key` on `on`, admitting `name`, and its signature.
    fn use_of(key: &RecoveryKey, name: &str, on: &str) -> (RecoveryUse, Signature) {
        let used = RecoveryUse {
            on: on.parse().expect("a day"),
            admitted: name.to_owned(),
            fingerprint: "SHA256:abc".to_owned(),
            admission: "SHA256:def".to_owned(),
        };
        let signature = used.signed_with(key).expect("signed");
        (used, signature)
    }

    #[test]
    fn a_signature_s_digest_names_it_and_no_other() {
        let key = made().0;
        let (_, one) = use_of(&key, "bert", "2027-03-01");
        let (_, two) = use_of(&key, "carl", "2027-03-01");
        assert!(one.digest().starts_with("SHA256:"));
        assert_eq!(
            one.digest(),
            Signature::read(&one.to_string()).expect("reads").digest()
        );
        assert_ne!(one.digest(), two.digest());
    }

    #[test]
    fn a_replacement_covers_the_uses_it_names_and_is_its_administrator_s() {
        let (old, new) = (made().0, made().0);
        let uses = [
            use_of(&old, "bert", "2027-03-01"),
            use_of(&old, "carl", "2027-03-02"),
        ];
        // Every use, in order, makes the digest: one left out, or swapped,
        // makes another.
        let all = covered(&uses);
        assert_ne!(all, covered(&uses[..1]));
        assert_ne!(all, covered(&[uses[1].clone(), uses[0].clone()]));
        assert_eq!(covered(&[]), covered(&[]));
        let ada_key = PrivateKey::generate().expect("a key");
        let ada = entry("ada", &ada_key, "2026-12-12", "2027-12-12");
        let rotation = Rotation {
            replaced: Recovery {
                key: old.public().expect("public"),
                created: "2026-12-12".parse().expect("a day"),
                scope: "office".to_owned(),
            },
            by: Recovery {
                key: new.public().expect("public"),
                created: "2027-04-01".parse().expect("a day"),
                scope: "office".to_owned(),
            },
            uses: 2,
            covers: all,
        };
        assert!(
            String::from_utf8(rotation.statement())
                .expect("text")
                .starts_with("atomos recovery rotation\nreplaced: ssh-ed25519 ")
        );
        let signature = rotation.signed_by(&ada_key).expect("signed");
        rotation.is_signed(&signature, &ada).expect("hers");
        // The recovery key itself signs no replacement of its own.
        let by_itself = rotation.signed_by(old.key()).expect("signed");
        assert!(matches!(
            rotation.is_signed(&by_itself, &ada),
            Err(Error::Signer { .. })
        ));
        let fewer = Rotation {
            uses: 1,
            ..rotation.clone()
        };
        assert!(matches!(
            fewer.is_signed(&signature, &ada),
            Err(Error::Signature { .. })
        ));
        // The scope the key replaced was derived under is signed with it.
        let mut rescoped = rotation.clone();
        rescoped.replaced.scope = "home".to_owned();
        assert!(matches!(
            rescoped.is_signed(&signature, &ada),
            Err(Error::Signature { .. })
        ));
        // Her key expired before the replacement: it signed none of it.
        let expired = entry("ada", &ada_key, "2026-01-01", "2027-01-01");
        assert!(matches!(
            rotation.is_signed(&signature, &expired),
            Err(Error::Expired { .. })
        ));
    }

    #[test]
    fn an_confirmation_is_an_administrator_s_over_the_use_and_its_reason() {
        let key = made().0;
        let (used, _) = use_of(&key, "bert", "2027-03-01");
        let confirmed = Confirmation {
            used,
            because: "ada lost her key".to_owned(),
        };
        assert_eq!(
            String::from_utf8(confirmed.statement()).expect("text"),
            "atomos recovery confirmation\non: 2027-03-01\nadmitted: bert\nfingerprint: \
             SHA256:abc\nadmission: SHA256:def\nbecause: ada lost her key\n"
        );
        let carl_key = PrivateKey::generate().expect("a key");
        let carl = entry("carl", &carl_key, "2026-12-12", "2027-12-12");
        let signature = confirmed.signed_by(&carl_key).expect("signed");
        confirmed.is_signed(&signature, &carl).expect("his");
        let another = Confirmation {
            because: "no reason".to_owned(),
            ..confirmed.clone()
        };
        assert!(matches!(
            another.is_signed(&signature, &carl),
            Err(Error::Signature { .. })
        ));
        let bert_key = PrivateKey::generate().expect("a key");
        assert!(matches!(
            confirmed.is_signed(&confirmed.signed_by(&bert_key).expect("signed"), &carl),
            Err(Error::Signer { .. })
        ));
    }

    #[test]
    fn a_print_of_the_sheet_is_an_administrator_s_over_what_the_paper_says() {
        let sheet = Sheet {
            key: "SHA256:abc".to_owned(),
            on: "2027-03-01".parse().expect("a day"),
            name: "office".to_owned(),
            domain: Some("office.example".to_owned()),
            root: None,
        };
        assert_eq!(
            String::from_utf8(sheet.statement()).expect("text"),
            "atomos recovery sheet\nkey: SHA256:abc\non: 2027-03-01\nname: office\ndomain: \
             office.example\nroot: \n"
        );
        let ada_key = PrivateKey::generate().expect("a key");
        let ada = entry("ada", &ada_key, "2026-12-12", "2027-12-12");
        let signature = sheet.signed_by(&ada_key).expect("signed");
        sheet.is_signed(&signature, &ada).expect("hers");
        // Each field it says is signed: a root, a domain or a name said
        // after is no part of what she signed.
        for changed in [
            Sheet {
                root: Some("SHA256:def".to_owned()),
                ..sheet.clone()
            },
            Sheet {
                domain: None,
                ..sheet.clone()
            },
            Sheet {
                name: "home".to_owned(),
                ..sheet.clone()
            },
        ] {
            assert!(matches!(
                changed.is_signed(&signature, &ada),
                Err(Error::Signature { .. })
            ));
        }
        let bert_key = PrivateKey::generate().expect("a key");
        assert!(matches!(
            sheet.is_signed(&sheet.signed_by(&bert_key).expect("signed"), &ada),
            Err(Error::Signer { .. })
        ));
        // Her key expired before the print: it signed none of it.
        let expired = entry("ada", &ada_key, "2026-01-01", "2027-01-01");
        assert!(matches!(
            sheet.is_signed(&signature, &expired),
            Err(Error::Expired { .. })
        ));
    }
}
