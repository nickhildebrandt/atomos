// SPDX-License-Identifier: Apache-2.0

//! A machine's keys deposited with the project's backup key (Q-397 as
//! amended by decision 0096; roadmap M10.16): what opens a machine's
//! backups where the machine is gone -- lost, or installed anew with a key
//! of its own (D-20261224-0120) -- and nothing on any machine does.
//!
//! The project has one **backup key pair** ([`BackupKeys`]), Ed25519 as an
//! administrator's key is: its private half an entry of the project's vault,
//! [`ENTRY`] (decision 0057), so that every recipient of the vault -- the
//! administrators holding `full` and the recovery key (decision 0096) --
//! opens it, and it never goes onto a machine; its public half carried in
//! the image of every machine a hub backs up. Each of a machine's ZFS
//! wrapping keys -- a pool's key, or the key of a dataset that has one of
//! its own -- is wrapped to that public half by the vault's one wrapping to
//! a key (age's `ssh-ed25519` construction, the vault's
//! `administrator::recipient`, decision 0060) under a label of its own that
//! names the machine and what the key opens ([`Place`]): a **deposit**
//! ([`Deposit`]), a line of the machine's signed backup list, which takes it
//! with the backups to every copy -- and nothing else keeps it: no property
//! or other value of the pool, which a stolen disk carries unencrypted (the
//! coordinator's ruling of 2026-12-30 on simpler-r16's finding 3). No
//! machine deposits a key yet: the list's writer that makes the deposit, and
//! the hub keeping it beside the machine's backups, are the endpoint's port
//! to Rust (roadmap M10.46).
//!
//! ```text
//! deposit data SHA256:08lq… <share> <key> <signature>
//!         |    |            |       |     '- the machine's, over the rest
//!         |    |            |       '- the key, wrapped to the backup key
//!         |    |            '- the wrap's ephemeral share
//!         |    '- the backup key's public half it is wrapped to
//!         '- what the key opens: a pool, or <pool>/<dataset>
//! ```
//!
//! The list's line is written by [`Deposit::line`] and the signature after
//! it; what follows its word and what it opens is read here
//! ([`Deposit::read`]), the rest by the list's reader, which knows the
//! grammar of a pool's and a dataset's names and of a signature.
//!
//! The public half is public: anyone can wrap a key of their own to it. So
//! a deposit is opened only where the machine signed it, as it signs each
//! of its snapshots: with its own key (`backup_signer_<machine>`), in the
//! snapshots' namespace [`NAMESPACE`], over [`Deposit::message`] -- the
//! machine, the word, what the key opens and the deposit's words. The
//! opener ([`Deposit::opened`]) refuses one any other key signed, or signed
//! for another machine or another pool, before it reads anything in it.
//! That holds against the hub, which holds no machine's signing key, and
//! still holds once the machine is lost: what checks it is the public
//! halves the project keeps. It does not hold against root on the machine,
//! which signs with that key -- as it could sign snapshots it forged.
//!
//! **Leaving is to rotate the pair** (decision 0057's "leaving rotates what
//! the leaver could read"): a holder of `full` removed, and the recovery key
//! replaced, are to make a new pair in the same act that seals the vault
//! anew ([`BackupKeys::rotated`]), since the one who left keeps the old
//! private half in their copy of the old vault. That act does not call it
//! yet -- `atomos admin remove` and the recovery key's replacement seal the
//! vault anew and leave the pair as it is, until roadmap M18.23 wires the
//! call (REQ-BACKUP-206): until then a holder removed opens every deposit
//! written after they left as well. Once wired, deposits written after it are
//! wrapped to the new public half; the old private halves stay in the entry
//! to open what was deposited before, and nothing is wrapped to them again.
//! What the new pair protects is the keys wrapped after it, not the data: a
//! raw send carries each dataset's master key wrapped under its wrapping
//! key, so a pool whose deposit the leaver could once open stays readable to
//! them in every later backup until it has a new encryption root.

use atomos_cryptography::base64;
use atomos_cryptography::key::SEED;
use atomos_secret::{Buffer, SecretBox};

use crate::administrator::recipient::{self, KEY, Stanza};
use crate::administrator::{self, PrivateKey, PublicKey, Signature};
use crate::format::Error;
use crate::project::Vault;

/// The entry of the project's vault the backup key pair is kept in: every
/// private half the project had, the newest first ([`BackupKeys::entry`]).
pub const ENTRY: &str = "backup_key";

/// The word a deposit's line in the backup list starts with.
pub const WORD: &str = "deposit";

/// What a machine signs its deposits in, as it signs its snapshots
/// (SSHSIG's namespace), and what the text it signs begins with
/// ([`Deposit::message`]).
pub const NAMESPACE: &str = "atomos-backup";

/// Where the image of a machine a hub backs up carries the public half its
/// keys are deposited to: the key as OpenSSH writes it, on a line
/// ([`carried`]).
pub const CARRIED: &str = "/etc/atomos/backup/deposit.pub";

/// How long a deposited key is: a ZFS wrapping key, raw (`keyformat=raw`,
/// `aes-256-gcm`).
pub const DEPOSITED: usize = KEY;

/// What a key is wrapped under, before the machine and what it opens: so
/// that a stanza of a deposit is never one of a vault's key, nor of a
/// device's escrow, nor of any other use of the same key.
const LABEL: &[u8] = b"atomos backup deposit ssh-ed25519";

/// How long a stanza's share is: the ephemeral X25519 key's point.
const SHARE: usize = 32;

/// How long a stanza's body is: the key, and its tag.
const BODY: usize = KEY + 16;

/// How long a key's fingerprint's digest is, in bytes: SHA-256's.
const FINGERPRINT: usize = 32;

/// The public half `text` -- [`CARRIED`] as the image carries it -- says:
/// the key as OpenSSH writes it, `ssh-ed25519 <base64>`, and a line feed,
/// as the build writes it; nothing for anything else.
#[must_use]
pub fn carried(text: &str) -> Option<PublicKey> {
    let line = text.strip_suffix('\n')?;
    PublicKey::read(line)
        .ok()
        .filter(|key| key.to_string() == line)
}

/// Where a key deposited belongs: the machine whose it is, and what it
/// opens there -- a pool's name, or `<pool>/<dataset>` for a dataset with a
/// key of its own. Both are names of the configuration's one grammar, which
/// holds no space; the wrap is bound to both, so a deposit put under another
/// machine's or another pool's name opens nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Place<'a> {
    /// The machine's name.
    pub machine: &'a str,
    /// What the key opens on it.
    pub opens: &'a str,
}

impl Place<'_> {
    /// What the key is wrapped under for this place: [`LABEL`], a space, the
    /// machine, a space, and what it opens.
    fn label(&self) -> Vec<u8> {
        let mut label = LABEL.to_vec();
        for part in [self.machine, self.opens] {
            label.push(b' ');
            label.extend_from_slice(part.as_bytes());
        }
        label
    }
}

/// Why a deposit was not opened.
#[derive(Debug, thiserror::Error)]
pub enum Refused {
    /// Its signature is made by a key that never was the machine's.
    #[error(
        "this deposit is signed by {signer}, which never was the key {machine} signs its backups \
         with. Anyone can wrap a key of their own to the project's backup key, so nothing in \
         this one is used"
    )]
    Unsigned {
        /// The fingerprint of the key that signed it.
        signer: String,
        /// The machine it is listed for.
        machine: String,
    },

    /// Its signature is the machine's key's, and not over this deposit for
    /// this machine and what it opens: one moved from another line, or
    /// changed.
    #[error(
        "this deposit is not the one {machine} signed for its {opens}: it was moved from another \
         machine's or another pool's line, or changed, so nothing in it is used"
    )]
    Forged {
        /// The machine it is listed for.
        machine: String,
        /// What it is listed as opening.
        opens: String,
        /// What the signature's check said.
        #[source]
        why: administrator::Error,
    },

    /// It is wrapped to a backup key the project's vault does not hold.
    #[error(
        "this deposit is wrapped to the backup key {recipient}, and the project's vault holds no \
         such key, neither now nor from before a rotation: it is another project's"
    )]
    Foreign {
        /// The fingerprint of the key it is wrapped to.
        recipient: String,
    },

    /// It is, and did not open.
    #[error(transparent)]
    Vault(#[from] Error),
}

/// The project's backup key pair, open: every private half it had, the
/// newest first -- the one machines deposit to now, and those a rotation
/// replaced, which open what was deposited before and nothing else.
pub struct BackupKeys {
    /// The one machines deposit to now.
    newest: PrivateKey,
    /// Those rotations replaced, the latest first.
    older: Vec<PrivateKey>,
}

impl std::fmt::Debug for BackupKeys {
    /// The public halves' fingerprints, and nothing of a key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_list()
            .entries(self.every().map(|key| {
                key.public()
                    .map_or_else(|_| String::new(), |public| public.fingerprint())
            }))
            .finish()
    }
}

impl BackupKeys {
    /// A new pair, from the machine's randomness: what `atomos init`, or the
    /// first build that needs it, keeps in the project's vault.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where no key can be made.
    pub fn made() -> Result<Self, Error> {
        Ok(Self {
            newest: PrivateKey::generate().map_err(said("the backup key could not be made"))?,
            older: Vec::new(),
        })
    }

    /// The pair kept in the entry [`ENTRY`], as [`BackupKeys::entry`] writes
    /// it.
    ///
    /// # Errors
    ///
    /// [`Error::Damaged`] for anything but one or more keys' 32-byte seeds.
    pub fn read(entry: &[u8]) -> Result<Self, Error> {
        let (seeds, rest) = entry.as_chunks::<SEED>();
        if !rest.is_empty() {
            return Err(Error::Damaged {
                what: format!(
                    "the vault's {ENTRY} is not one or more keys' seeds of {SEED} bytes each"
                ),
            });
        }
        let mut keys = seeds.iter().map(|seed| {
            PrivateKey::from_seed(seed).map_err(said("a backup key could not be made of its seed"))
        });
        let newest = keys.next().ok_or_else(|| Error::Damaged {
            what: format!("the vault's {ENTRY} holds no key"),
        })??;
        Ok(Self {
            newest,
            older: keys.collect::<Result<_, _>>()?,
        })
    }

    /// What the vault keeps of it: each private half's 32-byte seed (RFC
    /// 8032, section 5.1.5), the newest first.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where a key's seed cannot be read.
    pub fn entry(&self) -> Result<Buffer, Error> {
        let mut entry = Buffer::with_capacity(SEED * (1 + self.older.len()));
        for key in self.every() {
            let seed = key
                .seed()
                .map_err(said("a backup key's seed could not be read"))?;
            entry.extend_from_slice(seed.expose_secret());
        }
        Ok(entry)
    }

    /// The public half machines deposit to now: what their images carry.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where it cannot be said.
    pub fn public(&self) -> Result<PublicKey, Error> {
        self.newest
            .public()
            .map_err(said("the backup key's public half could not be read"))
    }

    /// The public halves' fingerprints, the newest first: what a deposit
    /// may be wrapped to.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where one cannot be said.
    pub fn fingerprints(&self) -> Result<Vec<String>, Error> {
        self.every()
            .map(|key| {
                key.public()
                    .map(|public| public.fingerprint())
                    .map_err(said("a backup key's public half could not be read"))
            })
            .collect()
    }

    /// The pair after a rotation: a new one machines deposit to from now on,
    /// and every one before kept to open what was deposited to it -- what
    /// the removal of a holder of `full` and the replacement of the
    /// recovery key are to make in the act that seals the vault anew
    /// (decision 0057), once roadmap M18.23 wires the call: no act calls it
    /// yet.
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where no key can be made.
    pub fn rotated(&self) -> Result<Self, Error> {
        Ok(Self {
            newest: Self::made()?.newest,
            older: self.every().cloned().collect(),
        })
    }

    /// Every private half, the newest first.
    fn every(&self) -> impl Iterator<Item = &PrivateKey> {
        std::iter::once(&self.newest).chain(&self.older)
    }

    /// The private half whose public half's fingerprint is `fingerprint`.
    fn holding(&self, fingerprint: &str) -> Option<&PrivateKey> {
        self.every().find(|key| {
            key.public()
                .is_ok_and(|public| public.fingerprint() == fingerprint)
        })
    }
}

/// A key deposited with the project's backup key: wrapped to one public
/// half of it, for one [`Place`].
#[derive(Clone, PartialEq, Eq)]
pub struct Deposit {
    /// The fingerprint of the backup key's public half it is wrapped to.
    recipient: String,
    /// The key, wrapped.
    stanza: Stanza,
}

impl std::fmt::Debug for Deposit {
    /// What it is wrapped to, never the stanza.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Deposit")
            .field("recipient", &self.recipient)
            .finish_non_exhaustive()
    }
}

impl Deposit {
    /// `key`, wrapped to the backup key's public half `to`, for `place`:
    /// what a machine writes as it loads a key the newest public half its
    /// image carries has no deposit of. The key is taken as the credential
    /// gives it, and copied into a box of its own (decision 0156).
    ///
    /// # Errors
    ///
    /// [`Error::Unusable`] where `key` is not [`DEPOSITED`] bytes long, a
    /// ZFS wrapping key, where nothing can be wrapped to `to`, or where the
    /// machine cannot wrap.
    pub fn sealed(key: &[u8], to: &PublicKey, place: &Place<'_>) -> Result<Self, Error> {
        let key = <&[u8; DEPOSITED]>::try_from(key)
            .map(|key| {
                SecretBox::init_with_mut(|kept: &mut [u8; DEPOSITED]| kept.copy_from_slice(key))
            })
            .map_err(|_| Error::Unusable {
                what: format!(
                    "the key of {}'s {} is {} bytes long, and a key deposited is {DEPOSITED}",
                    place.machine,
                    place.opens,
                    key.len()
                ),
            })?;
        let recipient = to.fingerprint();
        let stanza = recipient::wrap_under(to, &place.label(), &key).map_err(said(&format!(
            "the key of {}'s {} could not be wrapped to the backup key {recipient}",
            place.machine, place.opens
        )))?;
        Ok(Self { recipient, stanza })
    }

    /// The fingerprint of the backup key's public half it is wrapped to:
    /// whether a machine deposits its key anew after a rotation.
    #[must_use]
    pub fn recipient(&self) -> &str {
        &self.recipient
    }

    /// Its line of the backup list, for what it opens: [`WORD`], `opens`,
    /// then its [`Deposit::words`], a space apart.
    #[must_use]
    pub fn line(&self, opens: &str) -> String {
        format!("{WORD} {opens} {}", self.words())
    }

    /// What [`Deposit::read`] reads: the fingerprint of the key it is wrapped
    /// to, the share and the key wrapped, a space apart -- the last three
    /// words of its line.
    #[must_use]
    pub fn words(&self) -> String {
        format!(
            "{} {} {}",
            self.recipient,
            base64::encode_unpadded(&self.stanza.share),
            base64::encode_unpadded(&self.stanza.body)
        )
    }

    /// The deposit `words` say: the fingerprint of a key, `SHA256:` and the
    /// unpadded base64 of 32 bytes, then the share's and the key's unpadded
    /// base64, a space apart -- what follows what a line's key opens.
    ///
    /// # Errors
    ///
    /// [`Error::Damaged`], naming the word that is none of them.
    pub fn read(words: &str) -> Result<Self, Error> {
        let damaged = |what: &str| Error::Damaged {
            what: format!("a deposit: {what}"),
        };
        let mut parts = words.split(' ');
        let (Some(recipient), Some(share), Some(body), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(damaged(
                "it is not the fingerprint of a key, the share and the key, a space apart",
            ));
        };
        recipient
            .strip_prefix("SHA256:")
            .and_then(|digest| base64::decode_unpadded(digest).ok())
            .filter(|digest| digest.len() == FINGERPRINT)
            .ok_or_else(|| {
                damaged(
                    "the first word is no key's fingerprint, `SHA256:` and 43 characters of base64",
                )
            })?;
        let share = base64::decode_unpadded(share)
            .ok()
            .filter(|share| share.len() == SHARE)
            .ok_or_else(|| damaged("the share is not the base64 of 32 bytes"))?;
        let body = base64::decode_unpadded(body)
            .ok()
            .filter(|body| body.len() == BODY)
            .ok_or_else(|| damaged("the key is not the base64 of 48 bytes"))?;
        Ok(Self {
            recipient: recipient.to_owned(),
            stanza: Stanza { share, body },
        })
    }

    /// What the machine signs for it, in [`NAMESPACE`], for `place`:
    /// `atomos-backup <machine> deposit <opens> <fingerprint> <share>
    /// <key>` and a line feed -- its line after the namespace and the
    /// machine, as a snapshot's signed text is its name after them.
    #[must_use]
    pub fn message(&self, place: &Place<'_>) -> String {
        format!("{NAMESPACE} {} {}\n", place.machine, self.line(place.opens))
    }

    /// The key deposited, opened with the backup key the project's `vault`
    /// holds -- opened with an administrator's key or the recovery key --
    /// where `signature` is the machine's over it for `place`: made by one
    /// of `signers`, every public half the machine's signing key
    /// (`backup_signer_<machine>`) has had, over [`Deposit::message`]. Never
    /// on a machine: no machine holds the vault's key.
    ///
    /// # Errors
    ///
    /// [`Refused::Unsigned`] for a signature of a key not among `signers`,
    /// and [`Refused::Forged`] for one not over this deposit for `place`,
    /// both before anything in the deposit is read; [`Refused::Foreign`]
    /// for one wrapped to a key the vault does not hold; and what the vault
    /// says -- [`Error::Missing`] for a vault without the backup key,
    /// [`Error::Damaged`] where its entry is no backup key, or the deposit
    /// does not open for `place`.
    pub fn opened(
        &self,
        vault: &Vault,
        place: &Place<'_>,
        signature: &Signature,
        signers: &[PublicKey],
    ) -> Result<SecretBox<[u8; DEPOSITED]>, Refused> {
        if !signers.contains(signature.signer()) {
            return Err(Refused::Unsigned {
                signer: signature.signer().fingerprint(),
                machine: place.machine.to_owned(),
            });
        }
        signature
            .verify(NAMESPACE, self.message(place).as_bytes())
            .map_err(|why| Refused::Forged {
                machine: place.machine.to_owned(),
                opens: place.opens.to_owned(),
                why,
            })?;
        let keys = BackupKeys::read(vault.get(ENTRY)?.expose_secret())?;
        let holder = keys
            .holding(&self.recipient)
            .ok_or_else(|| Refused::Foreign {
                recipient: self.recipient.clone(),
            })?;
        recipient::unwrap_under(holder, &place.label(), &self.stanza).ok_or_else(|| {
            Refused::Vault(Error::Damaged {
                what: format!(
                    "the deposit does not open as the key of {}'s {}: it was written for another \
                     machine or another key, or changed",
                    place.machine, place.opens
                ),
            })
        })
    }
}

/// What an Ed25519 key could not do, said as `what` it was for.
fn said(what: &str) -> impl FnOnce(administrator::Error) -> Error + '_ {
    move |error| Error::Unusable {
        what: format!("{what}: {}", atomos_error::said(&error)),
    }
}

#[cfg(test)]
mod tests {
    use atomos_secret::SecretBox;
    use proptest::prelude::*;

    use super::{
        BackupKeys, DEPOSITED, Deposit, ENTRY, NAMESPACE, Place, Refused, SEED, WORD, said,
    };
    use crate::Error;
    use crate::administrator::Error::Signature as Signed;
    use crate::administrator::{PrivateKey, PublicKey, RecoveryKey, Signature};
    use crate::project::Vault;
    use crate::project::tests::sealed;

    /// The pool `data` of the machine `office`.
    const DATA: Place<'static> = Place {
        machine: "office",
        opens: "data",
    };

    fn key(byte: u8) -> SecretBox<[u8; DEPOSITED]> {
        SecretBox::new(Box::new([byte; DEPOSITED]))
    }

    fn keys(count: usize) -> Vec<PrivateKey> {
        (0..count)
            .map(|_| PrivateKey::generate().expect("a key"))
            .collect()
    }

    fn public(keys: &[PrivateKey]) -> Vec<PublicKey> {
        keys.iter()
            .map(|key| key.public().expect("public"))
            .collect()
    }

    /// A project's vault encrypted to `recipients`, holding `backup`, as it
    /// is written down.
    fn vault(recipients: &[PrivateKey], backup: &BackupKeys) -> String {
        let mut vault = Vault::create(&public(recipients)).expect("made");
        vault
            .put_generated(ENTRY, &backup.entry().expect("its entry"))
            .expect("put");
        sealed(&vault)
    }

    /// `signer`'s signature over `deposit` for `place`, as the list's line
    /// carries it and it is read back from there.
    fn signed(deposit: &Deposit, place: &Place<'_>, signer: &PrivateKey) -> Signature {
        let made =
            Signature::made(signer, NAMESPACE, deposit.message(place).as_bytes()).expect("signed");
        Signature::unarmoured(&made.encoded()).expect("read back")
    }

    /// `key` deposited for `place` to `backup`'s public half, as its line
    /// says it, read back from that line: the deposit and the signature of
    /// the machine's key `signer` over it.
    fn deposited(
        key: &SecretBox<[u8; DEPOSITED]>,
        backup: &BackupKeys,
        place: &Place<'_>,
        signer: &PrivateKey,
    ) -> (Deposit, Signature) {
        let deposit = Deposit::sealed(
            key.expose_secret(),
            &backup.public().expect("public"),
            place,
        )
        .expect("sealed");
        let line = deposit.line(place.opens);
        let words = line
            .strip_prefix(&format!("{WORD} {} ", place.opens))
            .expect("the word and what it opens first");
        let read = Deposit::read(words).expect("read");
        assert_eq!(read, deposit);
        assert_eq!(read.line(place.opens), line);
        let signature = signed(&read, place, signer);
        (read, signature)
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-BACKUP-19. Technique: property. Oracle: Q-397 as
        /// amended by decision 0096 -- a key deposited opens, through the
        /// project's vault, with the key of every recipient of the vault (the
        /// administrators holding `full` and the recovery key, a recipient as
        /// an administrator is) to the very key deposited, and with no key
        /// outside it.
        #[test]
        fn a_deposit_opens_through_the_vault_for_every_recipient_and_for_no_key_outside_it(
            byte in any::<u8>(),
            administrators in 1..4usize,
        ) {
            let recipients = keys(administrators + 1);
            let outsider = PrivateKey::generate().expect("a key");
            let backup = BackupKeys::made().expect("made");
            let written = vault(&recipients, &backup);
            let machine = keys(1);
            let (deposit, signature) = deposited(&key(byte), &backup, &DATA, &machine[0]);
            let signers = public(&machine);
            for recipient in &recipients {
                let opened = Vault::open(&written, recipient).expect("a recipient opens it");
                let key = deposit
                    .opened(&opened, &DATA, &signature, &signers)
                    .expect("it opens");
                prop_assert_eq!(key.expose_secret(), &[byte; DEPOSITED]);
            }
            let refused = matches!(
                Vault::open(&written, &outsider),
                Err(Error::Recipient { .. })
            );
            prop_assert!(refused, "an outsider's key opens nothing");
        }

        /// Verifies: REQ-BACKUP-19. Technique: property. Oracle: invariant
        /// -- any words read as a deposit are written again as the very
        /// words, or are refused.
        #[test]
        fn any_words_read_as_a_deposit_are_written_as_they_were_or_are_refused(
            words in "SHA256:[A-Za-z0-9+/]{42,44} [A-Za-z0-9+/]{42,44} [A-Za-z0-9+/]{63,65}\
                      |.{0,80}",
        ) {
            if let Ok(read) = Deposit::read(&words) {
                prop_assert_eq!(read.line("data"), format!("{WORD} data {words}"));
            }
        }
    }

    /// Verifies: REQ-BACKUP-19. Technique: scenario, and a partition of
    /// the scope. Oracle: Q-397 as amended by decision 0096, and the
    /// personalsecrets addendum: the recovery key is the one the recovery
    /// engine derives from its words -- read from its paper, for the scope
    /// its record names -- and that key opens the vault and every deposit
    /// through it; read for another scope, the words make no key the
    /// project lists.
    #[test]
    fn a_deposit_opens_through_the_vault_with_the_recovery_key_read_from_its_words() {
        let (code, paper) = crate::administrator::recovery::tests::committed();
        let made = RecoveryKey::committed(&code, "office").expect("a key");
        let listed = made.public().expect("public");
        let backup = BackupKeys::made().expect("made");
        let written = vault(&[keys(1).remove(0), made.key().clone()], &backup);
        let machine = keys(1);
        let (deposit, signature) = deposited(&key(7), &backup, &DATA, &machine[0]);
        let typed = RecoveryKey::read(&paper, "office", &listed).expect("the words read");
        let opened = Vault::open(&written, typed.key.key()).expect("the recovery key opens it");
        let key = deposit
            .opened(&opened, &DATA, &signature, &public(&machine))
            .expect("it opens");
        assert_eq!(key.expose_secret(), &[7; DEPOSITED]);
        assert!(RecoveryKey::read(&paper, "elsewhere", &listed).is_err());
    }

    /// Verifies: REQ-BACKUP-19. Technique: state transition. Oracle:
    /// decision 0057 ("leaving rotates what the leaver could read") and the
    /// bound M10.16 states: after the pair is rotated in the act that removes
    /// a holder of `full`, their copy of the vault from before opens no
    /// deposit written after it and still opens one written before; the
    /// vault after opens both, and the one who stays opens both.
    #[test]
    fn a_holder_removed_opens_deposits_from_before_the_rotation_and_none_from_after() {
        let (staying, leaving) = (keys(1), keys(1));
        let before = BackupKeys::made().expect("made");
        let old = vault(&[staying[0].clone(), leaving[0].clone()], &before);
        let machine = keys(1);
        let signers = public(&machine);
        let (earlier, earlier_signature) = deposited(&key(1), &before, &DATA, &machine[0]);
        // The removal: the vault sealed anew for those who stay, and the
        // pair rotated in the same act.
        let after = before.rotated().expect("rotated");
        let mut new = Vault::open(&old, &staying[0])
            .expect("opens")
            .rekeyed(&public(&staying))
            .expect("rekeyed");
        new.put_generated(ENTRY, &after.entry().expect("entry"))
            .expect("put");
        let new = sealed(&new);
        let (later, later_signature) = deposited(&key(2), &after, &DATA, &machine[0]);
        assert_ne!(earlier.recipient(), later.recipient());
        assert_eq!(
            after.fingerprints().expect("fingerprints"),
            [later.recipient().to_owned(), earlier.recipient().to_owned()]
        );
        // The leaver's copy from before.
        let copy = Vault::open(&old, &leaving[0]).expect("their copy opens");
        assert_eq!(
            earlier
                .opened(&copy, &DATA, &earlier_signature, &signers)
                .expect("from before")
                .expose_secret(),
            &[1; DEPOSITED]
        );
        assert!(matches!(
            later.opened(&copy, &DATA, &later_signature, &signers),
            Err(Refused::Foreign { recipient }) if recipient == later.recipient()
        ));
        assert!(matches!(
            Vault::open(&new, &leaving[0]),
            Err(Error::Recipient { .. })
        ));
        // The vault after, for the one who stays: both.
        let kept = Vault::open(&new, &staying[0]).expect("opens");
        for (deposit, signature, byte) in [
            (&earlier, &earlier_signature, 1),
            (&later, &later_signature, 2),
        ] {
            assert_eq!(
                deposit
                    .opened(&kept, &DATA, signature, &signers)
                    .expect("opens")
                    .expose_secret(),
                &[byte; DEPOSITED]
            );
        }
    }

    /// Verifies: REQ-BACKUP-19, REQ-BACKUP-205. Technique: fault
    /// injection. Oracle: security invariant (class S), attack-r28-3 -- a
    /// deposit is opened only where the machine's own key signed it, for
    /// that machine and what it opens: one an intruder signed with a key of
    /// their own, one signed with another machine's key, and the machine's
    /// own moved to another pool's line or changed are each refused before
    /// anything in it is read, though each would open; one signed with a
    /// half the machine's key had before a rotation opens.
    #[test]
    fn a_deposit_the_machine_did_not_sign_for_its_place_is_refused() {
        let recipients = keys(1);
        let backup = BackupKeys::made().expect("made");
        let opened = Vault::open(&vault(&recipients, &backup), &recipients[0]).expect("opens");
        // The machine's signing key now, and the one before a rotation.
        let machine = keys(2);
        let signers = public(&machine);
        let (deposit, signature) = deposited(&key(1), &backup, &DATA, &machine[0]);
        assert!(deposit.opened(&opened, &DATA, &signature, &signers).is_ok());
        let before = signed(&deposit, &DATA, &machine[1]);
        assert!(deposit.opened(&opened, &DATA, &before, &signers).is_ok());
        // An intruder's own key, and another machine's.
        let (intruder, other_machine) = (keys(1), keys(1));
        for stranger in [&intruder[0], &other_machine[0]] {
            let (forged, signature) = deposited(&key(9), &backup, &DATA, stranger);
            let refused = forged
                .opened(&opened, &DATA, &signature, &signers)
                .expect_err("refused");
            let fingerprint = stranger.public().expect("public").fingerprint();
            assert!(
                matches!(&refused, Refused::Unsigned { signer, machine }
                    if *signer == fingerprint && machine == DATA.machine),
                "{}",
                atomos_error::said(&refused)
            );
            let said = atomos_error::said(&refused);
            assert!(said.contains(&fingerprint), "{said}");
        }
        // The machine's own signature, on another pool's line, on another
        // machine's, and over a deposit changed.
        let tank = Place {
            machine: "office",
            opens: "tank",
        };
        let (tank_s, tank_signature) = deposited(&key(2), &backup, &tank, &machine[0]);
        let mut changed = deposit.clone();
        changed.stanza.body[0] ^= 1;
        let elsewhere = Place {
            machine: "office-2",
            opens: "data",
        };
        for (moved, place, signature) in [
            (&tank_s, &DATA, &tank_signature),
            (&deposit, &tank, &signature),
            (&deposit, &elsewhere, &signature),
            (&changed, &DATA, &signature),
        ] {
            let refused = moved
                .opened(&opened, place, signature, &signers)
                .expect_err("refused");
            assert!(
                matches!(&refused, Refused::Forged { machine, opens, why: Signed { .. } }
                    if machine == place.machine && opens == place.opens),
                "{}",
                atomos_error::said(&refused)
            );
            let said = atomos_error::said(&refused);
            assert!(
                said.contains(&format!("{} signed for its {}", place.machine, place.opens)),
                "{said}"
            );
        }
        // A signature made for another purpose than a backup's.
        let made =
            Signature::made(&machine[0], "git", deposit.message(&DATA).as_bytes()).expect("signed");
        assert!(matches!(
            deposit.opened(&opened, &DATA, &made, &signers),
            Err(Refused::Forged { .. })
        ));
        assert_eq!(
            deposit.message(&DATA),
            format!("{NAMESPACE} office {}\n", deposit.line("data"))
        );
    }

    /// Verifies: REQ-BACKUP-19. Technique: partition. Oracle: specification
    /// -- a deposit opens only for the machine and the key it was written
    /// for, only with a vault that holds a backup key, and only whole: even
    /// signed anew for another place by the machine's key, as root on the
    /// machine could, the wrap is bound to its own.
    #[test]
    fn a_deposit_opens_only_for_its_place_with_a_backup_key_and_unchanged() {
        let recipients = keys(1);
        let backup = BackupKeys::made().expect("made");
        let opened = Vault::open(&vault(&recipients, &backup), &recipients[0]).expect("opens");
        let machine = keys(1);
        let signers = public(&machine);
        let (deposit, signature) = deposited(&key(1), &backup, &DATA, &machine[0]);
        for place in [
            Place {
                machine: "office-2",
                opens: "data",
            },
            Place {
                machine: "office",
                opens: "tank",
            },
            Place {
                machine: "office",
                opens: "data/home",
            },
        ] {
            let signature = signed(&deposit, &place, &machine[0]);
            assert!(matches!(
                deposit.opened(&opened, &place, &signature, &signers),
                Err(Refused::Vault(Error::Damaged { what }))
                    if what.contains(&format!("{}'s {}", place.machine, place.opens))
            ));
        }
        let mut changed = deposit.clone();
        changed.stanza.body[0] ^= 1;
        let resigned = signed(&changed, &DATA, &machine[0]);
        assert!(matches!(
            changed.opened(&opened, &DATA, &resigned, &signers),
            Err(Refused::Vault(Error::Damaged { .. }))
        ));
        // A vault without the backup key.
        let bare = Vault::create(&public(&recipients)).expect("made");
        assert!(matches!(
            deposit.opened(&bare, &DATA, &signature, &signers),
            Err(Refused::Vault(Error::Missing { name })) if name == ENTRY
        ));
        // Another project's backup key.
        let other = BackupKeys::made().expect("made");
        let foreign = Vault::open(&vault(&recipients, &other), &recipients[0]).expect("opens");
        assert!(matches!(
            deposit.opened(&foreign, &DATA, &signature, &signers),
            Err(Refused::Foreign { recipient }) if recipient == deposit.recipient()
        ));
        assert_eq!(
            format!("{deposit:?}"),
            format!("Deposit {{ recipient: {:?}, .. }}", deposit.recipient())
        );
    }

    /// Verifies: REQ-BACKUP-19. Technique: boundary. Oracle: specification
    /// -- the pair's entry reads back as the very keys, the newest first,
    /// and anything but whole seeds is refused; its `Debug` says the
    /// fingerprints and no key.
    #[test]
    fn the_pair_s_entry_reads_back_as_its_keys_and_anything_else_is_refused() {
        let made = BackupKeys::made().expect("made");
        let rotated = made.rotated().expect("rotated").rotated().expect("again");
        let entry = rotated.entry().expect("entry");
        assert_eq!(entry.len(), 3 * SEED);
        let read = BackupKeys::read(entry.expose_secret()).expect("read");
        assert_eq!(
            read.fingerprints().expect("fingerprints"),
            rotated.fingerprints().expect("fingerprints")
        );
        assert_eq!(
            read.public().expect("public"),
            rotated.public().expect("public")
        );
        assert_eq!(
            read.fingerprints().expect("fingerprints").last(),
            made.fingerprints().expect("fingerprints").first()
        );
        let debug = format!("{read:?}");
        assert!(debug.starts_with("[\"SHA256:") && debug.matches("SHA256:").count() == 3);
        for bytes in [&[][..], &[1; SEED - 1][..], &[1; SEED + 1][..]] {
            assert!(matches!(
                BackupKeys::read(bytes),
                Err(Error::Damaged { what }) if what.contains(ENTRY)
            ));
        }
    }

    /// Verifies: REQ-BACKUP-19. Technique: partition. Oracle: specification
    /// -- the public half an image carries is read as the build writes it,
    /// the key's line and its end, and nothing else is a key; a deposit's
    /// words are what its line holds after what it opens.
    #[test]
    fn the_carried_public_half_is_read_as_the_build_writes_it_and_nothing_else() {
        let backup = BackupKeys::made().expect("made");
        let public = backup.public().expect("public");
        let written = format!("{public}\n");
        assert_eq!(super::carried(&written), Some(public.clone()));
        for text in [
            public.to_string(),
            format!("{public} a comment\n"),
            format!("# the project's\n{public}\n"),
            format!("{public}\n\n"),
            "ssh-rsa AAAA\n".to_owned(),
            String::new(),
        ] {
            assert_eq!(super::carried(&text), None, "{text:?}");
        }
        let (deposit, _) = deposited(&key(1), &backup, &DATA, &keys(1)[0]);
        assert_eq!(
            deposit.line("data"),
            format!("{WORD} data {}", deposit.words())
        );
        assert_eq!(Deposit::read(&deposit.words()).expect("read"), deposit);
    }

    /// Verifies: REQ-BACKUP-19. Technique: boundary. Oracle: specification
    /// -- words that are no deposit are refused, naming what.
    #[test]
    fn words_that_are_no_deposit_are_refused_naming_what() {
        let backup = BackupKeys::made().expect("made");
        let (deposit, _) = deposited(&key(1), &backup, &DATA, &keys(1)[0]);
        let line = deposit.line("data");
        let words: Vec<&str> = line.split(' ').skip(2).collect();
        let [fingerprint, share, body] = words[..].try_into().unwrap_or([""; 3]);
        assert!(!body.is_empty(), "three words after what it opens: {line}");
        // Each refused as damaged words, saying what: the vault's error of a
        // text that is not all there.
        let refused = |text: &str| {
            let refusal = Deposit::read(text).expect_err(text);
            assert!(matches!(refusal, Error::Damaged { .. }), "{refusal:?}");
            refusal.to_string()
        };
        let short = "A".repeat(42);
        for (text, said) in [
            (
                format!("{fingerprint} {share}"),
                "the share and the key, a space apart",
            ),
            (format!("{line} x"), "the share and the key, a space apart"),
            (format!("md5:x {share} {body}"), "no key's fingerprint"),
            (
                format!("SHA256:{short} {share} {body}"),
                "no key's fingerprint",
            ),
            (
                format!("{fingerprint} {short} {body}"),
                "the base64 of 32 bytes",
            ),
            (
                format!("{fingerprint} {share} {share}"),
                "the base64 of 48 bytes",
            ),
        ] {
            assert!(refused(&text).contains(said), "{text}");
        }
    }

    /// Verifies: REQ-BACKUP-19. Technique: boundary. Oracle: specification
    /// -- a deposit holds a ZFS wrapping key, 32 bytes (`keyformat=raw`):
    /// a key one byte short or one byte over is refused before anything is
    /// wrapped, saying whose key it was and its length.
    #[test]
    fn a_key_of_another_length_than_a_zfs_wrapping_key_is_refused_before_it_is_wrapped() {
        let public = BackupKeys::made().expect("made").public().expect("public");
        for length in [DEPOSITED - 1, DEPOSITED + 1] {
            assert!(matches!(
                Deposit::sealed(&vec![1; length], &public, &DATA),
                Err(Error::Unusable { what }) if what == format!(
                    "the key of office's data is {length} bytes long, and a key deposited is 32"
                )
            ));
        }
        assert!(Deposit::sealed(&[1; DEPOSITED], &public, &DATA).is_ok());
    }

    /// Verifies: REQ-BACKUP-19. Technique: fault injection (OpenSSL refusing
    /// an Ed25519 key, which no key a test can make causes). Oracle:
    /// specification -- the refusal is said as the vault's own: what the key
    /// was for, then what OpenSSL said; a public half that is no point is
    /// refused as the wrap refuses it.
    #[test]
    fn a_key_openssl_refuses_is_said_with_what_it_was_for() {
        let refusal = crate::administrator::Error::Unusable {
            what: "no Ed25519 key could be made".to_owned(),
        };
        let said = said("the backup key could not be made")(refusal);
        assert!(
            matches!(
                &said,
                Error::Unusable { what }
                    if what == "the backup key could not be made: no Ed25519 key could be made"
            ),
            "{said:?}"
        );
        // y = 1, the neutral point, maps to no X25519 point.
        let neutral = PublicKey::read(
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        )
        .expect("a key line");
        assert!(matches!(
            Deposit::sealed(key(1).expose_secret(), &neutral, &DATA),
            Err(Error::Unusable { what }) if what.starts_with("the key of office's data could not")
        ));
        // The label names the machine and what the key opens, as
        // docs/modules/backup.md writes it.
        assert_eq!(
            DATA.label(),
            b"atomos backup deposit ssh-ed25519 office data".to_vec()
        );
    }
}
